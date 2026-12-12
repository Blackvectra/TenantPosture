#Requires -Version 7.0
#
# Test-TPControlMailFlow.ps1
#
# Purpose: The three mail-path controls the tool was missing — connectors,
#          transport-rule contents, and the Tenant Allow/Block List.
#
#          Every existing forwarding control looks at a MAILBOX. EXO-1.3 checks
#          the org-wide auto-forward setting, EXO-7.1 lists mailboxes with a
#          forwarding address, EXO-7.2 lists inbox rules that forward. All three
#          are blind to the two routes that do not touch a mailbox at all:
#
#            A transport rule that redirects or blind-copies mail externally
#            applies org-wide, at the transport layer, with no forwarding flag
#            on any mailbox for the other controls to find.
#
#            A connector reroutes mail into or out of the tenant entirely. It
#            survives a password reset, it is not in anyone's mailbox, and
#            nothing about it resembles an inbox rule.
#
#          Both are established persistence and exfiltration techniques, and
#          both were unassessed. The Tenant Allow/Block List is the third: an
#          allow entry there overrides a filtering verdict outright, and
#          entries added during an incident routinely outlive it.
#
# Controls: EXO-8.1 (mail flow connectors), EXO-8.2 (transport rule contents),
#           DEF-5.1 (Tenant Allow/Block List).
#
# Consumes: EXO-Inventory raw data. No Graph, no direct EXO calls.
#

function Get-TPAcceptedDomainSet {
    <#
        The accepted-domain set for this tenant, used to decide whether a
        recipient is external. Falls back to an empty set, and every caller
        treats an empty set as "cannot determine" rather than "everything is
        external" — an unknown domain list would otherwise flag every rule in
        the tenant and bury the real one.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.HashSet[string]])]
    param()

    Set-StrictMode -Version Latest
    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($key in @('EXO-MailboxConfig', 'EXO-Inventory', 'AAD-Inventory')) {
        $raw = Get-TPRawData -Key $key
        if (-not $raw) { continue }
        foreach ($path in @('Data.AcceptedDomains', 'Data.Domains', 'Data.OrganizationConfig.AcceptedDomains')) {
            foreach ($d in @(Get-TPNestedProperty -Object $raw -Path $path -Default @())) {
                if ($null -eq $d) { continue }
                $name = if ($d -is [string]) { $d } else { [string](Get-TPObjectField -Item $d -Key 'DomainName' -Default (Get-TPObjectField -Item $d -Key 'Name')) }
                if ($name) { $null = $set.Add($name.TrimStart('@')) }
            }
        }
    }
    # The comma keeps the set whole: returned bare, a one-domain set unrolls
    # to a lone string and every caller's .Count threw — EXO-8.2 crashed on
    # every single-domain tenant.
    return ,$set
}

function Test-TPRecipientIsExternal {
    <#
        Is this recipient outside the tenant? Returns $null — not $false — when
        the accepted-domain list is unavailable, so a caller can tell "internal"
        apart from "unknown" and decline to render a verdict rather than
        guessing in either direction.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [string] $Recipient,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.HashSet[string]] $AcceptedDomains
    )
    Set-StrictMode -Version Latest
    if ([string]::IsNullOrWhiteSpace($Recipient)) { return $null }
    if ($AcceptedDomains.Count -eq 0) { return $null }
    # A transport-rule recipient can be an SMTP address, a display name, or a
    # distinguished name. Only an SMTP address can be judged.
    if ($Recipient -notmatch '@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*>?\s*$') { return $null }
    return (-not $AcceptedDomains.Contains($Matches[1]))
}

# ── EXO-8.1 Mail Flow Connectors Reviewed ────────────────────────────────────
function Test-TPControlEXOMailFlowConnectors {
    [CmdletBinding()] param()
    $cid = 'EXO-8.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'EXO inventory not collected'
        return
    }
    if (-not (Test-TPSectionCollected $inv 'MailFlowConnectors')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Mail flow connectors were not collected; not assessed.'
        return
    }

    $inbound  = @(Get-TPNestedProperty -Object $inv -Path 'Data.InboundConnectors'  -Default @())
    $outbound = @(Get-TPNestedProperty -Object $inv -Path 'Data.OutboundConnectors' -Default @())
    # A connector is left out only when it is positively disabled. One whose
    # Enabled flag was not read may be routing mail, so it is reviewed as
    # enabled; reading it as off dropped it from review (and could pass the
    # control with "no enabled connectors").
    $enabledIn  = @($inbound  | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null)) -ne $false })
    $enabledOut = @($outbound | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null)) -ne $false })
    # Settings a verdict needs that the collector did not return, named in the
    # finding. With no weakening found they make the control not assessed.
    $unread = [System.Collections.Generic.List[string]]::new()
    # Connectors whose Enabled flag was not read. Named, but not a reason to
    # withhold the verdict: one that passes reviewed as enabled passes either way.
    $enabledNotRead = @(@($enabledIn + $enabledOut) |
        Where-Object { $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null)) } |
        ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name') })

    # No connectors is the common and correct state for a tenant with no hybrid
    # or third-party mail gateway, and the section status above already proved
    # the query ran.
    if (($enabledIn.Count + $enabledOut.Count) -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Informational' -FrameworkIds $cit `
            -CurrentValue 'No enabled inbound or outbound connectors' `
            -Detail 'No mail flow connectors are enabled. Mail routes through Exchange Online with no custom inbound or outbound path.'
        return
    }

    # Connectors are legitimate infrastructure. The finding is never "you have
    # a connector" — it is the specific weakenings that make one dangerous.
    $concerns = [System.Collections.Generic.List[object]]::new()
    $certNames = [System.Collections.Generic.List[string]]::new()
    foreach ($c in $enabledIn) {
        $name = [string](Get-TPObjectField -Item $c -Key 'Name')
        # Only a RequireTls read as $false is the weakening; one not read is
        # unknown, never "does not require TLS" and never "requires it".
        $requireTls = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $c -Key 'RequireTls' -Default $null)
        if ($requireTls -eq $false) {
            $concerns.Add(@{ Connector = $name; Direction = 'Inbound'; Issue = 'Does not require TLS — mail accepted over cleartext.' })
        }
        $ips = @(Get-TPObjectField -Item $c -Key 'SenderIPAddresses' -Default @())
        # SenderDomains is an address-space list rendered "smtp:*;1"
        # (type:domain;cost); strip both ends before comparing, or "*" is
        # never recognized.
        $doms = @(@(Get-TPObjectField -Item $c -Key 'SenderDomains' -Default @()) | ForEach-Object {
            (([string]$_) -replace '^[A-Za-z]+:', '' -replace ';\d+$', '').Trim() } | Where-Object { $_ })
        # A connector scoped to the sending server's TLS certificate checks the
        # sender by certificate subject (hybrid and partner connectors), so no
        # IP range and SenderDomains '*' is not "accepts any domain". Either
        # RestrictDomainsToCertificate, or RequireTls with a certificate name,
        # is that scoping; an unread property is not evidence of it.
        $certName = [string](Get-TPObjectField -Item $c -Key 'TlsSenderCertificateName' -Default '')
        $restrictCert = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $c -Key 'RestrictDomainsToCertificate' -Default $null)
        $certScoped = ($restrictCert -eq $true) -or ($certName -and $requireTls -eq $true)
        $unscoped = $ips.Count -eq 0 -and ($doms -contains '*' -or $doms.Count -eq 0)
        # A certificate name scopes the connector when RequireTls is $true
        # (Microsoft applies TlsSenderCertificateName only then) or when
        # RestrictDomainsToCertificate is $true (eligible mail is identified by
        # that name in the sending server's certificate Subject). It is known not
        # to scope only when both were read and neither is $true; with either
        # unread, an otherwise unscoped connector that names a certificate is
        # either scoped by it or open to any domain. Named as not read, never
        # judged "accepts any domain" on that unknown.
        $scopeUnread = $unscoped -and [bool]$certName -and -not $certScoped -and
                       ($null -eq $requireTls -or $null -eq $restrictCert)
        if ($certScoped) { $certNames.Add("$name (certificate $(if ($certName) { $certName } else { 'subject not read' }))") }
        elseif ($unscoped -and -not $scopeUnread) {
            $concerns.Add(@{ Connector = $name; Direction = 'Inbound'; Issue = 'Scoped to no sender IP range and no specific sender domain — accepts mail claiming any domain from anywhere.' })
        }
        if ($scopeUnread -and $null -eq $requireTls) {
            $alsoUnread = if ($null -eq $restrictCert) { ' (RestrictDomainsToCertificate not read either)' } else { '' }
            $unread.Add("${name}: RequireTls not read, so neither its TLS enforcement nor its scoping by certificate $certName is known$alsoUnread")
        } elseif ($scopeUnread) {
            $unread.Add("${name}: RestrictDomainsToCertificate not read, so whether certificate $certName scopes it is not known")
        } elseif ($null -eq $requireTls) {
            $unread.Add("${name}: RequireTls not read")
        }
    }
    foreach ($c in $enabledOut) {
        $name = [string](Get-TPObjectField -Item $c -Key 'Name')
        if ((ConvertTo-TPTriStateBool (Get-TPObjectField -Item $c -Key 'TestMode' -Default $null)) -eq $true) { $name = "$name (test mode)" }
        $tls  = [string](Get-TPObjectField -Item $c -Key 'TlsSettings')
        if (-not $tls -or $tls -eq 'None') {
            $concerns.Add(@{ Connector = $name; Direction = 'Outbound'; Issue = 'No TLS setting — organizational mail can leave in cleartext.' })
        }
        $rcpt = @(Get-TPObjectField -Item $c -Key 'RecipientDomains' -Default @())
        if ($rcpt -contains '*') {
            $concerns.Add(@{ Connector = $name; Direction = 'Outbound'; Issue = 'Routes ALL outbound mail (recipient domain *) through a smart host. Verify the smart host is yours.' })
        }
    }

    $summary = "$($enabledIn.Count) inbound, $($enabledOut.Count) outbound connector(s) enabled"
    $certNote = if ($certNames.Count -gt 0) { " Scoped by sender TLS certificate: $(@($certNames) -join '; ')." } else { '' }
    $unreadNote = if ($unread.Count -gt 0) { " Not read: $((@($unread) | Select-Object -First 5) -join '; ')." } else { '' }
    if ($enabledNotRead.Count -gt 0) { $unreadNote += " Enabled state not read, reviewed as enabled: $((@($enabledNotRead) | Select-Object -First 5) -join '; ')." }
    if ($concerns.Count -eq 0 -and $unread.Count -gt 0) {
        # No weakening among the settings that were read, but a setting the
        # verdict depends on was not returned: not assessed, never a pass.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -FrameworkIds $cit -CurrentValue "$summary; $($unread.Count) setting(s) not read" `
            -Detail "Not assessed. $summary and no weakening was found among the settings that were read, but $($unread.Count) setting(s) a verdict depends on were not returned by Exchange.$unreadNote$certNote Re-run with an account that can read the connector settings, or confirm them in the Exchange admin center." `
            -AffectedObjects (@($enabledIn + $enabledOut))
    } elseif ($concerns.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Informational' -FrameworkIds $cit -CurrentValue $summary `
            -Detail "$summary, each TLS-enforced and scoped.$certNote$unreadNote Confirm every one is expected — a connector nobody recognizes is durable persistence that survives a password reset." `
            -AffectedObjects (@($enabledIn + $enabledOut))
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity $ctrl.Severity -FrameworkIds $cit `
            -CurrentValue "$summary; $($concerns.Count) weakening(s)" `
            -RequiredValue 'Every enabled connector TLS-enforced, scoped to known senders/recipients, and recognized' `
            -Detail "$summary. $($concerns.Count) configuration weakening(s) found: $((@($concerns | ForEach-Object { "$($_.Connector) ($($_.Direction)) — $($_.Issue)" }) | Select-Object -First 5) -join ' ')$certNote$unreadNote" `
            -Remediation $ctrl.Remediation -AffectedObjects $concerns.ToArray()
    }
}

# ── EXO-8.2 Transport Rules Do Not Redirect Mail Externally ──────────────────
function Test-TPControlEXOTransportRuleContents {
    [CmdletBinding()] param()
    $cid = 'EXO-8.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'EXO inventory not collected'
        return
    }
    if (-not (Test-TPSectionCollected $inv 'TransportRules')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Transport rules were not collected; not assessed.'
        return
    }

    $rules  = @(Get-TPNestedProperty -Object $inv -Path 'Data.TransportRules' -Default @())
    $active = @($rules | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'State') -ne 'Disabled' })

    if ($active.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Informational' -FrameworkIds $cit -CurrentValue 'No enabled transport rules' `
            -Detail 'No enabled transport rules exist, so none can redirect mail externally.'
        return
    }

    $domains = Get-TPAcceptedDomainSet
    if ($domains.Count -eq 0) {
        # Without the accepted-domain list every recipient is unclassifiable.
        # Flagging all of them would bury a real finding; claiming none are
        # external would be a false pass. Neither is a verdict.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -Detail "$($active.Count) enabled transport rule(s) found, but the tenant's accepted-domain list was not collected, so external recipients cannot be identified. Not assessed."
        return
    }

    # Named outbound connectors, for rules that route through one. Read only
    # when that section completed: a connector "not found" in a list that was
    # never read is unknown, not missing.
    $connectorsRead = Test-TPSectionCollected $inv 'MailFlowConnectors'
    $outByName = @{}
    foreach ($c in @(Get-TPNestedProperty -Object $inv -Path 'Data.OutboundConnectors' -Default @())) {
        $outByName[[string](Get-TPObjectField -Item $c -Key 'Name')] = $c
    }

    # The rule actions that hand a message, or a copy, to another recipient,
    # and the two Mode values that are test mode. One list each, read below.
    $ruleVerbs = @('RedirectMessageTo', 'BlindCopyTo', 'CopyTo', 'AddToRecipients', 'ModerateMessageByUser', 'GenerateIncidentReport')
    $testModes = @('Audit', 'AuditAndNotify')
    $flagged   = [System.Collections.Generic.List[object]]::new()
    $unknown   = [System.Collections.Generic.List[object]]::new()
    $scl       = [System.Collections.Generic.List[object]]::new()
    $testMode  = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $active) {
        $name = [string](Get-TPObjectField -Item $r -Key 'Name')
        # Audit / AuditAndNotify is test mode: Exchange evaluates the rule and
        # logs it but does not run its delivery actions, so they move no mail.
        # An incident report is generated in every mode. Only those two named
        # test modes stand a rule down: Enforce, no Mode (older results) and a
        # value this tool does not know are all judged as enforced, the
        # cautious reading. (An allow-list of 'Enforce' read every unknown
        # value as test mode and passed the rule.)
        $mode = [string](Get-TPObjectField -Item $r -Key 'Mode' -Default '')
        $enforced = $mode.Trim() -notin $testModes
        $heldByTestMode = $false
        foreach ($verb in $ruleVerbs) {
            # The delivery verbs act only when the rule is enforced; the
            # incident report goes out in every mode.
            $acts = $enforced -or $verb -eq 'GenerateIncidentReport'
            foreach ($rcpt in @(Get-TPObjectField -Item $r -Key $verb -Default @())) {
                if (-not $rcpt) { continue }
                $ext = Test-TPRecipientIsExternal -Recipient ([string]$rcpt) -AcceptedDomains $domains
                if (-not $acts) { if ($ext -ne $false) { $heldByTestMode = $true }; continue }
                if ($ext -eq $true) {
                    $flagged.Add(@{ Rule = $name; Action = $verb; Recipient = [string]$rcpt })
                } elseif ($null -eq $ext) {
                    # A display name or DN we cannot resolve to a domain. Named,
                    # not counted as a pass or a failure.
                    $unknown.Add(@{ Rule = $name; Action = $verb; Recipient = [string]$rcpt })
                }
            }
        }
        $route = [string](Get-TPObjectField -Item $r -Key 'RouteMessageOutboundConnector' -Default '')
        if ($route -and -not $enforced) { $heldByTestMode = $true }
        elseif ($route) {
            # Routing through a connector sends mail wherever its smart host
            # points, with no forwarding flag anywhere. A smart host in an
            # accepted domain is the tenant's own; anything else (a third-party
            # gateway looks exactly like an attacker's host) is named for
            # review, and a connector not found or not read is unknown.
            $conn = if ($connectorsRead) { $outByName[$route] } else { $null }
            $hosts = @(if ($conn) { @(Get-TPObjectField -Item $conn -Key 'SmartHosts' -Default @()) | Where-Object { $_ } })
            $internal = ($hosts.Count -gt 0) -and -not @($hosts | Where-Object {
                $h = ([string]$_).Trim().TrimEnd('.')
                -not @($domains | Where-Object { $h -eq $_ -or $h.EndsWith(".$_", [StringComparison]::OrdinalIgnoreCase) })
            })
            if (-not $internal) {
                $where = if (-not $connectorsRead) { 'connectors not read' } elseif (-not $conn) { 'connector not found' } elseif ($hosts.Count -eq 0) { 'connector has no smart host (MX routing)' } else { "smart host $($hosts -join ', ')" }
                $unknown.Add(@{ Rule = $name; Action = 'RouteMessageOutboundConnector'; Recipient = "$route ($where)" })
            }
        }
        if ($heldByTestMode) { $testMode.Add("$name ($mode)") }
        $s = [string](Get-TPObjectField -Item $r -Key 'SetSCL')
        if ($s -eq '-1') { $scl.Add(@{ Rule = $name; Issue = 'Sets SCL -1, bypassing spam filtering for matching mail.' }) }
    }
    $testNote = if ($testMode.Count -gt 0) { " Rule(s) in test mode would send mail elsewhere if switched to Enforce, and move none today: $((@($testMode) | Select-Object -First 5) -join '; ')." } else { '' }

    if ($flagged.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity $ctrl.Severity -FrameworkIds $cit `
            -CurrentValue "$($flagged.Count) rule action(s) redirecting mail to external recipients" `
            -RequiredValue 'No enabled transport rule redirects, copies, adds, moderates or reports mail to an external recipient' `
            -Detail "Enabled transport rules send mail outside the tenant: $((@($flagged | ForEach-Object { "$($_.Rule) -> $($_.Recipient) ($($_.Action))" }) | Select-Object -First 5) -join '; '). This is org-wide exfiltration at the transport layer — no mailbox carries a forwarding flag, so the per-mailbox forwarding controls cannot see it.$testNote" `
            -Remediation $ctrl.Remediation -AffectedObjects $flagged.ToArray()
    } elseif ($unknown.Count -gt 0) {
        # A recipient we could not resolve is neither internal nor external:
        # not assessed, never half credit.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -FrameworkIds $cit `
            -CurrentValue "$($active.Count) enabled rules; $($unknown.Count) recipient(s) unresolvable" `
            -Detail "Not assessed. No transport rule sends mail to a recognizably external address, but $($unknown.Count) destination(s) cannot be classified from tenant settings alone (group or display names, or routing through a connector whose smart host is not in an accepted domain): $((@($unknown | ForEach-Object { "$($_.Rule) -> $($_.Recipient) ($($_.Action))" }) | Select-Object -First 5) -join '; '). Confirm each stays inside the organization.$testNote" `
            -AffectedObjects $unknown.ToArray()
    } else {
        $note = if ($scl.Count -gt 0) { " Note: $($scl.Count) rule(s) set SCL -1, bypassing spam filtering — verify each is intentional and narrowly scoped." } else { '' }
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Informational' -FrameworkIds $cit `
            -CurrentValue "$($active.Count) enabled rule(s), none sending mail externally" `
            -Detail "No enforced transport rule redirects, copies, adds, moderates or routes mail to an external destination, and no rule sends an incident report outside the tenant.$note$testNote" `
            -AffectedObjects $scl.ToArray()
    }
}

# ── DEF-5.1 Tenant Allow/Block List Reviewed ─────────────────────────────────
function Test-TPControlDefenderTenantAllowBlockList {
    [CmdletBinding()] param()
    $cid = 'DEF-5.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'EXO inventory not collected'
        return
    }
    if (-not (Test-TPSectionCollected $inv 'TenantAllowBlockList')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail (Get-TPSectionNotCollectedDetail -Raw $inv -Section 'TenantAllowBlockList' -CollectorSource 'EXO-TenantAllowBlockList')
        return
    }

    $items  = @(Get-TPNestedProperty -Object $inv -Path 'Data.TenantAllowBlockList' -Default @())
    $allows = @($items | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'Action') -eq 'Allow' })

    if ($allows.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Informational' -FrameworkIds $cit `
            -CurrentValue "$($items.Count) list entries, no allow entries" `
            -Detail 'No allow entries in the Tenant Allow/Block List. Nothing is overriding a filtering verdict.'
        return
    }

    # Spoofed-sender allow entries never expire by design (Microsoft: "Allow entries
    # for spoofed senders never expire"), so they cannot be time-boxed and are never
    # the gap this control scores; they are listed for review instead. Scoring them
    # made every tenant with a phishing-simulation or relay spoof allow a High Gap
    # it could not act on (2026-10-15 live run). For the other list types the
    # collector asked the cmdlet which entries never expire; an entry whose expiry
    # was not read is not judged, because an empty ExpirationDate is normally the
    # 45-days-after-last-use default, not "permanent".
    $spoof     = @($allows | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'ListType' -Default '') -eq 'Spoof' })
    $other     = @($allows | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'ListType' -Default '') -ne 'Spoof' })
    # Both flags tri-state: an entry is judged only when ExpiryRead reads True and
    # NoExpiration reads True or False. NoExpiration not read is not "expires".
    $expiryRead = { param($e) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $e -Key 'ExpiryRead' -Default $null) }
    $noExpiry   = { param($e) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $e -Key 'NoExpiration' -Default $null) }
    $unread    = @($other | Where-Object { (& $expiryRead $_) -ne $true -or $null -eq (& $noExpiry $_) })
    $permanent = @($other | Where-Object { (& $expiryRead $_) -eq $true -and (& $noExpiry $_) -eq $true })
    # Inline lists are bounded to five names plus the count of the rest: Microsoft
    # permits thousands of entries per list subtype, a workbook cell holds 32,767
    # characters, and every entry is kept in the results file (EXO-Inventory,
    # TenantAllowBlockList) and, for the entries a finding is about, in its
    # AffectedObjects.
    $spoofNames = @($spoof | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Value' -Default '') })
    $spoofSample = if ($spoofNames.Count -gt 5) { (@($spoofNames | Select-Object -First 5) -join '; ') + " and $($spoofNames.Count - 5) more (every entry is in the results file)" } else { $spoofNames -join '; ' }
    $spoofNote = if ($spoof.Count -gt 0) {
        " $($spoof.Count) spoofed-sender allow entr(ies) never expire by design and are not time-boxed; confirm each still names a sending service in use: $spoofSample."
    } else { '' }
    # The HTML report shows a Satisfied finding's CurrentValue and not its Detail,
    # so the entries to confirm are named there as well.
    $spoofCurrent = if ($spoof.Count -gt 0) { "; $($spoof.Count) spoofed-sender allow entr(ies) to confirm: $spoofSample" } else { '; no spoofed-sender allow entries' }

    if ($permanent.Count -gt 0) {
        $permNames = @($permanent | ForEach-Object { "$([string](Get-TPObjectField -Item $_ -Key 'ListType' -Default '')) $([string](Get-TPObjectField -Item $_ -Key 'Value' -Default ''))" })
        $permSample = if ($permNames.Count -gt 5) { (@($permNames | Select-Object -First 5) -join '; ') + " and $($permNames.Count - 5) more (every one is listed under AffectedObjects)" } else { $permNames -join '; ' }
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity $ctrl.Severity -FrameworkIds $cit `
            -CurrentValue "$($permanent.Count) never-expiring allow entr(ies) of $($other.Count) domain, address, URL or file allow entries" `
            -RequiredValue 'Every domain, address, URL or file allow entry time-boxed with a documented reason' `
            -Detail "Never-expiring allow entries override filtering indefinitely: $permSample. An allow added to unblock a sender during an incident outlives the incident, and mail from that sender is never filtered again.$spoofNote" `
            -Remediation $ctrl.Remediation -AffectedObjects $permanent
    } elseif ($unread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -CurrentValue "$($unread.Count) of $($other.Count) allow entr(ies) with expiry not read" `
            -Detail "The expiry of $($unread.Count) of $($other.Count) domain, address, URL or file allow entr(ies) was not read (the never-expiring filter of Get-TenantAllowBlockListItems did not answer, or this results file predates it), so whether any is permanent is not established; not assessed.$spoofNote" `
            -AffectedObjects $unread
    } else {
        $what = if ($other.Count -gt 0) { "All $($other.Count) domain, address, URL or file allow entr(ies) expire (on a date, or 45 days after last use); none is permanent." } else { 'No domain, address, URL or file allow entries.' }
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Informational' -FrameworkIds $cit `
            -CurrentValue "$($other.Count) allow entr(ies), none permanent$spoofCurrent" `
            -Detail "$what$spoofNote" `
            -AffectedObjects $allows
    }
}
