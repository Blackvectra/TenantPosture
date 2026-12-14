#Requires -Version 7.6
#
# Test-TPControlEXO.ps1  (v4.5.6)
# Evaluates Exchange Online security controls.
# SCORING ONLY — no API calls.
#
# NIST SP 800-53: AU-2, SI-8, SC-7, SC-8
# MITRE ATT&CK:   T1114, T1114.003, T1078, T1566
#

# ── EXO-1.1 Mailbox Audit Logging ────────────────────────────────────────────
function Test-TPControlEXOMailboxAudit {
    [CmdletBinding()] param()

    $controlId = 'EXO-1.1'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    $exoData = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exoData -or -not $exoData.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'EXO data not collected'
        return
    }

    $orgDisabled = Get-TPNestedProperty -Object $exoData -Path 'Data.OrganizationConfig.AuditDisabled' -Default $null
    $sample      = Get-TPNestedProperty -Object $exoData -Path 'Data.MailboxAuditSummary.SampleMailboxAudit' -Default $null

    # The sampled mailboxes' own AuditEnabled flag is context, never evidence of
    # the switch. Microsoft (Manage mailbox auditing): while mailbox auditing on
    # by default is on, Get-Mailbox "always displays True" for AuditEnabled and
    # setting it False "is ignored"; while it is off, "no mailbox actions are
    # audited, even if mailbox auditing is enabled on a mailbox". So a True
    # sample never proves the switch is on, and a False sample is not a
    # per-mailbox shortfall. Reading the sample as the switch passed this
    # control when OrganizationConfig had not been read, and docked it Partial
    # for a flag Exchange does not act on.
    $sampleText = ''
    if ($sample) {
        $sampleAll   = Get-TPObjectField -Item $sample -Key 'AllEnabled' -Default $null
        $sampleCount = Get-TPObjectField -Item $sample -Key 'SampleCount' -Default 0
        if ($null -ne $sampleAll) {
            $sampleWord = if ([bool]$sampleAll) { 'all True' } else { 'mixed' }
            $sampleText = " Sampled mailboxes ($sampleCount): per-mailbox AuditEnabled = $sampleWord (informational; Microsoft documents that Exchange ignores this flag while the organization switch is on)."
        }
    }

    if ($orgDisabled -eq $true) {
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail 'Mailbox audit logging is DISABLED at the organization level. No mailbox activity will be logged.' `
            -CurrentValue 'AuditDisabled = $true' -RequiredValue 'AuditDisabled = $false' `
            -Remediation $control.Remediation
    } elseif ($null -eq $orgDisabled) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail "The organization-level mailbox auditing switch (Get-OrganizationConfig AuditDisabled) was not read; not assessed. A sampled mailbox's own AuditEnabled value is not evidence of it: Microsoft documents that it always displays True while the switch is on and that nothing is audited while the switch is off.$sampleText" `
            -CurrentValue 'OrganizationConfig.AuditDisabled not read' -RequiredValue 'AuditDisabled = $false'
    } elseif ($orgDisabled -eq $false) {
        # The expected state has two parts: the organization switch AND no mailbox in
        # the audit bypass list. The switch is verified above; the bypass half comes
        # from the inventory read (the same evidence EXO-6.3 scores), and each half
        # stays visible whatever the other says.
        $inv = Get-TPRawData -Key 'EXO-Inventory'
        $bypass = if ($inv -and (Get-TPObjectField -Item $inv -Key 'Success' -Default $false)) { Get-TPMailboxAuditBypassState -Inventory $inv } else { $null }
        $switchText = 'the organization-level mailbox auditing switch is on'
        if ($null -eq $bypass -or $bypass.Kind -notin @('Bypass', 'Clean')) {
            Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
                -Title $control.Title -FrameworkIds $citations `
                -Detail "Verified: $switchText. Not assessed: whether any mailbox is in the audit bypass list, because the bypass associations could not be read." `
                -CurrentValue 'Organization auditing on; bypass associations not read' `
                -RequiredValue 'Organization auditing enabled and no mailbox in the audit bypass list'
        } elseif ($bypass.Kind -eq 'Bypass') {
            Add-TPFinding -ControlId $controlId -State 'Partial' -Category $control.Category `
                -Title $control.Title -Severity 'Medium' -FrameworkIds $citations `
                -Detail "Verified: $switchText. Shortfall: $($bypass.Names.Count) account(s) are in the audit bypass list, so nothing they do in any mailbox is recorded.$($bypass.UnreadNote)" `
                -CurrentValue "Organization auditing on; $($bypass.Names.Count) account(s) in audit bypass" `
                -RequiredValue 'Organization auditing enabled and no mailbox in the audit bypass list' `
                -Remediation $control.Remediation
        } else {
            Add-TPFinding -ControlId $controlId -State 'Satisfied' -Category $control.Category `
                -Title $control.Title -Severity 'Informational' -FrameworkIds $citations `
                -Detail "Mailbox audit logging is enabled at the organization level and no account is in the audit bypass list.$sampleText"
        }
    } else {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail "The organization-level mailbox auditing switch was returned as '$orgDisabled', which is neither True nor False; not assessed."
    }
}

# ── EXO-1.2 SMTP Client Authentication Disabled ──────────────────────────────
function Test-TPControlEXOSmtpAuth {
    [CmdletBinding()] param()

    $controlId = 'EXO-1.2'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    $exoData = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exoData -or -not $exoData.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'EXO data not collected'
        return
    }

    # The org switch comes from Get-TransportConfig. $null means it was not
    # read — never "enabled" (a failed TransportConfig query scored Gap).
    $tenantDisabled = Get-TPNestedProperty -Object $exoData -Path 'Data.TransportConfig.SmtpClientAuthenticationDisabled' -Default $null
    if ($null -eq $tenantDisabled) {
        $tenantDisabled = Get-TPNestedProperty -Object $exoData -Path 'Data.SmtpAuthConfig.TenantDisabled' -Default $null
    }
    if ($null -eq $tenantDisabled) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'The organization SMTP AUTH setting (Get-TransportConfig SmtpClientAuthenticationDisabled) was not read; not assessed.'
        return
    }

    if ($tenantDisabled -ne $true) {
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail 'SMTP AUTH is enabled for the whole organization, so every mailbox that does not override it can submit mail over SMTP AUTH. It is a password-spray and spam-relay target, and wherever basic authentication is still accepted for it, sign-in bypasses MFA and Conditional Access. Microsoft''s published timeline (Exchange Team, January 2026): Basic authentication for SMTP AUTH stays available until the end of December 2026, is then disabled by default for existing tenants (administrators can re-enable it), and its final removal date is to be announced in the second half of 2027; OAuth client submission is unaffected.' `
            -CurrentValue 'SmtpClientAuthenticationDisabled = $false' `
            -RequiredValue 'Set-TransportConfig -SmtpClientAuthenticationDisabled $true' `
            -Remediation $control.Remediation
        return
    }

    # Disabled org-wide: exceptions come from the per-mailbox read here, or
    # from the inventory sweep when this one did not complete.
    $perMailbox = $null; $sample = @()
    if (Test-TPSectionCollected $exoData 'SmtpAuthConfig') {
        $sa = Get-TPObjectField -Item $exoData.Data -Key 'SmtpAuthConfig' -Default $null
        if ($sa) {
            $perMailbox = [int](Get-TPObjectField -Item $sa -Key 'PerMailboxEnabledCount' -Default 0)
            $sample = @(Get-TPObjectField -Item $sa -Key 'SampleEnabled' -Default @())
        }
    }
    if ($null -eq $perMailbox) {
        $inv = Get-TPRawData -Key 'EXO-Inventory'
        if ($inv -and $inv.Success -and (Test-TPSectionCollected $inv 'SmtpAuthEnabledPerUser')) {
            $list = @(Get-TPObjectField -Item $inv.Data -Key 'SmtpAuthEnabledPerUser' -Default @())
            $perMailbox = [int](Get-TPObjectField -Item $inv.Data -Key 'SmtpAuthEnabledPerUserCount' -Default $list.Count)
            $sample = @($list | Select-Object -First 5 | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'UPN' -Default '') })
        }
    }
    if ($null -eq $perMailbox) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'SMTP AUTH is disabled for the organization, but the per-mailbox overrides (Get-CASMailbox) were not read, so whether any mailbox re-enables it was not assessed.'
        return
    }
    if ($perMailbox -eq 0) {
        Add-TPFinding -ControlId $controlId -State 'Satisfied' -Category $control.Category `
            -Title $control.Title -Severity 'Informational' -FrameworkIds $citations `
            -Detail 'SMTP AUTH is disabled for the organization and no mailbox re-enables it.'
    } else {
        Add-TPFinding -ControlId $controlId -State 'Partial' -Category $control.Category `
            -Title $control.Title -Severity 'Medium' -FrameworkIds $citations `
            -Detail "SMTP AUTH is disabled for the organization, but $perMailbox mailbox(es) re-enable it$(if ($sample) { " (for example $($sample -join ', '))" })." `
            -CurrentValue "$perMailbox mailboxes with SMTP AUTH enabled" `
            -RequiredValue 'Zero per-mailbox SMTP AUTH exceptions' -Remediation $control.Remediation
    }
}

# ── EXO-1.3 External Auto-Forwarding Blocked ─────────────────────────────────
function Test-TPControlEXOAutoForward {
    [CmdletBinding()] param()

    $controlId = 'EXO-1.3'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    $exoData = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exoData -or -not $exoData.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'EXO data not collected'
        return
    }
    if (-not (Test-TPSectionCollected $exoData 'OutboundSpamPolicies') -or
        -not (Test-TPSectionCollected $exoData 'RemoteDomains')) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'Outbound spam policies or remote domains were not collected; external auto-forwarding not assessed.'
        return
    }

    $remotes = @(Get-TPObjectField -Item $exoData.Data -Key 'RemoteDomains' -Default @())
    $wildcardRemote = $remotes | Where-Object { (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $false) -eq $true } | Select-Object -First 1
    # The policies that apply to senders: a custom policy with an enabled
    # rule, an enabled preset, and the default. A custom "On" policy lets its
    # senders forward however the default is set.
    $inForce = @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $exoData.Data -Key 'OutboundSpamPolicies' -Default @()) `
        -Rules (Get-TPRuleList -Item $exoData.Data -Key 'OutboundSpamRules') `
        -RulePolicyKey 'HostedOutboundSpamFilterPolicy' -PresetKind 'EOP')
    if ($inForce.Count -eq 0 -or -not $wildcardRemote) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'No outbound spam policy or no default remote domain was found in the collected data; external auto-forwarding not assessed.'
        return
    }

    # Microsoft ("Control automatic external email forwarding"): Off blocks
    # inbox-rule AND admin mailbox forwarding. 'Automatic' is Off for most
    # organizations but can still mean On for ones that used it before 2021,
    # so it is not treated as a block — Microsoft recommends setting Off
    # explicitly. The default remote domain blocking forwarding stops
    # inbox-rule and user forwarding but NOT forwarding an admin sets on a
    # mailbox, so on its own it is part-way.
    $mode = { param($p) [string](Get-TPObjectField -Item $p -Key 'AutoForwardingMode' -Default '') }
    $blocks  = @($inForce | Where-Object { (& $mode $_) -eq 'Off' })
    $open    = @($inForce | Where-Object { (& $mode $_) -ne 'Off' })
    # AutoForwardEnabled is tri-state: only a value read as False blocks, and one
    # not read is unknown, never "allows forwarding" and never a block.
    $af = { param($r) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'AutoForwardEnabled' -Default $null) }
    $remoteAf      = & $af $wildcardRemote
    $remoteBlocked = $remoteAf -eq $false
    $remoteText    = if ($null -eq $remoteAf) { 'not read' } else { [string]$remoteAf }
    $namedAllow = @($remotes | Where-Object { (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $false) -ne $true -and
        (& $af $_) -ne $false } |
        ForEach-Object { [pscustomobject]@{ Name = [string](Get-TPObjectField -Item $_ -Key 'DomainName' -Default ''); Read = ($null -ne (& $af $_)) } })
    $desc = { param($l) (@($l) | ForEach-Object { "$([string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?')) ($(& $mode $_))" }) -join '; ' }
    $allowNames  = @($namedAllow | Where-Object { $_.Read } | ForEach-Object { $_.Name })
    $unreadNames = @($namedAllow | Where-Object { -not $_.Read } | ForEach-Object { $_.Name })
    $namedNote = if ($allowNames.Count) { " Remote domains that explicitly allow forwarding: $($allowNames -join ', ') — confirm each is intended." } else { '' }
    if ($unreadNames.Count) { $namedNote += " AutoForwardEnabled was not read for remote domain(s): $($unreadNames -join ', ')." }
    if ($null -eq $remoteAf) { $namedNote += ' AutoForwardEnabled was not read for the default remote domain (*), so whether it blocks forwarding is not established.' }
    $autoNote = if (@($open | Where-Object { (& $mode $_) -eq 'Automatic' }).Count) { ' Automatic (system-controlled) is Off for most organizations but can still allow forwarding in ones that used it before 2021; Microsoft recommends setting Off explicitly.' } else { '' }
    $required = 'AutoForwardingMode Off in every outbound spam policy in force'

    if ($open.Count -eq 0) {
        Add-TPFinding -ControlId $controlId -State 'Satisfied' -Category $control.Category `
            -Title $control.Title -Severity 'Informational' -FrameworkIds $citations `
            -Detail "Every outbound spam policy in force blocks automatic external forwarding (inbox rules and mailbox forwarding): $(& $desc $blocks).$namedNote" `
            -CurrentValue (& $desc $blocks)
    } elseif ($remoteBlocked -or $blocks.Count -gt 0) {
        $why = @()
        if ($blocks.Count) { $why += "blocked for senders under $(& $desc $blocks) but not for senders under $(& $desc $open)" }
        if ($remoteBlocked) { $why += 'the default remote domain blocks inbox-rule and user forwarding, but not forwarding an administrator sets on a mailbox' }
        Add-TPFinding -ControlId $controlId -State 'Partial' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail "External auto-forwarding is only partly blocked: $($why -join '; ').$autoNote$namedNote" `
            -CurrentValue "Not blocked by: $(& $desc $open); default remote domain AutoForwardEnabled = $remoteText" `
            -RequiredValue $required -Remediation $control.Remediation
    } else {
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail "External auto-forwarding is not blocked: no outbound spam policy in force is set to Off ($(& $desc $open))$(if ($null -eq $remoteAf) { '. Whether the default remote domain blocks it was not read (AutoForwardEnabled not returned); a remote-domain block would not stop forwarding an administrator sets on a mailbox in any case.' } else { ', and the default remote domain allows it. Users or compromised accounts can forward all email to external addresses.' })$autoNote" `
            -CurrentValue (& $desc $open) -RequiredValue $required -Remediation $control.Remediation
    }
}

# ── EXO-1.4 DKIM Signing Enabled ─────────────────────────────────────────────
function Test-TPControlEXODKIM {
    [CmdletBinding()] param()

    $controlId = 'EXO-1.4'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    $exoData = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exoData -or -not $exoData.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'EXO data not collected'
        return
    }
    if (-not (Test-TPSectionCollected $exoData 'DkimSigningConfigs')) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'DKIM signing configuration (Get-DkimSigningConfig) was not collected; not assessed.'
        return
    }

    $dkimConfigs = @(Get-TPObjectField -Item $exoData.Data -Key 'DkimSigningConfigs' -Default @() | Where-Object { $null -ne $_ })
    $cfgByDomain = @{}
    foreach ($c in $dkimConfigs) { $cfgByDomain[([string](Get-TPObjectField -Item $c -Key 'Domain' -Default '')).ToLowerInvariant()] = $c }

    # Every accepted domain should sign, relay domains included (CIS Microsoft
    # 365 Foundations v7.0.0 2.1.9 audits every accepted domain that is not
    # the initial or a coexistence domain). A domain with no DKIM
    # configuration at all is unsigned (Microsoft signs only the
    # onmicrosoft.com domain by default), so it is judged, not skipped.
    # Accepted domains unread: judge the configurations that exist.
    $domains = @()
    if (Test-TPSectionCollected $exoData 'AcceptedDomains') {
        $domains = @(@(Get-TPObjectField -Item $exoData.Data -Key 'AcceptedDomains' -Default @()) |
            ForEach-Object { ([string](Get-TPObjectField -Item $_ -Key 'DomainName' -Default '')).ToLowerInvariant() } |
            Where-Object { $_ -and $_ -notmatch '\.onmicrosoft\.com$' })
    }
    if ($domains.Count -eq 0) { $domains = @($cfgByDomain.Keys | Where-Object { $_ -and $_ -notmatch '\.onmicrosoft\.com$' }) }
    if ($domains.Count -eq 0) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'The tenant has no custom sending domain (only the onmicrosoft.com domain, which Microsoft signs by default), so there is no custom domain to sign.'
        return
    }

    $keyBits = { param($c)
        $sizes = @('Selector1KeySize','Selector2KeySize','KeySize') | ForEach-Object { Get-TPObjectField -Item $c -Key $_ -Default $null } |
            Where-Object { $null -ne $_ -and "$_" -match '^\d+$' } | ForEach-Object { [int]"$_" }
        if (@($sizes).Count) { ($sizes | Measure-Object -Maximum).Maximum } else { $null } }
    # Enabled is the switch; Status is whether Microsoft is signing. An enabled
    # configuration whose Status is not Valid (CNAME records missing, keys not
    # saved) signs nothing, and 2.1.9 fails it. A Status that was not read (a
    # results file from before the collector stored it) is not established.
    $status   = { param($d) [string](Get-TPObjectField -Item $cfgByDomain[$d] -Key 'Status' -Default '') }
    # Enabled is tri-state: only a value read as False is "not signing"; one not
    # returned is not read, neither signing nor unsigned, and is named.
    $enabled  = { param($d) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $cfgByDomain[$d] -Key 'Enabled' -Default $null) }
    $unsigned = @($domains | Where-Object { -not $cfgByDomain.ContainsKey($_) -or (& $enabled $_) -eq $false -or ((& $status $_) -and (& $status $_) -ne 'Valid') })
    $enabledUnread = @($domains | Where-Object { $_ -notin $unsigned -and $null -eq (& $enabled $_) })
    $signed   = @($domains | Where-Object { $_ -notin $unsigned -and $_ -notin $enabledUnread })
    $enabledNote = if ($enabledUnread.Count) { " The DKIM Enabled setting was not read for $($enabledUnread -join ', '); not judged." } else { '' }
    $statusUnread = @($signed | Where-Object { -not (& $status $_) })
    # Weak: no selector holds a 2048-bit key. One 1024-bit selector beside a
    # 2048-bit one is a rotation in progress, not a weakness.
    $weak     = @($signed | Where-Object { $b = & $keyBits $cfgByDomain[$_]; $null -ne $b -and $b -lt 2048 })

    $notSigning = @($unsigned | ForEach-Object { if ($cfgByDomain.ContainsKey($_) -and (& $status $_)) { "$_ (Status: $(& $status $_))" } else { $_ } })
    if ($unsigned.Count -eq 0 -and $weak.Count -eq 0 -and $enabledUnread.Count -gt 0) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail "Not assessed. No custom domain was found not signing, but the DKIM Enabled setting (Get-DkimSigningConfig) was not read for $($enabledUnread -join ', '), so whether they sign is not established.$(if ($statusUnread.Count) { " Whether Microsoft is signing (Status) was not recorded for $($statusUnread -join ', ')." }) Confirm with Get-DkimSigningConfig | Format-List Domain,Enabled,Status."
    } elseif ($unsigned.Count -eq 0 -and $weak.Count -eq 0 -and $statusUnread.Count -gt 0) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail "DKIM signing is enabled for every custom domain, but whether Microsoft is signing (Status) was not recorded for $($statusUnread -join ', '); not assessed."
    } elseif ($unsigned.Count -eq 0 -and $weak.Count -eq 0) {
        Add-TPFinding -ControlId $controlId -State 'Satisfied' -Category $control.Category `
            -Title $control.Title -Severity 'Informational' -FrameworkIds $citations `
            -Detail "DKIM signing is enabled and valid (Status: Valid) for every custom domain: $($signed -join ', ')."
    } elseif ($unsigned.Count -gt 0 -and $signed.Count -gt 0) {
        Add-TPFinding -ControlId $controlId -State 'Partial' -Category $control.Category `
            -Title $control.Title -Severity 'High' -FrameworkIds $citations `
            -Detail "DKIM signs $($signed.Count) domain(s) but not $($unsigned.Count): $($notSigning -join ', ').$enabledNote" `
            -CurrentValue "DKIM not signing: $($unsigned -join ', ')" -RequiredValue 'DKIM enabled for all domains' -Remediation $control.Remediation
    } elseif ($unsigned.Count -eq 0) {
        Add-TPFinding -ControlId $controlId -State 'Partial' -Category $control.Category `
            -Title $control.Title -Severity 'Medium' -FrameworkIds $citations `
            -Detail "DKIM is enabled, but $($weak.Count) domain(s) have no 2048-bit key: $($weak -join ', '). Rotate-DkimSigningConfig -KeySize 2048 upgrades them.$enabledNote" `
            -CurrentValue 'Key size < 2048 bits' -RequiredValue '2048-bit DKIM keys' -Remediation $control.Remediation
    } else {
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail "DKIM is not signing for any custom domain$(if ($enabledUnread.Count) { ' whose Enabled setting was read' }): $($notSigning -join ', ').$enabledNote" `
            -CurrentValue 'DKIM not signing any custom domain' -RequiredValue 'DKIM enabled for all domains' `
            -Remediation $control.Remediation
    }
}

# ── EXO-1.5 Anti-Phishing Impersonation Protection ───────────────────────────
function Test-TPControlEXOAntiPhish {
    [CmdletBinding()] param()

    $controlId = 'EXO-1.5'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    # Impersonation protection is a Defender for Office 365 feature, and the
    # policies in force (with their rules and presets) come from the Defender
    # collector. Judging only the default policy reported its settings for
    # recipients a preset or custom policy actually governs.
    $def = Get-TPRawData -Key 'Defender-Policies'
    if (-not $def -or -not $def.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations -Detail 'Defender data not collected'
        return
    }
    $ap = Get-TPObjectField -Item $def.Data -Key 'AntiPhishing' -Default $null
    if (-not $ap -or -not (Get-TPObjectField -Item $ap -Key 'Available' -Default $false)) {
        Add-TPDefenderUnavailableFinding -ControlId 'EXO-1.5' -Control $control -FrameworkIds $citations -Section $ap -Feature 'Anti-phishing impersonation protection'
        return
    }
    # Impersonation protection is a Defender for Office 365 setting: the preset that governs it is the one
    # whose ATP protection-policy rule is on, which may cover other recipients than its EOP rule
    # (Learn, "Preset security policies in EOP and Microsoft Defender for Office 365").
    $inForce = Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $ap -Key 'Policies' -Default @()) `
        -Rules (Get-TPRuleList -Item $ap -Key 'Rules') -RulePolicyKey 'AntiPhishPolicy' -PresetKind 'ATP'
    $f = { param($p, $k) Get-TPObjectField -Item $p -Key $k -Default $null }
    $pass = { param($p)
        (& $f $p 'EnableOrganizationDomainsProtection') -eq $true -and [string](& $f $p 'TargetedDomainProtectionAction') -notin @('','NoAction') -and
        (& $f $p 'EnableMailboxIntelligence') -eq $true -and (& $f $p 'EnableMailboxIntelligenceProtection') -eq $true -and
        [string](& $f $p 'MailboxIntelligenceProtectionAction') -notin @('','NoAction') }
    $value = { param($p)
        $miss = @()
        if ((& $f $p 'EnableOrganizationDomainsProtection') -ne $true) { $miss += 'org-domain protection off' }
        elseif ([string](& $f $p 'TargetedDomainProtectionAction') -in @('','NoAction')) { $miss += 'domain impersonation action NoAction' }
        if ((& $f $p 'EnableMailboxIntelligence') -ne $true) { $miss += 'mailbox intelligence off' }
        elseif ((& $f $p 'EnableMailboxIntelligenceProtection') -ne $true) { $miss += 'intelligence-based protection off' }
        elseif ([string](& $f $p 'MailboxIntelligenceProtectionAction') -in @('','NoAction')) { $miss += 'intelligence action NoAction' }
        if ($miss.Count) { $miss -join ', ' } else { 'domain and mailbox-intelligence impersonation protection acting' } }
    $all = @($inForce | Where-Object { $null -ne $_ })
    if ($all.Count -eq 0) {
        Add-TPFinding -ControlId 'EXO-1.5' -State 'NotApplicable' -Category $control.Category -Title $control.Title -FrameworkIds $citations -Detail 'No anti-phishing policy applies to any recipient; not assessed.'
        return
    }
    $pn = { param($l) (@($l) | ForEach-Object { [string](& $f $_ 'Name') }) -join ', ' }
    $verified = @(); $short = @(); $unknown = @()
    $good = @($all | Where-Object { & $pass $_ }); $bad = @($all | Where-Object { -not (& $pass $_) })
    if ($bad.Count -eq 0) { $verified += "Impersonation of your own (accepted) domains and of each user's usual contacts is detected and acted on in every anti-phishing policy in force ($(& $pn $all))." }
    else {
        if ($good.Count) { $verified += "Domain and contact impersonation protection is acting in: $(& $pn $good)." }
        $short += "Domain or contact impersonation protection falls short in: $((@($bad) | ForEach-Object { "$([string](& $f $_ 'Name')) ($(& $value $_))" }) -join '; ')."
    }

    # Priority users: targeted user protection, with the approved users listed and an action.
    $wanted = @((Get-TPStandards).PriorityUsers | ForEach-Object { $_.ToLowerInvariant() })
    if ($wanted.Count -eq 0) {
        $unknown += 'whether the approved priority users are protected, because none are approved (Config/tp-standards.json PriorityUsers is empty).'
    } else {
        $gaps = @()
        foreach ($pol in $all) {
            $targets = @(@(& $f $pol 'TargetedUsersToProtect') | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
            $missing = @($wanted | Where-Object { $u = $_; -not (@($targets | Where-Object { $_ -eq $u -or $_ -like "*;$u" -or $_ -like "*<$u>*" }).Count) })
            $enabled = (& $f $pol 'EnableTargetedUserProtection') -eq $true
            $act     = [string](& $f $pol 'TargetedUserProtectionAction') -notin @('','NoAction')
            $why = @()
            if (-not $enabled) { $why += 'user impersonation protection off' }
            elseif (-not $act) { $why += 'user impersonation action NoAction' }
            if ($missing.Count) { $why += "priority user(s) not listed: $($missing -join ', ')" }
            if ($why.Count) { $gaps += "$([string](& $f $pol 'Name')) ($($why -join '; '))" }
        }
        if ($gaps.Count -eq 0) { $verified += "All $($wanted.Count) approved priority user(s) are protected with an action in every anti-phishing policy in force." }
        else { $short += "Priority-user protection falls short in: $($gaps -join '; ')." }
    }
    Add-TPExpectedStateFinding -ControlId 'EXO-1.5' -Control $control -FrameworkIds $citations -Verified $verified -Shortfalls $short -NotEstablished $unknown `
        -RequiredValue 'Organization-domain and mailbox-intelligence protection acting, plus the approved priority users protected, in every anti-phishing policy in force'
}

# ── EXO-1.6 Modern Auth (OAuth2) Enabled ─────────────────────────────────────
function Test-TPControlEXOModernAuth {
    [CmdletBinding()] param()

    $controlId = 'EXO-1.6'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    $exoData = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exoData -or -not $exoData.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'EXO data not collected'
        return
    }

    $modernAuth = Get-TPNestedProperty -Object $exoData -Path 'Data.OrganizationConfig.OAuth2ClientProfileEnabled' -Default $null

    if ($modernAuth -eq $true) {
        # Two components: modern authentication on (verified above) and PASSWORD
        # ("Basic") authentication not available to legacy protocols. SMTP AUTH being
        # enabled does not by itself mean passwords are accepted: SMTP AUTH also
        # carries OAuth. So the second component is judged from what governs
        # passwords: the SMTP AUTH switch AND its per-mailbox overrides (a mailbox
        # setting can re-enable SMTP AUTH beside an organization-level disable) and
        # the tenant's legacy-authentication block (Security Defaults or a
        # Conditional Access policy blocking 'Other clients'). Missing evidence
        # stays unknown.
        $oauthText = 'modern authentication (OAuth2) is enabled for Exchange Online'
        $smtpOrgDisabled = Get-TPNestedProperty -Object $exoData -Path 'Data.TransportConfig.SmtpClientAuthenticationDisabled' -Default $null
        if ($null -eq $smtpOrgDisabled) { $smtpOrgDisabled = Get-TPNestedProperty -Object $exoData -Path 'Data.SmtpAuthConfig.TenantDisabled' -Default $null }
        $overrides = $null; $overrideSample = @()
        if (Test-TPSectionCollected $exoData 'SmtpAuthConfig') {
            $sa = Get-TPObjectField -Item $exoData.Data -Key 'SmtpAuthConfig' -Default $null
            if ($sa) {
                $overrides = [int](Get-TPObjectField -Item $sa -Key 'PerMailboxEnabledCount' -Default 0)
                $overrideSample = @(Get-TPObjectField -Item $sa -Key 'SampleEnabled' -Default @())
            }
        }
        $legacyBlock = Get-TPLegacyAuthBlockState

        $smtpPath = if ($smtpOrgDisabled -eq $true -and $overrides -eq 0) { 'Closed' }
                    elseif ($smtpOrgDisabled -eq $false -or ($null -ne $overrides -and $overrides -gt 0)) { 'Available' }
                    else { 'Unknown' }
        $smtpText = switch ($smtpPath) {
            'Closed'    { 'SMTP AUTH is disabled for the organization and no mailbox overrides it' }
            'Available' {
                if ($smtpOrgDisabled -eq $false) { 'SMTP AUTH is enabled for the organization (it carries OAuth as well as passwords; Microsoft disables Basic authentication for SMTP AUTH by default only from the end of December 2026)' }
                else { "SMTP AUTH is disabled for the organization but $overrides mailbox(es) override it$(if ($overrideSample.Count -gt 0) { ' (for example ' + (($overrideSample | Select-Object -First 3) -join ', ') + ')' })" }
            }
            default     { if ($smtpOrgDisabled -eq $true) { 'SMTP AUTH is disabled for the organization but the per-mailbox overrides were not read' } else { 'the SMTP AUTH setting was not read' } }
        }
        $reqText = 'Modern authentication enabled and password authentication not available to legacy protocols'

        if ($legacyBlock.Kind -eq 'Blocked') {
            Add-TPFinding -ControlId $controlId -State 'Satisfied' -Category $control.Category `
                -Title $control.Title -Severity 'Informational' -FrameworkIds $citations `
                -Detail "Modern authentication (OAuth2) is enabled for Exchange Online, and password authentication to legacy protocols is blocked: $($legacyBlock.Detail). ($smtpText; with the block in place that does not allow passwords.)"
        } elseif ($smtpPath -eq 'Closed') {
            Add-TPFinding -ControlId $controlId -State 'Satisfied' -Category $control.Category `
                -Title $control.Title -Severity 'Informational' -FrameworkIds $citations `
                -Detail "Modern authentication (OAuth2) is enabled for Exchange Online and $smtpText, so SMTP cannot be used with a password."
        } elseif ($smtpPath -eq 'Available' -and $legacyBlock.Kind -in @('NotBlocked', 'PartlyBlocked')) {
            Add-TPFinding -ControlId $controlId -State 'Partial' -Category $control.Category `
                -Title $control.Title -Severity 'Medium' -FrameworkIds $citations `
                -Detail "Verified: $oauthText. Shortfall: $smtpText, and $($legacyBlock.Detail); no setting this assessment reads stops a password being offered to SMTP AUTH. Not established: whether a password is actually accepted, because Exchange authentication policies (which can disable basic authentication for SMTP) are not read; this is an exposure, not a confirmed acceptance." `
                -CurrentValue "OAuth2 enabled; $smtpText; $($legacyBlock.Detail); Exchange authentication policies not read" `
                -RequiredValue $reqText `
                -Remediation $control.Remediation
        } else {
            Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
                -Title $control.Title -FrameworkIds $citations `
                -Detail "Verified: $oauthText. Not assessed: whether password authentication is available to legacy protocols. $($smtpText.Substring(0,1).ToUpperInvariant() + $smtpText.Substring(1)), and $($legacyBlock.Detail)." `
                -CurrentValue "OAuth2 enabled; password availability not established" `
                -RequiredValue $reqText
        }
    } elseif ($modernAuth -eq $false) {
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail 'Modern authentication is DISABLED. This forces clients to use basic authentication, bypassing MFA.' `
            -CurrentValue 'OAuth2ClientProfileEnabled = $false' `
            -RequiredValue 'Set-OrganizationConfig -OAuth2ClientProfileEnabled $true' `
            -Remediation $control.Remediation
    } else {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'Modern auth state could not be determined'
    }
}

# ── EXO-1.7 Honor DMARC Policy (Anti-phish) ──────────────────────────────────
function Test-TPControlEXOHonorDMARC {
    [CmdletBinding()] param()

    $controlId = 'EXO-1.7'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    $def = Get-TPRawData -Key 'Defender-Policies'
    if (-not $def -or -not $def.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations -Detail 'Defender data not collected'
        return
    }
    $ap = Get-TPObjectField -Item $def.Data -Key 'AntiPhishing' -Default $null
    if (-not $ap -or -not (Get-TPObjectField -Item $ap -Key 'Available' -Default $false)) {
        $why = [string](Get-TPObjectField -Item $ap -Key 'Error' -Default '')
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail "Anti-phishing policies were not collected$(if ($why) { " ($why)" }); not assessed."
        return
    }
    $inForce = Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $ap -Key 'Policies' -Default @()) `
        -Rules (Get-TPRuleList -Item $ap -Key 'Rules') -RulePolicyKey 'AntiPhishPolicy' -PresetKind 'EOP'
    # HonorDmarcPolicy is tri-state. A policy whose value was not read counts
    # toward neither a pass nor a fail: it is named, and with no policy read as
    # False the control is not assessed.
    $dmarc      = { param($p) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $p -Key 'HonorDmarcPolicy' -Default $null) }
    $all        = @($inForce | Where-Object { $null -ne $_ })
    $dmarcRead  = @($all | Where-Object { $null -ne (& $dmarc $_) })
    $dmarcNames = @($all | Where-Object { $null -eq (& $dmarc $_) } | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?') })
    if ($dmarcNames.Count -gt 0 -and @($dmarcRead | Where-Object { (& $dmarc $_) -eq $false }).Count -eq 0) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -CurrentValue "HonorDmarcPolicy not read for $($dmarcNames.Count) policy(ies) in force" `
            -Detail "Not assessed. No anti-phishing policy in force was read with HonorDmarcPolicy = False, but HonorDmarcPolicy was not read for $($dmarcNames -join ', '). Confirm with Get-AntiPhishPolicy | Format-List Name,HonorDmarcPolicy." `
            -RequiredValue 'HonorDmarcPolicy = $true in every anti-phishing policy in force'
        return
    }
    $dmarcNote = if ($dmarcNames.Count) { " HonorDmarcPolicy was not read for $($dmarcNames -join ', '); not counted." } else { '' }
    Add-TPPolicySetFinding -ControlId 'EXO-1.7' -Control $control -FrameworkIds $citations -Policies $dmarcRead `
        -Pass { param($p) (& $dmarc $p) -eq $true } `
        -Value { param($p) "HonorDmarcPolicy = $(& $dmarc $p)" } `
        -PassDetail 'Inbound mail failing DMARC is handled as the sending domain''s p=quarantine / p=reject policy asks.' `
        -FailDetail "Where DMARC is not honored, mail failing a sender's p=reject policy can still be delivered.$dmarcNote" `
        -RequiredValue 'HonorDmarcPolicy = $true in every anti-phishing policy in force'
}

# " N of the M existing mailboxes have it on." when the per-mailbox read
# ran; empty otherwise, never a guess.
function Get-TPProtocolExistingNote {
    [CmdletBinding()]
    param($ExoData, [string] $CountKey, [string] $Protocol)
    if (-not (Test-TPSectionCollected $ExoData 'CASMailboxProtocols')) { return '' }
    $prot = Get-TPObjectField -Item $ExoData.Data -Key 'CASMailboxProtocols' -Default $null
    $on   = Get-TPObjectField -Item $prot -Key $CountKey -Default $null
    if ($null -eq $on) { return '' }
    return " $([int]$on) of the $([int](Get-TPObjectField -Item $prot -Key 'Total' -Default 0)) existing mailboxes have $Protocol on."
}

# ── EXO-2.3 POP3 Access Disabled ─────────────────────────────────────────────
function Test-TPControlEXOPop3 {
    [CmdletBinding()] param()

    $controlId = 'EXO-2.3'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    $exoData = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exoData -or -not $exoData.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'EXO data not collected'
        return
    }
    $plans = @($exoData.Data['CASMailboxPlans'] ?? @())
    if ($plans.Count -eq 0) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'CAS mailbox plan data not collected (Get-CASMailboxPlan needs EXO admin rights) — POP3 state not assessed.'
        return
    }
    $popOn = @($plans | Where-Object { (Get-TPObjectField -Item $_ -Key 'PopEnabled') -eq $true })
    if ($popOn.Count -gt 0) {
        $names = @($popOn | ForEach-Object { Get-TPObjectField -Item $_ -Key 'Name' })
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail "POP3 is enabled on $($popOn.Count) of $($plans.Count) CAS mailbox plan(s), so every new mailbox gets it.$(Get-TPProtocolExistingNote -ExoData $exoData -CountKey 'PopEnabledCount' -Protocol 'POP3') Exchange Online stopped accepting basic authentication for POP3 in October 2022, so it now signs in with OAuth; what remains is a mail-download channel most organizations never use, through which any app a user authorizes can copy the whole mailbox. Turn it off where it is not needed." `
            -CurrentValue "POP3 enabled on: $($names -join ', ')" `
            -RequiredValue 'POP3 disabled on all mailbox plans and mailboxes' `
            -Remediation $control.Remediation
        return
    }
    # The plans set the default for NEW mailboxes only. Existing mailboxes
    # keep whatever they had, so the plans alone cannot say POP3 is off.
    $prot = if (Test-TPSectionCollected $exoData 'CASMailboxProtocols') { Get-TPObjectField -Item $exoData.Data -Key 'CASMailboxProtocols' -Default $null } else { $null }
    $onCount = Get-TPObjectField -Item $prot -Key 'PopEnabledCount' -Default $null
    if ($null -eq $onCount) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category -Title $control.Title -FrameworkIds $citations `
            -Detail "POP3 is off in every CAS mailbox plan (the default for new mailboxes), but existing mailboxes (Get-CASMailbox) were not read, so whether any still has POP3 on was not assessed."
    } elseif ([int]$onCount -eq 0) {
        Add-TPFinding -ControlId $controlId -State 'Satisfied' -Category $control.Category `
            -Title $control.Title -Severity 'Informational' -FrameworkIds $citations `
            -Detail "POP3 is off in all $($plans.Count) CAS mailbox plan(s) and on none of the $([int](Get-TPObjectField -Item $prot -Key 'Total' -Default 0)) existing mailboxes." `
            -CurrentValue 'POP3 disabled on all mailbox plans and mailboxes'
    } else {
        $sample = @(Get-TPObjectField -Item $prot -Key 'PopSample' -Default @())
        Add-TPFinding -ControlId $controlId -State 'Partial' -Category $control.Category `
            -Title $control.Title -Severity 'Medium' -FrameworkIds $citations `
            -Detail "POP3 is off for new mailboxes (every CAS mailbox plan), but $onCount existing mailbox(es) still have it on." `
            -CurrentValue "$onCount mailbox(es) with POP3 enabled" -RequiredValue 'POP3 disabled on all mailbox plans and mailboxes' `
            -Remediation "$($control.Remediation) Existing mailboxes: Get-CASMailbox -ResultSize Unlimited | Where-Object PopEnabled | Set-CASMailbox -PopEnabled `$false" `
            -AffectedObjects $sample
    }
}

# ── EXO-2.4 IMAP Access Disabled ─────────────────────────────────────────────
function Test-TPControlEXOImap {
    [CmdletBinding()] param()

    $controlId = 'EXO-2.4'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    $exoData = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exoData -or -not $exoData.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'EXO data not collected'
        return
    }
    $plans = @($exoData.Data['CASMailboxPlans'] ?? @())
    if ($plans.Count -eq 0) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'CAS mailbox plan data not collected (Get-CASMailboxPlan needs EXO admin rights) — IMAP4 state not assessed.'
        return
    }
    $imapOn = @($plans | Where-Object { (Get-TPObjectField -Item $_ -Key 'ImapEnabled') -eq $true })
    if ($imapOn.Count -gt 0) {
        $names = @($imapOn | ForEach-Object { Get-TPObjectField -Item $_ -Key 'Name' })
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail "IMAP4 is enabled on $($imapOn.Count) of $($plans.Count) CAS mailbox plan(s), so every new mailbox gets it.$(Get-TPProtocolExistingNote -ExoData $exoData -CountKey 'ImapEnabledCount' -Protocol 'IMAP4') Exchange Online stopped accepting basic authentication for IMAP4 in October 2022, so it now signs in with OAuth; what remains is a mail-download channel most organizations never use, through which any app a user authorizes can copy the whole mailbox. Turn it off where it is not needed." `
            -CurrentValue "IMAP4 enabled on: $($names -join ', ')" `
            -RequiredValue 'IMAP4 disabled on all mailbox plans and mailboxes' `
            -Remediation $control.Remediation
        return
    }
    # The plans set the default for NEW mailboxes only. Existing mailboxes
    # keep whatever they had, so the plans alone cannot say IMAP4 is off.
    $prot = if (Test-TPSectionCollected $exoData 'CASMailboxProtocols') { Get-TPObjectField -Item $exoData.Data -Key 'CASMailboxProtocols' -Default $null } else { $null }
    $onCount = Get-TPObjectField -Item $prot -Key 'ImapEnabledCount' -Default $null
    if ($null -eq $onCount) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category -Title $control.Title -FrameworkIds $citations `
            -Detail "IMAP4 is off in every CAS mailbox plan (the default for new mailboxes), but existing mailboxes (Get-CASMailbox) were not read, so whether any still has IMAP4 on was not assessed."
    } elseif ([int]$onCount -eq 0) {
        Add-TPFinding -ControlId $controlId -State 'Satisfied' -Category $control.Category `
            -Title $control.Title -Severity 'Informational' -FrameworkIds $citations `
            -Detail "IMAP4 is off in all $($plans.Count) CAS mailbox plan(s) and on none of the $([int](Get-TPObjectField -Item $prot -Key 'Total' -Default 0)) existing mailboxes." `
            -CurrentValue 'IMAP4 disabled on all mailbox plans and mailboxes'
    } else {
        $sample = @(Get-TPObjectField -Item $prot -Key 'ImapSample' -Default @())
        Add-TPFinding -ControlId $controlId -State 'Partial' -Category $control.Category `
            -Title $control.Title -Severity 'Medium' -FrameworkIds $citations `
            -Detail "IMAP4 is off for new mailboxes (every CAS mailbox plan), but $onCount existing mailbox(es) still have it on." `
            -CurrentValue "$onCount mailbox(es) with IMAP4 enabled" -RequiredValue 'IMAP4 disabled on all mailbox plans and mailboxes' `
            -Remediation "$($control.Remediation) Existing mailboxes: Get-CASMailbox -ResultSize Unlimited | Where-Object ImapEnabled | Set-CASMailbox -ImapEnabled `$false" `
            -AffectedObjects $sample
    }
}

# ── EXO-2.5 Customer Lockbox Enabled ─────────────────────────────────────────
function Test-TPControlEXOCustomerLockbox {
    [CmdletBinding()] param()

    $controlId = 'EXO-2.5'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    $exoData = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exoData -or -not $exoData.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'EXO data not collected'
        return
    }

    # Customer Lockbox state is in org config — pull it from the collector
    # output. Prior versions referenced $orgConfig without ever assigning it
    # (lost in PR conflict resolution) — under StrictMode this silently
    # killed the evaluator via the loader's try/catch.
    $orgConfig = $exoData.Data['OrganizationConfig']
    if (-not $orgConfig) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'Organization config not collected'
        return
    }

    # CustomerLockBoxEnabled may not be present if E5 not licensed; an absent
    # field reads as $null (the hashtable from a live run and the object from a
    # replayed results file alike).
    $lockboxEnabled = Get-TPObjectField -Item $orgConfig -Key 'CustomerLockBoxEnabled' -Default $null
    if ($lockboxEnabled -eq $true) {
        Add-TPFinding -ControlId $controlId -State 'Satisfied' -Category $control.Category `
            -Title $control.Title -Severity 'Informational' -FrameworkIds $citations `
            -Detail 'Customer Lockbox is enabled. Microsoft support requires explicit admin approval to access tenant data.'
    } elseif ($lockboxEnabled -eq $false) {
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail 'Customer Lockbox is disabled. Microsoft support can access tenant data during support cases without approval.' `
            -CurrentValue 'CustomerLockBoxEnabled = $false' -RequiredValue 'CustomerLockBoxEnabled = $true' `
            -Remediation $control.Remediation
    } else {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'CustomerLockBoxEnabled was not returned by Get-OrganizationConfig; not assessed.'
    }
}

# ── EXO-2.6 Shared Mailboxes Block Direct Sign-In ────────────────────────────
function Test-TPControlEXOSharedMailbox {
    [CmdletBinding()] param()

    $controlId = 'EXO-2.6'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    # v4.13.0: implemented for real. This was previously a manual-review
    # placeholder because the check needs EXO shared mailboxes joined against
    # AAD AccountEnabled — but
    # Invoke-TPCollectEXOInventory already performs exactly that join and
    # publishes the result as SharedMailboxSignIn, tagging each hit with the
    # evidence it rests on:
    #   Source = 'AAD-Users'    confirmed enabled via Graph accountEnabled
    #   Source = 'LicenseProxy' inferred from a license/reconciliation signal
    #                           because AAD user data was unavailable
    # Those are not the same claim, so they do not produce the same verdict.
    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail 'EXO inventory not collected'
        return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $inv 'AllSharedMailboxes')) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category -Title $control.Title -FrameworkIds $citations -Detail 'AllSharedMailboxes was not collected; not assessed.'
        return
    }

    $allShared = @($inv.Data['AllSharedMailboxes'] ?? @())
    # The section status is authoritative whatever the list holds: on a live
    # tenant the enumeration succeeded, the sign-in loop threw, SectionStatus
    # read Failed, and the empty sign-in list was scored as "none enabled".
    if (-not (Test-TPInventorySectionCollected -Inventory $inv -Section 'SharedMailboxes')) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title `
            -FrameworkIds $citations `
            -Detail "Shared mailbox sign-in state was not collected (the collector's SharedMailboxes section did not complete; see Exceptions) — not assessed.$(if ($allShared.Count -gt 0) { " $($allShared.Count) shared mailbox(es) were enumerated." })"
        return
    }

    if ($allShared.Count -eq 0) {
        Add-TPFinding -ControlId $controlId -State 'Satisfied' -Category $control.Category `
            -Title $control.Title -Severity 'Informational' -FrameworkIds $citations `
            -Detail 'No shared mailboxes exist in this tenant, so none can be signed into directly.'
        return
    }

    $risky     = @($inv.Data['SharedMailboxSignIn'] ?? @())
    $confirmed = @($risky | Where-Object { $_.Source -eq 'AAD-Users' })
    $probable  = @($risky | Where-Object { $_.Source -ne 'AAD-Users' })
    # Mailboxes whose sign-in state was not read from Entra. Absent from results written before
    # the collector recorded it, and then which mailboxes were confirmed cannot be told.
    # Presence is read from the key itself: Get-TPObjectField returns an empty list as $null,
    # and an empty list here is the passing answer.
    $unconfirmedKnown = Test-TPFieldPresent -Item $inv.Data -Key 'SharedMailboxUnconfirmed'
    $unconfirmed = @(@(Get-TPObjectField -Item $inv.Data -Key 'SharedMailboxUnconfirmed' -Default @()) | Where-Object { $null -ne $_ })

    $affected = @($risky | ForEach-Object {
        [ordered]@{
            DisplayName = [string]$_.DisplayName
            UPN         = [string]$_.UPN
            SignInState = [string]$_.SignInState
            Evidence    = if ($_.Source -eq 'AAD-Users') { 'Confirmed via Entra accountEnabled' }
                          else { 'Inferred from license state — AAD user data unavailable' }
        }
    })

    if ($confirmed.Count -gt 0) {
        $unreadNote = if ($unconfirmed.Count -gt 0) { " A further $($unconfirmed.Count) shared mailbox(es) could not be checked against Entra." } else { '' }
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail "$($confirmed.Count) of $($allShared.Count) shared mailbox(es) have direct sign-in enabled. A shared mailbox is accessed by delegation, so an enabled sign-in is an account with a password that no one owns, no one monitors, and that is typically excluded from MFA — a standing foothold for password spray.$unreadNote" `
            -CurrentValue "$($confirmed.Count) shared mailbox(es) with sign-in enabled" `
            -RequiredValue 'All shared mailbox accounts disabled (BlockCredential) — access via delegation only' `
            -Remediation $control.Remediation -AffectedObjects $affected
        return
    }
    # The license heuristic is not a reading of the sign-in state: a flagged mailbox may be
    # blocked and an unflagged one may be enabled. Without Entra's accountEnabled for every
    # shared mailbox the control is not assessed, never a verdict.
    if (-not $unconfirmedKnown -or $unconfirmed.Count -gt 0) {
        $why = if (-not $unconfirmedKnown) {
            'this result does not record which shared mailboxes were checked against Entra (accountEnabled in AAD-Users), so whether each one is blocked is not established'
        } else {
            "$($unconfirmed.Count) of $($allShared.Count) shared mailbox(es) could not be checked against Entra accountEnabled (AAD-Users data unavailable or the account not found there): $(@($unconfirmed | Select-Object -First 5 | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'UPN' -Default '?') }) -join ', ')$(if ($unconfirmed.Count -gt 5) { " and $($unconfirmed.Count - 5) more" })"
        }
        $heur = if ($probable.Count -gt 0) { " A license or reconciliation flag suggests an active account on $($probable.Count) of them; verify those first." } else { '' }
        $ao = @($affected) + @($unconfirmed | ForEach-Object {
            [ordered]@{ DisplayName = [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default ''); UPN = [string](Get-TPObjectField -Item $_ -Key 'UPN' -Default ''); SignInState = 'NotRead'; Evidence = [string](Get-TPObjectField -Item $_ -Key 'Reason' -Default '') }
        })
        $p = @{ ControlId = $controlId; State = 'NotApplicable'; Category = $control.Category; Title = $control.Title; FrameworkIds = $citations
            Detail = "Shared mailbox sign-in state was not established: $why. No shared mailbox was confirmed with sign-in enabled.$heur Not assessed." }
        if ($ao.Count) { $p.AffectedObjects = @($ao) }
        Add-TPFinding @p
        return
    }
    Add-TPFinding -ControlId $controlId -State 'Satisfied' -Category $control.Category `
        -Title $control.Title -Severity 'Informational' -FrameworkIds $citations `
        -Detail "$($allShared.Count) shared mailbox(es) found — Entra accountEnabled was read for every one and none have direct sign-in enabled. Access is by delegation only, as intended."
}

function Test-TPControlEXOConnectionFilter {
    [CmdletBinding()] param()
    $cid = 'EXO-3.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $cf = Get-TPRawData -Key 'EXO-ConnectionFilter'
    if (-not $cf -or -not $cf.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Connection filter data not collected'; return
    }
    $defaultCF = @(@(Get-TPObjectField -Item $cf.Data -Key 'ConnectionFilter' -Default @()) |
        Where-Object { (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $false) -eq $true }) | Select-Object -First 1
    if (-not $defaultCF) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'No default connection filter found'; return }
    $safeListRaw = Get-TPObjectField -Item $defaultCF -Key 'EnableSafeList' -Default $null
    if ($null -eq $safeListRaw) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EnableSafeList was not collected on the default connection filter; not assessed.'; return }
    $safeListEnabled = [bool]$safeListRaw
    if (-not $safeListEnabled) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'Microsoft safe list bypass is disabled on connection filter.'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Safe list bypass is enabled — Microsoft-maintained IP list bypasses spam filtering entirely. Third-party senders on that list skip all EOP filtering.' -CurrentValue 'EnableSafeList = $true' -RequiredValue 'Set-HostedConnectionFilterPolicy -EnableSafeList $false' -Remediation $ctrl.Remediation
    }
}

# ── EXO-3.2 Outbound Spam User Sending Limits ────────────────────────────────
function Test-TPControlEXOOutboundLimits {
    [CmdletBinding()] param()
    $cid = 'EXO-3.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO data not collected'; return
    }
    if (-not (Test-TPSectionCollected $exo 'OutboundSpamPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Outbound spam policies were not collected; not assessed.'; return
    }
    $inForce = @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $exo.Data -Key 'OutboundSpamPolicies' -Default @()) `
        -Rules (Get-TPRuleList -Item $exo.Data -Key 'OutboundSpamRules') `
        -RulePolicyKey 'HostedOutboundSpamFilterPolicy' -PresetKind 'EOP')
    if ($inForce.Count -eq 0) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'No outbound spam policy found'; return }

    # The verdict is the sending limits Microsoft recommends for every outbound spam policy
    # (Recommended settings for EOP and Microsoft Defender for Office 365, Outbound spam policy
    # settings, Standard column; the Strict values are lower and pass): external recipients
    # 500 per hour, internal 1000 per hour, 1000 per day, and ActionWhenThresholdReached
    # BlockUser. 0 is Exchange's "use the service default" (the shipped value), so it is not a
    # configured limit. Outbound spam policies are not part of the preset security policies, so
    # each policy in force is judged. A value not returned is not assessed, never a pass.
    $limits = @(
        @{ Key = 'RecipientLimitExternalPerHour'; Max = 500;  Label = 'external recipients per hour' }
        @{ Key = 'RecipientLimitInternalPerHour'; Max = 1000; Label = 'internal recipients per hour' }
        @{ Key = 'RecipientLimitPerDay';          Max = 1000; Label = 'recipients per day' }
    )
    $verified = @(); $short = @(); $unknown = @(); $affected = @()
    foreach ($pol in $inForce) {
        $pn = [string](Get-TPObjectField -Item $pol -Key 'Name' -Default '?')
        $polShort = @()
        foreach ($l in $limits) {
            $raw = Get-TPObjectField -Item $pol -Key $l.Key -Default $null; $n = 0
            if ($null -eq $raw -or -not [int]::TryParse([string]$raw, [System.Globalization.NumberStyles]::Integer, [cultureinfo]::InvariantCulture, [ref]$n)) {
                $unknown += "$pn`: $($l.Key) was not returned."
            } elseif ($n -le 0) {
                $polShort += "$($l.Key) = $n (the service default, no limit of this policy's own; $($l.Max) or lower recommended)"
            } elseif ($n -gt $l.Max) {
                $polShort += "$($l.Key) = $n (above the recommended $($l.Max) $($l.Label))"
            } else {
                $verified += "$pn`: $($l.Key) = $n."
            }
        }
        $act = [string](Get-TPObjectField -Item $pol -Key 'ActionWhenThresholdReached' -Default '')
        if (-not $act) { $unknown += "$pn`: ActionWhenThresholdReached was not returned." }
        elseif ($act -eq 'BlockUser') { $verified += "$pn`: ActionWhenThresholdReached = BlockUser." }
        else { $polShort += "ActionWhenThresholdReached = $act (BlockUser recommended: a user who reaches a limit stays restricted until an administrator reviews the account)" }
        if ($polShort.Count) {
            $short += "$pn`: $($polShort -join '; ')."
            $affected += [ordered]@{ DisplayName = $pn; Shortfall = ($polShort -join '; ') }
        }
    }

    # Context, not part of the verdict: whether an administrator hears when a user is restricted.
    # Microsoft recommends the default alert policy "User restricted from sending email" for that
    # and recommends NotifyOutboundSpam not selected (Standard and Strict).
    $nos = { param($p) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $p -Key 'NotifyOutboundSpam' -Default $null) }
    $notifying = @($inForce | Where-Object {
        (& $nos $_) -eq $true -and
        @(Get-TPObjectField -Item $_ -Key 'NotifyOutboundSpamRecipients' -Default @() | Where-Object { $_ }).Count -gt 0 })
    $nosUnread = @($inForce | Where-Object { $null -eq (& $nos $_) } | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?') })
    $ctx = 'whether alert policies notify an administrator of a restricted user was not read (Get-ProtectionAlert, Security & Compliance session)'
    $pvw = Get-TPRawData -Key 'Purview'
    if ($pvw -and $pvw.Success -and (Get-TPNestedProperty -Object $pvw -Path 'Data.SectionStatus.ProtectionAlerts' -Default $null) -eq 'Collected') {
        # Disabled is tri-state: an alert policy whose Disabled flag was not read
        # is neither enabled nor disabled, and is named as such.
        $restricted = @(@(Get-TPObjectField -Item $pvw.Data -Key 'ProtectionAlerts' -Default @()) | Where-Object {
            ([string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')) -match 'restricted from sending' })
        $alertOn     = @($restricted | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Disabled' -Default $null)) -eq $false })
        $alertUnread = @($restricted | Where-Object { $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Disabled' -Default $null)) })
        $ctx = if ($alertOn.Count) { "alert policy '$([string](Get-TPObjectField -Item $alertOn[0] -Key 'Name' -Default ''))' is enabled" }
               elseif ($alertUnread.Count) { "alert policy '$([string](Get-TPObjectField -Item $alertUnread[0] -Key 'Name' -Default ''))' was found, but whether it is enabled was not read" }
               else { 'no enabled "User restricted from sending email" alert policy was found' }
    }
    if ($notifying.Count) { $ctx += "; NotifyOutboundSpam is set on $(@($notifying | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '') }) -join ', ')" }
    if ($nosUnread.Count) { $ctx += "; NotifyOutboundSpam was not read on $($nosUnread -join ', ')" }

    $parts = @()
    if ($verified.Count) { $parts += "Verified: $($verified -join ' ')" }
    if ($short.Count)    { $parts += "Shortfall: $($short -join ' ')" }
    if ($unknown.Count)  { $parts += "Not assessed: $($unknown -join ' ')" }
    $parts += "Context (not part of this verdict): $ctx."
    $detail = $parts -join ' '
    $req = 'Every outbound spam policy in force: RecipientLimitExternalPerHour 1-500, RecipientLimitInternalPerHour 1-1000, RecipientLimitPerDay 1-1000, ActionWhenThresholdReached BlockUser (Microsoft Standard; Strict is lower)'
    $cur = "$($inForce.Count) outbound spam policy(ies) in force; $($short.Count) short of the recommended limits"
    if ($short.Count) {
        if ($verified.Count) {
            Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
                -Detail $detail -CurrentValue $cur -RequiredValue $req -Remediation $ctrl.Remediation -AffectedObjects $affected
        } else {
            Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
                -Detail $detail -CurrentValue $cur -RequiredValue $req -Remediation $ctrl.Remediation -AffectedObjects $affected
        }
    } elseif ($unknown.Count) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail $detail -RequiredValue $req
    } else {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail $detail -CurrentValue "Recommended sending limits and BlockUser on all $($inForce.Count) outbound spam policy(ies) in force"
    }
}

# ── EXO-3.3 Alert Policy — Forwarding Rules ──────────────────────────────────
function Test-TPControlEXOAlertForwarding {
    [CmdletBinding()] param()
    $cid = 'EXO-3.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    # v4.13.1: scores Purview.ProtectionAlerts (Get-ProtectionAlert) policy
    # configuration, not fired /security/alerts_v2 incidents — a live
    # "Suspicious email forwarding" alert is evidence of an active BEC
    # incident, not evidence that an alert policy exists, and no fired alert
    # on a healthy tenant is not evidence one is missing. Mirrors EXO-3.4 /
    # DEF-4.3, which read policy configuration for the same reason.
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Purview data not collected'
        return
    }
    $status = Get-TPNestedProperty -Object $pvw -Path 'Data.SectionStatus.ProtectionAlerts' -Default $null
    if ($status -ne 'Collected') {
        $why = if ($status -eq 'Failed') { 'the Get-ProtectionAlert query failed (see Exceptions)' }
               else { 'Get-ProtectionAlert was unavailable — this requires a Security & Compliance (IPPS) session' }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Alert policy configuration could not be read: $why. Forwarding rule alerting was not assessed.$(Get-TPSectionNotCollectedReason -Raw $pvw -Section 'ProtectionAlerts')"
        return
    }

    $policies = @($pvw.Data['ProtectionAlerts'] ?? @())
    $pattern  = 'forward|redirect'
    $matched  = @($policies | Where-Object {
        (@([string]$_.Name, [string]$_.ThreatType, (@($_.Operation) -join ' ')) -join ' ') -match $pattern
    })
    $active = @($matched | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Disabled' -Default $null)) -eq $false })
    # Disabled not read (Purview collector stores $null): neither coverage nor its absence.
    $stateUnread = @($matched | Where-Object { $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Disabled' -Default $null)) })
    if ($active.Count -eq 0 -and $stateUnread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed. No alert policy covering forwarding or redirect rule creation was read as enabled, but whether $($stateUnread.Count) matching policy(ies) are turned on was not read (Disabled not returned): $((@($stateUnread | ForEach-Object { [string]$_.Name }) | Select-Object -First 5) -join ', '). Confirm in the Microsoft Defender portal > Policies & rules > Alert policy."
        return
    }

    if ($active.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'No enabled alert policy was found covering new forwarding or redirect rule creation. A malicious forwarding rule is a common BEC persistence mechanism, and without this alert it can be created and go unseen until mail is already being exfiltrated. (Detection matches policy name, operation and threat type against forwarding/redirect wording, so a custom-named policy may exist and not be matched — verify in the portal before remediating.)' `
            -CurrentValue "0 of $($policies.Count) alert policies match forwarding/redirect" `
            -RequiredValue 'An enabled alert policy for new forwarding/redirect rule creation' `
            -Remediation $ctrl.Remediation
        return
    }

    $silent = @($active | Where-Object { @($_.NotifyUser).Count -eq 0 })
    if ($silent.Count -eq 0) {
        $routing = Get-TPAlertRouting -Policies $active -Addresses (Get-TPMonitoringAddresses)
        if (-not $routing.Configured) {
            Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
                -Title $ctrl.Title -FrameworkIds $cit `
                -Detail "Verified: $($active.Count) enabled alert policy(ies) cover new forwarding/redirect rule creation, each with notification recipients. Not assessed: whether they notify the NRG monitoring address, because no monitoring address is configured (-MonitoringAddress, MonitoringAddresses in clients.json, or MonitoringAddresses in branding.psd1)." `
                -CurrentValue "$($active.Count) forwarding-rule policies enabled with recipients; routing to NRG not checked" `
                -RequiredValue 'Forwarding/redirect rule alert enabled and routed to the NRG monitoring address'
        } elseif ($routing.Unrouted.Count -eq 0) {
            Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
                -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
                -Detail "$($active.Count) enabled alert policy(ies) cover new forwarding/redirect rule creation and notify a configured NRG monitoring address."
        } else {
            $affected = @($routing.Unrouted | ForEach-Object {
                [ordered]@{ DisplayName = [string]$_.Name; Severity = [string]$_.Severity; Recipients = (@($_.NotifyUser) -join ', ') }
            })
            $st = if ($routing.Routed.Count -gt 0) { 'Partial' } else { 'Gap' }
            Add-TPFinding -ControlId $cid -State $st -Category $ctrl.Category `
                -Title $ctrl.Title -Severity $(if ($st -eq 'Gap') { $ctrl.Severity } else { 'Medium' }) -FrameworkIds $cit `
                -Detail "Verified: $($active.Count) enabled alert policy(ies) cover new forwarding/redirect rule creation and have recipients. Shortfall: $($routing.Unrouted.Count) of $($active.Count) do not notify a configured NRG monitoring address." `
                -CurrentValue "$($routing.Routed.Count) of $($active.Count) forwarding-rule policies notify the NRG monitoring address" `
                -RequiredValue 'Forwarding/redirect rule alert enabled and routed to the NRG monitoring address' `
                -Remediation $ctrl.Remediation -AffectedObjects $affected
        }
    } else {
        $affected = @($silent | ForEach-Object {
            [ordered]@{ DisplayName = [string]$_.Name; Severity = [string]$_.Severity; Recipients = 'none configured' }
        })
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "$($silent.Count) of $($active.Count) matching alert policy(ies) are enabled but notify nobody, so a new forwarding rule is recorded without anyone being told." `
            -CurrentValue "$($silent.Count) matching policies with no recipients" `
            -RequiredValue 'Forwarding/redirect rule alert enabled with notification recipients' `
            -Remediation $ctrl.Remediation -AffectedObjects $affected
    }
}

# ── EXO-3.4 Alert Policy — Unusual Mail Volume ───────────────────────────────
function Test-TPControlEXOAlertVolume {
    [CmdletBinding()] param()
    $cid = 'EXO-3.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    # v4.13.0: implemented against Get-ProtectionAlert policy configuration
    # (Purview.ProtectionAlerts). Matching is by policy name / threat type /
    # operation against phish-reporting and mail-volume wording, because no
    # machine-readable "this is the unusual mail volume policy" flag exists.
    # A custom-named policy can therefore be under-detected, which the Gap text
    # states so the reader knows to confirm before acting.
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Purview data not collected'
        return
    }
    $status = Get-TPNestedProperty -Object $pvw -Path 'Data.SectionStatus.ProtectionAlerts' -Default $null
    if ($status -ne 'Collected') {
        $why = if ($status -eq 'Failed') { 'the Get-ProtectionAlert query failed (see Exceptions)' }
               else { 'Get-ProtectionAlert was unavailable — this requires a Security & Compliance (IPPS) session' }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Alert policy configuration could not be read: $why. Mail volume alerting was not assessed.$(Get-TPSectionNotCollectedReason -Raw $pvw -Section 'ProtectionAlerts')"
        return
    }

    $policies = @($pvw.Data['ProtectionAlerts'] ?? @())
    $pattern  = 'unusual.*(mail|email)|(mail|email).*volume|reported as phish|phish.*report|suspicious email sending'
    $matched  = @($policies | Where-Object {
        (@([string]$_.Name, [string]$_.ThreatType, (@($_.Operation) -join ' ')) -join ' ') -match $pattern
    })
    $active = @($matched | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Disabled' -Default $null)) -eq $false })
    # Disabled not read (Purview collector stores $null): neither coverage nor its absence.
    $stateUnread = @($matched | Where-Object { $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Disabled' -Default $null)) })
    if ($active.Count -eq 0 -and $stateUnread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed. No alert policy covering unusual mail volume or user-reported phish was read as enabled, but whether $($stateUnread.Count) matching policy(ies) are turned on was not read (Disabled not returned): $((@($stateUnread | ForEach-Object { [string]$_.Name }) | Select-Object -First 5) -join ', '). Confirm in the Microsoft Defender portal > Policies & rules > Alert policy."
        return
    }

    if ($active.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'No enabled alert policy was found covering unusual mail volume or user-reported phish. A compromised mailbox sending outbound spam is often first visible as a volume spike, and without this alert that spike is only noticed once the tenant is being throttled or blocklisted. (Detection matches policy name, operation and threat type against mail-volume and phish-reporting wording, so a custom-named policy may exist and not be matched — verify in the portal before remediating.)' `
            -CurrentValue "0 of $($policies.Count) alert policies match mail volume / phish reporting" `
            -RequiredValue 'An enabled alert policy for unusual mail volume or user-reported phish' `
            -Remediation $ctrl.Remediation
        return
    }

    $silent = @($active | Where-Object { @($_.NotifyUser).Count -eq 0 })
    if ($silent.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "$($active.Count) enabled alert policy(ies) cover unusual mail volume / user-reported phish, each with notification recipients."
    } else {
        $affected = @($silent | ForEach-Object {
            [ordered]@{ DisplayName = [string]$_.Name; Severity = [string]$_.Severity; Recipients = 'none configured' }
        })
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "$($silent.Count) of $($active.Count) matching alert policy(ies) are enabled but notify nobody, so a mail volume spike is recorded without anyone being told." `
            -CurrentValue "$($silent.Count) matching policies with no recipients" `
            -RequiredValue 'Mail volume / phish reporting alert enabled with notification recipients' `
            -Remediation $ctrl.Remediation -AffectedObjects $affected
    }
}


# ── EXO-3.5 Transport Rules Audit Enabled ────────────────────────────────────
function Test-TPControlEXOTransportAudit {
    [CmdletBinding()] param()
    $cid = 'EXO-3.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO data not collected'; return
    }
    # Transport rule changes (New-/Set-/Remove-TransportRule) are Exchange
    # admin audit records, searchable only through the Unified Audit Log.
    # OrganizationConfig.AuditDisabled — read here before — is the MAILBOX
    # audit switch and says nothing about them.
    $aal = if (Test-TPSectionCollected $exo 'AdminAuditLogConfig') { Get-TPObjectField -Item $exo.Data -Key 'AdminAuditLogConfig' -Default $null } else { $null }
    $ual = Get-TPObjectField -Item $aal -Key 'UnifiedAuditLogIngestionEnabled' -Default $null
    $adm = Get-TPObjectField -Item $aal -Key 'AdminAuditLogEnabled' -Default $null
    if ($null -eq $ual) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'The audit configuration (Get-AdminAuditLogConfig in Exchange Online) was not read; not assessed.'
        return
    }
    if ([bool]$ual -and $adm -ne $false) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'Unified Audit Log ingestion and admin audit logging are on, so transport rule creation, changes and removal are recorded and searchable.' -CurrentValue 'UnifiedAuditLogIngestionEnabled = True'
    } else {
        $what = if (-not [bool]$ual) { 'Unified Audit Log ingestion is OFF' } else { 'admin audit logging is OFF' }
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "$what, so transport rule creation and modification — a common way to hide or reroute mail after a compromise — cannot be searched." -CurrentValue "UnifiedAuditLogIngestionEnabled = $ual; AdminAuditLogEnabled = $adm" -RequiredValue 'Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true' -Remediation 'Purview portal > Audit > Start recording user and admin activity. Or in Exchange Online PowerShell: Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true'
    }
}

# ── EXO-4.1 Mailbox Audit Log Age Limit ──────────────────────────────────────
function Test-TPControlEXOAuditAgeLimit {
    [CmdletBinding()] param()
    $cid = 'EXO-4.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'EXO data not collected'; return
    }
    # Microsoft: "The AuditLogAgeLimit property is no longer applicable for
    # managing mailbox audit log retention" — mailbox audit records live in
    # the Unified Audit Log, kept 180 days under Audit (Standard) and one year
    # for E5 / Audit (Premium) users. Scoring the per-mailbox AuditLogAgeLimit
    # (90 by default) marked every tenant down on a setting that no longer
    # decides anything. Retention holds only while records are produced.
    $orgOff = if (Test-TPSectionCollected $exo 'OrganizationConfig') { Get-TPNestedProperty -Object $exo -Path 'Data.OrganizationConfig.AuditDisabled' -Default $null } else { $null }
    $ual = if (Test-TPSectionCollected $exo 'AdminAuditLogConfig') { Get-TPNestedProperty -Object $exo -Path 'Data.AdminAuditLogConfig.UnifiedAuditLogIngestionEnabled' -Default $null } else { $null }
    if ($null -eq $orgOff -or $null -eq $ual) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Mailbox audit status (Get-OrganizationConfig) or audit log ingestion (Get-AdminAuditLogConfig) was not read, so whether mailbox audit records are retained was not assessed.'
        return
    }
    if ($orgOff -eq $true -or -not [bool]$ual) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "No mailbox audit records are being retained because $(if ($orgOff -eq $true) { 'mailbox auditing is off for the organization (scored under EXO-5.1)' } else { 'Unified Audit Log ingestion is off (scored under EXO-3.5)' }); retention is not scored separately."
        return
    }
    # A custom audit retention policy (Audit Premium) takes precedence over
    # the defaults and can SHORTEN Exchange record retention below 180 days.
    # Not read means not assessed: an unread custom policy could be the one that shortens it.
    $pvw = Get-TPRawData -Key 'Purview'
    $retStatus = if ($pvw -and $pvw.Success) { Get-TPNestedProperty -Object $pvw -Path 'Data.SectionStatus.AuditRetentionPolicies' -Default $null } else { $null }
    if ($retStatus -ne 'Collected') {
        $why = if (-not $pvw -or -not $pvw.Success) { 'Purview data was not collected' }
               elseif ($retStatus -eq 'Failed') { 'the Get-UnifiedAuditLogRetentionPolicy read failed (see Exceptions)' }
               else { 'Get-UnifiedAuditLogRetentionPolicy was not run; it needs a Security & Compliance session' }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Verified: mailbox auditing and Unified Audit Log ingestion are on. Not assessed: custom audit retention policies were not read ($why), and one takes precedence over the 180-day default and can shorten how long Exchange audit records are kept, so retention was not assessed."
        return
    }
    $exchangePolicies = @(@(Get-TPObjectField -Item $pvw.Data -Key 'AuditRetentionPolicies' -Default @()) | Where-Object {
        $types = @(Get-TPObjectField -Item $_ -Key 'RecordTypes' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $types.Count -eq 0 -or @($types | Where-Object { $_ -match '^Exchange' }).Count -gt 0 })
    $short = @($exchangePolicies | Where-Object { $d = Get-TPObjectField -Item $_ -Key 'RetentionDays' -Default $null; $null -ne $d -and [int]$d -lt 180 })
    # A duration the collector could not map to days is not a pass either.
    $unreadDuration = @($exchangePolicies | Where-Object { $null -eq (Get-TPObjectField -Item $_ -Key 'RetentionDays' -Default $null) })
    if ($short.Count -gt 0) {
        $names = @($short | ForEach-Object { "$([string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?')) ($([string](Get-TPObjectField -Item $_ -Key 'RetentionDuration' -Default '')))" })
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "Custom audit retention policies keep Exchange audit records for less than 180 days: $($names -join '; '). A custom policy takes precedence over the default, so mailbox activity older than that cannot be investigated." `
            -CurrentValue ($names -join '; ') -RequiredValue 'Exchange audit records retained at least 180 days' -Remediation $ctrl.Remediation
        return
    }
    if ($unreadDuration.Count -gt 0) {
        $names = @($unreadDuration | ForEach-Object { "$([string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?')) ('$([string](Get-TPObjectField -Item $_ -Key 'RetentionDuration' -Default ''))')" })
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Verified: mailbox auditing and Unified Audit Log ingestion are on. Not assessed: the retention duration of custom audit retention policies covering Exchange records was not recognized: $($names -join '; ')."
        return
    }
    $policyNote = ' No custom audit retention policy shortens it.'
    Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
        -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
        -Detail "Mailbox auditing and Unified Audit Log ingestion are on, so mailbox audit records are retained for 180 days (Audit Standard) or one year for users with E5 / Audit (Premium). The per-mailbox AuditLogAgeLimit no longer governs this.$policyNote" `
        -CurrentValue 'Retention set by Purview Audit (180 days minimum by default)'
}

# ── EXO-4.2 Admin Audit Log Enabled ─────────────────────────────────────────
function Test-TPControlEXOAdminAudit {
    [CmdletBinding()] param()
    $cid = 'EXO-4.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'EXO data not collected'; return
    }
    # AdminAuditLogEnabled (Get-AdminAuditLogConfig) is the admin audit
    # switch. OrganizationConfig.AuditDisabled, read here before, is the
    # mailbox audit switch.
    $adm = if (Test-TPSectionCollected $exo 'AdminAuditLogConfig') { Get-TPNestedProperty -Object $exo -Path 'Data.AdminAuditLogConfig.AdminAuditLogEnabled' -Default $null } else { $null }
    if ($null -eq $adm) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'AdminAuditLogEnabled (Get-AdminAuditLogConfig) was not read; not assessed.'
        return
    }
    if ([bool]$adm) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'Admin audit logging is enabled — Exchange cmdlets run by administrators are recorded.' -CurrentValue 'AdminAuditLogEnabled = True'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'Admin audit logging is disabled. Exchange cmdlets run by administrators — including an attacker holding an admin account — are not recorded.' `
            -CurrentValue 'AdminAuditLogEnabled = False' -RequiredValue 'AdminAuditLogEnabled = True' -Remediation $ctrl.Remediation
    }
}

# ── EXO-4.3 Safe Attachments for SharePoint OneDrive Teams ───────────────────
function Test-TPControlEXOSafeAttachmentsSPO {
    [CmdletBinding()] param()
    $cid = 'EXO-4.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $def = Get-TPRawData -Key 'Defender-Policies'
    if (-not $def -or -not $def.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Defender data not collected'; return
    }
    # The setting is EnableATPForSPOTeamsODB on Get-AtpPolicyForO365 — the
    # tenant-wide switch, separate from any Safe Attachments mail policy.
    # An enabled mail policy says nothing about it.
    $atp = Get-TPObjectField -Item $def.Data -Key 'AtpPolicyForO365' -Default $null
    $on  = Get-TPObjectField -Item $atp -Key 'EnableATPForSPOTeamsODB' -Default $null
    if (-not (Get-TPObjectField -Item $atp -Key 'Available' -Default $false) -or $null -eq $on) {
        Add-TPDefenderUnavailableFinding -ControlId 'EXO-4.3' -Control $ctrl -FrameworkIds $cit -Section $atp -Feature 'Safe Attachments for SharePoint, OneDrive and Teams'
        return
    }
    if ([bool]$on) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'Safe Attachments for SharePoint, OneDrive and Teams is on: files found malicious are blocked from being opened, shared or downloaded.' -CurrentValue 'EnableATPForSPOTeamsODB = True'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'Safe Attachments for SharePoint, OneDrive and Teams is off: a malicious file uploaded to a site or shared in Teams stays openable and shareable.' `
            -CurrentValue 'EnableATPForSPOTeamsODB = False' -RequiredValue 'Set-AtpPolicyForO365 -EnableATPForSPOTeamsODB $true' -Remediation $ctrl.Remediation
    }
}

# ── EXO-4.4 Anti-Spam Inbound Policy Configured ─────────────────────────────
function Test-TPControlEXOAntiSpamInbound {
    [CmdletBinding()] param()
    $cid = 'EXO-4.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'EXO data not collected'; return
    }
    if (-not (Test-TPSectionCollected $exo 'AntiSpamPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'AntiSpamPolicies was not collected; not assessed.'; return
    }
    $f = { param($p, $k) Get-TPObjectField -Item $p -Key $k -Default $null }
    # Every anti-spam policy in force, not the default alone: Learn ("Preset security policies") applies
    # the Strict preset first, then Standard, then custom and default policies, so a custom policy with
    # weak settings governs its recipients whatever the default says, and a preset covering everyone
    # leaves the default governing nobody. Get-TPInForcePolicies is the precedence rule DEF-2.5 / 2.6 use.
    $inForce = @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $exo.Data -Key 'AntiSpamPolicies' -Default @()) `
        -Rules (Get-TPRuleList -Item $exo.Data -Key 'AntiSpamRules') -RulePolicyKey 'HostedContentFilterPolicy' -PresetKind 'EOP')
    if ($inForce.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'No anti-spam policy applies to any recipient; not assessed.'; return
    }
    # Each setting judged only from a value Exchange returned: an absent or blank value is
    # not assessed, never a pass (a null BulkThreshold used to pass the "-gt 6" test).
    $verified = @(); $short = @(); $unknown = @(); $curs = @()
    foreach ($pol in $inForce) {
        $pn = [string](& $f $pol 'Name'); if (-not $pn) { $pn = '(unnamed policy)' }
        $spamAction = [string](& $f $pol 'SpamAction')
        if (-not $spamAction) { $unknown += "${pn}: SpamAction was not returned." }
        elseif ($spamAction -in @('MoveToJmf', 'Quarantine')) { $verified += "${pn}: SpamAction = $spamAction." }
        else { $short += "${pn}: SpamAction = $spamAction (MoveToJmf or Quarantine required)." }
        # BulkThreshold 6, not Microsoft's default of 7: Microsoft's Standard value is 6 (Strict 5),
        # and the control's own Remediation instructs -BulkThreshold 6.
        $bulkRaw = & $f $pol 'BulkThreshold'; $bulk = 0
        if ($null -eq $bulkRaw -or -not [int]::TryParse([string]$bulkRaw, [System.Globalization.NumberStyles]::Integer, [cultureinfo]::InvariantCulture, [ref]$bulk)) { $unknown += "${pn}: BulkThreshold was not returned." }
        elseif ($bulk -le 6) { $verified += "${pn}: BulkThreshold = $bulk." }
        else { $short += "${pn}: BulkThreshold = $bulk (6 or lower required)." }
        # Zero-hour auto purge: Microsoft's recommended-settings table lists SpamZapEnabled and
        # PhishZapEnabled (Get-HostedContentFilterPolicy); ZapEnabled is the deprecated umbrella and
        # is no longer read here (DEF-2.2 judges ZAP across every policy in force).
        foreach ($zk in @('SpamZapEnabled', 'PhishZapEnabled')) {
            $zv = & $f $pol $zk
            if ($null -eq $zv) { $unknown += "${pn}: $zk was not returned." }
            elseif ($zv -eq $true) { $verified += "${pn}: $zk = True." }
            else { $short += "${pn}: $zk = False." }
        }
        $curs += "${pn}: " + (@("SpamAction=$(if ($spamAction) { $spamAction } else { '(not returned)' })", "BulkThreshold=$(if ($null -ne $bulkRaw) { $bulkRaw } else { '(not returned)' })",
            "SpamZapEnabled=$(& $f $pol 'SpamZapEnabled')", "PhishZapEnabled=$(& $f $pol 'PhishZapEnabled')") -join ', ')
    }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished $unknown `
        -CurrentValue "Anti-spam policies in force: $($curs -join ' | ')" -RequiredValue 'Every anti-spam policy in force: SpamAction MoveToJmf or Quarantine, BulkThreshold 6 or lower, SpamZapEnabled True, PhishZapEnabled True'
}

# ── EXO-5.1 Per-User Mailbox Audit Logging Enabled ────────────────────────────
function Test-TPControlEXOPerUserAudit {
    [CmdletBinding()] param()
    $cid = 'EXO-5.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO data not collected'; return
    }
    # The authoritative signal is the org-wide master switch. Since 2019 Microsoft
    # enables mailbox audit by default for every mailbox; default audit ignores the
    # per-mailbox AuditEnabled flag, so per-mailbox=$false is NOT a gap while the org
    # switch is on. AuditDisabled=$true means an admin explicitly turned off the
    # org-wide default — that IS the real, assessable gap.
    $auditDisabled = Get-TPNestedProperty -Object $exo -Path 'Data.OrganizationConfig.AuditDisabled' -Default $null
    if ($null -eq $auditDisabled) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Organization audit configuration not collected; not assessed.'; return
    }
    $sampleAll = Get-TPNestedProperty -Object $exo -Path 'Data.MailboxAuditSummary.SampleMailboxAudit.AllEnabled' -Default $null
    if (-not [bool]$auditDisabled) {
        $extra = ''
        if ($null -ne $sampleAll) {
            $sampleWord = if ([bool]$sampleAll) { 'all true' } else { 'mixed' }
            $extra = " Sampled mailboxes: per-mailbox AuditEnabled = $sampleWord (informational; default audit applies regardless)."
        }
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "Organization-wide mailbox audit logging is enabled (AuditDisabled = False) — every mailbox is audited by default.$extra"
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Organization-wide mailbox audit logging is DISABLED (AuditDisabled = True). No mailbox actions (mail access, deletes, rule changes) are recorded, crippling incident-response forensics.' -CurrentValue 'OrganizationConfig.AuditDisabled = True' -RequiredValue 'AuditDisabled = False (org-wide audit on)' -Remediation $ctrl.Remediation
    }
}

# ── EXO-5.2 Priority Account Email Protection Configured ─────────────────────
function Test-TPControlEXOPriorityAccountProtection {
    [CmdletBinding()] param()
    $cid = 'EXO-5.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $def = Get-TPRawData -Key 'Defender-Policies'
    if (-not $def -or -not $def.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Defender data not collected'; return
    }
    $ap = Get-TPObjectField -Item $def.Data -Key 'AntiPhishing' -Default $null
    if (-not $ap -or -not (Get-TPObjectField -Item $ap -Key 'Available' -Default $false)) {
        Add-TPDefenderUnavailableFinding -ControlId 'EXO-5.2' -Control $ctrl -FrameworkIds $cit -Section $ap -Feature 'Anti-phishing user impersonation protection'
        return
    }
    # Protection is real only in a policy that applies (enabled rule, enabled
    # preset, or the default), with users listed AND an action other than
    # NoAction — NoAction is Microsoft's default and detects without acting.
    # Impersonation protection is a Defender for Office 365 setting: the preset that governs it is the one
    # whose ATP protection-policy rule is on, which may cover other recipients than its EOP rule
    # (Learn, "Preset security policies in EOP and Microsoft Defender for Office 365").
    $notInForce = $null
    $inForce = @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $ap -Key 'Policies' -Default @()) `
        -Rules (Get-TPRuleList -Item $ap -Key 'Rules') -RulePolicyKey 'AntiPhishPolicy' -PresetKind 'ATP' -NotInForce ([ref]$notInForce))
    $users = { param($p) @(Get-TPObjectField -Item $p -Key 'TargetedUsersToProtect' -Default @() | Where-Object { $_ }) }
    # EnableTargetedUserProtection is tri-state: only a value read as True lists
    # users as protected; one not read is unknown and named below.
    $utp    = { param($p) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $p -Key 'EnableTargetedUserProtection' -Default $null) }
    $listed = { param($p) (& $utp $p) -eq $true -and @(& $users $p).Count -gt 0 }
    $acting = { param($p) [string](Get-TPObjectField -Item $p -Key 'TargetedUserProtectionAction' -Default 'NoAction') -notin @('','NoAction') }
    $protecting = @($inForce | Where-Object { (& $listed $_) -and (& $acting $_) })
    if ($protecting.Count -gt 0) {
        $total = @($protecting | ForEach-Object { & $users $_ } | ForEach-Object { $_ }).Count
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "User impersonation protection is in force and acting for $total named account(s) across $($protecting.Count) policy(ies): $(@($protecting | ForEach-Object { "$([string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?')) ($([string](Get-TPObjectField -Item $_ -Key 'TargetedUserProtectionAction' -Default '')))" }) -join '; ')."
        return
    }
    # A policy in force that lists users with an action but whose switch was not
    # read may be protecting them: no Gap on that unknown.
    $utpUnread = @($inForce | Where-Object { $null -eq (& $utp $_) -and @(& $users $_).Count -gt 0 -and (& $acting $_) })
    if ($utpUnread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -CurrentValue "EnableTargetedUserProtection not read for $($utpUnread.Count) policy(ies) in force" `
            -Detail "Not assessed. No anti-phishing policy in force was read as acting on impersonation of named priority accounts, but EnableTargetedUserProtection was not read for $(@($utpUnread | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?') }) -join ', '), which list(s) users with an action, so whether they protect those users is not established. Confirm with Get-AntiPhishPolicy | Format-List Name,EnableTargetedUserProtection,TargetedUsersToProtect,TargetedUserProtectionAction." `
            -RequiredValue 'Executives in TargetedUsersToProtect, protection on, action Quarantine (or MoveToJmf), in a policy whose rule is enabled'
        return
    }
    $why = @()
    $noAction = @($inForce | Where-Object { (& $listed $_) -and -not (& $acting $_) })
    if ($noAction.Count) { $why += "users are listed but the action is NoAction in $(@($noAction | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?') }) -join ', ')" }
    # A policy that lists the users but is not in force, worded by the cause Get-TPInForcePolicies
    # reports: a policy behind one that covers every recipient may well have its own rule on.
    foreach ($n in @(@($notInForce) | Where-Object { $null -ne $_ -and (& $listed $_.Policy) })) {
        $pn = [string](Get-TPObjectField -Item $n.Policy -Key 'Name' -Default '?')
        $why += switch ([string]$n.Reason) {
            'Shadowed'     { if ($n.ByPreset) { "users are listed in $pn, but the $($n.ByPreset) preset policy $($n.By) applies to those users instead, because it covers every recipient and is applied first" }
                             else { "users are listed in $pn, but $($n.By) applies to those users instead, because its rule covers every accepted domain and is applied first" } }
            'RuleDisabled' { "users are listed in $pn, which applies to no one (its rule is disabled)" }
            'PresetOff'    { "users are listed in $pn, which applies to no one (its preset's Defender for Office 365 rule is not turned on)" }
            'NoRule'       { "users are listed in $pn, which applies to no one (no rule applies it)" }
            default        { "users are listed in $pn, which is not in force" }
        }
    }
    $whyText = if ($why.Count) { " ($($why -join '; '))" } else { '' }
    Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
        -Detail "No anti-phishing policy in force acts on impersonation of named priority accounts$whyText. Executive-impersonation (CEO fraud / BEC) email is not specifically stopped." `
        -CurrentValue 'No in-force policy protecting named users with an action' -RequiredValue 'Executives in TargetedUsersToProtect, protection on, action Quarantine (or MoveToJmf), in a policy whose rule is enabled' -Remediation $ctrl.Remediation
}

# ── EXO-5.3 Exchange Online Protection Safe Senders Not Overriding ────────────
function Test-TPControlEXOSafeSenderOverride {
    [CmdletBinding()] param()
    $cid = 'EXO-5.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO data not collected'; return
    }
    if (-not (Test-TPSectionCollected $exo 'AntiSpamPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Anti-spam policies were not collected; not assessed.'; return
    }
    $policies = @(Get-TPObjectField -Item $exo.Data -Key 'AntiSpamPolicies' -Default @() | Where-Object { $null -ne $_ })
    # Results collected before AllowedSenderDomains was read do not carry it;
    # a missing list is unknown, not empty (it always read as empty before,
    # so this control passed on every tenant).
    # Key presence, not value: an empty list comes back from the field
    # helper as $null, indistinguishable from "not collected".
    $unread = @($policies | Where-Object { -not (Test-TPFieldPresent -Item $_ -Key 'AllowedSenderDomains') })
    if ($policies.Count -eq 0 -or $unread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'The allowed sender and domain lists of the anti-spam policies were not collected; not assessed.'; return
    }
    $inForce = @(Get-TPInForcePolicies -Policies $policies -Rules (Get-TPRuleList -Item $exo.Data -Key 'AntiSpamRules') `
        -RulePolicyKey 'HostedContentFilterPolicy' -PresetKind 'EOP')
    $hits = @($inForce | ForEach-Object {
        $n = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?')
        $d = @(Get-TPObjectField -Item $_ -Key 'AllowedSenderDomains' -Default @() | Where-Object { $_ })
        $s = @(Get-TPObjectField -Item $_ -Key 'AllowedSenders' -Default @() | Where-Object { $_ })
        if ($d.Count -or $s.Count) { [ordered]@{ Policy = $n; AllowedSenderDomains = ($d -join ', '); AllowedSenders = ($s -join ', ') } } })
    if ($hits.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "No anti-spam policy in force allows senders or sender domains past spam filtering ($($inForce.Count) policy(ies) checked)."
    } else {
        $domainCount = @($hits | ForEach-Object { if ($_.AllowedSenderDomains) { $_.AllowedSenderDomains -split ', ' } }).Count
        $senderCount = @($hits | ForEach-Object { if ($_.AllowedSenders) { $_.AllowedSenders -split ', ' } }).Count
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$domainCount allowed sender domain(s) and $senderCount allowed sender(s) in $($hits.Count) anti-spam policy(ies) in force skip spam filtering. Allowed entries are a common attacker target — mail spoofing or sent from a compromised allowed domain reaches inboxes unfiltered." `
            -CurrentValue "$domainCount domain(s), $senderCount sender(s) allowed" -RequiredValue 'No allowed senders or sender domains in any anti-spam policy in force' -Remediation $ctrl.Remediation -AffectedObjects $hits
    }
}

# ── EXO-7.1 Mailbox Forwarding to External Addresses ─────────────────────────
# Consumes EXO-Inventory.ForwardingMailboxes. ForwardingSmtpAddress is a
# server-side persistent exfil channel — common BEC TTP (MITRE T1114.003).
function Test-TPControlEXOMailboxForwarding {
    [CmdletBinding()] param()
    $cid = 'EXO-7.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'EXO inventory data not collected'
        return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $inv 'ForwardingMailboxes')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'ForwardingMailboxes was not collected; not assessed.'
        return
    }

    # External subset only — see EXO-6.1. The collector classifies each row;
    # scoring the unfiltered list reports internal forwarding as external
    # exfiltration and produces a Gap on a tenant that has none.
    # Field access via the helper — a missing property throws under StrictMode,
    # and Classification / ForwardingMechanism do not exist in result JSON
    # produced before this collector change.
    $allFwd     = @($inv.Data['ForwardingMailboxes'] ?? @())
    # IsExternal is tri-state: a row with no classification recorded at all
    # (neither Classification nor IsExternal) is not classified, never internal.
    $fwdExt     = { param($r) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'IsExternal' -Default $null) }
    $fwd        = @($allFwd | Where-Object { (& $fwdExt $_) -eq $true })
    $unresolved = @($allFwd | Where-Object { (Get-TPObjectField -Item $_ -Key 'Classification' -Default '') -eq 'Unresolved' -or
        (-not (Get-TPObjectField -Item $_ -Key 'Classification' -Default '') -and $null -eq (& $fwdExt $_)) })
    $count      = @($fwd | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'UPN' -Default '') } | Sort-Object -Unique).Count

    if ($count -eq 0 -and $unresolved.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title `
            -FrameworkIds $cit `
            -Detail "$($unresolved.Count) forwarding target(s) could not be resolved to an address and so could not be classified. Not assessed rather than reported clean."
        return
    }

    if ($count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "No mailbox forwards to an external address ($($allFwd.Count) forwarding configuration(s) found, all to accepted domains)."
        return
    }

    $affected = @($fwd | ForEach-Object {
        [ordered]@{
            DisplayName  = [string](Get-TPObjectField -Item $_ -Key 'UPN' -Default '')
            ForwardingTo = [string](Get-TPObjectField -Item $_ -Key 'ForwardingAddress' -Default '')
            Mechanism    = [string](Get-TPObjectField -Item $_ -Key 'ForwardingMechanism' -Default 'ForwardingSmtpAddress')
        }
    })

    Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
        -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
        -Detail "$count mailbox(es) auto-forward to external addresses — common BEC persistence (MITRE T1114.003)." `
        -CurrentValue "$count mailbox(es) forwarding externally" `
        -RequiredValue 'Zero mailboxes with ForwardingSmtpAddress to external recipients' `
        -Remediation 'EAC > Recipients > Mailboxes > select mailbox > Manage email forwarding > clear "Forward all email sent to this mailbox". Or: Set-Mailbox -Identity <UPN> -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false. Also recommend an EXO transport rule blocking auto-forward to external recipients (Set-RemoteDomain Default -AutoForwardEnabled $false; mail flow rule: if sender is internal and recipient is external and message type is auto-forward, then reject).' `
        -AffectedObjects $affected
}

# ── EXO-7.2 Inbox Rules Forwarding Externally ────────────────────────────────
# Consumes EXO-Inventory.InboxRulesForwarding. Outlook rules that ForwardTo /
# RedirectTo / ForwardAsAttachmentTo external recipients — classic
# post-credential-compromise persistence (MITRE T1114.003) or insider exfil.
function Test-TPControlEXOInboxRulesForwarding {
    [CmdletBinding()] param()
    $cid = 'EXO-7.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'EXO inventory data not collected'
        return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $inv 'InboxRulesForwarding')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'InboxRulesForwarding was not collected; not assessed.'
        return
    }

    # Only count rules that actually forward externally — the collector also
    # tracks disabled-rule fingerprints, but for this control we score on the
    # active exfil surface.
    $allRules    = @($inv.Data['InboxRulesForwarding'] ?? @())
    # Read through the helper, tri-state: a rule without IsExternal threw here
    # under StrictMode; it is now a blind spot (below), never external or clean.
    $rules       = @($allRules | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsExternal' -Default $null)) -eq $true })
    $count       = $rules.Count
    # A disabled rule forwards nothing now, but it is one click from
    # forwarding and attackers stage rules disabled; named separately.
    # Enabled is tri-state: a rule whose Enabled flag was not read is counted
    # neither enabled nor disabled, and is named as not read.
    $ruleOn      = { param($r) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'Enabled' -Default $null) }
    $disabledExt = @($rules | Where-Object { (& $ruleOn $_) -eq $false })
    $enabledExt  = @($rules | Where-Object { (& $ruleOn $_) -eq $true }).Count
    $onUnreadExt = $count - $disabledExt.Count - $enabledExt

    # The sweep is capped (InboxRuleScanLimit) and per-mailbox reads can
    # fail. A clean result over part of the tenant is not a clean tenant.
    $scanned  = [int](Get-TPNestedProperty -Object $inv -Path 'Data.Stats.MailboxesScanned' -Default 0)
    # Whether the sweep stopped at its limit, tri-state: not recorded (a results
    # file without it) is unknown, and an unknown truncation cannot support
    # "nothing found".
    $cappedRaw = ConvertTo-TPTriStateBool (Get-TPNestedProperty -Object $inv -Path 'Data.Stats.ScanLimitReached' -Default $null)
    $capped   = $cappedRaw -eq $true
    $failedMb = [int](Get-TPNestedProperty -Object $inv -Path 'Data.Stats.MailboxesRuleScanFailed' -Default 0)
    $partialNote = ''
    if ($capped)       { $partialNote += " Only the first $scanned mailboxes were swept (scan limit reached); the rest were not checked." }
    elseif ($null -eq $cappedRaw) { $partialNote += ' Whether the sweep stopped at its scan limit was not recorded (Stats.ScanLimitReached not read), so it may not have covered every mailbox.' }
    if ($failedMb -gt 0) { $partialNote += " Inbox rules could not be read on $failedMb mailbox(es)." }

    # Rules whose recipients could not be classified, and rules Exchange
    # itself could not interpret. Both are rules we did not read — not rules
    # that forward nowhere. Counting them as clean is a coverage gap reported
    # as a pass on the primary BEC persistence check.
    # Get-TPObjectField, not dot-access: under StrictMode a missing property
    # THROWS, and result JSON replayed from a run before this field existed
    # does not carry it.
    # IsUnresolved / IsExternal are tri-state: a rule that is not known to be
    # external and whose classification was not recorded (a results file from
    # before the field) is a blind spot too, never a rule that forwards nowhere.
    $ruleFlag = { param($r, $k) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key $k -Default $null) }
    $unresolvedRules = @($allRules | Where-Object {
        $u = & $ruleFlag $_ 'IsUnresolved'; $e = & $ruleFlag $_ 'IsExternal'
        $u -eq $true -or ($e -ne $true -and ($null -eq $u -or $null -eq $e)) })
    $unparseable     = @($inv.Data['UnparseableRules'] ?? @())
    $blindSpots      = $unresolvedRules.Count + $unparseable.Count

    # Rules whose only unclassifiable recipients the directory no longer
    # holds: a legacy DN with no object behind it (by LegacyExchangeDN and by
    # X500 proxy address), so mail the rule forwards is not delivered. That
    # is an ANSWER, not a blind spot: the rule is stale, named, and a Gap on
    # its own, never a reason to leave the control unassessed. A rule that
    # also has an external recipient is counted as external; one that also
    # has an unresolved recipient stays a blind spot.
    $orphanedRules = @($allRules | Where-Object {
        (& $ruleFlag $_ 'IsOrphaned') -eq $true -and
        (& $ruleFlag $_ 'IsExternal') -eq $false -and
        (& $ruleFlag $_ 'IsUnresolved') -eq $false })
    $orphanedSummary = Get-TPUnresolvedRuleSummary -Rules $orphanedRules -Key 'OrphanedRecipients' -Fallback 'a recipient no longer in the directory'
    $orphanedNote = if ($orphanedRules.Count -gt 0) {
        " $($orphanedRules.Count) further rule(s) forward to a recipient the directory no longer holds (not an external address; mail to it is not delivered): $($orphanedSummary.Text). Remove or re-point them."
    } else { '' }

    if ($count -eq 0 -and $orphanedRules.Count -eq 0 -and $partialNote) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed across the tenant: no externally forwarding rule was found in the mailboxes that were read.$partialNote Re-run with a higher -InboxRuleScanLimit (0 = all) before treating this control as clean."
        return
    }

    # An empty list means "no attacker rules found" only if the mailbox sweep
    # actually ran. The sweep is the most failure-prone query in the collector
    # (per-mailbox Get-InboxRule across the tenant, routinely throttled), and
    # claiming a clean result after it failed is a false all-clear on the
    # primary BEC persistence check.
    if ($count -eq 0 -and -not (Test-TPInventorySectionCollected -Inventory $inv -Section 'InboxRulesForwarding')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title `
            -FrameworkIds $cit `
            -Detail 'Inbox rule sweep did not complete (see Exceptions) — forwarding rules could not be assessed. Re-run before treating this control as clean.'
        return
    }

    if ($count -eq 0 -and $blindSpots -gt 0) {
        $detail = @(
            'Not assessed.'
            if ($unparseable.Count -gt 0) { "$($unparseable.Count) inbox rule(s) could not be interpreted by Exchange, so their forwarding actions were never read." }
            if ($unresolvedRules.Count -gt 0) { "$($unresolvedRules.Count) rule(s) forward to a recipient that could not be resolved to an address (the directory could not be asked; see Exceptions for EXO-RecipientLookup): $((Get-TPUnresolvedRuleSummary -Rules $unresolvedRules).Text)." }
            'A rule the tool could not read is not a rule that forwards nowhere — review these manually before treating this control as clean.'
        ) -join ' '
        $unresolvedSummary = Get-TPUnresolvedRuleSummary -Rules $unresolvedRules
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "$detail$orphanedNote$partialNote" -AffectedObjects (@($unresolvedSummary.Objects) + @($orphanedSummary.Objects))
        return
    }

    if ($count -eq 0 -and $orphanedRules.Count -gt 0) {
        # Owner's decision (2026-09-15 review of the shared-mailbox feeds): a
        # forwarding rule that is not delivering is still a Gap pending a
        # decision on whether the feed is needed. The Detail says what was
        # established (no external address; mail not delivered) and what was
        # not (why the rule exists), and the severity is Medium: a stale rule
        # is a hygiene gap, not the exfiltration path the control's High
        # severity describes.
        $enabledOrphaned = @($orphanedRules | Where-Object { (& $ruleOn $_) -eq $true }).Count
        $orphanOnUnread  = @($orphanedRules | Where-Object { $null -eq (& $ruleOn $_) }).Count
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "No inbox rule forwards mail to an external address. $($orphanedRules.Count) rule(s) ($enabledOrphaned enabled$(if ($orphanOnUnread) { ", $orphanOnUnread with enabled state not read" })) forward to a recipient the directory no longer holds — a legacy Exchange DN that no object carries as LegacyExchangeDN or as an X500 proxy address, so mail the rule forwards is not delivered (NDR 5.1.1): $($orphanedSummary.Text). A forwarding rule whose target is gone is a stale rule nobody has reviewed, one edit from forwarding elsewhere; decide whether each feed is still needed, then remove the rule or re-point it.$partialNote" `
            -CurrentValue "$($orphanedRules.Count) inbox rule(s) forwarding to a recipient not in the directory" `
            -RequiredValue 'Zero inbox rules forwarding to external or non-existent recipients' `
            -Remediation 'For each rule named: confirm the recipient is gone (Get-Recipient -Filter "EmailAddresses -eq ''X500:<legacy DN>''" returns nothing), then Remove-InboxRule -Mailbox <UPN> -Identity <RuleName>, or Set-InboxRule with the current address if the feed is still needed. Find every such rule: foreach ($m in Get-Mailbox -ResultSize Unlimited) { Get-InboxRule -Mailbox $m.UserPrincipalName | Where-Object { $_.ForwardTo -or $_.RedirectTo -or $_.ForwardAsAttachmentTo } }.' `
            -AffectedObjects $orphanedSummary.Objects
        return
    }

    if ($count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'No inbox rules forward mail externally, and every rule recipient resolved to an accepted domain.'
        return
    }

    $affected = @($rules | ForEach-Object {
        [ordered]@{
            DisplayName = [string]$_.Mailbox
            RuleName    = [string]$_.RuleName
            Recipients  = (@($_.ExternalRecipients) -join ', ')
        }
    })

    $blindNote = if ($blindSpots -gt 0) { " A further $blindSpots rule(s) could not be read or classified and are not counted here$(if ($unresolvedRules.Count -gt 0) { ': ' + (Get-TPUnresolvedRuleSummary -Rules $unresolvedRules).Text })." } else { '' }
    $blindNote += $orphanedNote
    $blindNote += $partialNote
    $affected = @($affected) + @($orphanedSummary.Objects | ForEach-Object {
        [ordered]@{
            DisplayName = [string]$_.DisplayName
            RuleName    = [string]$_.RuleName
            Recipients  = "$($_.Recipients) (recipient no longer in the directory)"
        }
    })
    if ($disabledExt.Count -gt 0) { $blindNote = " $($disabledExt.Count) of them are disabled — not forwarding now, but staged; confirm who created them.$blindNote" }
    Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
        -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
        -Detail "$count inbox rule(s) forward externally ($enabledExt enabled$(if ($onUnreadExt) { ", $onUnreadExt with enabled state not read" })) — attacker persistence (T1114.003) or insider data exfil.$blindNote" `
        -CurrentValue "$count inbox rule(s) forwarding externally" `
        -RequiredValue 'Zero inbox rules forwarding to external recipients' `
        -Remediation 'Find: foreach ($m in Get-Mailbox -ResultSize Unlimited) { Get-InboxRule -Mailbox $m.UserPrincipalName | Where-Object { $_.ForwardTo -or $_.RedirectTo -or $_.ForwardAsAttachmentTo } | Select-Object @{n=''Mailbox'';e={$m.UserPrincipalName}}, Name, ForwardTo, RedirectTo, ForwardAsAttachmentTo }. Disable: Disable-InboxRule -Mailbox <UPN> -Identity <RuleName>. Block at transport layer: Set-RemoteDomain Default -AutoForwardEnabled $false plus a mail flow rule rejecting auto-forwarded mail to external recipients.' `
        -AffectedObjects $affected
}

# Names the inbox rules whose forwarding target could not be resolved (-Key UnresolvedRecipients, the
# default) or no longer exists in the directory (-Key OrphanedRecipients), so the verdict on the
# exfiltration check tells the reviewer exactly which rules to open. Exchange returns such a recipient as
# `"Display Name" [EX:/o=.../cn=...]` (a legacy distinguished name that no longer maps to an address, or a
# contact in a directory the lookup could not read); the display name is what a person can act on.
function Get-TPUnresolvedRuleSummary {
    [CmdletBinding()]
    param(
        [AllowNull()] [object[]] $Rules,
        [ValidateSet('UnresolvedRecipients', 'OrphanedRecipients')] [string] $Key = 'UnresolvedRecipients',
        [string] $Fallback = 'an unresolved recipient'
    )
    $objects = [System.Collections.Generic.List[object]]::new()
    $lines   = [System.Collections.Generic.List[string]]::new()
    foreach ($rule in @($Rules)) {
        if ($null -eq $rule) { continue }
        $names = @(@(Get-TPObjectField -Item $rule -Key $Key -Default @()) | ForEach-Object {
                $t = [string]$_
                if ($t -match '^\s*"(.*?)"\s*\[') { $Matches[1].Trim() } else { if ($t.Length -gt 60) { $t.Substring(0, 60) } else { $t } }
            } | Where-Object { $_ } | Select-Object -Unique)
        $mbx  = [string](Get-TPObjectField -Item $rule -Key 'Mailbox' -Default '')
        $name = [string](Get-TPObjectField -Item $rule -Key 'RuleName' -Default '')
        # Tri-state: a rule whose Enabled flag was not read is shown as not read,
        # never as enabled or disabled.
        $on   = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $rule -Key 'Enabled' -Default $null)
        $objects.Add([ordered]@{ DisplayName = $mbx; RuleName = $name; Enabled = $(if ($null -eq $on) { 'not read' } else { $on }); Recipients = ($names -join ', ') })
        $shown = if ($names.Count -gt 4) { (($names | Select-Object -First 4) -join ', ') + " and $($names.Count - 4) more" } else { $names -join ', ' }
        $lines.Add(("{0} rule '{1}'{2} forwards to {3}" -f $mbx, $name, $(if ($on -eq $false) { ' (disabled)' } elseif ($null -eq $on) { ' (enabled state not read)' } else { '' }), $(if ($shown) { $shown } else { $Fallback })))
    }
    [pscustomobject]@{ Objects = @($objects); Text = (@($lines | Select-Object -First 6) -join '; ') + $(if ($lines.Count -gt 6) { "; and $($lines.Count - 6) more" } else { '' }) }
}

# ── EXO-7.3 Per-User Audit Explicitly Disabled ───────────────────────────────
# Consumes EXO-Inventory.AuditDisabledMailboxes. Since Jan 2019, mailbox
# auditing is ON by default org-wide; an explicit AuditEnabled = $false is a
# deliberate override that creates an IR blind spot.
function Test-TPControlEXOAuditDisabledMailboxes {
    [CmdletBinding()] param()
    $cid = 'EXO-7.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO inventory not collected'; return
    }
    $st = Get-TPMailboxAuditBypassState -Inventory $inv
    if ($st.Kind -eq 'Bypass') {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($st.Names.Count) account(s) have a mailbox audit bypass: nothing they do in any mailbox — their own, a shared mailbox, or one they administer — is recorded. A BEC incident involving these accounts cannot be investigated.$($st.UnreadNote)" `
            -CurrentValue "$($st.Names.Count) account(s) with AuditBypassEnabled = True" -RequiredValue 'No mailbox audit bypass associations' `
            -Remediation 'For each account: Set-MailboxAuditBypassAssociation -Identity <account> -AuditBypassEnabled $false. Bypass is only appropriate for high-volume service accounts whose actions are logged elsewhere.' -AffectedObjects $st.Names
    } elseif ($st.Kind -eq 'Clean') {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail $st.Detail
    } else {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $st.Detail
    }
}

# ── EXO-7.4 Per-User SMTP AUTH Override (Legacy Auth) ────────────────────────
# Consumes EXO-Inventory.SmtpAuthEnabledPerUser. A per-mailbox
# SmtpClientAuthenticationDisabled = $false overrides the tenant-level disable
# and re-enables basic-auth SMTP — bypasses MFA and CA. Common attack surface
# for password spray against legacy mail clients and copiers/scanners.
function Test-TPControlEXOSmtpAuthExceptions {
    [CmdletBinding()] param()
    $cid = 'EXO-7.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'EXO inventory data not collected'
        return
    }
    if (-not (Test-TPSectionCollected $inv 'SmtpAuthEnabledPerUser')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'SmtpAuthEnabledPerUser was not collected; not assessed.'
        return
    }
    $st = Get-TPSmtpAuthOverrideState -Inventory $inv
    if ($st.OrgDisabled -eq $false) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'SMTP AUTH is enabled for the whole organization, so there is no tenant-level disable for a mailbox to override. Scored under EXO-1.2.'
        return
    }
    $count = $st.Count
    if ($count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "No mailbox overrides the organization SMTP AUTH setting$(if ($st.OrgDisabled -ne $true) { ' (the organization setting itself was not read)' })."
        return
    }

    # UPNs go to AffectedObjects, never into Detail (rendered verbatim).
    $affected = @($st.List | ForEach-Object {
        [ordered]@{
            DisplayName  = [string](Get-TPObjectField -Item $_ -Key 'UPN' -Default '')
            OverrideType = 'SmtpAuth'
        }
    })
    $capNote = if ($count -gt $affected.Count) { " The first $($affected.Count) are listed." } else { '' }
    $detail  = "$count mailbox(es) override the tenant-level SMTP AUTH disable — legacy auth blast radius. See AffectedObjects for the per-user list.$capNote"
    $remediation = 'For each affected mailbox: Set-CASMailbox -Identity <UPN> -SmtpClientAuthenticationDisabled $true. Recommend migrating senders to OAuth-based SMTP or the Microsoft Graph sendMail API. For multifunction devices/scanners, prefer SMTP relay via a connector with an IP allowlist, or Direct Send — neither requires SMTP AUTH.'

    if ($count -le 5) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail $detail `
            -CurrentValue "$count per-user SMTP AUTH exception(s)" `
            -RequiredValue 'Zero per-user SMTP AUTH exceptions' `
            -Remediation $remediation `
            -AffectedObjects $affected
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail $detail `
            -CurrentValue "$count per-user SMTP AUTH exception(s)" `
            -RequiredValue 'Zero per-user SMTP AUTH exceptions' `
            -Remediation $remediation `
            -AffectedObjects $affected
    }
}

# The mailbox actions Microsoft audits by default on user and shared mailboxes,
# per sign-in type (Microsoft Learn, "Manage mailbox auditing", the actions marked
# as logged by default). AttachmentAccess is left out: it is on by default and
# cannot be configured with the other actions. One definition: EXO-11.1 and its
# tests read it from here.
function Get-TPMailboxAuditDefaultAction {
    [CmdletBinding()] [OutputType([hashtable])] param()
    $common = @('ApplyRecord', 'Create', 'HardDelete', 'MailItemsAccessed', 'MoveToDeletedItems', 'SoftDelete', 'Update', 'UpdateFolderPermissions', 'UpdateInboxRules')
    return @{
        Admin    = @($common + @('Send', 'SendAs', 'SendOnBehalf', 'UpdateCalendarDelegation'))
        Delegate = @($common + @('SendAs', 'SendOnBehalf'))
        Owner    = @($common + @('Send', 'UpdateCalendarDelegation'))
    }
}

# ── EXO-11.1 Mailbox Audit Actions Configured ────────────────────────────────
# A sign-in type named in a mailbox's DefaultAuditSet audits the actions Microsoft
# manages. A customized one audits only its own list, and new default actions are
# not added to it, so it must still hold every default action. Judged on every user
# and shared mailbox read; a read cut off at its cap supports a Gap, never a pass.
function Test-TPControlEXOMailboxAuditActions {
    [CmdletBinding()] param()
    $cid = 'EXO-11.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO data not collected'; return
    }
    $status = [string](Get-TPNestedProperty -Object $exo -Path 'Data.SectionStatus.MailboxAuditActions' -Default '')
    $sec = Get-TPNestedProperty -Object $exo -Path 'Data.MailboxAuditActions' -Default $null
    if ($null -eq $sec -or $status -notin @('Collected', 'Truncated', '')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The audited mailbox actions (Get-EXOMailbox -PropertySets Audit) were not read; not assessed.'
        return
    }
    $read      = [int](Get-TPObjectField -Item $sec -Key 'MailboxesRead' -Default 0)
    # A read that returned no mailbox judged nothing: every Exchange Online
    # tenant with a licensed user has at least one, so zero is a read that saw
    # nothing (or a missing count), never a pass.
    if ($read -le 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The audited mailbox actions read returned no user or shared mailbox, so no mailbox was judged; not assessed.' `
            -CurrentValue '0 mailboxes read'
        return
    }
    $managed   = [int](Get-TPObjectField -Item $sec -Key 'ManagedCount' -Default 0)
    $truncFlag = Get-TPObjectField -Item $sec -Key 'Truncated' -Default $null
    $truncated = ($status -eq 'Truncated') -or (($truncFlag -is [bool]) -and $truncFlag)
    $defaults  = Get-TPMailboxAuditDefaultAction
    $short = [System.Collections.Generic.List[string]]::new()
    $unread = [System.Collections.Generic.List[string]]::new()
    $custom = Get-TPRuleList -Item $sec -Key 'Customized'
    foreach ($m in @($custom)) {
        if ($null -eq $m) { continue }
        $name = [string](Get-TPObjectField -Item $m -Key 'Mailbox' -Default '?')
        # Only a returned [bool] True counts; an absent flag means the
        # DefaultAuditSet was not read, so it covers no type.
        $setFlag = Get-TPObjectField -Item $m -Key 'DefaultAuditSetRead' -Default $null
        $setRead = ($setFlag -is [bool]) -and $setFlag
        $set = @(Get-TPObjectField -Item $m -Key 'DefaultAuditSet' -Default @() | ForEach-Object { [string]$_ })
        $gaps = @(); $unk = @()
        foreach ($t in @('Admin', 'Delegate', 'Owner')) {
            if ($setRead -and $t -in $set) { continue }
            $acts = Get-TPRuleList -Item $m -Key "Audit$t"
            if ($null -eq $acts) { $unk += $t; continue }
            $have = @($acts | ForEach-Object { [string]$_ })
            $missing = @($defaults[$t] | Where-Object { $_ -notin $have })
            if ($missing.Count) { $gaps += "$t missing $($missing -join ', ')" }
        }
        if ($gaps.Count) { $short.Add("$name ($($gaps -join '; '))") }
        elseif ($unk.Count) { $unread.Add("$name ($($unk -join ', ') actions not returned)") }
    }
    $scope = if ($truncated) { "the first $read user and shared mailboxes (the read stops at that cap, so the rest were not read)" } else { "all $read user and shared mailboxes" }
    $orgOff = (Get-TPNestedProperty -Object $exo -Path 'Data.OrganizationConfig.AuditDisabled' -Default $null) -eq $true
    $orgNote = if ($orgOff) { ' Organization-wide mailbox auditing is off (AuditDisabled = True), so no mailbox action is recorded at all until it is turned back on; see EXO-1.1.' } else { '' }
    $list = { param($l) "$((@($l) | Select-Object -First 25) -join '; ')$(if (@($l).Count -gt 25) { "; and $(@($l).Count - 25) more" })" }
    $req = 'Every user and shared mailbox audits Microsoft''s default actions for Admin, Delegate and Owner (DefaultAuditSet, or a customized list that includes them)'
    if ($short.Count) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "Of $scope, $($short.Count) audit a customized list that leaves out actions Microsoft audits by default, so those actions leave no mailbox audit record: $(& $list $short).$(if ($unread.Count) { " Not read: $(& $list $unread)." })$orgNote" `
            -CurrentValue "$($short.Count) of $read mailbox(es) read miss default audit actions" -RequiredValue $req -Remediation $ctrl.Remediation `
            -AffectedObjects @($short | Select-Object -First 100 | ForEach-Object { [ordered]@{ Mailbox = ($_ -replace ' \(.*$', ''); Shortfall = $_ } })
    } elseif ($unread.Count) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed. No mailbox read falls short, but the audited actions of $($unread.Count) customized mailbox(es) were not returned: $(& $list $unread).$orgNote" `
            -CurrentValue "$($unread.Count) customized mailbox(es) not read" -RequiredValue $req
    } elseif ($truncated) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed. None of $scope falls short ($managed use Microsoft's managed actions for every sign-in type), but the mailboxes after them were not read.$orgNote" `
            -CurrentValue "$read mailbox(es) read, none short; read truncated" -RequiredValue $req
    } else {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Of $scope, $managed use Microsoft's managed actions for every sign-in type and the rest audit customized lists that still include every default action.$orgNote" `
            -CurrentValue "$read mailbox(es) read, none missing a default action" -RequiredValue $req
    }
}

# ── EXO-11.2 Journal Rules Reviewed ──────────────────────────────────────────
# Advisory. A journal rule in Exchange Online sends a copy of every message it
# covers to an address outside Exchange Online (Microsoft Learn, "Journaling in
# Exchange Online"). Archiving services rely on it, so whether a destination is
# authorized is for the organization to say; the finding lists every rule that may
# be copying mail and never scores.
function Test-TPControlEXOJournalRules {
    [CmdletBinding()] param()
    $cid = 'EXO-11.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO data not collected'; return
    }
    if (-not (Test-TPSectionCollected $exo 'JournalRules')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The journal rules (Get-JournalRule) were not read; whether any rule copies mail out of the tenant is not known.'
        return
    }
    $ruleList = Get-TPRuleList -Item $exo.Data -Key 'JournalRules'
    $rules = @(@($ruleList) | Where-Object { $null -ne $_ })
    $desc = { param($r)
        $who = [string](Get-TPObjectField -Item $r -Key 'Recipient' -Default '')
        "$([string](Get-TPObjectField -Item $r -Key 'Name' -Default '?')): $([string](Get-TPObjectField -Item $r -Key 'Scope' -Default '?')) messages $(if ($who) { "to or from $who" } else { 'of every recipient' }) copied to $([string](Get-TPObjectField -Item $r -Key 'JournalEmailAddress' -Default '?'))" }
    $on  = @($rules | Where-Object { (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null) -eq $true })
    $unk = @($rules | Where-Object { $null -eq (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null) })
    if ($on.Count -eq 0 -and $unk.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "No enabled journal rule was found ($($rules.Count) rule(s) read, none enabled). Advisory: this control is never scored." `
            -CurrentValue 'No enabled journal rule'
        return
    }
    $parts = @()
    if ($on.Count)  { $parts += "Enabled: $((@($on) | ForEach-Object { & $desc $_ }) -join '; ')." }
    if ($unk.Count) { $parts += "Enabled state not returned: $((@($unk) | ForEach-Object { & $desc $_ }) -join '; ')." }
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Remediation $ctrl.Remediation `
        -Detail "Manual review required: each journal rule below sends a copy of the mail it covers to the address named, outside Exchange Online. Confirm that each destination is an archive the organization authorized. $($parts -join ' ')" `
        -CurrentValue "$($on.Count) enabled journal rule(s)$(if ($unk.Count) { ", $($unk.Count) with state not returned" })"
}
