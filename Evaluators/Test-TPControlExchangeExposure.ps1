#Requires -Version 7.6
#
# Test-TPControlExchangeExposure.ps1
# Evaluates two Exchange Online settings that decide what reaches or leaves a
# mailbox outside the normal path. SCORING ONLY — no API calls.
#
#   EXO-12.1  Direct Send rejected (CIS Microsoft 365 v7.0.0 6.5.5)
#   EXO-12.2  Outlook on the web attachments limited on unmanaged devices
#
# Consumes: EXO-MailboxConfig (OrganizationConfig.RejectDirectSend,
#           OwaMailboxPolicies.ConditionalAccessPolicy), AAD-CAPolicies (Policies),
#           AAD-AuthPolicies (SecurityDefaults, through Get-TPSecurityDefaultsState)
# Cmdlets / scopes behind the data (collectors): Get-OrganizationConfig,
#           Get-OwaMailboxPolicy; Graph Policy.Read.All
#
# Microsoft Learn:
#   https://learn.microsoft.com/exchange/mail-flow-best-practices/how-to-set-up-a-multifunction-device-or-application-to-send-email-using-microsoft-365-or-office-365
#   https://learn.microsoft.com/powershell/module/exchangepowershell/set-organizationconfig
#   https://learn.microsoft.com/security/zero-trust/zero-trust-identity-device-access-policies-exchange
#
# NIST SP 800-53: SI-8, SC-7, AC-19, AC-20
#

# ── EXO-12.1 Direct Send rejected (CIS 6.5.5) ────────────────────────────────
# Direct Send is unauthenticated mail to the tenant's own MX host from one of its
# accepted domains. Learn: "Messages are just like anonymous email from the
# internet", and "Most customers don't need to use Direct Send."
function Test-TPControlEXODirectSend {
    [CmdletBinding()] param()
    $cid = 'EXO-12.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success -or -not (Test-TPSectionCollected $exo 'OrganizationConfig')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The Exchange organization configuration was not collected; not assessed.'
        return
    }
    $v = ConvertTo-TPTriStateBool (Get-TPNestedProperty -Object $exo -Path 'Data.OrganizationConfig.RejectDirectSend' -Default $null)
    if ($null -eq $v) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'RejectDirectSend was not returned by Get-OrganizationConfig (or the results file predates the read); not assessed.'
    } elseif ($v) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'Exchange Online rejects Direct Send: unauthenticated mail that claims to come from one of the organization''s own domains is refused unless it arrives through a configured connector.' `
            -CurrentValue 'RejectDirectSend = True'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'Exchange Online accepts Direct Send: anyone on the internet can send mail to this organization''s users that claims to come from one of its own domains, without signing in. Such mail is still filtered, but it looks internal to the person who receives it.' `
            -CurrentValue 'RejectDirectSend = False' -RequiredValue 'RejectDirectSend = True' -Remediation $ctrl.Remediation
    }
}

# Whether a policy's application condition reaches Exchange Online, or may: one
# with an application filter is let through and judged apart, because which
# applications match the filter is not read (Test-TPCAApplicationFilter).
function Test-TPCAReachesExchange {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Policy)
    $names = @('Office365', '00000002-0000-0ff1-ce00-000000000000')
    $out = @(Get-TPCAPolicyList -Policy $Policy -Path 'Conditions.Applications.Exclude')
    if (@($out | Where-Object { $_ -in $names }).Count -gt 0) { return $false }
    if (Test-TPCAApplicationFilter -Policy $Policy) { return $true }
    return @(Get-TPCAIncludedApps -Policy $Policy | Where-Object { $_ -eq 'All' -or $_ -in $names }).Count -gt 0
}

# Whether a policy's device filter leaves every unmanaged device inside it: no
# filter, or one that only sets aside compliant or hybrid-joined devices.
function Test-TPCAFilterKeepsUnmanaged {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Policy)
    $mode = [string](Get-TPNestedProperty -Object $Policy -Path 'Conditions.Devices.FilterMode' -Default '')
    if (-not $mode) { return $true }
    if ($mode -ne 'exclude') { return $false }
    $rule = [string](Get-TPNestedProperty -Object $Policy -Path 'Conditions.Devices.FilterRule' -Default '')
    if (-not $rule) { return $false }
    $clause = '^\(*\s*(device\.isCompliant\s+-eq\s+"?True"?|device\.trustType\s+-eq\s+"ServerAD")\s*\)*$'
    return @(($rule -split '(?i)\s+-or\s+') | Where-Object { $_.Trim() -notmatch $clause }).Count -eq 0
}

# ── EXO-12.2 Outlook on the web attachments limited on unmanaged devices ─────
# Two parts work together (Learn, "Recommended policies for Exchange Online"):
# the mailbox policy's ConditionalAccessPolicy, where ReadOnly "allows viewing but
# not downloading attachments" and ReadOnlyPlusAttachmentsBlocked "blocks viewing
# attachments", and a Conditional Access policy for Exchange Online with the
# session control "Use app enforced restrictions". Either alone does nothing.
# A Conditional Access policy that keeps unmanaged devices out of Exchange Online
# altogether (it requires a compliant or hybrid-joined device, or blocks every
# other device) is stricter, and counts whatever the mailbox policies say.
function Test-TPControlEXOOwaUnmanagedAttachments {
    [CmdletBinding()] param()
    $cid = 'EXO-12.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $req = 'ConditionalAccessPolicy = ReadOnly or ReadOnlyPlusAttachmentsBlocked on every Outlook on the web mailbox policy, and an enabled Conditional Access policy using app-enforced restrictions for all users on Exchange Online'
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail 'Attachments can be downloaded from Outlook on the web to an unmanaged device: the mailbox policy setting that limits this works only with a Conditional Access policy using app-enforced restrictions.' `
            -CurrentValue 'Security Defaults enabled; no Conditional Access policy in force' -RequiredValue $req -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Conditional Access policies were not collected; not assessed.'; return
    }
    $enabled = @(@(Get-TPObjectField -Item $ca.Data -Key 'Policies' -Default @()) | Where-Object { $null -ne $_ -and (Get-TPCAPolicyState -Policy $_) -eq 'enabled' -and (Test-TPCAReachesExchange -Policy $_) })
    $restrict = @($enabled | Where-Object { (Get-TPNestedProperty -Object $_ -Path 'SessionControls.ApplicationEnforcedRestrictions' -Default $null) -eq $true })
    $keepOut  = @($enabled | Where-Object {
        (Test-TPCAGrantRequires -Policy $_ -Any @('compliantDevice', 'domainJoinedDevice')) -or
        ([string](Get-TPNestedProperty -Object $_ -Path 'Conditions.Devices.FilterMode' -Default '') -eq 'exclude' -and (Test-TPCAFilterKeepsUnmanaged -Policy $_) -and
         @(Get-TPCAPolicyList -Policy $_ -Path 'GrantControls.BuiltInControls') -contains 'block')
    })
    # Judged on Exchange Online in a browser, so an application condition narrower
    # than every application is expected; a device filter is judged above.
    $judge = {
        param($Policies)
        $c = Get-TPCAEffectiveCoverage -Policies @($Policies | Where-Object { Test-TPCAFilterKeepsUnmanaged -Policy $_ }) -RequiredClientAppTypes @('browser') `
            -Ignore @('applies to only some applications', 'excludes some applications', 'limited by a device filter', 'limited by an application filter')
        foreach ($p in @($Policies | Where-Object { -not (Test-TPCAFilterKeepsUnmanaged -Policy $_) })) {
            $c.Narrowed = @($c.Narrowed) + [pscustomobject]@{ Name = [string](Get-TPObjectField -Item $p -Key 'DisplayName' -Default ''); Why = 'limited by a device filter that does more than set managed devices aside' }
        }
        $c
    }
    # A policy with an application filter may or may not reach Exchange Online. It
    # never earns credit; a shortfall stands only when it holds even if it does.
    $sure = { param($Policies) @($Policies | Where-Object { -not (Test-TPCAApplicationFilter -Policy $_) }) }
    $filtered = @($enabled | Where-Object { (Test-TPCAApplicationFilter -Policy $_) -and ($_ -in $restrict -or $_ -in $keepOut) })
    $filterNote = "whether '$(@($filtered | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '?') }) -join "', '")' reaches Exchange Online: it selects applications with an application filter, and which applications match was not read."
    $outCov = & $judge @(& $sure $keepOut)
    if ($outCov.Kind -eq 'Full') {
        $cv = Get-TPCACoverageVerdict -Coverage $outCov -What 'A compliant or hybrid-joined device is required, so an unmanaged device cannot open Outlook on the web,' -Scope 'on Exchange Online'
        Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $cv.Verified -CurrentValue "Unmanaged devices kept out of Exchange Online by: $($outCov.FullNames -join ', ')" -RequiredValue $req
        return
    }
    if ($filtered.Count -and (& $judge $keepOut).Kind -eq 'Full') {
        Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -NotEstablished @($filterNote) -RequiredValue $req
        return
    }

    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success -or -not (Test-TPSectionCollected $exo 'OwaMailboxPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Outlook on the web mailbox policies were not collected; not assessed.'; return
    }
    $pols = @(@(Get-TPObjectField -Item $exo.Data -Key 'OwaMailboxPolicies' -Default @()) | Where-Object { $null -ne $_ })
    if ($pols.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'No Outlook on the web mailbox policy was returned; not assessed.'; return
    }
    $limited = @(); $open = @(); $unread = @()
    foreach ($p in $pols) {
        $n = [string](Get-TPObjectField -Item $p -Key 'Name' -Default '?')
        $v = [string](Get-TPObjectField -Item $p -Key 'ConditionalAccessPolicy' -Default '')
        if ($v -in 'ReadOnly', 'ReadOnlyPlusAttachmentsBlocked') { $limited += "$n ($v)" }
        elseif ($v -eq 'Off') { $open += $n }
        else { $unread += "$n ($(if ($v) { "'$v', not a documented value" } else { 'not returned' }))" }
    }
    $verified = @(); $short = @(); $unknown = @(); $affected = @(); $state = 'Auto'
    if ($open.Count) {
        $short += "ConditionalAccessPolicy is Off (Microsoft's default) on: $($open -join ', '), so mailboxes under it can download attachments to an unmanaged device (which mailboxes that is, is not read)."
        foreach ($n in $open) { $affected += [ordered]@{ DisplayName = $n; Shortfall = 'ConditionalAccessPolicy = Off' } }
    }
    if ($unread.Count) { $unknown += "ConditionalAccessPolicy on $($unread -join ', ')." }
    if ($limited.Count) { $verified += "Attachments are limited on unmanaged devices by the mailbox policies: $($limited -join ', ')." } elseif ($open.Count) { $state = 'Gap' }

    # Both kinds of policy together: an account outside one may be inside the other.
    $both = @($restrict) + @($keepOut | Where-Object { $_ -notin $restrict })
    $cov = & $judge @(& $sure $both)
    $mayCov = if ($filtered.Count) { & $judge $both } else { $null }
    if ($mayCov -and $cov.Kind -ne 'Full' -and $mayCov.Kind -ne 'None') {
        $mayCv = Get-TPCACoverageVerdict -Coverage $mayCov -What 'App-enforced restrictions (or a managed-device requirement) apply' -Scope 'on Exchange Online'
        if ($cov.Kind -ne 'None') { $verified += @((Get-TPCACoverageVerdict -Coverage $cov -What 'App-enforced restrictions (or a managed-device requirement) apply' -Scope 'on Exchange Online').Verified) }
        $short += @($mayCv.Shortfalls); $unknown += @($mayCv.NotEstablished) + @($filterNote); $affected += @($mayCv.AffectedObjects)
    } elseif ($cov.Kind -eq 'None' -and @($cov.Narrowed).Count -eq 0) {
        $short += 'No enabled Conditional Access policy uses app-enforced restrictions for Exchange Online, so nothing enforces the mailbox policy setting.'
        $state = 'Gap'
    } else {
        $cv = Get-TPCACoverageVerdict -Coverage $cov -What 'App-enforced restrictions (or a managed-device requirement) apply' -Scope 'on Exchange Online'
        $verified += @($cv.Verified); $short += @($cv.Shortfalls); $unknown += @($cv.NotEstablished); $affected += @($cv.AffectedObjects)
        if ($cov.Kind -eq 'None') { $state = 'Gap' }
    }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished $unknown `
        -ShortfallState $state -AffectedObjects $affected `
        -CurrentValue "Mailbox policies limited: $($limited.Count) of $($pols.Count); Conditional Access coverage: $($cov.Kind)$(if (@($cov.Names).Count) { ' by ' + (@($cov.Names) -join ', ') })" `
        -RequiredValue $req
}
