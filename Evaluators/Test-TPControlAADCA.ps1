#Requires -Version 7.6
#
# Test-TPControlAADCA.ps1
# Evaluates AAD-2.1 "Conditional Access Policies Deployed" (canonical control
# per Config/controls.json).
#
# v4.6.4: scope-of-emission contracted to AAD-2.1 ONLY. Earlier revisions of
# this file emitted findings under AAD-2.3, AAD-3.1, AAD-3.2, AAD-3.3, AAD-3.4,
# AAD-3.5 and AAD-3.6 with the wrong Title strings, colliding with the older
# monolithic AAD evaluator (Test-TPControl-AAD.ps1) which is the canonical
# evaluator for those IDs. The cross-emit logic was removed; this file now
# matches the EvaluatorFunction field declared in controls.json for AAD-2.1.
#
# Reads from module state:
#   Get-TPRawData -Key 'AAD-CAPolicies'  (Invoke-TPCollectAADCAPolicies)
#   Security Defaults via Get-TPSecurityDefaultsState (AAD-AuthPolicies)
#
# NIST SP 800-53: AC-17, IA-2
# MITRE ATT&CK:   T1078, T1110
#

function Test-TPControlAADCA {
    [CmdletBinding()] param()

    $cit = Get-TPFrameworkCitations -ControlId 'AAD-2.1'
    $sd  = Get-TPSecurityDefaultsState

    # While Security Defaults is enabled no CA policy can be turned on, so
    # this control's requirement cannot be met and the answer is already
    # known: a Gap, stating what Security Defaults does provide rather than
    # "password-only". Runs before the CA gate, since CA data cannot change it.
    if ($sd -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId 'AAD-2.1' -Category 'Identity' -Title 'Conditional Access Policies Deployed' -FrameworkIds $cit `
            -State 'Gap' -Severity 'High' `
            -Detail 'Conditional Access is not in use. Security Defaults covers part of the baseline this control tracks: legacy authentication is blocked (AAD-1.1), every user must register for MFA and is prompted when Microsoft decides it is necessary (AAD-1.2), and 16 administrator roles must complete MFA at every sign-in, with no requirement that the method be phishing-resistant (AAD-1.3). Security Defaults cannot be scoped, cannot exclude emergency access accounts, has no report-only mode, and offers none of the Conditional Access conditions and controls (device compliance, locations, risk, session controls).' `
            -CurrentValue 'Security Defaults enabled; 0 Conditional Access policies in force' `
            -RequiredValue 'At least 3 enabled CA policies covering (1) block legacy auth, (2) MFA all users, (3) MFA / phishing-resistant MFA for admin roles' `
            -Remediation 'Deploy at minimum: (1) block legacy auth, (2) require MFA all users, (3) phishing-resistant MFA for admin roles.' -NeedsConditionalAccess
        return
    }

    $caRaw = Get-TPRawData -Key 'AAD-CAPolicies'

    if (-not $caRaw -or -not $caRaw.Success) {
        $detail = if ($caRaw) { "CA collector failed: $(@(Get-TPObjectField -Item $caRaw -Key 'Exceptions' -Default @()) -join '; ')" } else { 'AAD-CAPolicies collector did not run.' }
        Add-TPFinding -ControlId 'AAD-2.1' -State 'NotApplicable' `
            -Category 'Identity' -Title 'Conditional Access Policies Deployed' -Detail $detail
        return
    }

    $policies = @($caRaw.Data['Policies'])
    $enabled  = @($policies | Where-Object { $_.State -eq 'enabled' })

    # Three canonical coverage tracks per controls.json description:
    #   (1) Block legacy authentication
    #   (2) Require MFA for all users / all cloud apps
    #   (3) Phishing-resistant MFA / MFA for admin roles
    # Legacy block for ALL users on the 'other' client type, as AAD-1.1 reads
    # it. "Requires MFA" is the one rule AAD-1.2 reads (Get-TPCAGrantMfaRequirement):
    # the mfa control, or an authentication strength whose requirementsSatisfied
    # is 'mfa'; a strength's id alone is not MFA. MFA for admins: an all-users
    # policy also provides it. A track that hangs on a strength whose requirement
    # was not returned is named as not assessed, never credited.
    # A track is earned by a policy that nothing narrows: one limited to an application, a
    # location, a platform, a device filter, a risk level or some client types leaves the
    # other sign-ins open (Get-TPCANarrowing). The administrator track needs policies that
    # cover, between them, every role Microsoft names as a minimum (Get-TPCAAdminCoverage);
    # a policy for one role used to earn it. Users and groups a policy excludes are judged
    # by AAD-1.1, AAD-1.2 and AAD-1.3, which name them, not here. A policy that earns no
    # track is named with the reason.
    $types   = Get-TPCAInteractiveClientAppTypes
    $legacy  = @($enabled | Where-Object { Test-TPCABlocksLegacyAuth -Policy $_ })
    $mfaRule = @($enabled | ForEach-Object { [pscustomobject]@{ Policy = $_; Rule = (Get-TPCAGrantMfaRequirement -Policy $_); Why = @(Get-TPCANarrowing -Policy $_ -RequiredClientAppTypes $types) } } | Where-Object { $_.Rule -ne 'NotRequired' })
    $blockLegacy     = @($legacy | Where-Object { @(Get-TPCANarrowing -Policy $_).Count -eq 0 }).Count -gt 0
    $mfaAllUsers     = @($mfaRule | Where-Object { $_.Rule -eq 'Required' -and $_.Why.Count -eq 0 }).Count -gt 0
    $allUsersNotRead = @($mfaRule | Where-Object { $_.Rule -eq 'NotRead' -and $_.Why.Count -eq 0 } | ForEach-Object { $_.Policy })
    $roleRule  = @($mfaRule | Where-Object { @(Get-TPNestedProperty -Object $_.Policy -Path 'Conditions.Users.IncludeRoles' -Default @() | Where-Object { $_ }).Count -gt 0 })
    $admins    = Get-TPCAAdminCoverage -Policies @($roleRule | Where-Object { $_.Rule -eq 'Required' } | ForEach-Object { $_.Policy })
    $mfaAdmins = $mfaAllUsers -or $admins.Covers
    # Role policies whose strength requirement was not read, when they would complete the
    # administrator track if the strength requires MFA.
    $roleNotRead = @($roleRule | Where-Object { $_.Rule -eq 'NotRead' -and $_.Policy -notin $allUsersNotRead } | ForEach-Object { $_.Policy })
    if ($roleNotRead.Count -gt 0 -and -not (Get-TPCAAdminCoverage -Policies @($roleRule | ForEach-Object { $_.Policy })).Covers) { $roleNotRead = @() }

    # "'<policy>' for <track> (<why>)", for each track no policy earns.
    $uncounted = @()
    $userScope = 'applies to only some users, groups or roles'
    $nameOf = { param($p) [string](Get-TPObjectField -Item $p -Key 'DisplayName' -Default '?') }
    if (-not $blockLegacy) {
        # Only a policy that blocks; AAD-1.1 names the grants that stop legacy clients as a side effect.
        foreach ($p in @($legacy | Where-Object { Test-TPCAGrantRequires -Policy $_ -Any @('block') })) { $uncounted += "'$(& $nameOf $p)' for block-legacy-auth ($(@(Get-TPCANarrowing -Policy $p) -join '; '))" }
    }
    foreach ($r in $mfaRule) {
        $isRole = $r -in $roleRule
        if ($mfaAllUsers -or ($isRole -and $mfaAdmins) -or $r.Policy -in $allUsersNotRead -or $r.Policy -in $roleNotRead) { continue }
        $why = @($r.Why | Where-Object { -not ($isRole -and $_ -eq $userScope) })
        if ($isRole -and $why.Count -eq 0) { $why = @("with every other counted policy, leaves out these administrator roles: $(@($admins.Missing) -join ', ')") }
        $uncounted += "'$(& $nameOf $r.Policy)' for $(if ($isRole) { 'mfa-admin-roles' } else { 'mfa-all-users' }) ($($why -join '; '))"
    }

    $tracks = @()
    if ($blockLegacy) { $tracks += 'block-legacy-auth' }
    if ($mfaAllUsers) { $tracks += 'mfa-all-users' }
    if ($mfaAdmins)   { $tracks += 'mfa-admin-roles' }
    $covered = $tracks.Count
    $unreadTracks = @()
    if (-not $mfaAllUsers -and $allUsersNotRead.Count -gt 0) { $unreadTracks += 'mfa-all-users' }
    if (-not $mfaAdmins -and ($allUsersNotRead.Count + $roleNotRead.Count) -gt 0) { $unreadTracks += 'mfa-admin-roles' }
    $unreadNote = ''
    if ($unreadTracks.Count -gt 0) {
        $unreadPols = @($allUsersNotRead) + @(if ($unreadTracks -contains 'mfa-admin-roles') { $roleNotRead })
        $unreadNote = "whether $($unreadTracks -join ' and ') $(if ($unreadTracks.Count -eq 1) { 'is' } else { 'are' }) covered, which hangs on $(Get-TPCAMfaNotReadText -Policies $unreadPols)"
    }

    if ($enabled.Count -eq 0) {
        Add-TPFinding -ControlId 'AAD-2.1' -State 'Gap' `
            -Category 'Identity' -Title 'Conditional Access Policies Deployed' `
            -Severity 'High' `
            -Detail $(if ($sd -eq $false) { 'No enabled Conditional Access policies found, and Security Defaults is disabled.' } else { 'No enabled Conditional Access policies found. Security Defaults: not read.' }) `
            -CurrentValue '0 enabled CA policies' `
            -RequiredValue 'At least 3 enabled CA policies covering (1) block legacy auth, (2) MFA all users, (3) MFA / phishing-resistant MFA for admin roles' `
            -Remediation 'Deploy at minimum: (1) block legacy auth, (2) require MFA all users, (3) phishing-resistant MFA for admin roles. Stage each in report-only mode first.' `
            -FrameworkIds $cit
    }
    elseif ($covered + $unreadTracks.Count -ge 3) {
        # The three tracks are a proxy. The expected state is the NRG baseline policy set,
        # an approved list (Config/tp-standards.json RequiredConditionalAccessTemplates,
        # empty until approved) judged against the Conditional Access view's own
        # Enforced / Similar / Missing status per template.
        # A track that hangs on a strength whose requirement was not read may be
        # covered, so it is named, never credited: the approved set is still judged
        # and a shortfall in it is reported whichever way the strength reads (with
        # the unread tracks covered or not, the verdict is then Partial).
        $verified = @(if ($unreadTracks.Count -eq 0) { "$($enabled.Count) enabled CA policies cover the legacy-auth block, MFA for all users and admin MFA ($($tracks -join ', '))." }
                      else { "Coverage tracks satisfied: $($tracks -join ', ')." })
        $short = @(); $unknown = @(if ($unreadNote) { $unreadNote })
        $wanted = @((Get-TPStandards).RequiredConditionalAccessTemplates)
        if ($wanted.Count -eq 0) {
            $unknown += 'whether the NRG baseline policy set is deployed, because none is approved (Config/tp-standards.json RequiredConditionalAccessTemplates is empty). The three tracks above are a proxy.'
        } else {
            $view = $null
            try { $view = Get-TPConditionalAccessView } catch { $view = $null }
            $rows = if ($view -and (Get-TPObjectField -Item $view -Key 'ReadStatus' -Default '') -eq 'Collected') { @(Get-TPObjectField -Item $view -Key 'Baseline' -Default @()) } else { @() }
            $enf = @(); $notEnf = @(); $unk = @()
            # Templates not read for the same reason share one statement of it, and
            # the strength the unread tracks already name is not repeated.
            $notReadBy = [ordered]@{}
            foreach ($id in $wanted) {
                $row = @($rows | Where-Object { (Get-TPObjectField -Item $_ -Key 'Id' -Default '') -eq $id } | Select-Object -First 1)
                if ($row.Count -eq 0) { $unk += "$id (unknown template or not evaluated)"; continue }
                $st = [string](Get-TPObjectField -Item $row[0] -Key 'Status' -Default '')
                if ($st -eq 'Enforced') { $enf += $id }
                elseif ($st -eq 'NotRead') {
                    $why = [string](Get-TPObjectField -Item $row[0] -Key 'Note' -Default '')
                    $why = if ($why) { $why.TrimEnd('.') } else { 'Conditional Access state not read' }
                    if (-not $notReadBy.Contains($why)) { $notReadBy[$why] = @() }
                    $notReadBy[$why] += $id
                }
                else { $notEnf += "$id ($st)" }
            }
            foreach ($why in $notReadBy.Keys) {
                $named = $unreadNote -and $unreadNote.IndexOf($why, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                $unk += "$($notReadBy[$why] -join ', ') ($(if ($named) { 'the authentication strength named above' } else { $why }))"
            }
            if ($enf.Count)    { $verified += "Required NRG policies enforced: $($enf -join ', ')." }
            if ($notEnf.Count) { $short += "Required NRG policies not enforced: $($notEnf -join '; ') (report-only, narrower or missing policies do not count)." }
            if ($unk.Count)    { $unknown += "required NRG policies that could not be evaluated: $($unk -join '; ')." }
        }
        Add-TPExpectedStateFinding -ControlId 'AAD-2.1' -Control ([pscustomobject]@{ Category = 'Identity'; Title = 'Conditional Access Policies Deployed'; Severity = 'High'; Remediation = 'Deploy the approved NRG Conditional Access policy set. Stage each in report-only mode first, then enforce.' }) `
            -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished $unknown `
            -CurrentValue "$($enabled.Count) enabled CA policies. Coverage tracks satisfied: $($tracks -join ', ')." `
            -RequiredValue 'The approved NRG Conditional Access policy set, enabled (report-only does not count)'
    }
    else {
        $missing = @('block-legacy-auth','mfa-all-users','mfa-admin-roles') | Where-Object { $_ -notin $tracks -and $_ -notin $unreadTracks }
        # Policies that cover none of the baseline tracks are not part of the
        # baseline: that is a Gap, not half credit. A track not read is named and
        # never credited, so with none covered the Gap stands.
        $state = if ($covered -eq 0) { 'Gap' } else { 'Partial' }
        Add-TPFinding -ControlId 'AAD-2.1' -State $state `
            -Category 'Identity' -Title 'Conditional Access Policies Deployed' `
            -Severity 'High' `
            -Detail "CA policies are deployed but baseline coverage is incomplete. Missing track(s): $($missing -join ', ').$(if ($unreadNote) { " Not assessed: $unreadNote" })$(if ($uncounted.Count -gt 0) { " Limited, so not counted: $($uncounted -join '; ')." }) See AAD-1.1, AAD-1.2 and AAD-1.3 for per-track detail." `
            -CurrentValue "$($enabled.Count) enabled CA policies. Coverage tracks satisfied: $($tracks -join ', ')." `
            -RequiredValue 'Coverage on all three tracks: block-legacy-auth, mfa-all-users, mfa-admin-roles' `
            -Remediation 'Add CA policies to close missing tracks. Verify MFA registration (>= 95%) before enforcing universal MFA.' `
            -FrameworkIds $cit
    }
}
