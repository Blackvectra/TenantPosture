#Requires -Version 7.0
#
# Test-TPControlAADPrivAccess.ps1
# Evaluates AAD-3.1 "Global Administrator Count 2-4, Cloud-Only" (canonical
# control per Config/controls.json).
#
# v4.6.4: scope-of-emission contracted to AAD-3.1 ONLY. Earlier revisions of
# this file emitted findings under AAD-4.1, AAD-4.2 and AAD-4.3 with the
# wrong Title strings, colliding with the older monolithic AAD evaluator
# (Test-TPControl-AAD.ps1) which is the canonical evaluator for those IDs.
# It also emitted findings under AAD-4.4 and AAD-4.5 which are not defined in
# controls.json. All cross-emit logic was removed; this file now matches the
# EvaluatorFunction field declared in controls.json for AAD-3.1.
#
# Reads from module state:
#   Get-TPRawData -Key 'AAD-DirectoryRoles'  (Invoke-TPCollectAADRoles)
#   Get-TPRawData -Key 'AAD-PIMSchedules'    (Invoke-TPCollectAADPIM; whether
#     Graph said the tenant holds no PIM license, Test-TPPIMLicenseAbsent)
#
# NIST SP 800-53: AC-6, AC-6(5)
# MITRE ATT&CK:   T1078.004, T1098
#

function Test-TPControlAADPrivAccess {
    [CmdletBinding()] param()

    $roleRaw = Get-TPRawData -Key 'AAD-DirectoryRoles'

    if (-not $roleRaw -or -not $roleRaw.Success) {
        $detail = if ($roleRaw) { "Collector failed: $(@(Get-TPObjectField -Item $roleRaw -Key 'Exceptions' -Default @()) -join '; ')" } else { 'AAD-DirectoryRoles collector did not run.' }
        Add-TPFinding -ControlId 'AAD-3.1' -State 'NotApplicable' `
            -Category 'Identity' -Title 'Global Administrator Count 2-4, Cloud-Only' -Detail $detail
        return
    }

    # Well-known Entra ID built-in role template GUID — stable across all tenants
    $GA_ROLE_ID = '62e90394-69f5-4237-9190-012177145e10'

    # Collector (Invoke-TPCollectAADRoles) writes Data.RoleAssignments as an array
    # of hashtables with keys RoleDefinitionId / OnPremisesSyncEnabled. Read via
    # Get-TPObjectField (IDictionary-aware) — Get-TPSafeProperty is property-only
    # and returns Default for hashtables, which made every GA read $null → a
    # permanent false "0 Global Administrators" finding independent of collection.
    $allAssignments = @(Get-TPNestedProperty -Object $roleRaw -Path 'Data.RoleAssignments' -Default @())

    # The collector's Success is (assignments -OR- eligibility), so an empty
    # assignment list can survive a failed read. Counting Global Admins from it
    # would then report "fewer than 2 Global Administrators" — a false alarm on
    # a tenant that may have plenty, which is just as damaging to the report's
    # credibility as a false pass.
    $roleSection = Get-TPNestedProperty -Object $roleRaw -Path 'Data.SectionStatus.RoleAssignments' -Default $null
    if ($allAssignments.Count -eq 0 -and $null -ne $roleSection -and $roleSection -ne 'Collected') {
        Add-TPFinding -ControlId 'AAD-3.1' -State 'NotApplicable' `
            -Category 'Identity' -Title 'Global Administrator Count 2-4, Cloud-Only' `
            -Detail 'Role assignment enumeration did not complete (see Exceptions) — Global Administrator count could not be determined.'
        return
    }
    # Everyone who can act as Global Administrator: permanent AND eligible
    # (PIM), one row per principal. Counting permanent assignments only let a
    # tenant with 20 eligible GAs pass "2-8 Global Administrators".
    $pool = @($allAssignments) + @(Get-TPNestedProperty -Object $roleRaw -Path 'Data.AllPrivilegedAssignments' -Default @())
    $seenGa = [System.Collections.Generic.HashSet[string]]::new()
    $globalAdmins   = @($pool | Where-Object {
        (Get-TPObjectField -Item $_ -Key 'RoleDefinitionId') -eq $GA_ROLE_ID -and
        $seenGa.Add([string](Get-TPObjectField -Item $_ -Key 'PrincipalId' -Default (Get-TPObjectField -Item $_ -Key 'PrincipalUPN' -Default ([guid]::NewGuid().ToString()))))
    })
    # A role-assignable GROUP holding Global Administrator stands for all its
    # members. The collector reads each such group's assigned members
    # (Data.RoleGroupMembers); they count in the group's place, once each. The
    # members of a group that was not read are unknown, so the count of those
    # read is a minimum (below), and the group is named with the reason the
    # collector recorded.
    $gaGroups     = @($globalAdmins | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'PrincipalType' -Default '') -match 'group' })
    $groupMembers = Get-TPNestedProperty -Object $roleRaw -Path 'Data.RoleGroupMembers' -Default $null
    $groupSection = [string](Get-TPNestedProperty -Object $roleRaw -Path 'Data.SectionStatus.RoleGroupMembers' -Default '')
    $readGroups   = [System.Collections.Generic.List[object]]::new()
    $unreadGroups = [System.Collections.Generic.List[string]]::new()
    foreach ($g in $gaGroups) {
        $entry = Get-TPObjectField -Item $groupMembers -Key ([string](Get-TPObjectField -Item $g -Key 'PrincipalId' -Default '?')) -Default $null
        $status = [string](Get-TPObjectField -Item $entry -Key 'Status' -Default '')
        if ($status -eq 'Collected') { $readGroups.Add($g); continue }
        $reason = [string](Get-TPObjectField -Item $entry -Key 'Error' -Default '')
        if (-not $reason) {
            $reason = if ($status -eq 'Failed') { 'the read failed' }
                      elseif ($groupSection -eq 'Truncated') { 'not read: more groups hold the role than the collector reads' }
                      else { 'not read' }
        }
        $unreadGroups.Add("$([string](Get-TPObjectField -Item $g -Key 'PrincipalDisplayName' -Default '?')) ($reason)")
    }
    if ($gaGroups.Count -gt 0) {
        $direct = @($globalAdmins | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'PrincipalType' -Default '') -notmatch 'group' })
        $viaGroups = foreach ($g in $readGroups) {
            $gName = [string](Get-TPObjectField -Item $g -Key 'PrincipalDisplayName' -Default '')
            $entry = Get-TPObjectField -Item $groupMembers -Key ([string](Get-TPObjectField -Item $g -Key 'PrincipalId' -Default '?')) -Default $null
            foreach ($m in @(Get-TPObjectField -Item $entry -Key 'Members' -Default @())) {
                if ($null -eq $m) { continue }
                $mType = [string](Get-TPObjectField -Item $m -Key 'Type' -Default '')
                if ($mType -match 'group') { continue }   # transitiveMembers already lists a nested group's members
                $mId = [string](Get-TPObjectField -Item $m -Key 'Id' -Default '')
                if (-not $mId -or -not $seenGa.Add($mId)) { continue }
                @{
                    RoleDefinitionId      = $GA_ROLE_ID
                    PrincipalId           = $mId
                    PrincipalUPN          = [string](Get-TPObjectField -Item $m -Key 'UserPrincipalName' -Default '')
                    PrincipalDisplayName  = [string](Get-TPObjectField -Item $m -Key 'DisplayName' -Default '')
                    PrincipalType         = $mType
                    OnPremisesSyncEnabled = (Get-TPObjectField -Item $m -Key 'OnPremisesSyncEnabled' -Default $null)
                    ViaGroup              = $gName
                }
            }
        }
        $globalAdmins = @($direct) + @($viaGroups)
    }
    # Two to four, eligible assignments included: CIS Microsoft 365 Foundations
    # v7.0.0 1.1.3, adopted for the NRG baseline v1.1 (owner's decision,
    # 2026-10-25). CISA SCuBA MS.AAD.7.1v1 allows eight, so a pass meets both.
    $maxGa          = 4
    $gaCount        = $globalAdmins.Count
    $syncedGAs      = @($globalAdmins | Where-Object { (Get-TPObjectField -Item $_ -Key 'OnPremisesSyncEnabled') -eq $true })

    # The count is a minimum when someone could hold the role without being
    # read: a group's members were not read, the role's eligibility list was
    # not read, or a group holds the role and who is eligible for the group
    # through PIM for Groups is never read (it needs a permission the owner
    # chose not to add, 2026-12-12). PIM eligibility cannot add anyone when
    # Graph said the tenant has no PIM license (Test-TPPIMLicenseAbsent); an
    # unknown license is not absence. Above four is a Gap and a synchronized
    # holder is judged either way, saying "at least"; two to four, or fewer
    # than two, is not assessed.
    $eligSection  = Get-TPNestedProperty -Object $roleRaw -Path 'Data.SectionStatus.RoleEligibilitySchedules' -Default $null
    $eligUnread   = ($null -ne $eligSection -and $eligSection -ne 'Collected')
    $pimAbsent    = Test-TPPIMLicenseAbsent -Raw (Get-TPRawData -Key 'AAD-PIMSchedules')
    $viaGroupCnt  = @($globalAdmins | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'ViaGroup' -Default '') }).Count
    $groupNote    = if ($readGroups.Count -gt 0) { " ($viaGroupCnt through $($readGroups.Count) group(s))" } else { '' }
    $unreadWhy    = @()
    if ($unreadGroups.Count -gt 0) { $unreadWhy += "the members of $($unreadGroups.Count) group(s) holding the role were not read ($($unreadGroups -join '; '))" }
    if ($eligUnread -and -not $pimAbsent) { $unreadWhy += 'the list of who is eligible for the role through PIM was not read' }
    # PIM for Groups is not read by design, so a re-run cannot resolve it: when
    # it is the only reason, the finding asks for manual verification (the
    # Assessment Scope section files it there, not as a collection gap).
    $designWhy    = if ($gaGroups.Count -gt 0 -and -not $pimAbsent) { "who is eligible for membership of the $($gaGroups.Count) group(s) holding the role through PIM for Groups is not read by this assessment" } else { '' }
    $why          = @($unreadWhy) + @($designWhy | Where-Object { $_ })
    $countIsMin   = $why.Count -gt 0
    $minNote      = if ($countIsMin) { "At least $gaCount Global Administrator(s) were read$groupNote, but $($why -join ', and '), so the number may be higher." } else { '' }
    $confirm      = 'confirm in Entra admin center (Roles and administrators, Global Administrator, Eligible assignments, and Privileged Identity Management, Groups) that at most 4 accounts can act as Global Administrator.'
    if ($countIsMin -and $gaCount -le $maxGa -and ($syncedGAs.Count -eq 0 -or $gaCount -lt 2)) {
        $detail = if ($unreadWhy.Count -gt 0) { "$minNote Not assessed: $confirm" }
                  else { "$minNote This requires manual verification: $confirm" }
        Add-TPFinding -ControlId 'AAD-3.1' -State 'NotApplicable' `
            -Category 'Identity' -Title 'Global Administrator Count 2-4, Cloud-Only' `
            -FrameworkIds (Get-TPFrameworkCitations -ControlId 'AAD-3.1') `
            -CurrentValue "At least $gaCount Global Administrator(s)$groupNote$(if ($syncedGAs.Count) { ", $($syncedGAs.Count) synchronized from on-premises" })." `
            -Detail $detail
        return
    }

    # Satisfied  = count in [2..8] AND zero on-prem-synced GA
    # Partial    = count in [2..8] but at least one synced GA (correct count, wrong source)
    # Gap        = count outside [2..8]
    if ($gaCount -ge 2 -and $gaCount -le $maxGa -and $syncedGAs.Count -eq 0) {
        Add-TPFinding -ControlId 'AAD-3.1' -State 'Satisfied' `
            -Category 'Identity' -Title 'Global Administrator Count 2-4, Cloud-Only' `
            -Severity 'High' `
            -CurrentValue "$gaCount Global Administrator(s) (permanent and eligible)$groupNote, all cloud-only." `
            -RequiredValue 'Between 2 and 4 Global Administrators (permanent and eligible), all cloud-only (no on-prem sync)' `
            -FrameworkIds (Get-TPFrameworkCitations -ControlId 'AAD-3.1')
    }
    elseif ($gaCount -ge 2 -and $gaCount -le $maxGa -and $syncedGAs.Count -gt 0) {
        $syncedList = ($syncedGAs | Select-Object -ExpandProperty PrincipalUPN) -join ', '
        Add-TPFinding -ControlId 'AAD-3.1' -State 'Partial' `
            -Category 'Identity' -Title 'Global Administrator Count 2-4, Cloud-Only' `
            -Severity 'High' `
            -Detail "$(if ($countIsMin) { 'At least one Global Administrator' } else { 'GA count is within range but at least one GA' }) is synced from on-prem AD. On-prem AD compromise produces immediate Entra Global Admin access via Entra Connect (T1078.002).$(if ($countIsMin) { " $minNote Whether the number is within 2 to 4 is not established." })" `
            -CurrentValue "$(if ($countIsMin) { 'At least ' })$gaCount GA(s); $($syncedGAs.Count) synced from on-prem: $syncedList" `
            -RequiredValue 'All Global Administrators cloud-only (no on-prem sync)' `
            -Remediation 'Remove GA role from each synced account. Replace with dedicated cloud-only admin accounts (separate from daily-use accounts).' `
            -FrameworkIds (Get-TPFrameworkCitations -ControlId 'AAD-3.1')
    }
    elseif ($gaCount -lt 2) {
        Add-TPFinding -ControlId 'AAD-3.1' -State 'Gap' `
            -Category 'Identity' -Title 'Global Administrator Count 2-4, Cloud-Only' `
            -Severity 'High' `
            -Detail 'Fewer than 2 Global Administrators creates recovery risk. MFA device loss, account lockout, or Entra outage can produce complete loss of admin access.' `
            -CurrentValue "Global Administrator count (permanent and eligible): $gaCount" `
            -RequiredValue 'Minimum 2 Global Administrator accounts for redundancy' `
            -Remediation 'Add a second GA account as dedicated break-glass: cloud-only, unlicensed, credentials sealed offline.' `
            -FrameworkIds (Get-TPFrameworkCitations -ControlId 'AAD-3.1')
    }
    else {
        # Name every holder. A service principal or managed identity has no
        # UPN, so listing UPNs alone printed an empty entry for it: the one
        # Global Administrator that signs in with no MFA was the one left
        # unnamed. Fall back to the display name and say what kind it is.
        $gaList = @($globalAdmins | ForEach-Object {
            $upn  = [string](Get-TPObjectField -Item $_ -Key 'PrincipalUPN' -Default '')
            $name = [string](Get-TPObjectField -Item $_ -Key 'PrincipalDisplayName' -Default '')
            $type = [string](Get-TPObjectField -Item $_ -Key 'PrincipalType' -Default '')
            if (-not [string]::IsNullOrWhiteSpace($upn)) { $upn }
            elseif ($type -match 'servicePrincipal') {
                if ([string]::IsNullOrWhiteSpace($name)) { '(unnamed app)' } else { "$name (app)" }
            }
            elseif (-not [string]::IsNullOrWhiteSpace($name)) { $name }
            else { "(unnamed: $([string](Get-TPObjectField -Item $_ -Key 'PrincipalId' -Default 'no id')))" }
        }) -join ', '
        Add-TPFinding -ControlId 'AAD-3.1' -State 'Gap' `
            -Category 'Identity' -Title 'Global Administrator Count 2-4, Cloud-Only' `
            -Severity 'High' `
            -Detail "More than $maxGa Global Administrators (permanent and eligible) expands the attack surface. Each additional GA is another account that can be compromised for full tenant takeover.$(if ($countIsMin) { " $minNote" })" `
            -CurrentValue "Global Administrator count (permanent and eligible)${groupNote}: $(if ($countIsMin) { "at least " })$gaCount. Holders: $gaList" `
            -RequiredValue 'At most 4 Global Administrators, permanent and eligible together' `
            -Remediation 'Reduce to 4 or fewer, the break-glass pair included. Reassign excess to scoped roles (Exchange Admin, User Admin, Security Admin, etc.). Migrate remaining to PIM eligible where Entra ID P2 is licensed.' `
            -FrameworkIds (Get-TPFrameworkCitations -ControlId 'AAD-3.1')
    }
}
