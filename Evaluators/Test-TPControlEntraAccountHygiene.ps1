#Requires -Version 7.6
#
# Test-TPControlEntraAccountHygiene.ps1
# Evaluates how administrator and user accounts are set up in Microsoft Entra ID.
# SCORING ONLY — no API calls.
#
#   AAD-18.1  Administrators cannot use self-service password reset
#   AAD-18.2  No account left on per-user MFA (CIS Microsoft 365 v7.0.0 5.1.2.1)
#   AAD-18.3  Administrator accounts hold no application license (CIS 1.1.4)
#
# Consumes: AAD-AuthPolicies (AuthorizationPolicy.AllowedToUseSSPR), AAD-PerUserMfa,
#           AAD-DirectoryRoles (RoleDefinitions, RoleAssignments,
#           RoleEligibilitySchedules, RoleGroupMembers), AAD-Users (Users),
#           AAD-Inventory (SubscribedSkus, InactiveSkuIds)
# Scopes behind the data (collectors): Policy.Read.All, User.Read.All,
#           RoleManagement.Read.Directory, Organization.Read.All
#
# Microsoft Learn:
#   https://learn.microsoft.com/entra/identity/authentication/concept-sspr-policy
#   https://learn.microsoft.com/entra/identity/authentication/howto-mfa-userstates
#   https://learn.microsoft.com/microsoft-365/enterprise/protect-your-global-administrator-accounts
#   https://learn.microsoft.com/entra/identity/users/licensing-service-plan-reference
#
# NIST SP 800-53: IA-2(1), IA-5(1), AC-6(5)
#

# ── AAD-18.1 Administrators cannot use self-service password reset ───────────
# Learn, "Administrator reset policy differences": "By default, administrator
# accounts are enabled for self-service password reset, and a strong default
# two-gate password reset policy is enforced", and "You can disable the use of
# SSPR for administrator accounts by setting the value of the AllowedToUseSspr
# property on the tenant authorization policy to false."
function Test-TPControlAADAdminSSPR {
    [CmdletBinding()] param()
    $cid = 'AAD-18.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $raw = Get-TPRawData -Key 'AAD-AuthPolicies'
    $v = if ($raw -and $raw.Success) { ConvertTo-TPTriStateBool (Get-TPNestedProperty -Object $raw -Path 'Data.AuthorizationPolicy.AllowedToUseSSPR' -Default $null) } else { $null }
    if ($null -eq $v) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'allowedToUseSSPR (Entra authorization policy) was not collected; not assessed.'
    } elseif (-not $v) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'Administrators cannot reset their own password; another administrator has to do it.' -CurrentValue 'allowedToUseSSPR = False'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'Administrators can reset their own password (Microsoft''s default). Microsoft normally asks an administrator for two verification methods, so whoever controls those two methods can take over the account without its password.' `
            -CurrentValue 'allowedToUseSSPR = True' -RequiredValue 'allowedToUseSSPR = False' -Remediation $ctrl.Remediation
    }
}

# ── AAD-18.2 No account left on per-user MFA (CIS 5.1.2.1) ───────────────────
# Learn, "Enable per-user Microsoft Entra multifactor authentication": "Don't
# enable or enforce per-user Microsoft Entra multifactor authentication if you use
# Conditional Access policies."
function Test-TPControlAADPerUserMfa {
    [CmdletBinding()] param()
    $cid = 'AAD-18.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $raw = Get-TPRawData -Key 'AAD-PerUserMfa'
    if (-not $raw -or -not $raw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Per-user MFA states were not collected (or the results file predates the read); not assessed.'
        return
    }
    $status = [string](Get-TPNestedProperty -Object $raw -Path 'Data.SectionStatus.PerUserMfa' -Default '')
    $count  = { param($k) [int](Get-TPNestedProperty -Object $raw -Path "Data.Counts.$k" -Default 0) }
    $read = & $count 'Read'; $all = & $count 'Accounts'; $failed = & $count 'Failed'
    $left = @(@(Get-TPNestedProperty -Object $raw -Path 'Data.Accounts' -Default @()) | Where-Object { $null -ne $_ })
    $why = switch ($status) {
        'RoleMissing' { 'Graph refused the read: the signed-in account needs Global Reader or Authentication Policy Administrator beside the Policy.Read.All permission' }
        'Truncated'   { 'the read stopped at its request or time limit, or the account list was cut off' }
        'Failed'      { if ($failed -gt 0) { "$failed account(s) could not be read" } else { 'no account was returned' } }
        default       { "the read did not complete (status '$status')" }
    }
    $rest = if ($status -eq 'Collected') { '' } else { " $read of $all account(s) were read: $why." }
    if ($left.Count -gt 0) {
        $enforced = @($left | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -eq 'enforced' }).Count
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($left.Count) account(s) still have per-user MFA on ($enforced enforced, $($left.Count - $enforced) enabled). Microsoft says not to use it together with Conditional Access: it prompts whatever a policy decides. See AffectedObjects for the accounts.$rest" `
            -CurrentValue "$($left.Count) account(s) with per-user MFA enabled or enforced$(if ($rest) { " among $read read of $all" })" `
            -RequiredValue 'Per-user MFA disabled on every account' -Remediation $ctrl.Remediation `
            -AffectedObjects @($left | ForEach-Object {
                [ordered]@{ UserPrincipalName = [string](Get-TPObjectField -Item $_ -Key 'UserPrincipalName' -Default ''); PerUserMfaState = [string](Get-TPObjectField -Item $_ -Key 'State' -Default ''); UserType = [string](Get-TPObjectField -Item $_ -Key 'UserType' -Default '') } })
    } elseif ($status -eq 'Collected' -and $read -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Per-user MFA is disabled on all $read accounts, members and guests. Whether something else requires MFA of them is judged under the Conditional Access controls." `
            -CurrentValue "0 of $read accounts with per-user MFA enabled or enforced"
    } else {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "No account read so far has per-user MFA on, but that is not every account.$rest Not assessed."
    }
}

# Whether a service plan is an application an account can be attacked through:
# a mailbox, Teams, SharePoint or OneDrive, or the Office apps. Names from
# Microsoft's service plan reference. EXCHANGE_S_FOUNDATION is not a mailbox: it
# comes with Entra ID P1/P2, EMS and Power Automate Free.
function Test-TPApplicationServicePlan {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [string] $Name)
    if (-not $Name) { return $false }
    return $Name -match ('^(EXCHANGE_(S_(STANDARD|ENTERPRISE|DESKLESS|ESSENTIALS)|[BL]_STANDARD)|TEAMS1$|TEAMS_(GOV|AR_DOD|AR_GCCHIGH|DESKLESS|FREE)|MCO_TEAMS_IW$|TEAMSESS|' +
        'SHAREPOINT(STANDARD|ENTERPRISE|DESKLESS|LITE|WAC|_S_DEVELOPER)|SHAREPOINT PLAN 1G|ONEDRIVE|OFFICESUBSCRIPTION|OFFICE_BUSINESS|OFFICE_PRO_PLUS|OFFICEMOBILE)')
}

# ── AAD-18.3 Administrator accounts hold no application license (CIS 1.1.4) ──
# Learn, "Protect your global administrator accounts": use dedicated accounts for
# administration. A dedicated account needs no mailbox, Teams or Office apps, so a
# license with one of those switched on marks an account that is also used daily.
function Test-TPControlAADAdminLicenses {
    [CmdletBinding()] param()
    $cid = 'AAD-18.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $na = { param($why) Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $why }
    $roles = Get-TPRawData -Key 'AAD-DirectoryRoles'
    if (-not $roles -or -not $roles.Success -or -not (Test-TPRoleSectionCollected -Roles $roles -Section 'RoleAssignments')) { & $na 'Directory role assignments were not collected; not assessed.'; return }
    $usersRaw = Get-TPRawData -Key 'AAD-Users'
    if (-not $usersRaw -or -not $usersRaw.Success) { & $na 'The user list was not collected; not assessed.'; return }
    $inv = Get-TPRawData -Key 'AAD-Inventory'
    if (-not $inv -or -not $inv.Success -or -not (Test-TPSectionCollected $inv 'SubscribedSkus')) { & $na 'The tenant''s subscriptions were not collected, so which applications a license carries is not known; not assessed.'; return }
    $catalog = @{}
    foreach ($d in @(Get-TPNestedProperty -Object $roles -Path 'Data.RoleDefinitions' -Default @() | Where-Object { $null -ne $_ })) {
        $rid = ([string](Get-TPObjectField -Item $d -Key 'Id' -Default '')).ToLowerInvariant()
        if ($rid) { $catalog[$rid] = [string](Get-TPObjectField -Item $d -Key 'DisplayName' -Default '') }
    }
    if ($catalog.Count -eq 0) { & $na 'The tenant role catalog (role definitions) was not read, so which assignments belong to an administrator role could not be established; not assessed.'; return }

    # Who holds an administrator role: id -> UPN, roles.
    $holders = [ordered]@{}; $groups = [System.Collections.Generic.HashSet[string]]::new(); $readGroups = [System.Collections.Generic.HashSet[string]]::new(); $unknownRoles = [System.Collections.Generic.HashSet[string]]::new()
    $add = { param($id, $upn, $role)
        if (-not $holders.Contains($id)) { $holders[$id] = [ordered]@{ Upn = $upn; Roles = [System.Collections.Generic.HashSet[string]]::new() } }
        [void]$holders[$id].Roles.Add($role) }
    $groupMembers = Get-TPNestedProperty -Object $roles -Path 'Data.RoleGroupMembers' -Default $null
    $eligRead = Test-TPRoleSectionCollected -Roles $roles -Section 'RoleEligibilitySchedules'
    # Without a PIM license nobody can be eligible, for a role or for a group, so
    # neither unread list hides anyone (the rule AAD-3.1 uses). An unknown license
    # is not absence.
    $pimAbsent = Test-TPPIMLicenseAbsent -Raw (Get-TPRawData -Key 'AAD-PIMSchedules')
    $rows = @(Get-TPNestedProperty -Object $roles -Path 'Data.RoleAssignments' -Default @())
    if ($eligRead) { $rows += @(Get-TPNestedProperty -Object $roles -Path 'Data.RoleEligibilitySchedules' -Default @()) }
    foreach ($x in @($rows | Where-Object { $null -ne $_ })) {
        $type = [string](Get-TPObjectField -Item $x -Key 'PrincipalType' -Default '')
        $prin = [string](Get-TPObjectField -Item $x -Key 'PrincipalId' -Default '')
        if ($type -match 'servicePrincipal' -or -not $prin) { continue }
        $rid = ([string](Get-TPObjectField -Item $x -Key 'RoleDefinitionId' -Default '')).ToLowerInvariant()
        if (-not $catalog.ContainsKey($rid)) { [void]$unknownRoles.Add($rid); continue }
        if (-not (Test-TPCis111RoleName $catalog[$rid])) { continue }
        if ($type -match 'group') {
            # The collector reads members only for groups holding Global Administrator.
            $entry = Get-TPObjectField -Item $groupMembers -Key $prin -Default $null
            if ([string](Get-TPObjectField -Item $entry -Key 'Status' -Default '') -ne 'Collected') { [void]$groups.Add($prin); continue }
            [void]$readGroups.Add($prin)
            foreach ($m in @(@(Get-TPObjectField -Item $entry -Key 'Members' -Default @()) | Where-Object { $null -ne $_ -and [string](Get-TPObjectField -Item $_ -Key 'Type' -Default '') -notmatch 'group|servicePrincipal' })) {
                $mid = [string](Get-TPObjectField -Item $m -Key 'Id' -Default '')
                if ($mid) { & $add $mid ([string](Get-TPObjectField -Item $m -Key 'UserPrincipalName' -Default '')) $catalog[$rid] }
            }
            continue
        }
        & $add $prin ([string](Get-TPObjectField -Item $x -Key 'PrincipalUPN' -Default '')) $catalog[$rid]
    }

    $byId = @{}
    foreach ($u in @(Get-TPNestedProperty -Object $usersRaw -Path 'Data.Users' -Default @() | Where-Object { $null -ne $_ })) { $byId[[string](Get-TPObjectField -Item $u -Key 'Id' -Default '')] = $u }
    $skus = @{}
    foreach ($s in @(Get-TPNestedProperty -Object $inv -Path 'Data.SubscribedSkus' -Default @() | Where-Object { $null -ne $_ })) { $skus[[string](Get-TPObjectField -Item $s -Key 'SkuId' -Default '')] = $s }
    $inactive = @(Get-TPNestedProperty -Object $inv -Path 'Data.InactiveSkuIds' -Default @() | ForEach-Object { [string]$_ })

    $licensed = @(); $clean = 0; $other = [System.Collections.Generic.HashSet[string]]::new(); $noUser = @(); $unread = @()
    foreach ($id in $holders.Keys) {
        $h = $holders[$id]
        $who = if ($h.Upn) { $h.Upn } else { $id }
        $u = $byId[$id]
        if ($null -eq $u) { $noUser += $who; continue }
        $lic = Get-TPObjectField -Item $u -Key 'AssignedLicensePlans' -Default $null
        if ($null -eq $lic) {
            # An empty list and a results file from before the read look alike in
            # some shapes; the license count tells them apart.
            if ((Get-TPObjectField -Item $u -Key 'LicenseCount' -Default $null) -eq 0) { $clean++ } else { $unread += $who }
            continue
        }
        $apps = @(); $unsure = $false
        foreach ($l in @(@($lic) | Where-Object { $null -ne $_ })) {
            $skuId = [string](Get-TPObjectField -Item $l -Key 'SkuId' -Default '')
            if ($skuId -and $skuId -in $inactive) { continue }
            $sku = if ($skuId) { $skus[$skuId] } else { $null }
            if ($null -eq $sku) { $unsure = $true; continue }
            $part = [string](Get-TPObjectField -Item $sku -Key 'SkuPartNumber' -Default '?')
            $plans = @(@(Get-TPObjectField -Item $sku -Key 'ServicePlans' -Default @()) | Where-Object { Test-TPApplicationServicePlan ([string]$_) })
            if ($plans.Count -eq 0) { [void]$other.Add($part); continue }
            $ids = Get-TPObjectField -Item $sku -Key 'ServicePlanIds' -Default $null
            $off = @(Get-TPObjectField -Item $l -Key 'DisabledPlanIds' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
            $on = @(); $unknownPlan = $false
            foreach ($p in $plans) {
                $planId = [string](Get-TPObjectField -Item $ids -Key ([string]$p) -Default '')
                if (-not $planId -or (Get-TPObjectField -Item $l -Key 'DisabledPlansReturned' -Default $null) -ne $true) { $unknownPlan = $true }
                elseif ($planId -notin $off) { $on += [string]$p }
            }
            if ($on.Count) { $apps += "$part ($($on -join ', '))" } elseif ($unknownPlan) { $unsure = $true } else { [void]$other.Add($part) }
        }
        if ($apps.Count) { $licensed += [ordered]@{ UserPrincipalName = $who; Roles = (@($h.Roles | Sort-Object) -join ', '); Applications = ($apps -join '; ') } }
        elseif ($unsure) { $unread += $who }
        else { $clean++ }
    }

    $v = @(); $s = @(); $n = @()
    $list = { param($x) "$(@($x | Select-Object -First 10) -join ', ')$(if (@($x).Count -gt 10) { ", and $(@($x).Count - 10) more" })" }
    if ($licensed.Count) { $s += "$($licensed.Count) account(s) holding an administrator role also have a mailbox, Teams, SharePoint, OneDrive or the Office apps, so a phishing message or a malicious file can reach the account that administers the tenant. See AffectedObjects for the accounts." }
    if ($clean) { $v += "$clean administrator account(s) have no license, or none with those applications switched on$(if ($other.Count) { " (licenses held: $(& $list @($other | Sort-Object)))" })." }
    if ($holders.Count -eq 0 -and $groups.Count -eq 0) { $v += 'No user holds an administrator role (every role whose name contains "Administrator", plus Global Reader).' }
    if ($unread.Count) { $n += "which applications the licenses of $($unread.Count) administrator account(s) carry (the results file predates the read, or the subscription or its disabled plans were not returned): $(& $list $unread)." }
    if ($noUser.Count) { $n += "the licenses of $($noUser.Count) administrator account(s) that are not in the member list, such as guests: $(& $list $noUser)." }
    if ($groups.Count) { $n += "the members of $($groups.Count) group(s) holding an administrator role (members are read only for groups holding Global Administrator)." }
    if ($readGroups.Count -and -not $pimAbsent) { $n += "accounts that are only eligible, through PIM for Groups, for membership of the $($readGroups.Count) group(s) holding Global Administrator (this assessment does not read them; check Entra admin center > Privileged Identity Management > Groups)." }
    if (-not $eligRead -and -not $pimAbsent) { $n += 'accounts that are only eligible for an administrator role through PIM (the eligibility list was not read).' }
    if ($unknownRoles.Count) { $n += "which role $($unknownRoles.Count) role definition id(s) are, because the tenant role catalog does not list them." }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $v -Shortfalls $s -NotEstablished $n -ShortfallState 'Gap' -AffectedObjects $licensed `
        -CurrentValue "Administrator accounts with application licenses: $($licensed.Count) of $($holders.Count)" `
        -RequiredValue 'No administrator account has a license with a mailbox, Teams, SharePoint, OneDrive or the Office apps switched on'
}
