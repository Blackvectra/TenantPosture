#Requires -Version 7.6
#
# Invoke-TPCollectAADMfaCoverage.ps1
# Dependencies: Get-TPRawData, Get-TPGraphPagesBounded, Invoke-TPGraphRequest,
#               Get-TPGraphErrorInfo, Get-TPGraphReadFailureNote, Format-TPGraphError,
#               Get-TPObjectField, Get-TPUserMfaGroupIds, Resolve-TPUserMfaCoverage
#               (Lib/Get-TPUserMfaCoverage.ps1), Set-TPRawData,
#               Register-TPException, Register-TPCoverage
#
# Purpose:  Per member account, whether MFA is enforced on its Microsoft 365
#           sign-ins, for the AI readiness review's MfaEnforced condition. No
#           control reads it: a view-only key (Get-TPCollectorCatalog ViewOnly),
#           so its completeness never moves a score or the maturity label.
# Sets:     AAD-MfaCoverage (Data.ByUpn: UPN -> Status / Reason / Basis /
#           Policies / Note; Data.Groups: group id -> read status; Data.Counts;
#           Data.SectionStatus ConditionalAccess / Groups / Roles /
#           SecurityDefaults / PerUserMfa).
# Consumes: AAD-CAPolicies (Data.Policies), AAD-Users (Data.Users),
#           AAD-DirectoryRoles (Data.RoleAssignments, Data.RoleEligibilitySchedules,
#           SectionStatus.RoleAssignments), AAD-AuthPolicies
#           (Data.SecurityDefaults.IsEnabled).
# Scopes:   Group.Read.All and Policy.Read.All, already in the tool's scope
#           list (no re-consent). GET only.
#
# Reads:
#   GET /v1.0/groups/{id}?$select=id,visibility, per group a counting policy or
#       a role assignment names (Get-TPUserMfaGroupIds) plus -ExtraGroupIds. A
#       group with HiddenMembership is recorded Hidden and not expanded.
#   GET /beta/groups/{id}/transitiveMembers?$select=id&$top=999, to the last
#       page or -MaxPagesPerGroup (Truncated). beta for the same reason as the
#       AAD-Groups collector: v1.0 omits service principals.
#   GET /beta/users/{id}/authentication/requirements (perUserMfaState), only
#       for accounts that no Conditional Access policy or Security Defaults
#       already settles, sequentially, at most -MaxPerUserReads.
#
# Data minimization: member ids are held in memory for the resolution only.
# Neither member ids nor the raw per-user MFA state reach the raw data or the
# results JSON; only each account's closed outcome and each group's read status.

function Invoke-TPCollectAADMfaCoverage {
    [CmdletBinding()]
    param(
        # Rollout groups (the readiness rules' EntraGroupId) read beside the
        # groups the policies name, so a rule can test membership of them.
        [AllowNull()] [string[]] $ExtraGroupIds,
        [ValidateRange(1, 1000)] [int] $MaxPagesPerGroup = 50,
        [ValidateRange(0, 100000)] [int] $MaxPerUserReads = 2000,
        [AllowNull()] [scriptblock] $Progress
    )

    $say = { param($m) if ($Progress) { & $Progress $m } else { Write-Verbose $m } }
    $result = [ordered]@{
        CollectorId = 'AAD-MfaCoverage'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success     = $false
        Data        = [ordered]@{
            ByUpn         = [ordered]@{}
            Groups        = [ordered]@{}
            Counts        = [ordered]@{ Accounts = 0; Meets = 0; DoesNotMeet = 0; NotAssessed = 0; GroupsRead = 0; PerUserReads = 0 }
            SectionStatus = [ordered]@{ ConditionalAccess = 'NotRun'; Groups = 'NotRun'; Roles = 'NotRun'; SecurityDefaults = 'NotRun'; PerUserMfa = 'NotRun' }
        }
    }
    $exceptions = 0

    try {
        $ca    = Get-TPRawData -Key 'AAD-CAPolicies'
        $users = Get-TPRawData -Key 'AAD-Users'
        $roles = Get-TPRawData -Key 'AAD-DirectoryRoles'
        $auth  = Get-TPRawData -Key 'AAD-AuthPolicies'

        $policiesRead = ($null -ne $ca -and ((Get-TPObjectField -Item $ca -Key 'Success' -Default $null) -eq $true))
        $policies = if ($policiesRead) { @(Get-TPObjectField -Item $ca.Data -Key 'Policies' -Default @()) } else { @() }
        $result.Data.SectionStatus.ConditionalAccess = if ($policiesRead) { 'Collected' } else { 'Failed' }

        $userList = if ($users -and ((Get-TPObjectField -Item $users -Key 'Success' -Default $null) -eq $true)) { @(Get-TPObjectField -Item $users.Data -Key 'Users' -Default @()) } else { $null }
        if ($null -eq $userList) {
            & $say 'MFA coverage: the user list was not read; nothing to resolve.'
            $result.Data.SectionStatus.Groups = 'NotRun'
            return $result
        }

        $assignments = @(); $eligibility = @(); $rolesRead = $false
        if ($roles -and ((Get-TPObjectField -Item $roles -Key 'Success' -Default $null) -eq $true)) {
            $rs = Get-TPObjectField -Item $roles.Data -Key 'SectionStatus' -Default $null
            $rolesRead = ([string](Get-TPObjectField -Item $rs -Key 'RoleAssignments' -Default 'Collected') -eq 'Collected')
            $assignments = @(Get-TPObjectField -Item $roles.Data -Key 'RoleAssignments' -Default @())
            $eligibility = @(Get-TPObjectField -Item $roles.Data -Key 'RoleEligibilitySchedules' -Default @())
        }
        $result.Data.SectionStatus.Roles = if ($rolesRead) { 'Collected' } else { 'Failed' }

        $sd = $null
        if ($auth -and ((Get-TPObjectField -Item $auth -Key 'Success' -Default $null) -eq $true)) {
            $sdBlock = Get-TPObjectField -Item $auth.Data -Key 'SecurityDefaults' -Default $null
            $raw = Get-TPObjectField -Item $sdBlock -Key 'IsEnabled' -Default $null
            if ($raw -is [bool]) { $sd = $raw }
        }
        $result.Data.SectionStatus.SecurityDefaults = if ($null -ne $sd) { 'Collected' } else { 'Failed' }

        # Groups: read status kept, member ids held in memory only.
        $groupIds = [System.Collections.Generic.List[string]]::new()
        foreach ($g in @(Get-TPUserMfaGroupIds -Policies $policies -RoleAssignments $(if ($rolesRead) { $assignments } else { @() })) + @($ExtraGroupIds)) {
            $id = [string]$g
            if ($id -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -and -not $groupIds.Contains($id.ToLowerInvariant())) { $groupIds.Add($id.ToLowerInvariant()) }
        }
        $members = @{}
        $groupFailed = $false; $groupPartial = $false
        foreach ($gid in $groupIds) {
            $enc = [uri]::EscapeDataString($gid)
            try {
                $g = Invoke-TPGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/groups/$enc`?`$select=id,visibility" -ErrorAction Stop
                if ([string](Get-TPObjectField -Item $g -Key 'visibility' -Default '') -eq 'HiddenMembership') {
                    $members[$gid] = @{ Status = 'Hidden'; MemberIds = @() }; $groupPartial = $true
                } else {
                    $n = 0
                    $page = Get-TPGraphPagesBounded -Uri "https://graph.microsoft.com/beta/groups/$enc/transitiveMembers?`$select=id&`$top=999" -MaxPages $MaxPagesPerGroup -RequestCount ([ref]$n)
                    $ids = @($page.Items | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'id' -Default '') } | Where-Object { $_ })
                    $st = if ($page.Complete) { 'Collected' } else { 'Truncated' }
                    if ($st -ne 'Collected') { $groupPartial = $true }
                    $members[$gid] = @{ Status = $st; MemberIds = $ids }
                }
            } catch {
                $groupFailed = $true
                $members[$gid] = @{ Status = 'Failed'; MemberIds = @() }
                if ($exceptions -lt 5 -and (Get-Command Register-TPException -ErrorAction SilentlyContinue)) {
                    Register-TPException -Source 'AAD-MfaCoverage' -Message "The members of a group a Conditional Access policy or role names were not read: $(Format-TPGraphError $_)."
                }
                $exceptions++
            }
            $result.Data.Groups[$gid] = $members[$gid].Status
        }
        $result.Data.Counts.GroupsRead = @($members.Values | Where-Object { $_.Status -eq 'Collected' }).Count
        $result.Data.SectionStatus.Groups = if ($groupIds.Count -eq 0) { 'Collected' } elseif ($groupFailed) { 'Failed' } elseif ($groupPartial) { 'Truncated' } else { 'Collected' }

        $resolveArgs = @{
            Policies = $policies; PoliciesRead = $policiesRead; Users = $userList
            RoleAssignments = $assignments; RolesRead = $rolesRead; RoleEligibility = $eligibility
            GroupMembers = $members; SecurityDefaultsEnabled = $sd
        }
        $records = @(Resolve-TPUserMfaCoverage @resolveArgs)

        # Per-user MFA, only for accounts nothing else settled.
        $need = @($records | Where-Object { $_.Basis -eq 'NeedsPerUserRead' -and $_.UserId })
        if ($need.Count -gt 0) {
            $state = @{}
            $read = 0; $denied = $false; $failed = $false
            foreach ($r in $need) {
                if ($denied) { $state[$r.UserId] = 'RoleMissing'; continue }
                if ($read -ge $MaxPerUserReads) { $state[$r.UserId] = 'Truncated'; continue }
                $read++
                try {
                    $resp = Invoke-TPGraphRequest -Method GET -Uri "https://graph.microsoft.com/beta/users/$([uri]::EscapeDataString($r.UserId))/authentication/requirements" -ErrorAction Stop
                    $v = [string](Get-TPObjectField -Item $resp -Key 'perUserMfaState' -Default '')
                    if ($v -in 'enabled', 'enforced', 'disabled') {
                        $state[$r.UserId] = $v
                    } else {
                        # unknownFutureValue, a new value or none: not an answer,
                        # so the section fails rather than reading as Collected.
                        # The value itself is not echoed (fixed sentence).
                        $failed = $true; $state[$r.UserId] = 'Failed'
                        if ($exceptions -lt 5 -and (Get-Command Register-TPException -ErrorAction SilentlyContinue)) {
                            Register-TPException -Source 'AAD-MfaCoverage' -Message "An account's per-user MFA state was not read: Graph returned a value other than disabled, enabled or enforced."
                        }
                        $exceptions++
                    }
                } catch {
                    $code = (Get-TPGraphErrorInfo -ErrorRecord $_).StatusCode
                    if ($code -eq 401 -or $code -eq 403) {
                        # The whole read is refused for every account; stop asking.
                        $denied = $true; $state[$r.UserId] = 'RoleMissing'
                        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                            Register-TPException -Source 'AAD-MfaCoverage' -Message (Get-TPGraphReadFailureNote -ErrorRecord $_ -Permission 'Policy.Read.All' -DelegatedRoles 'Global Reader or Authentication Policy Administrator')
                        }
                    } else {
                        $failed = $true; $state[$r.UserId] = 'Failed'
                        if ($exceptions -lt 5 -and (Get-Command Register-TPException -ErrorAction SilentlyContinue)) {
                            Register-TPException -Source 'AAD-MfaCoverage' -Message "An account's per-user MFA state was not read: $(Format-TPGraphError $_)."
                        }
                        $exceptions++
                    }
                }
            }
            $result.Data.Counts.PerUserReads = $read
            $result.Data.SectionStatus.PerUserMfa = if ($denied -or $failed) { 'Failed' } elseif ($read -lt $need.Count) { 'Truncated' } else { 'Collected' }
            $resolveArgs.PerUserState = $state
            $records = @(Resolve-TPUserMfaCoverage @resolveArgs)
        } else {
            $result.Data.SectionStatus.PerUserMfa = 'Collected'
        }
        if ($exceptions -gt 5 -and (Get-Command Register-TPException -ErrorAction SilentlyContinue)) {
            Register-TPException -Source 'AAD-MfaCoverage' -Message "$exceptions reads failed in all; the first five are recorded."
        }

        foreach ($r in $records) {
            if (-not $r.UserPrincipalName) { continue }
            $result.Data.ByUpn[$r.UserPrincipalName.ToLowerInvariant()] = [ordered]@{
                Status = $r.Status; Reason = $r.Reason; Basis = $r.Basis; Policies = @($r.Policies); Note = $r.Note
            }
            $result.Data.Counts[$r.Status]++
        }
        $result.Data.Counts.Accounts = $result.Data.ByUpn.Count
        $result.Success = $true
        & $say "MFA coverage: $($result.Data.Counts.Accounts) account(s) resolved, $($groupIds.Count) group(s) read, $($result.Data.Counts.PerUserReads) per-user read(s)."
    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-MfaCoverage' -Message "MFA coverage was not resolved: $(Format-TPGraphError $_)."
        }
    } finally {
        if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) { Set-TPRawData -Key 'AAD-MfaCoverage' -Data $result }
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            $open = @($result.Data.SectionStatus.Values | Where-Object { $_ -ne 'Collected' }).Count
            $status = if (-not $result.Success) { 'Failed' } elseif ($open -gt 0) { 'Partial' } else { 'Collected' }
            Register-TPCoverage -Family 'AAD-MfaCoverage' -Status $status -Note "$($result.Data.Counts.Accounts) account(s); $($result.Data.Counts.NotAssessed) not assessed"
        }
    }
    return $result
}
