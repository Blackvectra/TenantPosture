#Requires -Version 7.6
#
# TP.UserMfaCoverage.Tests.ps1
#
# Guards the per-account MFA coverage read for the AI readiness review
# (Collectors/AAD/Invoke-TPCollectAADMfaCoverage.ps1, Lib/Get-TPUserMfaCoverage.ps1
# and Get-TPCAMfaCountingPolicy in Lib/Get-TPEffectiveCoverage.ps1):
#   - the real collector runs against raw Graph shapes (a stand-in for
#     Invoke-TPGraphRequest serving group visibility, transitiveMembers pages
#     with @odata.nextLink and authentication/requirements)
#   - only an enabled policy requiring MFA for all cloud apps, with no narrowing,
#     counts; report-only and browser-only policies do not
#   - a group read that is capped or hidden makes its policy's reach unknown,
#     never "not reached"; an unread authentication strength is not assessed
#   - roles count at the tenant scope only; a PIM-eligible role is named, not
#     counted; Security Defaults asks MFA of its listed roles only
#   - per-user state is read only where nothing else decided; access denied
#     stops the reads and is named once; the read limit is ReadTruncated
#   - group member ids and the raw per-user state are never stored
#   - it is a view: it adds no finding and is a view-only collector
# Data keys consumed: synthetic Graph responses only (contoso placeholders).
# Graph scopes / cmdlets: none (Invoke-TPGraphRequest is replaced in the module).

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:Mod = Get-Module TenantPosture
    function Bag([hashtable] $Data) { [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-12-01T00:00:00Z'; Success = $true; Data = $Data } }
    function Pol {
        param([string] $Name = 'p', [string] $State = 'enabled', [string[]] $Users = @('All'), [string[]] $Groups = @(), [string[]] $Roles = @(),
              [string[]] $ExUsers = @(), [string[]] $ExGroups = @(), [string[]] $Apps = @('All'), [string[]] $ExApps = @(), [string[]] $ClientApps = @('all'),
              [string[]] $Grant = @('mfa'), [string] $StrengthId = '')
        @{ Id = $Name; DisplayName = $Name; State = $State
           Conditions = @{ ClientAppTypes = $ClientApps; SignInRiskLevels = @(); UserRiskLevels = @(); AuthFlows = @(); Platforms = @(); ExcludePlatforms = @()
                           Users = @{ IncludeUsers = $Users; IncludeGroups = $Groups; IncludeRoles = $Roles; ExcludeUsers = $ExUsers; ExcludeGroups = $ExGroups; ExcludeRoles = @()
                                      IncludeGuestsOrExternalUsers = $null; ExcludeGuestsOrExternalUsers = $null }
                           Applications = @{ Include = $Apps; Exclude = $ExApps; UserActions = @() }
                           Locations = @{ Include = @(); Exclude = @() }; Devices = @{ FilterMode = ''; FilterRule = '' }; ClientApplications = @{ IncludeServicePrincipals = @() } }
           GrantControls = @{ Operator = 'OR'; BuiltInControls = $Grant; CustomControls = @(); AuthStrengthId = $StrengthId; AuthStrengthName = ''; AuthStrengthCombinations = @(); TermsOfUse = @() }
           SessionControls = @{} }
    }
    function Gid([int] $n) { 'aaaa{0:d4}-0000-4000-8000-{0:d12}' -f $n }
    function Uid([int] $n) { 'bbbb{0:d4}-0000-4000-8000-{0:d12}' -f $n }
    function Usr([int] $n, [string] $type = 'Member') { @{ Id = (Uid $n); DisplayName = "User $n"; UserPrincipalName = "user$n@contoso.example"; UserType = $type; AccountEnabled = $true; AssignedSkuIds = @(); Department = '' } }
    # Fixture: Policies, Users, Assignments, Eligibility, SD ($true/$false/$null), Groups (gid -> @{ Pages=@(@(uids)); Hidden; Fail }), PerUser (uid -> state | 'deny' | 'fail')
    function Run([hashtable] $Fx, [hashtable] $Params = @{}) {
        Clear-TPState
        Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @($Fx.Policies) })
        Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = @($Fx.Users) })
        Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = @($Fx.Assignments); RoleEligibilitySchedules = @($Fx.Eligibility); SectionStatus = @{ RoleAssignments = 'Collected' } })
        if ($Fx.ContainsKey('SD')) { Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Bag @{ SecurityDefaults = @{ IsEnabled = $Fx.SD } }) }
        & $script:Mod {
            param($fx, $params)
            $script:TPFakeGraph = $fx
            $script:TPFakeCalls = [System.Collections.Generic.List[string]]::new()
            function script:Invoke-TPGraphRequest {
                param([string] $Uri, [string] $Method = 'GET', $Headers, $OutputType)
                $script:TPFakeCalls.Add("$Method $Uri")
                $fx = $script:TPFakeGraph
                if ($Uri -match '/v1\.0/groups/([0-9a-f-]{36})\?') {
                    $g = $fx.Groups[$Matches[1]]; if ($g.ContainsKey('Fail')) { throw 'Request throttled' }
                    return @{ id = $Matches[1]; visibility = $(if ($g.ContainsKey('Hidden')) { 'HiddenMembership' } else { 'Private' }) }
                }
                if ($Uri -match '/beta/groups/([0-9a-f-]{36})/transitiveMembers') {
                    $id = $Matches[1]; $page = 0; if ($Uri -match '[?&]\$skiptoken=(\d+)') { $page = [int]$Matches[1] }
                    $pages = @($fx.Groups[$id].Pages)
                    $resp = @{ value = @(@($pages[$page]) | ForEach-Object { @{ '@odata.type' = '#microsoft.graph.user'; id = $_ } }) }
                    if ($page + 1 -lt $pages.Count) { $resp['@odata.nextLink'] = "https://graph.microsoft.com/beta/groups/$id/transitiveMembers?`$select=id&`$skiptoken=$($page + 1)" }
                    return $resp
                }
                if ($Uri -match '/beta/users/([0-9a-f-]{36})/authentication/requirements') {
                    $s = if ($fx.PerUser.ContainsKey($Matches[1])) { $fx.PerUser[$Matches[1]] } else { '' }
                    if ($s -eq 'deny') { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
                    if ($s -eq 'fail' -or -not $s) { throw 'Response status code does not indicate success: InternalServerError (Internal Server Error).' }
                    return @{ perUserMfaState = $s }
                }
                throw "unexpected $Uri"
            }
            $null = Invoke-TPCollectAADMfaCoverage @params
            Remove-Item function:script:Invoke-TPGraphRequest -ErrorAction SilentlyContinue
        } $Fx $Params
        Get-TPRawData -Key 'AAD-MfaCoverage'
    }
    function Calls { & $script:Mod { @($script:TPFakeCalls) } }
    $script:GA = '62e90394-69f5-4237-9190-012177145e10'
    function Rec([object] $r, [int] $n) { $r.Data.ByUpn["user$n@contoso.example"] }
}

Describe 'Per-account MFA coverage' {
    It 'a group-targeted policy reaches its members; report-only and browser-only policies do not count; guests are skipped' {
        $fx = @{ Policies = @((Pol -Name 'MFA finance' -Users @() -Groups @((Gid 1))), (Pol -Name 'Report only' -State 'enabledForReportingButNotEnforced'), (Pol -Name 'Browser only' -ClientApps @('browser')))
                 Users = @((Usr 1), (Usr 2), (Usr 3 'Guest')); Assignments = @(); Eligibility = @(); SD = $false
                 Groups = @{ (Gid 1) = @{ Pages = @(,@((Uid 1))) } }; PerUser = @{ (Uid 2) = 'disabled' } }
        $r = Run $fx
        $r.Success | Should -BeTrue
        (Rec $r 1).Status | Should -Be 'Meets'
        (Rec $r 1).Basis | Should -Be 'ConditionalAccess'
        (Rec $r 1).Policies | Should -Contain 'MFA finance'
        (Rec $r 2).Status | Should -Be 'DoesNotMeet'
        $r.Data.ByUpn.Contains('user3@contoso.example') | Should -BeFalse
        $r.Data.SectionStatus.Groups | Should -Be 'Collected'
    }
    It 'a member past the page cap is not assessed, never not reached; a hidden group is not expanded' {
        $fx = @{ Policies = @((Pol -Name 'Big group' -Users @() -Groups @((Gid 2))))
                 Users = @((Usr 2)); Assignments = @(); Eligibility = @(); SD = $false
                 Groups = @{ (Gid 2) = @{ Pages = @(@((Uid 8)), @((Uid 2))) } }; PerUser = @{ (Uid 2) = 'disabled' } }
        $r = Run $fx @{ MaxPagesPerGroup = 1 }
        (Rec $r 2).Status | Should -Be 'NotAssessed'
        (Rec $r 2).Reason | Should -Be 'GroupMembershipIncomplete'
        $r.Data.SectionStatus.Groups | Should -Be 'Truncated'
        $fx.Policies = @((Pol -Name 'Hidden group' -Users @() -Groups @((Gid 3)))); $fx.Groups = @{ (Gid 3) = @{ Hidden = $true } }
        $r = Run $fx
        $r.Data.Groups[(Gid 3)] | Should -Be 'Hidden'
        (Rec $r 2).Reason | Should -Be 'GroupMembershipIncomplete'
        @(Calls | Where-Object { $_ -match 'transitiveMembers' }).Count | Should -Be 0
    }
    It 'an unread authentication strength is not assessed and names the policy' {
        $fx = @{ Policies = @((Pol -Name 'Strength unread' -Users @((Uid 4)) -Grant @() -StrengthId 'x'))
                 Users = @((Usr 4)); Assignments = @(); Eligibility = @(); SD = $false; Groups = @{}; PerUser = @{ (Uid 4) = 'disabled' } }
        $r = Run $fx
        (Rec $r 4).Status | Should -Be 'NotAssessed'
        (Rec $r 4).Reason | Should -Be 'ReadFailed'
        (Rec $r 4).Note | Should -Match 'Strength unread'
    }
    It 'roles count at the tenant scope only; a PIM-eligible role is named, not counted' {
        $fx = @{ Policies = @((Pol -Name 'Admins' -Users @() -Roles @($script:GA)))
                 Users = @((Usr 5), (Usr 6), (Usr 7))
                 Assignments = @(@{ PrincipalId = (Uid 5); PrincipalType = '#microsoft.graph.user'; RoleDefinitionId = $script:GA; DirectoryScopeId = '/' },
                                 @{ PrincipalId = (Uid 6); PrincipalType = '#microsoft.graph.user'; RoleDefinitionId = $script:GA; DirectoryScopeId = '/administrativeUnits/x' })
                 Eligibility = @(@{ PrincipalId = (Uid 7); RoleDefinitionId = $script:GA }); SD = $false; Groups = @{}
                 PerUser = @{ (Uid 6) = 'disabled'; (Uid 7) = 'disabled' } }
        $r = Run $fx
        (Rec $r 5).Status | Should -Be 'Meets'
        (Rec $r 6).Status | Should -Be 'DoesNotMeet'
        (Rec $r 7).Status | Should -Be 'DoesNotMeet'
        (Rec $r 7).Note | Should -Match 'eligible for a role'
    }
    It 'Security Defaults asks MFA of its listed roles only, and decides without a per-user read' {
        $fx = @{ Policies = @(); Users = @((Usr 5), (Usr 1))
                 Assignments = @(@{ PrincipalId = (Uid 5); PrincipalType = '#microsoft.graph.user'; RoleDefinitionId = $script:GA; DirectoryScopeId = '/' })
                 Eligibility = @(); SD = $true; Groups = @{}; PerUser = @{} }
        $r = Run $fx
        (Rec $r 5).Basis | Should -Be 'SecurityDefaultsRole'
        (Rec $r 1).Status | Should -Be 'DoesNotMeet'
        (Rec $r 1).Basis | Should -Be 'SecurityDefaultsNotRole'
        @(Calls | Where-Object { $_ -match 'authentication/requirements' }).Count | Should -Be 0
    }
    It 'per-user MFA counts; access denied stops the reads and is named once; the read limit is ReadTruncated' {
        $fx = @{ Policies = @(); Users = @((Usr 1)); Assignments = @(); Eligibility = @(); SD = $false; Groups = @{}; PerUser = @{ (Uid 1) = 'enabled' } }
        $r = Run $fx
        (Rec $r 1).Status | Should -Be 'Meets'
        (Rec $r 1).Basis | Should -Be 'PerUserMfa'
        $fx.Users = @((Usr 1), (Usr 2), (Usr 3)); $fx.PerUser = @{ (Uid 1) = 'deny'; (Uid 2) = 'enabled'; (Uid 3) = 'enabled' }
        $r = Run $fx
        foreach ($n in 1..3) { (Rec $r $n).Reason | Should -Be 'RoleMissing' }
        @(Calls | Where-Object { $_ -match 'authentication/requirements' }).Count | Should -Be 1
        @(Get-TPExceptions | Where-Object { "$($_.Message)" -match 'Policy\.Read\.All' }).Count | Should -Be 1
        $fx.PerUser = @{ (Uid 1) = 'disabled'; (Uid 2) = 'disabled'; (Uid 3) = 'disabled' }
        $r = Run $fx @{ MaxPerUserReads = 1 }
        @($r.Data.ByUpn.Values | Where-Object { $_.Reason -eq 'ReadTruncated' }).Count | Should -Be 2
        $r.Data.SectionStatus.PerUserMfa | Should -Be 'Truncated'
    }
    It 'a per-user MFA state Graph does not document fails the section, never Collected (was: Collected)' {
        # Learn, "strongAuthenticationRequirements resource type": "The possible
        # values are: disabled, enforced, enabled, unknownFutureValue." The
        # collector judges only the first three; any other value, or none, is a
        # read that did not answer, so the section is not Collected.
        $fx = @{ Policies = @(); Users = @((Usr 1), (Usr 2)); Assignments = @(); Eligibility = @(); SD = $false; Groups = @{}; PerUser = @{ (Uid 1) = 'enabled'; (Uid 2) = 'unknownFutureValue' } }
        $r = Run $fx
        (Rec $r 1).Status | Should -Be 'Meets'
        (Rec $r 2).Status | Should -Not -Be 'Meets'
        $r.Data.SectionStatus.PerUserMfa | Should -Be 'Failed'
        @(Get-TPExceptions | Where-Object { "$($_.Message)" -match 'per-user MFA state' }).Count | Should -Be 1
        @(Get-TPExceptions | Where-Object { "$($_.Message)" -match 'unknownFutureValue' }).Count | Should -Be 0
    }
    It 'stores neither group member ids nor the raw per-user state' {
        $fx = @{ Policies = @((Pol -Name 'MFA finance' -Users @() -Groups @((Gid 1))))
                 Users = @((Usr 1), (Usr 2)); Assignments = @(); Eligibility = @(); SD = $false
                 Groups = @{ (Gid 1) = @{ Pages = @(,@((Uid 1), (Uid 9))) } }; PerUser = @{ (Uid 2) = 'enforced' } }
        $json = (Run $fx) | ConvertTo-Json -Depth 10
        foreach ($n in 1, 2, 9) { $json | Should -Not -Match (Uid $n) }
        $json | Should -Not -Match 'perUserMfaState|enforced'
    }
    It 'without the user list the read does not succeed' {
        Clear-TPState
        Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @() })
        $null = Invoke-TPCollectAADMfaCoverage
        (Get-TPRawData -Key 'AAD-MfaCoverage').Success | Should -BeFalse
    }
    It 'is a view: adds no finding and is a view-only collector' {
        $fx = @{ Policies = @(); Users = @((Usr 1)); Assignments = @(); Eligibility = @(); SD = $false; Groups = @{}; PerUser = @{ (Uid 1) = 'disabled' } }
        $null = Run $fx
        @(Get-TPFindings).Count | Should -Be 0
        (& $script:Mod { Get-TPViewOnlyRawDataKeys }) | Should -Contain 'AAD-MfaCoverage'
    }
}
