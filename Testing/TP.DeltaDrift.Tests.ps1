#Requires -Version 7.0
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
#
# TP.DeltaDrift.Tests.ps1
# TenantPosture
#
# The delta report's configuration drift compares two runs' raw data. It read
# keys the collectors never wrote (AAD-CAPolicies.CAPolicies,
# AAD-Inventory.OAuthApps) and role fields they never set (RoleDisplayName,
# AssignmentType), so CA and consent-grant drift always read "no change" and a
# new role assignment made StrictMode throw, which Invoke-TPAssessment caught as
# "Delta publish failed" with no delta report written.
#
# Both runs here come from the real collectors (Invoke-TPCollectAADRoles,
# Invoke-TPCollectAADCAPolicies, Invoke-TPCollectAADInventory) over a Graph
# stand-in that returns the documented v1.0 shapes and the two beta lists the
# collectors read (the role privilege flags and the Conditional Access policy
# list, which also returns policies the v1.0 list withholds), so the fixture
# cannot drift from what the collectors write. The baseline goes through
# ConvertTo-Json and back, as a saved results file does.
#
# A drift section that was not compared says so; it never also says "no
# changes" (a deliverable never claims no change for what it did not compare).
#
# Data keys: AAD-DirectoryRoles (RoleAssignments, RoleEligibilitySchedules,
#            RoleDefinitions, PrivilegedRoleIds), AAD-CAPolicies (Policies,
#            SectionStatus.PolicyCompleteness), AAD-Inventory (OAuthGrantedApps).

Describe 'Delta report configuration drift reads what the collectors write' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:OrigGraph = & $script:Mod { ${function:Invoke-TPGraphRequest} }
        $script:Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-deltadrift-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:Tmp -Force | Out-Null

        $script:GA  = '62e90394-69f5-4237-9190-012177145e10'   # Global Administrator (template id)
        $script:DR  = '88d8e3e3-8f55-4a1e-953a-9b9898b8876b'   # Directory Readers
        $script:Res = 'aaaaaaaa-0000-4000-8000-00000000g4a1'   # Microsoft Graph service principal (resource)

        function script:User([string] $Id, [string] $Upn) {
            @{ '@odata.type' = '#microsoft.graph.user'; id = $Id; displayName = $Upn.Split('@')[0]; userPrincipalName = $Upn; userType = 'Member' }
        }
        function script:Assign([string] $Id, [string] $Role, [string] $PrincipalId, [string] $Upn) {
            @{ id = $Id; roleDefinitionId = $Role; principalId = $PrincipalId; directoryScopeId = '/'; principal = (User $PrincipalId $Upn) }
        }
        function script:Elig([string] $Id, [string] $Role, [string] $PrincipalId, [string] $Upn) {
            @{ id = $Id; roleDefinitionId = $Role; principalId = $PrincipalId; directoryScopeId = '/'; memberType = 'Direct'
               scheduleInfo = @{ startDateTime = '2026-01-01T00:00:00Z'; expiration = @{ type = 'noExpiration'; endDateTime = $null } }
               principal = (User $PrincipalId $Upn) }
        }
        function script:Policy([string] $Id, [string] $Name, [string] $State) {
            @{ id = $Id; displayName = $Name; state = $State
               conditions = @{ users = @{ includeUsers = @('All'); excludeUsers = @(); includeGroups = @(); excludeGroups = @(); includeRoles = @(); excludeRoles = @() }
                               applications = @{ includeApplications = @('All'); excludeApplications = @() }; clientAppTypes = @('all') }
               grantControls = @{ operator = 'OR'; builtInControls = @('mfa') }; sessionControls = $null }
        }
        function script:Grant([string] $Client, [string] $Scope) {
            @{ id = [guid]::NewGuid().ToString(); clientId = $Client; consentType = 'AllPrincipals'; principalId = $null; resourceId = $script:Res; scope = $Scope }
        }

        # One run: the Graph stand-in answers the reads the three collectors make
        # and refuses the rest (each refused read is its own section's failure).
        # $Fail names reads to refuse: 'assignments', 'eligibility', 'flags',
        # 'grants', 'policies' (the v1.0 policy list) and 'beta' (the beta one).
        # $State.BetaOnly holds policies only the beta list returns, and
        # $State.Flags, when present, replaces the beta privilege-flag rows.
        function script:Collect([hashtable] $State, [string[]] $Fail = @()) {
            & $script:Mod {
                param($st, $fail, $ga, $dr)
                $script:T_State = $st; $script:T_Fail = @($fail)
                $script:T_Defs = @(@{ id = $ga; displayName = 'Global Administrator'; isBuiltIn = $true; isEnabled = $true }
                                   @{ id = $dr; displayName = 'Directory Readers'; isBuiltIn = $true; isEnabled = $true })
                $script:T_Flags = @(@{ id = $ga; isPrivileged = $true }, @{ id = $dr; isPrivileged = $false })
                if ($st.ContainsKey('Flags')) { $script:T_Flags = @($st['Flags']) }
                Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, $Body, [string] $OutputType = 'HashTable')
                    $f = $script:T_Fail
                    if ($Uri -match '/v1\.0/roleManagement/directory/roleDefinitions') { return @{ value = $script:T_Defs } }
                    if ($Uri -match '/beta/roleManagement/directory/roleDefinitions') {
                        if ('flags' -in $f) { throw 'Forbidden' }; return @{ value = $script:T_Flags } }
                    if ($Uri -match '/roleManagement/directory/roleAssignments') {
                        if ('assignments' -in $f) { throw 'Forbidden' }; return @{ value = @($script:T_State.Assignments) } }
                    if ($Uri -match '/roleManagement/directory/roleEligibilitySchedules') {
                        if ('eligibility' -in $f) { throw 'Forbidden' }; return @{ value = @($script:T_State.Eligible) } }
                    if ($Uri -match '/v1\.0/identity/conditionalAccess/policies') {
                        if ('policies' -in $f) { throw 'Forbidden' }; return @{ value = @($script:T_State.Policies) } }
                    # The beta list returns every policy the v1.0 list does and the
                    # ones the v1.0 list withholds (the collector keeps those as Source 'beta').
                    if ($Uri -match '/beta/identity/conditionalAccess/policies') {
                        if ('beta' -in $f) { throw 'Forbidden' }
                        $rows = [System.Collections.Generic.List[object]]::new()
                        foreach ($p in @($script:T_State.Policies)) { $rows.Add($p) }
                        if ($script:T_State.ContainsKey('BetaOnly')) { foreach ($p in @($script:T_State['BetaOnly'])) { $rows.Add($p) } }
                        return @{ value = $rows.ToArray() } }
                    if ($Uri -match '/oauth2PermissionGrants') {
                        if ('grants' -in $f) { throw 'Forbidden' }; return @{ value = @($script:T_State.Grants) } }
                    if ($Uri -match '/servicePrincipals/([^?]+)\?') {
                        $id = $Matches[1]; return @{ id = $id; appId = $id; displayName = "App $id"; publisherName = 'Contoso' } }
                    throw "no route: $Uri"
                }
                Clear-TPState
                Invoke-TPCollectAADRoles 3>$null | Out-Null
                Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
                Invoke-TPCollectAADInventory 3>$null | Out-Null
            } $State $Fail $script:GA $script:DR
        }
        # A saved results file: the baseline as Invoke-TPAssessment writes it.
        # $EditRaw receives the collected raw data before it is saved, to make
        # an older results file from it.
        function script:SaveBaseline([hashtable] $State, [string[]] $Fail = @(), [scriptblock] $Edit, [scriptblock] $EditRaw) {
            Collect $State $Fail
            $raw = & $script:Mod { Get-TPRawData }
            if ($EditRaw) { & $EditRaw $raw }
            $doc = [ordered]@{
                Metadata = @{ TenantId = '11111111-2222-3333-4444-555555555555'; TenantDomain = 'contoso.example'; AssessmentDate = 'December 01, 2026' }
                Findings = @(@{ ControlId = 'AAD-1.1'; State = 'Satisfied'; Severity = 'High'; Title = 'one' })
                RawData  = $raw
            }
            $json = $doc | ConvertTo-Json -Depth 30
            if ($Edit) { $json = & $Edit $json }
            $path = Join-Path $script:Tmp ("base-" + [guid]::NewGuid().ToString('N') + '.json')
            Set-Content -LiteralPath $path -Value $json -Encoding utf8
            $path
        }
        # The current run against a baseline, through the publisher the entry
        # point calls, with the raw data it passes (Get-TPRawData).
        function script:Delta([string] $BasePath, [hashtable] $State, [string[]] $Fail = @()) {
            Collect $State $Fail
            $out = Join-Path $script:Tmp ("delta-" + [guid]::NewGuid().ToString('N') + '.md')
            & $script:Mod {
                param($b, $o)
                Publish-TPDeltaReport -CurrentFindings @([pscustomobject]@{ ControlId = 'AAD-1.1'; State = 'Satisfied'; Severity = 'High'; Title = 'one' }) `
                    -CurrentRawData (Get-TPRawData) -BaselineResultsPath $b `
                    -Metadata @{ TenantId = '11111111-2222-3333-4444-555555555555'; TenantDomain = 'contoso.example' } -OutputPath $o | Out-Null
            } $BasePath $out
            Get-Content -LiteralPath $out -Raw
        }

        $script:Before = @{
            Assignments = @((Assign 'a1' $script:GA 'u1' 'alex@contoso.example'))
            Eligible    = @((Elig 'e1' $script:DR 'u2' 'blair@contoso.example'))
            Policies    = @((Policy 'p1' 'Require MFA' 'enabled'), (Policy 'p2' 'Block legacy auth' 'enabledForReportingButNotEnforced'), (Policy 'p3' 'Old policy' 'enabled'))
            Grants      = @((Grant 'c1' 'User.Read'))
        }
        $script:After = @{
            Assignments = @((Assign 'a1' $script:GA 'u1' 'alex@contoso.example'), (Assign 'a2' $script:GA 'u3' 'casey@contoso.example'), (Assign 'a3' $script:DR 'u4' 'drew@contoso.example'))
            Eligible    = @((Elig 'e1' $script:DR 'u2' 'blair@contoso.example'), (Elig 'e2' $script:GA 'u5' 'emery@contoso.example'))
            Policies    = @((Policy 'p1' 'Require MFA' 'enabled'), (Policy 'p2' 'Block legacy auth' 'enabled'), (Policy 'p4' 'New policy' 'disabled'))
            Grants      = @((Grant 'c1' ' User.Read  Mail.ReadWrite '), (Grant 'c2' 'Files.Read.All'))
        }
        # A results file from before the collector read the beta policy list:
        # no policy only that list returns (the beta read is refused when it is
        # collected) and none of the section states that read records.
        $script:PreBeta = {
            param($raw)
            $d = $raw['AAD-CAPolicies'].Data
            foreach ($k in @('PolicyCompleteness', 'TokenProtection', 'ContinuousAccessEvaluation')) { $d.SectionStatus.Remove($k) }
            $d.Remove('PoliciesOnlyInBeta')
        }
        # A user-risk policy that requires risk remediation: the v1.0 list
        # withholds such a policy, so the collector keeps it from the beta list.
        $script:BetaPolicy = Policy 'p9' 'Require password change for high-risk users' 'enabled'
    }
    AfterAll {
        & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $script:OrigGraph
        Clear-TPState
        Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'the collectors under the stand-in read every compared section (the fixture is the real shape)' {
        Collect $script:After
        $raw = & $script:Mod { Get-TPRawData }
        $raw['AAD-DirectoryRoles'].Data.SectionStatus.RoleAssignments | Should -Be 'Collected'
        $raw['AAD-DirectoryRoles'].Data.SectionStatus.RoleEligibilitySchedules | Should -Be 'Collected'
        $raw['AAD-DirectoryRoles'].Data.SectionStatus.PrivilegedRoleFlags | Should -Be 'Collected'
        $raw['AAD-CAPolicies'].Success | Should -BeTrue
        @($raw['AAD-CAPolicies'].Data.Policies).Count | Should -Be 3
        $raw['AAD-CAPolicies'].Data.SectionStatus.PolicyCompleteness | Should -Be 'Collected'
        $raw['AAD-Inventory'].Data.SectionStatus.OAuthGrantedApps | Should -Be 'Collected'
        @($raw['AAD-Inventory'].Data.OAuthGrantedApps).Count | Should -Be 2
    }

    It 'a new role assignment is reported, with its role, type and privilege (was: StrictMode threw, no delta report)' {
        $md = Delta (SaveBaseline $script:Before) $script:After
        $md | Should -Match 'New Admin Role Assignments \(3\)'
        $md | Should -Match '\| &#x1F534; High \| Global Administrator \| casey@contoso\.example \| Active \|'
        $md | Should -Match '\| Standard \| Directory Readers \| drew@contoso\.example \| Active \|'
        $md | Should -Match '\| &#x1F534; High \| Global Administrator \| emery@contoso\.example \| Eligible \|'
        $md | Should -Not -Match 'alex@contoso\.example' -Because 'an assignment in both runs is not new'
        $md | Should -Not -Match 'blair@contoso\.example'
    }

    It 'CA policies added, removed and changed are read from AAD-CAPolicies.Policies (was: the CAPolicies key, never written: always no change)' {
        $md = Delta (SaveBaseline $script:Before) $script:After
        $md | Should -Match '\| Added\s+\| New policy \|'
        $md | Should -Match '\| Removed\s+\| Old policy \|'
        $md | Should -Match '\| State changed \| Block legacy auth \| enabledForReportingButNotEnforced -> enabled \|'
        $md | Should -Not -Match 'Require MFA' -Because 'a policy unchanged in both runs is not drift'
    }

    It 'tenant-wide consent grants are read from AAD-Inventory.OAuthGrantedApps: a new app and a scope added to a known app (was: OAuthApps, never written)' {
        $md = Delta (SaveBaseline $script:Before) $script:After
        $md | Should -Match 'New Tenant-Wide Consent Grants \(2\)'
        $md | Should -Match '\| &#x1F534; High \| App c1 \| Scopes added \| Mail\.ReadWrite \|'
        $md | Should -Match '\| &#x1F534; High \| App c2 \| New app \| Files\.Read\.All \|'
        $md | Should -Not -Match '\| App c1 \|[^\n]*User\.Read' -Because 'a scope granted in both runs is not new'
    }

    It 'with nothing changed every section reads unchanged and no identity section is listed as not compared' {
        $md = Delta (SaveBaseline $script:Before) $script:Before
        $md | Should -Match 'Conditional Access Policies \(0 changes\)'
        $md | Should -Match 'New Admin Role Assignments \(0\)'
        $md | Should -Match 'New Tenant-Wide Consent Grants \(0\)'
        # DNS is not collected here, so it, and only it, is not compared.
        $md | Should -Match 'Not compared: DNS-EmailRecords \(Domains\) was not'
    }

    It 'a section this run failed to read is not compared, never read as no change' {
        $md = Delta (SaveBaseline $script:Before) $script:After -Fail @('assignments', 'grants')
        $md | Should -Match 'Not compared: [^\n]*AAD-DirectoryRoles \(RoleAssignments\)'
        $md | Should -Match 'Not compared: [^\n]*AAD-Inventory \(OAuthGrantedApps\)'
        $md | Should -Not -Match 'casey@contoso\.example' -Because 'the active assignments were not read this run'
        $md | Should -Match '\| &#x1F534; High \| Global Administrator \| emery@contoso\.example \| Eligible \|' -Because 'the eligible assignments were read in both runs'
    }

    It 'a section the baseline failed to read is not compared either' {
        $md = Delta (SaveBaseline $script:Before -Fail @('eligibility')) $script:After
        $md | Should -Match 'Not compared: [^\n]*AAD-DirectoryRoles \(RoleEligibilitySchedules\)'
        $md | Should -Not -Match 'emery@contoso\.example'
    }

    It 'a role whose privilege the run did not establish is Unknown, never Standard' {
        # Microsoft's isPrivileged flags not read this run, and Directory Readers is not on the tool's list.
        $md = Delta (SaveBaseline $script:Before) $script:After -Fail @('flags')
        $md | Should -Match '\| Unknown \| Directory Readers \| drew@contoso\.example \| Active \|'
        $md | Should -Match '\| &#x1F534; High \| Global Administrator \| casey@contoso\.example \| Active \|' -Because 'Global Administrator is on the tool''s own list'
    }

    It 'Get-TPRawDataDrift reads a row without the privilege flag (an older results file) as unknown' {
        $d = & $script:Mod {
            $base = @{ 'AAD-DirectoryRoles' = [pscustomobject]@{ Success = $true; Data = [pscustomobject]@{
                SectionStatus = [pscustomobject]@{ RoleAssignments = 'Collected' }; RoleAssignments = @() } } }
            $cur = @{ 'AAD-DirectoryRoles' = @{ Success = $true; Data = @{
                SectionStatus = @{ RoleAssignments = 'Collected' }
                RoleAssignments = @(@{ PrincipalId = 'u9'; RoleDefinitionId = 'r9'; RoleDefinitionName = 'Some Role'; PrincipalDisplayName = 'x'; PrincipalUPN = 'x@contoso.example' }) } } }
            Get-TPRawDataDrift -Baseline $base -Current $cur
        }
        @($d.NewAdminAssignments).Count | Should -Be 1
        $d.NewAdminAssignments[0].RoleDisplayName | Should -Be 'Some Role'
        $d.NewAdminAssignments[0].AssignmentType | Should -Be 'Active'
        $d.NewAdminAssignments[0].HighPrivilege | Should -BeNullOrEmpty
    }

    It 'a role whose isPrivileged flag was not returned is Unknown, never Standard (was: Standard once the flag read succeeded)' {
        # The flag read succeeds, but Graph returns no isPrivileged for Directory
        # Readers, so whether Microsoft marks it privileged was not read.
        $after = $script:After.Clone()
        $after['Flags'] = @(@{ id = $script:GA; isPrivileged = $true }, @{ id = $script:DR })
        $md = Delta (SaveBaseline $script:Before) $after
        $md | Should -Match '\| Unknown \| Directory Readers \| drew@contoso\.example \| Active \|'
        $md | Should -Not -Match '\| Standard \| Directory Readers'
        $md | Should -Match '\| &#x1F534; High \| Global Administrator \| casey@contoso\.example \| Active \|'
    }

    It 'a drift section that was not compared says so, and never says there were no changes (was: "No CA policy changes since baseline." under "Not compared")' {
        $md = Delta (SaveBaseline $script:Before) $script:Before -Fail @('policies', 'assignments', 'grants')
        $md | Should -Match 'Conditional Access Policies \(not compared\)'
        $md | Should -Not -Match 'No CA policy changes since baseline'
        $md | Should -Match 'Active role assignments were not compared'
        $md | Should -Not -Match 'No new admin role assignments since baseline'
        $md | Should -Match 'New Tenant-Wide Consent Grants \(not compared\)'
        $md | Should -Not -Match 'No app gained'
        # DNS is not collected in this suite, so DMARC is never compared here.
        $md | Should -Match 'DMARC Policy Regressions \(not compared\)'
        $md | Should -Not -Match 'No DMARC policy regressions since baseline'
    }

    Context 'Conditional Access policies only the beta list returns' {

        It 'one is not reported Added against a baseline from before the beta list was read (was: Added)' {
            $after = $script:Before.Clone(); $after['BetaOnly'] = @($script:BetaPolicy)
            $md = Delta (SaveBaseline $script:Before -Fail @('beta') -EditRaw $script:PreBeta) $after
            $md | Should -Not -Match '\| Added\s+\| Require password change'
            $md | Should -Match 'Not compared: Conditional Access policies that only the beta policy list returns[^\n]*baseline run: not recorded'
            $md | Should -Match 'Require password change for high-risk users \(this run\)'
            $md | Should -Not -Match 'No CA policy changes since baseline' -Because 'the beta-only policies were not compared'
        }

        It 'one is not reported Removed when this run''s beta read failed (was: Removed)' {
            $withBeta = $script:Before.Clone(); $withBeta['BetaOnly'] = @($script:BetaPolicy)
            $md = Delta (SaveBaseline $withBeta) $withBeta -Fail @('beta')
            $md | Should -Not -Match '\| Removed\s+\| Require password change'
            $md | Should -Match 'Not compared: Conditional Access policies that only the beta policy list returns[^\n]*this run: the read failed'
            $md | Should -Match 'Require password change for high-risk users \(baseline run\)'
            $md | Should -Not -Match 'No CA policy changes since baseline'
        }

        It 'with the beta list read in both runs, a beta-only policy added, removed or changed is reported' {
            $b = $script:Before.Clone(); $b['BetaOnly'] = @((Policy 'p8' 'Beta removed' 'enabled'), (Policy 'p9' 'Beta changed' 'enabledForReportingButNotEnforced'))
            $a = $script:Before.Clone(); $a['BetaOnly'] = @((Policy 'p9' 'Beta changed' 'enabled'), (Policy 'p10' 'Beta added' 'enabled'))
            $md = Delta (SaveBaseline $b) $a
            $md | Should -Match '\| Added\s+\| Beta added \|'
            $md | Should -Match '\| Removed\s+\| Beta removed \|'
            $md | Should -Match '\| State changed \| Beta changed \| enabledForReportingButNotEnforced -> enabled \|'
            $md | Should -Not -Match 'only the beta policy list returns' -Because 'both runs read the beta list'
            $raw = & $script:Mod { Get-TPRawData }
            @($raw['AAD-CAPolicies'].Data.Policies | Where-Object { $_['Source'] -eq 'beta' }).Count | Should -Be 2 -Because 'the collector keeps the beta-only policies, marked'
        }
    }
}
