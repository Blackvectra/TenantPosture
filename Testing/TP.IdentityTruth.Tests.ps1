#Requires -Version 7.6
#
# TP.IdentityTruth.Tests.ps1
# TenantPosture
#
# Identity verdicts found false by audit (raw Graph shapes, documented values):
#   - AAD-6.2 read permissionGrantPoliciesAssigned at the top level; Graph
#     nests it under defaultUserRolePermissions, so every tenant — including
#     "users can consent to any app" — scored consent restricted (Critical).
#     A custom permission grant policy is now judged from its condition sets
#     (the same as the built-in low policy, the same as legacy, or review).
#   - Conditional Access: a pilot-group or EAS-only legacy block passed; an
#     all-users MFA policy did not cover admins; block / riskRemediation risk
#     policies were misses; "compliant OR MFA" counted as requiring a device;
#     a device-code policy that only required MFA passed; a policy NAMED
#     "PAW" passed; a risk-only "every time" re-prompt passed as periodic
#     sign-in frequency; token protection and CAE strict mode never matched.
#   - Roles: activated PIM and break-glass accounts counted as standing
#     access; eligible guests / synced accounts were invisible; a failed
#     roleDefinitions read hid a permanent Global Administrator.
#   - SSPR, break-glass alerting: verdicts from data that answers a different
#     question — break-glass alerting is manual review; SSPR (AAD-5.1) is
#     inferred from the per-user isSsprEnabled flags of the registration report.
#   - AAD-10.1 adds Identity Protection's risky-user counts as context (paced,
#     capped, counts only) without moving its verdict.
#   - Literal NIST ids on AAD-1.2 / AAD-3.1 kept both out of the NIST rollup
#     and the SSP.

Describe 'Identity controls report what the tenant is configured to do' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:GA  = '62e90394-69f5-4237-9190-012177145e10'

        function script:Bag([hashtable] $Data) { [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-09-25T00:00:00Z'; Success = $true; Data = $Data } }
        function script:Pol {
            param([string] $Name = 'p', [string] $State = 'enabled', [string[]] $Users = @('All'), [string[]] $Groups = @(), [string[]] $Roles = @(),
                  [string[]] $Apps = @('All'), [string[]] $ClientApps = @('all'), [string[]] $Grant = @(), [string] $Op = 'AND',
                  [string[]] $SignInRisk = @(), [string[]] $UserRisk = @(), [hashtable] $Session = @{}, [string] $DeviceRule = '', $AuthFlows = @())
            @{ DisplayName = $Name; State = $State
               Conditions = @{ ClientAppTypes = $ClientApps; SignInRiskLevels = $SignInRisk; UserRiskLevels = $UserRisk; AuthFlows = @($AuthFlows)
                               Users = @{ IncludeUsers = $Users; IncludeGroups = $Groups; IncludeRoles = $Roles; ExcludeUsers = @(); ExcludeGroups = @() }
                               Applications = @{ Include = $Apps; Exclude = @() }
                               Devices = @{ FilterMode = $(if ($DeviceRule) { 'include' } else { '' }); FilterRule = $DeviceRule }
                               ClientApplications = @{ IncludeServicePrincipals = @() } }
               GrantControls = @{ Operator = $Op; BuiltInControls = $Grant; AuthStrengthId = ''; TermsOfUse = @() }
               SessionControls = $Session }
        }
        function script:Ca([object[]] $Policies) {
            Clear-TPState
            Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @($Policies); SectionStatus = @{ TokenProtection = 'Collected'; NamedLocations = 'Collected' } })
        }
        function script:V([string] $Fn, [string] $Cid) { & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object ControlId -eq $Cid)[0] }
        # Sign-in frequency every time, as the collector stores it (CIS 5.2.2.6 / 5.2.2.7).
        $script:EveryTime = @{ SignInFrequency = @{ IsEnabled = $true; FrequencyInterval = 'everyTime'; Value = $null; Type = '' }; PersistentBrowser = $null }
    }

    Context 'AAD-6.2 user consent, collected from the documented authorizationPolicy shape' {
        BeforeAll {
            $script:Orig = & $script:Mod { ${function:Invoke-TPGraphRequest} }
            $script:Tenant = 'a1b2c3d4-0000-4000-8000-00000000c0de'
            # One permissionGrantConditionSet as Graph v1.0 returns it: every
            # documented property, at its documented default unless overridden.
            # certifiedClientApplicationsOnly is beta only and absent here.
            function script:CSet([hashtable] $Over = @{}) {
                $s = [ordered]@{ id = [guid]::NewGuid().ToString(); permissionClassification = 'all'; permissionType = 'delegated'; resourceApplication = 'any'
                                 permissions = @('all'); clientApplicationIds = @('all'); clientApplicationTenantIds = @('all'); clientApplicationPublisherIds = @('all')
                                 clientApplicationsFromVerifiedPublisherOnly = $false }
                foreach ($k in $Over.Keys) { if ($null -eq $Over[$k]) { $s.Remove($k) } else { $s[$k] = $Over[$k] } }
                $s
            }
            function script:Pgp([string] $Id, $Includes, $Excludes = @()) {
                $p = [ordered]@{ id = $Id; displayName = $Id; description = ''; deletedDateTime = $null }
                if ($null -ne $Includes) { $p['includes'] = @($Includes) }
                if ($null -ne $Excludes) { $p['excludes'] = @($Excludes) }
                $p
            }
            # $Grants: the policies the permissionGrantPolicies list returns ($null: the read is refused with 403).
            function script:Consent([string] $Assigned, [object[]] $Grants = $null, [switch] $WithTenantId) {
                $json = '{"id":"authorizationPolicy","allowInvitesFrom":"adminsAndGuestInviters","allowedToSignUpEmailBasedSubscriptions":false,"allowedToUseSSPR":true,"allowEmailVerifiedUsersToJoinOrganization":false,"blockMsolPowerShell":false,"guestUserRoleId":"2af84b1e-32c8-42b7-82bc-daa82404023b","defaultUserRolePermissions":{"allowedToCreateApps":false,"allowedToCreateSecurityGroups":false,"allowedToCreateTenants":false,"allowedToReadBitlockerKeysForOwnedDevice":true,"allowedToReadOtherUsers":true,"permissionGrantPoliciesAssigned":' + $Assigned + '}}'
                $pg = if ($null -eq $Grants) { $null } else { ConvertTo-Json -Depth 8 -InputObject ([ordered]@{ '@odata.context' = 'https://graph.microsoft.com/v1.0/$metadata#policies/permissionGrantPolicies'; value = @($Grants) }) }
                & $script:Mod { param($j, $g, $t) $script:T_Auth = $j | ConvertFrom-Json -AsHashtable
                    $script:T_Pgp = if ($g) { $g | ConvertFrom-Json -AsHashtable } else { $null }
                    $script:T_Org = @{ value = @(@{ id = $t }) }
                    Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                        param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                        if ($Uri -match 'authorizationPolicy') { return $script:T_Auth }
                        if ($Uri -match '/policies/permissionGrantPolicies') {
                            if ($null -eq $script:T_Pgp) { throw [System.Exception]::new('Response status code does not indicate success: Forbidden (Forbidden).') }
                            return $script:T_Pgp }
                        if ($Uri -match '/v1\.0/organization\?') { return $script:T_Org }
                        throw "no route: $Uri" } } $json $pg $script:Tenant
                Clear-TPState
                if ($WithTenantId) { Invoke-TPCollectAADAppPermissions 3>$null | Out-Null }
                Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
                V 'Test-TPControlAADUserConsent' 'AAD-6.2'
            }
            function script:Bucket([string] $Cid) {
                $sc = Get-TPAssessmentScope -Findings @(Get-TPFindings)
                if (@($sc.CollectionIncomplete | ForEach-Object { $_.ControlId }) -contains $Cid) { 'collection' }
                elseif (@($sc.NoProgrammaticCheck | ForEach-Object { $_.ControlId }) -contains $Cid) { 'advisory' }
                else { 'other' }
            }
            $script:Builtins = @((Pgp 'microsoft-user-default-low' @(CSet @{ permissionClassification = 'low'; clientApplicationsFromVerifiedPublisherOnly = $true })),
                                 (Pgp 'microsoft-user-default-legacy' @(CSet)))
        }
        AfterAll { & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $script:Orig }

        It 'any-app user consent is a Gap; none or low-impact verified publishers passes the consent half' {
            (Consent '["ManagePermissionGrantsForSelf.microsoft-user-default-legacy"]').State | Should -Be 'Gap'
            # Restricted consent is Satisfied on its own. The admin consent workflow is a different control
            # (AAD-6.3) and cannot be read through this route, which must not change this verdict.
            $low = Consent '["ManagePermissionGrantsForSelf.microsoft-user-default-low"]'
            $low.State | Should -Be 'Satisfied'; $low.Detail | Should -Match 'Verified: User consent is limited to low-impact'
            $none = Consent '[]'
            $none.State | Should -Be 'Satisfied' -Because 'an empty list (no user consent) must not unroll into "not returned"'
            $none.Detail | Should -Match 'Verified: Users cannot consent'
        }
        It 'matches the prefix in either case and ignores managePermissionGrantsForOwnedResource entries' {
            (Consent '["managePermissionGrantsForSelf.microsoft-user-default-legacy"]' $script:Builtins).State | Should -Be 'Gap'
            $own = Consent '["ManagePermissionGrantsForOwnedResource.DeveloperConsent","managePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-team"]' $script:Builtins
            $own.State | Should -Be 'Satisfied' -Because 'owned-resource entries are not user-consent policies'
            $own.Detail | Should -Match 'Users cannot consent'
        }
        It 'a custom policy limited to low-classified delegated permissions from verified publishers is judged as the built-in low policy' {
            $g = $script:Builtins + @(Pgp 'tp-verified-low' @(CSet @{ permissionClassification = 'low'; clientApplicationsFromVerifiedPublisherOnly = $true }) @(CSet @{ permissions = @('e1fe6dd8-ba31-4d61-89e7-88639da4683d') }))
            $v = Consent '["ManagePermissionGrantsForSelf.tp-verified-low"]' $g
            $v.State | Should -Be 'Satisfied'
            $v.Detail | Should -Match 'Custom permission grant policy tp-verified-low limits user consent to delegated permissions classified low impact'
            $v.Detail | Should -Not -Match 'requires manual verification'
        }
        It 'a custom low policy limited to apps registered in this tenant passes only when the tenant id was read' {
            $g = @(Pgp 'tp-home-low' @(CSet @{ permissionClassification = 'low'; clientApplicationTenantIds = @($script:Tenant) }))
            (Consent '["ManagePermissionGrantsForSelf.tp-home-low"]' $g -WithTenantId).State | Should -Be 'Satisfied'
            $v = Consent '["ManagePermissionGrantsForSelf.tp-home-low"]' $g
            $v.State | Should -Be 'NotApplicable' -Because 'without the tenant id, "registered in this tenant" is not established'
            $v.Detail | Should -Match 'requires manual verification'
            $other = @(Pgp 'tp-home-low' @(CSet @{ permissionClassification = 'low'; clientApplicationTenantIds = @('ffffffff-0000-4000-8000-000000000001') }))
            (Consent '["ManagePermissionGrantsForSelf.tp-home-low"]' $other -WithTenantId).State | Should -Be 'NotApplicable' -Because 'another tenant''s apps are not "registered in your tenant"'
        }
        It 'a custom policy that allows any permission for any client is judged as legacy: a Gap, naming the beta-only field it could not read' {
            $g = $script:Builtins + @(Pgp 'tp-anything' @(CSet) @(CSet @{ permissionType = 'application' }))
            $v = Consent '["ManagePermissionGrantsForSelf.tp-anything"]' $g
            $v.State | Should -Be 'Gap'
            $v.Detail | Should -Match 'Shortfall: Custom permission grant policy tp-anything lets users consent to any delegated permission for any app'
            $v.Detail | Should -Match 'certifiedClientApplicationsOnly \(beta only\)'
        }
        It 'anything else stays manual review, with a readable summary of its condition sets' {
            # An exclude set on delegated permissions narrows it (like the managed policy): neither low nor legacy.
            $g = @(Pgp 'tp-mixed' @(CSet) @(CSet @{ permissions = @('570282fd-fa5c-430d-a7fd-fc8dc98a9dca', '7427e0e9-2fba-42fe-b0c0-848c9e6a8182') }))
            $v = Consent '["ManagePermissionGrantsForSelf.tp-mixed"]' $g
            $v.State | Should -Be 'NotApplicable'
            $v.Detail | Should -Match 'custom permission grant policy tp-mixed, which matches neither the built-in low policy nor the legacy one and requires manual verification'
            $v.Detail | Should -Match 'includes delegated \(classification all; permissions all; resource any; clients all; client tenants all; publishers all; verified publishers only no\)\. excludes delegated \(classification all; permissions 2 listed;'
            Bucket 'AAD-6.2' | Should -Be 'advisory'
        }
        It 'a missing or unread field is unknown, never its documented default' {
            # excludes not returned: nothing is known about what they remove.
            (Consent '["ManagePermissionGrantsForSelf.tp-x"]' @(Pgp 'tp-x' @(CSet) $null)).State | Should -Be 'NotApplicable'
            # verified-publisher flag not returned: absence is not true (low) and not false (legacy).
            (Consent '["ManagePermissionGrantsForSelf.tp-x"]' @(Pgp 'tp-x' @(CSet @{ permissionClassification = 'low'; clientApplicationsFromVerifiedPublisherOnly = $null }))).State | Should -Be 'NotApplicable'
            (Consent '["ManagePermissionGrantsForSelf.tp-x"]' @(Pgp 'tp-x' @(CSet @{ clientApplicationsFromVerifiedPublisherOnly = $null }))).State | Should -Be 'NotApplicable'
            # includes not returned, or empty, or the assigned policy absent from the list.
            (Consent '["ManagePermissionGrantsForSelf.tp-x"]' @(Pgp 'tp-x' $null)).State | Should -Be 'NotApplicable'
            (Consent '["ManagePermissionGrantsForSelf.tp-x"]' @(Pgp 'tp-x' @())).State | Should -Be 'NotApplicable'
            $gone = Consent '["ManagePermissionGrantsForSelf.tp-x"]' $script:Builtins
            $gone.State | Should -Be 'NotApplicable'; $gone.Detail | Should -Match 'its definition was not returned'
            # a positive limit to Microsoft 365 certified apps is not "any client".
            (Consent '["ManagePermissionGrantsForSelf.tp-x"]' @(Pgp 'tp-x' @(CSet @{ certifiedClientApplicationsOnly = $true }))).State | Should -Be 'NotApplicable'
        }
        It 'with several policies assigned the most permissive decides' {
            $g = $script:Builtins + @((Pgp 'tp-anything' @(CSet)), (Pgp 'tp-mixed' @(CSet) @(CSet @{ permissions = @('570282fd-fa5c-430d-a7fd-fc8dc98a9dca') })),
                                      (Pgp 'tp-verified-low' @(CSet @{ permissionClassification = 'low'; clientApplicationsFromVerifiedPublisherOnly = $true })))
            (Consent '["ManagePermissionGrantsForSelf.microsoft-user-default-low","ManagePermissionGrantsForSelf.tp-anything"]' $g).State | Should -Be 'Gap'
            (Consent '["ManagePermissionGrantsForSelf.tp-mixed","ManagePermissionGrantsForSelf.tp-anything"]' $g).State | Should -Be 'Gap'
            (Consent '["ManagePermissionGrantsForSelf.microsoft-user-default-low","ManagePermissionGrantsForSelf.tp-mixed"]' $g).State | Should -Be 'NotApplicable'
            (Consent '["ManagePermissionGrantsForSelf.microsoft-user-default-recommended","ManagePermissionGrantsForSelf.tp-verified-low"]' $g).State | Should -Be 'Partial'
            (Consent '["ManagePermissionGrantsForSelf.microsoft-user-default-low","ManagePermissionGrantsForSelf.tp-verified-low"]' $g).State | Should -Be 'Satisfied'
        }
        It 'policy definitions that were not read are a collection gap that names the HTTP status, never the response' {
            $v = Consent '["ManagePermissionGrantsForSelf.tp-anything"]'
            $v.State | Should -Be 'NotApplicable'
            $v.Detail | Should -Match 'condition sets of the custom permission grant policy \(tp-anything\) were not read \(section Failed\)'
            Bucket 'AAD-6.2' | Should -Be 'collection'
            $ex = @(Get-TPExceptions | Where-Object { $_.Source -eq 'AAD-PermissionGrantPolicies' })
            $ex.Count | Should -Be 1
            $ex[0].Message | Should -Match 'HTTP 403'
            $ex[0].Message | Should -Not -Match 'does not indicate success'
            # A built-in-only assignment does not need the definitions: the list is not read at all.
            (Consent '["ManagePermissionGrantsForSelf.microsoft-user-default-low"]').State | Should -Be 'Satisfied'
            (Get-TPRawData -Key 'AAD-IdentityGovernance').Data.SectionStatus.PermissionGrantPolicyConditions | Should -Be 'NotRun'
            @(Get-TPExceptions | Where-Object { $_.Source -eq 'AAD-PermissionGrantPolicies' }).Count | Should -Be 0
        }
        It 'a results file from before the read keeps a custom policy not assessed' {
            Consent '["ManagePermissionGrantsForSelf.tp-anything"]' @(Pgp 'tp-anything' @(CSet)) | Out-Null
            $raw = Get-TPRawData -Key 'AAD-IdentityGovernance'
            $raw.Data.Remove('PermissionGrantPolicyConditions'); $raw.Data.SectionStatus.Remove('PermissionGrantPolicyConditions')
            Clear-TPState; Set-TPRawData -Key 'AAD-IdentityGovernance' -Data $raw
            $v = V 'Test-TPControlAADUserConsent' 'AAD-6.2'
            $v.State | Should -Be 'NotApplicable'; $v.Detail | Should -Match 'a results file from before this read'
        }
        It 'keeps only the assigned custom policies, with each documented condition-set field' {
            Consent '["ManagePermissionGrantsForSelf.tp-anything"]' ($script:Builtins + @((Pgp 'tp-anything' @(CSet)), (Pgp 'tp-unassigned' @(CSet)))) | Out-Null
            $d = (Get-TPRawData -Key 'AAD-IdentityGovernance').Data
            $d.SectionStatus.PermissionGrantPolicyConditions | Should -Be 'Collected'
            @($d.PermissionGrantPolicyConditions).Count | Should -Be 1
            $set = @($d.PermissionGrantPolicyConditions[0].Includes)[0]
            @($set.Keys) | Should -Be @('Id', 'PermissionType', 'PermissionClassification', 'Permissions', 'ResourceApplication', 'ClientApplicationIds',
                                        'ClientApplicationTenantIds', 'ClientApplicationPublisherIds', 'ClientApplicationsFromVerifiedPublisherOnly', 'CertifiedClientApplicationsOnly')
            $set.CertifiedClientApplicationsOnly | Should -BeNullOrEmpty -Because 'a v1.0 read does not return it: unknown, not false'
            @($d.PermissionGrantPolicyConditions[0].Excludes).Count | Should -Be 0
        }
    }

    Context 'Conditional Access' {
        It 'AAD-1.1: a pilot-group legacy block and an EAS-only block are Gaps; all users on Other clients passes' {
            Ca @(Pol -Users @() -Groups @('g1') -ClientApps @('other','exchangeActiveSync') -Grant @('block')); (V 'Test-TPControlAADLegacyAuth' 'AAD-1.1').State | Should -Be 'Gap'
            Ca @(Pol -ClientApps @('exchangeActiveSync') -Grant @('block'));                                   (V 'Test-TPControlAADLegacyAuth' 'AAD-1.1').State | Should -Be 'Gap'
            Ca @(Pol -ClientApps @('other','exchangeActiveSync') -Grant @('block'));                           (V 'Test-TPControlAADLegacyAuth' 'AAD-1.1').State | Should -Be 'Satisfied'
        }
        It 'AAD-1.1: a legacy-auth block whose application scope is None (or one app) blocks nothing and is not credited' {
            Ca @(Pol -Apps @('None') -ClientApps @('exchangeActiveSync','mobileAppsAndDesktopClients','other') -Grant @('block'))
            $v = V 'Test-TPControlAADLegacyAuth' 'AAD-1.1'; $v.State | Should -Be 'Gap'; $v.Detail | Should -Match 'applications'
            Ca @(Pol -Apps @('00000003-0000-0ff1-ce00-000000000000') -ClientApps @('other') -Grant @('block'))
            (V 'Test-TPControlAADLegacyAuth' 'AAD-1.1').State | Should -Be 'Gap'
            Ca (@(Pol -Apps @('None') -ClientApps @('other') -Grant @('block')) + @(Pol -Name 'all' -ClientApps @('other') -Grant @('block')))
            (V 'Test-TPControlAADLegacyAuth' 'AAD-1.1').State | Should -Be 'Satisfied'
        }
        It 'AAD-1.4 / 1.5: report-only is Partial only when the policy meets every scope, risk and grant condition; otherwise Gap; disabled is Gap' {
            $mk = { param($state, $risk, $levels, $grant, $apps = @('All'), $users = @('All'))
                $p = Pol -Name "risk-$state" -State $state -Grant $grant -Users $users
                $p.Conditions.Applications.Include = $apps
                if ($risk -eq 'user') { $p.Conditions.UserRiskLevels = $levels } else { $p.Conditions.SignInRiskLevels = $levels }
                $p }
            # AAD-1.5 user risk
            Ca @((& $mk 'enabledForReportingButNotEnforced' 'user' @('high') @('riskRemediation')))
            $f = V 'Test-TPControlAADUserRisk' 'AAD-1.5'; $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'report-only mode'; $f.Detail | Should -Match 'still a failed baseline requirement'
            Ca @((& $mk 'enabledForReportingButNotEnforced' 'user' @('low') @('riskRemediation')));            (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Gap'    # wrong level
            Ca @((& $mk 'enabledForReportingButNotEnforced' 'user' @('high') @('compliantDevice')));         (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Gap'    # grant does not respond
            Ca @((& $mk 'enabledForReportingButNotEnforced' 'user' @('high') @('riskRemediation') @('00000003-0000-0ff1-ce00-000000000000'))); (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Gap' # one application only
            Ca @((& $mk 'enabledForReportingButNotEnforced' 'user' @('high') @('riskRemediation') @('All') @()));                                  (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Gap' # no users
            Ca @((& $mk 'disabled' 'user' @('high') @('riskRemediation')));                                  (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Gap'    # disabled
            Ca @();                                                                                          $none = V 'Test-TPControlAADUserRisk' 'AAD-1.5'; $none.State | Should -Be 'Gap'; $none.Detail | Should -Not -Match 'Report-only'
            # AAD-1.4 sign-in risk: Microsoft's template selects High and Medium
            Ca @((& $mk 'enabledForReportingButNotEnforced' 'signin' @('high', 'medium') @('mfa')));         $g = V 'Test-TPControlAADSignInRisk' 'AAD-1.4'; $g.State | Should -Be 'Partial'; $g.Detail | Should -Match 'report-only mode'
            Ca @((& $mk 'enabledForReportingButNotEnforced' 'signin' @('high') @('mfa')));                   (V 'Test-TPControlAADSignInRisk' 'AAD-1.4').State | Should -Be 'Gap'  # only one level
            Ca @((& $mk 'disabled' 'signin' @('high', 'medium') @('mfa')));                                  (V 'Test-TPControlAADSignInRisk' 'AAD-1.4').State | Should -Be 'Gap'
            # an enforced policy still wins over a report-only one
            $cisUser = & $mk 'enabled' 'user' @('high') @('passwordChange', 'mfa'); $cisUser.SessionControls = $script:EveryTime
            Ca @($cisUser, (& $mk 'enabledForReportingButNotEnforced' 'user' @('high') @('riskRemediation')))
            (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Satisfied'
        }
        It 'AAD-1.4 / 1.5: a policy list that could not be proven complete is not assessed, never a Gap; an absent key replays as complete' {
            $incomplete = { param($pols) Clear-TPState; Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @($pols); SectionStatus = @{ TokenProtection = 'Collected'; NamedLocations = 'Collected'; PolicyCompleteness = 'Failed' } }) }
            & $incomplete @()
            $a = V 'Test-TPControlAADUserRisk' 'AAD-1.5'; $a.State | Should -Be 'NotApplicable'; $a.Detail | Should -Match '^Not assessed: the Conditional Access policy list could not be read in full'
            (V 'Test-TPControlAADSignInRisk' 'AAD-1.4').State | Should -Be 'NotApplicable'
            @((Get-TPAssessmentScope -Findings @(Get-TPFindings)).CollectionIncomplete | ForEach-Object { $_.ControlId }) | Should -Contain 'AAD-1.5' -Because 'it must be named as a collection gap, not filed as an advisory'
            # an enforced qualifying policy is still a pass: the missing policies cannot make it worse
            $ok = Pol -Name 'u' -Grant @('passwordChange', 'mfa') -Session $script:EveryTime; $ok.Conditions.UserRiskLevels = @('high')
            & $incomplete @($ok)
            (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Satisfied'
            Ca @()
            (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Gap' -Because 'results collected before the beta merge have no PolicyCompleteness and replay unchanged'
        }
        It 'AAD-1.4 / 1.5: blocking and risk-remediation responses count toward coverage; CIS needs MFA every time (or a block) and a password change' {
            Ca @(Pol -SignInRisk @('high', 'medium') -Grant @('block'));   (V 'Test-TPControlAADSignInRisk' 'AAD-1.4').State | Should -Be 'Satisfied' -Because 'CIS 5.2.2.7 accepts a block without sign-in frequency'
            Ca @(Pol -UserRisk @('high') -Grant @('riskRemediation'))
            $f = V 'Test-TPControlAADUserRisk' 'AAD-1.5'
            $f.State | Should -Be 'Partial' -Because 'risk remediation covers the level but is not the password-change grant CIS 5.2.2.6 audits'
            $f.Detail | Should -Match 'Verified: A responding policy applies to high user risk'
            $f.Detail | Should -Match 'requires risk remediation'
            Ca @(Pol -UserRisk @('high') -Grant @('passwordChange', 'mfa') -Session $script:EveryTime); (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Satisfied'
        }
        # A policy applies only to the risk levels it selects. Microsoft's
        # templates select High and Medium (sign-in) and High (user); a
        # low-only policy used to score Satisfied on both controls.
        It 'AAD-1.4 / 1.5: only the risk levels Microsoft''s templates select count' {
            Ca @(Pol -SignInRisk @('low') -Grant @('mfa'));    (V 'Test-TPControlAADSignInRisk' 'AAD-1.4').State | Should -Be 'Gap'
            Ca @(Pol -SignInRisk @('high') -Grant @('mfa'));   (V 'Test-TPControlAADSignInRisk' 'AAD-1.4').State | Should -Be 'Partial'
            $f = V 'Test-TPControlAADSignInRisk' 'AAD-1.4';   $f.Detail | Should -Match 'medium-risk sign-in is let through'
            Ca @(Pol -SignInRisk @('medium') -Grant @('mfa')); (V 'Test-TPControlAADSignInRisk' 'AAD-1.4').State | Should -Be 'Partial'
            Ca @((Pol -SignInRisk @('high') -Grant @('block')), (Pol -SignInRisk @('medium') -Grant @('mfa') -Session $script:EveryTime))
            $f = V 'Test-TPControlAADSignInRisk' 'AAD-1.4'
            $f.State | Should -Be 'Partial' -Because 'the levels are covered across policies, but CIS 5.2.2.7 needs one policy selecting both'
            $f.Detail | Should -Match 'No enabled policy meets CIS 5.2.2.7 .* both high and medium'
            Ca @(Pol -UserRisk @('low', 'medium') -Grant @('passwordChange')); (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Gap'
            Ca @(Pol -UserRisk @('medium', 'high') -Grant @('passwordChange', 'mfa') -Session $script:EveryTime); (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Satisfied'
        }
        It 'AAD-1.4 (CIS 5.2.2.7): one policy, both levels, MFA with sign-in frequency every time or a block on its own; each shortfall is named' {
            $sif = { param($p) $p.SessionControls = $script:EveryTime; $p }
            Ca @(& $sif (Pol -SignInRisk @('high', 'medium') -Grant @('mfa')));                (V 'Test-TPControlAADSignInRisk' 'AAD-1.4').State | Should -Be 'Satisfied'
            Ca @(Pol -SignInRisk @('high', 'medium') -Grant @('mfa') -Session @{ SignInFrequency = @{ IsEnabled = $true; FrequencyInterval = 'everyTime' } }); (V 'Test-TPControlAADSignInRisk' 'AAD-1.4').State | Should -Be 'Satisfied'
            Ca @(& $sif (Pol -SignInRisk @('high', 'medium') -Grant @('mfa', 'compliantDevice') -Op 'AND')); (V 'Test-TPControlAADSignInRisk' 'AAD-1.4').State | Should -Be 'Satisfied' -Because 'MFA AND another control still requires MFA'
            foreach ($c in @(
                    @{ P = (Pol -SignInRisk @('high', 'medium') -Grant @('mfa') -Session @{ SignInFrequency = $null }); Rx = 'does not set sign-in frequency to every time' },
                    @{ P = (Pol -SignInRisk @('high', 'medium') -Grant @('mfa') -Session @{ SignInFrequency = @{ IsEnabled = $true; FrequencyInterval = 'timeBased'; Value = 1; Type = 'hours' } }); Rx = 'does not set sign-in frequency to every time' },
                    @{ P = (& $sif (Pol -SignInRisk @('high', 'medium') -Grant @('mfa', 'compliantDevice') -Op 'OR')); Rx = '' },   # MFA is optional: not a responding policy at all
                    @{ P = (& $sif (Pol -SignInRisk @('high', 'medium') -Grant @('mfa') -ClientApps @('browser', 'mobileAppsAndDesktopClients'))); Rx = 'limited to some client app types' },
                    @{ P = (& $sif (Pol -SignInRisk @('high', 'medium') -UserRisk @('high') -Grant @('mfa'))); Rx = 'sets both a sign-in risk and a user risk condition' },
                    @{ P = (Pol -SignInRisk @('high', 'medium') -Grant @('block', 'mfa') -Op 'OR'); Rx = 'combines block with other grant controls' })) {
                Ca @($c.P)
                $f = V 'Test-TPControlAADSignInRisk' 'AAD-1.4'
                $f.State | Should -Not -Be 'Satisfied' -Because $c.Rx
                if ($c.Rx) { $f.Detail | Should -Match $c.Rx }
            }
            # A results file from before the sign-in frequency was read: per-level coverage is verified, the CIS half is not assessed.
            Ca @(Pol -SignInRisk @('high', 'medium') -Grant @('mfa'))
            $f = V 'Test-TPControlAADSignInRisk' 'AAD-1.4'; $f.State | Should -Be 'NotApplicable'; $f.Detail | Should -Match 'predates the read'
        }
        It 'AAD-1.5 (CIS 5.2.2.6): password change AND MFA (or a strength), operator AND, sign-in frequency every time' {
            $u = { param([string[]] $g, [string] $op = 'AND', $sess = $script:EveryTime) Pol -UserRisk @('high') -Grant $g -Op $op -Session $sess }
            Ca @(& $u @('passwordChange', 'mfa'));   (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Satisfied'
            $s1 = & $u @('passwordChange'); $s1.GrantControls.AuthStrengthId = '00000000-0000-0000-0000-000000000002'
            Ca @($s1);                                 (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Satisfied' -Because 'an authentication strength stands in for MFA'
            Ca @(& $u @('passwordChange', 'mfa') '');  (V 'Test-TPControlAADUserRisk' 'AAD-1.5').State | Should -Be 'Satisfied' -Because 'a missing operator is AND, the default Microsoft Learn documents (Get-TPCAGrantOperator), never "operator OR"'
            foreach ($c in @(
                    @{ P = (& $u @('mfa')); Rx = 'does not require a password change' },
                    @{ P = (& $u @('passwordChange')); Rx = 'does not require MFA or an authentication strength' },
                    @{ P = (& $u @('passwordChange', 'mfa') 'OR'); Rx = 'operator OR' },
                    @{ P = (& $u @('block')); Rx = 'blocks access instead of requiring MFA and a password change' },
                    @{ P = (& $u @('riskRemediation')); Rx = 'requires risk remediation' },
                    @{ P = (& $u @('passwordChange', 'mfa') 'AND' @{ SignInFrequency = $null }); Rx = 'does not set sign-in frequency to every time' })) {
                Ca @($c.P)
                $f = V 'Test-TPControlAADUserRisk' 'AAD-1.5'
                $f.State | Should -Be 'Partial' -Because "$($c.Rx): the high level is covered, CIS 5.2.2.6 is not met"
                $f.Detail | Should -Match $c.Rx
            }
        }
        It 'AAD-2.3: "compliant OR MFA" does not enforce a device' {
            Ca @(Pol -Grant @('compliantDevice','domainJoinedDevice','mfa') -Op 'OR'); (V 'Test-TPControlAADDeviceComplianceCA' 'AAD-2.3').State | Should -Be 'Partial'
            Ca @(Pol -Grant @('compliantDevice','domainJoinedDevice') -Op 'OR');       (V 'Test-TPControlAADDeviceComplianceCA' 'AAD-2.3').State | Should -Be 'Satisfied'
        }
        It 'AAD-11.1: a device-code policy must block, not only require MFA' {
            $flow = @{ transferMethods = 'deviceCodeFlow' }
            Ca @(Pol -AuthFlows $flow -Grant @('mfa'));   (V 'Test-TPControlAADDeviceCode' 'AAD-11.1').State | Should -Be 'Gap'
            Ca @(Pol -AuthFlows $flow -Grant @('block')); (V 'Test-TPControlAADDeviceCode' 'AAD-11.1').State | Should -Be 'Satisfied'
        }
        It 'AAD-11.7: judged on configuration, not on a policy name containing "PAW"' {
            $roles = { Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleDefinitions = @(@{ Id = $script:GA; DisplayName = 'Global Administrator'; IsPriv = $true }) }) }
            Ca @(Pol -Name 'Block legacy auth (PAW accounts excluded)' -ClientApps @('other') -Grant @('block')); & $roles; (V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7').State | Should -Be 'Gap'
            # One half (compliant device) is Partial; both halves (Microsoft's PAW check) are needed for Satisfied.
            Ca @(Pol -Users @() -Roles @($script:GA) -Grant @('compliantDevice'));                              & $roles; (V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7').State | Should -Be 'Partial'
            $paw = Pol -Name 'PAW only' -Users @() -Roles @($script:GA) -Grant @('block') -DeviceRule 'device.extensionAttribute1 -eq "PAW"'
            $paw.Conditions.Devices.FilterMode = 'exclude'
            Ca @((Pol -Users @() -Roles @($script:GA) -Grant @('compliantDevice')), $paw);                    & $roles; (V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7').State | Should -Be 'Satisfied'
        }
        It 'AAD-10.4: a risk-only "every time" re-prompt is not a periodic sign-in frequency' {
            Ca @(Pol -SignInRisk @('high') -Grant @('mfa') -Session @{ SignInFrequency = @{ IsEnabled = $true; FrequencyInterval = 'everyTime' } })
            (V 'Test-TPControlAADSignInFrequency' 'AAD-10.4').State | Should -Be 'Gap'
        }
        It 'AAD-11.4 / 11.5: token protection and CAE strict mode read their real values' {
            $tp = Pol -Apps @('00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000', 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe') -ClientApps @('mobileAppsAndDesktopClients') -Session @{ SecureSignInSession = $true }; $tp.Conditions.Platforms = @('windows')
            Ca @($tp);                                                              (V 'Test-TPControlAADTokenProtection' 'AAD-11.4').State | Should -Be 'Satisfied'
            Ca @(Pol -Session @{ ContinuousAccessEvaluation = 'strictEnforcement' }); (V 'Test-TPControlAADContinuousAccess' 'AAD-11.5').State | Should -Be 'Satisfied'
        }
    }

    Context 'roles' {
        BeforeAll {
            function script:Asg([string] $Id, [string] $Name, [string] $Upn, $Synced = $null, [string] $Role = $script:GA) {
                @{ PrincipalId = $Id; PrincipalDisplayName = $Name; PrincipalUPN = $Upn; PrincipalType = '#microsoft.graph.user'
                   RoleDefinitionId = $Role; RoleDefinitionName = 'Global Administrator'; IsPriv = $true; OnPremisesSyncEnabled = $Synced }
            }
        }
        It 'AAD-3.2: an activated PIM assignment and CA-excluded break-glass accounts are not standing access' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = @((Asg 'bg1' 'BG1' 'bg1@x.onmicrosoft.com'), (Asg 'bg2' 'BG2' 'bg2@x.onmicrosoft.com'), (Asg 'alice' 'Alice' 'alice@x.com')); SectionStatus = @{ RoleAssignments = 'Collected' } })
            Set-TPRawData -Key 'AAD-PIMSchedules' -Data (Bag @{ EligibleSchedules = @('e1'); ActiveSchedules = @(@{ PrincipalId = 'alice'; RoleDefinitionId = $script:GA; AssignmentType = 'Activated' }); SectionStatus = @{ EligibleSchedules = 'Collected' } })
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data (Bag @{ BreakGlassIndicators = @(@{ PrincipalId = 'bg1'; CAExcluded = $true; Synced = $false }, @{ PrincipalId = 'bg2'; CAExcluded = $true; Synced = $false }) })
            (V 'Test-TPControlAADNoPermanentAdmins' 'AAD-3.2').State | Should -Be 'Satisfied'
        }
        It 'AAD-11.2 / 10.2: an ELIGIBLE guest or synced Global Administrator counts' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = @((Asg 'a' 'A' 'a@x.com')); PrivRoles = @((Asg 'a' 'A' 'a@x.com'))
                AllPrivilegedAssignments = @((Asg 'g' 'Guest' 'g_msp.com#EXT#@x.onmicrosoft.com'), (Asg 'b' 'Bob' 'bob@x.com' $true))
                RoleEligibilitySchedules = @((Asg 'g' 'Guest' 'g_msp.com#EXT#@x.onmicrosoft.com'), (Asg 'b' 'Bob' 'bob@x.com' $true))
                RoleDefinitions = @(@{ Id = $script:GA; DisplayName = 'Global Administrator'; IsPriv = $true })
                SectionStatus = @{ RoleAssignments = 'Collected'; RoleEligibilitySchedules = 'Collected' } })
            (V 'Test-TPControlAADNoGuestInPrivRoles' 'AAD-11.2').State | Should -Be 'Gap'
            (V 'Test-TPControlAADPrivCloudOnly' 'AAD-10.2').State      | Should -Be 'Gap'
        }
        It 'the collector names privileged built-in roles by template id when roleDefinitions fails' {
            $src = Get-Content -Raw (Join-Path $script:RepoRoot 'Collectors/AAD/Invoke-TPCollectAADRoles.ps1')
            $src | Should -Match "'62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'"
            ([regex]::Matches($src, '\$privRoleTemplates\[')).Count | Should -BeGreaterOrEqual 2
        }
    }

    Context 'controls whose data answers a different question are manual review' {
        It 'AAD-5.2 and AAD-10.3 never pass or fail from unrelated data; AAD-5.1 never from the administrator SSPR switch' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Bag @{ AuthorizationPolicy = @{ AllowedToUseSSPR = $true }; SectionStatus = @{ AuthorizationPolicy = 'Collected' } })
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data (Bag @{ SSPRPolicy = @{ MethodsConfigured = @(@{ State = 'enabled' }, @{ State = 'enabled' }) }; BreakGlassIndicators = @(@{ PrincipalId = 'a'; CAExcluded = $true }, @{ PrincipalId = 'b'; CAExcluded = $true }) })
            # allowedToUseSSPR is the administrators' switch: with no per-user report AAD-5.1 is not assessed.
            (V 'Test-TPControlAADSSPR' 'AAD-5.1').State | Should -Be 'NotApplicable'
            foreach ($p in @(,@('Test-TPControlAADSSPRMethods','AAD-5.2'))) {
                $f = V $p[0] $p[1]
                $f.State  | Should -Be 'NotApplicable' -Because $p[1]
                $f.Detail | Should -Match 'requires manual verification'
            }
            # AAD-10.3 judges detection rules, which this envelope (a results
            # file from before that read) does not carry: two break-glass
            # accounts alone are never a pass.
            $f = V 'Test-TPControlAADBreakGlassMonitoring' 'AAD-10.3'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'were not read'
        }
    }

    Context 'authentication methods' {
        It 'AAD-9.1 is enforced by the platform and never scored, whatever the retired property says; AAD-9.2 counts Authenticator phone sign-in' {
            # Graph v1.0 no longer defines numberMatchingRequiredState, so the read is always empty; the
            # old evaluator mapped empty to "default" and scored Satisfied from nothing on every tenant.
            foreach ($state in @('', 'enabled', 'disabled')) {
                Clear-TPState
                Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Bag @{ AuthMethodsPolicy = @{ AuthenticationMethodConfigs = @(@{ Id = 'Fido2'; State = 'disabled' }, @{ Id = 'MicrosoftAuthenticator'; State = 'enabled'; AuthenticationModes = @('any'); FeatureSettings = @{ NumberMatchingRequiredState = $state; AdditionalContextFeatureState = '' } }) }; SectionStatus = @{ AuthMethodsPolicy = 'Collected' } })
                $f = V 'Test-TPControlAADAuthenticatorNumberMatch' 'AAD-9.1'
                $f.State  | Should -Be 'NotApplicable' -Because "state '$state' is not a tenant setting"
                $f.Detail | Should -Match 'Enforced by the platform'
                @($f.FrameworkIds).Count | Should -BeGreaterThan 0
                (V 'Test-TPControlAADPasswordless' 'AAD-9.2').State | Should -Be 'Satisfied'
            }
        }
    }

    It 'no evaluator passes literal framework ids (they bypass the NIST: prefix the rollups parse)' {
        $hits = Get-ChildItem (Join-Path $script:RepoRoot 'Evaluators') -Filter *.ps1 | Select-String -Pattern "-FrameworkIds @\('"
        @($hits | ForEach-Object { "$($_.Filename):$($_.LineNumber)" }) | Should -BeNullOrEmpty
    }
}

Describe 'Not configured is a Gap, not half credit; no data is not a verdict' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        function script:V { param([string] $Fn, [string] $Cid) & $Fn | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0] }
    }
    BeforeEach { Clear-TPState }
    AfterAll   { Clear-TPState }

    It 'the default Guest User role (Microsoft''s default, nothing configured) is a Gap, not Partial' {
        Set-TPRawData -Key 'AAD-IdentityGovernance' -Data @{ Success = $true; Data = @{ ExternalCollab = @{ GuestUserRoleId = '10dae51f-b6af-4016-8d66-8c2a99b929b3' } } }
        (V 'Test-TPControlAADGuestPermissions' 'AAD-4.3').State | Should -Be 'Gap'
        # The three ids Microsoft documents: a0b1b346 is the default (limited access), 10dae51f
        # is the same access as members, 2af84b1e is Restricted; a fourth is not judged.
        Clear-TPState
        Set-TPRawData -Key 'AAD-IdentityGovernance' -Data @{ Success = $true; Data = @{ ExternalCollab = @{ GuestUserRoleId = 'a0b1b346-4d3e-4e8b-98f8-753987be4970' } } }
        $g = V 'Test-TPControlAADGuestPermissions' 'AAD-4.3'
        $g.State  | Should -Be 'Gap'
        $g.Detail | Should -Match 'default Guest User role'
        $g.Detail | Should -Not -Match 'may have'
        Clear-TPState
        Set-TPRawData -Key 'AAD-IdentityGovernance' -Data @{ Success = $true; Data = @{ ExternalCollab = @{ GuestUserRoleId = 'ffffffff-ffff-ffff-ffff-ffffffffffff' } } }
        (V 'Test-TPControlAADGuestPermissions' 'AAD-4.3').State | Should -Be 'NotApplicable'
    }
    It 'CAE strict mode not enforced (the default) is a Gap, not Partial' {
        Set-TPRawData -Key 'AAD-CAPolicies' -Data @{ Success = $true; Data = @{ Policies = @() } }
        (V 'Test-TPControlAADContinuousAccess' 'AAD-11.5').State | Should -Be 'Gap'
    }
    It 'cross-tenant access settings that were not returned are not assessed (was: Partial, half credit for no data)' {
        Set-TPRawData -Key 'AAD-AuthPolicies' -Data @{ Success = $true; Data = @{ CrossTenantAccess = $null; SectionStatus = @{ CrossTenantAccess = 'Collected' } } }
        $f = @(& { Test-TPControlAADCrossTenantAccess | Out-Null; Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-11.6' } })
        $f.Count | Should -Be 1
        $f[0].State | Should -Be 'NotApplicable'
    }
}

# While Security Defaults is enabled, Microsoft lets Conditional Access
# policies be created but not turned on, so the CA list is empty or holds only
# policies that cannot take effect. Every CA control read that as a tenant with
# nothing protecting it: "no CA policy blocks legacy authentication" (Critical)
# while Security Defaults blocked it, "no MFA for admins" while 16 admin roles
# did MFA at every sign-in, "no emergency access path" on every Security
# Defaults tenant, and a report-only policy that could never be switched on
# earned half credit. Security Defaults is read in one place
# (Get-TPSecurityDefaultsState); a state that was not read changes nothing.
Describe 'Security Defaults: Conditional Access controls account for it' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:GA  = '62e90394-69f5-4237-9190-012177145e10'

        function script:Bag([hashtable] $Data, [bool] $Success = $true) { [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-09-25T00:00:00Z'; Success = $Success; Data = $Data } }
        # Raw collector shape. $null omits SecurityDefaults (the sub-read failed).
        function script:Set-SD($Value) {
            $d = @{}
            if ($null -ne $Value) { $d.SecurityDefaults = @{ IsEnabled = $Value } }
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Bag $d)
        }
        function script:Set-CA([object[]] $Policies = @(), [bool] $Success = $true, [object[]] $Locations = @(), [hashtable] $Status = @{ NamedLocations = 'Collected'; TokenProtection = 'Collected' }) {
            Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @($Policies); NamedLocations = @($Locations); SectionStatus = $Status } $Success)
        }
        # The policy shape Invoke-TPCollectAADCAPolicies stores.
        function script:New-Pol {
            param([string] $Name = 'p', [string] $State = 'enabled', [string[]] $Users = @('All'), [string[]] $Roles = @(),
                  [string[]] $ClientApps = @('all'), [string[]] $Grant = @(), [string] $Op = 'AND', [string] $Strength = '',
                  [hashtable] $Session = @{}, $AuthFlows = @())
            @{ Id = [guid]::NewGuid().ToString(); DisplayName = $Name; State = $State
               Conditions = @{ ClientAppTypes = $ClientApps; SignInRiskLevels = @(); UserRiskLevels = @(); AuthFlows = @($AuthFlows)
                               Users = @{ IncludeUsers = $Users; IncludeGroups = @(); IncludeRoles = $Roles; ExcludeUsers = @(); ExcludeGroups = @() }
                               Applications = @{ Include = @('All'); Exclude = @() }
                               Devices = @{ FilterMode = ''; FilterRule = '' }
                               ClientApplications = @{ IncludeServicePrincipals = @() } }
               GrantControls = @{ Operator = $Op; BuiltInControls = $Grant; AuthStrengthId = $Strength; TermsOfUse = @() }
               SessionControls = $Session }
        }
        function script:V([string] $Fn, [string] $Cid) { & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object ControlId -eq $Cid)[-1] }
        function script:Asg([string] $Id, [string] $Name, [string] $Role = 'Global Administrator', [string] $RoleId = $script:GA, $Synced = $null) {
            @{ PrincipalId = $Id; PrincipalDisplayName = $Name; PrincipalUPN = "$Id@x.onmicrosoft.com"; PrincipalType = '#microsoft.graph.user'
               RoleDefinitionId = $RoleId; RoleDefinitionName = $Role; IsPriv = $true; OnPremisesSyncEnabled = $Synced }
        }
        # Swaps Invoke-TPGraphRequest inside the module (the only way to
        # intercept a call made from a collector) and restores it afterwards.
        $script:OrigGraph = & $script:Mod { ${function:Invoke-TPGraphRequest} }
        function script:Set-Graph([scriptblock] $Body) {
            & $script:Mod { param($b) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $b } $Body
        }
    }

    BeforeEach { Clear-TPState }
    AfterEach  { & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $script:OrigGraph }
    AfterAll   { Clear-TPState }

    Context 'the one reader' {
        It 'Get-TPSecurityDefaultsState returns $true/$false only for a boolean read from a successful AAD-AuthPolicies, $null otherwise' {
            $read = { param($auth) & (Get-Module TenantPosture) { param($a) Get-TPSecurityDefaultsState -AuthPolicies $a } $auth }
            $null -eq (& $read $null) | Should -BeTrue -Because 'no key'
            $null -eq (& $read (Bag @{ SecurityDefaults = @{ IsEnabled = $true } } $false)) | Should -BeTrue -Because 'Success is false'
            $null -eq (& $read (Bag @{ SecurityDefaults = $null })) | Should -BeTrue -Because 'the sub-read failed'
            $null -eq (& $read (Bag @{ SecurityDefaults = @{ IsEnabled = $null } })) | Should -BeTrue -Because 'IsEnabled null is not read, never disabled'
            $null -eq (& $read (Bag @{ SecurityDefaults = @{ IsEnabled = 'true' } })) | Should -BeTrue -Because 'a string is not a boolean'
            $null -eq (& $read (Bag @{ SecurityDefaults = @{ IsEnabled = 1 } })) | Should -BeTrue -Because 'a number is not a boolean'
            $replayed = (Bag @{ SecurityDefaults = @{ IsEnabled = $true } }) | ConvertTo-Json -Depth 5 | ConvertFrom-Json
            (& $read $replayed) | Should -BeExactly $true -Because 'replayed results JSON carries a real boolean'
            (& $read (Bag @{ SecurityDefaults = @{ IsEnabled = $false } })) | Should -BeExactly $false
            # With no argument it reads module state, and never throws without it.
            & (Get-Module TenantPosture) { $null -eq (Get-TPSecurityDefaultsState) } | Should -BeTrue
            Set-SD $true
            & (Get-Module TenantPosture) { Get-TPSecurityDefaultsState } | Should -BeExactly $true
            # Internal to the module: the export lists (and the README's count) do not change.
            Get-Command -Module TenantPosture -Name 'Get-TPSecurityDefaultsState', 'Add-TPSecurityDefaultsFinding', 'Test-TPSecurityDefaultsLicenseFree',
                'Test-TPSecurityDefaultsUnresolved', 'Add-TPSecurityDefaultsUnreadFinding', 'Get-TPFindingRemediation', 'Test-TPSecurityDefaultsVerdictDetail' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        }

        It 'Security Defaults is read in one place, and every value it returns is compared with -eq $true / -eq $false, never tested for truthiness' {
            $evals = Get-ChildItem (Join-Path $script:RepoRoot 'Evaluators') -Filter *.ps1
            @($evals | Select-String -Pattern 'SecurityDefaults\.IsEnabled').Count | Should -Be 0
            $L = [System.Management.Automation.Language.TokenKind]
            # A comparison with a literal $true/$false on the other side.
            $isBoolCompare = {
                param($bin, $side)
                if ($bin -isnot [System.Management.Automation.Language.BinaryExpressionAst]) { return $false }
                if ($bin.Operator -notin @($L::Ieq, $L::Ine, $L::Ceq, $L::Cne)) { return $false }
                $other = if ([object]::ReferenceEquals($bin.Left, $side)) { $bin.Right } else { $bin.Left }
                return ($other -is [System.Management.Automation.Language.VariableExpressionAst]) -and ($other.VariablePath.UserPath -in @('true', 'false'))
            }
            $sites = 0
            foreach ($f in $evals) {
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
                $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Get-TPSecurityDefaultsState' }, $true))
                foreach ($call in $calls) {
                    $sites++
                    $where = "$($f.Name):$($call.Extent.StartLineNumber)"
                    $pipe = $call.Parent
                    $pipe | Should -BeOfType [System.Management.Automation.Language.PipelineAst] -Because $where
                    $holder = $pipe.Parent
                    if ($holder -is [System.Management.Automation.Language.ParenExpressionAst]) {
                        # (Get-TPSecurityDefaultsState) -eq $true
                        (& $isBoolCompare $holder.Parent $holder) | Should -BeTrue -Because "$where must compare the state with -eq `$true / -eq `$false"
                    } elseif ($holder -is [System.Management.Automation.Language.AssignmentStatementAst]) {
                        # $x = Get-TPSecurityDefaultsState ...: every later read of $x compares it.
                        $name = $holder.Left.VariablePath.UserPath
                        $fn = $holder.Parent
                        while ($fn -and $fn -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $fn = $fn.Parent }
                        $reads = @($fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.VariablePath.UserPath -eq $name -and -not [object]::ReferenceEquals($n, $holder.Left) }, $true))
                        $reads.Count | Should -BeGreaterThan 0 -Because $where
                        foreach ($r in $reads) {
                            (& $isBoolCompare $r.Parent $r) | Should -BeTrue -Because "`$$name ($where) is read at line $($r.Extent.StartLineNumber) without -eq `$true / -eq `$false"
                        }
                    } else {
                        throw "$where uses Get-TPSecurityDefaultsState in an unrecognized position: $($holder.GetType().Name)"
                    }
                }
            }
            $sites | Should -BeGreaterOrEqual 20 -Because 'the check must have found the call sites (guards against a vacuous pass)'
        }
    }

    Context 'collectors' {
        It 'the AuthPolicies collector records a response without a boolean isEnabled as not read, never disabled' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'identitySecurityDefaultsEnforcementPolicy') { return @{ isEnabled = $null } }
                return @{ value = @() }
            }
            Invoke-TPCollectAADAuthPolicies 3>$null | Out-Null
            $sdData = (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SecurityDefaults
            $sdData | Should -Not -BeNullOrEmpty -Because 'the endpoint answered'
            $sdData.ContainsKey('IsEnabled') | Should -BeTrue
            ($null -eq $sdData['IsEnabled']) | Should -BeTrue -Because 'a null isEnabled used to cast to $false ("disabled")'
            @(Get-TPExceptions | Where-Object Source -eq 'AAD-SecurityDefaults').Count | Should -BeGreaterThan 0

            Clear-TPState
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'identitySecurityDefaultsEnforcementPolicy') { return @{ isEnabled = $true } }
                return @{ value = @() }
            }
            Invoke-TPCollectAADAuthPolicies 3>$null | Out-Null
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SecurityDefaults.IsEnabled | Should -BeExactly $true
        }

        It 'the Users collector records a premium-license refusal of the registration report, and nothing for any other failure' {
            foreach ($case in @(
                    @{ Msg = 'Neither tenant is B2C or tenant doesn''t have premium license'; Expect = 'PremiumLicenseRequired' },
                    @{ Msg = 'Graph 403 Forbidden: insufficient privileges'; Expect = $null })) {
                Clear-TPState
                $script:RegMsg = $case.Msg
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match 'userRegistrationDetails') { throw $script:RegMsg }
                    # Every property the collector $selects (Graph returns a selected property as null, not absent).
                    return @{ value = @(@{ id = 'u1'; displayName = 'A'; userPrincipalName = 'a@corp.example'; accountEnabled = $true; userType = 'Member'
                                           onPremisesSyncEnabled = $null; assignedLicenses = @(); createdDateTime = '2026-01-01T00:00:00Z'; lastPasswordChangeDateTime = '2026-01-01T00:00:00Z' }) }
                }
                & $script:Mod { param($m) $script:RegMsg = $m } $case.Msg
                Invoke-TPCollectAADUsers 3>$null | Out-Null
                $raw = Get-TPRawData -Key 'AAD-Users'
                Get-TPNestedProperty -Object $raw -Path 'Data.SectionStatus.MFARegistration' | Should -Be 'Failed'
                $got = Get-TPNestedProperty -Object $raw -Path 'Data.MFARegistrationFailure' -Default $null
                if ($null -eq $case.Expect) { $got | Should -BeNullOrEmpty } else { $got | Should -Be $case.Expect }
            }
        }

        It 'the inventory collector re-reads guests and members without signInActivity when Graph refuses it for lack of Entra ID P1, and AAD-12.2 / 12.3 say license, not failure' {
            Clear-TPState
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'signInActivity') { throw "Neither tenant is B2C or tenant doesn't have premium license" }
                # Two rows each: one row cannot tell a list of one from a list nested as one.
                if ($Uri -match "userType eq 'Guest'") { return @{ value = @(
                    @{ id = 'g1'; displayName = 'Guest One'; userPrincipalName = 'g1_x#EXT#@corp.example'; accountEnabled = $true; userType = 'Guest'; createdDateTime = '2024-01-01T00:00:00Z' },
                    @{ id = 'g2'; displayName = 'Guest Two'; userPrincipalName = 'g2_x#EXT#@corp.example'; accountEnabled = $true; userType = 'Guest'; createdDateTime = '2024-01-01T00:00:00Z' }) } }
                if ($Uri -match "userType eq 'Member'") { return @{ value = @(
                    @{ id = 'u1'; displayName = 'A'; userPrincipalName = 'a@corp.example'; accountEnabled = $true; createdDateTime = '2024-01-01T00:00:00Z'; assignedLicenses = @(@{ skuId = 'x' }) },
                    @{ id = 'u2'; displayName = 'B'; userPrincipalName = 'b@corp.example'; accountEnabled = $true; createdDateTime = '2024-01-01T00:00:00Z'; assignedLicenses = @(@{ skuId = 'x' }) }) } }
                return @{ value = @() }
            }
            Invoke-TPCollectAADInventory 3>$null | Out-Null
            $raw = Get-TPRawData -Key 'AAD-Inventory'
            $raw.Data.SignInActivityLicensed | Should -BeFalse
            $raw.Data.SectionStatus.GuestUsers | Should -Be 'Collected'
            $raw.Data.SectionStatus.StaleMembers | Should -Be 'Collected'
            @($raw.Data.GuestUsers).Count | Should -Be 2 -Because 'the guest list itself does not need the license'
            @($raw.Data.GuestUsers)[0].DisplayName | Should -Be 'Guest One'
            @($raw.Data.GuestUsers)[1].UPN | Should -Be 'g2_x#EXT#@corp.example'
            @($raw.Data.GuestUsers)[0].IsStale | Should -BeNullOrEmpty -Because 'no sign-in data: neither stale nor fresh'
            @($raw.Data.StaleMembers).Count | Should -Be 0
            $f = V 'Test-TPControlInventoryStaleGuests' 'AAD-12.2'
            $f.State | Should -Be 'NotApplicable'; $f.Detail | Should -Match 'Entra ID P1'; $f.Detail | Should -Match 'upgrade opportunity'; $f.Detail | Should -Match '2 guest account'
            $g = V 'Test-TPControlInventoryStaleMembers' 'AAD-12.3'
            $g.State | Should -Be 'NotApplicable'; $g.Detail | Should -Match 'upgrade opportunity'
            @(Get-TPExceptions | Where-Object { $_.Message -match 'requires Microsoft Entra ID P1 or P2' }).Count | Should -Be 2
        }
        It 'any other failure of the sign-in read still fails the section and the controls stay "did not complete"' {
            Clear-TPState
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'signInActivity') { throw 'Graph 403 Forbidden: insufficient privileges' }
                return @{ value = @() }
            }
            Invoke-TPCollectAADInventory 3>$null | Out-Null
            $raw = Get-TPRawData -Key 'AAD-Inventory'
            $raw.Data.SignInActivityLicensed | Should -BeTrue
            $raw.Data.SectionStatus.GuestUsers | Should -Be 'Failed'
            (V 'Test-TPControlInventoryStaleGuests' 'AAD-12.2').State | Should -Be 'NotApplicable'
        }
        It 'an empty guest and member list (the smoke-run shape) is Collected with zero rows and records no exception' {
            Clear-TPState
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                return @{ value = @() }
            }
            Invoke-TPCollectAADInventory 3>$null | Out-Null
            $raw = Get-TPRawData -Key 'AAD-Inventory'
            $raw.Data.SectionStatus.GuestUsers | Should -Be 'Collected'
            $raw.Data.SectionStatus.StaleMembers | Should -Be 'Collected'
            @($raw.Data.GuestUsers).Count | Should -Be 0
            @($raw.Data.StaleMembers).Count | Should -Be 0
            @(Get-TPExceptions | Where-Object { $_.Source -in @('AAD-GuestInventory', 'AAD-StaleAccounts') }).Count | Should -Be 0 -Because 'an empty list returned as one nested row threw on .displayName under StrictMode'
        }
        It 'with the license the reads carry signInActivity and the controls judge staleness as before' {
            Clear-TPState
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match "userType eq 'Guest'") { $Uri | Should -Match 'signInActivity'; return @{ value = @(
                    @{ id = 'g1'; displayName = 'Guest One'; userPrincipalName = 'g1_x#EXT#@corp.example'; accountEnabled = $true; userType = 'Guest'; createdDateTime = '2024-01-01T00:00:00Z'; signInActivity = @{ lastSignInDateTime = '2024-02-01T00:00:00Z' } },
                    @{ id = 'g2'; displayName = 'Guest Two'; userPrincipalName = 'g2_x#EXT#@corp.example'; accountEnabled = $true; userType = 'Guest'; createdDateTime = '2024-01-01T00:00:00Z'; signInActivity = @{ lastSignInDateTime = [datetime]::UtcNow.AddDays(-1).ToString('o'); lastSuccessfulSignInDateTime = [datetime]::UtcNow.AddDays(-1).ToString('o') } }) } }
                return @{ value = @() }
            }
            Invoke-TPCollectAADInventory 3>$null | Out-Null
            $raw = Get-TPRawData -Key 'AAD-Inventory'
            $raw.Data.SignInActivityLicensed | Should -BeTrue
            @($raw.Data.GuestUsers).Count | Should -Be 2
            @($raw.Data.GuestUsers)[0].DisplayName | Should -Be 'Guest One'
            @($raw.Data.GuestUsers)[1].IsStale | Should -BeFalse
            @($raw.Data.GuestUsers)[0].IsStale | Should -BeTrue
            (V 'Test-TPControlInventoryStaleGuests' 'AAD-12.2').State | Should -Be 'Gap'
        }
        It 'the Users collector records each user''s assigned subscription ids (AssignedSkuIds) beside the count' {
            Clear-TPState
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'userRegistrationDetails') { return @{ value = @() } }
                return @{ value = @(
                    @{ id = 'u1'; displayName = 'A'; userPrincipalName = 'a@corp.example'; accountEnabled = $true; userType = 'Member'; onPremisesSyncEnabled = $null
                       assignedLicenses = @(@{ skuId = '06ebc4ee-1bb5-47dd-8e1b-7f71b5a2d2e3'; disabledPlans = @() }, @{ skuId = 'f8a1db68-be16-40ed-86d5-cb42ce701560'; disabledPlans = @() })
                       createdDateTime = '2026-01-01T00:00:00Z'; lastPasswordChangeDateTime = '2026-01-01T00:00:00Z' },
                    @{ id = 'u2'; displayName = 'B'; userPrincipalName = 'b@corp.example'; accountEnabled = $true; userType = 'Member'; onPremisesSyncEnabled = $null
                       assignedLicenses = @(); createdDateTime = '2026-01-01T00:00:00Z'; lastPasswordChangeDateTime = '2026-01-01T00:00:00Z' }) }
            }
            Invoke-TPCollectAADUsers 3>$null | Out-Null
            $users = @((Get-TPRawData -Key 'AAD-Users').Data.Users)
            @($users[0].AssignedSkuIds) | Should -Be @('06ebc4ee-1bb5-47dd-8e1b-7f71b5a2d2e3', 'f8a1db68-be16-40ed-86d5-cb42ce701560')
            $users[0].LicenseCount | Should -Be 2
            @($users[1].AssignedSkuIds).Count | Should -Be 0
        }

        It 'the Conditional Access collector says Security Defaults is on in its console note, within the 70-character console line, and says nothing when it was not read' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                return @{ value = @() }
            }
            Set-SD $true
            Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
            $cov = (Get-TPCoverage)['AAD-CAPolicies']
            $cov.Status | Should -Be 'Collected'
            $cov.Note   | Should -Match '^Security Defaults on: CA policies cannot be turned on \(0 found\)$'
            $cov.Note.Length | Should -BeLessOrEqual 70

            Clear-TPState
            Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
            (Get-TPCoverage)['AAD-CAPolicies'].Note | Should -Be '' -Because 'a Security Defaults state that was not read changes nothing'
        }

        It 'a policy only the beta list returns is kept, flagged and readable by AAD-1.5 (the v1.0 list returned 15 where the beta list returned 17)' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                $a = @{ id = 'p1'; displayName = 'All users MFA'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }; grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } }
                $b = @{ id = 'p2'; displayName = 'CA-IDP-001-UserRisk-High-RequireRiskRemediation'; state = 'enabledForReportingButNotEnforced'
                        conditions = @{ userRiskLevels = @('high'); users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }
                        grantControls = @{ operator = 'OR'; builtInControls = @('riskRemediation') } }
                if ($Uri -match 'v1\.0/identity/conditionalAccess/policies') { return @{ value = @($a) } }
                if ($Uri -match 'beta/identity/conditionalAccess/policies') { return @{ value = @($a, $b) } }
                return @{ value = @() }
            }
            Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
            $raw = Get-TPRawData -Key 'AAD-CAPolicies'
            @($raw.Data.Policies).Count | Should -Be 2
            @($raw.Data.PoliciesOnlyInBeta) | Should -Be @('CA-IDP-001-UserRisk-High-RequireRiskRemediation')
            $raw.Data.SectionStatus.PolicyCompleteness | Should -Be 'Collected'
            $extra = @($raw.Data.Policies | Where-Object { $_.Id -eq 'p2' })[0]
            $extra.State | Should -Be 'enabledForReportingButNotEnforced'
            @($extra.Conditions.UserRiskLevels) | Should -Be @('high')
            @($extra.GrantControls.BuiltInControls) | Should -Be @('riskRemediation')
        }

        It 'when the beta list cannot be read the v1.0 policies stay and the list is marked not proven complete' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'beta/identity') { throw 'Graph beta 403' }
                return @{ value = @(@{ id = 'p1'; displayName = 'All users MFA'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') } }; grantControls = @{ builtInControls = @('mfa') } }) }
            }
            Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
            $raw = Get-TPRawData -Key 'AAD-CAPolicies'
            $raw.Success | Should -BeTrue
            @($raw.Data.Policies).Count | Should -Be 1
            $raw.Data.SectionStatus.PolicyCompleteness | Should -Be 'Failed'
        }

        It 'when the CA read fails on a Security Defaults tenant the Failed note still says so' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'v1\.0/identity/conditionalAccess/policies') { throw 'Graph 403' }
                return @{ value = @() }
            }
            Set-SD $true
            Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
            $cov = (Get-TPCoverage)['AAD-CAPolicies']
            $cov.Status | Should -Be 'Failed'
            $cov.Note   | Should -Match 'Security Defaults is on'
            ('failed: ' + $cov.Note).Length | Should -BeLessOrEqual 70
            (Get-TPRawData -Key 'AAD-CAPolicies').Success | Should -BeFalse
        }
    }

    Context 'protections Security Defaults provides' {
        It 'AAD-1.1: Security Defaults on is Satisfied through Security Defaults; the same CA data with Security Defaults disabled is still the Gap' {
            Set-CA @(); Set-SD $true
            $f = V 'Test-TPControlAADLegacyAuth' 'AAD-1.1'
            $f.State    | Should -Be 'Satisfied'
            $f.Severity | Should -Be 'Informational'
            $f.Detail   | Should -Match '^Security Defaults is enabled\.'
            $f.Detail   | Should -Match 'Exchange ActiveSync basic authentication'
            (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:'
            Clear-TPState; Set-CA @(); Set-SD $false
            $g = V 'Test-TPControlAADLegacyAuth' 'AAD-1.1'
            $g.State  | Should -Be 'Gap'
            $g.Detail | Should -Match 'No Conditional Access policy found that blocks legacy authentication'
        }

        It 'AAD-1.1: Security Defaults on stays Satisfied when the Conditional Access read failed' {
            Set-CA @() -Success $false; Set-SD $true
            (V 'Test-TPControlAADLegacyAuth' 'AAD-1.1').State | Should -Be 'Satisfied'
        }

        It 'AAD-1.1: a report-only legacy block beside Security Defaults earns no half credit and is named, never "nothing is blocked"' {
            Set-CA @(New-Pol -Name 'CA01 Block legacy' -State 'enabledForReportingButNotEnforced' -ClientApps @('other') -Grant @('block')); Set-SD $true
            $f = V 'Test-TPControlAADLegacyAuth' 'AAD-1.1'
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'CA01 Block legacy \[report-only\]'
            $f.Detail | Should -Not -Match 'nothing is blocked'
        }

        It 'AAD-11.1: Security Defaults on is Satisfied — device code flow is blocked by Security Defaults' {
            Set-CA @(); Set-SD $true
            $f = V 'Test-TPControlAADDeviceCode' 'AAD-11.1'
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'device code flow are blocked'
        }

        It 'AAD-1.3: Security Defaults on is Partial (Medium) for standard admin MFA at every sign-in, never the Critical Gap' {
            Set-CA @(); Set-SD $true
            $f = V 'Test-TPControlAADPhishResistantMFA' 'AAD-1.3'
            $f.State       | Should -Be 'Partial'
            $f.Severity    | Should -Be 'Medium'
            $f.Detail      | Should -Match 'every sign-in'
            $f.Detail      | Should -Match 'phishing-resistant'
            $f.Remediation | Should -Match 'turn off Security Defaults'
        }

        It 'Security Defaults on while the Conditional Access read lists a policy as On is not assessed and never credited (AAD-1.3, AAD-11.1, AAD-10.4)' {
            Set-SD $true
            Set-CA @(
                (New-Pol -Name 'Admins phishing-resistant' -Users @() -Roles @($script:GA) -Strength '00000000-0000-0000-0000-000000000004'),
                (New-Pol -Name 'Block device code' -AuthFlows @{ transferMethods = 'deviceCodeFlow' } -Grant @('block')),
                (New-Pol -Name 'Sign-in frequency' -Grant @('mfa') -Session @{ SignInFrequency = @{ IsEnabled = $true; FrequencyInterval = 'timeBased'; Value = 12; Type = 'hours' } }))
            foreach ($p in @(@('Test-TPControlAADPhishResistantMFA','AAD-1.3'), @('Test-TPControlAADDeviceCode','AAD-11.1'), @('Test-TPControlAADSignInFrequency','AAD-10.4'))) {
                $f = V $p[0] $p[1]
                $f.State  | Should -Be 'NotApplicable' -Because $p[1]
                $f.Detail | Should -Match 'not assessed'
                (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:'
            }
        }
    }

    Context 'capabilities only Conditional Access provides' {
        It 'AAD-2.1: Security Defaults on is a Gap that names what Security Defaults provides and never says password-only; read as disabled it says disabled' {
            Set-CA @(); Set-SD $true
            $f = V 'Test-TPControlAADCA' 'AAD-2.1'
            $f.State       | Should -Be 'Gap'
            $f.Detail      | Should -Match 'AAD-1\.1'
            $f.Detail      | Should -Match 'cannot be turned on'
            $f.Detail      | Should -Not -Match 'password-only'
            $f.Remediation | Should -Not -Match 'report-only mode first'
            Clear-TPState; Set-CA @(); Set-SD $false
            $g = V 'Test-TPControlAADCA' 'AAD-2.1'
            $g.Detail | Should -Match 'Security Defaults is disabled'
            $g.Detail | Should -Not -Match 'relies on Security Defaults'
        }

        It 'AAD-2.2: under Security Defaults none defined is still the Gap (licensed but not configured); defined locations earn no credit; not read is not assessed' {
            Set-CA @(); Set-SD $true
            $g = V 'Test-TPControlAADNamedLocations' 'AAD-2.2'
            $g.State       | Should -Be 'Gap' -Because 'with Security Defaults off the same data is a Gap; license gating, not this evaluator, handles an unlicensed tenant'
            $g.Detail      | Should -Match '^Security Defaults is enabled\. No named locations are defined\.'
            $g.Remediation | Should -Match 'turn off Security Defaults'
            (@($g.FrameworkIds) -join ' ') | Should -Match 'NIST:'
            Clear-TPState; Set-CA @(); Set-SD $false
            (V 'Test-TPControlAADNamedLocations' 'AAD-2.2').State | Should -Be 'Gap'

            Clear-TPState; Set-CA @() -Locations @(@{ DisplayName = 'Office'; IsTrusted = $true }); Set-SD $true
            $f = V 'Test-TPControlAADNamedLocations' 'AAD-2.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match '1 marked trusted'
            $f.Detail | Should -Match 'earn no credit'
            (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:'

            foreach ($unread in @({ Set-CA @() -Status @{ NamedLocations = 'Failed'; TokenProtection = 'Collected' } }, { Set-CA @() -Success $false })) {
                Clear-TPState; & $unread; Set-SD $true
                $n = V 'Test-TPControlAADNamedLocations' 'AAD-2.2'
                $n.State  | Should -Be 'NotApplicable'
                $n.Detail | Should -Match 'not collected'
            }
        }

        It 'AAD-11.4: Security Defaults on is a Gap even when the beta token-protection read failed' {
            Set-CA @() -Status @{ NamedLocations = 'Collected'; TokenProtection = 'Failed' }; Set-SD $true
            (V 'Test-TPControlAADTokenProtection' 'AAD-11.4').State | Should -Be 'Gap'
        }

        It 'AAD-1.4, AAD-1.5, AAD-10.1, AAD-11.5 under Security Defaults stay Gaps and name it; AAD-1.4 no longer says "let through without a challenge"' {
            Set-CA @(); Set-SD $true
            foreach ($p in @(@('Test-TPControlAADSignInRisk','AAD-1.4'), @('Test-TPControlAADUserRisk','AAD-1.5'), @('Test-TPControlAADIdentityProtection','AAD-10.1'), @('Test-TPControlAADContinuousAccess','AAD-11.5'))) {
                $f = V $p[0] $p[1]
                $f.State  | Should -Be 'Gap' -Because $p[1]
                $f.Detail | Should -Match 'Security Defaults is enabled' -Because $p[1]
                if ($p[1] -eq 'AAD-1.4') { $f.Detail | Should -Not -Match 'without a challenge' }
            }
        }

        It 'AAD-2.3 and INT-1.2: a report-only compliant-device policy beside Security Defaults is a Gap for both, not Partial' {
            Set-CA @(New-Pol -Name 'Require compliant device' -State 'enabledForReportingButNotEnforced' -Grant @('compliantDevice')); Set-SD $true
            Set-TPRawData -Key 'Intune-DeviceCompliance' -Data (Bag @{})
            $d = V 'Test-TPControlAADDeviceComplianceCA' 'AAD-2.3'
            $d.State  | Should -Be 'Gap'
            # Microsoft: users are prompted "based on factors such as location,
            # device, role, and task", so the prompts DO consider the device;
            # what Security Defaults lacks is a device requirement.
            $d.Detail | Should -Not -Match 'do not check the device'
            $d.Detail | Should -Match 'do not require the device to be compliant, managed or hybrid-joined'
            $i = V 'Test-TPControlIntune' 'INT-1.2'
            $i.State  | Should -Be 'Gap'
            $i.Detail | Should -Match 'Security Defaults'
        }
    }

    Context 'break-glass and standing access' {
        It 'AAD-7.2: Security Defaults on requires manual verification, never the no-break-glass Gap; with Security Defaults disabled the same data is still the Gap' {
            $gov = Bag @{ BreakGlassIndicators = @(@{ PrincipalId = 'ga1'; DisplayName = 'GA1'; CAExcluded = $false; Synced = $false }, @{ PrincipalId = 'ga2'; DisplayName = 'GA2'; CAExcluded = $false; Synced = $false }); SectionStatus = @{ BreakGlassIndicators = 'Collected' } }
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data $gov; Set-SD $true
            $f = V 'Test-TPControlAADBreakGlass' 'AAD-7.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'emergency access'
            $f.Detail | Should -Match 'requires manual verification'
            $f.Detail | Should -Match 'directory synchronization accounts' -Because 'Microsoft excludes them automatically, so "no account can be excluded" is overstated'
            $f.Detail | Should -Not -Match 'no account can be excluded from it[,.]'
            $f.Detail | Should -Not -Match 'If CA policies break'
            (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:'
            Clear-TPState; Set-TPRawData -Key 'AAD-IdentityGovernance' -Data $gov; Set-SD $false
            (V 'Test-TPControlAADBreakGlass' 'AAD-7.2').State | Should -Be 'Gap'
        }

        It 'BreakGlassIndicators says whether the CA read was not run or failed (Get-TPSectionNotRunReasonCode)' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                return @{ value = @() }
            }
            $gas = @((Asg 'ga1' 'GA1'))
            $pool = @($gas | ForEach-Object { $c = @{} + $_; $c.Source = 'permanent'; $c })
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = $gas; AllPrivilegedAssignments = $pool; SectionStatus = @{ RoleAssignments = 'Collected' } })
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            $d = (Get-TPRawData -Key 'AAD-IdentityGovernance').Data
            $d.SectionStatus.BreakGlassIndicators | Should -Be 'NotRun'
            $d.SectionNotRunReason['BreakGlassIndicators'] | Should -BeExactly 'PrerequisiteNotRun' -Because 'no AAD-CAPolicies key: the CA read was not run in this assessment'
            $d.SectionPrerequisite['BreakGlassIndicators'] | Should -BeExactly 'AAD-CAPolicies'
            Set-TPRawData -Key 'AAD-CAPolicies' -Data ([ordered]@{ CollectorId = 'AAD-CAPolicies'; CollectedAt = (Get-Date).ToString('o'); Success = $false; Data = [ordered]@{} })
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            $d = (Get-TPRawData -Key 'AAD-IdentityGovernance').Data
            $d.SectionNotRunReason['BreakGlassIndicators'] | Should -BeExactly 'PrerequisiteFailed' -Because 'the CA read ran and did not succeed'
            $d.SectionPrerequisite['BreakGlassIndicators'] | Should -BeExactly 'AAD-CAPolicies'
        }

        It 'AAD-7.2: drives the real AAD-IdentityGovernance collector on a Security Defaults tenant and still reports not applicable' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                return @{ value = @() }
            }
            # The Roles collector's shape: permanent assignments plus the
            # permanent-and-eligible pool the break-glass check reads.
            $gas = @((Asg 'ga1' 'GA1'), (Asg 'ga2' 'GA2'))
            $pool = @($gas | ForEach-Object { $c = @{} + $_; $c.Source = 'permanent'; $c })
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = $gas; AllPrivilegedAssignments = $pool; SectionStatus = @{ RoleAssignments = 'Collected' } })
            Set-CA @(); Set-SD $true
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            Get-TPNestedProperty -Object (Get-TPRawData -Key 'AAD-IdentityGovernance') -Path 'Data.SectionStatus.BreakGlassIndicators' | Should -Be 'Collected' -Because 'the collector must reach the exclusion check, which writes CAExcluded = $false for both'
            $f = V 'Test-TPControlAADBreakGlass' 'AAD-7.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match '2 permanent Global Administrator assignment\(s\) are on accounts not marked as synchronized'
            $f.Detail | Should -Match 'requires manual verification'
            $f.CurrentValue | Should -Match 'GA1, GA2'
        }

        # First live run on the owner's tenant: the break-glass account was
        # excluded from every policy that can block sign-in, but SharePoint's
        # app-enforced restrictions policy (session control only, no grant)
        # reached it, so AAD-7.2 said "no emergency access path".
        It 'AAD-7.2: every enabled policy counts (a session-only one too); an account excluded from every grant policy is a named candidate, not a pass' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                return @{ value = @() }
            }
            $gas = @((Asg 'bg1' 'BG1'), (Asg 'bg2' 'BG2'), (Asg 'adm' 'Admin'))
            $pool = @($gas | ForEach-Object { $c = @{} + $_; $c.Source = 'permanent'; $c })
            $roles = { Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = $gas; AllPrivilegedAssignments = $pool; SectionStatus = @{ RoleAssignments = 'Collected' } }) }
            $session = New-Pol -Name 'SharePoint app-enforced restrictions' -Session @{ ApplicationEnforcedRestrictions = $true }
            $block = New-Pol -Name 'Block legacy' -ClientApps @('other') -Grant @('block'); $block.Conditions.Users.ExcludeUsers = @('bg1', 'bg2')

            # 1. Excluded from the block policy, reached by the session-only one: candidates, Partial, the policy named.
            & $roles; Set-CA @($session, $block); Set-SD $false
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            $f = V 'Test-TPControlAADBreakGlass' 'AAD-7.2'
            $f.State  | Should -Be 'Partial' -Because 'Microsoft: exclude emergency access accounts from policies that block OR RESTRICT sign-in'
            $f.Detail | Should -Match "BG1 \(bg1@x\.onmicrosoft\.com\) is excluded from every policy with a grant control but is still reached by 'SharePoint app-enforced restrictions'"
            $f.Detail | Should -Match 'BG2 \(bg2@x\.onmicrosoft\.com\)'
            $f.CurrentValue | Should -Match '2 candidate break-glass account'

            # 2. Excluded from that policy too: Satisfied.
            Clear-TPState
            $session.Conditions.Users.ExcludeUsers = @('bg1', 'bg2')
            & $roles; Set-CA @($session, $block); Set-SD $false
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            (V 'Test-TPControlAADBreakGlass' 'AAD-7.2').State | Should -Be 'Satisfied'

            # 3. A report-only policy enforces nothing and is not counted.
            Clear-TPState
            $staged = New-Pol -Name 'Staged MFA' -State 'enabledForReportingButNotEnforced' -Grant @('mfa')
            & $roles; Set-CA @($session, $block, $staged); Set-SD $false
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            (V 'Test-TPControlAADBreakGlass' 'AAD-7.2').State | Should -Be 'Satisfied'

            # 4. One account fully excluded; the other still reached by a grant policy: Partial, the policy named.
            Clear-TPState
            $mfa = New-Pol -Name 'Require MFA all users' -Grant @('mfa'); $mfa.Conditions.Users.ExcludeUsers = @('bg1')
            & $roles; Set-CA @($session, $block, $mfa); Set-SD $false
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            $f = V 'Test-TPControlAADBreakGlass' 'AAD-7.2'
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match "BG2 \(bg2@x\.onmicrosoft\.com\) is still reached by 'Require MFA all users'"
            $f.Detail | Should -Not -Match 'is excluded from every policy with a grant control' -Because 'BG2 is reached by a grant policy, so it is not a candidate'
        }

        It 'AAD-7.2: results collected before the candidate fields replay unchanged' {
            $gov = Bag @{ BreakGlassIndicators = @(@{ PrincipalId = 'bg1'; DisplayName = 'BG1'; UPN = 'bg1@x'; CAExcluded = $false; Synced = $false }) }
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data $gov
            Set-SD $false
            $f = V 'Test-TPControlAADBreakGlass' 'AAD-7.2'
            $f.State | Should -Be 'Gap'
        }

        It 'AAD-3.2: under Security Defaults a stale CAExcluded=$true is not credited — two permanent cloud-only Global Administrators beside PIM-eligible assignments are not applicable, and a permanent Exchange Administrator is still a Gap that says none was set aside' {
            $pim = Bag @{ EligibleSchedules = @('e1'); ActiveSchedules = @(); SectionStatus = @{ EligibleSchedules = 'Collected' } }
            $gov = Bag @{ BreakGlassIndicators = @(@{ PrincipalId = 'bg1'; CAExcluded = $true; Synced = $false }, @{ PrincipalId = 'bg2'; CAExcluded = $true; Synced = $false }) }
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = @((Asg 'bg1' 'BG1'), (Asg 'bg2' 'BG2')); SectionStatus = @{ RoleAssignments = 'Collected' } })
            Set-TPRawData -Key 'AAD-PIMSchedules' -Data $pim
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data $gov
            Set-SD $true
            $f = V 'Test-TPControlAADNoPermanentAdmins' 'AAD-3.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Not -Match 'BG1|BG2' -Because 'account names go in CurrentValue only'
            $f.Detail | Should -Match 'requires manual verification'
            $f.Detail | Should -Match 'not marked as synchronized from on-premises' -Because 'a $null OnPremisesSyncEnabled is what was read, not proof of cloud-only'
            $f.Detail | Should -Match 'directory synchronization accounts'

            Clear-TPState
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = @((Asg 'bg1' 'BG1'), (Asg 'bg2' 'BG2'), (Asg 'ex1' 'Ex Admin' 'Exchange Administrator' '29232cdf-9323-42fd-ade2-1d097af3e4de')); SectionStatus = @{ RoleAssignments = 'Collected' } })
            Set-TPRawData -Key 'AAD-PIMSchedules' -Data $pim
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data $gov
            Set-SD $true
            $g = V 'Test-TPControlAADNoPermanentAdmins' 'AAD-3.2'
            $g.State  | Should -Be 'Gap'
            $g.Detail | Should -Match 'none was set aside'
            $g.Detail | Should -Match '^Security Defaults is enabled\. 3 permanent' -Because 'the two Global Administrators are not set aside beside Security Defaults'
            (@($g.FrameworkIds) -join ' ') | Should -Match 'NIST:'
        }

        It 'AAD-3.2: Security Defaults on while the Conditional Access read lists a policy as On is not assessed, never a Security Defaults verdict' {
            $pim = Bag @{ EligibleSchedules = @('e1'); ActiveSchedules = @(); SectionStatus = @{ EligibleSchedules = 'Collected' } }
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = @((Asg 'bg1' 'BG1'), (Asg 'ex1' 'Ex Admin' 'Exchange Administrator' '29232cdf-9323-42fd-ade2-1d097af3e4de')); SectionStatus = @{ RoleAssignments = 'Collected' } })
            Set-TPRawData -Key 'AAD-PIMSchedules' -Data $pim
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data (Bag @{ BreakGlassIndicators = @(@{ PrincipalId = 'bg1'; CAExcluded = $true; Synced = $false }) })
            Set-CA @(New-Pol -Name 'MFA all users' -Grant @('mfa')); Set-SD $true
            $f = V 'Test-TPControlAADNoPermanentAdmins' 'AAD-3.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'not assessed'
            $f.Detail | Should -Not -Match 'none was set aside'
        }
    }

    Context 'controls outside Entra ID that depend on Conditional Access' {
        # Microsoft: "Blocking or limiting access on unmanaged devices relies
        # on Microsoft Entra Conditional Access policies"; none can be on
        # beside Security Defaults, so the SharePoint setting is not credited.
        It 'SPO-1.5: a restricting unmanaged-device setting beside Security Defaults is a Gap naming it, never Satisfied; not read, it passes as before' {
            $ts = @{ IsLegacyAuthProtocolsEnabled = $false; IsUnmanagedSyncAppForTenantRestricted = $false; SharingCapability = 'externalUserAndGuestSharing'; AllowedDomainGuidsForSyncApp = @(); DeletedUserPersonalSiteRetentionPeriodInDays = 365 }
            foreach ($cap in 'AllowLimitedAccess', 'BlockAccess', 'AuthenticationContext', 'AllowFullAccess') {
                Clear-TPState
                Set-TPRawData -Key 'SharePoint' -Data (Bag @{ TenantSettings = $ts; TenantSettingsSPO = @{ ConditionalAccessPolicy = $cap }; ExternalSharing = $ts.SharingCapability })
                Set-SD $true
                $f = V 'Test-TPControlSharePoint' 'SPO-1.5'
                $f.State       | Should -Be 'Gap' -Because $cap
                $f.Detail      | Should -Match '^Security Defaults is enabled\.' -Because $cap
                $f.Detail      | Should -Match 'relies on Microsoft Entra Conditional Access policies' -Because $cap
                $f.Remediation | Should -Match 'turn off Security Defaults' -Because $cap
                (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:'
            }
            foreach ($sd in @($null, $false)) {
                Clear-TPState
                Set-TPRawData -Key 'SharePoint' -Data (Bag @{ TenantSettings = $ts; TenantSettingsSPO = @{ ConditionalAccessPolicy = 'AllowLimitedAccess' }; ExternalSharing = $ts.SharingCapability })
                Set-SD $sd
                (V 'Test-TPControlSharePoint' 'SPO-1.5').State | Should -Be 'Satisfied' -Because "Security Defaults read as '$sd'"
            }
        }
    }

    Context 'definitions match the verdicts' {
        # Security Defaults prompts ordinary users only when Microsoft decides
        # it is necessary; only 16 administrator roles do MFA at every sign-in.
        # The definition AAD-1.2 is scored against must say that, or a
        # Satisfied under Security Defaults contradicts its own detail.
        It 'AAD-1.2''s definition does not claim Security Defaults requires MFA of every user at every sign-in' {
            $c = @(Get-TPControlDefinitions | Where-Object ControlId -eq 'AAD-1.2')[0]
            $c.Description | Should -Not -Match 'Security Defaults requires MFA for all users on every sign-in'
            $c.Description | Should -Match 'when Microsoft decides it is necessary'
            $c.Description | Should -Match '16 administrator roles'
        }
    }

    Context 'reporting' {
        It 'AAD-3.2 and AAD-7.2 under Security Defaults are filed for manual review and reach the questionnaire; AAD-2.2 with unusable locations does not apply; none is license gated' {
            Set-SD $true
            Set-CA @() -Locations @(@{ DisplayName = 'Office'; IsTrusted = $true })
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = @((Asg 'bg1' 'BG1'), (Asg 'bg2' 'BG2')); SectionStatus = @{ RoleAssignments = 'Collected' } })
            Set-TPRawData -Key 'AAD-PIMSchedules' -Data (Bag @{ EligibleSchedules = @('e1'); ActiveSchedules = @(); SectionStatus = @{ EligibleSchedules = 'Collected' } })
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data (Bag @{ BreakGlassIndicators = @(
                @{ PrincipalId = 'bg1'; DisplayName = 'BG1'; CAExcluded = $false; Synced = $false; Source = 'permanent' },
                @{ PrincipalId = 'bg2'; DisplayName = 'BG2'; CAExcluded = $false; Synced = $false; Source = 'permanent' }); SectionStatus = @{ BreakGlassIndicators = 'Collected' } })
            foreach ($fn in 'Test-TPControlAADNamedLocations', 'Test-TPControlAADNoPermanentAdmins', 'Test-TPControlAADBreakGlass') { & $fn 3>$null | Out-Null }
            $scope = Get-TPAssessmentScope -Findings (Get-TPFindings) -RawData (Get-TPRawData)
            # Emergency access accounts apply to every tenant; the tool cannot
            # identify them beside Security Defaults. "Checked and not
            # applicable to this tenant" would be false.
            foreach ($cid in 'AAD-3.2', 'AAD-7.2') {
                @($scope.NoProgrammaticCheck   | ForEach-Object ControlId) | Should -Contain $cid
                @($scope.NotApplicableToTenant | ForEach-Object ControlId) | Should -Not -Contain $cid
                @($scope.CollectionIncomplete  | ForEach-Object ControlId) | Should -Not -Contain $cid
                @($scope.LicenceBlocked        | ForEach-Object ControlId) | Should -Not -Contain $cid
            }
            $items = @(Get-TPManualReviewItems -Scope $scope)
            $asked = @($items | ForEach-Object { $_['ControlId'] })
            $asked | Should -Contain 'AAD-3.2'
            $asked | Should -Contain 'AAD-7.2'
            # The question is the Description verbatim: beside Security Defaults
            # a CA exclusion has no effect, so it must say what to confirm then.
            $q = @($items | Where-Object { $_['ControlId'] -eq 'AAD-7.2' })[0]['Question']
            $q | Should -Match 'While Security Defaults is enabled'
            $q | Should -Match 'confirmed to exist'
            # Both controls ran their automated check; the limitation must not
            # say they have none.
            $lim = @($scope.Limitations | Where-Object { $_ -match 'manual review' })[0]
            $lim | Should -Match 'could not reach a verdict'
            @($scope.NotApplicableToTenant | ForEach-Object ControlId) | Should -Contain 'AAD-2.2'
            @($scope.LicenceBlocked        | ForEach-Object ControlId) | Should -Not -Contain 'AAD-2.2'
        }

        # Set-TPLicenseGating never moves a Satisfied, so asserting AAD-1.1 /
        # AAD-11.1 stay Satisfied after gating proved nothing. What the
        # exemption decides is the per-finding license answer every consumer
        # asks; assert that directly, both ways.
        It 'on a Business Standard tenant with Security Defaults, AAD-1.1 and AAD-11.1 findings need no license; the gated AAD-1.3 keeps the Security Defaults reason' {
            Set-CA @(); Set-SD $true
            foreach ($fn in 'Test-TPControlAADLegacyAuth', 'Test-TPControlAADDeviceCode', 'Test-TPControlAADPhishResistantMFA') { & $fn 3>$null | Out-Null }
            $prof = Get-TPTenantLicenseProfile -SubscribedSkus @(@{ SkuPartNumber = 'O365_BUSINESS_PREMIUM'; ServicePlans = @('EXCHANGE_S_STANDARD','INTUNE_O365','TEAMS1','SHAREPOINTSTANDARD','RMS_S_BASIC') })
            $byId = @{}; foreach ($f in Get-TPFindings) { $byId[$f.ControlId] = $f }
            foreach ($cid in 'AAD-1.1', 'AAD-11.1') {
                Test-TPLicenseRequirementMet -LicenseRequirement 'M365 Business Premium or Entra ID P1' -LicenseProfile $prof -ControlId $cid -Finding $byId[$cid] | Should -BeTrue -Because "$cid is met by Security Defaults, which needs no license"
                Test-TPLicenseRequirementMet -LicenseRequirement 'M365 Business Premium or Entra ID P1' -LicenseProfile $prof -ControlId $cid | Should -BeFalse -Because 'without the finding the Conditional Access requirement applies'
            }
            Test-TPLicenseRequirementMet -LicenseRequirement 'M365 Business Premium or Entra ID P1' -LicenseProfile $prof -ControlId 'AAD-1.3' -Finding $byId['AAD-1.3'] | Should -BeFalse -Because 'phishing-resistant MFA needs Conditional Access'
            $null = Set-TPLicenseGating -LicenseProfile $prof
            $byId = @{}; foreach ($f in Get-TPFindings) { $byId[$f.ControlId] = $f }
            $byId['AAD-1.3'].State  | Should -Be 'NotApplicable'
            $byId['AAD-1.3'].Detail | Should -Match 'upgrade opportunity'
            $byId['AAD-1.3'].Detail | Should -Match 'Security Defaults is enabled'
        }

        # Security Defaults is free, yet AAD-1.2's requirement string names
        # Entra ID P1 (the Conditional Access route). Gating the Security
        # Defaults shortfall said "requires ... P1, upgrade opportunity" when
        # the fix is a registration campaign, while the all-registered pass
        # stayed scored: the pass counted and the shortfall never did.
        It 'AAD-1.2 through Security Defaults on a Business Standard tenant: a registration shortfall stays a scored Partial, and registration not collected is a collection gap, not license gated' {
            $prof = Get-TPTenantLicenseProfile -SubscribedSkus @(@{ SkuPartNumber = 'O365_BUSINESS_PREMIUM'; ServicePlans = @('EXCHANGE_S_STANDARD','INTUNE_O365','TEAMS1','SHAREPOINTSTANDARD','RMS_S_BASIC') })
            $users = @(@{ UserPrincipalName = 'a@corp.example'; DisplayName = 'A'; AccountEnabled = $true; UserType = 'Member' }, @{ UserPrincipalName = 'b@corp.example'; DisplayName = 'B'; AccountEnabled = $true; UserType = 'Member' })
            $reg = @(@{ UserPrincipalName = 'a@corp.example'; IsMfaRegistered = $true }, @{ UserPrincipalName = 'b@corp.example'; IsMfaRegistered = $false })
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $users; MFARegistration = @{ RegistrationDetails = $reg }; SectionStatus = @{ MFARegistration = 'Collected' } })
            Set-CA @(); Set-SD $true
            & 'Test-TPControlAADMFA' 3>$null | Out-Null
            $null = Set-TPLicenseGating -LicenseProfile $prof
            $f = @(Get-TPFindings | Where-Object ControlId -eq 'AAD-1.2')[0]
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Not -Match 'upgrade opportunity'
            Test-TPLicenseRequirementMet -LicenseRequirement 'M365 Business Premium or Entra ID P1' -LicenseProfile $prof -ControlId 'AAD-1.2' -Finding $f | Should -BeTrue
            Test-TPLicenseRequirementMet -LicenseRequirement 'M365 Business Premium or Entra ID P1' -LicenseProfile $prof -ControlId 'AAD-1.2' | Should -BeFalse -Because 'without the finding the Conditional Access requirement still applies'

            # The CA-path AAD-1.2 on the same tenant is still gated.
            Clear-TPState
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $users; MFARegistration = @{ RegistrationDetails = $reg }; SectionStatus = @{ MFARegistration = 'Collected' } })
            Set-CA @(); Set-SD $false
            & 'Test-TPControlAADMFA' 3>$null | Out-Null
            $null = Set-TPLicenseGating -LicenseProfile $prof
            $c = @(Get-TPFindings | Where-Object ControlId -eq 'AAD-1.2')[0]
            $c.State  | Should -Be 'NotApplicable'
            $c.Detail | Should -Match 'upgrade opportunity'

            Clear-TPState
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $users; MFARegistration = @{ RegistrationDetails = @() }; SectionStatus = @{ MFARegistration = 'Failed' } })
            Set-CA @(); Set-SD $true
            & 'Test-TPControlAADMFA' 3>$null | Out-Null
            $null = Set-TPLicenseGating -LicenseProfile $prof
            $scope = Get-TPAssessmentScope -Findings (Get-TPFindings) -RawData (Get-TPRawData) -LicenseProfile $prof
            @($scope.CollectionIncomplete | ForEach-Object ControlId) | Should -Contain 'AAD-1.2'
            @($scope.LicenceBlocked       | ForEach-Object ControlId) | Should -Not -Contain 'AAD-1.2'
        }

        It 'AAD-1.2 through Security Defaults says the registration report needs Entra ID P1 or P2, and says re-running will not help only when Graph refused it for that reason' {
            $users = @(@{ UserPrincipalName = 'a@corp.example'; DisplayName = 'A'; AccountEnabled = $true; UserType = 'Member' })
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $users; MFARegistration = @{ RegistrationDetails = @() }; MFARegistrationFailure = 'PremiumLicenseRequired'; SectionStatus = @{ MFARegistration = 'Failed' } })
            Set-CA @(); Set-SD $true
            $f = V 'Test-TPControlAADMFA' 'AAD-1.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'P1 or P2'
            $f.Detail | Should -Match 'Re-running will not change this'
            $f.Detail | Should -Match 'not collected'
            (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:'

            Clear-TPState
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $users; MFARegistration = @{ RegistrationDetails = @() }; SectionStatus = @{ MFARegistration = 'Failed' } })
            Set-CA @(); Set-SD $true
            $g = V 'Test-TPControlAADMFA' 'AAD-1.2'
            $g.Detail | Should -Match 'P1 or P2'
            $g.Detail | Should -Not -Match 'Re-running will not change this' -Because 'the failure was not the license refusal'
        }

        It 'AAD-1.2 through Security Defaults with no enabled members is not applicable and carries its citations' {
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = @(); MFARegistration = @{ RegistrationDetails = @() }; SectionStatus = @{ MFARegistration = 'Collected' } })
            Set-CA @(); Set-SD $true
            $f = V 'Test-TPControlAADMFA' 'AAD-1.2'
            $f.State | Should -Be 'NotApplicable'
            (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:'
        }
    }

    # $null means "not read", never "disabled". Microsoft documents that no
    # Conditional Access policy can be turned on while Security Defaults is
    # enabled, so a CA read with a policy On proves it is off and the CA
    # logic stands. With no policy On it may be either, and a control whose
    # verdict differs between the two (AAD-1.1, AAD-11.1, AAD-1.3, AAD-1.2)
    # scored the Gap — "Device code authentication flow is not blocked" on a
    # tenant whose Security Defaults may be blocking it.
    Context 'Security Defaults not read' {
        BeforeAll {
            $script:SdPairs = @(@('Test-TPControlAADLegacyAuth','AAD-1.1'), @('Test-TPControlAADDeviceCode','AAD-11.1'), @('Test-TPControlAADPhishResistantMFA','AAD-1.3'))
            $script:BSProf = { Get-TPTenantLicenseProfile -SubscribedSkus @(@{ SkuPartNumber = 'O365_BUSINESS_PREMIUM'; ServicePlans = @('EXCHANGE_S_STANDARD','INTUNE_O365','TEAMS1','SHAREPOINTSTANDARD','RMS_S_BASIC') }) }
        }

        It 'AAD-1.1, AAD-11.1 and AAD-1.3 with the state not read and no CA policy On are not assessed, with citations, never the Gap that assumes it is off' {
            foreach ($pols in @(@(), @(New-Pol -Name 'Pilot MFA' -State 'enabledForReportingButNotEnforced' -Grant @('mfa')))) {
                foreach ($p in $script:SdPairs) {
                    Clear-TPState; Set-CA $pols; Set-SD $null
                    $f = V $p[0] $p[1]
                    $f.State  | Should -Be 'NotApplicable' -Because $p[1]
                    $f.Detail | Should -Match '^Security Defaults state was not read\. No Conditional Access policy is On' -Because $p[1]
                    $f.Detail | Should -Match 'if Security Defaults is enabled, .+; if it is disabled, ' -Because $p[1]
                    $f.Detail | Should -Not -Match 'is not blocked|No CA policy found' -Because $p[1]
                    (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:' -Because $p[1]
                }
            }
        }

        It 'the same evaluators keep the Conditional Access verdict when a CA policy is On, since Security Defaults cannot be on' {
            foreach ($p in $script:SdPairs) {
                Clear-TPState; Set-CA @(New-Pol -Name 'Pilot device' -Users @('u1') -Grant @('compliantDevice')); Set-SD $null
                # A compliant-device grant on all client app types is a legacy-auth
                # block legacy clients cannot satisfy (Test-TPCABlocksLegacyAuth),
                # here for one pilot user only, so AAD-1.1 is a Gap too. The point of
                # this case is that the CA verdict is kept, never the
                # Security-Defaults-not-read NotApplicable.
                (V $p[0] $p[1]).State | Should -Be 'Gap' -Because $p[1]
            }
        }

        It 'a Security Defaults state that was not read is filed as a collection gap on a Business Standard tenant, never license gated' {
            $users = @(@{ UserPrincipalName = 'a@corp.example'; DisplayName = 'A'; AccountEnabled = $true; UserType = 'Member' })
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $users; MFARegistration = @{ RegistrationDetails = @(@{ UserPrincipalName = 'a@corp.example'; IsMfaRegistered = $true }) }; SectionStatus = @{ MFARegistration = 'Collected' } })
            Set-CA @(); Set-SD $null
            foreach ($p in $script:SdPairs) { & $p[0] 3>$null | Out-Null }
            Test-TPControlAADMFA 3>$null | Out-Null
            $prof = & $script:BSProf
            $null = Set-TPLicenseGating -LicenseProfile $prof
            $scope = Get-TPAssessmentScope -Findings (Get-TPFindings) -RawData (Get-TPRawData) -LicenseProfile $prof
            foreach ($cid in 'AAD-1.1', 'AAD-11.1', 'AAD-1.3', 'AAD-1.2') {
                @($scope.CollectionIncomplete | ForEach-Object ControlId) | Should -Contain $cid
                @($scope.LicenceBlocked       | ForEach-Object ControlId) | Should -Not -Contain $cid
            }
        }
    }

    Context 'break-glass beside Security Defaults: what the role data proves' {
        BeforeAll {
            function script:Set-Gov([object[]] $Gas) {
                Set-TPRawData -Key 'AAD-IdentityGovernance' -Data (Bag @{ BreakGlassIndicators = @($Gas); SectionStatus = @{ BreakGlassIndicators = 'Collected' } })
            }
        }

        # Microsoft recommends two cloud-only emergency access accounts
        # PERMANENTLY assigned Global Administrator. With every Global
        # Administrator synchronized from on-premises, none can be one of
        # them; the finding was "not assessed" and the score went up.
        It 'AAD-7.2: every Global Administrator synchronized from on-premises is a Gap — no emergency access account of the recommended kind exists' {
            Set-Gov @(@{ PrincipalId = 'ga1'; DisplayName = 'GA1'; CAExcluded = $false; Synced = $true; Source = 'permanent' },
                      @{ PrincipalId = 'ga2'; DisplayName = 'GA2'; CAExcluded = $false; Synced = $true; Source = 'permanent' })
            Set-SD $true
            $f = V 'Test-TPControlAADBreakGlass' 'AAD-7.2'
            $f.State    | Should -Be 'Gap'
            $f.Severity | Should -Be 'High'
            $f.Detail   | Should -Match '^Security Defaults is enabled\. 2 Global Administrator assignment\(s\) were read \(2 on accounts marked as synchronized'
            $f.Detail   | Should -Match 'no emergency access account of the recommended kind exists'
            $f.Detail   | Should -Not -Match 'requires manual verification|If CA policies break'
            # Security Defaults requires MFA of every Global Administrator: the method must satisfy it.
            $f.Remediation | Should -Match 'register a passwordless method.*satisfies the MFA Security Defaults requires'
            (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:'
        }

        It 'AAD-7.2: one permanent Global Administrator not marked as synchronized (a second only PIM-eligible) is a Gap that says the two-account recommendation is not met' {
            Set-Gov @(@{ PrincipalId = 'ga1'; DisplayName = 'GA1'; CAExcluded = $false; Synced = $false; Source = 'permanent' },
                      @{ PrincipalId = 'ga2'; DisplayName = 'GA2'; CAExcluded = $false; Synced = $false; Source = 'eligible' })
            Set-SD $true
            $f = V 'Test-TPControlAADBreakGlass' 'AAD-7.2'
            $f.State        | Should -Be 'Gap'
            $f.Detail       | Should -Match '1 PIM-eligible'
            $f.Detail       | Should -Match 'two-account recommendation is not met'
            $f.CurrentValue | Should -Match ': 1 \(GA1\)$'
        }

        It 'AAD-7.2: with the Global Administrator list not collected the finding is a collection gap, not manual review' {
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data (Bag @{ BreakGlassIndicators = @(); SectionStatus = @{ BreakGlassIndicators = 'Failed' } })
            Set-SD $true
            $f = V 'Test-TPControlAADBreakGlass' 'AAD-7.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'was not collected'
            $f.Detail | Should -Not -Match 'requires manual verification'
            $scope = Get-TPAssessmentScope -Findings (Get-TPFindings) -RawData (Get-TPRawData)
            @($scope.CollectionIncomplete | ForEach-Object ControlId) | Should -Contain 'AAD-7.2'
        }

        It 'AAD-3.2: a single remaining permanent Global Administrator is described as one account, not "these are the two"' {
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = @((Asg 'bg1' 'BG1')); SectionStatus = @{ RoleAssignments = 'Collected' } })
            Set-TPRawData -Key 'AAD-PIMSchedules' -Data (Bag @{ EligibleSchedules = @('e1'); ActiveSchedules = @(); SectionStatus = @{ EligibleSchedules = 'Collected' } })
            Set-SD $true
            $f = V 'Test-TPControlAADNoPermanentAdmins' 'AAD-3.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'on 1 account\(s\)'
            $f.Detail | Should -Match 'whether this account is one of the two'
            $f.Detail | Should -Not -Match 'these are the two'
            $f.Detail | Should -Match 'requires manual verification'
        }
    }

    Context 'details state only what was read' {
        # Security Defaults does not REQUIRE a phishing-resistant method, but
        # it does not rule one out (passkeys are available on every edition),
        # and the tool never read which methods administrators use.
        It 'AAD-2.1 does not claim the administrators'' methods are not phishing-resistant' {
            Set-CA @(); Set-SD $true
            $f = V 'Test-TPControlAADCA' 'AAD-2.1'
            $f.Detail | Should -Not -Match 'methods that are not phishing-resistant'
            $f.Detail | Should -Match 'no requirement that the method be phishing-resistant'
        }

        # The tool reads Conditional Access only; the legacy Identity
        # Protection risk policies (retiring October 1, 2026) can still be
        # enforcing and are not read, so "no risk policy is in force" claimed
        # more than was read.
        It 'AAD-1.4, AAD-1.5 and AAD-10.1 scope "no risk policy" to Conditional Access and Security Defaults' {
            Set-CA @(); Set-SD $true
            foreach ($p in @(@('Test-TPControlAADSignInRisk','AAD-1.4'), @('Test-TPControlAADUserRisk','AAD-1.5'), @('Test-TPControlAADIdentityProtection','AAD-10.1'))) {
                $f = V $p[0] $p[1]
                $f.State  | Should -Be 'Gap' -Because $p[1]
                $f.Detail | Should -Not -Match '^Security Defaults is enabled\. No (sign-in|user) risk policy is in force' -Because $p[1]
                $f.Detail | Should -Not -Match 'No automated response to user risk is in force' -Because $p[1]
                $f.Detail | Should -Match 'No Conditional Access (sign-in|user) risk policy can' -Because $p[1]
                $f.Detail | Should -Match 'legacy Identity Protection .+ is not read by this tool' -Because $p[1]
            }
        }
    }

    Context 'Assessment Scope names the right cause' {
        # Beside Security Defaults AAD-1.2 does not read Conditional Access,
        # so a failed CA read is not why it went unassessed; the reason said
        # it was, ahead of a detail saying something else.
        It 'AAD-1.2 beside Security Defaults with the CA read failed and registration refused: the reason does not blame the Conditional Access collector' {
            $users = @(@{ UserPrincipalName = 'a@corp.example'; DisplayName = 'A'; AccountEnabled = $true; UserType = 'Member' })
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $users; MFARegistration = @{ RegistrationDetails = @() }; MFARegistrationFailure = 'PremiumLicenseRequired'; SectionStatus = @{ MFARegistration = 'Failed' } })
            Set-CA @() -Success $false; Set-SD $true
            Test-TPControlAADMFA 3>$null | Out-Null
            $scope = Get-TPAssessmentScope -Findings (Get-TPFindings) -RawData (Get-TPRawData)
            $row = @($scope.CollectionIncomplete | Where-Object ControlId -eq 'AAD-1.2')
            $row.Count | Should -Be 1
            $row[0].Reason | Should -Not -Match "'AAD-CAPolicies' collector did not return data"
            $row[0].Reason | Should -Match 'Re-running will not change this'
        }

        It 'a license-gated Security Defaults finding with the CA read failed is license gated, not "the AAD-CAPolicies collector did not return data"' {
            Set-CA @() -Success $false; Set-SD $true
            Test-TPControlAADPhishResistantMFA 3>$null | Out-Null
            $prof = Get-TPTenantLicenseProfile -SubscribedSkus @(@{ SkuPartNumber = 'O365_BUSINESS_PREMIUM'; ServicePlans = @('EXCHANGE_S_STANDARD','INTUNE_O365','TEAMS1','SHAREPOINTSTANDARD','RMS_S_BASIC') })
            $null = Set-TPLicenseGating -LicenseProfile $prof
            $scope = Get-TPAssessmentScope -Findings (Get-TPFindings) -RawData (Get-TPRawData) -LicenseProfile $prof
            @($scope.LicenceBlocked       | ForEach-Object ControlId) | Should -Contain 'AAD-1.3'
            @($scope.CollectionIncomplete | ForEach-Object ControlId) | Should -Not -Contain 'AAD-1.3'
        }
    }

    Context 'licensing: what remains after Security Defaults decides it' {
        BeforeAll {
            $script:BSSkus = @(@{ SkuPartNumber = 'O365_BUSINESS_PREMIUM'; ServicePlans = @('EXCHANGE_S_STANDARD','INTUNE_O365','TEAMS1','SHAREPOINTSTANDARD','RMS_S_BASIC') })
            function script:Set-TwoUsers([int] $Registered) {
                $u = @(@{ UserPrincipalName = 'a@corp.example'; DisplayName = 'A'; AccountEnabled = $true; UserType = 'Member' },
                       @{ UserPrincipalName = 'b@corp.example'; DisplayName = 'B'; AccountEnabled = $true; UserType = 'Member' })
                $r = @(0..1 | ForEach-Object { @{ UserPrincipalName = $u[$_].UserPrincipalName; IsMfaRegistered = ($_ -lt $Registered) } })
                Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $u; MFARegistration = @{ RegistrationDetails = $r }; SectionStatus = @{ MFARegistration = 'Collected' } })
            }
            function script:Set-BSInventory { Set-TPRawData -Key 'AAD-Inventory' -Data (Bag @{ SubscribedSkus = $script:BSSkus }) }
            function script:Render-Html {
                $out = Join-Path ([IO.Path]::GetTempPath()) ('tp-sd-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.html')
                Publish-TPAssessmentHTML -Metadata @{ TenantDomain = 'example.test'; AssessmentDate = '2026-09-25'; Operator = 't'; ToolVersion = 'test' } `
                    -Findings @(Get-TPFindings) -Connections @{ Graph = $true } -OutputPath $out -ClientName 'Test Co' 3>$null | Out-Null
                $h = Get-Content -Raw $out; Remove-Item $out -ErrorAction SilentlyContinue; $h
            }
        }

        # With every user registered, what remains (MFA at every sign-in for
        # all users) needs a Conditional Access policy, i.e. Entra ID P1: the
        # same "not licensed is not scored" rule as any other control.
        It 'AAD-1.2 with every user registered beside Security Defaults is gated on a tenant without Entra ID P1, keeping the Security Defaults verdict in the detail' {
            Set-TwoUsers 2; Set-CA @(); Set-SD $true
            Test-TPControlAADMFA 3>$null | Out-Null
            $prof = Get-TPTenantLicenseProfile -SubscribedSkus $script:BSSkus
            $f = @(Get-TPFindings | Where-Object ControlId -eq 'AAD-1.2')[0]
            $f.State | Should -Be 'Partial'
            Test-TPLicenseRequirementMet -LicenseRequirement 'M365 Business Premium or Entra ID P1' -LicenseProfile $prof -ControlId 'AAD-1.2' -Finding $f | Should -BeFalse
            $null = Set-TPLicenseGating -LicenseProfile $prof
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'upgrade opportunity'
            $f.Detail | Should -Match 'Result before the license check: Partial — Security Defaults is enabled\.'
        }

        It 'the registration shortfall is licensed for every consumer: gating, roadmap, improvement plan and the HTML license tag' {
            Set-BSInventory; Set-TwoUsers 1; Set-CA @(); Set-SD $true
            Test-TPControlAADMFA 3>$null | Out-Null
            $prof = Get-TPTenantLicenseProfile
            $prof.HasLicenseData | Should -BeTrue
            $null = Set-TPLicenseGating -LicenseProfile $prof
            @(Get-TPFindings | Where-Object ControlId -eq 'AAD-1.2')[0].State | Should -Be 'Partial'

            $rm = Get-TPRemediationRoadmap -Findings @(Get-TPFindings) -LicenseProfile $prof
            @($rm.QuickWins      | ForEach-Object ControlId) | Should -Contain 'AAD-1.2'
            @($rm.LicenseUnlocks | ForEach-Object ControlId) | Should -Not -Contain 'AAD-1.2'

            $plan = Get-TPNISTImprovementPlan -Findings @(Get-TPFindings) -LicenseProfile $prof
            $steps = @(@($plan.Tracks) | ForEach-Object { @($_['Steps']) }) + @($plan.Blocked)
            $step = @($steps | Where-Object { $null -ne $_ -and $_['ControlId'] -eq 'AAD-1.2' })
            $step.Count | Should -Be 1
            $step[0]['Licensed'] | Should -BeTrue

            $h = Render-Html
            $h | Should -Not -Match "ex-lic'>&#128273; M365 Business Premium or Entra ID P1"
            $h | Should -Match 'Run an MFA registration campaign' -Because 'the finding''s own fix, not "Or enable Security Defaults"'

            # The tag is live: the Conditional Access path on the same tenant
            # (not gated here) carries it.
            Clear-TPState; Set-BSInventory; Set-TwoUsers 1; Set-CA @(); Set-SD $false
            Test-TPControlAADMFA 3>$null | Out-Null
            Render-Html | Should -Match "ex-lic'>&#128273; M365 Business Premium or Entra ID P1"
        }

        It 'compliance matrix: the Security Defaults AAD-1.2 not-assessed finding is not listed as a license gap; a gated control is' -Skip:(-not (
            (& { foreach ($py in 'python3','python') { try { $null = & $py -c 'import openpyxl' 2>&1; if ($LASTEXITCODE -eq 0) { return $true } } catch { } } return $false })
        )) {
            Set-BSInventory
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = @(@{ UserPrincipalName = 'a@corp.example'; DisplayName = 'A'; AccountEnabled = $true; UserType = 'Member' }); MFARegistration = @{ RegistrationDetails = @() }; SectionStatus = @{ MFARegistration = 'Failed' } })
            Set-CA @(); Set-SD $true
            Test-TPControlAADMFA 3>$null | Out-Null
            Test-TPControlAADPhishResistantMFA 3>$null | Out-Null
            $null = Set-TPLicenseGating -LicenseProfile (Get-TPTenantLicenseProfile)
            $dir = Join-Path ([IO.Path]::GetTempPath()) ('tp-sdm-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            try {
                $x = Join-Path $dir 'm.xlsx'
                Publish-TPComplianceMatrix -Metadata @{ TenantDomain = 'example.test'; AssessmentDate = '2026-09-25'; ToolVersion = 'test' } -Findings @(Get-TPFindings) -OutputPath $x -ErrorAction Stop 3>$null | Out-Null
                $py = if (Get-Command python3 -ErrorAction SilentlyContinue) { 'python3' } else { 'python' }
                $ids = @(& $py -c "import openpyxl,sys; ws=openpyxl.load_workbook(sys.argv[1])['License Gaps']; [print(r[0]) for r in ws.iter_rows(min_row=2, values_only=True) if r and r[0]]" $x)
                $ids | Should -Contain 'AAD-1.3'
                $ids | Should -Not -Contain 'AAD-1.2'
            } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
        }

        # No evaluator emits an exempt Security Defaults finding as a Gap, so
        # the playbook (Gaps only) is pinned with a synthetic one: it checks
        # the -Finding pass-through, both ways.
        It 'playbook: a Security Defaults finding the license helper exempts carries no key tag; the same finding without the prefix does' {
            Set-BSInventory
            $dir = Join-Path ([IO.Path]::GetTempPath()) ('tp-sdp-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            try {
                # (The Partial beside it: the playbook reads $partials.Count, which
                # throws under StrictMode when a run has no Partial finding.)
                $filler = @{ ControlId = 'AAD-2.2'; State = 'Partial'; Category = 'Identity'; Title = 'Named Locations'; Severity = 'Medium'; Detail = 'x'; CurrentValue = 'x'; RequiredValue = 'y'; Remediation = ''; FrameworkIds = @() }
                foreach ($case in @(@{ Detail = 'Security Defaults is enabled. Synthetic.'; Tag = $false }, @{ Detail = 'Synthetic.'; Tag = $true })) {
                    $syn = @{ ControlId = 'AAD-1.1'; State = 'Gap'; Category = 'Identity'; Title = 'Legacy Authentication Blocked'; Severity = 'Critical'; Detail = $case.Detail
                              CurrentValue = 'x'; RequiredValue = 'y'; Remediation = ''; FrameworkIds = @() }
                    $md = Join-Path $dir 'p.md'
                    Publish-TPRemediationPlaybook -Metadata @{ TenantDomain = 'example.test'; AssessmentDate = '2026-09-25'; ToolVersion = 'test' } -Findings @($syn, $filler) `
                        -Connections @{ Graph = $true } -OutputPath $md -ExecutivePath (Join-Path $dir 'e.md') 3>$null | Out-Null
                    $text = Get-Content -Raw $md
                    if ($case.Tag) {
                        $text | Should -Match 'AAD-1\.1 — Legacy Authentication Blocked 🔑'
                        $text | Should -Match 'License Upgrades Required'
                    } else {
                        $text | Should -Not -Match 'AAD-1\.1 — Legacy Authentication Blocked 🔑'
                        $text | Should -Not -Match 'License Upgrades Required' -Because 'the callout counts with the same per-finding answer'
                    }
                }
            } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }

    # The HTML and the playbook preferred the control's generic remediation,
    # so a Security Defaults finding showed "Set-SPOTenant
    # -ConditionalAccessPolicy AllowLimitedAccess" on a tenant already set
    # that way, and never the move to Conditional Access.
    Context 'publishers render the Security Defaults remediation' {
        BeforeAll {
            function script:Set-SpoLimited {
                $ts = @{ IsLegacyAuthProtocolsEnabled = $false; IsUnmanagedSyncAppForTenantRestricted = $false; SharingCapability = 'externalUserAndGuestSharing'; AllowedDomainGuidsForSyncApp = @(); DeletedUserPersonalSiteRetentionPeriodInDays = 365 }
                Set-TPRawData -Key 'SharePoint' -Data (Bag @{ TenantSettings = $ts; TenantSettingsSPO = @{ ConditionalAccessPolicy = 'AllowLimitedAccess' }; ExternalSharing = $ts.SharingCapability })
            }
            $script:Transition = 'Security Defaults must be turned off before any Conditional Access policy can be turned on'
        }

        It 'HTML: the SPO-1.5 Gap does not offer the Set-SPOTenant change already made as its fix, and Priority Actions show the move to Conditional Access' {
            Set-SpoLimited; Set-CA @(); Set-SD $true
            Test-TPControlSharePoint 3>$null | Out-Null
            Test-TPControlAADSignInRisk 3>$null | Out-Null
            $keep = @(Get-TPFindings | Where-Object { $_.ControlId -in @('SPO-1.5', 'AAD-1.4') })
            $out = Join-Path ([IO.Path]::GetTempPath()) ('tp-sdh-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.html')
            Publish-TPAssessmentHTML -Metadata @{ TenantDomain = 'example.test'; AssessmentDate = '2026-09-25'; Operator = 't'; ToolVersion = 'test' } `
                -Findings $keep -Connections @{ Graph = $true } -OutputPath $out -ClientName 'Test Co' 3>$null | Out-Null
            $h = Get-Content -Raw $out; Remove-Item $out -ErrorAction SilentlyContinue
            $h | Should -Not -Match 'Set-SPOTenant -ConditionalAccessPolicy AllowLimitedAccess'
            $h | Should -Match "How to fix it</div><div class='ex-bd'>$([regex]::Escape($script:Transition))"
            $h | Should -Match 'already AllowLimitedAccess and needs no change'
            $h | Should -Match "(?s)act-cid'>AAD-1\.4<.*?How to fix it</span>$([regex]::Escape($script:Transition))"
        }

        It 'playbook: the SPO-1.5 Gap leads with the move to Conditional Access and does not offer the Set-SPOTenant change already made' {
            Set-SpoLimited; Set-CA @(); Set-SD $true
            Test-TPControlSharePoint 3>$null | Out-Null
            Test-TPControlAADPhishResistantMFA 3>$null | Out-Null
            # AAD-1.3 (Partial) rides along: the playbook reads $partials.Count,
            # which throws under StrictMode when a run has no Partial finding.
            $keep = @(Get-TPFindings | Where-Object { $_.ControlId -in @('SPO-1.5', 'AAD-1.3') })
            $dir = Join-Path ([IO.Path]::GetTempPath()) ('tp-sdq-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            try {
                $md = Join-Path $dir 'p.md'; $ht = Join-Path $dir 'p.html'
                Publish-TPRemediationPlaybook -Metadata @{ TenantDomain = 'example.test'; AssessmentDate = '2026-09-25'; ToolVersion = 'test' } -Findings $keep `
                    -Connections @{ Graph = $true } -OutputPath $md -ExecutivePath (Join-Path $dir 'e.md') -HtmlOutputPath $ht 3>$null | Out-Null
                $text = Get-Content -Raw $md
                $text | Should -Match "\*\*Before anything else:\*\* $([regex]::Escape($script:Transition))"
                $text | Should -Match 'already AllowLimitedAccess and needs no change'
                $text | Should -Not -Match 'Set-SPOTenant -ConditionalAccessPolicy AllowLimitedAccess'
                $html = Get-Content -Raw $ht
                $html | Should -Match ([regex]::Escape($script:Transition))
                $html | Should -Not -Match 'Set-SPOTenant -ConditionalAccessPolicy AllowLimitedAccess'
            } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
        }

        # SPO-1.5's restriction relies on Conditional Access (Microsoft: "The
        # settings in this section require Microsoft Entra ID P1 or P2"), so
        # on a tenant without P1 it is not scored — the Security Defaults Gap
        # included.
        It 'SPO-1.5 requires Entra ID P1, so its Security Defaults Gap is not scored on a Business Standard tenant' {
            (@(Get-TPControlDefinitions | Where-Object ControlId -eq 'SPO-1.5')[0]).LicenseRequirement | Should -Be 'M365 Business Premium or Entra ID P1'
            Set-SpoLimited; Set-SD $true
            Test-TPControlSharePoint 3>$null | Out-Null
            $null = Set-TPLicenseGating -LicenseProfile (Get-TPTenantLicenseProfile -SubscribedSkus @(@{ SkuPartNumber = 'O365_BUSINESS_PREMIUM'; ServicePlans = @('EXCHANGE_S_STANDARD','SHAREPOINTSTANDARD') }))
            $f = @(Get-TPFindings | Where-Object ControlId -eq 'SPO-1.5')[0]
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'upgrade opportunity'
        }
    }

    # The shapes Graph actually returns: a collection split across pages, and
    # directory-setting values that are strings ("True"/"False").
    Context 'collectors read the shape Graph returns' {
        It 'the CA collector follows @odata.nextLink, so a trusted named location on page two is collected' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'namedLocations\?\$top=100$') {
                    return @{ value = @(@{ id = 'loc1'; displayName = 'Branch countries'; '@odata.type' = '#microsoft.graph.countryNamedLocation'; countriesAndRegions = @('US') })
                              '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations?$skiptoken=p2' }
                }
                if ($Uri -match 'namedLocations\?\$skiptoken=p2$') {
                    return @{ value = @(@{ id = 'loc2'; displayName = 'HQ'; '@odata.type' = '#microsoft.graph.ipNamedLocation'; isTrusted = $true; ipRanges = @(@{ cidrAddress = '203.0.113.0/24' }) }) }
                }
                return @{ value = @() }
            }
            Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
            $raw = Get-TPRawData -Key 'AAD-CAPolicies'
            Get-TPNestedProperty -Object $raw -Path 'Data.SectionStatus.NamedLocations' | Should -Be 'Collected'
            $locs = @($raw.Data.NamedLocations)
            $locs.Count | Should -Be 2 -Because 'the first page held only one of the two'
            @($locs | Where-Object { $_['IsTrusted'] -eq $true }).Count | Should -Be 1 -Because 'the trusted location was on page two'
        }

        It 'the CA collector marks named locations unread, never empty, when Graph returns no collection' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'namedLocations') { return @{ error = @{ code = 'Unexpected' } } }
                return @{ value = @() }
            }
            Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
            Get-TPNestedProperty -Object (Get-TPRawData -Key 'AAD-CAPolicies') -Path 'Data.SectionStatus.NamedLocations' | Should -Be 'Failed'
        }

        It 'the inventory collector names every consented app (the lookup URL read $cid? and failed for all of them; only 30 were tried)' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'oauth2PermissionGrants') {
                    return @{ value = @(1..35 | ForEach-Object { @{ clientId = "sp-$_"; scope = 'User.Read'; resourceId = 'res-graph'; consentType = 'AllPrincipals' } }) }
                }
                if ($Uri -match '/servicePrincipals/(sp-\d+)\?') { return @{ displayName = "App $($Matches[1])" } }
                return @{ value = @() }
            }
            Invoke-TPCollectAADInventory 3>$null | Out-Null
            $raw = Get-TPRawData -Key 'AAD-Inventory'
            Get-TPNestedProperty -Object $raw -Path 'Data.SectionStatus.OAuthGrantedApps' | Should -Be 'Collected'
            $apps = @($raw.Data.OAuthGrantedApps)
            $apps.Count | Should -Be 35
            @($apps | Where-Object { $_['AppName'] -eq $_['ClientId'] }).Count | Should -Be 0 -Because 'every app is looked up, and the lookup URL is built'
        }

        # The identity-governance collector reads the same table a second time
        # (OAuthHighRiskGrants). It read one page of 200 and called it Collected.
        It 'the identity-governance collector follows @odata.nextLink for tenant-wide consent grants (was: first page only, marked Collected)' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'oauth2PermissionGrants.*skiptoken=p2') {
                    return @{ value = @(@{ clientId = 'sp-2'; scope = 'Mail.Read'; resourceId = 'res-graph'; consentType = 'AllPrincipals' }) }
                }
                if ($Uri -match 'oauth2PermissionGrants') {
                    return @{ value = @(@{ clientId = 'sp-1'; scope = 'User.Read'; resourceId = 'res-graph'; consentType = 'AllPrincipals' })
                              '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$skiptoken=p2' }
                }
                return @{ value = @() }
            }
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            $raw = Get-TPRawData -Key 'AAD-IdentityGovernance'
            Get-TPNestedProperty -Object $raw -Path 'Data.SectionStatus.OAuthHighRiskGrants' | Should -Be 'Collected'
            $grants = @($raw.Data.OAuthHighRiskGrants)
            $grants.Count | Should -Be 2 -Because 'the second grant was on page two'
            @($grants | Where-Object { $_['Scope'] -eq 'Mail.Read' }).Count | Should -Be 1
        }

        It 'the identity-governance collector marks consent grants Failed, never Collected, when the page cap leaves pages unread' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'oauth2PermissionGrants') {
                    return @{ value = @(@{ clientId = 'sp-x'; scope = 'User.Read'; resourceId = 'res-graph'; consentType = 'AllPrincipals' })
                              '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$skiptoken=more' }
                }
                return @{ value = @() }
            }
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            $raw = Get-TPRawData -Key 'AAD-IdentityGovernance'
            Get-TPNestedProperty -Object $raw -Path 'Data.SectionStatus.OAuthHighRiskGrants' | Should -Be 'Failed' -Because 'a list cut off at the cap is not every grant'
        }

        It 'the password rule collector reads the string "False" as $false, not as enabled' {
            foreach ($case in @(@{ Raw = 'False'; Want = $false }, @{ Raw = 'True'; Want = $true }, @{ Raw = 'garbage'; Want = $null })) {
                Clear-TPState
                $script:PwRaw = $case.Raw
                & $script:Mod { param($r) $script:PwRaw = $r } $case.Raw
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match 'groupSettings') {
                        return @{ value = @(@{ templateId = '5cf42378-d67d-4f36-ba46-e8b86229381d'; values = @(
                                    @{ name = 'LockoutThreshold'; value = '10' },
                                    @{ name = 'EnableBannedPasswordCheck'; value = $script:PwRaw },
                                    @{ name = 'EnableBannedPasswordCheckOnPremises'; value = $script:PwRaw }) }) }
                    }
                    return @{ value = @() }
                }
                Invoke-TPCollectAADAuthPolicies 3>$null | Out-Null
                $pp = (Get-TPRawData -Key 'AAD-AuthPolicies').Data.PasswordProtection
                $pp | Should -Not -BeNullOrEmpty -Because "the settings were returned ($($case.Raw))"
                foreach ($k in 'EnableBannedPasswordCheck', 'EnableBannedPasswordCheckOnPremises') {
                    if ($null -eq $case.Want) {
                        ($null -eq $pp[$k]) | Should -BeTrue -Because "'$($case.Raw)' is neither True nor False, so it was not read"
                    } else {
                        $pp[$k] | Should -BeExactly $case.Want -Because "the setting value was the string '$($case.Raw)'"
                    }
                }
            }
        }
    }
}

# ── Benchmark gap fixes (2026-10-26) ─────────────────────────────────────────

# Pins the identity verdicts tightened so each Satisfied is true for what the
# control (and the benchmark item it is mapped to) claims. Real collectors are
# driven with raw Graph shapes wherever a collector changed.
#   AAD-7.1   lockout threshold 10 or fewer (CIS 5.2.3.8); AAD-7.3 lockout
#             duration 60 s or more (5.2.3.9); AAD-7.4 custom banned list
#             enforced and non-empty (5.2.3.2, only its count is collected);
#             AAD-7.5 every verified domain set to never expire (1.3.1).
#             Setting values are strings.
#   AAD-11.2  a guest is userType Guest (or #EXT#); a privileged role is the
#             tool's list or Microsoft's isPrivileged flag (beta); eligible
#             assignments count; anything unread is not assessed.
#   AAD-11.4  token protection counts only on the Windows platform, for users,
#             mobile apps and desktop clients only, on Exchange Online,
#             SharePoint Online and Teams Services (CIS 5.2.2.16).
#   AAD-11.7  both halves of Microsoft's PAW check: compliant device for a
#             privileged role AND a device-filter (exclude) block.
#   AAD-11.9  a workload identity policy must block on service principal risk.
#   AAD-12.2  enabled guests, judged on the last SUCCESSFUL sign-in, else the
#             creation date; disabled guests are reported, not scored.
#   AAD-14.1  the tenant application management policy is a component.

Describe 'Benchmark gap fixes (AAD)' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:GA  = '62e90394-69f5-4237-9190-012177145e10'
        $script:HIA = '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2'   # Hybrid Identity Administrator: privileged per Microsoft, not in the tool's list
        $script:EXO = '00000002-0000-0ff1-ce00-000000000000'
        $script:SPO = '00000003-0000-0ff1-ce00-000000000000'

        function script:Bag([hashtable] $Data, [bool] $Success = $true) { [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-10-26T00:00:00Z'; Success = $Success; Data = $Data } }
        function script:V([string] $Fn, [string] $Cid) { & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object ControlId -eq $Cid)[-1] }
        $script:OrigGraph = & $script:Mod { ${function:Invoke-TPGraphRequest} }
        function script:Set-Graph([scriptblock] $Body) {
            & $script:Mod { param($b) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $b } $Body
        }
        function script:Pol {
            param([string] $Name = 'p', [string] $State = 'enabled', [string[]] $Users = @('All'), [string[]] $Roles = @(),
                  [string[]] $Apps = @('All'), [string[]] $Platforms = @(), [string[]] $Grant = @(), [hashtable] $Session = @{},
                  [string] $FilterMode = '', [string] $FilterRule = '', [string[]] $Sps = @(), $SpRisk = 'absent', [string[]] $ClientApps = @('all'))
            $cond = @{ ClientAppTypes = $ClientApps; SignInRiskLevels = @(); UserRiskLevels = @(); Platforms = $Platforms; ExcludePlatforms = @()
                       Users = @{ IncludeUsers = $Users; IncludeGroups = @(); IncludeRoles = $Roles; ExcludeUsers = @(); ExcludeGroups = @(); ExcludeRoles = @() }
                       Applications = @{ Include = $Apps; Exclude = @() }
                       Locations = @{ Include = @(); Exclude = @() }
                       Devices = @{ FilterMode = $FilterMode; FilterRule = $FilterRule }
                       ClientApplications = @{ IncludeServicePrincipals = $Sps; ServicePrincipalFilterPresent = $false } }
            if ($PSBoundParameters.ContainsKey('SpRisk')) { $cond.ServicePrincipalRiskLevels = @($SpRisk) }
            @{ DisplayName = $Name; State = $State; Conditions = $cond
               GrantControls = @{ Operator = 'OR'; BuiltInControls = $Grant; AuthStrengthId = ''; TermsOfUse = @() }
               SessionControls = $Session }
        }
        function script:Ca([object[]] $Policies) {
            Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @($Policies); SectionStatus = @{ TokenProtection = 'Collected'; PolicyCompleteness = 'Collected' } })
        }
        # The reader role carries Microsoft's isPrivileged = false as read: a flag
        # not read leaves AAD-11.7 not assessed for a policy scoped to it
        # (TP.UnreadBool.Identity.Tests.ps1), so "not privileged" must be read.
        function script:PrivCatalog { Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleDefinitions = @(@{ Id = $script:GA; DisplayName = 'Global Administrator'; IsPriv = $true }, @{ Id = 'reader'; DisplayName = 'Reports Reader'; IsPriv = $false; IsPrivileged = $false }) }) }
    }

    BeforeEach { Clear-TPState }
    AfterEach  { & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $script:OrigGraph }
    AfterAll   { Clear-TPState }

    Context 'AAD-5.1 SSPR inferred from the registration report (real users collector)' {
        BeforeAll {
            # One userRegistrationDetails row as Microsoft Graph v1.0 documents it.
            function script:Reg([string] $Upn, $Sspr = $true, [string] $Type = 'member', $Admin = $false, [switch] $NoSsprField) {
                $r = [ordered]@{ id = [guid]::NewGuid().ToString(); userPrincipalName = $Upn; userDisplayName = $Upn; userType = $Type; isAdmin = $Admin
                    isSsprRegistered = $true; isSsprCapable = [bool]$Sspr; isMfaRegistered = $true; isMfaCapable = $true; isPasswordlessCapable = $false
                    isSystemPreferredAuthenticationMethodEnabled = $false; methodsRegistered = @('microsoftAuthenticatorPush'); systemPreferredAuthenticationMethods = @()
                    userPreferredMethodForSecondaryAuthentication = 'push'; lastUpdatedDateTime = '2026-12-09T00:00:00Z' }
                if (-not $NoSsprField) { $r.isSsprEnabled = $Sspr }
                $r
            }
            function script:Run-Sspr([object[]] $Rows, [string] $Throw = '', [switch] $Endless) {
                Clear-TPState
                $script:T_Reg = @($Rows); $script:T_RegThrow = $Throw; $script:T_Endless = [bool]$Endless
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match 'userRegistrationDetails') {
                        if ($script:T_RegThrow) { throw $script:T_RegThrow }
                        $page = @{ value = @($script:T_Reg) }
                        if ($script:T_Endless) { $page['@odata.nextLink'] = 'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?$skiptoken=x' }
                        return $page
                    }
                    return @{ value = @() }
                }
                Invoke-TPCollectAADUsers 3>$null | Out-Null
                V 'Test-TPControlAADSSPR' 'AAD-5.1'
            }
        }
        It 'every member non-admin enabled is Satisfied; admins and guests are excluded, and the Detail states the inference and the report''s limits' {
            $f = Run-Sspr @((Reg 'a@corp.example'), (Reg 'b@corp.example'), (Reg 'admin@corp.example' $false -Admin $true), (Reg 'g#EXT#@corp.example' $false -Type 'guest'))
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Match '2 of 2 member user'
            $f.Detail | Should -Match '1 administrator\(s\).*1 guest\(s\) are excluded'
            $f.Detail | Should -Match 'no documented read of the tenant SSPR setting \(None, Selected or All\)'
            $f.Detail | Should -Match 'up to 36 hours'
            $f.Detail | Should -Match 'omits disabled users'
            $row = @((Get-TPRawData -Key 'AAD-Users').Data.MFARegistration.RegistrationDetails)[0]
            $row.IsSsprEnabled | Should -BeExactly $true
            $row.UserType      | Should -Be 'member'
            $row.ContainsKey('IsSsprCapable') | Should -BeFalse -Because 'only the fields a control reads are kept'
        }
        It 'some enabled and some not is Partial (Selected covering a subset); none enabled is a Gap' {
            $p = Run-Sspr @((Reg 'a@corp.example'), (Reg 'b@corp.example' $false))
            $p.State  | Should -Be 'Partial'
            $p.Detail | Should -Match '1 of 2 member user'
            $g = Run-Sspr @((Reg 'a@corp.example' $false), (Reg 'b@corp.example' $false), (Reg 'admin@corp.example' $true -Admin $true))
            $g.State  | Should -Be 'Gap' -Because 'an enabled administrator follows the separate admin policy'
            $g.Detail | Should -Match '0 of 2'
        }
        It 'a flag absent on every row, a failed or unlicensed read, and an empty list are not assessed, never a Gap' {
            $f = Run-Sspr @((Reg 'a@corp.example' -NoSsprField), (Reg 'b@corp.example' -NoSsprField))
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'no isSsprEnabled flag'
            (Run-Sspr @() -Throw 'Response status code does not indicate success: Forbidden (Forbidden).').State | Should -Be 'NotApplicable'
            $l = Run-Sspr @() -Throw 'Neither tenant is B2C or tenant doesn''t have premium license'
            $l.State  | Should -Be 'NotApplicable'
            $l.Detail | Should -Match 'Entra ID P1 or P2'
            (Run-Sspr @()).State | Should -Be 'NotApplicable' -Because 'an empty report is not "no user lacks SSPR"'
            (Run-Sspr @((Reg 'admin@corp.example' $false -Admin $true))).State | Should -Be 'NotApplicable'
        }
        It 'a row without a user type or admin flag blocks Satisfied and Gap unless its own flag agrees' {
            $u = Reg 'x@corp.example' $false; $u.Remove('userType')
            (Run-Sspr @((Reg 'a@corp.example'), $u)).State | Should -Be 'NotApplicable'
            $u2 = Reg 'x@corp.example' $true; $u2.Remove('isAdmin')
            (Run-Sspr @((Reg 'a@corp.example'), $u2)).State | Should -Be 'Satisfied' -Because 'the unplaced row is enabled either way'
            (Run-Sspr @((Reg 'a@corp.example' $false), $u2)).State | Should -Be 'NotApplicable'
        }
        It 'a report read only to the page cap supports Partial but never "every user" or "no user"' {
            $f = Run-Sspr @((Reg 'a@corp.example')) -Endless
            (Get-TPRawData -Key 'AAD-Users').Data.MFARegistration.Truncated | Should -BeTrue
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'page cap'
            (Run-Sspr @((Reg 'a@corp.example'), (Reg 'b@corp.example' $false)) -Endless).State | Should -Be 'Partial'
        }
        It 'a results file from before this check (no UserType or IsSsprEnabled) is not assessed' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ SectionStatus = @{ MFARegistration = 'Collected' }
                MFARegistration = @{ RegistrationDetails = @(@{ Id = 'u1'; UserPrincipalName = 'a@corp.example'; IsAdmin = $false; IsMfaRegistered = $true }) } })
            (V 'Test-TPControlAADSSPR' 'AAD-5.1').State | Should -Be 'NotApplicable'
        }
    }

    Context 'AAD-7.1 to AAD-7.5 password settings (real collector)' {
        BeforeAll {
            function script:Run-Pwd([object[]] $Values, [bool] $Instantiated = $true, [object[]] $Domains = @(), [bool] $DomainsFail = $false) {
                Clear-TPState
                $script:T_Lock = $Values; $script:T_Inst = $Instantiated; $script:T_Doms = $Domains; $script:T_DomFail = $DomainsFail
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match 'groupSettings') {
                        if (-not $script:T_Inst) { return @{ value = @() } }
                        return @{ value = @(@{ templateId = '5cf42378-d67d-4f36-ba46-e8b86229381d'; values = @($script:T_Lock) }) }
                    }
                    if ($Uri -match '/v1\.0/domains') { if ($script:T_DomFail) { throw 'Graph 403 Forbidden' }; return @{ value = @($script:T_Doms) } }
                    return @{ value = @() }
                }
                Invoke-TPCollectAADAuthPolicies 3>$null | Out-Null
            }
            function script:Lk([string] $T, [string] $D) { @(@{ name = 'LockoutThreshold'; value = $T }, @{ name = 'LockoutDurationInSeconds'; value = $D }) }
            function script:Bp([string] $On, [string] $List) { @(@{ name = 'EnableBannedPasswordCheck'; value = $On }, @{ name = 'BannedPasswordList'; value = $List }) }
            function script:Dom([string] $Id, $Days, [string] $Auth = 'Managed', [bool] $Verified = $true) { @{ id = $Id; isVerified = $Verified; authenticationType = $Auth; passwordValidityPeriodInDays = $Days } }
        }
        It 'AAD-7.1 judges the threshold only; the duration is context, never a second failure' {
            Run-Pwd (Lk '10' '30')
            $f = V 'Test-TPControlAADPasswordProtection' 'AAD-7.1'
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'not part of this verdict.*lockout duration 30 seconds'
            Run-Pwd (Lk '11' '900'); (V 'Test-TPControlAADPasswordProtection' 'AAD-7.1').State | Should -Be 'Gap'
        }
        It 'AAD-7.3: 60 seconds (a string, as Graph returns it) is Satisfied, 59 is a Gap, and a value that is not a number is not assessed' {
            Run-Pwd (Lk '10' '60')
            (V 'Test-TPControlAADLockoutDuration' 'AAD-7.3').State | Should -Be 'Satisfied'
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.PasswordProtection.LockoutDurationSeconds | Should -BeExactly 60
            Run-Pwd (Lk '10' '59'); (V 'Test-TPControlAADLockoutDuration' 'AAD-7.3').State | Should -Be 'Gap'
            Run-Pwd (Lk '10' 'sixty')
            (V 'Test-TPControlAADLockoutDuration' 'AAD-7.3').State | Should -Be 'NotApplicable'
            (V 'Test-TPControlAADPasswordProtection' 'AAD-7.1').State | Should -Be 'Satisfied' -Because 'the rest of the block survives'
        }
        It 'an uninstantiated Password Rule Settings object is Microsoft''s defaults (10, 60): AAD-7.1 and AAD-7.3 Satisfied' {
            Run-Pwd @() -Instantiated $false
            (V 'Test-TPControlAADPasswordProtection' 'AAD-7.1').State | Should -Be 'Satisfied'
            (V 'Test-TPControlAADLockoutDuration' 'AAD-7.3').State | Should -Be 'Satisfied'
        }
        It 'AAD-7.4 needs the custom list enforced AND holding entries, and never collects the entries' {
            Run-Pwd ((Lk '10' '60') + (Bp 'True' "contoso`tcontosoltd`tseattle"))
            $f = V 'Test-TPControlAADBannedPasswords' 'AAD-7.4'
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'holds 3 entries'
            $pp = (Get-TPRawData -Key 'AAD-AuthPolicies').Data.PasswordProtection
            $pp.BannedPasswordCount | Should -BeExactly 3
            $pp.Contains('BannedPasswordList') | Should -BeFalse -Because 'the entries are the tenant''s chosen weak passwords'
            ($pp | ConvertTo-Json -Depth 5) | Should -Not -Match 'contoso'
            Run-Pwd ((Lk '10' '60') + (Bp 'False' 'contoso')); (V 'Test-TPControlAADBannedPasswords' 'AAD-7.4').State | Should -Be 'Partial'
            Run-Pwd ((Lk '10' '60') + (Bp 'True' ''));        (V 'Test-TPControlAADBannedPasswords' 'AAD-7.4').State | Should -Be 'Partial'
            Run-Pwd ((Lk '10' '60') + (Bp 'False' ''));       (V 'Test-TPControlAADBannedPasswords' 'AAD-7.4').State | Should -Be 'Gap'
            Run-Pwd @() -Instantiated $false;                 (V 'Test-TPControlAADBannedPasswords' 'AAD-7.4').State | Should -Be 'Gap' -Because 'a custom list is off until someone creates the settings object'
            Run-Pwd ((Lk '10' '60') + (Bp 'maybe' 'x'))
            (V 'Test-TPControlAADBannedPasswords' 'AAD-7.4').State | Should -Be 'NotApplicable'
        }
        It 'AAD-7.4 on an older results file reads only whether the list held entries' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data @{ Success = $true; Data = @{ PasswordProtection = @{ EnableBannedPasswordCheck = $true; BannedPasswordListPresent = $true } } }
            (V 'Test-TPControlAADBannedPasswords' 'AAD-7.4').State | Should -Be 'Satisfied'
        }
        It 'AAD-7.5 passes only when every verified domain never expires; an unset value is the 90-day default' {
            Run-Pwd (Lk '10' '60') -Domains @((Dom 'contoso.com' 2147483647), (Dom 'contoso.onmicrosoft.com' 2147483647), (Dom 'pending.example' 90 -Verified $false))
            (V 'Test-TPControlAADPasswordExpiry' 'AAD-7.5').State | Should -Be 'Satisfied' -Because 'an unverified domain cannot be used to sign in'
            Run-Pwd (Lk '10' '60') -Domains @((Dom 'contoso.com' 2147483647), (Dom 'contoso.onmicrosoft.com' $null))
            $f = V 'Test-TPControlAADPasswordExpiry' 'AAD-7.5'
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match "contoso\.onmicrosoft\.com \(not set: Microsoft's 90-day default\)"
            Run-Pwd (Lk '10' '60') -Domains @((Dom 'contoso.com' 90))
            (V 'Test-TPControlAADPasswordExpiry' 'AAD-7.5').State | Should -Be 'Gap'
        }
        It 'AAD-7.5 names a federated domain as governed by the federation provider, without changing the verdict' {
            Run-Pwd (Lk '10' '60') -Domains @((Dom 'corp.example' 2147483647 -Auth 'Federated'))
            $f = V 'Test-TPControlAADPasswordExpiry' 'AAD-7.5'
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'federation provider'
        }
        It 'AAD-7.5 is not assessed when the domains were not read, or the results file predates the read' {
            Run-Pwd (Lk '10' '60') -DomainsFail $true
            (V 'Test-TPControlAADPasswordExpiry' 'AAD-7.5').State | Should -Be 'NotApplicable'
            Clear-TPState
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data @{ Success = $true; Data = @{ PasswordProtection = @{ LockoutThreshold = 10 } } }
            $f = V 'Test-TPControlAADPasswordExpiry' 'AAD-7.5'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'from before this check'
        }
    }

    Context 'AAD-6.4 agent identity blueprint creation (real collector)' {
        BeforeAll {
            function script:Run-Abp($Durp, [bool] $Fail = $false) {
                Clear-TPState
                $script:T_Durp = $Durp; $script:T_AbpFail = $Fail
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match '/beta/policies/authorizationPolicy') {
                        if ($script:T_AbpFail) { throw 'Graph 403 Forbidden' }
                        $pol = @{ id = 'authorizationPolicy' }
                        if ($null -ne $script:T_Durp) { $pol.defaultUserRolePermissions = $script:T_Durp }
                        return $pol
                    }
                    if ($Uri -match '/v1\.0/policies/authorizationPolicy') { return @{ id = 'authorizationPolicy'; defaultUserRolePermissions = @{ allowedToCreateApps = $false } } }
                    return @{ value = @() }
                }
                Invoke-TPCollectAADAuthPolicies 3>$null | Out-Null
                V 'Test-TPControlAADAgentBlueprintCreation' 'AAD-6.4'
            }
        }
        It 'False is Satisfied and True a Gap, judged apart from app registration' {
            (Run-Abp @{ allowedToCreateApps = $false; allowedToCreateAgentIdentityBlueprints = $false }).State | Should -Be 'Satisfied'
            $f = Run-Abp @{ allowedToCreateApps = $false; allowedToCreateAgentIdentityBlueprints = $true }
            $f.State  | Should -Be 'Gap' -Because 'Microsoft documents that the app-registration restriction does not cover agent blueprints'
            $f.Detail | Should -Match 'outside the app-registration restriction'
        }
        It 'a tenant that does not return the property yet is not assessed, never a pass or a Gap' {
            $f = Run-Abp @{ allowedToCreateApps = $false }
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'did not return defaultUserRolePermissions\.allowedToCreateAgentIdentityBlueprints'
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SectionStatus.AgentBlueprintCreation | Should -Be 'Collected'
        }
        It 'a string value is parsed, and anything else is not read' {
            (Run-Abp @{ allowedToCreateAgentIdentityBlueprints = 'False' }).State | Should -Be 'Satisfied'
            (Run-Abp @{ allowedToCreateAgentIdentityBlueprints = 'maybe' }).State | Should -Be 'NotApplicable'
        }
        It 'a failed beta read or an older results file is not assessed' {
            $f = Run-Abp $null -Fail $true
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'section Failed'
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.AuthorizationPolicy | Should -Not -BeNullOrEmpty -Because 'the v1.0 read is independent'
            Clear-TPState
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data @{ Success = $true; Data = @{ PasswordProtection = @{ LockoutThreshold = 10 } } }
            (V 'Test-TPControlAADAgentBlueprintCreation' 'AAD-6.4').Detail | Should -Match 'from before this check'
        }
    }

    Context 'AAD-11.2 guests in privileged roles (real roles collector)' {
        BeforeAll {
            function script:Run-Roles([object[]] $Assign, [object[]] $Elig = @(), [object[]] $Flags = @(), [bool] $FlagsFail = $false) {
                Clear-TPState
                $script:T_Asg = $Assign; $script:T_Elig = $Elig; $script:T_Flags = $Flags; $script:T_FlagsFail = $FlagsFail
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match '/beta/roleManagement/directory/roleDefinitions') { if ($script:T_FlagsFail) { throw 'Graph 400 BadRequest' }; return @{ value = @($script:T_Flags) } }
                    if ($Uri -match 'roleDefinitions') { return @{ value = @(
                        @{ id = '62e90394-69f5-4237-9190-012177145e10'; displayName = 'Global Administrator'; isBuiltIn = $true; isEnabled = $true },
                        @{ id = '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2'; displayName = 'Hybrid Identity Administrator'; isBuiltIn = $true; isEnabled = $true },
                        @{ id = '4a5d8f65-41da-4de4-8968-e035b65339cf'; displayName = 'Reports Reader'; isBuiltIn = $true; isEnabled = $true }) } }
                    if ($Uri -match 'roleAssignments') { return @{ value = @($script:T_Asg) } }
                    if ($Uri -match 'roleEligibilitySchedules') { return @{ value = @($script:T_Elig) } }
                    return @{ value = @() }
                }
                Invoke-TPCollectAADRoles 3>$null | Out-Null
                V 'Test-TPControlAADNoGuestInPrivRoles' 'AAD-11.2'
            }
            # Raw Graph shape of an assignment with $expand=principal (Microsoft's list example).
            function script:RawAsg([string] $Role, [string] $Upn, [string] $Type, [string] $Name = 'X') {
                @{ id = "a-$Upn"; principalId = "id-$Upn"; roleDefinitionId = $Role; directoryScopeId = '/'
                   principal = @{ '@odata.type' = '#microsoft.graph.user'; id = "id-$Upn"; displayName = $Name; userPrincipalName = $Upn; userType = $Type } }
            }
            $script:Flags = @(@{ id = '62e90394-69f5-4237-9190-012177145e10'; isPrivileged = $true }, @{ id = '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2'; isPrivileged = $true }, @{ id = '4a5d8f65-41da-4de4-8968-e035b65339cf'; isPrivileged = $false })
        }
        It 'the collector records userType and Microsoft''s isPrivileged flags' {
            $null = Run-Roles @((RawAsg $script:GA 'admin@contoso.com' 'Member')) -Flags $script:Flags
            $r = Get-TPRawData -Key 'AAD-DirectoryRoles'
            $r.Data.SectionStatus.PrivilegedRoleFlags | Should -Be 'Collected'
            @($r.Data.PrivilegedRoleIds) | Should -Contain $script:HIA
            @($r.Data.RoleAssignments)[0].PrincipalUserType | Should -Be 'Member'
            (@($r.Data.RoleDefinitions) | Where-Object Id -eq $script:HIA).IsPrivileged | Should -BeTrue
        }
        It 'only members in privileged roles, every read complete, is Satisfied' {
            (Run-Roles @((RawAsg $script:GA 'admin@contoso.com' 'Member')) -Flags $script:Flags).State | Should -Be 'Satisfied'
        }
        It 'a userType Guest without #EXT# in a role Microsoft marks privileged (not in the tool''s list) is a Gap' {
            $f = Run-Roles @((RawAsg $script:HIA 'partner@contoso.com' 'Guest' 'Converted Partner')) -Flags $script:Flags
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'Converted Partner'
        }
        It 'a guest ELIGIBLE for Global Administrator is a Gap' {
            $elig = @{ id = 'e1'; principalId = 'g'; roleDefinitionId = $script:GA; directoryScopeId = '/'; memberType = 'Direct'
                       principal = @{ '@odata.type' = '#microsoft.graph.user'; displayName = 'Eligible Guest'; userPrincipalName = 'g_x.com#EXT#@contoso.onmicrosoft.com'; userType = 'Guest' } }
            $f = Run-Roles @((RawAsg $script:GA 'admin@contoso.com' 'Member')) -Elig @($elig) -Flags $script:Flags
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'eligible'
        }
        It 'a guest in a role Microsoft does not mark privileged is not flagged' {
            (Run-Roles @((RawAsg $script:GA 'admin@contoso.com' 'Member'), (RawAsg '4a5d8f65-41da-4de4-8968-e035b65339cf' 'g_x#EXT#@contoso.onmicrosoft.com' 'Guest')) -Flags $script:Flags).State | Should -Be 'Satisfied'
        }
        It 'the privileged-role flags not read is not assessed, never Satisfied' {
            $f = Run-Roles @((RawAsg $script:GA 'admin@contoso.com' 'Member')) -FlagsFail $true
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'isPrivileged'
        }
        It 'a user principal with no recorded userType is not assessed' {
            $a = RawAsg $script:GA 'admin@contoso.com' 'Member'; $a.principal.Remove('userType')
            $f = Run-Roles @($a) -Flags $script:Flags
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'user type'
        }
        # Microsoft renamed "Azure AD Joined Device Local Administrator" to "Microsoft Entra Joined
        # Device Local Administrator" (template 9f06204d-...). Privilege is decided by template id.
        It 'a privileged role Microsoft renamed is still privileged, and a custom role named like one is not (was: matched by display name)' {
            Clear-TPState
            $dla = '9f06204d-73c1-4d4c-880a-6edb90606fd8'; $custom = 'aaaaaaaa-0000-0000-0000-000000000001'
            $script:T_Asg = @((RawAsg $dla 'dla@contoso.com' 'Member'), (RawAsg $custom 'c@contoso.com' 'Member'))
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match '/beta/roleManagement/directory/roleDefinitions') { return @{ value = @() } }
                if ($Uri -match 'roleDefinitions') { return @{ value = @(
                    @{ id = '9f06204d-73c1-4d4c-880a-6edb90606fd8'; displayName = 'Microsoft Entra Joined Device Local Administrator'; isBuiltIn = $true; isEnabled = $true },
                    @{ id = 'aaaaaaaa-0000-0000-0000-000000000001'; displayName = 'Global Administrator'; isBuiltIn = $false; isEnabled = $true }) } }
                if ($Uri -match 'roleAssignments') { return @{ value = @($script:T_Asg) } }
                return @{ value = @() }
            }
            Invoke-TPCollectAADRoles 3>$null | Out-Null
            $r = Get-TPRawData -Key 'AAD-DirectoryRoles'
            @($r.Data.PrivRoles | ForEach-Object { $_.RoleDefinitionId }) | Should -Be @($dla)
            @($r.Data.PrivRoles)[0].RoleDefinitionName | Should -Be 'Microsoft Entra Joined Device Local Administrator'
            (@($r.Data.RoleDefinitions) | Where-Object Id -eq $custom).IsPriv | Should -BeFalse
        }
    }

    # AAD-10.2 (CIS 1.1.1): every role whose catalog name contains "Administrator",
    # plus Global Reader, judged on onPremisesSyncEnabled, through the real collector.
    Context 'AAD-10.1 risky users are context, never the verdict (real auth policies collector)' {
        BeforeAll {
            # Raw riskyUser rows as Graph v1.0 returns them. The collector asks for
            # riskLevel and riskState alone; identity fields are included here to
            # prove they are never kept.
            function script:RU([string] $Level, [string] $State, [string] $Upn = 'someone@contoso.example') {
                @{ id = [guid]::NewGuid().ToString(); isDeleted = $false; isProcessing = $false; riskLevel = $Level; riskState = $State; riskDetail = 'none'
                   riskLastUpdatedDateTime = '2026-12-01T00:00:00Z'; userDisplayName = 'Some One'; userPrincipalName = $Upn }
            }
            $script:RuBase = 'https://graph.microsoft.com/v1.0/identityProtection/riskyUsers'
            # $Pages: the list's pages in order. $Script: per-request answers by request number ('429', '403' or 'page').
            function script:Risky([object[]] $Pages, [string[]] $Script = @(), [string] $LastLink = '') {
                # The stub below is created here, so its $script: variables are this file's.
                $script:T_RuPages = $Pages; $script:T_RuScript = $Script; $script:T_RuLast = $LastLink; $script:T_RuBase = $script:RuBase
                $script:T_RuCalls = [System.Collections.Generic.List[string]]::new(); $script:T_RuServed = 0
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -notmatch '/identityProtection/riskyUsers') { throw [System.Exception]::new('Response status code does not indicate success: Forbidden (Forbidden).') }
                    $script:T_RuCalls.Add($Uri)
                    $n = $script:T_RuCalls.Count
                    $act = if ($n -le @($script:T_RuScript).Count) { @($script:T_RuScript)[$n - 1] } else { 'page' }
                    if ($act -eq '429') { throw [System.Exception]::new('Response status code does not indicate success: TooManyRequests (Too Many Requests).') }
                    if ($act -eq '403') { throw [System.Exception]::new('Response status code does not indicate success: Forbidden (Forbidden).') }
                    $i = $script:T_RuServed; $script:T_RuServed++
                    $page = @{ '@odata.context' = 'https://graph.microsoft.com/v1.0/$metadata#identityProtection/riskyUsers(riskLevel,riskState)'; value = @(@($script:T_RuPages)[[math]::Min($i, @($script:T_RuPages).Count - 1)]) }
                    if ($i -lt @($script:T_RuPages).Count - 1) { $page['@odata.nextLink'] = "$($script:T_RuBase)?`$select=riskLevel,riskState&`$top=500&`$skiptoken=p$($i + 1)" }
                    elseif ($script:T_RuLast) { $page['@odata.nextLink'] = $script:T_RuLast }
                    return $page
                }
                Clear-TPState
                Invoke-TPCollectAADAuthPolicies 3>$null | Out-Null
            }
            # The verdict input: an enabled user risk policy (Satisfied) or none (Gap).
            function script:Verdict101([switch] $NoPolicy) {
                $p = Pol -Grant @('passwordChange', 'mfa'); $p.Conditions.UserRiskLevels = @('high')
                if ($NoPolicy) { Ca @() } else { Ca @($p) }
                V 'Test-TPControlAADIdentityProtection' 'AAD-10.1'
            }
            function script:Calls { , @($script:T_RuCalls) }
            $script:Page1 = @((RU 'high' 'atRisk' 'victim1@contoso.example'), (RU 'high' 'atRisk'), (RU 'Medium' 'AtRisk'), (RU 'high' 'remediated'), (RU 'low' 'dismissed'))
            $script:Page2 = @((RU 'high' 'confirmedCompromised' 'victim2@contoso.example'), (RU 'hidden' 'atRisk'), (RU 'none' 'confirmedSafe'))
        }
        BeforeEach { Mock -ModuleName TenantPosture Start-Sleep { } }
        AfterAll { & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $script:OrigGraph }

        It 'counts at-risk and confirmed-compromised users by level, stores counts only, and paces every request' {
            Risky @($script:Page1, $script:Page2)
            $d = (Get-TPRawData -Key 'AAD-AuthPolicies').Data
            $d.SectionStatus.RiskyUsers | Should -BeExactly 'Collected'
            $d.RiskyUsers.AtRiskTotal | Should -Be 4
            $d.RiskyUsers.AtRisk.high | Should -Be 2; $d.RiskyUsers.AtRisk.medium | Should -Be 1; $d.RiskyUsers.AtRisk.hidden | Should -Be 1
            $d.RiskyUsers.ConfirmedCompromisedTotal | Should -Be 1
            $d.RiskyUsers.ConfirmedCompromised.high | Should -Be 1
            $d.RiskyUsers.Pages | Should -Be 2
            ($d.RiskyUsers | ConvertTo-Json -Depth 5) | Should -Not -Match 'victim|contoso|Some One|riskLastUpdated|[0-9a-f]{8}-[0-9a-f]{4}-' -Because 'counts only: no id, UPN or display name'
            $c = Calls
            $c.Count | Should -Be 2
            $c[0] | Should -BeExactly "$($script:RuBase)?`$select=riskLevel,riskState&`$top=500"
            $c[0] | Should -Not -Match 'filter'
            Should -Invoke -ModuleName TenantPosture Start-Sleep -Times 2 -Exactly -ParameterFilter { $Milliseconds -ge 1000 } -Because 'one request per second per tenant, shared with every app'
        }
        It 'adds the counts to the Detail and never moves the verdict' {
            Risky @($script:Page1, $script:Page2)
            $with = Verdict101; $gapWith = Verdict101 -NoPolicy
            $with.Detail | Should -Match 'Identity Protection context: 4 user\(s\) are at risk \(high 2, medium 1, hidden 1\) and 1 confirmed compromised \(high 1\) in the risky users list \(counts only\)\.'
            $with.Detail | Should -Not -Match 'victim'
            $raw = Get-TPRawData -Key 'AAD-AuthPolicies'
            $raw.Data.Remove('RiskyUsers'); $raw.Data.SectionStatus.Remove('RiskyUsers')
            Clear-TPState; Set-TPRawData -Key 'AAD-AuthPolicies' -Data $raw
            $without = Verdict101; $gapWithout = Verdict101 -NoPolicy
            $with.State | Should -BeExactly $without.State; $with.State | Should -BeExactly 'Satisfied'
            $gapWith.State | Should -BeExactly $gapWithout.State; $gapWith.State | Should -BeExactly 'Gap'
            $without.Detail | Should -Not -Match 'Identity Protection context' -Because 'a results file from before the read says nothing about risky users'
        }
        It 'a refusal (no Entra ID P2, or no consent) is Failed, never "no risky users", is not retried, and records only the status' {
            Risky @($script:Page1) -Script @('403')
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SectionStatus.RiskyUsers | Should -BeExactly 'Failed'
            (Calls).Count | Should -Be 1 -Because 'a 403 is never retried'
            $ex = @(Get-TPExceptions | Where-Object { $_.Source -eq 'AAD-RiskyUsers' })
            $ex.Count | Should -Be 1; $ex[0].Message | Should -Match 'HTTP 403'; $ex[0].Message | Should -Not -Match 'does not indicate success'
            $v = Verdict101
            $v.State | Should -BeExactly 'Satisfied'
            $v.Detail | Should -Not -Match 'Identity Protection context|0 user'
        }
        # The Microsoft Graph PowerShell SDK's retry handler backs off and retries
        # a 429 below Invoke-MgGraphRequest; one that reaches the collector is
        # final, so the collector adds no second retry.
        It 'a 429 that reaches the collector stops the read with no retry of its own' {
            # On the first page: nothing was read, so Failed, after one request.
            Risky @($script:Page1) -Script @('429')
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SectionStatus.RiskyUsers | Should -BeExactly 'Failed'
            (Calls).Count | Should -Be 1
            # After a page was read: Truncated, and the counts are lower bounds.
            Risky @($script:Page1, $script:Page2) -Script @('page', '429')
            $d = (Get-TPRawData -Key 'AAD-AuthPolicies').Data
            $d.SectionStatus.RiskyUsers | Should -BeExactly 'Truncated'
            (Calls).Count | Should -Be 2
            Should -Invoke -ModuleName TenantPosture Start-Sleep -Times 0 -Exactly -ParameterFilter { $Milliseconds -gt 1100 } -Because 'no backoff of its own beyond the pacing'
            $v = Verdict101
            $v.State | Should -BeExactly 'Satisfied'
            $v.Detail | Should -Match 'at least 3 user\(s\) are at risk'
            $v.Detail | Should -Match 'Counted from 1 page, truncated\.'
            @(Get-TPExceptions | Where-Object { $_.Source -eq 'AAD-RiskyUsers' })[0].Message | Should -Match 'throttled \(HTTP 429\)\.$'
        }
        It 'the page count is capped, and a next-page link off the list is never followed' {
            Risky @($script:Page1) -LastLink "$($script:RuBase)?`$select=riskLevel,riskState&`$top=500&`$skiptoken=again"
            $d = (Get-TPRawData -Key 'AAD-AuthPolicies').Data
            $d.SectionStatus.RiskyUsers | Should -BeExactly 'Truncated'
            (Calls).Count | Should -Be 10
            (Verdict101).Detail | Should -Match 'Counted from 10 pages, truncated\.'
            Risky @($script:Page1) -LastLink 'https://attacker.example/v1.0/identityProtection/riskyUsers?$skiptoken=x'
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SectionStatus.RiskyUsers | Should -BeExactly 'Truncated'
            @(Calls | Where-Object { $_ -match 'attacker' }).Count | Should -Be 0
            @(Get-TPExceptions | Where-Object { $_.Source -eq 'AAD-RiskyUsers' })[0].Message | Should -Match 'not followed'
        }
    }

    Context 'AAD-10.2 cloud-only administrators (real roles collector, CIS 1.1.1)' {
        BeforeAll {
            $script:GR  = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'
            $script:HIA = '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2'
            $script:RR  = '4a5d8f65-41da-4de4-8968-e035b65339cf'
            function script:Run-Cloud([object[]] $Assign, [object[]] $Elig = @(), [bool] $DefsFail = $false, [bool] $EligFail = $false) {
                Clear-TPState
                $script:T_Asg = $Assign; $script:T_Elig = $Elig; $script:T_DefsFail = $DefsFail; $script:T_EligFail = $EligFail
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match '/beta/roleManagement/directory/roleDefinitions') { return @{ value = @() } }
                    if ($Uri -match 'roleDefinitions') {
                        if ($script:T_DefsFail) { throw 'Graph 503 ServiceUnavailable' }
                        return @{ value = @(
                            @{ id = '62e90394-69f5-4237-9190-012177145e10'; displayName = 'Global Administrator'; isBuiltIn = $true; isEnabled = $true },
                            @{ id = $script:HIA; displayName = 'Hybrid Identity Administrator'; isBuiltIn = $true; isEnabled = $true },
                            @{ id = $script:GR;  displayName = 'Global Reader'; isBuiltIn = $true; isEnabled = $true },
                            @{ id = $script:RR;  displayName = 'Reports Reader'; isBuiltIn = $true; isEnabled = $true }) } }
                    if ($Uri -match 'roleAssignments') { return @{ value = @($script:T_Asg) } }
                    if ($Uri -match 'roleEligibilitySchedules') { if ($script:T_EligFail) { throw 'Graph 403 Forbidden' }; return @{ value = @($script:T_Elig) } }
                    return @{ value = @() }
                }
                Invoke-TPCollectAADRoles 3>$null | Out-Null
                V 'Test-TPControlAADPrivCloudOnly' 'AAD-10.2'
            }
            # Raw Graph shape with $expand=principal. -Sync 'absent' leaves the property out.
            function script:CAsg([string] $Role, [string] $Upn, $Sync = $null) {
                $pr = @{ '@odata.type' = '#microsoft.graph.user'; id = "id-$Upn"; displayName = $Upn; userPrincipalName = $Upn; userType = 'Member' }
                if (-not ($Sync -is [string] -and $Sync -eq 'absent')) { $pr.onPremisesSyncEnabled = $Sync }
                @{ id = "a-$Upn-$Role"; principalId = "id-$Upn"; roleDefinitionId = $Role; directoryScopeId = '/'; principal = $pr }
            }
        }
        It 'cites CIS 1.1.1' {
            ((Get-Content (Join-Path $script:RepoRoot 'Config/controls.json') -Raw | ConvertFrom-Json).controls | Where-Object ControlId -eq 'AAD-10.2').References.CIS | Should -Be '1.1.1'
        }
        It 'cloud-only holders (null returned) of Administrator roles and Global Reader are Satisfied' {
            $f = Run-Cloud @((CAsg $script:GA 'ga@contoso.com'), (CAsg $script:GR 'gr@contoso.com' $false))
            $f.State | Should -Be 'Satisfied'; $f.Detail | Should -Match 'Global Reader'
            @((Get-TPRawData -Key 'AAD-DirectoryRoles').Data.RoleAssignments)[0].OnPremisesSyncReturned | Should -BeTrue
        }
        It 'a synced Hybrid Identity Administrator (outside the 17-role list) is a Gap' {
            $f = Run-Cloud @((CAsg $script:GA 'ga@contoso.com'), (CAsg $script:HIA 'hia@corp.example' $true))
            $f.State | Should -Be 'Gap'; @($f.AffectedObjects)[0].Role | Should -Be 'Hybrid Identity Administrator'
        }
        It 'a synced Global Reader is a Gap' {
            (Run-Cloud @((CAsg $script:GR 'gr@corp.example' $true))).State | Should -Be 'Gap'
        }
        It 'a synced account ELIGIBLE for an Administrator role is a Gap' {
            (Run-Cloud @((CAsg $script:GA 'ga@contoso.com')) -Elig @((CAsg $script:HIA 'hia@corp.example' $true))).State | Should -Be 'Gap'
        }
        It 'a synced holder of a role without "Administrator" in its name (Reports Reader) is outside 1.1.1' {
            (Run-Cloud @((CAsg $script:GA 'ga@contoso.com'), (CAsg $script:RR 'rr@corp.example' $true))).State | Should -Be 'Satisfied'
        }
        It 'onPremisesSyncEnabled not returned on a holder is not assessed, never a pass' {
            $f = Run-Cloud @((CAsg $script:GA 'ga@contoso.com' 'absent'))
            $f.State | Should -Be 'NotApplicable'; $f.Detail | Should -Match 'onPremisesSyncEnabled'
        }
        It 'the role catalog not read is not assessed' {
            $f = Run-Cloud @((CAsg $script:GA 'ga@contoso.com')) -DefsFail $true
            $f.State | Should -Be 'NotApplicable'; $f.Detail | Should -Match 'role catalog'
        }
        It 'eligibility not read still judges active assignments (what the CIS audit lists) and says so' {
            $f = Run-Cloud @((CAsg $script:GA 'ga@contoso.com')) -EligFail $true
            $f.State | Should -Be 'Satisfied'; $f.Detail | Should -Match 'PIM-eligible assignments were not read'
        }
        It 'a results file from before the returned flag was recorded is not assessed' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{
                RoleDefinitions = @(@{ Id = $script:GA; DisplayName = 'Global Administrator' })
                RoleAssignments = @(@{ PrincipalId = 'a'; PrincipalType = '#microsoft.graph.user'; RoleDefinitionId = $script:GA; OnPremisesSyncEnabled = $null })
                SectionStatus = @{ RoleAssignments = 'Collected' } })
            (V 'Test-TPControlAADPrivCloudOnly' 'AAD-10.2').State | Should -Be 'NotApplicable'
        }
    }

    Context 'AAD-11.4 token protection scope (CIS 5.2.2.16)' {
        BeforeAll { $script:TEAMS = 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe' }
        It 'requires some users, Exchange Online, SharePoint Online and Teams Services selected, the Windows platform and mobile apps and desktop clients only' {
            $tp = @{ SecureSignInSession = $true }
            $three = @($script:EXO, $script:SPO, $script:TEAMS); $desk = @('mobileAppsAndDesktopClients')
            Ca @(Pol -Platforms @('windows') -Apps $three -ClientApps $desk -Session $tp)
            $f = V 'Test-TPControlAADTokenProtection' 'AAD-11.4'; $f.State | Should -Be 'Satisfied'; $f.Detail | Should -Match 'Microsoft Teams Services'
            Clear-TPState; Ca @(Pol -Platforms @('windows', 'macOS') -Apps $three -ClientApps $desk -Session $tp); (V 'Test-TPControlAADTokenProtection' 'AAD-11.4').State | Should -Be 'Satisfied' -Because 'Windows is selected; Apple platforms beside it do not take it away'
            # Each boundary CIS 5.2.2.16 draws, one at a time.
            foreach ($c in @(
                    @{ P = (Pol -Platforms @('windows') -Apps @('All') -ClientApps $desk -Session $tp); Rx = 'targets All resources'; Why = 'All resources is not the three applications Microsoft and CIS name' },
                    @{ P = (Pol -Platforms @('windows') -Apps @($script:EXO, $script:SPO) -ClientApps $desk -Session $tp); Rx = 'does not target Microsoft Teams Services'; Why = 'Teams Services is required' },
                    @{ P = (Pol -Platforms @('windows') -Apps @($script:EXO) -ClientApps $desk -Session $tp); Rx = 'Office 365 SharePoint Online'; Why = 'SharePoint is required' },
                    @{ P = (Pol -Platforms @('all') -Apps $three -ClientApps $desk -Session $tp); Rx = 'any device rather than selecting the Windows platform'; Why = 'any device is not the Windows platform' },
                    @{ P = (Pol -Platforms @('iOS') -Apps $three -ClientApps $desk -Session $tp); Rx = 'does not include the Windows platform'; Why = 'no Windows' },
                    @{ P = (Pol -Platforms @() -Apps $three -ClientApps $desk -Session $tp); Rx = 'does not include the Windows platform'; Why = 'no platform condition read is not the Windows platform' },
                    @{ P = (Pol -Platforms @('windows') -Apps $three -ClientApps @('all') -Session $tp); Rx = 'does not limit client apps to mobile apps and desktop clients'; Why = 'client apps must be set to mobile apps and desktop clients only' },
                    @{ P = (Pol -Platforms @('windows') -Apps $three -ClientApps @('browser', 'mobileAppsAndDesktopClients') -Session $tp); Rx = 'client apps: browser, mobileAppsAndDesktopClients'; Why = 'browser beside desktop clients is not what CIS audits' },
                    @{ P = (Pol -Platforms @('windows') -Users @('None') -Apps $three -ClientApps $desk -Session $tp); Rx = 'includes no users'; Why = 'a user scope of None' },
                    @{ P = (Pol -Platforms @('windows') -Apps $three -ClientApps $desk -Session $tp -FilterMode 'include' -FilterRule 'device.isCompliant -eq True'); Rx = 'device filter'; Why = 'a device filter narrows it' })) {
                Clear-TPState; Ca @($c.P)
                $f = V 'Test-TPControlAADTokenProtection' 'AAD-11.4'
                $f.State | Should -Be 'Gap' -Because $c.Why
                $f.Detail | Should -Match $c.Rx
            }
            $x = Pol -Platforms @('windows') -Apps $three -ClientApps $desk -Session $tp; $x.Conditions.Applications.Exclude = @($script:SPO)
            Clear-TPState; Ca @($x); (V 'Test-TPControlAADTokenProtection' 'AAD-11.4').State | Should -Be 'Gap' -Because 'an excluded SharePoint is not targeted'
        }
    }

    Context 'AAD-11.7 privileged access workstation: both halves' {
        It 'compliant device for a privileged role AND a device-filter exclude block is Satisfied; each half alone is Partial' {
            $comp = Pol -Name 'Admins compliant' -Users @() -Roles @($script:GA) -Grant @('compliantDevice')
            $paw  = Pol -Name 'Admins PAW only' -Users @() -Roles @($script:GA) -Grant @('block') -FilterMode 'exclude' -FilterRule 'device.extensionAttribute1 -eq "PAW"'
            Ca @($comp, $paw); PrivCatalog; (V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7').State | Should -Be 'Satisfied'
            Clear-TPState; Ca @($comp); PrivCatalog; (V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7').State | Should -Be 'Partial'
            Clear-TPState; Ca @($paw);  PrivCatalog; (V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7').State | Should -Be 'Partial'
        }
        It 'an include-mode filter, a hybrid-join requirement or a non-privileged role does not count' {
            $inc  = Pol -Users @() -Roles @($script:GA) -Grant @('block') -FilterMode 'include' -FilterRule 'device.extensionAttribute1 -eq "PAW"'
            $hyb  = Pol -Users @() -Roles @($script:GA) -Grant @('domainJoinedDevice')
            Ca @($inc, $hyb); PrivCatalog; (V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7').State | Should -Be 'Gap'
            $comp = Pol -Users @() -Roles @('reader') -Grant @('compliantDevice')
            $paw  = Pol -Users @() -Roles @('reader') -Grant @('block') -FilterMode 'exclude' -FilterRule 'device.extensionAttribute1 -eq "PAW"'
            Clear-TPState; Ca @($comp, $paw); PrivCatalog
            $f = V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7'
            $f.State | Should -Be 'Gap'; $f.Detail | Should -Match 'no privileged role included'
        }
        It 'a compliant device required of all users covers the privileged roles; a privileged role no policy reaches is named' {
            $paw = Pol -Name 'Admins PAW only' -Users @() -Roles @($script:GA) -Grant @('block') -FilterMode 'exclude' -FilterRule 'device.extensionAttribute1 -eq "PAW"'
            Ca @((Pol -Name 'Everyone compliant' -Grant @('compliantDevice')), $paw); PrivCatalog
            (V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7').State | Should -Be 'Satisfied'
            Clear-TPState; Ca @((Pol -Name 'Everyone compliant' -Grant @('compliantDevice')), $paw)
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleDefinitions = @(@{ Id = $script:GA; DisplayName = 'Global Administrator'; IsPriv = $true }, @{ Id = 'sec'; DisplayName = 'Security Administrator'; IsPriv = $true }) })
            $f = V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7'
            $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'Security Administrator'
        }
        It 'which roles must be covered is known only when it was read: a role without the flag, or no role list, is not assessed, and an all-users policy covers it either way' {
            $both = { param([string[]] $Users, [string[]] $Roles)
                @((Pol -Name 'Compliant' -Users $Users -Roles $Roles -Grant @('compliantDevice')),
                  (Pol -Name 'PAW only' -Users $Users -Roles $Roles -Grant @('block') -FilterMode 'exclude' -FilterRule 'device.extensionAttribute1 -eq "PAW"')) }
            $unflagged = { Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleDefinitions = @(@{ Id = $script:GA; DisplayName = 'Global Administrator'; IsPriv = $true }, @{ Id = 'sec'; DisplayName = 'Security Administrator' }) }) }
            # The role list and Microsoft's flags are two reads: the list can fail alone.
            $flagsOnly = { Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleDefinitions = @(); PrivilegedRoleIds = @($script:GA, 'sec') }) }
            foreach ($c in @(@{ Roles = $unflagged; Says = 'Security Administrator' }, @{ Roles = $flagsOnly; Says = 'list of directory roles was not read' })) {
                Clear-TPState; Ca (& $both @() @($script:GA)); & $c.Roles
                $f = V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7'
                $f.State | Should -Be 'NotApplicable' -Because $c.Says; $f.Detail | Should -Match $c.Says
                Clear-TPState; Ca (& $both @('All') @()); & $c.Roles
                (V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7').State | Should -Be 'Satisfied' -Because "$($c.Says), all users"
            }
        }
        It 'report-only halves are shortfalls naming them; the role catalog unread is not assessed' {
            $comp = Pol -Name 'Staged compliant' -State 'enabledForReportingButNotEnforced' -Users @() -Roles @($script:GA) -Grant @('compliantDevice')
            Ca @($comp); PrivCatalog
            $f = V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7'
            $f.State | Should -Be 'Gap'; $f.Detail | Should -Match 'report-only.*Staged compliant'
            Clear-TPState; Ca @(Pol -Users @() -Roles @($script:GA) -Grant @('compliantDevice'))
            (V 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7').State | Should -Be 'NotApplicable'
        }
    }

    Context 'AAD-11.9 workload identity policy must block on service principal risk' {
        It 'blocks at a service principal risk level: Satisfied; location-only or no block: Gap; field not recorded: not assessed' {
            Ca @(Pol -Users @() -Sps @('ServicePrincipalsInMyTenant') -SpRisk @('high') -Grant @('block')); (V 'Test-TPControlAADWorkloadIdentityCA' 'AAD-11.9').State | Should -Be 'Satisfied'
            Clear-TPState; Ca @(Pol -Name 'SP locations' -Users @() -Sps @('ServicePrincipalsInMyTenant') -SpRisk @() -Grant @('block'))
            $f = V 'Test-TPControlAADWorkloadIdentityCA' 'AAD-11.9'
            $f.State | Should -Be 'Gap'; $f.Detail | Should -Match 'SP locations'
            Clear-TPState; Ca @(Pol -Users @() -Sps @('ServicePrincipalsInMyTenant') -SpRisk @('high') -Grant @('mfa')); (V 'Test-TPControlAADWorkloadIdentityCA' 'AAD-11.9').State | Should -Be 'Gap'
            Clear-TPState; Ca @(Pol -Users @() -Sps @('ServicePrincipalsInMyTenant') -Grant @('block')); (V 'Test-TPControlAADWorkloadIdentityCA' 'AAD-11.9').State | Should -Be 'NotApplicable'
        }
        It 'the CA collector projects servicePrincipalRiskLevels and the authentication context claim values' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'conditionalAccess/policies') { return @{ value = @(
                    @{ id = 'p1'; displayName = 'WI risk'; state = 'enabled'; conditions = @{ servicePrincipalRiskLevels = @('high', 'medium'); clientApplications = @{ includeServicePrincipals = @('ServicePrincipalsInMyTenant') }; applications = @{ includeApplications = @('All') } }; grantControls = @{ operator = 'OR'; builtInControls = @('block') } },
                    @{ id = 'p2'; displayName = 'Ctx'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeAuthenticationContextClassReferences = @('c1') } }; grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } }) } }
                return @{ value = @() }
            }
            Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
            $pols = @((Get-TPRawData -Key 'AAD-CAPolicies').Data.Policies)
            @(($pols | Where-Object { $_.Id -eq 'p1' }).Conditions.ServicePrincipalRiskLevels) | Should -Be @('high', 'medium')
            @(($pols | Where-Object { $_.Id -eq 'p2' }).Conditions.Applications.AuthenticationContext) | Should -Be @('c1')
            ($pols | Where-Object { $_.Id -eq 'p2' }).Conditions.Contains('ServicePrincipalRiskLevels') | Should -BeTrue -Because 'a fresh read always records the field, so an empty list means none selected'
        }
    }

    Context 'AAD-12.2 stale guests (real inventory collector)' {
        BeforeAll {
            function script:Run-Guests([object[]] $Rows) {
                Clear-TPState
                $script:T_Guests = $Rows
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match "userType eq 'Guest'") { return @{ value = @($script:T_Guests) } }
                    return @{ value = @() }
                }
                Invoke-TPCollectAADInventory 3>$null | Out-Null
                V 'Test-TPControlInventoryStaleGuests' 'AAD-12.2'
            }
            $script:Ago = { param([int] $d) [datetime]::UtcNow.AddDays(-$d).ToString('o') }
            function script:G([string] $Id, [bool] $Enabled, [string] $Created, $Sia) {
                $g = @{ id = $Id; displayName = $Id; userPrincipalName = "$Id#EXT#@contoso.onmicrosoft.com"; accountEnabled = $Enabled; userType = 'Guest'; createdDateTime = $Created }
                if ($Sia) { $g.signInActivity = $Sia }
                $g
            }
        }
        It 'a failed interactive attempt last week does not make a guest active: the last SUCCESSFUL sign-in decides' {
            $f = Run-Guests @((G 'sprayed' $true (& $script:Ago 800) @{ lastSignInDateTime = (& $script:Ago 7); lastSuccessfulSignInDateTime = (& $script:Ago 400) }),
                              (G 'active' $true (& $script:Ago 800) @{ lastSignInDateTime = (& $script:Ago 300); lastSuccessfulSignInDateTime = (& $script:Ago 3) }))
            $f.State | Should -Be 'Gap'
            @($f.AffectedObjects) -join ' ' | Should -Match 'sprayed'
            @($f.AffectedObjects) -join ' ' | Should -Not -Match 'active \('
        }
        It 'no successful sign-in recorded is judged from the creation date' {
            (Run-Guests @((G 'new' $true (& $script:Ago 10) $null))).State | Should -Be 'Satisfied'
            $f = Run-Guests @((G 'old' $true (& $script:Ago 200) $null))
            $f.State | Should -Be 'Gap'
            @($f.AffectedObjects) -join ' ' | Should -Match 'account creation'
        }
        It 'a stale DISABLED guest is reported, not scored' {
            $f = Run-Guests @((G 'gone' $false (& $script:Ago 800) @{ lastSuccessfulSignInDateTime = (& $script:Ago 400) }),
                              (G 'active' $true (& $script:Ago 800) @{ lastSuccessfulSignInDateTime = (& $script:Ago 3) }))
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match '1 disabled guest'
        }
        It 'a guest with neither date readable is not assessed, and an older results file is not assessed' {
            (Run-Guests @((G 'nodate' $true '' $null))).State | Should -Be 'NotApplicable'
            Clear-TPState
            Set-TPRawData -Key 'AAD-Inventory' -Data (Bag @{ GuestUsers = @(@{ DisplayName = 'Old'; UPN = 'o'; AccountEnabled = $true; LastSignIn = (& $script:Ago 3); DaysSinceSignIn = 3; IsStale = $false }); SectionStatus = @{ GuestUsers = 'Collected' } })
            $f = V 'Test-TPControlInventoryStaleGuests' 'AAD-12.2'
            $f.State | Should -Be 'NotApplicable'; $f.Detail | Should -Match 'predates'
        }
    }

    Context 'AAD-14.1 tenant application management policy (real inventory collector)' {
        BeforeAll {
            function script:Run-AppPolicy($Policy, [bool] $Fail = $false) {
                Clear-TPState
                $script:T_Amp = $Policy; $script:T_AmpFail = $Fail
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match 'defaultAppManagementPolicy') { if ($script:T_AmpFail) { throw 'Graph 403 Forbidden' }; return $script:T_Amp }
                    return @{ value = @() }
                }
                Invoke-TPCollectAADInventory 3>$null | Out-Null
                V 'Test-TPControlAADAppCredentialExpiry' 'AAD-14.1'
            }
            # Raw shape of tenantAppManagementPolicy (Graph v1.0).
            # CIS 5.1.5.4 / 5.1.5.6 apply the limit to service principals as well:
            # -SpPw / -SpKey set those ('' leaves the restriction out), -NoSp drops the
            # servicePrincipalRestrictions block.
            function script:Amp([bool] $Enabled = $true, [string] $Pw = 'P180D', [string] $Key = 'P180D', [string] $State = 'enabled', $After = $null,
                                [string] $SpPw = 'P180D', [string] $SpKey = 'P180D', [switch] $NoSp) {
                $a = @{ id = '00000000-0000-0000-0000-000000000000'; isEnabled = $Enabled
                   applicationRestrictions = @{
                       passwordCredentials = @(@{ restrictionType = 'passwordLifetime'; state = $State; maxLifetime = $Pw; restrictForAppsCreatedAfterDateTime = $After })
                       keyCredentials      = @(@{ restrictionType = 'asymmetricKeyLifetime'; state = $State; maxLifetime = $Key; restrictForAppsCreatedAfterDateTime = $After }) } }
                if (-not $NoSp) {
                    $a.servicePrincipalRestrictions = @{
                        passwordCredentials = @(if ($SpPw) { @{ restrictionType = 'passwordLifetime'; state = 'enabled'; maxLifetime = $SpPw; restrictForAppsCreatedAfterDateTime = $null } })
                        keyCredentials      = @(if ($SpKey) { @{ restrictionType = 'asymmetricKeyLifetime'; state = 'enabled'; maxLifetime = $SpKey; restrictForAppsCreatedAfterDateTime = $null } }) }
                }
                $a
            }
        }
        It 'no credentials and the policy capping both at 180 days for every app is Satisfied' {
            $f = Run-AppPolicy (Amp)
            $f.State | Should -Be 'Satisfied'
            (Get-TPRawData -Key 'AAD-Inventory').Data.SectionStatus.AppManagementPolicy | Should -Be 'Collected'
        }
        It 'a lifetime above the control''s 180 days, a disabled policy, a disabled restriction or a created-after date is a shortfall' {
            (Run-AppPolicy (Amp -Key 'P365D')).State | Should -Be 'Partial'
            (Run-AppPolicy (Amp -Enabled $false)).State | Should -Be 'Partial'
            (Run-AppPolicy (Amp -State 'disabled')).State | Should -Be 'Partial'
            $f = Run-AppPolicy (Amp -After '2025-01-01T00:00:00Z')
            $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'created after 2025-01-01'
            $f = Run-AppPolicy @{ id = 'x'; isEnabled = $true; applicationRestrictions = @{ passwordCredentials = @(); keyCredentials = @() } }
            $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'no lifetime limit for client secrets'
        }
        It 'the policy not read, or an unreadable duration, is not assessed' {
            (Run-AppPolicy $null -Fail $true).State | Should -Be 'NotApplicable'
            (Run-AppPolicy (Amp -Pw 'forever')).State | Should -Be 'NotApplicable'
            Clear-TPState
            Set-TPRawData -Key 'AAD-Inventory' -Data (Bag @{ AppCredentials = @(); SectionStatus = @{ AppCredentials = 'Collected' } })
            $f = V 'Test-TPControlAADAppCredentialExpiry' 'AAD-14.1'
            $f.State | Should -Be 'NotApplicable' -Because 'a results file from before the policy was read is not a pass'
        }
        # CIS 5.1.5.4 (secrets) and 5.1.5.6 (certificates): the limit applies to
        # application registrations AND service principals, at 180 days or less.
        It 'CIS 5.1.5.4: 180 days passes, 181 days or a missing limit on service principals does not' {
            (Run-AppPolicy (Amp -Pw 'P180D' -SpPw 'P180D')).State | Should -Be 'Satisfied'
            $f = Run-AppPolicy (Amp -Pw 'P181D')
            $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'client secrets \(passwordLifetime\) on application registrations falls short: it allows 181 days'
            $f = Run-AppPolicy (Amp -SpPw 'P181D')
            $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'client secrets \(passwordLifetime\) on service principals falls short'
            $f = Run-AppPolicy (Amp -SpPw '')
            $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'no lifetime limit for client secrets \(passwordLifetime\) on service principals'
            $f = Run-AppPolicy (Amp -SpKey '')
            $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'certificates \(asymmetricKeyLifetime\) on service principals'
            (Get-TPRawData -Key 'AAD-Inventory').Data.AppManagementPolicy.ServicePrincipalKeyRestrictions.Count | Should -Be 0
        }
        It 'a policy with no servicePrincipalRestrictions block sets no service-principal limit (a shortfall)' {
            $f = Run-AppPolicy (Amp -NoSp)
            $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'on service principals'
        }
        It 'a results file from before the service-principal restrictions were collected is not assessed, never a pass' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-Inventory' -Data (Bag @{
                AppCredentials = @()
                AppManagementPolicy = @{ IsEnabled = $true
                    PasswordRestrictions = @(@{ RestrictionType = 'passwordLifetime'; State = 'enabled'; MaxLifetime = 'P180D'; RestrictForAppsCreatedAfterDateTime = ''; ExcludedActorAttributes = 0 })
                    KeyRestrictions      = @(@{ RestrictionType = 'asymmetricKeyLifetime'; State = 'enabled'; MaxLifetime = 'P180D'; RestrictForAppsCreatedAfterDateTime = ''; ExcludedActorAttributes = 0 }) }
                SectionStatus = @{ AppCredentials = 'Collected'; AppManagementPolicy = 'Collected' } })
            $f = V 'Test-TPControlAADAppCredentialExpiry' 'AAD-14.1'
            $f.State | Should -Be 'NotApplicable'; $f.Detail | Should -Match 'on service principals was not read'
        }
        It 'an expired or long-lived credential stays a Gap even with the policy in place' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-Inventory' -Data (Bag @{
                AppCredentials = @(@{ AppDisplayName = 'Legacy'; AppId = 'a'; CredentialType = 'Secret'; DaysRemaining = 500; LifetimeDays = 730 })
                AppManagementPolicy = @{ IsEnabled = $true
                    PasswordRestrictions = @(@{ RestrictionType = 'passwordLifetime'; State = 'enabled'; MaxLifetime = 'P180D'; RestrictForAppsCreatedAfterDateTime = ''; ExcludedActorAttributes = 0 })
                    KeyRestrictions      = @(@{ RestrictionType = 'asymmetricKeyLifetime'; State = 'enabled'; MaxLifetime = 'P180D'; RestrictForAppsCreatedAfterDateTime = ''; ExcludedActorAttributes = 0 }) }
                SectionStatus = @{ AppCredentials = 'Collected'; AppManagementPolicy = 'Collected' } })
            (V 'Test-TPControlAADAppCredentialExpiry' 'AAD-14.1').State | Should -Be 'Gap'
        }
    }

    # AAD-10.4 (owner's decision 2026-10-26): Zero Trust Assessment tests 21825 (every
    # privileged role named in an enabled policy whose sign-in frequency is type hours,
    # 4 or less) and 21824 (an enabled policy selecting guest or external users at 24
    # hours or less, 1 day, or every time). One half is Partial; neither is a Gap.
    Context 'AAD-10.4 sign-in frequency per population' {
        BeforeAll {
            # Persistent browser session never persistent unless said otherwise (CIS 5.2.2.4).
            $script:SifH = { param([int] $v, [string] $t = 'hours', $pb = @{ IsEnabled = $true; Mode = 'never' }) @{ SignInFrequency = @{ IsEnabled = $true; FrequencyInterval = 'timeBased'; Value = $v; Type = $t }; PersistentBrowser = $pb } }
            # GA, HIA and every administrative role CIS 5.2.2.4 lists.
            $script:CisIds = @(& $script:Mod { @(Get-TPCisAdminRoles | ForEach-Object { $_.Id }) })
            $script:AdminRoles = @(@($script:GA, $script:HIA) + $script:CisIds | Select-Object -Unique)
            function script:GuestPol([string] $Name = 'Guests SIF', [hashtable] $Session, [string] $State = 'enabled') {
                $p = Pol -Name $Name -State $State -Users @() -Session $Session
                $p.Conditions.Users.IncludeGuestsOrExternalUsers = @{ GuestOrExternalUserTypes = 'internalGuest,b2bCollaborationGuest,b2bCollaborationMember,b2bDirectConnectUser,otherExternalUser,serviceProvider'; ExternalTenantsMembershipKind = 'all' }
                $p
            }
            function script:Ca104([object[]] $Policies, [bool] $GuestRead = $true) {
                $d = @{ Policies = @($Policies); SectionStatus = @{ TokenProtection = 'Collected'; PolicyCompleteness = 'Collected' } }
                if ($GuestRead) { $d.GuestConditionsRead = $true }
                Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag $d)
            }
            function script:Catalog104 {
                Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleDefinitions = @(
                    @{ Id = $script:GA;  DisplayName = 'Global Administrator';           IsPriv = $true;  IsPrivileged = $true },
                    @{ Id = $script:HIA; DisplayName = 'Hybrid Identity Administrator'; IsPriv = $false; IsPrivileged = $true },
                    @{ Id = 'reader';    DisplayName = 'Reports Reader';                IsPriv = $false; IsPrivileged = $false }) })
            }
            function script:V104 { V 'Test-TPControlAADSignInFrequency' 'AAD-10.4' }
        }

        It 'every privileged role (tool list and Microsoft isPrivileged) at 4 hours and guests at 24 hours is Satisfied' {
            Catalog104
            Ca104 @((Pol -Name 'Admins 4h' -Users @() -Roles $script:AdminRoles -Session (& $script:SifH 4)), (GuestPol -Session (& $script:SifH 24)))
            $f = V104
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'Every one of the 16 privileged roles'
            $f.Detail | Should -Match 'One enabled policy names every one of the 15 administrative roles CIS 5.2.2.4 lists'
            $f.Detail | Should -Match "Microsoft marks isPrivileged"
            $f.Detail | Should -Match 'Guests SIF \[24 hour\(s\); guest types: internalGuest'
        }

        It 'boundaries: 5 hours, or 1 day, for privileged roles fails the half; 1 day and every time pass for guests, 25 hours and 2 days do not' {
            foreach ($c in @(@{ S = (& $script:SifH 5); Ok = $false }, @{ S = (& $script:SifH 1 'days'); Ok = $false }, @{ S = (& $script:SifH 1); Ok = $true })) {
                Clear-TPState; Catalog104
                Ca104 @((Pol -Name 'Admins' -Users @() -Roles $script:AdminRoles -Session $c.S), (GuestPol -Session (& $script:SifH 24)))
                (V104).State | Should -Be $(if ($c.Ok) { 'Satisfied' } else { 'Partial' }) -Because "privileged $($c.S.SignInFrequency.Value) $($c.S.SignInFrequency.Type)"
            }
            foreach ($c in @(@{ S = (& $script:SifH 1 'days'); Ok = $true }, @{ S = @{ SignInFrequency = @{ IsEnabled = $true; FrequencyInterval = 'everyTime'; Value = $null; Type = '' } }; Ok = $true },
                             @{ S = (& $script:SifH 25); Ok = $false }, @{ S = (& $script:SifH 2 'days'); Ok = $false })) {
                Clear-TPState; Catalog104
                Ca104 @((Pol -Name 'Admins' -Users @() -Roles $script:AdminRoles -Session (& $script:SifH 4)), (GuestPol -Session $c.S))
                (V104).State | Should -Be $(if ($c.Ok) { 'Satisfied' } else { 'Partial' }) -Because "guest $($c.S.SignInFrequency.Value) $($c.S.SignInFrequency.Type) $($c.S.SignInFrequency.FrequencyInterval)"
            }
        }

        It 'a role left out of every policy is a shortfall naming it; an all-users policy is not credited (the test counts policies that name the role)' {
            Catalog104
            Ca104 @((Pol -Name 'GA 4h' -Users @() -Roles @($script:GA) -Session (& $script:SifH 4)), (Pol -Name 'Everyone 4h' -Session (& $script:SifH 4)), (GuestPol -Session (& $script:SifH 8)))
            $f = V104
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match '15 of 16 privileged roles .* Hybrid Identity Administrator'
        }

        It 'a privileged-role policy excluding the role, scoped to one application, or report-only is not counted' {
            Catalog104
            $excl = Pol -Name 'Excludes HIA' -Users @() -Roles $script:AdminRoles -Session (& $script:SifH 4); $excl.Conditions.Users.ExcludeRoles = @($script:HIA)
            Ca104 @($excl, (GuestPol -Session (& $script:SifH 8))); (V104).State | Should -Be 'Partial'
            Clear-TPState; Catalog104
            Ca104 @((Pol -Name 'Portal only' -Users @() -Roles $script:AdminRoles -Apps @('797f4846-ba00-4fd7-ba43-dac1f8f63013') -Session (& $script:SifH 4)), (GuestPol -Session (& $script:SifH 8)))
            $f = V104; $f.State | Should -Be 'Partial'; $f.Detail | Should -Match "'Portal only' .* applies to only some applications"
            Clear-TPState; Catalog104
            Ca104 @((Pol -Name 'Staged' -State 'enabledForReportingButNotEnforced' -Users @() -Roles $script:AdminRoles -Session (& $script:SifH 4)), (GuestPol -Session (& $script:SifH 8)))
            $f = V104; $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'Report-only for privileged roles .* Staged'
        }

        It 'neither half met is a Gap; a policy for all users with a long frequency earns nothing' {
            Catalog104
            Ca104 @((Pol -Name 'Everyone 30 days' -Session (& $script:SifH 30 'days')))
            $f = V104
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'guest or external users'
        }

        It 'a user excluded from every counted policy is a shortfall carrying structured exclusions for the emergency-access approval' {
            Catalog104
            $p = Pol -Name 'Admins 4h' -Users @() -Roles $script:AdminRoles -Session (& $script:SifH 4); $p.Conditions.Users.ExcludeUsers = @('bg-1')
            Ca104 @($p, (GuestPol -Session (& $script:SifH 8)))
            $f = V104
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match 'excludes the same principal\(s\).*user:bg-1'
            @($f.AffectedObjects | Where-Object { (Get-TPObjectField -Item $_ -Key 'Exclusion' -Default '') -eq 'SharedByEveryQualifyingPolicy' }).Count | Should -Be 1
        }

        It 'not read is not assessed: no role catalog, a results file without the guest selection, or an incomplete policy list' {
            Ca104 @((Pol -Name 'Admins 4h' -Users @() -Roles $script:AdminRoles -Session (& $script:SifH 4)), (GuestPol -Session (& $script:SifH 8)))
            $f = V104; $f.State | Should -Be 'NotApplicable'; $f.Detail | Should -Match 'role catalog was not read'
            Clear-TPState; Catalog104
            Ca104 @((Pol -Name 'Admins 4h' -Users @() -Roles $script:AdminRoles -Session (& $script:SifH 4)), (GuestPol -Session (& $script:SifH 8))) -GuestRead $false
            $f = V104; $f.State | Should -Be 'NotApplicable'; $f.Detail | Should -Match 'predates the read'
            Clear-TPState; Catalog104
            Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @(); GuestConditionsRead = $true; SectionStatus = @{ PolicyCompleteness = 'Failed' } })
            (V104).State | Should -Be 'NotApplicable'
        }

        It 'CIS 5.2.2.4: the persistent browser session must be never persistent; a results file without that read is not assessed' {
            foreach ($c in @(@{ Pb = $null; Why = 'not configured' }, @{ Pb = @{ IsEnabled = $true; Mode = 'always' }; Why = 'always persistent' }, @{ Pb = @{ IsEnabled = $false; Mode = 'never' }; Why = 'control off' })) {
                Clear-TPState; Catalog104
                Ca104 @((Pol -Name 'Admins 4h' -Users @() -Roles $script:AdminRoles -Session (& $script:SifH 4 'hours' $c.Pb)), (GuestPol -Session (& $script:SifH 8)))
                $f = V104
                $f.State | Should -Be 'Partial' -Because "persistent browser $($c.Why)"
                $f.Detail | Should -Match "Sets 4 hours or less for privileged roles but not a persistent browser session of never persistent, so not counted: Admins 4h"
                $f.Detail | Should -Match 'No single enabled policy names every one of the 15 administrative roles CIS 5.2.2.4 lists'
            }
            Clear-TPState; Catalog104
            $old = @{ SignInFrequency = @{ IsEnabled = $true; FrequencyInterval = 'timeBased'; Value = 4; Type = 'hours' } }   # no PersistentBrowser key: an older results file
            Ca104 @((Pol -Name 'Admins 4h' -Users @() -Roles $script:AdminRoles -Session $old), (GuestPol -Session (& $script:SifH 8)))
            $f = V104; $f.State | Should -Be 'NotApplicable'; $f.Detail | Should -Match 'predates the read of that session control'
        }

        It 'CIS 5.2.2.4: one policy must name every role CIS lists; several policies splitting the roles cover each role but not the CIS audit' {
            Catalog104
            $half = [int][math]::Floor($script:AdminRoles.Count / 2)
            Ca104 @((Pol -Name 'Admins A' -Users @() -Roles @($script:AdminRoles | Select-Object -First $half) -Session (& $script:SifH 4)),
                    (Pol -Name 'Admins B' -Users @() -Roles @($script:AdminRoles | Select-Object -Skip $half) -Session (& $script:SifH 4)), (GuestPol -Session (& $script:SifH 8)))
            $f = V104
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match 'Every one of the 16 privileged roles'
            $f.Detail | Should -Match "No single enabled policy names every one of the 15 administrative roles CIS 5.2.2.4 lists .*'Admins A' leaves out"
            # Global Reader and Password Administrator are in neither the tool's list nor this catalog, and are still required.
            Clear-TPState; Catalog104
            $noGr = @($script:AdminRoles | Where-Object { $_ -notin @('f2ef992c-3afb-46b9-b7cf-a126ee74c451', '966707d0-3269-4727-9be2-8c3a10f19b9d') })
            Ca104 @((Pol -Name 'Admins 4h' -Users @() -Roles $noGr -Session (& $script:SifH 4)), (GuestPol -Session (& $script:SifH 8)))
            $f = V104
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match '2 of 16 privileged roles .* Global Reader, Password Administrator'
        }

        It 'guests: each guest type needs a policy that selects it for every organization; the rest are named' {
            $admins = { Pol -Name 'Admins 4h' -Users @() -Roles $script:AdminRoles -Session (& $script:SifH 4) }
            $guest = { param($Name, $Types, $Kind = 'all', $ExUser = '') $p = GuestPol -Name $Name -Session (& $script:SifH 8)
                $p.Conditions.Users.IncludeGuestsOrExternalUsers = @{ GuestOrExternalUserTypes = $Types; ExternalTenantsMembershipKind = $Kind; ExternalTenantsMembers = @(if ($Kind -eq 'enumerated') { 't-1' }) }
                if ($ExUser) { $p.Conditions.Users.ExcludeUsers = @($ExUser) }
                $p }
            Catalog104; Ca104 @((& $admins), (& $guest 'B2B only' 'b2bCollaborationGuest'))
            $f = V104
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match 'These guest or external user types have no sign-in frequency of 24 hours or less.*service provider users'
            $f.Detail | Should -Not -Match 'types have no sign-in frequency[^.]*B2B collaboration guest'
            # Two policies may split the types between them.
            Clear-TPState; Catalog104
            Ca104 @((& $admins), (& $guest 'A' 'b2bCollaborationGuest,internalGuest,otherExternalUser'), (& $guest 'B' 'b2bCollaborationMember,b2bDirectConnectUser,serviceProvider'))
            (V104).State | Should -Be 'Satisfied'
            # An exclusion counts for the types only that policy covers.
            Clear-TPState; Catalog104
            Ca104 @((& $admins), (& $guest 'A' 'b2bCollaborationGuest,internalGuest,otherExternalUser' 'all' 'u-9'), (& $guest 'B' 'b2bCollaborationMember,b2bDirectConnectUser,serviceProvider'))
            $f = V104; $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'guest or external users excludes the same principal\(s\).*user:u-9'
            # One partner organization is not every guest.
            Clear-TPState; Catalog104
            Ca104 @((& $admins), (& $guest 'One partner' 'internalGuest,b2bCollaborationGuest,b2bCollaborationMember,b2bDirectConnectUser,otherExternalUser,serviceProvider' 'enumerated'))
            $f = V104; $f.State | Should -Be 'Partial'; $f.Detail | Should -Match "'One partner' .* applies to guests from only some organizations"
            # Types that were not returned are not assessed, never assumed covered.
            Clear-TPState; Catalog104; Ca104 @((& $admins), (& $guest 'No types' ''))
            $f = V104; $f.State | Should -Be 'NotApplicable'; $f.Detail | Should -Match 'the guest types No types selects were not returned'
            # The older includeUsers value selects every guest type.
            Clear-TPState; Catalog104
            Ca104 @((& $admins), (Pol -Name 'Legacy value' -Users @('GuestsOrExternalUsers') -Session (& $script:SifH 8)))
            (V104).State | Should -Be 'Satisfied'
        }

        # Microsoft Learn: "All users in the directory, including B2B guests."
        It 'guests: an all-users policy is not counted, as in Microsoft''s check, but the finding does not say guest sessions are unlimited' {
            Catalog104
            Ca104 @((Pol -Name 'Admins 4h' -Users @() -Roles $script:AdminRoles -Session (& $script:SifH 4)), (Pol -Name 'Everyone 8h' -Session (& $script:SifH 8)))
            $f = V104
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match 'Everyone 8h limits the sessions of all users, which includes B2B guests'
            $f.Detail | Should -Not -Match 'default rolling window'
        }

        It 'the CA collector projects the guest or external users selection and records that it read it' {
            Set-Graph {
                param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                if ($Uri -match 'conditionalAccess/policies') { return @{ value = @(
                    @{ id = 'g1'; displayName = 'Guests'; state = 'enabled'
                       conditions = @{ users = @{ includeUsers = @(); includeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'b2bCollaborationGuest,serviceProvider'; externalTenants = @{ '@odata.type' = '#microsoft.graph.conditionalAccessAllExternalTenants'; membershipKind = 'all' } } }; applications = @{ includeApplications = @('All') } }
                       sessionControls = @{ signInFrequency = @{ isEnabled = $true; type = 'hours'; value = 12; frequencyInterval = 'timeBased'; authenticationType = 'primaryAndSecondaryAuthentication' } } },
                    @{ id = 'a1'; displayName = 'All'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } } }) } }
                return @{ value = @() }
            }
            Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
            $raw = Get-TPRawData -Key 'AAD-CAPolicies'
            $raw.Data.GuestConditionsRead | Should -BeTrue
            $g = @($raw.Data.Policies) | Where-Object { $_.Id -eq 'g1' }
            $g.Conditions.Users.IncludeGuestsOrExternalUsers.GuestOrExternalUserTypes | Should -Be 'b2bCollaborationGuest,serviceProvider'
            $g.Conditions.Users.IncludeGuestsOrExternalUsers.ExternalTenantsMembershipKind | Should -Be 'all'
            $g.SessionControls.SignInFrequency.Value | Should -Be 12
            $null -eq (@($raw.Data.Policies) | Where-Object { $_.Id -eq 'a1' }).Conditions.Users.IncludeGuestsOrExternalUsers | Should -BeTrue
        }
    }

    # AAD-12.3 (owner's decision 2026-10-26): DISA Entra ID STIG V-270204 at 35 days over
    # every enabled member account; the real collector is driven in TP.ExchangeTruth.Tests.ps1.
    Context 'AAD-12.3 inactive member accounts (STIG V-270204)' {
        BeforeAll {
            function script:Inv123([hashtable] $Extra, [object[]] $Rows = @()) {
                $d = @{ StaleMembers = @($Rows); SectionStatus = @{ StaleMembers = 'Collected' } }
                foreach ($k in $Extra.Keys) { $d[$k] = $Extra[$k] }
                Set-TPRawData -Key 'AAD-Inventory' -Data (Bag $d)
                V 'Test-TPControlInventoryStaleMembers' 'AAD-12.3'
            }
        }
        It 'none inactive under the 35-day read is Satisfied, saying emergency-access accounts are counted' {
            $f = Inv123 @{ StaleMembersThresholdDays = 35; StaleMembersUndetermined = 0 }
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Match '35 days'
            $f.Detail | Should -Match 'V-270204'
            $f.Detail | Should -Match 'Emergency-access .* counted'
        }
        It 'an account whose activity could not be dated leaves a clean list not assessed' {
            (Inv123 @{ StaleMembersThresholdDays = 35; StaleMembersUndetermined = 2 }).State | Should -Be 'NotApplicable'
        }
        It 'an unlicensed inactive member is a Gap (the licensed-only filter is gone)' {
            $f = Inv123 @{ StaleMembersThresholdDays = 35 } @(@{ DisplayName = 'Idle'; UPN = 'idle@contoso.com'; LastSignIn = 'x'; LastSignInBasis = 'last sign-in 40 days ago'; DaysSinceSignIn = 40; HasLicense = $false })
            $f.State | Should -Be 'Gap'
            @($f.AffectedObjects) -join ' ' | Should -Match 'unlicensed\] .* last sign-in 40 days ago'
        }
        It 'a results file from before the 35-day read: a clean 90-day list is not assessed, a 90-day row is still a Gap and says the list may be incomplete' {
            $f = Inv123 @{}
            $f.State | Should -Be 'NotApplicable'; $f.Detail | Should -Match 'predates the 35-day'
            Clear-TPState
            $g = Inv123 @{} @(@{ DisplayName = 'Old'; UPN = 'old@contoso.com'; LastSignIn = 'x'; LastSignInBasis = 'last successful sign-in'; DaysSinceSignIn = 120; HasLicense = $true })
            $g.State | Should -Be 'Gap'; $g.Detail | Should -Match '36 to 90 days may exist'
        }
    }

    Context 'AAD-16.x group creation and device registration (real collector, Microsoft''s documented shapes)' {
        BeforeAll {
            # Microsoft's documented response shapes: the authorization policy and the
            # deviceRegistrationPolicy example (Graph v1.0 reference pages, defaults),
            # and the groupSettings list. A $null route answers as a refused read.
            $script:AuthDefault = '{"id":"authorizationPolicy","defaultUserRolePermissions":{"allowedToCreateApps":true,"allowedToCreateSecurityGroups":true,"allowedToCreateTenants":true,"allowedToReadBitlockerKeysForOwnedDevice":true,"allowedToReadOtherUsers":true}}'
            $script:AuthHard    = '{"id":"authorizationPolicy","defaultUserRolePermissions":{"allowedToCreateApps":false,"allowedToCreateSecurityGroups":false,"allowedToReadBitlockerKeysForOwnedDevice":false}}'
            $script:DrpDefault  = '{"id":"deviceRegistrationPolicy","userDeviceQuota":2,"multiFactorAuthConfiguration":"notRequired","azureADRegistration":{"isAdminConfigurable":false,"allowedToRegister":{"@odata.type":"#microsoft.graph.noDeviceRegistrationMembership"}},"azureADJoin":{"isAdminConfigurable":true,"allowedToJoin":{"@odata.type":"#microsoft.graph.allDeviceRegistrationMembership"},"localAdmins":{"enableGlobalAdmins":true,"registeringUsers":{"@odata.type":"#microsoft.graph.enumeratedDeviceRegistrationMembership","users":["3c8ef067-8b96-44de-b2ae-557dfa0f97a0"],"groups":[]}}},"localAdminPassword":{"isEnabled":false}}'
            $script:DrpHard     = '{"id":"deviceRegistrationPolicy","userDeviceQuota":10,"azureADJoin":{"isAdminConfigurable":true,"allowedToJoin":{"@odata.type":"#microsoft.graph.enumeratedDeviceRegistrationMembership","users":[],"groups":["0f1e2d3c-0000-0000-0000-000000000001"]},"localAdmins":{"enableGlobalAdmins":false,"registeringUsers":{"@odata.type":"#microsoft.graph.noDeviceRegistrationMembership"}}},"localAdminPassword":{"isEnabled":true}}'
            function script:GroupSettings($Enable, [string] $AllowedGroup = '') {
                $vals = @(@{ name = 'UsageGuidelinesUrl'; value = '' }, @{ name = 'GroupCreationAllowedGroupId'; value = $AllowedGroup })
                if ($null -ne $Enable) { $vals += @{ name = 'EnableGroupCreation'; value = $Enable } }
                @{ value = @(
                    @{ id = 'a'; displayName = 'Password Rule Settings'; templateId = '5cf42378-d67d-4f36-ba46-e8b86229381d'; values = @(@{ name = 'LockoutThreshold'; value = '10' }) },
                    @{ id = 'b'; displayName = 'Group.Unified'; templateId = '62375ab9-6b52-47ed-826b-58e47e0e304b'; values = $vals }) } | ConvertTo-Json -Depth 6
            }
            function script:Run-Dir($Auth, $Groups, $Drp) {
                Clear-TPState
                $script:T_Dir = @{ Auth = $Auth; Groups = $Groups; Drp = $Drp }
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    # The same collector's other reads (org settings, LAPS
                    # backups, BitLocker keys) answer empty, as Graph does for
                    # a tenant with none, so they do not fail the section check.
                    if ($Uri -match '/beta/admin/(appsAndServices|forms)$') { return @{} }
                    if ($Uri -match '/v1\.0/(directory/deviceLocalCredentials|informationProtection/bitlocker/recoveryKeys)') { return @{ value = @() } }
                    $k = if ($Uri -match '/v1\.0/policies/authorizationPolicy$') { 'Auth' } elseif ($Uri -match '/v1\.0/groupSettings$') { 'Groups' } elseif ($Uri -match '/v1\.0/policies/deviceRegistrationPolicy$') { 'Drp' } else { throw "no route: $Uri" }
                    $j = $script:T_Dir[$k]
                    if ($null -eq $j) { throw 'Graph 403 Forbidden: Authorization_RequestDenied' }
                    return ($j | ConvertFrom-Json -AsHashtable)
                }
                Invoke-TPCollectAADDirectorySettings 3>$null | Out-Null
            }
            $script:Fns = [ordered]@{
                'AAD-16.1' = 'Test-TPControlEntraSecurityGroupCreation'; 'AAD-16.2' = 'Test-TPControlEntraM365GroupCreation'
                'AAD-16.3' = 'Test-TPControlEntraDeviceJoinRestricted';  'AAD-16.4' = 'Test-TPControlEntraDeviceQuota'
                'AAD-16.5' = 'Test-TPControlEntraJoinGlobalAdminLocalAdmin'; 'AAD-16.6' = 'Test-TPControlEntraJoinRegisteringUserLocalAdmin'
                'AAD-16.7' = 'Test-TPControlEntraLapsEnabled';           'AAD-16.8' = 'Test-TPControlEntraBitLockerKeyRecovery' }
            function script:States {
                $o = [ordered]@{}
                foreach ($k in $script:Fns.Keys) { $o[$k] = (V $script:Fns[$k] $k).State }
                $o
            }
        }
        It 'Microsoft''s documented defaults: every restriction is a Gap except the documented quota of 2 and the example''s selected local admins' {
            Run-Dir $script:AuthDefault '{"value":[]}' $script:DrpDefault
            $s = States
            $s['AAD-16.1'] | Should -Be 'Gap'
            $s['AAD-16.2'] | Should -Be 'Gap' -Because 'no Group.Unified object means Microsoft''s template default, EnableGroupCreation True'
            $s['AAD-16.3'] | Should -Be 'Gap'
            $s['AAD-16.4'] | Should -Be 'Satisfied'
            $s['AAD-16.5'] | Should -Be 'Gap'
            $s['AAD-16.6'] | Should -Be 'Satisfied' -Because 'the example selects one user (enumerated membership)'
            $s['AAD-16.7'] | Should -Be 'Gap'
            $s['AAD-16.8'] | Should -Be 'Gap'
            (V 'Test-TPControlEntraM365GroupCreation' 'AAD-16.2').Detail | Should -Match 'no Group\.Unified directory setting'
            (Get-TPRawData -Key 'AAD-DirectorySettings').Data.SectionStatus.Values | Should -Not -Contain 'Failed'
        }
        It 'every restriction in place is Satisfied, the allowed group is named, and the LAPS pass points at INT-4.1' {
            Run-Dir $script:AuthHard (GroupSettings 'False' '11111111-2222-3333-4444-555555555555') $script:DrpHard
            $s = States
            @($s.Values | Where-Object { $_ -ne 'Satisfied' }).Count | Should -Be 0 -Because ($s | Out-String)
            (V 'Test-TPControlEntraM365GroupCreation' 'AAD-16.2').Detail | Should -Match '11111111-2222-3333-4444-555555555555'
            (V 'Test-TPControlEntraLapsEnabled' 'AAD-16.7').Detail | Should -Match 'INT-4\.1'
            (V 'Test-TPControlEntraDeviceJoinRestricted' 'AAD-16.3').CurrentValue | Should -Match 'Selected \(0 user\(s\), 1 group\(s\)\)'
        }
        It 'the device quota passes at 10 and fails at 11; Group.Unified values are strings, parsed, never cast' {
            Run-Dir $script:AuthHard (GroupSettings 'True') ($script:DrpHard -replace '"userDeviceQuota":10', '"userDeviceQuota":11')
            (V 'Test-TPControlEntraDeviceQuota' 'AAD-16.4').State | Should -Be 'Gap'
            (V 'Test-TPControlEntraM365GroupCreation' 'AAD-16.2').State | Should -Be 'Gap'
            Run-Dir $script:AuthHard (GroupSettings 'maybe') $script:DrpHard
            (V 'Test-TPControlEntraM365GroupCreation' 'AAD-16.2').State | Should -Be 'NotApplicable'
            Run-Dir $script:AuthHard (GroupSettings $null) $script:DrpHard
            (V 'Test-TPControlEntraM365GroupCreation' 'AAD-16.2').State | Should -Be 'NotApplicable' -Because 'a Group.Unified object without EnableGroupCreation is not read'
        }
        It 'a refused read leaves only its own controls not assessed, with the reason' {
            Run-Dir $script:AuthHard (GroupSettings 'False') $null
            $s = States
            foreach ($k in 'AAD-16.3', 'AAD-16.4', 'AAD-16.5', 'AAD-16.6', 'AAD-16.7') { $s[$k] | Should -Be 'NotApplicable' }
            foreach ($k in 'AAD-16.1', 'AAD-16.2', 'AAD-16.8') { $s[$k] | Should -Be 'Satisfied' }
            $f = V 'Test-TPControlEntraLapsEnabled' 'AAD-16.7'
            $f.Detail | Should -Match '^DeviceRegistrationPolicy was not collected; not assessed\. Reason recorded by the collector: .*403'
            (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:AC-2'
            Run-Dir $null $null $script:DrpHard
            (V 'Test-TPControlEntraSecurityGroupCreation' 'AAD-16.1').State | Should -Be 'NotApplicable'
            (V 'Test-TPControlEntraM365GroupCreation' 'AAD-16.2').State | Should -Be 'NotApplicable' -Because 'a failed groupSettings read is not the absence of Group.Unified'
        }
        It 'a property the tenant omits, or a membership type Microsoft does not document, is not assessed, never the default' {
            Run-Dir '{"id":"authorizationPolicy"}' '{"value":[]}' '{"id":"deviceRegistrationPolicy","azureADJoin":{"allowedToJoin":{"@odata.type":"#microsoft.graph.somethingNew"}}}'
            $s = States
            foreach ($k in 'AAD-16.1', 'AAD-16.3', 'AAD-16.4', 'AAD-16.5', 'AAD-16.6', 'AAD-16.7', 'AAD-16.8') { $s[$k] | Should -Be 'NotApplicable' -Because $k }
        }
        It 'an older results file without the collector is not assessed; a replayed one is judged as live (the quota arrives as Int64)' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Bag @{})
            foreach ($k in $script:Fns.Keys) { (V $script:Fns[$k] $k).Detail | Should -Match 'did not run' }
            Run-Dir $script:AuthHard (GroupSettings 'False') ($script:DrpHard -replace '"userDeviceQuota":10', '"userDeviceQuota":12')
            $replay = (Get-TPRawData -Key 'AAD-DirectorySettings') | ConvertTo-Json -Depth 10 | ConvertFrom-Json
            Clear-TPState
            Set-TPRawData -Key 'AAD-DirectorySettings' -Data $replay
            $replay.Data.DeviceRegistration.UserDeviceQuota | Should -BeOfType [long]
            $s = States
            $s['AAD-16.4'] | Should -Be 'Gap'
            @($s.Values | Where-Object { $_ -eq 'Satisfied' }).Count | Should -Be 7
        }
    }

    # AAD-17.1 / AAD-17.2 (CIS 5.1.5.3 / 5.1.5.5): the passwordAddition and
    # customPasswordAddition restrictions of the tenant application management policy,
    # for applications AND service principals, from the read AAD-14.1 already makes.
    Context 'AAD-17.1 / AAD-17.2 application password restrictions (real inventory collector)' {
        BeforeAll {
            function script:Run-AppPw($Policy, [bool] $Fail = $false) {
                Clear-TPState
                $script:T_Amp = $Policy; $script:T_AmpFail = $Fail; $script:T_AmpCalls = 0
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match 'defaultAppManagementPolicy') { $script:T_AmpCalls++; if ($script:T_AmpFail) { throw 'Graph 403 Forbidden' }; return $script:T_Amp }
                    return @{ value = @() }
                }
                Invoke-TPCollectAADInventory 3>$null | Out-Null
                [pscustomobject]@{ Add = (V 'Test-TPControlAADAppPasswordAdditionBlocked' 'AAD-17.1'); Custom = (V 'Test-TPControlAADAppCustomPasswordBlocked' 'AAD-17.2') }
            }
            # Raw passwordCredentialConfiguration entries (Graph v1.0 tenantAppManagementPolicy).
            function script:Rx([string] $Type, [string] $State = 'enabled', $After = $null) {
                @{ restrictionType = $Type; state = $State; maxLifetime = $null; restrictForAppsCreatedAfterDateTime = $After; excludeActors = $null }
            }
            function script:Amp17([object[]] $App, [object[]] $Sp, $Enabled = $true) {
                @{ id = '00000000-0000-0000-0000-000000000000'; isEnabled = $Enabled
                   applicationRestrictions      = @{ passwordCredentials = @($App); keyCredentials = @() }
                   servicePrincipalRestrictions = @{ passwordCredentials = @($Sp);  keyCredentials = @() } }
            }
        }
        It 'both restrictions enabled for applications and service principals with no date is Satisfied, from the one policy read' {
            $both = @((Rx 'passwordAddition'), (Rx 'customPasswordAddition'))
            $r = Run-AppPw (Amp17 $both $both)
            $r.Add.State    | Should -Be 'Satisfied'
            $r.Custom.State | Should -Be 'Satisfied'
            $r.Add.Detail   | Should -Match 'service principals'
            $r.Add.Detail   | Should -Match 'Per-application policies .* not read'
            $script:T_AmpCalls | Should -Be 1 -Because 'AAD-17.x reuses the AAD-14.1 read'
            @((Get-TPRawData -Key 'AAD-Inventory').Data.AppManagementPolicy.ServicePrincipalPasswordRestrictions).Count | Should -Be 2
        }
        It 'the year-1 date Graph uses for "every object" is no date' {
            $r = Run-AppPw (Amp17 @((Rx 'passwordAddition' -After '0001-01-01T00:00:00Z')) @((Rx 'passwordAddition' -After '0001-01-01T00:00:00Z')))
            $r.Add.State | Should -Be 'Satisfied'
        }
        It 'each restriction is its own control: passwordAddition alone does not make secrets system-generated' {
            $r = Run-AppPw (Amp17 @((Rx 'passwordAddition')) @((Rx 'passwordAddition')))
            $r.Add.State    | Should -Be 'Satisfied'
            $r.Custom.State | Should -Be 'Gap'
            $r.Custom.Detail | Should -Match 'no customPasswordAddition restriction for applications'
        }
        It 'applications only is Partial; a disabled policy or disabled restrictions are a Gap' {
            $r = Run-AppPw (Amp17 @((Rx 'passwordAddition')) @())
            $r.Add.State  | Should -Be 'Partial'
            $r.Add.Detail | Should -Match 'no passwordAddition restriction for service principals'
            (Run-AppPw (Amp17 @((Rx 'passwordAddition')) @((Rx 'passwordAddition')) -Enabled $false)).Add.State | Should -Be 'Gap'
            (Run-AppPw (Amp17 @((Rx 'passwordAddition' 'disabled')) @((Rx 'passwordAddition' 'disabled')))).Add.State | Should -Be 'Gap'
        }
        It 'a created-after date is a shortfall: a past date leaves older objects open, a future one restricts nothing yet' {
            $r = Run-AppPw (Amp17 @((Rx 'passwordAddition' -After '2025-01-01T00:00:00Z')) @((Rx 'passwordAddition')))
            $r.Add.State  | Should -Be 'Partial'
            $r.Add.Detail | Should -Match 'created after 2025-01-01, so older applications are not restricted'
            $future = ([datetime]::UtcNow.AddYears(1)).ToString('yyyy-MM-ddT00:00:00Z')
            $r = Run-AppPw (Amp17 @((Rx 'passwordAddition' -After $future)) @((Rx 'passwordAddition' -After $future)))
            $r.Add.State  | Should -Be 'Gap'
            $r.Add.Detail | Should -Match 'not yet reached'
        }
        It 'a failed read, an unreturned state or isEnabled, or a results file without the service principal half is not assessed' {
            (Run-AppPw $null -Fail $true).Add.State | Should -Be 'NotApplicable'
            (Run-AppPw (Amp17 @((Rx 'passwordAddition' '')) @((Rx 'passwordAddition' '')))).Add.State | Should -Be 'NotApplicable'
            (Run-AppPw (Amp17 @((Rx 'passwordAddition')) @((Rx 'passwordAddition')) -Enabled $null)).Add.State | Should -Be 'NotApplicable'
            Clear-TPState
            Set-TPRawData -Key 'AAD-Inventory' -Data (Bag @{ AppManagementPolicy = @{ IsEnabled = $true
                    PasswordRestrictions = @(@{ RestrictionType = 'passwordAddition'; State = 'enabled'; MaxLifetime = ''; RestrictForAppsCreatedAfterDateTime = ''; ExcludedActorAttributes = 0 })
                    KeyRestrictions = @() }
                SectionStatus = @{ AppManagementPolicy = 'Collected' } })
            $f = V 'Test-TPControlAADAppPasswordAdditionBlocked' 'AAD-17.1'
            $f.State  | Should -Be 'NotApplicable' -Because 'an older results file stored the application half only'
            $f.Detail | Should -Match 'servicePrincipalRestrictions half'
            (@($f.FrameworkIds) -join ' ') | Should -Match '5\.1\.5\.3'
        }
    }

    # AAD-17.3 / AAD-17.5 (CIS 5.2.3.5 / 5.2.3.7) read the v1.0 authentication methods
    # policy; AAD-17.4 / AAD-17.6 (CIS 5.2.3.6 / 5.2.3.10) read settings only the beta
    # policy defines (systemCredentialPreferences, companionAppAllowedState).
    Context 'AAD-17.3 to AAD-17.6 authentication methods (real auth policies collector)' {
        BeforeAll {
            function script:Cfg([string] $Id, [string] $State, [string] $Target = 'all_users') {
                @{ '@odata.type' = "#microsoft.graph.$($Id.ToLower())AuthenticationMethodConfiguration"; id = $Id; state = $State
                   includeTargets = @(@{ targetType = 'group'; id = $Target; isRegistrationRequired = $false }); excludeTargets = @() }
            }
            function script:V1([object[]] $Configs, [string] $Migration = 'migrationComplete') {
                @{ '@odata.context' = 'https://graph.microsoft.com/v1.0/$metadata#authenticationMethodsPolicy'; id = 'authenticationMethodsPolicy'
                   policyVersion = '1.5'; policyMigrationState = $Migration; authenticationMethodConfigurations = @($Configs) }
            }
            function script:Beta($Scp = 'absent', $Companion = 'absent', [bool] $Authenticator = $true) {
                $pol = @{ id = 'authenticationMethodsPolicy'; authenticationMethodConfigurations = @() }
                if ($Scp -ne 'absent') { $pol.systemCredentialPreferences = $Scp }
                if ($Authenticator) {
                    $ma = @{ '@odata.type' = '#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration'; id = 'MicrosoftAuthenticator'; state = 'enabled'; featureSettings = @{} }
                    if ($Companion -ne 'absent') { $ma.featureSettings.companionAppAllowedState = $Companion }
                    $pol.authenticationMethodConfigurations = @($ma)
                }
                $pol
            }
            function script:Scp([string] $State, [string[]] $Inc = @('all_users'), [string[]] $Exc = @()) {
                @{ '@odata.type' = '#microsoft.graph.systemCredentialPreferences'; state = $State
                   includeTargets = @($Inc | ForEach-Object { @{ id = $_; targetType = 'group' } }); excludeTargets = @($Exc | ForEach-Object { @{ id = $_; targetType = 'group' } }) }
            }
            function script:Comp([string] $State, [string] $Inc = 'all_users', [string] $Exc = '00000000-0000-0000-0000-000000000000') {
                @{ state = $State; includeTarget = @{ targetType = 'group'; id = $Inc }; excludeTarget = @{ targetType = 'group'; id = $Exc } }
            }
            function script:Run-Am($V1, $Beta, [bool] $V1Fail = $false, [bool] $BetaFail = $false) {
                Clear-TPState
                $script:T_V1 = $V1; $script:T_Beta = $Beta; $script:T_V1Fail = $V1Fail; $script:T_BetaFail = $BetaFail
                Set-Graph {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match '/beta/policies/authenticationMethodsPolicy') { if ($script:T_BetaFail) { throw 'Graph 400 BadRequest' }; return $script:T_Beta }
                    if ($Uri -match '/v1\.0/policies/authenticationMethodsPolicy') { if ($script:T_V1Fail) { throw 'Graph 403 Forbidden' }; return $script:T_V1 }
                    return @{ value = @() }
                }
                Invoke-TPCollectAADAuthPolicies 3>$null | Out-Null
                [pscustomobject]@{
                    Weak  = (V 'Test-TPControlAADWeakAuthMethodsDisabled' 'AAD-17.3')
                    Pref  = (V 'Test-TPControlAADSystemPreferredMfa' 'AAD-17.4')
                    Email = (V 'Test-TPControlAADEmailOtpDisabled' 'AAD-17.5')
                    Comp  = (V 'Test-TPControlAADAuthenticatorCompanionAppsDisabled' 'AAD-17.6')
                }
            }
        }
        It 'SMS, Voice and Email disabled, system-preferred MFA enabled for all users and companion apps disabled are all Satisfied' {
            $r = Run-Am (V1 @((Cfg 'Sms' 'disabled'), (Cfg 'Voice' 'disabled'), (Cfg 'Email' 'disabled'))) (Beta (Scp 'enabled') (Comp 'disabled'))
            $r.Weak.State  | Should -Be 'Satisfied'
            $r.Email.State | Should -Be 'Satisfied'
            $r.Pref.State  | Should -Be 'Satisfied'
            $r.Comp.State  | Should -Be 'Satisfied'
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SectionStatus.AuthMethodsPolicyBeta | Should -Be 'Collected'
        }
        It 'AAD-17.3: one weak method enabled is Partial naming it, both a Gap, an absent configuration not assessed' {
            $r = Run-Am (V1 @((Cfg 'Sms' 'enabled'), (Cfg 'Voice' 'disabled'), (Cfg 'Email' 'enabled'))) (Beta)
            $r.Weak.State  | Should -Be 'Partial'
            $r.Weak.Detail | Should -Match 'SMS method \(Sms\) is enabled \(for all users\)'
            $r.Email.State | Should -Be 'Gap' -Because 'Email OTP is its own recommendation (5.2.3.7), not part of 5.2.3.5'
            (Run-Am (V1 @((Cfg 'Sms' 'enabled'), (Cfg 'Voice' 'enabled' 'grp-1'))) (Beta)).Weak.State | Should -Be 'Gap'
            $r = Run-Am (V1 @((Cfg 'Sms' 'disabled'))) (Beta)
            $r.Weak.State  | Should -Be 'NotApplicable'
            $r.Weak.Detail | Should -Match 'Voice call method configuration \(Voice\) was not returned'
            $r.Email.State | Should -Be 'NotApplicable'
        }
        It 'AAD-17.3 says the legacy MFA and SSPR policies still apply before migration, without changing the verdict' {
            $r = Run-Am (V1 @((Cfg 'Sms' 'disabled'), (Cfg 'Voice' 'disabled')) -Migration 'preMigration') (Beta)
            $r.Weak.State  | Should -Be 'Satisfied'
            $r.Weak.Detail | Should -Match 'preMigration, so the legacy MFA and SSPR policies'
        }
        It 'AAD-17.4: Microsoft managed is Partial, disabled or a group-only target a Gap, exclusions named' {
            $r = Run-Am (V1 @()) (Beta (Scp 'enabled' -Exc @('grp-breakglass')))
            $r.Pref.State  | Should -Be 'Satisfied'
            $r.Pref.Detail | Should -Match 'grp-breakglass'
            $r = Run-Am (V1 @()) (Beta (Scp 'default'))
            $r.Pref.State  | Should -Be 'Partial'
            $r.Pref.Detail | Should -Match 'Microsoft managed \(state default\), not set to Enabled'
            (Run-Am (V1 @()) (Beta (Scp 'disabled'))).Pref.State | Should -Be 'Gap'
            (Run-Am (V1 @()) (Beta (Scp 'enabled' -Inc @('grp-1')))).Pref.State | Should -Be 'Gap'
        }
        It 'AAD-17.6: Microsoft managed (documented Enabled) and enabled are a Gap; an excluded group is Partial; a group-only disable is a Gap' {
            (Run-Am (V1 @()) (Beta -Companion (Comp 'default'))).Comp.State | Should -Be 'Gap'
            (Run-Am (V1 @()) (Beta -Companion (Comp 'enabled'))).Comp.State | Should -Be 'Gap'
            $r = Run-Am (V1 @()) (Beta -Companion (Comp 'disabled' -Exc 'grp-outlook'))
            $r.Comp.State  | Should -Be 'Partial'
            $r.Comp.Detail | Should -Match 'grp-outlook is excluded'
            (Run-Am (V1 @()) (Beta -Companion (Comp 'disabled' -Inc 'grp-1'))).Comp.State | Should -Be 'Gap'
        }
        It 'a setting the tenant does not return is not assessed, never a pass or a Gap' {
            $r = Run-Am (V1 @()) (Beta)
            $r.Pref.State  | Should -Be 'NotApplicable'
            $r.Pref.Detail | Should -Match 'did not return systemCredentialPreferences'
            $r.Comp.State  | Should -Be 'NotApplicable'
            $r.Comp.Detail | Should -Match 'did not return featureSettings\.companionAppAllowedState'
            (Run-Am (V1 @()) (Beta -Companion (Comp 'disabled') -Authenticator $false)).Comp.State | Should -Be 'NotApplicable'
        }
        It 'a failed beta read leaves only AAD-17.4 and AAD-17.6 unread; a failed v1.0 read only AAD-17.3 and AAD-17.5' {
            $r = Run-Am (V1 @((Cfg 'Sms' 'disabled'), (Cfg 'Voice' 'disabled'))) $null -BetaFail $true
            $r.Pref.State  | Should -Be 'NotApplicable'
            $r.Pref.Detail | Should -Match 'section Failed'
            $r.Comp.State  | Should -Be 'NotApplicable'
            $r.Weak.State  | Should -Be 'Satisfied' -Because 'the v1.0 read is independent'
            $r = Run-Am $null (Beta (Scp 'enabled') (Comp 'disabled')) -V1Fail $true
            $r.Weak.State  | Should -Be 'NotApplicable'
            $r.Email.State | Should -Be 'NotApplicable'
            $r.Pref.State  | Should -Be 'Satisfied'
        }
        It 'a results file from before the beta read is not assessed, with citations kept' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Bag @{ AuthMethodsPolicy = @{ AuthenticationMethodConfigs = @() } })
            $f = V 'Test-TPControlAADSystemPreferredMfa' 'AAD-17.4'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'from before this check'
            (@($f.FrameworkIds) -join ' ') | Should -Match '5\.2\.3\.6'
        }
    }
}
