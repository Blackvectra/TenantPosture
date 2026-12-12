#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
.SYNOPSIS
    TP.MfaGrantRule.Tests.ps1 — TenantPosture
    Purpose: Issue #441. AAD-1.2 counted a Conditional Access grant naming ANY
             authentication strength as requiring MFA, while What If counted one
             only when its requirementsSatisfied is 'mfa': two definitions of "this
             grant requires MFA". Microsoft documents that a custom strength may
             or may not grant the MFA claim (authenticationStrengthPolicy,
             requirementsSatisfied: none or mfa) and that single-factor
             combinations (password, SMS sign-in, QR code) can be selected in a
             custom strength. One rule now decides it
             (Get-TPCAGrantMfaRequirement, Lib/Get-TPCAPolicyFacts.ps1): 'mfa', or
             an authentication strength whose requirementsSatisfied is 'mfa', with
             no non-MFA alternative under OR. A strength whose requirement was not
             returned is not read: never counted as MFA and never a Gap.
    Data keys consumed: AAD-CAPolicies, AAD-AuthPolicies, AAD-Users (set by the tests).
    Graph scopes / cmdlets: none (the collector and What If tests stub Graph).
#>

Describe 'One rule for "the grant requires MFA" (#441)' {

    BeforeAll {
        $script:Root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        function script:Bag([hashtable] $Data) { [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-12-12T00:00:00Z'; Success = $true; Data = $Data } }

        # A grant in the shape Invoke-TPCollectAADCAPolicies stores.
        function script:Grant([string[]] $BuiltIn = @(), [string] $Op = 'OR', [string] $StrengthId = '', [string] $Requirement = '', [string[]] $Custom = @(), [string[]] $Terms = @()) {
            @{ Policy = @{ GrantControls = @{ Operator = $Op; BuiltInControls = $BuiltIn; CustomControls = $Custom; TermsOfUse = $Terms
                                              AuthStrengthId = $StrengthId; AuthStrengthName = ''; AuthStrengthCombinations = @(); AuthStrengthRequirementsSatisfied = $Requirement } } }
        }
        function script:Rule($Policy, [switch] $Offered) {
            & $script:Mod { param($p, $o) Get-TPCAGrantMfaRequirement -Policy $p -Offered:$o } $Policy $Offered.IsPresent
        }
        $script:Custom = 'c0ffee00-0000-4000-8000-000000000441'

        # Graph v1.0 conditionalAccessPolicy rows. The strength is the
        # authenticationStrengthPolicy object Graph returns on the grant
        # (id, displayName, policyType, requirementsSatisfied, allowedCombinations).
        function script:GraphPolicy([string] $Id, [string] $Name, [hashtable] $Strength) {
            @{ id = $Id; displayName = $Name; state = 'enabled'
               conditions = @{ clientAppTypes = @('all'); applications = @{ includeApplications = @('All') }; users = @{ includeUsers = @('All') } }
               grantControls = @{ operator = 'OR'; builtInControls = @(); customAuthenticationFactors = @(); termsOfUse = @()
                                  'authenticationStrength@odata.context' = "https://graph.microsoft.com/v1.0/`$metadata#identity/conditionalAccess/policies('$Id')/grantControls/authenticationStrength/`$entity"
                                  authenticationStrength = $Strength } }
        }
        $script:SingleFactorStrength = @{ id = $script:Custom; displayName = 'Frontline sign-in'; description = 'Password or SMS sign-in'
                                          policyType = 'custom'; requirementsSatisfied = 'none'; allowedCombinations = @('password', 'sms')
                                          createdDateTime = '2026-11-01T00:00:00Z'; modifiedDateTime = '2026-11-01T00:00:00Z' }
        $script:MfaCustomStrength = @{ id = 'c0ffee00-0000-4000-8000-000000000442'; displayName = 'Keys and Hello'; description = 'FIDO2 or Windows Hello'
                                       policyType = 'custom'; requirementsSatisfied = 'mfa'; allowedCombinations = @('fido2', 'windowsHelloForBusiness')
                                       createdDateTime = '2026-11-01T00:00:00Z'; modifiedDateTime = '2026-11-01T00:00:00Z' }

        # Collect $Rows through the real collector, then judge AAD-1.2 with every
        # enabled member registered and Security Defaults read as off.
        function script:Aad12FromGraph([object[]] $Rows) {
            $orig = & $script:Mod { ${function:Invoke-TPGraphRequest} }
            & $script:Mod { param($r) $script:TPTestCaRows = $r } $Rows
            try {
                & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, $Body, [string] $OutputType = 'HashTable')
                    if ($Uri -match 'conditionalAccess/policies') { return @{ value = @($script:TPTestCaRows) } }
                    return @{ value = @() }
                } }
                Clear-TPState
                Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
            } finally { & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $orig }
            Set-Users
            Test-TPControlAADMFA 3>$null | Out-Null
            @(Get-TPFindings | Where-Object ControlId -eq 'AAD-1.2')[0]
        }
        function script:Set-Users {
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Bag @{ SecurityDefaults = @{ IsEnabled = $false } })
            $u = @(@{ Id = 'u-1'; UserPrincipalName = 'adele@contoso.com'; AccountEnabled = $true; UserType = 'Member' },
                   @{ Id = 'u-2'; UserPrincipalName = 'alex@contoso.com'; AccountEnabled = $true; UserType = 'Member' })
            $reg = @($u | ForEach-Object { @{ UserPrincipalName = $_.UserPrincipalName; IsMfaRegistered = $true } })
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $u; MFARegistration = @{ RegistrationDetails = $reg }; SectionStatus = @{ MFARegistration = 'Collected' } })
        }
        # A stored policy for All users on All resources with the given grant.
        function script:StoredPolicy([string] $Name, [hashtable] $GrantControls, [string] $State = 'enabled', [string[]] $Apps = @('All')) {
            @{ Id = $Name; DisplayName = $Name; State = $State
               Conditions = @{ ClientAppTypes = @('all'); Users = @{ IncludeUsers = @('All'); ExcludeUsers = @(); IncludeGroups = @(); ExcludeGroups = @(); IncludeRoles = @(); ExcludeRoles = @() }
                               Applications = @{ Include = $Apps; Exclude = @(); UserActions = @() } }
               GrantControls = $GrantControls }
        }
        function script:Aad12Stored([object[]] $Policies) {
            Clear-TPState
            Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @($Policies) })
            Set-Users
            Test-TPControlAADMFA 3>$null | Out-Null
            @(Get-TPFindings | Where-Object ControlId -eq 'AAD-1.2')[0]
        }
    }
    AfterAll { Clear-TPState; Remove-Module 'TenantPosture' -Force -ErrorAction SilentlyContinue }

    Context 'The rule (Get-TPCAGrantMfaRequirement)' {

        It 'the mfa control, and a strength whose requirementsSatisfied is mfa, are required' {
            Rule (Grant -BuiltIn @('mfa')).Policy | Should -Be 'Required'
            Rule (Grant -StrengthId '00000000-0000-0000-0000-000000000002' -Requirement 'mfa').Policy | Should -Be 'Required'
        }
        It 'a strength whose requirementsSatisfied is none is not MFA' {
            Rule (Grant -StrengthId $script:Custom -Requirement 'none').Policy | Should -Be 'NotRequired'
        }
        It 'a strength whose requirementsSatisfied was not returned is not read, never required' {
            Rule (Grant -StrengthId $script:Custom).Policy | Should -Be 'NotRead'
        }
        It 'under OR, any non-MFA alternative means MFA is not required' {
            Rule (Grant -BuiltIn @('mfa', 'compliantDevice')).Policy | Should -Be 'NotRequired'
            Rule (Grant -BuiltIn @('compliantDevice') -StrengthId $script:Custom -Requirement 'mfa').Policy | Should -Be 'NotRequired'
            Rule (Grant -BuiltIn @('mfa') -Custom @('Duo')).Policy | Should -Be 'NotRequired'
            Rule (Grant -BuiltIn @('compliantDevice') -StrengthId $script:Custom).Policy | Should -Be 'NotRequired' -Because 'the device alternative already lets a sign-in through without MFA'
        }
        It 'under AND, one MFA control suffices, and an unread strength beside non-MFA controls is not read' {
            Rule (Grant -BuiltIn @('mfa', 'compliantDevice') -Op 'AND').Policy | Should -Be 'Required'
            Rule (Grant -BuiltIn @('compliantDevice') -StrengthId $script:Custom -Requirement 'mfa' -Op 'AND').Policy | Should -Be 'Required'
            Rule (Grant -BuiltIn @('compliantDevice') -StrengthId $script:Custom -Requirement 'none' -Op 'AND').Policy | Should -Be 'NotRequired'
            Rule (Grant -BuiltIn @('compliantDevice') -StrengthId $script:Custom -Op 'AND').Policy | Should -Be 'NotRead'
        }
        It 'a grant with no control, or no policy, is not required' {
            Rule (Grant).Policy | Should -Be 'NotRequired'
            Rule $null | Should -Be 'NotRequired'
        }
        It '-Offered says whether MFA is one of the ways to satisfy the grant' {
            Rule (Grant -BuiltIn @('mfa', 'compliantDevice')).Policy -Offered | Should -Be 'Required'
            Rule (Grant -BuiltIn @('compliantDevice') -StrengthId $script:Custom -Requirement 'none').Policy -Offered | Should -Be 'NotRequired'
            Rule (Grant -BuiltIn @('compliantDevice') -StrengthId $script:Custom).Policy -Offered | Should -Be 'NotRead'
        }
    }

    Context 'AAD-1.2 from the real collector (Graph v1.0 shapes with custom strengths)' {

        It 'a custom strength that does not grant the MFA claim (requirementsSatisfied none) is a Gap, never Satisfied' {
            $f = Aad12FromGraph @(GraphPolicy 'p-sf' 'Frontline sign-in for everyone' $script:SingleFactorStrength)
            $f.State | Should -Be 'Gap' -Because "the only all-users policy accepts a password or SMS sign-in alone (got: $($f.State): $($f.Detail))"
            $f.Detail | Should -Match 'No Conditional Access policy requires MFA'
        }
        It 'a custom strength whose requirementsSatisfied is mfa is Satisfied' {
            $f = Aad12FromGraph @(GraphPolicy 'p-mfa' 'Keys or Hello for everyone' $script:MfaCustomStrength)
            $f.State | Should -Be 'Satisfied' -Because "got: $($f.State): $($f.Detail)"
        }
    }

    Context 'AAD-1.2 judgment around the rule' {

        It 'a strength whose requirement was not returned is not assessed, never a Gap, and names the policy' {
            $f = Aad12Stored @(StoredPolicy 'strength-unread' (Grant -StrengthId $script:Custom).Policy.GrantControls)
            $f.State | Should -Be 'NotApplicable' -Because "got: $($f.State): $($f.Detail)"
            $f.Detail | Should -Match 'strength-unread'
            $f.Detail | Should -Match 'requirementsSatisfied'
        }
        It 'a non-MFA strength in report-only is not "MFA requested": the tenant is a Gap, not Partial' {
            $f = Aad12Stored @(StoredPolicy 'staged-sf' (Grant -StrengthId $script:Custom -Requirement 'none').Policy.GrantControls -State 'enabledForReportingButNotEnforced')
            $f.State | Should -Be 'Gap' -Because "got: $($f.State): $($f.Detail)"
        }
        It 'an MFA strength scoped to some apps is still MFA requested part-way (Partial)' {
            $f = Aad12Stored @(StoredPolicy 'scoped' (Grant -StrengthId $script:Custom -Requirement 'mfa').Policy.GrantControls -Apps @('00000003-0000-0ff1-ce00-000000000000'))
            $f.State | Should -Be 'Partial' -Because "got: $($f.State): $($f.Detail)"
        }
    }

    Context 'What If reads the same rule' {

        It 'a strength that does not grant the MFA claim does not require MFA; one that does, does' {
            $r = & $script:Mod {
                function script:Invoke-MgGraphRequest { param($Method, $Uri, $Body, $ContentType, $OutputType)
                    @{ value = @(
                        @{ id = 'sf'; displayName = 'Frontline'; state = 'enabled'; policyApplies = $true
                           grantControls = @{ operator = 'OR'; builtInControls = @(); authenticationStrength = @{ id = 'c0ffee00-0000-4000-8000-000000000441'; requirementsSatisfied = 'none'; policyType = 'custom' } } },
                        @{ id = 'mf'; displayName = 'Keys'; state = 'enabled'; policyApplies = $true
                           grantControls = @{ operator = 'OR'; builtInControls = @(); authenticationStrength = @{ id = 'c0ffee00-0000-4000-8000-000000000442'; requirementsSatisfied = 'mfa'; policyType = 'custom' } } }) }
                }
                try { @(Invoke-TPCAWhatIfEvaluation -UserId '11111111-1111-1111-1111-111111111111' -ApplicationId '00000002-0000-0ff1-ce00-000000000000' -ClientAppType browser) }
                finally { Remove-Item function:Invoke-MgGraphRequest -ErrorAction SilentlyContinue }
            }
            ($r | Where-Object Id -eq 'sf').RequiresMfa | Should -BeFalse
            ($r | Where-Object Id -eq 'mf').RequiresMfa | Should -BeTrue
        }
        It 'AAD-1.2 and What If keep no private copy of the rule' {
            $whatIf = Get-Content -LiteralPath (Join-Path $script:Root 'Lib/Invoke-TPCAWhatIf.ps1') -Raw
            $whatIf | Should -Match 'Get-TPCAGrantMfaRequirement'
            $whatIf | Should -Not -Match '\$mfaAlts' -Because 'the OR/AND reading lives in the rule, not in What If'
            $aad12 = Get-Content -LiteralPath (Join-Path $script:Root 'Evaluators/Test-TPControlAADMFA.ps1') -Raw
            $aad12 | Should -Match 'Get-TPCAGrantMfaRequirement'
            $aad12 | Should -Not -Match "-Any @\('mfa',\s*'authStrength'\)" -Because 'an authentication strength is MFA only when its requirementsSatisfied is mfa'
            $aad12 | Should -Not -Match 'GrantControls\.AuthStrengthId'
        }
    }
}
