#Requires -Version 7.6
#
# TP.MFAEnforcement.Tests.ps1
# TenantPosture
#
# AAD-1.2 "MFA Required for All Users" (Critical) made two false statements:
#  1. It read security defaults from AAD-Users.Data.SecurityDefaultsEnabled,
#     a key no collector writes (they are collected into
#     AAD-AuthPolicies.Data.SecurityDefaults.IsEnabled). A tenant enforcing
#     MFA through security defaults was scored on registration instead, and
#     the finding printed "Security Defaults: disabled" without reading it.
#  2. It only recognized the 'mfa' built-in grant, so a Conditional Access
#     policy requiring MFA through an AUTHENTICATION STRENGTH read as "no
#     enforcing CA policy" (Partial). It also accepted "MFA OR compliant
#     device", which does not require MFA.
#  3. With security defaults on it said "MFA enforced for all users" and passed
#     whatever the registration. Security Defaults prompts ordinary users only
#     when Microsoft decides it is necessary (only 16 administrator roles do
#     MFA at every sign-in), so it is Partial even with every user registered,
#     and an unregistered user is a Partial on either path.
#  4. With security defaults NOT READ and no CA policy On it scored the CA
#     path's Gap — treating an unread state as disabled. It is not assessed.

Describe 'AAD-1.2 MFA enforcement' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop

        function script:Bag([hashtable] $Data, [bool] $Success = $true) {
            [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $Success; Data = $Data }
        }
        # Two enabled members; $Registered of them MFA-registered.
        function script:Set-Users([int] $Registered) {
            $u = @(
                @{ UserPrincipalName = 'a@corp.example'; AccountEnabled = $true; UserType = 'Member' }
                @{ UserPrincipalName = 'b@corp.example'; AccountEnabled = $true; UserType = 'Member' }
            )
            $reg = @(0..1 | ForEach-Object { @{ UserPrincipalName = $u[$_].UserPrincipalName; IsMfaRegistered = ($_ -lt $Registered) } })
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $u; MFARegistration = @{ RegistrationDetails = $reg } })
        }
        function script:Set-SecDefaults($Enabled) {
            $d = @{}
            if ($null -ne $Enabled) { $d.SecurityDefaults = @{ IsEnabled = [bool]$Enabled } }
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Bag $d)
        }
        # The collector stores a strength's requirementsSatisfied beside its id
        # (the built-in Multifactor authentication strength returns 'mfa').
        function script:New-Ca([string[]] $BuiltIn = @(), [string] $StrengthId = '', [string] $Operator = 'OR', [string] $State = 'enabled', [string[]] $Apps = @('All'), [string] $StrengthRequirement = '') {
            @{ DisplayName = 'Require MFA'; State = $State
               Conditions = @{ Users = @{ IncludeUsers = @('All') }; Applications = @{ Include = $Apps } }
               GrantControls = @{ Operator = $Operator; BuiltInControls = $BuiltIn; AuthStrengthId = $StrengthId; AuthStrengthRequirementsSatisfied = $StrengthRequirement } }
        }
        function script:Get-Verdict {
            Test-TPControlAADMFA | Out-Null
            @(Get-TPFindings | Where-Object ControlId -eq 'AAD-1.2')[0]
        }
    }

    BeforeEach { Clear-TPState }

    # Security Defaults has had no registration grace period since July 29,
    # 2024: an unregistered user is asked to register at the next sign-in, so
    # whoever holds the password enrolls the second factor — the same exposure
    # the Conditional Access path scores Partial. This test used to pin
    # Satisfied here, which credited MFA the tenant's users had not set up.
    It 'security defaults ON with incomplete registration is Partial, as on the Conditional Access path' {
        Set-Users -Registered 1
        Set-SecDefaults $true
        $f = Get-Verdict
        $f.State  | Should -Be 'Partial'
        $f.Detail | Should -Match 'whoever holds their password'
        $f.Detail | Should -Match '^Security Defaults is enabled\.'
    }

    # Microsoft: only the 16 named administrator roles do MFA "every time
    # they sign in"; other users are prompted "whenever necessary. Microsoft
    # decides when". A Satisfied here credited IA-2(2) / MS.AAD.3.2v1 / PCI
    # 8.4 (MFA on access to non-privileged accounts), which Security Defaults
    # does not enforce: MFA at every sign-in for some accounts but not all.
    It 'security defaults ON with every user registered is Partial (every-sign-in MFA for the named admin roles only), never Satisfied' {
        Set-Users -Registered 2
        Set-SecDefaults $true
        $f = Get-Verdict
        $f.State        | Should -Be 'Partial'
        $f.Detail       | Should -Match 'not at every sign-in'
        $f.Detail       | Should -Match 'Only the 16 administrator roles'
        $f.Detail       | Should -Not -Match 'enforced for all users'
        $f.CurrentValue | Should -Match '100% registered'
        $f.RequiredValue | Should -Not -Match 'or Security Defaults' -Because 'Security Defaults does not meet the requirement by itself'
        $f.Remediation  | Should -Match 'turn off Security Defaults'
        $f.Remediation  | Should -Not -Match 'Or enable Security Defaults'
        (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:'
    }

    It 'security defaults ON with MFA registration not collected is not assessed, never Satisfied' {
        $u = @(@{ UserPrincipalName = 'a@corp.example'; AccountEnabled = $true; UserType = 'Member' })
        Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $u; MFARegistration = @{ RegistrationDetails = @() }; SectionStatus = @{ MFARegistration = 'Failed' } })
        Set-SecDefaults $true
        $f = Get-Verdict
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'not collected'
    }

    # Microsoft: no CA policy can be turned on while Security Defaults is
    # enabled. With the state unread and no policy On, it may be on (Partial)
    # or off (Gap); scoring the Gap treated "not read" as "disabled".
    It 'Security Defaults not read and no CA policy On is not assessed, never the Gap that assumes it is off' {
        Set-Users -Registered 2
        Set-SecDefaults $null
        Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @((New-Ca -BuiltIn @('mfa') -State 'enabledForReportingButNotEnforced')) })
        $f = Get-Verdict
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match '^Security Defaults state was not read\.'
        $f.Detail | Should -Not -Match 'Security Defaults: disabled'
        (@($f.FrameworkIds) -join ' ') | Should -Match 'NIST:'
    }

    It 'Security Defaults not read beside a CA policy that is On keeps the CA verdict (Security Defaults cannot be on), and never says "disabled"' {
        Set-Users -Registered 2
        Set-SecDefaults $null
        Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @((New-Ca -BuiltIn @('compliantDevice') -Operator 'AND')) })
        $f = Get-Verdict
        $f.State  | Should -Be 'Gap' -Because 'no policy requires MFA: not configured, not half credit'
        $f.Detail | Should -Match 'Security Defaults: not read'
        $f.Detail | Should -Not -Match 'Security Defaults: disabled'
    }

    It 'says disabled only when it was read as disabled' {
        Set-Users -Registered 2
        Set-SecDefaults $false
        Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @() })
        (Get-Verdict).Detail | Should -Match 'Security Defaults: disabled'
    }

    It 'an authentication-strength grant for All users / All apps counts as enforcing MFA' {
        Set-Users -Registered 2
        Set-SecDefaults $false
        Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @(New-Ca -StrengthId '00000000-0000-0000-0000-000000000002' -StrengthRequirement 'mfa') })
        (Get-Verdict).State | Should -Be 'Satisfied'
    }

    It '"MFA OR compliant device" does not require MFA' {
        Set-Users -Registered 2
        Set-SecDefaults $false
        Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @(New-Ca -BuiltIn @('mfa', 'compliantDevice') -Operator 'OR') })
        (Get-Verdict).State | Should -Be 'Partial'
    }

    It '"MFA AND compliant device" requires MFA' {
        Set-Users -Registered 2
        Set-SecDefaults $false
        Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @(New-Ca -BuiltIn @('mfa', 'compliantDevice') -Operator 'AND') })
        (Get-Verdict).State | Should -Be 'Satisfied'
    }

    It 'a policy scoped to some apps, or in report-only, is not universal enforcement' {
        Set-Users -Registered 2
        Set-SecDefaults $false
        Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @(
            (New-Ca -BuiltIn @('mfa') -Apps @('00000003-0000-0ff1-ce00-000000000000')),
            (New-Ca -BuiltIn @('mfa') -State 'enabledForReportingButNotEnforced')) })
        (Get-Verdict).State | Should -Be 'Partial'
    }

    It 'full registration with Conditional Access not collected is not assessed, not a Partial' {
        Set-Users -Registered 2
        Set-SecDefaults $false
        (Get-Verdict).State | Should -Be 'NotApplicable'
    }
}

# Issue #441. AAD-1.2 counted a Conditional Access grant naming ANY
# authentication strength as requiring MFA, while What If counted one only
# when its requirementsSatisfied is 'mfa': two definitions of "this grant
# requires MFA". Microsoft documents that a custom strength may or may not
# grant the MFA claim (authenticationStrengthPolicy, requirementsSatisfied:
# none or mfa) and that single-factor combinations (password, SMS sign-in,
# QR code) can be selected in a custom strength. One rule now decides it
# (Get-TPCAGrantMfaRequirement, Lib/Get-TPCAPolicyFacts.ps1): 'mfa', or an
# authentication strength whose requirementsSatisfied is 'mfa', with no
# non-MFA alternative under OR. A strength whose requirement was not
# returned is not read: never counted as MFA and never a Gap. The collector
# and What If tests stub Graph with v1.0 shapes.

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
            Set-RegisteredMembers
            Test-TPControlAADMFA 3>$null | Out-Null
            @(Get-TPFindings | Where-Object ControlId -eq 'AAD-1.2')[0]
        }
        function script:Set-RegisteredMembers([string[]] $Unregistered = @()) {
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Bag @{ SecurityDefaults = @{ IsEnabled = $false } })
            $u = @(@{ Id = 'u-1'; UserPrincipalName = 'adele@contoso.com'; AccountEnabled = $true; UserType = 'Member' },
                   @{ Id = 'u-2'; UserPrincipalName = 'alex@contoso.com'; AccountEnabled = $true; UserType = 'Member' })
            $reg = @($u | ForEach-Object { @{ UserPrincipalName = $_.UserPrincipalName; IsMfaRegistered = ($_.UserPrincipalName -notin $Unregistered) } })
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $u; MFARegistration = @{ RegistrationDetails = $reg }; SectionStatus = @{ MFARegistration = 'Collected' } })
        }
        # A stored policy for All users on All resources with the given grant.
        function script:StoredPolicy([string] $Name, [hashtable] $GrantControls, [string] $State = 'enabled', [string[]] $Apps = @('All')) {
            @{ Id = $Name; DisplayName = $Name; State = $State
               Conditions = @{ ClientAppTypes = @('all'); Users = @{ IncludeUsers = @('All'); ExcludeUsers = @(); IncludeGroups = @(); ExcludeGroups = @(); IncludeRoles = @(); ExcludeRoles = @() }
                               Applications = @{ Include = $Apps; Exclude = @(); UserActions = @() } }
               GrantControls = $GrantControls }
        }
        function script:Aad12Stored([object[]] $Policies, [string[]] $Unregistered = @()) {
            Clear-TPState
            Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @($Policies) })
            Set-RegisteredMembers -Unregistered $Unregistered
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
        It 'a missing operator over several controls is AND, the default Microsoft Learn documents; OR is read in any case' {
            Rule (Grant -BuiltIn @('mfa', 'compliantDevice') -Op '').Policy | Should -Be 'Required' -Because '"By default, Conditional Access requires all selected controls" (Conditional Access: Grant)'
            Rule (Grant -BuiltIn @('mfa', 'compliantDevice') -Op 'or').Policy | Should -Be 'NotRequired'
            & $script:Mod { (Get-TPCAGrantAlternatives -Policy @{ GrantControls = @{ Operator = ''; BuiltInControls = @('mfa', 'compliantDevice') } }).Operator } | Should -Be 'AND'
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
            $f.State | Should -Be 'NotApplicable' -Because "Satisfied is still possible: every member registered, the policy covers everyone (got: $($f.State): $($f.Detail))"
            $f.Detail | Should -Match "Not assessed: whether 'strength-unread' requires MFA"
            $f.Detail | Should -Match 'requirementsSatisfied'
            $f.Detail | Should -Match 'Authentication strengths' -Because 'the finding says where to check the strength'
            $f.Detail | Should -Not -Match 'Re-run the assessment'
        }
        It 'an unread strength with a member not registered cannot be Satisfied: the registration shortfall is reported (Gap), the policy named' {
            $f = Aad12Stored @(StoredPolicy 'strength-unread' (Grant -StrengthId $script:Custom).Policy.GrantControls) -Unregistered 'alex@contoso.com'
            $f.State | Should -Be 'Gap' -Because "either reading of the strength leaves alex unregistered, and nothing else asks for MFA (got: $($f.State): $($f.Detail))"
            $f.Detail | Should -Match 'Shortfall: 1 of 2 enabled member\(s\) have not registered'
            $f.Detail | Should -Match "Not assessed: whether 'strength-unread' requires MFA"
            $f.Detail | Should -Not -Match 'Verified: MFA is required' -Because 'the coverage hangs on the strength that was not read'
        }
        It 'the same, with MFA asked for part-way by another policy, is Partial' {
            $f = Aad12Stored @((StoredPolicy 'strength-unread' (Grant -StrengthId $script:Custom).Policy.GrantControls),
                               (StoredPolicy 'staged-mfa' (Grant -BuiltIn @('mfa')).Policy.GrantControls -State 'enabledForReportingButNotEnforced')) -Unregistered 'alex@contoso.com'
            $f.State | Should -Be 'Partial' -Because "read either way the tenant is part-way (got: $($f.State): $($f.Detail))"
            $f.Detail | Should -Match 'Verified: MFA is asked for part-way: staged-mfa \[report-only'
            $f.Detail | Should -Match "Not assessed: whether 'strength-unread' requires MFA"
        }
        It 'with nothing else asking for MFA, an unread strength decides only Partial or Gap: the Gap is reported and the policy named' {
            $f = Aad12Stored @(StoredPolicy 'staged-unread' (Grant -StrengthId $script:Custom).Policy.GrantControls -State 'enabledForReportingButNotEnforced')
            $f.State | Should -Be 'Gap' -Because "no policy requires MFA of all users whatever the strength requires (got: $($f.State): $($f.Detail))"
            $f.Detail | Should -Match 'Shortfall: No Conditional Access policy requires MFA for all users on all cloud apps'
            $f.Detail | Should -Match "Not assessed: whether 'staged-unread' asks for MFA"
        }
        It 'a non-MFA strength in report-only is not "MFA requested": the tenant is a Gap, not Partial' {
            $f = Aad12Stored @(StoredPolicy 'staged-sf' (Grant -StrengthId $script:Custom -Requirement 'none').Policy.GrantControls -State 'enabledForReportingButNotEnforced')
            $f.State | Should -Be 'Gap' -Because "got: $($f.State): $($f.Detail)"
        }
        It 'an MFA strength scoped to some apps leaves the rest without MFA (Gap), and is named with the reason' {
            $f = Aad12Stored @(StoredPolicy 'scoped' (Grant -StrengthId $script:Custom -Requirement 'mfa').Policy.GrantControls -Apps @('00000003-0000-0ff1-ce00-000000000000'))
            $f.State | Should -Be 'Gap' -Because "got: $($f.State): $($f.Detail)"
            $f.Detail | Should -Match 'Limited, so not counted: scoped \[applies to only some applications\]'
        }
    }

    Context 'Every "requires MFA" caller reads the rule (AAD-2.1, the CA view, AAD-1.3, PIM)' {

        BeforeAll {
            function script:StrengthGrant([string] $Requirement, [string[]] $Combos = @()) {
                $g = (Grant -StrengthId $script:Custom -Requirement $Requirement).Policy.GrantControls
                $g.AuthStrengthName = 'Frontline sign-in'; $g.AuthStrengthCombinations = $Combos; $g
            }
            function script:LegacyBlock {
                $p = StoredPolicy 'block-legacy' @{ Operator = 'OR'; BuiltInControls = @('block'); CustomControls = @(); TermsOfUse = @() }
                $p.Conditions.ClientAppTypes = @('exchangeActiveSync', 'other'); $p
            }
            function script:AdminPolicy([hashtable] $GrantControls) {
                $p = StoredPolicy 'admins' $GrantControls
                $p.Conditions.Users.IncludeUsers = @(); $p.Conditions.Users.IncludeRoles = @(& $script:Mod { @($script:TPCis5225AdminRoles.Keys) }); $p
            }
            function script:Judge([object[]] $Policies, [string] $Function, [string] $Id) {
                Clear-TPState
                Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @($Policies) })
                Set-RegisteredMembers
                & $script:Mod { param($fn) & $fn 3>$null | Out-Null } $Function
                @(Get-TPFindings | Where-Object ControlId -eq $Id)[0]
            }
            function script:ViewRow([object[]] $Policies, [string] $TemplateId) {
                Clear-TPState
                Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @($Policies) })
                Set-RegisteredMembers
                $v = & $script:Mod { Get-TPConditionalAccessView }
                @($v.Baseline | Where-Object { $_.Id -eq $TemplateId })[0]
            }
            function script:ContextMfa([hashtable] $GrantControls) {
                $p = StoredPolicy 'step-up' $GrantControls
                $p.Conditions.Applications = @{ Include = @(); Exclude = @(); UserActions = @(); AuthenticationContext = @('c1') }
                Clear-TPState
                Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @($p); SectionStatus = @{ PolicyCompleteness = 'Collected' } })
                & $script:Mod { Get-TPPIMAuthContextMfa -ClaimValue 'c1' }
            }
        }

        It 'AAD-2.1: a strength that does not grant the MFA claim covers neither MFA track' {
            $f = Judge @((LegacyBlock), (StoredPolicy 'everyone' (StrengthGrant 'none'))) 'Test-TPControlAADCA' 'AAD-2.1'
            $f.State | Should -Be 'Partial' -Because "only the legacy block is covered (got: $($f.State): $($f.Detail))"
            $f.Detail | Should -Match 'Missing track\(s\): mfa-all-users, mfa-admin-roles'
        }
        It 'AAD-2.1: tracks that hang on an unread strength are named, never credited; with one missing the Gap stands' {
            $f = Judge @(StoredPolicy 'everyone' (StrengthGrant '')) 'Test-TPControlAADCA' 'AAD-2.1'
            $f.State | Should -Be 'Gap' -Because "no track is established, and the legacy block is missing (got: $($f.State): $($f.Detail))"
            $f.Detail | Should -Match 'Missing track\(s\): block-legacy-auth\.'
            $f.Detail | Should -Match "Not assessed: whether mfa-all-users and mfa-admin-roles are covered, which hangs on whether 'everyone'"
        }
        It 'AAD-2.1: when the unread tracks could complete coverage, it is not assessed' {
            # An approved set this fixture enforces, so only the unread tracks are open
            # (TP.ComponentVerdicts.Tests.ps1 pins a known shortfall in the set).
            Mock -ModuleName TenantPosture Get-TPStandards { [ordered]@{ DmarcReportingAddresses = @(); CommonAttachmentFileTypes = @(); PriorityUsers = @(); RequiredConditionalAccessTemplates = @('block-legacy-auth') } }
            $f = Judge @((LegacyBlock), (StoredPolicy 'everyone' (StrengthGrant ''))) 'Test-TPControlAADCA' 'AAD-2.1'
            $f.State | Should -Be 'NotApplicable' -Because "got: $($f.State): $($f.Detail)"
            $f.Detail | Should -Match 'Verified: Coverage tracks satisfied: block-legacy-auth\.'
            $f.Detail | Should -Match 'requirementsSatisfied'
        }
        It 'the CA view: a non-MFA strength does not enforce "MFA for all users"; an unread one is NotRead, naming the policy' {
            (ViewRow @(StoredPolicy 'everyone' (StrengthGrant 'none')) 'mfa-all-users').Status | Should -Be 'Missing'
            $row = ViewRow @(StoredPolicy 'everyone' (StrengthGrant '')) 'mfa-all-users'
            $row.Status | Should -Be 'NotRead'
            $row.Note | Should -Match "^Whether 'everyone' \(authentication strength 'Frontline sign-in'\) requires MFA"
            (ViewRow @(StoredPolicy 'everyone' (StrengthGrant 'mfa')) 'mfa-all-users').Status | Should -Be 'Enforced'
        }
        It 'AAD-1.3: a single-factor strength for administrators is not "MFA that is not phishing-resistant" (Gap, not Partial)' {
            $f = Judge @(AdminPolicy (StrengthGrant 'none' @('password', 'sms'))) 'Test-TPControlAADPhishResistantMFA' 'AAD-1.3'
            $f.State | Should -Be 'Gap' -Because "password or SMS sign-in alone is not MFA (got: $($f.State): $($f.Detail))"
            $f = Judge @(AdminPolicy (StrengthGrant 'mfa' @('password,sms'))) 'Test-TPControlAADPhishResistantMFA' 'AAD-1.3'
            $f.State | Should -Be 'Partial' -Because 'an MFA strength that is not phishing-resistant is still the Partial'
        }
        It 'AAD-1.3: an administrator policy whose strength requirement was not returned is named in the Gap' {
            $f = Judge @(AdminPolicy (StrengthGrant '' @('password,sms'))) 'Test-TPControlAADPhishResistantMFA' 'AAD-1.3'
            $f.State | Should -Be 'Gap' -Because "got: $($f.State): $($f.Detail)"
            $f.Detail | Should -Match "Not assessed: whether 'admins' \(authentication strength 'Frontline sign-in'\) requires MFA"
        }
        It 'PIM authentication context (AAD-3.3): a non-MFA strength is no MFA, an unread one is not assessed' {
            (ContextMfa (StrengthGrant 'mfa')).State | Should -Be 'Mfa'
            (ContextMfa (StrengthGrant 'none')).State | Should -Be 'NoMfa'
            $r = ContextMfa (StrengthGrant '')
            $r.State | Should -Be 'Unknown'
            $r.Why | Should -Match "authentication context 'c1', whether 'step-up'"
        }
        It 'no caller keeps a private "MFA or any strength" reading for the MFA question' {
            foreach ($rel in @('Evaluators/Test-TPControlAADCA.ps1', 'Lib/Get-TPConditionalAccessView.ps1')) {
                Get-Content -LiteralPath (Join-Path $script:Root $rel) -Raw | Should -Not -Match "-Any @\('mfa',\s*'authStrength'\)" -Because "$rel asks whether MFA is required"
            }
            $aad = Get-Content -LiteralPath (Join-Path $script:Root 'Evaluators/Test-TPControl-AAD.ps1') -Raw
            $aad | Should -Not -Match "-Any @\('mfa',\s*'authStrength'\)\)" -Because 'AAD-1.3 and the PIM context check read the rule; AAD-1.4/1.5 ask whether the grant responds to risk'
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
        It 'What If reads a missing operator the way AAD-1.2 does (AND, the documented default)' {
            $r = & $script:Mod {
                function script:Invoke-MgGraphRequest { param($Method, $Uri, $Body, $ContentType, $OutputType)
                    @{ value = @(@{ id = 'no-op'; displayName = 'MFA and device'; state = 'enabled'; policyApplies = $true
                                    grantControls = @{ builtInControls = @('mfa', 'compliantDevice') } }) }
                }
                try { @(Invoke-TPCAWhatIfEvaluation -UserId '11111111-1111-1111-1111-111111111111' -ApplicationId '00000002-0000-0ff1-ce00-000000000000' -ClientAppType browser) }
                finally { Remove-Item function:Invoke-MgGraphRequest -ErrorAction SilentlyContinue }
            }
            ($r | Where-Object Id -eq 'no-op').RequiresMfa | Should -BeTrue -Because 'every selected control, MFA among them, is required when no operator is returned'
            $f = Aad12Stored @(StoredPolicy 'no-op' @{ Operator = ''; BuiltInControls = @('mfa', 'compliantDevice'); CustomControls = @(); TermsOfUse = @() })
            $f.State | Should -Be 'Satisfied' -Because "AAD-1.2 reads the same grant the same way (got: $($f.State): $($f.Detail))"
        }
        It 'AAD-1.2 and What If keep no private copy of the rule' {
            $whatIf = Get-Content -LiteralPath (Join-Path $script:Root 'Lib/Invoke-TPCAWhatIf.ps1') -Raw
            $whatIf | Should -Match 'Get-TPCAGrantMfaRequirement'
            $whatIf | Should -Not -Match '\$mfaAlts' -Because 'the OR/AND reading lives in the rule, not in What If'
            $whatIf | Should -Not -Match '\$op -eq ''AND''' -Because 'a missing operator is read by Get-TPCAGrantOperator, not by What If'
            $aad12 = Get-Content -LiteralPath (Join-Path $script:Root 'Evaluators/Test-TPControlAADMFA.ps1') -Raw
            $aad12 | Should -Match 'Get-TPCAGrantMfaRequirement'
            $aad12 | Should -Not -Match "-Any @\('mfa',\s*'authStrength'\)" -Because 'an authentication strength is MFA only when its requirementsSatisfied is mfa'
            $aad12 | Should -Not -Match 'GrantControls\.AuthStrengthId'
        }
    }
}
