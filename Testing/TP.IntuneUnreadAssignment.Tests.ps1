#Requires -Version 7.6
#
# TP.IntuneUnreadAssignment.Tests.ps1
# TenantPosture
#
# A policy whose assignments were not read (IsAssigned $null: the assignments
# were not returned, a target type was not returned, or a results file from
# before the field existed) was kept as assigned by Select-TPAssignedPolicies,
# so an Intune control could pass on a policy that governs nobody (#492).
# Invoke-TPAssignmentAwareEvaluation now runs each such evaluator with those
# policies counted as assigned and as unassigned: a verdict that differs is
# not assessed and names them; a verdict that is the same both ways stands.
# Drives the real collectors with raw Graph shapes.
#
# Data keys: Intune-DeviceCompliance, Intune-EndpointSecurity, Intune-AppProtection.
#

Describe 'Intune: a verdict never rests on an assignment that was not read (#492)' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
            param([string] $Uri, [string] $Method = 'GET', $Headers, $Body, [string] $OutputType = 'HashTable')
            foreach ($k in $script:Graph.Keys) { if ($Uri -match $k) { return @{ value = @($script:Graph[$k]) } } }
            return @{ value = @() }
        } }
        function script:Run { param([hashtable] $Graph)
            Clear-TPState
            & $script:Mod { param($g) $script:Graph = $g } $Graph
            Invoke-TPCollectIntuneDeviceCompliance | Out-Null
            Invoke-TPCollectIntuneEndpointSecurity | Out-Null
            Invoke-TPCollectIntuneAppProtection | Out-Null
        }
        function script:Verdicts { param([string] $Fn, [string] $Cid) & $Fn | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid }) }
        $script:Assigned = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } })
        $script:Iphone   = @(@{ id = 'ip1'; operatingSystem = 'iOS'; complianceState = 'compliant' })
        # An iOS compliance policy; -Unread leaves out the assignments, as Graph does when the
        # expand is not returned (the collector then records IsAssigned $null).
        function script:IosPolicy { param([string] $Name = 'iOS', [bool] $Passcode = $true, [switch] $Unread)
            $p = @{ '@odata.type' = '#microsoft.graph.iosCompliancePolicy'; id = $Name; displayName = $Name; passcodeRequired = $Passcode; osMinimumVersion = '17.0' }
            if (-not $Unread) { $p.assignments = $script:Assigned }
            $p }
        function script:Mam { param([string] $Name = 'iOS MAM', [switch] $Unread)
            $p = @{ '@odata.type' = '#microsoft.graph.iosManagedAppProtection'; id = $Name; displayName = $Name
                    deviceComplianceRequired = $true; minimumRequiredOsVersion = '17.0'; maximumPinRetries = 5
                    periodOfflineBeforeAccessCheck = 'PT720M'; periodOfflineBeforeWipeIsEnforced = 'P30D' }
            if (-not $Unread) { $p.isAssigned = $true }
            $p }
        function script:Setting { param([string] $DefinitionId, [string] $Value)
            @{ id = '0'; settingInstance = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                settingDefinitionId = $DefinitionId; choiceSettingValue = @{ value = $Value; children = @() } } } }
        function script:Laps { param([switch] $Unread)
            $p = @{ id = 'p3'; name = 'LAPS'; templateReference = @{ templateFamily = 'endpointSecurityAccountProtection'; templateDisplayName = 'Local admin password solution (Windows LAPS)' } }
            if (-not $Unread) { $p.assignments = $script:Assigned }
            Run @{ 'configurationPolicies\?' = @($p)
                   'configurationPolicies/p3/settings' = @(Setting 'device_vendor_msft_laps_policies_backupdirectory' 'device_vendor_msft_laps_policies_backupdirectory_1') }
        }
    }
    AfterAll { & $script:Mod { Remove-Item -Path 'function:script:Invoke-TPGraphRequest' -ErrorAction SilentlyContinue }; Clear-TPState }

    It 'the fixture is what it claims: assignments not returned is IsAssigned $null' {
        Run @{ 'deviceCompliancePolicies' = @(IosPolicy -Unread) }
        @((Get-TPRawData -Key 'Intune-DeviceCompliance').Data.CompliancePolicies)[0].IsAssigned | Should -BeNullOrEmpty
    }

    Context 'the only policy that meets the requirement has its assignment unread' {
        It 'INT-4.4 is not assessed and names the policy (was: Satisfied); assigned, it is Satisfied' {
            Run @{ 'deviceCompliancePolicies' = @(IosPolicy 'iOS passcode' -Unread); 'managedDevices' = $script:Iphone }
            $f = @(Verdicts 'Test-TPControlIntuneMobilePIN' 'INT-4.4')
            $f.Count     | Should -Be 1 -Because 'the second run replaces the first, never adds to it'
            $f[0].State  | Should -Be 'NotApplicable'
            $f[0].Detail | Should -Match 'assignments of 1 policy\(ies\) were not read \(iOS passcode\)'
            $f[0].Detail | Should -Match 'Counted as assigned it is Satisfied; counted as unassigned it is Gap'
            $f[0].CurrentValue | Should -Be 'Assignment not read: iOS passcode'
            @($f[0].FrameworkIds).Count | Should -BeGreaterThan 0 -Because 'the citations are kept'

            Run @{ 'deviceCompliancePolicies' = @(IosPolicy 'iOS passcode'); 'managedDevices' = $script:Iphone }
            (Verdicts 'Test-TPControlIntuneMobilePIN' 'INT-4.4')[0].State | Should -Be 'Satisfied'
        }
        It 'INT-4.1 (an endpoint security bucket) is not assessed (was: Satisfied); assigned, it is Satisfied' {
            Laps -Unread
            $f = @(Verdicts 'Test-TPControlIntuneWindowsLAPS' 'INT-4.1')
            $f.Count     | Should -Be 1
            $f[0].State  | Should -Be 'NotApplicable'
            $f[0].Detail | Should -Match 'were not read \(LAPS\)'
            Laps
            (Verdicts 'Test-TPControlIntuneWindowsLAPS' 'INT-4.1')[0].State | Should -Be 'Satisfied'
        }
        It 'INT-3.3 (app protection) is not assessed (was: Satisfied); assigned, it is Satisfied' {
            Run @{ 'managedAppPolicies' = @(Mam -Unread); 'managedDevices' = $script:Iphone }
            $f = @(Verdicts 'Test-TPControlIntuneConditionalLaunch' 'INT-3.3')
            $f.Count     | Should -Be 1
            $f[0].State  | Should -Be 'NotApplicable'
            $f[0].Detail | Should -Match 'were not read \(iOS MAM\)'
            Run @{ 'managedAppPolicies' = @(Mam); 'managedDevices' = $script:Iphone }
            (Verdicts 'Test-TPControlIntuneConditionalLaunch' 'INT-3.3')[0].State | Should -Be 'Satisfied'
        }
        It 'the multi-control evaluator writes one finding per control, and INT-1.4 is not assessed (was: Satisfied)' {
            Run @{ 'managedAppPolicies' = @(Mam -Unread) }
            & 'Test-TPControlIntune' | Out-Null
            foreach ($cid in @('INT-1.1', 'INT-1.2', 'INT-1.3', 'INT-1.4', 'INT-1.5')) {
                @(Get-TPFindings | Where-Object ControlId -eq $cid).Count | Should -BeLessOrEqual 1 -Because $cid
            }
            @(Get-TPFindings | Where-Object ControlId -eq 'INT-1.4')[0].State | Should -Be 'NotApplicable'
        }
    }

    Context 'a verdict that does not depend on the unread policy stands' {
        It 'an assigned policy that meets the requirement keeps INT-4.4 Satisfied beside an unread one' {
            Run @{ 'deviceCompliancePolicies' = @((IosPolicy 'iOS passcode'), (IosPolicy 'iOS old' -Unread)); 'managedDevices' = $script:Iphone }
            $f = @(Verdicts 'Test-TPControlIntuneMobilePIN' 'INT-4.4')
            $f.Count    | Should -Be 1
            $f[0].State | Should -Be 'Satisfied'
            $f[0].Detail | Should -Not -Match 'Not assessed'
        }
        It 'a Gap that holds either way stays a Gap' {
            Run @{ 'deviceCompliancePolicies' = @((IosPolicy 'iOS weak' -Passcode $false), (IosPolicy 'iOS old' -Passcode $false -Unread)); 'managedDevices' = $script:Iphone }
            $f = @(Verdicts 'Test-TPControlIntuneMobilePIN' 'INT-4.4')
            $f.Count    | Should -Be 1
            $f[0].State | Should -Be 'Gap'
        }
        It 'a results file from before IsAssigned existed is not credited' {
            Clear-TPState
            Set-TPRawData -Key 'Intune-DeviceCompliance' -Data @{ Success = $true; Data = @{
                SectionStatus = @{ CompliancePolicies = 'Collected'; ManagedDevices = 'Collected' }
                CompliancePolicies = @(@{ DisplayName = 'iOS'; Platform = '#microsoft.graph.iosCompliancePolicy'; PasscodeRequired = $true }) } }
            $f = @(Verdicts 'Test-TPControlIntuneMobilePIN' 'INT-4.4')
            $f.Count    | Should -Be 1
            $f[0].State | Should -Not -Be 'Satisfied'
        }
    }

    It 'every evaluator that selects policies, directly or through a helper, starts with the guard' {
        $file = Join-Path $script:RepoRoot 'Evaluators' 'Test-TPControlIntune.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
        $fns = @{}
        foreach ($d in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) { $fns[$d.Name] = $d }
        $calls = { param($d) @($d.Body.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ }) }
        # Functions that reach Select-TPAssignedPolicies, followed through this file's helpers.
        $reach = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        do {
            $grew = $false
            foreach ($n in $fns.Keys) {
                if ($reach.Contains($n) -or $n -in 'Select-TPAssignedPolicies', 'Invoke-TPAssignmentAwareEvaluation') { continue }
                if (@(& $calls $fns[$n] | Where-Object { $_ -eq 'Select-TPAssignedPolicies' -or $reach.Contains($_) }).Count) { [void]$reach.Add($n); $grew = $true }
            }
        } while ($grew)
        $evaluators = @((Get-Content (Join-Path $script:RepoRoot 'Config' 'controls.json') -Raw | ConvertFrom-Json).controls.EvaluatorFunction | Sort-Object -Unique)
        $guarded = @($reach | Where-Object { $_ -in $evaluators } | Sort-Object)
        $guarded.Count | Should -BeGreaterThan 0
        $missing = @($guarded | Where-Object {
            $first = @($fns[$_].Body.EndBlock.Statements)[0]
            -not ($first -and $first.Extent.Text -match '^if \(Invoke-TPAssignmentAwareEvaluation -Evaluator \$MyInvocation\.MyCommand\.Name\) \{ return \}')
        })
        $missing | Should -BeNullOrEmpty -Because "each evaluator that selects policies must start with the #492 guard: $($guarded -join ', ')"
    }

    It 'a direct call outside an evaluator keeps an unread policy, as before' {
        $kept = & $script:Mod { Select-TPAssignedPolicies @(@{ DisplayName = 'a'; IsAssigned = $true }, @{ DisplayName = 'b' }, @{ DisplayName = 'c'; IsAssigned = $false }) }
        @($kept | ForEach-Object { $_.DisplayName }) | Should -Be @('a', 'b')
    }
}
