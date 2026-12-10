#Requires -Version 7.0
#
# TP.IntuneWindowsHello.Tests.ps1
# Pins INT-4.2 (Windows Hello for Business Deployed) to the policies that set Use Windows
# Hello For Business and whom they reach, not to the tenant-wide enrollment policy alone.
# Drives the REAL collectors (Invoke-TPCollectIntuneDeviceCompliance and
# Invoke-TPCollectIntuneEndpointSecurity) with raw beta Graph shapes (Invoke-TPGraphRequest
# replaced in module scope: settingInstance, choiceSettingValue.value,
# each assignment target's '@odata.type'), then runs the real evaluator.
#
# Data keys: Intune-DeviceCompliance (WindowsHelloPolicies), Intune-EndpointSecurity
#            (WindowsHelloSettingPolicies, WindowsHelloPoliciesRead).
# Graph:     none (mocked); the collectors read beta deviceManagement/configurationPolicies,
#            /{id}/settings and deviceEnrollmentConfigurations.
#

Describe 'INT-4.2 judges the policies that set Use Windows Hello For Business' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
            param([string] $Uri, [string] $Method = 'GET', $Headers, $Body, [string] $OutputType = 'HashTable')
            $script:SeenUris += @($Uri)
            foreach ($k in $script:Fail.Keys) { if ($Uri -match $k) { throw $script:Fail[$k] } }
            foreach ($k in $script:Graph.Keys) {
                if ($Uri -match $k) {
                    $resp = @{ value = @($script:Graph[$k]) }
                    if ($script:NextLinkFor -and $Uri -match $script:NextLinkFor) { $resp['@odata.nextLink'] = $Uri }
                    return $resp
                }
            }
            return @{ value = @() }
        } }
        & $script:Mod { $script:SeenUris = @(); $script:Fail = @{}; $script:Graph = @{}; $script:NextLinkFor = '' }

        $script:Tid = '00000000-1111-2222-3333-444444444444'
        $script:Def = 'device_vendor_msft_passportforwork_{tenantid}_policies_usepassportforwork'
        $script:UserDef = 'user_vendor_msft_passportforwork_{tenantid}_policies_usepassportforwork'
        $script:Ap1 = '7e4c2b1a-0d3f-4a5b-9c8d-1e2f3a4b5c6d'
        $script:Ap2 = '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d'
        $script:Gen = '9f8e7d6c-5b4a-4c3d-9e2f-1a0b9c8d7e6f'

        # The tenant-wide Windows Hello for Business enrollment configuration as the v1.0 list returns it.
        $script:Enroll = { param([string] $State)
            @(@{ '@odata.type' = '#microsoft.graph.deviceEnrollmentWindowsHelloForBusinessConfiguration'; id = "$($script:Tid)_DefaultWindowsHelloForBusiness"
                 displayName = 'All users and all devices'; priority = 0; state = $State }) }
        # Assignment targets as beta configurationPolicies?$expand=assignments returns them.
        $script:Target = { param([string] $Type, [string] $FilterType = 'none', [string] $GroupId = '')
            $t = [ordered]@{ '@odata.type' = "#microsoft.graph.$Type"; deviceAndAppManagementAssignmentFilterId = $null; deviceAndAppManagementAssignmentFilterType = $FilterType }
            if ($FilterType -ne 'none') { $t.deviceAndAppManagementAssignmentFilterId = '5d6e7f80-1111-4222-8333-944455566677' }
            if ($GroupId) { $t.groupId = $GroupId }
            @{ id = [guid]::NewGuid().ToString(); source = 'direct'; target = $t } }
        $script:AllDevices = @(& $script:Target 'allDevicesAssignmentTarget')
        $script:AllUsers   = @(& $script:Target 'allLicensedUsersAssignmentTarget')
        $script:OneGroup   = @(& $script:Target 'groupAssignmentTarget' 'none' 'aaaaaaaa-1111-4222-8333-944455566677')
        # A configuration policy as the beta list returns it.
        $script:Policy = { param([string] $Id, [string] $Name, [string] $Family, [string] $Template, $Assignments, [string] $Platforms = 'windows10')
            $p = [ordered]@{ id = $Id; name = $Name; description = ''; platforms = $Platforms; createdDateTime = '2026-01-01T00:00:00Z'; lastModifiedDateTime = '2026-01-01T00:00:00Z'
                             templateReference = @{ templateId = ''; templateFamily = $Family; templateDisplayName = $Template; templateDisplayVersion = '' } }
            if ($null -ne $Assignments) { $p.assignments = @($Assignments) }
            $p }
        $script:AccountProtection = { param([string] $Id, $Assignments, [string] $Name = 'WHfB - Account protection')
            & $script:Policy $Id $Name 'endpointSecurityAccountProtection' 'Account Protection' $Assignments }
        # A choice setting as configurationPolicies/{id}/settings returns it.
        $script:Choice = { param([string] $DefinitionId, [string] $Value)
            @{ id = '0'; settingInstance = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                settingDefinitionId = $DefinitionId; settingInstanceTemplateReference = $null
                choiceSettingValue = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'; value = $Value; children = @() } } } }
        # The same setting nested in its {tenantid} group collection, as the settings catalog groups PassportForWork.
        $script:Grouped = { param([string] $Value)
            @{ id = '1'; settingInstance = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationGroupSettingCollectionInstance'
                settingDefinitionId = 'device_vendor_msft_passportforwork_{tenantid}'
                groupSettingCollectionValue = @(@{ children = @(
                    @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'; settingDefinitionId = $script:Def
                       choiceSettingValue = @{ value = $Value; children = @() } }) }) } } }
        $script:On  = { & $script:Choice $script:Def "$($script:Def)_true" }
        $script:Off = { & $script:Choice $script:Def "$($script:Def)_false" }

        function script:Run { param([hashtable] $Graph, [hashtable] $Fail = @{}, [string] $NextLinkFor = '')
            Clear-TPState
            & $script:Mod { param($g, $f, $n) $script:Graph = $g; $script:Fail = $f; $script:NextLinkFor = $n; $script:SeenUris = @() } $Graph $Fail $NextLinkFor
            Invoke-TPCollectIntuneDeviceCompliance | Out-Null
            Invoke-TPCollectIntuneEndpointSecurity | Out-Null
            Test-TPControlIntuneWindowsHello | Out-Null
            @(Get-TPFindings | Where-Object { $_.ControlId -eq 'INT-4.2' })[0]
        }
        function script:Seen { & $script:Mod { $script:SeenUris } }
    }
    AfterAll { & $script:Mod { Remove-Item -Path 'function:script:Invoke-TPGraphRequest' -ErrorAction SilentlyContinue }; Clear-TPState }

    It 'the tenant-wide enrollment policy Enabled, and no policy turns it off: Satisfied' {
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'enabled') }
        $f.State | Should -Be 'Satisfied'
        $f.Detail | Should -Match 'enabled in the tenant-wide Intune enrollment configuration'
        $f.CurrentValue | Should -Match 'Enrollment policy: Enabled'
    }

    It 'an Account protection policy assigned to all devices that turns it on: Satisfied, read from its settings' {
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'disabled')
                    'configurationPolicies\?' = @(& $script:AccountProtection $script:Ap1 $script:AllDevices)
                    "configurationPolicies/$($script:Ap1)/settings" = @(& $script:On) }
        $f.State | Should -Be 'Satisfied' -Because 'Microsoft''s documented pattern: the enrollment policy disabled, Windows Hello enabled through Account protection'
        $f.Detail | Should -Match 'Turned on by: WHfB - Account protection \(all devices\)'
        $f.Detail | Should -Match 'enrollment policy is Disabled'
        @(Seen | Where-Object { $_ -match "configurationPolicies/$($script:Ap1)/settings" }) | Should -Be @("https://graph.microsoft.com/beta/deviceManagement/configurationPolicies/$($script:Ap1)/settings") -Because 'one read, without $expand'
    }

    It 'stores per policy only the id, name, value, reason and whom it reaches (no settings payload, no group id)' {
        Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'notConfigured')
               'configurationPolicies\?' = @(& $script:AccountProtection $script:Ap1 $script:OneGroup)
               "configurationPolicies/$($script:Ap1)/settings" = @(& $script:On) } | Out-Null
        $raw = Get-TPRawData -Key 'Intune-EndpointSecurity'
        $raw.Data.SectionStatus.WindowsHelloSettingPolicies | Should -Be 'Collected'
        $raw.Data.WindowsHelloPoliciesRead | Should -Be 1
        $rows = @($raw.Data.WindowsHelloSettingPolicies)
        $rows.Count | Should -Be 1
        @($rows[0].Keys) | Should -Be @('Id', 'DisplayName', 'WhfbValue', 'UnreadReason', 'IsAssigned', 'Assignment')
        $rows[0].WhfbValue | Should -Be 'On'
        @($rows[0].Assignment.Keys) | Should -Be @('AllUsers', 'AllDevices', 'IncludedGroups', 'ExclusionGroups', 'OtherTargets')
        $rows[0].Assignment.IncludedGroups | Should -Be 1
        ($rows[0] | ConvertTo-Json -Depth 6) | Should -Not -Match 'aaaaaaaa-1111' -Because 'a group id is never stored'
    }

    It 'the same policy assigned to a group is Partial' {
        foreach ($state in 'disabled', 'notConfigured') {
            $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll $state)
                        'configurationPolicies\?' = @(& $script:AccountProtection $script:Ap1 $script:OneGroup)
                        "configurationPolicies/$($script:Ap1)/settings" = @(& $script:On) }
            $f.State | Should -Be 'Partial' -Because "enrollment $state"
            $f.Detail | Should -Match 'WHfB - Account protection \(1 group\(s\)\)'
            $f.Remediation | Should -Not -BeNullOrEmpty
        }
    }

    It 'all users with an exclusion group, or all devices through an assignment filter, is Partial' {
        $excl = @($script:AllUsers) + @(& $script:Target 'exclusionGroupAssignmentTarget' 'none' 'bbbbbbbb-1111-4222-8333-944455566677')
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'disabled')
                    'configurationPolicies\?' = @(& $script:AccountProtection $script:Ap1 $excl)
                    "configurationPolicies/$($script:Ap1)/settings" = @(& $script:On) }
        $f.State | Should -Be 'Partial'
        $f.Detail | Should -Match 'all users, excluding 1 group\(s\)'
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'disabled')
                    'configurationPolicies\?' = @(& $script:AccountProtection $script:Ap1 @(& $script:Target 'allDevicesAssignmentTarget' 'include'))
                    "configurationPolicies/$($script:Ap1)/settings" = @(& $script:On) }
        $f.State | Should -Be 'Partial'
        $f.Detail | Should -Match 'all devices through an assignment filter'
    }

    It 'a policy that turns it off for all users, with nothing turning it on: Gap, naming what is not read' {
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'notConfigured')
                    'configurationPolicies\?' = @(& $script:AccountProtection $script:Ap1 $script:AllUsers 'Block WHfB')
                    "configurationPolicies/$($script:Ap1)/settings" = @(& $script:Off) }
        $f.State | Should -Be 'Gap'
        $f.Detail | Should -Match 'Block WHfB \(all users\) sets Use Windows Hello For Business to false'
        $f.Detail | Should -Match 'Identity protection device configuration profile'
        $f.CurrentValue | Should -Match 'Turned off by: Block WHfB'
    }

    It 'enrollment Disabled and nothing turns it on, with every read surface read: not assessed, because the legacy surfaces are not read' {
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'disabled')
                    'configurationPolicies\?' = @((& $script:AccountProtection $script:Ap1 $script:AllDevices 'Credential Guard'),
                                                  (& $script:Policy $script:Gen 'Edge settings' 'none' '' $script:AllDevices))
                    "configurationPolicies/$($script:Ap1)/settings" = @(& $script:Choice 'device_vendor_msft_policy_config_deviceguard_lsacfgflags' 'device_vendor_msft_policy_config_deviceguard_lsacfgflags_1')
                    "configurationPolicies/$($script:Gen)/settings" = @(& $script:Choice 'device_vendor_msft_policy_config_microsoft_edge_smartscreenenabled' 'device_vendor_msft_policy_config_microsoft_edge_smartscreenenabled_1') }
        $f.State | Should -Be 'NotApplicable' -Because 'a legacy surface the tool does not read could turn it on'
        $f.Detail | Should -Match 'Disabled in the tenant-wide enrollment policy'
        $f.Detail | Should -Match 'settings of 2 assigned Windows'
        $f.Detail | Should -Match 'legacy endpoint-security intents are not read'
        $f.Detail | Should -Match 'not evidence that it is off'
        @($f.FrameworkIds).Count | Should -BeGreaterThan 0
    }

    It 'enrollment Not configured and nothing configured: not assessed, the Windows default applies' {
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'notConfigured') }
        $f.State | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'the Windows default applies'
        $f.Detail | Should -Match 'enabled by default on Microsoft Entra joined devices'
        $f.Detail | Should -Match 'which devices are Microsoft Entra joined is not read'
        $f.Detail | Should -Match 'Account protection'
    }

    It 'a settings read that failed is not assessed, and the exception names the status code, never the response body' {
        $ex = [System.Exception]::new('Response body: {"error":{"code":"Forbidden","message":"secret-detail"}}')
        $ex | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = [System.Net.HttpStatusCode]::Forbidden })
        $f = Run -Graph @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'disabled')
                           'configurationPolicies\?' = @((& $script:AccountProtection $script:Ap1 $script:AllDevices), (& $script:AccountProtection $script:Ap2 $script:AllDevices 'Other AP'))
                           "configurationPolicies/$($script:Ap2)/settings" = @(& $script:On) } `
                 -Fail @{ "configurationPolicies/$($script:Ap1)/settings" = $ex }
        $f.State | Should -Be 'NotApplicable' -Because 'the unread policy could turn it off for everyone'
        $f.Detail | Should -Match 'WHfB - Account protection \(all devices\), because its settings could not be read'
        $f.Detail | Should -Match 'Read so far: Turned on by: Other AP'
        $e = @(Get-TPExceptions | Where-Object { $_.Source -eq 'Intune-EndpointSecurity-WindowsHelloSettings' })
        $e.Count | Should -Be 1
        $e[0].Message | Should -Match 'HTTP 403'
        $e[0].Message | Should -Not -Match 'secret-detail|Response body'
        @(Seen | Where-Object { $_ -match "configurationPolicies/$($script:Ap1)/settings" }).Count | Should -Be 1 -Because 'the collector does not retry a 403 itself'
    }

    It 'a value that is neither true nor false is unread, never on or off' {
        foreach ($odd in @("$($script:Def)_2", 'enabled')) {
            $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'enabled')
                        'configurationPolicies\?' = @(& $script:AccountProtection $script:Ap1 $script:AllDevices)
                        "configurationPolicies/$($script:Ap1)/settings" = @(& $script:Choice $script:Def $odd) }
            $f.State | Should -Be 'NotApplicable' -Because "value $odd"
            $f.Detail | Should -Match 'neither true nor false'
        }
        # Device on and user off in one policy: user policy takes precedence, so it is not the policy's to state.
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'disabled')
                    'configurationPolicies\?' = @(& $script:AccountProtection $script:Ap1 $script:AllDevices)
                    "configurationPolicies/$($script:Ap1)/settings" = @((& $script:On), (& $script:Choice $script:UserDef "$($script:UserDef)_false")) }
        $f.State | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'device and user values differ'
    }

    It 'a general settings-catalog policy reuses the read the collector already makes, and the grouped form is read' {
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'disabled')
                    'configurationPolicies\?' = @(& $script:Policy $script:Gen 'Windows Hello (catalog)' 'none' '' $script:AllUsers)
                    "configurationPolicies/$($script:Gen)/settings" = @(& $script:Grouped "$($script:Def)_true") }
        $f.State | Should -Be 'Satisfied'
        @(Seen | Where-Object { $_ -match "configurationPolicies/$($script:Gen)/settings" }).Count | Should -Be 1
    }

    It 'reads settings only for policies that can carry it, and only after the id is checked to be a GUID' {
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'disabled')
                    'configurationPolicies\?' = @(
                        (& $script:AccountProtection 'not-a-guid' $script:AllDevices 'Odd id'),
                        (& $script:Policy $script:Ap2 'Mac account protection' 'endpointSecurityAccountProtection' 'Account Protection' $script:AllDevices 'macOS'),
                        (& $script:Policy '2b3c4d5e-6f70-4182-93a4-b5c6d7e8f901' 'Device control' 'endpointSecurityAttackSurfaceReduction' 'Device Control' $script:AllDevices),
                        (& $script:AccountProtection '3c4d5e6f-7081-4293-a4b5-c6d7e8f90a1b' @() 'Unassigned AP')) }
        $f.State | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'Odd id \(all devices\), because its id is not a GUID'
        @(Seen | Where-Object { $_ -match 'configurationPolicies/[^/?]+/settings' }) | Should -BeNullOrEmpty -Because 'a non-GUID id, a macOS policy, another family and an unassigned policy are never read'
    }

    It 'a policy turning it on for all devices and another turning it off for a group conflict: not assessed' {
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'disabled')
                    'configurationPolicies\?' = @((& $script:AccountProtection $script:Ap1 $script:AllDevices), (& $script:AccountProtection $script:Ap2 $script:OneGroup 'Pilot off'))
                    "configurationPolicies/$($script:Ap1)/settings" = @(& $script:On)
                    "configurationPolicies/$($script:Ap2)/settings" = @(& $script:Off) }
        $f.State | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'policies disagree'
    }

    It 'an all-devices assignment whose filter type was not returned is not taken as unfiltered' {
        $noFilter = @(@{ id = 'x'; target = @{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } })
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'disabled')
                    'configurationPolicies\?' = @(& $script:AccountProtection $script:Ap1 $noFilter)
                    "configurationPolicies/$($script:Ap1)/settings" = @(& $script:On) }
        $f.State | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'assignment filter not returned'
    }

    It 'a policy assigned only to exclusion groups reaches nobody and is not counted' {
        $f = Run @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'notConfigured')
                    'configurationPolicies\?' = @(& $script:AccountProtection $script:Ap1 @(& $script:Target 'exclusionGroupAssignmentTarget' 'none' 'cccccccc-1111-4222-8333-944455566677'))
                    "configurationPolicies/$($script:Ap1)/settings" = @(& $script:Off) }
        $f.State | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'the Windows default applies'
    }

    It 'a configuration policy list stopped at its page cap supports no verdict, even with a policy on for everyone' {
        $f = Run -Graph @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'disabled')
                           'configurationPolicies\?' = @(& $script:AccountProtection $script:Ap1 $script:AllDevices)
                           "configurationPolicies/$($script:Ap1)/settings" = @(& $script:On) } -NextLinkFor 'configurationPolicies\?'
        (Get-TPRawData -Key 'Intune-EndpointSecurity').Data.SectionStatus.WindowsHelloSettingPolicies | Should -Be 'Truncated'
        $f.State | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'page cap'
    }

    It 'a failed policy list, or a results file from before the read, is not assessed even with enrollment Enabled' {
        $f = Run -Graph @{ 'deviceEnrollmentConfigurations' = (& $script:Enroll 'enabled') } -Fail @{ 'configurationPolicies\?' = 'Request_Forbidden' }
        (Get-TPRawData -Key 'Intune-EndpointSecurity').Data.SectionStatus.WindowsHelloSettingPolicies | Should -Be 'Failed'
        $f.State | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'configuration policy list could not be read'
        Clear-TPState
        Set-TPRawData -Key 'Intune-DeviceCompliance' -Data @{ Success = $true; Data = @{ WindowsHelloPolicies = @(@{ State = 'enabled' }); SectionStatus = @{ WindowsHelloPolicies = 'Collected' } } }
        Set-TPRawData -Key 'Intune-EndpointSecurity' -Data @{ Success = $true; Data = @{ LAPSPolicies = @(); SectionStatus = @{ LAPSPolicies = 'Collected' } } }
        Test-TPControlIntuneWindowsHello | Out-Null
        $f = @(Get-TPFindings | Where-Object { $_.ControlId -eq 'INT-4.2' })[0]
        $f.State | Should -Be 'NotApplicable' -Because 'an older results file never read the targeted policies'
        $f.Detail | Should -Match 'results file from before that read'
        Clear-TPState
        Test-TPControlIntuneWindowsHello | Out-Null
        $f = @(Get-TPFindings | Where-Object { $_.ControlId -eq 'INT-4.2' })[0]
        $f.State | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'were not collected; not assessed'
    }

    It 'Format-TPGraphError gives the status code or the exception type, never the message' {
        $m = & $script:Mod {
            $plain = [System.InvalidOperationException]::new('body with a bearer token')
            $inner = [System.Exception]::new('outer', ([System.Exception]::new('inner body')))
            $inner.InnerException | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 429 })
            @((Format-TPGraphError -ErrorRecord $plain), (Format-TPGraphError -ErrorRecord $inner), (Format-TPGraphError -ErrorRecord $null))
        }
        $m | Should -Be @('no HTTP status (InvalidOperationException)', 'HTTP 429', 'no HTTP status')
    }
}
