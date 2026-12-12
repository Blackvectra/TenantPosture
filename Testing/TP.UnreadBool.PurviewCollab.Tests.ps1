#Requires -Version 7.0
#
# TP.UnreadBool.PurviewCollab.Tests.ps1
# TenantPosture
#
# Pins the boolean reads of the Purview collector and the Purview, SharePoint,
# Teams and collaboration evaluators to three answers: True, False and not read.
# A [bool] cast with a $false default turned an unreturned switch into "off" and
# the string 'False' into "on"; each case below names the old verdict.
#   1. Purview collector: audit switches, DLP rule Disabled / BlockAccess, alert
#      policy Disabled, retention label IsRecordLabel / Regulatory store $null when
#      not returned and read 'False' as $false (real collector, cmdlet stand-ins).
#   2. Their consumers: PVW-1.1, PVW-2.1, PVW-3.4, PVW-4.4, EXO-3.3, EXO-3.4,
#      DEF-3.4, DEF-4.2, DEF-4.3, DEF-4.5, PPL-3.2, TMS-3.4, Get-TPDlpRuleStates.
#   3. PVW-4.1: a licensed member whose AccountEnabled was not read.
#   4. SharePoint SPO-1.4, SPO-2.6, SPO-2.7, SPO-3.2, SPO-3.4: a switch that is
#      neither True nor False is not assessed; the string 'False' is False.
#   5. TMS-4.4 live events and TMS-5.6 report submission policy.
#
# Data keys: Purview, AAD-Inventory, AAD-Users, SharePoint, Teams,
# Defender-Policies, M365Copilot. Collector cases feed raw cmdlet shapes with the
# property OMITTED, never set to $null.

Describe 'Unread booleans in the Purview and collaboration controls are unknown' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:RealExoCmd = & $script:Mod { ${function:Get-TPExoCommand} }
        # Get-TPExoCommand hands out the stand-in for a cmdlet with the session asked for, so the
        # audit read is from Exchange Online and the S&C sections from Security & Compliance.
        & $script:Mod {
            Set-Item -Path 'function:script:Get-TPExoCommand' -Value {
                param([string] $Name, [string] $Session = 'ExchangeOnline')
                $sb = $script:UB_Cmds[$Name]
                if (-not $sb) { return [pscustomobject]@{ Command = $null; Source = 'Unknown' } }
                [pscustomobject]@{ Command = $sb; Source = $Session }
            }
        }
        $script:Gc = @('Get-DlpCompliancePolicy', 'Get-DlpComplianceRule', 'Get-ProtectionAlert')
        # Runs the real Purview collector. Audit and S&C cmdlets resolve through the
        # table; the DLP and alert cmdlets (found with Get-Command) are module functions.
        function script:Collect([hashtable] $Cmds = @{}, [hashtable] $Gc = @{}) {
            & $script:Mod { param($c, $g, $names)
                Clear-TPState; $script:UB_Cmds = $c
                # One body for every stand-in: it answers with the entry named after the command it runs as.
                $stub = { [CmdletBinding()] param() $script:UB_Gc[$MyInvocation.MyCommand.Name] }
                foreach ($n in $names) {
                    if ($g.ContainsKey($n)) { Set-Item -Path "function:script:$n" -Value $stub }
                    else { Remove-Item -Path "function:script:$n" -ErrorAction SilentlyContinue }
                }
                $script:UB_Gc = $g
            } $Cmds $Gc $script:Gc
            Invoke-TPCollectPurview 3>$null | Out-Null
            Get-TPRawData -Key 'Purview'
        }
        function script:Raw([hashtable] $Data) { [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-11-30T00:00:00Z'; Success = $true; Data = $Data } }
        function script:Verdict([string] $Fn, [string] $Cid) { & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0] }
    }
    AfterAll {
        & $script:Mod { param($f, $names)
            Set-Item -Path 'function:script:Get-TPExoCommand' -Value $f
            foreach ($n in $names) { Remove-Item -Path "function:script:$n" -ErrorAction SilentlyContinue }
        } $script:RealExoCmd $script:Gc
        Clear-TPState
    }
    BeforeEach { Clear-TPState }

    Context '1. The Purview collector stores True, False or not read' {
        It 'audit switches not returned are $null, and PVW-1.1 / PVW-2.1 are not assessed (was: Gap, "ingestion disabled", from the Exchange Online session)' {
            $r = Collect @{ 'Get-AdminAuditLogConfig' = { [pscustomobject]@{ AdminAuditLogAgeLimit = '90.00:00:00' } } }
            $r.Data.SectionStatus.AuditConfig | Should -Be 'Collected'
            $r.Data.AuditConfig.Source | Should -Be 'ExchangeOnline'
            $r.Data.AuditConfig.UnifiedAuditLogIngestionEnabled | Should -BeNullOrEmpty
            $r.Data.AuditConfig.AdminAuditLogEnabled | Should -BeNullOrEmpty
            $r.Data.UnifiedAuditEnabled | Should -BeNullOrEmpty
            (Verdict 'Test-TPControlPurview' 'PVW-1.1').State | Should -Be 'NotApplicable'
            (Verdict 'Test-TPControlPurviewAuditSearch' 'PVW-2.1').State | Should -Be 'NotApplicable'
        }
        It "the string 'False' from the Exchange Online session is False: PVW-1.1 is a Gap (was: Satisfied, [bool]'False' is `$true)" {
            $r = Collect @{ 'Get-AdminAuditLogConfig' = { [pscustomobject]@{ UnifiedAuditLogIngestionEnabled = 'False'; AdminAuditLogEnabled = 'True' } } }
            $r.Data.AuditConfig.UnifiedAuditLogIngestionEnabled | Should -BeFalse
            $r.Data.AuditConfig.UnifiedAuditLogIngestionEnabled | Should -BeOfType [bool]
            $r.Data.AuditConfig.AdminAuditLogEnabled | Should -BeTrue
            (Verdict 'Test-TPControlPurview' 'PVW-1.1').State | Should -Be 'Gap'
        }
        It 'no audit command leaves UnifiedAuditEnabled $null, not $false' {
            $r = Collect @{}
            $r.Data.SectionStatus.AuditConfig | Should -Be 'NotRun'
            $r.Data.Contains('UnifiedAuditEnabled') | Should -BeTrue
            $r.Data.UnifiedAuditEnabled | Should -BeNullOrEmpty
        }
        It "DLP rule Disabled not returned is `$null and BlockAccess 'False' is False" {
            $r = Collect -Gc @{
                'Get-DlpCompliancePolicy' = @([pscustomobject]@{ Name = 'Financial'; Mode = 'Enable'; Workload = 'Exchange' })
                'Get-DlpComplianceRule'   = @([pscustomobject]@{ Name = 'Cards'; ParentPolicyName = 'Financial'; BlockAccess = 'False'
                                               ContentContainsSensitiveInformation = @(@{ Name = 'Credit Card Number'; MinCount = 1 }) })
            }
            $rule = @($r.Data.DLPRules)[0]
            $rule.Contains('Disabled') | Should -BeTrue
            $rule.Disabled | Should -BeNullOrEmpty
            $rule.BlockAccess | Should -BeFalse
            $rule.BlockAccess | Should -BeOfType [bool]
        }
        It 'alert policy Disabled not returned is $null; the string False is False' {
            $r = Collect -Gc @{ 'Get-ProtectionAlert' = @(
                [pscustomobject]@{ Name = 'Creation of forwarding/redirect rule'; Severity = 'Medium'; NotifyUser = @('soc@contoso.com') },
                [pscustomobject]@{ Name = 'Elevation of Exchange admin privilege'; Severity = 'High'; Disabled = 'False'; NotifyUser = @('soc@contoso.com') }) }
            $a = @($r.Data.ProtectionAlerts)
            $a[0].Contains('Disabled') | Should -BeTrue
            $a[0].Disabled | Should -BeNullOrEmpty
            $a[1].Disabled | Should -BeFalse
            $a[1].Disabled | Should -BeOfType [bool]
        }
        It "retention label IsRecordLabel / Regulatory not returned are `$null; 'False' is False" {
            $r = Collect @{ 'Get-ComplianceTag' = { @([pscustomobject]@{ Name = 'Keep 7y' }, [pscustomobject]@{ Name = 'Contract'; IsRecordLabel = 'False'; Regulatory = 'False' }) } }
            $r.Data.SectionStatus.RetentionLabels | Should -Be 'Collected'
            $l = @($r.Data.RetentionLabels)
            $l[0].IsRecordLabel | Should -BeNullOrEmpty
            $l[0].Regulatory | Should -BeNullOrEmpty
            $l[1].IsRecordLabel | Should -BeFalse
            $l[1].Regulatory | Should -BeFalse
            $l[1].Regulatory | Should -BeOfType [bool]
        }
    }

    Context '2. Consumers of the Purview fields' {
        It 'PVW-4.4: labels whose IsRecordLabel was not returned are not assessed, naming them (was: Gap "no records management labels")' {
            Collect @{ 'Get-ComplianceTag' = { @([pscustomobject]@{ Name = 'Keep 7y' }) } } | Out-Null
            $f = Verdict 'Test-TPControlPurviewRecordsManagement' 'PVW-4.4'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'IsRecordLabel not read: Keep 7y'
        }
        It "PVW-4.4: a label whose IsRecordLabel is the string 'False' is not a record label: Gap (was: Satisfied)" {
            Collect @{ 'Get-ComplianceTag' = { @([pscustomobject]@{ Name = 'Contract'; IsRecordLabel = 'False' }) } } | Out-Null
            (Verdict 'Test-TPControlPurviewRecordsManagement' 'PVW-4.4').State | Should -Be 'Gap'
        }
        It 'PVW-4.4: a record label read as True still passes beside an unread one' {
            Collect @{ 'Get-ComplianceTag' = { @([pscustomobject]@{ Name = 'Contract'; IsRecordLabel = $true }, [pscustomobject]@{ Name = 'Keep 7y' }) } } | Out-Null
            (Verdict 'Test-TPControlPurviewRecordsManagement' 'PVW-4.4').State | Should -Be 'Satisfied'
        }
        It 'Get-TPDlpRuleStates: Disabled not read is Unknown in an enforcing policy, TestMode in a test-mode one; the string False is enabled' {
            $pol = @(@{ Name = 'On'; Mode = 'Enable' }, @{ Name = 'Sim'; Mode = 'TestWithNotifications' })
            $s = @(& $script:Mod { param($p) Get-TPDlpRuleStates -Policies $p -Rules @(
                    @{ Name = 'a'; ParentPolicyName = 'On' },
                    @{ Name = 'b'; ParentPolicyName = 'Sim' },
                    @{ Name = 'c'; ParentPolicyName = 'On'; Disabled = 'False'; BlockAccess = 'False' },
                    @{ Name = 'd'; ParentPolicyName = 'On'; Disabled = 'True' }) } $pol)
            ($s | Where-Object Rule -eq 'a').State | Should -Be 'Unknown'
            ($s | Where-Object Rule -eq 'b').State | Should -Be 'TestMode'
            ($s | Where-Object Rule -eq 'c').State | Should -Be 'Enforcing' -Because "[bool]'False' read the rule as disabled"
            ($s | Where-Object Rule -eq 'c').Blocks | Should -BeFalse -Because "[bool]'False' read the rule as blocking"
            ($s | Where-Object Rule -eq 'd').State | Should -Be 'Disabled'
        }
        It 'EndpointDlpRestrictions: read as Setting/Value entries; absent is not read ($null), returned null or empty is no restriction' {
            $raw = Collect -Gc @{
                'Get-DlpCompliancePolicy' = @([pscustomobject]@{ Name = 'Endpoint'; Mode = 'Enable'; Workload = 'EndpointDevices' })
                'Get-DlpComplianceRule'   = @(
                    [pscustomobject]@{ Name = 'hash'; ParentPolicyName = 'Endpoint'; Disabled = 'False'; BlockAccess = 'True'
                                       EndpointDlpRestrictions = @(@{ Setting = 'Print'; Value = 'Audit' }, @{ Setting = 'RemovableMedia'; Value = 'Block' }) },
                    [pscustomobject]@{ Name = 'obj'; ParentPolicyName = 'Endpoint'; Disabled = 'False'
                                       EndpointDlpRestrictions = @([pscustomobject]@{ Setting = 'CopyPaste'; Value = 'Warn' }) },
                    [pscustomobject]@{ Name = 'text'; ParentPolicyName = 'Endpoint'; Disabled = 'False'
                                       EndpointDlpRestrictions = @('@{Setting=Print; Value=Audit}') },
                    [pscustomobject]@{ Name = 'null'; ParentPolicyName = 'Endpoint'; Disabled = 'False'; EndpointDlpRestrictions = $null },
                    [pscustomobject]@{ Name = 'absent'; ParentPolicyName = 'Endpoint'; Disabled = 'False' })
            }
            $rules = @($raw.Data.DLPRules)
            $by = { param($n) @($rules | Where-Object { $_.Name -eq $n })[0] }
            $h = (& $by 'hash').EndpointDlpRestrictions
            @($h).Count | Should -Be 2
            $h[1]['Setting'] | Should -Be 'RemovableMedia'; $h[1]['Value'] | Should -Be 'Block'
            (& $by 'obj').EndpointDlpRestrictions[0]['Value'] | Should -Be 'Warn'
            (& $by 'text').EndpointDlpRestrictions[0]['Setting'] | Should -Be 'Print'
            (& $by 'text').EndpointDlpRestrictions[0]['Value'] | Should -Be 'Audit'
            @((& $by 'null').EndpointDlpRestrictions).Count | Should -Be 0
            $null -eq (& $by 'null').EndpointDlpRestrictions | Should -BeFalse -Because 'a returned property is read, even when empty'
            $null -eq (& $by 'absent').EndpointDlpRestrictions | Should -BeTrue -Because 'a property not returned is not read, never "no restriction"'
            $s = @(& $script:Mod { param($p, $r) Get-TPDlpRuleStates -Policies $p -Rules $r } @($raw.Data.DLPPolicies) $rules)
            $act = { param($n) @($s | Where-Object Rule -eq $n)[0].EndpointAction }
            & $act 'hash'   | Should -Be 'Block'
            & $act 'obj'    | Should -Be 'Warn'
            & $act 'text'   | Should -Be 'Audit'
            & $act 'null'   | Should -Be 'None'
            & $act 'absent' | Should -BeNullOrEmpty
            @($s | Where-Object Rule -eq 'hash')[0].Blocks | Should -BeTrue -Because 'BlockAccess is still read for the other DLP controls'
            # A -FromResults republish reads the rules back from JSON: the same actions, empty stays empty.
            $back = @($rules | ConvertTo-Json -Depth 6 | ConvertFrom-Json)
            $s2 = @(& $script:Mod { param($p, $r) Get-TPDlpRuleStates -Policies $p -Rules $r } @($raw.Data.DLPPolicies) $back)
            foreach ($n in 'hash', 'obj', 'text', 'null', 'absent') { @($s2 | Where-Object Rule -eq $n)[0].EndpointAction | Should -Be (& $act $n) -Because "$n after a JSON round trip" }
        }
        It 'PVW-3.4 and DEF-4.2: the only rule matching a type did not return Disabled: not assessed, naming it (was: Satisfied)' {
            Collect -Gc @{
                'Get-DlpCompliancePolicy' = @([pscustomobject]@{ Name = 'Financial'; Mode = 'Enable'; Workload = 'Exchange' })
                'Get-DlpComplianceRule'   = @([pscustomobject]@{ Name = 'Cards'; ParentPolicyName = 'Financial'; ContentContainsSensitiveInformation = @(@{ Name = 'Credit Card Number'; MinCount = 1 }) })
            } | Out-Null
            $f = Verdict 'Test-TPControlPurviewSensitiveInfoTypes' 'PVW-3.4'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Disabled'
            $d = Verdict 'Test-TPControlDefenderDLPSITs' 'DEF-4.2'
            $d.State  | Should -Be 'NotApplicable'
            $d.Detail | Should -Match 'Disabled'
        }
        It "PVW-3.4: a rule whose Disabled is the string 'False' is enabled: Satisfied (was: Gap, read as disabled)" {
            Collect -Gc @{
                'Get-DlpCompliancePolicy' = @([pscustomobject]@{ Name = 'Financial'; Mode = 'Enable'; Workload = 'Exchange' })
                'Get-DlpComplianceRule'   = @([pscustomobject]@{ Name = 'Cards'; ParentPolicyName = 'Financial'; Disabled = 'False'; ContentContainsSensitiveInformation = @(@{ Name = 'Credit Card Number'; MinCount = 1 }) })
            } | Out-Null
            (Verdict 'Test-TPControlPurviewSensitiveInfoTypes' 'PVW-3.4').State | Should -Be 'Satisfied'
        }
        It 'DEF-4.5: an enforcing Endpoint DLP policy whose rule did not return Disabled is not assessed (was: Satisfied)' {
            Set-TPRawData -Key 'Purview' -Data (Raw @{ SectionStatus = @{ DLPPolicies = 'Collected'; DLPRules = 'Collected' }
                DLPPolicies = @(@{ Name = 'Devices'; Mode = 'Enable'; Enabled = $true; Workloads = @('EndpointDevices') })
                DLPRules    = @(@{ Name = 'r'; ParentPolicyName = 'Devices'; SensitiveInfoTypes = @('U.S. Social Security Number (SSN)') }) })
            $f = Verdict 'Test-TPControlDefenderEndpointDLP' 'DEF-4.5'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'did not return their enabled state \(Disabled\): r \[Devices\]'
        }
        It 'TMS-3.4: an enabled Teams DLP policy whose only rule did not return Disabled is not assessed (was: Satisfied)' {
            Set-TPRawData -Key 'Purview' -Data (Raw @{ SectionStatus = @{ DLPPolicies = 'Collected'; DLPRules = 'Collected' }
                DLPPolicies = @(@{ Name = 'Teams PII'; Mode = 'Enable'; Enabled = $true; Workloads = @('Teams') })
                DLPRules    = @(@{ Name = 'R1'; ParentPolicyName = 'Teams PII' }) })
            $f = Verdict 'Test-TPControlTeamsChatCopy' 'TMS-3.4'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'R1 \[Teams PII\]'
        }
        It 'PPL-3.2: an enforcing Copilot DLP policy whose rule did not return Disabled is not assessed, naming the rule state (was: Satisfied)' {
            Set-TPRawData -Key 'Purview' -Data (Raw @{ SectionStatus = @{ DLPPolicies = 'Collected'; DLPRules = 'Collected' }
                DLPPolicies = @(@{ Name = 'Copilot SIT'; Mode = 'Enable'; Enabled = $true; Workloads = @('Applications'); PlanesRead = $true; EnforcementPlanes = @('CopilotExperiences') })
                DLPRules    = @(@{ Name = 'r1'; ParentPolicyName = 'Copilot SIT' }) })
            Set-TPRawData -Key 'M365Copilot' -Data ([ordered]@{ Success = $true; Data = @{ CopilotLicensedUserCount = 5 } })
            $f = Verdict 'Test-TPControlAICopilotDLP' 'PPL-3.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'enabled state \(Disabled\) of their rules'
        }

        Context 'alert policies whose Disabled was not read' {
            BeforeAll {
                # The four controls that read Purview.ProtectionAlerts, each with a policy its
                # pattern matches, a recipient and High severity.
                # Off: the existing verdict when the only matching policy is read as turned off.
                $script:AlertCases = @(
                    @{ Fn = 'Test-TPControlEXOAlertForwarding';        Cid = 'EXO-3.3'; Name = 'Creation of forwarding/redirect rule'; Off = 'Gap' },
                    @{ Fn = 'Test-TPControlEXOAlertVolume';            Cid = 'EXO-3.4'; Name = 'Unusual increase in email reported as phish'; Off = 'Gap' },
                    @{ Fn = 'Test-TPControlDefenderRiskyAppAlerts';    Cid = 'DEF-4.3'; Name = 'Unusual OAuth consent grant'; Off = 'Gap' },
                    @{ Fn = 'Test-TPControlDefenderAlertNotification'; Cid = 'DEF-3.4'; Name = 'Malware campaign detected'; Off = 'Partial' })
                # The recipient is the configured monitoring address, so a policy read as enabled passes.
                function script:Alerts([object[]] $Policies) {
                    Set-TPRawData -Key 'Purview' -Data (Raw @{ SectionStatus = @{ ProtectionAlerts = 'Collected' }; ProtectionAlerts = @($Policies) })
                    Set-TPRawData -Key 'Config-MonitoringAddresses' -Data (Raw @{ Addresses = @('soc@contoso.com') })
                }
                function script:Alert([string] $Name, $Disabled) {
                    $o = [ordered]@{ Name = $Name; Severity = 'High'; NotifyUser = @('soc@contoso.com'); ThreatType = ''; Operation = @() }
                    # Omitted unless passed: the shape a module that does not return it gives.
                    if ($PSBoundParameters.ContainsKey('Disabled')) { $o.Disabled = $Disabled }
                    [pscustomobject]$o
                }
            }
            It 'a matching policy with Disabled not read is not assessed, naming it (was: Satisfied, read as enabled)' {
                foreach ($c in $script:AlertCases) {
                    Clear-TPState
                    Alerts @((Alert $c.Name))
                    $f = Verdict $c.Fn $c.Cid
                    $f.State  | Should -Be 'NotApplicable' -Because "$($c.Cid): an unread state is not coverage"
                    $f.Detail | Should -Match ([regex]::Escape($c.Name)) -Because "$($c.Cid) names the policy"
                }
            }
            It "the same policy with Disabled `$false still counts; Disabled `$true is still not coverage" {
                foreach ($c in $script:AlertCases) {
                    Clear-TPState; Alerts @((Alert $c.Name $false))
                    (Verdict $c.Fn $c.Cid).State | Should -Be 'Satisfied' -Because $c.Cid
                    Clear-TPState; Alerts @((Alert $c.Name $true))
                    (Verdict $c.Fn $c.Cid).State | Should -Be $c.Off -Because "$($c.Cid): a policy read as turned off is no coverage"
                }
            }
            It 'DEF-3.4: an enabled High policy that passes beside a High policy whose state was not read is not assessed (was: Satisfied)' {
                Alerts @((Alert 'Malware campaign detected' $false), (Alert 'Elevation of Exchange admin privilege'))
                $f = Verdict 'Test-TPControlDefenderAlertNotification' 'DEF-3.4'
                $f.State  | Should -Be 'NotApplicable'
                $f.Detail | Should -Match 'Elevation of Exchange admin privilege'
            }
            It 'EXO-3.3 reads the real collector: Disabled omitted is not assessed; the string False is enabled (was: Satisfied; then Gap)' {
                Collect -Gc @{ 'Get-ProtectionAlert' = @([pscustomobject]@{ Name = 'Creation of forwarding/redirect rule'; Severity = 'Medium'; NotifyUser = @('soc@contoso.com') }) } | Out-Null
                (Verdict 'Test-TPControlEXOAlertForwarding' 'EXO-3.3').State | Should -Be 'NotApplicable'
                Collect -Gc @{ 'Get-ProtectionAlert' = @([pscustomobject]@{ Name = 'Creation of forwarding/redirect rule'; Severity = 'Medium'; Disabled = 'False'; NotifyUser = @('soc@contoso.com') }) } | Out-Null
                Set-TPRawData -Key 'Config-MonitoringAddresses' -Data (Raw @{ Addresses = @('soc@contoso.com') })
                (Verdict 'Test-TPControlEXOAlertForwarding' 'EXO-3.3').State | Should -Be 'Satisfied' -Because "[bool]'False' read the policy as turned off"
            }
        }
    }

    Context '3. PVW-4.1 and a licensed member whose AccountEnabled was not read' {
        BeforeAll {
            $script:E5 = @{ SkuPartNumber = 'SPE_E5'; SkuId = '06ebc4ee-1bb5-47dd-8e1b-7f71b5a2d2e3'; ServicePlans = @('EXCHANGE_S_ENTERPRISE', 'M365_ADVANCED_AUDITING', 'AAD_PREMIUM_P2') }
            $script:E3 = @{ SkuPartNumber = 'SPE_E3'; SkuId = '05e9a617-0261-4cee-bb44-138d3ef5d965'; ServicePlans = @('EXCHANGE_S_ENTERPRISE', 'AAD_PREMIUM') }
            function script:Arrange41([object[]] $Users) {
                Set-TPRawData -Key 'Purview' -Data (Raw @{ AuditConfig = @{ UnifiedAuditLogIngestionEnabled = $true; AdminAuditLogEnabled = $true }; SectionStatus = @{ AuditConfig = 'Collected' } })
                Set-TPRawData -Key 'AAD-Inventory' -Data (Raw @{ SubscribedSkus = @($script:E5, $script:E3) })
                Set-TPRawData -Key 'AAD-Users' -Data (Raw @{ Users = @($Users) })
            }
        }
        It 'one without the plan is not assessed, named (was: Satisfied "all enabled licensed users hold the plan")' {
            Arrange41 @(
                @{ UserPrincipalName = 'a@contoso.com'; AccountEnabled = $true; UserType = 'Member'; LicenseCount = 1; AssignedSkuIds = @($script:E5.SkuId) },
                @{ UserPrincipalName = 'b@contoso.com'; UserType = 'Member'; LicenseCount = 1; AssignedSkuIds = @($script:E3.SkuId) })
            $f = Verdict 'Test-TPControlPurviewAuditPremium' 'PVW-4.1'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'AccountEnabled was not read \(b@contoso\.com\)'
        }
        It 'one who holds the plan changes nothing: Satisfied' {
            Arrange41 @(
                @{ UserPrincipalName = 'a@contoso.com'; AccountEnabled = $true; UserType = 'Member'; LicenseCount = 1; AssignedSkuIds = @($script:E5.SkuId) },
                @{ UserPrincipalName = 'b@contoso.com'; UserType = 'Member'; LicenseCount = 1; AssignedSkuIds = @($script:E5.SkuId) })
            (Verdict 'Test-TPControlPurviewAuditPremium' 'PVW-4.1').State | Should -Be 'Satisfied'
        }
        It "the string 'False' is a disabled account, outside the population: Satisfied" {
            Arrange41 @(
                @{ UserPrincipalName = 'a@contoso.com'; AccountEnabled = $true; UserType = 'Member'; LicenseCount = 1; AssignedSkuIds = @($script:E5.SkuId) },
                @{ UserPrincipalName = 'b@contoso.com'; AccountEnabled = 'False'; UserType = 'Member'; LicenseCount = 1; AssignedSkuIds = @($script:E3.SkuId) })
            (Verdict 'Test-TPControlPurviewAuditPremium' 'PVW-4.1').State | Should -Be 'Satisfied'
        }
    }

    Context '4. SharePoint shell switches are True, False or not assessed' {
        BeforeAll {
            function script:Spo($Shell) {
                Set-TPRawData -Key 'SharePoint' -Data (Raw @{ TenantSettings = @{ SharingCapability = 'externalUserAndGuestSharing'; IsLegacyAuthProtocolsEnabled = $false }
                    TenantSettingsSPO = $Shell; ExternalSharing = 'externalUserAndGuestSharing' })
            }
            # Each control with a passing shell block, the switch it reads and the verdict
            # the string 'False' must give.
            $script:SpoCases = @(
                @{ Fn = 'Test-TPControlSharePoint';              Cid = 'SPO-1.4'; Key = 'ExternalUserExpirationRequired'; Shell = @{ ExternalUserExpirationRequired = $true; ExternalUserExpireInDays = 30 } },
                @{ Fn = 'Test-TPControlSPOEmailAttestation';     Cid = 'SPO-2.6'; Key = 'EmailAttestationRequired';       Shell = @{ EmailAttestationRequired = $true; EmailAttestationReAuthDays = 15 } },
                @{ Fn = 'Test-TPControlSPOReauth';               Cid = 'SPO-2.7'; Key = 'EmailAttestationRequired';       Shell = @{ EmailAttestationRequired = $true; EmailAttestationReAuthDays = 15 } },
                @{ Fn = 'Test-TPControlSPOSharingNotifications'; Cid = 'SPO-3.2'; Key = 'NotifyOwnersWhenItemsReshared';  Shell = @{ NotifyOwnersWhenItemsReshared = $true } },
                @{ Fn = 'Test-TPControlSPOGuestExpiry';          Cid = 'SPO-3.4'; Key = 'ExternalUserExpirationRequired'; Shell = @{ ExternalUserExpirationRequired = $true; ExternalUserExpireInDays = 30 } })
        }
        It "the string 'False' is False: a Gap (was: Satisfied, [bool]'False' is `$true)" {
            foreach ($c in $script:SpoCases) {
                Clear-TPState; $sh = $c.Shell.Clone(); Spo $sh
                (Verdict $c.Fn $c.Cid).State | Should -Be 'Satisfied' -Because "$($c.Cid) with $($c.Key) = True"
                Clear-TPState; $sh = $c.Shell.Clone(); $sh[$c.Key] = 'False'; Spo $sh
                (Verdict $c.Fn $c.Cid).State | Should -Be 'Gap' -Because "$($c.Cid) with $($c.Key) = 'False'"
            }
        }
        It 'a value that is neither True nor False is not assessed, naming it (was: Satisfied)' {
            foreach ($c in $script:SpoCases) {
                Clear-TPState; $sh = $c.Shell.Clone(); $sh[$c.Key] = 'Unknown'; Spo $sh
                $f = Verdict $c.Fn $c.Cid
                $f.State  | Should -Be 'NotApplicable' -Because "$($c.Cid) with $($c.Key) = 'Unknown'"
                $f.Detail | Should -Match "$($c.Key) = 'Unknown', which is neither True nor False" -Because $c.Cid
            }
        }
    }

    Context '5. Teams: live events and the report submission policy' {
        BeforeAll {
            function script:Teams([hashtable] $Sections) {
                $st = @{}; foreach ($k in $Sections.Keys) { $st[$k] = 'Collected' }
                $d = @{ SectionStatus = $st }; foreach ($k in $Sections.Keys) { $d[$k] = $Sections[$k] }
                # The collector reads every instance of a policy type; here Global is the only one.
                $d.PolicyInstances = @{}; foreach ($k in $Sections.Keys) { $d.PolicyInstances[$k] = @(@{ Identity = 'Global'; Settings = $Sections[$k] }) }
                Set-TPRawData -Key 'Teams' -Data (Raw $d)
            }
            $script:Closed = @{ AllowWebinars = 'Enabled'; EventAccessType = 'EveryoneInCompanyExcludingGuests'; AllowTownhalls = 'Enabled'; TownhallEventAttendeeAccess = 'EveryoneInCompanyExcludingGuests' }
            $script:LiveWindow = & $script:Mod { Test-TPLiveEventsSupported }
        }
        It 'TMS-4.4: AllowBroadcastScheduling not read, or no broadcast policy, is not assessed while live events are supported (was: Satisfied)' {
            Teams @{ EventsPolicy = $script:Closed; BroadcastPolicy = [ordered]@{ AllowBroadcastScheduling = $null; BroadcastAttendeeVisibilityMode = 'Everyone' } }
            $f = Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4'
            if ($script:LiveWindow) {
                $f.State  | Should -Be 'NotApplicable'
                $f.Detail | Should -Match 'AllowBroadcastScheduling'
                Clear-TPState; Teams @{ EventsPolicy = $script:Closed }
                (Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4').State | Should -Be 'NotApplicable' -Because 'the broadcast policy was not collected'
            } else {
                $f.State | Should -Be 'Satisfied' -Because 'after February 28, 2027 the setting governs nothing'
            }
        }
        It 'TMS-4.4: scheduling read as off is closed (Satisfied); on with Everyone is open (Partial)' {
            Teams @{ EventsPolicy = $script:Closed; BroadcastPolicy = [ordered]@{ AllowBroadcastScheduling = $false; BroadcastAttendeeVisibilityMode = 'Everyone' } }
            (Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4').State | Should -Be 'Satisfied'
            if ($script:LiveWindow) {
                Clear-TPState; Teams @{ EventsPolicy = $script:Closed; BroadcastPolicy = [ordered]@{ AllowBroadcastScheduling = $true; BroadcastAttendeeVisibilityMode = 'Everyone' } }
                (Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4').State | Should -Be 'Partial'
            }
        }
        It 'TMS-5.6: a report submission record without Exists is not assessed, never "no policy" (was: Partial)' {
            Teams @{ MessagingPolicy = @{ AllowSecurityEndUserReporting = $true } }
            Set-TPRawData -Key 'Defender-Policies' -Data (Raw @{ ReportSubmissionPolicy = @{ Available = $true } })
            $f = Verdict 'Test-TPControlTeamsSecurityReporting' 'TMS-5.6'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Exists not returned'
            $f.Detail | Should -Not -Match 'No report submission policy exists'
        }
        It 'TMS-5.6: Exists read as False is still the shortfall' {
            Teams @{ MessagingPolicy = @{ AllowSecurityEndUserReporting = $true } }
            Set-TPRawData -Key 'Defender-Policies' -Data (Raw @{ ReportSubmissionPolicy = @{ Available = $true; Exists = $false } })
            $f = Verdict 'Test-TPControlTeamsSecurityReporting' 'TMS-5.6'
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match 'No report submission policy exists'
        }
    }
}
