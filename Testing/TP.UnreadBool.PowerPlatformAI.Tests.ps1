#Requires -Version 7.6
#
# TP.UnreadBool.PowerPlatformAI.Tests.ps1
# TenantPosture
#
# Pins the boolean-default fixes in the Power Platform, Copilot Studio and
# Microsoft 365 Copilot reads (the "unread is unknown" review of
# tools/bool-default-baseline.json). Each case names the old verdict.
#   1. PPL-1.1: tenant isolation's isDisabled not returned was stored as $true,
#      "isolation off" (false Gap). It is now $null and the control is not
#      assessed; the string 'False' is read as false (a [bool] cast read it as
#      $true, "isolation off").
#   2. PPL-2.1: DLPAvailable absent was read as "available" (-Default $true),
#      while PPL-1.2 read the same absence as not collected. Both now need $true.
#   3. PPL-3.5: UnifiedAuditLogIngestionEnabled not returned from the Exchange
#      Online session was stored as AuditCopilotEnabled $false (false Gap); the
#      string 'False' was cast to $true, "audit on".
#   4. Copilot Studio bot.ismanaged not returned is now $null (not read) rather
#      than $false; the string 'False' was cast to $true and the agent was set
#      aside as managed, hiding it from every PPL-4 verdict.
#
# Data keys: PowerPlatform, Purview, M365Copilot, CopilotStudio.
# Collector cases inject stand-ins into MODULE scope (a test-scope Mock is not
# seen from inside the module) and feed raw API shapes with the property
# OMITTED, never set to $null. The real functions are restored in AfterAll.

Describe 'Power Platform and AI: an unread boolean is unknown' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:Real = & $script:Mod {
            @{
                Token     = ${function:Get-TPPowerPlatformToken}
                Bap       = ${function:Invoke-TPPowerPlatformApi}
                Dataverse = ${function:Invoke-TPDataverseApi}
                Graph     = ${function:Invoke-TPGraphRequest}
            }
        }

        & $script:Mod {
            Set-Item -Path 'function:script:Get-MgContext' -Value {
                [pscustomobject]@{ TenantId = 'abcdef01-2345-4678-9abc-def012345678'; Account = 'op@contoso.com'; AuthType = 'Delegated' }
            }
            Set-Item -Path 'function:script:Get-TPPowerPlatformToken' -Value {
                param([string] $TenantId, [string] $LoginHint, [int] $TimeoutSeconds = 180, [string] $Audience = 'https://service.powerapps.com/')
                'fake-token'
            }
            # Power Platform admin API: the Power Platform collector's four
            # sections and the Copilot Studio collector's environment list.
            Set-Item -Path 'function:script:Invoke-TPPowerPlatformApi' -Value {
                param([string] $Uri, [string] $Token, [string] $Method = 'GET', [switch] $Paged)
                if ($Uri -match 'tenantIsolationPolicy') { return ($script:UB_Isolation | ConvertFrom-Json) }
                if ($Uri -match 'listtenantsettings')   { return ('{}' | ConvertFrom-Json) }
                # The two paged lists, as the real helper returns a paged read.
                if ($Uri -match '/v2/policies')         { return [pscustomobject]@{ Rows = @(); Truncated = $false; Pages = 1 } }
                if ($Uri -match '/environments')        { return [pscustomobject]@{ Rows = @($script:UB_Envs); Truncated = $false; Pages = 1 } }
            }
            Set-Item -Path 'function:script:Invoke-TPDataverseApi' -Value {
                param([string] $Uri, [string] $Token, [string] $Method = 'GET', [switch] $Paged, [int] $MaxPages = 50, [int] $PageSize = 100)
                $table = (([uri]$Uri).AbsolutePath -split '/')[-1]
                $rows = if ($table -eq 'bots') { @($script:UB_Bots) } else { @() }
                return [pscustomobject]@{ Rows = @($rows | Where-Object { $_ }); Truncated = $false; Pages = 1 }
            }
            # Graph for the Microsoft 365 Copilot collector: one recognized
            # Copilot SKU with one enabled member holding it, so the licensing
            # gate lets PPL-3.5 reach its audit judgment.
            Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                [CmdletBinding()] param([string] $Method, [string] $Uri, $Body, $Headers)
                if ($Uri -match 'subscribedSkus') { return [pscustomobject]@{ value = @([pscustomobject]@{ skuId = 's1'; skuPartNumber = 'Microsoft_365_Copilot'; consumedUnits = 1; prepaidUnits = [pscustomobject]@{ enabled = 10 }; servicePlans = @() }) } }
                if ($Uri -match '/users') { return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'u1'; userType = 'Member'; accountEnabled = $true; assignedLicenses = @([pscustomobject]@{ skuId = 's1' }) }) } }
                [pscustomobject]@{ value = @() }
            }
        }

        function script:Raw { param([hashtable] $Data) [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-11-30T00:00:00Z'; Success = $true; Data = $Data } }
        function script:Verdict { param([string] $Fn, [string] $Cid) & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0] }

        # Runs the real Power Platform collector with this tenant isolation answer.
        function script:Invoke-PowerPlatform { param([string] $IsolationJson)
            & $script:Mod { param($j) Clear-TPState; $script:UB_Isolation = $j } $IsolationJson
            Invoke-TPCollectPowerPlatform 3>$null
        }
        # PowerPlatform raw data with tenant isolation collected and this IsDisabled.
        function script:Set-Isolation { param([object] $IsDisabled, [switch] $Omit)
            $iso = [ordered]@{ Rules = @() }
            if (-not $Omit) { $iso.IsDisabled = $IsDisabled }
            Set-TPRawData -Key 'PowerPlatform' -Data (Raw @{ TenantIsolation = $iso; DLPAvailable = $true; DLPPolicies = @(); SectionStatus = @{ TenantIsolation = 'Collected'; DLPPolicies = 'Collected' } })
        }
        # Runs the real Microsoft 365 Copilot collector over a Purview audit config.
        function script:Invoke-Copilot { param([hashtable] $AuditConfig)
            Clear-TPState
            Set-TPRawData -Key 'Purview' -Data (Raw @{ SectionStatus = @{ AuditConfig = 'Collected' }; AuditConfig = $AuditConfig; SensitivityLabels = @() })
            Invoke-TPCollectM365Copilot 3>$null | Out-Null
            (Get-TPRawData -Key 'M365Copilot').Data
        }
        # Runs the real Copilot Studio collector on one agent shared with
        # everyone (access control Any): judged, it is a PPL-4.1 Gap.
        function script:Invoke-Studio { param([hashtable] $Over = @{}, [string[]] $Omit = @())
            $b = [ordered]@{
                botid = 'b1'; name = 'Open Agent'; schemaname = 'cr1_b1'
                accesscontrolpolicy = 0; authenticationmode = 2; authenticationtrigger = 0
                statecode = 0; publishedon = '2026-09-01T10:00:00Z'; modifiedon = '2026-10-01T10:00:00Z'; createdon = '2025-01-01T10:00:00Z'
                ismanaged = $false; configuration = ''; _owninguser_value = $null; _owningteam_value = $null
            }
            foreach ($k in $Over.Keys) { $b[$k] = $Over[$k] }
            foreach ($k in $Omit) { $b.Remove($k) }
            & $script:Mod { param($bot)
                Clear-TPState
                $script:UB_Envs = @('{"name":"Default-11111111-1111-4111-8111-111111111111","properties":{"displayName":"Contoso (default)","linkedEnvironmentMetadata":{"instanceUrl":"https://contoso.crm.dynamics.com/"}}}' | ConvertFrom-Json)
                $script:UB_Bots = @([pscustomobject]$bot)
            } $b
            $null = Invoke-TPCollectCopilotStudio 3>$null
            @((Get-TPRawData -Key 'CopilotStudio').Data.Agents)[0]
        }
    }
    AfterAll {
        & $script:Mod { param($r)
            Remove-Item -Path 'function:script:Get-MgContext' -ErrorAction SilentlyContinue
            Set-Item -Path 'function:script:Get-TPPowerPlatformToken' -Value $r.Token
            Set-Item -Path 'function:script:Invoke-TPPowerPlatformApi' -Value $r.Bap
            Set-Item -Path 'function:script:Invoke-TPDataverseApi' -Value $r.Dataverse
            Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $r.Graph
            Remove-Variable -Name UB_Isolation, UB_Envs, UB_Bots -Scope Script -ErrorAction SilentlyContinue
        } $script:Real
        Clear-TPState
    }

    Context '1. PPL-1.1 tenant isolation: isDisabled not returned is not "isolation off"' {
        BeforeEach { Clear-TPState }
        It 'the collector stores isDisabled not returned as $null (was: $true)' {
            $r = Invoke-PowerPlatform '{"properties":{"allowedTenants":[]}}'
            $r.Data.SectionStatus.TenantIsolation | Should -Be 'Collected'
            $r.Data.TenantIsolation.Contains('IsDisabled') | Should -BeTrue
            $r.Data.TenantIsolation.IsDisabled | Should -BeNullOrEmpty
        }
        It 'the collector reads the string ''False'' as $false and ''True'' as $true (a [bool] cast read ''False'' as $true)' {
            (Invoke-PowerPlatform '{"properties":{"isDisabled":"False","allowedTenants":[]}}').Data.TenantIsolation.IsDisabled | Should -BeExactly $false
            (Invoke-PowerPlatform '{"properties":{"isDisabled":"True","allowedTenants":[]}}').Data.TenantIsolation.IsDisabled | Should -BeExactly $true
        }
        It 'isDisabled not returned is not assessed, naming what was not read (was: Gap)' {
            $null = Invoke-PowerPlatform '{"properties":{"allowedTenants":[]}}'
            $f = Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Not assessed\.'
            $f.Detail | Should -Match 'isDisabled'
            $f.Detail | Should -Match 'Tenant isolation'
            @($f.FrameworkIds).Count | Should -BeGreaterThan 0
        }
        It 'an IsDisabled field absent from replayed raw data is not assessed (was: Gap)' {
            Set-Isolation -Omit
            (Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1').State | Should -Be 'NotApplicable'
        }
        It 'the string ''False'' in raw data stays isolation on: Satisfied' {
            Set-Isolation 'False'
            (Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1').State | Should -Be 'Satisfied'
        }
        It 'a read value still scores both ways' {
            Set-Isolation $false
            (Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1').State | Should -Be 'Satisfied'
            Clear-TPState
            Set-Isolation $true
            (Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1').State | Should -Be 'Gap'
        }
    }

    Context '2. PPL-2.1: DLPAvailable absent is not "available"' {
        BeforeEach { Clear-TPState }
        It 'DLPAvailable absent is not assessed (was: Satisfied on the policies listed)' {
            Set-TPRawData -Key 'PowerPlatform' -Data (Raw @{ DLPPolicies = @(@{ PolicyName = 'p1'; BusinessConnectors = @('shared_office365'); BlockedConnectors = @() }); SectionStatus = @{ DLPPolicies = 'Collected' } })
            $f = Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'not collected'
        }
        It 'PPL-1.2 reads the same absence the same way' {
            Set-TPRawData -Key 'PowerPlatform' -Data (Raw @{ DLPPolicies = @(@{ PolicyName = 'p1'; BusinessConnectors = @('shared_office365'); BlockedConnectors = @() }); SectionStatus = @{ DLPPolicies = 'Collected' } })
            (Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2').State | Should -Be 'NotApplicable'
        }
        It 'DLPAvailable $true still scores' {
            Set-TPRawData -Key 'PowerPlatform' -Data (Raw @{ DLPAvailable = $true; DLPPolicies = @(@{ PolicyName = 'p1'; Type = 'AllEnvironments'; BusinessConnectors = @('shared_office365'); BlockedConnectors = @() }); SectionStatus = @{ DLPPolicies = 'Collected' } })
            (Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1').State | Should -Be 'Satisfied'
        }
    }

    Context '3. PPL-3.5: an unread Unified Audit Log flag is not "audit off"' {
        It 'UnifiedAuditLogIngestionEnabled not returned from Exchange Online is stored as $null (was: $false)' {
            $d = Invoke-Copilot @{ AdminAuditLogEnabled = $true; Source = 'ExchangeOnline' }
            $d.Contains('AuditCopilotEnabled') | Should -BeTrue
            $d.AuditCopilotEnabled | Should -BeNullOrEmpty
        }
        It 'and PPL-3.5 is not assessed (was: Gap)' {
            $null = Invoke-Copilot @{ AdminAuditLogEnabled = $true; Source = 'ExchangeOnline' }
            $f = Verdict 'Test-TPControlAICopilotInteractionData' 'PPL-3.5'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'could not be read'
        }
        It 'the string ''False'' from Exchange Online is off: stored $false and a Gap (was: $true, audit on)' {
            $d = Invoke-Copilot @{ UnifiedAuditLogIngestionEnabled = 'False'; Source = 'ExchangeOnline' }
            $d.AuditCopilotEnabled | Should -BeExactly $false
            (Verdict 'Test-TPControlAICopilotInteractionData' 'PPL-3.5').State | Should -Be 'Gap'
        }
        It 'the string ''True'' is on, and a False from any other session stays unknown' {
            (Invoke-Copilot @{ UnifiedAuditLogIngestionEnabled = 'True'; Source = 'SecurityCompliance' }).AuditCopilotEnabled | Should -BeExactly $true
            (Invoke-Copilot @{ UnifiedAuditLogIngestionEnabled = $false; Source = 'SecurityCompliance' }).AuditCopilotEnabled | Should -BeNullOrEmpty
            (Invoke-Copilot @{ UnifiedAuditLogIngestionEnabled = $false; Source = 'ExchangeOnline' }).AuditCopilotEnabled | Should -BeExactly $false
        }
    }

    Context '4. Copilot Studio: bot.ismanaged not returned is not "unmanaged", and ''False'' is not managed' {
        It 'ismanaged not returned is stored as $null (was: $false), not counted as managed, and the agent is judged' {
            $a = Invoke-Studio -Omit @('ismanaged')
            $a.Contains('IsManaged') | Should -BeTrue
            $a.IsManaged | Should -BeNullOrEmpty
            @((Get-TPRawData -Key 'CopilotStudio').Data.Environments)[0].ManagedAgentCount | Should -Be 0
            (Verdict 'Test-TPControlCopilotStudioSharing' 'PPL-4.1').State | Should -Be 'Gap'
        }
        It 'the string ''False'' is unmanaged, so the agent is judged: Gap (was: set aside as managed, Satisfied)' {
            $a = Invoke-Studio -Over @{ ismanaged = 'False' }
            $a.IsManaged | Should -BeExactly $false
            $f = Verdict 'Test-TPControlCopilotStudioSharing' 'PPL-4.1'
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Not -Match 'from managed solutions were set aside'
        }
        It 'ismanaged $true is still set aside and counted' {
            $a = Invoke-Studio -Over @{ ismanaged = $true }
            $a.IsManaged | Should -BeExactly $true
            @((Get-TPRawData -Key 'CopilotStudio').Data.Environments)[0].ManagedAgentCount | Should -Be 1
            $f = Verdict 'Test-TPControlCopilotStudioSharing' 'PPL-4.1'
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match '1 agent\(s\) from managed solutions were set aside'
        }
    }
}
