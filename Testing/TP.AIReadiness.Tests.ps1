#Requires -Version 7.0
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
#
# TP.AIReadiness.Tests.ps1
# TenantPosture
#
# Pins the AI-readiness fixes from docs/TP-AI-READINESS-AND-BASELINE-GAPS.md,
# driving the real evaluators on raw data in the shape the collectors write.
#
# PPL-3.5: Microsoft documents that "Audit records don't contain the text of
# prompts or responses"; the text is reached through eDiscovery or DSPM for AI
# (https://learn.microsoft.com/copilot/plan/architecture-data-protection-auditing).
# A finding that says audit records or makes searchable the prompt text tells a
# client their investigation record holds something it does not.

Describe 'AI readiness' {

    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:CopilotSku = '0b2f1c5e-0000-4000-8000-00000000c001'

        # A tenant with Copilot seats assigned, in the older results shape the
        # licensing gate accepts as positive evidence.
        function script:Set-CopilotTenant {
            param([object] $Audit, [object] $Retention, [object[]] $RetentionPolicies = @())
            Clear-TPState
            Set-TPRawData -Key 'Purview' -Data ([ordered]@{ CollectorId = 'Purview'; Success = $true; Data = [ordered]@{
                        RetentionPolicies = $RetentionPolicies
                        SectionStatus = [ordered]@{ RetentionPolicies = 'Collected' } } })
            Set-TPRawData -Key 'M365Copilot' -Data ([ordered]@{ CollectorId = 'M365Copilot'; CollectedAt = '2026-11-01T00:00:00Z'; Success = $true; Data = @{
                        LicensedSkus = @(@{ SkuId = $script:CopilotSku; SkuPartNumber = 'M365_Copilot'; ConsumedUnits = 3 })
                        CopilotLicensedUserCount = 3; TotalUserCount = 10
                        AuditCopilotEnabled = $Audit; CopilotInteractionRetention = $Retention } })
        }
        function script:Ppl35 {
            Test-TPControlAICopilotInteractionData | Out-Null
            @(Get-TPFindings | Where-Object { $_.ControlId -eq 'PPL-3.5' })[0]
        }
        # Claims that audit holds the prompt or response text.
        $script:PromptClaim = '(?i)prompts? (and|/) ?responses? (are|is)? ?(not being )?(recorded|captured|searchable)|prompts and responses recorded|Prompts/responses are searchable'
    }

    Context 'PPL-3.5 wording: audit records who, when and what, never the prompt text' {
        It 'the Gap finding does not say audit records prompts and responses' {
            Set-CopilotTenant -Audit $false -Retention $null
            $f = Ppl35
            $f.State | Should -Be 'Gap'
            "$($f.Detail) $($f.RequiredValue)" | Should -Not -Match $script:PromptClaim
            $f.Detail | Should -Match 'eDiscovery'
        }
        It 'the Satisfied finding does not say prompts are searchable in Audit' {
            Set-CopilotTenant -Audit $true -Retention 'policy-defined'
            $f = Ppl35
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Not -Match $script:PromptClaim
            $f.Detail | Should -Not -Match '(?i)Audit Search'
        }
    }

    # Retention coverage of Copilot interactions is judged from the policy's
    # locations, never its name (principle 7). Microsoft: the "Teams chats and
    # Copilot interactions" location is read by Get-RetentionCompliancePolicy
    # (TeamsChatLocation); "Microsoft Copilot experiences" only by
    # Get-AppRetentionCompliancePolicy, which is not read
    # (https://learn.microsoft.com/purview/retention-cmdlets).
    Context 'PPL-3.5 retention: the Copilot location, not the policy name' {
        BeforeAll {
            function script:Pol { param([string] $Name, [string[]] $Chat = @(), [string[]] $Exchange = @(), [object] $Enabled = $true, [bool] $Read = $true, [string] $Workload = '')
                @{ Name = $Name; Enabled = $Enabled; Workloads = @(if ($Workload) { $Workload }); LocationsRead = $Read
                   Locations = [ordered]@{ Exchange = $Exchange; SharePoint = @(); OneDriveForBusiness = @(); TeamsChannel = @(); TeamsChat = $Chat; AdaptiveScopes = @() } }
            }
            function script:Cov { param([object[]] $P) & (Get-Module TenantPosture) { param($x) Get-TPCopilotRetentionCoverage -Policies $x } $P }
        }
        It 'a policy named Copilot that holds only Exchange does not cover Copilot interactions' {
            Cov @(Pol -Name 'Copilot retention' -Exchange 'All') | Should -BeNullOrEmpty
        }
        It 'a Workload string naming Copilot is not a location' {
            Cov @(Pol -Name 'R1' -Workload 'Copilot' -Exchange 'All') | Should -BeNullOrEmpty
        }
        It 'an enabled policy on the Teams chats and Copilot interactions location covers them' {
            Cov @(Pol -Name 'Chats' -Chat 'All') | Should -Be 'policy-defined'
        }
        It 'a disabled policy on that location does not' {
            Cov @(Pol -Name 'Chats' -Chat 'All' -Enabled $false) | Should -BeNullOrEmpty
        }
        It 'a policy whose locations were not read is not evidence of coverage' {
            Cov @(Pol -Name 'Copilot' -Chat 'All' -Read $false) | Should -BeNullOrEmpty
        }
        It 'without a covering policy the finding names the location and the location it could not read' {
            Set-CopilotTenant -Audit $true -Retention $null
            $f = Ppl35
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match 'Teams chats and Copilot interactions'
            $f.Detail | Should -Match 'Microsoft Copilot experiences'
        }
    }

    Context 'PPL-3.5 control text' {
        It 'the control text does not say audit makes prompts searchable' {
            $c = Get-TPControlById -ControlId 'PPL-3.5'
            "$($c.Description) $($c.Remediation)" | Should -Not -Match '(?i)so prompts/responses are searchable'
        }
    }
}
