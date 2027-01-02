#Requires -Version 7.6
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
            param([object] $Audit, [object] $Retention, [object[]] $RetentionPolicies = @(), [string] $AppStatus = 'Collected')
            Clear-TPState
            Set-TPRawData -Key 'Purview' -Data ([ordered]@{ CollectorId = 'Purview'; Success = $true; Data = [ordered]@{
                        RetentionPolicies = $RetentionPolicies; AppRetentionPolicies = @()
                        SectionStatus = [ordered]@{ RetentionPolicies = 'Collected'; AppRetentionPolicies = $AppStatus } } })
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
    # Get-AppRetentionCompliancePolicy (Applications User:M365Copilot)
    # (https://learn.microsoft.com/purview/retention-cmdlets). From 2027-01-15 the
    # older location covers Teams only (https://learn.microsoft.com/purview/create-retention-policies).
    Context 'PPL-3.5 retention: the Copilot location, not the policy name' {
        BeforeAll {
            function script:Pol { param([string] $Name, [string[]] $Chat = @(), [string[]] $Exchange = @(), [object] $Enabled = $true, [bool] $Read = $true, [string] $Workload = '')
                @{ Name = $Name; Enabled = $Enabled; Workloads = @(if ($Workload) { $Workload }); LocationsRead = $Read
                   Locations = [ordered]@{ Exchange = $Exchange; SharePoint = @(); OneDriveForBusiness = @(); TeamsChannel = @(); TeamsChat = $Chat; AdaptiveScopes = @() } }
            }
            # Before the 2027-01-15 change unless -AsOf says otherwise.
            function script:Cov { param([object[]] $P, [object[]] $App = @(), [datetime] $AsOf = [datetime]::new(2026, 12, 1, 0, 0, 0, [DateTimeKind]::Utc))
                & (Get-Module TenantPosture) { param($x, $a, $d) Get-TPCopilotRetentionCoverage -Policies $x -AppPolicies $a -AsOf $d } $P $App $AsOf }
            function script:AppPol { param([string[]] $Apps, [object] $Enabled = $true) @{ Name = 'AI'; Enabled = $Enabled; Applications = $Apps } }
            $script:After = [datetime]::new(2027, 1, 15, 0, 0, 0, [DateTimeKind]::Utc)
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
        It 'an enabled app retention policy on User:M365Copilot covers Copilot, before and after 2027-01-15' {
            Cov @() -App @(AppPol @('User:M365Copilot')) | Should -Be 'copilot-location'
            Cov @() -App @(AppPol @('User:M365Copilot')) -AsOf $script:After | Should -Be 'copilot-location'
        }
        It 'a disabled app policy, or one on another application, does not' {
            Cov @() -App @(AppPol @('User:M365Copilot') -Enabled $false) | Should -BeNullOrEmpty
            Cov @() -App @(AppPol @('User:TeamsChatUserInteractions')) | Should -BeNullOrEmpty
        }
        # The collector keeps Applications as $null when the cmdlet did not
        # return the property (not read) and as an empty list when it returned
        # none (read): only a read list can say "no Copilot location".
        It 'an enabled app policy whose applications were not read is unread coverage, never "no policy" (was: no covering policy)' {
            Cov @() -App @(@{ Name = 'AI'; Enabled = $true; Applications = $null }) | Should -Be 'unread'
            Cov @() -App @(@{ Name = 'AI'; Enabled = $true }) | Should -Be 'unread'
            Cov @() -App @(AppPol @()) | Should -BeNullOrEmpty -Because 'an empty list that was read names no application'
        }
        It 'an app policy on User:M365Copilot whose enabled state was not read is unread coverage, never coverage' {
            Cov @() -App @(AppPol @('User:M365Copilot') -Enabled $null) | Should -Be 'unread'
        }
        It 'a positively covering policy outranks an unread one' {
            Cov @() -App @(@{ Name = 'X'; Enabled = $true; Applications = $null }; AppPol @('User:M365Copilot')) | Should -Be 'copilot-location'
            Cov @(Pol -Name 'Chats' -Chat 'All') -App @(@{ Name = 'X'; Enabled = $true; Applications = $null }) | Should -Be 'policy-defined'
        }
        It 'after 2027-01-15 an older-location policy beside an unread app policy is unread, not ended' {
            Cov @(Pol -Name 'Chats' -Chat 'All') -App @(@{ Name = 'X'; Enabled = $true; Applications = $null }) -AsOf $script:After | Should -Be 'unread'
        }
        It 'unread app-policy coverage is not assessed, never Partial (was: Partial, "no policy found")' {
            Set-CopilotTenant -Audit $true -Retention 'unread'
            $f = Ppl35
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Microsoft Copilot experiences'
            $f.Detail | Should -Match 'not read'
        }
        It 'the older Teams chats and Copilot interactions location stops covering Copilot on 2027-01-15 (was: covered for good)' {
            Cov @(Pol -Name 'Chats' -Chat 'All') -AsOf $script:After | Should -Be 'legacy-ended'
        }
        It 'without a covering policy the finding is Partial and names the Microsoft Copilot experiences location' {
            Set-CopilotTenant -Audit $true -Retention $null
            $f = Ppl35
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match 'Microsoft Copilot experiences'
        }
        It 'an older-location policy after 2027-01-15 is Partial and says why' {
            Set-CopilotTenant -Audit $true -Retention 'legacy-ended'
            $f = Ppl35
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match 'Teams-only'
        }
        It 'an older-location policy before 2027-01-15 passes and warns of the change' {
            Set-CopilotTenant -Audit $true -Retention 'policy-defined'
            $f = Ppl35
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Match '2027-01-15'
        }
        It 'a Copilot-location policy passes' {
            (& { Set-CopilotTenant -Audit $true -Retention 'copilot-location'; Ppl35 }).State | Should -Be 'Satisfied'
        }
        It 'app retention policies not read: no covering policy is not assessed, never Partial (was: Partial)' {
            Set-CopilotTenant -Audit $true -Retention $null -AppStatus 'Failed'
            $f = Ppl35
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Get-AppRetentionCompliancePolicy'
        }
    }

    # AAD-11.10 (CISA SCuBA MS.AAD.9.1v1, "Risky AI agents SHALL be blocked").
    # Microsoft's policy: Agents > All agent identities, All resources, Agent risk
    # = High, Block (https://learn.microsoft.com/entra/identity/conditional-access/policy-agent-block-high-risk).
    # Graph beta: conditions.agentIdRiskLevels (a multivalued flags enum, read as
    # "medium,high") and conditions.clientApplications.includeAgentIdServicePrincipals,
    # where "All agent identities" is the literal "All" (ScubaGear v2.0.0
    # AADConfig.rego, AIAgentsBaseCheck, which also accepts the resource scope
    # "AllAgentIdResources" and requires client app types "all").
    Context 'AAD-11.10 risky agents blocked by Conditional Access' {
        BeforeAll {
            function script:AgentPol { param([string] $State = 'enabled', [object] $Agents = @('All'), [object] $Risk = @('high'), [string[]] $Grant = @('block'), [string[]] $Apps = @('All'), [string[]] $Excluded = @(), [string[]] $ClientAppTypes = @('all'), [switch] $NoAgentKey, [string[]] $ExcludedApps = @(), [switch] $AppFilter, [object] $AgentFilter = $false, [hashtable] $Extra = @{})
                $ca = @{ IncludeServicePrincipals = @(); ExcludeServicePrincipals = @() }
                if (-not $NoAgentKey) { $ca['IncludeAgentIdServicePrincipals'] = @($Agents); $ca['ExcludeAgentIdServicePrincipals'] = @($Excluded); $ca['AgentIdFilterPresent'] = $AgentFilter }
                $p = @{ Id = [guid]::NewGuid().Guid; DisplayName = "Agents $State"; State = $State
                   Conditions = @{ Applications = @{ Include = $Apps; Exclude = $ExcludedApps; ApplicationFilterPresent = [bool]$AppFilter }; Users = @{ IncludeUsers = @('None') }
                                   ClientApplications = $ca; AgentIdRiskLevels = @($Risk); ClientAppTypes = $ClientAppTypes }
                   GrantControls = @{ BuiltInControls = $Grant } }
                foreach ($k in $Extra.Keys) { $p.Conditions[$k] = $Extra[$k] }
                return $p
            }
            function script:Aad1110 { param([object[]] $Policies, [string] $Beta = 'Collected')
                Clear-TPState
                Set-TPRawData -Key 'AAD-CAPolicies' -Data ([ordered]@{ CollectorId = 'AAD-CAPolicies'; Success = $true; Data = @{
                    Policies = @($Policies); SectionStatus = @{ PolicyCompleteness = $Beta; TokenProtection = $Beta } } })
                Test-TPControlAADRiskyAgentsBlocked | Out-Null
                @(Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-11.10' })[0]
            }
        }
        It 'an enabled policy blocking all agent identities at high agent risk on all resources is Satisfied' {
            (Aad1110 @(AgentPol)).State | Should -Be 'Satisfied'
        }
        It 'reads the flags-enum serialization "medium,high"' {
            (Aad1110 @(AgentPol -Risk 'medium,high')).State | Should -Be 'Satisfied'
        }
        It 'a report-only policy is Partial' {
            (Aad1110 @(AgentPol -State 'enabledForReportingButNotEnforced')).State | Should -Be 'Partial'
        }
        It 'a policy for selected agent identities only is named, not counted' {
            $f = Aad1110 @(AgentPol -Agents @('5b1c7a52-0000-4000-8000-000000000001'))
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'selected agent identities'
        }
        It 'the all-agent-resources scope counts as ScubaGear counts it' {
            (Aad1110 @(AgentPol -Apps @('AllAgentIdResources'))).State | Should -Be 'Satisfied'
        }
        It 'a policy on selected resources only is not counted' {
            (Aad1110 @(AgentPol -Apps @('00000003-0000-0000-c000-000000000000'))).State | Should -Be 'Gap'
        }
        # "All resources" with a filter, an exclusion or a further condition is not all
        # resources. Learn, "Conditional Access: Filter for applications": "Filters for
        # applications are evaluated at token issuance runtime, not configuration", so
        # which resources the block reaches is not known; the finding names the policy.
        It 'an all-resources policy that is narrowed is not counted, and the finding says how: <Why>' -ForEach @(
            @{ Why = 'application filter'; Make = @{ AppFilter = $true } }
            @{ Why = 'excludes some applications'; Make = @{ ExcludedApps = @('00000003-0000-0ff1-ce00-000000000000') } }
            @{ Why = 'some locations'; Make = @{ Extra = @{ Locations = @{ Include = @('All'); Exclude = @('AllTrusted') } } } }
            @{ Why = 'device platforms'; Make = @{ Extra = @{ Platforms = @('windows') } } }
        ) {
            $f = Aad1110 @(AgentPol @Make)
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match "Agents enabled.*$Why"
        }
        It 'a narrowed policy beside a complete one does not hide it, and is still named' {
            $f = Aad1110 @((AgentPol), (AgentPol -State 'enabledForReportingButNotEnforced' -AppFilter))
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'application filter'
        }
        It 'a narrowed report-only policy is not Partial' {
            (Aad1110 @(AgentPol -State 'enabledForReportingButNotEnforced' -AppFilter)).State | Should -Be 'Gap'
        }
        # Graph beta conditionalAccessClientApplications.agentIdServicePrincipalFilter: "Filter
        # that defines rules based on custom security attribute tags to include/exclude agent
        # identities in the policy." Those attributes are not read.
        It 'a policy with an agent identity attribute filter is not counted, and is named' {
            $f = Aad1110 @(AgentPol -AgentFilter $true)
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'Agents enabled.*attribute filter'
        }
        It 'an older results file, without the attribute filter, is not assessed when the policy would otherwise pass' {
            $f = Aad1110 @(AgentPol -AgentFilter $null)
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'attribute filter'
            (Aad1110 @(AgentPol -AgentFilter $null -Grant @('mfa'))).State | Should -Be 'Gap' -Because 'no policy blocks risky agents whichever way the filter reads'
        }
        It 'the real collector records the attribute filter from the beta list, by presence only' {
            $mod = Get-Module TenantPosture
            $orig = & $mod { ${function:Invoke-TPGraphRequest} }
            try {
                & $mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, $Body, [string] $OutputType = 'HashTable')
                    if ($Uri -notmatch 'conditionalAccess/policies') { return @{ value = @() } }
                    $mk = { param($Id, $Filter) @{ id = $Id; displayName = $Id; state = 'enabled'
                        conditions = @{ agentIdRiskLevels = 'high'; clientAppTypes = @('all'); users = @{ includeUsers = @('None') }; applications = @{ includeApplications = @('All') }
                                        clientApplications = @{ includeAgentIdServicePrincipals = @('All'); agentIdServicePrincipalFilter = $Filter } }
                        grantControls = @{ operator = 'OR'; builtInControls = @('block') } } }
                    if ($Uri -match '/v1\.0/') { return @{ value = @(@{ id = 'filtered'; displayName = 'filtered'; state = 'enabled'; conditions = @{ clientAppTypes = @('all'); applications = @{ includeApplications = @('All') } }; grantControls = @{ builtInControls = @('block') } }) } }
                    return @{ value = @((& $mk 'filtered' @{ mode = 'exclude'; rule = 'CustomSecurityAttribute.Secret_Rule -eq "x"' }), (& $mk 'plain' $null)) }
                } }
                Clear-TPState
                Invoke-TPCollectAADCAPolicies | Out-Null
                $raw = Get-TPRawData -Key 'AAD-CAPolicies'
                $by = @{}; foreach ($p in $raw.Data.Policies) { $by[$p.Id] = $p.Conditions.ClientApplications.AgentIdFilterPresent }
                $by['filtered'] | Should -BeTrue
                $by['plain'] | Should -BeExactly $false
                ($raw | ConvertTo-Json -Depth 20) | Should -Not -Match 'Secret_Rule' -Because 'only its presence is kept'
                Test-TPControlAADRiskyAgentsBlocked | Out-Null
                $f = @(Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-11.10' })[0]
                $f.State | Should -Be 'Satisfied' -Because 'the plain policy blocks every agent'
                $f.Detail | Should -Match 'filtered.*attribute filter'
            } finally {
                & $mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $orig
                Clear-TPState
            }
        }
        It 'a policy limited to some client app types is not counted' {
            (Aad1110 @(AgentPol -ClientAppTypes @('browser'))).State | Should -Be 'Gap'
        }
        It 'excluded agent identities are named on the finding' {
            $f = Aad1110 @(AgentPol -Excluded @('5b1c7a52-0000-4000-8000-0000000000aa'))
            $f.Detail | Should -Match 'exclude'
            $f.Detail | Should -Match '5b1c7a52-0000-4000-8000-0000000000aa'
        }
        It 'a policy that requires something other than block is not counted' {
            (Aad1110 @(AgentPol -Grant @('mfa'))).State | Should -Be 'Gap'
        }
        It 'no agent-risk policy is a Gap' {
            (Aad1110 @()).State | Should -Be 'Gap'
        }
        It 'when the beta policy read did not complete, it is not assessed' {
            (Aad1110 @() -Beta 'Failed').State | Should -Be 'NotApplicable'
        }
        It 'a results file from before agent targeting was read is not assessed' {
            (Aad1110 @(AgentPol -NoAgentKey)).State | Should -Be 'NotApplicable'
        }
        It 'the control is gated on Agent 365 and Entra ID P2 service plans' {
            $c = Get-TPControlById -ControlId 'AAD-11.10'
            $rules = (Get-Content (Join-Path $script:Root 'Config/license-service-plans.json') -Raw | ConvertFrom-Json -AsHashtable).requirements[$c.LicenseRequirement]
            ($rules | ForEach-Object { $_ }) | Should -Contain 'AGENT_365'
            ($rules | ForEach-Object { $_ }) | Should -Contain 'AAD_PREMIUM_P2'
            $c.References.SCuBA | Should -Match 'MS\.AAD\.9\.1v1'
        }
    }

    Context 'PPL-3.5 control text' {
        It 'the control text does not say audit makes prompts searchable' {
            $c = Get-TPControlById -ControlId 'PPL-3.5'
            "$($c.Description) $($c.Remediation)" | Should -Not -Match '(?i)so prompts/responses are searchable'
        }
    }
}
