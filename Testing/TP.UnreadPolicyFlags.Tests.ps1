#Requires -Version 7.0
#
# TP.UnreadPolicyFlags.Tests.ps1
# TenantPosture
#
# The AAD collectors cast several policy flags to [bool] with a default, so a response
# that omitted the property became a verdict: an omitted crossTenantAccessPolicy
# inboundTrust scored AAD-11.6 Satisfied (a false pass), an omitted adminConsentRequestPolicy
# isEnabled scored AAD-6.3 a Gap, and a PIM approval or authentication-context rule without
# its flag read as "off". Not returned is unknown. These tests drive the real collectors
# over raw Graph responses (one route table per test), then the real evaluators.

Describe 'Omitted policy flags are unknown, never a default' {

    BeforeAll {
        $script:RepoRoot = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:OrigGraph = & $script:Mod { ${function:Invoke-TPGraphRequest} }
        # Routes: regex -> JSON. Unrouted URIs throw, as a failed read would.
        function script:Route([hashtable] $Routes) {
            Clear-TPState
            & $script:Mod { param($r) $script:T_Routes = @{}; foreach ($k in $r.Keys) { $script:T_Routes[$k] = $r[$k] | ConvertFrom-Json -AsHashtable }
                Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    foreach ($k in $script:T_Routes.Keys) { if ($Uri -match $k) { return $script:T_Routes[$k] } }
                    throw "no route: $Uri" } } $Routes
        }
        function script:Finding([string] $Id) { @(Get-TPFindings | Where-Object ControlId -eq $Id)[0] }
    }
    AfterAll { & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $script:OrigGraph }

    Context 'AAD-11.6 cross-tenant inbound trust' {
        It 'inboundTrust omitted is not assessed, not Satisfied' {
            Route @{ 'crossTenantAccessPolicy/default' = '{"isServiceDefault":true}' }
            Invoke-TPCollectAADAuthPolicies 3>$null | Out-Null
            Test-TPControlAADCrossTenantAccess 3>$null | Out-Null
            (Finding 'AAD-11.6').State | Should -Be 'NotApplicable' -Because 'an unread trust setting is not evidence that nothing is trusted'
        }
        It 'both trusts false is Satisfied' {
            Route @{ 'crossTenantAccessPolicy/default' = '{"isServiceDefault":true,"inboundTrust":{"isMfaAccepted":false,"isCompliantDeviceAccepted":false,"isHybridAzureADJoinedDeviceAccepted":false}}' }
            Invoke-TPCollectAADAuthPolicies 3>$null | Out-Null
            Test-TPControlAADCrossTenantAccess 3>$null | Out-Null
            (Finding 'AAD-11.6').State | Should -Be 'Satisfied'
        }
        It 'MFA trusted is a Gap even when the device flag is omitted' {
            Route @{ 'crossTenantAccessPolicy/default' = '{"inboundTrust":{"isMfaAccepted":true}}' }
            Invoke-TPCollectAADAuthPolicies 3>$null | Out-Null
            Test-TPControlAADCrossTenantAccess 3>$null | Out-Null
            (Finding 'AAD-11.6').State | Should -Be 'Gap'
        }
    }

    Context 'AAD-6.3 admin consent workflow' {
        It 'isEnabled omitted is not assessed, not a Gap' {
            Route @{ 'adminConsentRequestPolicy' = '{"version":0,"reviewers":[]}' }
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            Test-TPControlAADAdminConsentWorkflow 3>$null | Out-Null
            (Finding 'AAD-6.3').State | Should -Be 'NotApplicable'
        }
        It 'isEnabled false is a Gap and true is Satisfied' {
            Route @{ 'adminConsentRequestPolicy' = '{"isEnabled":false}' }
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            Test-TPControlAADAdminConsentWorkflow 3>$null | Out-Null
            (Finding 'AAD-6.3').State | Should -Be 'Gap'
            Route @{ 'adminConsentRequestPolicy' = '{"isEnabled":true}' }
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            Test-TPControlAADAdminConsentWorkflow 3>$null | Out-Null
            (Finding 'AAD-6.3').State | Should -Be 'Satisfied'
        }
    }

    Context 'PIM role policy rules' {
        BeforeAll {
            function script:PimPolicy([string] $Rules) {
                Route @{ 'roleManagementPolicies\?' = ('{"value":[{"id":"p1","displayName":"DirectoryRole","scopeId":"/","rules":[' + $Rules + ']}]}') }
                Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
                @((Get-TPRawData -Key 'AAD-IdentityGovernance').Data.PIMRolePolicies)[0]
            }
        }
        It 'an approval rule without isApprovalRequired records unknown, not "not required"' {
            $p = PimPolicy '{"@odata.type":"#microsoft.graph.unifiedRoleManagementPolicyApprovalRule","id":"Approval_EndUser_Assignment","setting":{"approvalStages":[]}}'
            $p.RequiresApproval | Should -BeNullOrEmpty
            $null -eq $p.RequiresApproval | Should -BeTrue
        }
        It 'an approval rule with isApprovalRequired true is recorded' {
            (PimPolicy '{"@odata.type":"#microsoft.graph.unifiedRoleManagementPolicyApprovalRule","id":"Approval_EndUser_Assignment","setting":{"isApprovalRequired":true}}').RequiresApproval | Should -BeTrue
        }
        It 'an authentication-context rule without isEnabled leaves MFA unknown' {
            $p = PimPolicy '{"@odata.type":"#microsoft.graph.unifiedRoleManagementPolicyAuthenticationContextRule","id":"AuthenticationContext_EndUser_Assignment","claimValue":"c1"},{"@odata.type":"#microsoft.graph.unifiedRoleManagementPolicyEnablementRule","id":"Enablement_EndUser_Assignment","enabledRules":["Justification"]}'
            $null -eq $p.AuthContextEnabled | Should -BeTrue
            $null -eq $p.RequiresMFA | Should -BeTrue -Because 'MFA is not on through the enablement rule and the context flag was not returned'
        }
        It 'MFA through the enablement rule stays true when the context flag is omitted' {
            $p = PimPolicy '{"@odata.type":"#microsoft.graph.unifiedRoleManagementPolicyAuthenticationContextRule","id":"AuthenticationContext_EndUser_Assignment"},{"@odata.type":"#microsoft.graph.unifiedRoleManagementPolicyEnablementRule","id":"Enablement_EndUser_Assignment","enabledRules":["MultiFactorAuthentication"]}'
            $p.RequiresMFA | Should -BeTrue
        }
    }
}
