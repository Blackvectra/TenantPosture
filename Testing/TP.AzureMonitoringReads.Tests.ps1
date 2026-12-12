#Requires -Version 7.0
#
# TP.AzureMonitoringReads.Tests.ps1
# TenantPosture
#
# Purpose: The Azure Resource Manager read (Invoke-TPCollectAzureMonitoring)
#   and the two controls that judge it: AAD-10.3 credits a Microsoft Sentinel
#   analytics rule or an Azure Monitor log search alert rule that names each
#   emergency access account, and PVW-3.1 credits the Microsoft Sentinel
#   Microsoft 365 (Office365) data connector. Invoke-RestMethod is mocked with
#   the raw ARM list shapes Microsoft Learn documents (Subscriptions - List,
#   Workspaces - List, Sentinel Onboarding States / Alert Rules / Data
#   Connectors - List, Scheduled Query Rules - List By Subscription), so nothing
#   leaves the machine; the real collector runs, then the real evaluators.
#   Covers: GET only, on management.azure.com only, with the documented
#   api-versions; nextLink followed on the same list, refused on another host
#   or path, cut at the page cap; subscriptions of another tenant, with no
#   tenant, with a non-GUID ID or not active never read further; an empty
#   subscription list is "Azure not visible", never "no Azure"; a 401/403 is
#   Failed with the action and role named, never retried, with no response
#   body kept; a 429 is not retried; the subscription and workspace caps; an
#   unparsable workspace ID is never put in a URL; undocumented rule kinds are
#   counted, never credited; a rule with no action group notifies no one; a
#   negated mention is not counted; every AAD-10.3 and PVW-3.1 verdict; and
#   what raw data keeps (labels and counts, never a query, subscription ID,
#   resource group, workspace name, resource ID or token).
#
# Data keys: sets AAD-IdentityGovernance (fixture: BreakGlassIndicators and an
#   empty Defender XDR rule list); the collector sets Azure-Monitoring.
# Graph / cmdlets: none. Get-TPSignInContext and Get-TPResourceToken are
#   Pester mocks in module scope; Invoke-RestMethod is a Pester mock.

Describe 'Azure Resource Manager reads for AAD-10.3 and PVW-3.1' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'

        $script:Arm    = 'https://management.azure.com'
        $script:Tid    = '6f2c8a10-3b4d-4e5f-8a9b-0c1d2e3f4a5b'
        $script:Other  = '11111111-2222-4333-8444-555555555555'
        $script:S1     = 'a1a1a1a1-0000-4000-8000-000000000001'
        $script:S2     = 'b2b2b2b2-0000-4000-8000-000000000002'
        $script:S3     = 'c3c3c3c3-0000-4000-8000-000000000003'
        $script:Token  = 'fake-arm-token-eyJ0eXAiOiJKV1Qi'
        $script:Secret = 'SECRET-BODY-TEXT Bearer eyJhbGciOiJSUzI1NiJ9'
        $script:Bg1 = [pscustomobject]@{ Id = '3d2c1b0a-9f8e-4d7c-8b6a-5f4e3d2c1b0a'; Upn = 'bg1@contoso.example'; Name = 'Emergency One' }
        $script:Bg2 = [pscustomobject]@{ Id = '7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d'; Upn = 'bg2@contoso.example'; Name = 'Emergency Two' }
        $script:QBoth = "SigninLogs`n| where UserPrincipalName =~ 'bg1@contoso.example' or UserId == '$($script:Bg2.Id)'`n| project TimeGenerated, IPAddress"
        $script:QOne  = "SigninLogs`n| where UserPrincipalName =~ 'BG1@contoso.example'"
        $script:QTwo  = "SigninLogs | where UserId == '$($script:Bg2.Id)'"
        $script:QNeg  = "SigninLogs | where UserPrincipalName !~ 'bg1@contoso.example' | where ResultType == 0"

        # ── Raw ARM shapes (Microsoft Learn response examples) ──────────────
        function script:Page {
            param([object[]] $Items = @(), [string] $NextLink)
            $h = [ordered]@{ value = @($Items | Where-Object { $null -ne $_ }) }
            if ($NextLink) { $h['nextLink'] = $NextLink }
            $h | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        }
        function script:Sub {
            param([string] $Id, [string] $Tenant = $script:Tid, [string] $State = 'Enabled', [switch] $NoTenant)
            $s = [ordered]@{
                id = "/subscriptions/$Id"; authorizationSource = 'RoleBased'; managedByTenants = @(); subscriptionId = $Id; tenantId = $Tenant
                displayName = "SUBNAME-$Id"; state = $State; tags = [ordered]@{ owner = 'secops' }
                subscriptionPolicies = [ordered]@{ locationPlacementId = 'Internal_2014-09-01'; quotaId = 'Internal_2014-09-01'; spendingLimit = 'Off' }
            }
            if ($NoTenant) { $s.Remove('tenantId') }
            $s
        }
        function script:Ws {
            param([string] $Sub, [string] $Rg = 'rg-secops-hidden', [string] $Name = 'law-hidden-one', [switch] $Lower, [string] $RawId)
            $id = if ($RawId) { $RawId }
                  elseif ($Lower) { "/subscriptions/$Sub/resourcegroups/$Rg/providers/microsoft.operationalinsights/workspaces/$Name" }
                  else { "/subscriptions/$Sub/resourceGroups/$Rg/providers/Microsoft.OperationalInsights/workspaces/$Name" }
            [ordered]@{
                properties = [ordered]@{ provisioningState = 'Succeeded'; customerId = 'f0e1d2c3-b4a5-4697-8879-6a5b4c3d2e1f'; sku = [ordered]@{ name = 'PerGB2018' }; retentionInDays = 90 }
                id = $id; name = $Name; type = 'Microsoft.OperationalInsights/workspaces'; location = 'eastus'
            }
        }
        $script:RuleN = 0
        function script:SRule {
            param([string] $Name, [string] $Query, [string] $Kind = 'Scheduled', [object] $Enabled = $true, [switch] $NoEnabled, [switch] $NoQuery)
            $script:RuleN++
            $rid = '{0:x8}-5cd7-4139-a149-9f2736ff2ab5' -f $script:RuleN
            $p = [ordered]@{ displayName = $Name; description = ''; severity = 'High'; enabled = $Enabled; tactics = @('InitialAccess')
                             lastModifiedUtc = '2026-11-02T13:15:30Z' }
            if ($Kind -in @('Scheduled', 'NRT')) {
                $p['query'] = $Query; $p['queryFrequency'] = 'PT5M'; $p['queryPeriod'] = 'PT5M'; $p['triggerOperator'] = 'GreaterThan'
                $p['triggerThreshold'] = 0; $p['suppressionDuration'] = 'PT1H'; $p['suppressionEnabled'] = $false
            } elseif ($Kind -eq 'Fusion') {
                $p['alertRuleTemplateName'] = 'f71aba3d-28fb-450b-b192-4e76a83015c8'
            } elseif ($Kind -eq 'MicrosoftSecurityIncidentCreation') {
                $p['productFilter'] = 'Microsoft Cloud App Security'
            } else {
                $p['query'] = $Query
            }
            if ($NoEnabled) { $p.Remove('enabled') }
            if ($NoQuery) { $p.Remove('query') }
            [ordered]@{ id = "/subscriptions/$($script:S1)/resourceGroups/rg-secops-hidden/providers/Microsoft.OperationalInsights/workspaces/law-hidden-one/providers/Microsoft.SecurityInsights/alertRules/$rid"
                        name = $rid; etag = '"0300bf09-0000-0000-0000-5c37296e0000"'; type = 'Microsoft.SecurityInsights/alertRules'; kind = $Kind; properties = $p }
        }
        function script:AmRule {
            param([string] $Name, [string[]] $Queries, [string] $Kind = 'LogAlert', [object] $Enabled = $true, [object[]] $Groups,
                  [switch] $NoGroups, [switch] $NoActions, [switch] $NoKind)
            $script:RuleN++
            # The comma keeps an empty list a list (an if statement would unroll it to $null).
            $g = if ($PSBoundParameters.ContainsKey('Groups')) { , @($Groups) } else { @("/subscriptions/$($script:S1)/resourcegroups/rg-monitor-hidden/providers/microsoft.insights/actiongroups/ag-hidden") }
            $p = [ordered]@{
                description = 'Sign-in alert'; severity = 1; enabled = $Enabled
                scopes = @("/subscriptions/$($script:S1)/resourceGroups/rg-secops-hidden/providers/Microsoft.OperationalInsights/workspaces/law-hidden-one")
                evaluationFrequency = 'PT5M'; windowSize = 'PT5M'
                criteria = [ordered]@{ allOf = @($Queries | ForEach-Object { [ordered]@{ query = $_; timeAggregation = 'Count'; operator = 'GreaterThan'; threshold = 0
                                                                                       failingPeriods = [ordered]@{ numberOfEvaluationPeriods = 1; minFailingPeriodsToAlert = 1 } } }) }
                autoMitigate = $false; skipQueryValidation = $false
                actions = [ordered]@{ actionGroups = $g; customProperties = [ordered]@{ key11 = 'value11' } }
            }
            if ($Name) { $p['displayName'] = $Name }
            if ($NoGroups) { $p.actions.Remove('actionGroups') }
            if ($NoActions) { $p.Remove('actions') }
            $r = [ordered]@{ id = "/subscriptions/$($script:S1)/resourcegroups/rg-monitor-hidden/providers/microsoft.insights/scheduledqueryrules/sqr-$($script:RuleN)"
                             name = "sqr-$($script:RuleN)"; type = 'microsoft.insights/scheduledqueryrules'; location = 'eastus'; tags = [ordered]@{}; kind = $Kind; properties = $p }
            if ($NoKind) { $r.Remove('kind') }
            $r
        }
        function script:O365 {
            param([string] $Tenant = $script:Tid, [string] $Ex = 'Enabled', [string] $Sp = 'Enabled', [string] $Tm = 'Enabled', [switch] $NoTenant)
            $p = [ordered]@{ tenantId = $Tenant; dataTypes = [ordered]@{ sharePoint = @{ state = $Sp }; exchange = @{ state = $Ex }; teams = @{ state = $Tm } } }
            if ($NoTenant) { $p.Remove('tenantId') }
            [ordered]@{ id = "/subscriptions/$($script:S1)/resourceGroups/rg-secops-hidden/providers/Microsoft.OperationalInsights/workspaces/law-hidden-one/providers/Microsoft.SecurityInsights/dataConnectors/73e01a99-5cd7-4139-a149-9f2736ff2ab5"
                        name = '73e01a99-5cd7-4139-a149-9f2736ff2ab5'; etag = '"0300bf09-0000-0000-0000-5c37296e0000"'; type = 'Microsoft.SecurityInsights/dataConnectors'
                        kind = 'Office365'; properties = $p }
        }
        function script:AadConn {
            [ordered]@{ id = '/subscriptions/x/dataConnectors/aad'; name = 'aad'; etag = '"1"'; type = 'Microsoft.SecurityInsights/dataConnectors'; kind = 'AzureActiveDirectory'
                        properties = [ordered]@{ tenantId = $script:Tid; dataTypes = [ordered]@{ alerts = @{ state = 'Enabled' } } } }
        }
        function script:OnboardedPage {
            Page @([ordered]@{ id = '/subscriptions/x/providers/Microsoft.SecurityInsights/onboardingStates/default'; name = 'default'
                               type = 'Microsoft.SecurityInsights/onboardingStates'; properties = [ordered]@{ customerManagedKey = $false } })
        }

        # ── URLs the collector calls ────────────────────────────────────────
        function script:SubsUrl { "$($script:Arm)/subscriptions?api-version=2022-12-01" }
        function script:WsUrl([string] $Sub) { "$($script:Arm)/subscriptions/$Sub/providers/Microsoft.OperationalInsights/workspaces?api-version=2026-03-01" }
        function script:AmUrl([string] $Sub) { "$($script:Arm)/subscriptions/$Sub/providers/Microsoft.Insights/scheduledQueryRules?api-version=2021-08-01" }
        function script:SiUrl([string] $Sub, [string] $What, [string] $Rg = 'rg-secops-hidden', [string] $Name = 'law-hidden-one') {
            "$($script:Arm)/subscriptions/$Sub/resourceGroups/$Rg/providers/Microsoft.OperationalInsights/workspaces/$Name/providers/Microsoft.SecurityInsights/$What`?api-version=2025-09-01"
        }

        # An Invoke-RestMethod failure as PowerShell 7 reports one: the status on
        # the exception's response and the ARM CloudError body in ErrorDetails.
        function script:HttpError([int] $Status, [string] $Code) {
            $resp = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]$Status)
            $ex = [Microsoft.PowerShell.Commands.HttpResponseException]::new("Response status code does not indicate success: $Status ($([System.Net.HttpStatusCode]$Status)).", $resp)
            $er = [System.Management.Automation.ErrorRecord]::new($ex, 'WebCmdletWebResponseException,Microsoft.PowerShell.Commands.InvokeRestMethodCommand',
                [System.Management.Automation.ErrorCategory]::InvalidOperation, $null)
            $er.ErrorDetails = [System.Management.Automation.ErrorDetails]::new(('{{"error":{{"code":"{0}","message":"The client has no authorization {1} over scope /subscriptions/{2}/resourceGroups/rg-secops-hidden"}}}}' -f $Code, $script:Secret, $script:S1))
            $er
        }

        # One run: module state cleared, the sign-in, the routes.
        function script:New-Run {
            param([AllowNull()] [string] $Mode = 'AppOnly')
            Clear-TPState
            $script:Mode = $Mode
            $script:TokenError = $null
            $script:Routes = @{}
            $script:Calls = [System.Collections.Generic.List[object]]::new()
            $script:Unrouted = [System.Collections.Generic.List[string]]::new()
        }
        # The emergency access accounts as AAD-IdentityGovernance records them,
        # with the Defender XDR rule list read and empty.
        function script:Set-Gov {
            param([object[]] $Accounts = @($script:Bg1, $script:Bg2))
            $rows = @($Accounts | ForEach-Object {
                [ordered]@{ PrincipalId = $_.Id; UPN = $_.Upn; DisplayName = $_.Name; RoleName = 'Global Administrator'; CAExcluded = $true; Synced = $false } })
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data ([ordered]@{
                CollectorId = 'AAD-IdentityGovernance'; CollectedAt = '2026-12-10T08:00:00.0000000Z'; Success = $true
                Data = [ordered]@{
                    BreakGlassIndicators = $rows; DetectionRules = @(); DetectionRulesCheckedIds = @($Accounts | ForEach-Object { $_.Id })
                    SectionStatus = [ordered]@{ BreakGlassIndicators = 'Collected'; DetectionRules = 'Collected' }
                }
            })
        }
        # One subscription with one Sentinel workspace (or none), its rules,
        # connectors and Azure Monitor rules.
        function script:Set-Azure {
            param([object[]] $SentinelRules = @(), [object[]] $AzMonRules = @(), [object[]] $Connectors = @(), [switch] $NoWorkspace)
            $script:Routes[(SubsUrl)] = Page @(Sub $script:S1)
            if ($NoWorkspace) {
                $script:Routes[(WsUrl $script:S1)] = Page @()
            } else {
                $script:Routes[(WsUrl $script:S1)] = Page @(Ws $script:S1)
                $script:Routes[(SiUrl $script:S1 'onboardingStates')] = OnboardedPage
                $script:Routes[(SiUrl $script:S1 'alertRules')] = Page $SentinelRules
                $script:Routes[(SiUrl $script:S1 'dataConnectors')] = Page $Connectors
            }
            $script:Routes[(AmUrl $script:S1)] = Page $AzMonRules
        }
        function script:Collect([hashtable] $P = @{}) { $null = Invoke-TPCollectAzureMonitoring @P; Get-TPRawData -Key 'Azure-Monitoring' }
        function script:Judge {
            Test-TPControlAADBreakGlassMonitoring
            Test-TPControlPurviewSIEMExport
        }
        function script:Find([string] $Cid) { @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0] }
        function script:CallsLike([string] $Like) { @($script:Calls | Where-Object { $_.Uri -like $Like }) }
        function script:Everything {
            # All the run wrote: raw data, exceptions and findings.
            @{ Raw = Get-TPRawData -Key 'Azure-Monitoring'; Ex = @(Get-TPExceptions); F = @(Get-TPFindings) } | ConvertTo-Json -Depth 30
        }

        Mock -ModuleName TenantPosture Get-TPSignInContext {
            [ordered]@{ Mode = $script:Mode; TenantId = $script:Tid; ClientId = '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d'; CertificateThumbprint = ''; Account = '' }
        }
        Mock -ModuleName TenantPosture Get-TPResourceToken {
            if ($script:TokenError) { throw $script:TokenError }
            $script:Token
        }
        Mock -ModuleName TenantPosture Invoke-RestMethod {
            $u = [string]$Uri
            $script:Calls.Add([pscustomobject]@{ Uri = $u; Method = [string]$Method; Auth = [string]$Headers['Authorization']; MaxRedirect = $MaximumRedirection })
            $r = $script:Routes[$u]
            if ($null -eq $r) { $script:Unrouted.Add($u); throw [System.InvalidOperationException]::new('test: no response scripted') }
            if ($r -is [System.Management.Automation.ErrorRecord]) { throw $r }
            if ($r -is [scriptblock]) { return (& $r) }
            return $r
        }
    }

    Context 'Requests and the subscription list' {

        It 'calls only GET on management.azure.com with the documented api-versions, with the ARM token and no redirect' {
            New-Run; Set-Gov
            Set-Azure -SentinelRules @(SRule 'BG sign-in' $script:QBoth) -AzMonRules @(AmRule 'BG' @($script:QOne)) -Connectors @(O365)
            $raw = Collect
            $script:Unrouted | Should -BeNullOrEmpty
            $script:Calls.Count | Should -Be 6
            foreach ($c in $script:Calls) {
                $c.Method | Should -Be 'Get'
                ([uri]$c.Uri).Host | Should -Be 'management.azure.com'
                $c.Auth | Should -Be "Bearer $($script:Token)"
                $c.MaxRedirect | Should -Be 0
            }
            Should -Invoke -ModuleName TenantPosture Get-TPResourceToken -Times 1 -Exactly -Scope It -ParameterFilter { $Resource -ceq 'AzureResourceManager' }
            $raw.Success | Should -BeTrue
            foreach ($s in @('Subscriptions', 'Workspaces', 'SentinelOnboarding', 'SentinelAlertRules', 'SentinelDataConnectors', 'AzureMonitorRules')) {
                $raw.Data.SectionStatus[$s] | Should -Be 'Collected' -Because $s
            }
            (Get-TPCoverage)['Azure-Monitoring'].Status | Should -Be 'Collected'
        }

        It 'follows a nextLink that continues the same list' {
            New-Run; Set-Gov
            $next = "$($script:Arm)/subscriptions?api-version=2022-12-01&%24skiptoken=page2"
            $script:Routes[(SubsUrl)] = Page @(Sub $script:S1) -NextLink $next
            $script:Routes[$next] = Page @(Sub $script:S2)
            foreach ($s in @($script:S1, $script:S2)) { $script:Routes[(WsUrl $s)] = Page @(); $script:Routes[(AmUrl $s)] = Page @() }
            $raw = Collect
            $script:Unrouted | Should -BeNullOrEmpty
            @(CallsLike $next).Count | Should -Be 1
            $raw.Data.SectionStatus['Subscriptions'] | Should -Be 'Collected'
            $raw.Data.Counts.SubscriptionsRead | Should -Be 2
        }

        It 'does not follow a nextLink on <Name>, and the list is Truncated' -ForEach @(
            @{ Name = 'another host';             Link = 'https://management.azure.com.attacker.invalid/subscriptions?api-version=2022-12-01&$skiptoken=x' }
            @{ Name = 'http';                     Link = 'http://management.azure.com/subscriptions?api-version=2022-12-01&$skiptoken=x' }
            @{ Name = 'another path';             Link = 'https://management.azure.com/subscriptions/a1a1a1a1-0000-4000-8000-000000000001/resourceGroups?api-version=2022-12-01' }
            @{ Name = 'a port';                   Link = 'https://management.azure.com:8443/subscriptions?api-version=2022-12-01&$skiptoken=x' }
            @{ Name = 'user information';         Link = 'https://user:@management.azure.com/subscriptions?api-version=2022-12-01&$skiptoken=x' }
        ) {
            New-Run; Set-Gov
            $script:Routes[(SubsUrl)] = Page @(Sub $script:S1) -NextLink $Link
            $script:Routes[(WsUrl $script:S1)] = Page @(); $script:Routes[(AmUrl $script:S1)] = Page @()
            $raw = Collect
            @($script:Calls | Where-Object { $_.Uri -eq $Link }).Count | Should -Be 0
            $script:Unrouted | Should -BeNullOrEmpty
            $raw.Data.SectionStatus['Subscriptions'] | Should -Be 'Truncated'
            $raw.Data.SectionErrors['Subscriptions'] | Should -Match 'nextLink that does not continue the same Azure Resource Manager list was not followed'
            $raw.Data.Counts.SubscriptionsRead | Should -Be 1
        }

        It 'cuts a list at the page cap and marks it Truncated' {
            New-Run; Set-Gov
            $script:Routes[(SubsUrl)] = { Page @(Sub $script:S1) -NextLink "$($script:Arm)/subscriptions?api-version=2022-12-01&%24skiptoken=again" }
            $script:Routes["$($script:Arm)/subscriptions?api-version=2022-12-01&%24skiptoken=again"] = { Page @() -NextLink "$($script:Arm)/subscriptions?api-version=2022-12-01&%24skiptoken=again" }
            $script:Routes[(WsUrl $script:S1)] = Page @(); $script:Routes[(AmUrl $script:S1)] = Page @()
            $raw = Collect @{ MaxPages = 3 }
            @($script:Calls | Where-Object { $_.Uri.StartsWith("$($script:Arm)/subscriptions?") }).Count | Should -Be 3
            $raw.Data.SectionStatus['Subscriptions'] | Should -Be 'Truncated'
            $raw.Data.SectionErrors['Subscriptions'] | Should -Match 'cut at the cap of 3 page\(s\)'
        }

        It 'reads further only Enabled and PastDue subscriptions of the assessed tenant' {
            New-Run; Set-Gov
            $script:Routes[(SubsUrl)] = Page @(
                (Sub $script:S1),
                (Sub $script:S2 -State 'PastDue'),
                (Sub $script:S1),                                               # repeated: counted once
                (Sub $script:S3 -Tenant $script:Other),
                (Sub 'd4d4d4d4-0000-4000-8000-000000000004' -NoTenant),
                (Sub 'not-a-guid/../../x'),
                (Sub 'e5e5e5e5-0000-4000-8000-000000000005' -State 'Warned'),
                (Sub 'f6f6f6f6-0000-4000-8000-000000000006' -State 'Disabled'))
            foreach ($s in @($script:S1, $script:S2)) { $script:Routes[(WsUrl $s)] = Page @(); $script:Routes[(AmUrl $s)] = Page @() }
            $raw = Collect
            $script:Unrouted | Should -BeNullOrEmpty
            foreach ($bad in @($script:S3, 'd4d4d4d4', 'not-a-guid', 'e5e5e5e5', 'f6f6f6f6')) { @(CallsLike "*$bad*").Count | Should -Be 0 -Because $bad }
            $c = $raw.Data.Counts
            $c.SubscriptionsReturned | Should -Be 7
            $c.SubscriptionsOtherTenant | Should -Be 1
            $c.SubscriptionsTenantNotReturned | Should -Be 1
            $c.SubscriptionsInvalidId | Should -Be 1
            $c.SubscriptionsInTenant | Should -Be 4
            $c.SubscriptionsNotActive['Warned'] | Should -Be 1
            $c.SubscriptionsNotActive['Disabled'] | Should -Be 1
            $c.SubscriptionsRead | Should -Be 2
            @($raw.Data.Subscriptions | ForEach-Object { $_.State }) | Should -Be @('Enabled', 'PastDue')
            $sum = & $script:Mod { param($r) Get-TPAzureMonitoringSummary -Raw $r } $raw
            $sum.Subscriptions.Text | Should -Match '2 active subscription\(s\) of this tenant visible to this sign-in were read \(not read: 1 in another tenant; 1 whose tenant was not returned; 1 with an identifier that is not a GUID; 2 not active \(1 Disabled, 1 Warned\)\)'
        }

        It 'reads an empty subscription list as "Azure not visible", never as "no Azure", in both controls with the role named (<Mode>)' -ForEach @(
            @{ Mode = 'AppOnly';         Who = "the app's service principal" }
            @{ Mode = 'Delegated';       Who = 'the signed-in account \(under GDAP' }
            @{ Mode = 'ManagedIdentity'; Who = 'the managed identity \(which reaches only its own tenant\)' }
        ) {
            New-Run -Mode $Mode; Set-Gov
            $script:Routes[(SubsUrl)] = Page @()
            $raw = Collect
            $script:Calls.Count | Should -Be 1
            $raw.Data.SectionStatus['Subscriptions'] | Should -Be 'Collected'
            foreach ($s in @('Workspaces', 'SentinelOnboarding', 'SentinelAlertRules', 'SentinelDataConnectors', 'AzureMonitorRules')) {
                $raw.Data.SectionStatus[$s] | Should -Be 'NotRun'
                $raw.Data.SectionNotRunReason[$s] | Should -Be 'NoInput'
            }
            (Get-TPCoverage)['Azure-Monitoring'].Note | Should -Match 'not visible to this sign-in'
            Judge
            foreach ($cid in @('AAD-10.3', 'PVW-3.1')) {
                $f = Find $cid
                $f.State  | Should -Be 'NotApplicable' -Because $cid
                $f.Detail | Should -Match 'Azure is not visible to this sign-in'
                $f.Detail | Should -Match 'not evidence that the tenant has no Azure subscription'
                $f.Detail | Should -Match 'TenantPosture Azure Monitoring Reader'
                $f.Detail | Should -Match $Who
                $f.Detail | Should -Not -Match 'compliant|no issues found'
            }
        }

        It 'fails a 403 on the subscription list once, names the action and the role, and keeps no response body' {
            New-Run; Set-Gov
            $script:Routes[(SubsUrl)] = HttpError 403 'AuthorizationFailed'
            $raw = Collect
            $script:Calls.Count | Should -Be 1
            $raw.Data.SectionStatus['Subscriptions'] | Should -Be 'Failed'
            $raw.Data.SectionErrors['Subscriptions'] | Should -Match '^HTTP 403 \(AuthorizationFailed\): Azure Resource Manager refused the read\. It needs the Microsoft\.Resources/subscriptions/read permission'
            $raw.Data.SectionErrors['Subscriptions'] | Should -Match 'TenantPosture Azure Monitoring Reader'
            $raw.Data.Counts.RefusedReads | Should -Be 1
            foreach ($s in @('Workspaces', 'SentinelOnboarding', 'SentinelAlertRules', 'SentinelDataConnectors', 'AzureMonitorRules')) {
                $raw.Data.SectionNotRunReason[$s] | Should -Be 'PrerequisiteFailed'
                $raw.Data.SectionPrerequisite[$s] | Should -Be 'Azure-Monitoring'
            }
            (Get-TPCoverage)['Azure-Monitoring'].Status | Should -Be 'Failed'
            Judge
            foreach ($cid in @('AAD-10.3', 'PVW-3.1')) {
                $f = Find $cid
                $f.State  | Should -Be 'NotApplicable'
                $f.Detail | Should -Match "assigned to the app's service principal"
            }
            $all = Everything
            $all | Should -Not -Match 'SECRET-BODY-TEXT|eyJ|rg-secops-hidden|no authorization'
            $all | Should -Not -Match $script:S1
        }

        It 'fails a 403 on one rule list without failing the others, and credits nothing from it' {
            New-Run; Set-Gov
            Set-Azure -Connectors @(O365)
            $script:Routes[(SiUrl $script:S1 'alertRules')] = HttpError 403 'AuthorizationFailed'
            $raw = Collect
            @(CallsLike '*alertRules*').Count | Should -Be 1
            $raw.Data.SectionStatus['SentinelAlertRules'] | Should -Be 'Failed'
            $raw.Data.SectionErrors['SentinelAlertRules'] | Should -Match '1 of 1 rule lists failed: HTTP 403 \(AuthorizationFailed\).*Microsoft\.SecurityInsights/alertRules/read'
            $raw.Data.SectionStatus['SentinelDataConnectors'] | Should -Be 'Collected'
            $raw.Data.SectionStatus['AzureMonitorRules'] | Should -Be 'Collected'
            (Get-TPCoverage)['Azure-Monitoring'].Status | Should -Be 'Partial'
            Judge
            (Find 'AAD-10.3').State | Should -Be 'NotApplicable'
            (Find 'AAD-10.3').Detail | Should -Match 'Microsoft Sentinel rules were not read in full'
            (Find 'PVW-3.1').State | Should -Be 'Satisfied'
            Everything | Should -Not -Match 'SECRET-BODY-TEXT'
        }

        It 'does not retry a 429' {
            New-Run; Set-Gov
            $script:Routes[(SubsUrl)] = HttpError 429 'TooManyRequests'
            $raw = Collect
            $script:Calls.Count | Should -Be 1
            $raw.Data.SectionErrors['Subscriptions'] | Should -Be 'HTTP 429 (TooManyRequests): Azure Resource Manager throttled the read; it was not retried.'
        }

        It 'requests no token and makes no request when the sign-in mode is not known' {
            New-Run -Mode $null; Set-Gov
            $raw = Collect
            $script:Calls.Count | Should -Be 0
            Should -Invoke -ModuleName TenantPosture Get-TPResourceToken -Times 0 -Exactly -Scope It
            $raw.Data.SectionStatus['Subscriptions'] | Should -Be 'Failed'
            $raw.Data.SectionErrors['Subscriptions'] | Should -Match 'sign-in mode of this run is not known'
            Judge
            (Find 'AAD-10.3').State | Should -Be 'NotApplicable'
            (Find 'PVW-3.1').State | Should -Be 'NotApplicable'
        }

        It "records a token failure in the token helper's own words and makes no request" {
            New-Run; Set-Gov
            $script:TokenError = & $script:Mod { New-TPResourceTokenError 'no Azure Resource Manager token: the sign-in was cancelled' }
            $raw = Collect
            $script:Calls.Count | Should -Be 0
            $raw.Data.SectionStatus['Subscriptions'] | Should -Be 'Failed'
            $raw.Data.SectionErrors['Subscriptions'] | Should -Be 'no token: no Azure Resource Manager token: the sign-in was cancelled'
        }

        It 'reads at most MaxSubscriptions subscriptions and marks the list Truncated' {
            New-Run; Set-Gov
            $script:Routes[(SubsUrl)] = Page @((Sub $script:S2), (Sub $script:S1))
            $script:Routes[(WsUrl $script:S1)] = Page @(); $script:Routes[(AmUrl $script:S1)] = Page @()
            $raw = Collect @{ MaxSubscriptions = 1 }
            $script:Unrouted | Should -BeNullOrEmpty
            @(CallsLike "*$($script:S2)*").Count | Should -Be 0 -Because 'the order is by subscription ID, so the first is stable'
            $raw.Data.SectionStatus['Subscriptions'] | Should -Be 'Truncated'
            $raw.Data.Counts.SubscriptionsOverCap | Should -Be 1
            $sum = & $script:Mod { param($r) Get-TPAzureMonitoringSummary -Raw $r } $raw
            $sum.Subscriptions.State | Should -Be 'Incomplete'
            $sum.AzureMonitor.State | Should -Be 'Incomplete'
        }

        It 'reads at most MaxWorkspaces workspaces and marks the workspaces Truncated' {
            New-Run; Set-Gov
            Set-Azure -Connectors @(O365)
            $script:Routes[(WsUrl $script:S1)] = Page @((Ws $script:S1), (Ws $script:S1 -Name 'law-hidden-two'))
            $raw = Collect @{ MaxWorkspaces = 1 }
            $script:Unrouted | Should -BeNullOrEmpty
            @(CallsLike '*law-hidden-two*').Count | Should -Be 0
            $raw.Data.Counts.WorkspacesFound | Should -Be 2
            $raw.Data.Counts.WorkspacesOverCap | Should -Be 1
            $raw.Data.SectionStatus['Workspaces'] | Should -Be 'Truncated'
            $raw.Data.SectionErrors['Workspaces'] | Should -Match '1 workspace\(s\) over the cap of 1 were not read'
            Judge
            (Find 'PVW-3.1').State | Should -Be 'Satisfied' -Because 'a connector read in full in one workspace is evidence, whatever the others hold'
        }

        It 'never puts a workspace resource ID that does not parse, or names another subscription, in a URL' {
            New-Run; Set-Gov
            Set-Azure
            $script:Routes[(WsUrl $script:S1)] = Page @(
                (Ws $script:S1 -Lower),
                (Ws $script:S1 -RawId "/subscriptions/$($script:S1)/resourceGroups/rg%2F..%2Fx/providers/Microsoft.OperationalInsights/workspaces/law?x=1"),
                (Ws $script:S1 -RawId "/subscriptions/$($script:S2)/resourceGroups/rg-two/providers/Microsoft.OperationalInsights/workspaces/law-two"),
                (Ws $script:S1 -RawId "/subscriptions/$($script:S1)/resourceGroups/rg-three/providers/Microsoft.Storage/storageAccounts/st"))
            $raw = Collect
            $script:Unrouted | Should -BeNullOrEmpty
            @(CallsLike '*SecurityInsights*').Count | Should -Be 3 -Because 'only the one valid workspace is read (onboarding, rules, connectors)'
            $raw.Data.Counts.WorkspacesFound | Should -Be 1
            $raw.Data.Counts.WorkspacesInvalidId | Should -Be 3
            $raw.Data.SectionStatus['Workspaces'] | Should -Be 'Truncated'
        }

        It 'reads an onboarding state of 404 as unknown, never as not onboarded' {
            New-Run; Set-Gov
            Set-Azure
            $script:Routes[(SiUrl $script:S1 'onboardingStates')] = HttpError 404 'ResourceNotFound'
            $raw = Collect
            @(CallsLike '*alertRules*').Count | Should -Be 0
            $raw.Data.Workspaces[0].Sentinel | Should -Be 'Unknown'
            $raw.Data.Counts.SentinelOnboardingUnknown | Should -Be 1
            $raw.Data.SectionStatus['SentinelOnboarding'] | Should -Be 'Failed'
            $raw.Data.SectionNotRunReason['SentinelAlertRules'] | Should -Be 'PrerequisiteFailed'
            Judge
            (Find 'PVW-3.1').State | Should -Be 'NotApplicable'
            (Find 'PVW-3.1').Title | Should -Not -Match 'Manual review'
            (Find 'PVW-3.1').Detail | Should -Match 'not read in full'
        }

        It 'reads a workspace with no default onboarding state as not onboarded, and reads no rules or connectors there' {
            New-Run; Set-Gov
            Set-Azure
            $script:Routes[(SiUrl $script:S1 'onboardingStates')] = Page @()
            $raw = Collect
            @(CallsLike '*alertRules*').Count | Should -Be 0
            @(CallsLike '*dataConnectors*').Count | Should -Be 0
            $raw.Data.Counts.SentinelNotOnboarded | Should -Be 1
            $raw.Data.SectionNotRunReason['SentinelDataConnectors'] | Should -Be 'NoInput'
            Judge
            (Find 'PVW-3.1').Title | Should -Match '\(Manual review required\)'
            (Find 'PVW-3.1').Detail | Should -Match '^This control requires manual verification'
        }

        It 'reads no rule list when the emergency access accounts are <Case>, but still reads the connectors' -ForEach @(
            @{ Case = 'not collected'; Reason = 'PrerequisiteNotRun' }
            @{ Case = 'none';          Reason = 'NoInput' }
        ) {
            New-Run
            if ($Case -eq 'none') { Set-Gov -Accounts @() }
            Set-Azure -Connectors @(O365)
            $raw = Collect
            @(CallsLike '*alertRules*').Count | Should -Be 0
            @(CallsLike '*scheduledQueryRules*').Count | Should -Be 0
            @(CallsLike '*dataConnectors*').Count | Should -Be 1
            foreach ($s in @('SentinelAlertRules', 'AzureMonitorRules')) { $raw.Data.SectionNotRunReason[$s] | Should -Be $Reason }
            if ($Reason -ne 'NoInput') { $raw.Data.SectionPrerequisite['SentinelAlertRules'] | Should -Be 'AAD-IdentityGovernance' }
            @($raw.Data.BreakGlassCheckedIds).Count | Should -Be 0
            Test-TPControlPurviewSIEMExport
            (Find 'PVW-3.1').State | Should -Be 'Satisfied'
        }
    }

    Context 'What raw data keeps' {

        It 'keeps labels, states and counts, never a query, subscription ID, resource group, workspace name, resource ID, action group or token' {
            New-Run; Set-Gov
            Set-Azure -SentinelRules @((SRule 'BG sign-in' $script:QBoth), (SRule 'Fusion' '' -Kind 'Fusion')) `
                      -AzMonRules @(AmRule 'BG alert' @($script:QOne, $script:QTwo)) -Connectors @((O365), (AadConn))
            $raw = Collect
            Judge
            $all = Everything
            $all | Should -Not -Match 'SigninLogs|UserPrincipalName|project TimeGenerated'
            $all | Should -Not -Match 'rg-secops-hidden|rg-monitor-hidden|law-hidden-one|ag-hidden|sqr-\d|SUBNAME|alertRules/|dataConnectors/|f0e1d2c3'
            $all | Should -Not -Match "$($script:S1)|eyJ0eXAi|fake-arm-token"
            $raw.Data.Subscriptions[0].Subscription | Should -Be 'subscription 1'
            $raw.Data.Workspaces[0].Workspace | Should -Be 'workspace 1'
            $raw.Data.Workspaces[0].Subscription | Should -Be 'subscription 1'
            $r = $raw.Data.SentinelRules[0]
            @($r.Keys) | Should -Be @('Surface', 'Workspace', 'DisplayName', 'Kind', 'Enabled', 'QueryRead', 'MatchedPrincipalIds', 'NotCountedPrincipalIds')
            $a = $raw.Data.AzureMonitorRules[0]
            @($a.Keys) | Should -Be @('Surface', 'Subscription', 'DisplayName', 'Kind', 'Enabled', 'HasActionGroup', 'QueryRead', 'MatchedPrincipalIds', 'NotCountedPrincipalIds')
            $a.HasActionGroup | Should -BeTrue
            @($a.MatchedPrincipalIds) | Should -Be @($script:Bg1.Id, $script:Bg2.Id)
            @($raw.Data.Office365Connectors).Count | Should -Be 1
            @($raw.Data.Office365Connectors[0].Keys) | Should -Be @('Workspace', 'ExchangeState', 'SharePointState', 'TeamsState', 'TenantMatches')
            $raw.Data.DataConnectorKinds['AzureActiveDirectory'] | Should -Be 1
            $raw.Data.SentinelRuleKinds['Fusion'] | Should -Be 1
            @($raw.Data.BreakGlassCheckedIds) | Should -Be @($script:Bg1.Id, $script:Bg2.Id)
        }

        It 'gives the same verdicts when the raw data is replayed from a results file' {
            New-Run; Set-Gov
            Set-Azure -SentinelRules @(SRule 'BG sign-in' $script:QOne) -Connectors @(O365)
            $raw = Collect
            Judge
            $before = @((Find 'AAD-10.3').State, (Find 'PVW-3.1').State)
            $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
            $replayAz = $raw | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
            $replayGov = $gov | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
            Clear-TPState
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data $replayGov
            Set-TPRawData -Key 'Azure-Monitoring' -Data $replayAz
            Judge
            @((Find 'AAD-10.3').State, (Find 'PVW-3.1').State) | Should -Be $before
            $before | Should -Be @('Partial', 'Satisfied')
        }
    }

    Context 'AAD-10.3' {

        It 'is Satisfied when a Microsoft Sentinel analytics rule names every account' {
            New-Run; Set-Gov
            Set-Azure -SentinelRules @(SRule 'BG sign-in' $script:QBoth)
            $null = Collect; Judge
            $f = Find 'AAD-10.3'
            $f.State | Should -Be 'Satisfied'
            $f.Severity | Should -Be 'Informational'
            $f.Detail | Should -Match "Emergency One \(bg1@contoso\.example\) by 'BG sign-in' \(Microsoft Sentinel, workspace 1\)"
            $f.Detail | Should -Match "Emergency Two \(bg2@contoso\.example\) by 'BG sign-in' \(Microsoft Sentinel, workspace 1\)"
            $f.Detail | Should -Match 'receives the Microsoft Entra sign-in logs'
            $f.CurrentValue | Should -Be 'Emergency access accounts named in an enabled alert rule: 2 of 2'
        }

        It 'is Satisfied when an Azure Monitor log search alert rule with an action group names every account (<Case>)' -ForEach @(
            @{ Case = 'kind LogAlert' }
            @{ Case = 'no kind returned (LogAlert is the default)' }
        ) {
            New-Run; Set-Gov
            Set-Azure -NoWorkspace -AzMonRules @(AmRule 'BG alert' @($script:QBoth) -NoKind:($Case -like 'no kind*'))
            $raw = Collect
            $raw.Data.SectionNotRunReason['SentinelAlertRules'] | Should -Be 'NoInput'
            Judge
            $f = Find 'AAD-10.3'
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match "by 'BG alert' \(Azure Monitor, subscription 1\)"
            (Find 'PVW-3.1').Title | Should -Match 'Manual review required' -Because 'no workspace means no connector; the read was complete'
        }

        It 'is Partial when a rule names one account and the other is named by none, every surface read in full' {
            New-Run; Set-Gov
            Set-Azure -SentinelRules @((SRule 'BG one' $script:QOne), (SRule 'Fusion' '' -Kind 'Fusion'))
            $null = Collect; Judge
            $f = Find 'AAD-10.3'
            $f.State | Should -Be 'Partial'
            $f.Severity | Should -Be ((& $script:Mod { Get-TPControlById -ControlId 'AAD-10.3' }).Severity)
            $f.Detail | Should -Match "Named in an enabled rule: Emergency One \(bg1@contoso\.example\) by 'BG one' \(Microsoft Sentinel, workspace 1\)\. Not named in any enabled rule: Emergency Two \(bg2@contoso\.example\)"
            $f.Remediation | Should -Not -BeNullOrEmpty
            $f.CurrentValue | Should -Be 'Emergency access accounts named in an enabled alert rule: 1 of 2'
        }

        It 'does not count a negated mention, and says so' {
            New-Run; Set-Gov
            Set-Azure -SentinelRules @((SRule 'Not BG' $script:QNeg), (SRule 'BG two' $script:QTwo))
            $raw = Collect
            @($raw.Data.SentinelRules[0].NotCountedPrincipalIds) | Should -Be @($script:Bg1.Id)
            @($raw.Data.SentinelRules[0].MatchedPrincipalIds).Count | Should -Be 0
            Judge
            $f = Find 'AAD-10.3'
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match "Emergency One \(bg1@contoso\.example\) is mentioned in 'Not BG' \(Microsoft Sentinel, workspace 1\) only where the mention is not counted"
        }

        It 'does not credit an Azure Monitor rule that names no action group, nor one whose action groups were not returned' {
            New-Run; Set-Gov
            Set-Azure -NoWorkspace -AzMonRules @((AmRule 'BG empty' @($script:QOne) -Groups @()), (AmRule 'BG unknown' @($script:QTwo) -NoGroups))
            $raw = Collect
            $raw.Data.AzureMonitorRules[0].HasActionGroup | Should -BeFalse
            $raw.Data.AzureMonitorRules[1].HasActionGroup | Should -BeNullOrEmpty
            Judge
            $f = Find 'AAD-10.3'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match "is named in 'BG empty' \(Azure Monitor, subscription 1\), which names no action group, so it notifies no one"
            $f.Detail | Should -Match "'BG unknown' \(Azure Monitor, subscription 1\) did not return its action groups"
            $f.Detail | Should -Not -Match 'compliant'
        }

        It 'counts a rule of an undocumented kind and never credits it' {
            New-Run; Set-Gov
            Set-Azure -SentinelRules @(SRule 'BG nrt' $script:QBoth -Kind 'NRT') -AzMonRules @(AmRule 'BG simple' @($script:QBoth) -Kind 'SimpleLogAlert')
            $raw = Collect
            $raw.Data.SentinelRuleKinds['NRT'] | Should -Be 1
            $raw.Data.AzureMonitorRuleKinds['SimpleLogAlert'] | Should -Be 1
            Judge
            $f = Find 'AAD-10.3'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match "is of kind 'NRT', which the API version read does not document, so it is not credited"
            $f.Detail | Should -Match "is of kind 'SimpleLogAlert'"
            $f.Detail | Should -Match 'counted, not credited: Microsoft Sentinel NRT \(1\), Azure Monitor SimpleLogAlert \(1\)'
        }

        It 'does not credit a rule that is not enabled, a LogToMetric rule, or one whose enabled state was not returned' {
            New-Run; Set-Gov
            Set-Azure -SentinelRules @((SRule 'BG off' $script:QOne -Enabled $false), (SRule 'BG unknown' $script:QTwo -NoEnabled)) `
                      -AzMonRules @(AmRule 'BG metric' @($script:QBoth) -Kind 'LogToMetric')
            $null = Collect; Judge
            $f = Find 'AAD-10.3'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match "is named in 'BG off' \(Microsoft Sentinel, workspace 1\), which is not enabled"
            $f.Detail | Should -Match "'BG unknown' \(Microsoft Sentinel, workspace 1\) did not return whether it is enabled"
            $f.Detail | Should -Match "'BG metric' \(Azure Monitor, subscription 1\), a LogToMetric rule, which writes a metric and raises no alert"
        }

        It 'does not credit a rule from a list not read in full, and a part-read surface blocks Partial' {
            New-Run; Set-Gov
            Set-Azure -AzMonRules @(AmRule 'BG one' @($script:QOne))
            $script:Routes[(SiUrl $script:S1 'alertRules')] = Page @(SRule 'BG two' $script:QTwo) -NextLink 'https://elsewhere.invalid/x?api-version=2025-09-01'
            $raw = Collect
            $raw.Data.SectionStatus['SentinelAlertRules'] | Should -Be 'Truncated'
            Judge
            $f = Find 'AAD-10.3'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match "'BG two' \(Microsoft Sentinel, workspace 1\) is enabled, but its list was not read in full"
            $f.Detail | Should -Match 'Microsoft Sentinel rules were not read in full'
        }

        It 'is never a Gap when a tenant read in full has no rule naming any account' {
            New-Run; Set-Gov
            Set-Azure -SentinelRules @(SRule 'Other' 'SigninLogs | where ResultType == 50126') -AzMonRules @()
            $null = Collect; Judge
            $f = Find 'AAD-10.3'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'not named in any enabled rule read: Emergency One'
            $f.Detail | Should -Match 'Each list shows only the rules the signed-in account or app is permitted to see'
        }

        It 'names -SkipAzure when the operator skipped the read' {
            New-Run; Set-Gov
            Register-TPCoverage -Family 'Azure-Monitoring' -Status 'Skipped' -Note 'Skipped for this run with -SkipAzure.'
            Judge
            (Find 'AAD-10.3').Detail | Should -Match 'Azure was not read in this run: skipped with -SkipAzure'
            (Find 'PVW-3.1').Detail | Should -Match 'Azure was not read in this run: skipped with -SkipAzure'
            (Find 'PVW-3.1').State | Should -Be 'NotApplicable'
        }

        It 'reads an older results file with no Azure read as not read, never as no rule' {
            New-Run; Set-Gov
            Judge
            $f = Find 'AAD-10.3'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Microsoft Sentinel analytics rules and Azure Monitor log search alert rules were not read\. Azure was not read in this run \(the Azure read was not run or not selected, or this results file is from before the read\)'
        }
    }

    Context 'PVW-3.1' {

        It 'is Satisfied by an Office365 connector of this tenant with Exchange, SharePoint and Teams Enabled, and says what it covers' {
            New-Run; Set-Gov
            Set-Azure -Connectors @((AadConn), (O365))
            $null = Collect; Judge
            $f = Find 'PVW-3.1'
            $f.State | Should -Be 'Satisfied'
            $f.Severity | Should -Be 'Informational'
            $f.CurrentValue | Should -Be 'Microsoft 365 data connector with Exchange, SharePoint and Teams Enabled: workspace 1'
            $f.Detail | Should -Match 'carries Exchange, SharePoint/OneDrive and Teams audit records only'
        }

        It 'is the manual-review NotApplicable, never a Gap, when the read was complete and <Case>' -ForEach @(
            @{ Case = 'one data type is Disabled';   Conn = { O365 -Tm 'Disabled' };              Seen = 'Teams Disabled, this tenant' }
            @{ Case = 'it connects another tenant';  Conn = { O365 -Tenant $script:Other };       Seen = 'another tenant' }
            @{ Case = 'its tenant is not returned';  Conn = { O365 -NoTenant };                   Seen = 'tenant not returned' }
            @{ Case = 'there is no Office365 connector'; Conn = { AadConn };                       Seen = 'no Office365 data connector was found' }
        ) {
            New-Run; Set-Gov
            Set-Azure -Connectors @(& $Conn)
            $null = Collect; Judge
            $f = Find 'PVW-3.1'
            $f.State | Should -Be 'NotApplicable'
            $f.Title | Should -Match '\(Manual review required\)'
            $f.Detail | Should -Match ([regex]::Escape($Seen))
            $f.Remediation | Should -Not -BeNullOrEmpty
        }

        It 'is not assessed when the connector lists were not read in full' {
            New-Run; Set-Gov
            Set-Azure
            $script:Routes[(SiUrl $script:S1 'dataConnectors')] = HttpError 403 'AuthorizationFailed'
            $null = Collect; Judge
            $f = Find 'PVW-3.1'
            $f.State | Should -Be 'NotApplicable'
            $f.Title | Should -Not -Match 'Manual review'
            $f.Detail | Should -Match 'were not read in full, so whether the audit log reaches Microsoft Sentinel was not assessed'
            $f.Detail | Should -Match 'TenantPosture Azure Monitoring Reader'
        }
    }

    Context 'The role, the URL rule and the wiring' {

        It 'defines a custom role of six read actions and no data action, with placeholder scopes' {
            $role = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Onboard' 'TenantPosture-AzureMonitoringReader.json') -Raw | ConvertFrom-Json
            $role.Name | Should -Be 'TenantPosture Azure Monitoring Reader'
            $role.IsCustom | Should -BeTrue
            @($role.Actions) | Should -Be @(
                'Microsoft.Resources/subscriptions/read'
                'Microsoft.OperationalInsights/workspaces/read'
                'Microsoft.SecurityInsights/onboardingStates/read'
                'Microsoft.SecurityInsights/alertRules/read'
                'Microsoft.SecurityInsights/dataConnectors/read'
                'Microsoft.Insights/ScheduledQueryRules/Read')
            @($role.NotActions).Count | Should -Be 0
            @($role.DataActions).Count | Should -Be 0
            @($role.NotDataActions).Count | Should -Be 0
            foreach ($s in @($role.AssignableScopes)) { $s | Should -Match 'REPLACE' }
            (& $script:Mod { Get-TPAzureReadRoleName }) | Should -Be $role.Name
        }

        It 'accepts only an https management.azure.com subscription URL with an api-version: <Uri>' -ForEach @(
            @{ Uri = 'https://management.azure.com/subscriptions?api-version=2022-12-01'; Ok = $true }
            @{ Uri = 'https://management.azure.com/subscriptions/a1a1a1a1-0000-4000-8000-000000000001/providers/Microsoft.Insights/scheduledQueryRules?api-version=2021-08-01&$skipToken=x'; Ok = $true }
            @{ Uri = 'https://MANAGEMENT.azure.com/subscriptions?api-version=2022-12-01'; Ok = $true }
            @{ Uri = 'https://management.azure.com/subscriptions'; Ok = $false }
            @{ Uri = 'https://management.azure.com/providers/Microsoft.Resources?api-version=2022-12-01'; Ok = $false }
            @{ Uri = 'https://management.azure.com/tenants?api-version=2022-12-01'; Ok = $false }
            @{ Uri = 'https://graph.microsoft.com/subscriptions?api-version=2022-12-01'; Ok = $false }
            @{ Uri = 'https://management.azure.com.evil.invalid/subscriptions?api-version=2022-12-01'; Ok = $false }
            @{ Uri = 'http://management.azure.com/subscriptions?api-version=2022-12-01'; Ok = $false }
            @{ Uri = 'https://management.azure.com:444/subscriptions?api-version=2022-12-01'; Ok = $false }
            @{ Uri = 'https://:@management.azure.com/subscriptions?api-version=2022-12-01'; Ok = $false }
            @{ Uri = 'https://management.azure.com/subscriptions?api-version=2022-12-01#frag'; Ok = $false }
            @{ Uri = "https://management.azure.com/subscriptions?api-version=2022-12-01`n"; Ok = $false }
            @{ Uri = 'https://management.azure.com/subscriptions/x y?api-version=2022-12-01'; Ok = $false }
            @{ Uri = ''; Ok = $false }
        ) {
            (& $script:Mod { param($u) Test-TPArmRequestUri -Uri $u } $Uri) | Should -Be $Ok
        }

        It 'calls Invoke-RestMethod only with -Method Get, and never with a request body' {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Collectors' 'Azure' 'Invoke-TPCollectAzureMonitoring.ps1') -Raw
            $calls = @([regex]::Matches($src, '(?m)^(?!\s*#).*\bInvoke-RestMethod\b.*$') | ForEach-Object { $_.Value })
            @($calls).Count | Should -Be 1
            $calls[0] | Should -Match '-Method Get\b'
            $calls[0] | Should -Not -Match '-Body\b'
        }

        It 'is brought in by selecting AAD-10.3 or PVW-3.1, and not by another control' {
            foreach ($cid in @('AAD-10.3', 'PVW-3.1')) {
                $sel = & $script:Mod { param($c) Resolve-TPControlSelection -Include $c } $cid
                @($sel.Collectors) | Should -Contain 'Invoke-TPCollectAzureMonitoring' -Because $cid
            }
            $other = & $script:Mod { Resolve-TPControlSelection -Include 'AAD-8.1' }
            @($other.Collectors) | Should -Not -Contain 'Invoke-TPCollectAzureMonitoring'
        }
    }
}
