#Requires -Version 7.6
#
# Invoke-TPCollectAzureMonitoring.ps1
# TenantPosture
#
# Purpose: Read, through Azure Resource Manager, the Microsoft Sentinel
#   analytics rules and data connectors and the Azure Monitor log search alert
#   rules in the assessed tenant's subscriptions, so AAD-10.3 can credit an
#   alert on an emergency access account's sign-in configured there and
#   PVW-3.1 can credit the Microsoft 365 (Office365) data connector.
#
# READ-ONLY: GET list calls only. Nothing is changed in the tenant or in Azure.
#
# Sets raw data key: 'Azure-Monitoring'
#   Data.SignInMode      Delegated | AppOnly | ManagedIdentity | $null (not known)
#   Data.Limits          MaxSubscriptions, MaxWorkspaces, MaxPages
#   Data.Counts          subscriptions returned, in another tenant, with no
#                        tenant, with an identifier that is not a GUID, of this
#                        tenant, not active (by state), over the cap and read;
#                        workspaces found, with an unparsable ID, over the cap;
#                        Sentinel onboarded / not onboarded / unknown; lists
#                        read in full per read; RefusedReads (401 and 403)
#   Data.Subscriptions   one row per subscription read: an ordinal label
#                        ('subscription 1'), its state and the status of its
#                        workspace and Azure Monitor rule lists
#   Data.Workspaces      one row per workspace read: an ordinal label, its
#                        subscription's label, Sentinel Onboarded | NotOnboarded
#                        | Unknown, and the status of its rule and connector lists
#   Data.SentinelRules, Data.AzureMonitorRules
#                        one row per rule: Surface, the label of its workspace
#                        or subscription, DisplayName, Kind, Enabled ($true,
#                        $false or $null when not returned as a boolean),
#                        HasActionGroup (Azure Monitor only, same tri-state),
#                        QueryRead, MatchedPrincipalIds, NotCountedPrincipalIds
#   Data.SentinelRuleKinds, Data.AzureMonitorRuleKinds, Data.DataConnectorKinds
#                        counts by kind as returned (undocumented kinds included)
#   Data.Office365Connectors  one row per Office365 data connector: workspace
#                        label, ExchangeState, SharePointState, TeamsState,
#                        TenantMatches ($null when tenantId was not returned)
#   Data.BreakGlassCheckedIds  the accounts the rules were matched against
#   Data.SectionStatus   Subscriptions, Workspaces, SentinelOnboarding,
#                        SentinelAlertRules, SentinelDataConnectors,
#                        AzureMonitorRules: NotRun | Collected | Truncated | Failed
#   Data.SectionErrors, Data.SectionNotRunReason, Data.SectionPrerequisite
#   Never kept: a rule's query text, a subscription ID, a resource group or
#   workspace name, a resource ID, a response body or a token.
# Consumes: AAD-IdentityGovernance (Data.BreakGlassIndicators, through
#   Get-TPBreakGlassMatchTerms); the run's sign-in (Get-TPSignInContext).
#
# Endpoints (GET, on the Azure Resource Manager host of the run's cloud only,
# Get-TPArmHost: https://management.azure.com, or
# https://management.usgovcloudapi.net in GCC High and DoD, not yet confirmed
# on a live tenant; nextLink followed only on that host and the same path, up
# to -MaxPages pages, else Truncated):
#   /subscriptions?api-version=2022-12-01
#     (Learn, "Subscriptions - List":
#     https://learn.microsoft.com/rest/api/resources/subscriptions/list).
#     Only subscriptions whose tenantId is the assessed tenant are read
#     further, and of those only states in which resources run: Enabled and
#     PastDue (Learn, "Azure subscription states": a Warned subscription's
#     resources go offline; a Disabled one's services are disabled).
#   /subscriptions/{id}/providers/Microsoft.OperationalInsights/workspaces?api-version=2026-03-01
#     (Learn, "Workspaces - List":
#     https://learn.microsoft.com/rest/api/loganalytics/workspaces/list)
#   {workspace}/providers/Microsoft.SecurityInsights/onboardingStates?api-version=2025-09-01
#     onboarded when an entry named 'default' exists (Learn, "Sentinel
#     Onboarding States - List"; no nextLink is documented, so one is not
#     followed and the state is Unknown)
#   {workspace}/providers/Microsoft.SecurityInsights/alertRules?api-version=2025-09-01
#     (Learn, "Alert Rules - List": Scheduled, Fusion and
#     MicrosoftSecurityIncidentCreation; properties.displayName, .enabled and,
#     for Scheduled, .query)
#   {workspace}/providers/Microsoft.SecurityInsights/dataConnectors?api-version=2025-09-01
#     (Learn, "Data Connectors - List": kind Office365 carries
#     properties.tenantId and properties.dataTypes.{exchange,sharePoint,teams}.state)
#   /subscriptions/{id}/providers/Microsoft.Insights/scheduledQueryRules?api-version=2021-08-01
#     (Learn, "Scheduled Query Rules - List By Subscription": kind LogAlert or
#     LogToMetric, properties.displayName, .enabled, .criteria.allOf[].query,
#     .actions.actionGroups)
#   Every identifier taken from a response is validated before it goes into a
#   URL (a subscription ID must be a GUID; a workspace resource ID must parse
#   into subscription, resource group and workspace, each segment matching
#   ^[A-Za-z0-9._()-]{1,90}$) and escaped with [uri]::EscapeDataString.
# Token: Get-TPResourceToken -Resource AzureResourceManager (scope
#   https://management.azure.com/.default, or the Azure Government host's),
#   in every sign-in mode.
# Permission: Azure RBAC, not a Graph permission. The custom role
#   Onboard/TenantPosture-AzureMonitoringReader.json carries the six read
#   actions these calls need and no data action; it is assigned to the
#   signed-in account, the app's service principal or the managed identity on
#   each subscription or a management group. The tool never creates or
#   assigns a role. A 401 or 403 is Failed with the action named, never
#   retried and never answered from a broader endpoint; a 429 is not retried.
#
# The rule reads run only when the emergency access accounts are known
# (Get-TPBreakGlassMatchTerms); the match is local and nothing about an account
# is sent in a request. Each query is matched with Get-TPQueryAccountMention,
# as the Defender XDR custom detection rules are, and dropped.
#
# NIST SP 800-53: AU-6 (audit record review), SI-4 (system monitoring)
# MITRE ATT&CK:   T1078.004 (Valid Accounts: Cloud Accounts)
#

# The Azure Resource Manager host name of the run's cloud
# (AzureResourceManagerHost of Get-TPRunCloud): management.azure.com, or
# management.usgovcloudapi.net in GCC High and DoD.
function Get-TPArmHost {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return ([uri][string](Get-TPRunCloud).AzureResourceManagerHost).Host
}
$script:TPArmGuidPattern = '\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z'
# The errors this file raises itself; their messages are recorded as written.
$script:TPArmOwnErrors = @('the response carried no value collection', 'refused: not an Azure Resource Manager subscription URL')

function Invoke-TPCollectAzureMonitoring {
    [CmdletBinding()]
    param(
        # Subscriptions of the assessed tenant read further; more is Truncated.
        [ValidateRange(1, 500)] [int] $MaxSubscriptions = 50,
        # Log Analytics workspaces read, across all subscriptions.
        [ValidateRange(1, 1000)] [int] $MaxWorkspaces = 100,
        # Pages of one list before the list is Truncated.
        [ValidateRange(1, 100)] [int] $MaxPages = 20
    )
    $result = [ordered]@{
        CollectorId = 'Azure-Monitoring'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success     = $false
        Data        = [ordered]@{
            SignInMode            = $null
            Limits                = [ordered]@{ MaxSubscriptions = $MaxSubscriptions; MaxWorkspaces = $MaxWorkspaces; MaxPages = $MaxPages }
            Counts                = [ordered]@{
                SubscriptionsReturned          = 0
                SubscriptionsOtherTenant       = 0
                SubscriptionsTenantNotReturned = 0
                SubscriptionsInvalidId         = 0
                SubscriptionsInTenant          = 0
                SubscriptionsNotActive         = [ordered]@{}
                SubscriptionsOverCap           = 0
                SubscriptionsRead              = 0
                WorkspaceListsRead             = 0
                WorkspacesFound                = 0
                WorkspacesInvalidId            = 0
                WorkspacesOverCap              = 0
                SentinelOnboarded              = 0
                SentinelNotOnboarded           = 0
                SentinelOnboardingUnknown      = 0
                AlertRuleListsRead             = 0
                DataConnectorListsRead         = 0
                AzureMonitorRuleListsRead      = 0
                RefusedReads                   = 0
            }
            Subscriptions         = @()
            Workspaces            = @()
            BreakGlassCheckedIds  = @()
            SentinelRules         = @()
            SentinelRuleKinds     = [ordered]@{}
            AzureMonitorRules     = @()
            AzureMonitorRuleKinds = [ordered]@{}
            DataConnectorKinds    = [ordered]@{}
            Office365Connectors   = @()
            SectionStatus         = [ordered]@{
                Subscriptions          = 'NotRun'
                Workspaces             = 'NotRun'
                SentinelOnboarding     = 'NotRun'
                SentinelAlertRules     = 'NotRun'
                SentinelDataConnectors = 'NotRun'
                AzureMonitorRules      = 'NotRun'
            }
            SectionErrors         = [ordered]@{}
            SectionNotRunReason   = [ordered]@{}
            SectionPrerequisite   = [ordered]@{}
        }
    }
    $counts = $result.Data.Counts

    # A section left NotRun records why, from the closed set
    # (Get-TPSectionNotRunReasonCode), and the raw-data key it waited on. A
    # section already decided keeps its first reason.
    $notRun = {
        param([string] $Section, [string] $Code, [string] $Why)
        if ($result.Data.SectionStatus[$Section] -ne 'NotRun' -or $result.Data.SectionErrors[$Section]) { return }
        $result.Data.SectionErrors[$Section] = $Why
        switch ($Code) {
            'AccountsNotRun'  { $result.Data.SectionNotRunReason[$Section] = 'PrerequisiteNotRun'
                                $result.Data.SectionPrerequisite[$Section] = 'AAD-IdentityGovernance' }
            'AccountsFailed'  { $result.Data.SectionNotRunReason[$Section] = 'PrerequisiteFailed'
                                $result.Data.SectionPrerequisite[$Section] = 'AAD-IdentityGovernance' }
            'AzureFailed'     { $result.Data.SectionNotRunReason[$Section] = 'PrerequisiteFailed'
                                $result.Data.SectionPrerequisite[$Section] = 'Azure-Monitoring' }
            'NoInput'         { $result.Data.SectionNotRunReason[$Section] = 'NoInput' }
        }
    }
    # A per-item section (one read per subscription or workspace): Failed when
    # any read failed, Truncated when any was cut, else Collected; the note
    # keeps the first failure and how many of the reads it stands for.
    $settle = {
        param([string] $Section, [object[]] $States, [string] $FirstNote, [string] $What)
        $all = @($States)
        $failed = @($all | Where-Object { $_ -eq 'Failed' }).Count
        $cut = @($all | Where-Object { $_ -eq 'Truncated' }).Count
        $result.Data.SectionStatus[$Section] = if ($failed -gt 0) { 'Failed' } elseif ($cut -gt 0) { 'Truncated' } else { 'Collected' }
        if ($failed -gt 0 -or $cut -gt 0) {
            $how = @()
            if ($failed -gt 0) { $how += "$failed of $($all.Count) $What failed" }
            if ($cut -gt 0) { $how += "$cut of $($all.Count) $What were not read to the end" }
            $result.Data.SectionErrors[$Section] = "$($how -join '; '): $FirstNote"
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Azure-Monitoring' -Message "Azure $Section`: $($how -join '; '): $FirstNote"
            }
        }
    }
    $noteFor = {
        param($ErrorRecord, [string] $Action)
        $info = Get-TPGraphErrorInfo -ErrorRecord $ErrorRecord
        if ($info.StatusCode -eq 401 -or $info.StatusCode -eq 403) { $counts.RefusedReads = [int]$counts.RefusedReads + 1 }
        Get-TPAzureReadFailureNote -ErrorRecord $ErrorRecord -Action $Action
    }

    # The emergency access accounts the rules are matched against.
    $bgAccounts = [ordered]@{}
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    $govOk = Get-TPObjectField -Item $gov -Key 'Success' -Default $null
    $ruleSections = @('SentinelAlertRules', 'AzureMonitorRules')
    if ($null -eq $gov) {
        foreach ($s in $ruleSections) { & $notRun $s 'AccountsNotRun' 'not read: the emergency access accounts were not identified in this run (AAD-IdentityGovernance was not collected), so there is no account to match rules against.' }
    } elseif (-not ($govOk -is [bool] -and $govOk) -or -not (Test-TPSectionCollected $gov 'BreakGlassIndicators')) {
        foreach ($s in $ruleSections) { & $notRun $s 'AccountsFailed' 'not read: the emergency access accounts could not be identified, because BreakGlassIndicators was not collected.' }
    } else {
        $bgAccounts = Get-TPBreakGlassMatchTerms -Indicators @(Get-TPNestedProperty -Object $gov -Path 'Data.BreakGlassIndicators' -Default @())
        if ($bgAccounts.Count -eq 0) {
            foreach ($s in $ruleSections) { & $notRun $s 'NoInput' 'not read: no emergency access account was identified to match rules against.' }
        }
    }

    $signIn = Get-TPSignInContext
    $mode = $signIn.Mode
    $result.Data.SignInMode = $mode
    $tenantId = [string]$signIn.TenantId
    $token = $null
    if (-not $mode) {
        $result.Data.SectionStatus['Subscriptions'] = 'Failed'
        $result.Data.SectionErrors['Subscriptions'] = 'not read: the sign-in mode of this run is not known (no Graph sign-in context), so no Azure Resource Manager token was requested.'
    } elseif ($tenantId -notmatch $script:TPArmGuidPattern) {
        $result.Data.SectionStatus['Subscriptions'] = 'Failed'
        $result.Data.SectionErrors['Subscriptions'] = 'not read: the tenant of this run''s sign-in is not a GUID, so no Azure Resource Manager token was requested and no subscription could be matched to the tenant.'
    } else {
        try {
            $token = Get-TPResourceToken -Resource AzureResourceManager -SignIn $signIn
        } catch {
            # Get-TPResourceToken writes its own messages (no token, assertion
            # or body); anything else is reduced to its status and code.
            $why = if ([string]$_.FullyQualifiedErrorId -like 'TPResourceTokenFailed*') { [string]$_.Exception.Message } else { Format-TPGraphError -ErrorRecord $_ }
            $result.Data.SectionStatus['Subscriptions'] = 'Failed'
            $result.Data.SectionErrors['Subscriptions'] = "no token: $why"
            $token = $null
        }
    }

    # ── Subscriptions ────────────────────────────────────────────────────────
    $eligible = [System.Collections.Generic.List[object]]::new()
    if ($token) {
        try {
            $list = Get-TPArmList -Uri "https://$((Get-TPArmHost))/subscriptions?api-version=2022-12-01" -Token $token -MaxPages $MaxPages
            $tenantGuid = [guid]$tenantId
            $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $inTenant = [System.Collections.Generic.List[string]]::new()
            foreach ($s in @($list.Items)) {
                $id = [string](Get-TPObjectField -Item $s -Key 'subscriptionId' -Default '')
                if ($id -match $script:TPArmGuidPattern) {
                    if (-not $seen.Add($id)) { continue }
                } else {
                    $counts.SubscriptionsReturned++
                    $counts.SubscriptionsInvalidId++
                    continue
                }
                $counts.SubscriptionsReturned++
                $tid = Get-TPObjectField -Item $s -Key 'tenantId' -Default $null
                if (-not ($tid -is [string] -and $tid -match $script:TPArmGuidPattern)) { $counts.SubscriptionsTenantNotReturned++; continue }
                if ([guid]$tid -ne $tenantGuid) { $counts.SubscriptionsOtherTenant++; continue }
                $counts.SubscriptionsInTenant++
                $state = Get-TPObjectField -Item $s -Key 'state' -Default $null
                $stateName = if (-not ($state -is [string]) -or [string]::IsNullOrWhiteSpace($state)) { 'NotReturned' }
                             else {
                                 $known = @('Enabled', 'PastDue', 'Warned', 'Disabled', 'Deleted') | Where-Object { [string]::Equals($_, $state, [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
                                 if ($known) { $known } else { 'Other' }
                             }
                if ($stateName -in @('Enabled', 'PastDue')) {
                    $inTenant.Add("$($id.ToLowerInvariant())|$stateName")
                } else {
                    $counts.SubscriptionsNotActive[$stateName] = [int]$counts.SubscriptionsNotActive[$stateName] + 1
                }
            }
            # A stable order (by subscription ID, which is not kept), so the
            # ordinal labels and the cap do not change between identical runs.
            $sorted = @($inTenant | Sort-Object)
            $n = 0
            foreach ($entry in $sorted) {
                if ($n -ge $MaxSubscriptions) { $counts.SubscriptionsOverCap++; continue }
                $n++
                $parts = $entry -split '\|', 2
                $eligible.Add([ordered]@{ Id = $parts[0]; Index = $n; Label = "subscription $n"; State = $parts[1] })
            }
            $counts.SubscriptionsRead = $eligible.Count
            $notes = @()
            if (-not $list.Complete) { $notes += $list.Note }
            if ($counts.SubscriptionsOverCap -gt 0) { $notes += "$($counts.SubscriptionsOverCap) active subscription(s) of this tenant over the cap of $MaxSubscriptions were not read" }
            if ($notes.Count -gt 0) {
                $result.Data.SectionStatus['Subscriptions'] = 'Truncated'
                $result.Data.SectionErrors['Subscriptions'] = "$($notes -join '; ')."
            } else {
                $result.Data.SectionStatus['Subscriptions'] = 'Collected'
            }
            if ($counts.SubscriptionsInTenant -eq 0) {
                $result.Data.SectionErrors['Subscriptions'] = "Azure is not visible to this sign-in: the subscription list returned $($counts.SubscriptionsReturned) subscription(s), none of this tenant. That is not evidence that the tenant has no Azure subscription; the role may not be assigned, or the subscriptions are in another directory.$(if (-not $list.Complete) { " $($list.Note)." })"
            }
        } catch {
            $result.Data.SectionStatus['Subscriptions'] = 'Failed'
            $result.Data.SectionErrors['Subscriptions'] = & $noteFor $_ 'Microsoft.Resources/subscriptions/read'
        }
    }

    $downstream = @('Workspaces', 'SentinelOnboarding', 'SentinelAlertRules', 'SentinelDataConnectors', 'AzureMonitorRules')
    if ($result.Data.SectionStatus['Subscriptions'] -eq 'Failed') {
        foreach ($s in $downstream) { & $notRun $s 'AzureFailed' 'not read: the Azure subscription list was not read.' }
    } elseif ($eligible.Count -eq 0) {
        foreach ($s in $downstream) { & $notRun $s 'NoInput' 'not read: no active subscription of this tenant is visible to this sign-in.' }
    }

    # ── Per subscription: workspaces and Azure Monitor log search alert rules ─
    $subRows = [System.Collections.Generic.List[object]]::new()
    $wsCandidates = [System.Collections.Generic.List[object]]::new()
    $wsStates = [System.Collections.Generic.List[string]]::new(); $wsNote = ''
    $amStates = [System.Collections.Generic.List[string]]::new(); $amNote = ''
    $amRules = [System.Collections.Generic.List[object]]::new()
    $readRulesAm = ($bgAccounts.Count -gt 0 -and $result.Data.SectionStatus['AzureMonitorRules'] -eq 'NotRun' -and -not $result.Data.SectionErrors['AzureMonitorRules'])
    $seenWs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($sub in $eligible) {
        $row = [ordered]@{ Subscription = $sub.Label; State = $sub.State; WorkspaceList = 'NotRun'; AzureMonitorRuleList = 'NotRun' }
        $subPath = "https://$((Get-TPArmHost))/subscriptions/$([uri]::EscapeDataString($sub.Id))"
        try {
            $list = Get-TPArmList -Uri "$subPath/providers/Microsoft.OperationalInsights/workspaces?api-version=2026-03-01" -Token $token -MaxPages $MaxPages
            $row.WorkspaceList = if ($list.Complete) { 'Collected' } else { 'Truncated' }
            if ($list.Complete) { $counts.WorkspaceListsRead++ } elseif (-not $wsNote) { $wsNote = "$($list.Note)." }
            foreach ($w in @($list.Items)) {
                $parsed = ConvertFrom-TPWorkspaceResourceId -ResourceId ([string](Get-TPObjectField -Item $w -Key 'id' -Default '')) -SubscriptionId $sub.Id
                if ($null -eq $parsed) { $counts.WorkspacesInvalidId++; continue }
                if (-not $seenWs.Add("$($parsed.ResourceGroup)/$($parsed.Workspace)")) { continue }
                $counts.WorkspacesFound++
                $wsCandidates.Add([ordered]@{ SubIndex = $sub.Index; SubId = $sub.Id; SubLabel = $sub.Label; Rg = $parsed.ResourceGroup; Ws = $parsed.Workspace; Key = "$($sub.Id)/$($parsed.ResourceGroup)/$($parsed.Workspace)".ToLowerInvariant() })
            }
        } catch {
            $row.WorkspaceList = 'Failed'
            $n = & $noteFor $_ 'Microsoft.OperationalInsights/workspaces/read'
            if (-not $wsNote) { $wsNote = $n }
        }
        $wsStates.Add($row.WorkspaceList)

        if ($readRulesAm) {
            try {
                $list = Get-TPArmList -Uri "$subPath/providers/Microsoft.Insights/scheduledQueryRules?api-version=2021-08-01" -Token $token -MaxPages $MaxPages
                $row.AzureMonitorRuleList = if ($list.Complete) { 'Collected' } else { 'Truncated' }
                if ($list.Complete) { $counts.AzureMonitorRuleListsRead++ } elseif (-not $amNote) { $amNote = "$($list.Note)." }
                foreach ($r in @($list.Items)) {
                    $amRules.Add((ConvertTo-TPAzureMonitorRuleRow -Rule $r -Label $sub.Label -Accounts $bgAccounts -KindCounts $result.Data.AzureMonitorRuleKinds))
                }
            } catch {
                $row.AzureMonitorRuleList = 'Failed'
                $n = & $noteFor $_ 'Microsoft.Insights/ScheduledQueryRules/Read'
                if (-not $amNote) { $amNote = $n }
            }
            $amStates.Add($row.AzureMonitorRuleList)
        }
        $subRows.Add($row)
    }
    $result.Data.Subscriptions = $subRows.ToArray()
    if ($wsStates.Count -gt 0) {
        & $settle 'Workspaces' $wsStates.ToArray() $wsNote 'workspace lists'
        if ($result.Data.SectionStatus['Workspaces'] -eq 'Collected' -and $counts.WorkspacesInvalidId -gt 0) {
            $result.Data.SectionStatus['Workspaces'] = 'Truncated'
            $result.Data.SectionErrors['Workspaces'] = "$($counts.WorkspacesInvalidId) workspace(s) whose resource ID did not parse into subscription, resource group and workspace were not read."
        }
    }
    if ($amStates.Count -gt 0) {
        & $settle 'AzureMonitorRules' $amStates.ToArray() $amNote 'rule lists'
        $result.Data.AzureMonitorRules = $amRules.ToArray()
    }

    # ── Workspaces: the cap, then the Microsoft Sentinel onboarding state ────
    $wsRows = [System.Collections.Generic.List[object]]::new()
    $workspaces = [System.Collections.Generic.List[object]]::new()
    $i = 0
    foreach ($c in @($wsCandidates | Sort-Object { [int]$_.SubIndex }, { [string]$_.Key })) {
        if ($i -ge $MaxWorkspaces) { $counts.WorkspacesOverCap++; continue }
        $i++
        $c['Label'] = "workspace $i"
        $workspaces.Add($c)
    }
    if ($counts.WorkspacesOverCap -gt 0) {
        $result.Data.SectionStatus['Workspaces'] = if ($result.Data.SectionStatus['Workspaces'] -eq 'Failed') { 'Failed' } else { 'Truncated' }
        $capNote = "$($counts.WorkspacesOverCap) workspace(s) over the cap of $MaxWorkspaces were not read."
        $result.Data.SectionErrors['Workspaces'] = (@([string]$result.Data.SectionErrors['Workspaces'], $capNote) | Where-Object { $_ }) -join ' '
    }
    if ($eligible.Count -gt 0 -and $workspaces.Count -eq 0) {
        $code = if ($result.Data.SectionStatus['Workspaces'] -eq 'Collected') { 'NoInput' } else { 'AzureFailed' }
        $why = if ($code -eq 'NoInput') { 'not read: no Log Analytics workspace was found in the subscriptions read.' } else { 'not read: the workspace lists were not read in full and no workspace was found.' }
        foreach ($s in @('SentinelOnboarding', 'SentinelAlertRules', 'SentinelDataConnectors')) { & $notRun $s $code $why }
    }

    $onbStates = [System.Collections.Generic.List[string]]::new(); $onbNote = ''
    $onboarded = [System.Collections.Generic.List[object]]::new()
    foreach ($w in $workspaces) {
        $w['Base'] = 'https://{0}/subscriptions/{1}/resourceGroups/{2}/providers/Microsoft.OperationalInsights/workspaces/{3}/providers/Microsoft.SecurityInsights' -f `
            (Get-TPArmHost), [uri]::EscapeDataString($w.SubId), [uri]::EscapeDataString($w.Rg), [uri]::EscapeDataString($w.Ws)
        # The row is a flat local: these entries are this collector's own state.
        $wr = [ordered]@{ Workspace = $w.Label; Subscription = $w.SubLabel; Sentinel = 'Unknown'; AlertRuleList = 'NotRun'; DataConnectorList = 'NotRun' }
        $w['Row'] = $wr
        $state = 'Failed'
        try {
            $resp = Invoke-TPArmRequest -Uri "$($w.Base)/onboardingStates?api-version=2025-09-01" -Token $token
            $vals = Get-TPObjectField -Item $resp -Key 'value' -Default $null
            if ($null -eq $vals -and -not (Test-TPFieldPresent -Item $resp -Key 'value')) { throw [System.InvalidOperationException]::new('the response carried no value collection') }
            $isDefault = @(@($vals) | Where-Object { $null -ne $_ -and [string]::Equals([string](Get-TPObjectField -Item $_ -Key 'name' -Default ''), 'default', [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
            $link = [string](Get-TPObjectField -Item $resp -Key 'nextLink' -Default '')
            if ($isDefault) { $wr.Sentinel = 'Onboarded'; $state = 'Collected' }
            elseif (-not $link) { $wr.Sentinel = 'NotOnboarded'; $state = 'Collected' }
            elseif (-not $onbNote) { $onbNote = 'an onboarding state list carried a nextLink, which Microsoft does not document for it; it was not followed and the state is unknown.' }
        } catch {
            $info = Get-TPGraphErrorInfo -ErrorRecord $_
            $n = & $noteFor $_ 'Microsoft.SecurityInsights/onboardingStates/read'
            if ($info.StatusCode -eq 404) { $n = "$n`: Microsoft does not document what this list returns for a workspace without Microsoft Sentinel, so the state is unknown." }
            if (-not $onbNote) { $onbNote = $n }
        }
        switch ($wr.Sentinel) {
            'Onboarded'    { $counts.SentinelOnboarded++; $onboarded.Add($w) }
            'NotOnboarded' { $counts.SentinelNotOnboarded++ }
            default        { $counts.SentinelOnboardingUnknown++ }
        }
        $onbStates.Add($state)
    }
    if ($onbStates.Count -gt 0) { & $settle 'SentinelOnboarding' $onbStates.ToArray() $onbNote 'onboarding state reads' }
    if ($workspaces.Count -gt 0 -and $onboarded.Count -eq 0) {
        $code = if ($counts.SentinelOnboardingUnknown -eq 0) { 'NoInput' } else { 'AzureFailed' }
        $why = if ($code -eq 'NoInput') { 'not read: no workspace read is onboarded to Microsoft Sentinel.' } else { 'not read: no workspace was found onboarded to Microsoft Sentinel, and the onboarding state of some could not be read.' }
        foreach ($s in @('SentinelAlertRules', 'SentinelDataConnectors')) { & $notRun $s $code $why }
    }

    # ── Onboarded workspaces: analytics rules and data connectors ────────────
    $readRulesSentinel = ($bgAccounts.Count -gt 0 -and -not $result.Data.SectionErrors['SentinelAlertRules'])
    $ruleRows = [System.Collections.Generic.List[object]]::new()
    $connRows = [System.Collections.Generic.List[object]]::new()
    $ruleStates = [System.Collections.Generic.List[string]]::new(); $ruleNote = ''
    $connStates = [System.Collections.Generic.List[string]]::new(); $connNote = ''
    foreach ($w in $onboarded) {
        $wr = $w['Row']
        if ($readRulesSentinel) {
            try {
                $list = Get-TPArmList -Uri "$($w.Base)/alertRules?api-version=2025-09-01" -Token $token -MaxPages $MaxPages
                $wr.AlertRuleList = if ($list.Complete) { 'Collected' } else { 'Truncated' }
                if ($list.Complete) { $counts.AlertRuleListsRead++ } elseif (-not $ruleNote) { $ruleNote = "$($list.Note)." }
                foreach ($r in @($list.Items)) {
                    $ruleRows.Add((ConvertTo-TPSentinelRuleRow -Rule $r -Label $w.Label -Accounts $bgAccounts -KindCounts $result.Data.SentinelRuleKinds))
                }
            } catch {
                $wr.AlertRuleList = 'Failed'
                $n = & $noteFor $_ 'Microsoft.SecurityInsights/alertRules/read'
                if (-not $ruleNote) { $ruleNote = $n }
            }
            $ruleStates.Add($wr.AlertRuleList)
        }
        try {
            $list = Get-TPArmList -Uri "$($w.Base)/dataConnectors?api-version=2025-09-01" -Token $token -MaxPages $MaxPages
            $wr.DataConnectorList = if ($list.Complete) { 'Collected' } else { 'Truncated' }
            if ($list.Complete) { $counts.DataConnectorListsRead++ } elseif (-not $connNote) { $connNote = "$($list.Note)." }
            foreach ($c in @($list.Items)) {
                $row = ConvertTo-TPDataConnectorRow -Connector $c -Label $w.Label -TenantId $tenantId -KindCounts $result.Data.DataConnectorKinds
                if ($null -ne $row) { $connRows.Add($row) }
            }
        } catch {
            $wr.DataConnectorList = 'Failed'
            $n = & $noteFor $_ 'Microsoft.SecurityInsights/dataConnectors/read'
            if (-not $connNote) { $connNote = $n }
        }
        $connStates.Add($wr.DataConnectorList)
    }
    foreach ($w in $workspaces) { $wsRows.Add($w.Row) }
    $result.Data.Workspaces = $wsRows.ToArray()
    if ($ruleStates.Count -gt 0) {
        & $settle 'SentinelAlertRules' $ruleStates.ToArray() $ruleNote 'rule lists'
        $result.Data.SentinelRules = $ruleRows.ToArray()
    }
    if ($connStates.Count -gt 0) {
        & $settle 'SentinelDataConnectors' $connStates.ToArray() $connNote 'connector lists'
        $result.Data.Office365Connectors = $connRows.ToArray()
    }
    if ($ruleStates.Count -gt 0 -or $amStates.Count -gt 0) { $result.Data.BreakGlassCheckedIds = [string[]]@($bgAccounts.Keys) }
    $token = $null

    $result.Success = $true
    Set-TPRawData -Key 'Azure-Monitoring' -Data $result
    if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
        $note = ''
        if ($result.Data.SectionStatus['Subscriptions'] -ne 'NotRun' -and $result.Data.SectionErrors['Subscriptions']) { $note = [string]$result.Data.SectionErrors['Subscriptions'] }
        elseif ($eligible.Count -eq 0 -and $result.Data.SectionStatus['Subscriptions'] -ne 'Failed') { $note = 'no active subscription of this tenant is visible to this sign-in' }
        $cov = Get-TPSectionCoverageStatus -SectionStatus $result.Data.SectionStatus -Note $note
        Register-TPCoverage -Family 'Azure-Monitoring' -Status $cov.Status -Note $cov.Note
    }
    return $result
}

# Whether a URL is one this collector may call: https, the Azure Resource
# Manager host on the default port, a path under /subscriptions, an
# api-version, and no user information, fragment or whitespace. A nextLink is
# checked with the same rule.
function Test-TPArmRequestUri {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [AllowEmptyString()] [string] $Uri)
    if ([string]::IsNullOrEmpty($Uri) -or $Uri -match '[\s\x00-\x1f]') { return $false }
    $u = $null
    if (-not [uri]::TryCreate($Uri, [System.UriKind]::Absolute, [ref]$u)) { return $false }
    if ($u.Scheme -cne 'https' -or -not [string]::Equals($u.Host, (Get-TPArmHost), [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
    if (-not $u.IsDefaultPort -or $u.UserInfo -or $u.Fragment) { return $false }
    if ($u.AbsolutePath -notmatch '\A/subscriptions(/[A-Za-z0-9._()~%-]+)*\z') { return $false }
    return ($u.Query -match '[?&]api-version=\d{4}-\d{2}-\d{2}(-preview)?(&|\z)')
}

# One GET to Azure Resource Manager. Only a URL Test-TPArmRequestUri accepts;
# redirects are not followed.
function Invoke-TPArmRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [Parameter(Mandatory)] [string] $Token
    )
    if (-not (Test-TPArmRequestUri -Uri $Uri)) { throw [System.InvalidOperationException]::new('refused: not an Azure Resource Manager subscription URL') }
    $headers = @{ Authorization = "Bearer $Token"; Accept = 'application/json' }
    return Invoke-RestMethod -Method Get -Uri $Uri -Headers $headers -MaximumRedirection 0 -TimeoutSec 120 -ErrorAction Stop -Debug:$false
}

# One Azure Resource Manager list read to the end: Items, Complete and Note.
# nextLink is followed only when Test-TPArmRequestUri accepts it and it names
# the same path (the host called); otherwise, or at -MaxPages, the list is
# returned with Complete = $false. Throws on an HTTP error or a page with no
# value collection.
function Get-TPArmList {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [Parameter(Mandatory)] [string] $Token,
        [ValidateRange(1, 100)] [int] $MaxPages = 20
    )
    $items = [System.Collections.Generic.List[object]]::new()
    $path = ([uri]$Uri).AbsolutePath
    $next = $Uri; $pages = 0
    while ($next) {
        if ($pages -ge $MaxPages) {
            return [ordered]@{ Items = $items.ToArray(); Complete = $false; Note = "the list was cut at the cap of $MaxPages page(s)" }
        }
        $resp = Invoke-TPArmRequest -Uri $next -Token $Token
        $pages++
        $vals = Get-TPObjectField -Item $resp -Key 'value' -Default $null
        if ($null -eq $vals -and -not (Test-TPFieldPresent -Item $resp -Key 'value')) {
            throw [System.InvalidOperationException]::new('the response carried no value collection')
        }
        foreach ($v in @($vals)) { if ($null -ne $v) { $items.Add($v) } }
        $link = Get-TPObjectField -Item $resp -Key 'nextLink' -Default $null
        if (-not ($link -is [string]) -or [string]::IsNullOrEmpty($link)) { $next = $null; continue }
        if (-not (Test-TPArmRequestUri -Uri $link) -or -not [string]::Equals(([uri]$link).AbsolutePath, $path, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [ordered]@{ Items = $items.ToArray(); Complete = $false; Note = 'a nextLink that does not continue the same Azure Resource Manager list was not followed' }
        }
        $next = $link
    }
    return [ordered]@{ Items = $items.ToArray(); Complete = $true; Note = '' }
}

# A Log Analytics workspace resource ID, parsed into its resource group and
# workspace name: $null unless it is
# /subscriptions/{the subscription listed}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{name}
# (any case, as Learn's own example returns it lowercase) with each segment
# matching ^[A-Za-z0-9._()-]{1,90}$.
function ConvertFrom-TPWorkspaceResourceId {
    [CmdletBinding()]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $ResourceId,
        [Parameter(Mandatory)] [string] $SubscriptionId
    )
    $m = [regex]::Match([string]$ResourceId, '\A/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/Microsoft\.OperationalInsights/workspaces/([^/]+)\z', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if (-not $m.Success) { return $null }
    if (-not [string]::Equals($m.Groups[1].Value, $SubscriptionId, [System.StringComparison]::OrdinalIgnoreCase)) { return $null }
    $seg = '\A[A-Za-z0-9._()-]{1,90}\z'
    if ($m.Groups[2].Value -notmatch $seg -or $m.Groups[3].Value -notmatch $seg) { return $null }
    return [ordered]@{ ResourceGroup = $m.Groups[2].Value; Workspace = $m.Groups[3].Value }
}

# A kind as returned, when it is a plain name; '(not returned)' or
# '(unrecognized)' otherwise. Counted under that name.
function Get-TPArmKindName {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Kind)
    if ($null -eq $Kind -or ($Kind -is [string] -and [string]::IsNullOrWhiteSpace($Kind))) { return '' }
    if ($Kind -is [string] -and $Kind -match '\A[A-Za-z][A-Za-z0-9]{0,63}\z') { return $Kind }
    return '(unrecognized)'
}

# A display name for the report: the displayName, else the resource name,
# trimmed to 256 characters.
function Get-TPArmDisplayName {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Resource, [AllowNull()] [object] $Properties)
    $n = Get-TPObjectField -Item $Properties -Key 'displayName' -Default $null
    if (-not ($n -is [string]) -or [string]::IsNullOrWhiteSpace($n)) { $n = Get-TPObjectField -Item $Resource -Key 'name' -Default '' }
    $n = ([string]$n).Trim()
    if ($n.Length -gt 256) { $n = $n.Substring(0, 256) }
    return $n
}

# Which accounts a set of query texts names, as Get-TPQueryAccountMention reads
# each: Matched when a query names the account in a counted position,
# NotCounted when every mention is not counted.
function Get-TPArmRuleMatch {
    [CmdletBinding()]
    param([AllowNull()] [string[]] $Queries, [AllowNull()] [System.Collections.IDictionary] $Accounts)
    $matched = [System.Collections.Generic.List[string]]::new()
    $notCounted = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $Accounts) {
        foreach ($key in $Accounts.Keys) {
            $named = $false; $other = $false
            foreach ($q in @($Queries)) {
                switch (Get-TPQueryAccountMention -QueryText $q -Terms $Accounts[$key]) {
                    'Named'      { $named = $true }
                    'NotCounted' { $other = $true }
                }
            }
            if ($named) { $matched.Add([string]$key) } elseif ($other) { $notCounted.Add([string]$key) }
        }
    }
    return [ordered]@{ Matched = [string[]]$matched.ToArray(); NotCounted = [string[]]$notCounted.ToArray() }
}

# One Microsoft Sentinel analytics rule as kept: never its query.
function ConvertTo-TPSentinelRuleRow {
    [CmdletBinding()]
    param(
        [AllowNull()] [object] $Rule,
        [Parameter(Mandatory)] [string] $Label,
        [AllowNull()] [System.Collections.IDictionary] $Accounts,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $KindCounts
    )
    $props = Get-TPObjectField -Item $Rule -Key 'properties' -Default $null
    $kind = Get-TPArmKindName (Get-TPObjectField -Item $Rule -Key 'kind' -Default $null)
    $countAs = if ($kind) { $kind } else { '(not returned)' }
    $KindCounts[$countAs] = [int]$KindCounts[$countAs] + 1
    $enabled = Get-TPObjectField -Item $props -Key 'enabled' -Default $null
    $query = Get-TPObjectField -Item $props -Key 'query' -Default $null
    $queryRead = ($query -is [string]) -and -not [string]::IsNullOrWhiteSpace($query)
    $match = Get-TPArmRuleMatch -Queries $(if ($queryRead) { @($query) } else { @() }) -Accounts $Accounts
    $query = $null
    return [ordered]@{
        Surface                = 'Sentinel'
        Workspace              = $Label
        DisplayName            = Get-TPArmDisplayName -Resource $Rule -Properties $props
        Kind                   = $kind
        Enabled                = $(if ($enabled -is [bool]) { $enabled } else { $null })
        QueryRead              = $queryRead
        MatchedPrincipalIds    = $match.Matched
        NotCountedPrincipalIds = $match.NotCounted
    }
}

# One Azure Monitor log search alert rule as kept: never its queries, scopes or
# action group IDs, only whether one action group is named.
function ConvertTo-TPAzureMonitorRuleRow {
    [CmdletBinding()]
    param(
        [AllowNull()] [object] $Rule,
        [Parameter(Mandatory)] [string] $Label,
        [AllowNull()] [System.Collections.IDictionary] $Accounts,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $KindCounts
    )
    $props = Get-TPObjectField -Item $Rule -Key 'properties' -Default $null
    $kind = Get-TPArmKindName (Get-TPObjectField -Item $Rule -Key 'kind' -Default $null)
    $countAs = if ($kind) { $kind } else { '(not returned)' }
    $KindCounts[$countAs] = [int]$KindCounts[$countAs] + 1
    $enabled = Get-TPObjectField -Item $props -Key 'enabled' -Default $null
    # criteria.allOf[].query: every condition must carry a query for the rule
    # to count as read.
    $conditions = Get-TPRuleList -Item (Get-TPObjectField -Item $props -Key 'criteria' -Default $null) -Key 'allOf'
    $queries = @(@($conditions) | Where-Object { $null -ne $_ } | ForEach-Object { Get-TPObjectField -Item $_ -Key 'query' -Default $null })
    $queryRead = ($queries.Count -gt 0) -and (@($queries | Where-Object { -not ($_ -is [string]) -or [string]::IsNullOrWhiteSpace($_) }).Count -eq 0)
    $match = Get-TPArmRuleMatch -Queries $(if ($queryRead) { [string[]]$queries } else { @() }) -Accounts $Accounts
    $queries = $null
    # actions.actionGroups: $true with one non-empty entry, $false when the
    # list came back empty, $null when it was not returned.
    $groups = Get-TPRuleList -Item (Get-TPObjectField -Item $props -Key 'actions' -Default $null) -Key 'actionGroups'
    $hasGroup = if ($null -eq $groups) { $null } else { @(@($groups) | Where-Object { $_ -is [string] -and -not [string]::IsNullOrWhiteSpace($_) }).Count -gt 0 }
    return [ordered]@{
        Surface                = 'AzureMonitor'
        Subscription           = $Label
        DisplayName            = Get-TPArmDisplayName -Resource $Rule -Properties $props
        Kind                   = $kind
        Enabled                = $(if ($enabled -is [bool]) { $enabled } else { $null })
        HasActionGroup         = $hasGroup
        QueryRead              = $queryRead
        MatchedPrincipalIds    = $match.Matched
        NotCountedPrincipalIds = $match.NotCounted
    }
}

# A Microsoft Sentinel data connector: counted by kind, and kept only when it is
# the Microsoft 365 (Office365) connector, as its three data type states and
# whether it connects this tenant. $null for any other kind.
function ConvertTo-TPDataConnectorRow {
    [CmdletBinding()]
    param(
        [AllowNull()] [object] $Connector,
        [Parameter(Mandatory)] [string] $Label,
        [Parameter(Mandatory)] [string] $TenantId,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $KindCounts
    )
    $kind = Get-TPArmKindName (Get-TPObjectField -Item $Connector -Key 'kind' -Default $null)
    $countAs = if ($kind) { $kind } else { '(not returned)' }
    $KindCounts[$countAs] = [int]$KindCounts[$countAs] + 1
    if (-not [string]::Equals($kind, 'Office365', [System.StringComparison]::OrdinalIgnoreCase)) { return $null }
    $stateOf = {
        param([string] $Type)
        $v = Get-TPNestedProperty -Object $Connector -Path "properties.dataTypes.$Type.state" -Default $null
        if ($v -is [string] -and $v -match '\A[A-Za-z]{1,32}\z') { $v } else { '' }
    }
    $tid = Get-TPNestedProperty -Object $Connector -Path 'properties.tenantId' -Default $null
    $sameTenant = if ($tid -is [string] -and $tid -match $script:TPArmGuidPattern) { [guid]$tid -eq [guid]$TenantId } else { $null }
    return [ordered]@{
        Workspace       = $Label
        ExchangeState   = & $stateOf 'exchange'
        SharePointState = & $stateOf 'sharePoint'
        TeamsState      = & $stateOf 'teams'
        TenantMatches   = $sameTenant
    }
}

# The reason a failed Azure Resource Manager read records: the HTTP status and
# the service's error code (Format-TPGraphError reads ARM's CloudError the
# same way), and what to do about a refusal. Never the message or the body.
function Get-TPAzureReadFailureNote {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $ErrorRecord,
        [Parameter(Mandatory)] [string] $Action
    )
    $info = Get-TPGraphErrorInfo -ErrorRecord $ErrorRecord
    $text = Format-TPGraphError -ErrorRecord $ErrorRecord
    if ($info.StatusCode -eq 401 -or $info.StatusCode -eq 403) {
        return "${text}: Azure Resource Manager refused the read. It needs the $Action permission, which the custom role $(Get-TPAzureReadRoleName) (Onboard/TenantPosture-AzureMonitoringReader.json) grants; an Owner or User Access Administrator assigns it on the subscription or a management group (docs/prerequisites/permissions.md)."
    }
    if ($info.StatusCode -eq 429) {
        return "${text}: Azure Resource Manager throttled the read; it was not retried."
    }
    if ($null -eq $info.StatusCode -and $ErrorRecord -is [System.Management.Automation.ErrorRecord] -and
        $ErrorRecord.Exception -is [System.InvalidOperationException] -and $script:TPArmOwnErrors -ccontains $ErrorRecord.Exception.Message) {
        return [string]$ErrorRecord.Exception.Message
    }
    return $text
}
