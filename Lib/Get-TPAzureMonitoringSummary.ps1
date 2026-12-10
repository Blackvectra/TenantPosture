#Requires -Version 7.0
#
# Get-TPAzureMonitoringSummary.ps1
# TenantPosture
#
# Purpose: What the Azure Resource Manager read (raw-data key Azure-Monitoring)
#   covered, per surface, in the words AAD-10.3 and PVW-3.1 put in a finding;
#   the Azure role that read needs and who assigns it; and the classes of the
#   rule kinds the read returns. One definition for the collector and both
#   evaluators.
#
# Sets:     nothing (pure functions)
# Consumes: Azure-Monitoring (Data.SignInMode, Data.SectionStatus,
#           Data.SectionErrors, Data.SectionNotRunReason, Data.Counts) and the
#           coverage record of Azure-Monitoring (Skipped in a -SkipAzure run).
# Cmdlets:  none
#
# SURFACE STATES (Get-TPAzureMonitoringSummary)
#   NotRead     nothing of the surface was read: Azure was not run (-SkipAzure,
#               a control selection, a results file from before the read), the
#               sign-in mode was unknown, no token, or the subscription list
#               itself failed.
#   NotVisible  the subscription list was read and holds no subscription of the
#               assessed tenant: "Azure not visible to this sign-in", never
#               "no Azure" (Learn, "No subscriptions found": the wrong directory
#               or insufficient permissions).
#   Incomplete  read in part: a cap, a page cap, or a failed read below the
#               subscription list.
#   Complete    every read the surface needs ran to the end for every
#               subscription and workspace visible to this sign-in. Never more
#               than that: a subscription the sign-in cannot see is not read.

# The custom role Onboard/TenantPosture-AzureMonitoringReader.json defines.
function Get-TPAzureReadRoleName {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return 'TenantPosture Azure Monitoring Reader'
}

# The role the Azure read needs and who assigns it, for the sign-in mode of the
# run. The tool never creates or assigns a role.
function Get-TPAzureReadRoleGuidance {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $SignInMode)
    $who = switch ($SignInMode) {
        'Delegated'       { 'the signed-in account (under GDAP a partner account reaches a customer''s Azure subscriptions only through the Admin Agents group on CSP subscriptions, and whether this read works that way is not verified)' }
        'AppOnly'         { 'the app''s service principal' }
        'ManagedIdentity' { 'the managed identity (which reaches only its own tenant)' }
        default           { 'the signed-in account, the app''s service principal or the managed identity the run uses' }
    }
    return "The read needs the custom Azure role $(Get-TPAzureReadRoleName) (Onboard/TenantPosture-AzureMonitoringReader.json: six read actions, no data action) assigned to $who on each subscription or on a management group above them. An Owner or User Access Administrator creates and assigns it (docs/prerequisites/permissions.md); the tool never creates or assigns a role."
}

# Microsoft Sentinel alertRules kinds as the 2025-09-01 List documents them
# (Learn, "Alert Rules - List"): Scheduled carries properties.query; Fusion and
# MicrosoftSecurityIncidentCreation carry none. Any other kind is Undocumented:
# counted and reported, never credited.
function Get-TPSentinelRuleKindClass {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Kind)
    if ([string]::Equals($Kind, 'Scheduled', [System.StringComparison]::OrdinalIgnoreCase)) { return 'Query' }
    foreach ($k in @('Fusion', 'MicrosoftSecurityIncidentCreation')) {
        if ([string]::Equals($Kind, $k, [System.StringComparison]::OrdinalIgnoreCase)) { return 'NoQuery' }
    }
    return 'Undocumented'
}

# Azure Monitor scheduledQueryRules kinds (Learn, "Scheduled Query Rules - List
# By Subscription", 2021-08-01): LogAlert, and LogToMetric, which writes a
# metric and raises no alert. "The default is LogAlert", so a rule that returns
# no kind is a LogAlert. Any other kind (a newer API version adds
# SimpleLogAlert) is Undocumented for the version read: counted, never credited.
function Get-TPLogAlertRuleKindClass {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Kind)
    if ([string]::IsNullOrEmpty($Kind) -or [string]::Equals($Kind, 'LogAlert', [System.StringComparison]::OrdinalIgnoreCase)) { return 'Alert' }
    if ([string]::Equals($Kind, 'LogToMetric', [System.StringComparison]::OrdinalIgnoreCase)) { return 'NotAlert' }
    return 'Undocumented'
}

# The coverage and wording of one Azure-Monitoring result, per surface:
#   Subscriptions, SentinelRules, SentinelConnectors, AzureMonitor, each
#   [ordered]@{ State; Text }, plus RoleHint ('' unless the read was refused or
#   saw no subscription) and SignInMode.
function Get-TPAzureMonitoringSummary {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [object] $Raw)

    $out = [ordered]@{
        SignInMode         = $null
        Subscriptions      = [ordered]@{ State = 'NotRead'; Text = '' }
        SentinelRules      = [ordered]@{ State = 'NotRead'; Text = '' }
        SentinelConnectors = [ordered]@{ State = 'NotRead'; Text = '' }
        AzureMonitor       = [ordered]@{ State = 'NotRead'; Text = '' }
        RoleHint           = ''
    }
    $setAll = {
        param([string] $State, [string] $Text)
        foreach ($k in @('Subscriptions', 'SentinelRules', 'SentinelConnectors', 'AzureMonitor')) {
            $out[$k].State = $State
            $out[$k].Text  = $Text
        }
    }

    $ok = if ($null -ne $Raw) { Get-TPObjectField -Item $Raw -Key 'Success' -Default $null } else { $null }
    if ($null -eq $Raw -or -not ($ok -is [bool] -and $ok)) {
        $skipped = $false
        try {
            $entry = Get-TPObjectField -Item (Get-TPCoverage) -Key 'Azure-Monitoring' -Default $null
            $skipped = [string](Get-TPObjectField -Item $entry -Key 'Status' -Default '') -eq 'Skipped'
        } catch { $skipped = $false }
        $why = if ($skipped) { 'Azure was not read in this run: skipped with -SkipAzure' }
               else { 'Azure was not read in this run (the Azure read was not run or not selected, or this results file is from before the read)' }
        & $setAll 'NotRead' $why
        return $out
    }

    $mode = [string](Get-TPNestedProperty -Object $Raw -Path 'Data.SignInMode' -Default '')
    $out.SignInMode = if ($mode) { $mode } else { $null }
    $st = { param([string] $s) [string](Get-TPNestedProperty -Object $Raw -Path "Data.SectionStatus.$s" -Default '') }
    $err = { param([string] $s) [string](Get-TPNestedProperty -Object $Raw -Path "Data.SectionErrors.$s" -Default '') }
    $why = { param([string] $s) [string](Get-TPNestedProperty -Object $Raw -Path "Data.SectionNotRunReason.$s" -Default '') }
    $n = { param([string] $k) $v = Get-TPNestedProperty -Object $Raw -Path "Data.Counts.$k" -Default 0; if ($v -is [int] -or $v -is [long]) { [int]$v } else { 0 } }

    $subState = & $st 'Subscriptions'
    $refused = (& $n 'RefusedReads') -gt 0
    if ($subState -notin @('Collected', 'Truncated')) {
        $e = & $err 'Subscriptions'
        $text = if ($e) { "Azure subscriptions were not read: $e" } else { 'Azure subscriptions were not read (no reason recorded).' }
        & $setAll 'NotRead' $text
        if ($refused -or $e -match '^HTTP 40[13]\b') { $out.RoleHint = Get-TPAzureReadRoleGuidance -SignInMode $out.SignInMode }
        return $out
    }

    $inTenant = & $n 'SubscriptionsInTenant'
    $read     = & $n 'SubscriptionsRead'
    $other    = & $n 'SubscriptionsOtherTenant'
    $noTenant = & $n 'SubscriptionsTenantNotReturned'
    $badId    = & $n 'SubscriptionsInvalidId'
    $overCap  = & $n 'SubscriptionsOverCap'
    $inactive = 0
    $byState = Get-TPNestedProperty -Object $Raw -Path 'Data.Counts.SubscriptionsNotActive' -Default $null
    $inactiveParts = @()
    if ($byState -is [System.Collections.IDictionary]) {
        foreach ($k in @($byState.Keys | Sort-Object)) { $c = [int]$byState[$k]; $inactive += $c; if ($c -gt 0) { $inactiveParts += "$c $k" } }
    }
    $notes = @()
    if ($other -gt 0)    { $notes += "$other in another tenant" }
    if ($noTenant -gt 0) { $notes += "$noTenant whose tenant was not returned" }
    if ($badId -gt 0)    { $notes += "$badId with an identifier that is not a GUID" }
    if ($inactive -gt 0) { $notes += "$inactive not active ($($inactiveParts -join ', '))" }
    if ($overCap -gt 0)  { $notes += "$overCap over the cap of $([int](Get-TPNestedProperty -Object $Raw -Path 'Data.Limits.MaxSubscriptions' -Default 0))" }
    $notRead = if ($notes.Count -gt 0) { " (not read: $($notes -join '; '))" } else { '' }
    $listCut = if ($subState -eq 'Truncated') { " The subscription list itself was not read to the end: $(& $err 'Subscriptions')" } else { '' }

    if ($inTenant -eq 0 -and $subState -eq 'Collected') {
        $text = "Azure is not visible to this sign-in: the subscription list holds no subscription of this tenant$notRead. That is not evidence that the tenant has no Azure subscription."
        & $setAll 'NotVisible' $text
        $out.RoleHint = Get-TPAzureReadRoleGuidance -SignInMode $out.SignInMode
        return $out
    }

    $subComplete = ($subState -eq 'Collected' -and $overCap -eq 0)
    $out.Subscriptions.State = if ($subComplete) { 'Complete' } else { 'Incomplete' }
    $out.Subscriptions.Text  = "$read active subscription(s) of this tenant visible to this sign-in were read$notRead.$listCut"

    # A section that ran and finished, or one that had nothing to read because
    # nothing above it was found (NotRun with NoInput). Anything else, NotRun
    # for a failed prerequisite included, is not complete.
    $done = { param([string] $s) $v = & $st $s; ($v -eq 'Collected') -or ($v -eq 'NotRun' -and (& $why $s) -eq 'NoInput') }
    $failNote = { param([string] $s) $e = & $err $s; if ($e) { " ($e)" } else { '' } }

    $wsFound   = & $n 'WorkspacesFound'
    $wsOverCap = & $n 'WorkspacesOverCap'
    $wsBadId   = & $n 'WorkspacesInvalidId'
    $onb       = & $n 'SentinelOnboarded'
    $onbUnk    = & $n 'SentinelOnboardingUnknown'
    $wsComplete = (& $done 'Workspaces') -and $wsOverCap -eq 0 -and $wsBadId -eq 0 -and (& $done 'SentinelOnboarding')
    $wsNotes = @()
    if ((& $st 'Workspaces') -notin @('Collected', 'NotRun')) { $wsNotes += "the workspace list was not read in full$(& $failNote 'Workspaces')" }
    if ($wsOverCap -gt 0) { $wsNotes += "$wsOverCap workspace(s) over the cap of $([int](Get-TPNestedProperty -Object $Raw -Path 'Data.Limits.MaxWorkspaces' -Default 0)) were not read" }
    if ($wsBadId -gt 0) { $wsNotes += "$wsBadId workspace(s) whose resource ID did not parse were not read" }
    if ($onbUnk -gt 0) { $wsNotes += "the Microsoft Sentinel onboarding state of $onbUnk workspace(s) could not be read$(& $failNote 'SentinelOnboarding')" }
    $wsText = "$wsFound Log Analytics workspace(s) found in $read subscription(s), $onb onboarded to Microsoft Sentinel"

    $ruleCount = @(@(Get-TPNestedProperty -Object $Raw -Path 'Data.SentinelRules' -Default @()) | Where-Object { $null -ne $_ }).Count
    foreach ($pair in @(@('SentinelRules', 'SentinelAlertRules', 'AlertRuleListsRead', 'analytics rules', "$ruleCount analytics rule(s) read"),
                        @('SentinelConnectors', 'SentinelDataConnectors', 'DataConnectorListsRead', 'data connectors', 'data connectors read'))) {
        $key = $pair[0]; $section = $pair[1]; $what = $pair[3]
        $listsRead = & $n $pair[2]
        $sectionDone = & $done $section
        $parts = @($wsNotes)
        if (-not $sectionDone) {
            $sv = & $st $section
            $parts += if ($sv -eq 'NotRun') { "the $what were not read$(& $failNote $section)" } else { "the $what were not read in full in every onboarded workspace$(& $failNote $section)" }
        }
        $complete = $subComplete -and $wsComplete -and $sectionDone
        $out[$key].State = if ($complete) { 'Complete' } else { 'Incomplete' }
        $tail = if ($parts.Count -gt 0) { "; $($parts -join '; ')" } else { '' }
        $out[$key].Text = "Microsoft Sentinel: $($pair[4]), the list read in full in $listsRead of $onb onboarded workspace(s) ($wsText)$tail"
    }

    $amCount = @(@(Get-TPNestedProperty -Object $Raw -Path 'Data.AzureMonitorRules' -Default @()) | Where-Object { $null -ne $_ }).Count
    $amRead = & $n 'AzureMonitorRuleListsRead'
    $amDone = & $done 'AzureMonitorRules'
    $amParts = @()
    if (-not $amDone) {
        $sv = & $st 'AzureMonitorRules'
        $amParts += if ($sv -eq 'NotRun') { "the rules were not read$(& $failNote 'AzureMonitorRules')" } else { "the rules were not read in full in every subscription$(& $failNote 'AzureMonitorRules')" }
    }
    $out.AzureMonitor.State = if ($subComplete -and $amDone) { 'Complete' } else { 'Incomplete' }
    $amTail = if ($amParts.Count -gt 0) { "; $($amParts -join '; ')" } else { '' }
    $out.AzureMonitor.Text = "Azure Monitor: $amCount log search alert rule(s) read, the list read in full in $amRead of $read subscription(s)$amTail"

    if ($refused) { $out.RoleHint = Get-TPAzureReadRoleGuidance -SignInMode $out.SignInMode }
    return $out
}
