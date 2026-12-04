#Requires -Version 7.0
<#
.SYNOPSIS
    Invoke-TPEvaluatePhase.ps1 — TenantPosture
    Purpose: Phase 3 of an assessment: runs the evaluators (all, -Quick or the
             selected controls'), the post-evaluation passes, and builds the report metadata.
.DESCRIPTION
    One phase of Invoke-TPAssessment.ps1. The code was moved here from the
    entry script unchanged except where noted inline; it reads its inputs from
    its parameters (filled by name from the entry script by Get-TPPhaseArgument)
    and writes what a later step needs into -Result, never into script scope.
    It returns nothing on purpose: any pipeline output passes through to the
    caller as it did when this code ran inline.
    Data keys: reads the raw data through the evaluators; none set here.
    Graph scopes / cmdlets: Get-MgContext (the signed-in account, for the report metadata).
#>

function Invoke-TPEvaluatePhase {
    <#
    .SYNOPSIS
        Runs the evaluators and the post-evaluation passes and builds the report metadata.
    #>
    [CmdletBinding()]
    param(
        [string] $UserPrincipalName,
        [switch] $Quick,
        [string] $ThirdPartyEDR,
        [string] $ThirdPartyAwareness,
        $Conn,
        $ControlSelection,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Result
    )

    # ── Run evaluators ───────────────────────────────────────────────────────
    Write-Host ""
    Write-Host "[-] Running evaluators..." -ForegroundColor Cyan

    # Evaluator invocation is delegated to the module's Invoke-TPEvaluatorSafe,
    # which additionally back-fills an 'Error' finding for any control an
    # evaluator owns but fails to assess — so a single evaluator bug can never
    # silently drop a control from the report. See Lib/Invoke-TPEvaluatorSafe.ps1.

    # All evaluators discovered by name from the loaded module
    $evaluators = @(Get-Command -Module TenantPosture -Name 'Test-TPControl*' -ErrorAction SilentlyContinue |
                    Select-Object -ExpandProperty Name)

    # ── -Quick: filter evaluators to those that handle Critical / High controls
    # NOTE: filter is by evaluator FUNCTION name, so any workload-level function
    # that handles BOTH Critical/High and Medium/Low controls (DEF-1.x, PVW-*,
    # SPO-*, etc) will still emit its Low/Medium findings. The maturity badge
    # and HTML score ring reflect the actual set, not the requested severity
    # range. Treat -Quick as "skip the workloads that ONLY have low-severity
    # checks" rather than "skip every Low/Medium finding."
    if ($Quick) {
        $highSevEvaluators = @{}
        # Fail-closed: a corrupt controls.json must not silently produce a
        # filter that excludes every evaluator and exits 2 ("no findings").
        # The outer try/catch already turns this into fatal=4 with a message.
        foreach ($ctrl in (Get-TPControlDefinitions)) {
            if ($ctrl.Severity -in @('Critical','High') -and $ctrl.EvaluatorFunction) {
                $highSevEvaluators[$ctrl.EvaluatorFunction] = $true
            }
        }
        # Test-TPControlDevice owns the 39 DEV-* endpoint checks (3 Critical,
        # 20 High) defined in Config/device-controls.json, NOT controls.json, so
        # the loop above never sees it and -Quick silently dropped every
        # endpoint finding even when -DeviceResults was supplied. Keep it in
        # the Quick set explicitly.
        $highSevEvaluators['Test-TPControlDevice'] = $true
        $beforeCount = $evaluators.Count
        $evaluators  = @($evaluators | Where-Object { $highSevEvaluators.ContainsKey($_) })
        Write-Host "  [i] Quick mode: $($evaluators.Count) of $beforeCount evaluators (workloads with Critical+High only; lower-severity findings inside those workloads still surface)" -ForegroundColor Yellow
    }

    # A partial run (-ControlId) runs only the evaluators of the selected controls.
    if ($null -ne $controlSelection) {
        $beforeCount = $evaluators.Count
        $evaluators  = @($evaluators | Where-Object { $_ -in @($controlSelection.EvaluatorFunctions) })
        Write-Host "  [i] Partial run: $($evaluators.Count) of $beforeCount evaluators (the evaluators of the $($controlSelection.SelectedCount) selected control(s))" -ForegroundColor Yellow
    }

    foreach ($ev in $evaluators) {
        Invoke-TPEvaluatorSafe -EvaluatorFunction $ev
    }

    # The post-evaluation passes, in their one order (Lib/Invoke-TPPostEvaluation.ps1),
    # over the findings in module state. The approval record is the CONNECTED
    # tenant's. On a partial run, findings a shared evaluator emitted for controls
    # the operator did not select (Test-TPControlDefender owns six) are dropped
    # last, after every verdict-changing step, and recorded in the metadata.
    $postParams = @{
        ThirdPartyEDR       = [string]$ThirdPartyEDR
        ThirdPartyAwareness = [string]$ThirdPartyAwareness
        TenantDomain        = [string]$conn.TenantDomain
    }
    if ($null -ne $controlSelection) { $postParams['SelectedControlIds'] = @($controlSelection.SelectedControlIds) }
    $post = Invoke-TPPostEvaluation @postParams
    $selectionDropped = @($post.SelectionDropped)
    foreach ($line in $post.Messages) { Write-Host "  [i] $line" -ForegroundColor DarkGray }

    $findings = Get-TPFindings
    Write-Host "  [+] $($findings.Count) findings evaluated" -ForegroundColor Green

    # ── Build report metadata ────────────────────────────────────────────────
    $tenantTag = if ($conn.TenantDomain) { ($conn.TenantDomain -split '\.')[0] } else { 'tenant' }
    # OWASP A01 — strip any non-[a-zA-Z0-9-] before using tenantTag in a file path
    $tenantTag = $tenantTag -replace '[^a-zA-Z0-9-]', ''
    if (-not $tenantTag) { $tenantTag = 'tenant' }
    $baseName = "$tenantTag-$(Get-Date -Format 'yyyyMMdd-HHmmss')"

    $reportMetadata = @{
        TenantDomain   = $conn.TenantDomain
        TenantId       = $conn.TenantId
        # The account that actually signed in when no UPN was given (the GUI
        # and -TenantDomain runs), so the report never names nobody.
        Operator       = $(if ($UserPrincipalName) { $UserPrincipalName } elseif (Get-Command Get-MgContext -ErrorAction SilentlyContinue) { [string](Get-MgContext).Account } else { '' })
        AssessmentDate = (Get-Date).ToString('MMMM dd, yyyy')
        AssessmentTime = (Get-Date).ToString('o')
        ToolVersion    = $TPAssessmentVersion
        Brand          = $TPBrand
        QuickScan      = [bool]$Quick
        ThirdPartyEDR  = [string]$ThirdPartyEDR
        ThirdPartyAwareness = [string]$ThirdPartyAwareness
    }
    # The selection is part of the record: a partial run's results file says it
    # is partial, and a republish of it stays partial.
    if ($null -ne $controlSelection) {
        $reportMetadata['ControlSelection'] = ConvertTo-TPControlSelectionRecord -Selection $controlSelection -DroppedFindings $selectionDropped
        Set-TPControlSelection -Selection $reportMetadata['ControlSelection']
    }

    # What the publish phase and the summary read.
    $Result['Findings']       = $findings
    $Result['ReportMetadata'] = $reportMetadata
    $Result['BaseName']       = $baseName
}
