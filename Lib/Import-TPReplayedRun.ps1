#Requires -Version 7.6
<#
.SYNOPSIS
    Import-TPReplayedRun.ps1 — TenantPosture
    Purpose: Loads a results file for -FromResults: its findings (re-validated),
             coverage, raw data and metadata, and runs the post-evaluation passes over them.
.DESCRIPTION
    One phase of Invoke-TPAssessment.ps1. The code was moved here from the
    entry script unchanged except where noted inline; it reads its inputs from
    its parameters (filled by name from the entry script by Get-TPPhaseArgument)
    and writes what a later step needs into -Result, never into script scope.
    It returns nothing on purpose: any pipeline output passes through to the
    caller as it did when this code ran inline.
    Data keys: restores every key the results file carries (Set-TPRawData); consumes AAD-Inventory through Invoke-TPPostEvaluation.
    Graph scopes / cmdlets: none (reads a file).
#>

function Import-TPReplayedRun {
    <#
    .SYNOPSIS
        The -FromResults source: what the connect, collect and evaluate phases produce on a live run, read from a results file.
    #>
    [CmdletBinding()]
    param(
        [string] $FromResults,
        [switch] $Quick,
        [string] $ThirdPartyEDR,
        [string] $ThirdPartyAwareness,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Result
    )

    Write-Host "[-] FromResults mode — regenerating reports from $FromResults" -ForegroundColor Cyan
    # PS7 -AsHashtable gives us hashtables all the way down so downstream
    # `.Contains(key)` (Maturity badge, threshold exit codes) works. The prior
    # `@{} + $priorData.Metadata` form threw `A hash table can only be added
    # to another hash table` because ConvertFrom-Json returns PSCustomObject.
    $priorData = Get-Content -LiteralPath $FromResults -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
    # A results file is input: fields Add-TPFinding validated on the live run are
    # re-validated here, and a finding that fails is dropped and named, never handed
    # to a publisher or the generated remediation script.
    $droppedReplay = @()
    $findings = Select-TPReplayedFinding -Findings @(Get-TPObjectField -Item $priorData -Key 'Findings' -Default @()) -Dropped ([ref]$droppedReplay)
    if (@($droppedReplay).Count -gt 0) {
        Write-Warning ("{0} finding(s) in {1} were dropped as malformed: {2}" -f @($droppedReplay).Count, $FromResults, (@($droppedReplay) -join '; '))
        Register-TPException -Source 'FromResults' -Message ("Dropped {0} malformed finding(s): {1}" -f @($droppedReplay).Count, (@($droppedReplay) -join '; '))
    }
    $priorConn = Get-TPObjectField -Item $priorData -Key 'Connections' -Default $null
    $priorMeta = Get-TPObjectField -Item $priorData -Key 'Metadata' -Default $null
    $conn = if ($priorConn) { [hashtable]$priorConn } else { @{} }
    $reportMetadata = if ($priorMeta) { [hashtable]$priorMeta } else {
        @{ TenantDomain='Unknown'; AssessmentDate=(Get-Date -Format 'MMMM dd, yyyy'); ToolVersion=$script:TPAssessmentVersion }
    }
    if ($Quick) {
        Write-Warning "-Quick has no effect with -FromResults: findings are loaded from the baseline JSON, not re-evaluated. To produce a Quick scan, re-run against the live tenant."
    }
    # A results file from a partial run (-ControlId) stays partial when it is
    # republished: the selection it recorded goes back into module state, so the
    # scope section, the baseline view and every report name the controls that
    # were not selected instead of reporting them as producing no result.
    $priorSelection = Get-TPObjectField -Item $reportMetadata -Key 'ControlSelection' -Default $null
    if ($null -ne $priorSelection) {
        Set-TPControlSelection -Selection $priorSelection
        $selNote = Format-TPControlSelectionNotice -Selection $priorSelection
        if ($selNote) { Write-Host "  [i] $selNote" -ForegroundColor Yellow }
    }

    # Restore the collection-side state the baseline carries. Without this a
    # republish silently loses it: Get-TPCoverage returns empty, so the
    # "collectors that did not complete" block and its limitation line vanish
    # from the regenerated report even though the JSON records the failures,
    # and every scope check that reads raw data has nothing to read. Both are
    # report-only on this path — evaluators are not re-run — so restoring them
    # cannot change a verdict, only stop the republish from looking cleaner
    # than the original run.
    if ($priorData.Contains('Coverage') -and $priorData.Coverage) {
        $restored = 0
        # Every status Register-TPCoverage accepts, read from its own ValidateSet so the two
        # cannot drift. 'Skipped' (a -Skip flag) must survive: dropping it filed every
        # operator-skipped control as a collection failure on the republish.
        $validCoverage = @((Get-Command Register-TPCoverage).Parameters['Status'].Attributes |
            Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } | ForEach-Object { $_.ValidValues })
        foreach ($famKey in @($priorData.Coverage.Keys)) {
            $entry  = $priorData.Coverage[$famKey]
            $status = [string](Get-TPObjectField -Item $entry -Key 'Status' -Default '')
            $note   = [string](Get-TPObjectField -Item $entry -Key 'Note'   -Default '')
            # Register-TPCoverage validates Status; a baseline written by a
            # future version could carry a value this build does not know, and
            # that must not abort the republish.
            if ($status -notin $validCoverage) { continue }
            try { Register-TPCoverage -Family ([string]$famKey) -Status $status -Note $note; $restored++ } catch { }
        }
        if ($restored -gt 0) { Write-Host "  [+] Restored coverage for $restored collector(s)" -ForegroundColor Green }
    }
    if ($priorData.Contains('RawData') -and $priorData.RawData) {
        foreach ($rdKey in @($priorData.RawData.Keys)) {
            try { Set-TPRawData -Key ([string]$rdKey) -Data $priorData.RawData[$rdKey] } catch { }
        }
    }
    $tenantTag = if ($reportMetadata.TenantDomain) { ($reportMetadata.TenantDomain -split '\.')[0] } else { 'tenant' }
    # OWASP A01 — strip any non-[a-zA-Z0-9-] before using tenantTag in a file path
    $tenantTag = $tenantTag -replace '[^a-zA-Z0-9-]', ''
    if (-not $tenantTag) { $tenantTag = 'tenant' }
    $baseName = "$tenantTag-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    Write-Host "  [+] Loaded $($findings.Count) findings" -ForegroundColor Green
    # The post-evaluation passes, in their one order (Lib/Invoke-TPPostEvaluation.ps1),
    # over the loaded findings. The approval record is named by the domain the
    # results file recorded; license gating reads the restored AAD-Inventory raw
    # data and moves nothing without it.
    $post = Invoke-TPPostEvaluation -Findings $findings -ThirdPartyEDR ([string]$ThirdPartyEDR) -ThirdPartyAwareness ([string]$ThirdPartyAwareness) -TenantDomain ([string]$reportMetadata.TenantDomain)
    if ($ThirdPartyEDR)       { $reportMetadata['ThirdPartyEDR'] = $ThirdPartyEDR }
    if ($ThirdPartyAwareness) { $reportMetadata['ThirdPartyAwareness'] = $ThirdPartyAwareness }
    foreach ($line in $post.Messages) { Write-Host "  [i] $line" -ForegroundColor DarkGray }

    # What the publish phase and the summary read.
    $Result['Findings']       = $findings
    $Result['Conn']           = $conn
    $Result['ReportMetadata'] = $reportMetadata
    $Result['BaseName']       = $baseName
}
