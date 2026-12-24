#Requires -Version 7.6
<#
.SYNOPSIS
    New-TPReportSite.ps1 — TenantPosture
    Purpose: Build the multi-page HTML report site (landing page, one page per workload, action-plan
             CSV) from an EXISTING results JSON. Connects to nothing, collects nothing, changes no
             verdict. Optionally places an independent ScubaGear scan beside each mapped control.
.PARAMETER ResultsPath
    A results JSON written by Invoke-TPAssessment (contains Findings, Metadata, BaselineCompliance).
.PARAMETER OutputPath
    Folder to write index.html, one <workload>.html per workload and ActionPlan.csv into.
.PARAMETER ScubaResultsPath
    Optional ScubaResults.csv from ScubaGear. Its results are shown beside mapped controls as an
    independent comparison, never as a score.
.EXAMPLE
    ./New-TPReportSite.ps1 -ResultsPath .\output\contoso.com\20260930-104906\internal\contoso-20260930-104906-results.json -OutputPath .\output\site
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })] [string] $ResultsPath,
    [Parameter(Mandatory)] [string] $OutputPath,
    [string] $ScubaResultsPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Through the shared entry helper (Lib/Initialize-TPEntryScript.ps1) with -Loader: the
# psm1, not the manifest, whose RequiredModules (the Graph module) this script does not
# need. A profile name that is not a profile is refused before anything loads, and
# TP_PROFILE is put back. A failed import is thrown, as Import-Module's error was.
. (Join-Path $PSScriptRoot 'Lib' 'Resolve-TPProfilePath.ps1')
. (Join-Path $PSScriptRoot 'Lib' 'Initialize-TPEntryScript.ps1')
$entryImport = Import-TPEntryModule -ScriptDir $PSScriptRoot -ProfileName '' -Loader
if ($entryImport.ExitCode -ne 0) { throw $entryImport.Message }
$j = Get-Content -LiteralPath $ResultsPath -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable -Depth 60
$meta = if ($j.ContainsKey('Metadata')) { [hashtable]$j.Metadata } else { @{} }
# Two statements: an if-statement that yields an empty array assigns null (see CLAUDE.md).
$findings = @()
if ($j.ContainsKey('Findings')) { $findings = @($j.Findings | Where-Object { $null -ne $_ }) }
$baseline = if ($j.ContainsKey('BaselineCompliance')) { $j.BaselineCompliance } else { $null }
# The run's coverage (a -Skip flag) and raw data, so the site files each unscored control as the
# report's scope section does.
$coverage = if ($j.ContainsKey('Coverage') -and $j.Coverage -is [System.Collections.IDictionary]) { $j.Coverage } else { $null }
$rawData = if ($j.ContainsKey('RawData') -and $j.RawData -is [System.Collections.IDictionary]) { $j.RawData } else { $null }
$r = Publish-TPReportSite -Metadata $meta -Findings $findings -OutputPath $OutputPath -BaselineCompliance $baseline -Coverage $coverage -RawData $rawData -ScubaResultsPath $ScubaResultsPath
Write-Host ("Report site: {0} findings across {1} workload page(s); {2} action-plan row(s)." -f $r.Findings, @($r.Workloads).Count, $r.ActionPlanRows)
Write-Host ("Open {0}" -f (Join-Path $OutputPath 'index.html'))
