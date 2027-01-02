#Requires -Version 7.6
<#
.SYNOPSIS
    Build the prospect snapshot, a one-page summary for a prospective client and
    a second page tracing its first finding, from a saved results file. Offline: it connects to nothing.

.DESCRIPTION
    The same page Invoke-TPAssessment.ps1 -ProspectSnapshot writes after a run:
    the tenant and run date, how complete the evidence is (controls scored and
    not assessed, and why, with the maturity label, provisional when the
    evidence is incomplete), the top five open findings with their business
    risk, one line per kind of control the run did not assess, and the contact
    and offer from the loaded profile (Config/branding.psd1, or TP_PROFILE); and
    a second page tracing the first of those findings from risk to fix.

    The scope and the maturity label are computed from the file as -FromResults
    computes them: the replayed findings, the recorded coverage and raw data,
    and the license profile from the file's own AAD-Inventory SubscribedSkus
    (licensing unknown when that read did not succeed). A
    view: it creates no finding and moves no score. The page names no account.

    Refused (exit 4): a partial (-ControlId) or quick (-Quick) run, and an
    incident-response output.

    Output: <results base>-prospect-snapshot.html and .md in -OutputPath.

.PARAMETER ResultsPath
    The results file (-results.json) of a full run.
.PARAMETER OutputPath
    Folder for the two files. Default: the run's client folder,
    or the folder of -ResultsPath for an older run.
.PARAMETER PassThru
    Return the model and the file paths.

.EXAMPLE
    .\New-TPProspectSnapshot.ps1 -ResultsPath .\output\contoso.com\20261001-090000\internal\contoso-20261001-090000-results.json

.NOTES
    Data consumed: one -results.json file. Graph scopes / cmdlets used: none.
    Exit codes: 0 written, 4 refused or fatal.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "Results file not found: $_" }
        return $true
    })]
    [string] $ResultsPath,

    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        return $true
    })]
    [string] $OutputPath,

    [switch] $PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    # Through the shared entry helper (Lib/Initialize-TPEntryScript.ps1) with -Loader: the
    # psm1, not the manifest, whose RequiredModules (the Graph module) this script does not
    # need. A profile name that is not a profile is refused before anything loads, and
    # TP_PROFILE is put back. A failed import is thrown to the catch below (exit 4).
    . (Join-Path $scriptDir 'Lib' 'Resolve-TPProfilePath.ps1')
    . (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryScript.ps1')
    $entryImport = Import-TPEntryModule -ScriptDir $scriptDir -ProfileName '' -Loader
    if ($entryImport.ExitCode -ne 0) { throw $entryImport.Message }

    $path = (Resolve-Path -LiteralPath $ResultsPath).Path
    if (-not $OutputPath) { $OutputPath = Get-TPRunClientFolder -ResultsPath $path }
    $OutputPath = Resolve-TPFullPath -Path $OutputPath

    # Errors name the parameter, never the path or the content.
    $run = try { Read-TPProspectSnapshotInput -Path $path } catch { throw "-ResultsPath could not be read: $($_.Exception.Message)" }
    Write-Host ''
    if ($run.IsIncidentResponse) {
        Write-Host '  [!] That file is an incident-response output, not an assessment. Nothing was written.' -ForegroundColor Yellow
        exit 4
    }
    $meta = $run.Metadata
    $selection = Get-TPObjectField -Item $meta -Key 'ControlSelection' -Default $null
    # The license profile from the file's own SubscribedSkus, as the live
    # -ProspectSnapshot path passes the run's: without it the scope buckets
    # differ from the report's. $null (unknown) when the inventory read did
    # not succeed, never an empty profile, which would read as unlicensed.
    $scope = Get-TPAssessmentScope -Findings $run.Findings -Coverage $run.Coverage -RawData $run.RawData `
        -LicenseProfile (Get-TPLicenseProfileFromRawData -RawData $run.RawData) `
        -QuickScan:([bool](Get-TPObjectField -Item $meta -Key 'QuickScan' -Default $false)) `
        -SelectedControls (Get-TPSelectedControlIds -Metadata $meta)
    $maturity = Get-TPMaturityTier -Findings $run.Findings -Selection $selection -Coverage $run.Coverage -RawData $run.RawData
    $model = Get-TPProspectSnapshot -Findings $run.Findings -Metadata $meta -Scope $scope -Maturity $maturity `
        -AccountNames (Get-TPProspectAccountNames -RawData $run.RawData) -ChangeImpact $run.ChangeImpact `
        -RawData $run.RawData -Coverage $run.Coverage
    if (-not $model.Available) {
        Write-Host "  [!] $($model.Note)" -ForegroundColor Yellow
        Write-Host '      Nothing was written.' -ForegroundColor Yellow
        Write-Host ''
        exit 4
    }

    $base = [System.IO.Path]::GetFileNameWithoutExtension($path) -replace '-results\z', ''
    $files = Publish-TPProspectSnapshot -Model $model -OutputPath (Join-Path $OutputPath "$base-prospect-snapshot.html")
    Write-Host '  Prospect snapshot' -ForegroundColor Green
    Write-Host "  $($model.ScoredControls) of $($model.TotalControls) controls scored; maturity $($model.MaturityLabel); $($model.OpenTotal) open finding(s)." -ForegroundColor Cyan
    if ($run.DroppedFindings -gt 0) { Write-Host "  [i] $($run.DroppedFindings) malformed finding(s) in the file were left out." -ForegroundColor DarkGray }
    Write-Host ''
    Write-Host "  [+] HTML:     $($files.Html)" -ForegroundColor Green
    Write-Host "  [+] Markdown: $($files.Markdown)" -ForegroundColor Green
    Write-Host '  This script connected to nothing.' -ForegroundColor DarkGray
    Write-Host ''
    if ($PassThru) { return [pscustomobject]@{ Model = $model; Files = $files } }
    exit 0
} catch {
    Write-Error "Prospect snapshot failed: $($_.Exception.Message)" -ErrorAction Continue
    exit 4
}
