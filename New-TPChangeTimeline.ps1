#Requires -Version 7.6
<#
.SYNOPSIS
    List the configuration objects in one saved results file that carry a
    created or last-modified date, newest first, optionally flagged against a
    start date. Offline: it connects to nothing.

.DESCRIPTION
    Answers "what in this tenant was built or changed since <date>" from data
    an assessment already collected: Conditional Access policies, Intune
    endpoint security policies (settings catalog), Exchange Online connectors
    and transport rules, application permission grants and groups. Each row
    shows the object, its created and last-modified dates (UTC) and, with
    -Since, whether it was created or changed on or after that date.

    Dates persist with the object, so the timeline can reach back further than
    the audit log's retention. It does not say who made a change, a
    last-modified date is only the latest change, and deleted objects are not
    listed; the page says so, lists which sources were read and names the
    areas the results file carries no dates for. A view: it creates no finding
    and moves no score.

    Output: <tenant>-changes-<yyyyMMdd-HHmmss>.html, .md and .csv in
    -OutputPath.

.PARAMETER Results
    The results file (-results.json) of a full Invoke-TPAssessment.ps1 run.
.PARAMETER Since
    Optional date (UTC). Rows are flagged Created since, Changed since, Before
    or No date recorded.
.PARAMETER OutputPath
    Folder for the files. Default: the folder of -Results.
.PARAMETER PassThru
    Return the model and the file paths.

.EXAMPLE
    .\New-TPChangeTimeline.ps1 -Results .\output\contoso.com\20261219-090000\internal\contoso-20261219-090000-results.json -Since 2025-11-01

.NOTES
    Data consumed: one -results.json file (Metadata and the RawData keys
    AAD-CAPolicies, Intune-EndpointSecurity, EXO-Inventory, AAD-AppPermissions,
    AAD-Groups; names, dates and one descriptive field per object only).
    Graph scopes / cmdlets used: none.
    Exit codes: 0 written, 2 no dated object in the sources read, 4 refused or
    fatal.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "Results file not found: $_" }
        return $true
    })]
    [string] $Results,

    [Nullable[datetime]] $Since,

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
    # Through the shared entry helper with -Loader: the psm1, not the manifest,
    # whose RequiredModules (the Graph module) this script does not need.
    . (Join-Path $scriptDir 'Lib' 'Resolve-TPProfilePath.ps1')
    . (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryScript.ps1')
    $entryImport = Import-TPEntryModule -ScriptDir $scriptDir -ProfileName '' -Loader
    if ($entryImport.ExitCode -ne 0) { throw $entryImport.Message }

    $path = (Resolve-Path -LiteralPath $Results).Path
    if (-not $OutputPath) { $OutputPath = Split-Path -Parent $path }
    $OutputPath = Resolve-TPFullPath -Path $OutputPath

    # Errors name the parameter, never the path.
    try { $record = Read-TPChangeTimelineSource -Path $path } catch { throw "-Results could not be read: $($_.Exception.Message)" }

    $timeline = Get-TPChangeTimeline -Record $record -Since $Since
    Write-Host ''
    if (-not $timeline.Available) {
        Write-Host "  [!] $($timeline.Note)" -ForegroundColor Yellow
        Write-Host '      Nothing was written.' -ForegroundColor Yellow
        Write-Host ''
        exit $(if ($timeline.Refused) { 4 } else { 2 })
    }

    $files = Publish-TPChangeTimeline -Timeline $timeline -OutputPath $OutputPath
    Write-Host '  Change timeline' -ForegroundColor Green
    Write-Host "  $($timeline.Headline)" -ForegroundColor Cyan
    foreach ($s in @($timeline.Sources)) { if ($s.State -notin @('Read')) { Write-Host "  [i] $($s.Kind): $($s.State)" -ForegroundColor DarkGray } }
    Write-Host ''
    Write-Host "  [+] HTML:     $($files.Html)" -ForegroundColor Green
    Write-Host "  [+] Markdown: $($files.Markdown)" -ForegroundColor Green
    Write-Host "  [+] CSV:      $($files.Csv)" -ForegroundColor Green
    Write-Host '  This script connected to nothing.' -ForegroundColor DarkGray
    Write-Host ''
    if ($PassThru) { return [pscustomobject]@{ Timeline = $timeline; Files = $files } }
    exit 0
} catch {
    Write-Error "Change timeline failed: $($_.Exception.Message)" -ErrorAction Continue
    exit 4
}
