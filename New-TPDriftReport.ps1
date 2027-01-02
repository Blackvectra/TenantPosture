#Requires -Version 7.6
<#
.SYNOPSIS
    Report drift between two saved runs of one tenant: the controls that got
    worse since the previous run, the controls that stopped being assessed,
    and the controls that improved. Offline: it connects to nothing.

.DESCRIPTION
    Built for scheduled monitoring: run an assessment on a schedule, then run
    this script, and let the scheduler act on its exit code.

    With -Path (a folder; default .\output) it compares the newest run in the
    folder with the newest earlier run made with the same control selection
    and the same skipped collections, by the names an assessment writes,
    <tenant>-<yyyyMMdd-HHmmss>-results.json. An earlier run made with a
    different selection (a -ControlId re-check, a -Quick scan) or with other
    -Skip flags is skipped and named. When the folder holds more than one
    tenant, name one with -Tenant (the first label of its domain, as in the
    file name). With -BeforeResults and -AfterResults it compares exactly those
    two files.

    Each control is judged at its worst finding in each run, with the proof of
    fix's verdict rule (Get-TPRemediationProofVerdict). The report lists, in
    this order: regressions (Satisfied to Partial or Gap, Partial to Gap);
    controls newly not assessed (a verdict before, none now: never counted as
    a regression, because the tool did not read them); controls newly assessed;
    improvements. Evidence: both run times (UTC), tool versions, file names
    and SHA-256; never the operator or the tenant ID.

    Refused (exit 4, nothing written): the runs are from different tenants
    (their TenantIds differ, or one has none), the later run is not newer, a
    file is an incident-response output or cannot be read, the two files were
    made with different control selections or different skipped collections
    (a -Skip flag, or a service the Microsoft cloud does not offer), or fewer
    than two runs exist. A results file with no Coverage block does not record
    what it skipped: the pair is compared and a note says so.

    Output: <tenant>-drift-<yyyyMMdd-HHmmss>.html and .md in -OutputPath. A
    view: it creates no finding and changes no score.

.PARAMETER Path
    The folder holding the runs. Default: <script folder>\output. Its
    client folders are read too; when two clients share a first label, pass
    one client's folder, output\<client>.
.PARAMETER Tenant
    The tenant label in the file names (the first label of the domain).
    Needed only when -Path holds runs of more than one tenant.
.PARAMETER BeforeResults
    The earlier results file (-results.json).
.PARAMETER AfterResults
    The later results file of the same tenant.
.PARAMETER OutputPath
    Folder for the two files. Default: the folder of the later run.
.PARAMETER PassThru
    Also return a result object: Outcome, ExitCode, Message, Drift (the
    model), Files and SkippedRuns. The exit code is set either way.

.EXAMPLE
    .\New-TPDriftReport.ps1 -Path .\output -Tenant contoso
.EXAMPLE
    .\New-TPDriftReport.ps1 -BeforeResults .\output\contoso.com\20261101-020000\internal\contoso-20261101-020000-results.json `
        -AfterResults .\output\contoso.com\20261108-020000\internal\contoso-20261108-020000-results.json

.NOTES
    Data consumed: -results.json files. Graph scopes / cmdlets used: none.
    Exit codes (for a scheduler):
      0  compared; no regression and no control newly not assessed
      2  nothing to compare (neither run has a finding)
      4  could not compare: fewer than two runs, different tenants, different
         control selections, a later run that is not newer, an unreadable or
         incident-response file, or a fatal error
      5  compared; at least one regression
      6  compared; no regression, but at least one control newly not assessed
    0, 2 and 4 keep the meaning they have for every TenantPosture script.
    1 (auth failure) and 3 (partial collection) describe an assessment that
    signs in and collects, which this script never does, so they are not
    used; 5 and 6 are this script's own and collide with no other meaning.
#>
[CmdletBinding(DefaultParameterSetName = 'Folder')]
param(
    [Parameter(ParameterSetName = 'Folder')]
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        if (-not (Test-Path -LiteralPath $_ -PathType Container)) { throw "Folder not found: $_" }
        return $true
    })]
    [string] $Path,

    [Parameter(ParameterSetName = 'Folder')]
    [ValidatePattern('\A[A-Za-z0-9-]{1,63}\z', Options = 'None')]
    [string] $Tenant,

    [Parameter(Mandatory, ParameterSetName = 'Files')]
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "Results file not found: $_" }
        return $true
    })]
    [string] $BeforeResults,

    [Parameter(Mandatory, ParameterSetName = 'Files')]
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "Results file not found: $_" }
        return $true
    })]
    [string] $AfterResults,

    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        return $true
    })]
    [string] $OutputPath,

    [switch] $PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$skipped = [System.Collections.Generic.List[string]]::new()
# One exit point: the result object (with -PassThru) and the exit code always agree.
$finish = {
    param([string] $Outcome, [int] $Code, [string] $Message, [object] $Drift = $null, [object] $Files = $null)
    if ($Code -eq 4 -or $Code -eq 2) {
        Write-Host ''
        Write-Host "  [!] $Message" -ForegroundColor Yellow
        Write-Host '      Nothing was written.' -ForegroundColor Yellow
        Write-Host ''
    }
    if ($PassThru) {
        [pscustomobject]@{
            Outcome     = $Outcome
            ExitCode    = $Code
            Message     = $Message
            Drift       = $Drift
            Files       = $Files
            SkippedRuns = $skipped.ToArray()
        }
    }
    exit $Code
}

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

    # Errors name the file, never its content.
    $read = {
        param([string] $File)
        try { return (Read-TPRunRecord -Path $File -Hash) } catch { throw "$(Split-Path -Leaf $File) could not be read: $($_.Exception.Message)" }
    }

    if ($PSCmdlet.ParameterSetName -eq 'Files') {
        $afterPath = (Resolve-Path -LiteralPath $AfterResults).Path
        try {
            $before = & $read (Resolve-Path -LiteralPath $BeforeResults).Path
            $after = & $read $afterPath
        } catch { & $finish 'Failed' 4 $_.Exception.Message }
    } else {
        if (-not $Path) { $Path = Get-TPDefaultOutputPath -ScriptDir $scriptDir }
        if (-not (Test-Path -LiteralPath $Path -PathType Container)) { & $finish 'Failed' 4 'The output folder does not exist, so there are no runs to compare.' }
        $pair = Get-TPDriftRunPair -Path (Resolve-Path -LiteralPath $Path).Path -Tenant $Tenant
        foreach ($s in @($pair.Skipped)) { $skipped.Add($s) }
        if ($pair.Status -ne 'Ok') { & $finish 'Failed' 4 $pair.Message }
        $afterPath = $pair.AfterPath
        $before = $pair.Before
        $after = $pair.After
    }
    if (-not $OutputPath) { $OutputPath = Split-Path -Parent $afterPath }
    $OutputPath = Resolve-TPFullPath -Path $OutputPath

    $drift = Get-TPDriftReport -Before $before -After $after
    if (-not $drift.Available) {
        if ($drift.Refused) { & $finish 'Failed' 4 $drift.Note $drift }
        & $finish 'NothingToCompare' 2 $drift.Note $drift
    }
    if ($skipped.Count -gt 0) { $drift.Notes = @($drift.Notes) + @("Earlier runs skipped: $(@($skipped) -join ' ')") }

    $files = Publish-TPDriftReport -Drift $drift -OutputPath $OutputPath
    Write-Host ''
    Write-Host '  Drift report' -ForegroundColor Green
    Write-Host "  $($drift.Headline)" -ForegroundColor $(if ($drift.HasRegressions) { 'Red' } elseif ($drift.HasNewlyNotAssessed) { 'Yellow' } else { 'Cyan' })
    foreach ($row in @($drift.Regressions)) { Write-Host "    Regressed  $($row.ControlId) ($($row.Severity)): $($row.BeforeState) -> $($row.AfterState)" -ForegroundColor Red }
    foreach ($row in @($drift.NewlyNotAssessed)) { Write-Host "    Not assessed now  $($row.ControlId): $($row.BeforeState) -> $($row.AfterState)" -ForegroundColor Yellow }
    foreach ($n in @($drift.Notes)) { Write-Host "  [i] $n" -ForegroundColor DarkGray }
    Write-Host ''
    Write-Host "  [+] HTML:     $($files.Html)" -ForegroundColor Green
    Write-Host "  [+] Markdown: $($files.Markdown)" -ForegroundColor Green
    Write-Host '  This script connected to nothing.' -ForegroundColor DarkGray
    Write-Host ''
    if ($drift.HasRegressions) { & $finish 'Regressions' 5 $drift.Headline $drift $files }
    if ($drift.HasNewlyNotAssessed) { & $finish 'NewlyNotAssessed' 6 $drift.Headline $drift $files }
    & $finish 'NoRegressions' 0 $drift.Headline $drift $files
} catch {
    Write-Error "Drift report failed: $($_.Exception.Message)" -ErrorAction Continue
    exit 4
}
