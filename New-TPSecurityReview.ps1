#Requires -Version 7.6
<#
.SYNOPSIS
    Build the client-facing security configuration review (HTML and PDF) from
    a saved results file. Offline: it connects to nothing.

.DESCRIPTION
    Reads one -results.json written by a FULL assessment run (one that carries
    the Conditional Access and Intune checklists) and writes
    <tenant>-security-review-<yyyyMMdd-HHmmss>.html and, unless -NoPdf, a PDF of
    it printed by the Microsoft Edge (or Chrome) already on this computer.

    The review groups every check into: recommended next steps (with what to
    change), ready to turn on (a report-only policy exists), in place, and not
    checked. Page one says it is a point-in-time configuration review, not an
    audit or a compliance determination. No policy name or command is printed.
    Accounts are named only in the Account lifecycle section (leavers and
    direct access, when the results file carries it), by display name and UPN
    only, up to 25 per check with the total.

    A partial (-ControlId) or quick (-Quick) run is refused (exit 4), and so is
    an incident-response output or a results file without the checklists.

.PARAMETER ResultsPath
    The results file (-results.json) of a full run.
.PARAMETER ClientName
    The name printed on the report. Default: the tenant domain.
.PARAMETER PreparedBy
    Who prepared it. Default: the company name of the loaded profile.
.PARAMETER Profile
    A practice profile (Config/profiles/<name>.psd1) for branding.
.PARAMETER OutputPath
    Folder for the files. Default: the run's client folder,
    or the folder of -ResultsPath for an older run.
.PARAMETER NoPdf
    Write the HTML only.

.EXAMPLE
    .\New-TPSecurityReview.ps1 -ResultsPath .\output\contoso.com\20261028-090000\internal\contoso-20261028-090000-results.json -ClientName 'Contoso Ltd' -Profile example

.NOTES
    Data consumed: one -results.json. Graph scopes / cmdlets used: none.
    Exit codes: 0 success (a PDF that could not be printed is reported, the HTML
    is still written), 4 refused or fatal.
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

    [ValidateLength(0, 120)]
    [string] $ClientName = '',

    [ValidateLength(0, 120)]
    [string] $PreparedBy = '',

    [ValidatePattern('^[a-z0-9-]{0,40}$', Options = 'None')]
    [string] $Profile = '',

    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        return $true
    })]
    [string] $OutputPath,

    [switch] $NoPdf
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
    $entryImport = Import-TPEntryModule -ScriptDir $scriptDir -ProfileName $Profile -Loader
    if ($entryImport.ExitCode -ne 0) { throw $entryImport.Message }

    $resultsFull = (Resolve-Path -LiteralPath $ResultsPath).Path
    if (-not $OutputPath) { $OutputPath = Get-TPRunClientFolder -ResultsPath $resultsFull }
    $OutputPath = Resolve-TPFullPath -Path $OutputPath
    $null = [System.IO.Directory]::CreateDirectory($OutputPath)
    # The same proof every entry point makes before writing tenant data: the
    # folder can hold an owner-only file (an exFAT stick cannot).
    try { $null = Test-TPSensitiveOutputFolder -Path $OutputPath }
    catch { Write-Host "  [!] $($_.Exception.Message)" -ForegroundColor Red; exit 4 }

    $run = Read-TPRunRecord -Path $resultsFull -IncludeChecklists
    if ($run.IsIncidentResponse) {
        Write-Host '  [!] That file is an incident-response output, not an assessment. Nothing was written.' -ForegroundColor Yellow
        exit 4
    }
    $model = Get-TPSecurityReviewReport -CAChecklist $run.CAChecklist -IntuneChecklist $run.IntuneChecklist -AccountLifecycle $run.AccountLifecycle -Metadata $run.Metadata -ClientName $ClientName -PreparedBy $PreparedBy
    Write-Host ''
    if (-not $model.Available) {
        Write-Host "  [!] $($model.Note)" -ForegroundColor Yellow
        Write-Host '      Nothing was written.' -ForegroundColor Yellow
        exit 4
    }

    $tag = (($model.TenantDomain -split '\.')[0]) -replace '[^a-zA-Z0-9-]', ''
    if (-not $tag) { $tag = 'tenant' }
    $base = "$tag-security-review-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    $files = Publish-TPSecurityReviewReport -Model $model -OutputPath (Join-Path $OutputPath "$base.html") -Pdf:(-not $NoPdf)

    $names = $model.GroupNames
    Write-Host "  Security configuration review: $($model.ClientName)" -ForegroundColor Green
    foreach ($k in $names.Keys) { Write-Host ("    {0,-30} {1,3} of {2}" -f $names[$k], $model.Counts[$k], $model.Total) }
    Write-Host ''
    Write-Host "  [+] HTML: $($files.Html)" -ForegroundColor Green
    if ($files.Pdf) { Write-Host "  [+] PDF:  $($files.Pdf)" -ForegroundColor Green }
    elseif ($files.PdfNote) { Write-Host "  [!] $($files.PdfNote)" -ForegroundColor Yellow }
    Write-Host '  This script connected to nothing.' -ForegroundColor DarkGray
    Write-Host ''
    exit 0
} catch {
    Write-Error "Security review failed: $($_.Exception.Message)" -ErrorAction Continue
    exit 4
}
