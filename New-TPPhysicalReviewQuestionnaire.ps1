#Requires -Version 7.6
<#
.SYNOPSIS
    Writes the physical and off-tenant review questionnaire for one client:
    the Attested and Hybrid controls of Config/nist-physical.json asked as
    questions. Offline: connects to nothing.

.DESCRIPTION
    A Microsoft 365 scan cannot see a locked server room, a certificate of
    destruction, a returned badge or how the office wireless authenticates.
    This writes those questions as Markdown, HTML and (when Python reportlab is
    available) a fillable PDF with a manifest. The client fills in the PDF;
    Import-TPPhysicalReviewQuestionnaire.ps1 reads it back into
    Config/physical-review/<client-slug>.psd1, and the next report shows each
    answer as "Attested, not verified". Answers are never scored.

    A prior answers file for the client, when present, pre-fills the form so
    the client re-attests rather than starts again.

    Data keys: none. Graph scopes / cmdlets: none.

.PARAMETER ClientName
    The client: titles the document and selects Config/physical-review/<slug>.psd1.

.PARAMETER OutputPath
    Folder to write into. Defaults to .\output.

.EXAMPLE
    .\New-TPPhysicalReviewQuestionnaire.ps1 -ClientName contoso.com

.NOTES
    Exit codes: 0 success, 4 fatal error.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $ClientName,

    [Parameter(Mandatory = $false)]
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed in -OutputPath.' }
        return $true
    })]
    [string] $OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    # Through the shared entry helper (Lib/Initialize-TPEntryScript.ps1) with -Loader: the
    # psm1, not the manifest, whose RequiredModules (the Graph module) this script does not
    # need. A profile name that is not a profile is refused before anything loads, and
    # TP_PROFILE is put back. A failed import is thrown to the catch below (exit 4).
    . (Join-Path $PSScriptRoot 'Lib' 'Resolve-TPProfilePath.ps1')
    . (Join-Path $PSScriptRoot 'Lib' 'Initialize-TPEntryScript.ps1')
    $entryImport = Import-TPEntryModule -ScriptDir $PSScriptRoot -ProfileName '' -Loader
    if ($entryImport.ExitCode -ne 0) { throw $entryImport.Message }

    # The current folder's output folder, or the data folder's for an installed copy.
    if (-not $OutputPath) {
        $OutputPath = if (Test-TPInstalledCopy -ScriptDir $PSScriptRoot) { Get-TPDefaultOutputPath -ScriptDir $PSScriptRoot } else { Join-Path (Get-Location).Path 'output' }
    }
    $OutputPath = Resolve-TPFullPath -Path $OutputPath

    $slug = ConvertTo-TPSSPClientSlug -ClientName $ClientName
    if (-not $slug) { throw "-ClientName '$ClientName' slugs to an empty string." }

    $answers = Get-TPManualReviewAnswers -ClientName $ClientName -Folder 'physical-review'
    $stamp   = Get-Date -Format 'yyyyMMdd-HHmmss'
    $mdPath  = Join-Path $OutputPath "$slug-$stamp-physical-review.md"

    Publish-TPPhysicalReviewQuestionnaire -Answers $answers -OutputPath $mdPath -ClientName $ClientName

    Write-Host ''
    foreach ($ext in @('.md', '.html', '.pdf', '.manifest.json')) {
        $p = [System.IO.Path]::ChangeExtension($mdPath, $ext)
        if (Test-Path -LiteralPath $p) { Write-Host "  [+] $p" -ForegroundColor Green }
    }
    if (-not (Test-Path -LiteralPath ([System.IO.Path]::ChangeExtension($mdPath, '.pdf')))) {
        Write-Host '  [i] No PDF: Python with reportlab was not found. The Markdown and HTML were written.' -ForegroundColor DarkGray
    }
    if ($answers.Available) { Write-Host "  [i] Pre-filled from $($answers.Path)" -ForegroundColor DarkGray }
    Write-Host ''
    exit 0
} catch {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    Write-Error "Physical review questionnaire failed: $($_.Exception.Message)"
    $ErrorActionPreference = $prevEap
    exit 4
}
