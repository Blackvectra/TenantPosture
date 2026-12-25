#Requires -Version 7.6
<#
.SYNOPSIS
    Reads a FILLED physical review questionnaire PDF (from
    New-TPPhysicalReviewQuestionnaire.ps1) into
    Config/physical-review/<client-slug>.psd1. Connects to nothing.

.DESCRIPTION
    The physical counterpart of Import-TPManualReviewQuestionnaire.ps1, with the
    same rules from Lib/ConvertFrom-TPReviewFormFields.ps1: a blank Status is
    never guessed; 'Not applicable' without a reason, 'Compensating control'
    without a description, 'Risk accepted' without who and until when, and a
    'Date attested' that is not yyyy-mm-dd are each rejected for that one
    control and listed for follow-up.

    NEVER OVERWRITES AN EXISTING ANSWERS FILE: an existing file gets a
    paste-in snippet beside it, because re-serializing it would discard its
    comments.

    Only a manifest tagged Form 'PhysicalReview' is accepted, so a manual-review
    PDF cannot be filed as physical answers by mistake.

    An imported answer is the client's attestation. The report shows it as
    "Attested, not verified"; it creates no finding and moves no score.

    Data keys: none. Graph scopes / cmdlets: none.

.PARAMETER PdfPath
    Path to the filled questionnaire PDF.

.PARAMETER ManifestPath
    Companion manifest JSON. Defaults to the PDF path with .manifest.json.

.PARAMETER ClientName
    The client, resolved to Config/physical-review/<slug>.psd1.

.EXAMPLE
    .\Import-TPPhysicalReviewQuestionnaire.ps1 -PdfPath .\output\contoso-com-physical-review-filled.pdf -ManifestPath .\output\contoso-com-20261203-101500-physical-review.manifest.json -ClientName contoso.com

.NOTES
    Exit codes: 0 success (including "nothing usable to import"), 1 bad
    input, 4 fatal error (Python/pypdf unavailable, PDF unreadable, wrong form).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed in -PdfPath.' }
        if (-not (Test-Path -LiteralPath $_)) { throw "PDF not found: $_" }
        return $true
    })]
    [string] $PdfPath,

    [Parameter(Mandatory = $false)]
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed in -ManifestPath.' }
        return $true
    })]
    [string] $ManifestPath,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $ClientName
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

    if (-not $ManifestPath) {
        $dir  = Split-Path -Parent $PdfPath
        $base = [System.IO.Path]::GetFileNameWithoutExtension($PdfPath)
        $ManifestPath = if ($dir) { Join-Path $dir "$base.manifest.json" } else { "$base.manifest.json" }
    }
    if (-not (Test-Path -LiteralPath $ManifestPath)) {
        throw "Manifest not found: $ManifestPath — it is written beside the PDF by New-TPPhysicalReviewQuestionnaire.ps1 and maps form fields back to NIST controls."
    }

    $manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding utf8 | ConvertFrom-Json -ErrorAction Stop
    # Absent Form means a manifest written before the tag existed, which can only
    # be a manual-review one: refused here like any other form.
    $form = [string](Get-TPObjectField -Item $manifest -Key 'Form' -Default 'ManualReview')
    if ($form -ne 'PhysicalReview') {
        throw "Manifest at $ManifestPath is for the '$form' questionnaire, not the physical review one. Use Import-TPManualReviewQuestionnaire.ps1 for ManualReview."
    }

    $indexToId = @{}
    foreach ($m in @(Get-TPObjectField -Item $manifest -Key 'Items' -Default @())) {
        $i  = [int](Get-TPObjectField -Item $m -Key 'Index' -Default 0)
        $id = [string](Get-TPObjectField -Item $m -Key 'ControlId' -Default '')
        if ($i -gt 0 -and $id) { $indexToId[$i] = $id }
    }
    if ($indexToId.Count -eq 0) { throw "Manifest at $ManifestPath names no items — nothing to import." }

    $pythonCmd = $null
    foreach ($py in @('python3', 'python')) {
        try { if (Test-TPPythonModule -Python $py -Module 'pypdf') { $pythonCmd = $py; break } } catch { }
    }
    if (-not $pythonCmd) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        Write-Error "pypdf not available (tried python3/python). Install it with 'pip install pypdf' and re-run. Nothing was written."
        $ErrorActionPreference = $prevEap
        exit 4
    }

    # The returned PDF is untrusted: read only through the bounded reader.
    $fieldMap = Read-TPQuestionnaireFields -PdfPath $PdfPath -Python $pythonCmd

    $result        = ConvertFrom-TPReviewFormFields -FieldMap $fieldMap -IndexToId $indexToId -IncludeAttestedDate
    $accepted      = $result.Accepted
    $needsFollowUp = @($result.NeedsFollowUp)
    $unanswered    = $result.Unanswered

    if ($accepted.Count -eq 0) {
        Write-Host ''
        Write-Host "  [!] Nothing usable to import — $unanswered control(s) left blank, $($needsFollowUp.Count) rejected pending follow-up." -ForegroundColor Yellow
        foreach ($n in $needsFollowUp) { Write-Host "      - $n" -ForegroundColor Yellow }
        exit 0
    }

    $slug = ConvertTo-TPSSPClientSlug -ClientName $ClientName
    if (-not $slug) { throw "-ClientName '$ClientName' slugs to an empty string — cannot resolve an answers file." }
    $targetPath = Get-TPOperatorConfigPath -ScriptDir $PSScriptRoot -Child 'physical-review', "$slug.psd1"

    $header = @"
# Physical and off-tenant review answers — $ClientName
#
# Created by Import-TPPhysicalReviewQuestionnaire.ps1 from a filled
# questionnaire on $(Get-Date -Format 'yyyy-MM-dd'). Read with
# Import-PowerShellDataFile: data only, never executed. Same status values
# and required fields as Config/manual-review (see
# Config/physical-review/example.psd1).
#
# Each answer is the client's attestation for a control Microsoft 365 cannot
# show. The report labels it "Attested, not verified"; it is never scored.
"@
    $written = Write-TPReviewAnswersFile -Accepted $accepted -TargetPath $targetPath -HeaderComment $header -SourceDescription $PdfPath

    Write-Host ''
    if ($written.Created) {
        Write-Host "  [+] Created $targetPath with $($accepted.Count) answered control(s)." -ForegroundColor Green
    } else {
        Write-Host "  [+] $targetPath already exists — wrote $($accepted.Count) answer(s) to:" -ForegroundColor Green
        Write-Host "      $($written.Path)" -ForegroundColor Green
        Write-Host "      Paste its contents into the existing file's Controls block by hand." -ForegroundColor Yellow
    }
    if ($unanswered -gt 0) {
        Write-Host "  [i] $unanswered control(s) were left blank on the form — no change made for those." -ForegroundColor DarkGray
    }
    if ($needsFollowUp.Count -gt 0) {
        Write-Host ''
        Write-Host "  [!] $($needsFollowUp.Count) control(s) need follow-up before they can be recorded:" -ForegroundColor Yellow
        foreach ($n in $needsFollowUp) { Write-Host "      - $n" -ForegroundColor Yellow }
    }
    Write-Host ''
    exit 0
} catch {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    Write-Error "Physical review questionnaire import failed: $($_.Exception.Message)"
    $ErrorActionPreference = $prevEap
    exit 4
}
