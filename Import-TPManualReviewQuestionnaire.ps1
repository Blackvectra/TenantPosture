#Requires -Version 7.6
<#
.SYNOPSIS
    Reads a FILLED manual-review questionnaire PDF (from
    Publish-TPManualReviewQuestionnaire) and turns the answers into a
    Config/manual-review/<client-slug>.psd1 answers file. Connects to
    nothing — no sign-in, no Graph, no EXO, no network.

.DESCRIPTION
    The controls.json counterpart to Import-TPSSPQuestionnaire.ps1: a client
    fills in the AcroForm fields in the PDF Publish-TPManualReviewQuestionnaire
    generated and emails it back; this script reads those field values (via
    an embedded Python + pypdf helper) and writes a real answers file.

    HONESTY GATES. A blank/unset Status is omitted for that control entirely
    — never coerced into a guessed status. 'Not applicable' with no reason,
    'Compensating control' with no description, and 'Risk accepted' with no
    named acceptance are each REJECTED for that one control (not the whole
    file) and reported as follow-up items, the same pattern
    Import-TPSSPQuestionnaire.ps1 uses for its own two required-field
    statuses.

    NEVER OVERWRITES AN EXISTING ANSWERS FILE, for the same reason
    Import-TPSSPQuestionnaire.ps1 doesn't: Import-PowerShellDataFile
    discards comments on parse. An existing file gets a separate paste-in
    snippet instead.

.PARAMETER PdfPath
    Path to the filled questionnaire PDF.

.PARAMETER ManifestPath
    Path to the companion manifest JSON. Defaults to the PDF's own path with
    .pdf replaced by .manifest.json.

.PARAMETER ClientName
    The client this answers file is for — resolved to
    Config/manual-review/<slug>.psd1 the same way Get-TPManualReviewAnswers
    -ClientName does.

.EXAMPLE
    .\Import-TPManualReviewQuestionnaire.ps1 -PdfPath .\output\example.com-manual-review-filled.pdf -ClientName example.com

.NOTES
    Exit codes: 0 success (including "nothing usable to import"), 1 bad
    input, 4 fatal error (Python/pypdf unavailable, PDF unreadable).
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
        throw "Manifest not found: $ManifestPath — it is written alongside the PDF by Publish-TPManualReviewQuestionnaire and is required to map form fields back to control IDs."
    }

    $manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding utf8 | ConvertFrom-Json -ErrorAction Stop
    # A physical review form numbers NIST controls, not controls.json ids: importing
    # it here would file AC-18 answers under Config/manual-review as if they were
    # controls. A manifest from before the Form tag existed is a manual-review one.
    $form = [string](Get-TPObjectField -Item $manifest -Key 'Form' -Default 'ManualReview')
    if ($form -and $form -ne 'ManualReview') {
        throw "Manifest at $ManifestPath is for the '$form' questionnaire, not the manual-review one. Use the importer for that form (Import-TPPhysicalReviewQuestionnaire.ps1 for PhysicalReview)."
    }
    $indexToId = @{}
    foreach ($m in @(Get-TPObjectField -Item $manifest -Key 'Items' -Default @())) {
        $i = [int](Get-TPObjectField -Item $m -Key 'Index' -Default 0)
        $id = [string](Get-TPObjectField -Item $m -Key 'ControlId' -Default '')
        if ($i -gt 0 -and $id) { $indexToId[$i] = $id }
    }
    if ($indexToId.Count -eq 0) {
        throw "Manifest at $ManifestPath names no items — nothing to import."
    }

    # ── Read the PDF's AcroForm field values via Python + pypdf ─────────────
    $pythonCmd = $null
    foreach ($py in @('python3', 'python')) {
        try {
                        if (Test-TPPythonModule -Python $py -Module 'pypdf') { $pythonCmd = $py; break }
        } catch { }
    }
    if (-not $pythonCmd) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        Write-Error "pypdf not available (tried python3/python). Install it with 'pip install pypdf' and re-run. Nothing was written."
        $ErrorActionPreference = $prevEap
        exit 4
    }

    # The PDF is untrusted (it came back from the client): it is read only through the
    # bounded reader in Lib/Read-TPQuestionnaireFields.ps1 (size cap, watchdog, pypdf floor).
    $fieldMap = Read-TPQuestionnaireFields -PdfPath $PdfPath -Python $pythonCmd

    # ── Build one answer per control, applying the honesty gates ────────────
    # The rules live in Lib/ConvertFrom-TPReviewFormFields.ps1, shared with the
    # physical review importer.
    $result        = ConvertFrom-TPReviewFormFields -FieldMap $fieldMap -IndexToId $indexToId
    $accepted      = $result.Accepted
    $needsFollowUp = @($result.NeedsFollowUp)
    $unanswered    = $result.Unanswered

    if ($accepted.Count -eq 0) {
        Write-Host ''
        Write-Host "  [!] Nothing usable to import — $unanswered control(s) left blank, $($needsFollowUp.Count) rejected pending follow-up." -ForegroundColor Yellow
        foreach ($n in $needsFollowUp) { Write-Host "      - $n" -ForegroundColor Yellow }
        exit 0
    }

    # ── Resolve the target file ──────────────────────────────────────────────
    $slug = ConvertTo-TPSSPClientSlug -ClientName $ClientName
    if (-not $slug) { throw "-ClientName '$ClientName' slugs to an empty string — cannot resolve an answers file." }
    $mrDir = Get-TPOperatorConfigPath -ScriptDir $PSScriptRoot -Child 'manual-review'
    if (-not (Test-Path -LiteralPath $mrDir)) { $null = [System.IO.Directory]::CreateDirectory($mrDir) }
    $targetPath = Join-Path $mrDir "$slug.psd1"

    $header = @"
# Manual-review answers — $ClientName
#
# Created by Import-TPManualReviewQuestionnaire.ps1 from a filled
# questionnaire on $(Get-Date -Format 'yyyy-MM-dd'). Read with
# Import-PowerShellDataFile: data only, never executed. See
# Config/ssp/example.psd1 for the STATUS VALUES pattern this file follows
# (Not applicable requires NotApplicableReason; Compensating control
# requires CompensatingControl; Risk accepted requires RiskAcceptance).
#
# A Status set here is the client's attestation for a control this tool
# could not verify itself, not something the assessment confirmed.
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
    Write-Error "Manual-review questionnaire import failed: $($_.Exception.Message)"
    $ErrorActionPreference = $prevEap
    exit 4
}
