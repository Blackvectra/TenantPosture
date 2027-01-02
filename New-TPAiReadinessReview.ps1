#Requires -Version 7.6
<#
.SYNOPSIS
    Writes the client-facing AI readiness review (HTML, and a PDF with -Pdf)
    from a saved results file. Connects to nothing.

.DESCRIPTION
    New-TPAiReadinessReview.ps1

    An offline view over one -results.json in thirteen sections: what to fix
    before any rollout of Microsoft Copilot (the practice's proposed or
    approved list, with each control's recorded state and no verdict), Copilot
    licensing, Copilot Studio agents, the tenant controls that bear on AI with
    Microsoft Secure Score as Microsoft reported it, the organizational
    decisions, the next steps, and Appendix B, what the review did not read. A
    section without evidence reads "Not assessed" with what would enable it.
    No score, no re-evaluation, no tenant contact, no new collection.

    The file is read three ways, each bounded (Get-TPRunRecordMaxBytes):
    Read-TPRunRecord for the metadata and the trimmed findings (no Detail),
    Get-TPAiUseReviewScope for the scope classification as -FromResults
    computes it, and Read-TPAiUseFacts for the allowlisted aggregate facts of
    the raw-data keys the review names (Config/ai-readiness-review.json,
    RawDataKeys). The source file is never modified.

    Accepted: a full run, a full run with -Skip* flags (each removed read is
    named in the section it would have filled), and a partial run whose
    selection covers every review control and raw-data key. Refused (exit 4),
    with a reason naming what is missing: a quick scan, any other partial run,
    an incident-response output, and a file that is too large or not a
    results file.

.PARAMETER ResultsPath
    The saved -results.json of an assessment.
.PARAMETER ClientName
    The organization name printed on the review. A display label only; nothing
    is copied from the results file to name the client.
.PARAMETER PreparedBy
    Who prepared the review; defaults to the loaded profile's company name.
.PARAMETER Profile
    Profile name for branding (Config/profiles/<name>.psd1).
.PARAMETER OutputPath
    Folder for the output; defaults to the run's client folder, or the results file's folder for an older run.
.PARAMETER HIPAA
    Use the ePHI wording for the sensitive-information review area. This
    selects wording only: it does not assess, verify or determine HIPAA
    compliance, and the page says so.
.PARAMETER AiReadinessRules
    The client's readiness rules file (a .psd1 of declarations: conditions,
    exclusions, rollout groups, third-party AI, organizational decisions).
    Defaults to Config/ai-readiness/<client slug>.psd1 when that file exists;
    without one the default conditions apply. A refused file stops the review
    (exit 4): it is never partly applied. The file holds the client's own
    declarations, labeled as declared in the review; it changes no finding and
    no score. See Config/ai-readiness/example.psd1.
.PARAMETER ValidateOnly
    Check the readiness rules file and print every error, then stop. Writes
    nothing; exit 0 when the file is valid, 4 when it is refused or not found.
.PARAMETER Pdf
    Also print the HTML to PDF with the Edge, Chrome or Chromium already
    installed (ConvertTo-TPPdf). Optional: when no browser is found the HTML is
    still written and the PDF is reported as unavailable.

.EXAMPLE
    .\New-TPAiReadinessReview.ps1 -ResultsPath .\output\contoso.com\20261110-090000\internal\contoso-20261110-090000-results.json -ClientName 'Contoso Ltd' -Pdf

    .\New-TPAiReadinessReview.ps1 -ResultsPath .\output\contoso.com\20261110-090000\internal\contoso-20261110-090000-results.json -ClientName 'Contoso Ltd' -AiReadinessRules .\Config\ai-readiness\contoso.psd1 -ValidateOnly

    Data consumed: one -results.json and, when present, one readiness rules file. Graph scopes / cmdlets used: none.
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

    [switch] $HIPAA,

    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        return $true
    })]
    [string] $AiReadinessRules = '',

    [switch] $ValidateOnly,

    [switch] $Pdf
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

    # The readiness rules: an explicit file, else the client's file under
    # Config/ai-readiness/ when one exists. Checked before anything is written.
    $rulesArgs = @{}
    if ($AiReadinessRules) { $rulesArgs.Path = $AiReadinessRules } else { $rulesArgs.ClientName = $ClientName }
    $rules = Get-TPAiReadinessRules @rulesArgs
    if ($ValidateOnly -or ($rules.Available -and -not $rules.Valid)) {
        Write-Host ''
        if (-not $rules.Available) {
            Write-Host '  [!] No readiness rules file was found (name one with -AiReadinessRules).' -ForegroundColor Yellow
            exit 4
        }
        if ($rules.Valid) {
            Write-Host "  [+] $($rules.FileName) (SHA-256 $($rules.Sha12)) is valid: $(@($rules.Blocks.Keys) -join ', ')." -ForegroundColor Green
            Write-Host '      Nothing was written.' -ForegroundColor DarkGray
            exit 0
        }
        Write-Host "  [!] The readiness rules file was refused ($(@($rules.Errors).Count) errors); nothing was written:" -ForegroundColor Red
        foreach ($e in @($rules.Errors)) { Write-Host "      $e" -ForegroundColor Red }
        exit 4
    }

    $resultsFull = (Resolve-Path -LiteralPath $ResultsPath).Path
    if (-not $OutputPath) { $OutputPath = Get-TPRunClientFolder -ResultsPath $resultsFull }
    $OutputPath = Resolve-TPFullPath -Path $OutputPath
    $null = [System.IO.Directory]::CreateDirectory($OutputPath)
    # The same proof every entry point makes before writing tenant data: the
    # folder can hold an owner-only file (an exFAT stick cannot).
    try { $null = Test-TPSensitiveOutputFolder -Path $OutputPath }
    catch { Write-Host "  [!] $($_.Exception.Message)" -ForegroundColor Red; exit 4 }

    $model = Get-TPAiReadinessReview -ResultsPath $resultsFull -ClientName $ClientName -PreparedBy $PreparedBy -Hipaa:$HIPAA -Rules $rules
    Write-Host ''
    if (-not $model.Available) {
        Write-Host "  [!] $($model.Note)" -ForegroundColor Yellow
        Write-Host '      Nothing was written.' -ForegroundColor Yellow
        exit 4
    }

    $tag = ($ClientName -replace '[^a-zA-Z0-9-]', '')
    if ($tag.Length -gt 40) { $tag = $tag.Substring(0, 40) }
    if (-not $tag) { $tag = 'client' }
    $base = "$tag-ai-readiness-review-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    $files = Publish-TPAiReadinessReview -Model $model -OutputPath (Join-Path $OutputPath "$base.html") -Pdf:$Pdf

    Write-Host "  AI readiness review: $($model.ClientName)" -ForegroundColor Green
    foreach ($sec in @($model.Sections)) {
        $mark = if ($sec.Assessed) { 'assessed    ' } else { 'not assessed' }
        Write-Host ("    {0,2}. {1}  {2}" -f $sec.Number, $mark, $sec.Title)
    }
    Write-Host ''
    Write-Host "  [+] HTML: $($files.Html)" -ForegroundColor Green
    if ($Pdf) {
        if ($files.Pdf) { Write-Host "  [+] PDF:  $($files.Pdf)" -ForegroundColor Green }
        else { Write-Host "  [!] $($files.PdfNote)" -ForegroundColor Yellow }
    }
    Write-Host '  This script connected to nothing and did not modify the results file.' -ForegroundColor DarkGray
    Write-Host ''
    exit 0
} catch {
    Write-Error "AI readiness review failed: $($_.Exception.Message)" -ErrorAction Continue
    exit 4
}
