#Requires -Version 7.6
<#
.SYNOPSIS
    Deprecated: forwards to New-TPAiReadinessReview.ps1, which writes the AI
    readiness review. Connects to nothing.

.DESCRIPTION
    New-TPAiUseReview.ps1

    The AI use review was renamed the AI readiness review. This script still
    works for one release: it warns, passes the parameters it was given to
    New-TPAiReadinessReview.ps1 (Get-TPForwardedParameter,
    Lib/Initialize-TPEntryScript.ps1) and exits with that script's exit code.

    -User is refused (exit 4) and nothing is written: the review no longer
    takes named accounts. Its Appendix A lists accounts by status.

.PARAMETER ResultsPath
    The saved -results.json of an assessment.
.PARAMETER ClientName
    The organization name printed on the review.
.PARAMETER PreparedBy
    Who prepared the review.
.PARAMETER Profile
    Profile name for branding (Config/profiles/<name>.psd1).
.PARAMETER OutputPath
    Folder for the output; defaults to the run's client folder, or the results file's folder for an older run.
.PARAMETER HIPAA
    Use the ePHI wording for the sensitive-information review area.
.PARAMETER User
    No longer taken: refused with exit 4. Appendix A of the AI readiness
    review lists accounts by status.
.PARAMETER Pdf
    Also print the HTML to PDF.

.EXAMPLE
    .\New-TPAiReadinessReview.ps1 -ResultsPath .\output\contoso.com\20261110-090000\internal\contoso-20261110-090000-results.json -ClientName 'Contoso Ltd'

    Data consumed: one -results.json (by the script it forwards to). Graph
    scopes / cmdlets used: none.
    Exit codes: New-TPAiReadinessReview.ps1's (0 success, 4 refused or fatal);
    4 when -User is given.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ResultsPath,
    [string] $ClientName = '',
    [string] $PreparedBy = '',
    [string] $Profile = '',
    [string] $OutputPath,
    [switch] $HIPAA,
    [string[]] $User = @(),
    [switch] $Pdf
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$target = Join-Path $scriptDir 'New-TPAiReadinessReview.ps1'
Write-Warning 'New-TPAiUseReview.ps1 is deprecated and will be removed in the next release. Run .\New-TPAiReadinessReview.ps1 instead; this run forwards to it.'

if ($PSBoundParameters.ContainsKey('User')) {
    Write-Host '  [!] -User is no longer taken: the AI readiness review lists accounts by status in Appendix A. Run .\New-TPAiReadinessReview.ps1 without -User. Nothing was written.' -ForegroundColor Yellow
    exit 4
}

try {
    . (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryScript.ps1')
    $forward = Get-TPForwardedParameter -Bound $PSBoundParameters -TargetScript $target
} catch {
    Write-Error "AI readiness review failed: $($_.Exception.Message)" -ErrorAction Continue
    exit 4
}
if ($forward.Ignored.Count -gt 0) {
    Write-Host "  [!] Not used by New-TPAiReadinessReview.ps1, so ignored: $($forward.Ignored -join ', ')" -ForegroundColor Yellow
}
$forwardParams = $forward.Parameters
try {
    & $target @forwardParams
} catch {
    # A parameter the new script refuses (a results file that does not exist)
    # is a terminating error here, not an exit code: it is still a refusal.
    Write-Error "AI readiness review failed: $($_.Exception.Message)" -ErrorAction Continue
    exit 4
}
exit $LASTEXITCODE
