#Requires -Version 7.6
#
# Invoke-TPAiReadinessAssessment.ps1
# TenantPosture
# Purpose: The AI readiness run. Assesses only the controls the AI readiness review needs
#          (Resolve-TPControlSelection -Purpose AiReadiness), through Invoke-TPAssessment.ps1,
#          and writes the results file, the report and the AI readiness review beside it.
#          It is not a posture assessment: every other control is not assessed and the
#          report and the results file say so (ControlSelection.Purpose = 'AiReadiness').
#          Exchange Online is never connected; the SharePoint Online shell connects only
#          with -IncludeSharePointShell. READ-ONLY, as every assessment is.
#
# Sets:     the raw data and findings of the selected controls (Invoke-TPAssessment.ps1)
# Consumes: clients.json (with -TenantDomain), the readiness rules file (-AiReadinessRules)
# Graph:    the read scopes of Lib/Connect-TPServices.ps1; no Exchange Online cmdlet runs
#
# Usage:
#   .\Invoke-TPAiReadinessAssessment.ps1 -TenantDomain contoso.com
#   .\Invoke-TPAiReadinessAssessment.ps1 -UserPrincipalName admin@contoso.com -AiReadinessRules .\Config\ai-readiness\contoso.psd1
#   .\Invoke-TPAiReadinessAssessment.ps1 -AppId <guid> -TenantId <guid> -CertificateThumbprint <40hex> -OrganizationDomain contoso.onmicrosoft.com
#
# Exit codes: those of Invoke-TPAssessment.ps1, passed through, except 4 when collection
# succeeded but the review could not be written (the results file is kept), and 4 for
# -ControlId, -ExcludeControlId, -Quick or -Framework, which an AI readiness run refuses.

[CmdletBinding()]
param(
    [string] $UserPrincipalName,
    [string] $OutputPath,
    [string] $AppId,
    [string] $TenantId,
    [string] $CertificateThumbprint,
    [string] $OrganizationDomain,
    [switch] $ManagedIdentity,
    [string] $TenantDomain,
    [string] $ClientsFile,
    [string] $Environment,
    [string] $ClientName,
    [ValidatePattern('\A(?:|[a-z0-9][a-z0-9-]{0,31})\z', Options = 'None')]
    [string] $Profile,
    # The client's readiness rules file; without it the review uses the default conditions.
    [string] $AiReadinessRules,
    [switch] $IncludeSharePointShell,
    [switch] $NonInteractive,
    [switch] $Pdf,
    [switch] $HIPAA,
    [switch] $SkipPurview,
    [switch] $SkipTeams,
    [switch] $SkipSharePoint,
    [switch] $SkipIntune,
    [switch] $SkipPowerPlatform,
    [switch] $SkipAzure,
    [switch] $SkipDNS,
    [switch] $SkipSignInEvidence,

    # Accepted only to be refused (exit 4): an AI readiness run selects its own controls
    # and reads the full catalog, so none of these has a meaning here.
    [Parameter(DontShow)] [string[]] $ControlId,
    [Parameter(DontShow)] [string[]] $ExcludeControlId,
    [Parameter(DontShow)] [switch] $Quick,
    [Parameter(DontShow)] [string] $Framework
)

Set-StrictMode -Version Latest
$scriptDir = $PSScriptRoot

$refused = @('ControlId', 'ExcludeControlId', 'Quick', 'Framework') | Where-Object { $PSBoundParameters.ContainsKey($_) }
if (@($refused).Count -gt 0) {
    foreach ($p in $refused) { Write-Host "  [!] -$p is not accepted in an AI readiness run; it selects the controls the review needs." -ForegroundColor Red }
    Write-Host "      Nothing was run." -ForegroundColor Red
    exit 4
}

. (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryScript.ps1')
$target = Join-Path $scriptDir 'Invoke-TPAssessment.ps1'
$forward = Get-TPForwardedParameter -Bound $PSBoundParameters -TargetScript $target
$params = $forward.Parameters
$params['AiReadinessRun'] = $true

Write-Host ""
Write-Host "TenantPosture AI readiness run (read-only; not a posture assessment)" -ForegroundColor Cyan
$skipped = @('Exchange Online')
if (-not $IncludeSharePointShell) { $skipped += 'SharePoint Online shell (-IncludeSharePointShell to connect it)' }
Write-Host "  Services not connected: $($skipped -join '; ')." -ForegroundColor DarkGray

try {
    & $target @params
    $code = $LASTEXITCODE
} catch {
    Write-Host "  [!] The AI readiness run failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 4
}
exit ([int]$code)
