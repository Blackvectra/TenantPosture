#Requires -Version 7.6
<#
.SYNOPSIS
    Get-TPBaselinePlan.ps1 — TenantPosture
    Purpose: Standalone entry point for the NRG Security Baseline plan: before
             a real run, say which tier applies, how many controls are required,
             which collectors are needed, and how each required control is
             expected to resolve (automatic, manual, third-party handled,
             optional collector required, skipped, expected license-blocked,
             or licensing unknown until connection).
    CONNECTS TO NOTHING: no sign-in, no Graph, no Exchange, no endpoint access.
    Licensing is unknown unless -ResultsPath points at a prior run, whose
    SubscribedSkus are read from the JSON on disk.
    Data keys consumed: none live. Config: clients.json, tp-baseline.json,
    optional-collectors.json, controls.json, baseline-exceptions/.
    Graph scopes / cmdlets: none.

.PARAMETER TenantDomain
    Client domain. When it matches a Config/clients.json entry, BaselineTier,
    ThirdPartyEDR and the Skip* flags are read from it unless given here.
.PARAMETER BaselineTier
    Minimum, Standard or Hardened. Defaults to the client's BaselineTier, the
    prior run's TargetTier (-ResultsPath), else Standard.
.PARAMETER ResultsPath
    A prior results JSON. Its SubscribedSkus give the license profile, and its
    metadata supplies TenantDomain, tier and EDR defaults.
.PARAMETER OutputPath
    Optional path to write the plan as JSON.
.EXAMPLE
    .\Get-TPBaselinePlan.ps1 -TenantDomain client.com -BaselineTier Standard
.EXAMPLE
    .\Get-TPBaselinePlan.ps1 -ResultsPath .\output\client.com\20260929-124455\internal\client-20260929-124455-results.json
#>
[CmdletBinding()]
param(
    [string] $TenantDomain = '',
    [ValidateSet('', 'Minimum', 'Standard', 'Hardened')] [string] $BaselineTier = '',
    [string] $ThirdPartyEDR = '',
    [switch] $IncludeSharePointShell,
    [switch] $SkipPurview,
    [switch] $SkipTeams,
    [switch] $SkipSharePoint,
    [switch] $SkipIntune,
    [switch] $SkipPowerPlatform,
    [switch] $SkipAzure,
    [switch] $SkipDNS,
    # Every flag of Get-TPWorkloadSkipMap is a parameter here: the plan reads
    # them by name.
    [switch] $SkipSignInEvidence,
    [string] $ResultsPath = '',
    [string] $OutputPath = '',
    [switch] $PassThru
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = $PSScriptRoot
# Through the shared entry helper (Lib/Initialize-TPEntryScript.ps1) with -Loader: the
# psm1, not the manifest, whose RequiredModules (the Graph module) this script does not
# need. A profile name that is not a profile is refused before anything loads, and
# TP_PROFILE is put back. A failed import is thrown, as Import-Module's error was.
. (Join-Path $scriptDir 'Lib' 'Resolve-TPProfilePath.ps1')
. (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryScript.ps1')
$entryImport = Import-TPEntryModule -ScriptDir $scriptDir -ProfileName '' -Loader
if ($entryImport.ExitCode -ne 0) { throw $entryImport.Message }

# ── Prior run: licensing and defaults, from disk only ─────────────────────────
$licenseProfile = $null
$licenseSource  = ''
$prior = $null
if ($ResultsPath) {
    if (-not (Test-Path -LiteralPath $ResultsPath)) { throw "Results file not found: $ResultsPath" }
    $prior = Get-Content -LiteralPath (Resolve-Path -LiteralPath $ResultsPath).Path -Raw -Encoding utf8 | ConvertFrom-Json -Depth 20
    # The one reading of a saved run's licensing: $null (unknown) unless that
    # run's AAD-Inventory read succeeded and returned a SKU.
    $licenseProfile = Get-TPLicenseProfileFromRawData -RawData (Get-TPObjectField -Item $prior -Key 'RawData' -Default $null)
    if ($null -ne $licenseProfile) {
        $at = Get-TPNestedProperty -Object $prior -Path 'Metadata.AssessmentTime' -Default '?'
        $atText = if ($at -is [datetime]) { $at.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) } else { [string]$at }
        $licenseSource  = "prior run $atText ($(Split-Path -Leaf $ResultsPath))"
    }
    if (-not $TenantDomain)  { $TenantDomain  = [string](Get-TPNestedProperty -Object $prior -Path 'Metadata.TenantDomain' -Default '') }
    if (-not $ThirdPartyEDR) { $ThirdPartyEDR = [string](Get-TPNestedProperty -Object $prior -Path 'Metadata.ThirdPartyEDR' -Default '') }
    if (-not $BaselineTier) {
        $t = [string](Get-TPNestedProperty -Object $prior -Path 'Metadata.TargetTier' -Default '')
        if ($t -in @('Minimum', 'Standard', 'Hardened')) { $BaselineTier = $t }
    }
}

# ── Client profile from clients.json (by domain), never a sign-in ────────────
$clientRec = $null
if ($TenantDomain) {
    $clientsPath = Get-TPOperatorConfigPath -ScriptDir $scriptDir -Child 'clients.json'
    if (Test-Path -LiteralPath $clientsPath) {
        try {
            $cfg = Get-Content -LiteralPath $clientsPath -Raw -Encoding utf8 | ConvertFrom-Json -Depth 10
            $list = @(Get-TPObjectField -Item $cfg -Key 'clients' -Default @())
            $clientRec = @($list | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'TenantDomain' -Default '') -eq $TenantDomain })
            $clientRec = if ($clientRec.Count -gt 0) { $clientRec[0] } else { $null }
        } catch { Write-Warning "clients.json could not be read: $($_.Exception.Message)"; $clientRec = $null }
    }
}
if ($clientRec) {
    if (-not $BaselineTier) {
        $t = [string](Get-TPObjectField -Item $clientRec -Key 'BaselineTier' -Default '')
        if ($t -in @('Minimum', 'Standard', 'Hardened')) { $BaselineTier = $t }
    }
    if (-not $ThirdPartyEDR) { $ThirdPartyEDR = [string](Get-TPObjectField -Item $clientRec -Key 'ThirdPartyEDR' -Default '') }
    foreach ($sf in Get-TPWorkloadSkipMap) {
        if ([bool](Get-TPObjectField -Item $clientRec -Key $sf.Flag -Default $false)) { Set-Variable -Name $sf.Flag -Value $true }
    }
    $flags = Get-TPClientCollectorFlags -ClientRecord $clientRec
    if ($flags['SharePointShell']) { $IncludeSharePointShell = $true }
}
if (-not $BaselineTier) { $BaselineTier = 'Standard' }

$skipKeys = @(foreach ($sf in Get-TPWorkloadSkipMap) { if ((Get-Variable -Name $sf.Flag -ValueOnly)) { $sf.Keys } })

$plan = Get-TPBaselinePlan -TenantDomain $TenantDomain -TargetTier $BaselineTier -ThirdPartyEDR $ThirdPartyEDR `
    -IncludeSharePointShell:($IncludeSharePointShell -and -not $SkipSharePoint) -SkipCollectors $skipKeys `
    -LicenseProfile $licenseProfile -LicenseSource $licenseSource

foreach ($line in Format-TPBaselinePlanSummary -Plan $plan) { Write-Host $line }
Write-Host ''
Write-Host 'Per control' -ForegroundColor Cyan
foreach ($r in @($plan.Controls)) {
    Write-Host ('  {0,-13} {1,-9} {2,-26} {3}' -f $r.ControlId, $r.Tier, $r.Expected, $r.Reason)
}
Write-Host ''
Write-Host $plan.Note -ForegroundColor DarkGray

if ($OutputPath) {
    Set-TPSensitiveFileContent -Path $OutputPath -Content ($plan | ConvertTo-Json -Depth 8)
    Write-Host "Plan written: $OutputPath" -ForegroundColor Green
}
if ($PassThru) { return $plan }
