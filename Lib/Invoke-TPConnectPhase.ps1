#Requires -Version 7.6
<#
.SYNOPSIS
    Invoke-TPConnectPhase.ps1 — TenantPosture
    Purpose: Phase 1 of an assessment: the NRG baseline plan, the sign-in to Microsoft
             Graph, Exchange Online, Teams and Purview, the -Skip coverage records and the tenant check.
.DESCRIPTION
    One phase of Invoke-TPAssessment.ps1. The code was moved here from the
    entry script unchanged except where noted inline; it reads its inputs from
    its parameters (filled by name from the entry script by Get-TPPhaseArgument)
    and writes what a later step needs into -Result, never into script scope.
    It returns nothing on purpose: any pipeline output passes through to the
    caller as it did when this code ran inline.
    Data keys: registers Skipped coverage for each -Skip flag.
    Graph scopes / cmdlets: through Connect-TPServices (Lib/Connect-TPServices.ps1).
#>

function Invoke-TPConnectPhase {
    <#
    .SYNOPSIS
        Connects to the services, records -Skip flags and confirms the tenant.
    #>
    [CmdletBinding()]
    param(
        [string] $TenantDomain,
        [string] $UserPrincipalName,
        [string] $AppId,
        [string] $TenantId,
        [string] $CertificateThumbprint,
        [string] $OrganizationDomain,
        [switch] $ManagedIdentity,
        [switch] $IncludeSharePointShell,
        [switch] $SkipPurview,
        [switch] $SkipTeams,
        [switch] $SkipSharePoint,
        [switch] $SkipIntune,
        [switch] $SkipPowerPlatform,
        [switch] $SkipDNS,
        [switch] $SkipSignInEvidence,
        [string] $BaselineResults,
        [string] $BaselineTier,
        [string] $ThirdPartyEDR,
        [switch] $WhatIfConnections,
        $ControlSelection,
        $TargetTenantId,
        $TargetDelegatedOrg,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Result
    )

    # ── Connect to services ──────────────────────────────────────────────────
    Write-Host ""
    # ── NRG baseline plan: what this run is expected to verify, before it runs ──
    # Predictive, never a verdict. Licensing is unknown here unless a prior
    # results JSON (-BaselineResults) supplies the SKUs read on that run.
    $baselinePlan = $null
    if (Get-Command Get-TPBaselinePlan -ErrorAction SilentlyContinue) {
        try {
            $planTier = if ($BaselineTier) { $BaselineTier } else { 'Standard' }
            $planSkip = @(foreach ($sf in Get-TPWorkloadSkipMap) { if ((Get-Variable -Name $sf.Flag -ValueOnly -ErrorAction SilentlyContinue)) { $sf.Keys } })
            $planLic = $null; $planLicSrc = ''
            if ($BaselineResults -and (Test-Path -LiteralPath $BaselineResults)) {
                try {
                    $planPrior = Get-Content -LiteralPath $BaselineResults -Raw -Encoding utf8 | ConvertFrom-Json -Depth 20
                    # The one reading of a results file's licensing: $null
                    # (unknown) unless that run's inventory read succeeded.
                    $planLic   = Get-TPLicenseProfileFromRawData -RawData (Get-TPObjectField -Item $planPrior -Key 'RawData' -Default $null)
                    if ($null -ne $planLic) {
                        $planAt     = Get-TPNestedProperty -Object $planPrior -Path 'Metadata.AssessmentTime' -Default '?'
                        $planLicSrc = "prior run $(if ($planAt -is [datetime]) { $planAt.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) } else { [string]$planAt })"
                    }
                } catch { Write-Verbose "Prior results could not supply licensing for the plan: $($_.Exception.Message)" }
            }
            $baselinePlan = Get-TPBaselinePlan -TenantDomain $TenantDomain -TargetTier $planTier -ThirdPartyEDR $ThirdPartyEDR `
                -IncludeSharePointShell:($IncludeSharePointShell -and -not $SkipSharePoint) -SkipCollectors $planSkip `
                -LicenseProfile $planLic -LicenseSource $planLicSrc `
                -SelectedControls $(if ($null -ne $controlSelection -and $controlSelection.Partial) { @($controlSelection.SelectedControlIds) } else { $null })
            $ps = $baselinePlan.Summary
            Write-Host "[-] NRG baseline plan ($($ps.TargetTier)): $($ps.RequiredControls) required — expected $($ps.Automatic) automatic, $($ps.ThirdPartyHandled) third-party handled, $($ps.Manual) manual, $($ps.OptionalCollectorRequired) optional collector, $($ps.SkippedByOperator) skipped, $(if ([int](Get-TPObjectField -Item $ps -Key 'NotSelected' -Default 0) -gt 0) { "$($ps.NotSelected) not selected, " })$($ps.LicenseBlockedExpected) license blocked, $($ps.LicensingUnknown) licensing unknown until connection; potential not verified before run: $($ps.ExpectedNotVerified)" -ForegroundColor DarkGray
            Write-Host ""
        } catch { Write-Warning "Baseline plan unavailable: $($_.Exception.Message)" }
    }

    Write-Host "[-] Connecting to M365 services..." -ForegroundColor Cyan

    $connectParams = @{}
    if ($ManagedIdentity) {
        $connectParams['ManagedIdentity']    = $true
        $connectParams['OrganizationDomain'] = $OrganizationDomain
    } elseif ($AppId -and $TenantId -and $CertificateThumbprint) {
        $connectParams['AppId']                  = $AppId
        $connectParams['TenantId']               = $TenantId
        $connectParams['CertificateThumbprint']  = $CertificateThumbprint
        if ($OrganizationDomain) { $connectParams['OrganizationDomain'] = $OrganizationDomain }
    } else {
        if ($UserPrincipalName)  { $connectParams['UserPrincipalName']     = $UserPrincipalName }
        if ($targetTenantId)     { $connectParams['ExpectedTenantId']      = $targetTenantId }
        if ($targetDelegatedOrg) { $connectParams['DelegatedOrganization'] = $targetDelegatedOrg }
    }
    # The Exchange Online session holds only the Get-* cmdlets the collectors
    # run (Get-TPExchangeReadCommand). Changed in this phase, not moved code.
    $connectParams['ReadOnlyExchange'] = $true
    if ($SkipPurview) { $connectParams['SkipPurview'] = $true }
    if ($SkipTeams)   { $connectParams['SkipTeams']   = $true }
    # SharePoint tenant settings come from Graph; the Management Shell (a
    # child process in PowerShell 7) only when asked for.
    if (-not $IncludeSharePointShell -or $SkipSharePoint) { $connectParams['SkipSharePoint'] = $true }
    # A partial run signs in only to what its selected controls read. These
    # are not -Skip flags: nothing is recorded as skipped by the operator, the
    # controls that would have needed the service were not selected.
    if ($null -ne $controlSelection) {
        if (-not $controlSelection.Services.Exchange) { $connectParams['SkipExchange'] = $true }
        if (-not $controlSelection.Services.Purview)  { $connectParams['SkipPurview']  = $true }
        if (-not $controlSelection.Services.Teams)    { $connectParams['SkipTeams']    = $true }
        if (@($controlSelection.RawDataKeys) -notcontains 'SharePoint') { $connectParams['SkipSharePoint'] = $true }
    }

    $rawConn = @(Connect-TPServices @connectParams)
    $conn = $rawConn | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
    if (-not $conn) {
        $conn = @{ Graph=$false; EXO=$false; IPPSSession=$false; Teams=$false; SharePoint=$false }
    }
    # Exit-code spec (v4.6.3 P2): exit 1 on auth failure means no Graph/EXO
    # at all. The downstream collectors will skip silently but the result
    # would be useless — fail loudly here so batch runners can flag the
    # client as auth-broken in their summary.
    if (-not $conn.Graph -and -not $conn.EXO) {
        Write-Host "  [!] Connect-TPServices returned no usable session (Graph and EXO both unavailable)." -ForegroundColor Red
        # The entry script reads this when the throw below reaches its catch (exit 1, auth).
        $Result['FatalExitCode'] = 1
        throw [System.InvalidOperationException]::new('Authentication failure: no Graph or EXO session available.')
    }
    if (-not $conn.ContainsKey('SharePoint')) { $conn['SharePoint'] = $false }
    # A run with Exchange but no Graph is valid and honest (every control that needs Graph
    # reads "not assessed"), but it is not the assessment the operator meant to run and it can
    # take half an hour to find that out. Say it now, before collection, not in the report.
    if (-not $conn.Graph) {
        Write-Host ""
        Write-Host "  [!] Microsoft Graph is NOT connected. Identity (Entra ID), Conditional Access, Intune, users, roles and" -ForegroundColor Red
        Write-Host "      application controls cannot be assessed in this run; they will read 'not assessed', not 'passed'." -ForegroundColor Red
        Write-Host "      Fix the Graph error shown above and re-run if you meant a full assessment (Ctrl+C to stop now)." -ForegroundColor Red
        Write-Host ""
    }

    # A -Skip flag is an operator choice. Recording it lets the scope section
    # file the workload's controls as "not assessed" instead of as data that
    # failed to collect. The keys are the CollectorDependency values the
    # skipped controls carry in controls.json.
    $skipFlags = @(
        @{ On = $SkipPurview;       Flag = '-SkipPurview';       Keys = @('Purview') }
        @{ On = $SkipTeams;         Flag = '-SkipTeams';         Keys = @('Teams') }
        @{ On = $SkipSharePoint;    Flag = '-SkipSharePoint';    Keys = @('SharePoint') }
        @{ On = $SkipIntune;        Flag = '-SkipIntune';        Keys = @('Intune-EndpointSecurity', 'Intune-DeviceCompliance', 'Intune-AppProtection') }
        @{ On = $SkipPowerPlatform; Flag = '-SkipPowerPlatform'; Keys = @('PowerPlatform', 'CopilotStudio') }
        @{ On = $SkipDNS;           Flag = '-SkipDNS';           Keys = @('DNS-EmailRecords') }
        @{ On = $SkipSignInEvidence; Flag = '-SkipSignInEvidence'; Keys = @('AAD-SignInEvidence') }
    )
    foreach ($sf in $skipFlags) {
        if (-not $sf.On) { continue }
        foreach ($k in $sf.Keys) { Register-TPCoverage -Family $k -Status 'Skipped' -Note "Skipped for this run with $($sf.Flag)." }
    }

    # Never write a report for a tenant other than the one requested.
    if ($TenantDomain) {
        $mismatch = $null
        if ($targetTenantId -and $conn.TenantId -and "$($conn.TenantId)" -ne $targetTenantId) {
            $mismatch = "connected tenant $($conn.TenantId) is not $TenantDomain ($targetTenantId)"
        } elseif (-not $targetTenantId) {
            $mismatch = "could not resolve a tenant ID for $TenantDomain, so the connected tenant cannot be confirmed"
        }
        if ($mismatch) {
            Write-Host "  [!] Wrong tenant: $mismatch. Nothing was collected." -ForegroundColor Red
            Write-Host "      Sign in with an account in $TenantDomain (or with GDAP access to it and its DelegatedOrg in clients.json)." -ForegroundColor Red
            # The entry script reads this when the throw below reaches its catch (exit 1, auth).
            $Result['FatalExitCode'] = 1
            throw [System.InvalidOperationException]::new("Tenant mismatch: $mismatch.")
        }
    }

    if ($WhatIfConnections) {
        Write-Host ""
        Write-Host "Connections (WhatIf mode):" -ForegroundColor Yellow
        $conn | Format-Table -AutoSize
        # The entry script stops here (it returned at this point when this code ran inline).
        $Result['Stop'] = $true
        return
    }

    # What the collect phase and the publish phase read.
    $Result['Conn']         = $conn
    $Result['BaselinePlan'] = $baselinePlan
}
