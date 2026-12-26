#Requires -Version 7.6
#
# Invoke-TPDistributionListAssessment.ps1
# TenantPosture
# Purpose: The distribution-list scan. Signs in to Exchange Online ONLY (no Graph, Purview,
#          Teams or SharePoint), lists every distribution list with its members, settings and
#          who can reach it (including the tenant-wide filtering bypasses that let mail past
#          spam filtering), compares each setting with a cited recommendation, and writes
#          <tenant>-<time>-distribution-lists.txt and .csv for an administrator to harden the
#          lists. READ-ONLY: it never creates, adds, removes or changes a user, group, rule or
#          setting; the commands in the worksheet are text a human runs. Every other area is
#          not assessed and the worksheet says so. Replaces Invoke-TPAssessment.ps1
#          -DistributionListsOnly, which forwards here for one release.
#
# Sets:     Exchange raw data in module state (Invoke-TPDistributionListScan)
# Consumes: clients.json (the client's record, with -TenantDomain)
# Cmdlets:  Exchange Online read-only Get-* cmdlets (Lib/Invoke-TPDistributionListScan.ps1)
#
# Usage:
#   .\Invoke-TPDistributionListAssessment.ps1 -TenantDomain contoso.com
#   .\Invoke-TPDistributionListAssessment.ps1 -UserPrincipalName admin@contoso.com
#   .\Invoke-TPDistributionListAssessment.ps1 -AppId <guid> -TenantId <guid> -CertificateThumbprint <40hex> -OrganizationDomain contoso.onmicrosoft.com
#
# Exit codes: the scan's own (Invoke-TPDistributionListScan), 1 for a sign-in, module or
# prerequisite failure or a tenant that cannot be confirmed, 4 for a bad profile, an
# unreadable -ClientsFile, an output folder that cannot hold owner-only files, or a cloud
# that does not fit the client's record or the tenant's sign-in metadata.

[CmdletBinding()]
param(
    # OWASP ASVS V5.1.3: a UPN must be an address before it reaches authentication.
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9._%+-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}$|^$')]
    [string] $UserPrincipalName,

    # The client's domain: its clients.json record supplies the tenant to confirm, the GDAP
    # routing domain and, once onboarded, app-only credentials. The pattern is
    # Get-TPDomainNamePattern (a copy; TP.WebServer.Tests.ps1 fails if a copy differs).
    [ValidatePattern('\A\z|\A(?=.{1,253}\z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\z', Options = 'None')]
    [string] $TenantDomain,

    # The clients file the record is read from. Default: Config/clients.json beside this
    # script. A file named here that is missing or not valid JSON stops the run (exit 4).
    [ValidateScript({
        if ([string]::IsNullOrEmpty($_)) { return $true }
        if ($_ -match '\.\.[/\\]' -or $_ -match '[/\\]\.\.' -or $_ -match '^\.\.') {
            throw "Path traversal not allowed in ClientsFile."
        }
        return $true
    })]
    [string] $ClientsFile,

    # App-only (certificate) sign-in.
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $AppId,
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $TenantId,
    [ValidatePattern('^$|^[0-9a-fA-F]{40}$')]
    [string] $CertificateThumbprint,
    # The .onmicrosoft.com routing domain Exchange signs an app in to.
    [ValidatePattern('^$|^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')]
    [string] $OrganizationDomain,

    # The Microsoft cloud the tenant lives in, as for an assessment (the names are
    # Get-TPCloudEnvironmentName's; TP.CloudEnvironment.Tests.ps1 fails if this copy
    # differs). Exchange Online is signed in to in that cloud
    # (-ExchangeEnvironmentName O365USGovGCCHigh or O365USGovDoD for GCC High and DoD).
    # An onboarded client's record names its cloud, as for an assessment.
    [ValidateSet('commercial','gcc','gcchigh','dod')]
    [string] $Environment = 'commercial',

    # Where the worksheet is written. Default: output beside this script.
    [string] $OutputPath,

    # Members read per list. A larger list is reported as "more than N", never as complete.
    [ValidateRange(1, 50000)]
    [int] $MaxMembersPerList = 500,

    # Lists read in one scan; a tenant with more is reported as truncated.
    [ValidateRange(1, 100000)]
    [int] $MaxLists = 5000,

    # Leave the Exchange session connected (the batch runner reuses one session).
    [switch] $KeepSession,

    # The practice profile (Config/profiles/<name>.psd1); same as TP_PROFILE.
    [ValidatePattern('\A(?:|[a-z0-9][a-z0-9-]{0,31})\z', Options = 'None')]
    [string] $Profile
)

Set-StrictMode -Version Latest

# OWASP ASVS V11.2.2: TLS 1.2 minimum. The WAM broker is off before any module loads.
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.SecurityProtocolType]::Tls13
$env:MSAL_ALLOW_BROKER        = '0'
$env:MSAL_DISABLE_TOKENBROKER = '1'
$env:MSAL_DISABLE_WAM         = '1'

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

Write-Host ""
Write-Host "TenantPosture distribution-list scan (read-only; Exchange Online only)" -ForegroundColor Cyan
Write-Host ""

. (Join-Path $scriptDir 'Lib' 'Resolve-TPProfilePath.ps1')
. (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryScript.ps1')
. (Join-Path $scriptDir 'Lib' 'Get-TPClientRecord.ps1')
$OutputPath = Resolve-TPEntryOutputPath -ScriptDir $scriptDir -OutputPath $OutputPath

# The clients file is checked before anything connects, as for an assessment: a file named
# with -ClientsFile that is missing or unreadable is fatal; the default may be absent.
$clientsPath = if ($ClientsFile) { [System.IO.Path]::GetFullPath($ClientsFile) } else { Get-TPOperatorConfigPath -ScriptDir $scriptDir -Child 'clients.json' }
$clientLookup = $null
if ($ClientsFile -and -not $TenantDomain) {
    Write-Host "  [!] -ClientsFile is read together with -TenantDomain, which names the client; without it the file is not used." -ForegroundColor Yellow
}
if ($TenantDomain) {
    $clientLookup = Get-TPClientRecord -Path $clientsPath -TenantDomain $TenantDomain
    if ($ClientsFile -and $clientLookup.Status -in @('Unreadable', 'NoFile')) {
        Write-Host "  [!] $($clientLookup.Message) Nothing was run." -ForegroundColor Red
        exit 4
    }
    if (-not $ClientsFile -and $clientLookup.Status -eq 'Unreadable') {
        Write-Host "  [!] $($clientLookup.Message) It is ignored for this run, so the client's tenant ID, routing domain and app-only sign-in in it do not apply." -ForegroundColor Yellow
    }
}

$entryImport = Import-TPEntryModule -ScriptDir $scriptDir -ProfileName $Profile
if ($entryImport.ExitCode -ne 0) {
    Write-Host "  [!] $($entryImport.Message)" -ForegroundColor Red
    exit $entryImport.ExitCode
}
# An onboarded client's record names its cloud (Resolve-TPClientEnvironment, the
# assessment's own rule): used without -Environment, refused when it differs from one.
if ($clientLookup -and $clientLookup.Status -eq 'Found') {
    $recordCloud = Resolve-TPClientEnvironment -ClientRecord $clientLookup.Record -Environment $Environment `
        -EnvironmentBound:($PSBoundParameters.ContainsKey('Environment')) -TenantDomain $TenantDomain
    if ($recordCloud.Error) {
        Write-Host "  [!] $($recordCloud.Error) Nothing was run." -ForegroundColor Red
        exit 4
    }
    $Environment = $recordCloud.Environment
}
# ── The tenant's cloud for explicit app-only credentials ────────────────────
# A run given -AppId, -TenantId and -CertificateThumbprint makes no domain lookup, so
# its tenant's cloud is read here, before any sign-in: the same anonymous OpenID
# request, asked by tenant ID and kept only when its issuer is that tenant
# (Resolve-TPTenantId). A cloud that does not fit stops the run (exit 4); no answer is
# no conclusion (Test-TPTenantCloudMatch).
if ($AppId -and $TenantId -and $CertificateThumbprint -and
    $TenantId -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
    $credLookup = Resolve-TPTenantId -TenantId $TenantId -IncludeCloudSignal
    $credScope = if ($credLookup -is [System.Collections.IDictionary]) { [string]$credLookup['RegionScope'] } else { '' }
    if ($credScope) {
        $cloudFit = Test-TPTenantCloudMatch -Environment $Environment -RegionScope $credScope
        if ($cloudFit.Status -eq 'Mismatch') {
            Write-Host "  [!] Tenant ${TenantId}: $($cloudFit.Detail) Nothing was run." -ForegroundColor Red
            exit 4
        }
    }
}
# The Exchange sign-in below (Connect-TPExchangeOnly) goes to the tenant's cloud.
$cloud = Get-TPCloudEnvironment -Name $Environment
# The worksheet names members and settings; a folder that cannot hold owner-only files
# (an exFAT or FAT32 drive, some shares) is refused before any sign-in.
try { $null = Test-TPSensitiveOutputFolder -Path $OutputPath }
catch { Write-Host "  [!] $($_.Exception.Message)" -ForegroundColor Red; exit 4 }

# The tenant this scan must land in, from -TenantDomain and the client's record
# (Lib/Resolve-TPClientTarget.ps1, the assessment's own rule).
$targetTenantId     = $null
$targetDelegatedOrg = $null
if ($TenantDomain -and -not ($AppId -and $TenantId -and $CertificateThumbprint)) {
    $clientRec = if ($clientLookup -and $clientLookup.Status -eq 'Found') { $clientLookup.Record } else { $null }
    $clientTarget = Resolve-TPClientTarget -TenantDomain $TenantDomain -ClientRecord $clientRec -AppId $AppId -TenantId $TenantId `
        -CertificateThumbprint $CertificateThumbprint -OrganizationDomain $OrganizationDomain
    $targetTenantId     = $clientTarget.TargetTenantId
    $targetDelegatedOrg = $clientTarget.TargetDelegatedOrg
    if ($clientTarget.FromRecord) {
        $AppId                 = $clientTarget.AppId
        $TenantId              = $clientTarget.TenantId
        $CertificateThumbprint = $clientTarget.CertificateThumbprint
        $OrganizationDomain    = $clientTarget.OrganizationDomain
        Write-Host "  [+] Using app-only auth for $TenantDomain (ClientId $AppId)" -ForegroundColor Green
    } else {
        Write-Host "  [i] $TenantDomain is not onboarded for app-only auth. Falling back to interactive." -ForegroundColor DarkGray
        Write-Host "      Onboard it once with:  .\Register-TPTenant.ps1 -TenantDomain $TenantDomain" -ForegroundColor DarkGray
    }
    # The tenant-ID lookup's cloud signal, as for an assessment (Test-TPTenantCloudMatch).
    if ($clientTarget.TenantRegionScope) {
        $cloudFit = Test-TPTenantCloudMatch -Environment $Environment -RegionScope $clientTarget.TenantRegionScope
        if ($cloudFit.Status -eq 'Mismatch') {
            Write-Host "  [!] ${TenantDomain}: $($cloudFit.Detail) Nothing was run." -ForegroundColor Red
            exit 4
        }
    }
}

# Exchange Online and nothing else: the Graph / Teams / Purview prerequisites of a full
# assessment do not gate this scan.
# PowerShell's own support lifecycle (Get-TPPowerShellSupportStatus): a warning, never a stop.
$psSupport = Get-TPPowerShellSupportStatus
if ($psSupport.Level -eq 'Warning') { Write-Host "  [!] $($psSupport.Text)" -ForegroundColor Yellow }
$exoFloor = Get-TPExoModuleFloor
$exoModule = Get-Module -ListAvailable -Name ExchangeOnlineManagement -ErrorAction SilentlyContinue | Sort-Object Version -Descending | Select-Object -First 1
# One wording for the PowerShell floor, the Store build and the module's version range (Get-TPExoPreflightNotes), shared with
# the full run. A version this PowerShell cannot run fails INSIDE Connect-ExchangeOnline, so an error-level note stops here.
$exoNotes = @(Get-TPExoPreflightNotes -Floor $exoFloor -InstalledVersion $(if ($exoModule) { $exoModule.Version } else { $null }))
foreach ($n in $exoNotes) { Write-Host "  [!] $($n.Text)" -ForegroundColor $(if ($n.Level -eq 'Error') { 'Red' } else { 'Yellow' }) }
if (-not $exoModule) {
    Write-Host "  [!] ExchangeOnlineManagement is not installed. Run .\Install-TPPrerequisites.ps1, then retry." -ForegroundColor Red
    exit 1
}
if (@($exoNotes | Where-Object { $_.Level -eq 'Error' }).Count -gt 0) { exit 1 }
$dlAppOnly = [bool]($AppId -and $TenantId -and $CertificateThumbprint)
if (-not $TenantDomain) {
    Write-Host "  [i] No -TenantDomain given: the tool cannot confirm WHICH tenant you signed in to. The worksheet names the connected tenant; check it before you act on it." -ForegroundColor Yellow
} elseif (-not $dlAppOnly -and -not $targetTenantId) {
    # Without the tenant id nothing checks which tenant the interactive sign-in lands in, and the worksheet would be
    # labeled with the domain that was TYPED: a client's name on another tenant's members and settings.
    Write-Host "  [!] Could not resolve a tenant ID for $TenantDomain, so the tenant you sign in to cannot be confirmed. Nothing was collected." -ForegroundColor Red
    Write-Host "      Check the domain, or add the client to Config\clients.json (TenantId and DelegatedOrg)." -ForegroundColor Red
    exit 1
}
$dlParams = @{ OutputPath = $OutputPath; MaxMembersPerList = $MaxMembersPerList; MaxLists = $MaxLists; ExchangeEnvironmentName = [string]$cloud.ExchangeEnvironmentName }
if ($TenantDomain) { $dlParams['TenantDomain'] = $TenantDomain }
if ($dlAppOnly) {
    $dlParams['AppId'] = $AppId; $dlParams['TenantId'] = $TenantId; $dlParams['CertificateThumbprint'] = $CertificateThumbprint
    # Exchange wants the .onmicrosoft.com routing domain. An onboarded client's TenantDomain is its primary domain, so use the
    # client's DelegatedOrg when the domain in hand is not a routing domain.
    $dlOrg = $OrganizationDomain
    if ($dlOrg -notmatch '\.onmicrosoft\.com$' -and $targetDelegatedOrg) { $dlOrg = $targetDelegatedOrg }
    if ($dlOrg) { $dlParams['OrganizationDomain'] = $dlOrg }
} else {
    if ($UserPrincipalName)  { $dlParams['UserPrincipalName']  = $UserPrincipalName }
    if ($targetTenantId)     { $dlParams['ExpectedTenantId']   = $targetTenantId }
    if ($targetDelegatedOrg) { $dlParams['DelegatedOrganization'] = $targetDelegatedOrg }
}
if ($KeepSession) { $dlParams['KeepSession'] = $true }
$dlResult = Invoke-TPDistributionListScan @dlParams
exit ([int]$dlResult.ExitCode)
