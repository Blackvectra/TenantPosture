#Requires -Version 7.0
<#
.SYNOPSIS
    Start-TPDistributionListScan.ps1 — TenantPosture
    Purpose: The distribution-list scan. Signs in to Exchange Online only and
             writes a worksheet of every distribution list, its members,
             settings, who can reach it, and a cited recommendation. READ-ONLY.
.DESCRIPTION
    Signs in to Exchange Online ONLY (no Graph, Purview, Teams or SharePoint),
    lists every distribution list with its members, settings and who can reach
    it (including the tenant-wide filtering bypasses that let mail past spam
    filtering), compares each setting with a cited recommendation, and writes
    <tenant>-<time>-distribution-lists.txt and .csv for an administrator to
    harden the lists. It never creates, adds, removes or changes a user, group,
    rule or setting: the commands in the worksheet are text a human runs. Every
    other area is not assessed and the worksheet says so.

    The scan itself is Invoke-TPDistributionListScan (Lib/); this script is its
    entry point. Same as Invoke-TPAssessment.ps1 -DistributionListsOnly, which
    now forwards here.

    Data keys: none in module state (the scan returns its result directly).
    Cmdlets: Connect-ExchangeOnline and read-only Exchange Get-* cmdlets.

    Exit codes: those of Invoke-TPDistributionListScan, plus 1 when the
    Exchange module is missing or cannot run on this PowerShell, the module did
    not load, or the tenant cannot be confirmed; 4 when the domain, profile,
    clients file or output folder was refused before anything connected.
.PARAMETER TenantDomain
    The client's domain. Pins the sign-in to that tenant and reads its app ID,
    certificate and routing domain from clients.json. Without it the tool
    cannot confirm which tenant you signed in to.
.PARAMETER UserPrincipalName
    The account for interactive sign-in.
.PARAMETER AppId
    App-only sign-in: the app (client) ID. With -TenantId and -CertificateThumbprint.
.PARAMETER TenantId
    App-only sign-in: the tenant ID.
.PARAMETER CertificateThumbprint
    App-only sign-in: the certificate thumbprint.
.PARAMETER OrganizationDomain
    App-only sign-in: the tenant's .onmicrosoft.com routing domain.
.PARAMETER ClientsFile
    The clients file to read the client from. Default Config/clients.json.
.PARAMETER OutputPath
    Where the worksheet is written. Default <this folder>\output.
.PARAMETER MaxMembersPerList
    Members read per list. A larger list is reported as "more than N", never as complete.
.PARAMETER MaxLists
    Lists read in one scan; a tenant with more is reported as truncated.
.PARAMETER KeepSession
    Leave the Exchange session open (the batch runner's shared session).
.PARAMETER Profile
    The profile to use (Config/profiles/<name>.psd1). Same as TP_PROFILE.
.EXAMPLE
    .\Start-TPDistributionListScan.ps1 -TenantDomain contoso.com
.EXAMPLE
    .\Start-TPDistributionListScan.ps1 -UserPrincipalName admin@contoso.com -TenantDomain contoso.com -MaxMembersPerList 2000
#>
[CmdletBinding()]
param(
    # Checked by Test-TPDomainName, the one domain-name rule, before anything loads.
    [string] $TenantDomain,

    # The same patterns as Invoke-TPAssessment.ps1 (OWASP ASVS V5.1.3): malformed
    # input is refused before any logging or sign-in.
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9._%+-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}$|^$')]
    [string] $UserPrincipalName,

    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $AppId,

    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $TenantId,

    [ValidatePattern('^$|^[0-9a-fA-F]{40}$')]
    [string] $CertificateThumbprint,

    [ValidatePattern('^$|^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')]
    [string] $OrganizationDomain,

    [string] $ClientsFile,

    [string] $OutputPath,

    [ValidateRange(1, 50000)]
    [int] $MaxMembersPerList = 500,

    [ValidateRange(1, 100000)]
    [int] $MaxLists = 5000,

    [switch] $KeepSession,

    # Checked by Resolve-TPProfilePath, the one profile-name rule, before anything loads.
    [string] $Profile
)

Set-StrictMode -Version Latest
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

. (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryPoint.ps1')
. (Join-Path $scriptDir 'Lib' 'Resolve-TPProfilePath.ps1')
. (Join-Path $scriptDir 'Lib' 'Test-TPDomainName.ps1')
. (Join-Path $scriptDir 'Lib' 'Get-TPClientRecord.ps1')
Initialize-TPEntryProcess

Write-Host ""
Write-Host "TenantPosture distribution-list scan (read-only; Exchange Online only)" -ForegroundColor Cyan
Write-Host ""

$OutputPath = Resolve-TPEntryOutputPath -Path $OutputPath -ScriptDir $scriptDir

$profileCheck = Test-TPEntryProfile -ScriptDir $scriptDir -Profile $Profile
if (-not $profileCheck.Ok) {
    Write-Host "  [!] $($profileCheck.Message)" -ForegroundColor Red
    exit 4
}

# The clients file is checked before anything connects. A file named with
# -ClientsFile that is missing or unreadable is fatal (exit 4); the default
# Config/clients.json may be absent, but one that exists and cannot be read is said so.
$clientsPath = if ($ClientsFile) { [System.IO.Path]::GetFullPath($ClientsFile) } else { Join-Path $scriptDir 'Config' 'clients.json' }
$clientLookup = $null
if ($ClientsFile -and -not $TenantDomain) {
    Write-Host "  [!] -ClientsFile is read together with -TenantDomain, which names the client; without it the file is not used." -ForegroundColor Yellow
}
if ($TenantDomain) {
    if (-not (Test-TPDomainName -Value $TenantDomain)) {
        Write-Host "  [!] -TenantDomain '$TenantDomain' is not a domain name. Nothing was run." -ForegroundColor Red
        exit 4
    }
    $clientLookup = Get-TPClientRecord -Path $clientsPath -TenantDomain $TenantDomain
    if ($ClientsFile -and $clientLookup.Status -in @('Unreadable', 'NoFile')) {
        Write-Host "  [!] $($clientLookup.Message) Nothing was run." -ForegroundColor Red
        exit 4
    }
    if (-not $ClientsFile -and $clientLookup.Status -eq 'Unreadable') {
        Write-Host "  [!] $($clientLookup.Message) It is ignored for this run, so no declared EDR, awareness product or other client setting in it applies." -ForegroundColor Yellow
    }
}

Write-Host "[-] Loading TenantPosture module..." -ForegroundColor Cyan
try {
    Import-TPEntryModule -ScriptDir $scriptDir -Profile $Profile
    Write-Host "  [+] Module loaded (v$($TPAssessmentVersion); profile $($TPBrand['ProfileName']))" -ForegroundColor Green
    # The worksheet holds tenant data and is written only where the signed-in
    # user, SYSTEM and Administrators alone can read it; a folder that cannot
    # hold that protection is refused here, before any sign-in.
    try { $null = Test-TPSensitiveOutputFolder -Path $OutputPath }
    catch { Write-Host "  [!] $($_.Exception.Message)" -ForegroundColor Red; exit 4 }
} catch {
    Write-Host "  [!] Module load failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# -TenantDomain: the tenant this scan must land in, and the app-only sign-in an
# onboarded client record gives (Resolve-TPClientSignIn, shared with the full run).
$targetTenantId     = $null
$targetDelegatedOrg = $null
if ($TenantDomain -and -not ($AppId -and $TenantId -and $CertificateThumbprint)) {
    $clientRec = if ($clientLookup -and $clientLookup.Status -eq 'Found') { $clientLookup.Record } else { $null }
    $signIn = Resolve-TPClientSignIn -Record $clientRec -TenantDomain $TenantDomain
    $targetTenantId     = $signIn.TargetTenantId
    $targetDelegatedOrg = $signIn.DelegatedOrg
    if ($signIn.AppOnly) {
        $AppId                 = $signIn.AppId
        $TenantId              = $signIn.TenantId
        $CertificateThumbprint = $signIn.CertificateThumbprint
        if (-not $OrganizationDomain -and $signIn.OrganizationDomain) { $OrganizationDomain = $signIn.OrganizationDomain }
        Write-Host "  [+] Using app-only auth for $TenantDomain (ClientId $AppId)" -ForegroundColor Green
    } else {
        Write-Host "  [i] $TenantDomain is not onboarded for app-only auth. Falling back to interactive." -ForegroundColor DarkGray
        Write-Host "      Onboard it once with:  .\Register-TPAssessmentApp.ps1 -TenantDomain $TenantDomain" -ForegroundColor DarkGray
    }
}

# Exchange Online and nothing else: no Graph / Teams / Purview prerequisite
# check, and no collector, evaluator or publisher of the full run.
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
    # The full run refuses here too. Without the tenant id nothing checks which tenant the interactive sign-in lands in, and the
    # worksheet would be labeled with the domain that was TYPED: a client's name on another tenant's members and settings.
    Write-Host "  [!] Could not resolve a tenant ID for $TenantDomain, so the tenant you sign in to cannot be confirmed. Nothing was collected." -ForegroundColor Red
    Write-Host "      Check the domain, or add the client to Config\clients.json (TenantId and DelegatedOrg)." -ForegroundColor Red
    exit 1
}
$dlParams = @{ OutputPath = $OutputPath; MaxMembersPerList = $MaxMembersPerList; MaxLists = $MaxLists }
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
