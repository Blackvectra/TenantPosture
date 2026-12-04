#Requires -Version 7.6
<#
.SYNOPSIS
    Register-TPAssessmentApp.ps1 — TenantPosture
    Purpose: One-time tenant onboarding for unattended (app-only) assessment.
             THIS WRITES TO THE TENANT: it registers a read-only enterprise app
             and certificate and records them in clients.json.
.DESCRIPTION
    Signs in to Microsoft Graph interactively with onboarding (write) scopes
    (Application.ReadWrite.All, AppRoleAssignment.ReadWrite.All,
    Directory.Read.All), then runs Register-TPTenantApp (Onboard/), which
    creates the app registration and certificate, requests the read-only Graph
    permissions and Exchange.ManageAsApp, and records the client in
    clients.json. With -GrantConsent it also grants admin consent (Global
    Administrator); without it, it prints a consent URL for one. Assign the
    Global Reader role to the app by hand afterwards.

    Onboarding writes to the tenant, so it lives outside the read-only module:
    Onboard/Register-TPTenantApp.ps1 is loaded only here. An assessment never
    runs this.

    Same as Invoke-TPAssessment.ps1 -RegisterApp, which now forwards here.

    Data keys: none. Graph scopes: the three above, requested for this sign-in only.

    Exit codes: 0 done, 1 -TenantDomain missing, the module did not load or
    Graph sign-in failed, 4 the domain, profile or clients file was refused
    before anything connected.
.PARAMETER TenantDomain
    The customer's domain. Required.
.PARAMETER GrantConsent
    Grant admin consent now (the operator must be Global Administrator).
.PARAMETER ClientsFile
    The clients file to record the client in. Default Config/clients.json. It
    may not exist yet: onboarding creates it.
.PARAMETER Profile
    The profile to use (Config/profiles/<name>.psd1). Same as TP_PROFILE.
.EXAMPLE
    .\Register-TPAssessmentApp.ps1 -TenantDomain contoso.com
.EXAMPLE
    .\Register-TPAssessmentApp.ps1 -TenantDomain contoso.com -GrantConsent
#>
[CmdletBinding()]
param(
    # Checked by Test-TPDomainName, the one domain-name rule, before anything loads.
    [string] $TenantDomain,

    [switch] $GrantConsent,

    [string] $ClientsFile,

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
Write-Host "TenantPosture tenant onboarding: this registers an app in the tenant (a write)." -ForegroundColor Yellow
Write-Host ""

# The order of the checks is the order Invoke-TPAssessment.ps1 -RegisterApp has
# always used: profile, clients file, module, then the missing domain.
$profileCheck = Test-TPEntryProfile -ScriptDir $scriptDir -Profile $Profile
if (-not $profileCheck.Ok) {
    Write-Host "  [!] $($profileCheck.Message)" -ForegroundColor Red
    exit 4
}

$clientsPath = if ($ClientsFile) { [System.IO.Path]::GetFullPath($ClientsFile) } else { Join-Path $scriptDir 'Config' 'clients.json' }
if ($TenantDomain) {
    if (-not (Test-TPDomainName -Value $TenantDomain)) {
        Write-Host "  [!] -TenantDomain '$TenantDomain' is not a domain name. Nothing was run." -ForegroundColor Red
        exit 4
    }
    # A clients file named with -ClientsFile that cannot be read stops onboarding;
    # one that does not exist yet is fine, because onboarding creates it.
    $clientLookup = Get-TPClientRecord -Path $clientsPath -TenantDomain $TenantDomain
    if ($ClientsFile -and $clientLookup.Status -eq 'Unreadable') {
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
} catch {
    Write-Host "  [!] Module load failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

if (-not $TenantDomain) {
    Write-Host "  [!] Onboarding requires -TenantDomain (the customer's domain)." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "[-] Connecting to Microsoft Graph with onboarding (write) scopes..." -ForegroundColor Cyan
Write-Host "    A browser sign-in will open. Authorize as an admin of $TenantDomain." -ForegroundColor DarkGray
try {
    Connect-MgGraph -Scopes 'Application.ReadWrite.All','AppRoleAssignment.ReadWrite.All','Directory.Read.All' `
                    -ContextScope Process -NoWelcome -ErrorAction Stop
} catch {
    Write-Host "  [!] Graph connect failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
$regParams = @{ TenantDomain = $TenantDomain }
if ($GrantConsent) { $regParams['GrantConsent'] = $true }
if ($ClientsFile) { $regParams['ClientsFile'] = $clientsPath }
# Onboarding writes to the tenant, so it is not in the read-only module:
# load it only for this path.
. (Join-Path $scriptDir 'Onboard' 'Register-TPTenantApp.ps1')
Register-TPTenantApp @regParams
try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }
exit 0
