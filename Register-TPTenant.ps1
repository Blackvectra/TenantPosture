#Requires -Version 7.6
#
# Register-TPTenant.ps1
# TenantPosture
# Purpose: One-time tenant onboarding. Signs in to Microsoft Graph interactively with
#          WRITE scopes, creates the read-only enterprise app and its certificate in the
#          customer tenant (Onboard/Register-TPTenantApp.ps1) and records it in
#          clients.json, so later assessments of that tenant run app-only. A privileged,
#          deliberate operation that never happens during an assessment. Replaces
#          Invoke-TPAssessment.ps1 -RegisterApp, which forwards here for one release.
#
# Sets:     a clients.json record (Update-TPClientRecord)
# Consumes: clients.json (the record is created or updated)
# Graph:    Application.ReadWrite.All, AppRoleAssignment.ReadWrite.All, Directory.Read.All
#           (delegated, for this sign-in only; the app it creates is read-only)
#
# Usage:
#   .\Register-TPTenant.ps1 -TenantDomain contoso.com
#   .\Register-TPTenant.ps1 -TenantDomain contoso.com -GrantConsent
#   .\Register-TPTenant.ps1 -TenantDomain contoso.com -WhatIf
#
# Exit codes: 0 done, 1 sign-in or module load failure, 4 a bad profile or an
# unreadable -ClientsFile.
#
# -Environment: Microsoft Graph is signed in to in that cloud
# (Connect-MgGraph -Environment Global | USGov | USGovDoD), and the tenant lookup and
# the admin-consent URL use its sign-in host (login.microsoftonline.us for GCC High
# and DoD). GCC High and DoD onboarding has not been run against a live tenant
# (docs/TP-LIVE-VALIDATION.md).

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    # The customer's domain. The pattern is Get-TPDomainNamePattern (Lib/Test-TPDomainName.ps1):
    # a parameter attribute binds before any module loads, so it is a copy, and
    # TP.WebServer.Tests.ps1 fails if a copy differs.
    [Parameter(Mandatory)]
    [ValidatePattern('\A\z|\A(?=.{1,253}\z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\z', Options = 'None')]
    [string] $TenantDomain,

    # Grant admin consent during onboarding (the operator must be Global Administrator).
    # Omit to receive a consent URL for a Global Administrator instead.
    [switch] $GrantConsent,

    # The clients file the record is written to. Default: Config/clients.json beside this
    # script. It may not exist yet (onboarding creates it); one that exists and cannot be
    # read stops the run (exit 4).
    [ValidateScript({
        if ([string]::IsNullOrEmpty($_)) { return $true }
        if ($_ -match '\.\.[/\\]' -or $_ -match '[/\\]\.\.' -or $_ -match '^\.\.') {
            throw "Path traversal not allowed in ClientsFile."
        }
        return $true
    })]
    [string] $ClientsFile,

    # The practice profile (Config/profiles/<name>.psd1), which names the app registration;
    # same as TP_PROFILE.
    [ValidatePattern('\A(?:|[a-z0-9][a-z0-9-]{0,31})\z', Options = 'None')]
    [string] $Profile,

    # The Microsoft cloud the tenant lives in, as for an assessment (the names are
    # Get-TPCloudEnvironmentName's; TP.CloudEnvironment.Tests.ps1 fails if this copy
    # differs). Graph is signed in to in that cloud.
    [ValidateSet('commercial','gcc','gcchigh','dod')]
    [string] $Environment = 'commercial'
)

Set-StrictMode -Version Latest

# OWASP ASVS V11.2.2: TLS 1.2 minimum. The WAM broker is off before any module loads.
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.SecurityProtocolType]::Tls13
$env:MSAL_ALLOW_BROKER        = '0'
$env:MSAL_DISABLE_TOKENBROKER = '1'
$env:MSAL_DISABLE_WAM         = '1'

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

Write-Host ""
Write-Host "TenantPosture tenant onboarding (creates a read-only app in $TenantDomain)" -ForegroundColor Cyan
Write-Host ""

. (Join-Path $scriptDir 'Lib' 'Resolve-TPProfilePath.ps1')
. (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryScript.ps1')
. (Join-Path $scriptDir 'Lib' 'Get-TPClientRecord.ps1')
$clientsPath = if ($ClientsFile) { [System.IO.Path]::GetFullPath($ClientsFile) } else { Join-Path $scriptDir 'Config' 'clients.json' }
if ($ClientsFile) {
    $clientLookup = Get-TPClientRecord -Path $clientsPath -TenantDomain $TenantDomain
    if ($clientLookup.Status -eq 'Unreadable') {
        Write-Host "  [!] $($clientLookup.Message) Nothing was run." -ForegroundColor Red
        exit 4
    }
}

$entryImport = Import-TPEntryModule -ScriptDir $scriptDir -ProfileName $Profile
if ($entryImport.ExitCode -ne 0) {
    Write-Host "  [!] $($entryImport.Message)" -ForegroundColor Red
    exit $entryImport.ExitCode
}

# Graph is signed in to in the tenant's cloud, so the app is created there and every
# Graph request of the onboarding goes to that cloud's Graph host (Resolve-TPGraphUri
# follows the signed-in session).
$cloud = Get-TPCloudEnvironment -Name $Environment

Write-Host "[-] Connecting to Microsoft Graph ($($cloud.Label)) with onboarding (write) scopes..." -ForegroundColor Cyan
Write-Host "    A browser sign-in will open. Authorize as an admin of $TenantDomain." -ForegroundColor DarkGray
try {
    Connect-MgGraph -Scopes 'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'Directory.Read.All' `
                    -Environment ([string]$cloud.GraphEnvironment) -ContextScope Process -NoWelcome -ErrorAction Stop
} catch {
    Write-Host "  [!] Graph connect failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
try {
    $regParams = @{ TenantDomain = $TenantDomain; LoginHost = [string]$cloud.LoginHost }
    if ($GrantConsent) { $regParams['GrantConsent'] = $true }
    if ($ClientsFile) { $regParams['ClientsFile'] = $clientsPath }
    # Onboarding writes to the tenant, so it is not in the read-only module: it is
    # loaded only here. -WhatIf and -Confirm reach it through the preference variables.
    . (Join-Path $scriptDir 'Onboard' 'Register-TPTenantApp.ps1')
    Register-TPTenantApp @regParams
} finally {
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }
}
exit 0
