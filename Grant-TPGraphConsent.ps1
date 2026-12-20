#Requires -Version 7.6
<#
.SYNOPSIS
    One-time: grant, in a client tenant, the Microsoft Graph read permissions
    the assessment requests.

.DESCRIPTION
    Grant-TPGraphConsent.ps1

    Purpose: close the "not granted in this tenant" gap that leaves the
    controls of Get-TPConsentScopeMap unassessed: AAD-8.1
    (RoleManagementAlert.Read.Directory), AAD-8.2 (AccessReview.Read.All),
    AAD-10.3 (CustomDetection.Read.All), AAD-11.3
    (IdentityRiskyServicePrincipal.Read.All) and DEF-4.6
    (AttackSimulation.Read.All).

    Signs in to the named tenant requesting the assessment's full read-only
    scope list. Microsoft shows its consent prompt for anything not yet
    granted; a Global Administrator (or Privileged Role Administrator) ticks
    "Consent on behalf of your organization" and accepts. The script then
    reads the token's granted scopes back, reports anything still missing and
    signs out.

    This script makes no API writes itself: the grant is made by the
    administrator in Microsoft's consent prompt. It lives outside the
    read-only module for that reason. Every scope requested is *.Read.* —
    the same list Connect-TPServices requests on every run.

    The consent outlives the sign-out. Ticking "Consent on behalf of your
    organization" records a delegated permission grant (an
    oAuth2PermissionGrant with consentType AllPrincipals, which Microsoft
    describes as authorizing "all users in the tenant") on the enterprise
    application the sign-in used, and Disconnect-MgGraph does not remove it.
    To withdraw it when the engagement ends, a Cloud Application
    Administrator opens the Microsoft Entra admin center, Entra ID >
    Enterprise apps > All applications > the application > Permissions >
    Admin consent, and selects Revoke permission for each scope; or deletes
    the grant through the Microsoft Graph "Delete oAuth2PermissionGrant"
    operation from a separate session (DEPLOYMENT.md names the cmdlet).
    Microsoft documents that "existing access tokens will continue to be
    valid for their lifetime, but new access tokens will not be granted",
    and that revoking "doesn't stop users from re-consenting". Every user of
    that application in the tenant shares the grant, so check who else signs
    in through it before revoking. Sources (Microsoft Learn): "Review
    permissions granted to enterprise applications" and "Delete
    oAuth2PermissionGrant". This script never revokes anything itself.

    Data keys: none. Graph: sign-in only (Get-MgContext).
    Exit codes: 0 all granted, 1 sign-in failed, 3 some scopes still missing.

.PARAMETER TenantDomain
    Any verified domain of the client tenant (e.g. contoso.com).

.EXAMPLE
    .\Grant-TPGraphConsent.ps1 -TenantDomain contoso.com
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9-]{0,61}(\.[a-zA-Z0-9][a-zA-Z0-9-]{0,61})+$')]
    [string] $TenantDomain
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Interactive browser sign-in, as Connect-TPServices does (no WAM broker).
$env:MSAL_ALLOW_BROKER        = '0'
$env:MSAL_DISABLE_TOKENBROKER = '1'

$mod = Import-Module (Join-Path $PSScriptRoot 'TenantPosture.psd1') -Force -PassThru
$scopes    = & $mod { Get-TPGraphScopeList }
$consentMap = @(& $mod { Get-TPConsentScopeMap })

$tenantId = Resolve-TPTenantId -Domain $TenantDomain
if (-not $tenantId) {
    Write-Host "[!] Could not resolve a tenant for $TenantDomain. Check the domain is verified in the tenant." -ForegroundColor Red
    exit 1
}

Write-Host "[-] Signing in to $TenantDomain ($tenantId)." -ForegroundColor Cyan
Write-Host '    Sign in as a Global Administrator. On the consent prompt, tick' -ForegroundColor DarkGray
Write-Host '    "Consent on behalf of your organization", then Accept.' -ForegroundColor DarkGray
Write-Host '    The sign-in window may open behind this one.' -ForegroundColor DarkGray
try {
    Connect-MgGraph -TenantId $tenantId -Scopes $scopes -ContextScope Process -NoWelcome -WarningAction SilentlyContinue -ErrorAction Stop
} catch {
    Write-Host "[!] Sign-in failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

try {
    $ctx = Get-MgContext
    if (-not $ctx -or "$($ctx.TenantId)" -ne $tenantId) {
        Write-Host "[!] Signed in to tenant $($ctx.TenantId), not $tenantId. Nothing was checked." -ForegroundColor Red
        exit 1
    }
    $granted = @($ctx.Scopes)
    $missing = @($scopes | Where-Object { $granted -notcontains $_ })
    if ($missing.Count -eq 0) {
        Write-Host "[+] All $($scopes.Count) read permissions are granted in $TenantDomain." -ForegroundColor Green
        $consentControls = @($consentMap | ForEach-Object { $_.ControlId } | Select-Object -Unique)
        Write-Host "    $($consentControls -join ', ') will be assessed on the next run." -ForegroundColor Green
        exit 0
    }
    Write-Host "[!] Still not granted in ${TenantDomain}: $($missing -join ', ')" -ForegroundColor Yellow
    $blocked = @($consentMap | Where-Object { $_.Scope -in $missing } | ForEach-Object { $_.ControlId })
    if ($blocked.Count -gt 0) { Write-Host "    Still unassessed: $($blocked -join ', ')" -ForegroundColor Yellow }
    Write-Host '    The account may not be an administrator, or the organization-wide box was not ticked.' -ForegroundColor DarkGray
    exit 3
} finally {
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }
}
