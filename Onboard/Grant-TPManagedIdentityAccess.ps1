#Requires -Version 7.6
#
# Grant-TPManagedIdentityAccess.ps1
# TenantPosture
#
# ONE-TIME onboarding for a cloud (Azure Automation) assessment: give the
# Automation account's managed identity the read access the assessment needs.
#
# What it grants, in the tenant the operator is signed in to:
#   1. The Microsoft Graph application permissions in Get-TPAppPermissionList
#      (Lib/Get-TPAppPermissionList.ps1, every one *.Read.*).
#   2. Exchange.ManageAsApp on Office 365 Exchange Online (app-only Exchange
#      sign-in).
#   3. The application permissions on other APIs in
#      Get-TPAppResourcePermissionList (Lib/Get-TPAppPermissionList.ps1): Machine.Read.All on
#      WindowsDefenderATP, the Defender for Endpoint device list read as
#      context on INT-2.1. A tenant without a WindowsDefenderATP service
#      principal (Learn does not say when Microsoft creates it) has the grant
#      reported as not found, and nothing else changes.
#   4. The Global Reader directory role (what Exchange Online checks the
#      managed identity's rights against).
# Every role ID is resolved at runtime from the tenant's own service
# principals; nothing is hardcoded but Microsoft's fixed first-party app IDs.
# WindowsDefenderATP's application ID is not published on Microsoft Learn, so
# that service principal is found by display name and kept only when it is
# owned by Microsoft's first-party tenant (Select-TPFirstPartyServicePrincipal).
#
# Why a script: the Azure portal cannot grant API permissions to a managed
# identity; Microsoft documents doing it with New-MgServicePrincipalAppRoleAssignment
# (learn.microsoft.com/powershell/exchange/connect-exo-powershell-managed-identity).
#
# Safety:
#   - Grants only to a service principal whose servicePrincipalType is
#     ManagedIdentity, so a mistyped ID cannot hand read-all rights to an app.
#   - Grants only what is missing; a rerun changes nothing that is in place.
#   - -WhatIf lists what would be granted and writes nothing.
#   - Writes to the directory (role assignments) and nowhere else; the
#     identity it grants to can only read. It never changes tenant security
#     settings. Lives in Onboard/, outside the read-only module, like
#     Register-TPTenantApp.ps1.
#
# Prerequisite (an administrator who can assign app roles and directory roles,
# for example Privileged Role Administrator, signed in to THIS tenant):
#   Connect-MgGraph -Scopes 'AppRoleAssignment.ReadWrite.All','Application.Read.All','RoleManagement.ReadWrite.Directory'
#   For GCC High add -Environment USGov, for DoD -Environment USGovDoD: every
#   cmdlet below follows that sign-in's cloud. GCC uses the worldwide Graph.
#
# Usage:
#   .\Onboard\Grant-TPManagedIdentityAccess.ps1 -ManagedIdentityObjectId <guid> -WhatIf
#   .\Onboard\Grant-TPManagedIdentityAccess.ps1 -ManagedIdentityObjectId <guid>
#   (<guid>: Automation account > Identity > System assigned > Object (principal) ID)
#
# Data keys: none (not part of an assessment).
# Graph cmdlets: Get-MgContext, Get-MgServicePrincipal (by appId, and by
#   displayName for WindowsDefenderATP),
#   Get-MgServicePrincipalAppRoleAssignment, New-MgServicePrincipalAppRoleAssignment,
#   Get-MgRoleManagementDirectoryRoleDefinition,
#   Get-MgRoleManagementDirectoryRoleAssignment, New-MgRoleManagementDirectoryRoleAssignment.

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    # The managed identity's object (principal) ID.
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $ManagedIdentityObjectId,

    # Leave the Global Reader role out (assign it by hand instead).
    [switch] $SkipGlobalReader
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Lib' 'Get-TPAppPermissionList.ps1')

# ── Signed in, with the scopes the grants need ──────────────────────────────
$ctx = Get-MgContext
if (-not $ctx) {
    throw "Not signed in to Microsoft Graph. Run: Connect-MgGraph -Scopes 'AppRoleAssignment.ReadWrite.All','Application.Read.All','RoleManagement.ReadWrite.Directory'"
}
$need = @('AppRoleAssignment.ReadWrite.All')
if (-not $SkipGlobalReader) { $need += 'RoleManagement.ReadWrite.Directory' }
$missing = @($need | Where-Object { @($ctx.Scopes) -notcontains $_ })
if ($missing.Count -gt 0) {
    throw "The Graph session lacks $($missing -join ', '). Run Disconnect-MgGraph, then Connect-MgGraph -Scopes 'AppRoleAssignment.ReadWrite.All','Application.Read.All','RoleManagement.ReadWrite.Directory'."
}
Write-Host "  Tenant:   $($ctx.TenantId)" -ForegroundColor Cyan
Write-Host "  Signed in as: $($ctx.Account)" -ForegroundColor Cyan

# ── The target must be a managed identity ───────────────────────────────────
$mi = Get-MgServicePrincipal -ServicePrincipalId $ManagedIdentityObjectId -ErrorAction Stop
if ([string]$mi.ServicePrincipalType -ne 'ManagedIdentity') {
    throw "Service principal $ManagedIdentityObjectId ('$($mi.DisplayName)') is a '$($mi.ServicePrincipalType)', not a managed identity. Nothing was granted."
}
Write-Host "  Identity: $($mi.DisplayName) ($ManagedIdentityObjectId)" -ForegroundColor Cyan

# ── Resolve every role in this tenant before writing anything ───────────────
$graphSp = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'" -ErrorAction Stop | Select-Object -First 1
if (-not $graphSp) { throw 'Could not resolve the Microsoft Graph service principal in this tenant. Nothing was granted.' }
$exoSp = Get-MgServicePrincipal -Filter "appId eq '00000002-0000-0ff1-ce00-000000000000'" -ErrorAction Stop | Select-Object -First 1

$wanted = [System.Collections.Generic.List[object]]::new()
$unresolved = [System.Collections.Generic.List[string]]::new()
foreach ($perm in @(Get-TPAppPermissionList)) {
    $role = @($graphSp.AppRoles | Where-Object { $_.Value -eq $perm -and @($_.AllowedMemberTypes) -contains 'Application' }) | Select-Object -First 1
    if ($role) { $wanted.Add([pscustomobject]@{ Name = $perm; ResourceId = $graphSp.Id; RoleId = $role.Id }) }
    else { $unresolved.Add($perm) }
}
$exoRole = if ($exoSp) { @($exoSp.AppRoles | Where-Object { $_.Value -eq 'Exchange.ManageAsApp' -and @($_.AllowedMemberTypes) -contains 'Application' }) | Select-Object -First 1 } else { $null }
if ($exoRole) { $wanted.Add([pscustomobject]@{ Name = 'Exchange.ManageAsApp'; ResourceId = $exoSp.Id; RoleId = $exoRole.Id }) }
else { $unresolved.Add('Exchange.ManageAsApp') }
# APIs other than Graph (Get-TPAppResourcePermissionList), each resolved by
# display name and confirmed as Microsoft's own before any role is read.
foreach ($api in @(Get-TPAppResourcePermissionList)) {
    $apiSp = $null
    try {
        # The name is the module's own constant; one that is not plain
        # letters and digits is refused rather than quoted into the filter.
        if ([string]$api.DisplayName -cnotmatch '^[A-Za-z0-9]{1,64}$') { throw "the display name '$($api.DisplayName)' is not plain letters and digits" }
        $apiSp = Select-TPFirstPartyServicePrincipal -DisplayName $api.DisplayName -OwnerOrganizationId $api.OwnerOrganizationId `
            -Candidates @(Get-MgServicePrincipal -Filter "displayName eq '$($api.DisplayName)'" -All -ErrorAction Stop)
    } catch {
        Write-Warning "Could not read the $($api.Api) service principal: $($_.Exception.Message)"
    }
    foreach ($perm in @($api.Permissions)) {
        $role = if ($apiSp) { @($apiSp.AppRoles | Where-Object { $_.Value -eq $perm -and @($_.AllowedMemberTypes) -contains 'Application' }) | Select-Object -First 1 } else { $null }
        if ($role) { $wanted.Add([pscustomobject]@{ Name = "$($api.Api) $perm"; ResourceId = $apiSp.Id; RoleId = $role.Id }) }
        else { $unresolved.Add("$($api.Api) $perm") }
    }
}
if ($unresolved.Count -gt 0) {
    Write-Warning "No application role found in this tenant for: $($unresolved -join ', '). Those are not granted; the controls that need them stay not assessed (WindowsDefenderATP Machine.Read.All: without it INT-2.1 says the Defender for Endpoint device counts were not read; its verdict does not depend on them)."
}

$readerDef = $null
if (-not $SkipGlobalReader) {
    $readerDef = Get-MgRoleManagementDirectoryRoleDefinition -Filter "displayName eq 'Global Reader'" -ErrorAction Stop | Select-Object -First 1
    if (-not $readerDef) { throw 'Could not resolve the Global Reader role definition. Nothing was granted.' }
}

# ── Grant only what is missing ──────────────────────────────────────────────
$have = @(Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $ManagedIdentityObjectId -All -ErrorAction Stop |
    ForEach-Object { "$($_.ResourceId)|$($_.AppRoleId)" })
$granted = 0; $already = 0; $failed = 0; $wouldGrant = 0
foreach ($w in $wanted) {
    if ($have -contains "$($w.ResourceId)|$($w.RoleId)") { $already++; continue }
    if ($PSCmdlet.ShouldProcess($mi.DisplayName, "Grant application permission $($w.Name)")) {
        try {
            New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $ManagedIdentityObjectId `
                -PrincipalId $ManagedIdentityObjectId -ResourceId $w.ResourceId -AppRoleId $w.RoleId -ErrorAction Stop | Out-Null
            $granted++
        } catch {
            $failed++
            Write-Warning "Could not grant $($w.Name): $($_.Exception.Message)"
        }
    } else { $wouldGrant++ }
}

$readerState = 'skipped'
if ($readerDef) {
    $existing = @(Get-MgRoleManagementDirectoryRoleAssignment -Filter "principalId eq '$ManagedIdentityObjectId' and roleDefinitionId eq '$($readerDef.Id)'" -ErrorAction Stop)
    if ($existing.Count -gt 0) { $readerState = 'already assigned' }
    elseif ($PSCmdlet.ShouldProcess($mi.DisplayName, 'Assign the Global Reader directory role (tenant-wide)')) {
        try {
            New-MgRoleManagementDirectoryRoleAssignment -PrincipalId $ManagedIdentityObjectId `
                -RoleDefinitionId $readerDef.Id -DirectoryScopeId '/' -ErrorAction Stop | Out-Null
            $readerState = 'assigned'
        } catch {
            $readerState = 'failed'
            Write-Warning "Could not assign Global Reader: $($_.Exception.Message)"
        }
    } else { $readerState = 'not assigned (WhatIf or declined)' }
}

Write-Host ''
Write-Host ("  Permissions: {0} granted, {1} already in place, {2} not granted (WhatIf or declined), {3} failed, {4} not found in this tenant." -f $granted, $already, $wouldGrant, $failed, $unresolved.Count) -ForegroundColor Green
Write-Host "  Global Reader: $readerState" -ForegroundColor Green
Write-Host '  Permission changes can take several minutes to reach a new token; wait before the first run.' -ForegroundColor DarkGray

[pscustomobject]@{
    ManagedIdentityObjectId = $ManagedIdentityObjectId
    TenantId                = [string]$ctx.TenantId
    Granted                 = $granted
    AlreadyInPlace          = $already
    NotGranted              = $wouldGrant
    Failed                  = $failed
    NotFound                = @($unresolved)
    GlobalReader            = $readerState
}
