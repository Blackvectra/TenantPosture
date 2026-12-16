#Requires -Version 7.6
#
# Get-TPAppPermissionList.ps1
# TenantPosture
# Purpose: The one list of Microsoft Graph application permissions an
#          app-only sign-in requests, and the one list of application
#          permissions it requests on other APIs (Get-TPAppResourcePermissionList).
#          No dependencies, so the onboarding scripts outside the module can
#          dot-source it.
#
# Data keys: none.
# Graph scopes / cmdlets: none (returns names only).

# The Microsoft Graph APPLICATION permissions an app-only sign-in needs (a
# certificate app or a managed identity): the read-only counterparts of
# Get-TPGraphScopeList (Lib/Connect-TPServices.ps1). One list, used by
# Onboard/Register-TPTenantApp.ps1 and Onboard/Grant-TPManagedIdentityAccess.ps1,
# which dot-source this file because they run outside the module. A name the tenant's Graph service
# principal offers no application role for is skipped by both and reported.
#
# Where a read's application permission differs from its delegated one, the
# application permission is listed here and not in the delegated list:
# GET /policies/deviceRegistrationPolicy (AAD-16.3 to AAD-16.7) accepts
# Policy.Read.All only for delegated access; its application permission is
# Policy.Read.DeviceConfiguration (Microsoft Learn, "Get
# deviceRegistrationPolicy", Permissions).
#
# RoleManagementAlert.Read.Directory (AAD-8.1, PIM alerts) and
# CustomDetection.Read.All (AAD-10.3, Defender XDR custom detection rules) are
# the least privileged application permissions for those reads; the ReadWrite
# variants are never requested.
function Get-TPAppPermissionList {
    [CmdletBinding()] param()
    return @(
        'User.Read.All', 'Group.Read.All', 'Directory.Read.All',
        'Policy.Read.All', 'AuditLog.Read.All', 'Application.Read.All',
        'RoleManagement.Read.Directory', 'SecurityEvents.Read.All', 'IdentityRiskyUser.Read.All',
        'Organization.Read.All', 'Sites.Read.All',
        'DeviceManagementConfiguration.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementManagedDevices.Read.All',
        'DeviceManagementServiceConfig.Read.All', 'SharePointTenantSettings.Read.All',
        'Policy.Read.PermissionGrant',
        'IdentityRiskyServicePrincipal.Read.All', 'AttackSimulation.Read.All', 'AccessReview.Read.All',
        'RoleManagementAlert.Read.Directory', 'CustomDetection.Read.All',
        'Policy.Read.DeviceConfiguration',
        # Tier 2 reads. CopilotPolicySettings.Read is left out: the Copilot
        # policy settings API supports delegated sign-in only.
        'Domain-InternalFederation.Read.All', 'DeviceManagementRBAC.Read.All',
        'DeviceLocalCredential.ReadBasic.All', 'BitlockerKey.ReadBasic.All',
        'OrgSettings-AppsAndServices.Read.All', 'OrgSettings-Forms.Read.All',
        # The AI readiness review's app activity condition (no control):
        # the least privileged permission for GET /admin/reportSettings.
        'ReportSettings.Read.All'
    )
}

# The APPLICATION permissions an app-only sign-in (a certificate app or a
# managed identity) requests on APIs other than Microsoft Graph, one entry per
# API. Kept apart from Get-TPAppPermissionList because these roles are not in a
# Graph token: Get-TPConsentScopeMap compares the Graph token's roles, so it
# cannot see them, and a missing grant shows instead as the read's own section
# Failed with HTTP 403 naming the permission.
#
#   WindowsDefenderATP  Machine.Read.All: the Defender for Endpoint device list
#                       (Invoke-TPCollectDefenderEndpointDevices), context on
#                       INT-2.1. Nothing else on this API is requested: no
#                       control reads scores, recommendations, vulnerabilities
#                       or software (least privilege).
#
# The API's application ID is not on Microsoft Learn, so it is never hardcoded:
# the onboarding scripts find the service principal by DisplayName, keep it only
# when AppOwnerOrganizationId is Microsoft's first-party tenant
# (Select-TPFirstPartyServicePrincipal), then read each role from its appRoles
# by value. Learn: "Display names for applications aren't unique, so you should
# verify that you obtain the correct application's service principal"
# (Assign a managed identity access to an application role using PowerShell).
function Get-TPAppResourcePermissionList {
    [CmdletBinding()] param()
    return @(
        [ordered]@{
            Api                 = 'WindowsDefenderATP'
            DisplayName         = 'WindowsDefenderATP'
            OwnerOrganizationId = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
            Permissions         = @('Machine.Read.All')
            UsedFor             = 'Defender for Endpoint device onboarding counts (context on INT-2.1)'
        }
    )
}

# The one service principal among -Candidates (the result of a displayName
# filter) whose display name is exactly -DisplayName and whose
# AppOwnerOrganizationId is -OwnerOrganizationId (Microsoft's first-party
# tenant, f8cdef31-a31e-4b4a-93e4-5f571e91255a, per Learn's "Apps included in
# Conditional Access Office 365 app suite"). $null when none matches, or when
# more than one application matches, so a look-alike app registered in the
# tenant is never granted to.
function Select-TPFirstPartyServicePrincipal {
    [CmdletBinding()]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Candidates,
        [Parameter(Mandatory)] [string] $DisplayName,
        [Parameter(Mandatory)] [string] $OwnerOrganizationId
    )
    $field = {
        param($o, [string] $k)
        if ($null -eq $o) { return '' }
        if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($k)) { return [string]$o[$k] } else { return '' } }
        $p = $o.PSObject.Properties[$k]
        if ($null -eq $p) { return '' }
        return [string]$p.Value
    }
    $match = @(@($Candidates) | Where-Object {
            $null -ne $_ -and
            (& $field $_ 'DisplayName') -ceq $DisplayName -and
            [string]::Equals((& $field $_ 'AppOwnerOrganizationId'), $OwnerOrganizationId, [System.StringComparison]::OrdinalIgnoreCase)
        })
    $apps = @($match | ForEach-Object { (& $field $_ 'AppId').ToLowerInvariant() } | Sort-Object -Unique)
    if ($match.Count -eq 0 -or $apps.Count -ne 1) { return $null }
    return $match[0]
}
