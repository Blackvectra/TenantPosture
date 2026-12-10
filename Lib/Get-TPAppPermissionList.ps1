#Requires -Version 7.0
#
# Get-TPAppPermissionList.ps1
# TenantPosture
# Purpose: The one list of Microsoft Graph application permissions an
#          app-only sign-in requests. No dependencies, so the onboarding
#          scripts outside the module can dot-source it.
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
        'Reports.Read.All', 'Organization.Read.All', 'Sites.Read.All',
        'DeviceManagementConfiguration.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementManagedDevices.Read.All',
        'DeviceManagementServiceConfig.Read.All', 'UserAuthenticationMethod.Read.All', 'SharePointTenantSettings.Read.All',
        'PrivilegedAccess.Read.AzureAD', 'TeamSettings.Read.All', 'Policy.Read.PermissionGrant',
        'IdentityRiskyServicePrincipal.Read.All', 'AttackSimulation.Read.All', 'AccessReview.Read.All',
        'RoleManagementAlert.Read.Directory', 'CustomDetection.Read.All',
        'Policy.Read.DeviceConfiguration'
    )
}
