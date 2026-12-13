#Requires -Version 7.0
#
# Get-TPPIMAlertCatalog.ps1
# TenantPosture
#
# Purpose: The one definition of the Privileged Identity Management security
#   alerts for Microsoft Entra roles: each alert's Graph configuration type,
#   the alert ID suffix Microsoft's documented examples show, its name in the
#   Microsoft Entra admin center, and whether AAD-8.1 requires it enabled.
#   The collector (Invoke-TPCollectAADPIM) and the evaluator
#   (Test-TPControlAADPIMAlerts) both read it. Also the one reading of
#   whether PIM is available (Get-TPPIMAvailability), of the Detail a control
#   gives when it is not (Get-TPPIMAvailabilityDetail) and of a tenant Graph
#   says holds no PIM license (Get-TPPIMNotLicensedDetail), which AAD-3.2,
#   AAD-8.1 and AAD-8.2 share.
#
# Sets:     nothing (pure functions)
# Consumes: nothing.
# Graph / cmdlets: none.
#
# Sources (Microsoft Learn, retrieved 2026-12-10): "List alertConfigurations"
# (beta) names the seven derived configuration types; each resource page's
# JSON shows its @odata.type; the documented examples show alert and
# configuration IDs of the form DirectoryRole_<GUID>_<Suffix>, and Learn does
# not say what the GUID is, so an alert is identified by its @odata.type or by
# the suffix, never by the whole ID. Portal names are from "Configure security
# alerts for Microsoft Entra roles in Privileged Identity Management";
# redundantAssignmentAlertConfiguration "is triggered if a user goes over a
# specified number of days without activating a role", the portal's
# "Administrators aren't using their privileged roles".

function Get-TPPIMAlertCatalog {
    [CmdletBinding()]
    param()
    @(
        [pscustomobject]@{ AlertType = 'StaleSignInAlert';                         ConfigurationType = '#microsoft.graph.staleSignInAlertConfiguration';                                        PortalName = 'Potential stale accounts in a privileged role';                                RequiredByAAD81 = $true }
        [pscustomobject]@{ AlertType = 'RedundantAssignmentAlert';                 ConfigurationType = '#microsoft.graph.redundantAssignmentAlertConfiguration';                                PortalName = "Administrators aren't using their privileged roles";                           RequiredByAAD81 = $true }
        [pscustomobject]@{ AlertType = 'RolesAssignedOutsidePimAlert';             ConfigurationType = '#microsoft.graph.rolesAssignedOutsidePrivilegedIdentityManagementAlertConfiguration'; PortalName = 'Roles are being assigned outside of Privileged Identity Management';            RequiredByAAD81 = $true }
        [pscustomobject]@{ AlertType = 'TooManyGlobalAdminsAssignedToTenantAlert'; ConfigurationType = '#microsoft.graph.tooManyGlobalAdminsAssignedToTenantAlertConfiguration';                PortalName = 'There are too many Global Administrators';                                     RequiredByAAD81 = $true }
        [pscustomobject]@{ AlertType = 'InvalidLicenseAlert';                      ConfigurationType = '#microsoft.graph.invalidLicenseAlertConfiguration';                                     PortalName = "The organization doesn't have Microsoft Entra ID P2 or Microsoft Entra ID Governance"; RequiredByAAD81 = $false }
        [pscustomobject]@{ AlertType = 'NoMfaOnRoleActivationAlert';               ConfigurationType = '#microsoft.graph.noMfaOnRoleActivationAlertConfiguration';                              PortalName = "Roles don't require multifactor authentication for activation";                RequiredByAAD81 = $false }
        [pscustomobject]@{ AlertType = 'SequentialActivationRenewalsAlert';        ConfigurationType = '#microsoft.graph.sequentialActivationRenewalsAlertConfiguration';                       PortalName = 'Roles are being activated too frequently';                                     RequiredByAAD81 = $false }
    )
}

# The catalog AlertType of a configuration or an alert: by @odata.type first,
# then by the ID's documented suffix ('_' + AlertType at the end of the ID).
# '' when neither identifies a known alert.
function Resolve-TPPIMAlertType {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $ODataType,
        [AllowNull()] [AllowEmptyString()] [string] $Id
    )
    $catalog = @(Get-TPPIMAlertCatalog)
    if ($ODataType) {
        $hit = @($catalog | Where-Object { $_.ConfigurationType -eq $ODataType.Trim() }) | Select-Object -First 1
        if ($hit) { return [string]$hit.AlertType }
    }
    if ($Id) {
        foreach ($c in $catalog) {
            if ($Id.EndsWith("_$($c.AlertType)", [System.StringComparison]::OrdinalIgnoreCase)) { return [string]$c.AlertType }
        }
    }
    return ''
}

function Get-TPPIMAvailability {
    <#
    .SYNOPSIS
        Whether PIM is available, from the AAD-PIMSchedules raw data:
        'Available', 'NotAvailable' or 'Unknown'.
    .DESCRIPTION
        Invoke-TPCollectAADPIM starts PIMAvailable at $false. Its probe sets it
        $true when the eligibility list answers, and on a 401, 403 or 404, or
        Graph's license code (Get-TPPIMNotLicensedDetail, which the controls
        check first), it returns with Success $true and PIMAvailable still
        $false. A 403 can also be a missing permission or reader role; the
        owner's decision (2026-12-13) is that AAD-3.2, AAD-8.1 and AAD-8.2
        report it as "PIM not available" all the same. Any other probe error reaches the outer
        catch with Success $false, so PIMAvailable $false alone does not mean
        "no P2": it is 'NotAvailable' only when Success is $true. Both fields
        are read only as booleans; absent, a string or a failed read is
        'Unknown', never "PIM not available".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Raw)
    if ($null -eq $Raw) { return 'Unknown' }
    $available = Get-TPObjectField -Item $Raw -Key 'PIMAvailable' -Default $null
    $success   = Get-TPObjectField -Item $Raw -Key 'Success' -Default $null
    if ($available -is [bool] -and $available) { return 'Available' }
    if ($available -is [bool] -and $success -is [bool] -and $success) { return 'NotAvailable' }
    return 'Unknown'
}

function Get-TPPIMAvailabilityDetail {
    <#
    .SYNOPSIS
        The one Detail for a PIM control that stops because PIM is not
        'Available' (Get-TPPIMAvailability): AAD-3.2, AAD-8.1 and AAD-8.2 say
        the same thing for the same probe. $null when it is 'Available'.
        Graph's license answer is Get-TPPIMNotLicensedDetail's, checked first.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [ValidateSet('Available', 'NotAvailable', 'Unknown')] [string] $Availability)
    switch ($Availability) {
        'Available'    { return $null }
        'NotAvailable' { return 'PIM not available (requires a Microsoft Entra ID P2 or Microsoft Entra ID Governance license).' }
        default        { return 'Whether PIM is available was not read (the AAD-PIMSchedules collection is missing, failed or did not record it); not assessed.' }
    }
}

function Get-TPPIMNotLicensedDetail {
    <#
    .SYNOPSIS
        The detail of a PIM control the tenant is not licensed for, when
        Microsoft Graph said so; '' otherwise.
    .DESCRIPTION
        Invoke-TPCollectAADPIM sets Data.PimLicense = 'Absent' only when Graph
        answered its probe with the license code AadPremiumLicenseRequired,
        and keeps the status and code in Data.SectionErrors['Probe']. That is
        positive evidence, so AAD-3.2, AAD-8.1 and AAD-8.2 are not scored and
        carry the licensing upgrade marker Get-TPFindingAdjustment reads as
        license-gated, as the inventory controls do when Graph says
        signInActivity is unlicensed. A 403 or 404 without the code returns '':
        it can also be a missing permission.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] $Raw,
        # What the control needed from PIM, for the sentence's subject.
        [Parameter(Mandatory)] [string] $Feature
    )
    if ($null -eq $Raw) { return '' }
    if ([string](Get-TPNestedProperty -Object $Raw -Path 'Data.PimLicense' -Default '') -ne 'Absent') { return '' }
    $note = [string](Get-TPNestedProperty -Object $Raw -Path 'Data.SectionErrors.Probe' -Default '')
    $why  = if ($note) { " (Microsoft Graph answered the PIM read with $note)" } else { '' }
    return "Not available due to licensing: $Feature requires Privileged Identity Management, which needs Microsoft Entra ID P2 or Microsoft Entra ID Governance, and this tenant does not hold either$why. Not scored — surfaced as a licensing upgrade opportunity, not counted against the score."
}
