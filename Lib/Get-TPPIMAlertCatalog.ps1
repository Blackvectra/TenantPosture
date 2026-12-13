#Requires -Version 7.6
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
#   gives when it is not (Get-TPPIMAvailabilityDetail), of a failed PIM read
#   (Get-TPPIMReadFailure, shared by the PIM and identity governance
#   collectors) and of a tenant Graph says holds no PIM license
#   (Test-TPPIMLicenseAbsent, Get-TPPIMNotLicensedDetail), which AAD-3.1 to
#   AAD-3.6, AAD-8.1 and AAD-8.2 share.
#
# Sets:     nothing (pure functions)
# Consumes: Data.PimLicense and Data.SectionErrors of the raw record passed in
#           (AAD-PIMSchedules, AAD-IdentityGovernance).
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
        'NotAvailable' { return 'PIM not available: the PIM probe answered 401, 403 or 404, which means the tenant holds neither Microsoft Entra ID P2 nor Microsoft Entra ID Governance, or the account lacks the permission or reader role for the read; Graph did not return its license code, so which was not established.' }
        default        { return 'Whether PIM is available was not read (the AAD-PIMSchedules collection is missing, failed or did not record it); not assessed.' }
    }
}

function Get-TPPIMReadFailure {
    <#
    .SYNOPSIS
        The one reading of a failed PIM read: 'NotLicensed', 'NotAvailable'
        or 'Failed', with the HTTP status and Graph error code.
    .DESCRIPTION
        Microsoft Graph answers every PIM list (eligibility and active
        schedules, role management policies and their assignments, alerts)
        with HTTP 400 and error code AadPremiumLicenseRequired when the tenant
        holds neither Microsoft Entra ID P2 nor Microsoft Entra ID Governance
        (probe of a client tenant, 2026-12-12). Microsoft Learn, "Microsoft
        Entra ID Governance licensing fundamentals": once the license expires
        the PIM API is no longer available. That code is the only positive
        evidence of no license: 'NotLicensed'. A 401, 403 or 404 without it
        (or, when no status was parsed, a message naming one) says PIM is not
        available but can also be a missing permission: 'NotAvailable'.
        Anything else is a failed read: 'Failed'.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] [AllowNull()] [object] $ErrorRecord)
    $info   = Get-TPGraphErrorInfo -ErrorRecord $ErrorRecord
    $status = $info.StatusCode
    $text   = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { [string]$ErrorRecord.Exception.Message }
              elseif ($ErrorRecord -is [System.Exception]) { [string]$ErrorRecord.Message }
              else { [string]$ErrorRecord }
    $kind = if ([string]$info.GraphCode -eq 'AadPremiumLicenseRequired') { 'NotLicensed' }
            elseif ($status -in 401, 403, 404) { 'NotAvailable' }
            elseif ($null -eq $status -and $text -match '403|Forbidden|Unauthorized|NotFound') { 'NotAvailable' }
            else { 'Failed' }
    [ordered]@{ Kind = $kind; StatusCode = $status; GraphCode = [string]$info.GraphCode }
}

function Test-TPPIMLicenseAbsent {
    <#
    .SYNOPSIS
        $true when a collector recorded that Microsoft Graph said the tenant
        holds no PIM license (Data.PimLicense = 'Absent'); $false otherwise.
    .DESCRIPTION
        The one reader of Data.PimLicense. A collector sets it only from
        Get-TPPIMReadFailure's 'NotLicensed', so $false means "not known to
        be absent", never "licensed": an absent value, $null or a results
        file from before the field is unknown.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Raw)
    if ($null -eq $Raw) { return $false }
    return ([string](Get-TPNestedProperty -Object $Raw -Path 'Data.PimLicense' -Default '') -eq 'Absent')
}

function Get-TPPIMNotLicensedDetail {
    <#
    .SYNOPSIS
        The detail of a PIM control the tenant is not licensed for, when
        Microsoft Graph said so; '' otherwise.
    .DESCRIPTION
        A collector sets Data.PimLicense = 'Absent' only when Graph answered a
        PIM read with the license code AadPremiumLicenseRequired
        (Get-TPPIMReadFailure), and keeps the status and code in
        Data.SectionErrors under the section that read it: 'Probe' for
        Invoke-TPCollectAADPIM, 'PIMRolePolicies' for
        Invoke-TPCollectAADIdentityGovernance. That is positive evidence, so
        the PIM controls are not scored and carry the licensing upgrade marker
        ($script:TPUpgradeMarker) that Get-TPFindingAdjustment reads as
        license-gated, as the inventory controls do when Graph says
        signInActivity is unlicensed. A 403 or 404 without the code returns '':
        it can also be a missing permission.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] $Raw,
        # What the control needed from PIM, for the sentence's subject.
        [Parameter(Mandatory)] [string] $Feature,
        # The Data.SectionErrors entry that holds Graph's answer.
        [ValidateNotNullOrEmpty()] [string] $Section = 'Probe'
    )
    if (-not (Test-TPPIMLicenseAbsent -Raw $Raw)) { return '' }
    $note = [string](Get-TPNestedProperty -Object $Raw -Path "Data.SectionErrors.$Section" -Default '')
    $why  = if ($note) { " (Microsoft Graph answered the PIM read with $note)" } else { '' }
    return "Not available due to licensing: $Feature requires Privileged Identity Management, which needs Microsoft Entra ID P2 or Microsoft Entra ID Governance, and this tenant does not hold either$why. Not scored — $script:TPUpgradeMarker, not counted against the score."
}
