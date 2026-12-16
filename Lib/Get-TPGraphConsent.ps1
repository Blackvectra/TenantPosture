#Requires -Version 7.6
#
# Get-TPGraphConsent.ps1
# TenantPosture
#
# Purpose: Record which Microsoft Graph permissions the connected token was
#   actually granted, so a control that could not read its data can say
#   "this tenant has not consented to X" instead of a generic "not collected".
#
# Data keys: sets 'Graph-Consent' (Data.Mode, Data.GrantedScopes,
#   Data.MissingScopes). Written by Connect-TPServices after Graph connects;
#   read by the AAD-8.1 / AAD-8.2 / AAD-10.3 / AAD-11.3 / DEF-4.6 / AAD-16.3 to
#   AAD-16.7 evaluators.
# Graph: none — reads Get-MgContext only.
#
# A scope counts as missing only when the token's scope list was actually
# read and does not contain it. No record, or an empty scope list, means
# "unknown" and callers fall back to their generic message: absence of
# evidence is never evidence.

# Scopes that need a one-time admin consent in each client tenant, and the
# controls that go unassessed without them.
$script:TPConsentScopes = [ordered]@{
    'AccessReview.Read.All'                  = @('AAD-8.2')
    'IdentityRiskyServicePrincipal.Read.All' = @('AAD-11.3')
    'AttackSimulation.Read.All'              = @('DEF-4.6')
    'RoleManagementAlert.Read.Directory'     = @('AAD-8.1')
    'CustomDetection.Read.All'               = @('AAD-10.3')
    'Domain-InternalFederation.Read.All'     = @('AAD-17.7')
    'DeviceManagementRBAC.Read.All'          = @('INT-4.5')
    'OrgSettings-AppsAndServices.Read.All'   = @('AAD-17.8')
    'OrgSettings-Forms.Read.All'             = @('AAD-17.9')
    # DeviceLocalCredential.ReadBasic.All and BitlockerKey.ReadBasic.All are
    # not listed: they feed evidence on AAD-16.7 / AAD-16.8, and without them
    # those controls are still judged (the evidence sentence is left out).
}

# Delegated-only permissions: compared on a delegated token, never on an
# app-only one (the API refuses application access, so an app-only run does
# not request or read them).
$script:TPDelegatedOnlyConsentScopes = [ordered]@{
    'CopilotPolicySettings.Read' = @('PPL-3.6')
}

# Application permissions with no delegated counterpart in the scope list,
# compared only in app-only mode (a delegated token reads the same data under
# a broader scope it already holds). Policy.Read.DeviceConfiguration: the
# device registration policy accepts Policy.Read.All only for delegated access
# (Get-TPAppPermissionList explains).
$script:TPAppOnlyConsentScopes = [ordered]@{
    'Policy.Read.DeviceConfiguration' = @('AAD-16.3', 'AAD-16.4', 'AAD-16.5', 'AAD-16.6', 'AAD-16.7')
}

# Scopes that need the same one-time consent but block no control: a view or
# a view's section goes without them. Compared in both sign-in modes (each is
# both a delegated and an application permission) and named in the console's
# missing-permission notice; never in Get-TPConsentScopeMap, whose rows are
# controls.
$script:TPConsentViewScopes = [ordered]@{
    'ReportSettings.Read.All' = @('AI readiness review: app activity condition (whether report names are hidden)')
}

function Get-TPConsentViewScopeMap {
    <#
    .SYNOPSIS
        One row per consent-sensitive scope that blocks a view or a view's
        section, not a control: Scope and View.
    #>
    [CmdletBinding()]
    param()
    foreach ($k in $script:TPConsentViewScopes.Keys) {
        foreach ($v in @($script:TPConsentViewScopes[$k])) { [pscustomobject]@{ Scope = $k; View = $v } }
    }
}

function Get-TPConsentScopeMap {
    <#
    .SYNOPSIS
        One row per consent-sensitive scope and control it blocks. -Mode AppOnly
        adds the application-only permissions; the default is the delegated set.
    #>
    [CmdletBinding()]
    param([ValidateSet('Delegated', 'AppOnly')] [string] $Mode = 'Delegated')
    $maps = @($script:TPConsentScopes)
    if ($Mode -eq 'AppOnly') { $maps += $script:TPAppOnlyConsentScopes } else { $maps += $script:TPDelegatedOnlyConsentScopes }
    foreach ($map in $maps) {
        foreach ($k in $map.Keys) {
            foreach ($cid in @($map[$k])) { [pscustomobject]@{ Scope = $k; ControlId = $cid } }
        }
    }
}

function Set-TPGraphConsentState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateSet('Delegated', 'AppOnly')] [string] $Mode,
        [AllowNull()] [string[]] $GrantedScopes,
        [AllowNull()] [string[]] $RequestedScopes
    )
    $granted = @(@($GrantedScopes) | Where-Object { $_ })
    # Only the consent-sensitive scopes are compared in app-only mode: the app
    # registration grants application permissions whose names differ from the
    # delegated list (RoleManagement.Read.Directory vs RoleManagement.Read.All).
    $compare = if ($Mode -eq 'AppOnly') { @(@(Get-TPConsentScopeMap -Mode AppOnly) + @(Get-TPConsentViewScopeMap) | ForEach-Object Scope | Select-Object -Unique) } else { @(@($RequestedScopes) | Where-Object { $_ }) }
    $missing = @()
    if ($granted.Count -gt 0) { $missing = @($compare | Where-Object { $granted -notcontains $_ }) }
    Set-TPRawData -Key 'Graph-Consent' -Data ([ordered]@{
        CollectorId = 'Graph-Consent'
        CollectedAt = (Get-Date).ToString('o')
        Success     = ($granted.Count -gt 0)
        Data        = [ordered]@{
            Mode          = $Mode
            GrantedScopes = $granted
            MissingScopes = $missing
        }
    })
    return $missing
}

function Test-TPGraphScopeMissing {
    # -Mode: true only when the run signed in that way. An application-only
    # permission is never in a delegated token, which reads the same data
    # under a broader scope, so its absence there means nothing.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Scope,
        [ValidateSet('Delegated', 'AppOnly')] [string] $Mode
    )
    $rec = Get-TPRawData -Key 'Graph-Consent'
    if (-not $rec -or -not (Get-TPObjectField -Item $rec -Key 'Success' -Default $false)) { return $false }
    if ($Mode -and [string](Get-TPNestedProperty -Object $rec -Path 'Data.Mode' -Default '') -ne $Mode) { return $false }
    $granted = @(Get-TPNestedProperty -Object $rec -Path 'Data.GrantedScopes' -Default @())
    if ($granted.Count -eq 0) { return $false }
    return ($granted -notcontains $Scope)
}

# The finding text for a control whose read was refused for lack of consent.
function Get-TPConsentMissingDetail {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Scope)
    $rec  = Get-TPRawData -Key 'Graph-Consent'
    $mode = [string](Get-TPNestedProperty -Object $rec -Path 'Data.Mode' -Default 'Delegated')
    $fix  = if ($mode -eq 'AppOnly') {
        "In the tenant's Entra admin center, open App registrations > the NRG assessment app > API permissions, add the Microsoft Graph APPLICATION permission $Scope, then Grant admin consent."
    } else {
        "A Global Administrator of the tenant runs .\Grant-TPGraphConsent.ps1 -TenantDomain <tenant> once and accepts the consent prompt for the organization."
    }
    "Not assessed: this tenant has not granted admin consent for the $Scope Graph permission, so the data could not be read. This is not a pass. One-time fix: $fix The control is assessed on the next run."
}

# The finding text for a section a collector did not read: the missing consent
# when the read failed and the token lacks the scope, otherwise the collector's
# own error text. One definition for every consent-mapped section.
function Get-TPSectionNotReadDetail {
    [CmdletBinding()]
    param(
        [AllowNull()] $Raw,
        [Parameter(Mandatory)] [string] $Section,
        [Parameter(Mandatory)] [string] $What,
        [string] $Scope,
        # Delegated for a permission with no application counterpart, so an
        # app-only run never advises granting an application permission that
        # does not exist.
        [ValidateSet('Delegated', 'AppOnly')] [string] $Mode
    )
    $status = [string](Get-TPNestedProperty -Object $Raw -Path "Data.SectionStatus.$Section" -Default '')
    $missingArgs = @{ Scope = $Scope }; if ($Mode) { $missingArgs.Mode = $Mode }
    if ($Scope -and $status -eq 'Failed' -and (Test-TPGraphScopeMissing @missingArgs)) { return (Get-TPConsentMissingDetail -Scope $Scope) }
    $why = [string](Get-TPNestedProperty -Object $Raw -Path "Data.SectionErrors.$Section" -Default '')
    "$What not read; not assessed." + $(if ($why) { " $why" } else { '' })
}
