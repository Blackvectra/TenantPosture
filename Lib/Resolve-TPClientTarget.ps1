#Requires -Version 7.6
#
# Resolve-TPClientTarget.ps1
# TenantPosture
# Purpose: From -TenantDomain and the client's clients.json record, the tenant a run must
#          land in and how it signs in: the tenant ID to confirm, the GDAP routing domain,
#          and an onboarded client's app-only credentials. One definition for the
#          assessment and the distribution-list scan, so both confirm the same tenant.
#
# Sets:     nothing (pure lookup apart from the OpenID tenant-ID resolution)
# Consumes: a clients.json record (Get-TPClientRecord)
# Cmdlets:  Resolve-TPTenantId (an anonymous OpenID configuration read)

function Resolve-TPClientTarget {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $TenantDomain,
        # The record Get-TPClientRecord found, or $null when there is none.
        [AllowNull()] $ClientRecord,
        [AllowEmptyString()] [string] $AppId,
        [AllowEmptyString()] [string] $TenantId,
        [AllowEmptyString()] [string] $CertificateThumbprint,
        [AllowEmptyString()] [string] $OrganizationDomain
    )
    $out = [ordered]@{
        TargetTenantId        = $null
        TargetDelegatedOrg    = $null
        AppId                 = $AppId
        TenantId              = $TenantId
        CertificateThumbprint = $CertificateThumbprint
        OrganizationDomain    = $OrganizationDomain
        # True when the record supplied app-only credentials.
        FromRecord            = $false
        # tenant_region_scope from the OpenID lookup; '' when there was no lookup (a record
        # that names its cloud and its tenant ID) or the response did not carry it.
        TenantRegionScope     = ''
    }
    $rec = $ClientRecord
    # The tenant the run must assess. Interactive sign-in otherwise lands on whatever
    # tenant the account belongs to, and nothing checks that it was the one asked for.
    if ($rec -and $rec.PSObject.Properties['TenantId'] -and "$($rec.TenantId)" -match '^[0-9a-fA-F-]{36}$') {
        $out.TargetTenantId = "$($rec.TenantId)".ToLowerInvariant()
        # A record written before clients.json carried Environment names no cloud, so the
        # tenant's own cloud signal is read once (the same anonymous OpenID request). It is
        # kept only when that response names the record's tenant; anything else is unknown.
        if (-not [string](Get-TPObjectField -Item $rec -Key 'Environment' -Default '')) {
            $lookup = Resolve-TPTenantId -Domain $TenantDomain -IncludeCloudSignal
            if ($lookup -is [System.Collections.IDictionary] -and [string]$lookup['TenantId'] -eq $out.TargetTenantId) {
                $out.TenantRegionScope = [string]$lookup['RegionScope']
            }
        }
    } else {
        # A stand-in may return the ID alone; the real lookup returns the ID and the cloud signal.
        $lookup = Resolve-TPTenantId -Domain $TenantDomain -IncludeCloudSignal
        if ($lookup -is [System.Collections.IDictionary]) {
            $out.TargetTenantId    = $lookup['TenantId']
            $out.TenantRegionScope = [string]$lookup['RegionScope']
        } else {
            $out.TargetTenantId = $lookup
        }
    }
    if ($rec -and $rec.PSObject.Properties['DelegatedOrg'] -and "$($rec.DelegatedOrg)" -match '\.onmicrosoft\.com$') {
        $out.TargetDelegatedOrg = [string]$rec.DelegatedOrg
    }
    # An onboarded client (a record with a ClientId) runs app-only with zero typed GUIDs.
    if ($rec -and $rec.PSObject.Properties['ClientId'] -and $rec.ClientId) {
        $out.AppId                 = [string]$rec.ClientId
        $out.TenantId              = [string]$rec.TenantId
        $out.CertificateThumbprint = [string]$rec.CertThumbprint
        if (-not $OrganizationDomain -and $rec.PSObject.Properties['TenantDomain']) {
            $out.OrganizationDomain = [string]$rec.TenantDomain
        }
        $out.FromRecord = $true
    }
    return $out
}
