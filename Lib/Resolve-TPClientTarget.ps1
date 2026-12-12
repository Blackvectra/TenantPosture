#Requires -Version 7.0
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
    }
    $rec = $ClientRecord
    # The tenant the run must assess. Interactive sign-in otherwise lands on whatever
    # tenant the account belongs to, and nothing checks that it was the one asked for.
    if ($rec -and $rec.PSObject.Properties['TenantId'] -and "$($rec.TenantId)" -match '^[0-9a-fA-F-]{36}$') {
        $out.TargetTenantId = "$($rec.TenantId)".ToLowerInvariant()
    } else {
        $out.TargetTenantId = Resolve-TPTenantId -Domain $TenantDomain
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
