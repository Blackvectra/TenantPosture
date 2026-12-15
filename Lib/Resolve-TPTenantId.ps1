#Requires -Version 7.6
#
# Resolve-TPTenantId.ps1
# TenantPosture
# Purpose: Resolve a tenant's GUID from one of its domains via the public
#          OpenID metadata endpoint, so a scan can be pinned to the tenant the
#          operator asked for instead of whichever tenant they signed in to.
#
# Sets:     nothing (pure lookup)
# Consumes: nothing
# Network:  GET https://login.microsoftonline.com/<domain or tenant ID>/v2.0/.well-known/openid-configuration
#           (anonymous, read-only; the same lookup CLAUDE.md documents for clients.json TenantId).
#           The {tenant} segment takes a domain or the tenant ID (Microsoft Learn, "OpenID
#           Connect on the Microsoft identity platform"); -TenantId asks by ID for a run that
#           was given one and no domain, and keeps the answer only when its issuer names it.
#           With -IncludeCloudSignal the same response also gives tenant_region_scope,
#           which Microsoft Learn documents as USG or USGov for an Azure Government
#           (GCC High or DoD) tenant ("Planning identity for Azure Government
#           applications", FAQ); Test-TPTenantCloudMatch reads it. No second request.

function Resolve-TPTenantId {
    [CmdletBinding(DefaultParameterSetName = 'ByDomain')]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'ByDomain')]
        [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9-]{0,61}(\.[a-zA-Z0-9][a-zA-Z0-9-]{0,61})+$')]
        [string] $Domain,

        # The tenant ID a run was given. The answer counts only when its issuer is this ID:
        # any other answer (or none) returns no ID and no RegionScope, so it is unknown.
        [Parameter(Mandatory, ParameterSetName = 'ByTenantId')]
        [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
        [string] $TenantId,

        [int] $TimeoutSeconds = 10,

        # Return [ordered] @{ TenantId; RegionScope } instead of the ID alone. RegionScope
        # is the response's tenant_region_scope, '' when it was not returned or not read.
        [switch] $IncludeCloudSignal
    )
    $regionScope = ''
    $found = $null
    $asked = if ($PSCmdlet.ParameterSetName -eq 'ByTenantId') { $TenantId.ToLowerInvariant() } else { $Domain }
    try {
        $meta = Invoke-RestMethod -Method Get -TimeoutSec $TimeoutSeconds -ErrorAction Stop `
            -Uri "https://login.microsoftonline.com/$asked/v2.0/.well-known/openid-configuration"
        $issuer = [string](Get-TPObjectField -Item $meta -Key 'issuer' -Default '')
        if ($issuer -match '/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/') {
            $found = $Matches[1].ToLowerInvariant()
        }
        $regionScope = [string](Get-TPObjectField -Item $meta -Key 'tenant_region_scope' -Default '')
    } catch {
        Write-Verbose "Resolve-TPTenantId: $asked -> $($_.Exception.Message)"
    }
    if ($PSCmdlet.ParameterSetName -eq 'ByTenantId' -and $found -ne $asked) {
        # An answer about another tenant says nothing about this one.
        $found = $null
        $regionScope = ''
    }
    if ($IncludeCloudSignal) { return [ordered]@{ TenantId = $found; RegionScope = $regionScope } }
    return $found
}
