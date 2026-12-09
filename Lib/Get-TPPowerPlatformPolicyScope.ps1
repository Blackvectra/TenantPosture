#Requires -Version 7.0
#
# Get-TPPowerPlatformPolicyScope.ps1
#
# Purpose: The two Power Platform scope rules PPL-1.1, PPL-1.2 and PPL-2.1 share:
#          which DLP policies apply to all environments, and whether tenant
#          isolation carries an allow-all ("*") tenant rule.
#
# Data consumed: PowerPlatform (DLPPolicies[].Type from the v2 policies API's
#                environmentType; TenantIsolation.Rules, the tenant isolation
#                policy's allowedTenants as returned).
# Graph scopes / cmdlets: none.

function Get-TPPowerPlatformDlpScope {
    <#
    .SYNOPSIS
        Splits Power Platform DLP policies into TenantWide (environmentType
        AllEnvironments), Scoped (any other returned value: ExceptEnvironments,
        OnlyEnvironments, a single-environment policy) and Unknown (no
        environmentType returned). Microsoft Learn ("Data loss prevention
        policies") documents that a tenant policy can add or exclude environments
        and an environment policy covers one environment, so only AllEnvironments
        is known to reach every environment, the default one included.
        Returns @{ TenantWide; Scoped; Unknown; Name; Type } where Name and Type
        are scriptblocks that read a policy's label and scope.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies)
    $type = { param($p) [string](Get-TPObjectField -Item $p -Key 'Type' -Default '') }
    $name = { param($p)
        $n = [string](Get-TPObjectField -Item $p -Key 'DisplayName' -Default '')
        if ($n) { $n } else { [string](Get-TPObjectField -Item $p -Key 'PolicyName' -Default '?') } }
    $all = @($Policies | Where-Object { $null -ne $_ })
    @{
        TenantWide = @($all | Where-Object { (& $type $_) -eq 'AllEnvironments' })
        Scoped     = @($all | Where-Object { (& $type $_) -and (& $type $_) -ne 'AllEnvironments' })
        Unknown    = @($all | Where-Object { -not (& $type $_) })
        Name       = $name
        Type       = $type
    }
}

function Get-TPTenantIsolationAllowAll {
    <#
    .SYNOPSIS
        Returns the allow-all ("*") tenant isolation rule's directions as
        @{ Inbound; Outbound } (each $true, $false, or $null when not read), or
        $null when no rule names tenant "*". Microsoft Learn ("Cross-tenant
        inbound and outbound restrictions") documents "*" as the pattern that
        allows all tenants in a direction while isolation is on. The rule's
        shape ({ tenantId; direction = { inbound; outbound } }) is the admin
        API's as the Power Platform admin module returns it; it is not on Learn,
        so a direction that is absent is not read, never "not allowed". Several
        "*" rules combine: a direction any of them allows is allowed.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Rules)
    $star = @($Rules | Where-Object { $null -ne $_ -and [string](Get-TPObjectField -Item $_ -Key 'tenantId' -Default '') -eq '*' })
    if ($star.Count -eq 0) { return $null }
    $dir = { param($k)
        $vals = @($star | ForEach-Object { ConvertTo-TPTriStateBool (Get-TPNestedProperty -Object $_ -Path "direction.$k" -Default $null) })
        if (@($vals | Where-Object { $_ -eq $true }).Count -gt 0) { $true }
        elseif (@($vals | Where-Object { $null -eq $_ }).Count -gt 0) { $null }
        else { $false } }
    @{ Inbound = (& $dir 'inbound'); Outbound = (& $dir 'outbound') }
}
