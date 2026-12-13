#Requires -Version 7.6
#
# Get-TPPowerPlatformPolicyScope.ps1
#
# Purpose: The Power Platform scope rules PPL-1.1, PPL-1.2 and PPL-2.1 share:
#          which DLP policies apply to all environments, which environments
#          each DLP policy reaches and the one coverage verdict built on it,
#          and whether tenant isolation carries an allow-all ("*") tenant rule.
#
# Data consumed: PowerPlatform (DLPPolicies[].Type from the v2 policies API's
#                environmentType, DLPPolicies[].Environments, the names a
#                scoped policy lists; Environments[].Id/Type/IsDefault;
#                TenantIsolation.Rules, the tenant isolation policy's
#                allowedTenants as returned).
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

function Test-TPPowerPlatformDlpReach {
    <#
    .SYNOPSIS
        Whether one DLP policy applies to one environment: $true, $false, or
        $null when that was not read. Microsoft Learn ("Data loss prevention
        policies", "DLP policy scope"): a tenant policy applies to all
        environments, to all except the ones it lists, or only to the ones it
        lists, and an environment policy to its one environment. The policy's
        Type is the v2 policies API's environmentType (AllEnvironments,
        ExceptEnvironments, OnlyEnvironments, SingleEnvironment) and its
        Environments the names it lists, $null when the list was not returned.
        Any other Type, or a scoped policy without its list, is not read.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Policy, [AllowEmptyString()] [string] $EnvironmentId,
        # The IDs of every environment that was read. When given, an entry in
        # the policy's list that matches none of them may be this environment
        # under another name, so an environment the list does not name is
        # $null (not read), never covered or excluded on a guess (principle 2).
        [AllowNull()] [AllowEmptyCollection()] [string[]] $KnownEnvironmentIds)
    $type = [string](Get-TPObjectField -Item $Policy -Key 'Type' -Default '')
    if ($type -eq 'AllEnvironments') { return $true }
    if ($type -notin @('ExceptEnvironments', 'OnlyEnvironments', 'SingleEnvironment')) { return $null }
    # Get-TPObjectField returns an empty list as $null, so presence and value
    # are read directly: an empty list is read, an absent or null one is not.
    if (-not (Test-TPFieldPresent -Item $Policy -Key 'Environments') -or $null -eq $Policy.Environments) { return $null }
    if (-not $EnvironmentId) { return $null }
    # -contains compares strings without regard to case, as environment names are.
    $listed = @(@($Policy.Environments) | ForEach-Object { [string]$_ }) -contains $EnvironmentId
    if (-not $listed -and $PSBoundParameters.ContainsKey('KnownEnvironmentIds')) {
        # Each entry's identifiers (name and id segment); a results file from
        # before EnvironmentEntries existed has one identifier per entry.
        # Assigned inside each branch: an if used as a value would unroll the
        # outer array and turn a lone entry into separate identifiers.
        $entries = [System.Collections.Generic.List[object]]::new()
        if ((Test-TPFieldPresent -Item $Policy -Key 'EnvironmentEntries') -and $null -ne $Policy.EnvironmentEntries) {
            foreach ($en in @($Policy.EnvironmentEntries)) { $entries.Add(@($en)) }
        } else {
            foreach ($en in @($Policy.Environments)) { $entries.Add(@([string]$en)) }
        }
        $known = @($KnownEnvironmentIds | Where-Object { $_ })
        foreach ($en in $entries) {
            if (@(@($en) | Where-Object { $known -contains [string]$_ }).Count -eq 0) { return $null }
        }
    }
    if ($type -eq 'ExceptEnvironments') { return (-not $listed) }
    return $listed
}

function Get-TPPowerPlatformDlpCoverage {
    <#
    .SYNOPSIS
        Labels each Power Platform environment Covered (a policy in -Policies
        applies to it), NotCovered (every policy, -Uncertain ones included, is
        read and none applies) or Unknown (none is known to apply, and one
        whose reach or relevance was not read might). -Uncertain holds
        policies that may or may not count (PPL-2.1: a policy whose default
        connector group was not read); they never cover an environment.
        IsDefault is the environment's isDefault, else Type = Default, else an
        Id starting "Default-" (the default environment's name form), else
        $null; a Type read as anything else is not the default.
        Returns @{ Environments = rows of [ordered]@{ Id; DisplayName;
        IsDefault; State; CoveredBy }; Covered; NotCovered; Unknown }.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Environments,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Uncertain
    )
    $pols  = @($Policies | Where-Object { $null -ne $_ })
    $maybe = @($Uncertain | Where-Object { $null -ne $_ })
    $name  = (Get-TPPowerPlatformDlpScope -Policies @()).Name
    $knownIds = @(@($Environments | Where-Object { $null -ne $_ }) | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Id' -Default '') } | Where-Object { $_ })
    $rows = @(@($Environments | Where-Object { $null -ne $_ }) | ForEach-Object {
        $e    = $_
        $id   = [string](Get-TPObjectField -Item $e -Key 'Id' -Default '')
        $flag = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $e -Key 'IsDefault' -Default $null)
        $type = [string](Get-TPObjectField -Item $e -Key 'Type' -Default '')
        $isDefault = if ($null -ne $flag) { $flag } elseif ($type) { $type -eq 'Default' } elseif ($id -match '^Default-') { $true } else { $null }
        $reach = @($pols | ForEach-Object { , @($_, (Test-TPPowerPlatformDlpReach -Policy $_ -EnvironmentId $id -KnownEnvironmentIds $knownIds)) })
        $by    = @($reach | Where-Object { $_[1] -eq $true } | ForEach-Object { & $name $_[0] })
        $state = if ($by.Count -gt 0) { 'Covered' }
            elseif (@($reach | Where-Object { $null -eq $_[1] }).Count -gt 0) { 'Unknown' }
            elseif (@($maybe | Where-Object { (Test-TPPowerPlatformDlpReach -Policy $_ -EnvironmentId $id -KnownEnvironmentIds $knownIds) -ne $false }).Count -gt 0) { 'Unknown' }
            else { 'NotCovered' }
        $dn = [string](Get-TPObjectField -Item $e -Key 'DisplayName' -Default '')
        [ordered]@{ Id = $id; DisplayName = $(if ($dn) { $dn } else { $id }); IsDefault = $isDefault; State = $state; CoveredBy = $by }
    })
    @{
        Environments = $rows
        Covered      = @($rows | Where-Object { $_.State -eq 'Covered' })
        NotCovered   = @($rows | Where-Object { $_.State -eq 'NotCovered' })
        Unknown      = @($rows | Where-Object { $_.State -eq 'Unknown' })
    }
}

function Resolve-TPPowerPlatformDlpCoverage {
    <#
    .SYNOPSIS
        The one verdict rule PPL-1.2 and PPL-2.1 share for environment
        coverage (the owner's decision): Satisfied when every
        environment is covered; Gap when the default environment is not;
        Partial when other environments are not; NotApplicable when coverage
        is not established. A default environment left uncovered is a Gap even
        beside unread policies, because NotCovered means every policy was read
        and none applies. Satisfied needs the complete environment list
        (-EnvironmentsComplete); a cut-off list can still show a shortfall.
        Returns @{ State; Reason; Coverage; Uncovered; DefaultUncovered }
        where Reason is EnvironmentsNotRead, NoEnvironments, CoverageUnknown,
        EnvironmentsIncomplete or '' and DefaultUncovered is $true, $false or
        $null (an uncovered environment's default flag was not read).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Environments,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Uncertain,
        [bool] $EnvironmentsRead,
        [bool] $EnvironmentsComplete
    )
    $out = @{ State = 'NotApplicable'; Reason = ''; Coverage = $null; Uncovered = @(); DefaultUncovered = $null }
    if (-not $EnvironmentsRead) { $out.Reason = 'EnvironmentsNotRead'; return $out }
    $cov = Get-TPPowerPlatformDlpCoverage -Policies $Policies -Environments $Environments -Uncertain $Uncertain
    $out.Coverage  = $cov
    $out.Uncovered = @($cov.NotCovered)
    if ($cov.Environments.Count -eq 0) { $out.Reason = 'NoEnvironments'; return $out }
    $out.DefaultUncovered = if (@($cov.NotCovered | Where-Object { $_.IsDefault -eq $true }).Count -gt 0) { $true }
        elseif (@($cov.NotCovered | Where-Object { $null -eq $_.IsDefault }).Count -gt 0) { $null }
        else { $false }
    if ($out.DefaultUncovered -eq $true) { $out.State = 'Gap'; return $out }
    if ($cov.Unknown.Count -gt 0) { $out.Reason = 'CoverageUnknown'; return $out }
    if ($cov.NotCovered.Count -gt 0) { $out.State = 'Partial'; return $out }
    if (-not $EnvironmentsComplete) { $out.Reason = 'EnvironmentsIncomplete'; return $out }
    $out.State = 'Satisfied'
    return $out
}
