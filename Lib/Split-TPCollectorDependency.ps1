#Requires -Version 7.6
#
# Split-TPCollectorDependency.ps1
# TenantPosture
# Purpose: The raw-data keys a control depends on, from its CollectorDependency
#          value. One definition (CLAUDE.md, principle 10): a control may depend
#          on several collectors ('AAD-CAPolicies,AAD-AuthPolicies'), and a
#          caller that looked the whole string up as one key found nothing and
#          reported the dependency absent.
#
# Sets:     nothing (pure function)
# Consumes: a CollectorDependency string from Config/controls.json
# Cmdlets:  none
#

function Split-TPCollectorDependency {
    <#
    .SYNOPSIS
        The raw-data keys in a CollectorDependency value: split on commas,
        trimmed, empty entries dropped, in the order written.
    .EXAMPLE
        Split-TPCollectorDependency 'AAD-CAPolicies, AAD-AuthPolicies'
        # AAD-CAPolicies
        # AAD-AuthPolicies
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Position = 0)] [AllowNull()] [AllowEmptyString()] [string] $Dependency)
    if ([string]::IsNullOrWhiteSpace($Dependency)) { return [string[]]@() }
    return [string[]]@($Dependency -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Get-TPDependencyCoverageFamily {
    <#
    .SYNOPSIS
        The coverage family that records a raw-data key's collection. Most
        collectors register the key itself; these three register another name.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory, Position = 0)] [string] $Key)
    switch ($Key) {
        'AAD-DirectoryRoles' { return 'AAD-Roles' }
        'AAD-PIMSchedules'   { return 'AAD-PIM' }
        'Defender-Policies'  { return 'Defender' }
        default              { return $Key }
    }
}
