#Requires -Version 7.6
#
# Get-TPApplyPolicyName.ps1
# Purpose: the one definition of the display-name prefixes owned by the Apply
#          scripts' Conditional Access policies: new policies are named TP-*,
#          and policies created before the rename carry the legacy NRG-* prefix.
#          An existing policy under either prefix counts as already present.
#
# DATA KEYS : none (pure helpers).
# CMDLETS   : none. Graph scopes: none.
#
# Loaded by the psm1 (Lib/) and dot-sourced by Apply-TPBaseline.ps1, which does
# not import the module.

# Name a new Apply-created policy: Get-TPApplyPolicyName -BaseName 'Require-MFA-All-Users'
function Get-TPApplyPolicyName {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $BaseName)
    return "TP-$BaseName"
}

# True when DisplayName carries the current TP- prefix or the legacy NRG- prefix
# (case-insensitive, as Entra ID display names compare). Null or empty is $false.
function Test-TPApplyOwnedPolicyName {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [AllowEmptyString()] [string] $DisplayName)
    if ([string]::IsNullOrEmpty($DisplayName)) { return $false }
    foreach ($prefix in @('TP-', 'NRG-')) {   # current, then legacy
        if ($DisplayName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
