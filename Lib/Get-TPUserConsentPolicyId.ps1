#Requires -Version 7.0
#
# Get-TPUserConsentPolicyId.ps1
# Dependencies: none
#
# Purpose: The one reading of authorizationPolicy's
#          defaultUserRolePermissions.permissionGrantPoliciesAssigned: which
#          permission grant policies govern user consent (AAD-6.2). The
#          identity governance collector uses it to decide whether custom
#          policy definitions are needed, and the AAD-6.2 evaluator to judge
#          them, so both read the list the same way.
#
#          Learn documents the entry format as
#          "managePermissionGrantsForSelf.{id}" with a lowercase m, while its
#          own Get authorizationPolicy example returns a capital M, so the
#          prefix is matched in any case. The same array can hold
#          "managePermissionGrantsForOwnedResource.*" entries, which are not
#          user-consent policies and are left out.
#
# Consumes: nothing (pure function over the collected list).
# Sets:     nothing.
# Graph:    none.

function Get-TPUserConsentPolicyId {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        # The permissionGrantPoliciesAssigned entries as collected.
        [Parameter(Position = 0)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Assigned,

        # Only ids without the "microsoft-" prefix, which Learn reserves for
        # Microsoft's built-in policies.
        [switch] $CustomOnly
    )
    Set-StrictMode -Version Latest
    $prefix = 'managePermissionGrantsForSelf.'
    $ids = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in @($Assigned)) {
        $text = [string]$entry
        if (-not $text.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $id = $text.Substring($prefix.Length)
        if (-not $id) { continue }
        if ($CustomOnly -and $id.StartsWith('microsoft-', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $ids.Add($id)
    }
    return , [string[]]$ids.ToArray()
}
