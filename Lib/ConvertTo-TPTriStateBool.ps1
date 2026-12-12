#Requires -Version 7.0
#
# ConvertTo-TPTriStateBool.ps1
#
# Purpose: Reads a boolean from API or replayed data as one of three answers:
#          $true, $false, or $null (not read). The one definition every
#          collector uses instead of a [bool] cast.
#
# Inputs:  -Value  any value: a real [bool] (Graph JSON, a live Exchange
#                  object), the STRING 'True'/'False' (Graph directory setting
#                  values, Exchange objects deserialized over remoting, results
#                  JSON written by an older version), or $null / absent.
# Outputs: $true or $false when the value says so, otherwise $null. Never throws.
#
# Consumes: nothing. Sets: nothing. Scopes/cmdlets: none (pure function).
#
# Why: [bool]'False' is $true and [bool]$null is $false, so a cast turns a
# string 'False' into "enabled" and an unread field into "disabled" (honesty
# principles 2 and 6). Replaces ConvertTo-TPDlBool (distribution-list collector)
# and ConvertTo-TPDirectorySettingBool (directory-settings collector), which were
# two definitions of the same rule that disagreed on letter case and whitespace.

function ConvertTo-TPTriStateBool {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false, Position = 0)]
        [AllowNull()]
        [object] $Value
    )
    if ($null -eq $Value) { return $null }
    # -is looks through a PSObject wrapper, so a wrapped bool lands here too.
    if ($Value -is [bool]) { return [bool]$Value }
    # Anything else is read by its text. 0/1 and 'yes'/'no' are not booleans the
    # APIs send, and reading them would guess at what the field means.
    $s = ([string]$Value).Trim()
    if ($s -ieq 'True') { return $true }
    if ($s -ieq 'False') { return $false }
    return $null
}
