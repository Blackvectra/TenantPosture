#Requires -Version 7.0
#
# Get-TPLabelPolicyPublishing.ps1
#
# Purpose: The one rule PVW-1.4, PVW-4.3 and PPL-3.1 share for "sensitivity
#          labels are published": a label policy counts only when it publishes
#          at least one label. A policy object alone is not publishing
#          (Microsoft Learn, "Create and publish sensitivity labels": a label
#          policy makes the labels it includes available to the users and
#          groups it is published to).
#
# Data consumed: Purview.LabelPolicies[].Labels (Get-LabelPolicy's Labels as
#                returned; $null when the policy did not return the field).
# Graph scopes / cmdlets: none.

function Get-TPLabelPolicyPublishing {
    <#
    .SYNOPSIS
        Splits sensitivity label policies into Publishing (lists one label or
        more), Empty (returned its label list, and it is empty) and Unread (did
        not return its label list: not read, never "publishes nothing").
        Returns @{ Publishing; Empty; Unread }.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies)
    $all = @($Policies | Where-Object { $null -ne $_ })
    # -1 when the list was not returned; Get-TPObjectField returns an empty
    # list as $null, so presence and value are read directly.
    $count = { param($p)
        if ((Test-TPFieldPresent -Item $p -Key 'Labels') -and $null -ne $p.Labels) {
            @(@($p.Labels) | Where-Object { $null -ne $_ -and "$_" -ne '' }).Count
        } else { -1 } }
    @{
        Publishing = @($all | Where-Object { (& $count $_) -gt 0 })
        Empty      = @($all | Where-Object { (& $count $_) -eq 0 })
        Unread     = @($all | Where-Object { (& $count $_) -lt 0 })
    }
}
