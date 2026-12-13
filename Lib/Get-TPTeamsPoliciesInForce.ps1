#Requires -Version 7.0
#
# Get-TPTeamsPoliciesInForce.ps1
# Which Teams policies actually govern users, and one verdict over all of them.
#
# Consumes: raw data key 'Teams' (Invoke-TPCollectTeams): Data.<Type> (the Global
#   policy), Data.PolicyInstances.<Type> (every instance), Data.PolicyAssignments
#   (direct-assignment counts per policy name from Get-CsOnlineUser, group-assignment
#   counts from Get-CsGroupPolicyAssignment) and Data.SectionStatus.
# Sets: nothing. Cmdlets / scopes: none (pure functions over collected data).
#
# Why: a Teams user is governed by a direct assignment first, then by the
# highest-ranked group assignment of that policy type, and only otherwise by
# Global (Microsoft Learn, "Assign policies to users and groups", precedence
# rules). Judging Global alone passed tenants whose users sit on a custom policy
# that does the opposite. A control therefore judges every policy in force:
#   - Global is always in force (every user without another assignment, and every
#     user created later).
#   - Another instance is in force when a user or a group is assigned it. Unassigned
#     instances (the built-in presets every tenant has) govern nobody and are not judged.
#     A group assignment counts as in force whatever its Rank: membership is not
#     read, so a member who also holds a higher-ranked assignment cannot be told
#     apart, and counting it can only name a policy, never hide one. It reaches the
#     group's direct members only (members of nested groups are not covered).
#   - When the assignments were not read, any instance may apply: the verdict passes
#     only when EVERY instance passes, and is not assessed when one falls short.
#   - When the other instances were not read (a results file from before they were),
#     Global alone never passes (honesty principle 2): a failing Global is still the Gap.
#

# One definition of the five policy types the TMS controls judge: the raw-data
# section, the Get-Cs* cmdlet, the Get-CsOnlineUser property and the group-assignment
# PolicyType (New-CsGroupPolicyAssignment supports all five), and the noun used in text.
function Get-TPTeamsPolicyTypeMap {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    return [ordered]@{
        ExternalAccessPolicy = @{ Cmdlet = 'Get-CsExternalAccessPolicy';        UserProperty = 'ExternalAccessPolicy';        GroupPolicyType = 'ExternalAccessPolicy';        Noun = 'external access policy' }
        MeetingPolicy        = @{ Cmdlet = 'Get-CsTeamsMeetingPolicy';          UserProperty = 'TeamsMeetingPolicy';          GroupPolicyType = 'TeamsMeetingPolicy';          Noun = 'meeting policy' }
        BroadcastPolicy      = @{ Cmdlet = 'Get-CsTeamsMeetingBroadcastPolicy'; UserProperty = 'TeamsMeetingBroadcastPolicy'; GroupPolicyType = 'TeamsMeetingBroadcastPolicy'; Noun = 'live events policy' }
        EventsPolicy         = @{ Cmdlet = 'Get-CsTeamsEventsPolicy';           UserProperty = 'TeamsEventsPolicy';           GroupPolicyType = 'TeamsEventsPolicy';           Noun = 'events policy' }
        MessagingPolicy      = @{ Cmdlet = 'Get-CsTeamsMessagingPolicy';        UserProperty = 'TeamsMessagingPolicy';        GroupPolicyType = 'TeamsMessagingPolicy';        Noun = 'messaging policy' }
    }
}

# A policy's name as an assignment carries it. Instances are named 'Global' or
# 'Tag:<name>'; Get-CsOnlineUser reports a policy as a string or as a
# UserPolicyDefinition object with a Name, with or without the 'Tag:' prefix.
# Returns '' for no assignment (the user falls back to a group or Global).
function ConvertTo-TPTeamsPolicyName {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Value)
    if ($null -eq $Value) { return '' }
    $s = if ($Value -is [string]) { $Value } else { [string](Get-TPObjectField -Item $Value -Key 'Name' -Default '') }
    $s = $s.Trim()
    if ($s -match '^(?i)tag:') { $s = $s.Substring(4).Trim() }
    return $s
}

# The policies of one type and whether each is in force. Returns:
#   Collected       - the Global policy was collected (nothing can be judged without it)
#   InstancesRead   - every instance was read (Data.PolicyInstances.<Type>)
#   AssignmentsRead - direct and group assignments of this type were both read
#   UnreadReason    - why the assignments (or the instances) were not read
#   Policies        - one entry per policy: Name, Global, Settings, InForce
#                     ($true / $false / $null = unknown), Scope (plain text)
function Get-TPTeamsPoliciesInForce {
    [CmdletBinding()]
    param([AllowNull()] $Teams, [Parameter(Mandatory)] [ValidateSet('ExternalAccessPolicy','MeetingPolicy','BroadcastPolicy','EventsPolicy','MessagingPolicy')] [string] $PolicyType)
    $out = [ordered]@{ Collected = $false; InstancesRead = $false; AssignmentsRead = $false; UnreadReason = ''; Policies = @() }
    $global = $null
    if ($Teams -and (Get-TPObjectField -Item $Teams -Key 'Success' -Default $false) -and (Test-TPSectionCollected $Teams $PolicyType)) {
        $global = Get-TPNestedProperty -Object $Teams -Path "Data.$PolicyType" -Default $null
    }
    if ($null -eq $global) { return $out }
    $out.Collected = $true
    $globalEntry = [ordered]@{ Name = 'Global'; Global = $true; Settings = $global; InForce = $true; Scope = 'org-wide default: every user without another assignment' }

    $data = Get-TPObjectField -Item $Teams -Key 'Data' -Default $null
    $instances = Get-TPNestedProperty -Object $data -Path "PolicyInstances.$PolicyType" -Default $null
    if ($null -eq $instances) {
        $out.UnreadReason = 'the other policies of this type were not read (a results file from before they were collected)'
        $out.Policies = @($globalEntry)
        return $out
    }
    $out.InstancesRead = $true

    # Assignments: direct counts (Get-CsOnlineUser) and group counts
    # (Get-CsGroupPolicyAssignment), each with its own section status. A type whose
    # user property was returned by no user is $null: unread, never "no assignments".
    $direct = $null; $groups = $null
    $reasons = @()
    if ((Get-TPNestedProperty -Object $data -Path 'SectionStatus.UserPolicyAssignments' -Default '') -eq 'Collected') {
        $direct = Get-TPNestedProperty -Object $data -Path "PolicyAssignments.Direct.$PolicyType" -Default $null
        if ($null -eq $direct) { $reasons += 'Get-CsOnlineUser did not return this policy property for any user' }
    } else { $reasons += 'direct (per-user) assignments were not read' }
    if ((Get-TPNestedProperty -Object $data -Path 'SectionStatus.GroupPolicyAssignments' -Default '') -eq 'Collected') {
        $groups = Get-TPNestedProperty -Object $data -Path "PolicyAssignments.Groups.$PolicyType" -Default $null
        if ($null -eq $groups) { $reasons += 'group assignments of this type were not recorded' }
    } else { $reasons += 'group assignments were not read' }
    $out.AssignmentsRead = ($null -ne $direct -and $null -ne $groups)
    if (-not $out.AssignmentsRead) { $out.UnreadReason = ($reasons -join '; ') }

    $list = [System.Collections.Generic.List[object]]::new()
    $list.Add($globalEntry)
    foreach ($inst in @($instances)) {
        if ($null -eq $inst) { continue }
        $name = ConvertTo-TPTeamsPolicyName (Get-TPObjectField -Item $inst -Key 'Identity' -Default $null)
        if (-not $name -or $name -eq 'Global') { continue }
        $settings = Get-TPObjectField -Item $inst -Key 'Settings' -Default $null
        $entry = [ordered]@{ Name = $name; Global = $false; Settings = $settings; InForce = $null; Scope = 'assignment not read' }
        # An assignment found by either read puts the policy in force even when the
        # other read failed; only both reads completing can show it assigned to nobody.
        $u = if ($null -ne $direct) { [int](Get-TPObjectField -Item $direct -Key $name -Default 0) } else { $null }
        $g = if ($null -ne $groups) { [int](Get-TPObjectField -Item $groups -Key $name -Default 0) } else { $null }
        $parts = @()
        if ($u -gt 0) { $parts += "assigned directly to $u user(s)" }
        # A group assignment reaches the group's direct members only, never members of
        # nested groups (New-CsGroupPolicyAssignment, Notes); the scope says so.
        if ($g -gt 0) { $parts += "assigned to $g group(s), direct members only" }
        if ($parts) {
            $entry.InForce = $true
            if (-not $out.AssignmentsRead) { $parts += $(if ($null -eq $direct) { 'direct assignments not read' } else { 'group assignments not read' }) }
            $entry.Scope = $parts -join '; '
        } elseif ($out.AssignmentsRead) {
            $entry.InForce = $false
            $entry.Scope = 'assigned to no user or group'
        }
        $list.Add($entry)
    }
    $out.Policies = @($list)
    return $out
}

# One verdict over every policy in force. $Judge is called once per policy as
# & $Judge <settings> <Context> <policy entry> (the entry's Name and Global say which
# policy it is; a judge that does not need them declares two parameters) and
# returns a hashtable:
#   State    - Satisfied | Partial | Gap | Unread (the setting was not returned, or
#              its effect is not documented)
#   Value    - the setting as read, e.g. 'AllowCloudRecording = True'
#   Detail   - (optional) what that value means, for the finding text
#   Severity - (optional) overrides the severity of a Gap or Partial
# Returns State (Satisfied | Partial | Gap | NotApplicable), Reason (for
# NotApplicable), Judged (every policy with its judgment), Worst (the policy the
# finding leads with), Noun, and the Get-TPTeamsPoliciesInForce result as InForce.
function Resolve-TPTeamsPolicyVerdict {
    [CmdletBinding()]
    param(
        [AllowNull()] $Teams,
        [Parameter(Mandatory)] [ValidateSet('ExternalAccessPolicy','MeetingPolicy','BroadcastPolicy','EventsPolicy','MessagingPolicy')] [string] $PolicyType,
        [Parameter(Mandatory)] [scriptblock] $Judge,
        [AllowNull()] $Context = $null
    )
    $noun = (Get-TPTeamsPolicyTypeMap)[$PolicyType].Noun
    $pif  = Get-TPTeamsPoliciesInForce -Teams $Teams -PolicyType $PolicyType
    $res  = [ordered]@{ State = 'NotApplicable'; Reason = ''; Judged = @(); Worst = $null; Noun = $noun; InForce = $pif }
    if (-not $pif.Collected) {
        $res.Reason = "The Teams $noun (Global) was not collected; not assessed."
        return $res
    }
    $judged = foreach ($p in @($pif.Policies)) {
        $j = & $Judge $p.Settings $Context $p
        $state = [string](Get-TPObjectField -Item $j -Key 'State' -Default 'Unread')
        if ($state -notin @('Satisfied','Partial','Gap','Unread')) { $state = 'Unread' }
        [ordered]@{
            Name = $p.Name; Global = $p.Global; InForce = $p.InForce; Scope = $p.Scope; State = $state
            Value = [string](Get-TPObjectField -Item $j -Key 'Value' -Default '')
            Detail = [string](Get-TPObjectField -Item $j -Key 'Detail' -Default '')
            Severity = [string](Get-TPObjectField -Item $j -Key 'Severity' -Default '')
        }
    }
    $judged = @($judged)
    $res.Judged = $judged
    $rank   = Get-TPStateSeverityRank
    $inForce = @($judged | Where-Object { $_.InForce -eq $true })
    $maybe   = @($judged | Where-Object { $null -eq $_.InForce })
    $short   = @($inForce | Where-Object { $_.State -in @('Gap','Partial') })
    $unread  = @($inForce | Where-Object { $_.State -eq 'Unread' })
    $label   = { param($j) "$($j.Name) ($($j.Scope))" }
    if ($short.Count -gt 0) {
        # A shortfall among the policies read is reported even beside one not read.
        $res.Worst = @($short | Sort-Object -Property @{ Expression = { $rank[$_.State] }; Descending = $true } -Stable)[0]
        $res.State = $res.Worst.State
        return $res
    }
    if ($unread.Count -gt 0) {
        $res.Reason = "Not assessed: the setting was not returned, or its effect is not documented, for the $noun in force: $((@($unread | ForEach-Object { "$(& $label $_): $($_.Value)" })) -join '; ')."
        return $res
    }
    if (-not $pif.InstancesRead) {
        $res.Reason = "Not assessed: the Global $noun passes ($($judged[0].Value)), but $($pif.UnreadReason), and a user assigned another $noun is governed by that policy instead. Global alone is never a pass."
        return $res
    }
    $maybeNotPass = @($maybe | Where-Object { $_.State -ne 'Satisfied' })
    if ($maybeNotPass.Count -gt 0) {
        $res.Reason = "Not assessed: every $noun in force that could be identified passes, but $($pif.UnreadReason), so these policies may govern users and do not pass: $((@($maybeNotPass | ForEach-Object { "$($_.Name): $($_.Value)" })) -join '; ')."
        return $res
    }
    $res.Worst = $judged[0]
    $res.State = 'Satisfied'
    return $res
}

# Adds the one finding for a control judged by Resolve-TPTeamsPolicyVerdict.
# Detail leads with the worst policy's meaning, then names every policy that
# falls short and whom it governs; a pass names every policy judged.
function Add-TPTeamsPolicyFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ControlId,
        [Parameter(Mandatory)] $Control,
        [AllowNull()] $Citations,
        [Parameter(Mandatory)] $Verdict,
        [string] $RequiredValue = '',
        [string] $Remediation = ''
    )
    $noun = $Verdict.Noun
    $rem  = if ($Remediation) { $Remediation } else { [string](Get-TPObjectField -Item $Control -Key 'Remediation' -Default '') }
    $judged = @($Verdict.Judged)
    $label = { param($j) "$($j.Name) ($($j.Scope))" }
    switch ($Verdict.State) {
        'NotApplicable' {
            Add-TPFinding -ControlId $ControlId -State 'NotApplicable' -Category $Control.Category -Title $Control.Title -FrameworkIds $Citations -Detail $Verdict.Reason
        }
        'Satisfied' {
            $counted = @($judged | Where-Object { $_.InForce -ne $false })
            $skipped = @($judged | Where-Object { $_.InForce -eq $false })
            $lead = if ($Verdict.Worst.Detail) { "$($Verdict.Worst.Detail) " } else { '' }
            $how  = if ($Verdict.InForce.AssignmentsRead) { "Every $noun in force passes" } else { "Assignments were not read ($($Verdict.InForce.UnreadReason)), so every $noun that exists was judged, and each passes" }
            $skip = if ($skipped.Count -gt 0) { " $($skipped.Count) other $noun(s) are assigned to no user or group and govern nobody: $((@($skipped | ForEach-Object { $_.Name })) -join ', ')." } else { '' }
            Add-TPFinding -ControlId $ControlId -State 'Satisfied' -Category $Control.Category -Title $Control.Title -Severity 'Informational' -FrameworkIds $Citations `
                -Detail "$lead$($how): $((@($counted | ForEach-Object { & $label $_ })) -join '; ').$skip" `
                -CurrentValue ((@($counted | ForEach-Object { "$($_.Name): $($_.Value)" })) -join '; ')
        }
        default {
            $w = $Verdict.Worst
            $short  = @($judged | Where-Object { $_.InForce -eq $true -and $_.State -in @('Gap','Partial') })
            $unread = @($judged | Where-Object { $_.InForce -eq $true -and $_.State -eq 'Unread' })
            $maybe  = @($judged | Where-Object { $null -eq $_.InForce -and $_.State -ne 'Satisfied' })
            $sev = if ($w.Severity) { $w.Severity } elseif ($Verdict.State -eq 'Partial') { 'Medium' } else { [string]$Control.Severity }
            $d = "$($w.Detail) Falls short in the $noun in force: $((@($short | ForEach-Object { "$(& $label $_): $($_.Value)" })) -join '; ')."
            if ($unread.Count -gt 0) { $d += " Not read: $((@($unread | ForEach-Object { "$($_.Name): $($_.Value)" })) -join '; ')." }
            if ($maybe.Count -gt 0) { $d += " Assignments were not read ($($Verdict.InForce.UnreadReason)); these may also govern users and do not pass: $((@($maybe | ForEach-Object { "$($_.Name): $($_.Value)" })) -join '; ')." }
            elseif (-not $Verdict.InForce.InstancesRead) { $d += " The other $($noun)s were not read." }
            $names = @($short | ForEach-Object { $_.Name }) + @($maybe | ForEach-Object { $_.Name })
            $remText = if ($rem) { "$rem Policies to change: $($names -join ', ')." } else { '' }
            # One literal -State per call, so the automation audit (Get-TPControlAutomationAudit,
            # which reads a delegate's literal states) sees that this helper emits both.
            $f = @{ ControlId = $ControlId; Category = $Control.Category; Title = $Control.Title; Severity = $sev; FrameworkIds = $Citations
                    Detail = $d; CurrentValue = ((@($short | ForEach-Object { "$($_.Name): $($_.Value)" })) -join '; '); RequiredValue = $RequiredValue; Remediation = $remText }
            if ($Verdict.State -eq 'Partial') { Add-TPFinding -State 'Partial' @f } else { Add-TPFinding -State 'Gap' @f }
        }
    }
}
