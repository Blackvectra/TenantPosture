#Requires -Version 7.0
#
# Get-TPDlpEvidence.ps1
#
# Purpose: Keep three DLP questions apart, and claim only what the collected policies
#          and rules prove:
#            COVERAGE    which workloads an ENFORCING policy (Mode = Enable) is scoped to
#            DETECTION   which enabled rules in an enforcing policy match sensitive
#                        information types
#            ENFORCEMENT whether those rules block, or only notify / audit (BlockAccess;
#                        $null when the collector did not read it); for an endpoint
#                        rule, the strongest EndpointDlpRestrictions action
#                        (Get-TPEndpointDlpAction), since BlockAccess is not its action
#          A policy in test mode (TestWithNotifications / TestWithoutNotifications) or
#          turned off detects nothing that is enforced, so its workloads and its
#          sensitive information types do not count; they are reported as test mode.
#
# Data consumed: Purview (DLPPolicies, DLPRules).  Graph scopes / cmdlets: none.

function Get-TPDlpRuleStates {
    <#
    .SYNOPSIS
        Joins each DLP rule to its parent policy and classifies it Enforcing (enabled
        rule in a policy whose Mode is Enable), TestMode (enabled rule in a policy whose
        Mode is TestWithNotifications, TestWithoutNotifications, Disable or
        PendingDeletion), Unknown (parent not found, or its Mode empty or not
        recognized, or a rule in an enforcing policy whose own Disabled flag was not
        read) or Disabled, with the rule's sensitive information types and
        whether it blocks.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies, [AllowNull()] [AllowEmptyCollection()] [object[]] $Rules)
    $mode = @{}
    foreach ($p in @($Policies | Where-Object { $null -ne $_ })) {
        $n = [string](Get-TPObjectField -Item $p -Key 'Name' -Default '')
        if ($n) { $mode[$n] = [string](Get-TPObjectField -Item $p -Key 'Mode' -Default '') }
    }
    foreach ($r in @($Rules | Where-Object { $null -ne $_ })) {
        $parent = [string](Get-TPObjectField -Item $r -Key 'ParentPolicyName' -Default '')
        $pm = if ($parent -and $mode.ContainsKey($parent)) { $mode[$parent] } else { '' }
        $disabled = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'Disabled' -Default $null)
        # Only Enable enforces; only Microsoft's documented non-enforcing Mode values are test mode / off.
        # An empty, absent or unrecognized Mode (or a parent not found) says nothing: Unknown. A rule
        # whose Disabled was not read may or may not run inside an enforcing policy: Unknown too.
        $state = if ($disabled -eq $true) { 'Disabled' }
                 elseif ($pm -eq 'Enable' -and $null -eq $disabled) { 'Unknown' }
                 elseif ($pm -eq 'Enable') { 'Enforcing' }
                 elseif ($pm -in @('TestWithNotifications', 'TestWithoutNotifications', 'Disable', 'PendingDeletion')) { 'TestMode' }
                 else { 'Unknown' }
        $blocks = Get-TPObjectField -Item $r -Key 'BlockAccess' -Default $null
        # The collector stores $null for "not returned" and a list (empty when nothing was set) for
        # "read"; an older results file has no field. Read the raw value: Get-TPObjectField returns
        # an empty list as $null, which would turn "no endpoint restriction returned" into "not read".
        $edr = $null
        if (Test-TPFieldPresent -Item $r -Key 'EndpointDlpRestrictions') {
            $rawEdr = if ($r -is [System.Collections.IDictionary]) { , $r['EndpointDlpRestrictions'] } else { , $r.PSObject.Properties['EndpointDlpRestrictions'].Value }
            if ($null -ne $rawEdr) { $edr = @(@($rawEdr) | Where-Object { $null -ne $_ }) }
        }
        [pscustomobject]@{
            Rule = [string](Get-TPObjectField -Item $r -Key 'Name' -Default ''); Policy = $parent; PolicyMode = $pm; State = $state
            SITs = @(@(Get-TPObjectField -Item $r -Key 'SensitiveInfoTypes' -Default @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
            # BlockAccess is the Exchange / SharePoint / OneDrive / Teams block action. An endpoint
            # rule's actions are in EndpointDlpRestrictions instead (EndpointAction; $null when the
            # collector did not read them, as in a results file from before the field existed).
            Blocks = ConvertTo-TPTriStateBool $blocks
            EndpointAction = Get-TPEndpointDlpAction -Restrictions $edr
        }
    }
}

function ConvertTo-TPEndpointDlpRestrictions {
    <#
    .SYNOPSIS
        Reads a DLP rule's EndpointDlpRestrictions into a list of [ordered]@{ Setting; Value } entries.
        Microsoft documents the parameter as an array of hashtables, each with Setting (Print,
        CopyPaste, RemovableMedia, ...) and Value (Audit, Block, Ignore or Warn; an app name for
        UnallowedApps). The shape Get-DlpComplianceRule returns is not documented, so an entry is read
        as a dictionary or an object, or from the "@{Setting=...; Value=...}" text a hashtable becomes
        when serialized; a part that cannot be read is kept as ''. Writes one entry per restriction
        (callers wrap the call in @()); a $null input writes nothing: the caller decides whether the
        property was returned at all.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([AllowNull()] $Restrictions)
    foreach ($e in @($Restrictions | Where-Object { $null -ne $_ })) {
        $setting = ''; $value = ''
        if ($e -is [string]) {
            $m = [regex]::Match($e, '(?i)\bSetting\s*=\s*"?([^;"}]*)')
            if ($m.Success) { $setting = $m.Groups[1].Value.Trim() }
            $m = [regex]::Match($e, '(?i)\bValue\s*=\s*"?([^;"}]*)')
            if ($m.Success) { $value = $m.Groups[1].Value.Trim() }
        } else {
            $setting = [string](Get-TPObjectField -Item $e -Key 'Setting' -Default '')
            $value   = [string](Get-TPObjectField -Item $e -Key 'Value'   -Default '')
        }
        [ordered]@{ Setting = $setting; Value = $value }
    }
}

function Get-TPEndpointDlpAction {
    <#
    .SYNOPSIS
        The strongest action an endpoint DLP rule takes, from its collected EndpointDlpRestrictions:
        Block, Warn (the user can override), Audit, None (no restriction returned, or only Ignore),
        Unrecognized (an entry whose Value is not Audit, Block, Ignore or Warn, or was not read, and
        no Block: that entry could be stronger than what was read), or $null when the restrictions
        were not read. UnallowedApps names an app in its Value, not an action, so it is skipped.
        Never inferred from BlockAccess, which is not the endpoint action.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Restrictions)
    if ($null -eq $Restrictions) { return $null }
    $values = @(ConvertTo-TPEndpointDlpRestrictions -Restrictions $Restrictions |
        Where-Object { ([string]$_['Setting']).Trim() -ne 'UnallowedApps' } |
        ForEach-Object { ([string]$_['Value']).Trim() })
    if ($values -contains 'Block') { return 'Block' }
    if (@($values | Where-Object { $_ -notin @('Audit', 'Warn', 'Ignore') }).Count -gt 0) { return 'Unrecognized' }
    if ($values -contains 'Warn') { return 'Warn' }
    if ($values -contains 'Audit') { return 'Audit' }
    'None'
}

function Get-TPDlpSensitiveTypeNames {
    <#
    .SYNOPSIS
        Names of the sensitive information types a DLP rule matches, read from
        ContentContainsSensitiveInformation in either shape Exchange returns: a flat list of type
        entries, or grouped conditions (template rules such as HIPAA nest the types under groups).
        Walks every nested node and takes the name of any entry that carries the fields a sensitive
        information type carries (id, minimum count or confidence); a group's own name is not a type.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()] $Conditions)
    $names = [System.Collections.Generic.List[string]]::new()
    $walk = $null
    $walk = {
        param($Node, [bool] $TopLevel)
        if ($null -eq $Node) { return }
        if ($Node -is [System.Collections.IDictionary] -or ($Node -is [psobject] -and $Node -isnot [string] -and $Node -isnot [System.Collections.IEnumerable] -and @($Node.PSObject.Properties).Count -gt 0)) {
            $get = { param($k) Get-TPObjectField -Item $Node -Key $k -Default $null }
            $n = & $get 'name'; if (-not $n) { $n = & $get 'Name' }
            $hasTypeFields = $false
            foreach ($k in 'id', 'Id', 'mincount', 'Mincount', 'minconfidence', 'Minconfidence', 'confidencelevel', 'Confidencelevel', 'classifiertype', 'Classifiertype') { if ($null -ne (& $get $k)) { $hasTypeFields = $true; break } }
            $hasGroups = ($null -ne (& $get 'groups')) -or ($null -ne (& $get 'Groups')) -or ($null -ne (& $get 'sensitivetypes')) -or ($null -ne (& $get 'SensitiveTypes'))
            if ($n -and ($hasTypeFields -or ($TopLevel -and -not $hasGroups))) { $names.Add([string]$n) }
            $props = if ($Node -is [System.Collections.IDictionary]) { @($Node.Keys | ForEach-Object { $Node[$_] }) } else { @($Node.PSObject.Properties | ForEach-Object { $_.Value }) }
            foreach ($child in $props) { if ($child -is [System.Collections.IEnumerable] -and $child -isnot [string] -or $child -is [System.Collections.IDictionary] -or ($child -is [psobject] -and $child -isnot [string] -and $child -isnot [ValueType])) { & $walk $child $false } }
        } elseif ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [string]) {
            foreach ($child in $Node) { & $walk $child $TopLevel }
        }
    }
    & $walk $Conditions $true
    return @($names | Sort-Object -Unique)
}

function Get-TPDlpLocationScope {
    <#
    .SYNOPSIS
        Per workload, what a DLP policy is scoped to: Include (names, 'All' when the whole workload)
        and Exclude. $null Include means the location fields were not returned (an older result).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] $Policy)
    $map = [ordered]@{}
    $fields = [ordered]@{ Exchange = 'ExchangeLocation'; SharePoint = 'SharePointLocation'; OneDriveForBusiness = 'OneDriveLocation'; Teams = 'TeamsLocation' }
    $asNames = { param($v) @(@($v) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { $n = Get-TPObjectField -Item $_ -Key 'Name' -Default $null; if ($n) { [string]$n } else { [string]$_ } }) }
    foreach ($w in $fields.Keys) {
        $inc = Get-TPObjectField -Item $Policy -Key $fields[$w] -Default $null
        $exc = Get-TPObjectField -Item $Policy -Key ($fields[$w] + 'Exception') -Default $null
        $map[$w] = [ordered]@{ Include = $(if ($null -eq $inc) { $null } else { & $asNames $inc }); Exclude = @(& $asNames $exc) }
    }
    return $map
}
