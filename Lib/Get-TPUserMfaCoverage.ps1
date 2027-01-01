#Requires -Version 7.6
#
# Get-TPUserMfaCoverage.ps1
#
# Purpose: Judge, per member account, whether MFA is enforced on its Microsoft 365
#          sign-ins: by a counting Conditional Access policy that reaches it, by
#          per-user MFA, or by Security Defaults. The AI readiness review's
#          MfaEnforced condition (issue #461) reads the closed outcomes this
#          produces; it creates no finding and moves no score.
#
# Outcomes: Status Meets / DoesNotMeet / NotAssessed, with a reason code from
#           Get-TPAiReadinessReasonCatalog when not Meets, and Basis:
#             ConditionalAccess      a counting policy (Get-TPCAMfaCountingPolicy)
#                                    includes the account and does not exclude it
#             PerUserMfa             per-user MFA is enabled or enforced (Microsoft
#                                    no longer recommends it, but it is enforced)
#             SecurityDefaultsRole   Security Defaults is on and the account holds
#                                    one of the roles it always asks MFA of
#             SecurityDefaultsNotRole Security Defaults is on, no such role: MFA is
#                                    asked only when Microsoft judges it necessary
#             NeedsPerUserRead       the per-user state is needed and not supplied
#                                    (the collector reads it and resolves again)
#             None                   nothing enforces MFA, or it is unknown
#
# Who a policy reaches: Conditional Access applies to built-in roles only, at the
# tenant scope, and only while the assignment is active (Microsoft Learn,
# "Conditional Access: Users, groups, agents, and workload identities"). So a
# role selection counts an ACTIVE assignment at directoryScopeId '/' only, held
# directly or through a group whose transitive members were read; an
# administrative-unit-scoped, custom or PIM-eligible assignment does not. Group
# membership is transitive; a group whose members were not read in full is
# unknown, never "not a member". A member account is outside every guest type
# unless its sign-in name carries #EXT# (an invited B2B collaboration member).
#
# Data consumed: none directly (callers pass AAD-CAPolicies, AAD-Users,
#                AAD-DirectoryRoles, AAD-AuthPolicies and AAD-CAGroupMembers data).
# Graph scopes / cmdlets: none (parsing only).

function Get-TPSecurityDefaultsMfaRoleIds {
    <#
    .SYNOPSIS
        The role template ids whose holders Security Defaults asks for MFA at
        every sign-in (Microsoft Learn, "Security defaults in Microsoft Entra
        ID", "Require administrators to do multifactor authentication").
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @(
        '62e90394-69f5-4237-9190-012177145e10' # Global Administrator
        'e8611ab8-c189-46e8-94e1-60213ab1f814' # Privileged Role Administrator
        '194ae4cb-b126-40b2-bd5b-6091b380977d' # Security Administrator
        '29232cdf-9323-42fd-ade2-1d097af3e4de' # Exchange Administrator
        'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' # SharePoint Administrator
        'fe930be7-5e62-47db-91af-98c3a49a38b1' # User Administrator
        '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' # Application Administrator
        '158c047a-c907-4556-b7ef-446551a6b5f7' # Cloud Application Administrator
        'c4e39bd9-1100-46d3-8c65-fb160da0071f' # Authentication Administrator
        '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' # Privileged Authentication Administrator
        '729827e3-9c14-49f7-bb1b-9608f156bbb8' # Helpdesk Administrator
        'b0f54661-2d74-4c50-afa3-1ec803f12efe' # Billing Administrator
        'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' # Conditional Access Administrator
        '966707d0-3269-4727-9be2-8c3a10f19b9d' # Password Administrator
        '0526716b-113d-4c15-b2c8-68e3c22b9f80' # Authentication Policy Administrator
        '45d8d3c5-c802-45c6-b32a-1d70b5e1e86e' # Identity Governance Administrator
    )
}

function Get-TPUserMfaGroupIds {
    <#
    .SYNOPSIS
        The group ids whose transitive members the coverage needs: the include
        and exclude groups of every counting or undetermined policy, and every
        group holding an active tenant-scope assignment of a role those policies
        name or Security Defaults asks MFA of. Ids that are not GUIDs are dropped.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()] [object[]] $Policies, [AllowNull()] [object[]] $RoleAssignments)
    $ids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $roles = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-TPSecurityDefaultsMfaRoleIds), [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($c in @(Get-TPCAMfaCountingPolicy -Policies $Policies)) {
        foreach ($path in 'Conditions.Users.IncludeGroups', 'Conditions.Users.ExcludeGroups') {
            foreach ($g in @(Get-TPNestedProperty -Object $c.Policy -Path $path -Default @() | Where-Object { $_ })) { [void]$ids.Add([string]$g) }
        }
        foreach ($r in @(Get-TPCAIncludedRoles -Policy $c.Policy) + @(Get-TPCAExcludedRoles -Policy $c.Policy)) { if ($r) { [void]$roles.Add([string]$r) } }
    }
    foreach ($a in @($RoleAssignments | Where-Object { $null -ne $_ })) {
        if ([string](Get-TPObjectField -Item $a -Key 'DirectoryScopeId' -Default '/') -ne '/') { continue }
        if ([string](Get-TPObjectField -Item $a -Key 'PrincipalType' -Default '') -ne '#microsoft.graph.group') { continue }
        if ($roles.Contains([string](Get-TPObjectField -Item $a -Key 'RoleDefinitionId' -Default ''))) { [void]$ids.Add([string](Get-TPObjectField -Item $a -Key 'PrincipalId' -Default '')) }
    }
    $g = [guid]::Empty
    return @($ids | Where-Object { [guid]::TryParse($_, [ref]$g) } | Sort-Object)
}

function Get-TPUserGroupMembership {
    # 'Yes' / 'No' / 'Unknown' for one account in one group, from the
    # AAD-CAGroupMembers map (group id -> @{ Status; MemberIds }).
    [CmdletBinding()]
    [OutputType([string])]
    param([string] $UserId, [string] $GroupId, [AllowNull()] $GroupMembers)
    $rec = $null
    if ($null -ne $GroupMembers -and $GroupId) {
        foreach ($k in @($GroupMembers.Keys)) { if ([string]$k -eq $GroupId) { $rec = $GroupMembers[$k]; break } }
    }
    if ($null -eq $rec -or [string](Get-TPObjectField -Item $rec -Key 'Status' -Default '') -ne 'Collected') { return 'Unknown' }
    $members = @(Get-TPObjectField -Item $rec -Key 'MemberIds' -Default @() | ForEach-Object { [string]$_ })
    if ($members -contains $UserId) { return 'Yes' }
    return 'No'
}

function Get-TPUserActiveRoles {
    <#
    .SYNOPSIS
        Per role template id, whether the account holds it through an active
        assignment at the tenant scope: @{ <roleId> = 'Yes' | 'Unknown' }. A
        role absent from the table is not held. Call it only when the role
        assignments were read; the caller treats every role as unknown otherwise.
    #>
    [CmdletBinding()]
    param([string] $UserId, [AllowNull()] [object[]] $RoleAssignments, [AllowNull()] $GroupMembers)
    $held = @{}
    foreach ($a in @($RoleAssignments | Where-Object { $null -ne $_ })) {
        if ([string](Get-TPObjectField -Item $a -Key 'DirectoryScopeId' -Default '/') -ne '/') { continue }
        $role = [string](Get-TPObjectField -Item $a -Key 'RoleDefinitionId' -Default '')
        $prin = [string](Get-TPObjectField -Item $a -Key 'PrincipalId' -Default '')
        $type = [string](Get-TPObjectField -Item $a -Key 'PrincipalType' -Default '')
        $v = 'No'
        if ($type -eq '#microsoft.graph.user' -and $prin -eq $UserId) { $v = 'Yes' }
        elseif ($type -eq '#microsoft.graph.group') { $v = Get-TPUserGroupMembership -UserId $UserId -GroupId $prin -GroupMembers $GroupMembers }
        if ($v -eq 'Yes') { $held[$role] = 'Yes' }
        elseif ($v -eq 'Unknown' -and $held[$role] -ne 'Yes') { $held[$role] = 'Unknown' }
    }
    return $held
}

function Get-TPUserCAPolicyScope {
    <#
    .SYNOPSIS
        Whether one Conditional Access policy's user conditions reach one member
        account: @{ Scope = 'In' | 'Out' | 'Unknown'; Code; Note }. Code is a
        readiness reason code when the scope is Unknown.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] $Policy,
        [Parameter(Mandatory)] $User,
        [AllowNull()] $GroupMembers,
        [AllowNull()] [hashtable] $UserRoles,
        [bool] $RolesRead = $true
    )
    $uid = [string](Get-TPObjectField -Item $User -Key 'Id' -Default '')
    $external = ([string](Get-TPObjectField -Item $User -Key 'UserPrincipalName' -Default '')) -like '*#EXT#*'
    $codes = [System.Collections.Generic.List[string]]::new()
    $test = {
        param([string] $Side)
        $vals = [System.Collections.Generic.List[string]]::new()
        foreach ($id in @(Get-TPNestedProperty -Object $Policy -Path "Conditions.Users.${Side}Users" -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })) {
            if ($id -eq 'All' -and $Side -eq 'Include') { $vals.Add('Yes') }
            elseif ($id -eq $uid) { $vals.Add('Yes') }
            elseif ($id -eq 'GuestsOrExternalUsers') { if ($external) { $vals.Add('Yes') } }
        }
        foreach ($g in @(Get-TPNestedProperty -Object $Policy -Path "Conditions.Users.${Side}Groups" -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })) {
            $v = Get-TPUserGroupMembership -UserId $uid -GroupId $g -GroupMembers $GroupMembers
            $vals.Add($v); if ($v -eq 'Unknown') { $codes.Add('GroupMembershipIncomplete') }
        }
        foreach ($r in @(Get-TPNestedProperty -Object $Policy -Path "Conditions.Users.${Side}Roles" -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })) {
            if (-not $RolesRead) { $vals.Add('Unknown'); $codes.Add('ReadFailed'); continue }
            $v = if ($null -ne $UserRoles -and $UserRoles.ContainsKey($r)) { $UserRoles[$r] } else { 'No' }
            $vals.Add($v); if ($v -eq 'Unknown') { $codes.Add('GroupMembershipIncomplete') }
        }
        if ($external) {
            $gs = Get-TPCAGuestScope -Scope (Get-TPNestedProperty -Object $Policy -Path "Conditions.Users.${Side}GuestsOrExternalUsers" -Default $null)
            if ($null -ne $gs -and @($gs.Types) -contains 'b2bCollaborationMember') {
                if ($gs.AllTenants) { $vals.Add('Yes') } else { $vals.Add('Unknown'); $codes.Add('NotJudgedInThisVersion') }
            }
        }
        if ($vals -contains 'Yes') { return 'Yes' }
        if ($vals -contains 'Unknown') { return 'Unknown' }
        return 'No'
    }
    $inc = & $test 'Include'
    $exc = & $test 'Exclude'
    if ($exc -eq 'Yes' -or $inc -eq 'No') { return @{ Scope = 'Out'; Code = ''; Note = '' } }
    if ($exc -eq 'Unknown' -or $inc -eq 'Unknown') {
        $code = if ($codes -contains 'GroupMembershipIncomplete') { 'GroupMembershipIncomplete' } elseif ($codes.Count -gt 0) { $codes[0] } else { 'ReadFailed' }
        return @{ Scope = 'Unknown'; Code = $code; Note = '' }
    }
    return @{ Scope = 'In'; Code = ''; Note = '' }
}

function Resolve-TPUserMfaCoverage {
    <#
    .SYNOPSIS
        Per member account, whether MFA is enforced on its Microsoft 365
        sign-ins, as closed outcomes (see the file header). -PerUserState maps a
        user id to 'enabled', 'enforced', 'disabled', 'RoleMissing', 'Failed'
        or 'Truncated'; an account that needs it and has none gets Basis
        NeedsPerUserRead.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [object[]] $Policies,
        [bool] $PoliciesRead = $true,
        [AllowNull()] [object[]] $Users,
        [AllowNull()] [object[]] $RoleAssignments,
        [bool] $RolesRead = $true,
        [AllowNull()] [object[]] $RoleEligibility,
        [AllowNull()] $GroupMembers,
        [AllowNull()] $SecurityDefaultsEnabled,
        [AllowNull()] [hashtable] $PerUserState
    )
    $sdRoles = @(Get-TPSecurityDefaultsMfaRoleIds)
    $policySet = @(Get-TPCAMfaCountingPolicy -Policies $Policies)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($u in @($Users | Where-Object { $null -ne $_ })) {
        if ([string](Get-TPObjectField -Item $u -Key 'UserType' -Default 'Member') -ne 'Member') { continue }
        $uid = [string](Get-TPObjectField -Item $u -Key 'Id' -Default '')
        $upn = [string](Get-TPObjectField -Item $u -Key 'UserPrincipalName' -Default '')
        $roles = if ($RolesRead) { Get-TPUserActiveRoles -UserId $uid -RoleAssignments $RoleAssignments -GroupMembers $GroupMembers } else { @{} }
        $rec = [ordered]@{ UserId = $uid; UserPrincipalName = $upn; Status = 'NotAssessed'; Reason = ''; Basis = 'None'; Policies = @(); Note = '' }

        # 1. Conditional Access. An unknown scope blocks a DoesNotMeet, never a
        #    Meets proven another way.
        $caCode = ''; $caNote = ''
        if (-not $PoliciesRead) { $caCode = 'ReadFailed'; $caNote = 'The Conditional Access policies were not read.' }
        else {
            $in = [System.Collections.Generic.List[string]]::new()
            foreach ($c in $policySet) {
                $s = Get-TPUserCAPolicyScope -Policy $c.Policy -User $u -GroupMembers $GroupMembers -UserRoles $roles -RolesRead $RolesRead
                if ($s.Scope -eq 'Out') { continue }
                if ($c.Kind -eq 'Counting' -and $s.Scope -eq 'In') { $in.Add($c.Name); continue }
                if (-not $caCode) {
                    if ($c.Kind -eq 'Undetermined') { $caCode = 'ReadFailed'; $caNote = "Conditional Access policy '$($c.Name)' may cover this account, but $($c.Reason)." }
                    else { $caCode = $s.Code; $caNote = "Whether Conditional Access policy '$($c.Name)' reaches this account is unknown." }
                }
            }
            if ($in.Count -gt 0) {
                $rec.Status = 'Meets'; $rec.Basis = 'ConditionalAccess'; $rec.Policies = @($in)
                $out.Add($rec); continue
            }
        }

        # Roles Security Defaults always asks MFA of.
        $sdRole = 'No'
        if (-not $RolesRead) { $sdRole = 'Unknown' }
        else { foreach ($r in $sdRoles) { if ($roles[$r] -eq 'Yes') { $sdRole = 'Yes'; break } elseif ($roles[$r] -eq 'Unknown') { $sdRole = 'Unknown' } } }

        if ($SecurityDefaultsEnabled -eq $true) {
            if ($sdRole -eq 'Yes') { $rec.Status = 'Meets'; $rec.Basis = 'SecurityDefaultsRole' }
            elseif ($sdRole -eq 'Unknown') { $rec.Reason = $(if ($caCode) { $caCode } else { 'ReadFailed' }); $rec.Note = 'Security Defaults is on, and whether this account holds a role it always asks MFA of was not read in full.' }
            elseif ($caCode) { $rec.Reason = $caCode; $rec.Note = $caNote }
            else { $rec.Status = 'DoesNotMeet'; $rec.Basis = 'SecurityDefaultsNotRole'; $rec.Note = 'Security Defaults is on; it asks this account for MFA only when Microsoft judges it necessary.' }
            $out.Add($rec); continue
        }

        # 2. Per-user MFA, read only for accounts not already proven.
        $pu = if ($null -ne $PerUserState -and $PerUserState.ContainsKey($uid)) { [string]$PerUserState[$uid] } else { '' }
        switch ($pu) {
            { $_ -in 'enabled', 'enforced' } { $rec.Status = 'Meets'; $rec.Basis = 'PerUserMfa'; $rec.Note = 'Per-user MFA requires MFA of this account (Microsoft no longer recommends per-user MFA).' }
            'RoleMissing' { $rec.Reason = 'RoleMissing' }
            'Truncated'   { $rec.Reason = 'ReadTruncated'; $rec.Note = 'The per-user MFA state was not read: the read limit was reached first.' }
            'Failed'      { $rec.Reason = 'PerUserMfaUnread' }
            'disabled' {
                if ($caCode) { $rec.Reason = $caCode; $rec.Note = $caNote }
                elseif ($null -eq $SecurityDefaultsEnabled) { $rec.Reason = 'SecurityDefaultsUnread' }
                else { $rec.Status = 'DoesNotMeet'; $rec.Note = 'No enabled Conditional Access policy requiring MFA reaches this account, per-user MFA is disabled and Security Defaults is off.' }
            }
            default { $rec.Basis = 'NeedsPerUserRead'; $rec.Reason = 'PerUserMfaUnread' }
        }
        if ($rec.Status -ne 'Meets' -and $PoliciesRead) {
            # A PIM-eligible role a counting policy names covers nobody until activated.
            $elig = @($RoleEligibility | Where-Object { $null -ne $_ -and [string](Get-TPObjectField -Item $_ -Key 'PrincipalId' -Default '') -eq $uid } | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'RoleDefinitionId' -Default '') })
            $named = @($policySet | ForEach-Object { Get-TPCAIncludedRoles -Policy $_.Policy })
            if (@($elig | Where-Object { $_ -in $named }).Count -gt 0) { $rec.Note = ("$($rec.Note) The account is eligible for a role a Conditional Access policy requiring MFA includes; the policy reaches it only while the role is active.").Trim() }
        }
        $out.Add($rec)
    }
    return @($out)
}

function Get-TPPerUserMfaState {
    <#
    .SYNOPSIS
        One account's per-user MFA state from Graph (GET beta
        /users/{id}/authentication/requirements, perUserMfaState). State is
        enabled, enforced, disabled, RoleMissing (401 or 403: the read is refused,
        for every account, so the caller stops asking) or Failed. Any other value
        Graph returns is not an answer and is Failed. Note is the sentence to
        record, never the value, a response body or exception text. The one
        definition: the MFA coverage and per-user MFA collectors both call it.
        Permission Policy.Read.All; a delegated caller also needs Global Reader or
        Authentication Policy Administrator (Microsoft Learn, "Get authentication
        method states").
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] [string] $UserId)
    try {
        $resp = Invoke-TPGraphRequest -Method GET -Uri "https://graph.microsoft.com/beta/users/$([uri]::EscapeDataString($UserId))/authentication/requirements" -ErrorAction Stop
        $v = [string](Get-TPObjectField -Item $resp -Key 'perUserMfaState' -Default '')
        if ($v -in 'enabled', 'enforced', 'disabled') { return [ordered]@{ State = $v.ToLowerInvariant(); Note = '' } }
        return [ordered]@{ State = 'Failed'; Note = "An account's per-user MFA state was not read: Graph returned a value other than disabled, enabled or enforced." }
    } catch {
        $code = (Get-TPGraphErrorInfo -ErrorRecord $_).StatusCode
        if ($code -eq 401 -or $code -eq 403) {
            return [ordered]@{ State = 'RoleMissing'; Note = (Get-TPGraphReadFailureNote -ErrorRecord $_ -Permission 'Policy.Read.All' -DelegatedRoles 'Global Reader or Authentication Policy Administrator') }
        }
        return [ordered]@{ State = 'Failed'; Note = "An account's per-user MFA state was not read: $(Format-TPGraphError $_)." }
    }
}
