#Requires -Version 7.0
#
# Get-TPAccountLifecycle.ps1
# Dependencies: Get-TPObjectField, Get-TPNestedProperty, Get-TPRawData,
#   Get-TPChangeImpactRaw and Get-TPChangeImpactSection (Lib/Get-TPChangeImpact.ps1)
#
# Purpose: The account lifecycle view (joiner-mover-leaver, v1, owner's
#   decision 2026-11-21): accounts whose access outlived their need, and access
#   granted directly to a person rather than through a group, named from data
#   the run already read. No new read and no new scope beyond the
#   licenseAssignmentStates field the AAD-Users read selects.
#
#     L1  disabled accounts that still hold a license
#     L2  disabled accounts that still hold a directory role (permanent or
#         eligible); a role held by a group is counted, its members are not
#         resolved
#     L3  disabled accounts whose mailbox forwards mail (any target)
#     L4  enabled member accounts with no sign-in in 35 days (AAD-12.3's read
#         and threshold; guests are out of scope)
#     D1  licenses assigned directly rather than through a group
#     D2  directory roles assigned directly to a user (not through a group,
#         not PIM-eligible)
#
# HONESTY RULES (pinned by TP.AccountLifecycle.Tests.ps1):
#   - Each check is Named / NoneFound / NotEstablished / NotRead. NoneFound is
#     said only after a complete read, and is always worded as covering only
#     what was read. An incomplete, truncated or partly unknown read that
#     found nobody is NotEstablished. A source not read (or a results file
#     from before a field existed) is NotRead with the reason.
#   - Up to 25 accounts per check are kept, with the total. An account is its
#     display name and UPN only (plus a short detail in the internal file);
#     no object id is kept.
#   - It is a VIEW: it creates no finding, changes none, and moves no score.
#
# Inputs:  -RawData (defaults to module state), -AccountCap.
# Consumes raw data keys: AAD-Users, AAD-DirectoryRoles, AAD-Inventory,
#          EXO-Inventory (all read, none required).
# Graph scopes / cmdlets used: none. No network.

# The checks in display order: id, group, title and why. One definition, read
# by the view, the client security review and the results-file reader.
function Get-TPAccountLifecycleCatalog {
    [CmdletBinding()]
    param()
    return @(
        [ordered]@{ Id = 'L1'; Group = 'Leaver'; Title = 'Disabled accounts that still hold a license'
            Why = 'A license on an account nobody uses is paid for every month, and keeps the mailbox and files the license provides attached to an account that should be closed out.' }
        [ordered]@{ Id = 'L2'; Group = 'Leaver'; Title = 'Disabled accounts that still hold an admin role'
            Why = 'A role left on a disabled account comes back with it the moment the account is re-enabled, by mistake or by an attacker who can re-enable it.' }
        [ordered]@{ Id = 'L3'; Group = 'Leaver'; Title = 'Disabled accounts whose mailbox still forwards mail'
            Why = 'Mail sent to a person who has left keeps flowing to wherever their mailbox forwards it, which may be outside the organization.' }
        [ordered]@{ Id = 'L4'; Group = 'Leaver'; Title = "Enabled member accounts with no sign-in in $(Get-TPInactiveAccountDays) days"
            Why = 'An account nobody signs in to is often a departure that was not processed; while enabled it can still be signed in to with its password.' }
        [ordered]@{ Id = 'D1'; Group = 'DirectAccess'; Title = 'Licenses assigned directly rather than through a group'
            Why = 'A license assigned directly is not removed when the person leaves the group that should grant it, so it is easy to miss when they change role or leave.' }
        [ordered]@{ Id = 'D2'; Group = 'DirectAccess'; Title = 'Admin roles assigned directly to a user and always active'
            Why = 'A role assigned straight to a person and always active is standing admin access: it is not time-limited (PIM-eligible) and not managed through a group.' }
    )
}

function Get-TPAccountLifecycleStatusNames {
    [CmdletBinding()]
    param()
    return [ordered]@{
        Named          = 'Accounts named'
        NoneFound      = 'None found in what was read'
        NotEstablished = 'Not established'
        NotRead        = 'Not read'
    }
}

function Get-TPAccountLifecycleGroupNames {
    [CmdletBinding()]
    param()
    return [ordered]@{
        Leaver       = 'Leavers: access that outlived its need'
        DirectAccess = 'Direct access: granted to a person rather than through a group'
    }
}

# One check. Accounts are ordered records (DisplayName, UserPrincipalName,
# Detail); Complete says whether the read behind them was whole.
function New-TPAccountLifecycleCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Id,
        [AllowNull()] [object[]] $Accounts = @(),
        [bool] $Read = $true,
        [bool] $Complete = $true,
        [AllowEmptyString()] [string] $Note = '',
        [int] $AccountCap = 25
    )
    $def = @(Get-TPAccountLifecycleCatalog | Where-Object { $_.Id -eq $Id })[0]
    $rows = @($Accounts | Where-Object { $null -ne $_ } | Sort-Object { [string]$_.UserPrincipalName }, { [string]$_.DisplayName })
    $status = if (-not $Read) { 'NotRead' }
              elseif ($rows.Count -gt 0) { 'Named' }
              elseif ($Complete) { 'NoneFound' }
              else { 'NotEstablished' }
    $shown = @($rows | Select-Object -First $AccountCap)
    return [ordered]@{
        Id       = $Id
        Group    = $def.Group
        Title    = $def.Title
        Why      = $def.Why
        Status   = $status
        Complete = [bool]($Read -and $Complete)
        Count    = $rows.Count
        Shown    = $shown.Count
        Accounts = $shown
        Note     = $Note
    }
}

function New-TPAccountLifecycleAccount {
    [CmdletBinding()]
    param([AllowEmptyString()] [string] $DisplayName = '', [AllowEmptyString()] [string] $UserPrincipalName = '', [AllowEmptyString()] [string] $Detail = '')
    return [ordered]@{ DisplayName = $DisplayName; UserPrincipalName = $UserPrincipalName; Detail = $Detail }
}

function Get-TPAccountLifecycle {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] [object] $RawData,
        [ValidateRange(1, 500)] [int] $AccountCap = 25
    )
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    if (-not $PSBoundParameters.ContainsKey('RawData')) { $RawData = try { Get-TPRawData } catch { $null } }
    $acct = ${function:New-TPAccountLifecycleAccount}
    $check = { param([string] $Id, [object[]] $Accounts = @(), [bool] $Read = $true, [bool] $Complete = $true, [string] $Note = '')
        New-TPAccountLifecycleCheck -Id $Id -Accounts $Accounts -Read $Read -Complete $Complete -Note $Note -AccountCap $AccountCap }
    $list = { param($Obj, [string] $Key) @(Get-TPObjectField -Item $Obj -Key $Key -Default @() | Where-Object { $null -ne $_ }) }

    # ── The member list: who is disabled ──────────────────────────────────────
    $users = Get-TPChangeImpactRaw -RawData $RawData -Key 'AAD-Users'
    $usersStatus = Get-TPChangeImpactSection -Entry $users -Section 'Users'
    $usersRead = ($usersStatus -in @('Collected', 'Truncated'))
    $usersWhole = ($usersStatus -eq 'Collected')
    $usersData = Get-TPObjectField -Item $users -Key 'Data' -Default $null
    $allUsers = @(& $list $usersData 'Users')
    $usersNotRead = if ($usersStatus -eq 'NotRead') { 'The member account list was not read in this run.' } else { 'The member account list read did not complete in this run.' }
    $truncNote = 'The member account list stopped at its page cap, so the list may not be whole.'
    $disabled = [System.Collections.Generic.List[object]]::new()
    $disabledById = @{}
    $disabledByUpn = @{}
    foreach ($u in $allUsers) {
        # AccountEnabled is a JSON boolean; compared, never cast, so an absent
        # or unreadable value is not taken as disabled.
        if ((Get-TPObjectField -Item $u -Key 'AccountEnabled' -Default $null) -ne $false) { continue }
        $rec = [ordered]@{
            Id   = ([string](Get-TPObjectField -Item $u -Key 'Id' -Default '')).ToLowerInvariant()
            Upn  = [string](Get-TPObjectField -Item $u -Key 'UserPrincipalName' -Default '')
            Name = [string](Get-TPObjectField -Item $u -Key 'DisplayName' -Default '')
            User = $u
        }
        $disabled.Add($rec)
        if ($rec.Id) { $disabledById[$rec.Id] = $rec }
        if ($rec.Upn) { $disabledByUpn[$rec.Upn.ToLowerInvariant()] = $rec }
    }

    # SKU id -> part number, for a readable detail (SKU ids are not personal data).
    $skuNames = @{}
    $inv = Get-TPChangeImpactRaw -RawData $RawData -Key 'AAD-Inventory'
    foreach ($s in @(Get-TPNestedProperty -Object $inv -Path 'Data.SubscribedSkus' -Default @() | Where-Object { $null -ne $_ })) {
        $sid = ([string](Get-TPObjectField -Item $s -Key 'SkuId' -Default '')).ToLowerInvariant()
        $part = [string](Get-TPObjectField -Item $s -Key 'SkuPartNumber' -Default '')
        if ($sid -and $part) { $skuNames[$sid] = $part }
    }
    $skuText = { param([object[]] $Ids)
        @($Ids | Where-Object { $_ } | ForEach-Object { $k = ([string]$_).ToLowerInvariant(); if ($skuNames.ContainsKey($k)) { $skuNames[$k] } else { [string]$_ } } | Sort-Object -Unique) -join ', ' }

    $checks = [System.Collections.Generic.List[object]]::new()

    # ── L1 disabled accounts that still hold a license ────────────────────────
    if (-not $usersRead) {
        $checks.Add((& $check 'L1' @() $false $false $usersNotRead))
    } else {
        $rows = [System.Collections.Generic.List[object]]::new()
        $unknown = 0
        foreach ($rec in $disabled) {
            $u = $rec.User
            $skus = Get-TPObjectField -Item $u -Key 'AssignedSkuIds' -Default $null
            if ($null -ne $skus) {
                $ids = @(@($skus) | Where-Object { $_ } | ForEach-Object { [string]$_ })
                if ($ids.Count -gt 0) { $rows.Add((& $acct $rec.Name $rec.Upn "Holds $($ids.Count) license(s): $(& $skuText $ids).")) }
                continue
            }
            # A results file from before AssignedSkuIds: the count alone.
            $count = 0
            if ([int]::TryParse([string](Get-TPObjectField -Item $u -Key 'LicenseCount' -Default ''), [ref]$count)) {
                if ($count -gt 0) { $rows.Add((& $acct $rec.Name $rec.Upn "Holds $count license(s).")) }
                continue
            }
            $unknown++
        }
        $notes = [System.Collections.Generic.List[string]]::new()
        if (-not $usersWhole) { $notes.Add($truncNote) }
        if ($unknown -gt 0) { $notes.Add("$unknown disabled account(s) carried no license data, so whether they hold a license is not known; they are not listed.") }
        $notes.Add('Member accounts only. A shared mailbox''s account is disabled by design; one listed here may need its license (for a large mailbox or an archive).')
        $checks.Add((& $check 'L1' $rows.ToArray() $true ($usersWhole -and $unknown -eq 0) ($notes -join ' ')))
    }

    # ── Directory roles (L2 and D2) ───────────────────────────────────────────
    $roles = Get-TPChangeImpactRaw -RawData $RawData -Key 'AAD-DirectoryRoles'
    $permStatus = Get-TPChangeImpactSection -Entry $roles -Section 'RoleAssignments'
    $eligStatus = Get-TPChangeImpactSection -Entry $roles -Section 'RoleEligibilitySchedules'
    $rolesData = Get-TPObjectField -Item $roles -Key 'Data' -Default $null
    $permanent = if ($permStatus -eq 'Collected') { @(& $list $rolesData 'RoleAssignments') } else { @() }
    $eligible = if ($eligStatus -eq 'Collected') { @(& $list $rolesData 'RoleEligibilitySchedules') } else { @() }
    $isGroup = { param($a) ([string](Get-TPObjectField -Item $a -Key 'PrincipalType' -Default '')) -match '(?i)group' }
    $isUser = { param($a) ([string](Get-TPObjectField -Item $a -Key 'PrincipalType' -Default '')) -match '(?i)\.user\z|\Auser\z' }

    # ── L2 disabled accounts that still hold an admin role ────────────────────
    if (-not $usersRead) {
        $checks.Add((& $check 'L2' @() $false $false $usersNotRead))
    } elseif ($permStatus -ne 'Collected' -and $eligStatus -ne 'Collected') {
        $checks.Add((& $check 'L2' @() $false $false 'Directory role assignments were not read in this run.'))
    } else {
        $held = [ordered]@{}
        $groupHeld = 0
        $pool = @(@($permanent | ForEach-Object { [pscustomobject]@{ A = $_; Src = 'permanent' } }) + @($eligible | ForEach-Object { [pscustomobject]@{ A = $_; Src = 'eligible' } }))
        foreach ($pair in $pool) {
            $a = $pair.A; $src = $pair.Src
            if (& $isGroup $a) { $groupHeld++; continue }
            $pid0 = ([string](Get-TPObjectField -Item $a -Key 'PrincipalId' -Default '')).ToLowerInvariant()
            if (-not $pid0 -or -not $disabledById.ContainsKey($pid0)) { continue }
            if (-not $held.Contains($pid0)) { $held[$pid0] = [System.Collections.Generic.List[string]]::new() }
            $entry = "$([string](Get-TPObjectField -Item $a -Key 'RoleDefinitionName' -Default 'a directory role')) ($src)"
            if (-not $held[$pid0].Contains($entry)) { $held[$pid0].Add($entry) }
        }
        $rows = foreach ($k in $held.Keys) { $rec = $disabledById[$k]; & $acct $rec.Name $rec.Upn "Holds: $($held[$k] -join ', ')." }
        $complete = $usersWhole -and $permStatus -eq 'Collected' -and $eligStatus -eq 'Collected' -and $groupHeld -eq 0
        $notes = [System.Collections.Generic.List[string]]::new()
        if (-not $usersWhole) { $notes.Add($truncNote) }
        if ($permStatus -ne 'Collected') { $notes.Add('Permanent role assignments were not read, so the list may not be whole.') }
        if ($eligStatus -ne 'Collected') { $notes.Add('PIM-eligible role assignments were not read, so the list may not be whole.') }
        if ($groupHeld -gt 0) { $notes.Add("$groupHeld role assignment(s) are held by a group; group members are not resolved, so a disabled account holding a role through a group is not listed.") }
        $checks.Add((& $check 'L2' @($rows) $true $complete ($notes -join ' ')))
    }

    # ── L3 disabled accounts whose mailbox forwards mail ──────────────────────
    $exo = Get-TPChangeImpactRaw -RawData $RawData -Key 'EXO-Inventory'
    $fwdStatus = Get-TPChangeImpactSection -Entry $exo -Section 'ForwardingMailboxes'
    if (-not $usersRead) {
        $checks.Add((& $check 'L3' @() $false $false $usersNotRead))
    } elseif ($fwdStatus -ne 'Collected') {
        $why = if ($fwdStatus -eq 'NotRead') { 'Exchange Online was not read in this run.' } else { 'The Exchange Online forwarding read did not complete in this run.' }
        $checks.Add((& $check 'L3' @() $false $false $why))
    } else {
        $byUpn = [ordered]@{}
        $otherTypes = 0
        foreach ($m in @(& $list (Get-TPObjectField -Item $exo -Key 'Data' -Default $null) 'ForwardingMailboxes')) {
            $upn = ([string](Get-TPObjectField -Item $m -Key 'UPN' -Default '')).ToLowerInvariant()
            if (-not $upn -or -not $disabledByUpn.ContainsKey($upn)) { continue }
            $type = [string](Get-TPObjectField -Item $m -Key 'MailboxType' -Default '')
            if ($type -and $type -ne 'UserMailbox') { $otherTypes++; continue }
            $class = [string](Get-TPObjectField -Item $m -Key 'Classification' -Default '')
            if (-not $class) { $class = if ((Get-TPObjectField -Item $m -Key 'IsExternal' -Default $null) -eq $true) { 'External' } else { 'not classified' } }
            $classText = switch ($class) { 'External' { 'outside the organization' } 'Internal' { 'inside the organization' } default { 'to a target not classified as inside or outside' } }
            $copy = if ((Get-TPObjectField -Item $m -Key 'DeliverToMailboxAndForward' -Default $null) -eq $true) { 'keeps a copy' } else { 'keeps no copy' }
            if (-not $byUpn.Contains($upn)) { $byUpn[$upn] = [System.Collections.Generic.List[string]]::new() }
            $byUpn[$upn].Add("Forwards $classText ($([string](Get-TPObjectField -Item $m -Key 'ForwardingMechanism' -Default 'forwarding')); $copy)")
        }
        $rows = foreach ($k in $byUpn.Keys) { $rec = $disabledByUpn[$k]; & $acct $rec.Name $rec.Upn (($byUpn[$k] -join '; ') + '.') }
        $notes = [System.Collections.Generic.List[string]]::new()
        if (-not $usersWhole) { $notes.Add($truncNote) }
        if ($otherTypes -gt 0) { $notes.Add("$otherTypes forwarding shared, room or equipment mailbox(es) with a disabled account are not listed: their accounts are disabled by design.") }
        $notes.Add('Mailbox forwarding only; inbox rules that forward are not part of this check.')
        $checks.Add((& $check 'L3' @($rows) $true $usersWhole ($notes -join ' ')))
    }

    # ── L4 enabled members with no sign-in in 35 days (AAD-12.3's read) ──────
    $staleStatus = Get-TPChangeImpactSection -Entry $inv -Section 'StaleMembers'
    $l4Scope = 'Member accounts only: guest accounts are out of scope here (AAD-12.2 judges them). Emergency-access (break-glass) accounts sign in rarely by design, so one listed here is reviewed rather than disabled.'
    if ($staleStatus -eq 'NotRead') {
        $checks.Add((& $check 'L4' @() $false $false "The account inventory was not read in this run. $l4Scope"))
    } elseif ($staleStatus -ne 'Collected') {
        $checks.Add((& $check 'L4' @() $false $false "The inactive-account read did not complete in this run. $l4Scope"))
    } elseif ((Get-TPNestedProperty -Object $inv -Path 'Data.SignInActivityLicensed' -Default $null) -eq $false) {
        $checks.Add((& $check 'L4' @() $false $false "Last sign-in (Graph signInActivity) requires Microsoft Entra ID P1 or P2, which this tenant does not hold, so no account can be judged inactive. $l4Scope"))
    } else {
        $invData = Get-TPObjectField -Item $inv -Key 'Data' -Default $null
        $threshold = [string](Get-TPObjectField -Item $invData -Key 'StaleMembersThresholdDays' -Default '')
        $limit = Get-TPInactiveAccountDays
        $current = ($threshold -eq [string]$limit)
        $undetermined = 0
        [void][int]::TryParse([string](Get-TPObjectField -Item $invData -Key 'StaleMembersUndetermined' -Default '0'), [ref]$undetermined)
        $rows = foreach ($s in @(& $list $invData 'StaleMembers')) {
            $lic = if ((Get-TPObjectField -Item $s -Key 'HasLicense' -Default $null) -eq $true) { 'Licensed' } else { 'Unlicensed or not known' }
            $basis = if ($current) { Get-TPStaleMemberEvidence -Row $s } else { [string](Get-TPObjectField -Item $s -Key 'LastSignInBasis' -Default '') }
            & $acct ([string](Get-TPObjectField -Item $s -Key 'DisplayName' -Default '')) ([string](Get-TPObjectField -Item $s -Key 'UPN' -Default '')) ("$lic. " + $(if ($basis) { $basis.Substring(0, 1).ToUpperInvariant() + $basis.Substring(1) + '.' } else { '' })).Trim()
        }
        $notes = [System.Collections.Generic.List[string]]::new()
        if (-not $current) { $notes.Add("This results file predates the $limit-day read and recorded only accounts idle for 90 days or more, so accounts inactive for $($limit + 1) to 90 days may be missing.") }
        if ($undetermined -gt 0) { $notes.Add("$undetermined account(s) have no sign-in and no readable creation date, so whether they are inactive is not known; they are not listed.") }
        $notes.Add("An account counts when its last sign-in, or its last successful sign-in, is more than $limit days old, or it never signed in and was created more than $limit days ago (DISA Microsoft Entra ID STIG V-270204, the rule AAD-12.3 applies). Each account also states its last successful sign-in.")
        $notes.Add($l4Scope)
        $checks.Add((& $check 'L4' @($rows) $true ($current -and $undetermined -eq 0) ($notes -join ' ')))
    }

    # ── D1 licenses assigned directly ─────────────────────────────────────────
    if (-not $usersRead) {
        $checks.Add((& $check 'D1' @() $false $false $usersNotRead))
    } elseif ((Get-TPObjectField -Item $usersData -Key 'LicenseAssignmentSourcesRead' -Default $null) -ne $true) {
        $checks.Add((& $check 'D1' @() $false $false 'This results file predates the read of how each license was assigned (licenseAssignmentStates), so direct and group-based assignment cannot be told apart. Run the assessment again.'))
    } else {
        $rows = [System.Collections.Generic.List[object]]::new()
        $unknown = 0
        foreach ($u in $allUsers) {
            $src = Get-TPObjectField -Item $u -Key 'LicenseAssignmentSources' -Default $null
            if ($null -eq $src) { $unknown++; continue }
            $direct = @(@(Get-TPObjectField -Item $src -Key 'Direct' -Default @()) | Where-Object { $_ })
            if ($direct.Count -eq 0) { continue }
            $viaGroup = @(@(Get-TPObjectField -Item $src -Key 'Group' -Default @()) | Where-Object { $_ })
            $also = if ($viaGroup.Count) { " Also through a group: $(& $skuText $viaGroup)." } else { '' }
            $state = if ((Get-TPObjectField -Item $u -Key 'AccountEnabled' -Default $null) -eq $false) { ' Account disabled.' } else { '' }
            $rows.Add((& $acct ([string](Get-TPObjectField -Item $u -Key 'DisplayName' -Default '')) ([string](Get-TPObjectField -Item $u -Key 'UserPrincipalName' -Default '')) "Assigned directly: $(& $skuText $direct).$also$state"))
        }
        $notes = [System.Collections.Generic.List[string]]::new()
        if (-not $usersWhole) { $notes.Add($truncNote) }
        if ($unknown -gt 0) { $notes.Add("$unknown account(s) carried no assignment data, so how their licenses were assigned is not known; they are not listed.") }
        $notes.Add('Member accounts only. A license assigned both directly and through a group is listed, because removing the person from the group leaves the direct one.')
        $checks.Add((& $check 'D1' $rows.ToArray() $true ($usersWhole -and $unknown -eq 0) ($notes -join ' ')))
    }

    # ── D2 admin roles assigned directly to a user ────────────────────────────
    if ($permStatus -ne 'Collected') {
        $why = if ($permStatus -eq 'NotRead') { 'Directory role assignments were not read in this run.' } else { 'The directory role assignment read did not complete in this run.' }
        $checks.Add((& $check 'D2' @() $false $false $why))
    } else {
        $byUser = [ordered]@{}
        foreach ($a in $permanent) {
            if (-not (& $isUser $a)) { continue }
            $pid0 = ([string](Get-TPObjectField -Item $a -Key 'PrincipalId' -Default '')).ToLowerInvariant()
            if (-not $pid0) { continue }
            if (-not $byUser.Contains($pid0)) {
                $byUser[$pid0] = [ordered]@{
                    Name  = [string](Get-TPObjectField -Item $a -Key 'PrincipalDisplayName' -Default '')
                    Upn   = [string](Get-TPObjectField -Item $a -Key 'PrincipalUPN' -Default '')
                    Roles = [System.Collections.Generic.List[string]]::new()
                }
            }
            $role = [string](Get-TPObjectField -Item $a -Key 'RoleDefinitionName' -Default 'a directory role')
            if (-not $byUser[$pid0].Roles.Contains($role)) { $byUser[$pid0].Roles.Add($role) }
        }
        $rows = foreach ($k in $byUser.Keys) {
            $p = $byUser[$k]
            $state = if ($disabledById.ContainsKey($k)) { ' Account disabled.' } else { '' }
            & $acct $p.Name $p.Upn "Holds: $($p.Roles -join ', ').$state"
        }
        $note = 'Active assignments to a user only: a role assigned to a group and a PIM-eligible role are left out. An eligible role activated at the moment of the read appears as an active assignment.'
        $checks.Add((& $check 'D2' @($rows) $true $true $note))
    }

    $statusNames = Get-TPAccountLifecycleStatusNames
    $counts = [ordered]@{}
    foreach ($k in $statusNames.Keys) { $counts[$k] = @($checks | Where-Object { $_.Status -eq $k }).Count }
    return [ordered]@{
        Available   = $true
        Note        = ''
        AccountCap  = $AccountCap
        StatusNames = $statusNames
        GroupNames  = (Get-TPAccountLifecycleGroupNames)
        Counts      = $counts
        Checks      = @($checks.ToArray())
        Statement   = 'This view lists accounts whose access outlived its need, and access granted directly to a person rather than through a group, from the data this run read. It changes no finding and no score. An account is named only from what was read: "none found" covers only what was read, and a check marked not established or not read is not a list of everyone affected. Confirm each account with its owner before disabling it or removing access.'
    }
}

# The account lifecycle view as a client document may carry it: per check only
# the id (from the catalog), the status (a closed set), the count, the number
# shown, the note, and each account's display name and UPN. Title and why come
# from the catalog, never from the input. No object id, no detail, no other
# field. Used by the client security review and by Read-TPRunRecord, so a
# results file is trimmed the same way as a live view.
function ConvertTo-TPAccountLifecycleClientView {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [object] $View)
    if ($null -eq $View -or (Get-TPObjectField -Item $View -Key 'Available' -Default $false) -ne $true) {
        return [ordered]@{ Available = $false; Checks = @() }
    }
    $statusNames = Get-TPAccountLifecycleStatusNames
    $catalog = @(Get-TPAccountLifecycleCatalog)
    $inputChecks = @(Get-TPObjectField -Item $View -Key 'Checks' -Default @() | Where-Object { $null -ne $_ })
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($def in $catalog) {
        $src = @($inputChecks | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'Id' -Default '') -ceq $def.Id })[0]
        if ($null -eq $src) { continue }
        $status = [string](Get-TPObjectField -Item $src -Key 'Status' -Default '')
        if (-not $statusNames.Contains($status)) { $status = 'NotRead' }
        $count = 0; [void][int]::TryParse([string](Get-TPObjectField -Item $src -Key 'Count' -Default '0'), [ref]$count)
        $accounts = @(@(Get-TPObjectField -Item $src -Key 'Accounts' -Default @()) | Where-Object { $null -ne $_ } | Select-Object -First 25 | ForEach-Object {
                [ordered]@{
                    DisplayName       = [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '')
                    UserPrincipalName = [string](Get-TPObjectField -Item $_ -Key 'UserPrincipalName' -Default '')
                }
            })
        if ($status -ne 'Named') { $accounts = @() }
        $out.Add([ordered]@{
            Id          = $def.Id
            Group       = $def.Group
            Title       = $def.Title
            Why         = $def.Why
            Status      = $status
            StatusLabel = $statusNames[$status]
            Count       = [math]::Max($count, $accounts.Count)
            Shown       = $accounts.Count
            Note        = [string](Get-TPObjectField -Item $src -Key 'Note' -Default '')
            Accounts    = $accounts
        })
    }
    return [ordered]@{ Available = ($out.Count -gt 0); Checks = @($out.ToArray()) }
}
