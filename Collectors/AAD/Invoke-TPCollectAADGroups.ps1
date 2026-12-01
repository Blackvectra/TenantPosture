#Requires -Version 7.0
#
# Invoke-TPCollectAADGroups.ps1
# Dependencies: Get-TPGraphPagesBounded, Get-TPObjectField, ConvertTo-TPTriStateBool,
#               Set-TPRawData, Register-TPException, Register-TPCoverage
#
# Purpose:  Lists the tenant's Entra ID groups for the group hygiene view
#           (naming convention, likely duplicates). No control reads it.
# Sets:     AAD-Groups (Data.Groups, Data.GroupCount, Data.MembersRequested,
#           Data.MembersEndpoint,
#           Data.MembersNotReachedByBudget, Data.Caps, Data.SectionStatus
#           Groups / Members, Data.SectionErrors). A view-only key
#           (Get-TPCollectorCatalog ViewOnly): its completeness never makes
#           the maturity label provisional.
# Consumes: nothing
# Scopes:   Group.Read.All, Directory.Read.All (both already in the tool's
#           scope list; no re-consent). GET only.
#
# Reads:
#   GET /v1.0/groups?$select=<the ten fields the view uses>&$top=999, to the
#       last page or the page cap (SectionStatus.Groups 'Truncated').
#   GET /beta/groups/{id}/members?$select=id&$top=999, per group, only with
#       -ReadMembers (the entry point passes it with -GroupHygiene or
#       -AllFiles, because it is one request or more per group). Direct members
#       of any object type. beta because v1.0 does not return service
#       principals as members (Microsoft Graph known issue, "GET
#       /groups/{id}/members doesn't return service principals in v1.0"; the
#       beta endpoint is the documented workaround), so a v1.0 set could look
#       complete while missing members. Per-group page cap and a whole-run
#       budget of groups and requests: every request sent is charged, including
#       those of a read that failed part-way.
#
# What is kept per group: the selected fields, and for membership only the
# member count and a SHA-256 of the sorted member object ids (so two groups
# with the same members can be found) with MembersRead:
#   Complete      every page was read; MemberCount and MemberSetHash are exact
#   Truncated     the per-group page cap stopped the read; MemberCount is a
#                 lower bound and there is no hash
#   NotRead       the run's group or page budget was spent before this group
#   Failed        the read threw (recorded as an exception)
#   NotRequested  -ReadMembers was not given
# No member id, name or UPN is stored. Unread membership is unknown, never
# "same" or "different": the view matches only Complete reads.
#
# Graph references:
#   https://learn.microsoft.com/graph/api/group-list
#   https://learn.microsoft.com/graph/api/group-list-members
#   https://learn.microsoft.com/graph/known-issues (service principals and
#     v1.0 /members)

function Invoke-TPCollectAADGroups {
    [CmdletBinding()]
    param(
        # Read each group's members (one request or more per group).
        [switch] $ReadMembers,

        [ValidateRange(1, 1000)] [int] $MaxGroupPages = 100,
        [ValidateRange(0, 100000)] [int] $MaxMemberGroups = 1000,
        [ValidateRange(1, 100)] [int] $MaxMemberPagesPerGroup = 5,
        [ValidateRange(1, 1000000)] [int] $MaxTotalMemberPages = 3000,

        [AllowNull()] [scriptblock] $Progress
    )

    $say = { param([string] $m) if ($null -ne $Progress) { try { & $Progress $m } catch { Write-Verbose "Progress callback failed: $($_.Exception.Message)" } } }

    $result = @{
        CollectorId = 'AAD-Groups'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success     = $false
        Data        = [ordered]@{
            Groups           = @()
            GroupCount       = 0
            MembersRequested = [bool]$ReadMembers
            # Where membership was read: 'beta' lists service principals.
            # Absent in an older results file (read from v1.0): the view then
            # treats no member set as complete.
            MembersEndpoint  = $(if ($ReadMembers) { 'beta' } else { '' })
            MembersNotReachedByBudget = 0
            Caps            = [ordered]@{
                GroupPages          = $MaxGroupPages
                MemberGroups        = $MaxMemberGroups
                MemberPagesPerGroup = $MaxMemberPagesPerGroup
                TotalMemberPages    = $MaxTotalMemberPages
            }
            SectionStatus    = [ordered]@{
                Groups  = 'NotRun'
                Members = 'NotRun'
            }
            SectionErrors    = [ordered]@{}
        }
    }

    $groups = [System.Collections.Generic.List[object]]::new()

    # ── The group list ────────────────────────────────────────────────────────
    try {
        & $say 'listing groups'
        $uri = 'https://graph.microsoft.com/v1.0/groups?$select=id,displayName,mailNickname,groupTypes,securityEnabled,mailEnabled,createdDateTime,membershipRule,onPremisesSyncEnabled,isAssignableToRole&$top=999'
        $read = Get-TPGraphPagesBounded -Uri $uri -MaxPages $MaxGroupPages
        foreach ($g in @($read.Items)) {
            # groupTypes is a collection; an omitted or null one is kept as $null
            # (not read), never as an empty list, so the type is not guessed.
            # Read by index: Get-TPObjectField returns an empty array as $null,
            # and an empty groupTypes is the common, meaningful answer.
            $types = $null
            if ($g -is [System.Collections.IDictionary]) { if ($g.Contains('groupTypes')) { $types = $g['groupTypes'] } }
            elseif ($null -ne $g -and $null -ne $g.PSObject.Properties['groupTypes']) { $types = $g.PSObject.Properties['groupTypes'].Value }
            $typeList = $null
            if ($null -ne $types) { $typeList = [string[]]@(@($types) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ }) }
            $groups.Add([ordered]@{
                Id                    = [string](Get-TPObjectField -Item $g -Key 'id' -Default '')
                DisplayName           = [string](Get-TPObjectField -Item $g -Key 'displayName' -Default '')
                MailNickname          = [string](Get-TPObjectField -Item $g -Key 'mailNickname' -Default '')
                GroupTypes            = $typeList
                # Tri-state: an omitted or non-boolean value is unknown.
                SecurityEnabled       = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $g -Key 'securityEnabled' -Default $null))
                MailEnabled           = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $g -Key 'mailEnabled' -Default $null))
                CreatedDateTime       = [string](Get-TPObjectField -Item $g -Key 'createdDateTime' -Default '')
                MembershipRule        = [string](Get-TPObjectField -Item $g -Key 'membershipRule' -Default '')
                # Graph: null when the group was never synced from on-premises.
                OnPremisesSyncEnabled = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $g -Key 'onPremisesSyncEnabled' -Default $null))
                IsAssignableToRole    = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $g -Key 'isAssignableToRole' -Default $null))
                MembersRead           = 'NotRequested'
                MemberCount           = $null
                MemberSetHash         = ''
            })
        }
        if ($read.Complete) {
            $result.Data.SectionStatus.Groups = 'Collected'
        } else {
            $result.Data.SectionStatus.Groups = 'Truncated'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-Groups' -Message "Group list stopped at the $MaxGroupPages-page cap; the list is incomplete."
            }
        }
    } catch {
        $result.Data.SectionStatus.Groups = 'Failed'
        $result.Data.SectionErrors.Groups = $_.Exception.Message
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-Groups-List' -Message $_.Exception.Message
        }
    }

    # ── Members, per group (only with -ReadMembers) ───────────────────────────
    if ($ReadMembers -and $result.Data.SectionStatus.Groups -ne 'Failed') {
        $budget = $MaxTotalMemberPages
        $attempted = 0
        $capped = 0
        $failed = 0
        $truncated = 0
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            foreach ($rec in $groups) {
                $gid = [guid]::Empty
                if (-not [guid]::TryParse([string]$rec.Id, [ref]$gid)) {
                    # An id that is not a GUID is never put into a URL.
                    $rec.MembersRead = 'Failed'; $failed++
                    continue
                }
                if ($attempted -ge $MaxMemberGroups -or $budget -le 0) {
                    $rec.MembersRead = 'NotRead'; $capped++
                    continue
                }
                $attempted++
                if (($attempted % 25) -eq 0) { & $say "members of group $attempted of $($groups.Count)" }
                $pages = [math]::Min($MaxMemberPagesPerGroup, $budget)
                $sent = 0
                try {
                    # beta, not v1.0: v1.0 /members leaves service principals
                    # out (Microsoft Graph known issue; beta is Microsoft's
                    # documented workaround), so a v1.0 member set is never
                    # known to be complete.
                    $mUri = 'https://graph.microsoft.com/beta/groups/' + $gid.ToString('D') + '/members?$select=id&$top=999'
                    $m = Get-TPGraphPagesBounded -Uri $mUri -MaxPages $pages -RequestCount ([ref]$sent)
                    $ids = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
                    foreach ($o in @($m.Items)) {
                        $oid = ([string](Get-TPObjectField -Item $o -Key 'id' -Default '')).ToLowerInvariant()
                        if ($oid) { $null = $ids.Add($oid) }
                    }
                    $rec.MemberCount = $ids.Count
                    if ($m.Complete) {
                        $rec.MembersRead = 'Complete'
                        $bytes = [System.Text.Encoding]::UTF8.GetBytes(([string[]]@($ids) -join "`n"))
                        $rec.MemberSetHash = ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
                    } else {
                        $rec.MembersRead = 'Truncated'; $truncated++
                    }
                } catch {
                    $rec.MembersRead = 'Failed'; $failed++
                    # One exception per failed group would flood the record on a
                    # throttled run; the first five are kept, then a count.
                    if ($failed -le 5 -and (Get-Command Register-TPException -ErrorAction SilentlyContinue)) {
                        Register-TPException -Source 'AAD-Groups-Members' -Message "Members of group $($gid.ToString('D')) not read: $($_.Exception.Message)"
                    }
                } finally {
                    # Every request sent is charged, including the pages of a
                    # read that failed part-way and the request that failed.
                    $budget -= [int]$sent
                }
            }
        } finally { $sha.Dispose() }

        if ($failed -gt 5 -and (Get-Command Register-TPException -ErrorAction SilentlyContinue)) {
            Register-TPException -Source 'AAD-Groups-Members' -Message "$failed group membership reads failed in all."
        }
        # The budget is a designed bound, not an error: the groups it left out
        # are marked NotRead and the view says so; no exception is recorded.
        $result.Data.MembersNotReachedByBudget = $capped
        $result.Data.SectionStatus.Members = if ($failed -gt 0) { 'Failed' } elseif ($capped -gt 0 -or $truncated -gt 0) { 'Truncated' } else { 'Collected' }
        if ($failed -gt 0) { $result.Data.SectionErrors.Members = "$failed group membership read(s) failed." }
    }

    $result.Data.Groups = $groups.ToArray()
    $result.Data.GroupCount = $groups.Count
    $result.Success = $true

    if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
        Set-TPRawData -Key 'AAD-Groups' -Data $result
    }
    if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
        $gs = $result.Data.SectionStatus.Groups
        $ms = $result.Data.SectionStatus.Members
        $status = if ($gs -eq 'Failed') { 'Failed' }
                  elseif ($gs -ne 'Collected' -or ($ReadMembers -and $ms -ne 'Collected')) { 'Partial' }
                  else { 'Collected' }
        $note = if ($gs -eq 'Failed') { 'Group list not read; see Exceptions' }
                else { "$($groups.Count) group(s) listed$(if ($gs -eq 'Truncated') { ' (capped)' })$(if ($ReadMembers) { "; members $($ms.ToLowerInvariant())" })" }
        Register-TPCoverage -Family 'AAD-Groups' -Status $status -Note $note
    }
    return $result
}
