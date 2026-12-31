#Requires -Version 7.6
#
# Invoke-TPCollectTeams.ps1
# Collects Microsoft Teams meeting, external access, and client configuration.
#
# READ-ONLY. Uses MicrosoftTeams module Get-* cmdlets: Get-CsTenantFederationConfiguration,
# Get-CsExternalAccessPolicy, Get-CsTeamsMeetingPolicy, Get-CsTeamsMeetingConfiguration,
# Get-CsTeamsMeetingBroadcastPolicy, Get-CsTeamsEventsPolicy, Get-CsTeamsMessagingPolicy,
# Get-CsTeamsClientConfiguration, Get-CsTeamsGuestMeetingConfiguration, Get-CsOnlineUser
# (-Properties, module 6.9.0 or later) and Get-CsGroupPolicyAssignment.
#
# Sets raw-data key 'Teams'. For the five policy types (Get-TPTeamsPolicyTypeMap),
# Data.<Type> is the Global policy and Data.PolicyInstances.<Type> every instance;
# Data.PolicyAssignments holds per-policy COUNTS of direct and group assignments
# (no user names), read by Get-TPTeamsPoliciesInForce. Data.TeamGuestMembership
# (TMS-2.6) holds how many teams have guest members: counts, and at most
# $script:TPTeamGuestExampleMax team display names with their guest counts; no
# member id, UPN or name.
#
# Required session: Teams (Connect-MicrosoftTeams), plus Microsoft Graph for the
# team guest membership section (GET only, Group.Read.All or Directory.Read.All,
# both already held; Teams-only scopes such as Team.ReadBasic.All and
# TeamMember.Read.All are not held and not used):
#   GET /v1.0/groups?$filter=resourceProvisioningOptions/Any(x:x eq 'Team')
#       &$select=id,displayName&$top=999            (Teams-enabled groups, paged)
#   GET /v1.0/groups/{id}/members?$select=id,userType&$top=999
#       (per team, paged, for at most $script:TPTeamGuestMaxTeams teams)
# Microsoft Learn: "List all teams in Microsoft Teams for an organization",
# "List group members", "group resource type" (resourceProvisioningOptions).
#
# NIST SP 800-53: AC-3 (access enforcement), AC-17 (remote access)
# MITRE ATT&CK:   T1534 (Internal Spearphishing), T1078 (Valid Accounts)
#

# The most teams whose member list the guest membership section reads. Each team
# is one request or more (999 members per page), sent one after another, so the
# cap bounds the run time on a tenant with thousands of teams; at about 2 identity
# resource units per request (Microsoft Graph throttling limits, $select applied)
# it stays far inside even a small tenant's budget. Teams beyond it are counted
# and the section is Truncated, never "no guests".
$script:TPTeamGuestMaxTeams = 500
# Team names kept as evidence of guest membership, the teams with the most guests first.
$script:TPTeamGuestExampleMax = 5

function Invoke-TPCollectTeams {
    [CmdletBinding()]
    param(
        # The most teams whose members are read (TMS-2.6); see $script:TPTeamGuestMaxTeams.
        [ValidateRange(1, 5000)] [int] $MaxGuestTeams = $script:TPTeamGuestMaxTeams,

        # Progress callback from the entry point's collector step (a long member read
        # stays visibly moving). Never writes to the host itself.
        [AllowNull()] [scriptblock] $Progress
    )
    $say = { param([string] $m) if ($null -ne $Progress) { try { & $Progress $m } catch { Write-Verbose "Progress callback failed: $($_.Exception.Message)" } } }
    # Every section runs its own try/catch, so an empty or absent section is
    # ambiguous without SectionStatus (CLAUDE.md, "Empty is not clean").
    # Every property is read through Get-TPObjectField with a $null default:
    # Get-Cs* objects vary by module version, and defaulting an absent
    # property to the SECURE value (as AllowPublicUsers / AllowFederatedUsers
    # did) turned "not returned" into a pass.
    $result = @{
        CollectorId = 'Teams'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success = $false
        Data    = @{
            FederationConfig     = $null
            ExternalAccessPolicy = $null
            MeetingPolicy        = $null
            MeetingConfiguration = $null
            ClientConfiguration  = $null
            GuestMeetingPolicy   = $null
            BroadcastPolicy      = $null
            EventsPolicy         = $null
            MessagingPolicy      = $null
            PolicyInstances      = [ordered]@{}
            PolicyAssignments    = [ordered]@{ Direct = [ordered]@{}; Groups = [ordered]@{}; UsersRead = 0 }
            # TMS-2.6 guest counts; $null until the team list is read (section below).
            TeamGuestMembership  = $null
            # Why a section was not collected, as a status code and Graph error code only.
            SectionErrors        = [ordered]@{}
            SectionStatus        = @{
                FederationConfig     = 'NotRun'
                ExternalAccessPolicy = 'NotRun'
                MeetingPolicy        = 'NotRun'
                MeetingConfiguration = 'NotRun'
                ClientConfiguration  = 'NotRun'
                GuestMeetingPolicy   = 'NotRun'
                BroadcastPolicy      = 'NotRun'
                EventsPolicy         = 'NotRun'
                MessagingPolicy      = 'NotRun'
                UserPolicyAssignments  = 'NotRun'
                GroupPolicyAssignments = 'NotRun'
                TeamGuestMembership    = 'NotRun'
            }
        }
    }
    $f = { param($o, $k) Get-TPObjectField -Item $o -Key $k -Default $null }
    # ConvertTo-TPTriStateBool, never [bool]: [bool]'False' is $true, so a value
    # delivered as text would have read "off" as "on".
    $b = { param($o, $k) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $o -Key $k -Default $null) }
    # Runs one Get-Cs* read into its section. A cmdlet the session does not
    # expose is a failed read, never "none configured".
    $section = {
        param([string] $Name, [string] $Cmd, [hashtable] $CmdArgs, [scriptblock] $Shape)
        try {
            if (-not (Get-Command $Cmd -ErrorAction SilentlyContinue)) { throw (Format-TPMissingCmdletMessage -Name $Cmd -Session Teams) }
            $o = @(& $Cmd @CmdArgs -ErrorAction Stop) | Select-Object -First 1
            if ($null -eq $o) { throw "$Cmd returned nothing." }
            $result.Data[$Name] = & $Shape $o
            $result.Data.SectionStatus[$Name] = 'Collected'
        } catch {
            $result.Data.SectionStatus[$Name] = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source "Teams-$Name" -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session Teams)
            }
        }
    }

    # Reads EVERY instance of one policy type (Global and each 'Tag:' policy):
    # a user assigned a custom policy, directly or through a group, is governed by
    # it, not by Global. Data.<Name> stays the Global policy; every instance,
    # shaped the same way, goes to Data.PolicyInstances.<Name>. A read that returns
    # no Global is a failed read, never "no policy".
    $policySection = {
        param([string] $Name, [string] $Cmd, [scriptblock] $Shape)
        try {
            if (-not (Get-Command $Cmd -ErrorAction SilentlyContinue)) { throw (Format-TPMissingCmdletMessage -Name $Cmd -Session Teams) }
            $all = @(& $Cmd -ErrorAction Stop | Where-Object { $null -ne $_ })
            $list = [System.Collections.Generic.List[object]]::new()
            $glob = $null
            foreach ($o in $all) {
                $id = [string](& $f $o 'Identity')
                if (-not $id) { throw "$Cmd returned a policy without an Identity." }
                $shaped = & $Shape $o
                $list.Add([ordered]@{ Identity = $id; Settings = $shaped })
                if ($id -eq 'Global' -and $null -eq $glob) { $glob = $shaped }
            }
            if ($null -eq $glob) { throw "$Cmd did not return the Global policy." }
            $result.Data[$Name] = $glob
            $result.Data.PolicyInstances[$Name] = @($list)
            $result.Data.SectionStatus[$Name] = 'Collected'
        } catch {
            $result.Data.SectionStatus[$Name] = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source "Teams-$Name" -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session Teams)
            }
        }
    }

    try {
        # Federation / external access. AllowedDomains is either an
        # AllowAllKnownDomains marker or a list whose items expose
        # .AllowedDomain (blocked items expose .Domain); null-filter so an
        # open (marker) tenant yields an empty list, never @($null) — Count 1
        # would read as "restricted to 1 domain".
        & $section 'FederationConfig' 'Get-CsTenantFederationConfiguration' @{} {
            param($fed)
            $allowedList = @(foreach ($x in @(& $f $fed 'AllowedDomains')) { Get-TPObjectField -Item $x -Key 'AllowedDomain' } ) | Where-Object { $_ }
            $blockedList = @(foreach ($x in @(& $f $fed 'BlockedDomains')) { Get-TPObjectField -Item $x -Key 'Domain' } ) | Where-Object { $_ }
            [ordered]@{
                AllowFederatedUsers                 = & $b $fed 'AllowFederatedUsers'
                AllowPublicUsers                    = & $b $fed 'AllowPublicUsers'
                AllowTeamsConsumer                  = & $b $fed 'AllowTeamsConsumer'
                AllowTeamsConsumerInbound           = & $b $fed 'AllowTeamsConsumerInbound'
                TreatDiscoveredPartnersAsUnverified = & $b $fed 'TreatDiscoveredPartnersAsUnverified'
                # TMS-5.2 (CIS 8.2.4): Allowed / Blocked (Microsoft's default is
                # Blocked). $null when the module (before 6.4.0) does not return it.
                ExternalAccessWithTrialTenants      = $(if ($null -ne (& $f $fed 'ExternalAccessWithTrialTenants')) { [string](& $f $fed 'ExternalAccessWithTrialTenants') } else { $null })
                AllowedDomains                      = @($allowedList)
                BlockedDomains                      = @($blockedList)
            }
        }

        & $policySection 'ExternalAccessPolicy' 'Get-CsExternalAccessPolicy' {
            param($ext)
            # CommunicationWithExternalOrgs: OrganizationDefault (follow the tenant federation
            # configuration, Microsoft's default), AllowAllExternalDomains,
            # AllowSpecificExternalDomains, BlockSpecificExternalDomains or BlockAllExternalDomains
            # (Learn, Set-CsExternalAccessPolicy). $null when the module does not return it.
            $comm = & $f $ext 'CommunicationWithExternalOrgs'
            [ordered]@{
                Identity                      = [string](& $f $ext 'Identity')
                EnableFederationAccess        = & $b $ext 'EnableFederationAccess'
                EnablePublicCloudAccess       = & $b $ext 'EnablePublicCloudAccess'
                EnableTeamsConsumerAccess     = & $b $ext 'EnableTeamsConsumerAccess'
                EnableTeamsConsumerInbound    = & $b $ext 'EnableTeamsConsumerInbound'
                CommunicationWithExternalOrgs = $(if ($null -ne $comm -and [string]$comm -ne '') { [string]$comm } else { $null })
                AllowedExternalDomains        = @(@(& $f $ext 'AllowedExternalDomains') | Where-Object { $_ } | ForEach-Object { [string]$_ })
                BlockedExternalDomains        = @(@(& $f $ext 'BlockedExternalDomains') | Where-Object { $_ } | ForEach-Object { [string]$_ })
            }
        }

        # Meeting policies (Global and every instance). Every field any TMS control reads is here —
        # four controls read fields this block never wrote and could only
        # ever report "not assessed".
        & $policySection 'MeetingPolicy' 'Get-CsTeamsMeetingPolicy' {
            param($meet)
            $exp = & $f $meet 'NewMeetingRecordingExpirationDays'
            @{
                AllowAnonymousUsersToJoinMeeting           = & $b $meet 'AllowAnonymousUsersToJoinMeeting'
                AllowAnonymousUsersToStartMeeting          = & $b $meet 'AllowAnonymousUsersToStartMeeting'
                AutoAdmittedUsers                          = [string](& $f $meet 'AutoAdmittedUsers')
                AllowExternalParticipantGiveRequestControl = & $b $meet 'AllowExternalParticipantGiveRequestControl'
                AllowCloudRecording                        = & $b $meet 'AllowCloudRecording'
                AllowPSTNUsersToBypassLobby                = & $b $meet 'AllowPSTNUsersToBypassLobby'
                NewMeetingRecordingExpirationDays          = $(if ($null -ne $exp -and "$exp" -match '^-?\d+$') { [int]"$exp" } else { $null })
                AllowChannelMeetingScheduling              = & $b $meet 'AllowChannelMeetingScheduling'
                AllowWatermarkForScreenSharing             = & $b $meet 'AllowWatermarkForScreenSharing'
                AllowWatermarkForCameraVideo               = & $b $meet 'AllowWatermarkForCameraVideo'
                # Meeting chat is MeetingChatEnabledType (Enabled / Disabled /
                # EnabledExceptAnonymous / EnabledInMeetingOnlyForAllExceptAnonymous);
                # the name TMS-3.3 read, AllowMeetingChat, is not a property.
                MeetingChatEnabledType                     = [string](& $f $meet 'MeetingChatEnabledType')
                # TMS-5.3 (CIS 8.5.6) and TMS-5.4 (CIS 8.5.8). $null when not returned.
                DesignatedPresenterRoleMode                = $(if ($null -ne (& $f $meet 'DesignatedPresenterRoleMode')) { [string](& $f $meet 'DesignatedPresenterRoleMode') } else { $null })
                AllowExternalNonTrustedMeetingChat         = & $b $meet 'AllowExternalNonTrustedMeetingChat'
                # TMS-3.5: EnabledForAnyone / EnabledForTrustedOrgs / Disabled (Teams Premium). $null when not returned.
                ContentSharingInExternalMeetings           = $(if ($null -ne (& $f $meet 'ContentSharingInExternalMeetings')) { [string](& $f $meet 'ContentSharingInExternalMeetings') } else { $null })
            }
        }

        # Organization-wide meeting settings: DisableAnonymousJoin blocks
        # anonymous join for every meeting whatever the meeting policy says;
        # DisableAppInteractionForAnonymousUsers (TMS-1.7) stops anonymous
        # participants from interacting with apps in meetings. One tenant-wide
        # configuration, no per-user assignment.
        & $section 'MeetingConfiguration' 'Get-CsTeamsMeetingConfiguration' @{} {
            param($mc)
            @{
                DisableAnonymousJoin                   = & $b $mc 'DisableAnonymousJoin'
                DisableAppInteractionForAnonymousUsers = & $b $mc 'DisableAppInteractionForAnonymousUsers'
            }
        }

        & $policySection 'BroadcastPolicy' 'Get-CsTeamsMeetingBroadcastPolicy' {
            param($bcast)
            [ordered]@{
                AllowBroadcastScheduling        = & $b $bcast 'AllowBroadcastScheduling'
                BroadcastAttendeeVisibilityMode = [string](& $f $bcast 'BroadcastAttendeeVisibilityMode')
            }
        }

        # Teams events (webinars, town halls) replaced live events, which
        # Microsoft retired on June 30, 2026. Both attendee settings default
        # to Everyone — public, anonymous attendance.
        & $policySection 'EventsPolicy' 'Get-CsTeamsEventsPolicy' {
            param($ev)
            [ordered]@{
                AllowWebinars               = [string](& $f $ev 'AllowWebinars')
                EventAccessType             = [string](& $f $ev 'EventAccessType')
                AllowTownhalls              = [string](& $f $ev 'AllowTownhalls')
                TownhallEventAttendeeAccess = [string](& $f $ev 'TownhallEventAttendeeAccess')
            }
        }

        # Messaging policies (TMS-5.6, CIS 8.6.1): "Report a security
        # concern" is AllowSecurityEndUserReporting. TMS-5.7: inviting a person
        # without Teams to a chat creates a guest account while
        # UseB2BInvitesToAddExternalUsers is on ($null from a module too old
        # to return it).
        & $policySection 'MessagingPolicy' 'Get-CsTeamsMessagingPolicy' {
            param($msg)
            @{
                AllowSecurityEndUserReporting   = & $b $msg 'AllowSecurityEndUserReporting'
                UseB2BInvitesToAddExternalUsers = & $b $msg 'UseB2BInvitesToAddExternalUsers'
            }
        }

        & $section 'ClientConfiguration' 'Get-CsTeamsClientConfiguration' @{} {
            param($client)
            @{
                AllowEmailIntoChannel = & $b $client 'AllowEmailIntoChannel'
                AllowDropBox          = & $b $client 'AllowDropBox'
                AllowBox              = & $b $client 'AllowBox'
                AllowGoogleDrive      = & $b $client 'AllowGoogleDrive'
                AllowShareFile        = & $b $client 'AllowShareFile'
                AllowEgnyte           = & $b $client 'AllowEgnyte'
                AllowGuestUser        = & $b $client 'AllowGuestUser'
            }
        }

        & $section 'GuestMeetingPolicy' 'Get-CsTeamsGuestMeetingConfiguration' @{} {
            param($guest)
            @{
                AllowIPVideo      = & $b $guest 'AllowIPVideo'
                AllowMeetNow      = & $b $guest 'AllowMeetNow'
                ScreenSharingMode = [string](& $f $guest 'ScreenSharingMode')
            }
        }

        # Who is assigned which policy. Direct assignments come from Get-CsOnlineUser
        # (it reports only direct ones); group assignments from
        # Get-CsGroupPolicyAssignment. Only COUNTS per policy name are kept, never a
        # user. A policy property no user returned leaves that type unread ($null),
        # never "nobody assigned"; soft-deleted users govern nothing and are skipped.
        $typeMap = Get-TPTeamsPolicyTypeMap
        try {
            if (-not (Get-Command 'Get-CsOnlineUser' -ErrorAction SilentlyContinue)) { throw (Format-TPMissingCmdletMessage -Name 'Get-CsOnlineUser' -Session Teams) }
            $props = (@($typeMap.Values | ForEach-Object { $_.UserProperty }) + 'SoftDeletionTimestamp') -join ','
            $users = @(Get-CsOnlineUser -Properties $props -ErrorAction Stop | Where-Object { $null -ne $_ })
            if ($users.Count -eq 0) { throw 'Get-CsOnlineUser returned no users.' }
            $counts = [ordered]@{}; $seen = @{}
            foreach ($t in $typeMap.Keys) { $counts[$t] = [ordered]@{}; $seen[$t] = $false }
            $read = 0
            foreach ($u in $users) {
                if ($null -ne (& $f $u 'SoftDeletionTimestamp')) { continue }
                $read++
                foreach ($t in $typeMap.Keys) {
                    $prop = $typeMap[$t].UserProperty
                    if (-not (Test-TPFieldPresent -Item $u -Key $prop)) { continue }
                    $seen[$t] = $true
                    $n = ConvertTo-TPTeamsPolicyName (& $f $u $prop)
                    if ($n -and $n -ne 'Global') { $counts[$t][$n] = 1 + [int]($counts[$t][$n] ?? 0) }
                }
            }
            foreach ($t in $typeMap.Keys) { $result.Data.PolicyAssignments.Direct[$t] = if ($seen[$t]) { $counts[$t] } else { $null } }
            $result.Data.PolicyAssignments.UsersRead = $read
            $result.Data.SectionStatus.UserPolicyAssignments = 'Collected'
        } catch {
            $result.Data.SectionStatus.UserPolicyAssignments = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Teams-UserPolicyAssignments' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session Teams)
            }
        }
        try {
            if (-not (Get-Command 'Get-CsGroupPolicyAssignment' -ErrorAction SilentlyContinue)) { throw (Format-TPMissingCmdletMessage -Name 'Get-CsGroupPolicyAssignment' -Session Teams) }
            # An empty answer from a completed read is "no group assignments".
            $assign = @(Get-CsGroupPolicyAssignment -ErrorAction Stop | Where-Object { $null -ne $_ })
            foreach ($t in $typeMap.Keys) {
                $gt = $typeMap[$t].GroupPolicyType
                $c = [ordered]@{}
                foreach ($a in $assign) {
                    if ([string](& $f $a 'PolicyType') -ne $gt) { continue }
                    $n = ConvertTo-TPTeamsPolicyName (& $f $a 'PolicyName')
                    if ($n) { $c[$n] = 1 + [int]($c[$n] ?? 0) }
                }
                $result.Data.PolicyAssignments.Groups[$t] = $c
            }
            $result.Data.SectionStatus.GroupPolicyAssignments = 'Collected'
        } catch {
            $result.Data.SectionStatus.GroupPolicyAssignments = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Teams-GroupPolicyAssignments' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session Teams)
            }
        }

        # ── Team guest membership (TMS-2.6) ─────────────────────────────────────
        # A channel meeting reaches every member of its team, guests included, so
        # AllowChannelMeetingScheduling matters only where a team has guest members.
        # Read from Microsoft Graph with the group scopes the tool already holds; the
        # Teams endpoints (/teams, /teams/{id}/members) need permissions it does not hold.
        # Per member: userType 'Guest' is a guest, 'Member' is not; a user whose userType
        # was not returned is unresolved, never a member; an object whose @odata.type
        # says it is not a user cannot be a guest. Only counts and at most
        # $script:TPTeamGuestExampleMax team names leave this block.
        # A team whose member read fails, 403 included (a group with hidden membership
        # needs a permission the tool does not hold), is unread, never "no guests".
        # No ConsistencyLevel header: the List group members page requires
        # 'ConsistencyLevel: eventual' for $search, $filter, $orderby and OData casts, none
        # of which is used here (the same page also says query parameters need advanced
        # queries; docs/TP-LIVE-VALIDATION.md asks to confirm), and the AAD-Groups
        # collector reads members with $select and $top the same way. Were the header
        # required, the read would fail and leave the team unread, never "no guests".
        try {
            & $say 'listing teams'
            $listUri = 'https://graph.microsoft.com/v1.0/groups?$filter=resourceProvisioningOptions/Any(x:x eq ''Team'')&$select=id,displayName&$top=999'
            $list = Get-TPGraphPagesBounded -Uri $listUri -MaxPages 100
            $teams = @($list.Items)
            $gm = [ordered]@{
                TeamsListed      = $teams.Count
                ListComplete     = [bool]$list.Complete
                MaxTeams         = $MaxGuestTeams
                TeamsRead        = 0     # member list read to its last page
                TeamsWithGuests  = 0
                GuestMemberships = 0     # guest members summed over the teams read
                TeamsUnresolved  = 0     # read, no guest found, a member's userType not returned
                TeamsFailed      = 0
                TeamsBeyondCap   = 0
                FailuresByStatus = [ordered]@{}
                Examples         = @()
            }
            $withGuests = [System.Collections.Generic.List[object]]::new()
            $attempted = 0
            foreach ($t in $teams) {
                if ($attempted -ge $MaxGuestTeams) { $gm.TeamsBeyondCap++; continue }
                $attempted++
                if (($attempted % 25) -eq 0) { & $say "members of team $attempted of $([math]::Min($teams.Count, $MaxGuestTeams))" }
                $gid = [guid]::Empty
                if (-not [guid]::TryParse([string](Get-TPObjectField -Item $t -Key 'id' -Default ''), [ref]$gid)) {
                    # An id that is not a GUID is never put into a URL.
                    $gm.TeamsFailed++
                    $gm.FailuresByStatus['InvalidId'] = 1 + [int]($gm.FailuresByStatus['InvalidId'] ?? 0)
                    continue
                }
                try {
                    $mUri = 'https://graph.microsoft.com/v1.0/groups/' + $gid.ToString('D') + '/members?$select=id,userType&$top=999'
                    $members = @(Get-TPGraphAllPages -Uri $mUri)
                    $guests = 0; $unknown = 0
                    foreach ($m in $members) {
                        $type = [string](Get-TPObjectField -Item $m -Key 'userType' -Default '')
                        if ($type -eq 'Guest') { $guests++; continue }
                        if ($type -eq 'Member') { continue }
                        $odataType = [string](Get-TPObjectField -Item $m -Key '@odata.type' -Default '')
                        if (-not $odataType -or $odataType -eq '#microsoft.graph.user') { $unknown++ }
                    }
                    $gm.TeamsRead++
                    if ($guests -gt 0) {
                        $gm.TeamsWithGuests++
                        $gm.GuestMemberships += $guests
                        $withGuests.Add([ordered]@{ DisplayName = [string](Get-TPObjectField -Item $t -Key 'displayName' -Default ''); GuestCount = $guests })
                    } elseif ($unknown -gt 0) {
                        $gm.TeamsUnresolved++
                    }
                } catch {
                    $gm.TeamsFailed++
                    $sc = (Get-TPGraphErrorInfo -ErrorRecord $_).StatusCode
                    $key = if ($null -ne $sc) { [string]$sc } else { 'NoStatus' }
                    $gm.FailuresByStatus[$key] = 1 + [int]($gm.FailuresByStatus[$key] ?? 0)
                    # Status code and Graph error code only; the first five, then a count.
                    if ($gm.TeamsFailed -le 5 -and (Get-Command Register-TPException -ErrorAction SilentlyContinue)) {
                        Register-TPException -Source 'Teams-TeamGuestMembership' -Message "A team's member list was not read: $(Format-TPGraphError -ErrorRecord $_)."
                    }
                }
            }
            $gm.Examples = @($withGuests | Sort-Object -Property @{ Expression = { $_.GuestCount }; Descending = $true } -Stable | Select-Object -First $script:TPTeamGuestExampleMax)
            $result.Data.TeamGuestMembership = $gm
            if ($gm.TeamsFailed -gt 0) {
                $result.Data.SectionStatus.TeamGuestMembership = 'Failed'
                $fbs = $gm['FailuresByStatus']
                $by = @($fbs.Keys | ForEach-Object { "$_ x$($fbs[$_])" }) -join ', '
                $result.Data.SectionErrors.TeamGuestMembership = "$($gm.TeamsFailed) of $attempted team member read(s) failed ($by)"
                if ($gm.TeamsFailed -gt 5 -and (Get-Command Register-TPException -ErrorAction SilentlyContinue)) {
                    Register-TPException -Source 'Teams-TeamGuestMembership' -Message "$($gm.TeamsFailed) team member reads failed in all ($by)."
                }
            } elseif (-not $gm.ListComplete -or $gm.TeamsBeyondCap -gt 0) {
                # A designed bound, not an error: the record says how many were left.
                $result.Data.SectionStatus.TeamGuestMembership = 'Truncated'
            } else {
                $result.Data.SectionStatus.TeamGuestMembership = 'Collected'
            }
        } catch {
            $why = Format-TPGraphError -ErrorRecord $_
            $result.Data.SectionStatus.TeamGuestMembership = 'Failed'
            $result.Data.SectionErrors.TeamGuestMembership = "the list of teams was not read: $why"
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Teams-TeamGuestMembership' -Message "The list of teams was not read: $why."
            }
        }

        $result.Success = $true
    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'Teams-Collector' -Message $_.Exception.Message
        }
    }

    Set-TPRawData -Key 'Teams' -Data $result
}
