#Requires -Version 7.0
#
# TP.TeamsTruth.Tests.ps1
# Pins the Teams verdicts to what each Get-Cs* setting means (Microsoft
# Learn), driving the REAL collector with raw cmdlet shapes injected into
# module scope. Every case produced a wrong verdict before this change.
#
# Data keys: Teams (Invoke-TPCollectTeams), Purview, AAD-IdentityGovernance.
# Graph (TMS-2.6, mocked): GET /v1.0/groups (Teams-enabled) and /v1.0/groups/{id}/members.
#

Describe 'Teams controls read the setting they name' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:Cmds = @('Get-CsTenantFederationConfiguration','Get-CsExternalAccessPolicy','Get-CsTeamsMeetingPolicy','Get-CsTeamsMeetingConfiguration',
                         'Get-CsTeamsMeetingBroadcastPolicy','Get-CsTeamsEventsPolicy','Get-CsTeamsClientConfiguration','Get-CsTeamsGuestMeetingConfiguration')
        # Each stand-in returns the module-scope object of the same name
        # ($script:TeamsObj['Get-CsTeamsMeetingPolicy'], ...).
        foreach ($n in $script:Cmds) {
            & $script:Mod { param($n) Set-Item -Path "function:script:$n" -Value ([scriptblock]::Create("param(`$Identity) `$script:TeamsObj['$n']")) } $n
        }
        function script:Collect { param([hashtable] $Objects, [hashtable] $Params = @{})
            Clear-TPState
            & $script:Mod { param($o) $script:TeamsObj = $o } $Objects
            Invoke-TPCollectTeams @Params | Out-Null
        }
        function script:Verdict { param([string] $Fn, [string] $Cid) & $Fn | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0] }
        # Microsoft defaults, as Get-Cs* returns them.
        function script:Defaults {
            @{
                'Get-CsTenantFederationConfiguration' = [pscustomobject]@{ AllowFederatedUsers = $true; AllowTeamsConsumer = $true; AllowTeamsConsumerInbound = $true; AllowedDomains = [pscustomobject]@{}; BlockedDomains = @() }
                'Get-CsTeamsMeetingPolicy' = [pscustomobject]@{ Identity = 'Global'; AllowAnonymousUsersToJoinMeeting = $true; AllowAnonymousUsersToStartMeeting = $false; AutoAdmittedUsers = 'EveryoneInCompanyExcludingGuests'
                    AllowExternalParticipantGiveRequestControl = $false; AllowPSTNUsersToBypassLobby = $false; NewMeetingRecordingExpirationDays = 120; AllowChannelMeetingScheduling = $true
                    AllowWatermarkForScreenSharing = $false; MeetingChatEnabledType = 'Enabled'; AllowCloudRecording = $true }
                'Get-CsTeamsMeetingConfiguration' = [pscustomobject]@{ DisableAnonymousJoin = $false }
                'Get-CsExternalAccessPolicy' = [pscustomobject]@{ Identity = 'Global'; EnableFederationAccess = $true; EnableTeamsConsumerAccess = $true; EnableTeamsConsumerInbound = $true; CommunicationWithExternalOrgs = 'OrganizationDefault'; AllowedExternalDomains = @(); BlockedExternalDomains = @() }
                'Get-CsTeamsEventsPolicy' = [pscustomobject]@{ Identity = 'Global'; AllowWebinars = 'Enabled'; EventAccessType = 'Everyone'; AllowTownhalls = 'Enabled'; TownhallEventAttendeeAccess = 'Everyone' }
                'Get-CsTeamsClientConfiguration' = [pscustomobject]@{ AllowEmailIntoChannel = $true; AllowDropBox = $true; AllowBox = $true; AllowGoogleDrive = $true; AllowShareFile = $true; AllowEgnyte = $true; AllowGuestUser = $true }
            }
        }
    }
    AfterAll {
        foreach ($n in $script:Cmds) { & $script:Mod { param($n) Remove-Item -Path "function:script:$n" -ErrorAction SilentlyContinue } $n }
        Clear-TPState
    }

    It 'a property the module did not return is not assessed, never the secure value (was: federation "disabled")' {
        $o = Defaults; $o['Get-CsTenantFederationConfiguration'] = [pscustomobject]@{ AllowedDomains = [pscustomobject]@{}; BlockedDomains = @() }
        Collect $o
        (Verdict 'Test-TPControlTeamsExternalChat' 'TMS-2.7').State | Should -Be 'NotApplicable'
        (Verdict 'Test-TPControlTeamsFederationAllowlist' 'TMS-4.3').State | Should -Be 'NotApplicable'
    }
    It 'a failed section is recorded as Failed' {
        $o = Defaults; $o.Remove('Get-CsTeamsClientConfiguration')
        Collect $o
        (Get-TPRawData -Key 'Teams').Data.SectionStatus.ClientConfiguration | Should -Be 'Failed'
        (Verdict 'Test-TPControlTeamsEmailIntegration' 'TMS-2.4').State | Should -Be 'NotApplicable'
    }
    It 'TMS-1.4 reads AllowExternalParticipantGiveRequestControl (was: scored the lobby setting)' {
        $o = Defaults; $o['Get-CsTeamsMeetingPolicy'].AllowExternalParticipantGiveRequestControl = $true
        Collect $o
        (Verdict 'Test-TPControlTeams' 'TMS-1.4').State | Should -Be 'Gap'
    }
    It 'TMS-1.6 reads Teams guest access and who may invite (was: the request-control setting)' {
        $o = Defaults; Collect $o
        Set-TPRawData -Key 'AAD-IdentityGovernance' -Data @{ Success = $true; Data = @{ ExternalCollab = @{ AllowInvitesFrom = 'everyone' } } }
        (Verdict 'Test-TPControlTeams' 'TMS-1.6').State | Should -Be 'Gap'
        Collect $o
        Set-TPRawData -Key 'AAD-IdentityGovernance' -Data @{ Success = $true; Data = @{ ExternalCollab = @{ AllowInvitesFrom = 'adminsAndGuestInviters' } } }
        (Verdict 'Test-TPControlTeams' 'TMS-1.6').State | Should -Be 'Satisfied'
    }
    It 'TMS-1.5 reads retention over OneDrive and SharePoint (was: third-party storage, a duplicate of TMS-2.3)' {
        Clear-TPState
        Set-TPRawData -Key 'Purview' -Data @{ Success = $true; Data = @{ SectionStatus = @{ RetentionPolicies = 'Collected' }
            RetentionPolicies = @(@{ Name = 'Mail'; Enabled = $true; Workloads = @('Exchange') }) } }
        (Verdict 'Test-TPControlTeamsRecordingRetention' 'TMS-1.5').State | Should -Be 'NotApplicable' -Because 'locations were not read; Workload cannot answer'
    }
    It 'TMS-1.5 judges enabled policies by location, never Workload (was: any policy whose Workload listed OneDrive and SharePoint passed)' {
        $pol = { param($n, $en, $od, $sp, $ad) @{ Name = $n; Enabled = $en; LocationsRead = $true
            Workloads = @('Exchange', 'SharePoint', 'OneDriveForBusiness', 'Skype', 'ModernGroup')
            Locations = @{ Exchange = @(); SharePoint = @($sp); OneDriveForBusiness = @($od); TeamsChannel = @(); TeamsChat = @(); AdaptiveScopes = @($ad) } } }
        $run = { param($p) Clear-TPState
            Set-TPRawData -Key 'Purview' -Data @{ Success = $true; Data = @{ SectionStatus = @{ RetentionPolicies = 'Collected' }; RetentionPolicies = @($p) } }
            Verdict 'Test-TPControlTeamsRecordingRetention' 'TMS-1.5' }
        (& $run @((& $pol 'All' $true 'All' 'All' $null))).State                 | Should -Be 'Satisfied'
        (& $run @((& $pol 'Mail' $true $null $null $null))).State                | Should -Be 'Gap' -Because 'Workload lists every workload; no location is set'
        (& $run @((& $pol 'Off' $false 'All' 'All' $null))).State                | Should -Be 'Gap' -Because 'a disabled policy retains nothing'
        (& $run @((& $pol 'OD' $true 'All' $null $null))).State                  | Should -Be 'Partial'
        (& $run @((& $pol 'Scoped' $true $null $null 'Execs'))).State            | Should -Be 'NotApplicable' -Because 'adaptive scope membership is not read'
    }
    It 'TMS-3.2 does not pass lobby settings that admit guests or federated users (was: Satisfied)' {
        foreach ($case in @(@('EveryoneInCompany','Partial'), @('InvitedUsers','Partial'), @('EveryoneInSameAndFederatedCompany','Gap'), @('EveryoneInCompanyExcludingGuests','Satisfied'))) {
            $o = Defaults; $o['Get-CsTeamsMeetingPolicy'].AutoAdmittedUsers = $case[0]
            Collect $o
            (Verdict 'Test-TPControlTeamsAutoAdmit' 'TMS-3.2').State | Should -Be $case[1] -Because $case[0]
        }
    }
    It 'TMS-1.3: blocked org-wide by DisableAnonymousJoin; allowed but lobbied is part-way; straight in is a Gap' {
        $o = Defaults; $o['Get-CsTeamsMeetingConfiguration'].DisableAnonymousJoin = $true; Collect $o
        (Verdict 'Test-TPControlTeams' 'TMS-1.3').State | Should -Be 'Satisfied'
        $o = Defaults; Collect $o
        (Verdict 'Test-TPControlTeams' 'TMS-1.3').State | Should -Be 'Partial'
        $o = Defaults; $o['Get-CsTeamsMeetingPolicy'].AutoAdmittedUsers = 'Everyone'; Collect $o
        (Verdict 'Test-TPControlTeams' 'TMS-1.3').State | Should -Be 'Gap'
    }
    It 'TMS-3.3 / TMS-3.1 are collected and scored (were: never collected, always not assessed)' {
        $o = Defaults; Collect $o
        (Verdict 'Test-TPControlTeamsMeetingChat' 'TMS-3.3').State | Should -Be 'Gap'
        (Verdict 'Test-TPControlTeamsWatermarks' 'TMS-3.1').State | Should -Be 'Gap'
        $o['Get-CsTeamsMeetingPolicy'].MeetingChatEnabledType = 'EnabledExceptAnonymous'; Collect $o
        (Verdict 'Test-TPControlTeamsMeetingChat' 'TMS-3.3').State | Should -Be 'Satisfied'
    }
    # TMS-2.6: AllowChannelMeetingScheduling decides whether a user can schedule a
    # channel meeting (Learn, "Manage who can start instant meetings and schedule
    # meetings"), and a channel meeting reaches every member of the team, guests
    # included. The collector reads which teams have guest members from Graph (the
    # held group scopes only); Graph is stood in for by a mock of
    # Invoke-TPGraphRequest answering with the raw v1.0 shapes of List groups and
    # List group members. A URL the scenario does not answer fails the test.
    Context 'TMS-2.6 judges channel meeting scheduling against team guest membership' {
        BeforeAll {
            $script:TeamA = '11111111-1111-4111-8111-111111111111'
            $script:TeamB = '22222222-2222-4222-8222-222222222222'
            $script:ListUri = 'https://graph.microsoft.com/v1.0/groups?$filter=resourceProvisioningOptions/Any(x:x eq ''Team'')&$select=id,displayName&$top=999'
            $script:MembersUri = { param([string] $Id) "https://graph.microsoft.com/v1.0/groups/$Id/members?`$select=id,userType&`$top=999" }
            # A group as List groups returns it with $select=id,displayName.
            function script:New-TestTeam { param([string] $Id, [string] $Name) @{ id = $Id; displayName = $Name } }
            # A member as List group members returns it with $select=id,userType; no
            # userType key when $Type is empty (Graph omits what it does not return).
            function script:New-TestMember { param([string] $Type, [string] $Id = ([guid]::NewGuid().ToString())) $h = @{ '@odata.type' = '#microsoft.graph.user'; id = $Id }; if ($Type) { $h['userType'] = $Type }; $h }
            function script:TmsVerdict { Verdict 'Test-TPControlTeamsBroadChannel' 'TMS-2.6' }
        }
        BeforeEach {
            $script:GraphTeams   = @()                  # the list's value, or an HTTP status to fail with
            $script:GraphMembers = @{}                  # team id -> members, an HTTP status, or 'throttle-once'
            $script:GraphCalls   = [System.Collections.Generic.List[string]]::new()
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith {
                $script:GraphCalls.Add($Uri)
                $fail = { param([int] $Code) throw [System.Net.Http.HttpRequestException]::new("Response status code does not indicate success: $Code.", $null, [System.Net.HttpStatusCode]$Code) }
                if ($Uri -eq $script:ListUri) {
                    if ($script:GraphTeams -is [int]) { & $fail $script:GraphTeams }
                    return @{ value = @($script:GraphTeams) }
                }
                if ($Uri -match '^https://graph\.microsoft\.com/v1\.0/groups/([0-9a-f-]{36})/members\?\$select=id,userType&\$top=999$') {
                    $id = $Matches[1]
                    $m = $script:GraphMembers[$id]
                    if ($m -is [int]) { & $fail $m }
                    if ($m -is [string] -and $m -eq 'throttle-once') {
                        # Throttled once, with Retry-After: 0 on the response, as Graph sends it.
                        $script:GraphMembers[$id] = @((New-TestMember 'Guest'))
                        $ex = [System.Exception]::new('Response status code does not indicate success: TooManyRequests (Too Many Requests).')
                        $resp = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::TooManyRequests)
                        $resp.Headers.RetryAfter = [System.Net.Http.Headers.RetryConditionHeaderValue]::new([timespan]::Zero)
                        $ex | Add-Member -NotePropertyName Response -NotePropertyValue $resp
                        throw $ex
                    }
                    return @{ value = @($m) }
                }
                throw "unexpected Graph request in test: $Uri"
            }
        }

        It 'channel meeting scheduling off is Satisfied, guests or not (was: advisory, never a pass)' {
            $script:GraphTeams = @((New-TestTeam $script:TeamA 'Project Apollo'))
            $script:GraphMembers[$script:TeamA] = @((New-TestMember 'Guest'), (New-TestMember 'Member'))
            $o = Defaults; $o['Get-CsTeamsMeetingPolicy'].AllowChannelMeetingScheduling = $false; Collect $o
            $f = TmsVerdict
            $f.State        | Should -Be 'Satisfied'
            $f.Detail       | Should -Match 'Channel meeting scheduling is off'
            $f.CurrentValue | Should -Match 'Global: AllowChannelMeetingScheduling = False'
        }
        It 'scheduling on with a team that has guest members is a Gap naming the team and whom the policy governs (was: advisory)' {
            $guestId = [guid]::NewGuid().ToString(); $memberId = [guid]::NewGuid().ToString()
            $script:GraphTeams = @((New-TestTeam $script:TeamA 'Project Apollo'), (New-TestTeam $script:TeamB 'Finance'))
            $script:GraphMembers[$script:TeamA] = @((New-TestMember 'Guest' $guestId), (New-TestMember 'Guest'), (New-TestMember 'Member' $memberId))
            $script:GraphMembers[$script:TeamB] = @((New-TestMember 'Member'), (New-TestMember 'Member'))
            Collect (Defaults)
            $f = TmsVerdict
            $f.State    | Should -Be 'Gap'
            $f.Severity | Should -Be 'Low'
            $f.Detail   | Should -Match 'Guest members were found in 1 team\(s\) of the 2 team\(s\) whose member list was read: Project Apollo \(2 guest\(s\)\)\.'
            $f.Detail   | Should -Match 'Global \(org-wide default: every user without another assignment\): AllowChannelMeetingScheduling = True'
            $f.Detail   | Should -Not -Match 'Finance'
            $raw = Get-TPRawData -Key 'Teams'
            $raw.Data.SectionStatus.TeamGuestMembership | Should -Be 'Collected'
            $gm = $raw.Data.TeamGuestMembership
            $gm.TeamsListed | Should -Be 2; $gm.TeamsRead | Should -Be 2; $gm.TeamsWithGuests | Should -Be 1; $gm.GuestMemberships | Should -Be 2
            # Counts and team names only: no member id leaves the collector.
            $json = $raw | ConvertTo-Json -Depth 20
            $json | Should -Not -Match $guestId
            $json | Should -Not -Match $memberId
            # The narrowest reads the held scopes allow; never /teams or /teams/{id}/members.
            $script:GraphCalls | Should -Contain $script:ListUri
            $script:GraphCalls | Should -Contain (& $script:MembersUri $script:TeamA)
            @($script:GraphCalls | Where-Object { $_ -match '/teams' }).Count | Should -Be 0
        }
        It 'scheduling on with no guest in any team, every team read, is Satisfied, naming the teams read and the blind spot' {
            $script:GraphTeams = @((New-TestTeam $script:TeamA 'Project Apollo'), (New-TestTeam $script:TeamB 'Finance'))
            $script:GraphMembers[$script:TeamA] = @((New-TestMember 'Member'))
            $script:GraphMembers[$script:TeamB] = @((New-TestMember 'Member'), (New-TestMember 'Member'))
            Collect (Defaults)
            $f = TmsVerdict
            $f.State        | Should -Be 'Satisfied'
            $f.Detail       | Should -Match 'the member lists of all 2 Teams-enabled group\(s\) were read'
            $f.Detail       | Should -Match 'AllowChannelMeetingScheduling = True'
            $f.Detail       | Should -Match 'resourceProvisioningOptions; Microsoft documents that certain unused old teams do not have it set'
            $f.Detail       | Should -Not -Match '(?i)no issues|\bsafe\b|compliant'
            $f.CurrentValue | Should -Match '^0 of 2 team\(s\) read have guest members'
        }
        It 'scheduling on with the guest read failed is not assessed, and the reason carries the status only (was: advisory)' {
            $script:GraphTeams = 403
            Collect (Defaults)
            $f = TmsVerdict
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match '^Not assessed: channel meeting scheduling is on in the meeting policy in force \(Global'
            $f.Detail | Should -Match 'the list of teams was not read: HTTP 403'
            (Get-TPRawData -Key 'Teams').Data.SectionStatus.TeamGuestMembership | Should -Be 'Failed'
            $e = @(Get-TPExceptions | Where-Object { $_.Source -eq 'Teams-TeamGuestMembership' })
            $e.Count      | Should -Be 1
            $e[0].Message | Should -BeExactly 'The list of teams was not read: HTTP 403.'
            @($script:GraphCalls | Where-Object { $_ -eq $script:ListUri }).Count | Should -Be 1 -Because 'a 403 is never retried'
        }
        It 'scheduling on with the read truncated at the cap and no guest found is not assessed' {
            $script:GraphTeams = @((New-TestTeam $script:TeamA 'Project Apollo'), (New-TestTeam $script:TeamB 'Vendors'))
            $script:GraphMembers[$script:TeamA] = @((New-TestMember 'Member'))
            $script:GraphMembers[$script:TeamB] = @((New-TestMember 'Guest'))
            Collect (Defaults) @{ MaxGuestTeams = 1 }
            $f = TmsVerdict
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match '1 team\(s\) were beyond the cap of 1 teams read and were not read; no guest member was found in the 1 team\(s\) read'
            (Get-TPRawData -Key 'Teams').Data.SectionStatus.TeamGuestMembership | Should -Be 'Truncated'
            $script:GraphCalls | Should -Not -Contain (& $script:MembersUri $script:TeamB) -Because 'a team beyond the cap is not requested'
        }
        It 'scheduling on with the read truncated and guests found is a Gap' {
            $script:GraphTeams = @((New-TestTeam $script:TeamA 'Project Apollo'), (New-TestTeam $script:TeamB 'Vendors'))
            $script:GraphMembers[$script:TeamA] = @((New-TestMember 'Guest'))
            Collect (Defaults) @{ MaxGuestTeams = 1 }
            $f = TmsVerdict
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'Project Apollo \(1 guest\(s\)\)\. The guest read was incomplete \(1 team\(s\) were beyond the cap'
        }
        It 'a member read that fails for one team counts that team as unread, never as zero guests, and a 403 is not retried' {
            $script:GraphTeams = @((New-TestTeam $script:TeamA 'Hidden Board'), (New-TestTeam $script:TeamB 'Finance'))
            $script:GraphMembers[$script:TeamA] = 403
            $script:GraphMembers[$script:TeamB] = @((New-TestMember 'Member'))
            Collect (Defaults)
            $f = TmsVerdict
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'the member lists of 1 team\(s\) could not be read \(HTTP 403 x1\); a team refused with HTTP 403 may have hidden membership'
            $f.Detail | Should -Match 'no guest member was found in the 1 team\(s\) read'
            $raw = Get-TPRawData -Key 'Teams'
            $raw.Data.SectionStatus.TeamGuestMembership | Should -Be 'Failed'
            $raw.Data.TeamGuestMembership.TeamsFailed | Should -Be 1
            $raw.Data.TeamGuestMembership.TeamsRead   | Should -Be 1
            @($script:GraphCalls | Where-Object { $_ -eq (& $script:MembersUri $script:TeamA) }).Count | Should -Be 1
            (@(Get-TPExceptions | Where-Object { $_.Source -eq 'Teams-TeamGuestMembership' })[0]).Message | Should -BeExactly "A team's member list was not read: HTTP 403."

            # The same partly failed read still supports a Gap when another team has guests.
            $script:GraphMembers[$script:TeamB] = @((New-TestMember 'Guest'))
            Collect (Defaults)
            $f = TmsVerdict
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'Finance \(1 guest\(s\)\)\. The guest read was incomplete \(the member lists of 1 team\(s\) could not be read'
        }
        It 'a throttled member read is retried after Retry-After and then counted' {
            $script:GraphTeams = @((New-TestTeam $script:TeamA 'Project Apollo'))
            $script:GraphMembers[$script:TeamA] = 'throttle-once'
            Mock -ModuleName TenantPosture Start-Sleep { }
            Collect (Defaults)
            (TmsVerdict).State | Should -Be 'Gap'
            @($script:GraphCalls | Where-Object { $_ -eq (& $script:MembersUri $script:TeamA) }).Count | Should -Be 2
            # Retry-After: 0 is honored as given, not replaced by the 2-second fallback.
            Should -Invoke Start-Sleep -ModuleName TenantPosture -Times 0 -Exactly
            (Get-TPRawData -Key 'Teams').Data.SectionStatus.TeamGuestMembership | Should -Be 'Collected'
        }
        It 'a member whose userType was not returned leaves "no guests" unestablished' {
            $script:GraphTeams = @((New-TestTeam $script:TeamA 'Project Apollo'))
            $script:GraphMembers[$script:TeamA] = @((New-TestMember 'Member'), (New-TestMember ''))
            Collect (Defaults)
            $f = TmsVerdict
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match '1 team\(s\) have a member whose userType was not returned'
        }
        It 'a team id that is not a GUID is never put into a URL, and the team is unread' {
            $script:GraphTeams = @((New-TestTeam 'x/../../users' 'Odd'))
            Collect (Defaults)
            @($script:GraphCalls | Where-Object { $_ -match 'users' }).Count | Should -Be 0
            (Get-TPRawData -Key 'Teams').Data.TeamGuestMembership.TeamsFailed | Should -Be 1
            (TmsVerdict).State | Should -Be 'NotApplicable'
        }
        It 'the setting not returned is not assessed when a team has guests; with no guest in any team read, the setting does not matter' {
            $script:GraphTeams = @((New-TestTeam $script:TeamA 'Project Apollo'))
            $script:GraphMembers[$script:TeamA] = @((New-TestMember 'Guest'))
            $o = Defaults; $o['Get-CsTeamsMeetingPolicy'].PSObject.Properties.Remove('AllowChannelMeetingScheduling'); Collect $o
            $f = TmsVerdict
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'AllowChannelMeetingScheduling not returned'
            $f.Detail | Should -Match 'Guest members were found in 1 team\(s\)'
            $script:GraphMembers[$script:TeamA] = @((New-TestMember 'Member'))
            Collect $o
            $f = TmsVerdict
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'No team has a guest member'
            $f.Detail | Should -Match 'AllowChannelMeetingScheduling not returned'
        }
        It 'a results file from before the guest read: scheduling on is not assessed, off is Satisfied' {
            $o = Defaults; Collect $o
            $raw = Get-TPRawData -Key 'Teams'; $raw.Data.Remove('TeamGuestMembership'); $raw.Data.SectionStatus.Remove('TeamGuestMembership')
            $f = TmsVerdict
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'a results file from before it was collected'
            $o['Get-CsTeamsMeetingPolicy'].AllowChannelMeetingScheduling = $false; Collect $o
            $raw = Get-TPRawData -Key 'Teams'; $raw.Data.Remove('TeamGuestMembership'); $raw.Data.SectionStatus.Remove('TeamGuestMembership')
            (TmsVerdict).State | Should -Be 'Satisfied'
        }
    }
    It 'TMS-2.3 counts Egnyte (was: ignored)' {
        $o = Defaults; $c = $o['Get-CsTeamsClientConfiguration']; $c.AllowDropBox = $false; $c.AllowBox = $false; $c.AllowGoogleDrive = $false; $c.AllowShareFile = $false
        Collect $o
        (Verdict 'Test-TPControlTeams3PStorage' 'TMS-2.3').State | Should -Be 'Gap'
    }
    It 'TMS-4.4 reads the events policy; public town halls and webinars are the default (was: retired live events only)' {
        $o = Defaults; Collect $o
        (Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4').State | Should -Be 'Gap'
        $o['Get-CsTeamsEventsPolicy'].EventAccessType = 'EveryoneInCompanyExcludingGuests'; Collect $o
        (Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4').State | Should -Be 'Partial'
    }
    It 'TMS-4.4 counts a public live-events attendee setting through February 28, 2027 (events scheduled before the retirement stay attendable), and not after' {
        $o = Defaults
        $o['Get-CsTeamsEventsPolicy'].EventAccessType = 'EveryoneInCompanyExcludingGuests'
        $o['Get-CsTeamsEventsPolicy'].TownhallEventAttendeeAccess = 'EveryoneInCompanyExcludingGuests'
        # The fixture carries no broadcast policy by default (the section is absent); give it one.
        $o['Get-CsTeamsMeetingBroadcastPolicy'] = [pscustomobject]@{ Identity = 'Global'; AllowBroadcastScheduling = $true; BroadcastAttendeeVisibilityMode = 'Everyone' }
        Collect $o
        $f = Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4'
        if (& $script:Mod { Test-TPLiveEventsSupported }) {
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match 'through February 28, 2027'
        } else {
            $f.State | Should -Be 'Satisfied' -Because 'after the support window the setting governs nothing'
        }
    }
    It 'TMS-4.4 support window: Microsoft says through February 28, 2027, with no time zone, so the whole day counts everywhere (the window ends 2027-03-01T12:00Z, the start of March 1 at UTC-12)' {
        $utc = [System.DateTimeKind]::Utc
        (& $script:Mod { param($n) Test-TPLiveEventsSupported -Now $n } ([datetime]::new(2027, 2, 27, 0, 0, 0, $utc)))  | Should -BeTrue
        (& $script:Mod { param($n) Test-TPLiveEventsSupported -Now $n } ([datetime]::new(2027, 2, 28, 0, 0, 0, $utc)))  | Should -BeTrue -Because 'a midnight cutoff dropped the whole of February 28 (review finding)'
        (& $script:Mod { param($n) Test-TPLiveEventsSupported -Now $n } ([datetime]::new(2027, 2, 28, 23, 59, 59, $utc))) | Should -BeTrue
        (& $script:Mod { param($n) Test-TPLiveEventsSupported -Now $n } ([datetime]::new(2027, 3, 1, 11, 59, 59, $utc)))  | Should -BeTrue -Because 'it is still February 28 at UTC-12'
        (& $script:Mod { param($n) Test-TPLiveEventsSupported -Now $n } ([datetime]::new(2027, 3, 1, 12, 0, 0, $utc)))    | Should -BeFalse
        (& $script:Mod { param($n) Test-TPLiveEventsSupported -Now $n } ([datetime]::new(2027, 3, 2, 0, 0, 0, $utc)))     | Should -BeFalse
    }
    It 'TMS-1.1 / TMS-2.7 / TMS-4.3 agree: allowlist passes, blocklist is part-way, open is a Gap (TMS-2.7 was Partial on an allowlist)' {
        $o = Defaults; $o['Get-CsTenantFederationConfiguration'].AllowedDomains = @([pscustomobject]@{ AllowedDomain = 'partner.com' }); Collect $o
        foreach ($p in @(@('Test-TPControlTeams','TMS-1.1'), @('Test-TPControlTeamsExternalChat','TMS-2.7'), @('Test-TPControlTeamsFederationAllowlist','TMS-4.3'))) {
            (Verdict $p[0] $p[1]).State | Should -Be 'Satisfied' -Because $p[1]
        }
        $o = Defaults; $o['Get-CsTenantFederationConfiguration'].BlockedDomains = @([pscustomobject]@{ Domain = 'bad.com' }); Collect $o
        (Verdict 'Test-TPControlTeamsExternalChat' 'TMS-2.7').State | Should -Be 'Partial'
        $o = Defaults; Collect $o
        (Verdict 'Test-TPControlTeamsExternalChat' 'TMS-2.7').State | Should -Be 'Gap'
    }
    It 'TMS-2.1 is reported retired; TMS-3.4 is not assessed without the DLP list (was: Gap)' {
        Clear-TPState
        (Verdict 'Test-TPControlTeamsSkype' 'TMS-2.1').Detail | Should -Match 'May 5, 2025'
        Set-TPRawData -Key 'Purview' -Data @{ Success = $true; Data = @{ DLPPolicies = @(); SectionStatus = @{ DLPPolicies = 'Failed' } } }
        (Verdict 'Test-TPControlTeamsChatCopy' 'TMS-3.4').State | Should -Be 'NotApplicable'
    }
    It 'a setting delivered as the text "False" reads as off, never on, and an unrecognized value is not assessed (was: [bool]"False" is $true)' {
        $o = Defaults; $o['Get-CsTeamsMeetingPolicy'].AllowExternalParticipantGiveRequestControl = 'False'
        $o['Get-CsTeamsClientConfiguration'].AllowEmailIntoChannel = 'False'
        $o['Get-CsTenantFederationConfiguration'].AllowFederatedUsers = 'False'
        Collect $o
        (Get-TPRawData -Key 'Teams').Data.MeetingPolicy.AllowExternalParticipantGiveRequestControl | Should -BeExactly $false
        (Verdict 'Test-TPControlTeams' 'TMS-1.4').State | Should -Be 'Satisfied'
        (Verdict 'Test-TPControlTeamsEmailIntegration' 'TMS-2.4').State | Should -Be 'Satisfied'
        (Verdict 'Test-TPControlTeamsExternalChat' 'TMS-2.7').State | Should -Be 'Satisfied' -Because 'federation is off'
        $o = Defaults; $o['Get-CsTeamsMeetingPolicy'].AllowExternalParticipantGiveRequestControl = 'sometimes'; Collect $o
        (Verdict 'Test-TPControlTeams' 'TMS-1.4').State | Should -Be 'NotApplicable'
    }
    It 'a real boolean is read exactly as before' {
        $o = Defaults; Collect $o
        (Get-TPRawData -Key 'Teams').Data.ClientConfiguration.AllowEmailIntoChannel | Should -BeExactly $true
        (Verdict 'Test-TPControlTeamsEmailIntegration' 'TMS-2.4').State | Should -Be 'Gap'
        (Verdict 'Test-TPControlTeams' 'TMS-1.4').State | Should -Be 'Satisfied'
    }
    It 'TMS-4.4: an event type that is on but whose attendee setting was not returned is unknown, never closed (was: Satisfied)' {
        $o = Defaults
        $o['Get-CsTeamsEventsPolicy'] = [pscustomobject]@{ Identity = 'Global'; AllowWebinars = 'Enabled'; AllowTownhalls = 'Enabled'; TownhallEventAttendeeAccess = 'EveryoneInCompanyExcludingGuests' }
        $o['Get-CsTeamsMeetingBroadcastPolicy'] = [pscustomobject]@{ Identity = 'Global'; AllowBroadcastScheduling = $false; BroadcastAttendeeVisibilityMode = 'Everyone' }
        Collect $o
        $f = Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4'
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'EventAccessType'
        # Webinars off: nothing unread, so the restricted town halls pass as before.
        $o['Get-CsTeamsEventsPolicy'].AllowWebinars = 'Disabled'; Collect $o
        (Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4').State | Should -Be 'Satisfied'
        # An open town hall beside an unread webinar setting is still the exposure it is, and says what was not read.
        $o['Get-CsTeamsEventsPolicy'].AllowWebinars = 'Enabled'; $o['Get-CsTeamsEventsPolicy'].TownhallEventAttendeeAccess = 'Everyone'; Collect $o
        $f = Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4'
        $f.State  | Should -Be 'Gap'
        $f.Detail | Should -Match 'EventAccessType'
    }
}

# CIS Microsoft 365 v7.0.0 Teams recommendations no earlier control read (TMS-5.x,
# Evaluators/Test-TPControlCollabCis.ps1). Each case drives the REAL Teams collector
# (and, for TMS-5.6, the real Defender collector) with raw cmdlet shapes and pins the
# boundary between the value the CIS audit passes and the rest.
Describe 'CIS v7 Teams settings (TMS-5.1 .. TMS-5.6)' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:Cmds = @('Get-CsTenantFederationConfiguration','Get-CsExternalAccessPolicy','Get-CsTeamsMeetingPolicy','Get-CsTeamsMessagingPolicy')
        # Each stand-in is a scriptblock literal created inside the module, so it reads the
        # module-scope object named after the command it was installed as.
        foreach ($n in $script:Cmds) {
            & $script:Mod { param($n) Set-Item -Path "function:script:$n" -Value { param($Identity) $script:TeamsObj[$MyInvocation.MyCommand.Name] } } $n
        }
        function script:Collect { param([hashtable] $Objects)
            Clear-TPState
            & $script:Mod { param($o) $script:TeamsObj = $o } $Objects
            Invoke-TPCollectTeams | Out-Null
        }
        function script:Verdict { param([string] $Fn, [string] $Cid) & $Fn | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[-1] }
        # Microsoft defaults as Get-Cs* returns them.
        function script:Defaults {
            @{
                'Get-CsTenantFederationConfiguration' = [pscustomobject]@{ AllowFederatedUsers = $true; AllowTeamsConsumer = $true; AllowTeamsConsumerInbound = $true; AllowedDomains = [pscustomobject]@{}; BlockedDomains = @(); ExternalAccessWithTrialTenants = 'Blocked' }
                'Get-CsExternalAccessPolicy' = [pscustomobject]@{ Identity = 'Global'; EnableFederationAccess = $true; EnableTeamsConsumerAccess = $true; EnableTeamsConsumerInbound = $true; CommunicationWithExternalOrgs = 'OrganizationDefault'; AllowedExternalDomains = @(); BlockedExternalDomains = @() }
                'Get-CsTeamsMeetingPolicy' = [pscustomobject]@{ Identity = 'Global'; DesignatedPresenterRoleMode = 'EveryoneUserOverride'; AllowExternalNonTrustedMeetingChat = $true; AllowCloudRecording = $true }
                'Get-CsTeamsMessagingPolicy' = [pscustomobject]@{ Identity = 'Global'; AllowSecurityEndUserReporting = $true }
            }
        }
        # The Defender collector with Get-ReportSubmissionPolicy stood in for, through
        # Get-TPExoCommand, as the DEF-4.4 cases do. Every other Defender read fails
        # (no Exchange session here) and is caught by its own section.
        function script:CollectRsp { param([object] $Policy, [switch] $NoCmdlet)
            $row = $Policy
            $cmd = { [CmdletBinding()] param() $row }.GetNewClosure()
            Mock -ModuleName 'TenantPosture' Get-TPExoCommand -MockWith { [pscustomobject]@{ Command = $null; Source = 'ExchangeOnline' } }
            if (-not $NoCmdlet) {
                Mock -ModuleName 'TenantPosture' Get-TPExoCommand -ParameterFilter { $Name -eq 'Get-ReportSubmissionPolicy' } -MockWith {
                    [pscustomobject]@{ Source = 'ExchangeOnline'; Command = $cmd }
                }.GetNewClosure()
            }
            Invoke-TPCollectDefender 3>$null | Out-Null
        }
        # A report submission policy that meets CIS 8.6.1.
        function script:GoodRsp {
            [pscustomobject]@{ Identity = 'DefaultReportSubmissionPolicy'; ReportJunkToCustomizedAddress = $true; ReportNotJunkToCustomizedAddress = $true; ReportPhishToCustomizedAddress = $true
                ReportJunkAddresses = @('reports@contoso.com'); ReportNotJunkAddresses = @('reports@contoso.com'); ReportPhishAddresses = @('reports@contoso.com')
                ReportChatMessageEnabled = $false; ReportChatMessageToCustomizedAddressEnabled = $true; ReportChatMessageAddresses = @('reports@contoso.com') }
        }
    }
    AfterAll {
        foreach ($n in $script:Cmds) { & $script:Mod { param($n) Remove-Item -Path "function:script:$n" -ErrorAction SilentlyContinue } $n }
        Clear-TPState
    }

    It 'TMS-5.1 (8.2.3): inbound contact blocked by the organization, the parent switch or the Global policy passes; all three open is a Gap' {
        $o = Defaults; Collect $o
        (Verdict 'Test-TPControlTeamsConsumerInbound' 'TMS-5.1').State | Should -Be 'Gap'
        $o = Defaults; $o['Get-CsTenantFederationConfiguration'].AllowTeamsConsumerInbound = $false; Collect $o
        (Verdict 'Test-TPControlTeamsConsumerInbound' 'TMS-5.1').State | Should -Be 'Satisfied'
        $o = Defaults; $o['Get-CsTenantFederationConfiguration'].AllowTeamsConsumer = $false; Collect $o
        (Verdict 'Test-TPControlTeamsConsumerInbound' 'TMS-5.1').State | Should -Be 'Satisfied' -Because 'turning the parent off also stops unmanaged accounts starting a conversation'
        $o = Defaults; $o['Get-CsExternalAccessPolicy'].EnableTeamsConsumerInbound = $false; Collect $o
        (Verdict 'Test-TPControlTeamsConsumerInbound' 'TMS-5.1').State | Should -Be 'Satisfied' -Because 'every external access policy in force (here Global, the only one) blocks it'
    }
    It 'TMS-5.1: an open organization with the Global policy unread is not assessed, never a Gap' {
        $o = Defaults; $o.Remove('Get-CsExternalAccessPolicy'); Collect $o
        $f = Verdict 'Test-TPControlTeamsConsumerInbound' 'TMS-5.1'
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'external access policy \(Global\) was not collected'
        @($f.FrameworkIds).Count | Should -BeGreaterThan 0
    }
    It 'TMS-5.2 (8.2.4): Blocked passes, Allowed is a Gap, not returned (module before 6.4.0) is not assessed' {
        $o = Defaults; Collect $o
        (Verdict 'Test-TPControlTeamsTrialTenants' 'TMS-5.2').State | Should -Be 'Satisfied'
        $o['Get-CsTenantFederationConfiguration'].ExternalAccessWithTrialTenants = 'Allowed'; Collect $o
        (Verdict 'Test-TPControlTeamsTrialTenants' 'TMS-5.2').State | Should -Be 'Gap'
        $o = Defaults; $o['Get-CsTenantFederationConfiguration'] = [pscustomobject]@{ AllowFederatedUsers = $true; AllowedDomains = [pscustomobject]@{}; BlockedDomains = @() }; Collect $o
        (Get-TPRawData -Key 'Teams').Data.FederationConfig.ExternalAccessWithTrialTenants | Should -BeNullOrEmpty
        (Verdict 'Test-TPControlTeamsTrialTenants' 'TMS-5.2').State | Should -Be 'NotApplicable'
    }
    It 'TMS-5.3 (8.5.6): only OrganizerOnlyUserOverride passes; people-in-org is part-way; Everyone is a Gap; unknown is not assessed' {
        foreach ($case in @(@('OrganizerOnlyUserOverride','Satisfied'), @('EveryoneInCompanyUserOverride','Partial'), @('EveryoneUserOverride','Gap'), @('SomethingNew','NotApplicable'))) {
            $o = Defaults; $o['Get-CsTeamsMeetingPolicy'].DesignatedPresenterRoleMode = $case[0]; Collect $o
            (Verdict 'Test-TPControlTeamsPresenterRole' 'TMS-5.3').State | Should -Be $case[1] -Because $case[0]
        }
    }
    It 'TMS-5.4 (8.5.8) and TMS-5.5 (8.5.9): False passes, True is a Gap, not returned is not assessed' {
        $o = Defaults; Collect $o
        (Verdict 'Test-TPControlTeamsExternalMeetingChat' 'TMS-5.4').State | Should -Be 'Gap'
        (Verdict 'Test-TPControlTeamsCloudRecording' 'TMS-5.5').State | Should -Be 'Gap'
        $o['Get-CsTeamsMeetingPolicy'].AllowExternalNonTrustedMeetingChat = $false; $o['Get-CsTeamsMeetingPolicy'].AllowCloudRecording = $false; Collect $o
        (Verdict 'Test-TPControlTeamsExternalMeetingChat' 'TMS-5.4').State | Should -Be 'Satisfied'
        (Verdict 'Test-TPControlTeamsCloudRecording' 'TMS-5.5').State | Should -Be 'Satisfied'
        $o['Get-CsTeamsMeetingPolicy'] = [pscustomobject]@{ Identity = 'Global'; AutoAdmittedUsers = 'OrganizerOnly' }; Collect $o
        (Verdict 'Test-TPControlTeamsExternalMeetingChat' 'TMS-5.4').State | Should -Be 'NotApplicable'
        (Verdict 'Test-TPControlTeamsCloudRecording' 'TMS-5.5').State | Should -Be 'NotApplicable'
    }
    It 'TMS-5.6 (8.6.1): the Teams switch and every report submission component pass together' {
        $o = Defaults; Collect $o
        CollectRsp -Policy (GoodRsp)
        $rsp = (Get-TPRawData -Key 'Defender-Policies').Data['ReportSubmissionPolicy']
        $rsp.Available | Should -BeTrue
        @($rsp.ReportPhishAddresses) | Should -Be @('reports@contoso.com')
        (Verdict 'Test-TPControlTeamsSecurityReporting' 'TMS-5.6').State | Should -Be 'Satisfied'
    }
    It 'TMS-5.6: reports sent to Microsoft, an empty reporting address list or the Teams switch off are shortfalls' {
        $o = Defaults; Collect $o
        $p = GoodRsp; $p.ReportChatMessageEnabled = $true; CollectRsp -Policy $p
        $f = Verdict 'Test-TPControlTeamsSecurityReporting' 'TMS-5.6'
        $f.State  | Should -Be 'Partial'
        $f.Detail | Should -Match 'ReportChatMessageEnabled = True'
        $p = GoodRsp; $p.ReportPhishAddresses = @(); CollectRsp -Policy $p
        $f = Verdict 'Test-TPControlTeamsSecurityReporting' 'TMS-5.6'
        $f.State  | Should -Be 'Partial'
        $f.Detail | Should -Match 'ReportPhishAddresses is empty'
        $o['Get-CsTeamsMessagingPolicy'].AllowSecurityEndUserReporting = $false; Collect $o
        CollectRsp -Policy (GoodRsp)
        (Verdict 'Test-TPControlTeamsSecurityReporting' 'TMS-5.6').State | Should -Be 'Partial'
    }
    It 'TMS-5.6: a cmdlet missing from the session, an unreturned switch or a results file without the read is not assessed' {
        $o = Defaults; Collect $o
        CollectRsp -NoCmdlet
        (Get-TPRawData -Key 'Defender-Policies').Data['ReportSubmissionPolicy'].Available | Should -BeFalse
        @(Get-TPExceptions | Where-Object { $_.Source -eq 'Defender-ReportSubmissionPolicy' }).Count | Should -Be 1
        $f = Verdict 'Test-TPControlTeamsSecurityReporting' 'TMS-5.6'
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'not available in the Exchange Online session'
        $p = GoodRsp; $p.PSObject.Properties.Remove('ReportJunkAddresses'); $p.PSObject.Properties.Remove('ReportChatMessageEnabled'); CollectRsp -Policy $p
        $f = Verdict 'Test-TPControlTeamsSecurityReporting' 'TMS-5.6'
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'ReportJunkAddresses was not returned'
        $f.Detail | Should -Match 'ReportChatMessageEnabled was not returned'
        Collect $o
        Set-TPRawData -Key 'Defender-Policies' -Data @{ Success = $true; Data = @{ SafeAttachments = @{ Available = $true } } }
        (Verdict 'Test-TPControlTeamsSecurityReporting' 'TMS-5.6').Detail | Should -Match 'predates'
    }
    It 'TMS-5.6: a report submission policy replayed from JSON keeps an empty address list as empty, never unread' {
        $o = Defaults; Collect $o
        $p = GoodRsp; $p.ReportJunkAddresses = @(); CollectRsp -Policy $p
        $def = (Get-TPRawData -Key 'Defender-Policies') | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        Set-TPRawData -Key 'Defender-Policies' -Data $def
        $f = Verdict 'Test-TPControlTeamsSecurityReporting' 'TMS-5.6'
        $f.State  | Should -Be 'Partial'
        $f.Detail | Should -Match 'ReportJunkAddresses is empty'
    }
    It 'no Teams data at all: every TMS-5.x control is not assessed with its citations' {
        Clear-TPState
        foreach ($p in @(@('Test-TPControlTeamsConsumerInbound','TMS-5.1'), @('Test-TPControlTeamsTrialTenants','TMS-5.2'), @('Test-TPControlTeamsPresenterRole','TMS-5.3'),
                         @('Test-TPControlTeamsExternalMeetingChat','TMS-5.4'), @('Test-TPControlTeamsCloudRecording','TMS-5.5'), @('Test-TPControlTeamsSecurityReporting','TMS-5.6'))) {
            $f = Verdict $p[0] $p[1]
            $f.State | Should -Be 'NotApplicable' -Because $p[1]
            $f.Detail | Should -Match 'not assessed|Not assessed'
            @($f.FrameworkIds).Count | Should -BeGreaterThan 0 -Because $p[1]
        }
    }
}

Describe 'TMS-2.5 names the setting and control it is about' {
    # TMS-2.5 is enforced by the platform: guests and external participants
    # cannot start a meeting recording (Learn, "Manage Teams recording
    # policies"). Its remediation named AllowCloudRecordingForCalls, which is
    # the calling policy's 1:1 call switch (Set-CsTeamsCallingPolicy), not a
    # meeting setting, and it cited AU-9 (protection of audit information),
    # which says nothing about who may record a meeting.
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:Ctl = @((Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config/controls.json') -Raw | ConvertFrom-Json).controls |
            Where-Object { $_.ControlId -eq 'TMS-2.5' })[0]
        $script:Doc = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'baselines/teams.md') -Raw
        $script:Section = [regex]::Match($script:Doc, '(?s)### TMS-2\.5 .*?(?=\n### |\z)').Value
    }
    It 'cites NIST AC-3 (access enforcement), not AU-9 (was: AU-9)' {
        $script:Ctl.References.NIST | Should -Be 'AC-3'
        $script:Section | Should -Match '\| NIST SP 800-53 Rev 5 \| AC-3 \|'
    }
    It 'remediation never names the calling policy''s AllowCloudRecordingForCalls (was: Set-CsTeamsMeetingPolicy -AllowCloudRecordingForCalls)' {
        $script:Ctl.Remediation | Should -Not -Match 'AllowCloudRecordingForCalls'
        $script:Section        | Should -Not -Match 'AllowCloudRecordingForCalls'
    }
    It 'remediation says there is no tenant setting and names the meeting policy''s AllowCloudRecording' {
        $script:Ctl.Remediation | Should -Match 'no tenant setting'
        $script:Ctl.Remediation | Should -Match 'Set-CsTeamsMeetingPolicy -AllowCloudRecording\b'
        $script:Section        | Should -Match 'Set-CsTeamsMeetingPolicy -AllowCloudRecording\b'
    }
}
