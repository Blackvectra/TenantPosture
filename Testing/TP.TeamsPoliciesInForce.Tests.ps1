#Requires -Version 7.0
#
# TP.TeamsPoliciesInForce.Tests.ps1
# Pins the Teams per-user policy rule (Lib/Get-TPTeamsPoliciesInForce.ps1): a
# control judges every policy in force (Global, plus each instance a user or a
# group is assigned), never Global alone. Drives the REAL collector with raw
# cmdlet shapes: Get-Cs*Policy returning every instance ('Global', 'Tag:<name>'),
# Get-CsOnlineUser -Properties (a policy as a string or a UserPolicyDefinition
# object; a property no user returned is unread) and Get-CsGroupPolicyAssignment.
#
# Data keys: Teams (Invoke-TPCollectTeams). Cmdlets stood in: Get-CsTeamsMeetingPolicy,
# Get-CsTeamsMessagingPolicy, Get-CsExternalAccessPolicy, Get-CsTeamsEventsPolicy,
# Get-CsTenantFederationConfiguration, Get-CsTeamsMeetingConfiguration,
# Get-CsOnlineUser, Get-CsGroupPolicyAssignment.
#

Describe 'Teams controls judge every policy in force, never Global alone' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:Cmds = @('Get-CsTenantFederationConfiguration','Get-CsExternalAccessPolicy','Get-CsTeamsMeetingPolicy','Get-CsTeamsMeetingConfiguration',
                         'Get-CsTeamsEventsPolicy','Get-CsTeamsMessagingPolicy','Get-CsOnlineUser','Get-CsGroupPolicyAssignment')
        # Each stand-in returns the module-scope fixture named after it, and THROWS
        # when the fixture has none (a failed read, as the real cmdlet would).
        foreach ($n in $script:Cmds) {
            & $script:Mod { param($n) Set-Item -Path "function:script:$n" -Value {
                    param($Identity, $Properties)
                    $me = $MyInvocation.MyCommand.Name
                    if (-not $script:TeamsObj.ContainsKey($me)) { throw "$me failed (test)" }
                    $script:TeamsObj[$me]
                } } $n
        }
        function script:Collect { param([hashtable] $Objects)
            Clear-TPState
            & $script:Mod { param($o) $script:TeamsObj = $o } $Objects
            Invoke-TPCollectTeams | Out-Null
        }
        function script:Verdict { param([string] $Fn, [string] $Cid) & $Fn | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[-1] }
        function script:Meeting { param([string] $Id, [bool] $Give) [pscustomobject]@{ Identity = $Id; AllowExternalParticipantGiveRequestControl = $Give; AutoAdmittedUsers = 'EveryoneInCompanyExcludingGuests'; AllowAnonymousUsersToJoinMeeting = $false } }
        # A user as Get-CsOnlineUser -Properties returns one: every requested property
        # present, $null where nothing is directly assigned.
        function script:User { param($Meeting = $null, $Messaging = $null, $External = $null, $Events = $null, $Deleted = $null)
            [pscustomobject]@{ Identity = [guid]::NewGuid().ToString(); UserPrincipalName = "user$(Get-Random)@contoso.com"
                TeamsMeetingPolicy = $Meeting; TeamsMessagingPolicy = $Messaging; ExternalAccessPolicy = $External; TeamsEventsPolicy = $Events
                TeamsMeetingBroadcastPolicy = $null; SoftDeletionTimestamp = $Deleted }
        }
        # An external access policy as Get-CsExternalAccessPolicy returns it: Microsoft's defaults
        # (federation on, following the tenant configuration) with the given overrides.
        function script:Ext { param([string] $Id, [hashtable] $Set = @{})
            $h = [ordered]@{ Identity = $Id; EnableFederationAccess = $true; EnableTeamsConsumerAccess = $true; EnableTeamsConsumerInbound = $true
                             CommunicationWithExternalOrgs = 'OrganizationDefault'; AllowedExternalDomains = @(); BlockedExternalDomains = @() }
            foreach ($k in $Set.Keys) { $h[$k] = $Set[$k] }
            [pscustomobject]$h
        }
        # Global passes TMS-1.4; 'Tag:Sales' fails it. Nobody assigned anything.
        function script:Base {
            @{
                'Get-CsTenantFederationConfiguration' = [pscustomobject]@{ AllowFederatedUsers = $true; AllowTeamsConsumer = $true; AllowTeamsConsumerInbound = $true; AllowedDomains = [pscustomobject]@{}; BlockedDomains = @() }
                'Get-CsTeamsMeetingConfiguration' = [pscustomobject]@{ DisableAnonymousJoin = $false }
                'Get-CsTeamsMeetingPolicy' = @((Meeting 'Global' $false), (Meeting 'Tag:Sales' $true))
                'Get-CsTeamsMessagingPolicy' = @([pscustomobject]@{ Identity = 'Global'; AllowSecurityEndUserReporting = $true }, [pscustomobject]@{ Identity = 'Tag:Quiet'; AllowSecurityEndUserReporting = $false })
                'Get-CsExternalAccessPolicy' = @((Ext 'Global' @{ EnableTeamsConsumerInbound = $false }), (Ext 'Tag:Open' @{ EnableTeamsConsumerInbound = $true }))
                'Get-CsTeamsEventsPolicy' = @([pscustomobject]@{ Identity = 'Global'; AllowWebinars = 'Disabled'; EventAccessType = 'Everyone'; AllowTownhalls = 'Disabled'; TownhallEventAttendeeAccess = 'Everyone' },
                                              [pscustomobject]@{ Identity = 'Tag:Marketing'; AllowWebinars = 'Enabled'; EventAccessType = 'Everyone'; AllowTownhalls = 'Enabled'; TownhallEventAttendeeAccess = 'Everyone' })
                'Get-CsOnlineUser' = @((User), (User))
                'Get-CsGroupPolicyAssignment' = @()
            }
        }
        function script:Give { (Verdict 'Test-TPControlTeams' 'TMS-1.4') }
    }
    AfterAll {
        foreach ($n in $script:Cmds) { & $script:Mod { param($n) Remove-Item -Path "function:script:$n" -ErrorAction SilentlyContinue } $n }
        Clear-TPState
    }

    # Federation is decided per user: an external access policy can turn it off for its users,
    # and CommunicationWithExternalOrgs follows the tenant (OrganizationDefault) or names its own
    # rule. Learn ("Manage external meetings and chat ..."): a custom policy's domain rule "takes
    # precedence over organization settings"; with AllowFederatedUsers = False "the granular domain
    # controls defined in your policies don't work"; Global is always "Use organization settings".
    Context 'TMS-1.1 / TMS-2.7 / TMS-4.3 judge every external access policy in force' {
        It 'federation off in a policy does not excuse an open tenant setting (CIS 8.2.1 audits it); an assigned policy following the tenant is named' {
            $o = Base
            $o['Get-CsExternalAccessPolicy'] = @((Ext 'Global' @{ EnableFederationAccess = $false }), (Ext 'Tag:Partners'))
            Collect $o
            $f = Verdict 'Test-TPControlTeams' 'TMS-1.1'
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'EnableFederationAccess = False; tenant: all external domains allowed'
            $o['Get-CsTenantFederationConfiguration'].AllowedDomains = @([pscustomobject]@{ AllowedDomain = 'partner.com' })
            Collect $o
            (Verdict 'Test-TPControlTeams' 'TMS-1.1').State | Should -Be 'Satisfied'
            $o = Base
            $o['Get-CsExternalAccessPolicy'] = @((Ext 'Global' @{ EnableFederationAccess = $false }), (Ext 'Tag:Partners'))
            $o['Get-CsOnlineUser'] = @((User -External 'Partners'), (User))
            Collect $o
            $f = Verdict 'Test-TPControlTeamsExternalChat' 'TMS-2.7'
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'Partners \(assigned directly to 1 user'
        }
        It 'an allow-list tenant with an assigned policy whose own rule allows every domain is a Gap: the policy''s rule takes precedence (was: not assessed)' {
            $o = Base
            $o['Get-CsTenantFederationConfiguration'].AllowedDomains = @([pscustomobject]@{ AllowedDomain = 'partner.com' })
            $o['Get-CsExternalAccessPolicy'] = @((Ext 'Global'), (Ext 'Tag:Wide' @{ CommunicationWithExternalOrgs = 'AllowAllExternalDomains' }))
            $o['Get-CsOnlineUser'] = @((User -External 'Wide'), (User))
            Collect $o
            $f = Verdict 'Test-TPControlTeamsFederationAllowlist' 'TMS-4.3'
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'AllowAllExternalDomains .*takes precedence over the tenant configuration'
            $f.Detail | Should -Match 'Wide \(assigned directly to 1 user'
            (Verdict 'Test-TPControlTeams' 'TMS-1.1').State | Should -Be 'Gap'
            (Verdict 'Test-TPControlTeamsExternalChat' 'TMS-2.7').State | Should -Not -Be 'Satisfied'
        }
        It 'with AllowFederatedUsers = False a policy''s own domain rule has no effect, so the tenant decides (was: not assessed)' {
            $o = Base
            $o['Get-CsTenantFederationConfiguration'].AllowFederatedUsers = $false
            $o['Get-CsExternalAccessPolicy'] = @((Ext 'Global'), (Ext 'Tag:Wide' @{ CommunicationWithExternalOrgs = 'AllowAllExternalDomains' }))
            $o['Get-CsOnlineUser'] = @((User -External 'Wide'), (User))
            Collect $o
            $f = Verdict 'Test-TPControlTeamsFederationAllowlist' 'TMS-4.3'
            $f.State  | Should -Be 'Satisfied'
            (Verdict 'Test-TPControlTeams' 'TMS-1.1').State | Should -Be 'Satisfied'
        }
        It 'a block-list tenant with an assigned allow-all policy is a Gap, not Partial (was: Partial, the policy listed as not read)' {
            $o = Base
            $o['Get-CsTenantFederationConfiguration'].BlockedDomains = @([pscustomobject]@{ Domain = 'bad.com' })
            $o['Get-CsExternalAccessPolicy'] = @((Ext 'Global'), (Ext 'Tag:Wide' @{ CommunicationWithExternalOrgs = 'AllowAllExternalDomains' }))
            $o['Get-CsOnlineUser'] = @((User -External 'Wide'), (User))
            Collect $o
            $f = Verdict 'Test-TPControlTeamsFederationAllowlist' 'TMS-4.3'
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Not -Match 'not returned'
        }
        It 'a Global policy returning its own domain rule is undocumented and not assessed, and the reason does not claim the setting was missing' {
            $o = Base
            $o['Get-CsTenantFederationConfiguration'].AllowedDomains = @([pscustomobject]@{ AllowedDomain = 'partner.com' })
            $o['Get-CsExternalAccessPolicy'] = @((Ext 'Global' @{ CommunicationWithExternalOrgs = 'AllowAllExternalDomains' }))
            Collect $o
            $f = Verdict 'Test-TPControlTeamsFederationAllowlist' 'TMS-4.3'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'on the Global policy'
            $f.Detail | Should -Match 'not returned, or its effect is not documented'
        }
        It 'a policy rule that agrees with the tenant passes; CommunicationWithExternalOrgs not returned is not assessed' {
            $o = Base
            $o['Get-CsTenantFederationConfiguration'].AllowedDomains = @([pscustomobject]@{ AllowedDomain = 'partner.com' })
            $o['Get-CsExternalAccessPolicy'] = @((Ext 'Global'), (Ext 'Tag:Two' @{ CommunicationWithExternalOrgs = 'AllowSpecificExternalDomains'; AllowedExternalDomains = @('a.com', 'b.com') }))
            $o['Get-CsOnlineUser'] = @((User -External 'Two'), (User))
            Collect $o
            (Verdict 'Test-TPControlTeams' 'TMS-1.1').State | Should -Be 'Satisfied'
            $o['Get-CsExternalAccessPolicy'] = @([pscustomobject]@{ Identity = 'Global'; EnableFederationAccess = $true })
            Collect $o
            $f = Verdict 'Test-TPControlTeams' 'TMS-1.1'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'CommunicationWithExternalOrgs not returned'
        }
    }
    It 'collects every instance, keeps Global as the section and counts assignments per policy name' {
        $o = Base; $o['Get-CsOnlineUser'] = @((User -Meeting 'Sales'), (User))
        Collect $o
        $raw = Get-TPRawData -Key 'Teams'
        $raw.Data.SectionStatus.MeetingPolicy | Should -Be 'Collected'
        $raw.Data.MeetingPolicy.AllowExternalParticipantGiveRequestControl | Should -BeFalse -Because 'Data.MeetingPolicy stays the Global policy'
        @($raw.Data.PolicyInstances.MeetingPolicy).Identity | Should -Be @('Global', 'Tag:Sales')
        $raw.Data.PolicyAssignments.Direct.MeetingPolicy['Sales'] | Should -Be 1
        $raw.Data.SectionStatus.UserPolicyAssignments | Should -Be 'Collected'
        $raw.Data.SectionStatus.GroupPolicyAssignments | Should -Be 'Collected'
    }
    It 'reads a switch deserialized as the string ''False'' as False, and an absent one as not read (never a [bool] cast)' {
        $o = Base
        $o['Get-CsTeamsMeetingPolicy'] = @([pscustomobject]@{ Identity = 'Global'; AllowExternalParticipantGiveRequestControl = 'False'; AutoAdmittedUsers = 'EveryoneInCompanyExcludingGuests'; AllowAnonymousUsersToJoinMeeting = 'False' })
        Collect $o
        (Get-TPRawData -Key 'Teams').Data.MeetingPolicy.AllowExternalParticipantGiveRequestControl | Should -BeFalse
        (Give).State | Should -Be 'Satisfied' -Because '[bool]''False'' is $true, which read this passing Global policy as failing'
        $o['Get-CsTeamsMeetingPolicy'] = @([pscustomobject]@{ Identity = 'Global'; AutoAdmittedUsers = 'EveryoneInCompanyExcludingGuests' })
        Collect $o
        (Get-TPRawData -Key 'Teams').Data.MeetingPolicy.AllowExternalParticipantGiveRequestControl | Should -BeNullOrEmpty
        (Give).State | Should -Be 'NotApplicable' -Because 'an absent switch is not read, never off'
    }
    It 'keeps counts only: no user name or address reaches the raw data' {
        $o = Base; $o['Get-CsOnlineUser'] = @((User -Meeting 'Sales'), (User))
        Collect $o
        $json = (Get-TPRawData -Key 'Teams') | ConvertTo-Json -Depth 12
        $json | Should -Not -Match '@contoso\.com'
        foreach ($u in $o['Get-CsOnlineUser']) { $json | Should -Not -Match ([regex]::Escape($u.Identity)) }
    }
    It 'an assigned failing policy is the Gap though Global passes (was: Satisfied from Global)' {
        $o = Base; $o['Get-CsOnlineUser'] = @((User -Meeting 'Sales'), (User))
        Collect $o
        $f = Give
        $f.State  | Should -Be 'Gap'
        $f.Detail | Should -Match 'Sales \(assigned directly to 1 user'
        $f.Remediation | Should -Match 'Policies to change: Sales'
    }
    It 'a policy assigned only through a group is in force' {
        $o = Base; $o['Get-CsGroupPolicyAssignment'] = @([pscustomobject]@{ GroupId = [guid]::NewGuid().ToString(); PolicyType = 'TeamsMeetingPolicy'; PolicyName = 'Sales'; Rank = 1 })
        Collect $o
        $f = Give
        $f.State  | Should -Be 'Gap'
        $f.Detail | Should -Match 'Sales \(assigned to 1 group\(s\), direct members only'
    }
    It 'a lower-ranked group assignment is still in force: membership is not read, so it may govern someone' {
        # The shape Get-CsGroupPolicyAssignment returns (Learn): GroupId, PolicyType, PolicyName, Rank, CreatedTime, CreatedBy.
        $o = Base; $o['Get-CsGroupPolicyAssignment'] = @(
            [pscustomobject]@{ GroupId = [guid]::NewGuid().ToString(); PolicyType = 'TeamsMeetingPolicy'; PolicyName = 'Global'; Rank = 1; CreatedTime = '10/29/2019 3:57:27 AM'; CreatedBy = [guid]::NewGuid().ToString() },
            [pscustomobject]@{ GroupId = [guid]::NewGuid().ToString(); PolicyType = 'TeamsMeetingPolicy'; PolicyName = 'Sales'; Rank = 2; CreatedTime = '11/2/2019 12:14:41 AM'; CreatedBy = [guid]::NewGuid().ToString() })
        Collect $o
        (Give).State | Should -Be 'Gap' -Because 'a rank-2 assignment governs every direct member who holds no rank-1 assignment'
    }
    It 'an unassigned instance (a preset) governs nobody and is not judged once assignments are read' {
        $o = Base; Collect $o
        $f = Give
        $f.State  | Should -Be 'Satisfied'
        $f.Detail | Should -Match 'govern nobody: Sales'
    }
    It 'a policy assigned only to a soft-deleted user governs nobody' {
        $o = Base; $o['Get-CsOnlineUser'] = @((User -Meeting 'Sales' -Deleted '2026-11-01T00:00:00Z'), (User))
        Collect $o
        (Give).State | Should -Be 'Satisfied'
    }
    It 'reads a user''s policy as a string with or without Tag:, or as a UserPolicyDefinition object' {
        foreach ($shape in @('Sales', 'Tag:Sales', [pscustomobject]@{ Name = 'Sales'; Authority = 'Tenant' }, [pscustomobject]@{ Name = 'Tag:Sales' })) {
            $o = Base; $o['Get-CsOnlineUser'] = @((User -Meeting $shape), (User))
            Collect $o
            (Give).State | Should -Be 'Gap' -Because "the policy value shape $($shape | ConvertTo-Json -Compress)"
        }
    }

    Context 'Global alone can never pass when the assignments were not read' {
        It 'direct assignments unread (Get-CsOnlineUser failed): a failing instance that may apply leaves it not assessed' {
            $o = Base; $o.Remove('Get-CsOnlineUser'); Collect $o
            (Get-TPRawData -Key 'Teams').Data.SectionStatus.UserPolicyAssignments | Should -Be 'Failed'
            $f = Give
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'may govern users and do not pass: Sales'
        }
        It 'group assignments unread (Get-CsGroupPolicyAssignment failed): the same' {
            $o = Base; $o.Remove('Get-CsGroupPolicyAssignment'); Collect $o
            (Give).State | Should -Be 'NotApplicable'
        }
        # Codex review on #344: an assignment one read confirms is evidence even when
        # the other read failed; only "assigned to nobody" needs both reads.
        It 'a direct assignment confirmed while group assignments are unread is the Gap (was: not assessed)' {
            $o = Base; $o.Remove('Get-CsGroupPolicyAssignment'); $o['Get-CsOnlineUser'] = @((User -Meeting 'Sales'), (User)); Collect $o
            $f = Give
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'Sales \(assigned directly to 1 user\(s\); group assignments not read\)'
        }
        It 'a group assignment confirmed while direct assignments are unread is the Gap' {
            $o = Base; $o.Remove('Get-CsOnlineUser')
            $o['Get-CsGroupPolicyAssignment'] = @([pscustomobject]@{ GroupId = [guid]::NewGuid().ToString(); PolicyType = 'TeamsMeetingPolicy'; PolicyName = 'Sales'; Rank = 1 })
            Collect $o
            $f = Give
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'direct assignments not read'
        }
        It 'a policy property no user returned is unread for that type, never "nobody assigned"' {
            $o = Base; $o['Get-CsOnlineUser'] = @([pscustomobject]@{ Identity = 'a'; UserPrincipalName = 'a@contoso.com'; TeamsMessagingPolicy = $null })
            Collect $o
            (Get-TPRawData -Key 'Teams').Data.PolicyAssignments.Direct.MeetingPolicy | Should -BeNullOrEmpty
            (Give).State | Should -Be 'NotApplicable'
        }
        It 'no users returned is a failed read' {
            $o = Base; $o['Get-CsOnlineUser'] = @(); Collect $o
            (Get-TPRawData -Key 'Teams').Data.SectionStatus.UserPolicyAssignments | Should -Be 'Failed'
            (Give).State | Should -Be 'NotApplicable'
        }
        It 'with every instance passing it is a pass: no policy that could apply falls short' {
            $o = Base; $o.Remove('Get-CsOnlineUser'); $o['Get-CsTeamsMeetingPolicy'] = @((Meeting 'Global' $false), (Meeting 'Tag:Sales' $false)); Collect $o
            $f = Give
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'Assignments were not read'
        }
        It 'a failing Global is the Gap whatever the assignments: it governs every user without another assignment' {
            $o = Base; $o.Remove('Get-CsOnlineUser'); $o['Get-CsTeamsMeetingPolicy'] = @((Meeting 'Global' $true)); Collect $o
            $f = Give
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'Global \(org-wide default'
        }
        It 'a results file from before the instances were read: Global passing is not assessed, Global failing is the Gap' {
            foreach ($case in @(@($false, 'NotApplicable'), @($true, 'Gap'))) {
                Clear-TPState
                Set-TPRawData -Key 'Teams' -Data @{ Success = $true; Data = @{ MeetingPolicy = @{ AllowExternalParticipantGiveRequestControl = $case[0] }; SectionStatus = @{ MeetingPolicy = 'Collected' } } }
                (Give).State | Should -Be $case[1]
            }
            Clear-TPState
            Set-TPRawData -Key 'Teams' -Data @{ Success = $true; Data = @{ MeetingPolicy = @{ AllowExternalParticipantGiveRequestControl = $false }; SectionStatus = @{ MeetingPolicy = 'Collected' } } }
            (Give).Detail | Should -Match 'Global alone is never a pass'
        }
    }

    It 'a policy read without an Identity, or a read without Global, is a failed section, never "no policy"' {
        $o = Base; $o['Get-CsTeamsMeetingPolicy'] = @([pscustomobject]@{ AllowExternalParticipantGiveRequestControl = $false }); Collect $o
        (Get-TPRawData -Key 'Teams').Data.SectionStatus.MeetingPolicy | Should -Be 'Failed'
        (Give).State | Should -Be 'NotApplicable'
        $o = Base; $o['Get-CsTeamsMeetingPolicy'] = @((Meeting 'Tag:Sales' $false)); Collect $o
        (Get-TPRawData -Key 'Teams').Data.SectionStatus.MeetingPolicy | Should -Be 'Failed'
    }

    It 'the same rule holds for the messaging (TMS-5.6), external access (TMS-5.1) and events (TMS-4.4) policies' {
        $o = Base
        $o['Get-CsOnlineUser'] = @((User -Messaging 'Quiet' -External 'Open'), (User))
        $o['Get-CsGroupPolicyAssignment'] = @([pscustomobject]@{ GroupId = 'g1'; PolicyType = 'TeamsEventsPolicy'; PolicyName = 'Marketing'; Rank = 1 })
        Collect $o
        (Verdict 'Test-TPControlTeamsConsumerInbound' 'TMS-5.1').State | Should -Be 'Gap' -Because 'Open lets unmanaged accounts start a chat with its users'
        (Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4').State | Should -BeIn @('Gap') -Because 'Marketing opens webinars and town halls to anyone'
        $f = Verdict 'Test-TPControlTeamsSecurityReporting' 'TMS-5.6'
        $f.Detail | Should -Match 'Quiet'
        # Nothing assigned: the presets govern nobody.
        $o = Base; Collect $o
        (Verdict 'Test-TPControlTeamsConsumerInbound' 'TMS-5.1').State | Should -Be 'Satisfied'
        (Verdict 'Test-TPControlTeamsLiveEvents' 'TMS-4.4').State | Should -BeIn @('Satisfied', 'NotApplicable') -Because 'the broadcast policy is not stood in; within the live-events window it is unknown'
    }

    It 'TMS-5.5 judges the Global policy only: CIS 8.5.9 is recording off by default, and the default is Global' {
        $o = Base
        $o['Get-CsTeamsMeetingPolicy'] = @([pscustomobject]@{ Identity = 'Global'; AllowCloudRecording = $false }, [pscustomobject]@{ Identity = 'Tag:Recorders'; AllowCloudRecording = $true })
        $o['Get-CsOnlineUser'] = @((User -Meeting 'Recorders'), (User))
        Collect $o
        (Verdict 'Test-TPControlTeamsCloudRecording' 'TMS-5.5').State | Should -Be 'Satisfied'
    }

    # ── TMS-3.5: external meeting content sharing (meeting policy, per user) ──
    # Learn, "Prevent users from sharing content in external Teams meetings":
    # EnabledForAnyone (default) / EnabledForTrustedOrgs / Disabled.
    It 'TMS-3.5: an assigned policy that shares with any org is the Gap even when Global is restricted' {
        $o = Base
        $o['Get-CsTeamsMeetingPolicy'] = @(([pscustomobject]@{ Identity = 'Global'; ContentSharingInExternalMeetings = 'EnabledForTrustedOrgs' }),
                                           ([pscustomobject]@{ Identity = 'Tag:Sales'; ContentSharingInExternalMeetings = 'EnabledForAnyone' }))
        $o['Get-CsOnlineUser'] = @((User -Meeting 'Sales'), (User))
        Collect $o
        $f = Verdict 'Test-TPControlTeamsExternalContentSharing' 'TMS-3.5'
        $f.State  | Should -Be 'Gap'
        $f.Detail | Should -Match 'Sales'
        $f.CurrentValue | Should -Match 'EnabledForAnyone'
    }
    It 'TMS-3.5: Disabled and EnabledForTrustedOrgs in every policy in force pass' {
        $o = Base
        $o['Get-CsTeamsMeetingPolicy'] = @(([pscustomobject]@{ Identity = 'Global'; ContentSharingInExternalMeetings = 'Disabled' }),
                                           ([pscustomobject]@{ Identity = 'Tag:Sales'; ContentSharingInExternalMeetings = 'EnabledForTrustedOrgs' }))
        $o['Get-CsOnlineUser'] = @((User -Meeting 'Sales'), (User))
        Collect $o
        (Verdict 'Test-TPControlTeamsExternalContentSharing' 'TMS-3.5').State | Should -Be 'Satisfied'
    }
    It 'TMS-3.5: a value outside Microsoft''s documented set, or none, is not read, never a pass' {
        foreach ($val in @('SomethingNew', $null)) {
            $o = Base
            $g = [pscustomobject]@{ Identity = 'Global' }
            if ($null -ne $val) { $g | Add-Member -NotePropertyName ContentSharingInExternalMeetings -NotePropertyValue $val }
            $o['Get-CsTeamsMeetingPolicy'] = @($g)
            Collect $o
            (Verdict 'Test-TPControlTeamsExternalContentSharing' 'TMS-3.5').State | Should -Be 'NotApplicable'
        }
    }

    # ── TMS-1.7: anonymous app interaction (tenant-wide meeting configuration) ──
    # Learn, "Manage anonymous participant access": Set-CsTeamsMeetingConfiguration
    # -DisableAppInteractionForAnonymousUsers; anonymous users can interact by default.
    It 'TMS-1.7: anonymous users interacting with meeting apps (the default) is a Gap' {
        $o = Base; $o['Get-CsTeamsMeetingConfiguration'] = [pscustomobject]@{ DisableAnonymousJoin = $false; DisableAppInteractionForAnonymousUsers = $false }
        Collect $o
        $f = Verdict 'Test-TPControlTeamsAnonymousAppInteraction' 'TMS-1.7'
        $f.State | Should -Be 'Gap'
        $f.CurrentValue | Should -Match 'DisableAppInteractionForAnonymousUsers = False'
    }
    It 'TMS-1.7: app interaction off for anonymous users passes' {
        $o = Base; $o['Get-CsTeamsMeetingConfiguration'] = [pscustomobject]@{ DisableAnonymousJoin = $false; DisableAppInteractionForAnonymousUsers = $true }
        Collect $o
        (Verdict 'Test-TPControlTeamsAnonymousAppInteraction' 'TMS-1.7').State | Should -Be 'Satisfied'
    }
    It 'TMS-1.7: with anonymous join off for the organization the setting has nothing to act on' {
        $o = Base; $o['Get-CsTeamsMeetingConfiguration'] = [pscustomobject]@{ DisableAnonymousJoin = $true; DisableAppInteractionForAnonymousUsers = $false }
        Collect $o
        $f = Verdict 'Test-TPControlTeamsAnonymousAppInteraction' 'TMS-1.7'
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'DisableAnonymousJoin = True'
    }
    It 'TMS-1.7: the setting not returned, a string "False", and a failed read' {
        $o = Base; $o['Get-CsTeamsMeetingConfiguration'] = [pscustomobject]@{ DisableAnonymousJoin = $false }
        Collect $o
        (Verdict 'Test-TPControlTeamsAnonymousAppInteraction' 'TMS-1.7').State | Should -Be 'NotApplicable'
        $o = Base; $o['Get-CsTeamsMeetingConfiguration'] = [pscustomobject]@{ DisableAnonymousJoin = 'False'; DisableAppInteractionForAnonymousUsers = 'False' }
        Collect $o
        (Verdict 'Test-TPControlTeamsAnonymousAppInteraction' 'TMS-1.7').State | Should -Be 'Gap' -Because 'the text "False" is False, never a [bool] cast to True'
        $o = Base; $o.Remove('Get-CsTeamsMeetingConfiguration')
        Collect $o
        $f = Verdict 'Test-TPControlTeamsAnonymousAppInteraction' 'TMS-1.7'
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'not collected'
    }
}
