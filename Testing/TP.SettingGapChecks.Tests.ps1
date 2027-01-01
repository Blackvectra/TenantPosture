#Requires -Version 7.6
#
# TP.SettingGapChecks.Tests.ps1
#
# Purpose: pins seven checks added together, each from the raw shape Microsoft returns:
#   EXO-12.1  Direct Send rejected (Get-OrganizationConfig RejectDirectSend)
#   EXO-12.2  Outlook on the web attachments limited on unmanaged devices
#             (Get-OwaMailboxPolicy ConditionalAccessPolicy AND an enabled
#             Conditional Access policy that enforces it)
#   TMS-5.7   Teams chats do not invite external people as guests
#             (Get-CsTeamsMessagingPolicy UseB2BInvitesToAddExternalUsers)
#   SPO-5.8   Users cannot create SharePoint sites (Graph isSiteCreationEnabled)
#   AAD-18.1  Administrators cannot use self-service password reset
#             (authorizationPolicy allowedToUseSSPR)
#   AAD-18.2  No account left on per-user MFA (beta authentication/requirements)
#   AAD-18.3  Administrator accounts hold no application license (AAD-Users joined
#             to AAD-DirectoryRoles and the tenant's subscriptions)
# A value that was not returned, a failed read, a capped read and a results file
# from before the read are not assessed, never a pass.
#
# Data keys consumed: synthetic contoso data only. Graph scopes / cmdlets: none
# (cmdlets and Invoke-TPGraphRequest are replaced in the module).

Describe 'Setting gap checks' {

    BeforeAll {
        $script:RepoRoot = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        function script:Raw { param([hashtable] $Data) [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-12-31T00:00:00Z'; Success = $true; Data = $Data } }
        function script:Verdict { param([string] $Fn, [string] $Cid) & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[-1] }
        function script:Inject { param([string] $Name, [scriptblock] $Body)
            & $script:Mod { param($n, $b) Set-Item -Path "function:script:$n" -Value $b.Ast.GetScriptBlock() } $Name $Body }
        function script:Remove { param([string] $Name)
            & $script:Mod { param($n) Remove-Item -Path "function:$n" -ErrorAction SilentlyContinue } $Name }
        # An enabled Conditional Access policy in the collector's stored shape.
        function script:Pol {
            param([string] $Name = 'p', [string] $State = 'enabled', [string[]] $Users = @('All'), [string[]] $ExUsers = @(), [string[]] $Apps = @('Office365'),
                  [string[]] $ExApps = @(), [string[]] $ClientApps = @('all'), [string[]] $Grant = @(), [string] $Op = 'OR', $Restrict = $null, [string] $FilterMode = '', [string] $FilterRule = '', [bool] $AppFilter = $false)
            @{ Id = $Name; DisplayName = $Name; State = $State
               Conditions = @{ ClientAppTypes = $ClientApps; SignInRiskLevels = @(); UserRiskLevels = @(); AuthFlows = @(); Platforms = @(); ExcludePlatforms = @()
                               Users = @{ IncludeUsers = $Users; IncludeGroups = @(); IncludeRoles = @(); ExcludeUsers = $ExUsers; ExcludeGroups = @(); ExcludeRoles = @()
                                          IncludeGuestsOrExternalUsers = $null; ExcludeGuestsOrExternalUsers = $null }
                               Applications = @{ Include = $Apps; Exclude = $ExApps; UserActions = @(); ApplicationFilterPresent = $AppFilter }
                               Locations = @{ Include = @(); Exclude = @() }; Devices = @{ FilterMode = $FilterMode; FilterRule = $FilterRule } }
               GrantControls = @{ Operator = $Op; BuiltInControls = $Grant; CustomControls = @(); AuthStrengthId = ''; TermsOfUse = @() }
               SessionControls = @{ ApplicationEnforcedRestrictions = $Restrict } }
        }
    }
    BeforeEach { Clear-TPState }
    AfterAll   { Clear-TPState }

    Context 'EXO-12.1 Direct Send rejected' {
        # Learn, "How to set up a multifunction device or application to send email":
        # with Direct Send, "Messages are just like anonymous email from the internet".
        AfterEach { Remove 'Get-OrganizationConfig' }
        It 'reads RejectDirectSend as returned: <Raw> is <State>' -ForEach @(
            @{ Raw = $true; State = 'Satisfied' }, @{ Raw = $false; State = 'Gap' }, @{ Raw = 'False'; State = 'Gap' }
        ) {
            & $script:Mod { param($v) $script:TestReject = $v } $Raw
            Inject 'Get-OrganizationConfig' { [pscustomobject]@{ Name = 'contoso'; AuditDisabled = $false; RejectDirectSend = $script:TestReject } }
            Invoke-TPCollectEXOMailboxConfig 3>$null | Out-Null
            $f = Verdict 'Test-TPControlEXODirectSend' 'EXO-12.1'
            $f.State | Should -Be $State
            $f.CurrentValue | Should -Match 'RejectDirectSend = '
        }
        It 'a property Exchange did not return is not assessed' {
            Inject 'Get-OrganizationConfig' { [pscustomobject]@{ Name = 'contoso'; AuditDisabled = $false } }
            Invoke-TPCollectEXOMailboxConfig 3>$null | Out-Null
            $f = Verdict 'Test-TPControlEXODirectSend' 'EXO-12.1'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'not returned'
        }
        It 'a failed read, and no Exchange data at all, are not assessed' {
            Inject 'Get-OrganizationConfig' { throw 'denied' }
            Invoke-TPCollectEXOMailboxConfig 3>$null | Out-Null
            (Verdict 'Test-TPControlEXODirectSend' 'EXO-12.1').State | Should -Be 'NotApplicable'
            Clear-TPState
            (Verdict 'Test-TPControlEXODirectSend' 'EXO-12.1').State | Should -Be 'NotApplicable'
        }
    }

    Context 'EXO-12.2 Outlook on the web attachments on unmanaged devices' {
        BeforeAll {
            function script:Owa { param([object[]] $Policies, [object[]] $Ca = @(), $Sd = $false)
                Set-TPRawData -Key 'EXO-MailboxConfig' -Data (Raw @{ OwaMailboxPolicies = $Policies; SectionStatus = @{ OwaMailboxPolicies = 'Collected' } })
                Set-TPRawData -Key 'AAD-CAPolicies' -Data (Raw @{ Policies = $Ca })
                Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Raw @{ SecurityDefaults = @{ IsEnabled = $Sd } })
                Verdict 'Test-TPControlEXOOwaUnmanagedAttachments' 'EXO-12.2' }
            function script:Mbx { param([string] $Value = 'ReadOnly', [string] $Name = 'OwaMailboxPolicy-Default') @{ Name = $Name; IsDefault = ($Name -like '*Default'); AdditionalStorageProvidersAvailable = $false; ConditionalAccessPolicy = $Value } }
        }
        It 'the collector keeps the value, and an omitted one is $null' {
            Inject 'Get-OwaMailboxPolicy' {
                [pscustomobject]@{ Name = 'OwaMailboxPolicy-Default'; IsDefault = $true; ConditionalAccessPolicy = 'ReadOnly' }
                [pscustomobject]@{ Name = 'Old'; IsDefault = $false } }
            try {
                $p = (Invoke-TPCollectEXOMailboxConfig 3>$null).Data.OwaMailboxPolicies
                $p[0].ConditionalAccessPolicy | Should -Be 'ReadOnly'
                $null -eq $p[1].ConditionalAccessPolicy | Should -BeTrue
            } finally { Remove 'Get-OwaMailboxPolicy' }
        }
        It '<Value> with an app-enforced policy for all users is Satisfied' -ForEach @(@{ Value = 'ReadOnly' }, @{ Value = 'ReadOnlyPlusAttachmentsBlocked' }) {
            (Owa @(Mbx $Value) @(Pol -Restrict $true)).State | Should -Be 'Satisfied'
        }
        It 'Off (the default) is a Gap even with the app-enforced policy on' {
            $f = Owa @(Mbx 'Off') @(Pol -Restrict $true)
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'OwaMailboxPolicy-Default'
        }
        It 'the mailbox setting alone is a Gap: nothing enforces it without Conditional Access' {
            $f = Owa @(Mbx 'ReadOnly') @()
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'app-enforced restrictions'
        }
        It 'a report-only, SharePoint-only or Exchange-excluding policy enforces nothing here' {
            (Owa @(Mbx) @(Pol -Restrict $true -State 'enabledForReportingButNotEnforced')).State | Should -Be 'Gap'
            (Owa @(Mbx) @(Pol -Restrict $true -Apps '00000003-0000-0ff1-ce00-000000000000')).State | Should -Be 'Gap'
            (Owa @(Mbx) @(Pol -Restrict $true -Apps 'All' -ExApps '00000002-0000-0ff1-ce00-000000000000')).State | Should -Be 'Gap'
        }
        It 'Exchange Online named on its own counts' {
            (Owa @(Mbx) @(Pol -Restrict $true -Apps '00000002-0000-0ff1-ce00-000000000000')).State | Should -Be 'Satisfied'
        }
        It 'a policy for some users only is not all-user coverage' {
            (Owa @(Mbx) @(Pol -Restrict $true -Users 'u1')).State | Should -Be 'Gap'
        }
        It 'an account every policy excludes is Partial and named' {
            $f = Owa @(Mbx) @(Pol -Restrict $true -ExUsers 'u1')
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match 'user:u1'
        }
        It 'another mailbox policy left Off is Partial and named' {
            $f = Owa @((Mbx), (Mbx 'Off' 'Reception')) @(Pol -Restrict $true)
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match 'Reception'
        }
        It 'a policy that requires a managed device keeps unmanaged ones out, whatever the mailbox setting' {
            $f = Owa @(Mbx 'Off') @(Pol -Grant 'compliantDevice', 'domainJoinedDevice')
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'compliant or hybrid-joined'
            (Owa @(Mbx 'Off') @(Pol -Grant 'compliantDevice', 'mfa')).State | Should -Be 'Gap' -Because 'MFA alone still lets an unmanaged device in'
        }
        It 'a device filter that only sets managed devices aside does not narrow it' {
            (Owa @(Mbx) @(Pol -Restrict $true -FilterMode 'exclude' -FilterRule 'device.isCompliant -eq True -or device.trustType -eq "ServerAD"')).State | Should -Be 'Satisfied'
            (Owa @(Mbx) @(Pol -Restrict $true -FilterMode 'include' -FilterRule 'device.model -eq "Kiosk"')).State | Should -Be 'Gap'
        }
        # Graph v1.0 conditionalAccessApplications: applicationFilter "defines the
        # dynamic-application-syntax rule to include/exclude cloud applications" by
        # custom security attributes, which are not read, so whether Exchange Online
        # is inside such a policy is unknown: never a pass, never a Gap.
        It 'a policy with an application filter is not assessed: whether it reaches Exchange Online is unknown' {
            foreach ($p in @((Pol -Name 'filtered' -Restrict $true -Apps 'All' -AppFilter $true), (Pol -Name 'filtered' -Grant 'compliantDevice' -Apps 'All' -AppFilter $true),
                             (Pol -Name 'filtered' -Restrict $true -Apps @() -AppFilter $true))) {
                $f = Owa @(Mbx) @($p)
                $f.State | Should -Be 'NotApplicable'
                $f.Detail | Should -Match "'filtered'.*application filter"
            }
            (Owa @(Mbx 'Off') @(Pol -Grant 'compliantDevice' -Apps 'All' -AppFilter $true)).State | Should -Be 'NotApplicable' -Because 'it may keep unmanaged devices out whatever the mailbox policy says'
        }
        It 'a filtered policy hides no shortfall that holds even if it reaches Exchange Online' {
            (Owa @(Mbx 'Off') @(Pol -Restrict $true -Apps 'All' -AppFilter $true)).State | Should -Be 'Gap'
            (Owa @(Mbx) @(Pol -Restrict $true -Apps 'All' -AppFilter $true -Users 'u1')).State | Should -Be 'Gap'
            $f = Owa @(Mbx) @(Pol -Restrict $true -Apps 'All' -AppFilter $true -ExUsers 'u1')
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match 'user:u1'
        }
        It 'a filtered policy that may cover the account another policy excludes leaves it not assessed, with what was verified' {
            $f = Owa @(Mbx) @((Pol -Name 'plain' -Restrict $true -ExUsers 'u1'), (Pol -Name 'filtered' -Restrict $true -Apps 'All' -AppFilter $true))
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'by: plain'
            $f.Detail | Should -Match "'filtered'.*application filter"
        }
        It 'a filtered policy beside one that covers everyone changes nothing' {
            (Owa @(Mbx) @((Pol -Restrict $true), (Pol -Name 'filtered' -Restrict $true -Apps 'All' -AppFilter $true))).State | Should -Be 'Satisfied'
        }
        It 'the setting not returned (or a results file from before it) is not assessed' {
            $f = Owa @(@{ Name = 'OwaMailboxPolicy-Default'; IsDefault = $true }) @(Pol -Restrict $true)
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'not returned'
        }
        It 'Conditional Access not read is not assessed' {
            Set-TPRawData -Key 'EXO-MailboxConfig' -Data (Raw @{ OwaMailboxPolicies = @(Mbx); SectionStatus = @{ OwaMailboxPolicies = 'Collected' } })
            (Verdict 'Test-TPControlEXOOwaUnmanagedAttachments' 'EXO-12.2').State | Should -Be 'NotApplicable'
        }
        It 'beside Security Defaults no Conditional Access policy is in force, so it is a Gap' {
            $f = Owa @(Mbx) @(Pol -Restrict $true -State 'disabled') $true
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match '^Security Defaults is enabled'
        }
    }

    Context 'TMS-5.7 Teams chats do not invite external people as guests' {
        # Learn, "Chat with people not using Teams": "Non-Microsoft 365 users are invited
        # and created as B2B guests in your tenant". Default True.
        BeforeAll {
            function script:Teams { param([object[]] $Policies, [string] $Invites = 'everyone')
                & $script:Mod { param($p) $script:TestMsg = $p } $Policies
                Inject 'Get-CsTeamsMessagingPolicy' { $script:TestMsg }
                Inject 'Get-CsOnlineUser' { param($Properties) [pscustomobject]@{ TeamsMeetingPolicy = $null; TeamsMessagingPolicy = 'Sales'; ExternalAccessPolicy = $null; TeamsEventsPolicy = $null; TeamsMeetingBroadcastPolicy = $null; SoftDeletionTimestamp = $null } }
                Inject 'Get-CsGroupPolicyAssignment' { }
                try { Invoke-TPCollectTeams 3>$null | Out-Null } finally { 'Get-CsTeamsMessagingPolicy', 'Get-CsOnlineUser', 'Get-CsGroupPolicyAssignment' | ForEach-Object { Remove $_ } }
                if ($Invites) { Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Raw @{ AuthorizationPolicy = @{ AllowInvitesFrom = $Invites } }) }
                Verdict 'Test-TPControlTeamsChatGuestInvites' 'TMS-5.7' }
            function script:Msg { param([string] $Id, $Value) [pscustomobject]@{ Identity = $Id; AllowSecurityEndUserReporting = $true; UseB2BInvitesToAddExternalUsers = $Value } }
        }
        It 'off everywhere is Satisfied, on in Global is a Gap' {
            (Teams @(Msg 'Global' $false)).State | Should -Be 'Satisfied'
            (Teams @(Msg 'Global' $true)).State | Should -Be 'Gap'
            (Teams @(Msg 'Global' 'True')).State | Should -Be 'Gap'
        }
        It 'on in a policy a user is assigned is a Gap that names it' {
            $f = Teams @((Msg 'Global' $false), (Msg 'Tag:Sales' $true))
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'Sales'
        }
        It 'a module too old to return the setting is not assessed' {
            $f = Teams @([pscustomobject]@{ Identity = 'Global'; AllowSecurityEndUserReporting = $true })
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'UseB2BInvitesToAddExternalUsers not returned'
        }
        It 'on, but with guest invitations blocked for everyone in Entra, no chat can invite a guest' {
            $f = Teams @(Msg 'Global' $true) 'none'
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'allowInvitesFrom = none'
        }
        It 'an unread invitation setting never excuses the Gap' {
            (Teams @(Msg 'Global' $true) 'unknown').State | Should -Be 'Gap'
            (Teams @(Msg 'Global' $true) '').State | Should -Be 'Gap'
        }
    }

    Context 'SPO-5.8 Users cannot create SharePoint sites' {
        # Learn, sharepointSettings: isSiteCreationEnabled "Indicates whether users are allowed to create sites."
        It 'isSiteCreationEnabled <Value> is <State>' -ForEach @(@{ Value = $false; State = 'Satisfied' }, @{ Value = $true; State = 'Gap' }, @{ Value = $null; State = 'NotApplicable' }) {
            Set-TPRawData -Key 'SharePoint' -Data (Raw @{ TenantSettings = @{ IsSiteCreationEnabled = $Value } })
            (Verdict 'Test-TPControlSPOSiteCreation' 'SPO-5.8').State | Should -Be $State
        }
        It 'hiding only the button is not turning it off' {
            Set-TPRawData -Key 'SharePoint' -Data (Raw @{ TenantSettings = @{ IsSiteCreationEnabled = $true; IsSiteCreationUIEnabled = $false } })
            $f = Verdict 'Test-TPControlSPOSiteCreation' 'SPO-5.8'
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'hidden'
        }
        It 'no SharePoint data is not assessed' { (Verdict 'Test-TPControlSPOSiteCreation' 'SPO-5.8').State | Should -Be 'NotApplicable' }
    }

    Context 'AAD-18.1 Administrators cannot use self-service password reset' {
        # Learn, "Administrator reset policy differences": "By default, administrator
        # accounts are enabled for self-service password reset".
        It 'allowedToUseSSPR <Value> is <State>' -ForEach @(@{ Value = $false; State = 'Satisfied' }, @{ Value = $true; State = 'Gap' }, @{ Value = $null; State = 'NotApplicable' }) {
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Raw @{ AuthorizationPolicy = @{ AllowedToUseSSPR = $Value } })
            (Verdict 'Test-TPControlAADAdminSSPR' 'AAD-18.1').State | Should -Be $State
        }
        It 'no authorization policy is not assessed' {
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Raw @{ AuthorizationPolicy = $null })
            (Verdict 'Test-TPControlAADAdminSSPR' 'AAD-18.1').State | Should -Be 'NotApplicable'
        }
    }

    Context 'AAD-18.2 No account left on per-user MFA' {
        BeforeAll {
            # Users as Graph lists them; State maps an id to perUserMfaState, 'deny' or 'fail'.
            function script:PerUser { param([object[]] $Users, [hashtable] $State, [hashtable] $Params = @{}, [switch] $NoVerdict)
                & $script:Mod { param($u, $s) $script:TestUsers = $u; $script:TestState = $s; $script:TestCalls = [System.Collections.Generic.List[string]]::new() } $Users $State
                & $script:Mod { Set-Item -Path 'function:script:TPRealGraphRequest' -Value (Get-Item function:Invoke-TPGraphRequest).ScriptBlock }
                Inject 'Invoke-TPGraphRequest' {
                    param([string] $Uri, [string] $Method = 'GET', $Headers, $OutputType)
                    $script:TestCalls.Add("$Method $Uri")
                    if ($Uri -match '/v1\.0/users\?') { return @{ value = $script:TestUsers } }
                    if ($Uri -match '/beta/users/([^/]+)/authentication/requirements$') {
                        $s = $script:TestState[$Matches[1]]
                        if ($s -eq 'deny') { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
                        if ($s -eq 'fail') { throw 'Response status code does not indicate success: InternalServerError (Internal Server Error).' }
                        return @{ '@odata.context' = 'x'; perUserMfaState = $s }
                    }
                    throw "unexpected $Uri"
                }
                try { $script:LastRead = Invoke-TPCollectAADPerUserMfa @Params 3>$null }
                finally { & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value (Get-Item function:TPRealGraphRequest).ScriptBlock; Remove-Item function:TPRealGraphRequest } }
                if (-not $NoVerdict) { Verdict 'Test-TPControlAADPerUserMfa' 'AAD-18.2' } }
            function script:U { param([string] $Id, [string] $Type = 'Member', $On = $true) @{ id = $Id; userPrincipalName = "$Id@contoso.example"; userType = $Type; accountEnabled = $On } }
        }
        It 'every account disabled is Satisfied, guests included, with only GET requests' {
            $f = PerUser @((U 'a'), (U 'g' 'Guest')) @{ a = 'disabled'; g = 'disabled' }
            $f.State | Should -Be 'Satisfied'
            $f.CurrentValue | Should -Match '^0 of 2 '
            @(& $script:Mod { $script:TestCalls } | Where-Object { $_ -notmatch '^GET ' }) | Should -BeNullOrEmpty
        }
        It 'an account left <Value> is a Gap that names it, and nobody else is named' -ForEach @(@{ Value = 'enabled' }, @{ Value = 'enforced' }) {
            $f = PerUser @((U 'a'), (U 'b')) @{ a = 'disabled'; b = $Value }
            $f.State | Should -Be 'Gap'
            @($f.AffectedObjects).UserPrincipalName | Should -Be @('b@contoso.example')
            ($script:LastRead | ConvertTo-Json -Depth 8) | Should -Not -Match 'a@contoso' -Because 'an account with it off is counted, not stored'
        }
        It 'a guest left on is a Gap too' { (PerUser @((U 'a'), (U 'g' 'Guest')) @{ a = 'disabled'; g = 'enabled' }).State | Should -Be 'Gap' }
        It 'a read limit reached with nothing found is not assessed, never a pass' {
            $f = PerUser @((U 'a'), (U 'b')) @{ a = 'disabled'; b = 'enforced' } @{ MaxReads = 1 }
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match '1 of 2 account'
        }
        It 'a read limit reached after one was found is still a Gap that says how much was read' {
            $f = PerUser @((U 'a'), (U 'b')) @{ a = 'enforced'; b = 'disabled' } @{ MaxReads = 1 }
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match '1 of 2 account'
        }
        It 'the time limit stops the read the same way' {
            (PerUser @(U 'a') @{ a = 'disabled' } @{ MaxMinutes = 0 }).State | Should -Be 'NotApplicable'
            $script:LastRead.Data.StoppedBy | Should -Be 'TimeLimit'
        }
        It 'enabled members are read before guests and disabled accounts' {
            PerUser @((U 'off' 'Member' $false), (U 'g' 'Guest'), (U 'm')) @{ off = 'disabled'; g = 'disabled'; m = 'disabled' } -NoVerdict
            @(& $script:Mod { $script:TestCalls } | Where-Object { $_ -match 'requirements' } | ForEach-Object { ($_ -split '/')[5] }) | Should -Be @('m', 'g', 'off')
        }
        It 'a refused read stops at once and names the role needed' {
            $f = PerUser @((U 'a'), (U 'b')) @{ a = 'deny'; b = 'deny' }
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Authentication Policy Administrator'
            @(& $script:Mod { $script:TestCalls } | Where-Object { $_ -match 'requirements' }).Count | Should -Be 1
        }
        It 'a failed read, or a value Graph does not document, is not assessed' {
            (PerUser @((U 'a'), (U 'b')) @{ a = 'disabled'; b = 'fail' }).State | Should -Be 'NotApplicable'
            (PerUser @((U 'a'), (U 'b')) @{ a = 'disabled'; b = 'unknownFutureValue' }).State | Should -Be 'NotApplicable'
        }
        It 'no account returned, and no data at all, are not assessed' {
            (PerUser @() @{}).State | Should -Be 'NotApplicable'
            Clear-TPState
            (Verdict 'Test-TPControlAADPerUserMfa' 'AAD-18.2').State | Should -Be 'NotApplicable'
        }
    }

    Context 'AAD-18.3 Administrator accounts hold no application license' {
        BeforeAll {
            $script:GA = '62e90394-69f5-4237-9190-012177145e10'; $script:Reader = '88d8e3e3-8f55-4a1e-953a-9b9898b8876b'
            function script:Lic { param([string] $Sku, [string[]] $Off = @(), [switch] $NoPlans) $h = @{ skuId = $Sku }; if (-not $NoPlans) { $h.disabledPlans = $Off }; $h }
            # Subscriptions and users go through the real collectors' shapes.
            function script:Skus {
                @{ SkuPartNumber = 'SPE_E3'; SkuId = 'e3'; ServicePlans = @('EXCHANGE_S_ENTERPRISE', 'TEAMS1', 'AAD_PREMIUM'); ServicePlanIds = @{ EXCHANGE_S_ENTERPRISE = 'p-exo'; TEAMS1 = 'p-teams'; AAD_PREMIUM = 'p-aad' } }
                @{ SkuPartNumber = 'AAD_PREMIUM_P2'; SkuId = 'p2'; ServicePlans = @('AAD_PREMIUM_P2', 'EXCHANGE_S_FOUNDATION'); ServicePlanIds = @{ AAD_PREMIUM_P2 = 'p-p2'; EXCHANGE_S_FOUNDATION = 'p-found' } } }
            function script:Admins { param([hashtable] $Licenses, [object[]] $Assign, [object[]] $Eligible = @(), $Groups = @{}, [string] $EligStatus = 'Collected', [object[]] $SkuList = @(Skus), [scriptblock] $Edit)
                $users = @($Licenses.Keys | ForEach-Object { $l = @($Licenses[$_]); @{ Id = $_; UserPrincipalName = "$_@contoso.example"; UserType = 'Member'; AccountEnabled = $true; LicenseCount = $l.Count
                    AssignedLicensePlans = @($l | ForEach-Object { & $script:Mod { param($x) ConvertTo-TPAssignedLicensePlan -License $x } $_ }) } })
                if ($Edit) { foreach ($u in $users) { & $Edit $u } }
                Set-TPRawData -Key 'AAD-Users' -Data (Raw @{ Users = $users; SectionStatus = @{ Users = 'Collected' } })
                Set-TPRawData -Key 'AAD-Inventory' -Data (Raw @{ SubscribedSkus = $SkuList; InactiveSkuIds = @('old'); SectionStatus = @{ SubscribedSkus = 'Collected' } })
                Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Raw @{
                    RoleDefinitions = @(@{ Id = $script:GA; DisplayName = 'Global Administrator' }, @{ Id = $script:Reader; DisplayName = 'Directory Readers' })
                    RoleAssignments = $Assign; RoleEligibilitySchedules = $Eligible; RoleGroupMembers = $Groups
                    SectionStatus = @{ RoleAssignments = 'Collected'; RoleEligibilitySchedules = $EligStatus } })
                Verdict 'Test-TPControlAADAdminLicenses' 'AAD-18.3' }
            function script:Holds { param([string] $Id, [string] $Role = $script:GA, [string] $Type = '#microsoft.graph.user') @{ PrincipalId = $Id; PrincipalUPN = "$Id@contoso.example"; PrincipalType = $Type; RoleDefinitionId = $Role } }
        }
        It 'an administrator with a mailbox license is a Gap that names the account and the applications' {
            $f = Admins @{ adm = @(Lic 'e3') } @(Holds 'adm')
            $f.State | Should -Be 'Gap'
            @($f.AffectedObjects)[0].UserPrincipalName | Should -Be 'adm@contoso.example'
            @($f.AffectedObjects)[0].Applications | Should -Match 'SPE_E3 \(EXCHANGE_S_ENTERPRISE, TEAMS1\)'
        }
        It 'no license, or Entra ID P2 alone (Exchange Foundation is not a mailbox), is Satisfied' {
            $f = Admins @{ a = @(); b = @(Lic 'p2') } @((Holds 'a'), (Holds 'b'))
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'AAD_PREMIUM_P2'
        }
        It 'the application plans switched off in the license is Satisfied; one left on is a Gap' {
            (Admins @{ a = @(Lic 'e3' @('p-exo', 'p-teams')) } @(Holds 'a')).State | Should -Be 'Satisfied'
            (Admins @{ a = @(Lic 'e3' @('p-exo')) } @(Holds 'a')).State | Should -Be 'Gap'
        }
        It 'a licensed user with no administrator role does not count' {
            (Admins @{ adm = @(); bob = @(Lic 'e3') } @((Holds 'adm'), (Holds 'bob' $script:Reader))).State | Should -Be 'Satisfied'
        }
        It 'a PIM-eligible administrator counts, and an unread eligibility list is not a pass' {
            (Admins @{ a = @(); e = @(Lic 'e3') } @(Holds 'a') @(Holds 'e')).State | Should -Be 'Gap'
            (Admins @{ a = @() } @(Holds 'a') @() @{} 'Failed').State | Should -Be 'NotApplicable'
        }
        It 'members of a group holding the role count when read; an unread group is not a pass' {
            $g = Holds 'grp' $script:GA '#microsoft.graph.group'
            $read = @{ grp = @{ Status = 'Collected'; Members = @(@{ Id = 'm'; Type = '#microsoft.graph.user'; UserPrincipalName = 'm@contoso.example' }) } }
            (Admins @{ m = @(Lic 'e3') } @($g) @() $read).State | Should -Be 'Gap'
            (Admins @{ m = @() } @($g) @() @{ grp = @{ Status = 'Failed'; Members = @() } }).State | Should -Be 'NotApplicable'
        }
        # The collector lists who is in the group now; who is only eligible for the
        # group through PIM for Groups needs a permission the tool does not hold.
        It 'a group whose eligible members are not read is not a pass, unless the tenant has no PIM license' {
            $g = Holds 'grp' $script:GA '#microsoft.graph.group'
            $read = @{ grp = @{ Status = 'Collected'; Members = @(@{ Id = 'm'; Type = '#microsoft.graph.user'; UserPrincipalName = 'm@contoso.example' }) } }
            $f = Admins @{ m = @() } @($g) @() $read
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'PIM for Groups'
            Set-TPRawData -Key 'AAD-PIMSchedules' -Data (Raw @{ PimLicense = 'Absent' })
            (Admins @{ m = @() } @($g) @() $read).State | Should -Be 'Satisfied'
        }
        It 'an eligibility list Graph refuses because the tenant has no PIM license hides nobody' {
            Set-TPRawData -Key 'AAD-PIMSchedules' -Data (Raw @{ PimLicense = 'Absent' })
            (Admins @{ a = @() } @(Holds 'a') @() @{} 'Failed').State | Should -Be 'Satisfied'
            (Admins @{ a = @(Lic 'e3') } @(Holds 'a') @() @{} 'Failed').State | Should -Be 'Gap'
        }
        It 'a service principal is skipped' {
            (Admins @{ a = @() } @((Holds 'a'), (Holds 'sp' $script:GA '#microsoft.graph.servicePrincipal'))).State | Should -Be 'Satisfied'
        }
        It 'a lapsed subscription still on the account grants no application; an unknown one is not assessed' {
            (Admins @{ a = @(Lic 'old') } @(Holds 'a')).State | Should -Be 'Satisfied'
            (Admins @{ a = @(Lic 'who') } @(Holds 'a')).State | Should -Be 'NotApplicable'
        }
        It 'disabled plans not returned, and a results file from before the read, are not assessed' {
            (Admins @{ a = @(Lic 'e3' -NoPlans) } @(Holds 'a')).State | Should -Be 'NotApplicable'
            (Admins @{ a = @(Lic 'e3') } @(Holds 'a') -Edit { param($u) $u.Remove('AssignedLicensePlans') }).State | Should -Be 'NotApplicable'
        }
        It 'an administrator missing from the member list (a guest) is not assessed' {
            (Admins @{ a = @() } @((Holds 'a'), (Holds 'guest'))).State | Should -Be 'NotApplicable'
        }
        It 'the real collectors keep the plan ids, the disabled plans and the lapsed subscriptions' {
            & $script:Mod { Set-Item -Path 'function:script:TPRealGraphRequest' -Value (Get-Item function:Invoke-TPGraphRequest).ScriptBlock }
            Inject 'Invoke-TPGraphRequest' {
                param([string] $Uri, [string] $Method = 'GET', $Headers, $OutputType)
                if ($Uri -match '/subscribedSkus') {
                    return @{ value = @(
                        @{ skuPartNumber = 'SPE_E3'; skuId = 'e3'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanId = 'p-exo'; servicePlanName = 'EXCHANGE_S_ENTERPRISE'; provisioningStatus = 'Success' }) }
                        @{ skuPartNumber = 'TRIAL'; skuId = 'old'; capabilityStatus = 'Suspended'; servicePlans = @() }) }
                }
                if ($Uri -match '/v1\.0/users\?' -and $Uri -match 'licenseAssignmentStates') {
                    return @{ value = @(@{ id = 'a'; displayName = 'A'; userPrincipalName = 'a@contoso.example'; accountEnabled = $true; userType = 'Member'; onPremisesSyncEnabled = $null
                                assignedLicenses = @(@{ skuId = 'e3'; disabledPlans = @('p-exo') }); createdDateTime = ''; lastPasswordChangeDateTime = '' }) }
                }
                throw 'not part of this test'
            }
            try {
                $inv = Invoke-TPCollectAADInventory 3>$null
                $usr = Invoke-TPCollectAADUsers 3>$null
            } finally { & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value (Get-Item function:TPRealGraphRequest).ScriptBlock; Remove-Item function:TPRealGraphRequest } }
            $inv.Data.SubscribedSkus[0].ServicePlanIds['EXCHANGE_S_ENTERPRISE'] | Should -Be 'p-exo'
            @($inv.Data.InactiveSkuIds) | Should -Be @('old')
            $usr.Data.Users[0].AssignedLicensePlans[0].DisabledPlansReturned | Should -BeTrue
            @($usr.Data.Users[0].AssignedLicensePlans[0].DisabledPlanIds) | Should -Be @('p-exo')
        }
        It 'missing roles, users or subscriptions are not assessed' {
            (Verdict 'Test-TPControlAADAdminLicenses' 'AAD-18.3').State | Should -Be 'NotApplicable'
        }
    }
}
