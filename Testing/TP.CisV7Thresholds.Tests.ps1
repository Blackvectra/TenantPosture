#Requires -Version 7.6
#
# TP.CisV7Thresholds.Tests.ps1
#
# Dependencies: TenantPosture.psm1 (evaluators, Set-TPRawData, Get-TPFindings)
# TenantPosture
# Purpose: Pin the eight evaluators tightened on 2026-10-25 so each cites a CIS
#          Microsoft 365 Foundations v7.0.0 recommendation honestly: every state
#          the evaluator scores Satisfied must pass that recommendation's audit,
#          and a value the check needs that was not read is not assessed, never
#          a pass (docs/TP-CIS-M365-ALIGNMENT.md).
#
# Consumes: AAD-Users, EXO-MailboxConfig, Defender-Policies, SharePoint, Purview
#           (fixtures in the collectors' stored shapes).
# Sets:     nothing.

Describe 'Evaluators tightened to CIS Microsoft 365 Foundations v7.0.0' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        function script:Bag([hashtable] $Data) { [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-10-25T00:00:00Z'; Success = $true; Data = $Data } }
        function script:Verdict([string] $Fn, [string] $Cid) { & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object ControlId -eq $Cid)[0] }
        $script:Controls = (Get-Content (Join-Path $script:RepoRoot 'Config/controls.json') -Raw | ConvertFrom-Json).controls
    }

    Context 'Each tightened control cites its recommendation' {
        It '<Cid> cites CIS <Rec>' -TestCases @(
            @{ Cid = 'DEF-1.5'; Rec = '2.1.7' }, @{ Cid = 'AAD-12.1'; Rec = '5.2.3.4' }, @{ Cid = 'EXO-1.4'; Rec = '2.1.9' },
            @{ Cid = 'SPO-1.4'; Rec = '7.2.9' }, @{ Cid = 'SPO-3.4'; Rec = '7.2.9' }, @{ Cid = 'SPO-2.6'; Rec = '7.2.10' },
            @{ Cid = 'SPO-2.7'; Rec = '7.2.10' }, @{ Cid = 'PVW-1.3'; Rec = '3.2.1' }, @{ Cid = 'AAD-3.1'; Rec = '1.1.3' },
            @{ Cid = 'AAD-1.3'; Rec = '5.2.2.5' }, @{ Cid = 'AAD-10.2'; Rec = '1.1.1' }, @{ Cid = 'AAD-14.1'; Rec = '5.1.5.4' }) {
            param($Cid, $Rec)
            ($script:Controls | Where-Object ControlId -eq $Cid).References.CIS | Should -Be $Rec
        }
    }

    Context 'AAD-3.1 allows two to four Global Administrators (1.1.3, NRG baseline v1.1)' {
        BeforeAll {
            function script:Ga([int] $Count) {
                Clear-TPState
                $ga = @(1..$Count | ForEach-Object { @{ RoleDefinitionId = '62e90394-69f5-4237-9190-012177145e10'; PrincipalId = "id$_"; PrincipalUPN = "admin$_@corp.example"; PrincipalType = 'User'; OnPremisesSyncEnabled = $false } })
                Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = $ga; SectionStatus = @{ RoleAssignments = 'Collected' } })
                Verdict 'Test-TPControlAADPrivAccess' 'AAD-3.1'
            }
        }
        It 'four passes'      { (Ga 4).State | Should -Be 'Satisfied' }
        It 'five is a Gap'    { (Ga 5).State | Should -Be 'Gap' }
        It 'eight is a Gap, though CISA SCuBA allows it' { (Ga 8).State | Should -Be 'Gap' }
        It 'names an app holding Global Administrator instead of leaving it blank' {
            Clear-TPState
            $ga = @(1..4 | ForEach-Object { @{ RoleDefinitionId = '62e90394-69f5-4237-9190-012177145e10'; PrincipalId = "id$_"; PrincipalUPN = "admin$_@corp.example"; PrincipalType = '#microsoft.graph.user'; OnPremisesSyncEnabled = $false } })
            $ga += @{ RoleDefinitionId = '62e90394-69f5-4237-9190-012177145e10'; PrincipalId = 'sp1'; PrincipalUPN = ''; PrincipalDisplayName = 'portal-automation'; PrincipalType = '#microsoft.graph.servicePrincipal'; OnPremisesSyncEnabled = $null }
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = $ga; SectionStatus = @{ RoleAssignments = 'Collected' } })
            $f = Verdict 'Test-TPControlAADPrivAccess' 'AAD-3.1'
            $f.State | Should -Be 'Gap'
            $f.CurrentValue | Should -Match 'portal-automation \(app\)'
            $f.CurrentValue | Should -Not -Match ',\s*,'
        }
        # Global Administrator held by role-assignable groups (client run
        # 2026-12-12: three users and two groups). The groups' assigned members
        # are read; who is only ELIGIBLE for a group through PIM for Groups is
        # not, so a count that more members could change is not assessed unless
        # Graph said the tenant has no PIM license (owner's decision, 2026-12-12).
        Context 'Global Administrator held by groups' {
            BeforeAll {
                $script:GaId = '62e90394-69f5-4237-9190-012177145e10'
                function script:GroupGa {
                    param([int] $Direct, [hashtable] $Groups, [string] $PimLicense = 'Absent', [string] $EligStatus = 'Collected')
                    Clear-TPState
                    $rows = @(1..$Direct | Where-Object { $Direct -gt 0 } | ForEach-Object { @{ RoleDefinitionId = $script:GaId; PrincipalId = "u$_"; PrincipalUPN = "admin$_@corp.example"; PrincipalType = '#microsoft.graph.user'; OnPremisesSyncEnabled = $false } })
                    $members = @{}
                    foreach ($g in $Groups.Keys) {
                        $rows += @{ RoleDefinitionId = $script:GaId; PrincipalId = $g; PrincipalUPN = ''; PrincipalDisplayName = "Group $g"; PrincipalType = '#microsoft.graph.group'; OnPremisesSyncEnabled = $null }
                        $members[$g] = $Groups[$g]
                    }
                    Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleAssignments = $rows; RoleGroupMembers = $members
                        SectionStatus = @{ RoleAssignments = 'Collected'; RoleEligibilitySchedules = $EligStatus; RoleGroupMembers = 'Collected' } })
                    Set-TPRawData -Key 'AAD-PIMSchedules' -Data (Bag @{ PimLicense = $PimLicense })
                    Verdict 'Test-TPControlAADPrivAccess' 'AAD-3.1'
                }
                function script:Members([int] $Count, [string] $Prefix, [bool] $Synced = $false) {
                    @{ Status = 'Collected'; Members = @(1..$Count | ForEach-Object { @{ Id = "$Prefix$_"; UserPrincipalName = "$Prefix$_@corp.example"; DisplayName = "$Prefix $_"; Type = '#microsoft.graph.user'; OnPremisesSyncEnabled = $Synced } }) }
                }
            }
            It 'counts the members of a group holding Global Administrator (was: not assessed)' {
                $f = GroupGa -Direct 1 -Groups @{ g1 = (Members 2 'm') }
                $f.State | Should -Be 'Satisfied'
                $f.CurrentValue | Should -Match '\b3 Global Administrator'
            }
            It 'counts a member who also holds the role directly once' {
                $g = Members 2 'm'; $g.Members[0].Id = 'u1'
                (GroupGa -Direct 1 -Groups @{ g1 = $g }).CurrentValue | Should -Match '\b2 Global Administrator'
            }
            It 'a group member synced from on-premises is Partial' {
                $f = GroupGa -Direct 1 -Groups @{ g1 = (Members 2 'm' $true) }
                $f.State | Should -Be 'Partial'
            }
            It 'more than four through groups is a Gap even when PIM for Groups eligibility is not read' {
                (GroupGa -Direct 2 -Groups @{ g1 = (Members 3 'm') } -PimLicense '').State | Should -Be 'Gap'
            }
            It 'two to four through groups is not assessed when PIM for Groups eligibility could add members' {
                $f = GroupGa -Direct 1 -Groups @{ g1 = (Members 2 'm') } -PimLicense ''
                $f.State | Should -Be 'NotApplicable'
                $f.Detail | Should -Match 'at least 3'
                $f.Detail | Should -Match 'PIM for Groups'
            }
            It 'a group whose members were not read is not assessed and named' {
                $f = GroupGa -Direct 1 -Groups @{ g1 = (Members 2 'm'); g2 = @{ Status = 'Failed'; Members = @() } }
                $f.State | Should -Be 'NotApplicable'
                $f.Detail | Should -Match 'Group g2'
            }
            It 'an unread eligibility list with PIM not known to be absent is not assessed for two to four' {
                $f = GroupGa -Direct 3 -Groups @{} -PimLicense '' -EligStatus 'Failed'
                $f.State | Should -Be 'NotApplicable'
                $f.Detail | Should -Match 'eligible'
            }
            It 'one synchronized holder with an unread eligibility list is not assessed, never "fewer than two"' {
                $f = GroupGa -Direct 0 -Groups @{ g1 = (Members 1 'm' $true) } -PimLicense ''
                $f.State | Should -Be 'NotApplicable'
                $f.CurrentValue | Should -Match 'synchronized'
            }
            It 'an unread eligibility list is no obstacle when Graph said the tenant has no PIM license' {
                (GroupGa -Direct 3 -Groups @{} -PimLicense 'Absent' -EligStatus 'Failed').State | Should -Be 'Satisfied'
            }
            # Review of the group change: an unread group returned before any
            # count was judged, so five direct holders beside one unread group
            # were not assessed instead of a Gap, and the finding named the
            # group but not why it was not read.
            It 'a group whose members were not read names the reason the collector recorded' {
                $f = GroupGa -Direct 1 -Groups @{ g1 = (Members 2 'm'); g2 = @{ Status = 'Failed'; Error = 'HTTP 403'; Members = @() } }
                $f.State  | Should -Be 'NotApplicable'
                $f.Detail | Should -Match 'Group g2 \(HTTP 403\)'
            }
            It 'more than four read is a Gap even when a group''s members were not read, and says at least (was: not assessed)' {
                $f = GroupGa -Direct 5 -Groups @{ g2 = @{ Status = 'Failed'; Error = 'HTTP 403'; Members = @() } }
                $f.State        | Should -Be 'Gap'
                $f.CurrentValue | Should -Match 'at least 5\b'
                $f.Detail       | Should -Match 'Group g2 \(HTTP 403\)'
            }
            It 'a synchronized holder in a count that is a minimum is Partial and says at least' {
                $f = GroupGa -Direct 1 -Groups @{ g1 = (Members 2 'm' $true) } -PimLicense ''
                $f.State        | Should -Be 'Partial'
                $f.CurrentValue | Should -Match '^At least 3 '
                $f.Detail       | Should -Not -Match 'within range' -Because 'a minimum count does not establish that it is within two to four'
            }
            # PIM for Groups eligibility is not read by design (the owner chose
            # not to add the permission), so re-running cannot resolve it: the
            # Assessment Scope section files it as manual review, never as a
            # collection that did not complete.
            It 'when only PIM for Groups eligibility could add members, the finding asks for manual verification' {
                $f = GroupGa -Direct 1 -Groups @{ g1 = (Members 2 'm') } -PimLicense ''
                $f.State  | Should -Be 'NotApplicable'
                $f.Detail | Should -Match 'requires manual verification'
                $s = Get-TPAssessmentScope -Findings @($f)
                @($s.NoProgrammaticCheck | ForEach-Object { $_.ControlId }) | Should -Contain 'AAD-3.1'
                @($s.CollectionIncomplete | ForEach-Object { $_.ControlId }) | Should -Not -Contain 'AAD-3.1'
            }
            It 'an unread group keeps the collection wording, never manual verification' {
                $f = GroupGa -Direct 1 -Groups @{ g1 = (Members 2 'm'); g2 = @{ Status = 'Failed'; Error = 'HTTP 403'; Members = @() } } -PimLicense ''
                $f.Detail | Should -Not -Match 'manual'
                $s = Get-TPAssessmentScope -Findings @($f)
                @($s.CollectionIncomplete | ForEach-Object { $_.ControlId }) | Should -Contain 'AAD-3.1'
            }
            It 'an unread eligibility list keeps the collection wording, never manual verification' {
                $f = GroupGa -Direct 1 -Groups @{ g1 = (Members 2 'm') } -PimLicense '' -EligStatus 'Failed'
                $f.State  | Should -Be 'NotApplicable'
                $f.Detail | Should -Not -Match 'manual'
                $f.Detail | Should -Match 'eligible for the role through PIM was not read'
            }
        }
        It 'the baseline row says two to four' {
            $b = Get-Content (Join-Path $script:RepoRoot 'Config/tp-baseline.json') -Raw | ConvertFrom-Json
            $row = @($b.controls | Where-Object ControlId -eq 'AAD-3.1')[0]
            $row.ExpectedState | Should -Match 'between two and four global admins'
        }
    }

    Context 'DEF-1.5 requires phishing threshold 3 (2.1.7)' {
        BeforeAll {
            function script:Phish([int] $Level) {
                Clear-TPState
                Set-TPRawData -Key 'Defender-Policies' -Data (Bag @{
                    AntiPhishing = @{ Available = $true; Rules = @(); Policies = @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $true; PhishThresholdLevel = $Level }) }
                    PresetRules  = @{ Available = $true; EOP = @(); ATP = @() } })
                Verdict 'Test-TPControlDefender' 'DEF-1.5'
            }
        }
        It 'threshold 2 (Aggressive) no longer passes' { (Phish 2).State | Should -Not -Be 'Satisfied' }
        It 'threshold 3 (More aggressive) passes'       { (Phish 3).State | Should -Be 'Satisfied' }
        It 'threshold 4 (Most aggressive) passes'       { (Phish 4).State | Should -Be 'Satisfied' }
    }

    Context 'AAD-12.1 judges MFA capable, not registered (5.2.3.4)' {
        BeforeAll {
            function script:Mfa([object[]] $Reg) {
                Clear-TPState
                $users = @($Reg | ForEach-Object { @{ UserPrincipalName = $_.UserPrincipalName; DisplayName = $_.UserPrincipalName; AccountEnabled = $true; UserType = 'Member' } })
                Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = $users; MFARegistration = @{ RegistrationDetails = $Reg } })
                Verdict 'Test-TPControlInventoryMFAUsers' 'AAD-12.1'
            }
        }
        It 'every member capable passes' {
            (Mfa @(@{ UserPrincipalName = 'a@corp.example'; IsMfaRegistered = $true; IsMfaCapable = $true })).State | Should -Be 'Satisfied'
        }
        It 'a user registered with a method the policy does not allow is listed, not passed' {
            $f = Mfa @(@{ UserPrincipalName = 'a@corp.example'; IsMfaRegistered = $true; IsMfaCapable = $true },
                       @{ UserPrincipalName = 'b@corp.example'; IsMfaRegistered = $true; IsMfaCapable = $false })
            $f.State | Should -Be 'Gap'
            @($f.AffectedObjects) -join ' ' | Should -Match 'b@corp\.example'
        }
        It 'a results file without isMfaCapable is not assessed, never a pass' {
            $f = Mfa @(@{ UserPrincipalName = 'a@corp.example'; IsMfaRegistered = $true })
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'not recorded'
            $f.FrameworkIds -join ' ' | Should -Match 'CIS:5\.2\.3\.4'
        }
        It 'an unregistered user is still a Gap in an older results file' {
            (Mfa @(@{ UserPrincipalName = 'a@corp.example'; IsMfaRegistered = $false })).State | Should -Be 'Gap'
        }
    }

    Context 'EXO-1.4 requires DKIM signing (Status Valid) on every accepted domain (2.1.9)' {
        BeforeAll {
            function script:Dkim([object[]] $Cfg, [object[]] $Domains = @(@{ DomainName = 'contoso.com'; DomainType = 'Authoritative' })) {
                Clear-TPState
                Set-TPRawData -Key 'EXO-MailboxConfig' -Data (Bag @{ DkimSigningConfigs = $Cfg; AcceptedDomains = $Domains
                    SectionStatus = @{ DkimSigningConfigs = 'Collected'; AcceptedDomains = 'Collected' } })
                Verdict 'Test-TPControlEXODKIM' 'EXO-1.4'
            }
        }
        It 'enabled and Valid passes' {
            (Dkim @(@{ Domain = 'contoso.com'; Enabled = $true; Status = 'Valid'; Selector1KeySize = 2048 })).State | Should -Be 'Satisfied'
        }
        It 'enabled but not signing (CnameMissing) is not signing' {
            $f = Dkim @(@{ Domain = 'contoso.com'; Enabled = $true; Status = 'CnameMissing'; Selector1KeySize = 2048 })
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'CnameMissing'
        }
        It 'an enabled configuration whose Status was not recorded is not assessed' {
            (Dkim @(@{ Domain = 'contoso.com'; Enabled = $true; Selector1KeySize = 2048 })).State | Should -Be 'NotApplicable'
        }
        It 'a relay domain is judged as well' {
            $f = Dkim @(@{ Domain = 'contoso.com'; Enabled = $true; Status = 'Valid'; Selector1KeySize = 2048 }) `
                      @(@{ DomainName = 'contoso.com'; DomainType = 'Authoritative' }, @{ DomainName = 'relay.contoso.com'; DomainType = 'InternalRelay' })
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match 'relay\.contoso\.com'
        }
    }

    Context 'SharePoint guest expiry 30 days (7.2.9) and re-verification 15 days (7.2.10)' {
        BeforeAll {
            function script:Spo([string] $Fn, [string] $Cid, [hashtable] $Shell) {
                Clear-TPState
                $ts = @{ SharingCapability = 'externalUserAndGuestSharing' }
                Set-TPRawData -Key 'SharePoint' -Data (Bag @{ TenantSettings = $ts; TenantSettingsSPO = $Shell; ExternalSharing = $ts.SharingCapability })
                Verdict $Fn $Cid
            }
        }
        It '<Cid> guest expiry: 30 days passes, 31 is part-way, off is a Gap' -TestCases @(
            @{ Cid = 'SPO-1.4'; Fn = 'Test-TPControlSharePoint' }, @{ Cid = 'SPO-3.4'; Fn = 'Test-TPControlSPOGuestExpiry' }) {
            param($Cid, $Fn)
            (Spo $Fn $Cid @{ ExternalUserExpirationRequired = $true;  ExternalUserExpireInDays = 30 }).State | Should -Be 'Satisfied'
            (Spo $Fn $Cid @{ ExternalUserExpirationRequired = $true;  ExternalUserExpireInDays = 31 }).State | Should -Be 'Partial'
            (Spo $Fn $Cid @{ ExternalUserExpirationRequired = $false; ExternalUserExpireInDays = 30 }).State | Should -Be 'Gap'
        }
        It '<Cid> re-verification: 15 days passes, 16 is part-way, attestation off is a Gap' -TestCases @(
            @{ Cid = 'SPO-2.6'; Fn = 'Test-TPControlSPOEmailAttestation' }, @{ Cid = 'SPO-2.7'; Fn = 'Test-TPControlSPOReauth' }) {
            param($Cid, $Fn)
            (Spo $Fn $Cid @{ EmailAttestationRequired = $true;  EmailAttestationReAuthDays = 15 }).State | Should -Be 'Satisfied'
            (Spo $Fn $Cid @{ EmailAttestationRequired = $true;  EmailAttestationReAuthDays = 16 }).State | Should -Be 'Partial'
            (Spo $Fn $Cid @{ EmailAttestationRequired = $false; EmailAttestationReAuthDays = 15 }).State | Should -Be 'Gap'
        }
    }

    Context 'PVW-1.3 counts DLP that reaches mail or files (3.2.1)' {
        BeforeAll {
            function script:Dlp([object[]] $Policies) {
                Clear-TPState
                # One enabled rule per policy: PVW-1.3 credits only a policy with an enabled rule.
                $rules = @($Policies | ForEach-Object { @{ Name = "$($_.Name) rule"; ParentPolicyName = $_.Name; Disabled = $false } })
                Set-TPRawData -Key 'Purview' -Data (Bag @{ UnifiedAuditEnabled = $true; AuditConfig = @{ Source = 'ExchangeOnline' }; DLPPolicies = $Policies; DLPRules = $rules; AuditRetentionPolicies = @()
                    SectionStatus = @{ AuditConfig = 'Collected'; DLPPolicies = 'Collected'; DLPRules = 'Collected'; AuditRetentionPolicies = 'Collected' } })
                Verdict 'Test-TPControlPurview' 'PVW-1.3'
            }
        }
        It 'an enforced Exchange policy passes' {
            (Dlp @(@{ Name = 'PII'; Enabled = $true; Mode = 'Enable'; Workloads = @('Exchange', 'EndpointDevices') })).State | Should -Be 'Satisfied'
        }
        It 'an enforced Endpoint-only policy does not protect mail or files' {
            $f = Dlp @(@{ Name = 'Devices'; Enabled = $true; Mode = 'Enable'; Workloads = @('EndpointDevices') })
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'EndpointDevices'
        }
        It 'an enforced policy whose workloads were not recorded is not assessed' {
            (Dlp @(@{ Name = 'Old'; Enabled = $true; Mode = 'Enable' })).State | Should -Be 'NotApplicable'
        }
    }
    # AAD-1.3 (5.2.2.5): an enabled policy naming every one of the 15 administrator
    # roles CIS lists (Maester's CIS v7.0.0 check uses the same list), all resources,
    # no narrowing condition, the phishing-resistant strength alone. AAD-10.2 (1.1.1)
    # and AAD-14.1 (5.1.5.4) are pinned through the real collectors in
    # TP.IdentityTruth.Tests.ps1.
    Context 'AAD-1.3 names every administrator role CIS 5.2.2.5 lists' {
        BeforeAll {
            $script:Cis = @(& (Get-Module TenantPosture) { @($script:TPCis5225AdminRoles.Keys) })
            $script:PwAdmin = '966707d0-3269-4727-9be2-8c3a10f19b9d'
            $script:GReader = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'
            function script:Pol {
                param([string[]] $Users = @(), [string[]] $Roles = $script:Cis, [string[]] $ExRoles = @(), [string[]] $ClientApps = @('all'),
                      [string[]] $Grant = @(), [object[]] $AuthFlows = @(), [string[]] $SignInRisk = @(), [string] $Operator = 'OR')
                @{ DisplayName = 'Admins: phishing-resistant'; State = 'enabled'
                   Conditions = @{ ClientAppTypes = $ClientApps; SignInRiskLevels = $SignInRisk; UserRiskLevels = @(); AuthFlows = $AuthFlows; Platforms = @(); ExcludePlatforms = @()
                       Locations = @{ Include = @(); Exclude = @() }
                       Users = @{ IncludeUsers = $Users; ExcludeUsers = @(); IncludeGroups = @(); ExcludeGroups = @(); IncludeRoles = $Roles; ExcludeRoles = $ExRoles }
                       Applications = @{ Include = @('All'); Exclude = @(); UserActions = @() }
                       Devices = @{ FilterMode = ''; FilterRule = '' } }
                   GrantControls = @{ Operator = $Operator; BuiltInControls = $Grant; CustomControls = @(); TermsOfUse = @(); AuthStrengthId = '00000000-0000-0000-0000-000000000004'; AuthStrengthName = 'Phishing-resistant MFA' } }
            }
            function script:Run13([object[]] $Policies) {
                Clear-TPState
                Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Bag @{ SecurityDefaults = @{ IsEnabled = $false } })
                Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleDefinitions = @(@{ Id = '62e90394-69f5-4237-9190-012177145e10'; DisplayName = 'Global Administrator'; IsPriv = $true }) })
                Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = $Policies })
                Verdict 'Test-TPControlAADPhishResistantMFA' 'AAD-1.3'
            }
        }
        It 'the role set is the 15 roles 5.2.2.5 lists, Global Reader and Password Administrator included' {
            $script:Cis.Count | Should -Be 15
            $script:Cis | Should -Contain $script:PwAdmin
            $script:Cis | Should -Contain $script:GReader
        }
        It 'a policy naming all 15 roles passes' { (Run13 @(Pol)).State | Should -Be 'Satisfied' }
        It 'a policy leaving out Password Administrator does not pass, and names it' {
            $f = Run13 @(Pol -Roles @($script:Cis | Where-Object { $_ -ne $script:PwAdmin }))
            $f.State | Should -Not -Be 'Satisfied'; $f.Detail | Should -Match 'Password Administrator'
        }
        It 'a policy including and then excluding Global Reader does not pass' {
            $f = Run13 @(Pol -ExRoles @($script:GReader))
            $f.State | Should -Not -Be 'Satisfied'; $f.Detail | Should -Match 'Global Reader'
        }
        It 'an All users policy alone is credited for coverage but is Partial, since the audit looks for the roles' {
            $f = Run13 @(Pol -Users @('All') -Roles @())
            $f.State | Should -Be 'Partial'; $f.Detail | Should -Match 'does not pass that recommendation'
        }
        It 'an All users policy beside one naming the 15 roles passes' {
            (Run13 @((Pol -Users @('All') -Roles @()), (Pol))).State | Should -Be 'Satisfied'
        }
        It 'a policy limited to the modern client app types is a narrowing condition 5.2.2.5 does not accept' {
            (Run13 @(Pol -ClientApps @('browser', 'mobileAppsAndDesktopClients'))).State | Should -Not -Be 'Satisfied'
        }
        It 'an authentication-flow condition does not pass' {
            $f = Run13 @(Pol -AuthFlows @(@{ transferMethods = 'deviceCodeFlow' }))
            $f.State | Should -Not -Be 'Satisfied'; $f.Detail | Should -Match 'authentication flows'
        }
        It 'a sign-in risk condition does not pass' { (Run13 @(Pol -SignInRisk @('high'))).State | Should -Not -Be 'Satisfied' }
        It 'block combined with the strength does not pass' {
            $f = Run13 @(Pol -Grant @('block') -Operator 'AND')
            $f.State | Should -Not -Be 'Satisfied'; $f.Detail | Should -Match 'blocks access'
        }
        It 'the strength offered as an alternative to MFA (OR) does not pass' { (Run13 @(Pol -Grant @('mfa') -Operator 'OR')).State | Should -Not -Be 'Satisfied' }
    }
}
