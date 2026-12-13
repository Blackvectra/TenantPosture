#Requires -Version 7.6
#
# TP.UnreadBool.Defender.Tests.ps1
# TenantPosture
#
# Pins the Defender for Office 365 boolean reads that took an unread value as
# a value (the bool-default review, honesty principles 1, 2 and 6). Each case
# names the old behavior.
#   1. The Defender collector stored every omitted Safe Attachments, Safe Links,
#      anti-phishing and anti-malware switch as $false (AllowClickThrough as
#      $true), and a [bool] cast read the string 'False' as $true. It now stores
#      $true, $false or $null (not read), and its computed counts are $null
#      when a value they count was not read.
#   2. DEF-1.1, DEF-1.2 and DEF-4.7 read an unread switch as the failing value
#      (a false Gap) or, for DisableUrlRewrite, as the passing one (a false
#      Satisfied). An unread switch now leaves the policy not assessed, named
#      in the Detail; a shortfall among read values is still a Gap or Partial.
#   3. Get-TPInForcePolicies dropped a policy whose IsDefault was not read and
#      that no rule names, though it may be the default policy, which applies
#      to everyone else (a false Satisfied). Safe Links and Safe Attachments,
#      which Microsoft documents as having no default policy, are unchanged.
#   4. DEF-2.1 read a preset rule carrying neither its exclusion fields nor the
#      HasExceptions flag as "no recipient exclusions" (a false Satisfied).
#
# Data keys: Defender-Policies, EXO-MailboxConfig.
# Collector cases inject cmdlet stand-ins into module scope and feed raw
# cmdlet shapes with the property OMITTED, never set to $null.

Describe 'Defender boolean reads: unread is unknown' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        function script:Raw { param([hashtable] $Data) [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-11-30T00:00:00Z'; Success = $true; Data = $Data } }
        function script:Verdict { param([string] $Fn, [string] $Cid) & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0] }
        function script:Inject { param([string] $Name, [scriptblock] $Body)
            & $script:Mod { param($n, $b) Set-Item -Path "function:script:$n" -Value $b } $Name $Body }
        function script:Remove { param([string] $Name)
            & $script:Mod { param($n) Remove-Item -Path "function:script:$n" -ErrorAction SilentlyContinue } $Name }
        function script:Accepted { Set-TPRawData -Key 'EXO-MailboxConfig' -Data (Raw @{ AcceptedDomains = @(@{ DomainName = 'contoso.com'; DomainType = 'Authoritative' }); SectionStatus = @{ AcceptedDomains = 'Collected' } }) }
        # Defender-Policies with the sections given; presets read and none on.
        function script:Def { param([hashtable] $Sections)
            $d = @{ PresetRules = @{ Available = $true; EOP = @(); ATP = @(); ATPRead = $true } }
            foreach ($k in $Sections.Keys) { $d[$k] = $Sections[$k] }
            Set-TPRawData -Key 'Defender-Policies' -Data (Raw $d)
            Accepted
        }
        # A Safe Links policy the way the collector now stores it: every switch hardened.
        function script:SlPolicy { param([string] $Name, [hashtable] $Over = @{})
            $p = @{ Name = $Name; IsDefault = $null; IsBuiltInProtection = $false; RecommendedPolicyType = ''
                    EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true; ScanUrls = $true
                    EnableForInternalSenders = $true; AllowClickThrough = $false; TrackClicks = $true; DisableUrlRewrite = $false; DeliverMessageAfterScan = $true }
            foreach ($k in $Over.Keys) { $p[$k] = $Over[$k] }
            $p
        }
        function script:SlRule { param([string] $Name, [int] $Priority = 0)
            @{ Name = $Name; SafeLinksPolicy = $Name; State = 'Enabled'; Priority = $Priority; RecipientDomainIs = @('contoso.com'); SentTo = @(); SentToMemberOf = @(); HasExceptions = $false } }
        function script:SaRule { param([string] $Name, [int] $Priority = 0, [string[]] $Domains = @('contoso.com'))
            @{ Name = $Name; SafeAttachmentPolicy = $Name; State = 'Enabled'; Priority = $Priority; RecipientDomainIs = @($Domains); SentTo = @(); SentToMemberOf = @(); HasExceptions = $false } }
        $script:DefenderCmdlets = @('Get-SafeAttachmentPolicy', 'Get-SafeAttachmentRule', 'Get-SafeLinksPolicy', 'Get-SafeLinksRule',
                                    'Get-AntiPhishPolicy', 'Get-AntiPhishRule', 'Get-MalwareFilterPolicy', 'Get-MalwareFilterRule')
        function script:InjectEmptyDefender {
            foreach ($c in $script:DefenderCmdlets) { Inject $c { @() } }
        }
        function script:RemoveDefender { foreach ($c in $script:DefenderCmdlets) { Remove $c } }
    }
    BeforeEach { Clear-TPState }
    AfterAll   { RemoveDefender; Clear-TPState }

    Context '1. The collector stores an unread switch as $null and reads the string False as false' {
        It 'stores omitted Safe Attachments switches as $null (was: $false) and counts nothing it did not read' {
            InjectEmptyDefender
            Inject 'Get-SafeAttachmentPolicy' { @([pscustomobject]@{ Name = 'Staff'; Action = 'Block' }) }
            try {
                $sa = (Invoke-TPCollectDefender 3>$null).Data['SafeAttachments']
                $sa.Available | Should -BeTrue
                $pol = $sa.Policies[0]
                foreach ($k in 'IsDefault', 'Enable', 'ActionOnError', 'Redirect') {
                    $pol.Contains($k) | Should -BeTrue -Because "$k is stored, as not read"
                    $null -eq $pol[$k] | Should -BeTrue -Because "an omitted $k is not read, never False"
                }
                # Was 0 and $false: a Block policy whose Enable was not read is not "no Block policy on".
                $null -eq $sa.EnabledNonDefaultCount | Should -BeTrue
                $null -eq $sa.AnyBlockEnabled | Should -BeTrue
            } finally { RemoveDefender }
        }
        It 'reads Enable returned as the string False as false (was: $true through the [bool] cast and the count)' {
            InjectEmptyDefender
            # Exchange over remoting can return a switch as its string form.
            Inject 'Get-SafeAttachmentPolicy' { @([pscustomobject]@{ Name = 'Staff'; IsDefault = 'False'; Enable = 'False'; Action = 'Block'; ActionOnError = 'True'; Redirect = 'False' }) }
            try {
                $sa = (Invoke-TPCollectDefender 3>$null).Data['SafeAttachments']
                $sa.Policies[0].Enable        | Should -BeFalse
                $null -eq $sa.Policies[0].Enable | Should -BeFalse
                $sa.Policies[0].IsDefault     | Should -BeFalse
                $sa.Policies[0].ActionOnError | Should -BeTrue
                $sa.Policies[0].Redirect      | Should -BeFalse
                $sa.EnabledNonDefaultCount    | Should -Be 0
                $sa.AnyBlockEnabled           | Should -BeFalse
            } finally { RemoveDefender }
        }
        It 'counts a Block policy read as enabled' {
            InjectEmptyDefender
            Inject 'Get-SafeAttachmentPolicy' { @([pscustomobject]@{ Name = 'Staff'; IsDefault = $false; Enable = $true; Action = 'Block' },
                                                [pscustomobject]@{ Name = 'Other'; IsDefault = $false; Action = 'Allow' }) }
            try {
                $sa = (Invoke-TPCollectDefender 3>$null).Data['SafeAttachments']
                $sa.AnyBlockEnabled | Should -BeTrue
                # 'Other' has Enable unread, so how many are enabled is not known.
                $null -eq $sa.EnabledNonDefaultCount | Should -BeTrue
            } finally { RemoveDefender }
        }
        It 'stores omitted Safe Links switches as $null (was: $false, and AllowClickThrough $true) and reads strings tri-state' {
            InjectEmptyDefender
            Inject 'Get-SafeLinksPolicy' { @([pscustomobject]@{ Name = 'Omitted' },
                                           [pscustomobject]@{ Name = 'Strings'; EnableSafeLinksForEmail = 'True'; EnableSafeLinksForTeams = 'False'; EnableSafeLinksForOffice = 'False'
                                                              ScanUrls = 'True'; EnableForInternalSenders = 'False'; AllowClickThrough = 'False'; TrackClicks = 'True'
                                                              DisableUrlRewrite = 'False'; DeliverMessageAfterScan = 'False' }) }
            try {
                $sl = (Invoke-TPCollectDefender 3>$null).Data['SafeLinks']
                $keys = 'IsDefault', 'EnableSafeLinksForEmail', 'EnableSafeLinksForTeams', 'EnableSafeLinksForOffice', 'ScanUrls',
                        'EnableForInternalSenders', 'AllowClickThrough', 'TrackClicks', 'DisableUrlRewrite', 'DeliverMessageAfterScan'
                $omitted = $sl.Policies | Where-Object { $_.Name -eq 'Omitted' }
                foreach ($k in $keys) { $null -eq $omitted[$k] | Should -BeTrue -Because "an omitted $k is not read" }
                $s = $sl.Policies | Where-Object { $_.Name -eq 'Strings' }
                $s.EnableSafeLinksForEmail | Should -BeTrue
                $s.EnableSafeLinksForTeams | Should -BeFalse
                $s.EnableSafeLinksForOffice | Should -BeFalse
                $s.EnableForInternalSenders | Should -BeFalse
                $s.AllowClickThrough | Should -BeFalse
                $s.DisableUrlRewrite | Should -BeFalse
                $s.DeliverMessageAfterScan | Should -BeFalse
                foreach ($k in @($keys | Where-Object { $_ -ne 'IsDefault' })) { $null -eq $s[$k] | Should -BeFalse -Because "$k was returned" }
                # One policy's EnableSafeLinksForEmail was not read: the count is unknown (was: 1).
                $null -eq $sl.EnabledNonDefaultCount | Should -BeTrue
            } finally { RemoveDefender }
        }
        It 'stores an omitted anti-phishing and anti-malware IsDefault as $null and reads the string True' {
            InjectEmptyDefender
            # Every other field the collector reads directly is present (only IsDefault is the subject).
            Inject 'Get-AntiPhishPolicy' {
                $ap = { param($n) [ordered]@{
                    Name = $n; Enabled = $true; EnableMailboxIntelligence = $true; EnableMailboxIntelligenceProtection = $true
                    EnableOrganizationDomainsProtection = $true; EnableTargetedUserProtection = $true; EnableSimilarUsersSafetyTips = $true
                    EnableSimilarDomainsSafetyTips = $true; EnableUnusualCharactersSafetyTips = $true; EnableSpoofIntelligence = $true
                    EnableFirstContactSafetyTips = $true; EnableUnauthenticatedSender = $true; EnableViaTag = $true; HonorDmarcPolicy = $true
                    PhishThresholdLevel = 3; TargetedUserProtectionAction = 'Quarantine'; TargetedDomainProtectionAction = 'Quarantine'
                    MailboxIntelligenceProtectionAction = 'Quarantine'; SpoofQuarantineTag = 'AdminOnlyAccessPolicy'
                    TargetedUsersToProtect = @(); TargetedDomainsToProtect = @() } }
                $omitted = & $ap 'Omitted'
                $default = & $ap 'Office365 AntiPhish Default'; $default['IsDefault'] = 'True'
                @([pscustomobject]$omitted, [pscustomobject]$default) }
            Inject 'Get-MalwareFilterPolicy' {
                @([pscustomobject]@{ Name = 'Omitted'; EnableFileFilter = $true; FileTypes = @('exe'); EnableInternalSenderAdminNotifications = $false },
                  [pscustomobject]@{ Name = 'Default'; IsDefault = 'True'; EnableFileFilter = $true; FileTypes = @('exe'); EnableInternalSenderAdminNotifications = $false }) }
            try {
                $d = (Invoke-TPCollectDefender 3>$null).Data
                $null -eq ($d['AntiPhishing'].Policies | Where-Object { $_.Name -eq 'Omitted' }).IsDefault | Should -BeTrue
                ($d['AntiPhishing'].Policies | Where-Object { $_.Name -ne 'Omitted' }).IsDefault | Should -BeTrue
                $null -eq ($d['MalwareFilter'].Policies | Where-Object { $_.Name -eq 'Omitted' }).IsDefault | Should -BeTrue
                ($d['MalwareFilter'].Policies | Where-Object { $_.Name -ne 'Omitted' }).IsDefault | Should -BeTrue
            } finally { RemoveDefender }
        }
        It 'stores an omitted anti-phishing Enabled as $null (was: the whole section Failed) and reads the string False as false (was: $true)' {
            InjectEmptyDefender
            # Every other field the collector reads directly is present (only Enabled is the subject).
            Inject 'Get-AntiPhishPolicy' {
                $ap = { param($n) [ordered]@{
                    Name = $n; IsDefault = $false; EnableMailboxIntelligence = $true; EnableMailboxIntelligenceProtection = $true
                    EnableOrganizationDomainsProtection = $true; EnableTargetedUserProtection = $true; EnableSimilarUsersSafetyTips = $true
                    EnableSimilarDomainsSafetyTips = $true; EnableUnusualCharactersSafetyTips = $true; EnableSpoofIntelligence = $true
                    EnableFirstContactSafetyTips = $true; EnableUnauthenticatedSender = $true; EnableViaTag = $true; HonorDmarcPolicy = $true
                    PhishThresholdLevel = 3; TargetedUserProtectionAction = 'Quarantine'; TargetedDomainProtectionAction = 'Quarantine'
                    MailboxIntelligenceProtectionAction = 'Quarantine'; SpoofQuarantineTag = 'AdminOnlyAccessPolicy'
                    TargetedUsersToProtect = @(); TargetedDomainsToProtect = @() } }
                $omitted = & $ap 'Omitted'
                $off = & $ap 'Off'; $off['Enabled'] = 'False'
                @([pscustomobject]$omitted, [pscustomobject]$off) }
            try {
                $pol = (Invoke-TPCollectDefender 3>$null).Data['AntiPhishing'].Policies
                $omitted = @($pol | Where-Object { $_.Name -eq 'Omitted' })[0]
                $off     = @($pol | Where-Object { $_.Name -eq 'Off' })[0]
                $omitted.Contains('Enabled') | Should -BeTrue
                $null -eq $omitted.Enabled | Should -BeTrue -Because 'an omitted Enabled is not read, never "on"'
                $off.Enabled | Should -BeFalse -Because "[bool]'False' is `$true"
                $null -eq $off.Enabled | Should -BeFalse
            } finally { RemoveDefender }
        }
    }

    Context '2. DEF-1.1, DEF-1.2 and DEF-4.7 name an unread switch instead of judging it' {
        It 'DEF-1.1: a Block policy with Enable not read is not assessed (was: Gap)' {
            Def @{ SafeAttachments = @{ Available = $true; Policies = @(@{ Name = 'Staff'; Enable = $null; Action = 'Block' }); Rules = @(SaRule 'Staff') } }
            $v = Verdict 'Test-TPControlDefender' 'DEF-1.1'
            $v.State  | Should -Be 'NotApplicable'
            $v.Detail | Should -Match 'Not assessed'
            $v.Detail | Should -Match 'Staff: Enable not read'
        }
        It 'DEF-1.1: an action other than Block is a Gap whatever Enable is' {
            Def @{ SafeAttachments = @{ Available = $true; Policies = @(@{ Name = 'Staff'; Enable = $null; Action = 'Allow' }); Rules = @(SaRule 'Staff') } }
            (Verdict 'Test-TPControlDefender' 'DEF-1.1').State | Should -Be 'Gap'
        }
        It 'DEF-1.1: one policy meeting it and one with Enable not read is not assessed (was: Partial)' {
            Def @{ SafeAttachments = @{ Available = $true
                Policies = @(@{ Name = 'Built-In Protection Policy'; IsBuiltInProtection = $true; Enable = $true; Action = 'Block' },
                             @{ Name = 'Staff'; Action = 'Block' })
                Rules = @(SaRule 'Staff' -Domains @('sales.contoso.com')) } }
            $v = Verdict 'Test-TPControlDefender' 'DEF-1.1'
            $v.State  | Should -Be 'NotApplicable'
            $v.Detail | Should -Match 'Meets the requirement: Built-In Protection Policy'
            $v.Detail | Should -Match 'Staff: Enable not read'
        }
        It 'DEF-1.1: a shortfall among read values is still Partial, with the unread policy named' {
            Def @{ SafeAttachments = @{ Available = $true
                Policies = @(@{ Name = 'Built-In Protection Policy'; IsBuiltInProtection = $true; Enable = $true; Action = 'Block' },
                             @{ Name = 'Off'; Enable = $false; Action = 'Block' }, @{ Name = 'Unread'; Action = 'Block' })
                Rules = @((SaRule 'Off' 0 @('a.contoso.com')), (SaRule 'Unread' 1 @('b.contoso.com'))) } }
            $v = Verdict 'Test-TPControlDefender' 'DEF-1.1'
            $v.State  | Should -Be 'Partial'
            $v.Detail | Should -Match 'Unread: Enable not read'
        }
        It 'DEF-1.2: a Safe Links policy hardened except an unread DisableUrlRewrite is not assessed (was: Satisfied)' {
            Def @{ SafeLinks = @{ Available = $true; Policies = @(SlPolicy 'Staff' @{ DisableUrlRewrite = $null }); Rules = @(SlRule 'Staff') } }
            $v = Verdict 'Test-TPControlDefender' 'DEF-1.2'
            $v.State  | Should -Be 'NotApplicable'
            $v.Detail | Should -Match 'Staff: DisableUrlRewrite not read'
        }
        It 'DEF-1.2: an unread AllowClickThrough is not "click-through allowed" (was: Gap)' {
            $p = SlPolicy 'Staff'; $p.Remove('AllowClickThrough')
            Def @{ SafeLinks = @{ Available = $true; Policies = @($p); Rules = @(SlRule 'Staff') } }
            $v = Verdict 'Test-TPControlDefender' 'DEF-1.2'
            $v.State  | Should -Be 'NotApplicable'
            $v.Detail | Should -Not -Match 'click-through allowed'
            $v.Detail | Should -Match 'AllowClickThrough not read'
        }
        It 'DEF-1.2: a weakening read beside an unread setting is still a Gap, naming both' {
            Def @{ SafeLinks = @{ Available = $true; Policies = @(SlPolicy 'Staff' @{ TrackClicks = $false; EnableForInternalSenders = $null }); Rules = @(SlRule 'Staff') } }
            $v = Verdict 'Test-TPControlDefender' 'DEF-1.2'
            $v.State  | Should -Be 'Gap'
            $v.Detail | Should -Match 'clicks not tracked'
            $v.Detail | Should -Match 'EnableForInternalSenders not read'
        }
        It 'DEF-1.2: every switch read and hardened stays Satisfied' {
            Def @{ SafeLinks = @{ Available = $true; Policies = @(SlPolicy 'Staff'); Rules = @(SlRule 'Staff') } }
            (Verdict 'Test-TPControlDefender' 'DEF-1.2').State | Should -Be 'Satisfied'
        }
        It 'DEF-1.2 end to end: the real collector with AllowClickThrough omitted leaves the control not assessed (was: Gap)' {
            InjectEmptyDefender
            Inject 'Get-SafeLinksPolicy' { @([pscustomobject]@{ Name = 'Staff'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true
                                                                ScanUrls = $true; EnableForInternalSenders = $true; TrackClicks = $true; DisableUrlRewrite = $false; DeliverMessageAfterScan = $true }) }
            Inject 'Get-SafeLinksRule' { @([pscustomobject]@{ Name = 'Staff'; SafeLinksPolicy = 'Staff'; State = 'Enabled'; Priority = 0; RecipientDomainIs = @('contoso.com') }) }
            try {
                Invoke-TPCollectDefender 3>$null | Out-Null
                Accepted
                $v = Verdict 'Test-TPControlDefender' 'DEF-1.2'
                $v.State  | Should -Be 'NotApplicable'
                $v.Detail | Should -Match 'AllowClickThrough not read'
            } finally { RemoveDefender }
        }
        It 'DEF-4.7: EnableSafeLinksForOffice not read is not assessed (was: Gap)' {
            Def @{ SafeLinks = @{ Available = $true; Policies = @(SlPolicy 'Staff' @{ EnableSafeLinksForOffice = $null }); Rules = @(SlRule 'Staff') } }
            $v = Verdict 'Test-TPControlDefenderSafeLinksOffice' 'DEF-4.7'
            $v.State  | Should -Be 'NotApplicable'
            $v.Detail | Should -Match 'Staff: EnableSafeLinksForOffice not read'
        }
        It 'DEF-4.7: EnableSafeLinksForOffice read as False is still a Gap; the old name read True still passes' {
            Def @{ SafeLinks = @{ Available = $true; Policies = @(SlPolicy 'Staff' @{ EnableSafeLinksForOffice = $false }); Rules = @(SlRule 'Staff') } }
            (Verdict 'Test-TPControlDefenderSafeLinksOffice' 'DEF-4.7').State | Should -Be 'Gap'
            Clear-TPState
            $p = SlPolicy 'Staff'; $p.Remove('EnableSafeLinksForOffice'); $p['EnableSafeLinksForO365'] = $true
            Def @{ SafeLinks = @{ Available = $true; Policies = @($p); Rules = @(SlRule 'Staff') } }
            (Verdict 'Test-TPControlDefenderSafeLinksOffice' 'DEF-4.7').State | Should -Be 'Satisfied'
        }
    }

    Context '3. A policy whose IsDefault was not read may be the default policy' {
        It 'an anti-phishing policy no rule names, with IsDefault not read, stays in force (was: dropped, Satisfied)' {
            Def @{ AntiPhishing = @{ Available = $true
                    Policies = @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $null; PhishThresholdLevel = 1 },
                                 @{ Name = 'Sales'; IsDefault = $false; PhishThresholdLevel = 4 })
                    Rules = @(@{ Name = 'Sales'; AntiPhishPolicy = 'Sales'; State = 'Enabled'; Priority = 0; RecipientDomainIs = @('sales.contoso.com'); HasExceptions = $false }) } }
            $names = & $script:Mod { @(Get-TPInForcePolicies -Policies @((Get-TPRawData -Key 'Defender-Policies').Data.AntiPhishing.Policies) -Rules @((Get-TPRawData -Key 'Defender-Policies').Data.AntiPhishing.Rules) -RulePolicyKey 'AntiPhishPolicy' -PresetKind 'EOP') | ForEach-Object { $_.Name } }
            $names | Should -Contain 'Office365 AntiPhish Default'
            (Verdict 'Test-TPControlDefender' 'DEF-1.5').State | Should -Be 'Partial'
        }
        It 'a policy read as not default that no rule names still applies to nobody' {
            Def @{ AntiPhishing = @{ Available = $true
                    Policies = @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $true; PhishThresholdLevel = 4 },
                                 @{ Name = 'Orphan'; IsDefault = $false; PhishThresholdLevel = 1 })
                    Rules = @() } }
            (Verdict 'Test-TPControlDefender' 'DEF-1.5').State | Should -Be 'Satisfied'
        }
        It 'a policy no rule names, with IsDefault not read, is not the default when another policy is read as the default' {
            Def @{ AntiPhishing = @{ Available = $true
                    Policies = @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $true; PhishThresholdLevel = 4 },
                                 @{ Name = 'Orphan'; IsDefault = $null; PhishThresholdLevel = 1 })
                    Rules = @() } }
            (Verdict 'Test-TPControlDefender' 'DEF-1.5').State | Should -Be 'Satisfied' -Because 'Exchange keeps one default policy per kind'
        }
        It 'a policy whose IsDefault was not read but has a rule is a custom policy, judged by its rule' {
            Def @{ AntiPhishing = @{ Available = $true
                    Policies = @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $true; PhishThresholdLevel = 4 },
                                 @{ Name = 'Off rule'; IsDefault = $null; PhishThresholdLevel = 1 })
                    Rules = @(@{ Name = 'Off rule'; AntiPhishPolicy = 'Off rule'; State = 'Disabled'; Priority = 0; RecipientDomainIs = @('contoso.com'); HasExceptions = $false }) } }
            (Verdict 'Test-TPControlDefender' 'DEF-1.5').State | Should -Be 'Satisfied'
        }
        It 'Safe Links has no default policy: a policy no rule names applies to nobody, IsDefault or not' {
            Def @{ SafeLinks = @{ Available = $true
                    Policies = @((SlPolicy 'Staff'), (SlPolicy 'Orphan' @{ AllowClickThrough = $true }))
                    Rules = @(SlRule 'Staff') } }
            $names = & $script:Mod { @(Get-TPInForcePolicies -Policies @((Get-TPRawData -Key 'Defender-Policies').Data.SafeLinks.Policies) -Rules @((Get-TPRawData -Key 'Defender-Policies').Data.SafeLinks.Rules) -RulePolicyKey 'SafeLinksPolicy' -PresetKind 'ATP') | ForEach-Object { $_.Name } }
            $names | Should -Be @('Staff')
        }
    }

    Context '4. DEF-2.1 does not read missing exclusion data as "no exclusions"' {
        BeforeAll {
            # A preset rule from a result that carries neither the ExceptIf* fields nor HasExceptions.
            $script:Bare = @{ Name = 'Standard Preset Security Policy'; State = 'Enabled'; RecipientDomainIs = @('contoso.com'); SentTo = @(); SentToMemberOf = @() }
        }
        It 'a preset rule with neither its exclusion fields nor HasExceptions is not established (was: Satisfied)' {
            Def @{ PresetRules = @{ Available = $true; ATPRead = $true; EOP = @($script:Bare); ATP = @($script:Bare) } }
            $v = Verdict 'Test-TPControlDefenderPresetPolicies' 'DEF-2.1'
            $v.State  | Should -Be 'NotApplicable'
            $v.Detail | Should -Match 'neither its exclusion fields nor the HasExceptions flag'
        }
        It 'the same rule with HasExceptions read as False keeps the older-result reading (Satisfied)' {
            $r = $script:Bare.Clone(); $r.HasExceptions = $false
            Def @{ PresetRules = @{ Available = $true; ATPRead = $true; EOP = @($r); ATP = @($r) } }
            (Verdict 'Test-TPControlDefenderPresetPolicies' 'DEF-2.1').State | Should -Be 'Satisfied'
        }
        It 'HasExceptions read as the string True with no named exclusion is an unnamed exclusion' {
            $r = $script:Bare.Clone(); $r.HasExceptions = 'True'
            Def @{ PresetRules = @{ Available = $true; ATPRead = $true; EOP = @($r); ATP = @($r) } }
            $v = Verdict 'Test-TPControlDefenderPresetPolicies' 'DEF-2.1'
            $v.State | Should -Not -Be 'Satisfied'
        }
    }
}
