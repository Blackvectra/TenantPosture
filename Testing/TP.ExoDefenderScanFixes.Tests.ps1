#Requires -Version 7.0
#
# TP.ExoDefenderScanFixes.Tests.ps1
# TenantPosture
#
# Pins the seven Exchange / Defender verdicts a code scan found wrong
# (docs/EXO-DEFENDER-SCAN-FINDINGS.md). Each case names the old verdict.
#   1. EXO-8.2 read three redirect verbs; AddToRecipients, GenerateIncidentReport,
#      ModerateMessageByUser and RouteMessageOutboundConnector went unjudged (false Satisfied).
#   2. AuditDisabled not returned was stored as $false, "auditing on" (false Satisfied).
#   3. accountEnabled not returned was stored as $false, "disabled", so EXO-2.6 dropped
#      the shared mailbox (false Satisfied).
#   4. Defender presets were treated as off when the Defender for Office 365 rules were
#      not read (ATPRead false).
#   5. A preset covering everyone left the policies it shadows "in force" (false Partial).
#   6. EXO-8.2 judged rules in test mode (Audit / AuditAndNotify) as enforced (false Gap).
#   7. EXO-8.1 called a certificate-scoped inbound connector "accepts any domain" (false Gap).
#   7a. EXO-8.1 read an unread RequireTls as $false, "accepts cleartext" (false Gap); held by
#       the boolean-default check, TP.BoolDefault.Tests.ps1.
#
# Data keys: EXO-Inventory, EXO-MailboxConfig, Defender-Policies, AAD-Users.
# Collector cases inject cmdlet stand-ins into module scope and feed raw
# cmdlet / Graph shapes with the property OMITTED, never set to $null.

Describe 'Exchange and Defender scan findings' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        function script:Raw { param([hashtable] $Data) [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-11-23T00:00:00Z'; Success = $true; Data = $Data } }
        function script:Verdict { param([string] $Fn, [string] $Cid) & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0] }
        function script:Inject { param([string] $Name, [scriptblock] $Body)
            & $script:Mod { param($n, $b) Set-Item -Path "function:script:$n" -Value $b } $Name $Body }
        function script:Remove { param([string] $Name)
            & $script:Mod { param($n) Remove-Item -Path "function:script:$n" -ErrorAction SilentlyContinue } $Name }
        function script:Accepted { Set-TPRawData -Key 'EXO-MailboxConfig' -Data (Raw @{ AcceptedDomains = @(@{ DomainName = 'contoso.com'; DomainType = 'Authoritative' }); SectionStatus = @{ AcceptedDomains = 'Collected' } }) }
        function script:Rules { param([object[]] $Rules, [object[]] $Outbound = @())
            Set-TPRawData -Key 'EXO-Inventory' -Data (Raw @{ SectionStatus = @{ TransportRules = 'Collected'; MailFlowConnectors = 'Collected' }; TransportRules = @($Rules); OutboundConnectors = @($Outbound); InboundConnectors = @() }) }
    }
    BeforeEach { Clear-TPState }
    AfterAll   { Clear-TPState }

    Context '1. EXO-8.2 judges every action that sends mail to another recipient' {
        It 'AddToRecipients to an external address is a Gap (was: Satisfied)' {
            Accepted
            Rules @(@{ Name = 'Add drop box'; State = 'Enabled'; Mode = 'Enforce'; AddToRecipients = @('drop@evil.example') })
            (Verdict 'Test-TPControlEXOTransportRuleContents' 'EXO-8.2').State | Should -Be 'Gap'
        }
        It 'an incident report to an external address is a Gap (was: Satisfied)' {
            Accepted
            Rules @(@{ Name = 'Report'; State = 'Enabled'; Mode = 'Enforce'; GenerateIncidentReport = 'x@evil.example' })
            (Verdict 'Test-TPControlEXOTransportRuleContents' 'EXO-8.2').State | Should -Be 'Gap'
        }
        It 'an external moderator is a Gap (was: Satisfied)' {
            Accepted
            Rules @(@{ Name = 'Moderate'; State = 'Enabled'; Mode = 'Enforce'; ModerateMessageByUser = @('mod@evil.example') })
            (Verdict 'Test-TPControlEXOTransportRuleContents' 'EXO-8.2').State | Should -Be 'Gap'
        }
        It 'routing through a connector that was not found is not Satisfied (was: Satisfied)' {
            Accepted
            Rules @(@{ Name = 'Route out'; State = 'Enabled'; Mode = 'Enforce'; RouteMessageOutboundConnector = 'Partner' })
            (Verdict 'Test-TPControlEXOTransportRuleContents' 'EXO-8.2').State | Should -Not -Be 'Satisfied'
        }
        It 'routing through a connector to a smart host outside the accepted domains is named, not passed' {
            Accepted
            Rules @(@{ Name = 'Route out'; State = 'Enabled'; Mode = 'Enforce'; RouteMessageOutboundConnector = 'Partner' }) `
                  @(@{ Name = 'Partner'; Enabled = $true; SmartHosts = @('mx.evil.example'); RecipientDomains = @(); IsTransportRuleScoped = $true })
            $f = Verdict 'Test-TPControlEXOTransportRuleContents' 'EXO-8.2'
            $f.State  | Should -Be 'NotApplicable' -Because 'a third-party gateway and an attacker host look the same from tenant settings'
            $f.Detail | Should -Match 'mx\.evil\.example'
        }
        It 'routing through a connector to a smart host in an accepted domain stays Satisfied' {
            Accepted
            Rules @(@{ Name = 'Route'; State = 'Enabled'; Mode = 'Enforce'; RouteMessageOutboundConnector = 'Own' }) `
                  @(@{ Name = 'Own'; Enabled = $true; SmartHosts = @('relay.contoso.com') })
            (Verdict 'Test-TPControlEXOTransportRuleContents' 'EXO-8.2').State | Should -Be 'Satisfied'
        }
        It 'a rule with internal recipients only stays Satisfied' {
            Accepted
            Rules @(@{ Name = 'Internal copy'; State = 'Enabled'; Mode = 'Enforce'; AddToRecipients = @('legal@contoso.com'); CopyTo = @() })
            (Verdict 'Test-TPControlEXOTransportRuleContents' 'EXO-8.2').State | Should -Be 'Satisfied'
        }
        It 'the collector projects every judged action' {
            Inject 'Get-TransportRule' { [pscustomobject]@{ Name = "r"; State = "Enabled"; Mode = "Enforce"; AddToRecipients = @("a@evil.example"); GenerateIncidentReport = "b@evil.example"; ModerateMessageByUser = @("c@evil.example") } }
            try {
                $r = Invoke-TPCollectEXOInventory 3>$null
                $r.Data.SectionStatus.TransportRules | Should -Be 'Collected'
                $t = $r.Data.TransportRules[0]
                @($t.AddToRecipients)        | Should -Be @('a@evil.example')
                @($t.GenerateIncidentReport) | Should -Be @('b@evil.example')
                @($t.ModerateMessageByUser)  | Should -Be @('c@evil.example')
            } finally { Remove 'Get-TransportRule' }
        }
    }

    Context '2. AuditDisabled not returned is unknown, not "auditing on"' {
        It 'the collector stores $null and EXO-1.1 is not assessed (was: Satisfied)' {
            Inject 'Get-OrganizationConfig' { [pscustomobject]@{ Name = "contoso" } }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.OrganizationConfig.AuditDisabled | Should -BeNullOrEmpty
                $null -eq $r.Data.OrganizationConfig.AuditDisabled | Should -BeTrue
                $null -eq $r.Data.OrganizationConfig.OAuth2ClientProfileEnabled | Should -BeTrue
            } finally { Remove 'Get-OrganizationConfig' }
        }
        It 'a returned AuditDisabled $true is kept' {
            Inject 'Get-OrganizationConfig' { [pscustomobject]@{ Name = "contoso"; AuditDisabled = $true; OAuth2ClientProfileEnabled = $false } }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.OrganizationConfig.AuditDisabled | Should -BeTrue
                $r.Data.OrganizationConfig.OAuth2ClientProfileEnabled | Should -BeFalse
                $null -eq $r.Data.OrganizationConfig.OAuth2ClientProfileEnabled | Should -BeFalse
            } finally { Remove 'Get-OrganizationConfig' }
        }
    }

    Context '3. accountEnabled not returned is unknown, not "disabled"' {
        It 'the collector stores $null when Graph returns no accountEnabled value (was: $false)' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest {
                # Graph returns every $select-ed property, null when it has no value.
                $base = @{ userType = 'Member'; onPremisesSyncEnabled = $null; assignedLicenses = @(); licenseAssignmentStates = @(); lastPasswordChangeDateTime = $null; createdDateTime = $null }
                $a = $base.Clone(); $a.id = '1'; $a.userPrincipalName = 'shared@contoso.com'; $a.displayName = 'Shared'; $a.accountEnabled = $null
                $b = $base.Clone(); $b.id = '2'; $b.userPrincipalName = 'off@contoso.com';    $b.displayName = 'Off';    $b.accountEnabled = $false
                @{ value = @($a, $b) }
            }
            Invoke-TPCollectAADUsers 3>$null | Out-Null
            $u = @((Get-TPRawData -Key 'AAD-Users').Data.Users)
            $u.Count | Should -Be 2
            $null -eq ($u | Where-Object { $_.UserPrincipalName -eq 'shared@contoso.com' }).AccountEnabled | Should -BeTrue
            ($u | Where-Object { $_.UserPrincipalName -eq 'off@contoso.com' }).AccountEnabled | Should -BeFalse
        }
    }

    Context '4 and 5. Defender policies in force follow Microsoft''s precedence' {
        BeforeAll {
            $script:Strict = @{ Name = 'Strict Preset Security Policy'; State = 'Enabled'; RecipientDomainIs = @('contoso.com'); SentTo = @(); SentToMemberOf = @(); HasExceptions = $false }
            $script:BuiltInSL = @{ Name = 'Built-In Protection Policy'; IsBuiltInProtection = $true; EnableSafeLinksForEmail = $true; EnableSafeLinksForOffice = $true
                                   AllowClickThrough = $true; TrackClicks = $true; EnableForInternalSenders = $false; DisableUrlRewrite = $true }
            $script:StrictSL = @{ Name = 'Strict Preset Security Policy1'; RecommendedPolicyType = 'Strict'; EnableSafeLinksForEmail = $true; EnableSafeLinksForOffice = $true
                                  AllowClickThrough = $false; TrackClicks = $true; EnableForInternalSenders = $true; DisableUrlRewrite = $false; ScanUrls = $true; DeliverMessageAfterScan = $true }
            function script:Def([hashtable] $Extra) {
                $d = @{ SafeLinks = @{ Available = $true; Policies = @($script:BuiltInSL); Rules = @() }
                        SafeAttachments = @{ Available = $true; Policies = @(@{ Name = 'Built-In Protection Policy'; IsBuiltInProtection = $true; Enable = $true; Action = 'Block' }); Rules = @() }
                        AntiPhishing = @{ Available = $true; Policies = @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $true; PhishThresholdLevel = 1 }); Rules = @() }
                        PresetRules = @{ Available = $true; EOP = @(); ATP = @(); ATPRead = $true } }
                foreach ($k in $Extra.Keys) { $d[$k] = $Extra[$k] }
                Set-TPRawData -Key 'Defender-Policies' -Data (Raw $d)
                Accepted
            }
        }
        It '4. a Strict Safe Links policy stays in force when the Defender rules were not read (was: dropped)' {
            Def @{ SafeLinks = @{ Available = $true; Policies = @($script:BuiltInSL, $script:StrictSL); Rules = @() }
                   PresetRules = @{ Available = $true; EOP = @($script:Strict); ATP = @(); ATPRead = $false } }
            $names = & $script:Mod { @(Get-TPInForcePolicies -Policies @((Get-TPRawData -Key 'Defender-Policies').Data.SafeLinks.Policies) -Rules @() -RulePolicyKey 'SafeLinksPolicy' -PresetKind 'ATP') | ForEach-Object { $_.Name } }
            $names | Should -Contain 'Strict Preset Security Policy1'
        }
        It '4. with the Defender rules read and none on, the Strict policy is not in force' {
            Def @{ SafeLinks = @{ Available = $true; Policies = @($script:BuiltInSL, $script:StrictSL); Rules = @() }
                   PresetRules = @{ Available = $true; EOP = @($script:Strict); ATP = @(); ATPRead = $true } }
            $names = & $script:Mod { @(Get-TPInForcePolicies -Policies @((Get-TPRawData -Key 'Defender-Policies').Data.SafeLinks.Policies) -Rules @() -RulePolicyKey 'SafeLinksPolicy' -PresetKind 'ATP') | ForEach-Object { $_.Name } }
            $names | Should -Not -Contain 'Strict Preset Security Policy1'
        }
        It '5. Strict covering everyone shadows a weak custom policy (was: Partial)' {
            Def @{ AntiPhishing = @{ Available = $true
                    Policies = @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $true; PhishThresholdLevel = 1 },
                                 @{ Name = 'Strict Preset Security Policy1'; RecommendedPolicyType = 'Strict'; PhishThresholdLevel = 4 },
                                 @{ Name = 'Old custom'; PhishThresholdLevel = 1 })
                    Rules = @(@{ Name = 'Old custom'; AntiPhishPolicy = 'Old custom'; State = 'Enabled'; RecipientDomainIs = @('contoso.com'); HasExceptions = $false }) }
                   PresetRules = @{ Available = $true; EOP = @($script:Strict); ATP = @($script:Strict); ATPRead = $true } }
            (Verdict 'Test-TPControlDefender' 'DEF-1.5').State | Should -Be 'Satisfied'
        }
        It '5. Strict with an exception does not shadow the custom policy' {
            $s = $script:Strict.Clone(); $s.HasExceptions = $true
            Def @{ AntiPhishing = @{ Available = $true
                    Policies = @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $true; PhishThresholdLevel = 1 },
                                 @{ Name = 'Strict Preset Security Policy1'; RecommendedPolicyType = 'Strict'; PhishThresholdLevel = 4 },
                                 @{ Name = 'Old custom'; PhishThresholdLevel = 1 })
                    Rules = @(@{ Name = 'Old custom'; AntiPhishPolicy = 'Old custom'; State = 'Enabled'; RecipientDomainIs = @('contoso.com'); HasExceptions = $false }) }
                   PresetRules = @{ Available = $true; EOP = @($s); ATP = @($s); ATPRead = $true } }
            (Verdict 'Test-TPControlDefender' 'DEF-1.5').State | Should -Be 'Partial'
        }
        It '5. Strict covering everyone shadows Standard' {
            $std = @{ Name = 'Standard Preset Security Policy'; State = 'Enabled'; RecipientDomainIs = @('contoso.com'); SentTo = @(); SentToMemberOf = @(); HasExceptions = $false }
            Def @{ AntiPhishing = @{ Available = $true; Rules = @()
                    Policies = @(@{ Name = 'Strict Preset Security Policy1'; RecommendedPolicyType = 'Strict'; PhishThresholdLevel = 4 },
                                 @{ Name = 'Standard Preset Security Policy1'; RecommendedPolicyType = 'Standard'; PhishThresholdLevel = 1 }) }
                   PresetRules = @{ Available = $true; EOP = @($script:Strict, $std); ATP = @($script:Strict, $std); ATPRead = $true } }
            $names = & $script:Mod { @(Get-TPInForcePolicies -Policies @((Get-TPRawData -Key 'Defender-Policies').Data.AntiPhishing.Policies) -Rules @() -RulePolicyKey 'AntiPhishPolicy' -PresetKind 'EOP') | ForEach-Object { $_.Name } }
            $names | Should -Be @('Strict Preset Security Policy1')
        }
        It '5. a custom policy covering everyone shadows custom policies of lower priority' {
            Def @{ AntiPhishing = @{ Available = $true
                    Policies = @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $true; PhishThresholdLevel = 1 },
                                 @{ Name = 'Top'; PhishThresholdLevel = 4 }, @{ Name = 'Lower'; PhishThresholdLevel = 1 })
                    Rules = @(@{ Name = 'Top'; AntiPhishPolicy = 'Top'; State = 'Enabled'; Priority = 0; RecipientDomainIs = @('contoso.com'); HasExceptions = $false },
                              @{ Name = 'Lower'; AntiPhishPolicy = 'Lower'; State = 'Enabled'; Priority = 1; RecipientDomainIs = @('contoso.com'); HasExceptions = $false }) } }
            (Verdict 'Test-TPControlDefender' 'DEF-1.5').State | Should -Be 'Satisfied'
        }
    }

    Context '6. EXO-8.2 respects the rule mode' {
        It 'a redirect in Audit mode moves no mail and is not a Gap (was: Gap)' {
            Accepted
            Rules @(@{ Name = 'Testing'; State = 'Enabled'; Mode = 'Audit'; RedirectMessageTo = @('x@evil.example') })
            $f = Verdict 'Test-TPControlEXOTransportRuleContents' 'EXO-8.2'
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'Testing'
        }
        It 'an incident report runs in Audit mode and is still a Gap' {
            Accepted
            Rules @(@{ Name = 'Testing'; State = 'Enabled'; Mode = 'AuditAndNotify'; GenerateIncidentReport = 'x@evil.example' })
            (Verdict 'Test-TPControlEXOTransportRuleContents' 'EXO-8.2').State | Should -Be 'Gap'
        }
        It 'an empty mode is judged as enforced' {
            Accepted
            Rules @(@{ Name = 'Old'; State = 'Enabled'; RedirectMessageTo = @('x@evil.example') })
            (Verdict 'Test-TPControlEXOTransportRuleContents' 'EXO-8.2').State | Should -Be 'Gap'
        }
    }

    Context '7. EXO-8.1 recognizes certificate-scoped inbound connectors' {
        It 'a connector restricted to a TLS certificate is not "accepts any domain" (was: Gap)' {
            Set-TPRawData -Key 'EXO-Inventory' -Data (Raw @{ SectionStatus = @{ MailFlowConnectors = 'Collected' }; OutboundConnectors = @()
                InboundConnectors = @(@{ Name = 'Hybrid'; Enabled = $true; RequireTls = $true; SenderDomains = @('smtp:*;1'); SenderIPAddresses = @()
                                         TlsSenderCertificateName = 'mail.contoso.com'; RestrictDomainsToCertificate = $true }) })
            $f = Verdict 'Test-TPControlEXOMailFlowConnectors' 'EXO-8.1'
            $f.State | Should -Be 'Satisfied'
        }
        It 'the same connector without the certificate fields keeps the concern' {
            Set-TPRawData -Key 'EXO-Inventory' -Data (Raw @{ SectionStatus = @{ MailFlowConnectors = 'Collected' }; OutboundConnectors = @()
                InboundConnectors = @(@{ Name = 'Hybrid'; Enabled = $true; RequireTls = $true; SenderDomains = @('smtp:*;1'); SenderIPAddresses = @() }) })
            (Verdict 'Test-TPControlEXOMailFlowConnectors' 'EXO-8.1').State | Should -Be 'Gap'
        }
        It 'RequireTls with a certificate name is certificate scoping, with no RestrictDomainsToCertificate' {
            Set-TPRawData -Key 'EXO-Inventory' -Data (Raw @{ SectionStatus = @{ MailFlowConnectors = 'Collected' }; OutboundConnectors = @()
                InboundConnectors = @(@{ Name = 'Hybrid'; Enabled = $true; RequireTls = $true; SenderDomains = @('smtp:*;1'); SenderIPAddresses = @()
                                         TlsSenderCertificateName = 'mail.contoso.com' }) })
            $f = Verdict 'Test-TPControlEXOMailFlowConnectors' 'EXO-8.1'
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'Scoped by sender TLS certificate: Hybrid \(certificate mail\.contoso\.com\)'
        }
        It 'an unread RequireTls is not evidence of certificate scoping, nor of an open connector (was: Gap)' {
            # A results file without the field: the certificate name applies only when
            # RequireTls is $true, so it neither scopes the connector nor shows it open
            # to any domain. Not assessed, never a pass (context 7a has the other cases).
            Set-TPRawData -Key 'EXO-Inventory' -Data (Raw @{ SectionStatus = @{ MailFlowConnectors = 'Collected' }; OutboundConnectors = @()
                InboundConnectors = @(@{ Name = 'Hybrid'; Enabled = $true; SenderDomains = @('smtp:*;1'); SenderIPAddresses = @()
                                         TlsSenderCertificateName = 'mail.contoso.com' }) })
            $f = Verdict 'Test-TPControlEXOMailFlowConnectors' 'EXO-8.1'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Not -Match 'Scoped by sender TLS certificate'
            $f.Detail | Should -Not -Match 'cleartext|accepts mail claiming any domain'
            $f.Detail | Should -Match 'RequireTls was not read'
            $f.Detail | Should -Match 'Hybrid'
        }
        It 'the collector keeps the certificate fields and an unread restriction as unknown' {
            Inject 'Get-InboundConnector' { [pscustomobject]@{ Name = "Hybrid"; Enabled = $true; RequireTls = $true; SenderDomains = @("smtp:*;1"); SenderIPAddresses = @(); TlsSenderCertificateName = "mail.contoso.com"; RestrictDomainsToCertificate = $true } }
            Inject 'Get-OutboundConnector' { param($IncludeTestModeConnectors) @() }
            try {
                $r = Invoke-TPCollectEXOInventory 3>$null
                $c = $r.Data.InboundConnectors[0]
                $c.TlsSenderCertificateName | Should -Be 'mail.contoso.com'
                $c.RestrictDomainsToCertificate | Should -BeTrue
                $null -eq $c.RestrictDomainsToIPAddresses | Should -BeTrue
            } finally { Remove 'Get-InboundConnector'; Remove 'Get-OutboundConnector' }
        }
    }

    Context '7a. RequireTls not read is unknown, not "TLS not required"' {
        # The certificate name applies only when RequireTls is $true, so an unread
        # RequireTls leaves both TLS enforcement and certificate scoping unknown. The
        # certificate-named case is in context 7 ('... nor of an open connector').
        It 'an unread RequireTls does not hide a weakening that was read' {
            Set-TPRawData -Key 'EXO-Inventory' -Data (Raw @{ SectionStatus = @{ MailFlowConnectors = 'Collected' }; OutboundConnectors = @()
                InboundConnectors = @(@{ Name = 'Partner'; Enabled = $true; SenderDomains = @('smtp:*;1'); SenderIPAddresses = @() }) })
            $f = Verdict 'Test-TPControlEXOMailFlowConnectors' 'EXO-8.1'
            $f.State | Should -Be 'Gap'
            @($f.AffectedObjects | ForEach-Object { $_.Issue }) -join ' ' | Should -Match 'accepts mail claiming any domain'
            @($f.AffectedObjects | ForEach-Object { $_.Issue }) -join ' ' | Should -Not -Match 'cleartext'
            $f.Detail | Should -Match 'RequireTls was not read'
        }
        It 'a scoped connector whose RequireTls was not read is not Satisfied (was: Gap)' {
            Set-TPRawData -Key 'EXO-Inventory' -Data (Raw @{ SectionStatus = @{ MailFlowConnectors = 'Collected' }; OutboundConnectors = @()
                InboundConnectors = @(@{ Name = 'Gateway'; Enabled = $true; SenderDomains = @('smtp:*;1'); SenderIPAddresses = @('203.0.113.0/24') }) })
            (Verdict 'Test-TPControlEXOMailFlowConnectors' 'EXO-8.1').State | Should -Be 'NotApplicable'
        }
        It 'RequireTls read as $false stays a Gap, and its certificate name does not scope the connector' {
            Set-TPRawData -Key 'EXO-Inventory' -Data (Raw @{ SectionStatus = @{ MailFlowConnectors = 'Collected' }; OutboundConnectors = @()
                InboundConnectors = @(@{ Name = 'Hybrid'; Enabled = $true; RequireTls = $false; SenderDomains = @('smtp:*;1'); SenderIPAddresses = @()
                                         TlsSenderCertificateName = 'mail.contoso.com' }) })
            $f = Verdict 'Test-TPControlEXOMailFlowConnectors' 'EXO-8.1'
            $f.State | Should -Be 'Gap'
            $issues = @($f.AffectedObjects | ForEach-Object { $_.Issue }) -join ' '
            $issues | Should -Match 'cleartext'
            $issues | Should -Match 'accepts mail claiming any domain'
        }
        It 'the collector keeps an unread RequireTls as unknown and a returned one as read (was: $false)' {
            Inject 'Get-InboundConnector' {
                [pscustomobject]@{ Name = "Unread"; Enabled = $true; SenderDomains = @("smtp:*;1"); SenderIPAddresses = @(); TlsSenderCertificateName = "mail.contoso.com" }
                [pscustomobject]@{ Name = "Off"; Enabled = $true; RequireTls = $false; SenderDomains = @("smtp:*;1"); SenderIPAddresses = @() }
                [pscustomobject]@{ Name = "On"; Enabled = $true; RequireTls = $true; SenderDomains = @("smtp:*;1"); SenderIPAddresses = @() }
            }
            Inject 'Get-OutboundConnector' { param($IncludeTestModeConnectors) @() }
            try {
                $r = Invoke-TPCollectEXOInventory 3>$null
                $byName = @{}; foreach ($c in $r.Data.InboundConnectors) { $byName[$c.Name] = $c }
                $null -eq $byName['Unread'].RequireTls | Should -BeTrue
                $byName['Off'].RequireTls | Should -BeOfType [bool]
                $byName['Off'].RequireTls | Should -BeFalse
                $byName['On'].RequireTls | Should -BeTrue
            } finally { Remove 'Get-InboundConnector'; Remove 'Get-OutboundConnector' }
        }
    }
}
