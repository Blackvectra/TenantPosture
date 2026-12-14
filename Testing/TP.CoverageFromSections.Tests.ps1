#Requires -Version 7.6
#
# TP.CoverageFromSections.Tests.ps1
# TenantPosture
#
# A collector's coverage status says whether its reads completed. EXO-MailboxConfig,
# EXO-Inventory and Defender registered a literal 'Collected' on their success path,
# and that path runs even when every read failed (each read has its own try/catch,
# and Success is set $true regardless), so the 2026-12-09 golden run reported all
# three as Collected with every section Failed and 35 exceptions. Coverage now comes
# from Get-TPSectionCoverageStatus (Lib/Add-TPFinding.ps1), the one rule.
#
# Data keys: EXO-MailboxConfig, EXO-Inventory, Defender-Policies (Data.SectionStatus,
#            and Defender's Available flags), coverage families of the same names.
# The collectors run with no Exchange Online session: an Exchange cmdlet that does
# not exist fails its read, which is the condition under test. A read that should
# succeed is given a stand-in injected into module scope.

Describe 'Coverage is derived from what a collector read' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        function script:Cov { param([System.Collections.IDictionary] $S, [string] $Note = '')
            & $script:Mod { param($s, $n) Get-TPSectionCoverageStatus -SectionStatus $s -Note $n } $S $Note }
        function script:Run { param([string] $Collector, [string] $Family)
            & $script:Mod { param($c) $null = & $c 3>$null } $Collector
            (Get-TPCoverage)[$Family] }
        function script:Inject { param([string] $Name, [scriptblock] $Body)
            & $script:Mod { param($n, $b) Set-Item -Path "function:script:$n" -Value $b } $Name $Body }
        # Remove-Item with "function:script:<name>" removes nothing and says
        # nothing, so a stand-in leaked into every later test; the unqualified
        # path finds the module-scope function and removes it.
        function script:Remove { param([string] $Name)
            & $script:Mod { param($n) Remove-Item -Path "function:$n" -ErrorAction SilentlyContinue } $Name }
        $script:Injected = @('Get-TransportConfig', 'Get-InboundConnector', 'Get-OutboundConnector',
                             'Get-AtpPolicyForO365', 'Get-MalwareFilterPolicy')
    }
    BeforeEach { Clear-TPState }
    AfterEach  { foreach ($n in $script:Injected) { Remove $n } }
    AfterAll   { Clear-TPState }

    Context 'Get-TPSectionCoverageStatus: the one rule' {
        It 'every section Collected is Collected, with the note unchanged' {
            $c = Cov ([ordered]@{ A = 'Collected'; B = 'Collected' }) 'Scanned 3'
            $c.Status | Should -BeExactly 'Collected'
            $c.Note   | Should -BeExactly 'Scanned 3'
        }
        It 'every section Failed is Failed and names each, in ordinal order' {
            $c = Cov ([ordered]@{ b = 'Failed'; A = 'Failed'; C = 'Failed' })
            $c.Status | Should -BeExactly 'Failed'
            $c.Note   | Should -BeExactly 'not completed: A (Failed), C (Failed), b (Failed)'
        }
        It 'some read and some not is Partial, after the note given' {
            $c = Cov ([ordered]@{ A = 'Collected'; B = 'Failed' }) 'Scanned 3'
            $c.Status | Should -BeExactly 'Partial'
            $c.Note   | Should -BeExactly 'Scanned 3; not completed: B (Failed)'
        }
        It 'a Truncated section was read but not in full: Partial, never Failed or Collected' {
            (Cov ([ordered]@{ A = 'Truncated' })).Status | Should -BeExactly 'Partial'
            (Cov ([ordered]@{ A = 'Truncated'; B = 'Failed' })).Status | Should -BeExactly 'Partial'
        }
        It 'NotRun is not counted, as Get-TPMaturityTier reads it' {
            $c = Cov ([ordered]@{ A = 'Collected'; B = 'NotRun' })
            $c.Status | Should -BeExactly 'Collected'
            $c.Note   | Should -BeExactly ''
            (Cov ([ordered]@{ A = 'Failed'; B = 'NotRun' })).Status | Should -BeExactly 'Failed'
        }
        It 'no section ran, or none listed, is NotCollected, never Collected' {
            (Cov ([ordered]@{ A = 'NotRun' })).Status | Should -BeExactly 'NotCollected'
            (Cov ([ordered]@{ A = 'NotRun' })).Note   | Should -BeExactly 'no section ran'
            (Cov ([ordered]@{})).Status | Should -BeExactly 'NotCollected'
            (Cov $null).Status | Should -BeExactly 'NotCollected'
        }
        It 'a state outside the closed set is unknown, never a pass' {
            $c = Cov ([ordered]@{ A = 'Collected'; B = $null; C = 'Done' })
            $c.Status | Should -BeExactly 'Partial'
            $c.Note   | Should -BeExactly 'not completed: B (not recorded), C (Done)'
            (Cov ([ordered]@{ A = 'Done' })).Status | Should -BeExactly 'Failed'
            (Cov ([ordered]@{ A = 'collected' })).Status | Should -BeExactly 'Failed' -Because 'the states are case-sensitive, as every consumer compares them'
        }
    }

    Context 'Every read failed (was: Collected)' {
        It 'EXO-MailboxConfig is Failed and names its sections' {
            $cov = Run 'Invoke-TPCollectEXOMailboxConfig' 'EXO-MailboxConfig'
            $cov.Status | Should -BeExactly 'Failed'
            $cov.Note   | Should -Match 'not completed: .*TransportConfig \(Failed\)'
            (Get-TPRawData -Key 'EXO-MailboxConfig').Success | Should -BeTrue -Because 'Success keeps its meaning: the collector ran to the end'
        }
        It 'EXO-Inventory is Failed and keeps its scan counts in the note' {
            $cov = Run 'Invoke-TPCollectEXOInventory' 'EXO-Inventory'
            $cov.Status | Should -BeExactly 'Failed'
            $cov.Note   | Should -Match '^Scanned 0 mailboxes / 0 inbox rules; not completed: .*MailFlowConnectors \(Failed\)'
        }
        It 'Defender is Failed and names each of its reads' {
            $cov = Run 'Invoke-TPCollectDefender' 'Defender'
            $cov.Status | Should -BeExactly 'Failed'
            foreach ($r in 'SafeAttachments', 'SafeLinks', 'AtpPolicyForO365', 'AntiPhishing', 'PriorityAccounts',
                           'ReportSubmissionPolicy', 'PresetRules', 'MalwareFilter', 'TeamsProtection', 'AttackSimulations') {
                $cov.Note | Should -Match "\b$r \(Failed\)"
            }
        }
    }

    Context 'Some reads completed (was: Collected)' {
        It 'EXO-MailboxConfig with only the transport configuration read is Partial' {
            Inject 'Get-TransportConfig' { [CmdletBinding()] param() [pscustomobject]@{ SmtpClientAuthenticationDisabled = $true; AutoForwardEnabled = $false; MaxRecipientEnvelopeLimit = '500' } }
            $cov = Run 'Invoke-TPCollectEXOMailboxConfig' 'EXO-MailboxConfig'
            (Get-TPRawData -Key 'EXO-MailboxConfig').Data.SectionStatus.TransportConfig | Should -BeExactly 'Collected'
            $cov.Status | Should -BeExactly 'Partial'
            $cov.Note   | Should -Not -Match 'TransportConfig'
        }
        It 'EXO-Inventory with only the mail flow connectors read is Partial' {
            Inject 'Get-InboundConnector'  { [CmdletBinding()] param() @() }
            Inject 'Get-OutboundConnector' { [CmdletBinding()] param($IncludeTestModeConnectors) @() }
            $cov = Run 'Invoke-TPCollectEXOInventory' 'EXO-Inventory'
            (Get-TPRawData -Key 'EXO-Inventory').Data.SectionStatus.MailFlowConnectors | Should -BeExactly 'Collected'
            $cov.Status | Should -BeExactly 'Partial'
            $cov.Note   | Should -Not -Match 'MailFlowConnectors'
        }
        It 'Defender with only the Safe Attachments for SharePoint switch read is Partial' {
            Inject 'Get-AtpPolicyForO365' { [CmdletBinding()] param() [pscustomobject]@{ EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $true; AllowSafeDocsOpen = $false } }
            $cov = Run 'Invoke-TPCollectDefender' 'Defender'
            $cov.Status | Should -BeExactly 'Partial'
            $cov.Note   | Should -Not -Match 'AtpPolicyForO365'
        }
        It 'Defender names a nested read that failed under one that completed' {
            Inject 'Get-MalwareFilterPolicy' { [CmdletBinding()] param() [pscustomobject]@{ Name = 'Default'; IsDefault = $true; EnableFileFilter = $true; FileTypes = @('exe'); EnableInternalSenderAdminNotifications = $false; ZapEnabled = $true } }
            $cov = Run 'Invoke-TPCollectDefender' 'Defender'
            (Get-TPRawData -Key 'Defender-Policies').Data.MalwareFilter.Available | Should -BeTrue
            $cov.Status | Should -BeExactly 'Partial'
            $cov.Note   | Should -Match '\bMalwareFilterRules \(Failed\)'
            $cov.Note   | Should -Not -Match '\bMalwareFilter \(Failed\)'
        }
    }

    Context 'Defender publishes which reads completed (was: coverage only)' {
        # A consumer of the raw data (the report, the AI commentary) could not tell
        # which Defender reads failed: the per-read map existed only inside the
        # coverage call. It is Data.SectionStatus now.
        It 'every read is in Data.SectionStatus, Failed when it failed' {
            $null = Run 'Invoke-TPCollectDefender' 'Defender'
            $ss = (Get-TPRawData -Key 'Defender-Policies').Data.SectionStatus
            $ss | Should -Not -BeNullOrEmpty
            foreach ($r in 'SafeAttachments', 'SafeLinks', 'AtpPolicyForO365', 'AntiPhishing', 'PriorityAccounts',
                           'ReportSubmissionPolicy', 'PresetRules', 'MalwareFilter', 'TeamsProtection', 'AttackSimulations') {
                $ss[$r] | Should -BeExactly 'Failed' -Because $r
            }
        }
        It 'a read that completed is Collected, and a nested read that failed under it is named' {
            Inject 'Get-AtpPolicyForO365' { [CmdletBinding()] param() [pscustomobject]@{ EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $true; AllowSafeDocsOpen = $false } }
            Inject 'Get-MalwareFilterPolicy' { [CmdletBinding()] param() [pscustomobject]@{ Name = 'Default'; IsDefault = $true; EnableFileFilter = $true; FileTypes = @('exe'); EnableInternalSenderAdminNotifications = $false; ZapEnabled = $true } }
            $null = Run 'Invoke-TPCollectDefender' 'Defender'
            $ss = (Get-TPRawData -Key 'Defender-Policies').Data.SectionStatus
            $ss['AtpPolicyForO365']   | Should -BeExactly 'Collected'
            $ss['MalwareFilter']      | Should -BeExactly 'Collected'
            $ss['MalwareFilterRules'] | Should -BeExactly 'Failed'
            $ss['SafeLinks']          | Should -BeExactly 'Failed'
        }
    }

    Context 'AAD collectors derive coverage from their reads (was: Collected)' {
        # Each of these registered a literal Collected on a path that runs when its
        # reads failed (each read has its own try/catch). Graph is stood in for by
        # a mock of Invoke-TPGraphRequest: a URL the scenario does not answer fails.
        It 'AAD-AuthPolicies with every read failing is Failed and names each read' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            $cov = Run 'Invoke-TPCollectAADAuthPolicies' 'AAD-AuthPolicies'
            $cov.Status | Should -BeExactly 'Failed'
            foreach ($r in 'AuthMethodsPolicy', 'AuthorizationPolicy', 'SecurityDefaults', 'AdminConsentPolicy', 'PasswordProtection',
                           'CrossTenantAccess', 'CrossTenantPartners', 'RiskyServicePrincipals', 'Domains', 'AgentBlueprintCreation', 'AuthMethodsPolicyBeta', 'RiskyUsers') {
                $cov.Note | Should -Match "\b$r \(Failed\)"
                (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SectionStatus[$r] | Should -BeExactly 'Failed' -Because $r
            }
            (Get-TPRawData -Key 'AAD-AuthPolicies').Success | Should -BeTrue
        }
        It 'AAD-AuthPolicies with only Security Defaults read is Partial; an answer without a boolean was not read' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith {
                if ($Uri -match 'identitySecurityDefaultsEnforcementPolicy') { return @{ isEnabled = $false } }
                throw 'Response status code does not indicate success: Forbidden (Forbidden).'
            }
            $cov = Run 'Invoke-TPCollectAADAuthPolicies' 'AAD-AuthPolicies'
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SectionStatus['SecurityDefaults'] | Should -BeExactly 'Collected'
            $cov.Status | Should -BeExactly 'Partial'
            $cov.Note   | Should -Not -Match 'SecurityDefaults'

            Clear-TPState
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith {
                if ($Uri -match 'identitySecurityDefaultsEnforcementPolicy') { return @{ isEnabled = $null } }
                throw 'Response status code does not indicate success: Forbidden (Forbidden).'
            }
            $null = Run 'Invoke-TPCollectAADAuthPolicies' 'AAD-AuthPolicies'
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SectionStatus['SecurityDefaults'] | Should -BeExactly 'Failed'
        }
        It 'AAD-Users with the registration report failing is Partial and keeps its count' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith {
                if ($Uri -match '/v1\.0/users\?') { return @{ value = @() } }
                throw 'Response status code does not indicate success: Forbidden (Forbidden).'
            }
            $cov = Run 'Invoke-TPCollectAADUsers' 'AAD-Users'
            $cov.Status | Should -BeExactly 'Partial'
            $cov.Note   | Should -BeExactly '0 users collected; not completed: MFARegistration (Failed)'
        }
        It 'AAD-Roles with the eligibility read failing is Partial' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith {
                if ($Uri -match 'roleEligibilitySchedules') { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
                return @{ value = @() }
            }
            $cov = Run 'Invoke-TPCollectAADRoles' 'AAD-Roles'
            $cov.Status | Should -BeExactly 'Partial'
            $cov.Note   | Should -Match 'not completed: .*RoleEligibilitySchedules \(Failed\)'
        }
        It 'AAD-PIM with PIM available and both schedule reads failing is Failed' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith {
                if ($Uri -match 'roleEligibilitySchedules\?\$top=1$') { return @{ value = @() } }
                throw 'Service unavailable (503)'
            }
            $cov = Run 'Invoke-TPCollectAADPIM' 'AAD-PIM'
            $cov.Status | Should -BeExactly 'Failed'
            $cov.Note   | Should -Match 'ActiveSchedules \(Failed\).*EligibleSchedules \(Failed\)'
        }
        It 'AAD-IdentityGovernance with every read failing is Failed' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            $cov = Run 'Invoke-TPCollectAADIdentityGovernance' 'AAD-IdentityGovernance'
            $cov.Status | Should -BeExactly 'Failed'
            $cov.Note   | Should -Match 'SSPRPolicy \(Failed\)'
        }
        It 'AAD-Inventory with every read failing is Failed, and the license read has a status' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            $cov = Run 'Invoke-TPCollectAADInventory' 'AAD-Inventory'
            $cov.Status | Should -BeExactly 'Failed'
            (Get-TPRawData -Key 'AAD-Inventory').Data.SectionStatus['SubscribedSkus'] | Should -BeExactly 'Failed' -Because 'an empty SKU list is also what a failed read leaves'
        }
        It 'AAD-CAPolicies with the policies read and every other section failing is Partial, never Failed or Collected' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith {
                if ($Uri -match '/v1\.0/identity/conditionalAccess/policies') { return @{ value = @() } }
                throw 'Response status code does not indicate success: Forbidden (Forbidden).'
            }
            $cov = Run 'Invoke-TPCollectAADCAPolicies' 'AAD-CAPolicies'
            (Get-TPRawData -Key 'AAD-CAPolicies').Success | Should -BeTrue
            $cov.Status | Should -BeExactly 'Partial'
            $cov.Note   | Should -Match 'NamedLocations \(Failed\)'
            $cov.Note   | Should -Not -Match 'Policies \(Failed\)'
        }
    }

    Context 'M365Copilot names the reads that did not complete (was: "N endpoint error(s)")' {
        It 'a failed supplemental read is Partial and named, and a read whose source did not run is not counted' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith {
                if ($Uri -match 'subscribedSkus' -or $Uri -match '/users') { return @{ value = @() } }
                throw 'Response status code does not indicate success: Forbidden (Forbidden).'
            }
            $cov = Run 'Invoke-TPCollectM365Copilot' 'M365Copilot'
            $ss = (Get-TPRawData -Key 'M365Copilot').Data.SectionStatus
            $ss['Licensing']         | Should -BeExactly 'Collected'
            $ss['CopilotStudioApps'] | Should -BeExactly 'Failed'
            $ss['CopilotDLP']        | Should -BeExactly 'Failed' -Because 'the Purview session it needs was not there, which it records as a failed read'
            $ss['SensitivityLabels'] | Should -BeExactly 'NotRun' -Because 'it reads only the Purview collector''s raw data, which this run has none of'
            $cov.Status | Should -BeExactly 'Partial'
            $cov.Note   | Should -BeExactly 'not completed: CopilotDLP (Failed), CopilotStudioApps (Failed)'
        }
    }

    # The Copilot Studio app list read one page of /applications ($top=200)
    # and never followed @odata.nextLink, so a tenant with more apps could
    # show none found; and it called a bot "externally published" when its
    # publisherDomain was not *.onmicrosoft.com, which is only the tenant's
    # verified domain. It is now read to the last page, and publishing is
    # recorded as not read.
    Context 'M365Copilot reads the Copilot Studio app list to the last page' {
        It 'an app on the second page is found (was: page one only), and external publishing is not inferred' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith {
                if ($Uri -match 'skiptoken=p2') {
                    return @{ value = @(@{ id = 'a2'; displayName = 'HR Copilot Studio Agent'; publisherDomain = 'contoso.com'; tags = @() }) }
                }
                if ($Uri -match '/applications\?') {
                    return @{ value = @(@{ id = 'a1'; displayName = 'Payroll App'; publisherDomain = 'contoso.com'; tags = @() })
                              '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/applications?$skiptoken=p2' }
                }
                if ($Uri -match 'subscribedSkus' -or $Uri -match '/users') { return @{ value = @() } }
                throw 'Response status code does not indicate success: Forbidden (Forbidden).'
            }
            $null = Run 'Invoke-TPCollectM365Copilot' 'M365Copilot'
            $d = (Get-TPRawData -Key 'M365Copilot').Data
            $d.SectionStatus['CopilotStudioApps'] | Should -BeExactly 'Collected'
            @($d.CopilotStudioBots).Count | Should -Be 1
            $d.CopilotStudioBots[0].Name | Should -BeExactly 'HR Copilot Studio Agent'
            $null -eq $d.ExternalPublishingEnabled | Should -BeTrue -Because 'publisherDomain is the tenant''s verified domain, not a publishing channel'
        }
        It 'a later page that fails is a failed read, never "none found", and PPL-3.4 says the list was not read' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith {
                if ($Uri -match 'skiptoken=p2') { throw 'Response status code does not indicate success: TooManyRequests.' }
                if ($Uri -match '/applications\?') {
                    return @{ value = @(); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/applications?$skiptoken=p2' }
                }
                if ($Uri -match 'subscribedSkus' -or $Uri -match '/users') { return @{ value = @() } }
                throw 'Response status code does not indicate success: TooManyRequests.'
            }
            $null = Run 'Invoke-TPCollectM365Copilot' 'M365Copilot'
            $d = (Get-TPRawData -Key 'M365Copilot').Data
            $d.SectionStatus['CopilotStudioApps'] | Should -BeExactly 'Failed'
            & $script:Mod { Test-TPControlAICopilotStudio 3>$null | Out-Null }
            $f = @(Get-TPFindings | Where-Object { $_.ControlId -eq 'PPL-3.4' })[0]
            $f.State  | Should -BeExactly 'NotApplicable'
            $f.Detail | Should -Match 'app registrations could not be read'
        }
    }

    # The 2026-12-10 developer report read the three M365Copilot sections a
    # skipped Purview collection leaves NotRun as unexplained. Each now records
    # why (Get-TPSectionNotRunReasonCode) and names the key it waited on.
    Context 'M365Copilot says why a Purview-fed section was not run' {
        BeforeEach {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest -MockWith {
                if ($Uri -match 'subscribedSkus' -or $Uri -match '/users') { return @{ value = @() } }
                throw 'Response status code does not indicate success: Forbidden (Forbidden).'
            }
        }
        It 'Purview not collected in this run: PrerequisiteNotRun, waiting on Purview; DLP and coverage unchanged' {
            $cov = Run 'Invoke-TPCollectM365Copilot' 'M365Copilot'
            $d = (Get-TPRawData -Key 'M365Copilot').Data
            foreach ($sec in 'SensitivityLabels', 'AutoLabelPolicies', 'AuditRetention') {
                $d.SectionStatus[$sec]       | Should -BeExactly 'NotRun' -Because "$sec has no Purview data or session to read"
                $d.SectionNotRunReason[$sec] | Should -BeExactly 'PrerequisiteNotRun' -Because $sec
                $d.SectionPrerequisite[$sec] | Should -BeExactly 'Purview' -Because $sec
            }
            $d.SectionStatus['CopilotDLP'] | Should -BeExactly 'Failed' -Because 'DLP still records the missing source as a failed read'
            $d.SectionNotRunReason.Contains('CopilotDLP') | Should -BeFalse
            $cov.Note | Should -BeExactly 'not completed: CopilotDLP (Failed), CopilotStudioApps (Failed)' -Because 'a NotRun section is not counted, with or without a reason'
        }
        It 'Purview ran and did not succeed: PrerequisiteFailed for the sections that read its data, none for the session-fed one' {
            & $script:Mod { Set-TPRawData -Key 'Purview' -Data ([ordered]@{ CollectorId = 'Purview'; CollectedAt = (Get-Date).ToString('o'); Success = $false; Data = [ordered]@{} }) }
            $null = Run 'Invoke-TPCollectM365Copilot' 'M365Copilot'
            $d = (Get-TPRawData -Key 'M365Copilot').Data
            foreach ($sec in 'SensitivityLabels', 'AuditRetention') {
                $d.SectionNotRunReason[$sec] | Should -BeExactly 'PrerequisiteFailed' -Because $sec
                $d.SectionPrerequisite[$sec] | Should -BeExactly 'Purview' -Because $sec
            }
            $d.SectionNotRunReason.Contains('AutoLabelPolicies') | Should -BeFalse -Because 'once Purview ran its session was open; a missing cmdlet is not a skipped prerequisite'
        }
        It 'Purview collected: no reason recorded, because nothing waited on it' {
            & $script:Mod { Set-TPRawData -Key 'Purview' -Data ([ordered]@{ CollectorId = 'Purview'; CollectedAt = (Get-Date).ToString('o'); Success = $true
                Data = [ordered]@{ AuditConfig = $null; SensitivityLabels = @(); DLPPolicies = @(); RetentionPolicies = @(); AppRetentionPolicies = @() } }) }
            $null = Run 'Invoke-TPCollectM365Copilot' 'M365Copilot'
            $d = (Get-TPRawData -Key 'M365Copilot').Data
            $d.SectionStatus['SensitivityLabels'] | Should -BeExactly 'Collected'
            $d.SectionStatus['AuditRetention']    | Should -BeExactly 'Collected'
            # The only reason left is the Copilot web search read, which this
            # run skips for its sign-in mode (it is not signed in delegated);
            # nothing records a Purview prerequisite.
            if ($d.Contains('SectionNotRunReason')) {
                @($d.SectionNotRunReason.Keys) | Should -BeExactly @('WebSearchSetting')
                $d.SectionNotRunReason['WebSearchSetting'] | Should -BeExactly 'SignInMode'
            }
        }
    }

    Context 'The source keeps to the rule' {
        BeforeAll {
            $script:Exo = Join-Path $script:RepoRoot 'Collectors/EXO'
        }
        It 'no collector with independent reads registers a literal Collected for its family' {
            # EXO-ConnectionFilter (one read) keeps its literal Collected: it is
            # registered only after that read returns. AAD-CAWhatIf and
            # EXO-DistributionLists choose Collected only after counting failures.
            $files = [ordered]@{
                'Collectors/AAD/Invoke-TPCollectAADUsers.ps1'              = 'AAD-Users'
                'Collectors/AAD/Invoke-TPCollectAADAuthPolicies.ps1'       = 'AAD-AuthPolicies'
                'Collectors/AAD/Invoke-TPCollectAADRoles.ps1'              = 'AAD-Roles'
                'Collectors/AAD/Invoke-TPCollectAADPIM.ps1'                = 'AAD-PIM'
                'Collectors/AAD/Invoke-TPCollectAADIdentityGovernance.ps1' = 'AAD-IdentityGovernance'
                'Collectors/AAD/Invoke-TPCollectAADInventory.ps1'          = 'AAD-Inventory'
                'Collectors/AAD/Invoke-TPCollectAADCAPolicies.ps1'         = 'AAD-CAPolicies'
            }
            foreach ($f in $files.Keys) {
                (Get-Content -Raw -LiteralPath (Join-Path $script:RepoRoot $f)) | Should -Not -Match "Register-TPCoverage -Family '$($files[$f])' -Status 'Collected'" -Because $f
            }
        }
        It 'the auth policies list names every read the collector initializes' {
            # A read added later must get a status too. ConsentPolicies is
            # initialized and never written or read.
            $src = Get-Content -Raw -LiteralPath (Join-Path $script:RepoRoot 'Collectors/AAD/Invoke-TPCollectAADAuthPolicies.ps1')
            $init = [regex]::Match($src, "(?s)Data\s*=\s*@\{(.*?)SectionStatus\s*=\s*@\{\s*(.*?)\}").Groups
            $keys = @([regex]::Matches($init[1].Value, "(?m)^\s*(\w+)\s*=") | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -ne 'ConsentPolicies' })
            $own  = @([regex]::Matches($init[2].Value, "(\w+)\s*=") | ForEach-Object { $_.Groups[1].Value })
            $list = [regex]::Match($src, "(?s)foreach \(\`$k in @\(('AuthMethodsPolicy'.*?)\)\) \{").Groups[1].Value
            $listed = @([regex]::Matches($list, "'(\w+)'") | ForEach-Object { $_.Groups[1].Value })
            $keys.Count | Should -BeGreaterThan 5
            (@($keys | Where-Object { $_ -notin $own }) | Sort-Object) -join ',' | Should -BeExactly ((@($listed) | Sort-Object) -join ',')
        }
        It 'none of the three families is registered as a literal Collected' {
            # EXO-ConnectionFilter, a single read in the MailboxConfig file, keeps
            # its literal Collected: it is registered only after that read returns.
            foreach ($f in 'Invoke-TPCollectEXOMailboxConfig.ps1', 'Invoke-TPCollectEXOInventory.ps1', 'Invoke-TPCollectDefender.ps1') {
                (Get-Content -Raw -LiteralPath (Join-Path $script:Exo $f)) | Should -Not -Match "Register-TPCoverage -Family '(EXO-MailboxConfig|EXO-Inventory|Defender)' -Status 'Collected'" -Because $f
            }
        }
        It 'Defender''s coverage list names every read the collector writes' {
            # A read added later must also count toward coverage.
            $src = Get-Content -Raw -LiteralPath (Join-Path $script:Exo 'Invoke-TPCollectDefender.ps1')
            $written = @([regex]::Matches($src, "\`$result\.Data\['(\w+)'\]\s*=") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
            $list = [regex]::Match($src, "(?s)foreach \(\`$k in @\(('SafeAttachments'.*?)\)\) \{").Groups[1].Value
            $listed = @([regex]::Matches($list, "'(\w+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
            $written.Count | Should -BeGreaterThan 0
            ($listed -join ',') | Should -BeExactly ($written -join ',')
        }
    }
}
