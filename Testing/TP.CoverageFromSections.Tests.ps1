#Requires -Version 7.0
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
        function script:Remove { param([string] $Name)
            & $script:Mod { param($n) Remove-Item -Path "function:script:$n" -ErrorAction SilentlyContinue } $Name }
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

    Context 'The source keeps to the rule' {
        BeforeAll {
            $script:Exo = Join-Path $script:RepoRoot 'Collectors/EXO'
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
