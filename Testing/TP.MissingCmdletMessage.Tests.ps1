#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
#
# TP.MissingCmdletMessage.Tests.ps1
# TenantPosture
#
# A cmdlet a read needs and the session does not export is one cause, so it is
# reported in one sentence: "<cmdlet> is not available in the <session> session."
# (Lib/Format-TPMissingCmdletMessage.ps1). It was reported four ways: "in the
# Exchange Online session", "from the Exchange Online session", "in this session",
# and PowerShell's own "The term '<cmdlet>' is not recognized ..." from every
# section that called the cmdlet directly. The real Exchange and Defender
# collectors run here in a process with no Exchange module, so every cmdlet they
# call is missing.
#
# Data keys consumed: none (collectors run against no session). Cmdlets: none.

Describe 'One wording for a cmdlet the session does not export' {

    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module TenantPosture
        # The AI classifier lives outside the module (AI/), loaded the way its own tests load it.
        . (Join-Path $script:Root 'AI' 'ConvertTo-TPAIPayload.ps1')
        $script:Sentence = '^Get-[A-Za-z0-9]+ is not available in the Exchange Online session\.$'
        # Each recorded exception of a collector run against no Exchange session.
        $script:RunCollector = {
            param([string] $Name)
            & $script:Mod { Clear-TPState }
            & $script:Mod { param($n) & $n | Out-Null } $Name
            @(& $script:Mod { Get-TPExceptions })
        }
    }
    AfterAll { Remove-Module TenantPosture -Force -ErrorAction SilentlyContinue }

    Context 'The sentence' {
        It 'names the cmdlet and the session' {
            & $script:Mod { Format-TPMissingCmdletMessage -Name 'Get-TransportConfig' -Session ExchangeOnline } |
                Should -BeExactly 'Get-TransportConfig is not available in the Exchange Online session.'
            & $script:Mod { Format-TPMissingCmdletMessage -Name 'Get-Label' -Session SecurityCompliance } |
                Should -BeExactly 'Get-Label is not available in the Security & Compliance session.'
            & $script:Mod { Format-TPMissingCmdletMessage -Name 'Get-CsOnlineUser' -Session Teams } |
                Should -BeExactly 'Get-CsOnlineUser is not available in the Microsoft Teams session.'
        }
        It 'with a section, says the section was not collected' {
            & $script:Mod { Format-TPMissingCmdletMessage -Name 'Get-Label' -Session SecurityCompliance -Section 'Labels' } |
                Should -BeExactly 'Get-Label is not available in the Security & Compliance session, so Labels was not collected.'
        }
        It 'a caught command-not-found error becomes the sentence; any other error keeps its message' {
            $notFound = try { & 'Get-TPNoSuchCmdletForThisTest' } catch { $_ }
            $other = try { throw 'Response status code does not indicate success: Forbidden (Forbidden).' } catch { $_ }
            & $script:Mod { param($e) Get-TPErrorRecordMessage -ErrorRecord $e -Session ExchangeOnline } $notFound |
                Should -BeExactly 'Get-TPNoSuchCmdletForThisTest is not available in the Exchange Online session.'
            & $script:Mod { param($e) Get-TPErrorRecordMessage -ErrorRecord $e -Session ExchangeOnline } $other |
                Should -BeExactly 'Response status code does not indicate success: Forbidden (Forbidden).'
        }
        It 'the AI error class still reads it as a missing cmdlet' {
            $m = & $script:Mod { Format-TPMissingCmdletMessage -Name 'Get-Mailbox' -Session ExchangeOnline }
            Get-TPAIErrorClass -Message $m | Should -Be 'cmdlet_missing'
            $m = & $script:Mod { Format-TPMissingCmdletMessage -Name 'Get-CsOnlineUser' -Session Teams }
            Get-TPAIErrorClass -Message $m | Should -Be 'cmdlet_missing'
        }
    }

    Context 'The real collectors, with no Exchange session' {
        It '<Collector> records every missing cmdlet in the one sentence, never "not recognized"' -TestCases @(
            @{ Collector = 'Invoke-TPCollectEXOMailboxConfig' }
            @{ Collector = 'Invoke-TPCollectEXOInventory' }
            @{ Collector = 'Invoke-TPCollectDefender' }
        ) {
            $ex = & $script:RunCollector $Collector
            $ex.Count | Should -BeGreaterThan 0 -Because 'no Exchange cmdlet exists in this process, so sections must fail'
            $bad = @($ex | Where-Object { [string]$_.Message -match 'not recognized|in this session|from the Exchange Online session' } |
                ForEach-Object { "[$($_.Source)] $($_.Message)" })
            $bad | Should -BeNullOrEmpty -Because ($bad -join "`n")
            @($ex | Where-Object { [string]$_.Message -match $script:Sentence }).Count | Should -BeGreaterThan 0
        }
    }

    Context 'No collector writes the sentence by hand' {
        It 'every "is not available in/from ... session" in Collectors/ comes from Format-TPMissingCmdletMessage' {
            $hits = foreach ($f in Get-ChildItem -LiteralPath (Join-Path $script:Root 'Collectors') -Recurse -Filter '*.ps1') {
                $n = 0
                foreach ($line in [System.IO.File]::ReadAllLines($f.FullName)) {
                    $n++
                    if ($line -match '^\s*#') { continue }
                    if ($line -match 'is not available (in|from) (the|this)\b') { "$($f.Name):$n" }
                }
            }
            @($hits) | Should -BeNullOrEmpty -Because (@($hits) -join ', ')
        }
    }
}
