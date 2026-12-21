#Requires -Version 7.6
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
<#
.SYNOPSIS
    TP.TierCounting.Tests.ps1: the maturity tier's cut points, counting unit
    and limits, and the run states that used to leave its label unqualified.
    Each case is one a scoring review found: a rounded score crossing a cut
    point, a per-domain control counted once per domain, a linked pair
    counted twice, a Critical control left Partial, a High count with no
    limit below Managed, a failed service connection that recorded nothing,
    and an evaluator that threw part-way through a control.
#>

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -WarningAction SilentlyContinue
    # Findings without a catalog ID: the tier counts them as loose entries.
    function script:Pass([int]$n) { @(1..$n | ForEach-Object { [pscustomobject]@{ State = 'Satisfied'; Severity = 'Medium' } }) }
    function script:Open([int]$n, [string]$State = 'Gap', [string]$Severity = 'Low') { @(1..$n | ForEach-Object { [pscustomobject]@{ State = $State; Severity = $Severity } }) }
    function script:F([string]$Id, [string]$State, [string]$Severity) { [pscustomobject]@{ ControlId = $Id; State = $State; Severity = $Severity; FrameworkIds = @() } }
}

Describe 'The cut points compare the unrounded score' {
    It '<Sat> of <Of> is <Raw>%: tier <Tier>, never promoted by rounding' -TestCases @(
        @{ Sat = 179; Of = 200; Raw = 89.5; Tier = 4 }
        @{ Sat = 119; Of = 200; Raw = 59.5; Tier = 2 }
        @{ Sat = 79;  Of = 200; Raw = 39.5; Tier = 1 }
        @{ Sat = 198; Of = 500; Raw = 39.6; Tier = 1 }
        @{ Sat = 149; Of = 200; Raw = 74.5; Tier = 3 }
        @{ Sat = 180; Of = 200; Raw = 90;   Tier = 5 }
    ) {
        param($Sat, $Of, $Raw, $Tier)
        $m = Get-TPMaturityTier -Findings (@(Pass $Sat) + @(Open ($Of - $Sat)))
        $m.RawScore | Should -Be $Raw
        $m.Tier     | Should -Be $Tier
    }
    It 'rounds every half point the same way (74.5 is 75, 89.5 is 90)' {
        (Get-TPCoverageScore -Findings (@(Pass 149) + @(Open 51))).Score | Should -Be 75
        (Get-TPCoverageScore -Findings (@(Pass 179) + @(Open 21))).Score | Should -Be 90
    }
    It 'says so when the printed score reads as the cut point it did not reach' {
        $m = Get-TPMaturityTier -Findings (@(Pass 179) + @(Open 21))
        $m.Score       | Should -Be 90
        $m.Description | Should -Match 'unrounded score \(89\.5\) is below 90'
    }
}

Describe 'Critical and High are counted once per control' {
    It 'a per-domain control missing on six domains is one Critical gap, not six' {
        $f = @(Pass 94) + @(1..6 | ForEach-Object { F 'DNS-1.3' 'Gap' 'Critical' })
        $m = Get-TPMaturityTier -Findings $f
        $m.CriticalGaps | Should -Be 1
        $m.Tier         | Should -Be 2
    }
    It 'a per-domain control counts at its highest severity in its worst state, whichever domain came first' {
        # DMARC: a High Gap (unrecognized policy) on one domain, a Critical Gap
        # (no record) on another.
        $f = @(Pass 94) + @((F 'DNS-1.3' 'Gap' 'High'), (F 'DNS-1.3' 'Gap' 'Critical'))
        $m = Get-TPMaturityTier -Findings $f
        $m.CriticalGaps | Should -Be 1
        $m.HighGaps     | Should -Be 0
    }
    It 'a linked pair (EXO-6.1 / EXO-7.1) is one open control' {
        $f = @(Pass 90) + @(F 'EXO-6.1' 'Gap' 'Critical') + @(F 'EXO-7.1' 'Gap' 'High')
        $m = Get-TPMaturityTier -Findings $f
        $m.CriticalGaps | Should -Be 1
        $m.HighGaps     | Should -Be 0
    }
}

Describe 'States are matched without regard to case, as the score matches them' {
    It 'a lowercase Critical gap is still counted' {
        $m = Get-TPMaturityTier -Findings (@(Pass 99) + @([pscustomobject]@{ State = 'gap'; Severity = 'Critical' }))
        $m.CriticalGaps | Should -Be 1
        $m.Tier         | Should -Be 2
    }
}

Describe 'A Partial Critical or High control holds the tier like a gap' {
    It 'one Critical control left Partial keeps a 99% tenant at Developing' {
        $m = Get-TPMaturityTier -Findings (@(Pass 99) + @(Open 1 'Partial' 'Critical'))
        $m.CriticalGaps    | Should -Be 0
        $m.CriticalPartial | Should -Be 1
        $m.Tier            | Should -Be 2
    }
    It 'High controls left Partial count against the High limit' {
        $m = Get-TPMaturityTier -Findings (@(Pass 96) + @(Open 4 'Partial' 'High'))
        $m.HighPartial | Should -Be 4
        $m.Tier        | Should -Be 3
    }
}

Describe 'High is limited below Managed' {
    It 'ten open High controls still allow Defined; eleven do not' {
        (Get-TPMaturityTier -Findings (@(Pass 190) + @(Open 10 'Gap' 'High'))).Tier | Should -Be 3
        (Get-TPMaturityTier -Findings (@(Pass 190) + @(Open 11 'Gap' 'High'))).Tier | Should -Be 2
    }
}

Describe 'The tier says which limit set it' {
    It 'a 95% tenant held at Developing by one Critical gap is described as that' {
        $m = Get-TPMaturityTier -Findings (@(Pass 95) + @(Open 4) + @(Open 1 'Gap' 'Critical'))
        $m.ScoreTier   | Should -Be 5
        $m.GapTier     | Should -Be 2
        $m.Tier        | Should -Be 2
        $m.LimitedBy   | Should -Match '1 open Critical'
        $m.Description | Should -Match 'score \(95\) reaches Optimizing'
        $m.Description | Should -Not -Match 'coverage is uneven'
    }
    It 'when the score and the open controls give the same tier, both are named' {
        # 70% (Defined by score) with 5 open High (Defined by the High limit):
        # a higher score alone would not lift it.
        $m = Get-TPMaturityTier -Findings (@(Pass 70) + @(Open 25) + @(Open 5 'Gap' 'High'))
        $m.ScoreTier | Should -Be 3
        $m.GapTier   | Should -Be 3
        $m.LimitedBy | Should -Be 'score below 75; 5 open High control(s) (5 gap)'
    }
    It 'a score of exactly 40 with no Critical gap is Developing' {
        $m = Get-TPMaturityTier -Findings (@(Pass 40) + @(Open 60))
        $m.Tier      | Should -Be 2
        $m.LimitedBy | Should -Be 'score below 60'
    }
}

Describe 'Per-workload scores read each workload''s own controls' {
    It 'a link group that spans workloads counts in each workload' {
        $f = @((F 'TMS-2.3' 'Gap' 'High'), (F 'SPO-2.5' 'Satisfied' 'Medium'))
        $spo = Get-TPCoverageScore -Findings $f -Workload 'SPO'
        $spo.Scored    | Should -Be 1
        $spo.Satisfied | Should -Be 1
        (Get-TPCoverageScore -Findings $f -Workload 'TMS').Gap | Should -Be 1
        # The tenant score still counts the pair once.
        (Get-TPCoverageScore -Findings $f).Scored | Should -Be 1
    }
}

Describe 'A service the run meant to read but did not connect' {
    It 'Exchange that did not connect returns its four keys' {
        $g = @(Get-TPUnconnectedServiceKeys -Connection @{ Graph = $true; EXO = $false; IPPSSession = $true; Teams = $true } -ConnectParams @{})
        $g.Count | Should -Be 1
        $g[0].Service | Should -Be 'Exchange'
        @($g[0].Keys) | Should -Be @('EXO-MailboxConfig', 'EXO-ConnectionFilter', 'EXO-Inventory', 'Defender-Policies')
    }
    It 'a service the run did not want (a -Skip flag or the selection) is not returned' {
        @(Get-TPUnconnectedServiceKeys -Connection @{ Graph = $true; EXO = $true; IPPSSession = $false; Teams = $false } -ConnectParams @{ SkipPurview = $true; SkipTeams = $true }).Count | Should -Be 0
    }
    It 'an app-only run says Purview was not read because of the sign-in' {
        $g = @(Get-TPUnconnectedServiceKeys -Connection @{ Graph = $true; EXO = $true; IPPSSession = $false; Teams = $true } -ConnectParams @{} -AppOnly)
        $g[0].Service | Should -Be 'Purview'
        $g[0].Note    | Should -Match 'certificate or managed-identity sign-in'
    }
    It 'no Graph session returns the Graph keys and none of Exchange''s' {
        $g = @(Get-TPUnconnectedServiceKeys -Connection @{ Graph = $false; EXO = $true; IPPSSession = $true; Teams = $true } -ConnectParams @{})
        $g[0].Service | Should -Be 'Graph'
        @($g[0].Keys) | Should -Contain 'AAD-CAPolicies'
        @($g[0].Keys) | Should -Not -Contain 'EXO-MailboxConfig'
        @($g[0].Keys) | Should -Not -Contain 'DNS-EmailRecords'
    }
    It 'the coverage it records makes the maturity label provisional' {
        $cov = @{ 'Teams' = @{ Status = 'Failed'; Note = 'Microsoft Teams did not connect.' } }
        $m = Get-TPMaturityTier -Findings (Pass 10) -Coverage $cov
        $m.EvidenceComplete     | Should -BeFalse
        $m.IncompleteCollectors | Should -Contain 'Teams (Failed)'
    }
    It 'the connect phase records it (wired, not only defined)' {
        $src = Get-Content (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
        $src | Should -Match 'Get-TPUnconnectedServiceKeys -Connection \$conn'
        $src | Should -Match "Register-TPCoverage -Family \`$k -Status 'Failed' -Note \`$gap\.Note"
    }
}

Describe 'Coverage statuses are stored in their canonical case' {
    It 'a lowercase status reads as the status the tier compares' {
        Clear-TPState
        Register-TPCoverage -Family 'Teams' -Status 'failed'
        (Get-TPCoverage)['Teams'].Status | Should -BeExactly 'Failed'
        Clear-TPState
    }
}

Describe 'A finding without -Severity takes its control''s catalog severity' {
    AfterEach { Clear-TPState }
    It 'a Critical catalog control is Critical, not Informational' {
        Clear-TPState
        Add-TPFinding -ControlId 'DNS-1.3' -State 'Gap' -Category 'Email' -Title 't'
        (Get-TPFindings)[0].Severity | Should -Be 'Critical'
    }
    It 'an explicit -Severity is kept' {
        Clear-TPState
        Add-TPFinding -ControlId 'DNS-1.3' -State 'Gap' -Category 'Email' -Title 't' -Severity 'Low'
        (Get-TPFindings)[0].Severity | Should -Be 'Low'
    }
    It 'reads the catalog through an index, not a scan per finding' {
        $src = Get-Content (Join-Path $script:RepoRoot 'Lib' 'Add-TPFinding.ps1') -Raw
        $src | Should -Match 'Get-TPControlSeverity -ControlId \$ControlId'
        $src | Should -Not -Match 'Get-TPControlById'
    }
    It 'a control outside the catalog keeps the default' {
        Clear-TPState
        Add-TPFinding -ControlId 'SIGNIN-1.1' -State 'Gap' -Category 'Identity' -Title 't'
        (Get-TPFindings)[0].Severity | Should -Be 'Informational'
    }
}

Describe 'An evaluator that throws part-way through a control' {
    AfterEach { Clear-TPState }
    It 'the control in progress gets an Error, so its first pass does not stand as its verdict' {
        Clear-TPState
        $fn = [string](Get-TPControlById -ControlId 'DNS-1.3').EvaluatorFunction
        # A stand-in evaluator in the module's scope: one domain passes, then it throws.
        InModuleScope TenantPosture -Parameters @{ Fn = $fn } {
            param($Fn)
            $script:TPTierTestOriginal = (Get-Item -Path "function:$Fn").ScriptBlock
            Set-Item -Path "function:script:$Fn" -Value {
                Add-TPFinding -ControlId 'DNS-1.3' -State 'Satisfied' -Category 'Email' -Title 't' -Instance 'contoso.com'
                throw 'second domain failed'
            }
            try { Invoke-TPEvaluatorSafe -EvaluatorFunction $Fn -WarningAction SilentlyContinue }
            finally { Set-Item -Path "function:script:$Fn" -Value $script:TPTierTestOriginal }
        }
        $states = @((Get-TPFindings) | Where-Object { $_.ControlId -eq 'DNS-1.3' } | ForEach-Object { $_.State })
        $states | Should -Contain 'Error'
        # Scored as one control in the worst state: not a pass.
        $cov = Get-TPCoverageScore -Findings @(Get-TPFindings | Where-Object { $_.ControlId -eq 'DNS-1.3' })
        $cov.Error     | Should -Be 1
        $cov.Satisfied | Should -Be 0
    }
}

Describe 'An evaluator that throws after writing several controls' {
    AfterEach { Clear-TPState }
    It 'every control it wrote gets an Error, not only the last one' {
        Clear-TPState
        # A stand-in for an evaluator that judges two controls per domain: both
        # pass on the first domain, the first is written again, then it throws.
        InModuleScope TenantPosture {
            $script:TPTierTestOriginal = (Get-Item -Path 'function:Test-TPControlDefender').ScriptBlock
            Set-Item -Path 'function:script:Test-TPControlDefender' -Value {
                Add-TPFinding -ControlId 'DEF-1.1' -State 'Satisfied' -Category 'Email' -Title 't' -Instance 'policy-a'
                Add-TPFinding -ControlId 'DEF-1.2' -State 'Satisfied' -Category 'Email' -Title 't' -Instance 'policy-a'
                Add-TPFinding -ControlId 'DEF-1.1' -State 'Satisfied' -Category 'Email' -Title 't' -Instance 'policy-b'
                throw 'policy-b failed'
            }
            try { Invoke-TPEvaluatorSafe -EvaluatorFunction 'Test-TPControlDefender' -WarningAction SilentlyContinue }
            finally { Set-Item -Path 'function:script:Test-TPControlDefender' -Value $script:TPTierTestOriginal }
        }
        foreach ($id in 'DEF-1.1', 'DEF-1.2') {
            @((Get-TPFindings) | Where-Object { $_.ControlId -eq $id } | ForEach-Object { $_.State }) | Should -Contain 'Error' -Because "$id was written before the throw"
        }
        # A control it owns but never wrote is backfilled once, as before.
        @((Get-TPFindings) | Where-Object { $_.ControlId -eq 'DEF-1.3' }).Count | Should -Be 1
        $cov = Get-TPCoverageScore -Findings @(Get-TPFindings | Where-Object { $_.ControlId -in 'DEF-1.1', 'DEF-1.2' })
        $cov.Satisfied | Should -Be 0
    }
}

Describe 'Section and coverage statuses are compared without regard to case' {
    It 'a lowercase failed section makes the label provisional' {
        $raw = @{ 'EXO-Config' = [pscustomobject]@{ Success = $true; Data = [pscustomobject]@{ SectionStatus = [ordered]@{ Rules = 'failed' } } } }
        $m = Get-TPMaturityTier -Findings @(Pass 10) -RawData $raw
        $m.EvidenceComplete | Should -BeFalse
        @($m.IncompleteCollectors) -join ';' | Should -Match 'EXO-Config'
    }
    It 'the source matches without -cin' {
        $src = Get-Content (Join-Path $script:RepoRoot 'Lib' 'Get-TPMaturityTier.ps1') -Raw
        $src | Should -Not -Match '-cin\s+@\(''Failed'''
    }
}

Describe 'The worst-case score counts errored controls as gaps' {
    It 'half passed and half errored: the score is 100, the worst case is 50' {
        $f = @(Pass 50) + @(Open 50 -State 'Error')
        $m = Get-TPMaturityTier -Findings $f
        $m.Score             | Should -Be 100
        $m.WorstCaseScore    | Should -Be 50
        $m.WorstCaseRawScore | Should -Be 50
    }
    It 'with nothing errored it equals the score' {
        $m = Get-TPMaturityTier -Findings (@(Pass 139) + @(Open 61))
        $m.WorstCaseRawScore | Should -Be $m.RawScore
    }
}

Describe 'The -FailOnScoreBelow gate compares the unrounded worst case' {
    It '69.6 is below 70 though it rounds to 70' {
        $m = Get-TPMaturityTier -Findings (@(Pass 348) + @(Open 152))
        $m.Score | Should -Be 70
        $t = Get-TPThresholdScore -Maturity $m
        $t.Value   | Should -Be 69.6
        $t.Basis   | Should -Be 'WorstCase'
        ($t.Value -lt 70) | Should -BeTrue
    }
    It 'a run whose checks errored is judged on the worst case' {
        $t = Get-TPThresholdScore -Maturity (Get-TPMaturityTier -Findings (@(Pass 50) + @(Open 50 -State 'Error')))
        $t.Value           | Should -Be 50
        $t.Display         | Should -Be 50
        $t.ErroredControls | Should -Be 50
    }
    It 'an older maturity block falls back to RawScore, then Score' {
        (Get-TPThresholdScore -Maturity ([pscustomobject]@{ Score = 70; RawScore = 69.6 })).Basis | Should -Be 'Score'
        (Get-TPThresholdScore -Maturity ([pscustomobject]@{ Score = 70 })).Value | Should -Be 70
        Get-TPThresholdScore -Maturity ([pscustomobject]@{ Tier = 3 }) | Should -BeNullOrEmpty
        Get-TPThresholdScore -Maturity $null | Should -BeNullOrEmpty
    }
    It 'the assessment gate uses it, not the rounded score' {
        $src = Get-Content (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
        $src | Should -Match 'Get-TPThresholdScore -Maturity \$mat'
        $src | Should -Not -Match '\[int\]\$mat\.Score'
    }
}
