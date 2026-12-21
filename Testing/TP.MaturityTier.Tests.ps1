#Requires -Version 7.6
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
<#
.SYNOPSIS
    Pester tests for Get-TPMaturityTier. Pins the 5-tier classification
    (Initial / Developing / Defined / Managed / Optimizing) and the score
    formula so the maturity badge can never disagree with the score ring
    in the HTML report.
#>

Describe 'TenantPosture Maturity Tier Classification' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) {
            Split-Path -Parent $PSScriptRoot
        } else { (Get-Location).Path }
        # v4.10.1: Get-TPMaturityTier now depends on Get-TPObjectField and
        # Get-TPCoverageScore (extracted helpers). Load order matters —
        # Maturity dot-sources the others at call time so they must be in
        # scope first.
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPObjectField.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPCoverageScore.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPMaturityTier.ps1')
    }

    Context 'Tier 5 — Optimizing' {

        It 'Returns Optimizing when score >= 90, no Critical, no High gaps' {
            $f = 1..10 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }
            $m = Get-TPMaturityTier -Findings $f
            $m.Tier  | Should -Be 5
            $m.Label | Should -Be 'Optimizing'
            $m.Score | Should -BeGreaterOrEqual 90
        }

        It 'Falls out of Optimizing if even one High gap is present' {
            $f = @()
            $f += 1..9 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }
            $f += @{ State = 'Gap'; Severity = 'High' }
            $m = Get-TPMaturityTier -Findings $f
            $m.Tier | Should -BeLessThan 5
        }
    }

    Context 'Tier 4 — Managed' {

        It 'Returns Managed when score >= 75, no Critical, <= 3 High gaps' {
            $f = @()
            $f += 1..8 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }
            $f += 1..2 | ForEach-Object { @{ State = 'Gap';       Severity = 'High'   } }
            $m = Get-TPMaturityTier -Findings $f
            $m.Tier  | Should -Be 4
            $m.Label | Should -Be 'Managed'
        }
    }

    Context 'Tier 3 — Defined' {

        It 'Returns Defined when score >= 60 and no Critical gaps' {
            $f = @()
            $f += 1..7 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }
            $f += 1..3 | ForEach-Object { @{ State = 'Gap';       Severity = 'High'   } }
            $m = Get-TPMaturityTier -Findings $f
            $m.Tier         | Should -Be 3
            $m.Label        | Should -Be 'Defined'
            $m.CriticalGaps | Should -Be 0
        }

        It 'Drops to Developing when a Critical gap appears at the same score' {
            $f = @()
            $f += 1..6 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }
            $f += @{ State = 'Gap'; Severity = 'Critical' }
            $f += 1..3 | ForEach-Object { @{ State = 'Gap';       Severity = 'High'   } }
            $m = Get-TPMaturityTier -Findings $f
            $m.Tier  | Should -BeLessOrEqual 2
        }
    }

    Context 'Tier 2 — Developing' {

        It 'Returns Developing when score >= 40 and <= 5 Critical' {
            $f = @()
            $f += 1..4 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }
            $f += @{ State = 'Gap'; Severity = 'Critical' }
            $f += 1..5 | ForEach-Object { @{ State = 'Gap';       Severity = 'High'   } }
            $m = Get-TPMaturityTier -Findings $f
            $m.Tier  | Should -Be 2
            $m.Label | Should -Be 'Developing'
        }
    }

    Context 'Tier 1 — Initial' {

        It 'Returns Initial for low coverage' {
            $f = @()
            $f += @{ State = 'Satisfied'; Severity = 'Medium' }
            $f += 1..9 | ForEach-Object { @{ State = 'Gap'; Severity = 'High' } }
            $m = Get-TPMaturityTier -Findings $f
            $m.Tier  | Should -Be 1
            $m.Label | Should -Be 'Initial'
        }

        It 'Returns Initial when many Critical gaps are present' {
            $f = @()
            $f += 1..3 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }
            $f += 1..6 | ForEach-Object { @{ State = 'Gap';       Severity = 'Critical' } }
            $m = Get-TPMaturityTier -Findings $f
            $m.Tier  | Should -Be 1
        }
    }

    Context 'Score formula' {

        It 'Excludes NotApplicable from scored controls' {
            $f = @()
            $f += @{ State = 'Satisfied';     Severity = 'Medium' }
            $f += @{ State = 'NotApplicable'; Severity = 'Medium' }
            $f += @{ State = 'NotApplicable'; Severity = 'Medium' }
            $m = Get-TPMaturityTier -Findings $f
            $m.ScoredControls | Should -Be 1
            $m.Score          | Should -Be 100
        }

        It 'Counts Partial as half-credit (matches HTML publisher)' {
            $f = @()
            $f += @{ State = 'Satisfied'; Severity = 'Medium' }
            $f += @{ State = 'Partial';   Severity = 'Medium' }
            $m = Get-TPMaturityTier -Findings $f
            $m.Score | Should -Be 75
        }

        It 'Returns score 0 when every finding is NotApplicable' {
            $f = 1..3 | ForEach-Object { @{ State = 'NotApplicable'; Severity = 'Medium' } }
            $m = Get-TPMaturityTier -Findings $f
            $m.Score          | Should -Be 0
            $m.ScoredControls | Should -Be 0
        }
    }

    Context 'Evidence completeness qualifies the label' {

        It 'a run in which every counted finding produced a verdict is complete: Label is the bare tier name and Qualification is empty' {
            $f = @()
            $f += 1..9 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }
            $f += @{ State = 'NotApplicable'; Severity = 'Medium' }
            $m = Get-TPMaturityTier -Findings $f
            $m.EvidenceComplete   | Should -BeTrue
            $m.UnverifiedFindings | Should -Be 0
            $m.Label              | Should -Be 'Optimizing'
            $m.ObservedLabel      | Should -Be 'Optimizing'
            $m.Qualification      | Should -Be ''
        }

        It 'one errored check is enough: there is no threshold below which the label is unqualified' {
            $f = @()
            $f += 1..203 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }
            $f += @{ State = 'Error'; Severity = 'High' }
            $m = Get-TPMaturityTier -Findings $f
            $m.Tier             | Should -Be 5
            $m.EvidenceComplete | Should -BeFalse
            $m.Label            | Should -Be 'Optimizing (provisional: evidence incomplete)'
            $m.Qualification    | Should -Match '^1 of 204 finding\(s\) produced no verdict \(1 errored, 0 with an unrecognized state\)'
        }

        It 'an unrecognized state counts as no verdict, like an Error' {
            $f = @(@{ State = 'Satisfied'; Severity = 'Medium' }, @{ State = 'Pending'; Severity = 'Medium' })
            $m = Get-TPMaturityTier -Findings $f
            $m.EvidenceComplete   | Should -BeFalse
            $m.UnverifiedFindings | Should -Be 1
            $m.Qualification      | Should -Match '\(0 errored, 1 with an unrecognized state\)'
        }

        It 'no scored control at all is provisional too: the tier is a default, not a measurement' {
            $m = Get-TPMaturityTier -Findings @()
            $m.Tier             | Should -Be 1
            $m.EvidenceComplete | Should -BeFalse
            $m.Label            | Should -Be 'Initial (provisional: evidence incomplete)'
            $m.Qualification    | Should -Match 'No control was scored'
            $na = Get-TPMaturityTier -Findings @(1..3 | ForEach-Object { @{ State = 'NotApplicable'; Severity = 'Medium' } })
            $na.EvidenceComplete | Should -BeFalse
            $na.Qualification    | Should -Match 'No control was scored'
            $err = Get-TPMaturityTier -Findings @(@{ State = 'Error'; Severity = 'High' })
            $err.EvidenceComplete | Should -BeFalse
            $err.Qualification    | Should -Match '^None of the 1 finding\(s\)'
        }

        It 'the qualification never reassures' {
            $f = @(@{ State = 'Satisfied'; Severity = 'Medium' }, @{ State = 'Error'; Severity = 'High' })
            $m = Get-TPMaturityTier -Findings $f
            $m.Qualification | Should -Not -Match '(?i)is compliant|no issues|passed|all clear'
        }
    }

    Context 'Output shape' {

        It 'Emits an ordered hashtable with all required keys' {
            $f = @(@{ State = 'Satisfied'; Severity = 'Medium' })
            $m = Get-TPMaturityTier -Findings $f
            $required = @('Tier','Label','Score','CriticalGaps','HighGaps','ScoredControls','ErrorFindings','UnknownStates','Description','ObservedLabel','EvidenceComplete','UnverifiedFindings','Qualification','Satisfied','Partial','Gap','NotApplicable','Total')
            foreach ($k in $required) {
                $m.Contains($k) | Should -BeTrue -Because "key '$k' must exist"
            }
        }

        It 'Tier is always between 1 and 5' {
            $f = @(@{ State = 'Satisfied'; Severity = 'Medium' })
            $m = Get-TPMaturityTier -Findings $f
            $m.Tier | Should -BeGreaterOrEqual 1
            $m.Tier | Should -BeLessOrEqual 5
        }

        It 'Includes ErrorFindings count in the result' {
            $f = @(@{ State = 'Error'; Severity = 'High' })
            $m = Get-TPMaturityTier -Findings $f
            $m.Contains('ErrorFindings') | Should -BeTrue
            $m.ErrorFindings              | Should -Be 1
        }
    }

    Context 'Defensive input handling (post-code-review hardening)' {

        It 'Accepts an empty findings array without throwing a binding error' {
            { Get-TPMaturityTier -Findings @() } | Should -Not -Throw
            $m = Get-TPMaturityTier -Findings @()
            $m.Score          | Should -Be 0
            $m.ScoredControls | Should -Be 0
            $m.Tier           | Should -Be 1
        }

        It 'Excludes State=Error from the score denominator (collector hiccups do not deflate score), and says so: the label is provisional' {
            $f = @()
            $f += 1..50 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }
            $f += 1..50 | ForEach-Object { @{ State = 'Error';     Severity = 'High'   } }
            $m = Get-TPMaturityTier -Findings $f
            # Old behavior: scored=100, sat=50, score=50 — deflated to Developing.
            # Error excluded → scored=50, sat=50, score=100 → tier 5 over the
            # scored half. Excluding a finding does not make it a pass, so the
            # label must not read as an unqualified claim about the whole tenant.
            $m.Score              | Should -Be 100
            $m.ScoredControls     | Should -Be 50
            $m.ErrorFindings      | Should -Be 50
            $m.Tier               | Should -Be 5
            $m.ObservedLabel      | Should -Be 'Optimizing'
            $m.Label              | Should -Be 'Optimizing (provisional: evidence incomplete)'
            $m.EvidenceComplete   | Should -BeFalse
            $m.UnverifiedFindings | Should -Be 50
            $m.Qualification      | Should -Match '^50 of 100 finding\(s\) produced no verdict \(50 errored, 0 with an unrecognized state\)'
            $m.Qualification      | Should -Match 'claim nothing about the rest'
        }

        It 'Handles PSCustomObject findings (FromResults / ConvertFrom-Json shape)' {
            $f = @(
                [pscustomobject]@{ State = 'Satisfied'; Severity = 'Critical' }
                [pscustomobject]@{ State = 'Gap';       Severity = 'High'     }
            )
            { Get-TPMaturityTier -Findings $f } | Should -Not -Throw
            $m = Get-TPMaturityTier -Findings $f
            $m.HighGaps       | Should -Be 1
            $m.ScoredControls | Should -Be 2
        }

        It 'Survives findings missing State or Severity properties under StrictMode' {
            $f = @(
                @{ Foo = 'bar' }                                      # no State at all (hashtable)
                @{ State = 'Satisfied' }                              # no Severity
                [pscustomobject]@{ NotState = 'x' }                   # no State at all (PSCO)
                [pscustomobject]@{ State = 'Gap'; Severity = 'High' } # well-formed
            )
            { Get-TPMaturityTier -Findings $f } | Should -Not -Throw
            $m = Get-TPMaturityTier -Findings $f
            $m.HighGaps | Should -Be 1
        }

        It 'Skips $null entries in the findings array without throwing' {
            # The earlier version of this test contained no $null entries —
            # it would have passed even if the null-skip guard had been
            # deleted. This version uses a Where-Object workaround so the
            # literal $null actually lands in the array under PS7 (a bare
            # @($a, $null, $b) sometimes elides the null via parameter
            # binding rules — wrapping with [object[]] is the canonical fix).
            [object[]] $f = @(
                @{ State = 'Satisfied'; Severity = 'Medium' }
                $null
                @{ State = 'Satisfied'; Severity = 'Medium' }
                $null
                @{ State = 'Gap';       Severity = 'Critical' }
            )
            { Get-TPMaturityTier -Findings $f } | Should -Not -Throw
            $m = Get-TPMaturityTier -Findings $f
            # ScoredControls must reflect only the 3 non-null entries
            # (the prior $Findings.Count math would have given 5, deflating
            # the score by 40% silently on dirty -FromResults baselines).
            $m.ScoredControls | Should -Be 3
            $m.CriticalGaps   | Should -Be 1
        }

        It 'Excludes unknown State values from the denominator (typo-resistant)' {
            # If a future evaluator emits State='Satisifed' (typo) it must
            # NOT silently inflate the denominator the way the prior switch
            # did. The default arm tracks Unknown via UnknownStates.
            [object[]] $f = @(
                @{ State = 'Satisfied';  Severity = 'Medium' }
                @{ State = 'Satisifed';  Severity = 'Medium' }  # typo
                @{ State = 'Pending';    Severity = 'Medium' }  # future state
            )
            $m = Get-TPMaturityTier -Findings $f
            $m.ScoredControls | Should -Be 1
            $m.Score          | Should -Be 100
            $m.UnknownStates  | Should -Be 2
        }
    }

    Context 'Incomplete collection makes the label provisional (#298)' {

        BeforeAll {
            $script:AllPass = 1..10 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }
            $script:Cov = {
                param([hashtable] $Map)
                $h = @{}
                foreach ($k in $Map.Keys) { $h[$k] = [pscustomobject]@{ Status = $Map[$k]; Note = '' } }
                $h
            }
        }

        It 'a Failed collector makes EvidenceComplete false even when every finding has a verdict' {
            $m = Get-TPMaturityTier -Findings $script:AllPass -Coverage (& $script:Cov @{ 'AAD-CAPolicies' = 'Failed'; 'EXO-Mailbox' = 'Collected' })
            $m.EvidenceComplete | Should -BeFalse
            $m.Label            | Should -Match 'provisional'
            $m.ObservedLabel    | Should -Be 'Optimizing'
            $m.Qualification    | Should -Match 'AAD-CAPolicies'
            $m.IncompleteCollectors | Should -Contain 'AAD-CAPolicies (Failed)'
        }

        It 'a Partial collector makes EvidenceComplete false' {
            $m = Get-TPMaturityTier -Findings $script:AllPass -Coverage (& $script:Cov @{ 'M365Copilot' = 'Partial' })
            $m.EvidenceComplete | Should -BeFalse
            $m.Label            | Should -Match 'provisional'
        }

        It 'a section that Failed or was Truncated inside a collector that reported success counts too' {
            foreach ($st in 'Failed', 'Truncated') {
                $raw = @{ 'AAD-Users' = [pscustomobject]@{ Success = $true; Data = [pscustomobject]@{ SectionStatus = [pscustomobject]@{ Guests = $st; Members = 'Collected' } } } }
                $m = Get-TPMaturityTier -Findings $script:AllPass -RawData $raw
                $m.EvidenceComplete | Should -BeFalse -Because "section status $st"
                $m.Qualification    | Should -Match 'AAD-Users'
            }
        }

        It 'a NotRun section and a clean collection leave the evidence complete' {
            $raw = @{ 'AAD-Users' = @{ Success = $true; Data = @{ SectionStatus = @{ Guests = 'NotRun'; Members = 'Collected' } } }; 'DNS-EmailRecords' = @{ Success = $true; Data = @{ Domains = @() } } }
            $m = Get-TPMaturityTier -Findings $script:AllPass -Coverage (& $script:Cov @{ 'DNS-EmailRecords' = 'Collected'; 'EXO-Mailbox' = 'Collected' }) -RawData $raw
            $m.EvidenceComplete | Should -BeTrue
            $m.Label            | Should -Be 'Optimizing'
            @($m.IncompleteCollectors).Count | Should -Be 0
        }

        It 'without collection records the result is what it was (replayed older results)' {
            $m = Get-TPMaturityTier -Findings $script:AllPass
            $m.EvidenceComplete | Should -BeTrue
        }
    }

    # #451: a -Skip flag leaves the controls that read the skipped collection
    # unassessed, so the label is provisional and names what was skipped. The
    # run scope stays Full; only the label and the qualification change.
    Context 'A skipped collection makes the label provisional (#451)' {

        BeforeAll {
            . (Join-Path $script:RepoRoot 'Lib' 'Split-TPCollectorDependency.ps1')
            . (Join-Path $script:RepoRoot 'Lib' 'Get-TPControlDefinitions.ps1')
            . (Join-Path $script:RepoRoot 'Lib' 'Get-TPCloudEnvironment.ps1')
            # Ten passes with no control behind them, plus the control the skip
            # leaves unassessed (DNS-1.1 reads DNS-EmailRecords in Config/controls.json).
            $script:WithDns = @(1..10 | ForEach-Object { @{ State = 'Satisfied'; Severity = 'Medium' } }) +
                @(@{ ControlId = 'DNS-1.1'; State = 'NotApplicable'; Severity = 'High' })
            $script:CovNote = {
                param([hashtable] $Map)
                $h = @{}
                foreach ($k in $Map.Keys) { $h[$k] = [pscustomobject]@{ Status = $Map[$k][0]; Note = $Map[$k][1] } }
                $h
            }
        }

        It 'a collection skipped with a -Skip flag that a control in the run reads makes the label provisional and names it' {
            $cov = & $script:CovNote @{ 'DNS-EmailRecords' = @('Skipped', 'Skipped for this run with -SkipDNS.'); 'EXO-Mailbox' = @('Collected', '') }
            $m = Get-TPMaturityTier -Findings $script:WithDns -Coverage $cov
            $m.EvidenceComplete  | Should -BeFalse
            $m.ObservedLabel     | Should -Be 'Optimizing'
            $m.Label             | Should -Be 'Optimizing (provisional: collection skipped)'
            $m.SkippedCollectors | Should -Be @('DNS-EmailRecords')
            $m.Qualification     | Should -Match 'skipped for this run with a -Skip flag: DNS-EmailRecords'
            @($m.IncompleteCollectors).Count | Should -Be 0
        }

        It 'a skipped collection that no control in the run reads leaves the label as it was' {
            # AAD-SignInEvidence feeds the baseline views only; no control's
            # CollectorDependency names it.
            $cov = & $script:CovNote @{ 'AAD-SignInEvidence' = @('Skipped', 'Skipped for this run with -SkipSignInEvidence.'); 'DNS-EmailRecords' = @('Collected', '') }
            $m = Get-TPMaturityTier -Findings $script:WithDns -Coverage $cov
            $m.EvidenceComplete | Should -BeTrue
            $m.Label            | Should -Be 'Optimizing'
            @($m.SkippedCollectors).Count | Should -Be 0
        }

        It 'a service this Microsoft cloud cannot read makes the label provisional with its own wording' {
            $teams = @(@{ ControlId = 'TMS-1.3'; State = 'NotApplicable'; Severity = 'Medium' })
            $note = Get-TPCloudUnavailableNote -Environment 'gcchigh' -Service 'Teams'
            $cov = & $script:CovNote @{ 'Teams' = @('Skipped', $note) }
            $m = Get-TPMaturityTier -Findings (@($script:WithDns) + $teams) -Coverage $cov
            $m.EvidenceComplete           | Should -BeFalse
            $m.Label                      | Should -Be 'Optimizing (provisional: not available in this cloud)'
            $m.CloudUnavailableCollectors | Should -Be @('Teams')
            @($m.SkippedCollectors).Count | Should -Be 0
            $m.Qualification              | Should -Match 'not available in this Microsoft cloud: Teams'
            $m.Qualification              | Should -Not -Match '-Skip flag'
        }

        # Was (#298): a -Skip flag left the evidence complete. When the catalog
        # cannot be read, the tier cannot tell which skips a control reads and
        # counts every one: it claims less, never more.
        It 'when the control catalog cannot be read, every skipped collection counts' {
            function Get-TPControlDefinitions { throw 'controls.json could not be read' }
            $cov = & $script:CovNote @{ 'Teams' = @('Skipped', 'Skipped for this run with -SkipTeams.') }
            $m = Get-TPMaturityTier -Findings $script:WithDns -Coverage $cov
            $m.EvidenceComplete  | Should -BeFalse
            $m.Label             | Should -Be 'Optimizing (provisional: collection skipped)'
            $m.SkippedCollectors | Should -Be @('Teams')
        }
    }
}
