#Requires -Version 7.6
#
# Get-TPMaturityTier.ps1  (v4.10.1)
#
# Purpose: Derived classification of tenant security posture into a 5-tier
#          maturity model. Reads the finished findings stream from a run and
#          returns a single tier label, numeric level, and the score / gap
#          counts that fed the decision. Implements roadmap F1.
#
# Inputs:  Findings array (post-evaluation) — same shape Get-TPFindings emits.
#          Accepts an empty array (silent zero-score result, not a binding error).
# Outputs: [ordered] hashtable with Tier (1-5), Label, Score, CriticalGaps,
#          HighGaps, ScoredControls, ErrorFindings, UnknownStates, Description,
#          ObservedLabel, EvidenceComplete, UnverifiedFindings, Qualification,
#          IncompleteCollectors, SkippedCollectors, CloudUnavailableCollectors,
#          plus per-state counts (Satisfied, Partial, Gap, NotApplicable, Total).
#          Safe to serialize as JSON.
#
# Tier rules (combination of coverage % across license-applicable controls
# and the count of open Critical/High controls — captures both "wide" and
# "deep"). The tier is the LOWER of two tiers:
#
#   tier  score tier (RawScore)   gap tier (open Critical / open High)
#   5     >= 90                   0 Critical and 0 High
#   4     >= 75                   0 Critical and High <= 3
#   3     >= 60                   0 Critical and High <= 10
#   2     >= 40                   Critical <= 5
#   1     below 40                more than 5 Critical
#
# which is the same as the original chained rules (roadmap v4.7, Feature 1)
# with a High limit at tier 3. ScoreTier, GapTier and LimitedBy say which one
# set the tier, so a 95% tenant held at Developing by one Critical gap is
# described as that, not as "coverage is uneven".
#
# Counting (one per control): the counts are over Get-TPScoringFindings, one
# entry per control and per link group (Config/control-links.json), as the
# score is. Counting raw findings counted DNS-1.3 once per domain (six domains
# with one record missing dropped a tenant to Initial) and a linked pair such
# as EXO-6.1/EXO-7.1 twice for one setting. An OPEN control is a Gap or a
# Partial: a Critical control only part-way configured is not "0 Critical".
# CriticalGaps / HighGaps stay the Gap-only counts (the -FailOnCritical /
# -FailOnHigh gates read them); CriticalPartial / HighPartial are the rest.
#
# The cut points compare the UNROUNDED score (RawScore): a rounded 89.5 is 90,
# which promoted a tenant to Optimizing it had not reached.
#
# Not implemented: the roadmap's "sustained" condition for Managed and
# Optimizing (two or three consecutive assessments). The tier describes one
# run; it reads no history.
#
# Score derivation matches Get-TPCoverageScore's default (Error excluded):
#   score = round(100 * (Satisfied + 0.5*Partial) / ScoredControls)
#   ScoredControls = total findings - NotApplicable - Error - Unknown
#
# Why Error is excluded from the denominator: an `Error` finding means the
# evaluator threw (transient Graph throttling, missing scope, partial collection).
# Counting it as a gap punishes the operator for tool problems and turns
# `-FailOnScoreBelow` in CI into a false alarm on flaky tenants.
#
# Why the label is then QUALIFIED: excluding a finding from the denominator
# does not make it a pass. A run in which half the checks errored and the other
# half passed used to print an unqualified "Optimizing", which reads as a claim
# about the whole tenant. The tier and the score are still computed over the
# scored controls (that is what the number means), but whenever any finding
# produced no verdict (Error, or a state the formula does not know) or no
# control was scored at all, EvidenceComplete is $false, Label carries
# "(provisional: evidence incomplete)", ObservedLabel keeps the bare tier name
# and Qualification says how many findings produced no verdict. There is no
# threshold below which this is waived: one errored check is one control the
# label says nothing about, and the counts let the reader weigh it.
#
# #298: the same qualification applies when an attempted collection did not
# complete (-Coverage Failed/Partial, -RawData SectionStatus Failed/Truncated),
# even if every finding has a verdict; IncompleteCollectors names them.
#
# #451: a collection skipped for the run (-Coverage Skipped) that a control in
# the run reads also makes the label provisional. A -Skip flag gives the reason
# "collection skipped" (SkippedCollectors); a service the run's Microsoft cloud
# cannot read (Skipped with Get-TPCloudUnavailableNote's note) gives "not
# available in this cloud" (CloudUnavailableCollectors). The run scope stays
# Full: Get-TPRunScope is about the control selection, not about skips.
#
# v4.10.1: the coverage-score computation moved into Lib/Get-TPCoverageScore.ps1
# (one canonical formula across all publishers + this helper). The shape-agnostic
# field reader moved into Lib/Get-TPObjectField.ps1. This file now does only
# the tier classification — the Critical/High counts are computed locally
# because they are severity-aware (not coverage math).

function Get-TPMaturityTier {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Findings,

        # The run's control selection (Metadata.ControlSelection) when it was a
        # partial run (-ControlId / -ExcludeControlId). A partial run is never an
        # unqualified tier: the label and the qualification say how many controls
        # were selected, because a three-control run that passes is not a tenant
        # at "Optimizing".
        [AllowNull()]
        [object] $Selection,

        # The run's collection records (#298): Get-TPCoverage (family -> Status)
        # and Get-TPRawData (key -> envelope). A collector that ran and Failed or
        # came back Partial, or a SectionStatus that Failed or was Truncated,
        # leaves the evidence incomplete even when every finding has a verdict:
        # the controls that read it may have judged a partial list. Skipped (an
        # operator's -Skip flag, or a service the run's cloud cannot read) is
        # not a failure but leaves the controls that read it unassessed, so it
        # makes the label provisional too when a control in the run reads it
        # (#451). NotCollected and NotRun change nothing. Statuses are compared
        # without regard to case, so a collector that writes 'failed' still counts. Omitted (a replayed
        # results file without them) changes nothing.
        [AllowNull()]
        [object] $Coverage,

        [AllowNull()]
        [object] $RawData
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $cov = Get-TPCoverageScore -Findings $Findings

    # Open Critical/High controls, one per control and link group (see the
    # header): the score's own unit, so a per-domain control or a linked pair
    # counts once.
    # The severity of an entry is the HIGHEST among the control's (or link
    # group's) findings in the entry's state, not the representative's own:
    # a DMARC check can be a High Gap on one domain (unrecognized policy) and a
    # Critical Gap on another (no record), and the representative is whichever
    # came first.
    $sevRank = @{ 'Critical' = 4; 'High' = 3; 'Medium' = 2; 'Low' = 1 }
    $links   = if (Get-Command Get-TPControlLinkMap -ErrorAction SilentlyContinue) { Get-TPControlLinkMap } else { @{} }
    $groupOf = { param($Cid) if ($links.ContainsKey($Cid)) { [string]$links[$Cid].Primary } else { $Cid } }
    $topSeverity = @{}
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $cid = [string](Get-TPObjectField -Item $f -Key 'ControlId' -Default '')
        if (-not $cid) { continue }
        $key = "$(& $groupOf $cid)|$([string](Get-TPObjectField -Item $f -Key 'State' -Default ''))"
        $sev = [string](Get-TPObjectField -Item $f -Key 'Severity' -Default '')
        if (-not $topSeverity.ContainsKey($key) -or ($sevRank[$sev] ?? 0) -gt ($sevRank[$topSeverity[$key]] ?? 0)) { $topSeverity[$key] = $sev }
    }

    $crit = 0; $high = 0; $critPartial = 0; $highPartial = 0
    foreach ($f in @(Get-TPScoringFindings -Findings $Findings)) {
        if ($null -eq $f) { continue }
        $state    = [string](Get-TPObjectField -Item $f -Key 'State' -Default '')
        $severity = [string](Get-TPObjectField -Item $f -Key 'Severity' -Default '')
        $cid      = [string](Get-TPObjectField -Item $f -Key 'ControlId' -Default '')
        if ($cid) {
            $key = "$(& $groupOf $cid)|$state"
            if ($topSeverity.ContainsKey($key)) { $severity = $topSeverity[$key] }
        }
        if ($state -eq 'Gap') {
            if     ($severity -eq 'Critical') { $crit++ }
            elseif ($severity -eq 'High')     { $high++ }
        } elseif ($state -eq 'Partial') {
            if     ($severity -eq 'Critical') { $critPartial++ }
            elseif ($severity -eq 'High')     { $highPartial++ }
        }
    }
    $openCrit = $crit + $critPartial
    $openHigh = $high + $highPartial

    $score    = $cov.Score
    $rawScore = [double]$cov.RawScore
    # The worst case: every errored control counted as a gap (in the
    # denominator, no credit). The score leaves errors out by design, so a run
    # in which half the checks errored and the rest passed scores 100; the
    # -FailOnScoreBelow gate compares this instead, so a broken run cannot
    # pass it. Equal to the score when nothing errored.
    $worst = Get-TPCoverageScore -Findings $Findings -ErrorHandling Gap
    $worstScore    = [int]$worst.Score
    $worstRawScore = [double]$worst.RawScore

    $scoreTier = if ($rawScore -ge 90) { 5 } elseif ($rawScore -ge 75) { 4 } elseif ($rawScore -ge 60) { 3 } elseif ($rawScore -ge 40) { 2 } else { 1 }
    $gapTier   = if ($openCrit -eq 0 -and $openHigh -eq 0) { 5 }
                 elseif ($openCrit -eq 0 -and $openHigh -le 3) { 4 }
                 elseif ($openCrit -eq 0 -and $openHigh -le 10) { 3 }
                 elseif ($openCrit -le 5) { 2 }
                 else { 1 }
    $tier = [Math]::Min($scoreTier, $gapTier)

    $tierName = @{ 1 = 'Initial'; 2 = 'Developing'; 3 = 'Defined'; 4 = 'Managed'; 5 = 'Optimizing' }
    $tierDesc = @{
        1 = 'Foundational gaps remain — establish identity hardening, MFA, and audit logging before deepening other workloads.'
        2 = 'Core controls exist but coverage is uneven. Close remaining Critical gaps and standardize identity + email hardening first.'
        3 = 'Security baseline is in place across most workloads. Move toward measured operations — runbooks, change controls, evidence retention.'
        4 = 'Controls are tracked and enforced. Drive remaining High-severity gaps to closure and add proactive drift detection.'
        5 = 'Posture is continuously measured and tuned. Focus on threat-hunting depth, regression alerting, and supply-chain governance.'
    }
    $label = $tierName[$tier]

    # Which limit set the tier. When the open controls hold the tier below what
    # the score reaches, the description says so instead of the tier's generic
    # sentence ("coverage is uneven" about a 95% tenant with one Critical gap).
    $openText = {
        param($Sev, $GapCount, $PartialCount)
        $total = $GapCount + $PartialCount
        $parts = @()
        if ($GapCount -gt 0)     { $parts += "$GapCount gap" }
        if ($PartialCount -gt 0) { $parts += "$PartialCount partial" }
        "$total open $Sev control(s) ($($parts -join ', '))"
    }
    $limitedBy = ''
    if ($gapTier -lt $scoreTier) {
        # Any open Critical control caps the gap tier at Developing, so it is
        # the limit whenever there is one; otherwise the High count is.
        $limitedBy = if ($openCrit -gt 0) { & $openText 'Critical' $crit $critPartial } else { & $openText 'High' $high $highPartial }
        $desc = "The score ($score) reaches $($tierName[$scoreTier]), but $limitedBy keep the tier at $label. Close them first: the tier rises with them, not with more coverage."
    } else {
        $desc = $tierDesc[$tier]
        if ($tier -lt 5) {
            $next = @{ 1 = 40; 2 = 60; 3 = 75; 4 = 90 }[$tier]
            $limitedBy = "score below $next"
            # Both limits at the same tier: a higher score alone would not
            # lift it, so name the open controls too.
            if ($gapTier -eq $scoreTier) {
                $limitedBy += '; ' + $(if ($openCrit -gt 0) { & $openText 'Critical' $crit $critPartial } else { & $openText 'High' $high $highPartial })
            }
            if ($score -ge $next) {
                # Only when rounding hides it: the printed score reads as the cut point.
                $desc += " The unrounded score ($([Math]::Round($rawScore, 2).ToString([cultureinfo]::InvariantCulture))) is below $next, the cut point for $($tierName[$tier + 1])."
            }
        }
    }

    # Evidence completeness. Error and unknown-state findings are outside the
    # denominator, so the score says nothing about them; a run with no scored
    # control has a score of 0 that is a default, not a measurement. Either
    # way the classification is provisional and says so in every surface that
    # prints the label (console, JSON metadata, downstream dashboards).
    $unverified = [int]$cov.Error + [int]$cov.Unknown

    # Attempted collections that did not complete (#298). Names are sorted so
    # the qualification reads the same on every run.
    $keysOf = {
        param($Obj)
        if ($null -eq $Obj) { return @() }
        if ($Obj -is [System.Collections.IDictionary]) { return @($Obj.Keys | ForEach-Object { [string]$_ }) }
        return @($Obj.PSObject.Properties | ForEach-Object { $_.Name })
    }
    $incomplete = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    # A collection that feeds only a view (the group hygiene list) or a context
    # sentence on a finding (the Defender for Endpoint device counts on INT-2.1)
    # decides no verdict, so its completeness says nothing about the tier.
    $viewOnly = @(try { Get-TPViewOnlyRawDataKeys } catch { @() })
    foreach ($family in (& $keysOf $Coverage)) {
        if ($family -in $viewOnly) { continue }
        $entry  = Get-TPObjectField -Item $Coverage -Key $family -Default $null
        $status = [string](Get-TPObjectField -Item $entry -Key 'Status' -Default '')
        if ($status -in @('Failed', 'Partial')) { [void]$incomplete.Add("$family ($status)") }
    }
    foreach ($key in (& $keysOf $RawData)) {
        if ($key -in $viewOnly) { continue }
        $envelope = Get-TPObjectField -Item $RawData -Key $key -Default $null
        $data     = Get-TPObjectField -Item $envelope -Key 'Data' -Default $null
        $sections = Get-TPObjectField -Item $data -Key 'SectionStatus' -Default $null
        foreach ($section in (& $keysOf $sections)) {
            $st = [string](Get-TPObjectField -Item $sections -Key $section -Default '')
            if ($st -in @('Failed', 'Truncated')) { [void]$incomplete.Add("$key.$section ($st)") }
        }
    }
    $incompleteCollectors = @($incomplete)
    $collectionIncomplete = $incompleteCollectors.Count -gt 0

    # Collections skipped for this run (#451): one rule, Get-TPSkippedCollections.
    $skips = Get-TPSkippedCollections -Coverage $Coverage -Findings $Findings
    $skippedCollectors          = @($skips.Operator)
    $cloudUnavailableCollectors = @($skips.Cloud)

    # $evidenceGap is "a finding produced no verdict or a collection did not
    # complete" (the "evidence incomplete" reason); a skip is its own reason.
    $evidenceGap = -not ($unverified -eq 0 -and [int]$cov.Scored -gt 0 -and -not $collectionIncomplete)
    $evidenceComplete = -not $evidenceGap -and $skippedCollectors.Count -eq 0 -and $cloudUnavailableCollectors.Count -eq 0
    $observedLabel = $label
    $qualification = ''
    $partialRun = $false; $selectedCount = 0; $totalControls = 0
    if ($null -ne $Selection -and [bool](Get-TPObjectField -Item $Selection -Key 'Partial' -Default $true)) {
        $partialRun    = $true
        $selectedCount = [int](Get-TPObjectField -Item $Selection -Key 'SelectedCount' -Default 0)
        $totalControls = [int](Get-TPObjectField -Item $Selection -Key 'TotalControls' -Default 0)
    }
    $partialSentence = if ($partialRun) {
        "Partial run: $selectedCount of $totalControls controls were selected. The score and the tier describe those controls only and claim nothing about the other $([math]::Max(0, $totalControls - $selectedCount))."
    } else { '' }
    if (-not $evidenceComplete -or $partialRun) {
        $evidenceComplete = $false
        # Each reason adds a phrase to the label and a sentence to the
        # qualification, in this order: partial run, evidence incomplete,
        # collection skipped, not available in this cloud.
        $reasons   = [System.Collections.Generic.List[string]]::new()
        $sentences = [System.Collections.Generic.List[string]]::new()
        if ($partialRun) {
            $reasons.Add("partial run, $selectedCount of $totalControls controls")
            $sentences.Add($partialSentence)
        }
        if ($evidenceGap) {
            $reasons.Add('evidence incomplete')
            $counted = [int]$cov.Scored + $unverified
            if ([int]$cov.Scored -eq 0) {
                if ($counted -eq 0) { $sentences.Add('No control was scored, so the tier is a default, not a measurement of this tenant.') }
                else { $sentences.Add("None of the $counted finding(s) with a state the score formula counts produced a verdict ($($cov.Error) errored, $($cov.Unknown) with an unrecognized state), so the tier is a default, not a measurement of this tenant.") }
            } elseif ($unverified -gt 0) {
                $sentences.Add("$unverified of $counted finding(s) produced no verdict ($($cov.Error) errored, $($cov.Unknown) with an unrecognized state). The score and the tier are computed over the $($cov.Scored) scored control(s) only and claim nothing about the rest; the Assessment Scope section names them. Not-applicable findings are excluded by design (license-gated, advisory, or not collected) and are listed there as well.")
            }
            if ($collectionIncomplete) {
                $sentences.Add("$($incompleteCollectors.Count) collection(s) the run attempted did not complete: $($incompleteCollectors -join ', '). Controls that read them may have judged incomplete data, so the tier is provisional; the Assessment Scope section lists the collection status.")
            }
        }
        if ($skippedCollectors.Count -gt 0) {
            $reasons.Add('collection skipped')
            $sentences.Add("$($skippedCollectors.Count) collection(s) were skipped for this run with a -Skip flag: $($skippedCollectors -join ', '). The controls that read them were not assessed, so the score and the tier claim nothing about them; the Assessment Scope section lists them.")
        }
        if ($cloudUnavailableCollectors.Count -gt 0) {
            $reasons.Add('not available in this cloud')
            $sentences.Add("$($cloudUnavailableCollectors.Count) collection(s) are not available in this Microsoft cloud: $($cloudUnavailableCollectors -join ', '). The controls that read them were not assessed, so the score and the tier claim nothing about them; the Assessment Scope section lists them.")
        }
        $qualification = $sentences -join ' '
        $label = "$observedLabel (provisional: $($reasons -join '; '))"
    }

    [ordered]@{
        Tier            = $tier
        Label           = $label
        Score           = $score
        # Unrounded: the cut points compare this.
        RawScore        = $rawScore
        # Errored controls counted as gaps: the -FailOnScoreBelow gate compares
        # WorstCaseRawScore.
        WorstCaseScore    = $worstScore
        WorstCaseRawScore = $worstRawScore
        # One per control and link group; Gap only (the -FailOn* gates read these).
        CriticalGaps    = $crit
        HighGaps        = $high
        # Controls part-way configured; they hold the tier like a gap.
        CriticalPartial = $critPartial
        HighPartial     = $highPartial
        # The two tiers the tier is the lower of, and what set it.
        ScoreTier       = $scoreTier
        GapTier         = $gapTier
        LimitedBy       = $limitedBy
        ScoredControls  = $cov.Scored
        ErrorFindings   = $cov.Error
        UnknownStates   = $cov.Unknown
        Description     = $desc
        # Evidence completeness (see the header): the bare tier name, whether every
        # counted finding produced a verdict, how many did not, and the sentence that
        # qualifies the label when they did not.
        ObservedLabel      = $observedLabel
        EvidenceComplete   = $evidenceComplete
        UnverifiedFindings = $unverified
        Qualification      = $qualification
        # Attempted collections that failed or came back partial (#298).
        IncompleteCollectors = $incompleteCollectors
        # Collections skipped with a -Skip flag that a control in the run reads (#451).
        SkippedCollectors    = $skippedCollectors
        # Collections the run's Microsoft cloud cannot read that a control in the run reads (#451).
        CloudUnavailableCollectors = $cloudUnavailableCollectors
        # A partial run (-ControlId): how many controls the tier covers.
        PartialRun         = $partialRun
        SelectedControls   = $selectedCount
        TotalControls      = $totalControls
        # v4.10.1 — per-state counts pulled through from the coverage helper
        # so the orchestrator's summary banner and any future caller reads
        # from one source instead of re-deriving with Where-Object.
        Satisfied       = $cov.Satisfied
        Partial         = $cov.Partial
        Gap             = $cov.Gap
        NotApplicable   = $cov.NA
        Total           = $cov.Total
    }
}

function Get-TPSkippedCollections {
    <#
    .SYNOPSIS
        The collections a run skipped that a control in the run reads, split
        into operator skips and services the Microsoft cloud cannot read (#451).
    .DESCRIPTION
        The one rule for "this run skipped a collection", used by the maturity
        label (Get-TPMaturityTier), the drift report (Get-TPDriftSkipSet) and
        the fleet model (Get-TPFleetModel).
        A -Skip flag leaves every control that reads the collection unassessed.
        Only a skip that a control in the run reads counts: one that no finding
        depends on (the sign-in evidence only the baseline views read, or a
        workload a partial run did not select) changes nothing. Without the
        catalog every skip counts, which claims less, never more. A collection
        that feeds only a view decides no verdict and is left out.

        A service the run's Microsoft cloud cannot read is recorded as Skipped
        with the cloud's own note (Get-TPCloudUnavailableNote); it is no
        operator choice, so it is returned apart, in Cloud.
    .PARAMETER Coverage
        Get-TPCoverage output, or a results file's Coverage block: family ->
        { Status, Note }. Only Status 'Skipped' is read.
    .PARAMETER Findings
        The run's findings; their ControlIds decide which collections are read.
    .OUTPUTS
        [ordered] @{ Operator = [string[]]; Cloud = [string[]] }, each sorted
        ordinally.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [object] $Coverage,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Findings = @()
    )
    $familiesOf = if ($null -eq $Coverage) { @() }
                  elseif ($Coverage -is [System.Collections.IDictionary]) { @($Coverage.Keys | ForEach-Object { [string]$_ }) }
                  else { @($Coverage.PSObject.Properties | ForEach-Object { $_.Name }) }

    $readKeys = $null
    try {
        if ((Get-Command Get-TPControlDefinitions -ErrorAction Ignore) -and (Get-Command Split-TPCollectorDependency -ErrorAction Ignore)) {
            $dependencyOf = @{}
            foreach ($c in @(Get-TPControlDefinitions)) { $dependencyOf[[string]$c.ControlId] = [string]$c.CollectorDependency }
            $keys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($f in @($Findings)) {
                if ($null -eq $f) { continue }
                $cid = [string](Get-TPObjectField -Item $f -Key 'ControlId' -Default '')
                if (-not $cid -or -not $dependencyOf.ContainsKey($cid)) { continue }
                foreach ($dep in @(Split-TPCollectorDependency $dependencyOf[$cid])) { [void]$keys.Add($dep) }
            }
            $readKeys = $keys
        }
    } catch { Write-Verbose "controls.json unavailable to the skipped-collection rule, so every skipped collection counts: $($_.Exception.Message)"; $readKeys = $null }

    $viewOnly     = @(try { Get-TPViewOnlyRawDataKeys } catch { @() })
    $canTellCloud = [bool](Get-Command Test-TPCloudUnavailableNote -ErrorAction Ignore)
    $operator = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    $cloud    = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($family in $familiesOf) {
        if ($family -in $viewOnly) { continue }
        $entry = Get-TPObjectField -Item $Coverage -Key $family -Default $null
        if ([string](Get-TPObjectField -Item $entry -Key 'Status' -Default '') -cne 'Skipped') { continue }
        if ($null -ne $readKeys -and -not $readKeys.Contains($family)) { continue }
        $note = [string](Get-TPObjectField -Item $entry -Key 'Note' -Default '')
        if ($canTellCloud -and (Test-TPCloudUnavailableNote -Text $note)) { [void]$cloud.Add($family) }
        else { [void]$operator.Add($family) }
    }
    return [ordered]@{ Operator = [string[]]@($operator); Cloud = [string[]]@($cloud) }
}

function Get-TPThresholdScore {
    <#
    .SYNOPSIS
        The score the -FailOnScoreBelow gate compares, from a Get-TPMaturityTier
        result: the unrounded worst-case score (errored controls counted as
        gaps), else the unrounded score, else the rounded score of an older
        result. $null when none is there.
    .DESCRIPTION
        Unrounded, so a raw 69.6 does not pass a threshold of 70 by rounding
        to it. Worst case, so a run whose checks errored cannot pass the gate
        on the checks that did run. Display is the rounded number the console
        prints; ErroredControls is how many errored findings the worst case
        counted.
    .OUTPUTS
        [ordered] @{ Value = [double]; Display = [int]; Basis = 'WorstCase' |
        'Score' | 'RoundedScore'; ErroredControls = [int] }, or $null.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Maturity)
    if ($null -eq $Maturity) { return $null }
    $errored = [int](Get-TPObjectField -Item $Maturity -Key 'ErrorFindings' -Default 0)
    foreach ($pair in @(@('WorstCaseRawScore', 'WorstCaseScore', 'WorstCase'), @('RawScore', 'Score', 'Score'), @('Score', 'Score', 'RoundedScore'))) {
        $v = Get-TPObjectField -Item $Maturity -Key $pair[0] -Default $null
        if ($null -eq $v -or "$v" -eq '') { continue }
        $display = Get-TPObjectField -Item $Maturity -Key $pair[1] -Default $null
        if ($pair[2] -eq 'WorstCase') { $display = Get-TPObjectField -Item $Maturity -Key 'WorstCaseScore' -Default $v }
        return [ordered]@{
            Value           = [double]$v
            Display         = [int](ConvertTo-TPScorePercent -Percent ([double]$(if ($null -ne $display) { $display } else { $v })))
            Basis           = $pair[2]
            ErroredControls = $(if ($pair[2] -eq 'WorstCase') { $errored } else { 0 })
        }
    }
    return $null
}
