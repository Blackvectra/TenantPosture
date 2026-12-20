#Requires -Version 7.6
#
# Get-TPCoverageScore.ps1  (v4.10.1)
#
# Purpose: Canonical coverage-score helper. Returns the per-state count
#          breakdown plus a normalized 0-100 score derived from the standard
#          formula:
#
#              Score = round(100 * (Satisfied + 0.5 * Partial) / Scored)
#
#          rounded half away from zero (74.5 is 75, 89.5 is 90), so every
#          half point rounds the same way. RawScore is the unrounded value:
#          a threshold (the maturity tier's cut points) compares RawScore, so
#          89.5 is not promoted to a 90 cut point by rounding.
#
#          Created to consolidate the four divergent inline copies that
#          previously existed in Get-TPMaturityTier, Publish-TPAssessmentHTML
#          (3 sites: tenant / per-workload / per-framework), Publish-TPAssessmentSummary,
#          Publish-TPDeltaReport (nested Get-Score function), and
#          Publish-TPRemediationPlaybook. Each site had drifted to a slightly
#          different denominator rule — see -ErrorHandling parameter for the
#          two variants that are now selectable instead of duplicated.
#
# Inputs:  -Findings           array of finding objects (hashtable, ordered, or
#                              PSCustomObject — shape-agnostic via
#                              Get-TPObjectField). $null entries are skipped.
#                              Empty/null array returns all zeros, no throw.
#          -Workload           optional ControlId prefix filter (e.g. 'AAD').
#                              Matches "$Workload-*" via the standard
#                              ControlId-prefix convention.
#          -FrameworkId        optional citation filter (e.g. 'CIS').
#                              A finding counts when one of its FrameworkIds
#                              is "<FrameworkId>:<id>" (the Key:value shape of
#                              Get-TPFrameworkCitations). The colon is part of
#                              the match: 'CIS' and 'CISControls' share a
#                              prefix and are different frameworks. The XLSX
#                              matrix (Publish-TPComplianceMatrix) applies the
#                              same rule in Python (startswith(fw + ':')).
#                              Findings without FrameworkIds are excluded when
#                              this filter is active.
#          -ErrorHandling      'Exclude' (default) drops Error findings from
#                              the denominator — matches Maturity-tier
#                              semantics and the rationale at the top of
#                              Get-TPMaturityTier.ps1: a flaky Graph throttle
#                              shouldn't tank a CI gate.
#                              'Gap' counts Error in the denominator (treated
#                              as a soft gap). Preserved for the publishers
#                              that historically used this variant.
#
# Outputs: [ordered] hashtable:
#            @{
#                Satisfied      = <int>   count
#                Partial        = <int>
#                Gap            = <int>
#                NA             = <int>   NotApplicable
#                Error          = <int>
#                Unknown        = <int>   State values not in the known set
#                                          (e.g., typo'd 'Satisifed' or future
#                                           state). Always excluded from Scored.
#                Total          = <int>   non-null findings classified
#                Scored         = <int>   the denominator (per -ErrorHandling)
#                Score          = <int>   0..100, rounded; 0 when Scored == 0
#                RawScore       = <double> 0..100, unrounded; 0 when Scored == 0
#            }

function Get-TPCoverageScore {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Findings,

        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [string] $Workload,

        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [string] $FrameworkId,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Exclude','Gap')]
        [string] $ErrorHandling = 'Exclude'
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $total = 0
    $sat = 0; $part = 0; $gap = 0; $na = 0; $err = 0; $unknown = 0

    # The workload filter runs BEFORE the link grouping: a link group can span
    # workloads (TMS-2.3 with SPO-2.5), and grouping first reported the group
    # under its primary's workload only, so SPO-2.5 never reached the SPO
    # score. Within one workload, linked members still count once.
    $source = @($Findings)
    if ($Workload) {
        $source = @(foreach ($f in $source) {
            if ($null -eq $f) { continue }
            $cid = [string](Get-TPObjectField -Item $f -Key 'ControlId' -Default '')
            if (-not $cid) { continue }
            if (($cid -replace '-.*$','') -ne $Workload) { continue }
            $f
        })
    }

    foreach ($f in (Get-TPScoringFindings -Findings $source)) {
        if ($null -eq $f) { continue }

        if ($FrameworkId) {
            $fwIds = Get-TPObjectField -Item $f -Key 'FrameworkIds'
            # Escape before use as a regex. Callers today pass literals
            # (CIS / SCuBA / NIST / CMMC), but an unescaped value lets a
            # future caller wiring this from operator input or a
            # controls.json field silently change matching semantics via
            # regex metacharacters (. + * [). Defense in depth.
            # The trailing colon keeps 'CIS' from matching 'CISControls:'
            # citations (Blackvectra/TenantPosture#411).
            $fwPattern = '^' + [regex]::Escape($FrameworkId) + ':'
            if (-not $fwIds) { continue }
            $match = $false
            foreach ($id in @($fwIds)) {
                if ($id -match $fwPattern) { $match = $true; break }
            }
            if (-not $match) { continue }
        }

        $total++
        $state = Get-TPObjectField -Item $f -Key 'State'
        switch ($state) {
            'Satisfied'     { $sat++ }
            'Partial'       { $part++ }
            'Gap'           { $gap++ }
            'NotApplicable' { $na++ }
            'Error'         { $err++ }
            default         { $unknown++ }
        }
    }

    # Denominator: always exclude NA + Unknown. Error follows -ErrorHandling.
    $scored = switch ($ErrorHandling) {
        'Exclude' { $total - $na - $err - $unknown }
        'Gap'     { $total - $na - $unknown }
    }

    $rawScore = if ($scored -gt 0) { 100.0 * ($sat + 0.5 * $part) / $scored } else { 0.0 }
    $score = ConvertTo-TPScorePercent -Percent $rawScore

    [ordered]@{
        Satisfied = $sat
        Partial   = $part
        Gap       = $gap
        NA        = $na
        Error     = $err
        Unknown   = $unknown
        Total     = $total
        Scored    = $scored
        Score     = $score
        RawScore  = $rawScore
    }
}

# The one rounding of a score percentage, for the score and every projection
# of it (the remediation roadmap, the NIST improvement plan): half away from
# zero. .NET's default rounds a half to the even number, which sent 74.5 down
# to 74 and 89.5 up to 90.
function ConvertTo-TPScorePercent {
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)] [double] $Percent)
    return [int][Math]::Round($Percent, [System.MidpointRounding]::AwayFromZero)
}

# One finding per control for SCORING. The DNS evaluators emit one finding per
# domain under the same ControlId, so per-finding scoring weighted each DNS
# control once per domain: the same configuration scored differently on a
# tenant with more domains, and a one-domain Gap could be outvoted by another
# domain's pass. Collapse instances to the WORST state (Gap > Error > Partial >
# NotApplicable > Satisfied), as Get-TPAssessmentScope already does, keeping
# the worst instance's citations. Findings without a ControlId pass through.
function Get-TPStateSeverityRank {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    return @{ 'Gap' = 5; 'Error' = 4; 'Partial' = 3; 'NotApplicable' = 2; 'Satisfied' = 1 }
}

# The worst finding per ControlId, by the same order (Gap > Error > Partial >
# NotApplicable > Satisfied), with NO control-link grouping: the offline MSP
# deliverables (fleet dashboard, proof of fix, onboarding report) name each
# control by its own ID. Returns an ordered dictionary ControlId -> finding,
# in ControlId order. Findings without a ControlId are skipped.
function Get-TPControlWorstFindings {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Findings)
    $rank = Get-TPStateSeverityRank
    $worst = @{}
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $cid = [string](Get-TPObjectField -Item $f -Key 'ControlId' -Default '')
        if (-not $cid) { continue }
        if (-not $worst.ContainsKey($cid)) { $worst[$cid] = $f; continue }
        $new = [string](Get-TPObjectField -Item $f -Key 'State' -Default '')
        $old = [string](Get-TPObjectField -Item $worst[$cid] -Key 'State' -Default '')
        if (($rank[$new] ?? 0) -gt ($rank[$old] ?? 0)) { $worst[$cid] = $f }
    }
    $out = [ordered]@{}
    foreach ($k in @($worst.Keys | Sort-Object)) { $out[$k] = $worst[$k] }
    return $out
}

function Get-TPScoringFindings {
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Findings)
    # ONE worst-state order, shared by the score, the scope section and the
    # SSP (they used three, so a control passing on one domain and unread on
    # another scored as a pass while the scope section called it "not
    # assessed"). Known shortfalls first; then unknown; a pass only when
    # every instance passed.
    #
    # Controls that read the same setting (Config/control-links.json) are one
    # entry: the worst state across the group, reported under the group's
    # primary ID where states tie, carrying the UNION of the members'
    # framework citations so no framework loses a row. Each member still has
    # its own finding in the report; only the counting is shared.
    $rank  = Get-TPStateSeverityRank
    $links = if (Get-Command Get-TPControlLinkMap -ErrorAction SilentlyContinue) { Get-TPControlLinkMap } else { @{} }
    $byId  = [ordered]@{}
    $ids   = @{}
    $cites = @{}
    $loose = [System.Collections.Generic.List[object]]::new()
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $cid = [string](Get-TPObjectField -Item $f -Key 'ControlId' -Default '')
        if (-not $cid) { $loose.Add($f); continue }
        $gid = if ($links.ContainsKey($cid)) { $links[$cid].Primary } else { $cid }
        if (-not $ids.ContainsKey($gid)) { $ids[$gid] = [System.Collections.Generic.List[string]]::new(); $cites[$gid] = [System.Collections.Generic.List[string]]::new() }
        if (-not $ids[$gid].Contains($cid)) { $ids[$gid].Add($cid) }
        foreach ($c in @(Get-TPObjectField -Item $f -Key 'FrameworkIds' -Default @())) {
            if ($c -and -not $cites[$gid].Contains([string]$c)) { $cites[$gid].Add([string]$c) }
        }
        if (-not $byId.Contains($gid)) { $byId[$gid] = $f; continue }
        $new = [string](Get-TPObjectField -Item $f -Key 'State' -Default '')
        $old = [string](Get-TPObjectField -Item $byId[$gid] -Key 'State' -Default '')
        $oldCid = [string](Get-TPObjectField -Item $byId[$gid] -Key 'ControlId' -Default '')
        if ((($rank[$new] ?? 0) -gt ($rank[$old] ?? 0)) -or
            (($rank[$new] ?? 0) -eq ($rank[$old] ?? 0) -and $cid -eq $gid -and $oldCid -ne $gid)) { $byId[$gid] = $f }
    }
    $out = foreach ($gid in @($byId.Keys)) {
        $rep = $byId[$gid]
        if ($ids[$gid].Count -le 1) { $rep; continue }
        # A copy, so the member's own finding is untouched in the report.
        # IDictionary does not promise Clone(): OrderedDictionary ([ordered]@{})
        # has none. A Hashtable keeps Clone(), which also keeps its key
        # comparer; any other dictionary is copied entry by entry into the
        # same kind ([ordered]@{} for ordered input, keeping key order; @{}
        # otherwise). Entries are enumerated rather than read through .Keys
        # and an indexer: a key named 'Keys' shadows the property, and an
        # integer key indexes an ordered dictionary by position. Shallow,
        # like Hashtable.Clone().
        $copy = if ($rep -is [System.Collections.Hashtable]) { $rep.Clone() }
        elseif ($rep -is [System.Collections.IDictionary]) {
            $d = if ($rep -is [System.Collections.Specialized.IOrderedDictionary]) { [ordered]@{} } else { @{} }
            foreach ($e in $rep.GetEnumerator()) { $d.Add($e.Key, $e.Value) }
            $d
        } else { $rep.PSObject.Copy() }
        $union = [string[]]@($cites[$gid])
        $members = [string[]]@($ids[$gid])
        if ($copy -is [System.Collections.IDictionary]) {
            $copy['FrameworkIds'] = $union; $copy['LinkedControls'] = $members
        } else {
            $copy | Add-Member -NotePropertyName FrameworkIds -NotePropertyValue $union -Force
            $copy | Add-Member -NotePropertyName LinkedControls -NotePropertyValue $members -Force
        }
        $copy
    }
    return @(@($out) + @($loose))
}
