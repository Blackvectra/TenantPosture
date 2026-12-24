#Requires -Version 7.6
#
# Get-TPDriftReport.ps1
#
# Purpose: The drift model for scheduled monitoring: which controls got worse
#   between the previous run and the latest run of ONE tenant, which stopped
#   being assessed, and which improved. Rendered by Publish-TPDriftReport and
#   driven by New-TPDriftReport.ps1 (offline) and, per client, by
#   Invoke-TPBatchAssessment.ps1 -DriftReport. A VIEW: it creates no finding,
#   moves no score, reads no module state and connects to nothing.
#
# Rules (each pinned by TP.DriftReport.Tests.ps1):
#   - The pair guard is the proof of fix's (Get-TPRunPairRefusal): same
#     TenantId on both sides, readable assessment times, the later run newer,
#     no incident-response output.
#   - Same control selection, or refused: both full runs, both quick scans, or
#     two partial runs that selected the same control IDs. A changed selection
#     moves controls in and out of the comparison without the tenant changing.
#   - Same skipped collections, or refused (#451): a -Skip flag leaves a run
#     Full, so the selection cannot see it; the skipped collections that a
#     control reads (Get-TPSkippedCollections over the results file's Coverage
#     block, -Skip flags and services the cloud cannot read kept apart) must
#     match. A file with no Coverage block does not record them: unknown,
#     never "nothing skipped", so the pair is compared and a note says so.
#     In a folder, an earlier run with other skips is passed over and named.
#   - Every control either run has a finding for is compared, each run judged
#     at its worst finding (Get-TPControlWorstFindings), and the per-control
#     verdict is Get-TPRemediationProofVerdict: there is ONE definition of
#     "regressed" in the tool's run-over-run comparisons (CLAUDE.md principle
#     10). The drift groups map those verdicts:
#       Regressions          Regressed (Satisfied to Partial or Gap, Partial
#                            to Gap)
#       Newly not assessed   Not verifiable where the earlier run had a
#                            verdict: the later run produced NotApplicable,
#                            Error or no finding. Never a regression
#                            (principle 3): the tool did not read it.
#       Newly assessed       No earlier verdict: the earlier run had none
#       Improvements         Resolved or Improved
#       Unchanged            Not resolved or Already met (counted)
#       Still not assessed   Not verifiable with no earlier verdict (counted)
#   - Evidence: both run times (UTC), tool versions, file names and SHA-256
#     (Get-TPRunEvidence). Never the operator, the TenantId or a Detail.
#
# Data consumed: two records from Read-TPRunRecord -Hash. Data set: none.
# Graph scopes / cmdlets used: none.

# The drift groups in report order, with the verdicts each holds.
function Get-TPDriftGroupMap {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    return [ordered]@{
        Regressions      = @('Regressed')
        NewlyNotAssessed = @('Not verifiable')
        NewlyAssessed    = @('No earlier verdict')
        Improvements     = @('Resolved', 'Improved')
        Unchanged        = @('Not resolved', 'Already met')
    }
}

# The selection a run was made with, as a comparable key and a sentence.
# Read from the run's own Metadata only (never module state).
function Get-TPDriftSelection {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [object] $Metadata)
    $scope = Get-TPRunScope -Metadata $Metadata
    $quick = [bool](Get-TPObjectField -Item $Metadata -Key 'QuickScan' -Default $false)
    $ids = @()
    if ($scope -eq 'Partial') {
        $sel = Get-TPObjectField -Item $Metadata -Key 'ControlSelection' -Default $null
        $ids = @(@(Get-TPObjectField -Item $sel -Key 'SelectedControlIds' -Default @()) | Where-Object { $_ } | ForEach-Object { ([string]$_).ToUpperInvariant() } | Sort-Object -Unique)
    }
    $text = switch ($scope) {
        'Partial' { "a partial run of $($ids.Count) selected control(s)" + $(if ($quick) { ' (quick scan)' } else { '' }) }
        'Quick'   { 'a quick scan (Critical and High only)' }
        default   { 'a full run' }
    }
    return [ordered]@{ Key = "$scope|$quick|$($ids -join ',')"; Text = $text }
}

# The collections a run skipped (#451), as a comparable key and a phrase,
# from the run's own record (the Skipped entries of its Coverage block) through
# Get-TPSkippedCollections, the rule the maturity label uses. A -Skip flag
# leaves a run Full, so the selection key cannot see it. Recorded is $false
# when the file has no Coverage block (written before coverage was saved):
# unknown, never "nothing skipped".
function Get-TPDriftSkipSet {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [object] $Record)
    $coverage = Get-TPObjectField -Item $Record -Key 'SkippedCoverage' -Default $null
    if ($null -eq $coverage) { return [ordered]@{ Recorded = $false; Key = ''; Text = 'skipped collections not recorded' } }
    $s = Get-TPSkippedCollections -Coverage $coverage -Findings @(Get-TPObjectField -Item $Record -Key 'Findings' -Default @())
    $parts = @()
    if (@($s.Operator).Count -gt 0) { $parts += "$(@($s.Operator) -join ', ') skipped with a -Skip flag" }
    if (@($s.Cloud).Count -gt 0) { $parts += "$(@($s.Cloud) -join ', ') not available in this Microsoft cloud" }
    $text = if ($parts.Count -gt 0) { $parts -join '; ' } else { 'nothing skipped' }
    return [ordered]@{ Recorded = $true; Key = "$(@($s.Operator) -join ',')|$(@($s.Cloud) -join ',')"; Text = $text }
}

# The runs of one tenant in an output folder, newest first, by the name an
# assessment writes: <tenant>-<yyyyMMdd-HHmmss>-results.json (flat output\, or
# a client's output\<domain>\), or in run folders below -Path or below one of
# its client folders (Resolve-TPRunFolder.ps1). Incident-response outputs
# are excluded by name (Test-TPWebRunResultName). Status: Ok (two or more
# runs), FewerThanTwo, SeveralTenants (the folder holds more than one tenant
# label and -Tenant was not given). The order is the name's time stamp; the
# model re-checks it against each run's recorded AssessmentTime.
function Get-TPDriftRunCandidates {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [AllowEmptyString()] [string] $Tenant = ''
    )
    $out = [ordered]@{ Status = 'FewerThanTwo'; Message = ''; Tenant = ''; Files = @() }
    $pattern = '\A(?<tag>[A-Za-z0-9-]+?)-(?<stamp>\d{8}-\d{6})-results\.json\z'
    # An unreadable folder throws here, as before; the finder below only skips.
    $sub = @(Get-ChildItem -LiteralPath $Path -Directory -ErrorAction Stop)
    $files = @(
        Get-TPRunResultsFile -Folder $Path
        foreach ($d in $sub) {
            # Files directly in a client folder are read only when -Path names it.
            Get-TPRunResultsFile -Folder $d.FullName | Where-Object { $_.DirectoryName -ne $d.FullName }
        }
    )
    $runs = @(foreach ($f in $files) {
        if (-not (Test-TPWebRunResultName -Name $f.Name)) { continue }
        $m = [regex]::Match($f.Name, $pattern)
        if (-not $m.Success) { continue }
        [pscustomobject]@{ Tag = $m.Groups['tag'].Value.ToLowerInvariant(); Stamp = $m.Groups['stamp'].Value; File = $f.FullName; Client = $(if ($f.Directory.Name -eq 'internal') { $f.Directory.Parent.Parent.FullName } else { '' }) }
    })
    if ($Tenant) {
        $runs = @($runs | Where-Object { $_.Tag -eq $Tenant.ToLowerInvariant() })
        $out.Tenant = $Tenant.ToLowerInvariant()
    } else {
        $tags = @($runs | ForEach-Object { $_.Tag } | Sort-Object -Unique)
        if ($tags.Count -gt 1) {
            $out.Status = 'SeveralTenants'
            $out.Message = "The folder holds the runs of $($tags.Count) tenants ($($tags -join ', ')); name one with -Tenant."
            return $out
        }
        if ($tags.Count -eq 1) { $out.Tenant = $tags[0] }
    }
    # contoso.com and contoso.net share the name 'contoso': two client folders
    # are two tenants, whatever the file names say.
    $folders = @($runs | ForEach-Object { $_.Client } | Where-Object { $_ } | Sort-Object -Unique)
    if ($folders.Count -gt 1) {
        $out.Status = 'SeveralTenants'
        $out.Message = "Runs of '$($out.Tenant)' are in $($folders.Count) client folders ($(@($folders | Split-Path -Leaf) -join ', ')); name one of those folders with -Path."
        return $out
    }
    $out.Files = [string[]]@($runs | Sort-Object Stamp -Descending | ForEach-Object { $_.File })
    if ($out.Files.Count -lt 2) {
        $out.Message = "Fewer than two runs$(if ($out.Tenant) { " of '$($out.Tenant)'" }) were found in the folder ($($out.Files.Count)), so there is nothing to compare yet. Drift needs a previous run of the same tenant made with the same control selection."
        return $out
    }
    $out.Status = 'Ok'
    return $out
}

# The pair to compare in a folder: the newest run of the tenant, and the
# newest earlier run made with the same control selection and the same skipped
# collections (#451). An earlier run made with another selection or other -Skip
# flags, or one that cannot be read, is skipped and named in Skipped; the pair
# guard (tenant, order) is the model's, not this function's.
# Status: Ok, or Failed with a Message (fewer than two runs, several tenants,
# the newest run unreadable, no earlier run with the same selection and skips).
function Get-TPDriftRunPair {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [AllowEmptyString()] [string] $Tenant = ''
    )
    $out = [ordered]@{ Status = 'Failed'; Message = ''; Before = $null; After = $null; AfterPath = ''; Skipped = @() }
    $skipped = [System.Collections.Generic.List[string]]::new()
    $cand = Get-TPDriftRunCandidates -Path $Path -Tenant $Tenant
    if ($cand.Status -ne 'Ok') { $out.Message = $cand.Message; return $out }
    $out.AfterPath = $cand.Files[0]
    try { $out.After = Read-TPRunRecord -Path $cand.Files[0] -Hash }
    catch { $out.Message = "$(Split-Path -Leaf $cand.Files[0]) could not be read: $($_.Exception.Message)"; return $out }
    $wanted = Get-TPDriftSelection -Metadata (Get-TPObjectField -Item $out.After -Key 'Metadata' -Default $null)
    $wantedSkip = Get-TPDriftSkipSet -Record $out.After
    foreach ($file in @($cand.Files | Select-Object -Skip 1)) {
        $rec = $null
        try { $rec = Read-TPRunRecord -Path $file -Hash } catch { $skipped.Add("$(Split-Path -Leaf $file) could not be read: $($_.Exception.Message)"); continue }
        $sel = Get-TPDriftSelection -Metadata (Get-TPObjectField -Item $rec -Key 'Metadata' -Default $null)
        if ($sel.Key -ne $wanted.Key) { $skipped.Add("$(Split-Path -Leaf $file) is $($sel.Text), and the latest run is $($wanted.Text)."); continue }
        $skip = Get-TPDriftSkipSet -Record $rec
        if ($skip.Recorded -and $wantedSkip.Recorded -and $skip.Key -cne $wantedSkip.Key) { $skipped.Add("$(Split-Path -Leaf $file) was made with $($skip.Text), and the latest run with $($wantedSkip.Text)."); continue }
        $out.Before = $rec
        break
    }
    $out.Skipped = $skipped.ToArray()
    if ($null -eq $out.Before) {
        $out.Message = "No earlier run in the folder was made with the same control selection and skipped collections as the latest run ($($wanted.Text); $($wantedSkip.Text)), so there is nothing to compare it with. Skipped: $(@($skipped) -join ' ')"
        return $out
    }
    $out.Status = 'Ok'
    return $out
}

function Get-TPDriftReport {
    <#
    .SYNOPSIS
        Builds the drift model from an earlier and a later results record of
        one tenant.
    .DESCRIPTION
        Returns Available = $false with Refused = $true and a Note when the two
        runs are not the same tenant, the later run is not newer, either is an
        incident-response output, the control selections differ, or the
        skipped collections differ (#451; a run whose results file does not
        record them is compared, with a note);
        Available = $false with Refused = $false when neither run has a
        finding. HasRegressions and HasNewlyNotAssessed drive the exit code of
        New-TPDriftReport.ps1.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [object] $Before,
        [Parameter(Mandatory)] [object] $After
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $result = [ordered]@{ Available = $false; Refused = $false; Note = '' }
    $refuse = { param($why) $result.Refused = $true; $result.Note = $why; return $result }

    $why = Get-TPRunPairRefusal -Before $Before -After $After -Deliverable 'A drift report' -BeforeName 'earlier' -AfterName 'later'
    if ($why) { return (& $refuse $why) }

    $mb = Get-TPObjectField -Item $Before -Key 'Metadata' -Default $null
    $ma = Get-TPObjectField -Item $After -Key 'Metadata' -Default $null
    $selB = Get-TPDriftSelection -Metadata $mb
    $selA = Get-TPDriftSelection -Metadata $ma
    if ($selB.Key -ne $selA.Key) {
        return (& $refuse "Refusing: the two runs were made with different control selections (the earlier run is $($selB.Text), the later run is $($selA.Text)). A changed selection moves controls in and out of the comparison without the tenant changing; compare two runs made with the same selection.")
    }
    $skipB = Get-TPDriftSkipSet -Record $Before
    $skipA = Get-TPDriftSkipSet -Record $After
    if ($skipB.Recorded -and $skipA.Recorded -and $skipB.Key -cne $skipA.Key) {
        return (& $refuse "Refusing: the two runs were made with different skipped collections (the earlier run: $($skipB.Text); the later run: $($skipA.Text)). A skipped collection leaves the controls that read it unassessed in that run, so they would move in and out of the comparison without the tenant changing; compare two runs made with the same -Skip flags.")
    }

    $worstB = Get-TPControlWorstFindings -Findings @(Get-TPObjectField -Item $Before -Key 'Findings' -Default @())
    $worstA = Get-TPControlWorstFindings -Findings @(Get-TPObjectField -Item $After -Key 'Findings' -Default @())
    $ids = @(@($worstB.Keys) + @($worstA.Keys) | Where-Object { $_ -cmatch '\A[A-Z]{2,8}-\d+\.\d+\z' } | Sort-Object -Unique)
    if ($ids.Count -eq 0) {
        $result.Note = 'Neither run has a finding, so there is nothing to compare.'
        return $result
    }

    $defs = @{}
    try { foreach ($c in @(Get-TPControlDefinitions)) { $defs[[string]$c.ControlId] = $c } } catch { Write-Verbose "controls.json unavailable: $($_.Exception.Message)" }

    $verdictStates = @('Satisfied', 'Partial', 'Gap')
    $groupMap = Get-TPDriftGroupMap
    $groups = [ordered]@{}
    foreach ($g in $groupMap.Keys) { $groups[$g] = [System.Collections.Generic.List[object]]::new() }
    $stillNotAssessed = 0
    $onlyBefore = [System.Collections.Generic.List[string]]::new()
    $onlyAfter = [System.Collections.Generic.List[string]]::new()
    foreach ($cid in $ids) {
        $fb = if ($worstB.Contains($cid)) { $worstB[$cid] } else { $null }
        $fa = if ($worstA.Contains($cid)) { $worstA[$cid] } else { $null }
        if ($null -eq $fb) { $onlyAfter.Add($cid) }
        if ($null -eq $fa) { $onlyBefore.Add($cid) }
        $sb = if ($null -ne $fb) { [string](Get-TPObjectField -Item $fb -Key 'State' -Default '') } else { '' }
        $sa = if ($null -ne $fa) { [string](Get-TPObjectField -Item $fa -Key 'State' -Default '') } else { '' }
        $verdict = Get-TPRemediationProofVerdict -Before $sb -After $sa
        if ($verdict -eq 'Not verifiable' -and $sb -notin $verdictStates) { $stillNotAssessed++; continue }
        $group = @($groupMap.Keys | Where-Object { $verdict -in $groupMap[$_] })[0]
        $def = if ($defs.ContainsKey($cid)) { $defs[$cid] } else { $null }
        $title = [string](Get-TPObjectField -Item $def -Key 'Title' -Default '')
        if (-not $title) { $title = [string](Get-TPObjectField -Item $fa -Key 'Title' -Default ([string](Get-TPObjectField -Item $fb -Key 'Title' -Default ''))) }
        $sev = [string](Get-TPObjectField -Item $def -Key 'Severity' -Default '')
        if (-not $sev) { $sev = [string](Get-TPObjectField -Item $fa -Key 'Severity' -Default ([string](Get-TPObjectField -Item $fb -Key 'Severity' -Default ''))) }
        $groups[$group].Add([ordered]@{
            ControlId   = $cid
            Title       = $title
            Severity    = $sev
            BeforeState = $(if ($null -eq $fb) { 'No finding' } elseif ($sb) { $sb } else { 'No state recorded' })
            BeforeValue = $(if ($null -ne $fb) { [string](Get-TPObjectField -Item $fb -Key 'CurrentValue' -Default '') } else { '' })
            AfterState  = $(if ($null -eq $fa) { 'No finding' } elseif ($sa) { $sa } else { 'No state recorded' })
            AfterValue  = $(if ($null -ne $fa) { [string](Get-TPObjectField -Item $fa -Key 'CurrentValue' -Default '') } else { '' })
            Verdict     = $verdict
        })
    }

    $sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Informational = 4 }
    $sortRows = {
        param($list)
        return @($list | Sort-Object @{ Expression = { if ($sevRank.ContainsKey([string]$_.Severity)) { $sevRank[[string]$_.Severity] } else { 5 } } }, @{ Expression = { $_.ControlId } })
    }

    $beforeInfo = Get-TPRunEvidence -Record $Before
    $afterInfo = Get-TPRunEvidence -Record $After
    $notes = [System.Collections.Generic.List[string]]::new()
    $versionNote = Get-TPRunVersionNote -Before $beforeInfo -After $afterInfo
    if ($versionNote) { $notes.Add($versionNote) }
    if ($onlyBefore.Count -gt 0) { $notes.Add("$($onlyBefore.Count) control(s) have a finding in the earlier run and none in the later run (listed as newly not assessed when the earlier run had a verdict): $(@($onlyBefore) -join ', ').") }
    if ($onlyAfter.Count -gt 0) { $notes.Add("$($onlyAfter.Count) control(s) have a finding in the later run and none in the earlier run: $(@($onlyAfter) -join ', ').") }
    if ($stillNotAssessed -gt 0) { $notes.Add("$stillNotAssessed control(s) produced no verdict in either run and are not listed.") }
    if (-not $beforeInfo.Sha256 -or -not $afterInfo.Sha256) { $notes.Add('A file hash was not computed for one of the runs.') }
    # #451: a results file written before the Coverage block was saved does
    # not say what was skipped, so the refusal above could not check it.
    $unrecorded = if (-not $skipB.Recorded -and -not $skipA.Recorded) { 'Neither run records its skipped collections (their results files have no Coverage block)' }
                  elseif (-not $skipB.Recorded) { 'The earlier run does not record its skipped collections (its results file has no Coverage block)' }
                  elseif (-not $skipA.Recorded) { 'The later run does not record its skipped collections (its results file has no Coverage block)' }
    if ($unrecorded) { $notes.Add("$unrecorded, so whether both runs were made with the same -Skip flags could not be checked; a control that reads a collection skipped in only one run can show as newly not assessed or improved without the tenant changing.") }

    $domain = ([string](Get-TPObjectField -Item $ma -Key 'TenantDomain' -Default '')).ToLowerInvariant()
    if (-not (Test-TPDomainName -Value $domain)) { $domain = '' }

    $counts = [ordered]@{}
    foreach ($g in $groups.Keys) { $counts[$g] = $groups[$g].Count }
    $counts['StillNotAssessed'] = $stillNotAssessed

    $result.Available = $true
    $result['TenantDomain'] = $domain
    $result['Before'] = $beforeInfo
    $result['After'] = $afterInfo
    $result['Selection'] = $selA.Text
    # @() around the call: a one-row list returned through a scriptblock arrives as the row.
    foreach ($g in $groups.Keys) { $result[$g] = [object[]]@(& $sortRows $groups[$g]) }
    $result['Counts'] = $counts
    $result['HasRegressions'] = ($counts['Regressions'] -gt 0)
    $result['HasNewlyNotAssessed'] = ($counts['NewlyNotAssessed'] -gt 0)
    $result['Headline'] = "$($counts['Regressions']) regression(s), $($counts['NewlyNotAssessed']) control(s) newly not assessed, $($counts['Improvements']) improvement(s)"
    $result['Statement'] = 'This report compares only what TenantPosture observed in this tenant at the two run times shown, control by control, each judged at its worst finding. A regression is a control whose verdict got worse between the two runs. A control that produced no verdict in the later run is listed as newly not assessed, never as a regression: the tool could not read it, which says nothing about whether the setting changed. It is not an assessment of the whole tenant and not a statement that the tenant meets any framework.'
    $result['Notes'] = $notes.ToArray()
    return $result
}
