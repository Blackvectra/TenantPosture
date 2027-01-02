#Requires -Version 7.6
#
# Get-TPRunLedger.ps1
#
# TenantPosture
# Purpose: The run ledger: the tool's memory of how its runs went, built from
#          run logs (Lib/Write-TPRunEvent.ps1) and kept in one JSON file outside
#          the repository. Each run log adds a run summary and its
#          fingerprints: deterministic names for a problem the run met (a
#          collector that failed, a section that was not read, a Graph status,
#          an exception source, a run that was interrupted). A fingerprint seen
#          again counts up; one whose collector ran cleanly afterwards counts
#          clean runs. The counts follow when each run started, not the order
#          its log is added in, so folders updated in turn give the same
#          ledger. Nothing here judges a tenant, files an issue or changes
#          code: the owner promotes a fingerprint, which writes issue text to a
#          file for the owner to review and post (ADR 0002, decision 6).
#          A fingerprint can also carry proposals: AI commentary on its likely
#          cause, written as Proposed by Invoke-TPAIAnalysis.ps1 -Category
#          ledger and accepted or rejected only by the owner. A proposal
#          changes no count or status.
#
#          The ledger holds only what the run logs hold: code-defined names,
#          statuses, counts, durations and versions. No tenant, account or
#          exception text. A run log from any tenant adds to the same ledger.
#
# Data keys: consumes and sets none. Reads run-*.jsonl files; reads and writes
#            the ledger file. Resolve-TPRunLedgerPath calls Resolve-TPFullPath
#            (Lib/Get-TPDataRoot.ps1) and Test-TPEntryPathTraversal
#            (Lib/Initialize-TPEntryScript.ps1), which the caller loads.
# Graph scopes / cmdlets: none.

# The ledger file's schema version. A ledger with a higher one is refused, not
# rewritten in an older shape.
$script:TPRunLedgerSchemaVersion = 1
# How many run summaries and how many run IDs per fingerprint the ledger keeps.
# The IDs of the runs added (ingestedRunIds) are kept apart and never pruned,
# so a run whose summary was pruned is still never added twice.
$script:TPRunLedgerMaxRuns = 500
$script:TPRunLedgerMaxRunIds = 20
# A run log with no run.end that was written to less than this many hours ago
# may belong to a run still going: Update leaves it for a later Update rather
# than record a run that is still writing as Interrupted. The one definition.
$script:TPRunLogInProgressHours = 6
# How many proposals per fingerprint the ledger keeps (the current one and the
# ones it superseded, newest last).
$script:TPRunLedgerMaxProposals = 5
# The longest hypothesis or next check a proposal keeps (the AI validator drops a longer one).
$script:TPRunLedgerMaxProposalText = 2000
# A collector function name as the run log records it at collector.start.
$script:TPRunFunctionNamePattern = '\A[A-Za-z][A-Za-z0-9-]{0,99}\z'
# The states a proposal can be in; Superseded is set only by a newer proposal.
$script:TPRunLedgerProposalStates = @('Proposed', 'Accepted', 'Rejected', 'Superseded')
# A run ID as Write-TPRunEvent makes it (a GUID, 32 hex digits). An event with
# any other runId is not a run event of this tool and is skipped.
$script:TPRunIdPattern = '\A[0-9a-f]{32}\z'
# The SHA-256 of each ledger file as Read-TPRunLedger last read it (full path
# -> hash; '' when the file did not exist), so Save-TPRunLedger can refuse to
# overwrite a ledger another Update or AI pass saved in between.
$script:TPRunLedgerReadHash = @{}

# The ledger path: $env:TP_RUN_LEDGER, else the user's application-data folder.
function Get-TPRunLedgerDefaultPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    if ($env:TP_RUN_LEDGER) { return [System.IO.Path]::GetFullPath($env:TP_RUN_LEDGER) }
    $base = [Environment]::GetFolderPath('ApplicationData')
    if (-not $base) { $base = Join-Path $HOME '.config' }
    return (Join-Path $base 'TenantPosture' 'run-ledger.json')
}

# ConvertFrom-Json turns an ISO 8601 string into a DateTime, and [string] on a
# DateTime drops the milliseconds and the zone (PowerShell 7.4 has no -DateKind).
# Every time the run log and the ledger hold is put back to the one text form
# the writer uses, UTC to the millisecond, so times sort and compare as written.
function ConvertTo-TPRunTimeText {
    [CmdletBinding()]
    param([AllowNull()] $Value)
    if ($Value -is [datetime]) {
        return $Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [cultureinfo]::InvariantCulture)
    }
    if ($Value -is [datetimeoffset]) {
        return $Value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [cultureinfo]::InvariantCulture)
    }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($k in @($Value.Keys)) { $Value[$k] = ConvertTo-TPRunTimeText -Value $Value[$k] }
        return $Value
    }
    if ($Value -is [System.Collections.IList] -and $Value -isnot [string]) {
        for ($i = 0; $i -lt $Value.Count; $i++) { $Value[$i] = ConvertTo-TPRunTimeText -Value $Value[$i] }
        # The comma keeps a one-element list from being unrolled on return.
        return , $Value
    }
    return $Value
}

# Reads one run log. Tolerant of what a crash leaves: a line that is not JSON
# (a half-written last line) or not a run event is counted and skipped, never
# guessed at. Returns RunId (from the first event that carries one), FileName,
# Events (in file order), Skipped (lines not read) and LastWriteUtc (when the
# file was last written, read before its lines; Test-TPRunLogInProgress).
function Read-TPRunLogFile {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] [string] $Path)

    $events = [System.Collections.Generic.List[object]]::new()
    $skipped = 0
    $lastWrite = [System.IO.File]::GetLastWriteTimeUtc($Path)
    # FileShare.ReadWrite: a run may still be writing it.
    $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $reader = [System.IO.StreamReader]::new($fs)
        while ($null -ne ($line = $reader.ReadLine())) {
            if (-not $line.Trim()) { continue }
            $e = $null
            try { $e = $line | ConvertFrom-Json -AsHashtable -Depth 10 -ErrorAction Stop } catch { $e = $null }
            # A run event carries a runId in the writer's form; a log is one run, so an
            # event of another run (a file that was appended to, or edited) is skipped too.
            $isEvent = $e -is [System.Collections.IDictionary] -and $e['event'] -is [string] -and
                $e['runId'] -is [string] -and $e['runId'] -cmatch $script:TPRunIdPattern
            if ($isEvent -and ($events.Count -eq 0 -or $e['runId'] -ceq [string]$events[0]['runId'])) {
                $events.Add((ConvertTo-TPRunTimeText -Value $e))
            } else { $skipped++ }
        }
    } finally { $fs.Dispose() }
    $runId = if ($events.Count -gt 0) { [string]$events[0]['runId'] } else { '' }
    return [ordered]@{
        RunId    = $runId
        FileName = (Split-Path -Leaf $Path)
        Events   = $events.ToArray()
        Skipped  = $skipped
        LastWriteUtc = $lastWrite
    }
}

# A field of an event's data, or $Default when the event or field is absent.
function Get-TPRunEventField {
    [CmdletBinding()]
    param([AllowNull()] $Event, [Parameter(Mandatory)] [string] $Key, $Default = $null)
    if ($Event -isnot [System.Collections.IDictionary]) { return $Default }
    $data = $Event['data']
    if ($data -isnot [System.Collections.IDictionary] -or -not (Test-TPFieldPresent -Item $data -Key $Key)) { return $Default }
    return $data[$Key]
}

# True when a run log may still be being written: it has no run.end and the
# file was written to within the last $script:TPRunLogInProgressHours hours. A
# log not read from a file (no LastWriteUtc) is not in progress.
function Test-TPRunLogInProgress {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Log)
    foreach ($e in @($Log.Events)) { if ($e -is [System.Collections.IDictionary] -and [string]$e['event'] -eq 'run.end') { return $false } }
    $written = $Log['LastWriteUtc']
    if ($written -isnot [datetime]) { return $false }
    return (([datetime]::UtcNow - $written).TotalHours -lt $script:TPRunLogInProgressHours)
}

# The functions each collector step ran, from its collector.start event: label
# -> function names (the latest start of a label wins). The run summary keeps
# them per step and a fingerprint those of the latest run that showed it, so a
# clean run is judged on the same functions and an AI proposal can be given
# that code.
function Get-TPRunCollectorFunctions {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Log)
    $map = @{}
    foreach ($e in @($Log.Events)) {
        if ([string]$e['event'] -ne 'collector.start') { continue }
        $label = [string](Get-TPRunEventField $e 'label' '')
        $map[$label] = [string[]]@(@(Get-TPRunEventField $e 'functions' @()) | Where-Object { $_ -is [string] -and $_ -cmatch $script:TPRunFunctionNamePattern })
    }
    return $map
}

# One run in a few fields: when, which versions, how it ended, how long it took,
# whether it was partial (ControlSelection: -ControlId or -ExcludeControlId;
# $null when the log does not say) and each collector step's duration, outcome
# and the functions it ran. Outcome is run.end's, or Interrupted when the log
# has no run.end; LastCollector then names the collector that started and
# never ended.
function Get-TPRunSummary {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Log)

    $events = @($Log.Events)
    $start = @($events | Where-Object { $_['event'] -eq 'run.start' }) | Select-Object -First 1
    $end = @($events | Where-Object { $_['event'] -eq 'run.end' }) | Select-Object -Last 1
    $settings = Get-TPRunEventField $start 'settings' @{}
    if ($settings -isnot [System.Collections.IDictionary]) { $settings = @{} }

    $functions = Get-TPRunCollectorFunctions -Log $Log
    $collectors = [ordered]@{}
    $open = [System.Collections.Generic.List[string]]::new()
    $lastPhase = ''
    foreach ($e in $events) {
        switch ([string]$e['event']) {
            'phase.start' { $lastPhase = [string](Get-TPRunEventField $e 'phase' '') }
            'collector.start' { $open.Add([string](Get-TPRunEventField $e 'label' '')) }
            'collector.end' {
                $label = [string](Get-TPRunEventField $e 'label' '')
                $null = $open.Remove($label)
                # Coverage: the status this step recorded for each section family
                # it changed, so a clean run for a section needs that section read.
                $coverage = [ordered]@{}
                foreach ($c in @(Get-TPRunEventField $e 'coverage' @())) {
                    if ($c -is [System.Collections.IDictionary] -and $c['family']) { $coverage[[string]$c['family']] = [string]$c['status'] }
                }
                $collectors[$label] = [ordered]@{
                    Seconds   = Get-TPRunEventField $e 'seconds' $null
                    Outcome   = [string](Get-TPRunEventField $e 'outcome' '')
                    Functions = [string[]]@(if ($functions.ContainsKey($label)) { $functions[$label] })
                    Coverage  = $coverage
                }
            }
        }
    }
    $last = if ($events.Count -gt 0) { $events[-1] } else { $null }
    $graph = Get-TPRunEventField $end 'graph' $null
    return [ordered]@{
        RunId         = [string]$Log.RunId
        LogFile       = [string]$Log.FileName
        StartedAt     = $(if ($start) { [string]$start['time'] } else { '' })
        ToolVersion   = [string](Get-TPRunEventField $start 'toolVersion' '')
        PowerShell    = [string](Get-TPRunEventField $start 'powershell' '')
        Platform      = [string](Get-TPRunEventField $start 'platform' '')
        Mode          = [string](Get-TPRunEventField $start 'mode' '')
        Authentication = $(if ($settings.Contains('Authentication')) { [string]$settings['Authentication'] } else { '' })
        ControlSelection = $(if ($settings.Contains('ControlSelection') -and $settings['ControlSelection'] -is [bool]) { $settings['ControlSelection'] } else { $null })
        Ended         = ($null -ne $end)
        Outcome       = $(if ($end) { [string](Get-TPRunEventField $end 'outcome' '') } else { 'Interrupted' })
        ExitCode      = $(if ($end) { Get-TPRunEventField $end 'exitCode' $null } else { $null })
        Seconds       = $(if ($last) { $last['elapsed'] } else { $null })
        LastPhase     = $lastPhase
        LastCollector = $(if ($open.Count -gt 0) { $open[$open.Count - 1] } else { '' })
        GraphRequests = $(if ($graph -is [System.Collections.IDictionary]) { $graph['requests'] } else { $null })
        GraphFailed   = $(if ($graph -is [System.Collections.IDictionary]) { $graph['failed'] } else { $null })
        Collectors    = $collectors
        SkippedLines  = [int]$Log.Skipped
    }
}

# The fingerprint ID: the kind and subject hashed, so the same problem gets the
# same ID in every run, on every machine.
function Get-TPRunFingerprintId {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Kind, [Parameter(Mandatory)] [AllowEmptyString()] [string] $Subject)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("$Kind|$Subject")) } finally { $sha.Dispose() }
    return 'FP-' + ([System.BitConverter]::ToString($bytes, 0, 5) -replace '-', '').ToLowerInvariant()
}

# What a run log says went wrong, as fingerprints. Each has Id, Kind, Subject
# and Collector (the collector step it belongs to, '' for the run as a whole),
# so a later run that ran the same collector without it counts as clean.
#   RunInterrupted   no run.end; Subject: the collector or phase it stopped in
#   RunFailed        run.end outcome Failed; Subject: the last phase started
#   CollectorFailed  a collector step's outcome was Failed
#   CollectorThrew   a collector function threw past its own catch
#   SectionFailed    a coverage family the step set to Failed
#   SectionPartial   a coverage family the step set to Partial
#   GraphStatus      Graph requests that failed with a status; Subject "<label>: <status>"
#   ExceptionSource  an exception source the step or the evaluation registered
function Get-TPRunFingerprints {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Log)

    $found = [ordered]@{}
    $add = {
        param([string] $Kind, [string] $Subject, [string] $Collector)
        $id = Get-TPRunFingerprintId -Kind $Kind -Subject $Subject
        if (-not $found.Contains($id)) {
            $found[$id] = [ordered]@{ Id = $id; Kind = $Kind; Subject = $Subject; Collector = $Collector }
        }
    }
    foreach ($e in @($Log.Events)) {
        $name = [string]$e['event']
        if ($name -eq 'collector.end') {
            $label = [string](Get-TPRunEventField $e 'label' '')
            if ((Get-TPRunEventField $e 'outcome' '') -eq 'Failed') { & $add 'CollectorFailed' $label $label }
            if ((Get-TPRunEventField $e 'threw' $false) -eq $true) { & $add 'CollectorThrew' $label $label }
            foreach ($c in @(Get-TPRunEventField $e 'coverage' @())) {
                if ($c -isnot [System.Collections.IDictionary]) { continue }
                switch ([string]$c['status']) {
                    'Failed'  { & $add 'SectionFailed' ([string]$c['family']) $label }
                    'Partial' { & $add 'SectionPartial' ([string]$c['family']) $label }
                }
            }
            $graph = Get-TPRunEventField $e 'graph' $null
            if ($graph -is [System.Collections.IDictionary] -and $graph['failedByStatus'] -is [System.Collections.IDictionary]) {
                foreach ($s in @($graph['failedByStatus'].Keys)) { & $add 'GraphStatus' "${label}: $s" $label }
            }
            $sources = Get-TPRunEventField $e 'exceptionSources' $null
            if ($sources -is [System.Collections.IDictionary]) {
                foreach ($s in @($sources.Keys)) { & $add 'ExceptionSource' ([string]$s) $label }
            }
        } elseif ($name -eq 'phase.end' -and (Get-TPRunEventField $e 'phase' '') -eq 'evaluate') {
            $sources = Get-TPRunEventField $e 'exceptionSources' $null
            if ($sources -is [System.Collections.IDictionary]) {
                foreach ($s in @($sources.Keys)) { & $add 'ExceptionSource' ([string]$s) '' }
            }
        }
    }
    $summary = Get-TPRunSummary -Log $Log
    if (-not $summary.Ended) {
        $where = if ($summary.LastCollector) { $summary.LastCollector } elseif ($summary.LastPhase) { "phase $($summary.LastPhase)" } else { 'before the first phase' }
        & $add 'RunInterrupted' $where ''
    } elseif ($summary.Outcome -eq 'Failed') {
        & $add 'RunFailed' $(if ($summary.LastPhase) { "phase $($summary.LastPhase)" } else { 'before the first phase' }) ''
    }
    return @($found.Values)
}

function New-TPRunLedger {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    $now = (ConvertTo-TPRunTimeText -Value ([datetime]::UtcNow))
    return [ordered]@{
        schema       = $script:TPRunLedgerSchemaVersion
        created      = $now
        updated      = $now
        runs         = [System.Collections.Generic.List[object]]::new()
        fingerprints = [ordered]@{}
        ingestedRunIds = [System.Collections.Generic.List[string]]::new()
    }
}

# The IDs of every run added to a ledger, as one list: -Ids (the ledger's
# ingestedRunIds as read) and then the RunId of each of -Runs, each once. A
# ledger written before the list existed starts from its run summaries.
function ConvertTo-TPRunLedgerRunIdList {
    [CmdletBinding()]
    param([AllowNull()] $Ids, [AllowNull()] $Runs)
    $list = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($id in @($Ids)) { if ($id -is [string] -and $id -and $seen.Add($id)) { $list.Add($id) } }
    foreach ($r in @($Runs)) {
        if ($r -isnot [System.Collections.IDictionary]) { continue }
        $id = [string]$r['RunId']
        if ($id -and $seen.Add($id)) { $list.Add($id) }
    }
    return , $list
}

# Reads the ledger, or returns a new one when the file does not exist. Throws
# on a file that is not a ledger, or a ledger of a newer schema, rather than
# overwrite what it cannot read.
function Read-TPRunLedger {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] [string] $Path)

    $full = [System.IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $script:TPRunLedgerReadHash[$full] = ''
        return New-TPRunLedger
    }
    # The hash and the parse come from the same bytes, so the hash is of what was read.
    $bytes = [System.IO.File]::ReadAllBytes($full)
    $script:TPRunLedgerReadHash[$full] = Get-TPRunLedgerBytesHash -Bytes $bytes
    $raw = [System.Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF) | ConvertFrom-Json -AsHashtable -Depth 20 -ErrorAction Stop
    $raw = ConvertTo-TPRunTimeText -Value $raw
    # -and and -or have equal precedence in PowerShell: the grouping is explicit.
    if (($raw -isnot [System.Collections.IDictionary]) -or (($raw['schema'] -isnot [long]) -and ($raw['schema'] -isnot [int]))) {
        throw "$(Split-Path -Leaf $Path) is not a run ledger."
    }
    if ([int]$raw['schema'] -gt $script:TPRunLedgerSchemaVersion) {
        throw "$(Split-Path -Leaf $Path) was written by a newer version of the tool (schema $($raw['schema'])); it is left unchanged."
    }
    $ledger = New-TPRunLedger
    $ledger.created = [string]$raw['created']
    $ledger.updated = [string]$raw['updated']
    foreach ($r in @($raw['runs'])) { if ($r -is [System.Collections.IDictionary]) { $ledger.runs.Add($r) } }
    if ($raw['fingerprints'] -is [System.Collections.IDictionary]) {
        foreach ($k in @($raw['fingerprints'].Keys)) { $ledger.fingerprints[$k] = $raw['fingerprints'][$k] }
    }
    $ledger.ingestedRunIds = ConvertTo-TPRunLedgerRunIdList -Ids $raw['ingestedRunIds'] -Runs $ledger.runs
    return $ledger
}

# The SHA-256 of a ledger file's bytes, as lowercase hex.
function Get-TPRunLedgerBytesHash {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [byte[]] $Bytes)
    return [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

# Writes the ledger through Set-TPSensitiveFileContent, the repository's one
# safe writer: a new owner-only file beside the target, moved over it, so an
# interrupted write never leaves half a ledger and a link planted at the name
# is replaced, never followed. When this session read the file
# (Read-TPRunLedger), the file must still hold what was read: another Update or
# AI pass that saved in between would otherwise be overwritten without a word,
# so the save is refused and nothing is written. A ledger never read here (a
# new one) is written as it is.
function Save-TPRunLedger {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Ledger,
        [Parameter(Mandatory)] [string] $Path
    )
    $full = [System.IO.Path]::GetFullPath($Path)
    $dir = Split-Path -Parent $full
    # New-Item has no -LiteralPath; its -Path is not wildcard-expanded, and the guard reads it literally.
    if ($dir -and -not (Test-Path -LiteralPath $dir -PathType Container)) { $null = New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop }
    if ($script:TPRunLedgerReadHash.ContainsKey($full)) {
        $now = if (Test-Path -LiteralPath $full -PathType Leaf) { Get-TPRunLedgerBytesHash -Bytes ([System.IO.File]::ReadAllBytes($full)) } else { '' }
        if ($now -ne $script:TPRunLedgerReadHash[$full]) {
            throw "$(Split-Path -Leaf $full) was changed by another Update or AI pass after it was read here, so it was not overwritten. Run the command again."
        }
    }
    $Ledger.updated = (ConvertTo-TPRunTimeText -Value ([datetime]::UtcNow))
    $json = $Ledger | ConvertTo-Json -Depth 20
    Set-TPSensitiveFileContent -Path $full -Content $json
    $script:TPRunLedgerReadHash[$full] = Get-TPRunLedgerBytesHash -Bytes ([System.Text.UTF8Encoding]::new($false).GetBytes($json))
}

# Whether a run did what would have shown a fingerprint, so that not showing it
# counts as a clean run. A run-level fingerprint (no collector): the run ended
# and was a full run (its log says ControlSelection false; a partial run never
# evaluated what it did not select). A collector one: the run ran its collector
# step, and every function the fingerprint recorded for that step; when the
# fingerprint recorded none, only a full run counts. A grouped step that a
# partial run cut to some of its functions says nothing about the others.
# The step must also have read something (outcome Ok or Issues; a step that was
# not available or failed showed nothing), and a section fingerprint needs that
# section recorded as Collected in the step's coverage. A summary without
# coverage (a ledger written before it was kept) says nothing about a section.
function Test-TPRunCoversFingerprint {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Summary,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Fingerprint
    )
    $full = ($Summary['ControlSelection'] -is [bool]) -and (-not $Summary['ControlSelection'])
    $col = [string]$Fingerprint['Collector']
    if (-not $col) { return (($Summary['Ended'] -eq $true) -and $full) }
    $steps = $Summary['Collectors']
    if ($steps -isnot [System.Collections.IDictionary] -or -not (Test-TPFieldPresent -Item $steps -Key $col)) { return $false }
    $step = $steps[$col]
    if ($step -isnot [System.Collections.IDictionary]) { return $false }
    if ([string](Get-TPObjectField -Item $step -Key 'Outcome' -Default '') -notin 'Ok', 'Issues') { return $false }
    if ([string]$Fingerprint['Kind'] -in 'SectionFailed', 'SectionPartial') {
        $cov = Get-TPObjectField -Item $step -Key 'Coverage' -Default $null
        if ($cov -isnot [System.Collections.IDictionary]) { return $false }
        if ([string](Get-TPObjectField -Item $cov -Key ([string]$Fingerprint['Subject']) -Default '') -ne 'Collected') { return $false }
    }
    $need = @(@($Fingerprint['Functions']) | Where-Object { $_ })
    if ($need.Count -eq 0) { return $full }
    $ran = @(if ($step -is [System.Collections.IDictionary]) { @($step['Functions']) | Where-Object { $_ } | ForEach-Object { [string]$_ } })
    foreach ($n in $need) { if ($ran -notcontains [string]$n) { return $false } }
    return $true
}

# Sets a fingerprint's clean-run count from -Runs, the run summaries that started
# after the run that last showed it: those that did what would have shown it
# (Test-TPRunCoversFingerprint). LastCleanRun and LastCleanToolVersion are the
# latest of them, '' when there is none.
function Set-TPFingerprintCleanRuns {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Fingerprint,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Runs
    )
    $count = 0
    $latest = $null
    foreach ($r in $Runs) {
        if (-not (Test-TPRunCoversFingerprint -Summary $r -Fingerprint $Fingerprint)) { continue }
        $count++
        if ($null -eq $latest -or [string]::CompareOrdinal([string]$r['StartedAt'], [string]$latest['StartedAt']) -gt 0) { $latest = $r }
    }
    $Fingerprint['CleanRunsSince'] = $count
    $Fingerprint['LastCleanRun'] = $(if ($latest) { [string]$latest['StartedAt'] } else { '' })
    $Fingerprint['LastCleanToolVersion'] = $(if ($latest) { [string]$latest['ToolVersion'] } else { '' })
}

# Adds one run log to the ledger, in place. Returns Added, Deferred, RunId,
# Summary (the run summary it built, $null when nothing was added), and the
# fingerprint IDs that are New, Recurring (seen before) and Clean (seen
# before, and this run did what would have shown them without them).
#   - A run already added (its ID is in ingestedRunIds, which pruning never
#     touches) is not added again.
#   - A log still being written (Test-TPRunLogInProgress) is Deferred: nothing
#     is recorded, and a later Update adds it once it ended or went quiet.
#   - Counts follow when the runs started, whatever order their logs come in:
#     FirstSeen and LastSeen are the earliest and latest runs that showed a
#     fingerprint, and CleanRunsSince counts the runs after LastSeen that did
#     what would have shown it. A run that started before LastSeen adds to
#     RunCount and can move FirstSeen back, nothing else; when a newer run
#     shows it, the clean runs are counted again from the run summaries kept
#     that started after it.
function Add-TPRunLogToLedger {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Ledger,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Log
    )

    $result = [ordered]@{ Added = $false; Deferred = $false; RunId = [string]$Log.RunId; Summary = $null; New = @(); Recurring = @(); Clean = @() }
    if (-not $Log.RunId) { return $result }
    if ($Ledger['ingestedRunIds'] -isnot [System.Collections.Generic.List[string]]) {
        $Ledger['ingestedRunIds'] = ConvertTo-TPRunLedgerRunIdList -Ids $Ledger['ingestedRunIds'] -Runs $Ledger.runs
    }
    if ($Ledger['ingestedRunIds'].Contains([string]$Log.RunId)) { return $result }
    if (Test-TPRunLogInProgress -Log $Log) { $result.Deferred = $true; return $result }

    $summary = Get-TPRunSummary -Log $Log
    $t = [string]$summary.StartedAt
    $prints = @(Get-TPRunFingerprints -Log $Log)
    $functions = Get-TPRunCollectorFunctions -Log $Log
    # The runs already added that started after this one: when an older log
    # comes in late, they say whether what it shows went quiet afterwards.
    $later = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $Ledger.runs) {
        if ($r -is [System.Collections.IDictionary] -and [string]::CompareOrdinal([string]$r['StartedAt'], $t) -gt 0) { $later.Add($r) }
    }
    $seenNow = @{}
    $new = [System.Collections.Generic.List[string]]::new()
    $recurring = [System.Collections.Generic.List[string]]::new()
    $clean = [System.Collections.Generic.List[string]]::new()

    foreach ($p in $prints) {
        $seenNow[$p.Id] = $true
        # A string array whatever its length ($() around an if would unroll it).
        [string[]] $stepFunctions = @(if ($p.Collector -and $functions.ContainsKey($p.Collector)) { $functions[$p.Collector] })
        if ($Ledger.fingerprints.Contains($p.Id)) {
            $f = $Ledger.fingerprints[$p.Id]
            $f['RunCount'] = [int]$f['RunCount'] + 1
            if ([string]::CompareOrdinal($t, [string]$f['FirstSeen']) -lt 0) {
                $f['FirstSeen'] = $t
                $f['FirstToolVersion'] = $summary.ToolVersion
            }
            if ([string]::CompareOrdinal($t, [string]$f['LastSeen']) -gt 0) {
                $f['LastSeen'] = $t
                $f['LastToolVersion'] = $summary.ToolVersion
                $f['Functions'] = $stepFunctions
                Set-TPFingerprintCleanRuns -Fingerprint $f -Runs $later.ToArray()
            }
            $versions = [System.Collections.Generic.List[string]]::new()
            foreach ($v in @($f['ToolVersions'])) { if ($v) { $versions.Add([string]$v) } }
            if ($summary.ToolVersion -and -not $versions.Contains($summary.ToolVersion)) { $versions.Add($summary.ToolVersion) }
            $f['ToolVersions'] = $versions.ToArray()
            $ids = [System.Collections.Generic.List[string]]::new()
            foreach ($r in @($f['RunIds'])) { if ($r) { $ids.Add([string]$r) } }
            $ids.Add($summary.RunId)
            while ($ids.Count -gt $script:TPRunLedgerMaxRunIds) { $ids.RemoveAt(0) }
            $f['RunIds'] = $ids.ToArray()
            $recurring.Add($p.Id)
        } else {
            $f = [ordered]@{
                Id              = $p.Id
                Kind            = $p.Kind
                Subject         = $p.Subject
                Collector       = $p.Collector
                Status          = 'Open'
                StatusNote      = ''
                FirstSeen       = $t
                LastSeen        = $t
                RunCount        = 1
                CleanRunsSince  = 0
                LastCleanRun    = ''
                FirstToolVersion = $summary.ToolVersion
                LastToolVersion = $summary.ToolVersion
                ToolVersions    = @($(if ($summary.ToolVersion) { $summary.ToolVersion }))
                RunIds          = @($summary.RunId)
                Functions       = $stepFunctions
            }
            Set-TPFingerprintCleanRuns -Fingerprint $f -Runs $later.ToArray()
            $Ledger.fingerprints[$p.Id] = $f
            $new.Add($p.Id)
        }
    }

    # A fingerprint this run did not show counts a clean run only when the run
    # started after the latest run that showed it, and did what would have
    # shown it (Test-TPRunCoversFingerprint). A run that skipped the collector,
    # or ran only part of it, says nothing about it.
    foreach ($id in @($Ledger.fingerprints.Keys)) {
        if ($seenNow.ContainsKey($id)) { continue }
        $f = $Ledger.fingerprints[$id]
        if ([string]::CompareOrdinal($t, [string]$f['LastSeen']) -le 0) { continue }
        if (-not (Test-TPRunCoversFingerprint -Summary $summary -Fingerprint $f)) { continue }
        $f['CleanRunsSince'] = [int]$f['CleanRunsSince'] + 1
        if ([string]::CompareOrdinal($t, [string]$f['LastCleanRun']) -gt 0) {
            $f['LastCleanRun'] = $t
            $f['LastCleanToolVersion'] = $summary.ToolVersion
        }
        $clean.Add($id)
    }

    $Ledger.runs.Add($summary)
    while ($Ledger.runs.Count -gt $script:TPRunLedgerMaxRuns) { $Ledger.runs.RemoveAt(0) }
    $Ledger['ingestedRunIds'].Add([string]$summary.RunId)
    $result.Added = $true
    $result.Summary = $summary
    $result.New = $new.ToArray()
    $result.Recurring = $recurring.ToArray()
    $result.Clean = $clean.ToArray()
    return $result
}

# Marks a fingerprint Open, Promoted (the owner turned it into an issue) or
# Dismissed (the owner judged it expected; it needs a note saying why), with a
# note. A promoted or dismissed fingerprint keeps counting.
function Set-TPLedgerFingerprintStatus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Ledger,
        [Parameter(Mandatory)] [ValidatePattern('^FP-[0-9a-f]{10}$')] [string] $FingerprintId,
        [Parameter(Mandatory)] [ValidateSet('Open', 'Promoted', 'Dismissed')] [string] $Status,
        [ValidateLength(0, 500)] [string] $Note = ''
    )
    if (-not $Ledger.fingerprints.Contains($FingerprintId)) { throw "No fingerprint $FingerprintId in the ledger." }
    $clean = ConvertTo-TPLedgerLine -Text $Note
    # A dismissal says why the problem is expected, or nobody can review it later.
    if ($Status -eq 'Dismissed' -and -not $clean) { throw 'Dismissing a fingerprint needs a reason (-Reason).' }
    $f = $Ledger.fingerprints[$FingerprintId]
    $f['Status'] = $Status
    $f['StatusNote'] = $clean
    $f['StatusChanged'] = (ConvertTo-TPRunTimeText -Value ([datetime]::UtcNow))
    # The fingerprint's own history when the status changed, so what runs show
    # afterwards is judged against it (Get-TPLedgerPromotionOutcome), never by
    # comparing a run's start time with this machine's clock.
    $f['LastSeenAtStatus'] = [string]$f['LastSeen']
    $f['CleanRunsAtStatus'] = [int]$f['CleanRunsSince']
}

# One line of owner or model text for the ledger: control characters become a
# space, the ends are trimmed, and it is cut to -Max characters when given.
function ConvertTo-TPLedgerLine {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text, [int] $Max = 0)
    $v = (([string]$Text) -replace '[\x00-\x1F\x7F]+', ' ').Trim()
    if ($Max -gt 0 -and $v.Length -gt $Max) { $v = $v.Substring(0, $Max) }
    return $v
}

# The ledger file's full path: -Path, else the default. Refused (throws) when it
# has a '..' traversal segment or lies inside the repository folder: a run
# history is the operator's, not the code's. The one rule both
# Invoke-TPRunLedger.ps1 and Invoke-TPAIAnalysis.ps1 apply.
function Resolve-TPRunLedgerPath {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()] [string] $Path, [Parameter(Mandatory)] [string] $RepoRoot)
    $p = if ($Path) { $Path } else { Get-TPRunLedgerDefaultPath }
    if (Test-TPEntryPathTraversal -Path $p) { throw "The ledger path has a '..' traversal segment." }
    $full = Resolve-TPFullPath -Path $p
    $repo = [System.IO.Path]::GetFullPath($RepoRoot).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if ($full.StartsWith($repo, [StringComparison]::OrdinalIgnoreCase)) {
        throw "The ledger file is inside the repository folder. Keep it outside (default: $(Get-TPRunLedgerDefaultPath))."
    }
    return $full
}

# The closed list of likely causes a proposal may name. The one definition: the
# AI response schema and validator (AI/ConvertTo-TPAIProposalPayload.ps1) read it.
function Get-TPLedgerCauseClasses {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return [string[]]@('ToolDefect', 'MissingPermission', 'MissingLicense', 'ServiceSide', 'Expected', 'Unknown')
}

# What a proposal's evidence labels meant, as it keeps them: for each label it
# cites (F, R or S and a number, as its AI request numbered them; the numbers
# restart in every request and every pass), the fingerprint ID; the full run
# ID and its start time; or the collector function, its tracked path and git
# blob. An entry is kept only when the proposal cites its label and its values
# have the shape of what they name, so the ledger takes no other text from it.
function ConvertTo-TPLedgerEvidenceMap {
    [CmdletBinding()]
    param([AllowNull()] $Map, [AllowEmptyCollection()] [string[]] $Cited = @())
    $out = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    foreach ($e in @($Map)) {
        if ($e -isnot [System.Collections.IDictionary]) { continue }
        $ref = [string]$e['Ref']
        if ($ref -cnotmatch '\A[FRS][1-9][0-9]{0,2}\z' -or $Cited -cnotcontains $ref -or $seen.ContainsKey($ref)) { continue }
        $entry = $null
        switch -CaseSensitive ($ref.Substring(0, 1)) {
            'F' {
                if ([string]$e['FingerprintId'] -cmatch '\AFP-[0-9a-f]{10}\z') { $entry = [ordered]@{ Ref = $ref; Kind = 'Fingerprint'; FingerprintId = [string]$e['FingerprintId'] } }
            }
            'R' {
                if ([string]$e['RunId'] -cmatch '\A[0-9a-f]{32}\z') {
                    $at = [string]$e['StartedAt']
                    if ($at -cnotmatch '\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z\z') { $at = '' }
                    $entry = [ordered]@{ Ref = $ref; Kind = 'Run'; RunId = [string]$e['RunId']; StartedAt = $at }
                }
            }
            'S' {
                if ([string]$e['Function'] -cmatch $script:TPRunFunctionNamePattern -and
                    [string]$e['Path'] -cmatch '\ACollectors(/[A-Za-z0-9_-]+)+\.ps1\z' -and
                    [string]$e['Blob'] -cmatch '\A[0-9a-f]{40}([0-9a-f]{24})?\z') {
                    $entry = [ordered]@{ Ref = $ref; Kind = 'Source'; Function = [string]$e['Function']; Path = [string]$e['Path']; Blob = [string]$e['Blob'] }
                }
            }
        }
        if ($entry) { $seen[$ref] = $true; $out.Add($entry) }
    }
    return , $out.ToArray()
}

# A fingerprint's current proposal: the newest one not superseded, or $null.
function Get-TPLedgerCurrentProposal {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Fingerprint)
    if (-not (Test-TPFieldPresent -Item $Fingerprint -Key 'Proposals')) { return $null }
    $current = @(@($Fingerprint['Proposals']) | Where-Object { $_ -is [System.Collections.IDictionary] -and $_['State'] -ne 'Superseded' })
    if ($current.Count -eq 0) { return $null }
    return $current[$current.Count - 1]
}

# Records a proposal (AI commentary about one fingerprint, ADR 0002) as the
# fingerprint's current one, state Proposed. The one it replaces becomes
# Superseded; the oldest are dropped past the history limit. The proposal is
# commentary: nothing here changes the fingerprint's own status or counts.
# -Proposal: CauseClass, Hypothesis, NextCheck, Evidence (refs), Confidence,
# and EvidenceMap (what each ref meant, ConvertTo-TPLedgerEvidenceMap). The
# proposal also keeps CollectorStep, the fingerprint's step: the AI request
# that numbered its refs was that step's.
function Add-TPLedgerProposal {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Ledger,
        [Parameter(Mandatory)] [ValidatePattern('^FP-[0-9a-f]{10}$')] [string] $FingerprintId,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Proposal,
        [Parameter(Mandatory)] [string] $Model
    )
    if (-not $Ledger.fingerprints.Contains($FingerprintId)) { throw "No fingerprint $FingerprintId in the ledger." }
    $cause = [string]$Proposal['CauseClass']
    if ($cause -cnotin (Get-TPLedgerCauseClasses)) { throw "'$cause' is not a cause class ($((Get-TPLedgerCauseClasses) -join ', '))." }
    $f = $Ledger.fingerprints[$FingerprintId]
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($old in @(Get-TPObjectField -Item $f -Key 'Proposals' -Default @())) {
        if ($old -isnot [System.Collections.IDictionary]) { continue }
        # The owner's decision on it stays readable in the history.
        if ([string]$old['State'] -ne 'Superseded') { $old['SupersededState'] = [string]$old['State'] }
        $old['State'] = 'Superseded'
        $list.Add($old)
    }
    [string[]] $evidence = @(@($Proposal['Evidence']) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $new = [ordered]@{
        State        = 'Proposed'
        CauseClass   = $cause
        Hypothesis   = (ConvertTo-TPLedgerLine -Text $Proposal['Hypothesis'] -Max $script:TPRunLedgerMaxProposalText)
        NextCheck    = (ConvertTo-TPLedgerLine -Text $Proposal['NextCheck'] -Max $script:TPRunLedgerMaxProposalText)
        Evidence     = $evidence
        EvidenceMap  = (ConvertTo-TPLedgerEvidenceMap -Map $Proposal['EvidenceMap'] -Cited $evidence)
        CollectorStep = [string]$f['Collector']
        Confidence   = [string]$Proposal['Confidence']
        Model        = $Model
        Created      = (ConvertTo-TPRunTimeText -Value ([datetime]::UtcNow))
        # The tool version the fingerprint was last seen on when this was written,
        # so a reappearance on another version asks for a new proposal.
        ToolVersion  = [string]$f['LastToolVersion']
        # The runs that had shown it, so the runs added since are counted, not timed.
        RunCountAtProposal = [int]$f['RunCount']
        StateNote    = ''
        StateChanged = ''
    }
    $list.Add($new)
    while ($list.Count -gt $script:TPRunLedgerMaxProposals) { $list.RemoveAt(0) }
    $f['Proposals'] = $list.ToArray()
    return $new
}

# A proposal's ID: P- and eight hex digits of the SHA-256 of what was fixed
# when it was written (its fingerprint, time, cause and hypothesis), so it is
# the same on every read, needs no field of its own (older ledgers have their
# proposals' IDs too) and changes when a later AI pass replaces the proposal.
function Get-TPLedgerProposalId {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $FingerprintId,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Proposal
    )
    $text = '{0}|{1}|{2}|{3}' -f $FingerprintId, [string]$Proposal['Created'], [string]$Proposal['CauseClass'], [string]$Proposal['Hypothesis']
    return 'P-' + [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($text))).Substring(0, 8).ToLowerInvariant()
}

# The owner's decision on a fingerprint's current proposal: Accepted or
# Rejected (a rejection needs a reason). -ProposalId must name the current
# proposal, so a decision made on what List showed never lands on a proposal
# a later AI pass wrote in between. The AI pass never calls this.
function Set-TPLedgerProposalState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Ledger,
        [Parameter(Mandatory)] [ValidatePattern('^FP-[0-9a-f]{10}$')] [string] $FingerprintId,
        [Parameter(Mandatory)] [ValidatePattern('\AP-[0-9a-f]{8}\z', Options = 'None')] [string] $ProposalId,
        [Parameter(Mandatory)] [ValidateSet('Accepted', 'Rejected')] [string] $State,
        [ValidateLength(0, 500)] [string] $Note = ''
    )
    if (-not $Ledger.fingerprints.Contains($FingerprintId)) { throw "No fingerprint $FingerprintId in the ledger." }
    $cur = Get-TPLedgerCurrentProposal -Fingerprint $Ledger.fingerprints[$FingerprintId]
    if ($null -eq $cur) { throw "Fingerprint $FingerprintId has no proposal to accept or reject." }
    $curId = Get-TPLedgerProposalId -FingerprintId $FingerprintId -Proposal $cur
    if ($curId -cne $ProposalId) {
        throw "The current proposal for $FingerprintId is $curId, not $ProposalId (a later AI pass may have replaced it). List it and decide again."
    }
    $clean = ConvertTo-TPLedgerLine -Text $Note
    if ($State -eq 'Rejected' -and -not $clean) { throw 'Rejecting a proposal needs a reason (-Reason).' }
    $cur['State'] = $State
    $cur['StateNote'] = $clean
    $cur['StateChanged'] = (ConvertTo-TPRunTimeText -Value ([datetime]::UtcNow))
}

# The fingerprints an AI pass may write a proposal for: Open ones (never
# promoted or dismissed) that have no current proposal, or that a run added
# since their current one (whatever the owner decided) showed on another tool
# version than the proposal's. Runs are counted as added to the ledger, not by
# start time, so a run log added late still counts; the versions are those of
# the fingerprint's kept run IDs added since. Most frequent first, then most
# recently seen.
function Get-TPLedgerProposalCandidates {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Ledger)
    $versionOf = @{}
    foreach ($r in @($Ledger.runs)) { if ($r -is [System.Collections.IDictionary]) { $versionOf[[string]$r['RunId']] = [string]$r['ToolVersion'] } }
    $due = foreach ($f in @($Ledger.fingerprints.Values)) {
        if ($f -isnot [System.Collections.IDictionary] -or [string]$f['Status'] -ne 'Open') { continue }
        $cur = Get-TPLedgerCurrentProposal -Fingerprint $f
        if ($null -eq $cur) { $f; continue }
        $since = [int]$f['RunCount'] - [int]$cur['RunCountAtProposal']
        if ($since -le 0) { continue }
        $ids = @(@($f['RunIds']) | Where-Object { $_ } | Select-Object -Last $since)
        if (@($ids | Where-Object { $versionOf.ContainsKey([string]$_) -and $versionOf[[string]$_] -ne [string]$cur['ToolVersion'] }).Count -gt 0) { $f }
    }
    return @(@($due) | Sort-Object @{ Expression = { [int]$_['RunCount'] }; Descending = $true }, @{ Expression = { [string]$_['LastSeen'] }; Descending = $true })
}

# For a promoted fingerprint, what the runs since the promotion show, worked out
# from the ledger each time: seen again (and on which version), not seen in
# clean runs of its collector, or no run that would show it. It never says the
# problem is fixed or credits a proposal: a quiet fingerprint can also mean the
# read stopped running. $null for a fingerprint that is not Promoted.
# Judged against the fingerprint's history at the promotion
# (Set-TPLedgerFingerprintStatus keeps LastSeen and the clean count then):
# seen again means a run that started after the latest one that had shown it,
# whenever its log was added, so a run log added late still counts and an
# older run added late does not. The clean runs since are those counted after
# that latest run, which is where the clean count stands while LastSeen holds.
function Get-TPLedgerPromotionOutcome {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Fingerprint)
    if ([string]$Fingerprint['Status'] -ne 'Promoted') { return $null }
    # A fingerprint promoted before the ledger kept its history then is not judged.
    if (-not (Test-TPFieldPresent -Item $Fingerprint -Key 'LastSeenAtStatus') -or -not (Test-TPFieldPresent -Item $Fingerprint -Key 'CleanRunsAtStatus')) {
        return 'not known: it was promoted before the ledger recorded its last sighting at promotion'
    }
    if ([string]::CompareOrdinal([string]$Fingerprint['LastSeen'], [string]$Fingerprint['LastSeenAtStatus']) -gt 0) {
        return "seen again since it was promoted, on tool version $([string]$Fingerprint['LastToolVersion'])"
    }
    $cleanSince = [int]$Fingerprint['CleanRunsSince'] - [int]$Fingerprint['CleanRunsAtStatus']
    if ($cleanSince -gt 0) {
        $ver = [string](Get-TPObjectField -Item $Fingerprint -Key 'LastCleanToolVersion' -Default '')
        return "not seen since it was promoted: $cleanSince clean run(s), the latest on tool version $ver"
    }
    return 'no run of its collector since it was promoted'
}

# The fingerprint kinds Get-TPRunFingerprints writes: the closed list.
$script:TPRunFingerprintKinds = @('RunInterrupted', 'RunFailed', 'CollectorFailed', 'CollectorThrew', 'SectionFailed', 'SectionPartial', 'GraphStatus', 'ExceptionSource')

# What each fingerprint kind means, for the issue text and the listing.
function Get-TPRunFingerprintKindText {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Kind)
    switch ($Kind) {
        'RunInterrupted'  { 'The run stopped without its run.end event: it was killed, crashed or lost its host. Subject: the collector or phase it was in.' }
        'RunFailed'       { 'The assessment''s main block threw and the run ended with a fatal exit code. Subject: the last phase it started.' }
        'CollectorFailed' { 'A collector step ended Failed: it threw, or every section it set failed.' }
        'CollectorThrew'  { 'A collector function threw past its own error handling.' }
        'SectionFailed'   { 'A coverage family was set to Failed: the read behind it did not complete, so its controls are not assessed.' }
        'SectionPartial'  { 'A coverage family was set to Partial: some of its reads did not complete.' }
        'GraphStatus'     { 'Microsoft Graph requests from this collector failed with this HTTP status.' }
        'ExceptionSource' { 'An exception was registered under this source. Its message is in the results file of the run, not in the ledger.' }
        default           { 'Unknown kind.' }
    }
}

# The shape each field of the issue text may have. A value is printed only
# when it has its field's shape, and '[withheld]' otherwise: an allowlist, so a
# ledger edited by hand, or a value the run-log writer's check let through,
# never reaches text meant to be posted. Names (collector steps, coverage
# families, exception sources, phases) are the code's own labels: letters,
# digits, spaces and the punctuation those labels use, and no '.' or '@', the
# characters every domain and address has.
$script:TPLedgerExportShapes = @{
    Name       = '\A[A-Za-z0-9 _:()/,+|-]{1,120}\z'
    Version    = '\A\d{1,4}(\.\d{1,6}){1,3}\z'
    Time       = '\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,7})?Z\z'
    Count      = '\A\d{1,9}\z'
    RunId      = '\A[0-9a-f]{32}\z'
    Fingerprint = '\AFP-[0-9a-f]{10}\z'
    Model      = '\A[a-z0-9][a-z0-9.-]{0,63}\z'
    Confidence = '\A(low|medium|high)\z'
    Ref        = '\A[FRS][1-9][0-9]{0,2}\z'
    SourcePath = '\ACollectors(/[A-Za-z0-9_-]+)+\.ps1\z'
    Blob       = '\A[0-9a-f]{40}([0-9a-f]{24})?\z'
}

# One value for the issue text: itself when it has the field's shape, else '[withheld]'.
function ConvertTo-TPLedgerExportValue {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [ValidateScript({ $script:TPLedgerExportShapes.ContainsKey($_) })] [string] $Shape, [AllowNull()] [object] $Value)
    $v = [string]$Value
    if ($v -cmatch $script:TPLedgerExportShapes[$Shape]) { return $v }
    return '[withheld]'
}

# Issue text for one fingerprint, for the owner to review and post. Built from
# the ledger only, every field through its shape (ConvertTo-TPLedgerExportValue),
# so it carries no tenant data; it says so.
function ConvertTo-TPLedgerIssueText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Ledger,
        [Parameter(Mandatory)] [ValidatePattern('^FP-[0-9a-f]{10}$')] [string] $FingerprintId
    )
    if (-not $Ledger.fingerprints.Contains($FingerprintId)) { throw "No fingerprint $FingerprintId in the ledger." }
    $f = $Ledger.fingerprints[$FingerprintId]
    $md = { param([string] $s) ConvertTo-TPMarkdownSafe -Value $s }
    $x = { param([string] $Shape, $Value) ConvertTo-TPLedgerExportValue -Shape $Shape -Value $Value }
    $kind = if ([string]$f['Kind'] -cin $script:TPRunFingerprintKinds) { [string]$f['Kind'] } else { '[withheld]' }
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.AppendLine("# Run ledger: $kind — $(& $md (& $x Name $f['Subject']))")
    $null = $sb.AppendLine()
    $null = $sb.AppendLine((Get-TPRunFingerprintKindText -Kind $kind))
    $null = $sb.AppendLine()
    $null = $sb.AppendLine('| Field | Value |')
    $null = $sb.AppendLine('|---|---|')
    $rows = [ordered]@{
        'Fingerprint'          = $FingerprintId
        'Collector step'       = $(if ($f['Collector']) { & $x Name $f['Collector'] } else { '(the run as a whole)' })
        'Runs that showed it'  = (& $x Count $f['RunCount'])
        'First seen (UTC)'     = (& $x Time $f['FirstSeen'])
        'Last seen (UTC)'      = (& $x Time $f['LastSeen'])
        'Tool versions'        = (@(@($f['ToolVersions']) | ForEach-Object { & $x Version $_ }) -join ', ')
        'Clean runs since'     = (& $x Count $f['CleanRunsSince'])
        'Recent run IDs'       = (@(@($f['RunIds']) | Select-Object -Last 5 | ForEach-Object { & $x RunId $_ }) -join ', ')
    }
    foreach ($k in $rows.Keys) { $null = $sb.AppendLine("| $k | $(& $md ([string]$rows[$k])) |") }
    $null = $sb.AppendLine()
    # An AI proposal goes in only once the owner accepted it, and stays labeled
    # as a hypothesis: nothing in the ledger verified it.
    $cur = Get-TPLedgerCurrentProposal -Fingerprint $f
    if ($cur -and [string]$cur['State'] -eq 'Accepted') {
        $null = $sb.AppendLine('## AI hypothesis (not verified)')
        $null = $sb.AppendLine()
        $null = $sb.AppendLine("_Written by $(& $md (& $x Model $cur['Model'])) on $(& $md (& $x Time $cur['Created'])) from the ledger (tool version $(& $md (& $x Version $cur['ToolVersion']))), and accepted by the owner. It is a hypothesis to check, not a finding. The hypothesis and next check are the model's text as the owner accepted it; review them before posting._")
        $null = $sb.AppendLine()
        $cause = if ([string]$cur['CauseClass'] -cin (Get-TPLedgerCauseClasses)) { [string]$cur['CauseClass'] } else { '[withheld]' }
        $null = $sb.AppendLine("- Likely cause: $cause (confidence $(& $x Confidence $cur['Confidence']))")
        $null = $sb.AppendLine("- Hypothesis: $(& $md ([string]$cur['Hypothesis']))")
        $null = $sb.AppendLine("- Next check: $(& $md ([string]$cur['NextCheck']))")
        # The labels the model cited (F1, R1, S1) were numbered per AI request and
        # are reused by every later pass: what each meant is printed from the
        # proposal itself, so the text needs no other file to be read.
        $map = @(@(Get-TPObjectField -Item $cur -Key 'EvidenceMap' -Default @()) | Where-Object { $_ -is [System.Collections.IDictionary] })
        if ($map.Count -gt 0) {
            $step = if ([string](Get-TPObjectField -Item $cur -Key 'CollectorStep' -Default '')) { & $x Name $cur['CollectorStep'] } else { '(the run as a whole)' }
            $null = $sb.AppendLine("- Evidence it cites, labeled as in the AI request for the step $(& $md $step):")
            foreach ($e in $map) {
                $line = switch ([string]$e['Kind']) {
                    'Fingerprint' { "fingerprint $(& $x Fingerprint $e['FingerprintId'])" }
                    'Run'         { "run $(& $x RunId $e['RunId']), started $(if ([string]$e['StartedAt']) { & $x Time $e['StartedAt'] } else { '(not recorded)' })" }
                    'Source'      { "$(& $x Name $e['Function']) in $(& $x SourcePath $e['Path']), git blob $(& $x Blob $e['Blob'])" }
                    default       { 'not recorded' }
                }
                $null = $sb.AppendLine("  - $(& $md (& $x Ref $e['Ref'])): $(& $md $line)")
            }
        } else {
            $refs = (@(Get-TPObjectField -Item $cur -Key 'Evidence' -Default @()) | Where-Object { $_ } | ForEach-Object { & $x Ref $_ }) -join ', '
            $null = $sb.AppendLine("- Evidence it cites: $(& $md $(if ($refs) { $refs } else { 'none' })) (what these labels meant was not recorded with this proposal)")
        }
        $null = $sb.AppendLine()
    }
    $null = $sb.AppendLine('## To investigate')
    $null = $sb.AppendLine()
    $null = $sb.AppendLine('- Open the results file of a listed run (its `Metadata.RunId`) and read the `Exceptions` entries and the section statuses for this collector.')
    $null = $sb.AppendLine('- Decide whether it is a defect in the tool, a permission or license the tenant lacks, or expected.')
    $null = $sb.AppendLine()
    $null = $sb.AppendLine('_Drafted from the local run ledger (`Invoke-TPRunLedger.ps1`). It holds code-defined names, statuses, counts and versions only: no tenant, account or exception text. Nothing was filed automatically._')
    return $sb.ToString()
}
