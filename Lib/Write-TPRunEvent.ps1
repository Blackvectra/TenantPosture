#Requires -Version 7.0
#
# Write-TPRunEvent.ps1
#
# TenantPosture
# Purpose: The run diagnostics log (ADR 0002, decision 1): one JSON object per
#          line, appended and flushed to disk as each event happens, so a run
#          that is interrupted still leaves a record, and is recognizable by its
#          missing run.end event. Start-TPRunLog opens run-<yyyyMMdd-HHmmss>-<id>.jsonl
#          in the output folder; Write-TPRunEvent appends an event; Stop-TPRunLog
#          writes run.end and closes the file.
#
#          The log describes how the run went, never the tenant: versions,
#          switches, phase and collector names, durations, statuses and counts.
#          It carries no tenant name or ID, no account, no path and no exception
#          text. Callers pass only such values, and ConvertTo-TPRunEventValue
#          withholds any string that still looks like an address, a domain name
#          or a GUID, so a later mistake in a caller cannot leak one.
#
#          Logging never breaks a run: every failure here becomes a warning and
#          the log stops, while the assessment goes on.
#
# Data keys: consumes and sets none. Module state: $script:TPRunLog.
# Graph scopes / cmdlets: none.

# Event names this log writes; one list, so a reader can rely on it.
$script:TPRunEventNames = @('run.start', 'phase.start', 'phase.end', 'collector.start', 'collector.end', 'run.end')

# The schema version of an event line. A reader that meets a higher number
# should not guess at fields it does not know.
$script:TPRunLogSchemaVersion = 1

# The value as it may be written to the log: $null, a bool, a number, a string
# that does not look like tenant data, or a list or dictionary of those. A
# string with '@', a dotted name such as a domain, or a GUID in its dashed form
# is replaced with '[withheld]'. Anything else (an object of another type) is
# written as its type name, never its contents.
function ConvertTo-TPRunEventValue {
    [CmdletBinding()]
    param([Parameter(Position = 0)] [AllowNull()] [object] $Value, [int] $Depth = 0)

    if ($null -eq $Value) { return $null }
    if ($Depth -gt 4) { return '[withheld: nested too deep]' }
    if ($Value -is [bool]) { return $Value }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal] -or $Value -is [int16] -or $Value -is [byte]) { return $Value }
    if ($Value -is [switch]) { return [bool]$Value }
    if ($Value -is [string] -or $Value -is [char] -or $Value -is [enum] -or $Value -is [version]) {
        $s = [string]$Value
        if ($s.Length -gt 200) { $s = $s.Substring(0, 200) }
        # A domain or host name (two dotted labels ending in letters), an address
        # or a GUID: the shapes a tenant name, an account or a tenant ID take.
        if ($s -match '@' -or
            $s -match '[A-Za-z0-9-]+\.[A-Za-z][A-Za-z0-9-]*[A-Za-z]' -or
            $s -match '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}') {
            return '[withheld]'
        }
        return $s
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $o = [ordered]@{}
        foreach ($k in @($Value.Keys)) {
            $key = ConvertTo-TPRunEventValue -Value ([string]$k) -Depth ($Depth + 1)
            $o[[string]$key] = ConvertTo-TPRunEventValue -Value $Value[$k] -Depth ($Depth + 1)
        }
        return $o
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) { $list.Add((ConvertTo-TPRunEventValue -Value $item -Depth ($Depth + 1))) }
        return , $list.ToArray()
    }
    return "[withheld: $($Value.GetType().Name)]"
}

# Opens the run log in -OutputPath and writes run.start. Returns the run's ID
# and the log's file name (never a full path), or $null when the log could not
# be opened (a warning says why; the run goes on without it). Resets the Graph
# request counters, so the run's totals start at zero. A log still open from an
# earlier run in this session is closed first, without a run.end.
function Start-TPRunLog {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $OutputPath,
        # The entry point, e.g. 'Assessment'.
        [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z][A-Za-z0-9-]{0,40}$')] [string] $Mode,
        [string] $ToolVersion = '',
        # Switches and settings of the run: names to bools, numbers or plain
        # strings. Never a tenant, an account or a path.
        [System.Collections.IDictionary] $Settings = @{}
    )

    Close-TPRunLogFile
    try {
        # New-Item has no -LiteralPath; its -Path is not wildcard-expanded, and the guard reads it literally.
        if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) { $null = New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop }
        $runId = [guid]::NewGuid().ToString('N')
        $fileName = 'run-{0}-{1}.jsonl' -f (Get-Date).ToString('yyyyMMdd-HHmmss', [cultureinfo]::InvariantCulture), $runId.Substring(0, 8)
        $path = Join-Path $OutputPath $fileName
        # Others may read the file while the run writes it (a tail, the viewer).
        $stream = [System.IO.FileStream]::new($path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
        $writer = [System.IO.StreamWriter]::new($stream, [System.Text.UTF8Encoding]::new($false))
        # The same access rule as the results file (owner, SYSTEM and
        # Administrators on Windows; 0600 elsewhere), although the log holds no
        # tenant data: it sits beside files that do.
        if (Get-Command Set-TPSensitiveFileAcl -ErrorAction SilentlyContinue) { Set-TPSensitiveFileAcl -Path $path }
        $script:TPRunLog = [ordered]@{
            RunId     = $runId
            FileName  = $fileName
            Stream    = $stream
            Writer    = $writer
            Sequence  = 0
            Clock     = [System.Diagnostics.Stopwatch]::StartNew()
        }
    } catch {
        Write-Warning "The run log could not be opened; the assessment continues without it: $($_.Exception.Message)"
        $script:TPRunLog = $null
        return $null
    }
    if (Get-Command Reset-TPGraphRequestStats -ErrorAction SilentlyContinue) { Reset-TPGraphRequestStats }

    $platform = if ($IsWindows) { 'Windows' } elseif ($IsMacOS) { 'macOS' } elseif ($IsLinux) { 'Linux' } else { 'Other' }
    Write-TPRunEvent -Name 'run.start' -Data ([ordered]@{
        schema      = $script:TPRunLogSchemaVersion
        mode        = $Mode
        toolVersion = $ToolVersion
        powershell  = $PSVersionTable.PSVersion.ToString()
        platform    = $platform
        settings    = $Settings
    })
    return [ordered]@{ RunId = $runId; FileName = $fileName }
}

# Appends one event and flushes it to disk. Does nothing when no log is open.
# -Name is one of the event names above; -Data holds the event's fields.
function Write-TPRunEvent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Name,
        [System.Collections.IDictionary] $Data = @{}
    )

    if (-not (Test-TPRunLogOpen)) { return }
    if ($Name -notin $script:TPRunEventNames) {
        Write-Warning "Run log: '$Name' is not a run event; not written."
        return
    }
    try {
        $log = $script:TPRunLog
        $log.Sequence++
        $line = [ordered]@{
            seq     = $log.Sequence
            time    = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [cultureinfo]::InvariantCulture)
            elapsed = [math]::Round($log.Clock.Elapsed.TotalSeconds, 1)
            event   = $Name
            runId   = $log.RunId
            data    = (ConvertTo-TPRunEventValue -Value $Data)
        }
        $log.Writer.WriteLine(($line | ConvertTo-Json -Depth 8 -Compress))
        $log.Writer.Flush()
        # Through to the disk, not just the OS cache, so a crash keeps the line.
        $log.Stream.Flush($true)
    } catch {
        Write-Warning "The run log stopped after a write failed; the assessment continues: $($_.Exception.Message)"
        Close-TPRunLogFile
    }
}

# Writes run.end and closes the log. -Outcome says how the run's main block
# ended: Completed (it ran to its end), Failed (it threw) or Stopped (it left
# early: an exit, a return, or a stop such as Ctrl+C). The Graph request totals
# of the run are added when the counters exist.
function Stop-TPRunLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [int] $ExitCode,
        [Parameter(Mandatory)] [ValidateSet('Completed', 'Failed', 'Stopped')] [string] $Outcome,
        [System.Collections.IDictionary] $Data = @{}
    )

    if (-not (Test-TPRunLogOpen)) { return }
    $end = [ordered]@{ exitCode = $ExitCode; outcome = $Outcome }
    foreach ($k in @($Data.Keys)) { $end[[string]$k] = $Data[$k] }
    $graph = Get-TPRunGraphCounts
    if ($null -ne $graph) { $end['graph'] = $graph }
    Write-TPRunEvent -Name 'run.end' -Data $end
    Close-TPRunLogFile
}

# The Graph requests sent since -Since (a Get-TPGraphRequestStats snapshot;
# omitted, since the counters were reset), in the log's field names: requests,
# failed, and failedByStatus holding only the statuses that rose. $null when the
# counters are not loaded. One definition for every event that carries them.
function Get-TPRunGraphCounts {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [System.Collections.IDictionary] $Since)

    if (-not (Get-Command Get-TPGraphRequestStats -ErrorAction SilentlyContinue)) { return $null }
    $now = Get-TPGraphRequestStats
    $wasRequests = 0; $wasFailed = 0; $wasBy = @{}
    if ($null -ne $Since) { $wasRequests = [int]$Since['Requests']; $wasFailed = [int]$Since['Failed']; if ($Since['ByStatus']) { $wasBy = $Since['ByStatus'] } }
    $by = [ordered]@{}
    foreach ($k in @($now.ByStatus.Keys)) {
        $was = if ($wasBy.Contains($k)) { [int]$wasBy[$k] } else { 0 }
        if ($now.ByStatus[$k] -gt $was) { $by[$k] = $now.ByStatus[$k] - $was }
    }
    return [ordered]@{ requests = $now.Requests - $wasRequests; failed = $now.Failed - $wasFailed; failedByStatus = $by }
}

# The sources of the exceptions registered after the first -Skip of them, with
# how many each registered: the code-defined name of the read or evaluator that
# failed (Register-TPException -Source), never the message, which can carry
# tenant text. One definition for the collector and phase events.
function Get-TPRunExceptionSources {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([ValidateRange(0, [int]::MaxValue)] [int] $Skip = 0)

    $by = [ordered]@{}
    if (-not (Get-Command Get-TPExceptions -ErrorAction SilentlyContinue)) { return $by }
    foreach ($e in @(Get-TPExceptions | Select-Object -Skip $Skip)) {
        $src = [string]$e.Source
        if (-not $src) { $src = '(none)' }
        if ($by.Contains($src)) { $by[$src]++ } else { $by[$src] = 1 }
    }
    return $by
}

# The open log's run ID and file name, or $null when none is open.
function Get-TPRunLogInfo {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    if (-not (Test-TPRunLogOpen)) { return $null }
    return [ordered]@{ RunId = $script:TPRunLog.RunId; FileName = $script:TPRunLog.FileName }
}

function Test-TPRunLogOpen {
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $v = Get-Variable -Name TPRunLog -Scope Script -ErrorAction SilentlyContinue
    return ($null -ne $v -and $null -ne $v.Value)
}

function Close-TPRunLogFile {
    [CmdletBinding()]
    param()
    if (-not (Test-TPRunLogOpen)) { return }
    try { $script:TPRunLog.Writer.Dispose() } catch { Write-Verbose "Run log writer not closed cleanly: $($_.Exception.Message)" }
    try { $script:TPRunLog.Stream.Dispose() } catch { Write-Verbose "Run log stream not closed cleanly: $($_.Exception.Message)" }
    $script:TPRunLog = $null
}
