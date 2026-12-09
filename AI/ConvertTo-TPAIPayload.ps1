#Requires -Version 7.0
#
# ConvertTo-TPAIPayload.ps1
#
# Purpose: The transmission allowlist (ADR 0002, decision 4). Builds the only
#   data that may leave the workstation for AI commentary, from a saved results
#   file, field by field. Nothing is copied whole: every value is either a
#   number, a boolean, a value from a closed set, a string that passes a strict
#   pattern, or text from the repository's own catalog (Config/controls.json),
#   never text the tenant wrote. A value that fails its rule is dropped and
#   counted, never sent. That is what removes the prompt-injection channel
#   (policy names, display names, exception text, Detail, CurrentValue).
#
#   Tier D (run diagnostics): collector success and section statuses, coverage
#   statuses, exception sources and a derived error class (never the message),
#   start-time offsets, raw-data sizes, and deterministic defect signals.
#   Tier T (tenant configuration): per scored control the worst state, with
#   severity, workload, title, license requirement and framework citations read
#   from the catalog. Tier I (identities) does not exist here.
#
#   The worst state and the counting are the score's own, not a copy:
#   Get-TPControlWorstFindings and Get-TPScoringFindings
#   (Lib/Get-TPCoverageScore.ps1), with the linked-control groups of
#   Config/control-links.json (Lib/Get-TPControlLinks.ps1). So stateCounts equal
#   the report's score counts, and a group of controls that read one setting is
#   one row. The caller loads those Lib files and Lib/Get-TPObjectField.ps1.
#
# Data consumed: a results JSON object (Metadata, Findings, RawData,
#   Exceptions, Coverage) and the parsed catalog: Config/controls.json plus the
#   endpoint (DEV-*) checks of Config/device-controls.json.
# Graph scopes / cmdlets: none. Connects to nothing.

Set-StrictMode -Version Latest

$script:TPAIPayloadSchema = 'tp-ai-payload/1'
$script:TPAIStates        = @('Satisfied', 'Gap', 'Partial', 'NotApplicable', 'Error')
$script:TPAISeverities    = @('Critical', 'High', 'Medium', 'Low', 'Informational')
$script:TPAISectionStates = @('NotRun', 'Collected', 'Failed', 'Truncated', 'Partial', 'Skipped', 'NotCollected')
$script:TPAICoverageStates = @('Collected', 'Partial', 'NotCollected', 'Failed', 'Skipped')
# The reasons a collector records for a section it deliberately left NotRun.
# Defined by Get-TPSectionNotRunReasonCode (Lib/); TP.AIAnalysis.Tests.ps1 pins
# this allowlist to it. A NotRun section with no valid code is sent as
# 'NotRecorded', never given a guessed reason.
$script:TPAISectionNotRunReasons = @('PrerequisiteFailed', 'NoInput', 'CapReached')
# Raw-data keys the run itself records, which are not collectors. Defined by
# Get-TPRunProvidedRawDataKeys (Lib/Resolve-TPControlSelection.ps1);
# TP.AIAnalysis.Tests.ps1 pins this list to it. Success=false on Graph-Consent
# is not a failed read: Set-TPGraphConsentState (Lib/Get-TPGraphConsent.ps1)
# sets it when the token's granted-scope list was empty, which leaves the
# granted permissions unknown and registers no exception.
$script:TPAIRunRecordKeys = @('Graph-Consent', 'Config-MonitoringAddresses')

# Metrics this tool does not record today. Stated in every payload and every
# report so a performance comment can never invent them.
function Get-TPAIMetricsNotCollected {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @(
        'per-collector duration (the collector step time goes only to the console)'
        'Microsoft Graph request count per collector'
        'pages read per paged request'
        'HTTP 429 responses and Retry-After waits, except where an exception message named them'
        'retry count per request'
        'per-request latency'
        'Graph $batch usage'
        'cache hits'
        'Exchange Online, Teams and Purview cmdlet call counts and durations'
    )
}

function Test-TPAIToken {
    <# A value from tenant data may pass only when it matches a strict pattern. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Value, [Parameter(Mandatory)] [string] $Pattern)
    if ($null -eq $Value) { return $false }
    return ([string]$Value -cmatch $Pattern)
}

function Get-TPAIErrorClass {
    <#
    .SYNOPSIS
        A closed-set class for an exception message. The message itself never
        leaves the workstation; only this class does.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Message)
    $m = [string]$Message
    switch -Regex ($m) {
        '(?i)\b429\b|throttl|TooManyRequests|rate limit'                         { return 'throttled' }
        '(?i)\b401\b|Unauthorized|InvalidAuthenticationToken|token.*expired'      { return 'unauthenticated' }
        '(?i)\b403\b|Forbidden|Authorization_RequestDenied|Insufficient privileges|Access (is )?denied' { return 'forbidden' }
        # A cmdlet that rejects a parameter is usually a module version the tool
        # does not expect (Connect-ExchangeOnline -CommandName on an older
        # ExchangeOnlineManagement). Before not_found: NamedParameterNotFound.
        '(?i)parameter cannot be found that matches parameter name|NamedParameterNotFound|ParameterBindingException|Cannot bind parameter' { return 'parameter_binding' }
        '(?i)\b404\b|NotFound|does not exist|ResourceNotFound'                  { return 'not_found' }
        '(?i)timed? ?out|TaskCanceled|deadline'                                 { return 'timeout' }
        '(?i)not recognized as (the )?name of a cmdlet|CommandNotFound'         { return 'cmdlet_missing' }
        '(?i)null-valued|null reference|PropertyNotFound|cannot be found on this object|cannot index into a null' { return 'response_shape' }
        '(?i)convert|parse|JSON|deserializ|invalid cast'                        { return 'parse' }
        '(?i)\b5\d\d\b|ServiceUnavailable|BadGateway|InternalServerError'       { return 'service_error' }
        '(?i)license|not licensed|subscription'                                 { return 'licensing' }
        default                                                                 { return 'other' }
    }
}

function Format-TPAISectionState {
    <# One section for the evidence index: 'Name=State', with the recorded reason for NotRun. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Name, [Parameter(Mandatory)] [string] $State, [System.Collections.IDictionary] $NotRun)
    if ($State -ceq 'NotRun' -and $NotRun -and $NotRun.Contains($Name)) { return "$Name=NotRun ($($NotRun[$Name]))" }
    return "$Name=$State"
}

function Get-TPAIFieldValue {
    <# Shape-agnostic read (hashtable or PSCustomObject) without unrolling. #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Item, [Parameter(Mandatory)] [string] $Key)
    if ($null -eq $Item) { return $null }
    if ($Item -is [System.Collections.IDictionary]) {
        if ($Item.Contains($Key)) { return , $Item[$Key] }
        return $null
    }
    $p = $Item.PSObject.Properties[$Key]
    if ($null -eq $p) { return $null }
    return , $p.Value
}

function Get-TPAIList {
    <#
    .SYNOPSIS
        A field as a flat list without null entries. Get-TPAIFieldValue returns
        its value wrapped, so @(Get-TPAIFieldValue ...) would iterate once over
        the whole list; this is the one place that unwraps it.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Item, [Parameter(Mandatory)] [string] $Key)
    $v = Get-TPAIFieldValue -Item $Item -Key $Key
    if ($null -eq $v) { return @() }
    return @(@($v) | Where-Object { $null -ne $_ })
}

function Get-TPAIContext {
    <#
    .SYNOPSIS
        The operator's context for tenant commentary, from closed sets only:
        the client's sector and the framework to prioritize. Never free text.
        Returns $null when neither is given; throws on a value outside the set.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()] [string] $Sector = '', [AllowEmptyString()] [string] $PriorityFramework = '')
    $sectors = Get-TPAISectors
    $frameworks = Get-TPAIPriorityFrameworks
    $ctx = [ordered]@{}
    if ($Sector) {
        $s = $Sector.Trim().ToLowerInvariant()
        if (-not $sectors.Contains($s)) { throw "-Sector takes $($sectors.Keys -join ', '); got '$Sector'." }
        $ctx.sector = $s
        $ctx.sectorMeaning = $sectors[$s]
    }
    if ($PriorityFramework) {
        $f = @($frameworks | Where-Object { $_ -ieq $PriorityFramework.Trim() })
        if (-not $f.Count) { throw "-PriorityFramework takes $($frameworks -join ', '); got '$PriorityFramework'." }
        $ctx.priorityFramework = [string]$f[0]
    }
    if ($ctx.Count -eq 0) { return $null }
    $ctx.note = 'Selected by the operator from a closed list. Use it to weigh priorities and to name obligations the client should confirm; it establishes nothing about the client.'
    return $ctx
}

function Get-TPAISectors {
    <# The closed set of sectors an operator may name. #>
    [CmdletBinding()]
    param()
    return [ordered]@{
        general            = 'No sector-specific obligations named by the operator'
        healthcare         = 'Healthcare provider, health plan or business associate handling protected health information'
        government         = 'State, local, tribal or county government'
        financial          = 'Financial services'
        defense_contractor = 'Defense contractor handling controlled unclassified information'
        education          = 'School, college or university'
        legal              = 'Legal services handling privileged client information'
        nonprofit          = 'Nonprofit organization'
    }
}

function Get-TPAIPriorityFrameworks {
    <# Framework citation keys in Config/controls.json References that hold a single string. #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @('CIS', 'NIST', 'HIPAA', 'CMMC', 'SCuBA', 'ISO27001', 'SOC2', 'PCIDSS')
}

function Get-TPAIEntries {
    <# Key/value pairs of a dictionary or the properties of an object. #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Item)
    if ($null -eq $Item) { return @() }
    if ($Item -is [System.Collections.IDictionary]) {
        return @($Item.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Key; Value = $_.Value } })
    }
    return @($Item.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Value = $_.Value } })
}

function ConvertTo-TPAIUtc {
    [CmdletBinding()]
    param([AllowNull()] [object] $Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse([string]$Value, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d }
    return $null
}

function ConvertTo-TPAIPayload {
    <#
    .SYNOPSIS
        The allowlisted payload for one AI request.
    .PARAMETER Results
        A parsed results file. Untrusted input.
    .PARAMETER Controls
        The control entries of Config/controls.json and Config/device-controls.json
        (trusted catalog).
    .PARAMETER Tier
        'D' for run diagnostics (developer and performance commentary) or 'T'
        for tenant configuration (tenant and framework commentary).
    .OUTPUTS
        An ordered dictionary: Payload (what is sent), Evidence (reference ->
        plain description for the local report), ControlIds (the IDs the model
        may cite), Dropped (count of values that failed their rule).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Results,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Controls,
        [Parameter(Mandatory)] [ValidateSet('D', 'T')] [string] $Tier,
        # Tier T only: the operator's closed-set context (Get-TPAIContext). A
        # priority framework narrows the citations sent to that framework.
        [AllowNull()] [System.Collections.IDictionary] $Context
    )
    # The score's helpers decide the worst state and the grouping. Without the
    # link map Get-TPScoringFindings would quietly count each linked control
    # alone, so a missing helper stops the build rather than send other counts.
    $need = @('Get-TPObjectField', 'Get-TPControlWorstFindings', 'Get-TPScoringFindings', 'Get-TPControlLinkMap')
    $missing = @($need | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
    if ($missing.Count) { throw "ConvertTo-TPAIPayload needs the score's helpers ($($missing -join ', ')): load Lib/Get-TPObjectField.ps1, Lib/Get-TPCoverageScore.ps1 and Lib/Get-TPControlLinks.ps1 first." }
    $dropped = 0
    $evidence = [ordered]@{}
    $catalog = @{}
    foreach ($c in $Controls) {
        $cid = [string](Get-TPAIFieldValue -Item $c -Key 'ControlId')
        if (Test-TPAIToken -Value $cid -Pattern '\A[A-Z]{2,6}-\d{1,3}(\.\d{1,3}){1,3}\z') { $catalog[$cid] = $c }
    }

    $meta = Get-TPAIFieldValue -Item $Results -Key 'Metadata'
    $toolVersion = [string](Get-TPAIFieldValue -Item $meta -Key 'ToolVersion')
    if (-not (Test-TPAIToken -Value $toolVersion -Pattern '\A\d{1,3}(\.\d{1,4}){1,3}\z')) { if ($toolVersion) { $dropped++ }; $toolVersion = '' }

    # Only IDs the catalog knows and states in the closed set go on, as a bare
    # ControlId and State. Worst state per control and the scored grouping come
    # from the score's own helpers (see the header), not a second order here.
    $kept = [System.Collections.Generic.List[object]]::new()
    $blankCurrent = [System.Collections.Generic.List[string]]::new()
    # Assign first: the helper returns its value wrapped (`, $v`), and only an
    # assignment unwraps it; @() around the call would iterate once over the list.
    $findingList = Get-TPAIFieldValue -Item $Results -Key 'Findings'
    foreach ($f in @($findingList)) {
        if ($null -eq $f) { continue }
        $cid = [string](Get-TPAIFieldValue -Item $f -Key 'ControlId')
        $state = [string](Get-TPAIFieldValue -Item $f -Key 'State')
        if (-not $catalog.ContainsKey($cid) -or $state -cnotin $script:TPAIStates) { $dropped++; continue }
        # A plain hashtable: Get-TPScoringFindings copies a grouped finding with
        # .Clone(), which an ordered dictionary lacks. Never serialized.
        $kept.Add(@{ ControlId = $cid; State = $state })
        $cv = Get-TPAIFieldValue -Item $f -Key 'CurrentValue'
        if ($state -in 'Satisfied', 'Partial', 'Gap' -and [string]::IsNullOrWhiteSpace([string]$cv)) { $blankCurrent.Add($cid) }
    }
    # Per control (each its own dependency, for the signals below).
    $worst = [ordered]@{}
    foreach ($w in (Get-TPControlWorstFindings -Findings @($kept)).GetEnumerator()) { $worst[$w.Key] = [string]$w.Value['State'] }

    # Collectors: raw-data keys with their success and section statuses.
    $raw = Get-TPAIFieldValue -Item $Results -Key 'RawData'
    $collectors = [System.Collections.Generic.List[object]]::new()
    $collectorByKey = @{}
    $starts = @{}
    $n = 0
    foreach ($e in (Get-TPAIEntries -Item $raw | Sort-Object Name)) {
        if (-not (Test-TPAIToken -Value $e.Name -Pattern '\A[A-Za-z][A-Za-z0-9_-]{0,59}\z')) { $dropped++; continue }
        $n++
        $ref = "C$n"
        $successRaw = Get-TPAIFieldValue -Item $e.Value -Key 'Success'
        $success = if ($successRaw -is [bool]) { $successRaw } elseif ("$successRaw" -eq 'True') { $true } elseif ("$successRaw" -eq 'False') { $false } else { $null }
        $sections = [ordered]@{}
        $withheld = [ordered]@{}
        $notRun = [ordered]@{}
        $unrecognized = 0
        $data = Get-TPAIFieldValue -Item $e.Value -Key 'Data'
        $reasons = Get-TPAIFieldValue -Item $data -Key 'SectionNotRunReason'
        foreach ($s in (Get-TPAIEntries -Item (Get-TPAIFieldValue -Item $data -Key 'SectionStatus') | Sort-Object Name)) {
            $st = [string]$s.Value
            if ($st -cnotin $script:TPAISectionStates) { $unrecognized++; $dropped++; continue }
            if (Test-TPAIToken -Value $s.Name -Pattern '\A[A-Za-z][A-Za-z0-9]{0,59}\z') {
                $sections[$s.Name] = $st
                if ($st -ceq 'NotRun') {
                    $why = [string](Get-TPAIFieldValue -Item $reasons -Key $s.Name)
                    $notRun[$s.Name] = if ($why -cin $script:TPAISectionNotRunReasons) { $why } else { 'NotRecorded' }
                }
            } else {
                # A name that is not a plain label is withheld (a name with
                # spaces can carry a sentence), but its status is a closed-set
                # value: count it by status, so a collector whose sections were
                # all withheld never reads as one that recorded none.
                $dropped++
                $withheld[$st] = 1 + [int]$withheld[$st]
            }
        }
        $at = ConvertTo-TPAIUtc (Get-TPAIFieldValue -Item $e.Value -Key 'CollectedAt')
        if ($at) { $starts[$ref] = $at }
        $bytes = 0
        try { $bytes = [System.Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $data -Depth 12 -Compress)) } catch { $bytes = -1 }
        $runRecord = $e.Name -cin $script:TPAIRunRecordKeys
        $row = [ordered]@{ ref = $ref; key = $e.Name; runRecord = $runRecord; success = $success; sections = $sections; notRunReasons = $notRun; sectionsWithheld = $withheld; rawDataBytes = $bytes; startOffsetSec = $null }
        $collectors.Add($row)
        $collectorByKey[$e.Name] = $row
        $parts = [System.Collections.Generic.List[string]]::new()
        foreach ($p in $sections.GetEnumerator()) { $parts.Add((Format-TPAISectionState -Name $p.Key -State $p.Value -NotRun $notRun)) }
        $withheldCount = 0; foreach ($w in $withheld.Values) { $withheldCount += [int]$w }
        if ($withheldCount) { $parts.Add("$withheldCount withheld by the allowlist ($(@($withheld.GetEnumerator() | ForEach-Object { "$($_.Value) $($_.Key)" }) -join ', '))") }
        if ($unrecognized) { $parts.Add("$unrecognized with a status outside the closed set") }
        $label = if ($runRecord) { "Run record $($e.Name) (written by the run, not a collector)" } else { "Raw-data key $($e.Name)" }
        $evidence[$ref] = "${label}: Success=$(if ($null -eq $success) { 'unknown' } else { $success }), sections $(if ($parts.Count) { $parts -join ', ' } else { 'none recorded' })"
    }
    $t0 = if ($starts.Count) { ($starts.Values | Sort-Object | Select-Object -First 1) } else { $null }
    foreach ($row in $collectors) {
        if ($starts.ContainsKey($row.ref)) { $row.startOffsetSec = [math]::Round(($starts[$row.ref] - $t0).TotalSeconds, 1) }
    }

    # Coverage: family -> status, the note (free text) never.
    $coverage = [System.Collections.Generic.List[object]]::new()
    foreach ($e in (Get-TPAIEntries -Item (Get-TPAIFieldValue -Item $Results -Key 'Coverage') | Sort-Object Name)) {
        $status = if ($e.Value -is [string]) { ([string]$e.Value).Split('|')[0] } else { [string](Get-TPAIFieldValue -Item $e.Value -Key 'Status') }
        if ((Test-TPAIToken -Value $e.Name -Pattern '\A[A-Za-z][A-Za-z0-9_-]{0,59}\z') -and $status -cin $script:TPAICoverageStates) {
            $coverage.Add([ordered]@{ family = $e.Name; status = $status })
        } else { $dropped++ }
    }

    # Exceptions: source (a pattern-checked label) and a derived class, never the message.
    $exceptions = [System.Collections.Generic.List[object]]::new()
    $i = 0
    $exceptionList = Get-TPAIFieldValue -Item $Results -Key 'Exceptions'
    foreach ($x in @($exceptionList)) {
        if ($null -eq $x) { continue }
        $i++
        $src = [string](Get-TPAIFieldValue -Item $x -Key 'Source')
        if (-not (Test-TPAIToken -Value $src -Pattern '\A[A-Za-z][A-Za-z0-9_-]{0,79}\z')) { $src = 'unlabeled'; $dropped++ }
        $class = Get-TPAIErrorClass -Message ([string](Get-TPAIFieldValue -Item $x -Key 'Message'))
        $at = ConvertTo-TPAIUtc (Get-TPAIFieldValue -Item $x -Key 'Timestamp')
        $ref = "X$i"
        $exceptions.Add([ordered]@{ ref = $ref; source = $src; errorClass = $class; offsetSec = $(if ($at -and $t0) { [math]::Round(($at - $t0).TotalSeconds, 1) } else { $null }) })
        $evidence[$ref] = "Exception $i from $src, class $class (message kept local)"
    }

    # Deterministic defect signals. Computed here, not by the model, so every
    # developer comment rests on a check that can be rerun.
    $signals = [System.Collections.Generic.List[object]]::new()
    $addSignal = {
        param([string] $Kind, [string[]] $ControlIds, [string[]] $Refs, [string] $What)
        $ref = "S$($signals.Count + 1)"
        $signals.Add([ordered]@{ ref = $ref; kind = $Kind; controlIds = @($ControlIds | Sort-Object -Unique); refs = @($Refs | Sort-Object -Unique) })
        $evidence[$ref] = $What
    }
    foreach ($row in $collectors) {
        if ($row.runRecord) {
            # Not a collector, so never 'collector_failed'. An unread consent
            # record is its own signal: the permissions are unknown, not denied.
            if ($row.key -ceq 'Graph-Consent' -and $row.success -eq $false) {
                & $addSignal 'consent_scopes_unread' @() @($row.ref) "Run record Graph-Consent has Success=false: the token's granted-scope list was empty, so which Graph permissions were granted is unknown. It is not a failed collector and registers no exception."
            }
        } elseif ($row.success -eq $false) { & $addSignal 'collector_failed' @() @($row.ref) "Collector $($row.key) reported Success=false" }
        $bad = @($row.sections.GetEnumerator() | Where-Object { $_.Value -in 'Failed', 'Truncated', 'NotRun' })
        if ($bad.Count) { & $addSignal 'section_incomplete' @() @($row.ref) "Collector $($row.key): $(($bad | ForEach-Object { Format-TPAISectionState -Name $_.Key -State $_.Value -NotRun $row.notRunReasons }) -join ', ')" }
    }
    # A verdict on a control whose evidence collector failed or is absent.
    $verdictWithoutEvidence = @{}
    $unreadDependency = @{}
    foreach ($cid in ($worst.Keys | Sort-Object)) {
        $dep = [string](Get-TPAIFieldValue -Item $catalog[$cid] -Key 'CollectorDependency')
        if (-not $dep) { continue }
        $row = $collectorByKey[$dep]
        $depOk = ($null -ne $row -and $row.success -eq $true)
        if (-not $depOk -and $worst[$cid] -in 'Satisfied', 'Partial', 'Gap') {
            if (-not $verdictWithoutEvidence.ContainsKey($dep)) { $verdictWithoutEvidence[$dep] = [System.Collections.Generic.List[string]]::new() }
            $verdictWithoutEvidence[$dep].Add($cid)
        }
        if (-not $depOk -and $worst[$cid] -eq 'NotApplicable') {
            if (-not $unreadDependency.ContainsKey($dep)) { $unreadDependency[$dep] = [System.Collections.Generic.List[string]]::new() }
            $unreadDependency[$dep].Add($cid)
        }
    }
    foreach ($dep in ($verdictWithoutEvidence.Keys | Sort-Object)) {
        $r = if ($collectorByKey[$dep]) { @($collectorByKey[$dep].ref) } else { @() }
        & $addSignal 'verdict_without_evidence' @($verdictWithoutEvidence[$dep]) $r "Scored verdict(s) on $(@($verdictWithoutEvidence[$dep]).Count) control(s) whose dependency $dep $(if ($r) { 'did not succeed' } else { 'is absent from the raw data' })"
    }
    foreach ($dep in ($unreadDependency.Keys | Sort-Object)) {
        $r = if ($collectorByKey[$dep]) { @($collectorByKey[$dep].ref) } else { @() }
        & $addSignal 'not_assessed_dependency' @($unreadDependency[$dep]) $r "$(@($unreadDependency[$dep]).Count) control(s) not assessed because dependency $dep $(if ($r) { 'did not succeed' } else { 'is absent' })"
    }
    if ($blankCurrent.Count) { & $addSignal 'blank_current_value' @($blankCurrent) @() "$(@($blankCurrent | Sort-Object -Unique).Count) scored control(s) have no CurrentValue (the evidence a reader checks)" }
    $byClass = @($exceptions | Group-Object { "$($_.source)|$($_.errorClass)" } | Where-Object Count -ge 3)
    foreach ($g in $byClass) {
        $first = $g.Group[0]
        & $addSignal 'repeated_exception' @() @($g.Group | ForEach-Object { $_.ref }) "$($g.Count) exceptions from $($first.source) of class $($first.errorClass)"
    }

    $payload = [ordered]@{ schema = $script:TPAIPayloadSchema; tier = $Tier; toolVersion = $toolVersion }
    $citable = [System.Collections.Generic.HashSet[string]]::new()
    if ($Tier -eq 'D') {
        $payload.collectors = @($collectors)
        $payload.coverage = @($coverage)
        $payload.exceptions = @($exceptions)
        $payload.signals = @($signals)
        $payload.notes = @(
            'Coverage status Skipped means the operator left that workload out of this run with a -Skip flag. It is not a failure, a license decision or a tier decision.'
            'A raw-data key named in a signal but absent from collectors[] was not collected in this run. The data does not record why.'
            'notRunReasons is the reason the collector recorded for each NotRun section: PrerequisiteFailed (the read it depends on did not succeed), NoInput (there was nothing to read), CapReached (a per-run cap stopped it), NotRecorded (the collector recorded no reason, so none is known).'
            'sectionsWithheld counts, by status, sections whose names the allowlist did not send. They exist; only their names are withheld.'
            'A collectors[] row with runRecord true is a record the run writes itself (the Graph consent read at sign-in, the configured monitoring addresses), not a collector. Its Success=false is not a failed read.'
        )
        $payload.performance = [ordered]@{
            measured = [ordered]@{
                collectorStartOffsetsSec = 'startOffsetSec on each collector: seconds from the first collector start to this one (CollectedAt). Starts only; a gap between starts is not a duration.'
                rawDataBytes = 'rawDataBytes on each collector: size of its saved data, a proxy for volume read.'
                exceptionTimes = 'offsetSec on each exception.'
                spanSec = $(if ($starts.Count -gt 1) { [math]::Round((($starts.Values | Sort-Object | Select-Object -Last 1) - $t0).TotalSeconds, 1) } else { $null })
            }
            notCollected = @(Get-TPAIMetricsNotCollected)
        }
        foreach ($s in $signals) { foreach ($c in $s.controlIds) { [void]$citable.Add($c) } }
    } else {
        $rows = [System.Collections.Generic.List[object]]::new()
        $satisfied = [System.Collections.Generic.List[string]]::new()
        $fwKeys = if ($Context -and $Context.Contains('priorityFramework')) { @([string]$Context['priorityFramework']) } else { @('CIS', 'NIST', 'HIPAA', 'SCuBA', 'CMMC') }
        # One entry per scored control, as the report's score counts them: a
        # linked group is one row under the ID that carries its worst state.
        $scored = @(Get-TPScoringFindings -Findings @($kept) | Sort-Object { [string]$_['ControlId'] })
        foreach ($s in $scored) {
            $cid = [string]$s['ControlId']
            $state = [string]$s['State']
            $members = if ($s.Contains('LinkedControls')) { @($s['LinkedControls'] | Sort-Object) } else { @($cid) }
            foreach ($m in $members) { [void]$citable.Add($m) }
            if ($state -eq 'Satisfied') { $satisfied.Add($cid); continue }
            $c = $catalog[$cid]
            $refs = Get-TPAIFieldValue -Item $c -Key 'References'
            $fw = [ordered]@{}
            foreach ($k in $fwKeys) {
                $v = [string](Get-TPAIFieldValue -Item $refs -Key $k)
                if ($v -and $v -cmatch '\A[\w .,()§:/-]{1,120}\z') { $fw[$k] = $v }
            }
            $sev = [string](Get-TPAIFieldValue -Item $c -Key 'Severity')
            $dep = [string](Get-TPAIFieldValue -Item $c -Key 'CollectorDependency')
            $row = [ordered]@{
                id = $cid
                state = $state
                severity = $(if ($sev -cin $script:TPAISeverities) { $sev } else { '' })
                workload = [string](Get-TPAIFieldValue -Item $c -Key 'Workload')
                category = [string](Get-TPAIFieldValue -Item $c -Key 'Category')
                title = [string](Get-TPAIFieldValue -Item $c -Key 'Title')
                licenseRequirement = [string](Get-TPAIFieldValue -Item $c -Key 'LicenseRequirement')
                evidenceCollected = $(if ($dep -and $collectorByKey[$dep]) { $collectorByKey[$dep].success } else { $null })
                frameworks = $fw
            }
            $others = @($members | Where-Object { $_ -ne $cid })
            if ($others.Count) { $row.linkedControls = $others }
            $rows.Add($row)
            $evidence[$cid] = "$cid $([string](Get-TPAIFieldValue -Item $c -Key 'Title')): $state$(if ($others.Count) { " (scored once with $($others -join ', '), which read the same setting)" })"
        }
        $counts = [ordered]@{}
        foreach ($st in $script:TPAIStates) { $counts[$st] = @($scored | Where-Object { [string]$_['State'] -ceq $st }).Count }
        if ($Context -and $Context.Count) { $payload.context = $Context }
        $payload.stateCounts = $counts
        $payload.controls = @($rows)
        $payload.satisfiedControlIds = @($satisfied)
        $payload.coverage = @($coverage)
        $payload.notes = @(
            'Controls come from a read-only Microsoft 365 configuration assessment. NotApplicable means not assessed or not applicable, never passed.'
            'Framework citations are mappings from the tool catalog. Microsoft 365 configuration alone never establishes organizational compliance with HIPAA, CIS, NIST or any framework.'
            'stateCounts, controls[] and satisfiedControlIds count each scored control once, as the report''s score does. Controls that read the same tenant setting are one entry, and linkedControls names the others; each is still a separate control in the report.'
            'A control with workload DEV is an endpoint check run on the devices themselves (Config/device-controls.json). This extract carries no license requirement, collector or framework citation for it.'
        )
    }
    return [ordered]@{
        Payload    = $payload
        Evidence   = $evidence
        ControlIds = $citable
        Catalog    = $catalog
        Dropped    = $dropped
    }
}
