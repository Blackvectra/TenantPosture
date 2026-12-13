#Requires -Version 7.0
#
# ConvertTo-TPAIPayload.ps1
#
# Purpose: The transmission allowlist (ADR 0002, decision 4). Builds the only
#   data that may leave the workstation for AI commentary, from a saved results
#   file, field by field. Nothing is copied whole: every value is either a
#   number, a boolean, a value from a closed set, a string that passes a strict
#   pattern, or text from the repository's own catalog (Config/controls.json
#   and Config/device-controls.json), never text the tenant wrote. A value that
#   fails its rule is dropped and counted, never sent. That is what removes the
#   prompt-injection channel (policy names, display names, exception text,
#   Detail, CurrentValue).
#
#   Tier D (run diagnostics): collector success and section statuses, coverage
#   statuses, exception sources and a derived error class (never the message),
#   start-time offsets, raw-data sizes, and deterministic defect signals.
#   Tier T (tenant configuration): the worst state of each control the score
#   counts, with severity, workload, title, license requirement and framework
#   citations read from the catalog. Tier I (identities) does not exist here.
#
#   Counting uses the report's own definitions, dot-sourced from Lib/ by the
#   caller (no module import): Get-TPScoringFindings and Get-TPControlWorstFindings
#   (Lib/Get-TPCoverageScore.ps1, with Get-TPControlLinkMap and
#   Get-TPObjectField) and Split-TPCollectorDependency. So the state counts are
#   the report's, and controls that read one setting count once.
#
# Data consumed: a results JSON object (Metadata, Findings, RawData,
#   Exceptions, Coverage), Config/controls.json, Config/device-controls.json
#   and Config/control-links.json (through Get-TPControlLinkMap).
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
$script:TPAISectionNotRunReasons = @('PrerequisiteFailed', 'PrerequisiteNotRun', 'NoInput', 'CapReached', 'SignInMode')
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
        # A missing cmdlet. Collectors now word it through Format-TPMissingCmdletMessage
        # ("<cmdlet> is not available in the <session> session."); the other
        # wordings below are kept for results files written before that.
        # In PowerShell 7's wording ("as a name of a cmdlet"),
        # Windows PowerShell 5.1's ("as the name of a cmdlet") or the collectors'
        # own guard when Get-Command finds nothing ("<cmdlet> is not available in
        # the Exchange Online session.", "... from the Exchange Online session.",
        # "... in this session.", "... in the Security & Compliance session, so
        # <section> was not collected."), and the connection-level record that a
        # session lacks listed cmdlets (Register-TPExoSessionGap: "The Exchange
        # Online session this run opened lacks 3 cmdlet(s) ...", "The reused
        # Security & Compliance session lacks ..."). First, because the cmdlet
        # names inside the message are free text (Get-ThrottlingPolicy).
        '(?i)not recognized as (the |a )?name of a cmdlet|CommandNotFound|is not available (in|from) (the|this)\b[^.\n]{0,40}\bsession|\bsession\b[^.\n]{0,40}\blacks \d+ cmdlet' { return 'cmdlet_missing' }
        '(?i)\b429\b|throttl|TooManyRequests|rate limit'                         { return 'throttled' }
        '(?i)\b401\b|Unauthorized|InvalidAuthenticationToken|token.*expired'      { return 'unauthenticated' }
        '(?i)\b403\b|Forbidden|Authorization_RequestDenied|Insufficient privileges|Access (is )?denied' { return 'forbidden' }
        # A cmdlet that rejects a parameter is usually a module version the tool
        # does not expect (Connect-ExchangeOnline -CommandName on an older
        # ExchangeOnlineManagement). Before not_found: NamedParameterNotFound.
        '(?i)parameter cannot be found that matches parameter name|NamedParameterNotFound|ParameterBindingException|Cannot bind parameter' { return 'parameter_binding' }
        '(?i)\b404\b|NotFound|does not exist|ResourceNotFound'                  { return 'not_found' }
        '(?i)timed? ?out|TaskCanceled|deadline'                                 { return 'timeout' }
        '(?i)null-valued|null reference|PropertyNotFound|cannot be found on this object|cannot index into a null' { return 'response_shape' }
        '(?i)convert|parse|JSON|deserializ|invalid cast'                        { return 'parse' }
        '(?i)\b5\d\d\b|ServiceUnavailable|BadGateway|InternalServerError'       { return 'service_error' }
        '(?i)license|not licensed|subscription'                                 { return 'licensing' }
        default                                                                 { return 'other' }
    }
}

function Format-TPAISectionState {
    <# One section for the evidence index: 'Name=State', with the recorded reason for NotRun and, for PrerequisiteFailed or PrerequisiteNotRun, the key it waited on. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Name, [Parameter(Mandatory)] [string] $State, [System.Collections.IDictionary] $NotRun,
          [System.Collections.IDictionary] $Prerequisite)
    if ($State -ceq 'NotRun' -and $NotRun -and $NotRun.Contains($Name)) {
        if ($Prerequisite -and $Prerequisite.Contains($Name)) { return "$Name=NotRun ($($NotRun[$Name]): $($Prerequisite[$Name]))" }
        return "$Name=NotRun ($($NotRun[$Name]))"
    }
    return "$Name=$State"
}

function Get-TPAIList {
    <#
    .SYNOPSIS
        A field as a flat list without null entries. Get-TPObjectField
        -NoEnumerate returns its value whole, so @(Get-TPObjectField -NoEnumerate ...)
        would iterate once over the whole list; this is the one place that
        unwraps it.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Item, [Parameter(Mandatory)] [string] $Key)
    $v = Get-TPObjectField -NoEnumerate -Item $Item -Key $Key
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

function Read-TPAICatalog {
    <#
    .SYNOPSIS
        The trusted control catalog a payload may name: every control in
        Config/controls.json and every endpoint check in
        Config/device-controls.json (the DEV-* controls the report scores and
        counts beside the tenant controls). Throws on an ID in both files,
        because then which definition is trusted is unknown.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $RepoRoot)
    $out = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($name in 'controls.json', 'device-controls.json') {
        $doc = Get-Content -LiteralPath (Join-Path $RepoRoot 'Config' $name) -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        foreach ($c in (Get-TPAIList -Item $doc -Key 'controls')) {
            $cid = [string](Get-TPObjectField -NoEnumerate -Item $c -Key 'ControlId')
            if (-not $seen.Add($cid)) { throw "Control $cid is defined in more than one catalog file." }
            $out.Add($c)
        }
    }
    return @($out)
}

function Get-TPAICatalogCitation {
    <#
    .SYNOPSIS
        One framework citation of a catalog entry, or '' when it has none or
        the text fails the plain-text rule. An endpoint check
        (Config/device-controls.json) has no References; its NIST citations
        are its Nist list.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Control, [Parameter(Mandatory)] [string] $Key)
    $refs = Get-TPObjectField -NoEnumerate -Item $Control -Key 'References'
    $v = [string](Get-TPObjectField -NoEnumerate -Item $refs -Key $Key)
    if (-not $v -and $null -eq $refs -and $Key -ceq 'NIST') { $v = @(Get-TPAIList -Item $Control -Key 'Nist' | ForEach-Object { [string]$_ }) -join ', ' }
    if ($v -and $v -cmatch '\A[\w .,()§:/-]{1,120}\z') { return $v }
    return ''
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
        The trusted catalog: Read-TPAICatalog (Config/controls.json and
        Config/device-controls.json).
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
    $dropped = 0
    $evidence = [ordered]@{}
    $catalog = @{}
    foreach ($c in $Controls) {
        $cid = [string](Get-TPObjectField -NoEnumerate -Item $c -Key 'ControlId')
        if (Test-TPAIToken -Value $cid -Pattern '\A[A-Z]{2,6}-\d{1,3}(\.\d{1,3}){1,3}\z') { $catalog[$cid] = $c }
    }

    $meta = Get-TPObjectField -NoEnumerate -Item $Results -Key 'Metadata'
    $toolVersion = [string](Get-TPObjectField -NoEnumerate -Item $meta -Key 'ToolVersion')
    if (-not (Test-TPAIToken -Value $toolVersion -Pattern '\A\d{1,3}(\.\d{1,4}){1,3}\z')) { if ($toolVersion) { $dropped++ }; $toolVersion = '' }

    # Only findings for IDs the catalog knows, with a state in the closed set,
    # are counted; any other is dropped and counted as dropped.
    $valid = [System.Collections.Generic.List[object]]::new()
    $blankCurrent = [System.Collections.Generic.List[string]]::new()
    # Assign first: the helper returns its value wrapped (`, $v`), and only an
    # assignment unwraps it; @() around the call would iterate once over the list.
    $findingList = Get-TPObjectField -NoEnumerate -Item $Results -Key 'Findings'
    foreach ($f in @($findingList)) {
        if ($null -eq $f) { continue }
        $cid = [string](Get-TPObjectField -NoEnumerate -Item $f -Key 'ControlId')
        $state = [string](Get-TPObjectField -NoEnumerate -Item $f -Key 'State')
        if (-not $catalog.ContainsKey($cid) -or $state -cnotin $script:TPAIStates) { $dropped++; continue }
        $valid.Add($f)
        $cv = Get-TPObjectField -NoEnumerate -Item $f -Key 'CurrentValue'
        if ($state -in 'Satisfied', 'Partial', 'Gap' -and [string]::IsNullOrWhiteSpace([string]$cv)) { $blankCurrent.Add($cid) }
    }
    # Worst states by the report's own definitions (Lib/Get-TPCoverageScore.ps1),
    # never a copy of them. $worst is each control's own worst state, which the
    # dependency signals judge per control. $scored is what the score counts:
    # one entry per group of controls that read the same setting
    # (Config/control-links.json), under the ID Get-TPScoringFindings reports
    # it with, the other members in Linked.
    $worst = @{}
    $perControl = Get-TPControlWorstFindings -Findings @($valid)
    foreach ($k in @($perControl.Keys)) { $worst[[string]$k] = [string](Get-TPObjectField -NoEnumerate -Item $perControl[$k] -Key 'State') }
    $scored = [ordered]@{}
    foreach ($s in @(Get-TPScoringFindings -Findings @($valid))) {
        $sid = [string](Get-TPObjectField -NoEnumerate -Item $s -Key 'ControlId')
        $linked = @(Get-TPAIList -Item $s -Key 'LinkedControls' | ForEach-Object { [string]$_ } | Where-Object { $_ -cne $sid -and $catalog.ContainsKey($_) })
        $scored[$sid] = [ordered]@{ State = [string](Get-TPObjectField -NoEnumerate -Item $s -Key 'State'); Linked = $linked }
    }
    # The collector status of a dependency list: $false when any key did not
    # succeed, $true when every key succeeded, $null when unknown (no keys, or
    # a key absent from the raw data and none failed).
    $dependencyStatus = {
        param([string] $Dependency)
        $keys = @(Split-TPCollectorDependency $Dependency)
        if ($keys.Count -eq 0) { return $null }
        $known = $true
        foreach ($k in $keys) {
            $r = $collectorByKey[$k]
            if ($null -eq $r) { $known = $false; continue }
            if ($r.success -eq $false) { return $false }
            if ($r.success -ne $true) { $known = $false }
        }
        if ($known) { return $true }
        return $null
    }

    # Collectors: raw-data keys with their success and section statuses.
    $raw = Get-TPObjectField -NoEnumerate -Item $Results -Key 'RawData'
    $collectors = [System.Collections.Generic.List[object]]::new()
    $collectorByKey = @{}
    $starts = @{}
    $n = 0
    # The raw-data keys a NotRun section may name as the read it waited on
    # (Data.SectionPrerequisite): a key the catalog depends on or one this
    # file holds, each matched as a row key is. Any other value is dropped.
    $prereqKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($c in $catalog.Values) {
        foreach ($k in @(Split-TPCollectorDependency ([string](Get-TPObjectField -NoEnumerate -Item $c -Key 'CollectorDependency')))) {
            if (Test-TPAIToken -Value $k -Pattern '\A[A-Za-z][A-Za-z0-9_-]{0,59}\z') { [void]$prereqKeys.Add([string]$k) }
        }
    }
    foreach ($e in (Get-TPAIEntries -Item $raw)) {
        if (Test-TPAIToken -Value $e.Name -Pattern '\A[A-Za-z][A-Za-z0-9_-]{0,59}\z') { [void]$prereqKeys.Add([string]$e.Name) }
    }
    foreach ($e in (Get-TPAIEntries -Item $raw | Sort-Object Name)) {
        if (-not (Test-TPAIToken -Value $e.Name -Pattern '\A[A-Za-z][A-Za-z0-9_-]{0,59}\z')) { $dropped++; continue }
        $n++
        $ref = "C$n"
        $successRaw = Get-TPObjectField -NoEnumerate -Item $e.Value -Key 'Success'
        $success = if ($successRaw -is [bool]) { $successRaw } elseif ("$successRaw" -eq 'True') { $true } elseif ("$successRaw" -eq 'False') { $false } else { $null }
        $sections = [ordered]@{}
        $withheld = [ordered]@{}
        $notRun = [ordered]@{}
        $notRunPre = [ordered]@{}
        $unrecognized = 0
        $data = Get-TPObjectField -NoEnumerate -Item $e.Value -Key 'Data'
        $reasons = Get-TPObjectField -NoEnumerate -Item $data -Key 'SectionNotRunReason'
        $prereqs = Get-TPObjectField -NoEnumerate -Item $data -Key 'SectionPrerequisite'
        foreach ($s in (Get-TPAIEntries -Item (Get-TPObjectField -NoEnumerate -Item $data -Key 'SectionStatus') | Sort-Object Name)) {
            $st = [string]$s.Value
            if ($st -cnotin $script:TPAISectionStates) { $unrecognized++; $dropped++; continue }
            if (Test-TPAIToken -Value $s.Name -Pattern '\A[A-Za-z][A-Za-z0-9]{0,59}\z') {
                $sections[$s.Name] = $st
                if ($st -ceq 'NotRun') {
                    $why = [string](Get-TPObjectField -NoEnumerate -Item $reasons -Key $s.Name)
                    $notRun[$s.Name] = if ($why -cin $script:TPAISectionNotRunReasons) { $why } else { 'NotRecorded' }
                    if ($notRun[$s.Name] -cin @('PrerequisiteFailed', 'PrerequisiteNotRun')) {
                        $pre = [string](Get-TPObjectField -NoEnumerate -Item $prereqs -Key $s.Name)
                        if ($pre -and -not $prereqKeys.Contains($pre)) { $dropped++ }
                        $notRunPre[$s.Name] = if ($pre -and $prereqKeys.Contains($pre)) { $pre } else { 'NotRecorded' }
                    }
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
        $at = ConvertTo-TPAIUtc (Get-TPObjectField -NoEnumerate -Item $e.Value -Key 'CollectedAt')
        if ($at) { $starts[$ref] = $at }
        $bytes = 0
        try { $bytes = [System.Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $data -Depth 12 -Compress)) } catch { $bytes = -1 }
        $runRecord = $e.Name -cin $script:TPAIRunRecordKeys
        $row = [ordered]@{ ref = $ref; key = $e.Name; runRecord = $runRecord; success = $success; sections = $sections; notRunReasons = $notRun; notRunPrerequisites = $notRunPre; sectionsWithheld = $withheld; rawDataBytes = $bytes; startOffsetSec = $null }
        $collectors.Add($row)
        $collectorByKey[$e.Name] = $row
        $parts = [System.Collections.Generic.List[string]]::new()
        foreach ($p in $sections.GetEnumerator()) { $parts.Add((Format-TPAISectionState -Name $p.Key -State $p.Value -NotRun $notRun -Prerequisite $notRunPre)) }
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
    foreach ($e in (Get-TPAIEntries -Item (Get-TPObjectField -NoEnumerate -Item $Results -Key 'Coverage') | Sort-Object Name)) {
        $status = if ($e.Value -is [string]) { ([string]$e.Value).Split('|')[0] } else { [string](Get-TPObjectField -NoEnumerate -Item $e.Value -Key 'Status') }
        if ((Test-TPAIToken -Value $e.Name -Pattern '\A[A-Za-z][A-Za-z0-9_-]{0,59}\z') -and $status -cin $script:TPAICoverageStates) {
            $coverage.Add([ordered]@{ family = $e.Name; status = $status })
        } else { $dropped++ }
    }

    # Exceptions: source (a pattern-checked label) and a derived class, never the message.
    $exceptions = [System.Collections.Generic.List[object]]::new()
    $i = 0
    $exceptionList = Get-TPObjectField -NoEnumerate -Item $Results -Key 'Exceptions'
    foreach ($x in @($exceptionList)) {
        if ($null -eq $x) { continue }
        $i++
        $src = [string](Get-TPObjectField -NoEnumerate -Item $x -Key 'Source')
        if (-not (Test-TPAIToken -Value $src -Pattern '\A[A-Za-z][A-Za-z0-9_-]{0,79}\z')) { $src = 'unlabeled'; $dropped++ }
        $class = Get-TPAIErrorClass -Message ([string](Get-TPObjectField -NoEnumerate -Item $x -Key 'Message'))
        $at = ConvertTo-TPAIUtc (Get-TPObjectField -NoEnumerate -Item $x -Key 'Timestamp')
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
        if ($bad.Count) { & $addSignal 'section_incomplete' @() @($row.ref) "Collector $($row.key): $(($bad | ForEach-Object { Format-TPAISectionState -Name $_.Key -State $_.Value -NotRun $row.notRunReasons -Prerequisite $row.notRunPrerequisites }) -join ', ')" }
    }
    # A verdict on a control whose evidence collector failed or is absent. A
    # control can depend on several collectors; each key is judged on its own
    # (Split-TPCollectorDependency), and the signal names only the keys that
    # did not succeed.
    # A finding reached through Security Defaults did not read the Conditional
    # Access policies, so a failed AAD-CAPolicies read is not its evidence gap.
    # The same rule as the Assessment Scope section (Get-TPAssessmentScope),
    # through the same helper; the Detail is read here and never sent.
    $sdVerdict = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($k in @($perControl.Keys)) {
        if (Test-TPSecurityDefaultsVerdictDetail -Detail ([string](Get-TPObjectField -NoEnumerate -Item $perControl[$k] -Key 'Detail'))) { [void]$sdVerdict.Add([string]$k) }
    }
    $verdictWithoutEvidence = @{}
    $unreadDependency = @{}
    foreach ($cid in ($worst.Keys | Sort-Object)) {
        foreach ($dep in @(Split-TPCollectorDependency ([string](Get-TPObjectField -NoEnumerate -Item $catalog[$cid] -Key 'CollectorDependency')))) {
            if ($dep -ceq 'AAD-CAPolicies' -and $sdVerdict.Contains($cid)) { continue }
            $row = $collectorByKey[$dep]
            if ($null -ne $row -and $row.success -eq $true) { continue }
            if ($worst[$cid] -in 'Satisfied', 'Partial', 'Gap') {
                if (-not $verdictWithoutEvidence.ContainsKey($dep)) { $verdictWithoutEvidence[$dep] = [System.Collections.Generic.List[string]]::new() }
                $verdictWithoutEvidence[$dep].Add($cid)
            } elseif ($worst[$cid] -eq 'NotApplicable') {
                if (-not $unreadDependency.ContainsKey($dep)) { $unreadDependency[$dep] = [System.Collections.Generic.List[string]]::new() }
                $unreadDependency[$dep].Add($cid)
            }
        }
    }
    # A dependency with no collector row has no reference to cite, so its
    # signal says what the coverage status (already in the payload) records
    # for that family. A -Skip flag registers Skipped under the family it
    # leaves out, which for the skippable workloads is the dependency key
    # itself; the coverage note is free text and is never sent.
    $coverageStatus = @{}
    foreach ($c in $coverage) { $coverageStatus[$c.family] = $c.status }
    $whyAbsent = {
        param([string] $Dep)
        $st = $coverageStatus[$Dep]
        if ($st -ceq 'Skipped') { return "is absent from the raw data: coverage status Skipped, so the operator left $Dep out of this run with a -Skip flag" }
        if ($st) { return "is absent from the raw data (coverage status $st)" }
        return 'is absent from the raw data, and coverage records no status for it'
    }
    foreach ($dep in ($verdictWithoutEvidence.Keys | Sort-Object)) {
        $r = if ($collectorByKey[$dep]) { @($collectorByKey[$dep].ref) } else { @() }
        & $addSignal 'verdict_without_evidence' @($verdictWithoutEvidence[$dep]) $r "Scored verdict(s) on $(@($verdictWithoutEvidence[$dep]).Count) control(s) whose dependency $dep $(if ($r) { 'did not succeed' } else { & $whyAbsent $dep })"
    }
    foreach ($dep in ($unreadDependency.Keys | Sort-Object)) {
        $r = if ($collectorByKey[$dep]) { @($collectorByKey[$dep].ref) } else { @() }
        & $addSignal 'not_assessed_dependency' @($unreadDependency[$dep]) $r "$(@($unreadDependency[$dep]).Count) control(s) not assessed because dependency $dep $(if ($r) { 'did not succeed' } else { & $whyAbsent $dep })"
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
            'notRunReasons is the reason the collector recorded for each NotRun section: PrerequisiteFailed (the read it depends on ran and did not succeed), PrerequisiteNotRun (the read it depends on was not run in this assessment, for example a workload the operator skipped), NoInput (there was nothing to read), CapReached (a per-run cap stopped it), SignInMode (the read needs a sign-in mode this run did not use, for example an app-only read in a run that signed in as a user), NotRecorded (the collector recorded no reason, so none is known).'
            'notRunPrerequisites names, for each PrerequisiteFailed or PrerequisiteNotRun section, the raw-data key of the read it waited on, or NotRecorded. That key''s own collectors[] row says whether it succeeded; a key absent from collectors[] was not collected in this run.'
            'success on a collectors[] row is true when the collector ran to its end and saved its data, whether or not each of its reads succeeded. It is not a verdict on the reads: sections gives the status of each read, so a Failed or Truncated section under success true is a recorded partial read, not a contradiction. success false means the collector itself did not finish.'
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
        $anyLinked = $false
        foreach ($sid in @($scored.Keys | Sort-Object)) {
            $st = [string]$scored[$sid].State
            $linked = @($scored[$sid].Linked)
            [void]$citable.Add($sid)
            foreach ($m in $linked) {
                [void]$citable.Add($m)
                $evidence[$m] = "$m $([string](Get-TPObjectField -NoEnumerate -Item $catalog[$m] -Key 'Title')): reads the same setting as $sid and is counted once with it, as $st"
            }
            if ($st -eq 'Satisfied') { $satisfied.Add($sid); continue }
            $c = $catalog[$sid]
            # Every member's catalog citations, so no framework loses a row
            # (Get-TPScoringFindings unions the members' citations the same way).
            $fw = [ordered]@{}
            foreach ($k in $fwKeys) {
                $vals = @(@($sid) + $linked | ForEach-Object { Get-TPAICatalogCitation -Control $catalog[$_] -Key $k } | Where-Object { $_ } | Select-Object -Unique)
                if ($vals.Count) { $fw[$k] = $vals -join ', ' }
            }
            $sev = [string](Get-TPObjectField -NoEnumerate -Item $c -Key 'Severity')
            $row = [ordered]@{
                id = $sid
                state = $st
                severity = $(if ($sev -cin $script:TPAISeverities) { $sev } else { '' })
                workload = [string](Get-TPObjectField -NoEnumerate -Item $c -Key 'Workload')
                category = [string](Get-TPObjectField -NoEnumerate -Item $c -Key 'Category')
                title = [string](Get-TPObjectField -NoEnumerate -Item $c -Key 'Title')
                licenseRequirement = [string](Get-TPObjectField -NoEnumerate -Item $c -Key 'LicenseRequirement')
                evidenceCollected = (& $dependencyStatus ([string](Get-TPObjectField -NoEnumerate -Item $c -Key 'CollectorDependency')))
                frameworks = $fw
            }
            if ($linked.Count) { $row.linkedControls = $linked; $anyLinked = $true }
            $rows.Add($row)
            $evidence[$sid] = "$sid $([string](Get-TPObjectField -NoEnumerate -Item $c -Key 'Title')): $st"
        }
        $counts = [ordered]@{}
        foreach ($s in $script:TPAIStates) { $counts[$s] = @($scored.Values | Where-Object { $_.State -ceq $s }).Count }
        if ($Context -and $Context.Count) { $payload.context = $Context }
        $payload.stateCounts = $counts
        $payload.controls = @($rows)
        $payload.satisfiedControlIds = @($satisfied)
        $payload.coverage = @($coverage)
        $payload.notes = @(
            'Controls come from a read-only Microsoft 365 configuration assessment. NotApplicable means not assessed or not applicable, never passed.'
            'Framework citations are mappings from the tool catalog. Microsoft 365 configuration alone never establishes organizational compliance with HIPAA, CIS, NIST or any framework.'
            'stateCounts are the report''s own counts: one entry per control, the worst state where a control has several findings.'
            if ($anyLinked) { 'linkedControls names controls that read the same tenant setting as the row. The report assesses each but counts the group once, with the worst state of its members, under the row''s id.' }
            if (@($rows | Where-Object { $_.workload -ceq 'DEV' }).Count) { 'Workload DEV controls are endpoint checks read from devices by the endpoint script, not from the tenant. They are NotApplicable when no endpoint results were supplied with the assessment.' }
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
