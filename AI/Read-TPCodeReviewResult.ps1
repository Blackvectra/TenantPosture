#Requires -Version 7.0
#
# Read-TPCodeReviewResult.ps1
#
# Purpose: Reads the results of a code-review batch (tools/Invoke-TPCodeReview.ps1)
#   and writes what a person reads. Results arrive as JSONL in any order and are
#   keyed by custom_id. Every model answer is untrusted text: it is parsed with
#   System.Text.Json (no date or type guessing), checked against the schema the
#   request sent (enums compared without regard to case), and only then kept; it
#   is never executed and never used to choose a path. A request that errored,
#   expired, was canceled, was refused, hit max_tokens, returned an answer that
#   fails the schema or is missing from the results is "not reviewed", never
#   clean. In the verify stage the verdict is read from the record_verdict tool
#   call; no call, a refusal, a cut answer or a search that did not run is
#   "unresolved", and a paused request gets one continuation round. The cost is
#   computed from the reported usage at list price. The report escapes every
#   model text with ConvertTo-TPMarkdownSafe.
#
# Data consumed: results JSONL text, the run's manifest entries, prices from
#   Config/ai-models.json (Get-TPAIModelRate). Writes nothing itself.
# Graph scopes / cmdlets: none. Sends nothing.

Set-StrictMode -Version Latest

$script:TPCRFindingLabel = 'AI review finding: unverified until a failing test reproduces it.'
$script:TPCRCostLabel = 'list-price estimate; your invoice is the authority'
$script:TPCREffectRank = @{ false_pass = 0; wrongly_not_assessed = 1; wrong_partial = 2; false_gap = 3; crash_or_error = 4; text_only = 5; none = 6 }
$script:TPCRConfidenceRank = @{ high = 0; medium = 1; low = 2 }

function ConvertFrom-TPCodeReviewJsonElement {
    <# A System.Text.Json element as ordered dictionaries, arrays and primitives (strings stay strings; integers are [long]). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Text.Json.JsonElement] $Element)
    switch ($Element.ValueKind) {
        'Object' {
            $o = [ordered]@{}
            foreach ($p in $Element.EnumerateObject()) {
                # A name or string with an unpaired surrogate (\ud800) is valid JSON but no .NET string: refused with a fixed sentence.
                $name = $null
                try { $name = $p.get_Name() } catch { $name = $null }
                if ($null -eq $name) { throw 'The JSON holds a property name that is not valid text.' }
                $o[$name] = ConvertFrom-TPCodeReviewJsonElement -Element $p.Value
            }
            return $o
        }
        'Array' {
            $list = [System.Collections.Generic.List[object]]::new()
            foreach ($i in $Element.EnumerateArray()) { $list.Add((ConvertFrom-TPCodeReviewJsonElement -Element $i)) }
            return , $list.ToArray()
        }
        'String' { try { return $Element.GetString() } catch { throw 'The JSON holds a string that is not valid text.' } }
        # A number no double holds (1e309) stays its JSON text, so a schema check refuses it instead of the parse throwing.
        'Number' { $l = 0L; if ($Element.TryGetInt64([ref]$l)) { return $l }; $d = 0.0; if ($Element.TryGetDouble([ref]$d)) { return $d }; return $Element.GetRawText() }
        'True' { return $true }
        'False' { return $false }
        default { return $null }
    }
}

function ConvertFrom-TPCodeReviewJson {
    <# Parses JSON text with System.Text.Json; throws on invalid JSON. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Json)
    $doc = [System.Text.Json.JsonDocument]::Parse($Json)
    try { return (ConvertFrom-TPCodeReviewJsonElement -Element $doc.RootElement) } finally { $doc.Dispose() }
}

function Test-TPCodeReviewSchemaValue {
    <#
    .SYNOPSIS
        Checks a parsed value against the subset of JSON Schema the review
        sends (type object/array/string/integer, enum, required,
        additionalProperties false). An enum matches without regard to case
        and is returned in the schema's casing. Returns Ok, Errors and Value
        (rebuilt in schema property order).
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value, [Parameter(Mandatory)] [System.Collections.IDictionary] $Schema, [string] $Path = '$')
    $errors = [System.Collections.Generic.List[string]]::new()
    $out = $null
    switch ([string]$Schema['type']) {
        'object' {
            if ($Value -isnot [System.Collections.IDictionary]) { $errors.Add("${Path}: not an object"); break }
            $props = $Schema['properties']
            foreach ($k in $Value.Keys) { if (-not $props.Contains([string]$k)) { $errors.Add("${Path}: unexpected property '$k'") } }
            foreach ($r in @($Schema['required'])) { if (-not $Value.Contains($r)) { $errors.Add("${Path}: missing '$r'") } }
            $out = [ordered]@{}
            foreach ($k in $props.Keys) {
                if (-not $Value.Contains($k)) { continue }
                $sub = Test-TPCodeReviewSchemaValue -Value $Value[$k] -Schema $props[$k] -Path "$Path.$k"
                foreach ($e in $sub.Errors) { $errors.Add($e) }
                $out[$k] = $sub.Value
            }
        }
        'array' {
            if ($null -eq $Value -or $Value -is [string] -or $Value -is [System.Collections.IDictionary] -or $Value -isnot [System.Collections.IEnumerable]) { $errors.Add("${Path}: not an array"); break }
            $items = [System.Collections.Generic.List[object]]::new()
            $i = 0
            foreach ($v in $Value) {
                $sub = Test-TPCodeReviewSchemaValue -Value $v -Schema $Schema['items'] -Path "$Path[$i]"
                foreach ($e in $sub.Errors) { $errors.Add($e) }
                $items.Add($sub.Value); $i++
            }
            $out = $items.ToArray()
        }
        'string' {
            if ($Value -isnot [string]) { $errors.Add("${Path}: not a string"); break }
            $out = $Value
            if ($Schema.Contains('enum')) {
                $hit = @($Schema['enum'] | Where-Object { [string]::Equals($_, $Value, [System.StringComparison]::OrdinalIgnoreCase) })
                if ($hit.Count -eq 0) { $errors.Add("${Path}: not one of the allowed values") } else { $out = [string]$hit[0] }
            }
        }
        'integer' {
            if ($Value -is [long] -or $Value -is [int]) { $out = [long]$Value }
            elseif ($Value -is [double] -and [math]::Floor($Value) -eq $Value -and [math]::Abs($Value) -lt 9e15) { $out = [long]$Value }
            else { $errors.Add("${Path}: not an integer") }
        }
        default { $errors.Add("${Path}: schema type '$($Schema['type'])' is not supported by the validator") }
    }
    return [ordered]@{ Ok = ($errors.Count -eq 0); Errors = @($errors); Value = $out }
}

function Read-TPCodeReviewJsonl {
    <#
    .SYNOPSIS
        Splits batch results JSONL by custom_id. Returns ById (custom_id ->
        the line's text), Unparseable (count), Duplicates and Unknown
        (custom_ids seen twice, or not in ExpectedIds). A duplicate keeps the
        first line.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text, [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $ExpectedIds)
    $expected = [System.Collections.Generic.HashSet[string]]::new([string[]]$ExpectedIds, [System.StringComparer]::Ordinal)
    $byId = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    $bad = 0
    $dupes = [System.Collections.Generic.List[string]]::new()
    $unknown = [System.Collections.Generic.List[string]]::new()
    foreach ($line in ($Text -split "\r?\n")) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $id = $null
        try {
            $doc = [System.Text.Json.JsonDocument]::Parse($line)
            try {
                $idEl = [System.Text.Json.JsonElement]::new()
                if ($doc.RootElement.ValueKind -eq 'Object' -and $doc.RootElement.TryGetProperty('custom_id', [ref]$idEl) -and $idEl.ValueKind -eq 'String') { $id = $idEl.GetString() }
            } finally { $doc.Dispose() }
        } catch { $id = $null }
        if (-not $id) { $bad++; continue }
        if (-not $expected.Contains($id)) { if ($unknown.Count -lt 100) { $unknown.Add(($id -replace '[^A-Za-z0-9_-]', '?')) }; continue }
        if ($byId.ContainsKey($id)) { $dupes.Add($id); continue }
        $byId[$id] = $line
    }
    return [ordered]@{ ById = $byId; Unparseable = $bad; Duplicates = @($dupes); Unknown = @($unknown) }
}

function Get-TPCodeReviewUsage {
    <#
    .SYNOPSIS
        The usage of a served message: token counts and web searches. An
        absent or non-integer count is 0. A count is clamped to 0..1e12: a
        negative one would lower the cost, and one near the integer limit
        would overflow the sum; no request comes near either bound.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Message)
    $u = [ordered]@{ input_tokens = 0L; cache_creation_input_tokens = 0L; cache_read_input_tokens = 0L; output_tokens = 0L; web_search_requests = 0L }
    if ($Message -isnot [System.Collections.IDictionary] -or $Message['usage'] -isnot [System.Collections.IDictionary]) { return $u }
    $src = $Message['usage']
    $clamp = { param([long] $v) [math]::Min([math]::Max($v, 0L), 1000000000000L) }
    foreach ($k in 'input_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens', 'output_tokens') { if ($src[$k] -is [long]) { $u[$k] = [long](& $clamp $src[$k]) } }
    if ($src['server_tool_use'] -is [System.Collections.IDictionary] -and $src['server_tool_use']['web_search_requests'] -is [long]) { $u.web_search_requests = [long](& $clamp $src['server_tool_use']['web_search_requests']) }
    return $u
}

function Get-TPCodeReviewActualCost {
    <#
    .SYNOPSIS
        A served request's cost from its usage at list price and the Batches
        discount: base input, cache writes at 2x (one-hour cache), cache reads
        at the model's CacheReadMultiplier (0.05x on Claude Opus 5.5 and Claude
        Sonnet 5.5, 0.1x on the others) and output, all x0.5, plus web searches
        at $0.01 each. The served model's price, else the requested model's.
    #>
    [CmdletBinding()]
    [OutputType([double])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Usage,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Prices,
        [Parameter(Mandatory)] [string] $Model,
        [AllowNull()] [AllowEmptyString()] [string] $ServedModel
    )
    $inAll = $Usage.input_tokens + $Usage.cache_creation_input_tokens + $Usage.cache_read_input_tokens
    $use = if ($ServedModel -and $Prices.Contains($ServedModel)) { $ServedModel } else { $Model }
    $rate = Get-TPAIModelRate -Prices $Prices -Model $use -InputTokens $inAll
    if ($null -eq $rate) { throw "No list price for model '$use' in Config/ai-models.json." }
    $tokens = ($Usage.input_tokens + 2.0 * $Usage.cache_creation_input_tokens + $rate.CacheReadMultiplier * $Usage.cache_read_input_tokens) * $rate.InputPerMTok + $Usage.output_tokens * $rate.OutputPerMTok
    return [math]::Round(0.5 * $tokens / 1e6 + $Usage.web_search_requests * $script:TPCRWebSearchUsd, 6)
}

function Get-TPCodeReviewResultMessage {
    <#
    .SYNOPSIS
        One results line, unpacked: ResultType (succeeded|errored|canceled|
        expired|other), Message (parsed), MessageContentJson (the content
        array's exact text, for a continuation), ErrorType and ErrorMessage
        (one line, key-shaped text removed: ConvertTo-TPAIApiErrorMessage).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Line)
    $out = [ordered]@{ ResultType = 'other'; Message = $null; MessageContentJson = $null; ErrorType = $null; ErrorMessage = $null; Unreadable = $false }
    $doc = $null
    try {
        $doc = [System.Text.Json.JsonDocument]::Parse($Line)
        $res = [System.Text.Json.JsonElement]::new()
        if (-not $doc.RootElement.TryGetProperty('result', [ref]$res) -or $res.ValueKind -ne 'Object') { return $out }
        $parsed = ConvertFrom-TPCodeReviewJsonElement -Element $res
        $t = [string]$parsed['type']
        if ($t -cin @('succeeded', 'errored', 'canceled', 'expired')) { $out.ResultType = $t }
        if ($t -ceq 'succeeded') {
            $msgEl = [System.Text.Json.JsonElement]::new()
            if ($res.TryGetProperty('message', [ref]$msgEl) -and $msgEl.ValueKind -eq 'Object') {
                $out.Message = $parsed['message']
                $contentEl = [System.Text.Json.JsonElement]::new()
                if ($msgEl.TryGetProperty('content', [ref]$contentEl) -and $contentEl.ValueKind -eq 'Array') { $out.MessageContentJson = $contentEl.GetRawText() }
            } else { $out.ResultType = 'other' }
        }
        if ($t -ceq 'errored' -and $parsed['error'] -is [System.Collections.IDictionary]) {
            $e = $parsed['error']
            # The documented shape nests the API error: {"type":"error","error":{"type":...,"message":...}}.
            if ($e['error'] -is [System.Collections.IDictionary]) { $e = $e['error'] }
            $et = [string]$e['type']
            $out.ErrorType = if ($et -cin $script:TPAIApiErrorTypes) { $et } elseif ($et) { 'other' } else { $null }
            $out.ErrorMessage = ConvertTo-TPAIApiErrorMessage -Message ([string]$e['message']) -ApiKey ''
        }
    } catch {
        # A line that cannot be read is no result: never a crash of Collect, never a review.
        return [ordered]@{ ResultType = 'other'; Message = $null; MessageContentJson = $null; ErrorType = $null; ErrorMessage = $null; Unreadable = $true }
    } finally { if ($doc) { $doc.Dispose() } }
    return $out
}

function Get-TPCodeReviewMessageText {
    <# The text blocks of a message, joined. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Message)
    if ($Message -isnot [System.Collections.IDictionary]) { return '' }
    return (@(@($Message['content']) | Where-Object { $_ -is [System.Collections.IDictionary] -and $_['type'] -ceq 'text' } | ForEach-Object { [string]$_['text'] }) -join '')
}

function Get-TPCodeReviewReviewOutcome {
    <#
    .SYNOPSIS
        A review result: Status reviewed (a valid answer) or not reviewed
        (errored, expired, canceled, refused, truncated, invalid, missing,
        other) with Reason, the validated Answer, Usage and CostUsd.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $Line,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Entry,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Settings
    )
    $o = [ordered]@{ Status = 'missing'; Reason = 'no result for this request in the batch results'; Answer = $null; Usage = $null; CostUsd = 0.0; ServedModel = $null; StopReason = $null }
    if ([string]::IsNullOrEmpty($Line)) { return $o }
    $r = Get-TPCodeReviewResultMessage -Line $Line
    switch ($r.ResultType) {
        'errored' { $o.Status = 'errored'; $o.Reason = "errored ($($r.ErrorType ?? 'no error type'))$(if ($r.ErrorMessage) { ": $($r.ErrorMessage)" })"; return $o }
        'expired' { $o.Status = 'expired'; $o.Reason = 'the batch expired before this request ran'; return $o }
        'canceled' { $o.Status = 'canceled'; $o.Reason = 'the request was canceled'; return $o }
        'other' { $o.Status = 'other'; $o.Reason = $(if ($r.Unreadable) { 'the result line could not be read' } else { 'the result line has no recognized result' }); return $o }
    }
    $m = $r.Message
    $o.ServedModel = [string]$m['model']
    $o.StopReason = [string]$m['stop_reason']
    $o.Usage = Get-TPCodeReviewUsage -Message $m
    $o.CostUsd = Get-TPCodeReviewActualCost -Usage $o.Usage -Prices $Settings.Prices -Model $Settings.Model -ServedModel $o.ServedModel
    if ($o.StopReason -ceq 'refusal') { $o.Status = 'refused'; $o.Reason = 'the model declined (stop_reason refusal)'; return $o }
    if ($o.StopReason -ceq 'max_tokens') { $o.Status = 'truncated'; $o.Reason = 'the answer was cut at max_tokens'; return $o }
    if ($o.StopReason -cne 'end_turn') { $o.Status = 'other'; $o.Reason = "unexpected stop_reason '$($o.StopReason -replace '[^a-z_]', '?')'"; return $o }
    try { $parsed = ConvertFrom-TPCodeReviewJson -Json (Get-TPCodeReviewMessageText -Message $m) }
    catch { $o.Status = 'invalid'; $o.Reason = 'the answer is not JSON'; return $o }
    $check = Test-TPCodeReviewSchemaValue -Value $parsed -Schema (Get-TPCodeReviewSchema)
    if (-not $check.Ok) { $o.Status = 'invalid'; $o.Reason = "the answer fails the schema: $(@($check.Errors | Select-Object -First 3) -join '; ')"; return $o }
    if (-not [string]::Equals($check.Value.function_name, $Entry.Function, [System.StringComparison]::OrdinalIgnoreCase)) {
        $o.Status = 'invalid'; $o.Reason = 'the answer names another function than the one sent'; return $o
    }
    $o.Status = 'reviewed'; $o.Reason = $null; $o.Answer = $check.Value
    return $o
}

function Test-TPCodeReviewLearnUrl {
    <# True for an absolute https URL on the Microsoft Learn host. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [AllowEmptyString()] [string] $Url)
    $u = $null
    if (-not [uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$u)) { return $false }
    return ($u.Scheme -ceq 'https' -and [string]::Equals($u.Host, $script:TPCRLearnHost, [System.StringComparison]::OrdinalIgnoreCase) -and -not $u.UserInfo)
}

function Get-TPCodeReviewToolActivity {
    <#
    .SYNOPSIS
        The server-tool activity in message content: Requested (server_tool_use
        ids), Answered (ids a *_tool_result block answers), Errors (error codes
        of a tool result whose content is an error object) and Urls (the URLs
        the results carried).
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Content)
    $req = [System.Collections.Generic.List[string]]::new()
    $ans = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $errs = [System.Collections.Generic.List[string]]::new()
    $urls = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($b in @($Content)) {
        if ($b -isnot [System.Collections.IDictionary]) { continue }
        $t = [string]$b['type']
        if ($t -ceq 'server_tool_use') { $req.Add([string]$b['id']); continue }
        if (-not $t.EndsWith('_tool_result', [System.StringComparison]::Ordinal)) { continue }
        [void]$ans.Add([string]$b['tool_use_id'])
        $c = $b['content']
        if ($c -is [System.Collections.IDictionary]) {
            if ([string]$c['type'] -match '_error\z') { $errs.Add("${t}: $(([string]$c['error_code']) -replace '[^A-Za-z0-9_]', '?')"); continue }
            if ($c['url'] -is [string]) { [void]$urls.Add($c['url']) }
        } elseif ($null -ne $c) {
            foreach ($x in @($c)) { if ($x -is [System.Collections.IDictionary] -and $x['url'] -is [string]) { [void]$urls.Add($x['url']) } }
        }
    }
    return [ordered]@{ Requested = @($req); Answered = $ans; Errors = @($errs); Urls = $urls }
}

function Get-TPCodeReviewVerifyOutcome {
    <#
    .SYNOPSIS
        A verify result: Verdict (confirmed|refuted|unresolved), Reason,
        EvidenceLines, LearnUrls (Microsoft Learn https URLs only, each marked
        Retrieved when a search or fetch result of this request carried it),
        DroppedUrls, ToolErrors, NeedsContinuation (pause_turn in round 1),
        Usage and CostUsd. Anything but one schema-valid record_verdict call
        with every requested search answered is unresolved, with the reason.
    .PARAMETER PriorContent
        The paused round's content, for a continuation result.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $Line,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Settings,
        [ValidateRange(1, 2)] [int] $Round = 1,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $PriorContent = @()
    )
    $o = [ordered]@{ Status = 'missing'; Verdict = 'unresolved'; Reason = 'no result for this request in the batch results'; EvidenceLines = @(); LearnUrls = @(); DroppedUrls = 0
                     CorrectedFailureScenario = ''; ToolErrors = @(); NeedsContinuation = $false; ContinuationContentJson = $null; ResultType = 'missing'
                     StopReason = $null; Usage = $null; CostUsd = 0.0; ServedModel = $null }
    if ([string]::IsNullOrEmpty($Line)) { return $o }
    $r = Get-TPCodeReviewResultMessage -Line $Line
    $o.ResultType = $r.ResultType
    if ($r.ResultType -cne 'succeeded') { $o.Status = $r.ResultType }
    switch ($r.ResultType) {
        'errored' { $o.Reason = "not checked: errored ($($r.ErrorType ?? 'no error type'))$(if ($r.ErrorMessage) { ": $($r.ErrorMessage)" })"; return $o }
        'expired' { $o.Reason = 'not checked: the batch expired before this request ran'; return $o }
        'canceled' { $o.Reason = 'not checked: the request was canceled'; return $o }
        'other' { $o.Reason = $(if ($r.Unreadable) { 'not checked: the result line could not be read' } else { 'not checked: the result line has no recognized result' }); return $o }
    }
    $m = $r.Message
    $o.ServedModel = [string]$m['model']
    $o.StopReason = [string]$m['stop_reason']
    $o.Usage = Get-TPCodeReviewUsage -Message $m
    $o.CostUsd = Get-TPCodeReviewActualCost -Usage $o.Usage -Prices $Settings.Prices -Model $Settings.Model -ServedModel $o.ServedModel
    $content = @($m['content'])
    $activity = Get-TPCodeReviewToolActivity -Content (@($PriorContent) + $content)
    $o.ToolErrors = @($activity.Errors)
    $o.Status = 'no_verdict'
    switch -CaseSensitive ($o.StopReason) {
        'refusal' { $o.Status = 'refused'; $o.Reason = 'the model declined (stop_reason refusal)'; return $o }
        'max_tokens' { $o.Status = 'truncated'; $o.Reason = 'the answer was cut at max_tokens before a verdict was recorded'; return $o }
        'pause_turn' {
            if ($Round -lt 2) { $o.Status = 'pending_continuation'; $o.NeedsContinuation = $true; $o.ContinuationContentJson = $r.MessageContentJson; $o.Reason = 'paused (pause_turn); a continuation request was prepared' }
            else { $o.Reason = 'paused again after the continuation round; no verdict' }
            return $o
        }
    }
    $calls = @($content | Where-Object { $_ -is [System.Collections.IDictionary] -and $_['type'] -ceq 'tool_use' })
    $verdictCalls = @($calls | Where-Object { $_['name'] -ceq 'record_verdict' })
    if ($o.StopReason -cne 'tool_use' -or $verdictCalls.Count -eq 0) { $o.Reason = 'no record_verdict call'; return $o }
    if ($verdictCalls.Count -gt 1 -or $calls.Count -gt 1) { $o.Reason = 'record_verdict was not the only tool call'; return $o }
    $unanswered = @($activity.Requested | Where-Object { -not $activity.Answered.Contains($_) })
    if ($unanswered.Count) { $o.Reason = "a search or fetch it asked for did not run ($($unanswered.Count))"; return $o }
    $check = Test-TPCodeReviewSchemaValue -Value $verdictCalls[0]['input'] -Schema (Get-TPCodeReviewVerdictSchema)
    if (-not $check.Ok) { $o.Reason = "the record_verdict input fails its schema: $(@($check.Errors | Select-Object -First 3) -join '; ')"; return $o }
    $v = $check.Value
    $o.Status = 'checked'
    $o.Verdict = $v.verdict
    $o.Reason = $v.reason
    $o.EvidenceLines = @($v.evidence_lines)
    $o.CorrectedFailureScenario = $v.corrected_failure_scenario
    $kept = [System.Collections.Generic.List[object]]::new()
    foreach ($u in @($v.learn_urls)) {
        if (Test-TPCodeReviewLearnUrl -Url $u) { $kept.Add([ordered]@{ Url = $u; Retrieved = $activity.Urls.Contains($u) }) } else { $o.DroppedUrls++ }
    }
    $o.LearnUrls = @($kept)
    return $o
}

function Group-TPCodeReviewCounts {
    <# How many results of each status (or verdict). #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Items, [Parameter(Mandatory)] [string] $Field, [Parameter(Mandatory)] [string[]] $Names)
    $c = [ordered]@{}
    foreach ($n in $Names) { $c[$n] = 0 }
    foreach ($i in @($Items)) { $k = [string]$i[$Field]; if (-not $c.Contains($k)) { $c[$k] = 0 }; $c[$k]++ }
    return $c
}

function Get-TPCodeReviewRankedFindings {
    <# Every finding of the reviewed items, ranked by verdict effect (false_pass first), then confidence, then function and order. #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Items)
    $all = [System.Collections.Generic.List[object]]::new()
    foreach ($i in @($Items)) {
        $n = 0
        foreach ($f in @($i.findings)) {
            $n++
            $key = '{0}{1}{2}{3:D4}' -f $script:TPCREffectRank[$f.verdict_effect], $script:TPCRConfidenceRank[$f.confidence], $i.function_name, $n
            $all.Add([ordered]@{ Item = $i; Number = $n; Finding = $f; Key = $key })
        }
    }
    $keys = Get-TPCodeReviewSorted -Items @($all | ForEach-Object { $_.Key })
    $byKey = @{}; foreach ($a in $all) { $byKey[$a.Key] = $a }
    return @($keys | ForEach-Object { $byKey[$_] })
}

function Publish-TPCodeReviewReport {
    <#
    .SYNOPSIS
        The Markdown report of a collected run: the label on every finding,
        coverage (sent, reviewed and each not-reviewed reason), the cost, the
        ranked findings and, for verify, each verdict with its Learn URLs.
        Model text is escaped with ConvertTo-TPMarkdownSafe; nothing is
        called clean.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Findings)
    $md = { param($v) ConvertTo-TPMarkdownSafe -Value $v }
    $sb = [System.Text.StringBuilder]::new()
    $stage = $Findings.Stage
    $items = @($Findings.Items)
    [void]$sb.AppendLine("# TenantPosture code review: $(if ($stage -eq 'Verify') { 'verification of findings' } else { 'findings' })").AppendLine()
    [void]$sb.AppendLine("Development-time review of the tool's own source by the Claude API. It changes no verdict, files no issue and edits no code. Every finding carries the label: *$($script:TPCRFindingLabel)*").AppendLine()
    [void]$sb.AppendLine("- Stage: $stage; repository HEAD $($Findings.Head); model $(& $md $Findings.Model), effort $($Findings.Effort)")
    [void]$sb.AppendLine("- Batch: $(@($Findings.BatchIds) -join ', '); collected $($Findings.CollectedAt)")
    [void]$sb.AppendLine("- Prices as of $($Findings.PricesAsOf) (Config/ai-models.json)").AppendLine()

    [void]$sb.AppendLine('## Coverage').AppendLine()
    [void]$sb.AppendLine('| Result | Requests |').AppendLine('|---|---:|')
    [void]$sb.AppendLine("| Sent | $($Findings.Coverage.Sent) |")
    foreach ($k in $Findings.Coverage.ByStatus.Keys) { [void]$sb.AppendLine("| $k | $($Findings.Coverage.ByStatus[$k]) |") }
    [void]$sb.AppendLine("| Source cut to fit (truncated input) | $($Findings.Coverage.InputTruncated) |").AppendLine()
    if ($Findings.Coverage.UnparseableLines -or @($Findings.Coverage.UnknownIds).Count -or @($Findings.Coverage.DuplicateIds).Count) {
        [void]$sb.AppendLine("Results file anomalies: $($Findings.Coverage.UnparseableLines) unreadable line(s), $(@($Findings.Coverage.UnknownIds).Count) unknown custom_id(s), $(@($Findings.Coverage.DuplicateIds).Count) duplicate(s).").AppendLine()
    }
    $ok = if ($stage -eq 'Verify') { 'checked' } else { 'reviewed' }
    $notDone = @($items | Where-Object { $_.status -cne $ok })
    if ($notDone.Count) {
        [void]$sb.AppendLine("### Not $ok ($($notDone.Count))").AppendLine()
        [void]$sb.AppendLine("These have no result. That is not a clean result: they were not $ok.").AppendLine()
        foreach ($i in $notDone) { [void]$sb.AppendLine("- ``$($i.function_name)`` ($($i.custom_id)): $($i.status). $(& $md $i.reason)") }
        [void]$sb.AppendLine()
    }
    $cut = @($items | Where-Object { @($_.input_truncated).Count })
    if ($cut.Count) {
        [void]$sb.AppendLine("### Source cut to fit ($($cut.Count))").AppendLine()
        [void]$sb.AppendLine('Part of the quoted source of these requests was left out to fit the size caps, so a defect in that part could not be seen.').AppendLine()
        foreach ($i in $cut) { [void]$sb.AppendLine("- ``$($i.function_name)`` ($($i.custom_id)): $((@($i.input_truncated) | ForEach-Object { & $md $_ }) -join '; ')") }
        [void]$sb.AppendLine()
    }

    [void]$sb.AppendLine('## Cost').AppendLine()
    [void]$sb.AppendLine("Actual, from the reported usage: USD $('{0:N4}' -f $Findings.Cost.ActualUsd) ($($script:TPCRCostLabel)). Planned worst case: USD $('{0:N4}' -f $Findings.Cost.PlannedWorstCaseUsd); planned expected: USD $('{0:N4}' -f $Findings.Cost.PlannedExpectedUsd).")
    [void]$sb.AppendLine("Tokens: $($Findings.Cost.Usage.input_tokens) input, $($Findings.Cost.Usage.cache_creation_input_tokens) cache write, $($Findings.Cost.Usage.cache_read_input_tokens) cache read, $($Findings.Cost.Usage.output_tokens) output; $($Findings.Cost.Usage.web_search_requests) web searches.").AppendLine()

    if ($stage -eq 'Verify') {
        [void]$sb.AppendLine('## Verdicts').AppendLine()
        [void]$sb.AppendLine("A verdict is the model's check of a review finding, not proof. A confirmed finding stays unverified until a failing test reproduces it, and a refuted one may still be real.").AppendLine()
        foreach ($i in @($items | Sort-Object { @{ confirmed = 0; unresolved = 1; refuted = 2 }[$_.verdict] }, { $_.custom_id })) {
            [void]$sb.AppendLine("### $($i.custom_id): $($i.verdict)").AppendLine()
            [void]$sb.AppendLine("*$($script:TPCRFindingLabel)*").AppendLine()
            [void]$sb.AppendLine("- Function: ``$($i.function_name)``; review finding $($i.finding_number) of $($i.review_custom_id)")
            # The finding is read back from a findings.json on disk, so every field of it is escaped.
            [void]$sb.AppendLine("- Finding: $(& $md $i.finding.title) ($(& $md $i.finding.defect_class), $(& $md $i.finding.verdict_effect), $(& $md $i.finding.confidence) confidence)")
            [void]$sb.AppendLine("- Verdict reason: $(& $md $i.reason)")
            if ($i.corrected_failure_scenario) { [void]$sb.AppendLine("- Corrected failure scenario: $(& $md $i.corrected_failure_scenario)") }
            if (@($i.evidence_lines).Count) { [void]$sb.AppendLine("- Evidence lines: $((@($i.evidence_lines) | ForEach-Object { & $md $_ }) -join '; ')") }
            foreach ($u in @($i.learn_urls)) { [void]$sb.AppendLine("- Microsoft Learn: $(& $md $u.Url)$(if (-not $u.Retrieved) { ' (cited, not among the pages this request retrieved)' })") }
            if ($i.dropped_urls) { [void]$sb.AppendLine("- $($i.dropped_urls) cited URL(s) dropped: not an https address on $($script:TPCRLearnHost)") }
            if (@($i.tool_errors).Count) { [void]$sb.AppendLine("- Tool errors: $((@($i.tool_errors) | ForEach-Object { & $md $_ }) -join '; ')") }
            [void]$sb.AppendLine()
        }
        return $sb.ToString()
    }

    $ranked = @(Get-TPCodeReviewRankedFindings -Items @($items | Where-Object { $_.status -ceq 'reviewed' }))
    [void]$sb.AppendLine("## Findings ($($ranked.Count))").AppendLine()
    [void]$sb.AppendLine('Ranked by effect on a verdict (false_pass first), then confidence.').AppendLine()
    $k = 0
    foreach ($r in $ranked) {
        $k++; $f = $r.Finding; $i = $r.Item
        [void]$sb.AppendLine("### $k. $(& $md $f.title)").AppendLine()
        [void]$sb.AppendLine("*$($script:TPCRFindingLabel)*").AppendLine()
        [void]$sb.AppendLine("- Function: ``$($i.function_name)`` ($(@($i.control_ids) -join ', ')); finding $($r.Number) of $($i.custom_id)")
        [void]$sb.AppendLine("- Effect: $($f.verdict_effect); class: $($f.defect_class); confidence: $($f.confidence)")
        [void]$sb.AppendLine("- Where: $(& $md $f.file) line $($f.line)")
        [void]$sb.AppendLine("- Code: $(& $md $f.code_quote)")
        [void]$sb.AppendLine("- Failure scenario: $(& $md $f.failure_scenario)")
        if ($f.depends_on_microsoft_behavior) { [void]$sb.AppendLine("- Depends on Microsoft behavior (unchecked): $(& $md $f.depends_on_microsoft_behavior)") }
        [void]$sb.AppendLine("- Suggested test: $(& $md $f.suggested_test)").AppendLine()
    }
    $none = @($items | Where-Object { $_.status -ceq 'reviewed' -and @($_.findings).Count -eq 0 })
    if ($none.Count) {
        [void]$sb.AppendLine("## Reviewed, no findings returned ($($none.Count))").AppendLine()
        [void]$sb.AppendLine('The model returned no finding for these. That is the absence of a reported defect in one review, not evidence that the function is correct.').AppendLine()
        [void]$sb.AppendLine(((@($none | ForEach-Object { "``$($_.function_name)``" })) -join ', ')).AppendLine()
    }
    $na = @($items | Where-Object { $_.status -ceq 'reviewed' -and @($_.not_assessed).Count })
    if ($na.Count) {
        [void]$sb.AppendLine('## What the model could not judge').AppendLine()
        foreach ($i in $na) { foreach ($n in @($i.not_assessed)) { [void]$sb.AppendLine("- ``$($i.function_name)``: $(& $md $n.what): $(& $md $n.why)") } }
        [void]$sb.AppendLine()
    }
    return $sb.ToString()
}

function Get-TPCodeReviewTotals {
    <# The summed usage and cost of a run's items. #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Items)
    $u = [ordered]@{ input_tokens = 0L; cache_creation_input_tokens = 0L; cache_read_input_tokens = 0L; output_tokens = 0L; web_search_requests = 0L }
    $cost = 0.0
    foreach ($i in @($Items)) {
        $cost += [double]$i.cost_usd
        foreach ($k in @($u.Keys)) { foreach ($x in @($i.usage)) { if ($x -is [System.Collections.IDictionary]) { $u[$k] += [long]$x[$k] } } }
    }
    return [ordered]@{ Usage = $u; ActualUsd = [math]::Round($cost, 6) }
}

function New-TPCodeReviewReviewItems {
    <# findings.json items of a review run, in the manifest's request order: status, reason and the validated answer. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Entries,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Results,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Settings
    )
    foreach ($e in $Entries) {
        $line = if ($Results.ById.ContainsKey($e.CustomId)) { $Results.ById[$e.CustomId] } else { $null }
        $o = Get-TPCodeReviewReviewOutcome -Line $line -Entry $e -Settings $Settings
        # Arrays through variables: $(if ...) would unroll a one-element array into an object.
        $paths = [object[]]@(); $found = [object[]]@(); $notAssessed = [object[]]@()
        if ($o.Answer) { $paths = [object[]]@($o.Answer.verdict_paths_examined); $found = [object[]]@($o.Answer.findings); $notAssessed = [object[]]@($o.Answer.not_assessed) }
        [ordered]@{
            custom_id              = $e.CustomId
            function_name          = $e.Function
            control_ids            = @($e.ControlIds)
            status                 = $o.Status
            reason                 = $o.Reason
            input_truncated        = @($e.Truncated)
            stop_reason            = $o.StopReason
            served_model           = $o.ServedModel
            usage                  = $o.Usage
            cost_usd               = $o.CostUsd
            verdict_paths_examined = $paths
            findings               = $found
            not_assessed           = $notAssessed
        }
    }
}

function New-TPCodeReviewVerifyItems {
    <#
    .SYNOPSIS
        findings.json items of a verify run. A paused request whose
        continuation has a result is read from it (round 2, with the paused
        content); one still waiting is pending_continuation. Continuations
        lists the follow-up requests to build: CustomId, NewCustomId and
        ContentJson (the paused content, exactly as returned).
    .PARAMETER Round2
        The round-2 results (ById), or $null before that round ran.
    .PARAMETER ContinuationIds
        Original custom_id -> continuation custom_id, for round 2.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Entries,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Results,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Settings,
        [AllowNull()] [System.Collections.IDictionary] $Round2,
        [System.Collections.IDictionary] $ContinuationIds = @{}
    )
    $items = [System.Collections.Generic.List[object]]::new()
    $continue = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $Entries) {
        $line = if ($Results.ById.ContainsKey($e.CustomId)) { $Results.ById[$e.CustomId] } else { $null }
        $o = Get-TPCodeReviewVerifyOutcome -Line $line -Settings $Settings -Round 1
        $usage = @($o.Usage); $cost = $o.CostUsd; $rounds = 1
        if ($o.NeedsContinuation -and $null -ne $Round2 -and $ContinuationIds.Contains($e.CustomId)) {
            $id2 = $ContinuationIds[$e.CustomId]
            $line2 = if ($Round2.ById.ContainsKey($id2)) { $Round2.ById[$id2] } else { $null }
            $prior = @((ConvertFrom-TPCodeReviewJson -Json $o.ContinuationContentJson))
            $o2 = Get-TPCodeReviewVerifyOutcome -Line $line2 -Settings $Settings -Round 2 -PriorContent $prior
            if ($o2.Status -ceq 'missing') { $o2.Reason = 'the continuation request has no result' }
            $usage += @($o2.Usage); $cost += $o2.CostUsd; $rounds = 2
            $o = $o2
        } elseif ($o.NeedsContinuation) {
            $continue.Add([ordered]@{ CustomId = $e.CustomId; ContentJson = $o.ContinuationContentJson })
        }
        $items.Add([ordered]@{
                custom_id                  = $e.CustomId
                function_name              = $e.Function
                control_ids                = @($e.ControlIds)
                review_custom_id           = $e.ReviewCustomId
                finding_number             = $e.FindingNumber
                finding                    = $e.Finding
                status                     = $o.Status
                verdict                    = $o.Verdict
                reason                     = $o.Reason
                evidence_lines             = @($o.EvidenceLines)
                learn_urls                 = @($o.LearnUrls)
                dropped_urls               = $o.DroppedUrls
                corrected_failure_scenario = $o.CorrectedFailureScenario
                tool_errors                = @($o.ToolErrors)
                rounds                     = $rounds
                input_truncated            = @($e.Truncated)
                context_matches_review     = ($e.PartAMatchesReview -and $e.PartBMatchesReview)
                served_model               = $o.ServedModel
                usage                      = @($usage | Where-Object { $null -ne $_ })
                cost_usd                   = [math]::Round($cost, 6)
            })
    }
    return [ordered]@{ Items = @($items); Continuations = @($continue) }
}
