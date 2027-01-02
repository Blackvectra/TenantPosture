#Requires -Version 7.6
<#
.SYNOPSIS
    Invoke-TPCodeReview.ps1 — TenantPosture (development tool)
    Purpose: A development-time review of the tool's own source by the Claude
             API, through the Message Batches API. It sends tracked repository
             source only (CLAUDE.md, docs/agent/, Config/controls.json, Lib/,
             Collectors/, Evaluators/, Testing/), never a results file and never
             client data, and asks the model to review each evaluator function
             with its catalog entry, its collector and its tests for defects
             against the control's stated intent, the Honesty Principles and the
             PowerShell pitfalls. It writes structured findings for a person to
             read. It never edits code, files an issue, opens a pull request or
             changes a verdict (ADR 0002 decision 6), and it runs nothing the
             model returns. See docs/TP-AI-CODE-REVIEW.md.

             Plan (the default) builds every request and writes requests.jsonl,
             manifest.json and estimate.json; it reads no configuration and no
             key and sends nothing. Submit sends a planned run as one batch,
             only when its worst-case list-price estimate fits -MaxCostUsd.
             Collect fetches the status and results, writes findings.json and
             report.md, and deletes the batch from the API unless -KeepBatch.
             -Stage Verify plans one request per finding of a collected review
             run (-FromRun) that tries to refute it, with web search and fetch
             limited to Microsoft Learn.

             It runs in its own process: it imports no module (the assessment
             module included) and loads no connect code; it dot-sources only
             the files below.
    Data keys consumed: none (no assessment data). Repository files are read
             through the allowlist of AI/Get-TPCodeReviewSource.ps1 and listed,
             with their git blob ids, in manifest.json.
    Graph scopes / cmdlets: none. Network: https://api.anthropic.com/v1/messages/batches,
             only with -Action Submit or Collect.
    Exit codes: 0 done (or planned), 1 AI off, API key missing or refused,
             or a spend limit, 3 incomplete (a request not reviewed, a batch
             still processing, a submit whose outcome is unknown, a batch not
             created or not read for another reason, a run with no saved
             results), 4 fatal (bad input, an AI
             configuration present but rejected, a refused run folder, over the
             cost cap).

.PARAMETER Stage
    Review (default) or Verify (with -FromRun).
.PARAMETER Action
    Plan (default), Submit or Collect.
.PARAMETER ControlId
    Review the evaluator functions that decide these controls.
.PARAMETER Workload
    Review the evaluator functions with a control in these workloads (AAD,
    DEF, DNS, EXO, INT, PPL, PVW, SPO, TMS).
.PARAMETER EvaluatorFunction
    Review these evaluator functions. The filters combine: a function must
    match every filter given (and any value of each).
.PARAMETER ChangedSince
    A git ref: review only the evaluator functions whose body changed since
    the merge base with it, whose collector file changed, or that call a Lib/
    function whose body changed. The reason is recorded per request.
.PARAMETER MaxRequests
    At most this many requests (the first in request order). 0: no limit.
.PARAMETER Model
    A model listed in Config/ai-models.json. Default: its DefaultModel.
.PARAMETER Effort
    low, medium, high (default), xhigh or max.
.PARAMETER MaxOutputTokens
    max_tokens of each request (default 32000).
.PARAMETER RunDirectory
    The run folder. Plan default: output/code-review/<yyyyMMdd-HHmmss>/. A
    folder inside the repository but outside output/ is refused. Submit and
    Collect need it.
.PARAMETER FromRun
    Verify: the collected review run folder whose findings are checked.
.PARAMETER MaxCostUsd
    Submit: the cap. The batch is refused when its worst-case list-price
    estimate is above it.
.PARAMETER KeepBatch
    Collect: do not delete the batch from the API after saving its results.
.PARAMETER Wait
    Collect: poll until the batch ends, at most -WaitMinutes.
.PARAMETER PollSeconds
    Collect -Wait: seconds between status reads (default 60).
.PARAMETER WaitMinutes
    Collect -Wait: the longest wait (default 60).
.PARAMETER ConfigPath
    The AI configuration (key source, retries, timeout): default
    $env:TP_AI_CONFIG, else <ApplicationData>/TenantPosture/ai.json. Plan does
    not read it.

.EXAMPLE
    ./tools/Invoke-TPCodeReview.ps1 -EvaluatorFunction Test-TPControlAADMFA
    Plans one review request and writes the files; sends nothing.
.EXAMPLE
    ./tools/Invoke-TPCodeReview.ps1 -Action Submit -RunDirectory ./output/code-review/20261210-120000 -MaxCostUsd 2
.EXAMPLE
    ./tools/Invoke-TPCodeReview.ps1 -Action Collect -RunDirectory ./output/code-review/20261210-120000 -Wait
.EXAMPLE
    ./tools/Invoke-TPCodeReview.ps1 -Stage Verify -FromRun ./output/code-review/20261210-120000
#>
[CmdletBinding()]
param(
    [ValidateSet('Review', 'Verify')] [string] $Stage = 'Review',
    [ValidateSet('Plan', 'Submit', 'Collect')] [string] $Action = 'Plan',
    # Validated after splitting, so 'a,b' works from pwsh -File as well.
    [string[]] $ControlId = @(),
    [string[]] $Workload = @(),
    [string[]] $EvaluatorFunction = @(),
    [string] $ChangedSince = '',
    [ValidateRange(0, 100000)] [int] $MaxRequests = 0,
    [string] $Model = '',
    [ValidateSet('low', 'medium', 'high', 'xhigh', 'max')] [string] $Effort = 'high',
    [ValidateRange(1024, 128000)] [int] $MaxOutputTokens = 32000,
    [string] $RunDirectory = '',
    [string] $FromRun = '',
    [double] $MaxCostUsd = 0,
    [switch] $KeepBatch,
    [switch] $Wait,
    [ValidateRange(10, 3600)] [int] $PollSeconds = 60,
    [ValidateRange(1, 1440)] [int] $WaitMinutes = 60,
    [string] $ConfigPath = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:BoundStage = $PSBoundParameters.ContainsKey('Stage')

$repoRoot = Split-Path -Parent $PSScriptRoot
# Only these files are loaded: no module import, no connect code.
. (Join-Path $repoRoot 'Lib' 'ConvertTo-TPMarkdownSafe.ps1')
. (Join-Path $repoRoot 'Lib' 'Set-TPSensitiveFileAcl.ps1')
. (Join-Path $repoRoot 'Lib' 'Get-TPDataRoot.ps1')
. (Join-Path $repoRoot 'Lib' 'Initialize-TPEntryScript.ps1')
. (Join-Path $repoRoot 'Lib' 'Split-TPCollectorDependency.ps1')
# The client-data path rules (Get-TPNcdForbiddenPathReason), the one definition the guard reuses.
. (Join-Path $repoRoot 'tools' 'Test-TPNoClientData.ps1') -DefinitionsOnly
foreach ($f in 'Get-TPAIConfig.ps1', 'Invoke-TPAIClaude.ps1', 'Invoke-TPAIBatch.ps1', 'Get-TPCodeReviewSource.ps1', 'New-TPCodeReviewRequest.ps1', 'Read-TPCodeReviewResult.ps1') {
    . (Join-Path $repoRoot 'AI' $f)
}

$files = [ordered]@{ Requests = 'requests.jsonl'; Manifest = 'manifest.json'; Estimate = 'estimate.json'; State = 'state.json'
                     Results = 'results.raw.jsonl'; Findings = 'findings.json'; Report = 'report.md'
                     Requests2 = 'requests.round2.jsonl'; Continuation = 'continuation.json'; Results2 = 'results.raw.round2.jsonl' }

function Write-TPCRMessage {
    param([string] $Text, [ValidateSet('ok', 'info', 'warn', 'error')] [string] $Kind = 'info')
    $c = @{ ok = 'Green'; info = 'Gray'; warn = 'Yellow'; error = 'Red' }[$Kind]
    $p = @{ ok = '[+]'; info = '[-]'; warn = '[!]'; error = '[x]' }[$Kind]
    Write-Host "$p $Text" -ForegroundColor $c
}

function Resolve-TPCRRunDirectory {
    <#
        The absolute run folder. Refused: a '..' segment (Test-TPEntryPathTraversal, the
        entry scripts' rule), a folder inside the repository but outside output/, and a
        CLAUDE-SECURITY-* folder. -MustExist: the folder must already be there.
    #>
    param([Parameter(Mandatory)] [string] $Path, [switch] $MustExist)
    if (Test-TPEntryPathTraversal -Path $Path) { throw "The run folder '$Path' has a '..' segment; give the folder itself." }
    $full = (Resolve-TPFullPath -Path $Path).TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    $sep = [string][System.IO.Path]::DirectorySeparatorChar
    $cmp = if ($IsWindows) { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }
    $inRepo = ($full + $sep).StartsWith($repoRoot + $sep, $cmp)
    $inOutput = ($full + $sep).StartsWith((Join-Path $repoRoot 'output') + $sep, $cmp)
    if ($inRepo -and -not $inOutput) { throw "The run folder '$full' is inside the repository but outside output/; use output/code-review/ or a folder outside the repository." }
    if ($full -match '(\A|[\\/])CLAUDE-SECURITY-') { throw 'The run folder may not be inside a CLAUDE-SECURITY-* folder.' }
    if ($MustExist -and -not (Test-Path -LiteralPath $full -PathType Container)) { throw "No run folder at '$full'." }
    return $full
}

function Read-TPCRJsonFile {
    param([Parameter(Mandatory)] [string] $Path)
    return (ConvertFrom-TPCodeReviewJson -Json ([System.IO.File]::ReadAllText($Path, [System.Text.UTF8Encoding]::new($false))))
}

function Write-TPCRFile {
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)
    Set-TPSensitiveFileContent -Path $Path -Content $Text
}

function ConvertTo-TPCRPrettyJson {
    param([Parameter(Mandatory)] [AllowNull()] $InputObject)
    return (ConvertTo-Json -InputObject $InputObject -Depth 40 -EscapeHandling Default)
}

function Get-TPCRRequestLines {
    <# The lines of a requests file whose SHA-256 must match the recorded one. #>
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Sha256)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ((Get-TPCodeReviewSha256 -Bytes $bytes) -cne $Sha256) { throw "$([System.IO.Path]::GetFileName($Path)) changed after it was planned (SHA-256 differs from the manifest). Plan again." }
    $text = [System.Text.UTF8Encoding]::new($false).GetString($bytes)
    return [string[]]@($text -split "`n" | Where-Object { $_ })
}

function Get-TPCRCustomId {
    <# The custom_id of one request line. #>
    param([Parameter(Mandatory)] [string] $Line)
    $jd = [System.Text.Json.JsonDocument]::Parse($Line)
    try { return $jd.RootElement.GetProperty('custom_id').GetString() } finally { $jd.Dispose() }
}

function Get-TPCRWorstCase {
    <# The worst-case list-price estimate of request lines, recomputed from their bytes (Get-TPCodeReviewRequestCost). #>
    param([Parameter(Mandatory)] [string[]] $Lines, [Parameter(Mandatory)] [string] $StageName, [Parameter(Mandatory)] [System.Collections.IDictionary] $Settings)
    $sum = 0.0
    foreach ($l in $Lines) {
        $c = Get-TPCodeReviewRequestCost -Stage $StageName -ParamsJson $l -ABytes 0 -BBytes 0 -FirstInGroup $true -Prices $Settings.Prices -Model $Settings.Model -MaxOutputTokens $Settings.MaxOutputTokens
        $sum += $c.WorstCaseUsd
    }
    return [math]::Round($sum, 6)
}

function Get-TPCRApi {
    <# The configuration and key for Submit and Collect, or an exit code. The key is never printed or written. #>
    try { $cfg = Get-TPAIConfig -Path $(if ($ConfigPath) { Resolve-TPFullPath -Path $ConfigPath } else { '' }) -RepoRoot $repoRoot }
    catch { Write-TPCRMessage "AI configuration rejected: $($_.Exception.Message)" error; return [ordered]@{ ExitCode = 4 } }
    if ($null -eq $cfg) {
        Write-TPCRMessage "The Claude API is off: no configuration at $(Get-TPAIDefaultConfigPath), or Enabled is not true. Nothing was sent (see docs/TP-AI-CODE-REVIEW.md)." error
        return [ordered]@{ ExitCode = 1 }
    }
    try { $key = Get-TPAIApiKey -Config $cfg } catch { Write-TPCRMessage $_.Exception.Message error; return [ordered]@{ ExitCode = 1 } }
    if (-not $key) { Write-TPCRMessage "No API key in the configured source ($($cfg.KeySourceType) '$($cfg.KeySourceName)'). Nothing was sent." error; return [ordered]@{ ExitCode = 1 } }
    return [ordered]@{ ExitCode = 0; Config = $cfg; Key = $key }
}

function Get-TPCRSettings {
    param([Parameter(Mandatory)] [string] $ModelName, [Parameter(Mandatory)] [string] $EffortName, [Parameter(Mandatory)] [int] $MaxTokens)
    $models = Get-TPAISupportedModels -RepoRoot $repoRoot
    if (-not $models['Models'].ContainsKey($ModelName)) { throw "Model '$ModelName' is not in Config/ai-models.json. Supported: $(@($models['Models'].Keys | Sort-Object) -join ', ')." }
    return [ordered]@{ Model = $ModelName; Effort = $EffortName; MaxOutputTokens = $MaxTokens; Prices = $models['Models']; PricesAsOf = [string]$models['PricesAsOf'] }
}

# ── Plan ─────────────────────────────────────────────────────────────────────
function Invoke-TPCRPlan {
    $split = { param($v) @($v | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    $ids = @(& $split $ControlId); $wls = @(& $split $Workload | ForEach-Object { $_.ToUpperInvariant() }); $fns = @(& $split $EvaluatorFunction)
    if ($Stage -eq 'Verify' -and -not $FromRun) { Write-TPCRMessage '-Stage Verify needs -FromRun <a collected review run folder>.' error; return 4 }
    if ($Stage -eq 'Review' -and $FromRun) { Write-TPCRMessage '-FromRun applies to -Stage Verify.' error; return 4 }
    if ($Stage -eq 'Verify' -and $ChangedSince) { Write-TPCRMessage '-ChangedSince applies to -Stage Review.' error; return 4 }
    try {
        $settings = Get-TPCRSettings -ModelName $(if ($Model) { $Model } else { [string](Get-TPAISupportedModels -RepoRoot $repoRoot)['DefaultModel'] }) -EffortName $Effort -MaxTokens $MaxOutputTokens
        $target = if ($RunDirectory) { $RunDirectory } else { Join-Path $repoRoot 'output' 'code-review' (Get-Date -AsUTC -Format 'yyyyMMdd-HHmmss') }
        $runDir = Resolve-TPCRRunDirectory -Path $target
        if ((Test-Path -LiteralPath $runDir) -and @(Get-ChildItem -LiteralPath $runDir -Force).Count) { throw "The run folder '$runDir' is not empty; a plan is never written over another run." }
        $review = $null
        if ($Stage -eq 'Verify') {
            $from = Resolve-TPCRRunDirectory -Path $FromRun -MustExist
            $rm = Read-TPCRJsonFile -Path (Join-Path $from $files.Manifest)
            if ($rm.Tool -cne 'tools/Invoke-TPCodeReview.ps1' -or $rm.Stage -cne 'Review') { throw "-FromRun '$from' is not a code-review run of the Review stage." }
            $fd = Read-TPCRJsonFile -Path (Join-Path $from $files.Findings)
            $reqLines = [string[]]@(Get-TPCRRequestLines -Path (Join-Path $from $files.Requests) -Sha256 $rm.RequestsSha256)
            $reqById = @{}
            foreach ($l in $reqLines) { $reqById[(Get-TPCRCustomId -Line $l)] = $l }
            $entById = @{}; foreach ($e in @($rm.Requests)) { $entById[$e.CustomId] = $e }
            $review = [ordered]@{ Requests = $reqById; Entries = $entById; Items = @($fd.Items); Head = $rm.Head; Folder = $from }
        }

        Write-TPCRMessage 'Indexing the repository (tracked files only)...'
        $index = Get-TPCodeReviewRepoIndex -RepoRoot $repoRoot
        # The selection first: a value the catalog does not hold is refused before the slow indexing.
        $catalog = Get-TPCodeReviewCatalog -Index $index
        $selected = @(Select-TPCodeReviewFunction -Catalog $catalog -ControlId $ids -Workload $wls -EvaluatorFunction $fns)
        $fnIndex = Get-TPCodeReviewFunctionIndex -Index $index -Folders @('Lib', 'Evaluators')
        $collectors = Get-TPCodeReviewCollectorMap -Index $index
        $reasons = @{}
        $mergeBase = $null
        if ($ChangedSince) {
            $cand = @(foreach ($s in $selected) {
                    $g = Get-TPCodeReviewGroup -Function $s -CollectorMap $collectors
                    [ordered]@{ Name = $s.Name; Calls = @($fnIndex.ByName[$s.Name].Calls); CollectorFiles = @($g.CollectorFiles) }
                })
            $reasons = Get-TPCodeReviewChangedFunction -Index $index -Ref $ChangedSince -Functions $cand -FunctionIndex $fnIndex
            $selected = @($selected | Where-Object { $reasons.Contains($_.Name) })
        }
        if ($Stage -eq 'Review') {
            $tests = Get-TPCodeReviewTestIndex -Index $index
            $plan = New-TPCodeReviewReviewPlan -Index $index -FunctionIndex $fnIndex -CollectorMap $collectors -Catalog $catalog -TestIndex $tests -Functions $selected -Settings $settings -ChangeReasons $reasons
        } else {
            $plan = New-TPCodeReviewVerifyPlan -Index $index -FunctionIndex $fnIndex -CollectorMap $collectors -Functions $selected -Review $review -Settings $settings -MaxRequests $MaxRequests
        }
    } catch {
        Write-TPCRMessage $_.Exception.Message error
        return 4
    }
    $lines = @($plan.Lines); $entries = @($plan.Entries)
    $leftOut = 0
    if ($MaxRequests -gt 0 -and $lines.Count -gt $MaxRequests) { $leftOut = $lines.Count - $MaxRequests; $lines = $lines[0..($MaxRequests - 1)]; $entries = $entries[0..($MaxRequests - 1)] }
    if ($lines.Count -eq 0) { Write-TPCRMessage 'Nothing to review: no evaluator function matches the selection (or the review run has no findings to verify). Nothing was written.' warn; return 0 }

    $jsonl = (($lines | ForEach-Object { $_ + "`n" }) -join '')
    $jsonlBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($jsonl)
    # Every file the requests quote, with the blob id git records and the blob of the bytes read.
    $sent = @($index.Sent)
    $wt = @(Get-TPCodeReviewWorktreeBlob -Index $index -Paths $sent)
    $fileList = for ($i = 0; $i -lt $sent.Count; $i++) {
        $p = $sent[$i]
        [ordered]@{ Path = $p; Blob = $index.Tracked[$p].Blob; WorktreeBlob = $wt[$i]; ModifiedSinceCommit = ($wt[$i] -cne $index.Tracked[$p].Blob); Bytes = $index.Bytes[$p] }
    }
    $worst = 0.0; $expected = 0.0; $tokens = 0L; $maxTok = 0L
    foreach ($e in $entries) { $worst += $e.WorstCaseUsd; $expected += $e.ExpectedUsd; $tokens += $e.EstimatedInputTokens; if ($e.EstimatedInputTokens -gt $maxTok) { $maxTok = $e.EstimatedInputTokens } }
    $manifest = [ordered]@{
        Tool            = 'tools/Invoke-TPCodeReview.ps1'
        Stage           = $Stage
        CreatedAt       = (Get-Date -AsUTC -Format 'yyyy-MM-ddTHH:mm:ssZ')
        Head            = $index.Head
        Model           = $settings.Model
        Effort          = $settings.Effort
        MaxOutputTokens = $settings.MaxOutputTokens
        PricesAsOf      = $settings.PricesAsOf
        Selection       = [ordered]@{ ControlId = @($ids); Workload = @($wls); EvaluatorFunction = @($fns); ChangedSince = $ChangedSince; MaxRequests = $MaxRequests; LeftOutByMaxRequests = $leftOut; FromRun = $(if ($review) { $review.Folder } else { $null }); FromRunHead = $(if ($review) { $review.Head } else { $null }) }
        RequestsFile    = $files.Requests
        RequestsSha256  = (Get-TPCodeReviewSha256 -Bytes $jsonlBytes)
        RequestsBytes   = $jsonlBytes.Length
        RequestCount    = $lines.Count
        Groups          = $plan.Groups
        PartA           = [ordered]@{ Sha256 = (Get-TPCodeReviewSha256 -Text $plan.PartA.Text); Bytes = (Get-TPCodeReviewUtf8Length -Text $plan.PartA.Text); Files = @($plan.PartA.Files) }
        FilesSent       = @($fileList)
        Refused         = @($index.Refused.Keys | ForEach-Object { [ordered]@{ Path = $_; Reason = $index.Refused[$_] } })
        Requests        = @($entries)
    }
    $estimate = [ordered]@{
        Label                      = $script:TPCRCostLabel
        Stage                      = $Stage
        Model                      = $settings.Model
        PricesAsOf                 = $settings.PricesAsOf
        RequestCount               = $lines.Count
        RequestsBytes              = $jsonlBytes.Length
        EstimatedInputTokens       = $tokens
        LargestRequestInputTokens  = $maxTok
        WorstCaseUsd               = [math]::Round($worst, 4)
        ExpectedUsd                = [math]::Round($expected, 4)
        EstimateMethod             = 'Input tokens are estimated as UTF-8 bytes / 2 of each request line (Get-TPAIInputEstimate), which runs above the count the API reports.'
        WorstCaseBasis             = @('Every estimated input token at the one-hour cache-write rate (2x base).', "The whole output allowance (max_tokens $($settings.MaxOutputTokens)) at the output rate.", 'Batches discount: x0.5.')
        ExpectedBasis              = @('Part A and part B written to the cache (2x) by the first request of each part-B group and read (0.1x) by the others; the rest of the input at the base rate.', "Output: $($script:TPCRExpectedOutputTokens[$Stage]) tokens per request.", 'Batches discount: x0.5.')
        SpendLimit                 = 'The hard cap is the Claude Console workspace spend limit; -MaxCostUsd only refuses a batch whose estimate is above it.'
    }
    if ($Stage -eq 'Verify') {
        $estimate.WorstCaseBasis += @("Verify is an estimate, not a bound: every allowed fetch ($($script:TPCRVerifyMaxUses) x $($script:TPCRVerifyFetchMaxContentTokens) tokens) counted as input at 2x and every allowed search ($($script:TPCRVerifyMaxUses) x USD $($script:TPCRWebSearchUsd)); search results and the re-reading of context between tool calls are not counted, and a paused request's continuation round is estimated when it is planned.")
        $estimate.ExpectedBasis += @("Verify: one search and $($script:TPCRExpectedVerifyFetchTokens) fetched tokens at the base rate.")
    }
    try {
        [void][System.IO.Directory]::CreateDirectory($runDir)
        Write-TPCRFile -Path (Join-Path $runDir $files.Requests) -Text $jsonl
        Write-TPCRFile -Path (Join-Path $runDir $files.Manifest) -Text (ConvertTo-TPCRPrettyJson -InputObject $manifest)
        Write-TPCRFile -Path (Join-Path $runDir $files.Estimate) -Text (ConvertTo-TPCRPrettyJson -InputObject $estimate)
    } catch { Write-TPCRMessage "Could not write the plan: $($_.Exception.Message)" error; return 4 }
    $modified = @($fileList | Where-Object { $_.ModifiedSinceCommit }).Count
    Write-TPCRMessage "Planned $($lines.Count) $($Stage.ToLowerInvariant()) request(s) in $($plan.Groups) part-B group(s): $([math]::Round($jsonlBytes.Length / 1MB, 1)) MB, about $tokens input tokens (bytes / 2)." ok
    Write-TPCRMessage ("Worst case USD {0:N2}, expected USD {1:N2} ({2}; prices as of {3})." -f $worst, $expected, $script:TPCRCostLabel, $settings.PricesAsOf)
    if ($leftOut) { Write-TPCRMessage "-MaxRequests left out $leftOut request(s); they are not reviewed in this run." warn }
    if ($modified) { Write-TPCRMessage "$modified quoted file(s) differ from the commit (manifest.json, FilesSent: ModifiedSinceCommit)." warn }
    $cut = @($entries | Where-Object { @($_.Truncated).Count }).Count
    if ($cut) { Write-TPCRMessage "$cut request(s) carry source cut to fit (manifest.json, Truncated)." warn }
    Write-TPCRMessage "Nothing was sent. Files: $runDir"
    return 0
}

# ── Submit ───────────────────────────────────────────────────────────────────
function Invoke-TPCRSubmit {
    if (-not $RunDirectory) { Write-TPCRMessage 'Submit needs -RunDirectory (a planned run folder).' error; return 4 }
    try {
        $runDir = Resolve-TPCRRunDirectory -Path $RunDirectory -MustExist
        $manifest = Read-TPCRJsonFile -Path (Join-Path $runDir $files.Manifest)
        if ($manifest.Tool -cne 'tools/Invoke-TPCodeReview.ps1') { throw "'$runDir' is not a code-review run folder." }
        if ($script:BoundStage -and $Stage -cne $manifest.Stage) { throw "The run was planned for -Stage $($manifest.Stage)." }
        $statePath = Join-Path $runDir $files.State
        $state = if (Test-Path -LiteralPath $statePath) { Read-TPCRJsonFile -Path $statePath } else { [ordered]@{ Stage = $manifest.Stage; PlannedAt = $manifest.CreatedAt; Rounds = @() } }
        $rounds = @($state.Rounds)
        if ($rounds.Count -eq 0) {
            $round = 1; $reqFile = $files.Requests; $sha = $manifest.RequestsSha256; $roundStage = $manifest.Stage
        } elseif ($rounds.Count -eq 1 -and $rounds[0].Collected -and (Test-Path -LiteralPath (Join-Path $runDir $files.Continuation))) {
            $cont = Read-TPCRJsonFile -Path (Join-Path $runDir $files.Continuation)
            $round = 2; $reqFile = $files.Requests2; $sha = $cont.RequestsSha256; $roundStage = 'Verify'
        } else {
            throw "This run was already submitted (batch $(@($rounds | ForEach-Object { $_.BatchId }) -join ', ')). Run -Action Collect; a run is never submitted twice."
        }
        $lines = [string[]]@(Get-TPCRRequestLines -Path (Join-Path $runDir $reqFile) -Sha256 $sha)
        $bytes = (Get-Item -LiteralPath (Join-Path $runDir $reqFile)).Length
        if ($lines.Count -gt 100000 -or $bytes -gt 256MB) { throw "The batch has $($lines.Count) requests and $bytes bytes; the Batches API takes at most 100,000 requests and 256 MB. Plan smaller runs (-Workload, -MaxRequests)." }
        $settings = Get-TPCRSettings -ModelName $manifest.Model -EffortName $manifest.Effort -MaxTokens ([int]$manifest.MaxOutputTokens)
        $worst = Get-TPCRWorstCase -Lines $lines -StageName $roundStage -Settings $settings
    } catch { Write-TPCRMessage $_.Exception.Message error; return 4 }
    if ($MaxCostUsd -le 0) { Write-TPCRMessage ("Submit needs -MaxCostUsd. This batch's worst case is USD {0:N2} ({1})." -f $worst, $script:TPCRCostLabel) error; return 4 }
    if ($worst -gt $MaxCostUsd) { Write-TPCRMessage ("Refused: the worst case is USD {0:N2}, above -MaxCostUsd {1:N2} ({2}). Nothing was sent." -f $worst, $MaxCostUsd, $script:TPCRCostLabel) error; return 4 }
    $api = Get-TPCRApi
    if ($api.ExitCode) { return $api.ExitCode }

    $res = New-TPAIBatch -Config $api.Config -ApiKey $api.Key -RequestLines $lines
    $entry = [ordered]@{ Round = $round; BatchId = $null; RequestsFile = $reqFile; RequestsSha256 = $sha; RequestCount = $lines.Count; WorstCaseUsd = $worst
                         SubmittedAt = (Get-Date -AsUTC -Format 'yyyy-MM-ddTHH:mm:ssZ'); OutcomeUnknown = $false; ProcessingStatus = $null
                         Collected = $false; CollectedAt = $null; ResultsFile = $null; Deleted = $false }
    if ($res.Ok) {
        $entry.BatchId = $res.Batch.BatchId; $entry.ProcessingStatus = $res.Batch.ProcessingStatus
        if ($res.Batch.CreatedAt) { $entry.CreatedAt = $res.Batch.CreatedAt }
        if ($res.Batch.ExpiresAt) { $entry.ExpiresAt = $res.Batch.ExpiresAt }
    } elseif ($res.OutcomeUnknown) {
        $entry.OutcomeUnknown = $true
    } else {
        $why = "$($res.ErrorKind)$(if ($res.HttpStatus) { " (HTTP $($res.HttpStatus))" })$(if ($res.ApiErrorMessage) { ": $($res.ApiErrorMessage)" })"
        Write-TPCRMessage "The batch was not created: $why. Nothing was billed for it." error
        return $(if ($res.ErrorKind -cin @('auth', 'spend_limit')) { 1 } else { 3 })
    }
    $state.Rounds = @($rounds) + @($entry)
    Write-TPCRFile -Path $statePath -Text (ConvertTo-TPCRPrettyJson -InputObject $state)
    if ($entry.OutcomeUnknown) {
        Write-TPCRMessage 'The answer to the create request was lost: the batch may exist. Check the Claude Console (Batches) before planning again; state.json records the attempt, so this run will not be submitted twice.' warn
        return 3
    }
    Write-TPCRMessage "Submitted batch $($entry.BatchId) ($($lines.Count) requests, round $round). Collect with: ./tools/Invoke-TPCodeReview.ps1 -Action Collect -RunDirectory '$runDir' -Wait" ok
    return 0
}

# ── Collect ──────────────────────────────────────────────────────────────────
function Invoke-TPCRCollect {
    if (-not $RunDirectory) { Write-TPCRMessage 'Collect needs -RunDirectory (a submitted run folder).' error; return 4 }
    try {
        $runDir = Resolve-TPCRRunDirectory -Path $RunDirectory -MustExist
        $manifest = Read-TPCRJsonFile -Path (Join-Path $runDir $files.Manifest)
        if ($manifest.Tool -cne 'tools/Invoke-TPCodeReview.ps1') { throw "'$runDir' is not a code-review run folder." }
        $statePath = Join-Path $runDir $files.State
        if (-not (Test-Path -LiteralPath $statePath)) { throw 'This run was not submitted (no state.json). Run -Action Submit first.' }
        $state = Read-TPCRJsonFile -Path $statePath
        $rounds = @($state.Rounds)
        $current = @($rounds | Where-Object { $_.BatchId -and -not $_.Collected })
        $settings = Get-TPCRSettings -ModelName $manifest.Model -EffortName $manifest.Effort -MaxTokens ([int]$manifest.MaxOutputTokens)
    } catch { Write-TPCRMessage $_.Exception.Message error; return 4 }

    if ($current.Count) {
        $round = $current[0]
        $api = Get-TPCRApi
        if ($api.ExitCode) { return $api.ExitCode }
        # Bounded by a count, not the clock: at most -WaitMinutes worth of -PollSeconds waits.
        $polls = 0
        $maxPolls = [int][math]::Ceiling($WaitMinutes * 60.0 / $PollSeconds)
        while ($true) {
            $st = Get-TPAIBatch -Config $api.Config -ApiKey $api.Key -BatchId $round.BatchId
            if (-not $st.Ok) { Write-TPCRMessage "Could not read batch $($round.BatchId): $($st.ErrorKind)$(if ($st.ApiErrorMessage) { ": $($st.ApiErrorMessage)" })" error; return $(if ($st.ErrorKind -ceq 'auth') { 1 } else { 3 }) }
            $round.ProcessingStatus = $st.Batch.ProcessingStatus
            $c = $st.Batch.RequestCounts
            if ($st.Batch.ProcessingStatus -ceq 'ended') { break }
            if (-not $Wait -or $polls -ge $maxPolls) {
                Write-Host "[-] Batch $($round.BatchId) is $($st.Batch.ProcessingStatus): $($c.processing) processing, $($c.succeeded) succeeded, $($c.errored) errored. Collect again later." -ForegroundColor Gray
                Write-TPCRFile -Path $statePath -Text (ConvertTo-TPCRPrettyJson -InputObject $state)
                return 3
            }
            $polls++
            Start-Sleep -Seconds $PollSeconds
        }
        $rt = Get-TPAIBatchResultText -Config $api.Config -ApiKey $api.Key -BatchId $round.BatchId
        if (-not $rt.Ok) { Write-TPCRMessage "Could not download the results of $($round.BatchId): $($rt.ErrorKind)$(if ($rt.ApiErrorMessage) { ": $($rt.ApiErrorMessage)" })" error; return 3 }
        $resultsFile = if ([int]$round.Round -eq 2) { $files.Results2 } else { $files.Results }
        Write-TPCRFile -Path (Join-Path $runDir $resultsFile) -Text $rt.Text
        $round.Collected = $true; $round.CollectedAt = (Get-Date -AsUTC -Format 'yyyy-MM-ddTHH:mm:ssZ'); $round.ResultsFile = $resultsFile
        if (-not $KeepBatch) {
            $del = Remove-TPAIBatch -Config $api.Config -ApiKey $api.Key -BatchId $round.BatchId
            $round.Deleted = [bool]$del.Ok
            if (-not $del.Ok) { Write-TPCRMessage "The results are saved, but deleting batch $($round.BatchId) failed ($($del.ErrorKind)); it stays on the API side until it is deleted or retention ends. Delete it in the Claude Console." warn }
        }
        Write-TPCRFile -Path $statePath -Text (ConvertTo-TPCRPrettyJson -InputObject $state)
    } else {
        Write-TPCRMessage 'Every submitted round is collected; rebuilding findings.json and report.md from the saved results (nothing is fetched).'
    }

    # Findings from the saved results.
    $entries = @($manifest.Requests)
    $ids = [string[]]@($entries | ForEach-Object { $_.CustomId })
    $r1Path = Join-Path $runDir $files.Results
    if (-not (Test-Path -LiteralPath $r1Path)) { Write-TPCRMessage 'No results were saved for this run.' error; return 3 }
    $r1 = Read-TPCodeReviewJsonl -Text ([System.IO.File]::ReadAllText($r1Path, [System.Text.UTF8Encoding]::new($false))) -ExpectedIds $ids
    $exit = 0
    if ($manifest.Stage -ceq 'Review') {
        $items = @(New-TPCodeReviewReviewItems -Entries $entries -Results $r1 -Settings $settings)
        $statuses = @('reviewed', 'errored', 'expired', 'canceled', 'refused', 'truncated', 'invalid', 'missing', 'other')
        if (@($items | Where-Object { $_.status -cne 'reviewed' }).Count) { $exit = 3 }
    } else {
        $contPath = Join-Path $runDir $files.Continuation
        $contIds = @{}; $r2 = $null
        if (Test-Path -LiteralPath $contPath) {
            $cont = Read-TPCRJsonFile -Path $contPath
            foreach ($k in $cont.Map.Keys) { $contIds[$k] = $cont.Map[$k] }
            $r2Path = Join-Path $runDir $files.Results2
            if (Test-Path -LiteralPath $r2Path) { $r2 = Read-TPCodeReviewJsonl -Text ([System.IO.File]::ReadAllText($r2Path, [System.Text.UTF8Encoding]::new($false))) -ExpectedIds ([string[]]@($contIds.Values)) }
        }
        $v = New-TPCodeReviewVerifyItems -Entries $entries -Results $r1 -Settings $settings -Round2 $r2 -ContinuationIds $contIds
        $items = @($v.Items)
        $statuses = @('checked', 'pending_continuation', 'errored', 'expired', 'canceled', 'refused', 'truncated', 'no_verdict', 'missing', 'other')
        if (@($v.Continuations).Count -and -not (Test-Path -LiteralPath $contPath)) {
            # One continuation round: each paused request again, its paused content appended unchanged.
            $reqLines = [string[]]@(Get-TPCRRequestLines -Path (Join-Path $runDir $files.Requests) -Sha256 $manifest.RequestsSha256)
            $byId = @{}; foreach ($l in $reqLines) { $byId[(Get-TPCRCustomId -Line $l)] = $l }
            $used = [System.Collections.Generic.HashSet[string]]::new([string[]]$ids, [System.StringComparer]::Ordinal)
            $map = [ordered]@{}; $out = [System.Collections.Generic.List[string]]::new()
            foreach ($c in $v.Continuations) {
                $newId = New-TPCodeReviewCustomId -Prefix '' -Name "$($c.CustomId)-r2" -Used $used
                $out.Add((New-TPCodeReviewContinuation -RequestLine $byId[$c.CustomId] -OriginalCustomId $c.CustomId -NewCustomId $newId -AssistantContentJson $c.ContentJson))
                $map[$c.CustomId] = $newId
            }
            $text = (($out | ForEach-Object { $_ + "`n" }) -join '')
            $worst2 = Get-TPCRWorstCase -Lines @($out) -StageName 'Verify' -Settings $settings
            Write-TPCRFile -Path (Join-Path $runDir $files.Requests2) -Text $text
            Write-TPCRFile -Path $contPath -Text (ConvertTo-TPCRPrettyJson -InputObject ([ordered]@{ Round = 2; RequestsFile = $files.Requests2; RequestsSha256 = (Get-TPCodeReviewSha256 -Text $text); Map = $map; WorstCaseUsd = $worst2; Label = $script:TPCRCostLabel }))
            Write-TPCRMessage ("{0} verify request(s) paused (pause_turn). Their continuation round is planned (worst case USD {1:N2}, {2}); send it with -Action Submit -RunDirectory '{3}' -MaxCostUsd <cap>." -f $out.Count, $worst2, $script:TPCRCostLabel, $runDir) warn
        }
        if (@($items | Where-Object { $_.status -cne 'checked' }).Count) { $exit = 3 }
    }
    $totals = Get-TPCodeReviewTotals -Items $items
    $plannedWorst = 0.0; $plannedExpected = 0.0
    foreach ($e in $entries) { $plannedWorst += [double]$e.WorstCaseUsd; $plannedExpected += [double]$e.ExpectedUsd }
    $byStatus = Group-TPCodeReviewCounts -Items $items -Field 'status' -Names $statuses
    $doc = [ordered]@{
        Tool        = 'tools/Invoke-TPCodeReview.ps1'
        Stage       = $manifest.Stage
        Label       = $script:TPCRFindingLabel
        Head        = $manifest.Head
        Model       = $manifest.Model
        Effort      = $manifest.Effort
        PricesAsOf  = $settings.PricesAsOf
        BatchIds    = @($rounds | Where-Object { $_.BatchId } | ForEach-Object { $_.BatchId })
        CollectedAt = (Get-Date -AsUTC -Format 'yyyy-MM-ddTHH:mm:ssZ')
        Coverage    = [ordered]@{ Sent = $entries.Count; ByStatus = $byStatus; InputTruncated = @($entries | Where-Object { @($_.Truncated).Count }).Count
                                  UnparseableLines = $r1.Unparseable; UnknownIds = @($r1.Unknown); DuplicateIds = @($r1.Duplicates) }
        Cost        = [ordered]@{ Label = $script:TPCRCostLabel; ActualUsd = $totals.ActualUsd; Usage = $totals.Usage; PlannedWorstCaseUsd = [math]::Round($plannedWorst, 6); PlannedExpectedUsd = [math]::Round($plannedExpected, 6) }
        Items       = @($items)
    }
    if ($manifest.Stage -ceq 'Verify') { $doc.Verdicts = Group-TPCodeReviewCounts -Items $items -Field 'verdict' -Names $script:TPCRVerdicts }
    try {
        Write-TPCRFile -Path (Join-Path $runDir $files.Findings) -Text (ConvertTo-TPCRPrettyJson -InputObject $doc)
        Write-TPCRFile -Path (Join-Path $runDir $files.Report) -Text (Publish-TPCodeReviewReport -Findings $doc)
    } catch { Write-TPCRMessage "Could not write the findings: $($_.Exception.Message)" error; return 4 }
    $summary = ($byStatus.Keys | Where-Object { $byStatus[$_] } | ForEach-Object { "$($byStatus[$_]) $_" }) -join ', '
    Write-TPCRMessage "Collected $($entries.Count) request(s): $summary. Cost USD $('{0:N4}' -f $totals.ActualUsd) ($($script:TPCRCostLabel))." $(if ($exit) { 'warn' } else { 'ok' })
    Write-TPCRMessage "Report: $(Join-Path $runDir $files.Report)"
    return $exit
}

$code = switch ($Action) {
    'Plan' { Invoke-TPCRPlan }
    'Submit' { Invoke-TPCRSubmit }
    'Collect' { Invoke-TPCRCollect }
}
exit $code
