#Requires -Version 7.0
<#
.SYNOPSIS
    Invoke-TPAIAnalysis.ps1 — TenantPosture
    Purpose: Optional AI commentary on a SAVED assessment, with the operator's
             own Anthropic API key (ADR 0002). Off unless a per-user
             configuration outside the repository enables it. It reads one
             results file, builds an allowlisted extract (no tenant or user
             identifiers, no free text), writes the exact request as a
             manifest, and only with -Send calls the Claude API. The validated
             answers become labeled Markdown reports for the operator copy:
             developer and performance; tenant and framework; AI deployment
             readiness, governance and licensing.
             It connects to no tenant and holds no Graph, Exchange, Teams or
             SharePoint credential. For the readiness categories it imports the
             module only to run the AI readiness review offline
             (Get-TPAiReadinessReview, the code behind
             New-TPAiReadinessReview.ps1), so the Copilot deployment
             gate is the tool's own outcome; it calls no connect function. It
             never changes the results file or any deliverable, and runs
             nothing the model suggests. The payload counts with the report's
             own rules, dot-sourced from Lib/ (Get-TPScoringFindings and
             Split-TPCollectorDependency), over both catalogs
             (Config/controls.json and Config/device-controls.json).
    Data keys consumed: the results file's Metadata.ToolVersion, Findings
             (ControlId, State, presence of CurrentValue), RawData (per key:
             Success, CollectedAt, Data.SectionStatus, serialized size),
             Exceptions (Source, Timestamp; Message only to derive a class),
             Coverage (status); for the readiness categories, the AI use
             review model (gate outcome, control groups and reasons, Copilot
             entitlement and seat counts, organizational areas: no names).
    Graph scopes / cmdlets: none. Network: https://api.anthropic.com/v1/messages,
             only with -Send.
    Exit codes: 0 done (or dry run, or AI off), 1 API key missing or refused,
             3 a request failed or returned no usable commentary, 4 fatal
             (bad input or configuration).

.PARAMETER ResultsPath
    A <tenant>-<timestamp>-results.json written by Invoke-TPAssessment.ps1.
.PARAMETER Category
    developer, performance, tenant, framework, ai_readiness, governance,
    licensing. Default: developer, performance. Every category but developer
    and performance sends Tier T data and needs -IncludeTenantData plus
    AllowTenantTier = true in the configuration. ai_readiness, governance and
    licensing need a full assessment, or a partial run that covers the AI
    readiness review (the review refuses a quick scan and any other partial
    run).
.PARAMETER IncludeTenantData
    Per-run authorization to send Tier T data (control states, catalog
    citations, the deployment gate outcome and Copilot seat counts; still no
    names, identifiers or free text).
.PARAMETER Sector
    Optional context for the Tier T requests, from a closed list
    (Get-TPAISectors): general, healthcare, government, financial,
    defense_contractor, education, legal, nonprofit.
.PARAMETER PriorityFramework
    Optional framework to prioritize (Get-TPAIPriorityFrameworks): CIS, NIST,
    HIPAA, CMMC, SCuBA, ISO27001, SOC2, PCIDSS. The tenant request then cites
    that framework only.
.PARAMETER Send
    Actually call the API. Without it the run is a dry run: the manifest of
    what would be sent is written and nothing leaves the machine.
.PARAMETER ConfigPath
    The configuration file. Default: $env:TP_AI_CONFIG, else
    <ApplicationData>/TenantPosture/ai.json. It must be outside the repository.
.PARAMETER OutputPath
    Folder for the AI files. Default: the results file's folder. A path with a
    '..' segment is refused (exit 4), as in the other entry scripts.

.EXAMPLE
    ./Invoke-TPAIAnalysis.ps1 -ResultsPath ./output/contoso-20261209-101500-results.json
    Dry run: writes contoso-20261209-101500-ai-manifest.json and sends nothing.
.EXAMPLE
    ./Invoke-TPAIAnalysis.ps1 -ResultsPath ./output/contoso-20261209-101500-results.json -Category developer,performance,tenant,framework -IncludeTenantData -Send
.EXAMPLE
    ./Invoke-TPAIAnalysis.ps1 -ResultsPath ./output/contoso-20261209-101500-results.json -Category ai_readiness,governance,licensing -IncludeTenantData -Sector healthcare -PriorityFramework HIPAA -Send
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ResultsPath,
    # Validated after splitting, so 'a,b' works from pwsh -File as well.
    [string[]] $Category = @('developer', 'performance'),
    [switch] $IncludeTenantData,
    [switch] $Send,
    [string] $Sector = '',
    [string] $PriorityFramework = '',
    [string] $ConfigPath = '',
    [string] $OutputPath = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Category = @($Category | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
$kinds = [ordered]@{
    developer = @('developer', 'performance')
    tenant    = @('tenant', 'framework')
    readiness = @('ai_readiness', 'governance', 'licensing')
}
$allCategories = @($kinds.Values | ForEach-Object { $_ })
$badCategory = @($Category | Where-Object { $_ -cnotin $allCategories })
if ($badCategory.Count -or $Category.Count -eq 0) {
    Write-Host "[x] -Category takes $($allCategories -join ', '); got '$($badCategory -join ', ')'." -ForegroundColor Red
    exit 4
}

$root = $PSScriptRoot
# Only these files are loaded here. The module is imported later, and only for
# the readiness categories (offline review, no connect call). The output folder
# and that import go through Lib/Initialize-TPEntryScript.ps1, the one definition
# the entry scripts share.
. (Join-Path $root 'Lib' 'ConvertTo-TPMarkdownSafe.ps1')
. (Join-Path $root 'Lib' 'Set-TPSensitiveFileAcl.ps1')
. (Join-Path $root 'Lib' 'Resolve-TPProfilePath.ps1')
. (Join-Path $root 'Lib' 'Initialize-TPEntryScript.ps1')
# The report's own counting rules, so the payload's counts are the report's:
# worst state per control and per linked group, the dependency split, and the
# Security Defaults rule the Assessment Scope section applies to a dependency
# (with the license-gating detail parser it reads). Pure functions over the
# findings and Config/; nothing here connects or writes.
foreach ($f in 'Get-TPObjectField.ps1', 'Get-TPControlLinks.ps1', 'Get-TPCoverageScore.ps1', 'Split-TPCollectorDependency.ps1', 'Get-TPFindingAdjustment.ps1', 'Get-TPSecurityDefaultsState.ps1') {
    . (Join-Path $root 'Lib' $f)
}
foreach ($f in 'ConvertTo-TPAIPayload.ps1', 'ConvertTo-TPAIReadinessPayload.ps1', 'Get-TPAIConfig.ps1', 'Invoke-TPAIClaude.ps1', 'Test-TPAIResponse.ps1', 'Publish-TPAIReport.ps1') {
    . (Join-Path $root 'AI' $f)
}
try { $context = Get-TPAIContext -Sector $Sector -PriorityFramework $PriorityFramework }
catch { Write-Host "[x] $($_.Exception.Message)" -ForegroundColor Red; exit 4 }

try {
    $cfg = Get-TPAIConfig -Path $ConfigPath -RepoRoot $root
} catch {
    Write-Host "[x] AI configuration rejected: $($_.Exception.Message)" -ForegroundColor Red
    exit 4
}
if ($null -eq $cfg) {
    Write-Host '[-] AI commentary is off. Nothing was read or sent.' -ForegroundColor DarkGray
    Write-Host "    To turn it on, create $(Get-TPAIDefaultConfigPath) with Enabled = true (see docs/TP-AI-COMMENTARY.md)." -ForegroundColor DarkGray
    exit 0
}

# ── Input: one results file, treated as untrusted ────────────────────────────
try {
    $full = (Resolve-Path -LiteralPath $ResultsPath -ErrorAction Stop).Path
    $item = Get-Item -LiteralPath $full
    if ($item.PSIsContainer -or $item.Name -notmatch '-results\.json\z') { throw 'ResultsPath must be a *-results.json file.' }
    if ($item.Length -gt 512MB) { throw 'The results file is larger than 512 MB.' }
    $results = Get-Content -LiteralPath $full -Raw | ConvertFrom-Json -Depth 64 -ErrorAction Stop
    $controls = @(Read-TPAICatalog -RepoRoot $root)
} catch {
    Write-Host "[x] Could not read the results: $($_.Exception.Message)" -ForegroundColor Red
    exit 4
}

$plan = [System.Collections.Generic.List[object]]::new()
foreach ($k in $kinds.Keys) {
    $want = @($Category | Where-Object { $_ -in $kinds[$k] })
    if ($want.Count) { $plan.Add([ordered]@{ Kind = $k; Tier = $(if ($k -eq 'developer') { 'D' } else { 'T' }); Categories = [string[]]$want }) }
}
if (@($plan | Where-Object Tier -eq 'T').Count -and -not ($IncludeTenantData -and $cfg.AllowTenantTier)) {
    Write-Host '[x] tenant, framework, ai_readiness, governance and licensing commentary send control states (Tier T). They need -IncludeTenantData on this run and AllowTenantTier = true in the AI configuration.' -ForegroundColor Red
    exit 4
}
if ($context -and -not @($plan | Where-Object Tier -eq 'T').Count) {
    Write-Host '[x] -Sector and -PriorityFramework apply to the Tier T categories only.' -ForegroundColor Red
    exit 4
}
if ($plan.Count -gt $cfg.MaxRequestsPerRun) {
    Write-Host "[x] This run needs $($plan.Count) requests; MaxRequestsPerRun is $($cfg.MaxRequestsPerRun)." -ForegroundColor Red
    exit 4
}

# The readiness categories explain the tool's own AI readiness review. The module
# is imported for that offline computation only (the same call
# New-TPAiReadinessReview.ps1 makes); nothing here connects to a tenant.
$review = $null
if (@($plan | Where-Object Kind -eq 'readiness').Count) {
    # -Loader imports TenantPosture.psm1, not the manifest, whose RequiredModules
    # (Microsoft.Graph.Authentication) an offline run on a saved file must not need. The
    # helper refuses a TP_PROFILE that names no profile and puts TP_PROFILE back. Its own
    # codes (1 load failure, 4 bad profile) are not this script's: here exit 1 means the
    # API key, so any failure to import is fatal (4).
    $entryImport = Import-TPEntryModule -ScriptDir $root -ProfileName '' -Loader
    if ($entryImport.ExitCode -ne 0) {
        Write-Host "[x] The AI readiness review could not be computed: $($entryImport.Message)" -ForegroundColor Red
        exit 4
    }
    try {
        # The path form reads the file once and refuses an incident-response
        # output, a quick scan, a partial run that does not cover the review and
        # an oversized or non-results file, each with its own sentence.
        $review = Get-TPAiReadinessReview -ResultsPath $full
    } catch {
        Write-Host "[x] The AI readiness review could not be computed: $($_.Exception.Message)" -ForegroundColor Red
        exit 4
    }
    if (-not $review.Available) {
        Write-Host "[x] $($review.Note) Nothing was sent." -ForegroundColor Red
        exit 4
    }
}

# The AI files go next to the results file unless -OutputPath says otherwise, so that
# folder is passed as the value (the helper's own default, <repo>/output, does not
# apply). The helper refuses a '..' traversal segment and creates the folder.
try {
    $outDir = [System.IO.Path]::GetFullPath((Resolve-TPEntryOutputPath -ScriptDir $root -OutputPath $(if ($OutputPath) { $OutputPath } else { Split-Path -Parent $full })))
} catch {
    Write-Host "[x] $($_.Exception.Message)" -ForegroundColor Red
    exit 4
}
$base = $item.Name -replace '-results\.json\z', ''

# ── Build every request and write the manifest before anything is sent ───────
$manifest = [ordered]@{ Schema = 'tp-ai-manifest/1'; CreatedUtc = (Get-Date).ToUniversalTime().ToString('o'); Endpoint = $script:TPAIEndpoint; Model = $cfg.Model; Send = [bool]$Send; Requests = @() }
foreach ($p in $plan) {
    $p.Build = switch ($p.Kind) {
        'readiness' { ConvertTo-TPAIReadinessPayload -Review $review -Controls $controls -Context $context }
        'tenant'    { ConvertTo-TPAIPayload -Results $results -Controls $controls -Tier T -Context $context }
        default     { ConvertTo-TPAIPayload -Results $results -Controls $controls -Tier D }
    }
    $p.Body = New-TPAIRequestBody -Config $cfg -Payload $p.Build.Payload -Categories $p.Categories
    $bodyJson = ConvertTo-Json -InputObject $p.Body -Depth 30 -Compress
    $sha = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($bodyJson))).Replace('-', '').ToLowerInvariant()
    $est = Get-TPAIInputEstimate -Json $bodyJson
    $maxCost = Get-TPAICost -Prices $cfg.Prices -Model $cfg.Model -InputTokens $est -OutputTokens $cfg.MaxOutputTokens
    $manifest.Requests += [ordered]@{ Kind = $p.Kind; Tier = $p.Tier; Categories = $p.Categories; Sha256 = $sha; EstimatedInputTokens = $est; MaxCostUsd = $maxCost; DroppedValues = $p.Build.Dropped; Body = $p.Body }
}
$manifestPath = Join-Path $outDir "$base-ai-manifest.json"
Set-TPSensitiveFileContent -Path $manifestPath -Content (ConvertTo-Json -InputObject $manifest -Depth 40)
Write-Host "[+] Manifest of what would be sent: $manifestPath" -ForegroundColor Green
foreach ($r in $manifest.Requests) {
    Write-Host ('    {0,-10} tier {1}  ~{2:N0} input tokens, at most USD {3:N4}; {4} value(s) failed the allowlist and were left out' -f $r.Kind, $r.Tier, $r.EstimatedInputTokens, $r.MaxCostUsd, $r.DroppedValues) -ForegroundColor DarkGray
}
if (-not $Send) {
    Write-Host '[-] Dry run: nothing was sent. Review the manifest, then run again with -Send.' -ForegroundColor DarkGray
    exit 0
}

# ── Send ─────────────────────────────────────────────────────────────────────
try { $key = Get-TPAIApiKey -Config $cfg } catch { Write-Host "[x] $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
if (-not $key) {
    Write-Host "[x] No API key in the configured source ($($cfg.KeySourceType) '$($cfg.KeySourceName)'). Nothing was sent." -ForegroundColor Red
    exit 1
}

$run = [ordered]@{ Schema = 'tp-ai-run/1'; StartedUtc = (Get-Date).ToUniversalTime().ToString('o'); ConfiguredModel = $cfg.Model; Effort = $cfg.Effort; PricesAsOf = $cfg.PricesAsOf; Requests = @(); TotalCostUsd = 0.0 }
$spent = 0.0
$exit = 0
foreach ($p in $plan) {
    $res = Invoke-TPAIClaudeRequest -Config $cfg -Body $p.Body -ApiKey $key -SpentUsd $spent
    if ($null -ne $res.CostUsd) { $spent += $res.CostUsd }
    $check = $null
    $status = 'ok'
    if ($res.Ok) {
        $check = Test-TPAIResponse -Text $res.Text -Build $p.Build -Categories $p.Categories
        if (-not $check.Valid) { $status = "rejected: $($check.Error)"; $exit = [math]::Max($exit, 3) }
    } else {
        $status = "failed: $($res.ErrorKind)$(if ($res.HttpStatus) { " (HTTP $($res.HttpStatus)$(if ($res.ApiErrorType) { ", $($res.ApiErrorType)" }))" })"
        $exit = if ($res.ErrorKind -eq 'auth') { 1 } else { [math]::Max($exit, 3) }
    }
    # Assigned inside the branch: an if-expression would unroll @() to $null.
    $items = @(); $rejected = @()
    if ($check -and $check.Valid) { $items = @($check.Items); $rejected = @($check.Rejected) }
    $reportPath = Join-Path $outDir "$base-ai-$($p.Kind).md"
    $mdText = ConvertTo-TPAIReportMarkdown -Kind $p.Kind -Items $items -Build $p.Build -Request $res -Rejected $rejected -Status $status
    Set-TPSensitiveFileContent -Path $reportPath -Content $mdText
    $run.Requests += [ordered]@{
        Kind = $p.Kind; Tier = $p.Tier; Status = $status; HttpStatus = $res.HttpStatus; ErrorKind = $res.ErrorKind; RequestId = $res.RequestId
        ApiErrorType = $res.ApiErrorType; ApiErrorMessage = $res.ApiErrorMessage
        ServedModel = $res.Model; StopReason = $res.StopReason; Attempts = $res.Attempts; DurationMs = $res.DurationMs
        EstimatedInputTokens = $res.EstimatedInputTokens; Usage = $res.Usage; CostUsd = $res.CostUsd
        ItemsAccepted = @($items).Count; ItemsRejected = @($rejected).Count; Rejections = @($rejected); Report = (Split-Path -Leaf $reportPath)
    }
    $color = if ($status -eq 'ok') { 'Green' } else { 'Yellow' }
    Write-Host ('[{0}] {1,-10} {2}; {3} item(s) accepted, {4} rejected; {5:N1} s; {6}' -f $(if ($status -eq 'ok') { '+' } else { '!' }), $p.Kind, $status, @($items).Count, @($rejected).Count, ($res.DurationMs / 1000), $(if ($null -ne $res.CostUsd) { 'USD {0:N4}' -f $res.CostUsd } else { 'cost unknown' })) -ForegroundColor $color
    # The API's own message for a failed request (key removed, capped): it names the fix, such as a header the key needs.
    if ($res.ApiErrorMessage) { Write-Host "    API message: $($res.ApiErrorMessage)" -ForegroundColor Yellow }
    if ($exit -eq 1) { break }
}
$key = $null
$run.TotalCostUsd = [math]::Round($spent, 6)
$run.FinishedUtc = (Get-Date).ToUniversalTime().ToString('o')
$runPath = Join-Path $outDir "$base-ai-run.json"
Set-TPSensitiveFileContent -Path $runPath -Content (ConvertTo-Json -InputObject $run -Depth 10)
Write-Host "[+] Run record: $runPath" -ForegroundColor Green
exit $exit
