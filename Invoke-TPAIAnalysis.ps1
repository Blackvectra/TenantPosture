#Requires -Version 7.6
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
             readiness, governance and licensing. With -Category ledger it
             reads the run ledger instead (Invoke-TPRunLedger.ps1) and writes
             proposals into it: a likely cause, a hypothesis and a next check
             for each fingerprint, as Proposed, for the owner to accept or
             reject (AI/ConvertTo-TPAIProposalPayload.ps1).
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
    Exit codes: 0 done (or dry run, or AI off, or no fingerprint needs a
             proposal), 1 API key missing or refused, 3 a request failed or
             returned no usable commentary, or the ledger changed during the
             pass and nothing was written to it, 4 fatal (bad input or
             configuration).

.PARAMETER ResultsPath
    A <tenant>-<timestamp>-results.json written by Invoke-TPAssessment.ps1.
    Required for every category but ledger, and refused with it.
.PARAMETER Category
    developer, performance, tenant, framework, ai_readiness, governance,
    licensing, ledger. Default: developer, performance. ledger runs alone and
    reads the run ledger, not a results file: it sends Tier D data only (the
    ledger's fingerprints and run summaries, by reference, and the tracked
    source of the collector functions each fingerprint's step ran), one
    request per collector step, most frequent first, and records each
    validated proposal in the ledger as Proposed. Every category but developer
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
.PARAMETER LedgerPath
    -Category ledger: the run ledger. Default: $env:TP_RUN_LEDGER, else
    <application data>/TenantPosture/run-ledger.json. A ledger inside the
    repository is refused. The AI files go next to it unless -OutputPath says
    otherwise.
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
.EXAMPLE
    ./Invoke-TPAIAnalysis.ps1 -Category ledger
    Dry run over the run ledger: writes run-ledger-ai-manifest.json next to the
    ledger and sends nothing. Add -Send to ask for proposals.
#>
[CmdletBinding()]
param(
    [string] $ResultsPath = '',
    # Validated after splitting, so 'a,b' works from pwsh -File as well.
    [string[]] $Category = @('developer', 'performance'),
    [switch] $IncludeTenantData,
    [switch] $Send,
    [string] $Sector = '',
    [string] $PriorityFramework = '',
    [string] $ConfigPath = '',
    [string] $OutputPath = '',
    [string] $LedgerPath = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Category = @($Category | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
$kinds = [ordered]@{
    developer = @('developer', 'performance')
    tenant    = @('tenant', 'framework')
    readiness = @('ai_readiness', 'governance', 'licensing')
    ledger    = @('ledger')
}
$allCategories = @($kinds.Values | ForEach-Object { $_ })
$badCategory = @($Category | Where-Object { $_ -cnotin $allCategories })
if ($badCategory.Count -or $Category.Count -eq 0) {
    Write-Host "[x] -Category takes $($allCategories -join ', '); got '$($badCategory -join ', ')'." -ForegroundColor Red
    exit 4
}
# The ledger pass reads the run ledger, not a results file, and sends Tier D only.
$isLedger = $Category -contains 'ledger'
if ($isLedger) {
    $why = if ($Category.Count -gt 1) { '-Category ledger runs alone.' }
           elseif ($ResultsPath) { '-Category ledger reads the run ledger, not a results file: leave out -ResultsPath.' }
           elseif ($IncludeTenantData -or $Sector -or $PriorityFramework) { '-Category ledger sends no tenant data: -IncludeTenantData, -Sector and -PriorityFramework do not apply.' }
           else { $null }
    if ($why) { Write-Host "[x] $why" -ForegroundColor Red; exit 4 }
} elseif (-not $ResultsPath) {
    Write-Host '[x] -ResultsPath is required (a *-results.json file) for every category but ledger.' -ForegroundColor Red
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
    $cfg = Get-TPAIConfig -Path $(if ($ConfigPath) { Resolve-TPFullPath -Path $ConfigPath } else { '' }) -RepoRoot $root
} catch {
    Write-Host "[x] AI configuration rejected: $($_.Exception.Message)" -ForegroundColor Red
    exit 4
}
if ($null -eq $cfg) {
    Write-Host '[-] AI commentary is off. Nothing was read or sent.' -ForegroundColor DarkGray
    Write-Host "    To turn it on, create $(Get-TPAIDefaultConfigPath) with Enabled = true (see docs/TP-AI-COMMENTARY.md)." -ForegroundColor DarkGray
    exit 0
}

# The output folder: -OutputPath, or beside the file the pass reads (the ledger
# or the results file). One call of the entry scripts' shared rule.
$resolveOutDir = { param([string] $Beside) Resolve-TPEntryOutputPath -ScriptDir $root -OutputPath $(if ($OutputPath) { $OutputPath } else { $Beside }) }

# ── The ledger pass (-Category ledger) ───────────────────────────────────────
# Tier D only: fingerprints and run summaries from the ledger, by reference, and
# the tracked source of the collector functions they name. Validated proposals
# are recorded as Proposed; the owner accepts or rejects them with
# Invoke-TPRunLedger.ps1. The ledger is never written if it changed while the
# model answered (an Update in between): the pass is run again instead.
if ($isLedger) {
    foreach ($f in 'Write-TPRunEvent.ps1', 'Get-TPRunLedger.ps1') { . (Join-Path $root 'Lib' $f) }
    # The client-data path rules the source reader applies (Get-TPNcdForbiddenPathReason).
    . (Join-Path $root 'tools' 'Test-TPNoClientData.ps1') -DefinitionsOnly
    foreach ($f in 'Get-TPCodeReviewSource.ps1', 'ConvertTo-TPAIProposalPayload.ps1') { . (Join-Path $root 'AI' $f) }
    $hashFile = { param([string] $p) [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([System.IO.File]::ReadAllBytes($p))).Replace('-', '').ToLowerInvariant() }
    try {
        $lp = Resolve-TPRunLedgerPath -Path $LedgerPath -RepoRoot $root
        if (-not (Test-Path -LiteralPath $lp -PathType Leaf)) { throw "No run ledger at $lp. Build it first with Invoke-TPRunLedger.ps1." }
        $ledgerHash = & $hashFile $lp
        $ledger = Read-TPRunLedger -Path $lp
        $toolVersion = [string](Import-PowerShellDataFile -LiteralPath (Join-Path $root 'TenantPosture.psd1')).ModuleVersion
        $outDir = & $resolveOutDir (Split-Path -Parent $lp)
    } catch {
        Write-Host "[x] $($_.Exception.Message)" -ForegroundColor Red
        exit 4
    }
    $pass = ConvertTo-TPAIProposalPayload -Ledger $ledger -RepoRoot $root -MaxRequests $cfg.MaxRequestsPerRun -ToolVersion $toolVersion
    if (@($pass.Requests).Count -eq 0) {
        Write-Host '[-] No fingerprint needs a proposal: every open one has a current proposal, or the ledger has none. Nothing was sent.' -ForegroundColor DarkGray
        exit 0
    }
    $base = 'run-ledger'
    $manifest = [ordered]@{ Schema = 'tp-ai-manifest/1'; CreatedUtc = (Get-Date).ToUniversalTime().ToString('o'); Endpoint = $script:TPAIEndpoint; Model = $cfg.Model; Send = [bool]$Send
        LedgerSha256 = $ledgerHash; LeftOver = $pass.LeftOver; SourceNote = $pass.SourceNote; Requests = @() }
    foreach ($b in $pass.Requests) {
        $b.Body = New-TPAIProposalRequestBody -Config $cfg -Payload $b.Payload
        $bodyJson = ConvertTo-Json -InputObject $b.Body -Depth 30 -Compress
        $sha = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($bodyJson))).Replace('-', '').ToLowerInvariant()
        $est = Get-TPAIInputEstimate -Json $bodyJson
        $maxCost = Get-TPAICost -Prices $cfg.Prices -Model $cfg.Model -InputTokens $est -OutputTokens $cfg.MaxOutputTokens
        $manifest.Requests += [ordered]@{ Kind = 'ledger'; Tier = 'D'; Collector = $b.Collector; Fingerprints = @($b.FingerprintRefs.Values); Sources = @($b.Sources)
            Sha256 = $sha; EstimatedInputTokens = $est; MaxCostUsd = $maxCost; DroppedValues = $b.Dropped; Body = $b.Body }
    }
    $manifestPath = Join-Path $outDir "$base-ai-manifest.json"
    Set-TPSensitiveFileContent -Path $manifestPath -Content (ConvertTo-Json -InputObject $manifest -Depth 40)
    Write-Host "[+] Manifest of what would be sent: $manifestPath" -ForegroundColor Green
    foreach ($r in $manifest.Requests) {
        Write-Host ('    {0}: {1} fingerprint(s), {2} source function(s), ~{3:N0} input tokens, at most USD {4:N4}; {5} value(s) withheld' -f $r.Collector, @($r.Fingerprints).Count, @($r.Sources).Count, $r.EstimatedInputTokens, $r.MaxCostUsd, $r.DroppedValues) -ForegroundColor DarkGray
    }
    if ($pass.LeftOver -gt 0) { Write-Host "    $($pass.LeftOver) fingerprint(s) left for a later pass (MaxRequestsPerRun)." -ForegroundColor DarkGray }
    if ($pass.SourceNote) { Write-Host "[!] $($pass.SourceNote)" -ForegroundColor Yellow }
    if (-not $Send) {
        Write-Host '[-] Dry run: nothing was sent. Review the manifest, then run again with -Send.' -ForegroundColor DarkGray
        exit 0
    }
    try { $key = Get-TPAIApiKey -Config $cfg } catch { Write-Host "[x] $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
    if (-not $key) {
        Write-Host "[x] No API key in the configured source ($($cfg.KeySourceType) '$($cfg.KeySourceName)'). Nothing was sent." -ForegroundColor Red
        exit 1
    }
    $run = [ordered]@{ Schema = 'tp-ai-run/1'; Kind = 'ledger'; StartedUtc = (Get-Date).ToUniversalTime().ToString('o'); ConfiguredModel = $cfg.Model; Effort = $cfg.Effort; PricesAsOf = $cfg.PricesAsOf; Requests = @(); TotalCostUsd = 0.0 }
    $spent = 0.0
    $exit = 0
    $results = [System.Collections.Generic.List[object]]::new()
    foreach ($b in $pass.Requests) {
        $res = Invoke-TPAIClaudeRequest -Config $cfg -Body $b.Body -ApiKey $key -SpentUsd $spent
        if ($null -ne $res.CostUsd) { $spent += $res.CostUsd }
        $status = 'ok'; $items = @(); $rejected = @()
        if ($res.Ok) {
            $check = Test-TPAIProposalResponse -Text $res.Text -Build $b
            if ($check.Valid) { $items = @($check.Items); $rejected = @($check.Rejected) }
            else { $status = "rejected: $($check.Error)"; $exit = [math]::Max($exit, 3) }
        } else {
            $status = "failed: $($res.ErrorKind)$(if ($res.HttpStatus) { " (HTTP $($res.HttpStatus)$(if ($res.ApiErrorType) { ", $($res.ApiErrorType)" }))" })"
            $exit = if ($res.ErrorKind -eq 'auth') { 1 } else { [math]::Max($exit, 3) }
        }
        $results.Add([ordered]@{ Build = $b; Request = $res; Status = $status; Items = $items; Rejected = $rejected; Model = $(if ($res.Model) { $res.Model } else { $cfg.Model }) })
        $run.Requests += [ordered]@{
            Kind = 'ledger'; Tier = 'D'; Collector = $b.Collector; Status = $status; HttpStatus = $res.HttpStatus; ErrorKind = $res.ErrorKind; RequestId = $res.RequestId
            ApiErrorType = $res.ApiErrorType; ApiErrorMessage = $res.ApiErrorMessage; ServedModel = $res.Model; StopReason = $res.StopReason; Attempts = $res.Attempts
            DurationMs = $res.DurationMs; EstimatedInputTokens = $res.EstimatedInputTokens; Usage = $res.Usage; CostUsd = $res.CostUsd
            CostBasis = $res.CostBasis; UncertainAttempts = $res.UncertainAttempts; RetryAfterSeconds = $res.RetryAfterSeconds
            ProposalsKept = @($items).Count; ProposalsDropped = @($rejected).Count; Rejections = @($rejected)
        }
        $color = if ($status -eq 'ok') { 'Green' } else { 'Yellow' }
        Write-Host ('[{0}] {1}: {2}; {3} proposal(s) kept, {4} dropped; {5:N1} s; {6}' -f $(if ($status -eq 'ok') { '+' } else { '!' }), $b.Collector, $status, @($items).Count, @($rejected).Count, ($res.DurationMs / 1000), $(Format-TPAICostLabel -Request $res)) -ForegroundColor $color
        if ($res.ApiErrorMessage) { Write-Host "    API message: $($res.ApiErrorMessage)" -ForegroundColor Yellow }
        if ($exit -eq 1) { break }
    }
    $key = $null
    # Proposals go into the ledger only when it is the ledger the requests were built from.
    $kept = @($results | ForEach-Object { $r = $_; @($r.Items) | ForEach-Object { [ordered]@{ Item = $_; Model = $r.Model; ProposalId = '' } } })
    $ledgerNote = ''
    if ($kept.Count -gt 0) {
        # Recorded in memory first; the save checks the file directly before it
        # writes. The ledger script takes no lock, so an Update landing between
        # that check and the write is still possible; the window is the one save.
        foreach ($k in $kept) {
            $added = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $k.Item.FingerprintId -Model $k.Model -Proposal ([ordered]@{
                    CauseClass = $k.Item.CauseClass; Hypothesis = $k.Item.Hypothesis; NextCheck = $k.Item.NextCheck; Evidence = $k.Item.Evidence
                    EvidenceMap = $k.Item.EvidenceMap; Confidence = $k.Item.Confidence })
            $k.ProposalId = Get-TPLedgerProposalId -FingerprintId $k.Item.FingerprintId -Proposal $added
        }
        # Save-TPRunLedger refuses when the file changed since Read-TPRunLedger
        # read it (an Update in between), so nothing it wrote is overwritten.
        try {
            Save-TPRunLedger -Ledger $ledger -Path $lp
            $ledgerNote = "$($kept.Count) proposal(s) were recorded in the ledger as Proposed."
            # The IDs Accept and Reject take, shown only for proposals that are in the ledger.
            foreach ($k in $kept) { $k.Item['ProposalId'] = $k.ProposalId }
        } catch {
            $ledgerNote = "No proposal was written to the ledger: $($_.Exception.Message)"
            $exit = [math]::Max($exit, 3)
        }
    }
    $reportPath = Join-Path $outDir "$base-ai-ledger.md"
    Set-TPSensitiveFileContent -Path $reportPath -Content (ConvertTo-TPAIProposalReportMarkdown -Results $results.ToArray() -LeftOver $pass.LeftOver -LedgerNote $ledgerNote -SourceNote $pass.SourceNote)
    $run.TotalCostUsd = [math]::Round($spent, 6)
    $run.LedgerNote = $ledgerNote
    $run.FinishedUtc = (Get-Date).ToUniversalTime().ToString('o')
    $runPath = Join-Path $outDir "$base-ai-run.json"
    Set-TPSensitiveFileContent -Path $runPath -Content (ConvertTo-Json -InputObject $run -Depth 10)
    if ($ledgerNote) { Write-Host "[$(if ($exit -eq 3 -and $ledgerNote -match 'changed') { '!' } else { '+' })] $ledgerNote" -ForegroundColor $(if ($ledgerNote -match 'changed') { 'Yellow' } else { 'Green' }) }
    Write-Host "[+] Report: $reportPath" -ForegroundColor Green
    Write-Host "[+] Run record: $runPath" -ForegroundColor Green
    exit $exit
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
    $outDir = & $resolveOutDir (Split-Path -Parent $full)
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
        CostBasis = $res.CostBasis; UncertainAttempts = $res.UncertainAttempts; RetryAfterSeconds = $res.RetryAfterSeconds
        ItemsAccepted = @($items).Count; ItemsRejected = @($rejected).Count; Rejections = @($rejected); Report = (Split-Path -Leaf $reportPath)
    }
    $color = if ($status -eq 'ok') { 'Green' } else { 'Yellow' }
    Write-Host ('[{0}] {1,-10} {2}; {3} item(s) accepted, {4} rejected; {5:N1} s; {6}' -f $(if ($status -eq 'ok') { '+' } else { '!' }), $p.Kind, $status, @($items).Count, @($rejected).Count, ($res.DurationMs / 1000), $(Format-TPAICostLabel -Request $res)) -ForegroundColor $color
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
