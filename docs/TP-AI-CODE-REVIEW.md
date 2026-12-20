# AI code review (development tool)

`tools/Invoke-TPCodeReview.ps1` asks Claude, through the Message Batches API, to review this tool's own evaluator functions for defects. It is a development tool. It never runs during an assessment, is not part of CI and is not loaded by the module.

**Source review sends no tenant data.** It sends tracked repository source only: never a results file, never anything under `output/` other than its own run folder's files, and never client data. It therefore sits outside the data tiers of [ADR 0002](adr/0002-ai-commentary.md), which governs commentary on results files ([`docs/TP-AI-COMMENTARY.md`](TP-AI-COMMENTARY.md)). It keeps that record's sixth decision: it never edits code, never files an issue, never opens a pull request and never changes a verdict, and it runs nothing the model returns.

Each request covers one evaluator function, with its catalog entries, the collector that writes its raw-data key, the helpers it calls and the tests that name its controls. The model judges the function against the control's stated intent, the Honesty Principles and Coding Standards of `CLAUDE.md`, the collection and evaluation rules, the PowerShell pitfalls and the workload's topic rules. The answer is a structured list of findings for a person to read.

## What a finding is, and what it is not

Every finding in the report carries the label **"AI review finding: unverified until a failing test reproduces it."**

A finding is a lead. It names a file, a line, the quoted code, a failure scenario (an input the collector can produce and the wrong verdict that follows), whether it depends on how a Microsoft API behaves, a sketch of the Pester test that would prove it, and the model's confidence. It becomes a defect only when that test fails on the current code.

A finding is not a verdict, not a bug report and not a fix. Two kinds of review result are never a clean bill of health:

- **No findings.** A function the model reviewed with no findings is reported as "no findings returned", never as clean or correct.
- **Not reviewed.** A request that errored, expired, was canceled, was refused, was cut at its output limit, returned an answer the schema refuses, or has no result at all is listed under "Not reviewed", with the reason. Honesty principle 1 applies to the tool itself: a review that did not complete says nothing about the code.

The verify stage does not turn a finding into a fact either. `confirmed` means the model tried to refute the finding and could not. `refuted` means it found a reason the finding does not hold. `unresolved` means it reached no verdict: no `record_verdict` call, a refusal, a cut answer, a server tool that did not run, or an input the schema refuses. The failing test is still the proof.

## What is sent

The tool reads a file only when every one of these holds, and it records every refusal:

- The file is tracked by git (`git ls-files`), as a regular file (not a link or a submodule), at a plain relative path.
- The file is `CLAUDE.md` or `Config/controls.json`, or it sits under `docs/agent/`, `Lib/`, `Collectors/`, `Evaluators/` or `Testing/`.
- `tools/Test-TPNoClientData.ps1` does not treat its path as client data. The rule is read from that script (`Get-TPNcdForbiddenPathReason`), not copied. It refuses an `output/` segment, `*-results.json`, the incident-response outputs, batch summaries and key files.
- The path does not contain a `CLAUDE-SECURITY-` folder.

Each request has three parts:

| Part | Content | Cache |
|---|---|---|
| A (system) | The reviewer instructions; the Honesty Principles and Coding Standards sections of `CLAUDE.md`; `docs/agent/collection-and-evaluation.md` and `docs/agent/powershell-standards.md`; the shared helpers every collector and evaluator builds on (findings, raw data, field reads, section status, coverage, paging). It is identical in every request. | 1-hour breakpoint |
| B (first user block) | The workload's topic doc, from the `CLAUDE.md` topic map, and the collector files that call `Set-TPRawData` with the control's `CollectorDependency` key. Requests are sorted by this part, then by function name, so requests that share it are adjacent. | 1-hour breakpoint |
| C (not cached) | The catalog entries as written in `controls.json`; the evaluator function (located through the parser); one level of the `Lib/` and `Evaluators/` helpers it calls that part A does not quote; the Pester `It` blocks that contain one of its control IDs, or sit in a `Describe` or `Context` whose title does (the header of each names those titles); the task. | none |

How the source is presented:

- **Numbered lines.** Every quoted line is numbered as `<line>| <code>`, so a finding cites a real line.
- **Size caps.** Each part has a byte cap. A cut is stated in the request itself (for example "truncated: 62 of 139 It blocks included") and recorded in the manifest under `Truncated`.
- **Deterministic build.** The same tree always gives byte-identical request files; `TP.CodeReview.Tests.ps1` pins this.

`manifest.json` lists every file sent with its path, its git blob id, its size in bytes and the HEAD commit. Requests quote the working tree. When a file differs from the commit, its entry carries `ModifiedSinceCommit` and its working-tree blob id, and the plan prints a warning.

The request body:

- **Thinking and effort.** It asks for adaptive thinking. `output_config.effort` is `-Effort` (default `high`).
- **Output.** `max_tokens` is `-MaxOutputTokens` (default 32000). The review stage returns structured output against a closed JSON schema.
- **Not sent.** It sends no temperature or sampling setting, no assistant prefill, no `stream` and no `fallbacks`.
- **Model.** The model is `DefaultModel` in `Config/ai-models.json` unless `-Model` names another model listed there.

## What is not sent

- **No tenant data.** No results file, no raw data, no findings, no tenant, domain, user or client name. The tool reads no results file and connects to no tenant.
- **Nothing outside the allowlist.** No untracked file, no link, no file outside the allowlisted folders, and nothing under the scratchpad or `output/` except the run folder's own files.
- **No key in any file.** The API key goes only in the `x-api-key` header. It is never written to the run folder. An API error message kept on disk passes through `ConvertTo-TPAIApiErrorMessage` (one line, capped, key and `sk-ant-` strings replaced).

## Where the data goes, and for how long

Requests and results are stored by Anthropic as part of the batch. Batch data is kept for 29 days and is not covered by zero data retention.

- **Deleted by default.** After `Collect` saves the results, the tool deletes the batch (`DELETE /v1/messages/batches/{id}`).
- **Keeping it.** `-KeepBatch` keeps the batch.
- **A failed delete** is reported, and the batch then stays until you delete it in the Claude Console or the retention period ends.

The run folder holds the requests and results locally. Every file in it is written through `Set-TPSensitiveFileContent`, so only the operator can read it. The default run folder is `output/code-review/<yyyyMMdd-HHmmss>/`. That folder is ignored by git and is not client data, but treat it as you would any build artifact. A run folder inside the repository but outside `output/` is refused, and so is a path with a `..` segment.

| File | Written by | Content |
|---|---|---|
| `requests.jsonl` | Plan | One Batches request per line (`custom_id`, `params`). |
| `manifest.json` | Plan | Every file sent (path, blob id, bytes, HEAD), each request's files, groups, truncation notes, SHA-256s and estimates, and the selection. |
| `estimate.json` | Plan | Worst and expected cost with their basis, the prices-as-of date and the label. |
| `state.json` | Submit, Collect | Batch id, round, stage, created and expiry times, whether it was collected and deleted. No key. |
| `results.raw.jsonl` | Collect | The API's results as returned. |
| `findings.json` | Collect | Every request's status, reason, usage, cost and validated answer, coverage counts and totals. |
| `report.md` | Collect | The report described below. |
| `requests.round2.jsonl`, `continuation.json`, `results.raw.round2.jsonl` | Collect, Submit (verify only) | The continuation round for requests that paused. |

## The report

- **Ranking.** Findings are ranked by their effect on the verdict (`false_pass` first, then `wrongly_not_assessed`, `wrong_partial`, `false_gap`, `crash_or_error`, `text_only`, `none`), then by confidence.
- **The label.** Every finding carries the label above.
- **Coverage.** The coverage section counts each status, lists every request that was not reviewed with its reason, and lists the requests whose source was cut.
- **Verify.** A verify report shows each verdict, the reason, the evidence lines and the Microsoft Learn URLs. Each URL says whether it was among the pages the request actually retrieved. A URL that is not https on `learn.microsoft.com` is dropped and counted.
- **Escaping.** All model text passes through `ConvertTo-TPMarkdownSafe`. The model's text is never executed and never chooses a path.

## Cost model

Every cost figure carries the label "list-price estimate; your invoice is the authority" and the `PricesAsOf` date of `Config/ai-models.json`. Input tokens are estimated as bytes / 2 (`Get-TPAIInputEstimate`), which is conservative for this source.

- **Worst case per request.** The estimated input, all at the 1-hour cache-write rate (2x base), plus `-MaxOutputTokens` at the output rate, all times 0.5 (the Batches discount). A verify request adds every allowed fetch at its content cap (3 x 20,000 tokens) as input at 2x and every allowed search (3 x $0.01).
  - The verify figure is an estimate, not a bound. The size of search results is not capped by the API, and a continuation round re-reads its context.
- **Expected case.** Kept apart from the worst case. Parts A and B are written to the cache at 2x by the first request of each part-B group and read by the others at the model's cache-read rate (`CacheReadMultiplier` in `Config/ai-models.json`: 0.05x on Claude Opus 5.5 and Claude Sonnet 5.5, 0.1x on Claude Haiku 5.5 and Claude Opus 4.8); the rest is at the base rate. A typical output is assumed: 8,000 tokens for a review, 4,000 for a verify request plus one search and 10,000 fetched tokens.
  - Cache hits inside a batch are not guaranteed, so the actual cost can sit anywhere between the two.
- **Actual cost after Collect.** Computed from each result's `usage`: `input_tokens` at base, `cache_creation_input_tokens` at 2x, `cache_read_input_tokens` at the model's `CacheReadMultiplier` and `output_tokens` at the output rate, all times 0.5, plus `server_tool_use.web_search_requests` x $0.01.
  - A served model with no listed price is priced as the requested one.
  - Errored, canceled and expired requests are not billed.

**The caps.**

- `Submit` refuses without `-MaxCostUsd`, and refuses when the batch's worst case is above it. Both checks run before any configuration or key is read.
- The hard cap is the spend limit of the Claude Console workspace the key belongs to. Set one before a run: the tool's own cap is only as good as its estimate.

## Running a pilot

1. **Plan a small run** and read what it would send. Plan needs no configuration and no key, and it sends nothing:

   ```powershell
   ./tools/Invoke-TPCodeReview.ps1 -Workload DNS -MaxRequests 5
   ```

   Open `manifest.json` (the files, the groups, any truncation) and `estimate.json`. Other selections are `-ControlId`, `-EvaluatorFunction` and `-ChangedSince <git ref>`. The last one selects the evaluators whose function body changed since the merge base with that ref, whose collector file changed, or that call a `Lib/` function whose body changed; the reason is recorded per request. The filters combine: a function must match every filter given.
2. **Set a spend limit** on the Console workspace that owns the key.
3. **Configure the key** as for the AI commentary ([Setup](TP-AI-COMMENTARY.md#setup)): a configuration file outside the repository with `"Enabled": true` and a `KeySource`, the key in an environment variable or a SecretManagement vault. The file is found at the same default location, or where `-ConfigPath` or `$env:TP_AI_CONFIG` names it; a file that is present but refused (inside the repository, holding a key, or invalid) stops Submit and Collect with exit 4. The review reads only `Enabled`, `KeySource`, `MaxRetries` and `TimeoutSeconds` from it. A call the API rate-limits is retried up to `MaxRetries` times, but one whose `retry-after` is longer than 60 seconds ends there: run the same action again later. The commentary's `Model`, `Effort`, `MaxOutputTokens`, `MaxRequestsPerRun`, `MaxCostUsdPerRun`, `MaxInputTokensPerRequest`, `AllowTenantTier` and `UseRefusalFallback` are not used here: the model, effort and output allowance are `-Model`, `-Effort` and `-MaxOutputTokens`, and the cap is `-MaxCostUsd`.
4. **Submit** the planned run as one batch. The request file must be byte-identical to what was planned (its SHA-256 is checked), and a run is never submitted twice:

   ```powershell
   ./tools/Invoke-TPCodeReview.ps1 -Action Submit -RunDirectory <run folder> -MaxCostUsd 5
   ```

   If the answer to the create request is lost, the batch may exist. `state.json` records the attempt, the run exits 3 and is not submitted again; check the Console's Batches page.
5. **Collect** the results. `-Wait` polls until the batch ends, at most `-WaitMinutes` (default 60) with `-PollSeconds` between reads (default 60). Collect saves the results, deletes the batch unless `-KeepBatch`, and writes `findings.json` and `report.md`. Running it again after the results are saved rebuilds the report from them and fetches nothing:

   ```powershell
   ./tools/Invoke-TPCodeReview.ps1 -Action Collect -RunDirectory <run folder> -Wait
   ```

6. **Write the failing test** for each finding worth pursuing. Only then is it a defect.
7. **Optionally, verify** the findings of a collected review run. Each finding becomes one request, which repeats parts A and B and the review's part C, adds the finding, and asks the model to refute it. The model can use web search and web fetch, both limited to `learn.microsoft.com` (3 uses each, fetch capped at 20,000 tokens), and a strict `record_verdict` tool with `tool_choice` `auto`. The tool checks the verdict against the schema itself.

   ```powershell
   ./tools/Invoke-TPCodeReview.ps1 -Stage Verify -FromRun <review run folder>
   ```

   Then Submit and Collect the verify run as above. A request that pauses (`pause_turn`) gets one continuation round: Collect plans it, with the paused content appended unchanged, and says how to submit it; a second pause is `unresolved`.

Exit codes:

- **0** done or planned;
- **1** the AI configuration is off, the key is missing or refused, or the API refused the batch for a spend limit;
- **3** incomplete: a request not reviewed, a batch still processing, a submit whose outcome is unknown, a batch the API did not create, or whose status or results could not be read, for another reason, or a run with no saved results;
- **4** fatal: bad input, an AI configuration that is present but rejected, a refused run folder, or over the cost cap.

## Limitations

- **Never run against the live API at first.** As of 2026-12-10 no request had been sent to the API by this tool. Its tests mock the transport, so the first real batch is also the first check of the request shape against the live API.
- **The estimates are estimates.** Token counts are estimated from bytes, cache hits are best effort, and the verify worst case is not a bound.
- **Source is cut to fit.** A request whose source was cut says so; a defect in the cut part can be missed.
- **What `-ChangedSince` looks at.** It looks at function bodies, collector files and called `Lib/` functions, not at catalog entries or tests.
- **The model can be wrong in both directions.** A finding can be false and a real defect can go unreported. The report is a list of leads for a person, and the tests are the authority.
