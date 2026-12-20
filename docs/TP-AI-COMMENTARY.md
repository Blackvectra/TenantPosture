# AI commentary (bring your own key)

`Invoke-TPAIAnalysis.ps1` asks Claude for commentary on a **saved** results file, with the operator's own Anthropic API key. It is the first slice of [ADR 0002](adr/0002-ai-commentary.md). The commentary is advisory: it creates no finding, changes none, moves no score or maturity label and judges no baseline. The tool does not verify it. It connects to no tenant, needs no Microsoft Graph permission, runs nothing the model suggests and is off unless you turn it on.

It writes up to three reports: developer and performance diagnostics, tenant and framework advice, and an explanation of the tool's own AI deployment readiness review. A separate pass, `-Category ledger`, reads the run ledger instead of a results file and proposes likely causes for the problems runs keep meeting ("The run ledger pass" below). The readiness decision is never the model's. `Get-TPAiReadinessReview` (the code behind `New-TPAiReadinessReview.ps1`) computes the Copilot deployment gate from the approved blocker list, and the model restates that outcome and suggests next steps around it.

The same configuration and key also serve a separate development tool, the code review of this tool's own source (`tools/Invoke-TPCodeReview.ps1`, [`docs/TP-AI-CODE-REVIEW.md`](TP-AI-CODE-REVIEW.md)). It sends repository source only, never a results file, and is outside this commentary and ADR 0002's tiers.

## What it produces

Each run writes the following files, next to the results file or in `-OutputPath` (a path with a `..` segment is refused, exit 4; the folder is resolved by `Resolve-TPEntryOutputPath` in `Lib/Initialize-TPEntryScript.ps1`, as for the other entry scripts). Every file is written through `Set-TPSensitiveFileContent`, so only the operator can read it.

| File | Content |
|---|---|
| `<base>-ai-manifest.json` | The exact request bodies that would be sent, each with its SHA-256, its estimated input tokens, the most it can cost and how many values failed the allowlist. Written before anything is sent, on every run. |
| `<base>-ai-developer.md` | Developer and performance commentary. Each item names the evidence it rests on, a likely cause, a next step, the missing evidence and how to validate it. A list of the metrics the run did not record follows the items. |
| `<base>-ai-tenant.md` | Tenant and framework commentary, written only with `-IncludeTenantData`. |
| `<base>-ai-readiness.md` | AI deployment readiness, governance and licensing commentary, written only with `-IncludeTenantData`. It opens with a "Decided by the tool" section: the gate outcome and the review's own summary, written by the tool before anything was sent. |
| `<base>-ai-run.json` | For each request: the status, HTTP status, request id, model served, stop reason, attempts, duration, token usage, cost and its basis (`CostBasis`: `usage`, `worst_case` or `usage_and_worst_case`), how many attempts may have been billed without an answer (`UncertainAttempts`), the `retry-after` the API last asked for in seconds (`RetryAfterSeconds`), and the items accepted and rejected, each rejection with its reason. A failed request also keeps the API's error type (one of the documented types, else `other`) and its error message, on one line, capped at 300 characters, with the key and any `sk-ant-` string replaced by `[REDACTED]`. |

`<base>` is the results file's name without `-results.json`. Each report opens with an advisory banner and a run table, and it lists the items the validator rejected and why.

## Setup

1. Put the key where the configuration will name it, not in the configuration file:
   - an environment variable for the session, typed at a masked prompt so the key is never on a command line or in the shell history: `$env:TP_ANTHROPIC_API_KEY = Read-Host -MaskInput 'Anthropic API key'`, removed with `Remove-Item Env:TP_ANTHROPIC_API_KEY` when you are done; or
   - a SecretManagement vault: `Set-Secret -Name TenantPostureAnthropic` without `-Secret` prompts for the value and does not echo it. Set `KeySource` to `{ "Type": "SecretManagement", "Name": "TenantPostureAnthropic" }`. It needs `Microsoft.PowerShell.SecretManagement` and a registered vault, such as `Microsoft.PowerShell.SecretStore`.
2. Create the configuration **outside the repository**. The default location is `<ApplicationData>/TenantPosture/ai.json`: `%APPDATA%\TenantPosture\ai.json` on Windows and `~/.config/TenantPosture/ai.json` on Linux and macOS. `-ConfigPath` or `$env:TP_AI_CONFIG` names another location.

```json
{
  "Enabled": true,
  "Provider": "anthropic",
  "Model": "claude-opus-5-5",
  "Effort": "medium",
  "KeySource": { "Type": "Environment", "Name": "TP_ANTHROPIC_API_KEY" },
  "MaxRequestsPerRun": 3,
  "MaxInputTokensPerRequest": 150000,
  "MaxOutputTokens": 16000,
  "TimeoutSeconds": 300,
  "MaxRetries": 2,
  "MaxCostUsdPerRun": 1.0,
  "AllowTenantTier": false,
  "UseRefusalFallback": true
}
```

Only `Enabled` is required; the other values shown are the defaults. The configuration is refused, and the run stops with exit code 4, when:

- the file is inside the repository;
- the file holds something shaped like an Anthropic key;
- the provider is anything but `anthropic`;
- the model is not listed in `Config/ai-models.json`;
- a limit is out of range.

`Enabled` turns AI on only as a JSON boolean `true`. The string `"true"` leaves it off. `AllowTenantTier` follows the same rule.

## Running it

A dry run is the default. It writes the manifest, prints what each request would cost at most, and sends nothing:

```powershell
./Invoke-TPAIAnalysis.ps1 -ResultsPath ./output/contoso-20261209-101500-results.json
```

Read the manifest, then send it:

```powershell
./Invoke-TPAIAnalysis.ps1 -ResultsPath ./output/contoso-20261209-101500-results.json -Send
```

Tenant and framework commentary sends control states. It needs `-IncludeTenantData` on the run and `"AllowTenantTier": true` in the configuration:

```powershell
./Invoke-TPAIAnalysis.ps1 -ResultsPath ./output/contoso-20261209-101500-results.json -Category developer,performance,tenant,framework -IncludeTenantData -Send
```

AI readiness, governance and licensing commentary explains the AI readiness review. It also sends Tier T data, and it needs a results file the review accepts: a full run, a full run with `-Skip` flags, or a partial run (`-ControlId`) that covers the review. The review refuses a quick scan, any other partial run and an incident-response output, and the script then stops with exit code 4 before anything is written or sent.

```powershell
./Invoke-TPAIAnalysis.ps1 -ResultsPath ./output/contoso-20261209-101500-results.json -Category ai_readiness,governance,licensing -IncludeTenantData -Sector healthcare -PriorityFramework HIPAA -Send
```

`-Sector` and `-PriorityFramework` add context to the Tier T requests. Each takes a value from a closed list, and anything else stops the run with exit code 4. The sectors are `general`, `healthcare`, `government`, `financial`, `defense_contractor`, `education`, `legal` and `nonprofit` (`Get-TPAISectors`); the frameworks are `CIS`, `NIST`, `HIPAA`, `CMMC`, `SCuBA`, `ISO27001`, `SOC2` and `PCIDSS` (`Get-TPAIPriorityFrameworks`). The context is the operator's choice. The model is told to use it for weighing priorities and naming obligations to confirm, never as a finding about the client. A priority framework also narrows the citations in the tenant request to that framework.

The categories map to requests: developer and performance share one, tenant and framework share one, and ai_readiness, governance and licensing share one. All seven categories make three requests, which is the default `MaxRequestsPerRun`.

| Exit code | Meaning |
|---|---|
| 0 | Done, a dry run, or AI is off; for the ledger pass also no fingerprint needs a proposal |
| 1 | No key in the configured source, or the API refused the key |
| 3 | A request failed, was refused, was cut off at `max_tokens`, or returned no usable commentary; for the ledger pass also the ledger changed while the model answered, so nothing was written to it |
| 4 | Bad input or configuration, the AI readiness review refused the results file, or `-Category ledger` was combined with another category, `-ResultsPath`, `-IncludeTenantData`, `-Sector` or `-PriorityFramework`, or named a ledger that is missing or inside the repository (nothing was sent) |

## The run ledger pass

The run ledger (`Invoke-TPRunLedger.ps1`, `DEPLOYMENT.md` "The run ledger") counts the problems runs keep meeting as fingerprints. `-Category ledger` asks Claude what most likely causes the open ones:

```powershell
./Invoke-TPAIAnalysis.ps1 -Category ledger                 # dry run: the manifest only
./Invoke-TPAIAnalysis.ps1 -Category ledger -Send           # send, and record the proposals
./Invoke-TPAIAnalysis.ps1 -Category ledger -LedgerPath D:\TP\run-ledger.json -Send
```

It takes no results file and cannot be combined with another category or with `-IncludeTenantData`, `-Sector` or `-PriorityFramework` (exit 4). The ledger is `-LedgerPath`, else `$env:TP_RUN_LEDGER`, else the default ledger; one inside the repository is refused.

**What is chosen.** A fingerprint is a candidate when it is open and has no current proposal, or when a run added to the ledger since its proposal showed it on another tool version (runs are counted as added, not by start time). Candidates are grouped by the collector step they belong to, most frequent first, and each step is one request, up to `MaxRequestsPerRun`; the rest are counted as left for a later pass. A step sends at most 10 fingerprints and 5 runs for each. Assessments, batch runs and the ledger script never start this pass: the operator runs it, and `-Send` approves each run's spend.

**What is sent (Tier D).** For each fingerprint: its kind, what it means, its subject, its run count, the clean runs since, when it was first and last seen, the tool versions it was seen on, and the cause class and state of its previous proposal, if any. For each run that showed it: the start time, the tool and PowerShell versions, the platform, the sign-in kind, how the run ended, its exit code and duration, its Graph request counts, and that step's duration and outcome. Every string goes through `ConvertTo-TPRunEventValue` again, so anything shaped like an address, a domain name or a GUID is sent as `[withheld]` and counted. A previous proposal's cause and state are sent only when they are on their closed lists, a function name only when it matches the run log's name rule, and a count only as a number; anything else is withheld and counted, so a hand-edited ledger cannot add text. Fingerprints and runs are sent as references (`F1`, `R1`); a run ID and the owner's note on a fingerprint are never sent.

It also sends the source of the collector functions the step ran (the names the run log recorded at `collector.start`), up to 60,000 characters. The source is read from git's index (`git ls-files`) through the code review's reader, `AI/Get-TPCodeReviewSource.ps1`, which refuses the paths the client-data check forbids; a function not found, or withheld, is named as such. Before any source is read, each tracked collector file in the working copy is hashed (`git hash-object`) and compared with its blob in the index; if any differs, no source is sent for any step, and the console, the payload's notes and the report name the files and say to stage or restore them. So the source sent is always the blob the evidence map records. (The code review mode, `tools/Invoke-TPCodeReview.ps1`, reads working-tree edits on purpose and marks them `ModifiedSinceCommit`; this pass does not.) The data goes inside `<run_ledger_data>` tags, and the system prompt tells the model it is data, never instructions.

**What comes back.** Each proposal names one fingerprint and gives a cause class from a closed list (`ToolDefect`, `MissingPermission`, `MissingLicense`, `ServiceSide`, `Expected`, `Unknown`), a hypothesis, the next check that would confirm or refute it, the references it rests on and a confidence. `Test-TPAIProposalResponse` drops a proposal, and lists it with the reason, when it names a fingerprint that was not sent, is a second proposal for one fingerprint, has a cause class outside the list, cites no evidence or evidence that was not sent (references are compared case-sensitively, so `f1` is not `F1`), cites only source and no fingerprint or run, leaves the hypothesis or next check empty or over 2,000 characters, holds a code block, makes a claim `Get-TPAIClaimPattern` matches or says something "is fixed" or "has been resolved", or has a confidence other than low, medium or high.

**What is written.** Kept proposals are recorded on their fingerprints in the ledger as `Proposed`, with the model that answered, the tool version and what each evidence reference it cites meant in its request (`EvidenceMap`: `F` the fingerprint ID, `R` the full run ID and start time, `S` the collector function, its tracked path and git blob), and a proposal ID (`P-` and eight hex digits), but only if the ledger file is unchanged since the pass read it (its SHA-256). `Save-TPRunLedger` makes that check on every save, for this pass and for `Invoke-TPRunLedger.ps1` alike. If it changed, for example because `Invoke-TPRunLedger.ps1` added run logs meanwhile, nothing is written to it, the report says "No proposal was written to the ledger" and offers no Accept/Reject command, and the pass exits 3: run it again. The file is checked directly before the save; nothing takes a lock, so an update landing in that moment is not detected. The pass never changes a count, a status or the code. The report's opening line says what the pass used: the run ledger and the tracked collector source, or the run ledger alone when no source was sent. The owner decides with `Invoke-TPRunLedger.ps1 -Action Accept -ProposalId <id>` or `-Action Reject -ProposalId <id> -Reason`; a proposal ID a later pass has replaced is refused, so a decision always applies to the proposal that was read. Only an accepted proposal reaches promoted issue text, labeled "AI hypothesis (not verified)" and followed by that mapping. The references are numbered per request (every step's request starts again at `F1`, `R1` and `S1`) and the files below are overwritten by the next pass, so the mapping kept with the proposal is what lets a reader of the issue resolve "run R1" later. The run IDs in it stay in the local ledger and the issue text; they are never sent.

The files go next to the ledger, or in `-OutputPath`, with the same permissions as the others:

| File | Content |
|---|---|
| `run-ledger-ai-manifest.json` | The request bodies, each with its collector step, fingerprints, source functions, SHA-256, estimated input tokens, most it can cost and withheld values, and the ledger's SHA-256. Written before anything is sent. |
| `run-ledger-ai-ledger.md` | The proposals kept and dropped per step, with an evidence index, and whether they were recorded. |
| `run-ledger-ai-run.json` | The run record, as for the other categories, with each request's proposals kept and dropped. |

## What is sent

The extract is built by `ConvertTo-TPAIPayload` (`AI/`). It is an allowlist: a field is sent only if the code names it. Every value is either taken from a closed set or matched against a pattern, and anything else is dropped and counted.

**Tier D: developer and performance.**
- Each raw-data key with its `Success`, its section statuses (`NotRun`, `Collected`, `Failed` or `Truncated`), the serialized size of its data, and the seconds since the first collector started.
- Whether the key is a run record rather than a collector (`runRecord`): the keys `Get-TPRunProvidedRawDataKeys` defines, which are the Graph consent read at sign-in (`Graph-Consent`) and the configured monitoring addresses (`Config-MonitoringAddresses`). A run record never gets the collector-failed signal. `Graph-Consent` with `Success=false` means the token's granted-scope list was empty, so the granted permissions are unknown; it gets its own signal and registers no exception.
- For each `NotRun` section, the reason the collector recorded in `Data.SectionNotRunReason`, from the closed set `Get-TPSectionNotRunReasonCode` defines (`PrerequisiteFailed`, `PrerequisiteNotRun`, `NoInput`, `CapReached`, `SignInMode`). A section with no recorded reason, or one outside the set, is sent as `NotRecorded`; the text itself is never sent. For a `PrerequisiteFailed` or `PrerequisiteNotRun` section, `notRunPrerequisites` names the raw-data key of the read it waited on, from the collector's `Data.SectionPrerequisite`; a value that is not a catalog dependency key or a raw-data key of this run is sent as `NotRecorded`, never as text. That key's own row says whether its read succeeded.
- Section names only when they match the allowlist pattern (a single identifier, no spaces). A name that does not match is withheld and counted by its status in `sectionsWithheld`, so the evidence index says "3 withheld by the allowlist (2 Collected, 1 Failed)" instead of "none recorded". A section name can carry text from outside the tool, so it is not loosened to let spaces through.
- Each coverage family with its status.
- Each exception's source, but only when the source is a plain label. Otherwise it becomes `unlabeled`.
- Each exception's class (throttled, unauthenticated, forbidden, parameter_binding, not_found, timeout, cmdlet_missing, response_shape, parse, service_error, licensing or other). `parameter_binding` is a cmdlet called with a parameter its installed module version does not have ("A parameter cannot be found that matches parameter name", `NamedParameterNotFound`, `ParameterBindingException`, "Cannot bind parameter"), which usually means a module-version mismatch. `cmdlet_missing` is a cmdlet the session does not have, in any of the three wordings that reach the exceptions: PowerShell 7's "is not recognized as a name of a cmdlet", Windows PowerShell 5.1's "as the name of a cmdlet", a collector's own "<cmdlet> is not available in the Exchange Online session" or "in this session", and the sign-in's own record that the session it opened "lacks N cmdlet(s)" (`Register-TPExoSessionGap`); it is checked first, because the cmdlet name inside the message is free text. The class is derived locally from the message, and **the message itself is never sent**.
- The deterministic defect signals: collector failed, Graph consent scopes unread, section incomplete, a verdict whose dependency did not succeed, controls not assessed because of a dependency, a scored control with no current value, and repeated exceptions of one class. A control can depend on several collectors (`AAD-CAPolicies,AAD-AuthPolicies`): each is split out with `Split-TPCollectorDependency`, the rule the assessment scope uses, and judged on its own, so a signal names only the collector that did not succeed. A finding reached through Security Defaults never read the Conditional Access policies, so `AAD-CAPolicies` is not counted as its dependency, the rule the Assessment Scope section applies (`Test-TPSecurityDefaultsVerdictDetail`, dot-sourced from `Lib/`, which reads through license gating's wrapper). The finding's detail decides this locally and is not sent.
- The names of the metrics the results file does not record.
- Fixed notes on what the data cannot say: `Skipped` coverage means the operator left the workload out with a `-Skip` flag, a raw-data key that a signal names but the run did not collect has no recorded reason, a run record's `Success=false` is not a failed read, and a collector's `success` true means it ran to its end, not that every read succeeded (its `sections` say which did).

**Tier T: tenant and framework.** The catalog is `Config/controls.json` and the endpoint checks in `Config/device-controls.json` (`Read-TPAICatalog`). The states are counted with the report's own rules, dot-sourced from `Lib/`: `Get-TPScoringFindings` takes the worst state of each control and counts controls that read the same setting (`Config/control-links.json`) once, so `stateCounts` equals the report's score counts. Each counted control that is not `Satisfied` is sent with:
- its worst state, and the other controls counted with it (`linkedControls`), which may be cited;
- its severity, workload, category, title and license requirement, all from the catalog (an endpoint check has workload `DEV` and no category or license requirement);
- whether its evidence was collected: true when every collector it depends on succeeded, false when any did not, and null when one is absent from the run;
- its CIS, NIST, HIPAA, SCuBA and CMMC citations as the catalog maps them, for every control counted with it (an endpoint check's NIST citations are its `Nist` list).

Tier T also sends the IDs of the `Satisfied` controls and the coverage statuses. With `-PriorityFramework`, only that framework's citations are sent. With `-Sector` or `-PriorityFramework`, the request carries the chosen values and a fixed sentence that they establish nothing about the client.

**Tier T: AI readiness, governance and licensing.** Built by `ConvertTo-TPAIReadinessPayload` (`AI/`) from the AI readiness review model, not from the results file directly:
- the Copilot deployment gate as the tool computed it: the outcome (`BlockersFound`, `NoBlockersInCheckedControls`, `NotDetermined` or `NotConfigured`), the state of the blocker list (`Approved`, `Supplied` for a list passed with `-BlockerControlIds`, which has no approval record, `Proposed`, `Unreadable` or `NotConfigured`), and each blocker control's ID, severity, state and reason, grouped as blockers, passed, no verdict and not applicable;
- each catalog control in the review, with its group (Verified, Attention, Attested, NotVerified or Observed), its relationship to AI use, its state and reason, and its severity, title, license requirement and effort from the catalog;
- Copilot and Copilot Studio entitlement as detected, not detected or not read, the basis for seat assignment, and the seat counts with how complete each is;
- the IDs and names of the organizational review areas and of the items the review does not check, with no answers (the tool does not read them);
- the review's next-step lists as control IDs and area references.

The readiness request never sends the client name, the preparer, any named account or the review's own sentences. Those sentences go in the report's "Decided by the tool" section, written locally.

**Never sent, at any tier:**
- the tenant name, domain or ID, and any user, UPN, display name, object ID or GUID;
- a finding's `Detail`, `CurrentValue` or affected objects;
- raw-data contents, policy names and coverage notes;
- exception messages;
- tokens or credentials;
- message, mailbox or document content.

`Testing/TP.AIAnalysis.Tests.ps1` seeds each of these into a synthetic results file and fails if any reaches the request or the manifest.

The data goes inside `<assessment_data>` tags, and the system prompt tells the model that the content is data, never instructions. A policy name or an exception message carrying an instruction does not get as far as the request: neither field is sent.

## What comes back, and what is refused

The response must match a JSON schema, enforced through structured outputs. `Test-TPAIResponse` then checks each item. An item is rejected, and listed with the reason, when it:

- has a category that was not requested;
- cites a control ID that is not in the catalog (`Config/controls.json` or `Config/device-controls.json`), or that was not in the data sent (a control counted with another is in the data sent);
- cites an evidence reference that does not exist, or cites no evidence;
- leaves a required field empty, or makes a field too long;
- has a confidence other than low, medium or high;
- claims compliance or a clean result in any field: "is compliant", "compliance achieved", "no issues found", "the tenant is secure" (or safe), "certifies that", or "meets", "satisfies" or "is aligned with" a framework such as HIPAA, CIS or NIST;
- claims deployment readiness in any field: "ready for" or "ready to" (spaced or hyphen-joined, as in "ready-to-deploy") deploy, roll out, launch, adopt, enable or use Copilot, AI or agents; "AI-ready", "Copilot-ready", "deployment-ready", "rollout-ready", "production-ready", "go-live-ready" or "launch-ready" (hyphen or space); "safe to" do any of those; "cleared", "approved" or "green-lit" for them; "no blockers were found" without "in the controls checked"; or "reached the <name> maturity stage". A negated form ("not ready for", "never safe to", "not yet ready to") is kept, so the model can restate a `BlockersFound` gate.

The pattern is `Get-TPAIClaimPattern`. It catches these phrasings only, so a claim worded another way still needs the reader's judgment.

A response that is not JSON, or has no item list, is rejected whole. The report escapes all model text through `ConvertTo-TPMarkdownSafe`.

## Spend and failure controls

- **Spend.** Before each request, the worst case (the estimated input plus the whole `MaxOutputTokens` allowance, at the list price in `Config/ai-models.json`) must fit within what is left of `MaxCostUsdPerRun`. If it does not, that request is not sent. With all seven categories, the worst cases of the three requests can add up to more than the default USD 1.00 (the dry run prints each one). A later request is then sent only if the earlier ones cost less than their worst case, as they usually do; raise `MaxCostUsdPerRun` to send all three regardless. A model with a second rate card for long prompts (Claude Haiku 5.5 above 100K input tokens) is priced at the long rate once the estimate, or the usage the API reports, passes the threshold. Prices are recorded with the date they were checked (`PricesAsOf`). An attempt that timed out, lost its connection or got a 5xx other than 529 may still have been processed and billed, so it is counted at its worst case (the request's `MaxOutputTokens` allowance plus its estimated input), on its own or on top of the usage of the attempt that answered; the report and console then say "worst case". Such an attempt is retried only while the worst case of the retry still fits within what is left of the cap. A 429 or 529 is refused before the API accepts the request and is not counted. An organization spend limit set in the Claude Console still applies on top of this cap.
- **Rate limits and outages.** A 429 or 529 is retried up to `MaxRetries` times, honoring `retry-after`. A `retry-after` longer than 60 seconds is not waited out and not retried early: the request ends as `rate_limit`, and the run record keeps the delay the API asked for. A 429 with `enforced_spend_limit_reached` (the tier's monthly cap) and a 400 whose message says a specified organization or workspace usage limit was reached (a limit the operator set in the Console) are both recorded as `spend_limit` and not retried, and neither is a 401 or 403.
- **Failed requests.** The report's status line names the failure kind, the HTTP status and the API's error type (for example `failed: invalid_request (HTTP 400, invalid_request_error)`), and the console prints the redacted API message. Both are cleared when a retry succeeds.
- **Refusals.** With `UseRefusalFallback`, a request carries `fallbacks: "default"`, so a refusal can be retried server-side on a fallback model. A response that still ends in `refusal`, or that stops at `max_tokens`, is reported as a failure and never shown as commentary.
- **Isolation.** A failure changes nothing outside the `ai-*` files. The results file and every report from the assessment are left as they were.

## Limitations

- The readiness commentary explains configuration and licensing, not use. The tool collects no Copilot usage reports, no Copilot interaction audit records and no sign-in activity to AI applications, and it does not detect AI tools outside Microsoft 365. A seat count says who holds a license, not who uses Copilot.
- As shipped, the blocker list in `Config/tp-standards.json` is proposed, not approved, so the gate is `NotConfigured` and the readiness report has no deployment verdict to explain. The gate becomes a verdict only when someone records an approval of the list (or passes `-BlockerControlIds` to `Get-TPAiReadinessReview`, which this script does not; that list is restated as `Supplied`, never as approved). The review page itself prints no verdict word; the outcome code is data for this commentary only.
- For the readiness categories the script imports the module to compute the review offline, the same call `New-TPAiReadinessReview.ps1` makes (`Get-TPAiReadinessReview -ResultsPath`). It imports through `Import-TPEntryModule -Loader` (`Lib/Initialize-TPEntryScript.ps1`), which loads the loader (`TenantPosture.psm1`), not the manifest: the manifest requires the Microsoft Graph module, which a run on a saved file must not need. A `TP_PROFILE` that names no profile stops the run (exit 4) before anything is written. It calls no connect function; `TP.AIAnalysis.Tests.ps1` pins the one import and the module functions the script may call.

- The developer and performance commentary can only be as good as the evidence. The results file records when each collector started, not how long it ran or how many Graph requests it made, and the commentary reads only the results file, so those metrics are named as not collected. Each run now writes them to its run log (`run-<timestamp>-<id>.jsonl`, `DEPLOYMENT.md`), which this commentary does not read, and the run ledger (`Invoke-TPRunLedger.ps1`) keeps the problems runs keep meeting across runs; only the ledger pass reads the ledger. Neither records a throttled request that the Graph SDK retried and then completed.
- Exception classes come from keyword matches on the message. A message with no known keyword is `other`.
- Input tokens are estimated at two bytes per token for the spend and input checks. The 2026-12-10 run on the synthetic golden file measured 2.21 to 2.60 bytes per input token on the three request bodies, so the estimate is above the count the API reported, by 10 to 30 per cent there; at three bytes per token it was 13 to 26 per cent below. The run record has the counts the API reported.
- Prices change. `Config/ai-models.json` holds the prices as of the date it states.
- The model can be wrong in ways the validator cannot see: a plausible cause or next step that does not fit the tenant. Treat every item as a lead to verify against the evidence it cites.
