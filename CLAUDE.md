# TenantPosture Tool — Claude Code Project Context

**GitHub:** https://github.com/Blackvectra/TenantPosture
**Version:** 4.14.3
**Language:** PowerShell 7.6 or later (the module floor: `PowerShellVersion` in `TenantPosture.psd1` and `#Requires -Version 7.6` in every file; on 7.6 the Exchange module must be 3.10.0 or later, see `Get-TPExoModuleFloor`). The one exception is `Device/`, which is Windows PowerShell 5.1.
**Purpose:** Read-only Microsoft 365 security assessment framework for MSP multi-tenant environments.

This file is the always-loaded core: what the tool is, the honesty principles every change must respect, the coding standards and the security rules. Topic rules live in `docs/agent/`; the topic map below says when to read each one.

## What This Tool Does

TenantPosture runs agentlessly against any Microsoft 365 tenant, collects security configuration data via Microsoft Graph and Exchange Online PowerShell, evaluates every control in `Config/controls.json` against a license-aware baseline, and produces an interactive HTML report with executive summary, compliance matrix, attack scenario analysis, and NRG services pitch. It is a read-only assessment — it never modifies tenant configuration.

The entry points: `Invoke-TPAssessment.ps1` runs against a single tenant interactively. `Start-TPViewer.ps1` (the local report viewer), `Register-TPTenant.ps1` (one-time onboarding of the read-only app) and `Invoke-TPDistributionListAssessment.ps1` (the Exchange-only distribution-list scan) are its former `-Web`, `-RegisterApp` and `-DistributionListsOnly` modes; those switches forward to them for one release, and every entry script resolves its output folder and imports the module through `Lib/Initialize-TPEntryScript.ps1`. `Invoke-TPBatchAssessment.ps1` runs against all clients defined in `Config/clients.json` sequentially using GDAP delegated access, producing per-client reports and a batch summary. `Invoke-TPSignInTriage.ps1` (v4.12.0) runs admin-scope sign-in IoC triage to rank likely-compromised users. `Invoke-TPEmailAssessment.ps1` (v4.12.0) runs a per-user mailbox incident-response deep-dive. `Compare-TPTenantBaseline.ps1` is a standalone offline tool, not an assessment: it compares two tenants' results JSON files against the NRG Security Baseline and connects to nothing. `New-TPFleetDashboard.ps1` (every client's saved runs on one page), `New-TPRemediationProof.ps1` (a proof-of-fix certificate from two runs of one tenant) and `New-TPDriftReport.ps1` (what got worse since the previous run of one tenant, for scheduled monitoring; its exit codes 5 and 6 are its own, documented in the script) are offline in the same way. `Invoke-TPRunLedger.ps1` is offline too: it reads the run logs an assessment writes (`run-*.jsonl`) into a ledger file outside the repository and drafts issue text only for a fingerprint the owner promotes (ADR 0002, decision 6). Every script that reads saved files and connects to nothing (these five, the other `New-TP*.ps1` views and reports, `Get-TPBaselinePlan.ps1`, `Get-TPControlStatus.ps1` and the `Import-TP*Questionnaire.ps1` scripts) imports the module through `Import-TPEntryModule -Loader` (`Lib/Initialize-TPEntryScript.ps1`), which loads `TenantPosture.psm1` rather than the manifest, so they need no Graph module; `TP.ProfileConsistency.Tests.ps1` holds each to it. `Invoke-TPAIAnalysis.ps1` is the optional AI commentary on a saved results file (ADR 0002, `docs/TP-AI-COMMENTARY.md`): off unless a configuration outside the repository enables it, the operator's own Anthropic key, an allowlisted extract built by `AI/ConvertTo-TPAIPayload.ps1`, and one of the two callers of `api.anthropic.com` in the repository; the other is `tools/Invoke-TPCodeReview.ps1`, a development-time review of the repository's own source that reads no tenant data (`docs/TP-AI-CODE-REVIEW.md`). It loads `AI/` and the `Lib/` helpers it needs (escaping, the file writer, the profile path, `Initialize-TPEntryScript.ps1` for its output folder and module import, and the report's counting rules: field read, control links, scoring and the dependency split), so its counts are the report's; only for its readiness categories does it import the module, through `Import-TPEntryModule -Loader`, which imports the loader (`TenantPosture.psm1`) rather than the manifest, whose RequiredModules include the Graph module, to compute the AI readiness review offline (`Get-TPAiReadinessReview`, whose Copilot deployment gate the model restates and never decides), and it calls no connect function. Its output is advisory (view-not-verdict).

The v4.12.0 Email-IR mode lives in the top-level `Email-IR/` subtree (`Lib/`, `Collectors/`, `Evaluators/`, `Publishers/`, `Testing/`), auto-loaded by the psm1 `$loadOrder`. Its evaluators use `EMAIL-*` and `SIGNIN-*` control IDs and are not in `Config/controls.json` — they are heuristic IoC checks, not baseline controls.

Controls span 9 workloads: Azure AD / Entra ID (AAD), Exchange Online (EXO), Defender for Office 365 (DEF), Microsoft Teams (TMS), SharePoint Online (SPO), Purview / Compliance (PVW), Microsoft Intune (INT), Power Platform (PPL) and Email Auth DNS (DNS). Counts are not written here, because a hand-typed count goes stale with every new control; read them from the catalog: `(Get-Content Config/controls.json -Raw | ConvertFrom-Json).controls | Group-Object Workload, Severity`.

## Repository Layout

The directories are the source of truth for file names; list them rather than trusting a written inventory.

- Repository root: the entry points (`Invoke-TPAssessment.ps1`, `Start-TPViewer.ps1`, `Register-TPTenant.ps1`, `Invoke-TPDistributionListAssessment.ps1`, `Invoke-TPBatchAssessment.ps1`, `Invoke-TPBatchSignInTriage.ps1`, `Invoke-TPSignInTriage.ps1`, `Invoke-TPEmailAssessment.ps1`, the offline `New-TP*.ps1` / `Compare-TPTenantBaseline.ps1` / `Invoke-TPRunLedger.ps1` scripts, and `Sync-TPClientRegistry.ps1`, which fills `clients.json` from GDAP), `TenantPosture.psm1` (loader that dot-sources the subdirectories in its `$loadOrder`) and `TenantPosture.psd1` (manifest; its `FunctionsToExport` is the module's only export list).
- `Lib/`: shared helpers: module state (`Add-TPFinding.ps1`: findings, raw data, coverage, `Clear-TPState`), connections, licensing, scoring, views and their models, escaping and safe file writing.
- `Collectors/`: one folder per workload (`AAD/`, `EXO/`, `DNS/`, `Teams/`, `SharePoint/`, `Intune/`, `Purview/`, `PowerPlatform/`, `Device/`, `AI/`, `Azure/`); each collector sets one or more raw-data keys. The Defender for Office 365 collector reads Exchange cmdlets and lives in `EXO/`; the Defender for Endpoint device-count collector (context on INT-2.1) lives in `Intune/`; the Azure Resource Manager collector (Microsoft Sentinel and Azure Monitor, for AAD-10.3 and PVW-3.1) lives in `Azure/`.
- `Evaluators/`: one function per `EvaluatorFunction` in `Config/controls.json`, grouped by workload or topic file; count functions from the code, not from prose.
- `Publishers/`: one publisher per deliverable (HTML report, Markdown summary, XLSX matrix, delta, playbook, views).
- `Config/`: `controls.json` (validated by `schema/controls.schema.json`), `frameworks.json`, `clients.json` (tracked sample), `branding.psd1` and `profiles/`, and the catalogs the views and judgments read.
- `Email-IR/`: the incident-response mode (`Lib/`, `Collectors/`, `Evaluators/`, `Publishers/`, `Testing/`).
- `Device/`: the endpoint compliance script (Windows PowerShell 5.1). `Mcp/`, `Web/`, `Onboard/`, `Apply/`, `Cloud/`: the MCP server, the web viewer's assets, tenant onboarding (app registration, managed-identity grants and the custom Azure role definition), the write-mode baseline scripts and the Azure Automation runbook, each outside the read-only module load.
- `AI/`: the optional Claude API layer, dot-sourced by its two callers and not in the module's `$loadOrder`: configuration and key lookup, the HTTP call, the allowlisted payloads and report of the AI commentary (`Invoke-TPAIAnalysis.ps1`, including its run-ledger proposals pass), and the source guard, request builder and result reader of the code review (`tools/Invoke-TPCodeReview.ps1`). Neither sends anything unless a configuration outside the repository enables it (the review's offline Plan reads none). Not to be confused with `Collectors/AI/`, the assessment's Microsoft 365 Copilot collector.
- `Testing/`: Pester suites. `tools/`: CI gates and helpers, and the development-time code review (`Invoke-TPCodeReview.ps1`, `docs/TP-AI-CODE-REVIEW.md`). `docs/agent/`: the topic rules for agents.

## Data Flow

`Connect-TPServices` establishes Graph (the read scopes listed in `docs/agent/collection-and-evaluation.md`) plus EXO, Teams (optional), and IPPSSession (optional). Collectors run first and populate module-scope raw data using `Set-TPRawData` with a key per workload. Each result object has `CollectorId`, `CollectedAt`, `Success`, and `Data`. Evaluators read raw data using `Get-TPRawData` and write findings using `Add-TPFinding` with states of `Satisfied`, `Gap`, `Partial`, `NotApplicable`, or `Error`. Publishers consume findings via `Get-TPFindings`, score them through `Get-TPCoverageScore` over `Get-TPScoringFindings` (one worst-state finding per control) with the maturity label from `Get-TPMaturityTier`, judge the NRG baseline through `Get-TPBaselineCompliance`, and produce the HTML report and JSON export.

In `Invoke-TPAssessment.ps1` these steps are the script-local phase functions `Invoke-TPConnectPhase`, `Invoke-TPCollectPhase`, `Invoke-TPEvaluatePhase` and `Invoke-TPPublishPhase`; each takes every input as a parameter (`TP.AssessmentPhases.Tests.ps1` fails on one read from the surrounding script). The raw-data key each collector sets is listed in `docs/agent/collection-and-evaluation.md`.

## Module State

All state is module-scope and cleared between batch clients by `Clear-TPState`, which resets four variables: `TPFindings` (List of hashtable), `TPRawData` (Dictionary), `TPCoverage` (Dictionary), and `TPExceptions` (List of hashtable). `Clear-TPState` must be called between batch clients or raw data from one client bleeds into the next client's evaluation.

## Honesty Principles

These cross-cutting rules recur through every topic doc. Each is defined once here; topic docs apply them.

1. **Empty-is-not-clean.** An empty list is "found nothing" only when the read completed. A collector with independent sub-queries publishes `Data.SectionStatus` (`NotRun` / `Collected` / `Failed`, plus `Truncated` where a cap applies), and an evaluator about to conclude `Satisfied` from an empty list consults it first and reports `NotApplicable` when the section did not complete. Collectors wrap each sub-query in its own `try/catch` and set `Success = $true` regardless, so `Success` cannot tell "found nothing" from "query failed". Reading an empty list as compliance is the highest-consequence class of bug this tool can have (it gave false clean bills of health on the BEC exfiltration, persistence and tenant-takeover controls). Absent `SectionStatus` is treated as collected so replayed older results JSON keeps its previous behavior.
2. **Not-read-is-not-a-pass (absence of evidence is never evidence).** `$null`, an omitted property, a failed lookup, a license profile with no SKU data and a results file from before a field existed all mean "unknown", never the safe value, never "disabled", never "unlicensed". Unknown is NotApplicable / not assessed with its citations kept, and a signal is consulted only when positively present.
3. **Unassessed-is-named.** NotApplicable leaves the denominator, so a control that silently stops producing a verdict raises the score. Every unscored control lands in exactly one `Get-TPAssessmentScope` bucket, a finding that was not collected says why, and the maturity label is provisional while evidence is incomplete.
4. **View-not-verdict.** A view (scope, baseline, CA view, checklists, SSP, HIPAA, BOD 25-01, AI readiness, change impact, comparisons, fleet, proof of fix) creates no finding, changes none and moves no score; a test pins it.
5. **Advisory-never-claims.** A control with no programmatic check emits `NotApplicable`, never `Satisfied` or `Partial` (Partial is worth 0.5). Deliverables never say "compliant", "no issues found" or "safe"; an attested or declared answer is labeled as such and kept out of tool-verified counts.
6. **Parse-the-real-shape.** Judge the shape the API actually returns: classification is tri-state (`External`/`Internal`/`Unresolved`) rather than boolean, nested reads go through `Get-TPNestedProperty`, collections are read to the last page, strings are never `[bool]`-cast, and fixtures carry raw API shapes, never derived fields.
7. **Judge-what-is-audited.** A control judges the setting its benchmark item audits and what Microsoft documents the setting to mean, every component of its expected state, and on who is actually protected (assigned, enforced, all users, all applications), never that a policy exists or a name suggests it. A comment or test that states what a Microsoft setting means cites the Microsoft Learn page and quotes it; an unsourced claim of meaning is a review finding (a Block-only legacy-authentication rule, defended by an uncited comment, contradicted Microsoft's own page and gave a client a false Critical).
8. **Licensed-but-unconfigured-is-a-Gap.** Partial is only for configuration that is genuinely part-way; not licensed is not scored (license gating), and unknown licensing blocks nothing (owner's decision, `docs/agent/licensing.md`).
9. **State-the-evidence.** A conclusion states whose activity it describes, what evidence supports it and how complete that evidence is; a truncated or partly failed read can support a finding but never a "nothing found".
10. **One-definition.** A rule that two places need (worst-state order, domain name, control-ID pattern, product name, Markdown escape, PowerShell literal, status names) lives in one function and every caller uses it; a second definition is how two meanings of "valid" ship.

## Coding Standards

Every script file requires a header block with `#Requires -Version 7.6` (the manifest's `PowerShellVersion`; `TP.Security.Tests.ps1` holds every file to it), the filename, a one-line purpose statement, the data keys set or consumed, and the Graph scopes or cmdlets required.

All functions use `[CmdletBinding()]`. All data structures that get serialized use `[ordered]` hashtables. All external API calls use `ErrorAction Stop` and are wrapped in `try/catch` with `Register-TPException`. `Write-Host` is never used in collectors or evaluators — use `Write-Verbose` only. No hardcoded credentials, tenant IDs, or domain names in code. Exit codes are 0 for success, 1 for auth failure, 2 for no findings, 3 for partial collection, 4 for fatal error.

Every collector must initialize a result object with `CollectorId`, `CollectedAt`, `Success` set to `false`, and a `Data` block; execute API calls inside `try/catch`; set `Success` to `true` on completion; call `Set-TPRawData`; and call `Register-TPCoverage`.

Every evaluator must guard against missing data as its first action. If `Get-TPRawData` returns null or `Success` is false, register `NotApplicable` and return immediately. Never allow a null reference to propagate into evaluation logic. `Add-TPFinding` accepts `ControlId`, `State`, `Category`, `Title`, `Severity`, `Detail`, `FrameworkIds`, `CurrentValue`, `RequiredValue`, `Remediation` (NOT `RemediationSteps` — that parameter does not exist), and `AffectedObjects` (structured per-finding objects, e.g. recipient warn-lists or flagged inbox rules).

**PowerShell pitfalls and spelling.** StrictMode field reads, assignment traps, case-insensitive variable names and US spelling are in [docs/agent/powershell-standards.md](docs/agent/powershell-standards.md); read it before writing or reviewing PowerShell.

**Tests and gates.** Judge the suite with `tools/Invoke-TPTestGate.ps1`, never Pester's `FailedCount`: a container that fails discovery runs nothing and reports no failures. The security analysis runs with `-IncludeSuppressed`, so fix the code rather than adding `[SuppressMessage()]`; InjectionHunter findings are fixed or reviewed into `tools/injection-baseline.json` with a reason. CI installs modules only through `tools/Install-TPPinnedModule.ps1` (version and SHA-256 from `tools/pinned-modules.psd1`). Details: `docs/agent/ci-security.md`.

**Documentation maintenance.** A change that alters behavior, a parameter, a configuration file, a control, a permission, a count or a claim updates the documents that describe it in the same change, and every pull request checks `README.md`. Identify them first: `./tools/Find-TPAffectedDoc.ps1 -Base <the pull request's base branch>` lists `README.md` and every tracked Markdown file that names a changed function or control ID, or a parameter or permission the code gains or loses (`-IncludeFileOnly` adds the files that name only a changed script or configuration file, for a behavior change behind an existing name), and says which ones the branch already changed. It only searches: read each listed file against the code, and check every command or example in them against the implementation (`(Get-Command ./<Script>.ps1).Parameters.Keys` parses a script without running it). When no document needs an update, say why in the pull request. Prefer a count a test or command reproduces (`TP.DocAccuracy.Tests.ps1` checks the control, workload, severity, scope, export and suite counts in the README, CLAUDE.md, `docs/agent/` and the other current-state docs it lists, fails a subset "<n> controls" it cannot trace to a computed source, and holds the README's folder layout to the tree; a sentence carrying a `YYYY-MM-DD` date is a dated record and is not checked) or wording that needs no number over another unqualified number that goes stale. Keep permanent definitions free of dated status (dated conditions go in `docs/validation/STATUS-<date>.md` or `CHANGELOG.md`), and leave historical records as written: release notes, dated reviews and roadmaps describe their own time, so a version they name is not a defect. Report the documentation checks actually run and what stayed unverified. When a document and the code disagree, do not edit either to make them match: report whether the code looks defective, the document outdated or the requirement ambiguous, and let the owner decide a consequential case. `/tp-verify` (`.claude/skills/tp-verify/`) reports documentation findings and never edits a document to make verification pass.

## Security Requirements

The tool is **read-only without exception**. No evaluator, collector, or publisher may write to tenant configuration. All Graph calls use GET only, with one documented exception: the Conditional Access What If evaluation (`Invoke-TPCAWhatIfEvaluation`, an evaluation that changes nothing). Azure Resource Manager calls use GET only (`Invoke-TPCollectAzureMonitoring`). All EXO calls use read-only cmdlets only. Any future write capability belongs exclusively in `Apply-TPBaseline.ps1` with mandatory `WhatIf` support. Raw data is stored in module-scope memory only and never written to disk unencrypted. JSON output must not include credentials, tokens, or user PII beyond UPN and display name, and each member account's `department` in `AAD-Users`, which the AI readiness review reads to place accounts in rollout groups (SECURITY.md, "Data the Tool Writes"). The incident-response mode is the documented exception (SECURITY.md, "Data the Tool Writes"): its JSON carries sign-in addresses, geolocation and message metadata because they are the indicators; a phone number is masked to its country code and last two digits (`ConvertTo-TPMaskedPhone`) and a URL's credential-bearing query values and userinfo are redacted (`ConvertTo-TPRedactedUrl`, `Email-IR/Lib/`) at collection, never at render, and `TP.IRDataContract.Tests.ps1` drives the real collectors to prove the raw values never reach the raw data.

## Topic Map

Read the topic doc before changing anything in its area. Each rule lives in exactly one doc.

- Writing or changing a collector or evaluator → [docs/agent/collection-and-evaluation.md](docs/agent/collection-and-evaluation.md)
- Changing the score, the Assessment Scope section, third-party declarations, `-Skip*` flags, control selection or the refused parameter combinations → [docs/agent/scoring-and-scope.md](docs/agent/scoring-and-scope.md)
- Changing Conditional Access judgment, risk policies, emergency-access approval, consent, app permissions or password settings → [docs/agent/identity-conditional-access.md](docs/agent/identity-conditional-access.md)
- Changing license gating, service-plan rules, Security Defaults or Copilot licensing → [docs/agent/licensing.md](docs/agent/licensing.md)
- Changing how an Exchange, Defender for Office 365, Teams or SharePoint setting is read or judged → [docs/agent/exchange-teams-sharepoint.md](docs/agent/exchange-teams-sharepoint.md)
- Changing the Power Platform or Copilot Studio collectors and evaluators → [docs/agent/power-platform-copilot.md](docs/agent/power-platform-copilot.md)
- Changing Intune judgment or the endpoint (`DEV-*`) script, device guide or build standard → [docs/agent/intune-endpoint.md](docs/agent/intune-endpoint.md)
- Changing DNS collection or parsing any network answer → [docs/agent/dns-network.md](docs/agent/dns-network.md)
- Changing the NRG Security Baseline, reason codes, exceptions, plan, sign-in effectiveness or `Compare-TPTenantBaseline` → [docs/agent/baseline.md](docs/agent/baseline.md)
- Changing a report, view or client deliverable → [docs/agent/views-and-reports.md](docs/agent/views-and-reports.md)
- Adding or changing a framework citation, benchmark mapping, `-Framework` selection or profile → [docs/agent/frameworks.md](docs/agent/frameworks.md)
- Changing the report viewer (`Start-TPViewer.ps1`) or the MCP server → [docs/agent/web-and-mcp.md](docs/agent/web-and-mcp.md)
- Changing the distribution-list scan (`Invoke-TPDistributionListAssessment.ps1`) → [docs/agent/distribution-lists.md](docs/agent/distribution-lists.md)
- Changing sign-in triage or Email-IR → [docs/agent/incident-response.md](docs/agent/incident-response.md)
- Writing or reviewing PowerShell (StrictMode, assignment traps, variable case, spelling) → [docs/agent/powershell-standards.md](docs/agent/powershell-standards.md)
- Changing CI, security gates, fuzzing, Python calls, file writing or escaping → [docs/agent/ci-security.md](docs/agent/ci-security.md)
- Changing the batch runner, `clients.json`, tenant onboarding, or reading the roadmap and open items → [docs/agent/batch-and-status.md](docs/agent/batch-and-status.md)

## Control Schema

Each entry in `Config/controls.json` is validated by `Config/schema/controls.schema.json`. Required fields: `ControlId` (workload-prefixed, e.g. `AAD-1.1`), `Title`, `Description`, `BusinessRisk`, `Severity` (`Critical|High|Medium|Low|Informational`), `Workload` (one of AAD, EXO, DEF, TMS, PVW, SPO, INT, PPL, DNS), `Category`, `Automated` (boolean), `CollectorDependency` (the raw-data key the evaluator depends on, or several separated by commas; read them through `Split-TPCollectorDependency`), `EvaluatorFunction` (function name in `Evaluators/`), `Remediation`, `References` (array of framework citations), `LicenseRequirement` (string matched against `Get-TPTenantLicenseProfile` output).

## Graph Scopes

The scope list, its count and the re-consent notes are in [docs/agent/collection-and-evaluation.md](docs/agent/collection-and-evaluation.md#graph-scopes); `Lib/Connect-TPServices.ps1` is the source of truth. A new scope goes into both in the same change, and each client tenant's enterprise app needs admin re-consent for it.

## Batch Mode

`DelegatedOrg` must be the `.onmicrosoft.com` routing domain. Get it from Microsoft 365 Admin Center under Settings then Domains for each client. Get `TenantId` from `https://login.microsoftonline.com/domain/.well-known/openid-configuration` — the GUID in the issuer field is the TenantId. Every other `clients.json` rule is in `docs/agent/batch-and-status.md`.

## Environment

**Network equipment is out of scope and is not on the roadmap** — the internal network is frequently not managed by whoever runs the assessment, so the tool does not ingest firewall, switch or access-point configuration. The 800-171 boundary requirements (3.13.x) therefore sit among the 69 with no automated evidence and are answered in the SSP answers file as `Inherited` (naming who runs the equipment) or `Not applicable`. Frameworks referenced are NIST SP 800-53r5, NIST CSF 2.0, MITRE ATT&CK Enterprise, CIS Microsoft 365 Foundations Benchmark v7.0.0 (the edition `Config/frameworks.json` and `Config/framework-baselines/cis-m365-v7.0.0.txt` encode), CISA SCuBA, and CISA BOD 18-01. Each assessment run also writes a run log, `.\output\run-<yyyyMMdd-HHmmss>-<id>.jsonl` (`Lib/Write-TPRunEvent.ps1`): one event per line, flushed as it happens, with phases, collectors, durations, statuses, Graph request counts and the exit code, and never a tenant, an account or exception text; the results file's `Metadata.RunId` and `RunLog` name it. Exception messages stay in the results JSON's `Exceptions` array. Assessment output goes to `.\output\<tenant>-<yyyyMMdd-HHmmss>-results.json` (flat, no per-tenant folder; `<tenant>` is the first label of the connected tenant domain). Batch summary goes to `.\output\batch-summary-timestamp.md`. Email-IR output goes to `.\output\<user>\` and triage to `.\output\IR-Triage\`.

## Common Tasks

**To add a new control:** add the entry to `Config/controls.json` with all required fields including `LicenseRequirement`, add the evaluator function to the appropriate file in `Evaluators/`, verify the function name matches `EvaluatorFunction`, verify the collector sets the data key referenced by `CollectorDependency`, and add the new function name to `FunctionsToExport` in `TenantPosture.psd1`, the module's only export list (the psm1 reads it at import; `TP.ExportSync.Tests.ps1` fails if a second list comes back).

**To add a new client:** get the `TenantId` from the OpenID configuration endpoint, confirm the `.onmicrosoft.com` routing domain from M365 Admin Center, add the entry to `clients.json`, and set Skip flags based on the client's license tier — set `SkipPurview` and `SkipPowerPlatform` for Business Standard clients (`SkipAzure` is optional: it skips the Azure Resource Manager read, and in a delegated run the extra sign-in it may need). Test sequence before first full run: run with `-WhatIf` first, then `-OnlyClient <one client domain> -JsonOnly`, then full batch.

**To debug a collector:** run `-JsonOnly`, open the output JSON, find the collector key under `RawData`, check the `Success` field and `CollectedAt` timestamp, and check the `Exceptions` array for registered errors.

**To debug a wrong evaluator result:** confirm what raw data key it reads, verify the collector set `Success` to `true`, and inspect the specific fields the evaluator accesses against the actual collected data. Evaluators must never crash on missing fields — use null-conditional operators or explicit null checks throughout.

## Agent skills

### Issue tracker

Issues live in this repo's GitHub Issues; never put client data in one. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.
