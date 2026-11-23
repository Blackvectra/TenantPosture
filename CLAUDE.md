# TenantPosture Tool — Claude Code Project Context

**GitHub:** https://github.com/Blackvectra/TenantPosture
**Version:** 4.14.3
**Language:** PowerShell 7.0+ (the module floor; Exchange Online and Purview sessions need 7.4 or later, see `Get-TPExoModuleFloor`)
**Purpose:** Read-only Microsoft 365 security assessment framework for MSP multi-tenant environments.

This file is the always-loaded core: what the tool is, the honesty principles every change must respect, the coding standards and the security rules. Topic rules live in `docs/agent/`; the topic map below says when to read each one.

## What This Tool Does

TenantPosture runs agentlessly against any Microsoft 365 tenant, collects security configuration data via Microsoft Graph and Exchange Online PowerShell, evaluates 254 controls against a license-aware baseline, and produces an interactive HTML report with executive summary, compliance matrix, attack scenario analysis, and NRG services pitch. It is a read-only assessment — it never modifies tenant configuration.

The entry points: `Invoke-TPAssessment.ps1` runs against a single tenant interactively. `Invoke-TPBatchAssessment.ps1` runs against all clients defined in `Config/clients.json` sequentially using GDAP delegated access, producing per-client reports and a batch summary. `Invoke-TPSignInTriage.ps1` (v4.12.0) runs admin-scope sign-in IoC triage to rank likely-compromised users. `Invoke-TPEmailAssessment.ps1` (v4.12.0) runs a per-user mailbox incident-response deep-dive. `Compare-TPTenantBaseline.ps1` is a standalone offline tool, not an assessment: it compares two tenants' results JSON files against the NRG Security Baseline and connects to nothing. `New-TPFleetDashboard.ps1` (every client's saved runs on one page) and `New-TPRemediationProof.ps1` (a proof-of-fix certificate from two runs of one tenant) are offline in the same way.

The v4.12.0 Email-IR mode lives in the top-level `Email-IR/` subtree (`Lib/`, `Collectors/`, `Evaluators/`, `Publishers/`, `Testing/`), auto-loaded by the psm1 `$loadOrder`. Its evaluators use `EMAIL-*` and `SIGNIN-*` control IDs and are not in `Config/controls.json` — they are heuristic IoC checks, not baseline controls.

254 total controls across 9 workloads: Azure AD / Entra ID (AAD, 68), Exchange Online (EXO, 38), Defender for Office 365 (DEF, 28), Microsoft Teams (TMS, 28), SharePoint Online (SPO, 25), Purview / Compliance (PVW, 18), Microsoft Intune (INT, 18), Power Platform (PPL, 21), Email Auth DNS (DNS, 10). Severity breakdown: 13 Critical, 106 High, 94 Medium, 41 Low.

## Repository Layout

The directories are the source of truth for file names; list them rather than trusting a written inventory.

- Repository root: the entry points (`Invoke-TPAssessment.ps1`, `Invoke-TPBatchAssessment.ps1`, `Invoke-TPBatchSignInTriage.ps1`, `Invoke-TPSignInTriage.ps1`, `Invoke-TPEmailAssessment.ps1`, the offline `New-TP*.ps1` / `Compare-TPTenantBaseline.ps1` scripts), `TenantPosture.psm1` (loader that dot-sources the subdirectories in its `$loadOrder`) and `TenantPosture.psd1` (manifest; its `FunctionsToExport` is the module's only export list).
- `Lib/`: shared helpers: module state (`Add-TPFinding.ps1`: findings, raw data, coverage, `Clear-TPState`), connections, licensing, scoring, views and their models, escaping and safe file writing.
- `Collectors/`: one folder per workload (`AAD/`, `EXO/`, `DNS/`, `Teams/`, `SharePoint/`, `Intune/`, `Purview/`, `PowerPlatform/`, `Device/`); each collector sets one or more raw-data keys. The Defender collector reads Exchange cmdlets and lives in `EXO/`.
- `Evaluators/`: one function per `EvaluatorFunction` in `Config/controls.json`, grouped by workload or topic file; count functions from the code, not from prose.
- `Publishers/`: one publisher per deliverable (HTML report, Markdown summary, XLSX matrix, delta, playbook, views).
- `Config/`: `controls.json` (validated by `schema/controls.schema.json`), `frameworks.json`, `clients.json` (tracked sample), `branding.psd1` and `profiles/`, and the catalogs the views and judgments read.
- `Email-IR/`: the incident-response mode (`Lib/`, `Collectors/`, `Evaluators/`, `Publishers/`, `Testing/`).
- `Device/`: the endpoint compliance script (Windows PowerShell 5.1). `Mcp/`, `Web/`, `Onboard/`, `Apply/`: the MCP server, the web viewer's assets, tenant app registration and the write-mode baseline scripts, each outside the read-only module load.
- `Testing/`: Pester suites. `tools/`: CI gates and helpers. `docs/agent/`: the topic rules for agents.

## Data Flow

`Connect-TPServices` establishes Graph (24 scopes) plus EXO, Teams (optional), and IPPSSession (optional). Collectors run first and populate module-scope raw data using `Set-TPRawData` with a key per workload. Each result object has `CollectorId`, `CollectedAt`, `Success`, and `Data`. Evaluators read raw data using `Get-TPRawData` and write findings using `Add-TPFinding` with states of `Satisfied`, `Gap`, `Partial`, `NotApplicable`, or `Error`. Publishers consume findings via `Get-TPFindings`, score them through `Get-TPCoverageScore` over `Get-TPScoringFindings` (one worst-state finding per control) with the maturity label from `Get-TPMaturityTier`, judge the NRG baseline through `Get-TPBaselineCompliance`, and produce the HTML report and JSON export.

The raw-data key each collector sets is listed in `docs/agent/collection-and-evaluation.md`.

## Module State

All state is module-scope and cleared between batch clients by `Clear-TPState`, which resets four variables: `TPFindings` (List of hashtable), `TPRawData` (Dictionary), `TPCoverage` (Dictionary), and `TPExceptions` (List of hashtable). `Clear-TPState` must be called between batch clients or raw data from one client bleeds into the next client's evaluation.

## Honesty Principles

These cross-cutting rules recur through every topic doc. Each is defined once here; topic docs apply them.

1. **Empty-is-not-clean.** An empty list is "found nothing" only when the read completed. A collector with independent sub-queries publishes `Data.SectionStatus` (`NotRun` / `Collected` / `Failed`, plus `Truncated` where a cap applies), and an evaluator about to conclude `Satisfied` from an empty list consults it first and reports `NotApplicable` when the section did not complete. Collectors wrap each sub-query in its own `try/catch` and set `Success = $true` regardless, so `Success` cannot tell "found nothing" from "query failed". Reading an empty list as compliance is the highest-consequence class of bug this tool can have (it gave false clean bills of health on the BEC exfiltration, persistence and tenant-takeover controls). Absent `SectionStatus` is treated as collected so replayed older results JSON keeps its previous behavior.
2. **Not-read-is-not-a-pass (absence of evidence is never evidence).** `$null`, an omitted property, a failed lookup, a license profile with no SKU data and a results file from before a field existed all mean "unknown", never the safe value, never "disabled", never "unlicensed". Unknown is NotApplicable / not assessed with its citations kept, and a signal is consulted only when positively present.
3. **Unassessed-is-named.** NotApplicable leaves the denominator, so a control that silently stops producing a verdict raises the score. Every unscored control lands in exactly one `Get-TPAssessmentScope` bucket, a finding that was not collected says why, and the maturity label is provisional while evidence is incomplete.
4. **View-not-verdict.** A view (scope, baseline, CA view, checklists, SSP, HIPAA, BOD 25-01, AI use, change impact, comparisons, fleet, proof of fix) creates no finding, changes none and moves no score; a test pins it.
5. **Advisory-never-claims.** A control with no programmatic check emits `NotApplicable`, never `Satisfied` or `Partial` (Partial is worth 0.5). Deliverables never say "compliant", "no issues found" or "safe"; an attested or declared answer is labeled as such and kept out of tool-verified counts.
6. **Parse-the-real-shape.** Judge the shape the API actually returns: classification is tri-state (`External`/`Internal`/`Unresolved`) rather than boolean, nested reads go through `Get-TPNestedProperty`, collections are read to the last page, strings are never `[bool]`-cast, and fixtures carry raw API shapes, never derived fields.
7. **Judge-what-is-audited.** A control judges the setting its benchmark item audits and what Microsoft documents the setting to mean, every component of its expected state, and on who is actually protected (assigned, enforced, all users, all applications), never that a policy exists or a name suggests it.
8. **Licensed-but-unconfigured-is-a-Gap.** Partial is only for configuration that is genuinely part-way; not licensed is not scored (license gating), and unknown licensing blocks nothing (owner's decision, `docs/agent/licensing.md`).
9. **State-the-evidence.** A conclusion states whose activity it describes, what evidence supports it and how complete that evidence is; a truncated or partly failed read can support a finding but never a "nothing found".
10. **One-definition.** A rule that two places need (worst-state order, domain name, control-ID pattern, product name, Markdown escape, PowerShell literal, status names) lives in one function and every caller uses it; a second definition is how two meanings of "valid" ship.

## Coding Standards

Every script file requires a header block with `#Requires -Version 7.0`, the filename, a one-line purpose statement, the data keys set or consumed, and the Graph scopes or cmdlets required.

All functions use `[CmdletBinding()]`. All data structures that get serialized use `[ordered]` hashtables. All external API calls use `ErrorAction Stop` and are wrapped in `try/catch` with `Register-TPException`. `Write-Host` is never used in collectors or evaluators — use `Write-Verbose` only. No hardcoded credentials, tenant IDs, or domain names in code. Exit codes are 0 for success, 1 for auth failure, 2 for no findings, 3 for partial collection, 4 for fatal error.

Every collector must initialize a result object with `CollectorId`, `CollectedAt`, `Success` set to `false`, and a `Data` block; execute API calls inside `try/catch`; set `Success` to `true` on completion; call `Set-TPRawData`; and call `Register-TPCoverage`.

Every evaluator must guard against missing data as its first action. If `Get-TPRawData` returns null or `Success` is false, register `NotApplicable` and return immediately. Never allow a null reference to propagate into evaluation logic. `Add-TPFinding` accepts `ControlId`, `State`, `Category`, `Title`, `Severity`, `Detail`, `FrameworkIds`, `CurrentValue`, `RequiredValue`, `Remediation` (NOT `RemediationSteps` — that parameter does not exist), and `AffectedObjects` (structured per-finding objects, e.g. recipient warn-lists or flagged inbox rules).

**StrictMode.** `Set-StrictMode -Version Latest` is active module-wide. Referencing a property an object does not have THROWS before a `??` default can apply, so fields read off external cmdlet output whose shape is not guaranteed must go through `Get-TPObjectField`, not direct dot-access. New fields you add are read the same way, because replayed results JSON does not carry them. Read a Graph collection with `Get-TPGraphAllPages`, never one `Invoke-TPGraphRequest` (first page only).

**Assignment traps.** `$x = if (...) { @(...) } else { @() }` assigns `$null` for an empty array and unrolls a one-element array into a scalar whose `.Count` throws under StrictMode: build such variables in two statements, or put `@()` around the whole `if`. A list returned through a scriptblock is stored through `@()`. Write `${id}?` when a URL query follows a variable: `?` is legal in a variable name, so `$id?` reads an unset variable (`TP.ExternalShapes.Tests.ps1` fails on any name containing `?` other than `$?`).

**Variable names ignore case.** `$P` and `$p` are one variable. The HTML publisher set its brand colors in `$P`, `$S` and `$A`; two loops lower in the same function iterate `$p` and `$a`, so the stylesheet printed `System.Collections.Specialized.OrderedDictionary` where the primary color belonged and the report header lost its background on the first live run under the NRG profile. The colors are `$brandPrimary` / `$brandSecondary` / `$brandAccent`; `TP.Profile.Tests.ps1` renders the report with a brand and reads the `:root` colors back, and fails any publisher that uses one single-letter variable name in two casings inside one function.

**US English spelling.** This tool produces deliverables for US clients, so all prose — findings text, remediation guidance, `Config/*.json` strings, comments and docs — uses US spelling: `license` not `licence`, and likewise `organization`, `behavior`, `defense`, `enrollment`, `catalog`, `analyze`, `normalize`, `authorized`, `sanitized`, `labeled`, `gray`. A British spelling reaching a client report reads as careless, and mixed spellings inside one document read worse. Note `Effort: 'License purchase'` in `Config/operational-impact.json` is pinned by `TP.ImprovementPlan.Tests.ps1` — the config value and the test's allowed set must change together.

**Tests and gates.** Judge the suite with `tools/Invoke-TPTestGate.ps1`, never Pester's `FailedCount`: a container that fails discovery runs nothing and reports no failures. The security analysis runs with `-IncludeSuppressed`, so fix the code rather than adding `[SuppressMessage()]`; InjectionHunter findings are fixed or reviewed into `tools/injection-baseline.json` with a reason. CI installs modules only through `tools/Install-TPPinnedModule.ps1` (version and SHA-256 from `tools/pinned-modules.psd1`). Details: `docs/agent/ci-security.md`.

**Documentation maintenance.** A change that alters behavior, a parameter, a configuration file, a control, a count or a claim updates the documents that describe it in the same change. Identify them first: grep the tracked Markdown (`git ls-files '*.md'`) for the changed script, parameter, configuration file, function and control ID, and check every command or example in them against the implementation (`(Get-Command ./<Script>.ps1).Parameters.Keys` parses a script without running it). When no document needs an update, say why in the pull request. Prefer a count a test or command reproduces (`TP.DocAccuracy.Tests.ps1` checks the README and CLAUDE.md counts) or wording that needs no number over another unqualified number that goes stale. Keep permanent definitions free of dated status (dated conditions go in `docs/validation/STATUS-<date>.md` or `CHANGELOG.md`), and leave historical records as written: release notes, dated reviews and roadmaps describe their own time, so a version they name is not a defect. Report the documentation checks actually run and what stayed unverified. When a document and the code disagree, do not edit either to make them match: report whether the code looks defective, the document outdated or the requirement ambiguous, and let the owner decide a consequential case. `/tp-verify` (`.claude/skills/tp-verify/`) reports documentation findings and never edits a document to make verification pass.

## Security Requirements

The tool is **read-only without exception**. No evaluator, collector, or publisher may write to tenant configuration. All Graph calls use GET only, with one documented exception: the Conditional Access What If evaluation (`Invoke-TPCAWhatIfEvaluation`, an evaluation that changes nothing). All EXO calls use read-only cmdlets only. Any future write capability belongs exclusively in `Apply-TPBaseline.ps1` with mandatory `WhatIf` support. Raw data is stored in module-scope memory only and never written to disk unencrypted. JSON output must not include credentials, tokens, or user PII beyond UPN and display name. The incident-response mode is the documented exception (SECURITY.md, "Data the Tool Writes"): its JSON carries sign-in addresses, geolocation and message metadata because they are the indicators; a phone number is masked to its country code and last two digits (`ConvertTo-TPMaskedPhone`) and a URL's credential-bearing query values and userinfo are redacted (`ConvertTo-TPRedactedUrl`, `Email-IR/Lib/`) at collection, never at render, and `TP.IRDataContract.Tests.ps1` drives the real collectors to prove the raw values never reach the raw data.

## Topic Map

Read the topic doc before changing anything in its area. Each rule lives in exactly one doc.

- Writing or changing a collector or evaluator → [docs/agent/collection-and-evaluation.md](docs/agent/collection-and-evaluation.md)
- Changing the score, the Assessment Scope section, third-party declarations, `-Skip*` flags or control selection → [docs/agent/scoring-and-scope.md](docs/agent/scoring-and-scope.md)
- Changing Conditional Access judgment, risk policies, emergency-access approval, consent, app permissions or password settings → [docs/agent/identity-conditional-access.md](docs/agent/identity-conditional-access.md)
- Changing license gating, service-plan rules, Security Defaults or Copilot licensing → [docs/agent/licensing.md](docs/agent/licensing.md)
- Changing how an Exchange, Defender for Office 365, Teams or SharePoint setting is read or judged → [docs/agent/exchange-teams-sharepoint.md](docs/agent/exchange-teams-sharepoint.md)
- Changing the Power Platform or Copilot Studio collectors and evaluators → [docs/agent/power-platform-copilot.md](docs/agent/power-platform-copilot.md)
- Changing Intune judgment or the endpoint (`DEV-*`) script, device guide or build standard → [docs/agent/intune-endpoint.md](docs/agent/intune-endpoint.md)
- Changing DNS collection or parsing any network answer → [docs/agent/dns-network.md](docs/agent/dns-network.md)
- Changing the NRG Security Baseline, reason codes, exceptions, plan, sign-in effectiveness or `Compare-TPTenantBaseline` → [docs/agent/baseline.md](docs/agent/baseline.md)
- Changing a report, view or client deliverable → [docs/agent/views-and-reports.md](docs/agent/views-and-reports.md)
- Adding or changing a framework citation, benchmark mapping, `-Framework` selection or profile → [docs/agent/frameworks.md](docs/agent/frameworks.md)
- Changing the `-Web` viewer or the MCP server → [docs/agent/web-and-mcp.md](docs/agent/web-and-mcp.md)
- Changing the `-DistributionListsOnly` scan → [docs/agent/distribution-lists.md](docs/agent/distribution-lists.md)
- Changing sign-in triage or Email-IR → [docs/agent/incident-response.md](docs/agent/incident-response.md)
- Changing CI, security gates, fuzzing, Python calls, file writing or escaping → [docs/agent/ci-security.md](docs/agent/ci-security.md)
- Changing the batch runner, `clients.json`, tenant onboarding, or reading the roadmap and open items → [docs/agent/batch-and-status.md](docs/agent/batch-and-status.md)

## Control Schema

Each entry in `Config/controls.json` is validated by `Config/schema/controls.schema.json`. Required fields: `ControlId` (workload-prefixed, e.g. `AAD-1.1`), `Title`, `Description`, `BusinessRisk`, `Severity` (`Critical|High|Medium|Low|Informational`), `Workload` (one of AAD, EXO, DEF, TMS, PVW, SPO, INT, PPL, DNS), `Category`, `Automated` (boolean), `CollectorDependency` (raw-data key name the evaluator depends on), `EvaluatorFunction` (function name in `Evaluators/`), `Remediation`, `References` (array of framework citations), `LicenseRequirement` (string matched against `Get-TPTenantLicenseProfile` output).

## Graph Scopes (24 total)

`AccessReview.Read.All`, `Application.Read.All`, `AttackSimulation.Read.All`, `AuditLog.Read.All`, `DeviceManagementApps.Read.All`, `DeviceManagementConfiguration.Read.All`, `DeviceManagementManagedDevices.Read.All`, `DeviceManagementServiceConfig.Read.All`, `Directory.Read.All`, `Group.Read.All`, `IdentityRiskyServicePrincipal.Read.All`, `IdentityRiskyUser.Read.All`, `Organization.Read.All`, `Policy.Read.All`, `Policy.Read.PermissionGrant`, `Reports.Read.All`, `RoleManagement.Read.All`, `SecurityEvents.Read.All`, `SharePointTenantSettings.Read.All`, `Sites.Read.All`, `TeamSettings.Read.All`, `User.Read.All`, `UserAuthenticationMethod.Read.All`, `PrivilegedAccess.Read.AzureAD`.

Three additions — `IdentityRiskyServicePrincipal.Read.All` (AAD-11.3), `AttackSimulation.Read.All` (DEF-4.6), and `AccessReview.Read.All` (AAD-8.2) — require a one-time admin re-consent in each client tenant's enterprise app before those controls collect data; until re-consented, the collectors fail gracefully (403) and the controls report NotApplicable.

Do not add scopes without updating `Connect-TPServices.ps1`. The scope list must remain in sync with the enterprise app registration in each client tenant.

## Batch Mode

`DelegatedOrg` must be the `.onmicrosoft.com` routing domain. Get it from Microsoft 365 Admin Center under Settings then Domains for each client. Get `TenantId` from `https://login.microsoftonline.com/domain/.well-known/openid-configuration` — the GUID in the issuer field is the TenantId. Every other `clients.json` rule is in `docs/agent/batch-and-status.md`.

## Environment

**Network equipment is out of scope and is not on the roadmap** — the internal network is frequently not managed by whoever runs the assessment, so the tool does not ingest firewall, switch or access-point configuration. The 800-171 boundary requirements (3.13.x) therefore sit among the 69 with no automated evidence and are answered in the SSP answers file as `Inherited` (naming who runs the equipment) or `Not applicable`. Frameworks referenced are NIST SP 800-53r5, NIST CSF 2.0, MITRE ATT&CK Enterprise, CIS Microsoft 365 Foundations Benchmark v7.0.0 (the edition `Config/frameworks.json` and `Config/framework-baselines/cis-m365-v7.0.0.txt` encode), CISA SCuBA, and CISA BOD 18-01. There is no separate log file — diagnostics are console output plus the `Exceptions` array inside the results JSON. Assessment output goes to `.\output\<tenant>-<yyyyMMdd-HHmmss>-results.json` (flat, no per-tenant folder; `<tenant>` is the first label of the connected tenant domain). Batch summary goes to `.\output\batch-summary-timestamp.md`. Email-IR output goes to `.\output\<user>\` and triage to `.\output\IR-Triage\`.

## Common Tasks

**To add a new control:** add the entry to `Config/controls.json` with all required fields including `LicenseRequirement`, add the evaluator function to the appropriate file in `Evaluators/`, verify the function name matches `EvaluatorFunction`, verify the collector sets the data key referenced by `CollectorDependency`, and add the new function name to `FunctionsToExport` in `TenantPosture.psd1`, the module's only export list (the psm1 reads it at import; `TP.ExportSync.Tests.ps1` fails if a second list comes back).

**To add a new client:** get the `TenantId` from the OpenID configuration endpoint, confirm the `.onmicrosoft.com` routing domain from M365 Admin Center, add the entry to `clients.json`, and set Skip flags based on the client's license tier — set `SkipPurview` and `SkipPowerPlatform` for Business Standard clients. Test sequence before first full run: run with `-WhatIf` first, then `-OnlyClient <one client domain> -JsonOnly`, then full batch.

**To debug a collector:** run `-JsonOnly`, open the output JSON, find the collector key under `RawData`, check the `Success` field and `CollectedAt` timestamp, and check the `Exceptions` array for registered errors.

**To debug a wrong evaluator result:** confirm what raw data key it reads, verify the collector set `Success` to `true`, and inspect the specific fields the evaluator accesses against the actual collected data. Evaluators must never crash on missing fields — use null-conditional operators or explicit null checks throughout.

## Agent skills

### Issue tracker

Issues live in this repo's GitHub Issues; never put client data in one. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.
