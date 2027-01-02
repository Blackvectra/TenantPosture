# Security Policy — TenantPosture

## Read-Only Posture

This tool is **read-only by design.** No cmdlets that write, modify, or delete tenant data are executed during an assessment run. The evaluators contain remediation command strings as documentation only — they are never executed.

Enforced by: CI static analysis (`Read-Only Posture` test in `TP.Security.Tests.ps1`) verifies no tenant write cmdlets appear outside of `-Remediation` strings in any production file.

One request is a POST without being a write: the Conditional Access checklist asks Microsoft's What If evaluation (`POST /identity/conditionalAccess/evaluate`, the call the Entra admin center's What If tool makes) which policies would apply to a simulated sign-in for a sample of users and the approved break-glass accounts. Microsoft documents it as an evaluation of the existing policies under `Policy.Read.All`; it changes nothing. It lives in one function, `Invoke-TPCAWhatIfEvaluation`, with a constant URI and a body built only from validated ids, `TP.CAChecklist.Tests.ps1` fails any other non-GET `Invoke-MgGraphRequest` call in the module, and `TP.GraphRequest.Tests.ps1` fails a Graph write anywhere outside `Testing/`, `Apply/` and `Onboard/`: a non-GET `Invoke-MgGraphRequest`, `Invoke-RestMethod` or `Invoke-WebRequest` call to Graph, a splatted `Invoke-MgGraphRequest` outside the request wrapper, or a Graph PowerShell cmdlet whose verb is not Get, Connect, Disconnect, Select or Find. `-SkipCAWhatIf` turns it off. The checklist also writes report-only Conditional Access policy files for an administrator to review and import; the tool never creates a policy.

The Azure Resource Manager read (`Invoke-TPCollectAzureMonitoring`, for AAD-10.3 and PVW-3.1) sends only GET requests, to the Azure Resource Manager host of the run's cloud only (`management.azure.com`, or `management.usgovcloudapi.net` in GCC High and DoD), under the custom role in `Onboard/TenantPosture-AzureMonitoringReader.json` (six read actions, no data action); the tool never creates or assigns a role. `TP.AzureMonitoringReads.Tests.ps1` fails on any other method or a request body.

Three sanctioned write paths ship in this repository. None executes during an assessment run:

1. `Register-TPTenantApp` — optional onboarding helper that creates a read-only enterprise app in a customer tenant. Run only by `Register-TPTenant.ps1` (formerly `Invoke-TPAssessment.ps1 -RegisterApp`, which forwards there for one release) + `SupportsShouldProcess` (`-WhatIf` / `-Confirm`). `Onboard/Grant-TPManagedIdentityAccess.ps1` is its managed-identity counterpart: it assigns read-only Graph application permissions, the read-only WindowsDefenderATP application permission `Machine.Read.All`, `Exchange.ManageAsApp` and Global Reader to an Azure managed identity (only to a service principal of type ManagedIdentity), with `SupportsShouldProcess` and `ConfirmImpact = 'High'`.
2. `Apply-TPBaseline.ps1` and the scripts it dot-sources from `Apply/` — the explicit write-mode remediation tool, which modifies tenant configuration by design. It is a separate entry point, never invoked by `Invoke-TPAssessment.ps1`, and carries mandatory `-WhatIf` support with `-Confirm` on auth-policy and admin-role changes.

The assessment's Exchange Online and Security & Compliance sessions are opened with `-CommandName`, so they load only the read (`Get-*`) cmdlets the collectors use (`Get-TPExoSessionCommand`): a write cmdlet does not exist in a session TenantPosture opened. `Apply-TPBaseline.ps1` therefore needs a session the operator opens with `Connect-ExchangeOnline`, and refuses before any change when a command an apply function calls is missing.

---

## Installing a Release

`Install-TenantPosture.ps1` unpacks a release only after `gh attestation verify` accepts its build record: the archive's exact bytes, built by this repository's `release.yml`, from that version's tag, on a GitHub-hosted runner. There is no switch to skip the check, and a missing `gh` stops the install. What it does not cover: the scripts carry no Authenticode signature unless the release notes say so; the first copy of the installer rests on GitHub's TLS (`README.md` says how to check it first); and whoever can push a `v*` tag to the repository, and pass the `release` environment, can produce a release the check accepts.

## Data the Tool Writes

By default these files go to the tool's own folder. In a copy made by `Install-TenantPosture.ps1` they go to the signed-in user's local application-data folder (`%LOCALAPPDATA%\TenantPosture`), outside the program folder. `Lib/Get-TPDataRoot.ps1` is the one definition; it reads only whether the installer's marker file exists, never a path from it.

An assessment's results JSON and reports carry tenant configuration, verdicts and, where a finding names an object, that object's UPN or display name — nothing more about a person, and never a token or a credential. Every results file is written through `Set-TPSensitiveFileContent`, which creates it readable only by the operator (and SYSTEM and Administrators on Windows). Text that came from an error is passed through `Protect-TPSecretText`, which removes a password in a web address, an authorization header and a token before anything is saved. The assessment's sign-in evidence (`AAD-SignInEvidence`) is the one place it records sign-ins: for each successful sign-in through a legacy authentication client, and each successful interactive sign-in that needed only one factor, in the last 30 days, it keeps the sign-in's id and time, the account's UPN, object id and user type, the application, the resource, the client app and each authentication step's method name, requirement, success and result text, and nothing else: no IP address, location or device detail.

Each assessment run also writes a run log next to its results (`run-<yyyyMMdd-HHmmss>-<id>.jsonl`, `Lib/Write-TPRunEvent.ps1`). It records how the run went: versions, switches, phase and collector names, durations, statuses, exception source names, Graph request counts and the exit code. It carries no tenant name or ID, no account, no path and no exception message; `ConvertTo-TPRunEventValue` writes any string shaped like an address, a domain name or a GUID as `[withheld]`. It gets the same file permissions as the results file (`Set-TPSensitiveFileAcl`) because it sits beside it. A `-FromResults` republish writes no run log, so one refused for another tenant's file still writes nothing. `Invoke-TPRunLedger.ps1` copies from run logs only those fields (no tenant data) into one ledger file outside the repository, with the same permissions; it refuses a ledger path inside the repository and files nothing on its own.

Two reads about accounts support the account checks (AAD-18.2, AAD-18.3). `AAD-PerUserMfa` lists the UPN, account type and state of each account still on per-user MFA, and only counts for the rest. `AAD-Users` keeps each member account's license identifiers and, for each, the service plans switched off. Neither adds a scope.

The AI readiness review (`New-TPAiReadinessReview.ps1`) names an account only in its Appendix A (users by status), by UPN and display name and nothing more about the person; every other section carries counts. To place accounts in rollout groups declared by department, the assessment's `AAD-Users` read keeps each member account's `department` (trimmed, `$null` when blank) beside its UPN and display name; that is the one attribute about a person it adds, and group membership is not read. A review that names accounts is handled like the results file it was written from. Its readiness rules files (`Config/ai-readiness/<client>.psd1`) can name accounts by UPN, so the folder is git-ignored except `example.psd1`; they are read with `Import-PowerShellDataFile`, which runs no code.

The incident-response mode (`Invoke-TPSignInTriage.ps1`, `Invoke-TPBatchSignInTriage.ps1`, `Invoke-TPEmailAssessment.ps1`) is the documented exception, because its indicators are the data. For the window it reads, its JSON and reports carry:

- each sign-in's source IP address, Microsoft's geolocation of it (city, state, country and the coordinates Graph records), client application, device details, risk state, Conditional Access result and authentication details, with the account's UPN and display name;
- each registered authentication method's type, registration time and display value — a phone number is masked at collection to its country code and last two digits (`ConvertTo-TPMaskedPhone`: `+1 2065550100` is stored as `+1 ********00`), enough to ask the user whether the number ending in 00 is theirs;
- the mailbox's own record: the account's id, display name, mail address and UPN; every inbox rule as Graph returns it (name, conditions, actions, forwarding and redirect addresses, enabled state), because a rule is the indicator; the mailbox settings' language, time zone, working hours, delegate delivery option and automatic-reply state;
- every OAuth consent the account granted: the grant id, the client service principal id, the application's display name, application id and publisher, the consent type and the scopes;
- for each message read, the sender, recipients, subject, attachment count and the URLs found in the first ~250 characters of the body, each stored through `ConvertTo-TPRedactedUrl`: the host, path and ordinary parameters stay (the link is the indicator), and the value of a credential-bearing parameter (`sig=`, `token=`, `access_token=`, `code=`, `key=`, a name ending in `token`, `secret`, `password`, `signature` or `credential`) and any `user:password@` before the host are replaced by `[redacted]`. Message bodies are never retained, and neither are the automatic-reply texts a mailbox may have configured (only their state, audience, schedule and whether a text is set).

Treat `output\IR-Triage\` and `output\<user>\` as incident evidence: hand them to the client or the incident lead, keep them under the client's retention rule and delete them when the case closes. `Email-IR/Testing/TP.IRDataContract.Tests.ps1` drives the real collectors and fails if a full phone number or a credential-bearing query value reaches the raw data.

Two lookups leave the workstation, both through `rdap.org` and both carrying only the value looked up, nothing about the tenant: the sign-in triage submits each flagged sign-in IP address for its registrant and ASN (on by default; `-EnableThreatIntel:$false` on `Invoke-TPSignInTriage.ps1` or `Invoke-TPBatchSignInTriage.ps1` sends nothing), and the mailbox assessment submits external sender domains for their registration age only when `-EnableThreatIntel` is passed. `rdap.org` is a redirector: it answers with a redirect to the authoritative RDAP server, which the request follows, so an IP address is also disclosed to the regional registry responsible for it (ARIN, RIPE NCC, APNIC, LACNIC or AFRINIC) and a domain to its top-level-domain registry's RDAP service. A firewall rule or a data-handling review must cover those destinations, not only `rdap.org`. Confirm the client's data-handling policy permits the lookups before running with them on.

The optional AI commentary (`Invoke-TPAIAnalysis.ps1`, [`docs/TP-AI-COMMENTARY.md`](docs/TP-AI-COMMENTARY.md)) is one of the two pieces of code that call `api.anthropic.com` (the other is the development-time code review in the next paragraph), and it does so only with `-Send`, with a configuration outside the repository that turns it on, and with the operator's own key read from an environment variable or a SecretManagement vault. It never runs during an assessment. It imports the module only for its readiness categories, to compute the AI readiness review offline, and calls no connect function. What it sends is an allowlisted extract of a saved results file: collector and section statuses (with a closed-set reason code for a section not run, and only a count for a section name the allowlist withholds), exception sources and derived error classes (never the message), coverage statuses, deterministic defect signals and, only with `-IncludeTenantData`, control states with the catalog's titles and citations, and the AI readiness review's gate outcome, control groups, Copilot entitlement and seat counts (never the client, the preparer or a named account). No tenant name, domain or ID, user, UPN, GUID, finding detail, current value, raw-data content or exception message is sent; `TP.AIAnalysis.Tests.ps1` seeds each into a results file and fails if any reaches the request. The exact request is written to `<base>-ai-manifest.json` before anything is sent. When a request fails, the run record keeps the API's error message on one line, capped at 300 characters, with the key and any `sk-ant-` string replaced by `[REDACTED]`. Anthropic's handling of API inputs is governed by the operator's own agreement with Anthropic; confirm the client's data-handling policy permits it before sending Tier T data.

Its run-ledger pass (`Invoke-TPAIAnalysis.ps1 -Category ledger`) reads the run ledger, not a results file, and sends Tier D data only: for each collector, the ledger's fingerprints (kind, meaning, subject, run counts, first and last seen, tool versions) and the summaries of the runs that showed them (start time, versions, how the run ended, durations, Graph request counts), with every string passed through `ConvertTo-TPRunEventValue` again (a previous proposal's cause and state are sent only from their closed lists, a function name only when it matches the run log's name rule, and a count only as a number), and the tracked source of the collector functions those fingerprints name. The source is the repository's own code, read from git's index through the code review's source reader (`AI/Get-TPCodeReviewSource.ps1`), which refuses the paths the client-data check forbids. It never sends a run ID or the owner's notes, and the ledger holds no tenant data. A proposal it records is `Proposed` until the owner accepts or rejects it with `Invoke-TPRunLedger.ps1`; it changes no verdict, count or code, and the pass does not write the ledger if the ledger changed while the model answered. `TP.AIProposals.Tests.ps1` seeds a tenant-shaped string and an owner's note into a ledger and fails if either reaches the request.

The development-time code review (`tools/Invoke-TPCodeReview.ps1`, [`docs/TP-AI-CODE-REVIEW.md`](docs/TP-AI-CODE-REVIEW.md)) is the other. It sends tracked repository source only, never a results file, raw data or client data, to the Message Batches API (`api.anthropic.com/v1/messages/batches`). It does so only with `-Action Submit` or `-Action Collect`, the same opt-in configuration outside the repository and the operator's own key; `-Action Plan`, the default, reads no configuration and no key and sends nothing. It reads a file only when git tracks it, the file sits under its allowlist (`CLAUDE.md`, `Config/controls.json`, `docs/agent/`, `Lib/`, `Collectors/`, `Evaluators/`, `Testing/`), and the client-data path rules of `tools/Test-TPNoClientData.ps1` do not refuse it, and the run's manifest lists every file sent with its git blob id. Batch data is kept by Anthropic for 29 days and is not covered by zero data retention, so the tool deletes each batch once its results are saved unless `-KeepBatch` is given. It never runs during an assessment, imports no module, connects to no tenant, edits no code and runs nothing the model returns; its findings are leads for a person, unverified until a failing test reproduces them.

---

## Reporting a Vulnerability

We follow a **coordinated vulnerability disclosure** model aligned to NIST SP 800-218 (SSDF), CISA's Secure-by-Design pledge, and CISA Binding Operational Directive 20-01 ("Develop and Publish a Vulnerability Disclosure Policy"). Researchers who report in good faith are protected by the [Safe Harbor](#safe-harbor) clause below.

### How to report

**Preferred (private):** Open a private security advisory via the repository's [Security tab → "Report a vulnerability"](https://github.com/Blackvectra/TenantPosture/security/advisories/new). This routes the report directly to the maintainers, keeps it private until coordinated disclosure, and produces a CVE if applicable.

Private security advisories are the only reporting channel; there is no security mailbox.

**Do NOT** open a public GitHub issue, post in a forum, or disclose on social media until the coordinated-disclosure window has closed.

### What to include

- Affected version(s) — output of `Get-Module TenantPosture | Select-Object Version`
- Affected component — file path, function name, control ID, or evaluator
- Reproducer — minimal PowerShell snippet, command sequence, or step-by-step instructions
- Impact — what an attacker can achieve, what data is exposed, what assumptions must hold
- Suggested mitigation if you have one
- Whether you intend to publish your own write-up, and on what timeline

### Our response commitments

| Stage | Target SLA | Notes |
|---|---|---|
| Acknowledgement | **3 business days** | Confirms we received the report and have an owner |
| Initial triage | **7 business days** | Severity assessment + scope confirmation + assigned tracking ID |
| Status updates | **Every 14 days** | Progress, blockers, expected fix date |
| Fix released | **Severity-dependent** (see below) | Coordinated with reporter before public disclosure |
| Public advisory + CVE | **At fix release** | Or 90 days after triage, whichever is sooner |

**Fix-release SLA by severity** (CVSS 3.1 base score):

| Severity | CVSS | Target |
|---|---|---|
| Critical | 9.0–10.0 | 7 calendar days |
| High | 7.0–8.9 | 30 calendar days |
| Medium | 4.0–6.9 | 60 calendar days |
| Low | 0.1–3.9 | Next scheduled release |

If 90 days elapse from triage without a fix, we will publish the advisory with the agreed-upon mitigation guidance, even if a complete fix is not yet available. Researchers may request a shorter or longer window in extenuating circumstances.

### What's in scope

- The PowerShell module (`TenantPosture.psm1`, `Lib/`, `Collectors/`, `Evaluators/`, `Publishers/`, `Email-IR/`) and all entry scripts (`Invoke-TPAssessment.ps1`, `Invoke-TPBatchAssessment.ps1`, `Invoke-TPSignInTriage.ps1`, `Invoke-TPBatchSignInTriage.ps1`, `Invoke-TPEmailAssessment.ps1`, `Install-TPPrerequisites.ps1`)
- The write-mode remediation tool (`Apply-TPBaseline.ps1` and `Apply/`) — the only code in this repository that modifies tenant configuration
- The HTML/Markdown/XLSX/JSON report artifacts (XSS, injection, sensitive-data leakage in output)
- The control definition pipeline (`Config/controls.json`, schema validation, framework citations)
- The local web GUI (`Lib/Start-TPWebServer.ps1`, `Web/`) — loopback-only by design, and usable only with the random launch key each start makes (carried after the `#` of the address it opens, which a browser sends to no server, then kept in that tab's session storage and sent as a request header; never a cookie, which a browser would also send to every other port of this computer). Known limit: the key reaches the browser on its command line, which other local users can read on Linux and macOS, so on a shared Linux or macOS machine another local user can read the reports while the viewer runs. Do not run `-Web` on a machine shared with users who must not see the tenant data.
- The tenant onboarding helpers (`Onboard/Register-TPTenantApp.ps1`, `Onboard/Grant-TPManagedIdentityAccess.ps1`, outside the module)
- CI/CD workflows (`.github/workflows/`)
- Sample reports, sample data, documentation that could mislead operators
- Supply-chain integrity (Authenticode signing, SBOM, dependency pinning)

### What's NOT in scope

- Vulnerabilities in upstream Microsoft Graph SDK, ExchangeOnlineManagement, MicrosoftTeams, Pode, or other declared dependencies — report those to the respective project
- Vulnerabilities in Microsoft 365 itself or in a tenant's configuration (this tool just reads and reports them)
- DoS via maliciously crafted `controls.json` if you can already write to the repo (you've already won)
- "Information disclosure" of data the operator already has access to (the tool prints tenant inventory by design)
- Findings that require an attacker to already have administrative access to the operator's workstation

---

## Safe Harbor

The maintainers consider good-faith security research that complies with this policy to be **authorized activity** and will not pursue legal action against researchers who:

- Make a good-faith effort to avoid privacy violations, destruction of data, and interruption or degradation of services
- Do not exploit a discovered vulnerability beyond what's necessary to confirm it
- Do not exfiltrate any data and stop testing as soon as a vulnerability is confirmed
- Do not publicly disclose the vulnerability before we have had a chance to fix it (per the SLA above)
- Report only to the channels listed in this document
- Do not engage in social engineering or physical attacks against the maintainers or anyone running the tool

Researchers who comply with this policy will be acknowledged in the advisory (with consent) and in this repository's `SECURITY-CREDITS.md` if/when one is created.

---

## Security Controls Applied

### OWASP Top 10:2025

The categories below are the [2025 list](https://owasp.org/Top10/2025/0x00_2025-Introduction/). OWASP folded server-side request forgery into A01.

| Category | Implementation |
|---|---|
| A01 — Broken Access Control | `-LiteralPath` on all file ops; path traversal checks on `OutputPath`, `ClientsFile`, config files; tenantTag sanitized before use in output paths; outbound requests use validated URLs, and DNS queries validated FQDNs only (SSRF) |
| A02 — Security Misconfiguration | `Set-StrictMode -Version Latest` at entry; the WAM broker is off before any module loads |
| A03 — Software Supply Chain Failures | No `Install-Module` in production code; CI modules installed by exact version and SHA-256; Actions pinned to full commit SHAs; Gitleaks + TruffleHog in CI |
| A04 — Cryptographic Failures | TLS 1.2/1.3 enforced at entry; no plaintext HTTP; process-scoped MSAL token cache; no credential serialization |
| A05 — Injection | `[ValidatePattern]`/`[ValidateSet]`/`[ValidateScript]` on parameters; controls.json content validated against allowlists; HTML output through `ConvertTo-TPHtmlSafe` |
| A06 — Insecure Design | Read-only architecture; fail-closed on missing security helpers |
| A07 — Authentication Failures | `try/finally` guarantees EXO/Graph disconnect; process-scoped MSAL prevents cross-session token leakage |
| A08 — Software or Data Integrity Failures | controls.json content checked at load, and a tampered value throws before any evaluator runs; a release archive is unpacked only after its build record verifies |
| A09 — Security Logging and Alerting Failures | A run log records phases, collectors and statuses, never a tenant, an account or exception text |
| A10 — Mishandling of Exceptional Conditions | `$ErrorActionPreference = 'Stop'`; a failed or partial read is reported as not assessed, never as a pass |

### ASVS 5.0.0

Section numbers are those of [ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0), which renumbered every chapter of version 4. The tool is a command-line assessment, not a web application, so these are the requirements its design follows, not a claim to an ASVS level.

| Requirement | Implementation |
|---|---|
| V1.2.1 — Output encoding for the context | HTML output through `ConvertTo-TPHtmlSafe` |
| V2.2.1 — Input validation | Parameters validated against patterns, sets or ranges; controls.json content validated against allowlists |
| V5.3.2 — File paths from trusted or validated data | `-LiteralPath` universally; `GetFullPath()` origin checks on all config files |
| V7.4.1 — Session termination | `finally` block guarantees `Disconnect-TPServices` runs |
| V12.1.1 — Current TLS versions only | `[Net.ServicePointManager]::SecurityProtocol = Tls12 -bor Tls13` at entry |
| V16.5.3 — Fails securely on an exception | `Set-StrictMode -Version Latest` + `$ErrorActionPreference = 'Stop'`; an unread setting is never a pass |

### CVE-2025-54100

`#Requires -Version 7.6` on every production file (the manifest's `PowerShellVersion`) blocks the PS 5.1 MSHTML injection vulnerability and every PowerShell release Microsoft no longer supports.

---

## controls.json Security

The JSON control definition file is validated at load time before any evaluator runs:

- **ControlId format** — `^[A-Z]{2,4}-\d{1,3}\.\d{1,3}$`
- **Severity allowlist** — Critical, High, Medium, Low, Informational only
- **Workload allowlist** — AAD, EXO, DNS, DEF, SPO, TMS, INT, PVW, PPL only
- **Category allowlist** — Identity, Email, Endpoint, Data, Collaboration, Governance, Network only
- **Prefix/Workload consistency** — ControlId prefix must match declared Workload
- **Remediation injection scan** — `<script>`, `javascript:`, `on*=` patterns throw
- **Duplicate detection** — duplicate ControlIds throw before any evaluator sees data
- **Fail-closed** — any violation throws before the first evaluator runs

---

## CI/CD Security Pipeline

Each row below names the workflow file that implements it, so this list can be verified against `.github/workflows/` at any time.

Where a row says findings upload to Code Scanning, the upload step is `continue-on-error`: an upload can be refused (code scanning turned off, or a token without `security-events: write`), and a refused upload must not decide the job. The analysis step before it decides the job's result, and `TP.WorkflowSecurity.Tests.ps1` fails if `continue-on-error` appears on the OSV-Scanner scan step instead of its upload.

**On every push and pull request to `main`** (Dependency Review on pull requests only):


1. **PSScriptAnalyzer** (`ci.yml`) — static analysis; Error severity fails the build. Findings upload to Code Scanning as SARIF. A separate **PowerShell Security Analysis** job (`tools/Invoke-TPSecurityAnalysis.ps1`, rules in `PSScriptAnalyzerSecurity.psd1`) runs the analyzer's security rules (Invoke-Expression, plain-text and wrongly typed credentials, unencrypted authentication, broken hash algorithms, hard-coded computer names) at every severity; any finding fails the build, and an in-source `[SuppressMessage()]` counts as a finding. The same job runs Microsoft's **InjectionHunter** rules (code-injection patterns, which CodeQL does not analyze in PowerShell); a finding passes only when reviewed into `tools/injection-baseline.json` with its reason, or when it is a `-replace` proven by the AST to replace only with the empty string, and a baseline entry nothing matches fails as stale. CI installs PSScriptAnalyzer, Pester and Pode by exact version and SHA-256 (`tools/pinned-modules.psd1`, `tools/Install-TPPinnedModule.ps1`): a gallery package whose hash differs is refused before it is read.
2. **Pester** (`ci.yml`) — OWASP/ASVS security invariants (static + runtime).
3. **CodeQL** (`codeql.yml`) — scans the GitHub Actions workflow YAML for supply-chain weaknesses; `security-extended` + `security-and-quality` query packs.
4. **Gitleaks** (`secret-scan.yml`) — fast regex/entropy secret detection across full git history.
5. **TruffleHog** (`secret-scan.yml`) — verified secret scan; confirms candidates against live services to suppress false positives.
6. **Dependency Review** (`dependency-review.yml`) — blocks PRs that introduce moderate-or-higher severity vulnerable dependencies.
7. **zizmor** (`zizmor.yml`) — static security analysis of the workflows themselves (template injection, token permissions, persisted credentials, cache poisoning, impostor commits, known-vulnerable actions, Dependabot cooldown) at its strictest persona; any finding fails the build, and a deliberate exception is suppressed in place with a stated reason. Installed by exact version and SHA-256; also weekly. `TP.WorkflowSecurity.Tests.ps1` pins the gate, SHA-pinned actions, `persist-credentials: false`, a concurrency group and no workflow-level write access, and fails when a shipped root script loads from a folder the release archive's `SHIP_DIRS` allowlist leaves out.
8. **OSS Scanner image** (`oss-scanner-image.yml`) — builds `.oss-scanner/Dockerfile` (base image by digest, Python packages by SHA-256, PowerShell modules through the pinned installer) and starts the image with no network, on every change to its inputs and weekly, so a broken pin fails a pull request instead of a scanner submission. The built image is then scanned with **Trivy** for HIGH and CRITICAL vulnerabilities in its operating system and packages, and the Dockerfile is checked against Trivy's misconfiguration rules at every severity (the image runs as a non-root user because of one). Any finding fails, except one reviewed into `.trivyignore.yaml` with a statement a reviewer can check, and a vulnerability the distribution has no fix for (`--ignore-unfixed`; the weekly rebuild takes the fix when it ships). Both SARIF reports upload to Code Scanning. Trivy itself runs from an image pinned by tag and digest (`.github/scanners/trivy/Dockerfile`, tracked by Dependabot).
9. **Dynamic scan of the web GUI** (`dast.yml`) — the one scan that looks at the tool running: `Lib/Start-TPWebServer.ps1` is started on loopback over a data-only fixture (`tools/New-TPWebScanFixture.ps1`) and **OWASP ZAP**'s baseline scan spiders it, drives the page in a browser so `app.js` runs and the framed report is opened, and passively checks every response (headers, Content-Security-Policy, cookies, cache directives, information disclosure, cross-domain configuration) with the rules the pinned image ships (`-silent`: no add-on download at start, so the same commit gets the same verdict until the pin moves). Every rule not reviewed in `.zap/rules.tsv` is a WARN, and any WARN or FAIL fails the job; a reviewed exception carries its reason on the same line. Passive only: the baseline sends no attack payloads, so this scans what the server says, not what it does under attack (`docs/security/TESTING-METHODOLOGY.md`). On changes to the GUI, weekly, and on demand; ZAP runs from an image pinned by tag and digest (`.github/scanners/zap/Dockerfile`, tracked by Dependabot). `TP.RuntimeScans.Tests.ps1` pins both scans: the pins, the gates, the reasons on every exception, and that the server is the real one, headless, on 127.0.0.1.

**On a weekly schedule:**

10. **OSSF Scorecard** (`scorecard.yml`) — repository security-health metric (branch protection, pinned deps, token permissions, etc.); results upload to Code Scanning.
11. **Gitleaks / TruffleHog full-history sweep** (`secret-scan.yml`) — catches secrets introduced via force-push or a branch that bypassed PR review.

**On version tags (`v*`):**

12. **CycloneDX SBOM** (`release.yml`) — software bill of materials generated from `tools/Generate-SBOM.ps1` and attached to the workflow run.
13. **Authenticode + integrity check** (`release.yml`, windows-latest) — verifies the integrity manifest and Authenticode signature status. Fails on tamper (HashMismatch / Expired / UntrustedRoot); tolerates unsigned in-house builds (operator signs locally via `Build/Sign-Release.ps1`).
14. **Release signing** (`release.yml`, off until the repository variable `TP_RELEASE_SIGNING` is `azure`) — signs every PowerShell file that ships, and a catalog over all the others, with Azure Artifact Signing. One job can sign: it signs in to Azure with OpenID Connect through its own protected environment, so no key or secret is stored, and it runs only signing tools pinned by SHA-256 (`Build/signing-tools.psd1`). A second job that cannot sign then checks that every signature is valid, timestamped and from the expected certificate profile, and that nothing but signatures changed; without that the release is not packaged. Until it is set up, releases are unsigned and their notes say so.

**Dependency hygiene:** Dependabot (`dependabot.yml`) opens weekly PRs, after a seven-day cooldown, for GitHub Actions version bumps, the hash-locked Python tools CI installs (`.github/`), the hash-locked Python packages the tool runs (`tools/runtime-xlsx-requirements.txt`, `tools/runtime-pdf-requirements.txt`, `tools/runtime-questionnaire-requirements.txt`), the OSS Scanner image's base digest and the Trivy and ZAP scanner images; every third-party action is SHA-pinned and every image is pinned by digest.

---

## Threat Model

See `docs/security/THREAT-MODEL.md` for the full threat model including:
- Trust boundaries (tenant data, config files, output files)
- Attack vectors considered
- Accepted residuals with rationale
- Supply chain risk assessment

---

## Secure Development Framework Alignment

TenantPosture self-attests to NIST SP 800-218 (SSDF) practices. See [`docs/SECURE-DEVELOPMENT.md`](docs/SECURE-DEVELOPMENT.md) for the per-task mapping (PO, PS, PW, RV practice families) and the evidence trail.

OpenSSF Best Practices self-assessment is tracked in [`docs/OPENSSF-BEST-PRACTICES.md`](docs/OPENSSF-BEST-PRACTICES.md).

---

## Incident Response

If you suspect a credential leak, malicious dependency, signed-release tamper, or active tenant compromise observed during an assessment, follow [docs/INCIDENT-RESPONSE.md](docs/INCIDENT-RESPONSE.md) — a per-scenario runbook covering containment, eradication, and customer notification timelines.

---

*TenantPosture v5.0.0 · Mapped to OWASP Top 10:2025 and ASVS 5.0.0 · CVE-2025-54100 mitigated · NIST SP 800-218 (SSDF) aligned · CISA BOD 20-01 VDP compliant*
