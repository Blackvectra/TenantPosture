# TenantPosture

**Read-only M365 security assessment framework for managed service providers.**

GitHub: [Blackvectra/TenantPosture](https://github.com/Blackvectra/TenantPosture)

[![CI](https://github.com/Blackvectra/TenantPosture/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Blackvectra/TenantPosture/actions/workflows/ci.yml)
[![Secret Scan](https://github.com/Blackvectra/TenantPosture/actions/workflows/secret-scan.yml/badge.svg?branch=main)](https://github.com/Blackvectra/TenantPosture/actions/workflows/secret-scan.yml)
[![Release](https://github.com/Blackvectra/TenantPosture/actions/workflows/release.yml/badge.svg)](https://github.com/Blackvectra/TenantPosture/actions/workflows/release.yml)
[![PowerShell 7](https://img.shields.io/badge/PowerShell-7.6%2B-5391FE?logo=powershell&logoColor=white)](https://learn.microsoft.com/powershell/scripting/install/installing-powershell)
[![Controls](https://img.shields.io/badge/controls-270-0c7d8c)](Config/controls.json)

[![OpenSSF Best Practices](https://img.shields.io/badge/OpenSSF_Best_Practices-Passing_(self--assessed)-blue)](docs/OPENSSF-BEST-PRACTICES.md)
[![SSDF](https://img.shields.io/badge/NIST_SP_800--218-self--attested-green)](docs/SECURE-DEVELOPMENT.md)
[![CISA BOD 20-01](https://img.shields.io/badge/Vulnerability_Disclosure-CISA_BOD_20--01-orange)](docs/VULNERABILITY-DISCLOSURE-POLICY.md)
[![Security Policy](https://img.shields.io/badge/security-policy-red)](SECURITY.md)

> **Security:** Report vulnerabilities privately via the [GitHub Security tab](https://github.com/Blackvectra/TenantPosture/security/advisories/new). We follow a 7-day Critical / 30-day High fix SLA; see [`SECURITY.md`](SECURITY.md) for the full policy.

---

## What It Does

> **New here, or back after a while?** [`docs/WHAT-CAN-I-RUN.md`](docs/WHAT-CAN-I-RUN.md) lists every entry point, what it needs, and what it produces — including what this tool deliberately does *not* cover. Known issues and what has not yet been run against a live tenant are in [`docs/KNOWN-ISSUES.md`](docs/KNOWN-ISSUES.md).

Connects to a Microsoft 365 tenant via delegated auth (or GDAP for MSP batch runs), collects raw configuration data across all M365 services, evaluates **270 security controls with license-aware scoring**, and produces client-ready HTML and Markdown reports with citations into six frameworks (CIS M365, CISA SCuBA, NIST 800-53r5, CMMC 2.0, ISO 27001, MITRE ATT&CK) plus CIS Controls v8.1, and a mapping to the ASD Essential Eight that names the requirements a control partly evidences and never states a maturity level ([mapping](docs/TP-ESSENTIAL-EIGHT.md)).

**An assessment run makes zero writes to the tenant. Read-only by design.** The few opt-in tools that do write (onboarding and the separate remediation script) live outside the assessment module; see [What writes, and what never does](#what-writes-and-what-never-does).

```mermaid
flowchart LR
    A["Sign-in<br/>delegated · GDAP · app-only cert · managed identity"] --> C["Collectors<br/>GET-only Graph and Azure, read-only Exchange cmdlets, DNS"]
    C -->|raw data, in memory| E["Evaluators<br/>controls.json, license-aware"]
    E -->|findings| P["Publishers<br/>HTML · Markdown · XLSX · JSON"]
    P --> O[("output/<br/>results JSON + reports")]
    O -.->|offline, connects to nothing| V["Drift · fleet dashboard · proof of fix<br/>report viewer · MCP server"]
```

Four assessment entry points, and standalone offline tools that connect to nothing:

| Script | Purpose |
|---|---|
| `Invoke-TPAssessment.ps1` | Single-tenant interactive assessment |
| `Invoke-TPBatchAssessment.ps1` | All clients in `Config/clients.json` via GDAP, one login |
| `Invoke-TPAiReadinessAssessment.ps1` | **AI readiness run.** Signs in and assesses only the controls the AI readiness review needs, then writes the review beside the report. It is not a posture assessment. Never connects Exchange Online; connects the SharePoint Online shell only with `-IncludeSharePointShell`. Forwards the sign-in parameters, `-Profile`, `-AiReadinessRules`, `-Environment`, `-IncludeSharePointShell` and the `-Skip*` switches to `Invoke-TPAssessment.ps1 -AiReadinessRun`; refuses `-ControlId`, `-ExcludeControlId`, `-Quick` and `-Framework` with exit 4. Exit 4 when the review was not written; the results file is always kept. See [AI readiness review](#ai-readiness-review-client-facing) |
| `Sync-TPClientRegistry.ps1` | **Setup helper, not an assessment.** Reads the operator's active GDAP relationships and adds any customer missing from `Config/clients.json`, switched off for review, with its tenant ID and domains read from the customer tenant. Never edits or removes an entry; reports entries with no active relationship and access ending soon. `-WhatIf` previews; writes only the local file. |
| `Invoke-TPSignInTriage.ps1` (+ batch variant) | Admin-scope sign-in IoC triage — ranks likely-compromised users |
| `Invoke-TPEmailAssessment.ps1` | Per-user mailbox incident-response deep-dive (Email-IR mode) |
| `New-TPFleetDashboard.ps1` | **Offline, internal.** The fleet view for an MSP: every client's latest full run (score and maturity as recorded), trend, open Critical/High, baseline evidence coverage, what changed since the previous full run, and who is current, aging, overdue or never assessed. HTML, Markdown and a one-row-per-client CSV; `-Anonymize` labels clients Client A, B, .... See [MSP deliverables](#msp-deliverables-fleet-dashboard-proof-of-fix-onboarding-report) |
| `New-TPRemediationProof.ps1` | **Offline, client-facing.** A proof-of-fix certificate from two results files of one tenant: each re-checked control's state before and after, with a verdict, both run times, tool versions and the files' SHA-256. Also `Invoke-TPAssessment.ps1 -ProofAgainst <before results>` |
| `New-TPProspectSnapshot.ps1` | **Offline, client-facing.** The prospect snapshot from a saved full-run results file: one printable page for a prospective client with how complete the evidence is, the top five open findings with their business risk, what was not assessed, and the contact and offer from the profile, then a second page tracing the first top finding from risk to fix. Names no account, policy or group. Also `Invoke-TPAssessment.ps1 -ProspectSnapshot`. See [MSP deliverables](#msp-deliverables-fleet-dashboard-proof-of-fix-onboarding-report) |
| `New-TPDriftReport.ps1` | **Offline, internal.** Drift for scheduled monitoring: the controls that got worse since the previous run of one tenant, then the controls that stopped being assessed (kept apart from regressions), then improvements. HTML and Markdown, a result object with `-PassThru`, and an exit code a scheduler can act on (5 regressions, 6 newly not assessed, 4 could not compare). See [Scheduled drift monitoring](#scheduled-drift-monitoring) |
| `New-TPChangeTimeline.ps1` | **Offline, internal.** A change timeline from one results file: the configuration objects that carry a created or last-modified date (Conditional Access policies, Intune endpoint security policies, Exchange Online connectors and transport rules, application permission grants, groups), newest first, flagged with `-Since <date>` as created or changed since then. Names the sources it could not read and the areas the results file holds no dates for; a date says when, never who. HTML, Markdown and CSV. See [Change timeline](#change-timeline-internal) |
| `New-TPHipaaReport.ps1` | **Offline, client-facing.** The HIPAA Security Rule report as HTML and PDF from a saved full-run results file: what was verified in Microsoft 365, what needs attention, what could not be checked, and the documentation checklist. `-ClientName`, `-PreparedBy`, `-Profile`, `-NoPdf`. See [Client-facing HIPAA report](#client-facing-hipaa-report-pdf) |
| `New-TPAiReadinessReview.ps1` | **Offline, client-facing.** The AI readiness review as HTML (and PDF with `-Pdf`) from a saved results file, in thirteen sections: the controls to fix before any rollout of Microsoft Copilot (proposed until the list is approved; no verdict word), Copilot licensing and seats, Copilot Studio agents, the tenant controls that bear on AI with Microsoft Secure Score as Microsoft reports it, the organization's own decisions, next steps, and Appendix B, generated from the evidence line that ends every section. Each part it cannot assess says why and what would fill it. No score. `-ClientName`, `-PreparedBy`, `-Profile`, `-HIPAA` (ePHI wording only), `-AiReadinessRules` (the client's declared readiness rules; default `Config/ai-readiness/<client slug>.psd1`), `-ValidateOnly` (check the rules file, write nothing), `-Pdf`. `New-TPAiUseReview.ps1` forwards to it for one release and refuses `-User`. See [AI readiness review](#ai-readiness-review-client-facing), [`docs/TP-AI-READINESS-REVIEW.md`](docs/TP-AI-READINESS-REVIEW.md) and, for government-cloud clients, [`docs/TP-COPILOT-VENDOR-EVIDENCE.md`](docs/TP-COPILOT-VENDOR-EVIDENCE.md) |
| `Invoke-TPAIAnalysis.ps1` | **Offline, optional, off by default.** AI commentary on a saved `-results.json` with the operator's own Anthropic API key (ADR 0002): developer and performance commentary from run evidence, and with `-IncludeTenantData` tenant and framework commentary from control states and an explanation of the AI readiness review's Copilot deployment gate (the gate is the tool's outcome, never the model's). Sends an allowlisted extract with no tenant or user identifiers and no free text, writes the exact request as a manifest first, is a dry run without `-Send`, and never changes a finding, score or report. `-Category ledger` reads the run ledger instead of a results file: one Tier D request per collector, with its fingerprints, run summaries and the tracked source of the collector functions they name, and each validated proposal (a likely cause from a closed list, a hypothesis and a next check, never code) is recorded in the ledger as `Proposed` for you to accept or reject. See [`docs/TP-AI-COMMENTARY.md`](docs/TP-AI-COMMENTARY.md) |
| `Invoke-TPRunLedger.ps1` | **Offline, internal.** The run ledger: reads the run logs (`run-*.jsonl`) into one ledger file outside the repository and lists the problems runs keep meeting, each as a fingerprint that counts the runs that showed it and the clean runs since. `-Action Promote` writes issue text for one to a file for you to review and post; nothing is filed automatically. `-Action Accept` and `-Action Reject` decide an AI proposal from `Invoke-TPAIAnalysis.ps1 -Category ledger` by its ID (`-ProposalId`), and `List` shows each proposal's ID, cause, state and hypothesis and whether a promoted fingerprint was seen again. Holds no tenant data. See [`DEPLOYMENT.md`](DEPLOYMENT.md) "The run ledger" |
| `Compare-TPTenantBaseline.ps1` | **Offline, internal.** Compares two tenants (a prospect and an existing client, say) against the NRG Security Baseline from two `-results.json` files. Any tier; only controls required at both are compared. Markdown, HTML and CSV; `-Anonymize` labels the tenants A and B. See [`docs/TP-TENANT-COMPARISON.md`](docs/TP-TENANT-COMPARISON.md) |

### What writes, and what never does

The read-only rule covers the assessment: the module, its collectors, evaluators and publishers. A handful of tools outside that load do write, each only when an operator runs it on purpose.

| Component | Writes to a tenant? | What it writes |
|---|---|---|
| `Invoke-TPAssessment.ps1`, `Invoke-TPBatchAssessment.ps1`, sign-in triage, Email-IR | **No** | Graph calls are GET only, with one documented exception: the Conditional Access What If call, an evaluation that changes nothing. Azure Resource Manager and Defender for Endpoint API calls are GET only. Exchange and Purview sessions load only read cmdlets (`-CommandName`, `Lib/Get-TPExoSessionCommand.ps1`). Output goes to local files. |
| Offline tools (`New-TP*.ps1`, `Compare-TPTenantBaseline.ps1`), `Start-TPViewer.ps1` (the report viewer), `Start-TPMcpServer.ps1` | **No**, they connect to nothing | They read saved results files. The MCP server pseudonymizes identities by default and serves no incident-response output. |
| `Sync-TPClientRegistry.ps1` | **No** | Reads GDAP relationships; writes only the local `clients.json` (with `-WhatIf` and a `.bak`). |
| `Register-TPTenant.ps1` (and the deprecated `Invoke-TPAssessment.ps1 -RegisterApp`, which forwards to it), `Onboard/Register-TPTenantApp.ps1` | **Yes, once per tenant** | Creates the read-only app registration and certificate for app-only runs; grants consent only with `-GrantConsent`. |
| `Onboard/Grant-TPManagedIdentityAccess.ps1` | **Yes, once per tenant** | Grants a managed identity the read permissions and Global Reader; `-WhatIf` supported. |
| `Grant-TPGraphConsent.ps1` | No API writes itself | An administrator grants the read scopes in Microsoft's consent prompt. |
| `Apply-TPBaseline.ps1` + `Apply/` | **Yes, by design** | Applies selected remediations from a results file. `-WhatIf` / `-Confirm` (ConfirmImpact High), a tenant-ID pin against the results file, a re-read before each change, and a JSON-lines rollback log. It is not part of the assessment and is never called by it. |

---

## First-Time Setup

On a fresh machine, run this once:

```powershell
# After extracting the zip
cd C:\path\to\TenantPosture
.\Install-TPPrerequisites.ps1
```

This installs or updates the required PowerShell modules, choosing the ExchangeOnlineManagement version your PowerShell supports (the ranges are under Prerequisites below), sets the execution policy, unblocks files, and, when it finds a Python 3 interpreter (the Microsoft Store `python` alias does not count), installs openpyxl for the XLSX compliance matrices. It does not install Python itself. Skip the Python step with `-SkipPython`.

## Quick Start

> **First time on Windows?** After extracting, unblock the files and set execution policy:
> ```powershell
> Get-ChildItem -Path . -Recurse | Unblock-File
> Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
> ```



### Prerequisites

PowerShell 7.6 or later. The module refuses to import on an earlier version: Microsoft's support for 7.4 and 7.5 ended on 2026-11-10, and on 7.6 the Exchange Online module must be 3.10.0 or later (`Get-TPExoModuleFloor`).

```powershell
# Install required modules. Versions match the manifest's ranges —
# Graph.Authentication [2.38.0, <3.0) and ExchangeOnlineManagement [3.7.2, <4.0);
# major-version bumps are adopted deliberately, never by surprise.
# The tool requires PowerShell 7.6 or later (TenantPosture.psd1 PowerShellVersion; every file says
# #Requires -Version 7.6), and on 7.6 ExchangeOnlineManagement must be 3.10.0 or later (Microsoft's
# support table). Use the MSI build of PowerShell, not the Microsoft Store one.
# (Install-TPPrerequisites.ps1 picks the newest your PowerShell supports).
Install-PSResource -Name Microsoft.Graph.Authentication -Version '[2.38.0,2.99.99]' -Repository PSGallery -AuthenticodeCheck
Install-PSResource -Name ExchangeOnlineManagement       -Version '[3.10.0,3.99.99]' -Repository PSGallery -AuthenticodeCheck
Install-PSResource -Name MicrosoftTeams                 -Version '[8.0.0,8.99.99]'  -Repository PSGallery -AuthenticodeCheck   # optional — Teams collector
Install-PSResource -Name Microsoft.Online.SharePoint.PowerShell -Repository PSGallery -AuthenticodeCheck   # optional — SPO-2.x/3.x tenant controls
Install-PSResource -Name Pester -Version '[6.3.0,6.99.99]' -Repository PSGallery        # tests only
```

### Install

Works once the [releases page](https://github.com/Blackvectra/TenantPosture/releases) has a published release that lists `Install-TenantPosture.ps1`; until then, clone the repository. In PowerShell 7.6 or later:

```powershell
winget install --id GitHub.cli --source winget   # once; the installer uses it, without an account
```

```powershell
irm https://github.com/Blackvectra/TenantPosture/releases/latest/download/Install-TenantPosture.ps1 -OutFile "$env:TEMP\Install-TenantPosture.ps1"; & "$env:TEMP\Install-TenantPosture.ps1"
```

The installer downloads the release, has `gh` check GitHub's signed build record (this repository's release workflow built exactly these bytes from this version's tag), and only then unpacks it to `%LOCALAPPDATA%\Programs\TenantPosture\<version>` and creates the `tp` command. It stops when `gh` is missing or the check fails, and has no switch to skip it. It needs no administrator rights and leaves your execution policy alone. `tp update` installs the latest release beside the old one; delete an old version's folder when you no longer need it. To remove everything: `tp uninstall`, then delete `%LOCALAPPDATA%\Programs\TenantPosture`, and `%LOCALAPPDATA%\TenantPosture` if you also want your reports and client files gone.

What this does not prove: the scripts carry no Windows code signature, so a computer that allows only signed scripts will not run them, and the build record says where a release came from, not that its code is free of faults. The installer itself is checked by nothing before you run it; to check it first, download it and its release's `TenantPosture-v<version>.sigstore.json`, then run `gh attestation verify Install-TenantPosture.ps1 --bundle <that file> --repo Blackvectra/TenantPosture`.

### The `tp` command

```powershell
# Once, in the TenantPosture folder
.\tp.ps1 setup      # check this computer, and offer to install what is missing
.\tp.ps1 install    # make tp available in every terminal (on Windows, also in the Start menu)

# From then on, from any folder
tp                         # a menu: assess, open a report, compare, investigate a user
tp assess contoso          # a client in Config/clients.json, by name or domain
tp assess admin@client.com # sign in to a tenant that is not listed
tp assess contoso prospect # choose the reports: standard, prospect, onboarding or compliance
tp report contoso          # open the client's latest report in the browser
tp compare contoso         # what got worse since the previous run
tp help                    # every command
```

`tp` starts the same scripts described below, each in its own process, and passes extra switches on (`tp assess admin@client.com -Quick`). A listed client runs through the batch runner, so its Skip flags, tenant ID check and declared products apply. Nothing `tp` offers changes a tenant: `Apply-TPBaseline.ps1` and `Register-TPTenant.ps1` are run by name. `tp install` writes one launcher for the signed-in user, needs no administrator rights and changes no PATH, profile or execution policy; `tp uninstall` removes it. The launcher points at this folder, so run `install` again after moving it. If your execution policy blocks local scripts, `tp` is blocked too.

`tp setup` looks at the PowerShell version, the module versions, whether modules sit in OneDrive, the output drive, `Config/clients.json` and the optional Python and Pode parts. The check changes nothing and signs in to nothing; `Install-TPPrerequisites.ps1` starts only after you answer yes. It exits 0 when the computer is ready and 4 when it is not. It does not check your access to a client: `tp assess admin@client.com -WhatIfConnections` does that.

**Where your files are kept.** In a copy you clone or unzip, reports go to `output\` and client files (`clients.json`, answer files, exceptions, profiles) to `Config\`, both inside the folder. In a copy made by the installer both folders are under `%LOCALAPPDATA%\TenantPosture` (on Linux and macOS, the same per-user application-data folder), so replacing the program folder never touches them, and `tp setup` prints the path. Where this page says `output\` or `Config\clients.json`, an installed copy reads it under that folder. `-OutputPath`, `-OutputRoot` and `-ClientsFile` override the default either way.

### Single Tenant Run

```powershell
# Clone repo
git clone https://github.com/Blackvectra/TenantPosture
cd TenantPosture

# Run assessment
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com

# Each run gets its own folder, .\output\<client>\<yyyyMMdd-HHmmss>\ (DEPLOYMENT.md):
#   client\    the report and other documents written for the client
#   internal\  the results JSON, the run log and working files; keep these to yourself
# Names are not redacted in either folder: read a file before you send it.
```

### Quick Triage, Delta, and CI Exit Codes

For automation pipelines and fast triage:

```powershell
# Quick scan — only Critical + High controls (faster, lower noise)
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -Quick

# Partial run — re-check one fix, a workload, or a list (wildcards allowed).
# Signs in only to what the selected controls read; the report says it is partial.
.\Invoke-TPAssessment.ps1 -TenantDomain client.com -ControlId EXO-1.6
.\Invoke-TPAssessment.ps1 -TenantDomain client.com -ControlId 'AAD-*' -ExcludeControlId 'AAD-17.*'

# Compare against a prior baseline JSON — emits a delta report
# (score delta, finding regressions, and drift in Conditional Access policies,
# active and eligible role assignments, tenant-wide consent grants and DMARC)
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com `
    -BaselineResults .\output\client.com\20260415-090000\internal\client-20260415-090000-results.json

# CI / Task Scheduler thresholds — non-zero exit when posture drifts
# Exit 10 = critical threshold, 11 = high threshold, 12 = score threshold
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com `
    -FailOnCritical 1 -FailOnHigh 5 -FailOnScoreBelow 70
```

Every run now classifies the tenant into a **Tenant Security Maturity Tier** (Initial / Developing / Defined / Managed / Optimizing) — the label appears in the console summary and is embedded in the JSON metadata for downstream dashboards. The tier is computed over the controls that were scored; when any check produced no verdict (an errored evaluator, an unrecognized state), a collection the run attempted failed or came back partial (a view-only collection no control reads, such as the group hygiene list, excepted), or no control was scored, `Maturity.EvidenceComplete` is false, the label reads `… (provisional: evidence incomplete)` and `Maturity.Qualification` says how many findings the tier claims nothing about. A skipped collection that a control reads leaves the evidence incomplete too, with its own reason: a `-Skip*` flag reads `… (provisional: collection skipped)` and is listed in `Maturity.SkippedCollectors`, and a service the tenant's Microsoft cloud does not offer reads `… (provisional: not available in this cloud)` and is listed in `Maturity.CloudUnavailableCollectors`. The run is still a full run; when several reasons apply they share one parenthesis, separated by semicolons. A client run with `-SkipPurview` or `-SkipPowerPlatform`, as Business Standard clients usually are, therefore gets a provisional label. A service the run meant to read but could not connect (Exchange, Purview, Teams or Graph), including Purview with a certificate or managed-identity sign-in and Teams with a managed identity, is recorded as a failed collection, so its label is provisional too. The tier is the lower of a score tier (at least 90, 75, 60 or 40, compared on the unrounded score) and a gap tier (no open Critical or High; no Critical and a High count of at most three; no Critical and a High count of at most ten; a Critical count of at most five), where an open control is a Gap or a Partial counted once per control; `Maturity.LimitedBy` says which one set it.

### Every `Invoke-TPAssessment.ps1` parameter

`-Web`, `-RegisterApp`, `-DistributionListsOnly` and `-FromResults` each take over the run, so at most one of them is accepted. The first three are deprecated and will be removed in the next release: each prints a warning and forwards to its own script (`Start-TPViewer.ps1`, `Register-TPTenant.ps1`, `Invoke-TPDistributionListAssessment.ps1`), passing on the parameters that script takes and naming the ones it ignores; every refused combination below, these included, is named and stops the run with exit 4 before anything signs in or is written (one table, `Lib/Get-TPRunConflict.ps1`).

<!-- parameter-reference:start -->
| Parameter | What it does |
|---|---|
| `-UserPrincipalName` | Admin account to sign in as. |
| `-TenantDomain` | Tenant to assess. Pins the sign-in to it and reads the client's app ID, certificate and `ThirdPartyEDR` from `Config/clients.json`. Also the target of `Register-TPTenant.ps1`. |
| `-ClientsFile` | The clients file this run reads the client's record from (declared EDR and awareness product, monitoring addresses, baseline tier, collectors, routing domain). Default `Config/clients.json`. The batch runner passes the file it was given, so one file kept outside the repository serves a whole batch. Read together with `-TenantDomain`; a named file that is missing or not valid JSON stops the run (exit 4) before anything connects. |
| `-AppId`, `-TenantId`, `-CertificateThumbprint`, `-OrganizationDomain` | App-only certificate sign-in for unattended runs. `-OrganizationDomain` is the tenant domain Exchange Online needs; with `-TenantDomain` it is filled in from `clients.json`. |
| `-ManagedIdentity` | Sign in as the Azure managed identity the script runs under (an Azure Automation account), with `-OrganizationDomain <tenant>.onmicrosoft.com`. No certificate or secret. Refused with any other sign-in parameter, `-TenantDomain`, `-RegisterApp`, `-Web`, `-FromResults` or `-DistributionListsOnly` (exit 4). Teams, Purview, the SharePoint shell and Power Platform are not assessed, and Teams and Purview are recorded as collections that did not complete, so the maturity label is provisional unless `-SkipTeams` and `-SkipPurview` record them as skipped. See [Cloud runs with a managed identity](#cloud-runs-with-a-managed-identity-prototype). |
| `-RegisterApp` | **Deprecated:** forwards to `.\Register-TPTenant.ps1 -TenantDomain <domain>`. One-time onboarding: registers a read-only enterprise app and certificate in the tenant so later runs can sign in app-only. Needs an account that can create app registrations. |
| `-GrantConsent` | **Deprecated** with `-RegisterApp`: passed on as `Register-TPTenant.ps1 -GrantConsent`, which grants admin consent immediately (Global Administrator). Without it you get a consent URL to hand to one. |
| `-Environment` | The Microsoft cloud the tenant lives in: `commercial` (default), `gcc`, `gcchigh` or `dod`. Graph, Exchange Online, Purview, Teams and the SharePoint shell sign in to that cloud and every Graph request goes to its Graph host; `commercial` and `gcc` use the worldwide endpoints. Power Platform (with Copilot Studio), Defender for Endpoint and Azure Resource Manager (Microsoft Sentinel and Azure Monitor) are read from the cloud's own hosts too: the US Government Power Platform and Defender for Endpoint hosts in `gcc`, `gcchigh` and `dod`, and Azure Government in `gcchigh` and `dod` (`gcc` reads the worldwide Azure, which Learn pairs GCC with). Those hosts are as Microsoft documents them and have not yet been confirmed on a live US Government tenant (`docs/TP-LIVE-VALIDATION.md`). One service is still not read: Teams in an app-only run in `gcchigh` and `dod`, because its certificate sign-in has no cloud parameter; its controls say "Not available in this Microsoft cloud" with the service and the cloud named. Those controls are not assessed, neither a pass nor a failure, and get their own line in the Assessment Scope; no exception is registered for them, so they never make the run exit 3. The results file records the cloud as `Metadata.Environment`. An onboarded client's `clients.json` record names its cloud (`Environment`, written by `Register-TPTenant.ps1`), and a `-TenantDomain` run uses it; a typed `-Environment` that differs from the record stops the run before any sign-in (exit 4). A run that looks the tenant up by domain, or whose record predates `Environment`, also stops when the tenant's sign-in metadata says Azure Government (GCC High or DoD) and `-Environment` is `commercial` or `gcc`, or the reverse; GCC cannot be told apart from commercial, nor DoD from GCC High, so those are not checked. The GDAP batch runner skips a GCC High or DoD client and says how to run it. |
| `-SkipPurview` | Skips Purview (Security & Compliance), which is assessed by default; the controls that read it report "not assessed" (PVW-3.1 reads Azure instead and follows `-SkipAzure`), and the maturity label reads provisional (collection skipped). |
| `-IncludePurview` | No longer needed: Purview is on by default. Kept so existing commands still run. |
| `-IncludeSharePointShell` | Also reads the SharePoint settings Graph does not expose, through the SharePoint Online Management Shell in a Windows PowerShell child process. One extra sign-in; an Attack Surface Reduction rule that blocks process creation stops it, and those controls then report not assessed. |
| `-SkipTeams`, `-SkipSharePoint`, `-SkipIntune`, `-SkipPowerPlatform`, `-SkipDNS` | Skip that workload; its controls report "not assessed" (neither a pass nor a failure), the scope section says which flag skipped them, and the maturity label reads provisional (collection skipped). |
| `-SkipAzure` | Skips the Azure Resource Manager read of Microsoft Sentinel analytics rules and data connectors and Azure Monitor log search alert rules. Without it, AAD-10.3 can credit an alert rule configured there and PVW-3.1 the Microsoft 365 data connector; the read needs the custom Azure role in `Onboard/TenantPosture-AzureMonitoringReader.json` (six read actions), assigned by an Owner or User Access Administrator (`docs/prerequisites/permissions.md`). A delegated run may open one more browser sign-in for it. With the flag, PVW-3.1 is not assessed and says Azure was skipped, AAD-10.3 is judged from the Defender XDR rules alone, and the maturity label reads provisional (collection skipped), because PVW-3.1 reads that collection. Without it, a failed read (no token, a refusal, a cap) leaves those surfaces not assessed and makes the maturity label provisional; an empty subscription list does not. |
| `-SkipSignInEvidence` | Skip the 30-day sign-in log reads (27 filtered beta queries). They feed only the baseline's effectiveness column, never a verdict; with the flag those rows read "skipped by the operator", and the maturity label is unaffected. Without it the collector shows each read on the console and stops at a 10-minute time budget (`-SignInEvidenceBudgetMinutes` changes it), marking whatever it did not read as incomplete. |
| `-SignInEvidenceBudgetMinutes <1-120>` | How long the sign-in evidence reads may run before the collector stops and marks the reads it did not make as incomplete. Not given: 10 minutes. A busy tenant can need longer; a request already sent is not interrupted. |
| `-DnsDomains` | Domains for the email-authentication DNS checks. Default: the tenant's accepted (or verified) domains. |
| `-DeviceResults` | Folder of endpoint results from `Device\Invoke-TPDeviceCompliance.ps1`; adds the DEV-* controls. |
| `-ScapResults` | SCAP scan results (XCCDF or ARF from DISA SCC or OpenSCAP): a folder (searched for `*.xml`) or one file. Writes `<base>-scap.html` / `.md`, a separate view of each STIG or CIS benchmark rule across the scanned hosts (failing hosts named). It is never scored, and the page says TenantPosture did not verify the results and covers only the hosts in the files. `New-TPScapView.ps1 -Path <folder>` builds the same view offline. |
| `-MonitoringAddress` | The NRG monitoring address(es) alert policies should notify (an address, or `@domain`). DEF-3.4 and EXO-3.3 compare each enabled policy's recipients with it; without one, routing to NRG is reported as not assessed. Also read from the client's `MonitoringAddresses` in `Config/clients.json`, then `MonitoringAddresses` in `Config/branding.psd1`. |
| `-ThirdPartyEDR` | A non-Microsoft EDR such as `'Cortex XDR'`. The Defender endpoint checks report as covered by it (declared, not verified) and leave the score. |
| `-ThirdPartyAwareness` | A non-Microsoft phishing simulation / security awareness platform such as `'KnowBe4'`. DEF-4.6 (Attack Simulation Training) reports as run on it (declared, not verified) and leaves the score instead of scoring as a gap or a license upgrade. |
| `-Quick` | Critical and High controls only. |
| `-ControlId` | A partial run: assess only the controls whose ID matches these wildcard patterns, e.g. `EXO-1.6` (re-check one fix), `'AAD-*'` (a workload) or `AAD-1.2,AAD-1.3,'SPO-5.*'`. Only those controls' evaluators run, only the collectors they read, and only the services those collectors need are signed in to (Graph always). A pattern that matches nothing stops the run (exit 4) before any sign-in, and so does a combination with `-Quick`, `-FromResults`, `-DeviceResults`, `-SSPQuestionnaire` or `-MonthlyReport`. Every report says the run was partial; the other controls read "not assessed: not selected", and the score and maturity tier cover the selected controls only. |
| `-ExcludeControlId` | Leave these controls out, by the same wildcard rule; alone, everything else is assessed. |
| `-OutputPath` | Output folder. Default `.\output`. Must be on a volume that can hold file permissions (NTFS or ReFS): the results JSON is written only where the signed-in user, SYSTEM and Administrators alone can read it, so a folder on an exFAT or FAT32 drive is refused before any sign-in, with the remedy. |
| `-AllFiles` | Every deliverable as its own file (Markdown summary, playbooks, XLSX matrix, remediation script, NIST matrix, SSP, improvement plan). The default is the HTML report plus the results JSON. |
| `-JsonOnly` | The results JSON only. Refused with `-ReportView` and `-Preset`. |
| `-Preset` | A name for a usual set of reports. `Standard`: the main report only. `Prospect`: `-ProspectSnapshot`. `Onboarding`: `-OnboardingReport -SecurityReview -ChangeImpact -AccountLifecycle`. `Compliance`: `-NISTMatrix -SSP -ImprovementPlan`. It adds to `-ReportView` and the switches (`-Preset Compliance -HIPAA`), works with `-FromResults`, and never changes what is collected, judged or scored. `Invoke-TPBatchAssessment.ps1 -Preset` applies it to every client. |
| `-ReportView` | The optional deliverables in one list, each value named after the switch that writes it: `-ReportView NISTMatrix,SSP` is `-NISTMatrix -SSP`, and `All` is `-AllFiles` (so it leaves out the questionnaires and the monthly report, as `-AllFiles` does). The values are `All`, `AccountLifecycle`, `BOD2501`, `CAChecklist`, `ChangeImpact`, `GroupHygiene`, `HIPAA`, `ImprovementPlan`, `IntuneChecklist`, `ManualReviewQuestionnaire`, `MonthlyReport`, `NISTMatrix`, `OnboardingReport`, `PhysicalReviewQuestionnaire`, `ProspectSnapshot`, `SecurityReview`, `SSP` and `SSPQuestionnaire`. An addition: every switch still works, and a value is refused wherever its switch is (for example `OnboardingReport` with `-ControlId`). |
| `-Framework` | Framework cards the report shows: `NIST`, `CIS`, `SCuBA`, `CMMC`, `EssentialEight` or `All`; the active profile's `DefaultFramework` when not given (NRG profile: NIST; NLS and neutral: All). `EssentialEight` shows the ASD Essential Eight mapping view (controls by strategy and state, no percentage, no maturity level); `All` is the four scored cards. Presentation only; every framework is still scored. |
| `-Profile` | The profile to run with: `Config/profiles/<name>.psd1` (company, colors, default framework, DMARC reporting address, declared EDR and awareness platforms, monitoring addresses). Without it, `Config/branding.psd1`. Same as `TP_PROFILE` in the environment, which every entry point reads. `nrg` and `nls` ship. Make your own with `New-TPProfile -Name acme -CompanyName 'Acme Managed IT' …` (validated, written as data); `Get-TPProfile` lists them. |
| `-BaselineTier` | NRG Security Baseline tier the client is held to: `Minimum` (CIS M365 v7.0.0 E3 Level 1), `Standard` (default; adds E5 Level 1) or `Hardened` (adds Level 2). The baseline is the CIS benchmark itself (v2.0): a recommendation no control checks is listed as a manual row, never a pass. Read from the client's `BaselineTier` in `clients.json` with `-TenantDomain`. A view over the findings: it changes no verdict and no framework score. |
| `-BaselineResults` + plan | Before connecting, the entry point prints the NRG baseline plan: how each required control is expected to resolve (automatic, manual, third-party handled, optional collector, skipped, license blocked, or licensing unknown until connection). With `-BaselineResults`, licensing comes from that prior run (unknown when that run's license read did not succeed). After the run the results JSON carries `BaselinePlan` and `BaselinePlanComparison`. Standalone, connecting to nothing: `.\Get-TPBaselinePlan.ps1 -TenantDomain client.com -BaselineTier Standard [-ResultsPath prior.json]`. The standalone script also takes every workload skip switch of the entry point (each flag of `Get-TPWorkloadSkipMap`, which `TP.BaselinePlan.Tests.ps1` holds to its parameters), `-ThirdPartyEDR` and `-IncludeSharePointShell`. A `clients.json` record for the domain supplies the tier and the EDR when they are not given, and turns on each skip flag it sets and its `SharePointShell` collector flag. `.\Get-TPBaselinePlan.ps1 -TenantDomain client.com -OutputPath plan.json -PassThru` also writes the plan as JSON and returns it. |
| Reason contract | Every baseline row in the results JSON, the HTML and the Markdown carries `ReasonCode` (a stable code from an ordered catalog: `ManualVerificationRequired`, `SkippedByOperator`, `ThirdPartyHandled`, `OptionalCollectorRequired`, `LicenseBlocked`, `LicensingUnknown`, `CollectorUnavailable`, `EvidenceStale`, `EvidenceNotRead`, `EvaluationError`, `ControlFailed`, `Satisfied`, `NotApplicable`, `Automatic`) and a one-sentence `Reason`. The catalog itself is written as `BaselineCompliance.ReasonCodes`, so a consumer keys on the code and never parses prose. |
| Coverage lines | Two metrics derived from the reason contract and kept apart from each other and from the score. Evidence coverage: of the applicable required controls (NotApplicable excluded), how many have usable evidence (Satisfied, ControlFailed, ThirdPartyHandled); LicenseBlocked is in the denominator and shown separately; the gaps are listed by code. Effectiveness coverage: how many required controls have an Effective or Ineffective reading; configuration evidence never counts. Written as `BaselineCompliance.EvidenceCoverage` and `BaselineCompliance.EffectivenessCoverage`, printed on the console and rendered in both reports. |
| Exception cmdlets | `New-TPBaselineException -TenantDomain client.com -ControlId AAD-2.3 -Reason … -CompensatingControl … -Approver … -ReviewDate 2027-01-15 [-ExpiryDate …]`, plus `Get-`, `Set-` and `Remove-TPBaselineException`. Writes `Config/baseline-exceptions/<tenant>.psd1` as data-only PSD1 with an atomic, re-read-verified save; refuses a control outside the baseline, a review date not in the future, an expiry before the review, and a second active exception for the same control; preserves and reports an existing entry that is not in force rather than repairing it; honors PowerShell's WhatIf and Confirm semantics. An exception changes the baseline disposition only, never the observed state, and never `BaselineVersion`. The same file's optional `EmergencyAccess` block lists approved emergency-access (break-glass) principals by Entra object id with approver and dates (`Config/baseline-exceptions/example.psd1`): a Conditional Access control whose only shortfall is that every qualifying policy excludes those principals reports "Approved emergency-access exceptions" and names them, as Satisfied, when every one is on the record and current; a principal not on the record, or lapsed, keeps the finding Partial and is named. The record is the approval; an account's name alone establishes nothing. |
| Per-client collector flags | A `Collectors` block on a `clients.json` record (`"Collectors": { "SharePointShell": true }`) declares opt-in collectors for that client. The entry point, the batch runner and the standalone plan all read it. An operator expectation, not proof: the run still reports a collector that fails, and the plan comparison names the row. |
| `-NISTMatrix` | Standalone NIST SP 800-53 Rev 5 matrix. |
| `-SSP`, `-SSPAnswers` | NIST SP 800-171 Rev 2 System Security Plan. Answers come from `Config/ssp/<tenant-domain>.psd1` unless `-SSPAnswers` names a file. |
| `-HIPAA` | HIPAA Security Rule readiness view (45 CFR 164 Subpart C): every standard and implementation specification, Required or Addressable, with the tenant evidence for it or "attestation required". Not a risk analysis and not a compliance determination. Markdown + HTML. Also writes the **client-facing HIPAA report** (`<base>-hipaa-report.html`; see below). |
| `-Pdf` | Prints the client-facing HIPAA report to PDF with the Microsoft Edge (or Chrome) already on the computer, headless. When no browser can print it the run says so and the HTML prints to PDF from any browser. |
| `-ClientName` | The client name on client-facing reports (default: `ClientName` in `clients.json`, else the tenant domain). |
| `-BOD2501` | CISA BOD 25-01 required-configurations view for government clients: every Microsoft 365 policy CISA lists as required (`Config/bod-25-01-required.json`, 56 policies), what this assessment's checks found for it and what they do not check, with the ScubaGear result beside it when `-ScubaResultsPath` is given and disagreements flagged for review. A technical readiness view, not an attestation; ScubaGear's report is what CISA expects. Markdown + HTML. Implied by `-AllFiles`. |
| `-SSPQuestionnaire`, `-SSPQuestionnaireFamily` | Fillable client questionnaire for the SSP requirements the run could not evidence, optionally for one 800-171 family (for example `3.9`). Not included in `-AllFiles`. |
| `-ManualReviewQuestionnaire`, `-ManualReviewWorkload` | Fillable questionnaire for the controls the run could not assess, optionally for one workload (for example `SPO`). Not included in `-AllFiles`. |
| `-PhysicalReviewQuestionnaire` | Fillable questionnaire for the physical and off-tenant controls (server room, media, disposal, maintenance, remote and wireless access, leavers), pre-filled from `Config/physical-review/<tenant>.psd1`. Never scored. Not included in `-AllFiles`; `New-TPPhysicalReviewQuestionnaire.ps1` writes the same file without a scan. |
| `-ImprovementPlan` | Ordered NIST SP 800-53 improvement plan with the projected coverage after each step. |
| `-ChangeImpact` | What fixing each open item would break (`<base>-change-impact.html` / `.md`): **Implement now** (licensed, documented as invisible to users), **Needs planning** (someone will notice), and **Could break accounts** (can lock a person, an administrator, a device or a mailbox out), each risky change naming the accounts the run's data shows would be affected and the emergency-access accounts to exclude. The view is always in the results JSON (`ChangeImpact`, read by the MCP server's `tenantposture_get_change_impact`); this switch writes the files. Implied by `-AllFiles`; works with `-FromResults`. |
| `-CAChecklist` | The Conditional Access checklist the way Maester checks it (`<base>-ca-checklist.html` / `.md`): is each policy Microsoft recommends in place and on (a report-only one is named, never a pass), are the existing policies set up safely (break-glass exclusions, sync accounts, deleted or unprotected groups, exclusions with no fallback), and what Microsoft's What If evaluation says for five sampled users and the approved break-glass accounts. Each missing recommended policy is written as a report-only policy file in `<base>-ca-policies\` for an administrator to review and import; the tool creates nothing. Always in the results JSON (`CAChecklist`); implied by `-AllFiles`; works with `-FromResults`. |
| `-SkipCAWhatIf` | Skip the What If simulation (Microsoft's evaluate action: the tool's one POST, an evaluation that changes nothing). |
| `-IntuneChecklist` | The Intune and endpoint checklist the way Maester checks it (`<base>-intune-checklist.html` / `.md`): Intune tenant settings, iOS / Android / macOS compliance policies, iOS and Android app protection, the standard protection ASR rules, Windows LAPS and Defender Antivirus values, each with what to set when it is not met. Always in the results JSON (`IntuneChecklist`); implied by `-AllFiles`; works with `-FromResults`. |
| `-SecurityReview` | The client-facing security configuration review (`<base>-security-review.html`, and a PDF with `-Pdf`): the Conditional Access and Intune checklists as recommended next steps with what to change, policies ready to turn on, what is in place and what could not be checked, in plain language with no policy names; accounts are named only in its Account lifecycle section (display name and UPN, up to 25 per check with the total). Not written from a partial or quick run. `New-TPSecurityReview.ps1 -ResultsPath` builds it offline from a saved results file. |
| `-AccountLifecycle` | Leavers and direct access (`<base>-account-lifecycle.html` / `.md`): disabled accounts that still hold a license, an admin role (permanent or eligible) or mailbox forwarding; enabled member accounts with no sign-in in 35 days (AAD-12.3's read, each with its last successful sign-in; guests are out of scope); licenses and admin roles assigned directly to a person rather than through a group. Each check is named, none found (a complete read, covering only what was read), not established (an incomplete read that found nobody) or not read (with the reason); up to 25 accounts per check with the total. A view: no finding, no score. Always in the results JSON (`AccountLifecycle`) and in the client security review; implied by `-AllFiles`; works with `-FromResults`. |
| `-GroupHygiene` | Group hygiene (`<base>-group-hygiene.html` / `.md`): Entra ID groups whose names do not match the client's naming convention, likely duplicate groups for review, and what Entra ID's own group naming policy (`PrefixSuffixNamingRequirement`, `CustomBlockedWordsList`) is set to, as read. The convention is one or more regular expressions, optionally per group type, in `Config/group-naming/<tenant-domain>.json` (schema `Config/schema/group-naming.schema.json`, example `Config/group-naming/example.json`; per-client files are not tracked); with none, the naming section says "No naming convention configured; not assessed". Duplicates are named by the rule that matched: the same name once case, spaces and punctuation are ignored; names one or two edits apart (a typo); identical member sets, compared only where both memberships were read completely (from Graph beta, because v1.0 does not list service principals as members). Dynamic, synced and role-assignable groups are labeled. Groups are shown by display name and object id with a member count, never a member. Suggests renames and merges; performs none. A view: no finding, no score. The switch (or `-AllFiles`) also reads each group's members, one request or more per group, capped. Always in the results JSON (`GroupHygiene`); implied by `-AllFiles`; works with `-FromResults`. |
| `-OnboardingReport` | The new-client onboarding report (`<base>-onboarding.html` / `.md`): executive one-pager, what is working, what needs attention, a 30/60/90-day plan from the operational-impact effort classes and the license gate, the license decisions, and the coming Microsoft changes when `Config/microsoft-changes.json` exists. Covers the whole tenant: refused with `-ControlId` (exit 4 before sign-in); implied by `-AllFiles`, which skips it with a note on a partial or quick run. |
| `-ProspectSnapshot` | The prospect snapshot (`<base>-prospect-snapshot.html` / `.md`): one printable page for a prospective client. The tenant and run date; how complete the evidence is (controls scored and not assessed, from the Assessment Scope buckets, and the maturity label, provisional when the evidence is incomplete); the top five open findings (worst state per control, Gap then Partial by severity) with their business risk and current value; one line per kind of control the run did not assess; the contact and offer from the profile (`ProspectOffer`); and, on a second printed page, a trace of the first top finding in five steps (the risk, what the review read and how completely, why it is open, who a fix affects from the change-impact view, and the fix). Names no account, policy or group: a current value is shown only when it holds no address and none of the names in the run's raw data. A view: no finding, no score. Refused with `-ControlId` (exit 4 before sign-in); implied by `-AllFiles`, which skips it with a note on a partial or quick run; works with `-FromResults`. From a saved file: `New-TPProspectSnapshot.ps1`. |
| `-ProofAgainst` | Proof of fix: after this run, compare it with an earlier results file of the same tenant and write `<tenant>-proof-<time>.html` / `.md` (each control this run covered: state before and after, Resolved / Improved / Not resolved / Regressed / Not verifiable / No earlier verdict / Already met). The file is checked before anything signs in; another tenant's file or an older "after" run is refused. Pair it with a `-ControlId` re-check after fixing. |
| `-AiReadinessRules` | The client's AI readiness rules file (`.psd1`) for the AI readiness review written with the run. Read before anything connects: a file that cannot be read or is refused stops the run with exit 4. Without it the review uses the default conditions. |
| `-AiReadinessRun` | Assess only the controls the AI readiness review needs (Exchange Online is not connected) and write the review. Refused with `-ControlId`, `-ExcludeControlId`, `-Quick`, `-Framework` and `-JsonOnly` (exit 4); exit 4 when the review was not written. `.\Invoke-TPAiReadinessAssessment.ps1` runs it. |
| `-DistributionListsOnly` | **Deprecated:** forwards to `.\Invoke-TPDistributionListAssessment.ps1`. The distribution-list scan: signs in to Exchange Online only and writes `<tenant>-<time>-distribution-lists.txt` and `.csv` (members, settings, who can reach each list, the recommendation). Read-only; every other area is not assessed. See [Distribution-list scan](#distribution-list-scan--invoke-tpdistributionlistassessmentps1). Not part of `-AllFiles`. |
| `-MaxMembersPerList`, `-MaxLists` | Passed on with `-DistributionListsOnly`. Bounds for the distribution-list scan: members read per list (default 500) and lists read per run (default 5000). A larger list or tenant is reported as truncated, never as complete. |
| `-MonthlyReport`, `-MonthlyDeltaPath`, `-MonthlyPriorPath` | Monthly MSP report. Work state comes from the delta `.psd1`, the trend from last month's JSON. |
| `-FromResults` | Republish every report from a saved results JSON, without signing in. With `-TenantDomain`, the file must record that client's tenant ID; a file for another tenant, or one that records none, is refused (exit 4) before anything is written. |
| `-BaselineResults` | Compare with a prior results JSON (delta report). |
| `-ScubaResultsPath` | A ScubaGear `ScubaResults.csv` or `ScubaResults_<id>.json` (one file, not the folder). A file that is not a ScubaGear result is reported and skipped; the site is still built. The report site shows each mapped result beside the NRG control as an independent comparison (a separate standard, never a score). |
| `-SkipReportSite` | The multi-page report site (`<base>-report/`: landing page, one page per workload, `ActionPlan.csv`) is written automatically with every run that writes reports and with `-FromResults`; this turns it off. |
| `-FailOnCritical`, `-FailOnHigh`, `-FailOnScoreBelow` | Exit 10, 11 or 12 when the threshold is crossed; 0 (default) turns it off. `-FailOnScoreBelow` compares the unrounded worst-case score, which counts every errored control as a gap, so a score of 69.6 does not pass 70 and a run whose checks errored cannot pass on the checks that ran. |
| `-NonInteractive` | Never prompts. Missing modules end the run with exit code 1 instead of an install prompt. |
| `-WhatIfConnections` | Connects, prints the connection table, and stops before collecting anything. Refused with `-DistributionListsOnly`, `-FromResults`, `-RegisterApp` or `-Web` (exit 4), which would otherwise run in full. |
| `-KeepSession` | Leaves the shared sign-in connected afterwards. The batch runner passes it. |
| `-Web`, `-WebPort` | **Deprecated:** forwards to `.\Start-TPViewer.ps1`, with `-WebPort` passed on as the viewer's port. Opens the local report viewer instead of a terminal run (loopback only, port 8765 by default). It shows past runs and starts no assessment. |
<!-- parameter-reference:end -->

### MSP Batch Run (GDAP)

```powershell
# 1. Add your clients to Config\clients.json (TenantId + DelegatedOrg required), or keep the file
#    anywhere else and name it with -ClientsFile. It holds client data: do not commit it.
# 2. One browser login covers all tenants via GDAP relationships
.\Invoke-TPBatchAssessment.ps1

# Run a single client
.\Invoke-TPBatchAssessment.ps1 -OnlyClient example.com

# Preview what would run: each client with the profile and the declared EDR and awareness product its record sets
.\Invoke-TPBatchAssessment.ps1 -WhatIf

# A clients file kept outside the repository
.\Invoke-TPBatchAssessment.ps1 -ClientsFile ~/tp-clients.json

# The same partial run for every client (passed through to each assessment)
.\Invoke-TPBatchAssessment.ps1 -ControlId 'EXO-1.6','DEF-*'

# After each client's run, a drift report against that client's previous run (Drift column in the summary)
.\Invoke-TPBatchAssessment.ps1 -DriftReport

# The monthly run in one command: every client, drift, then the fleet dashboard (output\fleet\)
.\Invoke-TPBatchAssessment.ps1 -DriftReport -FleetDashboard
```

Each client's run also writes its AI readiness review. When `Config/ai-readiness/<client slug>.psd1` exists the batch passes it as `-AiReadinessRules` (no `clients.json` field), and the summary's "AI Readiness Reviews" section links each review that was written.

A client record may set `Profile` (a name in `Config/profiles/`), `ThirdPartyEDR` and `ThirdPartyAwareness`, so clients of
different practices share one batch; without a `Profile` the run uses `TP_PROFILE`, else `Config/branding.psd1`. A profile
or product name that is not valid stops the batch before any sign-in. The assessments read the same file the batch was given.

### Incident Response — Email-IR (mailbox compromise)

Three separate entry points for a *suspected account compromise* (BEC, stolen
credentials, attacker inbox rules, mass outbound). These are distinct from the
posture assessment above — they focus on one or more **mailboxes during an
incident**, not the 270 tenant controls.

**1. You already know which user** — `Invoke-TPEmailAssessment.ps1`
Runs with **the user's own credentials** (delegated sign-in, *no admin scope
needed*). Scans inbox rules, forwarding, outbound activity, phish origin, auth
methods, and OAuth consents for that one mailbox.

```powershell
# Assess one mailbox (browser sign-in as that user, or an admin who can read it)
.\Invoke-TPEmailAssessment.ps1 -UserPrincipalName alice@corp.com

# Wider sent-items window + public RDAP domain-age enrichment
.\Invoke-TPEmailAssessment.ps1 -UserPrincipalName alice@corp.com -WindowDays 14 -EnableThreatIntel

# Unattended / SOAR: no prompts, exit 10 if any Critical IoC is found
.\Invoke-TPEmailAssessment.ps1 -UserPrincipalName alice@corp.com -NonInteractive -FailOnCriticalIoC
```
Output: `.\output\<upn>\<timestamp>-email-incident.html` + `-email-incident.md` + `-email-results.json`.

**2. You suspect compromise but don't know which user** — `Invoke-TPSignInTriage.ps1`
**Admin sign-in.** Pulls the tenant sign-in logs, scores every user for IoCs
(failed→success bursts, anonymous-IP / Tor, impossible travel, Identity
Protection risky users, out-of-state), ranks them, then auto deep-dives the top
users' mailboxes in the same session (`Mail.Read.Shared`, which reads a mailbox only
where Exchange already grants your account access to it; inbox rules and mailbox
settings are not readable that way and are reported as not read, with the
`Get-InboxRule -Mailbox` command to check them).

```powershell
# Full triage: rank users, then deep-dive the top 5 scoring >= 30
.\Invoke-TPSignInTriage.ps1

# Triage only — rank users, do NOT read any mailbox (e.g. BAA restriction)
.\Invoke-TPSignInTriage.ps1 -SkipMailDive

# Dive deeper / widen the window
.\Invoke-TPSignInTriage.ps1 -DeepDive 10 -WindowDays 14
```
Output goes to `.\output\IR-Triage\`. Required admin scopes: `AuditLog.Read.All`,
`IdentityRiskyUser.Read.All`, and `Mail.Read.Shared` (only when deep-diving).

**3. Morning sweep across every GDAP client** — `Invoke-TPBatchSignInTriage.ps1`
Runs the sign-in triage across all active clients in `Config\clients.json`, one
login via GDAP — the same multi-tenant model as the batch assessment.

```powershell
.\Invoke-TPBatchSignInTriage.ps1
```

> Tip: run `Get-Help .\Invoke-TPSignInTriage.ps1 -Full` for every parameter, or
> open the script header — each lists its full switch set and exit codes
> (`0` ok, `1` auth, `10` critical IoC found).

### Local Web GUI

`Start-TPViewer.ps1` opens a local report viewer in your browser. (It replaces
`Invoke-TPAssessment.ps1 -Web`, which still forwards to it for one release.) It is a Pode-backed loopback server on `127.0.0.1:8765`; it never
exposes itself to the network and never sends tenant data anywhere. It lists the
runs already in the output folder and shows each one's HTML report inline.

Only the page it opens can read your runs. Each start makes a new random launch key; the
address it opens (and prints) carries it after the `#`, `http://127.0.0.1:8765/#key=...`, which
a browser never sends to a server. The page keeps the key for that tab and that port only, and
sends it with each request. Without it the server answers 403, so another program or user on
the same machine cannot read the reports, and another local web server your browser visits is
never given the key. If the browser does not open, copy the printed address. Opening the bare
address shows an empty page. Restarting the viewer makes a new key; an old tab then shows no
runs until it is opened from the new address.

It is a viewer only. It starts no assessment, signs in to nothing and accepts no
request that changes anything: every route is a GET. Run an assessment from the
command line (`Invoke-TPAssessment.ps1`, `Invoke-TPBatchAssessment.ps1`) and
refresh the list. Earlier versions could start a scan from the page; that was
removed so that nothing a web page can reach on the loopback port can start a
tenant sign-in.

```powershell
# One-time install (free, MIT-licensed PSGallery module)
Install-PSResource -Name Pode -Version '[2.10.0,2.99.99]' -Repository PSGallery

# Launch the GUI (auto-opens your default browser)
.\Start-TPViewer.ps1

# Use a different port if 8765 is taken
.\Start-TPViewer.ps1 -Port 9000
```

The viewer reads the same `output\` folder the command line writes to, and
names runs from the same `Config/clients.json`:

- **The folder is the command line's.** The GUI reads `<repo>\output`, the folder
  `Invoke-TPAssessment.ps1` and the batch runner write to by default, whatever
  directory it was started from (it used to read the current directory's `output`
  and listed nothing when started from anywhere else). With
  `Start-TPViewer.ps1 -OutputPath D:\reports` it shows `D:\reports`.
- **Recent runs lists new and old layouts.** A run writes
  `output\<client>\<time>\client\` and `internal\`; runs from before that layout are files
  directly in `output\<domain>\` or in `output\`. All are listed once each, newest first, and
  a file directly in `output\` is marked "command line". A flat run is named the way its client is named in
  `Config/clients.json` (found by tenant id, then by routing domain), because a
  results file records the tenant's initial `.onmicrosoft.com` domain while the
  GUI files the same client under its own domain; with no match it is the domain
  the results file records, then the tenant tag in its file name. Incident-response
  mailbox runs (`*-email-results.json`) and sign-in triage results are not
  assessments and are never listed.
- **Report site.** A run whose output includes the multi-page report site folder
  (`<base>-report\`) shows a **Report site** link beside it and in the open
  report's header. The GUI serves that folder; it does not build it. The link
  opens in a new tab (the server forbids framing) and serves only `.html` and
  `.csv` files directly inside that run's own `-report` folder, under the same
  strict Content-Security-Policy as the rest of the GUI, and the action plan is
  sent byte for byte so Excel still sees its UTF-8 byte-order mark. A request to
  leave that folder, or for any other file type, is refused; a symbolic link
  (or junction) inside it is not followed, and neither is a path that cannot be
  inspected.
- **Calling it directly.** With the module imported, `Start-TPWebServer` finds the
  repository root on its own; `-ScriptDir`, `-OutputRoot` and `-Port` are accepted.
  A relative `-OutputRoot` is relative to your PowerShell location.

**Who the server answers.** Binding to `127.0.0.1` keeps the network out, but not
a web page open in your own browser, so the server also decides per request:

- A request whose `Host` header is not `127.0.0.1:<port>` or `localhost:<port>` is
  refused with 403, on every route. This is what stops DNS rebinding, where a
  page on another site makes its own name resolve to `127.0.0.1` to read the GUI
  (reports, the run list, the report site). There is no option that adds a name:
  the viewer is not meant to be reached through a port forward or tunnel, which
  would hand every report to whoever can reach the other end (`-AllowedHost` was
  removed).
- No route accepts anything but GET, so there is nothing for a cross-site form to
  post to. The rule that guarded the old scan route is kept for any write route
  added later: anything but GET and HEAD must be `application/json`, must come
  from this server's own origin when the browser says where it came from, and
  must not be marked cross-site by the browser; such a request then finds no
  route and gets the 404 below. The server sends no CORS headers, so no
  preflight is ever granted.
- Every response is `Cache-Control: no-store` (reports are tenant data and are not
  written to the browser's disk cache) and `Cross-Origin-Resource-Policy:
  same-origin`.

**What a refusal looks like.** Every refusal under `/api/` is JSON with a stable
code and a fixed sentence that never echoes the request:

```json
{ "error": "InvalidPath", "message": "Invalid path segment." }
```

The codes are `InvalidPath` (400), `NotFound` (404) and `Forbidden` (403). Branch on `error`, never
on the sentence. Outside `/api/` (the static files and the report site) a refusal
is a plain-text sentence. A path no route serves, or a method a route does not
allow, is answered the same way (`NotFound` under `/api/`, `Not found.` elsewhere)
by a wildcard route registered last, so it carries the security headers and goes
through the request policy; the only answer Pode still sends on its own is for a
request it cannot parse at all.

The server is read-only toward tenants: listing runs and serving report files
makes no Graph or Exchange call (only a scan you start from the page does, in its
own child process). `Testing/TP.WebServer.Tests.ps1` has a context that starts a
real server; it runs where Pode 2.x (2.10 or later) is installed, which the Windows CI job is.
Run it locally after changing the GUI. The path guard, the run listing, the request
policy, the domain-name rule and the error table are pure functions in `Lib/` and
are tested without a server, so CI runs those.

### Local MCP server (AI assistant access to past results)

`Start-TPMcpServer.ps1` is a local, read-only [Model Context Protocol](https://modelcontextprotocol.io)
server that lets an AI assistant (Claude Code, Claude Desktop) answer questions about
the assessment runs already saved under `output\`: list runs, summarize one, list and
explain findings, describe a control, compare two runs of the same tenant, and show
the baseline rows and what a run did not assess. It is off by default, connects to
nothing (no sign-in, Graph, Exchange or network), writes nothing, takes no path
argument (runs are addressed by `folder` and `id`, through the web GUI's path guard)
and never serves incident-response output. Identities are replaced with stable
pseudonyms (`user-1`, ...) unless it is started with `-IncludeIdentities`, because
what it returns goes to the AI provider.

```bash
claude mcp add tenantposture -- pwsh -NoProfile -NonInteractive -File /path/to/TenantPosture/Start-TPMcpServer.ps1
```

[docs/TP-MCP-SERVER.md](docs/TP-MCP-SERVER.md) has the tool list, the Claude Desktop
configuration, the limits of the redaction and the prompt-injection caution.

---

## Architecture

```
tp.ps1                           ← The tp command: menu and command line over the scripts below (Cli/)
Install-TenantPosture.ps1        ← Installer and updater: checks GitHub's signed build record, then unpacks a release
Invoke-TPAssessment.ps1          ← Entry point (validated params, try/finally)
Invoke-TPBatchAssessment.ps1     ← GDAP batch runner (one auth, all tenants)
Invoke-TPAiReadinessAssessment.ps1 ← AI readiness run: only the review's controls, then the review (no Exchange Online)
Start-TPViewer.ps1               ← Local report viewer over saved runs (loopback only; starts no scan)
Register-TPTenant.ps1            ← One-time tenant onboarding: creates the read-only app (write scopes, -WhatIf)
Invoke-TPDistributionListAssessment.ps1 ← Distribution-list scan: Exchange Online only, read-only
Sync-TPClientRegistry.ps1        ← Adds GDAP customers missing from clients.json (switched off; reads Graph, writes only that file)
Compare-TPTenantBaseline.ps1     ← Offline two-tenant baseline comparison (connects to nothing)
New-TPFleetDashboard.ps1         ← Offline fleet dashboard across every client's saved runs (connects to nothing)
New-TPRemediationProof.ps1       ← Offline proof-of-fix certificate from two runs of one tenant (connects to nothing)
New-TPDriftReport.ps1            ← Offline drift report: what got worse since the previous run of one tenant (connects to nothing)
New-TPChangeTimeline.ps1         ← Offline change timeline: dated configuration objects in one run, since a date (connects to nothing)
New-TPProspectSnapshot.ps1       ← Offline one-page prospect snapshot from one full run (connects to nothing)
New-TPAiReadinessReview.ps1      ← Offline client-facing AI readiness review from one results file (connects to nothing)
New-TPAiUseReview.ps1            ← Deprecated: forwards to New-TPAiReadinessReview.ps1 for one release
New-TPPhysicalReviewQuestionnaire.ps1 ← Offline physical / off-tenant questionnaire for one client (connects to nothing)
Import-TPPhysicalReviewQuestionnaire.ps1 ← Reads a filled physical questionnaire PDF into Config/physical-review (connects to nothing)
Start-TPMcpServer.ps1            ← Local read-only MCP server over saved results (connects to nothing)
Invoke-TPRunLedger.ps1           ← Offline run ledger: problems runs keep meeting, from the run logs (connects to nothing)
Invoke-TPAIAnalysis.ps1          ← Optional BYOK AI commentary on saved results (off by default; reaches only the Claude API)
TenantPosture.psm1               ← Module loader (recursive dot-source, path traversal check)
TenantPosture.psd1               ← Module manifest (618 exports, dependency declarations)

Lib/                              ← Shared infrastructure
  Add-TPFinding.ps1              State management (findings, exceptions, coverage, raw data)
  Connect-TPServices.ps1         Auth (interactive browser MFA / app-only cert / managed identity; process-scoped MSAL)
  ConvertTo-TPHtmlSafe.ps1       XSS prevention (all tenant data escapes through here)
  Get-TPControlDefinitions.ps1   controls.json loader + content validation
  Invoke-TPDistributionListScan.ps1  The distribution-list scan (Invoke-TPDistributionListAssessment.ps1): Exchange Online only, read-only

Collectors/                       READ-ONLY — raw data collection, no scoring
  AAD/    (15 files)              Auth policies, CA, CA What If, users+MFA, roles, PIM, identity governance,
                                  directory settings, groups, app permissions, sign-in evidence, inventory,
                                  MFA coverage per account and report settings (AI readiness review)
  EXO/    (4 files)               Mailbox config, EXO inventory, Defender policies, distribution lists (Invoke-TPDistributionListAssessment.ps1)
  DNS/    (1 file)                SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC
  Intune/ (4 files)               Device compliance, app protection, endpoint security, Defender for Endpoint device counts
  PowerPlatform/ (2 files)        Environments, DLP, tenant settings; Copilot Studio agents (Dataverse)
  SharePoint/ Teams/ Purview/ AI/ Device/ Azure/   (1 file each)

Evaluators/                       SCORING ONLY — reads raw data, writes findings
  Test-TPControl-AAD.ps1           43 controls
  Test-TPControlEXO.ps1            29 controls
  Test-TPControlDefender.ps1       23 controls
  Test-TPControlTeams.ps1          24 controls
  Test-TPControlIntune.ps1         19 controls
  Test-TPControlPurview.ps1        18 controls
  Test-TPControlSharePoint.ps1     17 controls
  Test-TPControlCollabCis.ps1      15 controls  (CIS v7.0.0 Teams and SharePoint settings, TMS-5.x / SPO-5.x)
  Test-TPControlCopilotStudio.ps1  10 controls  (Copilot Studio agents, read from Dataverse)
  Test-TPControlDNS.ps1            10 controls
  Test-TPControl-Inventory.ps1      9 controls  (named users, mailboxes and apps as AffectedObjects)
  Test-TPControlEntraDirectory.ps1 11 controls
  Test-TPControlExchangeCis.ps1     7 controls
  Test-TPControlEntraAuthMethods.ps1  6 controls
  Test-TPControlPowerPlatform.ps1   6 controls
  Test-TPControlCopilot.ps1         6 controls  (Microsoft 365 Copilot, PPL-3.x)
  Test-TPControlMailFlow.ps1        3 controls  (connectors, transport rules, Tenant Allow/Block List)
  Test-TPControlRecoverability.ps1  3 controls
  Test-TPControlEntraAccountHygiene.ps1  3 controls  (administrator password reset and licenses, per-user MFA)
  Test-TPControlExchangeExposure.ps1  2 controls  (Direct Send, attachments on unmanaged devices)
  Test-TPControlAppPermissions.ps1  2 controls  (app-only Graph/EXO/SPO permissions)
  Test-TPControlAADCA.ps1           1 control
  Test-TPControlAADMFA.ps1          1 control
  Test-TPControlAADPrivAccess.ps1   1 control
  Test-TPControlAppCredentials.ps1  1 control
  Test-TPControlDevice.ps1          DEV-* endpoint findings (not catalog controls)
  Test-TPDistributionLists.ps1      DL-* recommendations for the distribution-list scan (not catalog controls)

Cli/     (4 files)                The tp command: what each command runs, the menu, the launcher; NOT loaded by the module

Mcp/                              Local MCP server (stdio JSON-RPC, tools, reader, redaction); NOT loaded by the module

Cloud/   (1 file)                 Azure Automation runbook for managed-identity runs (prototype); NOT loaded by the module

AI/      (11 files)               Optional AI commentary: allowlisted payloads (run evidence, control states, AI readiness review, run-ledger proposals), configuration and key, Claude request, answer validation, reports; and the development-time code review's source reader, request builder, result reader and Batches client (tools/Invoke-TPCodeReview.ps1); NOT loaded by the module

Publishers/                       (35 files; the main deliverables below)
  Publish-TPAssessmentHTML.ps1   Interactive HTML report with exec summary + findings
  Publish-TPAssessmentSummary.ps1 Markdown report for OneNote / GitHub
  Publish-TPComplianceMatrix.ps1 Framework compliance matrix (XLSX when openpyxl present)
  Publish-TPDeltaReport.ps1      Baseline-vs-current delta report (-BaselineResults)
  Publish-TPDriftReport.ps1      Scheduled-monitoring drift report (New-TPDriftReport.ps1)
  Publish-TPChangeTimeline.ps1   Change timeline from one run (New-TPChangeTimeline.ps1)
  Publish-TPBaselineTenantComparison.ps1  Tenant-vs-tenant baseline comparison (Markdown, HTML, CSV)
  Publish-TPMonthlyReport.ps1    Monthly maturity-tier trend report
  Publish-TPRemediationPlaybook.ps1 / -RemediationScript.ps1  Remediation guidance

Config/
  controls.json                   270 control definitions + framework citations
  frameworks.json                 CIS, SCuBA, NIST, CMMC, MITRE, Essential Eight metadata
  essential-eight.json            ASD Essential Eight requirements, mappings (each Partial) and coverage by strategy
  distribution-list-baseline.json Distribution-list recommendations, each with its Microsoft Learn source
  clients.json                    MSP client registry (TenantId + GDAP config)
  copilot-eligible-licenses.json  Licenses that qualify for Microsoft 365 Copilot, by SKU id (AI readiness review)
  schema/                         JSON Schemas for controls.json + clients.json (CI-enforced), the group naming files and the Copilot-eligible license list
  group-naming/                   Per-client group naming conventions for -GroupHygiene (only example.json is tracked)
  framework-baselines/            Authoritative SCuBA (ScubaGear v2.0.0) + CIS Controls v8.1 ID lists (CI-enforced)

Testing/                          217 Pester suites — the FULL suite gates every PR
  TP.Security.Tests.ps1          OWASP/ASVS static + runtime invariants
  TP.FrameworkAccuracy.Tests.ps1 Framework citations vs authoritative baselines
  TP.GraphRequest.Tests.ps1      Graph response shape (StrictMode paging regression guard)
  ...                             coverage-score, license, maturity-tier, report, helper suites

.github/workflows/                10 workflows: ci, secret-scan, codeql, dependency-review, scorecard, zizmor, oss-scanner-image, osv-scanner, dast, release
```

---

## Controls Coverage

**270 controls across 9 workloads** — every count below is generated from `Config/controls.json` and schema-validated in CI.

| Workload | Controls | Key Areas |
|---|---|---|
| Entra ID (AAD) | 74 | MFA, legacy auth, CA policies, PIM, guest access, app consent, risky users & workload identities, break-glass |
| Exchange Online | 42 | Mailbox audit, SMTP auth, auto-forward, DKIM, anti-phish, priority-account protection, DMARC |
| Defender for O365 | 28 | Safe Attachments/Links, spoof intel, ZAP, quarantine, attack-simulation training, preset policies |
| Teams | 31 | Federation allowlists, meeting lobby, PSTN bypass, recording expiry, live events, app governance |
| Purview | 18 | Unified audit log, DLP, sensitivity labels, retention, insider risk |
| SharePoint / OneDrive | 26 | External sharing, link expiration, email attestation, guest expiry, unmanaged sync |
| Intune | 19 | Device compliance, BitLocker, EDR, ASR rules, MAM conditional launch |
| Power Platform | 22 | Tenant isolation, DLP connector classification, maker governance, Copilot Studio agents (sharing, authentication, tools, ownership) |
| DNS Email Auth | 10 | External SPF, DKIM, DMARC enforcement, MTA-STS, TLS-RPT, DNSSEC — resolved from public DNS, not just tenant config |

**Severity distribution:** 13 Critical · 106 High · 104 Medium · 47 Low

**Framework citations per control:** CIS M365 Foundations v7.0.0 (124 controls, cited only where the check matches the recommendation's audit; [alignment](docs/TP-CIS-M365-ALIGNMENT.md)) · CISA SCuBA (ScubaGear v2.0.0 policy IDs) · NIST SP 800-53 Rev 5 · CMMC 2.0 · ISO/IEC 27001:2022 · MITRE ATT&CK — plus CIS Controls v8.1 safeguards, SOC 2, HIPAA, and PCI DSS references, and ASD Essential Eight requirement ids on the controls that partly evidence one ([mapping and coverage by strategy](docs/TP-ESSENTIAL-EIGHT.md); application control and patch applications have no coverage). Controls whose license requirement the tenant doesn't meet are routed to an Upgrade Unlocks section instead of dragging the score down.

### NIST SP 800-53 Rev 5 — family rollup

All 270 controls carry an 800-53 citation, and the report rolls them up **by control family**, not only as a single aggregate percentage. Every other view in the report groups by M365 workload — the right lens for the engineer doing the remediation, the wrong one for a reader working an 800-53, FedRAMP, or CMMC assessment, whose own POA&M is organized by family.

The rollup covers 12 families and 67 distinct 800-53 controls, and appears in three places: a family table in the HTML report, the same table in the Markdown summary, and a dedicated `NIST Families` sheet in the XLSX matrix.

Two things it will not do. A control mapped to more than one family is counted in **each** family it cites, so family rows do not sum to the assessment total — the report says so on the page rather than leaving a reader to discover it. And `NotApplicable` rows stay out of the coverage percentage entirely: a control the tool could not evaluate is not a control the tenant passed, and a family with nothing assessable reads "Not assessed", never a red 0%.

### Report framework default (from the profile)

The active profile's `DefaultFramework` decides which framework cards the HTML report shows when `-Framework` is not given. The NRG profile says NIST (its practice is built on NIST SP 800-53); the NLS profile and the neutral `Config/branding.psd1` say All:

```powershell
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -Profile example   # the sample profile: NIST only
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -Framework All    # all four
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -Framework CIS    # one other
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -Framework EssentialEight   # the ASD Essential Eight mapping view only
```

`-Framework EssentialEight` shows the Essential Eight view instead of the scored cards: for each of the eight strategies, how much of it the tool can see, the maturity-level requirements a control partly evidences, and each mapped control's state, counted as Satisfied, Partial, Gap, Error and not assessed. It has no percentage and never states a maturity level; `All` does not add it.

**This narrows the report, never the assessment.** Every one of the 270 controls still carries its CIS, SCuBA, CMMC, ISO 27001, SOC 2, HIPAA, PCI DSS and MITRE citations; every framework is still scored; the results JSON and the XLSX matrix are byte-identical either way. `-Framework` decides what the HTML puts in front of the reader and nothing else — a test renders the report both ways and asserts no framework score moves.

`-NISTMatrix` additionally emits a **standalone NIST-only HTML report** alongside the Markdown and XLSX — a self-contained page with the family table, the full control matrix, the not-assessable list and the physical/device section, that names no other framework anywhere on it. That's the artifact for a client who is assessed against 800-53 and shouldn't have to read their posture out of a multi-framework document.

> **The `nls` profile defaults to `All`.** That is the one deliberate behavioral difference between the two practices, pinned by test: it is exactly the setting a careless edit would silently flip, and the failure would be invisible because the report still renders and still scores correctly.

### Standalone NIST 800-53 matrix

Clients assessed against 800-53 should not have to read their posture out of a multi-framework report. `-NISTMatrix` emits a **single-framework deliverable** from the same run — Markdown always, XLSX when `openpyxl` is present:

```powershell
# Just the NIST matrix, no other sidecars
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -NISTMatrix

# -AllFiles implies it, so the full profile stays a superset
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -AllFiles
```

The workbook has six sheets: **Summary** (posture, scope, caveats), **Control Matrix** (one row per 800-53 control and the tenant control evidencing it — the matrix proper), **By Control**, **By Family**, **Physical & Device**, and **Not Assessed**. Every row carries the official Rev 5 control title from [`Config/nist-800-53-catalog.json`](Config/nist-800-53-catalog.json), because a row reading `AC-6(9)   Gap` is not something an auditor can work from.

This is **purely additive**. `Publish-TPComplianceMatrix` keeps every framework it has today — CIS, SCuBA, CMMC, ISO 27001, SOC 2, HIPAA, PCI DSS, MITRE — and none of the existing report changes. Same findings, same scores, one extra document organized the way an 800-53 reader works. A test asserts that publishing the NIST matrix does not move the CIS, SCuBA or CMMC score by a single point.

Three things the document is careful not to claim:

- **The score is coverage of what was exercised, not baseline completion.** A tenant scan reaches 59 of the 800-53 controls. A Low, Moderate or High baseline contains many that no cloud scan can reach, and the Summary sheet says so in as many words.
- **Physical, media, maintenance and personnel controls stay unscored**, with the evidence an assessor has to collect directly and two or more implementation options each.
- **Controls that came back `NotApplicable` are named, not dropped.** They get their own sheet stating that a missing license or an unconnected service is neither a pass nor a gap. A matrix that omits what it could not evaluate reads as full coverage of a smaller scope.

### Improvement plan — the one that moves the number

Every other deliverable here reports a **position**: you are at 61%, these families are weak, these controls failed. `-ImprovementPlan` reports a **route**.

```powershell
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -ImprovementPlan
```

Ordered steps against NIST 800-53 Rev 5. Each one carries the exact projected coverage after it, the 800-53 families it moves, and **what the change will break** — because a plan gets approved by someone accountable for the disruption, not just for the score.

Two tracks, because that is how the work actually splits:

- **Do now** — licensed, and documented as changing nothing a user will notice. There is nothing to plan around; these go in this week.
- **Schedule** — licensed, but somebody will feel it. Needs a window, a message to users, or a discovery pass first.

A control lands in *Do now* only if the tool has **documented** that users notice nothing. A control with no impact entry never lands there: an undocumented impact is not evidence of no impact, and that is exactly the mistake that gets a change approved without anyone checking.

**The projection is arithmetic, not an estimate.** Coverage is `round(100 * (Satisfied + 0.5*Partial) / Scored)` — the same formula and denominator rule as every other score in the tool. Closing a gap adds 1.0 to the numerator, closing a partial adds 0.5, and the denominator does not move because the control was already assessed. Every cumulative figure is recomputed from counts rather than accumulated from rounded per-step deltas, so there is no drift; a test re-derives all of them independently and fails if the implementation ever starts summing.

License-blocked controls are listed separately and get **no projected number**. Buying a license changes the denominator, and a licensed-but-unconfigured control is still a gap — a figure there would be a guess dressed as arithmetic.

Family movement is computed by replaying the plan through the same rollup, not by per-family arithmetic. A control supporting two families moves both, and hand-rolled arithmetic gets that wrong in a way nobody notices until an auditor adds the column up.

**Completing every step does not make an organization 800-53 compliant.** It closes what a Microsoft 365 tenant scan and an endpoint scan can observe — a subset of 800-53, and 14 of the 20 families. The plan states that ceiling on its first page rather than letting a reader infer that 100% means done.

Single framework on purpose: the document names NIST and nothing else. A plan that hedges across four frameworks orders its steps for none of them, and a test greps for the others and fails on any leak.

### MSP deliverables: fleet dashboard, proof of fix, onboarding report

These deliverables and the prospect snapshot share one modern, self-contained look (`Lib/Get-TPReportTheme.ps1`: system fonts, cards, light and dark, a print stylesheet that prints light on white with a page break per section (the prospect snapshot instead prints compact: its summary on one page and its trace on a second), inline SVG charts, the profile's brand color as an accent checked for WCAG AA contrast, status shown with an icon and a word, never color alone). None loads anything from the network, and none says "compliant".

**Fleet dashboard (internal).** `.\New-TPFleetDashboard.ps1 [-OutputRoot .\output] [-ClientsFile Config\clients.json] [-OutPath folder] [-Anonymize]` reads every saved results file (both output layouts; incident-response outputs are never read), groups them by tenant, and writes `fleet-dashboard-<time>.html`, `.md` and `.csv`. `Invoke-TPBatchAssessment.ps1 -FleetDashboard` runs it after the last client (even when a client failed) and names the outcome in the batch summary. Per client: the latest FULL run's recorded score and maturity label (a `-ControlId` re-check or `-Quick` scan is shown beside it and never replaces it), a sparkline over full runs, open Critical and High, baseline tier and evidence coverage, the collections the latest full run skipped (a `-Skip*` flag named apart from a service the tenant's Microsoft cloud does not offer; a results file with no Coverage block is noted as not recording them), regressed and resolved controls since the previous full run (from `Get-TPBaselineRegressions`, with a note when the tool version or the control catalog changed), and the age judged by the baseline's own freshness classes: Current within the Weekly window (8 days), Aging within the Monthly window (35 days), Overdue beyond it. Active clients with no run are listed as never assessed. Fleet KPIs and the ten most common open gaps sit on top. Exit 0, 2 when no run exists, 4 on error.

**Proof of fix (client-facing).** After fixing, re-check with `-ControlId` and pass the earlier run: `.\Invoke-TPAssessment.ps1 -ControlId EXO-1.6 -ProofAgainst .\output\contoso.com\<time>\internal\contoso-<time>-results.json`, or from two saved files, `.\New-TPRemediationProof.ps1 -BeforeResults before.json -AfterResults after.json [-ControlId patterns]`. The certificate (`<tenant>-proof-<time>.html` / `.md`, printable to PDF) lists each control's state and current value before and after with a verdict; a control the after run could not judge is Not verifiable, never resolved. Evidence: both run times (UTC), tool versions, the SHA-256 of both files and the selection patterns; never the operator or the tenant ID. Different tenants or an "after" run that is not newer are refused.

**Onboarding report (client-facing).** `-OnboardingReport` (implied by `-AllFiles`, works with `-FromResults`) writes "Where you stand": the recorded score and maturity, top risks in plain language from each control's business risk, what is working, what needs attention, and a 30/60/90-day plan. Days 1-30 holds Critical and High items on the improvement plan's own "Do now" track (a documented low-friction archetype); Days 31-60 the remaining Critical and High items and policy changes or staged rollouts; Days 61-90 the rest. Items with no documented operational impact are "Plan after review", never Days 1-30, and items the tenant is not licensed for go to "Needs a license decision" with the license that unlocks them. A window says when work starts; effort is a class, never a time estimate, and the report quotes no price. When `Config/microsoft-changes.json` exists, a "Coming Microsoft changes" section lists the entries dated today or later with the related controls' state.

**Prospect snapshot (client-facing).** `-ProspectSnapshot` (implied by `-AllFiles`, works with `-FromResults`), or `.\New-TPProspectSnapshot.ps1 -ResultsPath .\output\contoso.com\<time>\internal\contoso-<time>-results.json [-OutputPath folder]` from a saved full run, writes one printable page to hand a prospective client after a first run: the tenant and run date, how many controls were scored and how many were not assessed and why (the Assessment Scope buckets), the maturity label (provisional when the evidence is incomplete), the top five open findings with one business-risk line each, one line per kind of control the run did not assess, and the contact and offer text from the profile (`Email`, `Phone`, `Website`, `ProspectOffer`; "Contact details are not configured" when none is set). A second printed page traces the first of those findings, never a chosen one, in five steps: its business risk and MITRE ATT&CK techniques; what the review read (each collection the control depends on and whether it was read whole, in part, skipped or not at all, and the expected value; what was found stays in the full report, because it can name policies and groups); why it is open, said from its state (the finding's detail stays in the full report for the same reason); who a fix affects, from the run's change-impact view (its tier and, for a change that can lock accounts out, counts with their completeness: "at least" when a list is not complete, with the reason; "not established" when an incomplete list holds none; "not determined" when the run has no change-impact view, as in an older results file; and whether an emergency-access account is on record to exclude); and the fix, the license it needs, whether the run found the tenant licensed for it, and its place in the improvement plan. It names no account, policy or group: counts only, and a finding's current value is shown only when it holds no address, none of the account names and none of the policy, group or other object names in the run's raw data (when the account names were not read, the value is not shown). It never says compliant, secure, safe or "no issues found". A view: no finding, no score. A partial or quick run and an incident-response file are refused.
**Drift report (internal).** `.\New-TPDriftReport.ps1 [-Path .\output] [-Tenant <label>]` or `-BeforeResults earlier.json -AfterResults later.json` compares two runs of one tenant and writes `<tenant>-drift-<time>.html` / `.md` (same theme) beside the later run. See [Scheduled drift monitoring](#scheduled-drift-monitoring).

### Change timeline (internal)

`.\New-TPChangeTimeline.ps1 -Results .\output\contoso.com\<time>\internal\contoso-<time>-results.json [-Since 2025-11-01] [-OutputPath folder]` lists the configuration objects a saved run holds a created or last-modified date for, newest first, and writes `<tenant>-changes-<time>.html`, `.md` and `.csv`. With `-Since`, each object is flagged Created since, Changed since, Before or No date recorded: use it to show what was built or changed since an engagement began or since the last review. Dates live on the objects, so the timeline reaches further back than the audit log's retention.

What it reads: Conditional Access policies (`AAD-CAPolicies`), Intune endpoint security policies from the settings catalog (`Intune-EndpointSecurity`; policies from the older templates are listed without a date), Exchange Online inbound and outbound connectors (created) and transport rules (last changed) (`EXO-Inventory`), application permission grants (`AAD-AppPermissions`) and groups (`AAD-Groups`). Of each object it keeps only the name, the dates and one descriptive field; it never reads user accounts. A source whose collection failed, or whose section did not complete, is listed as not read and contributes no row: it is not "no changes". Application permission grants are read per resource: a grant is listed only when its resource (Microsoft Graph, Exchange Online, ...) was read in full, and when one was not, the source reads `Read in part` and the page names it.

What it cannot show, stated on the page: who made a change (only the unified audit log records that); any change before the latest one to the same object; objects deleted before the run; and the areas a results file carries no dates for (Intune configuration profiles, compliance policies, scripts and apps; Exchange Online protection policies; Purview policies; DNS). Exchange dates may be in the local time zone of the computer that ran the assessment. A view: no finding, no score. Exit 0 written, 2 no dated object in the sources read, 4 refused (an incident-response file, or a file with none of these raw-data keys) or fatal.

### Scheduled drift monitoring

Run the assessment on a schedule and compare each run with the one before it. The comparison reports **drift**: controls that got worse since the last run of the same tenant. TenantPosture stays read-only and never creates a scheduled task; you create it in your scheduler.

**What the drift report says.** `New-TPDriftReport.ps1` is offline: it reads two results files and connects to nothing. With `-Path` (a folder; default `.\output`) it compares the newest run with the newest earlier run made with the same control selection and the same skipped collections, by the file names an assessment writes (`<tenant>-<yyyyMMdd-HHmmss>-results.json`). An earlier `-ControlId` re-check or `-Quick` scan in between is skipped, and so is an earlier run made with other `-Skip*` flags; the report names each. When the folder holds several tenants, name one with `-Tenant` (the first label of its domain, as in the file name). Client folders below the given folder are read too; when two clients share a first label (contoso.com and contoso.net), pass one client's folder, `output\<client>`. Each control is judged at its worst finding in each run, with the proof of fix's verdict rule. The report lists, in this order:

1. **Regressions**: Satisfied to Partial or Gap, or Partial to Gap.
2. **Newly not assessed**: a verdict in the earlier run and none in the later one (not applicable, an error, or no finding). These are kept apart from regressions: the tool could not read the control, which says nothing about whether the setting changed.
3. **Newly assessed**: no earlier verdict, so nothing to compare.
4. **Improvements**: resolved (open to Satisfied) or improved (Gap to Partial).

The evidence block gives both run times (UTC), the tool versions and the SHA-256 of both files, never the operator or the tenant ID. A results file with no Coverage block does not record what it skipped: the pair is still compared, and a note says whether both runs used the same `-Skip*` flags could not be checked. A view: it creates no finding and moves no score. `-PassThru` also returns an object with `Outcome`, `ExitCode`, `Message`, `Drift` (the model, with `Regressions`, `NewlyNotAssessed`, `Improvements` and `Counts`), `Files` and `SkippedRuns`.

**Refused, with the reason printed and nothing written** (exit 4): fewer than two runs, runs from different tenants (their TenantIds differ, or one has none), two files made with different control selections (a full run against a quick scan, or partial runs that selected different controls), two files made with different skipped collections (`-Skip*` flags, or services the tenant's Microsoft cloud does not offer), a later run that is not newer, or an unreadable or incident-response file.

| Exit code | Meaning |
|---|---|
| 0 | Compared: no regression, and no control newly not assessed |
| 2 | Nothing to compare: neither run has a finding |
| 4 | Could not compare (see above), or a fatal error |
| 5 | Compared: at least one regression |
| 6 | Compared: no regression, but at least one control newly not assessed |

0, 2 and 4 mean what they mean for every TenantPosture script. 1 (auth failure) and 3 (partial collection) describe an assessment that signs in and collects, which this script never does, so it does not use them. 5 and 6 are its own codes and clash with no other meaning, so a scheduler can tell "regressions found" (5) from "failed to compare" (4).

**Unattended runs need app-only sign-in.** Interactive browser sign-in can't be scheduled, and neither can the GDAP batch runner, which opens one browser sign-in. A scheduled run signs in with a certificate through an app registration in the client tenant. That app needs the read permissions in [the Graph scope list](docs/agent/collection-and-evaluation.md#graph-scopes) as application permissions, with admin consent; `Exchange.ManageAsApp`; the WindowsDefenderATP application permission `Machine.Read.All`, for the Defender for Endpoint device counts shown as context on INT-2.1; and the Global Reader role for Exchange Online. `.\Register-TPTenant.ps1 -TenantDomain <tenant-domain>` creates it once. It signs in to the Microsoft Graph of the tenant's cloud (`-Environment`, as for an assessment), and a GCC High or DoD tenant consents on `login.microsoftonline.us`; onboarding in those two clouds has not yet been run against a live tenant (`docs/TP-LIVE-VALIDATION.md`). It requests the Graph permissions, `Exchange.ManageAsApp` and `Machine.Read.All` (and grants them with `-GrantConsent`; where it finds no WindowsDefenderATP service principal owned by Microsoft's first-party tenant, or finds two applications of that name, it says so and leaves that one permission out, and the device counts are reported as not read); assign the Global Reader role to the app by hand, in Entra ID under Roles and administrators. Optionally, for AAD-10.3 and PVW-3.1 to read Microsoft Sentinel and Azure Monitor, an Owner or User Access Administrator assigns the app's service principal the custom role in `Onboard/TenantPosture-AzureMonitoringReader.json` on the client's subscriptions; `Register-TPTenant.ps1` does not. After that, `-TenantDomain` reads the app ID and certificate thumbprint from `clients.json`, or you can pass `-AppId`, `-TenantId`, `-CertificateThumbprint` and `-OrganizationDomain <tenant>.onmicrosoft.com`. The certificate and its private key must be in the certificate store of the account the task runs as. Exchange Online reads a thumbprint only on Windows. App-only sign-in skips Purview, the SharePoint Online Management Shell and Power Platform, so their controls are not assessed in these runs. Keep every scheduled run app-only. An app-only run compared with an earlier interactive run lists those controls as newly not assessed.

A wrapper you keep outside the repository, for example `C:\TP\Invoke-TPScheduledDrift.ps1`:

```powershell
# Assess one tenant app-only, then compare with its previous run. Exits with the drift code.
Set-Location C:\TP\TenantPosture
.\Invoke-TPAssessment.ps1 -TenantDomain <tenant-domain> -NonInteractive -JsonOnly
if ($LASTEXITCODE -notin 0, 3) { exit 4 }   # no new run (3 = partial collection still wrote one)
.\New-TPDriftReport.ps1 -Path .\output -Tenant <tenant>
exit $LASTEXITCODE
```

Windows Task Scheduler, weekly on Monday at 02:15, as the account that holds the certificate:

```powershell
schtasks /Create /TN "TenantPosture drift <tenant>" /SC WEEKLY /D MON /ST 02:15 /RU <domain\service-account> /RP `
  /TR "pwsh.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File C:\TP\Invoke-TPScheduledDrift.ps1"
```

cron, for the offline comparison on a host that receives the results files (weekly, Monday 03:15). Mail or page on any exit code other than 0:

```
15 3 * * 1  cd /opt/tenantposture && pwsh -NoProfile -NonInteractive -File ./New-TPDriftReport.ps1 -Path ./output -Tenant <tenant> || echo "drift exit $?" | mail -s "TenantPosture drift" <ops-address>
```

`Invoke-TPBatchAssessment.ps1 -DriftReport` runs the same comparison after each client's run in an attended batch. The batch summary gets a Drift column: regressions, newly not assessed, no regressions, or not compared (for example a client's first run).

### Cloud runs with a managed identity (prototype)

**Status: prototype.** Not yet run against a live tenant. Its open question is whether a full assessment fits Azure Automation's cloud sandbox, which allows 400 MB of memory, 1 GB of disk and three hours per job. The runbook prints the run's peak memory and minutes to answer it.

The assessment can run inside each client's own Azure subscription, on no operator machine, signed in as that subscription's Azure Automation managed identity. No certificate or secret exists to steal or rotate: Azure issues the identity's tokens, and only to code running in that Automation account. Each tenant holds its own results in its own storage account. One identity per tenant, so no credential reaches more than one tenant.

What runs where:

- `Cloud/Invoke-TPCloudRunbook.ps1` is the runbook (PowerShell 7.6 runtime). It runs `Invoke-TPAssessment.ps1 -ManagedIdentity -OrganizationDomain <tenant>.onmicrosoft.com -Environment <cloud> -NonInteractive` from the imported TenantPosture module and prints a summary (exit code, minutes, peak memory, files written). With `-StorageAccountName`, it uploads the run's files to `<container>/<tenant>/<UTC time>/` in that storage account, signed in as the same identity, with no storage key. It then deletes the sandbox copy. Job status is Failed when the assessment exits 1 (sign-in or a module check) or 4 (fatal).
- `Onboard/Grant-TPManagedIdentityAccess.ps1` is run once per tenant by an administrator. It grants the identity the Microsoft Graph application permissions in `Lib/Get-TPAppPermissionList.ps1` (the same list `Register-TPTenant.ps1` requests, all read-only), `Exchange.ManageAsApp`, the WindowsDefenderATP application permission `Machine.Read.All` (from `Get-TPAppResourcePermissionList`; the role is read from the WindowsDefenderATP service principal only when Microsoft's first-party tenant owns it, and is otherwise reported as not found), and the Global Reader role. It grants only to a service principal of type ManagedIdentity, grants only what is missing, and supports `-WhatIf`. It writes role assignments and nothing else.

Like the certificate app, a managed-identity run is app-only, so Purview, the SharePoint Online Management Shell and Power Platform are not assessed. Teams is not assessed either: this tool does not yet sign in to Teams as a managed identity. Those controls are listed as not assessed, never passed. The XLSX matrix and PDF need Python, which the sandbox does not have, so a run writes the results JSON, HTML and Markdown.

Setup for one tenant, all in that tenant's own Azure subscription:

1. Create a resource group and an Automation account. Under **Identity**, turn on the system-assigned identity and copy its Object (principal) ID.
2. Create a PowerShell 7.6 runtime environment (the module requires 7.6; Azure Automation has offered it since July 2026). Add `Microsoft.Graph.Authentication` (2.38.0 or later, below 3.0) and `ExchangeOnlineManagement` (3.10.0 or later, which PowerShell 7.6 needs) from the gallery, then a zip of this repository whose top folder is `TenantPosture` (it holds `TenantPosture.psd1`).
3. Grant the identity its read access, signed in as an administrator who can assign app roles and directory roles (for example Privileged Role Administrator):

   ```powershell
   # GCC High: add -Environment USGov; DoD: -Environment USGovDoD
   Connect-MgGraph -Scopes 'AppRoleAssignment.ReadWrite.All','Application.Read.All','RoleManagement.ReadWrite.Directory'
   .\Onboard\Grant-TPManagedIdentityAccess.ps1 -ManagedIdentityObjectId <object-id> -WhatIf
   .\Onboard\Grant-TPManagedIdentityAccess.ps1 -ManagedIdentityObjectId <object-id>
   ```

4. Optional, for the Microsoft Sentinel and Azure Monitor reads: an Owner or User Access Administrator assigns the identity the custom role in `Onboard/TenantPosture-AzureMonitoringReader.json` on the subscriptions to read (`docs/prerequisites/permissions.md`). `Grant-TPManagedIdentityAccess.ps1` assigns no Azure role.
5. Optional, to keep the results: create a storage account with public blob access off and shared-key access off, and a private container (default name `tenantposture`). Give the identity **Storage Blob Data Contributor** on that container alone.
6. Import `Cloud/Invoke-TPCloudRunbook.ps1` as a PowerShell runbook on the 7.6 runtime environment and publish it. Set the Automation variable `TPOrganizationDomain` to `<tenant>.onmicrosoft.com`, or pass `-OrganizationDomain`. For a GCC, GCC High or DoD tenant, also set the Automation variable `TPEnvironment` to `gcc`, `gcchigh` or `dod`, or pass `-Environment`; the results then go to that cloud's Blob Storage host (`blob.core.usgovcloudapi.net` for GCC High and DoD, whose Automation account is in Azure Government). This is not yet confirmed on a US Government tenant (`docs/TP-LIVE-VALIDATION.md`).
7. Start it once and read the job output: `ExitCode`, `Minutes`, `PeakMemoryMB`. A job near 400 MB, or one Azure stops for memory, means the sandbox is too small for that tenant.
8. Link a monthly schedule, and set a budget alert on the subscription. Azure Automation includes 500 job minutes per subscription per month at no charge; check current Azure pricing for storage.

To bring every tenant's results into one place, read them from each storage account (for example through Azure Lighthouse) into a folder per tenant, then run `New-TPFleetDashboard.ps1` or `New-TPDriftReport.ps1` offline over it.

### Client-facing HIPAA report (PDF)

A report a healthcare client can keep and forward: how their Microsoft 365 environment is configured against the HIPAA Security Rule (45 CFR Part 164, Subpart C), and what they still have to document themselves.

```powershell
# From a saved full run (no sign-in, nothing connected):
.\New-TPHipaaReport.ps1 -ResultsPath .\output\clinic.com\20261028-090000\internal\clinic-20261028-090000-results.json -ClientName 'Contoso Family Health' -Profile example
# Or during a run:
.\Invoke-TPAssessment.ps1 -TenantDomain clinic.com -HIPAA -Pdf -ClientName 'Contoso Family Health'
```

Every one of the rule's 63 standards and implementation specifications lands in one group: **Verified in Microsoft 365** (every supporting setting the tool checks was in place), **Partly verified** (a standard's own checks passed, some of its specifications are not yet verified), **Needs attention** (a supporting setting is missing or partly in place, with severity; the summary lists the recommended next steps), **Not verified in this review** (the checks could not run), and **Your documentation** (a checklist of what Microsoft 365 cannot show: the risk analysis, policies, business associate agreements, training, contingency plans). Page one says what it is not before any number: not a HIPAA risk analysis and not a compliance determination; it supports the client's HIPAA program for the parts Microsoft 365 controls. Nothing in it says "compliant". It carries no finding detail, no remediation commands and no account names. A partial or quick run is refused.

The PDF is printed by the Edge or Chrome already on the workstation, headless, with a throwaway profile and no network, and saved with the same owner-only permissions as every other output. If printing fails, the HTML is still written and prints to PDF from any browser (Ctrl+P, Save as PDF). A failed print stops only the browser processes started for it, never your own Edge. If its temporary folder cannot be removed, the message names the folder: it can hold a copy of the PDF, so delete it.

### AI readiness review (client-facing)

A review a client can keep: how its Microsoft 365 configuration stood in relation to Microsoft Copilot and other AI use of its data on the assessment date. Written from a saved results file; connects to nothing and re-evaluates nothing.

```powershell
.\New-TPAiReadinessReview.ps1 -ResultsPath .\output\contoso.com\20261110-090000\internal\contoso-20261110-090000-results.json -ClientName 'Contoso Ltd' -Pdf
# Healthcare client: the sensitive-information review area uses ePHI wording (wording only; HIPAA is not assessed)
.\New-TPAiReadinessReview.ps1 -ResultsPath .\output\clinic.com\20261110-090000\internal\clinic-20261110-090000-results.json -ClientName 'Contoso Family Health' -HIPAA
.\New-TPAiReadinessReview.ps1 -ResultsPath .\output\contoso.com\20261110-090000\internal\contoso-20261110-090000-results.json -ClientName 'Contoso' -AiReadinessRules .\Config\ai-readiness\example.psd1 -ValidateOnly
```

Thirteen sections, always in this order: **1. Summary** (what the review is and is not, its scope and its dates); **2. Fix before any rollout**; **3. Who meets the client's conditions**; **4. Copilot licensing** (Copilot and Copilot Studio entitlement from the recorded SKUs, the seat state and every count the collector recorded, each shown as a complete count, a lower bound ("at least N", from a read that did not finish), not established (a partial read that found none, which is not zero) or not read, and PPL-3.3's seat share as an observation, never a safeguard); **5. Data exposure**; **6. Third-party AI apps**; **7. Agents built in the tenant** (the Copilot Studio inventory with how many environments were read in full, in part or not at all); **8. Adoption**; **9. Tenant controls that bear on AI**; **10. Organizational decisions** (five areas only the organization can decide and record: approved tools, sensitive information, human review, guidance and accountability, vendor terms, each "Not recorded" with suggested roles); **11. Next steps** (section 2 first, then by what each step needs: current capabilities, client decisions, additional collection, licensing or a separate project); **Appendix A: users by status**; and **Appendix B: what this review did not read**. A section the review cannot fill says so in one of three phrases, each with what would fill it: "Not licensed" (only when licensing was read), "Not read in this run" (with the `-Skip` flag, or what stopped that control's read: a permission, a role or `-IncludeSharePointShell`; when the results file does not say, it points to the assessment report) or "Not checked by this tool" (with what you can do instead). Every section ends with one evidence line (based on, complete, not read, declared), and Appendix B is generated from those lines. In this version sections 5, 6 and 8 are not checked by this tool. Section 3 and Appendix A judge each enabled member account against the conditions in force and give it one status: Has Copilot, Meets, Does not meet or Not assessed (`Get-TPAiReadinessUserStatus`). An eligible license is read from `Config/copilot-eligible-licenses.json` (validated by `Config/schema/copilot-eligible-licenses.schema.json`), Microsoft's list of the licenses that qualify for Microsoft 365 Copilot, matched by SKU id; a license on neither of its lists makes the account Not assessed, never Does not meet. MFA enforced is judged from the per-account MFA coverage read (`AAD-MfaCoverage`, view-only: Conditional Access, then Security Defaults, then per-user MFA); an account that read did not reach, or a results file without it, is Not assessed, never Meets. A compliant device and app activity are not judged in this version, so an account they apply to is Not assessed with the reason `NotJudgedInThisVersion`, never Meets. Declared exclusions and disabled accounts leave the count and are listed apart, guests are counted and not judged, and rollout groups declared by department are matched on each account's `department`.

**Section 9** lists the controls of `Config/ai-readiness-review.json` (48 of the 270: Copilot and agent settings, the sharing, guest, external-access and DLP settings that decide what an account, and so Copilot acting as that account, can read, MFA and legacy authentication, auditing, retention and auto-labeling, the governance settings that support them, and the general application controls; PPL-3.3 is shown in section 4), recorded gap first, then partly in place, in place and not assessed, each labeled by how it relates to AI use and, for a shortfall, what changing it does to users. It prints Microsoft Secure Score as Microsoft reported it; points by category are shown only when the results file records that every control score was kept.

**Fix before any rollout.** Section 2 lists the controls in `Config/tp-standards.json` (`CopilotReadinessBlockers`; ten today: MFA for all users, legacy authentication blocked, external sharing, default sharing link, user app consent, takeover app permissions, the unified audit log, Copilot interaction auditing, and the two Copilot Studio agent access controls), each with the state the assessment recorded, beside what the assessment does not read, first of all internal oversharing of sites and files. The title says "(proposed)" until the list's approval is recorded, and the page prints no verdict word, before or after approval: it is a list with evidence, not a safety determination. The basis is Microsoft's guidance to verify each protection before assigning Copilot licenses; which controls are listed is the practice's own standard.

**Accounts.** The review names an account only in Appendix A, by user principal name and display name. `-User` is no longer taken: `New-TPAiUseReview.ps1`, which forwards to this script for one release, refuses it with exit 4 and names Appendix A.

**With the assessment.** Every full run that is not `-JsonOnly` also writes `<base>-ai-readiness-review.html` beside the report, from the results file it just wrote; `-AiReadinessRules` names the client's rules file (refused with exit 4 before anything connects when it cannot be read or is invalid; without it the default conditions apply). A quick run or a partial run that does not cover the review writes none and prints one line saying why. To run only what the review needs, use the AI readiness run:

```powershell
.\Invoke-TPAiReadinessAssessment.ps1 -TenantDomain contoso.com -ClientName 'Contoso Ltd' -AiReadinessRules .\Config\ai-readiness\contoso.psd1
```

It selects the review's controls (`Resolve-TPControlSelection -Purpose AiReadiness`), records `ControlSelection.Purpose = 'AiReadiness'` in the results file, never connects Exchange Online (so the Defender for Office 365 review controls are not assessed in it) and connects the SharePoint Online shell only with `-IncludeSharePointShell`. The report banner says "This run assessed only the N controls the AI readiness review needs. It is not a posture assessment."; the fleet dashboard, the viewer and the MCP server call it an AI readiness run, and drift, proof of fix and the maturity label treat it as the partial run it is. It exits 4 when the review was not written and keeps the results file either way.

**Which results files it takes.** A full run, a full run with `-Skip` flags (each skipped read is named with its flag) and a partial (`-ControlId`) run that selected every review control and read every review key. A quick (`-Quick`) run, any other partial run (the console names the controls and reads it missed), an incident-response output and an oversized or non-results file are refused (exit 4) and nothing is written.

Page one says what it is not before any number: not an AI risk assessment, not a compliance determination, not a statement that AI use is safe, approved or governed, and not a measure of use. It is not a score. The model and the page carry no finding detail, object id, agent or environment name, error text or tenant identifier; the facts are read through an allowlist and only from the raw-data keys the review definition lists. Vendor statements carry the date they were read from Microsoft Learn, kept apart from the assessment date and the catalog version. The PDF is optional and uses the same headless printer as the HIPAA report; when it cannot be printed the HTML is still written and the console says "HTML generated; PDF unavailable".

### Change impact: what fixing it would break — `-ChangeImpact`

Before a fix goes in, the question is who it breaks. `-ChangeImpact` sorts the run's open findings into three lists:

- **Implement now**: licensed, and the change is documented as invisible to users (the improvement plan's own "Do now" rule).
- **Needs planning**: licensed, and somebody will notice: plan a window, tell people, or do a discovery pass first.
- **Could break accounts**: the change can lock a person, an administrator, a device or a mailbox out (the controls listed in `Config/change-impact.json`, each with the reason), or its operational impact is not documented at all.

Each risky change names the accounts the run's own data shows would be affected: successful legacy-client sign-ins (by client: IMAP, POP3, SMTP AUTH), accounts with no MFA method, sign-ins with no second factor, administrators with no phishing-resistant method, accounts whose only MFA is a phone, permanent admin assignments, Global Administrators, mailboxes with SMTP AUTH or external forwarding, external forwarding rules, shared mailboxes that can sign in, and users of non-compliant Intune devices. Every sign-in-policy change also lists the approved emergency-access accounts from `Config/baseline-exceptions/<tenant>.psd1` to exclude, or warns that none is on record. Each list states how complete it is: **Not read** (with the reason), **Not established** (the read was incomplete and found nobody), **None found** (a complete read, which still does not mean nothing can break), and what the tool cannot see (device-code sign-ins, unenrolled devices). A control the tenant is not confirmed licensed for is a license decision, never in the lists. It is a view: it changes no finding and no score.

```powershell
.\Invoke-TPAssessment.ps1 -TenantDomain client.com -ChangeImpact
.\Invoke-TPAssessment.ps1 -FromResults .\output\client.com\20261028-090000\internal\client-20261028-090000-results.json -ChangeImpact
```

### Distribution-list scan — `Invoke-TPDistributionListAssessment.ps1`

A distribution list is a delivery path DMARC does not protect. DMARC judges mail that claims **your** domain in the From address; it does not make an "all staff" list safe, because a list can accept mail from anyone who finds its address, and mail can reach it through a filtering bypass (a mail flow rule that sets SCL -1, an IP Allow List entry, an allowed sender or domain in an anti-spam policy). The scan shows, per list: **who is in it**, **its current settings**, **whether mail can reach it from outside or through a bypass**, and **how that compares with a cited recommendation**. The output is a worksheet an administrator uses to harden the lists.

```powershell
.\Invoke-TPDistributionListAssessment.ps1 -UserPrincipalName admin@client.com -TenantDomain client.com
```

It takes `-UserPrincipalName`, `-TenantDomain`, `-ClientsFile`, the app-only parameters (`-AppId`, `-TenantId`, `-CertificateThumbprint`, `-OrganizationDomain`), `-OutputPath`, `-MaxMembersPerList`, `-MaxLists`, `-KeepSession`, `-Profile` and `-Environment`, with the same meaning as for an assessment: in `gcchigh` and `dod` the scan signs in to that cloud's Exchange Online (`-ExchangeEnvironmentName`), which has not yet been run against a live tenant. `Invoke-TPAssessment.ps1 -DistributionListsOnly` still forwards here for one release.

It writes `<tenant>-<yyyyMMdd-HHmmss>-distribution-lists.txt` (read it) and `.csv` (filter and sort it: one row per setting, member and bypass, with the verdict, the recommended value, the source and the mapped control) into `-OutputPath`. Both are rendered from one model, so a verdict and a limitation read the same in each. They hold member names and addresses, so they are written through the same restricted-file writer as the results JSON. Internal use only.

- **Read-only, without exception.** It lists members; it never creates, adds, removes or changes a user, group, rule or setting. Every Exchange call is a `Get-*` cmdlet, and a static test fails if any file the scan loads calls anything else. **NRG observes and recommends; an administrator authorizes and executes.** The commands in the worksheet are **text**: never run, never written to a `.ps1`, and built only from the object's own name or address, quoted so tenant-controlled text cannot break out of the command (a typographic quote, a line break, a control or an invisible character is refused, and the object is sent to the portal instead).
- **Every command is a remediation record, not a lone command, and there are three kinds.** A **reversible bundle** carries the **state this scan read** (typed, and as JSON in the CSV), a **check** to run first (a `Get-*` plus a **Compare** that prints `True` only when the live value equals the captured value; `False` means stop), a **preview** (the apply plus `-WhatIf`, nothing else), the **apply** on its own line (never joined to the preview), a **verify** (a Compare against the new value) and a **rollback that restores the captured value**, proved by the same Compare (`RequireSenderAuthenticationEnabled` read `False`, apply `$true`, rollback `$false`; `MemberJoinRestriction` read `ApprovalRequired`, apply `Closed`, rollback `ApprovalRequired`, not `Open`). **Every bundle has a rollback; none is one-way.** A **manual action** is a change this worksheet cannot offer a validated rollback for, so it is kept outside the bundles and labeled: an owner for an ownerless list (Microsoft: a list must keep at least one owner), and an allowed-senders or moderator list captured empty (restoring it would mean clearing it with `$null`, which Microsoft's cmdlet page does not document). It has the same check, Compare and preview, a Change step instead of an Apply, and says in words how to undo it; it carries no rollback command. A **withheld** record has a reason and no command. **No captured state, no command:** when the original value was not returned, is outside Microsoft's documented set, or cannot be quoted safely, the record is withheld. A change that reaches every recipient (a mail flow rule, an IP Allow List or an anti-spam allow list) is stricter: a **required capture of the current configuration** (`Get-... | Format-List *`: an inspection, not a backup, which you must save before the apply), `-Confirm` on the apply and the rollback, and no record at all when it cannot be rolled back; it is never a manual action. Where Exchange returns names or GUIDs instead of the addresses that were set, the Compare is a count, and says so. A list with external members is held for a **business-purpose review** before the "require authenticated senders" change: an external member is not the same fact as an external sender. The read-only Exchange access the scan needs, and the write roles it does not, are in [`docs/EXCHANGE-RBAC-DISTRIBUTION-LISTS.md`](docs/EXCHANGE-RBAC-DISTRIBUTION-LISTS.md); the one controlled test that would validate the records is in [`docs/DL-REMEDIATION-VALIDATION-RUNBOOK.md`](docs/DL-REMEDIATION-VALIDATION-RUNBOOK.md) and has not been run.
- **Exchange Online only.** No Graph, Purview, Teams or SharePoint sign-in, and the worksheet says plainly that every other area was not assessed.
- **Findings are the `DL-*` series**, not controls in `controls.json`, so they never enter a score: `DL-1.1` who can send to the list, `DL-2.x` owner, moderation, member cap and join setting (external members are shown, not judged), `DL-3.x` the tenant-wide bypasses (SCL -1 mail flow rules and their conditions, the IP Allow List, anti-spam allowed senders and domains, an accepted domain on an allow list), `DL-4.1` the lookalike-domain and display-name impersonation DMARC does not cover. Missing evidence is "Not assessed", never "Met": a failed read is a failed section, not "no lists".
- **Recommendations are Microsoft's documented defaults and guidance**, each with its Microsoft Learn page, in `Config/distribution-list-baseline.json`. NIST SP 800-53 Rev 5 identifiers are NRG's own mapping, not a quotation of NIST. No CISA ScubaGear or CIS item written for distribution lists was found, so none is cited; the worksheet prints "no framework item verified".
- **NRG's own judgments ship empty.** A maximum member count and a required join setting are not Microsoft recommendations. They are judged only against a value approved in `Config/tp-standards.json` (`DistributionListMaxMembers`, `DistributionListMemberJoinRestriction`); until then each reads "Not assessed", once, at tenant level. **There is no external-members standard**: external members stay, so they are shown and never judged, and no command removes one.
- **The hardening for a list that must accept outside mail is an allowed-senders list built from its current members.** Microsoft's cmdlet reference says `AcceptMessagesOnlyFromSendersOrMembers` limits who can send to the list and that mail from anyone else is rejected, and its troubleshooting page says to represent each outside sender with a mail contact or mail user and to clear "Require that all senders are authenticated" (`RequireSenderAuthenticationEnabled` False) so they are accepted. For a list that is open to outside mail (`RequireSenderAuthenticationEnabled` False) with no allow list, the worksheet's **Allowed senders** row (DL-1.2) prints, as a text-only remediation bundle (above), `Set-DistributionGroup -Identity '<list>' -AcceptMessagesOnlyFromSendersOrMembers '<member address>','<member address>',...` using each member's primary SMTP address (the identifier Microsoft documents; a UPN is not on its list). It is a **snapshot**: a member added later is not on it, and anyone who sends to the list and is not a member (an owner, a shared mailbox, an application) is rejected unless added. The command is withheld, with the reason on the row, when it could reject people it should not: the members were not read or only partly read (truncated), the list has no members, a member returned no address or has one that cannot be quoted safely (the whole command is withheld, never a version with someone left out), an allow list already exists (it is never replaced), the setting was not returned, the list requires authenticated senders already, it is dynamic, or the command is longer than a spreadsheet cell holds. A list with external members is not given the "require authenticated senders" change until a business-purpose review has decided, because that setting rejects every outside sender and the scan cannot tell which ones legitimately send to the list. An allow list matches the sender's address; it does not authenticate an outside sender.
- **Scope is classic distribution lists** (including mail-enabled security groups and dynamic lists), because lists with external users are the target. The summary counts the lists that hold at least one external member (a floor: lists whose members were not read are not counted) and ranks a list with more external members first among otherwise equal ones. Counting them is an observation, not a verdict.
- **A worksheet never reads whole when it is not.** When `-MaxLists` left lists out, or Exchange returned none, the worksheet, its summary and the console say so and the exit code is 3 (lists left out) or 2 (a completed read that returned no list), never a clean 0. A list synchronized from on-premises Active Directory gets no Exchange Online command, because Microsoft says it must be managed there; the worksheet names it and says where to make the change. A mail flow rule that sets SCL -1 counts as verifying its sender only through the `Authentication-Results` header or a source IP range (any other header is text the sender chooses); a rule with conditions the scan cannot judge reads "Not assessed", never "none weak". A removal command is printed only for an IP Allow List entry wider than a /24 and never for a compliant one, and when several join settings are approved the command uses the most restrictive.
- **What it cannot see:** Microsoft 365 Groups and Teams-connected lists (out of scope for now), Outlook Safe Senders (per mailbox), members of nested groups (listed, not expanded), and a lookalike domain or display-name impersonation. A dynamic list's members are the calculated list Microsoft stores on the group (refreshed about every 24 hours), or a preview of its filter when that cannot be read, so they can differ from who receives mail sent now. `-MaxMembersPerList` and `-MaxLists` bound the read and a result above them is reported as truncated.

### System Security Plan — NIST 800-171 Rev 2 / CMMC Level 2

`-SSP` turns the same run into a **worked System Security Plan** against all 110 NIST SP 800-171 Rev 2 requirements — the baseline CMMC Level 2 is assessed against. Markdown, self-contained HTML, and an XLSX working copy:

```powershell
# The plan, from the same scan
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -SSP

# With the client's written answers
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -SSP `
    -SSPAnswers .\Config\ssp\example.com.psd1
```

Every requirement is a row that answers four questions in order: **is this in place**, **what proves it**, **how do we close it**, and **what will closing it do to the business**. The last one is the reason the document exists. Every other deliverable here answers "what is wrong"; a client reading a gap list asks "if we fix that, what breaks?" — and until now the tool had no answer, so remediation got scheduled on guesswork or not scheduled at all. [`Config/operational-impact.json`](Config/operational-impact.json) holds that answer for all 270 controls and it renders beside every action, with what users notice, what it costs administrators, what actually goes wrong, and whether it can be backed out.

The join needs no mapping table: a CMMC practice ID embeds its 800-171 requirement number (`IA.L2-3.5.3` → `3.5.3`), and every control already carries a CMMC citation. The endpoint checks use the explicit `Nist171` array in `device-controls.json`.

**41 of the 110 requirements have automated evidence here. The other 69 do not, and the document never pretends otherwise.** They are policy, process, physical security and personnel — no scan reaches them. They are answered by the client in `Config/ssp/<client>.psd1` (see [`Config/ssp/example.psd1`](Config/ssp/example.psd1)), read with `Import-PowerShellDataFile` so an answers file emailed between the MSP and the client can never execute. Requirements with neither evidence nor an answer are counted on the first page and listed on the last, because an SSP with 69 blanks is not a finished document and a reader must not be able to mistake it for one.

Four rules the generator enforces, tested adversarially in `TP.SSP.Tests.ps1`:

- **A requirement with no mapped control is never derived as implemented.** A test feeds it a findings set in which every control in the tool passes and proves those 69 still refuse to claim anything.
- **A mapped control that produced no finding is an unknown, never a pass.** Skipped workloads and unlicensed features are the normal case.
- **A status the client asserts never counts as one the tool verified.** It renders stamped *client-attested* and stays out of the tool-verified total. That separation is the difference between an SSP and a wish list.
- **An undocumented operational impact renders as "not documented", never as "no impact."** "No impact" is the answer that gets a change approved without anyone checking.

Rev 2, not Rev 3 — 32 CFR 170.14(c)(3) makes CMMC Level 2 identical to NIST SP 800-171 R2 (and DFARS Class Deviation 2024-O0013, Revision 1 keeps DFARS 252.204-7012 contracts on Rev 2), so publishing against Rev 3 would have the client assessed on the wrong one.

### Device guide — reference material, no scanning

Not everything is a scan. `New-TPDeviceGuide.ps1` renders a **printable NIST device and endpoint guide** and connects to nothing — no sign-in, no Graph, no Exchange Online, and no endpoint is touched:

```powershell
# Markdown + self-contained HTML, no tenant required
.\New-TPDeviceGuide.ps1 -ClientName 'Example Client'

# Optionally annotate with what a prior run already evidenced
.\New-TPDeviceGuide.ps1 -ResultsPath .\output\client\20260825-results.json
```

31 controls spanning five areas — Endpoint Protection, Device Identity and Access, Media Protection, Physical and Environmental, Maintenance and Personnel — with **98 implementation options**. Each control states what it covers, how to satisfy it, and (where the tenant cannot see it) the evidence to keep.

That independence is the point: the guide is usable before a tenant is connected, during a sales conversation, and on a site with nothing open. The HTML references no external asset and carries print styling, so it emails, opens offline, and prints.

Two properties the tests enforce, because both are easy to break by accident:

- **It touches nothing.** A static guard fails the build if `Invoke-TPGraphRequest`, `Connect-MgGraph`, `Invoke-RestMethod` or friends ever appear in either file. Otherwise the guide quietly becomes something that needs an authenticated session, and you find out in front of a client.
- **Findings never change the advice.** `-ResultsPath` may change what the guide reports as *already done*; it may never change what it recommends you *do*. A test diffs the rendered options with and without findings and requires them identical — otherwise two clients with the same obligations get different advice because one happened to be scanned first.

Every control carries **two or more** options by design. A single option is a directive, and a client already standardized on a third-party endpoint suite or an existing badge system should be able to satisfy the control with what they have.

### Endpoint compliance — `DeviceCompliance` scanner

The tenant half of the assessment reads Intune **policy**. This reads device **state** — what the machine actually reports, not what a policy asked for.

`Device\Invoke-TPDeviceCompliance.ps1` runs **on the endpoint**, pushed by an RMM tool (or an Intune platform script) as SYSTEM. It writes one JSON file; the RMM collects it; the assessment ingests a folder of them:

```powershell
# On the endpoint, via RMM script task
.\Invoke-TPDeviceCompliance.ps1          # -> C:\ProgramData\TP\device-compliance.json (an existing ProgramData\NRG folder keeps being used)

# On your workstation, same run as the tenant assessment
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com `
    -DeviceResults .\collected\clientname\ -NISTMatrix
```

**39 checks** across encryption and boot integrity, malware defense, network exposure, accounts and privilege, patch state, session lock, legacy surface, audit policy and event logging. Each maps to an 800-53 control, so device findings land in the same report, the same score, and the same NIST family rollup as everything else.

Three properties, all enforced by test:

- **Windows PowerShell 5.1.** Stock Windows ships 5.1, not 7. The endpoint script is the single carve-out from the repo-wide `#Requires -Version 7` floor, and the security suite asserts it *earns* that exception — no MSHTML, no COM, no `Invoke-Expression`, no network — rather than silently bypassing the rule.
- **Standalone.** No module import, no network, no credential. It has to run on a bare machine with nothing installed.
- **Read-only.** It reads local state and writes exactly one file; the only other change it makes is the DACL of its own default output folder. A static guard fails the build on `Set-ItemProperty`, `Enable-BitLocker`, `Set-MpPreference` and friends.
- **Writes only where SYSTEM owns.** `ProgramData` lets a standard user create a folder there first, and a result that user can edit afterwards is not evidence. The script refuses to write (exit code 4, naming the path and the reason) when any part of the output path is a junction or symbolic link, or when the folder or an existing result file is owned by anyone but SYSTEM, Administrators or the account running it; its default folder gets a DACL that only SYSTEM and Administrators can write to.

**Elevation is reported, never assumed.** BitLocker, TPM, Secure Boot and the audit policy return nothing without admin rights — which is indistinguishable from *"not configured"*. Those land as `NotAssessed` and are **excluded from the fleet denominator**, so a control reads *"2 of 5 compliant — 1 device could not run this check (the collector ran without administrative rights)"* rather than inventing a pass or a failure for a machine nobody measured.

Findings aggregate per control, not per device — one row saying *"41 of 60 failing"* with the hostnames in `AffectedObjects`, instead of 2,100 rows nobody reads.

### Device build standard

The guide above is organized by 800-53 control. The **build standard** is the same material sequenced the way the work happens — a technician images, enrolls, encrypts, hardens and hands over; they do not work AC-11 then SC-28. It is emitted by the same command:

```powershell
.\New-TPDeviceGuide.ps1 -ClientName 'Example Client'
#   nist-device-guide.md / .html            control reference
#   nist-device-guide-baseline.md / .html   build standard
```

**29 requirements across 5 lifecycle stages, 25 of them mandatory** — procurement and intake, provisioning and enrollment, hardening, in service, offboarding and disposal. It leads with a printable checklist (one unchecked box per requirement) and puts the reasoning underneath, so the person doing the build gets the list and the person justifying an exception gets the argument.

Every requirement states **why** it exists, **how** to do it, the 800-53 control it satisfies, and whether the assessment can verify it. That last part is the honest one: roughly a third of the standard is build-time work no tenant scan can confirm — BIOS passwords, firmware settings, certificates of destruction — and those rows say *"not checkable from the tenant"* rather than letting a reader assume the assessment covers everything listed.

The mandatory set is deliberately small and non-negotiable: MDM enrollment, per-device local admin passwords, full-disk encryption with escrowed keys, EDR, patching within a window, and the Conditional Access enforcement that gives all of it teeth. A device that misses one is not a managed device; it is an unmanaged device with an asset tag.

### Physical, media and device controls

A tenant scan can evidence endpoint posture — encryption, patch level, screen lock, endpoint protection, device identity. It cannot see a locked server room, a certificate of destruction, or a returned badge. Those are still 800-53 controls a client working an 800-53 or CMMC assessment has to satisfy, and leaving them out silently is the dangerous option: a reader looking at a clean family table would reasonably infer the physical families were assessed and passed.

So the report carries a **Physical, Media and Device Controls** section covering 31 800-53 controls spanning AC, CM, IA, MA, MP, PE, PS, SC and SI, driven by [`Config/nist-physical.json`](Config/nist-physical.json). Every row states its scope:

| Scope | Meaning | Count |
|---|---|---:|
| **Tenant** | Fully evidenced by controls scored in this assessment — BitLocker/FileVault, ASR, LAPS, Windows Hello, update rings, device compliance, endpoint DLP | 10 |
| **Hybrid** | The tenant evidences part; the rest is off-tenant — remote access, external systems, nonlocal maintenance, asset inventory, personnel termination | 7 |
| **Attested** | Not observable from Microsoft 365 under any configuration — facility access, visitor records, fire and environmental controls, media storage/transport/sanitization, maintenance personnel, wireless | 14 |

Each row names the device aspect it covers, links back to the tool controls that evidence it, states the evidence an assessor must collect off-tenant, and lists **two or more implementation options** — so a client already standardized on a third-party EDR or an existing badge system sees alternatives rather than a single directive.

**Nothing in this section is scored.** Tenant and Hybrid rows reflect findings already scored under their own control IDs; counting them again would double-count. Attested rows were never assessed and read *Attestation required* — never Satisfied, never Partial. That is the same rule the tool applies to advisory controls, enforced here by `TP.NISTPhysical.Tests.ps1`, which feeds the posture a findings set that satisfies every control in the tool and asserts the attested rows still refuse to claim anything.

**Asking the client: the physical review questionnaire.** Each Attested and Hybrid item carries two or three `Questions` in `nist-physical.json` (the wording is a draft for review). Remote access (AC-17) and wireless (AC-18) are asked, not scanned: network equipment stays out of scope.

```powershell
.\New-TPPhysicalReviewQuestionnaire.ps1 -ClientName contoso.com
.\Import-TPPhysicalReviewQuestionnaire.ps1 -PdfPath .\output\contoso-filled.pdf -ManifestPath .\output\contoso.com-20261203-101500-physical-review.manifest.json -ClientName contoso.com
```

The first writes Markdown, HTML and, when Python reportlab is installed, a fillable PDF with its manifest, pre-filled from any earlier answers. The second reads the filled PDF (pypdf) into `Config/physical-review/<client-slug>.psd1` with the manual-review rules: the same status values, Not applicable needs a reason, Compensating control a description, Risk accepted who and until when, and the date attested must be yyyy-mm-dd; an incomplete answer is listed for follow-up, and an existing answers file is never overwritten (a paste-in snippet is written beside it). Client answer files are ignored by git; `Config/physical-review/example.psd1` shows the shape. The next report shows each complete answer on its row as **Attested, not verified** with status, owner, date and evidence; a Hybrid row keeps its tenant verdict and shows the answer beside it. An answer creates no finding and moves no score (`TP.PhysicalReviewQuestionnaire.Tests.ps1`).

---

## Security Hardening

This tool is hardened against the threats it assesses. Every production file has:

- `#Requires -Version 7.6` — the module's PowerShell floor; blocks PS 5.1 MSHTML injection (CVE-2025-54100) and every PowerShell release Microsoft no longer supports
- `Set-StrictMode -Version Latest` — catches uninitialized variables at runtime
- `$ErrorActionPreference = 'Stop'` — no silent error swallowing
- `-LiteralPath` on all file operations — no wildcard expansion (OWASP A01)
- `-Encoding utf8` on all file writes — explicit encoding, no locale-dependent output
- Input validation on every parameter — UPN, domain, path, controlId (ASVS V2.2.1)
- `try/finally` session cleanup — guaranteed disconnect on any error (ASVS V7.4.1)
- TLS 1.2/1.3 enforced at entry — no downgrade (ASVS V12.1.1)
- Process-scoped MSAL token cache — no cross-session token leakage
- XSS prevention — all tenant data passes through `ConvertTo-TPHtmlSafe` before HTML output

**controls.json content validation** — before any evaluator runs, the loader validates every control against allowlists for Severity, Workload, Category, ControlId format, prefix/workload consistency, injection patterns in Remediation, and duplicate IDs. Fail-closed: any violation throws.

The full Pester suite — **217 suites** — covers all of the above plus framework-citation accuracy, docs-freshness enforcement, and an end-to-end HTML-report render, and gates every pull request in CI.

```powershell
# Run the full test suite through the same gate CI uses. The gate parses every
# test file first, then refuses a run that failed a test, a block or a container
# or that ran no test at all — a file that does not parse runs nothing and
# reports no failures, so a FailedCount check passes it.
./tools/Invoke-TPTestGate.ps1 -Output Detailed
```

An optional development-time review of the evaluators by the Claude API, `tools/Invoke-TPCodeReview.ps1`, sends tracked repository source only (never results or client data), plans and prices a batch before anything is sent, and writes findings that stay unverified until a failing test reproduces them. It is not part of CI. See [`docs/TP-AI-CODE-REVIEW.md`](docs/TP-AI-CODE-REVIEW.md).

---

## Client Registry (MSP)

Edit `Config\clients.json` to add tenants:

```json
{
  "ClientName":        "Client Name",
  "TenantDomain":      "client.com",
  "TenantId":          "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
  "DelegatedOrg":      "client.onmicrosoft.com",
  "DnsDomains":        ["client.com"],
  "SkipPurview":       false,
  "SkipTeams":         false,
  "SkipSharePoint":    false,
  "SkipIntune":        false,
  "SkipPowerPlatform": true,
  "SkipDNS":           false,
  "SkipAzure":         false,
  "ThirdPartyEDR":     "Cortex XDR",
  "ThirdPartyAwareness": "KnowBe4",
  "Collectors":        { "SharePointShell": true },
  "Notes":             "Business Standard tenant — Purview and Power Platform skipped.",
  "Active":            true
}
```

Get TenantId from: **Entra ID > Overview > Tenant ID**  
Get DelegatedOrg from: **Partner Center > Customers > client > Domains** (find the `.onmicrosoft.com` domain)

GDAP relationships must be active in Partner Center before the batch runner can access client tenants.

`ThirdPartyEDR` is optional. Set it when the client's endpoint protection is not Microsoft Defender (the same as `-ThirdPartyEDR 'Cortex XDR'` on a single run, including a `-FromResults` republish). The Microsoft Defender endpoint checks (INT-1.5, INT-2.1, INT-2.2 and the DEV-2.x endpoint checks) are then reported as covered by that product, **declared, not verified**, and left out of the score instead of scoring as gaps. A Defender check that actually passed keeps its result.

`ThirdPartyAwareness` is optional too, and works the same way for phishing simulation: set it (or `-ThirdPartyAwareness 'KnowBe4'`, or `AwarenessStack` in `Config/branding.psd1` for every client) when campaigns run on a platform other than Microsoft Attack Simulation Training. DEF-4.6 is then reported as run on that platform, **declared, not verified**, and left out of the score; keep the platform's campaign reports as the evidence. A Microsoft simulation check that passed keeps its result.

**One-time per client tenant:** AAD-8.1, AAD-8.2, AAD-10.3, AAD-11.3 and DEF-4.6 need Graph permissions that each tenant must consent to. Until then they report exactly which one is missing. A Global Administrator runs `.\Grant-TPGraphConsent.ps1 -TenantDomain client.com` once and accepts the prompt for the organization. For a delegated or GDAP run, the signed-in account also needs Security Reader or Global Reader to read the PIM alerts (AAD-8.1) and the Defender XDR custom detection rules (AAD-10.3); without that role Microsoft Graph refuses the read, and the control is not assessed and names the role. An app-only app registered before `Machine.Read.All` was added lacks it: add it by hand (`docs/AUTH-APP-ONLY.md`, "Adding a permission to an app registered earlier"), or for a managed identity run `Onboard/Grant-TPManagedIdentityAccess.ps1` again. Without it the INT-2.1 Detail says the Defender for Endpoint device counts were not read; the verdict is unchanged.

**Azure (optional, `SkipAzure`)**: AAD-10.3 also credits a Microsoft Sentinel analytics rule or an Azure Monitor log search alert rule, and PVW-3.1 the Microsoft Sentinel Microsoft 365 data connector, when the account the run signs in with can read them. That is an Azure role, not a Graph permission: the custom role in `Onboard/TenantPosture-AzureMonitoringReader.json`, assigned on the client's subscriptions by an Owner or User Access Administrator. Under GDAP, a partner account reaches a customer's Azure subscriptions only through the Admin Agents group on CSP subscriptions, and this read has not been verified that way. Without the role, PVW-3.1, and AAD-10.3 unless a Defender XDR rule already names every emergency access account, say Azure was not visible and name the role; nothing is scored against the tenant. In a GDAP batch the read asks for its own token per client, which may open one more browser sign-in. Set `"SkipAzure": true` for a client with no Azure subscription.

**Power Platform (PPL-\*)** needs no module. The assessment signs in to the Power Platform admin API inside the same PowerShell session (one extra browser sign-in, usually completed automatically by your existing session) and reads it over REST. No child process is started. The account needs the Power Platform Administrator (or Global Administrator) role; app-only runs skip it. The Copilot Studio controls (PPL-4.x) read each Dataverse-backed environment's agents through the same in-process sign-in (silent after the first one) and need, in each environment, a Dataverse security role that can read the Agent, Agent component and User tables (for example System Administrator); an environment that refuses the read is reported as not assessed, never as having no agents.

---

## CI/CD

Ten GitHub Actions workflows cover the repository. All run automatically on push and pull request to `main` (the OSS Scanner image, OSV-Scanner and the DAST scan only when their inputs change) (plus the scheduled sweeps noted below), and each also accepts a manual `workflow_dispatch`. Every job carries a `timeout-minutes` bound so a hung job cannot run to the six-hour default and burn a month of Actions minutes:

| Workflow | What it does |
|---|---|
| **CI** | Full Pester suite (217 suites) · PSScriptAnalyzer with SARIF upload · PowerShell security rules and InjectionHunter (any unreviewed finding fails) · CI modules installed by exact version and SHA-256 · Export List Sync (psd1 ↔ psm1) · module-manifest validation · JSON-Schema enforcement of `controls.json` + `clients.json` |
| **Secret Scan** | Gitleaks (full history) + TruffleHog (live-verified secrets) — both SHA-pinned; weekly scheduled sweep |
| **CodeQL** | Scans the Actions workflow YAML for supply-chain weaknesses (PowerShell isn't CodeQL-supported; PSSA covers it) |
| **Dependency Review** | Flags vulnerable dependency changes on PRs |
| **Scorecard** | OpenSSF Scorecard supply-chain posture, weekly |
| **zizmor** | Static security analysis of the workflows themselves at the strictest persona; any finding fails; hash-locked install; weekly sweep |
| **OSS Scanner image** | Builds `.oss-scanner/Dockerfile` (pinned base image plus Ubuntu security updates, pinned packages, module import, full suite through the test gate inside the image), fails on any test failure recorded in the image, starts it with no network, then scans the built image with Trivy (HIGH/CRITICAL vulnerabilities, SARIF to Code Scanning) and checks the Dockerfile against Trivy's rules at every severity; any finding fails unless reviewed into `.trivyignore.yaml` with a statement; on changes to its inputs and weekly, when it also checks every pinned PowerShell module against the gallery |
| **OSV-Scanner** | Checks every pinned Python package in the repository's requirement files against the OSV vulnerability database; any finding fails unless accepted in an `osv-scanner.toml` with an `ignoreUntil` date and a reason; scanner image pinned by tag and digest; SARIF to Code Scanning; on changes to its inputs and weekly |
| **DAST** | OWASP ZAP baseline scan against the real `-Web` GUI running on loopback over a data-only fixture, with the AJAX spider driving the page; every alert not reviewed in `.zap/rules.tsv` (with its reason) fails; scanner image pinned by digest and tracked by Dependabot; on changes to the GUI and weekly |
| **Release** | On `v*` tags: CycloneDX SBOM, Authenticode and integrity checks, optional signing with Azure Artifact Signing (off until it is set up, `docs/RELEASING.md`), archive, checksums and build provenance. Run by hand: a rehearsal that publishes nothing |

The framework-accuracy suite validates every SCuBA citation against the bundled ScubaGear v2.0.0 policy list, every CIS Controls citation against the v8.1 safeguard list, CMMC domain/level correctness, and ISO 27001:2022 Annex-A ranges — a wrong citation fails the PR, not the client report.

---

## Security scanning (OSS Scanner)

`.oss-scanner/` holds the enrollment for Anthropic's [OSS Scanner](https://red.anthropic.com/oss-scanner/): a `Dockerfile` that starts from the .NET 10 SDK image (PowerShell 7.6) and installs Pester, PSScriptAnalyzer and openpyxl, imports the module and runs the full test suite with no network, and a `threat_model.md` that tells the scanner where untrusted input enters (tenant data rendered into reports, DNS answers, replayed files, the local web GUI) and how to rate what it finds. `project.yaml` is the record submitted to the scanner's repository. The Dockerfile doubles as a reproducible test environment:

```powershell
docker build -f .oss-scanner/Dockerfile -t tenantposture .
docker run --rm --network none tenantposture pwsh -NoProfile -Command 'Invoke-Pester -Path ./Testing, ./Email-IR/Testing'
```

## Maintaining

The project is not accepting outside contributions at this time. [`CONTRIBUTING.md`](CONTRIBUTING.md) is the maintainer guide (setup, checks, adding a control), and the [roadmap](docs/ROADMAP.md) lists candidate work. Report a security vulnerability privately, as [`SECURITY.md`](SECURITY.md) describes.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 Matthew Levorson / NextLayerSec LLC; see [NOTICE](NOTICE).

You may use, modify and redistribute it under that license, including commercially. The project is not accepting outside contributions at this time; see [`CONTRIBUTING.md`](CONTRIBUTING.md). Assessment reports produced by running the tool belong to the organization they were produced for.

---

*TenantPosture v5.0.0 · 270 posture controls + EMAIL/SIGNIN IR heuristics · 618 exported functions · full Pester suite (217 suites) gating CI*
