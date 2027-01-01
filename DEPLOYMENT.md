# TenantPosture — Deployment Guide

## Prerequisites

> **Windows note:** After extracting the zip, run these two commands before anything else:
> ```powershell
> Get-ChildItem -Path . -Recurse | Unblock-File
> Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
> ```



### PowerShell Version
PowerShell **7.6 or later** (the MSI build) is required: the manifest's `PowerShellVersion` is 7.6 and every file has `#Requires -Version 7.6`, so an older PowerShell stops before anything runs, the offline tools included. 7.6 is the current LTS line (7.4 and 7.5 lost support on 2026-11-10) and the only one CI tests. Use 7.6.11 or later: it fixes three flaws Microsoft rates 8.8 of 10 (CVE-2026-142658, CVE-2026-142659, CVE-2026-141674), and a run on an older 7.6 says so (`Config/powershell-lifecycle.json`). Install or upgrade with `winget install --id Microsoft.PowerShell --version 7.6.11.0 --installer-type wix --source winget`; without `--installer-type wix` winget installs the MSIX package, and without the version it looks for a 7.7 MSI, which does not exist.

```powershell
$PSVersionTable.PSVersion   # 7.6 or later
```

### Required Modules

Run the installer once on a fresh machine. It reads the supported ranges from the code, installs what is missing and reports what is out of range:

```powershell
.\Install-TPPrerequisites.ps1
```

The ranges it enforces (source of truth: `TenantPosture.psd1` `RequiredModules`, `Get-TPExoModuleFloor` and `Install-TPPrerequisites.ps1`):

| Module | Supported versions | Notes |
|---|---|---|
| Microsoft.Graph.Authentication | 2.38.0 to 2.99.99 | Required by the module manifest. 2.38.0 is the first release whose bundled libraries carry the fix for CVE-2026-44503. |
| ExchangeOnlineManagement | 3.10.0 or later | PowerShell 7.6 needs 3.10.0 or later (`Get-TPExoModuleFloor`); 3.9.x fails inside `Connect-ExchangeOnline` there, and the preflight reports it as an error. The manifest's own range is 3.7.2 to 3.99.99 (3.7.2 added `-DisableWAM`), lower so a too-old module is reported by the preflight and the installer rather than refused at import. |
| MicrosoftTeams | 8.0.0 or later | Optional: the Teams collector skips when it is missing. Releases before 8.0.0 bundle libraries with published vulnerabilities (CVE-2024-21907, CVE-2024-21319, GHSA-73j8-2gch-69rq). |
| Microsoft.Online.SharePoint.PowerShell | any | Optional, only for `-IncludeSharePointShell`; SharePoint is otherwise read through Graph. |

Power Platform needs no module (the assessment signs in to its admin API in-process). To install one module by hand, give the range, for example:

```powershell
Install-PSResource -Name ExchangeOnlineManagement -Version '[3.10.0,3.99.99]' -Repository PSGallery -AuthenticodeCheck
```

> **Integrity.** The installer names the PowerShell Gallery, asks for a version inside the range above, and on Windows refuses a package whose scripts, manifests or catalogs carry no valid Authenticode signature (`Install-TPRuntimeModule`). That proves a file is signed and unchanged, not who signed it, and nothing on an operator's computer compares the package with an independent record of its hash. PowerShell cannot check Authenticode on Linux or macOS. CI installs its tools only through `tools/Install-TPPinnedModule.ps1`, which checks a SHA-256 from `tools/pinned-modules.psd1`.

### Required Permissions

**Microsoft Graph (delegated):** the read scopes in [the Graph scope list](docs/agent/collection-and-evaluation.md#graph-scopes). `Get-TPGraphScopeList` in `Lib/Connect-TPServices.ps1` is the source of truth; every scope is read-only. A new scope needs admin re-consent in each client tenant (`Grant-TPGraphConsent.ps1`). That consent is a tenant-wide delegated permission grant on the enterprise application the sign-in used, and it stays after the session signs out. To withdraw it when an engagement ends, a Cloud Application Administrator revokes it in the Microsoft Entra admin center (Entra ID > Enterprise apps > All applications > the application > Permissions > Admin consent > Revoke permission) or deletes the grant with `Remove-MgOauth2PermissionGrant`; tokens already issued stay valid until they expire, and every user of that application in the tenant shares the grant (Microsoft Learn, "Review permissions granted to enterprise applications" and "Delete oAuth2PermissionGrant"). The tool never revokes it itself. For app-only runs, see [docs/AUTH-APP-ONLY.md](docs/AUTH-APP-ONLY.md).

**Exchange Online:**  
Global Reader or Exchange Administrator (read-only cmdlets only)

**SharePoint Online:**  
SharePoint Administrator (read-only)

**Teams:**  
Teams Administrator (read-only)

**Azure (optional):**  
The custom role in `Onboard/TenantPosture-AzureMonitoringReader.json` on the client's subscriptions, for AAD-10.3 and PVW-3.1; an Owner or User Access Administrator creates and assigns it ([permissions](docs/prerequisites/permissions.md#azure-resource-manager-azure-rbac-role-optional)). `-SkipAzure` skips the read.

---

## Single Tenant Run

```powershell
cd TenantPosture

# Standard run — all workloads
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com

# Skip specific workloads (e.g. client doesn't have Purview/PPL)
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com `
    -SkipPurview -SkipPowerPlatform

# Explicit DNS domains (overrides EXO accepted domains)
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com `
    -DnsDomains @('client.com','mail.client.com')

# JSON output only (no HTML/Markdown)
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -JsonOnly

# Custom output path
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com `
    -OutputPath 'C:\Reports\example'
```

**Output files** (one folder per run; `Lib/Resolve-TPRunFolder.ps1` is the one definition). `output\` is inside the repository folder; in a copy made by `Install-TenantPosture.ps1` it is under `%LOCALAPPDATA%\TenantPosture` (`Lib/Get-TPDataRoot.ps1`):
```
output\
  <client>\<yyyyMMdd-HHmmss>\
    client\                                    Documents written for the client
      <tenant>-<yyyyMMdd-HHmmss>-assessment.html   The report
      <tenant>-<yyyyMMdd-HHmmss>-report\          The same report as separate pages
      ...                                       AI readiness review, onboarding, HIPAA report and the other client documents
    internal\                                  Yours; do not send
      <tenant>-<yyyyMMdd-HHmmss>-results.json      Findings, metadata and raw data (machine-readable)
      run-<yyyyMMdd-HHmmss>-<id>.jsonl          The run log: how the run went, one event per line
      ...                                       Remediation script, playbook, checklists, change impact, drift detail
```

`<client>` is the domain the run was started for (`-TenantDomain`), else the matching client's domain in `Config/clients.json`, else the domain the tenant reported. `<tenant>` is the first label of the connected tenant domain. `client\` says who a document is written for, not that it may be sent as it is: names and addresses are not redacted, so read a file before you send it. A `-JsonOnly` run has only `internal\`. A run that stops before it knows its tenant leaves its run log directly in `output\`. Runs from before this layout (files directly in `output\` or `output\<domain>\`) stay where they are, and the viewer, the MCP server, the fleet dashboard, the drift report, the run ledger and `Apply-TPBaseline.ps1` read both. A script of your own that looks for `output\*-results.json` must now look in `output\*\*\internal\`.

A run ends with a short summary: how it ended and what the exit code means, each read that failed or was partial with its reason, both folders, and the file to open first.

**The run log** (`Lib/Write-TPRunEvent.ps1`) records how the run went, not the tenant. Each line is one JSON event, written and flushed to disk as it happens: `run.start` (tool and PowerShell versions, platform, the run's switches), `phase.start` and `phase.end` for connect, collect, evaluate and publish (the services that signed in and the service module versions; the findings count), `collector.start` and `collector.end` (duration, outcome, the coverage families it changed with their status, the sources of the exceptions it registered and the Graph requests it sent, with failures by HTTP status), and `run.end` (exit code, how the main block ended, totals). A run that was interrupted has no `run.end`, and its last `collector.start` names the collector it stopped in. The log carries no tenant name or ID, no account, no path and no exception text; a string that still looks like an address, a domain name or a GUID is written as `[withheld]`. Exception messages stay in the results JSON's `Exceptions` array, and the results file's `Metadata.RunId` and `Metadata.RunLog` name the log. A failure to write the log is a warning; the run goes on. A `-FromResults` republish writes no run log: it collects nothing, and a republish refused for another tenant's file must leave the output folder untouched.

What the Graph counts cover: every request sent through `Invoke-TPGraphRequest`, which is every page of a paged read. A throttled request that the Microsoft Graph PowerShell SDK retried and then completed counts once, as sent; only a request that finally failed is counted by its status. The few direct `Invoke-MgGraphRequest` calls outside the wrapper are not counted.

**The run ledger** (`Invoke-TPRunLedger.ps1`, `Lib/Get-TPRunLedger.ps1`) is the tool's memory across runs. It connects to nothing and reads only run logs. It keeps one JSON file outside the repository (`$env:TP_RUN_LEDGER`, else `<application data>\TenantPosture\run-ledger.json`; a path inside the repository is refused), with the operator-only permissions of the run log.

```powershell
.\Invoke-TPRunLedger.ps1                      # add the run logs in .\output not yet in the ledger, oldest first
.\Invoke-TPRunLedger.ps1 -Path .\output\<tenantdomain>   # one client's runs (folders in any order)
.\Invoke-TPRunLedger.ps1 -Action List         # open fingerprints, most frequent first (-All adds the rest)
.\Invoke-TPRunLedger.ps1 -Action Promote -Fingerprint FP-0123456789 -OutFile .\issue.md
.\Invoke-TPRunLedger.ps1 -Action Dismiss -Fingerprint FP-0123456789 -Reason "license not held"
.\Invoke-TPRunLedger.ps1 -Action Accept -Fingerprint FP-0123456789 -ProposalId P-01234567   # the AI proposal List shows
.\Invoke-TPRunLedger.ps1 -Action Reject -Fingerprint FP-0123456789 -ProposalId P-01234567 -Reason "the module was current"
```

Each run log adds a run summary (start time, tool and PowerShell versions, how it ended, exit code, duration, each collector's duration and outcome) and its fingerprints. A fingerprint is a fixed name for a problem: a collector that failed or threw, a coverage family set to `Failed` or `Partial`, Graph requests that failed with a status, an exception source, a run that was interrupted (no `run.end`) or failed. The same problem gets the same ID on every run and machine. Seen again, it counts up; when a later run ran the same collector without it, it counts a clean run, so a fix shows as a fingerprint that went quiet. The collector step must have read something (an outcome other than failed or not available), and a failed or partial section counts a clean run only when that run recorded the section as collected; a step that ran without reading it says nothing. A run that skipped the collector counts nothing either way, and so does a run that ran only some of the functions the fingerprint's collector step ran when it was last seen (a `-ControlId` run can cut a grouped step such as "PIM schedules and access reviews" to one of its two collectors). A fingerprint of the run as a whole (an interrupted or failed run, an exception the evaluation registered) counts a clean run only from a full run that ended, never from a `-ControlId` or `-ExcludeControlId` run.

The counts follow when each run started, not the order its log was added in, so updating the batch-client folders one after another gives the same ledger as one Update over all of them: first and last seen are the earliest and latest runs that showed the fingerprint, and the clean runs are those that started after the last one. A run already in the ledger is not added twice: the IDs of the runs added are kept apart from the run summaries (the latest 500) and are never pruned. A run log with no `run.end` that was written to in the last 6 hours may belong to a run still going, so Update lists it as still being written and leaves it for a later Update, which adds it as completed once it ends, or as interrupted once it has gone quiet.

`Promote` writes issue text built from the ledger alone and marks the fingerprint `Promoted`; nothing is filed. The issue text is built from an allowlist: each field is written only when it has its expected shape (a fingerprint ID, a closed-list kind, a code-defined name, a version, a time, a count, a run ID, a git blob), and anything else, such as a hand-edited ledger value, is written as `[withheld]`. An accepted proposal's hypothesis and next check are model text the owner accepted and are printed as they are, so read them before posting. The ledger is saved before the issue file is written, with owner-only permissions. `Dismiss` marks it expected and needs `-Reason`. Both keep counting. The ledger holds what the run logs hold: code-defined names, statuses, counts, durations and versions, never tenant data, so run logs of every tenant go into one ledger. Every save checks that the ledger file is unchanged since this command read it (its SHA-256), so an Update or an AI pass that wrote it meanwhile is never overwritten: the command stops and says to run it again. A run log whose events carry a run ID other than a 32-character lowercase hex ID, or other than the first event's, has those events skipped. Exit codes: 0 done; 2 no run log to read; 4 refused or failed with nothing written (an unknown fingerprint, a missing `-Fingerprint`, `Dismiss` or `Reject` without `-Reason`, `Accept` or `Reject` without `-ProposalId` or with one that is no longer the current proposal, no proposal to decide, a `Promote` output folder that does not exist, a ledger changed since it was read), or a failure after the ledger was saved, which says so. A malformed `-Fingerprint` or `-ProposalId`, an unknown `-Action` or a path with a `..` segment is refused by PowerShell before the script runs (exit 1).

**AI proposals.** `Invoke-TPAIAnalysis.ps1 -Category ledger` (opt-in and billed per run; [`docs/TP-AI-COMMENTARY.md`](docs/TP-AI-COMMENTARY.md) "The run ledger pass") asks Claude for the likely cause of open fingerprints and records each validated answer on its fingerprint as a proposal in state `Proposed`: a cause from a closed list (`ToolDefect`, `MissingPermission`, `MissingLicense`, `ServiceSide`, `Expected`, `Unknown`), a hypothesis, the next check that would confirm it, the evidence it cites, its confidence, the model and the tool version. `Accept` and `Reject` decide the current proposal, named by its ID (`-ProposalId`, shown by `List` and in the pass report), so a decision made on a proposal a later pass has since replaced is refused; a newer proposal supersedes the older ones, keeping the decision on each (`SupersededState`), and a fingerprint keeps its last five. A proposal changes no count, status or verdict, and a fingerprint gets another one only when it has none, or when a run added to the ledger since its proposal showed it on another tool version. `Promote` includes a proposal only when it is accepted, under "AI hypothesis (not verified)", with what each evidence label it cites meant when it was written (`F1` the fingerprint, `R1` the full run ID and start time, `S1` the collector function, its path and git blob): the labels are numbered per request, so a later pass reuses them for other evidence. `List` shows each fingerprint's current proposal ID, cause, state and hypothesis and, for a promoted fingerprint, whether it was seen again since: by a run that started after the latest one that had shown it at the promotion, whenever its log was added (so a late log of a newer run counts, and a late log of an older run does not; a fingerprint promoted before the ledger recorded that reads "not known"); a fingerprint that went quiet is not credited to the proposal.

---

## MSP Batch Run (GDAP)

### Setup

1. **Configure `Config\clients.json`**

```json
{
  "clients": [
    {
      "ClientName":   "Example Client",
      "TenantDomain": "example.com",
      "TenantId":     "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
      "DelegatedOrg": "example.onmicrosoft.com",
      "DnsDomains":   ["example.com"],
      "SkipPurview":       true,
      "SkipPowerPlatform": true,
      "Active":       true
    }
  ]
}
```

> **TenantId:** Entra ID > Overview > Tenant ID  
> **DelegatedOrg:** Partner Center > Customers > client > Domains (.onmicrosoft.com domain)

2. **Verify GDAP relationships** are active in Partner Center for all active clients.

### Run

```powershell
# All active clients — one browser login, no per-client prompts
.\Invoke-TPBatchAssessment.ps1

# Single client
.\Invoke-TPBatchAssessment.ps1 -OnlyClient example.com

# Preview only
.\Invoke-TPBatchAssessment.ps1 -WhatIf
```

**Output:**
```
output\
  <tenant-domain>\<time>\         One run of that client: client\ and internal\ (see above)
  batch-summary-<timestamp>.md    Cross-client status table
```

---

## Security Test Suite

Run the gate before any production deployment. It fails on anything that means "not verified", including a test file that never parsed, which Pester's own failed count does not catch:

```powershell
./tools/Install-TPPinnedModule.ps1 -Name Pester   # once: the pinned Pester, SHA-256 checked
./tools/Invoke-TPTestGate.ps1
```

The tests need no tenant connection.

---

## Troubleshooting

**"Module not found" on import**

Verify all required modules are installed at the pinned versions. The module manifest (`TenantPosture.psd1`) declares `RequiredModules` — if any are missing, `Import-Module` will fail with a clear error.

**"controls.json content validation failed"**

The loader validates controls.json on every run. If you edited the file manually, check for:
- Invalid Severity (must be Critical/High/Medium/Low/Informational)
- Invalid Workload (must be AAD/EXO/DNS/DEF/SPO/TMS/INT/PVW/PPL)
- ControlId prefix not matching Workload (e.g. `INT-1.1` with `Workload: AAD`)
- Duplicate ControlId values

**"Connect-MgGraph failed"**

For GDAP batch runs: verify the GDAP relationship is active in Partner Center and that the delegated admin role includes the required Graph permissions. The tool requests scopes at auth time — the consent prompt will show what's being requested.

**PIM controls show NotApplicable**

Expected for tenants without Entra ID P2 licensing. The PIM collector probes for P2 availability and sets `PIMAvailable = $false` — evaluators surface this as NotApplicable rather than a gap. When Microsoft Graph answers the probe with its license code (HTTP 400 `AadPremiumLicenseRequired`), AAD-3.2, AAD-8.1 and AAD-8.2 say "Not available due to licensing" and are listed under licensing, not scored; when it answers the role management policy read the same way, so do AAD-3.3 to AAD-3.6. A 401, 403 or 404 without that code is reported as "PIM not available" too, but Microsoft documents a 403 on this read as a missing permission (`RoleManagement.Read.All` is the one the tool consents) or, for a delegated sign-in, an account without Global Reader, Security Reader or a similar role: the finding names both causes, so on a tenant you know holds P2, check the consent and the role before reading it as a missing license. If the probe fails some other way, the controls say PIM availability was not read rather than naming P2. On a P2 tenant, AAD-8.1 and AAD-8.2 are also not assessed until the tenant consents to `RoleManagementAlert.Read.Directory` and `AccessReview.Read.All` (`Grant-TPGraphConsent.ps1`), and AAD-8.1 until a delegated sign-in holds Security Reader or Global Reader. The finding names which.

---

## Adding a New Client (MSP)

1. Open `Config\clients.json`
2. Add a new entry — copy an existing one
3. Fill in `TenantId` and `DelegatedOrg`
4. Set `Active: true`
5. Set skip flags appropriate for their license tier
6. Run: `.\Invoke-TPBatchAssessment.ps1 -OnlyClient newclient.com` to validate

---

