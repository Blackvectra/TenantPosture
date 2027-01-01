# What can I run?

Every entry point in this tool, what it needs, and what it gives you back.

Written because the tool grew past the point where that was obvious. If you are
coming back to this after six months, start here.

---

## The short version

| I want to… | Run this |
|---|---|
| Not remember any of this | `tp` (a menu; run `.\tp.ps1 install` once) |
| Assess one client's tenant | `Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com` |
| Assess every client | `Invoke-TPBatchAssessment.ps1` |
| AI readiness review only (not a posture assessment) | `Invoke-TPAiReadinessAssessment.ps1 -UserPrincipalName admin@client.com` |
| Include their laptops | Add `-DeviceResults .\collected\client\` |
| Hand a client a NIST document | Add `-NISTMatrix` |
| Get closer to NIST, in order | Add `-ImprovementPlan` |
| Build a CMMC / 800-171 plan | Add `-SSP` |
| Harden a client's distribution lists | `Invoke-TPDistributionListAssessment.ps1 -UserPrincipalName admin@client.com -TenantDomain client.com` |
| Find out who got phished | `Invoke-TPSignInTriage.ps1` |
| Investigate one mailbox | `Invoke-TPEmailAssessment.ps1 -UserPrincipalName alice@client.com` |
| Print device guidance (no scan) | `New-TPDeviceGuide.ps1` |
| Compare two tenants (a prospect against a client) | `Compare-TPTenantBaseline.ps1 -ResultsA a.json -ResultsB b.json -OutputPath .\out` |
| See every client at once (who is due, what regressed) | `New-TPFleetDashboard.ps1` |
| See what got worse since the last run (scheduled monitoring) | `New-TPDriftReport.ps1 -Path .\output -Tenant <tenant>` |
| Prove a fix to a client | `Invoke-TPAssessment.ps1 -ControlId EXO-1.6 -ProofAgainst .\output\<before>-results.json` |
| Hand a new client "where you stand" + a 30/60/90 plan | Add `-OnboardingReport` |
| Hand a prospective client a one-page snapshot, with a second page tracing one finding | Add `-ProspectSnapshot`, or `New-TPProspectSnapshot.ps1 -ResultsPath <json>` |
| Set up a new machine | `.\tp.ps1 setup` (checks first, then offers `Install-TPPrerequisites.ps1`) |
| Actually change tenant settings | `Apply-TPBaseline.ps1` — the only one that writes |

---

## Posture assessment

### `Invoke-TPAssessment.ps1` — the main one

One tenant, 270 controls, client-ready report. Everything else orbits this.

```powershell
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com
```

**Needs:** a browser sign-in (or app-only cert — see `-AppId`/`-CertificateThumbprint`).
**Gives you:** one folder per run, `output\<client>\<time>\`. `client\` holds the interactive report
(`...-assessment.html`), the report as separate pages and the AI readiness review. `internal\` holds
the machine record (`...-results.json`) and the run log. Names are not redacted in either.

The report defaults to **NIST only** — that is deliberate and specific to NRG.
Pass `-Framework All` for the four-framework view. It narrows the *report*, never
the assessment: every control keeps every citation and every framework is still
scored, so switching later costs nothing.

Parameters worth knowing:

| Flag | Effect |
|---|---|
| `-Framework NIST\|CIS\|SCuBA\|CMMC\|All` | Which frameworks the report shows. Default **NIST**. |
| `-NISTMatrix` | Also emit the standalone NIST-only matrix (Markdown + HTML + XLSX). |
| `-SSP` | Also emit the 800-171 Rev 2 System Security Plan (see below). |
| `-SSPAnswers <psd1>` | The client's written answers for the 69 requirements no scan reaches. |
| `-ImprovementPlan` | Also emit the NIST 800-53 improvement plan — what to do next, in order. |
| `-OnboardingReport` | Also emit the new-client onboarding report (where you stand, a 30/60/90-day plan). Refused on a `-ControlId` run. |
| `-ProspectSnapshot` | Also emit the prospect snapshot: one page (evidence completeness, top five findings, what was not assessed, your contact and offer) and a second tracing the first finding from risk to fix. Names no account, policy or group. Refused on a `-ControlId` run. |
| `-AccountLifecycle` | Also emit the account lifecycle view: leavers still holding licenses, roles or forwarding, inactive members, and direct license and role assignments. |
| `-GroupHygiene` | Also emit the group hygiene view: group names against the naming convention in `Config/group-naming/<tenant-domain>.json`, likely duplicate groups for review, and Entra ID's group naming policy as read. Reads each group's members too. |
| `-ProofAgainst <json>` | After the run, write a proof-of-fix certificate against that earlier run of the same tenant. |
| `-DeviceResults <folder>` | Fold in endpoint scan results (see below). |
| `-AllFiles` | Every sidecar deliverable, not just the two-file default. Implies `-NISTMatrix`. |
| `-Preset Standard\|Prospect\|Onboarding\|Compliance` | A usual set of the deliverables above by one name; also on `Invoke-TPBatchAssessment.ps1`. See the README for what each writes. Refused with `-JsonOnly`. |
| `-ReportView <name[]>` | The deliverables above in one list, each named after its switch: `-ReportView NISTMatrix,ImprovementPlan` is `-NISTMatrix -ImprovementPlan`, and `All` is `-AllFiles`. The switches still work. Refused with `-JsonOnly`. |
| `-Quick` | Critical + High controls only. Faster, noisier-free. |
| `-ControlId <pattern[]>` | A partial run: only the matching controls (`EXO-1.6`, `'AAD-*'`, `AAD-1.2,'SPO-5.*'`), their collectors and the services they need. The report says it is partial; the rest read "not selected". |
| `-ExcludeControlId <pattern[]>` | Leave matching controls out of the run. |
| `-BaselineResults <json>` | Compare against a prior run, emit a drift report. |
| `-IncludePurview` | Purview is **skipped by default** (EOM WAM crash). Opt in. |
| `-FailOnCritical / -FailOnHigh / -FailOnScoreBelow` | Non-zero exit for CI or Task Scheduler. |
| `-JsonOnly` | Machine record only, no report. |

### `Invoke-TPDistributionListAssessment.ps1` — harden the distribution lists

DMARC judges only mail that claims your own domain, so it does not make an "all staff"
list safe: a list can accept mail from anyone, and mail can reach it through a filtering
bypass. This scan shows, per list, who is in it, its settings, whether mail can reach it
from outside or through a bypass, and how that compares with a cited recommendation.

```powershell
.\Invoke-TPDistributionListAssessment.ps1 -UserPrincipalName admin@client.com -TenantDomain client.com
```

(`Invoke-TPAssessment.ps1 -DistributionListsOnly` still forwards here for one release.)

**Needs:** an Exchange Online sign-in and nothing else (no Graph, Purview, Teams or SharePoint).
**Gives you:** `<tenant>-<timestamp>-distribution-lists.txt` and `.csv` in the output folder. For a list
open to outside mail it also prints, as text, a proposed allowed-senders manual action built from the list's
current members (external members stay; nothing removes them).
**Read-only:** it lists members and never changes anything. The commands in the worksheet are
text for an administrator, and each is a record: a reversible bundle (the state read, a check whose Compare prints
True, a `-WhatIf` preview, the apply, a verify, and a rollback that restores the state the scan read), a labeled manual
action with no rollback command (an owner, or an allowed-senders list that was empty), or a withheld record with a reason
and no command at all. Every other area is not assessed. The read-only access it needs is in
[`EXCHANGE-RBAC-DISTRIBUTION-LISTS.md`](EXCHANGE-RBAC-DISTRIBUTION-LISTS.md).
Not yet run against a live tenant. See the README section for what it cannot see.

---

### `Invoke-TPBatchAssessment.ps1` — every client, one login

Loops `Config\clients.json` using GDAP. One browser sign-in covers all tenants.

```powershell
.\Invoke-TPBatchAssessment.ps1              # all active clients
.\Invoke-TPBatchAssessment.ps1 -OnlyClient example.com
.\Invoke-TPBatchAssessment.ps1 -WhatIf      # preview, connects to nothing
.\Invoke-TPBatchAssessment.ps1 -ClientsFile ~/tp-clients.json   # a file kept outside the repo
.\Invoke-TPBatchAssessment.ps1 -DriftReport -FleetDashboard     # monthly: every client, drift, then the fleet dashboard
```

New clients: `.\Sync-TPClientRegistry.ps1 -WhatIf`, then without `-WhatIf`, adds every customer with an active GDAP
relationship that `clients.json` lacks, switched off, with its tenant ID and domains read from the tenant. Review each
new entry, set its Skip flags, then set `Active` to `true`. It never edits or removes an entry; it reports entries with
no active relationship. It needs `DelegatedAdminRelationship.Read.All`, consented once in the operator tenant.

`-WhatIf` lists each client with the `Profile`, `ThirdPartyEDR` and `ThirdPartyAwareness` its record sets (`-` means the
record sets nothing; a profile's own declaration still applies). Each assessment reads the same file the batch was given.

Per-client run folders (`output\<domain>\<time>\`) plus `output\batch-summary-<timestamp>.md`.

**Always `-WhatIf` first after editing clients.json.**

A client with `Config\ai-readiness\<slug>.psd1` gets it as `-AiReadinessRules`, and the summary links each AI
readiness review that was written.

### `Invoke-TPAiReadinessAssessment.ps1` — the AI readiness review only

```powershell
.\Invoke-TPAiReadinessAssessment.ps1 -UserPrincipalName admin@client.com
.\Invoke-TPAiReadinessAssessment.ps1 -UserPrincipalName admin@client.com -AiReadinessRules .\Config\ai-readiness\client.psd1 -IncludeSharePointShell
```

Assesses only the controls the AI readiness review needs and writes `<base>-ai-readiness-review.html`. It never
connects to Exchange Online and connects the SharePoint shell only with `-IncludeSharePointShell`. The report says
it is not a posture assessment, and the fleet dashboard, viewer and MCP server list the run as an AI readiness run.
`-ControlId`, `-ExcludeControlId`, `-Quick` and `-Framework` are refused (exit 4); so is an invalid rules file, before
any sign-in. Exit 4 also when the review was not written. A full `Invoke-TPAssessment.ps1` run writes the same review.

---

## Endpoints

### `Device\Invoke-TPDeviceCompliance.ps1` — runs ON the laptop, not here

This one is different: you do not run it on your machine. It is pushed to
endpoints by an RMM tool (or an Intune platform script) and runs **as
SYSTEM**. It is Windows PowerShell **5.1** — the only file in the repo that is —
because stock Windows does not have 7.

```powershell
# On the endpoint, via RMM
.\Invoke-TPDeviceCompliance.ps1     # -> C:\ProgramData\TP\device-compliance.json (an existing ProgramData\NRG folder keeps being used)
```

39 checks: encryption and boot integrity, malware defense, network exposure,
accounts, patch state, session lock, legacy surface, audit policy, event logging.

**Run it elevated.** Nine checks need administrative rights; run without and they
report `NotAssessed` — never a pass, never a failure — and the run is flagged
partial.

**The result folder has to be SYSTEM's.** `ProgramData` lets a standard user
create a folder there first. The script refuses to write (exit code 4, naming
the path and the reason) when any part of the output path is a junction or
symbolic link, or when the folder or an existing result file is owned by anyone
but SYSTEM, Administrators or the account running it. A refused file was put
there by someone else: have an administrator remove it, then run again. A folder
that is missing is created with its protection already on it.

Then collect the JSONs and feed them back in:

```powershell
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com `
    -DeviceResults .\collected\client\ -NISTMatrix
```

Findings aggregate per control with the failing hostnames attached — one row
reading "41 of 60 failing", not 2,100 rows.

---

## Incident response

Separate from posture assessment. These are for when something has *happened*.

### `Invoke-TPSignInTriage.ps1` — "who got popped?"

You suspect compromise but do not know who. Pulls tenant sign-in logs, scores
every user for IoCs (failed→success bursts, anonymous IP / Tor, impossible
travel, risky users), ranks them, then deep-dives the top scorers' mailboxes in
the same session.

**Needs:** admin sign-in. **Gives you:** `output\IR-Triage\`.

`Invoke-TPBatchSignInTriage.ps1` runs the same sweep across every GDAP client —
the morning check.

### `Invoke-TPEmailAssessment.ps1` — one mailbox, deep

You already know which user. Inbox rules, forwarding, outbound activity, phish
origin, auth methods, OAuth consents.

```powershell
.\Invoke-TPEmailAssessment.ps1 -UserPrincipalName alice@client.com
```

**Runs with the user's own credentials — no admin scope needed.** That matters
when you are working an incident and cannot wait for admin access.

Output: `output\<upn>\<timestamp>-email-incident.html`.

---

## Documents (no scanning)

### `-ImprovementPlan` — what to do next, in order

The one that moves the number. Everything else here reports a position; this
reports a route.

```powershell
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -ImprovementPlan
```

Ordered steps against NIST 800-53 Rev 5, each with the **exact** projected
coverage after it, the families it moves, and what it will break. Two tracks,
because that is how the work actually splits:

- **Do now** — licensed, and documented as changing nothing a user will notice.
  These go in this week; there is nothing to plan around.
- **Schedule** — licensed, but somebody will feel it. Needs a window, a message
  to users, or a discovery pass first.

License-blocked controls are listed separately and get **no projected number** —
buying a license changes the denominator and a licensed-but-unconfigured control
is still a gap, so a figure there would be a guess dressed as arithmetic.

The projection is not an estimate. Closing a gap adds one to the numerator,
closing a partial adds a half, the denominator does not move, and every
cumulative figure is recomputed from counts rather than summed from rounded
steps. A test re-derives all of them independently.

**Completing it does not make anyone 800-53 compliant** — it closes what a
tenant scan and an endpoint scan can see. The plan says that on its first page.

Single framework on purpose: it names NIST and nothing else, because a plan
hedging across four frameworks orders its steps for none of them.

### `-SSP` — the CMMC / 800-171 plan

Not a separate script — a switch on the main assessment. Emits a worked System
Security Plan against all 110 NIST SP 800-171 Rev 2 requirements, as Markdown,
HTML and an XLSX working copy.

```powershell
.\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com -SSP `
    -SSPAnswers .\Config\ssp\client.com.psd1
```

Each requirement answers four questions: is it in place, what proves it, how do
we close it, and **what will closing it do to the business**. That last one is
why the document exists — it is the question a client asks back at every gap
list, and the answer lives in `Config/operational-impact.json`.

**41 of the 110 are evidenced by the scan. The other 69 are not**, and the plan
says so on the first page and lists them on the last. Those are policy,
process, physical and personnel; you answer them in
`Config/ssp/<client>.psd1` — copy `Config/ssp/example.psd1` and fill it in.
Answers survive between assessments instead of being retyped every year.

A status you assert in the answers file renders stamped *client-attested* and
never counts as tool-verified. That is deliberate and not adjustable.

### `New-TPDeviceGuide.ps1` — connects to nothing

Reference material for devices. No sign-in, no Graph, no endpoint access — so it
works before a tenant is attached, during a sales conversation, or on a site with
nothing open.

```powershell
.\New-TPDeviceGuide.ps1 -ClientName 'Example Client'
```

Produces two documents:

- **`nist-device-guide.md/.html`** — 31 NIST controls organized by control, with
  98 implementation options and the evidence to keep. The auditor's lens.
- **`nist-device-guide-baseline.md/.html`** — the same material as a build
  standard, 29 requirements across procure → provision → harden → in-service →
  offboard. The technician's lens.

`-ResultsPath <results.json>` annotates the guide with a prior run's verdicts.
It never changes what the guide *recommends* — only what it reports as done.

### `Compare-TPTenantBaseline.ps1` — connects to nothing

Two tenants against the NRG Security Baseline, side by side, from two
`-results.json` files you already have. Internal: the default output names both
tenants. See [`TP-TENANT-COMPARISON.md`](TP-TENANT-COMPARISON.md).

```powershell
.\Compare-TPTenantBaseline.ps1 -ResultsA .\output\prospect.com\20260930-101500\internal\prospect-20260930-101500-results.json `
    -ResultsB .\output\client.com\20260930-094500\internal\client-20260930-094500-results.json -OutputPath .\output\comparison
```

**Needs:** two results files that carry a `BaselineCompliance` block. No sign-in.
**Gives you:** a Markdown, a self-contained HTML and a CSV. `-Anonymize` labels the
tenants A and B in every output and file name.

Any tier can be compared; only the controls required at both tenants are. A
control either run could not verify is listed as not comparable and never counts
as a match. This is **not** the run-over-run comparison: to see one tenant change
over time, use `-BaselineResults` on `Invoke-TPAssessment.ps1`.

### `New-TPFleetDashboard.ps1` — connects to nothing

Every client on one page, from the results files already in `output\`.
Internal: it names clients; `-Anonymize` labels them Client A, B, ...

```powershell
.\New-TPFleetDashboard.ps1                      # output\fleet\fleet-dashboard-<time>.html/.md/.csv
.\New-TPFleetDashboard.ps1 -Anonymize           # for a screenshot or a slide
```

**Needs:** saved runs in `output\` (either layout) and, for client names and the
"never assessed" list, `Config\clients.json`. No sign-in.
**Gives you:** per client the latest FULL run's recorded score and maturity and
the collections it skipped, a trend over full runs, open Critical/High, baseline coverage, what regressed or was
resolved since the previous full run, and Current / Aging / Overdue by the
baseline's own freshness windows (8 and 35 days). A `-ControlId` re-check is shown
beside the score, never in its place.

### `New-TPRemediationProof.ps1` — connects to nothing

A proof-of-fix certificate for the client, from two runs of the same tenant.
The usual way is right after a re-check:

```powershell
.\Invoke-TPAssessment.ps1 -ControlId EXO-1.6,'AAD-1.*' -ProofAgainst .\output\contoso.com\20261001-090000\internal\contoso-20261001-090000-results.json
.\New-TPRemediationProof.ps1 -BeforeResults before-results.json -AfterResults after-results.json
```

**Gives you:** `<tenant>-proof-<time>.html` (print it to PDF) and `.md`: each control's
state before and after with a verdict, both run times, tool versions and both
files' SHA-256. Not verifiable is never shown as fixed; two tenants, or an "after"
that is older, are refused.

### `New-TPProspectSnapshot.ps1` — connects to nothing

The prospect snapshot from a saved full run (the same two pages as
`-ProspectSnapshot`):

```powershell
.\New-TPProspectSnapshot.ps1 -ResultsPath .\output\contoso.com\20261001-090000\internal\contoso-20261001-090000-results.json
```

**Gives you:** `<results base>-prospect-snapshot.html` (print it to PDF) and `.md`:
the tenant and run date, controls scored and not assessed and why, the maturity
label (provisional when the evidence is incomplete), the top five open findings
with their business risk, what was not assessed, and the contact and offer from
the profile (`ProspectOffer`), and a second page tracing the first of those
findings from risk to fix. It names no account, policy or group. A partial or quick run and an
incident-response file are refused (exit 4).
### `New-TPDriftReport.ps1` — connects to nothing

What got worse since the previous run of one tenant, for a scheduled assessment
(see "Scheduled drift monitoring" in the README for unattended app-only runs):

.\New-TPDriftReport.ps1 -Path .\output -Tenant contoso      # newest run vs the one before it
.\New-TPDriftReport.ps1 -BeforeResults earlier-results.json -AfterResults later-results.json

**Gives you:** `<tenant>-drift-<time>.html` and `.md`: regressions first, then
controls newly not assessed (never counted as regressions), then improvements.
Exit 5 when something regressed, 6 when only coverage was lost, 0 otherwise, and
4 when it could not compare (fewer than two runs, two tenants, two selections,
two different sets of skipped collections).

---

## Setup and write mode

### `Install-TPPrerequisites.ps1`

Run once on a fresh machine. Installs or updates the modules, choosing the
ExchangeOnlineManagement version your PowerShell supports, sets execution
policy, unblocks files, and installs openpyxl for XLSX output when it finds a Python 3
interpreter (the Microsoft Store `python` alias does not count; it does not install Python).

Run it **elevated** if your PowerShell module path is inside OneDrive — it will
tell you if it is.

### `Apply-TPBaseline.ps1` — ⚠ the only script that writes

Everything else in this repo is read-only without exception. This one changes
tenant configuration. Mandatory `-WhatIf` support, `-Confirm` on auth-policy and
admin-role changes.

Connect Graph with `Connect-TPServices` and Exchange Online with `Connect-ExchangeOnline`
yourself (add `-DelegatedOrganization <tenant>.onmicrosoft.com` for a GDAP client). The Exchange
sessions TenantPosture opens load only the read cmdlets the assessment uses, so they cannot run
`Set-TransportConfig`, `Set-RemoteDomain`, `Set-OrganizationConfig` or the preset-policy
`Enable-*` cmdlets. Before changing anything, the script checks that every command each selected
apply function calls exists, and stops with the missing names if one does not.

The Conditional Access policies it creates are named `TP-*` (`TP-Require-MFA-All-Users`,
`TP-Block-Legacy-Authentication`). A policy already in the tenant under that name, or under the
legacy `NRG-*` name an earlier release created, counts as already present: the run reports it
by name and creates no duplicate.

Before it changes anything it checks that Graph and Exchange are signed in to the tenant the
findings came from: the results file's `Metadata.TenantId`, or, when findings are passed with
`-Findings`, the tenant GUID given with `-ExpectedTenantId`. A real run with `-Findings` and no
`-ExpectedTenantId` is refused; `-WhatIf` only warns. Every open Exchange session is checked, so
close any session to another tenant first (`Disconnect-ExchangeOnline`); a session that does not
report its tenant ID, or sessions that cannot be read, stop the run. With `-RequireSignedCode`, every script it
loads, the `Apply/` scripts and the `Lib/` helpers alike, must carry a valid Authenticode
signature, or the run stops before loading it (the signature can only be checked on Windows, so
elsewhere `-RequireSignedCode` refuses).

---

## Where things live

```
Config/          the data you edit — controls, clients, branding, device rules
Collectors/      pull raw data from a tenant (or, for Device/, read result files)
Evaluators/      turn raw data into findings
Publishers/      turn findings into documents
Lib/             shared helpers — scoring, NIST rollups, escaping, file ACLs
Device/          the endpoint script. PS 5.1. Does not run on your machine.
Testing/         the Pester suites (*.Tests.ps1). Run: ./tools/Invoke-TPTestGate.ps1
docs/            this file, and the policy docs
```

**The config files are the ones you will actually edit:**

| File | What it holds |
|---|---|
| `clients.json` | Your client list — TenantId, DelegatedOrg, skip flags |
| `controls.json` | The 270 tenant controls and every framework citation |
| `device-controls.json` | The 39 endpoint checks (`DEV-*`) |
| `device-baseline.json` | The 29-item build standard |
| `nist-physical.json` | The 31 physical / media / device controls |
| `nist-800-53-catalog.json` | Official 800-53 Rev 5 titles |
| `nist-800-171-r2.json` | The 110 CMMC L2 requirements and their 800-171A objectives |
| `operational-impact.json` | What enabling each control does to the business |
| `ssp/<client>.psd1` | Your answers for the 69 requirements no scan reaches |
| `physical-review/<client>.psd1` | Your client's answers to the physical / off-tenant questionnaire (`New-TPPhysicalReviewQuestionnaire.ps1`, `Import-TPPhysicalReviewQuestionnaire.ps1`); shown as attested, not verified, never scored |
| `branding.psd1` | Company name, colors, rates |

---

## What this tool does not do

Worth knowing so you do not promise it:

- **Six of the twenty 800-53 families have no technical coverage** — Planning,
  Program Management, Risk Assessment, System and Services Acquisition, Supply
  Chain Risk Management, PII Processing. Those are documents and processes; no
  scanner reaches them.
- **Network equipment is not assessed, and is not planned.** Switches,
  firewalls and access points are outside what this tool reaches, and outside
  what we manage for most clients — the boundary is frequently theirs or
  another provider's. In the SSP the network requirements land in the 69 that
  carry no automated evidence, where they are answered as `Inherited` (naming
  who runs the equipment) or `Not applicable`, never guessed at.
- **Physical and environmental controls are never scored** — locked rooms, badge
  logs, certificates of destruction. They appear in the device guide as
  attestation items and are deliberately never claimed as compliant.
- **Nothing here is a CIS benchmark scanner.** The 39 endpoint checks are a
  NIST-mapped subset, not the several hundred recommendations in a CIS Benchmark.
