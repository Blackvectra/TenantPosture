# AI readiness review

`New-TPAiReadinessReview.ps1` writes a review a client can keep: how its
Microsoft 365 configuration stood in relation to Microsoft Copilot and other AI
use of its data on the date of a saved assessment. It reads one
`-results.json`, writes one HTML page (and a PDF with `-Pdf`), and connects to
nothing: no sign-in, no Graph, no Exchange, no network. Nothing is collected or
re-evaluated to write it, and the results file is not modified. The review was
called the AI use review before; `New-TPAiUseReview.ps1` forwards to the new
script for one release.

```powershell
.\New-TPAiReadinessReview.ps1 -ResultsPath .\output\contoso.com\20261110-090000\internal\contoso-20261110-090000-results.json -ClientName 'Contoso Ltd' -Pdf
.\New-TPAiReadinessReview.ps1 -ResultsPath .\output\clinic.com\20261110-090000\internal\clinic-20261110-090000-results.json -ClientName 'Contoso Family Health' -HIPAA -Profile example
```

| Parameter | Meaning |
|---|---|
| `-ResultsPath` | The saved results file. Accepted: a full run, a full run with `-Skip` flags, and a partial (`-ControlId`) run that selected every review control and read every review key (the file's raw data holds each one, not only its selection). Refused with exit 4, and nothing is written: a quick (`-Quick`) run, any other partial run (the console names the controls and reads it missed), an incident-response output, and an oversized or non-results file. |
| `-ClientName` | The organization name printed on the page. A label only: nothing is copied from the file to name the client. |
| `-PreparedBy` | Who prepared it; defaults to the loaded profile's company name. |
| `-Profile` | Branding profile (`Config/profiles/<name>.psd1`). |
| `-OutputPath` | Folder for the output; defaults to the run's client folder, or the results file's folder for an older run. The folder is proved able to hold an owner-only file first. |
| `-HIPAA` | Uses the ePHI wording for the sensitive-information review area. **Wording only**: it does not assess, verify or determine HIPAA compliance, and the page says so. |
| `-AiReadinessRules` | A readiness rules file (see [Readiness rules](#readiness-rules)). Without it, `Config/ai-readiness/<client slug>.psd1` is used when it exists; with neither, the default conditions apply. A named file that does not exist is refused (exit 4). |
| `-ValidateOnly` | Checks the rules file and writes nothing: exit 0 with the file name, its SHA-256 prefix and the blocks it declares, or exit 4 listing every error. |
| `-Pdf` | Also prints the HTML to PDF with the Edge, Chrome or Chromium already installed. Optional: when no browser can print, the HTML is still written and the console says `HTML generated; PDF unavailable`. |

`-User` is no longer taken. The review names an account only in Appendix A
(users by status), by user principal name and display name. The deprecated
`New-TPAiUseReview.ps1` refuses `-User` with exit 4, names Appendix A, and
writes nothing.

Output: `<client>-ai-readiness-review-<yyyyMMdd-HHmmss>.html` (and `.pdf`),
written with the same owner-only permissions as every other output. The
console lists each section as assessed or not assessed. Exit 0 on success (a
PDF that could not be printed is reported, not an error), 4 when refused or on
a fatal error.

## The thirteen sections

The page always has these sections, in this order. A section the review cannot
fill is marked **Not assessed** with one of three phrases, each with what would
fill it:

| Phrase | When |
|---|---|
| Not licensed: ... It needs ... | Only when the licensing was read and the license is absent. An unread license list is never "not licensed". |
| Not read in this run: ... | The data was not read in this run: with the `-Skip` flag that skipped it ("A run without `-SkipX` reads it."), or with what stopped that control's read: the permission a failed collector needs, the role a failed section needs (a Purview cmdlet the signed-in account is not given), or `-IncludeSharePointShell` with the SharePoint Administrator role when the SharePoint shell did not connect. When the results file does not say which read stopped it (a full run where only sections the control does not read failed), it says so and points to the control's finding in the assessment report rather than naming a fix. |
| Not checked by this tool: ... What you can do instead: ... | The tool does not read this; the client can check it another way. |

Every section ends with one evidence line in four parts: **Based on** (the
reads and their collection times), **Complete** (whether each read finished:
collected, partly read, truncated, failed, not collected for a read that did
not run, or "completeness not recorded" when the results file does not say),
**Not read** and **Declared** (anything a person declared rather than the tool
read, with who and when). Appendix B is generated from these lines.

1. **Summary.** What the review is and, before any number, what it is not:
   not an AI risk assessment, not a determination of compliance with any law,
   regulation or standard, not a statement that AI use is safe, approved or
   governed, not a measure of whether anyone uses an AI tool, and not a score.
   Its scope, its three dates, how many of the thirteen parts were not
   assessed, and the readiness conditions in force: the defaults, or the
   conditions a rules file declared, named with the file and its SHA-256
   prefix (and, when MFA enforcement is dropped, the client's stated reason).
2. **Fix before any rollout.** The controls in `Config/tp-standards.json`
   (`CopilotReadinessBlockers`), each with the state the assessment recorded
   and why it is listed, beside what the assessment does not read and that
   bears directly on a deployment: internal oversharing of sites and files
   (the assessment reads tenant sharing settings, not who can open what),
   Restricted Content Discovery, Purview's posture tool for AI, the Copilot
   web search setting, and retention for Copilot interactions. The title reads
   "Fix before any rollout (proposed)" until `ApprovedBy` and `ApprovedDate`
   are recorded, and the evidence line's Declared part names the approval once
   it is. A list passed to `Get-TPAiReadinessReview -BlockerControlIds` (tests)
   is that run's list, recorded as `Supplied` and titled proposed: it has no
   approval record, so the page never calls it approved. The page prints no verdict word, before or after approval: the list
   is evidence, not a safety determination. The basis is Microsoft's guidance
   to verify each protection before assigning Copilot licenses; which
   controls are listed is the practice's standard, and the owner edits the
   list in `tp-standards.json`. With an empty list the section is not
   assessed.
3. **Who meets the client's conditions.** Each enabled member account is
   judged against the conditions in force and given one status: Has Copilot,
   Meets, Does not meet or Not assessed (`Get-TPAiReadinessUserStatus`), and
   the section gives the counts, per rollout group where the readiness rules
   declare them. An eligible license is read from
   `Config/copilot-eligible-licenses.json` (Microsoft's list of the licenses
   that qualify for Microsoft 365 Copilot, matched by SKU id, with the date it
   was read); a license on neither of its lists makes the account Not
   assessed, never Does not meet. MFA enforced is read from the per-account
   MFA coverage read (`AAD-MfaCoverage`, below); when that read is absent
   from the results file, or did not reach an account, the account is Not
   assessed, never Meets. A compliant device and app activity are not judged
   in this version, so an account they apply to is Not assessed with the
   reason `NotJudgedInThisVersion`, never Meets.

   **How MFA enforced is read.** `Invoke-TPCollectAADMfaCoverage` decides,
   per enabled member account, whether MFA is required at every sign-in to
   Microsoft 365, in this order: an enabled Conditional Access policy that
   requires MFA for all cloud apps or Office 365 with no narrowing reaches
   the account (through All users, the account, a group it belongs to, read
   transitively, or a role it holds at the tenant scope); otherwise Security
   Defaults, which counts only for the roles it always asks MFA of; otherwise
   per-user MFA (enabled or enforced). Report-only and browser-only policies
   do not count. A capped or hidden group, an authentication strength whose
   requirement was not read, a refused or failed per-user read and the read
   limit each leave the account Not assessed with its reason, never Does not
   meet. A role the account is only eligible for through PIM is named, not
   counted. Neither group member ids nor the per-user state are kept: the
   results file holds each account's status, reason, basis and the policies
   that reached it.
   Declared exclusions and disabled accounts leave the count and are listed
   apart; guests are counted and not judged; rollout groups declared by
   department are matched on each account's `department`. This section names
   no account.
4. **Copilot licensing.** From the saved assessment:
   - Entitlement: whether the recorded subscriptions carry Microsoft Copilot
     (the paid add-on) and Copilot Studio, judged through the same license
     profile the live run uses; "not read" when the file holds no
     subscription list.
   - Microsoft Copilot seats: the state `Get-TPCopilotLicensingState` gives,
     and every count the collector recorded (seats purchased, seat
     assignments the subscriptions report, distinct accounts holding a seat,
     enabled member accounts holding a seat, enabled member accounts). Each
     count is rendered with its status:

     | Status | Meaning |
     |---|---|
     | Complete | The whole population was read; the number is the total. |
     | Lower bound ("at least N") | The read did not finish; N were found. Not a total. |
     | Not established | The read did not finish and found none. **Not zero.** |
     | Not read | The collector did not record this value. |

     The older compatibility count fields are never read, so an older results
     file reads as unknown completeness rather than as a number.
   - PPL-3.3, the share of enabled members holding a seat, as an
     **observation**: never counted as a safeguard, whatever its finding says.
   - Fixed statements: configuration and licensing are not usage; a
     recognized subscription with no seat assigned, or no paid add-on at all,
     does not establish that AI is unavailable or unused (Microsoft Copilot
     Chat is available to eligible accounts without a license).
5. **Data exposure.** Not checked by this tool in this version; with
   `-SkipSharePoint`, not read in this run.
6. **Third-party AI apps.** Not checked by this tool in this version.
7. **Agents built in the tenant.** The Copilot Studio inventory: how many
   environments were listed, how many have Dataverse, how many were read in
   full, in part or not at all (the per-run environment cap applies), and the
   agent counts as complete or lower bounds. A failed environment list is "the
   agent inventory is unknown", never zero agents; a results file without the
   collector says no inventory is recorded.
8. **Adoption.** Not checked by this tool in this version.
9. **Tenant controls that bear on AI.** The controls of the review
   definition, recorded gap first, then partly in place, in place and not
   assessed (then by severity and control id), each labeled by its
   relationship to AI use:

   | Relationship | Meaning |
   |---|---|
   | AI-specific | A Copilot or Copilot Studio setting. |
   | Direct access | Decides what an account, and so Copilot acting as that account, can read. |
   | Supporting governance | Supports that governance (guest lifecycle, external access review, DLP policies). |
   | General | A general application or consent control that also bounds AI integrations. |

   A shortfall says what changing the setting does to users (from
   `Config/operational-impact.json`; a control with no entry says
   "Operational impact not documented", never "no impact"). A Satisfied
   finding whose collector did not complete is not assessed: the two records
   disagree, so nothing is claimed either way. A control with no verdict
   carries one of the three phrases above. Above the table, Microsoft Secure
   Score as Microsoft reported it ("as reported by Microsoft: N of M", with
   its date); points by category are shown only when the results file records
   that every control score was kept and the Secure Score read completed.
10. **Organizational decisions.** Five areas only the organization can decide
    and record: approved tools, sensitive information (ePHI wording with
    `-HIPAA`), human review of AI output, guidance and accountability, vendor
    terms. Each reads "Not recorded", with the type of evidence that would
    answer it and suggested roles (suggestions: nobody is appointed by the
    review), unless a rules file declares it: then it shows the declared
    status, owner and summary, and "Declared by X on D; not verified by this
    review". The section notes "Not recorded" as a whole only when nothing was
    declared.
11. **Next steps.** A pointer to section 2 first, then steps grouped by what
    each needs: improvements with current capabilities, decisions or
    documentation requiring the client, additional collection or review,
    licensing or separately scoped projects. Each names its evidence basis, a
    suggested role, the dependency, the operational impact, an effort class
    (never an hour figure) and how it is verified.
12. **Appendix A: users by status.** The only place the review names an
    account, by user principal name and display name: the judged accounts
    grouped by status, each with its rollout group and the state of each
    condition, then the accounts the client excluded (with the declared
    reason) and the disabled accounts, which are not counted.
13. **Appendix B: what this review did not read.** One row per section with
    what it did not assess, what it does not read, and every read that did not
    complete, generated from the evidence lines, and the readiness rules file
    used (or "No readiness rules file was used"), with each block, who declared
    it, when, and whether its review date has passed.

**Sources and dates.** The vendor statements with their Microsoft Learn sources
and the date they were read (the date they were checked, not a publication or
product-change date), the assessment date and tool version, and the catalog
version applied. The three dates are kept apart on the page.

## What it reads, and what it never carries

The review definition lists the raw-data keys it may read (`RawDataKeys`); a
read outside them throws. The file is read three ways, each bounded by
`Get-TPRunRecordMaxBytes`:

- `Read-TPRunRecord` for the metadata and the trimmed findings (control id,
  state, severity, title; no Detail).
- `Get-TPAiUseReviewScope` for the kind of run and the scope classification
  exactly as `-FromResults` would compute it (`Select-TPReplayedFinding`, then
  `Get-TPAssessmentScope` over the saved findings, coverage and the raw data
  of the listed keys). It returns bucket names per control id and nothing
  else.
- `Read-TPAiUseFacts` for the allowlisted aggregates: the Copilot collector's
  section statuses and measurements, SKU part numbers and service plan names
  (a SKU id is reduced to present or absent), the Secure Score totals and
  per-category points, per-environment Copilot Studio statuses and counts,
  and each listed key's coverage status, success flag, collection time and
  section statuses (section names and their closed-set states only), and
  whether the SharePoint shell's settings were read (from the settings block
  and the run's SharePoint connection flag; nothing else under `Connections`
  is read).

The model and the page therefore carry no finding detail, no object id, no
agent or environment name, no error text, no operator and no tenant
identifier, and outside Appendix A no account name or UPN. Every displayed
value is escaped; the page loads nothing and runs nothing (`default-src
'none'`); every link is an https Microsoft URL. `TP.AiReadinessReview.Tests.ps1`
plants sentinels for each of these in a synthetic results file and asserts
none reaches the facts, the model or the page; its slice-1 blocks run against
the shared contoso.com fixture builder `Testing/TP.AiReadinessFixtures.ps1`.

## The review definition

`Config/ai-readiness-review.json` (`version`, `vendorFactsRetrieved`) holds:

- `Controls`: the 48 controls the review reads, every placed control plus the
  observation;
- `RawDataKeys`: the raw-data keys it may read, each one a key a collector
  sets, covering every collector those controls depend on;
- `placements`: each placed control with a relationship, a scope sentence, an
  explanation and, where one exists, a Microsoft reference with its retrieval
  date;
- `observations` (PPL-3.3), the five `organizational` areas, the vendor facts
  with their sources, and the `readiness` items that are not checked.

It is validated when loaded: a control listed twice, an id not in
`controls.json`, an id that is not a control id, a `Controls` list that differs
from the placements plus the observations, a raw-data key no collector sets, a
dependency left out of `RawDataKeys`, an unknown relationship, a reference that
is not an https Microsoft URL or has no retrieval date, or a suggested role
outside the fixed set (Business owner, Security/IT administrator, Data owner,
Privacy/legal adviser) is an error, and nothing is written. The definition is
separate from `controls.json`: the controls not in it are not reviewed here,
and the page states how many of the assessment's controls it reviews.

## Readiness rules

A readiness rules file records what the client declared: the conditions an
account must meet (`Conditions`: an eligible license, MFA enforced unless the
client drops it with a reason, a compliant device, app activity), accounts to
exclude, rollout groups, third-party AI tools and the organizational decisions
of section 10. It is a PowerShell data file read with
`Import-PowerShellDataFile` (no code runs), at most 1 MB.
`Config/ai-readiness/example.psd1` shows every block; the folder's other
files are git-ignored because they can name accounts. Every block carries
`DeclaredBy` and `DeclaredOn`, and may carry `ReviewDate`; a block past its
review date is shown as "review overdue". The file is checked whole: an
unknown key, a missing or malformed field, a wildcard account or a duplicate
priority is an error naming the file and the key, and a file with any error
is refused (exit 4) and never partly applied. A declaration is labeled
declared and is never counted as verified by the tool.

## Limits

- It describes the configuration the assessment read on one date. Settings
  change; a later assessment is the way to confirm anything.
- It covers the Microsoft 365 settings the assessment reads. AI tools outside
  Microsoft 365, Copilot usage and prompt activity, Copilot connectors and the
  Copilot Chat administrative settings are not covered, and the page says so.
- The organizational areas are review items. The review records no answers
  and keeps no questionnaire.
- The PDF is printed by the headless browser on the workstation (Edge on
  Windows is the intended printer); printing has been exercised by the tests
  with Playwright's headless shell only.
- Section 2 cannot see internal oversharing, Microsoft's first concern for a
  Copilot deployment. Closing that needs new collection.
