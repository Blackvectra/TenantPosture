# Known issues

Things that are known, not hidden, and not blocking. Each says what happens, why, and what to do
meanwhile. A fix is its own change, not part of the pull request that recorded it.

## Web GUI (`Start-TPViewer.ps1`, formerly `-Web`)

The server shell, the run list, the report viewer and the tenant box were exercised on a real
workstation (see CHANGELOG).

- **A scan started from the page cannot sign in to Microsoft Graph on Windows.** The page runs the
  assessment in a hidden child process. Graph's sign-in uses the Windows broker (WAM), which needs a
  window to attach to, so it fails with "A window handle must be configured"; Exchange, Purview and
  Teams (which pass `-DisableWAM`) sign in, so the scan continues without Entra ID data and says
  Graph is not connected. An attempted fix (`Set-MgGraphOption -DisableLoginByWAM`) was removed: the
  Graph PowerShell SDK honors that option only for a custom client id (the tool uses the default
  one), and the cmdlet writes a settings file to the operator's profile on every call. **Workaround:
  run the assessment from a PowerShell window (`Invoke-TPAssessment.ps1`), which is the supported
  path.** A proper fix needs evidence of how the installed SDK behaves first (for example a visible
  console for the child, or a custom client id) and is a separate change.

- **Runs from the command line are not listed.** The GUI lists runs saved under
  `output\<domain>\`, which is where a scan started from the GUI writes. A command-line run writes
  flat files into `output\`, so it does not appear in the GUI's run list. Open the report from the
  output folder instead.
- **The report site is not linked.** The GUI opens the single-page `*-assessment.html` report only.
  The multi-page report site (`<base>-report\`) is in the output folder; the GUI does not link to it.
- **Calling `Start-TPWebServer` directly needs `-ScriptDir`.** Its default points at `Lib`, where
  the `Web` folder does not exist. `Start-TPViewer.ps1` passes the right folder, so normal
  use is not affected.
- **Pode is a separate install.** `Install-Module Pode` fails on a machine whose PowerShellGet or
  NuGet layer is broken; `Install-PSResource -Repository PSGallery` or `Save-PSResource` works without NuGet.
- **The tests that start a real server run only where Pode is installed.** CI skips them. Run
  `Testing/TP.WebServer.Tests.ps1` locally with Pode installed.

## Distribution-list scan (`Invoke-TPDistributionListAssessment.ps1`)

Tested against a stubbed Exchange boundary fed raw cmdlet shapes; **not yet run against a live
tenant**. Until it is, treat these as open:

- **Microsoft 365 Groups and Teams-connected lists are not read** (`Get-UnifiedGroup` is not called).
  Out of scope by the owner's decision: classic distribution lists only for now, because lists with
  external users are the target. The worksheet says so; this is a scope boundary, not a defect.
- **"Lists with an external member" is a floor.** It counts lists whose members were read and that hold
  at least one external member; a list whose member read failed is in "members not read" and is not
  counted, and a truncated list can only have more. It is an observation, not a verdict: external
  members stay by the owner's decision, so there is no standard that judges them.
- **Nested groups are listed, not expanded.** A list whose nested group holds an external member is
  not reported as having one, and the allowed-senders proposal lists the nested group itself (Microsoft
  allows a group as an allowed sender, which admits its members), not its members.
- **Dynamic-list members can differ from who receives mail sent now.** The collector uses
  `Get-DynamicDistributionGroupMember`, which Microsoft documents as the calculated membership list
  stored on the group and refreshed about every 24 hours. If that cmdlet is unavailable it falls back
  to `Get-Recipient -RecipientPreviewFilter`, which Microsoft says is the older procedure and returns
  the recipients matching the filter at that moment, not the stored list; the worksheet labels which
  one it used. Neither has been run against a live tenant.
- **Outlook Safe Senders (per mailbox) are not read.** That bypass is unmeasured, not absent; reading
  it is one query per mailbox.
- **Microsoft's own pages disagree** on whether mail from an IP Allow List address can still fail DMARC
  (the anti-spam troubleshooting page says it cannot be overridden; the allowlist page says it skips
  SPF, DKIM and DMARC). The scan treats the IP Allow List as a spam-filtering bypass either way and
  prints both statements.
- **A transport rule is tied to a list only through `SentTo`.** A rule scoped by `SentToMemberOf` or a
  recipient domain is reported tenant-wide and is not matched to individual lists.
- **The two NRG standards ship empty**, so the member-cap and join-setting checks read "Not assessed"
  until the owner approves values in `Config/tp-standards.json`.
- **A list whose `IsDirSynced` was not returned is treated as not synchronized.** Exchange omits a
  property it does not return, and the scan does not guess: it prints that list's commands. A list
  that is synchronized from on-premises Active Directory gets none, because Microsoft documents that
  such a group must be managed on-premises and Exchange Online refuses the change.
- **SCL -1 rules are judged only by what the scan can verify.** A condition on the
  `Authentication-Results` header or on a source IP range verifies the sender; any other header does
  not, and a rule whose conditions the scan cannot classify reads "Not assessed" rather than
  "none weak". `HeaderMatches` is judged by the header name the rule stores; a rule that omits it is
  not treated as verifying.
- **The allowed-senders command is a proposal, not a verified fix.** It is built from each member's
  primary SMTP address, which Microsoft documents as an identifier, but it has not been run against a
  tenant: run it with `-WhatIf` first and on one list before many. It is a snapshot (a later member is
  not on it), it rejects every sender not on it (an owner, shared mailbox or application that mails the
  list and is not a member must be added), and it matches the sender's address, so it does not
  authenticate an outside sender. The cmdlet reference documents no limit on how many senders one list
  may hold; the scan reads at most `-MaxMembersPerList` (500) members and withholds a command longer
  than a spreadsheet cell holds. The proposal assumes each external member is a mail contact or mail
  user (Microsoft's requirement for an outside sender to be accepted), which a member of a distribution
  list always is. An existing allow list is never replaced, and the scan does not compare it with the
  members because Exchange returns allowed senders as directory names, not addresses.
- **The printed commands are records, and none has been run against a tenant.** Each follows Microsoft's
  documented syntax: `-WhatIf` and `-Confirm` are documented on every cmdlet used, `@{Add=...}` and
  `@{Remove=...}` on the connection filter and anti-spam policies, and the overwrite form on
  `AcceptMessagesOnlyFromSendersOrMembers`. A passing unit test shows the scan builds what it intends and that each
  Compare returns the right True or False for a given object; it does not show that Exchange accepts a command or that
  a rollback restores the real configuration. **The one controlled test that would** is
  [`DL-REMEDIATION-VALIDATION-RUNBOOK.md`](DL-REMEDIATION-VALIDATION-RUNBOOK.md): a disposable cloud-only list,
  preview, apply, verify, rollback and restoration, with the tenant-wide records out of the first run. It has not been run.
  What Microsoft does **not** document, and the scan therefore cannot claim: **clearing `AcceptMessagesOnlyFromSendersOrMembers`
  or `ModeratedBy` with `$null`** (so a captured empty list is a labeled **manual action** with no rollback command, and the
  undo is given in words); **whether `Disable-TransportRule` leaves a rule's `Mode` alone** (its page is silent; the check
  shows the mode); and **removing several entries of different IP types in one `@{Remove=...}`** (Microsoft's example
  removes one value). Exchange returns allowed senders, owners and moderators as names or GUIDs unless asked for display
  names, so the Compare for those is a **count**, which establishes how many entries there are, not which. An ownerless list's
  owner is a manual action too, because Microsoft states every distribution list must have at least one owner.
  `Disable-TransportRule` has a built-in confirmation pause and the `Set-*` cmdlets have none, which is why a tenant-wide
  apply carries `-Confirm`. A preset (Standard or Strict) anti-spam policy gets no command, because Microsoft says not to
  modify the policies behind a preset. A mail-enabled security group may need `-BypassSecurityGroupManagerCheck` to change
  its owner; the worksheet does not add it. A documented rollback for an allowed-senders change exists through
  `AcceptMessagesOnlyFrom` and `AcceptMessagesOnlyFromDLMembers` with `@{Remove=...}`; it is not used yet because the
  apply would have to split individual senders from groups, so it is a candidate to promote once the controlled test has run.
  Run a record's preview first and on one object before many.
- **A list with external members is held for a business-purpose review, not because the setting is unsuitable.** An external
  member receives the list's mail; who legitimately sends to the list is a business question the scan cannot answer.
  Requiring authenticated senders rejects every unauthenticated, external sender, whether or not they are members, so the
  change is withheld until someone who knows the purpose has decided. The allowed-senders proposal is the alternative that
  keeps named outside senders.
- **The scan account's Exchange permissions are documented, not validated.** Microsoft publishes no per-cmdlet role
  table. [`EXCHANGE-RBAC-DISTRIBUTION-LISTS.md`](EXCHANGE-RBAC-DISTRIBUTION-LISTS.md) lists the cmdlets the scan calls
  (pinned against the collector by a test), the read-only grants Microsoft documents (View-Only Organization
  Management, Global Reader), and the `Get-ManagementRole -Cmdlet` check to run in a tenant before relying on a custom
  role group. Until that check is recorded, a custom role group for the scan is unverified.
- **No ScubaGear or CIS item is cited**, because none written for distribution lists was found. If one
  is published, add it to the catalog with a test that checks it against the authoritative baseline.

## Not yet run against a live tenant

Covered by tests against stubbed or mock data only: the batch runners, the triage deep-dive of other
users' mailboxes, the distribution-list scan, the email assessment on an account that has a mailbox, endpoint compliance
collection (`Device/` and `-DeviceResults`), delta and monthly reports from two real runs, the SSP
answers file and questionnaire import, `Apply-TPBaseline.ps1`, the tenant app registration and
consent scripts, and the Settings Catalog parsers. The Conditional Access conditions read since 2027-01-02 (insider risk levels, the deprecated device states, a service principal or agent identity attribute filter), the reads added for TMS-2.6 (team guest membership), INT-4.2 (Windows Hello for Business policy settings), AAD-5.1 (the registration report's SSPR flags), AAD-6.2 (permission grant policy conditions), AAD-10.1, AAD-13.1, AAD-8.1 (the PIM alerts), AAD-10.3 (the Defender XDR custom detection rules) the Defender for Endpoint device read (INT-2.1 context, app-only and managed identity), the Endpoint detection and response package type read (INT-2.1) and the Azure Resource Manager read of Microsoft Sentinel and Azure Monitor (AAD-10.3 and PVW-3.1) are in the same state; what to confirm on the first live run is listed in `docs/TP-LIVE-VALIDATION.md`. Issue #98 (the authentication strength read that returned a 400 on 2026-09-24) was confirmed fixed on the 2026-10-15 live run: six authentication strengths were read, the section reported Collected, no exception was recorded, and AAD-1.3 judged their allowed methods.

## Collection limits seen on a real tenant

- **PVW-2.6 (auto-labeling):** `Get-AutoSensitivityLabelPolicy` is absent in the Security &
  Compliance session when the signed-in account lacks the Purview role or license that grants it. The
  control reads "not assessed" and the Exceptions list names the likely cause.
- **Mailbox reads on an account with no mailbox:** the incident-response email assessment reports
  NOT CLEARED and says the account may have no Exchange Online mailbox. Run it on an account that has
  one.

## Seen on the 2026-10-15 live run

The first full run after the October merges, on a Business Premium tenant with Purview and Teams
connected (81 mailboxes, 664 inbox rules).

- **An output folder on an exFAT or FAT32 drive ended the run at the results write, after six minutes
  of collection, with nothing written.** Fixed (#166): every entry point proves the output folder
  before its first sign-in and refuses it with the volume and the `-OutputPath` / `-OutputRoot` remedy.
- **EXO-7.2 stayed "not assessed" for two rules forwarding to deleted or unmigrated identities.** The
  REST-backed cmdlets of ExchangeOnlineManagement 3.x render Exchange's not-found answer as
  `||Message` with the exception type blank. Fixed (#167): the resolver recognizes Exchange's own
  not-found sentence, so those rules file as Orphaned and the control is a Medium Gap naming them.
- **The report site was unreadable in a dark-mode browser** (brand navy and default blue links on a
  dark background) with no way to the light rendering. Fixed (#168): the site renders light like the
  other deliverables.
- **`Get-ExternalInOutlook` returned Microsoft's "server side error" once**, so the external-sender
  tagging read failed for that run and its control is not assessed; the next run reads it again.
- **DEF-3.4, EXO-3.3 and EXO-1.5 are not assessed on a run without a client record:** the monitoring
  address and the approved priority users come from `clients.json`, `-MonitoringAddress` or the
  profile; without them the verified half is reported and the rest is "standard not approved".
- **PVW-2.6** read "not assessed" because the signed-in account lacks the Purview role that exposes
  `Get-AutoSensitivityLabelPolicy`; the finding now names that (#159).
- **`WARNING: Force Validate not set`** during the Purview collection is `Get-DlpCompliancePolicy`'s
  own notice when its undocumented `-ForceValidate` parameter is omitted; the policies still return.

## Found in the review of PR #106 and not fixed there (follow-ups)

Confirmed by the 2026-10-04 review; none of them produces a clean conclusion from a failed read.

- **Three classifiers decide "not scored".** `Get-TPAssessmentScope`, the report site and
  `Get-TPControlStatus` each classify unscored controls; the report site now takes the scope's
  bucket, but the control-status helper still has its own chain.
- **Incident-response "empty is clean" checks are written per evaluator.** The false-clean paths
  found are fixed and pinned; one shared helper would close the class.
- **AAD-2.1 does not judge who is excluded.** Its tracks need a policy nothing limits, but the users
  and groups that policy excludes are named by AAD-1.1, AAD-1.2 and AAD-1.3 only, so AAD-2.1 can
  credit a track whose own control is Partial. The Conditional Access view leaves exclusions to those
  controls too.
- **ScubaGear "Warning" is not counted as a difference.** A failed SHOULD rule is reported as
  Warning, and the report site counts only Pass and Fail as a direction difference.
- **A mistyped `-ScubaResultsPath` is ignored silently** when the file does not exist.
- **AAD-6.2's baseline reason** quotes the related AAD-6.3 sentence instead of its own shortfall.
- **The console's Gap line** is built separately from `Format-TPGapSummary` and words it
  differently.
- **Sign-in triage scoring:** SIGNIN-1.6 reasons include the city, so two cities in the same
  neighboring state score twice; ARIN answers carry no top-level country, so the IP country stays
  empty for North American addresses.
- **Two lists of DLP policy modes** (`Get-TPDlpRuleStates` and DEF-4.1) must change together if
  Microsoft adds a mode.
- **`-FromResults` on a results file without a `Connections` key** throws (files the tool writes
  always carry it).
- **Structure:** `Invoke-TPAssessment.ps1` is about 1,730 lines; the report-site builder is one
  long function; one Intune read hand-rolls paging instead of `Get-TPGraphAllPages`;
  `Config/branding.psd1` is read twice in a row. PSScriptAnalyzer reports
  `PSUseDeclaredVarsMoreThanAssignments` for `$monitoringSet` in `Invoke-TPAssessment.ps1`
  (present before the review; CI does not fail on it).

## Not yet confirmed on a live run

These fixes passed their tests but have not been seen working against a real tenant or workstation.

- **The PowerShell 7.6 floor on the cloud runbook.** `Cloud/Invoke-TPCloudRunbook.ps1` now needs an Azure Automation PowerShell 7.6 runtime environment (generally available since July 2026) with ExchangeOnlineManagement 3.10.0 or later. The runbook has not been run on that runtime; check that the module package imports and the summary prints. A runtime environment created for 7.4 must be recreated for 7.6.

- **Sign-in triage.** The recent sign-ins read now retries without its property list if Graph rejects
  it (BadRequest). Confirm the section completes and SIGNIN-1.4 names only active risky users.
- **Email assessment findings.** EMAIL-3.1 (display-name-only leads rank below strong leads) and
  EMAIL-4.1 (an app that was never looked up is "not identified", High until identified) changed
  after the first live run on a real mailbox. Re-run on the same mailbox to confirm.
- **Pode 2.10.0.** It is the minimum supported version. It warns that it has not been tested on
  PowerShell 7.6.6; the server started and listened. Try a newer Pode 2.x first if the GUI misbehaves
  (the viewer does not load Pode 3).
- **`-Environment` outside commercial.** The GCC High and DoD sign-ins (Graph, Exchange Online,
  Purview, Teams, the SharePoint shell) and their Graph hosts use the values Microsoft Learn
  documents, and were tested against stand-in modules only. So were the US Government hosts of
  Power Platform (with Copilot Studio) and Defender for Endpoint in GCC, GCC High and DoD, Azure
  Government in GCC High and DoD, onboarding (`Register-TPTenant.ps1`) and the distribution-list
  scan in GCC High and DoD. The only service still "Not available in this Microsoft cloud" is
  Teams for an app-only run in GCC High and DoD. Confirm on the first run against each cloud that
  every sign-in completes and every request reaches that cloud's host
  (`docs/TP-LIVE-VALIDATION.md`).
- **A wrong cloud between GCC and commercial, or between DoD and GCC High, is not caught.**
  Before signing in, a `-TenantDomain` run compares the tenant's `tenant_region_scope` with
  `-Environment`, which catches an Azure Government tenant (GCC High or DoD) run as commercial or
  GCC and the reverse. Microsoft documents no signal that separates GCC from commercial or DoD
  from GCC High, so `-Environment gcc` on a commercial tenant (or `dod` on a GCC High tenant) is
  not refused; the record written at onboarding (`clients.json` `Environment`) is what keeps a
  client's later runs in its cloud. A run with explicit `-AppId`, `-TenantId` and
  `-CertificateThumbprint` is checked by its tenant ID the same way, with the same limit.

## Known, not yet examined

- **EMAIL-2.1 recipients to warn.** The outbound summary reported 7 recipients to warn on 13 sent
  messages (3 external and 4 internal recipients were counted). The count and the wording have not
  been checked against the messages.
- **An EDR alert during a run.** Cortex XDR alerted on the operator's endpoint while the tool ran
  (script detections and a Tor-browser download block). Nothing shows the tool caused any of them;
  the process behind the download event has not been identified. The Tor Project host name was
  removed from every shipped file as a precaution, and a test fails if a live reference returns.
- **INT-1.1 non-compliance actions.** Resolved: each assigned policy's `scheduledActionsForRule` is read
  (#153); the 2026-10-15 live run reported a Partial naming the one policy that only notifies.
- **Markdown escaping in the other report publishers.** Resolved: every Markdown publisher now calls
  `ConvertTo-TPMarkdownSafe` (`Lib/ConvertTo-TPMarkdownSafe.ps1`), which escapes the HTML, link, image,
  code-span, emphasis, heading and blockquote characters as well as pipes and line breaks.

## Environment problems on an operator's workstation

Not defects in this tool, but they stop it or its companions from running.

- **PowerShell 7 package layer.** `Install-Module` and `Install-PackageProvider` can fail with
  "Collection was modified" or "NuGet provider is required". Use `Install-PSResource` or
  `Save-PSResource`, which do not need NuGet.
- **ScubaGear rule step on Windows.** ScubaGear 2.0.0 passed its rule files to OPA without a drive
  letter when run from a non-system drive, so every product failed to evaluate. Running it from
  `C:` in Windows PowerShell 5.1 worked. ScubaGear's own sign-in also failed in PowerShell 7 (an
  embedded-browser error from the borrowed MSAL) and worked in 5.1.
- **OneDrive-redirected module folders.** A module file can become an online-only placeholder and
  fail to load. Keep modules out of OneDrive (see `Install-TPPrerequisites.ps1`).
- **Run in a new window.** A PowerShell window that already loaded another version of the Microsoft
  sign-in library (MSAL) cannot load a different one; open a new window.

## Installer (`Install-TPPrerequisites.ps1`)

Found on a real workstation on 2026-10-04; each fix is its own change.

- **Fixed (Blackvectra/TenantPosture#323): it accepted Microsoft.Graph.Authentication 2.0 or later.** The module manifest
  required 2.20.0 to 2.99.99 then (2.38.0 now), so a machine holding only an older 2.x (2.9.1 was seen) passed the
  installer and the module then failed to load. The installer, the entry point's preflight and
  `Get-TPModuleHealth` now read the range from the manifest (`Get-TPRequiredModuleRange`), and the
  two batch runners' `#Requires` lines name the same floor. `TP.InstallerReadiness.Tests.ps1` runs the
  installer with the module commands mocked and holds it to installing the range on 2.9.1. Not yet
  seen on a Windows workstation.
- **Fixed (Blackvectra/TenantPosture#323): the Microsoft Store `python` alias counted as Python.** On Windows,
  `python.exe` under `WindowsApps` can be a stub that opens the Store. The installer reported
  "Python found" and the openpyxl step failed. The installer now takes the first interpreter
  that reports a Python 3 version (`Find-TPPython`), tries every match on PATH for each name, and
  runs it by full path; a candidate that reports no version is named and passed over. Tested with
  the command lookup and the version probe mocked; what the stub prints on a real workstation was
  not observed here, and the rule does not depend on it. Still open: the XLSX publishers look for
  `python3` then `python` by name and keep the first that imports openpyxl, so an interpreter
  reachable only as `py` is not used at run time. That needs a Windows workstation to confirm.
- **Fixed (Blackvectra/TenantPosture#323): the duplicate MSAL check needed a module function it had not loaded.** The
  installer dot-sourced `Lib/Repair-TPModuleHealth.ps1`, which calls `Get-TPObjectField`, without
  loading it, so the check reported "Duplicate check skipped" before `Import-Module`. Every helper
  the installer dot-sources now loads from one list (`$helperPaths`), which includes
  `Lib/Get-TPObjectField.ps1`. A fresh PowerShell given only that list plans the removal under
  StrictMode in the test.
- **Open: the Microsoft Store build of PowerShell.** The Exchange Online module failed to import from
  it. The installer and the entry point detect it (`$PSHOME` under `WindowsApps`) and warn. Whether
  anything short of the MSI build makes the import work needs a real Windows workstation, so
  nothing more is changed. Launch "PowerShell 7 (x64)" (the MSI build) instead.

## HIPAA citation judgments not yet decided

Kept unchanged by the citation corrections (PR #122) and recorded in
`docs/HIPAA-CITATION-CORRECTIONS.md`; each needs an owner decision.

- **EXO-2.5 (Customer Lockbox)** cites audit controls, 164.312(b). Customer Lockbox gates Microsoft
  support access behind an approval, which is closer to access control, 164.312(a)(1).
- **PVW-2.5 (retention policies cover the key workloads)** cites the data backup plan,
  164.308(a)(7)(ii)(A). Retention policies preserve content against deletion; they are not a backup.

## Pending changes that address an item here

- **The web GUI items above** (run list for command-line runs, report-site link, `-ScriptDir`
  default): pull request #112 (merged), which also adds request filtering.
- **A private PowerShell module bundle,** so the tool does not depend on the operator's module
  folders: pull request #108 was a scaffold and was closed without merging; not pursued.
- **An offline comparison of two saved results files** (whether two tenants meet the same
  baseline, stating the tier each used): shipped as `Compare-TPTenantBaseline.ps1`; pull request
  #109 was superseded by the renamed implementation.
- **AAD-7.2 and break-glass accounts:** pull request #119 (merged) changes which Conditional Access
  policies count against a break-glass account.

## Not started

- A single-page report in the ScubaGear layout (today's single page is `*-assessment.html`; the
  ScubaGear-style layout is the multi-page report site).

## Practices are profiles

There is no separate codebase per practice. Each practice runs this tool through its own profile
(`Config/profiles/<name>.psd1`), which is private and gitignored; `Config/profiles/example.psd1` is
the tracked sample.
