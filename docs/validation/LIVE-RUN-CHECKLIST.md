# Live-run pre-flight checklist

The steps for the first full live run on the owner's own tenant (Blackvectra/TenantPosture#299,
item 2 of Blackvectra/TenantPosture#293). Nothing in this checklist has been run against a tenant.
It was written on Linux, where no tenant sign-in is possible. The installer checks, the parameter
parse, the module import and the entry point's path up to its first sign-in were checked there
(see the pull request that added this file). The JSON queries in step 5 were run against the
fictional tenant that `Testing/TP.GoldenReport.Tests.ps1` builds. The rest needs the owner's
Windows workstation.

Raw results never leave that machine. Write `<tenant>` wherever a command needs the tenant's
`.onmicrosoft.com` domain, and keep that domain out of any note, issue or commit.

## 1. The workstation, before any sign-in

- [ ] **PowerShell 7.6, the MSI build.** `$PSVersionTable.PSVersion` reads 7.6.x, and `$PSHOME` is
      not under `WindowsApps`. Microsoft ended support for 7.4 and 7.5 on 2026-11-10. On 7.6 the
      Exchange module floor is 3.10.0 (`Get-TPExoModuleFloor`). The Exchange module has failed to
      import from the Microsoft Store build; the installer and the entry point warn about it, and
      nothing more is fixed (`docs/KNOWN-ISSUES.md`, Installer).
- [ ] **A new PowerShell window**, with no other Microsoft 365 module loaded. A window that has already
      loaded another MSAL version cannot load a different one.
- [ ] **The repository on `main`**, at or after the pull request that added this file:
      `git switch main; git pull; git log -1 --oneline`.
- [ ] **The output folder is on an NTFS drive and outside OneDrive.** Every entry point checks the
      folder before it signs in, and it refuses an exFAT or FAT32 volume.
- [ ] **Use the installer, not the version list in `DEPLOYMENT.md`.** That list names
      ExchangeOnlineManagement 3.4.0, which is below the tool's 3.7.2 floor. The repository is
      reporting it, not changing it here.

## 2. Install and check prerequisites

```powershell
.\Install-TPPrerequisites.ps1
```

Read each step's line:

- [ ] `Microsoft.Graph.Authentication` is in the manifest's range (`TenantPosture.psd1`
      `RequiredModules`: 2.20.0 to 2.99.99). The installer reads the range from the manifest, so an
      older 2.x is upgraded instead of passing.
- [ ] `ExchangeOnlineManagement` meets the floor for this PowerShell (3.10.0 or later on 7.6).
- [ ] `MicrosoftTeams` 5.0.0 or later (8.0.0 is the version the tool is validated against,
      `tools/pinned-modules.psd1`).
- [ ] The duplicate-MSAL step prints "No duplicate versions of the MSAL carriers" or a list of
      versions to remove. It no longer prints "Duplicate check skipped". If it lists versions,
      re-run with `-Force` or run `Repair-TPModuleHealth`, then open a new window.
- [ ] Python: "Python found: Python 3.x (<full path>)". A "Passed over ...WindowsApps..." line is
      the Microsoft Store alias, and it is not used. The `-AllFiles` XLSX matrices need openpyxl.
      If Python is not found, those files are skipped and every other report is still written.
- [ ] **Open a new window** before the next step.

## 3. Account, roles and consent

The run is read-only. Graph is called with GET only, except the Conditional Access What If
evaluation, which changes nothing. Exchange, Purview and Teams are called with `Get-*` cmdlets only.

**Graph (delegated).** The run requests 30 read scopes (`Get-TPGraphScopeList` in
`Lib/Connect-TPServices.ps1`, listed in `docs/agent/collection-and-evaluation.md#graph-scopes`).
A delegated read is limited twice: by the scopes the tenant consented to, and by the signed-in
account's directory role.

- [ ] Consent once, as a Global Administrator or Privileged Role Administrator:
      `.\Grant-TPGraphConsent.ps1 -TenantDomain <tenant>.onmicrosoft.com`. Exit code 0 means every
      scope is granted. Exit code 3 means some are still missing, and the script names them. Thirteen
      scopes are newer than older consents and need this re-consent: `AccessReview.Read.All`
      (AAD-8.2), `IdentityRiskyServicePrincipal.Read.All` (AAD-11.3),
      `AttackSimulation.Read.All` (DEF-4.6), `RoleManagementAlert.Read.Directory` (AAD-8.1),
      `CustomDetection.Read.All` (AAD-10.3), `Domain-InternalFederation.Read.All` (AAD-17.7),
      `DeviceManagementRBAC.Read.All` (INT-4.5), `OrgSettings-AppsAndServices.Read.All`
      (AAD-17.8), `OrgSettings-Forms.Read.All` (AAD-17.9), `CopilotPolicySettings.Read` (PPL-3.6),
      and `DeviceLocalCredential.ReadBasic.All` and `BitlockerKey.ReadBasic.All` (evidence on
      AAD-16.7 and AAD-16.8), and `ReportSettings.Read.All` (the AI readiness review's app activity
      condition; no control). The signed-in account also needs a role that can read
      the PIM alerts and the Defender XDR custom detection rules: Security Reader or Global Reader.
- [ ] Optional, for the Microsoft Sentinel and Azure Monitor alert rules (AAD-10.3) and the
      Sentinel Microsoft 365 data connector (PVW-3.1): an Owner or User Access Administrator
      creates the custom Azure role in `Onboard/TenantPosture-AzureMonitoringReader.json` and
      assigns it to the signed-in account on the subscriptions to read
      (`docs/prerequisites/permissions.md`). This is an Azure role, not a Graph scope; the tool
      never creates or assigns it. Without it PVW-3.1, and AAD-10.3 unless a Defender XDR rule
      already names every account, report Azure as not visible and name the role; `-SkipAzure` skips the read. The points to confirm on the first run are in
      `docs/TP-LIVE-VALIDATION.md`.
- [ ] During the run, the Graph line prints "Graph permissions not granted in this tenant: ..."
      and "Not assessed until consented: <controls>" for anything still missing. Those controls
      are not assessed. They are neither passes nor failures.

**Roles for the signed-in account.** These are the roles the repository documents. None has been
validated as a minimum set.

- [ ] Exchange Online: Global Reader or Exchange Administrator (`DEPLOYMENT.md`). The read-only role
      group Microsoft documents is View-Only Organization Management
      (`docs/EXCHANGE-RBAC-DISTRIBUTION-LISTS.md`).
- [ ] Purview: a role that exposes `Get-AutoSensitivityLabelPolicy`, for example Information
      Protection or Compliance Administrator (the hint in the Purview collector). Without it,
      PVW-2.6 is not assessed, and the Exceptions array names the likely cause.
- [ ] SharePoint and Teams: SharePoint Administrator and Teams Administrator (`DEPLOYMENT.md`).
- [ ] The account has a mailbox if you also plan an incident-response email run (not part of
      Blackvectra/TenantPosture#299).

**Organizational standards** the tool cannot know. Without them, part of a control is not assessed:

- [ ] A monitoring address for DEF-3.4, EXO-3.3 and EXO-1.5: `-MonitoringAddress <address>`. You
      can also put it in `Config/clients.json` or the profile.
- [ ] The approved lists in `Config/tp-standards.json`. Where a list is empty, the control reads
      "standard not approved" (Assessment Scope bucket `StandardNotApproved`).

## 4. The run, in order

```powershell
# 1. Optional: sign in to every service and stop before collecting anything.
.\Invoke-TPAssessment.ps1 -TenantDomain <tenant>.onmicrosoft.com -WhatIfConnections

# 2. The run Blackvectra/TenantPosture#299 asks for.
.\Invoke-TPAssessment.ps1 -TenantDomain <tenant>.onmicrosoft.com -AllFiles
$LASTEXITCODE
```

- [ ] Pass `-TenantDomain`. The run resolves the tenant ID, signs Graph in to that tenant, and
      refuses to write a report for any other tenant. A sign-in to Graph's `common` endpoint with
      no tenant returned AADSTS70011 ("the scope ... does not exist") during the Linux check. That
      sign-in used the browser flow, not the Windows sign-in, and it has not been seen on Windows.
- [ ] Add `-MonitoringAddress <address>` if you have approved one (step 3).
- [ ] Exit code: 0 means complete; 3 means partial collection (reports were written; see step 5);
      1 means authentication failure (nothing was collected); 2 means no findings; 4 means fatal.
- [ ] Output: `.\output\<client>\<yyyyMMdd-HHmmss>\`, with the reports in `client\` and the results
      JSON and run log in `internal\`. The `-RedactUserIdentity` and client-set zip parts of
      Blackvectra/TenantPosture#293 (items 4 and 5) are not in the tool yet. Every file carries
      real user principal names and display names, and none of them leaves the machine.

## 5. Judge the run

### The console

- [ ] Each collector line: `[+]` collected; `[!]` collected with issues logged; `[x]` failed;
      `[-]` not available in this tenant.
- [ ] The closing summary: Total is the control count. A different findings count is labeled
      "findings", because DNS and named-object checks report once per domain or object. If the
      evidence is incomplete, the maturity label says "provisional" and the reason prints under it.

### The results file

Run this in the repository folder. It reads the file and connects to nothing.

```powershell
$path = '.\output\<client>\<yyyyMMdd-HHmmss>\internal\<tenant>-<yyyyMMdd-HHmmss>-results.json'
$r = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -Depth 40

# 1. Exceptions: every error a collector registered, by source.
@($r.Exceptions) | Group-Object Source | Sort-Object Count -Descending | ForEach-Object { '{0,3}  {1}' -f $_.Count, $_.Name }
@($r.Exceptions) | ForEach-Object { '{0}: {1}' -f $_.Source, $_.Message }

# 2. Collector coverage that is not Collected (Skipped is a -Skip flag; Failed and Partial are not).
foreach ($c in $r.Coverage.PSObject.Properties) {
    if ($c.Value.Status -ne 'Collected') { '{0,-28} {1,-12} {2}' -f $c.Name, $c.Value.Status, $c.Value.Note }
}

# 3. Sections that did not complete (SectionStatus: NotRun, Failed, Truncated).
foreach ($k in $r.RawData.PSObject.Properties) {
    $data = if ($k.Value -and $k.Value.PSObject.Properties['Data']) { $k.Value.Data } else { $null }
    if (-not $data -or -not $data.PSObject.Properties['SectionStatus']) { continue }
    foreach ($s in $data.SectionStatus.PSObject.Properties) {
        if ($s.Value -ne 'Collected') { '{0,-28} {1,-28} {2}' -f $k.Name, $s.Name, $s.Value }
    }
}

# 4. Verdicts with a blank current value (should print nothing).
@($r.Findings) | Where-Object { $_.State -in 'Satisfied', 'Partial', 'Gap' -and [string]::IsNullOrWhiteSpace([string]$_.CurrentValue) } |
    ForEach-Object { '{0} {1}' -f $_.ControlId, $_.State }

# 5. Maturity and evidence completeness.
$m = $r.Metadata.Maturity
'Label={0} | EvidenceComplete={1} | Scored={2} NotApplicable={3} Total={4} | IncompleteCollectors={5}' -f $m.Label, $m.EvidenceComplete, $m.ScoredControls, $m.NotApplicable, $m.Total, (@($m.IncompleteCollectors) -join ', ')

# 6. The Assessment Scope buckets, and why each not-assessed control was not assessed.
Import-Module .\TenantPosture.psd1 -Force
$h = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -Depth 40 -AsHashtable
$scope = & (Get-Module TenantPosture) { param($f, $cov, $raw) Get-TPAssessmentScope -Findings $f -Coverage $cov -RawData $raw } @($r.Findings) $h.Coverage $h.RawData
'TotalControls={0} Scored={1} Unscored={2} Errors={3}' -f $scope.TotalControls, $scope.ScoredControls, $scope.UnscoredControls, $scope.ErrorControls
foreach ($b in 'CollectionIncomplete', 'LicenceBlocked', 'NoProgrammaticCheck', 'ThirdPartyAttested', 'StandardNotApproved', 'NotApplicableToTenant', 'NotEvaluatedThisMode', 'NotSelected', 'SkippedByOperator', 'NoResult') {
    '{0,-22} {1}' -f $b, @($scope[$b]).Count
}
@($scope.CollectionIncomplete) | ForEach-Object {
    $kind = switch -Regex ($_.Reason) {
        'collector did not return data'                    { 'collector failed'; break }
        'not read\b|not returned|did not return'           { 'value not read'; break }
        'not collected|not available|unavailable|requires' { 'section or permission'; break }
        default                                            { 'other' }
    }
    [pscustomobject]@{ ControlId = $_.ControlId; Kind = $kind; Reason = $_.Reason }
} | Sort-Object Kind, ControlId | ForEach-Object { '{0,-10} {1,-16} {2}' -f $_.ControlId, $_.Kind, $_.Reason }
```

What to look for:

- [ ] **Exceptions.** Each entry is a read that failed. Match each one to a coverage line or a
      section. An exception with no matching "not assessed" finding is worth an issue.
- [ ] **Coverage.** `Failed` or `Partial` on a collector that was attempted makes the evidence
      incomplete. `Skipped` (a `-Skip` flag, or a service the tenant's Microsoft cloud does not offer) is not a
      failure, but when a control reads it the label is provisional with its own reason
      (Blackvectra/TenantPosture#451). On an interactive run,
      `DefenderEndpoint-Devices` reads `NotCollected` with section `Machines` `NotRun` (reason
      `SignInMode`): expected, and context on INT-2.1 only.
- [ ] **SectionStatus.** Any `Failed`, `NotRun` or `Truncated` section means an empty list from that
      section is not "found nothing" (principle 1). The controls that read it must be not assessed,
      never Satisfied.
- [ ] **Assessment Scope buckets.** These are the same buckets as the HTML report's "Assessment Scope
      and Limitations" section:
  - `CollectionIncomplete`: the control could have been assessed and was not. These are not passes.
  - `LicenceBlocked`: the tenant is not licensed for the control.
  - `NoProgrammaticCheck`: an advisory control, for manual review.
  - `ThirdPartyAttested`: a declared third-party product, not verified.
  - `StandardNotApproved`: an organizational standard is missing.
  - `NotApplicableToTenant`: the check ran, and the feature is off or not in use.
  - `SkippedByOperator`: a `-Skip` flag, or a service this tool does not read in the run's
    Microsoft cloud (`-Environment`; its reason reads "Not assessed: Not available in this Microsoft cloud").
  - `NoResult`: the control produced no row at all. That is a tool fault, so file an issue.

### The four golden-report invariants (Blackvectra/TenantPosture#294)

- [ ] **1. Critical tile.** The HTML executive summary's critical count equals the number of
      Critical-severity Gap controls, one worst-state finding per control. Run this after query 6,
      which imports the module:
      `@(& (Get-Module TenantPosture) { param($f) Get-TPScoringFindings -Findings $f } @($r.Findings) | Where-Object { $_.State -eq 'Gap' -and $_.Severity -eq 'Critical' }).Count`.
- [ ] **2. One set of totals.** These three agree: the console summary (Satisfied, Partial and Gap
      together, Not Applicable, and Total); `Metadata.Maturity` (`ScoredControls`, `NotApplicable`,
      `Total`); and the HTML Assessment Scope section. All three equal query 6's `TotalControls` / `ScoredControls` /
      `UnscoredControls`.
- [ ] **3. Observed values.** Query 4 prints nothing.
- [ ] **4. Evidence completeness.** `EvidenceComplete` is False when query 2 shows an
      attempted collector as `Failed` or `Partial`; the label then carries
      "(provisional: evidence incomplete)". It is also False when query 2 shows a `Skipped`
      collection that a control reads: "(provisional: collection skipped)" for a `-Skip` flag, named in
      `Maturity.SkippedCollectors`, or "(provisional: not available in this cloud)" for the cloud's
      note, named in `Maturity.CloudUnavailableCollectors`. `AAD-SignInEvidence` feeds no control, so
      `-SkipSignInEvidence` changes none of this.

## 6. The newest behavior to watch

### An unread value is "not read", never a pass (Blackvectra/TenantPosture#317)

The 168 boolean-default reads were reviewed. When a tenant or API value the evaluator needs is
missing, it stays unknown. Before, it could default to true or false. The finding names
"<object>: <Setting> not read" (or "was not read", "was not returned"). It is NotApplicable when
nothing that was read falls short. It lands in `CollectionIncomplete`, and query 6 labels it
`value not read`. Some controls that read Satisfied on the last live run can now read not assessed
for this reason alone. `CHANGELOG.md` (Unreleased) has the full list, which includes AAD-1.2, AAD-2.2, AAD-10.4,
AAD-11.7, AAD-12.1, EXO-1.1, EXO-6.1, EXO-6.2, EXO-6.3, EXO-7.2, EXO-7.3, DEF-1.1, DEF-1.2, DEF-4.7,
DEF-5.1, PPL-1.1, PPL-2.1, PPL-3.5, PVW-4.1, TMS-4.4, DL-1.1, DL-2.4 and the Intune enrollment
restrictions.

To tell an unread value from a real gap:

- [ ] **An unread value.** The state is NotApplicable, and the reason says the setting was "not
      read" or "not returned". Find the named object in `RawData` and confirm the field is absent or
      `null`, not `false`. Then look the setting up in the portal. If the portal shows a value that
      the raw data lacks, the collector missed it. Open an issue with the field name and the
      cmdlet or endpoint, and no tenant data.
- [ ] **A collector or section that failed.** Query 6 labels it `collector failed` or
      `section or permission`, and query 1 or query 3 shows the cause. This is not a #317 effect.
- [ ] **A real gap.** The state is Gap or Partial, and `CurrentValue` states what was observed. A
      setting read as False that should be True is a gap. It is never "not read".
- [ ] **The other way.** A control that was NotApplicable before and is now Gap or Partial, where
      the raw data shows the value as the string 'False'. That is expected: a string 'False' used to
      be cast to true. Defender policy sets can also move from Satisfied to Partial or Gap, because
      a policy whose `IsDefault` was not read is now judged as the possible default policy, not
      dropped.

### Installer changes (this checklist's pull request)

- [ ] The installer's Graph check follows the manifest; "Python found" is printed only for an
      interpreter that reported a Python 3 version; the duplicate-MSAL check runs before the module
      is imported. Step 2 reads each of them.

### Power Platform DLP coverage and label policies

- [ ] **PPL-1.2 and PPL-2.1** name the environments no DLP policy covers. Every environment covered
      passes, an uncovered default environment is a Gap and other uncovered environments are Partial.
      A tenant that was Partial on the last run can now pass or fail on this rule alone. If the
      Detail says the environment list or a policy's environments were "not returned", check the
      `PPL-1.2, PPL-2.1` row of `docs/TP-LIVE-VALIDATION.md`: the API shape is not yet confirmed.
- [ ] **PVW-1.4, PVW-4.3 and PPL-3.1** count a label policy only when it lists a label. A policy
      with an empty label list no longer passes them.

## 7. Record the result (Blackvectra/TenantPosture#299, steps 3 to 5)

- [ ] Write a dated note, `docs/validation/<yyyy-MM-dd>-live-run.md`, with no tenant name, domain,
      user, policy name or count that identifies the tenant. Record the version (`git log -1`), the
      PowerShell and module versions, the exit code, the four invariants (held or broken), the
      Assessment Scope bucket counts, and which `CollectionIncomplete` rows are unread values.
- [ ] A response shape worth keeping as a fixture enters the repository only after script
      sanitization.
- [ ] File each new credibility bug as its own issue, with a regression test, and put no client data
      in the issue.
