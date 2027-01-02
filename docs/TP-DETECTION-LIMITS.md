# NRG detection limits

What the assessment does **not** establish, stated per control, so a reader can tell
a verified result from a configuration observation. Written from a review of the
Standard baseline (50 required controls) against each control's expected state in
`Config/tp-baseline.json` and the evaluator that scores it. Update this file when an
evaluator changes.

How to read it: **Verified** is what the finding proves. **Not established** is what the
expected state asks for that the finding does not prove. A control that reports
Satisfied while part of its expected state is not established is listed under
"Satisfied with limits". Nothing here changes a verdict; it says how far a verdict reaches.

## Tool-wide limits

- **Configuration is not effectiveness.** No control measures whether a setting works in
  practice (effectiveness is Unknown for all 50 baseline controls).
- **Microsoft 365 only.** A non-Microsoft product (for example a third-party EDR) is
  declared by the assessor and never verified.
- **Read scope.** Whatever the signed-in account and the granted scopes cannot read is
  reported as not assessed, never as a pass.
- **Exchange authentication policies are not read.** EXO-1.6 says so: with SMTP AUTH available
  and no legacy-authentication block it reports an exposure (Partial) and states that
  whether a password is actually accepted is not established.
- **NRG-specific standards the tool does not know.** Six baseline expectations name an
  NRG standard that ships undefined: the monitoring address (`MonitoringAddresses`), the
  required ASR rule list (`Config/asr-required-rules.json`), and in `Config/tp-standards.json`
  the DMARC reporting addresses, the common-attachment blocked-file-type list, the priority
  users and the required Conditional Access templates. Until each is approved, only the half
  that does not need it is verified and the rest is reported not assessed.

## Former "Satisfied with limits" controls: now complete checks or explicit incomplete verdicts

Seven controls used to report Satisfied while part of their expected state was not proved.
Each now judges every component. A full pass needs every component supported; an
established shortfall is always reported (Partial, or Gap when nothing else was met); a
component that cannot be established leaves the control **not assessed** with the verified
components kept in the Detail. Nothing narrows the baseline requirement.

| Control | Components judged | What keeps it from Satisfied |
|---|---|---|
| AAD-6.2 User consent | Users cannot freely consent: user consent is disabled, or limited to low-impact permissions from verified publishers | Unrestricted user consent is a Gap; the consent setting unreadable is not assessed. A custom grant policy is judged from its condition sets: the same as the built-in low policy passes, the same as legacy is a Gap, and anything else (or definitions that were not read) is not assessed. The admin consent workflow is AAD-6.3's requirement: AAD-6.2 shows it only as related context and it never changes this verdict, so one disabled workflow is one baseline failure. |
| AAD-2.1 CA policies | Three coverage tracks, each from a policy nothing limits, **and** every template in `RequiredConditionalAccessTemplates` Enforced (report-only, narrower or missing policies do not count) | The approved template list is empty until NRG approves it: tracks verified, set **not assessed** |
| DEF-2.2 ZAP | Spam, phishing **and malware** ZAP in every policy in force | Malware ZAP off is a shortfall; malware policies or `ZapEnabled` not read is not assessed (the collector now reads `ZapEnabled`) |
| DEF-2.3 Common attachments | Filter on in every malware policy in force **and** every approved file type blocked | `CommonAttachmentFileTypes` empty: filter verified, list **not assessed** |
| DNS-1.3 DMARC | p=quarantine/reject, pct, sp **and** the approved reporting address in `rua` | `DmarcReportingAddresses` empty (not the case since 2026-10-02): enforcement verified, reporting address **not assessed** |
| EXO-1.5 Impersonation | Organization-domain and mailbox-intelligence protection acting **and** the approved priority users listed with user protection on and an action | `PriorityUsers` empty: priority users **not assessed** |
| INT-1.5 Antivirus | An assigned Defender Antivirus policy **and**, while `IntuneAntivirusBaseline` is approved, every one of the 30 Antivirus-profile settings of the CIS Intune for Defender Antivirus Benchmark v1.0.0 (Level 1 - Workstation) set by policy to an accepted value | A setting set below the benchmark, or set by no assigned policy, is a shortfall; settings not read or a value Microsoft does not document is not assessed. Without the approval, or from a results file older than the value read, only real-time, cloud-delivered and PUA protection are judged, as before |

The approved lists live in `Config/tp-standards.json` and `Config/asr-required-rules.json`.
The tool does not invent NRG's standard: a list holds only values the owner approved (on
2026-10-02: the DMARC reporting address, Microsoft's default common-attachment file types, five
core Conditional Access templates, and Microsoft's three standard-protection ASR rules).
`PriorityUsers` is still empty, because priority users differ per tenant and the file is shared.
While a list is empty, the control that needs it
reports the approved-list component as not assessed, and the report files it under
"Verified in part — an NRG standard is not approved or configured" (scope bucket
`StandardNotApproved`, baseline reason code `StandardNotApproved`), never under "data did not
collect". A collector that failed is still named as the cause first.

Remaining limits inside these checks:

- **INT-1.5** stores every setting value of an assigned Antivirus policy and matches the benchmark's
  30 settings by the CSP node at the end of the setting definition id. Microsoft's own Graph sample
  of an Antivirus policy shows the Policy CSP form (`device_vendor_msft_policy_config_defender_<node>`,
  choice value `<id>_<n>`, integers as `simpleSettingValue`, threat actions as children of
  `..._threatseveritydefaultaction`); the seven Defender CSP settings (Hide Exclusions From Local
  Users and others) have no published sample, which is why the node, not a full prefix, is matched.
  Unverified against a live tenant. Legacy (intent-based) antivirus policies have no settings read,
  so they stay not assessed. The values come from Microsoft's Policy CSP and Defender CSP references,
  never from the benchmark's audit registry values, which are the on-device form and several of which
  are inverted relative to the CSP (Allow Archive Scanning is audited as `DisableArchiveScanning = 0`).
- **EXO-1.5** matches priority users to `TargetedUsersToProtect` entries of the form
  `Display Name;address`; other shapes do not match and show as a shortfall.
- **AAD-2.1** judges the approved templates with the Conditional Access view's own matching
  (an all-users policy may still exclude break-glass accounts by design; a policy limited by any
  other condition is not Enforced).
- **DEF-2.2** reads malware ZAP from `Get-MalwareFilterPolicy`; results saved before this
  change carry no `ZapEnabled` and report malware ZAP as not assessed.

## Coverage judgments (Conditional Access, Defender presets, DLP)

- **Combined exclusion coverage.** A principal is unprotected only when it is excluded from
  every qualifying policy. Group membership is **not resolved**, so two policies excluding
  different groups are reported as unproven, not covered. Emergency-access accounts excluded
  everywhere show as an exception; record an approved deviation if that is intended.
- **Privileged roles** are the roles this tenant's own catalog marks privileged, not
  Microsoft's fixed list.
- **Preset recipient scope.** A Standard or Strict preset rule that returns no recipient scope
  covers everyone, as Microsoft documents, only when the result carries the rule's exclusion
  fields; on an older result without them, who it covers is not established. A custom rule with
  no recipient condition is never read as covering everyone. Exclusion identities are stored by
  the current collector; older results keep only a flag and say so.
- **DLP.** Workload coverage, detection and enforcement are separate claims. Only enforcing
  policies count; rule actions (`BlockAccess`) are reported only when read. An Endpoint DLP
  rule's action is read from `EndpointDlpRestrictions` (Audit, Warn, Block per activity), never
  from `BlockAccess`; DEF-4.5 names the strongest one per rule and says when it was not read.
- **Authentication policies and Conditional Access conditions** beyond applications, platforms,
  locations, device filter and risk levels (for example session controls) are not modeled.

## Changed in this review

These were narrower than their expected state and now verify the whole requirement or
say what is not assessed:

- **EXO-1.6** Modern authentication **and** password availability: SMTP AUTH (switch and
  per-mailbox overrides) plus the tenant's legacy-authentication block. SMTP AUTH carries
  OAuth too, so enabled alone is not "passwords allowed".
- **EXO-1.1** Auditing switch **and** no account in the audit bypass list.
- **DEF-3.4 / EXO-3.3** Recipients exist **and** reach a configured NRG monitoring address.
- **INT-2.2** Reads each assigned ASR policy's rule modes; judged only against the approved
  rule list (empty until approved), so it reports the modes read and leaves the rule-set
  half not assessed.
- **INT-1.1** Coverage per enrolled platform (a Windows policy does not cover iOS), and
  each assigned policy's non-compliance actions (read with the policies through
  `scheduledActionsForRule`): a policy that marks a device noncompliant, retires, wipes,
  locks or removes its access acts; one whose only actions notify is a shortfall; one
  whose actions were not read (an older results file, a tenant that refused the expand)
  leaves the control not assessed, never credited and never faulted.
- **INT-4.2** Judges the Use Windows Hello For Business value of each assigned Windows Account
  protection, settings-catalog and security baseline policy and whom it reaches, beside the
  tenant-wide enrollment policy: on for all users or all devices with no exclusion (or the
  enrollment policy Enabled) and nothing turning it off is Satisfied, on only through groups,
  exclusions or filters is Partial, and off for all users or all devices with nothing turning it
  on is a Gap. A disabled or unconfigured tenant policy with no policy setting it is not
  assessed, never a Gap (see "Evidence boundaries shown with the control" below).
- **DEF-2.3** Judged over the malware policies in force. A filter on in a policy that
  applies to nobody no longer satisfies it.
- **Policies in force (17 evaluators).** A tenant with **no** custom rules has an empty rule
  list, which used to be read as "rules not collected" and kept every custom policy in
  force, even ones that apply to nobody. An empty collected list is now distinct from an
  unread one (`Get-TPRuleList`).

## Controls whose verdict can be Satisfied only for what the tool can see

- **Email authentication (DNS-1.x).** Lookups run from the assessor's workstation. A
  resolver that cannot reach a name reports the lookup as failed, not absent. The MTA-STS
  policy host (and the MX and autodiscover hosts probed for certificates) is resolved by the
  workstation's resolver first and, when that cannot answer, by the public resolvers the
  record lookups use; the finding says which one answered. The policy file is fetched over
  HTTPS from that workstation.
- **DKIM (DNS-1.2).** Checks the customer's selector CNAMEs, not their targets.
- **Audit (PVW-1.1/1.2, EXO-4.2).** Reads the configured retention, not whether the audit
  log actually holds events for that long.
- **Forwarding (EXO-7.1 / EXO-6.1, EXO-7.2).** Mailbox forwarding and inbox rules are read;
  a rule whose recipient cannot be resolved leaves EXO-7.2 not assessed rather than clean.
- **Self-service password reset (AAD-5.1).** Graph has no documented read of the tenant
  setting (None / Selected / All), so the verdict is inferred from each listed member user's
  `isSsprEnabled` flag in the registration report, administrators and guests excluded. A pass
  is consistent with All, and also with Selected naming a group that holds every listed user.
  The report omits disabled users and can lag up to 36 hours.

## Incident-response tools (`Invoke-TPSignInTriage`, `Invoke-TPEmailAssessment`)

These are heuristics, not baseline controls.

- A result of "no strong indicators" is allowed only when every required read completed
  and every required detector ran; otherwise the verdict is NOT CLEARED.
- Recent sign-ins are not re-ordered newest-first (Graph `$orderby` support with the date
  filter was not verified), so a truncated read may omit older events in the window.
- Same-domain inbox-rule forwarding is judged against the mailbox's own domain only, so
  forwarding between two domains of one organization can be flagged for review.
- The phishing-origin ranker reads message previews (about 255 characters), so a link later
  in the body is not seen.
- None of the incident-response changes has had a live tenant run.

## Evidence boundaries shown with the control

Some controls have a component of their expected state the assessment does not establish, whatever
the tenant looks like, because the evaluator does not read that evidence. These are recorded in
`Config/evidence-limits.json`, and the main HTML report, the report site, the Markdown report's control
detail and the remediation playbook show "Not established: <component>." wherever the control is
displayed (never in the executive summary), so a reader cannot take the verified half for the
whole requirement.

**INT-1.1 — Device Compliance Policies Configured.** Until 2026-10-14 the assessment verified
that compliance policies exist, are assigned and cover each enrolled platform, but did not read the
configured non-compliance actions, so the control never returned Satisfied and this file carried that
boundary. The collector now reads each policy's `scheduledActionsForRule` with the policies, and the
control is Satisfied only when every assigned policy acts on a noncompliant device (marks it
noncompliant, with its grace period, retires, wipes, locks it or removes its access), Partial when a
policy's only actions notify, and Not assessed when the actions were not read. The boundary that
remains is stated in the finding itself: the configured actions are read from the policy; whether
Intune applied them to a given device is not, and Conditional Access (AAD-2.3 / INT-1.2) is what
turns device state into restricted access. The components the tool cannot read for a control are
listed in `Config/evidence-limits.json`, and each is described in this document.

**AAD-10.3 — Break-Glass Account Sign-In Monitoring.** AAD-10.3 reads three alert surfaces and
matches each rule's query text, inside the collector, against the object ID and user principal name
of each emergency access account AAD-7.2 recognizes; only the match is kept, never the query.
Microsoft Defender XDR custom detection rules come from Graph (`security/rules/detectionRules`,
`CustomDetection.Read.All`). Microsoft Sentinel analytics rules and Azure Monitor log search alert
rules come from Azure Resource Manager (`Invoke-TPCollectAzureMonitoring`), in the subscriptions of
the assessed tenant that the sign-in can see, through the custom role in
`Onboard/TenantPosture-AzureMonitoringReader.json`. A Sentinel rule counts when it is a `Scheduled`
rule and enabled; an Azure Monitor rule when it is a `LogAlert` rule, enabled and names at least one
action group; a rule of a kind the API version read does not document (Sentinel NRT rules among them)
is counted and reported, never credited; and only a rule from a list read in full counts. What is
not established, and the reports say so: a rule in a subscription the sign-in cannot see or that
was not read (no role assigned, another directory, past the cap), in a SIEM other than Microsoft
Sentinel, or that the signed-in account is not permitted to see (Microsoft documents that seeing a
custom detection rule can need workload-specific Defender XDR read permissions beyond the Graph
permission); and whether a rule's workspace receives the Microsoft Entra sign-in logs, because the
Microsoft Entra diagnostic settings are not read. The control is therefore Satisfied (an enabled
rule names every account) or Partial (some accounts named, others not, every surface read in full
or not at all) only from the rules read; a tenant whose alert lives elsewhere, or that was read in
full with no rule naming an account, is not assessed, never a Gap. A rule is matched by its text: a
mention inside a `!` operator, `not(...)` or a `let` statement is not counted, and a rule that names
an account is evidence it concerns that account's activity, not proof that it alerts on every
sign-in. Unverified against a live tenant (`docs/TP-LIVE-VALIDATION.md`).

**INT-1.5 — Antivirus Policy Deployed via Intune.** INT-1.5 judges an assigned Intune Defender
Antivirus policy against the approved CIS Microsoft Intune for Microsoft Defender Antivirus Benchmark
v1.0.0, Level 1 - Workstation (`Config/cis-intune-defender-av.json`): the 30 settings that live in the
Endpoint security Antivirus profile. Five Level 1 recommendations are not established and the reports
say so: four are Administrative Templates settings (CIS 1.3.1, 1.3.2, 1.8.1, 1.14) configured in a
general Settings Catalog profile, which the collector does not read, and Remote Encryption Protection
(CIS 2.41) has no node in Microsoft's Policy CSP or Defender CSP reference, so its stored value cannot
be read with confidence. The benchmark's attack surface reduction rules (2.10 to 2.26) are INT-2.2's,
judged against the owner-approved rule set, and its Level 2 items are outside the approved profile.

**INT-2.6 — Office Macro and Active-Content Hardening Deployed.** INT-2.6 judges the assigned
Intune Settings Catalog policies that configure Microsoft 365 Apps (including the Microsoft 365 Apps
security baseline) against the approved macro and active-content core of the CIS Microsoft Intune for
Office Benchmark v1.1.0, Level 1 (`Config/cis-intune-office-macro.json`, 27 settings for Word, Excel,
PowerPoint and Access). Three things are not established and the reports say so. Settings deployed
through the Office cloud policy service (config.office.com) or on-premises Group Policy are not visible
through Microsoft Graph for Intune. Intune Administrative Templates policies are listed and checked for
Office settings (each definition value's category path), but their values are not read: a tenant whose
Office settings live only there is not assessed, never a Gap, and one that holds Office settings there
beside a Settings Catalog policy leaves every setting the catalog does not meet unestablished. And
Microsoft documents the Office macro policies as applying to Microsoft 365 Apps for enterprise, not to
Microsoft 365 Apps for business; the edition installed on devices is not read. Office settings are
ADMX-backed and Microsoft publishes no Graph sample of their setting definition ids, so a setting is
matched by its app namespace (`excel16v2`, `word16v2`, `ppt16v2`, `access16v2`) and the definition's
display name returned by `$expand=settingDefinitions` (or the ADMX policy name, best effort), and
Enabled or Disabled by the option's display name before the `_1` / `_0` suffix; the VBA notification
option is judged by its display name only. Unverified against a live tenant.

**INT-4.2 — Windows Hello for Business Deployed.** Microsoft's own guidance says the tenant-wide
Intune enrollment policy applies only at enrollment time, to every device, and "is usually
disabled", with Windows Hello for Business enabled through an endpoint-security Account protection
profile or a settings-catalog policy targeted to a security group; reading that disabled tenant
policy as "Windows Hello is off" was a false Gap on every tenant following Microsoft's pattern. The
assessment therefore reads, beside the tenant-wide policy, the Use Windows Hello For Business value
(PassportForWork CSP, device or user scope) of every assigned Windows Account protection,
settings-catalog and security baseline policy, and whom each reaches (all users, all devices,
groups, exclusion groups, assignment filters; counts only, no group id). What it still does not
read: the legacy Identity protection device configuration profile, custom (OMA-URI) device
configuration profiles, the settings of legacy endpoint-security intents, and on-premises Group Policy, which Windows applies ahead of the
PassportForWork CSP and Microsoft Graph does not show. So a disabled tenant-wide policy with no
policy read turning it on is not assessed, never a Gap, and a tenant with nothing configured gets
the Windows default, which Microsoft documents as on for Microsoft Entra joined devices, and is not
assessed because join types are not read. Policies that disagree (one on and one off, or the
enrollment policy Enabled and a policy off) are not assessed: Microsoft documents no rule for which
applies. Microsoft publishes no sample of the setting definition id, so it is matched by its
lower-cased CSP path (`..._vendor_msft_passportforwork_..._policies_usepassportforwork`) with a value
ending `_true` or `_false`; unverified against a live tenant (`docs/TP-LIVE-VALIDATION.md`).

**TMS-2.6 — Broad Channel Meeting Invite Restricted.** A channel meeting reaches every member of
the team, guests included, so the control judges `AllowChannelMeetingScheduling` in every meeting
policy in force together with the guest members of each team. Teams are listed from Microsoft Graph
as the Microsoft 365 groups whose `resourceProvisioningOptions` holds `Team`, and Microsoft documents
that certain unused old teams do not have that value set: those teams are not read. Private and
shared channels keep their own member lists, which are not read either. With scheduling on, a pass
therefore covers the teams read (the finding names how many). A team whose member list is refused
(HTTP 403, which hidden membership can cause) or lies beyond the read cap is counted as unread, never
as a team without guests, and leaves "no guests" not established.

## Open verification

- INT-2.2's ASR settings parser and INT-1.5's antivirus settings readers (`Get-TPAvSettings`,
  `Get-TPAvSettingValues`) follow the documented Settings Catalog structure and are unverified
  against a live tenant. The first live run should confirm `AvSettingValues` in the results file
  holds the definition ids of the Defender CSP settings (Configuration nodes).
- INT-2.2 judges the 17 ASR rules of the CIS Intune for Defender Antivirus benchmark (Level 1,
  2.10 to 2.26) in the mode the benchmark requires (11 Block only, 6 Audit or higher). Fourteen
  of the rule ids in `Config/asr-required-rules.json` are distinctive fragments of the rule names
  rather than ids seen in a tenant read; a fragment that matches nothing reports the rule
  NotConfigured, a false shortfall, never a false pass.
- The approved NRG lists in `Config/tp-standards.json` and `Config/asr-required-rules.json`
  are empty; each affected control reports that component not assessed until NRG approves it.
- The 2026-09-30 baseline reference predates the changes above; regenerate it from a fresh
  read-only run.
