# Assessment coverage gaps: what to add, what not to add (2026-11-23)

Dated research record. It describes the repository as of 2026-11-23 (version 4.14.3, 253 controls in `Config/controls.json`) and is not a current-state document; counts here are not checked by `TP.DocAccuracy.Tests.ps1`. Nothing in this note changes a control, a score or a test. **[Unverified]** marks a claim not confirmed against a primary source in this session.

Reproduce the inventory: `python3 -c "import json,collections;c=json.load(open('Config/controls.json'))['controls'];print(collections.Counter(x['Workload'] for x in c))"` gave AAD 67, EXO 38, DEF 28, TMS 28, SPO 25, PPL 21, PVW 18, INT 18, DNS 10. All 253 have `Automated: true`.

## Sources

- CIS Microsoft 365 Foundations Benchmark v7.0.0: paywalled PDF (https://www.cisecurity.org/benchmark/microsoft_365). The recommendation list used here is the repo's transcription, `Config/framework-baselines/cis-m365-v7.0.0.txt`, and the "Recommendations no control checks" section of `docs/TP-CIS-M365-ALIGNMENT.md`. Audit-procedure details were not re-read in this session.
- CISA ScubaGear baselines: https://github.com/cisagov/ScubaGear/tree/main/PowerShell/ScubaGear/baselines; the 47 unaligned v2.0.0 rules are listed in `docs/TP-SCUBA-ALIGNMENT.md`.
- CISA ScubaGoggles baselines (Google Workspace): https://github.com/cisagov/ScubaGoggles/tree/main/scubagoggles/baselines. Confirmed present on 2026-11-23: `gmail.md`, `commoncontrols.md`, `drive.md`, `meet.md`, `calendar.md`, `chat.md`, `groups.md`, `sites.md`, `classroom.md`, `gemini.md`. Policy IDs read: `GWS.GMAIL.1.1v1`..`GWS.GMAIL.18.3v1`, `GWS.COMMONCONTROLS.1.1v1`..`GWS.COMMONCONTROLS.18.2v1`.
- Google Cloud Identity Policy API, supported settings: https://cloud.google.com/identity/docs/concepts/supported-policy-api-settings (setting types quoted below were read from this page on 2026-11-23). Scope `https://www.googleapis.com/auth/cloud-identity.policies.readonly`: https://cloud.google.com/identity/docs/reference/rest/v1/policies/list.
- Admin SDK Reports API: https://developers.google.com/workspace/admin/reports/v1/get-start/getting-started.
- CIS Google Workspace Foundations Benchmark: https://www.cisecurity.org/benchmark/google_workspace (paywalled; **[Unverified]** current edition number and recommendation IDs not read; none are cited below).
- Microsoft Learn pages cited inline.

## 1. Controls to ADD

Rule applied: a gap is listed only when (a) a primary source names it, (b) no existing control judges it (checked against the title list and `Config/cis-m365-uncited-controls.json`), and (c) a GET or `Get-*` read exists. Where (c) fails it is listed as advisory (`NotApplicable`, honesty principle 5) or moved to section 2.

Control IDs below are **proposed slots, not existing IDs**; the next free number per workload is taken from the current catalog and must be re-checked when implemented.

### 1a. First: tighten existing controls to earn a citation (no new control)

These are cheaper and more honest than adding a near-duplicate (principle 10, one definition). Each needs the owner decision already recorded in `docs/TP-CIS-M365-ALIGNMENT.md` "Controls not cited".

| Existing | Source item | What blocks the citation |
|---|---|---|
| AAD-1.1 Legacy auth | CIS 5.2.2.3 | Tool passes Security Defaults; CIS audits a CA policy blocking `exchangeActiveSync` + `other`. Option: keep verdict, add a component verdict for the CA-only reading. |
| AAD-6.2 User consent | CIS 5.1.5.1 | Tool passes `microsoft-user-default-low` by design; CIS requires no user consent. |
| DNS-1.3 DMARC | CIS 2.1.10, MS.EXO.4.1v1 | CIS needs `ruf=` and the `.onmicrosoft.com` domain; collector does not read either. Extend `Invoke-TPCollectDNSEmailRecords`, do not add a control. |
| AAD-11.1 Device code | CIS 5.2.2.12 | Uncited; re-check the evaluator against 5.2.2.12's audit before adding anything. |
| AAD-1.4 Sign-in risk | CIS 5.2.2.8 | 5.2.2.8 is "block" for medium+high; AAD-1.4 judges require-MFA (cites 5.2.2.6-style). A component verdict, not a new control. **[Unverified]** exact 5.2.2.8 grant. |
| AAD-8.2 Access reviews (priv roles) | CIS 5.3.3 | Uncited; check scope match. |
| AAD-3.2 No permanent admin | CIS 5.3.1, MS.AAD.7.5v1 (partly) | Uncited; check scope match. |
| EXO-5.3 Allowed sender domains | MS.SECURITYSUITE.6.2v1 | Same subject; review relation in `Config/scuba-alignment.json`. |
| EXO-3.1/EXO-10.3 Connection filter | MS.SECURITYSUITE.8.1v1/8.2v1 | Same subject; collectors already read `IPAllowList`/`EnableSafeList`. |
| TMS-5.1 | MS.TEAMS.2.2v2 | Same subject; relation not recorded. |
| SPO-5.7 | MS.SHAREPOINT.3.2v1 | Same subject (view-only link permission); relation not recorded. |
| AAD-17.1 | MS.AAD.5.5v1 | Same subject (password addition blocked). |
| PPL-1.3 | MS.POWERPLATFORM.1.2v1 | Trial-environment creation is a separate setting; extend, not duplicate. |

### 1b. New automatable controls (Microsoft 365)

| Workload | Proposed check | Source | Read-only API | License | Notes |
|---|---|---|---|---|---|
| EXO | External sender identification enabled | CIS 6.2.3; MS.EXO.7.1v1 | `Get-ExternalInOutlook` (`Enabled`, `AllowList`) https://learn.microsoft.com/powershell/module/exchangepowershell/get-externalinoutlook | EXO (all plans) | A large `AllowList` is a Partial candidate only if owner defines it. |
| EXO | Direct Send rejected | CIS 6.5.5 | `Get-OrganizationConfig` `RejectDirectSend` (parameter documented on https://learn.microsoft.com/powershell/module/exchangepowershell/set-organizationconfig) | EXO | `$null` on an older tenant = not read (principle 2), never `$false`. |
| EXO | MailTips enabled | CIS 6.5.2 | `Get-OrganizationConfig` `MailTipsAllTipsEnabled`, `MailTipsExternalRecipientsTipsEnabled`, `MailTipsGroupMetricsEnabled`, `MailTipsLargeAudienceThreshold` (same page) | EXO | Judge every component (principle 7). |
| EXO | Mailbox audit actions configured | CIS 6.1.2 | `Get-EXOMailbox -PropertySets Audit` (`AuditAdmin`, `AuditDelegate`, `AuditOwner`) **[Unverified]** property-set name | EXO | Named list; needs paging to last page and a Truncated status. |
| EXO | Transport rules do not allow-list domains (SCL -1) | CIS 6.2.2 | `Get-TransportRule` (`SetSCL`, `SenderDomainIs`) | EOP | Reuse the transport-rule read already used by EXO-8.2. |
| EXO | Outlook add-in install restricted | CIS 6.3.1 | `Get-RoleAssignmentPolicy` (assigned `My Custom Apps`, `My Marketplace Apps`, `My ReadWriteMailbox Apps` roles) **[Unverified]** role names | EXO | |
| EXO | Personal accounts in Outlook disabled | CIS 6.3.2 | `Get-OwaMailboxPolicy` **[Unverified]** property name; not read here | EXO | Mark unverified until the property is confirmed. |
| EXO | Contact folders not shared with all domains | MS.EXO.6.1v1 | `Get-SharingPolicy` `Domains` | EXO | EXO-10.1 covers calendars only. |
| DEF | Strict preset applied to priority accounts | CIS 2.4.2 | `Get-EOPProtectionPolicyRule`/`Get-ATPProtectionPolicyRule` (already collected) joined to priority-account tags (DEF-4.4 data) | MDO P2 for tags | Data already collected; evaluator only. |
| DEF | Safe Links scans download links, click tracking on | MS.SECURITYSUITE.7.2v1/7.3v1 | `Get-SafeLinksPolicy` `ScanUrls`/`DeliverMessageAfterScan`, `TrackClicks` (already collected) **[Unverified]** that DEF-1.2 does not already judge these; read the evaluator first | MDO P1 | Possibly a component of DEF-1.2, not a new control. |
| DEF | Domain impersonation for owned domains | MS.SECURITYSUITE.2.2v1 | `Get-AntiPhishPolicy` `EnableOrganizationDomainsProtection` (collected) | MDO P1 | Possibly a component of EXO-1.5. |
| PVW | DLP enabled for Teams | CIS 3.2.2 | `Get-DlpCompliancePolicy` `TeamsLocation`, `Mode` (collected by Purview collector) | E3+/BP | Evaluator only. DEF-4.1 judges "all key workloads"; a Teams-specific verdict may be a component. |
| PVW | DLP for Copilot users | CIS 3.2.3 | Same cmdlet, Copilot location **[Unverified]** location property name | E5 Compliance | Overlaps PPL-3.2; resolve as citation first. |
| AAD | MFA for admin roles (CA) | CIS 5.2.2.1 | `GET /identity/conditionalAccess/policies` (collected) | P1 | Check AAD-1.3 first: it may already be a superset; if so cite, do not add. |
| AAD | Managed device required for sign-in / for security-info registration | CIS 5.2.2.9, 5.2.2.10; MS.AAD.3.8v1 | CA policies (collected); `userAction` `urn:user:registersecurityinfo` | P1 + Intune | AAD-2.3 may cover 5.2.2.9; 5.2.2.10 is new. |
| AAD | Intune enrollment sign-in frequency every time | CIS 5.2.2.11 | CA policies (collected) | P1 | |
| AAD | Periodic reauthentication for all users | CIS 5.2.2.13 | CA `sessionControls.signInFrequency` | P1 | AAD-10.4 covers admins/guests only. |
| AAD | Authentication transfer blocked | CIS 5.2.2.17 | CA `conditions.authenticationFlows.transferMethods` https://learn.microsoft.com/graph/api/resources/conditionalaccessauthenticationflows **[Unverified]** URL | P1 | |
| AAD | Exclusionary geographic CA | CIS 5.2.2.15 | CA + named locations (collected) | P1 | |
| AAD | Guest invitations to allowed domains only | CIS 5.1.6.1; MS.AAD.8.3v1 | `GET /legacy/policies` B2BManagementPolicy **[Unverified]**; Graph `crossTenantAccessPolicy` does not carry the domain allow list | Free | If no GA Graph read exists, advisory. |
| AAD | App certificate lifetime limit | CIS 5.1.5.6; MS.AAD.5.7v1 | `GET /policies/defaultAppManagementPolicy` (`keyCredentials` `certificateLifetime`) | Workload ID Premium for enforcement **[Unverified]** | Extends AAD-14.1/AAD-17.x data. |
| AAD | PIM approval for Privileged Role Administrator | CIS 5.3.5 | `roleManagementPolicies` (collected for GA) | P2 | Generalize AAD-3.5's reader, one function. |
| AAD | Access reviews for guests | CIS 5.3.2 | `GET /identityGovernance/accessReviews/definitions` (collected for AAD-8.2) | P2 / ID Governance | |
| AAD | GA / privileged role activation alerts | MS.AAD.7.8v1/7.9v1 | `roleManagementPolicies` notification rules (collected) | P2 | Different from AAD-8.1 PIM security alerts. |
| AAD | Finer-grained roles instead of GA | MS.AAD.7.2v1 | Role assignments (collected) | Free | ScubaGear's own rule is a ratio heuristic; adopt only with its documented threshold. |
| AAD | Password hash sync for hybrid | CIS 5.1.8.1 | `GET /organization` `onPremisesSyncEnabled` + `GET /directory/onPremisesSynchronization` features **[Unverified]** | Free | NotApplicable on cloud-only tenants. |
| AAD | On-prem password protection | CIS 5.2.3.3 | Directory setting "Password Rule Settings" `EnableBannedPasswordCheckOnPremises` (already read, per alignment doc) | P1 | Evaluator only. |
| AAD | Authentication methods migration complete | MS.AAD.3.4v1 | `GET /policies/authenticationMethodsPolicy` `policyMigrationState` | Free | |
| AAD | Admin licenses with reduced footprint | CIS 1.1.4 | `AAD-Users` license assignments + role members (collected) | Free | Evaluator only. |
| M365 admin | Idle session timeout | CIS 1.3.2 | `GET /policies/activityBasedTimeoutPolicies` | Free | |
| M365 admin | Forms internal phishing protection, third-party storage in M365 web, user-owned apps, Bookings, Sway | CIS 1.3.4, 1.3.5, 1.3.7, 1.3.8, 1.3.9 | Bookings: `Get-OrganizationConfig` `BookingsEnabled` + OWA policy. Forms/Sway/user-owned apps: `GET /admin/...` beta settings **[Unverified]**; no GA v1.0 read confirmed | — | Bookings automatable; the rest advisory until a GA read is confirmed. |
| PPL | Non-default environments have a DLP policy | MS.POWERPLATFORM.2.2v1 | Power Platform admin API (collected by PPL collector) | — | |
| PPL | Share with everyone disabled; CSP enforced; IP firewall | MS.POWERPLATFORM.6.1v1, 4.1v1, 3.2v1 | BAP tenant settings / environment settings **[Unverified]** endpoints | Managed Environments for some | |
| Fabric / Power BI (new workload or PPL sub-area) | CIS 9.1.1–9.1.12; MS.POWERBI.1.1–7.1 | `GET https://api.fabric.microsoft.com/v1/admin/tenantsettings` (Tenants – List Tenant Settings, https://learn.microsoft.com/rest/api/fabric/admin/tenants/list-tenant-settings) | Fabric administrator role, read-only admin API scope | 12 CIS + 8 SCuBA items from one GET. Highest coverage per unit of work. Needs a new token audience and owner decision on a new workload prefix (see §4 for what a new prefix touches). |
| TMS | Meeting recording disabled; event recording not "always"; internal auto-admit | MS.TEAMS.1.6v1, 1.7v2, 1.4v1 | `Get-CsTeamsMeetingPolicy`, `Get-CsTeamsEventsPolicy` (collected) | — | TMS-5.5 covers default-off; 1.6 is stricter. Owner decision. |
| TMS | App install restricted to approved apps | MS.TEAMS.5.1v2/5.3v2 | `Get-CsTeamsAppPermissionPolicy` / app-centric management **[Unverified]** read under app-centric model | — | |
| SPO | Public M365 groups managed | CIS 1.2.1 | `GET /groups?$filter=visibility eq 'Public'` | Free | Named list; "approved" cannot be read → evaluator lists, Partial only with owner rule. |
| Logging | Security logs to SOC | MS.AAD.4.1v1 | `GET /monitoring/...` diagnostic settings live in Azure Resource Manager (`microsoft.aadiam/diagnosticSettings`) **[Unverified]** | Azure subscription | Out of Graph; PVW-3.1 overlaps. Advisory. |
| AI | Risky AI agents blocked | MS.AAD.9.1v1 | **[Unverified]** API not identified | — | Advisory until a read exists. |

### 1c. Advisory only (`NotApplicable`, cited, never Satisfied)

CIS Manual items with no confirmed GA read: 5.1.2.1 per-user MFA (beta `authentication/requirements` per user exists **[Unverified]**; would be a named list, not advisory, if adopted), 5.1.2.4, 5.1.2.5, 5.1.2.6, 5.1.3.2, 5.1.3.3, 5.2.4.3–5.2.4.5, 2.4.5 AIR; ScubaGear manual items MS.SECURITYSUITE.2.3v1 (key suppliers: intent not readable), 3.3–3.5 (DLP action intent), MS.EXO.4.3/4.4 (agency contacts: federal-only). Advisory controls must cite their source so they land in the scope "not assessed" bucket (principle 3).

## 2. DO NOT ADD

| Candidate | Reason |
|---|---|
| Firewall, switch, AP, VPN, 800-171 3.13.x boundary checks | Network equipment is out of scope (CLAUDE.md, Environment). |
| Anything needing `Set-*`, POST/PATCH (other than the documented CA What-If), "auto-fix" or test-send probes (e.g. sending a test phish to prove Direct Send rejection) | Read-only without exception; write belongs in `Apply-TPBaseline.ps1`. |
| MS.EXO.4.3v1 (`reports@dmarc.cyber.dhs.gov` in rua) | Federal-agency-only; scoring it would fail every MSP client. Cite as not applicable in the BOD view only. |
| A second DMARC / external forwarding / legacy-auth / audit-log control | Duplicates DNS-1.3, EXO-1.3/6.1/7.1/7.2, AAD-1.1, PVW-1.1. Tighten and cite instead (§1a). |
| "Policy exists" checks (e.g. "a DLP policy named Copilot exists", "a CA policy named Block legacy") | Violates principle 7 (judge-what-is-audited). |
| Secure Score sub-scores as controls | AAD-13.1 already reports Secure Score; re-scoring Microsoft's opinion double-counts. |
| Sign-in-log heuristics (impossible travel, anomalous volume) as baseline controls | Heuristic; belongs in sign-in triage / Email-IR (`SIGNIN-*`), not `controls.json`. |
| "Approved" anything (approved public groups, approved apps, approved partners) scored Satisfied/Gap without a declared list | Approval is not in the tenant; would be a guess. Named list + Partial/advisory per owner rule. |
| Beta-only Graph reads as Satisfied evidence without a shape fixture | Principle 6; beta shapes change. Allowed only with a raw-shape fixture and a NotApplicable path on error. |
| Counting controls in prose (e.g. "we now cover 160/160 CIS") | DocAccuracy rule; read counts from the catalog. |
| Admin-center UI-only settings (LinkedIn connections, KMSI) scored from a guessed Graph property | Not-read-is-not-a-pass; keep advisory until a documented property exists. |

## 3. Pester test gaps

Method: grep of every `EvaluatorFunction` name and quoted `ControlId` across `Testing/**/*.ps1`. Generic suites (`TP.EvaluatorResilience`, `TP.EvaluatorWiring`, `TP.EvaluatorHonesty`, `TP.FalsePassPaths`) iterate evaluators broadly, so "no named test" means no control-specific behavior test, not zero coverage.

### 3a. Controls with no control-specific test (16)

EXO-1.7 `Test-TPControlEXOHonorDMARC`; AAD-4.2 `Test-TPControlAADExternalCollab`; AAD-8.1 `Test-TPControlAADPIMAlerts`; DEF-2.4 `Test-TPControlDefenderQuarantine`; DEF-2.5 `Test-TPControlDefenderHCSpam`; DEF-2.6 `Test-TPControlDefenderBulkThreshold`; DEF-3.1 `Test-TPControlDefenderUnauthSender`; DEF-3.2 `Test-TPControlDefenderViaTag`; SPO-2.3 `Test-TPControlSPOAppsFromStore`; SPO-4.1 `Test-TPControlSPODepartedUserRetention`; TMS-2.8 `Test-TPControlTeamsPSTN`; TMS-4.2 `Test-TPControlTeamsAnonymousStart`; PVW-3.2 `Test-TPControlPurviewEDiscovery`; PVW-3.3 `Test-TPControlPurviewComplianceScore`; INT-3.2 `Test-TPControlIntuneAppConfig`; PPL-2.1 `Test-TPControlPPLConnectorClassification`.

Priority: **AAD-4.2** — `docs/TP-CIS-M365-ALIGNMENT.md` records it scores Satisfied when `allowedToCreateTenants` is `$null` (a not-read value). Add a test that `$null` yields NotApplicable; it will fail today, which is the point (owner decides the fix). For the DEF-2.x/3.x group add, per control: Satisfied on the real `Get-HostedContentFilterPolicy`/`Get-AntiPhishPolicy` shape, Gap on the wrong value, NotApplicable when the property is absent, and in-force-policy selection (a disabled policy does not satisfy).

### 3b. Collectors without `SectionStatus`

`Collectors/EXO/Invoke-TPCollectDefender.ps1` (14 `try` blocks, 0 `SectionStatus`) and `Collectors/SharePoint/Invoke-TPCollectSharePoint.ps1` (0). DNS, Intune AppProtection and Intune EndpointSecurity have a single reference each. Under principle 1, any Defender evaluator that concludes Satisfied from an empty rule list (e.g. "no transport/ATP rule bypasses") cannot tell "none" from "read failed". Tests to add (after the collector change): per sub-query, throw in the mocked cmdlet → `SectionStatus.<x> = 'Failed'` → dependent evaluator NotApplicable with citations kept; and absent `SectionStatus` (replayed old JSON) keeps the previous verdict. Pattern to copy: `TP.PurviewSections.Tests.ps1`, `TP.SectionHonesty.Tests.ps1`.

### 3c. Truncated reads

`Truncated` appears only in CA, SignInEvidence, Users, Copilot, DistributionLists, IntuneDeviceCompliance and CopilotStudio collectors. Any new named-list control (§1b mailbox audit actions, public groups, admin licenses) needs a test that a truncated read can produce a Gap but never "no affected objects" Satisfied (principle 9).

### 3d. Unknown-license tests

`TP.LicenseGating.Tests.ps1` exists; for each new control in §1b add one row asserting that a license profile with no SKU data does not gate it out (principle 2 / 8, `docs/agent/licensing.md`).

### 3e. Not worth adding

- Tests that assert an evaluator calls `Add-TPFinding` N times, or mock internal helper call order (implementation-coupled).
- Tests that restate `controls.json` values (title, severity) — `TP.ControlLinks`/schema validation already cover shape.
- Per-control "returns NotApplicable when raw data is null" copies — `TP.EvaluatorResilience` covers that generically; add only where a control has a special path.
- Snapshot tests of whole HTML reports for new controls; `TP.HtmlReport`/`TP.ReportConsistency` own that.
- Tests that a hand-written count in prose matches — DocAccuracy owns it.

## 4. Google Workspace architecture notes

### 4a. Collection (read-only)

- Identity: a Google Cloud service account with domain-wide delegation, impersonating a super-admin or a custom read-only admin role, granted only `.readonly` scopes. **[Unverified]** whether the Policy API accepts delegated custom-role admins for every setting type; test per type.
- Scopes (read-only only): `https://www.googleapis.com/auth/cloud-identity.policies.readonly` (Policy API, confirmed above); Admin SDK Directory `admin.directory.user.readonly`, `admin.directory.domain.readonly`, `admin.directory.rolemanagement.readonly`, `admin.directory.group.readonly`; Reports `admin.reports.audit.readonly` **[Unverified]** each scope string not fetched in this session — confirm on the Admin SDK reference before use.
- The Policy API covers most ScubaGoggles items through setting types read on 2026-11-23, e.g. `security.two_step_verification_enforcement`, `security.less_secure_apps`, `security.session_controls`, `security.super_admin_account_recovery`, `security.advanced_protection_program`, `gmail.auto_forwarding`, `gmail.imap_access`, `gmail.pop_access`, `gmail.spoofing_and_authentication`, `gmail.email_attachment_safety`, `gmail.links_and_external_images`, `gmail.enhanced_pre_delivery_message_scanning`, `gmail.mail_delegation`, `gmail.per_user_outbound_gateway`, `gmail.email_spam_filter_ip_allowlist`, `drive_and_docs.external_sharing`, `drive_and_docs.drive_sdk`, `meet.safety_access`, `meet.safety_external_participants`, `calendar.primary_calendar_max_allowed_external_sharing`, `chat.external_chat_restriction`, `groups_for_business.groups_sharing`, `api_controls.unconfigured_third_party_apps`, `rule.dlp`, `rule.system_defined_alerts`, `sites.sites_creation_and_modification`.
- Policies are per OU/group with inheritance. **Parse-the-real-shape:** the collector must return every policy with its `policyQuery` (orgUnit, group, sortOrder) and the evaluator must judge the effective setting for every OU, not the root only (principle 7: who is actually protected). A root-only check is a false pass.
- DNS (SPF/DKIM/DMARC/MTA-STS) is provider-neutral: reuse `Collectors/DNS/Invoke-TPCollectDNSEmailRecords.ps1`; only the DKIM selector (`google._domainkey` default **[Unverified]**) and expected SPF include differ. Do not duplicate the DNS workload.
- Settings not in the Policy API (several ScubaGoggles items are checked from Reports API audit events — ScubaGoggles' own approach) are only as good as the audit window: an absent event is "unknown", never compliant (principles 1–2). Prefer Policy API; fall back to advisory.

### 4b. Code locations that would change

| Location | Change |
|---|---|
| `Config/schema/controls.schema.json` line ~50 | Add workload enum values. Recommended prefix family `GWS` plus product (e.g. `GWS` alone, or `GML`/`GDR`/`GMT`…). `Lib/Get-TPControlDefinitions.ps1:34` pattern `^[A-Z]{2,4}-\d{1,3}\.\d{1,3}$` already accepts 3–4 letters. Also consider a top-level `Platform` field (`M365`/`GWS`) rather than overloading `Workload`. |
| Hard-coded workload lists (violate principle 10 today): `Publishers/Publish-TPAssessmentHTML.ps1:159`, `Publishers/Publish-TPComplianceMatrix.ps1:418` (Python), `Publishers/Publish-TPRemediationScript.ps1:157`, `Testing/TP.Security.Tests.ps1:989` | Replace with one function reading the schema enum before adding GWS; otherwise a GWS control silently drops from the matrix or report ordering. |
| `TenantPosture.psm1` `$loadOrder`, `TenantPosture.psd1` `FunctionsToExport` | New `Collectors/GWS/`, `Evaluators/GWS*` files; exports. |
| `Lib/Connect-TPServices.ps1` | A separate `Connect-TPGoogleServices` (no Graph/EXO); an assessment is one platform per run. |
| `Invoke-TPAssessment.ps1`, `Invoke-TPBatchAssessment.ps1`, `Config/clients.json` | `-Platform` parameter; GWS client entries (customer ID, delegated admin, key reference — never the key in JSON). |
| `Lib/Get-TPTenantLicenseProfile.ps1` | GWS editions (Business Starter/Standard/Plus, Enterprise) via Enterprise License Manager API **[Unverified]** scope; unknown edition gates nothing. |
| `Lib/Get-TPAssessmentScope.ps1` (`ByWorkload`) | Must bucket M365 controls as "different platform" (not "not collected") on a GWS run, or the scope section lists 253 unassessed M365 controls. |
| `Lib/Get-TPCoverageScore.ps1` / maturity tier | Score per platform; never mix M365 and GWS controls in one denominator. |
| `Config/frameworks.json`, `Config/framework-baselines/` | Add `scubagoggles-ids-<version>.txt` and, if licensed, CIS GWS benchmark list; `TP.FrameworkAccuracy` pattern applies. `Config/bod-25-01-required.json` explicitly omits GWS rows today (see `docs/agent/views-and-reports.md`). |
| `docs/agent/` | New topic doc `google-workspace.md` and a topic-map line in CLAUDE.md. |
| `Testing/` | Fixtures with raw Policy API JSON (`policies.list` pages including `nextPageToken`), OU-inheritance cases, failed-page → `SectionStatus=Failed`. |

### 4c. Risks

- Domain-wide delegation is tenant-wide power; even read-only scopes expose all mail metadata via Reports. Document in SECURITY.md before any code.
- ScubaGoggles IDs carry versions (`v1`, `v2`); store them as the repo stores SCuBA IDs and pin the release read.

## Verification performed

- Inventory, uncited CIS list, unaligned SCuBA list, test grep: run locally against the working tree on 2026-11-23 (`pwsh` was not available in this environment; Python was used to parse JSON, so no Pester suite was run).
- Fetched: ScubaGoggles `gmail.md` and `commoncontrols.md` IDs and the baseline file list; Google Policy API supported-settings page and `policies.list` scopes; Microsoft Learn pages for `Get-ExternalInOutlook`, `Set-OrganizationConfig` (`RejectDirectSend`, MailTips parameters) and Fabric tenant settings.
- Not verified: CIS PDF audit procedures; every row marked **[Unverified]**.
