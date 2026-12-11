# Fresh read-only run and portal spot-checks

Nothing in this document has been performed. It says how to run the assessment read-only and
how to check what it reports against the tenant, so live validation can be claimed only after
someone has done it. Local tests and CI show the code does what the tests say; only a live run
shows it is right about a tenant.

## 1. Prepare

- Version: `main` at or after the merge of PR #106 (the detection-accuracy, report-site and incident-response changes this runbook validates).
- Use a workstation with PowerShell 7, the Microsoft Graph and Exchange Online modules, and (for SharePoint) the SharePoint Online Management Shell. The assessment is read-only: it makes no change to the tenant.
- Decide, and do not invent, the organizational standards the tool cannot know. Until you supply them, the controls that need them report that component **not assessed**:
  - the monitoring mailbox: `-MonitoringAddress alerts@your-domain.com` (or `MonitoringAddresses` in `Config/clients.json`)
  - the approved NRG lists in `Config/tp-standards.json` (DMARC reporting address, blocked file types, priority users, required Conditional Access templates) and `Config/asr-required-rules.json`
- Client results JSON is sensitive and is never committed.

## 2. Run

```powershell
./Invoke-TPAssessment.ps1 -TenantDomain <tenant>.onmicrosoft.com -IncludeSharePointShell `
    -BaselineTier Standard -ThirdPartyEDR '<product if not Defender>' `
    -MonitoringAddress <address if approved>
```

Optional independent scan on the same tenant, for comparison only:
`Invoke-SCuBA -ProductNames * -M365Environment commercial -OutPath <folder>` (ScubaGear 2.0.0).

The run also writes its run log, `.\output\run-<timestamp>-<id>.jsonl` (`DEPLOYMENT.md`, "The run log"). Check that each `collector.end` duration matches the console line for that collector, that `run.end` holds the exit code the process returned, and that the file names no tenant, account or exception text.

Build the report site from the results JSON the run wrote (connects to nothing):

```powershell
./New-TPReportSite.ps1 -ResultsPath .\output\<tenant>-<timestamp>-results.json `
    -OutputPath .\output\site -ScubaResultsPath <folder>\ScubaResults.csv   # or ScubaResults_<id>.json
```

## 3. Spot-check method

For each row: read the finding's Detail, find the same setting in the portal or PowerShell, and
record what you see. A mismatch is an investigation first. Rule out, in order: collection time,
scope (the signed-in account, a `-Skip` flag, an unread section named in the Detail), policy
precedence, an NRG standard that is not approved, and only then a detector defect. For a defect,
keep the raw collector output, the Detail and the portal value, and add a failing test before any
code change.

## 4. Rows changed by this PR (check these first)

| Control | What the finding should say | Where to look |
|---|---|---|
| AAD-1.1 | Blocked by the policies named; any account excluded from every qualifying policy is named as an exception; a policy whose application scope is None is not credited | Entra > Protection > Conditional Access: each policy's Users, Target resources, Conditions, Grant |
| AAD-11.1 | Device code flow blocked for all users on all applications, or the exclusions named | Conditional Access policy with Authentication flows = Device code flow |
| AAD-1.2 | MFA enforcement, registration and (separately, AAD-1.3) phishing resistance stated apart; exclusions across policies named | Conditional Access; Entra > Protection > Authentication methods > Activity (registration) |
| AAD-1.3 | Strength judged from the authentication strength's allowed methods; role coverage against this tenant's privileged roles | Entra > Protection > Authentication methods > Authentication strengths |
| DEF-2.1 | Preset on, who it covers, who is excluded and what they fall back to | Defender portal > Email & collaboration > Policies & rules > Threat policies > Preset security policies (Manage protection settings) |
| DEF-4.1 / DEF-4.2 / PVW-3.4 | Only enforcing (On) DLP policies counted; a policy in test mode reported, not credited | Purview > Data loss prevention > Policies (Mode) and each rule's conditions and actions |
| DNS-1.3 | Observed record stated; NRG baseline judgment; reporting address judged only against an approved NRG address | `Resolve-DnsName -Type TXT _dmarc.<domain>` |
| AAD-11.5 | A policy with Customize continuous access evaluation = Strict enforcement is named; with none, a Gap; never a Gap when the beta read failed | Entra > Protection > Conditional Access: each policy's Session > Customize continuous access evaluation |
| PPL-3.5 | A retention policy on Microsoft Copilot experiences is credited; confirm `Get-AppRetentionCompliancePolicy` returns `Applications` with `User:M365Copilot` | Purview > Data lifecycle management > Retention policies (Locations); `Get-AppRetentionCompliancePolicy \| Format-List Name,Enabled,Applications` |
| TMS-1.1, TMS-2.7, TMS-4.3 | `Get-CsExternalAccessPolicy` returns `CommunicationWithExternalOrgs`, `AllowedExternalDomains` and `BlockedExternalDomains` for every instance; confirm their returned shape and the MicrosoftTeams module version that returns them (an absent value reads "not returned") | Teams admin center > Users > External access > Policies |
| PPL-1.1 | A tenant isolation rule for tenant `*` is read with its directions; confirm the admin API returns `direction.inbound` / `direction.outbound` | Power Platform admin center > Security > Identity and access > Tenant isolation |
| PPL-1.2 | Each DLP policy's environment scope (`environmentType`) is read; confirm the v2 policies API returns `AllEnvironments` / `OnlyEnvironments` / `ExceptEnvironments` | Power Platform admin center > Security > Data and privacy > Data policies (Scope column) |
| DEF-6.4 | Zero-hour auto purge for Teams is read (no longer "not assessed" on a live run) | Defender portal > Email & collaboration > Policies & rules > Threat policies > Teams protection |
| DEF-2.2, DEF-2.3, EXO-1.5, INT-1.5, AAD-6.2, AAD-2.1 | Verified components kept; approved-list components not assessed until approved | The setting each Detail names |
| TMS-2.6 | Scheduling on with guests is a Gap naming up to five teams with their guest counts; with no guest in any team read it passes, naming the number of teams read; a team refused or beyond the cap is unread, never "no guests" | Teams admin center > Teams > Manage teams (each team's Members and guests count); Teams admin center > Meetings > Meeting policies (Allow channel meeting scheduling) |
| INT-4.2 | Turned on by the Account protection or settings-catalog policy named, with whom it reaches; Partial when only groups, exclusions or filters; not assessed when the tenant-wide policy is Disabled and no policy turns it on | Intune > Endpoint security > Account protection (each policy's Use Windows Hello For Business and Assignments); Devices > Enrollment > Windows > Windows Hello for Business |
| AAD-10.1 | Context only (the verdict is unchanged): users Identity Protection lists as `atRisk` or `confirmedCompromised`, counted by `riskLevel` from `riskyUsers?$select=riskLevel,riskState&$top=500`. Confirm what a tenant without Entra ID P2 returns (Learn does not say: an error is `Failed`, but an empty list would read as zero counts), that `$select` with only these two properties is accepted, how `@odata.nextLink` pages at 500, and what `riskLevel` `hidden` means; also confirm a run does not draw 429s on the one-request-per-second limit with the pacing used | Entra > Protection > Identity Protection > Risky users; `GET /v1.0/identityProtection/riskyUsers` |
| AAD-13.1 | Context only (the verdict is unchanged): the Secure Score control profiles the tenant set to `ThirdParty` or `Ignored`, counted from each profile's latest `controlStateUpdates` entry. Confirm the casing `state` comes back in (Learn writes both `ThirdParty` and `thirdParty`; compared case-insensitively), that `updatedDateTime` is returned on every update (several updates with none leave a profile's state unknown), whether the list pages with `@odata.nextLink` (not documented), and that Global Reader can make the read (Learn's Entra roles page says Global Reader cannot see Secure Score in the Defender portal) | Defender portal > Secure Score > Recommended actions (Status); `GET /v1.0/security/secureScoreControlProfiles` |
| AAD-6.2 | A custom permission grant policy judged from its condition sets; confirm the v1.0 `permissionGrantPolicies` list returns `includes` and `excludes` expanded (Learn says they are expanded on GET) with every documented condition-set field, and that it never returns the beta-only `certifiedClientApplicationsOnly` (read as unknown). With no custom policy assigned, expect the section `NotRun` (nothing to read) and nothing else to change | Entra > Enterprise apps > Consent and permissions > User consent settings; `GET /v1.0/policies/permissionGrantPolicies` |
| AAD-5.1 | SSPR inferred from each member non-admin user's `isSsprEnabled`; confirm `userRegistrationDetails` returns `isSsprEnabled`, `isSsprRegistered` and `userType` on every row, and what it returns on a tenant without Entra ID P1 or P2 (an error, or rows without the flag; Microsoft does not document it). Expect Satisfied with All, Partial with Selected, Gap with None, allowing for the report's 36-hour lag | Entra > Protection > Password reset > Properties; Entra > Protection > Authentication methods > User registration details |
| AAD-8.1 | Each of the four alerts (stale accounts, unused roles, roles assigned outside PIM, too many Global Administrators) named enabled or disabled, matching the portal; active alerts listed with incident counts. In the results file, `PIMAlertConfigurations` under `AAD-PIMSchedules` holds a row per alert with a non-empty `AlertType`: confirm `@odata.type` comes back with `$select=id,alertDefinitionId,isEnabled` (or that the ID still ends in the documented suffix, for example `_StaleSignInAlert`), that `isEnabled` is a boolean, and that a tenant which never opened PIM alerts returns all seven configurations rather than none | Entra admin center > ID Governance > Privileged Identity Management > Microsoft Entra roles > Alerts (and > Settings) |
| AAD-10.3 | Each emergency access account named in an enabled Defender XDR custom detection rule, Microsoft Sentinel analytics rule or Azure Monitor log search alert rule (with an action group), or the finding says which are not and which surface was not read. Confirm `security/rules/detectionRules` returns `status` and `queryCondition.queryText` with `$select=id,displayName,status,queryCondition`, how many rules a page holds and whether `@odata.nextLink` is returned (the read stops at five pages), and, with a delegated Security Reader or Global Reader, whether rules on workloads that account cannot read are left out of the list. For the Azure surfaces, the points in the Azure Resource Manager paragraph below; a rule the portal shows that the finding does not name, or the reverse, is the first thing to report | Defender portal > Investigation & response > Hunting > Custom detection rules (each rule's query and status); Microsoft Sentinel > Analytics (each rule's type, status and query); Azure portal > Monitor > Alerts > Alert rules (signal type Log search, status, action groups) |
| PVW-3.1 | Satisfied only when a workspace onboarded to Microsoft Sentinel has the Microsoft 365 data connector of this tenant with Exchange, SharePoint and Teams all connected; otherwise not assessed, as manual review when every list was read, and the Detail says the connector carries Exchange, SharePoint/OneDrive and Teams audit records only. Confirm the dataConnectors list returns `kind` `Office365` with `properties.tenantId` and `properties.dataTypes.exchange/sharePoint/teams.state` for a connector set up in the portal, and that a data type switched off reads `Disabled` | Microsoft Sentinel > Configuration > Data connectors > Microsoft 365 (formerly, Office 365) > Open connector page (the data types connected) |
| INT-2.1 | Context only (the verdict and score are unchanged): in an app-only or managed-identity run, how many Windows devices Defender for Endpoint lists as onboarded and active, of how many Windows devices and of how many devices in all; in an interactive run, "not read" because the API needs an app-only or managed-identity sign-in. Compare the counts with the portal's device inventory (the counts include every device Defender has seen in its retention period, discovered devices too) | Defender portal > Assets > Devices (Onboarding status, Health state, OS platform); `GET https://api.security.microsoft.com/api/machines` |

**TMS-2.6 reads team guest membership from Graph, unverified live.** The collector lists Teams-enabled groups with `GET /v1.0/groups?$filter=resourceProvisioningOptions/Any(x:x eq 'Team')&$select=id,displayName&$top=999` and reads each team's members with `GET /v1.0/groups/{id}/members?$select=id,userType&$top=999`, with no `ConsistencyLevel` header: the group filter is a default (not advanced) query, and the List group members page requires the header only for `$search`, `$filter`, `$orderby` or a cast, although one line of that page also mentions `$select`. On the first live run, open the results file and confirm, under `RawData.Teams.Data`: that `SectionStatus.TeamGuestMembership` is `Collected` and, in `TeamGuestMembership`, that no `FailuresByStatus` entry is `400` (a 400 would mean the members read needs `ConsistencyLevel: eventual`); that `TeamsListed` matches the team count in the Teams admin center (a difference is the unused old teams without the `Team` value, or a filter that behaves differently from the documentation); that no team counts in `TeamsUnresolved` (each member returns `userType`, and an object that is not a user returns `@odata.type`); and that a team known to have guests is in `Examples` with the guest count the admin center shows. If the tenant has a hidden-membership group with a team, confirm whether its member read is refused with 403 (counted unread) or answered. Confirm, on a run that records a failed read, that the exception text carries only the HTTP status and Graph error code (`Format-TPGraphError`): the status code and error code are read from the exception the Microsoft Graph PowerShell SDK throws, whose shape is not documented. Throttling is left to the SDK's own retry handler (`Get-MgRequestContext`), so a 429 that reaches the collector is one the SDK gave up on.

**Exchange and Purview sessions are now opened with `-CommandName` (read cmdlets only).** On the first live run after this change, open the results file and confirm that no Exchange, Defender or Purview section is `Failed` with "is not recognized" or "is not available" that collected before; that the connection banner and the Purview sections (retention policies, communication compliance, labels, DLP, information barriers) still collect; and, with both sessions connected, that PVW-1.1 reads the Exchange Online `UnifiedAuditLogIngestionEnabled`. Microsoft does not say what `-CommandName` does with a listed cmdlet the account's roles do not grant; check that the connection still succeeds when one is missing.

Also re-check the controls the last live run flagged: EXO-1.6, EXO-1.1, DEF-3.4, EXO-3.3, INT-2.2,
INT-1.1, DEF-2.3. INT-1.5's and INT-2.2's Settings Catalog parsers have not been verified live: on the first run with an Intune Antivirus policy, open the results file and confirm `AvSettingValues` on the policy under `Intune-EndpointSecurity` holds a definition id ending in each benchmark node, the Defender CSP settings (`hideexclusionsfromlocalusers`, `enablefilehashcomputation` and others) included, and that INT-1.5 names no setting as not set that the Intune portal shows configured. For INT-2.2, open the results file and confirm each `AsrRuleModes` key under the assigned ASR policies contains its rule's `Id` from `Config/asr-required-rules.json`: fourteen of the seventeen ids are name fragments (for example `adobereader`, `psexec`, `ransomware`) chosen without a published Graph sample, and a fragment that matches nothing reports a configured rule as NotConfigured.

INT-4.2's read of Use Windows Hello For Business has not been verified live. On the first run with an assigned Windows Account protection or settings-catalog policy that sets it, open the results file and confirm, under `Intune-EndpointSecurity`: that `WindowsHelloSettingPolicies` lists the policy with `WhfbValue` On or Off as the Intune portal shows it (the definition id is matched by its lower-cased CSP path, `^(device|user)_vendor_msft_passportforwork_..._policies_usepassportforwork$`, and the value by a `_true` or `_false` ending; Microsoft publishes no sample of either, so a policy listed as `Unread` with `UnrecognizedValue`, or a configured policy missing from the list, means the pattern is wrong); that `WindowsHelloPoliciesRead` counts the assigned Windows Account protection, settings catalog and security baseline policies whose settings were read in full (an Account protection policy's settings are read with `GET beta/deviceManagement/configurationPolicies/{id}/settings`); and that `Assignment` reads an all-users or all-devices assignment without a filter as `Unfiltered` (Graph returned `deviceAndAppManagementAssignmentFilterType` = `none`), not `FilterUnread`. Also note whether the legacy Identity protection profile (`windowsIdentityProtectionConfiguration`, documented in beta only) appears among the v1.0 `deviceConfigurations` the run lists; INT-4.2 does not read it either way.


The Defender for Endpoint device read (INT-2.1 context, `DefenderEndpoint-Devices`) has not been run against a tenant; every point below is unverified. On the first app-only run, and on the first managed-identity run, open the results file and confirm, under `RawData.DefenderEndpoint-Devices.Data`:
- the token: `SignInMode` is `AppOnly` (or `ManagedIdentity`) and `SectionStatus.Machines` is not `Failed` with "no token". App-only builds an MSAL confidential client from the Graph sign-in's `CertificateThumbprint` as `Get-MgContext` reports it (confirm it is populated in a certificate run) and asks for `https://api.securitycenter.microsoft.com/.default`; a managed identity calls `$env:IDENTITY_ENDPOINT` with `resource=https://api.securitycenter.microsoft.com&api-version=2019-08-01` (confirm the endpoint's shape, with or without a query of its own). Confirm what `Get-MgContext` reports for a managed identity (`AuthType`, `TokenCredentialType`): either one reading `ManagedIdentity` is taken as one; otherwise `AuthType` `AppOnly` is taken as a certificate sign-in, and any other value as unknown (the section is `Failed` and no token is requested);
- the permission: the WindowsDefenderATP service principal is found by `Grant-TPManagedIdentityAccess.ps1` and `Register-TPTenant.ps1` under the display name `WindowsDefenderATP` with `appOwnerOrganizationId` `f8cdef31-a31e-4b4a-93e4-5f571e91255a`, and has an application role with value `Machine.Read.All`. Microsoft does not publish its application ID or say when the service principal exists, so also note what a tenant without Defender for Endpoint shows (the scripts then warn and leave the permission out). Microsoft also owns some of its applications from its corporate tenant (`72f988bf-86f1-41af-91ab-2d7cd011db47`, Learn, "Verify first-party Microsoft applications in sign-in reports"); if `WindowsDefenderATP` is owned from there, the scripts report it as not found rather than granting to it, and the owner check needs that tenant added;
- the counts: `Counts.Total`, `ByOnboardingStatus`, `ByHealthStatus`, `Windows` and `WindowsOnboardedActive` against the portal. `onboardingStatus` and `healthStatus` are compared ignoring case (Learn writes `onboarded` in lower case); any count under `Other` is a value outside the documented set. `Windows` counts `osPlatform` values starting with `Windows`;
- paging: the read asks for `$top=10000&$skip=<n>` and stops at the first page shorter than 10,000. On a tenant with more than 10,000 devices, confirm the second page continues the first (`PagesRead` 2 or more, `Counts.Total` equal to the portal's count) and say whether a `$skip` past the end returns an empty page or a 404 (a 404 after the first page is recorded as `Truncated`, lower bounds, because Microsoft does not document it). Note whether any page carries `@odata.nextLink` (`NextLinkSeen`): it is not followed, and on a short page it makes the read `Truncated`;
- 404: on a tenant with no device seen recently, `NoDevicesInRetention` is `$true` and INT-2.1 says so, never zero devices;
- 403 `DisabledFeature`: on a tenant without Defender for Endpoint (or with it not provisioned), note the status and code the read gets. The tool reports `DisabledFeature` as "not provisioned or not licensed (unverified mapping)"; Microsoft documents the code only as "Tenant feature isn't enabled". Any other 401 or 403 should name `Machine.Read.All`.

The Azure Resource Manager read (AAD-10.3 and PVW-3.1, `Azure-Monitoring`, `Invoke-TPCollectAzureMonitoring`) has not been run against a tenant; every point below is unverified. Assign the custom role in `Onboard/TenantPosture-AzureMonitoringReader.json` first (`docs/prerequisites/permissions.md`), then open the results file and confirm, under `RawData.Azure-Monitoring.Data`:
- the token, in each sign-in mode: `SignInMode` matches the run and `SectionStatus.Subscriptions` is not `Failed` with "no token". A delegated run asks for `https://management.azure.com/.default` through the same MSAL public client as the Power Platform read; say whether it prompted. App-only needs no API permission on the app beyond the role (Learn describes only the role assignment); confirm no consent error appears;
- GDAP: in a delegated run by a partner account, whether the subscriptions of a customer's CSP subscription are listed through the Admin Agents group (Partner Center, "Workloads supported by GDAP", says Azure access goes that way; it is not verified for this read), and what a customer with no CSP subscription returns (expected: an empty list, reported as "Azure is not visible to this sign-in");
- the subscription list: `Counts.SubscriptionsReturned` and `SubscriptionsInTenant` against the portal's Subscriptions blade for the same account, and that `tenantId` is returned on every row (a row without it is counted, never read);
- the onboarding state: for a workspace without Microsoft Sentinel, whether `onboardingStates` returns an empty list (read as not onboarded) or an error (a 404 is read as unknown, so the workspace is reported as not read in full); Learn documents neither, nor a `nextLink` on this list (one is not followed and the state is unknown);
- the rule kinds: whether the 2025-09-01 `alertRules` list returns near-real-time (`NRT`), threat intelligence or anomaly rules, and under which `kind`. Only `Scheduled` is credited; any other kind is counted under `SentinelRuleKinds` and named in the finding, never credited. Likewise whether the 2021-08-01 `scheduledQueryRules` list returns rules created as `SimpleLogAlert` in a newer version, and whether `kind` is returned at all (a rule without it is read as `LogAlert`, the documented default);
- the Azure Monitor action groups: a rule with no action group returns `actions.actionGroups` as an empty list (read as notifying no one) or leaves `actions` out (read as not returned, so the rule is not decided); confirm which;
- paging: whether a list's `nextLink` keeps the same path and carries `api-version` (a link that does not is not followed and the list is `Truncated`);
- throttling: whether a large tenant draws HTTP 429 (not retried; the section is `Failed` with "throttled"); Learn's Azure Resource Manager limits were not checked against the number of reads (one subscription list, then per subscription a workspace list and a rule list, then per workspace up to three reads);
- the connector: the points in the PVW-3.1 row above, and whether a Microsoft 365 connector can exist under another kind (only `Office365` is read).

## 5. Report back

Keep local validation, CI and live validation separate. For each spot-check: the control, what NRG
said, what the portal showed, and whether it is explained (time, scope, precedence, unapproved
standard) or a defect. Then rerun and reassess.

## 6. Comparison worksheet (one row per control, priority order)

Connect each row in this chain: ticket, intended setting, fresh evidence, NRG verdict, independent
result. Start with the controls this PR changed: Conditional Access scope and exclusions, preset
coverage, and DLP enforcement mode.

| Ticket | Control | Intended setting (who it covers) | Observed in the portal | NRG observed value | NRG verdict (verified / shortfall / not assessed) | Independent result (rule, strength) | Explained? | Defect? |
|---|---|---|---|---|---|---|---|---|
| | AAD-1.1 | Legacy authentication blocked for all users on all apps | | | | MS.AAD.1.1v1, SHALL | | |
| | AAD-11.1 | Device code flow blocked for all users | | | | MS.AAD.3.9v1, SHOULD | | |
| | AAD-1.2 / AAD-1.3 | MFA required for all users; phishing-resistant for admins | | | | MS.AAD.3.2v2, MS.AAD.3.6v1 | | |
| | DEF-2.1 | Preset applies to everyone, exclusions named | | | | no 2.0 equivalent | | |
| | DEF-4.1 / DEF-4.2 | DLP enforcing (Mode On) on Exchange, SharePoint, OneDrive, Teams; blocks named types | | | | MS.SECURITYSUITE.3.1v1, 3.2v1 | | |
| | DNS-1.3 | DMARC per the NRG requirement | | | | MS.EXO.4.2v1, SHALL (reject) | | |

"Explained" means the difference is collection time, scope, precedence, an unapproved NRG standard,
or two standards judging the same configuration differently. "Defect" means none of those apply: keep
the raw collector output and add a failing test before changing code.

What the fresh run must also show, because fixtures cannot: the collectors returned the evidence the
new checks need (preset exclusion identities, DLP rule `BlockAccess` and `EndpointDlpRestrictions`, whose
returned shape Microsoft does not document, antivirus settings, malware
`ZapEnabled`, and for Teams the `Get-CsOnlineUser -Properties` policy values, whose string or
`UserPolicyDefinition` shape and `Tag:` prefix the collector accepts either way, plus the
`TeamsMeetingBroadcastPolicy` and `TeamsEventsPolicy` property names; `SectionStatus.UserPolicyAssignments`
and the per-type `PolicyAssignments.Direct` entries show whether they were returned), and each report says what was and was not read. If a field is absent, the finding
should say "not read"; an absent field that reads as a pass is a defect.
