# AI readiness signals: what TenantPosture already reads (2026-12-11)

Dated research record for the AI readiness review (issue #427, on the map in issue #426). It describes the code on `main` at commit `7efe2d7` on 2026-12-11 and changes nothing: no control, score, scope or test. It is not a current-state document. Every reference is `file:line` on that commit. It states facts only and proposes no design.

Each signal is sorted into one of three kinds:

- **Read and kept**: the field is requested and stored in the raw data, so a saved results file carries it.
- **Read but discarded**: the field reaches the collector (requested, or returned inside a requested object) and is dropped or reduced to a count before the raw data is written. A saved results file cannot give it back; using it needs a collector change but no new permission.
- **Not read**: no code path requests it.

"Completeness" says how the read records that it finished: its `SectionStatus` values, a truncation flag, or nothing.

## Short answer

- **Per-user licensing is kept as SKU ids, not service plans.** `AAD-Users` keeps each member account's assigned SKU ids and how each was assigned. Per-user disabled plans and `assignedPlans` are not read anywhere. No list of Copilot-eligible base licenses exists in the code; the per-account review row says "Confirm" and leaves eligibility to a person.
- **Per-user Copilot assignment is read twice and kept once.** `M365Copilot` enumerates every user's licenses but keeps only counts. The per-user answer has to be rebuilt by joining `AAD-Users` SKU ids to the recognized Copilot SKUs, and the existing per-account code does that by part number only.
- **MFA registration is kept per user**, with tri-state flags, a `Truncated` flag and a `Failed` status that records a missing Entra ID P1 or P2 license.
- **No function computes, per user, whether Conditional Access enforces MFA.** Combined coverage (`Get-TPCAEffectiveCoverage`) is tenant-level and never resolves group membership. The What If simulation answers per user, but only for a sample of five accounts by default, for one browser sign-in to Exchange Online. Sign-in effectiveness reports observed single-factor successes, which is a bypass signal, not coverage.
- **A device's user is kept only for non-compliant devices.** The primary user of a compliant managed device is read and discarded, so "this person has a compliant device" cannot be shown from a saved file.
- **Service and shared account hints are partial.** Shared mailboxes are kept with their UPN; the Entra Connect sync account is recognized by a name pattern; last sign-in is kept only for guests and for members already inactive past 35 days.
- **Secure Score cannot give a category breakdown.** The latest score keeps at most 20 control scores, with their category; the control profiles are read in full but only their state counts and titles are kept; no code consumes the per-control rows.
- **Per service principal, the app-permission collector keeps app id, owner organization, type and enabled state, and the application permissions on three Microsoft resources.** Publisher verification, `appRoleAssignmentRequired`, assigned users and per-user delegated consents are not read. The tenant-wide delegated-consent rows keep the grant, but the app id and publisher returned by the lookup are discarded.
- **The AI use readiness review is an offline view over one full-run results file.** It refuses partial, quick and incident-response files, prints no deployment verdict while its blocker list is unapproved, and builds per-account rows only for up to 25 accounts the operator names.

## Per user

### License and service plans

| Signal | Kind | Where | Completeness |
|---|---|---|---|
| Assigned SKU ids per member account | Read and kept | `Collectors/AAD/Invoke-TPCollectAADUsers.ps1:103` (`AssignedSkuIds`), `:99` (`LicenseCount`) | `SectionStatus.Users` is `Collected` or `Truncated` at the 200-page cap (`:83`, `:115`). A failure of the `/users` read itself leaves `Users` at `NotRun` with `Success` false (`:57-60`, `:233-240`). |
| How each SKU was assigned (direct or group), group id dropped | Read and kept (SKU ids only) | `:30-45`, `:107`; `LicenseAssignmentSourcesRead` marks a file that carries it (`:126`) | Same as the user list. |
| Population | Read and kept | `$filter=userType eq 'Member'` (`:74`): guests are not in `AAD-Users`. Disabled members are included, with `AccountEnabled` tri-state (`:96`). | |
| Per-user disabled service plans (`assignedLicenses.disabledPlans`) | Read but discarded | `assignedLicenses` is selected (`:74`); only each `skuId` is kept (`:103`) | |
| `assignedPlans`, `provisionedPlans` | Not read | No match for either name under `Collectors/`, `Lib/` or `Evaluators/` | |
| Tenant SKU catalog: part number, SKU id, service plan names | Read and kept | `Collectors/AAD/Invoke-TPCollectAADInventory.ps1:69-79` | `SectionStatus.SubscribedSkus` `Collected` / `Failed` (`:79`, `:81`). Only SKUs with `capabilityStatus` `Enabled` or `Warning` are kept (`:72`); only service plans with `provisioningStatus` `Success` are kept, as names (`:76`). Service plan ids, suspended SKUs and seat counts are discarded here. |
| Which user holds which service plan | Not stored; derivable | `Evaluators/Test-TPControlPurview.ps1:612-620` (PVW-4.1) joins `AssignedSkuIds` to the SKU catalog's plan names | The join cannot see a plan disabled for one user (above). |
| An "eligible license" for Copilot | Not in the code | No eligible-SKU list exists. `Lib/Get-TPAiUseReview.ps1:1259` reports the named base licenses as `Confirm`: "This review does not judge eligibility". The only eligibility text is the Copilot Chat vendor note, `Lib/Get-TPCopilotLicensingState.ps1:35-47`. | |

### Copilot assignment

| Signal | Kind | Where | Completeness |
|---|---|---|---|
| Recognized Copilot SKUs (id, part number, prepaid and consumed units) | Read and kept | `Collectors/AI/Invoke-TPCollectM365Copilot.ps1:122-166`; recognition by part number, service plan name or service plan id (`:139-153`) | `SectionStatus.Licensing` `Collected` / `Failed` (`:185`, `:189`). Each count is a measurement with `Complete` / `Incomplete` / `NotRead` (`Lib/Get-TPCopilotLicensingState.ps1:22-33`). |
| Every user's `assignedLicenses`, guests included | Read but discarded (counts kept) | `Invoke-TPCollectM365Copilot.ps1:206` reads `id,assignedLicenses,userType,accountEnabled`; `:250-309` reduce it to `AssignedUsers` and `AssignedEnabledMembers` counts | `SectionStatus.Users` `Collected` / `Truncated` / `Failed` (`:222`, `:235`), with `UserEnumeration` stop reason, duplicates, rows without id and unknown `accountEnabled` (`:275-279`). |
| Copilot holder, per account | Not stored; derivable | Join `AAD-Users` `AssignedSkuIds` to `M365Copilot` `LicensedSkus.SkuId`. The existing per-account code instead names each SKU id through the `AAD-Inventory` catalog and matches the part number pattern (`Lib/Get-TPAiUseReview.ps1:1141-1145`, `:1227`, `:1248`) | Part-number matching alone misses a SKU the collector recognized only by its service plans; `Lib/Get-TPCopilotLicensingState.ps1:101-107` records that a stored row keeps no service plans. A SKU id missing from the `Enabled`/`Warning` catalog is counted as an unnamed license (`Lib/Get-TPAiUseReview.ps1:1175`). |

### MFA registration

| Signal | Kind | Where | Completeness |
|---|---|---|---|
| Per user: id, UPN, display name, `isAdmin`, `isMfaRegistered`, `isMfaCapable`, `isPasswordlessCapable`, methods registered, `userType`, `isSsprEnabled`, `isSsprRegistered` | Read and kept | `Collectors/AAD/Invoke-TPCollectAADUsers.ps1:141-177` (`/reports/authenticationMethods/userRegistrationDetails`) | `SectionStatus.MFARegistration` `Collected` / `Failed` (`:205`, `:208`); `MFARegistration.Truncated` at the page cap (`:186`, `:203`); `MFARegistrationFailure = 'PremiumLicenseRequired'` when Graph refuses for lack of Entra ID P1 or P2 (`:216-218`). Flags are tri-state: a flag not returned is `$null` (`:155-157`). |
| `IsEnabled` | Fixed value | Always `$true`, kept for an older evaluator shape (`:147-153`, `:165`) | Carries no information. |
| Disabled users | Not in this report | The header records that the report omits disabled users and lags up to 36 hours (`:13-15`) | |
| Other fields of the registration row | Read but discarded | Only the fields above are copied (`:159-177`) | |

### Whether Conditional Access enforces MFA for that user

No existing function produces this per user. What exists:

| Mechanism | Per user? | Where | What it establishes |
|---|---|---|---|
| Policy scope as read | The ids are kept | `Collectors/AAD/Invoke-TPCollectAADCAPolicies.ps1:105-109` keep include and exclude user, group and role ids per policy | Raw material only. |
| Combined coverage | No, tenant-level | `Lib/Get-TPEffectiveCoverage.ps1:270-359`; AAD-1.2 calls it at `Evaluators/Test-TPControlAADMFA.ps1:273-274` | A policy narrowed to some users, groups or roles is reported and never counted (`Lib/Get-TPEffectiveCoverage.ps1:286-309`). Group membership is not resolved, so different exclusions leave coverage "Unproven" (`:9-10`, `:16-18`). Exclusions are principal ids (`user:`, `group:`, `role:`, guest tokens, `:227-255`). |
| Group membership | Not stored per member | `Collectors/AAD/Invoke-TPCollectAADGroups.ps1:34-44`: with `-ReadMembers` only a member count and a hash of member ids are kept; "No member id, name or UPN is stored" | Cannot place a user inside an included or excluded group from a saved file. |
| Group membership for break-glass only | Resolved in memory, not stored | `Collectors/AAD/Invoke-TPCollectAADIdentityGovernance.ps1:288-322` resolves `transitiveMembers` of CA-excluded groups for Global Administrator holders | A failed read is `$null` (unknown, `:309-314`); the 50-page cap (`:301`) is not flagged as truncation. |
| What If evaluation | Yes, for a sample | `Lib/Invoke-TPCAWhatIf.ps1:31-103`; collector `Collectors/AAD/Invoke-TPCollectAADCAWhatIf.ps1` | Simulates the first `SampleSize` enabled members by UPN (default 5, range 1 to 25, `:44`, `:82-87`), never an emergency-access account. `Invoke-TPAssessment.ps1:1251` passes no sample size, so a normal run simulates five. Scenarios: Exchange Online in a browser (`Mfa`) and over Exchange ActiveSync (`LegacyAuth`), `:48-51`; device, location and risk are not supplied (`:37-38`). Per scenario it keeps `Read`, `Error` and the applied policies with `RequiresMfa` and `Blocks` (`:95-103`; `Lib/Invoke-TPCAWhatIf.ps1:90-100`). `SectionStatus.Regular` / `Emergency` `NotRun` / `Collected` / `Partial` / `Failed` (`:116`, `:123`), with `SectionNotRunReason` (`:125-137`). Consumed only by the CA checklist row TP-WHATIF-MFA, which says "The sample is not every account" (`Lib/Get-TPCAChecklist.ps1:443-500`, `:497`). |
| Sign-in effectiveness | No, tenant-level verdict | `Lib/Get-TPSignInEffectiveness.ps1:24-177` over `AAD-SignInEvidence` | Effective / Ineffective / Unknown for all users or privileged-role holders (`:87-108`); names up to five accounts with single-factor successes (`:145-156`). It reports observed bypasses, not who a policy covers. |
| Single-factor sign-in events | Read and kept per event | `Collectors/AAD/Invoke-TPCollectAADSignInEvidence.ps1:63-81` keeps user id, UPN, app, resource, client app and authentication steps; no IP, location or device (`:46-47`) | 30-day window (`:49`), `$top=1000` (`:204`), 5 pages per read (`:160`), 10-minute budget (`:167`). `SectionStatus.SingleFactor` `Collected` / `Failed`, `Sections.SingleFactor.Truncated`, `Available` / `UnavailableReason` (`PremiumLicenseRequired`, `AccessDenied`, `:215-231`). |

## Per device

| Signal | Kind | Where | Completeness |
|---|---|---|---|
| Managed device primary user (`userPrincipalName`), non-compliant devices | Read and kept | `Collectors/Intune/Invoke-TPCollectIntuneDeviceCompliance.ps1:428`, `:472-481` (device name, OS, compliance state, UPN) | `SectionStatus.OSComplianceSummary` starts `Collected` and turns `Failed` only in the catch (`:205`, `:484`). The 200-page cap sets `OSComplianceSummary.NonCompliantTruncated` (`:447`, `:482`) but leaves the status `Collected`. |
| Primary user of a compliant device | Read but discarded | Same read (`:428`); compliant devices are reduced to `CompliantCount` (`:451`) | A user cannot be shown to have a compliant device. `Lib/Get-TPAiUseReview.ps1:1283` says so in the per-account row. |
| "Non-compliant" | Kept as any state other than `compliant` | `:452`, `:473` | Every `complianceState` value other than `compliant`, including a state that was not returned (read as an empty string), is counted and listed as non-compliant. |
| Device `userId`, Entra device id, last sync | Not read | `$select` at `:428` | The join to a user is by UPN only. |
| Defender for Endpoint machines | Counts only | `Collectors/Intune/Invoke-TPCollectDefenderEndpointDevices.ps1:21-25` ("No device name, ID, IP address or user is kept") | `SectionStatus.Machines` `NotRun` (delegated run) / `Collected` / `Failed` / `Truncated`. |

The existing per-account join is `Lib/Get-TPAiUseReview.ps1:1192-1208`: it counts the named account's non-compliant devices by UPN, and reads `Failed` and the truncation flag.

## Shared and service account hints

| Hint | Kind | Where | Completeness |
|---|---|---|---|
| Shared mailboxes (display name, primary SMTP, GUID, UPN) | Read and kept | `Collectors/EXO/Invoke-TPCollectEXOInventory.ps1:389-398` (`AllSharedMailboxes`) | `SectionStatus.SharedMailboxes` `Collected` / `Failed` (`:462`, `:464`). |
| Shared mailbox sign-in state | Read and kept | Joined to `AAD-Users` by UPN (`:402-413`); `SharedMailboxSignIn` rows `Enabled` (`:429-437`) or `Probable` from a license flag (`:447-457`); `SharedMailboxUnconfirmed` with a reason (`:418-425`) | An `AccountEnabled` not returned is treated as enabled here (`:427-429`). |
| Mailbox type of every mailbox | Read but discarded | Full `Get-Mailbox` reads (`:256`, `:563-564`) keep counts and capped lists; the type is kept only on forwarding rows (`:234`) and audit-disabled rows (`:477`) | Room, equipment and other types are not listed. |
| Entra Connect sync service account | Recognized by name | `Evaluators/Test-TPControlAADMFA.ps1:24-35` (`Test-TPDirectorySyncAccount`: UPN starts `Sync_` and display name contains "Directory Synchronization"), used by AAD-1.2 and AAD-12.1 | A pattern match, not a read of the account's role. The CA checklist names the Directory Synchronization Accounts role (`Lib/Get-TPCAChecklist.ps1:28`, `:345`). |
| Synced (hybrid) user | Read and kept | `OnPremisesSyncEnabled` per user, `$null` for cloud-only (`Collectors/AAD/Invoke-TPCollectAADUsers.ps1:98`) | |
| Last sign-in, guests | Read and kept | `Collectors/AAD/Invoke-TPCollectAADInventory.ps1:136-182` (last interactive attempt, last success, basis, days, `IsStale`) | `SectionStatus.GuestUsers` `Collected` / `Failed`. Without Entra ID P1 or P2 the list is re-read without sign-in activity and `SignInActivityLicensed` is `$false` (`:122-134`). The page cap only logs an exception (`:109-113`); the status stays `Collected` (`:176`). |
| Last sign-in, members | Kept only when inactive | `:185-239`: enabled members are read with `signInActivity` (`:186`); only accounts past 35 days are kept (`:202`, `:205-229`), with `HasLicense` (`:227`) and `StaleMembersUndetermined` (`:231`) | The dates of active members are read and discarded. Same cap and license handling as guests. |
| Approved emergency-access accounts | Operator record | `Invoke-TPAssessment.ps1:1244-1250` reads the `EmergencyAccess` record; `BreakGlassIndicators` in `AAD-IdentityGovernance` | |
| Department, job title, employee type, mail | Not read | `$select` at `Collectors/AAD/Invoke-TPCollectAADUsers.ps1:74` | |

## Secure Score

| Signal | Kind | Where | Completeness |
|---|---|---|---|
| Latest score: current, max, percentage, date, peer averages, active user count | Read and kept | `Collectors/AAD/Invoke-TPCollectAADInventory.ps1:285-322` (`/security/secureScores?$top=1`) | No `SectionStatus` entry: a failure only registers an exception and leaves `SecureScore` `$null` (`:323-327`). |
| Per-control scores with `controlCategory` | Read; first 20 kept | `:308-320` keeps `ControlName`, `Score`, `MaxScore`, `ControlCategory`, `Description` for the first 20 rows | The rest are discarded with no flag. `MaxScore` is read from each control score row; the test fixture uses an empty `controlScores` (`Testing/TP.SecureScore.Tests.ps1:119-120`), so the code does not establish that Graph returns it there. No code outside the collector reads `ControlScores`. |
| Control profiles (category, max score, state) | Read; state counts and titles kept | `:341-382`: `ProfileCount`, `ThirdPartyCount`, `IgnoredCount`, `StateUnknownCount`, up to 25 titles each | `SectionStatus.SecureScoreStates` `Collected` / `Truncated` / `Failed` (`:376-378`). Each profile's category and max score are discarded. |

A category breakdown cannot be computed from a saved file: the per-control rows are capped at 20 without a flag, and the profiles' categories are not kept. Consumer: AAD-13.1 reads the score, percentage and peer averages (`Evaluators/Test-TPControl-Inventory.ps1:585-603`).

## Third-party apps

| Signal | Kind | Where | Completeness |
|---|---|---|---|
| Every service principal: object id, app id, display name, owner organization id, type, enabled (tri-state) | Read and kept | `Collectors/AAD/Invoke-TPCollectAADAppPermissions.ps1:104-119` (`Data.Principals`) | No `SectionStatus` entry. The 25-page cap (`:83`) and a failed read are recorded only in `Data.Errors` and the exception list (`:130-140`). |
| Application permissions (app-only) on Microsoft Graph, Exchange Online and SharePoint Online | Read and kept | Resources at `:76-80`; per grant: resource, permission value, app role id, principal id, name and type, app id, owner organization, enabled, date (`:193-204`) | `SectionStatus` per resource `NotRun` / `Collected` / `Failed`; the page cap is `Failed`, never `Collected` (`:210-221`). Coverage `Partial` when any resource did not complete (`:242-251`). Application permissions on any other resource are not read. |
| Tenant-wide delegated consents (`consentType eq 'AllPrincipals'`): client, scopes, resource | Read and kept | `Collectors/AAD/Invoke-TPCollectAADInventory.ps1:251-276` (`OAuthGrantedApps`, AAD-12.4) | `SectionStatus.OAuthGrantedApps` `Collected` / `Failed`; the page cap throws and reads `Failed` (`:248-251`). |
| App id and publisher name of each consented client | Read but discarded | The lookup selects `displayName,appId,publisherName` (`:261`) and keeps only the display name, or the object id when the lookup fails (`:263-264`) | The app id is still reachable through `AAD-AppPermissions` `Principals` by object id. |
| The same tenant-wide consents, second read | Read and kept, first page only | `Collectors/AAD/Invoke-TPCollectAADIdentityGovernance.ps1:243-261` (`OAuthHighRiskGrants`, `$top=200`, no next-page request) | `SectionStatus.OAuthHighRiskGrants` is `Collected` even when more pages exist. |
| App registrations' credentials (app id, name, type, expiry, lifetime) | Read and kept | `Collectors/AAD/Invoke-TPCollectAADInventory.ps1:399-458` | `SectionStatus.AppCredentials` `Collected` / `Failed`; the page cap only logs an exception (`:409-414`). |
| Publisher verification (`verifiedPublisher`) | Not read | No match under `Collectors/`, `Lib/`, `Evaluators/` | |
| Assignment required (`appRoleAssignmentRequired`) | Not read | No match | |
| Users and groups assigned to an app | Not read | `appRoleAssignedTo` is read only on the three Microsoft resources above | |
| Per-user delegated consents (`consentType Principal`) | Not read by the assessment | Read only by the incident-response mode for one mailbox: `Email-IR/Collectors/Invoke-TPEmailCollectUserSecurity.ps1:50-71` | |

## The AI use readiness review

`Lib/Get-TPAiUseReview.ps1`, run by `New-TPAiUseReview.ps1` and published by `Publishers/Publish-TPAiUseReview.ps1`. It is a view: no finding, no score, no network (`Lib/Get-TPAiUseReview.ps1:5-8`, `:49-51`).

**Inputs.**

- One saved results file, bounded by `Get-TPRunRecordMaxBytes` (`:293-295`).
- `Read-TPAiUseFacts` (`:273-474`) materializes an allowlist only: coverage statuses, each raw-data key's `Success`, the `AAD-Inventory` SKU rows (part number, service plan names, unit counts), the `M365Copilot` licensing measurements, statuses and enumeration counters, and the `CopilotStudio` per-environment statuses and counts. It reads no accounts, agent names or tenant id.
- `Get-TPAiUseReviewScope` (`:478-527`) replays the findings through `Get-TPAssessmentScope` and keeps only a bucket name per control.
- The catalog is `Config/ai-use-review.json`: 42 control entries, 1 observation (PPL-3.3), 5 organizational areas, 5 vendor facts and a `readiness` block (counted on 2026-12-11).
- The gate's blocker list is `Config/tp-standards.json` `CopilotReadinessBlockers`. On 2026-12-11 it holds 10 control ids with an empty `ApprovedBy`, so `Lib/Get-TPStandards.ps1:48-63` reads it as `Proposed` and it does not gate.
- `-User` names up to 25 accounts (`Lib/Get-TPAiUseReview.ps1:1094-1102`, UPN pattern at `:1098`).

**Sections** (`:10-21`, model at `:953-1004`):

1. Observed AI-related configuration: Copilot entitlement and seat measurements, the Copilot Studio inventory, and PPL-3.3 as an observation.
2. Safeguards in place: catalog controls recorded `Satisfied`.
3. Items needing attention: `Gap` or `Partial`.
4. Organizational decisions and gaps: five areas, always "Not recorded in this assessment" (`:855-870`).
5. Prioritized next steps in four groups: current capabilities, client decisions, additional collection, licensing or projects (`:872-950`, `:983-988`).

The model also carries the declared-by-a-third-party and not-verified groups (`:53-63`), the Copilot deployment gate (`:682-752`) and the per-account rows (`:754`).

**Refusals.**

- A partial (`-ControlId`) or quick (`-Quick`) run (`:554-558`; again in `New-TPAiUseReview.ps1:121-127`, exit 4).
- An incident-response file (`Lib/Get-TPAiUseReview.ps1:559-561`, `:336-342`; `New-TPAiUseReview.ps1:116-120`).
- A file that is too large, is not JSON or is not a results object (`Lib/Get-TPAiUseReview.ps1:293-295`, `:332-335`).
- More than 25 named accounts, or a name that is not a UPN (`:1098-1102`).

A full run whose reads failed or were truncated is rendered with every gap shown (`:24-26`). The gate prints no verdict unless its list is approved (`:733-735`), and "NotDetermined" when a blocker produced no verdict.

**Per-account rows** (`Get-TPAiUseUserReadiness`, `:1217-1295`). Statuses: `Met` / `NotMet` / `Confirm` / `NotEstablished` / `NotRead`. Rows:

- Work account in Entra ID: found, enabled, not a guest.
- Eligible Microsoft 365 base license: always `Confirm` when a base license is named.
- Microsoft Copilot license: by part number.
- MFA registered: from `isMfaCapable` and `isMfaRegistered`. The row says enforcement "is the tenant control AAD-1.2" (`:1270`).
- Managed device compliant: `NotMet` only on a recorded non-compliant device, otherwise `NotEstablished` (`:1280-1284`).

The facts come from `Read-TPAiUseUserFacts` (`:1072-1212`), which reads `AAD-Users`, its registration rows, the `AAD-Inventory` SKU catalog and the Intune non-compliant list, each with its read status, so "not found in a truncated list" is never "does not exist" (`:1229-1236`). `readiness.userNotChecked` names what is never checked per account: reach (group, site and mailbox permissions), apps, OS and network, and OneDrive provisioning. The AI commentary payload never sends the per-account facts (`AI/ConvertTo-TPAIReadinessPayload.ps1:12-13`).

**What carries over as code (fact, not a recommendation).**

- The fact readers, which are bounded, allowlisted and status-aware.
- The per-account statuses, which already separate `NotEstablished` from `NotRead`.
- The refusal rules, the gate and its approval state, the organizational areas, and the next-step groups.

What the review does not have:

- A per-user table of all accounts: only named accounts are materialized.
- A Conditional Access enforcement row.
- A compliant-device signal.
- Any app or Secure Score input.

## Not verified

- Live response shapes were not exercised for this note; every statement is from the code and its comments. The Graph fields named as "not read" were checked by searching the repository, not against a tenant.
- Line numbers are for commit `7efe2d7` and move with later changes.
