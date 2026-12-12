# AI Readiness and Baseline Gaps

Research note, dated 2026-11-23. It proposes changes and changes nothing. Every Microsoft claim cites a Microsoft Learn URL that was read for this note. A claim marked **unverified** was not confirmed against a primary source in this pass.

## Scope and method

- Repo state read: `Config/controls.json` (253 controls), `Evaluators/Test-TPControlCopilot.ps1`, `Evaluators/Test-TPControlPurview.ps1`, `Evaluators/Test-TPControl-AAD.ps1` (AAD-6.4), `Collectors/AI/Invoke-TPCollectM365Copilot.ps1`, and the gap lists in `docs/TP-CIS-M365-ALIGNMENT.md` ("Recommendations no control checks") and `docs/TP-SCUBA-ALIGNMENT.md` ("ScubaGear 2.0.0 rules no NRG control is aligned to (47)").
- Sources: Microsoft Learn (through the Learn MCP search). CIS and ScubaGear item lists are taken from the repo's own encoded baselines (`Config/framework-baselines/`), not re-downloaded.
- **Unverified:** whether a CIS Microsoft 365 Foundations Benchmark edition newer than v7.0.0 exists (CIS content is behind registration and was not fetched). Whether ScubaGear has released rules beyond 2.0.0 (GitHub was not fetched in this pass). NIST AI RMF and SP 800-53r5 mappings below are offered as candidate citations and were not re-read.

## 1. Benchmark coverage gaps

### AI-relevant gaps (highest value)

| Item | Requirement | Repo state |
|---|---|---|
| CIS 3.2.3 | DLP policies published for Copilot users | Listed as uncited in `TP-CIS-M365-ALIGNMENT.md`, yet PPL-3.2 (`Test-TPControlAICopilotDLP`) already judges a DLP policy on the Copilot location. Candidate citation only; confirm the 3.2.3 audit matches (unverified). |
| ScubaGear `MS.AAD.9.1v1` | Risky AI agents SHALL be blocked | No control. In the repo, ID `AAD-9.1` is Authenticator number matching, an unrelated control with a colliding number. |
| ScubaGear `MS.POWERPLATFORM.2.2v1` | Non-default environments SHOULD have a DLP policy | No control; PPL-1.2 judges tenant DLP. Copilot Studio agents run in environments. |
| ScubaGear `MS.POWERPLATFORM.1.2v1` | Trial environment creation restricted to admins | No control. |
| ScubaGear `MS.POWERPLATFORM.6.1v1` | "Share with everyone" disabled | No control (PPL-4.1 judges per-agent sharing, not the tenant switch). |
| ScubaGear `MS.TEAMS.5.1v2`, `MS.TEAMS.5.3v2` | Only approved Microsoft and custom apps | No control. Teams apps and agents share the app catalog. |
| CIS 1.3.4 | 'User owned apps and services' restricted | No control. |
| CIS 5.1.5.1 | User consent not allowed | AAD-6.2 passes `microsoft-user-default-low` by owner decision; consent grants are a primary path for agent and plugin data access. |

### Other gaps carried from the repo's own lists

CIS: 5.2.2.12 (device code flow blocked), 5.2.2.17 (authentication transfer blocked), 5.2.2.9/5.2.2.10 (managed device), 5.3.1/5.3.3/5.3.5 (PIM), 5.1.5.6 (app certificate lifetime), 3.2.2 (Teams DLP), 2.4.2, 2.4.5. ScubaGear: `MS.AAD.5.5v1` (block app password addition), `MS.AAD.5.7v1`, `MS.AAD.7.8v1`/`7.9v1` (role activation alerts), `MS.EXO.7.1v1` (external sender warnings), `MS.SHAREPOINT.3.2v1`, and the Power BI set. Source: the repo's two alignment documents; each item ID is from the encoded baseline files.

## 2. Outdated or wrong judgments

1. **PPL-3.5 overstates what audit captures.** The Gap branch of `Test-TPControlAICopilotInteractionData` sets `RequiredValue 'Unified Audit Log enabled; Copilot prompts and responses recorded'` and its Detail says prompts and responses "are not being captured". Microsoft documents that "Audit records don't contain the text of prompts or responses. To view that text, use eDiscovery or Data Security Posture Management (DSPM) for AI"; the text sits in a hidden mailbox folder subject to retention. Source: https://learn.microsoft.com/copilot/plan/architecture-data-protection-auditing. Fix: reword to "who, when, where and which resources were accessed" and move prompt/response capture to a retention check. (Wording defect in deliverable text; logic unaffected.)
2. **Restricted SharePoint Search is retiring.** "Starting July 31, 2026, new enablement is blocked"; Microsoft directs customers to Restricted Content Discovery. Source: https://learn.microsoft.com/sharepoint/restricted-sharepoint-search. No repo code reads it (only `Config/ai-readiness-review.json` mentions it); any guidance recommending RSS should name RCD instead.
3. **Control-ID collision:** `AAD-9.1` (number matching) versus SCuBA `MS.AAD.9.1v1` (risky agents). Not a defect by itself, but the SCuBA alignment must not map one to the other; a new agent-risk control needs its own ID.
4. **AAD-9.1 number matching** is enforced by Microsoft for all push notifications (the control's own description says so). The control can only fail on a non-default shape; consider advisory. Not re-verified on Learn in this pass.

## 3. AI readiness: programmatic checks

Each row: setting, read-only call, permission, license gate, expected state. "SPO module" means Microsoft.Online.SharePoint.PowerShell with SharePoint Administrator.

### Oversharing

| # | Setting | Read | Permission | License | Expected |
|---|---|---|---|---|---|
| O1 | Restricted Content Discovery on high-risk sites | `Get-SPOSite -Identity <url> \| Select RestrictContentOrgWideSearch`; tenant list via `Start-SPORestrictedContentDiscoverabilityReport` / `Get-SPORestrictedContentDiscoverabilityReport` | SPO admin | Copilot license plus SharePoint Advanced Management | View/advisory: report the count of RCD sites. "High risk" is a judgment the tool cannot make, so never Satisfied. Note: `Start-` creates a report job; confirm it is acceptable under the read-only rule before use. Source: https://learn.microsoft.com/sharepoint/restricted-content-discovery |
| O2 | RCD delegation | `Get-SPOTenant \| Select DelegateRestrictedContentDiscoverabilityManagement` | SPO admin | SAM | Advisory (owner decision). Same source. |
| O3 | Restricted SharePoint Search (legacy) | `Get-SPOTenantRestrictedSearchMode`, `Get-SPOTenantRestrictedSearchAllowedList` | SPO admin | none stated | Informational: if Enabled, note it is a retiring, temporary measure. Source: https://learn.microsoft.com/sharepoint/restricted-sharepoint-search-admin-scripts |
| O4 | Sensitivity labels and auto-labeling | already PPL-3.1, PVW-1.4, PVW-2.6 | existing | existing | Keep. |
| O5 | DLP for Copilot location | already PPL-3.2 | existing | existing | Keep; add CIS 3.2.3 citation after audit text check. |
| O6 | Anyone links / default link type | already SPO-1.1, SPO-1.2 | existing | existing | Feed into an AI readiness view. |

### Copilot and agent governance

| # | Setting | Read | Permission | License | Expected |
|---|---|---|---|---|---|
| G1 | Agent identity inventory | `GET /servicePrincipals/microsoft.graph.agentIdentity` (page to the end) | `AgentIdentity.Read.All` (new scope; admin consent) | Entra Agent ID | View: count, owners/sponsors. Source: https://learn.microsoft.com/graph/api/agentidentity-list?view=graph-rest-1.0 |
| G2 (done: AAD-11.10) | Risky agents blocked by CA (SCuBA MS.AAD.9.1v1) | `GET /identity/conditionalAccess/policies`, policy targeting agents with agent risk High and grant Block, state enabled | `Policy.Read.All` (held) | Entra ID P2 (agent risk in preview) | New control: Satisfied only for an enabled policy covering all agent identities, all resources, risk High, Block. Report-only is Partial or Gap per existing CA rules. Exact Graph property names for agent targeting and agent risk are **unverified**; read a real policy before coding. **Implemented as AAD-11.10** with the property names ScubaGear 2.0.0 reads (`agentIdRiskLevels`, `clientApplications.includeAgentIdServicePrincipals` = `All`); still unconfirmed against a live tenant. Source: https://learn.microsoft.com/entra/identity/conditional-access/policy-agent-block-high-risk |
| G3 | Risky agents present | `riskyAgents`, `agentRiskDetections` in ID Protection APIs | ID Protection read scope (exact name **unverified**) | P2 | View/IoC: list, never a pass. Source: https://learn.microsoft.com/entra/id-protection/concept-risky-agents |
| G4 | Blueprint creation | already AAD-6.4 | existing | existing | Keep. |
| G5 | Copilot Studio agent hygiene | already PPL-4.1 to PPL-4.10 | existing | existing | Keep. |
| G6 | Environment DLP and trial environments (SCuBA PP 1.2, 2.2) | Power Platform admin API (environments, DLP policies) used by the existing PPL collector | existing PPL auth | Power Platform | New controls; endpoint details **unverified** in this pass. |

### Audit, retention, DSPM for AI

| # | Setting | Read | Permission | License | Expected |
|---|---|---|---|---|---|
| A1 | Audit captures Copilot interactions | already PVW-1.1 / PPL-3.5 (`Get-AdminAuditLogConfig`) | existing | existing | Fix wording (Section 2.1). Source: https://learn.microsoft.com/copilot/plan/architecture-data-protection-auditing |
| A2 | Retention policy covering "Microsoft Copilot Experiences" | `Get-RetentionCompliancePolicy` / `Get-AppRetentionCompliancePolicy` (Security & Compliance) | IPPS read | Purview retention | Fix PPL-3.5 to judge the specific Copilot location, not any policy. Exact location property name **unverified**. Source: https://learn.microsoft.com/purview/retention-policies-copilot |
| A3 | DSPM for AI collection policy ("DSPM for AI - Capture interactions for Copilot experiences") | No supported read cmdlet found | n/a | Purview | Advisory, NotApplicable. Source: https://learn.microsoft.com/purview/ai-copilot-fabric |
| A4 | Communication compliance on Copilot | already PVW-2.2 | existing | existing | Consider a Copilot location check (**unverified** cmdlet field). |

### Plugins, connectors, prompt injection

| # | Setting | Read | Expected |
|---|---|---|---|
| P1 | User consent and admin consent workflow | already AAD-6.2, AAD-6.3, AAD-12.4 | Keep; revisit CIS 5.1.5.1 owner decision for AI-heavy tenants. |
| P2 | Teams app/agent catalog restrictions (SCuBA Teams 5.x) | `Get-CsTeamsAppPermissionPolicy` / org-wide app settings (**unverified** for current app-centric management) | New control. |
| P3 | Copilot Studio MCP tools, HTTP nodes, maker credentials | already PPL-4.3, 4.5, 4.7 | Keep. |
| P4 | Prompt-injection specific setting | No tenant setting with a documented read API was found. | Advisory only. Microsoft's controls here are indirect (DLP, labels, agent least privilege). Source for least privilege: https://learn.microsoft.com/entra/agent-id/best-practices-agent-id |

## 4. Prioritized recommendations

| Rank | Recommendation | Kind |
|---|---|---|
| 1 | Block high-risk agent identities with CA (SCuBA MS.AAD.9.1v1), new ID not AAD-9.1 | New control |
| 2 | Fix PPL-3.5 text: audit does not hold prompt/response text | Fix to existing control |
| 3 | PPL-3.5 retention branch: require a policy on the Microsoft Copilot Experiences location | Fix to existing control |
| 4 | Agent identity inventory (Graph agentIdentity, new scope `AgentIdentity.Read.All`, CLAUDE.md scope list and Connect-TPServices updated together) | View |
| 5 | Restricted Content Discovery site count and delegation | View/advisory |
| 6 | Replace any Restricted SharePoint Search guidance with RCD (retiring July 31, 2026) | Fix to guidance text |
| 7 | Power Platform: DLP on non-default environments; trial environment creation restricted | New controls |
| 8 | Teams app catalog limited to approved Microsoft and custom apps (SCuBA Teams 5.1/5.3) | New control |
| 9 | Cite CIS 3.2.3 on PPL-3.2 after checking the audit text | Fix to existing control (citation) |
| 10 | DSPM for AI collection policy, prompt-injection posture, risky agents list | View/advisory, NotApplicable |

Per honesty principle 5, rows marked view or advisory never emit Satisfied or Partial.
