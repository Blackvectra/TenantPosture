# Run diagnostics and AI commentary: phased plan

This is a working plan, not a commitment, in the same sense as [`ROADMAP.md`](ROADMAP.md). The decision it carries out is [ADR 0002](adr/0002-ai-commentary.md), and the tracking issue is Blackvectra/TenantPosture#353. Nothing described here is implemented yet. Update 2026-12-09: a first slice of the AI commentary (Phase 2 and 3 in part: the allowlist by tier, the manifest, the bring-your-own-key client and the validated developer and tenant reports) is implemented as `Invoke-TPAIAnalysis.ps1`; see [`TP-AI-COMMENTARY.md`](TP-AI-COMMENTARY.md). Phase 1 is not.

## Goal

The goal is to keep TenantPosture a least-privilege, read-only, evidence-driven assessment for MSPs, and to add:

- a durable record of how each run went (**run diagnostics**);
- optionally, with the operator's own key, a separate process that writes **AI commentary** from saved results.

AI commentary is never a verdict, never moves a score, never touches a tenant and never remediates.

## Phases

Each phase lists its issues. Order and blocking are recorded as GitHub issue dependencies on the issues themselves.

### Phase 1: evidence about the runs, with no AI

| Issue | What it adds | Why first |
|---|---|---|
| Blackvectra/TenantPosture#354 | A run diagnostics event log, appended and flushed per event: per-collector duration, Graph request, page and 429 counts, exceptions, exit code. | Today timing goes only to the console, and an interrupted run leaves nothing on disk. |
| Blackvectra/TenantPosture#355 | Local diagnostics history and a cross-run comparison of evidence completeness and verdicts. | It answers "slower, failing, or less complete?" deterministically, and it is the yardstick for performance changes. |
| Blackvectra/TenantPosture#356 | Removes the `/sites/root` read from the SharePoint collector; nothing consumes its `RootSite` data. | One request per run that no verdict uses. |
| Blackvectra/TenantPosture#357 | An investigation into reducing `Sites.Read.All`, from Microsoft Learn evidence plus a lab test. | Least privilege. It revisits decision D2 in [`CLOUD-HUB-SECURITY.md`](CLOUD-HUB-SECURITY.md) with evidence and leaves the decision to the owner. |
| Blackvectra/TenantPosture#358 | A permission readiness view, plus the permissions document that disagrees with the scope list. | The operator sees what each permission buys and what is lost without it. |

### Phase 2: the transmission boundary

| Issue | What it adds |
|---|---|
| Blackvectra/TenantPosture#359 | One field allowlist per data tier, and a manifest of each payload written before sending. It is shared with the MCP server's helpers rather than copied. |

### Phase 3 onward: AI commentary

| Issue | Tier | What it adds |
|---|---|---|
| Blackvectra/TenantPosture#360 | — | Bring-your-own-key provider, operator configuration, per-run authorization, and the `AI/` folder with its own entry script. Off by default. |
| Blackvectra/TenantPosture#361 | D | Developer commentary: grouped and explained defects, with draft issue text for the maintainer to review. |
| Blackvectra/TenantPosture#362 | D | Performance commentary over the diagnostics history. Every suggestion is validated by the cross-run comparison. |
| Blackvectra/TenantPosture#363 | T | Tenant commentary: attack-path correlation, prioritization, licensing and next steps, with consent recorded for each client. |
| Blackvectra/TenantPosture#364 | T | Framework and readiness commentary on top of the existing views. It never recomputes their mapping. |

## Data tiers

| Tier | Contains | Needs |
|---|---|---|
| D: run diagnostics | Tool and module versions, collector and control IDs, section statuses, durations, counts, exception sources. Exception text is reduced so no address or tenant name leaves. | Operator configuration with a key, plus confirmation for each run. |
| T: tenant configuration | Control IDs, verdict states, severities, workloads, license outcomes, no-verdict reasons, enumerated current values. | All of Tier D's requirements, plus consent in that client's `clients.json` entry and a switch on each run. |
| I: identities | Users, mailboxes, names. | Not allowed in any planned phase. A proposal needs a new ADR and uses pseudonyms (Blackvectra/TenantPosture#301). |

No tier carries free text: no `Detail`, no `AffectedObjects`, and no names of policies, groups, sites or domains.

## Validation rules that apply to every phase

- **View-not-verdict.** Findings, score, maturity label, baseline judgments and every deliverable are byte-identical with and without commentary.
- **Gate.** `tools/Invoke-TPTestGate.ps1` passes, including the security analysis and InjectionHunter.
- **Performance changes.** A change claiming faster collection must show, on the synthetic golden-report tenant (Blackvectra/TenantPosture#294), no lost evidence completeness and no verdict change.
- **Recorded responses.** Commentary modes are tested against recorded provider responses. A live call is a manual check with the owner's key on synthetic data.

## Least privilege: `Sites.Read.All`

**Current state.** The scope list's only use of `Sites.Read.All` is `GET /v1.0/sites/root`. The connect step derives the SharePoint admin address from it, and the SharePoint collector reads it again and stores data nobody uses.

**What Microsoft Learn says, checked 2026-12-09.** Blackvectra/TenantPosture#357 has the citations.

- `Sites.Read.All` is the least privileged permission for Get a site.
- The tenant SharePoint settings resource (`/admin/sharepoint/settings`) does not expose the tenant address.
- `Sites.Selected` needs a separate grant on each site, made with higher privilege.
- After a SharePoint domain rename, the address no longer matches the initial `.onmicrosoft.com` domain.

**Not verified.** Whether an operator-supplied admin address, or anything else, lets the scope be dropped without changing a verdict. That needs a lab test. Until the owner decides otherwise, decision D2 ("keep") stands.

## Longer-term directions (no issues yet)

These are recorded so later work extends the existing structures rather than duplicating them. Each becomes an issue only when someone picks it up.

- **Cross-tool validation.**
  - Extend `-ScubaResultsPath` (ScubaGear results already shown beside controls and in the BOD 25-01 view) into a deterministic disagreement view.
  - Add a Maester results import beside the existing `-CAChecklist` and `-IntuneChecklist`.
  - Compare with the Secure Score the tool already reads.
  - It is a view: it shows where tools disagree and why, and changes no verdict.
- **Expanded framework coverage.** New frameworks go into `Config/frameworks.json` and the `-Framework` selection, following [`agent/frameworks.md`](agent/frameworks.md). There is no parallel framework list.
- **Passkey readiness consolidation.**
  - Passkey and FIDO2 judgments today are spread across the Entra ID evaluators, the sign-in effectiveness view, the change impact catalog and the Conditional Access baseline.
  - The plan is one view over those existing judgments, not a second set of rules.
- **Customizable MSP reporting.** This builds on branding profiles (`-Profile`, `Config/profiles/`, Blackvectra/TenantPosture#300) and the client set (Blackvectra/TenantPosture#302). It adds no new `-AssessmentProfile` concept.
- **MCP interoperability.**
  - The MCP server adopts the shared transmission allowlist (Blackvectra/TenantPosture#359) as an optional stricter mode.
  - It may expose run diagnostics as a tool, so an operator's own AI client and the commentary process see the same allowlisted data.
- **Documentation recheck.** A scheduled maintainer workflow (outside the product) rechecks the Microsoft documentation cited by controls and drafts issues for anything that changed. It is not part of the shipped tool.

## Not planned

- AI inside `Invoke-TPAssessment.ps1`, and any `-AI*` switch on it.
- AI verdicts or score changes.
- Automatic remediation, automatic code changes or automatically filed issues.
- Sending free text or identities.
