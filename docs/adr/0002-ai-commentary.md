# 0002: AI is an optional commentator outside the assessment, never a judge

## Status

Proposed, 2026-12-09. Nothing in this record is implemented. Update 2026-12-09: the first slice of the AI commentary is implemented as `Invoke-TPAIAnalysis.ps1` and `AI/` (bring your own key, Tier D and Tier T, manifest before sending, validated structured output; [`docs/TP-AI-COMMENTARY.md`](../TP-AI-COMMENTARY.md)). It includes commentary on the AI use review, in which the Copilot deployment gate stays the tool's outcome and the model only restates it. The run diagnostics log (Blackvectra/TenantPosture#354), which the developer and performance commentary needs for timing and request counts, is not. The phased plan is [`docs/TP-AI-COMMENTARY-PLAN.md`](../TP-AI-COMMENTARY-PLAN.md), and the tracking issue is Blackvectra/TenantPosture#353. Update 2026-12-11: decision 1's event log is implemented (`Lib/Write-TPRunEvent.ps1`, `DEPLOYMENT.md` "The run log"). It counts every Graph request sent through the wrapper and every final failure by HTTP status. It does not count a 429 that the Microsoft Graph PowerShell SDK retried and then completed, because the SDK's retry handler never surfaces one. It writes exception source names, never exception text, which is stricter than Tier D's "reduced" text. The offline history across runs is not built yet. On 2026-12-10 the owner chose the order of the follow-on work: the run log first, then a local ledger of runs in which AI proposals are recorded and only the owner promotes one to an issue (decision 6), with every billed AI run approved one at a time. Update 2026-12-11, later: the offline history across runs is the run ledger (`Invoke-TPRunLedger.ps1`, `DEPLOYMENT.md` "The run ledger"): fingerprints of the problems runs meet, counted across runs, kept outside the repository; promoting one writes issue text to a file and files nothing (decision 6). AI proposals are not recorded in it yet. Update 2026-12-11, third: AI proposals are recorded in the run ledger (`Invoke-TPAIAnalysis.ps1 -Category ledger`, [`docs/TP-AI-COMMENTARY.md`](../TP-AI-COMMENTARY.md) "The run ledger pass"). The request is Tier D: the ledger's fingerprints and run summaries, and the tracked source of the collector functions a fingerprint names. Decision 4 lists no source code for Tier D; the owner chose to send it because a cause in the tool's own code cannot be weighed from function names alone, and it is the repository's code, read from git's index with the client-data path rules the code review applies. A proposal is a cause from a closed list, a hypothesis and a next check, never code (decision 6). It is recorded as Proposed; only the owner accepts or rejects it (`Invoke-TPRunLedger.ps1`), and only an accepted one reaches promoted issue text, labeled as an unverified AI hypothesis, with what each evidence reference it cites meant when it was written (the references are numbered per request). Each pass is started and its spend approved by the operator with `-Send`; assessments, batch runs and the ledger script never start it.

## Context

TenantPosture is valuable because its results are deterministic and reproducible:

- it only reads, and never changes a tenant;
- every verdict traces to evidence the tool read;
- what it could not read is named, not scored (see the honesty principles in `CLAUDE.md`).

The owner wants a large language model to help in four areas:

- **Developer.** Recurring collector failures, evaluator inconsistencies and regressions.
- **Performance.** Collector timings, request efficiency, throttling and redundant reads.
- **Tenant.** Risk correlation, prioritization, licensing and next steps.
- **Framework and readiness.** Explanation on top of the existing HIPAA, CIS, NIST, SSP, BOD 25-01 and Copilot readiness deliverables.

The owner also wants the AI to use the operator's own key, to be off by default, never to touch tenant credentials, and to send only allowlisted data with explicit authorization.

Three facts shape the decision.

1. **A model is not reproducible and can be steered by its input.** Tenant data contains free text written by whoever administers the tenant: policy names, display names, inbox rule text. Such text can carry instructions to the model.
2. **The tool records almost nothing about how a run went.** Per-collector timing goes only to the console. The Graph wrapper counts no requests or throttling. Exceptions and section statuses reach disk only in the results file written at the end, so an interrupted run leaves nothing to analyze. Most of the "developer" and "performance" value needs that record first, and much of it can be computed without any model.
3. **The MCP server (`Start-TPMcpServer.ps1`) already lets an AI client read saved results.** It protects its output (`Mcp/Protect-TPMcpOutput.ps1`), and `docs/TP-MCP-SERVER.md` states the limits of that protection.

## Decision

1. **Run diagnostics come first, and they are deterministic.** Each run writes a structured, append-and-flush event log next to its results: connects, collector start and end, durations, Graph request, page and 429 counts, exceptions, and exit code. An interrupted run is recognizable by its missing end event. History across runs is read from these local files by an offline script. No model is involved, and these features are worth having without one.
2. **AI runs in a separate process, after the assessment, over saved files.**
   - It lives in a top-level `AI/` folder outside the module's load order, as `Mcp/` does.
   - It has one entry script that reads a results file and its run diagnostics.
   - It never imports the connect code and holds no Graph, Exchange, SharePoint or Teams credential. A static test enforces this.
   - `Invoke-TPAssessment.ps1` and `Invoke-TPBatchAssessment.ps1` gain no AI switch. Neither ever waits on a model.
3. **Off by default, with the operator's own key.**
   - Nothing happens without a per-user configuration file outside the repository.
   - The key is read at call time from PowerShell SecretManagement or a named environment variable, or from Key Vault through the managed identity in Azure Automation.
   - The key is never written to any file the tool produces, and never to the repository.
4. **What leaves the machine is an allowlist of fields, by tier, behind explicit authorization.**
   - **Tier D, run diagnostics.** Versions, IDs, statuses, durations and counts. Exception text is reduced so no address or tenant name leaves.
   - **Tier T, tenant configuration.** Control IDs, states, severities, license outcomes, no-verdict reasons and enumerated current values. It needs consent recorded for that client plus a per-run switch.
   - **Tier I, identities.** Not allowed in any planned phase.
   - **No free text in any tier.** That removes the prompt-injection channel instead of trying to filter it.
   - Every request writes its exact payload as a manifest before it is sent, and proceeds only on confirmation. The allowlist is one definition; the MCP server's shared helpers move into it rather than being copied.
5. **AI output is commentary, never a finding.**
   - It is written to its own labeled file in the operator copy, and is excluded from the client copy unless a later decision says otherwise.
   - It changes no finding, no score, no maturity label and no baseline judgment. A test pins that the deliverables are byte-identical with and without it (view-not-verdict).
   - It must cite the control or event IDs it relies on.
   - It is escaped like any other untrusted string, and is never executed or used to choose a path or command.
   - A refusal or a malformed response produces no commentary rather than a partial one.
6. **No automatic remediation or code change.** Developer commentary may draft issue text for the maintainer to review. Nothing files issues, edits code or opens pull requests on its own.
7. **Existing names and structures stay.** Framework choice stays `-Framework` over `Config/frameworks.json`. MSP branding stays `-Profile` over `Config/profiles/`. Deliverables stay with `Publishers/`. Ranking stays with `Get-TPRemediationRoadmap` and the improvement plan. Commentary explains these and never recomputes them.
8. **Performance changes are judged on evidence, not speed alone.** A change that claims to make collection faster must show, on the synthetic golden-report tenant, no loss of evidence completeness and no verdict change, using the cross-run comparison.

## Alternatives considered

- **AI inside the assessment run.** Rejected. It would place a third party and a non-reproducible step between collection and the deliverable. It would hold the run open on a network call. It would put a key in the same process as tenant credentials.
- **Only the MCP server, with no direct API use.** Not chosen as the only route, but kept and reused. The MCP server suits interactive questions from an operator's own AI client. It cannot enforce per-client consent, write a manifest, or run unattended in Azure Automation.
- **Redact by pattern instead of allowlisting fields.** Rejected. `docs/TP-MCP-SERVER.md` already lists what pattern redaction misses (free-text names, policy names, GUIDs, domains). An allowlist fails closed when a new field appears.
- **Let the model rank or score.** Rejected by the honesty principles: a score that moves with a model's sampling is not evidence.

## Consequences

- Run diagnostics and the cross-run comparison ship first and are useful without AI.
- SECURITY.md gains an outbound destination, what each tier sends, and the provider's retention, in the same change that adds the provider.
- A new class of file, the diagnostics log, sits in the operator copy. It follows the same rules as the results JSON: no credentials or tokens, nothing in the client copy.
- Any future proposal to send identities (Tier I), to put commentary in a client deliverable, or to run AI inside the assessment reverses part of this record and needs a new one.
