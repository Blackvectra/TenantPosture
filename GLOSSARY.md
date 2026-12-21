# TenantPosture

The language of a read-only Microsoft 365 security assessment: what the tool judged about each control, and how honestly it says when it could not judge.

## Verdicts

**Verdict**:
The tool's judgment of a control from evidence it read: Satisfied, Partial or Gap. Only a verdict is scored.
_Avoid_: result, status (for this meaning)

**No verdict**:
A finding that carries no judgment, always with exactly one **no-verdict reason**. It is never scored and never a pass.
_Avoid_: NotApplicable (as a meaning; it is only the stored state), N/A

**No-verdict reason**:
Why a finding has no verdict: not collected, tool error, not licensed, declared out of scope, manual check, or does not apply.

**Not collected**:
The evidence the control needs could not be read (a failed, skipped or incomplete read).
_Avoid_: missing data, empty

**Tool error**:
The check itself failed while judging evidence. It is a fault in the tool, kept apart from not collected, though both reach the client as **not assessed**.
_Avoid_: Error (as a client word)

**Does not apply**:
The control was checked and the tenant has nothing it governs (no agents, no such workload). It is an outcome of the assessment, not a gap in it, and is never reported as not assessed.
_Avoid_: not assessed, N/A

**Not assessed**:
The client-facing phrase for any no-verdict finding whose reason is not "does not apply". It never reassures. In the **AI readiness review** it is also a per-account status: a condition that could not be judged for that account, always with its reason.
_Avoid_: not applicable, skipped, unknown

**Not verified**:
A baseline judgment that refuses to accept a control's recorded verdict or absence of one (stale or untrusted evidence, a failed collector, a manual row). It is about the baseline's trust in evidence, not about the finding.
_Avoid_: not assessed, no finding

**Not run**:
A part of collection that never executed. Not a reason a client sees directly; it surfaces as not collected.
_Avoid_: not assessed, failed

## After evaluation

**Adjustment**:
A rule applied after evaluation that rewrites a finding: a third-party declaration, an approved exclusion, or license gating.
_Avoid_: disposition, override

**Selection**:
Narrowing a run to chosen controls; findings for controls not chosen are removed, not rewritten.
_Avoid_: filter adjustment

**Approved exclusion**:
An emergency-access account the client has approved leaving outside a protection. It is an adjustment and turns that finding's verdict into Satisfied, saying so.
_Avoid_: exception, break-glass waiver

**Approved exception**:
A client-approved deviation from a baseline requirement, recorded beside the observed state and never changing it.
_Avoid_: exclusion, waiver

**Disposition**:
Whether a baseline row stands as observed or under an approved exception.
_Avoid_: adjustment

## Deliverables

**Operator copy**:
Everything a run writes, including the results file with real user identities. It stays with whoever ran the assessment and feeds comparisons over time.
_Avoid_: raw output, internal copy

**Client copy**:
What is handed to the assessed organization. User identities in it are redacted unless redaction is turned off for that run.
_Avoid_: report (for this meaning), export

**Credibility bug**:
Anything a reader can see in a deliverable that contradicts the deliverable itself or the evidence behind it.
_Avoid_: cosmetic bug, display issue

**Security Baseline**:
The desired-state standard a tenant is judged against, separate from the score. It carries no company name in any deliverable.
_Avoid_: NRG Security Baseline, NRG baseline

**Pseudonym**:
A stand-in that replaces a user identity in the client copy. The same person gets the same pseudonym throughout one client's deliverables, and only the operator copy can map it back.
_Avoid_: anonymized ID, masked name

**Client set**:
The single archive holding the client copy of one assessment of one client.
_Avoid_: bundle, package, export

**Branding profile**:
The only source of any company name or services content a client can see. The default profile is neutral and carries none.
_Avoid_: theme, NRG profile

**Evidence complete**:
Every collector the run attempted finished its reads, and no collection a verdict depends on was skipped. A failed or partial collector counts against it, and so does a skipped one that a control reads, whether skipped on purpose or not offered in the tenant's Microsoft cloud; the skip is named as such, never as a failure. One that feeds only a view or a context sentence on a finding and decides no verdict does not count. The maturity label is provisional until it holds.
_Avoid_: collection succeeded, full coverage

## AI readiness

None of these terms is a synonym for compliant or safe.

**AI readiness review**:
The client deliverable that shows how the tenant's Microsoft 365 configuration stood in relation to Microsoft Copilot and other AI use on the assessment date. It is a view over one results file: it creates no finding and moves no score.
_Avoid_: AI use review (its former name), AI risk assessment

**Copilot readiness**:
Whether an account meets the conditions the client set for receiving a Copilot license. It is a statement about those conditions, never that the account or the tenant is safe or ready.
_Avoid_: Copilot-ready, ready to deploy

**Eligible license**:
A base license Microsoft lists as one Copilot can be added to.
_Avoid_: qualifying license, prerequisite SKU

**Readiness rule**:
A condition the client declared for Copilot readiness, shown as "declared by the client, on a date", never as verified.
_Avoid_: requirement, policy (for this meaning)

**AI readiness run**:
A narrowed assessment of only what the **AI readiness review** needs. It is never a posture assessment.
_Avoid_: quick scan, AI scan

**Declared exclusion**:
A shared or service account the client declared outside the per-user table of the **AI readiness review**.
_Avoid_: approved exclusion (that term means an emergency-access account)

**Rollout group**:
A client-declared, priority-ordered set of users who would receive Copilot together.
_Avoid_: pilot group, wave (for this meaning)

**One condition away**:
An account whose only unmet Copilot readiness condition is a single condition, with no other condition **not assessed**. It describes the account, never instructs, and never says "ready".
_Avoid_: almost ready, nearly ready

## Runs and commentary

**Run diagnostics**:
The record of how one run went: which reads started and ended, how long they took, how often the service throttled them, and what failed. It describes the tool's work, not the tenant, and is never a verdict.
_Avoid_: log, telemetry

**AI commentary**:
Text a language model writes about saved results or run diagnostics, at the operator's request. It is labeled as hypotheses, cites the control or event it relies on, and is never a verdict, never scored and never a finding.
_Avoid_: AI finding, AI verdict, AI assessment, advisory (that word already names controls with no programmatic check)

**Transmission allowlist**:
The fields that may leave the operator's machine for AI commentary, by tier. Anything not on it stays local.
_Avoid_: redaction (that is for the client copy), filter

**Run ledger**:
The operator's own record, kept on their machine across runs, of the problems the tool's runs keep meeting: how often each was seen, on which tool versions, when a run last went without it, and whether the operator promoted or dismissed it. It holds run diagnostics only, never tenant data or a verdict.
_Avoid_: history, issue log, database

**Fingerprint**:
The identity of one kind of problem a run met (a read that failed, a section left partial, a run that stopped), named so that the same problem in different runs counts as one entry in the run ledger.
_Avoid_: error ID, signature, hash

**Proposal**:
AI commentary about one fingerprint: the likely cause, from a closed list, a hypothesis and the next check that would confirm it, citing the fingerprint and run events it relies on. It is kept in the run ledger until the operator accepts or rejects it, and it never changes a verdict or the code.
_Avoid_: fix, recommendation (that reads as advice to a client), finding (that is a verdict)
