# Changelog

## v4.6.7 (2026-05-27) — polished release

Polish-and-correctness bundle covering everything surfaced by the v4.6.6 review of the frontierprecision.com run.

### Fixed — correctness

- **Six StrictMode property-access NREs in `Test-NRGControlIntune.ps1`.** The user's frontierprecision.com run printed `The property 'ConditionalLaunchSettings' cannot be found on this object.` for `INT-3.3`. Same unguarded pattern surfaced at five more sites:
  - `INT-3.3`  ConditionalLaunchSettings (line 290)
  - `INT-1.2`  TemplateType (line 129)
  - `INT-3.1`  Platform (line 205) + SystemIntegrityProtectionEnabled / StorageRequireEncryption (line 210)
  - `INT-4.4`  Platform (line 371) + PasswordRequired / RequirePassword (line 375)
  
  All six switched to `Get-NRGSafeProperty -Object $_ -Property '<name>' -Default <safe>` — the same canonical pattern already used at line 84 (INT-1.3 BitLocker). The `??` null-coalescing operator only handles `$null` values; under StrictMode a missing property throws before `??` can coalesce.

- **EOM downgrade fails on OneDrive-synced PowerShell module paths.** The user's run showed `Cannot remove package path C:\Users\…\OneDrive - …\Documents\PowerShell\Modules\ExchangeOnlineManagement\3.2.0` because OneDrive holds file locks on every file in the synced tree. `Invoke-NRGAssessment.ps1` now detects a OneDrive-synced `ModuleBase` BEFORE calling `Uninstall-PSResource` and prints an actionable message ("pause OneDrive sync on Documents OR move PowerShell modules out of OneDrive") instead of letting the uninstall fail mid-sweep.

- **EXO "more results available" warning recurrence.** `Collectors/EXO/Invoke-NRGCollectEXOMailboxConfig.ps1:122` deliberately samples 10 user mailboxes for audit-config inspection — but EXO emits a `WARNING: There are more results available...` line on every call. Operators reading the warning assumed the v4.6.5 ResultSize sweep had regressed. The sampling call now passes `-WarningAction SilentlyContinue` and the inline comment explains the intent.

### Fixed — UI / browser

- **Click handler on collapsible rows now ignores clicks on `<a>`, `<button>`, `<input>`, `<select>`, `<textarea>`** descendants. Previously, a click anywhere inside the expanded detail row bubbled up and collapsed the row before the click could resolve. The fix is a `e.target.closest('a,button,input,select,textarea')` early-return inside the click handler.

### Fixed — security / hardening

- **CSP now explicitly sets `frame-ancestors 'none'` and `object-src 'none'`.** Per CSP spec, neither directive inherits from `default-src 'none'` — without explicit declarations the assessment report was embeddable in cross-origin iframes (clickjacking surface) and could load `<object>`/`<embed>` plugin content. The sibling playbook publisher already set `frame-ancestors 'none'`; assessment.html was the only outlier.

- **CSP integrity self-check at publish time.** `Publish-NRGAssessmentHTML.ps1` now re-derives the SHA-256 of the inline `<script>` body actually written into `$html` and throws if it disagrees with the `script-src 'sha256-...'` claim baked into the CSP. Catches the exact regression we fixed in v4.6.6.1 (interpolation drift between hashed source and emitted body) at publish time rather than in the operator's browser.

- **Self-signed code-signing cert explicit non-CA constraint.** `Build/New-NRGCodeSigningCert.ps1` now passes `-TextExtension '2.5.29.19={text}cA=false'` so even though the cert is installed in `CurrentUser\Root` (required for self-signed chain validation), it cannot issue certs for arbitrary subjects. Loss of the private key enables impersonation of THIS publisher only, not arbitrary code signing. Banner now states this explicitly.

### Fixed — cosmetic

- **`Publish-NRGRemediationPlaybook.ps1` fallback `?? '4.5.5'`** now falls back to `$script:NRGAssessmentVersion` (current module version) and only to the string `'unknown'` if even that is unavailable. Previously, generated playbooks could print v4.5.5 in their footer if the entry script forgot to populate `$Metadata.ToolVersion`.

- **Sanitized `sample-report/example-assessment.html` regenerated** with the current publisher. The old NLS sample contained stale `onclick=` and the OLD `function goto` / `function toggle` JS body, which would either silently fail under CSP or mislead reviewers into thinking inline-onclick was supported.

### Added — invariants

- **Pester regression guards** for the CSP era:
  - `HTML publisher emits NO inline onclick= attributes` — catches re-introduction of the bug we just fixed.
  - `HTML publisher CSP frame-ancestors and object-src locked down` — catches accidental CSP-policy weakening.

### Build / CI

- **Pester and PSScriptAnalyzer pinned to upper bounds** (`[5.5.0,5.99.99]` and `[1.21.0,1.99.99]`) on both `Install-PSResource` and `Install-Module` paths. Prevents a future breaking 6.x major from being auto-adopted on the next CI run — bumping the major now requires a deliberate workflow edit.

- **Retry-loop sleep on the final iteration is skipped.** Previously, on a full-failure path CI hung an extra 8s before throwing. The retry now sleeps only between attempts, not after the last one.

- **Removed unverified "ubuntu-latest ships [Pester/PSScriptAnalyzer] in the toolcache" comment** from the workflow — it isn't a load-bearing claim and the fast-path is still a correct no-op when the runner image doesn't preinstall the module.

### Added — GitHub repository security surface

The v4.6.7 line also brought the repo's GitHub-side security posture up to match the in-code hardening. None of this changes module code (ModuleVersion stays 4.6.7); it is repository / CI / documentation infrastructure.

- **`.github/dependabot.yml`** — `github-actions` ecosystem, weekly, grouped into one PR. (PowerShell modules from PSGallery aren't a Dependabot-supported ecosystem; runtime module versions stay pinned in the manifest.)
- **`.github/workflows/codeql.yml`** — CodeQL Advanced scanning the Actions workflow YAML for supply-chain weaknesses (`security-extended` + `security-and-quality`).
- **`.github/workflows/ci.yml`** — PSScriptAnalyzer job now emits SARIF and uploads to Code Scanning (`category=psscriptanalyzer`). SARIF `startLine`/`startColumn` clamped to ≥1 (PSScriptAnalyzer emits 0 for whole-file rules, which SARIF 2.1.0 rejects); relative paths via `GetRelativePath`.
- **`.github/workflows/dependency-review.yml`** — blocks PRs introducing moderate-or-higher CVEs. (License allow-list dropped — GitHub's dependency graph doesn't populate SPDX licenses for most action repos, so an allow-list false-fails first-party actions.)
- **`.github/workflows/scorecard.yml`** — OSSF Scorecard weekly + on push; `ossf/scorecard-action` SHA-pinned per the supply-chain rule CodeQL enforces.
- **`.github/workflows/secret-scan.yml`** — Gitleaks + TruffleHog on push/PR and a weekly full-history sweep. Both third-party actions SHA-pinned. Isolated from `ci.yml` so a scanner hiccup can't block the core gates.
- **`.github/workflows/release.yml`** — on `v*` tags: CycloneDX SBOM from `tools/Generate-SBOM.ps1`, plus a windows-latest Authenticode + integrity-manifest verification (fails on tamper, tolerates unsigned in-house builds).

### Added — documentation

- **`docs/INCIDENT-RESPONSE.md`** — per-scenario runbook (GitHub credential leak, M365 enterprise-app secret leak, malicious dependency / compromised action, signing-cert compromise, active tenant compromise during an assessment). Referenced from `SECURITY.md`.
- **`docs/ROADMAP-v4.9.0.md`** — consolidates the former v4.7 (analytics) and v4.8 (IG scoping / attestation / portfolio / Maester) roadmaps into one coordinated release; `ROADMAP-v4.7.md` and `ROADMAP-v4.8.md` marked SUPERSEDED.

### Fixed — documentation accuracy

A documentation-drift audit caught several stale claims, now corrected:

- **`SECURITY.md` CI/CD section rewritten to match reality.** It previously listed Gitleaks, TruffleHog, CycloneDX SBOM, and an Authenticode catalog check as running CI steps when no workflow implemented them, and omitted the CodeQL / Scorecard / Dependency Review / Dependabot steps that *do* run. The four claimed-but-missing steps are now actually implemented (above), and the section names the workflow file behind each step so it can be verified against `.github/workflows/`.
- **Version strings reconciled to 4.6.7** in the `NRG-Assessment.psm1` header banner, `CLAUDE.md`, and the `SECURITY.md` footer (all had lagged at 4.5.5 / 4.6.5 while the manifest and `$script:NRGAssessmentVersion` were already 4.6.7).
- **`SECURITY.md` "35 production files"** claim replaced with a count-free phrasing to stop the number drifting out of sync.

## v4.6.6.1 (2026-05-27) — HTML report CSP hotfix

### Fixed

- **Interactive buttons silently broken in HTML assessment report.** The CSP emitted by `Publishers/Publish-NRGAssessmentHTML.ps1` was `script-src 'sha256-...'` — correctly authorizing the inline `<script>` block, but with no `'unsafe-inline'` or `'unsafe-hashes'`. Every `onclick="goto(...)"` on the header nav and every `onclick='toggle(this)'` on the expandable finding rows was therefore blocked by the browser, with no visible error to the operator. Nav links and row expanders rendered as cursor-pointer but did nothing on click.

  Fix: removed all inline `onclick=` attributes. Nav spans now use `data-goto="<id>"`; expandable rows are identified by their existing `class="exp"`. Handlers are attached via `addEventListener` inside the existing CSP-hashed `<script>` block, so the SHA-256 hash covers them automatically — no CSP relaxation needed.

  Affected: every HTML assessment report produced by v4.6.3 (when the CSP hash was introduced) through v4.6.6. The playbook HTML was unaffected (no interactive elements).

## v4.6.6 (2026-05-27) — fresh-install hotfix

Two latent bugs surfaced when an operator unboxed v4.6.5 from a fresh GitHub zip on a Windows workstation without MicrosoftTeams installed:

### Fixed

- **`New-Item -LiteralPath ... -ItemType Directory` doesn't work** — `-LiteralPath` is not in `New-Item`'s parameter set, even on PowerShell 7. The line had worked on previous runs only because the `output/` directory already existed (the `Test-Path` guard skipped `New-Item`). On a fresh install, `New-Item` ran and failed with "A parameter cannot be found that matches parameter name 'LiteralPath'". Five sites affected:
  - `Invoke-NRGAssessment.ps1:139`
  - `Invoke-NRGBatchAssessment.ps1:307`
  - `Apply-NRGBaseline.ps1:441`
  - `Build/New-NRGCodeSigningCert.ps1:138` (introduced in v4.6.5)
  - `tools/Generate-SBOM.ps1:40`
  
  All switched to `[void][System.IO.Directory]::CreateDirectory($path)` — cross-version, parameter-set-free, not flagged by the Pester `-LiteralPath` regex.

- **`MicrosoftTeams` demoted from `RequiredModules` to soft dependency.** Listing it as a hard requirement blocked the entire module from loading on operator workstations without Teams installed — the wrong failure mode for an optional collector. `Connect-NRGServices` already handles Teams gracefully (imports on-demand, skips with clear error if not installed). Operators can now run assessments without Teams installed; the Teams collector simply gets skipped.

### Notes

The v4.6.5 release shipped with `ModuleVersion = '4.6.4'` in the manifest due to a post-merge Copilot Autofix that reverted the version bump. v4.6.6 corrects the version to 4.6.6 and ships the fresh-install hotfix. If you installed v4.6.5 and got "v4.6.4" in the banner with a `New-Item -LiteralPath` crash on first run, this release fixes both.

## v4.6.5 (2026-05-27)

Patch release closing the correctness sweep defined in `docs/CORRECTNESS-SWEEP-v4.6.5.md`. No new features. Every defect surfaced by three real-tenant runs and a follow-on code-review audit is either Resolved here or explicitly tracked Open.

### Fixed

- **Per-tenant remediation script dispatch (Critical).** Generated `<tenant>-remediation.ps1` files called `Apply-NRG* -ErrorAction Stop` with no `-Finding` argument. Every `Apply-NRG*` function declares `[Parameter(Mandatory)] [object] $Finding`, so every dispatched call would have failed at runtime. The generated script now loads its sibling `<baseName>-results.json`, builds `$findingsByCtrl`, and passes `-Finding $fnd` per dispatch. The JSON-load runs BEFORE `Connect-NRGServices` so a missing or corrupt JSON fails fast without paying the Graph/EXO authentication cost. `ConvertFrom-Json` is wrapped in try/catch with a diagnostic message. `$assessment.Findings` is null-checked explicitly so an unexpected JSON shape produces an actionable error rather than silent zero-iteration.
- **14 StrictMode property-access NREs** across AAD, Defender, EXO, Intune evaluators (PR #27, #29). Each was silently dropping one or more findings from real-tenant reports.
- **`Get-Mailbox -ResultSize 1000` undercount.** Five EXO collector calls capped at 1000 mailboxes; on >1000-mailbox tenants this silently undercounted unaudited / forwarding / shared / SMTP-AUTH populations. Switched to `-ResultSize Unlimited` for population-counting calls.
- **HTML playbook alias collision.** The `function H` introduced in v4.6.4-readability collided with the built-in `h` alias (= `Get-History -Id [long]`); PowerShell's parameter binder routed the title string into `-Id` and crashed the entire HTML playbook artifact. Renamed to `EscHtml`.
- **XLSX compliance matrix `'PCIDSS'` NRE.** Direct dereference of `$ctrl.References.PCIDSS` raised under StrictMode when a control's References hashtable lacked that key. All 10 framework-reference accesses now use `Get-NRGNestedProperty`. Also fixed the misspelled `PCIDASSS` column header.
- **HTML entity leakage in markdown publishers.** `ConvertTo-NRGHtmlSafe` was being applied to markdown source, producing `&gt;` `&#39;` `&#167;` in `<tenant>-playbook.md`, `<tenant>-executive.md`, and `<tenant>-assessment.md`. Markdown `EscMd` now escapes only characters that break markdown table/code-span structure.
- **Findings-table sort under malformed enum values.** `$stateOrder[[string]$_.State]` returned `$null` on unknown values, mixing `$null` with ints in `Sort-Object` comparison. Defensive `?? 99` coerces unknown values to a sortable tail.

### Security / privacy

- **NRG `output/` untracked from HEAD.** 38 files (real client assessment HTML/JSON for contoso.com and nextlayersec.io) had been tracked because `.gitignore` only excluded `Reports/`. Added `output/` to gitignore and `git rm -r --cached output/`. Files remain in git history; full history rewrite was considered and not chosen — see PR #29.
- **Branding/PII leaks** in initial NLS port surfaced and fixed before any external view (NRG real phone in branding.psd1 / psm1 fallback, "North Dakota" geographic identifier in CLAUDE.md, real client names contoso / Dunn County in sample configs).

### Release engineering

- **In-house signing scaffolding (soft mode, $0 cost).** New `Build/New-NRGCodeSigningCert.ps1` generates a self-signed Authenticode cert on the operator workstation, installs it into `TrustedPublisher` + `Root`, and stashes the thumbprint at `~/.nrg-assessment/signing-thumbprint.txt` so subsequent signing runs find it automatically. `Build/Sign-Release.ps1` now accepts no args (uses the saved thumbprint) and treats self-signed certs as first-class — no more "self-signed certs are NOT recommended" friction for the in-house workflow. Upgrade path to a paid cert (Microsoft Trusted Signing / Sectigo / DigiCert) is one parameter — no code change.
- **`Apply-NRGBaseline.ps1 -RequireSignedCode`** (new switch, default `$false`). When omitted, emits a `Write-Warning` per unsigned `Apply-NRG*.ps1` file and continues — operators who haven't generated a cert yet aren't blocked. When set, refuses to dispatch if any Apply script has signature status != `Valid` (NotSigned / HashMismatch / UntrustedRoot / Expired all block). Future v5.0 may flip the default; this PR sets the stage.
- **`Lib/Test-NRGSignatureStatus.ps1`** (new exported function). Wraps `Get-AuthenticodeSignature` with three improvements: distinguishes NotSigned / HashMismatch / UntrustedRoot / Expired cases that the raw cmdlet aliases under "Invalid"; resolves self-signed cert chains correctly when the cert is in `TrustedPublisher`; returns a single object with `Status`, `Signer`, `Thumbprint`, `IsSelfSigned`, `NotAfter`, `StatusMessage` so callers don't re-query.
- **`RELEASE-CHECKLIST.md`** (new). Codifies the per-release contract: pre-release OWASP delta walk, `simplify` code-review pass, adversarial-fixture tests, all CI green, one real-tenant run; release-time signing + integrity-manifest generation steps; post-release SBOM + smoke test on the tag. Every v4.6.x release ships against this checklist.

### Documentation

- New `docs/CORRECTNESS-SWEEP-v4.6.5.md` — prioritization rule, 23 Resolved entries with root cause and PR refs, 7 Open entries for follow-up, 3 misclassification entries deferred to v4.7, Definition of Done (8 conditions), cross-cutting recommendations on CLAUDE.md drift and v5.0 persistence schema.
- `CLAUDE.md` rewritten to describe the actual `LicenseRequirement`-per-control architecture (it previously described per-tier `nrg-baseline-*.json` files that never existed).
- New `docs/ROADMAP-v4.7.md` and `docs/ROADMAP-v4.8.md` — design only, no code.

### Readability

- `<tenant>-playbook.md` slimmed: stripped per-item framework citations (now in `<tenant>-assessment.md`) and per-item estimated time (already in the phase summary table). Added TOC and a Phase 1 quick-action checklist.
- New `<tenant>-playbook.html` artifact (strict CSP, Trusted Types, print stylesheet for clean PDF).
- `<tenant>-executive.md` got a Bottom-line one-liner under the score and Current state lines under top-5 priorities.
- `<tenant>-assessment.md` findings table sorted Gap → Partial → Satisfied first; NotApplicable rows folded into a `<details>` appendix.
- `<tenant>-remediation.ps1` is now actually runnable — dispatches to the existing `Apply-NRG*.ps1` scripts via the canonical dispatch table.

## v4.5.5 (2025-05-18)

Major architectural change: rebuilt on the v4.5.0 baseline pattern to eliminate runtime crashes caused by aggressive `Set-StrictMode -Version Latest` propagation into evaluator scope.

### Fixed
- **StrictMode property access crashes** — removed `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Stop'` from script scope in all evaluators and collectors. Was causing runtime failures on `$obj.MissingProperty` access patterns common in `ConvertFrom-Json` data from Microsoft Graph.
- **Injection scanner false positives** — removed overly aggressive regex (`on\w+\s*=`) from the controls.json validator. Was flagging legitimate strings like `Condition =`, `applications =`, `ActionWhenThresholdReached =`.
- **`?.` null-conditional operator crashes** — all null-conditional access replaced with explicit `if ($obj) { $obj.Prop } else { $null }` patterns. Was hitting tokenizer issues under StrictMode in PS 7.6.1.
- **EOM v3.4 WAM broker crash** — `$env:MSAL_ALLOW_BROKER = '0'`, `$env:MSAL_DISABLE_TOKENBROKER = '1'`, `$env:MSAL_DISABLE_WAM = '1'` set before module import. Recommend EOM 3.2.0 for best results.
- **AI- and INV- ControlId prefixes** — renamed to PPL-3.x (AI), AAD-12.x/AAD-13.1 (INV identity), EXO-6.x (INV email) to match standard workload prefixes.
- **`New-Item -LiteralPath -ItemType Directory`** — replaced with `-Path` (more universally supported).
- **`"```"` parse errors** — backtick before closing quote in double-quoted strings was breaking PS string termination. Switched to single-quoted strings for Markdown code fences.

### Added
- **188 controls** across 9 workloads (AAD=46, DEF=23, DNS=6, EXO=28, INT=17, PPL=11, PVW=18, SPO=17, TMS=22).
- **Premium HTML report** — animated score ring, workload scorecard grid, framework matrix, license gap analysis, priority actions, Named Findings section, 90-Day Roadmap, Best Practices section, Secure Score widget.
- **Named findings** — per-user/per-mailbox lists for MFA gaps, stale guests, stale accounts, OAuth grants, external forwarding, shared mailbox sign-in, mailbox audit, SMTP AUTH overrides.
- **XLSX compliance matrix** — 11 sheets, 7 framework-specific exports (CIS, SCuBA, NIST 800-53, CMMC, ISO 27001, SOC 2, HIPAA), license gaps.
- **Delta report** — comparison vs prior assessment run with new/resolved/regressed/unchanged categorization.
- **10 frameworks** — CIS M365 v6.0.1, CISA SCuBA, NIST 800-53r5, CMMC 2.0 L2, ISO 27001:2022, SOC 2 TSC, HIPAA §164, PCI DSS v4.0.1, DISA STIG, MITRE ATT&CK.
- **5 AI/Copilot controls** (PPL-3.1 through PPL-3.5).
- **App-only certificate authentication** for unattended runs.
- **GCC environment support** (`-Environment commercial|gcc|gcchigh|dod`).
- **NonInteractive mode** for CI/CD.
- **FromResults regeneration** — rebuild reports from prior JSON without re-collecting.
- **BaselineResults delta comparison**.
- **Module prerequisite check with auto-install prompt**.
- **GDAP batch runner** (Invoke-NRGBatchAssessment.ps1) for MSP multi-tenant runs.

### Changed
- **`-SkipPurview` defaults to `$true`** — EOM v3.4 IPPSSession WAM crash. Use `-IncludePurview` to opt in.
- **Evaluator discovery dynamic** — orchestrator enumerates `Test-NRGControl*` from loaded module rather than hardcoded list.
- **Disconnect at end of run** — no try/finally chain that fires on every error.

## v4.5.0 (Baseline)

Initial clean architectural rebuild. 75 controls across Collectors → Evaluators → Publishers pipeline.
