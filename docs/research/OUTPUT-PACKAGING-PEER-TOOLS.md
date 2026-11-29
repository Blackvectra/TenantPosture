# Output Packaging in Peer Microsoft 365 / Cloud Assessment Tools

Research note (2026-11-24) for the proposed `-Archive` switch. Sources are the tools' own GitHub repositories, read from shallow clones at the commits below. Paths are relative to each repository root. Anything not confirmed in source or official docs is marked **Not verified**.

| Repository | Commit read |
|---|---|
| cisagov/ScubaGear | `6eec7c0` |
| maester365/maester | `512a076` |
| silverhack/monkey365 | `64e270c` |
| prowler-cloud/prowler | `d4b5cfa` |
| microsoft/Microsoft365DSC | `68d7711` |
| microsoft/zerotrustassessment | `5937610` |
| nccgroup/ScoutSuite | `7909f2f` |

## Summary table

| Tool | Default output | Zip of the assessment output? | Sensitive-data handling in output |
|---|---|---|---|
| ScubaGear | Timestamped folder: summary HTML + `IndividualReports/` + one consolidated JSON + 2 CSVs | No | Masks credential parameters in its log only; no redaction of results |
| Maester | `./test-results/`: HTML, JSON, Markdown, Markdown summary (CSV/XLSX opt-in) | No (zip appears only in a docs runbook sample) | `-RedactUserIdentity None/HtmlOnly/AllOutputs` |
| Monkey365 | `monkey-reports/<GUID>/` in formats chosen by `-ExportTo` | `-Compress` switch is declared and documented; wiring **not verified** | None found |
| Prowler CLI | `output/` files per format + `output/compliance/` CSVs | CLI: no. Prowler App/API: yes, one zip per scan (Python `zipfile`) | Per-model `sensitive_fields` masked to `REDACTED` |
| Microsoft365DSC | Report files from a configuration (`-Type` one of five) | Not for reports; yes for its diagnostic package (`Compress-Archive`) | Diagnostic package has `-Anonymize`; MOF credential encryption via certificate |
| Zero Trust Assessment | `<Path>/ZeroTrustAssessmentReport.html` + `zt-export/` (raw export, DuckDB, JSON) | Only the optional log support package | Console warning to delete the export folder and restrict the report |
| ScoutSuite | Multi-file HTML site + JSON (or SQLite) result DB | No (it unzips bundled third-party assets *into* the report dir) | None found |

## Per-tool findings

### CISA ScubaGear

- **Layout.** `docs/execution/reports.md`: each run writes a time-stamped subdirectory containing `IndividualReports/` (per-product detail), `BaselineReports.html` (summary, auto-opened), `ScubaResults_{UUID}.json` (metadata, counts, results *and raw provider output*), `ScubaResults.csv` and `ActionPlan.csv` (failing SHALL controls with blank fields for cause and remediation plan). Folder name: `$OutFolderName_<timestamp>` (`PowerShell/ScubaGear/Modules/Orchestrator.psm1`, line ~483).
- **Volume/format flags.** `-OutFolderName`, `-OutReportName`, `-OutJsonFileName`, `-OutCsvFileName`, `-OutActionPlanFileName`, `-KeepIndividualJSON` (legacy unmerged JSON), `-NumberOfUUIDCharactersToTruncate`, `-DarkMode`, `-Quiet` (do not open the browser) (`Orchestrator.psm1` comment help, lines 76-120).
- **Zip.** None for results. The only `ZipFile` use is extracting a NuGet package in `Modules/Connection/ConnectHelpers.psm1`.
- **Sensitive data.** The invocation log masks `CertThumbprintParams` and `ClientSecretParams` as `***REDACTED***` (`Orchestrator.psm1` ~line 521). No redaction or encryption of the results JSON found.
- **HTML.** Multi-file: a summary page linking per-product pages in `IndividualReports/`.
- **UX note.** The consolidated JSON replaced several loose JSON files by default; the old layout survives behind `-KeepIndividualJSON`. `ActionPlan.csv` is a client-facing work sheet.

### Maester

- **Layout.** With no `-Output*` set, `./test-results/` gets `TestResults-<timestamp>.html`, `.md`, `-summary.md`, `.json`, plus `-affected-objects.json` when objects were recorded (`powershell/public/run/Invoke-Maester.ps1`, lines ~410-440).
- **Flags.** `-OutputFolder`, `-OutputFolderFileName`, `-OutputHtmlFile`, `-OutputMarkdownFile`, `-OutputMarkdownSummaryFile`, `-OutputJsonFile`, `-ExportCsv`, `-ExportExcel`, `-IncludeAffectedObjects`, `-NonInteractive`, `-PassThru` (same file).
- **Zip.** None in the module's run path. `Compress-Archive` appears in `powershell/tools/Save-MaesterOffline.ps1` (packaging the module for offline install). `website/docs/monitoring/azure-automation.mdx` shows a user runbook that names a `MaesterReport<date>.zip`; the GitHub docs (`website/docs/monitoring/github.mdx`) rely on `actions/upload-artifact`, which zips at the CI layer.
- **Sensitive data.** `website/docs/export-results.md`: `-RedactUserIdentity` replaces display names, UPNs and object ids with a stable `UniqueId`; values `None` (default), `HtmlOnly` (machine-readable exports keep real identifiers), `AllOutputs`. The docs advise `AllOutputs` "when any file besides the html report leaves the security team, for example as a pipeline artifact or mail attachment", and warn redaction is best effort (free text naming a user the run never read is not caught).
- **HTML.** Single HTML file per run (one `.html` path is written). Whether it is fully self-contained was **not verified** from source.

### Monkey365

- **Flags.** `-ExportTo` accepts `CSV`, `JSON`, `CLIXML`, `HTML` (multi-valued); `-OutDir`; `-Compress` with help text "Compress Monkey365 output to a ZIP file" (`src/monkey365/Invoke-Monkey365.ps1`, lines ~204-210).
- **Docs.** `docs/docs/configuration/general-options.md`: "`-Compress` ... will compress all the output data into a single zip file (Default folder is monkey-reports\GUID\zip)"; default output folder `monkey-reports`.
- **Implementation.** `src/monkey365/core/modules/monkeyutils/public/Out-ZipFile.ps1` builds the zip in memory with `System.IO.Compression.ZipArchive` (no password/encryption; .NET's `ZipArchive` has none). A grep of `src/` found no caller of `Out-ZipFile` and no read of `$Compress`, so **whether `-Compress` currently produces a zip is not verified**.
- **Sensitive data.** No redaction or warning found.

### Prowler (M365 provider)

- **Layout.** `docs/user-guide/cli/tutorials/reporting.mdx`: default CSV and JSON-OCSF; file name `output/prowler-output-ACCOUNT_NUM-OUTPUT_DATE.format`; all compliance reports always generated into `output/compliance/` (`prowler/lib/outputs/compliance/compliance.py`, ~line 97). M365 compliance frameworks ship as `prowler/compliance/m365/` (CIS 4.0/6.0/7.0, ENS, ISO 27001, ThreatScore).
- **Flags.** `--output-formats/-M` from `["csv", "json-asff", "json-ocsf", "html", "sarif"]` (`prowler/config/config.py` ~line 216), `--output-filename`, `--output-directory`, `--status`, `--unix-timestamp` (`prowler/lib/cli/parser.py`).
- **Zip.** The CLI does not zip. The Prowler App backend does: `_compress_output_files` in `api/src/backend/tasks/jobs/export.py` (~line 180) writes `<output_directory>.zip` with Python `zipfile.ZIP_DEFLATED`, and `docs/user-guide/tutorials/prowler-app.mdx` ("Download the Outputs") says users get "a single `zip` file" holding the CSV, JSON-OCSF and HTML reports. No encryption.
- **Sensitive data.** `prowler/lib/check/redact.py` masks fields a resource model lists in `sensitive_fields` (e.g. EC2 `user_data`, Lambda `environment`) to `REDACTED`. No M365 model declaring `sensitive_fields` was found in `prowler/providers/m365`. Identity data (user names) is not redacted.
- **HTML.** Single HTML file per scan (format `html`); self-containment **not verified**.

### Microsoft365DSC

- **Reports.** `docs/docs/user-guide/get-started/generating-reports.md`: `New-M365DSCReportFromConfiguration -Type` CSV, HTML, Excel, Markdown or JSON, one report per call, from an exported configuration (`Modules/Microsoft365DSC/Modules/M365DSCReport.psm1`, `ValidateSet` ~line 1081). Excel requires Office installed.
- **Zip.** Not for reports. `Export-M365DSCDiagnosticData` (`Modules/Microsoft365DSC/Modules/M365DSCLogEngine.psm1`, ~line 345) collects logs into a zip with `Compress-Archive`, and has an `-Anonymize` path that rewrites text and replaces machine names with `[SERVER]`.
- **Sensitive data.** `docs/docs/user-guide/get-started/securing-configurations.md`: credentials compiled into MOF files are plain text by default, "a big security concern"; the remedy is a certificate (`Set-M365DSCAgentCertificateConfiguration`) to encrypt them. This is the one peer that encrypts at rest, and it does so with a certificate, not a zip password.

### Microsoft Zero Trust Assessment

- **Layout.** `src/powershell/public/Invoke-ZtAssessment.ps1`: `-Path` defaults to `./ZeroTrustReport`; writes `ZeroTrustAssessmentReport.html` (and a `-classic.html`) at the top, and a `zt-export/` folder with the raw tenant export, a DuckDB database (`zt-export/db/zt.db`) and `ZeroTrustAssessmentReport.json` (~lines 410-590).
- **Zip.** Only the optional support package (`-ExportLog`), a ZIP under `<Path>\log\` (`docs/troubleshooting.md`, line ~28).
- **Sensitive data.** At the end of each run `Show-ZtiSecurityWarning` (~line 204) prints: "The report and export folder contain sensitive tenant information. Please delete the export folder and restrict access to the report... Share the report only with authorized personnel." `docs/troubleshooting.md` warns that support packages can contain tenant identifiers and user information. No encryption or redaction found.
- **UX note.** The deliverable (HTML) is separated from the raw working data (`zt-export/`), and the tool tells the operator to delete the latter.

### ScoutSuite

- **Layout.** `--report-dir`, `--report-name`, `--no-browser`, `--result-format json|sqlite` (`ScoutSuite/core/cli_parser.py`, ~lines 367-416). The HTML report is a multi-file site: `ScoutSuite/output/html.py` extracts a bundled `includes.zip` of third-party assets into the report directory and copies static files beside it.
- **Zip / sensitive data.** No output zip; no redaction found. Last commit 2024-05-10, so treat as dormant.

### CIS benchmark scripts

No well-known, actively maintained standalone CIS M365 PowerShell project was checked from a primary source in this pass. Prowler's `prowler/compliance/m365/cis_7.0_m365.json` is the CIS coverage found. **Not verified:** other community projects (for example "M365-SAT").

## Implications for TenantPosture

**Patterns worth copying**

1. *One consolidated machine file plus a separate human deliverable* (ScubaGear's merged JSON, Zero Trust Assessment's top-level HTML vs `zt-export/`). TenantPosture's default (self-contained HTML + results JSON) already matches this; the zip question is mostly about `-AllFiles` and the `-report/` site.
2. *Zipping belongs at the hand-off layer.* Every peer that produces an output zip does it where the files leave the operator: Prowler App's download, Maester's CI artifact and runbook samples. No peer's CLI zips its assessment output by default; Monkey365 is the only one with an opt-in flag, and its wiring could not be confirmed.
3. *Audience-scoped redaction* (Maester `-RedactUserIdentity HtmlOnly|AllOutputs`) is the most direct precedent for "the client copy should not carry UPNs".
4. *A plain end-of-run reminder* (Zero Trust Assessment) that names the sensitive folder and asks the operator to delete it.

**Common approach to sensitive data.** None of the peers encrypts its assessment output. The norms are: mask credentials in logs (ScubaGear), mask named sensitive fields (Prowler), optional identity redaction (Maester), and warn the operator (Zero Trust Assessment). Microsoft365DSC encrypts only credentials in MOF files, using a certificate. An unencrypted zip of the results JSON would therefore match peer practice but would still conflict with TenantPosture's own rule ("raw data is ... never written to disk unencrypted"); that rule, not peer practice, is the binding constraint. Note that the results JSON already sits on disk unencrypted today, so a zip neither creates nor fixes that exposure; it makes it easier to move as one object.

**Questions for the owner**

1. **Contents.** Does `-Archive` package what the chosen profile wrote (default, `-SkipReportSite`, `-AllFiles`), or a fixed client set (HTML + report site, no results JSON)? Is the IR mode (IPs, geolocation) in scope at all?
2. **Loose files.** After zipping, are the loose files kept (zip as a copy for sending) or deleted (zip as the only artifact)? Deleting the JSON breaks `-Delta`, fleet and proof-of-fix inputs that read saved results.
3. **Protection.** Given the "never unencrypted" rule: (a) exclude the results JSON from the archive, (b) add an identity-redaction option in the Maester style before packaging, (c) encrypt with something .NET actually supports (for example a certificate or CMS envelope, not zip passwords, which `Compress-Archive`/`ZipArchive` cannot write), or (d) accept unencrypted and print a Zero Trust Assessment style warning? Which, and is the rule's wording to be revised?
4. **Batch.** One zip per client next to `batch-summary-*.md`, one zip for the whole batch, or both? A whole-batch zip mixes clients' data in one object.
5. **Naming.** Reuse the existing `<tenant>-<yyyyMMdd-HHmmss>` stem (`<tenant>-<stamp>.zip`) so the archive sorts with the results file, and should the zip hold a top-level folder of the same name so it does not scatter files on extraction?
