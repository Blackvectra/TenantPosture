# Changelog

## Unreleased

- **[Fix] A relative path means the folder you are in.** After a `cd` inside PowerShell, a relative `-OutputPath`, `-OutputRoot` or `-ReportsPath` created its folder under the folder PowerShell was started in, and a relative `-ClientsFile` was looked for there; several offline scripts then failed because half of the code used one folder and half the other. Every entry script now resolves these paths through one function, `Resolve-TPFullPath` (`Lib/Get-TPDataRoot.ps1`), against the current folder, as cmdlets do; `~` works too. The endpoint script does the same, so its check for junctions in the path also sees the first folder of a relative path. `TP.RelativePaths.Tests.ps1` runs twelve scripts from a changed folder and holds every script to the rule. A full path behaves as before.
- **[Fix] A limited Conditional Access policy no longer earns a pass.** Several checks asked only whether a matching policy is on, so a policy for one pilot account, one application, one office or one browser could pass as if it protected everyone. Every check that reads Conditional Access, 22 judgments in all, and the 11 templates of the Conditional Access view are now tested against each way a policy can be limited, one at a time (`TP.CALimitedPolicies.Tests.ps1`), and each finding names the policy, what limits it and whom it therefore does not cover (the old sentence read "only a narrower policy delivers it" without saying what "it" was). An application filter and two conditions nothing read before, insider risk levels and the old device state condition, count as limits; of an attribute filter the tool records only that one is set. No new permission. **Verdict effect, where the only matching policy is limited:**
  - **Pass to Gap:** AAD-10.1 (high user risk), AAD-11.5 (strict location enforcement), AAD-11.8 (terms of use), AAD-11.9 (workload identities) and AAD-11.10 (risky agents). Terms of use for guests alone no longer pass, and AAD-11.9 needs every owned service principal, high risk and a block.
  - **Pass to Partial:** AAD-2.1 when a track's only policy is limited, AAD-11.4 (token protection) for some users only, AAD-10.4 when a guest type or organization is left out, AAD-11.7 when a privileged role is left out, and any of these checks when every matching policy excludes the same account (until it is recorded as an approved emergency account) or the same agent identity.
  - **Partial to Gap:** AAD-1.1 (legacy authentication) and AAD-1.2 (MFA for all users) for a policy that reaches only some people or sign-ins; AAD-1.4 and AAD-1.5 (sign-in and user risk) for one policy that sets both risk conditions, which Microsoft says applies only when both are present; AAD-1.3 and the administrator track of AAD-2.1 for MFA that leaves out any of the 14 administrator roles Microsoft recommends at least. A policy in report-only mode for everyone keeps its half credit.
  - **Gap to Partial:** AAD-1.3 when phishing-resistant MFA covers those 14 roles and misses only Global Reader, which CIS also lists.
  - **Conditional Access view:** a limited policy reads "Partly in place", never "Enforced", and the row says what limits it.
  - **To not assessed:** AAD-11.9 and AAD-11.10 from an older results file whose policy would pass, because it does not say whether an attribute filter is set; and AAD-11.7 when the tenant's role list, or whether a role is privileged, was not read and no policy covers all users.
- **[Docs] Five control descriptions said something the check or Microsoft does not.** AAD-11.5 promised session revocation when risk changes; strict enforcement is about the network address. AAD-11.7 offered hybrid join, which the check does not accept. AAD-10.1, AAD-11.8 and AAD-11.9 did not say who the policy must cover. `Config/controls.json` and `baselines/aad.md` now match each other and the code.
- **[Security] A run reads only from sessions it opened for this tenant.** The SharePoint shell was read whenever `Get-SPOTenant` existed in the window, so a session opened earlier for another client could supply this client's SharePoint settings. It is now read only after this run's own sign-in to this tenant, and the batch run signs out of SharePoint between clients. A Graph session the run refused (another tenant) stays open in the window and nothing is read from it, and an Exchange session is reused only when no Exchange session for another tenant is open beside it. **Who is affected:** a run made in a PowerShell window that was still signed in to another client's SharePoint with `Connect-SPOService`, with or without `-IncludeSharePointShell`; run that client again.
- **[Security] Passwords and tokens stay out of saved files.** .NET names a proxy that refuses a connection in full, user and password included, so a run with a password in its proxy variable wrote it to the results JSON and to the findings that say a lookup did not complete. `Protect-TPSecretText` (`Lib/Add-TPFinding.ps1`) now removes credentials from every exception, coverage note, finding, recorded reason and results file, from what `Apply-TPBaseline.ps1` saves and shows, and from a failed sign-in shown on the screen. Requests that carry a token or an API key are sent with debug output off, because the web cmdlets write request headers to the debug stream. **If your proxy address holds a password,** treat results files from earlier runs as holding it, and change it if one was shared.
- **[Security] `Apply-TPBaseline.ps1` excludes only approved emergency accounts.** The Conditional Access policies it creates excluded any group whose name started with "Break Glass" or "Emergency Access" and any Global Administrator named like one, and the prompt gave only a count, so whoever could name a group could leave the MFA policy. It now reads the client's approved `EmergencyAccess` record, checks each object ID in the connected tenant, excludes those and nobody else, names them where the change is approved, and warns when there is nobody to exclude. **What to do:** record the client's emergency accounts under `EmergencyAccess` in `Config/baseline-exceptions/<tenant-domain>.psd1` (`example.psd1` shows the form) before creating a policy; an account known only by its name is no longer excluded.
- **[Security] The report viewer's key reaches no other local server.** The launch key was held in a cookie, and a browser sends a `127.0.0.1` cookie to every port, so any other web server on the same computer that the browser opened received it and could read every report while the viewer ran. The address now carries the key after the `#`, which a browser sends to no server; the page keeps it in that tab's session storage and sends it as a header. A report opens through a ticket for that one run, and no cookie is set.
- **[Fix] The viewer's server file loads by itself again.** `Lib/Start-TPWebServer.ps1` failed when it was loaded without the module, which is how the live viewer tests and the dynamic scan (`dast.yml`) start it, so neither could run. The viewer itself was not affected.
- **[Security] The endpoint script's result folder is created protected.** A missing result folder was created first and protected in a second step, so a standard user who put a junction there in between had SYSTEM write the access list onto the junction's target. The folder is now created with its access list in one step, and one that is already there has its link and owner judged again, on every run, before its list is set. `tp.cmd` started a bare `pwsh`, which cmd looks for in the current folder first; it now starts PowerShell by its full path. Run `tp install` again to rewrite a launcher an earlier version made. The Windows parts were tested on Linux with the Windows cmdlets stood in for, not on Windows.
- **[Security] Client files are private from the moment they exist.** Questionnaires, answer and exception files, the status and plan exports, the rollback log and the PDF renderer's working folder were created first and restricted afterwards, or not restricted. They are now created so that only their owner can open them, and the rollback log must exist before `Apply-TPBaseline.ps1` makes its first change. Per-client baseline exception files are ignored by git, and the client-data gate refuses a file in any per-client `Config` folder.
- **[Security] Two readers refuse hostile input.** The SCAP import refuses XML nested deeper than 200 levels, which ended the whole process before. The Power Platform reader does not follow a next page on another host, and records the list as cut short, so it is never read as complete.
- **[Security] EMAIL-4.1 no longer trusts an app's own word that it is Microsoft's.** `publisherName` is text the publisher types, so an app that gave itself any publisher name was rated lower. The check now reads which organization owns the app and its verified publisher (`Get-TPAppOwnerClass`), and only Microsoft's own tenants make an app Microsoft's. **Verdict effect:** a risky grant to an app from another organization with no verified publisher is Critical whatever its name; Microsoft's own apps, this tenant's and ones that could not be looked up are High.
- **[Security] Older modules with published vulnerabilities are refused, and module signatures are checked.** `Microsoft.Graph.Authentication` must be 2.38.0 or later and `MicrosoftTeams` 8.0.0 or later; earlier releases bundle libraries with published vulnerabilities (CVE-2026-44503; CVE-2024-21907, CVE-2024-21319, GHSA-73j8-2gch-69rq). The run, the installer and the health check read one list (`Get-TPRuntimeModuleSpec`), and `Install-TPRuntimeModule` is the only code that installs a module: it names the PowerShell Gallery and, on Windows, refuses a package whose files carry no valid signature. **What to do:** run `tp setup` once. An unattended run on a computer with an older Teams module stops with exit code 1 until it is updated, or runs with `-SkipTeams`. The Windows signature check has not been run on a Windows computer yet.
- **[Security] The tool says when PowerShell itself is missing a security fix.** PowerShell 7.6.11 and 7.7.1 fix three vulnerabilities (CVE-2026-142658, CVE-2026-142659, CVE-2026-141674). `tp setup` and the installer now warn on an older patch of a supported version and print the command that installs 7.6.11; a run is not blocked. The floors are in `Config/powershell-lifecycle.json` with the date they were read.
- **[Security] The questionnaire PDFs' Python packages are pinned.** reportlab 5.2.0, pillow 13.0.0 and charset-normalizer 3.5.3 are pinned by version and SHA-256 in `tools/runtime-questionnaire-requirements.txt`; the installer holds a copy that is already present to those versions. `docs/security/SBOM.md` and `docs/security/THREAT-MODEL.md` named module versions and a hash check the code did not have; they now state what it does, and `TP.RuntimePins.Tests.ps1` compares them with the code.
- **[Security] The release workflow can sign releases with Azure Artifact Signing.** Off until the repository variable `TP_RELEASE_SIGNING` is `azure`; until then nothing changes and release notes still say "Unsigned release". When on, one job signs every PowerShell file that ships and a catalog over the rest (`Build/Invoke-TPReleaseSigning.ps1`), signed in to Azure with OpenID Connect, so no key or secret is stored; a second job that cannot sign checks the result (`Build/Test-TPReleaseSignature.ps1`), and nothing is packaged without it. The signing tools are pinned by SHA-256 (`Build/signing-tools.psd1`). A script with non-ASCII text gets a UTF-8 byte-order mark first: without one Windows can read it in the computer's own code page, and the signature would fail on some computers (Microsoft KB5135999). The archive's files are now copied in a job of their own (`stage`), and the workflow can be run by hand as a rehearsal that publishes nothing. Setup: `docs/RELEASING.md`. Not yet run on GitHub or against a real signing account.
- **[Maintenance] Three pinned modules moved to their current release.** Pester 6.2.0 to 6.3.0, Microsoft.Graph.Authentication 2.41.2 to 2.42.0 and MicrosoftTeams 8.0.0 to 8.1.0 (`tools/pinned-modules.psd1`, version and SHA-256 together). Pester runs the suites; the other two are the versions the tool is pinned to, which CI does not install and no live run has used yet.
- **[Docs] The security references name the current editions.** `SECURITY.md` listed the OWASP Top 10:2021 while the test suite claimed 2025, and every "ASVS v5" section number in the repository was wrong for version 5 (V12.3.1, cited for path traversal, is encrypted transport there). `SECURITY.md`, `README.md`, the script comments and `TP.Security.Tests.ps1` now use OWASP Top 10:2025 and ASVS 5.0.0 numbering. Two citations that no version 5 requirement supports (file encoding and file permissions) are removed. No check changed.
- **[Fix] A Conditional Access policy with an application filter was judged as if it covered every application.** A filter includes or excludes applications by custom security attributes (Graph v1.0, `conditionalAccessApplications`), which the tool does not read. The collector recorded that a filter was present, but `Get-TPCANarrowing` ignored it, so an "All resources" policy whose filter leaves applications out could satisfy AAD-1.2, INT-1.2 and the other controls judged by the shared coverage rule. Such a policy is now narrowed by "limited by an application filter", like one that excludes applications; the Conditional Access view reads it as Similar, never Enforced, and the per-account MFA reading as undetermined. EXO-12.2 reports it as not assessed when the verdict depends on whether the policy reaches Exchange Online. **Score effect:** a tenant that relies on a filtered policy can lose a pass it had not earned; one with no application filter is unchanged. Pinned by `TP.CANarrowing.Tests.ps1` and `TP.SettingGapChecks.Tests.ps1`.
- **[New] Seven settings no control judged.** Each was either read and never scored or not read at all.
  - **EXO-12.1, Direct Send Rejected** (Medium, CIS 6.5.5). Direct Send lets anyone deliver unauthenticated mail that claims to come from the organization's own domain.
  - **EXO-12.2, Outlook on the Web Attachments Limited on Unmanaged Devices** (Medium). Needs the mailbox policy value and a Conditional Access policy with app-enforced restrictions together; a policy that keeps unmanaged devices out of Exchange Online also meets it.
  - **TMS-5.7, Teams Chats Do Not Create Guest Accounts** (Low), in every messaging policy in force.
  - **SPO-5.8, SharePoint Site Creation Restricted to Administrators** (Low).
  - **AAD-18.1, Self-Service Password Reset Off for Administrators** (Low). Microsoft's default is on.
  - **AAD-18.2, Per-User MFA Disabled** (Medium, CIS 5.1.2.1). A new read-only collector asks Graph beta for each account, guests included, up to 2,000 accounts and 10 minutes (`Invoke-TPCollectAADPerUserMfa -MaxReads`, `-MaxMinutes`). A read that stops early can report an account that is left on, never that none is.
  - **AAD-18.3, Administrator Accounts Hold No Application Licenses** (Medium, part of CIS 1.1.4; the manual row stays for the rest). Where a group holds Global Administrator it is not assessed rather than passed, because who is eligible for the group through PIM is not read, unless the tenant has no PIM license.

  No permission is added. **Score effect:** seven controls join the denominator where they were read. Several are Gaps on Microsoft's defaults, so expect a lower score on the next run with nothing changed in the tenant. A results file from before this change shows most of them as not assessed. In the NRG Security Baseline, `CIS-6.5.5` and `CIS-5.1.2.1` become automated rows and AAD-18.3 is added beside `CIS-1.1.4`. The run makes one more Graph request per account. Not run against a live tenant; `docs/TP-LIVE-VALIDATION.md` lists what to confirm.
- **[Docs] The control and severity counts at the top of `baselines/aad.md`, `exo.md`, `teams.md` and `sharepoint.md`** had fallen behind the controls listed below them, and now match the catalog.
- **[Dependency] pypdf 7.4.2 (was 7.4.0), the PDF reader of the questionnaire importers.** 7.4.1 limits the memory a PDF's ASCII85 data can use, and 7.4.2 corrects that limit. The operator installs it: `pip install --require-hashes -r tools/runtime-pdf-requirements.txt`.
- **[Dependency] TruffleHog 3.101.0 (was 3.100.2) in the secret scan**, the action and the scanner image together, and the current .NET SDK base image for the OSS Scanner. Neither ships in a release.

## v5.0.0 (2026-12-28)

Three months of work since v4.14.3: one command instead of a list of scripts, an installer that checks
where a release came from, new client and MSP reports, GCC High and DoD support, and a large number of
corrected verdicts. The major version changes because PowerShell 7.6 is now required.

### Before you upgrade

- **PowerShell 7.6 or later is required.** An older version stops before anything runs, the offline tools
  included: `winget install --id Microsoft.PowerShell --version 7.6.11.0 --installer-type wix --source winget`.
  On 7.6 the Exchange module must be 3.10.0 or later; `tp setup` reports what is missing.
- **Consent again in each client tenant.** The assessment asks for new read-only Graph permissions
  (`docs/agent/collection-and-evaluation.md`, "Graph Scopes"). Until a tenant consents, the controls that
  need them report which permission is missing. Run `.\Grant-TPGraphConsent.ps1 -TenantDomain client.com`
  once per tenant. Four permissions no call needs are no longer requested; a consent already given stays
  until an administrator removes it.
- **Scores move without the tenant changing.** Many controls now judge what the setting means, who it
  covers and whether it was read at all. Run a new assessment before comparing a client with an older
  report, and do not present the difference as the client's own progress or decline.
- **Each run has its own folder:** `output\<client>\<time>\client\` for the client's documents and
  `internal\` for the rest. Older runs keep working where they are; a script of yours that reads
  `output\` directly needs the new path.
- **Deprecated, removed in the next release:** `-Web`, `-RegisterApp` and `-DistributionListsOnly` on
  `Invoke-TPAssessment.ps1`, now `Start-TPViewer.ps1`, `Register-TPTenant.ps1` and
  `Invoke-TPDistributionListAssessment.ps1`; and `New-TPAiUseReview.ps1`, now `New-TPAiReadinessReview.ps1`.

### Highlights

- **Easier to run:** the `tp` command and menu, `tp setup`, report presets, and a run that ends by saying
  what went wrong and what to open.
- **Installing and updating:** `Install-TenantPosture.ps1` and `tp update` check GitHub's signed build record
  before unpacking, and an installed copy keeps client data outside the program folder. The scripts carry no
  Windows code signature.
- **Client reports:** the AI readiness review, prospect snapshot, HIPAA report and security configuration
  review as PDFs, Conditional Access and Intune checklists, and views for CISA BOD 25-01 and the Essential Eight.
- **For an MSP:** the fleet dashboard, drift report, proof of fix, onboarding report, change impact and
  change timeline, and `clients.json` filled from GDAP.
- **Government clouds:** GCC, GCC High and DoD tenants are read from their own endpoints, and a client's
  cloud is checked before any sign-in.
- **More evidence:** new controls for Copilot Studio agents, Intune, Teams, Exchange and Entra ID, control
  selection, and citations moved to CIS Microsoft 365 Foundations v7.0.0 and ScubaGear v2.0.0.
- **Optional AI:** a local, read-only MCP server over saved results, and commentary with your own key, off
  until configured. Neither decides a verdict.

### All changes

- **[Test] The archive the release workflow builds is installed and started.** The installer's tests used a small archive of their own, so a folder missing from the release, a changed archive layout or a wrong `FILES.sha256` would first show on a user's computer. `TP.Installer.Tests.ps1` now runs the packaging step of `release.yml` itself, installs the result and starts `tp`. The download and GitHub's build record are still stand-ins.
- **[Feature] An installer and `tp update`.** `Install-TenantPosture.ps1`, a release asset, downloads a release, has `gh` verify GitHub's signed build record for it (this repository, `release.yml`, that version's tag, a GitHub-hosted runner; no account needed), and only then unpacks it into its own version folder under `%LOCALAPPDATA%\Programs\TenantPosture` and creates the `tp` command. No administrator rights, no execution-policy change, no switch to skip the check. `release.yml` now uploads the installer and the attestation bundle (`TenantPosture-v<version>.sigstore.json`), and lists the installer in `SHA256SUMS`. The scripts are still not signed for Windows. `tp.cmd` names an installed copy through `%LOCALAPPDATA%`, so a user name outside ASCII works, and ends on one line, so an update can rewrite it while it runs.
- **[Feature] Client data can live outside the program folder.** When the folder above the program holds the installer's marker, reports, `clients.json`, answer files, baseline exceptions, group naming rules, AI readiness rules and your profiles and branding default to `%LOCALAPPDATA%\TenantPosture`, so replacing the program folder cannot remove or overwrite them; a shipped profile or the shipped branding is used when you have none of that name. **A cloned or unzipped copy keeps every file where it was.** `Lib/Get-TPDataRoot.ps1` is the one definition and `TP.DataFolder.Tests.ps1` fails when a script builds such a path itself. `tp setup` prints the data folder of an installed copy, and `Apply-TPBaseline.ps1` names the folder it searched when it finds no results file.
- **[CI] The TruffleHog scanner is pinned, not only its action.** `secret-scan.yml` pinned the action to a commit, but the action runs a container image whose version defaults to `latest`, so the scanner could change with no change here. The workflow now passes the action's own release with its SHA-256 digest. Dependabot updates the action only: `TP.WorkflowSecurity.Tests.ps1` fails until the version and digest are updated with it.
- **[Dependency] pypdf 7.4.0 (was 7.3.1), the PDF reader of the questionnaire importers.** The release limits the number of articles it accepts from a PDF and no longer stores decoded stream data during text extraction, both listed as security fixes in its changelog. `tools/runtime-pdf-requirements.txt` pins it by SHA-256; `tools/Generate-SBOM.ps1` and `docs/security/SBOM.md` state the same version.
- **[Feature] `tp`: one command instead of a list of scripts.** `tp` opens a menu; `tp assess contoso`, `tp report`, `tp compare`, `tp investigate` and the rest skip it (`tp help`). `.\tp.ps1 install` makes it available in every terminal for the signed-in user, without administrator rights. It starts the existing scripts, each in its own process, and offers nothing that changes a tenant. A client run that saved nothing exits 4, where the batch runner alone ends with 0.
- **[Feature] Report presets.** `-Preset Standard|Prospect|Onboarding|Compliance` on `Invoke-TPAssessment.ps1` and `Invoke-TPBatchAssessment.ps1` names a usual set of reports (`Get-TPReportPreset`), and `tp assess contoso prospect` or the `tp` menu picks one. It only chooses which documents are written. A combination a client's run would refuse stops a batch before its first sign-in.
- **[Feature] `tp setup` checks this computer before it installs anything.** It reports each module, the PowerShell version, the module folder, the output drive, the clients file and the optional parts, changes nothing, and starts `Install-TPPrerequisites.ps1` only after a yes. Exit 0 means ready, 4 not ready.
- **[Change] One folder per run.** An assessment writes `output\<client>\<time>\client\` (documents written for the client) and `internal\` (results JSON, run log, remediation script and working files) instead of putting every run's files side by side. File names are unchanged. **Older runs keep working where they are;** the viewer, MCP server, fleet dashboard, drift report, batch tenant check, run ledger and `Apply-TPBaseline.ps1` read both layouts. **A script of your own that looks for `output\*-results.json` must now look in `output\*\*\internal\`.** The drift report now refuses to pair runs of two clients whose domains share a first label (contoso.com and contoso.net).
- **[Feature] A run ends by saying what went wrong and what to open** (Blackvectra/TenantPosture#489, item 2): the exit code's meaning, each failed or partial read with its reason, the two folders and the report to open first.
- **[Security] The module loader's path guard followed its comment, not the platform.** `TenantPosture.psm1` said `Resolve-Path` follows symbolic links and compared its output with the module root as a bare prefix. `Resolve-Path` does not follow links (a link's own path comes back), so a link inside a code folder pointing outside the module passed, and a sibling folder whose name begins with the module folder's passed the prefix. `Apply-TPBaseline.ps1` compared `GetFullPath` output the same way and only skipped a file. The one rule is now `Test-TPPathInsideRoot` (`Lib/Test-TPPathInsideRoot.ps1`, not exported): the full path must lie under the root with a separator after it, and no component below the root, the file included, may be a symbolic link or junction (a OneDrive placeholder is not a link and still loads). The loader loads it first by fixed name after checking that neither `Lib` nor the file is a link, then skips with a warning any file it refuses; `Apply-TPBaseline.ps1` throws instead of skipping. New suite `TP.LoaderGuard.Tests.ps1`; the source pin in `TP.Security.Tests.ps1` now names the guard. Exploiting the old check needed write access to the module folder.
- **[Fix] `Apply-TPBaseline.ps1` fails closed on its tenant pin and helpers.** `Assert-TPApplyTenantPin` checked only the first open Exchange Online session and passed one whose tenant ID it could not read, and a failed read of the sessions counted as no session; every open session must now report the expected tenant ID, and a failed read stops the run. A missing `Lib/Set-TPSensitiveFileAcl.ps1` (rollback log not hardened) or `Lib/Get-TPBreakGlassExclusions.ps1` (Conditional Access policies with no emergency-access exclusion) only warned; every Lib helper is now required and goes through the path guard and the `-RequireSignedCode` check (`Assert-TPApplyHelper`). The script sets `$ErrorActionPreference = 'Stop'`; every tenant write in `Apply/` already passed `-ErrorAction`. Under `-RequireSignedCode` the first helper refused is now `Lib/Test-TPPathInsideRoot.ps1`. Pinned in `TP.LoaderGuard.Tests.ps1` and `TP.ApplyDispatcher.Tests.ps1`.
- **[Fix] Module re-imports stay inside their version caps.** `Connect-TPServices` force-imported the newest `Microsoft.Graph.Authentication` installed, past the manifest's `MaximumVersion`; it now takes the newest within `Get-TPRequiredModuleRange`. The viewer imports Pode with `-MaximumVersion 2.99.99`. A reused Graph session's console line names its tenant. `-ExpectedTenantId` is not made mandatory for reuse: a run that names no tenant assesses the session it finds, as documented.
- **[Fix] A refused SharePoint tenant-settings read did not make the maturity label provisional.** `Invoke-TPCollectSharePoint` recorded no section status and registered no coverage, so a 403 on `/admin/sharepoint/settings` (no `SharePointTenantSettings.Read.All` consent) left SPO-1.1 to SPO-1.5, SPO-2.1, SPO-2.8 and SPO-4.1 not assessed under an unqualified label. It now records `SectionStatus.TenantSettings` and `TenantSettingsShell` and registers the `SharePoint` coverage family from them. Pinned in `TP.SharePointSettings.Tests.ps1`.
- **[Fix] Sensitive files could not be written on a Windows host in another language.** `Get-TPSensitiveFileAccessRules` named SYSTEM and Administrators by their English account names (`NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators`), which Windows localizes (`VORDEFINIERT\Administratoren` on a German system), and `Test-TPSensitiveOutputFolder` compared the names it read back with those strings. The writer fails closed, so the results file, manifests and rollback logs could be refused there. The rules are now built from well-known security identifiers and the current user's SID, and the output-folder probe compares SIDs. Not run on a non-English Windows host: the change is checked in the source and by the Windows-only test on a Windows runner. Pinned in `TP.SensitiveFileWriter.Tests.ps1`.
- **[Fix] `Set-TPSensitiveFileAcl` followed links and passed a path to `chmod` as a possible option.** A path that is a link is now refused with a warning, so the permissions of the file it points to are not changed, and `chmod 600 -- <path>` ends the options, so a name that starts with `-` is a name. `Set-TPSensitiveFileContent`, the main writer, was not affected. Pinned in `TP.SensitiveFileWriter.Tests.ps1`.
- **[Fix] The MCP server's identity redaction.** Learned names were kept in a case-sensitive list scanned once per name, so a large run loaded slowly and `Alice Smith` and `alice smith` became two branches of the pattern; they are now one case-insensitive set. The pattern now has a two-second match timeout, and a string that reaches it is withheld rather than returned unredacted. Pinned in `TP.McpServer.Tests.ps1`.
- **[Fix] The MCP server recognizes an incident-response results file by its `Metadata.AssessmentMode`.** It recognized one by its folder, its name, a `DeepDives` key or an `EMAIL-`/`SIGNIN-` finding, so an Email-IR file with no finding that had been renamed or moved was served. Pinned in `TP.McpServer.Tests.ps1`.
- **[Fix] An MCP answer with `structuredContent` could reach twice the response cap.** The cap of about one million characters was checked on the text alone, and the structure was then attached beside it. Both now count. **Behavior change:** a client on protocol 2025-06-18 or later receives the narrow-the-query error for an answer over about half a million characters of JSON. Pinned in `TP.McpServer.Tests.ps1`.
- **[Feature] The prospect snapshot traces its top finding on a second page.** After the one-page summary, `-ProspectSnapshot` and `New-TPProspectSnapshot.ps1` now print a second page that follows the first entry in Top findings (never a chosen one) in five steps: the risk with the control's MITRE ATT&CK techniques; what the review read, naming each collection the control depends on and whether it was read whole, in part, skipped or not at all, with the expected value; why it is open, said from the finding's state; who a fix affects, from the run's change-impact view, as its tier and, for a change that can lock people out, counts with their unit, completeness and reason ("at least N mailbox(es); the list is not complete"), and whether an emergency-access account is on record to exclude; and the fix, whole, with the license it needs, whether the run found the tenant licensed and its improvement-plan track. The finding's detail and current value are not on this page, because both can name policies and groups. A results file without a change-impact view (from before it was recorded) renders with "who a fix affects was not determined". `Read-TPProspectSnapshotInput` returns the file's recorded `ChangeImpact`; `Get-TPProspectSnapshot` takes `-ChangeImpact`, `-RawData` and `-Coverage` and returns `Trace`; `ConvertTo-TPProspectValue` takes `-Subject` and `-MaxLength` (defaults unchanged). `Get-TPDependencyCoverageFamily` maps a raw-data key to its coverage family, and the change-impact report and the trace share their emergency-access and "none found" sentences (`Get-TPChangeImpactSentence`). AAD-1.2's change impact now says what its sign-in read cannot see. A view: no finding, no score. The summary still prints on one page and the trace on exactly one more, checked in headless Chromium. Pinned by `TP.ProspectSnapshot.Tests.ps1`.
- **[Fix] The prospect snapshot could print a Conditional Access policy or group name.** Evaluators write policy names into a finding's current value ("Legacy block: ... coverage by <policy>"), and the summary page screened that value for account names only. It is now also withheld, with the reason, when it holds the name of a policy, group or other object in the run's raw data. Names Microsoft gives (built-in roles, authentication strengths, "Default", "Global") and domain names do not hide a value.
- **[Fix] The `-FailOnScoreBelow` gate compares the unrounded worst-case score.** It compared the rounded score, so a raw 69.6 passed a threshold of 70, and the score leaves errored controls out by design, so a run in which half the checks errored and the rest passed scored 100 and passed any threshold. `Get-TPMaturityTier` now also returns `WorstCaseScore` and `WorstCaseRawScore` (every errored control counted as a gap, from `Get-TPCoverageScore -ErrorHandling Gap`; equal to the score when nothing errored), and the gate compares `WorstCaseRawScore` through the new exported `Get-TPThresholdScore`, which falls back to `RawScore` and then `Score` for a maturity block from before the field existed. The console line names the errored count and the unrounded value when they decide the breach. **Behavior change:** a run with errored controls, or a raw score just under the threshold, now exits 12 where it exited 0. The reported score and tier are unchanged. Pinned in `TP.TierCounting.Tests.ps1`.
- **[Fix] An evaluator that threw marked only the last control it wrote as errored.** `Invoke-TPEvaluatorSafe` added an Error finding only to the control whose finding the evaluator wrote last, so an evaluator that judges two controls per domain and threw on the second domain left the other control's first-domain pass standing as its verdict. Every control the run wrote before it threw now gets the Error finding. Pinned in `TP.TierCounting.Tests.ps1`.
- **[Fix] A collection status written in another case did not make the maturity label provisional.** `Get-TPMaturityTier` matched `Failed`, `Partial` and `Truncated` case-sensitively, so a `failed` section status read as complete. The match now ignores case. Pinned in `TP.TierCounting.Tests.ps1`.

- **[Feature] Change timeline (`New-TPChangeTimeline.ps1`).** An offline, internal view of one results file: the configuration objects it holds a created or last-modified date for (Conditional Access policies, Intune settings-catalog endpoint security policies, Exchange Online connectors and transport rules, application permission grants and groups), newest first, flagged with `-Since <date>` as created or changed since then. Writes `<tenant>-changes-<time>.html`, `.md` and `.csv`. A source that was not read is named and adds no row, and an application grant is listed only when its resource's section completed (otherwise the source reads `Read in part` and names the resources not read); the areas a results file carries no dates for are listed; the page says a date is not who and that a last-modified date is only the latest change. Reads no user accounts. New exports: `Read-TPChangeTimelineSource`, `Get-TPChangeTimeline`, `Get-TPChangeTimelineFlag`, `Get-TPChangeTimelineSourceMap`, `Publish-TPChangeTimeline`. A view: no finding, no score. Pinned by `TP.ChangeTimeline.Tests.ps1`.
- **[Fix] A Graph 401 told the operator to grant a permission.** `Get-TPGraphReadFailureNote` gave a 401 and a 403 the same note, naming the permission and roles the read needs. Microsoft documents a 401 as an access token that is "missing ... invalid or is expired" (Microsoft Learn, "Resolve Microsoft Graph authorization errors") and a missing permission, or a Conditional Access block (`insufficient_claims`), as a 403 ("Microsoft Graph error responses"). A 401 now says the token was not accepted and to sign in again, and names no permission; the 403 note is unchanged. Pinned in `TP.GraphRequest.Tests.ps1`. The verdicts are unchanged: only the Detail of a control whose read got a 401 changes. Not changed here: the PIM probe (`Lib/Get-TPPIMAlertCatalog.ps1`, `Collectors/AAD/Invoke-TPCollectAADPIM.ps1`) still reports a 401, 403 or 404 as one "PIM not available" cause list.
- **[Fix] `Test-TPSectionCollected` trusted any truthy `Success`.** A string `Success` of `"False"` is truthy in PowerShell, so a section of such a result counted as collected. `Success` now counts only as the boolean `$true` or absent (absent keeps a replayed older results file as collected); ConvertFrom-Json returns a JSON boolean as `[bool]`, so replayed results are unchanged. No collector in the repository sets a non-boolean `Success`, so no verdict changes; pinned in `TP.SectionHonesty.Tests.ps1`.
- **[Fix] An evaluator that was not loaded left its controls with no finding.** `Invoke-TPEvaluatorSafe` returned silently when the function named by `EvaluatorFunction` was not defined, for example when its file failed to load (a ModuleLoader exception). It now warns and adds an `Error` finding to each control the evaluator owns, as it already did when an evaluator threw, with a Detail that says the evaluator was not loaded. **Score effect:** none on a healthy load; on a broken load, those controls move from no finding (listed as not assessed) to Error. Pinned in `TP.EvaluatorResilience.Tests.ps1`.
- **[Test] A Graph write anywhere outside the What If evaluation now fails the suite.** `TP.CAChecklist.Tests.ps1` already failed a non-GET `Invoke-MgGraphRequest` in `Lib/`, `Collectors/`, `Evaluators/` and `Publishers/`. `TP.GraphRequest.Tests.ps1` now also covers the entry scripts, `Email-IR/`, `AI/`, `Mcp/`, `Web/`, `Cloud/` and `Device/`, and catches a Graph PowerShell cmdlet with a write verb (anything but Get, Connect, Disconnect, Select or Find), a non-GET `Invoke-RestMethod` or `Invoke-WebRequest` to Graph, and a splatted `Invoke-MgGraphRequest` outside the request wrapper. It pins the What If file to its one POST and the wrapper's `Method` to `GET`. `Apply/` and `Onboard/` are out of its scope by design. Described in `SECURITY.md`.
- **[Docs] How to revoke the consent `Grant-TPGraphConsent.ps1` leaves behind.** The organization-wide consent is a delegated permission grant (`consentType` `AllPrincipals`) that stays after sign-out. The script's help and `DEPLOYMENT.md` now say how a Cloud Application Administrator revokes it (Entra admin center, Enterprise apps > the application > Permissions > Admin consent, or `Remove-MgOauth2PermissionGrant`), that issued tokens stay valid until they expire, and that every user of that application in the tenant shares the grant (Microsoft Learn, "Review permissions granted to enterprise applications" and "Delete oAuth2PermissionGrant"). The tool still never revokes anything.
- **[Fix] The maturity tier crossed cut points by rounding, counted Critical and High per finding, ignored Partial and failed connections, and kept a pass after an evaluator threw.** Found by two scoring reviews; verified against the code before each change. `Get-TPMaturityTier` (`Lib/Get-TPMaturityTier.ps1`): (1) the cut points compare the unrounded score (`RawScore`), so 89.5 is Managed, not Optimizing, and 59.5 and 39.5 no longer cross 60 and 40; the description says so when the printed score reads as the cut point. (2) Critical and High are counted once per control and per link group over `Get-TPScoringFindings`, the score's own unit: DNS-1.3 missing on six domains is one Critical gap (it was six, which alone dropped a tenant to Initial), and a linked pair such as EXO-6.1 with EXO-7.1 is one open control. Each counts at the highest severity among its findings in its worst state, so a High Gap on one domain does not hide a Critical Gap on another. The `-FailOnCritical` / `-FailOnHigh` gates read these counts, so a per-domain control now trips them once. (3) A Partial Critical or High control holds the tier like a gap (new `CriticalPartial`, `HighPartial`; `CriticalGaps` and `HighGaps` stay Gap only). (4) Defined now allows at most 10 open High controls; more is Developing (no limit existed below Managed). (5) The tier is the lower of `ScoreTier` and `GapTier`, the same rules as before plus that limit; `LimitedBy` names the one that set it (both, when they give the same tier), and a 95% tenant held at Developing by one Critical gap is described as that instead of "coverage is uneven". The roadmap's sustained-period condition for Managed and Optimizing (`docs/ROADMAP-v4.7.md`) is still not implemented. `Get-TPCoverageScore`: the score is rounded half away from zero by one function, `ConvertTo-TPScorePercent` (74.5 was 74 and 89.5 was 90), which the remediation roadmap and the NIST improvement plan now use too; `-Workload` filters before the link grouping, so SPO-2.5 counts in the SharePoint score even though it is linked to TMS-2.3; a comment that gave the worst-state order wrongly is corrected. `Get-TPUnconnectedServiceKeys` (new, `Lib/`): a service the run meant to read but has no session for (Exchange, Purview, Teams, or Graph in an Exchange-only run) is recorded in coverage as `Failed` by the connect phase, so the label is provisional and the scope section says the collection did not complete; before, nothing was recorded and the label stayed unqualified. **Effect:** a certificate or managed-identity run now gets a provisional label for Purview (and a managed-identity run for Teams) unless `-SkipPurview` / `-SkipTeams` records them as skipped. `Invoke-TPEvaluatorSafe`: when an evaluator throws, the control whose finding it added last also gets an `Error` finding, so a per-domain evaluator that throws on a later domain does not leave the first domain's pass as the control's verdict. `Add-TPFinding`: a finding without `-Severity` takes its control's catalog severity (`Get-TPControlSeverity`, an index built once per loaded catalog) (it was `Informational`, which dropped it from the Critical/High counts); every call that omits it and is not splatted emits NotApplicable, Satisfied or Error, so no current count changes (splatted calls were not checked). `Register-TPCoverage` stores the status in its canonical case, because the readers compare case-sensitively. **Score and tier effect:** scores at exactly .5 move up by one where they moved down before; tiers can drop where a Critical or High control is Partial, where more than 10 High are open, or where a score was rounded across a cut point, and can rise where a per-domain or linked control was counted more than once. New suite `TP.TierCounting.Tests.ps1`; `TP.ImprovementPlan.Tests.ps1` re-derives the plan with the same rounding.
- **[Fix] The MCP server's pseudonymization missed identity-bearing keys (TP-001).** `Protect-TPMcpOutput` pseudonymized values but passed dictionary and object keys through, so a UPN used as a key (a per-user table) reached the client in clear. Keys now go through the same pseudonymizer (`Add-TPMcpProtectedKey`, `Mcp/Protect-TPMcpOutput.ps1`); when two keys map to the same pseudonym both are kept and the later one is numbered (`user-1 (2)`). Pinned by `TP.McpServer.Tests.ps1`.
- **[Fix] `get_finding` returned every instance of a control and called the result complete (TP-002, TP-011).** It now takes `limit` (default 25, at most 50) and `offset`, sorts instances worst state first (the recorded order within a state), computes `worstState` over all of them, and returns `total`, `returned`, `hasMore`, `nextOffset` and `truncated`; its note states the caps (4,000 characters a field, 50 entries), and the `list_findings` note states its 300-character cap. Documented in `docs/TP-MCP-SERVER.md` and `docs/agent/web-and-mcp.md`.
- **[Fix] A results file with a malformed `Findings` array read as a run with no findings (TP-005).** `Read-TPMcpRunFile` (`Mcp/Read-TPMcpRun.ps1`) now sets `FindingsRead` false when the array is missing or holds entries that are not objects; the MCP tools refuse such a run ("That run's findings could not be read"), and `list_runs` gives its counts as null with `Unreadable` true, never 0. Documented in `docs/TP-MCP-SERVER.md` and `docs/agent/web-and-mcp.md`.
- **[Fix] An unrecognized per-user MFA state was read as no per-user MFA (TP-004).** `Invoke-TPCollectAADMfaCoverage` now marks `SectionStatus.PerUserMfa` Failed when `perUserMfaState` holds a value outside the documented `disabled`, `enforced`, `enabled` (Microsoft Learn, "strongAuthenticationRequirements resource type"), and registers a fixed-text exception (at most five, the value not echoed); the section is then not assessed rather than clean. Pinned by `TP.UserMfaCoverage.Tests.ps1`.
- **[Fix] The AI commentary under-counted spend on failed attempts, kept stale error fields across retries and retried early on a long `retry-after` (TP-006, TP-007, TP-010).** `Invoke-TPAIHttp` (`AI/Invoke-TPAIClaude.ps1`) counts attempts that timed out, lost the connection or got a 5xx other than 529, which the API may have processed and billed; `Invoke-TPAIClaudeRequest` adds each at its worst case (`MaxOutputTokens` plus estimated input) to the request's cost and labels the basis (`CostBasis`: `usage`, `worst_case` or `usage_and_worst_case`). Such an attempt is retried only while the retry's worst case still fits the run cap, so `MaxCostUsdPerRun` stays a bound on the worst case. A 429 or 529 is refused before the API accepts the request and is not counted. Each attempt clears the HTTP status, request id and API error of the attempt before it. A `retry-after` longer than 60 seconds ends the call as `rate_limit` instead of retrying early; the delay is kept as `RetryAfterSeconds`. One wording of a request's cost, `Format-TPAICostLabel`, is used by the console, the commentary report and the run-ledger proposals report, and `<base>-ai-run.json` gains `CostBasis`, `UncertainAttempts` and `RetryAfterSeconds`. The code review's batch client shares `Invoke-TPAIHttp`, so a `retry-after` over 60 seconds now ends its call too (rerun the action). Documented in `docs/TP-AI-COMMENTARY.md` and `docs/TP-AI-CODE-REVIEW.md`; pinned by `TP.AIAnalysis.Tests.ps1`.
- **[Fix] A run with a `-Skip` flag got an unqualified maturity label, and the fleet dashboard and drift report could not see the skip (#451).** A `-Skip*` flag leaves a run Full (`Get-TPRunScope` is unchanged, by the owner's decision), so the score covered fewer controls than it seemed to and nothing said so. `Get-TPMaturityTier` now treats a skipped collection that a control in the run reads as missing evidence: `EvidenceComplete` is `$false`, a `-Skip*` flag adds the reason `collection skipped` (`SkippedCollectors`), and a service the tenant's Microsoft cloud does not offer adds `not available in this cloud` (`CloudUnavailableCollectors`). The reasons share one parenthesis after `partial run` and `evidence incomplete`, and `Qualification` names the families. The rule lives in one function, `Get-TPSkippedCollections` (`Lib/Get-TPMaturityTier.ps1`, not exported): only `Skipped` entries count, only families a finding's control reads (`CollectorDependency`), never a view-only family, and the cloud's fixed sentence (`Test-TPCloudUnavailableNote`) is what tells the two apart. `AAD-SignInEvidence` feeds no control, so `-SkipSignInEvidence` leaves the label alone. **Effect:** a client run with `-SkipPurview` or `-SkipPowerPlatform` (the usual Business Standard setup) now always carries a provisional label, and so does a `-SkipAzure` run, because PVW-3.1 reads `Azure-Monitoring`. The score and tier are unchanged, and a `-FailOn*` gate on such a run now prints its incomplete-evidence warning and keeps its exit code. `Read-TPRunRecord` gains `SkippedCoverage`, the Coverage block's `Skipped` entries, keeping a note only when it is the cloud's sentence, because another note can carry exception text; `$null` means the file has no Coverage block. The drift report refuses two runs whose recorded skipped collections differ (`Get-TPDriftSkipSet`), and folder mode passes over an earlier run made with other skips and names it. When either file has no Coverage block, the pair is compared and a note says the check could not be made, never that nothing was skipped. The fleet dashboard names the collections the latest full run skipped, a `-Skip*` flag apart from the cloud, in `LatestFull.SkippedCollections` / `CloudUnavailable` and in its notes, and says so when the file does not record them. The MCP run summary passes the two new maturity fields through. `TP.MaturityTier.Tests.ps1` replaces the #298 test that pinned the old rule; `TP.DriftReport.Tests.ps1` and `TP.FleetDashboard.Tests.ps1` add the refusal, the unrecorded note, folder mode and the fleet notes.
- **[Dependency] pypdf 7.2.0 to 7.3.1 (the questionnaire PDF importers), completing Dependabot's bump (#506).** #506 changed only `tools/runtime-pdf-requirements.txt`, so `TP.RuntimePins.Tests.ps1` failed on `main`: the SBOM generator, `docs/security/SBOM.md` and `docs/agent/ci-security.md` still stated 7.2.0. They now state 7.3.1. According to pypdf's release notes, 7.3.0 deprecates `ViewerPreferences.PRINT_SCALING` and 7.3.1 adds limits on CMap, named-destination and outline work. The importer uses only `PdfReader` and `get_fields()` (`Lib/Read-TPQuestionnaireFields.ps1`). Checked locally: the file installs with `--require-hashes --only-binary=:all:`, and the three questionnaire suites' real reportlab-to-pypdf round trips and `TP.QuestionnairePdfBounds.Tests.ps1` pass against 7.3.1. No CI job installs the pinned file, so CI still does not exercise it.
- **[Feature] Microsoft 365 report settings are read, with the new scope `ReportSettings.Read.All` (#449).** New collector `Invoke-TPCollectAADReportSettings` reads `GET /v1.0/admin/reportSettings` into raw-data key `AAD-ReportSettings` (`Data.DisplayConcealedNames`, `$null` when not read, and `Data.SectionStatus.ReportSettings`: `Collected`, or `Failed` with the reason from `Get-TPGraphReadFailureNote` naming the scope). It is evidence for the AI readiness review's app activity condition: no control reads it and it moves no score (`ViewOnlyRawDataKeys` in `Config/ai-readiness-review.json`). It runs on every assessment so client tenants re-consent once during normal runs. With `-Environment gcchigh` or `dod` it is not called, because Microsoft Graph does not offer it there; the note says so with the not-available-in-this-cloud prefix and coverage is `Skipped`, never a failed read. The scope is added to `Get-TPGraphScopeList` (now 30), `Get-TPAppPermissionList` and the batch runner's list. `Lib/Get-TPGraphConsent.ps1` gains view scopes (`Get-TPConsentViewScopeMap`, not exported): a scope that serves a view rather than a control, here "AI readiness review: app activity condition (whether report names are hidden)"; the consent notice prints it, and an app-only run compares it with the granted roles. **Re-consent:** each client tenant's enterprise app needs a one-time admin re-consent (`Grant-TPGraphConsent.ps1`); until then the read is a 403 and the section is `Failed`. Not run against a live tenant (`docs/TP-LIVE-VALIDATION.md`). New suite `TP.ReportSettings.Tests.ps1`.
- **[Feature] The assessment writes the AI readiness review, and an AI readiness run assesses only what it needs (#462).** A full `Invoke-TPAssessment.ps1` run that is not `-JsonOnly` now writes `<base>-ai-readiness-review.html` from the results file it saved; `-AiReadinessRules` names a rules file, validated before any sign-in (an invalid file exits 4). Quick and partial runs print one line saying why the review was not written. The batch runner passes each client's `Config/ai-readiness/<slug>.psd1` and links each review in the summary. The new `Invoke-TPAiReadinessAssessment.ps1` runs only the review's controls (`-AiReadinessRun`, `Metadata.ControlSelection.Purpose` `AiReadiness`), never connects Exchange, connects the SharePoint shell only with `-IncludeSharePointShell`, refuses `-ControlId`, `-ExcludeControlId`, `-Quick` and `-Framework`, and exits 4 when the review was not written. The report banner, the fleet dashboard, the viewer and the MCP server (`purpose` on `list_runs` and run headers) name it an AI readiness run, not a posture assessment; it scores as any partial run. Pinned by `TP.AiReadinessRun.Tests.ps1`.
- **[Feature] AI readiness review: MFA in force per account (#461).** The review's MFA condition is now judged instead of always Not assessed. New collector `Invoke-TPCollectAADMfaCoverage` (`Collectors/AAD/`) sets `AAD-MfaCoverage` from the Conditional Access, user, role and authentication-policy reads already collected plus three GET reads under scopes already held (Group.Read.All, Policy.Read.All): group visibility, transitive group members (beta, capped at 50 pages) and per-user MFA state (beta `authentication/requirements`, only where Conditional Access and Security Defaults left an account undecided, capped at 2,000). `Get-TPCAMfaCountingPolicy` (`Lib/Get-TPEffectiveCoverage.ps1`) decides which policies count, and `Resolve-TPUserMfaCoverage` (`Lib/Get-TPUserMfaCoverage.ps1`) resolves each account in the order Conditional Access, Security Defaults, per-user MFA; a capped or hidden group, an unread authentication strength, and a refused, failed or capped per-user read leave the account Not assessed with its reason, never Does not meet. Neither group member ids nor the raw per-user state are stored; the results file keeps each account's status, reason, basis and policies. `AAD-MfaCoverage` is view-only (`ViewOnly` in the collector catalog and `ViewOnlyRawDataKeys` in `Config/ai-readiness-review.json`, which the loader now validates), so it never makes the maturity label provisional. A view: no finding, no score. Differences from the issue: one collector instead of two, and the key is `AAD-MfaCoverage` rather than `AAD-PerUserMfa`, because the per-user read is one fallback of the coverage decision. Tests: new `TP.UserMfaCoverage.Tests.ps1`; `TP.AiReadinessReview.Tests.ps1` gains the mapping and loader tests. The beta endpoints' live shape and their availability in GCC High and DoD are still to be confirmed (`docs/TP-LIVE-VALIDATION.md`).
- **[Feature] AI readiness review: per-user statuses and the eligible-license catalog (#460).** Section 3 (who meets the client's conditions) and Appendix A (users by status) are now assessed. `Get-TPAiReadinessUserStatus` (exported) gives each enabled member account one status, Has Copilot, Meets, Does not meet or Not assessed, from the conditions in the readiness rules file (#459), with each condition's result and a reason code. The eligible-license condition reads the new `Config/copilot-eligible-licenses.json` (two lists keyed by SKU id, each entry citing its source and read date; schema `Config/schema/copilot-eligible-licenses.schema.json`); a license on neither list is Not assessed (`LicenseNotInCatalog`), never Does not meet. MFA enforced, a compliant device and app activity are not judged yet: an account they apply to is Not assessed with the new reason code `NotJudgedInThisVersion` (fourteen codes now), never Meets. Declared exclusions (found or not found), disabled accounts (licensed or not) and guests (a count from `AAD-Inventory`) are reported apart; rollout groups are matched by Entra group id or by department, and a group none of whose accounts was found says so. **Data:** `Invoke-TPCollectAADUsers` now also reads each member's `department` (trimmed, `$null` when blank), the one attribute about a person it adds; SECURITY.md and CLAUDE.md name it. **Tests:** a new block in `TP.AiReadinessReview.Tests.ps1`; the synthetic fixture's guests moved from `AAD-Users` to `AAD-Inventory.GuestUsers`, as the collector reads members only, and the four older tests that pinned section 3 and Appendix A as not assessed, thirteen reason codes and no account anywhere in the page were updated. A view: it creates no finding and moves no score.
- **[Feature] AI readiness review: readiness rules file (#459).** `New-TPAiReadinessReview.ps1 -AiReadinessRules <file>` (default `Config/ai-readiness/<client slug>.psd1`, git-ignored except `example.psd1`) reads the client's declared conditions, exclusions, rollout groups, third-party AI tools and organizational decisions through `Get-TPAiReadinessRules` (exported). The file is validated whole; any error refuses it with exit 4 and every error named, and `-ValidateOnly` checks it and writes nothing. The summary states the conditions in force with the file name and SHA-256 prefix, section 10 shows declared decisions labeled "not verified by this review", and Appendix B lists each block, who declared it, when, and "review overdue" past its `ReviewDate`. Declarations change no placement or state. Applying exclusions and rollout groups per account is #460.

- **[Fix] Explicit app-only credentials are checked against the tenant's cloud before sign-in.** A run of `Invoke-TPAssessment.ps1` or `Invoke-TPDistributionListAssessment.ps1` given `-AppId`, `-TenantId` and `-CertificateThumbprint` made no tenant lookup, so its `-Environment` was never compared with the tenant's `tenant_region_scope`: an Azure Government (GCC High or DoD) tenant run as commercial, or the reverse, went on to sign in. It now makes the same anonymous OpenID configuration request, asked by tenant ID (`Resolve-TPTenantId -TenantId`, a new parameter set; Microsoft Learn, "OpenID Connect on the Microsoft identity platform", documents the tenant ID in place of the domain), and a mismatch stops the run with exit 4 before any sign-in. The answer counts only when its issuer is that tenant ID: an answer about another tenant, a failed request or a blank field is no conclusion and stops nothing. As for a `-TenantDomain` run, GCC cannot be told from commercial nor DoD from GCC High this way. A managed-identity run and a `-FromResults` replay make no request. Pinned in `TP.CloudEnvironment.Tests.ps1` (refused, fitting, another tenant's answer, the distribution-list scan, and the by-ID lookup); `docs/KNOWN-ISSUES.md`, `docs/agent/collection-and-evaluation.md` and `docs/agent/distribution-lists.md` updated.
- **[Feature] GCC, GCC High and DoD: Power Platform, Defender for Endpoint, Azure Government, onboarding and the distribution-list scan read the tenant's own cloud.** Until now these were reported as "Not available in this Microsoft cloud" (Power Platform with Copilot Studio and Defender for Endpoint in all three US Government clouds, Azure Resource Manager in GCC High and DoD), and `Register-TPTenant.ps1` and `Invoke-TPDistributionListAssessment.ps1` stopped with exit 4 in GCC High and DoD. Each cloud's record in `Lib/Get-TPCloudEnvironment.ps1` now holds its sign-in host, Defender for Endpoint API host and token resource, Azure Resource Manager host, Power Platform admin API host, audience and first-party client, and SPF include; `Get-TPRunCloud` returns the run's cloud, and the token helper, the three API helpers and the DNS-1.1 required value read it. Each API helper refuses a host that is not its cloud's (the Defender for Endpoint machines list, Azure Resource Manager, the Power Platform admin API and Dataverse), so a token for one cloud is never sent to another, and the MSAL applications are cached per sign-in host, client and tenant. Copilot Studio reads only the cloud's own Dataverse hosts (`DataverseDomainPattern`: commercial `crm[N].dynamics.com` but not `crm9`, GCC `crm9.dynamics.com`, GCC High `crm.microsoftdynamics.us`, DoD `crm.appsplatform.us`, from Learn's "Dynamics 365 US Government URLs"); the China host `crm.dynamics.cn` is no longer accepted, because no China cloud is supported. The sign-in host and Exchange environment parameters are checked against the cloud table (`Test-TPCloudSettingValue`) instead of a second list. Onboarding (`Register-TPTenantApp -Environment`) signs in to the tenant's Graph, reads the tenant's `.onmicrosoft.com` domain from that cloud's Graph host and opens admin consent on its sign-in host; a test fails when either onboarding file calls a module function that is not exported, since both run outside the module. The distribution-list scan passes `-ExchangeEnvironmentName`. The Azure Automation runbook (`Cloud/Invoke-TPCloudRunbook.ps1`) takes `-Environment`, or the Automation variable `TPEnvironment`, passes it to the assessment and uploads to the cloud's Blob Storage host (`StorageBlobSuffix`: `blob.core.usgovcloudapi.net` in GCC High and DoD); `Grant-TPManagedIdentityAccess.ps1` follows the administrator's own Graph sign-in, which for GCC High and DoD is `Connect-MgGraph -Environment USGov` or `USGovDoD`. DNS-1.1's required value and remediation name `include:spf.protection.office365.us` for GCC High and DoD. **Unconfirmed:** no US Government tenant was available, so every new host is as Microsoft documents it (Defender for Endpoint and Azure Government from Microsoft Learn; the Power Platform hosts, audiences and clients from the endpoint table of `Microsoft.PowerApps.Administration.PowerShell` 2.0.220, because Learn does not list them), tested against stand-ins only, and listed in `docs/TP-LIVE-VALIDATION.md`. The Defender for Endpoint token audience in the US Government clouds is not stated by Learn; the API host is used. **Still not read:** Teams in an app-only run in GCC High and DoD, because `Connect-MicrosoftTeams` has no cloud parameter in its certificate parameter sets. **Score effect:** in a US Government tenant, the Power Platform, Copilot Studio, INT-2.1 context and AAD-10.3 / PVW-3.1 Azure reads that were not assessed are now collected and judged. `TP.CloudEnvironment.Tests.ps1` pins every host per cloud, the refusals and the per-cloud MSAL cache, and replaces the tests that pinned the exit-4 refusals; `TP.NetworkEgress.Tests.ps1` allows the new hosts with their sources.
- **[Feature] A client's cloud is recorded in `clients.json` and checked before any sign-in.** `Register-TPTenant.ps1` now writes the cloud it signed in to as the record's `Environment` (`commercial`, `gcc`, `gcchigh`, `dod`; optional in `Config/schema/clients.schema.json`, whose enum a test holds equal to `Get-TPCloudEnvironmentName`). `Invoke-TPAssessment.ps1 -TenantDomain` and `Invoke-TPDistributionListAssessment.ps1 -TenantDomain` take the cloud from the record (`Resolve-TPClientEnvironment`, new export) and stop with exit 4 before any sign-in when a typed `-Environment` differs from it or the record names something that is not a cloud; a record without the field leaves `-Environment` as it was. A record value in another case (`GCCHigh`) is the same cloud. **The tenant's own sign-in metadata is checked too:** when the run looks the tenant ID up from its domain (no record ID), or the record was written before `Environment` existed (one lookup, kept only when it names the record's tenant), the OpenID configuration response gives `tenant_region_scope`, which Microsoft Learn ("Planning identity for Azure Government applications", FAQ) documents as `USG` or `USGov` for an Azure Government tenant, that is GCC High or DoD. `Test-TPTenantCloudMatch` (new export) compares it with the run's cloud (`EntraDirectory`, a new field of each cloud's record: `Worldwide` for commercial and GCC, `AzureGovernment` for GCC High and DoD) and a mismatch stops the run with exit 4 before any sign-in; no second request is made. A blank value is unknown and stops nothing. **Not detectable:** GCC apart from commercial, and DoD apart from GCC High, have no documented signal in that response, so those two pairs are never told apart. **Batch:** the GDAP batch runner signs in once to the worldwide cloud, which GDAP does not reach across, so a client whose record says `gcchigh` or `dod` is listed with its cloud in the banner (and in `-WhatIf`), never signed in to, reported `Skipped` and summarized under "Not Run in This Batch" with the `Invoke-TPAssessment.ps1 -TenantDomain` command that runs it; a record whose `Environment` is not a cloud name stops the batch (exit 1) before any sign-in. **Onboarding** refuses, before any write, a Microsoft Graph session whose `Get-MgContext` cloud differs from `-Environment`, so the organization read, the consent URL and the record cannot name different clouds. **Runbook:** `Cloud/Invoke-TPCloudRunbook.ps1` checks the Automation variable `TPEnvironment` against the module's cloud names before using it and names the allowed values, showing the variable only when it is a plain word; it calls the module it imported (`Import-Module -PassThru`), so another loaded version cannot answer. Tested against stand-ins (`TP.CloudEnvironment.Tests.ps1`, `TP.ClientRegistry.Tests.ps1`, `TP.BatchClientsFile.Tests.ps1`, `TP.ManagedIdentity.Tests.ps1`); the `tenant_region_scope` values of a real GCC, GCC High and DoD tenant are listed for confirmation in `docs/TP-LIVE-VALIDATION.md`.
- **[Fix] Follow-ups to the Tier 2 review fixes.** The Copilot web-search read and the Intune Multi Admin Approval and role-assignment reads kept the raw exception message of a failed Graph request in `SectionErrors` or in the registered exception. They now keep only the HTTP status and Graph error code (`Format-TPGraphError`), as `docs/agent/collection-and-evaluation.md` requires, so a response body is never written to the results file. The same rule now covers every other Graph read in both collectors: the Intune compliance policy, configuration, enrollment, default platform restriction, managed device, tenant setting and cleanup rule reads, the non-compliance action expand and the collector's outer catch register a sentence naming what was not read plus `Format-TPGraphError`, and the Copilot `subscribedSkus`, `users` and Copilot Studio `/applications` reads record the same. The auto-labeling read is a Purview cmdlet, not a Graph request; its message can name labels or policies, so only the error type is kept. The label, DLP and audit catches handle data already collected and keep their PowerShell error message, which carries no response body. INT-4.5's description in `Config/controls.json` and `baselines/intune.md` now names every policy type credited as protecting a wipe (`deviceWipe`, and the `deviceErase` and `deviceAction` types Microsoft lists as not in use). `docs/agent/exchange-teams-sharepoint.md` says EXO-11.1 is not assessed when no mailbox was read, and `docs/TP-LIVE-VALIDATION.md` says retire and delete policies are named but not credited. New tests in `TP.Tier2GraphReads.Tests.ps1` cover the web-search and role-assignment failures (both fail on the previous code), a failed auto-labeling read, and an AAD-17.7 federation row whose `Read` is the string `'True'`. **Score effect:** none.
- **[Fix] Review fixes for the Tier 2 reads.** INT-4.5 counted a `deviceRetire` or `deviceDelete` Multi Admin Approval policy as protecting a device wipe, so a tenant could pass with wipe unprotected. Each `operationApprovalPolicy` protects one type (Microsoft Learn, "operationApprovalPolicyType enum type"), so wipe is now covered only by `deviceWipe` (`deviceErase` and `deviceAction`, which Learn lists as not in use, are still accepted); a retire or delete policy is named in the finding and never credited. Updated in the evaluator, `Config/controls.json`, `baselines/intune.md` and `docs/agent/intune-endpoint.md`. EXO-11.1 reported Satisfied when the mailbox read returned no user or shared mailbox; it is now not assessed. The Copilot collector's web-search and auto-labeling reads registered no exception when they failed, and the auto-labeling failure recorded no section error; both now do, and a not-run section no longer writes an empty prerequisite. The Intune collector recorded no section error for a failed role-assignment read and reset two section statuses twice; both fixed. The Exchange audit read and the Copilot collector check field presence through `Test-TPFieldPresent`, so a dictionary-shaped mailbox is read like an object. AAD-17.7 treats a federation row whose `Read` flag is not a boolean as not read. **Score effect:** INT-4.5 can move from Satisfied to Partial on a tenant whose only device-action policies are retire or delete; EXO-11.1 can move from Satisfied to not assessed on a tenant where no mailbox was returned. New tests in `TP.Tier2GraphReads.Tests.ps1` and `TP.ExchangeTier2Reads.Tests.ps1` fail on the previous code.
- **[Feature] Seven Graph reads, five controls, seven read-only scopes.** Each new scope is the least privileged permission Microsoft Learn names for its read; the LAPS and BitLocker reads use the `ReadBasic` variants, which return metadata only, never a password or a recovery key. **AAD-17.7 Federated Domains Reviewed** (new, Medium, advisory): `/domains/{id}/federationConfiguration` (`Domain-InternalFederation.Read.All`) for each federated domain; the finding lists the issuer, `federatedIdpMfaBehavior` and signing certificate expiry (an expired certificate is named) and is always NotApplicable. The certificate is summarized by `ConvertTo-TPCertificateSummary` (`Lib/`, not exported) and never stored. **AAD-17.8 User-Owned Apps and Services Restricted** (new, Medium, CIS 1.3.4) and **AAD-17.9 Internal Phishing Protection for Forms Enabled** (new, Medium, CIS 1.3.5): Graph beta `/admin/appsAndServices` and `/admin/forms` (`OrgSettings-AppsAndServices.Read.All`, `OrgSettings-Forms.Read.All`), read in both the wrapped and plain shapes. They replace the manual `CIS-1.3.4` and `CIS-1.3.5` rows of the NRG baseline (`Config/tp-baseline.json`: 121 tool-checked rows, 70 manual; the tier is unchanged). **INT-4.5 Multi Admin Approval Protects Destructive Intune Actions** (new, Medium): Graph beta `/deviceManagement/operationApprovalPolicies` and v1.0 `/deviceManagement/roleAssignments` (`DeviceManagementRBAC.Read.All`). No policy is a Gap, policies that miss either wipe-class device actions or scripts are Partial, both covered is Satisfied, and an unread policy list is not assessed; role assignments are evidence only. **PPL-3.6 Copilot Web Search Setting Reviewed** (new, Low, advisory): Graph beta `/copilot/admin/policySettings/microsoft.copilot.allowwebsearch` (`CopilotPolicySettings.Read`). Microsoft Learn lists this permission as delegated only, so it is requested by delegated runs only and is not in `Get-TPAppPermissionList`; an app-only run leaves the section `NotRun` with reason `SignInMode`. **Evidence on AAD-16.7 and AAD-16.8** (verdicts unchanged): `/directory/deviceLocalCredentials` (`DeviceLocalCredential.ReadBasic.All`) and `/informationProtection/bitlocker/recoveryKeys` (`BitlockerKey.ReadBasic.All`) add the number of devices with a backed-up LAPS password and the most recent backup date, and the number of escrowed recovery keys and devices; no device name is kept. **Consent:** `Get-TPGraphScopeList` and the batch runner's list go from 22 to 29 scopes, `Get-TPAppPermissionList` gains six. Each client tenant needs one admin re-consent (`Grant-TPGraphConsent.ps1`, or the application permissions on the app registration); until then each read fails as a 403 and its control names the missing permission (`Get-TPSectionNotReadDetail`, `Lib/Get-TPGraphConsent.ps1`), never an empty pass. A run signed in with an older consent prints the missing scopes at sign-in, as before. **Fixed while testing:** the new evaluators wrapped `Get-TPRuleList` in `@()`, which nests the list (it returns it as one object), so a federated domain was never found; they now assign the list first. `TP.Tier2GraphReads.Tests.ps1` (new) drives the real collectors with the shapes Learn documents; `TP.GraphConsent.Tests.ps1` covers the five new consent-mapped controls and that the delegated-only permission is never advised as an application permission. Counts, baselines, the benchmark map, the CIS alignment, the operational-impact catalog and the topic docs are updated. INT-4.5 cites NIST AC-5 (Separation of Duties) and CM-3 (Configuration Change Control), and AAD-17.8 cites CM-11 (User-installed Software), which no control cited before; their Rev 5 titles are added to `Config/nist-800-53-catalog.json`, and the README's NIST rollup count goes from 63 to 66 distinct 800-53 controls. Not run against a live tenant; the beta shapes to confirm are in `docs/TP-LIVE-VALIDATION.md`.
- **[Security] Graph permissions: four unused scopes are no longer requested, and incident-response triage asks only for scopes that exist.** An audit of every Graph call against the scopes each entry point requests found four that no call needs: `Reports.Read.All` (the one report read, `userRegistrationDetails`, needs only `AuditLog.Read.All`), `UserAuthenticationMethod.Read.All` (no `/authentication/methods` read in the main assessment; Email-IR requests it itself), `PrivilegedAccess.Read.AzureAD` (the retired `/privilegedAccess` API; PIM is read through `/roleManagement`) and `TeamSettings.Read.All` (Teams is read with the `Get-Cs*` cmdlets). They are removed from `Get-TPGraphScopeList`, the batch runner's list (pinned by `TP.TenantPinning.Tests.ps1`) and `Get-TPAppPermissionList`. Texts that said the MFA registration report needs `Reports.Read.All` now say `AuditLog.Read.All`. An admin consent already granted keeps those permissions until an admin removes them from the enterprise app; nothing here revokes a grant. **Incident response:** admin triage (`Invoke-TPSignInTriage.ps1` without `-SkipMailDive`, and `Invoke-TPBatchSignInTriage.ps1`) requested `Mail.Read.All` and `MailboxSettings.Read.All`, which are not Microsoft Graph delegated permissions. It now requests `Mail.Read.Shared` (delegated: reads mail in mailboxes the signed-in admin has been granted access to, such as FullAccess). Microsoft Graph has no delegated permission that reads another user's inbox rules or mailbox settings (Learn: List messageRules and Get mailboxSettings list `MailboxSettings.Read` only), so in admin mode those two reads are no longer attempted: `IR-MailboxRules` and `IR-MailboxForwarding` carry a `NotReadReason`, EMAIL-1.1 and the forwarding check report NotApplicable naming the Exchange command that answers them (`Get-InboxRule -Mailbox <upn>`, `Get-Mailbox <upn>`), and an unread mailbox is never reported clean. Per-user mode (workflow B) still reads them as the user. `TP.IRDataContract.Tests.ps1` and `TP.IREntryPoints.Tests.ps1` pin the admin-mode behavior. `docs/prerequisites/permissions.md` listed `RoleManagement.Read.Directory`, `IdentityRiskEvent.Read.All`, `ReportSettings.Read.All` and `PrivilegedAccess.Read.AzureAD`, which the code does not request; the rows now match `Get-TPGraphScopeList`. **Reported, not changed:** delegated `RoleManagement.Read.All` could be narrowed to `RoleManagement.Read.Directory`, and `Sync-TPClientRegistry.ps1` requests `Organization.Read.All` where `User.Read` would read the signed-in tenant; both are used, so both stay until the owner decides. No live tenant consent was run.

- **[Feature] Exchange reads for mailbox audit actions, journal rules and quarantine release (EXO-11.1, EXO-11.2, DEF-2.4 evidence).** The Exchange collector (`EXO-MailboxConfig`) adds three sections, each with its own section status: `QuarantinePolicies` (`Get-QuarantinePolicy`), `JournalRules` (`Get-JournalRule`) and `MailboxAuditActions` (`Get-EXOMailbox -RecipientTypeDetails UserMailbox, SharedMailbox -PropertySets Minimum, Audit`, capped at 5,000 mailboxes and `Truncated` beyond; only counts and the mailboxes whose audit set is customized are kept). The two Exchange session cmdlets are added to `Get-TPExoSessionCommand`; `Get-EXOMailbox` is a REST cmdlet of the module and needs no entry. **New control EXO-11.1, Mailbox Audit Actions Configured (Medium):** a Gap names each mailbox whose customized Admin, Delegate or Owner list leaves out a default audited action (Microsoft Learn, "Manage mailbox auditing"); a sign-in type that is Microsoft-managed passes; a list that was not returned, or a read cut at the cap, is not assessed, never Satisfied. **New control EXO-11.2, Journal Rules Reviewed (Medium, advisory):** always `NotApplicable` with "Manual review required", listing every enabled journal rule (and any whose enabled state was not returned) with its scope, recipient and destination; listed as `Manual` in `Config/coverage-exceptions.psd1`. **DEF-2.4:** the verdict is unchanged (`PhishSpamAction = Quarantine`); each policy's evidence now names the quarantine policy on `PhishQuarantineTag` and whether recipients can release the message, from the policy's permission value or, when that was not read, the built-in policy's documented access. It is not scored, because Microsoft's Standard and Strict presets use `DefaultFullAccessWithNotificationPolicy`, which allows release. **Score effect:** two new Medium controls; EXO-11.1 can add a Gap or a pass to the denominator, EXO-11.2 never does. CIS: both are listed in `Config/cis-m365-uncited-controls.json`. EXO-11.1 is the topic of CIS 6.1.2 ("Ensure mailbox audit actions are configured"), but that recommendation's required action lists are in the licensed benchmark text, not in the repository, so the citation is left for the owner to confirm. Catalogs, counts (258 controls, 96 Medium, 582 exports, 203 suites), `baselines/exo.md`, `docs/TP-BENCHMARK-MAP.md`, `docs/TP-SECURITY-BASELINE-CANDIDATES.md` and the topic docs are updated. New suite `TP.ExchangeTier2Reads.Tests.ps1` drives the real collector and evaluators. **Not verified:** nothing here ran against a live tenant; the `DefaultAuditSet` and audit list shapes `Get-EXOMailbox` returns, and the roles `Get-JournalRule` and `Get-QuarantinePolicy` need in an assessment session, still need confirming (`docs/TP-LIVE-VALIDATION.md`). **Reported, not changed:** EXO-4.1 judges `AuditLogAgeLimit`, which Microsoft Learn now documents as no longer applicable (audit retention is set in Purview); that is left for the owner to decide.
- **[Fix] Four collection defects found in the Microsoft 365 coverage review.**
  - *Remote domains (EXO-1.3):* `Get-RemoteDomain`'s `AutoForwardEnabled` was read with a direct `[bool]` cast. Under StrictMode an omitted property threw, which failed the whole `RemoteDomains` section (every remote domain lost, EXO-1.3 not assessed), and a string `'False'` read as `$true` (forwarding allowed). It is now read through `ConvertTo-TPTriStateBool`: not returned is `$null`, which EXO-1.3 already names as not read. Pinned in `TP.UnreadBool.Exchange.Tests.ps1`.
  - *Anti-phishing policy `Enabled`:* stored as `[bool]($_.Enabled ?? $true)`, so a value not read was "on" and a string `'False'` was `$true`. It is now tri-state. No evaluator reads it (in force is judged from the rule's `State`), so no verdict changes; the raw data and results JSON are corrected. Pinned in `TP.UnreadBool.Defender.Tests.ps1`. Not changed here: the policy's other switches are still read as `[bool]($_.<Name> ?? $false)`, which stores a value not read as off.
  - *Copilot Studio app registrations (PPL-3.4):* the `M365Copilot` collector read one page of `/applications` (`$top=200`) and never followed `@odata.nextLink`, so a tenant with more applications could list none. It now reads through `Get-TPGraphAllPages`, and a failed later page or the page cap marks `CopilotStudioApps` Failed, never an empty list; PPL-3.4, which is advisory, says when the list was not read. `ExternalPublishingEnabled` was inferred from a bot's `publisherDomain`, which is only the tenant's verified domain; nothing read it, and it is now `$null` (not read). Pinned in `TP.CoverageFromSections.Tests.ps1`.
  - *Cross-tenant partners (AAD-11.6):* only `/policies/crossTenantAccessPolicy/default` was read, so a partner configuration trusting external MFA or compliant devices was never seen. `AAD-AuthPolicies` now reads `/policies/crossTenantAccessPolicy/partners` to the last page under the existing `Policy.Read.All` scope (`Data.CrossTenantPartners`, `SectionStatus.CrossTenantPartners`; tenant ID and the three trust flags per partner, a null `inboundTrust` inheriting the default). The verdict still judges the default, because trusting a named partner is the documented way to grant trust deliberately; the finding now names each partner whose effective trust accepts MFA or compliant devices and says when the partner list was not read. No verdict changes. Pinned in `TP.UnreadPolicyFlags.Tests.ps1`; not yet confirmed against a live tenant's response.
  - The coverage review had described the remote-domain defect as "a missing value reads as forwarding off". Driving the real collector showed the omitted value failed the whole section instead; the entry above states what the code did.

- **[Fix] Intune: a verdict no longer rests on a policy whose assignment was not read (#492).** `Select-TPAssignedPolicies` kept a policy with `IsAssigned = $null` (a failed assignment read, or a results file from before the field existed) as if it were assigned, so an unread policy could make INT-4.4, INT-4.1, INT-3.3, INT-1.4 and the other policy-selecting controls Satisfied. Each such evaluator now starts with `Invoke-TPAssignmentAwareEvaluation`, which runs it once counting those policies as assigned and once as unassigned. A control whose state differs between the two is `NotApplicable`, naming the unread policies and both outcomes; a control whose state is the same keeps the first verdict, and its detail names the unread policies only when their presence changed the wording. Exceptions the second run registers again are dropped, so each is logged once. A direct call to `Select-TPAssignedPolicies` outside an evaluator still keeps an unread policy. **Score effect:** a control that passed only through an unread policy leaves the denominator. New suite `TP.IntuneUnreadAssignment.Tests.ps1` (red on the old code: 4 of 9 failed) drives the evaluators and fails any evaluator that selects policies without the guard. The INT-2.2 case in `TP.GoldenFixtures.Tests.ps1`, named for an assigned policy, now marks it `IsAssigned = $true`; it passed before only because an unread assignment counted as assigned. (The commit message of the change says the verdict always names the unread policies when the two runs agree; it names them only when the wording differs.)
- **[Fix] Purview: a section skipped because its cmdlet is missing now says so (#494).** When the Security & Compliance or Exchange session did not export a section's cmdlet, the collector skipped the section and left it `NotRun` with no reason, so the findings said only "not collected". It now records `Format-TPMissingCmdletMessage` for that section in `Data.SectionErrors` (the state stays `NotRun`: nothing was attempted), and the Purview, Teams, EXO, Defender and Copilot findings that depend on those sections append it through `Get-TPSectionNotCollectedReason`. No state changes. Pinned in `TP.PurviewSections.Tests.ps1`.
- **[Fix] Run ledger and AI proposals follow-ups (#493).**
  - *Saving:* `Save-TPRunLedger` writes through `Set-TPSensitiveFileContent` (owner-only permissions) and refuses to overwrite a ledger whose SHA-256 changed since this process read it, for `Invoke-TPRunLedger.ps1` and the AI pass alike; the AI pass's own hash comparison is gone. `Promote` saves the ledger before it writes the issue file, also through the safe writer, and refuses an output folder that does not exist.
  - *Run IDs:* an event whose `runId` is not 32 lowercase hex characters, or differs from the first event's, is skipped and counted; fuzz cases cover malformed logs.
  - *Issue text:* the export is an allowlist of field shapes (fingerprint ID, closed-list kind, code-defined name, version, time, count, run ID, evidence reference, source path, git blob, model, confidence); a value of any other shape is written as `[withheld]`. An accepted proposal's hypothesis and next check are printed as accepted, and the text says to review them.
  - *Proposals:* each recorded proposal has an ID (`P-` and eight hex digits, `Get-TPLedgerProposalId`, exported). `Accept` and `Reject` require `-ProposalId` and refuse one a later pass replaced; `List` shows the ID and the hypothesis; `Dismiss` requires `-Reason`. Evidence references are compared case-sensitively, so `f1` is not `F1`.
  - *Source:* the ledger pass hashes each tracked collector file and sends no source when any differs from git's index, naming the files (the code review mode still reads working-tree edits on purpose).
  - *Report:* its opening line says whether the collector source was sent and offers the Accept/Reject command only when a proposal was recorded; each proposal shows its ID or "not recorded in the ledger".
  - *Exit codes:* `Invoke-TPRunLedger.ps1`'s documented exit codes are checked by a test that drives every refusal (exit 4, nothing written) and PowerShell's own parameter refusal (exit 1).
  - `Resolve-TPRunExitCode` has `[CmdletBinding()]`. New and changed tests in `TP.RunLedger.Tests.ps1`, `TP.AIProposals.Tests.ps1` and `TP.CodeReview.Tests.ps1`.

- **[Fix] Two reader defects found while reviewing the shared field readers.** `Get-TPBaselineCompliance` reused `$cov`, the run's collector coverage, for a finding's device coverage inside its control loop. Every baseline control judged after one with `DeviceControls` evidence then looked up its collector's status in that device-coverage object, so an operator-skipped collector read "produced no data" (Collector unavailable) instead of "skipped by the operator". The device coverage now has its own variable. The shipped `Config/tp-baseline.json` has no `DeviceControls` evidence, so no shipped baseline view was affected. `Test-TPSectionCollected` called `.Contains()` on the collector's `Data` map; a generic `Dictionary[string,object]` has only the explicit `IDictionary` method, so the call threw and the evaluator that asked would record `Error`. It now casts first, as `Get-TPObjectField` does. Pinned by `TP.Baseline.Tests.ps1` and `TP.SectionHonesty.Tests.ps1`, both red before the change.

- **[Fix] A DLP policy that excludes an environment by a name the tool did not match covered every environment.** Each `{ id, name, type }` element of a policy's `environments` list was read as its `name`, else the last segment of its `id`. Which of the two holds the environment's ID is not documented, so a policy for all environments except production whose entry carried `name: "Production"` and an `id` ending `prod-1` excluded nothing the tool knew, and PPL-1.2 and PPL-2.1 were Satisfied. Each entry now keeps both identifiers (`EnvironmentEntries`), an environment matches an entry by either, and `Test-TPPowerPlatformDlpReach -KnownEnvironmentIds` makes reach not read (`$null`) when an entry matches no environment that was read, so an exclusion that may name an environment under another identifier never covers it on a guess. An entry with neither a name nor an id leaves the policy's list unread. **Score effect:** Satisfied to Partial or Gap where the excluded environment is matched by its id; Satisfied to not assessed where an entry matches no environment read. Pinned by three tests in `TP.PowerPlatformApi.Tests.ps1` that drive the real collector; each failed before the change. The element shape still needs confirming on a live tenant (`docs/TP-LIVE-VALIDATION.md`).
  - The not-assessed detail names the cause: "<n> policy(ies) lists an environment that matches none of the environments read (<policy>)". It used to end at "was not established: " with no reason, because the sentence only knew about a scope or list that was not returned (`Get-TPPPLCoverageText`, pinned in `TP.PowerPlatformApi.Tests.ps1`).
- **[Fix] The identity-governance collector read only the first page of tenant-wide consent grants and called it complete.** `Invoke-TPCollectAADIdentityGovernance` read `oauth2PermissionGrants` (consent type `AllPrincipals`, 200 per page) with one request, ignored `@odata.nextLink`, and set `SectionStatus.OAuthHighRiskGrants` to `Collected`, so a tenant with more than 200 such grants got a cut-off list marked complete (honesty principle 9). It now reads through `Get-TPGraphAllPages -MaxPages 200`, as `Invoke-TPCollectAADInventory` already reads the same table: every page is followed, and at the cap the read throws and the section is `Failed`. No control, view or score reads `Data.OAuthHighRiskGrants` today, so no verdict changes; the list is kept correct for the AI readiness review's third-party AI section. Two tests in `TP.IdentityTruth.Tests.ps1` (a grant on page two is collected; a cap with pages pending is `Failed`) failed before this change.
- **[Fix] `Get-TPNestedProperty` walks a generic `Dictionary`.** It called `$cur.Contains($segment)`, which a `System.Collections.Generic.Dictionary` implements only explicitly, so the call threw; its `catch` returned `-Default`, and a present value read as the caller's default. It now casts inline to `IDictionary`, as `Get-TPObjectField` does. No production path hands it a generic Dictionary today (the license-plan rule maps are read with `ContainsKey`), so no current verdict changes; the defect was latent.

- **[Tests] `TP.FieldPresenceCallSites.Tests.ps1` drives the folded presence-check callers in every container shape.** For a hashtable, a PSCustomObject and a generic `Dictionary[string,object]`, it pins that each caller still tells an absent field (not read) from a present but empty one (a read answer):
  - `Get-TPNestedProperty`;
  - `Get-TPGroupHygieneType`;
  - `Get-TPCAGuestScope`;
  - `Get-TPWufbRingVerdict`;
  - `Invoke-TPCAWhatIfEvaluation`, with `Invoke-MgGraphRequest` replaced inside the module, so nothing is sent;
  - AAD-6.2 `Test-TPControlAADUserConsent`;
  - EXO-5.3 `Test-TPControlEXOSafeSenderOverride`;
  - DNS-2.3 `Test-TPControlDNSTLSCertExpiry`.

  The generic-Dictionary cases need the `Get-TPObjectField` fix (#376) and the `Get-TPNestedProperty` fix above; without them, 19 and 3 of those cases fail. The README suite count goes up by one.
- **[Test] The field-presence guard also catches the single-line form.** The guard in `TP.ObjectField.Tests.ps1` (`Field presence has one definition`) flagged a statement only when it tested `IDictionary`, called `.Contains(` and read `PSObject.Properties[`, the two-shape copy. The one-shape form, `if ($x -is [IDictionary] -and $x.Contains($k)) { $x[$k] } else { $null }`, passed it. Run against `main` before the folds above, the widened guard fails on 17 such sites. It now flags the smallest `if` or `-and`/`-or` expression in which a value is tested as `IDictionary` and `.Contains(` is called on that same value, directly or through an inline `[IDictionary]` cast; the `PSObject` half is no longer required.
  - A `.Contains` call on another value inside a dictionary branch, such as `$list.Contains($y)`, is not flagged.
  - Four deliberate sites join the two already listed, each with its reason:
    - `Select-TPFirstPartyServicePrincipal`, which the onboarding scripts dot-source alone;
    - the `Get-TPRemediationRoadmap` fallback;
    - the loader's brand default, which runs before `Lib/` loads;
    - the test gate's own reader.
  - New detector cases: the single-line form, a nested `if`, an `-isnot` guard, the inline cast, and the not-flagged case.

- **[Refactor] The inline `.Contains` reads on dictionaries now go through the shared readers.** Fifteen sites called `.Contains` directly on a value they had tested as `IDictionary`. A generic `Dictionary` implements `IDictionary.Contains` only explicitly, so each of those calls threw on one. Every input these sites receive today is a hashtable or `[ordered]` dictionary, so no verdict or view changes; the defect was latent. They now call the shared readers in `Lib/Get-TPObjectField.ps1`:
  - `Get-TPObjectField` for value reads:
    - `Lib/Get-TPBaseline.ps1`, three: run coverage, raw data, and sign-in coverage;
    - `Lib/Get-TPChangeImpact.ps1`, two: the `Get-TPChangeImpactRaw` lookup and the account-risk catalog;
    - `Lib/Get-TPSignInEffectiveness.ps1`;
    - `Lib/Get-TPConditionalAccessView.ps1`. Its two branches for a dictionary and an object are now one;
    - `Lib/Start-TPWebServer.ps1`, two: the branding logo and the viewer's `key` query value;
    - `tools/Invoke-TPBaselineValidation.ps1`, three.
  - `Test-TPFieldPresent` for presence checks:
    - `AI/Test-TPAIResponse.ps1`, the response's `items` field;
    - `Collectors/EXO/Invoke-TPCollectEXOMailboxConfig.ps1`, `IPAllowListReturned`;
    - `Lib/Get-TPBaselinePlan.ps1`, an approved exception;
    - the baseline-validation tool's contract check. There it also corrects a field present with a `$null` value on an object row, which used to be reported as missing; it now dot-sources `Lib/Get-TPObjectField.ps1`, because `Test-TPFieldPresent` is not exported.

  `TP.ObjectField.Tests.ps1` pins `Get-TPChangeImpactRaw` for a hashtable, an object and a generic `Dictionary`. The generic case fails on the old code.

  Left as they are:
  - `TenantPosture.psm1`'s brand check, which runs before `Lib/` is loaded;
  - `tools/Invoke-TPTestGate.ps1`'s own reader, which judges the module without loading it;
  - `Get-TPNestedProperty` and `Test-TPSectionCollected`, which are listed exceptions in the presence guard;
  - three private readers whose result shape differs from the shared readers: `Get-TPAIFieldValue` and `Get-TPMcpField` return an array without unrolling it (the next entry folds both into `Get-TPObjectField -NoEnumerate`), and `Get-TPRemediationRoadmap` has a fallback for when the helper is not loaded.
- **[Refactor] The AI payload and MCP readers use `Get-TPObjectField -NoEnumerate`; their private copies are gone.** `Get-TPAIFieldValue` (`AI/ConvertTo-TPAIPayload.ps1`) and `Get-TPMcpField` (`Mcp/Read-TPMcpRun.ps1`) were copies of the shared field reader that returned a field whole: an empty or one-element array stayed an array instead of being unrolled by the pipeline. `Get-TPObjectField` gains a `-NoEnumerate` switch with that behavior. Their 90 call sites now use it:
  - 40 in `AI/ConvertTo-TPAIPayload.ps1`;
  - 40 in `AI/ConvertTo-TPAIReadinessPayload.ps1`;
  - 10 in `Mcp/Invoke-TPMcpTool.ps1`.

  Both copies called `.Contains` directly on a dictionary and so threw on a generic `Dictionary`; the shared reader does not. For every other input the result is identical: a scalar, a present `$null`, an absent field, an empty array, a one-element array, and a `$null` item. Without the switch, `Get-TPObjectField` behaves as before.

  `TP.ObjectField.Tests.ps1` pins `-NoEnumerate` for a hashtable, an object and a generic `Dictionary`. `docs/agent/web-and-mcp.md` now names `Get-TPObjectField -NoEnumerate` where it named `Get-TPMcpField`.

- **[Fix] The CIS report card counted controls that cite only CIS Controls, and the SCuBA card named the wrong edition** (Blackvectra/TenantPosture#411, Blackvectra/TenantPosture#412). `Get-TPCoverageScore -FrameworkId` matched `^<id>`, so `CIS` also matched every `CISControls:` citation: over the catalog the CIS card counted 241 controls where 119 cite the CIS Microsoft 365 Foundations Benchmark, and disagreed with the XLSX matrix, which matches `CIS:`. It now matches `<id>:`, the same rule as the matrix. The SCuBA card said "CISA SCuBA v1.7.1"; the catalog, its ID list and the citations are ScubaGear 2.0.0, and the card now says so. **Score effect:** the CIS card's percentage in the HTML report now covers the benchmark's 119 controls only, so it changes on most tenants; no finding, verdict, tenant-wide score or other framework score changes (the NIST, SCuBA and CMMC keys share no prefix with another key). `TP.CoverageScore.Tests.ps1` pins the CIS Controls case and the catalog-wide CIS denominator, and its fixtures now carry the real `Key:value` citation shape; `TP.FrameworkDefault.Tests.ps1` renders the four cards and fails when a card names an edition `Config/frameworks.json` does not.
- **[Fix] The NIST SP 800-171 Rev 2 note cited a class deviation that does not exist and a Rev 3 target date that has passed.** `Config/nist-800-171-r2.json` and README.md said DoD "Class Deviation 2023-O0006" makes Rev 2 the CMMC standard, and the note said an interim rule moving CMMC to Rev 3 was targeted for July 2026. There is no deviation 2023-O0006: the DFARS deviation that keeps DFARS 252.204-7012 contracts on Rev 2 is Class Deviation 2024-O0013, Revision 1, which remains in effect until rescinded, and for CMMC itself 32 CFR 170.14(c)(3) makes the Level 2 requirements identical to NIST SP 800-171 R2. No rule moving CMMC to Rev 3 had been published in the Federal Register when this was written. The note and README now cite both, and describe the Rev 3 move as a future rule (RIN 0790-AM01) with no target date. The SSP baseline, its requirements and every verdict are unchanged. `TP.SSP.Tests.ps1` pins the citations and fails on the old deviation number or a target date.
- **[Fix] The HTML report's header named no framework when Essential Eight was chosen.** With `-Framework EssentialEight` alone, the header printed "Frameworks" followed by nothing, because Essential Eight has no scored card and the line listed scored cards only. With `-Frameworks NIST, EssentialEight` it said "Framework: NIST SP 800-53 Rev 5" and left Essential Eight out. The line now names every framework the report shows; Essential Eight's name comes from `Config/frameworks.json` (through `Get-TPFrameworkDefinitions`). If that file gives no name, the publisher writes a warning and shows the Id rather than a blank line. No score, finding or card changes. `TP.HtmlReport.Tests.ps1` pins both cases and the warning; all three tests fail on the previous publisher.
- **[Fix] A cmdlet the session does not export is reported in one sentence.** The Exchange, Defender, distribution-list, Teams and Purview collectors reported this one cause in four wordings: "is not available in the Exchange Online session", "... from the Exchange Online session", "... in this session", and, from every section that called the cmdlet directly, PowerShell's "The term '<cmdlet>' is not recognized as a name of a cmdlet...". All of them now say "<cmdlet> is not available in the <Exchange Online | Security & Compliance | Microsoft Teams> session.", built by `Format-TPMissingCmdletMessage`. Catches pass the error record through `Get-TPErrorRecordMessage`, which rewrites only a command-not-found error. Both functions are in `Lib/Format-TPMissingCmdletMessage.ps1` and are not exported. `Register-TPExoSessionGap` takes the session's display name from the same file. Other errors, verdicts and section statuses are unchanged. In the golden fixture run, the 36 per-section exceptions now share one wording, and `tools/warnings-baseline.json` lists them in one entry. New suite `TP.MissingCmdletMessage.Tests.ps1`, which failed 4 of 8 against the previous collectors. Two `TP.AIAnalysis.Tests.ps1` cases now build their messages with the real function. `Get-TPAIErrorClass` still classes the older wordings as `cmdlet_missing`, for results files written before this change. Rule in `docs/agent/collection-and-evaluation.md`.
- **[Tests] Every warning and recorded exception of the golden fixture run is reviewed.** `Testing/TP.GoldenReport.Tests.ps1` now captures the warning stream of the real `Invoke-TPAssessment.ps1` run (into a file, so a missing capture fails instead of reading as "no warnings") and the results file's `Exceptions` array, and fails on any item not listed in the new `tools/warnings-baseline.json`, on an entry whose exact count drifts and on an entry nothing matches. The run writes no warnings today; its 38 exceptions are listed in four entries, all caused by the fixture on purpose: the refused Conditional Access read (1), the Exchange session check naming the missing cmdlets (1), and the Exchange and Defender sections that fail because the stub module exports no read cmdlet (29 and 7). Checked red both ways before merging: a `Write-Warning` injected into the publish phase failed "every warning the run writes is listed", and a count lowered by one failed the drift check. Rule in `docs/agent/ci-security.md`.
- **[Fix] PPL-1.2 asked whether one DLP policy applies to all environments, not whether every environment is covered (owner's decision).** A tenant whose policies together cover every environment (one tenant policy for all environments except the sandboxes plus one for the sandboxes, the layout Microsoft Learn describes in "Data loss prevention policies") was Partial, and a tenant whose scoped policies leave out the default environment, where every maker can build, was Partial too. The Power Platform collector now keeps each DLP policy's environment list (`Environments`: the `name` of each `{ id, name, type }` element, or the last segment of `id`; `$null` when the field was not returned) and each environment's `IsDefault` (`properties.isDefault`). `Test-TPPowerPlatformDlpReach`, `Get-TPPowerPlatformDlpCoverage` and `Resolve-TPPowerPlatformDlpCoverage` (`Lib/Get-TPPowerPlatformPolicyScope.ps1`, not exported) hold the one rule: every environment covered is Satisfied, an uncovered default environment is a Gap, other uncovered environments are Partial (each named), and a policy whose type or environment list was not returned, an unread or empty environment list, or an environment list cut off at the page cap is not assessed. A policy for all environments still passes on its own. **Score effect:** Partial to Satisfied when the policies together cover every environment; Partial to Gap when the default environment is uncovered; a results file from before this change (no environment lists) moves a scoped-only Partial to not assessed. The 0-policy Gap now states its current value. The description and remediation are updated in `Config/controls.json` and `baselines/powerplatform.md`, and the CISA SCuBA row in `docs/TP-SCUBA-ALIGNMENT.md`. Pinned by `TP.PowerPlatformApi.Tests.ps1`, which drives the real collector. The element shape of `environments` and the `isDefault` flag still need confirming on a live tenant (`docs/TP-LIVE-VALIDATION.md`).
- **[Fix] PPL-2.1 called a policy that blocks every unlisted connector "equal access", and judged classification by a policy for all environments only.** The collector now keeps each DLP policy's `defaultConnectorsClassification`. A policy classifies when it moves a connector into the Business or Blocked group or its default group is `Blocked` (every connector it does not list is blocked); "all connectors have equal access" is reported only when every policy was read with nothing moved and a default group of `General` or `Confidential`. Which environments the classifying policies cover is judged by the PPL-1.2 rule above, and a policy whose default group was not returned may classify, so the environments it reaches are not assessed rather than uncovered. **Score effect:** Gap to Satisfied for a tenant whose policy for all environments blocks by default; classification in scoped policies that together cover every environment moves Partial to Satisfied, and one that leaves the default environment out moves Partial to Gap; a results file from before this change (no default group) moves the equal-access Gap to not assessed. Updated in `Config/controls.json`, `baselines/powerplatform.md` and `docs/TP-SCUBA-ALIGNMENT.md`; pinned by `TP.PowerPlatformApi.Tests.ps1`. Whether one Business connector is enough classification is still an open owner question.
- **[Fix] PPL-1.1 read a tenant-isolation policy that did not return its allowed-tenant rules as one with no rules.** The collector stored an absent `allowedTenants` as an empty list, so isolation on with the rules unread passed, although an allow-all (`*`) rule could not be ruled out. `Rules` is now `$null` when `allowedTenants` was not returned, and PPL-1.1 with isolation on is then not assessed; an empty list that was returned still passes. **Score effect:** Satisfied to not assessed only when the rules were not returned. Pinned by `TP.PowerPlatformApi.Tests.ps1`; the `allowedTenants` shape is in `docs/TP-LIVE-VALIDATION.md`.
- **[Fix] A sensitivity label policy that lists no label counted as publishing labels (PVW-1.4, PVW-4.3, PPL-3.1).** The three controls passed on any label policy, and the Purview collector stored an absent `Labels` as an empty list. `Get-TPLabelPolicyPublishing` (`Lib/`, not exported) is now the one rule: a policy counts when its `Labels` lists one label or more, a policy that returned an empty list publishes nothing, and one that did not return `Labels` (now stored as `$null`) is not read, so with no publishing policy the controls are not assessed rather than failed. **Score effect:** when every label policy lists no label, PVW-1.4 moves Satisfied to Gap, PVW-4.3 Satisfied to Partial, and PPL-3.1 Satisfied to Partial (auto-labeling on) or Partial to Gap (auto-labeling off). A results file from before this change stored an absent `Labels` as an empty list, so it reads as "lists no label"; `Get-LabelPolicy` returns `Labels` on every policy, so this is expected to match what the policy held. The PVW-1.4 description in `Config/controls.json` and `baselines/purview.md` and the PVW-1.4 "Why" text in `Config/benchmark-mappings.json` are updated. Pinned by `TP.PurviewSections.Tests.ps1`, which drives the real collector.
- **[Fix] A Power Platform list stopped at the 50-page cap was reported as completely read.** `Invoke-TPPowerPlatformApi -Paged` stopped following `nextLink` after 50 pages without saying so, so a tenant with more environments or DLP policies than that was judged on part of the list. The helper now returns `@{ Rows; Truncated; Pages }` with `-Paged` (the shape `Invoke-TPDataverseApi` returns), `Truncated` when a next page is left, and every caller records it: the environments and DLP sections, and the Copilot Studio collector's environment list, are then `Truncated` with a note, never `Collected`, and a truncated read still counts toward the collector's `Success`: a truncated environment list never gives a pass, and a truncated DLP list never gives a shortfall. The five entries in `tools/currentvalue-baseline.json` that these changes fixed (PPL-1.2 Gap, PPL-2.1 Satisfied, PVW-1.4 Gap, PVW-4.3 Partial and Satisfied) are removed: each of those verdicts now states its current value.
- **[Fix] TMS-1.1, TMS-2.7 and TMS-4.3 now apply a custom external access policy's own domain rule to its users.** A custom policy with its own rule (`CommunicationWithExternalOrgs` other than `OrganizationDefault`) that the tenant configuration would judge differently was not assessed, on the reasoning that Learn did not say which rule wins. Learn ("Manage external meetings and chat with people and organizations using Microsoft identities") does: a custom policy's domain setting "takes precedence over organization settings", and its users "communicate with domains specified within the policy, and not domains defined at the organization settings". A custom policy allowing every domain on a tenant with an allow list is now the Gap, named with whom it governs, and one allowing only listed domains on an open tenant is judged as an allow list (the Global policy, always in force, still follows the tenant). Two exceptions follow Learn: with `AllowFederatedUsers = False` "the granular domain controls defined in your policies don't work", so every policy takes the tenant verdict; and the Global policy is documented as always "Use organization settings", so a Global policy returning its own rule that disagrees with the tenant stays not assessed. `Resolve-TPTeamsPolicyVerdict` now passes each judge the policy entry, and its not-assessed reason reads "not returned, or its effect is not documented". **Score effect:** a tenant whose allow list was overridden by a custom open policy moves from not assessed to a Gap. Pinned in `TP.TeamsPoliciesInForce.Tests.ps1`; documented in `docs/agent/exchange-teams-sharepoint.md` and the three `docs/TP-CIS-M365-ALIGNMENT.md` rows.
- **[Fix] An Intune policy whose only assignments are exclusions was counted as assigned.** `Get-TPExpandedAssignmentState` returned `$true` for any non-empty assignment list, so a policy assigned only to an `exclusionGroupAssignmentTarget` (a group the policy is excluded from, Learn "Assign policies in Microsoft Intune") counted as enforcing. It now reads each target's `@odata.type`: an inclusion makes the policy assigned, exclusions alone make it assigned to nobody, and a target whose type was not returned leaves it unknown unless another assignment includes someone. Every Intune control uses this helper, so a policy excluded from everyone no longer passes any of them (pinned for INT-2.1 and INT-4.4 in `TP.IntuneTruth.Tests.ps1`); documented in `docs/agent/intune-endpoint.md`.
- **[Fix] INT-2.1 credited an Endpoint detection and response policy that offboards devices.** An EDR policy's package type is Auto from connector, Onboard or Offboard, and an Offboard package disables the Defender for Endpoint sensor on the devices it reaches (Learn, "Configure Microsoft Defender for Endpoint with Intune and onboard devices"). The Endpoint security collector now reads each assigned EDR policy's settings (same scope) and stores only the package type and the read status, never the settings: the onboarding and offboarding blobs carry organization-specific information, and the blob value is not read. INT-2.1 counts Onboard and Auto from connector policies, names an Offboard policy without counting it, and reports a policy whose type was not identified or whose settings read failed as not assessed. **Score effect:** an Offboard-only tenant moves from Satisfied to a Gap, and a results file from before this change moves INT-2.1 from Satisfied to not assessed. Learn publishes no setting definition ids, so the match on the `windowsadvancedthreatprotection` ids is listed in `docs/TP-LIVE-VALIDATION.md` to confirm on a live tenant. Pinned in `TP.IntuneTruth.Tests.ps1` (including that no blob reaches the raw data) and `TP.DefenderEndpointDevices.Tests.ps1`; documented in `docs/agent/intune-endpoint.md`.
- **[Fix] PVW-4.2 passed on any one audit retention policy of a year or more, whatever it covered, and failed every tenant without a custom policy.** A policy scoped to one user, one record type or one activity passed, and a shorter policy at a higher priority was ignored. A blank Users or Record type field means all users or all record types; a lower Priority number wins; every custom policy outranks the default (Microsoft Learn, "Manage audit log retention policies"). The Purview collector now keeps each policy's `Priority`, its `Operations` and a count of its `UserIds`; the addresses themselves are not stored. PVW-4.2 is Satisfied only for a policy that covers all users, record types and activities for 365 days or more, with no higher-priority policy keeping any records for less. Such a higher-priority policy makes it Partial and is named, unless a one-year policy of still higher priority, scoped to all users, matches every record it does (its record types and activities within the other's): that shorter policy keeps no record and is not counted. Coverage pieced together from several policies is not credited. Without an all-scope policy, the licensing decides (owner's decision): with Audit (Premium), the default keeps Exchange, SharePoint, OneDrive and Microsoft Entra records for a year and everything else for 180 days, which is Partial. Without it, everything is kept 180 days, which is a Gap. Unread licensing, a duration outside the portal's list, or a policy read without its priority, users or activities is not assessed. The description, business risk (it said the default kept 90 days) and remediation are updated in `Config/controls.json` and `baselines/purview.md`; the SCuBA row there now names `MS.SECURITYSUITE.5.2v1`, as the catalog does. Pinned by `TP.PurviewSections.Tests.ps1` (14 new tests; 9 failed against the previous code, and 2 of the 4 added for covered policies failed before that rule). Every PVW-4.2 verdict now states its current value, so its two entries in `tools/currentvalue-baseline.json` are removed. **Score effect:** a tenant whose only year-long policy is scoped moves from Satisfied to Partial; a Premium-licensed tenant with no custom policy moves from Gap to Partial.
- **[Fix] SPO-1.2 passed "People in your organization" and said nothing true about `None`; it now passes only "Specific people" (owner's decision).** `DefaultSharingLinkType` Internal is Partial: the default link still reaches the whole organization. CISA SCuBA `MS.SHAREPOINT.2.1v1` requires Specific people, and SPO-2.2 already uses the same rule. `None` gives the widest link allowed (Set-SPOTenant): an unauthenticated Anyone link whenever Anyone links are enabled, and an internal link otherwise, until they are. The detail now says which applies under the tenant's sharing capability, and says when the capability was not read. The SharePoint collector also reads `CoreDefaultShareLinkScope` and `OneDriveDefaultShareLinkScope`, which Set-SPOTenant documents as replacing `DefaultSharingLinkType`. How Get-SPOTenant reports a tenant where they differ is not documented, so where one is set and differs, the verdict is worked out both ways: by `DefaultSharingLinkType` alone, and by each workload's newer scope (`DefaultSharingLinkType` where the scope is `Uninitialized`, which Set-SPOTenant documents as not explicitly set). The verdict both readings give is reported with both settings in the detail, so Internal with SharePoint sites on `SpecificPeople` is Partial (OneDrive keeps the organization link) and None or AnonymousAccess with a newer scope on `Anyone` is a Gap; the control is not assessed only when the readings give different verdicts, and the detail names both. Mappings: the SCuBA relation is Equivalent (was Partial), so the BOD 25-01 view counts `MS.SHAREPOINT.2.1v1` as met with every control satisfied (18 met, 24 partly checked, 14 manual; was 17 / 25 / 14). The CIS 7.2.7 relation is Stricter (was Equivalent), because this repository records 7.2.7 as passing Direct or Internal; its v7.0.0 audit text is not in the repository. Updated in `Config/controls.json`, `baselines/sharepoint.md`, `Config/tp-baseline.json`, `Config/scuba-alignment.json`, `docs/TP-SCUBA-ALIGNMENT.md` (Equivalent 26, Partial 54), `docs/TP-CIS-M365-ALIGNMENT.md` and `docs/TP-BENCHMARK-MAP.md`. Pinned by `TP.SharePointSettings.Tests.ps1` and `TP.Bod2501.Tests.ps1`. **Score effect:** a tenant whose default link is Internal moves from Satisfied to Partial, and one whose newer link scopes give a different verdict from `DefaultSharingLinkType` is no longer scored.
- **[Fix] SPO-2.2 called a missing Anyone-link expiry a Gap when the sharing capability was not read.** Whether Anyone links can be created at all is then unknown, so an expiry of 0 or more than 30 days is not assessed; 1 to 30 days still passes. Pinned by `TP.SharePointSettings.Tests.ps1`.
- **[Docs] PVW-1.3 is described as it has been judged since 2026-12-09: an enforced DLP policy counts only with an enabled rule.** The description in `Config/controls.json`, `baselines/purview.md` (which still had the older "at least one active DLP policy") and `Config/tp-baseline.json` now says so. The CIS 3.2.1 relation is Stricter (was Equivalent) in `Config/tp-baseline.json` and `docs/TP-CIS-M365-ALIGNMENT.md`, as for DEF-4.2, because this repository records 3.2.1 as reading the policy mode. No verdict changes.
- **[Fix] The delta report's drift sections read field names the collectors never write, so Conditional Access, consent and role drift were always empty, and a role row stopped the delta publish.** `Get-TPRawDataDrift` (`Publishers/Publish-TPDeltaReport.ps1`) read `AAD-CAPolicies.Data.CAPolicies` (the collector writes `Data.Policies`), `AAD-Inventory.OAuthApps` / `ServicePrincipals` (it writes `OAuthGrantedApps`) and a role row's `RoleDisplayName` and `AssignmentType`, which no row has; under StrictMode the last threw and the report said "Delta publish failed". It now reads the real shapes: CA policies by id; active role assignments (`RoleAssignments`) and eligible ones (`RoleEligibilitySchedules`) keyed on principal and role, named by `RoleDefinitionName`; and tenant-wide (admin-consented) delegated grants per app and resource, so a new app and a scope added to an existing app are both reported. A role is marked high-privilege from the collector's own `IsPriv` flag or `PrivilegedRoleIds`, never a hard-coded name list, and is "Unknown" when the privileged-role flags were not read. Each section is compared only when both runs read it completely (`Test-TPSectionCollected`); otherwise the report names it under "Not compared" rather than reporting no drift. New suite `TP.DeltaDrift.Tests.ps1` drives the real role, CA and inventory collectors through a Graph stand-in for both runs; 8 of its 9 tests failed against the old publisher.
  - **Review fix: a section not read in both runs is never "no changes", and a policy only the beta list returns is compared only when both runs read that list.** A drift section listed under "Not compared" also printed "No CA policy changes since baseline."; it now says only that it was not compared. A Conditional Access policy that only the beta list returns (`SectionStatus.PolicyCompleteness`) was reported Added against a baseline from before that list was read, and Removed when this run's beta read failed; it is now listed as not compared unless both runs read the beta list. A role whose `isPrivileged` flag was not returned is Unknown, never Standard. Pinned by five tests in `TP.DeltaDrift.Tests.ps1`.
- **[Fix] AAD-12.3 states each stale account's last successful sign-in, and the 35-day limit is defined once.** `lastSignInDateTime` records sign-in attempts as well as successes (Microsoft Learn, signInActivity), so an account an attacker keeps trying looks active. The verdict is unchanged: the control still follows DISA Entra ID STIG V-270204 on the last sign-in. The inventory collector now also keeps `lastSuccessfulSignInDateTime` (no new scope; it is part of `signInActivity`), and each flagged account says when it last signed in successfully, or that none is recorded. `Get-TPInactiveAccountDays` (`Lib/Get-TPInactiveAccountRule.ps1`, not exported) is the one definition of the 35 days, used by the collector, AAD-12.3 and the account lifecycle view's L4 check; `Get-TPStaleMemberEvidence` builds the per-account text for both. An older results file without the field keeps its previous text. Two texts that still said 90 days are corrected: the collector header and AAD-12.3's line in `Config/cis-m365-uncited-controls.json`.
- **[Fix] AAD-15.1 and AAD-15.2 could set an agent identity aside as Microsoft first-party.** An app permission held by a service principal with `servicePrincipalType` `ServiceIdentity` (an Entra agent identity) is now labeled "Agent identity" and always scored, whatever its owner organization reads: an agent acts autonomously in the tenant, and Microsoft does not document that field as meaning first-party for agents. Pinned by two new tests in `TP.AppPermissions.Tests.ps1`.
  - **Review fix: an agent identity keeps its owner class.** The "Agent identity" label replaced the owner class, so AAD-15.2's outside-party count (External or Unknown only) left out every agent identity: one with no owner tenant or another tenant's owner was rated Medium and not counted. The kind of principal and its owner are now kept apart: the affected-object line reads `[Agent identity] ... Owner: <class>.`, and an agent identity is an outside party, which makes AAD-15.2 High and counts it, unless its owner reads as this tenant (`OutsideParty`, `Format-TPAppPermissionGrant`). Pinned by five tests in `TP.AppPermissions.Tests.ps1`.
- **[Fix] A Standard or Strict preset rule with no recipient condition was not read as covering everyone, so weaker policies behind it were still judged.** Microsoft documents that when every condition and exception of a preset rule is empty, the preset has no recipient restrictions and applies to everyone (Learn, "Preset security policies in EOP and Microsoft Defender for Office 365"). `Get-TPInForcePolicies` required a rule to name every accepted domain before it shadowed the custom and default policies, while DEF-2.1 already accepted an empty preset rule, so the two disagreed: a tenant that turned on the Standard preset for everyone still had its default anti-spam, anti-malware or anti-phishing policy judged, and could get a Partial or Gap for recipients the preset protects. Both now use one helper, `Get-TPRuleRecipientScope` (`Evaluators/Test-TPControlDefender.ps1`, not exported). An empty preset rule covers everyone only on a result that carries the exclusion fields, because an older result cannot tell an empty field from one that was not read. An empty custom rule never counts, because Microsoft requires a custom rule to have a condition. A rule with exclusions still shadows nothing. **Verdict changes:** every control judged over the policies in force (the anti-spam, outbound spam, anti-malware, anti-phishing, Safe Links and Safe Attachments controls in EXO and DEF) can move from Partial or Gap to Satisfied when an enabled preset with an empty rule protects everyone; DEF-2.1 is unchanged. New tests in `TP.ExchangeTruth.Tests.ps1` (EXO-4.4: the empty preset rule, the same rule from an older result, an empty custom rule) and `TP.DefenderPurviewTruth.Tests.ps1` (DEF-1.5 and DEF-2.1 with an empty Strict rule, with no accepted domains read, and with an excluded group). A further test pins that EXO-1.5 and EXO-5.2 follow a preset's Defender for Office 365 rule, not its EOP rule. The EXO-1.5 description in `Config/controls.json` and `baselines/exo.md` said it judged the default policy and external sender tagging; it now describes the policies in force and the three components the evaluator judges, and the remediation in `baselines/exo.md` now matches the catalog.
  - **Review fix: EXO-5.2 says why a policy that lists the priority accounts is not in force.** Every listing policy outside the in-force set was described as "applies to no one (its rule is disabled)", although a policy behind a preset or custom rule that covers every recipient usually has its own rule on. `Get-TPInForcePolicies -NotInForce` now reports each left-out policy with its cause (`RuleDisabled`, `NoRule`, `PresetOff` or `Shadowed`, naming the policy that applies instead), and EXO-5.2 words each by that cause. Which policies are in force is unchanged. Pinned by two tests in `TP.ExchangeTruth.Tests.ps1`.
- **[Feature] AI proposals in the run ledger (ADR 0002, decision 6).** The run ledger counted the problems runs keep meeting but said nothing about why. `Invoke-TPAIAnalysis.ps1 -Category ledger` (opt-in, a dry run without `-Send`) reads the ledger instead of a results file and asks Claude for the likely cause of open fingerprints.
  - **What is sent (Tier D).** One request per collector step, up to `MaxRequestsPerRun`, most frequent first: the step's fingerprints and the summaries of the runs that showed them, by reference, with every string passed through `ConvertTo-TPRunEventValue` again or checked against its closed list, every count sent only as a number, and the source of the collector functions the run log names, read from git's index through `AI/Get-TPCodeReviewSource.ps1`. No run ID, owner's note or tenant data. `AI/ConvertTo-TPAIProposalPayload.ps1` builds it; `New-TPAIRequestBody` (`AI/Invoke-TPAIClaude.ps1`) now takes its own system prompt, schema, instruction and data tag, with the old values as defaults.
  - **What is kept.** `Test-TPAIProposalResponse` drops a proposal whose cause is outside the closed list (`ToolDefect`, `MissingPermission`, `MissingLicense`, `ServiceSide`, `Expected`, `Unknown`), that names a fingerprint or evidence not sent, cites no fingerprint or run, holds a code block, or claims compliance, a clean result or a fix. Kept proposals are recorded as `Proposed`, with the model and the tool version, and only if the ledger is unchanged since it was read (otherwise exit 3, nothing written). The labels a proposal cites (`F1`, `R1`, `S1`) are numbered per request and reused by every later pass, so each proposal also keeps what its labels meant in its own request (`EvidenceMap`: the fingerprint ID; the full run ID and start time; the collector function, its tracked path and git blob) and its collector step, and `Promote` prints that mapping under the accepted hypothesis. Only values of those shapes are kept (`ConvertTo-TPLedgerEvidenceMap`); run IDs stay local, as before.
  - **The owner decides.** `Invoke-TPRunLedger.ps1 -Action Accept` and `-Action Reject -Reason` decide the current proposal; a newer one supersedes the older ones, and a fingerprint keeps five. `Promote` includes a proposal only when accepted, under "AI hypothesis (not verified)". `List` shows each proposal's cause and state and, for a promoted fingerprint, whether it was seen again, worked out when shown. `Lib/Get-TPRunLedger.ps1` records the collector functions each fingerprint's step ran and exports seven functions (`Get-TPLedgerCauseClasses`, `Get-TPLedgerCurrentProposal`, `Add-TPLedgerProposal`, `Set-TPLedgerProposalState`, `Get-TPLedgerProposalCandidates`, `Get-TPLedgerPromotionOutcome`, `Resolve-TPRunLedgerPath`). A superseded proposal keeps the owner's decision on it (`SupersededState`). Whether a fingerprint was seen again after a proposal is counted from the runs added since (`RunCountAtProposal`), not from run start times, so a run log added late still counts. Whether it was seen again after a promotion is judged against its own history then (`LastSeenAtStatus`, `CleanRunsAtStatus`): a run that started after the latest one that had shown it, whenever its log was added, so a late log of a newer run counts and a late log of an older run does not; a fingerprint promoted before those fields existed is reported as not known. Both scripts refuse the same ledger paths through `Resolve-TPRunLedgerPath` (a `..` segment, or inside the repository).
  - **Tests.** New suite `TP.AIProposals.Tests.ps1` (what is sent, what is kept, the entry script with a mocked API, and that assessments, batch runs and the ledger script never call the pass); `TP.RunLedger.Tests.ps1` covers the proposal functions and `Accept`/`Reject`; `TP.AIAnalysis.Tests.ps1` names the two Lib files the ledger pass loads.
  - **Docs.** `docs/TP-AI-COMMENTARY.md` ("The run ledger pass"), `DEPLOYMENT.md`, `SECURITY.md`, `README.md` (entry points, counts), `CLAUDE.md`, `GLOSSARY.md` ("Proposal") and a dated update in ADR 0002, which records that the collector source is sent.
- **[Feature] The run ledger: what the tool learns from its own runs (ADR 0002, the follow-on to decision 1).** The run log records one run; nothing compared runs, so a collector that failed every week looked new every week. `Invoke-TPRunLedger.ps1` (offline, connects to nothing) reads the run logs into one ledger file outside the repository (`$env:TP_RUN_LEDGER`, else `<application data>\TenantPosture\run-ledger.json`; a path inside the repository is refused, exit 4).
  - **Fingerprints.** `Lib/Get-TPRunLedger.ps1` names each problem a run met with a fixed ID (`FP-` and ten hex digits of a SHA-256 of its kind and subject): a collector that failed or threw, a coverage family set to `Failed` or `Partial`, Graph requests that failed with a status, an exception source, a run that was interrupted (no `run.end`) or failed. Seen again, it counts up. A later run that ran the same collector without it counts a clean run; a run that skipped the collector, or ran only some of the functions of the step the fingerprint was last seen in, counts nothing either way, and a fingerprint of the run as a whole counts a clean run only from a full run that ended. A run already in the ledger is not counted twice, and logs are added oldest first by their start time.
  - **Review fixes before release.** Four defects found in review, each now pinned by a test: (1) the counts followed the order logs were added in, so a batch-client folder updated after the main one could count a clean run that came before the failure, move LastSeen back or leave FirstSeen after LastSeen; they now follow each run's start time, whatever the order. (2) An Update during a running assessment recorded the run as Interrupted for good, with a false `RunInterrupted` fingerprint; a log with no `run.end` written to in the last 6 hours is now left for a later Update. (3) Past 500 run summaries, pruning broke the duplicate check, so every Update re-added every log and ended with exit 4 and "Nothing was written" after it had saved; the IDs of the runs added are now kept apart and never pruned, and a failure after the save says the ledger was saved. (4) A `-ControlId` run that ran one of the two collectors of a grouped step (PIM and access reviews; organization and transport settings) counted a clean run for a problem of the other; a run now counts clean only when it ran every function the fingerprint's step ran. (5) A later run whose collector step ran but read nothing (failed or not available), or did not record the failed section at all, counted a clean run for that section, so a problem could look fixed when no run had shown it gone; a step must now have read something, and a section fingerprint counts a clean run only when that run recorded the section as `Collected` (`Test-TPRunCoversFingerprint`, which reads the section statuses the run summary now keeps for each step). A run summary in a ledger written before this has no section statuses and counts no clean run for a section.
  - **Actions.** `Update` (default) adds the run logs in `-Path` (default `.\output`) not yet in the ledger; `List` prints open fingerprints, most frequent first; `Promote` writes issue text for one to a file and marks it `Promoted`; `Dismiss` marks it expected. Nothing is filed automatically (decision 6). Exit codes: 0, 2 no run log, 4 refused or failed.
  - **No tenant data.** The ledger copies only what the run log holds: code-defined names, statuses, counts, durations and versions. The issue text is built from the ledger alone, escaped for Markdown. The file gets the operator-only permissions of the run log and is written through a temporary file, so an interrupted write leaves the old ledger. A ledger of a newer schema, or a file that is not a ledger, is refused and left unchanged.
  - **Times.** `ConvertFrom-Json` turns the run log's ISO times into `DateTime`, and `[string]` on one drops the milliseconds, so two runs in the same second sorted at random. `ConvertTo-TPRunTimeText` (not exported) puts every time back to the writer's text, UTC to the millisecond.
  - **New exports.** Nine functions: `Get-TPRunLedgerDefaultPath`, `Read-TPRunLogFile`, `Get-TPRunSummary`, `Get-TPRunFingerprints`, `Read-TPRunLedger`, `Save-TPRunLedger`, `Add-TPRunLogToLedger`, `Set-TPLedgerFingerprintStatus` and `ConvertTo-TPLedgerIssueText`. The export count is now 571, and the Pester suite count 196 (README).
  - **Tests.** The new suite `TP.RunLedger.Tests.ps1` writes its run logs through the real run-log writer and covers a half-written log, interrupted and failed runs, deterministic IDs, recurring and clean counts, a skipped collector, a run added twice, every order of adding four runs, a log still being written, pruning past the cap, a grouped step cut by a partial run, the save and read round trip, schema refusal, withheld tenant-shaped strings, Markdown escaping and the entry script end to end (exit codes 0, 2 and 4).
  - **Docs.** `DEPLOYMENT.md` ("The run ledger"), `README.md` (entry points, layout, counts), `CLAUDE.md` (entry points), `SECURITY.md`, `docs/TP-AI-COMMENTARY.md` and a dated update in ADR 0002. AI proposals are not recorded in the ledger yet.
- **[Feature] Each assessment run writes a run log next to its results (ADR 0002 decision 1, Blackvectra/TenantPosture#354).** Until now, how a run went was printed to the console and lost, and an interrupted run left nothing on disk. `Invoke-TPAssessment.ps1` now writes `output\run-<yyyyMMdd-HHmmss>-<id>.jsonl` through `Lib/Write-TPRunEvent.ps1`, one JSON event per line, each flushed to disk as it is written:
  - **Events.** `run.start` (tool and PowerShell versions, platform, the run's switches); `phase.start` and `phase.end` for connect, collect, evaluate and publish (connect adds the services that signed in and the service module versions; evaluate adds the findings count and the exception sources); `collector.start` and `collector.end` (duration, outcome, the coverage families the step changed with their status, its exception sources and its Graph requests with failures by HTTP status); `run.end` (exit code, Completed, Failed or Stopped, totals). A run that never reaches `run.end` was interrupted, and its last `collector.start` names where it stopped.
  - **What it never holds.** No tenant name or ID, no account, no path and no exception text. `ConvertTo-TPRunEventValue` writes any string shaped like an address, a domain name or a GUID as `[withheld]`. Exception messages stay in the results JSON. Because the log cannot name the results file (whose name holds the tenant label), the results file's `Metadata.RunId` and `Metadata.RunLog` name the log instead; a `-FromResults` republish keeps the original run's.
  - **Graph counts.** `Invoke-TPGraphRequest` counts each request it sends and each final failure by HTTP status (`Get-TPGraphRequestStats`, `Reset-TPGraphRequestStats`). A 429 that the Graph SDK retried and then completed is not visible to the tool and is not counted. The few direct `Invoke-MgGraphRequest` calls outside the wrapper are not counted either.
  - **One exit-code definition.** `Resolve-TPRunExitCode` (script-local) is used both by the final `exit` and by `run.end`, which is written in the main `finally`, so a failed run and one that left early also record how they ended. The prerequisite check's `exit 1` now sets `TPFatalExitCode` first, so the log records 1.
  - **Failure handling.** A log that cannot be opened or written is a warning, and the run goes on. The file gets the results file's permissions (`Set-TPSensitiveFileAcl`). A `-FromResults` republish writes no log: it collects nothing, and a republish refused for another tenant's file (F302) must still write nothing; `TP.TenantBinding.Tests.ps1` holds that, and `TP.RunLog.Tests.ps1` pins the condition.
  - **New exports.** Eight functions: `Start-TPRunLog`, `Write-TPRunEvent`, `Stop-TPRunLog`, `Get-TPRunLogInfo`, `Get-TPRunGraphCounts`, `Get-TPRunExceptionSources`, `Get-TPGraphRequestStats` and `Reset-TPGraphRequestStats`. The export count is now 562, and the Pester suite count 195 (README).
  - **Tests.** The new suite `TP.RunLog.Tests.ps1` covers ordering, flush-per-event, an interrupted run with no `run.end`, withheld strings, the Graph counters and the script's wiring. `TP.GoldenReport.Tests.ps1` checks the log of the real end-to-end run on the fictional tenant: one log, paired start and end events, the refused Conditional Access read recorded as a failed collector with its 403, `run.end` holding the process exit code, the link from the results file, and no tenant name, account, exception text or token shape.
  - **Not done.** The issue's per-collector summary inside the results JSON, the offline history across runs, and the AI commentary reading the log.
- **[Tooling] Guardrails from the retrospective on the AAD-1.1 legacy-authentication fix.** Three changes, each with a test that fails without it:
  - New `tools/Find-TPAffectedTest.ps1 -Base origin/main` (or `-NoDiff -ControlId <id>`) lists the Pester suites that read what a branch changed. Its terms come from `Find-TPAffectedDoc.ps1`'s diff reading, plus the function each changed hunk sits in (from git's hunk header), joined through `Config/controls.json` to the controls an evaluator judges and the raw-data keys they read. Suites are ranked Primary (names a changed function, or reads a `docs/validation/` record that names the change), Related (names the raw-data key, or reads a helper that does) and Secondary (names only the control ID). It prints the gate command for the first two. A hand-picked run had missed two suites for the AAD-1.1 change; both are Primary for `-ControlId AAD-1.1` (`TP.AffectedDoc.Tests.ps1`). `docs/agent/ci-security.md` and `CONTRIBUTING.md` point to it, and say to edit in a separate worktree while the full gate runs.
  - One definition of a saved run's license profile, now enforced. `TP.LicenseGating.Tests.ps1` fails any `Get-TPTenantLicenseProfile -SubscribedSkus` call outside `Lib/Get-TPTenantLicenseProfile.ps1`, found from the AST. It found three more callers that ignored `Success`: the standalone `Get-TPBaselinePlan.ps1`, the AI use review's file reader and the MCP server. All three now go through `Get-TPLicenseProfileFromRawData`; the two `JsonDocument` readers hand it the recorded `Success` and SKUs (new `Get-TPMcpRunLicenseProfile`). **Behavior change:** a results file whose `AAD-Inventory` read did not succeed now reads as licensing unknown in those three, as it already did in the prospect snapshot and the tenant comparison.
  - CLAUDE.md principle 7: a comment or test that states what a Microsoft setting means cites and quotes the Microsoft Learn page; an unsourced claim is a review finding. The AI code review reads the Honesty Principles, so it applies too.

- **[Fix] The Intune MDM authority was never read, and the run did not say why.** The collector asked for `mobileDeviceManagementAuthority` on the organization list only. A read-only probe of one tenant (2026-12-12) found the property on `v1.0/organization/{id}?$select=id,mobileDeviceManagementAuthority` and not on the list or on the single read without `$select`, in v1.0 and beta, so on that tenant the `MdmAuthority` section was `Failed` and the checklist's MT.1105 row was not assessed. The collector now reads the list as a collection (`Get-TPGraphAllPages`) for the organization id, then that one organization with `$select`, v1.0 first, then beta, including after a failed v1.0 read. The property is still never asked of the list: on the 2026-10-30 live run the beta list with that `$select` answered HTTP 400. Beta's single read with `$select` was not probed. When no read returns the property, `Data.SectionErrors.MdmAuthority` names each read that ran and what it answered (`Format-TPGraphError` text for a failed read, both errors when both versions fail, and no single-organization read when the list gave no id), the same text is registered as `Intune-DeviceCompliance-MdmAuthority`, and MT.1105 shows it after "The MDM authority was not read in this run." through the new `Get-TPSectionNotCollectedReason` (the reason half of `Get-TPSectionNotCollectedDetail`, reading the results it is given, never this session's exceptions). Before, a read that answered without the property failed the section with no exception and no reason. MT.1105 is a view row: no finding or score changes, and it can now be judged on a tenant where it was not assessed. **Exit code:** a run where no read returns the property now registers an exception, so it exits 3 (partial collection) where it exited 0 when nothing else raised. Pinned by tests in `TP.IntuneChecklist.Tests.ps1`, each behavior test failing before its fix: the probed shapes (the property never asked of the list), the reads that ran and their order when neither version returns it, a list with no id, a failed v1.0 read with beta answering and with beta failing too, a list answered without a `value` collection, and the MT.1105 reason. The earlier fixture, which had beta's list return the property, is replaced with the probed shapes. `docs/agent/views-and-reports.md` describes the read; `docs/agent/collection-and-evaluation.md` adds the view-row reason to the "a section that was not collected says why" rule.
- **[Fix] `-Pdf` wrote no PDF with Microsoft Edge on Windows.** `msedge.exe` exits with code 0 in about 220 ms and another Edge process writes the PDF about 2 seconds later (a probe on a Windows workstation with Edge 159). `ConvertTo-TPPdf` looked for the file as soon as the started process exited, found none, reported "The browser wrote no PDF (exit code 0)" and deleted the temp folder while Edge was still printing, so every client report on Windows came without its PDF.
  - **The wait.** It now waits, within the same `-TimeoutSeconds`, for a finished file, read with shared access because the writer may still hold it: the file starts `%PDF-`, its last bytes other than PDF whitespace are `%%EOF` (an earlier `%%EOF` followed by an incremental update still being appended does not count), and its length is the same in two reads 250 ms apart. A file that never appears is "wrote no PDF within N seconds", one that never finishes "did not finish writing the PDF", and one whose length settles without `%PDF-` "not a PDF". The waits for the started process's output pipes come out of the same timeout; a browser process that outlives the one started held them without bound before. Chrome and Chromium, which write before they exit, are unchanged apart from one extra 250 ms read.
  - **Processes.** A failed conversion stops the processes whose command line names its unique temp folder (`tp-pdf-<32 hex digits>`, which holds the throwaway profile and the output), each with its process tree, and no other process: the operator's own Edge runs with its own profile and is never stopped. Command lines are read with one CIM query on Windows and from `/proc` on Linux; on macOS none is read and nothing is stopped.
  - **Temp folder.** A temp folder that cannot be removed (a browser still holding it) is no longer left behind silently: it is named in the reason of a failed conversion, or in a warning after a written PDF, because it can hold the browser's copy of the PDF.
  - **Not verified on Windows.** The tests drive fake browsers (shell scripts) and are skipped on Windows, and Edge on Windows has not run them; how Edge behaves there comes from the probe above.
  - **Tests.** Four tests in `TP.HipaaClientReport.Tests.ps1`: the handoff (a fake browser that exits at once and writes the PDF in two parts later), an unfinished PDF with a process left running in the temp folder beside a decoy started with another profile (Linux only), output pipes held past the exit, and a temp folder that cannot be removed. Each failed before its fix, the handoff test with the message seen on Windows. `docs/agent/views-and-reports.md` and the README describe the behavior, and the converter's header now names the suite that pins it (it named a `TP.Pdf.Tests.ps1` that does not exist).
- **[Fix] AAD-3.1 was not assessed whenever a group held Global Administrator; it now counts the group's members.** A client run (2026-12-12) had three users and two role-assignable groups holding the role, and AAD-3.1 said only that the groups' members were not enumerated. `Invoke-TPCollectAADRoles` now reads the assigned members of every group holding Global Administrator (`beta/groups/{id}/transitiveMembers`, under the `Directory.Read.All` it already holds; no new permission) into `Data.RoleGroupMembers`, each group on its own, with `SectionStatus.RoleGroupMembers` and the status of a failed read (`Format-TPGraphError`). A group holding only another privileged role is not read, since nothing counts its members, and the section stays `NotRun` when neither role list was read, never an empty `Collected`. The evaluator counts each member once beside the direct holders. The count is a minimum when a group's members were not read (the group is named with the reason the collector recorded), when the role's eligibility list was not read, or whenever a group holds the role, because who is only eligible for such a group through PIM for Groups is not read (it needs `PrivilegedEligibilitySchedule.Read.AzureADGroup`, which the owner chose not to add); the two PIM reasons drop out when Graph said the tenant has no PIM license (`Test-TPPIMLicenseAbsent`). With a minimum, more than four is a Gap and a synchronized holder is Partial as before, each saying "at least N", but two to four, or fewer than two, is not assessed and says where to confirm it. When PIM for Groups is the only reason, the finding says it requires manual verification, so the Assessment Scope section lists it among the controls with no programmatic check, not as a collection gap a re-run would close. **Verdict changes:** a tenant with a group holding Global Administrator can now be a Gap or Partial (it was always not assessed), also when a group's members were not read; a tenant whose eligibility list did not read and that has two to four direct holders moves from Satisfied, or one direct holder from Gap, to not assessed unless Graph says the tenant holds no PIM license (the PIM license entry below). Pinned by `TP.CisV7Thresholds.Tests.ps1` and `TP.CollectorResilience.Tests.ps1`; documented in `docs/agent/identity-conditional-access.md`, `baselines/aad.md` and `docs/TP-CIS-M365-ALIGNMENT.md`.
- **[Fix] AAD-3.2 reports "PIM not available" when the PIM probe answers 401, 403 or 404, as AAD-8.1 and AAD-8.2 do.** Verdict change: AAD-3.2's "PIM not available" branch sat inside `if (-not $pim.Success)` and could never run, because those answers leave `Success = $true`. AAD-3.2 went on to its role checks: it reported a standing admin as a Gap and, with none, said the eligibility query did not complete; an eligibility section that read as collected and empty could even give the Gap "PIM is available but no eligible ... role assignments", contradicting the probe. It now checks availability (after Graph's license code) before any role read. The owner decided that a bare 401/403/404 means "PIM not available" on all three controls; Microsoft documents a 403 on this read as a missing permission or delegated reader role, and `DEPLOYMENT.md` says to check those on a tenant known to hold P2. `Get-TPPIMAvailabilityDetail` is the one Detail for each availability state (the three controls had three wordings), and AAD-3.2 and AAD-8.2 keep their framework citations on it. AAD-3.2's "no eligible assignments" Gap now reads "PIM answered the eligibility read, but ..." and is given only when the probe answered; a results file that did not record availability, with no permanent and no eligible assignment, is not assessed. Tests in `TP.PIMAlertsBreakGlassMonitoring.Tests.ps1`.
  - **Review fix: a bare 401, 403 or 404 no longer names a missing license as the cause.** The "PIM not available" Detail on AAD-3.2, AAD-8.1 and AAD-8.2 said "(requires a Microsoft Entra ID P2 or Microsoft Entra ID Governance license)", and the `AAD-PIM` coverage note said "requires Entra P2 license", for any probe that answered 401, 403 or 404. Since Graph's `AadPremiumLicenseRequired` code is now the only positive evidence of no license, the Detail and the coverage note for a bare status name both causes (no P2, or a missing permission or reader role) and say which was not established; the verdict stays "PIM not available" (the owner's decision). Pinned in `TP.PIMAlertsBreakGlassMonitoring.Tests.ps1`.
- **[Fix] AAD-3.1 was not assessed whenever a group held Global Administrator; it now counts the group's members.** A client run (2026-12-12) had three users and two role-assignable groups holding the role, and AAD-3.1 said only that the groups' members were not enumerated. `Invoke-TPCollectAADRoles` now reads the assigned members of every group holding a privileged role (`beta/groups/{id}/transitiveMembers`, under the `Directory.Read.All` it already holds; no new permission) into `Data.RoleGroupMembers`, each group on its own, with `SectionStatus.RoleGroupMembers` and the status of a failed read (`Format-TPGraphError`). The evaluator counts each member once beside the direct holders. Who is only eligible for such a group through PIM for Groups is not read (it needs `PrivilegedEligibilitySchedule.Read.AzureADGroup`, which the owner chose not to add), so the count is a minimum there, and also when the role's eligibility list was not read: more than four is a Gap and a synchronized holder is Partial as before, but two to four, or fewer than two, is not assessed and says "at least N" with where to confirm it, unless Graph said the tenant has no PIM license (`AAD-PIMSchedules` `Data.PimLicense = 'Absent'`). A group whose members were not read leaves the control not assessed and is named. **Verdict changes:** a tenant with a group holding Global Administrator can now be a Gap or Partial (it was always not assessed); a tenant whose eligibility list did not read and that has two to four direct holders moves from Satisfied, or one direct holder from Gap, to not assessed unless Graph says the tenant holds no PIM license (next entry). Pinned by `TP.CisV7Thresholds.Tests.ps1` and `TP.CollectorResilience.Tests.ps1`; documented in `docs/agent/identity-conditional-access.md`, `baselines/aad.md` and `docs/TP-CIS-M365-ALIGNMENT.md`.
- **[Fix] A failed PIM read recorded only "BadRequest (Bad Request)", the same text for every cause.** The PIM availability probe, the eligible and active schedule reads, the access review read (`Invoke-TPCollectAADPIM`), the role assignment and eligibility reads (`Invoke-TPCollectAADRoles`) and the PIM role policy reads (`Invoke-TPCollectAADIdentityGovernance`) now record the HTTP status and Graph's error code (`Format-TPGraphError`, or `Get-TPGraphReadFailureNote` in `Data.SectionErrors`, which names the permission on a 401 or 403), never the response body. The probe classifies 401, 403 and 404 by status rather than by matching the message, and an unexpected answer no longer goes through a re-throw: it records its reason and returns, as before with `Success` false. Pinned by `TP.PIMAlertsBreakGlassMonitoring.Tests.ps1`.
- **[Fix] A tenant without Entra ID P2 was reported as "PIM not read" instead of not licensed; AAD-3.2 to AAD-3.6, AAD-8.1 and AAD-8.2 now say "Not available due to licensing".** A probe of a client tenant (2026-12-12), holding Entra ID P1 with its Entra Suite P2 and ID Governance plans suspended, showed every PIM list (eligibility, active schedules, role policies, policy assignments, PIM alerts) answering HTTP 400 with Graph code `AadPremiumLicenseRequired`, with or without `$top` or `$expand`, while the role assignments list answered 200. The collector's probe treated only 401, 403 and 404 as "no P2", so the 400 was a failed read: AAD-3.2 said "PIM data not collected" and AAD-8.1 and AAD-8.2 said whether PIM is available was not read. `Invoke-TPCollectAADPIM` now treats that code as PIM not available and records `Data.PimLicense = 'Absent'`, set only by Graph's license code (a 403 or 404 can also be a missing permission and sets nothing). `Get-TPPIMNotLicensedDetail` (`Lib/Get-TPPIMAlertCatalog.ps1`, not exported) words the finding, and AAD-3.2, AAD-8.1 and AAD-8.2 check it before any other read: `NotApplicable`, "Not available due to licensing: ... (Microsoft Graph answered the PIM read with HTTP 400 (AadPremiumLicenseRequired))", with the licensing upgrade marker, so the Assessment Scope section files it under licensing and it is not scored, as AAD-12.2 and AAD-12.3 are when Graph says `signInActivity` is unlicensed. The role management policy list AAD-3.3 to AAD-3.6 judge answers the same code: `Invoke-TPCollectAADIdentityGovernance` records it the same way (`Data.PimLicense = 'Absent'`, the status and code in `SectionErrors.PIMRolePolicies`) and leaves `SectionStatus.PIMRolePolicies` `NotRun` with no exception registered, since there is nothing to read rather than a failed read, and those four controls report "Not available due to licensing" from their own read. Any other failure of that read, a 403 included, is `Failed` as before, and the four controls now name the reason the collector recorded instead of "PIM policy data not collected or PIM not licensed". One classifier (`Get-TPPIMReadFailure`) reads a failed PIM read for both collectors, one reader (`Test-TPPIMLicenseAbsent`) reads `Data.PimLicense` for every control, and one helper (`Add-TPPIMNotLicensedFinding`, in `Evaluators/Test-TPControl-AAD.ps1`) writes the finding. Microsoft Learn ("Microsoft Entra ID Governance licensing fundamentals", what happens to PIM when a license expires) says eligible assignments are removed, which is why, under this signal, AAD-3.1 no longer counts unread PIM eligibility (the role's or a group's) as a reason its Global Administrator count may be higher; a group whose members were not read still makes it a minimum. **Verdict changes:** on such a tenant AAD-8.1 and AAD-8.2 move from not assessed to not licensed, AAD-3.2 from "PIM data not collected" to not licensed, and AAD-3.3 to AAD-3.6 from "PIM policy data not collected" to not licensed. Without the evaluator check, the collector change alone would have let AAD-3.2 past its PIM guard to a Gap for a license the tenant does not hold. A tenant whose probe answers 403 or 404 keeps these seven controls' verdicts; AAD-3.1 on such a tenant is the first entry's case, its count a minimum when the role's eligibility list was not read. Pinned by `TP.PIMAlertsBreakGlassMonitoring.Tests.ps1` with the 400 body recorded by the probe, on the probe and on the role policy read, and with a 403 on the role policy read; the same file fails if any module file other than the reader's reads `PimLicense`.
- **[Change] The AI use review is now the AI readiness review: thirteen sections, an evidence line under each, no verdict word, and a covering partial run is accepted (issue #458, slice 1 of the AI readiness review spec, #457).** `New-TPAiUseReview.ps1` becomes `New-TPAiReadinessReview.ps1`, `Config/ai-use-review.json` becomes `Config/ai-readiness-review.json`, `Get-TPAiUseReview` / `Publish-TPAiUseReview` become `Get-TPAiReadinessReview` / `Publish-TPAiReadinessReview`, and `docs/TP-AI-USE-REVIEW.md` becomes `docs/TP-AI-READINESS-REVIEW.md`.
  - **Sections.** The page is thirteen sections in a fixed order: summary, fix before any rollout, who meets the client's conditions, Copilot licensing, data exposure, third-party AI apps, agents, adoption, tenant controls, organizational decisions, next steps, Appendix A (users by status) and Appendix B (what the review did not read). Sections 3, 5, 6, 8 and Appendix A are "Not checked by this tool" in this version; each says what the client can do instead. Every section ends with an evidence line (based on, complete, not read, declared), and Appendix B is generated from those lines. The complete part words each read's status for the client: a read that did not run is "Not collected" (the glossary's client wording for not run), and a status the file does not record is "Completeness not recorded", never a guessed state; section 7's environment list uses the same words.
  - **One definition.** New `Get-TPAiReadinessEvidence` (`Lib/`, module scope) holds the thirteen per-account reason codes and their sentences, the three gap phrases and the evidence line. "Not licensed" is said only when licensing was read; "Not read in this run" names the `-Skip` flag or the read it needs; "Not checked by this tool" names what to do instead.
  - **The definition.** `Config/ai-readiness-review.json` lists `Controls` (48: the 43 reviewed before plus AAD-1.1, AAD-1.2, PVW-1.1, PVW-2.5 and PVW-2.6) and `RawDataKeys` (the 14 raw-data keys the review may read); the per-control entries move to `placements`. The facts reader throws on a read outside `RawDataKeys`, and the catalog loader refuses a `Controls` list that differs from the placements plus the observation, a key no collector sets and a dependency left out.
  - **Accepted runs.** A full run, a full run with `-Skip` flags and a partial run that selected every review control and read every review key (declared in its selection and held in the file's `RawData`; a key the selection declares but the file does not hold, after a `-Skip` flag or a collector that stopped before it set its data, is not read) are accepted (new `Get-TPRunSelectionCoverage`, `Lib/Read-TPRunRecord.ps1`, which reports `Get-TPRunScope`'s run kind as that function decides it beside the run's quick-scan flag, so the run kind is decided in one place). A quick scan (partial or not), any other partial run (the refusal names the missing controls and keys), an incident-response output and an oversized or non-results file are refused with exit 4, as before; the four fixed sentences a results-file reader throws are now written once (`Get-TPResultsFileRefusal`, `Lib/Read-TPRunRecord.ps1`, module scope), and `Read-TPRunRecord`, the review's two readers and its refusal codes all take them from there. `Invoke-TPAIAnalysis.ps1` now calls `Get-TPAiReadinessReview -ResultsPath`, so its readiness categories accept the same files.
  - **Section 2, no verdict word.** "Fix before any rollout" lists the `CopilotReadinessBlockers` with their recorded state, titled "(proposed)" until the list's approval is recorded (`Get-TPStandards` now returns `CopilotReadinessBlockersApproval`, who and when). A list passed with `-BlockerControlIds` is that run's gate but is recorded as the new gate state `Supplied` (also in the AI payload's closed set, whose `decidedBy` then says the list has no recorded approval) and titled proposed; before, it was recorded as `Approved` with no approval record. The page no longer prints "Not ready: blockers found", "Cannot be determined" or "No blockers found in the controls checked"; the outcome code stays in the model for the AI commentary payload, whose wording is unchanged.
  - **Section 9 and Secure Score.** The review controls are ordered gap, partly in place, in place, not assessed, under Microsoft Secure Score "as reported by Microsoft"; points by category are shown only when the results file records that every control score was kept. Section 10's areas read "Not recorded".
  - **Removed.** `-User`, `Read-TPAiUseUserFacts` and `Get-TPAiUseUserReadiness`: the review names an account only in Appendix A, by UPN and display name (SECURITY.md). `New-TPAiUseReview.ps1` now forwards to `New-TPAiReadinessReview.ps1` with a deprecation warning for one release and refuses `-User` with exit 4, naming Appendix A. The export list drops three functions and adds two (553).
  - **What stopped a read.** "Not read in this run" now names what stopped that control's read, not the first fix for its collector. A full run whose SharePoint shell did not connect said "It needs a full assessment run that records a verdict" for the shell-only SharePoint controls; it now names `-IncludeSharePointShell` and the SharePoint Administrator role. A Purview section that failed while the session worked named the session; it now names the role that exposes that section's cmdlet. A failed section a control does not read (AAD-6.4 beside failed risky-user sections) named the whole key's permissions; it now says the results file does not record which read stopped it and points to the finding in the assessment report. The full-run sentence is kept for partial runs only. The fixes come from fixed tables in `Get-TPAiReadinessEvidence` (`SectionReads`, `SectionFixes`, `ShellFixes`), never from a finding's Detail; `Read-TPAiUseFacts` also records each review key's section statuses (only states from the new closed set `Get-TPSectionStatusName`, `Lib/`, module scope, which `TP.CollectorContract.Tests.ps1` holds every collector to) and the SharePoint shell state; each placed control carries `ReadCode` (`ReadFailed`, `ReadTruncated` or empty: no code of the closed set means "not connected", and a section the collector left `NotRun` never ran, so it is never `ReadFailed`). Three tests failed before this fix: the shell not connected, one Purview section failed inside a collected key, and an unrelated section failed in the key AAD-6.4 reads ("AI readiness review: what stopped a read in a full run"); the fixture builder gains `-SectionStatus`, `-SharePointShell` and `-Details` and records `Connections`.
  - **Tests.** New shared fixture builder `Testing/TP.AiReadinessFixtures.ps1` (`New-TPAiReadinessFixture`, `Write-TPAiReadinessFixtureSet`; contoso.com placeholder data, raw API shapes). The new "AI readiness review:" blocks of `TP.AiReadinessReview.Tests.ps1` (renamed from `TP.AiUseReview.Tests.ps1`) failed against the code before this change: 38 of 41 (the 48-control definition, the read guard, every accepted and refused run, the sections, evidence lines and Appendix B, the reason codes and gap phrases, section 2, section 9 and Secure Score, sections 10 and 11, the page and the entry scripts); the three that passed check the fixture writer, the `RawDataKeys` equality with the collector catalog and that the shipped list names review controls. The `TP.ModeScripts.Tests.ps1` forwarder tests are new. The older review blocks were carried over with the rename; the named-accounts block was removed with `-User`. `TP.AIAnalysis.Tests.ps1` passes with the renamed functions; its privacy test no longer passes named accounts.
- **[Change] The Secure Score read keeps every control score and records whether the read completed.** `AAD-Inventory` kept only the first 20 `controlScores` of the latest Secure Score; it now keeps all of them, sets `Data.SecureScore.ControlScoresComplete` when Graph returned the list, and records `SectionStatus.SecureScore` (`Collected` or `Failed`). A failed Secure Score read therefore now makes the `AAD-Inventory` coverage Partial where it read as collected before. An older results file has no marker and reads as incomplete. `TP.SecureScore.Tests.ps1` drives the collector with a real `secureScore` shape of 27 control scores; "keeps every controlScore" (20 of 27 kept) and "a failed read is recorded as Failed" failed before the change.
- **[Fix] AAD-1.2 counted any authentication strength as MFA; What If counted one only when its `requirementsSatisfied` is `mfa` (#441).** Two definitions of "this grant requires MFA" existed: `Get-TPCAGrantAlternatives` reported any strength as an `authStrength` alternative and AAD-1.2 accepted it as MFA, while `Invoke-TPCAWhatIfEvaluation` counted a strength only when its `requirementsSatisfied` is `mfa`. Microsoft Learn, read 2026-12-12: the [authenticationStrengthPolicy resource type](https://learn.microsoft.com/graph/api/resources/authenticationstrengthpolicy?view=graph-rest-1.0) says a strength "may or may not fulfill the requirements to grant an MFA claim" and `requirementsSatisfied` is `none` or `mfa`; [Conditional Access authentication strengths](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths) lists single-factor combinations (password, SMS sign-in, federated single-factor, single-factor certificate, QR code) that no built-in strength includes, and says the built-in Multifactor authentication strength is equivalent to the Require multifactor authentication grant; [Create and manage custom authentication strengths](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strength-advanced-options) shows a custom strength built from a single-factor method (QR code). So a custom strength can be built that does not grant the MFA claim, and a tenant whose only all-users policy accepted a password or SMS sign-in alone was Satisfied on AAD-1.2. `Get-TPCAGrantMfaRequirement` (`Lib/Get-TPCAPolicyFacts.ps1`, module scope) is now the one rule: an alternative is MFA when it is the `mfa` control or a strength whose `requirementsSatisfied` is `mfa`; under AND one suffices, under OR every alternative must be MFA. It returns `Required`, `NotRequired` or `NotRead`, and `-Offered` asks whether MFA is one of the ways to satisfy the grant. AAD-1.2, AAD-1.3's MFA-for-roles fallback, the AAD-2.1 MFA tracks, the PIM authentication-context check (AAD-3.3), the CA view's `mfa-all-users`, `mfa-admins` and `mfa-azure-mgmt` rows and What If call it (What If through `-Grant`, from Graph's own shape). A strength whose `requirementsSatisfied` was not returned is not read: never counted as MFA, and named wherever it could change the result (`Get-TPCAMfaNotReadText` gives the policy, the strength and where to check it in the Microsoft Entra admin center). A policy whose only MFA-like control is a strength that does not grant the MFA claim no longer makes AAD-1.2 part-way: that tenant is a Gap. AAD-1.2's remediation now says "an authentication strength that requires MFA" where it said "an authentication strength". **Verdict effect:** AAD-1.2 moves from Satisfied to Gap (or Partial, when another policy asks for MFA part-way) on a tenant whose all-users policy requires a strength with `requirementsSatisfied` `none`, and from Satisfied to not assessed when the strength's requirement was not returned and could still give the pass; tenants that use the built-in strengths are unchanged (each returns `mfa`) on a results file written since the collector stored the requirement (2026-10-28). The other callers' changes and What If's operator change are in the review fixes below. The 741-tenant corpus (`TP.CAFactsRegression.Tests.ps1`) keeps its snapshot. Four readings ask another question and keep their own: AAD-1.3's phishing-resistance test, AAD-1.4 and AAD-1.5 (whether the grant responds to risk; they still credit any strength), the CIS risk-policy check and the Conditional Access checklist (Maester's reading). Pinned by a new block in `Testing/TP.MFAEnforcement.Tests.ps1` (`One rule for "the grant requires MFA" (#441)`), which drives the real CA collector with Graph v1.0 policies carrying a custom single-factor strength (`requirementsSatisfied` `none`, `allowedCombinations` password and sms) and a custom MFA strength. Eleven of the block's fourteen tests failed before this change: the seven rule tests (the function did not exist), the single-factor custom strength (was Satisfied), the unread requirement (was Satisfied), the report-only non-MFA strength (was Partial) and the no-private-copy check; the custom MFA strength, the scoped MFA strength and the What If case passed before and pin unchanged behavior. The suite's older strength fixture now carries `AuthStrengthRequirementsSatisfied = 'mfa'` beside the built-in strength id, as the collector stores it. `docs/agent/identity-conditional-access.md` and the AAD-1.2 row of `docs/TP-CIS-M365-ALIGNMENT.md` describe the rule.
  - **Review fix: one reading of a missing grant operator.** A grant with several controls and no operator was read three ways: the rule read it as AND, What If (`Invoke-TPCAWhatIfEvaluation`) as OR, and `Get-TPCAGrantAlternatives` passed the empty operator on, which the CIS risk-policy check read as not AND. `Get-TPCAGrantOperator` is now the one reading, used by `Get-TPCAGrantAlternatives` and the rule: OR only when Graph returns `OR` beside more than one control, otherwise AND, the default Microsoft documents ("By default, Conditional Access requires all selected controls", [Conditional Access: Grant](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-grant)). **Verdict effect:** What If now counts MFA beside another control with no operator as requiring MFA, and the CIS risk-policy check (AAD-1.4, AAD-1.5) no longer reports such a grant as "operator OR". Pinned in `TP.MFAEnforcement.Tests.ps1` and `TP.IdentityTruth.Tests.ps1` (AAD-1.5 with `passwordChange` and `mfa` and no operator is Satisfied; it was not before).
  - **Review fix: AAD-1.2 reports what it established when an unread strength cannot make it pass.** Not assessed is now the verdict only while the unread strength could still give Satisfied. When a member is known to be unregistered, or the unread strength is only offered (report-only, narrower scope, or one alternative under OR), AAD-1.2 reports the established result through `Add-TPExpectedStateFinding`: Gap, or Partial when another policy asks for MFA part-way, with the strength under "Not assessed". The not-assessed text now says where to check the strength instead of "Re-run the assessment". **Verdict effect:** those cases move from not assessed to Gap or Partial. Pinned by three new tests and an updated one in `TP.MFAEnforcement.Tests.ps1`.
  - **Review fix: every "requires MFA" caller reads the rule.** AAD-2.1, the CA view, AAD-1.3's MFA-for-roles fallback and the PIM authentication-context check credited any strength through `Test-TPCAGrantRequires -Any @('mfa','authStrength')`. **Verdict effect:** AAD-2.1 no longer counts a strength that does not grant the MFA claim toward its MFA tracks, and names a track that hangs on an unread strength (not assessed when those tracks could complete the coverage and the approved policy set shows no known shortfall, otherwise Partial or Gap with the track named; templates not read for one reason are listed once); the CA view's `mfa-all-users`, `mfa-admins` and `mfa-azure-mgmt` rows are no longer Enforced by such a strength and read `NotRead` for an unread one; AAD-1.3 is a Gap, not Partial, when the admins' only non-phishing-resistant strength does not grant the MFA claim, and names an unread one in the Gap; AAD-3.3's authentication-context route is no MFA for such a strength and not assessed for an unread one. Pinned by a new context in `TP.MFAEnforcement.Tests.ps1` (eight tests, all failing before the change) and a test in `TP.ComponentVerdicts.Tests.ps1` (a known shortfall in the approved set beside unread tracks is Partial; it was not assessed). The policy builders of `TP.GoldenFixtures.Tests.ps1` and `TP.CoverageTruth.Tests.ps1` now carry `AuthStrengthRequirementsSatisfied` (`mfa` beside a strength id, as the collector stores it); three of their tests credited a strength id alone and failed until then.
  - **Verdict change in the Conditional Access corpus.** Where the only MFA-like policy is an authentication strength whose `requirementsSatisfied` was not returned, AAD-2.1 moves from Partial to Gap: the strength used to be credited as an MFA track, and now no track is credited from it and the detail names it under "Not assessed". In the 741 scenarios of `TP.CAFactsCorpus.ps1` this moves 6 (the `g-strengthIdOnly` scenarios with a user scope that reaches users or roles); no other control and no checklist row moves, and `Testing/fixtures/ca-facts-snapshot.json` is updated with that record.
- **[Fix] `-Environment` on `Invoke-TPAssessment.ps1` now selects the Microsoft cloud; it was declared and validated but nothing read it, so `-Environment gcchigh` ran a commercial assessment with no warning (#450).** It is wired through rather than removed because the AI readiness review's sovereign-cloud rule (#437), the report-concealment read (#449) and the standalone AI readiness run (#447) depend on it.
  - **One definition.** New `Lib/Get-TPCloudEnvironment.ps1` holds the values Microsoft Learn documents for each cloud: `Connect-MgGraph -Environment USGov` / `USGovDoD` with Graph hosts `graph.microsoft.us` / `dod-graph.microsoft.us`; `Connect-ExchangeOnline -ExchangeEnvironmentName O365USGovGCCHigh` / `O365USGovDoD`; `Connect-IPPSSession -ConnectionUri https://ps.compliance.protection.office365.us/powershell-liveid/` (DoD `https://l5.ps.compliance.protection.office365.us/powershell-liveid/`) with `-AzureADAuthorizationEndpointUri https://login.microsoftonline.us/organizations`; `Connect-MicrosoftTeams -TeamsEnvironmentName TeamsGCCH` / `TeamsDOD`; `Connect-SPOService -Region ITAR`. `commercial` and `gcc` use the worldwide defaults, so their sign-ins pass no cloud parameter and are unchanged.
  - **Sign-ins.** `Connect-TPServices` takes `-Environment` and passes each service its cloud's values. A reused Graph session is reused only when it is in the requested cloud, and a session that reports another cloud is refused. Teams app-only sign-in has no cloud parameter in the MicrosoftTeams module, so a certificate run in GCC High and DoD does not sign in to Teams, and the Teams controls say so (below).
  - **Graph requests.** `Invoke-TPGraphRequest` and the Conditional Access What If send a URI written for `graph.microsoft.com` to the signed-in session's Graph host (`Resolve-TPGraphUri`), so no collector changed. The session's cloud is read through `Get-TPSignInContext`, the one `Get-MgContext` read; a session that does not report one is unknown, never `Global`, and the run's cloud decides.
  - **Services not read in a cloud are named, never failed.** The tool reads Power Platform (with Copilot Studio), Defender for Endpoint and Azure Resource Manager from worldwide endpoints only. Where Microsoft Learn documents another host, the service is not read: Power Platform (`gcc.admin.powerplatform.microsoft.us`) and Defender for Endpoint (`api-gcc.securitycenter.microsoft.us`) in GCC, GCC High and DoD; Azure Resource Manager in GCC High and DoD, whose subscriptions are in Azure Government (Learn pairs GCC with the worldwide Microsoft Entra ID and Azure, so GCC still reads `management.azure.com`); and Teams for a certificate sign-in in GCC High and DoD. The entry point records each as coverage `Skipped` with one sentence (`Get-TPCloudUnavailableNote`, "Not available in this Microsoft cloud: …") and does not run its collectors, so no exception is registered and the run does not exit 3 for it. The post-evaluation pass `Set-TPCloudUnavailableNote` starts those controls' details with the sentence (detail only, no verdict or score), the Assessment Scope gives them that reason and their own limitation line (bucket `SkippedByOperator`, whose labels now read "skipped by the operator, or not available in this Microsoft cloud"), the report site labels them "Not assessed (not available in this Microsoft cloud)", and INT-2.1's Defender for Endpoint context says it was not read in this cloud. `Get-TPResourceToken` refuses those tokens as a backstop. Previously GCC High and DoD recorded these reads as `Failed` sections, and GCC requested Power Platform and Defender for Endpoint from the worldwide hosts.
  - **Worldwide-only entry points refuse the US Government clouds.** `Invoke-TPDistributionListAssessment.ps1` and `Register-TPTenant.ps1` take `-Environment`; they sign in to the worldwide Exchange Online and Microsoft Graph only, so `gcchigh` and `dod` stop with exit 4 before any sign-in (`commercial` and `gcc` run as before). Previously `-DistributionListsOnly -Environment gcchigh` printed "ignored: -Environment" and scanned the worldwide cloud.
  - **One list of cloud names.** Every `ValidateSet` of them is a copy of `Get-TPCloudEnvironmentName` (a parameter attribute binds before the module loads), and a test fails on one that differs. New exports: `Get-TPCloudEnvironment`, `Get-TPCloudUnreadService`.
  - **Record.** The results file carries `Metadata.Environment`. A file without it predates the field: its cloud is unknown, never commercial.
  - **Tests.** New `TP.CloudEnvironment.Tests.ps1` runs the real entry points against stand-in Graph, Exchange and Teams modules: once per cloud, twice more with a certificate sign-in (GCC, GCC High), and the distribution-list scan and onboarding with a US Government cloud; plus the cloud functions in module scope. Before the change, 10 of the first version's 16 tests failed (the US Government sign-in values, the Graph hosts, the resource-token refusal and the recorded cloud), and 28 of the current 46 failed on the code before the review fixes (the unread services, the refusals, the one list of names, the unknown session cloud). `TP.GraphRequest.Tests.ps1` now also loads `Lib/Get-TPCloudEnvironment.ps1` and `Lib/Get-TPResourceToken.ps1`, which `Invoke-TPGraphRequest` reaches; its assertions are unchanged. Not verified against a live GCC, GCC High or DoD tenant (`docs/KNOWN-ISSUES.md`).
  - **Egress.** The five US Government hosts (`graph.microsoft.us`, `dod-graph.microsoft.us`, `login.microsoftonline.us`, `ps.compliance.protection.office365.us`, `l5.ps.compliance.protection.office365.us`) are added to the reviewed allow-list in `TP.NetworkEgress.Tests.ps1`. They are contacted only with `-Environment gcchigh` or `dod`.
- **[Breaking] TenantPosture requires PowerShell 7.6 or later (owner's decision 2026-12-04).** The module manifest's `PowerShellVersion` and `TenantPosture.psm1` go from 7.4 to 7.6, and every file's `#Requires -Version 7.0` becomes `#Requires -Version 7.6` (`Device/` stays Windows PowerShell 5.1), so an older PowerShell now stops before anything runs, offline tools included. Why: 7.4 and 7.5 left Microsoft support on 2026-11-10 and 7.6 LTS (to 2028-11-14) is the only supported line, and CI runs only 7.6. Upgrade with `winget install --id Microsoft.PowerShell --source winget`. Follow-on changes: `Get-TPExoModuleFloor` reports any PowerShell below 7.6 as unsupported with that upgrade advice (it used to accept 7.4 and 7.5 with ExchangeOnlineManagement 3.7.2 to 3.9.x); the lifecycle warning `Get-TPPowerShellSupportStatus` stays, for the end of 7.6's own support, so on a supported host the Exchange module floor is 3.10.0; the installer's version check and `Get-TPModuleHealth`'s fallback minimum say the same; the generated remediation script requires 7.6; the cloud runbook targets Azure Automation's PowerShell 7.6 runtime (GA July 2026); the OSS Scanner image moves from `mcr.microsoft.com/powershell:7.5-ubuntu-24.04` to `mcr.microsoft.com/dotnet/sdk:10.0-noble` by digest, because Microsoft publishes no 7.6 tag there and points to the .NET SDK images instead. Unchanged: the manifest's ExchangeOnlineManagement range stays 3.7.2 to 3.99.99, so a too-old Exchange module is still reported by the preflight and the installer (with the fix) rather than refused at import, which would block the entry script's repair prompt. `TP.Security.Tests.ps1` now holds every file's `#Requires` and the remediation script's header to the manifest's `PowerShellVersion`, and `TP.WorkloadSkip.Tests.ps1` pins `Get-TPExoModuleFloor`'s threshold to it. Docs: README (badge, prerequisites, cloud runbook, scanner), CLAUDE.md (where the 7.4 floor and 7.0 parse floor are replaced), CONTRIBUTING.md, DEPLOYMENT.md, SECURITY.md, `docs/SECURE-DEVELOPMENT.md`, `docs/TP-BASELINE-VALIDATION-RUNBOOK.md`, `docs/installation/setup.md`, `docs/security/THREAT-MODEL.md`, `docs/agent/scoring-and-scope.md`, `docs/KNOWN-ISSUES.md` and the `tp-verify` skill; `.claude-security/threat-model.md` is a line-referenced snapshot and is left as written.
- **[Docs] Every pull request checks README.md and lists the documents that name what it changed.** New `tools/Find-TPAffectedDoc.ps1 -Base <base branch>` collects the changed file names, functions, parameters (as `-Name`), control IDs (from `Config/controls.json`, so no second ID pattern) and permission names (`X.Read.Y`) from the branch's diff against its merge base, then lists `README.md` and every tracked Markdown file that names one, with the lines and whether the branch already changed it. A file that names only a changed file is listed with `-IncludeFileOnly`, because hub files such as `Invoke-TPAssessment.ps1` are named in most documents. It searches and decides nothing: each listed file is still read against the code. `CLAUDE.md` ("Documentation maintenance"), the pull request template and `CONTRIBUTING.md` now name it in place of a hand grep, and the rule names permissions and `README.md` explicitly. New suite `TP.AffectedDoc.Tests.ps1` pins the terms, the control-ID bounds, that `README.md` is always listed and one run against a real git repository.
- **[Feature] A development-time review of the evaluators by the Claude API (`tools/Invoke-TPCodeReview.ps1`, `docs/TP-AI-CODE-REVIEW.md`).** It sends tracked repository source only, never a results file or client data, through the Message Batches API. Each request covers one evaluator function with its catalog entries, its collector, the helpers it calls and the tests that name its controls (in the `It` block or in an enclosing `Describe` or `Context` title). The model judges the function against the control's intent, the Honesty Principles and the PowerShell pitfalls and answers in a closed schema.
  - **Actions.** `-Action Plan` (the default) builds every request, the manifest of files sent (path, git blob id, bytes, HEAD) and a worst-case and expected cost, and sends nothing. `Submit` sends one batch only under `-MaxCostUsd`. `Collect` validates the results, writes `findings.json` and `report.md`, and deletes the batch unless `-KeepBatch` (batch data is otherwise kept 29 days).
  - **Verify stage.** `-Stage Verify` asks the model to refute each finding, with web search and fetch limited to Microsoft Learn and a strict `record_verdict` tool.
  - **What a finding is.** Every finding is labeled "AI review finding: unverified until a failing test reproduces it". A request that did not complete is listed as not reviewed, never as clean. The tool edits no code, files no issue and changes no verdict.
  - **New code.** `AI/Get-TPCodeReviewSource.ps1` (the read guard: tracked files under an allowlist, never a client-data path), `AI/New-TPCodeReviewRequest.ps1`, `AI/Read-TPCodeReviewResult.ps1` and `AI/Invoke-TPAIBatch.ps1`.
  - **Shared definitions.** `Invoke-TPAIHttp` is now the one HTTP call for the commentary and the review; it never follows a redirect, which would carry the key. The others are `Get-TPAIModelRate` (the long-prompt price rule, and each model's prompt-cache read price, `CacheReadMultiplier` in `Config/ai-models.json`: 0.05x input on Claude Opus 5.5 and Claude Sonnet 5.5, 0.1x on the others, which the review's expected and actual costs use), `Get-TPNcdForbiddenPathReason` (the client-data path rules, extracted from `tools/Test-TPNoClientData.ps1`) and `Test-TPEntryPathTraversal` (the `..` rule of `Resolve-TPEntryOutputPath`).
  - **Tests.** `TP.CodeReview.Tests.ps1` mocks the transport. As of 2026-12-10 no request has been sent to the live API.
- **[Test] The standalone `Get-TPBaselinePlan.ps1` is held to the skip map, and the README lists its other parameters.** The script reads each `-Skip*` flag of `Get-TPWorkloadSkipMap` by name (`Get-Variable -Name $sf.Flag`) under `$ErrorActionPreference = 'Stop'`, so a map flag that is not one of its parameters stops it before it prints a plan. It did for `SkipSignInEvidence` until the switch was added with `-SkipAzure` (the Azure Resource Manager entry below). `TP.BaselinePlan.Tests.ps1` now pins every flag of the map as a switch of the script (parsed with `Get-Command`, not run) and runs the script in a child `pwsh` to check that it writes the plan; both tests failed on the script before that switch was added. `docs/agent/baseline.md` names the check. The README's plan row now lists the script's other parameters (`-Skip*`, `-ThirdPartyEDR`, `-IncludeSharePointShell`, `-OutputPath`, `-PassThru`) and what a `clients.json` record supplies. The plan that `Invoke-TPAssessment.ps1` prints was never affected, because it passes the flags itself.
- **[Change] AAD-10.3 also credits Microsoft Sentinel analytics rules and Azure Monitor log search alert rules, and PVW-3.1 the Microsoft Sentinel Microsoft 365 (Office365) data connector, read through Azure Resource Manager. New `-SkipAzure` switch (and optional `SkipAzure` in `clients.json`). The read needs a custom Azure role, not a Graph permission; the tool never creates or assigns it.** AAD-10.3 read only Defender XDR custom detection rules, so an alert configured in Sentinel or Azure Monitor left it not assessed, and PVW-3.1 was always manual. **What changed:** `Invoke-TPCollectAzureMonitoring` (`Collectors/Azure/`, raw key `Azure-Monitoring`, in the collector catalog and run after Power Platform) reads with `Get-TPResourceToken -Resource AzureResourceManager` in every sign-in mode, GET only on `management.azure.com`: the subscription list (2022-12-01), keeping only subscriptions whose `tenantId` is the assessed tenant and, of those, only Enabled and PastDue ones (cap 50); per subscription the Log Analytics workspaces (2026-03-01) and the Azure Monitor `scheduledQueryRules` (2021-08-01); per workspace (cap 100) the Sentinel `onboardingStates`, and for an onboarded one its `alertRules` and `dataConnectors` (2025-09-01). A `nextLink` is followed only on the same host and path, to 20 pages; a cap or a refused link is `Truncated`. Every identifier is validated (subscription IDs as GUIDs, workspace IDs parsed into segments matching `^[A-Za-z0-9._()-]{1,90}$`) and escaped before it goes into a URL. A 401 or 403 is `Failed` naming the action and the role, never retried; a 429 is not retried; errors keep the HTTP status and ARM error code only. The rule lists are read only when the emergency access accounts are known (`Get-TPBreakGlassMatchTerms`, now shared with the Defender XDR read); each query is matched locally and dropped. Raw data keeps ordinal labels (`subscription 1`, `workspace 1`), states, counts by kind and, per rule, the display name, kind, enabled state, whether an action group is named and the matched account IDs: never a query, subscription ID, resource group, workspace name, resource ID or token. An empty subscription list is "Azure is not visible to this sign-in", never "no Azure". **Verdicts:** AAD-10.3 credits a rule that names the account, is enabled, came from a list read in full and alerts (Sentinel `Scheduled`; Azure Monitor `LogAlert`, the documented default, with an action group); an undocumented kind (Sentinel NRT, Azure Monitor `SimpleLogAlert`) is counted and named, never credited. Satisfied when every account is credited on some surface; Partial when some are, no account is undecided and every surface was read in full or not at all; NotApplicable otherwise, never a Gap, with each surface's completeness, and the role and who assigns it after a refusal or an empty list (`Get-TPAzureMonitoringSummary`). PVW-3.1 is Satisfied when an onboarded workspace has an Office365 connector of this tenant with Exchange, SharePoint and Teams all `Enabled`, and says the connector carries Exchange, SharePoint/OneDrive and Teams audit records only; with every list read and no such connector it is the manual-review NotApplicable, and otherwise not assessed. PVW-3.1's `CollectorDependency` is now `Azure-Monitoring` (skipped by `-SkipAzure`, no longer by `-SkipPurview`); AAD-10.3's stays `AAD-IdentityGovernance`. **Permission and who grants it:** the custom role `Onboard/TenantPosture-AzureMonitoringReader.json` (six read actions, no data action, placeholder scopes), created and assigned by an Owner or User Access Administrator to the signed-in account, the app's service principal or the managed identity (commands in `docs/prerequisites/permissions.md`). It is not in `Get-TPAppResourcePermissionList` and `Register-TPTenant.ps1` does not touch it. Under GDAP, Azure access comes only through the Admin Agents group on CSP subscriptions, which is not verified for this read. Microsoft Entra diagnostic settings are not read. **Also:** the standalone `Get-TPBaselinePlan.ps1` gains the `-SkipSignInEvidence` and `-SkipAzure` switches its skip map already referred to (it failed with "Cannot find a variable with the name 'SkipSignInEvidence'"). **Score effect:** AAD-10.3 and PVW-3.1 can now be Satisfied (and AAD-10.3 Partial) where they were not assessed; nothing else changes. A failed Azure read makes the `Azure-Monitoring` coverage Failed or Partial and the maturity label provisional, as any unread section does; an empty subscription list does not. **Test:** `TP.AzureMonitoringReads.Tests.ps1` drives the real collector against the raw ARM list shapes Learn documents (mocked `Invoke-RestMethod`) and the real evaluators; the live checks still to do are in `docs/TP-LIVE-VALIDATION.md`.
- **[Change] INT-2.1 now says how many Windows devices Microsoft Defender for Endpoint lists as onboarded and active, as context; its verdict and the score are unchanged. One new application permission on the WindowsDefenderATP API, `Machine.Read.All`, for app-only and managed-identity runs.** INT-2.1 judges the Intune onboarding policy and never said whether devices were onboarded. **What changed:** `Invoke-TPCollectDefenderEndpointDevices` (Intune step, raw key `DefenderEndpoint-Devices`, view-only in the collector catalog) reads `GET https://api.security.microsoft.com/api/machines` with `$top=10000` and `$skip`, up to 10 pages (`Truncated` at the cap, on a short page carrying `@odata.nextLink`, which is not followed, and on a 404 after the first page), and keeps counts only: the total, by `onboardingStatus`, by `healthStatus`, Windows, and Windows onboarded and active; no device name, ID or address. A 404 on the first page is recorded as no device seen in the retention period (Microsoft Learn), never zero devices. 403 `DisabledFeature` is `Failed`, "not provisioned or not licensed (unverified mapping)"; any other 401 or 403 is `Failed` naming `Machine.Read.All`; nothing is retried. An interactive run does not read it: the section is `NotRun` with the new reason code `SignInMode` (`Get-TPSectionNotRunReasonCode`, also accepted by the AI commentary payload), because Learn documents a delegated token for this API only through an app the customer registers. `-SkipIntune` skips it with the Intune collectors: the entry point records the key `Skipped`, and the baseline plan's skip table (`Get-TPWorkloadSkipMap`) lists it so the two agree. `Test-TPControlIntuneEDR` appends one sentence from it to every Detail (`Get-TPDefenderEndpointContextNote`), naming whose read it is and "at least" for a truncated read. **Tokens:** the new `Get-TPResourceToken` (`Lib/Get-TPResourceToken.ps1`) gets tokens for a closed set of resources (Defender for Endpoint, Azure Resource Manager, the Power Platform audiences) in the run's sign-in mode: MSAL with the run's certificate for app-only, the Azure Automation managed-identity endpoint, or the delegated MSAL sign-in moved from `Get-TPPowerPlatformToken`, which is now a wrapper with the same parameters and audience check; its failures now carry the MSAL error code, AADSTS number and HTTP status rather than MSAL's message. Tokens stay in memory. **Permission and who grants it:** WindowsDefenderATP `Machine.Read.All` (application, admin consent), and no score, recommendation, vulnerability or software role. `Register-TPTenant.ps1` requests and (with `-GrantConsent`) grants it; `Onboard/Grant-TPManagedIdentityAccess.ps1` grants it to the managed identity, only if missing and under `-WhatIf`. Both find the service principal by display name and use it only when Microsoft's first-party tenant owns it and no second application of that name does (`Get-TPAppResourcePermissionList`, `Select-TPFirstPartyServicePrincipal`), because its application ID is not published. An app registered earlier needs the permission added by hand (`docs/AUTH-APP-ONLY.md`); without it the counts are reported as not read. The Graph scope list is unchanged. **Score effect:** none; INT-2.1's state, severity, values, citations and scope bucket are the same with and without the read. **Test:** `TP.DefenderEndpointDevices.Tests.ps1` drives the token helper in each mode with fake MSAL applications and a mocked `Invoke-RestMethod`, the real collector against the List machines shape, and the real evaluator; the live checks still to do are in `docs/TP-LIVE-VALIDATION.md`.
- **[Fix] AAD-3.2, AAD-8.1 and AAD-8.2 read a failed PIM probe as "requires Entra ID P2".** The PIM collector probes `roleEligibilitySchedules` and reads a 403 or 404 as PIM not licensed (`Success = $true`, `PIMAvailable = $false`). Any other probe error, such as a 502 or a timeout, ended in the collector's outer catch with `Success = $false` and `PIMAvailable` still at its initial `$false`, and the three evaluators read that `$false` as "PIM not available (requires Entra P2 license)", which tells the reader the tenant lacks a license when nothing was read. `Get-TPPIMAvailability` (`Lib/Get-TPPIMAlertCatalog.ps1`, not exported) is now the one reading: `Available` when the probe answered, `NotAvailable` only when the collector completed and recorded `PIMAvailable = $false`, and `Unknown` otherwise, which the three controls report as "Whether PIM is available was not read" or "PIM data not collected". The verdict stays NotApplicable either way, so the score is unchanged; only the reason changes. Pinned by a new case in `TP.PIMAlertsBreakGlassMonitoring.Tests.ps1` that stubs a 502 probe; it failed before this change.
- **[Feature] AAD-8.1 (PIM alerts) and AAD-10.3 (break-glass sign-in monitoring) now judge what the tenant has configured; two new read-only Graph permissions need admin re-consent in each client tenant.** Both controls were always `NotApplicable` for manual review. **Permissions:** `RoleManagementAlert.Read.Directory` (AAD-8.1) and `CustomDetection.Read.All` (AAD-10.3), the least privileged permissions Microsoft Learn lists for the two reads, delegated and application, are added to `Get-TPGraphScopeList` (now 26 scopes), the batch runner's copy, `Get-TPAppPermissionList` and `Get-TPConsentScopeMap`. Only the Read permissions are requested, never the ReadWrite variants. **Each client tenant's app needs admin re-consent once:** a Global Administrator runs `.\Grant-TPGraphConsent.ps1 -TenantDomain <tenant>`; an app registration needs the two application permissions added and admin consent granted (`docs/AUTH-APP-ONLY.md`, "Adding a permission to an app registered earlier"); a managed identity gets them by running `Onboard/Grant-TPManagedIdentityAccess.ps1` again. For a delegated run the signed-in operator also needs a role that can read the data: **Security Reader or Global Reader is enough for both reads.** Until then each read gets a 403, its section is `Failed` with a reason naming the permission (`Get-TPGraphReadFailureNote`), the control is `NotApplicable` naming the missing consent, and the read is never retried or answered from another endpoint. **AAD-8.1** reads two filtered beta lists in `Invoke-TPCollectAADPIM` (`roleManagementAlerts/alertConfigurations` and `/alerts`, `$filter=scopeId eq '/' and scopeType eq 'DirectoryRole'`, `$select` of the fields used, five pages at most; no per-alert or incident read) and identifies each alert by its `@odata.type` or ID suffix (`Lib/Get-TPPIMAlertCatalog.ps1`). Satisfied: the list was read in full and the four alerts the control names (Potential stale accounts in a privileged role; Administrators aren't using their privileged roles; Roles are being assigned outside of Privileged Identity Management; There are too many Global Administrators) are enabled. Partial: some enabled, some disabled. Gap: all four disabled. NotApplicable: the read failed or predates this release, any of the four is missing or has no boolean `isEnabled`, a truncated list with all four enabled, or PIM's own invalid-license alert is active. Active alerts and their incident counts are listed in the Detail, never judged. **AAD-10.3** reads v1.0 `security/rules/detectionRules` in `Invoke-TPCollectAADIdentityGovernance` (`$select=id,displayName,status,queryCondition`, five pages at most, because the API allows 10 calls a minute per app) only when emergency access accounts are identified (`Lib/Get-TPBreakGlassAccounts.ps1`, the definition AAD-7.2 now also calls, with no change to its verdict). Each rule's query is matched in the collector against each account's object ID and user principal name (`Get-TPQueryAccountMention`), and raw data keeps per rule only its id, name, status, whether its query was read, the matched object IDs and the IDs it mentions only where the mention is not counted: never the query text, and no account is sent in a request. A mention inside a `!` operator, `not(...)` or a `let` statement is not counted. Satisfied: an enabled rule names every account (the rules are named). Partial: some accounts named, others not, with the list read in full and every rule's query read. Otherwise NotApplicable, never a Gap: Microsoft Sentinel and Azure Monitor alert rules are not read, and a delegated caller sees only the rules its Defender XDR permissions show (recorded in `Config/evidence-limits.json`). Failed Graph reads in these sections record only the HTTP status and Graph error code (`Format-TPGraphError`), never the response body. Both entries leave `Config/coverage-exceptions.psd1`: each now returns a pass and a shortfall, which `TP.CoverageHonesty.Tests.ps1` requires; the unread alert surfaces of AAD-10.3 are an evidence limit instead. Descriptions and remediation are updated in `Config/controls.json` and `baselines/aad.md`. **Score effect:** AAD-8.1 enters the denominator on an Entra ID P2 tenant that has consented (Medium); AAD-10.3 enters it only when a Defender XDR rule names an emergency access account (High). Before re-consent both stay unscored, and the `Failed` section makes the `AAD-PIM` and `AAD-IdentityGovernance` coverage Partial and the maturity label provisional, which is what an unread section means. New suite `TP.PIMAlertsBreakGlassMonitoring.Tests.ps1` drives both real collectors with the raw Microsoft Learn shapes through every verdict, the 403, the page cap and the stored fields; `TP.GraphConsent`, `TP.TenantPinning` (26 scopes) and `TP.IdentityTruth` are updated. Not yet observed on a live tenant; what to confirm is in `docs/TP-LIVE-VALIDATION.md`.
- **[Fix] TMS-2.6 never scored: it was advisory because nothing read which teams have guest members. It now reads them and is scored.** A channel meeting reaches every member of the team, guests included, so `AllowChannelMeetingScheduling` matters only in teams with guest members, and TMS-2.6 reported `NotApplicable` ("Manual review required") on every tenant. The Teams collector now reads team guest membership from Microsoft Graph under the existing `Group.Read.All` scope, with no new permission (`Data.TeamGuestMembership`, `SectionStatus.TeamGuestMembership`). It lists the Teams-enabled groups (`GET /v1.0/groups?$filter=resourceProvisioningOptions/Any(x:x eq 'Team')&$select=id,displayName`) to the last page and reads each team's members with `$select=id,userType`, for at most 500 teams (`$script:TPTeamGuestMaxTeams`; teams beyond it make the section `Truncated`). It keeps only counts and at most five team names with their guest counts, never a member id, name or UPN. A team id that is not a GUID is never put into a URL. A refused member read (HTTP 403, which hidden membership can cause) is not retried and leaves that team unread, never "no guests". Verdicts: the setting off in every meeting policy in force is Satisfied. The setting on while a team has guests is a Gap naming the teams and whom the allowing policy governs, even when the read was truncated or partly failed. The setting on with every team read and no guest found is Satisfied, naming the number of teams read and the blind spot: some unused old teams lack the `Team` value, now an entry in `Config/evidence-limits.json`. Everything else is not assessed with the reason. `Lib/Invoke-TPGraphRequest.ps1` gains `Get-TPGraphErrorInfo` and `Format-TPGraphError`, which put only the HTTP status and Graph error code into an exception message. A throttled read (429) is retried by the Microsoft Graph PowerShell SDK's own retry handler, which honors `Retry-After`; the tool adds no retry of its own, and a 403 is never retried. `Config/coverage-exceptions.psd1` no longer lists TMS-2.6 as `ImplementationPending`, and the description and remediation in `Config/controls.json` and `baselines/teams.md` describe the new judgment. **Score effect:** TMS-2.6 (Low) moves from not assessed into the score on every tenant whose Teams and Graph reads complete: a Gap where scheduling is on and a team has guests (Microsoft's default setting, so most tenants with guests), a pass where scheduling is off or no team has a guest. `TP.TeamsTruth.Tests.ps1` ("TMS-2.6 judges channel meeting scheduling against team guest membership") pins each case by driving the real collector with mocked Graph responses.
- **[Fix] INT-4.2 judged Windows Hello for Business only from the tenant-wide enrollment policy, which Microsoft documents as usually disabled.** The Account protection and settings-catalog policies that turn it on were never read, so a tenant following Microsoft's pattern (enrollment policy Disabled, Windows Hello turned on by a targeted Account protection policy) was never assessed, and an Enabled enrollment policy was Satisfied even beside a policy that turned it off. `Invoke-TPCollectIntuneEndpointSecurity` now records in `WindowsHelloSettingPolicies` (with its own `SectionStatus`) the Use Windows Hello For Business value (`..._vendor_msft_passportforwork_..._policies_usepassportforwork`, ending `_true` or `_false`) of every assigned Windows Account protection policy (one `GET beta/deviceManagement/configurationPolicies/{id}/settings`, sent only after the id parses as a GUID, under the existing `DeviceManagementConfiguration.Read.All`) and of the settings-catalog and security baseline policies whose settings it already reads, with an assignment summary of counts (`Get-TPAssignmentTargetScope`, no group id). A failed read is recorded by its HTTP status and Graph error code, never its response body (`Format-TPGraphError`). The evaluator is Satisfied when a policy turns it on for all users or all devices with no exclusion group or assignment filter, or the enrollment policy is Enabled, and nothing turns it off; Partial when it is on only through groups, exclusions or filters; a Gap when a policy turns it off for all users or all devices and nothing turns it on; otherwise not assessed with the reason (an unread value or assignment, a capped or failed list, policies that disagree, a disabled enrollment policy while the legacy Identity protection profile, custom OMA-URI profiles, legacy intents and Group Policy are unread, or nothing configured, where the Windows default applies). Score effect: INT-4.2 now scores on tenants that set Windows Hello through Account protection or the settings catalog; an Enabled enrollment policy beside a policy that turns it off, and a results file from before this read, are no longer Satisfied but not assessed. `CollectorDependency` adds `Intune-EndpointSecurity`. The ImplementationPending coverage exception is removed and the evidence limit names only the surfaces still unread. Pinned by `Testing/TP.IntuneWindowsHello.Tests.ps1`, which drives both Intune collectors with raw beta Graph shapes and then the evaluator.
- **[Change] AAD-10.1 (Identity Protection) now says how many users Identity Protection lists as at risk or confirmed compromised.** The control judged only whether a user risk Conditional Access policy is enabled and never said whether anyone was at risk. The auth policies collector now reads `GET /v1.0/identityProtection/riskyUsers?$select=riskLevel,riskState&$top=500` (`IdentityRiskyUser.Read.All`, already held) into its own section, `RiskyUsers`, keeping counts only (at risk and confirmed compromised, by risk level, counted locally); no id, UPN or display name is stored. riskyUser allows one request per second per tenant, shared with every app, and its 429 carries no Retry-After, so each request is paced (1.1 seconds) and the pages are capped at 10. A 429 is retried, with backoff, by the Microsoft Graph PowerShell SDK's own retry handler; one that reaches the collector stops the read, with no second retry added, and a 403 is never retried. The read runs whatever the license looks like, and a refusal is `Failed`, never "no risky users"; a next-page link is followed only when it is the same list on Microsoft Graph; a failure keeps only the HTTP status and Graph error code. When the list was read, the AAD-10.1 Detail adds the counts ("at least" and "counted from N pages, truncated" past the cap or a stop). Score effect: none; the verdict is unchanged whether the section is collected, failed, truncated or absent. Pinned by `TP.IdentityTruth.Tests.ps1` (Context "AAD-10.1 risky users are context, never the verdict", driving the real auth policies collector with raw `riskyUsers` pages, a 403, 429s and an endless or foreign next-page link) and `TP.CoverageFromSections.Tests.ps1`.
- **[Change] AAD-13.1 (Microsoft Secure Score) now says how many improvement actions the tenant itself set to `ThirdParty` or `Ignored`.** A Secure Score raised by states the tenant set on its own word read the same as one Microsoft measured. The inventory collector now reads `GET /v1.0/security/secureScoreControlProfiles` (paged, capped at 20 pages; `SecurityEvents.Read.All`, already held) into its own section, `SecureScoreStates`, counting the profiles whose latest `controlStateUpdates` entry is `ThirdParty` or `Ignored` (compared case-insensitively) and keeping their titles, capped at 25 per state; no `updatedBy`, `assignedTo` or `comment` is stored. When the profiles were read, the AAD-13.1 Detail adds a sentence with those counts and titles and says they are self-attested states Microsoft cannot verify ("at least" and "counted from N pages, truncated" when the list was cut at the cap); it does not translate the Graph states into portal statuses or say whether they earn points, which Learn does not document. A failed read keeps only the HTTP status and Graph error code. Score effect: none; the verdict is unchanged whether the section is collected, failed, truncated or absent (an older results file). Pinned by `TP.SecureScore.Tests.ps1` (Describe "AAD-13.1 Secure Score control profile states are context, never the verdict", driving the real inventory collector with raw Graph shapes).
- **[Fix] AAD-6.2 (user consent) filed every custom permission grant policy as "requires manual verification".** The evaluator recognized Microsoft's built-in policies by id and could not see what a custom one allows, because the collector read only the assigned ids from `authorizationPolicy`. When a custom policy (an id without the `microsoft-` prefix Learn reserves for built-ins) is assigned, the identity governance collector now reads `GET /v1.0/policies/permissionGrantPolicies` (includes and excludes are expanded on GET; `Policy.Read.PermissionGrant`, already held and the least-privileged permission for it) into its own section, `PermissionGrantPolicyConditions`, keeping only the assigned custom policies and each condition set's documented fields, with a field Graph did not return kept as unknown. The evaluator compares each custom policy with the two built-ins Learn defines: an include set that allows any delegated permission for any client without a verified publisher, with no exclude set narrowing delegated permissions, is judged as `microsoft-user-default-legacy` (a Gap); every include set limited to low-classified delegated permissions from verified publishers or from apps registered in this tenant is judged as `microsoft-user-default-low` (passes); anything else stays manual review with a short summary of its condition sets in the Detail. The most permissive assigned policy decides, as a user needs only one to approve. The beta-only `certifiedClientApplicationsOnly` is never returned on v1.0 and is read as unknown, which the Detail names. Definitions that were not read are a collection gap that names the HTTP status, never the response body (`Format-TPGraphError` keeps only the status and the Graph error code). The `ManagePermissionGrantsForSelf.` prefix is matched in any case through one helper (`Get-TPUserConsentPolicyId`), `managePermissionGrantsForOwnedResource.*` entries are ignored, and the built-in legacy policy is matched by its exact id rather than any id containing "legacy" or "ByDefault". Score effect: a tenant with a custom policy that matches one of the two built-ins moves from not assessed to Satisfied or Gap; every other tenant is unchanged. Pinned by `TP.IdentityTruth.Tests.ps1` (Context "AAD-6.2 user consent, collected from the documented authorizationPolicy shape", driving the real collector with raw `permissionGrantPolicies` shapes) and `TP.GraphRequest.Tests.ps1` (Describe "Get-TPGraphErrorInfo", the shared helper behind `Format-TPGraphError`).
- **[Fix] AAD-5.1 (self-service password reset) was always "manual review required".** Microsoft Graph has no documented read of the tenant SSPR setting (None / Selected / All), and `authorizationPolicy.allowedToUseSSPR` is the administrators' switch, so the control never produced a verdict. The users collector already read `/v1.0/reports/authenticationMethods/userRegistrationDetails` for the MFA controls and dropped the SSPR fields; it now keeps `userType`, `isSsprEnabled` and `isSsprRegistered` on each row (tri-state; nothing else is added) and records `MFARegistration.Truncated` when the page cap leaves rows unread (the section status the MFA controls read is unchanged). AAD-5.1 judges member users who are not admins: all enabled is Satisfied, some Partial (consistent with Selected covering a subset; a capped read still supports it), none a Gap; a flag absent on every row, an in-scope row with no `isSsprEnabled` flag, an empty list, a failed or unlicensed read (the report needs Entra ID P1 or P2), an unplaced row that disagrees and a capped list are not assessed. Every Detail says the verdict is inferred from per-user flags, that the report lags up to 36 hours and omits disabled users, and gives the counts. `CollectorDependency` moves to `AAD-Users`, the remediation names All (CIS 5.2.4.1 audits All), and the coverage exception is removed. **Score effect:** AAD-5.1 now enters the denominator on tenants with the report (Medium), passing or failing on the tenant's setting. `TP.IdentityTruth.Tests.ps1` ("AAD-5.1 SSPR inferred from the registration report") drives the real collector; `docs/TP-LIVE-VALIDATION.md` lists the unverified shapes.
- **[Test] The two unreviewed InjectionHunter findings are fixed in the test code, so `tools/Invoke-TPSecurityAnalysis.ps1` passes again.** Both were in tests:
  - `Testing/TP.ExoSessionCommands.Tests.ps1` built its full fake Exchange module with `[scriptblock]::Create` from the cmdlet list (`InjectionRisk.Create`). The input was the module's own fixed list, never outside text. The module now defines each cmdlet by name through the `function:` drive, with the list passed by `-ArgumentList`, so no code is built from text.
  - `Testing/TP.AIAnalysis.Tests.ps1` ran an inline `& { ... }` block containing a `foreach` loop (`InjectionRisk.ForeachObjectInjection`). This was a false positive: the rule matches "foreach" anywhere in a command's first element, and here no `ForEach-Object` was involved. The block is now bound to a variable and invoked through it.

  No baseline entry was added, and no test changes what it checks.

- **[Fix] DNS-2.2, DNS-2.3 and DNS-2.4 lost every domain after one with no recorded results.** A `$null` entry in `Data.Domains` made each evaluator throw on its `PSObject.Properties` read, and `Invoke-TPEvaluatorSafe` adds an `Error` finding only to a control that has none yet, so the domains after it went unreported. Now that those reads go through `Get-TPObjectField`, the same entry would instead read as "lookup did not complete" (DNS-2.2) or "no data collected" (DNS-2.3, DNS-2.4). A new private guard, `Add-TPDnsEntryMissingFinding` (`Evaluators/Test-TPControlDNS.ps1`), records `NotApplicable` for that one domain with the actual reason and moves on. The collector always writes an entry, so only a hand-edited or damaged results file reaches it; `TP.DnsCollectorShape.Tests.ps1` pins it for all three controls and fails on the code before the fold.
- **[Test] The field-presence guard finds a copy however it is split, and the twelve it newly found are folded.** The guard in `TP.ObjectField.Tests.ps1` read a two-line window, so a copy spread over an `if`/`else` block was not seen. It now parses each script and flags the smallest `if` statement or `-and`/`-or` expression that tests `IDictionary`, calls `.Contains(` and reads `PSObject.Properties[` anywhere inside it; its own cases cover the one-line, `if`/`elseif`, block, multi-line `-or` and `Where-Object` forms. The copies it found beyond the two-line ones now call the shared readers:
  - `Get-TPRuleList` (with `Test-TPFieldPresent` where a present `$null` list must still count as read): the Graph page `value` in `Lib/Invoke-TPGraphRequest.ps1` (2 sites) and `Collectors/AAD/Invoke-TPCollectAADSignInEvidence.ps1`; the Intune `assignments` (2 sites in the device-compliance collector, 1 in app protection); `Applications` in `Lib/Get-TPRetentionCoverage.ps1`;
  - `Test-TPFieldPresent` then `Get-TPObjectField`: `permissionGrantPoliciesAssigned` in the authorization-policy and identity-governance collectors;
  - `Get-TPObjectField`: `CustomerLockBoxEnabled` in `Evaluators/Test-TPControlEXO.ps1`, and the TLS-certificate and CT-log fields in `Evaluators/Test-TPControlDNS.ps1`.

  Two stay on the guard's list with their reasons: `Get-TPNestedProperty`, itself the one definition of the dotted-path reader, and `Test-TPSectionCollected`, the one definition of "this section was read", where `Get-TPRuleList` would copy the whole section list on every call. Each folded site was checked for a `$null` object at the check: every one is guarded before it or returns the same answer either way. Apart from the `$null` DNS entry above, no verdict changes.
- **[Refactor] The last nine two-shape field reads use the shared readers; the presence guard's list is empty.** Each read a field's value by hand for both a dictionary and an object, keeping an empty list apart from an absent field. They now call the shared readers in `Lib/Get-TPObjectField.ps1`:
  - `Get-TPRuleList`, which returns `$null` when the field is absent or null and `@()` for an empty list, for the list-valued fields:
    - `groupTypes` in `Collectors/AAD/Invoke-TPCollectAADGroups.ps1`;
    - `GroupTypes`, twice, in `Lib/Get-TPGroupHygiene.ps1`;
    - `PermissionGrantPolicies` in `Evaluators/Test-TPControl-AAD.ps1`;
    - the per-domain `Errors`, twice, in `Evaluators/Test-TPControlDNS.ps1`.
  - `Get-TPObjectField` for the DNS evaluator's `CAA`, `TLSCerts` and `CTLog`. These are objects whose first use is `-not`, so absent, null and empty already read alike.

  `TP.ObjectField.Tests.ps1`'s guard now lists no remaining site. No verdict changes; the suites covering the three evaluators, the group collector and group hygiene pass unchanged.

- **[Refactor] Five two-line presence checks now call `Test-TPFieldPresent`.** The plain presence checks the field-presence guard listed are folded:
  - `authenticationDetails` in `Collectors/AAD/Invoke-TPCollectAADSignInEvidence.ps1`;
  - `scheduledActionsForRule` in `Collectors/Intune/Invoke-TPCollectIntuneDeviceCompliance.ps1`;
  - `AllowedSenderDomains` in `Evaluators/Test-TPControlEXO.ps1`;
  - `NonCompliantDevices` in `Lib/Get-TPChangeImpact.ps1`;
  - `ExternalTenantsMembers` in `Lib/Get-TPEffectiveCoverage.ps1`.

  They come off the guard's list in `TP.ObjectField.Tests.ps1`, which now holds only the nine sites that also read the value. No verdict changes; the suites covering the five files, including the Conditional Access corpus regression, pass unchanged.

- **[Test] A static test keeps new private field-presence checks out.** It complements the one-line guard `main` added with #379 (`Test-TPFieldPresent has no inline copy`), which does not see a copy split across two lines. `TP.ObjectField.Tests.ps1` scans every PowerShell file outside `Testing/` for the two-shape check (a line testing `IDictionary` that, on that line or the next, calls `.Contains(` and reads `PSObject.Properties[`) outside `Lib/Get-TPObjectField.ps1`, where `Test-TPFieldPresent` is the one definition. It fails on a site not on its reviewed list, on more occurrences than listed, and on a listed site that no longer exists, so the list only shrinks. The list holds 14 two-line sites in nine files that the earlier folds did not reach: five plain presence checks, and nine that also read the value and keep an empty list apart from an absent field, which `Get-TPObjectField` does not. Shown failing on `main` before the folds, on a planted copy, and on a folded site left on the list.
- **[Fix] AI commentary read Copilot sections left unread by a skipped Purview collection as unexplained, and Success=true beside failed reads as a defect.** The 2026-12-10 developer report found `SensitivityLabels`, `AutoLabelPolicies` and `AuditRetention` in `M365Copilot` left `NotRun` with no reason when the Purview collector did not run. `Get-TPSectionNotRunReasonCode` (`Lib/`) gains `PrerequisiteNotRun`: the read a section depends on was not run in this assessment (its raw-data key is absent: a `-Skip` flag, an app-only run or a control selection that left it out). `PrerequisiteFailed` now says the read ran and did not succeed. `Invoke-TPCollectM365Copilot` records `PrerequisiteNotRun` or `PrerequisiteFailed` for those sections and names `Purview` in `Data.SectionPrerequisite`. `AutoLabelPolicies` gets a code only when Purview did not run: once it ran, its Security & Compliance session was open, and a cmdlet missing from it is a role question the collector cannot tell, so no reason is recorded. `AAD-IdentityGovernance` (`BreakGlassIndicators`, waiting on `AAD-CAPolicies`) and `AAD-CAWhatIf` (`Regular`, waiting on `AAD-Users`) wrote `PrerequisiteFailed` also when that key was absent; they now write `PrerequisiteNotRun` in that case. Section states, coverage and verdicts are unchanged; `CopilotDLP` still records the missing source as `Failed`, as `TP.CoverageFromSections.Tests.ps1` pins. The AI payload accepts the new code, sends `notRunPrerequisites` for it, and gains one Tier D note: a collector's `success` true means it ran to its end and saved its data, not that every read succeeded; its `sections` say which did. That is the documented design (CLAUDE.md, Honesty Principle 1), which the report had listed as a defect. `TP.CollectorContract.Tests.ps1` now reads the prerequisite key from either form a collector writes (`[ordered]@{ Section = 'Key' }` or `SectionPrerequisite[$section] = 'Key'`) and covers both Prerequisite codes. Pinned in `TP.CoverageFromSections.Tests.ps1` (Purview absent, failed, collected), `TP.IdentityTruth.Tests.ps1`, `TP.CAChecklist.Tests.ps1` and `TP.AIAnalysis.Tests.ps1`. Documented in `docs/agent/collection-and-evaluation.md` and `docs/TP-AI-COMMENTARY.md`.
- **[Refactor] The last eleven inline field-presence checks call `Test-TPFieldPresent`, and a test keeps them from coming back.** Each was the one-line form `if ($x -is [System.Collections.IDictionary]) { $x.Contains($k) } else { $null -ne $x.PSObject.Properties[$k] }` (or a variant of it) of `Test-TPFieldPresent` (`Lib/Get-TPObjectField.ps1`): `Get-TPCAReferencedObjects` (`Collectors/AAD/Invoke-TPCollectAADCAPolicies.ps1`, whether Graph returned a group's `isAssignableToRole` / `isManagementRestricted`); the report submission address lists (`Collectors/EXO/Invoke-TPCollectDefender.ps1`); `Get-TPAppProtectionSettingSnapshot` and `Get-TPComplianceSettingSnapshot` (`Collectors/Intune/`); the two preset-rule exclusion-field checks in `Test-TPControlDefenderPresetPolicies`; `SharedMailboxUnconfirmed` in `Test-TPControlEXOSharedMailbox`; the minimum OS version judge in `Test-TPControlIntuneConditionalLaunch` and the `OsMinimumVersion` check in `Test-TPControlIntuneUpdateCompliance`; the settings reader in `Get-TPIntuneChecklist`; and the credential lists in `Test-TPHubAppCredential` (which is only reached through the module, so `Lib/Get-TPObjectField.ps1` is loaded wherever it runs; its header now says so). Every object checked is non-null at the check, so the copies and the shared function answer alike, and no verdict changes; one path differs in principle: a group Graph returned with an empty body, which a 200 GET does not produce, used to throw inside the CA collector's catch and count as unread, and now reads as returned with both flags unknown, as a user or role does. A generic `Dictionary` is now answered rather than throwing (the shared function's fix). `TP.ObjectField.Tests.ps1` now fails when a tracked production script outside `Lib/Get-TPObjectField.ps1` writes the check on one line again (the pattern `\.Contains\(.*PSObject\.Properties\[|PSObject\.Properties\[.*\.Contains\(`); a copy split across lines is not caught. `docs/agent/powershell-standards.md` and the pull request template's StrictMode item name `Test-TPFieldPresent` instead of the inline pattern.
- **[Refactor] The Conditional Access checklist and What If use the shared field-presence check.** `Lib/Get-TPCAChecklist.ps1` had a private `Test-TPCAChecklistField` and `Lib/Invoke-TPCAWhatIf.ps1` a private `$hasField` scriptblock, each a copy of `Test-TPFieldPresent` (`Lib/Get-TPObjectField.ps1`). Both are removed, and their call sites (MT.1181's agent-risk read and MT.1184's application-filter read in the checklist; the `value` collection and each row's `policyApplies` in What If) call `Test-TPFieldPresent`, so a fix to the shared check reaches them. No verdict changes: `TP.CAFactsRegression.Tests.ps1` (741-tenant corpus) and the checklist and What If suites pass unchanged. Four more private copies remain outside Conditional Access (`Collectors/AAD/Invoke-TPCollectAADRoles.ps1`, `Collectors/EXO/Invoke-TPCollectDistributionLists.ps1`, `Collectors/Intune/Invoke-TPCollectIntuneDeviceCompliance.ps1`, `Evaluators/Test-TPControlIntune.ps1`).
- **[Refactor] Five more private field-presence checks now call `Test-TPFieldPresent`.** Each was a copy of `Test-TPFieldPresent` (`Lib/Get-TPObjectField.ps1`) and is removed; its call sites call the shared function, so a fix to it reaches them:
  - the `$hasField` scriptblock in `Collectors/AAD/Invoke-TPCollectAADRoles.ps1` (`OnPremisesSyncReturned`);
  - `Test-TPDlHasField` in `Collectors/EXO/Invoke-TPCollectDistributionLists.ps1` (five call sites);
  - the `$has` scriptblock in `Get-TPWufbRingSettings` (`Collectors/Intune/Invoke-TPCollectIntuneDeviceCompliance.ps1`);
  - the `$has` scriptblock in `Get-TPWufbRingVerdict` (`Evaluators/Test-TPControlIntune.ps1`);
  - the one-key `$hasField` in the stale-guest check (`Evaluators/Test-TPControl-Inventory.ps1`).

  No verdict changes; the suites covering the five files pass unchanged. Eleven inline presence expressions in nine other files remain.
- **[Fix] AI commentary called Security Defaults verdicts unsupported when the Conditional Access read failed.** A control whose catalog dependency is `AAD-CAPolicies` can be judged through Security Defaults, which reads no Conditional Access policy. The Assessment Scope section already skipped that dependency for such a finding (`Test-TPSecurityDefaultsVerdictDetail`); `ConvertTo-TPAIPayload` did not, so a tenant with Security Defaults on and a failed policy read would have raised `verdict_without_evidence` on verdicts that do not depend on it. The payload now applies the same helper, dot-sourced by `Invoke-TPAIAnalysis.ps1`; the finding's detail decides it locally and is not sent. The license-gating part of `Get-TPFindingAdjustment` is now its own function, `Get-TPLicenseGatedDetail` (`Lib/Get-TPFindingAdjustment.ps1`, not exported), which `Get-TPFindingAdjustment` returns unchanged and `Test-TPSecurityDefaultsVerdictDetail` calls, because the rest of `Get-TPFindingAdjustment` reads markers defined in three other Lib files that the AI entry script does not load. The synthetic golden file has Security Defaults off, so this shows only on a real tenant; a new case in `TP.AIAnalysis.Tests.ps1` covers the plain and the license-gated detail.
- **[Fix] AI commentary could not say which read a `PrerequisiteFailed` section waited on.** The 2026-12-10 developer report said "The data does not record which prerequisite failed". `AAD-IdentityGovernance`, `AAD-CAPolicies` and `AAD-CAWhatIf` now record the raw-data key in `Data.SectionPrerequisite.<Section>`, and the payload sends it as `notRunPrerequisites` when it is a catalog dependency key or a raw-data key of the run, otherwise `NotRecorded`. A results file from before this change sends `NotRecorded`. `TP.CollectorContract.Tests.ps1` fails on a collector that writes `PrerequisiteFailed` without a key some collector sets.
- **[Fix] AI commentary classed the sign-in's Exchange session-gap record as "other".** `Register-TPExoSessionGap` records "The Exchange Online session this run opened lacks N cmdlet(s) ...", a wording `Get-TPAIErrorClass` did not match; it is now `cmdlet_missing`. A new test builds the messages with the real function for both sessions.
- **[Fix] The AI input-token estimate was below what the API counts.** `Get-TPAIInputEstimate` divided UTF-8 bytes by 3. On the 2026-12-10 live run the three request bodies measured 2.21 to 2.60 bytes per input token, so the estimate came out 13 to 26 per cent under the API's count, and the input and spend caps could let through a request larger than they allow. It now divides by 2 (10 to 30 per cent above the count on those requests). The default `MaxInputTokensPerRequest` rises from 60,000 to 150,000, because the tenant request on the golden file is about 54,000 by the new estimate; the per-run spend cap (`MaxCostUsdPerRun`, $1.00 by default) still bounds the cost. Pinned in `TP.AIAnalysis.Tests.ps1` against the three measured requests.
- **[Fix] App-only and managed-identity runs could not read the device registration policy, so AAD-16.3 to AAD-16.7 were never assessed there.** `GET /policies/deviceRegistrationPolicy` accepts `Policy.Read.All` only for delegated access; its application permission is `Policy.Read.DeviceConfiguration` (Microsoft Learn, "Get deviceRegistrationPolicy", Permissions), which the app-only list did not request. The five controls (Entra join restriction, device quota, Global Administrators and the registering user as local administrators, Entra LAPS) fell to a generic "not collected". `Policy.Read.DeviceConfiguration` is added to `Get-TPAppPermissionList`, so `Register-TPTenant.ps1` and `Onboard/Grant-TPManagedIdentityAccess.ps1` request it. Delegated runs are unchanged: they read the policy under `Policy.Read.All`. `Get-TPConsentScopeMap` takes `-Mode AppOnly` and lists it with the five controls, so an app-only run without it prints the permission and those controls at sign-in, and each control's finding names the missing consent and the app registration fix (`Test-TPGraphScopeMissing -Mode AppOnly`; a delegated token never blames it). **Each existing app registration needs this permission added once and admin consent granted** (`docs/AUTH-APP-ONLY.md`, "Adding a permission to an app registered earlier"); a managed identity gets it by running `Grant-TPManagedIdentityAccess.ps1` again. Found by tracing every Graph read against its Learn permissions table; not yet observed on a live tenant. New cases in `TP.GraphConsent.Tests.ps1`.
- **[Fix] Seven Entra ID collectors said Collected when their reads had failed, and Defender and Copilot coverage did not say which reads.** The AAD families left out of the Exchange and Defender fix below registered a literal `Collected` on a path that runs when their reads fail, because each read has its own `try/catch`: `AAD-Users`, `AAD-AuthPolicies`, `AAD-Roles`, `AAD-PIM`, `AAD-IdentityGovernance`, `AAD-CAPolicies`, and `AAD-Inventory`, which registered it even when its outer read threw and `Success` stayed false. Each now derives its status from its sections through `Get-TPSectionCoverageStatus`, keeping its own note (user count, role counts, PIM schedule counts, guest and SKU counts, the Security Defaults sentence) ahead of the sections not completed. `AAD-AuthPolicies` gives a status to each read it initializes (`Collected` when its data is present; Security Defaults only when a boolean `isEnabled` came back), keeping the statuses it already had for domains, agent blueprint creation and the beta authentication methods policy. `AAD-Inventory` records its license read as `SectionStatus.SubscribedSkus`, since an empty SKU list is also what a failed read leaves. `AAD-CAPolicies` counts its policy read as a section, so policies read with every other read failed is `Partial`, never `Failed`. `Invoke-TPCollectDefender` now publishes its per-read map as `Data.SectionStatus`, so the report and the AI commentary can see which Defender reads failed; before, the map existed only inside the coverage call. `M365Copilot` gives each supplemental read a status (`SensitivityLabels`, `AutoLabelPolicies`, `CopilotDLP`, `CopilotStudioApps`, `AuditRetention`, named for the read, not a data key; a read whose source did not run stays `NotRun`), and its coverage note names them in place of "N endpoint error(s)"; an error recorded with no read named still makes it `Partial`. `Success`, the raw data the evaluators read and every verdict are unchanged: the AAD evaluators already consult the same sections through `Test-TPSectionCollected`, and the new AuthPolicies statuses agree with what it read from presence. **What changes in a report:** a run with some of these reads failing now lists the family as `Partial` or `Failed` among the Assessment Scope coverage issues and in the maturity label's incomplete collections, where it showed `Collected`. **Golden run:** the Exchange stub in `TP.GoldenReport.Tests.ps1` now reports a connected session after `Connect-ExchangeOnline` (and none before, so the run opens its own), so the run exercises the session check added below: one `Connect-EXO` record naming every listed cmdlet as missing, which a new case pins; the earlier case allows that record and no other. Pinned by 13 new cases in `TP.CoverageFromSections.Tests.ps1`, which drive the real collectors with Graph stood in for per request URL; the AAD, Defender and Copilot cases failed before this change. Also fixed in that suite: its stand-in removal used `Remove-Item -Path "function:script:<name>"`, which removes nothing inside a module and reports nothing, so an Exchange stand-in injected by one test stayed for every later one; it now uses the unqualified path. Not changed here: about twenty other suites use the same removal; several inject over a real module function (`Invoke-TPGraphRequest`), where removing the stand-in properly would leave the module without it, so they need a restore, not only a removal.
- **[Fix] An Exchange Online session the run opened was never checked for missing cmdlets, so a too-narrow role showed up only as one failure per section.** Exchange loads only the cmdlets the signed-in account's roles grant (Microsoft Learn, "Connect to Exchange Online PowerShell": after you connect, RBAC controls the cmdlets you have access to), so `-CommandName` cannot add one the role leaves out. Only a reused session was checked; for a session the run opened, an account or app without the role for, say, `Get-TransportRule` gave a "not recognized" failure in each section that needs it and no record of the common cause. `Register-TPExoSessionGap` (`Lib/Get-TPExoSessionCommand.ps1`, not exported) now checks every session, opened or reused, in `Connect-TPServices` (app-only and interactive) and `Connect-TPExchangeOnly`, and registers one `Connect-EXO` exception naming the missing cmdlets: for an opened session, that the account's roles do not grant them (or the module predates them); for a reused one, the narrower `-CommandName` first and the roles second, because the batch runner opens a session with the full list and then reuses it, so a gap there is a role. The two reused-session messages, written separately in each file, are now that one text. A session whose cmdlets cannot be read records nothing, never a guessed gap. Nothing about collection or verdicts changes: the sections fail as before, and the run now says why. Found by the 2026-12-09 AI run on the synthetic golden results, which asked for one connection-level signal in place of 36 per-section failures. Pinned by six cases in `TP.ExoSessionCommands.Tests.ps1`, including a source check that every `Connect-ExchangeOnline` call in the two files is followed by the check; all six failed before this change.
- **[Fix] AI commentary reported a workload the operator skipped as a missing dependency.** In the second 2026-12-09 live run on the synthetic golden file, controls whose workload was left out with a `-Skip` flag raised `not_assessed_dependency` signals that read "dependency Teams is absent" with no reference, and the model listed them as defects. A skipped workload has no collector row, so there was nothing to cite, although the payload's coverage list already says `Skipped`. `ConvertTo-TPAIPayload` (`AI/`) now names that coverage status in the signal ("coverage status Skipped, so the operator left Teams out of this run with a -Skip flag"), or says that coverage records no status for the family. The coverage note is free text and is still never sent. Two tests in `TP.AIAnalysis.Tests.ps1` pin both cases; both failed before this change.
- **[Fix] AI commentary counted controls differently from the report, and called a two-collector dependency absent.** `ConvertTo-TPAIPayload` (`AI/`) had its own worst-state loop and catalog: it counted each control by its own ID, so the controls that read one setting (`Config/control-links.json`) were counted twice where the report counts them once, and the entry script read only `Config/controls.json`, so the 39 endpoint `DEV-*` checks were dropped as uncataloged. On the synthetic golden results file of 2026-12-09 the tenant extract said 236 NotApplicable of 254 controls where the report says 263 of 281. It also looked a `CollectorDependency` with two keys (`AAD-CAPolicies,AAD-AuthPolicies`) up as one key, found nothing, and on the golden file reported each of AAD-1.2, AAD-3.2, AAD-11.1 and INT-1.2 as "not assessed because dependency <both keys> is absent", with no collector reference. Split per key, AAD-1.2, AAD-11.1 and INT-1.2 now sit under the Conditional Access read that failed (with its reference), INT-1.2 also under `Intune-DeviceCompliance`, which that run did not collect, and AAD-3.2, whose two collectors both succeeded, gets no signal. The payload now counts with the report's own rules, dot-sourced from `Lib/` by `Invoke-TPAIAnalysis.ps1` (still no module import outside the readiness categories): `Get-TPScoringFindings` for the counted entries and `stateCounts`, `Get-TPControlWorstFindings` for each control's own state in the dependency signals. A counted row names the controls counted with it (`linkedControls`, citable) and carries the citations of all of them. `Read-TPAICatalog` reads both catalogs and refuses an ID defined in both; an endpoint check's NIST citations are its `Nist` list. The new `Split-TPCollectorDependency` (`Lib/`) is the one split of a `CollectorDependency` value, used by the payload, `Get-TPAssessmentScope`, `Resolve-TPControlSelection` and `Get-TPAiUseReview` (they had three copies). A signal names only the collector that did not succeed, and `evidenceCollected` is false when any dependency failed. On the same file the tenant extract now matches the report (6 Satisfied, 12 Gap, 263 NotApplicable of 281), 3 values are dropped by the allowlist instead of 42 (the three are AAD-AppPermissions section names with spaces, withheld as before), and the tenant request's estimate grows from about 33,500 to 35,600 input tokens. `TP.AIAnalysis.Tests.ps1` pins the payload counts to `Get-TPCoverageScore`, a linked pair counted once, the endpoint rows, a two-collector control with both reads (no signal) and with one failed (one signal naming it), and that the entry script dot-sources exactly the Lib helpers it names. Not changed: a finding the evaluator reached through Security Defaults still gets a dependency signal when the Conditional Access read failed; `Get-TPAssessmentScope` excludes that case through `Test-TPSecurityDefaultsVerdictDetail`, which the payload does not load.
- **[Fix] AI commentary classed a missing cmdlet as "other".** `Get-TPAIErrorClass` (`AI/ConvertTo-TPAIPayload.ps1`) matched only Windows PowerShell 5.1's wording, "not recognized as the name of a cmdlet". The module runs on PowerShell 7.4, whose wording is "not recognized as a name of a cmdlet", and the collectors' own guard when `Get-Command` finds nothing throws "<cmdlet> is not available in the Exchange Online session.", "... from the Exchange Online session." or "... in this session." (`Collectors/EXO` and `Collectors/Teams`), and the Purview collector writes "... is not available in the Security & Compliance session". All of these fell to `other`, so the model was told nothing about why a read failed. The arm now matches every one of these wordings and runs first, because the cmdlet name is free text: a missing `Get-ThrottlingPolicy` was otherwise `throttled`. `TP.AIAnalysis.Tests.ps1` pins each wording and reads every "is not available" message the collectors throw from the source; both tests failed before this change. The "from" and Security & Compliance wordings were found later, by the 2026-12-09 live run on the synthetic golden file (the model noted that the admin audit log failure was classed `other` beside 34 `cmdlet_missing` ones); the source scan now reads every "is not available" message a collector throws, whatever follows, and the Purview wording, built from parts, is pinned by its own case. The message itself is still never sent; only the class is.
- **[Fix] AI commentary called the Graph consent record a failed collector.** The 2026-12-09 live run on the synthetic golden file sent `Graph-Consent` as a collector with `Success=false` and a `collector_failed` signal, and the model went looking for the exception behind it. There is none: `Graph-Consent` is a record the run writes at sign-in (`Set-TPGraphConsentState`, `Lib/Get-TPGraphConsent.ps1`), and `Success=false` there means the token's granted-scope list was empty, so the granted permissions are unknown. `ConvertTo-TPAIPayload` (`AI/`) now marks every collector row with `runRecord`, true for the keys `Get-TPRunProvidedRawDataKeys` defines (`Graph-Consent`, `Config-MonitoringAddresses`). A run record never gets `collector_failed`; an unread consent record gets its own signal, `consent_scopes_unread`, whose evidence says the permissions are unknown and that no exception was registered. Its evidence-index line reads "Run record Graph-Consent (written by the run, not a collector)", and a fixed note tells the model a run record's `Success=false` is not a failed read. The AI allowlist keeps its own copy of the key list, because `AI/` never imports the module; `TP.AIAnalysis.Tests.ps1` pins it to `Get-TPRunProvidedRawDataKeys`, as it does the NotRun reason codes. Nothing else changes: no verdict, score, results file or system prompt. `docs/TP-AI-COMMENTARY.md` lists the new field and signal.
- **[Fix] AI commentary: what the 2026-12-09 live run on the synthetic golden file showed the extract and the client got wrong.** (1) The evidence index said "sections none recorded" for a collector whose section names the allowlist had withheld; it now counts them by status (`sectionsWithheld`, "3 withheld by the allowlist (2 Collected, 1 Failed)"). Names with spaces are still withheld, not let through: the test fixture shows a section name can carry an instruction. (2) A `NotRun` section carried no reason, so the model guessed one. Collectors now record `Data.SectionNotRunReason.<Section>` from a closed set (`Get-TPSectionNotRunReasonCode`, `Lib/`: `PrerequisiteFailed`, `NoInput`, `CapReached`) in `AAD-CAPolicies`, `AAD-IdentityGovernance`, `AAD-CAWhatIf`, `CopilotStudio` and `DeviceCompliance`; the extract sends the code, or `NotRecorded`, never the text, and a Tier D note says `Skipped` coverage means an operator `-Skip` flag. (3) A cmdlet called with a parameter its module version lacks was class `other`; it is now `parameter_binding`. (4) A failed request kept only the HTTP status. The run record now keeps the API's error type (a documented type, else `other`) and its message, on one line, capped at 300 characters, with the key and any `sk-ant-` string redacted, and the report's status line names the type. (6) The request body mixed ordered and unordered hashtables, so its bytes could differ between processes; every dictionary in it is now `[ordered]`. Not changed here: the token estimator and the prompt wording. Pinned in `TP.AIAnalysis.Tests.ps1`.
- **[Fix] Eighteen collectors published results without `CollectorId` and `CollectedAt`, which the collector contract requires; a test now enforces it.** The AAD app permission, authentication policy, Conditional Access, identity governance, inventory, PIM, directory role and user collectors, the DNS email records collector, the Defender, Exchange inventory and mailbox configuration collectors, the three Intune collectors and the Purview, SharePoint and Teams collectors now set both (`CollectedAt` in UTC round-trip format). `TP.CollectorContract.Tests.ps1` parses every `Set-TPRawData` call and fails when the hashtable passed as `-Data` lacks `CollectorId`, `CollectedAt`, `Success` or `Data`, or names a `CollectorId` other than its key. **Effect on the baseline:** a control that depends on one of these collectors now takes its `EvidenceTimestamp` from the collection time instead of falling back to the finding's evaluation time, so the timestamp is slightly earlier; no verdict or score changes.
- **[Refactor] The offline scripts import the module through the shared entry helper.** `New-TPAiUseReview.ps1`, `New-TPFleetDashboard.ps1`, `New-TPDriftReport.ps1`, `New-TPRemediationProof.ps1`, `Compare-TPTenantBaseline.ps1`, `New-TPHipaaReport.ps1`, `New-TPScapView.ps1`, `New-TPSecurityReview.ps1`, `New-TPProspectSnapshot.ps1`, `New-TPDeviceGuide.ps1`, `New-TPPhysicalReviewQuestionnaire.ps1`, `New-TPReportSite.ps1`, `Get-TPBaselinePlan.ps1`, `Get-TPControlStatus.ps1` and the three `Import-TP*Questionnaire.ps1` scripts called `Import-Module` on `TenantPosture.psm1` themselves; they now call `Import-TPEntryModule -Loader` (`Lib/Initialize-TPEntryScript.ps1`), which loads the same file, so they still need no Graph module. A `TP_PROFILE` (or `-Profile`, on the four scripts that take one) that names no profile still stops the run, with the same exit code as before (4 where the import sits in a `try` whose `catch` exits 4; 1, an uncaught error, for `New-TPReportSite.ps1`, `Get-TPBaselinePlan.ps1` and `Get-TPControlStatus.ps1`, which import at top level), now with the helper's message ("Profile '<name>': ...") and before anything loads, and `TP_PROFILE` is put back afterwards; the four scripts' own save-and-restore of `TP_PROFILE` is gone. Exit codes are otherwise unchanged (the drift report's 5 and 6 included). `New-TPDeviceGuide.ps1` exits 1 on any fatal error, not the 4 its header documents, because its `catch` calls `Write-Error` without `-ErrorAction Continue`; that predates this change and is not fixed here. `TP.ProfileConsistency.Tests.ps1` pins one `Import-TPEntryModule -Loader` call and no `Import-Module` in each, and runs each with a profile that does not exist.
- **[Feature] Optional AI commentary on saved results, with the operator's own key (ADR 0002, first slice).** `Invoke-TPAIAnalysis.ps1` asks Claude for developer and performance commentary and, with `-IncludeTenantData`, tenant and framework commentary and an explanation of the AI deployment readiness review (categories `ai_readiness`, `governance`, `licensing`). It works only from a saved `-results.json` and writes up to three advisory reports (`<base>-ai-developer.md`, `<base>-ai-tenant.md`, `<base>-ai-readiness.md`), a run record with tokens, cost, duration and request ids, and, before anything is sent, a manifest of the exact request bodies. It is off unless a configuration file outside the repository says `"Enabled": true` (a JSON boolean; the string `"true"` does not count). The key is read at call time from an environment variable or a SecretManagement vault, and a configuration file inside the repository, or one holding a key, is refused. Without `-Send` a run is a dry run. The output folder (the results file's folder unless `-OutputPath` is given) goes through `Resolve-TPEntryOutputPath`, so a `..` segment is refused (exit 4) as in the other entry scripts, and the readiness categories import the module through `Import-TPEntryModule -Loader`, a new switch that imports `TenantPosture.psm1` rather than the manifest, so the Graph module is not needed; a `TP_PROFILE` that names no profile stops the run (exit 4). Spend is capped per run against the worst case at the list prices in `Config/ai-models.json`; a model with a long-prompt rate card (Claude Haiku 5.5 above 100K input tokens) is priced at that rate past the threshold. A 429 or 529 is retried, honoring `retry-after`, but a spend limit (the tier cap's 429 `enforced_spend_limit_reached`, or the 400 an organization or workspace limit the operator set returns; both are recorded as `spend_limit`), a 401 or 403, a refusal and `max_tokens` are not, and none of them is ever shown as commentary. The extract (`AI/ConvertTo-TPAIPayload.ps1`) is an allowlist. It sends collector and section statuses, exception sources and locally derived error classes (never the message), coverage statuses, deterministic defect signals, the metrics the results file does not record and, at Tier T, control states with catalog titles and citations. It sends no tenant or user identifier and no free text. The readiness request (`AI/ConvertTo-TPAIReadinessPayload.ps1`) is built from the AI use review that `New-TPAiUseReview.ps1` writes (`Get-TPAiUseReview`): the Copilot deployment gate is the tool's outcome over the approved blocker list, sent as data for the model to restate, with the control groups and reasons, Copilot entitlement and seat counts with their completeness, and the organizational areas and unchecked items by name only; never the client, the preparer or a named account. The report opens with the tool's own gate sentences, written locally. As shipped the blocker list is proposed, not approved, so the gate is `NotConfigured` and there is no verdict to explain. The review refuses a partial run, a quick scan and an incident-response output, and the script then sends nothing (exit 4). Optional `-Sector` and `-PriorityFramework` add the operator's context from closed lists; a priority framework narrows the tenant request's citations to that framework. `MaxRequestsPerRun` defaults to 3, one request per report. The answer must match a JSON schema, and `Test-TPAIResponse` rejects, with a reason, any item that cites an ID outside the catalog or outside the data sent, cites no evidence or unknown evidence, has a category that was not requested, or makes a compliance, clean-result or deployment-readiness claim ("ready for Copilot", "ready-to-deploy", "deployment-ready", "safe to roll out", "approved for deployment", "no blockers were found" without "in the controls checked", "reached the <name> maturity stage"; a negated form is kept). The new code is `AI/` (six files, not loaded by the module, added to the release archive's `SHIP_DIRS` in `.github/workflows/release.yml` because the entry script loads from it) and the entry script. `AI/` never imports the module; the entry script imports it only for the readiness categories, to compute the review offline, and calls no connect function. Nothing in the deterministic engine references the AI layer. New suite `TP.AIAnalysis.Tests.ps1` (mocked transport) covers configuration, key handling, leakage of seeded identifiers and injection strings, retries and spend caps, validation, Markdown escaping, the entry script's exit codes and the results file's hash, the readiness gate as the tool computes it (not configured as shipped, blockers found with a configured list, not determined when a recorded pass conflicts with a failed read), that no client, preparer or account name reaches the readiness request, the closed context lists, the readiness claim pattern and the refusal of a partial or incident-response file, plus static checks that the AI files reach no tenant, that the entry script imports the module once and calls only the four offline review functions from it, and that the engine never references the API. Writing it found and fixed, before release, a coverage family shaped like a domain passing the allowlist, a string `"true"` enabling AI, and a crash on the failure path that left no report. Documented in `docs/TP-AI-COMMENTARY.md`, `SECURITY.md` (the outbound destination), the README and `CLAUDE.md`. **Not run:** a live request to the Claude API (no key was available where this was built), and the run diagnostics log (Blackvectra/TenantPosture#354) that per-collector timing needs.
- **[Fix] A Tenant Allow/Block List cmdlet missing from the Exchange session left DEF-5.1 not assessed with no reason, and coverage said Collected.** `Invoke-TPCollectEXOInventory` skipped the whole Tenant Allow/Block List section when `Get-TenantAllowBlockListItems` did not resolve, so the section stayed `NotRun`, no exception was registered, and `Get-TPSectionCoverageStatus` (which does not count `NotRun`) let `EXO-Inventory` report `Collected`. A missing cmdlet is now a failed read, as in the collector's other Exchange sections: it throws "Get-TenantAllowBlockListItems is not available in the Exchange Online session.", the section is `Failed`, the exception is registered under `EXO-TenantAllowBlockList`, and coverage is `Partial`. A missing `Get-TenantAllowBlockListSpoofItems` already failed the section but registered nothing; it now registers "[Spoof] Get-TenantAllowBlockListSpoofItems is not available in the Exchange Online session.". DEF-5.1's not-collected finding goes through `Get-TPSectionNotCollectedDetail`, so it states the registered reason, and it now carries its framework citations (an uncited NotApplicable drops out of the NIST rollup). The verdict is unchanged: DEF-5.1 stays NotApplicable when the list was not read. Found by the 2026-12-09 AI run on the synthetic golden results, whose fixture had no Tenant Allow/Block List cmdlet. Pinned by three cases in `TP.ExchangeTruth.Tests.ps1`, which stub every other section so the coverage status turns on this one; the two missing-cmdlet cases failed before this change.
- **[Test] The golden report's Exchange stub accepts `-CommandName` again, so its run connects Exchange Online.** Since `Connect-TPServices` began passing `-CommandName` (the read-only session command lists), the stub `Connect-ExchangeOnline` in `Testing/TP.GoldenReport.Tests.ps1` rejected it with a parameter-binding error. In the golden run no Exchange or Defender collector ran, and the test still passed because it accepts exit code 3. The stub now declares every parameter `Connect-TPServices` passes, under the real module's names. A new case fails if the run records a `Connect-EXO` exception or has no `EXO-MailboxConfig` raw data. The stub still exports no read cmdlet, so every Exchange and Defender read fails and no Exchange or Defender control gets a verdict, as before the change. Found from the `Connect-EXO` exception in a live AI commentary run on the golden results.
- **[Fix] Exchange and Defender coverage said Collected when every read had failed.** `EXO-MailboxConfig`, `EXO-Inventory` and `Defender` registered a literal `Collected` on their success path, which runs even when every read failed: each read has its own `try/catch`, and `Success` is set regardless. The 2026-12-09 run on the synthetic golden file, with no Exchange session, reported all three as Collected beside 35 exceptions and every section Failed, so the Assessment Scope section listed no coverage issue for them and Defender's failures did not make the maturity label provisional. Coverage now comes from one rule, `Get-TPSectionCoverageStatus` (`Lib/Add-TPFinding.ps1`, not exported): `Collected` when every section that ran was Collected, `Partial` when some were read, `Failed` when none was, `NotCollected` when none ran; `NotRun` is not counted, as `Get-TPMaturityTier` reads it, and the note names the sections not completed. Defender publishes no `SectionStatus`, so it builds the map from each read's `Available` flag and records the three reads nested inside another (malware filter rules, Teams protection rules, the priority-account protection switch) where they fail. `Success`, the raw data and every verdict are unchanged. **What changes in a report:** a run with some of these reads failing now lists the family as Partial or Failed among the Assessment Scope coverage issues and in the maturity label's incomplete collections; where Defender reads fail because the tenant has no Defender for Office 365 (the collector's header says those cmdlets throw when it is not licensed; not yet confirmed on a live tenant), Defender now shows as Partial and the maturity label as provisional, where it showed Collected. New suite `TP.CoverageFromSections.Tests.ps1` drives the three real collectors with every read failing and with one read stubbed, pins the rule and holds Defender's read list to the keys it writes; all 16 tests failed before this change. Also fixed, because it hid this suite's failure case: `TP.CollectorShapeRegressions.Tests.ps1` defines global stand-ins for eight Exchange cmdlets and removed them with `Remove-Item -Path "function:global:<name>"`, which the Function provider ignores, so the stand-ins (which return nothing, successfully) stayed for every later suite in the gate run; it now removes them with a plain provider path and fails its `AfterAll` if one is left. Not changed here: `TP.ConnectTenantGuard.Tests.ps1` defines global `Get-MgContext`, `Connect-MgGraph`, `Get-ConnectionInformation` and `Connect-ExchangeOnline` stand-ins and removes none of them. Not changed here: the AAD collectors that register a literal `Collected` beside independent reads (`AAD-AuthPolicies`, `AAD-IdentityGovernance`, `AAD-PIM`, `AAD-Roles`, `AAD-CAPolicies`, `AAD-Users`, and `AAD-Inventory`, which registers it even when its outer read throws).
- **[Fix] Scoring a linked control group threw when its findings were `[ordered]` dictionaries.** `Get-TPScoringFindings` (`Lib/Get-TPCoverageScore.ps1`) copied a group's representative finding with `.Clone()` whenever it was an `IDictionary`, but `OrderedDictionary` has no `Clone()`, so two members of a `Config/control-links.json` group given as ordered dictionaries failed with "does not contain a method named 'Clone'". A `Hashtable` still uses `Clone()` (which keeps its key comparer); any other dictionary is now copied entry by entry into the same kind (`[ordered]@{}` for ordered input, keeping key order; `@{}` otherwise), shallow as before. Live findings (`PSCustomObject` from `Add-TPFinding`) and replayed results (`ConvertFrom-Json`) never took that branch, so no assessment or score changes; callers that build findings as ordered dictionaries (test fixtures, helpers) no longer fail. `TP.ControlLinks.Tests.ps1` scores a linked pair given as ordered dictionaries, hashtables and `PSCustomObject`s and checks the same counts, state, citations and `LinkedControls` each time, and that an ordered copy keeps its type and key order.
- **[Fix] The shared field readers read nothing from a generic `Dictionary`.** `Get-TPObjectField`, `Get-TPRuleList` and `Test-TPFieldPresent` (`Lib/Get-TPObjectField.ps1`) called `$Item.Contains($Key)`, but `Dictionary[string, object]` implements `IDictionary.Contains` explicitly, so PowerShell threw "Cannot find an overload for Contains". `Get-TPObjectField` caught it and returned the default, so every field of such an object read as absent; the other two threw. They now call `Contains` and the indexer through the `IDictionary` interface. Findings, raw data and saved results are hashtables, ordered dictionaries or `PSCustomObject`s, which were never affected. `Lib/Get-TPCAChecklist.ps1` and `Lib/Invoke-TPCAWhatIf.ps1` keep private copies of the same pattern and are unchanged here. Pinned in `TP.ObjectField.Tests.ps1`.

- **[Feature] `-ReportView` chooses a run's optional deliverables in one list.** `Invoke-TPAssessment.ps1 -ReportView NISTMatrix,SSP` does exactly what `-NISTMatrix -SSP` does: each value is the name of the switch that writes it, and `All` is `-AllFiles` (so, like `-AllFiles`, it leaves out the three questionnaires and the monthly report). It is an addition: every report switch still works, and a value given with its own switch is the same as either alone. The values are one table, `Get-TPReportViewName` in `Lib/Resolve-TPReportView.ps1` (exported with `Resolve-TPReportView`, which turns values into switch names); the parameter's `ValidateSet` binds before the module loads, so it is a copy `TP.ReportView.Tests.ps1` pins equal. `-Pdf`, `-JsonOnly` and `-SkipReportSite` are not values, because they are not deliverables. The entry point turns the switches on before the refused-combination table is checked (`Get-TPRunConflict` now reads the bound parameters plus those switches), so a value is refused wherever its switch is: `-ReportView OnboardingReport` or `ProspectSnapshot` with `-ControlId` exits 4 like the switches. **Newly refused:** `-ReportView` with `-JsonOnly`, which writes no report. The report switches given with `-JsonOnly` are still not refused, so existing command lines keep working. The deprecated `-Web`, `-RegisterApp` and `-DistributionListsOnly` forwarders name `-ReportView` among the parameters their script ignores. New suite `TP.ReportView.Tests.ps1`: the set and the table are equal, every value is a `[switch]` of the entry point, every deliverable switch passed to the publish phase is a value, the refusals exit 4 before any sign-in, and a `-FromResults` republish writes what the named switches write and nothing else, with the same files as the switches themselves. `TP.RunConflict.Tests.ps1` checks the new argument. Documented in the README parameter table, `docs/WHAT-CAN-I-RUN.md` and `docs/agent/scoring-and-scope.md`.
- **[Docs] `docs/AUTH-APP-ONLY.md` said onboarding requests Microsoft Graph permissions only.** `Onboard/Register-TPTenantApp.ps1` also resolves and requests `Exchange.ManageAsApp` from the tenant's Office 365 Exchange Online service principal, and grants it with the rest of the consent; only the Global Reader role is left to assign by hand. The page now says so, and what to add when that service principal cannot be read. The README already said it.
- **[Refactor] `-Web`, `-RegisterApp` and `-DistributionListsOnly` are now their own scripts; the switches are deprecated and forward to them for one release.** `Start-TPViewer.ps1` (the local report viewer; `-WebPort` becomes `-Port`), `Register-TPTenant.ps1` (one-time onboarding of the read-only app, with `-GrantConsent`, `-WhatIf` and `-Confirm`) and `Invoke-TPDistributionListAssessment.ps1` (the Exchange-only distribution-list scan) do what the three modes did, with the same validation copies on their parameters. On `Invoke-TPAssessment.ps1` each switch now prints a deprecation warning, checks the refused combinations as before (`Lib/Get-TPRunConflict.ps1`), and runs the new script with the parameters it takes, naming any it ignores; the exit code is the new script's. One definition serves every entry script: `Lib/Initialize-TPEntryScript.ps1` (dot-sourced before the import, not exported) holds the output-folder default and `..` refusal, the profile check and import that puts `TP_PROFILE` back, and the parameter forwarding; `Resolve-TPClientTarget` (`Lib/`, exported) holds the tenant an assessment or a distribution-list scan must land in and an onboarded client's app-only credentials, which the two used to read with copies of the same code. The onboarding hint now names `.\Register-TPTenant.ps1 -TenantDomain`. A forwarded run imports the module twice and prints both banners. The README parameter table marks the three switches deprecated; the README, `docs/AUTH-APP-ONLY.md`, `docs/WHAT-CAN-I-RUN.md`, the distribution-list runbook and RBAC page, `docs/KNOWN-ISSUES.md`, `SECURITY.md`, CLAUDE.md and the agent topic docs name the new scripts. New suite `TP.ModeScripts.Tests.ps1`; the text pins in `TP.WebServer`, `TP.DistributionLists`, `TP.ClientRegistry`, `TP.BatchClientsFile` and `TP.ProfileConsistency` now read the new scripts, and the `-TenantDomain` and `-Profile` attribute checks cover every entry script that has them.
- **[Refactor] `Invoke-TPAssessment.ps1` runs an assessment as four phase functions, with no change to what it does.** Connect (the baseline plan and the sign-in), collect, evaluate (evaluators, post-evaluation passes, report metadata) and publish (the results JSON and every report) are now script-local functions, `Invoke-TPConnectPhase`, `Invoke-TPCollectPhase`, `Invoke-TPEvaluatePhase` and `Invoke-TPPublishPhase`, each taking every input as a parameter and returning its results; the bodies moved unchanged apart from three script-scope variables that became the phase's own (the collector tally, the selected collectors and the report-folder flag). No parameter, output, message or exit code changes, and nothing is exported. New suite `TP.AssessmentPhases.Tests.ps1` reads the script and fails on a variable a phase reads from the script around it, on a parameter a call leaves out, on a `-Skip` flag of `Get-TPWorkloadSkipMap` the connect phase does not take (its baseline plan reads them by name), and on a change to the order or to which phases run under `-FromResults`. The behavior is pinned by the suites that run the real entry point (SmokeRun, ControlSelection, GoldenReport, ManagedIdentity, OutputFolderProbe and the others that read it), all of which pass unchanged.
- **[Fix] Conflicting run modes were silently dropped; every refused combination now lives in one table.** `Invoke-TPAssessment.ps1` has four modes that take over the run (`-Web`, `-RegisterApp`, `-DistributionListsOnly`, `-FromResults`), and `-WhatIfConnections`, which connects, prints the connection table and stops. Whichever mode the script dispatched first ran, and the others were dropped without a word. The worst case was `-WhatIfConnections`, for which the output-folder protection check (`Test-TPSensitiveOutputFolder`) is skipped because it writes nothing: with `-FromResults` the run republished every report, and with `-DistributionListsOnly` it signed in, read every distribution list and wrote the worksheet, both under `-OutputPath` with the check skipped, so a folder that cannot hold an owner-only file (an exFAT drive, some shares) could receive tenant data. With `-RegisterApp` the app registration was created in the tenant. Found by the attack surface analysis (F301). Every refusal the entry point makes before anything signs in or is written, including the existing `-ManagedIdentity` and `-ControlId` conflicts, is now one row of `Lib/Get-TPRunConflict.ps1`; the entry point calls `Get-TPRunConflict -Bound $PSBoundParameters` once after the module loads, names every conflict and exits 4. The managed identity's routing-domain requirement stays beside it. **Newly refused (compatibility break):** `-WhatIfConnections` with any of the four modes, and any two of the four modes together (six pairs; before, `-Web` won over the other three, `-RegisterApp` over `-DistributionListsOnly` and `-FromResults`, and `-DistributionListsOnly` over `-FromResults`). The existing refusals keep their wording. New suite `TP.RunConflict.Tests.ps1`: every pair of mode switches is either refused or listed as compatible with a reason (a new mode switch fails until it is classified), every rule fires on its pair and only there, a real `$PSBoundParameters` is read, the check runs before any mode is dispatched, anything signs in or a selection is resolved, and no second conflict list is left in the entry point. `TP.OutputFolderProbe.Tests.ps1` drives the real entry point with stub modules: each `-WhatIfConnections` pair exits 4 with no sign-in and nothing under `-OutputPath`, and the switch alone still signs in. `TP.ManagedIdentity.Tests.ps1` now checks the table's behavior instead of the old block's text. Documented in `README.md`, `docs/configuration/configuration.md` and `docs/agent/scoring-and-scope.md`.
- **[Fix] TMS-1.1, TMS-2.7 and TMS-4.3 judged federation from the tenant configuration alone.** Who can federate is decided per user: each external access policy can turn federation off (`EnableFederationAccess`), and its `CommunicationWithExternalOrgs` either follows the tenant (`OrganizationDefault`, the default) or sets its own domain rule (Microsoft Learn, Set-CsExternalAccessPolicy). The Teams collector now reads `CommunicationWithExternalOrgs`, `AllowedExternalDomains` and `BlockedExternalDomains` on every external access policy, and the three controls judge every policy in force through `Resolve-TPTeamsFederationVerdict` (built on `Resolve-TPTeamsPolicyVerdict`). A policy following the tenant takes the tenant verdict. A policy that turns federation off still carries a failing tenant verdict, because CIS 8.2.1 audits the tenant setting. Learn documents the per-policy rule but not whether it or the tenant configuration wins, so a policy whose own rule would be judged differently (for example `AllowAllExternalDomains` under a tenant allow-list) is `NotApplicable` naming the policy, never credited. A value not returned is not assessed. **Verdict changes:** an allow-list tenant with an assigned policy whose own rule allows every domain moves from Satisfied to not assessed; a tenant whose external access policies were not read (including a replayed results file without `CommunicationWithExternalOrgs`) moves to not assessed. The CIS relation of the three controls is now Stricter (`Config/tp-baseline.json`, `docs/TP-CIS-M365-ALIGNMENT.md`). The rule is in `docs/agent/exchange-teams-sharepoint.md`; the returned shape is to be confirmed on a live tenant (`docs/TP-LIVE-VALIDATION.md`). Pinned in `TP.TeamsPoliciesInForce.Tests.ps1`; the `TP.TeamsTruth.Tests.ps1` fixtures carry the external access policy as the cmdlet returns it.
- **[Fix] PPL-3.1 credited sensitivity labels that no policy publishes, and fell back to a retired Graph API.** A label no label policy publishes cannot be applied by users, which is the rule PVW-1.4 and PVW-4.3 already use. PPL-3.1 now reads labels and label policies from the Purview collector. Defined but unpublished labels are a `Gap`, or `Partial` when an enforcing auto-labeling policy still labels content (they were `Partial` or Satisfied). Label policies that were not read are `NotApplicable`. The Copilot collector's fallback to `/beta/informationProtection/policy/labels` is removed: Microsoft deprecated it and it stopped returning data on 2023-01-01 (Learn, "informationProtectionLabel: listLabels (deprecated)"). A replayed results file that has only that fallback's `LabelsRead` is now not assessed. The catalog description says "published" (`Config/controls.json`, `baselines/powerplatform.md`, which had drifted), and the reviewed `LabelsRead` entry leaves `tools/bool-default-baseline.json`. Pinned in `TP.PurviewSections.Tests.ps1`.
- **[Fix] INT-2.1 passed on any EDR policy, including a macOS one or a policy named "EDR"; INT-4.4 judged the platforms that had a policy, not the ones with devices.** INT-2.1 is Windows onboarding (its remediation: "Create policy for Windows"), and Intune's Endpoint detection and response profile covers Windows, macOS and Linux under one name (Microsoft Learn, "Endpoint security policies in Microsoft Intune"). It now passes only on an assigned policy from the EDR template whose platforms include Windows; a macOS or Linux EDR policy is named in the finding and not counted, and a policy recognized by its name alone is `NotApplicable` (not assessed), never a pass. INT-4.4 now judges iOS/iPadOS and Android by enrolled devices: a tenant with iOS and Android devices and only an iOS passcode policy is `Partial` naming Android (it was Satisfied), and an Android policy without a passcode no longer counts against a tenant with no Android devices. With the device inventory unread, it never passes. **Score effect:** INT-2.1 can move from Satisfied to Gap or not assessed; INT-4.4 can move from Satisfied to Partial or from Partial to Satisfied. Pinned in `TP.IntuneTruth.Tests.ps1`; the rule is in `docs/agent/intune-endpoint.md`.
- **[Fix] EXO-4.4 judged the default anti-spam policy alone.** Microsoft applies the Strict preset first, then Standard, then custom and default policies (Learn, "Preset security policies in EOP and Microsoft Defender for Office 365"), so a custom policy with weak settings governs its recipients whatever the default says, and a preset that covers every domain leaves the default governing nobody. EXO-4.4 now judges every anti-spam policy in force through `Get-TPInForcePolicies`, the precedence rule DEF-2.5 and DEF-2.6 already use, and names the policy beside each setting. The catalog description and remediation say "every policy in force"; `baselines/exo.md` still described the deprecated `ZapEnabled` and now matches the catalog. **Verdict changes:** a tenant with a weak custom policy moves from Satisfied to Partial or Gap; one whose weak default is shadowed by a preset covering every domain moves to Satisfied. Pinned in `TP.ExchangeTruth.Tests.ps1`.
- **[Fix] PPL-1.2 and PPL-2.1 passed on a Power Platform DLP policy that covers one environment; PPL-1.1 passed tenant isolation neutralized by an allow-all rule.** A DLP policy can apply to all environments, to listed ones, or to all but listed ones (Microsoft Learn, "Data loss prevention policies"); the controls counted any policy, so a sandbox-only policy passed the tenant while the default environment, where every user can make apps and flows, had none. Both now credit only a policy whose `environmentType` is `AllEnvironments` (`Get-TPPowerPlatformDlpScope`, `Lib/Get-TPPowerPlatformPolicyScope.ps1`, not exported): policies scoped to some environments are Partial with their scope named, and a policy whose scope was not returned leaves both controls not assessed, also beside scoped policies, because it may be the one that applies to all environments. Tenant isolation with a rule for tenant `*`, which Learn ("Cross-tenant inbound and outbound restrictions") documents as allowing all tenants in that direction, was Satisfied; `*` in both directions is now a Gap, in one direction Partial, and with its direction not returned not assessed (`Get-TPTenantIsolationAllowAll`; the rule's `direction` shape is the admin API's and still needs confirming on a live tenant). The catalog and `baselines/powerplatform.md` text now say "applies to all environments" and "no allow-all (*) rule", and the PPL-1.2 remediation, which said to create an environment policy, says a tenant policy for all environments. **Verdict changes:** a tenant whose only DLP policies are scoped moves from Satisfied to Partial. Pinned in `TP.PowerPlatformApi.Tests.ps1` through the real collector.
- **[Fix] A privileged role Microsoft renamed stopped counting as privileged.** `Invoke-TPCollectAADRoles` decided `IsPriv` by matching the role's display name against a list that still said "Azure AD Joined Device Local Administrator"; Microsoft now calls it "Microsoft Entra Joined Device Local Administrator" (Learn, "Microsoft Entra built-in roles", template `9f06204d-73c1-4d4c-880a-6edb90606fd8`), so every assignment to it dropped out of `PrivRoles` and `AllPrivilegedAssignments` and out of the AAD-3.x standing-access counts. Privilege is now decided by the built-in role template id the collector already kept, and the name is only the label when role definitions were not read; a custom role that happens to be named like a built-in one is no longer counted. Pinned in `TP.IdentityTruth.Tests.ps1` through the real collector. Not changed here: several evaluators and helpers still single out Global Administrator by name (`Test-TPControl-AAD.ps1`, `Get-TPBreakGlassExclusions.ps1`, `Get-TPChangeImpact.ps1`, `Invoke-TPCollectAADIdentityGovernance.ps1`, `Publish-TPDeltaReport.ps1`).
- **[Fix] EXO-1.5, EXO-5.2 and DEF-1.5 judged who is protected from the preset's Exchange Online Protection rule.** Impersonation protection, mailbox intelligence and the phishing threshold are Defender for Office 365 protections, which a Standard or Strict preset applies through its Defender for Office 365 rule (`Get-ATPProtectionPolicyRule`); Microsoft Learn ("Preset security policies in EOP and Microsoft Defender for Office 365") says the two rules can cover different recipients. A preset whose EOP rule covered everyone and whose Defender for Office 365 rule was off or narrower passed all three, and the reverse dropped the preset. They now use the Defender for Office 365 rule (`-PresetKind 'ATP'`); the spoof, DMARC, first-contact, unauthenticated-sender and via-tag controls are EOP settings and keep the EOP rule. A phishing threshold that was not returned is now not assessed instead of read as 1. **License:** DEF-1.5 now requires Defender for Office 365 Plan 1 (it said EOP); Learn ("Anti-phishing policies in Microsoft 365") says the phishing email thresholds are "available only in anti-phishing policies in Defender for Office 365", so an EOP-only tenant no longer gets a Gap it cannot fix. `baselines/defender.md` DEF-1.5 also said threshold 2, while the catalog and the code require 3; it now matches the catalog. Pinned in `TP.DefenderPurviewTruth.Tests.ps1`.
- **[Fix] PVW-1.3 passed an enforced DLP policy with no enabled rule.** A DLP policy detects and blocks through its rules; the control read the policies alone, so a policy in Enable mode with no rule, or every rule disabled, was Satisfied. It now credits only a policy with at least one enforcing rule, through `Get-TPDlpRuleStates` (the rule DEF-4.2 already used); with none it is a Gap, and with the rules not collected, or a rule whose Disabled flag was not read, it is not assessed. **Verdict change:** a results file from before the DLP rules were collected moves from Satisfied to not assessed. Pinned in `TP.PurviewSections.Tests.ps1`; the `TP.CisV7Thresholds.Tests.ps1` fixture now carries one enabled rule per policy.
- **[Fix] SPO-2.2 passed an Anyone-link expiry of up to 730 days.** The control's description, CISA SCuBA MS.SHAREPOINT.3.1v1 ("Expiration days for Anyone links SHALL be set to 30 days or less") and its Equivalent mapping in `Config/scuba-alignment.json` all require 30 days or less, but any finite value passed. 1 to 30 days is Satisfied, a longer finite expiry is Partial, and no expiry is still the Gap. Pinned in `TP.SharePointSettings.Tests.ps1`.
- **[Fix] DEF-6.4 (zero-hour auto purge for Teams) was never collected.** The Exchange Online session list in `Lib/Get-TPExoSessionCommand.ps1` left out `Get-TeamsProtectionPolicy` and `Get-TeamsProtectionPolicyRule`, so the cmdlets were not loaded and DEF-6.4 was not assessed on every live run since the session hardening below. `TP.ExoSessionCommands.Tests.ps1` missed it because its pattern for Microsoft Teams module commands (`-Team`) also matched these two Exchange cmdlets; the pattern now excludes them, and the suite fails without the list entries.
- **[Fix] AAD-11.5 (continuous access evaluation strict mode) was a Gap on every tenant without Security Defaults.** The collector read the session control from the Graph v1.0 Conditional Access list, where `conditionalAccessSessionControls` has no `continuousAccessEvaluation` (Learn: the `continuousAccessEvaluationSessionControl` resource is beta only), so the mode was always empty. `Invoke-TPCollectAADCAPolicies` now takes the mode from the beta list it already reads, with its own section status (`ContinuousAccessEvaluation`). A failed beta read, or a results file whose status table predates it, is not assessed, never a Gap; results with no status table keep their earlier verdict. Tests in `TP.Review106CA.Tests.ps1` drive the real collector.
- **[Fix] Intune compliance policies assigned to nobody counted as assigned.** `Invoke-TPCollectIntuneDeviceCompliance` read `assignments` through `Get-TPObjectField`, which returns an empty array as `$null`, so an unassigned policy was recorded as "not read" and the evaluators, which keep every policy whose `IsAssigned` is not `$false`, credited it. INT-1.1, 1.3, 2.4, 4.3 and 4.4 could pass on a policy that governs no device. It now uses `Get-TPExpandedAssignmentState`, as the configuration and endpoint-security reads already did; pinned in `TP.IntuneTruth.Tests.ps1`.
- **[Fix] PPL-3.5 judged Copilot retention from the older "Teams chats and Copilot interactions" location, which stops covering Copilot on 2027-01-15.** Microsoft Learn ("Create and configure retention policies") says that from that date those policies are Teams-only and no longer retain or delete Copilot interactions, previously retained ones included. The Purview collector now reads `Get-AppRetentionCompliancePolicy` (section `AppRetentionPolicies`, added to the Security & Compliance session list), and `Get-TPCopilotRetentionCoverage` returns `copilot-location` for an enabled policy whose `Applications` include `User:M365Copilot`, `policy-defined` for the older location before 2027-01-15 (Satisfied, with the date named), and `legacy-ended` after it (Partial, saying why). With no covering policy and the app retention section unread, PPL-3.5 is not assessed instead of Partial. An app retention policy returned without `Applications`, or naming `User:M365Copilot` with its enabled state unread, makes coverage `unread` (not assessed) unless another policy positively covers Copilot; the collector keeps a returned empty `Applications` as an empty list, where it had collapsed it to `$null`, the not-read value. **Verdict changes:** a tenant with only a Copilot-location policy moves from Partial to Satisfied; from 2027-01-15 a tenant with only the older policy moves from Satisfied to Partial. The `Applications` property of the cmdlet's output still needs confirming on a live tenant (`docs/TP-LIVE-VALIDATION.md`).
- **[Feature] Two Teams controls: TMS-3.5 (content sharing in external meetings) and TMS-1.7 (anonymous users cannot interact with meeting apps).** The Teams collector now reads `ContentSharingInExternalMeetings` on each meeting policy and `DisableAppInteractionForAnonymousUsers` on the tenant meeting configuration (`Get-CsTeamsMeetingConfiguration`), beside `DisableAnonymousJoin`.
  - **TMS-3.5** (Low) goes through the in-force helper like the other meeting-policy controls. `Disabled` or `EnabledForTrustedOrgs` on every policy in force passes, and `EnabledForAnyone`, Microsoft's default, is the Gap naming the policy and whom it governs. The setting needs Teams Premium, so the control is gated on "Teams Premium (add-on)". Microsoft Learn says it does not stop people who join anonymously.
  - **TMS-1.7** (Low) is tenant-wide with no assignments, so the in-force helper does not apply. `$true` passes. `$false` is the Gap, unless anonymous join is off, in which case it is not assessed. A configuration that was not collected, or a setting it did not return, is not assessed.
  - Neither control has a CIS M365 v7.0.0 or SCuBA item, so both are listed in `Config/cis-m365-uncited-controls.json` and `Config/benchmark-mappings.json` with the reason. Their NIST (AC-4 and AC-3), CMMC, MITRE, HIPAA, SOC 2, PCI DSS and ISO 27001 citations follow the neighboring Teams controls and are for review.
  - The catalog grows from 254 to 256 controls and the exports from 546 to 548. README, `docs/WHAT-CAN-I-RUN.md`, `docs/TP-BENCHMARK-MAP.md`, `docs/TP-SECURITY-BASELINE-CANDIDATES.md`, `docs/agent/frameworks.md`, `baselines/teams.md`, and the pinned totals in `TP.SSP.Tests.ps1` and `TP.CoverageHonesty.Tests.ps1` carry the new counts.
  - `TP.TeamsPoliciesInForce.Tests.ps1` adds seven cases (three for TMS-3.5, four for TMS-1.7) that failed before this change. Both settings' live shape still needs confirming on a tenant.
These six entries come from a local attack surface analysis (findings F101, F203, F302 to F306). Its independent check did not run, so the findings were not confirmed by a second reader; each fix below is pinned by its own tests.

- **[Security] The `-Web` viewer answers only the browser it opened (F101).** Binding to loopback and checking `Host` kept web pages out, but any other program or local user could read every report on the port. Each start now makes a random 32-byte launch key; the address it opens and prints carries it once (`/?key=...`, accepted only on `/`), the answer sets an `HttpOnly`, `SameSite=Strict` cookie `tp_gui_<port>`, and every other request needs that cookie or gets 403 (`Test-TPWebGuiKey`, `Lib/Test-TPWebRequestAllowed.ps1`). **Compatibility:** a bookmark or a tab from an earlier start gets 403; reopen the printed address. **Known limit:** the key is on the browser's command line, which other local users can read on Linux and macOS (SECURITY.md). `dast.yml` reads the key from the server log, masks it and sends the cookie through the ZAP replacer, and checks that a request without it is refused. The real-server tests of the key need Pode, which is not installed here, so they did not run locally; the key's unit tests did.
- **[Security] The MCP server enforces the initialize handshake (F203).** `tools/list` and `tools/call` answered before `initialize`, a bare `notifications/initialized` marked the session initialized, and a second `initialize` renegotiated the protocol revision mid-session. Now the tools return `-32002` until `initialize` has been answered, the notification opens nothing on its own, and a second `initialize` gets `-32600` and keeps the agreed revision. `ping` still answers at any time. **Compatibility:** a client that calls tools without `initialize` now gets an error; every MCP client sends `initialize` first.
- **[Fix] `-FromResults` with `-TenantDomain` could brand another tenant's results as that client's (F302).** The client record (name, logo, declarations) was applied to whatever results file was given. With `-TenantDomain`, the file must now record the client's `TenantId` (compared without case); a file for another tenant, or one that records none, is refused with exit 4 and nothing written. The client's tenant ID is resolved for this check whatever credentials are passed, so a republish that keeps `-AppId`, `-TenantId` and `-CertificateThumbprint` is held to the same rule rather than refused. **Compatibility:** republishing a results file from before `Metadata.TenantId` was recorded under `-TenantDomain` is refused; republish it without `-TenantDomain`.
- **[Fix] Purview and Teams were not held to the requested tenant when Graph did not connect (F303).** `Connect-TPServices` compared the Purview and Teams tenants with Graph's tenant ID, so when Graph was refused both checks were skipped. They now compare with `-ExpectedTenantId` first and Graph's tenant only when none was given, and Teams is asked for that tenant. The batch runner reports a run that recorded no tenant ID as `TenantVerifyFailed` instead of passing it.
- **[Fix] `Apply-TPBaseline.ps1 -Findings` had no tenant pin, and `-RequireSignedCode` did not cover the `Lib/` helpers (F304, F305).** The tenant-ID pin applied only to a results file, so findings passed as objects could be applied to whichever tenant was signed in. New parameter `-ExpectedTenantId` (a GUID): a real run with `-Findings` needs it and is pinned to it, Graph and Exchange alike (`Assert-TPApplyTenantPin`, shared with the results-file path); `-WhatIf` only warns. `-RequireSignedCode` now also checks the three `Lib/` helpers the dispatcher dot-sources, before each is loaded (`Assert-TPApplyHelperSigned`). **Compatibility:** a script that calls `-Findings` without `-WhatIf` must now pass `-ExpectedTenantId`.
- **[Fix] An optional `clients.json` field stopped the batch under StrictMode, and the schema refused three fields the runner reads (F306).** `Invoke-TPBatchAssessment.ps1` read `$client.UserPrincipalName` directly, which throws under `Set-StrictMode -Version Latest` for a record without it; it now reads it through `PSObject.Properties`. `Config/schema/clients.schema.json` now lists the optional `UserPrincipalName`, `Profile` and `MonitoringAddresses`, which the batch runner and `Invoke-TPAssessment.ps1` already read but the schema's `additionalProperties: false` refused. New suite `TP.TenantBinding.Tests.ps1` (F302, F303, F306).
- **[Docs] Proposed: run diagnostics and optional AI commentary (ADR 0002).** `docs/adr/0002-ai-commentary.md` records the proposed decision: a model may comment on saved results from a separate process, off by default, with the operator's own key, sending only allowlisted fields by tier after the operator authorizes the exact payload, and never producing a verdict, moving a score, holding tenant credentials or remediating. Deterministic run diagnostics (a crash-surviving event log with per-collector timing and Graph request counts, and a cross-run comparison) come first. `docs/TP-AI-COMMENTARY-PLAN.md` has the phases and issues (Blackvectra/TenantPosture#353 to #364), the `Sites.Read.All` evidence from Microsoft Learn and what still needs a lab test, and the longer-term directions. `GLOSSARY.md` gains run diagnostics, AI commentary and transmission allowlist; `docs/ROADMAP.md` links the plan. Nothing is implemented.
- **[Hardening] Exchange Online and Purview sessions load only the read cmdlets the assessment uses; the module needs PowerShell 7.4.** Every `Connect-ExchangeOnline` and `Connect-IPPSSession` call (`Connect-TPServices`, `Connect-TPExchangeOnly` for `-DistributionListsOnly`, and the batch runner's own connection) now passes `-CommandName` from `Get-TPExoSessionCommand` (`Lib/Get-TPExoSessionCommand.ps1`, not exported): 43 Exchange Online and 12 Security & Compliance `Get-*` cmdlets, one list per session. Microsoft recommends `-CommandName` for scripts with a known set of cmdlets and names it as the fix for the memory leak that repeated connect and disconnect cause in one process, which the batch runner does once per client ("About the Exchange Online PowerShell module"). A write cmdlet no longer exists in a session TenantPosture opens, and the Security & Compliance session no longer carries same-named copies of the Exchange cmdlets that `Get-TPExoCommand` works around. When a run reuses a session it did not open, `Get-TPExoSessionMissingCommand` names any listed cmdlet the session lacks, as a warning and an exception, instead of each section failing with "not recognized". **Apply:** `Apply-TPBaseline.ps1` can no longer change Exchange settings through a `Connect-TPServices` session. Before changing anything it now reads each selected apply function's calls and stops with the missing names (Nothing was changed) when one does not resolve; under `-WhatIf` it warns. Open a full session with `Connect-ExchangeOnline` first (`docs/WHAT-CAN-I-RUN.md`). Before this, a connected read session passed its check and the run would have failed part-way. **Floor:** `TenantPosture.psd1` `PowerShellVersion` and `TenantPosture.psm1` `#Requires` move from 7.0 to 7.4, the Exchange module's own floor (`Get-TPExoModuleFloor`); PowerShell 7.0 to 7.3 now refuse the import instead of failing at the Exchange sign-in. Script files keep `#Requires -Version 7.0` as the parse floor. New suite `TP.ExoSessionCommands.Tests.ps1` derives the cmdlets the code calls (command calls, `Get-TPExoCommand -Name` literals, the Purview collector's `$scc` names and cmdlet names passed as strings) and fails on a cmdlet missing from the lists, filed under the wrong session, listed but no longer called, or named by a computed `Get-TPExoCommand` name. It also checks that every connect call loads its session's list, drives `Get-TPExoSessionMissingCommand`, and runs `Apply-TPBaseline -WhatIf` to pin the command gate. Writing it found `Get-RetentionCompliancePolicy` (behind a `Get-Command` guard, so it would have been skipped with no error) and `Get-SupervisoryReviewPolicyV2` missing from the first draft of the list. **Not verified live:** what `-CommandName` does with a listed cmdlet the account's roles do not grant, and the full set of names the two sessions share; both are in `docs/TP-LIVE-VALIDATION.md`.
- **[Fix] TMS-2.6 judged a default setting instead of who a channel meeting reaches; it is now advisory.** It reported a Gap whenever `AllowChannelMeetingScheduling` was on, which is Microsoft's default, and a pass when it was off. That setting only decides whether a user can schedule a channel meeting (Microsoft Learn, "Manage who can start instant meetings and schedule meetings"). The risk the control names, guests seeing a sensitive meeting, depends on which teams have guest members, and nothing reads that. TMS-2.6 now reports `NotApplicable` with "Manual review required" and names the setting in every meeting policy in force. It is never a Gap or a pass. The description and remediation (review which teams have guests with `Get-TeamUser`, then set `-AllowChannelMeetingScheduling $false` on the meeting policy of whoever schedules there) are updated in `Config/controls.json` and `baselines/teams.md`. `Config/coverage-exceptions.psd1` lists it as `ImplementationPending` until team guest membership is collected. **Score effect:** a tenant with the default setting loses a Low Gap from the denominator, and one with the setting off loses a Low pass. The test that pinned the Gap is replaced in `TP.TeamsTruth.Tests.ps1`.
- **[Fix] TMS-2.5 cited the wrong NIST control and told operators to set a calling-policy switch.** Its remediation said `Set-CsTeamsMeetingPolicy -AllowCloudRecordingForCalls $false`, but `AllowCloudRecordingForCalls` is the calling policy's switch for 1:1 calls (`Set-CsTeamsCallingPolicy`) and does nothing about external participants in meetings. The remediation now says that nothing is required: Teams does not let guests or external participants start a meeting recording, third-party compliance recording aside (Microsoft Learn, "Manage Teams recording policies"). It names the meeting policy's `AllowCloudRecording` for limiting recording inside the organization. The NIST citation moves from AU-9 (protection of audit information) to AC-3 (access enforcement), because the control is about who may start a recording. Updated in `Config/controls.json` and `baselines/teams.md`, and pinned by `TP.TeamsTruth.Tests.ps1`. The verdict is unchanged: TMS-2.5 stays NotApplicable (enforced by the platform). The CMMC citation `AU.L2-3.3.8` is still the AU-family practice and is left for the owner to review.
- **[Fix] The NIST improvement plan named CIS, HIPAA and MITRE, though it is built to name NIST only.** The plan prints each step's remediation and current value word for word, and both are written for the multi-framework report. Five catalog remediations name another framework (AAD-1.3, INT-1.5, INT-2.2 and DEF-6.3 cite CIS; PVW-4.4 says HIPAA), and the Conditional Access evaluators write current values such as "one policy meeting CIS 5.2.2.7: no". A tenant with any of those controls open got a plan naming CIS. `TP.ImprovementPlan.Tests.ps1` did not catch it because its synthetic findings happened not to make any of them an open, licensed step; adding two controls shifted that mix and exposed it. The plan now passes both fields through `ConvertTo-TPSingleFrameworkText` (`Lib/`, not exported). It rewrites a citation to "the benchmark" with ordered rules that keep the sentence readable ("the 186 CIS 2.1.11 file types" becomes "the 186 file types"; "the CIS Microsoft Intune for Microsoft Defender Antivirus Benchmark v1.0.0" becomes "the benchmark for Microsoft Intune for Microsoft Defender Antivirus v1.0.0") and drops a citation in parentheses. A wording with no rule is left as written, never guessed at. The catalog text and every other deliverable are unchanged. A new block in `TP.ImprovementPlan.Tests.ps1` marks every control a Gap on an E5 profile, gives the steps current values in the evaluators' shapes and greps the rendered Markdown and HTML; it also runs every catalog remediation through the helper and pins the five rewrites. The render test failed before this change. Not changed here: the NIST matrix (`Publish-TPNISTMatrix`) has the same rule. Rendered with every control a Gap, its HTML named no other framework and its Markdown named them only in its own scope sentence ("the full report ... additionally cites CIS M365, CISA SCuBA, ..."); its XLSX, which has a Remediation column, was not checked.
- **[Fix] Teams controls judged the Global policy alone, so a user on a custom policy that does the opposite was reported protected.** A Teams user is governed by a direct assignment first, then the highest-ranked group assignment, and only otherwise by Global (Microsoft Learn, "Assign policies to users and groups"). The Teams collector now reads every instance of the external access, meeting, live events, events and messaging policies (`Data.PolicyInstances.<Type>`; `Data.<Type>` stays Global, so older consumers are unchanged), the direct assignments from `Get-CsOnlineUser -Properties` (MicrosoftTeams 6.9.0 or later) and the group assignments from `Get-CsGroupPolicyAssignment`, keeping only counts per policy name (no user), each read with its own section status; a property no user returned, no users returned, a policy without `Identity` or a read without Global is a failed read, never "no assignment" or "no policy". `Lib/Get-TPTeamsPoliciesInForce.ps1` holds the one rule (`Get-TPTeamsPoliciesInForce`, `Resolve-TPTeamsPolicyVerdict`, `Add-TPTeamsPolicyFinding`; not exported): Global is always in force, an instance assigned to a user or group is in force, an unassigned one (the built-in presets) governs nobody; any policy in force that falls short is the Gap or Partial and is named with whom it governs; an instance one assignment read shows assigned is in force even when the other read failed (only "assigned to nobody" needs both reads), and with the assignments otherwise unread the control passes only when every instance passes and is otherwise not assessed; with the instances unread (a results file from before this change) Global passing is not assessed and Global failing is still the Gap. **Verdict changes:** TMS-1.3, 1.4, 2.6, 2.8, 3.1, 3.2, 3.3, 4.1, 4.2, 4.4, 5.1, 5.3, 5.4 and 5.6 can now be a Gap or Partial on a tenant whose Global policy passes, and a replayed older results file moves their passes to not assessed. TMS-4.4 keeps the unread-event rule from the tri-state fix below, now per events policy in force. TMS-5.5 still judges Global only: CIS v7.0.0 8.5.9 is "Ensure meeting recording is off by default" (`Config/framework-baselines/cis-m365-v7.0.0.txt`), and the default is the Global policy; the benchmark's audit and remediation text is not in the repository, so its wording on a separate policy for users who must record is to be confirmed against the licensed PDF. The CIS relation of TMS-1.3, 1.4, 2.8, 3.2, 3.3, 4.2, 5.1, 5.3, 5.4 and 5.6 is now Stricter (`Config/tp-baseline.json`, `docs/TP-CIS-M365-ALIGNMENT.md`): CIS audits the Global policy. New suite `TP.TeamsPoliciesInForce.Tests.ps1` drives the real collector; `TP.TeamsTruth.Tests.ps1`, `TP.UnreadBool.PurviewCollab.Tests.ps1` and `TP.BenchmarkMapping.Tests.ps1` fixtures carry the real shape (policies with `Identity`, instances beside Global). Each policy judge reads its switches through `ConvertTo-TPTriStateBool`, as the tri-state fix below does for the Global reads, and the new raw-data tables are ordered. `Add-TPTeamsPolicyFinding` is registered as a verdict delegate in `Get-TPControlAutomationAudit`, so the coverage honesty gate counts the twelve Teams controls that use it as discriminating; TMS-4.4's live-events Partial verdicts now state their current value, and the seven Teams entries in `tools/currentvalue-baseline.json` that these changes fixed are removed. The returned `Get-CsOnlineUser` shape still needs confirming on a live tenant (`docs/TP-LIVE-VALIDATION.md`).
- **[Docs] README states which components write to a tenant, and shows the data flow.** The line "Zero writes to tenant. Read-only by design." was true of an assessment run but not of the repository: `Register-TPTenant.ps1` (formerly `-RegisterApp`) / `Onboard/Register-TPTenantApp.ps1` creates an app registration, `Onboard/Grant-TPManagedIdentityAccess.ps1` grants permissions and a role, and `Apply-TPBaseline.ps1` applies remediations. The README now scopes the claim to an assessment run and adds a "What writes, and what never does" table naming each component, whether it writes to a tenant and its safeguards, plus a Mermaid diagram of sign-in, collectors, evaluators, publishers and the offline tools. No behavior changes.
- **[Fix] Teams: a switch delivered as the text "False" read as on, and TMS-4.4 could pass on an unread webinar setting.** The Teams collector turned each `Get-Cs*` switch into a boolean with a `[bool]` cast, and `[bool]'False'` is `$true`. A setting that arrived as text would have been judged the opposite of what it said: a "False" for `AllowFederatedUsers`, for example, would have read as federation on. The collector, the Teams evaluators, the SharePoint tenant-settings read (Graph) and the Power Platform governance read now use `ConvertTo-TPTriStateBool`, the shared helper, which the core rules already require. A value that is neither True nor False is not assessed. **A real boolean is read exactly as before, so a normal run's verdicts do not change.** TMS-4.4 also dropped an event type that was on but whose attendee setting (`EventAccessType` or `TownhallEventAttendeeAccess`) was not returned. With town halls restricted and that webinar setting unread, it passed ("no event type can be attended by anonymous users"). It is now not assessed and names the unread setting; an open event type is still reported, with the same note. `TP.TeamsTruth.Tests.ps1` pins the text values, an unrecognized value, an unchanged real boolean and the TMS-4.4 cases; the text and TMS-4.4 cases failed before this change. Not changed, recorded for the live run: an allow-list with no domains looks the same as "allow all" after collection, so TMS-1.1, TMS-2.7 and TMS-4.3 could report a tenant that blocks every federated domain as open (a false Gap, never a false pass); telling them apart needs the live shape of `AllowedDomains`.
- **[Dependency] Trivy 0.76.0 to 0.76.2 and OSV-Scanner v2.7.0 to v2.7.1, by hand, because Dependabot has not opened a pull request for the scanner images since late October.** Every Dependabot docker job for `.github/scanners/trivy`, `zap` and `osv` has failed since 2026-10-29. Each one found the update (Trivy 0.76.2, ZAP 2.17.1, OSV v2.7.1) and was then refused when it submitted the pull request: `dependency_file_not_supported`, "400 The request contains invalid or unauthorized changes". The Docker Hub 401s earlier in the Trivy log are the normal token challenge, each followed by a 200; they are not the cause. Each digest is the multi-platform index the registry returns for the tag. Both releases are past the 7-day cooldown: the Trivy image was built 2026-11-05 and OSV's 2026-11-09. ZAP stays at 2.17.0 because 2.17.1 was built 2026-11-29, inside the cooldown; the pinned 2.17.0 digest still resolves, though the tag has since been re-pushed to another digest. Trivy 0.77.0 (2026-12-01) is also inside the cooldown. Why Dependabot's pull requests are refused for these three directories is not yet known: the pip job writes `.github/zizmor-requirements.txt` without trouble, and no ruleset restricts file paths.
- **[Dependency] pypdf 6.21.4 to 7.2.0 (the questionnaire PDF importers).** `tools/runtime-pdf-requirements.txt` pins 7.2.0 by version and SHA-256 (wheel and sdist, from PyPI); the SBOM generator, `docs/security/SBOM.md` and `docs/agent/ci-security.md` state the same version (`TP.RuntimePins.Tests.ps1`). 7.0 dropped Python 3.9 and removed APIs deprecated in 6.x; the importers use only `PdfReader` and `get_fields()`, neither affected. Checked locally: the file installs with `--require-hashes --only-binary=:all:`, and the questionnaire suites' real reportlab-to-pypdf round trips pass against 7.2.0. An operator on Python 3.9 with pypdf installed keeps their 6.x copy (pip refuses 7.2.0 there; the importer's floor is 4.0.0). Supersedes Dependabot's 7.1.1 bump (#330).
- **[Security] Client questionnaire answers are ignored by git.** `.gitignore` now ignores every `.psd1` in `Config/manual-review/`, `Config/ssp/` and `Config/physical-review/` except each folder's `example.psd1`, and the importers' `.psd1.txt` snippets, so a client's answers cannot be committed by accident. Only the examples were tracked; nothing is removed from history.
- **[Feature] Physical and off-tenant review questionnaire (question only, never scored).** The 21 Attested and Hybrid items of `Config/nist-physical.json` rendered "Attestation required" and nothing asked them. Each now has two or three `Questions` (drafted from the NIST requirement and the off-tenant evidence; the wording is for review). `New-TPPhysicalReviewQuestionnaire.ps1` (offline), or `Invoke-TPAssessment.ps1 -PhysicalReviewQuestionnaire` in the same run, writes Markdown, HTML and a fillable PDF with a date-attested field; `Import-TPPhysicalReviewQuestionnaire.ps1` reads a filled PDF into `Config/physical-review/<client-slug>.psd1` (client files git-ignored; `example.psd1` tracked) with the manual-review status values and required fields, a yyyy-mm-dd date check, and never overwrites an existing file. The review-answer rules moved into `Lib/ConvertFrom-TPReviewFormFields.ps1`, which `Import-TPManualReviewQuestionnaire.ps1` now uses too (same gates and messages); the manifest gains `Form`, and each importer refuses the other's form. `Get-TPNISTPhysicalPosture -ClientName/-Answers` shows a complete answer on an Attested row as "Attested, not verified" with status, owner, date and evidence, beside a Hybrid row's unchanged tenant verdict, in the HTML report, summary, NIST matrix and compliance matrix. No finding, no score change. Remote access (AC-17) and wireless (AC-18) are asked here, not scanned; network equipment stays out of scope. New suite `TP.PhysicalReviewQuestionnaire.Tests.ps1`; `TP.NISTPhysical.Tests.ps1` requires two or more questions on every non-Tenant item and none on Tenant items. Six new exports.
- **[Fix] DEF-4.5 named an endpoint rule's action from `BlockAccess`, which is not the endpoint action.** The detail said "N blocks access" from `BlockAccess`, the Exchange / SharePoint / OneDrive / Teams block action, so an Endpoint DLP rule that only audits USB copy and printing could be described as blocking. Microsoft documents the endpoint actions in `EndpointDlpRestrictions` (New-DlpComplianceRule: an array of `@{Setting; Value}`, Value Audit, Block, Ignore or Warn). The Purview collector now stores each rule's restrictions (`$null` when the property was not returned; an empty list when it was returned empty), read through `ConvertTo-TPEndpointDlpRestrictions` as a dictionary, an object or serialized hashtable text, since the returned shape is not documented. `Get-TPDlpRuleStates` adds `EndpointAction` (`Get-TPEndpointDlpAction`: the strongest of Block, Warn, Audit, None, Unrecognized when an entry could not be read and nothing blocks, or `$null` when not read; `UnallowedApps` carries an app name and is skipped), and DEF-4.5's detail counts the enabled rules by it. **No verdict changes:** DEF-4.5 still needs an enforcing policy with an enabled rule, and `Blocks` (from `BlockAccess`) is unchanged for DEF-4.2, the Teams, Purview and Copilot controls. A results file from before this change reports "endpoint restrictions not read". `TP.FalsePassPaths.Tests.ps1` and `TP.UnreadBool.PurviewCollab.Tests.ps1` pin the wording, the collector's read of each shape, and a JSON round trip. The returned shape still needs confirming on a live tenant (`docs/TP-LIVE-VALIDATION.md`).
- **[Fix] Remediation text that told operators to set the wrong thing.** Each was checked against its evaluator and Microsoft Learn; no verdict changes. SPO-2.1 and SPO-2.8 told operators to put the tenant ID into `-AllowedDomainGuidsForSyncApp`, but the restriction takes Active Directory domain GUIDs (`Set-SPOTenantSyncClientRestriction -DomainGuids`), does not apply to Entra-joined-only devices, and does not stop syncing to another tenant; SPO-2.8 is renamed "OneDrive Sync Restricted to Allowed AD Domain Computers" to match what its evaluator judges, and its text now points to the OneDrive AllowTenantList device policy for cross-tenant sync. SPO-2.4 no longer claims `Set-SPOSite` applies to all sites and notes that an allow reverts within 24 hours. AAD-7.2 (catalog and the Security Defaults finding text) recommends a passkey (FIDO2) or certificate-based authentication for emergency access accounts instead of long random passwords. INT-1.3 says the compliance setting only reports and names the Endpoint security disk encryption profile that turns BitLocker on. EXO-1.3 names every outbound spam policy in force, not only Default. The NIST catalog's IA-5(7) title is corrected to "No Embedded Unencrypted Static Authenticators". Each change is mirrored in `baselines/`, and the title in `docs/TP-BENCHMARK-MAP.md` and `docs/TP-SECURITY-BASELINE-CANDIDATES.md`.
- **[Feature] `Invoke-TPAssessment -SignInEvidenceBudgetMinutes` (1-120) sets how long the sign-in evidence reads may run.** The collector already took `-TimeBudgetSeconds` (600 by default), but the assessment gave no way to set it, so a busy tenant's 27 filtered reads stopped at 10 minutes and left the legacy-authentication and single-factor sections incomplete. The value is passed in seconds only when given; otherwise the collector's own default stands. `TP.SignInEvidence.Tests.ps1` pins the parameter's range against the collector's ceiling and the pass-through. The batch runner does not take it yet.
- **[Security] Hub self-check and token-output test, ahead of the hub (docs/CLOUD-HUB-SECURITY.md T1, T6, T8).** `Test-TPHubAppCredential` judges the hub app registration as Graph returns it and passes only when it holds no client secret or certificate, exactly one federated credential trusting the expected managed identity, operator-tenant issuer and `api://AzureADTokenExchange` alone, and app instance property lock on for every property; a list that was not read fails. `TP.HubSelfCheck.Tests.ps1` pins it and fails any `Cloud/*.ps1` that writes a token to an output stream, interpolates it outside an `Authorization: Bearer` value, or passes it positionally. Nothing calls the check yet; the hub runbook will, before its first client.
- **[Feature] Managed-identity runs in Azure Automation (prototype): `-ManagedIdentity`, `Cloud/Invoke-TPCloudRunbook.ps1`, `Onboard/Grant-TPManagedIdentityAccess.ps1`.** `Connect-TPServices` gains a `ManagedIdentity` parameter set (`-ManagedIdentity -OrganizationDomain <tenant>.onmicrosoft.com`): Graph through `Connect-MgGraph -Identity`, Exchange Online through `Connect-ExchangeOnline -ManagedIdentity -Organization`. It follows every app-only rule (Purview, the SharePoint shell and Power Platform not assessed) and also leaves Teams not assessed, because Teams sign-in as a managed identity is not wired yet. `Invoke-TPAssessment.ps1 -ManagedIdentity` passes it through and refuses, with exit 4, any other sign-in parameter, `-TenantDomain`, `-RegisterApp`, `-Web`, `-FromResults` and `-DistributionListsOnly`, or a domain that is not `.onmicrosoft.com`. The Power Platform and Copilot Studio collectors read a managed-identity context as app-only. A missing Graph permission now points a managed-identity run at the grant script. The runbook runs one assessment of its own tenant, reports exit code, minutes and peak memory (whether a full run fits the 400 MB sandbox is the open question), optionally uploads the files to that tenant's Blob Storage over REST with the identity's token (no storage key, no Az modules), and deletes the sandbox copy. The grant script assigns the read-only Graph application permissions, `Exchange.ManageAsApp` and Global Reader to a service principal of type ManagedIdentity only, grants only what is missing, and supports `-WhatIf`. The Graph application permission list moved from `Register-TPTenantApp.ps1` into `Lib/Get-TPAppPermissionList.ps1` (not exported), which both onboarding scripts use; the list is unchanged. `storage.azure.com` (a token audience) joins the egress allow-list. Not yet run against a live tenant. New suite `Testing/TP.ManagedIdentity.Tests.ps1`; `TP.GraphConsent.Tests.ps1` reads the shared list.
- **[Fix] The zizmor pin test accepts every wheel hash Dependabot writes.** `TP.WorkflowSecurity.Tests.ps1` required exactly one `--hash` line in `.github/zizmor-requirements.txt`, so Dependabot's bump (one hash per published wheel) failed CI. It now accepts one or more `--hash=sha256:` lines and fails if any package other than zizmor is pinned; pip still installs only a wheel whose hash is listed (`--require-hashes --only-binary=:all:`, `--no-deps`). The file's comment says the same.
- **[Docs] The security self-assessments no longer describe a private, protected repository.** `docs/OPENSSF-BEST-PRACTICES.md` marks `repo_public` met. `docs/SECURE-DEVELOPMENT.md` PS.1.1 states that the repository is public and describes the protection GitHub now enforces on `main` through the `main` ruleset: a pull request with the required CI checks passed, no force-push and no deletion, with the admin bypass limited to pull requests. Until 2026-12-03 the ruleset was disabled and classic branch protection was off, so GitHub refused neither a direct nor a forced push to `main`. `TP.DocAccuracy.Tests.ps1` now fails if either doc calls the repository private. The OpenSSF summary table (67 of 67 Passing criteria, dated 2026-05-31) was not recounted.
- **[Fix] AAD-1.1 counts a Conditional Access grant legacy clients cannot satisfy as a legacy-authentication block (owner's decision 2026-12-01, rule A).** Only a policy with Block access on the `other` client-app type counted, so a tenant whose enabled policy required an MFA authentication strength on Exchange ActiveSync and other clients for all users and all apps was reported "No blocking CA policy" (Critical). Microsoft Learn (Conditional Access: Conditions, Client apps) documents that legacy clients "don't support multifactor authentication (MFA) and don't pass device state information, so they're blocked by Conditional Access grant controls, like requiring MFA or compliant devices". `Test-TPCABlocksLegacyAuth` (`Evaluators/Test-TPControl-AAD.ps1`) is now the one definition for AAD-1.1, `Get-TPLegacyAuthBlockState` (EXO-1.6) and the AAD-2.1 `block-legacy-auth` track: client app types `other` or `all`, and a grant whose every OR alternative is Block access, MFA, a compliant or domain-joined device, terms of use, a custom control or an authentication strength that requires MFA (`AuthStrengthRequirementsSatisfied = mfa`; not read is not counted). Coverage, exclusions and narrowing are judged as before. When the qualifying policy does not use Block access the AAD-1.1 detail says so and that CIS 5.2.2.3 audits Block access. **Verdict changes:** across the 741 scenarios of `TP.CAFactsCorpus.ps1`, AAD-1.1 moves Gap to Partial in 362, Gap to Satisfied in 11 and changes only its detail in 2; AAD-2.1 moves Gap to Partial in 33 and changes its detail in 43; no other control and no checklist row moves (`Testing/fixtures/ca-facts-snapshot.json` regenerated with that record). The CA view's Microsoft-template match and the Maester checklist (MT.1009) keep Block access, as their sources define it; the view's comment that an MFA grant on legacy clients "is not evidence of anything" is corrected. `TP.CoverageTruth.Tests.ps1` pins the rule; its earlier case asserting an MFA policy on all client apps is a Gap now asserts no policy, or one on modern clients only, is a Gap. `docs/agent/identity-conditional-access.md` states the rule.
- **[Fix] Follow-ups from the review of the prospect-snapshot and group-hygiene fixes.** The tenant comparison (`Get-TPComparisonLicense`) and the `-BaselineResults` plan now read a saved run's licensing through `Get-TPLicenseProfileFromRawData`, so one results file can no longer be "licensing unknown" in one deliverable and licensed in another; an `AAD-Inventory` entry without `Success = $true` is unknown in all three (the comparison accepted an absent `Success`, the plan ignored it). The membership endpoint is one constant, `Get-TPGroupMembersEndpoint`, which the collector writes and the SameMembers rule requires. NearName's default bound is 3,000,000 variants (see the entry below). A one-character account name hides a prospect-snapshot value only when it is the whole value.

- **[Fix] Review of the prospect snapshot (Blackvectra/TenantPosture#320) and group hygiene (Blackvectra/TenantPosture#322) views.** Six review findings, each checked against the code (and Microsoft Learn for the Graph claim) and fixed with a test that fails on the previous code:
  - `New-TPProspectSnapshot.ps1` scoped the controls without a license profile, while the live `-ProspectSnapshot` path passes one, so a control the main report lists as license-blocked landed in another bucket offline. The script now passes `Get-TPLicenseProfileFromRawData` (new export, `Lib/Get-TPTenantLicenseProfile.ps1`), built from the file's own `RawData.AAD-Inventory.Data.SubscribedSkus`; it returns `$null` (licensing unknown) unless that collector recorded `Success = $true` and returned a SKU, never an empty profile, which would read as unlicensed.
  - The snapshot's account-name screen dropped names shorter than three characters, so a value naming "Al" or "JD" could reach the page. Every name is now kept; a name of three or more characters is matched anywhere in the value as before, a two-character one as a whole word, so "Owner: Al" is hidden and "Total" is not, and a one-character one only when it is the whole value, so "A" does not hide "Grant a role".
  - The snapshot was meant to print on one page but had not been print-tested: five findings with the catalog's longest business-risk statements and every scope bucket printed on five Letter pages in headless Chromium. `New-TPThemeDocument -CompactPrint` (used by the snapshot only) adds a compact print stylesheet (8 pt type, 9 mm margins on a named page, finding cards as full-width rows, two-column lists); the same page now prints on one Letter or A4 page. Screen rendering and every other deliverable's print layout are unchanged. The test prints the page when a headless browser is present.
  - Graph v1.0 `GET /groups/{id}/members` does not return service principals (Microsoft Graph known issue; the beta endpoint is the documented workaround), so a member set could look complete while missing members and the "identical members" rule could match two groups that differ. The collector now reads membership from `/beta/groups/{id}/members` and records `Data.MembersEndpoint = 'beta'`; a results file from before (no field, read from v1.0) compares no member set and says why (`NotEstablished`).
  - The NearName deletion-variant index grows with name length squared (3,000 names of 200 characters would need about 60 million strings). `Get-TPGroupHygiene -MaxNearNameVariants` (default 3,000,000, measured at about 650 MB and 30 seconds, which still compares 3,000 names averaging 44 letters and digits) bounds it by an upper bound counted before anything is built; above it the rule is not compared and says so (`NotEstablished`).
  - A membership read that failed part-way was not charged against the run's page budget. `Get-TPGraphPagesBounded -RequestCount` reports the requests sent even when a later page throws, and the collector charges every request sent, including the one that failed.

  `TP.ProspectSnapshot.Tests.ps1` and `TP.GroupHygiene.Tests.ps1` gain nine tests; all nine fail on the previous code. `docs/agent/views-and-reports.md`, `docs/agent/collection-and-evaluation.md`, `docs/agent/licensing.md` and the README describe the new behavior.
- **[Docs] `docs/AUTH-APP-ONLY.md` and `DEPLOYMENT.md` match the code.** `docs/AUTH-APP-ONLY.md` said app-only sign-in was not implemented and showed `-AppOnly`, `-ClientId` and `-Thumbprint`, which do not exist, plus a device-code workaround the tool does not offer. It now documents the real parameters (`-AppId`, `-TenantId`, `-CertificateThumbprint`, `-OrganizationDomain`, `-TenantDomain`), what `-RegisterApp` creates, the Exchange Online steps it leaves to the operator (Exchange.ManageAsApp and Global Reader, per Microsoft Learn) and what app-only runs skip. `DEPLOYMENT.md` pinned ExchangeOnlineManagement 3.4.0 (the floor is 3.7.2, and the supported range depends on the PowerShell version) and listed ten Graph scopes; it now gives the ranges `Install-TPPrerequisites.ps1` enforces, points to the Graph scope list in `docs/agent/collection-and-evaluation.md`, and corrects the single-run output layout, the log-file claim and the test command (the test gate). The stale version banner is removed.
- **[Feature] `Sync-TPClientRegistry.ps1`: new clients come from GDAP, not hand-typed.** It reads the operator's active GDAP relationships (`DelegatedAdminRelationship.Read.All`, consented once in the operator tenant) and adds each customer missing from `Config/clients.json` switched off (`Active` false, every Skip flag false), with its tenant ID, `.onmicrosoft.com` routing domain, default domain and DNS domains read from the customer's `GET /organization` through GDAP after checking the sign-in reached that tenant. It never edits, deactivates or removes an entry; it reports entries with no active relationship and access ending within `-ExpiringDays` (30). `-WhatIf` previews; the write keeps the previous file as `.bak`; an incomplete read exits 4 without writing. `-NoResolve` skips the per-customer sign-ins. Logic in `Lib/Get-TPClientRegistryPlan.ps1` (`Get-TPClientRegistryPlan`, `Get-TPOrganizationDomainSet`). Tests: `TP.ClientRegistrySync.Tests.ps1`.
- **[Fix] `Sync-TPClientRegistry.ps1` failed after sign-in, and wrote `DnsDomains` in a shape the schema rejects.** It called the module-internal `Get-TPGraphAllPages` directly, so every run exited 4 with CommandNotFound; it now calls it in the module's scope, as `Start-TPMcpServer.ps1` does. A new entry with one custom domain had `DnsDomains` written as a string, and one with none (or unresolved) as `null`; `clients.schema.json` requires an array, which is now always written. Found by automated review of the pull request. Tests: a JSON-shape test for zero, one and two domains, and a check that every TP command the script calls is exported or called in the module's scope.
- **[Feature] `Invoke-TPBatchAssessment.ps1 -FleetDashboard`: the monthly run in one command.** After the last client, the batch runs `New-TPFleetDashboard.ps1` over the batch's output folder and clients file (a child process, as `-DriftReport` does) and writes the dashboard to `<OutputRoot>\fleet\`. It runs even when a client failed, names its outcome in the batch summary and on screen (built, no runs found, or failed with the script's exit code), and never changes the batch's own result. `-WhatIf` says where it would go. Tests: `TP.FleetDashboard.Tests.ps1` ("the batch runner").
- **[Changed] CI fitted to the public repository's free tier.** Every `upload-artifact` step now sets `retention-days` (7, or 30 for the release SBOM) instead of GitHub's 90-day default. CodeQL also scans `javascript-typescript` (the web viewer) and `python`, which code scanning allows free on a public repository. `.gitignore` keeps `CLAUDE-SECURITY-*/` scan reports out of the repository. Statements that the repository is private are corrected in the README, SECURITY.md, `docs/agent/ci-security.md`, `ci.yml` and `TP.WorkflowSecurity.Tests.ps1`. The Claude Security pull-request workflow proposed in this change was withdrawn: it bills Anthropic API tokens, which no subscription covers.

- **[Fix] One interactive run stays on one tenant, onboarding requests what app-only Exchange needs, and an app holding Global Administrator is named.**
  - `Connect-TPServices` now refuses a Graph session signed in as an account other than `-UserPrincipalName`. The Graph SDK takes no sign-in hint, so a cached account from another tenant was used without a word, and the run went on to mix that tenant's Graph data with the named tenant's Exchange data.
  - Without `-TenantDomain`, Exchange Online is now held to the Graph tenant, as Purview and Teams already were: a leftover Exchange session for another tenant is not reused, and a new one on another tenant is refused (`Connect-EXO` exception, Exchange controls not assessed).
  - `Onboard/Register-TPTenantApp.ps1` (`-RegisterApp`) now requests the `Exchange.ManageAsApp` application permission on Office 365 Exchange Online and grants it with `-GrantConsent`. Without it app-only Exchange never connected. The Global Reader role is still assigned by hand, and the closing message says so. The result object gains `ExchangeManageAsApp`.
  - AAD-3.1 lists a service principal holding Global Administrator as `<display name> (app)`; it was a blank entry between commas because a service principal has no UPN. Its CurrentValue now says the count covers permanent and eligible assignments.
  - `Lib/Connect-TPServices.ps1` pointed at a `docs/AUTH-APP-ONLY.md` that does not exist; it now points at the README section. Tests: `TP.ConnectTenantGuard.Tests.ps1` (stubbed Graph and Exchange sessions; three of its cases fail on the previous code) and an AAD-3.1 case in `TP.CisV7Thresholds.Tests.ps1`.

- **[Feature] Group hygiene view (`-GroupHygiene`): group names against the client's naming convention, likely duplicate groups, and Entra ID's naming policy.** A new collector, `Invoke-TPCollectAADGroups` (raw-data key `AAD-Groups`, no control reads it), lists every Entra ID group with GET `/v1.0/groups` to the last page (capped, `Truncated` at the cap) and, with `-GroupHygiene` or `-AllFiles`, each group's direct members (GET `/groups/{id}/members`, per-group and whole-run caps), keeping only a member count and a fingerprint of the member ids, never a member. `Invoke-TPCollectAADDirectorySettings` now also keeps the `Group.Unified` values `PrefixSuffixNamingRequirement` and `CustomBlockedWordsList`, "not read" when absent. The view (`Get-TPGroupHygiene`, `Publish-TPGroupHygiene`, `<base>-group-hygiene.html` / `.md`, results JSON section `GroupHygiene`) names groups whose names break the regexes in `Config/group-naming/<tenant-domain>.json` (new schema `Config/schema/group-naming.schema.json` and tracked `example.json`; with none configured the section is "not assessed"), and likely duplicates for review by the rule that matched: the same name once case, spaces and punctuation are ignored; names one or two edits apart (typos); identical member sets, compared only where both memberships were read completely. Dynamic, synced and role-assignable groups are labeled; renames and merges are suggested, never performed. A view: no finding, no score. `Get-TPGraphPagesBounded` (`Lib/Invoke-TPGraphRequest.ps1`) reads a collection to a cap and says whether it was whole. `AAD-Groups` is marked `ViewOnly` in `Get-TPCollectorCatalog` and `Get-TPMaturityTier` skips view-only collections (`Get-TPViewOnlyRawDataKeys`), so a capped or failed group read never makes the maturity label provisional. No new Graph scope (`Group.Read.All` and `Directory.Read.All` were already requested). New suite `TP.GroupHygiene.Tests.ps1`.

- **[Added] ASD Essential Eight mapping and view (mapping only: no new check, no verdict or score change).** `Config/frameworks.json` has an `EssentialEight` entry for the Essential Eight Maturity Model, November 2023 edition, defining the eight strategies. `Config/essential-eight.json` holds the maturity-level requirements the tool cites (ISM number where Microsoft Learn's table confirms it), each mapping's relation and note, the controls considered and not mapped, and how much of each strategy the tool can see. Sixteen controls carry `References.EssentialEight` (schema: optional array of requirement ids); every mapping is Partial, because each requirement is organization-wide and a tenant read sees part of it. Application control and patch applications have no coverage, patch operating systems and regular backups little. `Get-TPEssentialEightView` and `Get-TPEssentialEightDisclaimer` (new exports) count mapped controls per strategy by state with no percentage; `-Framework EssentialEight` (and a profile `DefaultFramework` of `EssentialEight`, `New-TPProfile`) shows the view in place of the scored cards, and `All` keeps the four scored cards. The XLSX matrix gains an `Essential Eight` sheet and leaves the framework out of its percentage table. The view never states a maturity level. cyber.gov.au returned HTTP 503 on 2026-11-30, so levels were taken from the ASD Blueprint and wording from Microsoft Learn; the owner should compare them with the maturity model PDF, decide the Secure Admin Workstations level (Blueprint: Three; Microsoft: Two and Three) and whether Microsoft 365 retention counts toward regular backups. `docs/TP-ESSENTIAL-EIGHT.md` lists every mapping. New suite `Testing/TP.EssentialEight.Tests.ps1`.

- **[Feature] Prospect snapshot: a one-page summary to hand a prospective client (`-ProspectSnapshot`, `New-TPProspectSnapshot.ps1`).** A view over the results a run already produced: the tenant and run date; how complete the evidence is (controls scored and not assessed, one line per Assessment Scope bucket, Error controls and incomplete collections) with the maturity label exactly as `Get-TPMaturityTier` gives it, marked provisional when the evidence is incomplete; the top five open findings (`Get-TPScoringFindings`, Gap and Partial by severity, Gap first) with each control's business risk and current value, and the count of the rest; and the contact and offer from the profile. It names no account: a current value is shown only when it holds no address and none of the account names in the run's raw data, and is not shown when those names were not read. The page never says compliant, secure, safe or "no issues found". Written as `<base>-prospect-snapshot.html` / `.md` in the shared report theme (light and dark, one printed page); implied by `-AllFiles`; works with `-FromResults`; refused on a partial or quick run (`-ProspectSnapshot` with `-ControlId` exits 4 before sign-in). `New-TPProspectSnapshot.ps1 -ResultsPath` builds the same page from a saved results file, recomputing the scope and the tier as `-FromResults` does, so an older file renders; it connects to nothing and refuses an incident-response output. Profiles gain an optional `ProspectOffer` (also `New-TPProfile -ProspectOffer`). No finding, no score (`Testing/TP.ProspectSnapshot.Tests.ps1`).
- **[Feature] Drift report for scheduled monitoring: `New-TPDriftReport.ps1` and `Invoke-TPBatchAssessment.ps1 -DriftReport`.** An offline script compares the newest run of a tenant with its previous run made with the same control selection (`-Path` folder, `-Tenant` label), or two named files (`-BeforeResults` / `-AfterResults`). It writes `<tenant>-drift-<time>.html` / `.md`: regressions first, then controls newly not assessed (a verdict before, NotApplicable / Error / no finding now; never counted as regressions), then newly assessed controls, then improvements. `-PassThru` returns `Outcome`, `ExitCode`, `Message`, the model, the files and the skipped runs. Exit codes for a scheduler: 0 no regression and nothing newly not assessed, 2 nothing to compare, 4 could not compare (fewer than two runs, different tenants, different control selections, a later run that is not newer, an unreadable or incident-response file), 5 regressions, 6 newly not assessed only. There is no second definition of "regressed": each control is classified by the proof of fix's `Get-TPRemediationProofVerdict`, and the tenant and order guard, the evidence block and the tool-version note moved out of `Get-TPRemediationProof` into `Get-TPRunPairRefusal`, `Get-TPRunEvidence` and `Get-TPRunVersionNote` (`Lib/Read-TPRunRecord.ps1`), which both deliverables call; the proof of fix's output is unchanged. `-DriftReport` on the batch runner runs the script per client after a run that wrote results and adds a Drift column to the batch summary. A view: no finding, no score. New exports: `Get-TPDriftReport`, `Get-TPDriftRunPair`, `Publish-TPDriftReport`. The README's new "Scheduled drift monitoring" section shows unattended app-only runs (`-TenantDomain` from `-RegisterApp`, or `-AppId` / `-TenantId` / `-CertificateThumbprint` / `-OrganizationDomain`), a Task Scheduler command and a cron line, and states that interactive and GDAP batch sign-in cannot be scheduled. `Testing/TP.DriftReport.Tests.ps1` pins it.

- **[Fix] The installer's Graph floor, Python lookup and duplicate-MSAL check; a live-run checklist (Refs Blackvectra/TenantPosture#299).** `Install-TPPrerequisites.ps1` accepted Microsoft.Graph.Authentication 2.0.0 or later while `TenantPosture.psd1` requires 2.20.0 to 2.99.99. A workstation holding only 2.9.1 passed, and the module then refused to load. The installer, the entry point's preflight and `Get-TPModuleHealth` now read the range from the manifest through the new `Get-TPRequiredModuleRange` (`Lib/Get-TPModuleInstallScope.ps1`). The installer warns when the newest Graph is above the ceiling, without blaming PowerShell. `Invoke-TPBatchAssessment.ps1` and `Invoke-TPBatchSignInTriage.ps1` require 2.20.0. The installer counted the Microsoft Store `python` alias under `WindowsApps` as Python. The new `Find-TPPython` (`Lib/Invoke-TPPython.ps1`) takes the first interpreter on PATH that reports a Python 3 version, tries every match for each name, and returns its full path. A candidate that reports no version is named and passed over. The duplicate-MSAL check dot-sourced `Lib/Repair-TPModuleHealth.ps1` without `Lib/Get-TPObjectField.ps1`, so it printed "Duplicate check skipped" before the module was imported. Every helper the installer loads now comes from one list (`$helperPaths`), which the execution-policy check also covers. Three functions are exported (`Get-TPRequiredModuleRange`, `Find-TPPython`, `Get-TPPythonVersionText`). New suite `Testing/TP.InstallerReadiness.Tests.ps1` runs the real installer with the module, policy and install commands mocked. `TP.PythonIsolation.Tests.ps1` checks the helper list. The Microsoft Store build of PowerShell stays open in `docs/KNOWN-ISSUES.md`, because it needs Windows to verify. New `docs/validation/LIVE-RUN-CHECKLIST.md` gives the owner's pre-flight for the first full live run: commands in order, consent and roles, the results-file queries, the four golden-report invariants, and how to tell an unread value (Blackvectra/TenantPosture#317) from a real gap.

- **[Fix] The force-push hook closes the remaining bypasses in Blackvectra/TenantPosture#303.** An inline `-c include.path=<file>` or `includeIf.<cond>.path=<file>` now blocks a push (and an alias lookup), because the included file can set `remote.<r>.mirror` or a `+` refspec that forces the push with no flag. A push the parser cannot reach (`bash -c 'git push origin'`, `eval`) is blocked when a remote in the repository is configured as a mirror or with a `+` push refspec, or when the command may move the repository or configuration it uses (a `cd`, `-C`, `-c`, `GIT_*`); #315 had not closed this case, which only the raw-text force marks covered. A push beside a heredoc (`<<`, not the `<<<` here-string) blocks when its check reads the repository (a forced push, or an unforced push without both a remote and a branch), since the hook read a `cd` in the heredoc body as a command and checked the wrong repository; `git commit -F - <<EOF … EOF` followed by `git push origin <branch>` is still allowed. In `src:HEAD` the destination is a remote branch literally named `HEAD`, which git creates, so the hook checks that name; only a source-only `HEAD` or `@` resolves to the current branch. A push reached through an alias no longer counts against the raw-text push count, so it cannot hide a nested push beside it. `Testing/TP.ForcePushHook.Tests.ps1` pins each of the five cases by number; the new cases for 2 to 5 fail on the previous hook.
- **[Fix] An unread boolean is unknown, never a pass and never "off": the 168 boolean-default reads are reviewed.** Every `-Default $true` / `-Default $false` read in `Collectors/` and `Evaluators/` that `TP.BoolDefault.Tests.ps1` held as "Unreviewed" was decided. 99 are fixed: a tenant or API value is read through `ConvertTo-TPTriStateBool` with `-Default $null`, so an omitted value stays `$null` in the raw data, the string 'False' reads as false (a `[bool]` cast read it as true), and an evaluator names "<object>: <Setting> not read" and reports NotApplicable when nothing that was read falls short; a shortfall among the values read is still a Gap or Partial. The other 69 are kept in `tools/bool-default-baseline.json` with a reviewed reason each: tool-internal completion flags whose default takes the not-assessed path, and flags our own collectors compute on every row. One new line, the AAD-11.7 privileged-role read, is added with its reason. Verdicts that change only when a value is unread (or arrives as a string):
  - Identity: AAD-1.2 (CA path) Satisfied to NotApplicable for an unread `isMfaRegistered`; AAD-2.2 Partial to NotApplicable when no location reads as trusted and one's `isTrusted` was not read; AAD-10.4 Partial to NotApplicable for a sign-in frequency or persistent-browser control whose on/off setting was not read; AAD-11.7 Gap to NotApplicable for a half scoped only to roles whose `isPrivileged` was not read; AAD-12.1 Gap or Satisfied to NotApplicable for unread registration flags or an unread `accountEnabled`; EXO-6.1 Satisfied to NotApplicable for an unclassified forwarding row (and 'False' is no longer external); EXO-6.2 Satisfied to NotApplicable for an unread shared-mailbox `accountEnabled`. The CA checklist's MT.1011, the change-impact view's MfaUnregistered and AdminsWithoutPhishResistant blocks and the AI use review's MFA row read unread flags as not established.
  - Exchange: EXO-1.1, EXO-6.3 and EXO-7.3 Satisfied to NotApplicable for an unread `AuditBypassEnabled`; EXO-7.2 not assessed for an unread `IsExternal` / `IsUnresolved` or a missing `Stats.ScanLimitReached`; DEF-5.1 lists an unread `NoExpiration` as not read, never as expiring.
  - Defender: DEF-1.1, DEF-1.2 and DEF-4.7 name a Safe Attachments or Safe Links switch that was not read and are not assessed when nothing read falls short (`Add-TPPolicySetFinding -Unread`); DEF-1.2 now requires `DisableUrlRewrite` read as False. `Get-TPInForcePolicies` keeps a policy no rule names whose `IsDefault` was not read as the possible default policy, unless another policy of its kind reads as the default (Exchange keeps one per kind; Safe Links and Safe Attachments have none), so a weak unread-default anti-phishing, anti-malware or anti-spam policy is judged instead of dropped (policy-set DEF, EXO and DL-3.3/3.4 controls can go Satisfied to Partial or Gap). DEF-2.1 lists a preset rule carrying neither its exclusion fields nor `HasExceptions` as not established.
  - Purview and collaboration: EXO-3.3 / EXO-3.4 read the protection alerts' `Disabled` tri-state; SharePoint shell switches named in `Get-TPSpoShellUnread -BoolKeys` that are neither True nor False are not assessed; TMS-4.4 is not assessed through 2027-02-28 when the broadcast settings were not read and webinars and town halls are closed; PVW-4.1 is not assessed for a licensed member without the plan whose `AccountEnabled` was not read.
  - Power Platform and Copilot: PPL-1.1 Gap to NotApplicable for an unread `isDisabled` (the string 'False' is Satisfied); PPL-2.1 NotApplicable when `DLPAvailable` is absent; PPL-3.5 Gap to NotApplicable for an unread `UnifiedAuditLogIngestionEnabled`; an agent whose `ismanaged` arrives as 'False' is judged, not set aside.
  - Distribution lists, Intune and endpoint: DL-1.1 and DL-2.4 do not claim a complete read when `ListsTruncated` / `MembersTruncated` was not recorded; INT enrollment restrictions read `PlatformBlocked` / `PersonalBlocked` tri-state; the endpoint ingest keeps an unrecorded `Elevated` unknown, and the run summary counts only `Elevated` read as false.

  Raw-data shapes that change (an older results file replays as before): `Defender-Policies` switches, `IsDefault`, `EnabledNonDefaultCount` and `AnyBlockEnabled` can be `$null`; `AAD-Users` `IsAdmin`, `IsMfaCapable`, `IsMfaRegistered`, `IsPasswordlessCapable`; `AAD-CAPolicies` named-location `IsTrusted`; `AAD-DirectoryRoles` `IsBuiltIn` / `IsEnabled`; `AAD-AppPermissions` `Enabled`; `PowerPlatform` isolation `IsDisabled`; the Copilot Studio agent `IsManaged`; the Intune and endpoint fields above. Six new suites pin the changes, one per area: `Testing/TP.UnreadBool.{Identity,Exchange,Defender,PurviewCollab,PowerPlatformAI,DlIntuneDeviceDns}.Tests.ps1`.

- **[Fix] `Install-TPPrerequisites.ps1` finds its Python pins in an extracted release.** The installer read `.github/runtime-xlsx-requirements.txt` and `.github/runtime-pdf-requirements.txt`, and the release archive ships no `.github/`, so in an extracted release it threw "Runtime requirements file not found" at step 6/6 whenever Python was found and `-SkipPython` was not given, and never printed its summary. Both files moved to `tools/`, which ships, and `Get-TPRuntimeRequirement` reads them there. A tree built with the package job's copy loop reproduced the throw for openpyxl, et-xmlfile, pypdf and typing_extensions; after the move all four resolve from the staged tree and from the zip after `Expand-Archive`. Copying the two files into the archive at `.github/` was rejected: `Compress-Archive` 1.2.5 leaves a hidden folder out of the zip on the Linux runner while `FILES.sha256`, built with `-Force`, would still list them. Dependabot tracks the new folder (a `pip` entry for `/tools`, weekly, 7-day cooldown); the `/.github` entry keeps the CI tools' pins. CODEOWNERS names the two files, which lose the `.github/` owner line. `TP.RuntimePins.Tests.ps1` reads the new paths and fails when the pins' folder has no Dependabot entry. The `release package` context in `TP.WorkflowSecurity.Tests.ps1` drops the known gap and fails a dot-folder in `SHIP_DIRS`. `tools/Generate-SBOM.ps1`, `docs/security/SBOM.md`, `docs/RELEASING.md`, `SECURITY.md` and the OSV-Scanner workflow comment name the new location.
- **[Fix] EXO-8.1 no longer calls a certificate-named inbound connector "open to any domain" when its `RestrictDomainsToCertificate` was not read.** A `TlsSenderCertificateName` scopes a connector when `RequireTls` is `$true` or when `RestrictDomainsToCertificate` is `$true` (Microsoft: eligible mail is identified by that name in the sending server's certificate Subject). #313 covered an unread `RequireTls`; a connector with a certificate name, `RequireTls` read as `$false`, no sender IP range, any sender domain and `RestrictDomainsToCertificate` not read still got the "accepts mail claiming any domain from anywhere" concern, which rests on the unread flag. It is now named as not read, with its certificate. **No verdict changes:** that connector's `RequireTls` read as `$false` keeps the cleartext concern, so EXO-8.1 stays a Gap, with one weakening fewer in its detail and count. A certificate name is known not to scope only when both flags were read and neither is `$true`, and that case keeps both concerns. The unread-`RequireTls` message no longer says the certificate applies "only when RequireTls is $true" and names an unread `RestrictDomainsToCertificate` beside it. `TP.ExoDefenderScanFixes.Tests.ps1` pins each case; `docs/agent/exchange-teams-sharepoint.md` states the rule.
- **[Fix] The release archive ships `Mcp/`, so the MCP server starts from an extracted release.** `SHIP_DIRS` in `.github/workflows/release.yml` left out `Mcp/` while `Start-TPMcpServer.ps1` shipped at the root, so the server could not dot-source `Mcp/Protect-TPMcpOutput.ps1`, printed "could not start" and exited 4. A tree built with the package job's copy loop reproduced that exit; with `Mcp` on the list the server answers `initialize`. The Authenticode job now also judges the five `Mcp/` scripts, which `Build/Sign-Release.ps1` already signs. A new `release package` context in `Testing/TP.WorkflowSecurity.Tests.ps1` reads `SHIP_DIRS` from the workflow and parses every tracked root `.ps1`/`.psm1` without running it. Every folder a root script joins to its own folder must be on the list, whether the join is direct, through a variable or through a `foreach` over a literal list such as the psm1 `$loadOrder`. Every dot-source must trace to such a join; two that load from a directory listing are reviewed in the test. Every `SHIP_DIRS` entry must be a tracked folder, because the package job skips a missing one without a message. The scan found a second gap of the same kind, not fixed here: `Install-TPPrerequisites.ps1` reads `.github/runtime-xlsx-requirements.txt` and `.github/runtime-pdf-requirements.txt`, which the archive does not ship. In an extracted release the installer therefore throws at step 6/6 when Python is found and `-SkipPython` is not given. The test lists it as a known gap and reports it as Skipped until it is fixed. `docs/RELEASING.md` and `SECURITY.md` name the allowlist and the check.
- **[Fix] EXO-8.1 no longer calls a certificate-named inbound connector "open to any domain" when its `RequireTls` was not read (follow-up to #314 and #315).** #315 made an unread `RequireTls` unknown, but a connector with a `TlsSenderCertificateName`, no sender IP range, any sender domain and `RestrictDomainsToCertificate` not true still got the "accepts mail claiming any domain from anywhere" Gap, which #314's test asserted. Microsoft applies `TlsSenderCertificateName` only when `RequireTls` is `$true`, so with `RequireTls` unread that connector is either scoped by its certificate or open, and the Gap rested on a value nobody read. It is now named as not read, with its certificate. **Verdict change:** with no weakening read elsewhere, EXO-8.1 is NotApplicable where it was a Gap; with one, it stays a Gap and names the connector. An unscoped connector with no certificate name keeps the any-domain concern, and `RequireTls` read as `$false` is judged as before. #314's test `an unread RequireTls is not evidence of certificate scoping` now expects NotApplicable and still asserts no certificate scoping; two boundary cases in `TP.ExoDefenderScanFixes.Tests.ps1` pin the rest. `docs/agent/exchange-teams-sharepoint.md` states the rule.
- **[Fix] A boolean Exchange or Graph returns as text is read as what it says, and a rule in an unknown mode is judged enforced (review of #272).** `[bool]'False'` is `$true` and `[bool]$null` is `$false`, so a cast read the string `'False'` (a directory setting value, an Exchange object deserialized over remoting, an older results file) as on, and an unread flag as off. `ConvertTo-TPTriStateBool` (`Lib/`) is now the one reading: `$true`, `$false` or `$null` for not read. It replaces the distribution-list and directory-settings collectors' two local copies, and the connector flags (`Enabled`, `RequireTls`, `RestrictDomainsToIPAddresses`, `RestrictDomainsToCertificate`, `IsTransportRuleScoped`, `TestMode`), the OrganizationConfig flags (`AuditDisabled`, `OAuth2ClientProfileEnabled`, `CustomerLockBoxEnabled`) and `AccountEnabled` use it. EXO-8.1 reports a connector whose `RequireTls` was not read as not assessed instead of "accepts cleartext", reviews a connector whose `Enabled` flag was not read instead of dropping it, and says so in the detail. EXO-8.2 treats only `Audit` and `AuditAndNotify` as test modes, so a mode the tool does not know is judged enforced (it was read as test mode and passed). A one-entry connector domain, IP, smart-host or recipient list stays a list. `Testing/TP.ExoDefenderScanFixes.Tests.ps1` cases 6 to 8 pin each.
- **[Docs] Every "N controls" in a current-state doc is traced to its source, and the README layout to the tree (review of #274).** `TP.DocAccuracy.Tests.ps1` checked the catalog total but not a subset count, so the uncited-CIS count, the evaluator file list and its per-file counts, the collector file counts, the Publishers count and the workflow list had drifted. It now fails any "N controls" that is not the total, a per-file evaluator count (AST, weighted by `EvaluatorFunction`), a per-workload count or a CIS, AI use or device-guide count in a sentence that names that catalog; holds the baseline, CIS, AI use, device-guide and workflow counts to their files through anchored phrases (a rewording that drops one fails, so no number goes unchecked); checks the severity, workload and scope counts in every doc of its set; and holds the README architecture block (every evaluator file listed with its count, every "(N files)", the workflow names) and the CI/CD table (one row per workflow; the OSV-Scanner row was missing) to the tree. The dated-record skip is now per sentence, so a line that opens with a dated decision still has its current numbers checked. The docs were corrected to match: 135 uncited-CIS controls, 91 SCuBA-citing controls (in a dated sentence of `docs/agent/batch-and-status.md`, so the test does not check it), the evaluator ID ranges in five evaluator headers, the README inventory, and the scope-sync and `${id}?` pointers in `docs/agent/collection-and-evaluation.md`.
- **[Fix] The force-push hook follows git aliases, directory-changing wrappers and branch deletion (review of #292).** The hook matched the word `push` after `git`, so `git fp` with `alias.fp=push --force`, `env -C /elsewhere git push --force` and `sudo -D`/`chroot` (whose repository it then looked up in the wrong directory), and `git push origin --delete <branch>`, `-d` or `:<branch>` (which closes the branch's open PR) all ran unchecked. It now expands an alias into the words it stands for (up to 10 deep) and blocks a shell alias that may push, an alias it cannot read (an inline `-c alias.…`, an earlier `git config`, unreadable configuration) and a mistyped command while `help.autocorrect` may run git's guess; treats `env -C`/`--chdir`, `sudo -D`/`-R`/`--chdir` and `chroot` as an unresolved repository; checks each deleted branch against open PRs with its own message; and blocks `--prune`, which deletes branches the command never names. The raw-text backstop for an unparsed push also looks for the deletion marks, read only inside the push's own command so a later `git branch -d` still runs. `Testing/TP.ForcePushHook.Tests.ps1` pins each case; its environment is now set per call and restored, so no test depends on one an earlier test left.
- **[Test] The Python-isolation scan finds every call to a Python variable.** It matched only `& $py`, `& $pythonCmd` and `& $Python` (one space, that case), so `& $script:Python`, `& ${script:Python}`, `&$py`, `& $python` and `& $python3` were not scanned. It now matches the call operator on any variable whose name holds `py`, in any case, with or without a scope prefix or braces, and two cases pin the pattern itself.
- **[Fix] Seven Exchange and Defender judgment errors.** EXO-8.2 now judges AddToRecipients, ModerateMessageByUser and GenerateIncidentReport recipients and `RouteMessageOutboundConnector` routes (an external or unread smart host is NotApplicable for review), and judges delivery actions only on rules that enforce (Audit/AuditAndNotify run none; incident reports go out in every mode). EXO-8.1 accepts a certificate-scoped inbound connector. `Get-TPInForcePolicies` applies Strict > Standard > custom by Priority > default and shadows a policy only behind one covering everyone; a preset with unread ATP rules is no longer treated as absent. `AccountEnabled`, `AuditDisabled`, `OAuth2ClientProfileEnabled` and `RestrictDomainsToIPAddresses` keep an unread value as `$null` instead of `$false`, and the AAD-Users collector no longer throws under StrictMode on a Graph user whose `accountEnabled` is null. `Testing/TP.ExoDefenderScanFixes.Tests.ps1` pins each.
- **[Test] `TP.BoolDefault.Tests.ps1` passes again after #272.** #272 changed the `RestrictDomainsToIPAddresses`, `AuditDisabled` and `OAuth2ClientProfileEnabled` collector reads to keep an unread value as `$null`, but left their entries in `tools/bool-default-baseline.json`, which then failed as stale. Its EXO-8.1 certificate-scoping check also read `RequireTls` with `-Default $false`, a new read outside the baseline. The three stale entries are removed (179 entries to 176), and the `RequireTls` read now uses `-Default $null`. The value is compared `-eq $true`, so an unread `RequireTls` still means "not certificate-scoped" and no verdict changes; the old and new expressions agree on every input shape. `TP.ExoDefenderScanFixes.Tests.ps1` adds the two cases the `RequireTls`-plus-certificate-name branch lacked: with `RequireTls` true the connector is certificate-scoped, and with it unread the any-domain concern stands.
- **[Test] The force-push hook has a test suite.** `Testing/TP.ForcePushHook.Tests.ps1` feeds `.claude/hooks/block-force-push-open-pr.py` Bash commands as JSON against a throwaway git repository with a fake `gh` first on `PATH`, and asserts its exit code and the repository and branch it looked up: the force forms, a missing, failing or hung `gh`, `--all`/`--mirror`/`--branches`, `HEAD`/`@` refspecs, a detached HEAD, a named remote or URL, `git -C`, pushes inside subshells and pipelines, unparsable commands, `push.default=upstream`, a fork's parent repository, an earlier `cd`, a `cd` inside a subshell, a `#` in a branch name, the matching refspec `:`, a branch whose name only starts the same as an open PR's, a mirror push with no force flag, a wildcard refspec, a shell variable as the branch, an inline `-c` push URL, git by its full path, a line continuation, a redirection, bash -c, eval, a configured + push refspec, a mirror remote, --repo, a nested push beside a parsed one, `--git-dir`, a `cd` inside a pipeline, a continuation inside a word, a descriptor duplication, a branch switch or rename before an implicit push, a `GIT_DIR=` assignment, a `git remote set-url` before the push, a `heads/` short name, an abbreviated `--mirror`, a branch literally named `heads/<name>`, an unforced push after `git config`, an exported `GIT_DIR`, a brace expansion, a plain push with `GIT_DIR` set, a mirror push inside `bash -c`, a push after `push -u`, a `?` pattern, a `cd` inside an `if` block, a URL rewrite, a mirror behind a push option value, a `--config-env` override, a descriptor redirection such as `2>`, a `cd` after `&&`, a mirror remote set to `1`, an inline `-c` mirror, a push option with a separate value, a shell comment, a refspec the remote maps elsewhere, the remote the current branch tracks, a paged search, an open PR from another fork, a deleted head fork, and a separate push URL. The hook's first version failed open in four of these cases and only a review caught them. The hook reads `TP_HOOK_TIMEOUT` so the hang case runs in a second.
- **[Docs] Control counts are checked in every current-state doc, and CLAUDE.md carries pointers instead of counts.** Adding one control meant hand-editing the total in about a dozen Markdown files, and `TP.DocAccuracy.Tests.ps1` checked only README.md and CLAUDE.md. It now checks total-control and `(WL, n)` claims in README.md, CLAUDE.md, `docs/agent/*.md`, `docs/WHAT-CAN-I-RUN.md` and `docs/TP-BENCHMARK-MAP.md` (whose mapped and unmapped counts must add up to the catalog), skipping lines that carry a `YYYY-MM-DD` date as dated records. CLAUDE.md no longer states the control, per-workload, severity or scope counts; the StrictMode, assignment-trap, variable-case and spelling rules moved to `docs/agent/powershell-standards.md` and the Graph scope list to `docs/agent/collection-and-evaluation.md`, each behind a pointer. No behavior change.
- **[Test] `Apply-TPBaseline.ps1` dispatch is pinned to the `Apply-TP*.ps1` file names.** `Testing/TP.ApplyDispatcher.Tests.ps1` fails if the loader or the Authenticode pre-check filters on a pattern that matches no file in `Apply/`, the regression #268 fixed (the filter still read `Apply-NRG*.ps1` after every file was renamed `Apply-TP*.ps1`).
- **[Fix] Apply-TPBaseline loads its Apply scripts again, and its CA policies are named `TP-*` (#260).** The entry point looked for `Apply/Apply-NRG*.ps1` after the files were renamed `Apply-TP*.ps1`, so it loaded none and every control ended as a dispatch error; it also never loaded `Get-TPNestedProperty`, which the AAD Apply functions call. New Conditional Access policies are created as `TP-Require-MFA-All-Users` and `TP-Block-Legacy-Authentication`. An existing policy of the same shape under `TP-*` or the legacy `NRG-*` prefix counts as already present: the run reports `AlreadyCompliant`, prints the policy it found and creates no duplicate. Both prefixes live in one definition, `Lib/Get-TPApplyPolicyName.ps1`. `Testing/TP.ApplyPolicyNames.Tests.ps1` runs the real entry point against a stub Graph module.
- **[Tooling] CI no longer re-runs on every merge to main.** `ci.yml` ran in full on the pull request and again on the merge commit, which doubled its Actions minutes (about 2,800 of TenantPosture's 3,750 in November 2026, on a private repository with a capped allowance). The `push: main` trigger is replaced by a weekly scheduled run on main; pull requests and manual runs are unchanged. A commit pushed straight to main is no longer checked until the weekly run or a manual one.
- **[Fix] A failed or partial collection makes the maturity label provisional (#298).** `EvidenceComplete` looked only at findings, so a run whose Conditional Access read was refused could print an unqualified tier when every finding still had a verdict. `Get-TPMaturityTier` now takes the run's coverage and raw data: a coverage family recorded `Failed` or `Partial`, or a `SectionStatus` that is `Failed` or `Truncated`, sets `EvidenceComplete` false, labels the tier `(provisional: evidence incomplete)`, lists the collections in the new `IncompleteCollectors` field and names them in `Qualification`. `Skipped`, `NotCollected` and `NotRun` do not count. A replayed results file without coverage is unchanged. Score and tier are unchanged. Invariant 4 of `TP.GoldenReport.Tests.ps1` is no longer marked as a known defect and passes.
- **[Fix] Nine controls now state what they observed on every verdict, and a new verdict cannot leave it blank (#297).** AAD-1.5, AAD-2.2, AAD-3.2, AAD-9.2, AAD-10.1, AAD-11.2, AAD-11.5, AAD-12.2 and AAD-12.4 emitted Satisfied or Gap findings with no CurrentValue, so the report showed a verdict with no evidence beside it. Each now passes the observed value (for example `0 named locations defined`, `Enabled: FIDO2 / passkeys`, `0 tenant-wide consent grants`), and the Gap branches also state the required value. No verdict changed. `Testing/TP.CurrentValue.Tests.ps1` scans every `Add-TPFinding` in `Evaluators/` with an AST and fails on a Satisfied, Partial or Gap call that passes no `-CurrentValue` and is not in `tools/currentvalue-baseline.json`; an entry nothing matches fails as stale. The baseline is seeded with the 115 remaining sites (109 entries), each marked unreviewed. The golden report's invariant 3 now passes, and its known-defect marker is removed.
- **[Fix] The console summary and the JSON maturity counts use the assessment scope's totals (#296).** The console printed `Not Applicable` and `Total N scored (M reported)` from the coverage helper, which counts finding IDs that are not baseline controls (the `DEV-*` endpoint checks) and folds linked controls, so a run whose HTML header said 254 controls with 236 not scored printed 281 and 263 on the console and in `Metadata.Maturity.Total`/`NotApplicable`. Both now come from `Get-TPAssessmentScope`, called with the arguments the HTML header uses. The console prints `Total <n> controls`, and when the finding count differs it prints it on its own line labeled as findings. The score, its denominator and `Maturity.ScoredControls` are unchanged. Invariant 2 of `TP.GoldenReport.Tests.ps1` was skipped as a known defect before and passes now.
- **[Fix] The HTML summary no longer reads "Critical Risk ... Gaps 12" when one Critical gap exists (#295).** The first count row beside the posture pill showed every Gap control, so a report with one Critical-severity Gap read as twelve critical gaps. The summary now shows a "Critical gaps" row (Critical-severity Gap controls only, from the same worst-state-per-control set as the score and the severity pills) above an "All gaps" row. No score or finding changes. The golden-report test's invariant 1 is no longer marked as a known defect and passes.
- **[Test] Golden report: a fictional tenant run end to end against the four credibility invariants (#294).** `Testing/TP.GoldenReport.Tests.ps1` runs the real `Invoke-TPAssessment.ps1 -AllFiles` in a child process against stub Graph, Exchange and Teams modules that answer with raw API shapes only (tenant `golden.example`: one Business Premium SKU, user consent to any app, weak smart lockout, the Conditional Access read refused with 403, a partial Copilot read, five workloads skipped by flag). It checks that every count the HTML summary labels Critical equals the Critical-severity Gap controls (#295), that scored, not-scored and total counts agree on the HTML header, the console and the JSON and equal `Get-TPAssessmentScope` (#296), that no Satisfied, Partial or Gap finding has a blank CurrentValue (#297), and that a failed or partial collector makes `EvidenceComplete` false and the maturity label provisional (#298). All four are red today; each is listed in the test's `\$script:KnownDefects` with its ticket and reports as Skipped with that link (Pester 6 has no Pending result). A listed invariant that starts passing fails the test, so the fixing change removes its marker.
- **[Tooling] Agents cannot force-push a branch that carries an open pull request.** A `PreToolUse` hook (`.claude/settings.json`, `.claude/hooks/block-force-push-open-pr.py`) blocks `git push --force`/`--force-with-lease`/`-f`/`+refspec` when the target branch is the head of an open PR, and when that cannot be checked. An agent reset a session branch to main and force-pushed it while it still carried an open PR, replacing that PR's commits; `--force-with-lease` did not stop it because it knows nothing about PRs. The hook follows an earlier `cd` in the same command (a `cd` inside a subshell ends with it), keeps a `#` inside a branch name, refuses the matching refspec `:`, a wildcard refspec, a shell expansion in a push argument, an inline `-c` or `--config-env` that changes remote, branch or push configuration, a push option whose value hides a configured mirror or `+` refspec, git called by its full path, a backslash-newline continuation, a forced push behind a redirection, `bash -c` or `eval`, a configured `+` push refspec or mirror remote, a `--repo` destination, a nested push beside a parsed one, `--git-dir` or `--work-tree`, an inline `-c` that forces a push with no force flag, a push option whose value could be read as a refspec, a shell comment, a refspec the remote maps elsewhere, a `cd` inside a pipeline or after `&&`/`||`, a descriptor-numbered redirection such as `2>`, a mirror remote set to any git true value (`1`, `yes`, `on`), a continuation inside a word, a descriptor duplication such as `2>&1`, a `git switch`, `checkout`, `branch -m` or other HEAD-moving git command earlier in the command, a `GIT_DIR=` or other `GIT_*` assignment before git, an earlier `git remote` or `git config` in the command, a short destination such as `heads/<branch>`, an abbreviated option such as `--mir`, a `--repo=` destination configured as a mirror, a branch literally named `heads/<name>`, an unforced push after a `git config` that turns on mirroring, an `export GIT_DIR=` earlier in the command, a brace expansion such as `{scratch,feature}`, a plain push from a repository the hook could not resolve, a `--mirror` push inside `bash -c`, a push after an earlier `push -u` in the same command, a `?`, `[...]` or file-matching `*` pattern, a push from a repository whose only remote is not `origin`, a `cd` inside an `if`, loop or `{ }` block, a URL rewritten by `url.*.insteadOf`, and a mirror push (which force-updates without a force flag), resolves the remote the current branch pushes to when none is named, reads every page of the open-PR search, compares head branch and head repository exactly, checks the remote's push URL, not its fetch URL, reads single-valued settings (`push.default`, `remote.pushDefault`, `branch.<b>.merge`) the way git does, with the most local value winning, rejects a shell expansion before any configured-forcing lookup, and pins every `gh api` call to github.com so a `GH_HOST` set to another server cannot answer the open-PR check. Git aliases and `-c include.path=` remain unhandled (tracked separately).
- **[Tooling] `tools/Invoke-TPTestGate.ps1 -Path a,b` works through `pwsh -File`.** `-File` delivers the list as the single string `a,b`, which resolved to no file and failed the gate at the parse scan. The gate now splits comma-joined paths.
- **[Test] A `.claude/` path the repository names must be tracked.** `.gitignore` ignores `.claude/*` and re-includes reviewed paths by name, so `git add` skips a new hook or skill with only a hint. `Testing/TP.ClaudeFilesTracked.Tests.ps1` fails when a tracked file (or `.claude/settings.json`) names a `.claude/` path absent from `git ls-files`. `docs/agent/ci-security.md` now says to chain `git add`/`commit`/`push` with `&&` and to confirm the pushed SHA on the remote.
- **[Test] A boolean default on a field read is now held to a reviewed baseline.** `Get-TPObjectField ... -Default $false` (or `$true`) turns a field Graph or Exchange did not return into a value, and when that value is the passing one the control reports Satisfied on evidence it never saw (for example `AuditDisabled` in the Exchange collector). `Testing/TP.BoolDefault.Tests.ps1` scans `Collectors/` and `Evaluators/` for `-Default $true`/`-Default $false` and fails on any read not in `tools/bool-default-baseline.json`; an entry nothing matches fails as stale. The baseline is seeded with the 191 reads (179 entries) present today, each marked unreviewed, so this stops new ones and makes burning down the existing ones tracked work. No verdict changes.
- **[Fix] AAD-11.6 no longer passes, and AAD-6.3 no longer fails, on a policy flag Graph did not return.** The AAD collectors cast several flags to `[bool]` with a default. An omitted `crossTenantAccessPolicy/default` `inboundTrust` read as "trusts nothing" and scored AAD-11.6 Satisfied, which is a false pass on a High control. An omitted `adminConsentRequestPolicy.isEnabled` scored AAD-6.3 a Gap. In PIM role policies, an approval rule without `setting.isApprovalRequired`, or an authentication-context rule without `isEnabled`, read as "off". The collectors now keep each value as returned, with `$null` when it is omitted. These values are `inboundTrust` (all three), `isServiceDefault`, both `isEnabled` consent flags, PIM `RequiresApproval` and `AuthContextEnabled`. `RequiresMFA` is `$null` when MFA is not on through the enablement rule and the context flag is unknown. AAD-11.6 is a Gap if either trust is `true`, Satisfied only when both are returned `false`, and otherwise not assessed. AAD-6.3 judges only a real boolean. AAD-3.3 and AAD-3.5 already treated a `$null` PIM value as unknown. `Testing/TP.UnreadPolicyFlags.Tests.ps1` drives the real collectors and evaluators over raw Graph shapes.
- **[Fix] AAD-6.1 no longer scores a Gap for an app-registration setting it did not read.** Both collectors that read `authorizationPolicy` (`AAD-IdentityGovernance` and `AAD-AuthPolicies`) cast `defaultUserRolePermissions.allowedToCreateApps` to `[bool]` with a default of `$true`, so a response that omitted it scored a High Gap and the evaluator's "neither source returned it" branch could never run. The collectors now keep every `defaultUserRolePermissions` field, `allowedToSignUpEmailBasedSubscriptions` and `allowedToUseSSPR` as returned (`$null` when omitted), and the evaluator judges only a real boolean. `docs/TP-CIS-M365-ALIGNMENT.md` already described this behavior; the code now matches it. `Testing/TP.UserAppCreation.Tests.ps1` drives both real collectors over Graph's documented shape.
- **[Fix] AAD-4.2 no longer scores a tenant-creation setting it did not read.** The identity-governance collector cast `defaultUserRolePermissions.allowedToCreateTenants` to `[bool]` with a default of `$true`, so a response that omitted it scored Partial, and a `$null` in replayed raw data scored Satisfied. The collector now keeps the value as returned, and the evaluator judges only a real boolean: `false` is Satisfied, `true` is a Gap (it is the control's only judged setting, so not Partial; this verdict change raises a previous Partial to a Gap at the control's Medium severity), and anything else is NotApplicable, not assessed. `Testing/TP.TenantCreation.Tests.ps1` drives the real collector over Graph's documented shape. The control's Description, BusinessRisk and Remediation (`Config/controls.json`, `Config/tp-baseline.json`, `baselines/aad.md`) no longer say MSOL PowerShell is blocked: the evaluator stopped judging `blockMsolPowerShell` when Microsoft retired the MSOnline module, so the text described a check the tool does not run.
- **[Feature] AAD-11.10: risky agent identities blocked by Conditional Access (CISA SCuBA MS.AAD.9.1v1).** Satisfied only for an enabled policy that targets all agent identities (`includeAgentIdServicePrincipals` = `All`), all resources (or `AllAgentIdResources`), all client app types, agent risk High and grant Block, the rule ScubaGear 2.0.0 checks (`AIAgentsBaseCheck`); report-only is Partial, selected agents or resources are a Gap, excluded agent identities are named on the finding. The beta Conditional Access read now carries the agent include/exclude lists; a results file from before them, or a beta read that did not complete, is not assessed. Gated on Agent 365 plus Entra ID P2. Relation to ScubaGear is Partial (exclusions named rather than failed; report-only Partial rather than failed). Controls 253 → 254 (AAD 68, High 106). The CA facts snapshot was regenerated after confirming no existing finding moved. Graph property names follow ScubaGear and are not yet confirmed on a live tenant.

- **[Security] The compliance matrix workbook is written owner-only, and every sensitive file is created owner-only on Linux/macOS.** `Publish-TPComplianceMatrix` let openpyxl create the `.xlsx` itself, so the file took the output folder's inherited permissions (0644 under the usual umask, the folder's inherited ACL on Windows) and followed a link planted at its path. Another local account could read every finding's Detail and CurrentValue until `Invoke-TPAssessment.ps1` applied `Set-TPSensitiveFileAcl` afterward, and a direct caller of the exported publisher got no later call at all. Python now returns the workbook on stdout and the publisher writes it through `Set-TPSensitiveFileContent`. A failed write still warns and returns as it did before; it does not throw. A bare file name still lands in PowerShell's current folder. `TP.ComplianceMatrix.Tests.ps1` reads the permissions back as the publisher returns. `Set-TPSensitiveFileContent` itself created its temp file at 0644 on Linux/macOS (pwsh 7.3 and later) and narrowed it by fchmod only afterward, so a descriptor another local account opened in that window kept reading what was written next; it now creates the file 0600 (`FileStreamOptions.UnixCreateMode`), which covers every output the writer produces, and `TP.SensitiveFileWriter.Tests.ps1` stubs the fchmod and reads the mode back. The NIST matrix and SSP workbooks and the two questionnaire PDFs still let Python create the file: each publisher calls `Set-TPSensitiveFileAcl` on it right after Python returns, so the file exists at the folder's inherited permissions until then, and a link planted at its path is followed.

- **[Security] Four deliverables escape values a replayed or attacker-controlled input can set.** The Email-IR Markdown runbook built its containment step 4 by stripping tags from the HTML body and decoding the entities, which turned an attacker-named inbox rule back into live Markdown or HTML; step 4 is now built from the raw rule fields, with the rule name and reason passed through `ConvertTo-TPMarkdownSafe`. The SSP questionnaire and the manual-review questionnaire wrote `Metadata['Date']` into their HTML unescaped, and the report site's Limitations list escaped only `&` in control IDs; all three now go through `ConvertTo-TPHtmlSafe`. Output for ordinary input is unchanged. Regression tests in `TP.MarkdownSafe`, `TP.SSPQuestionnaire`, `TP.ManualReviewQuestionnaire` and `TP.ReportSite` feed each sink a payload.

- **[Refactor] Conditional Access policy facts are read in one module.** `Lib/Get-TPCAPolicyFacts.ps1` now holds the primitive readings of a Conditional Access policy: `Get-TPCAGrantAlternatives`, `Test-TPCAGrantRequires`, `Test-TPCAAllUsers`, `Test-TPCAAllApps`, `Get-TPCAAllClientAppTypes` and `Get-TPCASignInFrequencyEveryTime` moved there unchanged from `Evaluators/Test-TPControl-AAD.ps1`, and new readers for the state, built-in and custom grant controls, included users, roles and resources, excluded roles, client app types and risk levels replace the Conditional Access checklist's private scriptblocks. The generic `Test-TPFieldPresent` moved to `Lib/Get-TPObjectField.ps1`. Judgments did not move: the checklist still judges the way Maester does, and no new function is exported. No verdict changed: `TP.CAFactsRegression.Tests.ps1` runs every Conditional Access-dependent evaluator and the checklist over 741 generated tenants and matches a snapshot captured before the move (16,302 findings by ControlId, State and Detail; 24,453 checklist rows), and the findings and checklist rows produced by the existing Conditional Access suites were compared line for line before and after with no difference.

- **[Security] A tracked file that looks like client data fails CI (`tools/Test-TPNoClientData.ps1`, `Testing/TP.NoClientData.Tests.ps1`).** Real client assessment output and real client domains and staff mailboxes were once committed to this public repository and stayed in its history for months; Gitleaks finds secrets, not client data. Over `git ls-files` only, the check fails on an `output/` folder anywhere in a path, the tool's own output names (`*-results.json`, `*-email-results.json`, `*-signin-triage.*`, `*-email-incident.*`, `batch-summary-*.md`) and `*.pfx`/`*.pem`, and on any e-mail domain or `*.onmicrosoft.com` tenant name in a text file that is not reserved (`.example`, `.test`, `.invalid`, `.localhost`, `.tld`, `example.com/.net/.org`), not a known service address, and not reviewed into `tools/client-data-baseline.json` with a reason (46 fixture domains seeded; a stale entry fails). Run it locally before committing; it prints `file:line` and exits 1 on a finding.

- **[Feature] Account lifecycle (joiner-mover-leaver v1).** A view, not scored controls: no new control, no finding and no score change (the control counts are unchanged). From data the run already reads it names disabled accounts that still hold a license (L1), an admin role, permanent or eligible (L2, a group-held role counted with its members not resolved) or mailbox forwarding (L3), enabled member accounts with no sign-in in 35 days (L4, AAD-12.3's read; guests out of scope; NotRead without signInActivity licensing), and licenses (D1) and admin roles (D2) assigned directly to a person rather than through a group. The AAD-Users read now selects `licenseAssignmentStates` (User.Read.All, already held) and keeps only the SKU ids by assignment source, never the group id; an older results file is NotRead for D1. Each check is Named, None found (a complete read, covering only what was read), Not established or Not read with the reason, with up to 25 accounts and the total. Computed on both entry-point paths into the results JSON as `AccountLifecycle`, shown as its own section in the client security review (display name and UPN only, the review's one deliberate exception to naming no accounts), and written as `<base>-account-lifecycle.html` / `.md` with the new `-AccountLifecycle` switch or `-AllFiles`. `Testing/TP.AccountLifecycle.Tests.ps1` pins it.

- **[Docs] Agent setup and a project glossary.** `docs/agents/` records the issue tracker (GitHub Issues, with a rule that no client data goes in an issue), the five triage labels and the domain-doc layout, and CLAUDE.md points to them under "Agent skills". `GLOSSARY.md` defines the verdict vocabulary (verdict, no verdict and its reasons, not assessed, not verified, not run) and the post-evaluation terms (adjustment, selection, approved exclusion, approved exception, disposition).

- **[Docs] `CLAUDE.md` is split into a short always-loaded core and topic docs under `docs/agent/`.** The core
  keeps what the tool is, the counts the doc-accuracy suites pin, ten named honesty principles, the coding standards,
  the security requirements and a topic map whose lines name the change that should send an agent to each doc; every
  other rule moved verbatim to one of sixteen topic docs, so no rule, owner decision or reason was dropped. Fixed while
  moving: the data flow named a `Get-TPBaselineTier` function that does not exist (the score is `Get-TPCoverageScore`
  over `Get-TPScoringFindings`, the label `Get-TPMaturityTier`, the baseline `Get-TPBaselineCompliance`); the file
  inventories of `Lib/`, `Collectors/`, `Evaluators/` and `Publishers/` are replaced by each folder's role; the
  duplicated "Intune: existence is not enforcement" paragraph is kept once; and the endpoint compliance script is
  described as run locally by an administrator in an elevated session, not RMM-deployed. Incident notes taken out of
  the rule text (the rules stay):
  - The sign-in evidence read ran unbounded for 15 minutes on the 2026-10-30 live run, which is why it has a time budget.
  - DEF-4.4 and PVW-4.1 had each been filed as manual for about a year although the deciding fact was readable.
  - The Teams-last connection order was found on the first MSI-build live run (2026-09-29).
  - The handle-based sensitive file writer first failed on a live Windows run before any Windows CI job ran it, and
    the output-folder probe followed a 2026-10-15 live run on an exFAT drive that collected for six minutes and wrote
    nothing.
  - The test gate's origin: a merge resolution dropped one closing brace in `TP.IdentityTruth.Tests.ps1`, the local
    check read `FailedCount` 0 and approved it, and Pester on main then failed at parse.
  - The EXO recipient resolver had left one deleted mailbox "not assessed" for months, and the 2026-10-15 live run
    left two orphaned rules not assessed through module 3.x's blank-type not-found message.
  - DEF-5.1: scoring the empty expiration date had made every tenant with a phishing-simulation spoof allow a High Gap
    (2026-10-15 live run).
  - The `${id}?` trap was found in the consented-app lookup, which reported every app unnamed.
  - Review and scan labels dropped from rule leads: the 2026-10-09 web audit (Pode answering on its own), the
    2026-10-11 client-app-type review, the 2026-10-13 scan (`EscMd` drift, questionnaire PDF), the 2026-10-15
    device-compliance review. The ZAP job's first CI run judged with three rules the image never raised offline, and
    Trivy's first run made the image drop root (DS-0002); OSV-Scanner's first run is recorded under its own entry.
  - The DNS probe-target fallback followed the 2026-10-15 live run, and the test gate followed CI runs 554 and 556
    (2026-10-15), already recorded in this file.

- **What the post-evaluation passes did is read in one place (`Lib/Get-TPFindingAdjustment.ps1`).** License gating,
  the EDR and awareness declarations and the emergency-access approval record their work in the finding's Detail, and
  ten readers matched that prose with their own regexes: some on "upgrade opportunity", two on the full marker, one
  through a variable that might not exist. The scope classifier, the control status, the report site, the HTML report's
  license section, the baseline view, the onboarding report, the Security Defaults check and the approval and awareness
  passes now ask `Get-TPFindingAdjustment`, and a test fails on any other module file that matches the markers itself.
  The Detail text is unchanged and stays the record. Two readings changed: the awareness pass now reads a gated
  evaluator detail that spans lines whole (its regex lacked the single-line flag, so such a finding kept the license
  marker inside the declaration, which its own rule forbids), and the control status recognizes the EDR declaration
  only at the start of the Detail, where the pass writes it. The baseline view and the onboarding report matched the
  full marker and now match "upgrade opportunity" like the rest; every writer uses the full marker, so no finding moves.
  One function added to the export list (516).
- **The post-evaluation passes run in one place (`Lib/Invoke-TPPostEvaluation.ps1`).** After the evaluators, the
  entry point runs the third-party EDR declaration, the awareness declaration, the emergency-access approval, license
  gating and (on a partial run) the selection filter. The order matters (a declared product must not be pitched the
  license it replaces; an approval unwraps a gated finding before gating runs again; unselected findings go last),
  and it was written out twice, once for a live run and once for `-FromResults`, held only by comments, and the two
  copies had already drifted in how they passed findings. Both paths now call `Invoke-TPPostEvaluation`, which
  returns the counts and the sentences the entry point prints. No pass changed and no verdict changes; the console
  lines are the same. `TP.LicenseGating.Tests.ps1` pins the order with every pass mocked, and fails if the entry
  point calls a pass directly; the call-order tests in the EDR, awareness, emergency-access and baseline suites now
  read the pipeline. One function added to the export list (515).
- **One export list (`TenantPosture.psd1`, `TenantPosture.psm1`).** The psm1 carried its own copy of the manifest's
  `FunctionsToExport` (`$script:ExportedFunctions = @(...)`), so every new function was added in two files and a test
  compared the two. The psm1 now reads the manifest's list at import (`Import-PowerShellDataFile`, data only) and
  passes it to `Export-ModuleMember`; a function is exported by adding it to the psd1 alone. Importing the psm1
  directly (as the tests and standalone scripts do) exports exactly the manifest's list, as before.
  `TP.ExportSync.Tests.ps1` now pins that the psm1 reads the manifest and lists no name itself, that no other file
  carries a copy, and that a direct import exports the manifest's list; its duplicate, defined, Verb-Noun and README
  count checks stay. `tools/Sync-ExportedFunctions.ps1 -Validate` checks the same things; its `-Fix` mode, which
  rewrote the psd1 from the psm1's copy, is gone with the copy.
- **[Security] The certificate probe's TLS handshake has a deadline (`Collectors/DNS/Invoke-TPCollectDNSEmailRecords.ps1`).**
  The DNS collector connects to port 443 on `autodiscover.<domain>` and on the first MX host to read the certificate
  for DNS-2.3. Only the connect was bounded (5 s); the handshake was the synchronous `SslStream.AuthenticateAsClient`,
  which has no timeout, so a host named by the assessed tenant's DNS that accepted the connection and then sent
  nothing held the collector for as long as it liked, and in a batch run every client after it. The handshake now
  goes through `Get-TPBoundedTlsStream`: one 5-second deadline over the whole handshake, not a per-read socket
  timeout, which a server sending one byte at a time never reaches. At the deadline the socket is closed and the host
  is recorded as `TLS handshake timed out after 5 s`, which DNS-2.3 reports as a probe error (not assessed), as it
  does a connect timeout. A host that takes longer than 5 seconds to complete the handshake is therefore no longer
  read. Other handshake errors now name `EndAuthenticateAsClient` where they named `AuthenticateAsClient`; the
  certificate fields are unchanged. The per-domain time budget is still checked between steps, not inside one; the
  TLS step now takes at most 20 seconds per domain (two hosts, 5 s to connect and 5 s for the handshake each).
  A failed probe (connect timeout, handshake timeout or error) is now also listed in the domain's `Errors`, as a
  refused target already was; it is not registered as a run exception, since a mail host that does not answer on
  443 is ordinary and a registered exception makes the run exit as a partial collection.
  `TP.NetworkParsers.Tests.ps1` drives the helper against a silent server, a trickling server and a TLS server with
  a certificate nobody would trust, all on loopback, and fails any TLS client handshake started outside the helper.
  Found by a code scan; run on PowerShell 7.5.4 on Linux, not on 7.6 or Windows.
- **[Security] A refused probe target is reported without the address it resolved to, or its range
  (`Lib/Test-TPPublicAddress.ps1`, `Collectors/DNS/Invoke-TPCollectDNSEmailRecords.ps1`).** When the probe guard
  refused the MTA-STS policy host, `autodiscover.<domain>` or the MX host because its name resolved to an address
  that is not globally routable, the reason read "address 10.1.2.3 is RFC 1918 10/8". The collector stored it in the
  per-domain `Errors`, `MTASTS.PolicyFetchError` and `TLSCerts.<role>.Error`, and DNS-1.4 and DNS-2.3 printed it, so
  the results JSON and the reports of the assessed tenant carried an address from the operator's own network
  whenever the workstation's resolver answered a tenant-chosen name with one (split-horizon DNS, a hosts entry).
  `Test-TPGloballyRoutableAddress` now returns the name of the range as its `Reason` ("RFC 1918 10/8",
  "NAT64 (64:ff9b::/96) carrying RFC 1918 10/8"), and the guard's refusal is one fixed sentence, "resolves to an
  address that is not publicly routable"; the address and the range are written to the verbose stream only
  (`-Verbose`), because the range says which of the operator's networks a guessed name sits in. A refused name can
  still be told from one that does not resolve at all, so the report still shows that the name exists on the
  operator's resolver. Which
  targets are refused is unchanged. Two range labels no longer hold a literal address ("the IPv6 unspecified
  address"; the 192.88.99/24 label). A script that parsed the old `Reason` text needs the new wording. A results
  file written before this change keeps what it recorded, and `-FromResults` reprints it: run the assessment again
  where that matters. Tests drive the real guard and the real collector with the workstation resolver stood in for
  and search the raw data, exceptions, coverage and every DNS finding for the addresses. Found by a code scan; the
  suite ran on PowerShell 7.5.4 on Linux, not on 7.6 or Windows.
- **[Security] The web GUI is a viewer only, and answers to no name but its own (`Lib/Start-TPWebServer.ps1`,
  `Lib/Test-TPWebRequestAllowed.ps1`, `Lib/Get-TPWebApiError.ps1`, `Web/`).** Two features were removed to cut what
  the loopback socket exposes. **Scan launch:** `POST /api/scan` started an assessment (a child process and a tenant
  sign-in) from an HTTP request, `GET /api/scan/<id>/status` reported on it, and `GET /api/clients` fed the picker;
  all three routes, the scan form, the client list and the progress panel are gone. Every named route is now a GET,
  none starts a process, and `-Web` lists past runs and shows their reports. Run an assessment from the command line
  (`Invoke-TPAssessment.ps1`, `Invoke-TPBatchAssessment.ps1`); nothing else about a run changes, and runs an earlier
  GUI started are still listed. **`-AllowedHost`:** the `Start-TPWebServer` parameter that added Host names for a port
  forward or tunnel is gone, so the server answers only to `127.0.0.1:<port>` and `localhost:<port>`; passing it is
  now a parameter error. The error codes `DomainRequired`, `InvalidDomain` and `UnknownRunId` went with the routes
  that returned them. The request policy keeps its rule for non-GET requests, for any write route added later. The
  active ZAP scan no longer excludes any route. Tests pin the exact route list, each route's method, and the absence
  of process, job and write commands in every route body. Not run here: the real-server tests, which need Pode and
  run in the Windows CI job.

- **[Security] MCP server: invisible tag characters no longer reach the AI client (`Mcp/Protect-TPMcpOutput.ps1`).**
  The output filter removed format characters with `\p{Cf}`, which a .NET regex applies to UTF-16 code units, so a
  format character above the Basic Multilingual Plane passed through: the Unicode tag block (U+E0000 to U+E007F) can
  spell text a person does not see and a model reads, and a tenant-chosen name (an app, group, policy or inbox rule)
  could carry it into an answer. Dictionary keys were not filtered at all. `Remove-TPMcpFormatCharacters` now strips
  by code point (`\p{Cf}`, the tag block, the other format characters above the plane and any unpaired surrogate
  half) from returned text, keys and learned identity names. Variation selectors are not format characters and still
  pass. Two keys that differ only by an invisible character now merge, the later value kept. Found by a code scan;
  the suite ran on PowerShell 7.5.4 on Linux, not on 7.6 or Windows.

- **[Docs] Stale figures corrected.** The operational-impact catalog covers 253 controls, not 230 (`README.md`,
  `CLAUDE.md`); `controls.json` holds 253 tenant controls, not 202 (`CLAUDE.md`, `docs/WHAT-CAN-I-RUN.md`);
  `CLAUDE.md` no longer gives an entry-point count, a per-file evaluator count or "7 publishers" that the code
  outgrew; and the README's License section says the project is not accepting outside contributions at this time,
  matching the maintainer guide. No code changed.

- **[Docs] Maintainer guide, roadmap, and a vendor-evidence reference for Copilot in a government cloud.**
  `CONTRIBUTING.md` is rewritten as a maintainer guide that matches the code (it named paths and a function that no
  longer exist): ground rules, setup without a tenant, the four checks to run, and current steps for adding a control
  or a citation. It states that the project is not accepting outside contributions at this time, that nothing
  committed may carry tenant data, client names, credentials, results files or vendor documents, and that validation
  against a real tenant is maintainer-only. `docs/ROADMAP.md` lists candidate areas, with undecided policy marked
  pending owner decision. `docs/TP-COPILOT-VENDOR-EVIDENCE.md` describes, from public Microsoft and government pages
  only, what FedRAMP authorization records, an SSDF attestation letter and Microsoft's DPIA guidance establish and
  what none of them establishes for a specific tenant. No code changed.
- **[Client] AI use readiness review: the Copilot gate needs a recorded approval and complete evidence
  (`Lib/Get-TPStandards.ps1`, `Lib/Get-TPAiUseReview.ps1`, `Config/tp-standards.json`, `Config/ai-use-review.json`).**
  `CopilotReadinessBlockers` now gates only when its node records `ApprovedBy` and a `yyyy-MM-dd` `ApprovedDate` that is a real date no later than today, like
  the Intune baselines; a populated list without one is a proposal (`CopilotReadinessBlockersProposed`), and the page
  prints no verdict instead of calling it the practice's approved standard. The no-verdict summary names the cause
  (proposed, standards file unreadable, or no list). A Satisfied control is no longer a pass when any of several
  collectors it depends on (`AAD-1.2`: `AAD-CAPolicies,AAD-AuthPolicies`) did not complete, when its collector's
  RawData records `Success = false`, or when coverage reads `NotCollected`. The not-checked note on Copilot retention
  no longer contradicts PPL-3.5. The blocker-list test reads the standards file instead of pinning ten ids. No blocker
  list, verdict rule (Partial still blocks) or freshness window changed.
- **[Client] AI use readiness review: Copilot deployment gate and named accounts (`Lib/Get-TPAiUseReview.ps1`,
  `Config/ai-use-review.json` v1.1, `Config/tp-standards.json`).** The review now prints a technical gate over the
  controls approved as blockers (`CopilotReadinessBlockers`, ten controls proposed 2026-11-11 for the owner to confirm):
  a blocker recorded Gap or Partial is "Not ready: blockers found", a blocker with no verdict (no finding, an errored
  check, a failed collector, an unlicensed setting) is "Cannot be determined" and never a pass, and every applicable
  blocker in place is "No blockers found in the controls checked". Each outcome is printed beside what the assessment
  does not read (internal oversharing first), with Microsoft's Zero Trust and deployment guidance as the basis; nothing
  says safe, and an empty list prints no verdict. `New-TPAiUseReview.ps1 -User <upn>` adds, for up to 25 named accounts,
  what each needs before a Copilot license is assigned (account, base licenses by part number for the preparer to
  confirm, Copilot license, MFA registration, non-compliant managed devices), each as met, to add, confirm, not
  established or not read; `Read-TPAiUseUserFacts` (one new export) materializes only the named accounts, and without
  `-User` the page still names nobody.
- **[Client] AI use readiness review (`New-TPAiUseReview.ps1`, `Config/ai-use-review.json`, `Lib/Get-TPAiUseReview.ps1`,
  `Publishers/Publish-TPAiUseReview.ps1`).** A client-facing review written offline from one full-run results file: what
  the assessment observed about Microsoft Copilot entitlement, seats and Copilot Studio agents (every count as a
  complete count, a lower bound, not established or not read; missing inventory is never zero, and the licensing state
  comes from `Get-TPCopilotLicensingState` with the older compatibility counts unread), which of 43 catalog controls
  were recorded in place, which need attention (with the operational impact), which the assessor declared covered by a
  third-party product, which produced no verdict and why (through `Get-TPAssessmentScope` on the saved file, with a
  parity test against the live classifier), five organizational review areas the assessment cannot read ("Not recorded
  in this assessment", suggested roles), and next steps by what each needs. No score; no claim of compliance, safety or
  approval; no finding detail, account, agent or environment name, error text or tenant identifier (`Read-TPAiUseFacts`
  is an allowlist over a bounded `JsonDocument`). Partial, quick and incident-response files are refused; `-HIPAA`
  selects ePHI wording only; `-Pdf` prints through the existing headless printer and a failed print keeps the HTML.
  Four exports added (`Get-TPAiUseReview`, `Publish-TPAiUseReview`, `Read-TPAiUseFacts`, `Get-TPAiUseReviewScope`).
  `TP.AiUseReview.Tests.ps1` pins all of this; runbook `docs/TP-AI-USE-REVIEW.md`.
- **[Fix] A failed Copilot license read is no longer "no Copilot" (D1, `Collectors/AI/Invoke-TPCollectM365Copilot.ps1`,
  `Lib/Get-TPCopilotLicensingState.ps1`, `Evaluators/Test-TPControlCopilot.ps1`).** The collector started
  `CopilotLicensedUserCount` at 0 and kept it when the `subscribedSkus` read failed, so PPL-3.1, PPL-3.2, PPL-3.3
  and PPL-3.5 reported "no Copilot licenses detected" as not applicable to the tenant, and the scope section
  filed them as checked rather than as a collection gap. The two reads now publish `SectionStatus` (`Licensing`,
  `Users`; `Truncated` at the 200-page cap or on a repeated next link) and `SectionErrors`, and every count is a
  measurement in `LicensingMeasurements` with its value, source and completeness (`Complete` / `Incomplete` /
  `NotRead`): recognized SKUs, purchased seats (`prepaidUnits.enabled`), SKU consumed units, enabled members,
  distinct accounts holding a recognized SKU and enabled members holding one. Purchased capacity, per-SKU
  assignments and distinct holders are kept apart: consumed units summed over two SKUs are not a count of
  accounts. Rows read before a mid-enumeration failure are kept as an incomplete count; coverage is `Partial`
  whenever either read is not `Collected`. `Get-TPCopilotLicensingState` derives one state (recognized SKU
  Present / None / Unknown; assignment Assigned / NoneAssigned / Unknown, with the evidence it rests on) and the
  four evaluators share one gate: a license read not collected is not assessed with the recorded reason (a
  collection gap); a read that found no recognized SKU says "no subscription that this tool recognizes as
  Microsoft Copilot", never "no Copilot", with Microsoft's Copilot Chat eligibility stated; "no seat assigned"
  needs an explicit zero from a complete enumeration or from every recognized SKU's consumed units, while a
  positive consumed-unit sum proves seats are assigned even when another recognized SKU omitted its value; a complete
  enumeration finding no holder beside consumed seats is a disagreement and not assessed. PPL-3.3's share is
  computed only when both counts are complete, from one population, and a zero denominator is not assessed.
  **The population is corrected, so PPL-3.3 verdicts can change** even though the 95% threshold and the
  Satisfied/Partial policy are not changed: the numerator was every account holding a recognized SKU (guests
  and disabled accounts included, a row Graph repeated counted twice) or, when that count was zero, the SKUs'
  summed consumed units, over enabled non-guest accounts; it is now enabled members holding a seat over enabled
  members, each account once by object id. A tenant with 8 of 10 enabled members licensed plus 2 disabled
  holders and a guest holder read 11 of 10 (Partial) and now reads 8 of 10 (Satisfied). A row with no id, or an
  account whose `accountEnabled` was not returned, is left out and makes the counts it could belong to
  incomplete, so there is no ratio. An older results file
  without the status keeps a positive recorded count as an observation of unknown completeness; a recorded zero
  or SKU rows without consumed seats are not assessed, never "no Copilot", and a stored row counts as Copilot
  evidence only when its part number matches the collector's rule (`Get-TPCopilotSkuPartNumberPattern`, now one
  copy): a bare string such as `SPB` or a row naming another product proves nothing. **Compatibility:**
  `CopilotLicensedUserCount` is now the number of distinct accounts holding a recognized SKU and
  `TotalUserCount` the enabled members, each set only from a complete enumeration and `$null` otherwise; a
  `LicensedSkus` row's `PrepaidUnits` / `ConsumedUnits` is `$null` when Graph did not return it. No evaluator
  reads the two compatibility counts. The SKU recognition rule is unchanged and still unconfirmed on a live
  tenant. `TP.CopilotLicensing.Tests.ps1` drives the real collector against mocked Graph responses.

- **[Security] pypdf 6.21.4.** The questionnaire importers' PDF reader moves from 6.21.2 to 6.21.4, which fixes
  seven High advisories published on 2026-10-30 (GHSA-42gh-23hr-vphw, GHSA-4vqv-7265-gm2w, GHSA-5849-834g-hvw5,
  GHSA-62m5-6wh8-28x7, GHSA-cggf-277g-3q54, GHSA-mfr5-77xh-9j7h, GHSA-x3rh-gjgm-fmqc): long runtimes, large memory use
  and infinite loops while parsing a crafted PDF. The importers read client-returned questionnaire PDFs, which are
  untrusted; their 60-second watchdog and 32 MB file cap limit the damage, but memory is not bounded on Windows. Every
  pin moves at once, as `TP.RuntimePins` requires: `.github/runtime-pdf-requirements.txt` (both hashes taken from
  PyPI and checked by installing the file with `--require-hashes`), `tools/Generate-SBOM.ps1`,
  `docs/security/SBOM.md` and `CLAUDE.md`. 6.21.4 declares the same dependencies as 6.21.2 (`typing_extensions`
  below Python 3.11). `Install-TPPrerequisites.ps1` replaces a present pypdf of any other version with the pinned
  one on its next run. The importer round trip (a fillable questionnaire written with reportlab, filled, then read
  back) was run locally against 6.21.4, and OSV-Scanner reports no known vulnerability in the pinned packages after
  the bump; no CI job installs the pinned file, so CI does not exercise a real pypdf.

- **[CI] OSV-Scanner checks the pinned Python packages against the OSV database
  (`.github/workflows/osv-scanner.yml`).** Dependency Review judges only what a pull request changes, so an
  advisory published later against a version already pinned was never reported. The new job scans every
  `*requirements*.txt` in the repository on a change to one and weekly with none, from the image pinned by tag
  and digest in `.github/scanners/osv/Dockerfile` (Dependabot's docker ecosystem keeps it current). It fails on
  any finding and on a scan that found no package, and uploads SARIF to Code Scanning. An accepted finding goes
  into an `osv-scanner.toml` beside its requirement file with an `ignoreUntil` date and a reason;
  `TP.WorkflowSecurity.Tests.ps1` fails an entry without both and pins the image, the triggers, the exit
  handling and the read-only mount. The PowerShell Gallery has no vulnerability database, so the pinned modules
  stay under `tools/pinned-modules.psd1` and the weekly freshness check. Its first run reports seven High
  advisories (denial of service while parsing) against pypdf 6.21.2 in `.github/runtime-pdf-requirements.txt`,
  fixed in 6.21.4; that pin is not moved in this change.

- **[Reports] The monthly report now writes from the entry point, cites HIPAA safeguards, and the playbook and
  executive summary carry the run's own brand.** Found on the first `-MonthlyReport` run through
  `Invoke-TPAssessment.ps1` and on an `nls`-profile run.
  - `Publish-TPMonthlyReport` created its output folder with `New-Item -LiteralPath`, a parameter `New-Item` does
    not have. The entry point always writes into a new `monthly\` folder, so every real run ended with
    "Monthly report publish failed" and no file; the suite never saw it because it wrote into an existing folder.
  - Its HIPAA Safeguard column read `FrameworkIds` off the control rows, which carry `References.HIPAA` and no
    such field; under StrictMode the read threw, was swallowed, and every row printed a dash. The citations now
    come from `Get-TPFrameworkCitations`, one line per section.
  - `Publish-TPRemediationPlaybook` hard-coded one practice's company name in the playbook and
    the executive summary. Both now print the brand recorded in the run's metadata (so a `-FromResults`
    republish keeps the profile the run used), then the loaded profile, then the neutral default.
  - `TP.MonthlyReport.Tests.ps1` and `TP.Profile.Tests.ps1` pin all three.
- **[Docs] Documentation-maintenance rule** (`CLAUDE.md`), two Documentation items in the pull-request
  template, the suite count in `docs/WHAT-CAN-I-RUN.md` stated without a number, and the CIS Microsoft 365
  Foundations references in `CLAUDE.md` corrected to v7.0.0, the edition `Config/frameworks.json` encodes.
- **[Tooling] `/tp-verify`** (`.claude/skills/tp-verify/SKILL.md`): a verification-only Claude Code project
  skill that runs the test gate, the security analysis, the analyzer, the export-list check and the Markdown
  check from the repository root and reports what ran; it edits nothing. `.gitignore` now tracks that one skill
  and keeps the rest of `.claude/` ignored.

- **[Assessment] Conditional Access coverage now honors guest exclusions and authentication-flow conditions
  (batch 1, `docs/validation/batch-1-ca-narrowing.md`).** Both were false passes in the shared coverage helper behind
  AAD-1.1, 1.2, 1.4, 1.5, 2.3, 11.1 and INT-1.2.
  - **Guest and external-user exclusions (D1).** A policy for All users that excludes guests or external users no
    longer counts as covering everyone.
    - **Members:** they keep their credit.
    - **The excluded guest types:** named as not covered, unless another qualifying policy or a complementary
      guest policy covers them.
    - **A complementary guest policy with exclusions of its own:** leaves the control not assessed, never a gap.
    - **Exclusions limited to listed external organizations:** the organizations are compared, and when they were
      not recorded the exclusions are never treated as the same.
    - **Approval record:** a guest population is never approvable as emergency access.
  - **Authentication flows (D2).** A policy limited to device-code or authentication-transfer sign-ins no longer
    counts as covering every sign-in. AAD-11.1, which judges the device-code flow itself, is unchanged, and AAD-1.3
    uses the shared rule instead of its own copy.
  - **AAD-1.2 keeps a demonstrated gap when MFA registration was not read.** It used to return "not assessed"
    before judging enforcement, which erased even a tenant with no MFA policy. Registration is now named as not
    assessed beside the enforcement verdict.
  - **Collector.** The Conditional Access collector also stores the listed external organizations
    (`ExternalTenantsMembers`), which come from the same Graph response. No new scope.
  - **Effect on results.** Tenants with these configurations move from Satisfied to Partial, or to not assessed, on
    the affected controls. Re-evaluating the 2026-10-30 live run changed no state; AAD-1.2 gained the guest-exclusion
    shortfall. A `-FromResults` republish does not re-evaluate, so it keeps an older file's verdicts.

- **[Security] OSSTMM 3 alignment of the tool's own security testing (`docs/security/OSSTMM-ALIGNMENT.md`).** The
  checks that test TenantPosture itself are now mapped to OSSTMM 3.02.
  - **Modules.** Each of the 17 test modules (A.1 to D.17) has one status in `docs/security/osstmm-modules.json`,
    with the evidence that covers it and what it leaves uncovered: 5 complete, 8 partial, 2 not tested and 2 not
    applicable.
    - Not tested: Survivability Validation (no denial-of-service test) and Alert and Log Review (the GUI keeps no
      request log).
  - **Generated summary.** `tools/New-TPSecurityTestSummary.ps1` writes a summary laid out after the facts an OSSTMM
    STAR asks for: scope, channels, vectors, test type, porosity counted from the server's own route registrations,
    the active scan's alerts by limitation type (`.zap/osstmm-limitations.tsv`), completion by module, and the error
    types that bound the results.
    - The `zap-active` job writes it on every run.
    - It says it is not an ISECOM STAR and calculates no rav.
  - **Licensing.** The manual and ISECOM's playbook are non-commercial, no-derivatives works, so neither is in the
    repository; only their numbers are cited, in our own words.

- **[Security] Active ZAP scan of the web GUI (`dast.yml` job `zap-active`, `.zap/active-scan.yaml`).** OWASP ZAP's
  active scanner now attacks the real `-Web` server on loopback over the scan fixture, beside the passive baseline.
  - **What it attacks.** It sends injection, path traversal, and header and parameter tampering payloads to every
    route. The URL path and request headers are input vectors, because the routes take their input from the path and
    the request policy judges Host, Origin and Sec-Fetch-Site.
  - **Gate.** `tools/Test-TPZapActiveScan.ps1` fails the job on any of these:
    - an alert whose rule is not reviewed IGNORE in `.zap/rules.tsv`;
    - a scan that reached nothing;
    - any new entry in the output folder.
  - **Excluded.** `POST /api/scan` is not attacked, because an accepted request starts a real assessment.
  - **New reviewed rule.** 10106 (HTTP Only Site): the server binds to loopback only.

- **[Testing] Parser fuzzing (`TP.Fuzz.Tests.ps1`, `tools/TPFuzz.ps1`).** A deterministic mutation fuzzer now
  checks every parser that reads untrusted input, and the escapers that write tenant text into a deliverable.
  - **Parsers covered:** results JSON (`Read-TPRunRecord`, the MCP reader), MCP JSON-RPC lines, SCAP and ScubaGear
    files, endpoint result files, DoH TXT data and web path segments.
  - **Contracts checked on every case:**
    - It answers, or refuses with a fixed sentence that never echoes the input.
    - It never crashes on a field the input left out, and never hangs.
    - An allowed path stays inside the output folder.
    - Escaped text forms no markup, and a generated PowerShell literal parses back to its input.
  - **Found and fixed: the MCP reader quoted a malformed results file.** `Read-TPMcpRunFile` let the JSON parser's
    message escape, and that message quotes the file around the fault, RawData included. The client already got a
    fixed sentence, but the server wrote the message to standard error, which an AI client may log. The reader now
    refuses with "The results file is not valid JSON.", as `Read-TPRunRecord` already did.
  - **Reproducible.** The seed is fixed (`TP_FUZZ_SEED`), and a failure prints the seed, the iteration and the input
    as base64. `TP_FUZZ_ITERATIONS` lengthens a local run.

- **[Assessment] Two collector fixes from the 2026-10-30 live run.**
  - **MDM authority.** The Intune checklist read `organization?$select=mobileDeviceManagementAuthority`, which Graph
    v1.0 refused with a 400, so the MDM authority row was never assessed. The collector now reads the organization
    without `$select`, from v1.0 first and then beta, and marks the section failed only when neither returns it.
  - **Role-assignable groups (MT.1035).** Graph returns `isAssignableToRole` and `isManagementRestricted` as null on
    an ordinary group, and Microsoft documents null as false. The collector read null as unknown, so every excluded
    group left MT.1035 not assessed. A property returned as null is now false. A property that was not returned at
    all is still unknown.

- **[Assessment] SCAP results view (`-ScapResults`, `New-TPScapView.ps1`).** Endpoint STIG and CIS scan results from
  DISA SCC or OpenSCAP (XCCDF 1.1/1.2 or ARF) now appear beside the Microsoft 365 assessment as a separate, unscored
  view.
  - **Per benchmark.** Each rule shows how many current hosts passed or failed it, with the failing hosts named and
    the CAT I/II/III severity.
  - **Never a pass by default.** Manual checks and scanner errors are never counted as a pass.
  - **Older or repeated results.** Results older than 30 days are listed but not counted. When a host has several
    results, the newest is used and the rest are listed as superseded.
  - **Stated limits.** The page says the results were imported and not verified, cover only the hosts in the files,
    and are not a compliance determination.
  - **Safe reading.** The reader refuses DTDs (XXE), resolves nothing external, caps file size, and keeps no IP
    addresses, MAC addresses or user names.
  - **Output.** It writes `<base>-scap.html` / `.md` and `ScapView` in the results JSON.

- **[Assessment] The sign-in evidence collector shows its progress, stops at a time budget, and can be skipped.** It
  makes 27 filtered reads of 30 days of the sign-in log. On the first live run the console sat on "Sign-in evidence
  (30 days)" for 15 minutes with no output.
  - **Progress.** The collector's line now shows each read as it finishes, for example
    `legacy IMAP4, non-interactive: 0 event(s) (14/27)`.
  - **Time budget.** It stops after 10 minutes.
    - Reads it did not make are counted, and their section is marked incomplete with the reason.
    - The baseline's effectiveness column then says the read stopped at the time budget, never "Effective". A
      bypass already found still counts.
  - **`-SkipSignInEvidence`.** Skips the collector entirely. The skip is recorded like the other `-Skip*` flags, and
    the effectiveness rows say the operator skipped it. Nothing else in the run changes, because this evidence never
    sets a verdict.

- **[Security] Gitleaks no longer flags the Power Fx reference in the Copilot Studio test fixture.** The Copilot Studio
  tests check that the header value `=Env.cr1_ApiKeyFromKeyVault` (a reference to an environment variable) is not
  reported as a hard-coded key. Gitleaks' `generic-api-key` rule reported that literal twice in history. `.gitleaks.toml`
  now allows exactly that literal. A real key anywhere, including the same file, is still reported, and a test of this
  was run locally against Gitleaks 8.30.1.

- **[MCP] `tenantposture_list_runs` returns each run's maturity score and label** as the run recorded them (`null` when
  it recorded none, never recomputed), so tenants can be compared from the listing alone.

- **[MCP] Changes from the first evaluation run (9 of 10 answered).**
  - **`tenantposture_get_finding`.** Returns the control's NRG Security Baseline row, including its reason code. The
    missed question needed that reason code.
  - **`tenantposture_get_scope`.** Takes `bucket` and `controlId` filters instead of always listing every control.
  - **`tenantposture_list_runs`.** Marks each tenant's newest run.
  - **Clearer descriptions.**
    - `tenantposture_compare_runs` says which run is earlier.
    - `tenantposture_get_control` points to the effort class.
    - `response_format` explains what a client that shows structured output displays.

- **[MCP] The MCP server follows the MCP builder best practices.**
  - **Names.** Tools are named `tenantposture_<name>`. The old names still work in `tools/call` but are no longer
    listed.
  - **Annotations.** Every tool is marked read-only, idempotent and closed-world.
  - **Paging.** The list tools page with `offset` and return `hasMore` and `nextOffset`.
  - **Markdown.** Every tool takes `response_format: markdown` for a readable layout. Tenant text is escaped, and
    structured output stays JSON.
  - **Descriptions and errors.** Tool descriptions say when to use each tool, list outputs declare their row shape,
    and errors say what to do next.
  - **Evaluation.** Ten evaluation questions over a fixed fixture are in `tools/mcp-eval/`, and the test suite checks
    every answer through the real server.

- **[Security] Audit of the Conditional Access, Intune and security review additions.** Seven fixes, each pinned by a
  test:
  - **What If responses.** A What If response with no `value` collection, a result row with no `policyApplies`, or an
    undocumented further page is now a failed evaluation (not assessed). Before this, such a response read as "no
    policy applies", which would pass MT.1034 (emergency access accounts not blocked).
  - **What If MFA credit.** A simulated sign-in is credited with MFA only when every way to satisfy the grant is MFA.
    A compliant device, a custom control or terms of use offered as an OR alternative no longer counts.
  - **MT.1035.** A group read without either protection setting is not assessed. It no longer counts as protected.
  - **Deleted-object detection.** A referenced object is reported deleted only on a 404 status. The message text is
    used only when no status code was returned.
  - **Intune cleanup rules.** They are read with full paging, and a response with no `value` collection fails the
    section.
  - **Client security review.** It now promises to keep emergency access accounts excluded only when an approved
    record exists; otherwise it says they must be identified first. An unknown severity no longer stops the review
    from being written.
  - **Conditional Access checklist display.** The double-escaped separator is fixed.

- **[Assessment] App protection checks in the Intune checklist.** 14 more rows by Maester test id (MT.1238-1251)
  for iOS and Android app protection policies: a strong app PIN, organization data kept inside managed apps,
  encryption, minimum OS and app versions, offline access limits, the device threat level, and for Android screen
  capture and Play Integrity attestation, each with what to set when it is not met. The app protection collector now
  reads the iOS and Android policies with their settings and assignments (GET only, no new scope). The client
  security review includes them.

- **[Client] Security configuration review as a PDF.** `-SecurityReview` (with `-Pdf` for the PDF and `-ClientName`;
  `-AllFiles` writes the HTML) and the offline `New-TPSecurityReview.ps1 -ResultsPath` turn the Conditional Access and
  Intune checklists into a client-facing report: recommended next steps (most important first, each with what to
  change), policies ready to turn on, what is in place, and what could not be checked and why. Page one says it is a
  point-in-time configuration review, not an audit or a compliance determination; no account name, policy name or
  command is printed; a partial or quick run is refused. Each Conditional Access check now carries a plain-language
  recommended change. New suite: `TP.SecurityReview`.

- **[Assessment] Intune and endpoint checklist, the way Maester checks it.** `-IntuneChecklist` (implied by
  `-AllFiles`; `Lib/Get-TPIntuneChecklist.ps1`, `Publishers/Publish-TPIntuneChecklist.ps1`,
  `Config/intune-checklist.json`) runs 41 checks named by their Maester test ids, each with what to set in the Intune
  admin center when it is not met: devices with no compliance policy marked not compliant, device clean-up rules, the
  MDM authority; iOS, Android and macOS compliance policies (jailbreak and root, passcode strength, minimum OS and
  patch level, Defender risk level, USB debugging, device administrator, System Integrity Protection, Gatekeeper); the
  three standard protection ASR rules; Windows LAPS; and 23 Microsoft Defender Antivirus values. A policy counts only
  when it is assigned to someone; data the run did not read is "Not assessed". The compliance collector now keeps
  each policy's platform settings and reads the tenant's compliance settings, clean-up rules and MDM authority (GET
  only, no new scope). Written to the results JSON as `IntuneChecklist`. New suite: `TP.IntuneChecklist`.

- **[Assessment] Conditional Access checklist, the way Maester checks it.** `-CAChecklist` (implied by `-AllFiles`;
  works with `-FromResults`; `Lib/Get-TPCAChecklist.ps1`, `Publishers/Publish-TPCAChecklist.ps1`,
  `Config/ca-checklist.json`) runs 33 checks named by their Maester test ids: whether each policy Microsoft recommends
  is in place and turned on (MFA for all users, admins and Azure management, legacy authentication and device code
  blocked, security info registration, guest MFA, device compliance, unknown platforms, unmanaged-device sessions,
  app-enforced restrictions, risky sign-ins and users, high-risk agents), whether the policies that exist are set up
  safely (break-glass exclusions, sync accounts, unprotected groups, exclusions with no fallback, deleted users,
  groups and roles, combined risk policies, device registration conflict, the retired approved-app grant, policies
  with no target, Microsoft-managed policies left in report-only), and what Microsoft's What If evaluation says for
  five sampled users and the approved break-glass accounts. A policy that would pass but is in report-only mode is
  "Report-only", never a pass; data that was not read is "Not assessed". For every recommended policy that is missing,
  the matching Microsoft template is written as a report-only policy file (`<base>-ca-policies/`, with the approved
  emergency-access accounts and the Directory Synchronization Accounts role excluded) for an administrator to review
  and import; the tool creates nothing. The What If evaluation is the tool's one POST (an evaluation that changes
  nothing, under the `Policy.Read.All` scope already held; `-SkipCAWhatIf` turns it off). The CA collector also reads
  the users, groups and roles each policy names (deleted objects, group protection), agent risk levels, application
  filters and app-enforced restrictions; the directory settings collector reads the device registration MFA setting.
  The view is written to the results JSON as `CAChecklist`. New suite: `TP.CAChecklist`.

- **[Dependencies] pypdf 6.21.2.** The questionnaire importers' PDF reader moves from 6.20.1 to 6.21.2 in every pin
  at once: `.github/runtime-pdf-requirements.txt` (both hashes checked against PyPI with `pip download
  --require-hashes`), `tools/Generate-SBOM.ps1`, `docs/security/SBOM.md` and `CLAUDE.md`, which `TP.RuntimePins`
  requires to agree. Dependabot's #190 and #193 changed only the requirements file and could not pass that test, so
  they are superseded. `Install-TPPrerequisites.ps1` replaces a present pypdf of any other version with the pinned one,
  so a working 6.20.1 install is upgraded on the next installer run. 6.21.2 declares the same dependencies as 6.20.1
  (`typing_extensions` below Python 3.11). The importer round trip (a fillable questionnaire written with reportlab,
  filled, then read back) was run locally against 6.21.2; no CI job installs the pinned file, so CI does not exercise
  a real pypdf.

- **[Client] HIPAA Security Rule report as a PDF a client can keep.** `New-TPHipaaReport.ps1` (offline, from a saved
  full-run results file) and `Invoke-TPAssessment.ps1 -HIPAA` (now also writing `<base>-hipaa-report.html`, and with
  `-Pdf` the PDF; `-ClientName` names the client) render `Lib/Get-TPHipaaClientReport.ps1` through
  `Publishers/Publish-TPHipaaClientReport.ps1` in the shared report theme: the HIPAA readiness view's 63 standards and
  specifications regrouped into Verified in Microsoft 365, Partly verified, Needs attention (failed checks with
  severity, and the recommended next steps on page one), Not verified in this review, and Your documentation (a
  checklist in the rule's own order). Page one states it is not a risk analysis or a compliance determination before
  any number; nothing says compliant; no finding detail, command or account name is carried; a partial or quick run is
  refused. `Lib/ConvertTo-TPPdf.ps1` prints the HTML with the Edge or Chrome already installed (headless, a throwaway
  profile, every host name resolving nowhere, arguments as a list), checks the PDF header and writes it through
  `Set-TPSensitiveFileContent`, which gains a `-Bytes` parameter set; it never throws, and a failure is reported with
  the HTML still written. Browser scripts are left on because the print pipeline writes nothing without them; the
  page's own policy blocks every script. New suite: `TP.HipaaClientReport`.

- **[MSP] Change impact: what fixing it would break, and for whom.** `-ChangeImpact` (implied by `-AllFiles`; works
  with `-FromResults`; `Lib/Get-TPChangeImpact.ps1`, `Publishers/Publish-TPChangeImpact.ps1`,
  `Config/change-impact.json`) sorts the open findings into Implement now (licensed and on the improvement plan's own
  Do now track), Needs planning, and Could break accounts (25 controls listed with the reason each can lock a person,
  an administrator, a device or a mailbox out, plus any control whose operational impact is undocumented), and names,
  for each risky change, the accounts the run's data shows would be affected: legacy-client sign-ins by client,
  accounts with no MFA method, single-factor sign-ins (only where the recorded steps show no second factor), admins
  with no phishing-resistant method, phone-only MFA, permanent and Global Administrator assignments, SMTP AUTH and
  external-forwarding mailboxes, external forwarding rules, shared mailboxes that can sign in, and users of
  non-compliant Intune devices, plus the approved emergency-access accounts to exclude (or a warning that none is on
  record). Every list says whether it was read, read completely, or not established, and what the tool cannot see; a
  disabled account is dropped and an approved emergency-access account is marked to exclude, not fix. Unconfirmed
  licensing is a license decision, never a list item. The view is written to every results JSON as `ChangeImpact`
  and the MCP server gains a ninth tool, `get_change_impact`, which returns it with accounts pseudonymized. The Intune
  device read now selects each device's `userPrincipalName` (same scope) and records the non-compliant devices with
  their user. A new suite, `TP.ChangeImpact`, includes a check that no entry-point variable shadows a parameter
  under another casing (the `$changeImpact` / `-ChangeImpact` trap).

- **[MSP] Fleet dashboard, proof of fix and onboarding report, in one shared look.** `Lib/Get-TPReportTheme.ps1`
  is the stylesheet and HTML builders the three share: system fonts, cards, light and dark, a print stylesheet
  (light on white, a page break per section), inline SVG sparklines and bars, the loaded profile's brand color as an
  accent that is darkened or lightened until it meets WCAG AA contrast, status pills with an icon and a word, a
  footer with the generation time (UTC) and the tool version, and a document shell whose policy forbids every
  external load. The assessment report is not restyled. `New-TPFleetDashboard.ps1` (`Lib/Get-TPFleetModel.ps1`,
  `Publishers/Publish-TPFleetDashboard.ps1`) reads every saved run under the output folder (both layouts, through
  `Get-TPWebRunList`, `Resolve-TPWebRunPath` and the new trimmed reader `Read-TPRunRecord`; incident-response outputs
  never), groups runs by tenant id, and writes an internal HTML/Markdown/CSV view: per client the latest FULL run's
  recorded score and maturity (a `-ControlId` or `-Quick` re-check is shown beside it, never in its place), a trend
  over full runs, open Critical/High, baseline tier and evidence coverage, regressions and resolutions since the
  previous full run from `Get-TPBaselineRegressions` with tool-version and catalog differences stated, and Current /
  Aging / Overdue from the baseline's Weekly and Monthly freshness windows; active clients with no run are listed as
  never assessed; `-Anonymize` labels clients Client A, B, .... `New-TPRemediationProof.ps1` and
  `Invoke-TPAssessment.ps1 -ProofAgainst` (`Lib/Get-TPRemediationProof.ps1`, `Publishers/Publish-TPRemediationProof.ps1`)
  write a client-facing proof-of-fix certificate from two runs of one tenant (same TenantId, the after run newer):
  per control the state and current value before and after and a verdict (Resolved, Improved, Not resolved,
  Regressed, Not verifiable, No earlier verdict, Already met; an after run with no verdict is never Resolved), with
  both run times, tool versions, both files' SHA-256 and the selection patterns, never the operator or the tenant
  id. `-OnboardingReport` (implied by `-AllFiles`; `Lib/Get-TPOnboardingModel.ps1`,
  `Publishers/Publish-TPOnboardingReport.ps1`) writes "Where you stand" with a 30/60/90-day plan from the
  operational-impact effort classes and the license gate; its Days 1-30 reuse the improvement plan's own Do now
  decision, now one function (`Get-TPLowFrictionArchetypes`, `Get-TPRemediationTrack`, `Test-TPFindingLicensed`),
  an undocumented impact is "Plan after review", unlicensed items are "Needs a license decision", and a "Coming
  Microsoft changes" section is rendered from `Config/microsoft-changes.json` when that file exists. A partial run
  is refused. Four new suites: `TP.ReportTheme`, `TP.FleetDashboard`, `TP.RemediationProof`, `TP.OnboardingReport`.
- **[Tooling] Warn when the PowerShell running the tool is out of support or about to be.**
  `Get-TPPowerShellSupportStatus` reads `Config/powershell-lifecycle.json` (dates from Microsoft's PowerShell Support
  Lifecycle page: 7.4 LTS and 7.5 end on 2026-11-10, 7.6 LTS runs to 2028-11-14) and the entry point, the
  distribution-list scan, the installer and `Get-TPModuleHealth` print a warning within 90 days of the date, after it,
  or on a preview build. A warning only; the run is never refused. Move to 7.6 (Exchange module 3.10.0 or later).
- **[Docs] AAD-6.4 no longer states a November 2026 rollout date** for the agent blueprint setting: no official
  Microsoft page gives one, only third-party summaries of a message-center post.
- **[Accuracy] Seven ScubaGear v2.0.0 citations reviewed and added (2026-10-27).** Each was checked against the
  policy's released text and its Rego check and against the evaluator's Satisfied states, and recorded with its
  relation in `Config/scuba-alignment.json`: SPO-5.7 cites `MS.SHAREPOINT.2.2v1` (Equivalent: default sharing link
  permission View, the setting ScubaGear reads; `MS.SHAREPOINT.3.2v1` audits Anyone-link permissions instead).
  Partial: AAD-17.3 and AAD-17.5 both cite `MS.AAD.3.5v2` (SMS and voice call; email OTP); AAD-7.5 cites
  `MS.AAD.6.1v1` (stricter: every verified domain, an unset value read as the 90-day default, which ScubaGear accepts);
  EXO-10.1 cites `MS.EXO.6.2v1` (stricter than the rule, and ScubaGear's check also fails a disabled policy that still
  names `*`); SPO-5.3 cites `MS.SHAREPOINT.1.2v1` (stricter: Existing guests is an NRG Partial); SPO-5.5 cites
  `MS.SHAREPOINT.1.3v1` (the approved-domain half); and AAD-3.2 now cites `MS.AAD.7.4v1` (permanent active privileged
  assignments, stricter and looser in named ways) in place of `MS.AAD.7.3v1`, which it never checked (AAD-10.2's rule).
  `MS.EXO.6.1v1` (contacts) stays uncited. 90 of 253 controls cite SCuBA (25 Equivalent, 54 Partial, 3 Manual and 8
  Unsupported citations), and on an all-satisfied run the BOD 25-01 view reads 17 met, 24 partly checked and 15 manual,
  pinned in `TP.Bod2501.Tests.ps1`. No evaluator changed.

- **[Report] CISA BOD 25-01 required-configurations view (`-BOD2501`, implied by `-AllFiles`).** For government
  clients: `Config/bod-25-01-required.json` encodes the 56 Microsoft 365 policies CISA's BOD 25-01 Required
  Configurations page lists (retrieved 2026-10-27, by policy ID; the released ScubaGear v2.0.0 baselines mark the same
  56 as BOD 25-01 requirements), each with its SHALL statement and CISA's dates. `Get-TPBod2501View` joins each policy
  to the controls that cite it and their recorded ScubaGear relation: `Tool-verified: met`, `Tool-verified:
  shortfall`, `Partly checked` (naming what the tool does not check), `Not assessed`, `Manual evidence required` or
  `Product not assessed by this tool`. With `-ScubaResultsPath` ScubaGear's own result sits beside each policy and a
  disagreement is flagged `Results differ — review`. `Publish-TPBod2501View` writes Markdown and a self-contained
  HTML page whose first page says it is a technical readiness view, not an attestation, that the directive binds
  FCEB agencies and that ScubaGear's report is what CISA expects. A view: no finding and no score changes. On a run
  with every control satisfied, 17 policies read met, 24 partly checked and 15 need manual evidence (after the
  ScubaGear citations added below; 16, 18 and 22 before them).

- **[Accuracy] ScubaGear alignment re-checked against the released v2.0.0 (2026-10-27).** `Config/scuba-alignment.json`
  now records the v2.0.0 tag (commit `6e5a1a4`) and its migration file (SHA-256 `f53e082b…`, 56 rows: it adds
  `MS.SHAREPOINT.3.3v1` to `v2` and corrects the range targets of `MS.DEFENDER.1.2v1` to `1.5v1`), with the
  2026-09-30 check kept as `PreviousCheck`. The released text of every cited rule was compared with the earlier
  commit: SPO-2.7 was reviewed against `MS.SHAREPOINT.3.3v2` (it judges the Existing guests case; Partial, stricter
  at 15 days), PPL-1.1's strength is recorded as SHALL, and TMS-2.4's note records the new instruction to keep the
  accepted SMTP domains list empty, which neither tool reads. No relation changed.

- **[Assessment] Copilot Studio agent security (PPL-4.1 to PPL-4.10, 253 controls).** A new collector,
  `Collectors/PowerPlatform/Invoke-TPCollectCopilotStudio.ps1` (raw key `CopilotStudio`), reads the Dataverse `bot`,
  `botcomponent` and `systemuser` tables of every Dataverse-backed Power Platform environment over the Web API, in
  process: `Get-TPPowerPlatformToken -Audience` now signs in to one environment's Dataverse URL with the same public
  client and tenant-pinned authority (one in-memory MSAL application per tenant, so later audiences are silent), and
  `Invoke-TPDataverseApi` sends only GET to an https Dataverse host (commercial, GCC, GCC High, DoD, China), follows
  `@odata.nextLink` only on the same host and refuses any other, and never follows a redirect. The environment list
  is reused from the Power Platform collector, which now stores each environment's Dataverse `InstanceUrl`. Only
  derived facts are stored (access control, authentication mode and trigger, HTTP node scheme and port, email tools
  whose recipient, subject or body is not fixed, connector tools without end-user credentials, MCP hosts, credential
  pattern types with the component id, owner object id, dates); topic YAML, instructions and matched secrets are
  never stored. Each environment has its own `SectionStatus` and `SectionErrors` (a 403 names the Dataverse role to
  assign; a cap reached is `Truncated`). The controls: agents not open to everyone or any tenant, user
  authentication with sign-in required, HTTP requests over https on 443, email tools that do not let the AI choose
  recipients or content, connector tools on end-user credentials, no hard-coded credentials (heuristic), MCP tools
  listed for manual review, custom instructions on generative agents, an active owner (joined to `AAD-Users`, which
  now publishes `SectionStatus.Users`), and dormant published agents, which is not assessed until the owner approves
  `CopilotStudioDormantDays` in `Config/tp-standards.json` (shipped empty). `-SkipPowerPlatform` skips both
  collectors. No new Graph scope.

- **[Assessment] Control selection: `-ControlId` / `-ExcludeControlId` run only chosen controls.** Wildcard patterns over
  ControlId (`EXO-1.6`, `'AAD-*'`, `AAD-1.2,AAD-1.3,'SPO-5.*'`) on `Invoke-TPAssessment.ps1` and, passed through, on
  `Invoke-TPBatchAssessment.ps1`. `Lib/Resolve-TPControlSelection.ps1` derives what the run needs from the code: the
  selected controls' evaluators, every raw-data key those evaluators and their helpers read (AST, transitive, beyond
  `CollectorDependency`: TMS-5.6 reads Defender data), the collectors' own prerequisites, and the services to sign in
  to; a read it cannot resolve runs every collector. A run that needs no Exchange data never signs in to Exchange
  (`Connect-TPServices -SkipExchange`), Purview or Teams. A pattern that matches nothing, an empty selection, or a
  combination with `-Quick`, `-FromResults`, `-DeviceResults`, `-SSPQuestionnaire` or `-MonthlyReport` stops the run
  (exit 4) before any sign-in. The results JSON records `Metadata.ControlSelection`; the console, the HTML report, the
  Markdown summary and the report site say "Partial run: N of 243 controls selected"; unselected controls go to the
  scope bucket `NotSelected` and the new baseline reason code `NotSelected` (after `SkippedByOperator`; counted as
  evidence not obtained); the maturity label reads `(provisional: partial run, N of 243 controls)`; baseline
  regressions and the delta report list unselected controls as not compared, never as regressions or resolutions,
  and the delta report reads no configuration drift from a collector that did not run in both runs (it used to
  report every prior Conditional Access policy as removed). A republish of a partial results file stays partial.
  Also fixed: the remediation script publisher threw on a run with no Gap.

- **[MCP] Local, read-only MCP server over saved results (`Start-TPMcpServer.ps1`, `Mcp/`).** An AI assistant
  registered with it (Claude Code, Claude Desktop) can list runs, summarize a run, list and read findings, describe a
  control (benchmark mapping, operational impact, baseline row), compare two runs of the same tenant, and read the
  baseline rows and the scope section. JSON-RPC 2.0 over stdio, protocol revisions up to 2025-11-25, no SDK and no new
  module. It connects to nothing, writes nothing, addresses runs by `(folder, id)` through `Resolve-TPWebRunPath`
  (new `-Kind Results`), never serves incident-response output, never returns raw data, exceptions, the tenant ID or
  paths, and pseudonymizes identities unless started with `-IncludeIdentities`. Off by default; the module does not
  load `Mcp/`, so its exports are unchanged. See `docs/TP-MCP-SERVER.md`.
- **[Controls] 34 new controls for CIS Microsoft 365 v7.0.0 recommendations no control read (243 controls; 119
  controls cite 99 recommendations).** AAD-16.1-16.8 (group creation and device registration, 5.1.3.x / 5.1.4.x, new
  `AAD-DirectorySettings` collector), AAD-17.1-17.6 (application password restrictions and authentication methods,
  5.1.5.3, 5.1.5.5, 5.2.3.5-5.2.3.7, 5.2.3.10), EXO-10.1-10.3 and DEF-6.1-6.4 (calendar sharing, OWA storage
  providers, connection filter IP allow list, malware and outbound spam notifications, comprehensive attachment
  filtering, Teams ZAP), TMS-5.1-5.6 and SPO-5.1-5.7 (unmanaged Teams users, trial tenants, presenters, external
  meeting chat, recording, security reporting, infected files, B2B integration, OneDrive sharing, resharing, allowed
  domains and groups, link permission). Each replaces its manual row in the NRG Security Baseline (191 rows: 119
  tool-checked, 72 manual). Every read is an existing scope or an Exchange, Teams or SharePoint `Get-*` cmdlet; no new
  Graph scope. Not built because the read needs a scope the tool does not request: 5.1.6.1, 5.1.8.1, 1.3.4, 1.3.5;
  1.3.7 waits on a decision about the service principal CIS audits.
- **[Evaluators] Ten controls tightened to earn their CIS Microsoft 365 v7.0.0 citation (85 controls cite 65
  recommendations).** AAD-1.3 (5.2.2.5), AAD-1.4 (5.2.2.7), AAD-1.5 (5.2.2.6), AAD-10.4 (5.2.2.4), AAD-11.4 (5.2.2.16),
  AAD-10.2 (1.1.1), AAD-14.1 (5.1.5.4), SPO-1.2 (7.2.7), DEF-4.2 (3.2.1) and INT-3.1 (4.2) now pass only when the CIS
  audit passes, and replace their manual rows in the NRG Security Baseline (191 rows: 85 tool-checked, 106 manual).
  Verdicts move: an All-users phishing-resistant policy alone is Partial, risk policies need sign-in frequency Every
  time, token protection must name Exchange, SharePoint and Teams Services, a synced Global Reader is a Gap, application
  lifetime limits must cover service principals, SPO-1.2 needs the SharePoint shell, and Intune's default enrollment
  restriction (which allows personal devices) is now Partial or a Gap. No new Graph scope.
- **[Controls] AAD-6.4: users cannot create agent identity blueprints (209 controls).** Microsoft Entra Agent ID lets any
  user create agent identity blueprints by default as the setting rolls out, and the app-registration restriction (AAD-6.1)
  does not cover them. AAD-6.4 reads `allowedToCreateAgentIdentityBlueprints` from the beta authorization policy: False
  passes, True is a Gap, and a tenant that does not return the setting yet is not assessed. No new Graph scope.
- **[Controls] INT-2.6 judges Office macro hardening (208 controls).** The assigned Intune Settings Catalog Office policies
  are judged against the owner-approved macro and active-content core of the CIS Microsoft Intune for Office Benchmark
  v1.1.0, Level 1 (27 settings across Word, Excel, PowerPoint and Access: macros from the internet blocked, VBA
  notification, XLM macros, DDE, Protected View, network trusted locations, signed add-ins). The stricter VBA option
  "disable all without notification" is accepted. Office settings only in Administrative Templates policies are not
  assessed. It needs Intune and Microsoft 365 Apps for enterprise, so on Business Premium-only tenants it is an
  upgrade opportunity, not scored.
- **[Evaluators] INT-2.5 judges every assigned Windows update ring against CIS Intune for Windows 11 v5.0.0 104.1-104.5**
  (auto update on, feature updates deferred 180+ days, preview builds off, install every day, pause blocked). Preview
  builds are credited only from a Settings Catalog policy, so a ring-only tenant meeting the other four is not assessed.
- **[Evaluators] AAD-10.4, AAD-12.3, AAD-3.6, PVW-2.2 and INT-3.3 judge what their benchmark items require.** AAD-10.4
  (renamed "Short Sign-in Frequency for Admins and Guests") needs 4 hours or less for every privileged role and 24 hours
  or less for guests (Zero Trust checks 21825/21824); AAD-12.3 ("Inactive Member Accounts (35 Days)") follows DISA STIG
  V-270204 across every enabled member; AAD-3.6 holds Microsoft's five high-impact roles to a 4-hour PIM activation and
  reads whole ISO durations; PVW-2.2 needs communication compliance covering Copilot (Zero Trust check 35039); INT-3.3
  judges conditional launch against Microsoft's App Protection Framework Level 2 and is not applicable when no mobile
  devices or policies exist. An unassigned Intune policy (`"assignments": []`) no longer counts as assigned.
  161 of 208 controls are now mapped to a benchmark.
- **[Benchmarks] 154 of 207 controls are now mapped.** The CIS Microsoft Intune for Windows 11 Benchmark v5.0.0 (Level 1)
  is cited by INT-1.3 (106.1.1 BitLocker required), INT-2.3 (37.1, 37.8, 37.15 firewall profiles on) and INT-4.1 (107.1
  LAPS backup to Entra ID); SPO-1.5 cites Microsoft's Zero Trust SharePoint unmanaged-device step and SPO-3.3 Microsoft's
  version-history guidance (both earned by the PR #198 evaluator changes); EXO-2.6 cites CIS 1.2.2 beside EXO-6.2.
- **[Controls] Three CIS Microsoft 365 password recommendations are now checked (207 controls).** AAD-7.3 judges the
  smart lockout duration (60 seconds or more, CIS 5.2.3.9), AAD-7.4 the custom banned password list (enforced and
  holding entries, 5.2.3.2) and AAD-7.5 password expiration (every verified domain set to never expire, 1.3.1). Each
  replaces a manual `CIS-<number>` row in the NRG Security Baseline, so 74 of its 189 rows are now tool-checked. AAD-7.1
  judges the lockout threshold only again, with the duration shown as context, so one setting never costs two baseline
  failures. The collector now stores how many entries the custom banned list holds instead of the entries themselves
  (the tenant's own weak passwords no longer reach the results file), and reads each domain's password validity period
  from `/domains` under the existing Directory.Read.All consent.
- **[Evaluators] Twenty-three controls now judge what their benchmark item audits.** INT-1.3, INT-2.3 and INT-4.1 read the
  BitLocker, firewall-profile and LAPS backup settings instead of a policy merely existing; DNS-1.4 checks the MTA-STS
  `mx:` patterns cover every MX host and DNS-2.1 requires a 2048-bit DKIM key. PVW-2.5 and TMS-1.5 judge retention by the
  policies' locations (Microsoft documents `Workload` as listing every workload), PVW-2.6 and PPL-3.1 need an auto-labeling
  policy both enabled and enforcing, and PPL-3.2 credits only an enforcing Copilot DLP policy with an enabled rule.
  EXO-3.2 judges Microsoft's outbound sending limits and BlockUser, EXO-2.6 passes only when every shared mailbox's
  sign-in state was read, EXO-4.1 no longer passes with custom audit retention unread, EXO-4.4 reads the current ZAP
  settings, and DEF-2.1 needs both preset rules on. AAD-3.3, AAD-7.1, AAD-11.2, AAD-11.4, AAD-11.7, AAD-11.9, AAD-12.2
  and AAD-14.1 check the scope or value their benchmark item requires. Values not read, including older results files,
  are not assessed. New citations: CIS 2.1.15 (EXO-3.2), ScubaGear MS.SECURITYSUITE.5.2v1 (EXO-4.1) and MS.AAD.5.6v1
  (AAD-14.1), Microsoft's Windows security baseline, Zero Trust checks and EOP/MDO recommended settings; 148 of 204
  controls are now mapped to a benchmark. No Graph scope added.
- **[Benchmarks] Every control is mapped to a configuration benchmark or says why not.** 133 of 204 controls cite at least
  one: CIS Microsoft 365 v7.0.0 and CISA ScubaGear 2.0.0 as before, plus (new, `Config/benchmark-mappings.json`) the CIS
  Intune for Defender Antivirus benchmark, Microsoft's recommended EOP and Defender for Office 365 settings, Microsoft
  Zero Trust guidance and assessment checks, NIST SP 800-177r1 and the DISA Entra ID STIG. ScubaGear citations were added
  for DEF-2.4, INT-1.2 and PVW-4.1, and AAD-2.3's relation corrected to Partial. The other 71 are listed with the reason
  no benchmark item describes what they check (`docs/TP-BENCHMARK-MAP.md`). Five evaluators were tightened so their
  citations hold: SPO-1.5 (authentication context not credited), SPO-3.3 (version expiry of 30 days or more, or none),
  TMS-3.4 (an enabled DLP rule required), TMS-4.1 (recordings expire within 120 days) and INT-1.5 (not assessed, never a
  three-setting pass, while the CIS antivirus benchmark is approved).

- **[Baseline effectiveness] The sign-in log now says whether MFA and the legacy-authentication block held.** A new
  collector, `AAD-SignInEvidence` (no new Graph scope; Microsoft requires Entra ID P1 or P2 to read sign-in logs through
  Graph), reads the last 30 days through the beta sign-in endpoint with server-side filters: successful sign-ins through
  any of the 13 legacy authentication clients Microsoft lists, interactive and non-interactive, and successful interactive
  sign-ins that needed only one factor, counted as a bypass only when the sign-in's recorded authentication steps show no
  MFA (Microsoft documents that a sign-in can read single-factor when an earlier MFA claim was accepted). Five baseline rows now report effectiveness instead of Unknown: AAD-1.2 and
  CIS-5.2.2.1 (MFA for all users, for privileged-role holders), CIS-5.2.2.3, EXO-1.6 and SPO-1.3 (legacy authentication
  tenant-wide, to Exchange Online, to SharePoint Online). One bypass is Ineffective, naming up to five accounts; Effective
  needs a complete read with none; a truncated, failed or unlicensed read is Unknown with the reason. Approved
  emergency-access users are set aside and named. It changes no finding, no score and no row's observed state, and it
  keeps no IP address, location or device detail. The filters are documented by Microsoft but not yet run against a live
  tenant; device-code sign-ins cannot be filtered server-side and are not read.

- **[Baseline v2.0] The NRG Security Baseline is the CIS Microsoft 365 Foundations Benchmark v7.0.0 (owner's
  decision, 2026-10-25).** Minimum is the E3 Level 1 profile, Standard adds the E5-only Level 1 recommendations,
  Hardened adds Level 2; every recommendation sits at its own profile's tier. A control that cites a recommendation is
  its row; a recommendation no control checks is a manual `CIS-<number>` row that always reads NotVerified; one the
  tool checks only in part keeps a manual row for the rest. 189 rows cover all 160 recommendations (70 tool-checked,
  119 manual); Minimum has 114 (46 checked). v1.x's NRG-only requirements, VM-VERIFY-01 and every control without a
  CIS citation (the Intune endpoint policies, DNS hardening beyond SPF/DKIM/DMARC, PIM settings), are assessment-only:
  still assessed and reported, no longer required. **Expect baseline results to change shape**: far more rows, most of
  the new ones NotVerified until the tool reads them, and a v2.0 run compared with a v1.x run reports that the standard
  changed rather than a regression. An exception on file for a control v2.0 no longer requires is unused; review client
  exception files. `docs/TP-SECURITY-BASELINE-CANDIDATES.md` is now generated from the CIS mapping. Also fixed: the
  scope classifier filed SPO-1.4, SPO-2.6, SPO-2.7 and SPO-3.4 as not applicable to the tenant when the SharePoint
  shell was not connected (their "Re-run with -IncludeSharePointShell" sentence matched no collection pattern); they
  are a collection gap now, which the baseline reports as OptionalCollectorRequired. And the Markdown summary's All
  Findings table now carries each finding's Detail (and the Not Applicable list says why each was not scored): a
  Partial or not-assessed finding's reason reached the Markdown only when its control was a baseline row.

- **[Baseline v1.1] AAD-3.1 allows two to four Global Administrators, not eight (owner's decision, 2026-10-25).**
  CIS Microsoft 365 Foundations v7.0.0 1.1.3 sets two to four; the tool and the NRG baseline v1.0 allowed eight, as
  CISA SCuBA MS.AAD.7.1v1 does. The count includes eligible assignments, the break-glass pair included. A tenant with
  five to eight Global Administrators now fails AAD-3.1 while still meeting SCuBA, whose alignment becomes Partial
  (stricter). `Config/tp-baseline.json` is version 1.1, so a run compared against a v1.0 run reports that the standard
  changed instead of counting a regression. AAD-3.1 now cites CIS 1.1.3; 70 controls cite 52 recommendations.

- **[Accuracy] Eight checks tightened to CIS Microsoft 365 Foundations v7.0.0, each now citing it.** The v7.0.0
  re-map left these uncited because each passed something the benchmark's audit fails. They now judge what the
  benchmark audits, so client verdicts change: DEF-1.5 requires anti-phishing threshold 3, Microsoft's Standard preset
  level (2 passed); AAD-12.1 lists every member user who is not MFA capable, which includes users registered only
  with a method the authentication methods policy turned off (it read "registered"); EXO-1.4 requires DKIM to be
  signing (Status Valid) on every accepted domain, relay domains included; SPO-1.4 and SPO-3.4 require guest access
  to expire after 30 days (any expiry passed; a longer one is now Partial); SPO-2.6 and SPO-2.7 require re-verification
  within 15 days (SPO-2.6 accepted any period and SPO-2.7 accepted 30; longer is Partial); PVW-1.3 counts only an
  enforced DLP policy that covers Exchange, SharePoint, OneDrive or Teams. A results file that lacks the value a check
  now needs (MFA capability, DKIM Status, DLP workloads) reports that check not assessed, never a pass.
  `TP.CisV7Thresholds.Tests.ps1` pins every boundary.

- **[Accuracy] CIS Microsoft 365 Foundations citations moved to v7.0.0, and only where the check matches.** Every
  control carried a CIS number because a test required one; 78 of the 159 distinct numbers do not exist in v7.0.0,
  most of the others name a different recommendation there, and the Intune, Power Platform and DNS controls cited
  sections the benchmark does not have. Each control was checked against the v7.0.0 audit procedure and its own
  evaluator, and cites a recommendation only when every state it passes also passes that audit. 61 controls cited
  47 of the 160 recommendations at the re-map (69 and 51 after the tightening above); the rest are deliberately uncited, each with its reason, in
  `Config/cis-m365-uncited-controls.json`. Expect the CIS card to score fewer controls and to move: it now measures
  only what the tool verified against this benchmark. The report, workbook and playbook name v7.0.0. New:
  `Config/framework-baselines/cis-m365-v7.0.0.txt` (the 160 numbers) and `docs/TP-CIS-M365-ALIGNMENT.md` (every
  citation's reason, the evaluator fixes that would earn dropped citations back, and the recommendations no control
  checks). `TP.FrameworkAccuracy.Tests.ps1` rejects a number not in v7.0.0 and a baseline document or publisher label
  that disagrees; `TP.FrameworkCoverage.Tests.ps1` accepts an empty CIS citation only for a listed control.

- **[Accuracy] INT-2.2 judges the 17 ASR rules of the CIS Intune for Defender Antivirus benchmark, each in its
  required mode.** The approved rule list held Microsoft's three standard protection rules and required Block for
  every listed rule. With the owner's approval (2026-10-25) `Config/asr-required-rules.json` now holds the 17
  attack surface reduction rules of the CIS Microsoft Intune for Microsoft Defender Antivirus Benchmark v1.0.0,
  Level 1 (2.10 to 2.26), and each entry carries the modes that meet it: 11 rules require Block, and the 6 the
  benchmark accepts at "Audit or higher" (all Office applications creating child processes, the prevalence, age or
  trusted-list rule, obfuscated scripts, Office communication applications creating child processes, PSExec and WMI
  process creation, advanced ransomware protection) accept Audit, Warn or Block. `Test-TPAsrRuleSet` honors each
  entry's `Accept` list (an entry without one still requires Block); a shortfall names the rule, its mode and what it
  requires; a pass names the rules running in Audit. Expect INT-2.2 to fall on tenants that enabled only the three
  standard rules. Fourteen of the rule ids are name fragments, because Microsoft publishes no Graph sample of the ASR
  keys; a fragment that matches nothing is a false NotConfigured, never a pass, and `docs/TP-LIVE-VALIDATION.md` asks
  the first live run to confirm them. `TP.ExpectedStateEvidence.Tests.ps1` pins the list, the modes and the judgment.
- **[Accuracy] INT-1.5 judges the antivirus policy against the CIS Intune for Defender Antivirus benchmark,
  not three settings.** INT-1.5 passed any assigned Intune Defender Antivirus policy that turned on real-time,
  cloud-delivered and PUA protection, whatever else it left unset. With the owner's approval (2026-10-25,
  `Config/tp-standards.json` `IntuneAntivirusBaseline`) it now judges the 30 settings of the CIS Microsoft Intune
  for Microsoft Defender Antivirus Benchmark v1.0.0, Level 1 - Workstation, that live in the Endpoint security
  Antivirus profile (`Config/cis-intune-defender-av.json`): every one must be set by policy to a value the
  benchmark accepts, across every assigned policy. A setting set below the benchmark, or set by no policy, is a
  shortfall named with its value, the requirement and the Windows default; a value Microsoft does not document is
  not assessed, never compliant. The accepted values are Microsoft's (Policy CSP and Defender CSP references), not
  the benchmark's audit registry values, several of which are inverted relative to what Intune stores. The catalog
  accounts for all 55 recommendations: the 17 attack surface reduction rules stay with INT-2.2 and its approved
  rule set, Level 2 items are outside the approved profile, and four Administrative Templates settings plus
  Remote Encryption Protection, which the collector cannot read, are recorded as an evidence limit every report
  shows. The collector stores each policy's setting values (`AvSettingValues`); a results file from before that,
  or a withdrawn approval, keeps the three-setting judgment. Expect more INT-1.5 Partials: most tenants configure
  part of the benchmark. Not yet verified against a live tenant; `docs/TP-LIVE-VALIDATION.md` says what to check.
  `TP.IntuneAvBaseline.Tests.ps1` pins the catalog, the approval, the readers, the judgment and the real collector.
- **[Security scanning] Two scans now look at the tool running: a dynamic scan of the web GUI and a
  vulnerability scan of the OSS Scanner image.** Every scan so far read code. `.github/workflows/dast.yml`
  starts the real `-Web` server on loopback over a data-only fixture (`tools/New-TPWebScanFixture.ps1`) and
  runs OWASP ZAP's baseline scan with the AJAX spider against it, so `app.js` runs, `/api/runs` is read and the
  framed report is opened, with the passive rules the pinned image ships (`-silent`: zap-baseline otherwise downloads rule
  add-ons at start, and the first CI run judged with three rules the same image never raised offline); every alert
  not reviewed in `.zap/rules.tsv` with its reason fails the job. The scan also added a `Permissions-Policy` header
  that grants no browser feature, which the first CI run reported missing. Its first
  run found one real thing: the GUI's own page sent `style-src 'self' 'unsafe-inline'`, which it never needed
  (`app.js` styles through the CSSOM, which CSP does not restrict). `style-src` is now the template's third
  value: the GUI's pages send `'self'`, and only the two routes that serve a run's report add `'unsafe-inline'`,
  because `Publish-TPAssessmentHTML` emits inline style attributes no CSP hash can cover. The OSS Scanner image
  workflow now scans the built image with Trivy for HIGH and CRITICAL vulnerabilities (SARIF to Code Scanning;
  `--ignore-unfixed`, since nothing in this repository can act on a CVE the distribution has not fixed) and checks
  the Dockerfile against Trivy's rules at every severity; a finding passes only when reviewed into
  `.trivyignore.yaml` with a statement. Its first run found that the image ran as root (DS-0002): it now drops to a
  system user before the scanner runs it. Both scanners run from images pinned by tag and digest in one-line
  Dockerfiles under `.github/scanners/` that Dependabot's docker ecosystem tracks with the same seven-day cooldown
  as everything else, and each job reads the FROM line and runs exactly that image. That tracking is not
  optional: the base-image digest pinned on 2026-10-19 was gone from MCR by 2026-10-24 (the tag was re-pushed
  and the registry answers 404 for the old digest); Dependabot had already moved `main` to the new one, and a
  scanner digest sitting in a workflow step would have rotted the same way with nothing to move it.
  `docs/security/TESTING-METHODOLOGY.md` maps every scan in CI to its PTES phase and says plainly which phases
  nothing here automates: the dynamic scan is passive and no exploitation is attempted, so it is a scan, not a
  penetration test. `TP.RuntimeScans.Tests.ps1` pins the pins, the gates and the reason on every exception, and
  `TP.WebServer.Tests.ps1` pins the per-route `style-src` against the live server.

- **[Supply chain] The runtime dependencies are pinned, and Dependabot or the weekly check keeps them current.**
  The Microsoft modules the tool signs in with, ExchangeOnlineManagement 3.10.1, Microsoft.Graph.Authentication
  2.41.2 and MicrosoftTeams 8.0.0, are now pinned in `tools/pinned-modules.psd1` by exact version and gallery
  SHA-256, each verified against the gallery before it was recorded. The weekly freshness check reads that file,
  so it reports a newer release once it has been public for seven days and fails when the same major version has
  moved on. CI does not install these modules (about 500 MB), so the pin is the version the tool is validated
  against, not something CI loads. The Python packages the tool uses at run time, openpyxl 3.1.5 and pypdf (6.20.1 then; 6.21.2 since the entry above),
  move to hash-locked requirements files that Dependabot's pip ecosystem for `/.github` already watches (weekly,
  7-day cooldown), and **the recorded hashes now gate the install**. They did not at first: the installer read a
  version out of the file and then ran `pip install openpyxl==3.1.5`, which verifies no hash, so a compromised
  index, mirror or proxy could serve different content for the same version while the file's own header promised
  `--require-hashes`. Every install now runs `--require-hashes --only-binary=:all: -r` against the file that pins
  the package, so pip checks each wheel against a recorded SHA-256 before unpacking it and never builds an sdist,
  which no wheel hash would cover. The packages live in two files, `.github/runtime-xlsx-requirements.txt`
  (openpyxl, et-xmlfile) and `.github/runtime-pdf-requirements.txt` (pypdf, typing_extensions), each carrying its
  own dependency closure: pip verifies a whole requirements file in hash mode and refuses a package named on the
  command line for having no hash of its own, so a single file would have made the optional pypdf install
  mandatory. The installer reads each version from the file that pins it instead of hard-coding it, and
  `TP.RuntimePins.Tests.ps1` keeps the pins exact, keeps each file independently installable, fails any `pip
  install` in the installer that drops `--require-hashes` or names a bare `package==version`, and keeps the files
  in agreement with the SBOM and the docs. The PowerShell Gallery is not a Dependabot ecosystem, so the Microsoft
  modules are covered by the freshness check rather than Dependabot.

- **[CI] The suite runs under Pester 6.2.0.** `tools/pinned-modules.psd1` moves Pester from 5.9.1 to
  6.2.0 (released 2026-09-09, gallery SHA-256 pinned as before), so CI, the Windows job and the OSS
  Scanner image all run it. Two changes were needed. The test gate imported Pester with
  `-MinimumVersion 5.5.0 -Force` on top of the copy each job had already imported; Pester 6 loads a
  compiled assembly that cannot be loaded twice into one session, so the second import failed and
  left `Should` with no operators. The gate now keeps a Pester already loaded, imports the pinned
  version when none is, and refuses (with the remedy) a loaded version that is not the pin, so a
  local run cannot pass under a Pester CI does not use; `TP.TestGate.Tests.ps1` pins that. And
  Pester 6 throws on a call that no `-ParameterFilter` mock matches where Pester 5 fell through to
  the real command; the one test that relied on that (the web link guard hiding `LinkTarget`) now
  forwards every other field to the real function through a default mock. Every other test file
  passed unchanged: 3,543 passed, 22 skipped, before the fix.
- **[CI] GitHub builds the OSS Scanner image.** `.github/workflows/oss-scanner-image.yml` builds
  `.oss-scanner/Dockerfile` on every pull request and push to main that changes its inputs (the
  Dockerfile and its requirements, `.dockerignore`, the pinned-module installer and pins, the
  manifest and loader) and weekly, then starts the image with `--network none` and imports the
  module, as the scanner runs it. A broken pin, a base-image digest gone from the registry or a
  module that no longer imports fails a check here instead of a scanner submission, and no
  workstation needs Docker. Nothing is pushed to a registry; the job has read-only access.
  **Errors surface.** The image ran its tests with a bare `Invoke-Pester` and a `FailedCount` check
  and kept going whatever happened, so a failure inside the image was only a warning line in a log
  nobody read. It now runs them through `tools/Invoke-TPTestGate.ps1` (the gate CI uses: every file
  parses, tests run, nothing fails) and records the exit code, log and NUnit results in `/oss-test`;
  the image still builds on a failure, so the scanner can run, but the workflow reads the code back
  out of the image, fails the check on anything but 0, names the failing tests and publishes the
  log as an artifact. **Dependencies stay current.** The image now applies Ubuntu's security updates
  on top of the pinned base image (a local build showed 55 packages behind). And because Dependabot
  cannot read the PowerShell Gallery, `tools/Test-TPPinnedModuleFreshness.ps1` runs weekly (and on
  demand) and fails when a pinned module has a newer release in its major version that has been
  public for seven days; a new major version is reported as a warning, since it is a migration, not
  a pin bump. Its first run found Pester 5.9.1 against the pinned 5.8.0, now bumped (the full suite
  passes under it), and reports Pester 6.x as available for a planned migration.
- **[CI] 580 stale Code Scanning alerts close, and the OSS Scanner image is pinned.** On 2026-05-28
  the PSScriptAnalyzer job uploaded every Warning to Code Scanning under the `psscriptanalyzer`
  category; days later it was changed to upload only when there were Error findings, so that
  category never received another analysis and those alerts (BOM encoding, plural nouns, empty
  catch blocks, on `NRG-*` files since renamed) stayed open. Code Scanning closes an alert only when
  a later analysis in the same category stops reporting it, so the job now uploads its SARIF on
  every run, empty when there are no Errors; only Error findings are reported, as before. Scorecard's
  Pinned-Dependencies alerts on `.oss-scanner/Dockerfile` are fixed: the base image is pinned by
  digest, openpyxl and yamllint install by exact version and SHA-256 (`.oss-scanner/requirements.txt`,
  wheels only), Pester and PSScriptAnalyzer through `tools/Install-TPPinnedModule.ps1`, and
  Dependabot tracks the image and the requirements. `TP.WorkflowSecurity.Tests.ps1` pins each.
- **[CI] Microsoft's InjectionHunter rules gate every pull request.** CodeQL does not analyze
  PowerShell, so nothing looked for code-injection patterns in the tool's own language.
  `tools/Invoke-TPSecurityAnalysis.ps1` now runs InjectionHunter 1.0.0 (pinned and hash-verified like
  the analyzer) after the security rules: `Invoke-Expression`, `Add-Type`, `ScriptBlock.Create`
  and the other dangerous methods, `cmd`/`powershell` given an expandable string, dynamic member and
  method names, and hand-rolled quote escaping. Its rules are deliberately broad, so a finding passes
  only when it is reviewed into `tools/injection-baseline.json` with the reason it is not an
  injection (matched by file, rule and code text, with a count, so a second copy of a reviewed line
  is new; an entry nothing matches fails as stale), or when it is a `-replace` whose every
  replacement is the empty string, which the gate proves from the AST because the rule cannot tell
  a removal from an escape. The first run found 97: 43 removals, 54 reviewed (19 in shipped code,
  each with its own reason; the rest in tests). Review found one gap: the Exchange recipient
  resolver quoted an inbox rule's legacy DN into a `Get-Recipient -Filter` by doubling the ASCII
  apostrophe but did not refuse U+2018..U+201B, which PowerShell syntax also reads as quotes, so a
  crafted DN could have widened the filter to another recipient and classified the rule by the
  wrong object. It is now refused before any lookup (not asked, never answered), pinned in
  `TP.ExchangeTruth.Tests.ps1`.
- **[CI] PSScriptAnalyzer's security rules block a merge, and CI's modules are installed by hash.**
  The rules that catch `Invoke-Expression`, plain-text and wrongly typed credentials, unencrypted
  authentication, MD5 and SHA-1, and hard-coded computer names are Warning severity, and the
  PSScriptAnalyzer job fails on Error only, so they were reported and never stopped a merge. A new
  **PowerShell Security Analysis** job runs them through `tools/Invoke-TPSecurityAnalysis.ps1`
  (rules in `PSScriptAnalyzerSecurity.psd1`) at every severity: any finding fails, an in-source
  `[SuppressMessage()]` included, and the SARIF goes to Code Scanning on every run so a fixed alert
  closes. Nothing in the tree trips them today. CI also installed PSScriptAnalyzer, Pester and Pode
  by version range with no hash check; `tools/Install-TPPinnedModule.ps1` now installs each by exact
  version and the SHA-256 of its gallery package (`tools/pinned-modules.psd1`: PSScriptAnalyzer
  1.25.0, Pester 5.8.0, Pode 2.14.1), refuses a package whose hash differs before reading it,
  refuses an entry that would land outside the module folder, and every job imports the pinned
  version explicitly. `TP.SecurityAnalysis.Tests.ps1` drives the installer with good, tampered and
  path-escaping packages, drives the gate's decision and SARIF, and fails a workflow that installs a
  module any other way.
- **[CI] The workflows are audited for security on every pull request (zizmor).** The workflows are
  the supply chain of the tool: the release job publishes the archive and signs its provenance.
  `.github/workflows/zizmor.yml` runs zizmor at its strictest persona (`auditor`), every severity
  and confidence, with the online audits (impostor commits, known-vulnerable actions) on the job's
  read-only token; any finding fails the job and the SARIF goes to Code Scanning. zizmor is
  installed by exact version and SHA-256, wheel only (`.github/zizmor-requirements.txt`), and
  Dependabot keeps it current. Its first run found 22 items, all fixed here: every workflow now has
  a concurrency group (pull-request runs cancel their superseded run; main, schedule and release
  runs are never cancelled), Scorecard no longer grants `read-all` at the workflow level, each
  permission says why it is needed, and Dependabot waits seven days after a release before
  proposing it. `TP.WorkflowSecurity.Tests.ps1` pins the gate, the hash-locked install, a reason on
  any suppression, SHA-pinned actions, `persist-credentials: false`, a concurrency group and no
  workflow-level write access. The online audit also found three pin comments naming a major tag
  that has since moved (`# v6` beside the SHA of checkout v7.0.1, `# v4` for CodeQL v4.38.3,
  `# v7` for upload-artifact v7.0.2); every pin comment now names the exact release, and the test
  requires `# vX.Y.Z`. yamllint, which the docs-lint job installed unpinned, is now hash-locked the same way
  (`.github/yamllint-requirements.txt`, every wheel of each release). SECURITY.md also no longer says four workflows' triggers are
  commented out; they run on every pull request.
- **[Fix] SPO-1.4 and SPO-3.4 (guest access expiration) cite CMMC AC.L1-3.1.1, not AC.L1-3.1.2.** Both
  evaluators read the SharePoint shell's `ExternalUserExpirationRequired` and `ExternalUserExpireInDays`
  and pass only when guest access lapses after a finite number of days: who keeps access, which is
  3.1.1 (objective [d], system access limited to authorized users), not the types of transactions and
  functions a user may execute (3.1.2). Follows the AC.L1-3.1.2 correction of AAD-8.2, SPO-3.1,
  AAD-12.2 and AAD-12.3; the baseline document and the `TP.FrameworkAccuracy.Tests.ps1` pin follow.
- **[Fix] The three controls of the AC-2(9) correction, and AAD-12.2 beside them, cited CMMC
  AC.L1-3.1.2, the types of transactions and functions a user may execute, for checks it does not
  describe.** AAD-8.2 and SPO-3.1 (a review of privileged access) now cite AC.L2-3.1.5, least privilege
  including privileged accounts, whose objective [b] is access to privileged accounts authorized in
  accordance with least privilege; AAD-3.5, AAD-3.6 and AAD-15.1 already cite it. AAD-12.3 and its
  sibling AAD-12.2 (licensed member and guest accounts with no sign-in for 90 days) now cite
  AC.L1-3.1.1, limit system access to authorized users, whose objective [d] is exactly what an account
  nobody uses fails. The baseline documents carry the same rows and `TP.FrameworkAccuracy.Tests.ps1`
  pins the four. The SSP joins each control to its 800-171 requirement through this column, so the
  four move with it; 3.1.1, 3.1.2 and 3.1.5 each keep automated evidence and the 41-of-110 count does
  not change. Raised on 2026-10-18.
- **[Fix] Three controls cited 800-53 AC-2(9), the restriction on shared and group accounts, for
  checks it does not describe.** AAD-8.2 (a recurring access review of privileged directory roles)
  and SPO-3.1 (site collection administrators reviewed) now cite AC-6(7), Review of User Privileges:
  the periodic review of the privileges assigned to a role to validate the need for them. AAD-12.3
  (licensed member accounts with no sign-in for 90 days) now cites AC-2(3), Disable Accounts, which
  names an account inactive for a defined period and is what its sibling AAD-12.2 already cites.
  `Config/nist-800-53-catalog.json` gains AC-6(7) and drops AC-2(9), which nothing cites now, the
  baseline documents carry the same rows, and `TP.FrameworkAccuracy.Tests.ps1` pins the three. Raised
  on 2026-10-16, before it reached a client report.
- **[Tests] The DNS suites no longer reach crt.sh.** `TP.DnsCollector`, `TP.DkimRotation` and
  `TP.DnsCollectorShape` stubbed `Invoke-WebRequest`, which the collector stopped using when the
  crt.sh and MTA-STS reads moved to the bounded HttpClient reader (`Get-TPBoundedHttpText`, 30 s and
  10 s timeouts), so every collector run in those suites fetched crt.sh for real and the suites took
  as long as crt.sh took: 53 s, 14 s and 4.5 s locally (now 7.5 s, 1.4 s and 1.0 s), and the Pester job
  on main ran past its 30-minute ceiling on 2026-10-15 while the same tree had passed in 19 minutes.
  The three suites now inject a `Get-TPBoundedHttpText` that throws, and the MTA-STS context answers
  only its own URL.
- **[Fix] DNS-1.4 reads the MTA-STS policy when only the workstation's resolver cannot find the policy
  host.** `Test-TPSafeProbeTarget` resolved `mta-sts.<domain>` (and the MX and autodiscover hosts it
  guards the certificate probes with) through the operating system's resolver only. On the 2026-10-15
  live run both tenant domains' hosts, CNAMEs to a GitHub Pages host, came back "No such host is known"
  from the operator's network, as they had on every run since 2026-09-25, while the `_mta-sts` TXT
  records resolved over DNS over HTTPS, so two domains whose policies read `mode: enforce` were "not
  assessed". The guard now asks the tool's own resolver chain (`Resolve-TPPublicHostAddresses`: A and
  AAAA through `Resolve-TPDns`) when the workstation cannot answer, validates every address exactly as
  before and pins the fetch to it, and reports which resolver answered; the collector keeps that beside
  the policy (`PolicyHostResolvedBy`, `WorkstationResolverError`, a line in `Errors`) and the DNS-1.4 pass
  says the host was resolved through public DNS and the assessor's network is what could not. An
  authoritative no-record from public DNS is still the Gap, a public lookup that did not complete is
  still not assessed with both resolvers named, and the workstation's own answer is still used first.
  Also removes the paragraph the #173 merge duplicated in `CLAUDE.md`.
- **[New] Approved emergency-access exclusions.** A Conditional Access control judged on combined coverage
  reported a Partial whenever every qualifying policy excluded the same principals, which is exactly how
  Microsoft says emergency-access accounts are configured. The owner's rule (2026-10-15): judge whether an
  exclusion is appropriate, not whether one exists, and an account's name alone proves nothing. The
  per-tenant exceptions file (`Config/baseline-exceptions/<tenant>.psd1`) gains an `EmergencyAccess` block
  naming each approved principal by Entra object id with approver, approval date and review date (a group
  may be approved; the finding then says its membership was not resolved; a role never is), read by
  `Get-TPBaselineExceptions` under the same date rules as an exception. Every coverage finding now carries
  its shared exclusions as structured `AffectedObjects`, and `Set-TPEmergencyAccessApproval` (run after
  evaluation and on `-FromResults`, before license gating) rewrites a Partial whose only shortfall is such
  an exclusion to Satisfied, prefixed `Approved emergency-access exceptions:`, naming the principals and
  keeping the original result; a principal not on the record, or lapsed, keeps the finding Partial with the
  record's answer appended. An exclusion is approved only when it is the finding's only shortfall and every
  component was established (every other shortfall and unestablished component is recorded beside it), a republish restores the pre-approval result (a license-gated wrapper
  included) and judges it against the current record, exclusions the policies do not share stay a blocker, and the
  exception cmdlets write the block back as read. Applies to AAD-1.1, AAD-1.2,
  AAD-1.3, AAD-1.4, AAD-1.5, AAD-11.1, AAD-2.3 and INT-1.2.
- **[Fix] Five verdicts corrected from the 2026-10-15 live run.** DEF-5.1 scored a High Gap for spoofed-sender
  allow entries, which Microsoft says never expire and cannot be time-boxed, so every tenant with a
  phishing-simulation or relay spoof allow failed a control it could not act on; the collector now asks the
  cmdlet which domain, address, URL and file allow entries never expire (`-NoExpiration`), the evaluator
  judges only those (an empty ExpirationDate is the 45-days-after-last-use default, not "never"), spoof
  entries are listed for review, and an unread filter leaves the control not assessed. PVW-4.4 scored
  missing record labels as a Gap on Business Premium, which Microsoft licenses for retention labels but not
  for declaring records; its license requirement is now E5-class (the E5 information-protection plan together with the
  records-management plan) and the finding is an upgrade opportunity there. DNS-2.4 flagged issuers seen only on certificates that expired years ago; the collector records the
  issuers of certificates still valid and the evaluator judges those, reporting expired-only issuers as
  history. AAD-4.3 said guests "may have" excessive permissions and labeled the ids backwards; it now names
  the role behind each id Microsoft documents and does not judge a fourth. TMS-4.4 counts the live-events attendee setting through February 28, 2027, the date through which
  Microsoft supports events scheduled before the June 30, 2026 retirement (the whole day, in every time zone). DEF-5.1's inline
  entry lists are bounded to five names plus the count of the rest, and the spoof entries to confirm are named in the
  finding's current value, which is what the HTML report shows for a pass.
- **[Fix] AAD-2.3 and INT-1.2 judge the device requirement on who is protected.** Both controls credited a
  compliant-device policy from a private check: INT-1.2 read "All users" and "All applications" only, so a
  policy that excluded users or applications, applied to the browser alone, or was limited to a platform, a
  location or a device filter still passed and the finding claimed protection for everyone; AAD-2.3 counted
  any enabled policy requiring a device whatever its scope, so a policy on one group passed the control for
  the tenant. One shared judgment (`Get-TPCADeviceComplianceCoverage`, the same combined-coverage helper
  the MFA, legacy-authentication and device-code controls use, with the interactive client app types) now
  decides both: Satisfied only from enabled policies requiring a compliant or hybrid-joined device of all
  users on all applications with no narrowing; a principal every such policy excludes is Partial naming it;
  different exclusions are not assessed; a narrower policy is a Gap that names why; one that lists the
  device only as an alternative beside MFA stays Partial, named; a report-only policy that would cover
  everyone is Partial, named as staged. The automation audit now follows a verdict helper that renders
  through another helper.
- **[CI] The test suite is judged by one gate, and `FailedCount` is not it.** A container that fails DISCOVERY runs
  no tests, so it reports no failures. The merge resolution between #162 and #156 dropped one closing brace in
  `Testing/TP.IdentityTruth.Tests.ps1`; the local check that approved it read `FailedCount`, saw 0, and Pester on
  main then failed at parse before a single test ran (CI runs 554 and 556, fixed by #164). A run whose test path is
  a typo passes the same check for the same reason: no files, no tests, no failures.
  `tools/Invoke-TPTestGate.ps1` is now the one gate. It AST-parses every test file in `Testing/` and
  `Email-IR/Testing/` first and reports each file and line (the inline CI loop it replaces read only `Testing/`),
  then accepts the run only when Pester returned a result that says `Passed`, at least one test ran, and no failed
  test, block or container is reported — plus the per-container scan, because a discovery failure lands there while
  every count stays at zero. Each field is read through `PSObject.Properties`, so a shape the installed Pester does
  not emit reads as "not reported" rather than as a zero that passes. Both CI Pester jobs (Ubuntu tree, Windows web
  GUI) call the gate instead of `Invoke-Pester`, and so do the README and the pull-request checklist.
  `TP.TestGate.Tests.ps1` drives it with the failed-container, failed-block, zero-test and missing-field shapes,
  with an unclosed `Describe` in a temp directory, and fails if a workflow calls `Invoke-Pester` directly. Suite
  count 116 -> 117 (main added TP.OutputFolderProbe.Tests.ps1 in the same window).
- **[Fix] EXO-7.2 recognizes Exchange's not-found answer when the module renders it without the exception
  type.** The REST-backed cmdlets of ExchangeOnlineManagement 3.x render a server error as `||Message` with
  the type blank, so `Get-Recipient`'s "The operation couldn't be performed because object '<legacy DN>'
  couldn't be found on '<server>'" carried no `ManagementObjectNotFoundException` anywhere and the resolver
  filed it as "could not ask". On the 2026-10-15 live run two inbox rules forwarding to deleted or
  unmigrated identities therefore kept EXO-7.2 "not assessed", the same symptom #154 fixed for the RPS
  shape. `Test-TPExoNotFoundError` now also recognizes Exchange's own not-found sentence (ASCII or
  typographic apostrophe), so those rules file as Orphaned and the control is a Medium Gap naming them. The
  `EXO-RecipientLookup` exception now records the error id beside the message, so the next unfamiliar shape
  is diagnosable from the results file.
- **[Fix] A run refuses an output folder that cannot hold a protected file BEFORE any sign-in.** The
  2026-10-15 live run from an external drive signed in to four services, collected for six minutes and
  then ended at the results write with "Attempted to perform an unauthorized operation" and nothing
  written: a volume without access control lists (exFAT, FAT32) accepts the create and refuses the DACL
  the writer insists on. `Test-TPSensitiveOutputFolder` (in `Lib/Set-TPSensitiveFileAcl.ps1`) now writes
  a throwaway file through the real writer, reads the protection back and removes it, and every entry
  point (single run, batch, sign-in triage, email assessment, batch triage) calls it before its first
  sign-in, exiting 4 with the folder, what the volume reports and the `-OutputPath` remedy. The writer's
  own refusal names the volume format too. The claim that a volume cannot hold an access control list is made
  only for the FAT family; any other format is reported with the writer's reason, never blamed. The batch
  runners probe after their own `-WhatIf` exit (their switch is not `$WhatIfPreference`) and include each
  selected client's folder that already exists; `-RegisterApp` and `-WhatIfConnections` skip the probe, since
  they write nothing under `-OutputPath`. A Unix mode that cannot be read back is a refusal, never a pass.
  `TP.OutputFolderProbe.Tests.ps1` pins the probe, the message and the ordering in all five entry points.
- **[Fix] The report site renders light whatever the browser prefers.** The site alone among the HTML
  deliverables followed the browser's dark preference, and its dark branch kept the profile's navy for
  headings and the browser's default blue for links on a dark background, which read as unreadable with no
  way back to light. The dark branch is gone, the page declares `color-scheme: light`, and links use the
  profile's accent token. `TP.ReportSite.Tests.ps1` pins all three on every page.
- **[Detection] INT-1.1 reads each compliance policy's non-compliance actions and can be satisfied.** The control
  required "an assigned compliance policy per enrolled platform, each with a non-compliance action" but the collector
  never read the actions, so every tenant with full platform coverage, the first live run included, read "not
  assessed" and the NRG baseline counted the control as not verified forever. The compliance collector now asks for
  `scheduledActionsForRule` with the policies (one request, no new scope; a tenant that refuses the nested expand is
  read without it and every policy records `ActionsRead = false`), and the evaluator credits a policy only for an
  action that does something to the device or its access (mark noncompliant with its grace period, retire, wipe,
  lock, remove access): all policies acting is Satisfied, a notification-only policy is a shortfall (Partial), and
  actions not read, an older results file included, leave the control not assessed. The finding states that the
  configured actions are read from the policy, not whether Intune applied them to a device. The one entry in
  `Config/evidence-limits.json` (INT-1.1's "never Satisfied" boundary) is lifted; the mechanism stays, and
  `TP.EvidenceLimits.Tests.ps1` now proves it with a mocked limit. `TP.IntuneTruth.Tests.ps1` drives the collector
  with the Graph shape, the refused-expand fallback and the three verdicts.
- **[Fix] The HTML report's brand colors render again.** Under a profile, the report's stylesheet carried
  `System.Collections.Specialized.OrderedDictionary` where the primary color belonged and a hashtable's type name
  for the accent, so the header gradient and footer background declarations were invalid CSS and the header lost its
  background (first live run under the NRG profile, 2026-10-14). PowerShell variable names ignore case: the publisher
  kept the colors in `$P`, `$S` and `$A`, and two loops lower in the same function iterate `$p` and `$a`, so the last
  Conditional Access policy and the last attachment were printed as colors. The colors are now `$brandPrimary`,
  `$brandSecondary` and `$brandAccent`; `TP.Profile.Tests.ps1` renders the report with a brand, a policy and an
  attachment and reads the `:root` colors back, and a static test fails any publisher that uses one single-letter
  variable name in two casings inside one function. A `-FromResults` republish of an affected run fixes its report.
- **[Docs] Client-facing text names what Microsoft runs today.** From the 2026-10-15 currency scan. PVW-3.3
  pointed at `compliance.microsoft.com`, the retired classic compliance portal; it now names the Microsoft
  Purview portal (purview.microsoft.com), in the control, the evaluator and `baselines/purview.md`. TMS-2.2
  described and remediated "Teams app permission policies" and the Permission policies page, which Microsoft
  replaced with app centric management (org-wide app settings plus per-app availability) in the 2025
  auto-migration; the control and `baselines/teams.md` now describe that model. The Conditional Access
  template `mfa-azure-mgmt` states that Microsoft enforces MFA on these sign-ins itself (admin portals since
  October 2024; Azure CLI, PowerShell and REST create, update and delete operations from October 2025), so a
  missing tenant policy no longer means those sign-ins go unprompted. EXO-1.2 and EXO-1.6 carry Microsoft's
  published timeline for Basic authentication on SMTP AUTH (Exchange Team, January 2026: unchanged until the
  end of December 2026, then disabled by default for existing tenants with re-enablement possible, final
  removal to be announced in the second half of 2027), so a client reading the finding knows the password
  path is still open today. CLAUDE.md now gives the Defender collector's real path (`Collectors/EXO/`) and
  the PowerShell floor the Exchange module imposes (7.4 or later) beside the module's own 7.0. No verdict
  changes.
- **[Fix] EXO-1.1 no longer passes on a sampled mailbox's `AuditEnabled` when the organization switch was not
  read.** The evaluator took "every sampled mailbox reports AuditEnabled = True" as proof that organization-level
  mailbox auditing is on when `Get-OrganizationConfig` had failed, and docked a Partial when a sampled mailbox
  reported False. Microsoft documents (Manage mailbox auditing) that while mailbox auditing on by default is on,
  `AuditEnabled` always displays True and setting it False is ignored, and that while it is off nothing is audited
  whatever the mailbox says, so the sample is never evidence of the switch in either direction. An unread switch is
  now not assessed, naming it, with the control's citations; the sample is reported as informational beside the
  organization verdict. Found by the 2026-10-15 currency review.
- **[Fix] AAD-12.2 and AAD-12.3 say "license", not "collection failed", on tenants without Entra ID P1.**
  The inventory collector selected `signInActivity` in its guest and member queries; Microsoft documents that
  property as requiring Microsoft Entra ID P1 or P2, and Graph refuses the whole query without it ("Neither
  tenant is B2C or tenant doesn't have premium license"). On Business Standard and Office 365 E3-only tenants
  the guest list itself was lost, both controls read "enumeration did not complete", and the Scope section
  filed them as data that could have been collected. On that error the collector now re-reads the accounts
  without `signInActivity`, records `SignInActivityLicensed = $false`, keeps the guest list for the controls
  that only count guests, marks no account stale, and registers the reason; the two controls report the
  license as an upgrade opportunity (the marker the scope classifier and Upgrade Unlocks key on), and both
  controls now carry `M365 Business Premium or Entra ID P1` as their license requirement. Any other failure
  of the read still fails the section. Found by the 2026-10-15 currency review.
- **[Fix] INT-4.2 no longer scores a Gap from the tenant-wide Windows Hello policy alone.** The evaluator
  read only the Intune enrollment-time (tenant-wide) Windows Hello for Business configuration and scored a
  Gap when it was disabled or not configured, while conceding in the same sentence that an Account
  protection or settings-catalog policy "is not read here". Microsoft's guidance (Configure Windows Hello for
  Business, Intune section) says that tenant-wide policy "is usually disabled and Windows Hello for Business
  is enabled using a policy targeted to a security group", and since July 2024 the supported profile is the
  endpoint-security Account protection profile (also in the settings catalog). A tenant following
  Microsoft's pattern therefore read as a Gap. A disabled or unconfigured tenant-wide policy is now not
  assessed, naming the policy to confirm; Satisfied still needs the tenant-wide policy to enable it. The
  limit is recorded in `Config/evidence-limits.json` (rendered with the control on every surface),
  `coverage-exceptions.psd1` (ImplementationPending: the targeted policies are not read yet) and
  `docs/TP-DETECTION-LIMITS.md`. Found by the 2026-10-15 currency review.
- **[Fix] AAD-9.1 no longer passes every tenant from a property that no longer exists.** The collector read
  `featureSettings.numberMatchingRequiredState` from Graph v1.0; the `microsoftAuthenticatorFeatureSettings`
  resource now defines only `displayAppInformationRequiredState` and `displayLocationInformationRequiredState`,
  so the read always came back empty, the evaluator mapped empty to "default", and "default" was Satisfied:
  an unearned pass in every score, with a remediation naming a setting that no longer exists. Microsoft has
  required number matching for every Authenticator push notification since May 2023 and users cannot opt out,
  so there is no tenant setting to read or score. The control is now recorded as enforced by the platform
  (NotApplicable with its citations, the TMS-2.5 pattern, listed in `coverage-exceptions.psd1`), the control
  text says so, the remediation points at the additional-context settings that remain configurable, and the
  SCuBA alignment note records that MS.AAD.3.3v2's login-context requirement is collected and not scored.
  Found by the 2026-10-15 currency review.
- **[Fix] A Purview control that was not assessed says why.** On the 2026-10-14 live run PVW-2.6 read
  "AutoLabelPolicies was not collected; not assessed." while the Exceptions array said that
  `Get-AutoSensitivityLabelPolicy` was not available to the signed-in account (a missing Purview role), so the
  ticket raised from the report could not say what to do. The Purview collector now records the reason beside
  each failed section (`Data.SectionErrors.<Section>`: the cmdlet-availability sentence with its role hint, or
  the thrown message), which travels with the results file, and the seven Purview findings built from the
  "was not collected" boilerplate go through `Get-TPSectionNotCollectedDetail`, which keeps that sentence as
  the prefix (every consumer that keys on it is unchanged) and appends "Reason recorded by the collector: ...",
  reading the registered exception as a fallback on a live run and capping a long message. Six of the seven
  findings also carried no framework citations and so vanished from the NIST rollup when not assessed; they
  carry them now. A results file from before `SectionErrors` keeps the plain sentence. The other collectors
  do not record section reasons yet; the helper returns the plain sentence for them.
- **[Fix] AAD-6.2 judges the Microsoft-managed user consent policy instead of calling it custom.** Microsoft's
  default for new tenants, `microsoft-user-default-recommended` ("Let Microsoft manage your consent
  settings"), lets users consent to any user-consentable delegated permission from any publisher except the
  file, site, mail, calendar, chat, online-meeting, contacts, tasks and people scopes Microsoft lists; its
  companion `microsoft-user-default-allow-consent-apps` lets users consent to named mail clients for mail
  scopes. The evaluator knew only the legacy and low-impact built-ins and filed anything else as "a custom
  permission grant policy that requires manual verification", so every tenant on Microsoft's own default was
  not assessed. The managed policy is now a Partial: verified for the scopes it blocks, a shortfall for every
  other delegated permission it still allows against the baseline's "disabled, or low-impact from verified
  publishers"; the mail-client companion is named beside either built-in and never called custom; the legacy
  policy beside the managed one is still a Gap; a policy that is none of Microsoft's built-ins is still not
  assessed. `TP.ComponentVerdicts.Tests.ps1` pins each.
- **[Detection] PVW-4.1 judges Audit (Premium) from the licensing the tool already reads.** The evaluator
  read `AuditConfig.AdvancedAuditEnabled`, a key no collector populates, and so emitted "requires manual
  verification in the Purview compliance portal" on every tenant, while the fact that decides the control sat
  in the same results file. Audit (Premium) is a licensed capability, not a switch: Microsoft records the
  Premium events (MailItemsAccessed, Send, SearchQueryInitiated) for users whose assigned subscription carries
  the Microsoft 365 Advanced Auditing service plan, on top of a unified audit log that is on. The control now
  reads the tenant's subscriptions and their service plans (`AAD-Inventory` SubscribedSkus, through the
  PVW-4.1 rule in `Config/license-service-plans.json`), the unified audit log switch (`Purview` AuditConfig)
  and each user's assigned subscriptions (`AAD-Users` now stores `AssignedSkuIds` beside `LicenseCount`;
  SKU ids are not personal data). No subscription with the plan is a Gap naming the subscriptions read, which
  license gating turns into the upgrade opportunity on tenants without E5; the plan on every enabled, licensed
  member user with the audit log on is Satisfied; some users without it is Partial naming them; the plan held
  but assigned to nobody is a Gap (licensed but not configured); the audit log off is a shortfall; subscriptions
  not read, or users read without `AssignedSkuIds` (an older results file), is not assessed with the licensing
  stated as verified. A service plan switched off inside an assigned subscription is not read and the finding
  says so. `TP.DefenderPurviewTruth.Tests.ps1` pins each verdict from raw collector shapes;
  `TP.IdentityTruth.Tests.ps1` pins the collector field.
- **[Detection] DEF-4.4 reads the Priority account tag instead of asking for a screenshot.** The evaluator
  said the Defender "Priority account" user tag "is not exposed by any supported Graph/EXO read API" and
  filed the control as manual verification on every tenant; `Config/coverage-exceptions.psd1` recorded the
  same claim. Microsoft documents `Get-User -IsVIP` as the way to list priority accounts ("Manage and
  monitor priority accounts") and `Get-EmailTenantSettings` EnablePriorityAccountProtection as the Defender
  for Office 365 Plan 2 protection switch ("Configure and review priority account protection"). The Defender
  collector now reads both through the Exchange Online session (`Get-User` is pinned there, as it also exists
  in Security & Compliance) and stores them under `PriorityAccounts`; the evaluator is Satisfied when at
  least one account is tagged (naming up to five and counting the rest; which executives belong on the list
  stays the reviewer's judgment), a Gap when none is, Partial when the Plan 2 switch was read as off, and
  not assessed, with the reason, when `Get-User -IsVIP` failed or the results predate the read. A switch
  that could not be read (no Plan 2, an older module) is stated as context and never fails the tag verdict,
  because Microsoft turns it on by default. License gating is unchanged: a tenant without Plan 2 that tags
  nobody still reads as an upgrade opportunity, not a scored gap. The remediation names the admin center,
  the Defender portal and `Set-User -VIP`. `TP.ExchangeTruth.Tests.ps1` drives the real collector with
  stand-ins for both cmdlets (and asserts the collector asks for `-IsVIP` rather than listing every user).
- **[Fix] EXO-7.2 reaches a verdict when the only unresolvable rule recipients are gone from the directory.**
  An inbox rule forwarding to a deleted mailbox or a pre-migration identity carries a legacy Exchange DN
  (`"Name" [EX:/o=…/cn=…]`) that `Get-Recipient` cannot find. The classifier filed that as `Unresolved`, the
  same label as a lookup that could not run, and one such recipient made the control "not assessed" on every
  run of the tenant: the report said the rules could not be classified, nothing said why, and the control
  stayed in that state for months. `Lib/Resolve-TPExoRecipient.ps1` now keeps the two apart. The directory is
  asked by LegacyExchangeDN (`-Identity`) and, when that finds nothing, by X500 proxy address (`-Filter
  "EmailAddresses -eq 'X500:…'"`), the two attributes Exchange routes a legacy DN by; only when both find
  nothing is the answer "no object", which the classifier reports as `Orphaned` and the collector stores as
  `OrphanedRecipients` / `IsOrphaned`. Only Exchange's own not-found error (`ManagementObjectNotFoundException`
  by type name, never the `ObjectNotFound` category a missing command also reports) counts as that answer;
  throttling, a dropped session, a refused identifier or any other failure keeps the recipient `Unresolved`,
  the control not assessed, and is now recorded as an `EXO-RecipientLookup` exception so the results file says
  why. EXO-7.2 scores a rule whose only unclassifiable recipients are orphaned as a **Gap at Medium severity**
  (owner's 2026-09-15 decision: a forwarding rule that is not delivering is a gap pending a decision on the
  feed), naming the mailbox, the rule and the display name, stating that no external address was found and
  that mail to the recipient is not delivered, and asking for the rule to be removed or re-pointed; beside
  external rules the orphaned ones are named and not counted; beside an unresolved recipient the control stays
  not assessed and still names them. Older results files replay as before. `TP.ExchangeTruth.Tests.ps1` drives
  the real collector with Get-Recipient stand-ins that answer as the Exchange Online module does (not found,
  an X500 hit that is an external contact, throttled, no session), and `TP.RecipientClassification.Tests.ps1`
  pins that `Orphaned` is never produced without a resolver, for a thrown lookup, or for a display name.
- **[Fix] The setup instructions no longer describe a retired Exchange module pin.** The README's
  First-Time Setup paragraph and the run guide's installer section said `Install-TPPrerequisites.ps1` pins
  ExchangeOnlineManagement at 3.2.0. That pin was lifted: the installer chooses the version the running
  PowerShell supports (3.10.0 or later on 7.6, 3.7.2 to 3.9.x on 7.4 and 7.5), which the README's Prerequisites
  block already stated, so a first-time operator read two rules on one page. Both sentences now match the
  installer. The v4.6.5 correctness-sweep record keeps its wording as a dated document.
- **[Fix] The results file is written again on Windows.** The first live Windows run after the handle-based
  sensitive writer (#136) ended at the last step, after every collector and evaluator had run: `could not
  restrict access on ... results.json, so it was not written: Attempted to perform an unauthorized operation`.
  `Set-TPSensitiveFileContent` opened its temp file with a plain read/write handle and then set the DACL through
  that handle; setting a DACL through a handle needs WRITE_DAC, which a read/write open never carries, so
  Windows refused and the writer withheld the file, as designed. On Windows the temp file is now created WITH
  the protected DACL (`New-TPSensitiveFileStream`, `FileSystemAclExtensions.Create`) by a handle that also
  holds `ChangePermissions`, so there is no moment in which it carries the folder's inherited permissions and
  the re-check through the handle succeeds. No suite had run the writer on Windows:
  `TP.SensitiveFileWriter.Tests.ps1` runs it, reads the DACL back (the current user, SYSTEM and
  Administrators, nothing inherited) and pins the bug class, and the Windows CI job runs it.
- **[Security] The questionnaire PDF a client returns is read under bounds.** From the 2026-10-13 OSS scan.
  `Import-TPSSPQuestionnaire.ps1` and `Import-TPManualReviewQuestionnaire.ps1` handed the PDF straight to
  `pypdf.PdfReader` with no size cap, no time limit and no version floor; pypdf has shipped fixes for crafted
  files that loop or exhaust memory, and the file comes back by email from the client. Both importers now read
  it only through `Read-TPQuestionnaireFields` (`Lib/`, exported): a file above 32 MB, empty, or without a
  `%PDF-` header is refused before Python starts; the read runs under a watchdog that ends the interpreter at
  60 s; only the AcroForm field values are read; and a pypdf below 4.0.0 is refused with its version named.
  Each refusal is exit code 4 with the reason, and nothing is imported. Memory is not bounded on Windows.
  The installer holds a present pypdf to 6.20.1, the version the reader was tested with, and still does not
  install it; the SBOM records that. `TP.QuestionnairePdfBounds.Tests.ps1` pins each bound.
- **[Security] One Markdown escape, everywhere.** From the 2026-10-13 OSS scan. The rule that every Markdown
  publisher escapes tenant text through `ConvertTo-TPMarkdownSafe` had four exceptions: the HIPAA readiness and
  tenant comparison publishers carried weaker private chains, the delta report kept a dead weak one beside the
  strict one it used, and the batch runner's summary escaped `& < > |` and backtick only, so a client name or
  an error message holding `[text](https://…)` became a link in `batch-summary-<timestamp>.md`. All four now
  delegate to the helper (the batch runner dot-sources it, so the summary never depends on module state), and
  `TP.MarkdownSafe.Tests.ps1` parses every `EscMd`/`EscMdStrict` definition in the tool and fails one that does
  not call the helper, and drives the HIPAA, comparison, delta and batch-summary Markdown with its hostile
  payload, which none of them had been. Output change: those files now backslash-escape `<` and `>` instead
  of writing `&lt;`/`&gt;`, which renders the same.
- **[Security] The endpoint script writes its result only where SYSTEM owns the folder.** From the
  2026-10-13 OSS scan. `Device/Invoke-TPDeviceCompliance.ps1` runs as SYSTEM and wrote to `ProgramData\TP`
  (or `NRG`) with no check on who owned the folder. `ProgramData` lets a standard user create a subfolder
  there first and own it, so a user could create the folder, let SYSTEM write the result into it and edit
  the result afterwards (the assessment then reads a compliance pass the machine never earned), or make the
  folder a junction and have SYSTEM write wherever it pointed. The script now refuses to write, with exit
  code 4 naming the path and the reason, when any part of the output path is a junction or symbolic link,
  when the folder or an existing result file is owned by anyone but SYSTEM, Administrators or the account
  running it, or when the result file has more than one name; while elevated it gives the default folder a
  DACL that only SYSTEM and Administrators can write to, set before the file is checked again. A folder
  named with `-OutputPath` is checked but its ACL is left as set; a share's owner is not judged. The Windows
  CI job now runs the endpoint suite. Script version 1.2.0; the result schema is unchanged. A refused file
  was put there by someone else: an administrator removes it, then the job runs again.
- **[Fix] The batch runner's clients file reaches every assessment, and a client can name its own profile.**
  `Invoke-TPBatchAssessment.ps1 -ClientsFile` read the file it was given, but each assessment it launched read
  `Config/clients.json` beside the script, so a batch run from a file kept anywhere else lost each client's
  declared EDR and awareness product, monitoring addresses, baseline tier, opt-in collectors and routing domain
  without a word (the run only looked like a client with more gaps). `Invoke-TPAssessment.ps1` takes `-ClientsFile`
  and the batch passes it down; `Get-TPClientRecord` is the one reader of a client record. A named file that is
  missing or not valid JSON stops the run (exit 4) before anything connects, and a default file that exists but
  cannot be read now says so. A client record may set `Profile`, so clients of different practices share one batch
  (without it the run uses `TP_PROFILE`, as before). A profile or product name that is not valid now stops the
  batch before any sign-in, where a bad product name used to stop a client only after its whole assessment had run.
  `-WhatIf` lists each client with the profile and the declared EDR and awareness product its record sets.
  `-RegisterApp` records into the named file. `TP.BatchClientsFile.Tests.ps1` pins each.
- **[Fix] An upgrade from the NRG-named version keeps working.** From the review of the rename (#127).
  The endpoint script wrote its result to `ProgramData\TP` while the RMM job on an already-deployed machine
  reads `ProgramData\NRG`, so after the script was updated the job would collect a stale file forever with
  nothing to say so; with no `-OutputPath`, a machine that has an `NRG` folder and no `TP` folder beside it keeps
  writing to `NRG` (`Get-DefaultOutputDirectory`, tested against a temp ProgramData), and a new machine uses `TP`.
  The README, the command reference and the script's own help named the old folder while the script wrote the
  new one; they agree now. `Build/Sign-Release.ps1` finds the signing thumbprint an earlier version saved under
  `~/.nrg-assessment` when there is none at the new location, with the same ownership and ACL checks and a notice
  to move it. (The collector already accepts the earlier `nrg-device-compliance` schema tag at major version one,
  and `TP.DeviceIdentity.Tests.ps1` pins it.)
- **[Fix] A profile is honored everywhere, and a name that is not a profile stops the run.** From the
  review of the rename (#127). The entry point read `EdrStack`, `AwarenessStack` and
  `MonitoringAddresses` from `Config/branding.psd1` a second time, so `-Profile nrg` dropped the
  profile's declared EDR (the Defender endpoint checks stayed in the score) and the monitoring-address
  checks read "not assessed"; they now come from the loaded profile (`Get-TPProfileDeclaration`), and
  so do the report site and tenant onboarding (which named the app after the neutral company). A
  misspelled `-Profile` or `TP_PROFILE` warned and ran with the neutral defaults, a wrong-practice run
  that looked like any other; it is now fatal (exit 4 from the entry point, a refused import from the
  module), naming the profiles that exist, and `Resolve-TPProfilePath` is the one place a name is
  judged. `TP_PROFILE` is put back after the import, so a later run in the same console without
  `-Profile` no longer keeps the previous practice (the web server hands `-Profile` to the scan it
  launches instead). `Get-TPStandards` no longer lays the profile's DMARC address over an explicit
  `-Path`, and `-Profile` is validated with `\A...\z`. **A profile run can change results**: with the
  declarations applied, controls the profile says another product covers leave the score, and a
  monitoring address in the profile satisfies the alert-routing checks it previously failed to reach.
- **[Security] The incident-response data contract.** The IR mode's results JSON carries sign-in
  addresses, geolocation and message metadata by design (they are the indicators), and the audit of
  2026-10-09 found two things in it that are not: every registered phone method's full number, and
  the credential-bearing query string of a URL found in a message body (a SharePoint or Storage SAS
  `sig=`, an `access_token=`), which a results file must never hold. The mailbox collectors now store
  each URL through `ConvertTo-TPRedactedUrl` (host, path and ordinary parameters kept; a
  credential-bearing value and any userinfo replaced by `[redacted]`), and the user-security
  collector masks a phone number to its country code and last two digits (`ConvertTo-TPMaskedPhone`),
  enough to ask the user whether the number ending in 34 is theirs. SECURITY.md ("Data the Tool
  Writes"), the OSS-scanner threat model, the Email-IR README and CLAUDE.md state the exception, the
  two `rdap.org` lookups and the opt-out, which `Invoke-TPBatchSignInTriage.ps1` already forwards.
  `Email-IR/Testing/TP.IRDataContract.Tests.ps1` drives the real collectors. Audit item 8
  (2026-10-09); the SBOM and DEPLOYMENT.md claims it also named were corrected in #139. From the
  Codex review of the branch: the redactor reads parameters delimited by `;` as well as `&`, reads
  them inside the fragment too (a hash-routed reset link after an outer query, an implicit-flow
  `#access_token=`), and treats one-time codes and assertions (`oobCode`, `nonce`, `SAMLResponse`,
  a name ending in `code`, `key`, `otp`, ...) as credentials; and the mailbox collector no longer
  stores the automatic-reply texts from `mailboxSettings` (an out-of-office body is a message body),
  only their state, audience, schedule and whether a text is set. A destination URL a rewriting
  wrapper carries percent-encoded in an ordinary parameter (a Safe Links `url=`) is redacted
  inside the value and put back encoded; the userinfo is read up to the LAST `@` before the path,
  as a browser reads it, so a second `@` cannot hide a password; a wrapped target that is
  relative or network-path is read like an absolute one, a chain nested deeper than the reader
  follows is redacted whole rather than stored unread, and a matrix parameter in the path
  (`;jsessionid=`) is judged by the same name rule; a structured name (`auth[token]`) is judged
  by its bracketed components, a wrapped target is decoded through up to three encoding layers
  (and put back as it came) or redacted whole when still encoded after that, and the userinfo of
  a network-path target (`//user:pass@host`) is redacted like an absolute URL's. SECURITY.md lists the mailbox
  record, inbox rules, mailbox settings and OAuth consents the JSON also carries, and says that
  `rdap.org` redirects each lookup to the authoritative registry (the regional registry for an
  address, the top-level-domain registry for a domain), which a firewall rule must cover too.
- **[Security] Web GUI: Pode never answers on its own.** A wildcard route on every method, registered
  last, answers a path no route serves or a method a route does not allow (`NotFound` JSON under
  `/api/`, `Not found.` elsewhere), so the answer carries the security headers and goes through the
  request policy; Pode's own 404/405 pages were sent before any middleware ran. The two assets are
  explicit routes with fixed file names instead of a static folder, which answered every method and
  returned Pode's browsable listing of the folder for `/static/..%2F..%2Fx`. Pode's root is pinned
  to the Web folder (unpinned, a `public\` folder in the operator's current directory was served),
  the image policy allows `'self'`, `data:` and the configured logo's origin instead of every https
  host, and the request policy compares Host, Origin and Sec-Fetch-Site ordinally (`-in` is
  culture-aware and ignored a soft hyphen or a NUL appended to the header). The web Lows of the
  2026-10-09 audit; the real-server tests cover each. From the Codex review of the branch: the catch-all
  covers every method Pode routes (Connect, Merge and Trace were left to Pode's own page); the web
  root is resolved to a canonical path before Pode receives it (Pode resolves a relative root
  against its own script location, so a relative `-ScriptDir` pointed it at `Lib\Web`); and the
  image policy for a served report comes from that run's own `Metadata.Brand` logo origin
  (`Get-TPWebRunImageSources`), since a report published under another profile, or before the
  active profile's logo changed, embeds the logo its run recorded and the active profile's
  allowlist alone blocked it. The GUI loads the report through the iframe's `src`, no longer
  `srcdoc`: a `srcdoc` document inherits the index page's policy and discards the report
  response's, so no header on the report could have governed the framed document; the report
  route answers with `frame-ancestors 'self'` (the GUI's own origin may frame it, nothing else may;
  every other response keeps `'none'`); the frame's load event is the failure check, so a report
  is transferred once per open, not probed first. A logo origin is scheme, host and non-default
  port only, never the userinfo a `LogoUrl` might carry. When a run's metadata gives no logo origin (no results
  file beside the report, or one above the reader's 128 MB cap), the origins of the `<img>` tags
  in the report's first 256 KB are the fallback. The script directory is resolved before any
  support-script path is built from it (Pode resolves a relative `Use-PodeScript` path against
  its root), and a server started with `-ScriptDir .` is part of the real-server test.
- **[Security] CI, release and installer integrity.** The Gitleaks binary CI downloads is verified
  against the release's published SHA-256 before it runs with the repository token. The release
  workflow takes the tag through the environment (never interpolated into a script) and accepts only
  `v<major>.<minor>.<patch>`; packages an allowlist of shipped folders and root files (no tests, CI
  or scanner configuration); writes a per-file `FILES.sha256` inside the archive; attests the archive,
  `SHA256SUMS` and the SBOM with `actions/attest-build-provenance` (verify with
  `gh attestation verify`); publishes through a `release` environment; and states an unsigned release
  as unsigned in the release notes, failing instead when the repository variable `TP_REQUIRE_SIGNED`
  is `true`. Every checkout runs with `persist-credentials: false` and the dependency-review
  `pull-requests: write` grant is scoped to its job. The PSScriptAnalyzer job retries the analyzer's
  own intermittent crash (an "Object reference" throw, never a rule result). The installer never
  lowers an `AllSigned` execution policy (it prints the two choices) and unblocks only the tool's own
  script files, never `output/`. The self-signed signing key is non-exportable unless `-Exportable`
  is passed; `Build/Sign-Release.ps1` refuses a thumbprint pointer file that another account can
  write; `Apply-TPBaseline -RequireSignedCode` treats a signature it cannot evaluate as a failure.
  `openpyxl` is pinned; the SBOM lists the modules the manifest actually requires with the
  license each package publishes (ExchangeOnlineManagement and MicrosoftTeams are MIT by their own
  license files, not Microsoft's proprietary terms); the deployment docs no longer claim a package-hash verification
  PSResourceGet does not perform. Audit M8 to M11 and the supply-chain Lows (2026-10-09). From the Codex review of the branch: the release checklist stages only what signing changed
  (`git add -u` on the script extensions plus the manifest and the catalog), never `git add -A`, which
  on an operator workstation would commit `Config/clients.json`; `Sign-Release.ps1` writes each signed
  script back in the committed LF form and re-reads the signature on those bytes (git normalizes the
  CRLF signature block on commit, which would have invalidated the manifests), runs under a terminating
  error preference, and verifies the refreshed integrity manifest in the same session with a reset
  `$LASTEXITCODE`; `tools/Verify-Integrity.ps1 -Update` is terminating and re-reads the manifest it
  wrote, so an unreadable file can never leave a shorter manifest; and the release job treats a
  `Valid` signature from a publisher other than `TP_SIGNING_THUMBPRINT` as a problem, not a pass.
  The catalog is built from the files git tracks plus the manifests the sign commit adds, never a
  folder walk that took `.git\` and `output\` with it and could not validate a fresh clone; and the
  shipped `tools/Verify-Integrity.ps1` verifies an extracted release against its `FILES.sha256` when
  the repository manifest is absent, instead of exiting 1 on the file the archive leaves out, and
  fails there on any file the record does not name. `Sign-Release.ps1` refuses a tracked tree that
  differs from the index (a populated `Config/clients.json` would be hashed into a manifest the
  tagged commit cannot satisfy), writes the integrity manifest itself, and builds the catalog from
  one exported copy of the tracked tree (`New-FileCatalog` records only names when given a file
  list) with `-VerifyCatalogOnly` to check a clone the same way; `Apply-TPBaseline -RequireSignedCode`
  verifies `Lib/Test-TPSignatureStatus.ps1` with the built-in cmdlet before loading it; and
  RELEASING.md says provenance attestation applies to a public repository only. Only tracked
  files are signed and hashed (`tools/Verify-Integrity.ps1 -Update -PathList`), so an untracked or
  ignored local script such as a `secrets.ps1` is left alone and never enters a manifest; `-VerifyCatalogOnly` and the signing flow check the catalog's own Authenticode
  signature (Valid, or the pinned thumbprint) before its hashes count, since `Test-FileCatalog`'s
  Status is the hash comparison only; and `tools/Verify-Integrity.ps1` takes archive mode from the
  presence of `FILES.sha256` alone, so an injected repository manifest cannot switch an extracted
  release back to the mode that tolerates extra files (`Sign-Release.ps1` names the repository
  manifest explicitly). The integrity manifest and `FILES.sha256` are written with LF on every
  platform (git normalizes the committed text, and a catalog over CRLF bytes would not describe
  the committed file); an untracked `FILES.sha256` is not cataloged; and the release job counts an
  `UnknownError` signature as a problem even when the signer is the pinned thumbprint, since that
  status means the signature could not be verified, unlike `NotTrusted`. The release job verifies the
  signed catalog over every tracked file when the commit carries one (the JavaScript, HTML and
  configuration that ship are reached by no script signature), requires it under `TP_REQUIRE_SIGNED`,
  and the release notes state "signed" only at the width that was verified. The verifier compares
  recorded paths with an ordinal comparer, so a file renamed only by case on a case-sensitive file
  system no longer verifies clean. The release job calls the catalog check with a hashtable splat (an
  array splat passes its entries positionally, so the switch would have bound to the thumbprint
  parameter), and signing is transactional: a failure midway restores every file's unsigned bytes
  so the run can be repeated, and the manifest and catalog steps after it are in the same
  transaction. The installer unblocks only script files the release's own record names
  (`FILES.sha256`, else the committed manifest) and whose bytes still match it, naming any script
  on disk the record does not know, since the module dot-sources every `.ps1` under its folders on
  import; with no record it unblocks nothing and says what to review. The verifier leaves out only
  the manifest it reads, by exact path. RELEASING.md and the checklist give the unsigned release
  its own two commands instead of a signing block to half-skip. The installer unblocks only script
  files whose Authenticode signature verifies on the workstation (a hash record inside the archive
  proves nothing: whoever changed the archive rewrites it; the record only names files that are not
  part of the release), and the verifier's archive mode leaves out only the root `output\` folder,
  so a script planted under `Lib\output\` or `Lib\.github\`, where the module loader runs it,
  reaches the extra-file check. The installer also pins the signer: a `Valid` status says only that
  a chain the workstation trusts signed the file, which a script planted in a tampered archive and
  signed by any publisher the workstation happens to trust has too, so a file is unblocked only when
  its signer is the signer of the installer's own valid signature, the one the operator already
  relied on to run it, and only when the release record (`FILES.sha256`, else the committed
  manifest, read before anything is unblocked) names the file, since a script copied from another
  signed release carries the same signer and the module loader would run it; an installer that
  carries no valid signature, or sits beside no record, unblocks nothing and says so,
  and it stops before dot-sourcing its two helpers when the execution policy would refuse them
  (an unsigned release whose operator unblocked only the installer used to fail half-way with a
  policy error and nothing installed), naming the files to review. The SBOM lists every optional
  runtime dependency a shipped feature imports, Pode (the `-Web` GUI, MIT, PowerShell Gallery) and
  openpyxl (the XLSX publishers, MIT, PyPI, the installer's pin) included, each with its own purl,
  supplier and license, so a release no longer attests an inventory that leaves out two supported
  features. The verifier compares its manifest exclusions the way the file system does (ordinally
  on Linux and macOS, where a planted `files.sha256` is a second file that must be reported;
  case-insensitively on Windows), and the signing transaction snapshots the integrity manifest,
  `FILES.sha256` and the catalog before it rewrites them and puts each back, bytes or absence, when
  a later step fails, so a failed run never leaves manifests over bytes no longer on disk or a
  partial catalog in place of a valid one; that snapshot is taken inside the transaction, so a
  manifest another process holds restores the signed scripts like any other failure. The catalog
  and `FILES.sha256` are computed over the bytes git commits (`git ls-files --eol` says which
  files git normalizes; CRLF becomes LF there), not the working tree, which on a Windows clone
  with `core.autocrlf=true` carries CRLF in every tracked text file `.gitattributes` does not pin
  and would have produced a catalog no Linux checkout could validate. The SBOM also lists pypdf
  and reportlab (the questionnaire PDF import and output; unpinned, so no version is invented).
- **[Honesty] The maturity label is provisional when evidence is incomplete.** `Get-TPMaturityTier`
  excludes Error and unknown-state findings from the score denominator (by design: a tool failure
  is not a gap), but it then printed an unqualified tier, so 50 passes beside 50 errored checks
  read "Optimizing". The tier and the score are still computed over the scored controls; whenever
  any finding produced no verdict, or no control was scored at all, `EvidenceComplete` is `$false`,
  `Label` reads `<tier> (provisional: evidence incomplete)`, `ObservedLabel` keeps the bare name
  and `Qualification` says how many findings the tier claims nothing about. No threshold waives
  it: one errored check is one control the label says nothing about. The console prints the
  qualification beside the tier, and a `-FailOn*` gate run on incomplete evidence warns that a
  clean exit is not a verdict on the unscored controls (exit codes unchanged). Found by the
  2026-10-11 review.
- **[Detection] Four paths that produced an unsupported Satisfied, found by the 2026-10-11 review.**
  AAD-1.4 and AAD-1.5 merged the risk levels of every enabled responding policy whatever its
  scope, so a pilot-group policy, a policy excluding a group, or one applying to no application
  counted as tenant-wide protection, and High from one narrow policy beside Medium from another
  read as complete; each required level is now judged on who the policies selecting it protect
  (`Get-TPRiskLevelCoverage` over `Get-TPCAEffectiveCoverage`: all users, all applications, every
  interactive client app type, no platform, location or device-filter narrowing, exclusions
  combined across the policies selecting the level), with a narrower policy a Gap, a shared
  exclusion a Partial naming it, and different exclusions not assessed. `Get-TPCANarrowing`
  never read `Conditions.ClientAppTypes`, so a browser-only MFA policy satisfied AAD-1.2 (and
  AAD-1.3, and the Conditional Access view's MFA, risk and device templates) while every desktop
  and mobile client went unprompted; callers now state the client app types the protection must
  reach (`-RequiredClientAppTypes`, the browser and the mobile and desktop clients for MFA, risk
  and device requirements; the legacy block keeps requiring `other`), and a policy leaving one out
  is narrowed. `Get-TPCAGrantAlternatives` left out `GrantControls.CustomControls`, so "MFA OR
  custom control" read as MFA mandatory; a custom control is now an alternative like any other
  (AAD-1.2 scores that grant Partial, the view names it). DEF-4.5 passed on any policy listing
  the Devices location: it now needs a policy in enforcing mode (Mode `Enable`, the same three
  Mode groups DEF-4.1 reads) with at least one enabled rule (`Get-TPDlpRuleStates`); test mode and
  Disable are a Gap and reported, an enforcing policy with no enabled rule is a Gap, rules not
  collected or a Mode not read are not assessed. `TP.FalsePassPaths.Tests.ps1` pins all four.

- **[Security] Sensitive-writer and installer follow-ups from the #136 review.** The Unix mode
  type and the handle overload are resolved at run time (a type literal threw on a runtime without
  them, refusing every write); where no handle API exists the temp file is staged inside an
  owner-only folder (`mkdir -m 700`) rather than chmod'ed by path; pip runs through
  `Invoke-TPPython` so an unelevated install can fall back to the user site; the isolation test
  restores a pre-existing `PYTHONPATH` and reads the mode with BSD `stat` on macOS.
- **[Security] Network answers are parsed with bounds.** The TLS-probe guard refused only a
  deny-list of ranges per address family, so an IPv4-mapped, NAT64 or 6to4 IPv6 address carrying a
  private IPv4 address reached the connect step and a hostile tenant's AAAA record could point the
  workstation at a host inside the operator's network. `Test-TPGloballyRoutableAddress`
  (`Lib/Test-TPPublicAddress.ps1`) is now a positive rule, globally routable unicast only, applied
  after unwrapping, and the socket is created for the validated address's own family. The MTA-STS
  policy and crt.sh reads go through `Get-TPBoundedHttpText`: one timeout over the whole transfer
  (`-TimeoutSec` covered only the headers), no redirect followed, a byte cap, and for MTA-STS the
  request goes to the address the probe validated with the host name carried as the Host header
  (what the handler uses for TLS), so the name is never resolved a second time; the MTA-STS mode
  is read line by line instead of with a multiline regex that was quadratic on a body of newlines.
  DoH TXT data is joined by `ConvertFrom-TPDnsTxtData` in one pass, and an unterminated quote is a
  provider failure, never an empty record (the regex it replaces was quadratic and read it as "no
  record"), and `\DDD` octet escapes are decoded. MX preference (at most 65535) and CAA flags (at
  most 255) are parsed from ASCII digits with `TryParse`, skipping one bad row instead of discarding
  the record type. EMAIL-3.2 no longer reports a clean verdict when a sender domain could not be
  enriched. The incident-response domain-age enrichment maps
  an IDN sender domain to ASCII and reports one the lookup cannot take as not enriched rather than
  failing the evaluator. Found by the 2026-10-09 security audit (M7 and the network Lows).

- **[Security] Python runs through one helper; the sensitive-file writer never follows a link.** The
  XLSX and PDF publishers and the two questionnaire importers wrote a helper `.py` into the output or
  temp folder and ran it, and every availability probe ran `python -c` from the current directory.
  Python puts the script's directory (or the current directory) first on `sys.path`, so a file named
  `openpyxl.py`, `pypdf.py` or `json.py` planted by another local account ran as the operator. Every
  call now goes through `Invoke-TPPython` / `Test-TPPythonModule` (`Lib/Invoke-TPPython.ps1`): the
  script goes to Python on stdin, no helper file is written, and the script's first line drops the
  current directory from `sys.path` before anything is imported. The user site and `PYTHONPATH` are
  kept on purpose (`-I` would hide a non-administrator's `pip install --user openpyxl`), `PYTHON*`
  variables are ignored (`-E`), UTF-8 mode is forced so a box-drawing character survives a Windows code page, and the installer runs pip itself
  with `-I` and re-probes the import after installing. `Set-TPSensitiveFileContent` writes to a new
  randomly named file beside the target, hardens it and writes it through that one handle, then moves it
  over the target name, so a
  symbolic link, junction or mount point planted at a predictable output name is replaced, never
  followed, with no inspect-then-open window. Found by the 2026-10-09 security audit (M6 and the
  symlink finding); revised after review.

- **[Security] One Markdown escape for every deliverable; the SSP workbook never writes a formula.**
  Eight Markdown publishers (summary, playbook and executive summary, SSP, NIST matrix, improvement
  plan, device guide and baseline, the two incident-response reports) escaped only pipes, backticks
  and line breaks, so a rule, policy or app name chosen in the tenant reached the file as raw HTML,
  a link or an image: a viewer that renders HTML would run it, and one that loads images would
  fetch the attacker's URL when the report was opened. `ConvertTo-TPMarkdownSafe` (`Lib/`) is now
  the one rule, with the delta report's strict behavior plus the HTML and image characters, and
  every publisher calls it. The SSP workbook's Python wrote client-authored narratives and POA&M
  fields straight into cells, so `=HYPERLINK(...)` became a live formula; it now applies the same
  apostrophe guard and text type the compliance and NIST workbooks use. Found by the 2026-10-09
  security audit (M2, M3); closes the Markdown item in `docs/KNOWN-ISSUES.md`.

- **[Security] An endpoint result file is bound to a device, not only a host name.** The device
  collector de-duplicated result files by host name, newest first, so a file written on one endpoint
  that claimed another machine's name replaced that machine's result and could turn a failing
  BitLocker check into a fleet-wide pass. A device is now its host name AND serial number; one name
  reported with different serials is a conflict recorded on every such result (`Conflict`,
  `ConflictReason`, `Data.ConflictedHosts`, an Exceptions entry), and the evaluator counts none of
  them as a pass or a failure, says so in the Detail and marks the control's coverage incomplete
  (`Coverage.Conflicted`). The schema is accepted at major version 1 under both its current
  `tp-device-compliance/` name and the earlier `nrg-device-compliance/` name, so results an RMM
  collected before the rename still load; another major version is refused by name. Found by the
  2026-10-09 security audit (M1) and the review of #127.

- **[Security] One quoting rule for generated PowerShell, and replayed findings are validated.**
  PowerShell reads U+2018..U+201B as single-quote delimiters even inside a `'...'` literal, so a
  value holding a curly quote ended a literal early. The generated remediation script
  (`Publish-TPRemediationScript`) now quotes through `ConvertTo-TPPsLiteral`, which refuses such a
  value (the line carries a fixed marker instead), and the operator UPN is quoted as a literal
  rather than a comment, so an apostrophe in a real UPN no longer breaks the script. Findings
  replayed with `-FromResults` pass `Select-TPReplayedFinding` first: a ControlId not of the
  tool's shape, or an unknown State or Severity, is dropped and named in the console and the
  Exceptions array, never handed to a publisher. The HTML report's per-workload `id` attribute is
  reduced to letters and digits. Every PSD1 the tool writes (SSP and manual-review answers,
  profiles, baseline exceptions) quotes through `ConvertTo-TPPsd1String`, which keeps a curly
  quote as an apostrophe instead of letting it end the string, and both questionnaire importers
  re-read the generated entries with `Import-PowerShellDataFile` and refuse to write when the id
  set differs (`Test-TPPsd1EntriesRoundTrip`). Found by the 2026-10-09 security audit.

- **Project contact is NextLayerSec's security address.** `SECURITY.md`, `CONTRIBUTING.md`, the disclosure
  policy, the OpenSSF notes, `CLAUDE.md` and `.oss-scanner/project.yaml` name `support@nextlayersec.dev`
  as the project's contact in place of a practice mailbox, and the PGP reference to
  that company's security.txt is gone. The GitHub Security tab stays the preferred report channel.
  The NRG profile keeps its own addresses; nothing else changes.

- **Tenant-versus-tenant baseline comparison (`Compare-TPTenantBaseline.ps1`).**
  Sets two tenants side by side against the NRG Security Baseline (a prospective
  client against an existing one) from two results JSON files. Standalone and
  offline: it connects to nothing, and `TP.TenantComparison.Tests.ps1` enforces
  that statically (no sign-in, Graph, Exchange, DNS, HTTP or process cmdlets, no
  URL in the code) and dynamically (the network and sign-in commands are mocked
  to throw and are never invoked). The logic is `Get-TPBaselineTenantComparison`
  in `Lib/`, the rendering `Publish-TPBaselineTenantComparison` in `Publishers/`;
  both are exported. It is a view: no findings, no score, no module state read or
  written. This is not the run-over-run comparison: `Publish-TPDeltaReport`
  still refuses a baseline from a different tenant, and a test pins that.
  Owner decisions: internal only (the default output names both tenants; `-Anonymize`
  labels them A and B in every output and file name, but no client-facing wording
  or branding is added) and any tier may be compared. Only controls required at
  BOTH tenants are compared, so a Minimum run against a Standard run compares the
  Minimum controls; the rest are listed as not compared with the tier that
  required them. If the two runs used different baseline versions the report says
  the standard changed and compares only controls whose required tier and
  expected state are the same in both files; a missing expected state under a
  different or unknown version is NotComparable (`DefinitionNotEstablished`),
  never compared on the assumption that the definitions agree. Each control is classified from
  `ObservedState` and `ReasonCode`: BothSatisfied, BothFailed, DiffersASatisfied,
  DiffersBSatisfied, or NotComparable. NotComparable covers NotVerified,
  NotApplicable, LicenseBlocked and ThirdPartyHandled on either side, plus a state
  that contradicts its own reason code, and is never counted as a match; a
  64-pair matrix test pins every combination in both directions. The headline is
  a count of controls both tenants verified, with the not-comparable and
  one-sided counts beside it: no score, no ranking, no "compliant". Both
  tenants' evidence-coverage lines, run dates, evidence freshness, tier, baseline
  version and license differences are shown side by side, and runs more than 7
  days apart (`-MaxRunGapDays`) draw a warning. An approved exception is shown as
  a disposition beside the observed state and never changes it. The output carries
  control IDs, titles, states, reason codes, tiers, versions, dates and counts
  only; no finding detail, exception text, UPN or object name appears in either
  mode, and with `-Anonymize` no tenant name, domain or ID appears in the model,
  the files or the file names (identifiers found inside a title are replaced; a
  hostile-names fixture pins it). The HTML is self-contained with no script and a
  strict Content-Security-Policy, every string is escaped, and CSV cells that
  could be read as spreadsheet formulas are neutralized. Reads go through
  `Get-TPObjectField`, so results files written before a field existed (no
  reason code, no coverage block, no metadata) still compare, and a static test
  fails on any direct access to input data.

- **HIPAA readiness view follow-ups (review of PR #122).** The Markdown report also escapes the
  bracket and code-span syntax in tenant-derived text, so `![x](https://...)` in a finding detail
  is shown as text rather than fetched by a Markdown viewer. An item whose shortfall stands beside
  an instance that produced no verdict (one domain errored) keeps "Technical check shortfall" but
  reads "Partial evidence", not "Tool-verified". The 164.308(b)(1) standard now carries paragraph
  (b)(2), the business associate's subcontractor assurance duty, which the catalog had left out.

- **OSS Scanner enrollment files (`.oss-scanner/`).** A `Dockerfile` that builds the module and runs
  the full Pester suite offline (PowerShell 7.5 on Ubuntu 24.04, Pester, PSScriptAnalyzer, openpyxl,
  yamllint), a `threat_model.md` naming where untrusted input enters and how findings are rated, and
  the `project.yaml` submitted to Anthropic's scanner repository. A `.dockerignore` keeps `output/`
  and `Reports/` out of the image. No tool behavior changes.

- **Renamed to TenantPosture; practice-specific data moved to profiles.** Every `NRG` identifier,
  file name and config key is now `TP` / `TenantPosture` (`Invoke-TPAssessment.ps1`, `Get-TPFindings`,
  `TenantPosture.psm1`, `Config/tp-baseline.json`, `TP.*.Tests.ps1`); the baseline field
  `WhyNrgOwnsThis` is `WhyMspOwnsThis`. The company name, contact, colors, default report
  framework, DMARC reporting address, declared EDR and awareness platforms, monitoring addresses and
  rates live in a profile: `Config/branding.psd1` (shipped neutral) or `Config/profiles/<name>.psd1`
  selected with `-Profile <name>` / `TP_PROFILE` (`nrg.psd1` and `nls.psd1` ship). The entry point
  no longer defaults `-Framework` to NIST; the profile's `DefaultFramework` decides (NRG: NIST; NLS
  and neutral: All). `Config/tp-standards.json` no longer carries a DMARC reporting address; the
  profile supplies it. `New-TPProfile` creates a profile from validated parameters (name, company,
  contact, colors, default framework, DMARC reporting address, declared platforms, rates), written as
  data and re-read before it replaces anything; `Get-TPProfile` lists them and marks the loaded one.
  Prose that names NRG as the operating MSP in comments, finding text and docs is unchanged in this
  step and is the next pass.

- **Licensed under the Apache License, Version 2.0.** The proprietary LICENSE is replaced by the
  canonical Apache 2.0 text, a NOTICE file carries the copyright, and the README, manifest and
  CONTRIBUTING say so. Contributions are accepted under the same license (Apache 2.0 section 5).

- **DKIM: every domain's finding says when its key was last rotated (DNS-2.1).** The finding
  used to give only an age ("3906 days old"). It now states the date the current key was created,
  from `Get-DkimSigningConfig` `KeyCreationTime`, plus the key size of each selector and the selector
  signing after `RotateOnDate`. It also reads the published key behind each selector CNAME, recording
  its `n=` creation timestamp and key size as a cross-check. On a real tenant the two agreed to the
  second, for a key created 2016-01-22. When they disagree, the finding says so, and when Exchange
  returns no date the published timestamp is used and labeled. The inactive selector's key being
  absent is normal after a rotation and is not an error; the published-key read never changes the
  DKIM lookup status or any verdict. The text no longer attributes the 365-day interval to NIST
  SP 800-57, which gives signing keys a one-to-three-year cryptoperiod; 365 days is this
  assessment's rotation cadence. `KeyCreationTime` is parsed with `TryParse` and the invariant
  culture, and the collector's selector reads go through `Get-TPObjectField`.

- **HIPAA citations corrected on seventeen controls** (`docs/HIPAA-CITATION-CORRECTIONS.md` records each
  control's previous citation, what its evaluator checks, and the change). Eight tenant-isolation
  controls cited 164.308(a)(4)(ii)(A), which applies only to a health care clearinghouse within a
  larger organization; two priority-account controls cited security reminders, a training activity;
  PVW-3.2 (eDiscovery) cited the bare section 164.316, which names no standard; TMS-1.5
  (recording storage) also cited media re-use, 164.310(d)(2)(ii), and is now uncited; and
  six log-retention controls cited 164.316(b)(2)(i), the six-year retention of Security Rule
  documentation, which is not audit log retention. Thirteen controls keep the citations they already
  carried; AAD-11.6 now cites person or entity authentication (164.312(d)) and TMS-4.3 transmission
  security (164.312(e)(1)), each because the requirement describes the check itself; PVW-2.3, DEF-4.4,
  EXO-5.2 and TMS-1.5 are left uncited rather than given a stretched citation, listed with reasons in
  `Config/hipaa-uncited-controls.json`, the only controls the coverage test lets go uncited. The test
  also fails if any control cites the three specifications again. The earlier audit's pin of
  164.316(b)(2)(i) on PVW-4.2 now expects 164.312(b).

- **HIPAA Security Rule readiness view (`-HIPAA`, implied by `-AllFiles`).** Every standard and
  implementation specification of 45 CFR 164 Subpart C (63 items: 22 standards, 19 Required,
  22 Addressable), parsed with its text from the eCFR issue of 2026-10-02 (catalog version 1.1),
  joined to the findings through the `References.HIPAA` citation every control already carries.
  Markdown and self-contained HTML (`<base>-hipaa-readiness.md` / `.html`). Statuses report
  technical checks, never regulatory fulfillment: the strongest is "Mapped technical checks
  satisfied" (every check mapped to the item passed; a mapping is not proof the checks cover the
  whole requirement). A standard is reviewed separately from its implementation specifications,
  so a standard whose own checks passed beside an open specification reads "Mapped checks
  satisfied, specifications open". Items mapped to checks and items with evidence collected this
  run are counted separately. Every finding's detail is kept, a passing one's included, and every
  instance of a per-instance control (DNS once per domain) is listed; a Gap or Partial instance is a
  shortfall even beside an instance that errored, which is no verdict. Section-level citations
  (`§164.402`, `§164.316`) are read: outside the Security Rule they are named with the Privacy and
  Breach Notification citations, and a bare Security Rule section is listed as not mapped instead of
  being dropped. The grouped text of 164.314(a)(2), 164.314(b)(2) and 164.316(b)(1) is complete. The
  view reports itself unavailable when the control definitions cannot be loaded, and the Markdown
  encodes markup from tenant data. An item no
  check maps to is "Attestation required". Page one says it is not a risk analysis or a compliance
  determination, that Addressable is not optional, that the regulation expressly requires
  documenting why an Addressable specification is not implemented (recording every decision is
  labeled recommended practice), and that the catalog is the rule currently in effect, not the
  changes proposed in HHS's pending Security Rule rulemaking. Sixteen items are documents, processes or organizational
  arrangements; a control citing one is shown as cited, not counted. `frameworks.json` labels the
  rule `2013 (as amended)` instead of `2024`, after the source notes' last cited amendments
  (78 FR 5694-5695 and 78 FR 34266, 2013); the catalog records the eCFR version-history entries the
  source notes do not cite.

- **Four endpoint logging checks (DEV-8.3 to DEV-8.6), from TrustedSec's "Logging Is a
  Discipline, Not a Switch".** DEV-8.3: the Security event log holds at least 196,608 KB and
  Application, Setup and System at least 32,768 KB (`-MinSecurityLogSizeKB` /
  `-MinEventLogSizeKB`). DEV-8.4: no classic log is set to stop recording when full (`Retain`),
  which lets whoever fills it switch logging off. DEV-8.5: audit policy subcategory settings take
  precedence over category settings; an absent value is Microsoft's documented default (Enabled),
  so only an explicit 0 fails. DEV-8.6: whether Sysmon is installed, recorded as inventory and
  never failed, because an EDR agent collects the same telemetry. Sizes and full-log behavior
  are read from the log's own configuration and need elevation; an unread log is not assessed,
  never assumed compliant. NIST citations: AU-4, AU-5 (added to the catalog with its Rev 5 title,
  checked against NIST's OSCAL catalog), AU-2, AU-12, SI-4. Endpoint script version 1.1.0;
  older result files simply lack the four checks, which the evaluator already reports per device.

- **Third-party security awareness declaration (`-ThirdPartyAwareness`, clients.json
  `ThirdPartyAwareness`, branding.psd1 `AwarenessStack`).** A client phishing-tested through
  KnowBe4 read as "users are never phishing-tested" on DEF-4.6, or, without Defender for Office 365
  Plan 2, as a license upgrade it does not need: Microsoft 365 cannot see the platform.
  `Set-TPThirdPartyAwareness` follows the EDR declaration's contract: a non-passing DEF-4.6 becomes
  NotApplicable, declared by the assessor, NOT verified, out of the score, naming the campaign
  reports to keep and keeping the original result; a pass stays a pass. It runs before license
  gating, and on `-FromResults` it unwraps a gated finding so the upgrade-opportunity marker never
  survives. The scope section files it in the existing declared-third-party bucket (now labeled
  for both kinds) with its own limitation sentence. DEF-4.6 is not in `tp-baseline.json`, so the
  baseline view is unchanged.

- **AAD-7.2 names the policies that keep a break-glass account from qualifying.** The requirement
  is unchanged: a cloud-only Global Administrator counts only when it is excluded from every
  enabled Conditional Access policy that reaches it, because Microsoft says to exclude emergency
  access accounts from policies that block or restrict sign-in, and a session-only policy can
  restrict (sign-in frequency, token protection, app control). Report-only policies are not
  counted. New: an account excluded from every policy with a grant control but still reached by
  session-only policies is reported as a candidate (Partial, not Gap) with those policies named,
  and an account still reached by one or two policies is named with them. Results collected
  before this change replay with their previous verdict.

- **A third-party EDR declaration no longer erases an assigned ASR policy's shortfall (INT-2.2).**
  With the approved ASR rule set, INT-2.2 reports a `Shortfall:` when an assigned policy was read
  and a required rule is not in Block mode. `Set-TPThirdPartyEdr` rewrote every non-passing
  INT-2.2 to "declared, not verified", so a client with Cortex XDR declared had a deployed,
  misconfigured Defender policy removed from the score. The declaration now explains only absent
  Defender configuration: the shortfall keeps its verdict and gains a note asking which devices run
  Defender actively. No policy assigned, or rules not read, is still excused.

- **NRG standards approved.** The owner approved, on 2026-10-02: DNS-1.3's reporting address
  (the practice's DMARC reporting mailbox), DEF-2.3's blocked file types (Microsoft's 53 default common
  attachments filter types), AAD-2.1's required Conditional Access templates (`block-legacy-auth`,
  `mfa-all-users`, `mfa-admins`, `mfa-azure-mgmt`, `block-device-code`), and INT-2.2's required ASR rules
  (Microsoft's three standard protection rules, keyed as a real tenant read reports them).
  `PriorityUsers` (EXO-1.5) stays empty on purpose: priority users differ per tenant and the file is
  shared by every client. Expect the next run to judge those components instead of "not assessed",
  so scores and the baseline's not-verified count move: a tenant missing a template, a blocked type or
  the reporting address now reads as a shortfall. Tests pin the approved values and their invariants.

- **Web GUI: command-line runs are listed, the report site is linked, the server
  starts without `-ScriptDir`, and it only answers requests meant for it.**
  Three recorded gaps, and the hardening that serving more tenant data called for.
  (1) `/api/runs` listed only `output\<domain>\*-results.json`, so a command-line
  run (flat `output\<tenant>-<yyyyMMdd-HHmmss>-results.json`) never appeared. Both
  layouts are listed, once each. The server also read `(Get-Location)\output`
  while the command line and batch runner write to `<script dir>\output`, so it
  found nothing unless started from the repository root; it now defaults to
  `<ScriptDir>\output` (`-OutputRoot`, which `Invoke-TPAssessment.ps1 -Web`
  sets from `-OutputPath`). A flat run is named the way its client is in
  `Config/clients.json`, found by tenant id and then by routing domain: a results
  file records the tenant's INITIAL domain (`Connect-TPServices` prefers
  `isInitial`) and, when Graph cannot answer, the signed-in account's domain,
  which under GDAP is the MSP's own, so the same client was two names or the
  wrong one. Without a match it is the recorded domain, then the file name. Only
  `Metadata` is parsed (0.1 s against 6 s for `ConvertFrom-Json` on a 15 MB file;
  cached per file). Incident-response mailbox runs and sign-in triage results are
  excluded. A run is addressed by `(folder, id)`, never a client-supplied path:
  `folder` is the tenant folder, or the reserved segment `_flat` for the output
  folder itself, and `tenant` is only a display label. (2) The multi-page report
  site (`<base>-report\`) is linked: a **Report site** link opens it in a new tab
  through `/site/:tenant/:id/:page`, which serves only `.html` and `.csv` directly
  inside that run's `-report` folder. The GUI serves the folder; it does not
  build it. The pages are self-contained (inline `<style>`, no script, no
  external asset), so they need nothing the CSP does not already allow; the CSP
  is unchanged, set in one place, and a test asserts the site's responses carry
  the identical header. The action plan is sent byte for byte: it is written with
  a UTF-8 byte-order mark so Excel does not read it as ANSI, and reading it as
  text dropped the mark. (3) `Start-TPWebServer` defaulted `-ScriptDir` to
  `Split-Path -Parent $PSCommandPath`, which is `Lib`, so a direct call threw
  "Web asset directory not found"; it now defaults to the repository root.
  **Who the server answers.** Binding to `127.0.0.1` keeps the network out, not a
  web page in the operator's own browser. Any `Host` header was accepted, so DNS
  rebinding let a page read reports, the run list and the report site, and a
  cross-site form POST was parsed by `/api/scan`. Now `Test-TPWebRequestAllowed`
  (a pure function, tested without a server) refuses with 403 any request whose
  `Host` is not `127.0.0.1:<port>` / `localhost:<port>` (`-AllowedHost` adds a
  tunnel's name), and for anything but GET/HEAD requires `application/json`, this
  server's own `Origin` when the browser sends one, and a Fetch-Metadata site of
  `same-origin` or `none`. A refusal carries the same headers as an answer, which
  now include `Cache-Control: no-store` (reports no longer land in the browser's
  disk cache) and `Cross-Origin-Resource-Policy: same-origin`; no CORS headers are
  ever sent. Checked in headless Chromium against an attacker page on another
  origin (script embed, cross-origin read and JSON POST, auto-submitted form, and a
  host-resolver rule simulating rebinding): every one refused, and the GUI's own
  requests unaffected.
  **Structure.** The path guard (`Lib/Resolve-TPWebRunPath.ps1`), the run listing
  (`Lib/Get-TPWebRunIndex.ps1`), the request policy
  (`Lib/Test-TPWebRequestAllowed.ps1`), the domain-name rule and the error table
  are separate files of pure functions,
  loaded into Pode's route runspaces with `Use-PodeScript` (those runspaces start
  from a default session state, so module functions are not visible), which also
  lets CI test them although it skips the real-server context. Segments are an
  ASCII whitelist anchored with `\z` (`$` also matches before a final line feed);
  the boundary is pinned inside the output folder before the file is pinned inside
  the boundary; a symbolic link or junction in the report folder is refused by
  `LinkType` (`LinkTarget` is .NET 6+ and would fail open on an older runtime), an
  item that cannot be inspected is refused rather than served, and a hard link is
  not refused (it reports `HardLink` for both names). The new routes send status
  and body in one `Write-PodeTextResponse -StatusCode` call:
  `Set-PodeResponseStatus` renders Pode's own error page and a body written after
  it is replaced by a slice of that page.
  **One domain rule, one failure contract.** The scan route accepted any string of
  letters, digits, dots and hyphens (including `a..b.com` and a trailing line
  feed, since `$` also matches before one), `Invoke-TPAssessment.ps1
  -TenantDomain` accepted `a..b.com` too, and the path guard refuses any name
  holding `..`: a scan could be started for a folder the GUI could never open.
  `Test-TPDomainName` (`Lib/Test-TPDomainName.ps1`) is now the only definition
  (a fully qualified hostname: at most 253 characters, at least two labels of 1-63
  letters, digits and inner hyphens, a final label of two or more letters, no
  trailing dot), used by the scan route and the run listing; the entry script's
  `-TenantDomain` attribute carries a copy of the same pattern (a parameter
  attribute binds before any module loads) with `Options = 'None'` so it is
  case-sensitive, and a test fails if the copy differs or binds differently. A test
  also proves, over every string of up to six characters from a five-character
  alphabet, that an accepted name is always a valid path segment. Every refusal
  under `/api/` is now JSON, `{ "error": "<Code>", "message": "<fixed sentence>" }`,
  from one table (`Lib/Get-TPWebApiError.ps1`): `DomainRequired`, `InvalidDomain`,
  `UnknownRunId`, `InvalidPath`, `NotFound`, `Forbidden`, each with its status and
  none echoing the request. `POST /api/scan` and `GET /api/scan/:id/status` used
  `Set-PodeResponseStatus` and returned Pode's error page cut to the body's length
  (`<html style='background-color: #0`) instead of their JSON; no route does now,
  and a test fails if one does. The GUI shows the `message` field. Outside `/api/`
  (static files, the report site) a refusal is still a plain-text sentence.

- **Review of this release (2026-10-04): failed, truncated or unread evidence no longer produces a
  clean or failed verdict, and severities match the evidence.** Four reviewers checked the PR head
  `9eeb60b`; every confirmed defect below has a regression test that fails on that head (61 such
  failures across `Testing/TP.Review106CA/DLP/Site.Tests.ps1`,
  `Email-IR/Testing/TP.Review106IR.Tests.ps1` and new cases in `TP.IREntryPoints.Tests.ps1`).
  - Conditional Access: a policy for "Any device" (`includePlatforms` `all`) is no longer read as
    limited to some platforms (it had made AAD-1.1 Partial and affected AAD-1.2, 1.3, 11.1 and
    EXO-1.6); `excludePlatforms` is now collected, and `all` with exclusions is narrowing. AAD-2.1
    leaves `mfa-admins` / `admin-phish-resistant-mfa` not assessed when the role catalog was not read,
    instead of scoring them Missing.
  - DLP and Defender: a failed DLP policy read, or a policy whose Mode is empty or unrecognized,
    leaves DEF-4.1, DEF-4.2 and PVW-3.4 not assessed instead of a Gap (only `Enable` enforces; only
    the documented test and off modes are "not enforcing"); test-mode-only DLP is a Gap, never
    Partial; DEF-2.1 leaves unread accepted domains not assessed instead of a shortfall.
  - Incident response: an anonymous-IP or travel read derived from a failed recent read is not a
    successful read; SIGNIN-1.2, 1.3, 1.5 and 1.6 and EMAIL-4.1 no longer conclude "nothing found" from
    a failed or truncated read (an optional source that stopped at its page cap now makes the dive
    incomplete); the batch sign-in triage reports a client that was not cleared, failed to sign in
    or errored as such and exits non-zero (10 critical, then 4, 1, 3). Both real entry points are
    proven end to end in child processes with every read failing (429) and with truncated reads.
  - Incident-response reliability: the IP owner lookup reads RDAP fields safely (it failed on every
    ARIN address) and takes the owner only from the registrant (it had judged a RIPE contact's name);
    SIGNIN-1.2 is Critical only for a successful anonymous-IP sign-in, SIGNIN-1.6 only for a
    successful sign-in from another country, EMAIL-4.1 only for an identified app with no publisher
    name; each distinct reason scores once per user; timestamps are kept as ISO 8601 and parsed with
    the invariant culture (EMAIL-4.2 threw on a non-US workstation).
  - Report site: a run with no findings, and a results file with an empty findings list, build an
    empty site; unscored controls take their category from `Get-TPAssessmentScope`, so skipped
    workloads read "skipped by the operator" and get no "re-collect" row; an errored check reads
    "Not assessed (the check errored)", is counted apart from Gaps and is told to re-run, not to
    remediate; `-FromResults` keeps `Skipped` coverage on restore.
  - Items confirmed but left as follow-ups are listed in `docs/KNOWN-ISSUES.md`.

- **Distribution-list scan (`-DistributionListsOnly`).** NRG hardens distribution lists as a service
  because a list can be reached by spoofed or outside mail even when the domain's DMARC policy is
  reject: DMARC judges only mail that claims your own domain in the From address, and mail can also
  reach a list through a filtering bypass. The new mode signs in to Exchange Online only and writes a
  worksheet (`<tenant>-<time>-distribution-lists.txt` and `.csv`) showing, per list, the members, the
  current settings, whether mail can reach it from outside or through a bypass, and how that compares
  with a cited recommendation. **Read-only without exception:** it lists members and never creates,
  adds, removes or changes a user, group, rule or setting. The commands in the worksheet are text for
  an administrator to run with `-WhatIf` first; they are built only from a list's primary address,
  quoted so a tenant-controlled name cannot break out of the command (a typographic quote or line
  break is refused), and a spy test proves none is ever run.
  `Collectors/EXO/Invoke-TPCollectDistributionLists.ps1` reads lists, dynamic lists, bounded and
  throttle-retried member lists (UPN and display name only; a dynamic list's members are the calculated list Microsoft stores on it, or a labeled filter preview when that cmdlet is unavailable), owners, delivery, moderation and join
  settings, and the tenant-level bypass inputs: SCL -1 mail flow rules **with their conditions**
  (EXO-Inventory keeps `SetSCL` but not the conditions), the IP Allow List, anti-spam allowed
  senders and domains, and accepted domains. The collector reuses `EXO-MailboxConfig` and `EXO-ConnectionFilter`
  when a caller already holds them in module state; the `-DistributionListsOnly` run clears state first and reads everything itself. Every section publishes `SectionStatus`; a list
  whose members could not be read says so and is never an empty list; a property Exchange omitted is
  not-read, never the safe value (`RequireSenderAuthenticationEnabled` absent is not "authenticated
  senders only"); a string `"False"` is parsed, not cast.
  `Evaluators/Test-TPDistributionLists.ps1` emits the `DL-*` series (not in `controls.json`, so
  nothing is scored; deliberately not named `Test-TPControl*`, which a full assessment runs).
  `Config/distribution-list-baseline.json` holds each recommendation with its Microsoft Learn page and
  the tool's own NIST SP 800-53 Rev 5 mapping, labeled as a mapping and not a quotation of NIST. **No
  CISA ScubaGear or CIS id is cited**: ScubaGear 2.0.0 has no distribution-list rule and no CIS item
  was found, so the worksheet prints "no framework item verified". Two NRG judgments (a member cap and
  a required join setting) are not Microsoft recommendations; they live in
  `Config/tp-standards.json`, **ship empty**, and read "Not assessed" until the owner approves a value.
  There is no external-members standard: the owner decided external members stay, so they are shown
  (DL-2.3 is a context row) and never judged, and no command removes one. For a list open to outside
  mail the hardening is an allowed-senders list built from its current members: the worksheet prints
  `Set-DistributionGroup ... -AcceptMessagesOnlyFromSendersOrMembers` with each member's primary SMTP
  address (text only; a snapshot), and withholds it, with the reason, when it could reject people it
  should not (members partly read, an address that cannot be quoted safely, an allow list that already
  exists, and others). A list with external members is held for a business-purpose review before the
  require-authenticated-senders change.
  Where Microsoft's own pages disagree it says so rather than choosing: the troubleshooting page says
  the IP Allow List does not override DMARC failures and the allowlist page says mail from allowed IPs
  skips SPF, DKIM and DMARC. An own-domain entry on an anti-spam allow list carries Microsoft's
  September 2022 note that it must pass authentication, so it is Partial, not the Gap an own-domain
  bypass-rule condition is. Microsoft's Exchange Online page does not name Open as the join default
  (only the Exchange Server 2013 page does), so the catalog claims none. The files are written through
  the restricted-file writer; a spreadsheet formula in a list name is neutralized and terminal escapes
  are stripped. Scope is classic distribution lists only (owner's decision: lists with external users are the target; Microsoft 365 Groups and Teams-connected lists are out of scope for now). The summary counts lists that hold at least one external member (a floor, counted only where members were read) and ranks a list with more external members first among otherwise equal ones; that is an observation, not a verdict. Review follow-up, each pinned by a test that fails without the fix: the worksheet now says when
  `-MaxLists` left lists out or Exchange returned none (and exits 3 or 2) instead of reading as the whole tenant;
  `-DistributionListsOnly -TenantDomain` refuses an interactive sign-in whose tenant it cannot confirm, as the full run does;
  allowed senders are counted once (Microsoft copies each into `AcceptMessagesOnlyFromSendersOrMembers`, so adding the three
  properties counted every entry two or three times); an SCL -1 rule counts as verified only through the `Authentication-Results`
  header or a source IP range, and one the scan cannot judge is "Not assessed"; the anti-spam policies that apply are decided in the
  evaluator through the shared `Get-TPInForcePolicies` (which gained an optional `-AcceptedDomains`), not in the collector;
  the DL-2.5 command uses the most restrictive approved setting; a removal command is printed only for an IP Allow List entry
  that is too wide; a list synchronized from on-premises gets no Exchange Online command; the app-only path uses the client's
  routing domain; the summary counts lists by verdict, and the policy name in a command comes from its own field, instead of both being
  read back out of rendered text; the rule classification runs once, not once per list; the CSV carries each recommendation's
  explanation once (`Reference` rows) instead of on every row; the Exchange floor and Store-build wording is one function
  (`Get-TPExoPreflightNotes`, 396 exports) shared with the full run, and the scan now checks the installed module's version range.
  **Remediation records.** Every command the worksheet prints is now one of three records (`Lib/New-TPDistributionListRemediation.ps1`).
  A reversible **bundle** carries the state the scan read (typed, and as JSON in a CSV column), a `Get-*` check with a **Compare** that prints
  `True` only when the live value equals the captured value, a `-WhatIf` preview that is the apply command plus `-WhatIf` and nothing else, the
  apply on its own line, a verify Compare against the new value, and a rollback that restores the **captured** value, never a generic inverse,
  proved by the same Compare (`False` then `$true` then `$false`; `ApprovalRequired` then `Closed` then `ApprovalRequired`; a removed IP Allow
  List entry is re-added with `@{Add=...}`). **Every bundle has a rollback; none is one-way.** A labeled **manual action** is outside the
  bundles: an owner for an ownerless list (a list must keep one) and an allowed-senders or moderator list captured empty (restoring it means
  clearing with `$null`, which Microsoft does not document); it has the check, Compare and preview, a Change step, and says in words how to undo
  it, with no rollback command. A **withheld** record has a reason and no command. **No captured state, no command:** an unknown original, a
  value outside Microsoft's documented set, a name that cannot be quoted, or an entry not in the captured list is withheld. Synchronized
  lists, preset anti-spam policies and ambiguous names are withheld with the reason. A list with external members is held for a
  **business-purpose review** before "require authenticated senders" (an external member is not an external sender), no longer described as
  technically unsuitable. A change to every recipient (DL-3.1 to DL-3.3) is stricter: a required **capture of the current configuration** (an
  inspection the administrator must save, not a backup), `-Confirm` on the apply and the rollback, one bundle per rule or policy so one apply
  has one rollback, and no record when no rollback can be built; it is never a manual action. Where Exchange returns names or GUIDs the Compare
  is a count and says so. `TP.DistributionListRemediation.Tests.ps1` pins all of it, and **runs every Compare against stubbed `Get-*` objects**
  (equal in a different order and case is True; one entry missing or extra is False; `Open` is not an acceptable stand-in for a captured
  `ApprovalRequired`), plus the apply never sharing a line or a CSV cell with the preview and a fixed command grammar no tenant text can extend.
  Every Compare starts with `(` or `[`, because a spreadsheet prefixes an apostrophe to a cell starting with `-`, `=`, `+` or `@`, which
  would break the pasted expression. The catalog's `AdminCommands` and `RuleCommand` became per-control `Remediation` templates; the CSV's
  `AdminCommand` column is replaced by `Impact`, `Step`, `Command`, `Expect` and `CapturedJson` columns, one row per step (a manual action has
  its own `Manual action` row type), so a cell never holds two commands. `docs/EXCHANGE-RBAC-DISTRIBUTION-LISTS.md` lists the read-only
  cmdlets the scan calls, what Microsoft documents about the access they need, and how to verify it in a tenant (`Get-ManagementRole
  -Cmdlet`), pinned against the collector by `TP.DistributionListRbacDoc.Tests.ps1`; `docs/DL-REMEDIATION-VALIDATION-RUNBOOK.md` is the one
  controlled test on a disposable cloud-only list that would validate the records, and **has not been run**. A versioned JSON model of the
  worksheet and an opt-in DMARC enrichment are follow-ups, deliberately not part of this change.
  A last hardening pass: a value holding an invisible or direction-changing character (a bidirectional override, a zero-width
  character, the byte order mark, a tag character: "Trojan Source") is refused in a printed command, because every command is reviewed by
  eye, and is shown as a visible `<U+XXXX>` marker in both files instead of passing through; no scan file may contain one either.
  9 new exports, 2 new suites (165 tests). 14 deliberate breakages of the code (a safe default for an omitted setting, a failed member read marked collected, a command built from the list name, an unneutralized spreadsheet cell, and four more) were each caught by a test. Review found two real defects in the first version, both fixed and pinned: the command builder substituted placeholders one after another, so a tenant address containing the text `{Member}` could end the quoted literal early (it is now one regex pass); and the guard against typographic quotes was typed with those characters in the source, which PowerShell reads as quote delimiters even inside a single-quoted string, so it silently refused nothing (it is now built from code points, and a static test fails on any such character in a file the scan loads). Adding the allow-list command exposed a third: a `return` inside a `foreach` whose output is captured emits what was gathered so far, so a bad address handed the caller a command holding only the senders before it; the test for "one bad address yields no command, never a partial one" caught it and the builder now uses an explicit loop.
  **Not yet run against a live tenant** (see `docs/KNOWN-ISSUES.md`); the collector is tested against a
  stubbed Exchange boundary fed raw cmdlet shapes. Merge note: this edits `Config/tp-standards.json`
  and `Lib/Get-TPStandards.ps1`, which the standards-approval PR also edits; the conflict is two
  appended keys and one added line.

- **The first email assessment on a real mailbox raised two false indicators.** (1) EMAIL-4.1 printed
  "UNVERIFIED publisher" for every OAuth grant whose app lookup failed; that lookup needs
  Directory.Read.All, which a delegated user sign-in never has, so Microsoft's own apps were
  reported as unverified and the finding was Critical. It now says "app not identified" and
  "publisher not checked", is High until an app is identified, stays Critical only when an identified
  app holds a write scope, and says how to identify the app. (2) EMAIL-3.1 ranked Microsoft Loop, an
  Ingram Micro reminder and a LevelUp course as the "most likely phish": a display name saying
  "Microsoft" from a non-Microsoft domain counted as a strong signal, and the same display name
  was counted twice (impersonation and brand claim). A display-name claim is now one weak signal;
  strong signals are urgency wording, a sign-in link to a non-Microsoft host, and a typo-squatted
  sending domain. Leads resting on a display name alone are still listed (nothing is hidden) but rank
  below strong leads, are labeled, and make the finding Medium, not a High indicator.
  `sharepointonline.com` and `microsoft365.com` are Microsoft domains. Six new tests in
  `TP.EmailIR.Tests.ps1`, all failing on the old code.

- **A scan started from the web GUI still cannot sign in to Graph (known limitation).** The GUI runs
  the assessment in a hidden child process and Graph's Windows broker sign-in (WAM) needs a window.
  A first attempt (`TP_DISABLE_WAM` plus `Set-MgGraphOption -DisableLoginByWAM`) was removed in the
  review below: the SDK honors that option only for a custom client id, and the cmdlet writes a
  settings file to the operator's profile on every call. Run the assessment from a PowerShell window;
  see `docs/KNOWN-ISSUES.md`.

- **Web GUI, first run on a real workstation.** Two defects showed on screen: a user name typed in
  the tenant box (`admin@contoso.com`) was refused as "Invalid domain format" and the message did not
  say what to enter; and the run list showed the incident-response mailbox run (a folder named after
  a user) as an assessment run. The box now reduces a user name to its domain and the refusal says
  "Enter the tenant domain, for example contoso.com"; `*-email-results.json` is no longer listed as a
  run. The server-side domain check is unchanged. The test that starts a real server now seeds an
  assessment run and a mailbox run and checks the list (it runs only where Pode is installed, so CI
  skips it; run it locally).

- **SIGNIN-1.4 no longer counts users already reviewed as safe.** The risky-user read removes
  dismissed and remediated users but not `confirmedSafe`, and the evaluator reported every returned
  user as "FOUND N risky" (a High Gap) and scored each 15 points: on the first live run one at-risk user
  appeared as five, and four confirmed-safe users entered the triage ranking. Confirmed-safe,
  dismissed and remediated users are now listed as "not counted" (named, never silently dropped);
  an unrecognized risk state stays active (unknown is not safe); only active users are scored and
  ranked, and a tenant whose only entries were reviewed gets Satisfied. Pinned in
  `TP.SignInTriage.Tests.ps1` (two of the four new tests fail on the old evaluator).

- **First live runs of the incident-response entry points.** On the first live run, the account's mailbox
  reads answered NotFound and the sign-in reads answered BadRequest, and three console lines were
  misleading or silent: (1) the email assessment printed "Mailbox data collected" while every
  required mailbox read had failed; it now says "Mailbox data NOT read", names the sources, and
  states that NotFound likely means the account has no Exchange Online mailbox (unconfirmed);
  (2) the recent sign-in read (`/auditLogs/signIns` with a long `$select`) was rejected with
  BadRequest and the whole section was lost; the collector now logs the Graph error body, retries
  the same window without the property list, and records `SelectFallback` in the data; (3) a
  failed Graph sign-in printed only the first line of the error; the inner exceptions are now
  printed with a hint to retry in a new window. Verdicts were already honest (NOT CLEARED); these
  make the reason visible. Pinned by `TP.IREntryPoints.Tests.ps1`.

- **ScubaGear alignment corrected from the second independent scan.** EXO-6.1, EXO-7.1 and EXO-7.2
  read mailbox and inbox-rule forwarding; ScubaGear MS.EXO.1.1v2 reads the remote-domain setting
  (NRG's EXO-1.3 reads that one), so their relation is now Unsupported ("different requirement,
  context only") instead of Partial, and the report site no longer lists them as a disagreement.
  EXO-1.4 (NRG also requires a 2048-bit DKIM key) moves from Equivalent to Partial and DEF-1.2 (NRG
  also judges recipients covered only by the built-in protection policy) gains a note: both say
  NRG is stricter than the ScubaGear rule. Verdicts and scores are unchanged.

- **A ScubaGear results file that is not the CSV no longer fails the report site.** The site read
  `-ScubaResultsPath` only as CSV, so the `ScubaResults_<id>.json` from the same run threw "The
  property 'Control ID' cannot be found" and the whole site was skipped (found on the first run
  with a real scan). `Read-TPScubaResults` now accepts the CSV or the JSON, and a file that is not
  a ScubaGear result (or has no Control ID / Result) is reported as "ScubaGear results not used"
  while the site is still built without the comparison. `TP.ReportSite.Tests.ps1` pins JSON, CSV,
  a foreign JSON and a CSV without the columns. The same live run exposed a second defect: a
  relative `-OutputPath` (`.\output\site`) was created by .NET against the shell's start folder,
  not the current PowerShell location, so the page writes failed; the publisher now resolves the
  path through the session first (pinned by a test that changes location before publishing).

- **Tor Project host name removed from every shipped file.** The header comment in
  `Email-IR/Lib/Get-TPIPThreatIntel.ps1` now says only that the helper calls rdap.org and does no
  Tor-exit detection; `docs/EDR-TOR-ALERT.md` and `Testing/TP.NetworkEgress.Tests.ps1` no longer
  contain the host name (the test builds its pattern from pieces and still fails on any non-comment
  line that names it). An EDR keyword scan of the folder no longer matches. Behavior is unchanged.

- **The report separates total Gap controls from distinct deficiencies.** 69 Gap controls are not 69
  exposures. `Get-TPGapSummary` / `Format-TPGapSummary` report the scored Gap controls, how many
  are a named-object view of a control that already reports the shortfall (new `Views` in
  `Config/control-links.json`: AAD-12.1 of AAD-1.2, EXO-6.4 and EXO-7.4 of EXO-1.2), how many
  further controls read the same setting as a Gap control and are already counted once, and the
  distinct requirements left, with the caution that distinct requirements can still share a root
  cause. The sentence appears on the console, in the Markdown summary and on the report-site
  landing page; `ActionPlan.csv` gains a "Relationship to other controls" column. Two same-setting
  pairs the first full run exposed are now linked for scoring so one setting costs once: SPO-1.4 /
  SPO-3.4 (guest-access expiration) and SPO-2.6 / SPO-2.7 (email attestation); on the first full run's data the Gap
  count drops from 69 to 67. `TP.GapSummary.Tests.ps1` pins Total = Distinct + Views and
  that a view of a control with no shortfall stays distinct.

- **The DEF-4.1 / DEF-4.5 disagreement with ScubaGear is explained: a different standard, not a detection fault.**
  ScubaGear's raw data from the September 30 scan holds the same DLP policies NRG read (same modes, same "All"
  locations, no command failed), so the scan did see them. Its rule MS.SECURITYSUITE.3.2v1 is met only when ONE
  enabled rule, in an Enable-mode policy, matches all three of U.S. Social Security Number, U.S. Individual Taxpayer
  Identification Number and Credit Card Number, applied to All of each workload. On the tenant, the enforcing PII
  policy covers all four workloads and matches SSN and ITIN but not credit cards; credit cards are matched only by
  a policy in test mode, so no rule qualifies and ScubaGear reports every location as not covered. NRG DEF-4.1
  judges workload coverage by enforcing policies whatever the types, so the two differ on the requirement. The
  alignment relation for DEF-4.1 is now Partial (it was Equivalent) and both notes say what 3.2 requires.

- **AAD-1.4 / AAD-1.5: report-only is Partial only when the policy is otherwise complete.** Report-only
  collects evaluation data and enforces nothing. A risk policy in report-only mode is now Partial only when it
  meets every requirement (AAD-1.5: high user risk; AAD-1.4: high and medium sign-in risk; a responding grant;
  all users and all applications; no platform, location, device-filter or application-exclusion narrowing) and
  is a Gap otherwise (absent, disabled, wrong level, wrong grant or narrower scope), with the staged policies
  named in the Detail. Partial is still a failed baseline requirement. When the Conditional Access list could not
  be proven complete (`PolicyCompleteness` Failed) and no enforced qualifying policy was read, both controls are
  Not assessed and filed as a collection gap, never a Gap; results collected before that field existed replay
  unchanged. The INT-1.1 "Not established: configured non-compliance actions." note now also appears in the
  Markdown report's control detail and in the remediation playbook (Markdown and HTML), and stays out of the
  executive summary.

- **INT-1.1's evidence boundary is documented and shown with the control.** The assessment verifies that
  compliance policies are assigned and cover each enrolled platform; it never reads the configured
  non-compliance actions, so it cannot prove noncompliant devices lose access. INT-1.1 does not return
  Satisfied (Gap, Partial or Not assessed; the verified components stay in the Detail), and a test pins
  every branch. The limit is recorded in `Config/evidence-limits.json` (read by `Get-TPEvidenceLimitNote`),
  and the main HTML report (priority actions, roadmap, all findings) and the report site now show "Not
  established: configured non-compliance actions." wherever INT-1.1 appears. `docs/TP-DETECTION-LIMITS.md`
  gains a section for it. Add an entry to the data file in the same change as any new permanent limit.

- **The Tor Project host name no longer appears in shipped source or the Email-IR README.** A client's
  XDR flagged two evaluator files and a Tor-browser download on the operator's machine on the day the
  folder was extracted (the tool contacts no Tor host and downloads no executable; a CI test pins
  that). The only remaining mentions were a removal note in a code comment and the Email-IR README;
  both now describe the old behavior without the host name, so a keyword scan of the folder finds it
  only in `docs/EDR-TOR-ALERT.md` and the egress test, which need the literal to do their job.

- **The Conditional Access collector now keeps policies the v1.0 list withholds.** An independent
  ScubaGear scan of the same tenant (raw Graph data, beta endpoint) listed 17 Conditional Access
  policies; NRG's two live runs listed 15, with the same states and exclusions on every shared
  policy. The two it missed were user-risk (risk remediation) policies in report-only mode, so the
  policy inventory and "every policy's true state" were incomplete, and an ENABLED policy withheld
  the same way would have produced a false Gap. The collector now reads the beta list in full,
  projects any policy only it returns with the same code, marks it `Source = 'beta'`, and records
  `PoliciesOnlyInBeta` and `SectionStatus.PolicyCompleteness`; if the beta list cannot be read the
  v1.0 policies stay and completeness is `Failed` (not proven complete). AAD-1.4 and AAD-1.5 stay Gap
  without an enabled risk policy but now name the report-only ones ("Report-only (audit mode, not
  enforcing): ..."), so an administrator who already has one staged is told to review and enforce
  it, not that none exists. Everything else shared with the scan matched: all 15 policies' state and
  exclusion counts, the legacy-auth policy that targets application "None", guest invitations open to
  everyone, guests at member-level permissions, and no user consent to apps.

- **AAD-6.2 and AAD-6.3 are two independent verdicts; one disabled workflow is one baseline failure.**
  AAD-6.2 (User Consent to Apps Restricted) had been requiring the admin consent workflow as well as
  restricted user consent, so a disabled workflow cost two baseline failures (AAD-6.2 Partial and
  AAD-6.3 Gap) on the first full run. AAD-6.2 now judges only whether users can freely consent
  (disabled, or limited to low-impact permissions from verified publishers); AAD-6.3 owns the
  workflow. The workflow appears in the AAD-6.2 Detail as "Related (judged under another control, not
  part of this verdict)" through a new `-Context` on `Add-TPExpectedStateFinding`. Catalog
  description, baseline expected state and notes, the ScubaGear alignment note, the detection-limits
  table and the tests follow; a matrix test covers restricted/unrestricted consent against workflow
  enabled/disabled/unread.

- **First full-tenant run (Graph connected): two reader-facing fixes.** (1) The report site showed
  "Independent scan: Pass" beside an NRG Gap for AAD-12.4, AAD-15.1 and AAD-15.2, although the mapping
  records ScubaGear's MS.AAD.5.2 as a different requirement; it now says "Different requirement
  (context only, not compared)" and such a rule is never listed as a disagreement. Same-requirement
  and overlapping rules (for example DMARC quarantine against reject) are still flagged. (2) EXO-7.2
  said "2 rule(s) forward to a recipient that could not be resolved" without naming them; it now names
  each mailbox, rule and unresolved recipient (display name, not the legacy DN) in the Detail and in
  `AffectedObjects`, so the manual review starts from the rules themselves.

- **A MSAL version already loaded in the window is named as the cause.** After the modules were
  cleaned up, the next run in the same window still failed Graph with "Method not found ...
  WithLogging": a different `Microsoft.Identity.Client` was already loaded in that window, and a
  loaded assembly cannot be replaced. The error never says so. `Get-TPMsalConflictHint` now prints,
  beside a Graph or Exchange connect failure of that shape, that a NEW PowerShell 7 window is the
  only fix. The repair-fallback comment and entry above now give the real cause of the failed first
  repair: `Uninstall-PSResource` defaults to the current-user scope and the copies were in the
  all-users folder.

- **`Repair-TPModuleHealth` now removes a duplicate that the package manager cannot find.** The first
  live repair removed nothing: `Uninstall-PSResource` answered "version 2.9.1 ... does not exist" for a
  copy PowerShell 7 still lists and loads (the copy was in the all-users folder and the call searched the current-user scope).
  When the package manager fails, the repair now removes the exact version folder `Get-Module` reports,
  but only after `Test-TPSafeModuleVersionPath` confirms the path is `<PSModulePath entry>\<module>\<version>`
  for that module and version; any other path keeps the package manager's error. Still opt-in and
  `-WhatIf`-able, still never called from the assessment path.

- **Report site layout: columns no longer collapse, and a passing control shows what it observed.**
  The first live view of the site (1637 px wide) broke "Control" into "Con trol" and "Informational"
  into "Infor mati onal": every cell allowed a break anywhere, so the narrow columns shrank to one
  character. Identifier, verdict, risk, check type and evidence cells no longer wrap, the prose
  columns keep a readable minimum width, and the page is wider. The Observed cell was blank for
  controls whose evaluator left `CurrentValue` empty (20 of 48 passing controls); it now shows the
  Detail sentence, shortened, with the full text under Evidence. Pinned in `TP.ReportSite.Tests.ps1`.

- **A OneDrive online-only module is named as the cause, and a run without Graph says so up front.**
  The first work-computer run failed to connect Graph with "The cloud file provider is not running"
  (a `Microsoft.Graph.Reports` file in the OneDrive-synced `Documents\PowerShell\Modules` folder
  was an online-only placeholder and OneDrive was not running). The error named a file, not the
  cause; `Get-TPCloudFileHint` now prints the cause and the fix beside the Graph, Teams and
  SharePoint connect errors. A run that connects Exchange but not Graph now prints, before any
  collection, that identity, Conditional Access, Intune and application controls will read
  "not assessed". No verdict logic changed.

- **The report site is built automatically.** Every run that writes reports (and every
  `-FromResults` republish) now writes `<base>-report/` (landing page, one page per workload,
  `ActionPlan.csv`) beside the other files; before, it needed a separate `New-TPReportSite.ps1`
  command. `-ScubaResultsPath <ScubaResults.csv>` places an independent ScubaGear scan beside the
  mapped controls (a separate standard, never a score); `-SkipReportSite` turns the site off;
  `-JsonOnly` still writes only the JSON. The smoke test asserts the site exists after a live run
  and after a republish. `New-TPReportSite.ps1` remains for rebuilding from an old results file.
  Reorganizing the single-page `assessment.html` into the same layout is a separate change.

- **A smoke test that runs the real entry point end to end, and the three defects it found.**
  `TP.SmokeRun.Tests.ps1` launches `Invoke-TPAssessment.ps1` in a fresh process against stand-in
  Microsoft Graph, Exchange and Teams modules that answer with empty tenants, then republishes the
  results with `-FromResults` and builds the report site. It asserts a reported result (exit 0 or
  3), no publisher failure, every `-Skip` flag recorded as Skipped, and no StrictMode failure in
  the Exceptions array. It found: (1) a failed prerequisite check crashed in the `finally` block
  with an unrelated "variable has not been set" error because `$skipCollection` was assigned
  later; (2) the remediation playbook threw on `.Count` when a run had no Partial findings;
  (3) five Graph policy reads (authentication methods, SSPR, external collaboration, both
  consent policies) used direct property reads on API objects that may omit them. All fixed, with
  the playbook case pinned on its own. CI runs it with the rest of `./Testing`.

- **Fixes from the first live run of the updated collectors (contoso, 2026-09-30 17:47).** The
  new evidence arrived: preset exclusion identities (the `careers@` group is excluded from both
  presets), DLP `BlockAccess` (0 of 2 enforcing rules block), antivirus settings and malware
  `ZapEnabled` (INT-1.5 and DEF-2.2 now reach a verdict from read values). It also showed two
  detector defects, both fixed: (1) **a preset rule with no conditions and no exceptions applies
  to everyone** (Microsoft: empty conditions mean no recipient restrictions), so DEF-2.1 no
  longer reports the scope as unknown when the collector read the exception fields; it now
  reports the excluded group as an exception. An older result without those fields still says
  not established. (2) **DLP**: a workload named on a policy was taken as the workload covered,
  although the policy may be scoped to a few mailboxes, sites or teams (ScubaGear said the
  sensitive-information policy was not applied to Exchange, OneDrive, SharePoint or Teams); the
  collector now stores each workload's location scope (`Get-TPDlpLocationScope`) and DEF-4.1
  requires whole-workload scope (All, no exclusions) and says so, or says it could not tell. The
  HIPAA rule returned no sensitive information types because template rules nest them under
  groups; `Get-TPDlpSensitiveTypeNames` now reads flat and grouped shapes (the grouped shape
  is unverified live until the next run).

- **A multi-page report site, organized the way an assessor navigates, built from existing results.**
  `New-TPReportSite.ps1 -ResultsPath <results.json> -OutputPath <folder> [-ScubaResultsPath
  ScubaResults.csv]` (connects to nothing) writes a landing page (tenant identity, run time, tool
  and baseline versions, workload summaries with links, limitations kept distinct), one page per
  workload grouped by security topic, and `ActionPlan.csv`. Each control row keeps requirement,
  observed configuration, NRG verdict and the independent comparison apart; requirement strength
  (SHALL/SHOULD, from the mapped ScubaGear rule) apart from risk severity; and the Automated /
  Manual / Declaration badge apart from the verdict. Evidence, exclusions, affected objects and the
  limitation (collection failure, licensing, manual check, operator declaration, unapproved NRG
  standard) are expandable. A difference from the independent scan is listed as something to
  investigate, never as a score. The action plan carries owner, target date, resolution status and
  evidence columns (blank to fill) and neutralizes spreadsheet formulas. Self-contained (no script,
  no external asset), NRG-branded, no finding changed. Verified on the real contoso results: all 249
  findings, their text and verdict counts are present. `TP.ReportSite.Tests.ps1` pins it.

- **SCuBA citations re-checked against ScubaGear 2.0.0 and its official migration file.**
  14 of the rule ids NRG cited no longer existed in ScubaGear 2.0.0 (3 version renames, 11
  Defender-era ids that became `MS.SECURITYSUITE.*`). `Config/scuba-alignment.json` records, for
  every citation, the current id, the relation (Equivalent 27 / Partial 42 / Manual 3 /
  Unsupported 15), the rule's SHALL/SHOULD strength and the versions checked (ScubaGear 2.0.0,
  the migration file's SHA-256); `docs/TP-SCUBA-ALIGNMENT.md` explains each and lists the 55
  ScubaGear rules no NRG control is aligned to. **A migrated citation does not establish
  equivalence**: where the migration maps a rule to a range or to nothing, the rule the evaluator
  actually covers was chosen per requirement, and 9 obsolete references with no equivalent were
  removed while NRG's independent controls stay (DEF-1.3, DEF-2.1, DEF-2.6, DEF-4.3, DEF-4.4,
  EXO-3.5, EXO-4.1, EXO-4.4, PVW-4.1). The bundled authoritative id list is now
  `scuba-ids-v2.0.0.txt`. `TP.ScubaAlignment.Tests.ps1` keeps controls.json and the alignment in
  step. No verdict changes; 78 of 204 controls now cite a SCuBA rule (was 87).

- **Coverage is judged on who is protected, not on which policies exist.** Found by running an
  independent ScubaGear scan on the same tenant and replaying the current code against the stored
  NRG results. Reproduced and fixed: (1) **Conditional Access exclusions were ignored**: AAD-1.1,
  AAD-11.1, AAD-1.2 and AAD-1.3 passed a policy that excluded users, and AAD-11.1 passed
  one scoped to some users, applications or conditions. They now judge combined coverage
  (`Get-TPExclusionCoverage` / `Get-TPCAEffectiveCoverage`): a policy must cover all users and
  all applications with no extra condition to count; an exclusion is not a gap when another
  qualifying policy covers those users, is reported as an exception when the same principals are
  excluded from every qualifying policy, and is unproven (not assessed) when different policies
  exclude different groups whose membership is not resolved. AAD-1.3 also requires a role-scoped
  policy to cover every privileged role in this tenant's own role catalog (not assessed when the
  catalog was not read). MFA registration, MFA enforcement and phishing resistance stay three
  separate judgments; phishing resistance comes from the strength's allowed methods, never from
  a policy name. (2) **DEF-2.1 said "preset turned on" without asking who it covers**: it now
  judges recipient scope, exclusions (the collector now stores their identities) and fallback
  across Standard and Strict combined. (3) **DLP counted policies in test mode**: DEF-4.1, DEF-4.2
  and PVW-3.4 credited workloads and sensitive information types from a policy in
  `TestWithNotifications`; only enforcing policies (Mode Enable) count now, test-mode ones are
  reported, and whether rules block is stated only as far as `BlockAccess` was read
  (`Get-TPDlpRuleStates`). `TP.CoverageTruth.Tests.ps1` pins all of it with sanitized fixtures.
  Observed configuration, baseline judgment and independent comparison are kept apart: the
  verdict is NRG's baseline; an independent scan is evidence to challenge it, never a target.

- **AAD-1.1 no longer credits a legacy-authentication block that applies to no application.**
  Found by comparing a ScubaGear 2.0.0 run with NRG on the same tenant: a policy with all
  users, the `other` client type and a block grant but an application scope of `None`
  blocks nothing, yet was named as the blocker. AAD-1.1, the legacy-block test EXO-1.6 relies
  on, and AAD-2.1's legacy-auth track now require the policy to cover all applications too;
  one scoped to some users, groups or applications is Partial. A Satisfied also says when every
  qualifying policy excludes a user or group.

- **The seven "Satisfied with limits" controls now judge every component.** AAD-6.2 (user
  consent; since corrected, see the AAD-6.2 / AAD-6.3 entry above), AAD-2.1 (the approved Conditional Access template
  set), DEF-2.2 (malware ZAP beside spam and phishing), DEF-2.3 (the approved blocked-type
  list), DNS-1.3 (the approved DMARC reporting address), EXO-1.5 (approved priority users) and
  INT-1.5 (real-time, cloud-delivered and PUA settings read from the antivirus policy) share
  one verdict helper, `Add-TPExpectedStateFinding`: an established shortfall is always
  reported, an unestablished component leaves the control not assessed with the verified
  parts in the Detail, and Satisfied needs every component. NRG standards live in
  `Config/tp-standards.json` (`Get-TPStandards`) and **ship empty**; the tool does not invent
  them. A control waiting on one is filed under the new scope bucket `StandardNotApproved`
  ("verified in part") and baseline reason code `StandardNotApproved`, not under "data did not
  collect". A lower score from this is the tool being honest, not a regression. Also: the
  baseline reason for a Partial now shows its shortfall and for an unread verdict what was
  not established (it showed the verified half); the XLSX workbook now carries each finding's
  Detail (it computed the column and dropped it); EXO-1.6 states that a password being accepted
  is not established while Exchange authentication policies are unread.
  `TP.ComponentVerdicts.Tests.ps1` and `TP.OutputParity.Tests.ps1` (one verdict and its
  limitation must read the same in the JSON, HTML, Markdown and workbook) pin these.

- **Review of Satisfied baseline controls against their expected state; detection limits documented.**
  `docs/TP-DETECTION-LIMITS.md` states, per control, what a verdict proves and what it does
  not (seven Satisfied controls verify less than their expected state; four NRG standards the
  tool does not know are named). Fixes from the review: policies-in-force judgment read an
  EMPTY rule list as "rules not collected" and kept every custom policy in force, including
  ones that apply to nobody (17 evaluators; `Get-TPRuleList` keeps an empty collected list
  distinct from an unread one); DEF-2.3 is now judged over the malware policies in force
  (the collector also reads the malware filter rules) instead of "any policy has the filter
  on"; INT-1.1 checks an assigned compliance policy per enrolled platform (a Windows policy
  no longer covers iOS) and does not credit the non-compliance action, which is not read.

- **EXO-1.6 no longer equates SMTP AUTH with passwords; INT-2.2 reads ASR rule modes.**
  SMTP AUTH carries OAuth as well as passwords and a mailbox can override an
  organization-level disable, so EXO-1.6 now judges password availability from the
  SMTP AUTH switch plus its per-mailbox overrides plus the tenant's legacy-authentication
  block (`Get-TPLegacyAuthBlockState`): Satisfied when the block is in place or SMTP is
  closed with no override, Partial when SMTP is available and nothing blocks passwords
  (authentication policies are not read, and it says so), not assessed when the evidence
  is missing. INT-2.2's collector now reads each assigned ASR policy's rule modes
  (Settings Catalog settings, parsed generically; an unrecognized mode is Unknown, never
  Block) and judges them against `Config/asr-required-rules.json`, which ships empty until
  an NRG required-rule list is approved; with no list the modes are reported and the
  rule-set half stays not assessed. The settings shape is parsed from documented
  Settings Catalog structure and is unverified against a live tenant.

- **Baseline evidence checks now verify the whole expected state.** A control is
  Satisfied only when every mandatory component is supported; an established
  shortfall is Partial, a component that cannot be read is not assessed, and each
  verified half stays in the Detail. EXO-1.6: OAuth on AND SMTP AUTH disabled
  organization-wide (OAuth alone is now Partial or not assessed). EXO-1.1: the
  auditing switch AND no account in the audit bypass list (the EXO-6.3 evidence).
  DEF-3.4 and EXO-3.3: recipients exist AND at least one is a configured NRG
  monitoring address; the address list comes from `-MonitoringAddress`, the client's
  `MonitoringAddresses` in `Config/clients.json`, or `MonitoringAddresses` in
  `Config/branding.psd1` (entries are an address or `@domain`; none is hardcoded),
  and with no list the routing half is reported as not assessed. INT-2.2: an
  assigned ASR policy verifies existence only; the rule set and Block mode are not
  read, so it reports not assessed instead of Satisfied (listed in
  `Config/coverage-exceptions.psd1` as `ImplementationPending`). These lower the
  Standard baseline's Satisfied count on the same tenant by design. The IR entry
  points document exit-code precedence (4 fatal, 10 Critical, 3 incomplete,
  2 no findings, 0 complete): incomplete now outranks "no findings", the triage
  console's per-dive "complete" uses the same combined health decision as the JSON,
  and a Critical beside incomplete evidence says both in the report.

- **Completeness contract for the incident-response entry points, proved by running them.**
  `Email-IR/Testing/TP.IREntryPoints.Tests.ps1` launches the real
  `Invoke-TPEmailAssessment.ps1` and `Invoke-TPSignInTriage.ps1` in fresh child
  processes against a stub Microsoft Graph module and asserts the verdict, the JSON
  health block, the HTML and Markdown wording, report generation and the exit code
  for complete benign evidence, a failed required read, a read that stopped at its
  page cap, a required evaluator that throws (by fault injection into a copy of
  the tool) and two flagged users. Running them found three defects the in-process
  suite could not: both entry points threw right after the module loaded
  (`$script:TPAssessmentVersion` is not set in script scope; the module exports
  `$TPAssessmentVersion`), the inbox-rule evaluator threw on any real rule that
  did not carry every action property (Graph omits unset ones), and the
  mailbox-settings read threw on absent settings. Health now covers evaluation as
  well as collection: a required evaluator that throws or is missing, or a dive
  step that did not finish, is recorded (`EvaluatorFailures`, per-dive `Failures`),
  makes the run NOT CLEARED and exits 3, in both entry points. The standalone
  email report takes its verdict from health as well as severity, and no longer
  says "LIKELY COMPROMISED" for a Critical (it is "CRITICAL INDICATORS —
  INVESTIGATE", stated as heuristic). The sign-in collector's coverage record now
  uses the same completeness helper as the report, so anonymous-IP truncation
  cannot read "Collected" beside an incomplete conclusion. Known limitation kept
  explicit: same-domain inbox-rule forwarding is judged against the mailbox's own
  domain only, so forwarding between two domains of one organization can still be
  flagged for review until accepted-domain evidence is read.

- **Remaining incident-response audit findings (A03, A05, A06, A07, A10) and two review gaps.**
  A07: an IP lookup that failed or returned no owner is `Failed` / `NoOwnerData`,
  never a clean negative; SIGNIN-1.5 is not assessed when no lookup completed, is
  not cleared when some failed, says how many resolved, and describes a
  registrant-name match as context, not a malicious-IP verdict; failed lookups
  are no longer cached. A06: inbox rules are scored on what they do (hidden name,
  forwarding to a different domain, no filter, delete), a folder move or
  same-domain forward is routine, and a disabled rule is kept as historical
  evidence (Medium), never current persistence. A05: failed-then-success counts
  credential failures only (wrong password, smart lockout), ignores unknown
  status, and grades confidence by how the success source lines up with the
  failure sources (same address / same /24 / different source); it is called a
  suspicious correlation, not a successful attack. A03: anonymous-IP, sent,
  inbox, recoverable and consent reads record `Truncated` (next link or page cap
  left) and the range observed; a required source that stopped at its cap makes
  the deep-dive evidence incomplete, so the verdict is not cleared; mailbox and
  user-security coverage is registered at the end from what completed. A10:
  phishing candidates are leads, a deletion in Recoverable Items adds a little
  rank and never names who deleted it and cannot qualify a message alone,
  brands (DocuSign, Adobe, Dropbox) are judged against their own domains,
  internal senders are kept as lower-confidence leads, and every result states
  the folders, window, completeness and that links come from the preview only.
  R1: AAD-12.1's finding no longer says "one stolen password away from a full
  mailbox compromise". R2: a result dated beyond a 15-minute clock-skew allowance
  in the future is not a current endpoint result. Not done: recent sign-ins are
  not re-ordered newest-first (the Graph `$orderby` support was not verified),
  and none of this has had a controlled live run.

- **Second review pass.** Endpoint completeness now also requires a usable,
  unique identity for every managed Windows device: an unnamed device, two
  devices sharing a short host name, or two result files sharing one leave
  coverage unproven, and inventory names that do not account for every managed
  Windows device are not Complete. Wording: the executive legend and Markdown
  summary no longer say every not-scored control "does not apply" (some could
  not be assessed); AAD-12.1 no longer asserts a stolen password alone
  compromises an account it may be covered by policy for; and the
  application-permission findings state the risk per permission and say
  Conditional Access reaches an app only through a workload-identity policy on
  an eligible single-tenant service principal, instead of "no Conditional
  Access applies".

- **Review fixes on the accuracy PR.** Endpoint completeness is now judged by
  device identity, not count: the Intune collector records the managed Windows
  device names, and a fleet is Complete only when every one has a current
  result (a current result for a removed machine no longer stands in for a
  missing one; without names it is never Complete). `Get-TPControlStatus`
  reports an `Error` finding as Not assessed, not Open. The email assessment's
  attribution fallback uses the requested mailbox.

- **`Get-TPControlStatus.ps1`: check tickets against a results file.** Give it
  control IDs (`AAD-1.4`) and/or workload prefixes (`TMS`) and a results JSON;
  it says per control whether the configuration is In place, Open, Partly in
  place, Not assessed (with the reason: unlicensed, third-party EDR, manual,
  could not be read) or No result. Only Satisfied is "In place"; a control the
  run could not assess is never reported as fixed. Reads the results file and
  `Config/controls.json` only. `-ControlIdFile` and `-OutputPath` (CSV) are
  supported. `Get-TPControlStatus` is the exported function behind it.

- **Detection accuracy: whose activity, what evidence, how complete.** From an
  independent source audit of `main`. (1) Both incident-response entry points
  called `Get-TPRawData -AllKeys`, a parameter that does not exist, so each
  stopped after all collection and evaluation and before any report; the suite
  stayed green because no test launches those scripts.
  `TP.CallBinding.Tests.ps1` now parses every repo script and checks that each
  call to a module-defined function names only parameters it has. (2) Sign-in
  triage could say "Tenant looks clean" when reads had failed or stopped at the
  event cap: SIGNIN-2.1 is now "Not cleared" without complete reads, the report
  verdict is `NOT CLEARED — EVIDENCE INCOMPLETE` rather than the green one, and
  the collector registers coverage from what completed instead of `Collected`
  before any query ran. (3) Any Critical finding rendered as `CONFIRMED
  COMPROMISE`; it is now `CRITICAL INDICATORS — INVESTIGATE` and says it is
  heuristic. (4) Flagged-IP scoring (SIGNIN-1.5) tracked success per IP, so on a
  shared address one user's success scored users who only failed; it is now per
  user, and the detail shows users seen and users who succeeded. (5) Triage
  deep-dive findings carried no account and the JSON kept only the last user's
  mailbox data; findings are now tagged with the account and an Evidence
  summary, the JSON carries a `DeepDives` record per user, and a failed dive
  makes the verdict not cleared. (6) An all-pass endpoint result could be
  labeled Effective from stale scans or a fraction of the fleet; results older
  than 8 days (or with no readable date) are no longer counted, each endpoint
  finding records `Coverage` (verdicts, could-not-run, stale, expected fleet
  from Intune), and Effective requires complete, current coverage. Results with
  no recorded coverage read Unknown. Tests: `TP.CallBinding`, `TP.SignInHonesty`,
  `TP.DeviceEvidence`, plus additions to `TP.SignInTriage`.

- **GUI error responses carried Pode's HTML error page, not the body the
  handler wrote.** `POST /api/scan` (400 `domain is required` / `invalid
  domain format`), `GET /api/scan/:id/status` (404 `unknown runId`) and
  `GET /api/runs/:tenant/:id/report` (400 `Invalid path segment.` / 404
  `Report not found.`) called `Set-PodeResponseStatus` and then
  `Write-PodeJsonResponse` / `Write-PodeTextResponse`.
  `Set-PodeResponseStatus` renders Pode's error page immediately, so the
  client received the right status and content type and a body of the page's
  first N bytes (N = the handler body's length): `<html
  style='background-color: #0`. The UI shows the scan body verbatim, so the
  operator read "Could not start scan: <html style=...". The status now
  rides on the write (`-StatusCode`) on all five paths. Pinned by new
  assertions in the live-server context of `TP.WebServer.Tests.ps1`, which
  boots a real server (Pode 2.10+ required; skipped where it is absent) and
  checks status, content type and the body: JSON with the expected `error`
  for the scan routes, the exact handler text for the report route (its 400
  is reached with an encoded backslash, `%5C`); each fails against the old
  handlers. No tenant call is made, the server stays loopback-only, and no
  scan is started.

- **`Invoke-TPBatchAssessment.ps1` could not start.** It declared
  `[CmdletBinding(SupportsShouldProcess)]` and its own `[switch] $WhatIf`;
  PowerShell adds `-WhatIf` itself for `SupportsShouldProcess`, so every
  invocation, `-WhatIf` included, failed at binding with "A parameter with
  the name 'WhatIf' was defined multiple times". It is now
  `[CmdletBinding()]`; the script's own `-WhatIf` (list the clients and
  exit) is unchanged, and the unused `-Confirm` goes with it. Found in #107.
  `TP.Security.Tests.ps1` now fails on any script or function that declares
  `WhatIf`/`Confirm` beside `SupportsShouldProcess`, and reads the batch
  runner's parameter metadata.

- **Defects found by the first live baseline validation (contoso, 2026-09-29),
  fixed without touching a single verdict.** DNS collection ran only inside
  the Exchange branch of the entry point, so an Exchange connection failure
  also removed the three DNS Minimum controls; the DNS collector already
  falls back to Graph verifiedDomains, and the step now runs whenever Graph
  or Exchange connected. "Was not read" is now a collection gap in the scope
  classifier: SPO-1.2's "the default link type was not read" was filed as
  not applicable to this tenant, which changes the denominator's meaning,
  and the baseline inherited it. INT-2.2 no longer depends on INT-2.1 (ASR
  is enforced by Defender Antivirus beside a third-party EDR; the edge read
  as misleading on a Cortex tenant). Every NotVerified baseline row now
  carries a cause (collector unavailable and which, skipped by operator,
  quick scan, manual control, manual verification, evidence not read, stale
  evidence, evaluator error, no result) and the summary, both reports and
  the validation tool print the split, so "27 not verified" reads as an
  engineering list. Connection failures record their first stack frames in
  the Exceptions array. Partial stays Failed in the baseline by decision.

- **Exchange and Purview never connected because Teams connected first.**
  Root cause of the "Exchange/Purview connection" validation defect, found
  on the first run from the MSI PowerShell build with ExchangeOnlineManagement
  3.10.1. Both modules load `Microsoft.Identity.Client` and its Broker into
  the default load context, and the runtime keeps one copy per name: a
  later load binds to the loaded copy when it is the same or newer and
  fails with 0x80131040 ("The located assembly's manifest definition does
  not match the assembly reference") when it is older. MicrosoftTeams 8.0.0
  carries MSAL 4.82.0 and ExchangeOnlineManagement 3.10.1 carries 4.83.1,
  so with Teams first both `Connect-ExchangeOnline` and
  `Connect-IPPSSession` failed before any prompt, every run.
  `Connect-TPServices` now connects Graph, Exchange, Purview, then Teams,
  and proves the Teams session with `Get-CsTenant` before reporting it
  connected (a Connect that returns cleanly can still leave every cmdlet
  failing with "You must call the Connect-MicrosoftTeams cmdlet").
  `TP.WorkloadSkip.Tests.ps1` pins the order.

- **Per-client collector flags.** A `Collectors` block on a `clients.json`
  record declares opt-in collectors for that client, keyed by the
  optional-collector catalog id (`SharePointShell` today; the schema allows
  exactly the catalog ids). `Get-TPClientCollectorFlags` reads it; the
  entry point turns the collector on by `-TenantDomain`, the batch runner
  passes the switch explicitly, and the standalone plan reads it. A flag is
  an operator expectation, never truth: it changes what the plan expects
  and what the run attempts, and if the collector still fails the run
  reports the failure and the plan comparison names the row. An unknown
  key is warned about and ignored.

- **Exception cmdlets: the right thing easier than hand-editing PSD1.**
  `New-`, `Get-`, `Set-` and `Remove-TPBaselineException`
  (`Lib/Set-TPBaselineException.ps1`) manage
  `Config/baseline-exceptions/<tenant>.psd1` for one client. New refuses a
  control that is not in the baseline (an assessment-only control needs no
  exception), a review date that is not in the future, an expiry before the
  review, and a second active exception for the same control; Set changes
  only the fields given and re-validates the whole entry, re-dating the
  approval when the approver changes; Remove drops every entry for the
  control and keeps the file. Every save is atomic and verified: the
  document is written beside the target, re-read with
  `Import-PowerShellDataFile`, checked for the expected entry count, and
  only then moved into place, so a failed save cannot corrupt the file.
  An existing entry that is not in force is preserved as written and
  reported, never silently approved or repaired. All three writers support
  `-WhatIf` and `-Confirm` and return what changed (before/after counts or
  entries, the fields changed). An exception changes the baseline
  disposition only, never the observed state, and never `BaselineVersion`.

- **Evidence coverage and effectiveness coverage, apart from each other
  and from the score.** `Get-TPBaselineCoverage` derives both from the
  reason contract. Evidence coverage: of the applicable required controls
  (NotApplicable outside the denominator), how many have usable evidence —
  Satisfied, ControlFailed and ThirdPartyHandled (attested, not verified);
  every code that means the evidence was not obtained is a gap, listed by
  code; LicenseBlocked is in the denominator and shown separately, because
  knowing why a control cannot be verified is not evidence the requirement
  is met. Effectiveness coverage: of the required controls, how many have
  an Effective or Ineffective reading; Unknown stays unknown however
  perfect the configuration evidence is. Written to the results JSON as
  `BaselineCompliance.EvidenceCoverage` and
  `BaselineCompliance.EffectivenessCoverage`, printed on the console after
  the baseline line, and rendered in both reports, each stating that it is
  not the baseline score. Tests pin the arithmetic (Known + Unknown +
  LicenseBlocked = Applicable) and both acceptance rules: a tenant failing
  every control has 100% evidence coverage and 0 satisfied, and perfect
  configuration evidence yields 0% effectiveness coverage while nothing
  reads effectiveness.

- **One explanation contract for every baseline row: `ReasonCode` +
  `Reason`.** `Lib/Get-TPBaselineReason.ps1` holds an ordered catalog of
  stable codes (`ManualVerificationRequired`, `SkippedByOperator`,
  `ThirdPartyHandled`, `OptionalCollectorRequired`, `LicenseBlocked`,
  `LicensingUnknown`, `CollectorUnavailable`, `EvidenceStale`,
  `EvidenceNotRead`, `EvaluationError`, `ControlFailed`, `Satisfied`,
  `NotApplicable`, `Automatic`) and one resolver,
  `Resolve-TPBaselineReason`, that the compliance view calls once per row
  after the state is settled. The precedence is deterministic: a skipped
  collector never reads as license-blocked and a third-party declaration
  never reads as manual. The plan rows, the plan-versus-run comparison, the
  regression rows (`CurrentReasonCode`), the results JSON (with the catalog
  as `BaselineCompliance.ReasonCodes` and a `ByReasonCode` summary) and both
  reports carry the same pair, so a downstream consumer keys on the code
  and never parses prose. The long prose a row was derived from is kept as
  `Detail`. `TP.BaselineReason.Tests.ps1` pins the catalog order, the
  precedence cases, the plan and comparison codes, and both renderers.

- **Baseline plan: what a run is expected to verify, before it runs
  (`Get-TPBaselinePlan`).** The front door for running the v1.0 standard
  against another client without rethinking it each time. For the target
  tier it says how many controls are required, which connections the run
  needs, and how each required control is expected to resolve: automatic,
  manual, third-party handled (attested, not verified), optional collector
  required (the SharePoint shell, from `Config/optional-collectors.json`),
  skipped by operator, license blocked (only when a license profile shows
  it), or licensing unknown until connection — never guessed. The
  standalone `Get-TPBaselinePlan.ps1` connects to nothing and can take
  licensing from a prior results JSON; `Invoke-TPAssessment.ps1` prints
  the plan before connecting, writes `BaselinePlan` to the results JSON,
  and after the run writes `BaselinePlanComparison` (which NotVerified rows
  were expected, which were not, with their cause) and renders it in the
  baseline section. `BaselineVersion` stays 1.0; no tier, control or
  standard changes. `TP.BaselinePlan.Tests.ps1` pins the buckets, the
  licensing honesty, the catalog against the evaluators, and the no-network
  contract.

- **NRG Security Baseline v1.0 locked.** Live validation on one tenant is
  complete (five runs, 2026-09-29): zero baseline-layer bug candidates, every
  not-verified row carrying its cause, and every genuine failure unchanged.
  SPO-3.3 (OneDrive version history) moves from Standard to Assessment-only
  for v1.0 because its read needs the SharePoint Management Shell
  (`-IncludeSharePointShell`), which is not part of the normal Standard
  run; its governance metadata is kept in the editorial document as the
  promotion candidate for when shell collection is standard. Standard now
  requires 50 controls (31 Minimum including the manual VM-VERIFY-01, 19
  Standard). EXO-7.2 and VM-VERIFY-01 are unchanged.

- **EXO-2.6 scored a failed section as a clean list (second live run,
  Exchange half).** `Get-Mailbox` omitted `LicenseReconciliationNeeded` on
  the live tenant, the shared-mailbox sign-in loop threw under StrictMode,
  `SectionStatus.SharedMailboxes` read `Failed`, and the evaluator reported
  "28 shared mailbox(es) found — none have direct sign-in enabled" because
  it consulted the section status only when the mailbox list was empty. The
  collector reads both license fields through `Get-TPObjectField`, and
  EXO-2.6 and EXO-6.2 now report not assessed whenever the section did not
  complete, whatever the list holds. `TP.ExchangeTruth.Tests.ps1` replays
  the live shape. The validation tool notes every Satisfied row whose
  collector reported a failed section, for the operator to confirm the
  evaluator does not read it.

- **The Exchange module floor follows the PowerShell version.** The first
  live run of v4.14.3 found ExchangeOnlineManagement 3.9.2 installed beside
  PowerShell 7.6.6: the installer accepted it because it checked only the
  3.7.2 minimum, and `Connect-ExchangeOnline` then failed inside the module
  ("You cannot call a method on a null-valued expression"). Microsoft's
  support table pairs 3.10.0+ with 7.6 and 3.5.0–3.9.2 with 7.4/7.5.
  `Get-TPExoModuleFloor` now returns the range for the running PowerShell,
  and the installer, the entry point's preflight and `Get-TPModuleHealth`
  read it; a version above the ceiling is warned about at preflight. The
  Microsoft Store (MSIX) build of PowerShell is recognized by its
  `WindowsApps` home and the MSI build recommended, because the Exchange
  module failed to import from it on the same machine. The installer's
  `$psVer:` parse error is fixed and every script is now parse-tested.

- **NRG Security Baseline v1.0 — candidate controls for editorial review**
  (`docs/TP-SECURITY-BASELINE-CANDIDATES.md`). The assessment measures
  posture against 204 controls; the baseline will say which of them NRG
  requires of every managed client. This document is the editorial pass,
  not configuration: every control with its severity, license requirement,
  automation level, a proposed tier (Minimum / Standard / Hardened /
  Assessment-only), the reason, why NRG owns it, and operational notes.
  30 Minimum + 19 Standard + 18 Hardened nominated; 137 stay
  assessment-only evidence. Tiers are layered (a Standard client satisfies
  Minimum + Standard). Applicability is per client (licensing, third-party
  EDR, a per-client exceptions file), never per control, and the future
  compliance view keeps observed state, license constraint and exception
  disposition separate. `Config/tp-baseline.json` and
  `Get-TPBaselineCompliance` follow once v1.0 is locked. Second editorial
  pass adds seven governance fields per tiered control: owner, evidence
  source (derived from the collector), expected state, SLA class (a label;
  the day counts live elsewhere), dependencies, an effectiveness check
  tagged collected or not collected, and an evidence-freshness class. The
  document keeps control requirement, observed evidence and effectiveness
  evidence as three separate concepts, states the stateless results
  contract, and ends with a mechanically generated contradictions section
  (manual-only Minimum controls, inverted dependencies, and the 61 of 67
  effectiveness checks that need telemetry the tool does not collect).
- **NRG Security Baseline v1.0 is implemented as a desired-state layer**
  (`Config/tp-baseline.json`, `Lib/Get-TPBaseline.ps1`, `-BaselineTier`).
  A view over the findings: no new finding, no changed finding, no moved
  framework score. Per required control the results JSON carries
  ObservedState, Constraint, Disposition, EffectivenessState, dependency
  state, evidence timestamp and freshness; a missing finding, a collector
  that did not succeed, a skipped workload, a manual control or stale
  evidence all resolve NotVerified, never Satisfied. Approved exceptions
  live per client in `Config/baseline-exceptions/<tenant-domain>.psd1`
  (review date required; expired ones are reported, not honored) and change
  only the disposition. Effectiveness is Unknown wherever the assessment
  does not read the evidence (61 of 67 controls today) and is read from
  ingested endpoint results otherwise. `BaselineRegressions` compares with
  `-BaselineResults` only under the same baseline version and tier. The
  HTML and Markdown reports gain an NRG Security Baseline section with
  configuration compliance and effectiveness visibility as separate
  blocks. `TP.Baseline.Tests.ps1` pins every invariant and the
  document-to-config tier agreement.
- **Device build standard v1.1: patch policy, delivery and effectiveness
  are three requirements.** DB-4.2 is now the patch policy (within a
  defined remediation window); DB-4.7 requires patch deployment to be
  monitored and failures investigated; DB-4.8 requires remediation to be
  verified against the current vulnerability state (Defender Vulnerability
  Management), the standard's VM-VERIFY-01. The patching tool is evidence
  of deployment, Defender is evidence of remediation, and they are not the
  same thing. DB-4.8 ships with no `VerifiedBy` on purpose: the requirement
  exists before the automation, and a Defender Vulnerability Management
  collector can make it machine-verifiable later without changing it.
  29 requirements, 25 mandatory. `RA-5 Vulnerability Monitoring and
  Scanning` added to the 800-53 catalog for the citation.

## v4.14.3 (2026-09-26)

v5.0 backlog sweep: the collector-fields section (places where a collector
recorded something Graph never said), the known issues it found, the owner's
AAD-1.4 / 1.5 scoring decision, and a short mechanical sweep.

- **Every consented app was reported by its object ID.** The name lookup built
  its URL as `"…/servicePrincipals/$cid?`$select=…"`, and PowerShell allows
  `?` in a variable name, so it read the unset variable `$cid?` (StrictMode
  throws), the per-app `catch` fell back to the ID, and no app was ever named.
  It also looked up only the first 30. The URL now uses `${cid}` and every
  app is looked up. `TP.ExternalShapes.Tests.ps1` fails on any variable name
  containing `?` in a module file.
- **AAD-1.4 and AAD-1.5 credited any risk level.** A Conditional Access risk
  policy applies only to the levels it selects, and both controls accepted
  any, so a low-only policy scored Satisfied. Owner's rule: sign-in risk is
  Satisfied when the enabled policies together cover High and Medium
  (Microsoft's template), Partial with one of the two, a Gap with neither;
  user risk is Satisfied only with High ("require password change for
  high-risk users").
- **SharePoint shell settings.** `Get-SPOTenant` was read by dot-access, so a
  module version without a newer property (`EnableAutoExpirationVersionTrim`)
  threw and lost every shell setting, and a present-but-empty value defaulted
  to `$false` / `0`, which SPO-1.4, 2.2, 2.6, 2.7, 3.2, 3.3 and 3.4 scored.
  Each property is now read separately and stored as not read when absent;
  those controls report the missing property as not assessed. SPO-3.3 still
  passes a limit of 100 or more versions when trimming was not read.
- **The OAuth consent grant list** logged its page cap and still reported the
  truncated list as collected; it now reads through `Get-TPGraphAllPages`.
- **Purview is assessed by default.** It was skipped unless `-IncludePurview`
  was given, because ExchangeOnlineManagement 3.4.0 (October 2023) crashed in
  the WAM broker, and the batch runner never passed the switch, so every
  batch run silently skipped all 18 Purview controls. Microsoft's module has
  had a supported `-DisableWAM` switch since 3.7.2, which the Exchange and
  Security & Compliance sign-ins now pass when the installed module has it
  (the sign-in is not weaker: MSAL uses the system browser with the same MFA
  and Conditional Access). The module floor is 3.7.2 with no pin, and
  `Install-TPPrerequisites.ps1` caps the version by the PowerShell in use
  (3.5–3.9.x need 7.4, 3.10+ needs 7.6) instead of downgrading to 3.2.0.
  `-IncludePurview` still parses and does nothing; `-SkipPurview` opts out.
- **A skipped workload reads "not assessed".** `Register-TPCoverage` rejected
  the `Skipped` status the scope classifier looked for, and the entry point
  never recorded a `-Skip` flag, so the controls of a workload the operator
  skipped on purpose were reported as "could not be assessed — data did not
  collect ... re-run once the cause is resolved". Each `-Skip*` flag is now
  recorded, and those controls land in a new "Not assessed — workload skipped
  by the operator" group in the HTML report and the Markdown summary.
- **README.** 27 of `Invoke-TPAssessment.ps1`'s 45 parameters
  (`-IncludePurview`, `-IncludeSharePointShell`, the `-Skip*` switches,
  `-JsonOnly`, app-only sign-in, …) appeared nowhere in it; it now has a
  parameter table that `TP.DocAccuracy.Tests.ps1` keeps equal to the real
  parameter list. README and CLAUDE.md gave the output location as a
  per-timestamp or per-tenant folder; files are written flat to `.\output\`
  as `<tenant>-<yyyyMMdd-HHmmss>-…`.

- **Directory-setting booleans read "False" as on.** Graph returns Password
  Rule Settings values as strings, and `[bool]"False"` is `$true` in
  PowerShell, so `EnableBannedPasswordCheck` and
  `EnableBannedPasswordCheckOnPremises` were written to the results JSON as on
  for a tenant that had turned them off. They are now read as True or False,
  and anything else as not read. No scored control reads either field; AAD-7.1
  scores the lockout threshold only.
- **Paged collections were read from their first page only.** Conditional
  Access policies, the beta token-protection read, named locations
  (`$top=100`, while a tenant may hold 195), risky service principals and
  attack simulations were each one request that ignored `@odata.nextLink`, so
  anything past the first page was dropped and the rest reported as the whole
  list. A trusted named location on page two made AAD-2.2 report none marked
  as trusted, and a simulation history longer than one page could count no
  launched campaign (DEF-4.6). New `Get-TPGraphAllPages`
  (`Lib/Invoke-TPGraphRequest.ps1`) follows `@odata.nextLink` and throws,
  leaving the section unread, when a response carries no `value` collection
  or the page cap is reached, instead of returning a partial list.
- **AAD-13.1 claimed a peer group it did not use.** Below the all-tenants
  average, the finding said Microsoft "rates this tenant behind comparable
  organizations". That average covers every Microsoft 365 tenant, so the
  finding now names only the benchmark it compared against. A score with no
  maximum was graded "0 / 0 (0%) — Critical"; it is now not assessed.
- **AAD-7.1's not-collected message** said the read "requires beta endpoint
  access"; the collector has read `/v1.0/groupSettings` since v4.6.4.

Tests: `TP.GraphRequest.Tests.ps1` pins the paging helper (every page,
headers on every page, empty is empty, a malformed or capped read throws);
`TP.IdentityTruth.Tests.ps1` drives the real CA and password-rule collectors
with a two-page named-location response and True, False and unreadable
setting values; `TP.SecureScore.Tests.ps1` pins the benchmark wording and
the missing maximum; `TP.SharePointSettings.Tests.ps1` drives the real
SharePoint collector with an older `Get-SPOTenant` shape and each shell
control with one property missing; `TP.IdentityTruth.Tests.ps1` also pins the
risk levels and the named consented apps. Each new bug test fails on the code
before this change.

Swept and clean: no TODO/FIXME or known-issue marker describes a live
problem, and no expandable string reads `"$obj.Member"` (which prints the
object's type name) or `"$name:"` (a scope prefix).

## v4.14.2 (2026-09-25)

**Conditional Access: every policy's real state, and Microsoft's own
recommended baseline.** Owner's ask: "does the report say what CA policies
are enabled in audit mode and maybe provide CA that should be in place for
future. I know you can add so many policies i could add one just for an app
we use or linkedin for example." The HTML report and Markdown summary now
carry a Conditional Access section:

- **Every policy, with its true state** — On, Report-only (audit), Off, or
  an unrecognized state (never read as Off), each with a plain-English
  description of who it targets, what it targets, and what it requires.
- **A recommended baseline** compared against 11 of Microsoft's own
  documented Conditional Access policy templates (block legacy
  authentication, MFA for all users, MFA for admins, phishing-resistant MFA
  for admins, MFA for Azure management, block device code flow, risk-based
  sign-in and user policies, device compliance, the compliant-or-MFA
  alternative, no persistent browser session), each cited to its Microsoft
  Learn page. Every row is Enforced, Partly in place, Covered by Security
  Defaults, Needs a license, Not read, or Not in place — never a guess from
  unread data.
- **A policy scoped to specific apps, groups or users — the owner's own
  LinkedIn example — is listed as custom and never judged** against a
  template it was never meant to satisfy. Matching is conservative: a
  template is only Enforced from a policy that is genuinely On, targets all
  users (or, for the two admin templates, every role this tenant's own role
  catalog marks privileged), and targets all resources with no exclusion; a
  narrower, report-only, or weaker policy shows as Partly in place, never
  Enforced.
- New `Lib/Get-TPConditionalAccessView.ps1` (`Config/conditional-access-baseline.json`
  holds the template catalog). A view, like `Get-TPAssessmentScope`: it
  emits no findings and moves no score.
- Two bugs caught while building this, both regression-tested: a policy
  scoped to one app matched the "require MFA for admins" template, because
  that template's eligibility check never looked at which resources the
  policy targeted; and every baseline row read "needs a license" even when
  a policy was actively enforcing it, because the license check ran before
  the match check and treated "licensing was not read" as a confirmed
  absence. A device-code or legacy-authentication policy that only requires
  MFA (rather than blocking) is never credited as partial protection —
  Microsoft documents that MFA does not stop either attack.
- Review fixes: a policy on all resources that excludes the Azure
  management resource is not credited for the Azure-management template; a
  user-risk policy without the High level (Microsoft's template is "high-risk
  users") and a sign-in risk policy with neither High nor Medium (the
  template selects both) are not credited, and one with only one of the two
  is partly in place; the persistent-browser template needs All users to be
  in force; and a license profile object with no SKU data
  (`HasLicenseData = $false`) is unread licensing, never "needs a license".

## v4.14.1 (2026-09-25)

Fixes from the first live run of v4.14.0. Every item below produced a wrong
verdict, a verdict with no reason, or a console line that said nothing.

- **Six Purview sections never ran, silently.** Audit retention policies,
  label policies, auto-labeling, retention labels, communication compliance
  and information barriers (PVW-1.2, 1.4, 2.2, 2.3, 2.6, 4.2, 4.3, 4.4) read
  "not collected" with nothing in Exceptions. The module did not return
  `IsEopSession`, so the Purview session was taken for Exchange Online and
  its commands skipped. The session is now recognized by name
  (`ExchangeOnlineProtection_N`) and endpoint too, and a command that cannot
  be resolved marks its section Failed and logs why.
- **EXO-3.1 could never be assessed.** Its collector existed but the entry
  point never ran it. It runs now, and a test fails if any control depends on
  data no collector the entry point runs produces.
- **PIM role policies were cut to 50.** `$top=50` returned 50 of the tenant's
  role policies and no next page, so the Global Administrator policy was
  missing (AAD-3.5 not assessed) and AAD-3.3/3.4/3.6 judged 4 privileged
  roles. `$top` is gone and any policy the list misses is read by ID. GA
  activation without approval is now a Gap, not Partial.
- **AAD-13.1 compared against a "5% average".** Microsoft's peer average is
  on a 0-100 scale and was divided by the tenant's maximum points, so any
  tenant above 5% passed. It is read as a percentage.
- **INT-3.1 passed on the Windows Mobile block** Intune ships in every tenant.
  That block no longer counts as a restriction.
- **INT-2.4 / INT-4.4 read the enrolled devices.** With no Macs or phones
  enrolled they say so and are not applicable (INT-4.4 had scored a Gap from
  a default Android policy); a Mac or phone enrolled with no policy is a Gap.
- **MTA-STS (DNS-1.4).** A published `_mta-sts` record whose `mta-sts.`
  host does not exist (authoritative no A/AAAA) is a Gap: senders cannot
  fetch the policy. A failed lookup stays not assessed.
- **Exchange test-mode connectors** are now collected
  (`-IncludeTestModeConnectors`) and reviewed under EXO-8.1, which also
  removes the Exchange warning from the console.
- **Wording that was not true:** EXO-2.3/2.4 said POP3/IMAP use basic auth
  and bypass MFA (Exchange Online retired that in October 2022); EXO-9.2
  called deleted mail unrecoverable on mailboxes that are under a hold;
  PPL-3.3 passed with "no user can invoke Copilot" when nobody is licensed
  (now not applicable; Copilot Chat needs no license); AAD-1.4/1.5/10.1 ended
  "Otherwise this is expected".
- **AAD-12.1 and AAD-1.2 count the same people.** The Entra Connect sync
  account is excluded from both, and each says so.
- **No verdict without a reason.** Seven controls printed a bare Satisfied;
  a finding with no Detail now carries its observed value.
- **Console.** Collectors print one aligned line each, grouped by workload,
  with status, time and what was found, and a summary line; the
  restricted-character warning at module load is gone (14 Email-IR function
  names had a second hyphen and were renamed, e.g.
  `Test-TPEmailControlAuthMethods`); the Graph WAM notice is one line; the
  missing-permission line printed `System.Object[]` and now names the
  permissions and the controls they block; report files are listed by name
  under the output folder; the footer counts controls and says when there are
  more findings than controls. The NIST matrix HTML is now listed and
  access-restricted like every other output.
- **Security Defaults is read by every Conditional Access control.** While
  Security Defaults is on, Microsoft lets Conditional Access policies be
  created but not turned on, so the CA list is empty or holds policies that
  cannot take effect. Every CA control read that as an unprotected tenant, and
  the break-glass check reported "no emergency access path". Now:
  - AAD-1.1 (legacy authentication) and AAD-11.1 (device code flow) are
    Satisfied through Security Defaults, which blocks both. Their definitions
    now say Security Defaults meets them.
  - AAD-1.3 is Partial: the 16 administrator roles Security Defaults names do
    MFA at every sign-in, but Security Defaults does not require a
    phishing-resistant method.
  - AAD-1.2 is Partial, never Satisfied (v4.14.0 passed it whatever the
    registration): only the 16 named administrator roles do MFA at every
    sign-in, and other users are prompted when Microsoft decides it is
    necessary, so crediting MFA on every access to a non-privileged account
    (NIST IA-2(2), SCuBA MS.AAD.3.2v1, PCI 8.4) would claim more than
    Security Defaults enforces. Its definition now says Security Defaults
    meets it only in part. Security Defaults needs no license, so a
    registration shortfall (fixed by registering users) is exempt from
    license gating and scored as Partial; with every user registered, what
    remains needs Conditional Access (Entra ID P1), so on a tenant without P1
    that finding is not scored, like any unlicensed control. License gating,
    the scope section, the roadmap, the improvement plan, the playbook, the
    remediation script, the compliance matrix and the HTML report all pass
    the finding to `Test-TPLicenseRequirementMet -Finding`.
  - AAD-1.2 needs the MFA registration report, which Microsoft documents as
    requiring Microsoft Entra ID P1 or P2, so on a Security Defaults tenant
    without either it is not assessed (it used to pass without reading
    registration). The finding says so, and says re-running will not help
    when Graph refused the report for that reason.
  - AAD-1.4, 1.5, 2.1, 2.3, 10.1, 10.4, 11.4, 11.5, 11.7, 11.8, 11.9 and
    INT-1.2 stay Gaps. Each now says Security Defaults is on, that no CA
    policy can be enforced while it is, and how to move to Conditional Access
    without a gap in protection. A report-only policy no longer earns half
    credit or the advice "switch the policy to On". The risk findings
    (AAD-1.4, 1.5, 10.1) say no Conditional Access risk policy can be in
    force and that the legacy Identity Protection risk policies are not read.
  - AAD-2.2 with no named locations is still a Gap; named locations that
    exist no longer pass, because nothing can use them (not applicable).
  - AAD-7.2 no longer reports a false missing-CA-exclusion Gap. It is a Gap
    when the role data proves Microsoft's recommendation unmet (no, or only
    one, permanent Global Administrator assignment on an account not marked
    as synchronized from on-premises), and requires manual verification only
    with two or more such accounts. AAD-3.2 no longer credits CA exclusions
    while Security Defaults is on. Where the tool cannot tell, both say it
    requires manual verification and reach the manual-review questionnaire;
    AAD-7.2's definition (the question asked) says what to confirm while
    Security Defaults is on.
  - SPO-1.5 no longer passes for an unmanaged-device restriction beside
    Security Defaults: Microsoft documents that the restriction relies on
    Conditional Access policies, and none can be on. Its license requirement
    is now Microsoft Entra ID P1 (Microsoft: those settings require Entra ID
    P1 or P2), so on a tenant without P1 it is not scored. This also applies
    with Security Defaults off: `AllowFullAccess` on a Business Standard
    tenant was a scored Gap and is now not scored (upgrade opportunity).
  - The HTML report (Priority Actions and each finding's "How to fix it") and
    the remediation playbook show a Security Defaults finding's own
    remediation (turn Security Defaults off and the replacement Conditional
    Access policies on in one change; for AAD-1.2, a registration campaign)
    instead of the control's generic text (for SPO-1.5, the `Set-SPOTenant`
    change a tenant set to `AllowLimitedAccess` has already made). The
    remediation script prints that order of operations first.
  - The Assessment Scope section no longer names a failed Conditional Access
    read as the reason a Security Defaults finding went unassessed, and its
    manual-review line says those controls have no automated test *or* an
    automated check that could not reach a verdict.

  A Security Defaults state that was not read is never read as disabled.
  Where the Conditional Access read shows no policy On (the only case in
  which Security Defaults can be enabled), AAD-1.1, 1.2, 1.3 and 11.1 are not
  assessed and are filed as a collection gap; with a policy On, the
  Conditional Access verdict stands. A response without a boolean
  `isEnabled` is recorded as not read. The Conditional Access console line
  says "Security Defaults on".

## v4.14.0 (2026-09-24)

Closes the remaining known issues that could make a report look worse, or
different, than the tenant actually is.

- **GDAP batch mode (#79).** The batch runner passes each client's
  `-TenantDomain` and `-KeepSession` to the assessment, so tenant pinning,
  the Purview `-DelegatedOrganization` and the shared Graph session all apply
  in batch mode. Per-client Graph switches request the full scope list, and
  Teams is disconnected between clients.
- **Third-party EDR (Cortex XDR).** `-ThirdPartyEDR` or `ThirdPartyEDR` in
  clients.json reports the Microsoft Defender endpoint checks (INT-1.5,
  INT-2.1, INT-2.2, DEV-2.x) as covered by that product (declared, not
  verified) and leaves them out of the score instead of scoring them as gaps.
  A Defender check that passed keeps its verdict. Works on `-FromResults`.
- **Consent.** AAD-8.2, AAD-11.3 and DEF-4.6 now name the Graph permission
  the tenant has not consented to. New `Grant-TPGraphConsent.ps1` does the
  one-time consent (sign-in only). App-only onboarding requests all three.
- **Power Platform actually collects.** The admin module is Windows
  PowerShell 5.1 only and the old fallback called a cmdlet that does not
  exist, so PPL-* never collected. The collector now signs in to the Power
  Platform admin API in-process (one extra browser sign-in, same flow as
  Graph, no child process) and reads it over REST, pinned to the Graph
  tenant, with per-section status. PPL-2.2 and PPL-2.3 no longer score
  Partial from a setting that was never read.
- **Conditional Access tiers** (AAD-10.4, 11.4, 11.7, 11.8, 11.9): None ->
  Gap, Audit mode -> Partial, Enabled -> Satisfied.
- **Not configured is a Gap; unlicensed is not scored.** Controls that
  scored Partial (half credit) when nothing was configured now score Gap
  when the tenant holds the license, and are moved out of the score as an
  upgrade opportunity when it does not (Set-TPLicenseGating). The license
  profile no longer reads Microsoft 365 Business Standard
  (O365_BUSINESS_PREMIUM) as Business Premium, and E3 tenants now satisfy
  "Business Premium or E3+".
- **False verdicts found by an evaluator-vs-collector audit:** AAD-1.2 read
  security defaults from a key nothing writes and printed "disabled"
  unread, and missed MFA required through authentication strengths;
  PVW-4.3 said "labels defined but none published" from a list never
  collected; DEF-4.5 / PVW-2.5 missed workloads because 'A, B' was split on
  the comma without trimming; INT-2.1 passed on an unverified branding
  declaration. Six Purview controls that could never produce a verdict now
  collect their data; PVW-2.4 / PVW-3.2 say plainly they need manual review.
- **`-RegisterApp` moved out of the read-only module** to `Onboard/`; the
  switch works as before. A test fails if any module-loaded file calls a
  Graph write cmdlet.
- **Defender judges the policies actually in force.** Exchange Online
  applies a custom policy whose rule is enabled, else an enabled preset,
  else the default / Built-in protection policy. The tool read the default
  policy only (or "any" policy): the Built-in protection Safe Links policy
  (click-through allowed, internal senders off, URL rewrite off) was called
  hardened; a custom policy turned off but applied by an enabled rule was
  ignored; and a preset covering everyone left the default's weaker values
  reported as the tenant's. Verdicts now cover every policy that can apply
  (Partial when some recipients are protected and some are not, naming
  which), and the default drops out only when an enabled rule provably
  covers every accepted domain. DEF-2.1 needs an enabled preset RULE (a
  custom policy named "Standard users" passed); DEF-2.2 reads
  SpamZapEnabled / PhishZapEnabled (the deprecated ZapEnabled was absent
  and failed the anti-spam section); DEF-2.4 no longer claims users cannot
  release quarantined phishing (Microsoft's default lets them); DEF-4.6
  does not count a scheduled simulation; DEF-4.7 no longer errors; a Safe
  Links / Safe Attachments read that failed is "not collected", not an
  Error scored as a failure, and not "not licensed" when licensing was not
  read.
- **Purview, Power Platform, Copilot.** PPL-1.1 ("Tenant Isolation
  Enabled") scored the number of environments and passed tenants with
  isolation off. PVW-2.1 read the admin audit log (always on in Exchange
  Online) instead of the Unified Audit Log. PVW-3.4 counted DLP policies
  instead of rules using sensitive information types. PVW-1.4 counted
  defined labels instead of published ones. PPL-3.1/3.2/3.5 no longer
  score gaps from Purview sections that did not run; simulation-only
  auto-labeling is not enforcement; the Copilot DLP location (Workload
  "Applications") is recognized; "AI" no longer matches "Email" in policy
  names; Copilot licensing is detected by service plan (the "M365_Copilot"
  SKU was missed) with every page of users read and guests excluded.
  PPL-3.4 is manual review — publishing channels are not readable, and an
  app's publisher domain is not one. PVW-2.2 says when policies exist but
  are off; PVW-4.2 with no one-year policy is a Gap.
- **Exchange controls read the setting they name.** EXO-3.5 and EXO-4.2
  read the mailbox-audit switch; they now read Unified Audit Log ingestion
  and `AdminAuditLogEnabled` (`Get-AdminAuditLogConfig`, pinned to the
  Exchange Online session). EXO-4.1 no longer scores `AuditLogAgeLimit`,
  which Microsoft says no longer governs retention (180 days by default,
  one year for E5); it flags a custom audit retention policy that shortens
  Exchange records instead. EXO-6.3 / EXO-7.3 flagged `AuditEnabled =
  False`, which Exchange ignores while organization auditing is on; they now
  read audit bypass associations, the setting that actually silences a
  user. EXO-4.3 reads `EnableATPForSPOTeamsODB` rather than "a Safe
  Attachments mail policy is on". EXO-3.2 accepts the default "User
  restricted from sending email" alert policy. EXO-5.3 never collected the
  allowed-sender lists, so it passed every tenant. EXO-1.3, 1.5, 1.7, 5.2
  and 5.3 judge the policies in force; 'Automatic' forwarding is not
  counted as blocked, and a remote-domain block alone is part-way because
  it does not stop admin-set mailbox forwarding. EXO-5.2 does not count
  users listed with action NoAction. EXO-1.4 treats a custom domain with no
  DKIM configuration as unsigned and reads the documented key-size fields.
  EXO-1.2 no longer reports SMTP AUTH enabled when `Get-TransportConfig` was
  not read. EXO-6.4 / EXO-7.4 do not claim an org-level disable that is not
  there, and report the full override count rather than the capped list.
  EXO-9.1 counted the MRM "Default MRM Policy" (on every mailbox, holds
  nothing) as a hold; it now reads organization-wide retention policies and
  per-mailbox exclusions. EXO-8.1 recognizes `smtp:*;1` as unscoped;
  EXO-8.2 does not give half credit for a recipient it could not resolve and
  no longer crashes on a single-domain tenant; DEF-5.1 reads spoofed-sender
  and IP allow entries and no longer crashes when it finds a never-expiring
  allow. EXO-1.5 and EXO-4.3 now carry their Defender for Office 365 Plan 1
  license requirement.
- **Teams controls score the setting they name.** TMS-1.4 scored the lobby
  and TMS-1.6 the screen-control setting; TMS-1.4 now reads
  `AllowExternalParticipantGiveRequestControl`, TMS-1.6 reads Teams guest
  access plus who may invite guests, and TMS-1.5 (a duplicate of TMS-2.3)
  reads whether retention covers the OneDrive / SharePoint locations holding
  recordings. TMS-3.2 passed lobby settings that admit guests, invitees or
  every federated organization. TMS-1.3 honors the org-wide
  `DisableAnonymousJoin` and the lobby. TMS-2.6, 3.1 and 3.3 read fields the
  collector never wrote (3.3 read a property that does not exist; the
  setting is `MeetingChatEnabledType`) and could never reach a verdict.
  TMS-2.7 called an allowlist Partial while TMS-1.1 / 4.3 called it
  Satisfied; all three now agree, with blocklist mode Partial. TMS-2.3 and
  SPO-2.5 include Egnyte. TMS-4.4 reads the events policy (town halls and
  webinars, both public by default) — Microsoft retired live events on June
  30, 2026. TMS-2.1 is reported retired (Skype consumer interop ended May 5,
  2025), TMS-2.5 as platform-enforced (external participants cannot record),
  TMS-2.2 as manual review. TMS-3.4 no longer reports "no DLP policies" when
  the DLP list was not read. The collector records per-section status and no
  longer defaults an unreturned federation setting to "disabled"; TMS-3.1
  carries its Teams Premium license requirement.
- **Intune controls count what enforces something.** Policies must be
  assigned (an unassigned draft passed INT-1.1, 2.1–2.5 and 4.1). Endpoint
  security templates are bucketed by template, not family: Credential Guard
  passed as LAPS and a USB-block Device Control policy as ASR rules. INT-1.2
  ("non-compliant devices blocked via CA") passed on any configuration
  profile, a Wi-Fi profile included; it now reads Conditional Access for a
  compliant-device requirement. INT-1.4 counted app CONFIGURATION policies
  as app protection. INT-3.1 and INT-4.2 passed on the enrollment
  configurations every tenant has by default; they now read what the
  restrictions block and the Windows Hello state. INT-4.3 reported overall
  compliance as "OS-version compliant" with no minimum OS rule anywhere.
  INT-3.3 counted the default PIN-retry and offline-wipe limits as
  conditional launch; it now needs a minimum OS version. INT-1.3 accepts
  "Require encryption of data storage"; INT-2.4 no longer accepts System
  Integrity Protection as FileVault; INT-4.4 reads iOS `passcodeRequired`.
  INT-1.5 no longer scores Partial from enrollment configurations. The
  collectors read every Graph field through the field helper — a missing
  `description` failed the whole compliance-policy section.
- **Not configured is never half credit (sweep).** AAD-4.3 (guest role at
  Microsoft's default) and AAD-11.5 (CAE strict mode off, the default) scored
  Partial; they are Gaps. AAD-11.6 scored Partial when the cross-tenant
  settings were not returned at all — half credit for data it never read — and
  is now not assessed. The DLP-coverage and retention-coverage controls no
  longer read an unread policy list as "none".
- **EXO-7.2 partial sweeps; EXO-2.3 / 2.4 existing mailboxes.** The inbox
  rule sweep stops at 2,000 mailboxes (`-InboxRuleScanLimit`) and recorded
  that it did, but nothing read it: a larger tenant got "no inbox rules
  forward externally" from a partial sweep. A clean result over part of the
  tenant, or with unreadable mailboxes, is now not assessed; disabled
  forwarding rules are named as disabled. POP / IMAP were judged on the CAS
  mailbox plans, which only set the default for new mailboxes; existing
  mailboxes are now counted too.
- **Endpoint checks.** DEV-4.1 (local administrators) and DEV-5.1 (OS
  build) are inventory and always reported Pass; they now report "requires
  manual verification" with each device's entry, including from older
  result files. Several result files for one device (an RMM share keeping a
  file per run) are reduced to the latest, so a laptop fixed since March no
  longer counts as failing. The firewall checks read the effective
  (ActiveStore) configuration — the local store flagged an untouched
  machine whose "NotConfigured" means Block — RDP / NLA read the Group
  Policy value first, an absent NLA value is the Windows default (required),
  and Windows LAPS with BackupDirectory 0 (disabled) is no longer a pass.
- **AAD-12.3 / AAD-12.4.** Stale accounts are judged on the last
  successful sign-in (a password-spray attempt made a departed user look
  active; a token-refresh-only user looked stale) and accounts created in
  the last 90 days are skipped. A tenant-wide grant of sign-in scopes only
  (openid, profile, email, offline_access, User.Read) is not a finding.
- **Identity verdicts corrected against Graph's documented shapes.**
  AAD-6.2 (Critical) read the user-consent setting from the wrong level of
  the authorization policy, so every tenant scored "consent restricted" —
  including tenants where users can consent to any app. Conditional Access:
  a pilot-group or Exchange-ActiveSync-only legacy block no longer passes
  AAD-1.1; an all-users MFA policy covers admins (AAD-1.3); blocking and
  risk-remediation policies count for AAD-1.4/1.5 (the collector now sends
  the Prefer header that reveals riskRemediation); "compliant OR MFA" does
  not enforce a device (AAD-2.3); a device-code policy must block
  (AAD-11.1); AAD-11.7 is judged on configuration, not a policy name
  containing "PAW"; a risk-only "every time" re-prompt is not a periodic
  sign-in frequency (AAD-10.4); token protection (beta shape), CAE strict
  mode, terms of use, device filters and workload-identity conditions are
  now collected, so AAD-11.4/11.5/11.7/11.8/11.9 can pass. AAD-1.2: MFA not
  required is a Gap however many users registered; partly required is
  Partial; the Entra Connect sync account is left out of the registration
  count. Roles: activated PIM and CA-excluded break-glass accounts are not
  standing access (AAD-3.2); eligible guests and synced accounts count
  (AAD-11.2, AAD-10.2, AAD-3.1); Global Administrator held by a group is
  reported as not assessed; built-in roles are recognized by template id
  when the role-definition read fails. Break-glass exclusion must cover
  every all-users / admin policy, and an unreadable exclusion group is
  unknown, not "not excluded". AAD-4.1/6.3/7.2 no longer score from failed
  reads; AAD-4.3 distinguishes the default guest role from Restricted
  Guest; number matching reads the setting's state (AAD-9.1); Authenticator
  phone sign-in counts as passwordless (AAD-9.2); a role access review
  created in the tutorial shape is recognized (AAD-8.2). AAD-5.1, AAD-5.2
  and AAD-10.3 now say plainly they need manual review — the data they read
  answered a different question. AAD-1.2 and AAD-3.1 carried bare NIST ids,
  so they were missing from the NIST family view and the SSP; they now
  carry their full citations.
- **The SSP no longer reports a requirement "Implemented" it did not
  check.** A requirement was derived Implemented when no mapped control had
  a Gap, even if most of them were NotApplicable (not collected, not
  licensed, or covered by a declared third-party EDR): 3.5.3 (MFA) read
  Implemented with one of fifteen controls actually passing. Implemented
  now requires every mapped control to have passed; each unscored control
  shows why. A client-attested status no longer counts as tool-verified.
- **Numbers derived from findings agree with the score.** The remediation
  roadmap and NIST improvement plan made every per-domain DNS finding its
  own fix (projected NIST coverage above 100%); both now plan one step per
  control. The score, the scope section and the SSP share one worst-state
  order, so a control passing on one domain and unread on another is no
  longer a pass in the ring and "not assessed" in the scope section. The
  Executive Overview no longer counts the 35 endpoint checks as assessed
  when no device results were supplied. Severity pills count controls, not
  findings. The Markdown summary and HTML score column show Errors, and the
  report no longer says Errors are excluded from coverage (they count as
  failures) or that "all assessed controls are satisfied" beside Partial or
  Error results. The XLSX NIST Families sheet includes endpoint verdicts.
- **"No automated test" means that.** A NotApplicable the scope section
  could not classify was reported as "no automated test — manual review",
  including controls that ran and found the feature off. Those now sit in
  their own "not applicable to this tenant" group with the reason stated.
- **DNS-2.1 .. 2.4 never read the collector's data.** The collector writes
  each domain as an ordered dictionary; those four evaluators only accepted
  a plain hashtable, so on every live run DNS-2.2 said "No CAA record" for a
  domain whose CAA had just been read, and DNS-2.1/2.3/2.4 never reached a
  verdict. A new test runs the real collector into the evaluators.
- **DNS records are read the way the RFCs define them.** Two SPF records,
  more than 10 lookup terms, and `+all`/bare `all` are failures (the last
  authorizes every sender, and scored half credit); `redirect=` is followed;
  no `all` is neutral, a Gap. Two DMARC records apply no policy; `p = reject`
  with spaces is reject (was read as p=none); `v=DMARC1` is case-exact;
  `p=quarantine` meets "Quarantine or Reject"; `sp=none` is Partial. A
  subdomain inherits its organizational domain's DMARC, its signed parent
  zone's DNSSEC and its parent's CAA, instead of false gaps. CAA with only
  `iodef` restricts nothing (Gap), only `issuewild` restricts wildcards
  (Partial). DKIM with only selector2 is Partial, not "no DKIM". An MTA-STS
  policy file that could not be fetched is not assessed rather than scored.
  Zero certificates in CT logs is not a gap; Google Trust Services and
  other common public CAs are no longer flagged as possible mis-issuance.
- **License detection reads service plans, not product names.** Unlicensed
  controls leave the score, so a detection miss hides a real gap. Checked
  against Microsoft's licensing reference, the old detection never marked
  EXO-9.1's requirement met on any tenant (the hold/retention control was
  never scored); read Microsoft 365 E5 as lacking Defender for Endpoint
  Plan 1; read Office 365 E3/E5 as holding Entra ID P1/P2 (they do not);
  labeled Office 365 E5 "Microsoft 365 E5"; and let any one compliance plan
  unlock every "E5 Compliance" control. `Config/license-service-plans.json`
  now maps each requirement, and each control where features differ
  (Customer Lockbox, Endpoint DLP, Audit Premium, ...), to the service plans
  that deliver it. Requirements corrected from the Purview and Defender
  service descriptions: audit retention (PVW-1.2), Copilot audit (PPL-3.5)
  and consent alert policies (DEF-4.3) are in every plan; hold/retention
  (EXO-9.1) is met by Exchange Online Archiving, which Business Premium
  includes; EDR (INT-2.1) is met by Defender for Business. When licensing
  was not read, the report says so instead of listing every gap as
  license-blocked, and the upgrade pitch names the license actually missing.
  The XLSX License Gaps sheet uses the same per-control test.
- **PVW-1.2 and PVW-1.3 scored each other's subject.** PVW-1.2 ("audit log
  retention of 90 days") scored DLP and PVW-1.3 ("DLP policy active")
  scored retention policies. Each now scores its own; DLP in test mode is
  Partial, none is a Gap.
- **SharePoint controls score the setting they name.** SPO-1.2 ("default
  sharing link not Anyone") scored legacy authentication, SPO-1.3 scored
  the sync restriction, SPO-1.4 and SPO-1.5 scored other unrelated settings.
  Each now reads its own setting (default link type, legacy auth, guest
  expiration, unmanaged-device access). Guest and link controls report
  NotApplicable on a tenant with external sharing off instead of raising
  gaps about links that cannot exist; the sync restriction needs its switch
  on (a leftover domain list is not a restriction); reauthentication needs
  email attestation on; a retention value that was not read is no longer
  "0 days".

## v4.13.0 (2026-09-24)

Accuracy + hardening release. Every fix below was found by running the tool
against a live tenant and checking verdicts against raw data, live DNS and
Microsoft documentation; each ships with a test that fails on the old code.

- **Scans are pinned to the requested tenant.** `-TenantDomain` and the Web
  GUI resolve the target tenant and abort before collecting if the sign-in
  lands anywhere else; Exchange gets `-DelegatedOrganization` for GDAP.
- **No false "audit log disabled".** `Get-AdminAuditLogConfig` (and
  `Get-Recipient`, `Get-TenantAllowBlockListItems`) now run in the Exchange
  Online session; Security & Compliance always reports UAL as off.
- **AAD-1.3** no longer counts any authentication strength as
  phishing-resistant. **AAD-10.2 / AAD-11.2** assessed again. **PIM
  (AAD-3.3-3.6)** scored per privileged role; GA approval assessable.
- **Every finding reaches NIST/CMMC/SSP rollups**; controls score once, not
  once per domain; MFA and shared-mailbox counts agree across controls.
- Defender / DKIM / Copilot collector crashes, compliance-matrix XLSX, and a
  set of false passes/gaps on failed collections (EXO-1.3, EXO-3.1, EXO-8.x,
  PVW-1.x, AAD-6.1, AAD-2.1, AAD-3.1, DEF-2.1) fixed.
- **Conditional Access "is there a policy" controls score in three tiers**
  (AAD-10.4, 11.4, 11.7, 11.8, 11.9): None -> Gap, Audit mode (report-only)
  -> Partial, Enabled -> Satisfied. Nothing configured used to earn half
  credit.
- `-RegisterApp` never overwrites an unreadable clients.json; Email-IR tests
  run in CI; standalone Tor-exit detection removed.

Earlier in this cycle:

- **Application (app-only) permissions are now assessed — AAD-15.1 / AAD-15.2.**
  AAD-12.4 reads `oauth2PermissionGrants` with consentType `AllPrincipals`,
  which is the **delegated** consent table: an app acting as a signed-in user.
  An app-only grant is an `appRoleAssignment` and is not in that table at all,
  so a malicious application permission returned **zero rows** from the
  endpoint AAD-12.4 queries and the report said the tenant was clean. That is
  the modern persistence and business-email-compromise route, and the tool was
  blind to it.
  The distinction is the whole point: an application permission is exercised
  with **no signed-in user**, so no MFA prompt fires, no Conditional Access
  policy applies, and the activity does not look like a person in the sign-in
  logs. `Mail.ReadWrite` app-only reads every mailbox; Exchange
  `full_access_as_app` takes full control of all of them;
  `RoleManagement.ReadWrite.Directory` makes the app Global Administrator;
  `Domain.ReadWrite.All` adds a federated domain and forges tokens for anyone.
  `Collectors/AAD/Invoke-TPCollectAADAppPermissions.ps1` asks each high-value
  RESOURCE who holds a role on it (Microsoft Graph, Exchange Online,
  SharePoint) rather than asking every principal what it holds — three paged
  queries instead of hundreds. **No new Graph scope is required**, so there is
  no re-consent in any client tenant, and a test asserts that.
  `Config/app-permissions-risk.json` holds the risk judgement as reviewable
  data in two tiers, each entry carrying the reason it is rated; a permission
  in neither tier is collected and reported but **not scored**, because absence
  from the catalog means unrated, never safe. Microsoft first-party apps
  legitimately hold these, so they are excluded from the verdict and their
  count is stated in the finding — set aside, never silently dropped — while an
  app whose owner cannot be determined is scored rather than waved through.
  Every watched resource must report `Collected` before either control reaches
  a verdict: Exchange is where `full_access_as_app` lives, so scoring Graph
  alone and calling it clean would miss the worst grant in the product.
  Caught while building it: `@odata.nextLink` read through
  `Get-TPNestedProperty` never resolves, because that helper splits its path
  on `.` and looks for `@odata` then `nextLink`. Paging stopped silently after
  page one, which would have reported a partial list as a full enumeration on
  any tenant large enough to page. It now reads through `Get-TPObjectField`,
  and a test pins that a second page is followed.
  26 tests added; control count 202 -> 204.

- **The scope section misclassified its own blind spots.** A code review of the
  section added one commit earlier found five defects, all real. The worst:
  `Test-TPLicenseRequirementMet` returns `$false` when there is **no SKU data**
  (deliberately — Upgrade Unlocks should over-report an upgrade need rather
  than hide one), and the classifier inverted it. So "we cannot tell how this
  tenant is licensed" became "licence gated, benign", and on any run where the
  licence profile did not populate — including every `-FromResults` republish —
  controls whose own `Detail` said *"EXO data not collected"* were reported as
  benign instead of "these are NOT passes". The honesty section had the
  dishonesty bug. Signals are now consulted only when positively present,
  strongest first: the evaluator's self-declared advisory marker, then hard
  evidence from the `CollectorDependency` raw data (only when raw data is
  populated — an empty map means replay, not universal failure), then licence
  on explicit evidence only, then prose last. Also fixed: `-Quick` drops
  evaluators on purpose, and their controls were reported as "produced no
  result at all… treat this as a tool fault" (they now get a
  `NotEvaluatedThisMode` bucket); the Markdown publisher omitted
  `-LicenseProfile` that the HTML publisher passed, so one run's two
  deliverables bucketed the same control differently; the prose pattern missed
  *"… collector did not run."* and *"Neither … produced data."*, reporting
  failed collectors as controls with no automated test; and `-FromResults` now
  restores `Coverage` and `RawData` into module state, so a republish no longer
  silently drops the "collectors that did not complete" block. The prose
  patterns are now derived empirically by running all 179 evaluators against
  empty state, and a test does exactly that and asserts every resulting
  `NotApplicable` lands in collection-failed or self-declared-advisory with
  nothing called licence gated — the test that would have caught four of the
  five. Six of its assertions fail against the previous commit.

- **The report now says what it did NOT assess.** `NotApplicable` is excluded
  from the compliance denominator, so a control that silently stops producing
  a verdict makes the score go **up** — which is the shape of every
  high-consequence bug this tool has had (the omitted `signInActivity`
  property, the missing PIM `SectionStatus`, the DNS lookup read as an absent
  record). In each case the score looked fine and nothing in the deliverable
  said the control had gone quiet. `Lib/Get-TPAssessmentScope.ps1` sorts all
  202 controls into exactly one bucket — scored, licence-gated, collection
  failed, no automated test, or **no result at all** (the set difference
  `controls.json − findings`, which nothing computed before) — and renders as
  an **Assessment Scope and Limitations** section directly under the score in
  the HTML report (`id="scope"`) and in the Markdown summary, with
  plain-language limitations written for whoever signs the report rather than
  for the operator. It is a view, not a verdict: `TP.AssessmentScope.Tests.ps1`
  (17 tests) pins that it emits no findings and moves no score, that the
  buckets sum with no control counted twice, that a 403/consent failure is
  classified as a collection failure rather than as advisory, that the worst
  state wins for multi-instance controls, that replayed result JSON classifies
  identically, and that the limitations text never says anything is compliant.

- **Export List Sync now exists in NRG.** `TP.EvaluatorWiring.Tests.ps1` had
  said since it was written that "Export List Sync checks psd1<->psm1"; the
  twin repo had that check and this one did not. `Testing/TP.ExportSync.Tests.ps1`
  pins `FunctionsToExport` (psd1) to `$script:ExportedFunctions` (psm1) as a set
  comparison in both directions with a duplicate check, requires every exported
  name to be DEFINED somewhere under `Lib/`, `Collectors/`, `Evaluators/`,
  `Publishers/` or `Email-IR/` (read from the AST, so it needs no Graph/EXO
  modules to run), and pins the README's "N exported functions" to the psm1
  count. `tools/Sync-ExportedFunctions.ps1 -Validate` runs the same check as an
  `export-sync` CI job; `-Fix` rewrites the psd1 list from the psm1. Porting it
  found a latent bug in the tool: `-Fix` located the end of the block with a
  non-greedy `.*?\)`, which stopped at the first `)` anywhere — inside the
  section comment "(Email-IR/ subtree)" — and wrote a manifest that no longer
  parsed. The block now ends at the `)` alone on a line at the block's own
  indentation, and the rewritten manifest is parsed on a temporary file and
  checked against the psm1 count before the real file is touched. Mutation
  tests confirmed the suite fails on a dropped psd1 entry and on an exported
  name with no definition.
- **A failed DNS lookup was reported as an absent record.** `Resolve-TPDns`
  returned `@()` for any DoH response lacking an `Answer` and never read
  `Status` — but Cloudflare returns SERVFAIL as HTTP 200 with `Status: 2` and no
  `Answer`, so a failing resolver was indistinguishable from NXDOMAIN. Worse,
  that was a bare `return`, which also short-circuited the Google fallback and
  the `Resolve-DnsName` fallback beneath it: one transient SERVFAIL meant the
  healthy resolver was never asked. The DNS evaluators score an absent record as
  a **Gap**, so this told a client their SPF/DMARC/MTA-STS was missing when it
  was not — a false finding in the deliverable an MSP sells remediation from.
  Only Status 0 (NoError/NODATA) and 3 (NXDOMAIN) are now treated as
  authoritative "no record"; anything else falls through to the next provider.
  The resolver gained an optional `-Outcome` returning
  `Answered` / `NoRecord` / `LookupFailed`, the collector records it per record
  type in `LookupStatus`, and `Add-TPDnsLookupFailedFinding` gates the seven
  evaluators that score absence (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC,
  CAA) so a failed lookup reports `NotApplicable`, with the control's NIST
  citations so the finding still reaches the family rollup. Review of the first
  version found four holes, all closed: a DoH body with no readable `Status`
  (proxy block page, captive portal) was read as `NoRecord` and never fell
  through; the `Resolve-DnsName` fallback mapped NXDOMAIN to `LookupFailed`
  (it throws Win32 9003/9501 for absence — now `NoRecord`), which would have
  made every DNS control unable to report a Gap wherever DoH is blocked;
  `LookupStatus` was assigned after each parse pipeline, so a throw in between
  left the gate fail-open on a live run (now initialised to `LookupFailed`);
  and the DKIM evaluator was not gated at all. Independent verification of
  those fixes found two more, both closed: the `Resolve-DnsName` fallback had
  no Section/Type filter, so a NODATA response delivered as the zone's SOA in
  the Authority section was stringified into a truthy "record" and reported
  `Answered` — a DS lookup on an unsigned zone scored DNS-1.6 Satisfied on a
  DoH-blocked workstation (only Answer-section rows of the requested type now
  count); and `"Status": null` read as Status 0 because `$null -as [int]` is
  `0` (now a failure that falls through). In the collector, `Failed` coverage
  was unreachable for a single-domain tenant — the per-domain entry list was
  built with the `$x = if (...) { @(...) }` trap, so the lone hashtable's
  `.Count` was its key count and every-lookup-failed reported `Partial` on
  the most common tenant shape; the per-record throw paths were silent (five
  empty catches, three that never registered an exception) so "see
  Exceptions" pointed at an empty array; and the outcome was written
  unvalidated, so a blank would have replaced the fail-closed default and
  opened the gate. All three closed and pinned by a new
  `TP.DnsCollector.Tests.ps1`, which drives the collector through a mocked
  resolver injected into module scope — the first test to exercise the
  collector at all. An adversarial-input pass over the resolver then closed
  one more false verdict: the `Resolve-DnsName` fallback rendered CAA and DS
  rows as PSObject text (`@{Section=Answer; Type=CAA; …}`), which the
  collector's `FLAGS TAG "VALUE"` parse could never match, so a present CAA
  record scored DNS-2.2 as "No CAA record published" wherever DoH is blocked;
  every fallback row is now rendered in the DoH text shape and a row that
  cannot be is a `LookupFailed`, never an `Answered` with unusable data. Same
  pass hardened `Status` parsing (whole numbers and digit strings only —
  `''`, `$false` and floats no longer coerce to a code; an `XmlDocument` body
  is rejected), added Win32 9701 `DNS_ERROR_RECORD_DOES_NOT_EXIST` to the
  absence codes, made Answer rows lacking `type`/`data` skip rather than fail
  the provider, and fixed TXT parsing for RFC 1035 `\"` escapes and Google's
  unquoted pre-joined form. `-Reason` now carries which
  providers failed and why into `$d.Errors` and the Exceptions array, and DNS
  coverage registers `Partial`/`Failed` instead of `Collected` on a run in
  which lookups did not complete.
  Absent `LookupStatus` counts as collected, so replayed older JSON is
  unaffected. The multi-segment TXT join was checked and is correct — a long
  SPF or DMARC record split across character-strings is reassembled before
  parsing.
- **Graph omits `signInActivity` entirely for users who never signed in.** Documented
  on the user resource type: the property "isn't returned for a user who never
  signed in or last signed in before April 2020." Under StrictMode the nested
  read `$_.signInActivity.lastSignInDateTime ?? ''` therefore THREW on exactly the
  accounts the guest and stale-account queries exist to find, failing the whole
  section — so those controls reported `NotApplicable` on any tenant with a single
  never-signed-in guest, which is nearly all of them. Silently non-functional
  rather than falsely clean, and nothing surfaced it, because `NotApplicable` is
  excluded from the score's denominator. All nested API reads now go through
  `Get-TPNestedProperty`, enforced statically. Sign-in timestamps now parse with
  `TryParse` + `InvariantCulture` + `RoundtripKind` rather than a bare `[datetime]`
  cast, which was culture-sensitive on whatever workstation the tool runs from.
- **AAD-3.2 claimed "No permanent privileged role assignments" without the role
  data.** `$permanentPriv` merely stayed empty when `AAD-DirectoryRoles` was
  missing or its section had not landed, and the Satisfied branch fired anyway —
  a clean bill of health on a privilege-escalation control, worded identically to
  a genuinely clean tenant. It now reports `NotApplicable` without that evidence.
  The PIM half had the same hole: `AAD-PIMSchedules` pre-initialises every section
  to `@()` and published no `SectionStatus`, so a failed eligible-schedule query
  read as "no PIM adoption" and scored `Partial` — half credit for a verdict never
  computed. The collector now publishes `SectionStatus` and the evaluator consults
  it.
- **The XLSX compliance matrix was silently not produced on `-FromResults`.**
  `$Metadata.Operator ?? ''` throws under StrictMode when the key is absent —
  the missing-key error fires before `??` can supply the default. The live path
  sets `Operator`; the replay path builds a fallback carrying only
  TenantDomain / AssessmentDate / ToolVersion. Because the entry point wraps
  each publisher in a `try/catch` that degrades to a warning, the deliverable
  just did not exist, with one line in console output and no other signal. Six
  publishers carried the pattern; all now read metadata through
  `Get-TPObjectField`, and a static test fails on any new occurrence.
- **The summary sheets did not account for Error findings.** Errors are scored
  as failures and sit in the denominator, but the NIST matrix Summary (XLSX and
  Markdown) and the compliance-matrix Summary listed only met / partial / gaps /
  not-assessable — so a reader adding the rows came up short of the finding
  count with no way to tell whether the missing rows were passes or failures.
  The per-family and per-control rollups already carried an Error column; the
  headline summaries did not, because `Error` was never placed in the XLSX
  payload. The compliance-matrix summary now also prints the arithmetic
  (`41+40+41+40+40=202`) so the invariant is visible rather than implied.
- **External-recipient classification was wrong for the shape Exchange actually
  returns.** The parser split a recipient string on `@` and required exactly two
  parts. Exchange renders a rule recipient as `"user@dom.tld"
  [SMTP:user@dom.tld]` — the address appears **twice**, so the split yields three
  parts and the guard returned "internal" for **every genuine external rule
  recipient**. Mailbox forwarding parsed correctly only by luck of having one
  `@`. EXO-7.2 therefore reported a clean bill of health on tenants with live
  external forwarding rules: the sweep ran, `SectionStatus` said `Collected`, and
  every honesty guard passed — the list was not empty-from-failure, it was
  empty-from-wrong-answer. Extracted to `Lib/Get-TPRecipientClass.ps1` with a
  dedicated suite covering the real shapes, because the old parser had **no test
  coverage at all**: every fixture fed the evaluators a pre-computed
  `IsExternal` flag and never exercised it.
- **Classification is now tri-state.** A boolean collapsed "known internal" and
  "could not tell" into the same, safe-looking answer. A legacy `[EX:/o=…]` DN
  can be an in-tenant user or a mail contact resolving anywhere, and the string
  cannot say which — so it is resolved through `Get-Recipient`, and where
  resolution fails it reports `Unresolved` and the control reports
  `NotApplicable` rather than clean. Same rule `SectionStatus` applies to an
  empty list.
- **EXO-6.1 and EXO-7.1 scored the wrong set.** Both read `ForwardingMailboxes`
  unfiltered and reported the total as "forwarding externally", discarding the
  `IsExternal` the collector had already computed — so internal delegation
  forwarding produced a Critical gap on correctly-configured tenants. EXO-7.2
  applied the filter correctly thirty lines away in the same file.
- **`ForwardingAddress` mailboxes were never collected.** The filter named only
  `ForwardingSmtpAddress`, so every mailbox forwarding via the other property was
  invisible to the whole assessment. `ForwardingAddress` points at a recipient
  object, and a mail contact is a recipient object resolving to an external
  address — so the blind spot covered forwarding straight out of the tenant.
  Both properties are now collected, one row per mechanism (a mailbox can carry
  both), and findings count distinct mailboxes rather than rows.
- **Inbox-rule sweep sees hidden rules and no longer swallows "contains errors".**
  `-IncludeHidden` (probed, not assumed — an older EXO module lacking it would
  have failed the whole sweep) surfaces rules planted via EWS or Graph, which is
  the actual attacker path. Exchange *warns* rather than throws on a rule it
  cannot interpret and returns it with empty action properties; those warnings
  were discarded, turning a rule nobody could read into a rule that forwards
  nowhere. They are now collected as `UnparseableRules` and EXO-7.2 degrades to
  `NotApplicable` instead of claiming clean. Mailboxes whose rule query threw are
  counted too.
- **NIST-first reporting.** `Invoke-TPAssessment.ps1 -Framework <NIST|CIS|SCuBA|CMMC|All>`
  selects which framework cards the HTML report presents. **NRG defaults to
  NIST; NLS defaults to All** — the one deliberate behavioral difference
  between the twins, pinned in each repo by its own test because a careless
  mirror would silently flip it and the report would still render and still
  score correctly while showing the wrong practice's frameworks to a client.
  Narrowing the report never narrows the assessment: every control keeps every
  citation, every framework is still scored, and the results JSON and XLSX
  matrix are identical either way. A test renders the report both ways and
  asserts no framework score moves.
- **Standalone NIST-only HTML report.** `-NISTMatrix` now emits a self-contained
  HTML page beside the Markdown and XLSX — family table, full control matrix,
  not-assessable list and the unscored physical/device section — that names no
  other framework anywhere on it. A test greps for CIS, SCuBA, CMMC, ISO 27001,
  SOC 2, HIPAA, PCI DSS and MITRE and fails on any leak, because a stray
  framework name in one table cell undermines the whole premise of the document.
- **The framework grid sizes itself.** `.fw-grid` interpolated the column count
  from a hardcoded 4, so a single-framework report rendered one card at quarter
  width with three empty columns beside it.

- **Endpoint device compliance scanner (`DEV-*`, 35 checks).** The tenant half of
  the assessment reads Intune POLICY; this reads device STATE. `Device/
  Invoke-TPDeviceCompliance.ps1` runs on the endpoint (RMM-deployed, as SYSTEM),
  writes one JSON result, and `-DeviceResults <folder>` on the assessment ingests
  a folder of them. Findings aggregate per control with failing hostnames in
  AffectedObjects — one row saying "41 of 60 failing", not 2,100 rows nobody
  reads — and each maps to 800-53 so device findings land in the same report,
  score and NIST family rollup as everything else.
  Checks span encryption and boot integrity (BitLocker, TPM, Secure Boot, VBS),
  malware defense (real-time protection, tamper protection, ASR, controlled
  folder access, MDE onboarding), network exposure (firewall, SMBv1, LLMNR, RDP
  NLA), accounts (local admins, RID 500/501, LAPS), patch state, session lock,
  legacy surface and audit policy.
- **The endpoint script is Windows PowerShell 5.1** — stock Windows ships 5.1,
  not 7 — and is the single carve-out from the repo-wide `#Requires -Version 7`
  floor. The security suite scopes that exception to the top-level `Device/`
  folder and asserts it EARNS it: no MSHTML, no COM, no Invoke-Expression, no
  network. A separate static guard pins no PS7-only syntax, no module import,
  and read-only behavior apart from the single result write.
- **Elevation is reported, never assumed.** BitLocker, TPM, Secure Boot and the
  audit policy return nothing without admin rights, which is indistinguishable
  from "not configured". Those emit NotAssessed and are excluded from the fleet
  denominator, so a control reads "2 of 5 compliant — 1 device could not run
  this check" rather than inventing a pass or a failure for a machine nobody
  measured.
- **`$rows = if (...) { @(...) } else { @() }` assigns `$null`.** An if-block
  yielding an empty array is enumerated away by the pipeline, so `$rows.Count`
  threw under StrictMode for every control absent from a result file. Caught by
  the new suite before it shipped; build such variables in two statements.
- **A device control that genuinely does not apply now says so.** "RDP disabled
  on every machine" and "BitLocker unreadable everywhere" both report
  NotApplicable, but the first is good news and the second is a blind spot, and
  the detail now distinguishes them.

- **Managed device build standard (`Config/device-baseline.json`).** The device
  guide answers "what does 800-53 require"; this answers "what do I do to this
  laptop, and in what order". 27 requirements across five lifecycle stages —
  procurement, provisioning, hardening, in service, offboarding — of which 23
  are mandatory. Rendered by `Publish-TPDeviceBaseline.ps1` as a printable
  checklist plus the reasoning underneath, and emitted alongside the guide by
  `New-TPDeviceGuide.ps1`. Same no-network contract, statically enforced.
  Every requirement states why it exists, how to do it, the 800-53 control it
  satisfies, and whether the assessment can verify it — roughly a third cannot
  be checked from a tenant (BIOS passwords, firmware settings, certificates of
  destruction) and those rows say so rather than letting a reader assume the
  scan covers them. Tests pin that every `VerifiedBy` exists in controls.json
  and every `Nist` entry resolves in the 800-53 catalog; both rot silently
  otherwise.
- **Two more instances of the PowerShell backtick trap**, caught before they
  shipped this time. A backtick inside a double-quoted string is the escape
  character, so ```M``` lost its code formatting and ```$(...)``` escaped the
  interpolation outright, emitting the literal source text. A `\"` in the same
  file was worse — a backslash is not a PowerShell escape, so it terminated the
  string and broke the parse.

- **Device guide — reference material, no scanning (`New-TPDeviceGuide.ps1`).**
  Not everything is a scan. This renders `Config/nist-physical.json` into a
  printable NIST device and endpoint guide — 31 controls across five areas with
  98 implementation options, as Markdown plus self-contained HTML with print
  styling and no external assets. It **connects to nothing**: no sign-in, no
  Graph, no Exchange Online, no endpoint touched. That independence is the
  point — the guide is usable before a tenant is attached, during a sales
  conversation, and on a site with nothing open. `-ResultsPath` optionally
  annotates it with a prior run's verdicts.
  Two invariants are enforced by test, because both are easy to break by
  accident: a static guard fails the build if `Invoke-TPGraphRequest`,
  `Connect-MgGraph`, `Invoke-RestMethod` or friends ever appear in either file;
  and supplying findings may change what the guide reports as *already done* but
  never what it *recommends* — a test diffs the rendered options with and
  without findings and requires them identical, so two clients with the same
  obligations cannot get different advice because one happened to be scanned.
- **The guide claimed assessment results it never had.** `@($null).Count` is 1,
  not 0, so an omitted `-Findings` still counted as "findings supplied" and
  every control printed "Assessment result: Not assessed" against an assessment
  that had never run. Caught by the test asserting the no-findings guide carries
  no verdicts at all.
- **`New-Item -ItemType Directory -Path` replaced with
  `[IO.Directory]::CreateDirectory`.** `New-Item` has no `-LiteralPath` overload
  and its `-Path` interprets wildcards, so an output directory containing `[`
  or `]` failed outright — and it violated the repo's own ASVS V12.3.1
  literal-path invariant, which the static security suite caught.

- **Standalone NIST SP 800-53 Rev 5 matrix (`-NISTMatrix`).** Clients assessed
  against 800-53 should not have to read their posture out of a multi-framework
  report. `Publish-TPNISTMatrix.ps1` emits a single-framework deliverable from
  the same run — Markdown always, XLSX when openpyxl is present — across six
  sheets: Summary, Control Matrix (one row per 800-53 control and the tenant
  control evidencing it), By Control, By Family, Physical & Device, and Not
  Assessed. Official Rev 5 titles come from a new
  `Config/nist-800-53-catalog.json`, because a row reading `AC-6(9)  Gap` is not
  something an auditor can work from. `-AllFiles` implies the switch.
  **Strictly additive:** `Publish-TPComplianceMatrix` keeps all ten frameworks,
  no existing output changes, and a test asserts that publishing the NIST matrix
  does not move the CIS, SCuBA or CMMC score by a point.
- **The matrix refuses to overstate its scope.** The score is labeled as
  coverage of the 57 controls the tool exercises, not 800-53 baseline
  completion. The physical/media/personnel section stays unscored. Controls that
  came back `NotApplicable` get their own sheet stating that a missing license or
  an unconnected service is neither a pass nor a gap — a matrix that omits what
  it could not evaluate reads as full coverage of a smaller scope.
- **Rollup tables gained an Error column.** Met + Partial + Gap + N/A did not
  reach Assessed on any tenant with a thrown evaluator, so a reader adding a row
  up came short with no way to tell whether the missing rows were passes or
  failures. Fixed in the NIST matrix, the HTML family table and the Markdown
  summary; the XLSX family sheet already had it.
- **Two backticked terms lost their code formatting in the NIST matrix.** A
  backtick inside a PowerShell double-quoted string is the escape character. The
  regression test asserts with `.Contains` and an explicit character, because a
  backtick is *also* the escape character in a `-like` wildcard — the obvious
  `-BeLike '*`x`*'` assertion silently tests for something else.

- **NIST SP 800-53 Rev 5 coverage rolled up by control family.** The report scored
  NIST as one aggregate percentage, which tells a reader working an 800-53,
  FedRAMP, or CMMC assessment nothing about WHICH families are weak — every other
  view groups by M365 workload, the engineer's lens rather than the auditor's.
  All 195 controls already carried a `References.NIST` citation, so only the
  rollup was missing. `Lib/Get-TPNISTFamilyCoverage.ps1` groups findings by
  family (12 families, 57 distinct 800-53 controls) and by individual control,
  reusing `Get-TPCoverageScore` so family scores use the identical formula and
  denominator rules as every other score in the tool. Renders in the HTML report
  (`id="nist-families"`), the Markdown summary, and a `NIST Families` sheet in
  the XLSX matrix. A finding citing controls in two families counts in each — so
  family rows do not sum to the assessment total, which every surface states on
  the page. `NotApplicable` stays out of the denominator, and a family with
  nothing assessable reads "Not assessed", never a red 0%.
- **Physical, media and device 800-53 controls now stated explicitly.** A tenant
  scan can evidence endpoint posture and cannot see a locked server room, a
  certificate of destruction, or a returned badge. Omitting those controls
  silently was the dangerous option: a reader looking at a clean family table
  would reasonably infer the physical families had been assessed and passed.
  `Config/nist-physical.json` defines 31 controls across AC, CM, IA, MA, MP, PE,
  PS, SC and SI, each naming the device aspect it covers, the tool controls that
  evidence it, the evidence an assessor must collect off-tenant, and two or more
  implementation options. Scopes: Tenant (10), Hybrid (7), Attested (14).
  Nothing in the section is scored — Attested rows always read "Attestation
  required", never Satisfied and never Partial.
- **PPL-1.2 crashed the whole Power Platform evaluator under StrictMode.**
  `$d.DLPAvailable`, `$d.Environments` and `$d.DLPPolicies` were read by direct
  dot-access; a `Data` block missing any of them threw, and because all four
  PPL-1.x controls share one function the throw took PPL-1.1, PPL-1.2 and
  PPL-1.3 down with it. Same class as the seven Conditional Access crashes: a
  guard that assumes a field exists in order to check whether it exists.
- **Seven paid-off entries removed from the coverage-debt list.** DEF-3.4,
  DEF-4.3, EXO-2.6, EXO-3.4, PPL-1.3, SPO-2.5 and TMS-3.4 genuinely discriminate
  now but were still listed in `coverage-exceptions.psd1`.
- **A Copilot tenant could be told, on its own report, that it needs to buy
  Copilot.** LicenseRequirement matching is exact and the controls.json string
  lost its price suffix while the suppression set kept the bare form.
  `Test-TPLicenseRequirementMet` now retries once with a trailing price
  parenthetical stripped — narrowly, requiring a currency amount inside it, so
  qualifiers like "(add-on)" that distinguish real requirements are never
  collapsed.

- **Eliminated the false-compliance bug class (25 controls).** Collectors that run
  several independent queries wrap each in its own try/catch, then set
  `Success = $true` regardless — so an EMPTY result list was ambiguous between
  "queried, found nothing" and "the query failed", and evaluators were reading it
  as compliance. A throttled or 403'd `Get-Mailbox` therefore reported "No
  mailboxes are configured with an external forwarding address" and "No inbox
  rules forward mail externally" — a clean bill of health on the primary BEC
  exfiltration and persistence checks. Collectors now publish
  `Data.SectionStatus` (NotRun/Collected/Failed) and evaluators consult it
  before concluding Satisfied, reporting NotApplicable with a re-run prompt
  instead. Fixed across EXO-6.1/6.2/6.3/6.4, EXO-7.2, AAD-3.1, AAD-10.2,
  AAD-11.2, AAD-12.2/12.3/12.4. AAD-3.1 also fixed in the other direction: it
  reported "fewer than 2 Global Administrators" when the role read failed, a
  false alarm that costs as much credibility as a false pass.
- **Advisory controls no longer inflate the score.** 11 controls with no
  programmatic check emitted `Partial`, worth 0.5 each toward the compliance
  score — free credit on every tenant for verdicts never computed. All now
  `NotApplicable` (excluded from the denominator) and still surfaced as manual
  review. Enforced by a new static AST guard.
- **7 placeholder controls implemented for real**, coverage 184 -> 191 of 195:
  EXO-2.6 (shared mailbox sign-in, evidence-graded: confirmed via Entra = Gap,
  license-heuristic = Partial), DEF-3.4 and DEF-4.3 (alert policy notification
  coverage via `Get-ProtectionAlert`), EXO-3.4 (unusual mail volume alerting),
  TMS-3.4 (Teams DLP coverage), PPL-1.3 (environment creation restriction via
  `Get-TenantSettings`). SPO-2.5 re-scoped to the connector surface that is
  actually readable, with every finding stating which surface it verified.
- **EXO-4.4 no longer contradicts itself:** passed BulkThreshold 7 while its own
  remediation instructed 6. Now flags above 6. Changes client-visible verdicts
  for tenants on the Microsoft default.
- **Fixed 66 controls declaring raw-data keys no collector produces**
  (`Teams-Config`, `Purview-AuditConfig`, `SharePoint-TenantSettings`,
  `PowerPlatform-DLP`, ...) plus one orphan read (`AAD-Roles`, real key
  `AAD-DirectoryRoles`). Harmless at runtime today, structurally misleading for
  anything built on the metadata.
- **Five new CI suites:** docs-freshness (headline counts computed from source,
  so no README number can go stale), HTML report render + XSS-escaping smoke
  test, evaluator honesty (no Satisfied/Partial on uncollected data),
  collector contract (every declared dependency is a real collector key), and
  golden fixtures pinning both-direction verdicts across the Critical, BEC,
  ransomware and privilege-escalation control paths.
- StrictMode safety: external cmdlet output whose shape is not guaranteed now
  reads through `Get-*ObjectField` — direct dot-access throws before a `??`
  default can apply, which would have silently disabled three new controls.

- **Framework accuracy:** corrected 70 systematically-mismatched SCuBA citations
  against the ScubaGear v1.8.0 baseline text (34 remapped, 36 removed); fixed
  7 CMMC 2.0 domain/level errors across 64 rows; all six frameworks now
  CI-validated against bundled authoritative ID lists.
- **Fixed a real PS 7.0–7.4 crash:** StrictMode throws on dot-access to missing
  hashtable keys — every collector paging loop (`$resp.'@odata.nextLink'`)
  crashed on single-page responses for operators on ≤7.4 (PS 7.5 masked it).
  All paging/@odata reads switched to null-safe indexer form.
- **11 controls made actionable** (were placeholder NotApplicable): INT-3.3,
  PPL-2.1, TMS-2.8/4.1/4.4, AAD-11.3, DEF-4.6, EXO-5.1/5.2, plus honest
  advisories for DEF-4.4/SPO-2.4. Three new read-only Graph scopes
  (IdentityRiskyServicePrincipal.Read.All, AttackSimulation.Read.All, AccessReview.Read.All — require
  one-time admin re-consent per tenant); optional SharePoint Management Shell
  path for SPO-2.2/2.6/3.2/3.4.
- **CI now gates on the full test suite** (220 tests / 10 files — previously 1)
  and enforces JSON Schemas for `controls.json` (schema v2, rewritten to match
  the real control shape) and `clients.json` (new).
- Manifest MaximumVersion caps on Graph.Authentication (<3.0) and
  ExchangeOnlineManagement (<4.0).
- Release pipeline: packaged zip + SHA256SUMS + SBOM attached to a draft
  GitHub Release on `v*` tags; categorized release notes (`.github/release.yml`).
- README refreshed to match shipped reality (counts, workflows, entry points).

## v4.12.1 (2026-06-11)

Port of NLS-Assessment v4.12.1 (security fixes + EMAIL-4.x persistence checks + batch triage sweep). NRG-named throughout.

### Security
- recipients.csv formula-injection neutralized (cells starting with = + - @ tab CR get an apostrophe prefix; Pester-pinned).
- Email-IR report CSP tightened: script-src 'none' (no scripts exist in these reports; browser now enforces it).

### Added
- `Invoke-TPEmailCollectUserSecurity` collector — per-user OAuth2 grants + registered auth methods (`IR-UserConsents` / `IR-UserAuthMethods`), GET-only, -TargetUpn admin/delegated pivot.
- `EMAIL-4.1 Test-TPEmailControl-OAuthConsents` — illicit-consent persistence (survives password reset + MFA re-enrollment); Critical for mail/file write-or-send scopes.
- `EMAIL-4.2 Test-TPEmailControl-AuthMethods` — attacker-added MFA detection; full method inventory for the containment call; flags >1 phone + methods registered in last 14 days.
- `UserAuthenticationMethod.Read.All` added to `Connect-TPEmailAdminServices` (grouped with mail scopes; -SkipMailDive doesn't prompt for it).
- `Invoke-TPBatchSignInTriage.ps1` — the "morning sweep": triage every active clients.json tenant, batch summary with CRITICAL-IOCS clients first, exit 10 on any critical IoCs.
- 7 new Pester cases. ModuleVersion 4.12.0 -> 4.12.1; exports 252 -> 255 (psd1+psm1 in sync).

## v4.12.0 (2026-06-11)

Port of NLS-Assessment v4.12.0 — Email Account Assessment mode (Email-IR/ subtree, sign-in triage, per-user mailbox IR, Containment & Recovery Runbook). See Email-IR/README.md.

## v4.11.1 (2026-06-03)

**Release scope:** combined v4.11.0 + v4.11.1 catch-up release ported from NLS-Assessment. v4.11.0 adds the Monthly Compliance Report publisher (new recurring MSP deliverable). v4.11.1 is a polish pass that drives PSScriptAnalyzer warning count from **127 → 0** with no behavior changes — one real bug fixed, 11 unused-variable removals, two new `PSScriptAnalyzerSettings.psd1` suppressions (each with rationale + sunset path), documentation drift corrected.

### Added — Monthly Compliance Report publisher (v4.11.0)

New recurring MSP deliverable, distinct from the one-shot assessment HTML. HIPAA-framed, designed for Business Associate documentation trail and client-facing monthly status reporting.

- **`Publishers/Publish-TPMonthlyReport.ps1`** — emits a self-contained HTML monthly report + sibling JSON state file. Sections: Posture Snapshot (score ring + state bars + baseline/trend note), Work Completed This Period, In Progress, Queued / Roadmap, Residual Risk Statement (Critical/High/Total open + license-blocked callout), HIPAA Defensibility Note (§164.308(a)(1) ongoing risk-management documentation).
- **`Config/monthly-delta/`** — per-month per-tenant operator-maintained `.psd1` files driving the three status tables. Each row maps to a control via ControlId; HIPAA safeguard citation auto-pulled from `controls.json` `FrameworkIds` (HIPAA-prefixed entry).
- **`Config/monthly-delta/EXAMPLE-example.com-2026-05.psd1`** — reference delta showing supported shape.
- **CLI flags on `Invoke-TPAssessment.ps1`**: `-MonthlyReport`, `-MonthlyDeltaPath`, `-MonthlyPriorPath` (optional, omit on baseline). Path-traversal + missing-file `ValidateScript` guards match `-FromResults` pattern.
- **`Testing/TP.MonthlyReport.Tests.ps1`** — 12-case Pester suite. Pins baseline-vs-trend rendering, JSON state shape (next month's input), score formula via `Get-TPCoverageScore -ErrorHandling Gap`, defensive input handling (missing file, path traversal, malformed delta), empty-arrays graceful render, XSS escaping on operator-supplied delta strings.
- **Module exports**: `Publish-TPMonthlyReport` added (count 230 → 231).

Design notes:

- Self-contained — no external tracking system dependency. State lives in two artifacts the operator manages: the per-month delta `.psd1` + the previous month's output JSON (auto-produced).
- Score uses `-ErrorHandling Gap` to match the HTML assessment report's score ring (so monthly score never silently disagrees with the main HTML deliverable).
- XSS guard via `ConvertTo-TPHtmlSafe` (or inline fallback when the helper isn't loaded). Every operator-supplied string flows through.
- HIPAA citation lookup is best-effort; missing citations render as '—' rather than blocking the row.

### Fixed — real bug (v4.11.1)

- **`Publishers/Publish-TPMonthlyReport.ps1` license callout had a dead `$controlsWord` variable** — the singular/plural switch was assigned (`if (1) {'control'} else {'controls'}`) but never interpolated into the rendered text. On tenants with exactly 1 license-blocked control, the callout would have read "1 of the open gaps cannot be remediated" (grammar-correct by accident only because the original wording said "of the open gaps" generically). Reworked the sentence to actually use the singular/plural word: "1 control cannot be remediated" vs "N controls cannot be remediated".

### Fixed — runspace scope warning (v4.11.1)

- **`Lib/Start-TPWebServer.ps1` browser auto-launch ScriptBlock** flagged by `PSUseUsingScopeModifierInNewRunspaces`. The `param($u)/-ArgumentList $url` pattern works but is non-idiomatic and the warning was real (PSA couldn't see the param binding through the ScriptBlock boundary in some edge cases). Switched to `$using:url` — same behavior, drops the warning, more idiomatic PS7. Also added a `Write-Verbose` to the inner catch so a failed `Start-Process` surfaces under `-Verbose`.

### Cleanup — dead-code removal (11 sites, v4.11.1)

Removed 11 unused-variable assignments left over from prior refactors. None changed observable behavior; all were `$x = <expr>` followed by zero reads:

- `Invoke-TPAssessment.ps1:194` — `$resolvedOutput` (replaced with `$null = ...` to preserve the side-effecting path-format validation while making the discard explicit; restoring the intended bounds-check is a future-PR concern).
- `Evaluators/Test-TPControlDefender.ps1` — `$sl`, `$sa` (Safe Links / Safe Attachments raw reads, leftover from a refactor that moved those into separate evaluators), `$ca` (MDCA-via-CA-policy proxy that became advisory-only).
- `Collectors/AAD/Invoke-TPCollectAADPIM.ps1:30` — `$testResp` (probe response value never inspected; only the absence of a thrown exception matters; replaced with `$null = Invoke-MgGraphRequest ...` to make the intentional discard explicit).
- `Publishers/Publish-TPAssessmentSummary.ps1:69` + `Publish-TPRemediationPlaybook.ps1:294` — `$scored` (extracted in v4.10.1 alongside the other coverage values but never referenced; only `$total` and `$score` make it into the rendered output).
- `Publishers/Publish-TPDeltaReport.ps1:247` — `$toolVer` (escaped via `EscMdStrict` but the resulting variable was never used).
- `Publishers/Publish-TPRemediationScript.ps1:54-56,245` — `$date`, `$version`, `$opUPN`, `$titleL` (header-block remnants from an earlier rendering pass).

### PSScriptAnalyzer suppressions added (v4.11.1)

Two rules suppressed in `PSScriptAnalyzerSettings.psd1`, each with rationale + a sunset condition per the existing suppression policy:

- **`PSUseBOMForUnicodeEncodedFile`** — UTF-8 without BOM is the canonical encoding for PowerShell 7. Every script in this repo has `#Requires -Version 7.0`. The rule targets PS 5.1 compatibility, which we don't support. Drops 72 false positives.
- **`PSAvoidUsingEmptyCatchBlock`** — all 40 existing empty catches are intentional defensive swallows around best-effort operations (DNS record absence, service disconnect cleanup, best-effort version reads, browser auto-launch fallbacks). Each already has `-ErrorAction SilentlyContinue` on the wrapped cmdlet AND the catch is double-defense.

Both suppressions list a "re-evaluate when…" condition so they're explicit technical-debt markers, not silent erosion.

### Documentation drift corrected (v4.11.1)

- `CLAUDE.md`: version line bumped `4.10.1 → 4.11.1`.
- `README.md`: footer bumped `v4.10.1 → v4.11.1`.

### Verification

- All changed files parse cleanly (0 syntax errors).
- PSScriptAnalyzer: **0 Errors, 0 Warnings** (target state for the polish release).
- Helper smoke test passes: `Publish-TPMonthlyReport` runs against the example delta file and produces valid HTML + JSON outputs.
- ModuleVersion: 4.10.1 → 4.11.1 (jumps past 4.11.0 since both v4.11.0 and v4.11.1 land in this combined release).

## v4.10.1 (2026-05-31)

**Release scope:** further hardening pass that addresses the 3 deferred items from the v4.10.0 code-review punch list. Pure refactor + bug fix release — no new features, no parameter changes, no breaking changes to existing callers. Net: ~2,400 fewer lines of duplicated logic, two new shared Lib helpers, two new Pester suites pinning their behavior, one latent StrictMode bug fixed in the Delta publisher, one switch-fallthrough bug fixed in the Remediation Playbook publisher.

### Added

- **`Lib/Get-TPCoverageScore.ps1`** — canonical coverage-score helper. Returns `[ordered]@{Satisfied,Partial,Gap,NA,Error,Unknown,Total,Scored,Score}` from a single foreach pass over findings. Supports `-Workload` (ControlId-prefix filter), `-FrameworkId` (FrameworkIds prefix filter), and `-ErrorHandling Exclude|Gap` (Exclude = canonical Maturity semantics, drops Error from denominator; Gap = preserves the historical publisher semantics where Error deflates the score). Now exported via `TenantPosture.psm1`/`.psd1` (export #229).
- **`Lib/Get-TPObjectField.ps1`** — shape-agnostic field reader for hashtables, OrderedDictionaries, PSCustomObjects (incl. `ConvertFrom-Json` output), and Synchronized hashtables. Never throws on missing keys under StrictMode. Returns the supplied `-Default` for misses. Exported as #230. Documented in its header why a new helper instead of extending `Get-TPSafeProperty` (the existing helper is property-only; six+ evaluators depend on that property-only behavior).
- **`Testing/TP.CoverageScore.Tests.ps1`** — new Pester suite pinning every documented behavior of `Get-TPCoverageScore`: state counting, `-ErrorHandling` variants, score rounding at half-integer boundaries, `-Workload` + `-FrameworkId` filters, PSCustomObject inputs, missing-FrameworkIds StrictMode safety.
- **`Testing/TP.ObjectField.Tests.ps1`** — new Pester suite pinning every shape branch of `Get-TPObjectField` (hashtable, ordered, PSCustomObject, Synchronized hashtable, ConvertFrom-Json output, null input).
- **Per-state counts on `Get-TPMaturityTier` return** — added `Satisfied`, `Partial`, `Gap`, `NotApplicable`, `Total` keys alongside the existing 9. Lets the orchestrator's summary banner (and future callers) read counts from one source instead of re-deriving with `Where-Object`.

### Changed — deduplication

- **Score formula extracted from 5 sites** to one canonical helper. Sites now delegating to `Get-TPCoverageScore`:
  - `Lib/Get-TPMaturityTier.ps1` (variant: `-ErrorHandling Exclude`, the documented "Error doesn't tank CI gates" rule)
  - `Publishers/Publish-TPAssessmentHTML.ps1` × 3 (tenant-wide ring score, per-workload scores, per-framework scores — all use `-ErrorHandling Gap` to preserve historical numbers)
  - `Publishers/Publish-TPAssessmentSummary.ps1`
  - `Publishers/Publish-TPRemediationPlaybook.ps1`
  - `Publishers/Publish-TPDeltaReport.ps1` (deleted nested `Get-Score` function)
- **Shape-agnostic field reader extracted** from `Get-TPMaturityTier.ps1` (nested `Read-FindingField` deleted) and `Publish-TPDeltaReport.ps1` (`$getBag` scriptblock + DMARC-regression block — 5 inline shape-switches removed).
- **Orchestrator summary banner** now reads counts from `$reportMetadata['Maturity']` (precomputed at line 583) instead of 5× `Where-Object` over `$findings`. Fail-soft fallback: if Maturity is unavailable (helper threw, or a `-FromResults` baseline pre-dating v4.10.1), banner falls back to one `Get-TPCoverageScore` call. Banner always renders.

### Fixed — bugs surfaced during the extraction

- **`Publishers/Publish-TPRemediationPlaybook.ps1` executive-summary `$posture`** was a `switch ($true) { … }` with no `break` statements. Switch-fallthrough meant `$posture` was secretly an array — `@('Strong','Moderate','At Risk')` for any tenant scoring ≥ 85, `@('Moderate','At Risk')` for any tenant scoring 65-84. Visible bug in every executive markdown for any tenant scoring above 40. Rewritten as `if/elseif` (same pattern the Summary publisher already used).
- **`Publishers/Publish-TPDeltaReport.ps1` `$getBag`** had latent StrictMode bugs at `$bag.Success` and `$bag.Data`: when called with a `PSCustomObject` bag that didn't have those properties (e.g., a baseline JSON from a tool version that named the collector result differently), the access would throw rather than gracefully returning `@()`. Same fix on the DMARC-regression block at `$bd.DMARCPolicy` / `$cd.DMARCPolicy`. Now flow through `Get-TPObjectField` with explicit `-Default` values.

### Internal contract notes

- **`Get-TPCoverageScore -ErrorHandling Exclude` (Maturity) vs `Gap` (publishers)** — the helper exposes both variants instead of forcing convergence. The HTML score ring (uses `Gap`) and the Maturity badge (uses `Exclude`) on the same report will still differ slightly on tenants with `Error` findings — by design. Reconciliation is a separate decision for a future release; today's release prioritizes "zero user-visible score shift" over "one global score."
- **Behavior preservation verified by**: the existing `Testing/TP.MaturityTier.Tests.ps1` suite (all assertions pass against the refactored helper; the canary that pinned v4.10.0 behavior); 32-case manual regression suite covering both helpers' edge cases (StrictMode, $null-skip, typo'd states, PSCustomObject input, filter composition).

## v4.10.0 (2026-05-31)

**Release highlights:** new Maturity tier (roadmap F1), CI/automation threshold exit codes, Quick scan mode, CISA-aligned security program documentation (VDP, SSDF self-attestation, OpenSSF Best Practices self-assessment), and a substantial correctness/security hardening pass.

### Fixed — pre-release security & correctness hardening pass

Two independent code reviews of the v4.10.0 candidate (a recall-mode correctness pass and a security-focused pass) surfaced 7 actionable issues — all addressed in this release:

- **`-FailOnCritical` / `-FailOnHigh` silently failed open when Maturity helper threw.** Both flags previously defaulted gap counts to 0 if `$reportMetadata['Maturity']` was unavailable, silently passing CI gates with the INOPERATIVE state visible only on `-FailOnScoreBelow`. Now all three threshold flags emit the same loud Warning and refuse to exit 0 silently.
- **`-FailOn*` + `-FromResults` had no integrity warning.** A tampered baseline JSON could pass any CI gate. We already loudly reject `-Quick + -FromResults`; now the same warning fires for `-FailOn*`, surfacing the trust boundary in the CI log so a tampered baseline can't silently mislead the operator.
- **`-FailOnScoreBelow` fired exit 12 on zero-findings runs** (derived score = 0 < threshold). A "no findings" run should exit 2, not be re-interpreted as a posture failure. Threshold block now short-circuits when `$findings.Count -eq 0`.
- **Maturity score denominator over-counted `$null` entries.** `$Findings.Count - $na - $err` included `$null` items the loop skipped, deflating the score on dirty `-FromResults` baselines. Replaced with an inside-the-loop `$total` counter.
- **`switch` on State had no default arm.** Typo'd / unknown State values (`'Satisifed'`, a future `'Pending'`, etc.) silently inflated the denominator with zero numerator contribution. Default arm now tracks `UnknownStates` in the result and excludes them from the denominator.
- **Pester test for null-skip was vacuous.** Contained no `$null` entries — would have passed even if the null-skip guard was removed. Replaced with `[object[]]`-typed array literal that actually contains `$null` plus a regression assertion on `ScoredControls`. Also added `[AllowNull()]` to the `Findings` param so the binder accepts arrays with `$null` elements.
- **Summary banner didn't show Error count.** Error-state findings (collector failures) were silently absorbed — banner Total disagreed with the sum of categories by the Error count. Now surfaced as a distinct row when `> 0`.

### Added — automation features: Maturity tier, threshold exit codes, Quick scan

Three-layer security-program documentation aligned to CISA's published expectations for federal-software vendors. Pure documentation + GitHub-config additions; no code or behavior changes.

**Vulnerability Disclosure Policy** ([`docs/VULNERABILITY-DISCLOSURE-POLICY.md`](docs/VULNERABILITY-DISCLOSURE-POLICY.md)) — full CISA BOD 20-01 alignment:

- 3 business-day acknowledgement SLA, 7-day triage SLA, 14-day status updates
- Severity-tied fix SLAs (Critical 7d / High 30d / Medium 60d / Low next release)
- Explicit Safe Harbor language giving researchers authorization to test
- Scope + out-of-scope statement so reports route to the right project
- Recognition / credit policy
- Annual review cadence

**Secure Development self-attestation** ([`docs/SECURE-DEVELOPMENT.md`](docs/SECURE-DEVELOPMENT.md)) — NIST SP 800-218 (SSDF) mapping:

- All 22 SSDF tasks attested with file/workflow evidence
- Matches CISA Secure Software Development Attestation Form 1.0 structure
- PO / PS / PW / RV practice families covered

**OpenSSF Best Practices self-assessment** ([`docs/OPENSSF-BEST-PRACTICES.md`](docs/OPENSSF-BEST-PRACTICES.md)):

- Passing tier: 67 / 67 criteria met (100%)
- Silver tier: 38 / 65 (58%, gap list documented)
- Gold tier: 14 / 56 (25%, aspirational)
- Evidence trail for every criterion in this repository

**Repository hygiene**:

- [`SECURITY.md`](SECURITY.md) — rewritten with the same disclosure SLA, scope statement, and Safe Harbor as the VDP (was: short paragraph + email)
- [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) — security checklist required on every PR (read-only invariant, input validation, no plaintext PII, StrictMode-safe field access)
- [`.github/ISSUE_TEMPLATE/config.yml`](.github/ISSUE_TEMPLATE/config.yml) — surfaces the private security advisory channel BEFORE the operator can open a public issue describing a vulnerability
- [`.github/CODEOWNERS`](.github/CODEOWNERS) — auto-routes security-sensitive paths (CI workflows, auth/connect code, sensitive-file ACL helper) to the security engineer
- [`.well-known/security.txt`](.well-known/security.txt) — RFC 9116 machine-readable security contact metadata
- [`README.md`](README.md) — OpenSSF Best Practices + SSDF + CISA BOD 20-01 badges, security policy CTA above the fold
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — security-vulnerability reporting section, `security:` commit prefix convention

Why this matters operationally: government / regulated-industry MSP buyers increasingly require a published VDP + SSDF attestation from every tool in their pipeline. This release lets the sales conversation point at the repo instead of having to handwave.

### Fixed — post-PR#13 code review hardening pass

15 findings from a recall-mode code review of the maturity / threshold / Quick PR. Highest-severity items grouped:

- **`-FromResults` path crashed on every invocation.** Line 360 did `@{} + $priorData.Metadata`, but `ConvertFrom-Json` returns `PSCustomObject`, not `Hashtable` → `A hash table can only be added to another hash table`. Switched to `ConvertFrom-Json -AsHashtable` and explicit `[hashtable]` casts so `Maturity` / threshold lookups work on the re-published metadata.
- **Maturity helper crashed on empty findings.** Mandatory `[object[]]` without `[AllowEmptyCollection()]` rejected `@()` — tenants with all `Skip*` flags silently lost the badge AND silently disabled `-FailOnScoreBelow`. Added `[AllowEmptyCollection()]` and an explicit zero-score / Tier 1 result.
- **Maturity helper crashed on malformed findings under StrictMode.** `Where-Object State -eq 'X'` simple syntax throws `PropertyNotFoundException` on items missing `State`. Replaced with a single shape-agnostic pass that handles both `Hashtable` and `PSCustomObject` (FromResults shape), tolerates missing fields, and skips `$null` entries.
- **`State='Error'` findings deflated the maturity score.** `Add-TPFinding` accepts `State='Error'` for collector failures (transient throttling, partial collection). The old denominator counted these as gaps, producing false `-FailOnScoreBelow` CI alarms on flaky tenants. Now excluded from the denominator and surfaced as `ErrorFindings` in the result.
- **`-FailOnScoreBelow` silently no-op'd when Maturity classification failed.** The old guard `Contains('Maturity')` returned false on any helper exception, skipping the CI gate without notification. Now logs a `Write-Warning` declaring the gate INOPERATIVE for that run, and the summary banner shows `Maturity unavailable (<reason>)`.
- **Quick mode swallowed `Get-TPControlDefinitions` failure → 0 evaluators → exit 2.** A corrupted `controls.json` produced an "empty assessment" that CI read as a benign signal. Now fails closed via the outer fatal-exit path.
- **Quick mode + FromResults silently ignored the switch.** Now emits a `Write-Warning` explaining the user must re-run against the live tenant.
- **Threshold exit codes (10/11/12) hijacked `$TPFatalExitCode`.** A real crash that occurred after a threshold breach masqueraded as a graceful policy trip; a graceful trip looked like a fatal crash. Moved to `$script:TPThresholdExitCode` with explicit precedence (fatal > threshold > success) at the final exit-resolution block.
- **Threshold counts re-derived from `$findings`** were now read from `$reportMetadata.Maturity.CriticalGaps` / `.HighGaps` so the badge and the CI gate can never disagree.
- **Maturity recompute lifted out of the `if (-not $skipCollection)` guard** so `-FromResults` runs always re-classify against the current findings stream rather than using stale baseline metadata.
- **Windows guard `-not $IsWindows -and $env:OS -ne 'Windows_NT'`** was over-permissive — any non-Windows shell with that env var inherited bypassed the guard and crashed mid-onboarding. Simplified to `-not $IsWindows` (PS7's authoritative variable); skips the throw under `-WhatIf` so MSP techs can preview the call from a Mac.
- **`Set-StrictMode` / `$ErrorActionPreference = 'Stop'` moved out of file scope and into the function body** in `Get-TPMaturityTier.ps1`, matching the convention used by every other Lib helper. The previous file-scope assignment leaked into module session state during dot-source.

New Pester coverage in `Testing/TP.MaturityTier.Tests.ps1` for the empty-findings path, Error exclusion, PSCustomObject inputs, and missing-property survival under StrictMode.

### Added — automation features: Maturity tier, threshold exit codes, Quick scan

Four operator-facing features for CI/automation pipelines and quick triage:

- **`Lib/Get-TPMaturityTier.ps1`** (new, roadmap F1) — derives a 1–5 tier (Initial / Developing / Defined / Managed / Optimizing) from the final findings stream. Tier rules combine score % and absolute Critical/High gap counts so the badge can never disagree with the score ring. Embedded in `$reportMetadata.Maturity` so every publisher (HTML, JSON, Markdown, Playbook, Delta) sees the same classification. Score formula matches the existing HTML publisher: `round(100 * (Satisfied + 0.5*Partial) / ScoredControls)`.
- **`-Quick` switch** on `Invoke-TPAssessment.ps1` — filters the evaluator set to only those that score Critical + High controls. Same collectors run; only the scoring pass is short-circuited. Useful for "give me a 60-second triage" runs. Metadata now records `QuickScan = $true` so downstream consumers can flag that the report intentionally skipped Medium / Low.
- **`-FailOnCritical N`, `-FailOnHigh N`, `-FailOnScoreBelow N`** — opt-in threshold exit codes (default 0 = disabled). Distinct exit-code range (10/11/12) so CI callers can disambiguate "no findings" (code 2) from "too many Critical gaps" (code 10). First-match wins, most severe signal lands.
- **`-BaselineResults <path>`** — already implemented (`Publishers/Publish-TPDeltaReport.ps1`, 473 lines covering score delta, finding regressions, CA drift, role drift, OAuth drift, DMARC drift). Now surfaced in README so operators discover it.

New Pester suite `Testing/TP.MaturityTier.Tests.ps1` pins all five tier transitions, the half-credit Partial scoring, NotApplicable exclusion, and the output-shape contract.

### Added — HIPAA / SOC 2 / PCI DSS / ISO 27001 citations to every control

A framework-coverage audit found that only 33 of 195 controls had a HIPAA citation, 41 had SOC 2, 17 had PCI DSS, and 72 had ISO 27001 — and 10 of the 33 HIPAA mappings were on the wrong Security Rule subpart (e.g., mailbox audit logging was cited as §164.312(e)(2) Integrity when it should be §164.312(b) Audit Controls).

This release lands citations for all four frameworks across every one of the 195 controls. 720 of 780 possible cells were changed. CIS, CMMC, NIST, MITRE, and SCuBA citations were preserved unchanged.

**Confirmed HIPAA mapping errors corrected** (the 10 the audit found):

| Control | Old | New |
|---|---|---|
| EXO-1.1 Mailbox Audit Logging | §164.312(e)(2) | §164.312(b) Audit Controls |
| EXO-1.2 SMTP Client Auth Disabled | §164.312(e)(2) | §164.312(e)(1) Transmission Security |
| EXO-5.1 Per-User Mailbox Audit (all) | §164.308(a)(1) | §164.312(b) |
| EXO-7.3 No mailboxes w/ audit disabled | §164.308(a)(1) | §164.312(b) |
| AAD-7.2 Break-Glass Accounts | §164.308(a)(3) | §164.312(a)(2)(ii) Emergency Access Procedure |
| INT-4.3 Device OS Version Compliance | §164.308(a)(5) Training | §164.308(a)(1)(ii)(B) Risk Management |
| PVW-1.1 Unified Audit Log Enabled | §164.308(a)(1) | §164.312(b), §164.308(a)(1)(ii)(D) |
| PVW-2.4 Insider Risk Management | §164.308(a)(1) | §164.308(a)(6) Security Incident Procedures |
| PVW-4.2 Audit Log Retention ≥ 1 yr | §164.308(a)(1) | §164.316(b)(2)(i) Time Limit + §164.312(b) |
| PVW-4.3 Sensitivity Labels Defined | §164.514(b) Deidentification | §164.502(b) Minimum Necessary |

**Coverage delta:**

| Framework | Before | After |
|---|---|---|
| HIPAA | 33 / 195 (17%) | **195 / 195 (100%)** |
| SOC 2 | 41 / 195 (21%) | **195 / 195 (100%)** |
| PCI DSS | 17 / 195 (9%) | **195 / 195 (100%)** |
| ISO 27001 | 72 / 195 (37%) | **195 / 195 (100%)** |

**New Pester invariant** (`Testing/TP.FrameworkCoverage.Tests.ps1`) pins the contract for future PRs: every control must carry a non-empty citation for all 8 frameworks, each in the right shape (HIPAA `§164.*`, SOC 2 TSC codes, PCI `Req N.N`, ISO `A.[5-8].N`), and the 10 HIPAA fixes are pinned by control ID so a future edit cannot regress them silently.

### Added — app-only tenant onboarding (`-RegisterApp`) (ported into v4.10.0)

A one-time onboarding flow that registers a read-only enterprise app + certificate in a customer tenant, so subsequent scans run **app-only** — no device-code prompts, and immune to Conditional Access "Authentication Flows" policies (the `AADSTS530036` block that prevents the Teams/EXO device-code sign-in on hardened tenants).

- **`Lib/Register-TPTenantApp.ps1`** (new) — generates a self-signed client-auth cert in `Cert:\CurrentUser\My`, creates the app registration, creates its service principal, and either auto-grants admin consent (`-GrantConsent`, operator must be Global Admin) or emits an admin-consent URL for a Global Admin. Records `ClientId` / `TenantId` / `CertThumbprint` in `Config/clients.json`.
- **Permission GUIDs are resolved at runtime** from the target tenant's own Microsoft Graph service principal — never hardcoded. Permissions with no application-permission equivalent are reported and skipped.
- **The app it creates is read-only** (all requested Graph permissions are `*.Read.All`). The onboarding step is the one sanctioned directory write, isolated in this function and gated behind `-RegisterApp` + `SupportsShouldProcess`/`-WhatIf`.
- **Entry-script wiring** (`Invoke-TPAssessment.ps1`):
  - `-RegisterApp -TenantDomain <domain>` — connects interactively with write scopes, runs onboarding, exits.
  - `-TenantDomain <domain>` on a normal scan — looks up the onboarded `ClientId` + cert thumbprint from `clients.json` and runs app-only with zero typed GUIDs. Falls back to interactive with a hint if the tenant isn't onboarded.
- Exchange Online app-only needs one manual follow-up (assign the app the **Global Reader** directory role); the function prints the instruction.
- `clients.json` gains `ClientId`, `CertThumbprint`, `AuthMode`, `OnboardedAt` fields; the file's ACL is restricted on write.

**Note:** the connection side (`Connect-TPServices` AppOnly parameter set) already supported cert auth; this release adds the missing onboarding + auto-lookup.

## v4.9.0 (2026-05-29) — local web GUI

### Added — local web GUI

New `-Web` flag on `Invoke-TPAssessment.ps1` launches a local Pode-backed web server (loopback only, `127.0.0.1:8765` by default) and opens the operator's browser to a single-page GUI. The GUI is a thin shell over the existing module:

- **Tenant list** is read from `Config/clients.json`; ad-hoc domains can be entered directly.
- **Click a tenant** → confirm prompt → kicks off `Invoke-TPAssessment.ps1` as a child job. The operator authorizes Microsoft Graph / EXO in the child's auth-popup browser window the same way they would for a CLI run.
- **Live progress** — the server polls the child job's stdout and the GUI updates a progress bar and log tail every second.
- **History** sidebar lists prior runs from `./output/` (per-tenant subfolders, latest first).
- **View report inline** — clicking a run loads the existing CSP-hardened `<tenant>-assessment.html` into a sandboxed iframe (`sandbox="allow-same-origin"`); the report's own strict CSP still applies inside the frame.

Files added:

- `Lib/Start-TPWebServer.ps1` (303 lines) — server entry point + 5 routes.
- `Web/index.html`, `Web/static/app.css`, `Web/static/app.js` — vanilla HTML/CSS/JS; no framework, no bundler, CSP-friendly (all DOM wiring via `addEventListener`, no inline handlers).

Security posture:

- Server binds to `127.0.0.1` only — never `0.0.0.0`, never exposed to the network.
- Server-side CSP on every response: `default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'`. Same shape as the report publisher.
- Path-traversal guards on both `:tenant` and `:id` route parameters; domain regex on scan-trigger.
- No `Invoke-Expression`, no `[scriptblock]::Create`, no eval anywhere.
- Pode is loaded as a **soft dependency** (not in `RequiredModules`) so CLI users aren't affected. The flag emits a clear one-line install instruction if Pode isn't present.

Prerequisites for `-Web`:

- `Install-Module Pode -MinimumVersion 2.10.0 -Scope CurrentUser` (one-time, free, MIT).

Module exports updated in both `TenantPosture.psd1` `FunctionsToExport` and `TenantPosture.psm1` `$script:ExportedFunctions` to include `Start-TPWebServer`.

## v4.6.7 (2026-05-27) — polished release

Polish-and-correctness bundle covering everything surfaced by the v4.6.6 review of the clientc.example run. Lockstep with NRG v4.6.7.

### Fixed — correctness

- **Six StrictMode property-access NREs in `Test-TPControlIntune.ps1`.** The user's clientc.example run printed `The property 'ConditionalLaunchSettings' cannot be found on this object.` for `INT-3.3`. Same unguarded pattern surfaced at five more sites:
  - `INT-3.3`  ConditionalLaunchSettings (line 290)
  - `INT-1.2`  TemplateType (line 129)
  - `INT-3.1`  Platform (line 205) + SystemIntegrityProtectionEnabled / StorageRequireEncryption (line 210)
  - `INT-4.4`  Platform (line 371) + PasswordRequired / RequirePassword (line 375)
  
  All six switched to `Get-TPSafeProperty -Object $_ -Property '<name>' -Default <safe>` — the same canonical pattern already used at line 84 (INT-1.3 BitLocker). The `??` null-coalescing operator only handles `$null` values; under StrictMode a missing property throws before `??` can coalesce.

- **EOM downgrade fails on OneDrive-synced PowerShell module paths.** The user's run showed `Cannot remove package path C:\Users\…\OneDrive - …\Documents\PowerShell\Modules\ExchangeOnlineManagement\3.2.0` because OneDrive holds file locks on every file in the synced tree. `Invoke-TPAssessment.ps1` now detects a OneDrive-synced `ModuleBase` BEFORE calling `Uninstall-PSResource` and prints an actionable message ("pause OneDrive sync on Documents OR move PowerShell modules out of OneDrive") instead of letting the uninstall fail mid-sweep.

- **EXO "more results available" warning recurrence.** `Collectors/EXO/Invoke-TPCollectEXOMailboxConfig.ps1:122` deliberately samples 10 user mailboxes for audit-config inspection — but EXO emits a `WARNING: There are more results available...` line on every call. Operators reading the warning assumed the v4.6.5 ResultSize sweep had regressed. The sampling call now passes `-WarningAction SilentlyContinue` and the inline comment explains the intent.

### Fixed — UI / browser

- **Click handler on collapsible rows now ignores clicks on `<a>`, `<button>`, `<input>`, `<select>`, `<textarea>`** descendants. Previously, a click anywhere inside the expanded detail row bubbled up and collapsed the row before the click could resolve. The fix is a `e.target.closest('a,button,input,select,textarea')` early-return inside the click handler.

### Fixed — security / hardening

- **CSP now explicitly sets `frame-ancestors 'none'` and `object-src 'none'`.** Per CSP spec, neither directive inherits from `default-src 'none'` — without explicit declarations the assessment report was embeddable in cross-origin iframes (clickjacking surface) and could load `<object>`/`<embed>` plugin content. The sibling playbook publisher already set `frame-ancestors 'none'`; assessment.html was the only outlier.

- **CSP integrity self-check at publish time.** `Publish-TPAssessmentHTML.ps1` now re-derives the SHA-256 of the inline `<script>` body actually written into `$html` and throws if it disagrees with the `script-src 'sha256-...'` claim baked into the CSP. Catches the exact regression we fixed in v4.6.6.1 (interpolation drift between hashed source and emitted body) at publish time rather than in the operator's browser.

- **Self-signed code-signing cert explicit non-CA constraint.** `Build/New-TPCodeSigningCert.ps1` now passes `-TextExtension '2.5.29.19={text}cA=false'` so even though the cert is installed in `CurrentUser\Root` (required for self-signed chain validation), it cannot issue certs for arbitrary subjects. Loss of the private key enables impersonation of THIS publisher only, not arbitrary code signing. Banner now states this explicitly.

### Fixed — cosmetic

- **`Publish-TPRemediationPlaybook.ps1` fallback `?? '4.5.5'`** now falls back to `$script:TPAssessmentVersion` (current module version) and only to the string `'unknown'` if even that is unavailable. Previously, generated playbooks could print v4.5.5 in their footer if the entry script forgot to populate `$Metadata.ToolVersion`.

- **Sanitized `sample-report/example-assessment.html` regenerated** with the current publisher. The previous sample contained stale `onclick=` and the OLD `function goto` / `function toggle` JS body, which would either silently fail under CSP or mislead reviewers into thinking inline-onclick was supported.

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
- **Version strings reconciled to 4.6.7** in the `TenantPosture.psm1` header banner, `CLAUDE.md`, and the `SECURITY.md` footer (all had lagged at 4.5.5 / 4.6.5 while the manifest and `$script:TPAssessmentVersion` were already 4.6.7).
- **`SECURITY.md` "35 production files"** claim replaced with a count-free phrasing to stop the number drifting out of sync.

## v4.6.6.1 (2026-05-27) — HTML report CSP hotfix

### Fixed

- **Interactive buttons silently broken in HTML assessment report.** The CSP emitted by `Publishers/Publish-TPAssessmentHTML.ps1` was `script-src 'sha256-...'` — correctly authorizing the inline `<script>` block, but with no `'unsafe-inline'` or `'unsafe-hashes'`. Every `onclick="goto(...)"` on the header nav and every `onclick='toggle(this)'` on the expandable finding rows was therefore blocked by the browser, with no visible error to the operator. Nav links and row expanders rendered as cursor-pointer but did nothing on click.

  Fix: removed all inline `onclick=` attributes. Nav spans now use `data-goto="<id>"`; expandable rows are identified by their existing `class="exp"`. Handlers are attached via `addEventListener` inside the existing CSP-hashed `<script>` block, so the SHA-256 hash covers them automatically — no CSP relaxation needed.

  Affected: every HTML assessment report produced by v4.6.3 (when the CSP hash was introduced) through v4.6.6. The playbook HTML was unaffected (no interactive elements).

## v4.6.6 (2026-05-27) — fresh-install hotfix

Two latent bugs surfaced when an operator unboxed v4.6.5 from a fresh GitHub zip on a Windows workstation without MicrosoftTeams installed.

### Fixed

- **`New-Item -LiteralPath ... -ItemType Directory` doesn't work** — `-LiteralPath` is not in `New-Item`'s parameter set even on PS 7. Five sites switched to `[void][System.IO.Directory]::CreateDirectory($path)`:
  - `Invoke-TPAssessment.ps1`, `Invoke-TPBatchAssessment.ps1`, `Apply-TPBaseline.ps1`, `Build/New-TPCodeSigningCert.ps1`, `tools/Generate-SBOM.ps1`
- **`MicrosoftTeams` demoted from `RequiredModules` to soft dependency.** Module no longer fails to load on workstations without Teams. `Connect-TPServices` already handles on-demand load.

## v4.6.5 (2026-05-27)

Patch release closing the correctness sweep defined in `docs/CORRECTNESS-SWEEP-v4.6.5.md`. No new features. Every defect surfaced by three real-tenant runs and a follow-on code-review audit is either Resolved here or explicitly tracked Open.

### Fixed

- **Per-tenant remediation script dispatch (Critical).** Generated `<tenant>-remediation.ps1` files called `Apply-NRG* -ErrorAction Stop` with no `-Finding` argument. Every `Apply-NRG*` function declares `[Parameter(Mandatory)] [object] $Finding`, so every dispatched call would have failed at runtime. The generated script now loads its sibling `<baseName>-results.json`, builds `$findingsByCtrl`, and passes `-Finding $fnd` per dispatch. The JSON-load runs BEFORE `Connect-TPServices` so a missing or corrupt JSON fails fast without paying the Graph/EXO authentication cost. `ConvertFrom-Json` is wrapped in try/catch with a diagnostic message. `$assessment.Findings` is null-checked so an unexpected JSON shape produces an actionable error rather than silent zero-iteration.
- **14 StrictMode property-access NREs** across AAD, Defender, EXO, Intune evaluators (PR #2, #4). Each was silently dropping one or more findings from real-tenant reports.
- **`Get-Mailbox -ResultSize 1000` undercount.** Five EXO collector calls capped at 1000 mailboxes. Switched to `-ResultSize Unlimited` for population-counting calls.
- **HTML playbook alias collision.** `function H` collided with the built-in `h` alias (= `Get-History -Id [long]`). Renamed to `EscHtml`.
- **XLSX compliance matrix `'PCIDSS'` NRE.** All 10 framework-reference accesses now use `Get-TPNestedProperty`. Also fixed the `PCIDASSS` column header typo.
- **HTML entity leakage in markdown publishers.** `ConvertTo-TPHtmlSafe` was being applied to markdown source. Markdown `EscMd` now escapes only characters that break markdown table/code-span structure.
- **Findings-table sort under malformed enum values.** Defensive `?? 99` coerces unknown values to a sortable tail.

### Security / privacy

- **`.gitignore` now excludes `output/`.** NRG had the same gap as NLS (only `Reports/` was excluded); future `Invoke-TPAssessment` runs would have started tracking output files. (Correction, 2026-10-04: this entry said NRG never had real client data committed. That was wrong: client assessment output was uploaded to `output/` on 2026-05-12 and 2026-05-18, removed from the tree on 2026-05-19 and 2026-05-26, and remains in git history.)
- **Sample HTML sanitization.** `sample-report/example-assessment.html` had 7 occurrences of a real personal domain (secondary domain on the source tenant) and 2 admin display names rendered as the company brand string (collision from an over-broad name → company-brand sanitization). Replaced with `example2.com` / `Admin 2` / `Admin 3`.
- **Branding/PII leaks** in initial NRG port surfaced and fixed: NRG phone number in `branding.psd1`, "North Dakota" geographic identifier in CLAUDE.md, real client names in sample configs.

### Release engineering

- **In-house signing scaffolding (soft mode, $0 cost).** New `Build/New-TPCodeSigningCert.ps1` generates a self-signed Authenticode cert on the operator workstation, installs it into `TrustedPublisher` + `Root`, and stashes the thumbprint at `~/.tp-assessment/signing-thumbprint.txt`. `Build/Sign-Release.ps1` treats self-signed as first-class for in-house use. Upgrade path to a paid cert is one parameter.
- **`Apply-TPBaseline.ps1 -RequireSignedCode`** (new switch, default `$false`). Soft warning by default; hard refusal when set. Future v5.0 may flip the default.
- **`Lib/Test-TPSignatureStatus.ps1`** (new exported function). Wraps `Get-AuthenticodeSignature` with friendlier status mapping and self-signed chain resolution.
- **`RELEASE-CHECKLIST.md`** (new). Codifies the per-release contract: pre-release OWASP delta walk, code-review pass, adversarial fixtures, real-tenant run; release-time signing + integrity-manifest generation; post-release SBOM + smoke test.

### Documentation

- New `docs/CORRECTNESS-SWEEP-v4.6.5.md` — prioritization rule, 24 Resolved entries with root cause and PR refs, 7 Open entries for follow-up, 3 misclassification entries deferred to v4.7, Definition of Done.
- `CLAUDE.md` rewritten to describe the actual `LicenseRequirement`-per-control architecture.
- New `docs/ROADMAP-v4.7.md` and `docs/ROADMAP-v4.8.md` — design only, no code.

### Readability

- `<tenant>-playbook.md` slimmed (TOC + checklist, no per-item framework wall or time-estimate).
- New `<tenant>-playbook.html` artifact (strict CSP, Trusted Types, print stylesheet).
- `<tenant>-executive.md` got a Bottom-line one-liner and Current state lines under top-5 priorities.
- `<tenant>-assessment.md` findings table sorted Gap → Partial → Satisfied first; NotApplicable folded.
- `<tenant>-remediation.ps1` is now actually runnable.
- New `sample-report/example-assessment.html` so prospective users can see what the tool produces without running an assessment first.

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
- **GDAP batch runner** (Invoke-TPBatchAssessment.ps1) for MSP multi-tenant runs.

### Changed
- **`-SkipPurview` defaults to `$true`** — EOM v3.4 IPPSSession WAM crash. Use `-IncludePurview` to opt in.
- **Evaluator discovery dynamic** — orchestrator enumerates `Test-TPControl*` from loaded module rather than hardcoded list.
- **Disconnect at end of run** — no try/finally chain that fires on every error.

## v4.5.0 (Baseline)

Initial clean architectural rebuild. 75 controls across Collectors → Evaluators → Publishers pipeline.
