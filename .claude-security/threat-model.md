Claude wrote or updated this file from the sources that it names. Where it says that a thing is absent, closed or not set, it speaks of those sources alone.

## system

TenantPosture is a PowerShell 7 module that an MSP operator runs from a workstation against a customer's Microsoft 365 tenant. It reads configuration through Microsoft Graph, Exchange Online, Teams, Security & Compliance and SharePoint PowerShell, evaluates it against `Config/controls.json`, and writes HTML, Markdown, XLSX and JSON reports to a local `output/` folder [.oss-scanner/threat_model.md:7-11; CLAUDE.md "What This Tool Does"].

Parts:
- Assessment entry points at the repository root: `Invoke-TPAssessment.ps1`, `Invoke-TPBatchAssessment.ps1` (GDAP, reads `Config/clients.json`), `Invoke-TPAiReadinessAssessment.ps1` (an assessment limited to the AI readiness review's controls; added after this model was written), `Invoke-TPSignInTriage.ps1`, `Invoke-TPBatchSignInTriage.ps1`, `Invoke-TPEmailAssessment.ps1` [CLAUDE.md "What This Tool Does"; SECURITY.md:80].
- Module loader `TenantPosture.psm1`, which dot-sources `Lib`, `Collectors`, `Evaluators`, `Publishers` and `Email-IR/{Lib,Collectors,Evaluators,Publishers}` [TenantPosture.psm1:108-157].
- Local web GUI: `Invoke-TPAssessment.ps1 -Web` calls `Start-TPWebServer`, a Pode server on 127.0.0.1, port 8765 by default [Invoke-TPAssessment.ps1:743; Lib/Start-TPWebServer.ps1:80-82,208].
- Local MCP server `Start-TPMcpServer.ps1`: JSON-RPC 2.0 over standard input and output, started as a child process by an AI client that the operator registers [Start-TPMcpServer.ps1:9-12,41].
- Offline tools: `Compare-TPTenantBaseline.ps1`, `New-TPFleetDashboard.ps1`, `New-TPRemediationProof.ps1` [CLAUDE.md "What This Tool Does"].
- Write paths: `Apply-TPBaseline.ps1` and the `Apply/` scripts (`SupportsShouldProcess`, `ConfirmImpact = 'High'`) [Apply-TPBaseline.ps1:41; SECURITY.md:11-14]; `Onboard/Register-TPTenantApp.ps1`, which needs `Application.ReadWrite.All` and `AppRoleAssignment.ReadWrite.All` [Onboard/Register-TPTenantApp.ps1:37,55,150] and is reached from `Invoke-TPAssessment.ps1 -RegisterApp`, whose comment says "you'll be connected interactively with write scopes first" [Invoke-TPAssessment.ps1:41-49].
- Endpoint script `Device/Invoke-TPDeviceCompliance.ps1`: Windows PowerShell 5.1, runs on endpoints as SYSTEM, writes one JSON file [.oss-scanner/threat_model.md:80-82].

Whom it trusts: The owner says it trusts the Microsoft modules and APIs and the tool's own folder. docs/security/THREAT-MODEL.md:11-14 lists as trusted the PowerShell 7 runtime, the Graph SDK, ExchangeOnlineManagement, Teams and SharePoint modules, and `$PSScriptRoot`. On `Config/` files the sources disagree: the owner says the tool's own folder is trusted; docs/security/THREAT-MODEL.md:16-21 lists `controls.json`, `clients.json`, `-OutputPath`/`-ClientsFile`, tenant data from Graph and DNS responses as untrusted; SECURITY.md:94 puts a crafted `controls.json` out of scope when the attacker can already write to the repository.

How it is built: there is no compile step; the module is dot-sourced PowerShell [.oss-scanner/Dockerfile:46-48]. The manifest's `FunctionsToExport` is the export list [TenantPosture.psm1:160-168]. Releases are built on `v*` tags by `.github/workflows/release.yml`: SBOM, Authenticode/integrity check, then a package job in the `release` environment with `contents: write`, `id-token: write` and `attestations: write` [.github/workflows/release.yml:20-23,76-83]. CI installs PSScriptAnalyzer, Pester and Pode by exact version and SHA-256 [SECURITY.md:171]. Operators install runtime modules with `Install-PSResource -Version … -TrustRepository` [DEPLOYMENT.md:24-30]; DEPLOYMENT.md:32 says neither that nor `Install-Module` verifies a package hash. Pode for `-Web` is soft-imported from what is installed, at 2.10.0 or later, and the install line printed is `Install-Module Pode -MinimumVersion 2.10.0 -Scope CurrentUser` [Lib/Start-TPWebServer.ps1:106-116].

## adversaries

The owner says the operator at the workstation can reach the deployed system. The code also takes input from these sources, listed with their entry points:

1. Tenant-side actors, through API data. Display names, policy names, inbox-rule names and recipients, group names, application names, DNS TXT records and domain names are chosen by the tenant or by an attacker with a foothold in it. They flow into the HTML report, Markdown, XLSX and results JSON, and the HTML report is opened in the operator's browser [.oss-scanner/threat_model.md:18-23]. Entry: `Collectors/`, `Email-IR/Collectors/`.
2. Publishers of public DNS and HTTPS content for the domains being assessed: DNS-over-HTTPS JSON from Cloudflare and Google, `Resolve-DnsName` output and crt.sh JSON [.oss-scanner/threat_model.md:24-26; Collectors/DNS/Invoke-TPCollectDNSEmailRecords.ps1:991], and the body of `https://mta-sts.<domain>/.well-known/mta-sts.txt` [Collectors/DNS/Invoke-TPCollectDNSEmailRecords.ps1:699-733]. Entry: `Collectors/DNS/Invoke-TPCollectDNSEmailRecords.ps1`, `Lib/Resolve-TPDns.ps1:86`, `Lib/Test-TPPublicAddress.ps1`.
3. Responders on the RDAP path: `rdap.org` and the registry it redirects to. Sign-in triage sends IP addresses there by default; the mailbox assessment sends sender domains only with `-EnableThreatIntel` [SECURITY.md:32; Email-IR/Lib/Get-TPIPThreatIntel.ps1:73; Email-IR/Lib/Get-TPThreatIntel.ps1:70].
4. Microsoft endpoints beyond Graph: Power Platform APIs [Collectors/PowerPlatform/Invoke-TPCollectPowerPlatform.ps1:342,347; Collectors/PowerPlatform/Invoke-TPCollectCopilotStudio.ps1:184,191] and the OpenID configuration endpoint [Lib/Resolve-TPTenantId.ps1:25; Onboard/Register-TPTenantApp.ps1:167].
5. Web pages open in the operator's browser, against the `-Web` GUI on 127.0.0.1: DNS rebinding and cross-site requests [Lib/Test-TPWebRequestAllowed.ps1:8-26]. Entry: the routes at Lib/Start-TPWebServer.ps1:311-432.
6. Local programs on the workstation, against the same GUI socket. The request policy allows a request that carries neither `Origin` nor `Sec-Fetch-Site` when the Host header matches [Lib/Test-TPWebRequestAllowed.ps1:28-37,85-90]. The comment speaks of "a program running as the operator" [Lib/Test-TPWebRequestAllowed.ps1:28]. Authentication on GUI routes: not found in Lib/Start-TPWebServer.ps1, Lib/Test-TPWebRequestAllowed.ps1. A check of the connecting account: not found in Lib/Start-TPWebServer.ps1, Lib/Test-TPWebRequestAllowed.ps1.
7. The AI client, and the AI provider behind it, through the MCP server's standard input and tool arguments. The server's header says everything it returns goes to the AI provider [Start-TPMcpServer.ps1:20-22]. Its instructions tell the client that tenant values are data, not instructions [Mcp/Invoke-TPMcpProtocol.ps1:83]. Entry: Mcp/Invoke-TPMcpProtocol.ps1:130-217, Mcp/Invoke-TPMcpTool.ps1:880,915.
8. Authors of files the operator ingests. These include a prior results JSON (`-FromResults`, `-BaselineResults`, `-ProofAgainst`), endpoint results JSON produced on customer devices (`-DeviceResults`), ScubaGear results (`-ScubaResultsPath`), SCAP results (`-ScapResults`), monthly delta files, SSP answers (`-SSPAnswers`), questionnaire workbooks (`Import-TP*Questionnaire.ps1`), profiles and `clients.json` [.oss-scanner/threat_model.md:27-32; Invoke-TPAssessment.ps1:138-238,318-323,426-432].
9. Whoever sets parameters and environment: `-TenantDomain`, `-Profile`, `TP_PROFILE`, `-OutputPath` and `-ClientsFile` become parts of file paths [.oss-scanner/threat_model.md:41-43; Invoke-TPAssessment.ps1:23,59-75,256-257].
10. Other accounts on a shared workstation, or on a synced folder, against the files in `output/` [Lib/Set-TPSensitiveFileAcl.ps1:6-12,168-173].
11. The supply chain: PowerShell modules from PSGallery, Pode, and Python packages loaded from the user site [DEPLOYMENT.md:24-32; Lib/Start-TPWebServer.ps1:106-116; Lib/Invoke-TPPython.ps1:12-14]. Module substitution in `$env:PSModulePath` is considered and accepted at docs/security/THREAT-MODEL.md:47-50.

## assets

Where code enforces a trust boundary:
- GUI request policy: Host allow-list of `127.0.0.1:<port>` and `localhost:<port>`, compared ordinally; methods other than GET and HEAD need `application/json`, a matching Origin when sent, and `Sec-Fetch-Site` of `same-origin` or `none` when sent [Lib/Test-TPWebRequestAllowed.ps1:81-114]. It runs as middleware before the routes [Lib/Start-TPWebServer.ps1:282-304].
- GUI and MCP path guard: ASCII segment whitelist, containment under the output root, refusal of a symbolic link or junction at the file (and, for site pages, at the report folder), and refusal of incident-response files for `-Kind Results` [Lib/Resolve-TPWebRunPath.ps1:48-57,113-176]. Callers: report route Lib/Start-TPWebServer.ps1:352, site route :386, MCP Mcp/Invoke-TPMcpTool.ps1:223.
- MCP output filter: pseudonyms unless `-IncludeIdentities`, removal of invisible format characters, truncation [Mcp/Protect-TPMcpOutput.ps1:26-241]. The results reader materializes Metadata, Findings, Coverage, BaselineCompliance, ChangeImpact, each raw-data key's Success flag and SubscribedSkus, and marks incident-response files [Mcp/Read-TPMcpRun.ps1:52-153]; such a run is refused at Mcp/Invoke-TPMcpTool.ps1:232.
- HTML escaping: `ConvertTo-TPHtmlSafe` (`WebUtility.HtmlEncode`) and `ConvertTo-TPSafeUrl` (https and mailto) [Lib/ConvertTo-TPHtmlSafe.ps1:24-78]. Report CSP: Publishers/Publish-TPAssessmentHTML.ps1:1251,1259.
- GUI response headers: CSP, `nosniff`, `no-referrer`, `no-store`, `Cross-Origin-Resource-Policy: same-origin`, Permissions-Policy [Lib/Start-TPWebServer.ps1:233-274]; per-report CSP at :368-371; site-page CSP at :408-411. The GUI frames the report with `sandbox="allow-same-origin"` [Web/index.html:30].
- Outbound address rule for DNS-collector connections (globally routable unicast) and a bounded HTTPS read (no redirect followed, byte cap, connection to the validated address) [Lib/Test-TPPublicAddress.ps1:14-93,95-140]; used at Collectors/DNS/Invoke-TPCollectDNSEmailRecords.ps1:693-733.
- Sensitive-file writer: ACL or mode 0600 set through the handle before content is written, then an atomic move [Lib/Set-TPSensitiveFileAcl.ps1:187-283]; output-folder probe before sign-in [Lib/Set-TPSensitiveFileAcl.ps1:342-370; Invoke-TPAssessment.ps1:652].
- Module-loader containment: each dot-sourced file must resolve inside the module root [TenantPosture.psm1:121-139].
- Profile name rule `\A[a-z0-9][a-z0-9-]{0,31}\z`, file `Config/profiles/<name>.psd1`, read with `Import-PowerShellDataFile` [Lib/Resolve-TPProfilePath.ps1:25-53; TenantPosture.psm1:64-82].
- Entry-point parameter validation [Invoke-TPAssessment.ps1:21-75,256-257] and the OutputPath runtime check [Invoke-TPAssessment.ps1:575-590].
- Graph token cache scoped to the process [Lib/Connect-TPServices.ps1:26,363-374]; WAM broker turned off by environment variables [TenantPosture.psm1:20-22].
- Python child process: script on stdin, `-E`, current directory removed from `sys.path` [Lib/Invoke-TPPython.ps1:21,36,54-55].

This system's data, credentials and duties:
- The operator's delegated Graph, Exchange Online, IPPS, Teams and SharePoint sessions, and the app-only certificate named by `-CertificateThumbprint` [Lib/Connect-TPServices.ps1:181-185,363-374,532-548,598,651-665,749].
- The Graph scopes it requests [Lib/Connect-TPServices.ps1:60-86].
- Results JSON and reports: tenant inventory, every CA policy, admin assignments with UPNs, OAuth apps, DMARC records [Lib/Set-TPSensitiveFileAcl.ps1:6-11]; sign-in evidence fields [SECURITY.md:20].
- Incident-response outputs (`output\IR-Triage\`, `output\<user>\`): sign-in IP addresses, geolocation, inbox rules, OAuth grants, message metadata, masked phone numbers, redacted URLs [SECURITY.md:22-30].
- The read-only contract: no assessment run writes tenant configuration [SECURITY.md:3-9].
- The operator's browser view of the GUI origin and the report contents [.oss-scanner/threat_model.md:106-110].
- Identities in results that the MCP server returns to an AI provider [Start-TPMcpServer.ps1:20-25].
- Practice profiles (contact data) and per-tenant monthly delta files, kept out of git [.gitignore:39-53].
- Release integrity: Authenticode, the integrity manifest, the provenance attestation [SECURITY.md:188-189; .github/workflows/release.yml:76-83].

The owner says the operator's tenant sign-in and tokens, the results JSON and reports, and the read-only contract to tenants matter most.

## out-of-scope

What follows reports the repository's own statements and exempts nothing from the audit.

- SECURITY.md:90-96: vulnerabilities in the upstream Graph SDK, ExchangeOnlineManagement, MicrosoftTeams, Pode or other declared dependencies; vulnerabilities in Microsoft 365 or in a tenant's configuration; DoS through a crafted `controls.json` by someone who can already write to the repository; "information disclosure" of data the operator already has; findings that need administrative access to the operator's workstation.
- .oss-scanner/threat_model.md:78-88: `Device/` registry reads (in scope for what it writes); `Testing/`, `Email-IR/Testing/`, `tools/`, `docs/`, `baselines/`; tenant changes made by `Apply/` and `Apply-TPBaseline.ps1` are intended; remediation text naming write cmdlets.
- .oss-scanner/threat_model.md:123-132: remediation strings naming `Set-*`, `New-*`, `Remove-*`; `Device/` on Windows PowerShell 5.1; StrictMode throwing on an absent field; Pode's own error page for unrouted paths.
- docs/security/THREAT-MODEL.md:59-66, accepted residuals: DNS cache poisoning producing a false Satisfied (R1); a tenant admin crafting misleading names (R2); the HTML report served by a web server without the CSP header (R3); StrictMode not preventing logic errors (R4). docs/security/THREAT-MODEL.md:50: module substitution by a process with local code execution.
- CLAUDE.md "Environment": network equipment is out of scope.
- What the documents require of a deployer: `DelegatedOrg` must be the `.onmicrosoft.com` routing domain (CLAUDE.md "Batch Mode"); treat IR outputs as incident evidence and delete them when the case closes (SECURITY.md:30); confirm the client's data-handling policy permits the RDAP lookups (SECURITY.md:32); pass `-IncludeIdentities` only when the operator accepts sending identities to the AI provider (Start-TPMcpServer.ps1:37-38); configure required reviewers on the `release` environment (.github/workflows/release.yml:77-78); `Unblock-File` and `RemoteSigned` after extracting (DEPLOYMENT.md:5-9).

## production

Top-level directories seen in this draft's file listings (the listings were cut at 100 entries, so this may be incomplete):
- `.claude/`: Claude Code settings, a force-push hook, the `tp-verify` skill.
- `.github/`: workflows, Dependabot, scanner Dockerfiles (Trivy, ZAP, OSV), issue and PR templates, Python requirement files.
- `.oss-scanner/`: the OSS Scanner Dockerfile, its requirements and threat model.
- `.well-known/`: `security.txt`.
- `.zap/`: ZAP DAST rules.
- `Apply/`: write-mode remediation scripts dot-sourced by `Apply-TPBaseline.ps1`.
- `Build/`: code-signing certificate and release-signing scripts.
- `Collectors/`: collectors for AAD, AI, DNS, Device, EXO, Intune, PowerPlatform, Purview, SharePoint, Teams.
- `Config/`: control catalog, schemas, framework data, the sample `clients.json`, branding, profiles and examples.
- `Device/`: the endpoint compliance script.
- `Email-IR/`: the incident-response mode.
- `Evaluators/`: control evaluators.
- `Lib/`: shared helpers, connections, the web server, the path guard, the file writer.
- `Mcp/`: MCP protocol and tool code.
- `Onboard/`: tenant app registration.
- `Publishers/`: report publishers.
- `Testing/`: Pester suites.
- `Web/`: GUI page, script and style.
- `baselines/`, `docs/`, `sample-report/`, `tools/`: baseline data, documentation, a sample report, CI gates and helpers.

The release package copies `Apply Build Collectors Config Device Email-IR Evaluators Lib Onboard Publishers Web baselines docs sample-headers sample-report tools`, plus root files ending in `.ps1 .psm1 .psd1 .md .txt` [.github/workflows/release.yml:29-33]. `Mcp/` is not named in that list; `Start-TPMcpServer.ps1` at the root dot-sources `Mcp/*.ps1` [Start-TPMcpServer.ps1:79-83].

## facts

- Languages: PowerShell 7.0 or later, with 7.4 for Exchange Online and Purview sessions (CLAUDE.md header); Windows PowerShell 5.1 in `Device/` [.oss-scanner/threat_model.md:80,127]; JavaScript in `Web/static/app.js`; Python child processes through `Lib/Invoke-TPPython.ps1`.
- Escaping: `ConvertTo-TPHtmlSafe` names its unsafe contexts: unquoted attributes, inside `<script>`, inside `style`, URL attributes without validation [Lib/ConvertTo-TPHtmlSafe.ps1:15-23]. `ConvertTo-TPSafeUrl` allows `https` and `mailto` [Lib/ConvertTo-TPHtmlSafe.ps1:56-78]. `Web/static/app.js` writes run fields with `textContent` [Web/static/app.js:14,67,71,78,83,102,119]. Markdown and PowerShell-literal escaping live in `Lib/ConvertTo-TPMarkdownSafe.ps1` and `Lib/ConvertTo-TPPsLiteral.ps1` (not opened for this draft).
- CSP: the assessment report's meta policy is `default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; script-src 'sha256-…'; connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'` [Publishers/Publish-TPAssessmentHTML.ps1:1251,1259]. When the GUI serves the report, its header policy sets img-src to the server's sources plus the run's logo origin, frame-ancestors `'self'` and style-src `'self' 'unsafe-inline'` [Lib/Start-TPWebServer.ps1:233-242,368-371]. Other publishers set their own: Publishers/Publish-TPBaselineTenantComparison.ps1:378, Publish-TPBod2501View.ps1:185, Publish-TPHipaaReadiness.ps1:186, Publish-TPRemediationPlaybook.ps1:467.
- Serialization: the results JSON is written through `Set-TPSensitiveFileContent` [SECURITY.md:20; Invoke-TPAssessment.ps1:1751]. The MCP reader uses System.Text.Json with MaxDepth 256 and a 256 MB cap [Mcp/Read-TPMcpRun.ps1:18-23,74-83]. The MCP writer uses `ConvertTo-Json -Depth 64 -EscapeHandling EscapeNonAscii` with a 1,000,000-character response cap [Mcp/Invoke-TPMcpProtocol.ps1:33-47]. PSD1 data is read with `Import-PowerShellDataFile` [TenantPosture.psm1:42,75,166; Lib/Start-TPWebServer.ps1:71].
- Sessions: the Graph token cache is process-scoped [Lib/Connect-TPServices.ps1:26,365,372]; the MCP pseudonym map lives for the process and is written nowhere [Mcp/Protect-TPMcpOutput.ps1:22].
- Defaults that change exposure:
  - GUI: 127.0.0.1, port 8765 (range 1024-65535) [Lib/Start-TPWebServer.ps1:80-82,208]; opens a browser unless `-NoBrowser` [:173-184]; the output root defaults to `<ScriptDir>\output` and is created if missing [:94,136-137].
  - The request policy admits a request carrying neither `Origin` nor `Sec-Fetch-Site` when the Host matches [Lib/Test-TPWebRequestAllowed.ps1:28-37,101-112].
  - Link refusal covers the served file and, for site pages, the report folder; the tenant folder and the output folder may be links [Lib/Resolve-TPWebRunPath.ps1:167-173].
  - MCP: identities pseudonymized by default, `-IncludeIdentities` turns that off [Start-TPMcpServer.ps1:20-25,94]; the output root defaults to `<script folder>\output` [Start-TPMcpServer.ps1:66-67].
  - RDAP lookups in sign-in triage are on by default; `-EnableThreatIntel:$false` sends nothing [SECURITY.md:32].
  - The CA What If POST runs unless `-SkipCAWhatIf` [SECURITY.md:9; Invoke-TPAssessment.ps1:395].
  - Windows DACL on sensitive files: current user, `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`, full control [Lib/Set-TPSensitiveFileAcl.ps1:34-43]; on other hosts, mode 0600 [:54-65,130-143].
  - OutputPath: declared `[string] $OutputPath` with no validation attribute [Invoke-TPAssessment.ps1:23]; at run time a value matching `\.\.[\\/]` is rejected and a missing folder is created [Invoke-TPAssessment.ps1:575-581]. docs/security/THREAT-MODEL.md:34 says a `[ValidateScript]` on OutputPath rejects `../` and a runtime check keeps the resolved path within the intended output directory. The two disagree.
  - ClientsFile: a `ValidateScript` rejects `..` patterns [Invoke-TPAssessment.ps1:68-75].
  - Python: `-E`, `-X utf8=1`, current directory removed from `sys.path`, user site kept [Lib/Invoke-TPPython.ps1:5-21,36,55].
  - Non-GET requests in module code: `POST /identity/conditionalAccess/evaluate` [Lib/Invoke-TPCAWhatIf.ps1:57] and `POST …/listtenantsettings` to the Power Platform API [Collectors/PowerPlatform/Invoke-TPCollectPowerPlatform.ps1:178-181]. SECURITY.md:9 names the CA What If as the one POST; CLAUDE.md "Security Requirements" says all Graph calls are GET with that one exception. `Invoke-TPGraphRequest` takes `-Method`, defaulting to GET, and pages with GET [Lib/Invoke-TPGraphRequest.ps1:40,60,99].
  - Redirects: Copilot Studio calls pass `-MaximumRedirection 0` [Collectors/PowerPlatform/Invoke-TPCollectCopilotStudio.ps1:184,191]. `-MaximumRedirection` on the Power Platform calls at :342,347: not found in Collectors/PowerPlatform/Invoke-TPCollectPowerPlatform.ps1.
  - Graph scopes: DEPLOYMENT.md:36-46 lists ten; Lib/Connect-TPServices.ps1:60-86 lists more, among them `AuditLog.Read.All`, `Sites.Read.All`, `SecurityEvents.Read.All`, `IdentityRiskyUser.Read.All`, `AttackSimulation.Read.All`, `AccessReview.Read.All`. The two disagree.
  - Output layout: DEPLOYMENT.md:83-90,135-141 describes `output\<TenantDomain>\` with an `assessment.log`; CLAUDE.md "Environment" says flat `.\output\<tenant>-<yyyyMMdd-HHmmss>-results.json` and no separate log file; the GUI reads both layouts [Lib/Start-TPWebServer.ps1:8-10]. The two documents disagree.
- Routes: Lib/Start-TPWebServer.ps1 registers GET `/static/app.js` (:311), GET `/static/app.css` (:315), GET `/` (:323), GET `/api/runs` (:336), GET `/api/runs/:tenant/:id/report` (:351), GET `/site/:tenant/:id/:page` (:385), and `/*` on Connect, Delete, Get, Head, Merge, Options, Patch, Post, Put and Trace, answering 404 (:425-432). The file's header says every route is a GET [Lib/Start-TPWebServer.ps1:13-16]. MCP methods `initialize`, `ping`, `tools/list`, `tools/call` are at Mcp/Invoke-TPMcpProtocol.ps1:168-216; tool dispatch at Mcp/Invoke-TPMcpTool.ps1:915; argument check at :880.
- Permission checks:
  - GUI request guard: Lib/Start-TPWebServer.ps1:282-304 → Lib/Test-TPWebRequestAllowed.ps1:85 (Host), :96 (content type), :101-105 (Origin), :109-112 (Fetch Metadata).
  - Path guard: Lib/Resolve-TPWebRunPath.ps1:126-127 (segments), :138-139 (page name and extension), :147-148 (IR refusal), :162 and :164 (containment), :166 (exists), :172-173 (links).
  - MCP IR refusal: Mcp/Read-TPMcpRun.ps1:90,110; Mcp/Invoke-TPMcpTool.ps1:232.
  - Module loader: TenantPosture.psm1:136.
  - Profile name: Lib/Resolve-TPProfilePath.ps1:45; TenantPosture.psm1:68-70.
  - Outbound address and redirects: Lib/Test-TPPublicAddress.ps1:14-93,121,138.
  - Write-path confirmation: Apply-TPBaseline.ps1:41; Onboard/Register-TPTenantApp.ps1:55; tenant-context mismatch refusal Onboard/Register-TPTenantApp.ps1:176.
  - Output-folder probe before sign-in: Invoke-TPAssessment.ps1:652.
- Not read: some files whose names mark secrets.
- Not read: connectors and folders outside this repository (the owner chose "Only this repository"); the operator's actual workstation and installed module versions. Most collectors, evaluators, publishers, Email-IR files, tests, tools and docs in this repository were not opened for this draft, so statements about them rest on the documents cited.
