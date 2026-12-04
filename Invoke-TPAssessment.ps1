#Requires -Version 7.0
#
# Invoke-TPAssessment.ps1
# Entry point for TenantPosture (version read from module manifest at runtime)
#
# Flow:
#   1. Import module (loads Lib, Collectors, Evaluators, Publishers)
#   2. Connect to M365 services
#   3. Run collectors -> raw data stored in module state
#   4. Run evaluators -> findings registered via Add-TPFinding
#   5. Run publishers -> HTML, Markdown, JSON, XLSX, Playbook, Remediation script
#
# Usage:
#   .\Invoke-TPAssessment.ps1 -UserPrincipalName admin@client.com
#   .\Invoke-TPAssessment.ps1 -AppId <guid> -TenantId <guid> -CertificateThumbprint <40hex> -OrganizationDomain contoso.onmicrosoft.com
#   .\Invoke-TPAssessment.ps1 -ManagedIdentity -OrganizationDomain contoso.onmicrosoft.com -JsonOnly   (Azure Automation runbook)
#

[CmdletBinding()]
param(
    # OWASP ASVS V5.1.3 — UPN must match standard email format before reaching auth
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9._%+-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}$|^$')]
    [string] $UserPrincipalName,
    [string] $OutputPath,

    # App-only / certificate authentication for unattended runs. ValidatePattern
    # at the entry point per OWASP ASVS V5.1.3 — defense-in-depth even though
    # Connect-TPServices re-validates. Catches malformed input (newlines, null
    # bytes, command-injection metachars) before any logging or downstream use.
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $AppId,

    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $TenantId,

    [ValidatePattern('^$|^[0-9a-fA-F]{40}$')]
    [string] $CertificateThumbprint,

    [ValidatePattern('^$|^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')]
    [string] $OrganizationDomain,

    # Sign in as the managed identity of the Azure resource running this (an
    # Azure Automation account): no certificate or secret exists to store or
    # leak, and the identity reaches only its own tenant. Needs
    # -OrganizationDomain <tenant>.onmicrosoft.com for Exchange Online. Runs as
    # app-only: Purview, Teams, the SharePoint shell and Power Platform are not
    # assessed.
    [switch] $ManagedIdentity,

    # One-time tenant onboarding: register a read-only enterprise app + cert in
    # the customer tenant so future scans run app-only (no device codes, no
    # Conditional-Access flow blocks). Requires an operator who can create app
    # registrations; you'll be connected interactively with write scopes first.
    # Forwards to Register-TPAssessmentApp.ps1 (with -TenantDomain, -GrantConsent,
    # -ClientsFile and -Profile), which is the command to use.
    [switch] $RegisterApp,

    # Auto-grant admin consent during -RegisterApp (operator must be Global
    # Administrator). Omit to instead receive a consent URL for a Global Admin.
    [switch] $GrantConsent,

    # Convenience: look up a previously-onboarded tenant's ClientId + cert
    # thumbprint from Config/clients.json by domain, so unattended scans don't
    # need the GUIDs pasted every time. Also the target for -RegisterApp.
    # The pattern is Get-TPDomainNamePattern (Lib/Test-TPDomainName.ps1), the
    # one definition of a domain name, which the web GUI's run listing
    # uses too; a parameter attribute binds before any module loads, so it is a
    # copy and TP.WebServer.Tests.ps1 fails if the two differ. Options = None
    # makes it case-sensitive (the default admits the Kelvin sign as a letter).
    [ValidatePattern('\A\z|\A(?=.{1,253}\z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\z', Options = 'None')]
    [string] $TenantDomain,

    # The clients file this run reads the client's record from (declared EDR and awareness
    # products, monitoring addresses, baseline tier, opt-in collectors, routing domain, onboarding).
    # Default: Config/clients.json beside this script. The batch runner passes the file it was
    # given, so one file serves the whole batch. Read only together with -TenantDomain; a file that
    # is missing or is not valid JSON stops the run (exit 4) before anything connects, because a
    # run that quietly read no record would lose every declaration in it.
    [ValidateScript({
        if ([string]::IsNullOrEmpty($_)) { return $true }
        if ($_ -match '\.\.[/\\]' -or $_ -match '[/\\]\.\.' -or $_ -match '^\.\.') {
            throw "Path traversal not allowed in ClientsFile."
        }
        return $true
    })]
    [string] $ClientsFile,

    # The client's endpoint protection is a third-party EDR (e.g. 'Cortex XDR'),
    # not Microsoft Defender. The Defender endpoint checks (INT-1.5, INT-2.1,
    # INT-2.2, DEV-2.x) are then reported as covered by that product —
    # declared, not verified — and excluded from the score instead of scoring
    # as gaps. Also read from the client's ThirdPartyEDR field in
    # Config/clients.json when -TenantDomain is given.
    [ValidatePattern('^$|^[A-Za-z0-9][A-Za-z0-9 .&()+/-]{1,59}$')]
    [string] $ThirdPartyEDR,

    # The client's phishing simulation and security awareness training run on
    # a third-party platform (e.g. 'KnowBe4'), not Microsoft Attack Simulation
    # Training. DEF-4.6 is then reported as run on that platform — declared,
    # not verified — and excluded from the score instead of scoring as a gap
    # or a license upgrade. Also read from the client's ThirdPartyAwareness
    # field in Config/clients.json, then AwarenessStack in the active profile.
    [ValidatePattern('^$|^[A-Za-z0-9][A-Za-z0-9 .&()+/-]{1,59}$')]
    [string] $ThirdPartyAwareness,

    # The NRG monitoring address(es) alert policies should notify (an address,
    # or @domain for a whole domain). DEF-3.4 and EXO-3.3 compare each enabled
    # policy's recipients with this list; without one, "alerts reach NRG" is
    # not assessed (the recipients-exist half still is). Also read from the
    # client's MonitoringAddresses in Config/clients.json, then from
    # MonitoringAddresses in the active profile.
    [string[]] $MonitoringAddress,

    # Cloud environment
    [ValidateSet('commercial','gcc','gcchigh','dod')]
    [string] $Environment = 'commercial',

    # Skip switches
    # Purview (Security & Compliance) is assessed by default; -SkipPurview
    # leaves it out and its controls report "not assessed". -IncludePurview
    # is the old opt-in switch, kept so existing commands still run; it no
    # longer changes anything.
    [switch] $SkipPurview,
    [switch] $IncludePurview,
    # Read the SharePoint tenant settings Graph does not expose (SPO-1.2, 1.4,
    # 1.5, 2.2, 2.6, 2.7, 3.2, 3.3, 3.4) through the SharePoint Online
    # Management Shell. In PowerShell 7 that module runs in a Windows
    # PowerShell CHILD PROCESS (Microsoft's documented -UseWindowsPowerShell),
    # which an Attack Surface Reduction rule blocking process creation will
    # stop; off by default, and a blocked start leaves those controls not
    # assessed with the reason logged. One extra sign-in.
    [switch] $IncludeSharePointShell,
    [switch] $SkipTeams,
    [switch] $SkipSharePoint,
    [switch] $SkipIntune,
    [switch] $SkipPowerPlatform,
    [switch] $SkipDNS,
    # Skip the 30-day sign-in log reads (27 filtered beta queries). They only
    # feed the baseline's effectiveness evidence, never a verdict; skipping is
    # recorded, so those rows read "skipped by the operator".
    [switch] $SkipSignInEvidence,
    # Minutes the sign-in evidence collector may spend before it stops and
    # marks the reads it did not make as incomplete. Not given: the
    # collector's own default (10 minutes). A busy tenant's 27 filtered reads
    # can need longer; a request already sent is not interrupted.
    [ValidateRange(1, 120)]
    [int] $SignInEvidenceBudgetMinutes,

    # Run modes
    [switch] $NonInteractive,
    # Audit fix (v4.6.x MED #6): validate that FromResults / BaselineResults
    # point at an existing file via -LiteralPath. This refuses wildcard input
    # ('*'), path-traversal sequences, and silently-missing files before any
    # downstream Get-Content / republish step touches the path.
    [ValidateScript({
        if ([string]::IsNullOrEmpty($_)) { return $true }
        if ($_ -match '\.\.[\\/]') { throw "Path traversal not allowed in FromResults." }
        if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "FromResults file not found: $_" }
        return $true
    })]
    [string] $FromResults,
    [ValidateScript({
        if ([string]::IsNullOrEmpty($_)) { return $true }
        if ($_ -match '\.\.[\\/]') { throw "Path traversal not allowed in BaselineResults." }
        if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "BaselineResults file not found: $_" }
        return $true
    })]
    [string] $BaselineResults,

    # Independent comparison: a ScubaGear ScubaResults.csv. The report site places each
    # mapped result beside the NRG control as a separate standard, never as a score,
    # and the -BOD2501 view shows it beside each required configuration.
    [ValidateScript({
        if ([string]::IsNullOrEmpty($_)) { return $true }
        if ($_ -match '\.\.[\\/]') { throw "Path traversal not allowed in ScubaResultsPath." }
        if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "ScubaResultsPath file not found: $_" }
        return $true
    })]
    [string] $ScubaResultsPath,
    # The multi-page report site is written with every run that writes reports.
    # This switch turns that off.
    [switch] $SkipReportSite,

    # ── Monthly compliance report (v4.11.0) ─────────────────────────────────
    # When -MonthlyReport is set, Publish-TPMonthlyReport emits a recurring
    # MSP deliverable (HTML + JSON state file) modeled on the user-supplied
    # template. Work-Completed / In-Progress / Queued state comes from
    # -MonthlyDeltaPath (operator-maintained .psd1, one per tenant per month).
    # -MonthlyPriorPath is the prior period's <name>.json output and drives
    # the trend note in the snapshot. Omit on first (baseline) report.
    # See Config/monthly-delta/EXAMPLE-example.com-2026-05.psd1
    # for the delta-file shape.
    [switch] $MonthlyReport,
    [ValidateScript({
        if ($_ -match '\.\.[\\/]') { throw "Path traversal not allowed in MonthlyDeltaPath." }
        if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "Monthly delta file not found: $_" }
        return $true
    })]
    [string] $MonthlyDeltaPath,
    [ValidateScript({
        if ($null -eq $_ -or '' -eq $_) { return $true }
        if ($_ -match '\.\.[\\/]') { throw "Path traversal not allowed in MonthlyPriorPath." }
        if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "Monthly prior-period file not found: $_" }
        return $true
    })]
    [string] $MonthlyPriorPath,
    # OWASP ASVS V5.1.3 — every DnsDomains entry must be an FQDN before DNS resolver sees it
    [ValidateScript({
        foreach ($d in $_) {
            if ($d -notmatch '^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$') {
                throw "Invalid DNS domain name: '$d'"
            }
        }
        return $true
    })]
    [string[]] $DnsDomains,
    [switch] $JsonOnly,

    # ── Output profile ───────────────────────────────────────────────────────
    # Default (neither switch): the CONSOLIDATED profile — just two files, the
    # self-contained interactive report (<name>-assessment.html, which embeds
    # the remediation script + findings CSV as in-report downloads) and the
    # machine/evidence record (<name>-results.json). This ends the old ~9-file
    # sprawl per run.
    # -AllFiles restores every sidecar deliverable as its own file (Markdown
    # summary, engineer playbook + executive summary, playbook HTML, standalone
    # remediation .ps1, XLSX matrix, delta, NIST matrix, SSP, HIPAA readiness,
    # BOD 25-01 view).
    # Batch mode passes this for parity.
    # -JsonOnly emits only the JSON (unchanged).
    [switch] $AllFiles,

    # Folder of endpoint results written by Device\Invoke-TPDeviceCompliance.ps1
    # and collected by RMM. Supplying it adds the DEV-* endpoint controls to the
    # same report and the same NIST matrix. Omit it and every DEV control
    # reports NotApplicable with a prompt — never absent, so a forgotten
    # collection is visible rather than silently halving the assessment.
    [Parameter(Mandatory = $false)]
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        if (-not (Test-Path -LiteralPath $_)) { throw "Device results path not found: $_" }
        return $true
    })]
    [string] $DeviceResults,

    # SCAP scan results (XCCDF / ARF from DISA SCC or OpenSCAP) to show beside
    # the assessment as a separate, unscored view: a folder (searched for
    # *.xml) or one file. Writes <base>-scap.html / .md; the view is also in
    # the results JSON (ScapView). TenantPosture does not verify the results.
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        if (-not (Test-Path -LiteralPath $_)) { throw "SCAP results path not found: $_" }
        return $true
    })]
    [string] $ScapResults,

    # Which framework(s) the REPORT presents. NRG assesses against NIST
    # SP 800-53 Rev 5, so that is the default here. This narrows the report,
    # never the assessment: every control still carries its CIS, SCuBA, CMMC,
    # ISO 27001, SOC 2, HIPAA, PCI DSS and MITRE citations, every framework is
    # still scored, and the results JSON and XLSX matrix are unchanged. Pass
    # -Framework All for the multi-framework report, or name one explicitly.
    # No default here: the active profile's DefaultFramework decides (the NRG
    # profile says NIST, NLS and the neutral default say All). Resolved after
    # the module loads. EssentialEight shows the ASD Essential Eight view
    # (Get-TPEssentialEightView: mapped controls by strategy, no percentage,
    # no maturity level); All keeps the four scored cards and does not add it.
    [ValidateSet('NIST','CIS','SCuBA','CMMC','EssentialEight','All')]
    [string] $Framework,

    # The profile to run with: Config/profiles/<name>.psd1 (company, colors,
    # default framework, DMARC reporting address, declared EDR and awareness
    # platforms). Without it, Config/branding.psd1. Same as TP_PROFILE in the
    # environment, which every entry point reads.
    [ValidatePattern('\A(?:|[a-z0-9][a-z0-9-]{0,31})\z', Options = 'None')]
    [string] $Profile,

    # The NRG Security Baseline tier this client is held to
    # (Config/tp-baseline.json). Tiers are cumulative: Standard requires
    # Minimum + Standard, Hardened all three. Read from the client's
    # BaselineTier in Config/clients.json when -TenantDomain is given, and
    # from the prior run's metadata on -FromResults; Standard otherwise. A
    # VIEW over the findings: it changes no verdict and no framework score.
    [ValidateSet('', 'Minimum', 'Standard', 'Hardened')]
    [string] $BaselineTier = '',

    # Standalone NIST SP 800-53 Rev 5 matrix (Markdown + XLSX), for clients
    # assessed against 800-53 who should not have to read their posture out of
    # a multi-framework report. Purely additive — every other framework the tool
    # cites is untouched, and this emits one extra document from the same run.
    # Implied by -AllFiles.
    [switch] $NISTMatrix,

    # System Security Plan against NIST SP 800-171 Rev 2 — the CMMC Level 2
    # baseline. All 110 requirements as a worked checklist: is it in place, what
    # proves it, how to close it, and what closing it will do to the business.
    # 41 requirements are evidenced from the tenant and endpoints; the other 69
    # are answered by the client in Config/ssp/<client>.psd1 and render as open
    # questions until they are. Markdown + HTML + XLSX. Implied by -AllFiles.
    [switch] $SSP,

    # HIPAA Security Rule readiness (45 CFR 164 Subpart C): every standard and
    # implementation specification, Required or Addressable, with what this
    # assessment evidenced for it and what needs documents, interviews or a
    # walkthrough. Not a risk analysis and not a compliance determination; the
    # report says so on page one. Markdown + HTML. Implied by -AllFiles.
    # Also writes the client-facing HIPAA report (<base>-hipaa-report.html):
    # what was verified in Microsoft 365, what needs attention, what could not
    # be checked, and the documentation checklist; a PDF of it with -Pdf. Not
    # written from a partial or quick run.
    [switch] $HIPAA,

    # Also write a PDF of the client-facing reports (the HIPAA report with
    # -HIPAA, the security configuration review with -SecurityReview), printed
    # by the Microsoft Edge (or Chrome) already on this computer, headless. When
    # no browser can print it, the run says so and the HTML prints to PDF from
    # any browser. Use with -HIPAA or -SecurityReview (or -AllFiles).
    [switch] $Pdf,

    # The client name printed on client-facing reports. Default: ClientName from
    # Config/clients.json for -TenantDomain, else the tenant domain.
    [ValidateLength(0, 120)]
    [string] $ClientName,

    # CISA BOD 25-01 required-configurations view: every Microsoft 365 policy
    # CISA lists as required (Config/bod-25-01-required.json), what this
    # assessment's checks found for it, what they do not check, and the
    # independent ScubaGear result beside it when -ScubaResultsPath is given.
    # A technical readiness view for government clients, not an attestation;
    # the report says so on page one. Markdown + HTML. Implied by -AllFiles.
    [switch] $BOD2501,

    # Explicit path to the SSP answers file. Without it, -SSP looks for
    # Config/ssp/<tenant-domain>.psd1 and renders the plan with every narrative
    # blank if there is none — which is a truthful "not answered yet", not a
    # failure.
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed in -SSPAnswers.' }
        if (-not (Test-Path -LiteralPath $_)) { throw "SSP answers file not found: $_" }
        return $true
    })]
    [string] $SSPAnswers,

    # Fillable client questionnaire (Markdown + HTML + best-effort PDF) for
    # the SSP requirements this run could not evidence itself. NOT implied by
    # -AllFiles: it is a document meant to go OUT to a client and be filled
    # in and returned, not a routine run artifact regenerated on every
    # assessment. See Import-TPSSPQuestionnaire.ps1 for the return half.
    [switch] $SSPQuestionnaire,

    # Restrict the questionnaire to one 800-171 family (e.g. '3.9' for
    # Personnel Security), so it can go to the person who actually owns that
    # domain instead of everyone getting all 110 requirements at once.
    [ValidateNotNullOrEmpty()]
    [string] $SSPQuestionnaireFamily,

    # Fillable client questionnaire for the controls.json controls this run
    # could not evaluate on its own — Get-TPAssessmentScope's
    # NoProgrammaticCheck (no automated test exists, or the check could not
    # reach a verdict) and CollectionIncomplete (data did not collect this
    # run) buckets. The controls.json counterpart
    # to -SSPQuestionnaire; a separate document because a controls.json
    # ControlId and a NIST 800-171 requirement id are different catalogs.
    # NOT implied by -AllFiles, for the same reason -SSPQuestionnaire isn't.
    # See Import-TPManualReviewQuestionnaire.ps1 for the return half.
    [switch] $ManualReviewQuestionnaire,

    # Restrict the manual-review questionnaire to one workload (e.g. 'SPO'),
    # so it can go to the person who actually owns that workload instead of
    # everyone getting every unassessed control across the tenant.
    [ValidateNotNullOrEmpty()]
    [string] $ManualReviewWorkload,

    # The physical and off-tenant review questionnaire: the Attested and Hybrid
    # controls of Config/nist-physical.json asked as questions, pre-filled from
    # Config/physical-review/<tenant>.psd1. Needs nothing from the scan, so it is
    # the same file New-TPPhysicalReviewQuestionnaire.ps1 writes offline. Never
    # scored. Not implied by -AllFiles, like the two questionnaires above. See
    # Import-TPPhysicalReviewQuestionnaire.ps1 for the return half.
    [switch] $PhysicalReviewQuestionnaire,

    # The NIST 800-53 Rev 5 improvement plan — what to do next, in what order,
    # and what it will cost. Ordered steps with the exact projected coverage
    # after each, the families each one moves, and what the change will break.
    # Single-framework by design: it names NIST and nothing else, because a
    # plan that hedges across four frameworks orders its steps for none of
    # them. Implied by -AllFiles.
    [switch] $ImprovementPlan,

    # The new-client onboarding report: an executive one-pager, what is working,
    # what needs attention, a 30/60/90-day plan built from the operational-impact
    # effort classes and the license gate, and the coming Microsoft changes when
    # Config/microsoft-changes.json exists. HTML + Markdown. Covers the whole
    # tenant, so it is refused on a partial (-ControlId) run. Implied by -AllFiles
    # (and then skipped, with a note, on a partial or quick run).
    [switch] $OnboardingReport,

    # Change impact: the open findings sorted into what can be fixed now, what
    # needs planning, and what could break accounts, naming the accounts the
    # run's data shows each risky change would affect (legacy-client sign-ins,
    # accounts with no MFA method, admins without a phishing-resistant method,
    # forwarding and SMTP AUTH mailboxes, users of non-compliant devices) and
    # the emergency-access accounts to exclude. HTML + Markdown
    # (<base>-change-impact.*). The view itself is always in the results JSON.
    # Implied by -AllFiles.
    [switch] $ChangeImpact,

    # Conditional Access checklist, the way Maester checks it: is each policy
    # Microsoft recommends in place and turned on, are the existing policies set
    # up safely (break-glass exclusions, sync accounts, deleted objects, unprotected
    # groups, exclusions with no fallback), and what Entra's What If evaluation
    # says for a sample of real accounts. Writes <base>-ca-checklist.html / .md
    # and, for each recommended policy that is missing, a report-only policy file
    # in <base>-ca-policies\ for an administrator to review and import (the tool
    # creates nothing). The view itself is always in the results JSON. Implied by
    # -AllFiles.
    [switch] $CAChecklist,

    # Skip the Conditional Access What If simulation (Microsoft's evaluate
    # action, the tool's one POST; see Lib/Invoke-TPCAWhatIf.ps1). The checklist's
    # simulation rows then read "Not assessed".
    [switch] $SkipCAWhatIf,

    # Intune and endpoint checklist, the way Maester checks it: Intune tenant
    # settings, iOS / Android / macOS compliance policies, the standard
    # protection ASR rules, Windows LAPS and Defender Antivirus values, each with
    # what to set when it is not met. Writes <base>-intune-checklist.html / .md;
    # the view itself is always in the results JSON. Implied by -AllFiles.
    [switch] $IntuneChecklist,

    # The client-facing security configuration review (<base>-security-review.html,
    # and a PDF with -Pdf): the Conditional Access and Intune checklists regrouped
    # into recommended next steps (with what to change), ready to turn on, in
    # place and not checked, in plain language with no policy names; accounts
    # are named only in its Account lifecycle section (display name and UPN).
    # Not written from a partial or quick run. Implied by -AllFiles (HTML).
    [switch] $SecurityReview,

    # Account lifecycle (joiner-mover-leaver): disabled accounts that still hold
    # a license, an admin role or mail forwarding, enabled members with no
    # sign-in in 35 days, and licenses and admin roles assigned directly to a
    # person. Writes <base>-account-lifecycle.html / .md; the view itself is
    # always in the results JSON (AccountLifecycle). Implied by -AllFiles.
    [switch] $AccountLifecycle,

    # The prospect snapshot: one printable page for a prospective client
    # (<base>-prospect-snapshot.html / .md): the tenant and run date, how
    # complete the evidence is (controls scored and not assessed, and why; the
    # maturity label, provisional when the evidence is incomplete), the top five
    # open findings with their business risk, what the run did not assess, and
    # the contact and offer from the profile. Names no account. A view: no
    # finding, no score. Covers the whole tenant, so it is refused on a partial
    # (-ControlId) run. Implied by -AllFiles (and then skipped, with a note, on a
    # partial or quick run). See New-TPProspectSnapshot.ps1 to build one from a
    # saved results file.
    [switch] $ProspectSnapshot,

    # Group hygiene: Entra ID groups whose names do not match the client's
    # naming convention (Config/group-naming/<tenant-domain>.json; none
    # configured judges nothing), likely duplicate groups for review (same name
    # once case and punctuation are ignored, names one or two edits apart,
    # identical members) and Entra ID's own group naming policy as read. Also
    # reads each group's members (one request or more per group), which a run
    # without it or -AllFiles skips. Writes <base>-group-hygiene.html / .md;
    # the view itself is always in the results JSON (GroupHygiene). Implied by
    # -AllFiles. Suggests renames and merges; performs none.
    [switch] $GroupHygiene,

    # Proof of fix: after this run, compare it with an earlier results file of the
    # SAME tenant and write a remediation certificate (<tenant>-proof-<time>.html
    # and .md) listing, for each control this run covered, the state before and
    # after and whether it was resolved. The natural pairing is a -ControlId
    # re-check after fixing. The file is checked before anything signs in; a
    # different tenant or an older run is refused. See New-TPRemediationProof.ps1
    # to build one from two saved files.
    [ValidateScript({
        if ([string]::IsNullOrEmpty($_)) { return $true }
        if ($_ -match '\.\.[\\/]') { throw "Path traversal not allowed in ProofAgainst." }
        if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "ProofAgainst file not found: $_" }
        return $true
    })]
    [string] $ProofAgainst,

    # The distribution-list scan. Signs in to Exchange Online ONLY (no Graph, Purview, Teams or
    # SharePoint), lists every distribution list with its members, settings and who can reach it
    # (including the tenant-wide filtering bypasses that let mail past spam filtering), compares
    # each setting with a cited recommendation, and writes <tenant>-<time>-distribution-lists.txt
    # and .csv for an administrator to harden the lists. READ-ONLY: it never creates, adds,
    # removes or changes a user, group, rule or setting; the commands in the worksheet are text a
    # human runs. Every other area is not assessed and the worksheet says so. Reuses -UserPrincipalName,
    # -TenantDomain, and the app-only parameters; -OutputPath applies. Not implied by -AllFiles.
    # Forwards to Start-TPDistributionListScan.ps1, which is the command to use.
    [switch] $DistributionListsOnly,

    # Members read per list in the distribution-list scan. A larger list is reported as "more than N",
    # never as complete.
    [ValidateRange(1, 50000)]
    [int] $MaxMembersPerList = 500,

    # Lists read in one distribution-list scan; a tenant with more is reported as truncated.
    [ValidateRange(1, 100000)]
    [int] $MaxLists = 5000,

    [switch] $WhatIfConnections,

    # GDAP batch mode establishes ONE Graph/EXO/Teams/IPPS session meant to be
    # reused across every client in Config/clients.json (see
    # Connect-TPServices.ps1's reuseGraphContext / reuseExoSession logic).
    # This orchestrator's own finally block otherwise always calls
    # Disconnect-TPServices, tearing the shared session down after EVERY
    # client — the next client's Connect-MgGraph then has to reconnect with
    # no -TenantId and can silently land back in the operator's home tenant.
    # Pass -KeepSession to skip the disconnect and leave the shared session
    # intact for the next client. Invoke-TPBatchAssessment.ps1 passes it on
    # every client and disconnects the per-client Exchange, Security &
    # Compliance and Teams sessions itself; it closes Graph after the loop.
    [switch] $KeepSession,

    # Launch the local web GUI instead of running a scan in the terminal.
    # The GUI is a local Pode-backed server (loopback only, never exposed
    # to the network) that lists past runs and shows their reports in a
    # browser. It is a viewer: it starts no scan and signs in to nothing; an
    # assessment is run from the command line. See Lib/Start-TPWebServer.ps1
    # and Web/. No tenant data leaves the workstation. Forwards to
    # Start-TPWebViewer.ps1 (-WebPort becomes -Port), which is the command to use.
    [switch] $Web,

    # Port for the -Web GUI loopback server. Default avoids common collisions.
    [ValidateRange(1024, 65535)]
    [int] $WebPort = 8765,

    # ── Control selection (a partial run) ───────────────────────────────────
    # Assess only the controls whose ControlId matches one of these wildcard
    # patterns (-like, case-insensitive), e.g. -ControlId EXO-1.6 to re-check
    # one fix, 'AAD-*' for a workload, or AAD-1.2,AAD-1.3,'SPO-5.*'. Only the
    # evaluators of those controls run, only the collectors they read, and only
    # the services those collectors need are signed in to (Graph always: the
    # license profile and tenant metadata come from it). A pattern that matches
    # nothing, or a selection left empty by -ExcludeControlId, stops the run
    # (exit 4) before any sign-in. Every report says the run was partial; the
    # controls not selected are "not assessed: not selected", never a pass.
    # The pattern rule is Get-TPControlIdPatternRule (Lib/Resolve-TPControlSelection.ps1);
    # a parameter attribute binds before any module loads, so this is a copy
    # TP.ControlSelection.Tests.ps1 pins equal. Options = None: case-sensitive,
    # so the Kelvin sign is not a letter.
    [ValidatePattern('\A[A-Za-z0-9.*?-]{1,40}\z', Options = 'None')]
    [string[]] $ControlId,

    # Controls to leave out of the run, by the same wildcard rule. With no
    # -ControlId, every control except these is assessed.
    [ValidatePattern('\A[A-Za-z0-9.*?-]{1,40}\z', Options = 'None')]
    [string[]] $ExcludeControlId,

    # ── Quick scan mode ──────────────────────────────────────────────────────
    # Only evaluate Critical + High controls. Skips Medium / Low / Informational
    # evaluators entirely. Designed for live demos and sanity checks; finishes
    # in under a minute on most tenants instead of ~10 min for the full sweep.
    [switch] $Quick,

    # ── Automation-friendly threshold exit codes ────────────────────────────
    # Non-zero exit on failure threshold. Default 0 = disabled (preserves the
    # existing exit-code spec). When any of these fires, the run still produces
    # all artifacts; the non-zero exit is purely a signal for cron / Task
    # Scheduler / CI integrations to take action (email IT, file a ticket).
    #   10 = critical-gap threshold breached
    #   11 = high-gap threshold breached
    #   12 = score below threshold
    [ValidateRange(0, 999)]
    [int] $FailOnCritical = 0,

    [ValidateRange(0, 999)]
    [int] $FailOnHigh     = 0,

    [ValidateRange(0, 100)]
    [int] $FailOnScoreBelow = 0
)

# OWASP ASVS V16.4.1 — strict mode at the entry point so the orchestrator
# uses the same semantics as the module body (uninitialized variable access,
# property access on $null, indexing past array end all throw).
Set-StrictMode -Version Latest

# v4.6.4 CRITICAL FIX: pre-initialize exit-code vars so StrictMode reads at end
# (lines 570 + 586) never throw VariableIsUndefined on the success path. Without
# this every successful run crashes with a stack trace AFTER the report is
# written but BEFORE `exit 0` lands → callers see exit code 1.
$script:TPFatalExitCode     = $null
$script:TPSuccessExitCode   = $null
$script:TPThresholdExitCode = $null

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

# The start-up steps every entry script shares (Lib/Initialize-TPEntryPoint.ps1),
# dot-sourced before the module import. Initialize-TPEntryProcess enforces TLS 1.2+
# (OWASP ASVS V11.2.2 / OSSTMM DN5) and disables the WAM broker before any module
# loads (it otherwise fails with a RuntimeBroker NullReferenceException).
. (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryPoint.ps1')
Initialize-TPEntryProcess

# ── Separate workflows: -Web, -RegisterApp, -DistributionListsOnly ──────────
# Each is its own entry script: Start-TPWebViewer.ps1, Register-TPAssessmentApp.ps1
# and Start-TPDistributionListScan.ps1. The switches stay so existing commands and
# scheduled tasks keep working: they forward here, before anything else runs, with
# the parameters that script takes (the others were never used by that workflow).
# -Web wins over -RegisterApp, and -RegisterApp over -DistributionListsOnly, the
# order the branches always had. -ManagedIdentity and a control selection are
# still refused with exit 4, as before.
$forwardTo = $null
if ($Web) {
    $forwardTo = @{
        Script = 'Start-TPWebViewer.ps1'
        Map    = [ordered]@{ WebPort = 'Port'; OutputPath = 'OutputPath'; Profile = 'Profile' }
        MI     = '-Web starts the report viewer, which signs in to nothing.'
        Sel    = '-Web starts the report viewer, which assesses nothing; -ControlId applies to a command-line run.'
    }
} elseif ($RegisterApp) {
    $forwardTo = @{
        Script = 'Register-TPAssessmentApp.ps1'
        Map    = [ordered]@{ TenantDomain = 'TenantDomain'; GrantConsent = 'GrantConsent'; ClientsFile = 'ClientsFile'; Profile = 'Profile' }
        MI     = '-RegisterApp creates a certificate app; a managed identity needs none.'
        Sel    = '-RegisterApp onboards a tenant and assesses nothing.'
    }
} elseif ($DistributionListsOnly) {
    $forwardTo = @{
        Script = 'Start-TPDistributionListScan.ps1'
        Map    = [ordered]@{
            TenantDomain = 'TenantDomain'; UserPrincipalName = 'UserPrincipalName'; AppId = 'AppId'; TenantId = 'TenantId'
            CertificateThumbprint = 'CertificateThumbprint'; OrganizationDomain = 'OrganizationDomain'; ClientsFile = 'ClientsFile'
            OutputPath = 'OutputPath'; MaxMembersPerList = 'MaxMembersPerList'; MaxLists = 'MaxLists'; KeepSession = 'KeepSession'; Profile = 'Profile'
        }
        MI     = '-DistributionListsOnly signs in on its own path, which has no managed-identity sign-in yet.'
        Sel    = '-DistributionListsOnly runs the distribution-list scan, which has its own DL-* checks.'
    }
}
if ($forwardTo) {
    $fwdRefused = @(
        if ($ManagedIdentity) { "-ManagedIdentity: $($forwardTo.MI)" }
        if ($ControlId -or $ExcludeControlId) { "-ControlId / -ExcludeControlId: $($forwardTo.Sel)" }
    )
    if ($fwdRefused.Count -gt 0) {
        foreach ($r in $fwdRefused) { Write-Host "  [!] $r" -ForegroundColor Red }
        Write-Host "      Nothing was run." -ForegroundColor Red
        exit 4
    }
    $fwdParams = @{}
    foreach ($name in $forwardTo.Map.Keys) {
        if ($PSBoundParameters.ContainsKey($name)) { $fwdParams[$forwardTo.Map[$name]] = $PSBoundParameters[$name] }
    }
    & (Join-Path $scriptDir $forwardTo.Script) @fwdParams
    exit $LASTEXITCODE
}

# ── Pre-banner version probe ─────────────────────────────────────────────────
# Read ModuleVersion from the manifest BEFORE the module is imported so the
# banner version stays in lockstep with the .psd1 / .psm1 single source of
# truth. Falls back to 'unknown' if the manifest can't be parsed — the import
# step below will then fail loudly and exit anyway.
$script:TPAssessmentVersion = 'unknown'
try {
    $manifestData = Import-PowerShellDataFile -LiteralPath (Join-Path $scriptDir 'TenantPosture.psd1') -ErrorAction Stop
    if ($manifestData.ModuleVersion) { $script:TPAssessmentVersion = [string]$manifestData.ModuleVersion }
} catch { }

# ── Banner ────────────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host " TenantPosture v$($script:TPAssessmentVersion) — Read-Only M365 Security Assessment" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host ""

# ── Output path ───────────────────────────────────────────────────────────────
# OWASP A01 / ASVS V12.3.1 — reject ..[/\\] path-traversal sequences before any
# file operation. Also ensure the resolved path stays under the script directory
# unless an absolute path was explicitly provided by the operator.
$OutputPath = Resolve-TPEntryOutputPath -Path $OutputPath -ScriptDir $scriptDir
# Resolve to absolute path. $resolvedOutput is intentionally retained as the
# forward-declaration anchor for the security invariant in
# Testing/TP.Security.Tests.ps1:106-110, which enforces that any future
# auto-open / publish path-bounds check MUST take the form
# $path.StartsWith($resolvedOutput). v4.11.1 first tried to remove this as
# dead code; the security test caught that the variable IS a documented test
# anchor, not dead. Leaving the GetFullPath call (validates path format —
# throws on invalid syntax) and the variable for the test to match.
$resolvedOutput = [System.IO.Path]::GetFullPath($OutputPath)
# Suppression: PSScriptAnalyzer flags this as unused. Documented above —
# it's a security-test anchor, not dead code. Remove when an actual
# StartsWith bounds check on $resolvedOutput exists at a use site.
$null = $resolvedOutput

# ── Import module ─────────────────────────────────────────────────────────────
Write-Host "[-] Loading TenantPosture module..." -ForegroundColor Cyan
# The profile name is resolved by the one resolver the module itself uses, BEFORE the
# import (Test-TPEntryProfile): a name that is not a profile is fatal (exit 4), never a
# quiet fallback to the neutral defaults, which would run a different practice than the
# one asked for.
. (Join-Path $scriptDir 'Lib' 'Resolve-TPProfilePath.ps1')
$profileCheck = Test-TPEntryProfile -ScriptDir $scriptDir -Profile $Profile
if (-not $profileCheck.Ok) {
    Write-Host "  [!] $($profileCheck.Message)" -ForegroundColor Red
    exit 4
}
# The clients file is checked here too, before anything connects. A file named with -ClientsFile that
# is missing or unreadable is fatal (exit 4); the default Config/clients.json is allowed to be absent
# (a first run has none), but one that exists and cannot be read is said so, not skipped.
. (Join-Path $scriptDir 'Lib' 'Get-TPClientRecord.ps1')
$clientsPath = if ($ClientsFile) { [System.IO.Path]::GetFullPath($ClientsFile) } else { Join-Path $scriptDir 'Config' 'clients.json' }
$clientLookup = $null
if ($ClientsFile -and -not $TenantDomain) {
    Write-Host "  [!] -ClientsFile is read together with -TenantDomain, which names the client; without it the file is not used." -ForegroundColor Yellow
}
if ($TenantDomain) {
    $clientLookup = Get-TPClientRecord -Path $clientsPath -TenantDomain $TenantDomain
    # A run needs the named file to be there. (Onboarding, which may name a file that does not exist
    # yet, is Register-TPAssessmentApp.ps1; -RegisterApp forwards there before this point.)
    if ($ClientsFile -and $clientLookup.Status -in @('Unreadable', 'NoFile')) {
        Write-Host "  [!] $($clientLookup.Message) Nothing was run." -ForegroundColor Red
        exit 4
    }
    if (-not $ClientsFile -and $clientLookup.Status -eq 'Unreadable') {
        Write-Host "  [!] $($clientLookup.Message) It is ignored for this run, so no declared EDR, awareness product or other client setting in it applies." -ForegroundColor Yellow
    }
}
try {
    # TP_PROFILE is set for the import and put back afterwards (Import-TPEntryModule).
    Import-TPEntryModule -ScriptDir $scriptDir -Profile $Profile
    Write-Host "  [+] Module loaded (v$($TPAssessmentVersion); profile $($TPBrand['ProfileName']))" -ForegroundColor Green
    # The results JSON holds tenant data and is written only where the signed-in
    # user, SYSTEM and Administrators alone can read it. A folder that cannot hold
    # that protection (an exFAT or FAT32 drive, some shares) is refused HERE, before
    # any sign-in: the 2026-10-15 live run on such a drive ended at the results
    # write, after six minutes of collection, with nothing written.
    # -WhatIfConnections writes nothing under -OutputPath, so an unprotectable
    # folder must not stop a connection diagnosis. (Onboarding, which writes
    # nothing there either, is Register-TPAssessmentApp.ps1 and never checks it.)
    if (-not $WhatIfConnections) {
        try { $null = Test-TPSensitiveOutputFolder -Path $OutputPath }
        catch { Write-Host "  [!] $($_.Exception.Message)" -ForegroundColor Red; exit 4 }
    }
    # The report's framework default comes from the profile; 'All' when it
    # sets none or an unknown value. Presentation only (see -Framework).
    if (-not $Framework) {
        $Framework = [string](Get-TPObjectField -Item $TPBrand -Key 'DefaultFramework' -Default 'All')
        if ($Framework -notin @('NIST','CIS','SCuBA','CMMC','EssentialEight','All')) {
            Write-Warning "Profile DefaultFramework '$Framework' is not NIST, CIS, SCuBA, CMMC, EssentialEight or All; using All."
            $Framework = 'All'
        }
    }
} catch {
    Write-Host "  [!] Module load failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# ── Managed identity (-ManagedIdentity) ─────────────────────────────────────
# One sign-in method per run. A managed identity takes no app ID, certificate,
# account or clients.json lookup, and Exchange needs the routing domain.
if ($ManagedIdentity) {
    $miConflicts = @(
        @{ On = [bool]($AppId -or $TenantId -or $CertificateThumbprint); Text = '-AppId, -TenantId and -CertificateThumbprint are certificate sign-in; a managed identity uses none of them.' }
        @{ On = [bool]$UserPrincipalName; Text = '-UserPrincipalName is interactive sign-in; a managed identity has no account.' }
        @{ On = [bool]$TenantDomain;      Text = '-TenantDomain looks up a certificate record in clients.json; a managed identity reaches only the tenant it lives in, so name that tenant with -OrganizationDomain.' }
        @{ On = [bool]$FromResults;       Text = '-FromResults republishes an earlier run and signs in to nothing.' }
        # -RegisterApp, -Web and -DistributionListsOnly are refused with -ManagedIdentity where they forward, near the top.
        @{ On = (-not ($OrganizationDomain -match '^[a-zA-Z0-9][a-zA-Z0-9-]*\.onmicrosoft\.com$')); Text = '-OrganizationDomain <tenant>.onmicrosoft.com is required: Exchange Online needs the routing domain to sign a managed identity in.' }
    )
    $miRefused = @($miConflicts | Where-Object { $_.On })
    if ($miRefused.Count -gt 0) {
        foreach ($c in $miRefused) { Write-Host "  [!] -ManagedIdentity: $($c.Text)" -ForegroundColor Red }
        Write-Host "      Nothing was run." -ForegroundColor Red
        exit 4
    }
}

# ── Control selection (-ControlId / -ExcludeControlId) ───────────────────────
# Resolved here, after the module loads and before anything signs in: a pattern
# that matches nothing, an empty selection or a combination that would hide
# results stops the run with exit 4 and nothing collected.
$controlSelection = $null
if ($ControlId -or $ExcludeControlId) {
    $selConflicts = @(
        @{ On = [bool]$Quick;                 Text = '-Quick drops evaluators by severity and -ControlId selects controls by ID; choose one.' }
        @{ On = [bool]$FromResults;           Text = '-FromResults republishes what an earlier run assessed; selecting controls there would hide results that run produced. Re-run against the tenant with -ControlId instead.' }
        # -Web, -RegisterApp and -DistributionListsOnly are refused with a selection where they forward, near the top.
        @{ On = [bool]$DeviceResults;         Text = '-DeviceResults adds the DEV-* endpoint checks, which are not in Config/controls.json and cannot be selected; run the endpoint checks in a full assessment.' }
        @{ On = [bool]$SSPQuestionnaire;      Text = '-SSPQuestionnaire would ask the client about requirements this partial run did not evidence only because their controls were not selected.' }
        @{ On = [bool]$MonthlyReport;         Text = '-MonthlyReport is a whole-tenant client deliverable; a partial run cannot feed it.' }
        @{ On = [bool]$OnboardingReport;      Text = '-OnboardingReport is a first look at the whole tenant; a partial run cannot feed it. Run it on a full assessment.' }
        @{ On = [bool]$ProspectSnapshot;      Text = '-ProspectSnapshot is a first look at the whole tenant; a partial run cannot feed it. Run it on a full assessment.' }
    )
    $selRefused = @($selConflicts | Where-Object { $_.On })
    if ($selRefused.Count -gt 0) {
        foreach ($c in $selRefused) { Write-Host "  [!] -ControlId / -ExcludeControlId: $($c.Text)" -ForegroundColor Red }
        Write-Host "      Nothing was run." -ForegroundColor Red
        exit 4
    }
    try {
        $controlSelection = Resolve-TPControlSelection -Include $ControlId -Exclude $ExcludeControlId -IncludeSharePointShell:$IncludeSharePointShell
    } catch {
        Write-Host "  [!] Control selection could not be resolved: $($_.Exception.Message) Nothing was run." -ForegroundColor Red
        exit 4
    }
    if (-not $controlSelection.Valid) {
        foreach ($e in @($controlSelection.Errors)) { Write-Host "  [!] $e" -ForegroundColor Red }
        Write-Host "      Nothing was run." -ForegroundColor Red
        exit 4
    }
    $selIds = @($controlSelection.SelectedControlIds)
    $selList = if ($selIds.Count -le 20) { $selIds -join ', ' } else { "$((@($controlSelection.Workloads.Keys | ForEach-Object { "$_ $($controlSelection.Workloads[$_])" })) -join ', ')" }
    Write-Host ""
    Write-Host "[-] Partial run: $($controlSelection.SelectedCount) of $($controlSelection.TotalControls) controls selected: $selList" -ForegroundColor Yellow
    $selSvc = @($controlSelection.Services.Keys | Where-Object { $controlSelection.Services[$_] })
    Write-Host "      Evaluators: $(@($controlSelection.EvaluatorFunctions).Count); collectors: $(@($controlSelection.Collectors).Count); services: $($selSvc -join ', ')" -ForegroundColor DarkGray
    if ($controlSelection.Fallback) {
        foreach ($u in @($controlSelection.Undetermined)) { Write-Host "      [!] $($u.Function): $($u.Reason)" -ForegroundColor Yellow }
        Write-Host "      The data a selected evaluator reads could not be determined from the code, so every collector runs (never under-collect)." -ForegroundColor Yellow
    }
    Write-Host "      The other $($controlSelection.TotalControls - $controlSelection.SelectedCount) control(s) are not assessed in this run; the reports say so." -ForegroundColor DarkGray
}

# ── Proof of fix (-ProofAgainst): the earlier results file is read and checked
# here, before anything signs in, so a file that cannot serve as the "before"
# run stops the run (exit 4) instead of being found unusable after collection.
$proofBefore = $null
if ($ProofAgainst) {
    try {
        $proofBefore = Read-TPRunRecord -Path $ProofAgainst -Hash
    } catch {
        Write-Host "  [!] -ProofAgainst could not be read: $($_.Exception.Message) Nothing was run." -ForegroundColor Red
        exit 4
    }
    $pbMeta = Get-TPObjectField -Item $proofBefore -Key 'Metadata' -Default $null
    $pbWhy = ''
    if ($proofBefore.IsIncidentResponse) { $pbWhy = 'it is an incident-response output, not an assessment run' }
    elseif (-not [string](Get-TPObjectField -Item $pbMeta -Key 'TenantId' -Default '')) { $pbWhy = 'it records no TenantId, so it cannot be shown to be this tenant' }
    elseif ($null -eq (Get-TPRunRecordTime -Record $proofBefore)) { $pbWhy = 'it records no readable assessment time' }
    if ($pbWhy) {
        Write-Host "  [!] -ProofAgainst cannot be used: $pbWhy. Nothing was run." -ForegroundColor Red
        exit 4
    }
}

# -TenantDomain convenience: if the operator gave a domain but no explicit
# app-only credentials, look up a previously-onboarded record in clients.json
# and populate AppId / TenantId / CertificateThumbprint so the scan runs
# app-only with zero typed GUIDs.
$targetTenantId      = $null
$targetDelegatedOrg  = $null
if ($TenantDomain -and -not ($AppId -and $TenantId -and $CertificateThumbprint)) {
    $clientRec = if ($clientLookup -and $clientLookup.Status -eq 'Found') { $clientLookup.Record } else { $null }
    # The tenant this run must assess, its routing domain, and the app-only
    # sign-in an onboarded record gives (Resolve-TPClientSignIn, shared with the
    # distribution-list scan). Interactive sign-in otherwise lands on whatever
    # tenant the account belongs to, and nothing checked that it was the one asked for.
    $signIn = Resolve-TPClientSignIn -Record $clientRec -TenantDomain $TenantDomain
    $targetTenantId     = $signIn.TargetTenantId
    $targetDelegatedOrg = $signIn.DelegatedOrg
    if (-not $ThirdPartyEDR -and $clientRec -and $clientRec.PSObject.Properties['ThirdPartyEDR'] -and "$($clientRec.ThirdPartyEDR)") {
        $ThirdPartyEDR = [string]$clientRec.ThirdPartyEDR
    }
    if (-not $ThirdPartyAwareness -and $clientRec -and $clientRec.PSObject.Properties['ThirdPartyAwareness'] -and "$($clientRec.ThirdPartyAwareness)") {
        $ThirdPartyAwareness = [string]$clientRec.ThirdPartyAwareness
    }
    # A product name taken from the record is judged by the same rule as the parameter, now: Set-TPThirdPartyEdr
    # would otherwise reject it only after the whole assessment had run.
    foreach ($declared in @(@{ Name = 'ThirdPartyEDR'; Value = $ThirdPartyEDR }, @{ Name = 'ThirdPartyAwareness'; Value = $ThirdPartyAwareness })) {
        if ($declared.Value -and $declared.Value -cnotmatch (Get-TPProductNamePattern)) {
            Write-Host "  [!] $($declared.Name) '$($declared.Value)' in the client record for $TenantDomain is not a product name (letters, digits, spaces and . & ( ) + / - only, 2 to 60 characters). Nothing was run." -ForegroundColor Red
            exit 4
        }
    }
    if (-not $MonitoringAddress -and $clientRec -and $clientRec.PSObject.Properties['MonitoringAddresses'] -and @($clientRec.MonitoringAddresses).Count -gt 0) {
        $MonitoringAddress = @($clientRec.MonitoringAddresses | ForEach-Object { [string]$_ })
        $monitoringSource = 'clients.json'
    }
    if (-not $BaselineTier -and $clientRec -and $clientRec.PSObject.Properties['BaselineTier'] -and "$($clientRec.BaselineTier)" -in @('Minimum', 'Standard', 'Hardened')) {
        $BaselineTier = [string]$clientRec.BaselineTier
    }
    # Opt-in collectors declared on the client record (Collectors block): an
    # operator expectation that turns the collector on, never proof it works.
    if ($clientRec -and (Get-Command Get-TPClientCollectorFlags -ErrorAction SilentlyContinue)) {
        $clientCollectors = Get-TPClientCollectorFlags -ClientRecord $clientRec
        if ($clientCollectors['SharePointShell'] -and -not $IncludeSharePointShell) {
            $IncludeSharePointShell = $true
            Write-Host "  [i] SharePoint Online Management Shell enabled from clients.json (Collectors.SharePointShell)." -ForegroundColor DarkGray
        }
    }
    if ($signIn.AppOnly) {
        $AppId                 = $signIn.AppId
        $TenantId              = $signIn.TenantId
        $CertificateThumbprint = $signIn.CertificateThumbprint
        if (-not $OrganizationDomain -and $signIn.OrganizationDomain) { $OrganizationDomain = $signIn.OrganizationDomain }
        Write-Host "  [+] Using app-only auth for $TenantDomain (ClientId $AppId)" -ForegroundColor Green
    } else {
        Write-Host "  [i] $TenantDomain is not onboarded for app-only auth. Falling back to interactive." -ForegroundColor DarkGray
        Write-Host "      Onboard it once with:  .\Register-TPAssessmentApp.ps1 -TenantDomain $TenantDomain" -ForegroundColor DarkGray
    }
}

# MSP-wide default: EdrStack in the active profile (Config/profiles/<name>.psd1, else
# Config/branding.psd1) declares the third-party EDR every client runs unless
# -ThirdPartyEDR or the client's clients.json ThirdPartyEDR says otherwise. Declared,
# never verified: the Defender endpoint checks go out of the score, they are not passed.
# Read from $TPBrand, the profile the module loaded: a second read of branding.psd1 here
# ignored the profile and applied (or dropped) the wrong practice's declarations.
if (-not $ThirdPartyEDR) {
    $ThirdPartyEDR = Get-TPProfileDeclaration -Brand $TPBrand -Key EdrStack -Example 'Cortex XDR'
}
# Same rule for AwarenessStack: the phishing-simulation platform every client
# uses unless -ThirdPartyAwareness or clients.json ThirdPartyAwareness says
# otherwise. Declared, never verified: DEF-4.6 goes out of the score.
if (-not $ThirdPartyAwareness) {
    $ThirdPartyAwareness = Get-TPProfileDeclaration -Brand $TPBrand -Key AwarenessStack -Example 'KnowBe4'
}

# CWE-665 — full state reset between runs. Clear-TPFindings only resets the
# findings list; raw collected data, coverage, and exceptions persist in module
# scope. Two back-to-back single-tenant runs in the same pwsh session would
# inherit the prior tenant's RawData — any collector that errors mid-way leaves
# the stale key intact, so the new tenant's evaluators read the prior tenant's
# data and emit cross-tenant findings labeled with the new tenant's metadata.
# Match the contract in CLAUDE.md ("Clear-TPState must be called between batch
# clients") and the batch orchestrator (Invoke-TPBatchAssessment.ps1:216).
Clear-TPState

# The monitoring-address list, recorded as raw data AFTER the state reset so the
# alert-routing checks (DEF-3.4, EXO-3.3) can read it. Precedence: the parameter,
# the client's clients.json entry (already folded into $MonitoringAddress above),
# then the MSP-wide default in the active profile.
if (-not (Get-Variable -Name monitoringSource -ErrorAction SilentlyContinue)) { $monitoringSource = '' }
if ($MonitoringAddress -and -not $monitoringSource) { $monitoringSource = 'parameter' }
if (-not $MonitoringAddress) {
    $fromProfile = @(@(Get-TPObjectField -Item $TPBrand -Key 'MonitoringAddresses' -Default @()) |
        Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { ([string]$_).Trim() })
    if ($fromProfile.Count -gt 0) {
        $MonitoringAddress = $fromProfile
        $monitoringSource = "profile $($TPBrand['ProfileName'])"
    }
}
$monitoringSet = @(Set-TPMonitoringAddresses -Addresses $MonitoringAddress -Source $monitoringSource)

# OWASP ASVS V7.3.2 — wrap the entire run in try/finally so service sessions
# always disconnect, even if a collector / evaluator / publisher throws.
# $skipCollection is read by the finally block, so it must exist before any early
# exit (a failed prerequisite check) would otherwise run the finally with it unset.
$skipCollection = $false
# What each phase hands the next (Lib/Invoke-TP*Phase.ps1); read by the catch below
# for an exit code a phase chose before it threw.
$run = [ordered]@{}
try {

# ── The run, in four phases ──────────────────────────────────────────────────
# Each phase is a module function in Lib/ (connect, collect, evaluate, publish;
# the prerequisite check and the -FromResults source beside them). Its inputs are
# its parameters, filled by name from this script's variables by
# Get-TPPhaseArgument, which throws if a variable a phase declares is missing.
# What a later step reads comes back in $run, never through script scope. The
# phases return nothing, so any pipeline output reaches the caller as before.
Test-TPAssessmentPrerequisite -NonInteractive:$NonInteractive

# Set by the connect phase on a live run; read by the publish phase either way.
$baselinePlan = $null

# ── FromResults mode — skip collection, just republish ───────────────────────
if ($FromResults -and (Test-Path -LiteralPath $FromResults)) {
    $phaseArgs = Get-TPPhaseArgument -Command 'Import-TPReplayedRun' -Variable (Get-Variable)
    Import-TPReplayedRun @phaseArgs -Result $run
    $skipCollection = $true
} else {
    $skipCollection = $false
}

if (-not $skipCollection) {
    $phaseArgs = Get-TPPhaseArgument -Command 'Invoke-TPConnectPhase' -Variable (Get-Variable)
    Invoke-TPConnectPhase @phaseArgs -Result $run
    # -WhatIfConnections: the connections were printed; nothing is collected.
    if ($run.Contains('Stop')) { return }
    $conn         = $run['Conn']
    $baselinePlan = $run['BaselinePlan']

    $phaseArgs = Get-TPPhaseArgument -Command 'Invoke-TPCollectPhase' -Variable (Get-Variable)
    Invoke-TPCollectPhase @phaseArgs

    $phaseArgs = Get-TPPhaseArgument -Command 'Invoke-TPEvaluatePhase' -Variable (Get-Variable)
    Invoke-TPEvaluatePhase @phaseArgs -Result $run
}
$conn           = $run['Conn']
$findings       = $run['Findings']
$reportMetadata = $run['ReportMetadata']
$baseName       = $run['BaseName']

$phaseArgs = Get-TPPhaseArgument -Command 'Invoke-TPPublishPhase' -Variable (Get-Variable)
Invoke-TPPublishPhase @phaseArgs

# ── Summary ──────────────────────────────────────────────────────────────────
# Error state is surfaced explicitly so an operator sees collector-failure
# counts as a distinct bucket from Gap (a real posture issue).
#
# v4.10.1: counts now pulled from $reportMetadata['Maturity'] when available
# (single source of truth with the maturity badge and CI thresholds). The
# Maturity helper computed Sat/Partial/Gap/NA/Error in one pass at line 583;
# re-deriving them here with 5x Where-Object was wasted work AND meant a
# future change to the counter rule (e.g., excluding Error from Gap counts)
# would silently split into two answers. Falls back to one canonical
# Get-TPCoverageScore call when Maturity is unavailable (helper threw, or
# a -FromResults baseline pre-dating v4.10.1) — banner always renders.
$s = if ($reportMetadata.Contains('Maturity') -and $reportMetadata['Maturity']) {
    $m = $reportMetadata['Maturity']
    @{
        Satisfied = $m.Satisfied
        Partial   = $m.Partial
        Gap       = $m.Gap
        NA        = $m.NotApplicable
        Error     = $m.ErrorFindings
    }
} else {
    $cov = Get-TPCoverageScore -Findings $findings -ErrorHandling 'Gap'
    @{
        Satisfied = $cov.Satisfied
        Partial   = $cov.Partial
        Gap       = $cov.Gap
        NA        = $cov.NA
        Error     = $cov.Error
    }
}

# Footer version + control count read at runtime so a stale hardcoded value
# never ships in the operator output. Falls back to the count of findings the
# evaluators actually emitted this run rather than guessing at "total controls
# defined in controls.json" which can drift from baseline coverage.
$footerVer    = if ($TPAssessmentVersion)   { $TPAssessmentVersion }   else { $script:TPAssessmentVersion }
# Controls, not findings: DNS and the named-object checks report once per
# domain or object, so the finding count (249 on a live tenant) is larger than
# the per-control counts above (239), which never added up to "Total".
$footerCount  = [int]$s.Satisfied + [int]$s.Partial + [int]$s.Gap + [int]$s.NA + [int]$s.Error

Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host " Assessment Complete (v$footerVer)"                                  -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  Satisfied      $($s.Satisfied)"                                  -ForegroundColor Green
Write-Host "  Partial        $($s.Partial)"                                    -ForegroundColor Yellow
Write-Host "  Gap            $($s.Gap)"                                        -ForegroundColor Red
if ($s.Gap -gt 0) {
    try {
        $gs = Get-TPGapSummary -Findings $findings
        Write-Host "                 = $($gs.DistinctDeficiencies) distinct requirement(s) + $(@($gs.NamedViews).Count) named-object view(s) of a control that already reports the shortfall; $($gs.FoldedControls) more control(s) share a setting and are already counted once" -ForegroundColor DarkGray
    } catch { Write-Verbose "Gap summary skipped: $($_.Exception.Message)" }
}
Write-Host "  Not Applicable $($s.NA)"                                         -ForegroundColor DarkGray
if ($s.Error -gt 0) {
    Write-Host "  Error          $($s.Error) (collector failures — excluded from score)" -ForegroundColor Magenta
}
# Total is the control count from Get-TPAssessmentScope (#296), the number the
# HTML header prints. A finding count differs from it (DNS and named-object
# checks report once per domain or object), so it is labeled as findings.
$m = if ($reportMetadata.Contains('Maturity')) { $reportMetadata['Maturity'] } else { $null }
$totalControls = if ($m -and $m.Contains('Total')) { [int]$m['Total'] } else { $footerCount }
Write-Host "  Total          $totalControls controls"                          -ForegroundColor White
if ($findings.Count -ne $totalControls) {
    Write-Host "                 $($findings.Count) findings (some controls report once per domain or object)" -ForegroundColor DarkGray
}
Write-Host "  Output         $OutputPath"                                      -ForegroundColor White
$selNotice = Format-TPControlSelectionNotice -Selection (Get-TPObjectField -Item $reportMetadata -Key 'ControlSelection' -Default $null)
if ($selNotice) { Write-Host "  $selNotice" -ForegroundColor Yellow }
if ($reportMetadata.Contains('Maturity') -and $reportMetadata['Maturity']) {
    $m = $reportMetadata['Maturity']
    Write-Host "  Maturity       $($m.Label) (tier $($m.Tier)/5, score $($m.Score)/100)" -ForegroundColor Cyan
    # A provisional label is one some checks produced no verdict for: the
    # reason prints beside it, never only in the JSON.
    if ((Get-TPObjectField -Item $m -Key 'EvidenceComplete' -Default $true) -ne $true) {
        Write-Host "                 $(Get-TPObjectField -Item $m -Key 'Qualification' -Default 'Evidence incomplete.')" -ForegroundColor Yellow
    }
} elseif ($reportMetadata.Contains('MaturityError')) {
    Write-Host "  Maturity       unavailable ($($reportMetadata['MaturityError']))" -ForegroundColor Yellow
}
Write-Host ""

# ── Threshold exit codes (CI / automation) ────────────────────────────────────
# Opt-in policy gate (default 0 = disabled). Reads pre-computed counts from
# $reportMetadata['Maturity'] so the badge in the report and the threshold the
# CI fires on can never disagree — the older inline `Where-Object` re-derivation
# meant a future change to the maturity counter rule (e.g., excluding Error
# from Gap counts) would silently split into two answers.
#
# Threshold codes (10/11/12) land on $script:TPThresholdExitCode — a separate
# channel from $script:TPFatalExitCode (1=auth, 4=fatal). This preserves the
# disambiguation between "graceful policy breach, all reports on disk" and
# "orchestrator crashed mid-publish": the final exit-resolution block at the
# bottom of this script gives fatal precedence over threshold, threshold
# precedence over success.
#
# Fail-closed when Maturity is unavailable: ALL three FailOn flags emit the
# loud INOPERATIVE warning, not just FailOnScoreBelow. The earlier version
# silently defaulted gap counts to 0 when $mat was null, which silently let
# every FailOnCritical/FailOnHigh-gated tenant exit 0 if the Maturity helper
# ever threw. CI operators must get a loud signal when their gate is
# inoperative — silent fail-open is the worst possible failure mode for a
# policy enforcement check.
#
# Zero-findings runs (collection failed, all evaluators returned nothing) also
# skip the threshold check entirely — the run already exits 2 ("no findings"),
# and a derived "score=0" should not be re-interpreted as a posture failure.
# A baseline-tampered -FromResults with a "real" zero is still caught by the
# -FromResults + -FailOn* combination warning below.
if ($FailOnCritical -gt 0 -or $FailOnHigh -gt 0 -or $FailOnScoreBelow -gt 0) {

    # Warn loudly when -FromResults is combined with any -FailOn* — the gate
    # then evaluates against a baseline FILE, not the live tenant. A baseline
    # JSON with every State='Satisfied' would silently pass any CI gate. We
    # already reject -Quick + -FromResults the same way upstream.
    if ($skipCollection) {
        Write-Warning "-FailOnCritical / -FailOnHigh / -FailOnScoreBelow combined with -FromResults: CI gate is evaluated against the baseline JSON, not the live tenant. If the baseline file has been modified, the gate's verdict reflects the file — not current posture. Re-run against the live tenant for an authoritative gate."
    }

    $mat = if ($reportMetadata.Contains('Maturity')) { $reportMetadata['Maturity'] } else { $null }

    if ($findings.Count -eq 0) {
        Write-Warning "Threshold check skipped: 0 findings evaluated. The run will exit 2 ('no findings'); a zero-score derived from an empty findings stream would mislead a posture check."
    }
    elseif (-not $mat) {
        Write-Warning "Threshold check INOPERATIVE: Maturity classification unavailable, so CriticalGaps/HighGaps/Score cannot be read. Investigate the maturity warning above. The -FailOn* gate did NOT run for this assessment — do not treat a clean exit as policy compliance."
    }
    else {
        $critGaps = [int]$mat.CriticalGaps
        $highGaps = [int]$mat.HighGaps
        # The gate reads counts and a score computed over the scored controls only.
        # When some checks produced no verdict a clean exit covers less than it
        # looks like, so say so; the exit code itself is unchanged.
        if ((Get-TPObjectField -Item $mat -Key 'EvidenceComplete' -Default $true) -ne $true) {
            Write-Warning "Threshold check ran on incomplete evidence: $(Get-TPObjectField -Item $mat -Key 'Qualification' -Default 'some findings produced no verdict.') A clean exit here is not a verdict on the controls that were not scored."
        }

        if ($FailOnCritical -gt 0 -and $critGaps -ge $FailOnCritical) {
            Write-Host "[!] Threshold breached: $critGaps Critical gaps (limit $FailOnCritical) — exiting 10" -ForegroundColor Red
            $script:TPThresholdExitCode = 10
        }
        elseif ($FailOnHigh -gt 0 -and $highGaps -ge $FailOnHigh) {
            Write-Host "[!] Threshold breached: $highGaps High gaps (limit $FailOnHigh) — exiting 11" -ForegroundColor Red
            $script:TPThresholdExitCode = 11
        }
        elseif ($FailOnScoreBelow -gt 0) {
            if ($mat.Contains('Score') -and $null -ne $mat.Score) {
                $maturityScore = [int]$mat.Score
                if ($maturityScore -lt $FailOnScoreBelow) {
                    Write-Host "[!] Threshold breached: score $maturityScore < $FailOnScoreBelow — exiting 12" -ForegroundColor Red
                    $script:TPThresholdExitCode = 12
                }
            } else {
                Write-Warning "-FailOnScoreBelow $FailOnScoreBelow is set but Maturity.Score is missing/null — skipping. CI gate is INOPERATIVE for this run."
            }
        }
    }
}

# ── Exit-code spec (v4.6.3 P2) ────────────────────────────────────────────────
# CLAUDE.md declares: 0 success, 1 auth failure, 2 no findings, 3 partial
# collection, 4 fatal. Previously only exit 1 (module-load failure) was
# wired. This block computes the right code based on counters set above.
$collectorExceptions = @(Get-TPExceptions)
if ($findings.Count -eq 0) {
    $script:TPSuccessExitCode = 2
} elseif ($collectorExceptions.Count -gt 0) {
    # Partial collection: at least one collector raised, but some findings made it.
    $script:TPSuccessExitCode = 3
} else {
    $script:TPSuccessExitCode = 0
}

}
catch {
    # Outer fatal-error catch (v4.6.3 P2).
    # $script:TPFatalExitCode may have been pre-set by an earlier explicit
    # condition (auth failure = 1); otherwise fall through to 4 (fatal).
    # The connect phase records 1 in $run before it throws on an auth failure or a
    # tenant mismatch.
    if (-not $script:TPFatalExitCode -and $run.Contains('FatalExitCode')) { $script:TPFatalExitCode = [int]$run['FatalExitCode'] }
    if (-not $script:TPFatalExitCode) { $script:TPFatalExitCode = 4 }
    Write-Host ""
    Write-Host "[!] Assessment failed: $($_.Exception.Message)" -ForegroundColor Red
    if ($_.ScriptStackTrace) {
        Write-Host "    Stack: $($_.ScriptStackTrace)" -ForegroundColor DarkGray
    }
}
finally {
    # ── Disconnect on success or error ────────────────────────────────────────
    # -KeepSession (see param docs above) leaves a GDAP batch session intact
    # for the next client instead of tearing it down after every run.
    if (-not $skipCollection -and -not $KeepSession) {
        try { Disconnect-TPServices } catch { }
    }
}

# Resolve and emit the exit code (must be done OUTSIDE the try/catch/finally
# so the exit happens after the disconnect runs).
# Precedence: fatal (auth/crash) > threshold (policy gate) > success.
# Threshold only applies when no fatal error occurred — a crash that happens
# to leave a threshold value set must not masquerade as a graceful breach.
if ($script:TPFatalExitCode) {
    exit $script:TPFatalExitCode
}
if ($script:TPThresholdExitCode) {
    exit $script:TPThresholdExitCode
}
if ($null -ne $script:TPSuccessExitCode) {
    exit $script:TPSuccessExitCode
}
exit 0