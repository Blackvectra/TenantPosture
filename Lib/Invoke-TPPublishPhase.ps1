#Requires -Version 7.6
<#
.SYNOPSIS
    Invoke-TPPublishPhase.ps1 — TenantPosture
    Purpose: Phase 4 of an assessment: the maturity tier, the views (NRG baseline,
             change impact, checklists, account lifecycle, group hygiene, SCAP) and every report file.
.DESCRIPTION
    One phase of Invoke-TPAssessment.ps1. The code was moved here from the
    entry script unchanged except where noted inline; it reads its inputs from
    its parameters (filled by name from the entry script by Get-TPPhaseArgument)
    and writes what a later step needs into -Result, never into script scope.
    It returns nothing on purpose: any pipeline output passes through to the
    caller as it did when this code ran inline.
    Data keys: reads raw data and coverage through the views and publishers; sets none.
    Graph scopes / cmdlets: none (reads module state and files).
#>

function Invoke-TPPublishPhase {
    <#
    .SYNOPSIS
        Computes the maturity tier and the views, and writes the results JSON and every report the switches ask for.
    #>
    [CmdletBinding()]
    param(
        [string] $OutputPath,
        [string] $TenantDomain,
        [string] $ClientName,
        [string] $Framework,
        [string] $BaselineResults,
        [string] $BaselineTier,
        [string] $ScapResults,
        [string] $ScubaResultsPath,
        [switch] $JsonOnly,
        [switch] $AllFiles,
        [switch] $SkipReportSite,
        [switch] $NISTMatrix,
        [switch] $SSP,
        [string] $SSPAnswers,
        [switch] $SSPQuestionnaire,
        [string] $SSPQuestionnaireFamily,
        [switch] $HIPAA,
        [switch] $Pdf,
        [switch] $BOD2501,
        [switch] $ManualReviewQuestionnaire,
        [string] $ManualReviewWorkload,
        [switch] $PhysicalReviewQuestionnaire,
        [switch] $ImprovementPlan,
        [switch] $OnboardingReport,
        [switch] $ChangeImpact,
        [switch] $CAChecklist,
        [switch] $IntuneChecklist,
        [switch] $SecurityReview,
        [switch] $AccountLifecycle,
        [switch] $ProspectSnapshot,
        [switch] $GroupHygiene,
        [switch] $MonthlyReport,
        [string] $MonthlyDeltaPath,
        [string] $MonthlyPriorPath,
        $Conn,
        $Findings,
        $ReportMetadata,
        $BaseName,
        $BaselinePlan,
        $SkipCollection,
        $ClientLookup,
        $ProofBefore
    )

    # ── Maturity tier (roadmap F1) ──────────────────────────────────────────────
    # Derived from the final findings stream — recomputed every run including
    # -FromResults so the badge always reflects the current findings, not whatever
    # Maturity value (if any) the baseline JSON happened to carry. Result is
    # embedded in the metadata so publishers (HTML, JSON, Markdown, Playbook,
    # Delta) can render the same classification. Failure is logged + surfaced
    # via the summary banner so a missing badge doesn't slip past the operator.
    try {
        # Collection records (#298): an attempted collector that failed or came
        # back partial makes the tier provisional; a -Skip flag does not.
        $reportMetadata['Maturity'] = Get-TPMaturityTier -Findings $findings -Selection (Get-TPObjectField -Item $reportMetadata -Key 'ControlSelection' -Default $null) `
            -Coverage (Get-TPCoverage) -RawData (Get-TPRawData)
        # One set of totals (#296): the control counts every surface prints come
        # from Get-TPAssessmentScope, called with the arguments the HTML header
        # uses. The coverage helper's Total/NotApplicable count finding IDs that
        # are not baseline controls (DEV-* endpoint checks) and fold linked
        # controls, so they disagreed with the header; they are replaced here.
        $totalsScope = Get-TPAssessmentScope -Findings $findings `
            -LicenseProfile $(try { Get-TPTenantLicenseProfile } catch { $null }) `
            -QuickScan:([bool](Get-TPObjectField -Item $reportMetadata -Key 'QuickScan' -Default $false)) `
            -SelectedControls (Get-TPSelectedControlIds -Metadata $reportMetadata)
        if ($totalsScope -and $totalsScope.Available) {
            $reportMetadata['Maturity']['NotApplicable']  = $totalsScope.UnscoredControls
            $reportMetadata['Maturity']['Total']          = $totalsScope.TotalControls
        }
    } catch {
        Write-Warning "Maturity-tier classification failed: $($_.Exception.Message)"
        $reportMetadata['MaturityError'] = $_.Exception.Message
    }

    # ── NRG Security Baseline: a desired-state view over the findings ─────────────
    # Resolved after every verdict-changing step (evaluation, third-party EDR,
    # license gating) so it reads the same findings the report does. It creates
    # no finding and moves no score; a control with no verdict, a failed
    # collector, or stale evidence resolves NotVerified, never Satisfied.
    $baselineCompliance  = $null
    $baselineRegressions = $null
    $baselinePlanComparison = $null
    if (-not (Get-Variable -Name baselinePlan -ErrorAction SilentlyContinue)) { $baselinePlan = $null }
    if (-not $BaselineTier) {
        $priorTier = [string](Get-TPObjectField -Item $reportMetadata -Key 'TargetTier' -Default '')
        $BaselineTier = if ($skipCollection -and $priorTier -in @('Minimum', 'Standard', 'Hardened')) { $priorTier } else { 'Standard' }
    }
    if (Get-Command Get-TPBaselineCompliance -ErrorAction SilentlyContinue) {
        try {
            $baselineCompliance = Get-TPBaselineCompliance -Findings $findings -TargetTier $BaselineTier `
                -TenantDomain ([string](Get-TPObjectField -Item $reportMetadata -Key 'TenantDomain' -Default '')) `
                -QuickScan:([bool](Get-TPObjectField -Item $reportMetadata -Key 'QuickScan' -Default $false)) `
                -SelectedControls (Get-TPSelectedControlIds -Metadata $reportMetadata)
            $reportMetadata['BaselineVersion'] = $baselineCompliance.BaselineVersion
            $reportMetadata['TargetTier']      = $baselineCompliance.TargetTier
            # Regressions against the prior run, only under a comparable baseline
            # context; a version or tier change is stated, never read as decline.
            $priorBaseline = $null; $priorRunTime = ''
            if ($BaselineResults -and (Test-Path -LiteralPath $BaselineResults)) {
                try {
                    $priorJson = Get-Content -LiteralPath $BaselineResults -Raw -Encoding utf8 | ConvertFrom-Json -Depth 20
                    $priorBaseline = Get-TPObjectField -Item $priorJson -Key 'BaselineCompliance' -Default $null
                    $priorRunTime  = [string](Get-TPNestedProperty -Object $priorJson -Path 'Metadata.AssessmentTime' -Default '')
                } catch { Write-Warning "Prior results could not be read for baseline regressions: $($_.Exception.Message)" }
            }
            $baselineRegressions = Get-TPBaselineRegressions -Current $baselineCompliance -Prior $priorBaseline -PriorRunTime $priorRunTime
            if ($null -ne $baselinePlan -and (Get-Command Compare-TPBaselinePlan -ErrorAction SilentlyContinue)) {
                $baselinePlanComparison = Compare-TPBaselinePlan -Plan $baselinePlan -Compliance $baselineCompliance
            }
            $bs = $baselineCompliance.Summary
            Write-Host "  [i] NRG baseline v$($bs.BaselineVersion) ($($bs.TargetTier)): $($bs.RequiredControls) required — $($bs.Satisfied) satisfied, $($bs.Failed) failed, $($bs.NotVerified) not verified, $($bs.LicenseBlocked) license blocked, $($bs.ApprovedException) approved exception(s); effectiveness known for $($bs.EffectivenessEffective + $bs.EffectivenessIneffective) of $($bs.RequiredControls)" -ForegroundColor DarkGray
            $evc = Get-TPObjectField -Item $baselineCompliance -Key 'EvidenceCoverage' -Default $null
            $efc = Get-TPObjectField -Item $baselineCompliance -Key 'EffectivenessCoverage' -Default $null
            if ($null -ne $evc -and $null -ne $efc) {
                $gapText = (@($evc.Gaps.Keys | ForEach-Object { "$($evc.Gaps[$_]) $_" }) -join ', ')
                Write-Host "  [i] Evidence coverage: $($evc.Known) of $($evc.Applicable) applicable controls ($($evc.Percent)%)$(if ($evc.LicenseBlocked -gt 0) { ", $($evc.LicenseBlocked) license blocked" })$(if ($gapText) { "; gaps: $gapText" }). Effectiveness coverage: $($efc.Known) of $($efc.Required) ($($efc.Percent)%). Neither is the baseline score." -ForegroundColor DarkGray
            }
            if ($null -ne $baselinePlanComparison -and $baselinePlanComparison.Available) {
                $unexp = @($baselinePlanComparison.UnexpectedNotVerified)
                Write-Host "  [i] Plan vs run: $($baselinePlanComparison.Note)" -ForegroundColor DarkGray
                if ($unexp.Count -gt 0) { Write-Host "      Not expected: $(@($unexp | ForEach-Object { "$($_.ControlId) [$($_.Cause)]" }) -join ', ')" -ForegroundColor DarkYellow }
            }
            if ($baselineRegressions.Available -and @($baselineRegressions.Regressions).Count -gt 0) {
                $regCfg  = @($baselineRegressions.Regressions | Where-Object { $_.Kind -eq 'ConfigurationRegressed' })
                $regLost = @($baselineRegressions.Regressions | Where-Object { $_.Kind -eq 'EvidenceLost' })
                if ($regCfg.Count -gt 0)  { Write-Host "  [!] $($regCfg.Count) NRG baseline regression(s) since the prior run (configuration regressed): $(@($regCfg | ForEach-Object { $_.ControlId }) -join ', ')" -ForegroundColor Yellow }
                if ($regLost.Count -gt 0) { Write-Host "  [!] $($regLost.Count) required control(s) were satisfied last run and could not be verified this run (evidence lost, not necessarily drift): $(@($regLost | ForEach-Object { "$($_.ControlId) [$($_.CurrentCause)]" }) -join ', ')" -ForegroundColor DarkYellow }
            }
        } catch {
            Write-Warning "NRG baseline view failed: $($_.Exception.Message)"
            $reportMetadata['BaselineError'] = $_.Exception.Message
        }
    }

    # ── Change impact: what fixing each open item would break, and for whom ──────
    # A view over the findings and the raw data already read: Implement now / Needs
    # planning / Could break accounts, naming the accounts the run's data shows would
    # be affected. Computed on every run and written to the results JSON (the MCP
    # server's get_change_impact reads it); the report files need -ChangeImpact or
    # -AllFiles. It creates no finding and moves no score.
    $changeImpactView = $null
    if (Get-Command Get-TPChangeImpact -ErrorAction SilentlyContinue) {
        try {
            $changeImpactView = Get-TPChangeImpact -Findings $findings -Metadata $reportMetadata
            if ($changeImpactView.Available) {
                $ciSummary = $changeImpactView.Summary
                Write-Host "  [i] Change impact: $($ciSummary.ImplementNow) can go in now, $($ciSummary.NeedsPlanning) need planning, $($ciSummary.CouldBreakAccounts) could break accounts ($($ciSummary.AccountsNamed) account(s) named), $($ciSummary.LicenseDecision) need a license decision" -ForegroundColor DarkGray
            }
        } catch {
            Write-Warning "Change-impact view failed: $($_.Exception.Message)"
            $reportMetadata['ChangeImpactError'] = $_.Exception.Message
        }
    }

    # ── Conditional Access checklist (Maester's checks) ──────────────────────────
    # A view over the Conditional Access data already read: recommended policies,
    # policy hygiene and the What If simulation, with a report-only policy body for
    # every recommended policy that is missing. Written to the results JSON on every
    # run; the report files need -CAChecklist or -AllFiles. No finding, no score.
    $caChecklistView = $null
    if (Get-Command Get-TPCAChecklist -ErrorAction SilentlyContinue) {
        try {
            $eaForChecklist = try { Get-TPBaselineExceptions -TenantDomain ([string]$reportMetadata.TenantDomain) } catch { $null }
            $licForChecklist = try { Get-TPTenantLicenseProfile } catch { $null }
            $caChecklistView = Get-TPCAChecklist -EmergencyAccessRecord $eaForChecklist -LicenseProfile $licForChecklist
            if ($caChecklistView.Available) {
                $cc = $caChecklistView.Counts
                Write-Host "  [i] Conditional Access checklist: $($cc.Pass) passed, $($cc.Fail) not met, $($cc.Staged) report-only, $($cc.NotAssessed) not assessed; $(@($caChecklistView.Fixes).Count) report-only polic(ies) to import" -ForegroundColor DarkGray
            }
        } catch {
            Write-Warning "Conditional Access checklist failed: $($_.Exception.Message)"
            $reportMetadata['CAChecklistError'] = $_.Exception.Message
        }
    }

    # ── Intune and endpoint checklist (Maester's checks) ─────────────────────────
    $intuneChecklistView = $null
    if (Get-Command Get-TPIntuneChecklist -ErrorAction SilentlyContinue) {
        try {
            $intuneChecklistView = Get-TPIntuneChecklist
            if ($intuneChecklistView.Available) {
                $ic = $intuneChecklistView.Counts
                Write-Host "  [i] Intune checklist: $($ic.Pass) passed, $($ic.Fail) not met, $($ic.NotAssessed) not assessed, $($ic.NotApplicable) do not apply" -ForegroundColor DarkGray
            }
        } catch {
            Write-Warning "Intune checklist failed: $($_.Exception.Message)"
            $reportMetadata['IntuneChecklistError'] = $_.Exception.Message
        }
    }

    # ── Account lifecycle (leavers and direct access) ────────────────────────────
    # A view over the account, role, inventory and Exchange data already read. On
    # every run (both paths) into the results JSON; the files need -AccountLifecycle
    # or -AllFiles. No finding, no score. The model variable is
    # $accountLifecycleView: $accountLifecycle IS the -AccountLifecycle switch.
    $accountLifecycleView = $null
    if (Get-Command Get-TPAccountLifecycle -ErrorAction SilentlyContinue) {
        try {
            $accountLifecycleView = Get-TPAccountLifecycle
            if ($accountLifecycleView.Available) {
                $alc = $accountLifecycleView.Counts
                Write-Host "  [i] Account lifecycle: $($alc.Named) check(s) name accounts, $($alc.NoneFound) found none in what was read, $($alc.NotEstablished) not established, $($alc.NotRead) not read" -ForegroundColor DarkGray
            }
        } catch {
            Write-Warning "Account lifecycle view failed: $($_.Exception.Message)"
            $reportMetadata['AccountLifecycleError'] = $_.Exception.Message
        }
    }

    # ── Group hygiene (naming convention, likely duplicates) ─────────────────────
    # A view over the AAD-Groups and Group.Unified reads. On every run (both paths)
    # into the results JSON; the files need -GroupHygiene or -AllFiles. No finding,
    # no score. The convention file is looked up by the CONNECTED domain. The model
    # variable is $groupHygieneView: $groupHygiene IS the -GroupHygiene switch.
    $groupHygieneView = $null
    if (Get-Command Get-TPGroupHygiene -ErrorAction SilentlyContinue) {
        try {
            $groupNaming = Get-TPGroupNamingConvention -TenantDomain ([string]$reportMetadata.TenantDomain)
            if ($groupNaming.Error) { Write-Warning $groupNaming.Error }
            $groupHygieneView = Get-TPGroupHygiene -NamingConvention $groupNaming
            if ($groupHygieneView.Available) {
                $ghc = $groupHygieneView.Counts
                Write-Host "  [i] Group hygiene: $($groupHygieneView.Inventory.GroupCount) group(s) read; $($ghc.Named) section(s) name groups, $($ghc.NoneFound) found none in what was read, $($ghc.NotEstablished) not established, $($ghc.NotRead) not read, $($ghc.NotConfigured) not configured" -ForegroundColor DarkGray
            }
        } catch {
            Write-Warning "Group hygiene view failed: $($_.Exception.Message)"
            $reportMetadata['GroupHygieneError'] = $_.Exception.Message
        }
    }

    # ── SCAP results (endpoint STIG / CIS scans), a separate view ────────────────
    $scapView = $null
    if ($ScapResults -and (Get-Command Get-TPScapView -ErrorAction SilentlyContinue)) {
        try {
            $scapView = Get-TPScapView -Path ((Resolve-Path -LiteralPath $ScapResults).Path)
            if ($scapView.Available) {
                foreach ($sb in @($scapView.Benchmarks)) {
                    Write-Host "  [i] SCAP $($sb.Title): $($sb.HostsCurrent) of $($sb.HostsTotal) host(s) current; $($sb.Counts.Failing) rule(s) failing" -ForegroundColor DarkGray
                }
            } else {
                Write-Host "  [!] SCAP results not used: $($scapView.Note)" -ForegroundColor Yellow
            }
        } catch {
            Write-Warning "SCAP results view failed: $($_.Exception.Message)"
            $reportMetadata['ScapViewError'] = $_.Exception.Message
        }
    }

    # ── Publish reports ──────────────────────────────────────────────────────────
    Write-Host ""
    Write-Host "[-] Generating reports..." -ForegroundColor Cyan
    # One aligned line per file, named by its leaf; the folder is printed once.
    $reportFolder = @{ Shown = $false }   # read and set by Write-TPReportFile below
    function Write-TPReportFile {
        param([string] $Label, [string] $Path)
        if (-not $reportFolder.Shown) {
            Write-Host "  Folder: $(Split-Path -Path $Path -Parent)" -ForegroundColor DarkGray
            $reportFolder.Shown = $true
        }
        Write-Host ('  [+] {0,-34} {1}' -f $Label, (Split-Path -Path $Path -Leaf)) -ForegroundColor Green
    }

    $jsonPath = Join-Path $OutputPath "$baseName-results.json"
    # Capture the raw-data snapshot for drift detection on the NEXT run. The
    # delta publisher compares this snapshot against a future run's snapshot to
    # surface raw configuration changes (new CA policies, new admin assignments,
    # new OAuth apps, DMARC policy regression) — not just finding state changes.
    $rawDataSnapshot = if (Get-Command Get-TPRawData -ErrorAction SilentlyContinue) {
        Get-TPRawData
    } else { @{} }
    # TOCTOU fix (v4.6.3 P2): Set-TPSensitiveFileContent pre-creates the file
    # and applies the ACL BEFORE any tenant data is written. Previously the
    # file inherited the parent directory's permissions during Out-File and was
    # only restricted afterwards via Set-Acl — on a shared MSP workstation a
    # co-resident process polling the output dir could read tenant data in
    # that small window.
    $jsonPayload = @{
        Metadata    = $reportMetadata
        Findings    = $findings
        RawData     = $rawDataSnapshot
        Exceptions  = (Get-TPExceptions)
        Coverage    = (Get-TPCoverage)
        Connections = $conn
        # The NRG baseline is the integration contract for whatever consumes
        # these results later: per required control the observed state,
        # constraint, disposition, evidence timestamp and freshness, and
        # effectiveness, plus the regressions against the prior run.
        BaselineCompliance  = $baselineCompliance
        BaselineRegressions = $baselineRegressions
        BaselinePlan        = $baselinePlan
        BaselinePlanComparison = $baselinePlanComparison
        # Open findings sorted by what fixing them disturbs, with the accounts the
        # run's data shows each risky change would affect (UPN and display name only).
        ChangeImpact        = $changeImpactView
        # Maester's Conditional Access checks and the report-only policy bodies.
        CAChecklist         = $caChecklistView
        # Maester's Intune and endpoint checks.
        IntuneChecklist     = $intuneChecklistView
        # Leavers and direct access, naming accounts by display name and UPN.
        AccountLifecycle    = $accountLifecycleView
        # Group names against the client's convention and likely duplicate groups,
        # by display name and object id (no member is named).
        GroupHygiene        = $groupHygieneView
        # Imported SCAP (XCCDF) endpoint results: a separate view, never scored.
        ScapView            = $scapView
    } | ConvertTo-Json -Depth 12
    Set-TPSensitiveFileContent -Path $jsonPath -Content $jsonPayload
    Write-TPReportFile 'JSON' $jsonPath
    Write-Host "      Holds sensitive tenant inventory (CA policies, admin assignments, OAuth apps); access restricted to you and administrators." -ForegroundColor Yellow

    # Proof of fix: this run against the -ProofAgainst file, read back from the
    # results file just written so the certificate's hash is of the file on disk.
    if ($null -ne $proofBefore) {
        try {
            $proofAfter = Read-TPRunRecord -Path $jsonPath -Hash
            $proof = Get-TPRemediationProof -Before $proofBefore -After $proofAfter
            if ($proof.Available) {
                $proofFiles = Publish-TPRemediationProof -Proof $proof -OutputPath $OutputPath
                Write-TPReportFile 'Proof of fix (html)' $proofFiles.Html
                Write-TPReportFile 'Proof of fix (md)' $proofFiles.Markdown
                Write-Host "      $($proof.Headline)." -ForegroundColor Cyan
            } else {
                Write-Host "  [!] Proof of fix not written: $($proof.Note)" -ForegroundColor Yellow
            }
        } catch { Write-Warning "Proof of fix publish failed: $($_.Exception.Message)" }
    }

    if (-not $JsonOnly) {
        # ── Audit-finding fix (HIGH #2): every secondary report file gets the same
        #    ACL hardening as the JSON baseline. They all contain the same tenant
        #    inventory data (CA policies, admin UPNs, OAuth grants, DMARC records)
        #    rendered into a different format. Inherited permissions on a shared
        #    MSP workstation or synced OneDrive would otherwise make these world-
        #    readable. Set-TPSensitiveFileAcl is a no-op on non-Windows.
        # ── Build in-report downloads for the consolidated single-file report ────
        # The default profile writes only the HTML report + JSON. So the report
        # itself CARRIES the small text deliverables (remediation script, findings
        # CSV) as embedded <a download> data-URI buttons instead of scattering
        # sidecar files. Under -AllFiles these are ALSO written standalone.
        $reportAttachments = @()

        # Findings CSV — small, always embeddable.
        try {
            $csvText = @($findings | ForEach-Object {
                [pscustomobject][ordered]@{
                    ControlId = $_.ControlId
                    Severity  = $_.Severity
                    State     = $_.State
                    Category  = $_.Category
                    Title     = $_.Title
                }
            }) | ConvertTo-Csv -NoTypeInformation | Out-String
            if (-not [string]::IsNullOrWhiteSpace($csvText)) {
                $reportAttachments += @{ Label = 'Findings (CSV)'; FileName = "$baseName-findings.csv"; Mime = 'text/csv'; Content = $csvText }
            }
        } catch { Write-Warning "Findings CSV build failed: $($_.Exception.Message)" }

        # Remediation script — generate once; embed its content, and (under
        # -AllFiles) also leave it as a standalone .ps1. In the default profile the
        # sidecar file is removed after its content is captured for embedding.
        if (Get-Command Publish-TPRemediationScript -ErrorAction SilentlyContinue) {
            $rsPath = Join-Path $OutputPath "$baseName-remediation.ps1"
            try {
                Publish-TPRemediationScript -Metadata $reportMetadata -Findings $findings -OutputPath $rsPath
                $remContent = Get-Content -Raw -LiteralPath $rsPath -ErrorAction Stop
                if (-not [string]::IsNullOrWhiteSpace($remContent)) {
                    $reportAttachments += @{ Label = 'Remediation script (PowerShell)'; FileName = "$baseName-remediation.ps1"; Mime = 'text/plain'; Content = $remContent }
                }
                if ($AllFiles) {
                    Set-TPSensitiveFileAcl -Path $rsPath -ErrorAction SilentlyContinue
                    Write-TPReportFile 'Remediation' $rsPath
                } else {
                    # Consolidated profile: the content is embedded in the HTML —
                    # don't leave the sidecar file (and don't leave tenant data on
                    # disk unnecessarily).
                    Remove-Item -LiteralPath $rsPath -Force -ErrorAction SilentlyContinue
                }
            } catch { Write-Warning "Remediation publish failed: $($_.Exception.Message)" }
        }

        # HTML report (always in a non-JsonOnly run) — carries the embedded downloads.
        if (Get-Command Publish-TPAssessmentHTML -ErrorAction SilentlyContinue) {
            $htmlPath = Join-Path $OutputPath "$baseName-assessment.html"
            try {
                $fwSelection = if ($Framework -eq 'All') { @('CIS','SCuBA','NIST','CMMC') } else { @($Framework) }
                Publish-TPAssessmentHTML -Metadata $reportMetadata -Findings $findings -Connections $conn -OutputPath $htmlPath -Attachments $reportAttachments -Frameworks $fwSelection -BaselineRegressions $baselineRegressions -BaselinePlanComparison $baselinePlanComparison
                Write-TPReportFile 'HTML' $htmlPath
                Set-TPSensitiveFileAcl -Path $htmlPath -ErrorAction SilentlyContinue
            } catch {
                $stack = $_.ScriptStackTrace
                Write-Warning "HTML failed: $($_.Exception.Message)"
                Write-Warning "Stack: $stack"
            }
        }

        # ── Standalone sidecar deliverables (only with -AllFiles) ────────────────
        # Every file below contains the same tenant inventory (CA policies, admin
        # UPNs, OAuth grants, DMARC records) in a different format, so each gets the
        # same ACL hardening as the JSON baseline. Set-TPSensitiveFileAcl is a
        # no-op on non-Windows.
        if ($AllFiles) {
            # Markdown summary
            if (Get-Command Publish-TPAssessmentSummary -ErrorAction SilentlyContinue) {
                $mdPath = Join-Path $OutputPath "$baseName-assessment.md"
                try {
                    Publish-TPAssessmentSummary -Metadata $reportMetadata -Findings $findings -Connections $conn -OutputPath $mdPath -BaselineRegressions $baselineRegressions -BaselinePlanComparison $baselinePlanComparison
                    Write-TPReportFile 'Markdown' $mdPath
                    Set-TPSensitiveFileAcl -Path $mdPath -ErrorAction SilentlyContinue
                } catch { Write-Warning "Markdown publish failed: $($_.Exception.Message)" }
            }

            # Remediation playbook + executive summary
            if (Get-Command Publish-TPRemediationPlaybook -ErrorAction SilentlyContinue) {
                $pbPath     = Join-Path $OutputPath "$baseName-playbook.md"
                $execPath   = Join-Path $OutputPath "$baseName-executive.md"
                $pbHtmlPath = Join-Path $OutputPath "$baseName-playbook.html"
                try {
                    Publish-TPRemediationPlaybook `
                        -Metadata $reportMetadata `
                        -Findings $findings `
                        -Connections $conn `
                        -OutputPath $pbPath `
                        -ExecutivePath $execPath `
                        -HtmlOutputPath $pbHtmlPath
                    Write-TPReportFile 'Playbook (md)' $pbPath
                    Write-TPReportFile 'Playbook (html)' $pbHtmlPath
                    Write-TPReportFile 'Executive' $execPath
                    Set-TPSensitiveFileAcl -Path $pbPath     -ErrorAction SilentlyContinue
                    Set-TPSensitiveFileAcl -Path $execPath   -ErrorAction SilentlyContinue
                    Set-TPSensitiveFileAcl -Path $pbHtmlPath -ErrorAction SilentlyContinue
                } catch { Write-Warning "Playbook publish failed: $($_.Exception.Message)" }
            }

            # XLSX compliance matrix
            if (Get-Command Publish-TPComplianceMatrix -ErrorAction SilentlyContinue) {
                $xlsxPath = Join-Path $OutputPath "$baseName-compliance-matrix.xlsx"
                try {
                    Publish-TPComplianceMatrix -Metadata $reportMetadata -Findings $findings -OutputPath $xlsxPath
                    Write-TPReportFile 'XLSX matrix' $xlsxPath
                    Set-TPSensitiveFileAcl -Path $xlsxPath -ErrorAction SilentlyContinue
                } catch { Write-Warning "XLSX publish failed: $($_.Exception.Message)" }
            }
        }

        # Standalone NIST 800-53 Rev 5 matrix. Separate from -AllFiles so an
        # 800-53 client can be served without generating every other sidecar, and
        # implied by -AllFiles so the consolidated profile stays a superset.
        if (($NISTMatrix -or $AllFiles) -and (Get-Command Publish-TPNISTMatrix -ErrorAction SilentlyContinue)) {
            $nistPath = Join-Path $OutputPath "$baseName-nist-800-53-matrix.md"
            try {
                Publish-TPNISTMatrix -Metadata $reportMetadata -Findings $findings -OutputPath $nistPath
                Write-TPReportFile 'NIST matrix (md)' $nistPath
                Set-TPSensitiveFileAcl -Path $nistPath -ErrorAction SilentlyContinue
                # The HTML and XLSX sidecars carry the same findings as the
                # Markdown and get the same file restriction.
                foreach ($ext in '.html', '.xlsx') {
                    $side = [System.IO.Path]::ChangeExtension($nistPath, $ext)
                    if (Test-Path -LiteralPath $side) {
                        Write-TPReportFile "NIST matrix ($($ext.TrimStart('.')))" $side
                        Set-TPSensitiveFileAcl -Path $side -ErrorAction SilentlyContinue
                    }
                }
            } catch { Write-Warning "NIST matrix publish failed: $($_.Exception.Message)" }
        }

        # System Security Plan (NIST SP 800-171 Rev 2 / CMMC Level 2). Same shape as
        # the NIST matrix above: its own switch so a defense-contractor client can
        # be served without every other sidecar, and implied by -AllFiles.
        if (($SSP -or $AllFiles) -and (Get-Command Publish-TPSSP -ErrorAction SilentlyContinue)) {
            $sspPath = Join-Path $OutputPath "$baseName-ssp-800-171.md"
            try {
                # Prefer the operator-supplied -TenantDomain when given. Under GDAP
                # batch mode, $reportMetadata.TenantDomain is derived by
                # Connect-TPServices from the SIGNED-IN ACCOUNT's UPN, which is
                # the MSP's own domain, not the client's — looking the answers
                # file up by that value attaches the MSP's own SSP narratives to
                # every client. -TenantDomain is the client the operator actually
                # asked to assess and is unambiguous whenever it is supplied.
                # NOTE: Invoke-TPBatchAssessment.ps1 does not yet pass
                # -TenantDomain through to this orchestrator for GDAP clients, so
                # this alone does not close the gap in batch mode — that
                # batch-runner wiring (and correcting how Connect-TPServices
                # derives TenantDomain) is a separate follow-up.
                $sspClient = if ($TenantDomain) { $TenantDomain } else { [string]$reportMetadata.TenantDomain }
                $sspAnswerSet = if ($SSPAnswers) {
                    Get-TPSSPAnswers -Path $SSPAnswers
                } else {
                    Get-TPSSPAnswers -ClientName $sspClient
                }
                $sspPosture = Get-TPSSPPosture -Findings $findings -Answers $sspAnswerSet
                Publish-TPSSP -Posture $sspPosture -Metadata $reportMetadata -Answers $sspAnswerSet `
                    -OutputPath $sspPath -ClientName $sspClient
                Write-TPReportFile 'SSP (md)' $sspPath
                Set-TPSensitiveFileAcl -Path $sspPath -ErrorAction SilentlyContinue
                foreach ($ext in @('.html', '.xlsx')) {
                    $side = [System.IO.Path]::ChangeExtension($sspPath, $ext)
                    if (Test-Path -LiteralPath $side) {
                        Write-TPReportFile "SSP ($($ext.TrimStart('.')))" $side
                        Set-TPSensitiveFileAcl -Path $side -ErrorAction SilentlyContinue
                    }
                }
                # The count of unanswered requirements is the number that decides
                # whether this plan can be signed, so it is said at the console
                # rather than left for someone to find on page forty.
                $openCount = @($sspPosture['Requirements'] | Where-Object {
                    $_['MappedControls'] -eq 0 -and -not $_['Narrative'] -and $_['StatusSource'] -eq 'None'
                }).Count
                if ($openCount -gt 0) {
                    Write-Host "      $openCount of 110 requirements still need a written answer — see 'Still to answer'." -ForegroundColor Yellow
                }
            } catch { Write-Warning "SSP publish failed: $($_.Exception.Message)" }
        }

        # HIPAA Security Rule readiness view. A view over the findings like the SSP:
        # it creates no finding and moves no score.
        if (($HIPAA -or $AllFiles) -and (Get-Command Publish-TPHipaaReadiness -ErrorAction SilentlyContinue)) {
            $hipaaPath = Join-Path $OutputPath "$baseName-hipaa-readiness.md"
            try {
                $hipaaPosture = Get-TPHipaaReadiness -Findings $findings
                Publish-TPHipaaReadiness -Posture $hipaaPosture -Metadata $reportMetadata -OutputPath $hipaaPath
                if (Test-Path -LiteralPath $hipaaPath) {
                    Write-TPReportFile 'HIPAA readiness (md)' $hipaaPath
                    Set-TPSensitiveFileAcl -Path $hipaaPath -ErrorAction SilentlyContinue
                    $hipaaHtml = [System.IO.Path]::ChangeExtension($hipaaPath, '.html')
                    if (Test-Path -LiteralPath $hipaaHtml) {
                        Write-TPReportFile 'HIPAA readiness (html)' $hipaaHtml
                        Set-TPSensitiveFileAcl -Path $hipaaHtml -ErrorAction SilentlyContinue
                    }
                    $hs = $hipaaPosture['Summary']
                    Write-Host "      $($hs['Total'] - $hs['EvidenceCollected']) of $($hs['Total']) HIPAA Security Rule items have no evidence from this run: $($hs['AttestationRequired']) have no mapped tenant check and need documents, interviews or a walkthrough; $($hs['Mapped'] - $hs['EvidenceCollected']) have mapped checks that produced none." -ForegroundColor Yellow
                }
            } catch { Write-Warning "HIPAA readiness publish failed: $($_.Exception.Message)" }

            # The client-facing version: the same view regrouped into what a client
            # can act on, printable, and a PDF with -Pdf. A partial or quick run is
            # not written, with a note.
            if (Get-Command Publish-TPHipaaClientReport -ErrorAction SilentlyContinue) {
                try {
                    $hipaaClient = if ($ClientName) { $ClientName }
                                   else { [string](Get-TPObjectField -Item (Get-TPObjectField -Item $clientLookup -Key 'Record' -Default $null) -Key 'ClientName' -Default '') }
                    $hipaaModel = Get-TPHipaaClientReport -Findings $findings -Metadata $reportMetadata -ClientName $hipaaClient
                    if ($hipaaModel.Available) {
                        $hipaaFiles = Publish-TPHipaaClientReport -Model $hipaaModel -OutputPath (Join-Path $OutputPath "$baseName-hipaa-report.html") -Pdf:$Pdf
                        Write-TPReportFile 'HIPAA client report (html)' $hipaaFiles.Html
                        if ($hipaaFiles.Pdf) { Write-TPReportFile 'HIPAA client report (pdf)' $hipaaFiles.Pdf }
                        elseif ($hipaaFiles.PdfNote) { Write-Host "  [!] $($hipaaFiles.PdfNote)" -ForegroundColor Yellow }
                    } else {
                        Write-Host "  [i] HIPAA client report not written: $($hipaaModel.Note)" -ForegroundColor DarkGray
                    }
                } catch { Write-Warning "HIPAA client report publish failed: $($_.Exception.Message)" }
            }
        }

        # Client-facing security configuration review (the CA and Intune checklists
        # in plain language). A partial or quick run is not written, with a note.
        if (($SecurityReview -or $AllFiles) -and (Get-Command Publish-TPSecurityReviewReport -ErrorAction SilentlyContinue)) {
            try {
                $reviewClient = if ($ClientName) { $ClientName }
                                else { [string](Get-TPObjectField -Item (Get-TPObjectField -Item $clientLookup -Key 'Record' -Default $null) -Key 'ClientName' -Default '') }
                $reviewModel = Get-TPSecurityReviewReport -CAChecklist $caChecklistView -IntuneChecklist $intuneChecklistView -AccountLifecycle $accountLifecycleView -Metadata $reportMetadata -ClientName $reviewClient
                if ($reviewModel.Available) {
                    $reviewFiles = Publish-TPSecurityReviewReport -Model $reviewModel -OutputPath (Join-Path $OutputPath "$baseName-security-review.html") -Pdf:$Pdf
                    Write-TPReportFile 'Security review (html)' $reviewFiles.Html
                    if ($reviewFiles.Pdf) { Write-TPReportFile 'Security review (pdf)' $reviewFiles.Pdf }
                    elseif ($reviewFiles.PdfNote) { Write-Host "  [!] $($reviewFiles.PdfNote)" -ForegroundColor Yellow }
                } else {
                    Write-Host "  [i] Security review not written: $($reviewModel.Note)" -ForegroundColor DarkGray
                }
            } catch { Write-Warning "Security review publish failed: $($_.Exception.Message)" }
        }

        if ($Pdf -and -not ($HIPAA -or $SecurityReview -or $AllFiles)) {
            Write-Host "  [i] -Pdf prints the client-facing reports; add -HIPAA or -SecurityReview to write them." -ForegroundColor DarkGray
        }

        # BOD 25-01 required-configurations view. A view over the findings like the
        # HIPAA view: it creates no finding and moves no score.
        if (($BOD2501 -or $AllFiles) -and (Get-Command Publish-TPBod2501View -ErrorAction SilentlyContinue)) {
            $bodPath = Join-Path $OutputPath "$baseName-bod-25-01.md"
            try {
                $bodArgs = @{ Findings = $findings }
                if ($ScubaResultsPath) { $bodArgs.ScubaResultsPath = $ScubaResultsPath }
                $bodView = Get-TPBod2501View @bodArgs
                Publish-TPBod2501View -View $bodView -Metadata $reportMetadata -OutputPath $bodPath
                if (Test-Path -LiteralPath $bodPath) {
                    Write-TPReportFile 'BOD 25-01 view (md)' $bodPath
                    Set-TPSensitiveFileAcl -Path $bodPath -ErrorAction SilentlyContinue
                    $bodHtml = [System.IO.Path]::ChangeExtension($bodPath, '.html')
                    if (Test-Path -LiteralPath $bodHtml) {
                        Write-TPReportFile 'BOD 25-01 view (html)' $bodHtml
                        Set-TPSensitiveFileAcl -Path $bodHtml -ErrorAction SilentlyContinue
                    }
                    $bs = $bodView['Summary']
                    $bn = Get-TPObjectField -Item $bs -Key 'ByStatus' -Default @{}
                    $bodCounts = (@($bn.Keys) | ForEach-Object { "$($bn[$_]) $_" }) -join '; '
                    Write-Host "      $($bs['Total']) BOD 25-01 required configurations: $bodCounts. A technical readiness view; ScubaGear's report is what CISA expects." -ForegroundColor Yellow
                    if ($bodView['IndependentError']) { Write-Warning "BOD 25-01 view: $($bodView['IndependentError'])" }
                }
            } catch { Write-Warning "BOD 25-01 view publish failed: $($_.Exception.Message)" }
        }

        # SSP questionnaire — the manual-evidence half of the SSP, as a document a
        # client fills in and sends back. Its own opt-in switch, deliberately NOT
        # implied by -AllFiles: unlike the SSP itself, this is a document meant to
        # leave the building, not a routine artifact to regenerate on every run.
        if ($SSPQuestionnaire -and (Get-Command Publish-TPSSPQuestionnaire -ErrorAction SilentlyContinue)) {
            $sspqPath = Join-Path $OutputPath "$baseName-ssp-questionnaire.md"
            try {
                # Reuses the same posture/answers/client resolution as -SSP above
                # when that switch was also passed this run; computed fresh
                # otherwise so -SSPQuestionnaire works standalone.
                $sspqClient = if ($TenantDomain) { $TenantDomain } else { [string]$reportMetadata.TenantDomain }
                $sspqAnswerSet = if ($SSPAnswers) {
                    Get-TPSSPAnswers -Path $SSPAnswers
                } else {
                    Get-TPSSPAnswers -ClientName $sspqClient
                }
                $sspqPosture = Get-TPSSPPosture -Findings $findings -Answers $sspqAnswerSet
                Publish-TPSSPQuestionnaire -Posture $sspqPosture -Metadata $reportMetadata `
                    -OutputPath $sspqPath -ClientName $sspqClient -Family $SSPQuestionnaireFamily
                Write-TPReportFile 'SSP questionnaire (md)' $sspqPath
                Set-TPSensitiveFileAcl -Path $sspqPath -ErrorAction SilentlyContinue
                foreach ($ext in @('.html', '.pdf', '.manifest.json')) {
                    $side = [System.IO.Path]::ChangeExtension($sspqPath, $ext)
                    if (Test-Path -LiteralPath $side) {
                        Write-TPReportFile "SSP questionnaire ($($ext.TrimStart('.')))" $side
                        Set-TPSensitiveFileAcl -Path $side -ErrorAction SilentlyContinue
                    }
                }
            } catch { Write-Warning "SSP questionnaire publish failed: $($_.Exception.Message)" }
        }

        # Manual-review questionnaire — the controls.json counterpart to the SSP
        # questionnaire above, for the controls Get-TPAssessmentScope classifies
        # as NoProgrammaticCheck or CollectionIncomplete. Same opt-in shape, same
        # reason it is not implied by -AllFiles.
        if ($ManualReviewQuestionnaire -and (Get-Command Publish-TPManualReviewQuestionnaire -ErrorAction SilentlyContinue)) {
            $mrqPath = Join-Path $OutputPath "$baseName-manual-review.md"
            try {
                $mrqClient = if ($TenantDomain) { $TenantDomain } else { [string]$reportMetadata.TenantDomain }
                $mrqAnswerSet = Get-TPManualReviewAnswers -ClientName $mrqClient
                $mrqScope = Get-TPAssessmentScope -Findings $findings
                Publish-TPManualReviewQuestionnaire -Scope $mrqScope -Answers $mrqAnswerSet -Metadata $reportMetadata `
                    -OutputPath $mrqPath -ClientName $mrqClient -Workload $ManualReviewWorkload
                Write-TPReportFile 'Manual review questionnaire (md)' $mrqPath
                Set-TPSensitiveFileAcl -Path $mrqPath -ErrorAction SilentlyContinue
                foreach ($ext in @('.html', '.pdf', '.manifest.json')) {
                    $side = [System.IO.Path]::ChangeExtension($mrqPath, $ext)
                    if (Test-Path -LiteralPath $side) {
                        Write-TPReportFile "Manual review questionnaire ($($ext.TrimStart('.')))" $side
                        Set-TPSensitiveFileAcl -Path $side -ErrorAction SilentlyContinue
                    }
                }
            } catch { Write-Warning "Manual review questionnaire publish failed: $($_.Exception.Message)" }
        }

        # Physical and off-tenant review questionnaire. Opt-in like the two above.
        if ($PhysicalReviewQuestionnaire -and (Get-Command Publish-TPPhysicalReviewQuestionnaire -ErrorAction SilentlyContinue)) {
            $prqPath = Join-Path $OutputPath "$baseName-physical-review.md"
            try {
                $prqClient = if ($TenantDomain) { $TenantDomain } else { [string]$reportMetadata.TenantDomain }
                $prqAnswers = Get-TPManualReviewAnswers -ClientName $prqClient -Folder 'physical-review'
                Publish-TPPhysicalReviewQuestionnaire -Answers $prqAnswers -OutputPath $prqPath -ClientName $prqClient
                foreach ($ext in @('.md', '.html', '.pdf', '.manifest.json')) {
                    $side = [System.IO.Path]::ChangeExtension($prqPath, $ext)
                    if (Test-Path -LiteralPath $side) {
                        Write-TPReportFile "Physical review questionnaire ($($ext.TrimStart('.')))" $side
                        Set-TPSensitiveFileAcl -Path $side -ErrorAction SilentlyContinue
                    }
                }
            } catch { Write-Warning "Physical review questionnaire publish failed: $($_.Exception.Message)" }
        }

        # NIST 800-53 improvement plan. Same shape as the two above: its own switch
        # so it can be produced without every other sidecar, implied by -AllFiles.
        if (($ImprovementPlan -or $AllFiles) -and (Get-Command Publish-TPImprovementPlan -ErrorAction SilentlyContinue)) {
            $planPath = Join-Path $OutputPath "$baseName-nist-improvement-plan.md"
            try {
                # Resolved here rather than inside the plan so a tenant whose SKU
                # query failed is treated as "no license data" — every gated
                # control lands in Buy first rather than being promised as a quick
                # win the tenant cannot actually action.
                $planLicense = if (Get-Command Get-TPTenantLicenseProfile -ErrorAction SilentlyContinue) {
                    try { Get-TPTenantLicenseProfile } catch { $null }
                } else { $null }

                $plan = Get-TPNISTImprovementPlan -Findings $findings -LicenseProfile $planLicense
                if ($plan['Available']) {
                    Publish-TPImprovementPlan -Plan $plan -Metadata $reportMetadata `
                        -OutputPath $planPath -ClientName ([string]$reportMetadata.TenantDomain)
                    Write-TPReportFile 'NIST improvement plan (md)' $planPath
                    Set-TPSensitiveFileAcl -Path $planPath -ErrorAction SilentlyContinue
                    $planHtml = [System.IO.Path]::ChangeExtension($planPath, '.html')
                    if (Test-Path -LiteralPath $planHtml) {
                        Write-TPReportFile 'NIST improvement plan (html)' $planHtml
                        Set-TPSensitiveFileAcl -Path $planHtml -ErrorAction SilentlyContinue
                    }
                    Write-Host "      NIST coverage $($plan['Baseline']['Score'])% -> $($plan['Projected']['Score'])% across $($plan['Projected']['StepCount']) steps." -ForegroundColor Cyan
                } else {
                    Write-Warning 'No NIST-cited findings to plan against — improvement plan skipped.'
                }
            } catch { Write-Warning "Improvement plan publish failed: $($_.Exception.Message)" }
        }

        # New-client onboarding report. Its own switch, implied by -AllFiles; it covers
        # the whole tenant, so a partial or quick run is skipped with a note (an
        # explicit -OnboardingReport with -ControlId already stopped the run).
        if (($OnboardingReport -or $AllFiles) -and (Get-Command Publish-TPOnboardingReport -ErrorAction SilentlyContinue)) {
            try {
                $obLicense = try { Get-TPTenantLicenseProfile } catch { $null }
                $obModel = Get-TPOnboardingModel -Findings $findings -Metadata $reportMetadata -LicenseProfile $obLicense
                if ($obModel.Available) {
                    $obFiles = Publish-TPOnboardingReport -Model $obModel -OutputPath (Join-Path $OutputPath "$baseName-onboarding.html")
                    Write-TPReportFile 'Onboarding report (html)' $obFiles.Html
                    Write-TPReportFile 'Onboarding report (md)' $obFiles.Markdown
                } elseif ($OnboardingReport) {
                    Write-Host "  [!] Onboarding report not written: $($obModel.Note)" -ForegroundColor Yellow
                } else {
                    Write-Host "  [i] Onboarding report not written: $($obModel.Note)" -ForegroundColor DarkGray
                }
            } catch { Write-Warning "Onboarding report publish failed: $($_.Exception.Message)" }
        }

        # Change impact: Implement now / Needs planning / Could break accounts, with the
        # accounts named. Its own switch, implied by -AllFiles; a partial run is allowed
        # and says so on the page.
        if (($ChangeImpact -or $AllFiles) -and $null -ne $changeImpactView -and (Get-Command Publish-TPChangeImpact -ErrorAction SilentlyContinue)) {
            try {
                if ($changeImpactView.Available) {
                    $ciFiles = Publish-TPChangeImpact -Model $changeImpactView -OutputPath (Join-Path $OutputPath "$baseName-change-impact.html")
                    Write-TPReportFile 'Change impact (html)' $ciFiles.Html
                    Write-TPReportFile 'Change impact (md)' $ciFiles.Markdown
                } else {
                    Write-Host "  [!] Change-impact report not written: $($changeImpactView.Note)" -ForegroundColor Yellow
                }
            } catch { Write-Warning "Change-impact report publish failed: $($_.Exception.Message)" }
        }

        # Conditional Access checklist (Maester's checks) and the report-only policy
        # files for what is missing. Its own switch, implied by -AllFiles.
        if (($CAChecklist -or $AllFiles) -and $null -ne $caChecklistView -and (Get-Command Publish-TPCAChecklist -ErrorAction SilentlyContinue)) {
            try {
                if ($caChecklistView.Available) {
                    $caFiles = Publish-TPCAChecklist -Model $caChecklistView -OutputPath (Join-Path $OutputPath "$baseName-ca-checklist.html") -TenantDomain ([string]$reportMetadata.TenantDomain) -ToolVersion ([string]$reportMetadata.ToolVersion)
                    Write-TPReportFile 'CA checklist (html)' $caFiles.Html
                    Write-TPReportFile 'CA checklist (md)' $caFiles.Markdown
                    if ($caFiles.PolicyFolder) { Write-TPReportFile "CA report-only policies ($(@($caFiles.PolicyFiles).Count - 1))" $caFiles.PolicyFolder }
                } else {
                    Write-Host "  [!] Conditional Access checklist not written: $($caChecklistView.Note)" -ForegroundColor Yellow
                }
            } catch { Write-Warning "Conditional Access checklist publish failed: $($_.Exception.Message)" }
        }

        # Intune and endpoint checklist (Maester's checks). Implied by -AllFiles.
        if (($IntuneChecklist -or $AllFiles) -and $null -ne $intuneChecklistView -and (Get-Command Publish-TPIntuneChecklist -ErrorAction SilentlyContinue)) {
            try {
                if ($intuneChecklistView.Available) {
                    $icFiles = Publish-TPIntuneChecklist -Model $intuneChecklistView -OutputPath (Join-Path $OutputPath "$baseName-intune-checklist.html") -TenantDomain ([string]$reportMetadata.TenantDomain) -ToolVersion ([string]$reportMetadata.ToolVersion)
                    Write-TPReportFile 'Intune checklist (html)' $icFiles.Html
                    Write-TPReportFile 'Intune checklist (md)' $icFiles.Markdown
                } else {
                    Write-Host "  [!] Intune checklist not written: $($intuneChecklistView.Note)" -ForegroundColor Yellow
                }
            } catch { Write-Warning "Intune checklist publish failed: $($_.Exception.Message)" }
        }

        # Account lifecycle (leavers and direct access). Implied by -AllFiles.
        if (($AccountLifecycle -or $AllFiles) -and $null -ne $accountLifecycleView -and (Get-Command Publish-TPAccountLifecycle -ErrorAction SilentlyContinue)) {
            try {
                if ($accountLifecycleView.Available) {
                    $alFiles = Publish-TPAccountLifecycle -Model $accountLifecycleView -OutputPath (Join-Path $OutputPath "$baseName-account-lifecycle.html") -TenantDomain ([string]$reportMetadata.TenantDomain) -ToolVersion ([string]$reportMetadata.ToolVersion)
                    Write-TPReportFile 'Account lifecycle (html)' $alFiles.Html
                    Write-TPReportFile 'Account lifecycle (md)' $alFiles.Markdown
                } else {
                    Write-Host "  [!] Account lifecycle not written: $($accountLifecycleView.Note)" -ForegroundColor Yellow
                }
            } catch { Write-Warning "Account lifecycle publish failed: $($_.Exception.Message)" }
        }

        # Prospect snapshot: one page for a prospective client. Its own switch,
        # implied by -AllFiles; it covers the whole tenant, so a partial or quick run
        # is skipped with a note (an explicit -ProspectSnapshot with -ControlId
        # already stopped the run). A view: no finding, no score.
        if (($ProspectSnapshot -or $AllFiles) -and (Get-Command Publish-TPProspectSnapshot -ErrorAction SilentlyContinue)) {
            try {
                $psScope = Get-Variable -Name totalsScope -ValueOnly -ErrorAction SilentlyContinue
                $psScope = if ($null -ne $psScope -and $psScope.Available) { $psScope } else {
                    Get-TPAssessmentScope -Findings $findings -LicenseProfile $(try { Get-TPTenantLicenseProfile } catch { $null }) `
                        -QuickScan:([bool](Get-TPObjectField -Item $reportMetadata -Key 'QuickScan' -Default $false)) `
                        -SelectedControls (Get-TPSelectedControlIds -Metadata $reportMetadata)
                }
                $psModel = Get-TPProspectSnapshot -Findings $findings -Metadata $reportMetadata -Scope $psScope `
                    -Maturity (Get-TPObjectField -Item $reportMetadata -Key 'Maturity' -Default $null) `
                    -AccountNames (Get-TPProspectAccountNames -RawData (Get-TPRawData))
                if ($psModel.Available) {
                    $psFiles = Publish-TPProspectSnapshot -Model $psModel -OutputPath (Join-Path $OutputPath "$baseName-prospect-snapshot.html")
                    Write-TPReportFile 'Prospect snapshot (html)' $psFiles.Html
                    Write-TPReportFile 'Prospect snapshot (md)' $psFiles.Markdown
                } elseif ($ProspectSnapshot) {
                    Write-Host "  [!] Prospect snapshot not written: $($psModel.Note)" -ForegroundColor Yellow
                } else {
                    Write-Host "  [i] Prospect snapshot not written: $($psModel.Note)" -ForegroundColor DarkGray
                }
            } catch { Write-Warning "Prospect snapshot publish failed: $($_.Exception.Message)" }
        }

        # Group hygiene (naming convention, likely duplicates). Implied by -AllFiles.
        if (($GroupHygiene -or $AllFiles) -and $null -ne $groupHygieneView -and (Get-Command Publish-TPGroupHygiene -ErrorAction SilentlyContinue)) {
            try {
                if ($groupHygieneView.Available) {
                    $ghFiles = Publish-TPGroupHygiene -Model $groupHygieneView -OutputPath (Join-Path $OutputPath "$baseName-group-hygiene.html") -TenantDomain ([string]$reportMetadata.TenantDomain) -ToolVersion ([string]$reportMetadata.ToolVersion)
                    Write-TPReportFile 'Group hygiene (html)' $ghFiles.Html
                    Write-TPReportFile 'Group hygiene (md)' $ghFiles.Markdown
                } else {
                    Write-Host "  [!] Group hygiene not written: $($groupHygieneView.Note)" -ForegroundColor Yellow
                }
            } catch { Write-Warning "Group hygiene publish failed: $($_.Exception.Message)" }
        }

        # SCAP results view, written whenever -ScapResults was given.
        if ($null -ne $scapView -and $scapView.Available -and (Get-Command Publish-TPScapView -ErrorAction SilentlyContinue)) {
            try {
                $scapFiles = Publish-TPScapView -Model $scapView -OutputPath (Join-Path $OutputPath "$baseName-scap.html") -ToolVersion ([string]$reportMetadata.ToolVersion)
                Write-TPReportFile 'SCAP results (html)' $scapFiles.Html
                Write-TPReportFile 'SCAP results (md)' $scapFiles.Markdown
            } catch { Write-Warning "SCAP results publish failed: $($_.Exception.Message)" }
        }

        # Multi-page report site (landing page, one page per workload, ActionPlan.csv):
        # observed configuration, the NRG baseline verdict and the independent comparison
        # kept apart. A VIEW over the findings: it changes no verdict. Written with every
        # run that writes reports, into its own folder beside the other files.
        if (-not $SkipReportSite -and (Get-Command Publish-TPReportSite -ErrorAction SilentlyContinue)) {
            $siteDir = Join-Path $OutputPath "$baseName-report"
            try {
                $null = Publish-TPReportSite -Metadata $reportMetadata -Findings $findings -OutputPath $siteDir `
                    -BaselineCompliance $baselineCompliance -Coverage (Get-TPCoverage) -ScubaResultsPath $ScubaResultsPath
                Write-TPReportFile 'Report site (index.html)' (Join-Path $siteDir 'index.html')
                Write-TPReportFile 'Action plan (csv)' (Join-Path $siteDir 'ActionPlan.csv')
                foreach ($f in @(Get-ChildItem -LiteralPath $siteDir -File -ErrorAction SilentlyContinue)) {
                    Set-TPSensitiveFileAcl -Path $f.FullName -ErrorAction SilentlyContinue
                }
            } catch { Write-Warning "Report site publish failed: $($_.Exception.Message)" }
        }

        # Delta report (if baseline provided)
        if ($BaselineResults -and (Test-Path -LiteralPath $BaselineResults) -and (Get-Command Publish-TPDeltaReport -ErrorAction SilentlyContinue)) {
            $deltaPath = Join-Path $OutputPath "$baseName-delta.md"
            try {
                Publish-TPDeltaReport -CurrentFindings $findings -CurrentRawData $rawDataSnapshot -BaselineResultsPath $BaselineResults `
                    -Metadata $reportMetadata -OutputPath $deltaPath
                Write-TPReportFile 'Delta' $deltaPath
                Set-TPSensitiveFileAcl -Path $deltaPath -ErrorAction SilentlyContinue
            } catch { Write-Warning "Delta publish failed: $($_.Exception.Message)" }
        }

        # Monthly compliance report (v4.11.0) — recurring MSP deliverable, HIPAA-framed.
        # Driven by an operator-maintained delta file (-MonthlyDeltaPath). The output
        # JSON file is intended to become the next month's -MonthlyPriorPath input.
        if ($MonthlyReport) {
            if (-not $MonthlyDeltaPath) {
                Write-Warning "-MonthlyReport requires -MonthlyDeltaPath <path-to-delta.psd1>; skipping monthly report."
            }
            elseif (Get-Command Publish-TPMonthlyReport -ErrorAction SilentlyContinue) {
                $monthlyDir  = Join-Path $OutputPath 'monthly'
                $deltaBase   = [IO.Path]::GetFileNameWithoutExtension($MonthlyDeltaPath)
                $monthlyPath = Join-Path $monthlyDir "$deltaBase.html"
                try {
                    Publish-TPMonthlyReport `
                        -Findings $findings `
                        -Metadata $reportMetadata `
                        -DeltaPath $MonthlyDeltaPath `
                        -PriorMonthPath $MonthlyPriorPath `
                        -OutputPath $monthlyPath | Out-Null
                    Set-TPSensitiveFileAcl -Path $monthlyPath -ErrorAction SilentlyContinue
                    Set-TPSensitiveFileAcl -Path ($monthlyPath -replace '\.html$', '.json') -ErrorAction SilentlyContinue
                } catch { Write-Warning "Monthly report publish failed: $($_.Exception.Message)" }
            }
        }
    }
}
