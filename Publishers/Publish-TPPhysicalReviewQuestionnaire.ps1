#Requires -Version 7.0
#
# Publish-TPPhysicalReviewQuestionnaire.ps1
# TenantPosture
#
# Purpose: Renders the physical review questionnaire: the Attested and Hybrid
#          items of Config/nist-physical.json (server room, media, disposal,
#          maintenance, remote and wireless access, leavers), the controls a
#          Microsoft 365 scan cannot see, asked as questions. Markdown and HTML
#          always; a fillable PDF and manifest (Form 'PhysicalReview') when
#          reportlab is available, through the same generator the manual-review
#          questionnaire uses. Import-TPPhysicalReviewQuestionnaire.ps1 reads a
#          filled PDF back into Config/physical-review/<client-slug>.psd1.
#
#          Question only, never scored. An answer is shown in the report as
#          "Attested, not verified" and changes no finding and no score.
#          Network equipment configuration stays out of scope (CLAUDE.md): the
#          remote-access (AC-17) and wireless (AC-18) items are asked here, not
#          scanned.
#
# Inputs:  -Answers     optional prior answers (Get-TPManualReviewAnswers
#                       -Folder physical-review), shown for re-attestation.
#          -OutputPath  .md path; .html/.pdf/.manifest.json beside it.
#          -ClientName  used only to title the document.
#          -GeneratedAt optional date string; defaults to today.
#
# Data keys: none. Consumes Get-TPPhysicalReviewItems. No Graph, no EXO, no network.

function Publish-TPPhysicalReviewQuestionnaire {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [object] $Answers,

        [Parameter(Mandatory)]
        [ValidateScript({
            if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
            return $true
        })]
        [string] $OutputPath,

        [Parameter(Mandatory = $false)]
        [AllowNull()] [AllowEmptyString()]
        [string] $ClientName,

        [Parameter(Mandatory = $false)]
        [AllowNull()] [AllowEmptyString()]
        [string] $GeneratedAt,

        [Parameter(Mandatory = $false)]
        [string] $ConfigPath
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $items = if ($ConfigPath) { @(Get-TPPhysicalReviewItems -Answers $Answers -ConfigPath $ConfigPath) }
             else { @(Get-TPPhysicalReviewItems -Answers $Answers) }

    $outDir = Split-Path -Parent $OutputPath
    if ($outDir -and -not (Test-Path -LiteralPath $outDir)) { $null = [System.IO.Directory]::CreateDirectory($outDir) }

    $title = if ($ClientName) { "Physical and Off-Tenant Review — $ClientName" } else { 'Physical and Off-Tenant Review' }
    if (-not $GeneratedAt) { $GeneratedAt = (Get-Date).ToString('yyyy-MM-dd') }
    $statusList = (Get-TPReviewStatusValues) -join ' / '
    $intro = "These $($items.Count) controls cannot be seen from Microsoft 365, or only partly. Your answers are recorded as attested, not verified, shown beside each control in the report, and never scored. Leave a Status blank rather than guess."

    # ── Markdown ─────────────────────────────────────────────────────────────
    $md = [System.Text.StringBuilder]::new()
    [void]$md.AppendLine("# $title")
    [void]$md.AppendLine()
    [void]$md.AppendLine("Generated $GeneratedAt")
    [void]$md.AppendLine()
    if ($items.Count -eq 0) {
        [void]$md.AppendLine('Config/nist-physical.json could not be read or has no off-tenant items, so there is nothing to ask.')
    } else {
        [void]$md.AppendLine($intro)
        [void]$md.AppendLine()
        [void]$md.AppendLine("Status values: $statusList. Not applicable needs a reason, Compensating control needs a description, Risk accepted needs who accepted it and until when.")
        [void]$md.AppendLine()
        $lastGroup = $null
        foreach ($it in $items) {
            if ($it['Group'] -ne $lastGroup) {
                [void]$md.AppendLine("## $($it['Group'])")
                [void]$md.AppendLine()
                $lastGroup = $it['Group']
            }
            [void]$md.AppendLine("### $($it['ControlId']) — $($it['Title'])")
            [void]$md.AppendLine()
            [void]$md.AppendLine("*$($it['Reason'])*")
            [void]$md.AppendLine()
            foreach ($line in ([string]$it['Question']) -split "`n") { [void]$md.AppendLine($line); [void]$md.AppendLine() }
            [void]$md.AppendLine('- Status: ______________________')
            [void]$md.AppendLine('- Owner: ______________________')
            [void]$md.AppendLine('- Date attested (yyyy-mm-dd): ______________________')
            [void]$md.AppendLine('- Evidence (what exists, what proves it, where it lives): ______________________')
            [void]$md.AppendLine('- If Not applicable, why: ______________________')
            [void]$md.AppendLine('- If Compensating control, describe it: ______________________')
            [void]$md.AppendLine('- If Risk accepted, by whom and until when: ______________________')
            [void]$md.AppendLine('- If not fully in place — gap / remediation / owner / target date: ______________________')
            [void]$md.AppendLine()
        }
    }
    [System.IO.File]::WriteAllText($OutputPath, $md.ToString(), [System.Text.UTF8Encoding]::new($false))

    # ── HTML ─────────────────────────────────────────────────────────────────
    $htmlPath = [System.IO.Path]::ChangeExtension($OutputPath, '.html')
    $h = { param($s) ConvertTo-TPHtmlSafe([string]$s) }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('<!DOCTYPE html><html><head><meta charset="utf-8">')
    [void]$sb.AppendLine("<title>$(& $h $title)</title>")
    [void]$sb.AppendLine('<style>body{font-family:Segoe UI,Arial,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#111827}')
    [void]$sb.AppendLine('h1,h2{color:#0F2544} h3{color:#0F2544;border-top:1px solid #E2E8F0;padding-top:1rem;margin-top:1.6rem}')
    [void]$sb.AppendLine('.meta{color:#6B7280;font-size:.85rem} .note{color:#92400E;font-style:italic;font-size:.9rem}')
    [void]$sb.AppendLine('label{display:block;margin-top:.6rem;font-weight:600;font-size:.9rem}')
    [void]$sb.AppendLine('input[type=text],textarea,select{width:100%;box-sizing:border-box;padding:.35rem;font-family:inherit;font-size:.9rem;border:1px solid #CBD5E1;border-radius:4px}</style></head><body>')
    [void]$sb.AppendLine("<h1>$(& $h $title)</h1>")
    [void]$sb.AppendLine("<p class=`"meta`">Generated $(& $h $GeneratedAt)</p>")
    if ($items.Count -eq 0) {
        [void]$sb.AppendLine('<p>Config/nist-physical.json could not be read or has no off-tenant items, so there is nothing to ask.</p>')
    } else {
        [void]$sb.AppendLine("<p>$(& $h $intro) This page is printable but is not re-imported; use the companion PDF for the round trip.</p>")
        $lastGroup = $null
        foreach ($it in $items) {
            if ($it['Group'] -ne $lastGroup) { [void]$sb.AppendLine("<h2>$(& $h $it['Group'])</h2>"); $lastGroup = $it['Group'] }
            [void]$sb.AppendLine("<h3>$(& $h $it['ControlId']) — $(& $h $it['Title'])</h3>")
            [void]$sb.AppendLine("<p class=`"note`">$(& $h $it['Reason'])</p>")
            [void]$sb.AppendLine('<ol>')
            foreach ($q in @($it['Questions'])) { [void]$sb.AppendLine("<li>$(& $h $q)</li>") }
            [void]$sb.AppendLine('</ol>')
            [void]$sb.AppendLine("<p class=`"meta`">$(& $h ((([string]$it['Question']) -split "`n")[-1]))</p>")
            [void]$sb.AppendLine('<label>Status</label><select>')
            foreach ($opt in @('') + @(Get-TPReviewStatusValues)) {
                $sel = if ($opt -and $opt -eq $it['CurrentStatus']) { ' selected' } else { '' }
                $label = if ($opt) { & $h $opt } else { '-- select --' }
                [void]$sb.AppendLine("<option$sel>$label</option>")
            }
            [void]$sb.AppendLine('</select>')
            foreach ($pair in @(
                    @('Owner', 'CurrentOwner'), @('Date attested (yyyy-mm-dd)', 'CurrentAttestedDate'),
                    @('Evidence (what exists, what proves it, where it lives)', 'CurrentEvidence'),
                    @('If Not applicable, why', 'CurrentNaReason'), @('If Compensating control, describe it', 'CurrentCompensating'),
                    @('If Risk accepted, by whom and until when', 'CurrentRiskAcceptance'),
                    @('Gap (if not fully in place)', 'CurrentPoamWeakness'), @('Remediation action', 'CurrentPoamRemedy'),
                    @('Remediation owner', 'CurrentPoamOwner'), @('Target date', 'CurrentPoamDueDate'))) {
                [void]$sb.AppendLine("<label>$(& $h $pair[0])</label><input type=`"text`" value=`"$(& $h $it[$pair[1]])`">")
            }
        }
    }
    [void]$sb.AppendLine('</body></html>')
    [System.IO.File]::WriteAllText($htmlPath, $sb.ToString(), [System.Text.UTF8Encoding]::new($false))

    if (Get-Command Set-TPSensitiveFileAcl -ErrorAction SilentlyContinue) {
        Set-TPSensitiveFileAcl -Path $OutputPath -ErrorAction SilentlyContinue
        Set-TPSensitiveFileAcl -Path $htmlPath -ErrorAction SilentlyContinue
    }

    if ($items.Count -eq 0) { return }

    try {
        Publish-TPManualReviewQuestionnairePdf -Items $items -Title $title -GeneratedAt $GeneratedAt -OutputPath $OutputPath `
            -Form 'PhysicalReview' -IncludeAttestedDate
    } catch {
        Write-Warning "Physical review questionnaire PDF skipped: $($_.Exception.Message)"
    }
}
