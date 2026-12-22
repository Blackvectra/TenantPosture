#Requires -Version 7.6
#
# Publish-TPProspectSnapshot.ps1
#
# Purpose: Render the prospect snapshot model (Get-TPProspectSnapshot) as one
#   printable page for a prospective client: the tenant and run date, how
#   complete the evidence is, the top findings with their business risk, what
#   the run did not assess, and the practice's contact and offer from the
#   loaded profile, then a second page tracing the first top finding.
#   Self-contained HTML in the shared report theme (light and dark), plus
#   Markdown, written as <base>-prospect-snapshot.html / .md.
#
# Rendering rules (pinned by TP.ProspectSnapshot.Tests.ps1):
#   - The page's own words never say "compliant", "secure", "safe" or "no
#     issues found" (Get-TPProspectSnapshotBannedPattern); it says what was
#     checked, what was found and what was not checked.
#   - No account is named: the model carries counts and screened values only.
#   - The closing section is the profile's CompanyName, Email, Phone, Website
#     and ProspectOffer; when no contact is configured it says so.
#   - Every string is escaped for its format; the page loads nothing; the
#     four summary sections stay on one printed page, and the trace of the
#     top finding, when there is one, starts a second page.
#
# Inputs:  -Model, -OutputPath (file path of the .html; the .md sits beside
#          it), -Brand (defaults to the loaded profile), -GeneratedAt (tests).
# Data consumed: the model and the profile. Graph scopes / cmdlets used: none.

function Publish-TPProspectSnapshot {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [object] $Model,
        [Parameter(Mandatory)]
        [ValidateScript({
            if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
            return $true
        })]
        [string] $OutputPath,
        [AllowNull()] [object] $Brand,
        [string] $ToolVersion = '',
        [datetime] $GeneratedAt = [datetime]::UtcNow
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    if (-not (Get-Command ConvertTo-TPHtmlSafe -ErrorAction SilentlyContinue)) {
        throw 'ConvertTo-TPHtmlSafe is not loaded. Refusing to generate the prospect snapshot without HTML escaping.'
    }
    if ((Get-TPObjectField -Item $Model -Key 'Available' -Default $false) -ne $true) {
        throw "Prospect snapshot not generated: $([string](Get-TPObjectField -Item $Model -Key 'Note' -Default 'not available'))"
    }

    function EscMd { param([object] $v) ConvertTo-TPMarkdownSafe $v }
    function Esc { param([object] $v) ConvertTo-TPHtmlSafe $v }

    if (-not $PSBoundParameters.ContainsKey('Brand')) {
        $Brand = if ((Get-Variable -Name TPBrand -Scope Script -ErrorAction SilentlyContinue)) { $script:TPBrand } else { $null }
    }
    if (-not $ToolVersion) { $ToolVersion = [string]$Model.ToolVersion }
    $theme = Get-TPReportTheme -Brand $Brand

    $htmlPath = if ($OutputPath -match '\.html\z') { $OutputPath } else { "$OutputPath.html" }
    $mdPath = [System.IO.Path]::ChangeExtension($htmlPath, '.md')
    $dir = Split-Path -Parent $htmlPath
    if ($dir) { $null = [System.IO.Directory]::CreateDirectory($dir) }

    # ── Contact and offer from the profile ──
    $brandText = { param([string] $Key) ([string](Get-TPObjectField -Item $Brand -Key $Key -Default '') -replace '[\r\n\t]+', ' ').Trim() }
    $email = & $brandText 'Email'
    $phone = & $brandText 'Phone'
    $site = & $brandText 'Website'
    $offer = & $brandText 'ProspectOffer'
    $siteUrl = if ($site) { ConvertTo-TPSafeUrl -Url $(if ($site -match '\A[a-z][a-z0-9+.-]*://') { $site } else { "https://$site" }) -AllowedSchemes @('https') } else { '' }
    $siteText = $site -replace '\A[a-z][a-z0-9+.-]*://', ''
    $contact = [System.Collections.Generic.List[object]]::new()
    if ($email) { $contact.Add(@('Email', $email)) }
    if ($phone) { $contact.Add(@('Phone', $phone)) }
    if ($siteUrl) { $contact.Add(@('Website', $siteText)) }
    $noContact = 'Contact details are not configured in this profile.'
    $nextStep = 'The full assessment report lists every finding, the evidence behind it and the steps to address it.'
    $traceNote = 'This traces the first entry in Top findings, not a finding chosen for this page. Nobody is named: each count says how complete the list behind it was. The full report has the evidence for every finding.'

    $tenantText = if ($Model.TenantDomain) { $Model.TenantDomain } else { 'this tenant' }
    $sevTone = @{ Critical = 'Bad'; High = 'Warn'; Medium = 'Info'; Low = 'Neutral'; Informational = 'Neutral' }
    $scoreText = if ($null -ne $Model.Score) { "$($Model.Score)%" } else { 'Not determined' }
    $top = @($Model.TopFindings)
    $na = @($Model.NotAssessed)
    $open = $Model.OpenBySeverity

    # ── HTML ──
    # The summary sections are marked -First so the print stylesheet keeps them on
    # one page; the trace is not, so it starts the second.
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append((New-TPThemeMasthead -CompanyName $theme.CompanyName -Title "Microsoft 365 snapshot: $tenantText" -Subtitle 'What a read-only review of the tenant''s configuration checked, what it found, and what it did not check.' -Chips @("Assessed $($Model.AssessedAt)")))

    $matPill = if ($Model.Provisional) { New-TPThemePill -Status Warn -Text 'Provisional' } else { '' }
    $evidenceNote = if ($Model.ScopeRead) { "$($Model.UnscoredControls) of $($Model.TotalControls) not assessed" } else { 'Assessment scope not determined' }
    $kpis = '<div class="tp-kpis">' +
        (New-TPThemeKpi -Label 'Controls scored' -Value $(if ($Model.ScopeRead) { "$($Model.ScoredControls) of $($Model.TotalControls)" } else { 'Not determined' }) -Note $evidenceNote) +
        (New-TPThemeKpi -Label 'Maturity' -Value $Model.MaturityLabel -Note "Score $scoreText over the scored controls" -PillHtml $matPill) +
        (New-TPThemeKpi -Label 'Open findings' -Value $Model.OpenTotal -Note "$($open.Critical) Critical, $($open.High) High" -PillHtml $(if ([int]$open.Critical -gt 0) { New-TPThemePill -Status Bad -Text 'Critical open' } elseif ([int]$open.High -gt 0) { New-TPThemePill -Status Warn -Text 'High open' } else { '' })) + '</div>'
    $ev = $kpis + '<div class="tp-banner tp-banner--info">' + (Esc $Model.Statement) + '</div>'
    if ($Model.Provisional) {
        $ev += '<p class="tp-note">' + (Esc "The maturity label is provisional because the evidence is incomplete. $($Model.Qualification)".Trim()) + '</p>'
    }
    $null = $sb.Append((New-TPThemeSection -Id 'evidence' -Title 'What was checked' -Kicker "Assessed $($Model.AssessedAt)" -BodyHtml $ev -First))

    $fHtml = ''
    if ($top.Count -eq 0) {
        $fHtml = '<p class="tp-note">' + (Esc 'No Gap or Partial finding was recorded among the scored controls. This covers only the controls scored in this run; the next section lists what was not assessed.') + '</p>'
    } else {
        $fHtml = '<div class="tp-grid">'
        foreach ($t in $top) {
            $fHtml += '<div class="tp-card"><div class="tp-card-head"><div class="tp-card-title">' + (Esc $t.Title) + '</div>' + (New-TPThemePill -Status $sevTone[[string]$t.Severity] -Text $t.Severity) + '</div>'
            $fHtml += '<p class="tp-small">' + (Esc $t.BusinessRisk) + '</p>'
            if ($t.CurrentValue) { $fHtml += '<p class="tp-small"><strong>Found:</strong> ' + (Esc $t.CurrentValue) + '</p>' }
            elseif ($t.CurrentValueNote) { $fHtml += '<p class="tp-small tp-muted">' + (Esc $t.CurrentValueNote) + '</p>' }
            $fHtml += '<div class="tp-row tp-small tp-muted"><span class="tp-mono">' + (Esc $t.ControlId) + '</span><span>' + (Esc $t.State) + '</span></div></div>'
        }
        $fHtml += '</div>'
        if ([int]$Model.MoreOpen -gt 0) { $fHtml += '<p class="tp-note">' + (Esc "$($Model.MoreOpen) more open finding(s) are in the full report.") + '</p>' }
    }
    $null = $sb.Append((New-TPThemeSection -Id 'findings' -Title 'Top findings' -Kicker "$($top.Count) of $($Model.OpenTotal) open finding(s), by severity" -BodyHtml $fHtml -First))

    $naHtml = '<ul class="tp-list"><li>' + (Esc $Model.ScopeNote) + '</li>'
    if (-not $Model.ScopeRead) { $naHtml += '<li>' + (Esc 'Which controls were assessed could not be determined for this run, so nothing on this page describes the controls that were not.') + '</li>' }
    foreach ($l in $na) { $naHtml += '<li>' + (Esc $l.Text) + '</li>' }
    $naHtml += '</ul>'
    $null = $sb.Append((New-TPThemeSection -Id 'not-assessed' -Title 'What was not assessed' -Kicker $(if ($Model.ScopeRead) { "$($Model.UnscoredControls) control(s) without a scored verdict" } else { 'Not determined' }) -BodyHtml $naHtml -First))

    $cHtml = '<div class="tp-card">'
    if ($offer) { $cHtml += '<p>' + (Esc $offer) + '</p>' }
    $cHtml += '<p class="tp-small">' + (Esc $nextStep) + '</p>'
    if ($contact.Count -gt 0) {
        $cHtml += '<dl class="tp-kv"><dt>Company</dt><dd>' + (Esc $theme.CompanyName) + '</dd>'
        foreach ($c in $contact) {
            $value = if ($c[0] -eq 'Website') { '<a href="' + $siteUrl + '" rel="noopener noreferrer">' + (Esc $c[1]) + '</a>' } else { Esc $c[1] }
            $cHtml += '<dt>' + (Esc $c[0]) + '</dt><dd>' + $value + '</dd>'
        }
        $cHtml += '</dl>'
    } else {
        $cHtml += '<p class="tp-note">' + (Esc $noContact) + '</p>'
    }
    $cHtml += '</div>'
    $null = $sb.Append((New-TPThemeSection -Id 'next-steps' -Title 'Next steps' -Kicker $theme.CompanyName -BodyHtml $cHtml -First))

    # ── The trace: one finding, step by step, on its own printed page ──
    $tr = Get-TPObjectField -Item $Model -Key 'Trace' -Default $null
    $trOn = [bool](Get-TPObjectField -Item $tr -Key 'Available' -Default $false)
    $trSteps = @()
    if ($trOn) {
        $imp = $tr.Impact
        # Values are joined into a paragraph in Markdown, so each ends one.
        $sentence = { param([string] $Text) if ($Text -match '[.!?]\z') { $Text } else { "$Text." } }
        # A screened { Value; Note } record: the value, or why it is not shown.
        $screened = { param($Record, [string] $Prefix, [string] $None) if ($Record.Value) { "$Prefix$(& $sentence $Record.Value)" } elseif ($Record.Note) { $Record.Note } else { $None } }
        $riskText = $tr.Risk + $(if (@($tr.Techniques).Count -gt 0) { " MITRE ATT&CK: $(@($tr.Techniques) -join ', ')." } else { '' })
        $readLines = @($tr.ReadLines) + @(
            (& $screened $tr.Required 'Expected: ' 'Expected: no required value was recorded; the full report states the control''s expected state.'),
            'What was found instead is in the full report, because it can name policies and groups.')
        $whyLines = @($tr.Why, 'The full report has the detail behind this result, which can name accounts, groups and policies.')
        $impLines = @($imp.Line)
        if ($imp.Summary) { $impLines += $imp.Summary }
        foreach ($c in @($imp.Counts)) { $impLines += "$($c.Label): $($c.Text)" }
        if ($imp.Unseen) { $impLines += "Not visible to this review: $($imp.Unseen)" }
        if ($imp.Caveat) { $impLines += $imp.Caveat }
        $fixLines = @((& $screened $tr.Fix '' 'No remediation is recorded for this control.'), "License needed: $($tr.License). $($tr.LicenseState)".Trim())
        if ($tr.Track) { $fixLines += "Improvement plan: $($tr.Track)." }
        $trSteps = @(
            @('The risk', @($riskText)),
            @('What the review read', $readLines),
            @('Why it is open', $whyLines),
            @('Who a fix affects', $impLines),
            @('The fix', $fixLines)
        )
        $tHtml = '<div class="tp-card"><div class="tp-card-head"><div class="tp-card-title">' + (Esc $tr.Title) + '</div>' + (New-TPThemePill -Status $sevTone[[string]$tr.Severity] -Text $tr.Severity) + '</div>'
        $tHtml += '<div class="tp-row tp-small tp-muted"><span class="tp-mono">' + (Esc $tr.ControlId) + '</span><span>' + (Esc $tr.State) + '</span></div></div>'
        $tHtml += '<ol class="tp-list">'
        foreach ($st in $trSteps) {
            $tHtml += '<li><strong>' + (Esc $st[0]) + '.</strong>'
            foreach ($l in @($st[1])) { $tHtml += '<p class="tp-small">' + (Esc $l) + '</p>' }
            $tHtml += '</li>'
        }
        $tHtml += '</ol><p class="tp-note">' + (Esc $traceNote) + '</p>'
        $null = $sb.Append((New-TPThemeSection -Id 'trace' -Title 'How one finding was traced' -Kicker "$tenantText, assessed $($Model.AssessedAt)" -BodyHtml $tHtml))
    }

    $null = $sb.Append((New-TPThemeFooter -GeneratedAt $GeneratedAt -ToolVersion $ToolVersion -CompanyName $theme.CompanyName -Note 'What the review observed at the time shown'))
    $html = New-TPThemeDocument -Title "Microsoft 365 snapshot: $tenantText" -Theme $theme -BodyHtml $sb.ToString() -CompactPrint

    # ── Markdown ──
    $md = [System.Text.StringBuilder]::new()
    $null = $md.AppendLine("# Microsoft 365 snapshot: $(EscMd $tenantText)")
    $null = $md.AppendLine()
    $null = $md.AppendLine("$(EscMd $theme.CompanyName) &middot; assessed $(EscMd $Model.AssessedAt)")
    $null = $md.AppendLine()
    $null = $md.AppendLine("> $(EscMd $Model.Statement)")
    $null = $md.AppendLine()
    $null = $md.AppendLine('## What was checked')
    $null = $md.AppendLine()
    $null = $md.AppendLine('| Controls scored | Not assessed | Maturity | Score | Open findings |')
    $null = $md.AppendLine('|---|---|---|---|---|')
    $scoredMd = if ($Model.ScopeRead) { "$($Model.ScoredControls) of $($Model.TotalControls)" } else { 'Not determined' }
    $unscoredMd = if ($Model.ScopeRead) { [string]$Model.UnscoredControls } else { 'Not determined' }
    $null = $md.AppendLine("| $scoredMd | $unscoredMd | $(EscMd $Model.MaturityLabel) | $(EscMd $scoreText) | $($Model.OpenTotal) ($($open.Critical) Critical, $($open.High) High) |")
    $null = $md.AppendLine()
    if ($Model.Provisional) {
        $null = $md.AppendLine((EscMd "The maturity label is provisional because the evidence is incomplete. $($Model.Qualification)".Trim()))
        $null = $md.AppendLine()
    }
    $null = $md.AppendLine('## Top findings')
    $null = $md.AppendLine()
    if ($top.Count -eq 0) { $null = $md.AppendLine('No Gap or Partial finding was recorded among the scored controls. This covers only the controls scored in this run; the next section lists what was not assessed.') }
    foreach ($t in $top) {
        $line = "- **$(EscMd $t.Title)** ($(EscMd $t.Severity), $(EscMd $t.State), ``$($t.ControlId)``): $(EscMd $t.BusinessRisk)"
        if ($t.CurrentValue) { $line += " Found: $(EscMd $t.CurrentValue)" } elseif ($t.CurrentValueNote) { $line += " _$(EscMd $t.CurrentValueNote)_" }
        $null = $md.AppendLine($line)
    }
    if ([int]$Model.MoreOpen -gt 0) { $null = $md.AppendLine(); $null = $md.AppendLine("$($Model.MoreOpen) more open finding(s) are in the full report.") }
    $null = $md.AppendLine()
    $null = $md.AppendLine('## What was not assessed')
    $null = $md.AppendLine()
    $null = $md.AppendLine("- $(EscMd $Model.ScopeNote)")
    if (-not $Model.ScopeRead) { $null = $md.AppendLine('- Which controls were assessed could not be determined for this run, so nothing on this page describes the controls that were not.') }
    foreach ($l in $na) { $null = $md.AppendLine("- $(EscMd $l.Text)") }
    $null = $md.AppendLine()
    $null = $md.AppendLine('## Next steps')
    $null = $md.AppendLine()
    if ($offer) { $null = $md.AppendLine((EscMd $offer)); $null = $md.AppendLine() }
    $null = $md.AppendLine($nextStep)
    $null = $md.AppendLine()
    if ($contact.Count -gt 0) {
        $null = $md.AppendLine("- Company: $(EscMd $theme.CompanyName)")
        foreach ($c in $contact) { $null = $md.AppendLine("- $($c[0]): $(EscMd $c[1])") }
    } else {
        $null = $md.AppendLine($noContact)
    }
    $null = $md.AppendLine()
    if ($trOn) {
        $null = $md.AppendLine("## How one finding was traced: $(EscMd $tr.Title) (``$($tr.ControlId)``, $(EscMd $tr.Severity), $(EscMd $tr.State))")
        $null = $md.AppendLine()
        $n = 0
        foreach ($st in $trSteps) {
            $n++
            $null = $md.AppendLine("$n. **$(EscMd $st[0]).** $((@($st[1]) | ForEach-Object { EscMd $_ }) -join ' ')")
        }
        $null = $md.AppendLine()
        $null = $md.AppendLine((EscMd $traceNote))
        $null = $md.AppendLine()
    }
    $null = $md.AppendLine("_Generated $($GeneratedAt.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) UTC by TenantPosture $(EscMd $ToolVersion)_")

    Set-TPSensitiveFileContent -Path $htmlPath -Content $html
    Set-TPSensitiveFileContent -Path $mdPath -Content $md.ToString()
    return [ordered]@{ Html = $htmlPath; Markdown = $mdPath }
}
