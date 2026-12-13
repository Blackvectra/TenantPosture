#Requires -Version 7.6
#
# Publish-TPDriftReport.ps1
#
# Purpose: Render the drift model (Get-TPDriftReport) as a short, internal
#   drift report: a self-contained HTML page and a Markdown copy, named
#   <tenant>-drift-<yyyyMMdd-HHmmss>.html / .md. Uses the shared report theme.
#
# Rendering rules (pinned by TP.DriftReport.Tests.ps1):
#   - Order: regressions first, then controls newly not assessed (a separate
#     section, never counted as regressions), then newly assessed controls,
#     then improvements, then the evidence.
#   - No wording says "compliant", "no issues found" or "safe"; an empty
#     section says what was compared, not that the tenant is fine.
#   - The evidence block carries both run times (UTC), tool versions, file
#     names and SHA-256; never the operator, the TenantId or a finding's Detail.
#   - Every string is escaped for its format; the page loads nothing.
#
# Inputs:  -Drift (Get-TPDriftReport), -OutputPath (folder), -Brand
#          (defaults to the loaded profile), -GeneratedAt (tests).
# Data consumed: the model only. Graph scopes / cmdlets used: none.

function Publish-TPDriftReport {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [object] $Drift,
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
        throw 'ConvertTo-TPHtmlSafe is not loaded. Refusing to generate the drift report without HTML escaping.'
    }
    if ((Get-TPObjectField -Item $Drift -Key 'Available' -Default $false) -ne $true) {
        throw "Drift report not generated: $([string](Get-TPObjectField -Item $Drift -Key 'Note' -Default 'not available'))"
    }

    function EscMd { param([object] $v) ConvertTo-TPMarkdownSafe $v }   # one Markdown rule for the whole tool
    function Esc { param([object] $v) ConvertTo-TPHtmlSafe $v }

    if (-not $PSBoundParameters.ContainsKey('Brand')) {
        $Brand = if ((Get-Variable -Name TPBrand -Scope Script -ErrorAction SilentlyContinue)) { $script:TPBrand } else { $null }
    }
    if (-not $ToolVersion -and (Get-Variable -Name TPAssessmentVersion -Scope Script -ErrorAction SilentlyContinue)) { $ToolVersion = [string]$script:TPAssessmentVersion }
    $theme = Get-TPReportTheme -Brand $Brand

    $domain = [string](Get-TPObjectField -Item $Drift -Key 'TenantDomain' -Default '')
    $tag = if ($domain) { (($domain -split '\.')[0]) -replace '[^a-zA-Z0-9-]', '' } else { '' }
    if (-not $tag) { $tag = 'tenant' }
    if (Test-Path -LiteralPath $OutputPath -PathType Leaf) { throw "OutputPath is a file, not a folder: $OutputPath" }
    $null = [System.IO.Directory]::CreateDirectory($OutputPath)
    $stamp = $GeneratedAt.ToUniversalTime().ToString('yyyyMMdd-HHmmss', [cultureinfo]::InvariantCulture)
    $htmlPath = Join-Path $OutputPath "$tag-drift-$stamp.html"
    $mdPath   = Join-Path $OutputPath "$tag-drift-$stamp.md"

    $before = $Drift.Before
    $after = $Drift.After
    $counts = $Drift.Counts
    $tenantText = if ($domain) { $domain } else { 'tenant domain not recorded' }

    # Section order, titles and what an empty section means. An empty section
    # describes the comparison, never the tenant.
    $sections = @(
        @{ Key = 'Regressions'; Id = 'regressions'; Title = 'Regressions'; Tone = 'Bad'
           Kicker = 'Verdict worse in the later run: Satisfied to Partial or Gap, or Partial to Gap'
           Empty = 'No control compared here has a worse verdict in the later run than in the earlier run.' }
        @{ Key = 'NewlyNotAssessed'; Id = 'not-assessed'; Title = 'Newly not assessed'; Tone = 'Neutral'
           Kicker = 'A verdict in the earlier run, none in the later run (not applicable, an error or no finding). Not a regression: the tool did not read it.'
           Empty = 'Every control with a verdict in the earlier run also has one in the later run.' }
        @{ Key = 'NewlyAssessed'; Id = 'newly-assessed'; Title = 'Newly assessed'; Tone = 'Info'
           Kicker = 'No verdict in the earlier run, a verdict in the later run. Not compared: there is no earlier verdict to compare with.'
           Empty = '' }
        @{ Key = 'Improvements'; Id = 'improvements'; Title = 'Improvements'; Tone = 'Good'
           Kicker = 'Open before and Satisfied after (resolved), or a Gap before and Partial after (improved)'
           Empty = 'No control compared here has a better verdict in the later run.' }
    )
    $label = @{ Regressions = 'regression(s)'; NewlyNotAssessed = 'newly not assessed'; NewlyAssessed = 'newly assessed'; Improvements = 'improvement(s)' }
    $scopeText = {
        param($info)
        $parts = @()
        $parts += switch ($info.Scope) { 'Partial' { 'Partial run' } 'Quick' { 'Quick scan (Critical and High only)' } default { 'Full run' } }
        if (@($info.Include).Count) { $parts += '-ControlId ' + (@($info.Include) -join ', ') }
        if (@($info.Exclude).Count) { $parts += '-ExcludeControlId ' + (@($info.Exclude) -join ', ') }
        return ($parts -join '; ')
    }

    # ── HTML ──
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append((New-TPThemeMasthead -CompanyName $theme.CompanyName -Title 'Drift report' -Subtitle "Changes since the previous run for $tenantText" -Chips @("Earlier $($before.RunTime)", "Later $($after.RunTime)")))
    $pills = (@($sections | Where-Object { [int]$counts[$_.Key] -gt 0 } | ForEach-Object { New-TPThemePill -Status $_.Tone -Text "$($counts[$_.Key]) $($label[$_.Key])" })) -join ' '
    $null = $sb.Append('<div class="tp-kpis">' + (New-TPThemeKpi -Label 'Result' -Value $Drift.Headline -PillHtml ('<div class="tp-row">' + $pills + '</div>')) + '</div>')
    $null = $sb.Append('<div class="tp-banner tp-banner--info">' + (Esc $Drift.Statement) + '</div>')
    $first = $true
    foreach ($s in $sections) {
        $rows = @($Drift[$s.Key])
        if ($rows.Count -eq 0 -and -not $s.Empty) { continue }
        if ($rows.Count -eq 0) {
            $body = '<p class="tp-note">' + (Esc $s.Empty) + '</p>'
        } else {
            $tb = [System.Text.StringBuilder]::new('<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Control</th><th>Earlier</th><th>Later</th><th>Verdict</th></tr></thead><tbody>')
            foreach ($row in $rows) {
                $null = $tb.Append('<tr><td><span class="tp-mono">' + (Esc $row.ControlId) + '</span><div>' + (Esc $row.Title) + '</div><div class="tp-small tp-muted">' + (Esc $row.Severity) + '</div></td>')
                $null = $tb.Append('<td><strong>' + (Esc $row.BeforeState) + '</strong><div class="tp-small tp-muted">' + (Esc $row.BeforeValue) + '</div></td>')
                $null = $tb.Append('<td><strong>' + (Esc $row.AfterState) + '</strong><div class="tp-small tp-muted">' + (Esc $row.AfterValue) + '</div></td>')
                $null = $tb.Append('<td>' + (New-TPThemePill -Status $s.Tone -Text $row.Verdict) + '</td></tr>')
            }
            $null = $tb.Append('</tbody></table></div>')
            $body = $tb.ToString()
        }
        $kicker = "$($rows.Count) control(s). $($s.Kicker)"
        if ($first) {
            $null = $sb.Append((New-TPThemeSection -Id $s.Id -Title $s.Title -Kicker $kicker -BodyHtml $body -First))
            $first = $false
        } else {
            $null = $sb.Append((New-TPThemeSection -Id $s.Id -Title $s.Title -Kicker $kicker -BodyHtml $body))
        }
    }

    $ev = [System.Text.StringBuilder]::new('<div class="tp-grid">')
    foreach ($pair in @(@{ Name = 'Earlier'; Info = $before }, @{ Name = 'Later'; Info = $after })) {
        $info = $pair.Info
        $null = $ev.Append('<div class="tp-card"><h3>' + (Esc $pair.Name) + ' run</h3><dl class="tp-kv">')
        $null = $ev.Append('<dt>Assessed</dt><dd>' + (Esc $info.RunTime) + '</dd>')
        $null = $ev.Append('<dt>Tool version</dt><dd>' + (Esc $(if ($info.ToolVersion) { $info.ToolVersion } else { 'Not recorded' })) + '</dd>')
        $null = $ev.Append('<dt>Scope</dt><dd>' + (Esc (& $scopeText $info)) + '</dd>')
        $null = $ev.Append('<dt>Results file</dt><dd class="tp-mono">' + (Esc $info.FileName) + '</dd>')
        $null = $ev.Append('<dt>SHA-256</dt><dd class="tp-mono">' + (Esc $(if ($info.Sha256) { $info.Sha256 } else { 'Not computed' })) + '</dd>')
        $null = $ev.Append('</dl></div>')
    }
    $null = $ev.Append('</div>')
    $unchangedText = "$($counts['Unchanged']) control(s) have the same verdict class in both runs (still open, or Satisfied in both) and are not listed."
    $null = $ev.Append('<p class="tp-note">' + (Esc $unchangedText) + '</p>')
    foreach ($n in @($Drift.Notes)) { $null = $ev.Append('<p class="tp-note">' + (Esc $n) + '</p>') }
    $null = $sb.Append((New-TPThemeSection -Id 'evidence' -Title 'Evidence' -BodyHtml $ev.ToString()))
    $null = $sb.Append((New-TPThemeFooter -GeneratedAt $GeneratedAt -ToolVersion $ToolVersion -CompanyName $theme.CompanyName -Note 'Compares two runs of one tenant'))
    $html = New-TPThemeDocument -Title "Drift report: $tenantText" -Theme $theme -BodyHtml $sb.ToString()

    # ── Markdown ──
    $md = [System.Text.StringBuilder]::new()
    $null = $md.AppendLine("# Drift report: $(EscMd $tenantText)")
    $null = $md.AppendLine()
    $null = $md.AppendLine("$(EscMd $theme.CompanyName) &middot; generated $($GeneratedAt.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) UTC &middot; earlier run $(EscMd $before.RunTime), later run $(EscMd $after.RunTime)")
    $null = $md.AppendLine()
    $null = $md.AppendLine("**$(EscMd $Drift.Headline)**")
    $null = $md.AppendLine()
    $null = $md.AppendLine("> $(EscMd $Drift.Statement)")
    foreach ($s in $sections) {
        $rows = @($Drift[$s.Key])
        if ($rows.Count -eq 0 -and -not $s.Empty) { continue }
        $null = $md.AppendLine()
        $null = $md.AppendLine("## $(EscMd $s.Title) ($($rows.Count))")
        $null = $md.AppendLine()
        $null = $md.AppendLine("_$(EscMd $s.Kicker)_")
        $null = $md.AppendLine()
        if ($rows.Count -eq 0) { $null = $md.AppendLine((EscMd $s.Empty)); continue }
        $null = $md.AppendLine('| Control | Title | Severity | Earlier | Later | Verdict |')
        $null = $md.AppendLine('|---|---|---|---|---|---|')
        foreach ($row in $rows) {
            $bText = $row.BeforeState + $(if ($row.BeforeValue) { ': ' + $row.BeforeValue } else { '' })
            $aText = $row.AfterState + $(if ($row.AfterValue) { ': ' + $row.AfterValue } else { '' })
            $null = $md.AppendLine("| ``$($row.ControlId)`` | $(EscMd $row.Title) | $(EscMd $row.Severity) | $(EscMd $bText) | $(EscMd $aText) | **$(EscMd $row.Verdict)** |")
        }
    }
    $null = $md.AppendLine()
    $null = $md.AppendLine('## Evidence')
    $null = $md.AppendLine()
    $null = $md.AppendLine('| | Earlier | Later |')
    $null = $md.AppendLine('|---|---|---|')
    $null = $md.AppendLine("| Assessed | $(EscMd $before.RunTime) | $(EscMd $after.RunTime) |")
    $null = $md.AppendLine("| Tool version | $(EscMd $before.ToolVersion) | $(EscMd $after.ToolVersion) |")
    $null = $md.AppendLine("| Scope | $(EscMd (& $scopeText $before)) | $(EscMd (& $scopeText $after)) |")
    $null = $md.AppendLine("| Results file | $(EscMd $before.FileName) | $(EscMd $after.FileName) |")
    $null = $md.AppendLine("| SHA-256 | ``$($before.Sha256)`` | ``$($after.Sha256)`` |")
    $null = $md.AppendLine()
    $null = $md.AppendLine((EscMd $unchangedText))
    foreach ($n in @($Drift.Notes)) { $null = $md.AppendLine(); $null = $md.AppendLine("- $(EscMd $n)") }
    $null = $md.AppendLine()
    $null = $md.AppendLine("_TenantPosture $(EscMd $ToolVersion)_")

    Set-TPSensitiveFileContent -Path $htmlPath -Content $html
    Set-TPSensitiveFileContent -Path $mdPath -Content $md.ToString()
    return [ordered]@{ Html = $htmlPath; Markdown = $mdPath }
}
