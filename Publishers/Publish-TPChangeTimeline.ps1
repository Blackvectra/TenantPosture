#Requires -Version 7.6
#
# Publish-TPChangeTimeline.ps1
#
# Purpose: Render the change-timeline model (Get-TPChangeTimeline) as an HTML
#   page (shared report theme, printable), a Markdown copy and a CSV of the
#   rows, named <tenant>-changes-<yyyyMMdd-HHmmss>.html / .md / .csv.
#
# Rendering rules (pinned by TP.ChangeTimeline.Tests.ps1):
#   - The statement of scope, the source status table (what was read, what was
#     not) and the "Not covered" list are always on the page.
#   - No wording says "compliant", "no changes" or names who made a change.
#   - Every string is escaped for its format; a CSV cell that a spreadsheet
#     would read as a formula is neutralized (ConvertTo-TPCsvCell); the page
#     loads nothing.
#
# Inputs:  -Timeline (Get-TPChangeTimeline), -OutputPath (folder), -Brand
#          (defaults to the loaded profile), -GeneratedAt (tests).
# Data consumed: the model only. Graph scopes / cmdlets used: none.

function Publish-TPChangeTimeline {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [object] $Timeline,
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
        throw 'ConvertTo-TPHtmlSafe is not loaded. Refusing to generate the change timeline without HTML escaping.'
    }
    if ((Get-TPObjectField -Item $Timeline -Key 'Available' -Default $false) -ne $true) {
        throw "Change timeline not generated: $([string](Get-TPObjectField -Item $Timeline -Key 'Note' -Default 'not available'))"
    }

    function EscMd { param([object] $v) ConvertTo-TPMarkdownSafe $v }
    function Esc { param([object] $v) ConvertTo-TPHtmlSafe $v }

    if (-not $PSBoundParameters.ContainsKey('Brand')) {
        $Brand = if ((Get-Variable -Name TPBrand -Scope Script -ErrorAction SilentlyContinue)) { $script:TPBrand } else { $null }
    }
    if (-not $ToolVersion -and (Get-Variable -Name TPAssessmentVersion -Scope Script -ErrorAction SilentlyContinue)) { $ToolVersion = [string]$script:TPAssessmentVersion }
    $theme = Get-TPReportTheme -Brand $Brand

    $domain = [string](Get-TPObjectField -Item $Timeline -Key 'TenantDomain' -Default '')
    $tag = if ($domain) { (($domain -split '\.')[0]) -replace '[^a-zA-Z0-9-]', '' } else { '' }
    if (-not $tag) { $tag = 'tenant' }
    if (Test-Path -LiteralPath $OutputPath -PathType Leaf) { throw "OutputPath is a file, not a folder: $OutputPath" }
    $null = [System.IO.Directory]::CreateDirectory($OutputPath)
    $stamp = $GeneratedAt.ToUniversalTime().ToString('yyyyMMdd-HHmmss', [cultureinfo]::InvariantCulture)
    $htmlPath = Join-Path $OutputPath "$tag-changes-$stamp.html"
    $mdPath   = Join-Path $OutputPath "$tag-changes-$stamp.md"
    $csvPath  = Join-Path $OutputPath "$tag-changes-$stamp.csv"

    $rows = @($Timeline.Rows)
    $since = [string]$Timeline.Since
    $tenantText = if ($domain) { $domain } else { 'tenant domain not recorded' }
    $tone = @{ 'Created since' = 'Good'; 'Changed since' = 'Info'; 'Before' = 'Neutral'; 'No date recorded' = 'Warn' }
    $srcTone = { param($s) if ($s -eq 'Read') { 'Good' } elseif ($s -in @('Read (truncated)', 'Read in part')) { 'Warn' } else { 'Bad' } }
    $dash = { param($v) if ($v) { $v } else { '-' } }

    # ── HTML ──
    $sb = [System.Text.StringBuilder]::new()
    $chips = @("Run $($Timeline.RunTime)")
    if ($since) { $chips += "Since $since" }
    $null = $sb.Append((New-TPThemeMasthead -CompanyName $theme.CompanyName -Title 'Change timeline' -Subtitle "Dated configuration objects for $tenantText" -Chips $chips))
    $pills = if ($since) { (@($Timeline.Counts.Keys | Where-Object { [int]$Timeline.Counts[$_] -gt 0 } | ForEach-Object { New-TPThemePill -Status $tone[$_] -Text "$($Timeline.Counts[$_]) $_" })) -join ' ' } else { '' }
    $null = $sb.Append('<div class="tp-kpis">' + (New-TPThemeKpi -Label 'Result' -Value $Timeline.Headline -PillHtml ('<div class="tp-row">' + $pills + '</div>')) + '</div>')
    $null = $sb.Append('<div class="tp-banner tp-banner--info">' + (Esc $Timeline.Statement) + '</div>')

    $head = '<th>Latest date (UTC)</th><th>Area</th><th>Object</th><th>Created</th><th>Last modified</th>' + $(if ($since) { '<th>Since ' + (Esc $since) + '</th>' } else { '' })
    $tb = [System.Text.StringBuilder]::new('<div class="tp-table-wrap"><table class="tp-table"><thead><tr>' + $head + '</tr></thead><tbody>')
    foreach ($r in $rows) {
        $latest = if ($null -ne $r.Latest) { $r.Latest.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { '-' }
        $null = $tb.Append('<tr><td class="tp-mono">' + (Esc $latest) + '</td><td>' + (Esc $r.Area) + '<div class="tp-small tp-muted">' + (Esc $r.Kind) + '</div></td>')
        $null = $tb.Append('<td>' + (Esc $r.Name) + $(if ($r.Detail) { '<div class="tp-small tp-muted">' + (Esc $r.Detail) + '</div>' } else { '' }) + '</td>')
        $null = $tb.Append('<td class="tp-mono">' + (Esc (& $dash $r.Created)) + '</td><td class="tp-mono">' + (Esc (& $dash $r.Modified)) + '</td>')
        if ($since) { $null = $tb.Append('<td>' + (New-TPThemePill -Status $tone[[string]$r.Flag] -Text $r.Flag) + '</td>') }
        $null = $tb.Append('</tr>')
    }
    $null = $tb.Append('</tbody></table></div>')
    $null = $sb.Append((New-TPThemeSection -Id 'timeline' -Title 'Timeline' -Kicker "$($rows.Count) object(s), newest first" -BodyHtml $tb.ToString() -First))

    $st = [System.Text.StringBuilder]::new('<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Source</th><th>Raw-data key</th><th>Status</th><th>Objects</th><th>With a date</th></tr></thead><tbody>')
    foreach ($s in @($Timeline.Sources)) {
        $null = $st.Append('<tr><td>' + (Esc $s.Kind) + '</td><td class="tp-mono">' + (Esc $s.Key) + '</td><td>' + (New-TPThemePill -Status (& $srcTone $s.State) -Text $s.State) + '</td><td>' + $s.Objects + '</td><td>' + $s.Dated + '</td></tr>')
    }
    $null = $st.Append('</tbody></table></div><p class="tp-note">A source that was not read is not "no changes": its objects are simply not in this timeline.</p>')
    $null = $sb.Append((New-TPThemeSection -Id 'sources' -Title 'What was read' -BodyHtml $st.ToString()))

    $nc = '<ul class="tp-list tp-note">' + ((@($Timeline.Uncovered | ForEach-Object { '<li>' + (Esc $_) + '</li>' })) -join '') + '</ul>'
    $null = $sb.Append((New-TPThemeSection -Id 'uncovered' -Title 'Not covered' -Kicker 'No dates in the results file' -BodyHtml $nc))

    $ev = '<dl class="tp-kv"><dt>Assessed</dt><dd>' + (Esc $Timeline.RunTime) + '</dd><dt>Tool version</dt><dd>' + (Esc (& $dash $Timeline.ToolVersion)) + '</dd><dt>Results file</dt><dd class="tp-mono">' + (Esc $Timeline.FileName) + '</dd><dt>SHA-256</dt><dd class="tp-mono">' + (Esc (& $dash $Timeline.Sha256)) + '</dd></dl>'
    foreach ($n in @($Timeline.Notes)) { $ev += '<p class="tp-note">' + (Esc $n) + '</p>' }
    $null = $sb.Append((New-TPThemeSection -Id 'evidence' -Title 'Evidence and limits' -BodyHtml $ev))
    $null = $sb.Append((New-TPThemeFooter -GeneratedAt $GeneratedAt -ToolVersion $ToolVersion -CompanyName $theme.CompanyName -Note 'Dates only; not an audit trail'))
    $html = New-TPThemeDocument -Title "Change timeline: $tenantText" -Theme $theme -BodyHtml $sb.ToString()

    # ── Markdown ──
    $md = [System.Text.StringBuilder]::new()
    $null = $md.AppendLine("# Change timeline: $(EscMd $tenantText)")
    $null = $md.AppendLine()
    $null = $md.AppendLine("$(EscMd $theme.CompanyName) &middot; generated $($GeneratedAt.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) UTC &middot; run $(EscMd $Timeline.RunTime)")
    $null = $md.AppendLine()
    $null = $md.AppendLine("**$(EscMd $Timeline.Headline)**")
    $null = $md.AppendLine()
    $null = $md.AppendLine("> $(EscMd $Timeline.Statement)")
    $null = $md.AppendLine()
    $null = $md.AppendLine('## Timeline')
    $null = $md.AppendLine()
    $null = $md.AppendLine('| Latest | Area | Kind | Object | Detail | Created (UTC) | Last modified (UTC) |' + $(if ($since) { " Since $(EscMd $since) |" } else { '' }))
    $null = $md.AppendLine('|---|---|---|---|---|---|---|' + $(if ($since) { '---|' } else { '' }))
    foreach ($r in $rows) {
        $latest = if ($null -ne $r.Latest) { $r.Latest.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { '-' }
        $null = $md.AppendLine("| $latest | $(EscMd $r.Area) | $(EscMd $r.Kind) | $(EscMd $r.Name) | $(EscMd (& $dash $r.Detail)) | $(EscMd (& $dash $r.Created)) | $(EscMd (& $dash $r.Modified)) |" + $(if ($since) { " $(EscMd $r.Flag) |" } else { '' }))
    }
    $null = $md.AppendLine()
    $null = $md.AppendLine('## What was read')
    $null = $md.AppendLine()
    $null = $md.AppendLine('| Source | Raw-data key | Status | Objects | With a date |')
    $null = $md.AppendLine('|---|---|---|---|---|')
    foreach ($s in @($Timeline.Sources)) { $null = $md.AppendLine("| $(EscMd $s.Kind) | ``$($s.Key)`` | $(EscMd $s.State) | $($s.Objects) | $($s.Dated) |") }
    $null = $md.AppendLine()
    $null = $md.AppendLine('## Not covered (no dates in the results file)')
    $null = $md.AppendLine()
    foreach ($u in @($Timeline.Uncovered)) { $null = $md.AppendLine("- $(EscMd $u)") }
    $null = $md.AppendLine()
    $null = $md.AppendLine('## Evidence and limits')
    $null = $md.AppendLine()
    $null = $md.AppendLine("- Results file: $(EscMd $Timeline.FileName), SHA-256 ``$($Timeline.Sha256)``, tool version $(EscMd (& $dash $Timeline.ToolVersion))")
    foreach ($n in @($Timeline.Notes)) { $null = $md.AppendLine("- $(EscMd $n)") }
    $null = $md.AppendLine()
    $null = $md.AppendLine("_TenantPosture $(EscMd $ToolVersion)_")

    # ── CSV ──
    $cols = @('Latest', 'Area', 'Kind', 'Name', 'Detail', 'CreatedUtc', 'ModifiedUtc', 'SinceFlag')
    $csv = [System.Text.StringBuilder]::new()
    $null = $csv.AppendLine(($cols | ForEach-Object { '"' + $_ + '"' }) -join ',')
    foreach ($r in $rows) {
        $latest = if ($null -ne $r.Latest) { $r.Latest.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) } else { '' }
        $cells = @($latest, $r.Area, $r.Kind, $r.Name, $r.Detail, $r.Created, $r.Modified, $(if ($since) { $r.Flag } else { '' }))
        $null = $csv.AppendLine((@($cells | ForEach-Object { '"' + ((ConvertTo-TPCsvCell $_) -replace '"', '""') + '"' })) -join ',')
    }

    Set-TPSensitiveFileContent -Path $htmlPath -Content $html
    Set-TPSensitiveFileContent -Path $mdPath -Content $md.ToString()
    Set-TPSensitiveFileContent -Path $csvPath -Content $csv.ToString()
    return [ordered]@{ Html = $htmlPath; Markdown = $mdPath; Csv = $csvPath }
}
