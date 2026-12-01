#Requires -Version 7.0
#
# Publish-TPGroupHygiene.ps1
#
# Purpose: Render the group hygiene view (Get-TPGroupHygiene) as
#   <base>-group-hygiene.html / .md for the technician: what Entra ID's group
#   naming policy is set to, the groups whose names do not match the client's
#   naming convention, and the likely duplicates for review, each with which
#   rule matched and a suggested rename or merge.
#
# Rendering rules (pinned by TP.GroupHygiene.Tests.ps1): every section shows its
#   status in words; "none found" always says it covers only what was read; a
#   duplicate is "for review", never an error; nothing says compliant or
#   secure; groups are shown by display name and object id with a member count,
#   never a member; every string (group names are tenant-controlled text) is
#   escaped; the page loads nothing.
#
# Inputs:  -Model, -OutputPath (file path of the .html), -TenantDomain,
#          -Brand, -ToolVersion, -GeneratedAt (tests).
# Data consumed: the model only. Graph scopes / cmdlets used: none.

function Get-TPGroupHygieneStatusText {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Section, [string] $Noun = 'group(s)')
    $count = [int](Get-TPObjectField -Item $Section -Key 'Count' -Default 0)
    $shown = [int](Get-TPObjectField -Item $Section -Key 'Shown' -Default 0)
    switch ([string](Get-TPObjectField -Item $Section -Key 'Status' -Default '')) {
        'Named'          { if ($shown -lt $count) { return "$shown of $count $Noun shown" } else { return "$count $Noun" } }
        'NoneFound'      { return 'None found in what this run read. This covers only the groups that were read; it does not mean none exist.' }
        'NotEstablished' { return 'Not established: the read was incomplete and found nothing, so whether any group is affected is not known.' }
        'NotConfigured'  { return 'No naming convention configured; not assessed.' }
        default          { return 'Not read in this run.' }
    }
}

# A group's member count as the read supports it.
function Get-TPGroupHygieneMemberText {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Group)
    $count = Get-TPObjectField -Item $Group -Key 'MemberCount' -Default $null
    switch ([string](Get-TPObjectField -Item $Group -Key 'MembersRead' -Default '')) {
        'Complete'  { return [string]$count }
        'Truncated' { return "at least $count" }
        default     { return 'not read' }
    }
}

function Publish-TPGroupHygiene {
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
        [AllowEmptyString()] [string] $TenantDomain = '',
        [AllowNull()] [object] $Brand,
        [string] $ToolVersion = '',
        [datetime] $GeneratedAt = [datetime]::UtcNow
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    if (-not (Get-Command ConvertTo-TPHtmlSafe -ErrorAction SilentlyContinue)) {
        throw 'ConvertTo-TPHtmlSafe is not loaded. Refusing to generate the group hygiene view without HTML escaping.'
    }
    if ((Get-TPObjectField -Item $Model -Key 'Available' -Default $null) -ne $true) {
        throw "Group hygiene view not generated: $([string](Get-TPObjectField -Item $Model -Key 'Note' -Default 'not available'))"
    }
    function EscMd { param([object] $v) ConvertTo-TPMarkdownSafe $v }
    function Esc { param([object] $v) ConvertTo-TPHtmlSafe $v }

    if (-not $PSBoundParameters.ContainsKey('Brand')) {
        $Brand = if ((Get-Variable -Name TPBrand -Scope Script -ErrorAction SilentlyContinue)) { $script:TPBrand } else { $null }
    }
    $theme = Get-TPReportTheme -Brand $Brand
    $htmlPath = if ($OutputPath -match '\.html\z') { $OutputPath } else { "$OutputPath.html" }
    $mdPath = [System.IO.Path]::ChangeExtension($htmlPath, '.md')
    $dir = Split-Path -Parent $htmlPath
    if ($dir) { $null = [System.IO.Directory]::CreateDirectory($dir) }

    $tenantText = if ($TenantDomain) { $TenantDomain } else { 'this tenant' }
    $names = $Model.StatusNames
    $tone = @{ Named = 'Warn'; NoneFound = 'Info'; NotEstablished = 'Neutral'; NotRead = 'Neutral'; NotConfigured = 'Neutral' }
    $inv = $Model.Inventory
    $policy = $Model.NamingPolicy
    $naming = $Model.NamingConvention
    $rules = @($Model.Duplicates | Where-Object { $null -ne $_ })
    $counts = $Model.Counts
    $typeNames = Get-TPGroupHygieneTypeNames

    $groupTable = { param([object[]] $Rows, [bool] $WithDetail)
        $h = '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Display name</th><th>Object id</th><th>Type</th><th>Labels</th><th>Members</th>' + $(if ($WithDetail) { '<th>What was read</th>' } else { '' }) + '</tr></thead><tbody>'
        foreach ($g in $Rows) {
            $h += '<tr><td>' + (Esc $g.DisplayName) + '</td><td class="tp-mono tp-small">' + (Esc $g.Id) + '</td><td class="tp-small">' + (Esc $g.Type) + '</td><td class="tp-small">' + (Esc (@($g.Labels) -join ', ')) + '</td><td class="tp-small">' + (Esc (Get-TPGroupHygieneMemberText -Group $g)) + '</td>'
            if ($WithDetail) { $h += '<td class="tp-small">' + (Esc $g.Detail) + '</td>' }
            $h += '</tr>'
        }
        $h + '</tbody></table></div>'
    }

    # ── HTML ──────────────────────────────────────────────────────────────────
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append((New-TPThemeMasthead -CompanyName $theme.CompanyName -Title 'Group hygiene' -Subtitle "Group names and likely duplicate groups in $tenantText, from the data this run read." -Chips @("$($inv.GroupCount) group(s) read", "Up to $($Model.CandidateCap) candidates per rule")))
    $kpis = '<div class="tp-kpis">'
    foreach ($k in $names.Keys) { $kpis += New-TPThemeKpi -Label $names[$k] -Value $counts[$k] -Note 'sections' -PillHtml (New-TPThemePill -Status $tone[$k] -Text $names[$k]) }
    $kpis += '</div>'
    $intro = '<div class="tp-banner tp-banner--info">' + (Esc $Model.Statement) + '</div>'
    $invRows = '<div class="tp-table-wrap"><table class="tp-table"><tbody>'
    $invRows += '<tr><th>Groups read</th><td>' + (Esc $inv.GroupCount) + '</td></tr>'
    foreach ($t in $inv.ByType.Keys) { $invRows += '<tr><th>' + (Esc $t) + '</th><td>' + (Esc $inv.ByType[$t]) + '</td></tr>' }
    $invRows += '<tr><th>Dynamic membership</th><td>' + (Esc $inv.Dynamic) + '</td></tr><tr><th>Synced from on-premises</th><td>' + (Esc $inv.Synced) + '</td></tr><tr><th>Role-assignable</th><td>' + (Esc $inv.RoleAssignable) + '</td></tr>'
    $memText = if ($inv.MembersRequested) { "$($inv.MembersComplete) of $($inv.GroupCount) read completely" } else { 'not read in this run' }
    $invRows += '<tr><th>Membership</th><td>' + (Esc $memText) + '</td></tr></tbody></table></div>'
    if ($inv.Note) { $invRows += '<p class="tp-note">' + (Esc $inv.Note) + '</p>' }
    $null = $sb.Append((New-TPThemeSection -Id 'summary' -Title 'Summary' -Kicker "$(1 + $rules.Count) sections" -BodyHtml ($kpis + $intro + $invRows) -First))

    # Entra ID naming policy, as read.
    $body = '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Setting</th><th>As read</th><th>Value</th></tr></thead><tbody>'
    $body += '<tr><td>Prefix and suffix requirement (PrefixSuffixNamingRequirement)</td><td class="tp-small">' + (Esc $policy.PrefixSuffix.Text) + '</td><td class="tp-mono tp-small">' + (Esc $policy.PrefixSuffix.Value) + '</td></tr>'
    $bw = $policy.BlockedWords
    $bwValue = if ($bw.State -eq 'Set') { "$($bw.Count) word(s): " + (@($bw.Words) -join ', ') + $(if ($bw.Count -gt @($bw.Words).Count) { ', ...' } else { '' }) } else { '' }
    $body += '<tr><td>Custom blocked words (CustomBlockedWordsList)</td><td class="tp-small">' + (Esc $bw.Text) + '</td><td class="tp-mono tp-small">' + (Esc $bwValue) + '</td></tr></tbody></table></div>'
    $body += '<p class="tp-note">' + (Esc $policy.Note) + '</p>'
    $null = $sb.Append((New-TPThemeSection -Id 'naming-policy' -Title 'Entra ID group naming policy' -Kicker 'As read; not judged' -BodyHtml $body))

    # Naming convention.
    $body = '<h3 style="margin:16px 0 4px">Names that do not match the convention ' + (New-TPThemePill -Status $tone[[string]$naming.Status] -Text $names[[string]$naming.Status]) + '</h3>'
    $body += '<p class="tp-small"><strong>' + (Esc (Get-TPGroupHygieneStatusText -Section $naming)) + '</strong></p>'
    if ($naming.Source) { $body += '<p class="tp-small tp-muted">Convention file: ' + (Esc $naming.Source) + $(if ($naming.IgnoreCase) { ' (case ignored)' } else { ' (case-sensitive)' }) + '</p>' }
    if (@($naming.Patterns.Keys).Count) {
        $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Applies to</th><th>Patterns (any one matches)</th></tr></thead><tbody>'
        foreach ($k in $naming.Patterns.Keys) {
            $label = if ($k -eq 'All') { 'All (types with no list of their own)' } else { $typeNames[$k] }
            $body += '<tr><td>' + (Esc $label) + '</td><td class="tp-mono tp-small">' + (Esc (@($naming.Patterns[$k]) -join '   ')) + '</td></tr>'
        }
        $body += '</tbody></table></div>'
    }
    $rows = @($naming.Groups | Where-Object { $null -ne $_ })
    if ($rows.Count) { $body += & $groupTable $rows $true }
    # The note, unless it only repeats the status line ("not configured").
    $namingNote = if ($naming.Note -and $naming.Note -ne (Get-TPGroupHygieneStatusText -Section $naming)) { [string]$naming.Note } else { '' }
    if ($namingNote) { $body += '<p class="tp-note">' + (Esc $namingNote) + '</p>' }
    $null = $sb.Append((New-TPThemeSection -Id 'naming-convention' -Title 'Naming convention' -Kicker 'Suggested renames; nothing is renamed' -BodyHtml $body))

    # Likely duplicates for review.
    $body = '<p class="tp-small tp-muted">Likely duplicates for review: each candidate says which rule matched. A match is a reason to look, not a fault.</p>'
    foreach ($r in $rules) {
        $body += '<div class="tp-review-row"><h3 style="margin:16px 0 4px">' + (Esc $r.Title) + ' ' + (New-TPThemePill -Status $tone[[string]$r.Status] -Text $names[[string]$r.Status]) + '</h3>'
        $body += '<p class="tp-small tp-muted">' + (Esc $r.Why) + '</p>'
        $body += '<p class="tp-small"><strong>' + (Esc (Get-TPGroupHygieneStatusText -Section $r -Noun 'candidate(s)')) + '</strong></p>'
        foreach ($c in @($r.Candidates | Where-Object { $null -ne $_ })) {
            $body += '<p class="tp-small"><strong>Rule matched:</strong> ' + (Esc $r.Title) + '. ' + (Esc $c.Detail) + '</p>'
            $body += & $groupTable @($c.Groups) $false
            $body += '<p class="tp-small tp-muted"><strong>Suggestion:</strong> ' + (Esc $c.Suggestion) + '</p>'
        }
        if ($r.Note) { $body += '<p class="tp-note">' + (Esc $r.Note) + '</p>' }
        $body += '</div>'
    }
    $null = $sb.Append((New-TPThemeSection -Id 'duplicates' -Title 'Likely duplicates for review' -Kicker "$($rules.Count) rules" -BodyHtml $body))
    $null = $sb.Append((New-TPThemeFooter -GeneratedAt $GeneratedAt -ToolVersion $ToolVersion -CompanyName $theme.CompanyName -Note 'A view of the data this run read; it changes no finding and no score'))
    $html = New-TPThemeDocument -Title "Group hygiene: $tenantText" -Theme $theme -BodyHtml $sb.ToString()

    # ── Markdown ──────────────────────────────────────────────────────────────
    $mdGroups = { param([object[]] $Rows, [bool] $WithDetail)
        $lines = [System.Collections.Generic.List[string]]::new()
        $lines.Add('| Display name | Object id | Type | Labels | Members |' + $(if ($WithDetail) { ' What was read |' } else { '' }))
        $lines.Add('|---|---|---|---|---|' + $(if ($WithDetail) { '---|' } else { '' }))
        foreach ($g in $Rows) {
            $lines.Add("| $(EscMd $g.DisplayName) | $(EscMd $g.Id) | $(EscMd $g.Type) | $(EscMd (@($g.Labels) -join ', ')) | $(EscMd (Get-TPGroupHygieneMemberText -Group $g)) |" + $(if ($WithDetail) { " $(EscMd $g.Detail) |" } else { '' }))
        }
        $lines -join [Environment]::NewLine
    }
    $md = [System.Text.StringBuilder]::new()
    $null = $md.AppendLine("# Group hygiene: $(EscMd $tenantText)")
    $null = $md.AppendLine()
    $null = $md.AppendLine("> $(EscMd $Model.Statement)")
    $null = $md.AppendLine()
    $null = $md.AppendLine('| ' + (@($names.Keys | ForEach-Object { $names[$_] }) -join ' | ') + ' |')
    $null = $md.AppendLine('|' + ('---|' * $names.Count))
    $null = $md.AppendLine('| ' + (@($names.Keys | ForEach-Object { $counts[$_] }) -join ' | ') + ' |')
    $null = $md.AppendLine()
    $null = $md.AppendLine("Groups read: $($inv.GroupCount). " + (@($inv.ByType.Keys | ForEach-Object { "$(EscMd $_): $($inv.ByType[$_])" }) -join '; ') + ". Dynamic membership: $($inv.Dynamic); synced from on-premises: $($inv.Synced); role-assignable: $($inv.RoleAssignable). Membership: $(EscMd $memText).")
    if ($inv.Note) { $null = $md.AppendLine(); $null = $md.AppendLine("_$(EscMd $inv.Note)_") }

    $null = $md.AppendLine()
    $null = $md.AppendLine('## Entra ID group naming policy')
    $null = $md.AppendLine()
    $null = $md.AppendLine('| Setting | As read | Value |')
    $null = $md.AppendLine('|---|---|---|')
    $null = $md.AppendLine("| Prefix and suffix requirement (PrefixSuffixNamingRequirement) | $(EscMd $policy.PrefixSuffix.Text) | $(EscMd $policy.PrefixSuffix.Value) |")
    $null = $md.AppendLine("| Custom blocked words (CustomBlockedWordsList) | $(EscMd $bw.Text) | $(EscMd $bwValue) |")
    $null = $md.AppendLine()
    $null = $md.AppendLine("_$(EscMd $policy.Note)_")

    $null = $md.AppendLine()
    $null = $md.AppendLine("## Naming convention: $(EscMd $names[[string]$naming.Status])")
    $null = $md.AppendLine()
    $null = $md.AppendLine("**$(EscMd (Get-TPGroupHygieneStatusText -Section $naming))**")
    if ($naming.Source) { $null = $md.AppendLine(); $null = $md.AppendLine("Convention file: $(EscMd $naming.Source)$(if ($naming.IgnoreCase) { ' (case ignored)' } else { ' (case-sensitive)' })") }
    foreach ($k in $naming.Patterns.Keys) {
        $label = if ($k -eq 'All') { 'All (types with no list of their own)' } else { $typeNames[$k] }
        $null = $md.AppendLine()
        $null = $md.AppendLine("- $(EscMd $label): $(@($naming.Patterns[$k] | ForEach-Object { EscMd $_ }) -join '; ')")
    }
    if ($rows.Count) { $null = $md.AppendLine(); $null = $md.AppendLine((& $mdGroups $rows $true)) }
    if ($namingNote) { $null = $md.AppendLine(); $null = $md.AppendLine("_$(EscMd $namingNote)_") }

    $null = $md.AppendLine()
    $null = $md.AppendLine('## Likely duplicates for review')
    $null = $md.AppendLine()
    $null = $md.AppendLine('Each candidate says which rule matched. A match is a reason to look, not a fault.')
    foreach ($r in $rules) {
        $null = $md.AppendLine()
        $null = $md.AppendLine("### $(EscMd $r.Title): $(EscMd $names[[string]$r.Status])")
        $null = $md.AppendLine()
        $null = $md.AppendLine("$(EscMd $r.Why)")
        $null = $md.AppendLine()
        $null = $md.AppendLine("**$(EscMd (Get-TPGroupHygieneStatusText -Section $r -Noun 'candidate(s)'))**")
        foreach ($c in @($r.Candidates | Where-Object { $null -ne $_ })) {
            $null = $md.AppendLine()
            $null = $md.AppendLine("Rule matched: $(EscMd $r.Title). $(EscMd $c.Detail)")
            $null = $md.AppendLine()
            $null = $md.AppendLine((& $mdGroups @($c.Groups) $false))
            $null = $md.AppendLine()
            $null = $md.AppendLine("Suggestion: $(EscMd $c.Suggestion)")
        }
        if ($r.Note) { $null = $md.AppendLine(); $null = $md.AppendLine("_$(EscMd $r.Note)_") }
    }
    $null = $md.AppendLine()
    $null = $md.AppendLine("_Generated $($GeneratedAt.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) UTC by TenantPosture $(EscMd $ToolVersion). A view of the data this run read; it changes no finding and no score._")

    Set-TPSensitiveFileContent -Path $htmlPath -Content $html
    Set-TPSensitiveFileContent -Path $mdPath -Content $md.ToString()
    return [ordered]@{ Html = $htmlPath; Markdown = $mdPath }
}
