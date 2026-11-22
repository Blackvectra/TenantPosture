#Requires -Version 7.0
#
# Publish-TPAccountLifecycle.ps1
#
# Purpose: Render the account lifecycle view (Get-TPAccountLifecycle) as
#   <base>-account-lifecycle.html / .md for the technician: each leaver and
#   direct-access check with its status, the accounts it names (up to the cap,
#   with the total) and what the read could not establish.
#
# Rendering rules (pinned by TP.AccountLifecycle.Tests.ps1): every check shows
#   its status in words; "none found" always says it covers only what was
#   read; nothing says compliant or secure; every string is escaped; the page
#   loads nothing.
#
# Inputs:  -Model, -OutputPath (file path of the .html), -TenantDomain,
#          -Brand, -ToolVersion, -GeneratedAt (tests).
# Data consumed: the model only. Graph scopes / cmdlets used: none.

function Get-TPAccountLifecycleStatusText {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Check)
    $count = [int](Get-TPObjectField -Item $Check -Key 'Count' -Default 0)
    $shown = [int](Get-TPObjectField -Item $Check -Key 'Shown' -Default 0)
    switch ([string](Get-TPObjectField -Item $Check -Key 'Status' -Default '')) {
        'Named'          { if ($shown -lt $count) { return "$shown of $count shown" } else { return "$count account(s)" } }
        'NoneFound'      { return 'None found in what this run read. This covers only the accounts and settings that were read; it does not mean none exist.' }
        'NotEstablished' { return 'Not established: the read was incomplete and named nobody, so whether any account is affected is not known.' }
        default          { return 'Not read in this run.' }
    }
}

function Publish-TPAccountLifecycle {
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
        throw 'ConvertTo-TPHtmlSafe is not loaded. Refusing to generate the account lifecycle view without HTML escaping.'
    }
    if ((Get-TPObjectField -Item $Model -Key 'Available' -Default $false) -ne $true) {
        throw "Account lifecycle view not generated: $([string](Get-TPObjectField -Item $Model -Key 'Note' -Default 'not available'))"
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
    $groups = $Model.GroupNames
    $tone = @{ Named = 'Bad'; NoneFound = 'Info'; NotEstablished = 'Warn'; NotRead = 'Neutral' }
    $checks = @($Model.Checks | Where-Object { $null -ne $_ })
    $c = $Model.Counts

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append((New-TPThemeMasthead -CompanyName $theme.CompanyName -Title 'Account lifecycle' -Subtitle "Leavers and direct access in $tenantText, from the data this run read." -Chips @("$($checks.Count) checks", "Up to $($Model.AccountCap) accounts per check")))
    $kpis = '<div class="tp-kpis">'
    foreach ($k in $names.Keys) { $kpis += New-TPThemeKpi -Label $names[$k] -Value $c[$k] -Note 'checks' -PillHtml (New-TPThemePill -Status $tone[$k] -Text $names[$k]) }
    $kpis += '</div>'
    $intro = '<div class="tp-banner tp-banner--info">' + (Esc $Model.Statement) + '</div>'
    $null = $sb.Append((New-TPThemeSection -Id 'summary' -Title 'Summary' -Kicker "$($checks.Count) checks" -BodyHtml ($kpis + $intro) -First))

    foreach ($g in $groups.Keys) {
        $set = @($checks | Where-Object { $_.Group -eq $g })
        if ($set.Count -eq 0) { continue }
        $body = ''
        foreach ($ch in $set) {
            $body += '<div class="tp-review-row"><h3 style="margin:16px 0 4px">' + (Esc $ch.Title) + ' ' + (New-TPThemePill -Status $tone[[string]$ch.Status] -Text $names[[string]$ch.Status]) + '</h3>'
            $body += '<p class="tp-small tp-muted">' + (Esc $ch.Why) + '</p>'
            $body += '<p class="tp-small"><strong>' + (Esc (Get-TPAccountLifecycleStatusText -Check $ch)) + '</strong></p>'
            $accts = @($ch.Accounts | Where-Object { $null -ne $_ })
            if ($accts.Count) {
                $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Display name</th><th>User principal name</th><th>What was read</th></tr></thead><tbody>'
                foreach ($a in $accts) { $body += '<tr><td>' + (Esc $a.DisplayName) + '</td><td class="tp-mono tp-small">' + (Esc $a.UserPrincipalName) + '</td><td class="tp-small">' + (Esc $a.Detail) + '</td></tr>' }
                $body += '</tbody></table></div>'
            }
            if ($ch.Note) { $body += '<p class="tp-note">' + (Esc $ch.Note) + '</p>' }
            $body += '</div>'
        }
        $null = $sb.Append((New-TPThemeSection -Id ('group-' + $g.ToLowerInvariant()) -Title $groups[$g] -Kicker "$($set.Count) check(s)" -BodyHtml $body))
    }
    $null = $sb.Append((New-TPThemeFooter -GeneratedAt $GeneratedAt -ToolVersion $ToolVersion -CompanyName $theme.CompanyName -Note 'A view of the data this run read; it changes no finding and no score'))
    $html = New-TPThemeDocument -Title "Account lifecycle: $tenantText" -Theme $theme -BodyHtml $sb.ToString()

    $md = [System.Text.StringBuilder]::new()
    $null = $md.AppendLine("# Account lifecycle: $(EscMd $tenantText)")
    $null = $md.AppendLine()
    $null = $md.AppendLine("> $(EscMd $Model.Statement)")
    $null = $md.AppendLine()
    $null = $md.AppendLine('| ' + (@($names.Keys | ForEach-Object { $names[$_] }) -join ' | ') + ' |')
    $null = $md.AppendLine('|' + ('---|' * $names.Count))
    $null = $md.AppendLine('| ' + (@($names.Keys | ForEach-Object { $c[$_] }) -join ' | ') + ' |')
    foreach ($g in $groups.Keys) {
        $set = @($checks | Where-Object { $_.Group -eq $g })
        if ($set.Count -eq 0) { continue }
        $null = $md.AppendLine()
        $null = $md.AppendLine("## $(EscMd $groups[$g])")
        foreach ($ch in $set) {
            $null = $md.AppendLine()
            $null = $md.AppendLine("### $(EscMd $ch.Title): $(EscMd $names[[string]$ch.Status])")
            $null = $md.AppendLine()
            $null = $md.AppendLine("$(EscMd $ch.Why)")
            $null = $md.AppendLine()
            $null = $md.AppendLine("**$(EscMd (Get-TPAccountLifecycleStatusText -Check $ch))**")
            $accts = @($ch.Accounts | Where-Object { $null -ne $_ })
            if ($accts.Count) {
                $null = $md.AppendLine()
                $null = $md.AppendLine('| Display name | User principal name | What was read |')
                $null = $md.AppendLine('|---|---|---|')
                foreach ($a in $accts) { $null = $md.AppendLine("| $(EscMd $a.DisplayName) | $(EscMd $a.UserPrincipalName) | $(EscMd $a.Detail) |") }
            }
            if ($ch.Note) { $null = $md.AppendLine(); $null = $md.AppendLine("_$(EscMd $ch.Note)_") }
        }
    }
    $null = $md.AppendLine()
    $null = $md.AppendLine("_Generated $($GeneratedAt.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) UTC by TenantPosture $(EscMd $ToolVersion). A view of the data this run read; it changes no finding and no score._")

    Set-TPSensitiveFileContent -Path $htmlPath -Content $html
    Set-TPSensitiveFileContent -Path $mdPath -Content $md.ToString()
    return [ordered]@{ Html = $htmlPath; Markdown = $mdPath }
}
