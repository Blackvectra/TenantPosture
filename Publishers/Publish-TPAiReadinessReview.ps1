#Requires -Version 7.6
#
# Publish-TPAiReadinessReview.ps1
#
# Purpose: Render the client-facing AI readiness review
#   (Get-TPAiReadinessReview) as <base>-ai-readiness-review.html in the shared
#   report theme, printable, and as PDF when asked (-Pdf) and a browser is
#   available (ConvertTo-TPPdf). The PDF is optional: a failed print is
#   reported and the HTML stays.
#
# Rendering rules (pinned by TP.AiReadinessReview.Tests.ps1):
#   - The thirteen sections of the model, in its order, each with the id the
#     model gives it. Every section ends with its evidence line, printed as the
#     model holds it; a section without evidence prints "Not assessed" with the
#     model's gap text. Appendix B prints the model's rows, which are built
#     from those lines.
#   - No verdict word. Section 2 lists controls with their recorded state; it
#     never says ready, not ready or blockers found, approved list or not.
#   - Microsoft Secure Score is printed as Microsoft reported it, never
#     compared; category totals only when the model carries them.
#   - Every count is rendered with its status (complete, lower bound, not
#     established, not read); an incomplete read never prints as zero.
#   - No finding detail, object id, agent or application name, tenant
#     identifier or account. Every string is escaped; the page loads and runs
#     nothing (default-src 'none').
#
# Inputs:  -Model, -OutputPath (file path of the .html; the .pdf sits beside
#          it), -Pdf, -Brand (defaults to the loaded profile), -GeneratedAt.
# Data consumed: the model only. Graph scopes / cmdlets used: none.

function Publish-TPAiReadinessReview {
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
        [switch] $Pdf,
        [AllowNull()] [object] $Brand,
        [string] $ToolVersion = '',
        [datetime] $GeneratedAt = [datetime]::UtcNow
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    if (-not (Get-Command ConvertTo-TPHtmlSafe -ErrorAction SilentlyContinue)) {
        throw 'ConvertTo-TPHtmlSafe is not loaded. Refusing to generate the AI readiness review without HTML escaping.'
    }
    if ((Get-TPObjectField -Item $Model -Key 'Available' -Default $false) -ne $true) {
        throw "AI readiness review not generated: $([string](Get-TPObjectField -Item $Model -Key 'Note' -Default 'not available'))"
    }
    function Esc { [CmdletBinding()] param([object] $value) ConvertTo-TPHtmlSafe $value }

    if (-not $PSBoundParameters.ContainsKey('Brand')) {
        $Brand = if ((Get-Variable -Name TPBrand -Scope Script -ErrorAction SilentlyContinue)) { $script:TPBrand } else { $null }
    }
    if (-not $ToolVersion) { $ToolVersion = [string]$Model.ToolVersion }
    $theme = Get-TPReportTheme -Brand $Brand
    $preparedBy = if ($Model.PreparedBy) { $Model.PreparedBy } else { $theme.CompanyName }

    $htmlPath = if ($OutputPath -match '\.html\z') { $OutputPath } else { "$OutputPath.html" }
    $pdfPath = [System.IO.Path]::ChangeExtension($htmlPath, '.pdf')
    $dir = Split-Path -Parent $htmlPath
    if ($dir) { $null = [System.IO.Directory]::CreateDirectory($dir) }

    $sevTone = @{ Critical = 'Bad'; High = 'Warn'; Medium = 'Info'; Low = 'Neutral'; Informational = 'Neutral' }
    $countTone = @{ Complete = 'Good'; LowerBound = 'Warn'; NotEstablished = 'Neutral'; NotRead = 'Neutral' }
    $countWord = @{ Complete = 'Complete'; LowerBound = 'Lower bound'; NotEstablished = 'Not established'; NotRead = 'Not read' }
    $standingTone = @{ Shortfall = 'Bad'; InPlace = 'Good'; NotAssessed = 'Neutral'; Observed = 'Info' }
    $relName = [ordered]@{ AiSpecific = 'AI-specific'; DirectAccess = 'Direct access'; SupportingGovernance = 'Supporting governance'; General = 'General' }
    # The recorded state, in words; never a verdict about deployment.
    $stateWord = {
        param($it)
        switch ([string]$it.Standing) {
            'Shortfall' { if ([string]$it.State -eq 'Partial') { 'Partly in place' } else { 'Gap' } }
            'InPlace'   { 'In place' }
            'Observed'  { 'Observation' }
            default     { 'Not assessed' }
        }
    }

    $pill = { param([string] $status, [string] $textValue) New-TPThemePill -Status $status -Text $textValue }
    $countRow = {
        param($countItem)
        $st = [string]$countItem.Status
        return '<tr><td>' + (Esc $countItem.Label) + '<div class="tp-small tp-muted">' + (Esc $countItem.Note) + '</div></td><td class="tp-num">' + (Esc $countItem.Display) + '</td><td>' + (& $pill $countTone[$st] $countWord[$st]) + '</td></tr>'
    }
    $refHtml = {
        param($reference)
        if ($null -eq $reference) { return '' }
        $url = [string](Get-TPObjectField -Item $reference -Key 'Url' -Default '')
        $title = [string](Get-TPObjectField -Item $reference -Key 'Title' -Default '')
        $when = [string](Get-TPObjectField -Item $reference -Key 'Retrieved' -Default '')
        # The link opens nothing from this page: default-src 'none' blocks every
        # load, and the reader follows it in their own browser if they choose.
        return '<div class="tp-small tp-muted">Source: <a href="' + (Esc $url) + '" rel="noopener noreferrer">' + (Esc $title) + '</a>' + (Esc " (read $when)") + '</div>'
    }
    $notAssessed = { param($s) '<div class="tp-banner tp-banner--warn"><strong>Not assessed.</strong> ' + (Esc $s.NotAssessed.Text) + '</div>' }
    $evidence = { param($s) '<p class="tp-small tp-muted tp-evidence"><strong>Evidence.</strong> ' + (Esc $s.Evidence.Text) + '</p>' }
    $controlRow = {
        param($it, [bool] $withImpact)
        $detail = (Esc $it.Text)
        if ($it.Scope) { $detail = '<strong>' + (Esc $it.Scope) + '.</strong> ' + $detail }
        if ($withImpact -and [string]$it.Standing -eq 'Shortfall') {
            $detail += '<div class="tp-small tp-muted">' + $(if ($null -ne $it.Impact) { Esc "If changed: $($it.Impact.Summary) Effort: $($it.Impact.Effort)." } else { 'Operational impact not documented.' }) + '</div>'
        }
        $detail += & $refHtml (Get-TPObjectField -Item $it -Key 'Reference' -Default $null)
        $sev = if ($it.Severity) { ' ' + (& $pill $sevTone[[string]$it.Severity] $it.Severity) } else { '' }
        $rel = if ($it.Relationship -and $relName.Contains([string]$it.Relationship)) { '<div class="tp-small tp-muted">' + (Esc $relName[[string]$it.Relationship]) + '</div>' } else { '' }
        return '<tr><td>' + (Esc $it.Title) + ' <span class="tp-muted tp-mono">' + (Esc $it.ControlId) + '</span>' + $rel + '</td><td>' + (& $pill $standingTone[[string]$it.Standing] (& $stateWord $it)) + $sev + '</td><td class="tp-small">' + $detail + '</td></tr>'
    }
    $controlTable = {
        param([object[]] $items, [string] $head, [bool] $withImpact)
        $html = '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>' + (Esc $head) + '</th><th>Recorded state</th><th>What the assessment recorded</th></tr></thead><tbody>'
        foreach ($it in @($items | Where-Object { $null -ne $_ })) { $html += & $controlRow $it $withImpact }
        return $html + '</tbody></table></div>'
    }

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append((New-TPThemeMasthead -CompanyName $preparedBy -Title 'AI readiness review' -Subtitle "Microsoft 365 configuration as it relates to Microsoft Copilot and AI use, for $($Model.ClientName)" -Chips @("Assessed $($Model.AssessedAt)", "Prepared by $preparedBy")))

    $first = $true
    foreach ($s in @($Model.Sections)) {
        $c = $s.Content
        $body = ''
        if (-not $s.Assessed -and $null -ne $s.NotAssessed) { $body += & $notAssessed $s }
        switch ([string]$s.Id) {
            'summary' {
                $body += '<div class="tp-banner tp-banner--info">' + (Esc $c.Purpose) + '</div>' +
                    '<p class="tp-small"><strong>What this is not.</strong> ' + (Esc $c.NotThis) + '</p>' +
                    '<p class="tp-small"><strong>Scope.</strong> ' + (Esc $c.Scope) + '</p>' +
                    '<p class="tp-small"><strong>Dates.</strong> ' + (Esc $c.Dates) + '</p>'
                if ($c.Hipaa) { $body += '<p class="tp-small"><strong>HIPAA wording.</strong> ' + (Esc $c.Hipaa) + '</p>' }
                $body += '<p class="tp-small"><strong>Readiness conditions.</strong> ' + (Esc $c.Conditions) + '</p>'
                if ($c.Contains('Headline') -and $c.Headline) { $body += '<p class="tp-small"><strong>Accounts.</strong> ' + (Esc $c.Headline) + '</p>' }
                $body += '<p class="tp-note">' + (Esc $c.AppendixPointer) + '</p>'
            }
            'fix-before-rollout' {
                $body += '<p class="tp-note">' + (Esc $c.Note) + '</p>'
                if (@($c.Items).Count) {
                    $body += '<p class="tp-small">' + (Esc 'The Microsoft 365 settings to fix before any rollout of Microsoft Copilot, each with the state the assessment recorded. This is a list with evidence, not a safety determination.') + '</p>'
                    $html = '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Control</th><th>Recorded state</th><th>What the assessment recorded</th></tr></thead><tbody>'
                    foreach ($it in @($c.Items)) {
                        $why = if ($it.Why) { '<div class="tp-small tp-muted">' + (Esc "Why it is listed: $($it.Why)") + '</div>' } else { '' }
                        $html += '<tr><td>' + (Esc $it.Title) + ' <span class="tp-muted tp-mono">' + (Esc $it.ControlId) + '</span></td><td>' + (& $pill $standingTone[[string]$it.Standing] (& $stateWord $it)) + '</td><td class="tp-small">' + (Esc $it.Text) + $why + '</td></tr>'
                    }
                    foreach ($bad in @($c.InvalidIds)) { $html += '<tr><td class="tp-mono">' + (Esc $bad) + '</td><td>' + (& $pill 'Neutral' 'Not assessed') + '</td><td class="tp-small">This id in the list is not a control of the installed tool.</td></tr>' }
                    $body += $html + '</tbody></table></div>'
                }
                $body += '<h3 style="margin:14px 0 8px">Not checked by this tool</h3><p class="tp-small">' + (Esc 'These bear directly on a Copilot rollout and are outside what this assessment reads. Nothing above speaks for them.') + '</p><div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Item</th><th>Why it matters</th></tr></thead><tbody>'
                foreach ($nc in @($c.NotChecked)) { $body += '<tr><td>' + (Esc $nc.Title) + '</td><td class="tp-small">' + (Esc $nc.Why) + (& $refHtml $nc.Reference) + '</td></tr>' }
                $body += '</tbody></table></div>'
            }
            'who-meets' {
                if ($s.Assessed) {
                    $body += '<div class="tp-banner tp-banner--info">' + (Esc $c.Headline) + '</div>'
                    $body += '<p class="tp-small">' + (Esc "Conditions judged: $(@($c.ConditionsInForce) -join '; ').") + '</p>'
                    $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Status</th><th class="tp-num">Accounts</th></tr></thead><tbody>'
                    foreach ($r in @($c.Counts)) { $body += '<tr><td>' + (Esc $r.Name) + '</td><td class="tp-num">' + (Esc $r.Count) + '</td></tr>' }
                    $body += '</tbody></table></div>'
                    foreach ($l in @($c.Lines)) { $body += '<p class="tp-small">' + (Esc $l) + '</p>' }
                    if (@($c.Groups).Count) {
                        $body += '<h3 style="margin:14px 0 8px">Rollout groups, in priority order</h3><div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Group</th><th class="tp-num">Accounts</th><th class="tp-num">Has Copilot</th><th class="tp-num">Meets</th><th class="tp-num">Does not meet</th><th class="tp-num">Not assessed</th></tr></thead><tbody>'
                        foreach ($g in @($c.Groups)) {
                            $note = if ($g.Note) { '<div class="tp-small tp-muted">' + (Esc $g.Note) + '</div>' } else { '' }
                            $body += '<tr><td>' + (Esc "$($g.Priority). $($g.Name)") + $note + '</td><td class="tp-num">' + (Esc $g.Total) + '</td><td class="tp-num">' + (Esc $g.Counts.HasCopilot) + '</td><td class="tp-num">' + (Esc $g.Counts.Meets) + '</td><td class="tp-num">' + (Esc $g.Counts.DoesNotMeet) + '</td><td class="tp-num">' + (Esc $g.Counts.NotAssessed) + '</td></tr>'
                        }
                        $body += '</tbody></table></div>'
                    }
                }
            }
            'appendix-a' {
                if ($s.Assessed) {
                    foreach ($grp in @($c.ByStatus)) {
                        $body += '<h3 style="margin:14px 0 8px">' + (Esc "$($grp.Name) ($(@($grp.Accounts).Count))") + '</h3>'
                        if (@($grp.Accounts).Count -eq 0) { $body += '<p class="tp-note">None.</p>'; continue }
                        $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Account</th><th>Group</th><th>Conditions</th></tr></thead><tbody>'
                        foreach ($a in @($grp.Accounts)) { $body += '<tr><td>' + (Esc $a.DisplayName) + '<div class="tp-small tp-muted tp-mono">' + (Esc $a.UPN) + '</div></td><td class="tp-small">' + (Esc $a.Group) + '</td><td class="tp-small">' + (Esc $a.Conditions) + '</td></tr>' }
                        $body += '</tbody></table></div>'
                    }
                    $body += '<h3 style="margin:14px 0 8px">' + (Esc "Excluded by the client's declaration ($(@($c.Excluded).Count))") + '</h3>'
                    if (@($c.Excluded).Count) {
                        $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Account</th><th>Kind</th><th>Reason declared</th><th>In this tenant</th></tr></thead><tbody>'
                        foreach ($e in @($c.Excluded)) { $body += '<tr><td>' + (Esc $e.DisplayName) + '<div class="tp-small tp-muted tp-mono">' + (Esc $e.UPN) + '</div></td><td>' + (Esc $e.Kind) + '</td><td class="tp-small">' + (Esc $e.Reason) + '</td><td class="tp-small">' + (Esc $e.Found) + $(if ($e.HoldsCopilot) { Esc '; holds Copilot' } else { '' }) + '</td></tr>' }
                        $body += '</tbody></table></div>'
                    } else { $body += '<p class="tp-note">None.</p>' }
                    $body += '<h3 style="margin:14px 0 8px">' + (Esc "Disabled, not counted ($(@($c.Disabled).Count))") + '</h3>'
                    if (@($c.Disabled).Count) {
                        $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Account</th><th>Note</th></tr></thead><tbody>'
                        foreach ($d in @($c.Disabled)) { $body += '<tr><td>' + (Esc $d.DisplayName) + '<div class="tp-small tp-muted tp-mono">' + (Esc $d.UPN) + '</div></td><td class="tp-small">' + (Esc $d.Note) + '</td></tr>' }
                        $body += '</tbody></table></div>'
                    } else { $body += '<p class="tp-note">None.</p>' }
                }
            }
            'copilot-licensing' {
                if ($s.Assessed) {
                    $body += '<p class="tp-note">' + (Esc $c.Statements.Usage) + '</p>'
                    $body += '<h3 style="margin:14px 0 8px">Entitlement</h3><div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Product</th><th>Subscribed SKUs</th></tr></thead><tbody>'
                    foreach ($e in @($c.Entitlement)) { $body += '<tr><td>' + (Esc $e.Label) + '</td><td>' + (Esc $e.Display) + '</td></tr>' }
                    $body += '</tbody></table></div>'
                    $body += '<p class="tp-small">' + (Esc $c.Statements.AddOn) + ' ' + (Esc $c.Statements.Chat) + '</p>'
                    $body += '<h3 style="margin:14px 0 8px">Microsoft Copilot seats</h3><p class="tp-small">' + (Esc $c.Copilot.Summary) + '</p>'
                    $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Measurement</th><th class="tp-num">Value</th><th>Status</th></tr></thead><tbody>'
                    foreach ($countItem in @($c.Copilot.Counts)) { $body += & $countRow $countItem }
                    $body += '</tbody></table></div>'
                    foreach ($it in @($c.Observations)) {
                        $body += '<div class="tp-card" style="margin:10px 0"><div class="tp-card-head"><div><span class="tp-card-title">' + (Esc $it.Title) + '</span> <span class="tp-muted tp-mono">' + (Esc $it.ControlId) + '</span></div><span class="tp-chip">Observation only</span></div><p class="tp-small">' + (Esc $it.Text) + '</p><p class="tp-small tp-muted">' + (Esc $it.Explanation) + '</p></div>'
                    }
                }
            }
            'agents' {
                if ($s.Assessed) {
                    $cs = $c.CopilotStudio
                    # The list status in the evidence line's words, never a status
                    # code: NotRecorded (an older file) reads as not recorded.
                    $statusWords = (Get-TPAiReadinessEvidence).StatusWords
                    $listWord = [string]$(if ($statusWords.Contains([string]$cs.ListStatus)) { $statusWords[[string]$cs.ListStatus] } else { $statusWords['Unknown'] })
                    $body += '<p class="tp-small">' + (Esc $cs.Summary) + '</p>'
                    $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Measurement</th><th class="tp-num">Value</th><th>Status</th></tr></thead><tbody>'
                    $body += & $countRow $cs.Agents
                    $body += & $countRow $cs.ManagedAgents
                    $body += '<tr><td>Environments listed<div class="tp-small tp-muted">' + (Esc "Environment list: $listWord. Dataverse environments: $($cs.DataverseEnvironments).") + '</div></td><td class="tp-num">' + (Esc $cs.EnvironmentsListed) + '</td><td>' + (& $pill $(if ($cs.ListStatus -eq 'Collected') { 'Good' } else { 'Neutral' }) $listWord) + '</td></tr>'
                    $whole = ($cs.EnvironmentsTruncated -eq 0 -and $cs.EnvironmentsNotRead -eq 0)
                    $body += '<tr><td>Environments read in full / in part / not at all</td><td class="tp-num">' + (Esc "$($cs.EnvironmentsRead) / $($cs.EnvironmentsTruncated) / $($cs.EnvironmentsNotRead)") + '</td><td>' + (& $pill $(if ($whole) { 'Good' } else { 'Warn' }) $(if ($whole) { 'Complete' } else { 'Partial' })) + '</td></tr>'
                    $body += '</tbody></table></div>'
                    $body += '<p class="tp-small tp-muted">' + (Esc $c.Statement) + '</p>'
                }
            }
            'tenant-controls' {
                $ss = $c.SecureScore
                $body += '<p class="tp-small"><strong>' + (Esc $ss.Text) + '</strong>' + $(if ($ss.AsOf) { Esc " (as of $($ss.AsOf))." } else { '' }) + '</p>'
                if (@($ss.CategoryTotals).Count) {
                    $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Category</th><th class="tp-num">Points</th><th class="tp-num">Control scores</th></tr></thead><tbody>'
                    foreach ($t in @($ss.CategoryTotals)) { $body += '<tr><td>' + (Esc $t.Category) + '</td><td class="tp-num">' + (Esc $t.Display) + '</td><td class="tp-num">' + (Esc $t.ControlScores) + '</td></tr>' }
                    $body += '</tbody></table></div>'
                }
                $body += '<p class="tp-small tp-muted">' + (Esc $ss.CategoryNote) + '</p>'
                $body += '<p class="tp-note">' + (Esc 'The review controls, in this order: recorded as a gap, then partly in place, then in place, then not assessed. A setting can change after the date shown, and these are the settings this tool checks, not every setting that bears on AI use.') + '</p>'
                $body += & $controlTable @($c.Items) 'Control' $true
            }
            'organizational-decisions' {
                $body += '<p class="tp-note">' + (Esc 'These are decisions and records only your organization can make. None of them is a technical finding. The roles are suggestions; nobody has been appointed by this review.') + '</p>'
                $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Area</th><th>What to decide and record</th><th>Evidence type</th><th>Suggested roles</th><th>In this review</th></tr></thead><tbody>'
                if (-not $c.Declared) { $body += '<p class="tp-note">' + (Esc 'Not recorded: no organizational decisions were declared for this review.') + '</p>' }
                foreach ($area in @($c.Areas)) {
                    $declared = if ($area.Status -eq 'Declared') { '<div class="tp-small">' + (Esc "Owner: $($area.Owner). $($area.Summary)") + '</div><div class="tp-small tp-muted">' + (Esc "$($area.Evidence); not verified by this review.") + '</div>' } else { '' }
                    $body += '<tr><td>' + (Esc $area.Area) + '</td><td class="tp-small">' + (Esc $area.Wording) + '</td><td class="tp-small">' + (Esc $area.EvidenceType) + '</td><td class="tp-small">' + (Esc (@($area.SuggestedRoles) -join ', ')) + '</td><td>' + (& $pill 'Neutral' $area.Display) + $declared + '</td></tr>'
                }
                $body += '</tbody></table></div>'
            }
            'next-steps' {
                $stepTable = {
                    param([object[]] $steps, [string] $empty)
                    $list = @($steps | Where-Object { $null -ne $_ })
                    if ($list.Count -eq 0) { return '<p class="tp-note">' + (Esc $empty) + '</p>' }
                    $html = '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Step</th><th>Evidence basis</th><th>Suggested role</th><th>Dependency</th><th>Operational impact</th><th>Verification</th></tr></thead><tbody>'
                    foreach ($st in $list) {
                        $label = (Esc $st.Title) + $(if ($st.ControlId) { ' <span class="tp-muted tp-mono">' + (Esc $st.ControlId) + '</span>' } else { '' }) + $(if ($st.Severity) { ' ' + (& $pill $sevTone[[string]$st.Severity] $st.Severity) } else { '' })
                        $html += '<tr><td>' + $label + '</td><td class="tp-small">' + (Esc $st.EvidenceBasis) + '</td><td class="tp-small">' + (Esc $st.ResponsibleRole) + '</td><td class="tp-small">' + (Esc $st.Dependency) + '</td><td class="tp-small">' + (Esc $st.OperationalImpact) + (Esc " Effort: $($st.Effort).") + '</td><td class="tp-small">' + (Esc $st.Verification) + '</td></tr>'
                    }
                    return $html + '</tbody></table></div>'
                }
                $g = $c.Groups
                $body += '<div class="tp-banner tp-banner--info">' + (Esc $c.Pointer) + '</div>'
                $body += '<p class="tp-note">' + (Esc 'Steps are grouped by what each one needs. Effort is a class, never an hour figure. Roles are suggestions.') + '</p>'
                $body += '<h3 style="margin:14px 0 8px">Improvements with current capabilities</h3>' + (& $stepTable $g.CurrentCapabilities 'None: every review control with a verdict is in place, or needs a license first.')
                $body += '<h3 style="margin:14px 0 8px">Decisions or documentation requiring the client</h3>' + (& $stepTable $g.ClientDecisions 'None.')
                $body += '<h3 style="margin:14px 0 8px">Additional collection or review needed</h3>' + (& $stepTable $g.AdditionalCollection 'None: every review control produced a verdict.')
                $body += '<h3 style="margin:14px 0 8px">Licensing or separately scoped projects</h3>' + (& $stepTable $g.LicensingOrProjects 'None.')
            }
            'appendix-b' {
                $body += '<p class="tp-note">' + (Esc 'Generated from the evidence line that ends each section: what each part did not assess, what it does not read, and every read that did not complete.') + '</p>'
                $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Section</th><th>Not assessed</th><th>Not read</th><th>Reads not complete</th></tr></thead><tbody>'
                foreach ($r in @($c.Rows)) {
                    $body += '<tr><td>' + (Esc "$($r.Number). $($r.Title)") + '</td><td class="tp-small">' + $(if ($r.NotAssessed) { Esc $r.NotAssessed } else { '' }) + '</td><td class="tp-small">' + (Esc (@($r.NotRead) -join '; ')) + '</td><td class="tp-small">' + (Esc (@($r.Incomplete | ForEach-Object { "$($_.Label): $($_.Display)" }) -join '; ')) + '</td></tr>'
                }
                $body += '</tbody></table></div>'
                $body += '<p class="tp-small"><strong>Readiness rules.</strong> ' + (Esc $c.Rules.Text) + '</p>'
                if (@($c.Rules.Blocks).Count) {
                    $body += '<div class="tp-table-wrap"><table class="tp-table"><thead><tr><th>Block</th><th>Declared</th></tr></thead><tbody>'
                    foreach ($b in @($c.Rules.Blocks)) { $body += '<tr><td>' + (Esc $b.Block) + '</td><td class="tp-small">' + (Esc $b.Text) + '</td></tr>' }
                    $body += '</tbody></table></div>'
                }
            }
            default { }
        }
        $body += & $evidence $s
        $sectionArgs = @{ Id = [string]$s.Id; Title = "$($s.Number). $($s.Title)"; BodyHtml = $body }
        if ($first) { $sectionArgs['First'] = $true; $first = $false }
        $null = $sb.Append((New-TPThemeSection @sectionArgs))
    }

    # ── Sources and provenance ───────────────────────────────────────────────
    $body = '<dl class="tp-kv">'
    foreach ($fact in @($Model.VendorFacts)) { $body += '<dt>' + (Esc $fact.Source.Title) + '</dt><dd>' + (Esc $fact.Statement) + (& $refHtml $fact.Source) + '</dd>' }
    $body += '<dt>Assessment</dt><dd>' + (Esc "Results recorded $($Model.AssessedAt) by TenantPosture $($Model.ToolVersion).") + '</dd>'
    $body += '<dt>Control mapping</dt><dd>' + (Esc "AI readiness review catalog version $($Model.CatalogVersion): $($Model.CatalogControls) of the assessment's $($Model.ControlsJsonTotal) controls, applied by the installed tool when this page was generated.") + '</dd>'
    $body += '<dt>Vendor statements</dt><dd>' + (Esc "Read from Microsoft Learn on $($Model.VendorFactsRetrieved). That is the date they were checked, not a publication or product-change date.") + '</dd></dl>'
    $null = $sb.Append((New-TPThemeSection -Id 'sources' -Title 'Sources and dates' -Kicker 'Provenance' -BodyHtml $body))

    $null = $sb.Append((New-TPThemeFooter -GeneratedAt $GeneratedAt -ToolVersion $ToolVersion -CompanyName $preparedBy -Note "Microsoft 365 configuration as read on $($Model.AssessedAt); not a risk assessment and not a compliance determination"))
    $null = $sb.Append('<style>@media print{.tp-table tr{break-inside:avoid}}</style>')
    $html = New-TPThemeDocument -Title "AI readiness review: $($Model.ClientName)" -Theme $theme -BodyHtml $sb.ToString()

    Set-TPSensitiveFileContent -Path $htmlPath -Content $html
    $out = [ordered]@{ Html = $htmlPath; Pdf = ''; PdfNote = '' }
    if ($Pdf) {
        $r = ConvertTo-TPPdf -HtmlPath $htmlPath -PdfPath $pdfPath
        if ($r.Written) { $out.Pdf = $pdfPath } else { $out.PdfNote = "HTML generated; PDF unavailable: $($r.Reason) Open the HTML in a browser and print it to PDF." }
    }
    return $out
}
