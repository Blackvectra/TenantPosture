#Requires -Version 7.0
#
# Publish-TPAIReport.ps1
#
# Purpose: Renders validated AI commentary as Markdown for the operator copy:
#   one developer report (developer and performance), one tenant advisory
#   report (tenant and framework) and one AI readiness report (ai_readiness,
#   governance and licensing). The readiness report opens with the tool's own
#   gate sentences (the build's Header), which the model never wrote. Every
#   model-written string is escaped with
#   ConvertTo-TPMarkdownSafe, the tool's one Markdown escape, so it can form no
#   link, image, HTML or heading. The evidence index and the list of metrics
#   not collected come from the payload build, not from the model.
#
# Data consumed: validated items (Test-TPAIResponse), the payload build, the
#   request result (Invoke-TPAIClaudeRequest).
# Graph scopes / cmdlets: none.

Set-StrictMode -Version Latest

function ConvertTo-TPAIReportMarkdown {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [ValidateSet('developer', 'tenant', 'readiness')] [string] $Kind,
        [Parameter(Mandatory)] [AllowNull()] [AllowEmptyCollection()] [object[]] $Items,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Build,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Request,
        [AllowEmptyCollection()] [object[]] $Rejected = @(),
        [string] $Status = 'ok'
    )
    $md = { param($v) ConvertTo-TPMarkdownSafe -Value $v }
    $sb = [System.Text.StringBuilder]::new()
    $title = switch ($Kind) {
        'developer' { 'AI commentary: developer and performance' }
        'tenant'    { 'AI commentary: tenant and framework advisory' }
        'readiness' { 'AI commentary: AI deployment readiness, governance and licensing' }
    }
    [void]$sb.AppendLine("# $title").AppendLine()
    [void]$sb.AppendLine('> **Advisory, not a finding.** Written by a language model from an allowlisted extract of the saved results. It changes no finding, score, maturity label or baseline judgment, and it has not been verified by the tool. Check each item against the evidence it cites before acting on it. Nothing here states that any organization is compliant with any framework.').AppendLine()
    # The tool's own sentences (the gate outcome and the review's summary), written
    # before anything was sent; the model restates them and cannot change them.
    # Assigned inside the branch: an if-expression would unroll @() to $null.
    $header = @()
    if ($Build.Contains('Header')) { $header = @($Build['Header'] | Where-Object { $_ }) }
    if ($header.Count) {
        [void]$sb.AppendLine('## Decided by the tool').AppendLine()
        foreach ($line in $header) { [void]$sb.AppendLine("- $(& $md $line)") }
        [void]$sb.AppendLine()
    }
    $usage = $Request['Usage']
    $tok = if ($usage) { "$($usage.input_tokens) input, $($usage.output_tokens) output" } else { 'not recorded' }
    $cost = if ($null -ne $Request['CostUsd']) { ('USD {0:N4} (list-price estimate)' -f $Request['CostUsd']) } else { 'unknown' }
    [void]$sb.AppendLine('| Run | Value |').AppendLine('|---|---|')
    [void]$sb.AppendLine("| Status | $(& $md $Status) |")
    # Model is the one the API reports serving; a request that was never served has none.
    $served = if ($Request['Model']) { & $md $Request['Model'] } else { 'none served' }
    [void]$sb.AppendLine("| Model served | $served |")
    [void]$sb.AppendLine("| Tokens | $(& $md $tok) |")
    [void]$sb.AppendLine("| Cost | $(& $md $cost) |")
    [void]$sb.AppendLine("| Duration | $(& $md ("{0:N1} s, {1} attempt(s)" -f ($Request['DurationMs'] / 1000), $Request['Attempts'])) |")
    [void]$sb.AppendLine("| Items accepted / rejected | $(@($Items).Count) / $(@($Rejected).Count) |").AppendLine()

    if (@($Items).Count -eq 0) {
        [void]$sb.AppendLine('No commentary was accepted for this run.').AppendLine()
    }
    $n = 0
    foreach ($it in $Items) {
        $n++
        $cids = @($it.control_ids)
        $head = "$n. $($it.category)" + $(if ($cids.Count) { ": $($cids -join ', ')" } else { '' })
        [void]$sb.AppendLine("## $(& $md $head)").AppendLine()
        [void]$sb.AppendLine("**Evidence:** $(& $md (@($it.evidence_refs) -join ', ')) · **Confidence:** $(& $md $it.confidence)").AppendLine()
        [void]$sb.AppendLine("**Observation.** $(& $md $it.observation)").AppendLine()
        if ($it.Contains('potential_root_cause') -and $it.potential_root_cause) { [void]$sb.AppendLine("**Potential root cause.** $(& $md $it.potential_root_cause)").AppendLine() }
        [void]$sb.AppendLine("**Recommended next step.** $(& $md $it.recommended_next_step)").AppendLine()
        foreach ($pair in @(@('missing_evidence', 'Missing evidence'), @('validation_requirements', 'Validation'), @('operational_considerations', 'Operational considerations'))) {
            $vals = @($it[$pair[0]])
            if ($vals.Count) {
                [void]$sb.AppendLine("**$($pair[1]):**")
                foreach ($v in $vals) { [void]$sb.AppendLine("- $(& $md $v)") }
                [void]$sb.AppendLine()
            }
        }
    }

    if ($Kind -eq 'developer') {
        [void]$sb.AppendLine('## Metrics this run does not record').AppendLine()
        [void]$sb.AppendLine('These are not measured by the tool today, so no comment above can rest on them:').AppendLine()
        foreach ($m in (Get-TPAIMetricsNotCollected)) { [void]$sb.AppendLine("- $(& $md $m)") }
        [void]$sb.AppendLine()
    }
    if (@($Rejected).Count) {
        [void]$sb.AppendLine('## Rejected items').AppendLine()
        [void]$sb.AppendLine('Items the model returned that failed validation and are not shown:').AppendLine()
        foreach ($r in $Rejected) { [void]$sb.AppendLine("- item $($r.index): $(& $md $r.reason)") }
        [void]$sb.AppendLine()
    }
    [void]$sb.AppendLine('## Evidence index').AppendLine()
    [void]$sb.AppendLine('What each reference means, from the saved results (written by the tool, not the model):').AppendLine()
    [void]$sb.AppendLine('| Reference | Evidence |').AppendLine('|---|---|')
    foreach ($k in $Build.Evidence.Keys) { [void]$sb.AppendLine("| $(& $md $k) | $(& $md $Build.Evidence[$k]) |") }
    return $sb.ToString()
}
