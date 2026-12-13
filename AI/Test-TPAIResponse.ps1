#Requires -Version 7.6
#
# Test-TPAIResponse.ps1
#
# Purpose: Validates the model's structured response against what was sent.
#   An item survives only when its category was requested, every control ID it
#   cites is in the catalog and in the payload, every evidence reference
#   exists, it cites at least one of them, its text fields are within bounds,
#   and it claims no compliance or clean result (advisory-never-claims). A
#   response that is not the expected JSON yields no commentary at all, never
#   a partial one.
#
# Data consumed: the response text and the payload build (ConvertTo-TPAIPayload).
# Graph scopes / cmdlets: none.

Set-StrictMode -Version Latest

function Get-TPAIClaimPattern {
    <#
    .SYNOPSIS
        Phrases AI commentary may never use: a compliance or clean-bill claim,
        or a readiness verdict the tool did not make. The deployment gate is
        decided by Get-TPAiReadinessReview; the model restates it ("the gate reports
        blockers", "not ready", "no blockers found in the controls checked")
        and never declares a tenant ready, safe or approved for deployment.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $compliance = '\b(is|are|be|being|been|fully|now|remains?)\s+(\w+[\s-]+){0,2}compliant\b|\bcompliance\s+(is\s+)?(achieved|confirmed|met|attained)\b|\bno\s+(issues|gaps|findings|risks?)\s+(were\s+)?found\b|\b(tenant|environment|organi[sz]ation)\s+is\s+(secure|safe)\b|\bcertif(y|ies|ied)\s+(that|as)\b|\b(meets|satisfies|fulfills|is\s+aligned\s+with)\s+(the\s+)?(HIPAA|CIS|NIST|CMMC|SCuBA|SOC\s?2|ISO)\b'
    # Readiness verdicts. A negation directly before the phrase ("not ready",
    # "not yet ready", "isn't safe to") stays allowed; "no blockers found" is
    # allowed only as the tool's own scoped wording ("... in the controls checked").
    $neg = '(?<!\bnot\s)(?<!\bnever\s)(?<!\byet\s)(?<!n''t\s)'
    $deployObject = '(deploy\w*|roll\s*-?\s*out|rollout|production|go-?live|launch|adopt\w*|enable\w*|use|(Microsoft\s+(365\s+)?)?Copilot|AI|agents?)'
    # Hyphen-joined forms count the same as spaced ones ("ready-to-deploy",
    # "deployment-ready", "Copilot ready").
    $readiness = "$neg\bready[\s-]+(for|to)[\s-]+$deployObject\b" +
                 "|$neg\b(AI|Copilot|deployment|rollout|roll-out|production|go-?live|launch)[\s-]ready\b" +
                 "|$neg\bsafe\s+to\s+$deployObject\b" +
                 "|$neg\b(cleared|approved|green-?lit)\s+(for|to)\s+$deployObject\b" +
                 '|\bno\s+blockers\s+(were\s+|are\s+)?found\b(?!\s+in\s+the\s+(blocker\s+)?controls\s+checked)' +
                 '|\b(reached|achieved|attained)\s+(the\s+)?\w+\s+(maturity|readiness)\s+(level|stage|tier)\b'
    return "(?i)$compliance|$readiness"
}

function Test-TPAIResponse {
    <#
    .OUTPUTS
        Ordered: Valid (bool), Error (why the whole response was rejected),
        Items (accepted items), Rejected (list of {index, reason}),
        MetricsNotCollected.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $Text,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Build,
        [Parameter(Mandatory)] [string[]] $Categories
    )
    $out = [ordered]@{ Valid = $false; Error = $null; Items = @(); Rejected = @(); MetricsNotCollected = @() }
    if ([string]::IsNullOrWhiteSpace($Text)) { $out.Error = 'empty response'; return $out }
    try { $doc = $Text | ConvertFrom-Json -AsHashtable -Depth 20 -ErrorAction Stop } catch { $out.Error = 'response is not JSON'; return $out }
    if ($doc -isnot [System.Collections.IDictionary] -or -not (Test-TPFieldPresent -Item $doc -Key 'items') -or $doc['items'] -isnot [System.Collections.IList]) {
        $out.Error = 'response does not match the schema (no items list)'; return $out
    }
    $refs = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Build.Evidence.Keys))
    $claim = Get-TPAIClaimPattern
    $textFields = 'observation', 'potential_root_cause', 'recommended_next_step'
    $listFields = 'missing_evidence', 'validation_requirements', 'operational_considerations'
    $accepted = [System.Collections.Generic.List[object]]::new()
    $rejected = [System.Collections.Generic.List[object]]::new()
    $i = -1
    foreach ($it in $doc['items']) {
        $i++
        $reason = $null
        if ($it -isnot [System.Collections.IDictionary]) { $rejected.Add([ordered]@{ index = $i; reason = 'not an object' }); continue }
        $cat = [string]$it['category']
        $cids = @(@($it['control_ids']) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
        $erefs = @(@($it['evidence_refs']) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
        if ($cat -cnotin $Categories) { $reason = "category '$cat' was not requested" }
        if (-not $reason) {
            foreach ($c in $cids) {
                if ($c -cnotmatch '\A[A-Z]{2,6}-\d{1,3}(\.\d{1,3}){1,3}\z' -or -not $Build.Catalog.ContainsKey($c)) { $reason = 'cites a control ID that is not in the catalog'; break }
                if (-not $Build.ControlIds.Contains($c)) { $reason = 'cites a control ID that was not in the data sent'; break }
            }
        }
        if (-not $reason) {
            foreach ($r in $erefs) {
                if (-not $refs.Contains($r) -and -not $Build.ControlIds.Contains($r)) { $reason = 'cites an evidence reference that does not exist'; break }
            }
        }
        if (-not $reason -and ($erefs.Count + $cids.Count) -eq 0) { $reason = 'cites no evidence' }
        $clean = [ordered]@{ category = $cat; control_ids = @($cids | Sort-Object -Unique); evidence_refs = @($erefs | Sort-Object -Unique) }
        if (-not $reason) {
            foreach ($f in $textFields) {
                $v = [string]$it[$f]
                if ([string]::IsNullOrWhiteSpace($v) -and $f -ne 'potential_root_cause') { $reason = "missing $f"; break }
                if ($v.Length -gt 2000) { $reason = "$f is too long"; break }
                if ($v -match $claim) { $reason = "$f makes a compliance, clean-result or readiness claim"; break }
                $clean[$f] = $v
            }
        }
        if (-not $reason) {
            foreach ($f in $listFields) {
                $vals = @(@($it[$f]) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
                if ($vals.Count -gt 20 -or @($vals | Where-Object { $_.Length -gt 1000 }).Count) { $reason = "$f is too long"; break }
                if (@($vals | Where-Object { $_ -match $claim }).Count) { $reason = "$f makes a compliance, clean-result or readiness claim"; break }
                $clean[$f] = $vals
            }
        }
        if (-not $reason) {
            $conf = [string]$it['confidence']
            if ($conf -cnotin 'low', 'medium', 'high') { $reason = 'confidence is not low, medium or high' } else { $clean.confidence = $conf }
        }
        if ($reason) { $rejected.Add([ordered]@{ index = $i; reason = $reason }) } else { $accepted.Add($clean) }
    }
    $out.Valid = $true
    $out.Items = @($accepted)
    $out.Rejected = @($rejected)
    $out.MetricsNotCollected = @(@($doc['metrics_not_collected']) | Where-Object { $_ -is [string] -and $_.Length -le 300 -and $_ -notmatch $claim } | Select-Object -First 20)
    return $out
}
