#Requires -Version 7.6
#
# Get-TPPhysicalReviewItems.ps1
# TenantPosture
#
# Purpose: The question list for the physical review questionnaire: every
#          Attested and Hybrid item in Config/nist-physical.json (the controls a
#          Microsoft 365 scan cannot see, wholly or in part), with its Questions,
#          the off-tenant evidence to have ready, and any prior answer from
#          Config/physical-review/<client-slug>.psd1 for re-attestation. Tenant
#          items are judged from the scan and are never asked.
#
#          Question only: nothing here is scored, and an answer never becomes a
#          finding. Get-TPNISTPhysicalPosture shows an answer as "Attested, not
#          verified" beside the item; that is all an answer does.
#
# Inputs:  -Answers     optional (Get-TPManualReviewAnswers -Folder physical-review).
#          -ConfigPath  optional override for Config/nist-physical.json.
#
# Outputs: hashtables (wrap the call in @()), one per asked item, in config order, keyed the
#          way Publish-TPManualReviewQuestionnairePdf reads them: ControlId (the
#          NIST control), Title, Group, Scope, Questions, Question (the numbered
#          questions plus the evidence to have ready), BusinessRisk (the device
#          aspect), Reason, Bucket, and the Current* prior-answer fields.
#
# Data keys: none. Consumes Config/nist-physical.json. No Graph, no EXO, no network.

function Get-TPPhysicalReviewItems {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [object] $Answers,

        [Parameter(Mandatory = $false)]
        [string] $ConfigPath
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $defs = if ($ConfigPath) { Get-TPNISTPhysicalDefinitions -ConfigPath $ConfigPath } else { Get-TPNISTPhysicalDefinitions }
    if (-not $defs) { return }

    $answerMap = @{}
    if ($Answers) {
        $node = Get-TPObjectField -Item $Answers -Key 'Controls' -Default $null
        if ($node -is [System.Collections.IDictionary]) {
            foreach ($k in $node.Keys) { $answerMap[[string]$k] = $node[$k] }
        }
    }

    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($g in @(Get-TPObjectField -Item $defs -Key 'groups' -Default @())) {
        $groupTitle = [string](Get-TPObjectField -Item $g -Key 'Title' -Default '')
        foreach ($it in @(Get-TPObjectField -Item $g -Key 'Items' -Default @())) {
            $scope = [string](Get-TPObjectField -Item $it -Key 'Scope' -Default 'Attested')
            if ($scope -eq 'Tenant') { continue }

            $id = [string](Get-TPObjectField -Item $it -Key 'NistControl' -Default '')
            if (-not $id) { continue }

            $questions = [System.Collections.Generic.List[string]]::new()
            if (Test-TPFieldPresent -Item $it -Key 'Questions') {
                foreach ($q in @($it.Questions)) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$q)) { $questions.Add(([string]$q).Trim()) }
                }
            }

            $evidenceHint = [string](Get-TPObjectField -Item $it -Key 'OffTenantEvidence' -Default '')
            $lines = [System.Collections.Generic.List[string]]::new()
            for ($n = 0; $n -lt $questions.Count; $n++) { $lines.Add("$($n + 1). $($questions[$n])") }
            if ($evidenceHint) { $lines.Add("Evidence to have ready: $evidenceHint") }

            $reason = if ($scope -eq 'Hybrid') {
                'Partly visible from Microsoft 365: the report shows the tenant part. This answer covers the rest and is never scored.'
            } else {
                'Not visible from Microsoft 365. This answer is recorded as attested, not verified, and is never scored.'
            }

            $ans  = if ($answerMap.ContainsKey($id)) { $answerMap[$id] } else { $null }
            $poam = if ($ans) { Get-TPObjectField -Item $ans -Key 'Poam' -Default $null } else { $null }
            $cur  = { param($src, $key) if ($src) { [string](Get-TPObjectField -Item $src -Key $key -Default '') } else { '' } }

            $out.Add(@{
                ControlId             = $id
                Title                 = [string](Get-TPObjectField -Item $it -Key 'NistTitle' -Default '')
                Group                 = $groupTitle
                Scope                 = $scope
                Bucket                = $scope
                Questions             = $questions.ToArray()
                Question              = ($lines -join "`n")
                BusinessRisk          = [string](Get-TPObjectField -Item $it -Key 'DeviceAspect' -Default '')
                Reason                = $reason
                CurrentStatus         = & $cur $ans 'Status'
                CurrentEvidence       = & $cur $ans 'Evidence'
                CurrentOwner          = & $cur $ans 'Owner'
                CurrentAttestedDate   = & $cur $ans 'AttestedDate'
                CurrentNaReason       = & $cur $ans 'NotApplicableReason'
                CurrentCompensating   = & $cur $ans 'CompensatingControl'
                CurrentRiskAcceptance = & $cur $ans 'RiskAcceptance'
                CurrentPoamWeakness   = & $cur $poam 'Weakness'
                CurrentPoamRemedy     = & $cur $poam 'Remedy'
                CurrentPoamOwner      = & $cur $poam 'Owner'
                CurrentPoamDueDate    = & $cur $poam 'DueDate'
            })
        }
    }
    $out.ToArray()
}
