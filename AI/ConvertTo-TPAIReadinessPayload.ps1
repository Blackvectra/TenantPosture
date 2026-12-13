#Requires -Version 7.6
#
# ConvertTo-TPAIReadinessPayload.ps1
#
# Purpose: The transmission allowlist for AI deployment readiness, governance
#   and licensing commentary (ADR 0002, decision 4). Its input is the AI
#   readiness review model that Get-TPAiReadinessReview computes from a saved
#   results file, the same deterministic code behind
#   New-TPAiReadinessReview.ps1, so the Copilot
#   deployment gate's outcome is the tool's, never the model's. Only closed-set
#   values, numbers and text from the repository's own catalogs
#   (Config/controls.json, Config/ai-readiness-review.json) are copied. The client
#   name, the preparer, the per-account facts and the tool's sentences are
#   never sent.
#
# Data consumed: the Get-TPAiReadinessReview model (Readiness, Groups, Observed,
#   Organizational, NextSteps, ToolVersion), the parsed Config/controls.json,
#   and the operator's closed-set context (Get-TPAIContext).
# Graph scopes / cmdlets: none. Connects to nothing.

Set-StrictMode -Version Latest

$script:TPAIReadinessOutcomes = @('BlockersFound', 'NoBlockersInCheckedControls', 'NotDetermined', 'NotConfigured')
$script:TPAIGateStates        = @('Approved', 'Supplied', 'Proposed', 'Unreadable', 'NotConfigured')
$script:TPAIReviewGroups      = @('Observed', 'Verified', 'Attention', 'Attested', 'NotVerified')
$script:TPAIReviewReasons     = @('Satisfied', 'Shortfall', 'ThirdPartyDeclared', 'Observation', 'NoFinding', 'NotSelected', 'NotEvaluatedThisMode',
                                  'CheckErrored', 'EvidenceConflict', 'LicenseNotHeld', 'NotCollected', 'ManualReview', 'SkippedByOperator',
                                  'NotApplicableToTenant', 'StandardNotApproved', 'NotAssessed')
$script:TPAIRelationships     = @('AiSpecific', 'DirectAccess', 'SupportingGovernance', 'General')
$script:TPAIReviewStates      = @('Satisfied', 'Gap', 'Partial', 'NotApplicable', 'Error', 'NoFinding')
$script:TPAIEntitlementStates = @('Detected', 'NotDetected', 'NotRead')
$script:TPAICountKinds        = @('PurchasedCapacity', 'SkuAssignments', 'UniqueAssignedAccounts', 'EnumeratedAccounts')
$script:TPAISeatAssignment    = @('Assigned', 'NoneAssigned', 'Unknown')

function Get-TPAIReadinessLabel {
    <# The commentary's label for a gate outcome. The review page itself prints no verdict word; the outcome code is model data for this payload. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Outcome)
    switch ($Outcome) {
        'BlockersFound'               { 'Not ready: blockers found' }
        'NoBlockersInCheckedControls' { 'No blockers found in the controls checked' }
        'NotDetermined'               { 'Cannot be determined from this assessment' }
        default                       { 'No deployment gate is approved' }
    }
}

function ConvertTo-TPAIReadinessPayload {
    <#
    .SYNOPSIS
        The allowlisted payload for one AI readiness request.
    .PARAMETER Review
        The model Get-TPAiReadinessReview returned (Available = true).
    .PARAMETER Controls
        The control entries of Config/controls.json (trusted catalog).
    .PARAMETER Context
        The operator's closed-set context from Get-TPAIContext, or $null.
    .OUTPUTS
        The same shape as ConvertTo-TPAIPayload: Payload, Evidence, ControlIds,
        Catalog, Dropped, plus Header (the tool's own gate sentences, printed
        above the commentary in the local report and never sent).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Review,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Controls,
        [AllowNull()] [System.Collections.IDictionary] $Context
    )
    if ((Get-TPObjectField -NoEnumerate -Item $Review -Key 'Available') -ne $true) { throw 'The AI readiness review is not available for this results file.' }
    $drops = [System.Collections.Generic.List[string]]::new()
    $evidence = [ordered]@{}
    $catalog = @{}
    foreach ($c in $Controls) {
        $cid = [string](Get-TPObjectField -NoEnumerate -Item $c -Key 'ControlId')
        if (Test-TPAIToken -Value $cid -Pattern '\A[A-Z]{2,6}-\d{1,3}(\.\d{1,3}){1,3}\z') { $catalog[$cid] = $c }
    }
    $citable = [System.Collections.Generic.HashSet[string]]::new()
    $known = { param($id) $s = [string]$id; if ($catalog.ContainsKey($s)) { [void]$citable.Add($s); return $true }; $drops.Add('control'); return $false }
    $pick = { param($v, [string[]] $set) $s = [string]$v; if ($s -cin $set) { $s } else { '' } }
    # Catalog text (trusted), still held to plain text: no control characters,
    # markup, brackets or backticks, so it can carry no structure.
    $plain = { param($v, [int] $max) $s = [string]$v; if ($s -and $s.Length -le $max -and $s -cmatch '\A[^\p{C}<>`{}\[\]\\]+\z') { $s } else { '' } }

    $toolVersion = [string](Get-TPObjectField -NoEnumerate -Item $Review -Key 'ToolVersion')
    if (-not (Test-TPAIToken -Value $toolVersion -Pattern '\A\d{1,3}(\.\d{1,4}){1,3}\z')) { if ($toolVersion) { $drops.Add('toolVersion') }; $toolVersion = '' }

    # ── The Copilot deployment gate: the tool's outcome, restated ─────────────
    $rd = Get-TPObjectField -NoEnumerate -Item $Review -Key 'Readiness'
    $outcome = & $pick (Get-TPObjectField -NoEnumerate -Item $rd -Key 'Outcome') $script:TPAIReadinessOutcomes
    $gateState = & $pick (Get-TPObjectField -NoEnumerate -Item $rd -Key 'GateState') $script:TPAIGateStates
    if (-not $outcome) { throw 'The AI readiness review returned no recognized deployment-gate outcome.' }
    $gateRows = { param([string] $key, [bool] $withReason)
        foreach ($r in (Get-TPAIList -Item $rd -Key $key)) {
            $id = [string](Get-TPObjectField -NoEnumerate -Item $r -Key 'ControlId')
            if (-not (& $known $id)) { continue }
            if (-not $withReason) { $id; continue }
            [ordered]@{
                id       = $id
                severity = (& $pick (Get-TPObjectField -NoEnumerate -Item $r -Key 'Severity') $script:TPAISeverities)
                state    = (& $pick (Get-TPObjectField -NoEnumerate -Item $r -Key 'State') $script:TPAIReviewStates)
                reason   = (& $pick (Get-TPObjectField -NoEnumerate -Item $r -Key 'Reason') $script:TPAIReviewReasons)
            }
        }
    }
    $gate = [ordered]@{
        ref            = 'G1'
        outcome        = $outcome
        gateState      = $gateState
        # A supplied list (-BlockerControlIds) has no approval record; say so.
        decidedBy      = $(if ($gateState -eq 'Supplied') { 'TenantPosture (Get-TPAiReadinessReview over a blocker list supplied for this run, which has no recorded approval), not the model' }
                           else { 'TenantPosture (Get-TPAiReadinessReview over the approved blocker list in Config/tp-standards.json), not the model' })
        blockers       = @(& $gateRows 'Blockers' $true)
        passed         = @(& $gateRows 'Passed' $false)
        notVerified    = @(& $gateRows 'NotVerified' $true)
        doesNotApply   = @(& $gateRows 'DoesNotApply' $false)
        invalidIdCount = @(Get-TPAIList -Item $rd -Key 'InvalidIds').Count
    }
    $gateLabel = Get-TPAIReadinessLabel -Outcome $outcome
    $evidence['G1'] = "Copilot deployment gate, computed by the tool: $gateLabel (blocker list $(if ($gateState) { $gateState } else { 'state unknown' }); $(@($gate.blockers).Count) blocker(s) recorded as a gap or partial, $(@($gate.passed).Count) passed, $(@($gate.notVerified).Count) without a verdict, $(@($gate.doesNotApply).Count) not applicable)"

    # ── The review's controls, by group ──────────────────────────────────────
    $rows = [System.Collections.Generic.List[object]]::new()
    $groups = Get-TPObjectField -NoEnumerate -Item $Review -Key 'Groups'
    $counts = [ordered]@{}
    foreach ($g in $script:TPAIReviewGroups) {
        $counts[$g] = 0
        foreach ($it in (Get-TPAIList -Item $groups -Key $g)) {
            $id = [string](Get-TPObjectField -NoEnumerate -Item $it -Key 'ControlId')
            if (-not (& $known $id)) { continue }
            $c = $catalog[$id]
            $sev = [string](Get-TPObjectField -NoEnumerate -Item $c -Key 'Severity')
            $licensed = Get-TPObjectField -NoEnumerate -Item $it -Key 'Licensed'
            $reason = & $pick (Get-TPObjectField -NoEnumerate -Item $it -Key 'Reason') $script:TPAIReviewReasons
            $rows.Add([ordered]@{
                id                 = $id
                group              = $g
                relationship       = (& $pick (Get-TPObjectField -NoEnumerate -Item $it -Key 'Relationship') $script:TPAIRelationships)
                state              = (& $pick (Get-TPObjectField -NoEnumerate -Item $it -Key 'State') $script:TPAIReviewStates)
                reason             = $reason
                severity           = $(if ($sev -cin $script:TPAISeverities) { $sev } else { '' })
                title              = (& $plain (Get-TPObjectField -NoEnumerate -Item $c -Key 'Title') 160)
                licenseRequirement = (& $plain (Get-TPObjectField -NoEnumerate -Item $c -Key 'LicenseRequirement') 160)
                licensed           = $(if ($licensed -is [bool]) { $licensed } else { $null })
                effort             = (& $plain (Get-TPObjectField -NoEnumerate -Item (Get-TPObjectField -NoEnumerate -Item $it -Key 'Impact') -Key 'Effort') 60)
            })
            $counts[$g]++
            $evidence[$id] = "$id $([string](Get-TPObjectField -NoEnumerate -Item $c -Key 'Title')): $g$(if ($reason) { " ($reason)" })"
        }
    }

    # ── Licensing as read (entitlement and seat counts; never usage) ─────────
    $obs = Get-TPObjectField -NoEnumerate -Item $Review -Key 'Observed'
    $ent = @(Get-TPAIList -Item $obs -Key 'Entitlement')
    $entOf = { param([string] $name)
        $e = @($ent | Where-Object { [string](Get-TPObjectField -NoEnumerate -Item $_ -Key 'Label') -ceq $name })
        if ($e.Count) { & $pick (Get-TPObjectField -NoEnumerate -Item $e[0] -Key 'Status') $script:TPAIEntitlementStates } else { '' }
    }
    $cop = Get-TPObjectField -NoEnumerate -Item $obs -Key 'Copilot'
    $seatCounts = @(foreach ($m in (Get-TPAIList -Item $cop -Key 'Counts')) {
        $kind = & $pick (Get-TPObjectField -NoEnumerate -Item $m -Key 'Kind') $script:TPAICountKinds
        $measure = & $plain (Get-TPObjectField -NoEnumerate -Item $m -Key 'Label') 80
        if (-not $kind -or -not $measure) { $drops.Add('seatCount'); continue }
        $val = Get-TPObjectField -NoEnumerate -Item $m -Key 'Value'
        [ordered]@{
            measure      = $measure
            value        = $(if ($val -is [int] -or $val -is [long]) { [long]$val } else { $null })
            completeness = (& $pick (Get-TPObjectField -NoEnumerate -Item $m -Key 'Completeness') @('Complete', 'Incomplete', 'NotRead'))
        }
    })
    $assign = [string](Get-TPObjectField -NoEnumerate -Item $cop -Key 'Assignment')
    $licensing = [ordered]@{
        ref            = 'L1'
        copilotAddOn   = (& $entOf 'Microsoft Copilot (paid add-on)')
        copilotStudio  = (& $entOf 'Copilot Studio')
        seatAssignment = $(if ($assign -cin $script:TPAISeatAssignment) { $assign } else { 'Unknown' })
        # Get-TPCopilotLicensingState's own reason codes.
        assignmentBasis = (& $pick (Get-TPObjectField -NoEnumerate -Item $cop -Key 'Reason') @('Established', 'AtLeast', 'NoRecognizedSku', 'LicensingNotCollected', 'StatusNotRecorded', 'MeasurementsDisagree', 'NoData', 'LegacyPositiveEvidence', 'AssignmentEvidenceMissing'))
        seatCounts     = $seatCounts
    }
    $evidence['L1'] = "Copilot licensing as read: paid add-on $(if ($licensing.copilotAddOn) { $licensing.copilotAddOn } else { 'unknown' }), Copilot Studio $(if ($licensing.copilotStudio) { $licensing.copilotStudio } else { 'unknown' }); seat assignment $($licensing.seatAssignment). Seats are licensing, not usage."

    # ── Organizational review areas (never recorded by this tool) ────────────
    $org = [System.Collections.Generic.List[object]]::new()
    foreach ($a in (Get-TPAIList -Item $Review -Key 'Organizational')) {
        $id = [string](Get-TPObjectField -NoEnumerate -Item $a -Key 'Id')
        $area = & $plain (Get-TPObjectField -NoEnumerate -Item $a -Key 'Area') 120
        if (-not (Test-TPAIToken -Value $id -Pattern '\A[a-z][a-z0-9-]{0,40}\z') -or -not $area) { $drops.Add('organizational'); continue }
        $ref = "O$($org.Count + 1)"
        $evidence[$ref] = "Organizational review area '$area': not recorded in this assessment (a decision and a record, not a tenant setting)"
        $org.Add([ordered]@{ ref = $ref; id = $id; area = $area; status = 'NotRecorded' })
    }

    # ── What the review states it does not read (its own catalog) ────────────
    $notChecked = [System.Collections.Generic.List[object]]::new()
    foreach ($n in (Get-TPAIList -Item $rd -Key 'NotChecked')) {
        $id = [string](Get-TPObjectField -NoEnumerate -Item $n -Key 'Id')
        $title = & $plain (Get-TPObjectField -NoEnumerate -Item $n -Key 'Title') 120
        if (-not (Test-TPAIToken -Value $id -Pattern '\A[a-z][a-z0-9-]{0,40}\z') -or -not $title) { $drops.Add('notChecked'); continue }
        $ref = "N$($notChecked.Count + 1)"
        $evidence[$ref] = "Not read by this assessment: $title"
        $notChecked.Add([ordered]@{ ref = $ref; id = $id; title = $title })
    }

    # ── Next steps the tool already derived (control IDs only) ───────────────
    $ns = Get-TPObjectField -NoEnumerate -Item $Review -Key 'NextSteps'
    $stepIds = { param([string] $key) @(Get-TPAIList -Item $ns -Key $key | ForEach-Object { [string](Get-TPObjectField -NoEnumerate -Item $_ -Key 'ControlId') } | Where-Object { $_ -and $citable.Contains($_) }) }
    $nextSteps = [ordered]@{
        currentCapabilities  = @(& $stepIds 'CurrentCapabilities')
        licensingOrProjects  = @(& $stepIds 'LicensingOrProjects')
        additionalCollection = @(& $stepIds 'AdditionalCollection')
        clientDecisions      = @($org | ForEach-Object { $_.ref })
    }

    $payload = [ordered]@{ schema = $script:TPAIPayloadSchema; tier = 'T'; view = 'ai_readiness'; toolVersion = $toolVersion }
    if ($Context -and $Context.Count) { $payload.context = $Context }
    $payload.gate = $gate
    $payload.groupCounts = $counts
    $payload.controls = @($rows)
    $payload.licensing = $licensing
    $payload.organizational = @($org)
    $payload.notChecked = @($notChecked)
    $payload.nextSteps = $nextSteps
    $payload.notes = @(
        'The deployment gate outcome is computed by the tool from an approved list of blocker controls. Restate it; never decide readiness yourself. NotConfigured means no list is approved, so no deployment verdict exists. NotDetermined means a blocker produced no verdict, which is never a pass.'
        'Configuration and licensing are not usage. This tool collects no Copilot usage reports, no Copilot interaction audit records and no sign-in activity to AI applications, and it does not detect AI tools outside Microsoft 365.'
        'Groups: Verified = recorded in place; Attention = gap or partial; Attested = declared by the assessor, not verified; NotVerified = no verdict (reason says why); Observed = an observation, never a safeguard.'
        'Organizational review areas are decisions and records the organization keeps; this tool does not read them.'
    )

    $header = @(
        "Copilot deployment gate (computed by the tool, not by the model): $gateLabel."
        [string](Get-TPObjectField -NoEnumerate -Item $rd -Key 'Summary')
        [string](Get-TPObjectField -NoEnumerate -Item $rd -Key 'Statement')
    ) | Where-Object { $_ }

    return [ordered]@{
        Payload    = $payload
        Evidence   = $evidence
        ControlIds = $citable
        Catalog    = $catalog
        Dropped    = $drops.Count
        Header     = @($header)
    }
}
