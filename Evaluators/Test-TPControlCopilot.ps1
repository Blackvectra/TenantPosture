#Requires -Version 7.6
#
# Test-TPControlCopilot.ps1  (v4.6.1)
# TenantPosture
#
# Purpose: Evaluators for Microsoft 365 Copilot and AI governance controls.
# Reads raw data set by Invoke-TPCollectM365Copilot (key 'M365Copilot').
#
# Controls evaluated:
#   PPL-3.1  M365 Copilot Sensitivity Label Enforcement
#   PPL-3.2  DLP Policy Active for Copilot Interactions
#   PPL-3.3  Copilot Access Restricted to Licensed Users
#   PPL-3.4  Copilot Studio Agent Publishing Governed
#   PPL-3.5  Copilot Interaction Audit Logging Active
#
# Each function follows the standard NRG evaluator contract:
#   1) Resolve control via Get-TPControlById; bail if missing.
#   2) Read raw data via Get-TPRawData -Key 'M365Copilot'.
#   3) If raw data missing or unsuccessful, register NotApplicable and return.
#   4) Decide State; call Add-TPFinding with full param block including FrameworkIds.
#
# NIST SP 800-53: AC-3 (access enforcement), AC-16 (security attributes),
#                 AU-2 (event logging), SC-28 (info-at-rest protection)
# MITRE ATT&CK:   T1530 (data from cloud storage), T1005 (data from local system)
#

# Helper: safe read of nested raw-data property
function script:Get-TPCopilotRaw {
    $raw = $null
    if (Get-Command Get-TPRawData -ErrorAction SilentlyContinue) {
        $raw = Get-TPRawData -Key 'M365Copilot'
    }
    return $raw
}

# Helper: was Purview raw data actually collected? PPL-3.2 (DLP) and PPL-3.5
# (audit) have NO Graph fallback — Invoke-TPCollectM365Copilot sources both
# exclusively from the Purview/IPPS collector, and Purview is skipped by
# default while the Copilot collector always runs. An empty DLP list or a
# disabled audit flag with Purview absent means "not evaluated", not "no
# coverage" — check the Purview raw data directly rather than scoring it.
# A Purview SECTION was read (not merely the collector ran): an empty list
# from a section that never ran is not "none configured".
function script:Test-TPCopilotPurviewSection {
    param([string] $Section)
    if (-not (Get-Command Get-TPRawData -ErrorAction SilentlyContinue)) { return $false }
    $p = Get-TPRawData -Key 'Purview'
    return [bool]($p -and $p.Success -and (Test-TPSectionCollected $p $Section))
}

# The reason the Purview collector recorded for a section it did not
# collect (a missing cmdlet, a failed read), as the sentence that ends a
# "not collected" detail; '' when none was recorded.
function script:Get-TPCopilotPurviewReason {
    param([string] $Section)
    if (-not (Get-Command Get-TPRawData -ErrorAction SilentlyContinue)) { return '' }
    return Get-TPSectionNotCollectedReason -Raw (Get-TPRawData -Key 'Purview') -Section $Section
}

function script:Test-TPCopilotPurviewCollected {
    if (-not (Get-Command Get-TPRawData -ErrorAction SilentlyContinue)) { return $false }
    $purviewRaw = Get-TPRawData -Key 'Purview'
    return [bool]($purviewRaw -and $purviewRaw.Success)
}

# The one licensing gate PPL-3.1, 3.2, 3.3 and 3.5 share (D1, 2026-11-06).
# Returns the licensing state when Copilot seats are established as assigned;
# otherwise writes the control's NotApplicable finding (with its citations)
# and returns $null. A failed, incomplete or unrecorded read is "not
# assessed", never "no Copilot": a default zero is not evidence
# (Lib/Get-TPCopilotLicensingState.ps1). Only a collected subscription list
# with no recognized Copilot SKU, or a complete measurement reading zero
# assigned seats, makes the control not applicable to the tenant.
function script:Get-TPCopilotLicensingGate {
    param(
        [Parameter(Mandatory)] [string] $ControlId,
        [Parameter(Mandatory)] [object] $Control,
        [AllowNull()] [object] $Citations,
        [Parameter(Mandatory)] [object] $Raw,
        [Parameter(Mandatory)] [string] $What
    )
    $state = Get-TPCopilotLicensingState -Raw $Raw
    if ($state.Assignment -eq 'Assigned') { return $state }
    $chat = Get-TPCopilotChatEligibilityNote
    $detail = $null
    if ($state.RecognizedSku -eq 'None') {
        $detail = "The tenant's subscription list was read and holds no subscription that this tool recognizes as Microsoft Copilot, so $What is not applicable here. $chat"
    } elseif ($state.Assignment -eq 'NoneAssigned') {
        $basis = if ($state.AssignmentEvidence -eq 'EnumeratedUsers') { 'a complete enumeration of the directory''s accounts found no account holding it' } else { 'its consumed units read zero on every recognized subscription' }
        $detail = "A recognized Copilot subscription is present but no seat is assigned ($basis), so $What is not applicable here. $chat"
    } else {
        switch ([string]$state.Reason) {
            'LicensingNotCollected' {
                $detail = (Get-TPSectionNotCollectedDetail -Raw $Raw -Section 'Licensing' -CollectorSource 'M365Copilot-Skus') +
                    " The Copilot subscription list was not read, so whether any Copilot seat exists is unknown; $What was not assessed."
            }
            'StatusNotRecorded' {
                $detail = "Copilot licensing was not assessed: this data does not record whether the subscription list was read, and it records no assigned Copilot seat, so a zero here is not evidence that Copilot is absent; $What was not assessed."
            }
            'MeasurementsDisagree' {
                $detail = "A recognized Copilot subscription is present, but the complete user enumeration found no account holding it while the subscriptions report consumed seats, so whether any seat is assigned is not established; $What was not assessed."
            }
            default {
                $detail = "A recognized Copilot subscription is present, but whether any seat is assigned could not be determined (the user enumeration did not complete and the subscriptions' consumed units were not returned); $What was not assessed."
            }
        }
    }
    Add-TPFinding -ControlId $ControlId -State 'NotApplicable' -Category $Control.Category -Title $Control.Title -FrameworkIds $Citations -Detail $detail
    return $null
}

# ── PPL-3.1  M365 Copilot Sensitivity Label Enforcement ──────────────────────
function Test-TPControlAICopilotSensitivityLabels {
    [CmdletBinding()] param()
    $cid = 'PPL-3.1'
    $ctrl = Get-TPControlById -ControlId $cid
    if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    $raw = Get-TPCopilotRaw
    if (-not $raw -or -not $raw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' `
            -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'M365Copilot collector did not run successfully.'
        return
    }

    $d = $raw.Data
    $lic = Get-TPCopilotLicensingGate -ControlId $cid -Control $ctrl -Citations $cit -Raw $raw -What 'sensitivity label enforcement for Copilot'
    if ($null -eq $lic) { return }
    $licensedPhrase = Get-TPCopilotAssignedPhrase -State $lic

    # Labels and their publishing policies come from the Purview collector's sections. A label
    # no policy publishes cannot be applied by users, so it is counted only when a label policy
    # lists one (Get-TPLabelPolicyPublishing, the rule PVW-1.4 and PVW-4.3 use). Not read is not
    # assessed, never "no labels".
    if (-not (Test-TPCopilotPurviewSection 'SensitivityLabels')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "$licensedPhrase, but sensitivity labels were not collected (the Purview SensitivityLabels section did not run); not assessed.$(Get-TPCopilotPurviewReason 'SensitivityLabels')"
        return
    }
    $pvwData    = (Get-TPRawData -Key 'Purview').Data
    $labelCount = @(@(Get-TPObjectField -Item $pvwData -Key 'SensitivityLabels' -Default @()) | Where-Object { $null -ne $_ }).Count
    $published  = $null
    if ($labelCount -gt 0) {
        if (-not (Test-TPCopilotPurviewSection 'LabelPolicies')) {
            Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
                -Detail "$labelCount sensitivity label(s) are defined, but label publishing policies were not collected, so whether users (and Copilot's label handling) can use them was not assessed.$(Get-TPCopilotPurviewReason 'LabelPolicies')"
            return
        }
        # A label policy counts only when it publishes a label (Get-TPLabelPolicyPublishing, as PVW-1.4 and PVW-4.3).
        $pub = Get-TPLabelPolicyPublishing -Policies @(Get-TPObjectField -Item $pvwData -Key 'LabelPolicies' -Default @())
        if ($pub.Publishing.Count -eq 0 -and $pub.Unread.Count -gt 0) {
            Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
                -Detail "$labelCount sensitivity label(s) are defined, but $($pub.Unread.Count) label policy(ies) did not return the labels they publish, so whether users (and Copilot's label handling) can use them was not assessed."
            return
        }
        $published = $pub.Publishing.Count -gt 0
    }
    $labelsEnabled  = ($labelCount -gt 0)
    $autoLabel      = [bool]($d.AutoLabelPoliciesEnabled ?? $false)
    # $true: the auto-labeling read happened and judged Enabled beside Mode. $false: it did not
    # happen or failed. $null: a results file from before the flag, whose AutoLabelPoliciesEnabled
    # judged Mode only, so a policy turned off could have counted.
    $autoRead       = Get-TPObjectField -Item $d -Key 'AutoLabelPoliciesRead' -Default $null

    if ($labelsEnabled -and $labelCount -gt 0 -and ($autoRead -eq $false -or ($autoLabel -and $autoRead -ne $true))) {
        $why = if ($autoRead -eq $false) { 'auto-labeling policies were not read (Get-AutoSensitivityLabelPolicy was unavailable or failed)' } else { 'this results file predates the read of each auto-labeling policy''s Enabled flag, so a policy in Mode Enable that is turned off could have counted' }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -RequiredValue 'Sensitivity labels published with an auto-labeling policy turned on (Enabled True) in Mode Enable' `
            -Detail "Sensitivity labels are configured ($labelCount label(s)), but $why; auto-labeling not assessed."
        return
    }

    if ($labelsEnabled -and $published -eq $false) {
        Add-TPFinding -ControlId $cid -State $(if ($autoLabel -and $autoRead -eq $true) { 'Partial' } else { 'Gap' }) `
            -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -CurrentValue "Labels: $labelCount; label policies publishing a label: none; Auto-label policies: $(if ($autoLabel) { 'enabled' } else { 'disabled' })" `
            -RequiredValue 'Sensitivity labels published with an auto-labeling policy turned on (Enabled True) in Mode Enable' `
            -Detail "$labelCount sensitivity label(s) are defined but no label policy publishes them, so users cannot apply them$(if ($autoLabel) { '; only the enforcing auto-labeling policy labels content' } else { ' and no auto-labeling policy is enforcing' }). Copilot can surface sensitive content that carries no label." `
            -Remediation $ctrl.Remediation
        return
    }

    if ($labelsEnabled -and $labelCount -gt 0 -and $autoLabel) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' `
            -FrameworkIds $cit `
            -CurrentValue "Labels: $labelCount; Auto-label policies: enabled" `
            -RequiredValue 'Sensitivity labels published with an auto-labeling policy turned on (Enabled True) in Mode Enable' `
            -Detail "Sensitivity labels are configured ($labelCount label(s)) and an auto-labeling policy is turned on and enforcing (Enabled True, Mode Enable) — Microsoft 365 Copilot will respect these classification boundaries when accessing and summarizing content."
    } elseif ($labelsEnabled -and $labelCount -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' `
            -FrameworkIds $cit `
            -CurrentValue "Labels: $labelCount; Auto-label policies: disabled" `
            -RequiredValue 'Auto-labeling policies active so unlabeled-but-sensitive content is still suppressed' `
            -Detail "Sensitivity labels exist ($labelCount) but no auto-labeling policy is turned on and enforcing (Enabled True, Mode Enable). Users must manually classify content; Copilot can surface sensitive files that were never labeled." `
            -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity `
            -FrameworkIds $cit `
            -CurrentValue 'No sensitivity labels configured' `
            -RequiredValue 'Sensitivity labels with Files & emails scope + auto-labeling' `
            -Detail "$licensedPhrase but no sensitivity labels are configured. Copilot can surface any document the user can access — HR, financial, contractual — with no label-based suppression. Over-sharing risk is materially amplified." `
            -Remediation $ctrl.Remediation
    }
}

# ── PPL-3.2  Copilot DLP Policy Active ────────────────────────────────────────
function Test-TPControlAICopilotDLP {
    [CmdletBinding()] param()
    $cid = 'PPL-3.2'
    $ctrl = Get-TPControlById -ControlId $cid
    if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    $raw = Get-TPCopilotRaw
    if (-not $raw -or -not $raw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' `
            -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'M365Copilot collector did not run successfully.'
        return
    }

    $lic = Get-TPCopilotLicensingGate -ControlId $cid -Control $ctrl -Citations $cit -Raw $raw -What 'DLP coverage of Copilot interactions'
    if ($null -eq $lic) { return }
    $licensedPhrase = Get-TPCopilotAssignedPhrase -State $lic

    # Judged from the Purview DLP policies and rules directly. A policy is scoped to Microsoft 365
    # Copilot only when its EnforcementPlanes name CopilotExperiences (the plane Microsoft's Copilot
    # policy carries: New-DlpCompliancePolicy, example 4); a policy NAME proves nothing, and the
    # 'Applications' workload is the location type, not the Copilot location itself. Only an
    # enforcing policy (Mode Enable) with an enabled rule counts (Get-TPDlpRuleStates), as DEF-4.5.
    if (-not (Test-TPCopilotPurviewSection 'DLPPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' `
            -Category $ctrl.Category -Title $ctrl.Title `
            -FrameworkIds $cit `
            -Detail "$licensedPhrase but DLP coverage could not be evaluated — the Purview/IPPS session did not collect data (there is no Graph fallback for Copilot DLP policies). Run the assessment with Purview included to verify DLP coverage for Copilot interactions.$(Get-TPCopilotPurviewReason 'DLPPolicies')"
        return
    }
    $pvd = (Get-TPRawData -Key 'Purview').Data
    $policies = @(@(Get-TPObjectField -Item $pvd -Key 'DLPPolicies' -Default @()) | Where-Object { $null -ne $_ })
    $nameOf = { param($p) [string](Get-TPObjectField -Item $p -Key 'Name' -Default '') }
    $copilot = @(); $unconfirmed = @()
    foreach ($p in $policies) {
        $planesRead = (Get-TPObjectField -Item $p -Key 'PlanesRead' -Default $false) -eq $true
        $planes = @(@(Get-TPObjectField -Item $p -Key 'EnforcementPlanes' -Default @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $wl = @(@(Get-TPObjectField -Item $p -Key 'Workloads' -Default @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        if ($planes -contains 'CopilotExperiences') { $copilot += $p }
        elseif (-not $planesRead -and ((@($wl | Where-Object { $_ -in @('Applications', 'Copilot', 'M365Copilot', 'CopilotExperiences') }).Count -gt 0) -or (& $nameOf $p) -match '\bCopilot\b')) { $unconfirmed += $p }
    }
    $req = 'An enforcing DLP policy (Mode Enable) scoped to the Microsoft 365 Copilot and Copilot Chat location, with at least one enabled rule'
    if ($copilot.Count -eq 0 -and $unconfirmed.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity `
            -FrameworkIds $cit `
            -CurrentValue 'No DLP policies cover Copilot' `
            -RequiredValue $req `
            -Detail "$licensedPhrase but no DLP policy is scoped to the Microsoft 365 Copilot location. Users can prompt Copilot to summarize, translate, or reformat sensitive data — bypassing every other data control." `
            -Remediation $ctrl.Remediation
        return
    }
    if (-not (Test-TPCopilotPurviewSection 'DLPRules')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -RequiredValue $req `
            -Detail "DLP rules were not collected, so whether the Copilot DLP policy(ies) ($(@(($copilot + $unconfirmed) | ForEach-Object { & $nameOf $_ } | Select-Object -First 5) -join ', ')) have an enabled rule was not assessed.$(Get-TPCopilotPurviewReason 'DLPRules')"
        return
    }
    $rules = @(Get-TPDlpRuleStates -Policies $policies -Rules @(@(Get-TPObjectField -Item $pvd -Key 'DLPRules' -Default @()) | Where-Object { $null -ne $_ }))
    $stateOf = { param($p, $st) @($rules | Where-Object { $_.Policy -eq (& $nameOf $p) -and $_.State -eq $st }) }
    $enforcing = @($copilot | Where-Object { @(& $stateOf $_ 'Enforcing').Count -gt 0 })
    # Simulation (TestWith*) is part-way, as the not-configured rule allows; Disable and
    # PendingDeletion are turned off and fall to the Gap below.
    $testMode  = @($copilot | Where-Object { @(& $stateOf $_ 'TestMode' | Where-Object { [string]$_.PolicyMode -like 'Test*' }).Count -gt 0 })
    $unknown   = @($copilot | Where-Object { @(& $stateOf $_ 'Unknown').Count -gt 0 })
    $names = { param($l) (@($l | ForEach-Object { & $nameOf $_ } | Select-Object -First 5) -join ', ') }
    if ($enforcing.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' `
            -FrameworkIds $cit `
            -CurrentValue "Enforcing Copilot DLP policy(ies): $(& $names $enforcing)" `
            -RequiredValue $req `
            -Detail "An enforcing DLP policy scoped to Microsoft 365 Copilot (EnforcementPlanes CopilotExperiences, Mode Enable) has an enabled rule: $(& $names $enforcing). What each rule restricts (sensitive information types in prompts, labeled content) is not judged here."
    } elseif ($unknown.Count -gt 0 -or ($copilot.Count -eq 0 -and $unconfirmed.Count -gt 0)) {
        $why = if ($unknown.Count -gt 0) { "the Mode of Copilot DLP policy(ies) $(& $names $unknown), or the enabled state (Disabled) of their rules, was not read or not recognized" } else { "the policies' EnforcementPlanes were not returned, so whether $(& $names $unconfirmed) is scoped to the Microsoft 365 Copilot location (and not another Applications location) could not be confirmed; a policy name or the Applications workload alone is not the Copilot location" }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -RequiredValue $req `
            -Detail "Copilot DLP coverage not assessed: $why."
    } elseif ($testMode.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' `
            -FrameworkIds $cit `
            -CurrentValue "Copilot DLP policy(ies) in test mode: $(& $names $testMode)" `
            -RequiredValue $req `
            -Detail "DLP policy(ies) scoped to Microsoft 365 Copilot exist but none enforces: $(& $names $testMode) is in test mode (simulation), so Copilot prompts and responses are monitored, not restricted." `
            -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity `
            -FrameworkIds $cit `
            -CurrentValue "Copilot DLP policy(ies) turned off or with no enabled rule: $(& $names $copilot)" `
            -RequiredValue $req `
            -Detail "DLP policy(ies) scoped to Microsoft 365 Copilot exist ($(& $names $copilot)) but none is enforcing with an enabled rule (turned off, pending deletion, or every rule disabled), so nothing is restricted." `
            -Remediation $ctrl.Remediation
    }
}

# ── PPL-3.3  Copilot Enabled Only for Licensed Users ──────────────────────────
function Test-TPControlAICopilotLicensedOnly {
    [CmdletBinding()] param()
    $cid = 'PPL-3.3'
    $ctrl = Get-TPControlById -ControlId $cid
    if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    $raw = Get-TPCopilotRaw
    if (-not $raw -or -not $raw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' `
            -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'M365Copilot collector did not run successfully.'
        return
    }

    $lic = Get-TPCopilotLicensingGate -ControlId $cid -Control $ctrl -Citations $cit -Raw $raw -What 'restricting Copilot to licensed users'
    if ($null -eq $lic) { return }

    # Judgment call (the 95% threshold and the Satisfied/Partial policy are not
    # changed by D1; that policy is D2's): M365 Copilot is licensed per user, not
    # tenant-wide, so the platform guarantees licensed-only access at the
    # entitlement layer. What we CAN check is whether the assignment looks
    # intentional (subset of users) vs. blanket (every user has a Copilot SKU,
    # which usually indicates lack of governance review). D1 corrected the
    # population, so verdicts can change: the numerator used to be every account
    # holding a seat (guests and disabled accounts included) or, when none was
    # counted, the SKUs' consumed units, over enabled members; it is now enabled
    # members holding a seat over enabled members, each account once, both from a
    # complete enumeration. A missing count is never 0.
    $ratio = $lic.Ratio
    if (-not $ratio.Available) {
        $usersWhy = [string]$lic.UsersError
        $detail = switch ([string]$ratio.Reason) {
            'ZeroDenominator' { 'The complete user enumeration counted no enabled member account, so the share of members holding a Copilot seat could not be determined; not assessed.' }
            'AssignmentsNotEstablished' { 'The enabled members holding a recognized Copilot subscription could not be counted from a complete enumeration, so the share holding a Copilot seat could not be determined; not assessed.' }
            'StatusNotRecorded' { 'This data does not record whether the license and user reads completed, so the share of enabled members holding a Copilot seat could not be determined; not assessed.' }
            default {
                if ($lic.UsersRead -in @('Failed', 'NotRun', 'NotRecorded')) {
                    (Get-TPSectionNotCollectedDetail -Raw $raw -Section 'Users' -CollectorSource 'M365Copilot-Users') + ' The share of enabled members holding a Copilot seat needs the complete user enumeration and was not assessed.'
                } else {
                    'The user enumeration did not complete' + $(if ($usersWhy) { " ($usersWhy)" } else { '' }) + ', so the share of enabled members holding a Copilot seat could not be determined; not assessed.'
                }
            }
        }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $detail
        return
    }

    $licensed = [int]$ratio.Numerator
    $total    = [int]$ratio.Denominator
    $share    = [double]$licensed / [double]$total
    $current  = "$licensed of $total enabled member account(s) hold a Copilot seat ($([math]::Round($share * 100,1))%)"

    if ($licensed -eq 0) {
        # Seats exist but only on disabled or guest accounts: no active member
        # holds licensed Copilot access, so there is nothing to restrict. Not a pass.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' `
            -FrameworkIds $cit `
            -CurrentValue $current `
            -Detail "Copilot seats are assigned, but no enabled member account holds one (0 of $total), so there is no licensed Copilot access among members to restrict. $(Get-TPCopilotChatEligibilityNote)"
    } elseif ($share -ge 0.95) {
        Add-TPFinding -ControlId $cid -State 'Partial' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' `
            -FrameworkIds $cit `
            -CurrentValue $current `
            -RequiredValue 'Group-based or PIM-time-bound assignment with documented business need' `
            -Detail "Copilot is licensed for $licensed of $total enabled member accounts — effectively the entire tenant. This pattern usually indicates blanket assignment without per-user governance review. Confirm via Entra ID > Groups > license assignment whether Copilot is gated by an approval group." `
            -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Satisfied' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' `
            -FrameworkIds $cit `
            -CurrentValue $current `
            -RequiredValue 'Copilot licensing scoped to a subset of users' `
            -Detail "Copilot is scoped to $licensed of $total enabled member accounts — licensing is bounded rather than blanket-assigned. Verify the assignment group reflects documented business need."
    }
}

# ── PPL-3.4  Copilot Studio Agent Publishing Governed ─────────────────────────
function Test-TPControlAICopilotStudio {
    [CmdletBinding()] param()
    $cid = 'PPL-3.4'
    $ctrl = Get-TPControlById -ControlId $cid
    if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    $raw = Get-TPCopilotRaw
    if (-not $raw -or -not $raw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' `
            -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'M365Copilot collector did not run successfully.'
        return
    }

    # Whether an agent is published to external channels (a public website,
    # other tenants) is a Copilot Studio / Power Platform setting that Graph
    # does not expose. The old verdict inferred it from an app registration's
    # publisherDomain — which is simply the tenant's verified domain — and
    # called an agent on contoso.com "externally published". Nothing readable
    # here answers the question either way.
    $bots = @(Get-TPObjectField -Item $raw.Data -Key 'CopilotStudioBots' -Default @())
    # The app list read is only a hint here, but an unread list is named, never
    # left to read as "none found".
    $seen = if (-not (Test-TPSectionCollected $raw 'CopilotStudioApps')) { ' The app registrations could not be read, so Copilot Studio app registrations were not listed.' } elseif ($bots.Count -gt 0) { " $($bots.Count) Copilot Studio app registration(s) were found: $((@($bots) | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?') } | Select-Object -First 5) -join ', ')." } else { '' }
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title "$($ctrl.Title) (Manual review required)" -FrameworkIds $cit `
        -Detail "This control requires manual verification — Copilot Studio agent publishing channels are not exposed by a supported read API.$seen Check Power Platform admin center > Copilot Studio (and the Copilot Studio authentication / channel settings of each agent) that no agent is published without authentication."
}

# ── PPL-3.5  Copilot Interaction Audit Logging Active ─────────────────────────
function Test-TPControlAICopilotInteractionData {
    [CmdletBinding()] param()
    $cid = 'PPL-3.5'
    $ctrl = Get-TPControlById -ControlId $cid
    if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    $raw = Get-TPCopilotRaw
    if (-not $raw -or -not $raw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' `
            -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'M365Copilot collector did not run successfully.'
        return
    }

    $d = $raw.Data
    $lic = Get-TPCopilotLicensingGate -ControlId $cid -Control $ctrl -Citations $cit -Raw $raw -What 'Copilot interaction auditing'
    if ($null -eq $lic) { return }
    $licensedPhrase = Get-TPCopilotAssignedPhrase -State $lic

    $auditRaw = Get-TPObjectField -Item $d -Key 'AuditCopilotEnabled'
    $audit = [bool]$auditRaw
    $retention = $d.CopilotInteractionRetention

    if ($null -eq $auditRaw -and (Test-TPCopilotPurviewCollected)) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' `
            -Category $ctrl.Category -Title $ctrl.Title `
            -FrameworkIds $cit `
            -Detail 'Unified Audit Log status could not be read from the Exchange Online session (Security & Compliance PowerShell always reports it as off), so Copilot interaction auditing is not assessed. Verify in Purview > Audit.'
    } elseif (-not $audit -and -not (Test-TPCopilotPurviewCollected)) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' `
            -Category $ctrl.Category -Title $ctrl.Title `
            -FrameworkIds $cit `
            -Detail "$licensedPhrase but Unified Audit Log status for Copilot interactions could not be evaluated — the Purview/IPPS session did not collect data. Run the assessment with Purview included to verify Copilot audit logging."
    } elseif (-not $audit) {
        Add-TPFinding -ControlId $cid -State 'Gap' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity `
            -FrameworkIds $cit `
            -CurrentValue 'Unified Audit Log ingestion disabled' `
            -RequiredValue 'Unified Audit Log enabled; Copilot interaction events recorded' `
            -Detail 'Copilot interaction events are not being audited: there is no record of who used Copilot, when, or which files and sites it reached, so an insider using Copilot to extract sensitive data leaves no audit trail. (Audit never holds the prompt or response text; that is reached through eDiscovery or DSPM for AI.)' `
            -Remediation $ctrl.Remediation
    } elseif ([string]$retention -notin @('copilot-location', 'policy-defined') -and -not (Test-TPCopilotPurviewSection 'AppRetentionPolicies')) {
        # The "Microsoft Copilot experiences" location is read only by
        # Get-AppRetentionCompliancePolicy; unread, "no covering policy" is unknown.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail ('Unified audit logging is on, but app retention policies (the "Microsoft Copilot experiences" location, Get-AppRetentionCompliancePolicy) were not read, so whether Copilot interactions are retained was not assessed.' + (Get-TPCopilotPurviewReason 'AppRetentionPolicies'))
    } elseif (($null -eq $retention -or [string]$retention -eq '') -and -not (Test-TPCopilotPurviewSection 'RetentionPolicies')) {
        # Audit is on, but retention policies were not read: whether one
        # covers Copilot is unknown, not "none".
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail ('Unified audit logging is on, but Purview retention policies were not collected, so whether Copilot interactions are retained beyond the default was not assessed.' + (Get-TPCopilotPurviewReason 'RetentionPolicies'))
    } elseif ([string]$retention -eq 'unread') {
        # An app retention policy's applications (or its enabled state) were not read, so
        # "no policy on the Copilot location" cannot be concluded.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Unified audit logging is on, but at least one app retention policy was returned without its applications or enabled state, so whether a policy on the "Microsoft Copilot experiences" location (User:M365Copilot) retains Copilot interactions was not read and is not assessed. Verify in Purview > Data lifecycle management > Retention policies.'
    } elseif ([string]$retention -notin @('copilot-location', 'policy-defined')) {
        $legacyNote = if ([string]$retention -eq 'legacy-ended') { ' An enabled policy on the older "Teams chats and Copilot interactions" location exists, but since 2027-01-15 Microsoft Purview treats those policies as Teams-only: they no longer retain or delete Copilot interactions, previously retained ones included.' } else { '' }
        Add-TPFinding -ControlId $cid -State 'Partial' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' `
            -FrameworkIds $cit `
            -CurrentValue $(if ($legacyNote) { 'Audit enabled; only a Teams chats and Copilot interactions policy, which no longer covers Copilot' } else { 'Audit enabled; no enabled retention policy found on the Microsoft Copilot experiences or Teams chats and Copilot interactions location' }) `
            -RequiredValue 'Audit enabled plus an enabled retention policy on the Microsoft Copilot experiences location' `
            -Detail "Unified audit logging is active, so Copilot interaction events are recorded, but no enabled app retention policy includes the `"Microsoft Copilot experiences`" location (User:M365Copilot).$legacyNote Without retention, interaction content follows default deletion and may not meet legal-hold or regulated-industry requirements." `
            -Remediation $ctrl.Remediation
    } elseif ([string]$retention -eq 'policy-defined') {
        Add-TPFinding -ControlId $cid -State 'Satisfied' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' `
            -FrameworkIds $cit `
            -CurrentValue 'Audit enabled; Copilot retained through the Teams chats and Copilot interactions location until 2027-01-15' `
            -RequiredValue 'Audit enabled + retention policy covering Copilot' `
            -Detail 'Unified audit logging is active and an enabled policy on the older "Teams chats and Copilot interactions" location retains Copilot interactions today. From 2027-01-15 Microsoft Purview treats those policies as Teams-only and they stop covering Copilot, previously retained interactions included; create a policy on the "Microsoft Copilot experiences" location before then. Audit records who used Copilot, when and which resources it reached; the prompt and response text is reached through eDiscovery or DSPM for AI.'
    } else {
        Add-TPFinding -ControlId $cid -State 'Satisfied' `
            -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' `
            -FrameworkIds $cit `
            -CurrentValue 'Audit enabled; retention policy on the Microsoft Copilot experiences location' `
            -RequiredValue 'Audit enabled + retention policy covering Copilot' `
            -Detail 'Unified audit logging is active and a retention policy covers Copilot interactions. Audit records who used Copilot, when and which resources it reached; the prompt and response text is reached through eDiscovery or DSPM for AI.'
    }
}

# ── PPL-3.6 Copilot web search setting reviewed (advisory) ────────────────────
# Whether Microsoft 365 Copilot may ground answers in web search is an
# organization's choice, so this never scores. It reports the tenant-level
# setting microsoft.copilot.allowwebsearch (beta Copilot policy settings API,
# delegated sign-in only) for review. value and policyId $null mean no
# tenant-level policy sets it, so Microsoft's default applies; this does not
# state what that default is.
function Test-TPControlCopilotWebSearchSetting {
    [CmdletBinding()] param()
    $cid = 'PPL-3.6'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $raw = Get-TPRawData -Key 'M365Copilot'
    if (-not $raw -or -not $raw.Success) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Microsoft 365 Copilot data not collected'; return }
    $status = [string](Get-TPNestedProperty -Object $raw -Path 'Data.SectionStatus.WebSearchSetting' -Default '')
    if ($status -ne 'Collected') {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail (Get-TPSectionNotReadDetail -Raw $raw -Section 'WebSearchSetting' -Scope 'CopilotPolicySettings.Read' -Mode Delegated -What 'The Copilot web search setting was')
        return
    }
    $ws = $raw.Data.WebSearchSetting
    $val = Get-TPObjectField -Item $ws -Key 'Value' -Default $null
    $policyRef = Get-TPObjectField -Item $ws -Key 'PolicyId' -Default $null
    $cur = if ($null -ne $val) { "microsoft.copilot.allowwebsearch = $val (tenant-level policy $policyRef)" } elseif ($null -ne $policyRef) { "microsoft.copilot.allowwebsearch not set in tenant-level policy $policyRef" } else { 'microsoft.copilot.allowwebsearch not set (no tenant-level policy)' }
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Remediation $ctrl.Remediation `
        -Detail "Advisory, manual review required: $cur. Confirm that whether Copilot may use web search matches the organization's data-handling decision. A setting in a group-level policy is not read by this API." `
        -CurrentValue $cur
}
