#Requires -Version 7.6
#
# Test-TPControlPurview.ps1
# Evaluates Purview controls. Reads: Get-TPRawData -Key 'Purview', and
# 'Azure-Monitoring' for PVW-3.1 (the Microsoft Sentinel Microsoft 365 data
# connector, read through Azure Resource Manager).
#
# Controls: PVW-1.1 through PVW-4.4.
#   Config/controls.json is authoritative — each control's EvaluatorFunction
#   names the function in this file that scores it.
#

function Test-TPControlPurview {
    [CmdletBinding()] param()
    $raw = Get-TPRawData -Key 'Purview'
    if (-not $raw -or -not $raw.Success) {
        foreach ($cid in @('PVW-1.1','PVW-1.2','PVW-1.3','PVW-1.4')) {
            $c = Get-TPControlById -ControlId $cid
            if ($c) {
                Add-TPFinding -ControlId $cid -State 'NotApplicable' `
                    -Category 'Compliance' -Title $c.Title `
                    -Detail 'Purview collector did not run.'
            }
        }
        return
    }

    $d = $raw.Data

    # PVW-1.1 — Unified Audit Log ingestion
    $c = Get-TPControlById -ControlId 'PVW-1.1'
    if ($c) {
        $ual       = Get-TPObjectField -Item $d -Key 'UnifiedAuditEnabled'
        $ualSource = [string](Get-TPNestedProperty -Object $d -Path 'AuditConfig.Source' -Default 'Unknown')
        if ($ual -eq $true) {
            # True is authoritative from any session: Security & Compliance
            # PowerShell can only ever report False.
            Add-TPFinding -ControlId 'PVW-1.1' -State 'Satisfied' `
                -Category 'Compliance' -Title $c.Title -Severity 'Informational' `
                -CurrentValue 'Unified Audit Log: enabled' `
                -RequiredValue 'UnifiedAuditLogIngestionEnabled = true' `
                -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PVW-1.1')
        } elseif ($null -eq $ual -or -not (Test-TPSectionCollected $raw 'AuditConfig')) {
            Add-TPFinding -ControlId 'PVW-1.1' -State 'NotApplicable' `
                -Category 'Compliance' -Title $c.Title `
                -Detail ('Audit configuration was not collected; Unified Audit Log status not assessed. Verify in Purview > Audit.' + (Get-TPSectionNotCollectedReason -Raw $raw -Section 'AuditConfig')) `
                -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PVW-1.1')
        } elseif ($ualSource -ne 'ExchangeOnline') {
            # Microsoft: "the UnifiedAuditLogIngestionEnabled property is always
            # False [in Security & Compliance PowerShell], even when auditing is
            # turned on." A False from that session — or one we cannot place —
            # is not evidence that auditing is off.
            Add-TPFinding -ControlId 'PVW-1.1' -State 'NotApplicable' `
                -Category 'Compliance' -Title $c.Title `
                -Detail "Unified Audit Log status could not be read from the Exchange Online session (source: $ualSource). Security & Compliance PowerShell always reports it as off, so no verdict is given. Verify with Get-AdminAuditLogConfig in Exchange Online PowerShell, or in Purview > Audit." `
                -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PVW-1.1')
        } else {
            Add-TPFinding -ControlId 'PVW-1.1' -State 'Gap' `
                -Category 'Compliance' -Title $c.Title -Severity $c.Severity `
                -Detail 'Unified Audit Log ingestion is disabled. Sign-in activity, admin changes, file access, and email events cannot be reconstructed for incident response.' `
                -CurrentValue 'UnifiedAuditLogIngestionEnabled = false' `
                -RequiredValue 'UnifiedAuditLogIngestionEnabled = true' `
                -Remediation 'Purview compliance portal > Audit > Turn on auditing. Or: Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true' `
                -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PVW-1.1')
        }
    }

    # PVW-1.2 — Audit log retention of at least 90 days.
    # This block scored DLP and PVW-1.3 scored retention POLICIES (the data
    # lifecycle question PVW-2.5 already asks), so neither control matched its
    # own title. Audit (Standard) keeps records 180 days in every plan
    # (Purview service description), so the only ways to fall short are an
    # audit log that is off (PVW-1.1's finding, not double-counted here) or an
    # audit retention policy that shortens retention below 90 days.
    $c = Get-TPControlById -ControlId 'PVW-1.2'
    if ($c) {
        $cit = Get-TPFrameworkCitations -ControlId 'PVW-1.2'
        $ual       = Get-TPObjectField -Item $d -Key 'UnifiedAuditEnabled'
        $ualSource = [string](Get-TPNestedProperty -Object $d -Path 'AuditConfig.Source' -Default 'Unknown')
        if ($ual -ne $true -and ($null -eq $ual -or $ualSource -ne 'ExchangeOnline' -or -not (Test-TPSectionCollected $raw 'AuditConfig'))) {
            Add-TPFinding -ControlId 'PVW-1.2' -State 'NotApplicable' -Category 'Compliance' -Title $c.Title -FrameworkIds $cit `
                -Detail ('Unified Audit Log status was not read, so audit retention was not assessed.' + (Get-TPSectionNotCollectedReason -Raw $raw -Section 'AuditConfig'))
        } elseif ($ual -ne $true) {
            Add-TPFinding -ControlId 'PVW-1.2' -State 'NotApplicable' -Category 'Compliance' -Title $c.Title -FrameworkIds $cit `
                -Detail 'The Unified Audit Log is off, so no audit records are retained at all. That is scored once, under PVW-1.1; turning it on gives 180-day retention by default.'
        } elseif (-not (Test-TPSectionCollected $raw 'AuditRetentionPolicies')) {
            Add-TPFinding -ControlId 'PVW-1.2' -State 'NotApplicable' -Category 'Compliance' -Title $c.Title -FrameworkIds $cit `
                -Detail 'The audit log is on (180-day default retention), but audit retention policies were not collected, so a policy shortening retention below 90 days could not be ruled out. Check Purview > Audit > Audit retention policies.'
        } else {
            $short = @(@(Get-TPObjectField -Item $d -Key 'AuditRetentionPolicies' -Default @()) | Where-Object {
                $days = Get-TPObjectField -Item $_ -Key 'RetentionDays' -Default $null
                $null -ne $days -and [int]$days -lt 90
            })
            if ($short.Count -gt 0) {
                $names = ($short | ForEach-Object { "$(Get-TPObjectField -Item $_ -Key 'Name' -Default '?') ($(Get-TPObjectField -Item $_ -Key 'RetentionDays' -Default '?') days)" }) -join '; '
                Add-TPFinding -ControlId 'PVW-1.2' -State 'Partial' -Category 'Compliance' -Title $c.Title -Severity $c.Severity -FrameworkIds $cit `
                    -Detail "The audit log is on, but $($short.Count) audit retention policy(ies) keep some records for less than 90 days: $names. Records those policies match are deleted before the 90-day minimum." `
                    -CurrentValue "$($short.Count) policy(ies) under 90 days" -RequiredValue 'All audit records retained at least 90 days' -Remediation $c.Remediation
            } else {
                Add-TPFinding -ControlId 'PVW-1.2' -State 'Satisfied' -Category 'Compliance' -Title $c.Title -Severity 'Informational' -FrameworkIds $cit `
                    -CurrentValue 'Audit log on; no retention policy shorter than 90 days (default 180 days)'
            }
        }
    }

    # PVW-1.3 — DLP policy active for sensitive data
    $c = Get-TPControlById -ControlId 'PVW-1.3'
    if ($c -and -not (Test-TPSectionCollected $raw 'DLPPolicies')) {
        # The section was never read (IPPS not connected, or the role cannot
        # run the cmdlet). An empty list here is not "none configured".
        Add-TPFinding -ControlId 'PVW-1.3' -State 'NotApplicable' -Category 'Compliance' -Title $c.Title `
            -Detail ('DLP policies were not collected; not assessed.' + (Get-TPSectionNotCollectedReason -Raw $raw -Section 'DLPPolicies')) -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PVW-1.3')
    } elseif ($c) {
        $all     = @($d.DLPPolicies)
        # Only Mode 'Enable' enforces; TestWith(out)Notifications detects and
        # does not block. The collector sets Enabled from Mode -eq 'Enable';
        # Mode is checked too so results from any other source read the same.
        $modeOf  = { param($p) [string](Get-TPObjectField -Item $p -Key 'Mode' -Default '') }
        $testing = @($all | Where-Object { (& $modeOf $_) -like 'Test*' }).Count
        $allEnforced = @($all | Where-Object { (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $false) -eq $true -and ((& $modeOf $_) -eq 'Enable' -or -not (& $modeOf $_)) })
        # The policy has to reach mail or files: Exchange, SharePoint, OneDrive
        # or Teams (CIS Microsoft 365 Foundations v7.0.0 3.2.1). An enforcing
        # Endpoint-only or Copilot-only policy protects neither. A policy whose
        # workloads were not recorded is not established either way.
        $core = @('Exchange', 'SharePoint', 'OneDriveForBusiness', 'Teams')
        $wlOf = { param($p) @(Get-TPObjectField -Item $p -Key 'Workloads' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
        $enforcedList = @($allEnforced | Where-Object { @(& $wlOf $_ | Where-Object { $_ -in $core }).Count -gt 0 })
        $wlUnknown    = @($allEnforced | Where-Object { @(& $wlOf $_).Count -eq 0 })
        $otherOnly    = @($allEnforced | Where-Object { @(& $wlOf $_).Count -gt 0 -and @(& $wlOf $_ | Where-Object { $_ -in $core }).Count -eq 0 })
        $enabled = $enforcedList.Count
        # A policy's conditions and actions live in its rules: an enforced policy
        # with no enabled rule detects and blocks nothing. Credit only policies
        # with at least one Enforcing rule (Get-TPDlpRuleStates, the rule DEF-4.2
        # uses). Rules not read, or a rule whose state is Unknown, leave it open.
        $ruleVerdict = $null
        if ($enabled -gt 0) {
            $polName = { param($p) [string](Get-TPObjectField -Item $p -Key 'Name' -Default '') }
            if (-not (Test-TPSectionCollected $raw 'DLPRules')) {
                $ruleVerdict = @{ State = 'NotApplicable'; Detail = "$enabled DLP policy(ies) are enforced on Exchange, SharePoint, OneDrive or Teams, but their rules were not collected, so whether any has an enabled rule is not established; not assessed.$(Get-TPSectionNotCollectedReason -Raw $raw -Section 'DLPRules')" }
            } else {
                $ruleStates = @(Get-TPDlpRuleStates -Policies $all -Rules @($d.DLPRules))
                $withRule   = @($ruleStates | Where-Object { $_.State -eq 'Enforcing' } | ForEach-Object { $_.Policy } | Select-Object -Unique)
                $unknownPol = @($ruleStates | Where-Object { $_.State -eq 'Unknown' } | ForEach-Object { $_.Policy } | Select-Object -Unique)
                $ruled = @($enforcedList | Where-Object { (& $polName $_) -in $withRule })
                if ($ruled.Count -gt 0) {
                    $enforcedList = $ruled; $enabled = $ruled.Count
                } elseif (@($enforcedList | Where-Object { (& $polName $_) -in $unknownPol }).Count -gt 0) {
                    $ruleVerdict = @{ State = 'NotApplicable'; Detail = "$enabled DLP policy(ies) are enforced on Exchange, SharePoint, OneDrive or Teams, but none has a rule confirmed enabled (a rule's Disabled flag was not read); not assessed." }
                } else {
                    $names = (@($enforcedList | ForEach-Object { & $polName $_ }) | Select-Object -First 5) -join ', '
                    $ruleVerdict = @{ State = 'Gap'; Severity = $c.Severity; Remediation = $c.Remediation
                        Detail = "$enabled DLP policy(ies) are enforced on Exchange, SharePoint, OneDrive or Teams ($names), but none has an enabled rule. A DLP policy with no enabled rule detects and blocks nothing."
                        CurrentValue = "$enabled enforced DLP policies, 0 with an enabled rule"; RequiredValue = 'An enforced DLP policy with at least one enabled rule covering Exchange, SharePoint, OneDrive or Teams' }
                }
            }
        }
        if ($ruleVerdict) {
            Add-TPFinding -ControlId 'PVW-1.3' -Category 'Compliance' -Title $c.Title -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PVW-1.3') @ruleVerdict
        } elseif ($enabled -eq 0 -and $wlUnknown.Count -gt 0) {
            Add-TPFinding -ControlId 'PVW-1.3' -State 'NotApplicable' `
                -Category 'Compliance' -Title $c.Title `
                -Detail "$($wlUnknown.Count) DLP policy(ies) are enforced, but which workloads they cover was not recorded, so whether any protects Exchange, SharePoint, OneDrive or Teams is not established; not assessed." `
                -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PVW-1.3')
        } elseif ($enabled -eq 0 -and $otherOnly.Count -gt 0) {
            Add-TPFinding -ControlId 'PVW-1.3' -State 'Gap' `
                -Category 'Compliance' -Title $c.Title -Severity $c.Severity `
                -Detail "$($otherOnly.Count) DLP policy(ies) are enforced, but none covers Exchange, SharePoint, OneDrive or Teams (they cover: $((@($otherOnly | ForEach-Object { & $wlOf $_ }) | Select-Object -Unique) -join ', ')). Sensitive information in mail and files is not protected." `
                -CurrentValue "0 enforced DLP policies on Exchange, SharePoint, OneDrive or Teams" `
                -RequiredValue 'An enforced DLP policy covering Exchange, SharePoint, OneDrive or Teams' `
                -Remediation $c.Remediation `
                -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PVW-1.3')
        } elseif ($enabled -gt 0) {
            $rest = $all.Count - $enabled
            $restNote = if ($rest -gt 0) { " The other $rest are in test mode, turned off, or cover none of Exchange, SharePoint, OneDrive and Teams." } else { '' }
            Add-TPFinding -ControlId 'PVW-1.3' -State 'Satisfied' `
                -Category 'Compliance' -Title $c.Title -Severity 'Informational' `
                -Detail "$enabled of $($all.Count) DLP policies are enforced on Exchange, SharePoint, OneDrive or Teams: $((@($enforcedList | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '') }) | Select-Object -First 5) -join ', ').$restNote" `
                -CurrentValue "$enabled of $($all.Count) DLP policies enforced" `
                -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PVW-1.3')
        } elseif ($testing -gt 0) {
            # Simulation mode: detects and reports but does not block — genuinely part-way.
            Add-TPFinding -ControlId 'PVW-1.3' -State 'Partial' `
                -Category 'Compliance' -Title $c.Title -Severity 'Medium' `
                -Detail "$testing DLP policy(ies) are in test (simulation) mode and none is enforced: sensitive data is detected but not blocked." `
                -CurrentValue "0 enforced, $testing in test mode" `
                -Remediation $c.Remediation `
                -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PVW-1.3')
        } else {
            $detail = if ($all.Count -gt 0) {
                "$($all.Count) DLP policy(ies) exist but all are turned off. Sensitive information (SSN, credit card, financial data) is not monitored."
            } else {
                'No DLP policies configured. Sensitive information (SSN, credit card, financial data) is not monitored across email, SharePoint, OneDrive, or Teams.'
            }
            Add-TPFinding -ControlId 'PVW-1.3' -State 'Gap' `
                -Category 'Compliance' -Title $c.Title -Severity $c.Severity `
                -Detail $detail -CurrentValue "0 of $($all.Count) enforced" `
                -Remediation $c.Remediation `
                -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PVW-1.3')
        }
    }

    # PVW-1.4 — Sensitivity labels PUBLISHED: a label policy must publish them
    # to users. Counting defined labels passed tenants whose labels nobody can
    # apply (PVW-4.3 reported the same data Partial "none published").
    $c = Get-TPControlById -ControlId 'PVW-1.4'
    if ($c) {
        $cit14 = Get-TPFrameworkCitations -ControlId 'PVW-1.4'
        if (-not (Test-TPSectionCollected $raw 'LabelPolicies') -or -not (Test-TPSectionCollected $raw 'SensitivityLabels')) {
            Add-TPFinding -ControlId 'PVW-1.4' -State 'NotApplicable' -Category 'Compliance' -Title $c.Title -FrameworkIds $cit14 `
                -Detail ('Sensitivity labels or label policies were not collected; not assessed.' + (Get-TPSectionNotCollectedReason -Raw $raw -Section 'SensitivityLabels') + (Get-TPSectionNotCollectedReason -Raw $raw -Section 'LabelPolicies'))
        } else {
            $labels   = @($d.SensitivityLabels | Where-Object { $_ })
            $policies = @(Get-TPObjectField -Item $d -Key 'LabelPolicies' -Default @() | Where-Object { $_ })
            # A label policy counts only when it publishes a label (Get-TPLabelPolicyPublishing).
            $pub = Get-TPLabelPolicyPublishing -Policies $policies
            if ($labels.Count -gt 0 -and $pub.Publishing.Count -gt 0) {
                Add-TPFinding -ControlId 'PVW-1.4' -State 'Satisfied' -Category 'Compliance' -Title $c.Title -Severity 'Informational' -FrameworkIds $cit14 `
                    -CurrentValue "$($labels.Count) label(s), $($pub.Publishing.Count) publishing policy(ies)"
            } elseif ($labels.Count -gt 0 -and $pub.Unread.Count -gt 0) {
                Add-TPFinding -ControlId 'PVW-1.4' -State 'NotApplicable' -Category 'Compliance' -Title $c.Title -FrameworkIds $cit14 `
                    -Detail "$($labels.Count) sensitivity label(s) are defined, but $($pub.Unread.Count) label policy(ies) did not return the labels they publish, so whether any publishes them was not established; not assessed."
            } else {
                $what = if ($labels.Count -gt 0) { "$($labels.Count) sensitivity label(s) are defined but no label policy publishes them$(if ($pub.Empty.Count) { " ($($pub.Empty.Count) label policy(ies) list no label)" }), so users cannot apply them." } else { 'No sensitivity labels are defined or published. Users cannot classify documents or emails by sensitivity.' }
                Add-TPFinding -ControlId 'PVW-1.4' -State 'Gap' -Category 'Compliance' -Title $c.Title -Severity $c.Severity -FrameworkIds $cit14 `
                    -Detail $what -CurrentValue "$($labels.Count) label(s), 0 publishing policy(ies) of $($policies.Count)" -Remediation $c.Remediation
            }
        }
    }
}

# ── PVW-2.1 Admin Audit Log Enabled (separate from UAL ingestion) ────────────
# v4.6.4 DEDUPE FIX: PVW-2.1 previously checked the SAME
# UnifiedAuditLogIngestionEnabled property as PVW-1.1 and PVW-3.2, so a tenant
# with audit disabled would generate THREE Gap findings for the same root cause.
# Repoint PVW-2.1 to the distinct AdminAuditLogEnabled property (admin role
# changes / cmdlet audit history) which is a different audit pipeline.
function Test-TPControlPurviewAuditSearch {
    [CmdletBinding()] param()
    $cid = 'PVW-2.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Purview data not collected'; return }
    # Audit log SEARCH has records only when Unified Audit Log ingestion is
    # on — the control's description and remediation are exactly that. It
    # read AdminAuditLogEnabled instead, which Exchange Online always reports
    # True, so it passed beside a PVW-1.1 "UAL disabled" Gap.
    $ual = Get-TPNestedProperty -Object $pvw -Path 'Data.UnifiedAuditEnabled' -Default $null
    $src = [string](Get-TPNestedProperty -Object $pvw -Path 'Data.AuditConfig.Source' -Default 'Unknown')
    if ($ual -eq $true) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'Unified Audit Log ingestion is on, so the audit log is searchable.' -CurrentValue 'UnifiedAuditLogIngestionEnabled = true'
    } elseif ($null -eq $ual -or $src -ne 'ExchangeOnline' -or -not (Test-TPSectionCollected $pvw 'AuditConfig')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail ('Unified Audit Log status was not read from the Exchange Online session; audit search not assessed.' + (Get-TPSectionNotCollectedReason -Raw $pvw -Section 'AuditConfig'))
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Unified Audit Log ingestion is off, so audit log search returns nothing for user and admin activity.' -CurrentValue 'UnifiedAuditLogIngestionEnabled = false' -RequiredValue 'UnifiedAuditLogIngestionEnabled = true' -Remediation $ctrl.Remediation
    }
}

# ── PVW-2.2 Communication Compliance Policy Active ───────────────────────────
function Test-TPControlPurviewCommCompliance {
    [CmdletBinding()] param()
    $cid = 'PVW-2.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Purview data not collected'; return }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $pvw 'CommCompliancePolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail (Get-TPSectionNotCollectedDetail -Raw $pvw -Section 'CommCompliancePolicies' -CollectorSource 'Purview-CommCompliancePolicies')
        return
    }
    # Owner's decision (2026-10-26): judged as Microsoft's Zero Trust
    # Assessment test 35039 judges it. Satisfied needs a policy that is
    # Enabled = $true, has a ReviewMailbox, and has a rule whose XML captures
    # Microsoft Copilot interactions (Workloads 'Copilot'). Any other policy
    # is context, never the verdict. An enabled policy whose Enabled or
    # ReviewMailbox was not returned, or whose rules were not read, leaves the
    # control not assessed rather than a pass or a Gap.
    $all = @($pvw.Data['CommCompliancePolicies'] ?? @())
    $req = 'An enabled communication compliance policy (Enabled = True) with a ReviewMailbox and a rule that captures Microsoft Copilot interactions (Workloads includes Copilot)'
    $nameOf = { param($p) $n = [string](Get-TPObjectField -Item $p -Key 'Name' -Default ''); if ($n) { $n } else { '(unnamed)' } }
    $enabled  = @($all | Where-Object { (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null) -eq $true })
    $enUnread = @($all | Where-Object { $null -eq (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null) })
    $context  = if ($all.Count -gt 0) { " Communication compliance policies read: $($all.Count) ($($enabled.Count) enabled)." } else { '' }

    if ($all.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'No communication compliance policies configured, so Microsoft Copilot interactions are not monitored.' -CurrentValue 'No communication compliance policy' -RequiredValue $req -Remediation $ctrl.Remediation
        return
    }
    if ($enabled.Count -eq 0) {
        if ($enUnread.Count -gt 0) {
            Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "Communication compliance policy state was not returned for $($enUnread.Count) policy(ies) ($((@($enUnread | ForEach-Object { & $nameOf $_ }) | Select-Object -First 5) -join ', ')); not assessed.$context"
        } else {
            Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "$($all.Count) communication compliance policy(ies) exist but all are turned off, so Microsoft Copilot interactions are not monitored." -CurrentValue 'All communication compliance policies disabled' -RequiredValue $req -Remediation $ctrl.Remediation
        }
        return
    }
    if (-not (Test-TPSectionCollected $pvw 'CommComplianceRules')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail ((Get-TPSectionNotCollectedDetail -Raw $pvw -Section 'CommComplianceRules' -CollectorSource 'Purview-CommComplianceRules') + ' Which locations the enabled policies capture (Microsoft Copilot interactions) was not read.' + $context)
        return
    }
    $rules = @($pvw.Data['CommComplianceRules'] ?? @())
    $rulesOf = {
        param($p)
        # Joined by the policy's Guid, as test 35039 joins them; a rule whose
        # Policy matches no policy read is reported, never credited.
        $g = [string](Get-TPObjectField -Item $p -Key 'Guid' -Default '')
        @($rules | Where-Object {
            $rp = [string](Get-TPObjectField -Item $_ -Key 'Policy' -Default '')
            $rp -and $g -and [string]::Equals($rp, $g, [System.StringComparison]::OrdinalIgnoreCase)
        })
    }
    $hasCopilot = { param($r) @(Get-TPObjectField -Item $r -Key 'Workloads' -Default @()) -contains 'Copilot' }

    $passing = [System.Collections.Generic.List[string]]::new()
    $copilotNoMailbox = [System.Collections.Generic.List[string]]::new()
    $notEstablished = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $enabled) {
        $pn = & $nameOf $p
        $pr = @(& $rulesOf $p)
        $copilot = @($pr | Where-Object { & $hasCopilot $_ })
        $unreadRules = @($pr | Where-Object { -not [bool](Get-TPObjectField -Item $_ -Key 'RuleXmlRead' -Default $false) })
        $mbxRead = [bool](Get-TPObjectField -Item $p -Key 'ReviewMailboxRead' -Default $false)
        $mbx = [string](Get-TPObjectField -Item $p -Key 'ReviewMailbox' -Default '')
        if ($copilot.Count -gt 0) {
            if ($mbx) { $passing.Add("$pn (review mailbox $mbx)") }
            elseif (-not $mbxRead) { $notEstablished.Add("$pn captures Copilot interactions but its ReviewMailbox was not returned") }
            else { $copilotNoMailbox.Add($pn) }
        } elseif ($unreadRules.Count -gt 0) {
            $notEstablished.Add("$pn has $($unreadRules.Count) rule(s) whose XML was not read")
        }
    }
    if ($passing.Count -gt 0) {
        $shown = @($passing | Select-Object -First 5) -join '; '
        $more = if ($passing.Count -gt 5) { " and $($passing.Count - 5) more" } else { '' }
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "Communication compliance monitors Microsoft Copilot interactions: $shown$more.$context" -CurrentValue "Enabled policy with a Copilot rule and a review mailbox: $shown$more" -RequiredValue $req
        return
    }
    $policyIds = @($all | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Guid' -Default '') } | Where-Object { $_ })
    $orphanCopilot = @($rules | Where-Object { (& $hasCopilot $_) -and -not ($policyIds -contains [string](Get-TPObjectField -Item $_ -Key 'Policy' -Default '')) })
    if ($orphanCopilot.Count -gt 0) { $notEstablished.Add("$($orphanCopilot.Count) Copilot rule(s) belong to a policy that could not be matched to one read") }
    if ($enUnread.Count -gt 0) { $notEstablished.Add("the state of $($enUnread.Count) policy(ies) was not returned") }
    if ($notEstablished.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "No enabled communication compliance policy was confirmed to capture Microsoft Copilot interactions with a review mailbox. Not assessed: $(@($notEstablished) -join '; ').$context"
        return
    }
    $why = if ($copilotNoMailbox.Count -gt 0) { "Enabled policy(ies) capture Copilot interactions but have no review mailbox: $(@($copilotNoMailbox | Select-Object -First 5) -join ', ')." } else { "None of the $($enabled.Count) enabled policy(ies) has a rule that captures Microsoft Copilot interactions ($(@($enabled | ForEach-Object { & $nameOf $_ } | Select-Object -First 5) -join ', '))." }
    Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "Communication compliance does not monitor Microsoft Copilot interactions. $why$context" -CurrentValue 'No enabled policy with a Copilot rule and a review mailbox' -RequiredValue $req -Remediation $ctrl.Remediation
}

# ── PVW-2.3 Information Barriers Mode ────────────────────────────────────────
function Test-TPControlPurviewInfoBarriers {
    [CmdletBinding()] param()
    $cid = 'PVW-2.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Purview data not collected'; return }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $pvw 'InformationBarriersMode')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail (Get-TPSectionNotCollectedDetail -Raw $pvw -Section 'InformationBarriersMode' -CollectorSource 'Purview-InformationBarriersMode')
        return
    }
    $ibMode = [string]($pvw.Data['InformationBarriersMode'] ?? 'Legacy')
    if ($ibMode -match 'SingleSegment|MultiSegment|Mixed') {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "Information barriers mode: $ibMode"
    } else {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Low' -FrameworkIds $cit -Detail "Information barriers in Legacy mode ($ibMode). Consider upgrading to Single or Multi-segment mode if barriers are deployed." -Remediation $ctrl.Remediation
    }
}

# ── PVW-2.4 Insider Risk Management Policy ───────────────────────────────────
function Test-TPControlPurviewInsiderRisk {
    [CmdletBinding()] param()
    $cid = 'PVW-2.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    # Insider Risk Management policies are not exposed through the Security &
    # Compliance PowerShell or Graph surfaces this assessment reads. This used
    # to report "InsiderRiskPolicies was not collected" — a collection
    # failure that no re-run could ever fix. Say what it actually is.
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
        -Title "$($ctrl.Title) (Manual review required)" -Severity 'Low' -FrameworkIds $cit `
        -Detail 'This control requires manual verification — Insider Risk Management policies are not exposed to the APIs this assessment uses. Review them in the Microsoft Purview portal > Insider Risk Management > Policies.' `
        -Remediation $ctrl.Remediation
}

# ── PVW-2.5 Retention Policy Covers Key Workloads ────────────────────────────
function Test-TPControlPurviewRetention {
    [CmdletBinding()] param()
    $cid = 'PVW-2.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Purview data not collected'; return }
    if (-not (Test-TPSectionCollected $pvw 'RetentionPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail ('Retention policies were not collected; not assessed.' + (Get-TPSectionNotCollectedReason -Raw $pvw -Section 'RetentionPolicies')); return
    }
    # Judge the LOCATIONS of ENABLED policies. Microsoft documents that Workload "shows all
    # workloads ... It doesn't show the actual workload on which the policy is applied", so a
    # Workload read passed every tenant with any retention policy, disabled ones included.
    $retPolicies = @(@(Get-TPObjectField -Item $pvw.Data -Key 'RetentionPolicies' -Default @()) | Where-Object { $null -ne $_ })
    $required = [ordered]@{ Exchange = 'Exchange mailboxes'; SharePoint = 'SharePoint sites'; OneDriveForBusiness = 'OneDrive accounts'; Teams = 'Teams channel messages or chats' }
    $reqText = 'An enabled retention policy covering each of Exchange mailboxes, SharePoint sites, OneDrive accounts and Teams (channel messages or chats)'
    if ($retPolicies.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'No retention policies configured. Data cannot be preserved for legal or regulatory requirements.' -RequiredValue $reqText -Remediation $ctrl.Remediation
        return
    }
    $cov = Get-TPRetentionCoverage -Policies $retPolicies
    if (-not $cov.LocationsRead) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Retention policy locations were not read with -DistributionDetail (a results file from before the location read, or a module without the switch). Microsoft documents that the Workload property lists every workload whatever the policy covers, so which workloads $($retPolicies.Count) retention policy(ies) cover was not assessed."
        return
    }
    $verified = @(); $short = @(); $notEst = @()
    foreach ($w in $required.Keys) {
        $names = @($cov.Covered[$w])
        if ($names.Count -gt 0) { $verified += "$($required[$w]): covered by $(@($names | Select-Object -First 3) -join ', ')$(if ($names.Count -gt 3) { " and $($names.Count - 3) more" })." }
        elseif ($cov.Adaptive.Count -gt 0) { $notEst += "$($required[$w]): no static location in an enabled policy; adaptive-scope policies ($($cov.Adaptive -join ', ')) are not resolved to workloads." }
        else { $short += "$($required[$w]): no enabled retention policy includes this location." }
    }
    if ($cov.EnabledUnknown -gt 0 -and $short.Count -gt 0) {
        # A policy whose Enabled flag was not returned might be the one that covers the location.
        $notEst += $short | ForEach-Object { "$_ ($($cov.EnabledUnknown) policy(ies) did not return Enabled.)" }
        $short = @()
    }
    if ($cov.DisabledNames.Count -gt 0 -and $short.Count -gt 0) {
        $short += "Disabled policies retain nothing and were not counted: $(@($cov.DisabledNames | Select-Object -First 5) -join ', ')."
    }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished $notEst `
        -CurrentValue "$($cov.EnabledCount) enabled of $($cov.PolicyCount) retention policy(ies); covered: $(@($required.Keys | Where-Object { @($cov.Covered[$_]).Count -gt 0 }) -join ', ')" `
        -RequiredValue $reqText
}

# ── PVW-2.6 Auto-Labeling Policy Active ──────────────────────────────────────
function Test-TPControlPurviewAutoLabel {
    [CmdletBinding()] param()
    $cid = 'PVW-2.6'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Purview label data not collected'; return }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $pvw 'AutoLabelPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail (Get-TPSectionNotCollectedDetail -Raw $pvw -Section 'AutoLabelPolicies' -CollectorSource 'Purview-AutoLabelPolicies')
        return
    }
    # Mode: Enable (labels content) / TestWith[out]Notifications (simulation:
    # labels nothing) / Disable. Enabled is a separate switch
    # (Set-AutoSensitivityLabelPolicy -Enabled), so a policy enforces only with
    # Mode Enable AND Enabled True. Enforcing -> Satisfied; simulation only ->
    # Partial, like a report-only CA policy; nothing -> Gap. Enabled not returned
    # (a results file from before it was read) -> not assessed, never a pass.
    $autoLabels = @(@(Get-TPObjectField -Item $pvw.Data -Key 'AutoLabelPolicies' -Default @()) | Where-Object { $null -ne $_ })
    $modeOf = { param($p) [string](Get-TPObjectField -Item $p -Key 'Mode' -Default '') }
    $enOf   = { param($p) Get-TPObjectField -Item $p -Key 'Enabled' -Default $null }
    $nameOf = { param($p) [string](Get-TPObjectField -Item $p -Key 'Name' -Default '') }
    $active     = @($autoLabels | Where-Object { (& $modeOf $_) -eq 'Enable' -and (& $enOf $_) -eq $true })
    $simulating = @($autoLabels | Where-Object { (& $modeOf $_) -like 'Test*' -and (& $enOf $_) -eq $true })
    $turnedOff  = @($autoLabels | Where-Object { (& $enOf $_) -eq $false } | ForEach-Object { & $nameOf $_ })
    $unread     = @($autoLabels | Where-Object { $null -eq (& $enOf $_) -and (& $modeOf $_) -ne 'Disable' } | ForEach-Object { & $nameOf $_ })
    $offNote = if ($turnedOff.Count -gt 0) { " Turned off (Enabled False, label nothing whatever their Mode): $(@($turnedOff | Select-Object -First 5) -join ', ')." } else { '' }
    $req = 'At least one auto-labeling policy with Enabled True and Mode Enable'
    if ($active.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -CurrentValue "Enforcing: $(@($active | ForEach-Object { & $nameOf $_ } | Select-Object -First 5) -join ', ')" -RequiredValue $req -Detail "$($active.Count) auto-labeling policy(ies) turned on and enforcing (Enabled True, Mode Enable). Sensitive content labeled without user action."
    } elseif ($unread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -RequiredValue $req -Detail "The Enabled flag of $($unread.Count) auto-labeling policy(ies) was not returned ($(@($unread | Select-Object -First 5) -join ', ')), so whether any policy is turned on was not assessed (a results file from before the flag was read).$offNote"
    } elseif ($simulating.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -RequiredValue $req -Detail "$($simulating.Count) auto-labeling policy(ies) in simulation mode only - nothing is labeled until the policy is turned on.$offNote" -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -RequiredValue $req -Detail "No auto-labeling policy is turned on and enforcing. Sensitive data classification depends entirely on user action.$offNote" -Remediation $ctrl.Remediation
    }
}

# ── PVW-3.1 Audit Logs Exported to SIEM ──────────────────────────────────────
# Credits the Microsoft Sentinel "Microsoft 365" data connector (kind Office365,
# Azure-Monitoring Data.Office365Connectors; Learn, "Data Connectors - List",
# 2025-09-01): Satisfied when a workspace onboarded to Microsoft Sentinel has
# one whose exchange, sharePoint and teams data types are all Enabled and whose
# tenantId is this tenant. That connector carries Exchange, SharePoint/OneDrive
# and Teams audit records only (Learn, OfficeActivity table: "Audit logs for
# Office 365 tenants collected by Microsoft Sentinel. Including Exchange,
# SharePoint and Teams logs"), and the Detail says so. Never a Gap or Partial:
# a SIEM other than Microsoft Sentinel is not observable here. Otherwise
# NotApplicable: manual review (the advisory wording) when every connector
# list visible to the sign-in was read in full and none qualifies; not
# assessed, with what was seen and the role the read needs, when Azure was not
# read, showed no subscription of this tenant, or was read in part.
function Test-TPControlPurviewSIEMExport {
    [CmdletBinding()] param()
    $cid = 'PVW-3.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $az  = Get-TPRawData -Key 'Azure-Monitoring'
    $sum = Get-TPAzureMonitoringSummary -Raw $az
    $common = @{ Category = $ctrl.Category; FrameworkIds = $cit }
    $other = ' A SIEM other than Microsoft Sentinel (Splunk, or an export from Microsoft Defender XDR) is not observable from here; confirm it there.'
    $role  = if ($sum.RoleHint) { " $($sum.RoleHint)" } else { '' }
    $conn  = $sum.SentinelConnectors
    if ($conn.State -in @('NotRead', 'NotVisible')) {
        Add-TPFinding -ControlId $cid @common -Title $ctrl.Title -State 'NotApplicable' `
            -Detail "The Microsoft Sentinel Microsoft 365 (Office365) data connector was not read, so whether the audit log reaches Microsoft Sentinel was not assessed. $($conn.Text)$role$other" `
            -Remediation $ctrl.Remediation
        return
    }
    $rows = @(@(Get-TPNestedProperty -Object $az -Path 'Data.Office365Connectors' -Default @()) | Where-Object { $null -ne $_ })
    $isOn = { param($v) [string]::Equals([string]$v, 'Enabled', [System.StringComparison]::OrdinalIgnoreCase) }
    $good = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $rows) {
        $ws = [string](Get-TPObjectField -Item $r -Key 'Workspace' -Default '')
        $ex = [string](Get-TPObjectField -Item $r -Key 'ExchangeState' -Default '')
        $sp = [string](Get-TPObjectField -Item $r -Key 'SharePointState' -Default '')
        $tm = [string](Get-TPObjectField -Item $r -Key 'TeamsState' -Default '')
        $same = Get-TPObjectField -Item $r -Key 'TenantMatches' -Default $null
        if ((& $isOn $ex) -and (& $isOn $sp) -and (& $isOn $tm) -and ($same -is [bool] -and $same)) { $good.Add($ws); continue }
        $st = { param($v) if ($v) { $v } else { 'not returned' } }
        $tenant = if ($same -is [bool] -and $same) { 'this tenant' } elseif ($same -is [bool]) { 'another tenant' } else { 'tenant not returned' }
        $seen.Add("$($ws): Exchange $(& $st $ex), SharePoint $(& $st $sp), Teams $(& $st $tm), $tenant")
    }
    if ($good.Count -gt 0) {
        $labels = @($good | Select-Object -Unique)
        Add-TPFinding -ControlId $cid @common -Title $ctrl.Title -State 'Satisfied' -Severity 'Informational' `
            -CurrentValue "Microsoft 365 data connector with Exchange, SharePoint and Teams Enabled: $($labels -join ', ')" `
            -RequiredValue 'Audit records forwarded to a SIEM' `
            -Detail "Microsoft Sentinel's Microsoft 365 (Office365) data connector is connected to this tenant with the Exchange, SharePoint and Teams data types Enabled in $($labels.Count) workspace(s) onboarded to Microsoft Sentinel ($($labels -join ', ')). That connector carries Exchange, SharePoint/OneDrive and Teams audit records only (the OfficeActivity table), not every record type in the unified audit log, and how long the workspace keeps them is not read here. $($conn.Text)."
        return
    }
    $what = if ($seen.Count -gt 0) { "Office365 data connectors seen: $($seen -join '; ')" } else { 'no Office365 data connector was found' }
    if ($conn.State -eq 'Complete') {
        Add-TPFinding -ControlId $cid @common -Title "$($ctrl.Title) (Manual review required)" -State 'NotApplicable' `
            -Detail "This control requires manual verification: no Microsoft Sentinel workspace visible to this sign-in has the Microsoft 365 (Office365) data connector with the Exchange, SharePoint and Teams data types all Enabled for this tenant ($what). $($conn.Text).$other" `
            -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid @common -Title $ctrl.Title -State 'NotApplicable' `
            -Detail "The Microsoft Sentinel data connectors were not read in full, so whether the audit log reaches Microsoft Sentinel was not assessed ($what). $($conn.Text).$role$other" `
            -Remediation $ctrl.Remediation
    }
}

# ── PVW-3.2 eDiscovery Case Management Configured ────────────────────────────
# v4.6.4 DEDUPE FIX: PVW-3.2 previously aliased UnifiedAuditLogIngestionEnabled
# → triple-counted with PVW-1.1 and PVW-2.1. Repoint to a separate eDiscovery
# signal. We don't currently collect eDiscovery case data (no IPP cmdlet wired
# up in the Purview collector), so when IPP is not connected we mark
# NotApplicable rather than fabricating a Satisfied/Gap result.
function Test-TPControlPurviewEDiscovery {
    [CmdletBinding()] param()
    $cid = 'PVW-3.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    # eDiscovery READINESS (roles assigned, a documented legal-hold workflow)
    # is not measurable from the tenant: a count of cases only says whether
    # there has been litigation. The old detail blamed "IPPSSession not
    # connected" even when it was.
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
        -Title "$($ctrl.Title) (Manual review required)" -Severity 'Low' -FrameworkIds $cit `
        -Detail 'This control requires manual verification — confirm compliance staff hold the eDiscovery Manager / Administrator role and that the legal-hold workflow is documented. Case counts do not measure readiness.' `
        -Remediation $ctrl.Remediation
}

# ── PVW-3.3 Microsoft Purview Compliance Score Reviewed ──────────────────────
function Test-TPControlPurviewComplianceScore {
    [CmdletBinding()] param()
    $cid = 'PVW-3.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
        -Title "$($ctrl.Title) (Manual review required)" -Severity 'Low' -FrameworkIds $cit `
        -Detail 'This control requires manual verification — Compliance Manager improvement actions are not exposed to the APIs this assessment uses. Review them in the Microsoft Purview portal (purview.microsoft.com) > Compliance Manager and confirm each is assigned to an owner with a target date.' `
        -Remediation $ctrl.Remediation
}

# ── PVW-3.4 Data Classification Sensitive Info Types Active ──────────────────
function Test-TPControlPurviewSensitiveInfoTypes {
    [CmdletBinding()] param()
    $cid = 'PVW-3.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Purview data not collected'; return
    }
    # Sensitive information types live on the DLP RULES. Counting POLICIES
    # ("2 DLP policies using sensitive information types") passed tenants whose
    # rules use none, while DEF-4.2 read the rules and reported the Gap.
    if ((Get-TPNestedProperty -Object $pvw -Path 'Data.SectionStatus.DLPRules' -Default $null) -ne 'Collected') {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail ('DLPRules was not collected; sensitive information type use not assessed.' + (Get-TPSectionNotCollectedReason -Raw $pvw -Section 'DLPRules'))
        return
    }
    if (-not (Test-TPSectionCollected $pvw 'DLPPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail ('DLPPolicies was not collected, so whether any DLP rule is in an enforcing policy is unknown; sensitive information type use not assessed.' + (Get-TPSectionNotCollectedReason -Raw $pvw -Section 'DLPPolicies'))
        return
    }
    # Only enabled rules in an ENFORCING policy (Mode Enable) count; rules in a test-mode or disabled
    # policy are reported but not credited (Get-TPDlpRuleStates).
    $states  = @(Get-TPDlpRuleStates -Policies @($pvw.Data['DLPPolicies'] ?? @()) -Rules @($pvw.Data['DLPRules'] ?? @()))
    $active  = @($states | Where-Object { $_.State -eq 'Enforcing' })
    $testR   = @($states | Where-Object { $_.State -eq 'TestMode' })
    # Unknown: the parent policy was not found, so its Mode is unknown, or the rule's own Disabled was not
    # read. Only such a rule that matches a type could change the verdict; one matching none cannot meet
    # the requirement in any mode.
    $unknownR = @($states | Where-Object { $_.State -eq 'Unknown' -and @($_.SITs).Count -gt 0 })
    $withSit = @($active | Where-Object { @($_.SITs).Count -gt 0 })
    if ($withSit.Count -gt 0) {
        $verified = @("$($withSit.Count) enabled rule(s) in enforcing DLP policies detect sensitive information types ($($withSit.Count) of $($active.Count) enforcing rules).")
        if ($testR.Count -gt 0) { $verified += "Not counted (policy in test mode or off): $($testR.Count) rule(s) in $((@($testR | ForEach-Object { $_.Policy } | Sort-Object -Unique)) -join ', ')." }
        Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -CurrentValue "$($withSit.Count) of $($active.Count) enforcing rules use SITs"
    } elseif ($unknownR.Count -gt 0) {
        # A rule whose parent policy was not found may be the enforcing one: not a Gap.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "No rule in an enforcing DLP policy matches a sensitive information type, but $($unknownR.Count) enabled rule(s) that match one belong to a policy that was not found among the collected policies or whose Mode was empty or not recognized, or did not return their own enabled state (Disabled), so whether they enforce is unknown; not assessed."
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "No enabled DLP rule matches on a sensitive information type ($($active.Count) enabled rule(s)). Regulated data (SSN, card numbers, health data) is not being detected." -CurrentValue "0 of $($active.Count) enabled rules use SITs" -RequiredValue 'Enabled DLP rules matching sensitive information types' -Remediation $ctrl.Remediation
    }
}

# ── PVW-4.1 Purview Audit (Premium) Enabled ───────────────────────────────────
# Audit (Premium) is a licensed capability, not a tenant switch: Microsoft records
# the Premium events (MailItemsAccessed, Send, SearchQueryInitiated) for users whose
# assigned subscription carries the Microsoft 365 Advanced Auditing service plan
# (Config/license-service-plans.json, control rule PVW-4.1), on top of a unified
# audit log that is on. The tool already reads both halves: the tenant's
# subscriptions with their service plans (AAD-Inventory SubscribedSkus) and each
# user's assigned subscriptions (AAD-Users AssignedSkuIds). Judging from them
# replaces the "requires manual verification" this control emitted on every tenant
# while the licensing fact sat in the same results file.
function Test-TPControlPurviewAuditPremium {
    [CmdletBinding()] param()
    $cid = 'PVW-4.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Purview data not collected'; return }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $pvw 'AuditConfig')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail (Get-TPSectionNotCollectedDetail -Raw $pvw -Section 'AuditConfig' -CollectorSource 'Purview-Audit')
        return
    }
    # Licensing must be positively present. HasLicenseData false means the
    # subscriptions were not read, not that none carries the plan.
    $licProfile = Get-TPTenantLicenseProfile
    if ((Get-TPObjectField -Item $licProfile -Key 'HasLicenseData' -Default $false) -ne $true) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The tenant''s subscriptions (subscribedSkus) were not read, so whether any carries the Audit (Premium) service plan is not known; not assessed.'
        return
    }
    $rules = Get-TPLicensePlanRules
    if (-not $rules.Controls.ContainsKey($cid)) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Config/license-service-plans.json carries no service-plan rule for PVW-4.1, so the Audit (Premium) plan cannot be identified; not assessed.'
        return
    }
    $rule = @($rules.Controls[$cid])
    $inv  = Get-TPRawData -Key 'AAD-Inventory'
    $skus = @(Get-TPNestedProperty -Object $inv -Path 'Data.SubscribedSkus' -Default @())
    $premiumSkus = @($skus | Where-Object {
        $plans = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($p in @(Get-TPObjectField -Item $_ -Key 'ServicePlans' -Default @())) { if ($p) { [void]$plans.Add(([string]$p).Trim()) } }
        Test-TPLicensePlanRule -Rule $rule -PlanSet $plans
    })
    $skuName = { param($sku) [string](Get-TPObjectField -Item $sku -Key 'SkuPartNumber' -Default '') }
    if ($premiumSkus.Count -eq 0) {
        $held = @($skus | ForEach-Object { & $skuName $_ } | Where-Object { $_ } | Select-Object -Unique)
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "No subscription in this tenant carries the Microsoft 365 Advanced Auditing service plan (subscriptions read: $(if ($held) { $held -join ', ' } else { 'none' })), so Audit (Premium) events (MailItemsAccessed, Send, SearchQueryInitiated) are recorded for no user and the audit log keeps only Audit (Standard) events and retention." `
            -CurrentValue 'No subscription with the Audit (Premium) service plan' `
            -RequiredValue 'Microsoft 365 E5, E5 Compliance or the E5 eDiscovery and Audit add-on assigned to every user' `
            -Remediation $ctrl.Remediation
        return
    }
    $skuNames   = @($premiumSkus | ForEach-Object { & $skuName $_ } | Where-Object { $_ } | Select-Object -Unique)
    $premiumIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($sku in $premiumSkus) { $id = [string](Get-TPObjectField -Item $sku -Key 'SkuId' -Default ''); if ($id) { [void]$premiumIds.Add($id.Trim()) } }

    $verified = @("Audit (Premium) is licensed: $($skuNames -join ', ') carry the Microsoft 365 Advanced Auditing service plan.")
    $short = @(); $unknown = @(); $forceGap = $false; $affected = @()

    # The Premium events ride the unified audit log; off means nothing is recorded.
    $ingRaw = Get-TPNestedProperty -Object $pvw -Path 'Data.AuditConfig.UnifiedAuditLogIngestionEnabled' -Default $null
    $ingestion = if ($ingRaw -is [bool]) { $ingRaw } elseif ([string]$ingRaw -in @('True', 'False')) { ([string]$ingRaw -eq 'True') } else { $null }
    if ($ingestion -eq $true) { $verified += 'The unified audit log is on (UnifiedAuditLogIngestionEnabled = True), so the Premium events are recorded for licensed users.' }
    elseif ($ingestion -eq $false) { $short += 'The unified audit log is off (UnifiedAuditLogIngestionEnabled = False), so no audit event is recorded for anyone, Premium or Standard (also scored under PVW-1.1).' }
    else { $unknown += 'whether the unified audit log is on (UnifiedAuditLogIngestionEnabled was not returned)' }

    # Per-user coverage: the plan reaches a user only through an assigned
    # subscription that carries it. Enabled member users with at least one
    # license are the population; guests and disabled accounts are not.
    $usersRaw = Get-TPRawData -Key 'AAD-Users'
    $rows     = @(Get-TPNestedProperty -Object $usersRaw -Path 'Data.Users' -Default @())
    $usersOk  = ($null -ne $usersRaw -and (Get-TPObjectField -Item $usersRaw -Key 'Success' -Default $false) -eq $true -and $rows.Count -gt 0)
    # AccountEnabled not read is neither enabled nor disabled: such a licensed member is kept
    # out of the population and, when it lacks the plan, leaves coverage not established.
    $enabledOf = { param($u) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $u -Key 'AccountEnabled' -Default $null) }
    $memberLic = { param($u) [string](Get-TPObjectField -Item $u -Key 'UserType' -Default 'Member') -ne 'Guest' -and
        [int](Get-TPObjectField -Item $u -Key 'LicenseCount' -Default 0) -gt 0 }
    $licensed      = @($rows | Where-Object { (& $enabledOf $_) -eq $true -and (& $memberLic $_) })
    $enabledUnread = @($rows | Where-Object { $null -eq (& $enabledOf $_) -and (& $memberLic $_) })
    $withIds  = @($licensed | Where-Object { $null -ne (Get-TPObjectField -Item $_ -Key 'AssignedSkuIds' -Default $null) })
    if (-not $usersOk -or $withIds.Count -lt $licensed.Count) {
        $unknown += 'which users hold a subscription that carries the plan (per-user subscription assignments were not read: AAD-Users was not collected, or the results predate the AssignedSkuIds field)'
    } elseif ($licensed.Count -eq 0) {
        $unknown += 'which users hold the plan: no enabled, licensed member user was read'
    } else {
        $holdsPlan = { param($u)
            $ids = @(Get-TPObjectField -Item $u -Key 'AssignedSkuIds' -Default @())
            @($ids | Where-Object { $_ -and $premiumIds.Contains(([string]$_).Trim()) }).Count -gt 0 }
        $covered = @($licensed | Where-Object { & $holdsPlan $_ })
        $coveredUpn = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($u in $covered) { [void]$coveredUpn.Add([string](Get-TPObjectField -Item $u -Key 'UserPrincipalName' -Default '')) }
        $uncovered = @($licensed | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'UserPrincipalName' -Default '') } | Where-Object { $_ -and -not $coveredUpn.Contains($_) })
        if ($uncovered.Count -eq 0) {
            $verified += "All $($licensed.Count) enabled, licensed member user(s) hold a subscription that carries the plan."
        } elseif ($covered.Count -eq 0) {
            $short += "The plan is held but no enabled, licensed member user is assigned a subscription that carries it, so all $($licensed.Count) licensed user(s) get Audit (Standard) only."
            $forceGap = $true
        } else {
            $sample = if ($uncovered.Count -gt 5) { (($uncovered | Select-Object -First 5) -join ', ') + " and $($uncovered.Count - 5) more" } else { $uncovered -join ', ' }
            $short += "$($covered.Count) of $($licensed.Count) enabled, licensed member users hold a subscription that carries the plan; the other $($uncovered.Count) get Audit (Standard) only ($sample)."
        }
        $affected = @($uncovered | Select-Object -First 250)
        $unreadNoPlan = @($enabledUnread | Where-Object { -not (& $holdsPlan $_) } | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'UserPrincipalName' -Default '') } | Where-Object { $_ })
        if ($unreadNoPlan.Count -gt 0) {
            $sampleU = if ($unreadNoPlan.Count -gt 5) { (($unreadNoPlan | Select-Object -First 5) -join ', ') + " and $($unreadNoPlan.Count - 5) more" } else { $unreadNoPlan -join ', ' }
            $unknown += "whether $($unreadNoPlan.Count) licensed member user(s) without the plan are enabled: AccountEnabled was not read ($sampleU)"
        }
    }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished $unknown `
        -ShortfallState $(if ($forceGap) { 'Gap' } else { 'Auto' }) `
        -Context 'A service plan switched off inside a user''s assigned subscription is not read.' `
        -CurrentValue "Audit (Premium) plan on: $($skuNames -join ', ')$(if ($ingestion -is [bool]) { "; unified audit log $(if ($ingestion) { 'on' } else { 'off' })" })" `
        -RequiredValue 'Every user licensed for Audit (Premium); unified audit log on' `
        -AffectedObjects $(if ($affected.Count -gt 0) { $affected } else { $null })
}

# ── PVW-4.2 Audit Log Retention Policy Extends to 1 Year or More ────────────
# Which policy keeps an audit record is decided by priority (Learn, "Manage
# audit log retention policies"): every custom policy outranks the default, a
# lower Priority number wins, and a blank Users, Record type or Activities box
# means all. So a one-year policy proves one-year retention for every record
# only when it covers all users, record types and activities and no
# higher-priority policy keeps some records for less. Without such a policy
# the Audit (Premium) default decides: Exchange, SharePoint, OneDrive and
# Microsoft Entra records of users with the plan for a year, everything else
# 180 days, which is part-way (owner's decision 2026-12-10: Partial). A policy
# read without its priority or scope, or with a duration not mapped to days,
# leaves the verdict not assessed whenever it could decide it.
function Test-TPControlPurviewAuditRetention {
    [CmdletBinding()] param()
    $cid = 'PVW-4.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Purview data not collected'; return }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $pvw 'AuditRetentionPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail (Get-TPSectionNotCollectedDetail -Raw $pvw -Section 'AuditRetentionPolicies' -CollectorSource 'Purview-AuditRetentionPolicies')
        return
    }
    $policies = @(@(Get-TPObjectField -Item $pvw.Data -Key 'AuditRetentionPolicies' -Default @()) | Where-Object { $_ })
    $required = 'A custom audit log retention policy of one year or more for all users, record types and activities, with no higher-priority policy keeping any records for less'
    $nameOf = { param($p) [string](Get-TPObjectField -Item $p -Key 'Name' -Default '?') }
    $daysOf = { param($p) $d = Get-TPObjectField -Item $p -Key 'RetentionDays' -Default $null; if ($null -eq $d -or "$d" -eq '') { $null } else { [int]$d } }
    $prioOf = { param($p) [int](Get-TPObjectField -Item $p -Key 'Priority' -Default 0) }
    $listOf = { param($p, [string] $k) @(@(Get-TPObjectField -Item $p -Key $k -Default @()) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [string]$_ }) }
    $scopeOf = { param($p)
        $parts = @()
        $rt = @(& $listOf $p 'RecordTypes'); $op = @(& $listOf $p 'Operations')
        $uc = [int](Get-TPObjectField -Item $p -Key 'UserCount' -Default 0)
        if ($rt.Count -gt 0) { $parts += "record types $($rt -join ', ')" }
        if ($op.Count -gt 0) { $parts += "activities $($op -join ', ')" }
        if ($uc -gt 0) { $parts += "$uc named user(s)" }
        if ($parts.Count -eq 0) { 'all users, record types and activities' } else { $parts -join '; ' } }
    $isAll = { param($p) (& $scopeOf $p) -eq 'all users, record types and activities' }
    $describe = { param($p)
        $d = & $daysOf $p
        $len = if ($null -eq $d) { "$([string](Get-TPObjectField -Item $p -Key 'RetentionDuration' -Default '')), a duration not mapped to days" } else { "$d days" }
        "$(& $nameOf $p) (Priority $(& $prioOf $p), $len, $(& $scopeOf $p))" }

    # Not read is not a pass: a row without its priority or scope (a results
    # file from before they were collected, or a cmdlet that did not return
    # them) could be the policy that shortens or extends any record.
    $unread = @($policies | Where-Object { -not ((Test-TPFieldPresent -Item $_ -Key 'Priority') -and (Test-TPFieldPresent -Item $_ -Key 'Operations') -and (Test-TPFieldPresent -Item $_ -Key 'UserCount')) })
    if ($unread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "$($unread.Count) audit log retention policy(ies) were read without their priority, users or activities ($((@($unread | ForEach-Object { & $nameOf $_ })) -join ', ')), so which policy keeps which audit records is not known; not assessed. A results file from before these fields were collected reads this way."
        return
    }

    $byPriority = @($policies | Sort-Object { & $prioOf $_ })
    $broad = @($byPriority | Where-Object { & $isAll $_ }) | Select-Object -First 1
    if ($broad) {
        $bd = & $daysOf $broad
        $higher = @($byPriority | Where-Object { (& $prioOf $_) -lt (& $prioOf $broad) })
        if ($null -eq $bd) {
            Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
                -Detail "The highest-priority policy covering all users, record types and activities, $(& $describe $broad), has a duration this tool does not map to days, so how long it keeps audit records is not known; not assessed."
            return
        }
        if ($bd -lt 365) {
            Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
                -Detail "$(& $describe $broad) is the highest-priority policy covering every audit record. A custom policy takes priority over the one-year Audit (Premium) default, so audit records no higher-priority policy matches are kept $bd days. Breaches discovered later than that cannot be investigated." `
                -CurrentValue (& $describe $broad) -RequiredValue $required -Remediation $ctrl.Remediation
            return
        }
        # A shorter policy keeps no record when a single policy of higher
        # priority still, kept a year or more, matches every record it does:
        # each of its record types, activities and users is within the other's
        # (blank means all). Users are read only as a count, so a policy scoped
        # to named users covers no other policy. Coverage pieced together from
        # several policies is not credited, which can leave a Partial a full
        # reading would pass but never passes a shortfall.
        $within = { param([string[]] $inner, [string[]] $outer)
            if ($outer.Count -eq 0) { return $true }
            if ($inner.Count -eq 0) { return $false }
            foreach ($i in $inner) { if (-not ($outer -contains $i)) { return $false } }
            $true }
        $covered = { param($p)
            foreach ($q in $byPriority) {
                if ((& $prioOf $q) -ge (& $prioOf $p)) { continue }
                $qd = & $daysOf $q
                if ($null -eq $qd -or $qd -lt 365) { continue }
                if ([int](Get-TPObjectField -Item $q -Key 'UserCount' -Default 0) -gt 0) { continue }
                if ((& $within @(& $listOf $p 'RecordTypes') @(& $listOf $q 'RecordTypes')) -and (& $within @(& $listOf $p 'Operations') @(& $listOf $q 'Operations'))) { return $true }
            }
            $false }
        $short   = @($higher | Where-Object { $d = & $daysOf $_; $null -ne $d -and $d -lt 365 -and -not (& $covered $_) })
        $unknown = @($higher | Where-Object { $null -eq (& $daysOf $_) -and -not (& $covered $_) })
        if ($short.Count -gt 0) {
            $names = @($short | ForEach-Object { & $describe $_ }) -join '; '
            Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
                -Detail "$(& $describe $broad) keeps audit records of all users, record types and activities for $bd days, but higher-priority policies keep the records they match for less than a year: $names." `
                -CurrentValue "$(& $describe $broad); shorter, higher priority: $names" -RequiredValue $required -Remediation $ctrl.Remediation
            return
        }
        if ($unknown.Count -gt 0) {
            Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
                -Detail "$(& $describe $broad) keeps audit records of all users, record types and activities for $bd days, but higher-priority policies have a duration this tool does not map to days ($((@($unknown | ForEach-Object { & $describe $_ })) -join '; ')), so whether they keep some records for less is not known; not assessed."
            return
        }
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "$(& $describe $broad) keeps audit records of all users, record types and activities for $bd days, and no higher-priority policy keeps any for less (a shorter policy whose records a one-year policy of still higher priority matches first keeps none). Records are kept beyond 180 days only for users who hold an Audit (Premium) license (PVW-4.1 names any enabled member who does not)." `
            -CurrentValue (& $describe $broad)
        return
    }

    # No policy covers every record, so the default decides for every record
    # no custom policy matches. What the default keeps depends on the license.
    $others = if ($policies.Count -gt 0) { " Custom policies, each for the records it matches: $((@($byPriority | ForEach-Object { & $describe $_ })) -join '; ')." } else { ' No custom audit log retention policy was found.' }
    switch (Get-TPControlLicenseStatus -ControlId $cid) {
        'Met' {
            Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
                -Detail "No custom policy keeps every audit record for a year. The Audit (Premium) default keeps Exchange, SharePoint, OneDrive and Microsoft Entra records of users with an Audit (Premium) license for one year and every other record for 180 days, so investigations of other workloads, and of users without the license, stop at 180 days.$others" `
                -CurrentValue "Audit (Premium) default; $($policies.Count) custom policy(ies), none for all users, record types and activities" -RequiredValue $required -Remediation $ctrl.Remediation
        }
        'NotMet' {
            Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
                -Detail "No subscription in this tenant carries the Audit (Premium) plan, so audit records are kept for the 180-day Audit (Standard) default, and no custom policy keeps every record for a year.$others" `
                -CurrentValue 'Audit (Standard) default, 180 days' -RequiredValue $required -Remediation $ctrl.Remediation
        }
        default {
            Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
                -Detail "No custom policy keeps every audit record for a year, and the tenant's subscriptions were not read, so whether the Audit (Premium) one-year default applies is not known; not assessed.$others"
        }
    }
}

# ── PVW-4.3 Microsoft Purview Sensitivity Labels Published ────────────────────
function Test-TPControlPurviewLabelsPublished {
    [CmdletBinding()] param()
    $cid = 'PVW-4.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Purview label data not collected'; return }
    # Empty is not clean: a failed Get-Label left an empty list and this
    # reported "No sensitivity labels configured" (Gap). And LabelPolicies was
    # never collected at all, so any tenant WITH labels read "labels defined
    # but none published" (Partial) — a statement nothing had checked.
    if (-not (Test-TPSectionCollected $pvw 'SensitivityLabels')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail (Get-TPSectionNotCollectedDetail -Raw $pvw -Section 'SensitivityLabels' -CollectorSource 'Purview-Labels')
        return
    }
    $labels        = @($pvw.Data['SensitivityLabels'] ?? @())
    if ($labels.Count -gt 0 -and -not (Test-TPSectionCollected $pvw 'LabelPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "$($labels.Count) sensitivity label(s) defined, but label publishing policies were not collected; whether they are published was not assessed."
        return
    }
    $labelPolicies = @($pvw.Data['LabelPolicies'] ?? @())
    # A label policy counts only when it publishes a label (Get-TPLabelPolicyPublishing).
    $pub = Get-TPLabelPolicyPublishing -Policies $labelPolicies
    if ($labels.Count -gt 0 -and $pub.Publishing.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "$($labels.Count) sensitivity label(s) defined, $($pub.Publishing.Count) label policy(ies) publish them to users." `
            -CurrentValue "$($labels.Count) label(s), $($pub.Publishing.Count) publishing policy(ies)"
    } elseif ($labels.Count -gt 0 -and $pub.Unread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "$($labels.Count) sensitivity label(s) defined, but $($pub.Unread.Count) label policy(ies) did not return the labels they publish, so whether any is published was not established; not assessed."
    } elseif ($labels.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit -Detail "$($labels.Count) sensitivity label(s) defined but no label policy publishes them$(if ($pub.Empty.Count) { " ($($pub.Empty.Count) label policy(ies) list no label)" }). Labels exist but users cannot apply them." `
            -CurrentValue "$($labels.Count) label(s), 0 publishing policy(ies) of $($labelPolicies.Count)" -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'No sensitivity labels configured. Without labels, data classification is impossible and DLP cannot enforce label-based protection.' -Remediation $ctrl.Remediation
    }
}

# ── PVW-4.4 Records Management Policy Active ─────────────────────────────────
function Test-TPControlPurviewRecordsManagement {
    [CmdletBinding()] param()
    $cid = 'PVW-4.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Purview data not collected'; return }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $pvw 'RetentionLabels')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail (Get-TPSectionNotCollectedDetail -Raw $pvw -Section 'RetentionLabels' -CollectorSource 'Purview-RetentionLabels')
        return
    }
    $retentionLabels = @($pvw.Data['RetentionLabels'] ?? @())
    # IsRecordLabel not returned is unknown: such a label is never counted, and never read as "not a record".
    $recordOf        = { param($l) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $l -Key 'IsRecordLabel' -Default $null) }
    $recordLabels    = @($retentionLabels | Where-Object { (& $recordOf $_) -eq $true })
    $recordUnread    = @($retentionLabels | Where-Object { $null -ne $_ -and $null -eq (& $recordOf $_) } | ForEach-Object { $n = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default ''); if ($n) { $n } else { '(unnamed)' } })
    if ($recordLabels.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "$($recordLabels.Count) records management label(s) configured. Immutable records can be declared for regulatory or legal requirements."
    } elseif ($recordUnread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -CurrentValue "$($recordUnread.Count) of $($retentionLabels.Count) retention label(s) with IsRecordLabel not read" `
            -Detail "Not assessed. No retention label was read as a record label, but whether $($recordUnread.Count) of $($retentionLabels.Count) retention label(s) declare records was not returned (IsRecordLabel not read: $(@($recordUnread | Select-Object -First 5) -join ', ')). Confirm in Purview > Records management > File plan, or with Get-ComplianceTag."
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'No records management labels configured. For regulated environments (government, healthcare, finance) immutable record declarations may be required.' -Remediation $ctrl.Remediation
    }
}