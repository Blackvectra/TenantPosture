#Requires -Version 7.6
#
# Test-TPControlPowerPlatform.ps1
# Evaluates Power Platform controls. Reads: Get-TPRawData -Key 'PowerPlatform'
#
# Controls: PPL-1.1 through PPL-2.3 (the PPL-3.x Copilot controls are in
#   Test-TPControlCopilot.ps1, PPL-4.x in Test-TPControlCopilotStudio.ps1).
#   Config/controls.json is authoritative — each control's EvaluatorFunction
#   names the function in this file that scores it.
#

# A DLP policy's scope for Detail text: its environmentType and, for a scoped
# policy, the environments it lists (or that the list was not returned).
function Get-TPPPLScopeText {
    [CmdletBinding()] param([AllowNull()] $Policy)
    $t = [string](Get-TPObjectField -Item $Policy -Key 'Type' -Default '')
    if (-not $t) { return 'scope not returned' }
    if ($t -eq 'AllEnvironments') { return $t }
    if (-not (Test-TPFieldPresent -Item $Policy -Key 'Environments') -or $null -eq $Policy.Environments) { return "$t, environment list not returned" }
    $names = @(@($Policy.Environments) | ForEach-Object { [string]$_ })
    $shown = ($names | Select-Object -First 5) -join ', '
    if ($names.Count -gt 5) { $shown += ", +$($names.Count - 5) more" }
    "$t [$shown]"
}

# The environment list as PPL-1.2 and PPL-2.1 read it: read when Collected or
# Truncated, complete only when Collected (a cut-off list can show a shortfall
# but never that every environment is covered).
function Get-TPPPLEnvironmentRead {
    [CmdletBinding()] param([AllowNull()] $Raw)
    $status = [string](Get-TPNestedProperty -Object $Raw -Path 'Data.SectionStatus.Environments' -Default '')
    $complete = Test-TPSectionCollected $Raw 'Environments'
    @{
        Environments = @(Get-TPObjectField -Item (Get-TPObjectField -Item $Raw -Key 'Data' -Default $null) -Key 'Environments' -Default @())
        Read         = ($complete -or $status -eq 'Truncated')
        Complete     = $complete
        Status       = $(if ($status) { $status } else { 'not recorded' })
    }
}

# Detail text for a Resolve-TPPowerPlatformDlpCoverage verdict: the uncovered
# environments, whether the default one is among them, and why coverage was
# not established. -UncertainReason says why an -Uncertain policy may count.
function Get-TPPPLCoverageText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Verdict,
        [AllowNull()] $Raw,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Uncertain,
        [string] $UncertainReason = ''
    )
    $label = { param($r) "$($r.DisplayName)$(if ($r.IsDefault -eq $true) { ' (default)' })" }
    $list  = { param($rows)
        $n = @($rows | ForEach-Object { & $label $_ })
        $s = ($n | Select-Object -First 8) -join ', '
        if ($n.Count -gt 8) { $s += ", +$($n.Count - 8) more" }
        $s }
    $name  = (Get-TPPowerPlatformDlpScope -Policies @()).Name
    $cov   = $Verdict.Coverage
    # @() around the if: an if that yields an empty array assigns $null.
    $envs  = @(if ($cov) { $cov.Environments })
    $def   = $envs | Where-Object { $_.IsDefault -eq $true } | Select-Object -First 1
    $er    = Get-TPPPLEnvironmentRead -Raw $Raw
    $tail  = if ($er.Read -and -not $er.Complete) { ' The environment list stopped at the page cap, so environments beyond it were not checked.' } else { '' }
    $defaultSentence = if ($null -eq $Verdict.DefaultUncovered) {
        "Whether the default environment is among them was not established: the environment type of $(@($Verdict.Uncovered | Where-Object { $null -eq $_.IsDefault }).Count) of them was not returned."
    } elseif ($def) {
        "The default environment ($($def.DisplayName)) is covered by $((@($def.CoveredBy) | Select-Object -First 3) -join ', ')."
    } else { 'The default environment was not identified in the environment list.' }
    $why = switch ($Verdict.Reason) {
        'EnvironmentsNotRead'    { "The environment list was not read (status: $($er.Status)), so which environments they cover was not established" }
        'NoEnvironments'         { 'The environment list came back empty, so which environments they cover was not established' }
        'EnvironmentsIncomplete' { "Every one of the $($envs.Count) environments read is covered, but the environment list stopped at the page cap, so environments beyond it were not checked" }
        'CoverageUnknown' {
            $parts = @()
            # Reach not read for any environment: the scope or the list a scoped policy names was not returned.
            $unread = @(@($Policies) + @($Uncertain) | Where-Object { $null -ne $_ -and $null -eq (Test-TPPowerPlatformDlpReach -Policy $_ -EnvironmentId '?') })
            if ($unread.Count) { $parts += "the environment scope or environment list of $($unread.Count) policy(ies) was not returned ($((@($unread | ForEach-Object { & $name $_ }) | Select-Object -First 5) -join ', '))" }
            # Read, but an entry it lists matches no environment read (by name
            # or id), so whether it reaches each environment is not known.
            $knownIds = @($envs | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Id' -Default '') } | Where-Object { $_ })
            $ghost = @(@($Policies) + @($Uncertain) | Where-Object { $null -ne $_ -and $unread -notcontains $_ -and $null -eq (Test-TPPowerPlatformDlpReach -Policy $_ -EnvironmentId '?' -KnownEnvironmentIds $knownIds) })
            if ($ghost.Count) { $parts += "$($ghost.Count) policy(ies) lists an environment that matches none of the environments read ($((@($ghost | ForEach-Object { & $name $_ }) | Select-Object -First 5) -join ', '))" }
            if ($parts.Count -eq 0) { $parts += 'the policies did not say whether they reach them' }
            $maybe = @($Uncertain | Where-Object { $null -ne $_ })
            if ($maybe.Count -and $UncertainReason) { $parts += "for $($maybe.Count) policy(ies) $UncertainReason ($((@($maybe | ForEach-Object { & $name $_ }) | Select-Object -First 5) -join ', '))" }
            "Whether $(@($cov.Unknown).Count) of the $($envs.Count) environments ($(& $list $cov.Unknown)) are covered was not established: $($parts -join '; ')"
        }
        default { '' }
    }
    @{
        Total           = $envs.Count
        UncoveredCount  = @($Verdict.Uncovered).Count
        Uncovered       = (& $list $Verdict.Uncovered)
        DefaultSentence = "$defaultSentence$tail"
        Why             = $why
    }
}

function Test-TPControlPowerPlatform {
    [CmdletBinding()] param()
    $raw = Get-TPRawData -Key 'PowerPlatform'
    if (-not $raw -or -not $raw.Success) {
        foreach ($cid in @('PPL-1.1','PPL-1.2','PPL-1.3')) {
            $c = Get-TPControlById -ControlId $cid
            if ($c) {
                Add-TPFinding -ControlId $cid -State 'NotApplicable' `
                    -Category 'Power Platform' -Title $c.Title `
                    -Detail 'Power Platform collector did not run.'
            }
        }
        return
    }

    $d = $raw.Data

    # PPL-1.1 — Tenant isolation. This block scored the ENVIRONMENT COUNT
    # ("1 environments — within governance baseline") and passed tenants with
    # isolation switched off, while the control's title, remediation and
    # citations (incl. CMMC 3.13.1 in the SSP) are about tenant isolation.
    $c = Get-TPControlById -ControlId 'PPL-1.1'
    if ($c) {
        $cit = Get-TPFrameworkCitations -ControlId 'PPL-1.1'
        $iso = Get-TPObjectField -Item $d -Key 'TenantIsolation' -Default $null
        # Tri-state: $null means the policy did not return isDisabled. That is
        # not read, never "isolation off".
        $isoDisabled = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $iso -Key 'IsDisabled' -Default $null)
        if (-not (Test-TPSectionCollected $raw 'TenantIsolation') -or $null -eq $iso) {
            Add-TPFinding -ControlId 'PPL-1.1' -State 'NotApplicable' -Category 'Power Platform' -Title $c.Title -FrameworkIds $cit `
                -Detail 'TenantIsolation was not collected; tenant isolation not assessed.'
        } elseif ($null -eq $isoDisabled) {
            Add-TPFinding -ControlId 'PPL-1.1' -State 'NotApplicable' -Category 'Power Platform' -Title $c.Title -FrameworkIds $cit `
                -Detail 'Not assessed. The tenant isolation policy was read, but it did not return isDisabled, so whether tenant isolation is on was not established. Not read: tenant isolation policy: isDisabled. Confirm in the Power Platform admin center > Security > Identity and access > Tenant isolation (Restrict cross-tenant connections).' `
                -CurrentValue 'Tenant isolation state not read' -RequiredValue 'Tenant isolation on, with an explicit allow list'
        } elseif ($isoDisabled -eq $false -and -not ((Test-TPFieldPresent -Item $iso -Key 'Rules') -and $null -ne $iso.Rules)) {
            # The policy did not return allowedTenants (the collector stores Rules = $null): an allow-all
            # (*) rule can be neither found nor ruled out, so isolation being on is not yet a pass.
            Add-TPFinding -ControlId 'PPL-1.1' -State 'NotApplicable' -Category 'Power Platform' -Title $c.Title -FrameworkIds $cit `
                -Detail 'Not assessed. Tenant isolation is on, but the tenant isolation policy did not return its allowed-tenant rules (allowedTenants), so whether an allow-all (*) rule lets every tenant connect was not established. Confirm in the Power Platform admin center > Security > Identity and access > Tenant isolation.' `
                -CurrentValue 'Isolation on; allowed-tenant rules not read' -RequiredValue 'Tenant isolation on, with an explicit allow list and no allow-all (*) rule'
        } elseif ($isoDisabled -eq $false -and $null -ne ($star =Get-TPTenantIsolationAllowAll -Rules @(Get-TPObjectField -Item $iso -Key 'Rules' -Default @()))) {
            # Learn ("Cross-tenant inbound and outbound restrictions"): the special pattern "*" allows ALL
            # tenants in the given direction while isolation is on; "*" inbound and outbound is Microsoft's
            # own recipe for isolation that blocks nothing.
            $cv = "Isolation on; allow-all (*) rule: inbound=$($star.Inbound), outbound=$($star.Outbound)"
            if ($null -eq $star.Inbound -or $null -eq $star.Outbound) {
                Add-TPFinding -ControlId 'PPL-1.1' -State 'NotApplicable' -Category 'Power Platform' -Title $c.Title -FrameworkIds $cit `
                    -Detail 'Not assessed. Tenant isolation is on, but an allow-all (*) tenant rule is present and its direction was not read, so whether it allows every tenant inbound, outbound or both was not established. Confirm in the Power Platform admin center > Security > Identity and access > Tenant isolation.' `
                    -CurrentValue $cv -RequiredValue 'Tenant isolation on, with an explicit allow list and no allow-all (*) rule'
            } elseif ($star.Inbound -and $star.Outbound) {
                Add-TPFinding -ControlId 'PPL-1.1' -State 'Gap' -Category 'Power Platform' -Title $c.Title -Severity $c.Severity -FrameworkIds $cit `
                    -Detail 'Power Platform tenant isolation is switched on, but an allow-all (*) tenant rule allows every tenant inbound and outbound, so no cross-tenant connection is blocked.' `
                    -CurrentValue $cv -RequiredValue 'Tenant isolation on, with an explicit allow list and no allow-all (*) rule' -Remediation $c.Remediation
            } elseif ($star.Inbound -or $star.Outbound) {
                $dir = if ($star.Inbound) { 'inbound' } else { 'outbound' }
                Add-TPFinding -ControlId 'PPL-1.1' -State 'Partial' -Category 'Power Platform' -Title $c.Title -Severity $c.Severity -FrameworkIds $cit `
                    -Detail "Power Platform tenant isolation is on, but an allow-all (*) tenant rule allows every tenant $dir, so isolation applies in one direction only." `
                    -CurrentValue $cv -RequiredValue 'Tenant isolation on, with an explicit allow list and no allow-all (*) rule' -Remediation $c.Remediation
            } else {
                $allowed = @(Get-TPObjectField -Item $iso -Key 'Rules' -Default @()).Count
                Add-TPFinding -ControlId 'PPL-1.1' -State 'Satisfied' -Category 'Power Platform' -Title $c.Title -Severity 'Informational' -FrameworkIds $cit `
                    -Detail "Power Platform tenant isolation is on: connections to and from other tenants are blocked except $allowed allow-listed tenant rule(s); the allow-all (*) rule allows neither direction." -CurrentValue $cv
            }
        } elseif ($isoDisabled -eq $false) {
            $allowed = @(Get-TPObjectField -Item $iso -Key 'Rules' -Default @()).Count
            Add-TPFinding -ControlId 'PPL-1.1' -State 'Satisfied' -Category 'Power Platform' -Title $c.Title -Severity 'Informational' -FrameworkIds $cit `
                -Detail "Power Platform tenant isolation is on: connections to and from other tenants are blocked except $allowed allow-listed tenant rule(s)." -CurrentValue "Isolation on; $allowed allowed tenant rule(s)"
        } else {
            Add-TPFinding -ControlId 'PPL-1.1' -State 'Gap' -Category 'Power Platform' -Title $c.Title -Severity $c.Severity -FrameworkIds $cit `
                -Detail 'Power Platform tenant isolation is off: flows and apps can connect to other tenants with any account, a data-exfiltration path outside Microsoft 365 DLP.' `
                -CurrentValue 'Tenant isolation off' -RequiredValue 'Tenant isolation on, with an explicit allow list' -Remediation $c.Remediation
        }
    }

    # PPL-1.2 — DLP policy. Satisfied when every environment is covered by some DLP policy (an
    # all-environments policy covers them all); the default environment uncovered is a Gap, any
    # other uncovered environment Partial, and unread reach not assessed (Resolve-TPPowerPlatformDlpCoverage).
    $c = Get-TPControlById -ControlId 'PPL-1.2'
    if ($c) {
        if (-not (Get-TPObjectField -Item $d -Key 'DLPAvailable' -Default $false)) {
            Add-TPFinding -ControlId 'PPL-1.2' -State 'NotApplicable' `
                -Category 'Power Platform' -Title $c.Title `
                -Detail 'Power Platform DLP policies were not collected (see Exceptions); DLP not assessed.'
        } else {
            $pols  = @(Get-TPObjectField -Item $d -Key 'DLPPolicies' -Default @())
            $count = $pols.Count
            $scope = Get-TPPowerPlatformDlpScope -Policies $pols
            $cit12 = Get-TPFrameworkCitations -ControlId 'PPL-1.2'
            $polText = (@($pols | ForEach-Object { "$(& $scope.Name $_): $(Get-TPPPLScopeText $_)" }) | Select-Object -First 5) -join '; '
            if ($scope.TenantWide.Count -gt 0) {
                Add-TPFinding -ControlId 'PPL-1.2' -State 'Satisfied' `
                    -Category 'Power Platform' -Title $c.Title -Severity 'Informational' `
                    -Detail "$($scope.TenantWide.Count) of $count Power Platform DLP policies apply to all environments: $((@($scope.TenantWide | ForEach-Object { & $scope.Name $_ }) | Select-Object -First 5) -join ', ')." `
                    -CurrentValue "$($scope.TenantWide.Count) of $count DLP policies apply to all environments" `
                    -FrameworkIds $cit12
            } elseif (-not (Test-TPSectionCollected $raw 'DLPPolicies')) {
                # Truncated: a policy past the page cap may be the one that covers what the read ones leave out.
                Add-TPFinding -ControlId 'PPL-1.2' -State 'NotApplicable' `
                    -Category 'Power Platform' -Title $c.Title -FrameworkIds $cit12 `
                    -Detail "The Power Platform DLP policy list was not read in full (stopped at the page cap after $count policy(ies)), and none of those read applies to all environments, so which environments have no DLP policy was not established; not assessed."
            } elseif ($count -eq 0) {
                Add-TPFinding -ControlId 'PPL-1.2' -State 'Gap' `
                    -Category 'Power Platform' -Title $c.Title -Severity $c.Severity `
                    -Detail 'No Power Platform DLP policies. Flows can connect arbitrary external services and exfiltrate data.' `
                    -CurrentValue '0 DLP policies' -RequiredValue 'A DLP policy covering every environment' `
                    -Remediation $c.Remediation `
                    -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PPL-1.2')
            } else {
                $er = Get-TPPPLEnvironmentRead -Raw $raw
                $v  = Resolve-TPPowerPlatformDlpCoverage -Policies $pols -Environments $er.Environments -EnvironmentsRead $er.Read -EnvironmentsComplete $er.Complete
                $t = Get-TPPPLCoverageText -Verdict $v -Raw $raw -Policies $pols
                $req = 'Every environment, the default one included, covered by a DLP policy'
                switch ($v.State) {
                    'Satisfied' {
                        Add-TPFinding -ControlId 'PPL-1.2' -State 'Satisfied' -Category 'Power Platform' -Title $c.Title -Severity 'Informational' -FrameworkIds $cit12 `
                            -Detail "No Power Platform DLP policy applies to all environments, but together the $count policies cover every one of the $($t.Total) environments, the default environment included ($polText)." `
                            -CurrentValue "$($t.Total) of $($t.Total) environments covered by a DLP policy"
                    }
                    'Gap' {
                        Add-TPFinding -ControlId 'PPL-1.2' -State 'Gap' -Category 'Power Platform' -Title $c.Title -Severity $c.Severity -FrameworkIds $cit12 `
                            -Detail "The default environment, where every maker can build apps and flows, is covered by none of the $count Power Platform DLP policies ($polText). Not covered ($($t.UncoveredCount) of $($t.Total)): $($t.Uncovered)." `
                            -CurrentValue "Default environment not covered; $($t.UncoveredCount) of $($t.Total) environments covered by no DLP policy" -RequiredValue $req -Remediation $c.Remediation
                    }
                    'Partial' {
                        Add-TPFinding -ControlId 'PPL-1.2' -State 'Partial' -Category 'Power Platform' -Title $c.Title -Severity $c.Severity -FrameworkIds $cit12 `
                            -Detail "$($t.UncoveredCount) of $($t.Total) environments are covered by none of the $count Power Platform DLP policies ($polText): $($t.Uncovered). $($t.DefaultSentence)" `
                            -CurrentValue "$($t.UncoveredCount) of $($t.Total) environments covered by no DLP policy" -RequiredValue $req -Remediation $c.Remediation
                    }
                    default {
                        Add-TPFinding -ControlId 'PPL-1.2' -State 'NotApplicable' -Category 'Power Platform' -Title $c.Title -FrameworkIds $cit12 `
                            -Detail "$count Power Platform DLP policy(ies) exist, none applying to all environments ($polText). $($t.Why); not assessed."
                    }
                }
            }
        }
    }

    # PPL-1.3 — Environment creation restricted to admins
    # Reads disableEnvironmentCreationByNonAdminUsers from the documented
    # listtenantsettings admin API, collected into PowerPlatform.TenantGovernance.
    $c = Get-TPControlById -ControlId 'PPL-1.3'
    if ($c) {
        $govStatus = Get-TPNestedProperty -Object $raw -Path 'Data.SectionStatus.TenantGovernance' -Default $null
        $restricted = Get-TPNestedProperty -Object $raw -Path 'Data.TenantGovernance.EnvironmentCreationRestricted' -Default $null

        if ($govStatus -ne 'Collected' -or $null -eq $restricted) {
            $why = if ($govStatus -eq 'Failed') {
                'the tenant settings query failed (see Exceptions)'
            } else {
                'the Power Platform admin API was not reached (see Exceptions)'
            }
            Add-TPFinding -ControlId 'PPL-1.3' -State 'NotApplicable' `
                -Category 'Power Platform' -Title $c.Title `
                -Detail "Tenant governance settings could not be read: $why. Environment creation restriction was not assessed."
        }
        elseif ($restricted) {
            $trial = Get-TPNestedProperty -Object $raw -Path 'Data.TenantGovernance.TrialEnvironmentCreationRestricted' -Default $null
            if ($trial -eq $false) {
                Add-TPFinding -ControlId 'PPL-1.3' -State 'Partial' `
                    -Category 'Power Platform' -Title $c.Title -Severity 'Medium' `
                    -Detail 'Standard environment creation is restricted to admins, but TRIAL environment creation is still open to non-admins. A trial environment is a fully functional environment outside the governance baseline, so this leaves the same gap by another route.' `
                    -CurrentValue 'Environment creation restricted; trial creation unrestricted' `
                    -RequiredValue 'Both standard and trial environment creation restricted to admins' `
                    -Remediation $c.Remediation `
                    -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PPL-1.3')
            } else {
                Add-TPFinding -ControlId 'PPL-1.3' -State 'Satisfied' `
                    -Category 'Power Platform' -Title $c.Title -Severity 'Informational' `
                    -Detail 'Environment creation is restricted to tenant, Power Platform and Dynamics 365 admins.' `
                    -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PPL-1.3')
            }
        }
        else {
            Add-TPFinding -ControlId 'PPL-1.3' -State 'Gap' `
                -Category 'Power Platform' -Title $c.Title -Severity $c.Severity `
                -Detail 'Any licensed user can create Power Platform environments. Each new environment is a data boundary outside the tenant DLP baseline, created without review, and typically invisible to the security team until it already holds business data.' `
                -CurrentValue 'Environment creation open to non-admin users' `
                -RequiredValue 'Environment creation restricted to admins' `
                -Remediation $c.Remediation `
                -FrameworkIds (Get-TPFrameworkCitations -ControlId 'PPL-1.3')
        }
    }
}

# ── PPL-2.1 Power Platform Connector Classification Reviewed ─────────────────
# A policy classifies connectors when it moves one into the business or blocked
# group, or blocks every connector it does not list (default group Blocked):
# either way not every connector shares one group. Nothing moved with the
# default group read as General or Confidential puts every connector in one
# group ("equal access"). Nothing moved with the default group not returned may
# be a block-by-default policy, so whether it classifies was not read. Which
# environments classification reaches is judged by the rule PPL-1.2 uses
# (Resolve-TPPowerPlatformDlpCoverage). Whether one business connector is
# enough classification is the owner's open question, not decided here.
function Test-TPControlPPLConnectorClassification {
    [CmdletBinding()] param()
    $cid = 'PPL-2.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $ppl = Get-TPRawData -Key 'PowerPlatform'
    if (-not $ppl -or -not $ppl.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'Power Platform DLP data not collected'; return
    }
    # A failed DLP read is not "no DLP policies configured". An absent
    # DLPAvailable is not "available" either: only $true says the read ran,
    # as PPL-1.2 reads it. A list cut off at the page cap is read in part.
    $dlpComplete = Test-TPSectionCollected $ppl 'DLPPolicies'
    $dlpStatus   = [string](Get-TPNestedProperty -Object $ppl -Path 'Data.SectionStatus.DLPPolicies' -Default '')
    if ((Get-TPObjectField -Item $ppl.Data -Key 'DLPAvailable' -Default $null) -ne $true -or (-not $dlpComplete -and $dlpStatus -ne 'Truncated')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Power Platform DLP policies were not collected; connector classification not assessed.'
        return
    }
    $policies     = @($ppl.Data['DLPPolicies'] ?? @())
    $explicit     = { param($p) @(Get-TPObjectField -Item $p -Key 'BusinessConnectors' -Default @()).Count + @(Get-TPObjectField -Item $p -Key 'BlockedConnectors' -Default @()).Count }
    $defaultGroup = { param($p) [string](Get-TPObjectField -Item $p -Key 'DefaultConnectorsClassification' -Default '') }
    $classifying  = @($policies | Where-Object { (& $explicit $_) -gt 0 -or (& $defaultGroup $_) -eq 'Blocked' })
    $undetermined = @($policies | Where-Object { (& $explicit $_) -eq 0 -and -not (& $defaultGroup $_) })
    $byDefault    = @($classifying | Where-Object { (& $explicit $_) -eq 0 })
    $businessConns = @($policies | ForEach-Object { @(Get-TPObjectField -Item $_ -Key 'BusinessConnectors' -Default @()).Count } | Measure-Object -Sum).Sum
    $blockedConns  = @($policies | ForEach-Object { @(Get-TPObjectField -Item $_ -Key 'BlockedConnectors'  -Default @()).Count } | Measure-Object -Sum).Sum
    $counts = "$businessConns business, $blockedConns blocked$(if ($byDefault.Count) { "; $($byDefault.Count) policy(ies) block every connector they do not list" })"
    $scope  = Get-TPPowerPlatformDlpScope -Policies $policies
    $wideClassified = @($classifying | Where-Object { (& $scope.Type $_) -eq 'AllEnvironments' })
    $polText = if ($classifying.Count) { (@($classifying | ForEach-Object { "$(& $scope.Name $_): $(Get-TPPPLScopeText $_)" }) | Select-Object -First 5) -join '; ' } else { 'none' }
    $req = 'Connectors classified into business/blocked groups in DLP policies covering every environment, the default one included'
    if ($policies.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit -Detail 'No Power Platform DLP policies configured.'
    } elseif ($wideClassified.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Power Platform DLP classifies connectors in $($wideClassified.Count) policy(ies) that apply to all environments ($counts across $($policies.Count) policy(ies))." `
            -CurrentValue "$($wideClassified.Count) all-environments DLP policy(ies) classify connectors ($counts)"
    } elseif (-not $dlpComplete) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "The Power Platform DLP policy list was not read in full (stopped at the page cap after $($policies.Count) policy(ies)), and none of those read classifies connectors for all environments; not assessed."
    } elseif ($classifying.Count -eq 0 -and $undetermined.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "Power Platform DLP policies exist but none moves a connector into the business or blocked group, and each puts every connector it does not list in one default group ($((@($policies | ForEach-Object { & $defaultGroup $_ }) | Sort-Object -Unique) -join ', ')) — all connectors have equal access." `
            -CurrentValue "$($policies.Count) DLP policy(ies), 0 classified connectors, no block-by-default policy" `
            -RequiredValue 'Connectors classified into business/blocked groups' -Remediation $ctrl.Remediation
    } else {
        $er = Get-TPPPLEnvironmentRead -Raw $ppl
        $v  = Resolve-TPPowerPlatformDlpCoverage -Policies $classifying -Uncertain $undetermined -Environments $er.Environments -EnvironmentsRead $er.Read -EnvironmentsComplete $er.Complete
        $t  = Get-TPPPLCoverageText -Verdict $v -Raw $ppl -Policies $classifying -Uncertain $undetermined `
            -UncertainReason 'nothing is moved out of the default connector group and that group was not returned, so it may block every connector it does not list'
        switch ($v.State) {
            'Satisfied' {
                Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
                    -Detail "No DLP policy that applies to all environments classifies connectors, but the policies that do ($polText) together cover every one of the $($t.Total) environments, the default environment included ($counts)." `
                    -CurrentValue "$($t.Total) of $($t.Total) environments covered by a classifying DLP policy ($counts)"
            }
            'Gap' {
                Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
                    -Detail "No DLP policy that classifies connectors applies to the default environment, where every maker can build apps and flows, so there every connector shares one group. Classifying policies: $polText. Without classification ($($t.UncoveredCount) of $($t.Total)): $($t.Uncovered)." `
                    -CurrentValue "Default environment without connector classification; $($t.UncoveredCount) of $($t.Total) environments without it ($counts)" `
                    -RequiredValue $req -Remediation $ctrl.Remediation
            }
            'Partial' {
                Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
                    -Detail "Connectors are classified only in DLP policies that leave $($t.UncoveredCount) of $($t.Total) environments out ($polText): $($t.Uncovered). Environments outside them have every connector in one group. $($t.DefaultSentence)" `
                    -CurrentValue "$($t.UncoveredCount) of $($t.Total) environments without connector classification ($counts)" `
                    -RequiredValue $req -Remediation $ctrl.Remediation
            }
            default {
                Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
                    -Detail "No DLP policy that applies to all environments classifies connectors (classifying policies: $polText). $($t.Why); not assessed."
            }
        }
    }
}

# ── PPL-2.2 Power Automate Governance Policy ──────────────────────────────────
function Test-TPControlPPLAutomate {
    [CmdletBinding()] param()
    $cid = 'PPL-2.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $ppl = Get-TPRawData -Key 'PowerPlatform'
    if (-not $ppl -or -not $ppl.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'Power Platform settings not collected'; return
    }
    # $ppl, not $raw. This function never set $raw — that name belongs to
    # Test-TPControlPowerPlatform — so under StrictMode the read THREW and
    # PPL-2.2 produced no finding on any run, while still counting toward the
    # control total. A control that silently evaluates to nothing is worse than
    # one that fails loudly: the report simply has no row for it.
    if (-not (Test-TPSectionCollected $ppl 'TenantSettings')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'TenantSettings was not collected; not assessed.'
        return
    }
    # Microsoft's tenant settings API documents no "disable flows for guest
    # users" setting, so the collector cannot read one. Reading it with a
    # $false default turned "not readable" into "guests can create flows"
    # and scored Partial on every tenant. Only a value actually returned
    # may score.
    $guestFlows = Get-TPNestedProperty -Object $ppl -Path 'Data.TenantSettings.DisableFlowsForGuestUsers' -Default $null
    if ($null -eq $guestFlows) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Whether guest users can create Power Automate flows is not exposed by the Power Platform tenant settings API; requires manual verification in Power Platform admin center > Tenant settings.'
        return
    }
    $gaps = @()
    if (-not $guestFlows) { $gaps += 'Guest users can create flows' }
    if ($gaps.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'Power Automate governance settings configured — guest users cannot create flows.'
    } else {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "Power Automate governance gaps: $($gaps -join '; ')" -Remediation $ctrl.Remediation
    }
}

# ── PPL-2.3 Power Apps Governance Policy ──────────────────────────────────────
function Test-TPControlPPLPowerApps {
    [CmdletBinding()] param()
    $cid = 'PPL-2.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $ppl = Get-TPRawData -Key 'PowerPlatform'
    if (-not $ppl -or -not $ppl.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'Power Platform settings not collected'; return
    }
    # $ppl, not $raw — same never-set-variable bug as PPL-2.2 above. PPL-2.3
    # threw under StrictMode and produced no finding on any run.
    if (-not (Test-TPSectionCollected $ppl 'TenantSettings')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'TenantSettings was not collected; not assessed.'
        return
    }
    # A $false default here scored "portals open to non-admins" (Partial)
    # whenever the flag was simply not returned.
    $portalsRestricted = Get-TPNestedProperty -Object $ppl -Path 'Data.TenantSettings.DisablePortalsCreationByNonAdminUsers' -Default $null
    if ($null -eq $portalsRestricted) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The tenant settings response did not include the portal-creation setting; not assessed.'
        return
    }
    $canvasAppsEnabled = -not [bool]$portalsRestricted
    if (-not $canvasAppsEnabled) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'Non-admin users are restricted from creating Power Apps portals.'
    } else {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Low' -FrameworkIds $cit `
            -Detail 'Non-admin users can create Power Apps portals. Unmanaged portals may expose organizational data to unauthenticated users.' `
            -Remediation $ctrl.Remediation
    }
}