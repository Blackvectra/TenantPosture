#Requires -Version 7.0
#
# Publish-TPDeltaReport.ps1  (v4.5.6)
# Compares current assessment findings + raw configuration data against a
# prior run baseline JSON. Produces a Markdown delta report showing:
#   - Finding state changes (new gaps, resolved, regressed, unchanged)
#   - Configuration drift (Phase 3):
#       * New / removed / state-changed Conditional Access policies (a policy
#         only the beta list returns is compared only when both runs read it)
#       * New admin role assignments (high-priv roles tagged; Unknown when
#         neither source establishes the role's privilege)
#       * New tenant-wide (admin-consented) delegated permission grants
#       * DMARC policy regression (quarantine/reject -> none)
#     A section not read in both runs is shown as not compared, never as
#     "no changes".
#   - Score delta
#
# Drift detection only fires when both the baseline AND the current run
# include $script:TPRawData. The orchestrator now serializes RawData into
# every JSON output, so any baseline produced by v4.5.6+ is drift-capable.
# Older baselines degrade gracefully to a "baseline missing raw data" notice.
#
# Usage:
#   Publish-TPDeltaReport -CurrentFindings $findings `
#     -CurrentRawData (Get-TPRawData) `
#     -BaselineResultsPath ".\prior-run-results.json" `
#     -Metadata $meta -OutputPath ".\delta.md"
#
# Raw data consumed (both runs): AAD-CAPolicies (Policies,
# SectionStatus.PolicyCompleteness), AAD-DirectoryRoles (RoleAssignments,
# RoleEligibilitySchedules; this run's RoleDefinitions and PrivilegedRoleIds),
# AAD-Inventory (OAuthGrantedApps), DNS-EmailRecords (Domains). No Graph scope
# or cmdlet: offline comparison.
#
# NIST SP 800-53: CM-3 (configuration change control), AU-6 (audit review)
# MITRE ATT&CK:   T1098 (Account Manipulation), T1136 (Create Account),
#                 T1078 (Valid Accounts)
#

function Get-TPRawDataDrift {
    [CmdletBinding()] param(
        [hashtable] $Baseline,
        [hashtable] $Current
    )

    $drift = [ordered]@{
        BaselineMissing       = (-not $Baseline -or $Baseline.Count -eq 0)
        CurrentMissing        = (-not $Current  -or $Current.Count  -eq 0)
        CAPoliciesAdded       = @()
        CAPoliciesRemoved     = @()
        CAPoliciesStateChange = @()
        # Policies only the beta list returns, found in one run only while that
        # list was not read in both runs: not compared (Run names the run).
        CAPoliciesNotCompared = @()
        # Whether both runs read the beta policy list, and what each run
        # recorded for it (SectionStatus.PolicyCompleteness; '' = not recorded).
        CABetaCompared        = $false
        CABetaStatus          = [ordered]@{ Baseline = ''; Current = '' }
        NewAdminAssignments   = @()
        NewOAuthApps          = @()
        DMARCRegressions      = @()
        # 'Key (Section)' -> whether both runs read it. NotCompared lists the
        # ones that were not; the report shows each as not compared.
        Compared              = [ordered]@{}
        NotCompared           = @()
    }
    if ($drift.BaselineMissing -or $drift.CurrentMissing) { return $drift }

    # A section is compared only when BOTH runs collected it. A collector that
    # did not run this time (a partial run, a -Skip flag, a failure) read as an
    # empty list made every prior CA policy "removed". Success alone is not
    # enough: collectors set it with sub-queries failed, so each section is
    # judged by its own SectionStatus (Test-TPSectionCollected; absent status
    # falls back to whether the section landed). Keys and sections are the
    # ones the collectors write; a wrong key here read as "no change" forever.
    $compared = @(
        @{ Key = 'AAD-CAPolicies';     Section = 'Policies' }
        @{ Key = 'AAD-DirectoryRoles'; Section = 'RoleAssignments' }
        @{ Key = 'AAD-DirectoryRoles'; Section = 'RoleEligibilitySchedules' }
        @{ Key = 'AAD-Inventory';      Section = 'OAuthGrantedApps' }
        @{ Key = 'DNS-EmailRecords';   Section = 'Domains' }
    )
    $both = {
        param([string] $key, [string] $section)
        (Test-TPSectionCollected -Raw (Get-TPObjectField -Item $Baseline -Key $key) -Section $section) -and
        (Test-TPSectionCollected -Raw (Get-TPObjectField -Item $Current  -Key $key) -Section $section)
    }
    foreach ($c in $compared) { $drift.Compared["$($c.Key) ($($c.Section))"] = [bool](& $both $c.Key $c.Section) }
    $drift.NotCompared = @($drift.Compared.Keys | Where-Object { -not $drift.Compared[$_] })

    # Defensive extractor — drift only fires when both runs collected the
    # data. A missing collector or schema rename is treated as "no drift,"
    # not "everything is new." v4.10.1: switched to Get-TPObjectField for
    # shape-agnostic reads. The prior $bag.Success / $bag.Data direct
    # property accesses were a latent StrictMode bug — a PSCustomObject
    # bag (from ConvertFrom-Json) without a Success/Data property would
    # have thrown rather than gracefully returning @().
    $getBag = {
        param([object] $root, [string] $key, [string] $field)
        if ($null -eq $root) { return @() }
        $bag = Get-TPObjectField -Item $root -Key $key
        if ($null -eq $bag) { return @() }
        $success = Get-TPObjectField -Item $bag -Key 'Success'
        if (-not $success) { return @() }
        $data = Get-TPObjectField -Item $bag -Key 'Data'
        if ($null -eq $data) { return @() }
        $arr = Get-TPObjectField -Item $data -Key $field
        if (-not $arr) { return @() }
        return @($arr)
    }

    # Rows read through Get-TPObjectField: the current run's rows are
    # hashtables and the baseline's come from ConvertFrom-Json, and StrictMode
    # throws on a missing key or property read with dot notation.
    $fieldText = { param($o, [string] $k) [string](Get-TPObjectField -Item $o -Key $k -Default '') }

    # ── Conditional Access drift ─────────────────────────────────────────
    # The policy list comes from two reads. Policies is the v1.0 list plus each
    # policy only the beta list returns (the v1.0 list withholds some, such as
    # a user-risk policy that requires risk remediation), kept with Source
    # 'beta'; SectionStatus.PolicyCompleteness records whether the beta list
    # was read. A policy in both runs is compared whichever list it came from.
    # A beta-only policy found in one run only is reported Added or Removed
    # only when BOTH runs positively record the beta read as Collected: a
    # results file from before that read records nothing and holds no such
    # policy, and a run whose beta read failed holds none either, so either
    # one would show every beta-only policy as added or removed. Such a policy
    # is listed as not compared instead, with the run that read it.
    # Test-TPSectionCollected reads the status, as for every other section;
    # there is no Data.PolicyCompleteness, so an absent status is "not read".
    # Get-TPPolicyListIncomplete (the AAD evaluators' rule) does not fit here:
    # it reads an absent status as complete so that older results replay
    # unchanged, which is the reading that would make those policies "added".
    $betaStatusOf = {
        param([object] $root)
        [string](Get-TPNestedProperty -Object (Get-TPObjectField -Item $root -Key 'AAD-CAPolicies') -Path 'Data.SectionStatus.PolicyCompleteness' -Default '')
    }
    $drift.CABetaStatus   = [ordered]@{ Baseline = (& $betaStatusOf $Baseline); Current = (& $betaStatusOf $Current) }
    $drift.CABetaCompared = [bool](& $both 'AAD-CAPolicies' 'PolicyCompleteness')
    $betaUncompared = { param($p) (-not $drift.CABetaCompared) -and (& $fieldText $p 'Source') -eq 'beta' }
    $bCA = @(& $getBag $Baseline 'AAD-CAPolicies' 'Policies')
    $cCA = @(& $getBag $Current  'AAD-CAPolicies' 'Policies')
    if ($drift.Compared['AAD-CAPolicies (Policies)'] -and ($bCA.Count -gt 0 -or $cCA.Count -gt 0)) {
        $bMap = @{}; foreach ($p in $bCA) { $id = & $fieldText $p 'Id'; if ($id) { $bMap[$id] = $p } }
        $cMap = @{}; foreach ($p in $cCA) { $id = & $fieldText $p 'Id'; if ($id) { $cMap[$id] = $p } }
        foreach ($id in $cMap.Keys) {
            if (-not $bMap.ContainsKey($id)) {
                $row = @{
                    Id          = $id
                    DisplayName = & $fieldText $cMap[$id] 'DisplayName'
                    State       = & $fieldText $cMap[$id] 'State'
                }
                if (& $betaUncompared $cMap[$id]) { $row['Run'] = 'current'; $drift.CAPoliciesNotCompared += $row }
                else { $drift.CAPoliciesAdded += $row }
            } elseif ((& $fieldText $bMap[$id] 'State') -ne (& $fieldText $cMap[$id] 'State')) {
                $drift.CAPoliciesStateChange += @{
                    Id          = $id
                    DisplayName = & $fieldText $cMap[$id] 'DisplayName'
                    From        = & $fieldText $bMap[$id] 'State'
                    To          = & $fieldText $cMap[$id] 'State'
                }
            }
        }
        foreach ($id in $bMap.Keys) {
            if (-not $cMap.ContainsKey($id)) {
                $row = @{
                    Id          = $id
                    DisplayName = & $fieldText $bMap[$id] 'DisplayName'
                    State       = & $fieldText $bMap[$id] 'State'
                }
                if (& $betaUncompared $bMap[$id]) { $row['Run'] = 'baseline'; $drift.CAPoliciesNotCompared += $row }
                else { $drift.CAPoliciesRemoved += $row }
            }
        }
    }

    # ── New admin role assignments ───────────────────────────────────────
    # RoleAssignments are the active assignments (roleManagement/directory/
    # roleAssignments) and RoleEligibilitySchedules the PIM-eligible ones; each
    # is compared only when both runs read it. HighPrivilege uses the
    # collector's two sources, as AAD-11.7 does: IsPriv (the tool's privileged
    # role templates) and Microsoft's isPrivileged flag (RoleDefinitions
    # IsPrivileged, and PrivilegedRoleIds for the roles it marks privileged).
    # Either one saying privileged makes it $true. It is $false only when both
    # were read and both say no; a role whose flag Graph did not return, a run
    # that did not read the flags and an older results file all leave it
    # unknown, never "standard".
    $curRoles = Get-TPObjectField -Item $Current -Key 'AAD-DirectoryRoles'
    $msFlag = @{}
    foreach ($d in @(Get-TPNestedProperty -Object $curRoles -Path 'Data.RoleDefinitions' -Default @())) {
        $did = & $fieldText $d 'Id'
        if ($did) { $msFlag[$did] = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $d -Key 'IsPrivileged' -Default $null) }
    }
    foreach ($rid in @(Get-TPNestedProperty -Object $curRoles -Path 'Data.PrivilegedRoleIds' -Default @() | Where-Object { $_ })) { $msFlag[[string]$rid] = $true }
    foreach ($src in @(@{ Section = 'RoleAssignments'; Type = 'Active' }, @{ Section = 'RoleEligibilitySchedules'; Type = 'Eligible' })) {
        if (-not $drift.Compared["AAD-DirectoryRoles ($($src.Section))"]) { continue }
        $bRoles = @(& $getBag $Baseline 'AAD-DirectoryRoles' $src.Section)
        $cRoles = @(& $getBag $Current  'AAD-DirectoryRoles' $src.Section)
        $assignKey = { param($r) "$(& $fieldText $r 'PrincipalId')|$(& $fieldText $r 'RoleDefinitionId')" }
        $bSet = @{}; foreach ($r in $bRoles) { $bSet[(& $assignKey $r)] = $true }
        foreach ($r in $cRoles) {
            if ($bSet.ContainsKey((& $assignKey $r))) { continue }
            $roleName = & $fieldText $r 'RoleDefinitionName'
            if (-not $roleName) { $roleName = & $fieldText $r 'RoleDefinitionId' }
            $isPriv = Get-TPObjectField -Item $r -Key 'IsPriv' -Default $null
            $flag   = $msFlag[(& $fieldText $r 'RoleDefinitionId')]
            $high = if ($isPriv -eq $true -or $flag -eq $true) { $true }
                    elseif ($isPriv -eq $false -and $flag -eq $false) { $false }
                    else { $null }
            $drift.NewAdminAssignments += @{
                PrincipalUPN     = & $fieldText $r 'PrincipalUPN'
                PrincipalName    = & $fieldText $r 'PrincipalDisplayName'
                RoleDisplayName  = $roleName
                AssignmentType   = $src.Type
                HighPrivilege    = $high
            }
        }
    }

    # ── New tenant-wide consent grants ───────────────────────────────────
    # AAD-Inventory.OAuthGrantedApps holds the oauth2PermissionGrants with
    # consentType AllPrincipals (admin consent for every user), one row per
    # client and resource with the scopes space-separated. A scope is new when
    # the baseline had no grant of it for the same client and resource, so an
    # app that gains a scope is reported as well as an app that is new.
    if (& $both 'AAD-Inventory' 'OAuthGrantedApps') {
        $bOAuth = @(& $getBag $Baseline 'AAD-Inventory' 'OAuthGrantedApps')
        $cOAuth = @(& $getBag $Current  'AAD-Inventory' 'OAuthGrantedApps')
        $scopesOf = { param($g) @(([string](Get-TPObjectField -Item $g -Key 'Scope' -Default '')) -split '\s+' | Where-Object { $_ }) }
        $bGrant = @{}; $bClient = @{}
        foreach ($g in $bOAuth) {
            $cl = & $fieldText $g 'ClientId'; if (-not $cl) { continue }
            $bClient[$cl] = $true
            foreach ($sc in (& $scopesOf $g)) { $bGrant["$cl|$(& $fieldText $g 'ResourceId')|$($sc.ToLowerInvariant())"] = $true }
        }
        $added = [ordered]@{}
        foreach ($g in $cOAuth) {
            $cl = & $fieldText $g 'ClientId'; if (-not $cl) { continue }
            foreach ($sc in (& $scopesOf $g)) {
                if ($bGrant.ContainsKey("$cl|$(& $fieldText $g 'ResourceId')|$($sc.ToLowerInvariant())")) { continue }
                if (-not $added.Contains($cl)) { $added[$cl] = @{ Name = (& $fieldText $g 'AppName'); Scopes = [System.Collections.Generic.List[string]]::new() } }
                if (-not $added[$cl].Scopes.Contains($sc)) { $added[$cl].Scopes.Add($sc) }
            }
        }
        foreach ($cl in $added.Keys) {
            $scopes = @($added[$cl].Scopes)
            $risky  = @($scopes | Where-Object {
                $_ -match 'Mail\.|Files\.|Sites\.FullControl|Directory\.ReadWrite|RoleManagement\.|Application\.ReadWrite'
            })
            $drift.NewOAuthApps += @{
                ClientId     = $cl
                DisplayName  = if ($added[$cl].Name) { $added[$cl].Name } else { $cl }
                NewApp       = -not $bClient.ContainsKey($cl)
                Scopes       = $scopes
                RiskyScopes  = $risky
                HighRisk     = ($risky.Count -gt 0)
            }
        }
    }

    # ── DMARC policy regression ──────────────────────────────────────────
    # v4.10.1: shape-checks consolidated through Get-TPObjectField. The Keys
    # enumeration stays inline because it's a different operation (collect
    # all keys, not read one field) and a dedicated Get-TPObjectKeys helper
    # would have one caller — over-extraction.
    $bDns = & $getBag $Baseline 'DNS-EmailRecords' 'Domains'
    $cDns = & $getBag $Current  'DNS-EmailRecords' 'Domains'
    if ((& $both 'DNS-EmailRecords' 'Domains') -and $bDns -and $cDns) {
        $rank = @{ 'reject' = 2; 'quarantine' = 1; 'none' = 0 }
        $bKeys = if ($bDns -is [System.Collections.IDictionary]) { $bDns.Keys } else { $bDns.PSObject.Properties.Name }
        foreach ($dom in $bKeys) {
            $bd = Get-TPObjectField -Item $bDns -Key $dom
            $cd = Get-TPObjectField -Item $cDns -Key $dom
            if (-not $cd) { continue }
            $bP = [string](Get-TPObjectField -Item $bd -Key 'DMARCPolicy' -Default '')
            $cP = [string](Get-TPObjectField -Item $cd -Key 'DMARCPolicy' -Default '')
            if ($bP -and $cP -and $rank.ContainsKey($bP) -and $rank.ContainsKey($cP) -and ($rank[$cP] -lt $rank[$bP])) {
                $drift.DMARCRegressions += @{
                    Domain = $dom
                    From   = $bP
                    To     = $cP
                }
            }
        }
    }

    return $drift
}

function Publish-TPDeltaReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object[]]  $CurrentFindings,
        # Current run raw data — pass (Get-TPRawData) at call time. Optional
        # for backwards compatibility: drift section degrades to a notice.
        [hashtable] $CurrentRawData,
        [Parameter(Mandatory)]
        [ValidateScript({
            if (-not (Test-Path -LiteralPath $_ -PathType Leaf)) { throw "Baseline file not found: $_" }
            return $true
        })]
        [string]    $BaselineResultsPath,
        [Parameter(Mandatory)] [hashtable] $Metadata,
        [Parameter(Mandatory)] [string]    $OutputPath
    )

    # Fail closed — require security helper for Markdown escaping of
    # tenant-attacker-controllable strings (CA names, UPNs, OAuth app names,
    # publisher names, scope strings, domain names, etc.).
    if (-not (Get-Command ConvertTo-TPHtmlSafe -ErrorAction SilentlyContinue)) {
        throw "ConvertTo-TPHtmlSafe not loaded — refusing to generate delta report without injection protection."
    }

    # Markdown escape for the baseline JSON and the current findings, every one of
    # which is tenant-attacker text (CA names, UPNs, app and publisher names,
    # scopes, domains): one rule for the whole tool, Lib/ConvertTo-TPMarkdownSafe.ps1.
    # A weaker private escape used to sit beside this one, unused; it is gone so
    # it cannot be picked up by mistake.
    function EscMdStrict([object]$v) { return (ConvertTo-TPMarkdownSafe $v) }

    # ── Load baseline JSON ──────────────────────────────────────────────────
    # CWE-502 hardening — bounded -Depth caps deserialization so a recursive
    # JSON bomb cannot exhaust memory. Matches the write side's -Depth 10
    # with margin for evaluator additions.
    $baselineRaw  = Get-Content -LiteralPath $BaselineResultsPath -Encoding utf8 -Raw | ConvertFrom-Json -Depth 20
    $baseFindings = @($baselineRaw.Findings ?? $baselineRaw)

    # ── Tenant-ID guard ─────────────────────────────────────────────────────
    # Refuse to generate a delta report against the wrong client's baseline.
    # Silently producing nonsense from a mis-targeted baseline is worse than
    # erroring out — operators have no easy way to spot the mistake otherwise
    # (the delta report would just show every control as "new" or "regressed"
    # because the controls *exist in both* but the configuration is for a
    # different tenant entirely).
    $baseTenantId = $null
    $hasMetadata  = $false
    if ($baselineRaw.PSObject.Properties['Metadata'] -and $baselineRaw.Metadata) {
        $hasMetadata = $true
        if ($baselineRaw.Metadata.PSObject.Properties['TenantId']) {
            $baseTenantId = [string]$baselineRaw.Metadata.TenantId
        }
    }
    if (-not $hasMetadata) {
        throw "Baseline JSON has no Metadata — cannot verify TenantId. Re-run assessment to generate a new baseline."
    }
    if ([string]::IsNullOrWhiteSpace($baseTenantId)) {
        throw "Baseline JSON has no TenantId — cannot verify it matches the current tenant. Re-run assessment to generate a new baseline."
    }
    # Get-TPObjectField, not dot-access-then-??: StrictMode throws on a missing
    # key before ?? applies, and TenantId is absent from the -FromResults
    # metadata. Throwing here aborted the delta with a PropertyNotFound instead
    # of the explicit cross-tenant refusal below — same fail-safe outcome, but
    # the operator could not tell which baseline check had stopped it.
    $currTenantId = [string](Get-TPObjectField -Item $Metadata -Key 'TenantId' -Default '')
    if ($baseTenantId -ne $currTenantId) {
        throw "Baseline tenant ID '$baseTenantId' does not match current tenant ID '$currTenantId'. Refusing to generate delta report — wrong baseline?"
    }

    # ── Partial runs (-ControlId): compare only what both runs assessed ─────
    # A control one of the runs did not select has no verdict in that run. It
    # is listed as not compared (not selected), never as a new gap, a
    # resolution or a regression, and the scores are computed over the
    # controls both runs selected so neither number covers more than the other.
    $currSel = Get-TPSelectedControlIds -Metadata $Metadata
    $baseSel = $null
    $baseSelRec = Get-TPObjectField -Item (Get-TPObjectField -Item $baselineRaw -Key 'Metadata' -Default $null) -Key 'ControlSelection' -Default $null
    if ($null -ne $baseSelRec -and [bool](Get-TPObjectField -Item $baseSelRec -Key 'Partial' -Default $true)) {
        $ids = @(Get-TPObjectField -Item $baseSelRec -Key 'SelectedControlIds' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
        if ($ids.Count -gt 0) { $baseSel = $ids }
    }
    $partialCompare = ($null -ne $currSel -or $null -ne $baseSel)
    $currSet = if ($null -ne $currSel) { [System.Collections.Generic.HashSet[string]]::new([string[]]@($currSel), [System.StringComparer]::OrdinalIgnoreCase) } else { $null }
    $baseSet = if ($null -ne $baseSel) { [System.Collections.Generic.HashSet[string]]::new([string[]]@($baseSel), [System.StringComparer]::OrdinalIgnoreCase) } else { $null }
    $comparable = { param([string] $cid) ($null -eq $currSet -or $currSet.Contains($cid)) -and ($null -eq $baseSet -or $baseSet.Contains($cid)) }
    $notComparedIds = @(@(@($baseFindings) + @($CurrentFindings)) | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'ControlId' -Default '') } |
        Where-Object { $_ -and -not (& $comparable $_) } | Sort-Object -Unique)
    if ($partialCompare) {
        $baseFindings    = @($baseFindings    | Where-Object { & $comparable ([string](Get-TPObjectField -Item $_ -Key 'ControlId' -Default '')) })
        $CurrentFindings = @($CurrentFindings | Where-Object { & $comparable ([string](Get-TPObjectField -Item $_ -Key 'ControlId' -Default '')) })
    }

    # ── Categorize findings by ControlId change ─────────────────────────────
    $base = @{}
    foreach ($f in $baseFindings)    { $base[[string]$f.ControlId] = $f }
    $curr = @{}
    foreach ($f in $CurrentFindings) { $curr[[string]$f.ControlId] = $f }

    $newGaps       = @()   # Was not Gap (or missing), now Gap
    $resolved      = @()   # Was Gap, now Satisfied
    $regressed     = @()   # Was Satisfied/Partial, now worse (but not new Gap)
    $improved      = @()   # Was Gap, now Partial (partial progress)
    $unchangedGaps = @()   # Was Gap, still Gap

    $sOrder = @{ 'Satisfied' = 0; 'Partial' = 1; 'Gap' = 2; 'NotApplicable' = 3 }

    foreach ($cid in ($curr.Keys | Sort-Object)) {
        $c = $curr[$cid]; $b = $base[$cid]
        $cState = [string]$c.State
        if (-not $b) {
            if ($cState -eq 'Gap') { $newGaps += $c }
            continue
        }
        $bState = [string]$b.State
        $bOrd = if ($sOrder.ContainsKey($bState)) { $sOrder[$bState] } else { 3 }
        $cOrd = if ($sOrder.ContainsKey($cState)) { $sOrder[$cState] } else { 3 }

        if     ($bState -eq 'Gap' -and $cState -eq 'Satisfied') { $resolved      += $c }
        elseif ($bState -eq 'Gap' -and $cState -eq 'Partial')   { $improved      += $c }
        elseif ($bState -eq 'Gap' -and $cState -eq 'Gap')       { $unchangedGaps += $c }
        elseif ($cState -eq 'Gap' -and $bState -ne 'Gap')       { $newGaps       += $c }
        elseif ($cOrd -gt $bOrd)                                { $regressed     += $c }
    }

    # ── Score computation ───────────────────────────────────────────────────
    # v4.10.1: replaced the nested Get-Score function with a canonical helper.
    # -ErrorHandling Gap preserves the prior Delta semantics (Error counted in
    # denominator). The current vs baseline scores use identical math so the
    # delta arrow stays meaningful even after the refactor.
    $currScore  = (Get-TPCoverageScore -Findings $CurrentFindings -ErrorHandling 'Gap').Score
    $baseScore  = (Get-TPCoverageScore -Findings $baseFindings    -ErrorHandling 'Gap').Score
    $scoreDelta = $currScore - $baseScore
    $scoreArrow = if ($scoreDelta -gt 0) { "&#9650; +$scoreDelta" }
                  elseif ($scoreDelta -lt 0) { "&#9660; $scoreDelta" }
                  else { "&#9654; 0" }

    # ── Header strings (operator + tenant controlled, strict-escape) ────────
    $baseMeta = Get-TPObjectField -Item $baselineRaw -Key 'Metadata' -Default $null
    $baseDate = EscMdStrict ([string](Get-TPObjectField -Item $baseMeta  -Key 'AssessmentDate' -Default 'prior run'))
    $currDate = EscMdStrict ([string](Get-TPObjectField -Item $Metadata  -Key 'AssessmentDate' -Default (Get-Date -Format 'MMMM dd, yyyy')))
    $client   = EscMdStrict ([string](Get-TPObjectField -Item $Metadata  -Key 'TenantDomain'   -Default 'Client'))

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.AppendLine("# Assessment Delta Report")
    $null = $sb.AppendLine()
    $null = $sb.AppendLine("**Client:** $client  ")
    $null = $sb.AppendLine("**Current assessment:** $currDate  ")
    $null = $sb.AppendLine("**Baseline:** $baseDate  ")
    $null = $sb.AppendLine()
    $null = $sb.AppendLine("---")
    $null = $sb.AppendLine()
    if ($partialCompare) {
        $null = $sb.AppendLine("> **Partial run comparison.** $(if ($null -ne $currSel) { "This run assessed $(@($currSel).Count) selected control(s). " })$(if ($null -ne $baseSel) { "The baseline run assessed $(@($baseSel).Count) selected control(s). " })Only controls both runs assessed are compared, and both scores below cover those controls only. $($notComparedIds.Count) control(s) are not compared (not selected); they are not new gaps, resolutions or regressions.")
        $null = $sb.AppendLine()
    }
    $null = $sb.AppendLine("## Score Change")
    $null = $sb.AppendLine()
    $null = $sb.AppendLine("| | Baseline | Current | Change |")
    $null = $sb.AppendLine("|---|---|---|---|")
    $null = $sb.AppendLine("| Security Score | $baseScore/100 | $currScore/100 | **$scoreArrow** |")
    $baseGaps = @($baseFindings | Where-Object State -eq 'Gap').Count
    $currGaps = @($CurrentFindings | Where-Object State -eq 'Gap').Count
    $null = $sb.AppendLine("| Total Gaps | $baseGaps | $currGaps | $(if($currGaps -lt $baseGaps){"&#9650; -$($baseGaps-$currGaps)"}elseif($currGaps -gt $baseGaps){"&#9660; +$($currGaps-$baseGaps)"}else{"&#9654; 0"}) |")
    $null = $sb.AppendLine()

    function Write-Section {
        param([string]$title, [object[]]$items, [string]$icon, [string]$emptyMsg)
        $null = $sb.AppendLine("## $icon $title ($($items.Count))")
        $null = $sb.AppendLine()
        if ($items.Count -eq 0) { $null = $sb.AppendLine("*$emptyMsg*"); $null = $sb.AppendLine(); return }
        $null = $sb.AppendLine("| Control | Title | Severity |")
        $null = $sb.AppendLine("|---|---|---|")
        foreach ($f in ($items | Sort-Object @{Expression={ switch($_.Severity){'Critical'{0};'High'{1};'Medium'{2};'Low'{3};default{4}} }},ControlId)) {
            $null = $sb.AppendLine("| $(EscMdStrict $f.ControlId) | $(EscMdStrict $f.Title) | $(EscMdStrict $f.Severity) |")
        }
        $null = $sb.AppendLine()
    }

    Write-Section '&#x1F534; New Gaps'         $newGaps       '🔴' 'No new gaps — good.'
    Write-Section '&#x1F7E0; Regressed'         $regressed     '🟠' 'No regressions.'
    Write-Section '&#x1F7E1; Unchanged Gaps'    $unchangedGaps '🟡' 'No unchanged gaps.'
    Write-Section '&#x1F7E2; Resolved'          $resolved      '🟢' 'No gaps resolved this period.'
    Write-Section '&#x1F535; Partially Improved' $improved     '🔵' 'No partial improvements.'
    if ($notComparedIds.Count -gt 0) {
        $null = $sb.AppendLine("## Not compared (not selected) ($($notComparedIds.Count))")
        $null = $sb.AppendLine()
        $null = $sb.AppendLine("*A partial run did not assess these controls in this run or the baseline run: $(EscMdStrict ($notComparedIds -join ', ')).*")
        $null = $sb.AppendLine()
    }

    # ── Configuration Drift (Phase 3) ────────────────────────────────────
    $baseRaw = $null
    if ($baselineRaw.PSObject.Properties['RawData']) {
        $baseRaw = @{}
        foreach ($p in $baselineRaw.RawData.PSObject.Properties) {
            $baseRaw[$p.Name] = $p.Value
        }
    }
    $drift = Get-TPRawDataDrift -Baseline $baseRaw -Current $CurrentRawData

    $null = $sb.AppendLine("## &#x1F501; Configuration Drift")
    $null = $sb.AppendLine()
    if ($drift.BaselineMissing) {
        $null = $sb.AppendLine("*Baseline run did not capture raw configuration data — drift detection unavailable. The next assessment cycle (after this run) will produce a drift-capable baseline.*")
        $null = $sb.AppendLine()
    } elseif ($drift.CurrentMissing) {
        $null = $sb.AppendLine("*Current run did not capture raw configuration data — drift detection unavailable.*")
        $null = $sb.AppendLine()
    } else {
        # A section not read in both runs says it was not compared, under its
        # own heading. It never also says "no changes": nothing was read from
        # it that could say so. A label missing from Compared reads as not
        # compared.
        $isCompared = { param([string] $label) [bool]$drift.Compared[$label] }
        if (@($drift.NotCompared).Count -gt 0) {
            $null = $sb.AppendLine("*Not compared: $(EscMdStrict (@($drift.NotCompared) -join ', ')) was not collected successfully in both runs, so no change is read from it (a partial run, a skipped workload or a failed collector).*")
            $null = $sb.AppendLine()
        }
        # CA policies
        if (-not (& $isCompared 'AAD-CAPolicies (Policies)')) {
            $null = $sb.AppendLine("### Conditional Access Policies (not compared)")
            $null = $sb.AppendLine()
            $null = $sb.AppendLine("*Not compared: the Conditional Access policy list was not read in both runs, so no change is read from it.*")
        } else {
            $caAny = $drift.CAPoliciesAdded.Count + $drift.CAPoliciesRemoved.Count + $drift.CAPoliciesStateChange.Count
            $null = $sb.AppendLine("### Conditional Access Policies ($caAny change$(if($caAny -ne 1){'s'}))")
            $null = $sb.AppendLine()
            if (-not $drift.CABetaCompared) {
                # What each run recorded about the beta list (PolicyCompleteness).
                $readOf = {
                    param([string] $st)
                    switch ($st) {
                        'Collected' { 'read' }
                        ''          { 'not recorded, a results file from before that list was read' }
                        'Failed'    { 'the read failed' }
                        'NotRun'    { 'the read did not run' }
                        default     { "status $(EscMdStrict $st)" }
                    }
                }
                $runName = @{ baseline = 'baseline run'; current = 'this run' }
                $oneRun = @($drift.CAPoliciesNotCompared | Sort-Object { [string]$_.Run }, { [string]$_.DisplayName } |
                    ForEach-Object { "$(EscMdStrict $_.DisplayName) ($($runName[[string]$_.Run]))" })
                $listed = if ($oneRun.Count -gt 0) { " A policy found in one run only is not reported as added or removed: $($oneRun -join ', ')." } else { '' }
                $null = $sb.AppendLine("*Not compared: Conditional Access policies that only the beta policy list returns, because that list was not read in both runs (baseline run: $(& $readOf $drift.CABetaStatus.Baseline); this run: $(& $readOf $drift.CABetaStatus.Current)).$listed*")
                $null = $sb.AppendLine()
            }
            if ($caAny -eq 0) {
                $none = if ($drift.CABetaCompared) { 'No CA policy changes since baseline.' } else { 'No change since baseline among the policies compared.' }
                $null = $sb.AppendLine("*$none*")
            } else {
                $null = $sb.AppendLine("| Change | Policy | Detail |")
                $null = $sb.AppendLine("|---|---|---|")
                foreach ($p in $drift.CAPoliciesAdded)       { $null = $sb.AppendLine("| Added         | $(EscMdStrict $p.DisplayName) | State: $(EscMdStrict $p.State) |") }
                foreach ($p in $drift.CAPoliciesRemoved)     { $null = $sb.AppendLine("| Removed       | $(EscMdStrict $p.DisplayName) | Was: $(EscMdStrict $p.State) |") }
                foreach ($p in $drift.CAPoliciesStateChange) { $null = $sb.AppendLine("| State changed | $(EscMdStrict $p.DisplayName) | $(EscMdStrict $p.From) -> $(EscMdStrict $p.To) |") }
            }
        }
        $null = $sb.AppendLine()

        # New admin role assignments
        $activeCompared   = & $isCompared 'AAD-DirectoryRoles (RoleAssignments)'
        $eligibleCompared = & $isCompared 'AAD-DirectoryRoles (RoleEligibilitySchedules)'
        if (-not $activeCompared -and -not $eligibleCompared) {
            $null = $sb.AppendLine("### New Admin Role Assignments (not compared)")
            $null = $sb.AppendLine()
            $null = $sb.AppendLine("*Not compared: neither the active nor the eligible (PIM) role assignments were read in both runs, so no change is read from them.*")
        } else {
            $skipped = if (-not $activeCompared) { 'Active role assignments were not compared: they were not read in both runs.' }
                       elseif (-not $eligibleCompared) { 'Eligible (PIM) role assignments were not compared: they were not read in both runs.' }
                       else { '' }
            $null = $sb.AppendLine("### New Admin Role Assignments ($($drift.NewAdminAssignments.Count))")
            $null = $sb.AppendLine()
            if ($drift.NewAdminAssignments.Count -eq 0) {
                $none = if (-not $activeCompared) { 'No new eligible (PIM) role assignments since baseline.' }
                        elseif (-not $eligibleCompared) { 'No new active role assignments since baseline.' }
                        else { 'No new admin role assignments since baseline.' }
                $null = $sb.AppendLine("*$none$(if ($skipped) { " $skipped" })*")
            } else {
                $null = $sb.AppendLine("| Privilege | Role | Assigned to | Type |")
                $null = $sb.AppendLine("|---|---|---|---|")
                foreach ($r in ($drift.NewAdminAssignments | Sort-Object @{Expression={if($_.HighPrivilege -eq $true){0}elseif($null -eq $_.HighPrivilege){1}else{2}}}, RoleDisplayName)) {
                    # Unknown: neither source established whether the role is privileged
                    # (Microsoft's flag not returned or not read, or an older results file).
                    $tag = if ($r.HighPrivilege -eq $true) { '&#x1F534; High' } elseif ($null -eq $r.HighPrivilege) { 'Unknown' } else { 'Standard' }
                    $upnRaw = if ($r.PrincipalUPN) { $r.PrincipalUPN } else { $r.PrincipalName }
                    $null = $sb.AppendLine("| $tag | $(EscMdStrict $r.RoleDisplayName) | $(EscMdStrict $upnRaw) | $(EscMdStrict $r.AssignmentType) |")
                }
                if ($skipped) { $null = $sb.AppendLine(); $null = $sb.AppendLine("*$skipped*") }
            }
        }
        $null = $sb.AppendLine()

        # New OAuth apps
        if (-not (& $isCompared 'AAD-Inventory (OAuthGrantedApps)')) {
            $null = $sb.AppendLine("### New Tenant-Wide Consent Grants (not compared)")
            $null = $sb.AppendLine()
            $null = $sb.AppendLine("*Not compared: the admin-consented (all users) delegated permission grants were not read in both runs, so no change is read from them.*")
        } elseif ($drift.NewOAuthApps.Count -eq 0) {
            $null = $sb.AppendLine("### New Tenant-Wide Consent Grants (0)")
            $null = $sb.AppendLine()
            $null = $sb.AppendLine("*No app gained an admin-consented (all users) delegated permission since baseline.*")
        } else {
            $null = $sb.AppendLine("### New Tenant-Wide Consent Grants ($($drift.NewOAuthApps.Count))")
            $null = $sb.AppendLine()
            $null = $sb.AppendLine("*Delegated permissions granted for every user (admin consent) that the baseline did not have, per app.*")
            $null = $sb.AppendLine()
            $null = $sb.AppendLine("| Risk | App | Change | Added scopes |")
            $null = $sb.AppendLine("|---|---|---|---|")
            foreach ($a in ($drift.NewOAuthApps | Sort-Object @{Expression={if($_.HighRisk){0}else{1}}}, DisplayName)) {
                $tag = if ($a.HighRisk) { '&#x1F534; High' } else { 'Standard' }
                $change = if ($a.NewApp) { 'New app' } else { 'Scopes added' }
                $scopesRaw = (@($a.Scopes) | ForEach-Object { EscMdStrict $_ }) -join ', '
                $null = $sb.AppendLine("| $tag | $(EscMdStrict $a.DisplayName) | $change | $scopesRaw |")
            }
        }
        $null = $sb.AppendLine()

        # DMARC regressions
        if (-not (& $isCompared 'DNS-EmailRecords (Domains)')) {
            $null = $sb.AppendLine("### DMARC Policy Regressions (not compared)")
            $null = $sb.AppendLine()
            $null = $sb.AppendLine("*Not compared: the DMARC records were not read in both runs, so no change is read from them.*")
        } elseif ($drift.DMARCRegressions.Count -eq 0) {
            $null = $sb.AppendLine("### DMARC Policy Regressions (0)")
            $null = $sb.AppendLine()
            $null = $sb.AppendLine("*No DMARC policy regressions since baseline.*")
        } else {
            $null = $sb.AppendLine("### DMARC Policy Regressions ($($drift.DMARCRegressions.Count))")
            $null = $sb.AppendLine()
            $null = $sb.AppendLine("| Domain | Policy regression |")
            $null = $sb.AppendLine("|---|---|")
            foreach ($d in $drift.DMARCRegressions) {
                $null = $sb.AppendLine("| $(EscMdStrict $d.Domain) | $(EscMdStrict $d.From) -> $(EscMdStrict $d.To) |")
            }
        }
        $null = $sb.AppendLine()
    }

    $null = $sb.AppendLine("---")
    $null = $sb.AppendLine()
    $null = $sb.AppendLine("## Trend Summary")
    $null = $sb.AppendLine()
    if ($resolved.Count -gt 0 -and $newGaps.Count -eq 0) {
        $null = $sb.AppendLine("> **Positive trend.** $($resolved.Count) gap(s) resolved with no new gaps introduced.")
    } elseif ($newGaps.Count -gt $resolved.Count) {
        $null = $sb.AppendLine("> **Negative trend.** $($newGaps.Count) new gap(s) exceed $($resolved.Count) resolved gap(s). Security posture deteriorated this period.")
    } elseif ($resolved.Count -gt 0) {
        $null = $sb.AppendLine("> **Mixed trend.** $($resolved.Count) gap(s) resolved, $($newGaps.Count) new gap(s) introduced.")
    } else {
        $null = $sb.AppendLine("> **No change.** Posture unchanged from baseline.")
    }
    $null = $sb.AppendLine()
    $null = $sb.AppendLine("**Recommended next action:**")
    if ($newGaps.Count -gt 0) {
        $topNew = $newGaps | Sort-Object @{Expression={switch($_.Severity){'Critical'{0};'High'{1};default{2}}}} | Select-Object -First 3
        $topTitles = ($topNew | ForEach-Object { EscMdStrict $_.Title }) -join ', '
        $null = $sb.AppendLine("Address the $($newGaps.Count) new gap(s) first, prioritizing: $topTitles.")
    } elseif ($unchangedGaps.Count -gt 0) {
        $null = $sb.AppendLine("$($unchangedGaps.Count) gap(s) remain unresolved from prior assessment. Focus on completing Phase 1 remediation.")
    } else {
        $null = $sb.AppendLine("All prior gaps resolved. Schedule next full assessment in 90 days.")
    }
    $null = $sb.AppendLine()
    $null = $sb.AppendLine("---")
    $null = $sb.AppendLine("*TenantPosture v$(EscMdStrict ([string](Get-TPObjectField -Item $Metadata -Key 'ToolVersion' -Default '4.5.5'))) · $currDate*")
    # Audit fix (v4.6.x LOW): the prior `$toolVer = EscMdStrict ...` assignment
    # on this line was dead — the value is already inlined into the footer
    # AppendLine above and no other consumer reads $toolVer. Removed to keep
    # the file lint-clean under PSReviewUnusedVariable.

    # Publisher self-hardens via Set-TPSensitiveFileContent: the file is
    # pre-created and its ACL applied BEFORE tenant data lands. Writing with a
    # bare Out-File lets the file inherit the parent directory ACL for the
    # duration of the write, which on a shared MSP workstation or a synced
    # OneDrive folder is a window in which a co-resident process can read CA
    # policies, admin UPNs, OAuth grants and DMARC records. Hardening travels
    # with the terminal write so no caller can forget it. The Out-File fallback
    # preserves behavior if Lib/ has not been dot-sourced.
    if (Get-Command Set-TPSensitiveFileContent -ErrorAction SilentlyContinue) {
        Set-TPSensitiveFileContent -Path $OutputPath -Content $sb.ToString()
    } else {
        $sb.ToString() | Out-File -LiteralPath $OutputPath -Encoding utf8
        if (Get-Command Set-TPSensitiveFileAcl -ErrorAction SilentlyContinue) {
            Set-TPSensitiveFileAcl -Path $OutputPath -ErrorAction SilentlyContinue
        }
    }
}