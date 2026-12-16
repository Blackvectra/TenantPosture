#Requires -Version 7.0
# =============================================================================
# File:    Lib/Get-TPAiReadinessUserStatus.ps1
# Purpose: Per-account readiness judgment for the AI readiness review: each
#          enabled member account's conditions and its one status (Has Copilot,
#          Meets, Does not meet, Not assessed). The only place statuses are
#          combined. A VIEW: it creates no finding and moves no score.
# Data:    Consumes the facts Read-TPAiUseFacts returns (Users from AAD-Users,
#          SubscribedSkus and Inventory from AAD-Inventory), the readiness
#          rules (Get-TPAiReadinessRules) and Config/copilot-eligible-licenses.json.
# Scopes:  None (offline; reads a saved results file's facts).
# =============================================================================

# The Copilot-eligible license catalog: two lists keyed by SKU GUID (and part
# number), each entry citing its source and the date it was read.
function Get-TPCopilotEligibleLicenseCatalog {
    [CmdletBinding()]
    param([AllowEmptyString()] [string] $Path = '')
    Set-StrictMode -Version Latest
    $root = if ((Get-Variable -Name TPModuleRoot -Scope Script -ErrorAction SilentlyContinue) -and $script:TPModuleRoot) { $script:TPModuleRoot } else { Split-Path -Parent $PSScriptRoot }
    $file = if ($Path) { $Path } else { Join-Path $root 'Config' 'copilot-eligible-licenses.json' }
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw 'The Copilot-eligible license catalog (Config/copilot-eligible-licenses.json) was not found.' }
    $raw = Get-Content -LiteralPath $file -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable -Depth 8 -ErrorAction Stop
    $byId = @{}; $byPart = @{}
    foreach ($list in 'Eligible', 'NotOnEligibleList') {
        foreach ($e in @($raw[$list])) {
            $row = [ordered]@{ List = $list; SkuPartNumber = [string]$e['SkuPartNumber']; SkuId = ([string]$e['SkuId']).ToLowerInvariant(); ProductName = [string]$e['ProductName'] }
            $byId[$row.SkuId] = $row
            $byPart[$row.SkuPartNumber.ToUpperInvariant()] = $row
        }
    }
    return [ordered]@{ ById = $byId; ByPart = $byPart }
}

# Display names of the statuses and the conditions (one definition).
function Get-TPAiReadinessStatusName {
    [CmdletBinding()]
    param([ValidateSet('Status', 'Condition')] [string] $Kind = 'Status')
    if ($Kind -eq 'Condition') {
        return [ordered]@{ EligibleLicense = 'an eligible license'; MfaEnforced = 'MFA enforced'; DeviceCompliant = 'a compliant device'; AppActivity = 'app activity' }
    }
    return [ordered]@{ HasCopilot = 'Has Copilot'; Meets = 'Meets'; DoesNotMeet = 'Does not meet'; NotAssessed = 'Not assessed' }
}

function Get-TPAiReadinessUserStatus {
    <#
    .SYNOPSIS
        Judges every enabled member account against the readiness conditions
        and places it in exactly one status: Has Copilot, Meets, Does not meet
        or Not assessed.
    .DESCRIPTION
        Has Copilot is decided first: an account holding Copilot (recognized by
        Get-TPCopilotSkuPartNumberPattern) is Has Copilot whatever its
        conditions, which are still judged and returned. For every other
        account, any Does not meet wins, then any Not assessed, then Meets.

        License rule: an Eligible SKU meets; no license at all (Copilot aside)
        does not meet; only SKUs on Microsoft's not-eligible list does not
        meet; SKUs on neither list are LicenseNotInCatalog, naming each part
        number. Disabled service plans are not judged.

        Only enabled member accounts are judged. A disabled account is listed
        as "Disabled, not counted" and flagged when it holds a license; an
        account whose enabled state was not returned is AccountStateUnread.
        Declared exclusions leave the count; rollout groups by Department
        place an account once, in the higher-priority group. A declared item
        not found reads "declared but not found in this tenant" after a
        completed user read and "not established" otherwise.

        Every reason code comes from Get-TPAiReadinessEvidence -Reasons. It
        creates no finding and changes no score.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        # The facts Read-TPAiUseFacts returned.
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Facts,
        # The readiness rules (Get-TPAiReadinessRules); $null applies the defaults.
        [AllowNull()] [object] $Rules,
        # The catalog file; defaults to Config/copilot-eligible-licenses.json.
        [AllowEmptyString()] [string] $CatalogPath = ''
    )
    Set-StrictMode -Version Latest
    $reasonSet = @((Get-TPAiReadinessEvidence).ReasonCodes.Keys)
    $reason = { param([string] $code) if ($code -cnotin $reasonSet) { throw "Reason code '$code' is not in the closed set." }; $code }
    $statusNames = Get-TPAiReadinessStatusName
    $conditionNames = Get-TPAiReadinessStatusName -Kind Condition
    $catalog = Get-TPCopilotEligibleLicenseCatalog -Path $CatalogPath
    $copilotPattern = Get-TPCopilotSkuPartNumberPattern

    $rulesOn = ($null -ne $Rules -and [bool]$Rules['Available'] -and [bool]$Rules['Valid'])
    $cond = if ($rulesOn) { $Rules['Conditions'] } else { [ordered]@{ EligibleLicense = $true; MfaEnforced = $true; MfaReason = ''; DeviceCompliant = $false; AppActivity = $null } }
    $blocks = if ($rulesOn) { $Rules['Blocks'] } else { [ordered]@{} }
    $inForce = [System.Collections.Generic.List[string]]::new()
    $inForce.Add('EligibleLicense')
    if ($cond['MfaEnforced']) { $inForce.Add('MfaEnforced') }
    if ($cond['DeviceCompliant']) { $inForce.Add('DeviceCompliant') }
    if ($null -ne $cond['AppActivity']) { $inForce.Add('AppActivity') }

    # The user read and the license list.
    $users = $Facts['Users']
    $usersStatus = if ($null -ne $users) { [string]$users['Status'] } else { 'NotRun' }
    $rows = if ($null -ne $users -and $null -ne $users['Rows']) { @($users['Rows']) } else { $null }
    $readComplete = ($null -ne $rows -and $usersStatus -eq 'Collected')
    $inv = $Facts['Inventory']
    $skuStatus = if ($null -ne $inv) { [string]$inv['SubscribedSkusStatus'] } else { '' }
    # Absent status on an older file with rows is treated as collected (principle 1).
    if (-not $skuStatus -and $null -ne $Facts['SubscribedSkus']) { $skuStatus = 'Collected' }
    $skuById = @{}
    foreach ($s in @($Facts['SubscribedSkus'] | Where-Object { $null -ne $_ })) {
        $id = [string]$s['SkuId']; if ($id) { $skuById[$id.ToLowerInvariant()] = [string]$s['SkuPartNumber'] }
    }
    $skuReadOk = ($skuStatus -in @('Collected', 'Truncated') -and $skuById.Count -gt 0)

    $result = [ordered]@{
        Available          = ($null -ne $rows)
        UsersStatus        = $usersStatus
        ReadComplete       = $readComplete
        ConditionsInForce  = $inForce.ToArray()
        Accounts           = @()
        Excluded           = @()
        Disabled           = @()
        Counts             = [ordered]@{ HasCopilot = 0; Meets = 0; DoesNotMeet = 0; NotAssessed = 0; Total = 0 }
        FailedByCondition  = @()
        CopilotHolders     = [ordered]@{ Total = 0; Failing = 0; Conditions = @() }
        Groups             = @()
        UncataloguedParts  = @()
        GuestStatus        = $(if ($null -ne $inv -and $inv['GuestUsersStatus']) { [string]$inv['GuestUsersStatus'] } else { '' })
        GuestCount         = $(if ($null -ne $inv) { $inv['GuestCount'] } else { $null })
    }
    if ($null -eq $rows) { return $result }

    # The license condition for one account, and whether it holds Copilot.
    $uncatalogued = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    $judgeLicense = {
        param($ids)
        if ($null -eq $ids -or -not $skuReadOk) {
            return [ordered]@{ Copilot = $null; Result = [ordered]@{ Condition = 'EligibleLicense'; Status = 'NotAssessed'; Reason = (& $reason 'ReadFailed'); Detail = 'The assigned licenses or the subscription list were not read.' } }
        }
        $parts = [System.Collections.Generic.List[string]]::new(); $unknownIds = 0
        foreach ($id in @($ids)) { if ($skuById.ContainsKey($id)) { $parts.Add($skuById[$id]) } else { $unknownIds++ } }
        $copilot = @($parts | Where-Object { $_ -match $copilotPattern }).Count -gt 0
        $base = @($parts | Where-Object { $_ -notmatch $copilotPattern })
        $eligible = @(); $notOn = @(); $unlisted = @()
        foreach ($p in $base) {
            $hit = $catalog.ByPart[$p.ToUpperInvariant()]
            if ($null -eq $hit) { foreach ($id in @($ids)) { if ($skuById[$id] -eq $p -and $catalog.ById.ContainsKey($id)) { $hit = $catalog.ById[$id] } } }
            if ($null -eq $hit) { $unlisted += $p } elseif ($hit.List -eq 'Eligible') { $eligible += $p } else { $notOn += $p }
        }
        $r = if ($eligible.Count -gt 0) {
            [ordered]@{ Condition = 'EligibleLicense'; Status = 'Meets'; Reason = ''; Detail = "Holds $($eligible -join ', ')." }
        } elseif ($unlisted.Count -gt 0) {
            foreach ($u in $unlisted) { [void]$uncatalogued.Add($u) }
            [ordered]@{ Condition = 'EligibleLicense'; Status = 'NotAssessed'; Reason = (& $reason 'LicenseNotInCatalog'); Detail = "Not on the tool's lists: $($unlisted -join ', ')." }
        } elseif ($unknownIds -gt 0) {
            [ordered]@{ Condition = 'EligibleLicense'; Status = 'NotAssessed'; Reason = (& $reason 'ReadFailed'); Detail = 'An assigned license is not in the subscription list that was read.' }
        } elseif ($notOn.Count -gt 0) {
            [ordered]@{ Condition = 'EligibleLicense'; Status = 'DoesNotMeet'; Reason = ''; Detail = "Holds only licenses not on Microsoft's list of eligible plans: $($notOn -join ', ')." }
        } else {
            [ordered]@{ Condition = 'EligibleLicense'; Status = 'DoesNotMeet'; Reason = ''; Detail = 'Holds no license other than Copilot.' }
        }
        return [ordered]@{ Copilot = $copilot; Result = $r }
    }

    # Exclusions (named accounts only), matched case-insensitively.
    $exclusions = @{}
    # MFA coverage per account (view-only key AAD-MfaCoverage); absent means
    # the MFA condition stays not judged in this run.
    $mfa = $null
    if ($Facts.Contains('MfaCoverage') -and $null -ne $Facts['MfaCoverage'] -and $Facts['MfaCoverage'].Contains('ByUpn')) { $mfa = $Facts['MfaCoverage']['ByUpn'] }
    if ($blocks.Contains('Exclusions')) { foreach ($e in @($blocks['Exclusions'].Content)) { $exclusions[([string]$e['UPN']).ToLowerInvariant()] = $e } }
    $excludedFound = @{}

    # Rollout groups in priority order.
    $groups = @()
    if ($blocks.Contains('RolloutGroups')) { $groups = @(@($blocks['RolloutGroups'].Content) | Sort-Object { [int]$_['Priority'] }) }
    $deptSeen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    $accounts = [System.Collections.Generic.List[object]]::new()
    $excluded = [System.Collections.Generic.List[object]]::new()
    $disabled = [System.Collections.Generic.List[object]]::new()
    foreach ($u in $rows) {
        # Members only: the user read asks Graph for members, and a row that
        # names another type (a guest) is counted in the guest line, not here.
        $ut = [string]$u['UserType']
        if ($ut -and $ut -ne 'Member') { continue }
        $upn = [string]$u['UserPrincipalName']
        if ($u['Department']) { [void]$deptSeen.Add([string]$u['Department']) }
        $lic = & $judgeLicense $u['AssignedSkuIds']
        $key = $upn.ToLowerInvariant()
        if ($exclusions.ContainsKey($key)) {
            $e = $exclusions[$key]; $excludedFound[$key] = $true
            $excluded.Add([ordered]@{ UPN = $upn; DisplayName = [string]$u['DisplayName']; Kind = [string]$e['Kind']; Reason = [string]$e['Reason']; Found = 'Found'; HoldsCopilot = ($lic.Copilot -eq $true) })
            continue
        }
        if ($u['AccountEnabled'] -eq $false) {
            $disabled.Add([ordered]@{ UPN = $upn; DisplayName = [string]$u['DisplayName']; Licensed = (@($u['AssignedSkuIds'] | Where-Object { $_ }).Count -gt 0) })
            continue
        }
        $results = [System.Collections.Generic.List[object]]::new()
        if ($null -eq $u['AccountEnabled']) {
            foreach ($c in $inForce) { $results.Add([ordered]@{ Condition = $c; Status = 'NotAssessed'; Reason = (& $reason 'AccountStateUnread'); Detail = '' }) }
            $status = 'NotAssessed'
        } else {
            $results.Add($lic.Result)
            foreach ($c in @($inForce | Where-Object { $_ -ne 'EligibleLicense' })) {
                if ($c -eq 'MfaEnforced' -and $null -ne $mfa) {
                    # The per-account MFA outcome (AAD-MfaCoverage). An account
                    # the read did not reach is not assessed, never a pass.
                    $m = if ($mfa.Contains($key)) { $mfa[$key] } else { $null }
                    $results.Add($(if ($null -eq $m) {
                        [ordered]@{ Condition = $c; Status = 'NotAssessed'; Reason = (& $reason 'ReadFailed'); Detail = 'The MFA coverage read did not reach this account.' }
                    } elseif ($m['Status'] -ceq 'Meets' -or $m['Status'] -ceq 'DoesNotMeet') {
                        [ordered]@{ Condition = $c; Status = [string]$m['Status']; Reason = ''; Detail = [string]$m['Note'] }
                    } else {
                        $code = if ([string]$m['Reason'] -cin $reasonSet) { [string]$m['Reason'] } else { 'ReadFailed' }
                        [ordered]@{ Condition = $c; Status = 'NotAssessed'; Reason = (& $reason $code); Detail = [string]$m['Note'] }
                    }))
                    continue
                }
                # Conditions this version does not judge yet are never a pass.
                $results.Add([ordered]@{ Condition = $c; Status = 'NotAssessed'; Reason = (& $reason 'NotJudgedInThisVersion'); Detail = '' })
            }
            $states = @($results | ForEach-Object { $_.Status })
            $status = if ($lic.Copilot -eq $true) { 'HasCopilot' }
                      elseif ($states -contains 'DoesNotMeet') { 'DoesNotMeet' }
                      elseif ($states -contains 'NotAssessed') { 'NotAssessed' }
                      else { 'Meets' }
        }
        $group = ''
        foreach ($g in $groups) {
            if ($g['Department'] -and $u['Department'] -and [string]::Equals([string]$g['Department'], [string]$u['Department'], [System.StringComparison]::OrdinalIgnoreCase)) { $group = [string]$g['Name']; break }
        }
        $accounts.Add([ordered]@{
            UPN = $upn; DisplayName = [string]$u['DisplayName']; Status = $status; StatusName = $statusNames[$status]
            HoldsCopilot = ($lic.Copilot -eq $true); Group = $group; Conditions = $results.ToArray()
            Failed = @($results | Where-Object { $_.Status -eq 'DoesNotMeet' } | ForEach-Object { $conditionNames[$_.Condition] })
        })
    }
    # Declared exclusions not found are never dropped.
    $notFound = if ($readComplete) { 'NotFound' } else { 'NotEstablished' }
    foreach ($k in $exclusions.Keys | Sort-Object) {
        if ($excludedFound.ContainsKey($k)) { continue }
        $e = $exclusions[$k]
        $excluded.Add([ordered]@{ UPN = [string]$e['UPN']; DisplayName = ''; Kind = [string]$e['Kind']; Reason = [string]$e['Reason']; Found = $notFound; HoldsCopilot = $false })
    }

    $acc = $accounts.ToArray()
    foreach ($s in 'HasCopilot', 'Meets', 'DoesNotMeet', 'NotAssessed') { $result.Counts[$s] = @($acc | Where-Object { $_.Status -eq $s }).Count }
    $result.Counts.Total = $acc.Count
    $result.FailedByCondition = @(foreach ($c in $inForce) {
        $n = @($acc | Where-Object { @($_.Conditions | Where-Object { $_.Condition -eq $c -and $_.Status -eq 'DoesNotMeet' }).Count -gt 0 }).Count
        if ($n -gt 0) { [ordered]@{ Condition = $c; Name = $conditionNames[$c]; Count = $n } }
    }) | Sort-Object -Property @{ Expression = { $_.Count }; Descending = $true }, @{ Expression = { $inForce.IndexOf($_.Condition) } }
    $holders = @($acc | Where-Object { $_.Status -eq 'HasCopilot' })
    $failing = @($holders | Where-Object { @($_.Failed).Count -gt 0 })
    $result.CopilotHolders = [ordered]@{ Total = $holders.Count; Failing = $failing.Count; Conditions = @($failing | ForEach-Object { $_.Failed } | Select-Object -Unique) }
    $result.Groups = @(foreach ($g in $groups) {
        $members = @($acc | Where-Object { $_.Group -eq [string]$g['Name'] })
        $found = if ($g['EntraGroupId']) { 'NotRead' }
                 elseif ($deptSeen.Contains([string]$g['Department'])) { 'Found' } else { $notFound }
        $counts = [ordered]@{}
        foreach ($s in 'HasCopilot', 'Meets', 'DoesNotMeet', 'NotAssessed') { $counts[$s] = @($members | Where-Object { $_.Status -eq $s }).Count }
        [ordered]@{ Name = [string]$g['Name']; Priority = [int]$g['Priority']; By = $(if ($g['EntraGroupId']) { 'EntraGroupId' } else { 'Department' }); Found = $found; Total = $members.Count; Counts = $counts }
    })
    $result.Accounts = $acc
    $result.Excluded = $excluded.ToArray()
    $result.Disabled = $disabled.ToArray()
    $result.UncataloguedParts = @($uncatalogued)
    return $result
}
