#Requires -Version 7.6
#
# Get-TPAiReadinessRules.ps1
# Dependencies: ConvertTo-TPSSPClientSlug, Get-TPAiUseReviewCatalog,
#               Config/ai-readiness/*.psd1
#
# Purpose: Loads and validates a client's AI readiness rules file: the
#          conditions an account must meet to be ready, the named accounts
#          left out, the rollout groups, the AI tools outside Microsoft 365,
#          the organizational decisions and the dropped candidate blockers.
#
#          Read with Import-PowerShellDataFile, which parses data only and
#          never executes the file. The key set is closed: an unknown key, a
#          missing DeclaredBy or DeclaredOn, a bad date or a rule broken
#          anywhere refuses the whole file, with every error listed by file and
#          key. A refused file is never partly applied. A block past its
#          ReviewDate is still applied and marked overdue.
#
#          The rules shape the review (a view): they create no finding, change
#          no verdict and move no score.
#
# Inputs:  -Path       explicit path to a .psd1 rules file, or
#          -ClientName resolved to Config/ai-readiness/<slug>.psd1 by the SSP
#                      slug rule. An explicit path wins.
#          -AsOf       the date ReviewDate is compared with (default: today,
#                      UTC).
#          -ConfigPath the review catalog, for the organizational area ids.
#
# Outputs: [ordered] hashtable — Available, Valid, Errors, Path, FileName,
#          Sha12, Blocks (per block: the normalized content with DeclaredBy,
#          DeclaredOn, ReviewDate and Overdue) and Conditions (the conditions
#          in force, defaults when no Conditions block was declared).
#
# Consumes: Config/ai-readiness/*.psd1. No Graph, no EXO, no network.
#

function Get-TPAiReadinessRules {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $Path,
        [AllowNull()] [AllowEmptyString()] [string] $ClientName,
        [datetime] $AsOf,
        [AllowEmptyString()] [string] $ConfigPath = ''
    )
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $today = if ($PSBoundParameters.ContainsKey('AsOf')) { $AsOf.Date } else { [datetime]::UtcNow.Date }
    $defaults = [ordered]@{ EligibleLicense = $true; MfaEnforced = $true; MfaReason = ''; DeviceCompliant = $false; AppActivity = $null }
    $result = [ordered]@{
        Available = $false; Valid = $true; Errors = @(); Path = ''; FileName = ''; Sha12 = ''
        Blocks = [ordered]@{}; Conditions = $defaults
    }

    $moduleRoot = if ($script:TPModuleRoot) { $script:TPModuleRoot }
                  elseif ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot }
                  else { (Get-Location).Path }
    $resolved = ''
    if ($Path) {
        if ($Path -match '\.\.[\\/]') { throw 'Path traversal not allowed in -AiReadinessRules.' }
        $resolved = $Path
        # An explicit path that does not exist is an operator error, not "no rules".
        if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
            $result.Available = $true; $result.Valid = $false; $result.Path = $resolved
            $result.FileName = Split-Path -Leaf $resolved
            $result.Errors = @("$($result.FileName): the rules file was not found.")
            return $result
        }
    } elseif ($ClientName) {
        $slug = ConvertTo-TPSSPClientSlug -ClientName $ClientName
        if (-not $slug) { return $result }
        $resolved = Get-TPOperatorConfigPath -ScriptDir $moduleRoot -Child 'ai-readiness', "$slug.psd1"
        if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) { return $result }
    } else {
        return $result
    }

    $file = Split-Path -Leaf $resolved
    $result.Available = $true; $result.Path = $resolved; $result.FileName = $file
    $result.Sha12 = (Get-FileHash -LiteralPath $resolved -Algorithm SHA256).Hash.Substring(0, 12).ToLowerInvariant()
    $errors = [System.Collections.Generic.List[string]]::new()
    $err = { param([string] $key, [string] $msg) $errors.Add("${file}: ${key}: $msg") }

    if ((Get-Item -LiteralPath $resolved).Length -gt 1MB) {
        $result.Valid = $false; $result.Errors = @("${file}: the file is larger than 1 MB.")
        return $result
    }
    try {
        $data = Import-PowerShellDataFile -LiteralPath $resolved -ErrorAction Stop
    } catch {
        # The parser's message can quote file content; a fixed sentence only.
        $result.Valid = $false; $result.Errors = @("${file}: the file is not a PowerShell data file (a .psd1 holding one hashtable of literal values).")
        return $result
    }

    $isMap = { param($v) $v -is [System.Collections.IDictionary] }
    $str = { param($v) if ($v -is [string] -and -not [string]::IsNullOrWhiteSpace($v)) { $v.Trim() } else { '' } }
    $asList = { param($v) if ($null -eq $v) { @() } elseif ($v -is [System.Collections.IDictionary] -or $v -is [string]) { @(, $v) } else { @($v) } }
    $parseDate = {
        param([string] $key, $v)
        $s = & $str $v
        $d = [datetime]::MinValue
        if ($s -and [datetime]::TryParseExact($s, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }
        & $err $key "'$s' is not a date in the form yyyy-MM-dd."
        return $null
    }
    $closed = {
        param([string] $where, $map, [string[]] $allowed)
        foreach ($k in @($map.Keys)) { if ([string]$k -cnotin $allowed) { & $err "$where.$k" "unknown key; allowed: $($allowed -join ', ')." } }
    }
    # Every block: DeclaredBy, DeclaredOn and an optional ReviewDate.
    $declaration = {
        param([string] $where, $map)
        $by = & $str $map['DeclaredBy']
        if (-not $by) { & $err "$where.DeclaredBy" 'is required.' }
        $onRaw = $map['DeclaredOn']
        $on = if ($null -eq $onRaw) { & $err "$where.DeclaredOn" 'is required.'; $null } else { & $parseDate "$where.DeclaredOn" $onRaw }
        $review = if ($map.Contains('ReviewDate')) { & $parseDate "$where.ReviewDate" $map['ReviewDate'] } else { $null }
        [ordered]@{
            DeclaredBy = $by
            DeclaredOn = $(if ($null -ne $on) { $on.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { '' })
            ReviewDate = $(if ($null -ne $review) { $review.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { '' })
            Overdue    = ($null -ne $review -and $review -lt $today)
        }
    }

    if (-not (& $isMap $data)) { & $err 'FormatVersion' 'the file is not a hashtable.'; $data = @{} }
    $blockNames = @('Conditions', 'Exclusions', 'RolloutGroups', 'ThirdPartyAI', 'OrganizationalDecisions', 'CandidateBlockers')
    & $closed '(file)' $data (@('FormatVersion') + $blockNames)
    if (-not $data.Contains('FormatVersion')) { & $err 'FormatVersion' 'is required; expected FormatVersion = 1.' }
    elseif (-not ($data['FormatVersion'] -is [int] -and $data['FormatVersion'] -eq 1)) { & $err 'FormatVersion' "'$($data['FormatVersion'])' is not a known version; expected FormatVersion = 1." }

    $blocks = [ordered]@{}
    foreach ($name in $blockNames) {
        if (-not $data.Contains($name)) { continue }
        $b = $data[$name]
        if (-not (& $isMap $b)) { & $err $name 'must be a hashtable.'; continue }
        $blocks[$name] = [ordered]@{ Declaration = (& $declaration $name $b) }
    }

    # ── Conditions ───────────────────────────────────────────────────────────
    $conditions = [ordered]@{}; foreach ($k in $defaults.Keys) { $conditions[$k] = $defaults[$k] }
    if ($blocks.Contains('Conditions')) {
        $b = $data['Conditions']
        & $closed 'Conditions' $b @('DeclaredBy', 'DeclaredOn', 'ReviewDate', 'EligibleLicense', 'MfaEnforced', 'DeviceCompliant', 'AppActivity')
        if ($b.Contains('EligibleLicense') -and -not ($b['EligibleLicense'] -is [bool] -and $b['EligibleLicense'])) {
            & $err 'Conditions.EligibleLicense' 'is always on and cannot be declared off; remove the key or set it to $true.'
        }
        if ($b.Contains('MfaEnforced')) {
            $m = $b['MfaEnforced']
            if ($m -is [bool]) {
                if (-not $m) { & $err 'Conditions.MfaEnforced' 'can be dropped only with a reason: MfaEnforced = @{ Enabled = $false; Reason = ''...'' }.' }
            } elseif (& $isMap $m) {
                & $closed 'Conditions.MfaEnforced' $m @('Enabled', 'Reason')
                if (-not ($m['Enabled'] -is [bool])) { & $err 'Conditions.MfaEnforced.Enabled' 'must be $true or $false.' }
                elseif (-not $m['Enabled']) {
                    $reason = & $str $m['Reason']
                    if (-not $reason) { & $err 'Conditions.MfaEnforced.Reason' 'is required when MFA enforcement is dropped.' }
                    $conditions.MfaEnforced = $false; $conditions.MfaReason = $reason
                }
            } else { & $err 'Conditions.MfaEnforced' 'must be $true or @{ Enabled = $false; Reason = ''...'' }.' }
        }
        if ($b.Contains('DeviceCompliant')) {
            if ($b['DeviceCompliant'] -is [bool]) { $conditions.DeviceCompliant = [bool]$b['DeviceCompliant'] }
            else { & $err 'Conditions.DeviceCompliant' 'must be $true or $false.' }
        }
        if ($b.Contains('AppActivity')) {
            $a = $b['AppActivity']
            if (-not (& $isMap $a)) { & $err 'Conditions.AppActivity' 'must be @{ Apps = @(...); PeriodDays = 7, 30, 90 or 180 }.' }
            else {
                & $closed 'Conditions.AppActivity' $a @('Apps', 'PeriodDays')
                $apps = @(& $asList $a['Apps'] | ForEach-Object { & $str $_ } | Where-Object { $_ })
                if ($apps.Count -eq 0) { & $err 'Conditions.AppActivity.Apps' 'names at least one app.' }
                $period = $a['PeriodDays']
                if (-not ($period -is [int] -and $period -in @(7, 30, 90, 180))) { & $err 'Conditions.AppActivity.PeriodDays' "'$period' is not one of 7, 30, 90 or 180." }
                else { $conditions.AppActivity = [ordered]@{ Apps = $apps; PeriodDays = [int]$period } }
            }
        }
        $blocks['Conditions'].Content = $conditions
    }

    # ── Exclusions: named accounts only ──────────────────────────────────────
    if ($blocks.Contains('Exclusions')) {
        $b = $data['Exclusions']
        & $closed 'Exclusions' $b @('DeclaredBy', 'DeclaredOn', 'ReviewDate', 'Accounts')
        $i = 0
        $accounts = @(foreach ($e in @(& $asList $b['Accounts'])) {
            $i++; $w = "Exclusions.Accounts[$i]"
            if (-not (& $isMap $e)) { & $err $w 'must be @{ UPN; Kind; Reason }.'; continue }
            & $closed $w $e @('UPN', 'Kind', 'Reason')
            $upn = & $str $e['UPN']
            # A UPN names one account. A group name, an object id or a pattern
            # (wildcard) would widen the exclusion beyond a named account.
            if (-not $upn) { & $err "$w.UPN" 'is required.' }
            elseif ($upn -notmatch '\A[^@\s*?%]+@[^@\s*?%]+\.[^@\s*?%]+\z') { & $err "$w.UPN" "'$upn' is not one account's user principal name; groups and patterns are not allowed." }
            $kind = & $str $e['Kind']
            if ($kind -cnotin @('Shared', 'Service', 'Other')) { & $err "$w.Kind" "'$kind' is not one of Shared, Service or Other." }
            $reason = & $str $e['Reason']
            if (-not $reason) { & $err "$w.Reason" 'is required.' }
            [ordered]@{ UPN = $upn; Kind = $kind; Reason = $reason }
        })
        if ($i -eq 0) { & $err 'Exclusions.Accounts' 'lists at least one account; remove the block if there are none.' }
        $blocks['Exclusions'].Content = $accounts
    }

    # ── Rollout groups ───────────────────────────────────────────────────────
    if ($blocks.Contains('RolloutGroups')) {
        $b = $data['RolloutGroups']
        & $closed 'RolloutGroups' $b @('DeclaredBy', 'DeclaredOn', 'ReviewDate', 'Groups')
        $i = 0
        $groups = @(foreach ($g in @(& $asList $b['Groups'])) {
            $i++; $w = "RolloutGroups.Groups[$i]"
            if (-not (& $isMap $g)) { & $err $w 'must be @{ Name; Priority; EntraGroupId or Department }.'; continue }
            & $closed $w $g @('Name', 'Priority', 'EntraGroupId', 'Department')
            $name = & $str $g['Name']
            if (-not $name) { & $err "$w.Name" 'is required.' }
            $prio = $g['Priority']
            if (-not ($prio -is [int] -and $prio -ge 1)) { & $err "$w.Priority" 'must be a whole number of 1 or more.' }
            $gid = & $str $g['EntraGroupId']; $dept = & $str $g['Department']
            if ([bool]$gid -eq [bool]$dept) { & $err $w 'names exactly one of EntraGroupId or Department.' }
            $tmp = [guid]::Empty
            if ($gid -and -not [guid]::TryParse($gid, [ref]$tmp)) { & $err "$w.EntraGroupId" "'$gid' is not a group object id (a GUID)." }
            [ordered]@{ Name = $name; Priority = $prio; EntraGroupId = $gid; Department = $dept }
        })
        if ($i -eq 0) { & $err 'RolloutGroups.Groups' 'lists at least one group; remove the block if there are none.' }
        $blocks['RolloutGroups'].Content = $groups
    }

    # ── AI tools outside Microsoft 365 ───────────────────────────────────────
    if ($blocks.Contains('ThirdPartyAI')) {
        $b = $data['ThirdPartyAI']
        & $closed 'ThirdPartyAI' $b @('DeclaredBy', 'DeclaredOn', 'ReviewDate', 'Tools')
        $answerKeys = @('PromptRetention', 'TrainsOnBusinessData', 'SsoEnforced')
        $i = 0
        $tools = @(foreach ($t in @(& $asList $b['Tools'])) {
            $i++; $w = "ThirdPartyAI.Tools[$i]"
            if (-not (& $isMap $t)) { & $err $w 'must be @{ Name; Status; AppIds; VendorAnswers }.'; continue }
            & $closed $w $t @('Name', 'Status', 'AppIds', 'VendorAnswers')
            $name = & $str $t['Name']
            if (-not $name) { & $err "$w.Name" 'is required.' }
            $status = & $str $t['Status']
            if ($status -cnotin @('InUse', 'Planned', 'Prohibited')) { & $err "$w.Status" "'$status' is not one of InUse, Planned or Prohibited." }
            $appIds = @(foreach ($a in @(& $asList $t['AppIds'])) {
                $s = & $str $a; $tmp = [guid]::Empty
                if (-not [guid]::TryParse($s, [ref]$tmp)) { & $err "$w.AppIds" "'$s' is not an application id (a GUID)." } else { $s }
            })
            $answers = [ordered]@{}
            if ($t.Contains('VendorAnswers')) {
                $va = $t['VendorAnswers']
                if (-not (& $isMap $va)) { & $err "$w.VendorAnswers" 'must be a hashtable.' }
                else {
                    & $closed "$w.VendorAnswers" $va $answerKeys
                    foreach ($k in $answerKeys) {
                        if (-not $va.Contains($k)) { continue }
                        $q = $va[$k]
                        if (-not (& $isMap $q)) { & $err "$w.VendorAnswers.$k" 'must be @{ Answer; Source }.'; continue }
                        & $closed "$w.VendorAnswers.$k" $q @('Answer', 'Source')
                        $ans = & $str $q['Answer']; $src = & $str $q['Source']
                        if ($ans -cnotin @('Yes', 'No', 'Not known')) { & $err "$w.VendorAnswers.$k.Answer" "'$ans' is not one of Yes, No or Not known." }
                        if (-not $src) { & $err "$w.VendorAnswers.$k.Source" 'is required.' }
                        $answers[$k] = [ordered]@{ Answer = $ans; Source = $src }
                    }
                }
            }
            [ordered]@{ Name = $name; Status = $status; AppIds = $appIds; VendorAnswers = $answers }
        })
        if ($i -eq 0) { & $err 'ThirdPartyAI.Tools' 'lists at least one tool; remove the block if there are none.' }
        $blocks['ThirdPartyAI'].Content = $tools
    }

    # ── Organizational decisions: the catalog's areas ────────────────────────
    if ($blocks.Contains('OrganizationalDecisions')) {
        $b = $data['OrganizationalDecisions']
        $areaIds = @((Get-TPAiUseReviewCatalog -ConfigPath $ConfigPath).Organizational | ForEach-Object { [string]$_.Id })
        & $closed 'OrganizationalDecisions' $b (@('DeclaredBy', 'DeclaredOn', 'ReviewDate') + $areaIds)
        $areas = [ordered]@{}
        foreach ($id in $areaIds) {
            if (-not $b.Contains($id)) { continue }
            $w = "OrganizationalDecisions.$id"; $a = $b[$id]
            if (-not (& $isMap $a)) { & $err $w 'must be @{ Status; Owner; Summary }.'; continue }
            & $closed $w $a @('Status', 'Owner', 'Summary')
            $status = & $str $a['Status']
            if ($status -cnotin @('Decided', 'In progress', 'Not decided')) { & $err "$w.Status" "'$status' is not one of Decided, In progress or Not decided." }
            $owner = & $str $a['Owner']; $summary = & $str $a['Summary']
            if (-not $owner) { & $err "$w.Owner" 'is required.' }
            if (-not $summary) { & $err "$w.Summary" 'is required.' }
            $areas[$id] = [ordered]@{ Status = $status; Owner = $owner; Summary = $summary }
        }
        if ($areas.Count -eq 0) { & $err 'OrganizationalDecisions' "declares at least one area: $($areaIds -join ', ')." }
        $blocks['OrganizationalDecisions'].Content = $areas
    }

    # ── Candidate blockers dropped by the client (applied by the review's
    #    candidate list; validated here) ────────────────────────────────────
    if ($blocks.Contains('CandidateBlockers')) {
        $b = $data['CandidateBlockers']
        & $closed 'CandidateBlockers' $b @('DeclaredBy', 'DeclaredOn', 'ReviewDate', 'Entries')
        $idPattern = if ($script:ValidControlIdPattern) { $script:ValidControlIdPattern } else { '^[A-Z]{2,4}-\d{1,3}\.\d{1,3}$' }
        $i = 0
        $entries = @(foreach ($c in @(& $asList $b['Entries'])) {
            $i++; $w = "CandidateBlockers.Entries[$i]"
            if (-not (& $isMap $c)) { & $err $w 'must be @{ Id; Decision; Reason; DeclaredBy; DeclaredOn }.'; continue }
            & $closed $w $c @('Id', 'Decision', 'Reason', 'DeclaredBy', 'DeclaredOn', 'ReviewDate')
            $id = & $str $c['Id']
            if ($id -cnotmatch $idPattern) { & $err "$w.Id" "'$id' is not a control id." }
            $decision = & $str $c['Decision']
            if ($decision -cne 'Dropped') { & $err "$w.Decision" "'$decision' is not allowed; the only decision is Dropped." }
            $reason = & $str $c['Reason']
            if (-not $reason) { & $err "$w.Reason" 'is required.' }
            $decl = & $declaration $w $c
            $entry = [ordered]@{ Id = $id; Decision = $decision; Reason = $reason }
            foreach ($k in $decl.Keys) { $entry[$k] = $decl[$k] }
            $entry
        })
        if ($i -eq 0) { & $err 'CandidateBlockers.Entries' 'lists at least one entry; remove the block if there are none.' }
        $blocks['CandidateBlockers'].Content = $entries
    }

    if ($errors.Count -gt 0) {
        # Refused whole: nothing of the file is applied.
        $result.Valid = $false; $result.Errors = @($errors)
        return $result
    }
    $result.Blocks = $blocks
    $result.Conditions = $conditions
    return $result
}
