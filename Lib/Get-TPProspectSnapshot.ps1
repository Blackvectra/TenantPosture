#Requires -Version 7.6
#
# Get-TPProspectSnapshot.ps1
#
# Purpose: The prospect snapshot, a one-page summary an MSP can hand a
#   prospective client after a first assessment run: the tenant, the run
#   date, how complete the evidence is (the Assessment Scope buckets and the
#   maturity label, provisional when Get-TPMaturityTier says so), the top
#   open findings with one business-risk line each, and one line per kind of
#   control the run did not assess. A VIEW over results already collected: it
#   creates no finding, changes none and moves no score.
#
# Rules (each pinned by TP.ProspectSnapshot.Tests.ps1):
#   - A first look covers the whole tenant: a partial (-ControlId) or quick
#     (-Quick) run is refused, as the onboarding report refuses it.
#   - Top findings: Get-TPScoringFindings (one worst-state finding per control,
#     linked controls folded), Gap and Partial only, by severity, Gap before
#     Partial within a severity; at most five, with the count of the rest.
#   - Evidence completeness is Get-TPAssessmentScope's, and the maturity label
#     is Get-TPMaturityTier's own Label (it says "provisional" when the
#     evidence is incomplete); neither is recomputed here.
#   - No account is named. A CurrentValue is shown only when it holds no
#     address (no '@') and none of the account names the run's raw data holds
#     (a two-character name is matched as a whole word, a one-character name
#     only as the whole value);
#     when those names could not be read the value is not shown, because
#     "not checked" is not "holds no names".
#
# Data consumed: findings, Metadata (TenantDomain, AssessmentTime,
#   ToolVersion, ControlSelection, QuickScan), the Get-TPAssessmentScope and
#   Get-TPMaturityTier results, controls.json (Title, BusinessRisk, Severity),
#   raw data (account names only, for the CurrentValue check).
# Data set: none. Graph scopes / cmdlets used: none.

# The most findings the page lists; the rest are counted.
function Get-TPProspectSnapshotTopCount {
    [CmdletBinding()]
    [OutputType([int])]
    param()
    return 5
}

# The words the page never uses about the tenant (principle 5). One copy: the
# publisher's own text and the tests read it.
function Get-TPProspectSnapshotBannedPattern {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return '(?i)\b(compliant|secure|safe|no issues found)\b'
}

# One plain-language line per Assessment Scope bucket, in the order the page
# prints them. The bucket names are Get-TPAssessmentScope's.
function Get-TPProspectSnapshotBucketLines {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    return [ordered]@{
        CollectionIncomplete  = 'could not be assessed because the data they need did not collect in this run. They are neither passed nor failed.'
        NoResult              = 'produced no result at all in this run. They are neither passed nor failed.'
        StandardNotApproved   = 'were checked in part only: a standard they are judged against is not set for this assessment.'
        NoProgrammaticCheck   = 'have no automated check, or their check could not reach a verdict. They need a manual review.'
        ThirdPartyAttested    = 'are covered by a third-party product the assessor declared. Microsoft 365 cannot see that product, so they were not verified.'
        LicenceBlocked        = 'need a license this tenant does not hold, so they were not assessed.'
        SkippedByOperator     = 'were not assessed because their workload was skipped for this run.'
        NotEvaluatedThisMode  = 'were not evaluated because this was a quick scan.'
        NotSelected           = 'were not selected for this run.'
        NotApplicableToTenant = 'were checked and do not apply to this tenant as configured (for example, a feature that is turned off).'
    }
}

function Get-TPProspectAccountNames {
    <#
    .SYNOPSIS
        The account names a run's raw data holds, for the snapshot's
        CurrentValue check: every user principal name, mail address and
        principal display name, and the display name of any object that has a
        user principal name or a mail address. Read is $true only when the
        AAD-Users collector succeeded and the walk finished.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [object] $RawData)

    Set-StrictMode -Version Latest

    $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $users = Get-TPObjectField -Item $RawData -Key 'AAD-Users' -Default $null
    $usersRead = [bool](Get-TPObjectField -Item $users -Key 'Success' -Default $false)
    if ($null -eq $RawData) { return [ordered]@{ Read = $false; Names = @() } }

    $nameKey = '\A(UserPrincipalName|UserDisplayName|PrincipalDisplayName|PrincipalName|Upn|PrimarySmtpAddress|Mail)\z'
    $ownerKey = '\A(UserPrincipalName|Upn|PrimarySmtpAddress|Mail)\z'
    $budget = 3000000
    $complete = $true
    $stack = [System.Collections.Generic.Stack[object]]::new()
    $stack.Push($RawData)
    # Every name is kept, however short: ConvertTo-TPProspectValue screens a
    # name of three or more characters as a substring, a two-character one
    # ("Al", "JD") as a whole word, and a one-character one only as the whole
    # value, so a short name is caught without masking every value that merely
    # contains its letters.
    $add = { param($v) $s = ([string]$v).Trim(); if ($s.Length -ge 1) { [void]$names.Add($s) } }
    while ($stack.Count -gt 0) {
        if (--$budget -le 0) { $complete = $false; break }
        $node = $stack.Pop()
        if ($null -eq $node -or $node -is [string] -or $node -is [ValueType]) { continue }
        $pairs = $null
        if ($node -is [System.Collections.IDictionary]) {
            $pairs = @(foreach ($k in @($node.Keys)) { , @([string]$k, $node[$k]) })
        } elseif ($node -is [System.Management.Automation.PSCustomObject]) {
            $pairs = @(foreach ($p in $node.PSObject.Properties) { , @([string]$p.Name, $p.Value) })
        } elseif ($node -is [System.Collections.IEnumerable]) {
            foreach ($child in $node) { if ($null -ne $child -and $child -isnot [string] -and $child -isnot [ValueType]) { $stack.Push($child) } }
            continue
        } else { continue }
        $isAccount = $false
        foreach ($pair in $pairs) {
            if ($pair[0] -match $ownerKey -and $pair[1] -is [string] -and $pair[1]) { $isAccount = $true; break }
        }
        foreach ($pair in $pairs) {
            $k = $pair[0]; $v = $pair[1]
            if ($v -is [string]) {
                if ($k -match $nameKey -or ($isAccount -and $k -match '\ADisplayName\z')) { & $add $v }
            } elseif ($null -ne $v -and $v -isnot [ValueType]) {
                $stack.Push($v)
            }
        }
    }
    return [ordered]@{ Read = ($usersRead -and $complete); Names = @($names) }
}

# The CurrentValue as the page may show it, or the reason it is not shown.
function ConvertTo-TPProspectValue {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $Value,
        [AllowNull()] [object] $AccountNames
    )
    $v = ([string]$Value -replace '[\r\n\t]+', ' ').Trim()
    if (-not $v) { return [ordered]@{ Value = ''; Note = '' } }
    $hidden = 'The current value is not shown on this page because it names accounts; the full report has it.'
    if ($v.Contains('@')) { return [ordered]@{ Value = ''; Note = $hidden } }
    if (-not [bool](Get-TPObjectField -Item $AccountNames -Key 'Read' -Default $false)) {
        return [ordered]@{ Value = ''; Note = 'The current value is not shown on this page because the account names it could contain were not read in this run; the full report has it.' }
    }
    foreach ($n in @(Get-TPObjectField -Item $AccountNames -Key 'Names' -Default @())) {
        $name = [string]$n
        if (-not $name) { continue }
        if ($name.Length -ge 3) {
            if ($v.IndexOf($name, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return [ordered]@{ Value = ''; Note = $hidden } }
        } elseif ($name.Length -eq 1) {
            # A one-character display name ("A") as a whole word would hide
            # "Grant a role"; one letter names nobody, so only a value that is
            # nothing but that name is hidden.
            if ($v -ieq $name) { return [ordered]@{ Value = ''; Note = $hidden } }
        } elseif ([regex]::IsMatch($v, '(?<![\p{L}\p{N}])' + [regex]::Escape($name) + '(?![\p{L}\p{N}])', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
            # A short name as a whole word: "Al" hides "Owner: Al", not "Total".
            return [ordered]@{ Value = ''; Note = $hidden }
        }
    }
    if ($v.Length -gt 200) { $v = $v.Substring(0, 197).TrimEnd() + '...' }
    return [ordered]@{ Value = $v; Note = '' }
}

function Get-TPProspectSnapshot {
    <#
    .SYNOPSIS
        Builds the prospect snapshot model from one full run.
    .DESCRIPTION
        -Scope is Get-TPAssessmentScope's result and -Maturity is
        Get-TPMaturityTier's, both for the same findings; -AccountNames is
        Get-TPProspectAccountNames over the run's raw data. Returns
        Available = $false and Refused = $true for a partial or quick run.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Findings,
        [Parameter(Mandatory)] [AllowNull()] [object] $Metadata,
        [AllowNull()] [object] $Scope,
        [AllowNull()] [object] $Maturity,
        [AllowNull()] [object] $AccountNames
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $runScope = Get-TPRunScope -Metadata $Metadata
    if ($runScope -ne 'Full') {
        $why = if ($runScope -eq 'Partial') { 'a partial run (-ControlId)' } else { 'a quick scan (-Quick evaluates Critical and High controls only)' }
        return [ordered]@{ Available = $false; Refused = $true; Note = "The prospect snapshot is a first look at the whole tenant and is not written from $why. Run a full assessment." }
    }

    $defs = @{}
    foreach ($c in @(Get-TPControlDefinitions)) { $defs[[string]$c.ControlId] = $c }
    $sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Informational = 4 }

    # ── Top findings: one worst-state finding per control ──
    $open = [System.Collections.Generic.List[object]]::new()
    foreach ($f in @(Get-TPScoringFindings -Findings @($Findings | Where-Object { $null -ne $_ }))) {
        $state = [string](Get-TPObjectField -Item $f -Key 'State' -Default '')
        if ($state -notin @('Gap', 'Partial')) { continue }
        $cid = [string](Get-TPObjectField -Item $f -Key 'ControlId' -Default '')
        $def = if ($defs.ContainsKey($cid)) { $defs[$cid] } else { $null }
        $sev = [string](Get-TPObjectField -Item $f -Key 'Severity' -Default '')
        if (-not $sevRank.ContainsKey($sev)) { $sev = [string](Get-TPObjectField -Item $def -Key 'Severity' -Default 'Informational') }
        $risk = ([string](Get-TPObjectField -Item $def -Key 'BusinessRisk' -Default '')).Trim()
        $open.Add([ordered]@{
            ControlId    = $cid
            Title        = [string](Get-TPObjectField -Item $def -Key 'Title' -Default ([string](Get-TPObjectField -Item $f -Key 'Title' -Default $cid)))
            Severity     = $sev
            State        = $state
            BusinessRisk = $(if ($risk) { $risk } else { 'No business-risk statement is recorded for this control.' })
            RawValue     = [string](Get-TPObjectField -Item $f -Key 'CurrentValue' -Default '')
        })
    }
    $sorted = @($open | Sort-Object @{ Expression = { $sevRank[[string]$_.Severity] ?? 9 } }, @{ Expression = { if ($_.State -eq 'Gap') { 0 } else { 1 } } }, @{ Expression = { $_.ControlId } })
    $top = @($sorted | Select-Object -First (Get-TPProspectSnapshotTopCount))
    foreach ($it in $top) {
        $shown = ConvertTo-TPProspectValue -Value $it.RawValue -AccountNames $AccountNames
        $it['CurrentValue'] = $shown.Value
        $it['CurrentValueNote'] = $shown.Note
        $it.Remove('RawValue')
    }
    $openBySev = [ordered]@{ Critical = 0; High = 0; Medium = 0; Low = 0; Informational = 0 }
    foreach ($it in $open) { if ($openBySev.Contains($it.Severity)) { $openBySev[$it.Severity]++ } }

    # ── Evidence completeness: the Assessment Scope buckets ──
    $scopeRead = [bool](Get-TPObjectField -Item $Scope -Key 'Available' -Default $false)
    $notAssessed = [System.Collections.Generic.List[object]]::new()
    $lines = Get-TPProspectSnapshotBucketLines
    $bucketSum = 0
    if ($scopeRead) {
        foreach ($b in $lines.Keys) {
            $n = @(Get-TPObjectField -Item $Scope -Key $b -Default @()).Count
            $bucketSum += $n
            if ($n -gt 0) { $notAssessed.Add([ordered]@{ Bucket = $b; Count = $n; Text = "$n control(s) $($lines[$b])" }) }
        }
        $err = [int](Get-TPObjectField -Item $Scope -Key 'ErrorControls' -Default 0)
        if ($err -gt 0) { $notAssessed.Add([ordered]@{ Bucket = 'Errors'; Count = $err; Text = "$err control(s) raised an error during evaluation; their true state is unknown." }) }
        $cov = @(Get-TPObjectField -Item $Scope -Key 'CoverageIssues' -Default @()).Count
        if ($cov -gt 0) { $notAssessed.Add([ordered]@{ Bucket = 'CoverageIssues'; Count = $cov; Text = "$cov data collection(s) did not complete. A control that reads them may have judged incomplete data." }) }
    }

    # ── Maturity: Get-TPMaturityTier's own label ──
    $matRead = $null -ne $Maturity
    $evidenceComplete = [bool](Get-TPObjectField -Item $Maturity -Key 'EvidenceComplete' -Default $false)
    $label = [string](Get-TPObjectField -Item $Maturity -Key 'Label' -Default '')
    $provisional = $matRead -and (-not $evidenceComplete -or $label -match 'provisional')
    $score = Get-TPObjectField -Item $Maturity -Key 'Score' -Default $null

    $domain = ([string](Get-TPObjectField -Item $Metadata -Key 'TenantDomain' -Default '')).ToLowerInvariant()
    if (-not (Test-TPDomainName -Value $domain)) { $domain = '' }
    $time = ConvertTo-TPUtcDateTime (Get-TPObjectField -Item $Metadata -Key 'AssessmentTime' -Default $null)

    return [ordered]@{
        Available        = $true
        Refused          = $false
        Note             = ''
        TenantDomain     = $domain
        AssessedAt       = $(if ($null -ne $time) { $time.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) + ' UTC' } else { 'Not recorded' })
        ToolVersion      = [string](Get-TPObjectField -Item $Metadata -Key 'ToolVersion' -Default '')
        ScopeRead        = $scopeRead
        TotalControls    = [int](Get-TPObjectField -Item $Scope -Key 'TotalControls' -Default 0)
        ScoredControls   = [int](Get-TPObjectField -Item $Scope -Key 'ScoredControls' -Default 0)
        UnscoredControls = [int](Get-TPObjectField -Item $Scope -Key 'UnscoredControls' -Default 0)
        BucketSum        = $bucketSum
        NotAssessed      = $notAssessed.ToArray()
        MaturityRecorded = $matRead
        MaturityLabel    = $(if ($matRead -and $label) { $label } else { 'Not determined' })
        Provisional      = $provisional
        Qualification    = [string](Get-TPObjectField -Item $Maturity -Key 'Qualification' -Default '')
        Score            = $score
        OpenTotal        = $open.Count
        OpenBySeverity   = $openBySev
        TopFindings      = $top
        MoreOpen         = [math]::Max(0, $open.Count - $top.Count)
        Statement        = 'This page summarizes what an automated, read-only review of Microsoft 365 configuration observed at the time shown. It lists what was checked, what was found and what was not checked. It is not a penetration test or an audit, and it does not show that anything outside the findings listed is in order.'
        ScopeNote        = 'The review reads Microsoft 365 tenant configuration only. It does not test whether a setting works in practice and does not look at devices, network equipment, on-premises systems or other services.'
    }
}

function Read-TPProspectSnapshotInput {
    <#
    .SYNOPSIS
        Reads a saved results file for New-TPProspectSnapshot.ps1: the
        findings (replayed through Select-TPReplayedFinding), Metadata, the
        recorded Coverage and RawData, as -FromResults restores them.
    .DESCRIPTION
        Throws a fixed sentence (never the content) for a file that is too
        large or is not a results object. An incident-response output is
        returned with IsIncidentResponse = $true and nothing else.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] [string] $Path)

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $record = Read-TPRunRecord -Path $Path
    if ([bool](Get-TPObjectField -Item $record -Key 'IsIncidentResponse' -Default $false)) {
        return [ordered]@{ IsIncidentResponse = $true }
    }
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    $full = Get-Content -LiteralPath $item.FullName -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable -Depth 64 -ErrorAction Stop
    if ($full -isnot [System.Collections.IDictionary]) { throw 'The file is not an assessment results file.' }

    $dropped = @()
    $findings = @(Select-TPReplayedFinding -Findings @(Get-TPObjectField -Item $full -Key 'Findings' -Default @()) -Dropped ([ref]$dropped))
    $valid = @((Get-Command Register-TPCoverage).Parameters['Status'].Attributes |
        Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } | ForEach-Object { $_.ValidValues })
    $coverage = @{}
    $block = Get-TPObjectField -Item $full -Key 'Coverage' -Default $null
    if ($block -is [System.Collections.IDictionary]) {
        foreach ($k in @($block.Keys)) {
            $st = [string](Get-TPObjectField -Item $block[$k] -Key 'Status' -Default '')
            if ($st -notin $valid) { continue }
            $coverage[[string]$k] = [ordered]@{ Status = $st; Note = [string](Get-TPObjectField -Item $block[$k] -Key 'Note' -Default '') }
        }
    }
    $raw = Get-TPObjectField -Item $full -Key 'RawData' -Default $null
    if ($raw -isnot [System.Collections.IDictionary]) { $raw = @{} }
    $meta = Get-TPObjectField -Item $full -Key 'Metadata' -Default $null
    if ($meta -isnot [System.Collections.IDictionary]) { $meta = @{} }
    return [ordered]@{
        IsIncidentResponse = $false
        Findings           = $findings
        DroppedFindings    = @($dropped).Count
        Metadata           = $meta
        Coverage           = $coverage
        RawData            = $raw
    }
}
