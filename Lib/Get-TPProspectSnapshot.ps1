#Requires -Version 7.6
#
# Get-TPProspectSnapshot.ps1
#
# Purpose: The prospect snapshot, a one-page summary (and a second page tracing
#   the first top finding from risk to fix) an MSP can hand a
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
#   - No account is named, and no policy, group or other tenant object the
#     run's raw data names. A CurrentValue is shown only when it holds no
#     address (no '@'), none of the account names (a two-character name is
#     matched as a whole word, a one-character name only as the whole value)
#     and none of the object names (always as a whole phrase; evaluators write
#     policy names into the value, and a policy name can hold a person's);
#     when the account names could not be read the value is not shown, because
#     "not checked" is not "holds no names".
#   - The trace follows the first top finding (never a chosen one) through
#     five steps: the risk, what the review read and how completely, why it
#     is open, who a fix affects and the fix. It repeats neither the finding's
#     Detail nor its CurrentValue: both can name policies and groups. Every
#     count says how complete its list was, with the reason when it was not.
#
# Data consumed: findings, Metadata (TenantDomain, AssessmentTime,
#   ToolVersion, ControlSelection, QuickScan), the Get-TPAssessmentScope and
#   Get-TPMaturityTier results, controls.json (Title, BusinessRisk, Severity),
#   raw data (names, for the CurrentValue check, and each collection's own
#   Success and SectionStatus, for the trace), the run's coverage, and the
#   Get-TPChangeImpact result (tier and evidence counts, for the trace).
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
        AAD-Users collector succeeded and the walk finished. ObjectNames is
        the name of every other object in the raw data (policies, groups,
        rules, applications, locations), except what Microsoft names (the
        "Default" and "Global" policies, the built-in authentication strengths
        and every role recorded as built in) and domain names: none of those
        is a name the tenant gave a policy or a group, and screening them
        would hide values that identify nothing.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [object] $RawData)

    Set-StrictMode -Version Latest

    $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $users = Get-TPObjectField -Item $RawData -Key 'AAD-Users' -Default $null
    $usersRead = [bool](Get-TPObjectField -Item $users -Key 'Success' -Default $false)
    if ($null -eq $RawData) { return [ordered]@{ Read = $false; Names = @(); ObjectNames = @() } }
    $objectNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $objectKey = '\A(DisplayName|Name|PolicyName|ParentPolicyName|RuleName|GroupName|GroupDisplayName|AppDisplayName|AppName|EnvironmentName|DeviceName)\z'
    $microsoftNames = @('Default', 'Global', 'Multifactor authentication', 'Passwordless MFA', 'Phishing-resistant MFA')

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
        $isBuiltIn = $false
        foreach ($pair in $pairs) {
            if ($pair[0] -match $ownerKey -and $pair[1] -is [string] -and $pair[1]) { $isAccount = $true; break }
        }
        foreach ($pair in $pairs) { if ($pair[0] -eq 'IsBuiltIn' -and $pair[1] -eq $true) { $isBuiltIn = $true; break } }
        foreach ($pair in $pairs) {
            $k = $pair[0]; $v = $pair[1]
            if ($v -is [string]) {
                if ($k -match $nameKey -or ($isAccount -and $k -match '\ADisplayName\z')) { & $add $v }
                elseif (-not $isBuiltIn -and $k -match $objectKey) {
                    $o = $v.Trim()
                    if ($o.Length -ge 2 -and $o -notin $microsoftNames -and -not (Test-TPDomainName -Value $o)) { [void]$objectNames.Add($o) }
                }
            } elseif ($null -ne $v -and $v -isnot [ValueType]) {
                $stack.Push($v)
            }
        }
    }
    return [ordered]@{ Read = ($usersRead -and $complete); Names = @($names); ObjectNames = @($objectNames) }
}

# The CurrentValue as the page may show it, or the reason it is not shown.
function ConvertTo-TPProspectValue {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $Value,
        [AllowNull()] [object] $AccountNames,
        # What the value is, for the note that replaces it ("current value",
        # "expected value"); the screening is the same for every subject.
        [string] $Subject = 'current value',
        [ValidateRange(20, 2000)] [int] $MaxLength = 200
    )
    $v = ([string]$Value -replace '[\r\n\t]+', ' ').Trim()
    if (-not $v) { return [ordered]@{ Value = ''; Note = '' } }
    # "Matches", not "names": a generic word can equal an account's name.
    $hidden = "The $Subject is not shown on this page because it holds an address or text matching an account name; the full report has it."
    if ($v.Contains('@')) { return [ordered]@{ Value = ''; Note = $hidden } }
    if (-not [bool](Get-TPObjectField -Item $AccountNames -Key 'Read' -Default $false)) {
        return [ordered]@{ Value = ''; Note = "The $Subject is not shown on this page because the account names it could contain were not read in this run; the full report has it." }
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
    foreach ($n in @(Get-TPObjectField -Item $AccountNames -Key 'ObjectNames' -Default @())) {
        $name = [string]$n
        if (-not $name -or $v.IndexOf($name, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        if ([regex]::IsMatch($v, '(?<![\p{L}\p{N}])' + [regex]::Escape($name) + '(?![\p{L}\p{N}])', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
            return [ordered]@{ Value = ''; Note = "The $Subject is not shown on this page because it holds text matching the name of a policy, group or other object in this tenant; the full report has it." }
        }
    }
    if ($v.Length -gt $MaxLength) { $v = $v.Substring(0, $MaxLength - 3).TrimEnd() + '...' }
    return [ordered]@{ Value = $v; Note = '' }
}

# How a change-impact evidence block reads on the trace, with its completeness
# (principle 9). A list that is not whole is "at least", one that is whole and
# empty is "none found", and one that is not whole and empty is "not
# established", never "none". The block's own note says why, so the trace never
# guesses a cause: a list can be short because a read stopped, because the file
# caps the names, or because some entries could not be classified.
function Format-TPProspectTraceCount {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Block)
    $status = [string](Get-TPObjectField -Item $Block -Key 'Status' -Default '')
    $count = [int](Get-TPObjectField -Item $Block -Key 'Count' -Default 0)
    if ([string](Get-TPObjectField -Item $Block -Key 'Role' -Default '') -eq 'MustExclude') {
        # The approval record, not a tenant read; its note names a file path.
        if ($status -eq 'Named') { return "$count on record (accounts or groups)." }
        return Get-TPChangeImpactSentence -Name NoEmergencyAccess
    }
    $unit = Get-TPChangeImpactUnit -Type ([string](Get-TPObjectField -Item $Block -Key 'Type' -Default ''))
    $text = switch ($status) {
        'Named' {
            if ([bool](Get-TPObjectField -Item $Block -Key 'Complete' -Default $false)) { "$count $unit, from a complete list." }
            else { "at least $count $unit; the list is not complete." }
        }
        'NoneFound' { 'none found, from a complete list.' }
        'NotEstablished' { 'not established; the list is not complete.' }
        'NotRead' { 'not read.' }
        default { 'not determined.' }
    }
    return "$text $([string](Get-TPObjectField -Item $Block -Key 'Note' -Default ''))".Trim()
}

# Whether one collection a control depends on was read whole, from the
# collection's own record: its Success, its SectionStatus and its coverage
# entry. Absent evidence is said, never read as complete (principle 2).
function Get-TPProspectDependencyStatus {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Key,
        [AllowNull()] [object] $RawData,
        [AllowNull()] [object] $Coverage
    )
    $entry = Get-TPObjectField -Item $Coverage -Key (Get-TPDependencyCoverageFamily $Key) -Default $null
    $status = [string](Get-TPObjectField -Item $entry -Key 'Status' -Default '')
    # A skip is recorded under the raw-data key, a collection under its family.
    $skip = [string](Get-TPNestedProperty -Object (Get-TPObjectField -Item $Coverage -Key $Key -Default $null) -Path 'Status' -Default '')
    if ('Skipped' -in @($status, $skip)) { return 'skipped or not available in this run' }
    $envelope = Get-TPObjectField -Item $RawData -Key $Key -Default $null
    if ($null -eq $envelope) { return 'not collected in this run' }
    if ((Get-TPObjectField -Item $envelope -Key 'Success' -Default $false) -ne $true -or $status -in @('Failed', 'NotCollected')) { return 'did not complete' }
    $sections = Get-TPNestedProperty -Object $envelope -Path 'Data.SectionStatus' -Default $null
    $states = @(if ($sections -is [System.Collections.IDictionary]) { $sections.Values | ForEach-Object { [string]$_ } }
                elseif ($null -ne $sections) { $sections.PSObject.Properties | ForEach-Object { [string]$_.Value } })
    # NotRun is a section with nothing to read (Get-TPSectionCoverageStatus).
    $short = @($states | Where-Object { $_ -notin @('Collected', 'NotRun') })
    if ($status -eq 'Partial' -or $short.Count -gt 0) { return 'read in part' }
    if ($states -contains 'Collected' -or $status -eq 'Collected') { return 'read, with no part recorded as incomplete' }
    return 'read, but whether it was complete was not recorded'
}

# One plain sentence per change-impact tier, the trace's own words.
function Get-TPProspectTraceTierLines {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    return [ordered]@{
        ImplementNow       = 'Documented as a change users do not notice, so it can go in without a change window.'
        NeedsPlanning      = 'Documented as a change people will notice: plan a window and tell the people affected first.'
        CouldBreakAccounts = 'Treat this as a change that can lock people out or stop something they use, and check who it affects before making it.'
        LicenseDecision    = 'Who a fix affects is not worked out until the license question is settled.'
    }
}

function Get-TPProspectTrace {
    <#
    .SYNOPSIS
        The prospect snapshot's trace: one open finding followed from the
        risk, through what the review read and why the finding is open, to
        who a fix affects and the fix itself.
    .DESCRIPTION
        A view over one finding the snapshot already lists; it creates no
        finding and changes none. It repeats neither the finding's Detail nor
        its CurrentValue, which can name policies and groups. A finding's own
        remediation is screened through ConvertTo-TPProspectValue; the expected
        value and the catalog's remediation are the tool's own text, so they
        are shown whole.
        -ChangeImpact is Get-TPChangeImpact's result for the same run; when it
        is absent (an older results file) the step says "not determined".
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [object] $Item,
        [AllowNull()] [object] $Finding,
        [AllowNull()] [object] $Definition,
        [AllowNull()] [object] $RawData,
        [AllowNull()] [object] $Coverage,
        [AllowNull()] [object] $ChangeImpact,
        [AllowNull()] [object] $AccountNames
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $cid = [string]$Item.ControlId

    # ── 1. The risk ──
    $refs = Get-TPObjectField -Item $Definition -Key 'References' -Default $null
    $techniques = @(@(Get-TPObjectField -Item $refs -Key 'MITRE' -Default @()) | ForEach-Object { [string]$_ } | Where-Object { $_ -match '\AT\d{4}(\.\d{3})?\z' })

    # ── 2. What the review read, and how completely ──
    $deps = @(Split-TPCollectorDependency ([string](Get-TPObjectField -Item $Definition -Key 'CollectorDependency' -Default '')))
    $readLines = @(
        if ($deps.Count -eq 0) { 'The data this control depends on is not recorded in the catalog.' }
        elseif ($null -eq $RawData) { "This control depends on: $($deps -join ', '). Whether that data was read whole was not determined." }
        else { foreach ($d in $deps) { "Data this control depends on: $d, $(Get-TPProspectDependencyStatus -Key $d -RawData $RawData -Coverage $Coverage)." } }
    )
    # The expected value is the evaluator's own text, the same for every tenant
    # but its own domain (a test pins that none is built from an object's
    # name), so a policy called "MFA for all" does not hide it. An address is
    # still never shown.
    $required = ConvertTo-TPProspectValue -Value ([string](Get-TPObjectField -Item $Finding -Key 'RequiredValue' -Default '')) -AccountNames @{ Read = $true; Names = @() } -Subject 'expected value' -MaxLength 600

    # ── 3. Why it is open: from the state, never the finding's Detail ──
    $why = if ([string]$Item.State -eq 'Partial') {
        'Part of the configuration the control expects was in place and part was not, so the finding is Partial. It counts as half met in the score.'
    } else {
        'The review compared what it read with the configuration the control expects, and the expected configuration was not in place, so the finding is a Gap. It counts as not met in the score.'
    }

    # ── 4. Who a fix affects ──
    $tierLines = Get-TPProspectTraceTierLines
    $impact = [ordered]@{ Known = $false; Tier = ''; Line = 'Who a fix affects was not determined in this run.'; Summary = ''; Counts = @(); Unseen = ''; Caveat = '' }
    $licenseState = 'Whether the tenant holds it was not determined.'
    $track = ''
    if ([bool](Get-TPObjectField -Item $ChangeImpact -Key 'Available' -Default $false)) {
        foreach ($tier in $tierLines.Keys) {
            $hit = @(@(Get-TPObjectField -Item $ChangeImpact -Key $tier -Default @()) | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'ControlId' -Default '') -eq $cid }) | Select-Object -First 1
            if ($null -eq $hit) { continue }
            $impact.Known = $true
            $impact.Tier = $tier
            $impact.Line = $tierLines[$tier]
            # A control outside LicenseDecision was confirmed licensed there, or
            # its fix needs no license (handled with the fix, below).
            $licensed = $tier -ne 'LicenseDecision'
            $licenseState = if ($licensed) { 'This run found the tenant licensed for it.' } else { ([string](Get-TPObjectField -Item $hit -Key 'Reason' -Default $licenseState)).Trim() }
            $track = Get-TPRemediationTrack -Licensed $licensed -Impact $hit
            if ($tier -eq 'CouldBreakAccounts') {
                $impact.Summary = ([string](Get-TPObjectField -Item $hit -Key 'Why' -Default '')).Trim()
                $counts = [System.Collections.Generic.List[object]]::new()
                foreach ($b in @(@(Get-TPObjectField -Item $hit -Key 'Evidence' -Default @()) + @(Get-TPObjectField -Item $hit -Key 'EmergencyAccess' -Default $null) | Where-Object { $null -ne $_ })) {
                    $counts.Add([ordered]@{ Label = [string](Get-TPObjectField -Item $b -Key 'Label' -Default ''); Text = (Format-TPProspectTraceCount -Block $b) })
                    if ([string](Get-TPObjectField -Item $b -Key 'Status' -Default '') -eq 'NoneFound') { $impact.Caveat = Get-TPChangeImpactSentence -Name NoneFound }
                }
                $impact.Counts = $counts.ToArray()
                $impact.Unseen = ([string](Get-TPObjectField -Item $hit -Key 'Unseen' -Default '')).Trim()
            } elseif ($licensed) {
                $impact.Summary = ([string](Get-TPObjectField -Item $hit -Key 'ImpactSummary' -Default '')).Trim()
            }
            break
        }
    }

    # ── 5. The fix ──
    $catalogFix = ([string](Get-TPObjectField -Item $Definition -Key 'Remediation' -Default '')).Trim()
    $fixText = if ($null -ne $Finding) { ([string](Get-TPFindingRemediation -Finding $Finding -Control $Definition)).Trim() } else { $catalogFix }
    $fix = if ($fixText -ceq $catalogFix) { [ordered]@{ Value = $catalogFix; Note = '' } }
           else { ConvertTo-TPProspectValue -Value $fixText -AccountNames $AccountNames -Subject 'remediation' -MaxLength 2000 }
    $license = ([string](Get-TPObjectField -Item $Definition -Key 'LicenseRequirement' -Default '')).Trim()
    if ($license -match '\AIncluded') { $licenseState = '' }   # nothing to hold
    elseif ($license -and (Test-TPSecurityDefaultsLicenseFree -Finding $Finding)) {
        # Licensing exempts this finding whatever the tenant holds, so its tier
        # says nothing about the tenant's subscriptions.
        $licenseState = "The license the control lists ($license) is for meeting it with Conditional Access."
        $license = 'None for this fix'
    }

    return [ordered]@{
        Available    = $true
        ControlId    = $cid
        Title        = [string]$Item.Title
        Severity     = [string]$Item.Severity
        State        = [string]$Item.State
        Risk         = [string]$Item.BusinessRisk
        Techniques   = $techniques
        ReadLines    = $readLines
        Required     = $required
        Why          = $why
        Impact       = $impact
        Fix          = $fix
        License      = $(if ($license) { $license } else { 'Not recorded' })
        LicenseState = $licenseState
        Track        = $track
    }
}

function Get-TPProspectSnapshot {
    <#
    .SYNOPSIS
        Builds the prospect snapshot model from one full run.
    .DESCRIPTION
        -Scope is Get-TPAssessmentScope's result and -Maturity is
        Get-TPMaturityTier's, both for the same findings; -AccountNames is
        Get-TPProspectAccountNames over the run's raw data. -ChangeImpact,
        -RawData and -Coverage feed the trace only; what is absent is said to
        be not determined. Returns
        Available = $false and Refused = $true for a partial or quick run.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Findings,
        [Parameter(Mandatory)] [AllowNull()] [object] $Metadata,
        [AllowNull()] [object] $Scope,
        [AllowNull()] [object] $Maturity,
        [AllowNull()] [object] $AccountNames,
        [AllowNull()] [object] $ChangeImpact,
        [AllowNull()] [object] $RawData,
        [AllowNull()] [object] $Coverage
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
    $openFinding = @{}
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
        $openFinding[$cid] = $f
    }
    $sorted = @($open | Sort-Object @{ Expression = { $sevRank[[string]$_.Severity] ?? 9 } }, @{ Expression = { if ($_.State -eq 'Gap') { 0 } else { 1 } } }, @{ Expression = { $_.ControlId } })
    $top = @($sorted | Select-Object -First (Get-TPProspectSnapshotTopCount))
    # The trace follows the first finding the page lists, never a chosen one.
    $trace = [ordered]@{ Available = $false; Note = 'No Gap or Partial finding was recorded among the scored controls, so there is no finding to trace.' }
    if ($top.Count -gt 0) {
        $traceId = [string]$top[0].ControlId
        $trace = Get-TPProspectTrace -Item $top[0] -Finding $openFinding[$traceId] -Definition $defs[$traceId] -RawData $RawData -Coverage $Coverage -ChangeImpact $ChangeImpact -AccountNames $AccountNames
    }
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
        Trace            = $trace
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
        # The change-impact view the run recorded, for the trace; $null in a
        # file from before it was recorded, which the trace reports as not
        # determined.
        ChangeImpact       = $(if ((Get-TPObjectField -Item $full -Key 'ChangeImpact' -Default $null) -is [System.Collections.IDictionary]) { $full['ChangeImpact'] } else { $null })
    }
}
