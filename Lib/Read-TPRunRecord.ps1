#Requires -Version 7.6
#
# Read-TPRunRecord.ps1
#
# Purpose: Read one saved assessment results file for the offline MSP
#   deliverables (the fleet dashboard, the proof of fix and the drift report),
#   keeping only what
#   they render: Metadata, each finding's ControlId / State / Severity / Title /
#   CurrentValue / RequiredValue / Category, the BaselineCompliance block, and
#   the Coverage block's Skipped entries (SkippedCoverage, #451), each note kept
#   only when it is the cloud's fixed sentence, since another note can carry
#   exception text. RawData, Exceptions, Connections and every finding's Detail and
#   AffectedObjects are never materialized, so they cannot reach an output.
#   An incident-response file (DeepDives, EMAIL-* / SIGNIN-* findings) is
#   flagged and carries nothing else.
#
#   A JsonDocument is parsed once and only the needed elements are turned into
#   objects: a results file holds the whole raw inventory (tens of MB), and the
#   fleet dashboard reads every run in the output folder.
#
# Data consumed: <name>-results.json written by Invoke-TPAssessment.ps1.
# Data set: none. Graph scopes / cmdlets used: none. No network, no write.

function Get-TPRunRecordMaxBytes {
    [CmdletBinding()]
    [OutputType([long])]
    param()
    return 256MB
}

# The fixed sentences a results-file reader throws, by reason: the one place
# they are written (honesty principle 10). A reader throws one of these, never
# the file's content, and a caller that turns the exception into a refusal
# recognizes it here, so a sentence edited in one place cannot stop matching
# in another.
function Get-TPResultsFileRefusal {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    return [ordered]@{
        NotAFile   = 'The results path is not a file.'
        TooLarge   = 'The results file is larger than this tool reads.'
        NotJson    = 'The results file is not valid JSON.'
        NotResults = 'The file is not an assessment results file.'
    }
}

# The finding fields the offline deliverables render. Detail is not among them:
# it can name users and objects, and none of these outputs needs it.
function Get-TPRunRecordFindingFields {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @('ControlId', 'State', 'Severity', 'Title', 'Category', 'CurrentValue', 'RequiredValue')
}

function Read-TPRunRecord {
    <#
    .SYNOPSIS
        Reads a results JSON file for an offline deliverable: Metadata, a
        trimmed finding list and BaselineCompliance, plus (with -Hash) the
        SHA-256 of the exact bytes on disk.
    .DESCRIPTION
        Throws a fixed sentence (never the content) when the file is too large,
        is not JSON, or is not a results object. Returns IsIncidentResponse =
        $true, and nothing else, for an incident-response output.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [switch] $Hash,
        # Also materialize the Conditional Access and Intune checklists, trimmed
        # to each row's id, area, title, reason, severity, status and the
        # recommended change (never a row's detail, items, policy names or the
        # report-only policy bodies), for the client security review. Also the
        # account lifecycle view, trimmed by ConvertTo-TPAccountLifecycleClientView
        # to each check's status, count and note and each account's display
        # name and UPN (never an object id or detail).
        [switch] $IncludeChecklists
    )

    Set-StrictMode -Version Latest

    $refusal = Get-TPResultsFileRefusal
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item -isnot [System.IO.FileInfo]) { throw $refusal.NotAFile }
    if ($item.Length -gt (Get-TPRunRecordMaxBytes)) { throw $refusal.TooLarge }

    $record = [ordered]@{
        FileName           = $item.Name
        FileWriteTimeUtc   = $item.LastWriteTimeUtc
        FileBytes          = $item.Length
        Sha256             = ''
        Metadata           = $null
        Findings           = @()
        BaselineCompliance = $null
        IsIncidentResponse = $false
        DroppedFindings    = 0
        CAChecklist        = $null
        IntuneChecklist    = $null
        AccountLifecycle   = $null
        # The run's skipped collections (#451): family -> { Status = 'Skipped';
        # Note }, from the results file's Coverage block. $null when the file
        # has none (written before coverage was saved): unknown, never "none".
        SkippedCoverage    = $null
    }

    $fields = Get-TPRunRecordFindingFields
    $options = [System.Text.Json.JsonDocumentOptions]::new()
    $options.MaxDepth = 256
    $stream = [System.IO.File]::Open($item.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        if ($Hash) {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try { $record.Sha256 = [System.Convert]::ToHexString($sha.ComputeHash($stream)).ToLowerInvariant() } finally { $sha.Dispose() }
            $null = $stream.Seek(0, [System.IO.SeekOrigin]::Begin)
        }
        try {
            $doc = [System.Text.Json.JsonDocument]::Parse($stream, $options)
        } catch {
            throw $refusal.NotJson
        }
        try {
            $root = $doc.RootElement
            if ($root.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { throw $refusal.NotResults }
            $el = [System.Text.Json.JsonElement]::new()

            if ($root.TryGetProperty('DeepDives', [ref]$el)) { $record.IsIncidentResponse = $true; return $record }

            if ($root.TryGetProperty('Metadata', [ref]$el) -and $el.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
                $record.Metadata = $el.GetRawText() | ConvertFrom-Json -Depth 64 -ErrorAction Stop
            }

            if ($root.TryGetProperty('Findings', [ref]$el)) {
                $items = if ($el.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) { @($el.EnumerateArray()) }
                         elseif ($el.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) { @($el) }
                         else { @() }
                $list = [System.Collections.Generic.List[object]]::new()
                foreach ($f in $items) {
                    if ($f.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { continue }
                    $row = [ordered]@{}
                    foreach ($name in $fields) {
                        $v = [System.Text.Json.JsonElement]::new()
                        if (-not $f.TryGetProperty($name, [ref]$v)) { continue }
                        $row[$name] = switch ($v.ValueKind) {
                            ([System.Text.Json.JsonValueKind]::String) { $v.GetString() }
                            ([System.Text.Json.JsonValueKind]::Null)   { $null }
                            ([System.Text.Json.JsonValueKind]::Undefined) { $null }
                            default { $v.GetRawText() | ConvertFrom-Json -Depth 32 -ErrorAction Stop }
                        }
                    }
                    $cid = [string](Get-TPObjectField -Item $row -Key 'ControlId' -Default '')
                    if ($cid -match '\A(EMAIL|SIGNIN)-') { $record.IsIncidentResponse = $true; $record.Metadata = $null; $record.Findings = @(); return $record }
                    # Add-TPFinding's ControlId rule: a file is input, and a value that
                    # is not a control ID never reaches a rendered table.
                    if ($cid -cnotmatch '\A[A-Z]{2,8}-\d+\.\d+\z') { $record.DroppedFindings++; continue }
                    $list.Add([pscustomobject]$row)
                }
                $record.Findings = $list.ToArray()
            }

            if ($root.TryGetProperty('BaselineCompliance', [ref]$el) -and $el.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
                $record.BaselineCompliance = $el.GetRawText() | ConvertFrom-Json -Depth 64 -ErrorAction Stop
            }

            # Only the Skipped entries of the Coverage block, and a note only
            # when it is the cloud's own fixed sentence: another note can carry
            # exception text, which an offline deliverable never shows.
            if ($root.TryGetProperty('Coverage', [ref]$el) -and $el.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
                $skippedCoverage = [ordered]@{}
                foreach ($p in $el.EnumerateObject()) {
                    if ($p.Value.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { continue }
                    $v = [System.Text.Json.JsonElement]::new()
                    if (-not ($p.Value.TryGetProperty('Status', [ref]$v) -and $v.ValueKind -eq [System.Text.Json.JsonValueKind]::String -and $v.GetString() -ceq 'Skipped')) { continue }
                    $note = ''
                    if ($p.Value.TryGetProperty('Note', [ref]$v) -and $v.ValueKind -eq [System.Text.Json.JsonValueKind]::String) {
                        $text = $v.GetString()
                        if ((Get-Command Test-TPCloudUnavailableNote -ErrorAction Ignore) -and (Test-TPCloudUnavailableNote -Text $text)) { $note = $text }
                    }
                    $skippedCoverage[$p.Name] = [pscustomobject]@{ Status = 'Skipped'; Note = $note }
                }
                $record.SkippedCoverage = $skippedCoverage
            }

            if ($IncludeChecklists) {
                foreach ($key in 'CAChecklist', 'IntuneChecklist') {
                    if (-not ($root.TryGetProperty($key, [ref]$el) -and $el.ValueKind -eq [System.Text.Json.JsonValueKind]::Object)) { continue }
                    $full = $el.GetRawText() | ConvertFrom-Json -Depth 64 -ErrorAction Stop
                    $keep = @('Id', 'Kind', 'Area', 'Title', 'Why', 'Severity', 'Status', 'Recommended', 'SourceUrl', 'LicenseRequirement')
                    $rows = @(@(Get-TPObjectField -Item $full -Key 'Rows' -Default @()) | Where-Object { $null -ne $_ } | ForEach-Object {
                            $src = $_; $r = [ordered]@{}
                            foreach ($k in $keep) { $r[$k] = [string](Get-TPObjectField -Item $src -Key $k -Default '') }
                            if ($r.Id -cmatch '\A(MT\.\d{4}|TP-[A-Z-]{1,30})\z') { [pscustomobject]$r }
                        })
                    $record[$key] = [ordered]@{
                        Available       = [bool](Get-TPObjectField -Item $full -Key 'Available' -Default $false)
                        Rows            = $rows
                        SecurityDefaults = (Get-TPObjectField -Item $full -Key 'SecurityDefaults' -Default $null)
                        MaesterReference = [string](Get-TPObjectField -Item $full -Key 'MaesterReference' -Default '')
                        # Only the source label, from a closed set; never the accounts.
                        EmergencyAccess  = [ordered]@{ Source = $(
                            $eaSrc = [string](Get-TPNestedProperty -Object $full -Path 'EmergencyAccess.Source' -Default '')
                            if ($eaSrc -cin @('ApprovedRecord', 'None')) { $eaSrc } else { '' }) }
                    }
                }
                if ($root.TryGetProperty('AccountLifecycle', [ref]$el) -and $el.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
                    $record.AccountLifecycle = ConvertTo-TPAccountLifecycleClientView -View ($el.GetRawText() | ConvertFrom-Json -Depth 64 -ErrorAction Stop)
                }
            }
        } finally { $doc.Dispose() }
    } finally { $stream.Dispose() }
    return $record
}

# When the run was made: Metadata.AssessmentTime (UTC), else $null. The file's
# write time is a different fact (a copy or a republish moves it) and is never
# substituted here; a caller that falls back to it says so.
function Get-TPRunRecordTime {
    [CmdletBinding()]
    param([AllowNull()] [object] $Record)
    $meta = Get-TPObjectField -Item $Record -Key 'Metadata' -Default $null
    return (ConvertTo-TPUtcDateTime (Get-TPObjectField -Item $meta -Key 'AssessmentTime' -Default $null))
}

# What kind of run a results file records: 'Full', 'Partial' (-ControlId /
# -ExcludeControlId) or 'Quick' (-Quick, Critical and High only). Only a Full
# run describes the whole tenant.
function Get-TPRunScope {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Metadata)
    $sel = Get-TPObjectField -Item $Metadata -Key 'ControlSelection' -Default $null
    if ($null -ne $sel -and [bool](Get-TPObjectField -Item $sel -Key 'Partial' -Default $true)) { return 'Partial' }
    if ([bool](Get-TPObjectField -Item $Metadata -Key 'QuickScan' -Default $false)) { return 'Quick' }
    return 'Full'
}

# Whether a run read everything a view needs. RunScope is Get-TPRunScope's run
# kind, as it decides it (a partial quick run is 'Partial' there too);
# QuickScan is the run's recorded -Quick flag. A quick scan never covers,
# whatever it selected: it evaluates Critical and High controls only, and a
# partial quick run records its selection before that filter. A full run
# covers. A partial run covers only when nothing is missing: the given control
# ids its selection did not include and the given raw-data keys it did not read
# (Metadata.ControlSelection SelectedControlIds and RawDataKeys; with
# -PresentRawDataKeys, a declared key the file's RawData does not hold was not
# read either: a -Skip flag or a collector that stopped before it set its
# data). A selection that does not record its ids or keys (an older file)
# misses all of them: what was not recorded was not read.
function Get-TPRunSelectionCoverage {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] [object] $Metadata,
        [AllowEmptyCollection()] [string[]] $ControlIds = @(),
        [AllowEmptyCollection()] [string[]] $RawDataKeys = @(),
        # The raw-data keys the results file's RawData holds. When given, a key
        # counts as read only when the selection declares it AND the file holds it.
        [AllowNull()] [AllowEmptyCollection()] [string[]] $PresentRawDataKeys
    )
    $scope = Get-TPRunScope -Metadata $Metadata
    $quick = [bool](Get-TPObjectField -Item $Metadata -Key 'QuickScan' -Default $false)
    $out = [ordered]@{ RunScope = $scope; QuickScan = $quick; Covers = $false; MissingControlIds = @(); MissingRawDataKeys = @() }
    if ($quick) { return $out }
    if ($scope -eq 'Full') { $out.Covers = $true; return $out }
    $sel = Get-TPObjectField -Item $Metadata -Key 'ControlSelection' -Default $null
    $ids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($v in @(Get-TPObjectField -Item $sel -Key 'SelectedControlIds' -Default @())) { if ($v -is [string] -and $v) { $null = $ids.Add($v) } }
    $keys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($v in @(Get-TPObjectField -Item $sel -Key 'RawDataKeys' -Default @())) { if ($v -is [string] -and $v) { $null = $keys.Add($v) } }
    if ($PSBoundParameters.ContainsKey('PresentRawDataKeys')) {
        # Declared is not read: keep only the keys the file actually holds.
        $held = [System.Collections.Generic.HashSet[string]]::new([string[]]@($PresentRawDataKeys | Where-Object { $_ }), [System.StringComparer]::OrdinalIgnoreCase)
        $keys.IntersectWith($held)
    }
    $out.MissingControlIds = @($ControlIds | Where-Object { $_ -and -not $ids.Contains($_) })
    $out.MissingRawDataKeys = @($RawDataKeys | Where-Object { $_ -and -not $keys.Contains($_) })
    $out.Covers = ($out.MissingControlIds.Count -eq 0 -and $out.MissingRawDataKeys.Count -eq 0)
    return $out
}

# Why two run records cannot be compared as an earlier and a later run of ONE
# tenant, or '' when they can. The one guard the proof of fix and the drift
# report share: an incident-response output; a TenantId missing on either side
# or different (compared, never rendered); a recorded assessment time that is
# unreadable on either side, or a later run that is not newer. -Deliverable
# names the output in the sentence ('A proof of fix').
function Get-TPRunPairRefusal {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Before,
        [Parameter(Mandatory)] [object] $After,
        [Parameter(Mandatory)] [string] $Deliverable,
        [string] $BeforeName = 'before',
        [string] $AfterName = 'after'
    )
    foreach ($rec in @($Before, $After)) {
        if ([bool](Get-TPObjectField -Item $rec -Key 'IsIncidentResponse' -Default $false)) { return "An incident-response output is not an assessment run; $($Deliverable.Substring(0, 1).ToLowerInvariant() + $Deliverable.Substring(1)) compares two assessment results files." }
    }
    $mb = Get-TPObjectField -Item $Before -Key 'Metadata' -Default $null
    $ma = Get-TPObjectField -Item $After -Key 'Metadata' -Default $null
    $tb = ([string](Get-TPObjectField -Item $mb -Key 'TenantId' -Default '')).Trim()
    $ta = ([string](Get-TPObjectField -Item $ma -Key 'TenantId' -Default '')).Trim()
    if (-not $tb -or -not $ta) { return 'Refusing: one of the results files carries no TenantId, so it cannot be shown to be the same tenant.' }
    if (-not $tb.Equals($ta, [System.StringComparison]::OrdinalIgnoreCase)) { return "Refusing: the two results files are from different tenants (their TenantIds differ). $Deliverable compares one tenant with itself." }
    $timeB = Get-TPRunRecordTime -Record $Before
    $timeA = Get-TPRunRecordTime -Record $After
    if ($null -eq $timeB -or $null -eq $timeA) { return 'Refusing: a results file records no readable assessment time, so which run came first cannot be established.' }
    if ($timeA -le $timeB) { return "Refusing: the $AfterName run ($($timeA.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) UTC) is not newer than the $BeforeName run ($($timeB.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) UTC)." }
    return ''
}

# What an offline deliverable prints about one run as evidence: its recorded
# time (UTC), tool version, the SHA-256 and name of the file, its scope and
# selection patterns. Never the operator and never the TenantId.
function Get-TPRunEvidence {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] [object] $Record)
    $meta = Get-TPObjectField -Item $Record -Key 'Metadata' -Default $null
    $sel = Get-TPObjectField -Item $meta -Key 'ControlSelection' -Default $null
    $time = Get-TPRunRecordTime -Record $Record
    return [ordered]@{
        RunTime     = $(if ($null -ne $time) { $time.ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture) + ' UTC' } else { 'Not recorded' })
        ToolVersion = [string](Get-TPObjectField -Item $meta -Key 'ToolVersion' -Default '')
        Sha256      = [string](Get-TPObjectField -Item $Record -Key 'Sha256' -Default '')
        FileName    = [string](Get-TPObjectField -Item $Record -Key 'FileName' -Default '')
        Scope       = (Get-TPRunScope -Metadata $meta)
        Include     = @(@(Get-TPObjectField -Item $sel -Key 'Include' -Default @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        Exclude     = @(@(Get-TPObjectField -Item $sel -Key 'Exclude' -Default @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    }
}

# The note both comparisons print when two runs were made by different tool
# versions, or '' when the versions match. Takes two Get-TPRunEvidence blocks.
function Get-TPRunVersionNote {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Before, [Parameter(Mandatory)] [object] $After)
    $vb = [string](Get-TPObjectField -Item $Before -Key 'ToolVersion' -Default '')
    $va = [string](Get-TPObjectField -Item $After -Key 'ToolVersion' -Default '')
    if ($vb -eq $va) { return '' }
    return "The two runs were made by different tool versions ($(if ($vb) { $vb } else { 'not recorded' }) and $(if ($va) { $va } else { 'not recorded' })); a check tightened between versions can change a verdict without the tenant changing."
}
