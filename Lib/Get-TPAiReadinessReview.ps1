#Requires -Version 7.6
#
# Get-TPAiReadinessReview.ps1
#
# Purpose: The client-facing "AI readiness review" model, built offline from
#   one saved results file. A VIEW over existing results (honesty principle 4):
#   it creates no finding, changes none, has no score, re-derives no verdict
#   and connects to nothing.
#
#   Thirteen sections in a fixed order, every one present for every accepted
#   file. A section without evidence reads "Not assessed" with one of the
#   three gap phrases and what would enable it; every section ends with an
#   evidence line (Based on / Complete / Not read / Declared) from
#   Get-TPAiReadinessEvidence, and Appendix B is generated from those lines.
#      1 Summary                        7 Agents built in the tenant
#      2 Fix before any rollout          8 Adoption
#      3 Who meets the client's          9 Tenant controls that bear on AI
#        conditions                     10 Organizational decisions
#      4 Copilot licensing              11 Next steps
#      5 Data exposure                  12 Appendix A: users by status
#      6 Third-party AI apps            13 Appendix B: what this review did not read
#
# HONESTY RULES (pinned by TP.AiReadinessReview.Tests.ps1):
#   - Accepted: a full run, a full run with -Skip* flags (each removed read is
#     "Not read in this run (skipped with -SkipX)"), and a partial run whose
#     selection covers every review control and raw-data key. Refused, with a
#     reason naming what is missing: a quick scan, any other partial run, an
#     incident-response output, and a file that is too large or not a results
#     file.
#   - The review reads only the raw-data keys in the catalog's RawDataKeys;
#     reading another key throws.
#   - Section 2 lists the CopilotReadinessBlockers controls with their state
#     and evidence. Its title says "proposed" until the list carries a recorded
#     approval, and it prints no verdict word even then. The gate's closed
#     outcome code stays in the model only as data for the AI commentary
#     payload (AI/ConvertTo-TPAIReadinessPayload.ps1).
#   - "Not licensed" is said only when licensing was read and the license is
#     absent; "Not read in this run" names the flag, permission or role;
#     "Not checked by this tool" names what the client can do instead.
#   - Microsoft Secure Score is printed as Microsoft reported it, never
#     compared; category totals only when the read is marked complete.
#   - The model carries control ids, titles from controls.json, states, counts,
#     statuses and catalog text: never a finding's Detail, an error text, an
#     object id, an agent or environment name, or a tenant identifier.
#     ClientName is a supplied display label only.
#
# Inputs:  -ResultsPath, or the parts (-Findings, -Metadata, -Facts from
#          Read-TPAiUseFacts, -ScopeBuckets from Get-TPAiUseReviewScope);
#          -LicenseProfile, -ClientName, -PreparedBy, -Hipaa, -ConfigPath,
#          -StandardsPath, -BlockerControlIds.
# Data consumed: Config/ai-readiness-review.json, controls.json,
#          tp-standards.json, operational-impact.json, and from one
#          -results.json only the RawDataKeys the catalog names (through the
#          readers).
# Graph scopes / cmdlets used: none. No network. No write.

function Get-TPAiUseReviewGroupNames {
    [CmdletBinding()]
    param()
    return [ordered]@{
        Observed    = 'Observed only'
        Verified    = 'Safeguards in place'
        Attention   = 'Items needing attention'
        Attested    = 'Declared by a third party, not verified here'
        NotVerified = 'Not verified in this review'
    }
}

function Get-TPAiUseReviewRelationships {
    [CmdletBinding()]
    param()
    return @('AiSpecific', 'DirectAccess', 'SupportingGovernance', 'General')
}

# The fixed set of roles a next step may suggest. A suggestion, never an
# appointment: the review cannot know who has accepted a responsibility.
function Get-TPAiUseReviewRoles {
    [CmdletBinding()]
    param()
    return @('Business owner', 'Security/IT administrator', 'Data owner', 'Privacy/legal adviser')
}

# A whole number or $null: absence and anything that is not a count stay
# $null, never 0 (the same rule as D1's ConvertTo-TPCopilotCount).
function ConvertTo-TPAiUseCount {
    [CmdletBinding()]
    param([AllowNull()] [object] $Value)
    if ($null -eq $Value) { return $null }
    $n = $null
    if ($Value -is [int] -or $Value -is [long]) { $n = [long]$Value }
    elseif ($Value -is [double] -or $Value -is [decimal]) {
        if ([math]::Floor([double]$Value) -eq [double]$Value) { $n = [long]$Value }
    }
    elseif ($Value -is [string] -and $Value -cmatch '\A[0-9]{1,9}\z') { $n = [long]$Value }
    # A count is a whole number from 0 to int.MaxValue; anything else is not read.
    if ($null -eq $n -or $n -lt 0 -or $n -gt [int]::MaxValue) { return $null }
    return [int]$n
}

# One rendered count. Status: Complete (the whole population was read),
# LowerBound (a partial read found at least N), NotEstablished (a partial read
# found none, which is not zero), NotRead (no value).
function New-TPAiUseCount {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [string] $Label,
        [AllowNull()] [object] $Value,
        [AllowEmptyString()] [string] $Completeness = 'NotRead',
        [AllowEmptyString()] [string] $Note = ''
    )
    $v = ConvertTo-TPAiUseCount $Value
    $comp = if ($Completeness -cin @('Complete', 'Incomplete')) { $Completeness } else { 'NotRead' }
    if ($null -eq $v) { $comp = 'NotRead' }
    $status = switch ($comp) {
        'Complete'   { 'Complete' }
        'Incomplete' { if ($v -gt 0) { 'LowerBound' } else { 'NotEstablished' } }
        default      { 'NotRead' }
    }
    $display = switch ($status) {
        'Complete'       { [string]::Format([cultureinfo]::InvariantCulture, '{0}', $v) }
        'LowerBound'     { [string]::Format([cultureinfo]::InvariantCulture, 'at least {0}', $v) }
        'NotEstablished' { 'Not established (the read did not complete)' }
        default          { 'Not read' }
    }
    return [ordered]@{
        Kind         = $Kind
        Label        = $Label
        Value        = $(if ($status -in @('Complete', 'LowerBound')) { $v } else { $null })
        Completeness = $comp
        Status       = $status
        Display      = $display
        Note         = $Note
    }
}


# ── Catalog ──────────────────────────────────────────────────────────────────

function Get-TPAiUseReviewCatalog {
    <#
    .SYNOPSIS
        Loads and validates Config/ai-readiness-review.json: the review
        definition (Controls, the 48 control ids; RawDataKeys, the raw-data
        keys their collectors set), each control's placement, the
        observations, the organizational areas, the vendor statements and the
        readiness text. A duplicate control id, an id not in controls.json, a
        definition that does not equal the placements and observations, a
        dependency missing from RawDataKeys, an unknown relationship or a
        reference that is not an https Microsoft URL is an error, never dropped.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowEmptyString()] [string] $ConfigPath = '')
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $root = if ((Get-Variable -Name TPModuleRoot -Scope Script -ErrorAction SilentlyContinue) -and $script:TPModuleRoot) { $script:TPModuleRoot } else { Split-Path -Parent $PSScriptRoot }
    $path = if ($ConfigPath) { $ConfigPath } else { Join-Path $root 'Config' 'ai-readiness-review.json' }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'The AI readiness review catalog (Config/ai-readiness-review.json) was not found.' }
    $raw = Get-Content -LiteralPath $path -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable -Depth 32 -ErrorAction Stop
    if ($raw -isnot [System.Collections.IDictionary]) { throw 'The AI readiness review catalog is not a JSON object.' }

    $version = [string](Get-TPObjectField -Item $raw -Key 'version' -Default '')
    if (-not $version) { throw 'The AI readiness review catalog has no version.' }
    $relationships = Get-TPAiUseReviewRelationships
    $known = @{}
    foreach ($c in @(Get-TPControlDefinitions)) { $known[[string](Get-TPObjectField -Item $c -Key 'ControlId' -Default '')] = $c }

    $checkRef = {
        param([object] $ref, [string] $where)
        if ($null -eq $ref) { return $null }
        $url = [string](Get-TPObjectField -Item $ref -Key 'Url' -Default '')
        $uri = $null
        $ok = [System.Uri]::TryCreate($url, [System.UriKind]::Absolute, [ref]$uri) -and $uri.Scheme -eq 'https' -and
              ($uri.Host -eq 'microsoft.com' -or $uri.Host.EndsWith('.microsoft.com', [System.StringComparison]::OrdinalIgnoreCase))
        if (-not $ok) { throw "The AI readiness review catalog reference for $where is not an https Microsoft URL." }
        $retrieved = [string](Get-TPObjectField -Item $ref -Key 'Retrieved' -Default '')
        if ($retrieved -cnotmatch '\A\d{4}-\d{2}-\d{2}\z') { throw "The AI readiness review catalog reference for $where has no retrieval date (yyyy-MM-dd)." }
        return [ordered]@{ Title = [string](Get-TPObjectField -Item $ref -Key 'Title' -Default ''); Url = $url; Retrieved = $retrieved }
    }

    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $controls = [System.Collections.Generic.List[object]]::new()
    foreach ($row in @(Get-TPObjectField -Item $raw -Key 'placements' -Default @())) {
        $cid = [string](Get-TPObjectField -Item $row -Key 'ControlId' -Default '')
        if ($cid -cnotmatch '\A[A-Z]{2,8}-\d+\.\d+\z') { throw "The AI readiness review catalog has a control id that is not a control id: '$cid'." }
        if (-not $seen.Add($cid)) { throw "The AI readiness review catalog lists $cid twice." }
        if (-not $known.ContainsKey($cid)) { throw "The AI readiness review catalog names $cid, which is not in controls.json." }
        $rel = [string](Get-TPObjectField -Item $row -Key 'Relationship' -Default '')
        if ($rel -cnotin $relationships) { throw "The AI readiness review catalog gives $cid an unknown relationship '$rel'." }
        $controls.Add([ordered]@{
            ControlId    = $cid
            Relationship = $rel
            Scope        = [string](Get-TPObjectField -Item $row -Key 'Scope' -Default '')
            Explanation  = [string](Get-TPObjectField -Item $row -Key 'Explanation' -Default '')
            Reference    = (& $checkRef (Get-TPObjectField -Item $row -Key 'Reference' -Default $null) $cid)
        })
    }
    $observations = [System.Collections.Generic.List[object]]::new()
    foreach ($row in @(Get-TPObjectField -Item $raw -Key 'observations' -Default @())) {
        $cid = [string](Get-TPObjectField -Item $row -Key 'ControlId' -Default '')
        if ($cid -cnotmatch '\A[A-Z]{2,8}-\d+\.\d+\z') { throw "The AI readiness review catalog has an observation id that is not a control id: '$cid'." }
        if (-not $seen.Add($cid)) { throw "The AI readiness review catalog lists $cid twice." }
        if (-not $known.ContainsKey($cid)) { throw "The AI readiness review catalog names $cid, which is not in controls.json." }
        $observations.Add([ordered]@{ ControlId = $cid; Why = [string](Get-TPObjectField -Item $row -Key 'Why' -Default '') })
    }

    # The review definition: exactly the placed and observed controls, and
    # every raw-data key their collectors set. The test pins RawDataKeys to
    # Resolve-TPControlSelection; here each key must be a collector's key and
    # every control's own dependency must be among them.
    $defIds = @(@(Get-TPObjectField -Item $raw -Key 'Controls' -Default @()) | ForEach-Object { [string]$_ })
    $defSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($cid in $defIds) {
        if (-not $defSet.Add($cid)) { throw "The AI readiness review definition (Controls) lists $cid twice." }
        if (-not $seen.Contains($cid)) { throw "The AI readiness review definition (Controls) names $cid, which is neither placed nor observed." }
    }
    foreach ($cid in $seen) { if (-not $defSet.Contains($cid)) { throw "The AI readiness review catalog places $cid, which is not in the definition (Controls)." } }
    $collectorKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($c in @(Get-TPCollectorCatalog)) { foreach ($k in @($c.Keys)) { $null = $collectorKeys.Add([string]$k) } }
    $keySet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $rawKeys = @(@(Get-TPObjectField -Item $raw -Key 'RawDataKeys' -Default @()) | ForEach-Object { [string]$_ })
    foreach ($k in $rawKeys) {
        if (-not $keySet.Add($k)) { throw "The AI readiness review definition (RawDataKeys) lists $k twice." }
        if (-not $collectorKeys.Contains($k)) { throw "The AI readiness review definition (RawDataKeys) names $k, which no collector sets." }
    }
    # View-only keys: read for the per-account statuses only, never for a
    # control, so a missing one refuses nothing (it leaves those conditions
    # not assessed). Each must be a ViewOnly collector key and not in RawDataKeys.
    $viewOnlyAll = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Get-TPViewOnlyRawDataKeys), [System.StringComparer]::Ordinal)
    $viewKeys = @(@(Get-TPObjectField -Item $raw -Key 'ViewOnlyRawDataKeys' -Default @()) | ForEach-Object { [string]$_ })
    $viewSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($k in $viewKeys) {
        if (-not $viewSet.Add($k)) { throw "The AI readiness review definition (ViewOnlyRawDataKeys) lists $k twice." }
        if (-not $viewOnlyAll.Contains($k)) { throw "The AI readiness review definition (ViewOnlyRawDataKeys) names $k, which no view-only collector sets." }
        if ($keySet.Contains($k)) { throw "The AI readiness review definition lists $k in both RawDataKeys and ViewOnlyRawDataKeys." }
    }
    foreach ($cid in $defIds) {
        foreach ($d in @(Split-TPCollectorDependency ([string](Get-TPObjectField -Item $known[$cid] -Key 'CollectorDependency' -Default '')))) {
            if (-not $keySet.Contains($d)) { throw "The AI readiness review definition (RawDataKeys) leaves out $d, which $cid depends on." }
        }
    }

    $roles = Get-TPAiUseReviewRoles
    $organizational = [System.Collections.Generic.List[object]]::new()
    foreach ($row in @(Get-TPObjectField -Item $raw -Key 'organizational' -Default @())) {
        $suggested = @(@(Get-TPObjectField -Item $row -Key 'SuggestedRoles' -Default @()) | ForEach-Object { [string]$_ })
        foreach ($r in $suggested) { if ($r -cnotin $roles) { throw "The AI readiness review catalog suggests a role outside the fixed set: '$r'." } }
        $organizational.Add([ordered]@{
            Id             = [string](Get-TPObjectField -Item $row -Key 'Id' -Default '')
            Area           = [string](Get-TPObjectField -Item $row -Key 'Area' -Default '')
            Question       = [string](Get-TPObjectField -Item $row -Key 'Question' -Default '')
            EvidenceType   = [string](Get-TPObjectField -Item $row -Key 'EvidenceType' -Default '')
            SuggestedRoles = $suggested
            GeneralWording = [string](Get-TPObjectField -Item $row -Key 'GeneralWording' -Default '')
            HipaaWording   = [string](Get-TPObjectField -Item $row -Key 'HipaaWording' -Default '')
        })
    }
    if ($organizational.Count -eq 0) { throw 'The AI readiness review catalog has no organizational review areas.' }
    $facts = [System.Collections.Generic.List[object]]::new()
    foreach ($row in @(Get-TPObjectField -Item $raw -Key 'vendorFacts' -Default @())) {
        $id = [string](Get-TPObjectField -Item $row -Key 'Id' -Default '')
        $facts.Add([ordered]@{
            Id        = $id
            Statement = [string](Get-TPObjectField -Item $row -Key 'Statement' -Default '')
            Source    = (& $checkRef (Get-TPObjectField -Item $row -Key 'Source' -Default $null) "vendor fact '$id'")
        })
    }
    $retrieved = [string](Get-TPObjectField -Item $raw -Key 'vendorFactsRetrieved' -Default '')
    if ($retrieved -cnotmatch '\A\d{4}-\d{2}-\d{2}\z') { throw 'The AI readiness review catalog has no vendorFactsRetrieved date (yyyy-MM-dd).' }

    # Readiness: the reasons, the items this assessment never checks and the
    # sources. WHICH controls are listed in section 2 is the practice's
    # standard (tp-standards.json), not part of this catalog.
    $rd = Get-TPObjectField -Item $raw -Key 'readiness' -Default $null
    $reasons = [ordered]@{}
    $rr = Get-TPObjectField -Item $rd -Key 'blockerReasons' -Default $null
    if ($rr -is [System.Collections.IDictionary]) {
        foreach ($k in @($rr.Keys)) {
            if (-not $known.ContainsKey([string]$k)) { throw "The AI readiness review catalog gives a blocker reason for $k, which is not in controls.json." }
            $reasons[[string]$k] = [string]$rr[$k]
        }
    }
    $notChecked = [System.Collections.Generic.List[object]]::new()
    foreach ($row in @(Get-TPObjectField -Item $rd -Key 'notChecked' -Default @())) {
        $id = [string](Get-TPObjectField -Item $row -Key 'Id' -Default '')
        $notChecked.Add([ordered]@{
            Id = $id; Title = [string](Get-TPObjectField -Item $row -Key 'Title' -Default ''); Why = [string](Get-TPObjectField -Item $row -Key 'Why' -Default '')
            Reference = (& $checkRef (Get-TPObjectField -Item $row -Key 'Reference' -Default $null) "not-checked item '$id'")
        })
    }
    $rdSources = @(foreach ($row in @(Get-TPObjectField -Item $rd -Key 'sources' -Default @())) { & $checkRef $row 'a readiness source' })

    return [ordered]@{
        Definition           = [ordered]@{ Controls = $defIds; RawDataKeys = $rawKeys; ViewOnlyRawDataKeys = $viewKeys }
        Readiness            = [ordered]@{
            Basis          = [string](Get-TPObjectField -Item $rd -Key 'basis' -Default '')
            BlockerReasons = $reasons
            NotChecked     = $notChecked.ToArray()
            Sources        = $rdSources
        }
        Version              = $version
        VendorFactsRetrieved = $retrieved
        Relationships        = (Get-TPObjectField -Item $raw -Key 'relationships' -Default @{})
        Controls             = $controls.ToArray()
        Observations         = $observations.ToArray()
        Organizational       = $organizational.ToArray()
        VendorFacts          = $facts.ToArray()
        ControlsJsonTotal    = $known.Count
    }
}

# ── Facts reader ─────────────────────────────────────────────────────────────

function Read-TPAiUseFacts {
    <#
    .SYNOPSIS
        Reads the allowlisted aggregate facts the AI readiness review needs
        from a saved results file: the M365Copilot licensing measurements and
        read statuses, the Copilot Studio inventory counts and statuses, the
        subscribed SKUs (part numbers and service plan names), the Microsoft
        Secure Score as Microsoft reported it (points, maximum, each control
        score's category and points, and whether the read was complete), and
        for each raw-data key in RawDataKeys its coverage status, success flag,
        collection time and section statuses (names and closed-set states
        only), and whether the SharePoint shell's settings were read
        (Collected, NotConnected, Failed or Unknown, from the settings block
        and the run's SharePoint connection flag). Nothing else is
        materialized.
    .DESCRIPTION
        A JsonDocument is parsed once and only the named elements are turned
        into objects; the file is bounded by Get-TPRunRecordMaxBytes. Agent
        names, environment names and ids, error text and the tenant id are
        never read. Of the member accounts (AAD-Users) only the UPN, display
        name, enabled flag, user type, assigned SKU ids and department are read, and of
        the guests only their count. Throws a fixed sentence (never the content) when
        the file is too large, is not JSON or is not a results object.

        RawData is reached through one accessor that refuses any key outside
        -RawDataKeys (by default the catalog's): reading another key throws.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        # The raw-data keys the review may read; defaults to the catalog's RawDataKeys.
        [AllowEmptyCollection()] [string[]] $RawDataKeys,
        # View-only keys read for the per-account statuses only, outside the
        # presence and coverage accounting; defaults to the catalog's.
        [AllowEmptyCollection()] [string[]] $ViewOnlyRawDataKeys
    )
    Set-StrictMode -Version Latest
    if (-not $PSBoundParameters.ContainsKey('RawDataKeys')) { $RawDataKeys = @((Get-TPAiUseReviewCatalog).Definition.RawDataKeys) }
    if (-not $PSBoundParameters.ContainsKey('ViewOnlyRawDataKeys')) { $ViewOnlyRawDataKeys = @((Get-TPAiUseReviewCatalog).Definition.ViewOnlyRawDataKeys) }
    $allowedKeys = [System.Collections.Generic.HashSet[string]]::new([string[]]@(@($RawDataKeys) + @($ViewOnlyRawDataKeys)), [System.StringComparer]::Ordinal)
    $viewOnlyKeys = [System.Collections.Generic.HashSet[string]]::new([string[]]@($ViewOnlyRawDataKeys), [System.StringComparer]::Ordinal)

    $refusal = Get-TPResultsFileRefusal
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item -isnot [System.IO.FileInfo]) { throw $refusal.NotAFile }
    if ($item.Length -gt (Get-TPRunRecordMaxBytes)) { throw $refusal.TooLarge }

    $facts = [ordered]@{
        Available          = $false
        IsIncidentResponse = $false
        Copilot            = $null
        CopilotStudio      = $null
        SubscribedSkus     = $null
        Inventory          = $null
        Users              = $null
        MfaCoverage        = $null
        RawDataKeys        = @($RawDataKeys)
        Coverage           = [ordered]@{}
        RawDataSuccess     = [ordered]@{}
        RawDataPresent     = [ordered]@{}
        CollectedAt        = [ordered]@{}
        SectionStatus      = [ordered]@{}
        SharePointShell    = ''
    }
    $kinds = [System.Text.Json.JsonValueKind]
    $prop = {
        param([object] $el, [string] $name)
        # An absent element is $null; anything that is not an object has no properties.
        if ($null -eq $el -or $el -isnot [System.Text.Json.JsonElement] -or $el.ValueKind -ne $kinds::Object) { return $null }
        $out = [System.Text.Json.JsonElement]::new()
        if ($el.TryGetProperty($name, [ref]$out)) { return $out }
        return $null
    }
    $scalar = {
        param([object] $el)
        if ($null -eq $el) { return $null }
        switch ($el.ValueKind) {
            ($kinds::String) { return $el.GetString() }
            ($kinds::Number) { $d = 0.0; if ($el.TryGetDouble([ref]$d)) { return $d }; return $null }
            ($kinds::True)   { return $true }
            ($kinds::False)  { return $false }
            default          { return $null }
        }
    }
    $count = { param([object] $el) ConvertTo-TPAiUseCount (& $scalar $el) }
    $text  = { param([object] $el) $v = & $scalar $el; if ($v -is [string]) { $v } else { '' } }
    # The one closed set of section states; any other recorded value is unknown.
    $sectionStates = @(Get-TPSectionStatusName)

    $options = [System.Text.Json.JsonDocumentOptions]::new()
    $options.MaxDepth = 256
    $stream = [System.IO.File]::Open($item.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        try { $doc = [System.Text.Json.JsonDocument]::Parse($stream, $options) } catch { throw $refusal.NotJson }
        try {
            $root = $doc.RootElement
            if ($root.ValueKind -ne $kinds::Object) { throw $refusal.NotResults }
            if ($null -ne (& $prop $root 'DeepDives')) { $facts.IsIncidentResponse = $true; return $facts }
            $findings = & $prop $root 'Findings'
            if ($null -ne $findings -and $findings.ValueKind -eq $kinds::Array) {
                foreach ($f in $findings.EnumerateArray()) {
                    $cid = & $text (& $prop $f 'ControlId')
                    if ($cid -match '\A(EMAIL|SIGNIN)-') { $facts.IsIncidentResponse = $true; return $facts }
                }
            }
            $facts.Available = $true

            $coverage = & $prop $root 'Coverage'
            if ($null -ne $coverage -and $coverage.ValueKind -eq $kinds::Object) {
                foreach ($p in $coverage.EnumerateObject()) {
                    if (-not $allowedKeys.Contains([string]$p.Name) -or $viewOnlyKeys.Contains([string]$p.Name)) { continue }
                    $st = & $text (& $prop $p.Value 'Status')
                    if ($st -cin @('Collected', 'Partial', 'NotCollected', 'Failed', 'Skipped')) { $facts.Coverage[[string]$p.Name] = $st }
                }
            }
            $rawData = & $prop $root 'RawData'
            # The one way to RawData: a key outside RawDataKeys is never read.
            $readKey = {
                param([string] $key)
                if (-not $allowedKeys.Contains($key)) { throw "The AI readiness review read $key, which is outside RawDataKeys." }
                if ($null -eq $rawData -or $rawData.ValueKind -ne $kinds::Object) { return $null }
                return (& $prop $rawData $key)
            }
            if ($null -ne $rawData -and $rawData.ValueKind -eq $kinds::Object) {
                foreach ($k in @($RawDataKeys)) {
                    $env = & $readKey $k
                    if ($null -eq $env) { continue }
                    $facts.RawDataPresent[$k] = $true
                    $s = & $scalar (& $prop $env 'Success')
                    $facts.RawDataSuccess[$k] = ($s -is [bool] -and $s)
                    $at = ConvertTo-TPUtcDateTime (& $text (& $prop $env 'CollectedAt'))
                    $facts.CollectedAt[$k] = $(if ($null -ne $at) { $at.ToString('o', [cultureinfo]::InvariantCulture) } else { '' })
                    # Section names and closed-set states only; an absent block is
                    # recorded as none (treated as collected, honesty principle 1).
                    $secs = [ordered]@{}
                    $ssk = & $prop (& $prop $env 'Data') 'SectionStatus'
                    if ($null -ne $ssk -and $ssk.ValueKind -eq $kinds::Object) {
                        foreach ($p in $ssk.EnumerateObject()) {
                            $v = & $text $p.Value
                            if ([string]$p.Name -cmatch '\A[A-Za-z][A-Za-z0-9]{0,63}\z' -and $v -cin $sectionStates) { $secs[[string]$p.Name] = $v }
                        }
                    }
                    $facts.SectionStatus[$k] = $secs
                }

                # The SharePoint shell (Get-SPOTenant): its settings block when it
                # read, else the run's SharePoint connection flag says whether the
                # shell connected. Nothing else under Connections is read.
                $spo = & $readKey 'SharePoint'
                if ($null -ne $spo) {
                    $shell = & $prop (& $prop $spo 'Data') 'TenantSettingsSPO'
                    $connected = & $scalar (& $prop (& $prop $root 'Connections') 'SharePoint')
                    $facts.SharePointShell = if ($null -ne $shell -and $shell.ValueKind -eq $kinds::Object) { 'Collected' }
                                             elseif ($connected -is [bool] -and -not $connected) { 'NotConnected' }
                                             elseif ($connected -is [bool]) { 'Failed' }
                                             else { 'Unknown' }
                }

                # Subscribed SKUs: part number and service plan names only.
                $inv = & $readKey 'AAD-Inventory'
                $skus = $null
                if ($null -ne $inv) { $skus = & $prop (& $prop $inv 'Data') 'SubscribedSkus' }
                if ($null -ne $skus -and $skus.ValueKind -eq $kinds::Array) {
                    $rows = [System.Collections.Generic.List[object]]::new()
                    foreach ($s in $skus.EnumerateArray()) {
                        $plans = [System.Collections.Generic.List[string]]::new()
                        $sp = & $prop $s 'ServicePlans'
                        if ($null -ne $sp -and $sp.ValueKind -eq $kinds::Array) {
                            foreach ($x in $sp.EnumerateArray()) { $n = & $text $x; if ($n) { $plans.Add($n) } }
                        }
                        $rows.Add([ordered]@{
                            SkuPartNumber = (& $text (& $prop $s 'SkuPartNumber'))
                            SkuId         = ([string](& $text (& $prop $s 'SkuId'))).ToLowerInvariant()
                            ServicePlans  = $plans.ToArray()
                            ConsumedUnits = (& $count (& $prop $s 'ConsumedUnits'))
                            PrepaidUnits  = (& $count (& $prop $s 'PrepaidUnits'))
                        })
                    }
                    $facts.SubscribedSkus = $rows.ToArray()
                }

                # Read statuses of the license list and of Secure Score, and Secure
                # Score as Microsoft reported it: points, maximum, and each control
                # score's category (from Microsoft's fixed set, else Other) and points.
                # The peer averages and the percentage are not read: the review never
                # compares the score.
                if ($null -ne $inv) {
                    $invData = & $prop $inv 'Data'
                    $iss = & $prop $invData 'SectionStatus'
                    $statusOf = { param([string] $k) $v = & $text (& $prop $iss $k); if ($v -cin $sectionStates) { $v } else { '' } }
                    $secure = $null
                    $ssEl = & $prop $invData 'SecureScore'
                    if ($null -ne $ssEl -and $ssEl.ValueKind -eq $kinds::Object) {
                        $cur = & $scalar (& $prop $ssEl 'CurrentScore')
                        $max = & $scalar (& $prop $ssEl 'MaxScore')
                        $marker = & $scalar (& $prop $ssEl 'ControlScoresComplete')
                        $scores = [System.Collections.Generic.List[object]]::new()
                        $cs = & $prop $ssEl 'ControlScores'
                        if ($null -ne $cs -and $cs.ValueKind -eq $kinds::Array) {
                            foreach ($x in $cs.EnumerateArray()) {
                                $cat = & $text (& $prop $x 'ControlCategory')
                                $pts = & $scalar (& $prop $x 'Score')
                                $scores.Add([ordered]@{
                                    Category = $(if ($cat -cin @('Identity', 'Data', 'Device', 'Apps', 'Infrastructure')) { $cat } else { 'Other' })
                                    Points   = $(if ($pts -is [double]) { $pts } else { $null })
                                })
                            }
                        }
                        $secure = [ordered]@{
                            Reported              = $(if ($cur -is [double]) { $cur } else { $null })
                            Maximum               = $(if ($max -is [double]) { $max } else { $null })
                            CreatedDate           = $(if ($null -ne (ConvertTo-TPUtcDateTime (& $text (& $prop $ssEl 'CreatedDate')))) { (ConvertTo-TPUtcDateTime (& $text (& $prop $ssEl 'CreatedDate'))).ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { '' })
                            ControlScoresComplete = ($marker -is [bool] -and $marker)
                            ControlScores         = $scores.ToArray()
                        }
                    }
                    # Guests: the count only, never a name or an address.
                    $guestEl = & $prop $invData 'GuestUsers'
                    $facts.Inventory = [ordered]@{
                        SubscribedSkusStatus = (& $statusOf 'SubscribedSkus')
                        SecureScoreStatus    = (& $statusOf 'SecureScore')
                        SecureScore          = $secure
                        GuestUsersStatus     = (& $statusOf 'GuestUsers')
                        GuestCount           = $(if ($null -ne $guestEl -and $guestEl.ValueKind -eq $kinds::Array) { $guestEl.GetArrayLength() } else { $null })
                    }
                }

                # Member accounts (AAD-Users): UPN, display name, the tri-state
                # enabled flag, the user type, the assigned SKU ids and the department, nothing
                # else (SECURITY.md, documented exception). AccountEnabled and
                # AssignedSkuIds not present are unknown ($null), never false or
                # unlicensed.
                $usersKey = & $readKey 'AAD-Users'
                if ($null -ne $usersKey) {
                    $ud = & $prop $usersKey 'Data'
                    $uss = & $prop $ud 'SectionStatus'
                    $uStatus = & $text (& $prop $uss 'Users')
                    $ul = & $prop $ud 'Users'
                    $urows = $null
                    if ($null -ne $ul -and $ul.ValueKind -eq $kinds::Array) {
                        $list = [System.Collections.Generic.List[object]]::new()
                        foreach ($u in $ul.EnumerateArray()) {
                            $en = & $scalar (& $prop $u 'AccountEnabled')
                            $skuEl = & $prop $u 'AssignedSkuIds'
                            $ids = $null
                            if ($null -ne $skuEl -and $skuEl.ValueKind -eq $kinds::Array) {
                                $ids = @(foreach ($x in $skuEl.EnumerateArray()) { $t = & $text $x; if ($t) { $t.ToLowerInvariant() } })
                            }
                            $dept = & $text (& $prop $u 'Department')
                            $list.Add([ordered]@{
                                UserPrincipalName = (& $text (& $prop $u 'UserPrincipalName'))
                                DisplayName       = (& $text (& $prop $u 'DisplayName'))
                                AccountEnabled    = $(if ($en -is [bool]) { $en } else { $null })
                                UserType          = (& $text (& $prop $u 'UserType'))
                                AssignedSkuIds    = $ids
                                Department        = $(if ([string]::IsNullOrWhiteSpace($dept)) { $null } else { $dept.Trim() })
                            })
                        }
                        $urows = $list.ToArray()
                    }
                    $facts.Users = [ordered]@{
                        Status = $(if ($uStatus -cin $sectionStates) { $uStatus } elseif ($null -ne $urows) { 'Collected' } else { '' })
                        Rows   = $urows
                    }
                }

                # AAD-MfaCoverage (view-only): each account's closed outcome,
                # allowlisted. Absent: MfaCoverage stays $null and the MFA
                # condition is not judged; nothing is refused.
                $mc = if ($viewOnlyKeys.Contains('AAD-MfaCoverage')) { & $readKey 'AAD-MfaCoverage' } else { $null }
                if ($null -ne $mc) {
                    $md = & $prop $mc 'Data'
                    $ok = & $scalar (& $prop $mc 'Success')
                    $secs = [ordered]@{}
                    $ss = & $prop $md 'SectionStatus'
                    foreach ($k in 'ConditionalAccess', 'Groups', 'Roles', 'SecurityDefaults', 'PerUserMfa') {
                        $v = & $text (& $prop $ss $k)
                        if ($v -cin $sectionStates) { $secs[$k] = $v }
                    }
                    $byUpn = [ordered]@{}
                    $bu = & $prop $md 'ByUpn'
                    if ($null -ne $bu -and $bu.ValueKind -eq $kinds::Object) {
                        foreach ($p in $bu.EnumerateObject()) {
                            $st = & $text (& $prop $p.Value 'Status')
                            if ($st -cnotin @('Meets', 'DoesNotMeet', 'NotAssessed')) { continue }
                            $note = & $text (& $prop $p.Value 'Note')
                            if ($note.Length -gt 400) { $note = $note.Substring(0, 400) }
                            $byUpn[([string]$p.Name).ToLowerInvariant()] = [ordered]@{
                                Status = $st
                                Reason = (& $text (& $prop $p.Value 'Reason'))
                                Basis  = (& $text (& $prop $p.Value 'Basis'))
                                Note   = $note
                            }
                        }
                    }
                    $facts.MfaCoverage = [ordered]@{ Success = ($ok -is [bool] -and $ok); SectionStatus = $secs; ByUpn = $byUpn }
                }

                # M365Copilot: the envelope Get-TPCopilotLicensingState reads, allowlisted.
                $cp = & $readKey 'M365Copilot'
                if ($null -ne $cp) {
                    $d = & $prop $cp 'Data'
                    $success = & $scalar (& $prop $cp 'Success')
                    $env = [ordered]@{ Success = ($success -is [bool] -and $success); Data = [ordered]@{} }
                    $ss = & $prop $d 'SectionStatus'
                    if ($null -ne $ss -and $ss.ValueKind -eq $kinds::Object) {
                        $env.Data['SectionStatus'] = [ordered]@{}
                        foreach ($k in 'Licensing', 'Users') {
                            $v = & $text (& $prop $ss $k)
                            if ($v -cin $sectionStates) { $env.Data.SectionStatus[$k] = $v }
                        }
                    }
                    $lm = & $prop $d 'LicensingMeasurements'
                    if ($null -ne $lm -and $lm.ValueKind -eq $kinds::Object) {
                        $env.Data['LicensingMeasurements'] = [ordered]@{}
                        foreach ($k in 'RecognizedSkuCount', 'PurchasedSeats', 'SkuConsumedUnits', 'EnabledMembers', 'AssignedUsers', 'AssignedEnabledMembers') {
                            $m = & $prop $lm $k
                            if ($null -eq $m) { continue }
                            $comp = & $text (& $prop $m 'Completeness')
                            $env.Data.LicensingMeasurements[$k] = [ordered]@{
                                Value        = (& $count (& $prop $m 'Value'))
                                Completeness = $(if ($comp -cin @('Complete', 'Incomplete', 'NotRead')) { $comp } else { 'NotRead' })
                            }
                        }
                    }
                    $ue = & $prop $d 'UserEnumeration'
                    if ($null -ne $ue -and $ue.ValueKind -eq $kinds::Object) {
                        $stop = & $text (& $prop $ue 'StopReason')
                        $env.Data['UserEnumeration'] = [ordered]@{
                            StopReason            = $(if ($stop -cin @('Complete', 'PageCap', 'RepeatedNextLink', 'Failed', 'NotRun')) { $stop } else { 'Unknown' })
                            PagesRead             = (& $count (& $prop $ue 'PagesRead'))
                            DistinctAccounts      = (& $count (& $prop $ue 'DistinctAccounts'))
                            DuplicateRows         = (& $count (& $prop $ue 'DuplicateRows'))
                            RowsWithoutId         = (& $count (& $prop $ue 'RowsWithoutId'))
                            AccountEnabledUnknown = (& $count (& $prop $ue 'AccountEnabledUnknown'))
                        }
                    }
                    # The older compatibility counts are not read (the view's contract);
                    # an older file therefore reads as unknown unless its SKU rows carry
                    # consumed seats. A row's id is reduced to whether it was present.
                    $ls = & $prop $d 'LicensedSkus'
                    if ($null -ne $ls -and $ls.ValueKind -eq $kinds::Array) {
                        $rows = [System.Collections.Generic.List[object]]::new()
                        foreach ($r in $ls.EnumerateArray()) {
                            if ($r.ValueKind -ne $kinds::Object) { $rows.Add('row'); continue }
                            $hasId = -not [string]::IsNullOrWhiteSpace((& $text (& $prop $r 'SkuId')))
                            $rows.Add([ordered]@{
                                SkuId         = $(if ($hasId) { 'present' } else { '' })
                                SkuPartNumber = (& $text (& $prop $r 'SkuPartNumber'))
                                PrepaidUnits  = (& $count (& $prop $r 'PrepaidUnits'))
                                ConsumedUnits = (& $count (& $prop $r 'ConsumedUnits'))
                            })
                        }
                        $env.Data['LicensedSkus'] = $rows.ToArray()
                    }
                    $facts.Copilot = $env
                }

                # Copilot Studio: statuses and counts per environment, never names or ids.
                $cs = & $readKey 'CopilotStudio'
                if ($null -ne $cs) {
                    $d = & $prop $cs 'Data'
                    $success = & $scalar (& $prop $cs 'Success')
                    $listStatus = & $text (& $prop (& $prop $d 'SectionStatus') 'Environments')
                    if ($listStatus -cnotin @('Collected', 'Failed', 'NotRun')) { $listStatus = 'NotRecorded' }
                    $envs = [System.Collections.Generic.List[object]]::new()
                    $list = & $prop $d 'Environments'
                    if ($null -ne $list -and $list.ValueKind -eq $kinds::Array) {
                        foreach ($e in $list.EnumerateArray()) {
                            $hasDv = & $scalar (& $prop $e 'HasDataverse')
                            $ast = & $text (& $prop $e 'AgentsStatus')
                            $envs.Add([ordered]@{
                                HasDataverse      = ($hasDv -is [bool] -and $hasDv)
                                AgentsStatus      = $(if ($ast -cin $sectionStates) { $ast } else { 'Unknown' })
                                AgentCount        = (& $count (& $prop $e 'AgentCount'))
                                ManagedAgentCount = (& $count (& $prop $e 'ManagedAgentCount'))
                            })
                        }
                    }
                    $facts.CopilotStudio = [ordered]@{
                        Success         = ($success -is [bool] -and $success)
                        ListStatus      = $listStatus
                        Environments    = $envs.ToArray()
                        MaxEnvironments = (& $count (& $prop (& $prop $d 'Limits') 'MaxEnvironments'))
                    }
                }
            }
        } finally { $doc.Dispose() }
    } finally { $stream.Dispose() }
    return $facts
}

# ── Offline scope (the thin composition of the public functions) ────────────

function Get-TPAiUseReviewScope {
    <#
    .SYNOPSIS
        The scope classification of a saved results file, as -FromResults
        would compute it: every finding (replayed through Select-TPReplayedFinding),
        the recorded coverage and the raw inventory, through Get-TPAssessmentScope.
        Returns bucket names per control id only; nothing from the file is kept.
        Only the raw-data keys in RawDataKeys (by default the catalog's) are
        passed on, so the classification reads nothing else.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [AllowEmptyCollection()] [string[]] $RawDataKeys
    )
    Set-StrictMode -Version Latest
    if (-not $PSBoundParameters.ContainsKey('RawDataKeys')) { $RawDataKeys = @((Get-TPAiUseReviewCatalog).Definition.RawDataKeys) }

    $refusal = Get-TPResultsFileRefusal
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item -isnot [System.IO.FileInfo]) { throw $refusal.NotAFile }
    if ($item.Length -gt (Get-TPRunRecordMaxBytes)) { throw $refusal.TooLarge }
    $full = Get-Content -LiteralPath $item.FullName -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable -Depth 64 -ErrorAction Stop
    if ($full -isnot [System.Collections.IDictionary]) { throw $refusal.NotResults }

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
    $fileRaw = Get-TPObjectField -Item $full -Key 'RawData' -Default $null
    $rawData = @{}
    foreach ($k in @($RawDataKeys)) {
        $v = Get-TPObjectField -Item $fileRaw -Key $k -Default $null
        if ($null -ne $v) { $rawData[$k] = $v }
    }
    $meta = Get-TPObjectField -Item $full -Key 'Metadata' -Default $null
    $quick = [bool](Get-TPObjectField -Item $meta -Key 'QuickScan' -Default $false)
    $scope = Get-TPAssessmentScope -Findings $findings -Coverage $coverage -RawData $rawData -QuickScan:$quick

    $buckets = [ordered]@{}
    foreach ($name in @('LicenceBlocked', 'CollectionIncomplete', 'NoProgrammaticCheck', 'ThirdPartyAttested', 'StandardNotApproved', 'NotApplicableToTenant', 'NotEvaluatedThisMode', 'NotSelected', 'SkippedByOperator', 'NoResult')) {
        foreach ($row in @(Get-TPObjectField -Item $scope -Key $name -Default @())) {
            $cid = [string](Get-TPObjectField -Item $row -Key 'ControlId' -Default '')
            if ($cid -and -not $buckets.Contains($cid)) { $buckets[$cid] = $name }
        }
    }
    return [ordered]@{
        Buckets         = $buckets
        DroppedFindings = @($dropped).Count
        RunScope        = (Get-TPRunScope -Metadata $meta)
    }
}

# ── Model ────────────────────────────────────────────────────────────────────

# The thirteen sections, in their fixed order.
function Get-TPAiReadinessSectionDefinitions {
    [CmdletBinding()]
    param()
    @(
        [ordered]@{ Number = 1;  Id = 'summary';                  Title = 'Summary' }
        [ordered]@{ Number = 2;  Id = 'fix-before-rollout';       Title = 'Fix before any rollout' }
        [ordered]@{ Number = 3;  Id = 'who-meets';                Title = 'Who meets the client''s conditions' }
        [ordered]@{ Number = 4;  Id = 'copilot-licensing';        Title = 'Copilot licensing' }
        [ordered]@{ Number = 5;  Id = 'data-exposure';            Title = 'Data exposure' }
        [ordered]@{ Number = 6;  Id = 'third-party-ai';           Title = 'Third-party AI apps' }
        [ordered]@{ Number = 7;  Id = 'agents';                   Title = 'Agents built in the tenant' }
        [ordered]@{ Number = 8;  Id = 'adoption';                 Title = 'Adoption' }
        [ordered]@{ Number = 9;  Id = 'tenant-controls';          Title = 'Tenant controls that bear on AI' }
        [ordered]@{ Number = 10; Id = 'organizational-decisions'; Title = 'Organizational decisions' }
        [ordered]@{ Number = 11; Id = 'next-steps';               Title = 'Next steps' }
        [ordered]@{ Number = 12; Id = 'appendix-a';               Title = 'Appendix A: users by status' }
        [ordered]@{ Number = 13; Id = 'appendix-b';               Title = 'Appendix B: what this review did not read' }
    )
}

function Get-TPAiReadinessReview {
    <#
    .SYNOPSIS
        The AI readiness review model: thirteen sections over one saved results
        file, or a refusal naming what the file is missing. A view: no finding,
        no score, no tenant contact.
    .DESCRIPTION
        -ResultsPath reads the file through the three bounded readers
        (Read-TPAiUseFacts, Read-TPRunRecord, Get-TPAiUseReviewScope); a file
        too large, not JSON or not a results object is refused with a fixed
        sentence. The parts parameter set takes what those readers return.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Path')] [string] $ResultsPath,
        [Parameter(Mandatory, ParameterSetName = 'Parts')] [AllowEmptyCollection()] [object[]] $Findings,
        [Parameter(ParameterSetName = 'Parts')] [AllowNull()] [object] $Metadata,
        [Parameter(ParameterSetName = 'Parts')] [AllowNull()] [object] $Facts,
        [Parameter(ParameterSetName = 'Parts')] [AllowNull()] [object] $ScopeBuckets,
        [AllowNull()] [object] $LicenseProfile,
        [AllowEmptyString()] [string] $ClientName = '',
        [AllowEmptyString()] [string] $PreparedBy = '',
        [switch] $Hipaa,
        [AllowEmptyString()] [string] $ConfigPath = '',
        # The standards file (Config/tp-standards.json by default) whose
        # CopilotReadinessBlockers section 2 lists.
        [AllowEmptyString()] [string] $StandardsPath = '',
        # A list supplied for this run, in place of the standards file's: it is
        # this run's gate, recorded as GateState 'Supplied' and shown as
        # supplied, never as approved (it has no approval record). Tests use it.
        [AllowNull()] [AllowEmptyCollection()] [string[]] $BlockerControlIds,
        # The client's readiness rules, as Get-TPAiReadinessRules returns them.
        # A refused (invalid) file refuses the review: it is never partly applied.
        [AllowNull()] [object] $Rules
    )
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $refuse = {
        param([string] $code, [string] $note, [string[]] $ids = @(), [string[]] $keys = @())
        [ordered]@{ Available = $false; Refused = $true; RefusalReason = $code; Note = $note; Missing = [ordered]@{ ControlIds = @($ids); RawDataKeys = @($keys) } }
    }
    $catalog = Get-TPAiUseReviewCatalog -ConfigPath $ConfigPath
    $rulesOn = ($null -ne $Rules -and [bool]$Rules['Available'])
    if ($rulesOn -and -not [bool]$Rules['Valid']) {
        return (& $refuse 'InvalidRules' 'The readiness rules file was refused; check it with -ValidateOnly.')
    }

    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        # Fixed sentences only (Get-TPResultsFileRefusal): an exception's own
        # text, which can name a path, never reaches the model.
        $refusal = Get-TPResultsFileRefusal
        $unreadable = 'The results file could not be read as an assessment results file.'
        try {
            $f = Read-TPAiUseFacts -Path $ResultsPath -RawDataKeys @($catalog.Definition.RawDataKeys)
        } catch {
            $m = [string]$_.Exception.Message
            $reason = ''
            foreach ($k in @($refusal.Keys)) { if ($refusal[$k] -ceq $m) { $reason = [string]$k } }
            # TooLarge and NotJson keep their own code; a path that is not a
            # file, a file that is not results and anything else is NotResults.
            $code = if ($reason -cin @('TooLarge', 'NotJson')) { $reason } else { 'NotResults' }
            return (& $refuse $code $(if ($reason) { $m } else { $unreadable }))
        }
        if ([bool]$f.IsIncidentResponse) { return (& $refuse 'IncidentResponse' 'That file is an incident-response output, not an assessment. The AI readiness review is written from an assessment results file.') }
        try {
            $run = Read-TPRunRecord -Path $ResultsPath
            $sc = Get-TPAiUseReviewScope -Path $ResultsPath -RawDataKeys @($catalog.Definition.RawDataKeys)
        } catch { return (& $refuse 'NotResults' $unreadable) }
        $pass = @{}
        foreach ($k in 'LicenseProfile', 'ClientName', 'PreparedBy', 'Hipaa', 'ConfigPath', 'StandardsPath', 'BlockerControlIds', 'Rules') {
            if ($PSBoundParameters.ContainsKey($k)) { $pass[$k] = $PSBoundParameters[$k] }
        }
        return (Get-TPAiReadinessReview -Findings @($run.Findings) -Metadata $run.Metadata -Facts $f -ScopeBuckets $sc.Buckets @pass)
    }

    # ── Acceptance (settled gap 8) ───────────────────────────────────────────
    if ($null -ne $Facts -and [bool](Get-TPObjectField -Item $Facts -Key 'IsIncidentResponse' -Default $false)) {
        return (& $refuse 'IncidentResponse' 'That file is an incident-response output, not an assessment. The AI readiness review is written from an assessment results file.')
    }
    $defIds = @($catalog.Definition.Controls)
    $defKeys = @($catalog.Definition.RawDataKeys)
    # The keys the file's RawData holds (Read-TPAiUseFacts records them): a key
    # the selection declares but the file does not hold was not read (settled
    # gap 8). No facts means none is recorded as held.
    $heldBlock = Get-TPObjectField -Item $Facts -Key 'RawDataPresent' -Default $null
    $heldKeys = @($defKeys | Where-Object { [bool](Get-TPObjectField -Item $heldBlock -Key $_ -Default $false) })
    $selection = Get-TPRunSelectionCoverage -Metadata $Metadata -ControlIds $defIds -RawDataKeys $defKeys -PresentRawDataKeys $heldKeys
    $runScope = [string]$selection.RunScope
    # A quick scan, partial or not: its flag, not a second run-kind decision.
    if ([bool]$selection.QuickScan) {
        return (& $refuse 'QuickScan' 'The AI readiness review is not written from a quick scan (-Quick evaluates Critical and High controls only). Run a full assessment, or a partial run that selects every review control.')
    }
    if (-not $selection.Covers) {
        $list = { param([string[]] $xs) $shown = @($xs | Select-Object -First 12); ($shown -join ', ') + $(if (@($xs).Count -gt 12) { " and $(@($xs).Count - 12) more" } else { '' }) }
        $parts = @()
        if (@($selection.MissingControlIds).Count) { $parts += "did not select $(@($selection.MissingControlIds).Count) review control(s) ($(& $list @($selection.MissingControlIds)))" }
        if (@($selection.MissingRawDataKeys).Count) { $parts += "did not read $(@($selection.MissingRawDataKeys).Count) raw-data key(s) the review needs ($(& $list @($selection.MissingRawDataKeys)))" }
        return (& $refuse 'PartialNotCovering' "The AI readiness review is not written from this partial run: it $($parts -join ' and '). Run a full assessment, or a partial run that selects every review control." @($selection.MissingControlIds) @($selection.MissingRawDataKeys))
    }

    $vocab = Get-TPAiReadinessEvidence
    $names = Get-TPAiUseReviewGroupNames
    $defs = @{}
    foreach ($c in @(Get-TPControlDefinitions)) { $defs[[string](Get-TPObjectField -Item $c -Key 'ControlId' -Default '')] = $c }
    $sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Informational = 4 }
    $impactCatalog = try { Get-TPOperationalImpactCatalog } catch { $null }
    $inv = Get-TPObjectField -Item $Facts -Key 'Inventory' -Default $null
    $time = ConvertTo-TPUtcDateTime (Get-TPObjectField -Item $Metadata -Key 'AssessmentTime' -Default $null)
    $timeIso = if ($null -ne $time) { $time.ToString('o', [cultureinfo]::InvariantCulture) } else { '' }

    # ── Reads: the state of each raw-data key the review reads ───────────────
    $skipFlagOf = @{}
    foreach ($row in @(Get-TPWorkloadSkipMap)) { foreach ($k in @($row.Keys)) { $skipFlagOf[[string]$k] = '-' + [string]$row.Flag } }
    $coverage = Get-TPObjectField -Item $Facts -Key 'Coverage' -Default $null
    $rawOk = Get-TPObjectField -Item $Facts -Key 'RawDataSuccess' -Default $null
    $present = Get-TPObjectField -Item $Facts -Key 'RawDataPresent' -Default $null
    $collectedAt = Get-TPObjectField -Item $Facts -Key 'CollectedAt' -Default $null
    # Skipped (a -Skip flag removed it), Absent (not in the file), Failed,
    # Partial (some of its sections were not read) or Collected.
    $keyState = {
        param([string] $k)
        $c = [string](Get-TPObjectField -Item $coverage -Key $k -Default '')
        if ($c -eq 'Skipped') { return 'Skipped' }
        if (-not [bool](Get-TPObjectField -Item $present -Key $k -Default $false)) { if ($c -in @('Failed', 'NotCollected')) { return 'Failed' } return 'Absent' }
        $ok = Get-TPObjectField -Item $rawOk -Key $k -Default $null
        if (($ok -is [bool] -and -not $ok) -or $c -in @('Failed', 'NotCollected')) { return 'Failed' }
        if ($c -eq 'Partial') { return 'Partial' }
        return 'Collected'
    }
    $statusOfState = @{ Collected = 'Collected'; Partial = 'Partial'; Failed = 'Failed'; Skipped = 'NotRun'; Absent = 'NotRun' }
    $readLine = { param([string] $k) [ordered]@{ Label = [string]$vocab.ReadLabels[$k]; Status = $statusOfState[(& $keyState $k)] } }
    $basedOnKey = { param([string] $k) [ordered]@{ Label = [string]$vocab.ReadLabels[$k]; CollectedAt = [string](Get-TPObjectField -Item $collectedAt -Key $k -Default '') } }
    # Why a read is missing, as a gap: the -Skip flag, else the permission or role.
    $readGap = {
        param([string] $k, [string] $subject)
        $st = & $keyState $k
        if ($st -eq 'Skipped' -and $skipFlagOf.ContainsKey($k)) { return (Get-TPAiReadinessEvidence -Gap NotRead -Subject $subject -SkipFlag $skipFlagOf[$k]) }
        return (Get-TPAiReadinessEvidence -Gap NotRead -Subject $subject -Fix ([string]$vocab.ReadFixes[$k]))
    }

    # ── Licensing: the recorded SKUs, read through Get-TPLicenseProfileFromRawData, the one
    # reading of a saved run's licensing: unknown unless the run's AAD-Inventory read
    # succeeded (RawDataSuccess) and its SubscribedSkus section was not Failed or NotRun ──
    $skus = @(Get-TPObjectField -Item $Facts -Key 'SubscribedSkus' -Default @())
    $skuStatus = [string](Get-TPObjectField -Item $inv -Key 'SubscribedSkusStatus' -Default '')
    if (-not $PSBoundParameters.ContainsKey('LicenseProfile') -or $null -eq $LicenseProfile) {
        $invOk = (Get-TPObjectField -Item $rawOk -Key 'AAD-Inventory' -Default $null) -eq $true
        $LicenseProfile = if ($skuStatus -in @('Failed', 'NotRun')) { $null } else { Get-TPLicenseProfileFromRawData -RawData @{ 'AAD-Inventory' = @{ Success = $invOk; Data = @{ SubscribedSkus = $skus } } } }
    }
    $licenseRead = [bool](Get-TPObjectField -Item $LicenseProfile -Key 'HasLicenseData' -Default $false)
    $entitlement = { param([string] $req, [string] $label)
        $status = if (-not $licenseRead) { 'NotRead' } elseif ([bool](Test-TPLicenseRequirementMet -LicenseRequirement $req -LicenseProfile $LicenseProfile)) { 'Detected' } else { 'NotDetected' }
        [ordered]@{ Requirement = $req; Label = $label; Status = $status; Display = $(switch ($status) { 'Detected' { 'Detected in the subscribed SKUs' } 'NotDetected' { 'Not detected in the subscribed SKUs' } default { 'Licensing was not read in this assessment' } }) }
    }

    # ── Findings: the replay rule, then one worst-state finding per control ───
    $dropped = @()
    $kept = @(Select-TPReplayedFinding -Findings $Findings -Dropped ([ref]$dropped))
    # No link grouping here: Get-TPScoringFindings folds linked controls under
    # the group's primary id for the score, which would leave a review control
    # such as DEF-4.2 reading as "no finding".
    $worst = Get-TPControlWorstFindings -Findings $kept
    $byControl = @{}
    foreach ($k in @($worst.Keys)) { $byControl[[string]$k] = $worst[$k] }
    $buckets = if ($null -ne $ScopeBuckets) { $ScopeBuckets } else { @{} }
    $bucketOf = { param([string] $cid) [string](Get-TPObjectField -Item $buckets -Key $cid -Default '') }

    $groups = [ordered]@{}
    foreach ($k in $names.Keys) { $groups[$k] = [System.Collections.Generic.List[object]]::new() }
    $place = {
        param([object] $entry, [bool] $addToGroup = $true)
        $cid = [string]$entry.ControlId
        $def = $defs[$cid]
        $f = $byControl[$cid]
        $state = if ($null -ne $f) { [string](Get-TPObjectField -Item $f -Key 'State' -Default '') } else { '' }
        $deps = @(Split-TPCollectorDependency ([string](Get-TPObjectField -Item $def -Key 'CollectorDependency' -Default '')))
        # A control can depend on several collectors: the worst read stands.
        $rank = @{ Failed = 4; Skipped = 3; NotCollected = 2; Partial = 1; Collected = 0 }
        $cov = ''
        foreach ($d in $deps) {
            $c = [string](Get-TPObjectField -Item $coverage -Key $d -Default '')
            $ok = Get-TPObjectField -Item $rawOk -Key $d -Default $null
            if ($ok -is [bool] -and -not $ok) { $c = 'Failed' }
            if ($c -and (-not $cov -or $rank[$c] -gt $rank[$cov])) { $cov = $c }
        }
        $bucket = & $bucketOf $cid
        $group = 'NotVerified'; $reason = 'NotAssessed'
        switch ($state) {
            ''          { $reason = switch ($bucket) { 'NotSelected' { 'NotSelected' } 'NotEvaluatedThisMode' { 'NotEvaluatedThisMode' } default { 'NoFinding' } } }
            'Satisfied' { if ($cov -cin @('Failed', 'Skipped', 'NotCollected')) { $reason = 'EvidenceConflict' } else { $group = 'Verified'; $reason = 'Satisfied' } }
            'Gap'       { $group = 'Attention'; $reason = 'Shortfall' }
            'Partial'   { $group = 'Attention'; $reason = 'Shortfall' }
            'Error'     { $reason = 'CheckErrored' }
            default     {
                $reason = switch ($bucket) {
                    'ThirdPartyAttested'    { $group = 'Attested'; 'ThirdPartyDeclared' }
                    'LicenceBlocked'        { 'LicenseNotHeld' }
                    'CollectionIncomplete'  { 'NotCollected' }
                    'NoProgrammaticCheck'   { 'ManualReview' }
                    'SkippedByOperator'     { 'SkippedByOperator' }
                    'NotApplicableToTenant' { 'NotApplicableToTenant' }
                    'StandardNotApproved'   { 'StandardNotApproved' }
                    default                 { 'NotAssessed' }
                }
            }
        }
        $title = [string](Get-TPObjectField -Item $def -Key 'Title' -Default $cid)
        $licReq = [string](Get-TPObjectField -Item $def -Key 'LicenseRequirement' -Default '')
        # Standing and wording. A verdict carries its fixed sentence; a control
        # with no verdict carries one of the three gap phrases.
        $standing = switch ($group) { 'Verified' { 'InPlace' } 'Attention' { 'Shortfall' } default { 'NotAssessed' } }
        $gap = $null
        $text = ''
        # A code from the closed reason set when a read the control depends on
        # failed or stopped at its limit; '' otherwise.
        $readCode = ''
        switch ($reason) {
            'Satisfied'             { $text = [string]$vocab.ControlReasons.Satisfied.Text }
            'Shortfall'             { $text = [string]$(if ($state -eq 'Partial') { $vocab.ControlReasons.ShortfallPartial.Text } else { $vocab.ControlReasons.Shortfall.Text }) }
            'ThirdPartyDeclared'    { $text = [string]$vocab.ControlReasons.ThirdPartyDeclared.Text }
            'NotApplicableToTenant' { $text = [string]$vocab.ControlReasons.NotApplicableToTenant.Text }
            'LicenseNotHeld' {
                $gap = if ($licenseRead) { Get-TPAiReadinessEvidence -Gap NotLicensed -Subject $title -Fix $licReq -LicensingRead }
                       else { Get-TPAiReadinessEvidence -Gap NotRead -Subject $title -Fix ([string]$vocab.ReadFixes['AAD-Inventory']) }
            }
            'ManualReview'        { $gap = Get-TPAiReadinessEvidence -Gap NotChecked -Subject $title -Fix "verify the setting by hand, as the remediation for $cid in the assessment report describes" }
            'StandardNotApproved' { $gap = Get-TPAiReadinessEvidence -Gap NotChecked -Subject $title -Fix 'approve the standard this control judges against (Config/tp-standards.json) and run again' }
            default {
                # What stopped the control, most specific first: a -Skip flag; a
                # key that failed or is absent; an errored check; a section the
                # control reads (or the SharePoint shell) that was not read. A
                # failed section the control does not read is not its reason:
                # then the file cannot tell, and the sentence points to the
                # assessment report. A fix is always from the fixed tables.
                $skippedDep = @($deps | Where-Object { (& $keyState $_) -eq 'Skipped' -and $skipFlagOf.ContainsKey($_) })
                $missingDep = @($deps | Where-Object { (& $keyState $_) -in @('Failed', 'Absent') -and $vocab.ReadFixes.Contains($_) })
                $sectionFix = [System.Collections.Generic.List[string]]::new()
                if (-not $skippedDep.Count -and -not $missingDep.Count -and $reason -ne 'CheckErrored') {
                    foreach ($r in @($(if ($vocab.SectionReads.Contains($cid)) { $vocab.SectionReads[$cid] } else { @() }))) {
                        $rk, $rs = ([string]$r) -split '/', 2
                        if ($rk -notin $deps) { continue }
                        $st = if ($rs -eq 'Shell') { [string](Get-TPObjectField -Item $Facts -Key 'SharePointShell' -Default '') }
                              else { [string](Get-TPObjectField -Item (Get-TPObjectField -Item (Get-TPObjectField -Item $Facts -Key 'SectionStatus' -Default $null) -Key $rk -Default $null) -Key $rs -Default '') }
                        if ($rs -eq 'Shell' -and $st -in @('NotConnected', 'Failed')) {
                            $sectionFix.Add([string]$vocab.ShellFixes[$st])
                            if ($st -eq 'Failed') { $readCode = 'ReadFailed' }
                        } elseif ($st -in @('Failed', 'NotRun')) {
                            # Both name what the read needs; only a read that ran
                            # and stopped is ReadFailed. A section the collector
                            # left NotRun never ran (its closed reasons are
                            # Get-TPSectionNotRunReasonCode), so it carries no
                            # per-account code: it is "Not read in this run".
                            $sectionFix.Add([string]$(if ($vocab.SectionFixes.Contains($r)) { $vocab.SectionFixes[$r] } else { $vocab.ReadFixes[$rk] }))
                            if ($st -eq 'Failed') { $readCode = 'ReadFailed' }
                        } elseif ($st -eq 'Truncated' -and -not $readCode) { $readCode = 'ReadTruncated' }
                    }
                }
                if ($missingDep.Count -and @($missingDep | Where-Object { (& $keyState $_) -eq 'Failed' }).Count) { $readCode = 'ReadFailed' }
                $gap = if ($skippedDep.Count) { Get-TPAiReadinessEvidence -Gap NotRead -Subject $title -SkipFlag $skipFlagOf[$skippedDep[0]] }
                       elseif ($missingDep.Count) { Get-TPAiReadinessEvidence -Gap NotRead -Subject $title -Fix (@($missingDep | ForEach-Object { [string]$vocab.ReadFixes[$_] } | Select-Object -Unique) -join '; and ') }
                       elseif ($reason -eq 'CheckErrored') { Get-TPAiReadinessEvidence -Gap NotRead -Subject $title -Fix 'a run in which this check completes (the error is listed in the assessment report)' }
                       elseif ($sectionFix.Count) { Get-TPAiReadinessEvidence -Gap NotRead -Subject $title -Fix (@($sectionFix | Select-Object -Unique) -join '; and ') }
                       elseif ($runScope -ne 'Full') { Get-TPAiReadinessEvidence -Gap NotRead -Subject $title -Fix "a full assessment run that records a verdict for $cid" }
                       else { Get-TPAiReadinessEvidence -Gap NotRead -Subject $title -ReasonInReport }
            }
        }
        if ($null -ne $gap) { $text = [string]$gap.Text }
        # The gap phrase says what is missing; for a control with no finding, or a
        # satisfied finding beside an incomplete read (the two records disagree),
        # the fixed reason sentence follows it so the page says which it was.
        if ($reason -cin @('NoFinding', 'EvidenceConflict')) { $text = "$text $([string]$vocab.ControlReasons[$reason].Text)" }
        $licensed = $null
        if ($group -eq 'Attention' -and $licenseRead) { $licensed = [bool](Test-TPFindingLicensed -Finding $f -Definition $def -LicenseProfile $LicenseProfile) }
        $impact = if ($impactCatalog) { Get-TPControlOperationalImpact -ControlId $cid -Catalog $impactCatalog } else { $null }
        $item = [ordered]@{
            ControlId     = $cid
            Title         = $title
            Severity      = [string](Get-TPObjectField -Item $def -Key 'Severity' -Default '')
            Relationship  = [string]$entry.Relationship
            Scope         = [string]$entry.Scope
            Explanation   = [string]$entry.Explanation
            Reference     = $entry.Reference
            State         = $(if ($state) { $state } else { 'NoFinding' })
            Group         = $group
            Standing      = $standing
            Reason        = $reason
            Gap           = $(if ($null -ne $gap) { [string]$gap.Gap } else { '' })
            ReadCode      = $readCode
            Text          = $text
            Dependencies  = $deps
            CoverageStatus = $cov
            ScopeBucket   = $bucket
            Licensed      = $licensed
            LicenseRequirement = $licReq
            Impact        = $(if ($null -ne $impact) { [ordered]@{ Archetype = [string]$impact.Archetype; Effort = [string]$impact.Effort; Summary = [string]$impact.Summary; Reversible = [string]$impact.Reversible } } else { $null })
        }
        if ($addToGroup) { $groups[$group].Add($item) }
        return $item
    }
    foreach ($entry in @($catalog.Controls)) { $null = & $place $entry $true }
    # Gap, then Partial, then in place, then not assessed; by severity within each.
    $standingRank = { param($x) $st = [string]$x.Standing; if ($st -eq 'Shortfall') { if ([string]$x.State -eq 'Gap') { 0 } else { 1 } } elseif ($st -eq 'InPlace') { 2 } else { 3 } }
    $byStanding = { param($list) @($list | Sort-Object @{ Expression = { & $standingRank $_ } }, @{ Expression = { $sevRank[[string]$_.Severity] ?? 9 } }, ControlId) }

    # ── The Copilot readiness list (section 2) and the gate code for the AI payload ──
    $std = Get-TPStandards -Path $(if ($StandardsPath) { $StandardsPath } else { $null })
    $listState = [string](Get-TPObjectField -Item $std -Key 'CopilotReadinessBlockersState' -Default 'NotConfigured')
    $approval = Get-TPObjectField -Item $std -Key 'CopilotReadinessBlockersApproval' -Default $null
    if ($PSBoundParameters.ContainsKey('BlockerControlIds') -and $null -ne $BlockerControlIds) {
        # Supplied, not Approved: an approval is reported only from its record
        # (Get-TPStandards' CopilotReadinessBlockersApproval), and this list has none.
        $gateIds = @($BlockerControlIds); $listIds = @($BlockerControlIds); $gateState = 'Supplied'; $approval = $null
    } else {
        $gateIds = @($std.CopilotReadinessBlockers)
        # @() around the if: an if-expression unrolls its array, so one id
        # would be a scalar and none would be $null.
        $listIds = @(if ($listState -eq 'Proposed') { $std.CopilotReadinessBlockersProposed } else { $std.CopilotReadinessBlockers })
        $gateState = $listState
    }
    $judgeList = {
        param([string[]] $ids)
        $out = [ordered]@{ Items = [System.Collections.Generic.List[object]]::new(); Invalid = [System.Collections.Generic.List[string]]::new() }
        $seenId = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($bid in @($ids | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) {
            $bid = ([string]$bid).Trim()
            if (-not $seenId.Add($bid)) { continue }
            if ($bid -cnotmatch '\A[A-Z]{2,8}-\d+\.\d+\z' -or -not $defs.ContainsKey($bid)) { $out.Invalid.Add(($bid -replace '[^\x20-\x7E]', '?')); continue }
            $it = & $place ([ordered]@{ ControlId = $bid; Relationship = 'General'; Scope = ''; Explanation = ''; Reference = $null }) $false
            $it['Why'] = [string](Get-TPObjectField -Item $catalog.Readiness.BlockerReasons -Key $bid -Default '')
            $out.Items.Add($it)
        }
        $out
    }
    $gateJudged = & $judgeList $gateIds
    $gate = [ordered]@{ Blockers = [System.Collections.Generic.List[object]]::new(); Passed = [System.Collections.Generic.List[object]]::new(); NotVerified = [System.Collections.Generic.List[object]]::new(); DoesNotApply = [System.Collections.Generic.List[object]]::new() }
    foreach ($it in $gateJudged.Items) {
        $row = [ordered]@{ ControlId = $it.ControlId; Title = $it.Title; Severity = $it.Severity; State = $it.State; Reason = $it.Reason; ReasonText = $it.Text; Why = $it.Why; Impact = $it.Impact; LicenseRequirement = $it.LicenseRequirement }
        switch ([string]$it.Group) {
            'Attention' { $gate.Blockers.Add($row) }
            'Verified'  { $gate.Passed.Add($row) }
            default     { if ([string]$it.Reason -eq 'NotApplicableToTenant') { $gate.DoesNotApply.Add($row) } else { $gate.NotVerified.Add($row) } }
        }
    }
    $gateTotal = $gate.Blockers.Count + $gate.Passed.Count + $gate.NotVerified.Count + $gate.DoesNotApply.Count
    # The closed outcome code, data for the AI commentary payload only; the
    # page prints no verdict (settled gap 3).
    $outcome = if ($gateTotal -eq 0 -and $gateJudged.Invalid.Count -eq 0) { 'NotConfigured' }
               elseif ($gate.Blockers.Count -gt 0) { 'BlockersFound' }
               elseif ($gate.NotVerified.Count -gt 0 -or $gateJudged.Invalid.Count -gt 0 -or $gate.Passed.Count -eq 0) { 'NotDetermined' }
               else { 'NoBlockersInCheckedControls' }
    $gateSummary = switch ($outcome) {
        'BlockersFound'               { [string]::Format([cultureinfo]::InvariantCulture, '{0} of the {1} listed control(s) were recorded as a gap or only partly in place.', $gate.Blockers.Count, $gateTotal) }
        'NoBlockersInCheckedControls' { [string]::Format([cultureinfo]::InvariantCulture, 'Every listed control that applies to this tenant was recorded in place ({0} of {1}; {2} do not apply). This covers only the controls checked.', $gate.Passed.Count, $gateTotal, $gate.DoesNotApply.Count) }
        'NotDetermined'               { [string]::Format([cultureinfo]::InvariantCulture, 'No listed control was recorded as a shortfall, but {0} of the {1} produced no verdict. A missing verdict is never counted as a pass.', ($gate.NotVerified.Count + $gateJudged.Invalid.Count), ($gateTotal + $gateJudged.Invalid.Count)) }
        default                       { switch ($gateState) {
            'Proposed'   { 'The list of controls to fix before any rollout is proposed and has no recorded approval (Config/tp-standards.json, CopilotReadinessBlockers: ApprovedBy and ApprovedDate).' }
            'Supplied'   { 'The list of controls to fix before any rollout supplied for this run is empty.' }
            'Unreadable' { 'The standards file (Config/tp-standards.json) is missing or could not be read, so no list of controls to fix before any rollout was loaded.' }
            default      { 'No list of controls to fix before any rollout is recorded (Config/tp-standards.json, CopilotReadinessBlockers).' }
        } }
    }
    $readiness = [ordered]@{
        Outcome      = $outcome
        GateState    = $gateState
        Summary      = $gateSummary
        Statement    = 'This lists the Microsoft 365 settings the practice proposes to fix before any rollout of Microsoft Copilot, with their recorded state. It makes no safety determination and does not replace the organizational decisions in section 10.'
        Basis        = [string]$catalog.Readiness.Basis
        Total        = $gateTotal
        Blockers     = @($gate.Blockers | Sort-Object @{ Expression = { $sevRank[[string]$_.Severity] ?? 9 } }, ControlId)
        Passed       = @($gate.Passed | Sort-Object ControlId)
        NotVerified  = @($gate.NotVerified | Sort-Object ControlId)
        DoesNotApply = @($gate.DoesNotApply | Sort-Object ControlId)
        InvalidIds   = @($gateJudged.Invalid)
        NotChecked   = @($catalog.Readiness.NotChecked)
        Sources      = @($catalog.Readiness.Sources)
    }

    # ── Observations: PPL-3.3 and any other, never a safeguard ───────────────
    $copilotRaw = Get-TPObjectField -Item $Facts -Key 'Copilot' -Default $null
    $lic = Get-TPCopilotLicensingState -Raw $copilotRaw
    foreach ($obs in @($catalog.Observations)) {
        $cid = [string]$obs.ControlId
        $def = $defs[$cid]
        $f = $byControl[$cid]
        $state = if ($null -ne $f) { [string](Get-TPObjectField -Item $f -Key 'State' -Default '') } else { 'NoFinding' }
        $ratio = Get-TPObjectField -Item $lic -Key 'Ratio' -Default $null
        $share = if ([bool](Get-TPObjectField -Item $ratio -Key 'Available' -Default $false)) {
            [string]::Format([cultureinfo]::InvariantCulture, '{0} of {1} enabled member accounts hold a Copilot seat', [int]$ratio.Numerator, [int]$ratio.Denominator)
        } else {
            switch ([string](Get-TPObjectField -Item $ratio -Key 'Reason' -Default '')) {
                'UsersNotComplete'          { 'The share was not established: the user enumeration did not complete.' }
                'AssignmentsNotEstablished' { 'The share was not established: the seat holders were not counted from a complete enumeration.' }
                'ZeroDenominator'           { 'The share was not established: the complete enumeration counted no enabled member account.' }
                'LicensingNotCollected'     { 'The share was not established: the subscription list was not read.' }
                'NoRecognizedSku'           { 'No share: the subscription list holds no SKU this tool recognizes as Microsoft Copilot.' }
                'StatusNotRecorded'         { 'The share was not established: this results file does not record whether the reads completed.' }
                default                     { 'The share was not established in this assessment.' }
            }
        }
        $groups.Observed.Add([ordered]@{
            ControlId    = $cid
            Title        = [string](Get-TPObjectField -Item $def -Key 'Title' -Default $cid)
            Severity     = [string](Get-TPObjectField -Item $def -Key 'Severity' -Default '')
            Relationship = 'AiSpecific'
            Scope        = 'Microsoft Copilot seat assignment share'
            Explanation  = [string]$obs.Why
            Reference    = $null
            State        = $state
            Group        = 'Observed'
            Standing     = 'Observed'
            Reason       = 'Observation'
            Gap          = ''
            Text         = $share
            Dependencies = @()
            CoverageStatus = ''
            ScopeBucket  = (& $bucketOf $cid)
            Licensed     = $null
            LicenseRequirement = ''
            Impact       = $null
        })
    }

    # ── Observed configuration (section 4 and 7) ─────────────────────────────
    $ms = Get-TPNestedProperty -Object $copilotRaw -Path 'Data.LicensingMeasurements' -Default $null
    $measure = { param([string] $key, [string] $kind, [string] $label, [string] $note)
        $m = Get-TPObjectField -Item $ms -Key $key -Default $null
        New-TPAiUseCount -Kind $kind -Label $label -Value (Get-TPObjectField -Item $m -Key 'Value' -Default $null) -Completeness ([string](Get-TPObjectField -Item $m -Key 'Completeness' -Default 'NotRead')) -Note $note
    }
    $assignmentText = switch ([string]$lic.Assignment) {
        'Assigned'     {
            if ($null -ne $lic.AssignedCount -and $lic.AssignedCountComplete) { [string]::Format([cultureinfo]::InvariantCulture, 'Copilot seats are assigned to {0} account(s).', [int]$lic.AssignedCount) }
            elseif ($null -ne $lic.AssignedCount -and [string]$lic.Basis -eq 'Legacy') { [string]::Format([cultureinfo]::InvariantCulture, 'An earlier run recorded Copilot seats assigned to {0} account(s); whether that count was complete is not recorded.', [int]$lic.AssignedCount) }
            elseif ($null -ne $lic.AssignedCount) { [string]::Format([cultureinfo]::InvariantCulture, 'Copilot seats are assigned to at least {0} account(s); the user enumeration did not complete.', [int]$lic.AssignedCount) }
            else { 'Copilot seats are assigned; the number of accounts holding them was not established.' }
        }
        'NoneAssigned' { 'A recognized Copilot subscription is present and no seat is assigned. This does not show that AI tools are unused.' }
        default        {
            switch ([string]$lic.Reason) {
                'NoRecognizedSku'       { 'The subscription list was read and holds no SKU this tool recognizes as Microsoft Copilot.' }
                'LicensingNotCollected' { 'The subscription list was not read, so whether any Copilot seat exists is unknown.' }
                'StatusNotRecorded'     { 'This results file does not record whether the subscription list was read, so the seat count is unknown.' }
                'MeasurementsDisagree'  { 'The readings disagree: the complete user enumeration found no account holding a seat while the subscriptions report consumed seats. Neither answer is established.' }
                'NoData'                { 'The Copilot collector did not run in this assessment.' }
                default                 { 'Whether any Copilot seat is assigned could not be determined from this assessment.' }
            }
        }
    }
    $studio = Get-TPAiUseCopilotStudioSummary -Summary (Get-TPObjectField -Item $Facts -Key 'CopilotStudio' -Default $null)
    $statements = [ordered]@{
        Usage   = 'Configuration and licensing are not usage. This review does not measure whether anyone uses an AI tool, and it does not detect AI tools outside Microsoft 365.'
        Chat    = (Get-TPCopilotChatEligibilityNote)
        AddOn   = 'No paid Copilot add-on detected does not establish that AI is unavailable or unused.'
        Agents  = 'Agents, connectors and third-party AI tools follow their own terms and access models; nothing here assumes they match Copilot''s.'
    }
    $observed = [ordered]@{
        Entitlement = @(
            (& $entitlement 'M365 Copilot add-on license' 'Microsoft Copilot (paid add-on)'),
            (& $entitlement 'Power Platform + Copilot Studio license' 'Copilot Studio')
        )
        LicensingRead  = $licenseRead
        Copilot        = [ordered]@{
            Basis              = [string]$lic.Basis
            LicensingRead      = [string]$lic.LicensingRead
            UsersRead          = [string]$lic.UsersRead
            RecognizedSku      = [string]$lic.RecognizedSku
            Assignment         = [string]$lic.Assignment
            AssignmentEvidence = [string]$lic.AssignmentEvidence
            Reason             = [string]$lic.Reason
            Summary            = $assignmentText
            Counts             = @(
                (& $measure 'PurchasedSeats' 'PurchasedCapacity' 'Copilot seats purchased' 'Capacity on the recognized subscriptions; not assignments and not usage.'),
                (& $measure 'SkuConsumedUnits' 'SkuAssignments' 'Seat assignments the subscriptions report' 'Summed over the recognized subscriptions; an account holding two counts twice.'),
                (& $measure 'AssignedUsers' 'UniqueAssignedAccounts' 'Distinct accounts holding a seat' 'From the user enumeration, each account once; guests and disabled accounts included.'),
                (& $measure 'AssignedEnabledMembers' 'UniqueAssignedAccounts' 'Enabled member accounts holding a seat' 'From the user enumeration, each account once.'),
                (& $measure 'EnabledMembers' 'EnumeratedAccounts' 'Enabled member accounts' 'From the user enumeration, each account once.')
            )
        }
        CopilotStudio  = $studio
        Statements     = $statements
    }

    # ── Organizational decisions (section 10) ────────────────────────────────
    # The rules file's blocks, and the Declared part of an evidence line for one
    # of them: who declared it and when, "review overdue" past its ReviewDate.
    $rulesBlocks = if ($rulesOn) { $Rules['Blocks'] } else { [ordered]@{} }
    $declOf = {
        param([string] $block, [string] $what)
        if (-not $rulesBlocks.Contains($block)) { return @() }
        $d = $rulesBlocks[$block].Declaration
        @([ordered]@{ Input = $what; By = [string]$d.DeclaredBy; On = $(if ($d.Overdue) { "$($d.DeclaredOn); review overdue" } else { [string]$d.DeclaredOn }) })
    }
    $declaredAreas = if ($rulesBlocks.Contains('OrganizationalDecisions')) { $rulesBlocks['OrganizationalDecisions'].Content } else { [ordered]@{} }
    $organizational = @(foreach ($area in @($catalog.Organizational)) {
        $wording = if ($Hipaa -and $area.HipaaWording) { [string]$area.HipaaWording } elseif ($area.GeneralWording) { [string]$area.GeneralWording } else { [string]$area.Question }
        [ordered]@{
            Id             = [string]$area.Id
            Area           = [string]$area.Area
            Question       = [string]$area.Question
            Wording        = $wording
            EvidenceType   = [string]$area.EvidenceType
            SuggestedRoles = @($area.SuggestedRoles)
            Display        = 'Not recorded'
            Evidence       = 'Not recorded in this assessment'
            Status         = 'NotRecorded'
            Owner          = ''
            Summary        = ''
        }
    })
    foreach ($area in $organizational) {
        if (-not $declaredAreas.Contains($area.Id)) { continue }
        # A declared answer is the client's own statement, labeled as declared
        # (principle 5); the review does not verify it.
        $ans = $declaredAreas[$area.Id]; $d = $rulesBlocks['OrganizationalDecisions'].Declaration
        $area.Status = 'Declared'; $area.Display = [string]$ans.Status
        $area.Owner = [string]$ans.Owner; $area.Summary = [string]$ans.Summary
        $area.Evidence = "Declared by $($d.DeclaredBy) on $($d.DeclaredOn)" + $(if ($d.Overdue) { '; review overdue' } else { '' })
    }
    $gapCounts = [ordered]@{}
    foreach ($it in $groups.NotVerified) { $r = [string]$it.Reason; if (-not $gapCounts.Contains($r)) { $gapCounts[$r] = 0 }; $gapCounts[$r]++ }

    # ── Next steps (section 11) ──────────────────────────────────────────────
    $steps = [ordered]@{ CurrentCapabilities = [System.Collections.Generic.List[object]]::new(); ClientDecisions = [System.Collections.Generic.List[object]]::new(); AdditionalCollection = [System.Collections.Generic.List[object]]::new(); LicensingOrProjects = [System.Collections.Generic.List[object]]::new() }
    foreach ($it in @($groups.Attention | Sort-Object @{ Expression = { $sevRank[[string]$_.Severity] ?? 9 } }, ControlId)) {
        $impact = $it.Impact
        $effort = if ($null -ne $impact -and $impact.Effort) { [string]$impact.Effort } else { 'Operational impact not documented' }
        $summary = if ($null -ne $impact -and $impact.Summary) { [string]$impact.Summary } else { 'Operational impact not documented.' }
        $licensed = $it.Licensed
        $step = [ordered]@{
            Kind              = 'Control'
            ControlId         = [string]$it.ControlId
            Title             = [string]$it.Title
            Severity          = [string]$it.Severity
            Relationship      = [string]$it.Relationship
            EvidenceBasis     = "Recorded $($it.State) in this assessment ($($it.ControlId))."
            ResponsibleRole   = 'Security/IT administrator (suggested)'
            Dependency        = ''
            OperationalImpact = $summary
            Effort            = $effort
            Verification      = "A later full assessment records $($it.ControlId) as Satisfied."
        }
        if ($licensed -eq $false) {
            $step.Dependency = "License: $($it.LicenseRequirement)"
            $steps.LicensingOrProjects.Add($step)
        } elseif ($null -eq $licensed -and -not $licenseRead -and $it.LicenseRequirement -and $it.LicenseRequirement -notmatch '^Included') {
            $step.Dependency = "License not confirmed (licensing was not read): $($it.LicenseRequirement)"
            $steps.LicensingOrProjects.Add($step)
        } else {
            $track = Get-TPRemediationTrack -Licensed $true -Impact $impact
            $step.Dependency = if ($track -eq 'Do now') { 'None recorded' } else { 'Change planning: see the operational impact' }
            $steps.CurrentCapabilities.Add($step)
        }
    }
    foreach ($area in $organizational) {
        $steps.ClientDecisions.Add([ordered]@{
            Kind              = 'Decision'
            ControlId         = ''
            Title             = [string]$area.Area
            Severity          = ''
            Relationship      = ''
            EvidenceBasis     = $(if ($area.Status -eq 'Declared') { "$($area.Display): $($area.Evidence)." } else { 'Not recorded in this assessment.' })
            ResponsibleRole   = (@($area.SuggestedRoles) -join ', ') + ' (suggested)'
            Dependency        = [string]$area.EvidenceType
            OperationalImpact = 'A decision and a record; no tenant change.'
            Effort            = 'Review only'
            Verification      = 'The decision or document is recorded and named in the next review.'
        })
    }
    foreach ($it in @($groups.NotVerified | Sort-Object Reason, ControlId)) {
        $reason = [string]$it.Reason
        if ($reason -in @('NotApplicableToTenant')) { continue }
        $step = [ordered]@{
            Kind              = 'Collection'
            ControlId         = [string]$it.ControlId
            Title             = [string]$it.Title
            Severity          = [string]$it.Severity
            Relationship      = [string]$it.Relationship
            EvidenceBasis     = [string]$it.Text
            ResponsibleRole   = 'Security/IT administrator (suggested)'
            Dependency        = $(switch ([string]$it.Gap) { 'NotLicensed' { "License: $($it.LicenseRequirement)" } 'NotChecked' { 'A manual review or an approved standard' } default { 'A run in which this read completes' } })
            OperationalImpact = 'Collection only; no tenant change.'
            Effort            = 'Review only'
            Verification      = "A later full assessment records a verdict for $($it.ControlId)."
        }
        if ([string]$it.Gap -eq 'NotLicensed') { $steps.LicensingOrProjects.Add($step) } else { $steps.AdditionalCollection.Add($step) }
    }

    # ── Microsoft Secure Score, as Microsoft reported it (section 9) ─────────
    $fmt = { param([double] $v) $v.ToString('0.##', [cultureinfo]::InvariantCulture) }
    $ss = Get-TPObjectField -Item $inv -Key 'SecureScore' -Default $null
    $ssReported = Get-TPObjectField -Item $ss -Key 'Reported' -Default $null
    $ssMax = Get-TPObjectField -Item $ss -Key 'Maximum' -Default $null
    $ssComplete = [bool](Get-TPObjectField -Item $ss -Key 'ControlScoresComplete' -Default $false) -and ([string](Get-TPObjectField -Item $inv -Key 'SecureScoreStatus' -Default '') -eq 'Collected')
    $secureScore = [ordered]@{
        Read           = ($ssReported -is [double] -and $ssMax -is [double] -and $ssMax -gt 0)
        Reported       = $(if ($ssReported -is [double]) { $ssReported } else { $null })
        Maximum        = $(if ($ssMax -is [double]) { $ssMax } else { $null })
        AsOf           = [string](Get-TPObjectField -Item $ss -Key 'CreatedDate' -Default '')
        Text           = ''
        CategoryTotals = @()
        CategoryNote   = ''
    }
    if ($secureScore.Read) {
        $secureScore.Text = "Microsoft Secure Score, as reported by Microsoft: $(& $fmt $ssReported) of $(& $fmt $ssMax)"
        if ($ssComplete) {
            $secureScore.CategoryTotals = @(@(Get-TPObjectField -Item $ss -Key 'ControlScores' -Default @()) | Group-Object { [string]$_.Category } | Sort-Object Name | ForEach-Object {
                $pts = 0.0; foreach ($x in $_.Group) { if ($x.Points -is [double]) { $pts += $x.Points } }
                [ordered]@{ Category = [string]$_.Name; Points = $pts; Display = (& $fmt $pts); ControlScores = $_.Count }
            })
            $secureScore.CategoryNote = 'Points by category, summed from every control score Microsoft returned.'
        } else {
            $secureScore.CategoryNote = 'Points by category are not shown: this results file does not record that every control score was kept.'
        }
    } else {
        $secureScore.Text = [string](& $readGap 'AAD-Inventory' 'Microsoft Secure Score').Text
        $secureScore.CategoryNote = 'Points by category are not shown: Secure Score was not read.'
    }

    # ── The thirteen sections ────────────────────────────────────────────────
    $client = if ($ClientName) { $ClientName } else { 'Your organization' }
    $findingsBasis = [ordered]@{ Label = 'the recorded findings'; CollectedAt = $timeIso }
    $line = { param([object[]] $based = @(), [object[]] $complete = @(), [string[]] $notRead = @(), [object[]] $declared = @())
        Get-TPAiReadinessEvidence -BasedOn @($based) -Complete @($complete) -NotRead @($notRead) -Declared @($declared) }
    $section = { param([int] $n, [string] $title, [bool] $assessed, [object] $gapObj, [object] $content, [object] $evidence)
        $d = @(Get-TPAiReadinessSectionDefinitions)[$n - 1]
        [ordered]@{ Number = $n; Id = [string]$d.Id; Title = $(if ($title) { $title } else { [string]$d.Title }); Assessed = $assessed; NotAssessed = $gapObj; Content = $content; Evidence = $evidence }
    }
    $sections = [System.Collections.Generic.List[object]]::new()

    # 2: Fix before any rollout.
    $listJudged = & $judgeList $listIds
    $s2Items = @(& $byStanding @($listJudged.Items | ForEach-Object { [ordered]@{ ControlId = $_.ControlId; Title = $_.Title; Severity = $_.Severity; State = $_.State; Standing = $_.Standing; Gap = $_.Gap; Text = $_.Text; Why = $_.Why; Dependencies = $_.Dependencies } }))
    # Approved only with its approval record; a supplied list is titled proposed.
    $s2Approved = ($gateState -eq 'Approved' -and $null -ne $approval)
    $s2Title = 'Fix before any rollout' + $(if ($s2Approved) { '' } else { ' (proposed)' })
    $s2Keys = @($s2Items | ForEach-Object { @($_.Dependencies) } | Where-Object { $_ } | Select-Object -Unique)
    $s2Gap = $null
    if ($s2Items.Count -eq 0) { $s2Gap = Get-TPAiReadinessEvidence -Gap NotChecked -Subject 'The controls to fix before any rollout' -Fix 'propose the list in Config/tp-standards.json (CopilotReadinessBlockers) and record its approval' }
    $s2Note = switch ($gateState) {
        'Approved'   { if ($null -ne $approval) { "The list was approved by $($approval.By) on $($approval.On)." } else { 'The list is marked approved, but no approval record was read, so it is not shown as approved.' } }
        'Supplied'   { 'This list was supplied for this run in place of Config/tp-standards.json; it has no recorded approval.' }
        'Proposed'   { 'This list is proposed: it has no recorded approval (Config/tp-standards.json, CopilotReadinessBlockers: ApprovedBy and ApprovedDate).' }
        'Unreadable' { 'The standards file (Config/tp-standards.json) is missing or could not be read.' }
        default      { 'No list is recorded (Config/tp-standards.json, CopilotReadinessBlockers).' }
    }
    $s2 = & $section 2 $s2Title ($s2Items.Count -gt 0) $s2Gap ([ordered]@{ ListState = $gateState; Note = $s2Note; Items = $s2Items; InvalidIds = @($listJudged.Invalid); NotChecked = @($catalog.Readiness.NotChecked) }) `
        (& $line @($(if ($s2Items.Count) { $findingsBasis })) @($s2Keys | ForEach-Object { & $readLine $_ }) @() @($(if ($null -ne $approval) { [ordered]@{ Input = 'the list of controls to fix before any rollout'; By = [string]$approval.By; On = [string]$approval.On } })))

    # 3: Who meets the client's conditions, judged per account by
    # Get-TPAiReadinessUserStatus (the one rule; this section only words it).
    $us = if ($null -ne $Facts) { Get-TPAiReadinessUserStatus -Facts $Facts -Rules $(if ($rulesOn) { $Rules } else { $null }) } else { $null }
    $usOn = ($null -ne $us -and [bool]$us.Available)
    $statusNames = Get-TPAiReadinessStatusName
    $reasonText = (Get-TPAiReadinessEvidence).ReasonCodes
    $usersDecl = @(@(& $declOf 'Conditions' 'the readiness conditions') + @(& $declOf 'Exclusions' 'the accounts excluded from the count') + @(& $declOf 'RolloutGroups' 'the rollout groups'))
    $usersLines = @(& $readLine 'AAD-Users'; & $readLine 'AAD-Inventory')
    $s3Content = $null; $s12Content = $null
    if ($usOn) {
        $uc = $us.Counts
        $headline = "Of $($uc.Total) accounts: $($uc.Meets) meet the client's conditions, $($uc.HasCopilot) have Copilot, $($uc.DoesNotMeet) do not meet, $($uc.NotAssessed) not assessed."
        $s3Lines = [System.Collections.Generic.List[string]]::new()
        if (-not $us.ReadComplete) { $s3Lines.Add("The user read did not complete ($($us.UsersStatus)), so these counts cover only the accounts it returned.") }
        $top = @($us.FailedByCondition)[0]
        $s3Lines.Add($(if ($null -ne $top) { "The condition most often not met: $($top.Name) ($($top.Count) accounts)." } else { 'No account failed a condition in force.' }))
        $h = $us.CopilotHolders
        $s3Lines.Add($(if ($h.Total -eq 0) { 'No enabled member account holds Copilot.' }
            elseif ($h.Failing -gt 0) { "$($h.Failing) of the $($h.Total) Copilot holders $(if ($h.Failing -eq 1) { "does" } else { "do" }) not meet the conditions: $(@($h.Conditions) -join ', ')." }
            else { "None of the $($h.Total) Copilot holders fails a condition in force." }))
        $guestWord = switch ([string]$us.GuestStatus) {
            'Collected' { "$($us.GuestCount) guest accounts, which are not counted" }
            'Truncated' { "at least $($us.GuestCount) guest accounts, which are not counted" }
            default     { 'guest accounts: not read' }
        }
        $s3Lines.Add("Counted: enabled member accounts only; $guestWord; $(@($us.Disabled).Count) disabled accounts, listed in Appendix A and not counted; $(@($us.Excluded).Count) accounts excluded by the client's declaration. Service plans switched off inside a license are not judged.")
        if (@($us.UncataloguedParts).Count) { $s3Lines.Add("Licenses on neither of the tool's lists, so not judged: $(@($us.UncataloguedParts) -join ', ').") }
        $countRows = @(foreach ($k in 'HasCopilot', 'Meets', 'DoesNotMeet', 'NotAssessed') { [ordered]@{ Status = $k; Name = $statusNames[$k]; Count = [int]$uc[$k] } })
        $foundWord = @{ Found = ''; NotFound = 'declared but not found in this tenant'; NotEstablished = 'not established: the user read did not complete'; NotRead = 'not read: Entra group membership is not read by this version' }
        $groupRows = @(foreach ($g in @($us.Groups)) {
            [ordered]@{ Name = $g.Name; Priority = $g.Priority; By = $g.By; Found = $g.Found; Note = $(if ($g.Found -eq 'Found' -and $g.Total -eq 0) { 'every account in it is placed in a higher-priority group' } else { [string]$foundWord[[string]$g.Found] }); Total = $g.Total; Counts = $g.Counts }
        })
        $s3Content = [ordered]@{ Headline = $headline; Lines = $s3Lines.ToArray(); Counts = $countRows; Groups = $groupRows; ConditionsInForce = @($us.ConditionsInForce | ForEach-Object { (Get-TPAiReadinessStatusName -Kind Condition)[$_] }) }
        $condText = {
            param($a)
            @(foreach ($c in @($a.Conditions)) {
                $t = "$((Get-TPAiReadinessStatusName -Kind Condition)[[string]$c.Condition]): $($statusNames[[string]$c.Status])"
                $why = if ($c.Detail) { [string]$c.Detail } elseif ($c.Reason -and $reasonText.Contains([string]$c.Reason)) { [string]$reasonText[[string]$c.Reason] } else { '' }
                if ($c.Status -ne 'Meets' -and $why) { $t += " ($why)" }
                $t
            }) -join '; '
        }
        $byStatus = @(foreach ($k in 'HasCopilot', 'Meets', 'DoesNotMeet', 'NotAssessed') {
            [ordered]@{ Status = $k; Name = $statusNames[$k]; Accounts = @($us.Accounts | Where-Object { $_.Status -eq $k } | ForEach-Object { [ordered]@{ UPN = $_.UPN; DisplayName = $_.DisplayName; Group = [string]$_.Group; Conditions = (& $condText $_) } }) }
        })
        $exWord = @{ Found = 'found'; NotFound = 'declared but not found in this tenant'; NotEstablished = 'not established' }
        $s12Content = [ordered]@{
            ByStatus = $byStatus
            Excluded = @($us.Excluded | ForEach-Object { [ordered]@{ UPN = $_.UPN; DisplayName = $_.DisplayName; Kind = $_.Kind; Reason = $_.Reason; Found = [string]$exWord[[string]$_.Found]; HoldsCopilot = [bool]$_.HoldsCopilot } })
            Disabled = @($us.Disabled | ForEach-Object { [ordered]@{ UPN = $_.UPN; DisplayName = $_.DisplayName; Licensed = [bool]$_.Licensed; Note = $(if ($_.Licensed) { 'Disabled, not counted; still holds a license' } else { 'Disabled, not counted' }) } })
        }
    }
    $usersGap = if ($usOn) { $null } else { & $readGap 'AAD-Users' 'Which accounts meet the conditions the organization sets for a Copilot license' }
    $s3 = & $section 3 '' $usOn $usersGap $s3Content (& $line @($(if ($usOn) { & $basedOnKey 'AAD-Users' })) $usersLines @() $usersDecl)

    # 4: Copilot licensing.
    $cpState = & $keyState 'M365Copilot'
    $cpSections = Get-TPNestedProperty -Object $copilotRaw -Path 'Data.SectionStatus' -Default $null
    $sectionStates = @(Get-TPSectionStatusName)
    $cpStatus = { param([string] $k) $v = [string](Get-TPObjectField -Item $cpSections -Key $k -Default ''); if ($v -cin $sectionStates) { $v } else { 'Unknown' } }
    $s4Assessed = $cpState -in @('Collected', 'Partial')
    $s4 = & $section 4 '' $s4Assessed $(if ($s4Assessed) { $null } else { & $readGap 'M365Copilot' 'Microsoft Copilot licensing' }) `
        ([ordered]@{ Entitlement = $observed.Entitlement; Copilot = $observed.Copilot; Observations = @($groups.Observed); Statements = [ordered]@{ Usage = $statements.Usage; Chat = $statements.Chat; AddOn = $statements.AddOn } }) `
        (& $line @((& $basedOnKey 'M365Copilot'), (& $basedOnKey 'AAD-Inventory')) $(if ($s4Assessed) { @([ordered]@{ Label = 'Copilot subscription list'; Status = (& $cpStatus 'Licensing') }, [ordered]@{ Label = 'user enumeration'; Status = (& $cpStatus 'Users') }) } else { @(& $readLine 'M365Copilot') }) @('Copilot usage and prompt activity'))

    # 5: Data exposure.
    $spState = & $keyState 'SharePoint'
    $s5Gap = if ($spState -eq 'Skipped') { & $readGap 'SharePoint' 'What an account can reach in SharePoint and OneDrive' }
             else { Get-TPAiReadinessEvidence -Gap NotChecked -Subject 'What an account can reach in SharePoint and OneDrive (oversharing)' -Fix 'review the data access governance reports in the SharePoint admin center for sites shared with everyone or with large groups' }
    $s5 = & $section 5 '' $false $s5Gap $null (& $line @() @(& $readLine 'SharePoint') @('site and file permissions'))

    # 6: Third-party AI apps.
    $s6 = & $section 6 '' $false (Get-TPAiReadinessEvidence -Gap NotChecked -Subject 'Third-party AI apps users have consented to or signed in to' -Fix 'review Enterprise applications and user consent in the Microsoft Entra admin center') $null `
        (& $line @() @() @('third-party AI app inventory'))

    # 7: Agents built in the tenant.
    $csState = & $keyState 'CopilotStudio'
    $s7Assessed = $csState -in @('Collected', 'Partial') -and [string]$studio.ListStatus -notin @('Failed', 'NotRun')
    $csRead = switch ([string]$studio.ListStatus) {
        'Collected' { if ([int]($studio.EnvironmentsTruncated ?? 0) -gt 0 -or [int]($studio.EnvironmentsNotRead ?? 0) -gt 0) { 'Truncated' } else { 'Collected' } }
        'Failed'    { 'Failed' }
        'NotRun'    { 'NotRun' }
        default     { 'Unknown' }
    }
    $s7 = & $section 7 '' $s7Assessed $(if ($s7Assessed) { $null } else { & $readGap 'CopilotStudio' 'Copilot Studio agents' }) `
        ([ordered]@{ CopilotStudio = $studio; Statement = $statements.Agents }) `
        (& $line @(& $basedOnKey 'CopilotStudio') $(if ($s7Assessed) { @([ordered]@{ Label = 'Copilot Studio agent inventory'; Status = $csRead }) } else { @(& $readLine 'CopilotStudio') }) @('agent behavior and connectors'))

    # 8: Adoption.
    $s8 = & $section 8 '' $false (Get-TPAiReadinessEvidence -Gap NotChecked -Subject 'Copilot adoption and usage' -Fix 'read the Microsoft 365 Copilot usage report in the Microsoft 365 admin center (Reports, Usage)') $null `
        (& $line @() @() @('usage reports'))

    # 9: Tenant controls that bear on AI.
    $s9Items = @(& $byStanding (@($groups.Verified) + @($groups.Attention) + @($groups.Attested) + @($groups.NotVerified)))
    $s9Complete = @($defKeys | ForEach-Object { & $readLine $_ })
    if ($secureScore.Read) { $s9Complete += [ordered]@{ Label = 'Secure Score control scores'; Status = $(if ($ssComplete) { 'Collected' } else { 'Unknown' }) } }
    $s9 = & $section 9 '' $true $null ([ordered]@{ Items = $s9Items; SecureScore = $secureScore }) `
        (& $line @($findingsBasis) $s9Complete @('settings outside the review controls'))

    # 10: Organizational decisions.
    $s10 = & $section 10 '' $true $null ([ordered]@{ Areas = $organizational; Hipaa = [bool]$Hipaa; Declared = ($declaredAreas.Count -gt 0) }) `
        (& $line @([ordered]@{ Label = "the review catalog (version $($catalog.Version))"; CollectedAt = '' }) @() @('written policies and decisions') @(& $declOf 'OrganizationalDecisions' 'the organizational decisions'))

    # 11: Next steps.
    $pointer = if ($s2Items.Count -gt 0) { 'Start with section 2, Fix before any rollout: the controls listed there come first. Then the groups below.' }
               else { 'Section 2 lists no controls to fix before any rollout; start with the items needing attention in section 9. Then the groups below.' }
    $s11 = & $section 11 '' $true $null ([ordered]@{ Pointer = $pointer; Groups = [ordered]@{
            CurrentCapabilities  = @($steps.CurrentCapabilities)
            ClientDecisions      = @($steps.ClientDecisions)
            AdditionalCollection = @($steps.AdditionalCollection)
            LicensingOrProjects  = @($steps.LicensingOrProjects) } }) `
        (& $line @([ordered]@{ Label = 'sections 2, 9 and 10'; CollectedAt = '' }) @() @())

    # 12: Appendix A, the accounts behind section 3's counts.
    $s12Gap = if ($usOn) { $null } else { & $readGap 'AAD-Users' 'Users by status against the organization''s conditions' }
    $s12 = & $section 12 '' $usOn $s12Gap $s12Content (& $line @($(if ($usOn) { & $basedOnKey 'AAD-Users' })) $usersLines @() $usersDecl)

    # 1: Summary (its pointer counts the other sections).
    $body = @($s2, $s3, $s4, $s5, $s6, $s7, $s8, $s9, $s10, $s11, $s12)
    $notAssessedCount = @($body | Where-Object { -not $_.Assessed }).Count
    $dateText = if ($null -ne $time) { $time.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { 'not recorded' }
    # The conditions in force, said once in section 1.
    $cond = if ($rulesOn) { $Rules['Conditions'] } else { $null }
    $conditionsText = if (-not $rulesOn) { 'No readiness rules were declared; the default conditions were applied.' } else {
        $parts = [System.Collections.Generic.List[string]]::new()
        $parts.Add('an eligible license')
        if ($cond.MfaEnforced) { $parts.Add('MFA enforced') }
        if ($cond.DeviceCompliant) { $parts.Add('a compliant device') }
        if ($null -ne $cond.AppActivity) { $parts.Add("use of $(@($cond.AppActivity.Apps) -join ', ') in the last $($cond.AppActivity.PeriodDays) days") }
        $t = "Readiness rules were declared in $($Rules['FileName']) (SHA-256 $($Rules['Sha12']))." +
             $(if ($rulesBlocks.Contains('Conditions')) { ' Conditions in force: ' } else { ' It declares no conditions, so the default conditions were applied: ' }) +
             ($parts -join '; ') + '.'
        if (-not $cond.MfaEnforced) { $t += " MFA enforcement is not a condition, at the client's choice: $($cond.MfaReason)" }
        $t
    }
    $summaryContent = [ordered]@{
        Purpose  = "This review shows how $client's Microsoft 365 configuration stood in relation to Microsoft Copilot and other AI use of its data on the date shown: which settings to fix before any rollout, what the assessment observed about licensing and agents, which recorded settings bear on AI, what the organization itself has to decide and record, and what to do next. Every technical statement comes from the saved assessment results; nothing was collected or re-evaluated to write it."
        NotThis  = 'It is not an AI risk assessment, not a determination of compliance with any law, regulation or standard, and not a statement that AI use is safe, approved or governed. It does not measure whether anyone uses an AI tool, and it is not a score.'
        Scope    = 'Covered: the Microsoft 365 settings the assessment reads that relate to Microsoft Copilot, Copilot Studio agents, and what an account can reach in SharePoint, OneDrive, Exchange and Teams. Not covered: AI tools outside Microsoft 365, Copilot usage and prompt activity, Copilot connectors, Copilot Chat administrative settings, and your written policies.'
        Dates    = "Assessment date: $dateText. Vendor statements were read from Microsoft Learn on $($catalog.VendorFactsRetrieved); that is the date they were checked, not the date Microsoft published or changed them. Control mapping: catalog version $($catalog.Version), applied by the installed tool."
        Hipaa    = $(if ($Hipaa) { 'The HIPAA option was selected for this review, so the sensitive-information area uses ePHI wording. This review does not assess, verify or determine HIPAA compliance.' } else { '' })
        Conditions = $conditionsText
        Headline = $(if ($usOn) { $headline } else { '' })
        AppendixPointer = "$notAssessedCount of the 13 parts of this review were not assessed; Appendix B lists what each did not read and how to read it."
    }
    $s1 = & $section 1 '' $true $null $summaryContent (& $line @([ordered]@{ Label = 'the saved assessment results'; CollectedAt = $timeIso }) @() @() @(& $declOf 'Conditions' 'the readiness conditions'))

    # 13: Appendix B, generated from the evidence lines of sections 1 to 12.
    $rows = @(foreach ($s in @(@($s1) + $body)) {
        [ordered]@{
            Number      = [int]$s.Number
            Title       = [string]$s.Title
            NotAssessed = $(if ($s.Assessed) { '' } else { [string]$s.NotAssessed.Text })
            NotRead     = @($s.Evidence.NotRead)
            Incomplete  = @($s.Evidence.Complete | Where-Object { $_.Status -ne 'Collected' } | ForEach-Object { [ordered]@{ Label = [string]$_.Label; Status = [string]$_.Status; Display = [string]$_.Display } })
        }
    })
    # Which rules file shaped this rendering, so two renderings of one run with
    # different files can be told apart.
    $rulesTrace = [ordered]@{ Used = $rulesOn; FileName = ''; Sha12 = ''; Blocks = @(); Text = 'No readiness rules file was used.' }
    if ($rulesOn) {
        $rulesTrace.FileName = [string]$Rules['FileName']; $rulesTrace.Sha12 = [string]$Rules['Sha12']
        $rulesTrace.Text = "Readiness rules file: $($rulesTrace.FileName), SHA-256 $($rulesTrace.Sha12) (first 12 characters)."
        $rulesTrace.Blocks = @(foreach ($name in @($rulesBlocks.Keys)) {
            $d = $rulesBlocks[$name].Declaration
            [ordered]@{
                Block = [string]$name; DeclaredBy = [string]$d.DeclaredBy; DeclaredOn = [string]$d.DeclaredOn; ReviewDate = [string]$d.ReviewDate; Overdue = [bool]$d.Overdue
                Text  = "declared by $($d.DeclaredBy), declared on $($d.DeclaredOn)" + $(if ($d.Overdue) { '; review overdue' } else { '' })
            }
        })
    }
    $s13 = & $section 13 '' $true $null ([ordered]@{ Rows = $rows; NotAssessedCount = $notAssessedCount; Rules = $rulesTrace }) `
        (& $line @([ordered]@{ Label = 'the evidence lines of sections 1 to 12'; CollectedAt = '' }) @() @())
    foreach ($s in @(@($s1) + $body + @($s13))) { $sections.Add($s) }

    $counts = [ordered]@{}
    foreach ($k in $names.Keys) { $counts[$k] = $groups[$k].Count }
    $catalogTotal = @($catalog.Controls).Count + @($catalog.Observations).Count
    $sortRel = { param($list) @($list | Sort-Object @{ Expression = { switch ($_.Relationship) { 'AiSpecific' { 0 } 'DirectAccess' { 1 } 'SupportingGovernance' { 2 } default { 3 } } } }, @{ Expression = { $sevRank[[string]$_.Severity] ?? 9 } }, ControlId) }

    return [ordered]@{
        Available        = $true
        Refused          = $false
        RefusalReason    = ''
        Note             = ''
        ClientName       = $client
        PreparedBy       = $PreparedBy
        Hipaa            = [bool]$Hipaa
        AssessedAt       = $(if ($null -ne $time) { $time.ToString('MMMM d, yyyy', [cultureinfo]::InvariantCulture) } else { 'Not recorded' })
        AssessmentTimeUtc = $timeIso
        ToolVersion      = [string](Get-TPObjectField -Item $Metadata -Key 'ToolVersion' -Default '')
        CatalogVersion   = [string]$catalog.Version
        VendorFactsRetrieved = [string]$catalog.VendorFactsRetrieved
        CatalogControls  = $catalogTotal
        ControlsJsonTotal = [int]$catalog.ControlsJsonTotal
        RunScope         = $runScope
        Sections         = $sections.ToArray()
        Counts           = $counts
        GroupNames       = $names
        Relationships    = $catalog.Relationships
        Groups           = [ordered]@{
            Observed    = @($groups.Observed)
            Verified    = @(& $sortRel $groups.Verified)
            Attention   = @(& $sortRel $groups.Attention)
            Attested    = @(& $sortRel $groups.Attested)
            NotVerified = @(& $sortRel $groups.NotVerified)
        }
        Readiness        = $readiness
        Observed         = $observed
        Organizational   = $organizational
        EvidenceGaps     = $gapCounts
        NextSteps        = $s11.Content.Groups
        MicrosoftSecureScore = $secureScore
        VendorFacts      = @($catalog.VendorFacts)
        Reconciliation   = [ordered]@{
            FindingsSupplied   = @($Findings).Count
            FindingsKept       = $kept.Count
            FindingsDropped    = @($dropped).Count
            ControlsWithFinding = $byControl.Count
            DuplicateFindingsCollapsed = ($kept.Count - $byControl.Count)
        }
        Statements       = [ordered]@{
            Purpose  = $summaryContent.Purpose
            NotThis  = $summaryContent.NotThis
            Scope    = $summaryContent.Scope
            Dates    = $summaryContent.Dates
            Hipaa    = $summaryContent.Hipaa
        }
    }
}

# Counts and statuses from the Copilot Studio collector's recorded environment
# list, as read by Read-TPAiUseFacts. The actual contract (Collectors/
# PowerPlatform/Invoke-TPCollectCopilotStudio.ps1): SectionStatus.Environments
# is Collected / Failed / NotRun; each environment record carries HasDataverse,
# AgentsStatus (Collected / Truncated / Failed / NotRun), AgentCount and
# ManagedAgentCount; environments past the per-run cap are NotRun.
function Get-TPAiUseCopilotStudioSummary {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [object] $Summary)
    $out = [ordered]@{
        Available               = $false
        ListStatus              = 'NotRecorded'
        EnvironmentsListed      = $null
        DataverseEnvironments   = $null
        EnvironmentsRead        = $null
        EnvironmentsTruncated   = $null
        EnvironmentsNotRead     = $null
        Cap                     = $null
        CapApplied              = $null
        Agents                  = (New-TPAiUseCount -Kind 'DiscoveredObjects' -Label 'Copilot Studio agents found' -Value $null)
        ManagedAgents           = (New-TPAiUseCount -Kind 'DiscoveredObjects' -Label 'Of which managed-solution agents' -Value $null)
        Summary                 = 'The Copilot Studio collector did not run in this assessment, so no agent inventory is recorded.'
    }
    if ($null -eq $Summary) { return $out }
    $out.Available = $true
    $out.ListStatus = [string](Get-TPObjectField -Item $Summary -Key 'ListStatus' -Default 'NotRecorded')
    $envs = @(Get-TPObjectField -Item $Summary -Key 'Environments' -Default @())
    $out.EnvironmentsListed = $envs.Count
    $dv = @($envs | Where-Object { [bool](Get-TPObjectField -Item $_ -Key 'HasDataverse' -Default $false) })
    $out.DataverseEnvironments = $dv.Count
    $statusOf = { param($e) [string](Get-TPObjectField -Item $e -Key 'AgentsStatus' -Default 'Unknown') }
    $out.EnvironmentsRead      = @($envs | Where-Object { (& $statusOf $_) -eq 'Collected' }).Count
    $out.EnvironmentsTruncated = @($envs | Where-Object { (& $statusOf $_) -eq 'Truncated' }).Count
    $out.EnvironmentsNotRead   = @($envs | Where-Object { (& $statusOf $_) -cnotin @('Collected', 'Truncated') }).Count
    $out.Cap = ConvertTo-TPAiUseCount (Get-TPObjectField -Item $Summary -Key 'MaxEnvironments' -Default $null)
    if ($null -ne $out.Cap) { $out.CapApplied = ($dv.Count -gt $out.Cap) }

    $readOrPart = @($envs | Where-Object { (& $statusOf $_) -cin @('Collected', 'Truncated') })
    $sumAgents = 0; $sumManaged = 0; $anyCount = $false
    foreach ($e in $readOrPart) {
        $a = ConvertTo-TPAiUseCount (Get-TPObjectField -Item $e -Key 'AgentCount' -Default $null)
        $m = ConvertTo-TPAiUseCount (Get-TPObjectField -Item $e -Key 'ManagedAgentCount' -Default $null)
        if ($null -ne $a) { $sumAgents += $a; $anyCount = $true }
        if ($null -ne $m) { $sumManaged += $m }
    }
    $complete = ($out.ListStatus -eq 'Collected') -and ($out.EnvironmentsTruncated -eq 0) -and ($out.EnvironmentsNotRead -eq 0)
    $completeness = if ($readOrPart.Count -eq 0 -or -not $anyCount) { 'NotRead' } elseif ($complete) { 'Complete' } else { 'Incomplete' }
    $note = if ($complete) { 'Every listed environment was read in full.' } elseif ($readOrPart.Count -gt 0) { 'Some environments were not read in full; this is not a tenant-wide total.' } else { 'No environment was read.' }
    $out.Agents = New-TPAiUseCount -Kind 'DiscoveredObjects' -Label 'Copilot Studio agents found' -Value $(if ($anyCount) { $sumAgents } else { $null }) -Completeness $completeness -Note $note
    $out.ManagedAgents = New-TPAiUseCount -Kind 'DiscoveredObjects' -Label 'Of which managed-solution agents' -Value $(if ($anyCount) { $sumManaged } else { $null }) -Completeness $completeness -Note 'Installed from a managed solution; set aside by the agent controls.'
    $out.Summary = switch ($out.ListStatus) {
        'Collected' {
            if ($complete) { 'The environment list was read and every Dataverse environment was read in full.' }
            else { "The environment list was read; $($out.EnvironmentsTruncated) environment(s) were read in part and $($out.EnvironmentsNotRead) not at all$(if ($out.CapApplied) { ' (the per-run environment cap applied)' }). Agent counts are lower bounds, not a tenant-wide total." }
        }
        'Failed'    { 'The environment list could not be read, so the agent inventory is unknown. This does not show that no agent exists.' }
        'NotRun'    { 'The environment list was not read in this run, so the agent inventory is unknown.' }
        default     { 'This results file does not record whether the environment list was read, so completeness is unknown.' }
    }
    return $out
}
