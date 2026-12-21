#Requires -Version 7.6
#
# Get-TPChangeTimeline.ps1
#
# Purpose: The change-timeline model: the configuration objects in ONE saved
#   results file that carry a created or last-modified date, listed newest
#   first, optionally flagged against a -Since date (an engagement start, the
#   previous review). It answers "what in this tenant was built or changed
#   since <date>" from data an assessment already collected. A VIEW: it
#   creates no finding, moves no score, reads no module state and connects to
#   nothing (honesty principle 4).
#
# Rules (each pinned by TP.ChangeTimeline.Tests.ps1):
#   - Only the sources in Get-TPChangeTimelineSourceMap are read, and of each
#     object only its name fields, its date fields and one descriptive field.
#     User accounts are never read: a timeline of configuration, not people.
#   - A source whose raw-data key is absent, whose Success is not true, or
#     whose section status is not Collected/Truncated is listed as not read,
#     never as "no changes" (principles 1 and 2). Truncated is read and named.
#     Application grants carry one section per resource: a grant is listed
#     only when its resource's section completed, and the source then reads
#     "Read in part" and names the resources not read.
#   - A date that is absent or unreadable is "No date recorded", never placed
#     before or after -Since.
#   - A date says when, never who. A last-modified date is only the latest
#     change: earlier changes are overwritten. A deleted object is absent and a
#     re-created one carries its new date. The model states this on the page.
#   - The sources the results file carries no dates for are named, so an empty
#     area is not read as untouched (principle 3).
#
# Data consumed: one results file through Read-TPChangeTimelineSource:
#   Metadata, and RawData keys AAD-CAPolicies, Intune-EndpointSecurity,
#   EXO-Inventory, AAD-AppPermissions, AAD-Groups (trimmed as above).
# Data set: none. Graph scopes / cmdlets used: none. No network, no write.

# The one list of dated sources: raw-data key, the list under Data, the
# section status that governs it ('' when the list is governed by Success
# alone), the fields that name an object, its created and modified date
# fields ('' when the source records none) and one descriptive field.
# PerItemSection names an object field whose value is itself a section of
# Data.SectionStatus: the application-permission collector publishes one
# section per resource (Microsoft Graph, Exchange Online, ...), keeps the
# grants it read before a resource failed, and still sets Success.
# Get-TPChangeTimelineSourceMap's other entries leave it out.
function Get-TPChangeTimelineSourceMap {
    [CmdletBinding()]
    [OutputType([object[]])]
    param()
    return @(
        [ordered]@{ Id = 'CA';        Key = 'AAD-CAPolicies';          List = 'Policies';                 Section = '';                         Area = 'Entra ID';           Kind = 'Conditional Access policy';           NameFields = @('DisplayName');                              Created = 'CreatedDateTime'; Modified = 'ModifiedDateTime';     Detail = 'State' }
        [ordered]@{ Id = 'Endpoint';  Key = 'Intune-EndpointSecurity'; List = 'EndpointSecurityPolicies'; Section = 'EndpointSecurityPolicies'; Area = 'Intune';             Kind = 'Endpoint security policy';            NameFields = @('DisplayName');                              Created = 'CreatedDateTime'; Modified = 'LastModifiedDateTime'; Detail = 'TemplateType' }
        [ordered]@{ Id = 'Inbound';   Key = 'EXO-Inventory';           List = 'InboundConnectors';        Section = 'MailFlowConnectors';       Area = 'Exchange Online';    Kind = 'Inbound connector';                   NameFields = @('Name');                                     Created = 'WhenCreated';     Modified = '';                     Detail = 'ConnectorType' }
        [ordered]@{ Id = 'Outbound';  Key = 'EXO-Inventory';           List = 'OutboundConnectors';       Section = 'MailFlowConnectors';       Area = 'Exchange Online';    Kind = 'Outbound connector';                  NameFields = @('Name');                                     Created = 'WhenCreated';     Modified = '';                     Detail = 'ConnectorType' }
        [ordered]@{ Id = 'Transport'; Key = 'EXO-Inventory';           List = 'TransportRules';           Section = 'TransportRules';           Area = 'Exchange Online';    Kind = 'Mail flow (transport) rule';          NameFields = @('Name');                                     Created = '';                Modified = 'WhenChanged';          Detail = 'State' }
        [ordered]@{ Id = 'AppGrant';  Key = 'AAD-AppPermissions';      List = 'Grants';                   Section = '';  PerItemSection = 'Resource'; Area = 'Entra ID';  Kind = 'Application permission grant';        NameFields = @('PrincipalName', 'Resource', 'Permission'); Created = 'GrantedOn';       Modified = '';                     Detail = 'PrincipalType' }
        [ordered]@{ Id = 'Group';     Key = 'AAD-Groups';              List = 'Groups';                   Section = 'Groups';                   Area = 'Entra ID';           Kind = 'Group';                               NameFields = @('DisplayName');                              Created = 'CreatedDateTime'; Modified = '';                     Detail = '' }
    )
}

# The areas a results file carries no created or modified dates for, named so
# that an area with no rows is never read as untouched.
function Get-TPChangeTimelineUncovered {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @(
        'Intune device configuration profiles, compliance policies, platform scripts, remediations and apps'
        'Intune endpoint security policies made from the older templates (intents): listed without a date'
        'Exchange Online protection policies (anti-phishing, anti-spam, anti-malware, Safe Links, Safe Attachments), accepted domains and DKIM'
        'Purview retention, DLP and sensitivity label policies'
        'Authentication methods policy, named locations, role assignments and tenant-wide Entra settings'
        'DNS records (SPF, DKIM, DMARC, MTA-STS): DNS keeps no change history'
        'Who made a change: only the unified audit log records that, and this view does not read it'
    )
}

function Read-TPChangeTimelineSource {
    <#
    .SYNOPSIS
        Reads one results file for the change timeline: Metadata, the SHA-256
        of the bytes on disk, and for each source in
        Get-TPChangeTimelineSourceMap its Success flag, collection time,
        section status and, per object, only its name, date and descriptive
        fields as strings.
    .DESCRIPTION
        A JsonDocument is parsed once; nothing else under RawData is
        materialized, and Findings, Exceptions and every other block are never
        read. Throws a fixed sentence (Get-TPResultsFileRefusal, never the
        content) when the file is too large, is not JSON or is not a results
        object. Returns IsIncidentResponse = $true, and nothing else, for an
        incident-response output.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] [string] $Path)

    Set-StrictMode -Version Latest

    $refusal = Get-TPResultsFileRefusal
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item -isnot [System.IO.FileInfo]) { throw $refusal.NotAFile }
    if ($item.Length -gt (Get-TPRunRecordMaxBytes)) { throw $refusal.TooLarge }

    $record = [ordered]@{
        FileName           = $item.Name
        Sha256             = ''
        Metadata           = $null
        IsIncidentResponse = $false
        Sources            = [ordered]@{}
    }
    $kinds = [System.Text.Json.JsonValueKind]
    $prop = {
        param([object] $el, [string] $name)
        if ($null -eq $el -or $el -isnot [System.Text.Json.JsonElement] -or $el.ValueKind -ne $kinds::Object) { return $null }
        $out = [System.Text.Json.JsonElement]::new()
        if ($el.TryGetProperty($name, [ref]$out)) { return $out }
        return $null
    }
    # Strings only: a date is kept as the text the file holds and parsed by
    # the model, so a non-string value is unknown, never coerced.
    $text = {
        param([object] $el)
        if ($null -eq $el -or $el.ValueKind -ne $kinds::String) { return '' }
        return $el.GetString()
    }
    $sectionStates = @(Get-TPSectionStatusName)

    $options = [System.Text.Json.JsonDocumentOptions]::new()
    $options.MaxDepth = 256
    $stream = [System.IO.File]::Open($item.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $record.Sha256 = [System.Convert]::ToHexString($sha.ComputeHash($stream)).ToLowerInvariant() } finally { $sha.Dispose() }
        $null = $stream.Seek(0, [System.IO.SeekOrigin]::Begin)
        try { $doc = [System.Text.Json.JsonDocument]::Parse($stream, $options) } catch { throw $refusal.NotJson }
        try {
            $root = $doc.RootElement
            if ($root.ValueKind -ne $kinds::Object) { throw $refusal.NotResults }
            if ($null -ne (& $prop $root 'DeepDives')) { $record.IsIncidentResponse = $true; return $record }
            $findings = & $prop $root 'Findings'
            if ($null -ne $findings -and $findings.ValueKind -eq $kinds::Array) {
                foreach ($f in $findings.EnumerateArray()) {
                    if ((& $text (& $prop $f 'ControlId')) -match '\A(EMAIL|SIGNIN)-') { $record.IsIncidentResponse = $true; return $record }
                }
            }
            $meta = & $prop $root 'Metadata'
            if ($null -ne $meta -and $meta.ValueKind -eq $kinds::Object) {
                $record.Metadata = $meta.GetRawText() | ConvertFrom-Json -Depth 64 -ErrorAction Stop
            }
            $raw = & $prop $root 'RawData'
            foreach ($src in (Get-TPChangeTimelineSourceMap)) {
                $entry = [ordered]@{ Present = $false; Success = $null; CollectedAt = ''; Section = ''; ItemSections = $null; Items = @() }
                $record.Sources[$src.Id] = $entry
                $keyEl = & $prop $raw $src.Key
                if ($null -eq $keyEl -or $keyEl.ValueKind -ne $kinds::Object) { continue }
                $entry.Present = $true
                $s = & $prop $keyEl 'Success'
                $entry.Success = if ($null -eq $s) { $null } elseif ($s.ValueKind -eq $kinds::True) { $true } elseif ($s.ValueKind -eq $kinds::False) { $false } else { $null }
                $entry.CollectedAt = & $text (& $prop $keyEl 'CollectedAt')
                $data = & $prop $keyEl 'Data'
                if ($src.Section) {
                    $st = & $text (& $prop (& $prop $data 'SectionStatus') $src.Section)
                    $entry.Section = if ($st -cin $sectionStates) { $st } else { '' }
                }
                if ($src.Contains('PerItemSection')) {
                    # Every section's status, as text; a status outside the
                    # known names is kept as '' (not read). $null when the
                    # file records no SectionStatus (an older collector).
                    $ss = & $prop $data 'SectionStatus'
                    if ($null -ne $ss -and $ss.ValueKind -eq $kinds::Object) {
                        $map = [ordered]@{}
                        foreach ($p in $ss.EnumerateObject()) {
                            $v = & $text $p.Value
                            $map[$p.Name] = if ($v -cin $sectionStates) { $v } else { '' }
                        }
                        $entry.ItemSections = $map
                    }
                }
                $list = & $prop $data $src.List
                if ($null -eq $list -or $list.ValueKind -ne $kinds::Array) { continue }
                $fields = @($src.NameFields) + @($src.Created, $src.Modified, $src.Detail, $(if ($src.Contains('PerItemSection')) { $src.PerItemSection })) | Where-Object { $_ } | Select-Object -Unique
                $items = [System.Collections.Generic.List[object]]::new()
                foreach ($o in $list.EnumerateArray()) {
                    if ($o.ValueKind -ne $kinds::Object) { continue }
                    $row = [ordered]@{}
                    foreach ($name in $fields) { $row[$name] = & $text (& $prop $o $name) }
                    $items.Add($row)
                }
                $entry.Items = $items.ToArray()
            }
        } finally { $doc.Dispose() }
    } finally { $stream.Dispose() }
    return $record
}

# Where one object stands against -Since: 'Created since', 'Changed since',
# 'Before' or 'No date recorded'. A pure function the tests drive.
function Get-TPChangeTimelineFlag {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [object] $Created,
        [AllowNull()] [object] $Modified,
        [AllowNull()] [object] $Since
    )
    if ($null -eq $Created -and $null -eq $Modified) { return 'No date recorded' }
    if ($null -eq $Since) { return '' }
    if ($null -ne $Created -and $Created -ge $Since) { return 'Created since' }
    if ($null -ne $Modified -and $Modified -ge $Since) { return 'Changed since' }
    # Created before -Since with no modified date: no later change is recorded,
    # which is not the same as "not changed" (the source keeps no such date).
    return 'Before'
}

function Get-TPChangeTimeline {
    <#
    .SYNOPSIS
        Builds the change-timeline model from one Read-TPChangeTimelineSource
        record.
    .DESCRIPTION
        Returns Available = $false with Refused = $true and a Note for an
        incident-response output or a file with no RawData; Available = $false
        with Refused = $false when no source holds a dated object.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [object] $Record,
        [AllowNull()] [Nullable[datetime]] $Since = $null
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $result = [ordered]@{ Available = $false; Refused = $false; Note = '' }
    if ([bool](Get-TPObjectField -Item $Record -Key 'IsIncidentResponse' -Default $false)) {
        $result.Refused = $true
        $result.Note = 'An incident-response output is not an assessment run; the change timeline reads an assessment results file.'
        return $result
    }
    $sinceUtc = if ($null -ne $Since) { ConvertTo-TPUtcDateTime $Since } else { $null }

    $sources = Get-TPObjectField -Item $Record -Key 'Sources' -Default $null
    $rows = [System.Collections.Generic.List[object]]::new()
    $status = [System.Collections.Generic.List[object]]::new()
    $anyPresent = $false
    foreach ($src in (Get-TPChangeTimelineSourceMap)) {
        $s = Get-TPObjectField -Item $sources -Key $src.Id -Default $null
        $present = [bool](Get-TPObjectField -Item $s -Key 'Present' -Default $false)
        $success = Get-TPObjectField -Item $s -Key 'Success' -Default $null
        $section = [string](Get-TPObjectField -Item $s -Key 'Section' -Default '')
        if ($present) { $anyPresent = $true }
        # Read only when the key is there, Success is positively true and, where
        # a section governs the list, it completed (Truncated is read and named).
        $state = if (-not $present) { 'Not collected' }
                 elseif ($success -ne $true) { 'Collection failed' }
                 elseif ($src.Section -and $section -notin @('Collected', 'Truncated')) { $(if ($section) { "Section $section" } else { 'Section status not recorded' }) }
                 elseif ($section -eq 'Truncated') { 'Read (truncated)' }
                 else { 'Read' }
        # Per-item sections (application grants, one section per resource): an
        # object is listed only when its own section completed. A section that
        # failed (or holds an unknown status) makes the source "Read in part"
        # and is named; NotRun (the resource is not in the tenant) is no
        # failure. No SectionStatus at all (an older results file) reads every
        # object, as Success alone governed it then.
        $itemSections = Get-TPObjectField -Item $s -Key 'ItemSections' -Default $null
        $perItem = $src.Contains('PerItemSection') -and $null -ne $itemSections
        $notRead = @()
        if ($perItem -and $state -eq 'Read') {
            $notRead = @(foreach ($e in $itemSections.GetEnumerator()) { if ([string]$e.Value -notin @('Collected', 'Truncated', 'NotRun')) { [string]$e.Key } })
            $truncatedItems = @(foreach ($e in $itemSections.GetEnumerator()) { if ([string]$e.Value -eq 'Truncated') { [string]$e.Key } })
            if ($notRead.Count -gt 0) { $state = 'Read in part' }
            elseif ($truncatedItems.Count -gt 0) { $state = 'Read (truncated)' }
        }
        $read = $state -in @('Read', 'Read (truncated)', 'Read in part')
        $count = 0; $dated = 0
        if ($read) {
            foreach ($o in @(Get-TPObjectField -Item $s -Key 'Items' -Default @())) {
                if ($perItem) {
                    $sec = [string](Get-TPObjectField -Item $o -Key $src.PerItemSection -Default '')
                    $secState = if ($itemSections.Contains($sec)) { [string]$itemSections[$sec] } else { '' }
                    if ($secState -notin @('Collected', 'Truncated')) { continue }
                }
                $name = (@($src.NameFields | ForEach-Object { [string](Get-TPObjectField -Item $o -Key $_ -Default '') } | Where-Object { $_ }) -join ' / ')
                if (-not $name) { $name = '(no name recorded)' }
                $cRaw = if ($src.Created) { [string](Get-TPObjectField -Item $o -Key $src.Created -Default '') } else { '' }
                $mRaw = if ($src.Modified) { [string](Get-TPObjectField -Item $o -Key $src.Modified -Default '') } else { '' }
                $c = if ($cRaw) { ConvertTo-TPUtcDateTime $cRaw } else { $null }
                $m = if ($mRaw) { ConvertTo-TPUtcDateTime $mRaw } else { $null }
                # A modified date equal to the created date is no later change.
                if ($null -ne $c -and $null -ne $m -and [math]::Abs(($m - $c).TotalSeconds) -lt 1) { $m = $null }
                $latest = @($c, $m) | Where-Object { $null -ne $_ } | Sort-Object -Descending | Select-Object -First 1
                $count++
                if ($null -ne $latest) { $dated++ }
                $rows.Add([ordered]@{
                    Area     = $src.Area
                    Kind     = $src.Kind
                    Name     = $name
                    Detail   = $(if ($src.Detail) { [string](Get-TPObjectField -Item $o -Key $src.Detail -Default '') } else { '' })
                    Created  = $(if ($null -ne $c) { $c.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) } else { '' })
                    Modified = $(if ($null -ne $m) { $m.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) } else { '' })
                    Latest   = $latest
                    Flag     = (Get-TPChangeTimelineFlag -Created $c -Modified $m -Since $sinceUtc)
                })
            }
        }
        $status.Add([ordered]@{ Kind = $src.Kind; Key = $src.Key; State = $state; Objects = $count; Dated = $dated
                                HasCreated = [bool]$src.Created; HasModified = [bool]$src.Modified; NotRead = [string[]]@($notRead) })
    }

    if (-not $anyPresent) {
        $result.Refused = $true
        $result.Note = 'The results file holds none of the raw data this view reads (was it written with -JsonOnly from a run that collected nothing, or by an older tool?).'
        return $result
    }
    if (@($rows | Where-Object { $null -ne $_.Latest }).Count -eq 0) {
        $result.Note = 'No object in the sources read carries a date, so there is no timeline to show.'
        $result['Sources'] = $status.ToArray()
        return $result
    }

    # Newest first; undated rows last.
    $sorted = @($rows | Sort-Object @{ Expression = { if ($null -ne $_.Latest) { 0 } else { 1 } } }, @{ Expression = { $_.Latest }; Descending = $true }, @{ Expression = { $_.Kind } }, @{ Expression = { $_.Name } })
    $flags = @('Created since', 'Changed since', 'Before', 'No date recorded')
    $counts = [ordered]@{}
    foreach ($f in $flags) { $counts[$f] = @($sorted | Where-Object { $_.Flag -eq $f }).Count }

    $meta = Get-TPObjectField -Item $Record -Key 'Metadata' -Default $null
    $domain = ([string](Get-TPObjectField -Item $meta -Key 'TenantDomain' -Default '')).ToLowerInvariant()
    if (-not (Test-TPDomainName -Value $domain)) { $domain = '' }
    $runTime = ConvertTo-TPUtcDateTime (Get-TPObjectField -Item $meta -Key 'AssessmentTime' -Default $null)

    $notes = [System.Collections.Generic.List[string]]::new()
    $notes.Add('A date shows when an object was created or last changed, not who did it. Only the unified audit log records who, and it keeps 180 days on Audit (Standard).')
    $notes.Add('A last-modified date is the most recent change only; earlier changes to the same object are not kept. An object deleted before this run is not listed, and one deleted and re-created carries its new date.')
    $notes.Add('Exchange Online dates (connectors, transport rules) are as the Exchange module returned them and may be in the time zone of the computer that ran the assessment.')
    foreach ($p in @($status | Where-Object { $_.State -eq 'Read in part' })) {
        $notes.Add("$($p.Kind)s were read only in part: not read for $(@($p.NotRead) -join ', '). Those grants are not listed and may have changed.")
    }
    if (@($status | Where-Object { $_.State -eq 'Read (truncated)' }).Count) { $notes.Add('At least one source stopped at its page cap; its list is a lower bound and objects beyond the cap are missing.') }

    $result.Available = $true
    $result['TenantDomain'] = $domain
    $result['RunTime'] = $(if ($null -ne $runTime) { $runTime.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) + ' UTC' } else { 'Not recorded' })
    $result['ToolVersion'] = [string](Get-TPObjectField -Item $meta -Key 'ToolVersion' -Default '')
    $result['FileName'] = [string](Get-TPObjectField -Item $Record -Key 'FileName' -Default '')
    $result['Sha256'] = [string](Get-TPObjectField -Item $Record -Key 'Sha256' -Default '')
    $result['Since'] = $(if ($null -ne $sinceUtc) { $sinceUtc.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { '' })
    $result['Rows'] = $sorted
    $result['Counts'] = $counts
    $result['Sources'] = $status.ToArray()
    $result['Uncovered'] = @(Get-TPChangeTimelineUncovered)
    $result['Headline'] = if ($null -ne $sinceUtc) {
        "$($counts['Created since']) created and $($counts['Changed since']) changed since $($result.Since), of $($sorted.Count) object(s) listed"
    } else { "$($sorted.Count) object(s) listed, newest first" }
    $result['Statement'] = 'This timeline lists only the configuration objects this results file holds a date for, as they stood when the assessment ran. It is not an audit trail and does not show who made a change. Areas listed under "Not covered" carry no dates in the results file and may also have changed.'
    $result['Notes'] = $notes.ToArray()
    return $result
}
