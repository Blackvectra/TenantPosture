#Requires -Version 7.6
#
# Get-TPWebRunIndex.ps1
# TenantPosture
#
# The run listing for the local web GUI (Start-TPWebServer): which assessment
# runs exist under the output folder, what to call each, and whether it has a
# report and a report site. Pure functions over files: no Pode, no network, no
# tenant call. The path guard lives apart, in Resolve-TPWebRunPath.ps1; the
# listing asks it whether a link would be served, so a row is only ever offered
# a link the server will answer.
#
# Every output layout is listed (Get-TPRunResultsFile, Resolve-TPRunFolder.ps1):
#   - run folder:    output\<domain>\<time>\internal\<base>-results.json
#   - tenant folder: output\<domain>\<base>-results.json  (older batch and GUI runs)
#   - flat:          output\<base>-results.json            (older command-line runs)
#
# Pode runs every route body in a runspace built from a default session state,
# so module functions are not visible there; Start-TPWebServer loads these
# files into those runspaces with Use-PodeScript.
#
# Consumed:  Get-TPObjectField, Test-TPDomainName, Resolve-TPWebRunPath /
#            Get-TPWebFlatSegment
# Reads:     ./output/ *-results.json (Metadata only) and, optionally,
#            Config/clients.json (to name a flat run the way its client is named)
# Graph scopes / cmdlets used: none.

# Results files that are not tenant assessments and must never be listed:
# incident-response mailbox runs (-email-results.json) and sign-in triage
# (-signin-triage*). Neither has an assessment report to open.
function Test-TPWebRunResultName {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Name)

    if ($Name -notmatch '-results\.json\z') { return $false }
    if ($Name -match '-email-results\.json\z') { return $false }
    if ($Name -match '-signin-triage') { return $false }
    return $true
}

# Metadata.TenantDomain and Metadata.TenantId as recorded in a results file;
# either is '' when absent or not usable. Only the Metadata object is
# materialized: a results file holds the whole raw inventory, and
# ConvertFrom-Json on a 15 MB file took 6 s against 0.1 s here. The top-level key
# order is not stable between runs (hashtable order), so the head of the file
# cannot be read instead. Unreadable or oversized files return empty values and
# the caller falls back to the file name.
# The origin (scheme and host) a brand logo URL would need in the image policy:
# only an absolute https URL yields one; anything else is '' and allows nothing.
# One rule for the active profile (Start-TPWebServer) and for the Brand a results
# file recorded, so a report made under another profile is judged the same way.
function ConvertTo-TPWebImageOrigin {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter()] [AllowNull()] [AllowEmptyString()] [string] $Url)
    $uri = $null
    if ($Url -and [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$uri) -and $uri.Scheme -eq 'https') {
        # Scheme, host and a non-default port only: a CSP host source has no
        # userinfo (GetLeftPart(Authority) would keep `user:token@`, an invalid
        # source that also copied the credential into every policy header).
        $hostAndPort = $uri.GetComponents([System.UriComponents]::Host -bor [System.UriComponents]::Port, [System.UriFormat]::UriEscaped)
        if (-not $hostAndPort) { return '' }
        return ('https://' + $hostAndPort)
    }
    return ''
}

# The img-src value for one served report: the server's own sources plus the
# origin of the logo that run's results file recorded under Metadata.Brand,
# when it is not among them already. A report made under another profile, or
# before the active profile's LogoUrl changed, embeds the URL its own run
# recorded; a policy built from the active profile alone would block it.
function Get-TPWebRunImageSources {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $ReportPath,
        [Parameter(Mandatory)] [string] $Id,
        [Parameter(Mandatory)] [string] $ImgSrc,
        [Parameter()] [AllowNull()] [hashtable] $Cache
    )
    Set-StrictMode -Version Latest
    # The report sits beside its run's results file: <dir>\<Id>-results.json
    # for the assessment report, <dir>\<Id>-report\<page> for a site page.
    $dir = Split-Path -Parent $ReportPath
    if ((Split-Path -Leaf $dir) -eq ($Id + '-report')) { $dir = Split-Path -Parent $dir }
    if ((Split-Path -Leaf $dir) -eq 'client') {
        # A run in its own folder keeps the results file in internal\.
        $inRun = Join-Path (Split-Path -Parent $dir) 'internal'
        if (Test-Path -LiteralPath (Join-Path $inRun ($Id + '-results.json')) -PathType Leaf) { $dir = $inRun }
    }
    $results = Join-Path $dir ($Id + '-results.json')
    $origins = [System.Collections.Generic.List[string]]::new()
    if (Test-Path -LiteralPath $results -PathType Leaf) {
        $meta = Get-TPWebRunMetadata -File (Get-Item -LiteralPath $results) -Cache $Cache
        $origin = [string](Get-TPObjectField -Item $meta -Key 'LogoOrigin' -Default '')
        if ($origin) { $origins.Add($origin) }
    }
    # No origin from the metadata (no results file beside the report, or one
    # the reader does not open: it stops at 128 MB so the listing stays
    # responsive): the report itself says which logo it embeds. Only the
    # https origins of <img src> in its first 256 KB, where the header is.
    if ($origins.Count -eq 0) {
        foreach ($o in (Get-TPWebReportImageOrigins -Path $ReportPath)) { $origins.Add($o) }
    }
    $have = [System.Collections.Generic.List[string]]::new()
    foreach ($src in @($ImgSrc -split '\s+' | Where-Object { $_ })) { $have.Add($src) }
    foreach ($o in $origins) { if (-not $have.Contains($o)) { $have.Add($o) } }
    return ($have -join ' ')
}

# The https origins of the <img src="..."> tags in the head of a report file,
# bounded to its first 256 KB. The fallback when a run's metadata gives no
# logo origin; never anything but an absolute https origin.
function Get-TPWebReportImageOrigins {
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Path)
    Set-StrictMode -Version Latest
    $found = [System.Collections.Generic.List[string]]::new()
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $buffer = [byte[]]::new(262144)
            $read = $stream.Read($buffer, 0, $buffer.Length)
        } finally { $stream.Dispose() }
        $text = [System.Text.Encoding]::UTF8.GetString($buffer, 0, $read)
        foreach ($m in [regex]::Matches($text, '<img\b[^>]*?\bsrc\s*=\s*["'']([^"'']+)["'']', 'IgnoreCase')) {
            $origin = ConvertTo-TPWebImageOrigin -Url $m.Groups[1].Value
            if ($origin -and -not $found.Contains($origin)) { $found.Add($origin) }
        }
    } catch { Write-Verbose "Report image origins not read from $Path : $($_.Exception.Message)" }
    return $found.ToArray()
}

function Read-TPWebRunMetadata {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [string] $Path)

    Set-StrictMode -Version Latest

    $empty    = [pscustomobject]@{ TenantDomain = ''; TenantId = ''; LogoOrigin = ''; Purpose = '' }
    $maxBytes = 128MB
    try {
        if ((Get-Item -LiteralPath $Path -ErrorAction Stop).Length -gt $maxBytes) { return $empty }
        # FileShare ReadWrite: a scan that is still writing must not make the
        # listing throw.
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $doc = [System.Text.Json.JsonDocument]::Parse($stream)
            try {
                if ($doc.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { return $empty }
                $el = [System.Text.Json.JsonElement]::new()
                if (-not $doc.RootElement.TryGetProperty('Metadata', [ref]$el)) { return $empty }
                if ($el.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { return $empty }
                $meta = $el.GetRawText() | ConvertFrom-Json -ErrorAction Stop
            } finally { $doc.Dispose() }
        } finally { $stream.Dispose() }

        $domain = [string](Get-TPObjectField -Item $meta -Key 'TenantDomain' -Default '')
        # Only a domain name is used as a label. 'Unknown', which a replay of a
        # file with no metadata records, is a single label and so is dropped here.
        if (-not (Test-TPDomainName -Value $domain)) { $domain = '' }
        $tenantId = [string](Get-TPObjectField -Item $meta -Key 'TenantId' -Default '')
        $tenantId = if ($tenantId -cmatch '\A[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\z') { $tenantId.ToLowerInvariant() } else { '' }
        # The brand the run was published with: its logo origin is what the image
        # policy must allow when this run's report is served.
        $brand = Get-TPObjectField -Item $meta -Key 'Brand' -Default $null
        $logoOrigin = ConvertTo-TPWebImageOrigin -Url ([string](Get-TPObjectField -Item $brand -Key 'LogoUrl' -Default ''))
        # Why the run was made: 'AiReadiness' for a run made for the AI readiness
        # review (Metadata.ControlSelection.Purpose), '' for any other run. Only
        # the one known value is passed on.
        $purpose = [string](Get-TPObjectField -Item (Get-TPObjectField -Item $meta -Key 'ControlSelection' -Default $null) -Key 'Purpose' -Default '')
        if ($purpose -cne 'AiReadiness') { $purpose = '' }
        return [pscustomobject]@{ TenantDomain = $domain; TenantId = $tenantId; LogoOrigin = $logoOrigin; Purpose = $purpose }
    } catch {
        Write-Verbose "Metadata not read from $Path : $($_.Exception.Message)"
        return $empty
    }
}

# Read-TPWebRunMetadata, remembered per file until its length or write time
# changes, so polling the list does not re-read every results file. -Cache is a
# synchronized hashtable shared by the server's route runspaces.
function Get-TPWebRunMetadata {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [System.IO.FileInfo] $File,
        [Parameter()] [AllowNull()] [hashtable] $Cache
    )

    Set-StrictMode -Version Latest

    $key   = $File.FullName
    $stamp = '{0}|{1}' -f $File.Length, $File.LastWriteTimeUtc.Ticks
    if ($null -ne $Cache -and $Cache.ContainsKey($key)) {
        $hit = $Cache[$key]
        if ([string](Get-TPObjectField -Item $hit -Key 'Stamp' -Default '') -eq $stamp) {
            return (Get-TPObjectField -Item $hit -Key 'Metadata')
        }
    }
    $meta = Read-TPWebRunMetadata -Path $File.FullName
    if ($null -ne $Cache) { $Cache[$key] = @{ Stamp = $stamp; Metadata = $meta } }
    return $meta
}

# Config/clients.json as a lookup from what a results file records to the name
# the client is filed under. A GUI or batch run is saved under the client's
# TenantDomain, but a results file records the tenant's INITIAL domain (the
# .onmicrosoft.com one: Connect-TPServices prefers isInitial), so the same
# client would be two names. Keys: "id:<tenant guid>" and "org:<DelegatedOrg>",
# both lowercase. Unreadable or absent: an empty map, and labels fall back to what
# the results file says. Only domain-shaped values are used.
function Get-TPWebClientMap {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter()] [AllowNull()] [AllowEmptyString()] [string] $ClientsFile)

    Set-StrictMode -Version Latest

    $map = @{}
    if ([string]::IsNullOrEmpty($ClientsFile) -or -not (Test-Path -LiteralPath $ClientsFile -PathType Leaf)) { return $map }
    try {
        $raw = Get-Content -LiteralPath $ClientsFile -Raw -Encoding utf8 | ConvertFrom-Json -ErrorAction Stop
    } catch {
        Write-Verbose "clients.json not read: $($_.Exception.Message)"
        return $map
    }
    foreach ($client in @(Get-TPObjectField -Item $raw -Key 'clients' -Default @())) {
        $domain = [string](Get-TPObjectField -Item $client -Key 'TenantDomain' -Default '')
        if (-not (Test-TPDomainName -Value $domain)) { continue }
        $tenantId = ([string](Get-TPObjectField -Item $client -Key 'TenantId' -Default '')).ToLowerInvariant()
        if ($tenantId -cmatch '\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z') { $map["id:$tenantId"] = $domain }
        $org = ([string](Get-TPObjectField -Item $client -Key 'DelegatedOrg' -Default '')).ToLowerInvariant()
        if (Test-TPDomainName -Value $org) { $map["org:$org"] = $domain }
    }
    return $map
}

# What to call a flat-layout run, most specific first: the client it belongs to
# in clients.json (by tenant id, then by routing domain), else the domain its
# results file records, else the tenant tag in the file name
# (<tag>-<yyyyMMdd-HHmmss>-results.json; the tag is only the first label of the
# domain). A label is for display and is never used to build a path.
function Resolve-TPWebRunLabel {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [System.IO.FileInfo] $File,
        [Parameter(Mandatory)] [AllowNull()] [object] $Metadata,
        [Parameter()] [AllowNull()] [hashtable] $ClientMap
    )

    Set-StrictMode -Version Latest

    $domain   = [string](Get-TPObjectField -Item $Metadata -Key 'TenantDomain' -Default '')
    $tenantId = [string](Get-TPObjectField -Item $Metadata -Key 'TenantId' -Default '')
    if ($null -ne $ClientMap) {
        if ($tenantId -and $ClientMap.ContainsKey("id:$tenantId")) { return [string]$ClientMap["id:$tenantId"] }
        $orgKey = "org:$($domain.ToLowerInvariant())"
        if ($domain -and $ClientMap.ContainsKey($orgKey)) { return [string]$ClientMap[$orgKey] }
    }
    if ($domain) { return $domain }

    $tag = $File.BaseName -replace '-results\z', ''
    $tag = $tag -replace '-\d{8}-\d{6}\z', ''
    if ($tag -match '\A\d{8}-\d{6}\z') { $tag = '' }
    $tag = ($tag -replace '[\p{C}]', '').Trim()
    if ($tag.Length -gt 253) { $tag = $tag.Substring(0, 253) }
    if ($tag) { return $tag }
    return '(unknown tenant)'
}

# Every assessment run under the output folder, newest first, one row each.
#   id        base name of the run (the file name without -results.json)
#   tenant    display label (folder name, or Resolve-TPWebRunLabel for a flat run)
#   folder    the address segment the report and site routes take
#   layout    'tenant-folder' | 'flat'
#   timestamp results file write time, yyyy-MM-dd HH:mm:ss
#   sizeKb    results file size
#   hasReport the single-page report exists and the report route would serve it
#   hasSite   the multi-page report site exists and its pages would be served
#   purpose   'AiReadiness' for a run made for the AI readiness review, else ''
function Get-TPWebRunList {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [string] $OutputRoot,
        [Parameter()] [AllowNull()] [AllowEmptyString()] [string] $ClientsFile,
        [Parameter()] [AllowNull()] [hashtable] $MetadataCache
    )

    Set-StrictMode -Version Latest

    if (-not (Test-Path -LiteralPath $OutputRoot -PathType Container)) { return @() }

    $flat    = Get-TPWebFlatSegment
    $entries = [System.Collections.Generic.List[object]]::new()

    foreach ($file in @(Get-TPRunResultsFile -Folder $OutputRoot)) {
        if (Test-TPWebRunResultName -Name $file.Name) {
            $entries.Add([pscustomobject]@{ File = $file; Folder = $flat; Layout = 'flat'; Label = $null })
        }
    }
    foreach ($dir in @(Get-ChildItem -LiteralPath $OutputRoot -Directory -ErrorAction SilentlyContinue)) {
        # The reserved segment is never a tenant folder.
        if ($dir.Name -eq $flat) { continue }
        foreach ($file in @(Get-TPRunResultsFile -Folder $dir.FullName)) {
            if (Test-TPWebRunResultName -Name $file.Name) {
                $entries.Add([pscustomobject]@{ File = $file; Folder = $dir.Name; Layout = 'tenant-folder'; Label = $dir.Name })
            }
        }
    }

    # Read once per listing, and only when a flat run needs it.
    $clientMap = $null
    if (@($entries | Where-Object { $_.Layout -eq 'flat' }).Count -gt 0) { $clientMap = Get-TPWebClientMap -ClientsFile $ClientsFile }

    # A list, not `$rows = foreach ...`: a loop that yields nothing assigns
    # $null, and @($null).Count is 1, which would serialize as [null].
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($e in @($entries | Sort-Object { $_.File.LastWriteTime } -Descending)) {
        $file  = $e.File
        $base  = $file.BaseName -replace '-results\z', ''
        $meta  = Get-TPWebRunMetadata -File $file -Cache $MetadataCache
        $label = if ($e.Layout -eq 'flat') {
            Resolve-TPWebRunLabel -File $file -Metadata $meta -ClientMap $clientMap
        } else { $e.Label }

        $report = Resolve-TPWebRunPath -OutputRoot $OutputRoot -Folder $e.Folder -Id $base -Kind Report
        $site   = Resolve-TPWebRunPath -OutputRoot $OutputRoot -Folder $e.Folder -Id $base -Kind SitePage -Page 'index.html'

        $rows.Add([ordered]@{
            id        = $base
            tenant    = $label
            folder    = $e.Folder
            layout    = $e.Layout
            timestamp = $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture)
            sizeKb    = [int]($file.Length / 1KB)
            hasReport = ($report.Status -eq 'Ok')
            hasSite   = ($site.Status -eq 'Ok')
            purpose   = [string](Get-TPObjectField -Item $meta -Key 'Purpose' -Default '')
        })
    }
    return $rows.ToArray()
}
