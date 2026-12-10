#Requires -Version 7.0
#
# Invoke-TPGraphRequest.ps1  (v4.12.2)
#
# Dependencies: Microsoft.Graph.Authentication (Invoke-MgGraphRequest)
#
# TenantPosture
# Purpose: Thin, shape-pinning proxy over Invoke-MgGraphRequest. Forces
#          -OutputType HashTable so every collector reads a stable, StrictMode-
#          safe object shape regardless of the installed Microsoft.Graph SDK
#          version. Newer SDK builds return PSCustomObject by default, on which
#          a bare `$resp['@odata.nextLink']` (or `$resp.value`) THROWS under
#          Set-StrictMode -Version Latest when the property is absent — which
#          it is on any single-page (small-tenant) response. Hashtables only
#          return $null on absent keys via INDEX access ($resp['key']) or
#          Get-TPObjectField; a bare dot-read ($resp.key) on a hashtable
#          throws under StrictMode identically to a PSObject, so the existing
#          `?? $default` guards throughout the collectors are StrictMode-safe
#          only when they use index access, never dot-access.
#
#          Root-cause fix for a July-2026 client mass-false-gap run,
#          where ~20 Graph collectors bailed with empty data and the evaluators
#          scored empty as "Gap" (e.g. reported 0 Global Admins when 4 existed).
#          Get-TPGraphAllPages reads a whole paged collection through it;
#          Get-TPGraphErrorInfo reduces a failed request to its HTTP status and
#          Graph error code for the exception record.
#
# Consumes: nothing (stateless).
# Sets:     nothing.
# Graph:    proxies GET requests only (all current call sites are GET).
# Cmdlets:  Invoke-MgGraphRequest (Microsoft.Graph.Authentication).

function Invoke-TPGraphRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string] $Uri,

        [Parameter(Position = 1)]
        [ValidateSet('GET')]
        [string] $Method = 'GET',

        [Parameter()]
        [AllowNull()]
        [System.Collections.IDictionary] $Headers,

        # Pinned to HashTable by default. Exposed so a caller that genuinely
        # needs a raw HttpResponseMessage / Json string can opt out, but the
        # tool's collectors must never pass PSObject — that reintroduces the
        # StrictMode property-access bug this proxy exists to prevent.
        [Parameter()]
        [ValidateSet('HashTable', 'PSObject', 'HttpResponseMessage', 'Json')]
        [string] $OutputType = 'HashTable'
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $splat = @{
        Uri        = $Uri
        Method     = $Method
        OutputType = $OutputType
    }
    if ($PSBoundParameters.ContainsKey('Headers')) { $splat['Headers'] = $Headers }

    return Invoke-MgGraphRequest @splat
}

# Returns every item of a Graph collection, following @odata.nextLink. A list
# read from its first page alone is reported as a full enumeration, so this
# throws instead of returning a partial list: when a response carries no
# 'value' collection, or when the page cap is reached with pages still pending.
# The caller's catch then marks its section unread.
function Get-TPGraphAllPages {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Uri,

        [Parameter()]
        [AllowNull()]
        [System.Collections.IDictionary] $Headers,

        [Parameter()]
        [ValidateRange(1, 1000)]
        [int] $MaxPages = 100
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $items = [System.Collections.Generic.List[object]]::new()
    $next  = $Uri
    $pages = 0
    while ($next) {
        if ($pages -ge $MaxPages) {
            throw "Graph paging stopped at the $MaxPages-page cap with pages still pending for $Uri; the list is incomplete."
        }
        $splat = @{ Uri = $next; Method = 'GET'; ErrorAction = 'Stop' }
        if ($Headers) { $splat['Headers'] = $Headers }
        $resp = Invoke-TPGraphRequest @splat
        # Read 'value' by index, not through Get-TPObjectField: its return
        # unrolls an empty array to $null, which would read as "absent".
        $raw = $null
        if ($resp -is [System.Collections.IDictionary]) {
            if ($resp.Contains('value')) { $raw = $resp['value'] }
        } elseif ($null -ne $resp -and $null -ne $resp.PSObject.Properties['value']) {
            $raw = $resp.PSObject.Properties['value'].Value
        }
        if ($null -eq $raw) { throw "Graph returned no 'value' collection for $next." }
        foreach ($v in @($raw)) { if ($null -ne $v) { $items.Add($v) } }
        # Never Get-TPNestedProperty here: it splits on '.' and reads
        # '@odata' -> 'nextLink', so paging would stop after page one.
        $next = [string](Get-TPObjectField -Item $resp -Key '@odata.nextLink' -Default '')
        $pages++
    }
    return $items.ToArray()
}

# Reads a Graph collection to its last page or to -MaxPages, whichever comes
# first, and says which: Complete is $true only when no @odata.nextLink was left
# unread. For a read whose consumer can use a partial list provided it is told
# (the group hygiene view reports a capped list as "not established"), where
# Get-TPGraphAllPages would throw at the cap. A response with no 'value'
# collection still throws, so the caller's catch marks its section unread.
function Get-TPGraphPagesBounded {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string] $Uri,

        [Parameter()]
        [ValidateRange(1, 1000)]
        [int] $MaxPages = 100,

        # Receives the number of requests made, set even when a later page
        # throws, so a caller with a request budget can charge a read that
        # failed part-way (the failed request counts: it was sent).
        [Parameter()]
        [AllowNull()]
        [ref] $RequestCount
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $items = [System.Collections.Generic.List[object]]::new()
    $next  = $Uri
    $pages = 0
    $requests = 0
    try {
        while ($next -and $pages -lt $MaxPages) {
            $requests++
            $resp = Invoke-TPGraphRequest -Method GET -Uri $next -ErrorAction Stop
            # By index, as in Get-TPGraphAllPages: an empty 'value' is not absent.
            $raw = $null
            if ($resp -is [System.Collections.IDictionary]) {
                if ($resp.Contains('value')) { $raw = $resp['value'] }
            } elseif ($null -ne $resp -and $null -ne $resp.PSObject.Properties['value']) {
                $raw = $resp.PSObject.Properties['value'].Value
            }
            if ($null -eq $raw) { throw "Graph returned no 'value' collection for $next." }
            foreach ($v in @($raw)) { if ($null -ne $v) { $items.Add($v) } }
            $next = [string](Get-TPObjectField -Item $resp -Key '@odata.nextLink' -Default '')
            $pages++
        }
    } finally {
        if ($null -ne $RequestCount) { $RequestCount.Value = $requests }
    }
    return [ordered]@{ Items = $items.ToArray(); Complete = (-not $next); Pages = $pages }
}

# The HTTP status and the Microsoft Graph error code of a failed request, and
# nothing else. The exception message and the response body can carry tenant
# data, request URLs or tokens, so a read that records its failure through this
# keeps only these two values. Status: the exception's Response (the SDK's
# HttpResponseException), else the status name in the SDK's "Response status
# code does not indicate success: <Name> (<Reason>)." sentence, else a 4xx/5xx
# code labeled "status" or "HTTP" in the message. Code: error.code from the error
# JSON the SDK puts in ErrorDetails, kept only when it is a plain identifier.
# Text is "HTTP <status> <code>" with "status not reported" / no code when a
# value was not found.
function Get-TPGraphErrorInfo {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowNull()]
        [object] $ErrorRecord
    )

    Set-StrictMode -Version Latest

    $status = $null
    $code   = ''
    $ex = Get-TPObjectField -Item $ErrorRecord -Key 'Exception' -Default $null
    if ($null -eq $ex -and $ErrorRecord -is [System.Exception]) { $ex = $ErrorRecord }
    $resp = Get-TPObjectField -Item $ex -Key 'Response' -Default $null
    $sc = Get-TPObjectField -Item $resp -Key 'StatusCode' -Default $null
    if ($null -ne $sc) { try { $status = [int]$sc } catch { $status = $null } }
    $msg = [string](Get-TPObjectField -Item $ex -Key 'Message' -Default '')
    if ($null -eq $status -and $msg) {
        $names = @{ BadRequest = 400; Unauthorized = 401; Forbidden = 403; NotFound = 404; MethodNotAllowed = 405; Conflict = 409
                    TooManyRequests = 429; InternalServerError = 500; BadGateway = 502; ServiceUnavailable = 503; GatewayTimeout = 504 }
        $m = [regex]::Match($msg, 'does not indicate success:\s*([A-Za-z]+)')
        if ($m.Success -and $names.ContainsKey($m.Groups[1].Value)) { $status = $names[$m.Groups[1].Value] }
        if ($null -eq $status) {
            # Only a code labeled as a status: a bare number in the text can be
            # a page size or part of a URL.
            $n = [regex]::Match($msg, '(?i)\b(?:status(?:\s*code)?|HTTP)\s*:?\s*\(?([45]\d\d)\b')
            if ($n.Success) { $status = [int]$n.Groups[1].Value }
        }
    }
    $details = [string](Get-TPObjectField -Item (Get-TPObjectField -Item $ErrorRecord -Key 'ErrorDetails' -Default $null) -Key 'Message' -Default '')
    foreach ($text in @($details, $msg)) {
        if (-not $text) { continue }
        $c = [regex]::Match($text, '"code"\s*:\s*"([A-Za-z][A-Za-z0-9_.]{0,99})"')
        if ($c.Success) { $code = $c.Groups[1].Value; break }
    }
    $label = if ($null -ne $status) { "HTTP $status" } else { 'HTTP status not reported' }
    if ($code) { $label += " $code" }
    return [ordered]@{ Status = $status; Code = $code; Text = $label }
}
