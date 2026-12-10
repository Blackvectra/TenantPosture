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
#          Get-TPGraphAllPages reads a whole paged collection through it.
#          Get-TPGraphErrorInfo / Format-TPGraphError turn a failure into its
#          HTTP status and Graph error code only, never a message body, header
#          or token. Throttling is not retried here: the Microsoft Graph
#          PowerShell SDK's own retry handler (Get-MgRequestContext: MaxRetry,
#          RetryDelay) waits out a 429 by its Retry-After header before the
#          error reaches the caller, so a second retry layer would only
#          multiply the requests.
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

# What a failed Graph request says about itself that is safe to record: the HTTP
# status and Microsoft Graph's error code. Never the exception message, the
# response body or any header, so nothing built from it can carry a token, a
# request header or tenant data (Format-TPGraphError).
# Read from the exception chain without assuming the SDK's exception type:
#   StatusCode        - an HttpResponseMessage on .Response (.StatusCode), an
#                       HttpRequestException's own .StatusCode, or the sentence
#                       "Response status code does not indicate success: <code or
#                       name>"; $null when none says (no response was received)
#   GraphCode         - the first "code" value of the error body in the error
#                       record's ErrorDetails, kept only when it is a plain
#                       identifier (letters, digits, '_', '.', '-'); '' otherwise
#   ExceptionType     - the exception's type name, for a failure with no status
function Get-TPGraphErrorInfo {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] [AllowNull()] [object] $ErrorRecord)

    Set-StrictMode -Version Latest

    $info = [ordered]@{ StatusCode = $null; GraphCode = ''; ExceptionType = '' }
    $ex = $null
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ex = $ErrorRecord.Exception }
    elseif ($ErrorRecord -is [System.Exception]) { $ex = $ErrorRecord }
    if ($null -ne $ex) { $info.ExceptionType = $ex.GetType().Name }

    # A status as an enum, a number or an enum name; $null when it is none of them.
    $toCode = {
        param($v)
        if ($null -eq $v) { return $null }
        if ($v -is [System.Net.HttpStatusCode] -or $v -is [int]) { return [int]$v }
        $s = [string]$v
        if ($s -match '^\d{3}$') { return [int]$s }
        $parsed = [System.Net.HttpStatusCode]::OK
        if ([enum]::TryParse([System.Net.HttpStatusCode], $s, $true, [ref]$parsed)) { return [int]$parsed }
        return $null
    }

    $e = $ex
    for ($depth = 0; $null -ne $e -and $depth -lt 5; $depth++) {
        $resp = Get-TPObjectField -Item $e -Key 'Response' -Default $null
        if ($null -eq $info.StatusCode) {
            $info.StatusCode = & $toCode (Get-TPObjectField -Item $resp -Key 'StatusCode' -Default $null)
        }
        if ($null -eq $info.StatusCode) {
            $info.StatusCode = & $toCode (Get-TPObjectField -Item $e -Key 'StatusCode' -Default $null)
        }
        if ($null -eq $info.StatusCode -and [string]$e.Message -match 'does not indicate success:\s*([A-Za-z0-9]+)') {
            $info.StatusCode = & $toCode $Matches[1]
        }
        $e = $e.InnerException
    }

    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord] -and $null -ne $ErrorRecord.ErrorDetails) {
        if ([string]$ErrorRecord.ErrorDetails.Message -match '"code"\s*:\s*"([A-Za-z][A-Za-z0-9_.\-]{0,99})"') {
            $info.GraphCode = $Matches[1]
        }
    }
    return $info
}

# A failed Graph request as text that is safe to log or keep in a results file:
# "HTTP 403 (Authorization_RequestDenied)", "HTTP 429", or, with no response,
# "no HTTP status (CommandNotFoundException)". Built from Get-TPGraphErrorInfo
# only: no exception message, response body, header or token.
function Format-TPGraphError {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowNull()] [object] $ErrorRecord)

    $i = Get-TPGraphErrorInfo -ErrorRecord $ErrorRecord
    if ($null -ne $i.StatusCode) {
        if ($i.GraphCode) { return "HTTP $($i.StatusCode) ($($i.GraphCode))" }
        return "HTTP $($i.StatusCode)"
    }
    if ($i.ExceptionType) { return "no HTTP status ($($i.ExceptionType))" }
    return 'no HTTP status'
}
