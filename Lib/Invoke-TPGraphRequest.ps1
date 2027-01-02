#Requires -Version 7.6
#
# Invoke-TPGraphRequest.ps1  (v4.12.2)
#
# Dependencies: Microsoft.Graph.Authentication (Invoke-MgGraphRequest),
#               Resolve-TPGraphUri (Lib/Get-TPCloudEnvironment.ps1),
#               Get-TPRuleList (Lib/Get-TPObjectField.ps1)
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
#          or token; Get-TPGraphReadFailureNote adds, on a 403, the
#          permission and roles the read needs, and on a 401 that the token
#          was not accepted and the operator must sign in again. Throttling is not retried
#          here: the Microsoft Graph PowerShell SDK's own retry handler
#          (Get-MgRequestContext: MaxRetry, RetryDelay) waits out a 429 by its
#          Retry-After header before the error reaches the caller, so a second
#          retry layer would only multiply the requests.
#
# Consumes: the signed-in Graph session's Environment (Resolve-TPGraphUri,
#           Lib/Get-TPCloudEnvironment.ps1), to send a request written for
#           https://graph.microsoft.com to the Graph host of that cloud.
# Sets:     no raw-data key. Module state: $script:TPGraphRequestStats, the
#           request counters the run log reads (Get-TPGraphRequestStats), and
#           $script:TPGraphSessionRefused, set by Connect-TPServices when the
#           run refused the Graph session (Set-TPGraphSessionRefused).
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

    # The run refused this session (another tenant, cloud or account), but it is
    # still open in the window. Collectors that run for Exchange read Graph too,
    # and would store the other tenant's answer under this client's name.
    if (Test-TPGraphSessionRefused) {
        throw 'Microsoft Graph was not connected for this run; not read.'
    }

    # A URI written for the worldwide Graph host goes to the host of the
    # cloud the session signed in to (-Environment gcchigh or dod).
    $splat = @{
        Uri        = (Resolve-TPGraphUri -Uri $Uri)
        Method     = $Method
        OutputType = $OutputType
    }
    if ($PSBoundParameters.ContainsKey('Headers')) { $splat['Headers'] = $Headers }

    # Counted for the run log (Get-TPGraphRequestStats): every request sent,
    # and every one that failed by its HTTP status. A 429 the SDK waited out
    # and then completed is not seen here; only a final failure is.
    $stats = Get-TPGraphRequestStatsTable
    $stats.Requests++
    try {
        return Invoke-MgGraphRequest @splat
    } catch {
        $stats.Failed++
        $code = $null
        try { $code = (Get-TPGraphErrorInfo $_).StatusCode } catch { $code = $null }
        $key = if ($null -ne $code) { [string][int]$code } else { 'none' }
        if ($stats.ByStatus.Contains($key)) { $stats.ByStatus[$key]++ } else { $stats.ByStatus[$key] = 1 }
        throw
    }
}

# Whether the run may read Graph at all. Connect-TPServices sets it when it ends
# without a Graph session it accepts; the next connection attempt and
# Clear-TPState lift it.
function Set-TPGraphSessionRefused {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [bool] $Refused)
    $script:TPGraphSessionRefused = $Refused
}

function Test-TPGraphSessionRefused {
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $v = Get-Variable -Name TPGraphSessionRefused -Scope Script -ErrorAction SilentlyContinue
    return ($null -ne $v -and $v.Value -eq $true)
}

# The module's Graph request counters, created on first use (a test that
# dot-sources this file alone gets its own).
function Get-TPGraphRequestStatsTable {
    [CmdletBinding()]
    param()
    $v = Get-Variable -Name TPGraphRequestStats -Scope Script -ErrorAction SilentlyContinue
    if ($null -eq $v -or $null -eq $v.Value) {
        $script:TPGraphRequestStats = [ordered]@{ Requests = 0; Failed = 0; ByStatus = [ordered]@{} }
    }
    return $script:TPGraphRequestStats
}

# A copy of the Graph request counters since the last reset: Requests (sent
# through Invoke-TPGraphRequest, so every page of a paged read counts), Failed,
# and ByStatus (failures by HTTP status; 'none' when no response came back).
# The few direct Invoke-MgGraphRequest calls outside the wrapper are not counted.
function Get-TPGraphRequestStats {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    $t = Get-TPGraphRequestStatsTable
    $by = [ordered]@{}
    foreach ($k in @($t.ByStatus.Keys)) { $by[$k] = $t.ByStatus[$k] }
    return [ordered]@{ Requests = $t.Requests; Failed = $t.Failed; ByStatus = $by }
}

function Reset-TPGraphRequestStats {
    [CmdletBinding()]
    param()
    $script:TPGraphRequestStats = [ordered]@{ Requests = 0; Failed = 0; ByStatus = [ordered]@{} }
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
        # Get-TPRuleList, not Get-TPObjectField: the latter's return unrolls an
        # empty array to $null, which would read as "absent".
        $raw = Get-TPRuleList -Item $resp -Key 'value'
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
            # As in Get-TPGraphAllPages: an empty 'value' is not absent.
            $raw = Get-TPRuleList -Item $resp -Key 'value'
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
#                       HttpRequestException's own .StatusCode, the sentence
#                       "Response status code does not indicate success: <code or
#                       name>", or else a 4xx/5xx code labeled "status" or "HTTP"
#                       in the message (a bare number can be a page size or part
#                       of a URL); $null when none says (no response was received)
#   GraphCode         - the first "code" value of the error JSON in the error
#                       record's ErrorDetails, else in the exception message, kept
#                       only when it is a plain identifier (letters, digits, '_',
#                       '.', '-'); '' otherwise
#   ExceptionType     - the exception's type name, for a failure with no status
function Get-TPGraphErrorInfo {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory, Position = 0)] [AllowNull()] [object] $ErrorRecord)

    Set-StrictMode -Version Latest

    $info = [ordered]@{ StatusCode = $null; GraphCode = ''; ExceptionType = '' }
    $ex = $null
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ex = $ErrorRecord.Exception }
    elseif ($ErrorRecord -is [System.Exception]) { $ex = $ErrorRecord }
    if ($null -ne $ex) { $info.ExceptionType = $ex.GetType().Name }

    # A status as an enum, a number or an enum name; $null when it is none of them
    # or falls outside 100-599 (TryParse accepts any number as an enum value).
    $toCode = {
        param($v)
        if ($null -eq $v) { return $null }
        $n = $null
        if ($v -is [System.Net.HttpStatusCode] -or $v -is [int]) { $n = [int]$v }
        elseif ([string]$v -match '^\d{3}$') { $n = [int][string]$v }
        else {
            $parsed = [System.Net.HttpStatusCode]::OK
            if ([enum]::TryParse([System.Net.HttpStatusCode], [string]$v, $true, [ref]$parsed)) { $n = [int]$parsed }
        }
        if ($null -ne $n -and $n -ge 100 -and $n -le 599) { return $n }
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
        if ($null -eq $info.StatusCode -and [string]$e.Message -match '(?i)\b(?:status(?:\s*code)?|HTTP)\s*:?\s*\(?([45]\d\d)\b') {
            $info.StatusCode = & $toCode $Matches[1]
        }
        $e = $e.InnerException
    }

    $details = ''
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord] -and $null -ne $ErrorRecord.ErrorDetails) {
        $details = [string]$ErrorRecord.ErrorDetails.Message
    }
    $message = if ($null -ne $ex) { [string]$ex.Message } else { '' }
    foreach ($text in @($details, $message)) {
        if ($text -and $text -match '"code"\s*:\s*"([A-Za-z][A-Za-z0-9_.\-]{0,99})"') {
            $info.GraphCode = $Matches[1]
            break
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
    param([Parameter(Mandatory, Position = 0)] [AllowNull()] [object] $ErrorRecord)

    $i = Get-TPGraphErrorInfo -ErrorRecord $ErrorRecord
    if ($null -ne $i.StatusCode) {
        if ($i.GraphCode) { return "HTTP $($i.StatusCode) ($($i.GraphCode))" }
        return "HTTP $($i.StatusCode)"
    }
    if ($i.ExceptionType) { return "no HTTP status ($($i.ExceptionType))" }
    return 'no HTTP status'
}

# The reason a collector records for a Graph read that failed: the status and
# Graph error code (Format-TPGraphError), and on a 401 or 403 the permission the
# read needs and the least privileged roles a delegated sign-in needs. A 403 is
# never retried and never answered by a read elsewhere that needs broader
# rights; the caller marks the section Failed.
function Get-TPGraphReadFailureNote {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $ErrorRecord,
        # The least privileged Graph permission the read needs.
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Permission,
        # The least privileged directory roles a delegated caller needs, as prose.
        [string] $DelegatedRoles
    )
    $status = (Get-TPGraphErrorInfo -ErrorRecord $ErrorRecord).StatusCode
    $text = Format-TPGraphError -ErrorRecord $ErrorRecord
    # A 401 is a token Graph did not accept (missing, invalid or expired), not
    # a missing permission (Learn, "Resolve Microsoft Graph authorization
    # errors"); naming a permission there sends the operator to re-consent an
    # app that is already consented. A Conditional Access block is a 403
    # (insufficient_claims, Learn, "Microsoft Graph error responses").
    if ($status -eq 401) {
        return "${text}: Microsoft Graph did not accept the session's access token (missing, invalid or expired), so the read was not attempted. Sign in again and rerun; this is not a missing permission."
    }
    if ($status -eq 403) {
        $role = if ($DelegatedRoles) { " For a delegated sign-in the account also needs a role that can read it ($DelegatedRoles)." } else { '' }
        return "${text}: Microsoft Graph refused the read. It needs the $Permission permission, granted with admin consent in this tenant.$role"
    }
    if ($status -eq 429) {
        return "${text}: Microsoft Graph throttled the read and the Graph SDK's retries, which wait as long as Retry-After says, did not get an answer."
    }
    return $text
}
