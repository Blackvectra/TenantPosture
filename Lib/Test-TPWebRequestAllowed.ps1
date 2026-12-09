#Requires -Version 7.0
#
# Test-TPWebRequestAllowed.ps1
# TenantPosture
#
# The request policy for the local web GUI (Start-TPWebServer), as one pure
# function so it is tested without a server. The server binds 127.0.0.1 only,
# which keeps the network out but not the operator's own browser: any web page
# they have open can talk to a loopback port. Two attacks follow, and this is the
# whole defense against both.
#
#   DNS rebinding. A page on evil.example makes its name resolve to 127.0.0.1;
#   the browser then treats the GUI as same-origin with evil.example and lets the
#   page READ it (reports, run list, the report site). The request still names
#   its own host, so the server refuses every request whose Host header is not
#   one it is meant to be reached as. This is the check that closes it.
#
#   Cross-site request forgery. A page can make the browser POST a form to
#   127.0.0.1:<port> with a perfectly good Host. The server has no route that
#   changes anything (the scan-launch route was removed; every route is a GET),
#   so there is nothing for such a request to reach today. The rule stays so
#   that a write route added later is covered from its first commit: a page
#   cannot send a JSON body, set a custom content type, or pass a CORS preflight
#   (the server sends no CORS headers), so anything but GET/HEAD must carry
#   application/json, must come from this server's own origin when the browser
#   says where it came from, and must not be marked cross-site by Fetch Metadata.
#
# What this is not a defense against: a program running as the operator can send
# any header it likes, so it can send a right Host and no Origin. That is local
# code, which the loopback bind and the operating system own; this policy decides
# what a BROWSER may do. So a request that carries neither Origin nor
# Sec-Fetch-Site is taken to be a non-browser caller and is allowed when it meets
# the Host rule and, for a write, the JSON rule. A web page cannot take that path:
# a cross-site write from a browser carries Origin (and, in current engines,
# Sec-Fetch-Site), and the content-type rule alone already stops a form or a
# no-preflight fetch. The residual risk is a browser old enough to send neither
# header, which still cannot send JSON without a preflight this server never grants.
#
# The verdict carries a Reason for tests and logs; the Message is fixed text and
# never echoes the request. Both rejections are 403.
#
# Consumed:  nothing. Reads no file, makes no call.
# Graph scopes / cmdlets used: none.

function Test-TPWebRequestAllowed {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # The HTTP method, as received.
        [Parameter(Mandatory)] [string] $Method,

        # The Host header, exactly as received. Missing is not allowed.
        [Parameter()] [AllowNull()] [AllowEmptyString()] [string] $HostHeader,

        # Origin / Content-Type / Sec-Fetch-Site headers, when sent.
        [Parameter()] [AllowNull()] [AllowEmptyString()] [string] $Origin,
        [Parameter()] [AllowNull()] [AllowEmptyString()] [string] $ContentType,
        [Parameter()] [AllowNull()] [AllowEmptyString()] [string] $SecFetchSite,

        # The port the server listens on, and the scheme it serves (the server,
        # which chooses its protocol, says which; the policy hard-codes neither).
        [Parameter(Mandatory)] [ValidateRange(1, 65535)] [int] $Port,
        [Parameter()] [ValidateSet('http', 'https')] [string] $Scheme = 'http'
    )

    Set-StrictMode -Version Latest

    $deny = {
        param($Reason)
        [pscustomobject]@{ Allowed = $false; HttpStatus = 403; Reason = $Reason; Message = 'Forbidden.' }
    }

    # The names this server answers to: the loopback address and localhost on its
    # own port, and no other. There is no option that adds one (a tunnel or port
    # forward would hand the GUI to whoever can reach the other end, which is what
    # the loopback bind exists to prevent). Exact match, case-insensitive: no
    # wildcards, no suffix match, no trailing-dot variants. Ordinal comparison,
    # never -in / -eq: those are culture-aware and ignore characters such as a
    # soft hyphen or a NUL appended to the header, so a Host that is not ours
    # compared equal to one that is.
    $hosts = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    [void]$hosts.Add("127.0.0.1:$Port")
    [void]$hosts.Add("localhost:$Port")

    if ([string]::IsNullOrEmpty($HostHeader) -or -not $hosts.Contains($HostHeader)) { return (& $deny 'HostNotAllowed') }

    # Safe methods read; they cannot change anything, and a page that reads them
    # cross-origin is stopped by the Host check above and by the response headers.
    if ($Method -in @('GET', 'HEAD')) {
        return [pscustomobject]@{ Allowed = $true; HttpStatus = 200; Reason = ''; Message = '' }
    }

    # Anything else changes state. JSON only: a cross-site form cannot send it
    # without a preflight, and no preflight is ever answered.
    $mediaType = if ($ContentType) { ($ContentType -split ';', 2)[0].Trim() } else { '' }
    if ($mediaType -ne 'application/json') { return (& $deny 'ContentTypeNotJson') }

    # A browser says where a request came from. Present, it must be this server.
    # Absent means a client that is not a browser, which is not a CSRF vector.
    # "null" (a sandboxed frame, a file: page) is never this server.
    if ($Origin) {
        $origins = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($h in $hosts) { [void]$origins.Add("${Scheme}://$h") }
        if (-not $origins.Contains($Origin)) { return (& $deny 'OriginNotAllowed') }
    }

    # Fetch Metadata, where the browser sends it: only a request from this
    # origin, or one the user started by hand (none), may change state.
    if ($SecFetchSite) {
        $sameOrUser = [System.Collections.Generic.HashSet[string]]::new([string[]]@('same-origin', 'none'), [System.StringComparer]::OrdinalIgnoreCase)
        if (-not $sameOrUser.Contains($SecFetchSite)) { return (& $deny 'FetchSiteNotSameOrigin') }
    }

    return [pscustomobject]@{ Allowed = $true; HttpStatus = 200; Reason = ''; Message = '' }
}

# The launch key of the local web GUI (Start-TPWebServer). Binding to 127.0.0.1
# keeps the network out, but not the other accounts on this computer: any of
# them can connect to the loopback port, send a right Host, and read every
# report the tool otherwise writes for the operator alone
# (Set-TPSensitiveFileAcl). The server makes one random key per start and opens
# the browser at /?key=<key>; that answer sets the key as a cookie, and every
# request must carry the cookie (or be that first address). This is the
# comparison, as one pure function so it is tested without a server.
#
#   -CookieHeader  the Cookie header, exactly as received
#   -QueryKey      the value of the key query parameter, when sent
#   -Path          the request path; the query key counts on '/' only
#   -Expected      the key this server made: 64 lower-case hex characters
#   -CookieName    the cookie's name (it carries the port: a browser keeps
#                  cookies apart by host, not by port)
#
# Returns Allowed, and FromUrl: $true when the key came in the address and not
# in the cookie, which the server answers by setting the cookie. Never echoes
# what was presented.
function Test-TPWebGuiKey {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter()] [AllowNull()] [AllowEmptyString()] [string] $CookieHeader,
        [Parameter()] [AllowNull()] [AllowEmptyString()] [string] $QueryKey,
        [Parameter()] [AllowNull()] [AllowEmptyString()] [string] $Path,
        [Parameter(Mandatory)] [ValidatePattern('\A[0-9a-f]{64}\z', Options = 'None')] [string] $Expected,
        [Parameter(Mandatory)] [ValidatePattern('\A[A-Za-z0-9_]{1,64}\z', Options = 'None')] [string] $CookieName
    )

    Set-StrictMode -Version Latest

    # Exactly the key's shape, then every character compared, with no early
    # exit at the first difference.
    $matches64 = {
        param([string] $Presented)
        if ($Presented -cnotmatch '\A[0-9a-f]{64}\z') { return $false }
        $diff = 0
        for ($i = 0; $i -lt 64; $i++) { $diff = $diff -bor ([int]$Presented[$i] -bxor [int]$Expected[$i]) }
        return ($diff -eq 0)
    }

    # The cookie first: a browser that already holds it is the usual case.
    if (-not [string]::IsNullOrEmpty($CookieHeader)) {
        foreach ($pair in ($CookieHeader -split ';')) {
            $kv = @($pair.Trim() -split '=', 2)
            if ($kv.Count -eq 2 -and [string]::Equals($kv[0], $CookieName, [System.StringComparison]::Ordinal) -and (& $matches64 ([string]$kv[1]))) {
                return [pscustomobject]@{ Allowed = $true; FromUrl = $false }
            }
        }
    }
    # Then the address the server opened. A cookie left by an earlier start on
    # the same port holds an old key, so it never hides a right key here.
    if ([string]::Equals($Path, '/', [System.StringComparison]::Ordinal) -and (& $matches64 ([string]$QueryKey))) {
        return [pscustomobject]@{ Allowed = $true; FromUrl = $true }
    }
    return [pscustomobject]@{ Allowed = $false; FromUrl = $false }
}
