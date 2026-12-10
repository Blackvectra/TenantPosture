#Requires -Version 7.0
#
# Get-TPGraphErrorSummary.ps1
# TenantPosture
#
# Purpose: Reduce a failed Microsoft Graph request to its HTTP status code and
#   Graph error code, the only parts of an error a collector may record. The
#   exception text of Invoke-MgGraphRequest can carry the request URL, response
#   headers and the response body; none of it goes into an exception message,
#   a SectionErrors entry or Write-Verbose. Get-TPGraphReadFailureNote turns
#   that summary into the reason a collector records for a failed section,
#   naming the permission and the least privileged reader role on a 403.
#
# Sets:     nothing (pure functions)
# Consumes: an ErrorRecord (the $_ of a catch block).
# Graph / cmdlets: none.
#
# Scope: kept minimal and used only by the AAD-8.1 and AAD-10.3 reads in
#   Invoke-TPCollectAADPIM and Invoke-TPCollectAADIdentityGovernance; not
#   exported. Once Lib/Invoke-TPGraphRequest.ps1 has a shared Graph error
#   formatter, it replaces Get-TPGraphErrorSummary and only the permission
#   note below stays.
#   No retry is done here: the Graph SDK waits per Retry-After on a 429, and a
#   403 is never retried.
#
# The Graph error code is kept only when it is a plain identifier (letters,
# digits, '_', '.', '-'; at most 80 characters), so no free text from a
# response can pass through it.

function Get-TPGraphErrorSummary {
    <#
    .SYNOPSIS
        StatusCode (int, or $null when none was returned), ErrorCode (the Graph
        error code, or '') and Text ('HTTP 403 (Authorization_RequestDenied)'),
        read from a failed Graph request's error record.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $ErrorRecord
    )

    Set-StrictMode -Version Latest

    $status = $null
    $raw = Get-TPNestedProperty -Object $ErrorRecord -Path 'Exception.Response.StatusCode' -Default $null
    if ($null -ne $raw) {
        $n = 0
        if ($raw -is [System.Net.HttpStatusCode]) { $status = [int]$raw }
        elseif ([int]::TryParse([string]$raw, [System.Globalization.NumberStyles]::None, [cultureinfo]::InvariantCulture, [ref]$n)) { $status = $n }
        else {
            $parsed = [System.Net.HttpStatusCode]::OK
            if ([System.Enum]::TryParse([System.Net.HttpStatusCode], [string]$raw, $true, [ref]$parsed)) { $status = [int]$parsed }
        }
    }

    # The text is read for the two codes only and never returned.
    $text = '{0} {1}' -f [string](Get-TPNestedProperty -Object $ErrorRecord -Path 'Exception.Message' -Default ''),
                         [string](Get-TPNestedProperty -Object $ErrorRecord -Path 'ErrorDetails.Message' -Default '')
    if ($null -eq $status) {
        $m = [regex]::Match($text, '\b(400|401|403|404|405|409|412|429|500|502|503|504)\b')
        if ($m.Success) { $status = [int]$m.Groups[1].Value }
        # The SDK's message names the status ("...: Forbidden (Forbidden).");
        # only the three that change the recorded note are read by name.
        elseif ($text -match '(?i)\bForbidden\b') { $status = 403 }
        elseif ($text -match '(?i)\bUnauthorized\b') { $status = 401 }
        elseif ($text -match '(?i)\bToo ?Many ?Requests\b') { $status = 429 }
    }

    $code = ''
    $cm = [regex]::Match($text, '"code"\s*:\s*"([A-Za-z][A-Za-z0-9_.\-]{0,79})"')
    if ($cm.Success) { $code = $cm.Groups[1].Value }
    else {
        $wm = [regex]::Match($text, '\b((?:Authorization|Request|Directory|Authentication)_[A-Za-z]{1,60})\b')
        if ($wm.Success) { $code = $wm.Groups[1].Value }
    }

    $summary = if ($null -ne $status) {
        if ($code) { "HTTP $status ($code)" } else { "HTTP $status" }
    } else {
        $ex = Get-TPNestedProperty -Object $ErrorRecord -Path 'Exception' -Default $null
        $type = if ($null -ne $ex) { $ex.GetType().FullName } else { '' }
        if ($code) { "no HTTP status ($code)" }
        elseif ($type) { "no HTTP status ($type)" }
        else { 'no HTTP status' }
    }
    return [ordered]@{ StatusCode = $status; ErrorCode = $code; Text = $summary }
}

# The reason a collector records for a Graph read that failed: the status and
# Graph error code, and on a 403 the permission the read needs and the least
# privileged role a delegated sign-in needs. A 403 is never retried and never
# answered by a read elsewhere that needs broader rights; the section is Failed.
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
    $s = Get-TPGraphErrorSummary -ErrorRecord $ErrorRecord
    if ($s.StatusCode -eq 403 -or $s.StatusCode -eq 401) {
        $role = if ($DelegatedRoles) { " For a delegated sign-in the account also needs a role that can read it ($DelegatedRoles)." } else { '' }
        return "$($s.Text): Microsoft Graph refused the read. It needs the $Permission permission, granted with admin consent in this tenant.$role"
    }
    if ($s.StatusCode -eq 429) {
        return "$($s.Text): Microsoft Graph throttled the read and the Graph SDK's retries, which wait as long as Retry-After says, did not get an answer."
    }
    return $s.Text
}
