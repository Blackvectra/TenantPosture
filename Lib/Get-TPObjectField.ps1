#Requires -Version 7.6
#
# Get-TPObjectField.ps1  (v4.10.1)
#
# Purpose: Shape-agnostic field reader that works against hashtables,
#          OrderedDictionaries, and PSCustomObjects under StrictMode without
#          throwing on missing keys. Returns the field value or the supplied
#          default. Created to consolidate the two inline copies in
#          Get-TPMaturityTier.ps1 (Read-FindingField nested function) and
#          Publish-TPDeltaReport.ps1 ($getBag scriptblock).
#
# Inputs:  -Item   any object or $null (PSCustomObject from ConvertFrom-Json,
#                  hashtable from live runs, ordered hashtable from metadata,
#                  Synchronized hashtable for module-scope state).
#          -Key    string key/property name to read.
#          -Default value returned when Item is $null, the key is absent, or
#                   the read throws. Default is $null.
#
# Outputs: The field value, or -Default. Never throws.
#
# Also here: Test-TPFieldPresent, whether a field is present at all whatever its
#   value (moved from Evaluators/Test-TPControl-AAD.ps1 so Lib helpers can use it).
#
# Why a new helper vs extending Get-TPSafeProperty:
#   Get-TPSafeProperty (Lib/Add-TPFinding.ps1) is property-only — it reads
#   PSObject.Properties and returns Default for hashtables. Six+ evaluators
#   call it with PSCustomObject collector results and depend on that
#   property-only behavior. Adding dictionary support there would silently
#   change behavior in those evaluators. A new sibling helper with explicit
#   IDictionary handling is the surgical move.

function Get-TPObjectField {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false, Position = 0)]
        [AllowNull()]
        [object] $Item,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateNotNullOrEmpty()]
        [string] $Key,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [object] $Default = $null,

        # Return a found value as stored: an empty or one-element array stays
        # an array instead of being unrolled by the pipeline into $null or its
        # single element. The AI payload and MCP readers need the list whole.
        [switch] $NoEnumerate
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    if ($null -eq $Item) { return $Default }

    try {
        # [hashtable], [OrderedDictionary], Synchronized hashtable, a generic
        # Dictionary[string, object] and any custom IDictionary implementation
        # all flow through this branch. Contains and the indexer are called
        # through the interface, cast inline: a generic Dictionary implements
        # IDictionary.Contains explicitly, so $Item.Contains($Key) threw
        # "Cannot find an overload for Contains", the catch below returned
        # $Default, and every field of such an object read as absent.
        if ($Item -is [System.Collections.IDictionary]) {
            if (([System.Collections.IDictionary]$Item).Contains($Key)) {
                if ($NoEnumerate) { return , ([System.Collections.IDictionary]$Item)[$Key] }
                return ([System.Collections.IDictionary]$Item)[$Key]
            }
            return $Default
        }
        # PSCustomObject + any other object with a PSObject view (covers
        # ConvertFrom-Json output and pretty much anything else).
        $p = $Item.PSObject.Properties[$Key]
        if ($null -ne $p) {
            if ($NoEnumerate) { return , $p.Value }
            return $p.Value
        }
        return $Default
    } catch {
        # Defensive: any property-access oddity (e.g., a PSObject view
        # without a Properties collection on some exotic .NET type) lands
        # here. Better to return Default than to crash a long-running
        # assessment over a single bad field read.
        return $Default
    }
}

function Get-TPRuleList {
    <#
    .SYNOPSIS
        Reads a rule LIST field keeping an empty list distinct from an unread one.
    .DESCRIPTION
        Get-TPObjectField hands an empty array back through the pipeline, so the
        caller receives $null: indistinguishable from "the rules were not
        collected". Get-TPInForcePolicies reads $null as "cannot tell, keep every
        custom policy", which counted a policy that applies to nobody as in force.
        Here $null still means the field is absent or was not read, and an empty
        collected list stays an empty list.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [object] $Item,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Key
    )
    if ($null -eq $Item) { return $null }
    $v = $null
    if ($Item -is [System.Collections.IDictionary]) {
        # Through the interface, as in Get-TPObjectField (generic Dictionary).
        if (([System.Collections.IDictionary]$Item).Contains($Key)) { $v = ([System.Collections.IDictionary]$Item)[$Key] }
    } else {
        $p = $Item.PSObject.Properties[$Key]
        if ($p) { $v = $p.Value }
    }
    if ($null -eq $v) { return $null }
    return , @($v)
}

# Reads a timestamp from API or replayed data without depending on the
# workstation's culture. Graph JSON can arrive as a [datetime] (already parsed)
# or as an ISO 8601 string; older results files hold the invariant-culture
# string a [string] cast produced ("09/25/2026 10:00:00"). A bare
# [datetime]::Parse uses the CURRENT culture, so under en-GB that string throws
# on any day above 12 and swaps day and month below it. Returns a UTC
# [datetime], or $null when the value is absent or unparseable (unknown, never
# a throw). A value with no zone is taken as UTC, which is what Graph sends.
function ConvertTo-TPUtcDateTime {
    [CmdletBinding()]
    [OutputType([datetime])]
    param(
        [Parameter(Mandatory = $false, Position = 0)]
        [AllowNull()]
        [object] $Value
    )
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    $parsed = [datetime]::MinValue
    if ($Value -is [datetime]) {
        $parsed = $Value
    } elseif (-not [datetime]::TryParse([string]$Value, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsed)) {
        return $null
    }
    if ($parsed.Kind -eq [System.DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($parsed, [System.DateTimeKind]::Utc) }
    return $parsed.ToUniversalTime()
}

# Hours allowed by an ISO 8601 duration as Graph returns it (PT8H, PT30M,
# PT1H30M, P1D, P1DT2H). A pattern that read only the hour part ('PT(\d+)H')
# returned nothing for PT30M and 4 for PT4H30M. Returns a [double], or $null
# when the value is absent, unreadable, or carries years or months (whose length
# in hours is not fixed). Never throws.
function ConvertTo-TPDurationHours {
    [CmdletBinding()]
    [OutputType([double])]
    param([AllowNull()] [AllowEmptyString()] [string] $Duration)
    $d = ([string]$Duration).Trim()
    if ($d -cnotmatch '\AP(?:(?<d>\d{1,4})D)?(?:T(?:(?<h>\d{1,5})H)?(?:(?<m>\d{1,6})M)?(?:(?<s>\d{1,7}(?:\.\d{1,7})?)S)?)?\z') { return $null }
    if ($d -ceq 'P' -or $d -ceq 'PT' -or $d.EndsWith('T')) { return $null }
    $inv = [cultureinfo]::InvariantCulture
    $hours = 0.0
    if ($Matches['d']) { $hours += 24 * [double]::Parse($Matches['d'], $inv) }
    if ($Matches['h']) { $hours += [double]::Parse($Matches['h'], $inv) }
    if ($Matches['m']) { $hours += [double]::Parse($Matches['m'], $inv) / 60 }
    if ($Matches['s']) { $hours += [double]::Parse($Matches['s'], $inv) / 3600 }
    return $hours
}

# Is a field present on a collected object, whatever its value? Separates "the
# collector wrote an empty list" from "a results file from before the field was
# collected" (Get-TPObjectField returns an empty array as $null, so it cannot).
function Test-TPFieldPresent {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Item, [Parameter(Mandatory)] [string] $Key)
    if ($null -eq $Item) { return $false }
    # Through the interface, as in Get-TPObjectField (generic Dictionary).
    if ($Item -is [System.Collections.IDictionary]) { return [bool]([System.Collections.IDictionary]$Item).Contains($Key) }
    return ($null -ne $Item.PSObject.Properties[$Key])
}
