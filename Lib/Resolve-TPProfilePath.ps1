#Requires -Version 7.6
#
# Resolve-TPProfilePath.ps1  (v4.14.x)
#
# Purpose: The one definition of "which profile file does this run use". A
#          profile name is a short lower-case token (letters, digits, hyphens),
#          never a path; it names Config/profiles/<name>.psd1. With no name the
#          run uses Config/branding.psd1. An installed copy looks in its data folder
#          (Lib/Get-TPDataRoot.ps1) first, then in the files that ship with the
#          tool. A name that is not a token, or names a profile that does not
#          exist, is an ERROR and not a fallback:
#          running a different practice's defaults than the one asked for is a
#          wrong-practice failure nothing in the output would reveal.
#
#          Loaded by TenantPosture.psm1 (the module's profile) and dot-sourced
#          by Invoke-TPAssessment.ps1 before the module import, so the entry
#          point can stop with exit code 4 on a bad name instead of seeing a
#          generic module-load failure. Pure: it reads no profile file.
#
# Inputs:  -Root (the install folder), -Name (-Profile or TP_PROFILE).
# Output:  [pscustomobject] Status (Default, Ok, BadName, NotFound), Name,
#          Path, Message, Available (the profile names that exist).
# Cmdlets: none beyond Join-Path / Test-Path / Get-ChildItem.

# The one profile-name rule. A function and not a script variable, so it holds wherever this
# file is dot-sourced (the module, the entry point, a test, the web server's own scope).
function Get-TPProfileNamePattern { '\A[a-z0-9][a-z0-9-]{0,31}\z' }

# The data-folder rule, for this resolver and for every entry script that loads it.
. (Join-Path $PSScriptRoot 'Get-TPDataRoot.ps1')

# The folders a profile is looked for in, the operator's own first. One folder in a copy
# that was not installed.
function Get-TPProfileSearchPath {
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Root)
    @((Get-TPOperatorConfigPath -ScriptDir $Root -Child 'profiles'), (Join-Path $Root 'Config' 'profiles')) | Select-Object -Unique
}

function Resolve-TPProfilePath {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Root,
        [AllowNull()] [AllowEmptyString()] [string] $Name = ''
    )
    $branding = Get-TPOperatorConfigPath -ScriptDir $Root -Child 'branding.psd1'
    if (-not (Test-Path -LiteralPath $branding -PathType Leaf)) { $branding = Join-Path $Root 'Config' 'branding.psd1' }
    $dirs = @(Get-TPProfileSearchPath -Root $Root)
    $available = @($dirs | Where-Object { Test-Path -LiteralPath $_ -PathType Container } |
        ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter '*.psd1' -File } | ForEach-Object { $_.BaseName } |
        Where-Object { $_ -cmatch (Get-TPProfileNamePattern) } | Sort-Object -Unique)
    $make = {
        param($status, $n, $path, $msg)
        [pscustomobject]@{ Status = $status; Name = $n; Path = $path; Message = $msg; Available = $available }
    }
    if ([string]::IsNullOrEmpty($Name)) { return (& $make 'Default' 'branding' $branding '') }
    if ($Name -cnotmatch (Get-TPProfileNamePattern)) {
        return (& $make 'BadName' $Name '' "The profile name is not a name: use lower-case letters, digits and hyphens only (at most 32), never a path. Available profiles: $(if ($available.Count) { $available -join ', ' } else { '(none)' }).")
    }
    $candidate = $dirs | ForEach-Object { Join-Path $_ "$Name.psd1" } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $candidate) {
        return (& $make 'NotFound' $Name '' "There is no profile '$Name' (Config/profiles/$Name.psd1). Available profiles: $(if ($available.Count) { $available -join ', ' } else { '(none)' }). Check the spelling, or unset TP_PROFILE to use Config/branding.psd1.")
    }
    return (& $make 'Ok' $Name $candidate '')
}
