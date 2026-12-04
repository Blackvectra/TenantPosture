#Requires -Version 7.6
#
# Initialize-TPEntryPoint.ps1
#
# Purpose: The start-up steps the entry scripts share, defined once: process
#          defaults set before any module loads, the output folder, the profile
#          check, the module import with TP_PROFILE put back afterwards, and the
#          sign-in a client record in clients.json gives a tenant, and the
#          arguments for each assessment phase (Get-TPPhaseArgument). Used by
#          Invoke-TPAssessment.ps1, Start-TPWebViewer.ps1,
#          Register-TPAssessmentApp.ps1 and Start-TPDistributionListScan.ps1.
#
#          Dot-sourced by those scripts BEFORE the module import (with
#          Resolve-TPProfilePath.ps1 and Get-TPClientRecord.ps1), so a bad
#          profile or clients file stops a run with exit 4 before anything
#          loads; the module loader also loads it, like every Lib file. Each
#          function returns or throws; the calling script owns the exit code.
#
# Consumes: nothing from module state.
# Sets:     no module state. Import-TPEntryModule sets TP_PROFILE for the import
#           only and restores it.
# Graph / cmdlets: none here. Resolve-TPClientSignIn calls Resolve-TPTenantId
#           (Lib/Resolve-TPTenantId.ps1, an anonymous OpenID discovery GET) when
#           the record gives no tenant ID.

# TLS 1.2+ and the WAM broker switched off. Runs before any module loads: the
# broker variables are read when MSAL initializes, and the broker otherwise
# fails with a RuntimeBroker NullReferenceException (OWASP ASVS V11.2.2 for TLS).
function Initialize-TPEntryProcess {
    [CmdletBinding()]
    param()
    [System.Net.ServicePointManager]::SecurityProtocol =
        [System.Net.SecurityProtocolType]::Tls12 -bor
        [System.Net.SecurityProtocolType]::Tls13
    $env:MSAL_ALLOW_BROKER        = '0'
    $env:MSAL_DISABLE_TOKENBROKER = '1'
    $env:MSAL_DISABLE_WAM         = '1'
}

# The output folder: <script dir>\output by default. A path holding a '..'
# traversal sequence is refused (OWASP A01 / ASVS V12.3.1). The folder is
# created when missing. Returns the path as given (or the default), unresolved,
# as the entry scripts have always passed it on.
function Resolve-TPEntryOutputPath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $Path,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $ScriptDir
    )
    if (-not $Path) { $Path = Join-Path $ScriptDir 'output' }
    if ($Path -match '\.\.[\\/]') {
        throw "OutputPath rejected: contains '..[/\\]' traversal sequence."
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        [void][System.IO.Directory]::CreateDirectory($Path)
    }
    return $Path
}

# The profile this run uses: -Profile, else TP_PROFILE. Checked by the one
# resolver (Resolve-TPProfilePath) before the import, so a name that is not a
# profile is refused here, never a quiet fallback to the neutral defaults.
# Returns Ok, the name asked for and, when not Ok, the message to show.
function Test-TPEntryProfile {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $ScriptDir,
        [AllowNull()] [AllowEmptyString()] [string] $Profile
    )
    $wanted = if ($Profile) { $Profile } else { [string]$env:TP_PROFILE }
    $check = Resolve-TPProfilePath -Root $ScriptDir -Name $wanted
    $ok = $check.Status -notin @('BadName', 'NotFound')
    return [ordered]@{
        Ok      = $ok
        Name    = $wanted
        Message = if ($ok) { '' } else { "Profile '$wanted': $($check.Message)" }
    }
}

# Imports the module from the manifest. TP_PROFILE is the module's only way to
# learn the profile and the import reads it once, so it is set for the import
# and put back afterwards: a later run in the same console without -Profile
# does not silently keep this run's practice. Throws when the import fails.
function Import-TPEntryModule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $ScriptDir,
        [AllowNull()] [AllowEmptyString()] [string] $Profile
    )
    $manifestPath = Join-Path $ScriptDir 'TenantPosture.psd1'
    $profileEnvBefore = $env:TP_PROFILE
    if ($Profile) { $env:TP_PROFILE = $Profile }
    try {
        Import-Module $manifestPath -Force -ErrorAction Stop
    } finally {
        if ($Profile) {
            if ($null -eq $profileEnvBefore) { Remove-Item -LiteralPath Env:TP_PROFILE -ErrorAction SilentlyContinue }
            else { $env:TP_PROFILE = $profileEnvBefore }
        }
    }
}

# The sign-in a client record gives a tenant, read the same way by the full
# assessment and the distribution-list scan:
#   TargetTenantId: the tenant the run must land in. The record's TenantId when
#     it is a GUID, else resolved from the domain. Interactive sign-in otherwise
#     lands on whatever tenant the account belongs to, and nothing would check
#     that it was the one asked for.
#   DelegatedOrg: the record's .onmicrosoft.com routing domain, for GDAP.
#   AppOnly with AppId, TenantId, CertificateThumbprint: an onboarded record
#     (ClientId set); OrganizationDomain is the record's TenantDomain.
# $null Record (no clients.json entry) gives only the resolved tenant ID.
function Resolve-TPClientSignIn {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] $Record,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $TenantDomain
    )
    $out = [ordered]@{
        TargetTenantId        = $null
        DelegatedOrg          = $null
        AppOnly               = $false
        AppId                 = ''
        TenantId              = ''
        CertificateThumbprint = ''
        OrganizationDomain    = ''
    }
    if ($Record -and $Record.PSObject.Properties['TenantId'] -and "$($Record.TenantId)" -match '^[0-9a-fA-F-]{36}$') {
        $out.TargetTenantId = "$($Record.TenantId)".ToLowerInvariant()
    } else {
        $out.TargetTenantId = Resolve-TPTenantId -Domain $TenantDomain
    }
    if ($Record -and $Record.PSObject.Properties['DelegatedOrg'] -and "$($Record.DelegatedOrg)" -match '\.onmicrosoft\.com$') {
        $out.DelegatedOrg = [string]$Record.DelegatedOrg
    }
    if ($Record -and $Record.PSObject.Properties['ClientId'] -and $Record.ClientId) {
        $out.AppOnly               = $true
        $out.AppId                 = [string]$Record.ClientId
        $out.TenantId              = [string]$Record.TenantId
        $out.CertificateThumbprint = [string]$Record.CertThumbprint
        if ($Record.PSObject.Properties['TenantDomain']) { $out.OrganizationDomain = [string]$Record.TenantDomain }
    }
    return $out
}

# The arguments for one assessment phase (Lib/Invoke-TP*Phase.ps1,
# Test-TPAssessmentPrerequisite, Import-TPReplayedRun), taken by name from the
# entry script's variables: the entry script passes (Get-Variable), and every
# parameter the phase declares, apart from -Result and the common parameters,
# must be one of them. A phase parameter with no variable of its name throws
# rather than binding nothing: a renamed variable must fail the run, not hand a
# phase an empty value it would read as "not set". -Verbose is passed on when
# the entry script was run with it, because a module function does not inherit
# the caller's preference variables.
function Get-TPPhaseArgument {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Command,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Management.Automation.PSVariable[]] $Variable
    )
    $cmd = Get-Command -Name $Command -CommandType Function -ErrorAction Stop
    $common = [System.Management.Automation.Cmdlet]::CommonParameters + [System.Management.Automation.Cmdlet]::OptionalCommonParameters
    $byName = @{}
    foreach ($v in $Variable) { $byName[$v.Name] = $v }
    $out = @{}
    foreach ($p in $cmd.Parameters.Values) {
        if ($p.Name -eq 'Result' -or $p.Name -in $common) { continue }
        if (-not $byName.ContainsKey($p.Name)) {
            throw "Get-TPPhaseArgument: $Command declares -$($p.Name), but the calling script has no variable `$$($p.Name)."
        }
        $out[$p.Name] = $byName[$p.Name].Value
    }
    if ($byName.ContainsKey('VerbosePreference') -and "$($byName['VerbosePreference'].Value)" -eq 'Continue') { $out['Verbose'] = $true }
    return $out
}
