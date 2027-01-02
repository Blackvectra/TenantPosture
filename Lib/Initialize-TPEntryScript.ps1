#Requires -Version 7.6
#
# Initialize-TPEntryScript.ps1
# TenantPosture
# Purpose: The steps every single-tenant entry script takes before it does its own work:
#          resolve the output folder and import the module under the chosen profile.
#          Invoke-TPAssessment.ps1, Start-TPViewer.ps1, Register-TPTenant.ps1 and
#          Invoke-TPDistributionListAssessment.ps1 dot-source this file BEFORE the module
#          is imported (as they do Resolve-TPProfilePath.ps1), so one definition serves all.
#          Invoke-TPAIAnalysis.ps1 uses both, with Import-TPEntryModule -Loader, and every
#          offline script (the New-TP*.ps1 views and reports, Compare-TPTenantBaseline.ps1,
#          Get-TPBaselinePlan.ps1, Get-TPControlStatus.ps1 and the Import-TP*Questionnaire.ps1
#          scripts; TP.ProfileConsistency.Tests.ps1 lists them) imports through
#          Import-TPEntryModule -Loader: they work on saved files, so they import the loader
#          (.psm1), not the manifest, whose RequiredModules include the Graph module.
#
# Sets:     nothing (module state is untouched; the import loads the module)
# Consumes: Lib/Resolve-TPProfilePath.ps1 (dot-sourced by the caller first; it brings
#           Lib/Get-TPDataRoot.ps1, the default folders)
# Cmdlets:  Import-Module
#
# The module loads this file too (it is in Lib/); the functions are not exported.

# True when a path given on the command line has a '..' traversal segment, which every
# entry script refuses (OWASP A01 / ASVS V5.3.2). The one definition of that rule:
# Resolve-TPEntryOutputPath and the code review's run folder (tools/Invoke-TPCodeReview.ps1)
# both call it.
function Test-TPEntryPathTraversal {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()] [string] $Path)
    return ($Path -match '\.\.[\\/]')
}

# The output folder a run writes under: the default (Get-TPDefaultOutputPath) unless given. A path with a
# '..' traversal segment is refused (Test-TPEntryPathTraversal); the folder is created and its
# full path returned (Resolve-TPFullPath, Lib/Get-TPDataRoot.ps1).
# Throws on a refused path; the caller decides the exit code.
function Resolve-TPEntryOutputPath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $ScriptDir,
        [AllowEmptyString()] [string] $OutputPath
    )
    if (-not $OutputPath) { $OutputPath = Get-TPDefaultOutputPath -ScriptDir $ScriptDir }
    if (Test-TPEntryPathTraversal -Path $OutputPath) {
        throw "OutputPath rejected: contains '..[/\\]' traversal sequence."
    }
    $OutputPath = Resolve-TPFullPath -Path $OutputPath
    if (-not (Test-Path -LiteralPath $OutputPath)) {
        [void][System.IO.Directory]::CreateDirectory($OutputPath)
    }
    return $OutputPath
}

# Imports TenantPosture.psd1 under the profile named (or TP_PROFILE). A name that is not a
# profile is fatal (exit 4), never a quiet fallback to the neutral defaults, which would
# run a different practice than the one asked for. TP_PROFILE is the module's only way to
# learn the profile and the import reads it once, so it is set for the import and put back
# afterwards: a later run in the same console without -Profile does not keep this one's.
# Returns ExitCode 0 on success, 4 for a bad profile name, 1 when the import fails, with
# the line to print.
# -Loader imports TenantPosture.psm1 instead of the manifest: an offline script that reads
# a saved file must not need the manifest's RequiredModules (Microsoft.Graph.Authentication).
# The profile handling is the same either way (the loader reads TP_PROFILE itself).
function Import-TPEntryModule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ScriptDir,
        [AllowEmptyString()] [string] $ProfileName,
        [switch] $Loader
    )
    $wanted = if ($ProfileName) { $ProfileName } else { [string]$env:TP_PROFILE }
    $check = Resolve-TPProfilePath -Root $ScriptDir -Name $wanted
    if ($check.Status -in @('BadName', 'NotFound')) {
        return [ordered]@{ ExitCode = 4; Message = "Profile '$wanted': $($check.Message)" }
    }
    $before = $env:TP_PROFILE
    if ($ProfileName) { $env:TP_PROFILE = $ProfileName }
    try {
        $file = if ($Loader) { 'TenantPosture.psm1' } else { 'TenantPosture.psd1' }
        Import-Module (Join-Path $ScriptDir $file) -Force -ErrorAction Stop
    } catch {
        return [ordered]@{ ExitCode = 1; Message = "Module load failed: $($_.Exception.Message)" }
    } finally {
        if ($ProfileName) {
            if ($null -eq $before) { Remove-Item -LiteralPath Env:TP_PROFILE -ErrorAction SilentlyContinue }
            else { $env:TP_PROFILE = $before }
        }
    }
    return [ordered]@{ ExitCode = 0; Message = '' }
}

# The parameters a deprecated switch of Invoke-TPAssessment.ps1 hands to the script that
# replaced it: each bound parameter the target script also takes (under its new name where
# it was renamed), and the names of those it does not take, which the caller reports as
# ignored rather than dropping them silently. Common parameters are passed when the
# target takes them and never reported.
function Get-TPForwardedParameter {
    [CmdletBinding()]
    param(
        # The caller's $PSBoundParameters.
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Bound,
        # The replacing script's path.
        [Parameter(Mandatory)] [string] $TargetScript,
        # Old name -> new name.
        [hashtable] $Rename = @{},
        # Bound names that select the mode itself and are not passed on (-Web).
        [string[]] $Drop = @()
    )
    $common = @([System.Management.Automation.PSCmdlet]::CommonParameters) + @([System.Management.Automation.PSCmdlet]::OptionalCommonParameters)
    $targetNames = @((Get-Command -Name $TargetScript -ErrorAction Stop).Parameters.Keys)
    $params = @{}
    $ignored = [System.Collections.Generic.List[string]]::new()
    foreach ($k in @($Bound.Keys)) {
        if ($k -in $Drop) { continue }
        $name = if ($Rename.ContainsKey($k)) { [string]$Rename[$k] } else { [string]$k }
        if ($name -in $targetNames) { $params[$name] = $Bound[$k] }
        elseif ($k -notin $common) { $ignored.Add("-$k") }
    }
    return [ordered]@{ Parameters = $params; Ignored = [string[]]$ignored.ToArray() }
}
