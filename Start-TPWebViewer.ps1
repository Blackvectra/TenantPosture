#Requires -Version 7.6
<#
.SYNOPSIS
    Start-TPWebViewer.ps1 — TenantPosture
    Purpose: Start the local web viewer over saved assessment runs. It lists
             past runs and shows their reports in a browser. It starts no scan
             and signs in to nothing.
.DESCRIPTION
    A local Pode-backed server (Lib/Start-TPWebServer.ps1, assets in Web/) bound
    to 127.0.0.1 only, never exposed to the network; Ctrl+C stops it. Pode is a
    soft dependency: install it once with Install-Module Pode -Scope CurrentUser.
    No tenant data leaves the workstation.

    Same as Invoke-TPAssessment.ps1 -Web, which now forwards here.

    Data keys: none set or read (the viewer reads results files under the
    output folder, addressed through Resolve-TPWebRunPath).
    Graph scopes / cmdlets: none.

    Exit codes: 0 the viewer stopped, 1 the module did not load, 4 the profile
    or the output folder was refused before the viewer started.
.PARAMETER Port
    Loopback port for the viewer. Default 8765.
.PARAMETER OutputPath
    The folder whose runs are listed. Default <this folder>\output, where the
    command line writes.
.PARAMETER Profile
    The profile to use (Config/profiles/<name>.psd1). Same as TP_PROFILE.
.EXAMPLE
    .\Start-TPWebViewer.ps1
.EXAMPLE
    .\Start-TPWebViewer.ps1 -Port 9000 -OutputPath D:\reports
#>
[CmdletBinding()]
param(
    [ValidateRange(1024, 65535)]
    [int] $Port = 8765,

    [string] $OutputPath,

    # Checked by Resolve-TPProfilePath, the one profile-name rule, before anything loads.
    [string] $Profile
)

Set-StrictMode -Version Latest
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

. (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryPoint.ps1')
. (Join-Path $scriptDir 'Lib' 'Resolve-TPProfilePath.ps1')
Initialize-TPEntryProcess

$OutputPath = Resolve-TPEntryOutputPath -Path $OutputPath -ScriptDir $scriptDir

$profileCheck = Test-TPEntryProfile -ScriptDir $scriptDir -Profile $Profile
if (-not $profileCheck.Ok) {
    Write-Host "  [!] $($profileCheck.Message)" -ForegroundColor Red
    exit 4
}

Write-Host "[-] Loading TenantPosture module..." -ForegroundColor Cyan
try {
    Import-TPEntryModule -ScriptDir $scriptDir -Profile $Profile
    Write-Host "  [+] Module loaded (v$($TPAssessmentVersion); profile $($TPBrand['ProfileName']))" -ForegroundColor Green
    # The folder is checked as the full run checks it: one that cannot hold the
    # owner-only protection results files need is refused before the viewer starts.
    try { $null = Test-TPSensitiveOutputFolder -Path $OutputPath }
    catch { Write-Host "  [!] $($_.Exception.Message)" -ForegroundColor Red; exit 4 }
} catch {
    Write-Host "  [!] Module load failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

Start-TPWebServer -Port $Port -ScriptDir $scriptDir -OutputRoot $OutputPath
exit 0
