#Requires -Version 7.0
#
# Start-TPViewer.ps1
# TenantPosture
# Purpose: Start the local report viewer: a Pode-backed web page on the loopback address
#          that lists past runs under the output folder and shows their reports. It is a
#          viewer: it starts no scan and signs in to nothing; an assessment is run from the
#          command line. Replaces Invoke-TPAssessment.ps1 -Web, which forwards here for one
#          release.
#
# Sets:     nothing (module state is not used)
# Consumes: the results files under -OutputPath
# Cmdlets:  Start-TPWebServer (Lib/Start-TPWebServer.ps1; needs the Pode module)
#
# Usage:
#   .\Start-TPViewer.ps1
#   .\Start-TPViewer.ps1 -OutputPath D:\reports -Port 9000
#
# Exit codes: 0 when the viewer stops, 1 when the module fails to load, 4 for a bad
# profile or an output folder that cannot hold owner-only files.

[CmdletBinding()]
param(
    # The folder whose runs the viewer lists. Default: output beside this script, where
    # Invoke-TPAssessment.ps1 and the batch runner write.
    [string] $OutputPath,

    # The loopback port. The default avoids common collisions.
    [ValidateRange(1024, 65535)]
    [int] $Port = 8765,

    # The practice profile (Config/profiles/<name>.psd1); same as TP_PROFILE.
    [ValidatePattern('\A(?:|[a-z0-9][a-z0-9-]{0,31})\z', Options = 'None')]
    [string] $Profile
)

Set-StrictMode -Version Latest

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

Write-Host ""
Write-Host "TenantPosture report viewer (read-only; loopback only)" -ForegroundColor Cyan
Write-Host ""

. (Join-Path $scriptDir 'Lib' 'Resolve-TPProfilePath.ps1')
. (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryScript.ps1')
$OutputPath = Resolve-TPEntryOutputPath -ScriptDir $scriptDir -OutputPath $OutputPath

$entryImport = Import-TPEntryModule -ScriptDir $scriptDir -ProfileName $Profile
if ($entryImport.ExitCode -ne 0) {
    Write-Host "  [!] $($entryImport.Message)" -ForegroundColor Red
    exit $entryImport.ExitCode
}
# The folder holds results files with tenant data; one that cannot hold owner-only
# files (an exFAT or FAT32 drive, some shares) is refused, as for an assessment.
try { $null = Test-TPSensitiveOutputFolder -Path $OutputPath }
catch { Write-Host "  [!] $($_.Exception.Message)" -ForegroundColor Red; exit 4 }

Start-TPWebServer -Port $Port -ScriptDir $scriptDir -OutputRoot $OutputPath
exit 0
