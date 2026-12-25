#Requires -Version 7.6
#
# tp.ps1
# TenantPosture
# Purpose: The one command. `tp` opens a menu; `tp assess contoso` skips it. Run
#          `./tp.ps1 install` once and `tp` works from any terminal (and, on Windows, from
#          the Start menu). It starts the existing entry scripts and holds no assessment
#          logic; nothing it offers changes a tenant (Cli/Get-TPCliPlan.ps1).
#
# Reads:   Config/clients.json, the output folder's run list, TenantPosture.psd1 (version).
# Writes:  nothing itself, except the launcher for install / uninstall.
# Graph scopes / cmdlets: none; each script it starts states its own.
#
# Usage:
#   tp
#   tp assess contoso
#   tp assess you@client.com prospect
#   tp setup
#   tp update
#   tp report contoso
#   tp help
#
# Exit codes: those of the script it ran; 4 for a command it does not accept or a client
# run that saved nothing, or a computer that is not ready (tp setup); 2 when there is no report to open.

# No [CmdletBinding()] and no param block: every word after `tp`, switches included, is
# passed on as typed ($args), and PowerShell binds none of it here.

Set-StrictMode -Version Latest

$scriptDir = $PSScriptRoot
. (Join-Path $scriptDir 'Lib' 'Get-TPDataRoot.ps1')
. (Join-Path $scriptDir 'Lib' 'Get-TPObjectField.ps1')
. (Join-Path $scriptDir 'Lib' 'Test-TPDomainName.ps1')
. (Join-Path $scriptDir 'Lib' 'Resolve-TPRunFolder.ps1')
. (Join-Path $scriptDir 'Lib' 'Resolve-TPWebRunPath.ps1')
. (Join-Path $scriptDir 'Lib' 'Get-TPWebRunIndex.ps1')
. (Join-Path $scriptDir 'Lib' 'Resolve-TPReportView.ps1')
. (Join-Path $scriptDir 'Lib' 'Get-TPModuleInstallScope.ps1')
. (Join-Path $scriptDir 'Lib' 'Get-TPModuleHealth.ps1')
. (Join-Path $scriptDir 'Lib' 'Set-TPSensitiveFileAcl.ps1')
. (Join-Path $scriptDir 'Lib' 'Invoke-TPPython.ps1')
. (Join-Path $scriptDir 'Cli' 'Get-TPCliPlan.ps1')
. (Join-Path $scriptDir 'Cli' 'Install-TPCliLauncher.ps1')
. (Join-Path $scriptDir 'Cli' 'Test-TPCliSetup.ps1')
. (Join-Path $scriptDir 'Cli' 'Invoke-TPCli.ps1')

$words = @($args | ForEach-Object { [string]$_ })
$ctx = @{
    Io          = New-TPCliIo
    ScriptDir   = $scriptDir
    OutputRoot  = Get-TPDefaultOutputPath -ScriptDir $scriptDir
    ClientsFile = Get-TPOperatorConfigPath -ScriptDir $scriptDir -Child 'clients.json'
    Version     = [string](Import-PowerShellDataFile -LiteralPath (Join-Path $scriptDir 'TenantPosture.psd1')).ModuleVersion
}
$clients = Get-TPCliClient -ClientsFile $ctx.ClientsFile
if ($clients.Status -eq 'Unreadable' -and $words.Count -gt 0) { Write-Host 'Config/clients.json is not valid JSON, so no client from it can be chosen.' -ForegroundColor Yellow }
$plan = Get-TPCliPlan -Command $(if ($words.Count) { $words[0] } else { '' }) -Argument @($words | Select-Object -Skip 1) -Client $clients.Clients -OutputRoot $ctx.OutputRoot
if ($plan.Kind -eq 'Menu') {
    # Nobody to answer (a scheduled task, a pipe): print the commands instead of waiting.
    if ([Console]::IsInputRedirected) { $plan.Kind = 'Help' }
    else { exit (Show-TPCliMenu @ctx) }
}
exit (Invoke-TPCliPlan -Plan $plan @ctx)
