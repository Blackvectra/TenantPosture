#Requires -Version 7.6
#
# Test-TPCliSetup.ps1
# TenantPosture
# Purpose: `tp setup`: is this computer ready to run an assessment? The check only looks:
#          it installs nothing, writes no file, signs in to nothing and uses no network.
#          When the installer could fix something, `tp setup` asks before it starts
#          Install-TPPrerequisites.ps1, then looks again. The version rules are the ones
#          the installer and the assessment use (Get-TPModuleHealth,
#          Get-TPRequiredModuleRange, Get-TPExoModuleFloor); there is no second set here.
#
# Reads:   installed modules, TenantPosture.psd1, Config/clients.json, the output drive's
#          format, Python (--version and whether openpyxl imports).
# Data keys: none. Graph scopes / cmdlets: none.

# One row per check. Status: Ready; Fix (stops a run, the installer can fix it); Stop
# (stops a run, fixed by hand); Note (a run works, but read this).
# -Health, -Scope and -PodeVersion replace what is read from the computer in a test.
function Get-TPCliSetupCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $OutputRoot,
        [Parameter(Mandatory)] [string] $ClientsFile,
        # An installed copy's data folder; empty for a copy that keeps its files beside it.
        [AllowEmptyString()] [string] $DataRoot = '',
        [switch] $SkipPython,
        [AllowNull()] $Health,
        [AllowNull()] $Scope,
        [AllowNull()] [version[]] $PodeVersion
    )
    $row = { param($name, $status, $text) [pscustomobject]@{ Name = $name; Status = $status; Text = $text } }

    # PowerShell. Every file requires 7.6, so an older one never gets here.
    $support = Get-TPPowerShellSupportStatus
    $floor = Get-TPExoModuleFloor
    if ($floor.StoreBuild) {
        & $row 'PowerShell' 'Note' "$($PSVersionTable.PSVersion), the Microsoft Store build. The Exchange module has failed to load in it.$(if ($support.State -eq 'MissingSecurityUpdate') { " It is also missing the security fixes in $($support.MinimumPatched)." }) Install the other build: $(Get-TPPowerShellInstallCommand)"
    } elseif ($support.Level -eq 'Warning') {
        & $row 'PowerShell' 'Note' $support.Text
    } else { & $row 'PowerShell' 'Ready' ([string]$PSVersionTable.PSVersion) }

    # The modules a run needs.
    if ($null -eq $Health) { $Health = Get-TPModuleHealth }
    $graph = Get-TPRequiredModuleRange -Name 'Microsoft.Graph.Authentication'
    foreach ($m in $Health.Modules) {
        $have = @($m.Versions) -join ' and '
        $max = if ($m.Name -eq $graph.Name) { $graph.Max } else { $null }
        if (-not $m.Installed) { & $row $m.Name 'Fix' 'Not installed.' }
        elseif ($m.BelowMin) { & $row $m.Name 'Fix' "$have is too old." }
        elseif ($max -and @($m.Versions | Where-Object { [version]$_ -ge [version]$graph.Min -and [version]$_ -le [version]$max }).Count -eq 0) {
            & $row $m.Name 'Stop' "$have cannot be used: TenantPosture needs $($graph.Min) to $max. Run: Install-PSResource -Name $($m.Name) -Version '[$($graph.Min),$max]' -Repository PSGallery -AuthenticodeCheck"
        }
        elseif ($m.MsalCarrier -and $m.MultipleVersions) { & $row $m.Name 'Note' "$have are both installed, which can make a sign-in fail. tp setup -Force removes the older one." }
        else { & $row $m.Name 'Ready' $have }
    }

    # Where modules live.
    if ($null -eq $Scope) { $Scope = Get-TPModuleInstallScope }
    if ($Scope.UserPathIsSynced -or @($Health.Modules | Where-Object { $_.OneDrivePath }).Count -gt 0) {
        & $row 'Module folder' 'Note' 'Inside OneDrive, which can lock module files and make a sign-in fail. Run tp setup from a PowerShell window opened as administrator to install outside it.'
    } else { & $row 'Module folder' 'Ready' 'Not in OneDrive.' }

    # An installed copy: Config/clients.json and the rest are here, not beside the program.
    if ($DataRoot) { & $row 'Data folder' 'Ready' "$DataRoot holds your output and Config folders. An update does not touch it." }

    # Where results go. Only the drive's format is read; a run proves the folder itself.
    $format = Get-TPVolumeFormat -Path $OutputRoot
    if (Test-TPVolumeFormatLacksAcl -Format $format) {
        & $row 'Output folder' 'Stop' "$OutputRoot is on a $format drive, which cannot keep results private to you. Move the TenantPosture folder to another drive."
    } else { & $row 'Output folder' 'Ready' $OutputRoot }

    # Clients. A single tenant can be assessed without any.
    $file = Get-TPCliClient -ClientsFile $ClientsFile
    $on = @($file.Clients | Where-Object Active).Count
    if ($file.Status -eq 'Unreadable') { & $row 'Clients' 'Note' 'Config/clients.json is not valid JSON, so no client from it can be assessed.' }
    elseif ($on -eq 0) { & $row 'Clients' 'Note' 'No client is switched on in Config/clients.json. You can still use: tp assess you@client.com' }
    else { & $row 'Clients' 'Ready' "$on switched on, $(@($file.Clients).Count) listed." }

    # Optional parts.
    if (-not $SkipPython) {
        $python = (Find-TPPython).Path
        if (-not $python) { & $row 'Excel files' 'Note' 'Optional. Python was not found, so the Excel files are left out.' }
        elseif (-not (Test-TPPythonModule -Python $python -Module 'openpyxl')) { & $row 'Excel files' 'Note' 'Optional. The Python package openpyxl is missing, so the Excel files are left out. tp setup -Force installs it.' }
        else { & $row 'Excel files' 'Ready' 'Python and openpyxl found.' }
    }
    if (-not $PSBoundParameters.ContainsKey('PodeVersion')) { $PodeVersion = @(Get-Module -ListAvailable -Name Pode -ErrorAction SilentlyContinue | ForEach-Object Version) }
    # The range Start-TPWebServer loads.
    if (@($PodeVersion | Where-Object { $_ -ge [version]'2.10.0' -and $_ -le [version]'2.99.99' }).Count -gt 0) { & $row 'Report viewer' 'Ready' 'Pode found.' }
    else { & $row 'Report viewer' 'Note' 'Optional. tp viewer needs the Pode module: Install-PSResource -Name Pode -Version ''[2.10.0,2.99.99]'' -Repository PSGallery' }
}

# Prints the rows and returns them.
function Show-TPCliSetupCheck {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Io, [Parameter(Mandatory)] [object[]] $Check)
    $mark = @{ Ready = @('ok', 'Green'); Fix = @('missing', 'Red'); Stop = @('problem', 'Red'); Note = @('note', 'Yellow') }
    foreach ($c in $Check) { & $Io.Write ('  {0,-8} {1,-31} {2}' -f $mark[$c.Status][0], $c.Name, $c.Text) $mark[$c.Status][1] }
    & $Io.Write ''
    if (@($Check | Where-Object { $_.Status -in 'Fix', 'Stop' }).Count -eq 0) { & $Io.Write 'This computer has what an assessment needs.' 'Green' }
    else { & $Io.Write 'This computer is not ready to run an assessment.' 'Red' }
}

# `tp setup`: look, offer the installer, look again. 0 when ready, else 4.
function Invoke-TPCliSetup {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Plan,
        [Parameter(Mandatory)] [hashtable] $Io,
        [Parameter(Mandatory)] [string] $ScriptDir,
        [Parameter(Mandatory)] [string] $OutputRoot,
        [Parameter(Mandatory)] [string] $ClientsFile
    )
    $look = @{ OutputRoot = $OutputRoot; ClientsFile = $ClientsFile; SkipPython = ('-SkipPython' -in $Plan.Arguments) }
    if (Test-TPInstalledCopy -ScriptDir $ScriptDir) { $look['DataRoot'] = Get-TPDataRoot -ScriptDir $ScriptDir }
    & $Io.Write 'Checking this computer. Nothing is changed.'
    & $Io.Write ''
    $check = @(Get-TPCliSetupCheck @look)
    Show-TPCliSetupCheck -Io $Io -Check $check
    # -Force asks for the installer even when nothing is missing (it removes duplicates).
    if ('Fix' -in $check.Status -or '-Force' -in $Plan.Arguments) {
        & $Io.Write ''
        & $Io.Write 'The installer adds the missing PowerShell modules, and openpyxl when Python is present. It can also set your execution policy to RemoteSigned and unblock signed TenantPosture files.'
        if (([string](& $Io.Ask 'Run the installer now? (y/n)')).Trim() -in 'y', 'yes') {
            $null = & $Io.Run (Join-Path $ScriptDir $Plan.Script) ([string[]]$Plan.Arguments)
            & $Io.Write ''
            & $Io.Write 'Checking again.'
            & $Io.Write ''
            $check = @(Get-TPCliSetupCheck @look)
            Show-TPCliSetupCheck -Io $Io -Check $check
        } else { & $Io.Write 'Nothing was installed.' }
    }
    & $Io.Write 'This does not check your access to a client. To test signing in without assessing: tp assess you@client.com -WhatIfConnections' 'DarkGray'
    if (@($check | Where-Object { $_.Status -in 'Fix', 'Stop' }).Count -gt 0) { return 4 }
    return 0
}
