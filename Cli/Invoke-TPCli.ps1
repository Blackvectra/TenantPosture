#Requires -Version 7.6
#
# Invoke-TPCli.ps1
# TenantPosture
# Purpose: The `tp` command's screen: the menu, the questions, the report list, and running a
#          plan (Get-TPCliPlan). Each run is its own pwsh process, so no session, module or
#          tenant data of one command is there for the next. Everything that prompts, starts a
#          process or opens a file goes through -Io, which a test replaces.
#
# Reads:   Config/clients.json; the output folder's run list (Get-TPWebRunList).
# Data keys: none. Graph scopes / cmdlets: none (the scripts it starts state their own).

# The real console. Ask returns '' at the end of input.
function New-TPCliIo {
    [CmdletBinding()]
    param()
    @{
        Ask   = { param([string] $Prompt) [string](Read-Host $Prompt) }
        Write = { param([string] $Text, [string] $Color = 'Gray') Write-Host $Text -ForegroundColor $Color }
        # An argument list, never a command string: nothing typed is parsed as code.
        Run   = {
            param([string] $ScriptPath, [string[]] $Arguments)
            # Started without redirection, so the script has the terminal itself: its
            # prompts, sign-in window and progress lines work as if it were run by name.
            $info = [System.Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
            $info.UseShellExecute = $false
            $info.WorkingDirectory = (Get-Location -PSProvider FileSystem).ProviderPath
            foreach ($a in @('-NoLogo', '-NoProfile', '-File', $ScriptPath) + $Arguments) { $info.ArgumentList.Add($a) }
            $child = [System.Diagnostics.Process]::Start($info)
            try { $child.WaitForExit(); $child.ExitCode } finally { $child.Dispose() }
        }
        Open  = {
            param([string] $Path)
            if ($IsWindows) { Start-Process -FilePath $Path -ErrorAction Stop }
            elseif ($IsMacOS) { & open $Path }
            else {
                if (-not (Get-Command xdg-open -CommandType Application -ErrorAction SilentlyContinue)) { throw 'no program to open it with was found' }
                & xdg-open $Path
            }
        }
    }
}

function Write-TPCliHelp {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Io, [string] $Version = '')
    & $Io.Write "TenantPosture $Version" 'Cyan'
    & $Io.Write 'Read-only Microsoft 365 security assessment. Type tp on its own for a menu.'
    & $Io.Write ''
    foreach ($c in Get-TPCliCommand) { & $Io.Write ('  tp {0,-38} {1}' -f $c.Usage, $c.Help) }
    & $Io.Write ''
    & $Io.Write 'Switches after the name go to the script that runs, for example: tp assess you@client.com -Quick'
}

# Opens one file, or says where it is.
function Open-TPCliFile {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Io, [Parameter(Mandatory)] [string] $Path)
    & $Io.Write "Report: $Path" 'Cyan'
    try { $null = & $Io.Open $Path } catch { & $Io.Write "It could not be opened from here ($($_.Exception.Message)). Open the file above in a browser." 'Yellow' }
}

# A numbered choice. Returns the 0-based index, or -1 for nothing chosen. Enter means
# -Default when one is given.
function Read-TPCliChoice {
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)] [hashtable] $Io, [Parameter(Mandatory)] [int] $Count, [string] $Prompt = 'Choose', [int] $Default = -1)
    foreach ($try in 1..3) {
        $a = ([string](& $Io.Ask $Prompt)).Trim()
        if (-not $a) { return $Default }
        if ($a -in 'q', 'quit', 'exit') { return -1 }
        $n = 0
        if ([int]::TryParse($a, [ref]$n) -and $n -ge 1 -and $n -le $Count) { return ($n - 1) }
        & $Io.Write "Type a number from 1 to $Count, or q to stop." 'Yellow'
    }
    return -1
}

function Get-TPCliRun {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $OutputRoot, [Parameter(Mandatory)] [string] $ClientsFile)
    if (-not (Test-Path -LiteralPath $OutputRoot -PathType Container)) { return }
    Get-TPWebRunList -OutputRoot $OutputRoot -ClientsFile $ClientsFile
}

function Get-TPCliReportPath {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $OutputRoot, [Parameter(Mandatory)] $Run)
    $r = Resolve-TPWebRunPath -OutputRoot $OutputRoot -Folder $Run['folder'] -Id $Run['id'] -Kind Report
    if ($r.Status -eq 'Ok') { return $r.Path }
    return ''
}

# `tp report`: the client's latest report, or a list to choose from.
function Show-TPCliReport {
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)] [hashtable] $Io, [Parameter(Mandatory)] [string] $OutputRoot, [Parameter(Mandatory)] [string] $ClientsFile, [AllowNull()] $Client)
    $runs = @(Get-TPCliRun -OutputRoot $OutputRoot -ClientsFile $ClientsFile | Where-Object { $_['hasReport'] })
    if ($null -ne $Client) {
        $hit = @($runs | Where-Object { $_['tenant'] -eq $Client.Domain })
        # A typed first label ('contoso') is enough when only one client has it.
        if ($hit.Count -eq 0) { $hit = @($runs | Where-Object { ($_['tenant'] -split '\.')[0] -eq $Client.Domain }) }
        if (@($hit | ForEach-Object { $_['tenant'] } | Sort-Object -Unique).Count -gt 1) { & $Io.Write "Several clients match '$($Client.Name)'. Type the domain." 'Yellow'; return 2 }
        if ($hit.Count -eq 0) { & $Io.Write "No report for $($Client.Name) yet." 'Yellow'; return 2 }
        Open-TPCliFile -Io $Io -Path (Get-TPCliReportPath -OutputRoot $OutputRoot -Run $hit[0])
        return 0
    }
    if ($runs.Count -eq 0) { & $Io.Write 'There are no reports yet. Assess a client first.' 'Yellow'; return 2 }
    $show = @($runs | Select-Object -First 15)
    for ($i = 0; $i -lt $show.Count; $i++) { & $Io.Write ('  {0,2}  {1,-40} {2}' -f ($i + 1), (ConvertTo-TPCliText $show[$i]['tenant']), $show[$i]['timestamp']) }
    if ($runs.Count -gt $show.Count) { & $Io.Write "      $($runs.Count - $show.Count) older not shown. tp report <client> opens a client's latest." 'DarkGray' }
    $n = Read-TPCliChoice -Io $Io -Count $show.Count -Prompt 'Report number'
    if ($n -lt 0) { return 0 }
    Open-TPCliFile -Io $Io -Path (Get-TPCliReportPath -OutputRoot $OutputRoot -Run $show[$n])
    return 0
}

# Runs one plan and returns the exit code of `tp`.
function Invoke-TPCliPlan {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Plan,
        [Parameter(Mandatory)] [hashtable] $Io,
        [Parameter(Mandatory)] [string] $ScriptDir,
        [Parameter(Mandatory)] [string] $OutputRoot,
        [Parameter(Mandatory)] [string] $ClientsFile,
        [string] $Version = ''
    )
    switch ($Plan.Kind) {
        'Help'   { Write-TPCliHelp -Io $Io -Version $Version; return 0 }
        'Error'  { & $Io.Write $Plan.Message 'Yellow'; return 4 }
        'Report' { return (Show-TPCliReport -Io $Io -OutputRoot $OutputRoot -ClientsFile $ClientsFile -Client $Plan.Client) }
        'Setup'  { return (Invoke-TPCliSetup -Plan $Plan -Io $Io -ScriptDir $ScriptDir -OutputRoot $OutputRoot -ClientsFile $ClientsFile) }
        'Update' {
            # A cloned copy is updated the way it was made; running the installer from it would
            # put a second copy on the computer and move the tp command to that one.
            if (-not (Test-TPInstalledCopy -ScriptDir $ScriptDir)) {
                & $Io.Write 'This copy was not made by the installer, so tp cannot update it. Update it the way you got it, for example: git pull' 'Yellow'
                return 4
            }
        }
        'Install' {
            try { foreach ($l in Install-TPCliLauncher -ScriptPath (Join-Path $ScriptDir 'tp.ps1')) { & $Io.Write $l 'Green' }; return 0 }
            catch { & $Io.Write $_.Exception.Message 'Red'; return 4 }
        }
        'Uninstall' {
            try { foreach ($l in Uninstall-TPCliLauncher) { & $Io.Write $l }; return 0 }
            catch { & $Io.Write $_.Exception.Message 'Red'; return 4 }
        }
    }
    $before = @()
    if ($Plan.After -eq 'NewReport') { $before = @(Get-TPCliRun -OutputRoot $OutputRoot -ClientsFile $ClientsFile | ForEach-Object { "$($_['folder'])|$($_['id'])" }) }
    $code = [int](@(& $Io.Run (Join-Path $ScriptDir $Plan.Script) ([string[]]$Plan.Arguments))[-1])
    if ($Plan.After -eq 'NewReport' -and '-WhatIf' -notin $Plan.Arguments -and '-WhatIfConnections' -notin $Plan.Arguments) {
        $new = @(Get-TPCliRun -OutputRoot $OutputRoot -ClientsFile $ClientsFile | Where-Object { "$($_['folder'])|$($_['id'])" -notin $before })
        if ($new.Count -eq 0) {
            if (@($Plan.Arguments | Where-Object { $_ -match '\A-Output' }).Count -eq 0) {
                & $Io.Write 'No new run was saved. The messages above say why.' 'Yellow'
                # The batch runner ends with 0 when its one client failed; `tp` must not.
                if ($code -eq 0) { $code = 4 }
            }
        } else {
            $report = Get-TPCliReportPath -OutputRoot $OutputRoot -Run $new[0]
            if ($report) { Open-TPCliFile -Io $Io -Path $report }
        }
    }
    return $code
}

# Which reports to write: the preset's name, or '' to stop.
function Read-TPCliPreset {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [hashtable] $Io)
    $all = @(Get-TPReportPreset)
    for ($i = 0; $i -lt $all.Count; $i++) { & $Io.Write ('  {0,2}  {1,-11} {2}' -f ($i + 1), $all[$i].Name, $all[$i].Help) }
    $n = Read-TPCliChoice -Io $Io -Count $all.Count -Prompt "Reports (Enter for $($all[0].Name))" -Default 0
    if ($n -lt 0) { return '' }
    return $all[$n].Name
}

# The menu. Returns the exit code of the last thing run.
function Show-TPCliMenu {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [hashtable] $Io,
        [Parameter(Mandatory)] [string] $ScriptDir,
        [Parameter(Mandatory)] [string] $OutputRoot,
        [Parameter(Mandatory)] [string] $ClientsFile,
        [string] $Version = ''
    )
    $items = @(Get-TPCliCommand | Where-Object Menu)
    $code = 0
    while ($true) {
        & $Io.Write ''
        & $Io.Write "TenantPosture $Version" 'Cyan'
        & $Io.Write ''
        for ($i = 0; $i -lt $items.Count; $i++) { & $Io.Write ('  {0}  {1}' -f ($i + 1), $items[$i].Menu) }
        & $Io.Write ''
        $n = Read-TPCliChoice -Io $Io -Count $items.Count -Prompt 'Choose a number, or press Enter to quit'
        if ($n -lt 0) { return $code }
        # Read again each time: adding clients is one of the choices.
        $file = Get-TPCliClient -ClientsFile $ClientsFile
        if ($file.Status -eq 'Unreadable') { & $Io.Write 'Config/clients.json is not valid JSON, so no client from it can be chosen.' 'Yellow' }
        $name = $items[$n].Name
        $argument = @()
        if ($name -in 'assess', 'compare') {
            $list = @($file.Clients | Where-Object Active)
            for ($i = 0; $i -lt $list.Count; $i++) { & $Io.Write ('  {0,2}  {1}  ({2})' -f ($i + 1), $list[$i].Name, $list[$i].Domain) }
            $prompt = if ($name -eq 'assess') { $(if ($list.Count) { 'Client number, or the address you sign in with' } else { 'The address you sign in with' }) }
                      else { $(if ($list.Count) { 'Client number or domain' } else { 'Client domain' }) }
            $a = ([string](& $Io.Ask $prompt)).Trim()
            if (-not $a) { continue }
            $k = 0
            if ([int]::TryParse($a, [ref]$k)) {
                if ($k -lt 1 -or $k -gt $list.Count) { & $Io.Write 'That number is not in the list.' 'Yellow'; continue }
                $a = $list[$k - 1].Domain
            }
            $argument = @($a)
            if ($name -eq 'assess') {
                $preset = Read-TPCliPreset -Io $Io
                if (-not $preset) { continue }
                $argument += $preset
            }
        } elseif ($name -eq 'investigate') {
            $a = ([string](& $Io.Ask 'Address of the mailbox to investigate')).Trim()
            if (-not $a) { continue }
            $argument = @($a)
        } elseif ($name -eq 'assess-all') {
            $on = @($file.Clients | Where-Object Active)
            if ($on.Count -gt 0) {
                & $Io.Write "This assesses $($on.Count) client(s): $(@($on.Name) -join ', ')"
                $preset = Read-TPCliPreset -Io $Io
                if (-not $preset) { continue }
                if (([string](& $Io.Ask 'Start? (y/n)')).Trim() -notin 'y', 'yes') { continue }
                $argument = @($preset)
            }
        }
        $plan = Get-TPCliPlan -Command $name -Argument $argument -Client $file.Clients -OutputRoot $OutputRoot
        $code = Invoke-TPCliPlan -Plan $plan -Io $Io -ScriptDir $ScriptDir -OutputRoot $OutputRoot -ClientsFile $ClientsFile -Version $Version
    }
}
