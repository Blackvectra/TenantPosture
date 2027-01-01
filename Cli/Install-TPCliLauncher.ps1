#Requires -Version 7.6
#
# Install-TPCliLauncher.ps1
# TenantPosture
# Purpose: `tp install` and `tp uninstall`: one small launcher in a folder that is already
#          on the user's PATH, and on Windows a Start menu shortcut. For the signed-in user
#          only: no administrator rights, no change to PATH, the registry, a PowerShell
#          profile or the execution policy. The launcher runs tp.ps1 where it is, so moving
#          the TenantPosture folder means running `tp install` again.
#
# Writes:  Windows: %LOCALAPPDATA%\Microsoft\WindowsApps\tp.cmd and the Start menu's
#          TenantPosture.lnk. Elsewhere: ~/.local/bin/tp.
# Data keys: none. Graph scopes / cmdlets: none.

# The line that marks a launcher as ours. A tp without it is another program's
# and is never replaced or removed.
function Get-TPCliLauncherMark { 'TenantPosture launcher, written by: tp install' }

function Get-TPCliLauncherPath {
    [CmdletBinding()]
    [OutputType([string])]
    param([bool] $Windows = $IsWindows)
    if ($Windows) { return (Join-Path $env:LOCALAPPDATA 'Microsoft' 'WindowsApps' 'tp.cmd') }
    return (Join-Path $HOME '.local' 'bin' 'tp')
}

# The PowerShell the launcher and the shortcut start, by full path. The command found on
# PATH, not $PSHOME: a Store copy's own folder changes with every update, its alias does not.
function Get-TPCliPwshPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $found = Get-Command pwsh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { return [string]$found.Source }
    return (Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' }))
}

# The launcher's text for the tp.ps1 at -ScriptPath.
function Get-TPCliLauncherText {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $ScriptPath, [bool] $Windows = $IsWindows, [AllowNull()] [AllowEmptyString()] [string] $LocalAppData = $env:LOCALAPPDATA,
        [string] $PwshPath = (Get-TPCliPwshPath))
    if ($ScriptPath -match '[\p{Cc}"]') { throw 'The folder name holds a quotation mark or a control character; move TenantPosture to another folder first.' }
    if ($Windows) {
        # cmd looks for a command without a folder in the current folder before PATH, so a bare
        # pwsh would run a pwsh.exe lying in whatever folder `tp` is typed in.
        if ($PwshPath -notmatch '[\\/]' -or $PwshPath -match '[\p{Cc}"]') { throw 'The launcher needs the full path of PowerShell.' }
        $quoted = foreach ($path in $PwshPath, $ScriptPath) {
            # An installed copy is under the user's own folder. Named through the variable, a user
            # name outside ASCII never has to be written into the file.
            $lead = ''
            if ($LocalAppData -and $path.StartsWith($LocalAppData.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
                $lead = '%LOCALAPPDATA%'
                $path = $path.Substring($LocalAppData.TrimEnd('\').Length)
            }
            # cmd reads a batch file in the console's code page, so a path outside ASCII would not survive.
            if ($path -match '[^\x20-\x7E]') { throw 'The folder name holds a character a Windows command file cannot carry; move TenantPosture to a folder with a plain name first.' }
            '"' + $lead + $path.Replace('%', '%%') + '"'
        }
        # One line runs it and ends the file. `tp update` rewrites this file while cmd is still
        # inside it, and cmd would read a next line from the new text at the old position.
        # `exit /b` with no number keeps the exit code of pwsh.
        return "@echo off`r`nrem $(Get-TPCliLauncherMark)`r`n$($quoted[0]) -NoLogo -NoProfile -File $($quoted[1]) %* & exit /b`r`n"
    }
    $q = $ScriptPath.Replace("'", "'\''")
    return "#!/bin/sh`n# $(Get-TPCliLauncherMark)`nexec pwsh -NoLogo -NoProfile -File '$q' `"`$@`"`n"
}

function Test-TPCliLauncherIsOurs {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $Path)
    try { return ([string](Get-Content -LiteralPath $Path -Raw -ErrorAction Stop)).Contains((Get-TPCliLauncherMark)) } catch { return $false }
}

# Writes the launcher. Returns lines to print; throws when another program's tp is there.
function Install-TPCliLauncher {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ScriptPath,
        [string] $LauncherPath = (Get-TPCliLauncherPath),
        [bool] $Windows = $IsWindows,
        [switch] $NoShortcut
    )
    $text = Get-TPCliLauncherText -ScriptPath $ScriptPath -Windows $Windows
    if ((Test-Path -LiteralPath $LauncherPath) -and -not (Test-TPCliLauncherIsOurs -Path $LauncherPath)) {
        throw "Another program's tp is already at $LauncherPath. It was not changed."
    }
    $dir = Split-Path -Parent $LauncherPath
    [void][System.IO.Directory]::CreateDirectory($dir)
    [System.IO.File]::WriteAllText($LauncherPath, $text, [System.Text.UTF8Encoding]::new($false))
    if (-not $Windows) { [System.IO.File]::SetUnixFileMode($LauncherPath, [System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute, GroupRead, GroupExecute, OtherRead, OtherExecute') }
    "Installed: $LauncherPath"
    if ($Windows -and -not $NoShortcut) {
        try {
            $lnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'TenantPosture.lnk'
            $shell = New-Object -ComObject WScript.Shell
            $s = $shell.CreateShortcut($lnk)
            $s.TargetPath = Get-TPCliPwshPath
            $s.Arguments = "-NoLogo -NoProfile -File `"$ScriptPath`""
            $s.WorkingDirectory = Split-Path -Parent $ScriptPath
            $s.Description = 'TenantPosture: read-only Microsoft 365 security assessment'
            $s.Save()
            'Start menu: TenantPosture'
        } catch { "The Start menu shortcut was not made: $($_.Exception.Message)" }
    }
    $trim = [char[]]@([System.IO.Path]::DirectorySeparatorChar)
    $onPath = @("$env:PATH" -split [regex]::Escape([System.IO.Path]::PathSeparator) | Where-Object { $_ -and $_.TrimEnd($trim) -eq $dir.TrimEnd($trim) }).Count -gt 0
    if ($onPath) { 'Open a new terminal and type: tp' }
    else { "$dir is not on your PATH. Add it, then open a new terminal and type: tp" }
}

function Uninstall-TPCliLauncher {
    [CmdletBinding()]
    param([string] $LauncherPath = (Get-TPCliLauncherPath), [bool] $Windows = $IsWindows, [switch] $NoShortcut)
    if (-not (Test-Path -LiteralPath $LauncherPath)) { "There is no launcher at $LauncherPath." }
    elseif (-not (Test-TPCliLauncherIsOurs -Path $LauncherPath)) { "The tp at $LauncherPath belongs to another program. It was not changed." }
    else { Remove-Item -LiteralPath $LauncherPath -ErrorAction Stop; "Removed: $LauncherPath" }
    if ($Windows -and -not $NoShortcut) {
        $lnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'TenantPosture.lnk'
        if (Test-Path -LiteralPath $lnk) { Remove-Item -LiteralPath $lnk -ErrorAction Stop; 'Removed the Start menu shortcut.' }
    }
    'TenantPosture itself and your reports are still there.'
}
