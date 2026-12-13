#Requires -Version 7.6
#
# Invoke-TPPython.ps1
#
# Purpose: The one way the tool runs Python. The script goes to the interpreter
#   on stdin, so no helper file is written into a folder another local account
#   could also write to, and the first thing the script does is drop the
#   current directory ('' or '.') from sys.path, so a module planted beside the
#   operator's shell (openpyxl.py, pypdf.py, json.py) is never imported in
#   place of the real one. Only `sys` is touched before that line, and `sys` is
#   built into the interpreter, so nothing on disk can shadow it. The user site
#   and PYTHONPATH are left alone on purpose: `-I` would discard them, and a
#   non-administrator's `pip install --user openpyxl` lives there. `-E` ignores
#   PYTHON* variables (a PYTHONPATH holding '.' expands to the absolute current
#   directory, which the filter would not remove, and PYTHONSTARTUP / a planted
#   sitecustomize on such a path would run before the prologue); `-E` does not
#   imply `-s`, so the user site stays. UTF-8 mode is forced so a box-drawing
#   character in a script survives a Windows code page.
# Data keys: none. Graph / cmdlets: none (one child process; Find-TPPython runs each
#   candidate interpreter once with --version).

$script:TPPythonPrologue = "import sys; sys.path[:] = [p for p in sys.path if p not in ('', '.')]`n"

function Test-TPPythonModule {
    <#
    .SYNOPSIS
        True when the interpreter can import the module under the same rules
        the helpers run with (current directory off sys.path, user site kept).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Python,
        [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z_][A-Za-z0-9_]{0,63}$')] [string] $Module
    )
    try {
        $null = & $Python -E -X utf8=1 -c ($script:TPPythonPrologue + "import $Module") 2>&1
        return ($LASTEXITCODE -eq 0)
    } catch { return $false }
}

function Get-TPPythonVersionText {
    <#
    .SYNOPSIS
        What an interpreter prints for --version, as one string ('' when it
        cannot be run). Python 2 prints to stderr, so stderr is merged.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Path)
    try {
        $lines = @(& $Path --version 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) { [string]$_.Exception.Message } else { [string]$_ }
        })
        return ($lines -join "`n")
    } catch { return '' }
}

function Find-TPPython {
    <#
    .SYNOPSIS
        The first Python 3 interpreter on PATH that reports its version, by
        full path, and the candidates passed over with the reason.
    .DESCRIPTION
        On Windows, python.exe and python3.exe under ...\Microsoft\WindowsApps
        can be App Execution Alias stubs that open the Microsoft Store instead
        of running Python. A name that resolves is therefore not a Python: a
        candidate counts only when its --version output reads "Python 3.x". A
        Python installed from the Store also lives under WindowsApps and does
        report a version, so it is accepted; the path is used only to name
        why a candidate was passed over. Every match for each name is tried
        (Get-Command -All), so a stub earlier on PATH does not hide a real
        interpreter later on it, and the caller runs the returned path, not
        the bare name that resolves to the stub again.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([string[]] $Name = @('python', 'python3', 'py'))
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $skipped = [System.Collections.Generic.List[object]]::new()
    foreach ($n in $Name) {
        foreach ($c in @(Get-Command -Name $n -CommandType Application -All -ErrorAction SilentlyContinue)) {
            $path = [string]$c.Source
            if ([string]::IsNullOrWhiteSpace($path) -or -not $seen.Add($path)) { continue }
            $text = [string](Get-TPPythonVersionText -Path $path)
            if ($text -match '(?m)^\s*Python (?<v>3\.\d+(?:\.\d+)?)') {
                return [ordered]@{ Path = $path; Version = $Matches['v']; Skipped = @($skipped) }
            }
            $reason = if ($path -match '[\\/]WindowsApps[\\/]') {
                'a Microsoft Store app execution alias (WindowsApps) that reports no Python 3 version; install Python from python.org or winget install Python.Python.3.12, or turn the alias off in Windows Settings (App execution aliases)'
            } else {
                'reports no Python 3 version'
            }
            $skipped.Add([ordered]@{ Path = $path; Reason = $reason })
        }
    }
    return [ordered]@{ Path = $null; Version = $null; Skipped = @($skipped) }
}

function Invoke-TPPython {
    <#
    .SYNOPSIS
        Runs a Python script from a string with the arguments given, returning
        the process output. The caller reads $LASTEXITCODE as it would after
        any native command.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Python,
        [Parameter(Mandatory)] [string] $Script,
        [AllowEmptyCollection()] [string[]] $Arguments = @()
    )
    $full = $script:TPPythonPrologue + $Script
    return @($full | & $Python -E -X utf8=1 - @Arguments 2>&1)
}
