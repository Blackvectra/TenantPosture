#Requires -Version 7.6
#
# Get-TPDataRoot.ps1
# TenantPosture
# Purpose: The one definition of where the operator's own files live: reports and results
#          (output\), clients.json, client answer files, exceptions and practice profiles.
#          - A copy you cloned or unzipped keeps them in its own folder, as it always has.
#          - An installed copy keeps them in %LOCALAPPDATA%\TenantPosture (on Linux and macOS
#            the same per-user application-data folder), so replacing the program folder with a
#            new version never touches client data.
#
#          "Installed" means the folder ABOVE the program folder holds the installer's marker
#          file (Get-TPInstallMarkerName). Only its presence is read: the marker cannot name a
#          folder, so a planted one can only select this user's own application-data folder.
#
# Loaded by the module and, before or without it, by Lib/Resolve-TPProfilePath.ps1 (which every
# entry script that imports the module dot-sources) and by the scripts that need a default first.
# Data keys: consumes and sets none. Graph scopes / cmdlets: none.

function Get-TPInstallMarkerName { 'tenantposture-install.json' }

# True for a copy the installer placed (see above).
function Test-TPInstalledCopy {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $ScriptDir)
    $parent = [System.IO.Path]::GetDirectoryName([System.IO.Path]::TrimEndingDirectorySeparator([System.IO.Path]::GetFullPath($ScriptDir)))
    if (-not $parent) { return $false }
    return (Test-Path -LiteralPath (Join-Path $parent (Get-TPInstallMarkerName)) -PathType Leaf)
}

# The folder that holds the operator's files. Nothing is created here.
function Get-TPDataRoot {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $ScriptDir)
    if (-not (Test-TPInstalledCopy -ScriptDir $ScriptDir)) { return $ScriptDir }
    # DoNotVerify: the folder is returned even when it does not exist yet.
    $base = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData, [Environment+SpecialFolderOption]::DoNotVerify)
    # Never fall back to the program folder: the next update would leave the data behind.
    if (-not $base) { throw 'This installed copy of TenantPosture keeps reports and client files in your local application-data folder, and this account has none. Name the folders yourself (-OutputPath or -OutputRoot, and -ClientsFile).' }
    return (Join-Path $base 'TenantPosture')
}

# Where a run writes when no folder is named.
function Get-TPDefaultOutputPath {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $ScriptDir)
    return (Join-Path (Get-TPDataRoot -ScriptDir $ScriptDir) 'output')
}

# A file or folder under Config\ that the operator fills in: clients.json, ssp\<client>.psd1,
# profiles\, ... The catalogs that ship with the tool (controls.json and the rest) are not
# operator files and stay under the program folder.
function Get-TPOperatorConfigPath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $ScriptDir,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string[]] $Child
    )
    return ([System.IO.Path]::Combine([string[]](@((Get-TPDataRoot -ScriptDir $ScriptDir), 'Config') + $Child)))
}
