#Requires -Version 7.6
<#
.SYNOPSIS
    Installs TenantPosture, or updates it, for the signed-in user.
.DESCRIPTION
    Downloads a published release from GitHub, checks GitHub's signed build record for it, and
    puts it in its own folder:

        %LOCALAPPDATA%\Programs\TenantPosture\<version>\     the program, one folder per version
        %LOCALAPPDATA%\TenantPosture\                        your reports and client files
        (Linux and macOS: the same two folders under the per-user application-data folder)

    The build record (a Sigstore attestation) says that this repository's release workflow
    built exactly these bytes from exactly this version tag. The GitHub command line (gh)
    checks it; no GitHub account or sign-in is needed. Nothing is installed when gh is missing
    or the check fails, and there is no switch to skip it.

    It needs no administrator rights and does not change your execution policy, PATH or
    PowerShell profile. An update adds the new version beside the old one and points the tp
    command at it. Your reports and client files are never touched.

    The record proves where the download came from. It is not a Windows code signature: the
    scripts are not signed, so a computer that allows only signed scripts will not run them.

.PARAMETER Version
    The version to install, for example 4.15.0. Default: the latest published release.
.PARAMETER NoLauncher
    Do not create the tp command.
.EXAMPLE
    ./Install-TenantPosture.ps1
.EXAMPLE
    ./Install-TenantPosture.ps1 -Version 4.15.0
.NOTES
    One file on purpose: it runs before any other part of TenantPosture is on the computer.
    Writes:  the program folder, the installer's marker file (Lib/Get-TPDataRoot.ps1) and,
             through `tp install`, the tp launcher. Data keys, Graph scopes: none.
    Network: github.com (the release); gh reads Sigstore's public trust root.
    Exit codes: 0 installed; 3 installed, but the tp command was not created;
             4 nothing was installed.
#>
[CmdletBinding()]
param(
    [ValidatePattern('\A(\d{1,5}\.\d{1,5}\.\d{1,5})?\z')]
    [string] $Version = '',

    [switch] $NoLauncher
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-TPInstallRepository { 'Blackvectra/TenantPosture' }

# <per-user application data>\Programs\TenantPosture. DoNotVerify: returned even before it exists.
function Get-TPInstallRoot {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $base = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData, [Environment+SpecialFolderOption]::DoNotVerify)
    if (-not $base) { throw 'This account has no local application-data folder to install into.' }
    return (Join-Path $base 'Programs' 'TenantPosture')
}

# The latest published release, from where github.com/<repo>/releases/latest leads. Drafts and
# prereleases are never "latest". No API call, so no rate limit and no sign-in.
function Get-TPInstallLatestVersion {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $response = Invoke-WebRequest -Uri "https://github.com/$(Get-TPInstallRepository)/releases/latest" -Method Head -ErrorAction Stop
    return (ConvertFrom-TPInstallReleaseUri -Uri ([string]$response.BaseResponse.RequestMessage.RequestUri))
}

function ConvertFrom-TPInstallReleaseUri {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Uri)
    $m = [regex]::Match($Uri, "\Ahttps://github\.com/$([regex]::Escape((Get-TPInstallRepository)))/releases/tag/v(?<v>\d{1,5}\.\d{1,5}\.\d{1,5})\z")
    if (-not $m.Success) { throw 'GitHub has no published TenantPosture release to install.' }
    return $m.Groups['v'].Value
}

function Save-TPInstallAsset {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Version, [Parameter(Mandatory)] [string] $Name, [Parameter(Mandatory)] [string] $Folder)
    $uri = "https://github.com/$(Get-TPInstallRepository)/releases/download/v$Version/$Name"
    try { Invoke-WebRequest -Uri $uri -OutFile (Join-Path $Folder $Name) -ErrorAction Stop }
    catch { throw "$Name could not be downloaded from release v${Version}: $($_.Exception.Message)" }
}

function Get-TPInstallGh {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $gh = Get-Command -Name gh -CommandType Application -ErrorAction Ignore | Select-Object -First 1
    if ($gh) { return [string]$gh.Source }
    $how = if ($IsWindows) { 'winget install --id GitHub.cli --source winget' } else { 'see https://cli.github.com' }
    throw "The GitHub command line (gh) is needed to check the download, and it was not found. Install it ($how), open a new terminal and run this again. You do not need a GitHub account."
}

# What gh is asked to prove: these bytes, built by this repository's release workflow, from this
# version's tag, on GitHub's own runner. --hostname: a GH_HOST in the environment must not
# decide who is trusted.
function Get-TPInstallVerifyArgument {
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $BundlePath, [Parameter(Mandatory)] [string] $Version)
    $repo = Get-TPInstallRepository
    return [string[]]@('attestation', 'verify', $Path, '--bundle', $BundlePath, '--repo', $repo,
        '--signer-workflow', "$repo/.github/workflows/release.yml", '--source-ref', "refs/tags/v$Version",
        '--deny-self-hosted-runners', '--hostname', 'github.com')
}

function Assert-TPInstallBuildRecord {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Gh, [Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $BundlePath, [Parameter(Mandatory)] [string] $Version)
    $arguments = Get-TPInstallVerifyArgument -Path $Path -BundlePath $BundlePath -Version $Version
    # gh's exit code decides; its messages on standard error must not stop the script first.
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    $global:LASTEXITCODE = -1
    $said = @(& $Gh @arguments 2>&1 | ForEach-Object { [string]$_ } | Where-Object { $_.Trim() })
    if ($LASTEXITCODE -ne 0) {
        throw "The download did not pass the build-record check, so it was not installed. gh said: $(if ($said.Count) { $said[-1] } else { "exit code $LASTEXITCODE" })"
    }
}

# Every file FILES.sha256 names is there and unchanged. Files it does not name (such as Python's
# cache in a copy that has been used) are not judged.
function Test-TPInstallFolder {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $Folder)
    $list = Join-Path $Folder 'FILES.sha256'
    if (-not (Test-Path -LiteralPath $list -PathType Leaf)) { return $false }
    $count = 0
    foreach ($line in [System.IO.File]::ReadLines($list)) {
        $m = [regex]::Match($line, '\A(?<h>[0-9a-f]{64})  (?<p>.+)\z')
        if (-not $m.Success) { return $false }
        $file = Join-Path $Folder $m.Groups['p'].Value
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return $false }
        if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $m.Groups['h'].Value) { return $false }
        $count++
    }
    return ($count -gt 0)
}

# Downloads, checks and unpacks one version. Returns its folder.
function Install-TPInstallVersion {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Version, [Parameter(Mandatory)] [string] $Root)
    $target = Join-Path $Root $Version
    if (Test-Path -LiteralPath $target) {
        if (Test-TPInstallFolder -Folder $target) { Write-Host "Version $Version is already installed."; return $target }
        throw "There is already a folder at $target, and its files are not the ones version $Version was installed with. Rename or delete it, then run this again. Your reports and client files are not in it."
    }
    $gh = Get-TPInstallGh
    $name = "TenantPosture-v$Version"
    # Beside the target, so the last step is a rename on one drive.
    $work = Join-Path $Root ('.new-' + [guid]::NewGuid().ToString('N'))
    try {
        [void][System.IO.Directory]::CreateDirectory($work)
        Write-Host "Downloading version $Version..."
        foreach ($asset in "$name.zip", "$name.sigstore.json") { Save-TPInstallAsset -Version $Version -Name $asset -Folder $work }
        Write-Host "Checking GitHub's signed build record..."
        Assert-TPInstallBuildRecord -Gh $gh -Path (Join-Path $work "$name.zip") -BundlePath (Join-Path $work "$name.sigstore.json") -Version $Version
        # Nothing from the archive is unpacked before this point. ExtractToDirectory refuses an
        # entry that would land outside the folder.
        $unpacked = Join-Path $work 'x'
        [System.IO.Compression.ZipFile]::ExtractToDirectory((Join-Path $work "$name.zip"), $unpacked)
        $new = Join-Path $unpacked $name
        if (-not (Test-TPInstallFolder -Folder $new)) { throw 'The unpacked files do not match the list in the archive, so nothing was installed.' }
        # Before the version folder appears: with the marker missing, its scripts would keep
        # reports and client files inside the program folder.
        [System.IO.File]::WriteAllText((Join-Path $Root 'tenantposture-install.json'), "{ `"Installer`": 1, `"Repository`": `"$(Get-TPInstallRepository)`" }`n", [System.Text.UTF8Encoding]::new($false))
        [System.IO.Directory]::Move($new, $target)
    } finally {
        if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    }
    return $target
}

# The whole job. Returns the exit code.
function Invoke-TPInstall {
    [CmdletBinding()]
    [OutputType([int])]
    param([AllowEmptyString()] [string] $Version, [switch] $NoLauncher)
    try {
        if (-not $Version) { $Version = Get-TPInstallLatestVersion }
        $root = Get-TPInstallRoot
        $folder = Install-TPInstallVersion -Version $Version -Root $root
    } catch {
        Write-Host $_.Exception.Message -ForegroundColor Red
        Write-Host 'Nothing was installed or changed.' -ForegroundColor Yellow
        return 4
    }
    Write-Host "TenantPosture $Version is in $folder" -ForegroundColor Green
    Write-Host "Reports and client files go to $(Join-Path (Split-Path -Parent (Split-Path -Parent $root)) 'TenantPosture'). An update does not touch them."

    $tp = Join-Path $folder 'tp.ps1'
    $code = 0
    if (-not $NoLauncher) {
        $pwsh = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        & $pwsh -NoLogo -NoProfile -File $tp install | Out-Host
        if ($LASTEXITCODE -ne 0) {
            Write-Host 'The tp command was not created. TenantPosture is installed; start it with:' -ForegroundColor Yellow
            Write-Host "  pwsh -File `"$tp`""
            $code = 3
        }
    }
    $older = @(Get-ChildItem -LiteralPath $root -Directory | Where-Object { $_.Name -match '\A\d+\.\d+\.\d+\z' -and $_.Name -ne $Version } | Sort-Object { [version]$_.Name } | ForEach-Object Name)
    if ($older.Count) { Write-Host "Also installed: $($older -join ', '). You can delete those folders from $root when you no longer need them." }
    if ($code -eq 0 -and -not $NoLauncher) { Write-Host 'Next: open a new terminal and type: tp setup' }
    return $code
}

# Dot-sourced (the tests), it only defines the functions.
if ($MyInvocation.InvocationName -ne '.') { exit (Invoke-TPInstall -Version $Version -NoLauncher:$NoLauncher) }
