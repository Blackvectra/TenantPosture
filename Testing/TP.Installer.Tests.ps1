#Requires -Version 7.6
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
<#
.SYNOPSIS
    TP.Installer.Tests.ps1: Install-TenantPosture.ps1 and `tp update`.
.DESCRIPTION
    Most tests build a small archive in the shape the release workflow builds it; the last one
    runs the packaging step of release.yml itself. The download and the build-record check are
    stand-ins: no network, and no real build record. What gh is asked to prove is pinned
    argument by argument, and a stand-in gh proves its exit code decides.
    Data: writes only under a temporary folder.
#>

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:Root 'Install-TenantPosture.ps1')
    . (Join-Path $script:Root 'Lib' 'Get-TPDataRoot.ps1')
    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-inst-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $script:Assets = Join-Path $script:Tmp 'assets'
    $null = [IO.Directory]::CreateDirectory($script:Assets)

    # A release archive: TenantPosture-v<x>\ with FILES.sha256 inside. tp.ps1 records how it was started.
    $script:NewRelease = {
        param([string] $Version, [switch] $BadList, [int] $TpExit = 0)
        $src = Join-Path $script:Tmp "src-$Version" "TenantPosture-v$Version"
        $null = [IO.Directory]::CreateDirectory((Join-Path $src 'Lib'))
        Set-Content -LiteralPath (Join-Path $src 'tp.ps1') -Value "'started' | Set-Content -LiteralPath '$($script:Tmp)/tp-$Version.txt'; exit $TpExit"
        Set-Content -LiteralPath (Join-Path $src 'Lib' 'a.ps1') -Value "# $Version"
        $lines = Get-ChildItem -LiteralPath $src -Recurse -File | Sort-Object FullName | ForEach-Object {
            '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName).Hash.ToLower(), [IO.Path]::GetRelativePath($src, $_.FullName).Replace('\', '/')
        }
        if ($BadList) { $lines = @($lines) -replace '^.{64}', ('0' * 64) }
        $lines | Out-File -LiteralPath (Join-Path $src 'FILES.sha256') -Encoding utf8NoBOM
        $zip = Join-Path $script:Assets "TenantPosture-v$Version.zip"
        [IO.File]::Delete($zip)
        [IO.Compression.ZipFile]::CreateFromDirectory($src, $zip, 'Optimal', $true)
        Set-Content -LiteralPath (Join-Path $script:Assets "TenantPosture-v$Version.sigstore.json") -Value '{}'
        Remove-Item -LiteralPath (Split-Path -Parent $src) -Recurse -Force
    }
}
AfterAll { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'Installing and updating' {
    BeforeEach {
        $script:Base = Join-Path $script:Tmp ([guid]::NewGuid().ToString('N'))
        $script:Prog = Join-Path $script:Base 'Programs' 'TenantPosture'
        Mock Get-TPInstallRoot { $script:Prog }
        Mock Get-TPInstallGh { 'gh' }
        Mock Save-TPInstallAsset { Copy-Item -LiteralPath (Join-Path $script:Assets $Name) -Destination $Folder }
        Mock Assert-TPInstallBuildRecord { }
        Mock Write-Host { }
    }
    It 'puts the version in its own folder, marks it installed and creates the tp command' {
        & $script:NewRelease '1.2.3'
        Invoke-TPInstall -Version '1.2.3' | Should -Be 0
        $dir = Join-Path $script:Prog '1.2.3'
        Test-Path -LiteralPath (Join-Path $dir 'Lib' 'a.ps1') | Should -BeTrue
        Test-TPInstalledCopy -ScriptDir $dir | Should -BeTrue -Because 'the marker name here and in Lib/Get-TPDataRoot.ps1 must be the same'
        Get-Content -LiteralPath (Join-Path $script:Tmp 'tp-1.2.3.txt') | Should -Be 'started'
        @(Get-ChildItem -LiteralPath $script:Prog -Force).Name | Sort-Object | Should -Be @('1.2.3', 'tenantposture-install.json')
        Should -Invoke Assert-TPInstallBuildRecord -Times 1 -Exactly -ParameterFilter { $Version -eq '1.2.3' -and $Path -like '*TenantPosture-v1.2.3.zip' -and $BundlePath -like '*.sigstore.json' }
    }
    It 'installs the latest release when no version is named, beside the old one' {
        & $script:NewRelease '1.2.3'; & $script:NewRelease '1.3.0'
        Mock Get-TPInstallLatestVersion { '1.3.0' }
        Invoke-TPInstall -Version '1.2.3' | Should -Be 0
        Invoke-TPInstall | Should -Be 0
        @(Get-ChildItem -LiteralPath $script:Prog -Directory).Name | Sort-Object | Should -Be @('1.2.3', '1.3.0')
    }
    It 'unpacks and leaves nothing when the build record is refused' {
        & $script:NewRelease '1.2.3'
        Mock Assert-TPInstallBuildRecord { throw 'refused' }
        Invoke-TPInstall -Version '1.2.3' | Should -Be 4
        @(Get-ChildItem -LiteralPath $script:Prog -Force) | Should -BeNullOrEmpty
    }
    It 'installs nothing when gh is missing, and downloads nothing first' {
        Mock Get-TPInstallGh { throw 'no gh' }
        Invoke-TPInstall -Version '1.2.3' | Should -Be 4
        Should -Invoke Save-TPInstallAsset -Times 0 -Exactly
        Test-Path -LiteralPath (Join-Path $script:Prog '1.2.3') | Should -BeFalse
    }
    It 'installs nothing when the files do not match the archive''s own list' {
        & $script:NewRelease '1.2.4' -BadList
        Invoke-TPInstall -Version '1.2.4' | Should -Be 4
        @(Get-ChildItem -LiteralPath $script:Prog -Force) | Should -BeNullOrEmpty
    }
    It 'keeps an intact version, and does not overwrite one whose files changed' {
        & $script:NewRelease '1.2.3'
        Invoke-TPInstall -Version '1.2.3' | Should -Be 0
        Invoke-TPInstall -Version '1.2.3' | Should -Be 0
        Should -Invoke Save-TPInstallAsset -Times 2 -Exactly -Because 'the second install downloads nothing'
        $file = Join-Path $script:Prog '1.2.3' 'Lib' 'a.ps1'
        Set-Content -LiteralPath $file -Value '# changed by hand'
        Invoke-TPInstall -Version '1.2.3' | Should -Be 4
        Get-Content -LiteralPath $file | Should -Be '# changed by hand'
    }
    It 'says so when only the tp command failed' {
        & $script:NewRelease '1.2.5' -TpExit 4
        Invoke-TPInstall -Version '1.2.5' | Should -Be 3
        Invoke-TPInstall -Version '1.2.5' -NoLauncher | Should -Be 0
    }
}

Describe 'What is trusted' {
    It 'asks gh for this repository, its release workflow, this version''s tag and GitHub''s runners' {
        $a = Get-TPInstallVerifyArgument -Path 'z.zip' -BundlePath 'b.json' -Version '4.15.0'
        $a -join ' ' | Should -Be ('attestation verify z.zip --bundle b.json --repo Blackvectra/TenantPosture ' +
            '--signer-workflow Blackvectra/TenantPosture/.github/workflows/release.yml --source-ref refs/tags/v4.15.0 ' +
            '--deny-self-hosted-runners --hostname github.com')
    }
    It 'goes by gh''s exit code: <Code>' -ForEach @(@{ Code = 0 }, @{ Code = 1 }) {
        # A stand-in gh. A script file sets $LASTEXITCODE the way a program does.
        $gh = Join-Path $script:Tmp "gh-$Code.ps1"
        Set-Content -LiteralPath $gh -Value "Write-Error 'said on standard error'; exit $Code"
        $run = { Assert-TPInstallBuildRecord -Gh $gh -Path 'z' -BundlePath 'b' -Version '1.0.0' }
        if ($Code) { $run | Should -Throw '*did not pass*' } else { $run | Should -Not -Throw }
    }
    It 'takes a version only from this repository''s release address' {
        ConvertFrom-TPInstallReleaseUri -Uri 'https://github.com/Blackvectra/TenantPosture/releases/tag/v4.15.0' | Should -Be '4.15.0'
        foreach ($u in 'https://github.com/Blackvectra/TenantPosture/releases', 'https://github.com/other/TenantPosture/releases/tag/v4.15.0',
            'https://github.com/Blackvectra/TenantPosture/releases/tag/v4.15.0/../../x', 'https://example.com/Blackvectra/TenantPosture/releases/tag/v4.15.0', '') {
            { ConvertFrom-TPInstallReleaseUri -Uri $u } | Should -Throw '*no published*'
        }
    }
    It 'refuses a version that is not a version, and offers no way round the check' {
        $cmd = Get-Command (Join-Path $script:Root 'Install-TenantPosture.ps1')
        { & $cmd -Version '1.0.0/../x' } | Should -Throw
        @($cmd.Parameters.Keys | Where-Object { $_ -notin [Management.Automation.PSCmdlet]::CommonParameters }) | Sort-Object | Should -Be @('NoLauncher', 'Version')
    }
}

Describe 'The release publishes what the installer downloads' {
    BeforeAll { $script:Yml = Get-Content -LiteralPath (Join-Path $script:Root '.github' 'workflows' 'release.yml') -Raw }
    It 'uploads the archive, its build record and the installer' {
        $script:Yml | Should -Match 'id: attest\b'
        $script:Yml | Should -Match 'BUNDLE: \$\{\{ steps\.attest\.outputs\.bundle-path \}\}'
        $script:Yml | Should -Match '"TenantPosture-\$tag\.sigstore\.json"'
        $script:Yml | Should -Match "'Install-TenantPosture\.ps1'"
    }
}

Describe 'The archive release.yml builds' {
    It 'installs, and its tp starts (<Name>)' -TestCases @(
        @{ Name = 'unsigned'; Signing = '' }
        @{ Name = 'staged for signing: every script marked as UTF-8'; Signing = 'azure' }
    ) {
        $yml = Get-Content -LiteralPath (Join-Path $script:Root '.github' 'workflows' 'release.yml') -Raw -Encoding utf8
        # The staging and the packaging step, in the order their jobs run. Between them the
        # workflow only passes the tree on (signing adds signatures; that is not run here).
        $steps = foreach ($name in 'Copy the files that ship', 'Build release zip \+ SHA256SUMS') {
            $step = [regex]::Match($yml, "(?ms)^      - name: $name\r?\n.*?^        run: \|\r?\n(?<body>(?:^          [^\r\n]*\r?\n|^\s*\r?\n)+)")
            $step.Success | Should -BeTrue -Because "the step '$name' is what this test runs"
            $step.Groups['body'].Value
        }
        $setting = { param($Name) [regex]::Match($yml, "(?m)^  ${Name}: '(?<v>[^']+)'").Groups['v'].Value }

        # The tracked files of this working tree, as the package job's clean checkout has them.
        $checkout = Join-Path $script:Tmp "checkout-$Signing"
        foreach ($file in @(git -C $script:Root -c core.quotepath=off ls-files)) {
            $from = Join-Path $script:Root $file
            if (-not (Test-Path -LiteralPath $from -PathType Leaf)) { continue }
            $to = Join-Path $checkout $file
            $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $to))
            Copy-Item -LiteralPath $from -Destination $to
        }
        $version = [string](Import-PowerShellDataFile -LiteralPath (Join-Path $checkout 'TenantPosture.psd1')).ModuleVersion
        $pack = Join-Path $script:Tmp 'pack.ps1'
        Set-Content -LiteralPath $pack -Encoding utf8 -Value (($steps -join "`n") -replace '(?m)^ {10}')
        $start = [Diagnostics.ProcessStartInfo]@{
            FileName = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
            WorkingDirectory = $checkout; RedirectStandardOutput = $true; RedirectStandardError = $true
        }
        foreach ($a in '-NoProfile', '-NonInteractive', '-File', $pack) { $start.ArgumentList.Add($a) }
        $start.Environment['RELEASE_TAG'] = "v$version"; $start.Environment['SIGNING'] = $Signing
        foreach ($name in 'SHIP_DIRS', 'SHIP_ROOT_EXTENSIONS') { $start.Environment[$name] = & $setting $name }
        $job = [Diagnostics.Process]::Start($start)
        $errors = $job.StandardError.ReadToEndAsync()
        $said = $job.StandardOutput.ReadToEnd()
        $job.WaitForExit()
        $job.ExitCode | Should -Be 0 -Because ($said + $errors.Result)

        # Stand-ins for the network and GitHub's record only; the archive and the installer are the real ones.
        $prog = Join-Path $script:Tmp "release-$Signing" 'Programs' 'TenantPosture'
        Mock Get-TPInstallRoot { $prog }
        Mock Get-TPInstallGh { 'gh' }
        Mock Save-TPInstallAsset {
            if ($Name -like '*.sigstore.json') { Set-Content -LiteralPath (Join-Path $Folder $Name) -Value '{}' }
            else { Copy-Item -LiteralPath (Join-Path $checkout $Name) -Destination $Folder }
        }
        Mock Assert-TPInstallBuildRecord { }
        Mock Write-Host { }
        Invoke-TPInstall -Version $version -NoLauncher | Should -Be 0

        $help = & $start.FileName -NoProfile -NonInteractive -File (Join-Path $prog $version 'tp.ps1') help *>&1 | Out-String
        $LASTEXITCODE | Should -Be 0 -Because $help
        $help | Should -Match 'tp assess <client'

        # A signature over text Windows may read in another code page fails on some computers.
        $unmarked = @(Get-ChildItem -LiteralPath (Join-Path $prog $version) -Recurse -File | Where-Object Extension -In '.ps1', '.psm1', '.psd1', '.ps1xml' | Where-Object {
            $bytes = [IO.File]::ReadAllBytes($_.FullName)
            -not [Text.Ascii]::IsValid($bytes) -and [Convert]::ToHexString($bytes, 0, 3) -ne 'EFBBBF'
        })
        if ($Signing) { @($unmarked | ForEach-Object Name) | Should -BeNullOrEmpty } else { $unmarked.Count | Should -BeGreaterThan 0 -Because 'an unsigned release ships the committed bytes' }
    }
}
