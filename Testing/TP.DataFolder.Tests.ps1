#Requires -Version 7.6
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
<#
.SYNOPSIS
    TP.DataFolder.Tests.ps1: where the operator's own files live (Lib/Get-TPDataRoot.ps1).
.DESCRIPTION
    A cloned copy keeps reports and client files in its own folder, unchanged. An installed
    copy (the installer's marker is in the folder above) keeps them in the user's local
    application-data folder, so an update cannot remove or overwrite them.
    The real scripts are run from a copy laid out as the installer lays it out.
    Data: writes only under a temporary folder. Network: none.
#>

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:Root 'Lib' 'Resolve-TPProfilePath.ps1')   # brings Get-TPDataRoot.ps1
    . (Join-Path $script:Root 'Lib' 'Initialize-TPEntryScript.ps1')

    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-data-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $script:Clone = Join-Path $script:Tmp 'clone' 'TenantPosture'
    $script:Prog = Join-Path $script:Tmp 'Programs' 'TenantPosture' '4.14.3'
    foreach ($d in $script:Clone, $script:Prog) { $null = [IO.Directory]::CreateDirectory((Join-Path $d 'Config' 'profiles')) }
    Set-Content -LiteralPath (Join-Path (Split-Path -Parent $script:Prog) (Get-TPInstallMarkerName)) -Value '{}'
    foreach ($d in $script:Clone, $script:Prog) {
        Set-Content -LiteralPath (Join-Path $d 'Config' 'branding.psd1') -Value "@{ CompanyName = 'Shipped' }"
        Set-Content -LiteralPath (Join-Path $d 'Config' 'profiles' 'example.psd1') -Value "@{ CompanyName = 'Shipped example' }"
    }

    # .NET reads XDG_DATA_HOME on Linux only, so elsewhere the real per-user folder is
    # computed (never written) and the tests that write are skipped.
    $script:SavedXdg = $env:XDG_DATA_HOME
    $script:CanRedirect = [bool]$IsLinux
    if ($script:CanRedirect) { $env:XDG_DATA_HOME = Join-Path $script:Tmp 'appdata' }
    $script:Data = Join-Path ([Environment]::GetFolderPath('LocalApplicationData', 'DoNotVerify')) 'TenantPosture'
}
AfterAll {
    $env:XDG_DATA_HOME = $script:SavedXdg
    Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'A cloned copy keeps its files beside it' {
    It 'uses its own folder for output, clients.json and answer files' {
        Get-TPDefaultOutputPath -ScriptDir $script:Clone | Should -Be (Join-Path $script:Clone 'output')
        Get-TPOperatorConfigPath -ScriptDir $script:Clone -Child 'clients.json' | Should -Be (Join-Path $script:Clone 'Config' 'clients.json')
        Get-TPOperatorConfigPath -ScriptDir $script:Clone -Child 'ssp', 'contoso.com.psd1' | Should -Be (Join-Path $script:Clone 'Config' 'ssp' 'contoso.com.psd1')
    }
    It 'is not taken for an installed copy by a marker inside its own folder' {
        $marker = Join-Path $script:Clone (Get-TPInstallMarkerName)
        Set-Content -LiteralPath $marker -Value '{}'
        try { Test-TPInstalledCopy -ScriptDir $script:Clone | Should -BeFalse } finally { Remove-Item -LiteralPath $marker }
    }
    It 'handles a folder with no parent' {
        Test-TPInstalledCopy -ScriptDir ([IO.Path]::GetPathRoot($script:Tmp)) | Should -BeFalse
    }
}

Describe 'An installed copy keeps its files in the data folder' {
    It 'uses the per-user application-data folder, with or without a trailing separator' {
        foreach ($d in $script:Prog, ($script:Prog + [IO.Path]::DirectorySeparatorChar)) {
            Get-TPDataRoot -ScriptDir $d | Should -Be $script:Data
        }
        Get-TPDefaultOutputPath -ScriptDir $script:Prog | Should -Be (Join-Path $script:Data 'output')
        Get-TPOperatorConfigPath -ScriptDir $script:Prog -Child 'clients.json' | Should -Be (Join-Path $script:Data 'Config' 'clients.json')
    }
    It 'gives two versions the same data folder, so an update loses nothing' {
        $next = Join-Path (Split-Path -Parent $script:Prog) '4.15.0'
        Get-TPDataRoot -ScriptDir $next | Should -Be (Get-TPDataRoot -ScriptDir $script:Prog)
    }
    It 'does not let the marker name a folder' {
        $marker = Join-Path (Split-Path -Parent $script:Prog) (Get-TPInstallMarkerName)
        Set-Content -LiteralPath $marker -Value '{"DataRoot":"/somewhere/else"}'
        try { Get-TPDataRoot -ScriptDir $script:Prog | Should -Be $script:Data } finally { Set-Content -LiteralPath $marker -Value '{}' }
    }
    It 'creates the output folder there when a run starts, and none beside the program' {
        if (-not $script:CanRedirect) { Set-ItResult -Skipped -Because 'the per-user folder can be redirected only on Linux'; return }
        $out = Resolve-TPEntryOutputPath -ScriptDir $script:Prog -OutputPath ''
        $out | Should -Be (Join-Path $script:Data 'output')
        Test-Path -LiteralPath $out | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:Prog 'output') | Should -BeFalse
    }
}

Describe 'Profiles in an installed copy' {
    BeforeEach {
        if ($script:CanRedirect) { $null = [IO.Directory]::CreateDirectory((Join-Path $script:Data 'Config' 'profiles')) }
    }
    AfterEach { if ($script:CanRedirect) { Remove-Item -LiteralPath (Join-Path $script:Data 'Config') -Recurse -Force } }
    It 'finds a shipped profile and the shipped branding when the operator has none' {
        if (-not $script:CanRedirect) { Set-ItResult -Skipped -Because 'the per-user folder can be redirected only on Linux'; return }
        (Resolve-TPProfilePath -Root $script:Prog -Name 'example').Path | Should -Be (Join-Path $script:Prog 'Config' 'profiles' 'example.psd1')
        (Resolve-TPProfilePath -Root $script:Prog -Name '').Path | Should -Be (Join-Path $script:Prog 'Config' 'branding.psd1')
    }
    It 'prefers the operator''s own profile and branding, and lists each name once' {
        if (-not $script:CanRedirect) { Set-ItResult -Skipped -Because 'the per-user folder can be redirected only on Linux'; return }
        foreach ($n in 'example', 'mine') { Set-Content -LiteralPath (Join-Path $script:Data 'Config' 'profiles' "$n.psd1") -Value "@{ CompanyName = 'Mine' }" }
        Set-Content -LiteralPath (Join-Path $script:Data 'Config' 'branding.psd1') -Value "@{ CompanyName = 'Mine' }"
        foreach ($n in 'example', 'mine') { (Resolve-TPProfilePath -Root $script:Prog -Name $n).Path | Should -Be (Join-Path $script:Data 'Config' 'profiles' "$n.psd1") }
        $default = Resolve-TPProfilePath -Root $script:Prog -Name ''
        $default.Path | Should -Be (Join-Path $script:Data 'Config' 'branding.psd1')
        $default.Available | Should -Be @('example', 'mine')
    }
}

Describe 'The real scripts, run from an installed copy' {
    BeforeAll {
        # The shipped files, as release.yml packs them, under Programs\TenantPosture\<version>.
        $script:Real = Join-Path $script:Tmp 'Programs' 'TenantPosture' '9.9.9'
        $null = [IO.Directory]::CreateDirectory($script:Real)
        foreach ($d in 'Lib', 'Cli', 'Config', 'Collectors', 'Evaluators', 'Publishers', 'Email-IR', 'Web', 'AI') {
            Copy-Item -LiteralPath (Join-Path $script:Root $d) -Destination $script:Real -Recurse
        }
        Get-ChildItem -LiteralPath $script:Root -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1' } | Copy-Item -Destination $script:Real
        $script:Before = @(Get-ChildItem -LiteralPath $script:Real -Recurse -File | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" })
        $script:Pwsh = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    }
    It 'writes an exception, a profile and a guide to the data folder, reads them back, and leaves the program folder as it was' {
        if (-not $script:CanRedirect) { Set-ItResult -Skipped -Because 'the per-user folder can be redirected only on Linux'; return }
        $child = @"
`$ErrorActionPreference = 'Stop'
Import-Module '$($script:Real)/TenantPosture.psm1' -Force -WarningAction SilentlyContinue
`$null = New-TPProfile -Name 'mine' -CompanyName 'Contoso Practice'
`$m = Get-Module TenantPosture
`$file = & `$m { Get-TPBaselineExceptionPath -TenantDomain 'contoso.com' }
& `$m { param(`$f) Write-TPBaselineExceptionFile -Path `$f -Entries @() } `$file
[pscustomobject]@{ Exceptions = `$file; Profiles = @(Get-TPProfile | ForEach-Object Path) } | ConvertTo-Json -Compress
"@
        $out = & $script:Pwsh -NoProfile -NonInteractive -Command $child 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($out | Out-String)
        $r = [string]($out | Select-Object -Last 1) | ConvertFrom-Json
        $r.Exceptions | Should -Be (Join-Path $script:Data 'Config' 'baseline-exceptions' 'contoso.com.psd1')
        Test-Path -LiteralPath $r.Exceptions | Should -BeTrue
        $r.Profiles | Should -Contain (Join-Path $script:Data 'Config' 'profiles' 'mine.psd1')
        $r.Profiles | Should -Contain (Join-Path $script:Real 'Config' 'profiles' 'example.psd1')

        $guide = & $script:Pwsh -NoProfile -NonInteractive -File (Join-Path $script:Real 'New-TPDeviceGuide.ps1') 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($guide | Out-String)
        Test-Path -LiteralPath (Join-Path $script:Data 'output' 'nist-device-guide.md') | Should -BeTrue

        @(Get-ChildItem -LiteralPath $script:Real -Recurse -File | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }) | Should -Be $script:Before
    }
    It 'tp reads clients.json from the data folder, not the sample that ships' {
        if (-not $script:CanRedirect) { Set-ItResult -Skipped -Because 'the per-user folder can be redirected only on Linux'; return }
        $cfg = Join-Path $script:Data 'Config'
        $null = [IO.Directory]::CreateDirectory($cfg)
        Set-Content -LiteralPath (Join-Path $cfg 'clients.json') -Value '{"clients":[{"ClientName":"Fabrikam","TenantDomain":"fabrikam.com","Active":false}]}'
        $out = (& $script:Pwsh -NoProfile -NonInteractive -File (Join-Path $script:Real 'tp.ps1') assess fabrikam 2>&1 | Out-String)
        $out | Should -Match 'Fabrikam is switched off'
    }
}

Describe 'One definition of the default folders' {
    It 'no script builds an output or operator-file path of its own' {
        $base = '\$(script:)?(scriptDir|PSScriptRoot|moduleRoot|root|RepoRoot|TPModuleRoot)\b'
        $own  = '[''"](output|Reports)[''"\\/]|clients\.json|[''"\\/](ssp|manual-review|physical-review|ai-readiness|baseline-exceptions|group-naming|monthly-delta|profiles)[''"\\/]|branding\.psd1'
        $files = @(Get-ChildItem -LiteralPath $script:Root -File | Where-Object { $_.Extension -in '.ps1', '.psm1' }) +
            @('Lib', 'Cli', 'Collectors', 'Evaluators', 'Publishers', 'Email-IR', 'Mcp', 'Web', 'Onboard', 'Apply', 'AI', 'Cloud' |
                ForEach-Object { Get-ChildItem -LiteralPath (Join-Path $script:Root $_) -Filter '*.ps1' -File -Recurse })
        $files.Count | Should -BeGreaterThan 200
        $found = foreach ($file in $files) {
            if ($file.Name -eq 'Get-TPDataRoot.ps1') { continue }
            $tokens = $null; $errors = $null
            $ast = [Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
            foreach ($c in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Join-Path' }, $true)) {
                $text = $c.Extent.Text
                if ($text -notmatch $base -or $text -notmatch $own -or $text -match 'Get-TPDataRoot|Get-TPDefaultOutputPath') { continue }
                # The shipped branding and profiles are the one resolver's fallback.
                if ($file.Name -eq 'Resolve-TPProfilePath.ps1' -and $text -match 'branding\.psd1|profiles') { continue }
                "$($file.Name): $text"
            }
        }
        $found | Should -BeNullOrEmpty -Because 'an installed copy keeps these in its data folder (Lib/Get-TPDataRoot.ps1)'
    }
}
