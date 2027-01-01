#Requires -Version 7.6
#
# TP.InstallerReadiness.Tests.ps1
# TenantPosture
#
# Three installer defects found on a real workstation (docs/KNOWN-ISSUES.md,
# "Installer"), pinned without Windows: the commands the installer calls are
# mocked and versions and paths are plain strings.
#
#   1. Microsoft.Graph.Authentication: the installer accepted 2.0.0 or later while
#      the module manifest requires 2.20.0 to 2.99.99, so a workstation holding only
#      2.9.1 passed and the module then refused to load. Every check now reads the
#      manifest's range (Get-TPRequiredModuleRange).
#   2. Python: the Microsoft Store alias python.exe under WindowsApps resolves as a
#      command and opens the Store; the installer reported "Python found" and the
#      openpyxl step failed. A candidate now counts only when it reports a Python 3
#      version (Find-TPPython).
#   3. The duplicate-MSAL check dot-sourced Get-TPModuleHealth and
#      Repair-TPModuleHealth without Get-TPObjectField, which the repair calls, so
#      it could not finish before the module was imported. Every helper now loads
#      from one list ($helperPaths), and a fresh process given only that list runs
#      the check.
#
# The fourth item, the Microsoft Store build of PowerShell, is detected and warned
# about (TP.WorkloadSkip.Tests.ps1 pins the detection); whether the Exchange module
# can be made to import from it needs real Windows and is left open in
# docs/KNOWN-ISSUES.md.

BeforeAll {
    $script:RepoRoot  = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    $script:Installer = Join-Path $script:RepoRoot 'Install-TPPrerequisites.ps1'
    $script:InstallerText = Get-Content -LiteralPath $script:Installer -Raw
    $script:Manifest  = Import-PowerShellDataFile -LiteralPath (Join-Path $script:RepoRoot 'TenantPosture.psd1')
    # Only the helpers these tests call or mock. Get-TPObjectField, Get-TPModuleHealth
    # and Repair-TPModuleHealth are deliberately NOT loaded here: the installer has to
    # load them itself.
    . (Join-Path $script:RepoRoot 'Lib/Get-TPModuleInstallScope.ps1')
    . (Join-Path $script:RepoRoot 'Lib/Invoke-TPPython.ps1')

    $script:GraphEntry = @($script:Manifest.RequiredModules | Where-Object { $_.ModuleName -eq 'Microsoft.Graph.Authentication' })[0]
    $script:ExoMin = (Get-TPExoModuleFloor).Min

    function script:New-TPModuleRow {
        param([string] $Name, [string] $Version)
        [pscustomobject]@{ Name = $Name; Version = [version]$Version; ModuleBase = "/modules/$Name/$Version" }
    }

    # The installed modules a mocked installer run sees, by name.
    $script:TPTestInstalled = @{}
    $script:TPTestInstallError = ''   # what a mocked install throws

    # Runs the real installer with every command that touches the machine mocked, and
    # returns what it printed. The unblock step's recursive listing returns nothing, the
    # execution policy reads Unrestricted (so nothing is set and no helper is refused),
    # and Install-PSResource records instead of installing.
    function script:Invoke-TPInstallerRun {
        param([switch] $SkipPython)
        Mock Get-ExecutionPolicy { 'Unrestricted' }
        Mock Set-ExecutionPolicy { }
        Mock Get-ChildItem { @() } -ParameterFilter { $Recurse }
        Mock Install-PSResource { if ($TPTestInstallError) { throw $TPTestInstallError } }
        Mock Uninstall-PSResource { }
        Mock Get-Module -ParameterFilter { $ListAvailable } -MockWith {
            $n = [string]@($Name)[0]
            if ($TPTestInstalled.ContainsKey($n)) { @($TPTestInstalled[$n]) } else { @() }
        }
        $p = @{}
        if ($SkipPython) { $p.SkipPython = $true }
        $out = & $script:Installer @p 6>&1 2>&1
        return @($out | ForEach-Object { [string]$_ })
    }
}

Describe 'Microsoft.Graph.Authentication: the installer accepts only what the module loads' {

    It 'Get-TPRequiredModuleRange reads the range the manifest requires' {
        $r = Get-TPRequiredModuleRange -Name 'Microsoft.Graph.Authentication'
        $r.Min | Should -Be ([string]$script:GraphEntry.ModuleVersion)
        $r.Max | Should -Be ([string]$script:GraphEntry.MaximumVersion)
        # 2.38.0 is the first release whose bundled Microsoft.Kiota.Abstractions has the fix for CVE-2026-44503.
        [version]$r.Min | Should -BeGreaterOrEqual ([version]'2.38.0') -Because 'an older release bundles a library with a known vulnerability'
    }

    It 'refuses a module the manifest does not require, rather than accepting any version' {
        { Get-TPRequiredModuleRange -Name 'Not.A.Required.Module' } | Should -Throw '*does not require*'
    }

    It 'installs the supported range on a workstation holding only 2.9.1' {
        $script:TPTestInstalled = @{
            'Microsoft.Graph.Authentication' = @(New-TPModuleRow 'Microsoft.Graph.Authentication' '2.9.1')
            'ExchangeOnlineManagement'       = @(New-TPModuleRow 'ExchangeOnlineManagement' $script:ExoMin)
            'MicrosoftTeams'                 = @(New-TPModuleRow 'MicrosoftTeams' '8.0.0')
        }
        $null = Invoke-TPInstallerRun -SkipPython
        $range = '[{0},{1}]' -f $script:GraphEntry.ModuleVersion, $script:GraphEntry.MaximumVersion
        Should -Invoke Install-PSResource -Times 1 -Exactly -ParameterFilter { $Name -eq 'Microsoft.Graph.Authentication' -and $Version -eq $range }
    }

    It 'leaves a supported version alone' {
        $script:TPTestInstalled = @{
            'Microsoft.Graph.Authentication' = @(New-TPModuleRow 'Microsoft.Graph.Authentication' '2.41.2')
            'ExchangeOnlineManagement'       = @(New-TPModuleRow 'ExchangeOnlineManagement' $script:ExoMin)
            'MicrosoftTeams'                 = @(New-TPModuleRow 'MicrosoftTeams' '8.0.0')
        }
        $out = Invoke-TPInstallerRun -SkipPython
        Should -Invoke Install-PSResource -Times 0 -Exactly -ParameterFilter { $Name -eq 'Microsoft.Graph.Authentication' }
        ($out -join "`n") | Should -Match 'Microsoft\.Graph\.Authentication 2\.41\.2 .*OK'
    }

    It 'says a version above the manifest ceiling will not load, and does not blame PowerShell for it' {
        $script:TPTestInstalled = @{
            'Microsoft.Graph.Authentication' = @(New-TPModuleRow 'Microsoft.Graph.Authentication' '3.0.0')
            'ExchangeOnlineManagement'       = @(New-TPModuleRow 'ExchangeOnlineManagement' $script:ExoMin)
            'MicrosoftTeams'                 = @(New-TPModuleRow 'MicrosoftTeams' '8.0.0')
        }
        $text = (Invoke-TPInstallerRun -SkipPython) -join "`n"
        $text | Should -Match 'Microsoft\.Graph\.Authentication 3\.0\.0 is newer than the module manifest allows'
        $text | Should -Not -Match 'Microsoft\.Graph\.Authentication 3\.0\.0 is newer than PowerShell'
    }

    It 'Get-TPModuleHealth reports 2.9.1 as below the minimum' {
        . (Join-Path $script:RepoRoot 'Lib/Get-TPModuleHealth.ps1')
        $h = Get-TPModuleHealth -InstalledOverride @{ 'Microsoft.Graph.Authentication' = @(New-TPModuleRow 'Microsoft.Graph.Authentication' '2.9.1') }
        $g = @($h.Modules | Where-Object { $_.Name -eq 'Microsoft.Graph.Authentication' })[0]
        $g.BelowMin | Should -BeTrue
        $g.Issues | Should -Contain 'below-min'
    }

    It 'the entry point, the installer and the health check read one list of modules' {
        foreach ($f in 'Invoke-TPAssessment.ps1', 'Install-TPPrerequisites.ps1', 'Lib/Get-TPModuleHealth.ps1') {
            $text = Get-Content -LiteralPath (Join-Path $script:RepoRoot $f) -Raw
            $text | Should -Match 'Get-TPRuntimeModuleSpec' -Because $f
            $text | Should -Not -Match "MinVersion\s*=\s*'\d" -Because "$f must not carry a floor of its own"
            $text | Should -Not -Match "Min\s*=\s*\[version\]'\d" -Because "$f must not carry a floor of its own"
        }
    }

    It 'every script that requires the Graph module at start takes the manifest floor' {
        foreach ($script in 'Invoke-TPBatchAssessment.ps1', 'Invoke-TPBatchSignInTriage.ps1', 'Sync-TPClientRegistry.ps1') {
            $text = Get-Content -LiteralPath (Join-Path $script:RepoRoot $script) -Raw
            $m = [regex]::Match($text, "#Requires -Modules @\{ ModuleName='Microsoft\.Graph\.Authentication'; ModuleVersion='(?<v>[\d.]+)' \}")
            $m.Success | Should -BeTrue -Because "$script declares the Graph module it needs"
            $m.Groups['v'].Value | Should -Be ([string]$script:GraphEntry.ModuleVersion) -Because "$script must not accept a version the module refuses"
        }
    }
}

Describe 'The modules a run needs, and how they are installed' {

    BeforeAll {
        $script:Specs = @(Get-TPRuntimeModuleSpec)
        $script:Spec = { param($n) @($script:Specs | Where-Object { $_.Name -eq $n })[0] }
    }

    It 'names the three modules with a floor and a range that stays inside one major version' {
        $script:Specs.Name | Should -Be @('Microsoft.Graph.Authentication', 'ExchangeOnlineManagement', 'MicrosoftTeams')
        foreach ($s in $script:Specs) {
            $s.InstallRange | Should -Match '\A\[\d+\.\d+\.\d+,\d+\.99\.99\]\z' -Because $s.Name
            $s.InstallRange | Should -BeLike "[[]$($s.MinVersion),*"
        }
    }
    It 'never installs a version the manifest would then refuse to load' {
        foreach ($r in $script:Manifest.RequiredModules) {
            (& $script:Spec $r.ModuleName).InstallRange | Should -BeLike "*,$($r.MaximumVersion)]" -Because $r.ModuleName
        }
    }
    It 'asks for Teams 8.0.0 or later, whose bundled libraries carry the published fixes' {
        # Before 8.0.0 the module bundles libraries named in CVE-2024-21907, CVE-2024-21319
        # and GHSA-73j8-2gch-69rq.
        (& $script:Spec 'MicrosoftTeams').MinVersion | Should -Be '8.0.0'
    }
    It 'installs from the PowerShell Gallery by name, inside the range, and refuses an unsigned package on Windows' {
        . (Join-Path $script:RepoRoot 'Lib/Install-TPRuntimeModule.ps1')
        Mock Install-PSResource { }
        Install-TPRuntimeModule -Name 'MicrosoftTeams' -Scope CurrentUser -OnWindows $true
        Should -Invoke Install-PSResource -Times 1 -Exactly -ParameterFilter {
            $Name -eq 'MicrosoftTeams' -and $Version -eq '[8.0.0,8.99.99]' -and $Repository -eq 'PSGallery' -and $AuthenticodeCheck -and $Scope -eq 'CurrentUser' }
        # PSResourceGet checks Authenticode on Windows only and warns elsewhere.
        Install-TPRuntimeModule -Name 'MicrosoftTeams' -Scope CurrentUser -OnWindows $false
        Should -Invoke Install-PSResource -Times 1 -Exactly -ParameterFilter { -not $AuthenticodeCheck }
    }
    It 'installs only a module on the list' {
        . (Join-Path $script:RepoRoot 'Lib/Install-TPRuntimeModule.ps1')
        Mock Install-PSResource { }
        { Install-TPRuntimeModule -Name 'Some.Other.Module' -Scope CurrentUser } | Should -Throw
        Should -Invoke Install-PSResource -Times 0 -Exactly
    }
    It 'a failed signature check reaches the operator as a failed install' {
        $script:TPTestInstalled = @{
            'Microsoft.Graph.Authentication' = @(New-TPModuleRow 'Microsoft.Graph.Authentication' '2.41.2')
            'ExchangeOnlineManagement'       = @(New-TPModuleRow 'ExchangeOnlineManagement' $script:ExoMin)
        }
        $script:TPTestInstallError = "The signature status for 'MicrosoftTeams' file 'x.psm1' is 'HashMismatch'."
        try { $text = (Invoke-TPInstallerRun -SkipPython) -join "`n" } finally { $script:TPTestInstallError = '' }
        $text | Should -Match "Install failed: .*HashMismatch"
        $text | Should -Not -Match 'MicrosoftTeams .*installed'
    }
    It 'no script calls Install-PSResource except the one function' {
        $callers = @(Get-ChildItem -LiteralPath $script:RepoRoot -Recurse -File -Filter '*.ps1' |
            Where-Object { $_.FullName.Replace('\', '/') -notmatch '/(Testing|output)/|/CLAUDE-SECURITY-' } | ForEach-Object {
                $e = $null; $tk = $null
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$tk, [ref]$e)
                if ($ast.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'Install-PSResource', 'Install-Module', 'Save-PSResource', 'Save-Module' }, $true)) { $_.Name }
            })
        $callers | Should -Be @('Install-TPRuntimeModule.ps1')
    }
    It 'every install command a person is told to paste names the gallery, the range and the signature check' {
        $names = ($script:Specs.Name | ForEach-Object { [regex]::Escape($_) }) -join '|'
        $files = @('README.md', 'DEPLOYMENT.md', 'docs/installation/setup.md', 'docs/security/SBOM.md', 'Lib/Connect-TPServices.ps1', 'Cli/Test-TPCliSetup.ps1' | ForEach-Object { Join-Path $script:RepoRoot $_ })
        foreach ($f in $files) {
            $text = Get-Content -LiteralPath $f -Raw
            $text | Should -Not -Match "Install-Module\s+(-Name\s+)?(Microsoft\.Graph|$names)" -Because $f
            foreach ($m in [regex]::Matches($text, "Install-PSResource -Name (?:$names|\`$\(\`$m\.Name\))[^\r\n]*")) {
                $m.Value | Should -Match '-Version ' -Because $f
                $m.Value | Should -Match '-Repository PSGallery' -Because $f
                $m.Value | Should -Match '-AuthenticodeCheck' -Because $f
            }
        }
    }
}

Describe 'Python: the Microsoft Store alias is not a Python' {

    BeforeAll {
        $script:StubPath = 'C:\Users\op\AppData\Local\Microsoft\WindowsApps\python.exe'
        $script:StubPath3 = 'C:\Users\op\AppData\Local\Microsoft\WindowsApps\python3.exe'
        $script:RealPath = 'C:\Program Files\Python312\python.exe'
        $script:PyPath   = 'C:\Windows\py.exe'
        $script:StoreReal = 'C:\Users\op\AppData\Local\Microsoft\WindowsApps\PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0\python.exe'
        # What each fake interpreter prints for --version. The stub's text is not
        # asserted anywhere: anything that is not "Python 3.x" is not a Python.
        $script:TPTestVersionText = @{
            $script:StubPath  = 'Python was not found; run without arguments to install from the Microsoft Store.'
            $script:StubPath3 = ''
            $script:RealPath  = 'Python 3.12.4'
            $script:PyPath    = 'Python 3.12.4'
            $script:StoreReal = 'Python 3.12.7'
            '/usr/bin/python2' = 'Python 2.7.18'
        }
        # Get-Command -All results by name.
        $script:TPTestOnPath = @{}
        function script:Set-TPFakePath {
            param([hashtable] $ByName)
            $script:TPTestOnPath = $ByName
            Mock Get-Command -ParameterFilter { $CommandType -eq 'Application' } -MockWith {
                $n = [string]@($Name)[0]
                if ($TPTestOnPath.ContainsKey($n)) { @($TPTestOnPath[$n] | ForEach-Object { [pscustomobject]@{ Name = (Split-Path -Leaf $_); Source = $_ } }) } else { @() }
            }
            Mock Get-TPPythonVersionText { [string]$TPTestVersionText[$Path] }
        }
    }

    It 'passes over the WindowsApps stub and takes the real interpreter later on PATH, by full path' {
        Set-TPFakePath @{ python = @($script:StubPath, $script:RealPath) }
        $r = Find-TPPython
        $r.Path | Should -Be $script:RealPath
        $r.Version | Should -Be '3.12.4'
        @($r.Skipped).Count | Should -Be 1
        $r.Skipped[0].Path | Should -Be $script:StubPath
        $r.Skipped[0].Reason | Should -Match 'Microsoft Store app execution alias'
    }

    It 'finds nothing when the only python and python3 are Store stubs' {
        Set-TPFakePath @{ python = @($script:StubPath); python3 = @($script:StubPath3) }
        $r = Find-TPPython
        $r.Path | Should -BeNullOrEmpty
        @($r.Skipped).Count | Should -Be 2
    }

    It 'falls through to the py launcher when python is the stub' {
        Set-TPFakePath @{ python = @($script:StubPath); py = @($script:PyPath) }
        (Find-TPPython).Path | Should -Be $script:PyPath
    }

    It 'accepts a Python installed from the Store, which reports its version' {
        Set-TPFakePath @{ python = @($script:StoreReal) }
        (Find-TPPython).Path | Should -Be $script:StoreReal
    }

    It 'does not take Python 2' {
        Set-TPFakePath @{ python = @('/usr/bin/python2') }
        $r = Find-TPPython
        $r.Path | Should -BeNullOrEmpty
        $r.Skipped[0].Reason | Should -Be 'reports no Python 3 version'
    }

    It 'probes a path reached under two names once' {
        Set-TPFakePath @{ python = @($script:StubPath); python3 = @($script:StubPath) }
        $null = Find-TPPython
        Should -Invoke Get-TPPythonVersionText -Times 1 -Exactly
    }

    It 'the installer reports no Python and runs nothing through the stub' {
        $script:TPTestInstalled = @{
            'Microsoft.Graph.Authentication' = @(New-TPModuleRow 'Microsoft.Graph.Authentication' '2.41.2')
            'ExchangeOnlineManagement'       = @(New-TPModuleRow 'ExchangeOnlineManagement' $script:ExoMin)
            'MicrosoftTeams'                 = @(New-TPModuleRow 'MicrosoftTeams' '8.0.0')
        }
        Set-TPFakePath @{ python = @($script:StubPath) }
        Mock Test-TPPythonModule { $true }
        Mock Invoke-TPPython { }
        $text = (Invoke-TPInstallerRun) -join "`n"
        $text | Should -Not -Match 'Python found'
        $text | Should -Match 'Python not found'
        $text | Should -Match ([regex]::Escape("Passed over $($script:StubPath)"))
        Should -Invoke Test-TPPythonModule -Times 0 -Exactly
        Should -Invoke Invoke-TPPython -Times 0 -Exactly
    }

    It 'the installer runs the real interpreter by its path' {
        $script:TPTestInstalled = @{
            'Microsoft.Graph.Authentication' = @(New-TPModuleRow 'Microsoft.Graph.Authentication' '2.41.2')
            'ExchangeOnlineManagement'       = @(New-TPModuleRow 'ExchangeOnlineManagement' $script:ExoMin)
            'MicrosoftTeams'                 = @(New-TPModuleRow 'MicrosoftTeams' '8.0.0')
        }
        Set-TPFakePath @{ python = @($script:StubPath, $script:RealPath) }
        Mock Test-TPPythonModule { $false }
        Mock Invoke-TPPython { }
        $text = (Invoke-TPInstallerRun) -join "`n"
        $text | Should -Match ([regex]::Escape("Python found: Python 3.12.4 ($($script:RealPath))"))
        Should -Invoke Test-TPPythonModule -ParameterFilter { $Python -eq $script:RealPath }
        Should -Invoke Test-TPPythonModule -Times 0 -Exactly -ParameterFilter { $Python -ne $script:RealPath }
    }
}

Describe 'The duplicate-MSAL check runs before the module is imported' {

    BeforeAll {
        # The helper list, read from the installer's own $helperPaths assignment.
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($script:InstallerText, [ref]$tokens, [ref]$errs)
        $assign = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                    $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
                    $n.Left.VariablePath.UserPath -eq 'helperPaths' }, $true))
        $script:HelperAssignments = $assign.Count
        $script:HelperRel = @()
        if ($assign.Count -eq 1) {
            $script:HelperRel = @($assign[0].FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Join-Path' }, $true) | ForEach-Object {
                    @($_.CommandElements | Select-Object -Skip 2 | ForEach-Object { $_.Value }) -join '/'
                })
        }
        $script:DotSources = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and
                    $n.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot }, $true) | ForEach-Object { $_.Extent.Text })
    }

    It 'loads every helper from the one list, and dot-sources nothing else' {
        $script:HelperAssignments | Should -Be 1
        $script:HelperRel | Should -Contain 'Lib/Get-TPObjectField.ps1'
        $script:HelperRel | Should -Contain 'Lib/Get-TPModuleHealth.ps1'
        $script:HelperRel | Should -Contain 'Lib/Repair-TPModuleHealth.ps1'
        $script:DotSources | Should -Be @('. $helper')
    }

    It 'a fresh PowerShell given only that list plans the duplicate removal under StrictMode' {
        $child = Join-Path $TestDrive 'msal-check.ps1'
        Set-Content -LiteralPath $child -Encoding utf8 -Value @'
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
foreach ($p in $args) { . $p }
$override = @{ 'Microsoft.Graph.Authentication' = @(
    [pscustomobject]@{ Version = [version]'2.41.2'; ModuleBase = '/modules/g/2.41.2' },
    [pscustomobject]@{ Version = [version]'2.9.1';  ModuleBase = '/modules/g/2.9.1' }) }
$r = Repair-TPModuleHealth -PlanOnly -InstalledOverride $override
'PLANNED=' + (@($r.Planned | ForEach-Object { '{0} {1} keep {2}' -f $_.Name, $_.Version, $_.Keeping }) -join ';')
'@
        $paths = @($script:HelperRel | ForEach-Object { Join-Path $script:RepoRoot $_ })
        $pwsh = (Get-Process -Id $PID).Path
        $out = & $pwsh -NoProfile -NonInteractive -File $child @paths 2>&1
        $code = $LASTEXITCODE
        $text = @($out | ForEach-Object { [string]$_ }) -join "`n"
        $code | Should -Be 0 -Because $text
        $text | Should -Match 'PLANNED=Microsoft\.Graph\.Authentication 2\.9\.1 keep 2\.41\.2'
    }

    It 'the installer run completes the check instead of skipping it' {
        $script:TPTestInstalled = @{
            'Microsoft.Graph.Authentication' = @((New-TPModuleRow 'Microsoft.Graph.Authentication' '2.41.2'), (New-TPModuleRow 'Microsoft.Graph.Authentication' '2.40.0'))
            'ExchangeOnlineManagement'       = @(New-TPModuleRow 'ExchangeOnlineManagement' $script:ExoMin)
            'MicrosoftTeams'                 = @(New-TPModuleRow 'MicrosoftTeams' '8.0.0')
        }
        $text = (Invoke-TPInstallerRun -SkipPython) -join "`n"
        $text | Should -Not -Match 'Duplicate check skipped'
        $text | Should -Match 'Microsoft\.Graph\.Authentication: remove 2\.40\.0, keep 2\.41\.2'
        Should -Invoke Uninstall-PSResource -Times 0 -Exactly -Because 'without -Force the installer only reports'
    }
}
