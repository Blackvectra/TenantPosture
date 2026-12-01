#Requires -Version 7.0
#
# TP.PythonIsolation.Tests.ps1
# TenantPosture
#
# Every Python call goes through Invoke-TPPython / Test-TPPythonModule: the
# script goes in on stdin (no helper file is written) and the current directory
# is dropped from sys.path before anything is imported, so a planted openpyxl.py
# or json.py in the output folder or the operator's shell directory cannot be
# imported in place of the real library. The sensitive-file writer replaces a
# planted link instead of writing through it.

Describe 'Python runs through the helper; the sensitive writer never follows a link' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Py = (Get-Command python3, python -ErrorAction SilentlyContinue | Select-Object -First 1).Source
        $script:HaveOpenpyxl = $false
        if ($script:Py) { $script:HaveOpenpyxl = Test-TPPythonModule -Python $script:Py -Module 'openpyxl' }
        $script:Sources = @(Get-ChildItem -LiteralPath $script:RepoRoot -Recurse -Include '*.ps1' -File | Where-Object { $_.FullName -notmatch '[\\/](Testing|output|\.git)[\\/]' })
        # A call operator on any variable whose name holds "py", in any case, with or without a
        # scope prefix, braces or a space after &: $Python, $script:Python, ${script:Python}, &$py.
        $script:PyCallPattern = '(?i)&\s*\$\{?(?:(?:script|global|local|private|using):)?\w*py\w*\}?[^\r\n]*'
    }

    AfterAll { Remove-Module 'TenantPosture' -Force -ErrorAction SilentlyContinue }

    It 'the call pattern catches <Call>' -ForEach @(
        @{ Call = '& $script:Python -c x' }
        @{ Call = '& $python x' }
        @{ Call = '&$Py x' }
        @{ Call = '& ${script:Python} x' }
        @{ Call = '& $pythonExe x' }
        @{ Call = '& $python3 x' }
    ) {
        $Call | Should -Match $script:PyCallPattern
    }

    It 'the call pattern leaves a call to another program alone' {
        '& $git status' | Should -Not -Match $script:PyCallPattern
    }

    It 'every Python invocation outside Lib/Invoke-TPPython.ps1 goes through the helper, and no helper .py file path is built' {
        $bad = foreach ($f in $script:Sources) {
            if ($f.Name -eq 'Invoke-TPPython.ps1') { continue }
            $t = Get-Content -LiteralPath $f.FullName -Raw
            foreach ($m in [regex]::Matches($t, $script:PyCallPattern)) {
                if ($m.Value -notmatch '--version') { "$($f.Name): $($m.Value.Trim())" }
            }
            if ($t -match '\$pyTmp') { "$($f.Name): still builds a helper file path" }
        }
        @($bad) | Should -BeNullOrEmpty
    }

    It 'the helper drops the current directory from sys.path and keeps the user site' {
        if (-not $script:Py) { Set-ItResult -Skipped -Because 'python is not available'; return }
        $d = Join-Path $TestDrive 'cwd'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $d 'json.py') -Value "raise SystemExit('HIJACKED')`n" -Encoding utf8
        Push-Location $d
        try {
            $out = Invoke-TPPython -Python $script:Py -Script "import json, site; print('ok' if json.dumps(1) == '1' else 'bad'); print('site' if site.ENABLE_USER_SITE is not False else 'nosite')"
            ($out | Out-String) | Should -Match 'ok'
            ($out | Out-String) | Should -Not -Match 'HIJACKED'
            ($out | Out-String) | Should -Match 'site' -Because '-I is not used: a pip install --user library must stay importable'
            $hadPath = Test-Path Env:\PYTHONPATH; $oldPath = $env:PYTHONPATH
            $env:PYTHONPATH = $d
            try { $out2 = Invoke-TPPython -Python $script:Py -Script "import json; print('ok2')" }
            finally { if ($hadPath) { $env:PYTHONPATH = $oldPath } else { Remove-Item Env:\PYTHONPATH -ErrorAction SilentlyContinue } }
            ($out2 | Out-String) | Should -Match 'ok2' -Because 'PYTHON* variables are ignored (-E)'
            Test-TPPythonModule -Python $script:Py -Module 'json' | Should -BeTrue
            Test-TPPythonModule -Python $script:Py -Module 'tp_no_such_module_x' | Should -BeFalse
        } finally { Pop-Location }
    }

    It 'a planted module in the output folder and the current directory is not imported' {
        if (-not $script:HaveOpenpyxl) { Set-ItResult -Skipped -Because 'python with openpyxl is not available'; return }
        $out = Join-Path $TestDrive 'out'; New-Item -ItemType Directory -Path $out -Force | Out-Null
        $planted = "raise SystemExit('HIJACKED')`n"
        foreach ($d in @($out, $TestDrive)) {
            foreach ($n in 'openpyxl.py', 'json.py', 'sys.py') { Set-Content -LiteralPath (Join-Path $d $n) -Value $planted -Encoding utf8 }
        }
        Push-Location $TestDrive
        try {
            $f = @(@{ ControlId = 'AAD-1.1'; State = 'Gap'; Severity = 'High'; Category = 'Identity'; Title = 't'; Detail = 'd'; CurrentValue = 'c'; RequiredValue = 'r'; Remediation = 'm'; FrameworkIds = 'NIST:IA-2'; AffectedObjects = @() })
            $xlsx = Join-Path $out 'm.xlsx'
            $r = Publish-TPComplianceMatrix -Metadata @{ TenantDomain = 'example.com'; AssessmentDate = 'October 11, 2026'; ToolVersion = '4.14.3'; Operator = 'o' } -Findings $f -OutputPath $xlsx 2>&1
            ($r | Out-String) | Should -Not -Match 'HIJACKED'
            Test-Path -LiteralPath $xlsx | Should -BeTrue -Because 'the real openpyxl was imported'
            @(Get-ChildItem -LiteralPath $out -Filter '*.py') | Where-Object { $_.Name -notin 'openpyxl.py', 'json.py', 'sys.py' } | Should -BeNullOrEmpty -Because 'no helper script is written'
        } finally { Pop-Location }
    }

    It 'Set-TPSensitiveFileContent replaces a planted symbolic link and never writes through it' {
        $d = Join-Path $TestDrive 'link'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        $victim = Join-Path $d 'victim.txt'; Set-Content -LiteralPath $victim -Value 'ORIGINAL' -Encoding utf8
        $link = Join-Path $d 'planted-results.json'
        try { New-Item -ItemType SymbolicLink -Path $link -Target $victim -ErrorAction Stop | Out-Null }
        catch { Set-ItResult -Skipped -Because "symbolic links cannot be created here: $($_.Exception.Message)"; return }
        Set-TPSensitiveFileContent -Path $link -Content '{"tenant":"secret"}'
        (Get-Content -LiteralPath $victim -Raw).Trim() | Should -Be 'ORIGINAL' -Because 'the link target is never written'
        [string](Get-Item -LiteralPath $link -Force).LinkType | Should -BeNullOrEmpty -Because 'the output name is now an ordinary file'
        (Get-Content -LiteralPath $link -Raw) | Should -Be '{"tenant":"secret"}'
        @(Get-ChildItem -LiteralPath $d -Force -Filter '*.tmp') | Should -BeNullOrEmpty -Because 'no temp file is left behind'
    }

    It 'the sensitive writer stages inside an owner-only folder when the runtime cannot harden a handle' {
        if ($IsWindows) { Set-ItResult -Skipped -Because 'Windows hardens through the handle'; return }
        $d = Join-Path $TestDrive 'stage'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        $p = Join-Path $d 'r.json'
        Mock -CommandName Test-TPHandleModeSupported -MockWith { $false } -ModuleName 'TenantPosture'
        Mock -CommandName Set-TPSensitiveHandleAcl -MockWith { $false } -ModuleName 'TenantPosture'
        Set-TPSensitiveFileContent -Path $p -Content 'staged'
        (Get-Content -LiteralPath $p -Raw) | Should -Be 'staged'
        $mode = if ($IsMacOS) { & stat -f '%Lp' $p } else { & stat -c '%a' $p }
        ([string]$mode).Trim() | Should -Be '600'
        @(Get-ChildItem -LiteralPath $d -Force) | Where-Object { $_.Name -ne 'r.json' } | Should -BeNullOrEmpty -Because 'the staging folder is removed'
    }

    It 'the installer loads the Python helper before probing' {
        # The installer loads every helper from its one list (TP.InstallerReadiness.Tests.ps1).
        $text = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Install-TPPrerequisites.ps1') -Raw
        $text | Should -Match "\(Join-Path \`$scriptDir 'Lib' 'Invoke-TPPython\.ps1'\)"
        $text | Should -Match 'foreach \(\$helper in \$helperPaths\) \{ \. \$helper \}'
        $text.IndexOf('foreach ($helper in $helperPaths)') | Should -BeLessThan $text.IndexOf('Find-TPPython')
    }

    It 'Set-TPSensitiveFileContent still writes an ordinary new or existing file' {
        $d = Join-Path $TestDrive 'plain'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        $p = Join-Path $d 'r.json'
        Set-TPSensitiveFileContent -Path $p -Content 'one'
        Set-TPSensitiveFileContent -Path $p -Content 'two'
        (Get-Content -LiteralPath $p -Raw) | Should -Be 'two'
        if (-not $IsWindows) {
            $mode = if ($IsMacOS) { & stat -f '%Lp' $p } else { & stat -c '%a' $p }
            ([string]$mode).Trim() | Should -Be '600'
        }
        $b = Join-Path $d 'bom.csv'
        Set-TPSensitiveFileContent -Path $b -Content 'a,b' -Encoding ([System.Text.UTF8Encoding]::new($true))
        $bytes = [System.IO.File]::ReadAllBytes($b)
        @($bytes[0], $bytes[1], $bytes[2]) | Should -Be @(0xEF, 0xBB, 0xBF) -Because 'the requested preamble is written'
        $bytes.Length | Should -Be 6
        $n = Join-Path $d 'nobom.json'
        Set-TPSensitiveFileContent -Path $n -Content 'x'
        ([System.IO.File]::ReadAllBytes($n)).Length | Should -Be 1 -Because 'the default encoding has no BOM'
        { Set-TPSensitiveFileContent -Path $d -Content 'x' } | Should -Throw -ExpectedMessage '*is a directory*'
    }
}
