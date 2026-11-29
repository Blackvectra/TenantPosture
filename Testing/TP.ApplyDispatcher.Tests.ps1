#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
.SYNOPSIS
    TP.ApplyDispatcher.Tests.ps1 — TenantPosture
    Purpose: Pins that Apply-TPBaseline.ps1 loads every write-mode script in
             Apply/. The loader once filtered on a name prefix the Apply files
             no longer carried, so it loaded nothing and the signature
             preflight checked nothing, silently. The test runs the real entry
             point in a child process, without -WhatIf, on a results file that
             has no TenantId: it loads the Apply scripts, then refuses at the
             tenant pin, before any connection or dispatch. (Under -WhatIf the
             pin is skipped and dispatch runs, so -WhatIf is not used.)
    Data keys consumed: none. Graph scopes / cmdlets: none (stops before connecting).
#>

Describe 'Apply-TPBaseline loads every Apply script' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:ApplyFiles = @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'Apply') -Filter '*.ps1' -File)

        # A results file with a Gap finding but no TenantId: the entry point
        # loads its Apply scripts, then refuses at the tenant pin.
        $script:WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-apply-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:WorkDir | Out-Null
        $results = Join-Path $script:WorkDir 'probe-results.json'
        @{ Findings = @(@{ ControlId = 'AAD-1.1'; State = 'Gap' }) } |
            ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $results -Encoding utf8

        $pwsh = (Get-Process -Id $PID).Path
        $entry = Join-Path $script:RepoRoot 'Apply-TPBaseline.ps1'
        $script:Output = (& $pwsh -NoProfile -NonInteractive -File $entry -ResultsPath $results -ReportsPath $script:WorkDir 2>&1 | Out-String)
    }
    AfterAll { Remove-Item -LiteralPath $script:WorkDir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'finds at least one Apply script in the repository' {
        $script:ApplyFiles.Count | Should -BeGreaterThan 0
    }

    It 'announces loading every Apply script' {
        $script:Output | Should -Match ("Loading {0} apply function" -f $script:ApplyFiles.Count)
    }

    It 'reports every Apply script loaded' {
        $script:Output | Should -Match ("Loaded {0}\b" -f $script:ApplyFiles.Count)
    }

    It 'stops at the tenant pin, before any connection or dispatch' {
        $script:Output | Should -Match 'no TenantId'
        $script:Output | Should -Not -Match 'Apply fn'
    }
}
