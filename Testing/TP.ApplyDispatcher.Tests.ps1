#Requires -Version 7.6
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

# F304: findings passed as objects carry no tenant, so a real run needs the
# caller to name it, and is held to the same Graph pin as a results file.
Describe 'Apply-TPBaseline -Findings is held to the tenant pin' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-applyobj-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:WorkDir | Out-Null
        $script:Pwsh  = (Get-Process -Id $PID).Path
        $script:Entry = Join-Path $script:RepoRoot 'Apply-TPBaseline.ps1'
        $script:RunWith = {
            param([string] $Extra)
            $cmd = "& '$($script:Entry)' -Findings @([pscustomobject]@{ ControlId = 'AAD-1.1'; State = 'Gap' }) -ReportsPath '$($script:WorkDir)' $Extra"
            (& $script:Pwsh -NoProfile -NonInteractive -Command $cmd 2>&1 | Out-String)
        }
    }
    AfterAll { Remove-Item -LiteralPath $script:WorkDir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'refuses a real run with no -ExpectedTenantId, before any connection or dispatch' {
        $out = & $script:RunWith ''
        $out | Should -Match 'needs -ExpectedTenantId'
        $out | Should -Not -Match 'Apply fn'
    }
    It 'refuses an -ExpectedTenantId that is not a GUID' {
        (& $script:RunWith "-ExpectedTenantId 'contoso.com'") | Should -Match 'needs -ExpectedTenantId'
    }
    It 'with -ExpectedTenantId, runs the same Graph pin a results file does' {
        $out = & $script:RunWith "-ExpectedTenantId '00000000-0000-0000-0000-0000000000aa'"
        $out | Should -Match 'Graph session not connected'
        $out | Should -Not -Match 'Apply fn'
    }
    It 'the pin is one function shared by both parameter sets' {
        $src = Get-Content -LiteralPath $script:Entry -Raw
        ([regex]::Matches($src, 'Assert-TPApplyTenantPin -ExpectedTenantId')).Count | Should -Be 2
    }
}

# F305: under -RequireSignedCode every Lib helper is checked before it is
# dot-sourced, not only the Apply-TP*.ps1 files.
Describe 'Apply-TPBaseline -RequireSignedCode covers the Lib helpers' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:Src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Apply-TPBaseline.ps1') -Raw
    }
    # The path guard is checked and loaded by fixed name; every other helper
    # goes through Import-TPApplyHelper, which checks the signature before it
    # returns the path that is dot-sourced.
    It 'checks the path guard before its dot-source' {
        $check = $script:Src.IndexOf('Assert-TPApplyHelperSigned -Path $guardFile')
        $load  = $script:Src.IndexOf('. $guardFile')
        $check | Should -BeGreaterThan 0
        $check | Should -BeLessThan $load
    }
    It 'Import-TPApplyHelper checks the signature before returning the path' {
        $fn = $script:Src.Substring($script:Src.IndexOf('function Import-TPApplyHelper'))
        $fn = $fn.Substring(0, $fn.IndexOf("`n}") + 2)
        $fn.IndexOf('Assert-TPApplyHelperSigned -Path $path') | Should -BeGreaterThan 0
        $fn.IndexOf('Assert-TPApplyHelperSigned -Path $path') | Should -BeLessThan $fn.IndexOf('return $path')
    }
    It 'loads every Lib helper through Import-TPApplyHelper: <Helper>' -ForEach @(
        @{ Helper = 'Set-TPSensitiveFileAcl.ps1' }
        @{ Helper = 'Get-TPBreakGlassExclusions.ps1' }) {
        $script:Src | Should -Match ("\. \(Import-TPApplyHelper -Name '" + [regex]::Escape($Helper) + "'\)")
    }
    It 'loads the loop helpers through Import-TPApplyHelper' {
        $script:Src | Should -Match '\. \(Import-TPApplyHelper -Name \$helper\)'
    }
    It 'refuses an unsigned helper in a real run, before loading any Apply script' -Skip:($IsWindows) {
        # Off Windows no signature can be verified, so the first helper is refused.
        $wd = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-applysig-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $wd | Out-Null
        try {
            $results = Join-Path $wd 'probe-results.json'
            @{ Findings = @(@{ ControlId = 'AAD-1.1'; State = 'Gap' }) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $results -Encoding utf8
            $out = (& (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File (Join-Path $script:RepoRoot 'Apply-TPBaseline.ps1') -ResultsPath $results -ReportsPath $wd -RequireSignedCode 2>&1 | Out-String)
            # The error view wraps a long message to the console width and
            # prefixes each line with '| ' (and CI adds ANSI colors), so the
            # sentence is matched on the output with those taken out.
            $flat = (($out -replace '\x1b\[[0-9;]*m', '') -replace '(?m)^\s*\|\s?', '') -replace '\s+', ' '
            $flat | Should -Match 'Lib/Test-TPPathInsideRoot\.ps1 does not carry a valid Authenticode signature'
            $flat | Should -Not -Match 'Loading \d+ apply function'
        } finally { Remove-Item -LiteralPath $wd -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
