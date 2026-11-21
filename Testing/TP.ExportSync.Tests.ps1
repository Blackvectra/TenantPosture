#Requires -Version 7.0
#
# TP.ExportSync.Tests.ps1
# TenantPosture
#
# Pins the module's one export list. FunctionsToExport in TenantPosture.psd1 is
# the only list: TenantPosture.psm1 reads it at import (Import-PowerShellDataFile,
# data only) and passes it to Export-ModuleMember.
#
# Why. The psm1 used to carry its own copy ($script:ExportedFunctions = @(...)),
# and every new function meant editing both files; this suite then compared the
# two lists in both directions. Drift was silent: a function in one list but not
# the other worked one way of importing and vanished the other way. With one
# list there is nothing to drift, so this suite now pins that the second list
# does not come back, and keeps the checks that were about the list itself:
# no duplicate, every name defined, Verb-Noun, the README count, and that
# importing the psm1 directly exports exactly the manifest's list.

Describe 'Export list — TenantPosture.psd1 is the only list' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:Psm1Path = Join-Path $script:RepoRoot 'TenantPosture.psm1'

        # psd1: FunctionsToExport = @( ... ), read as data, never executed.
        $psd1Data = Import-PowerShellDataFile -LiteralPath (Join-Path $script:RepoRoot 'TenantPosture.psd1')
        $script:Psd1Functions = @($psd1Data.FunctionsToExport)

        # Every function the module defines, from the AST rather than by
        # importing the module, over the folders the psm1 $loadOrder dot-sources.
        $script:Defined = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $roots = @('Lib', 'Collectors', 'Evaluators', 'Publishers', 'Email-IR') | ForEach-Object { Join-Path $script:RepoRoot $_ }
        foreach ($file in Get-ChildItem -Path $roots -Filter '*.ps1' -Recurse -File -ErrorAction SilentlyContinue) {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
            foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
                $null = $script:Defined.Add($fn.Name)
            }
        }

        $tokens = $null; $errors = $null
        $script:Psm1Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Psm1Path, [ref]$tokens, [ref]$errors)
    }

    It 'finds FunctionsToExport in the psd1' {
        $script:Psd1Functions.Count | Should -BeGreaterThan 0
    }

    It 'has no duplicate names in the list' {
        $dupes = @($script:Psd1Functions | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
        $dupes | Should -BeNullOrEmpty -Because "duplicates: $($dupes -join ', ')"
    }

    It 'defines every exported function somewhere under Lib, Collectors, Evaluators, Publishers or Email-IR' {
        # An exported name with no definition makes Export-ModuleMember warn on
        # every import, and a caller gets a command that does not exist.
        $undefined = @($script:Psd1Functions | Where-Object { -not $script:Defined.Contains($_) })
        $undefined | Should -BeNullOrEmpty -Because "exported but never defined: $($undefined -join ', ')"
    }

    It 'exports only Verb-Noun names, so importing the module prints no restricted-character warning' {
        # A second hyphen (Test-TPEmailControl-AuthMethods) made every import
        # print "Some imported command names contain one or more of the
        # following restricted characters" at the top of each run.
        $bad = @($script:Psd1Functions | Where-Object { $_ -notmatch '^[A-Za-z]+-[A-Za-z0-9]+$' })
        $bad | Should -BeNullOrEmpty -Because "not Verb-Noun: $($bad -join ', ')"
    }

    It 'matches the count the README advertises' {
        $readme = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'README.md') -Raw
        $claims = @([regex]::Matches($readme, '(\d+) exported functions') | ForEach-Object { [int]$_.Groups[1].Value })
        $claims.Count | Should -BeGreaterThan 0
        foreach ($c in $claims) { $c | Should -Be $script:Psd1Functions.Count }
    }

    It 'the psm1 assigns $script:ExportedFunctions once, from the manifest, and lists no name itself' {
        $assigns = @($script:Psm1Ast.FindAll({ param($n)
                    $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                    $n.Left.Extent.Text -eq '$script:ExportedFunctions' }, $true))
        $assigns.Count | Should -Be 1 -Because 'one assignment, the read of the manifest'
        $rhs = $assigns[0].Right
        $rhs.Extent.Text | Should -Match 'Import-PowerShellDataFile'
        $rhs.Extent.Text | Should -Match "'TenantPosture\.psd1'"
        $rhs.Extent.Text | Should -Match '\.FunctionsToExport'
        # The only string constant allowed on the right is the manifest's file
        # name: a function name typed here is a second list coming back.
        $strings = @($rhs.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.StringConstantType -ne 'BareWord' }, $true) | ForEach-Object Value)
        $strings | Should -Be @('TenantPosture.psd1')
    }

    It 'the psm1 passes that list to Export-ModuleMember' {
        $calls = @($script:Psm1Ast.FindAll({ param($n)
                    $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Export-ModuleMember' }, $true))
        $calls.Count | Should -Be 1
        $calls[0].Extent.Text | Should -Match '-Function\s+\$script:ExportedFunctions'
    }

    It 'no other file in the repository carries a copy of the list' {
        # The list used to be pasted into the psm1; any file that assigns a
        # literal array of TP function names to ExportedFunctions is a copy.
        # Matched over each whole file: the list spans lines, so a line-by-line
        # search would never see one.
        $rx = [regex]"ExportedFunctions\s*=\s*@\(\s*(#[^\r\n]*\s*)*'"
        $hits = @(Get-ChildItem -Path $script:RepoRoot -Include '*.ps1', '*.psm1' -Recurse -File |
                Where-Object { $_.FullName -notmatch '[\\/](\.git|CLAUDE-SECURITY-[^\\/]+)[\\/]' } |
                Where-Object { $rx.IsMatch((Get-Content -LiteralPath $_.FullName -Raw)) } |
                ForEach-Object { $_.FullName })
        $hits | Should -BeNullOrEmpty -Because "a second export list: $($hits -join ', ')"
    }

    It 'importing the psm1 directly exports exactly the manifest''s list' {
        # Tests and the standalone scripts import the psm1, not the manifest, so
        # Export-ModuleMember alone decides what they see. Run in a child
        # process so this suite's own imports are untouched.
        # The path goes in as an argument, never spliced into the command text.
        $json = & pwsh -NoProfile -NonInteractive -Command {
            param($Path)
            $ErrorActionPreference = 'Stop'
            $m = Import-Module -Name $Path -PassThru -Force -WarningAction SilentlyContinue 3>$null
            @($m.ExportedFunctions.Keys) | Sort-Object | ConvertTo-Json -Compress
        } -args $script:Psm1Path 2>$null
        $LASTEXITCODE | Should -Be 0 -Because 'the module must import'
        $exported = @($json | ConvertFrom-Json)
        $exported.Count | Should -Be $script:Psd1Functions.Count
        @(Compare-Object -ReferenceObject @($script:Psd1Functions | Sort-Object) -DifferenceObject $exported) | Should -BeNullOrEmpty
    }

    It 'tools/Sync-ExportedFunctions.ps1 -Validate passes on this tree' {
        & pwsh -NoProfile -NonInteractive -File (Join-Path $script:RepoRoot 'tools/Sync-ExportedFunctions.ps1') -Validate *> $null
        $LASTEXITCODE | Should -Be 0
    }
}
