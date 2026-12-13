#Requires -Version 7.6
#
# TP.AffectedDoc.Tests.ps1
# TenantPosture
#
# tools/Find-TPAffectedDoc.ps1 lists the tracked Markdown files that name
# something a branch changed, so a pull request updates every document that
# its change makes wrong (CLAUDE.md, "Documentation maintenance"). These tests
# pin the terms it collects from a diff, the bounds on control IDs, that
# README.md is always listed, and one run against a real git repository.

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    $script:Tool = Join-Path $script:RepoRoot 'tools/Find-TPAffectedDoc.ps1'
    . $script:Tool -DefinitionsOnly
}

Describe 'Find-TPAffectedDoc: the terms a diff is documented under' {
    It 'collects changed file names, functions, parameters, control IDs and permissions from added and removed lines' {
        $diff = @(
            'diff --git a/Lib/Get-TPThing.ps1 b/Lib/Get-TPThing.ps1',
            '--- a/Lib/Get-TPThing.ps1',
            '+++ b/Lib/Get-TPThing.ps1',
            '+function Get-TPThing {',
            '+    [switch] $SkipAzure,',
            '+    [Parameter(Mandatory)] [string] $TenantId',
            '+    # judges AAD-10.3 from CustomDetection.Read.All',
            '-    # read Machine.Read.All for INT-2.1',
            ' function Get-TPUnchanged {'
        )
        $t = @(Get-TPAffectedDocTerm -ChangedPath @('Lib/Get-TPThing.ps1', 'README.md') -DiffLine $diff -ControlId @('AAD-10.3', 'INT-2.1', 'AAD-1.1'))
        $byKind = @{}; foreach ($x in $t) { $byKind[$x.Term] = $x.Kind }
        $byKind['Get-TPThing.ps1']          | Should -Be 'File'
        $byKind['Get-TPThing']              | Should -Be 'Function'
        $byKind['-SkipAzure']               | Should -Be 'Parameter'
        $byKind['-TenantId']                | Should -Be 'Parameter'
        $byKind['AAD-10.3']                 | Should -Be 'ControlId'
        $byKind['INT-2.1']                  | Should -Be 'ControlId'
        $byKind['CustomDetection.Read.All'] | Should -Be 'Permission'
        $byKind['Machine.Read.All']         | Should -Be 'Permission'
        $byKind.ContainsKey('README.md')        | Should -BeFalse -Because 'a Markdown file is the documentation, not a term'
        $byKind.ContainsKey('Get-TPUnchanged')  | Should -BeFalse -Because 'a context line is not a change'
        $byKind.ContainsKey('AAD-1.1')          | Should -BeFalse -Because 'no changed line names it'
    }
    It 'does not read a control ID inside a longer one, in either direction' {
        $t = @(Get-TPAffectedDocTerm -DiffLine @('+ AAD-1.10 and XAAD-1.1 and AAD-1.12') -ControlId @('AAD-1.1', 'AAD-1.10'))
        @($t | Where-Object Kind -eq 'ControlId' | ForEach-Object Term) | Should -Be @('AAD-1.10')
    }
    It 'reads a local variable or an expression line as no parameter' {
        $t = @(Get-TPAffectedDocTerm -DiffLine @('+    $count = 0', '+    [int]$x = $Foo + 1', '+    if ($SkipAzure) { return }'))
        @($t | Where-Object Kind -eq 'Parameter') | Should -BeNullOrEmpty
    }
}

Describe 'Find-TPAffectedDoc: a parameter or permission counts only when the code gains or loses it' {
    It 'drops one the code names before and after, and keeps one added or removed; other kinds are kept' {
        $terms = @(
            [pscustomobject]@{ Term = '-Raw'; Kind = 'Parameter' },
            [pscustomobject]@{ Term = '-SkipAzure'; Kind = 'Parameter' },
            [pscustomobject]@{ Term = 'Group.Read.All'; Kind = 'Permission' },
            [pscustomobject]@{ Term = 'Machine.Read.All'; Kind = 'Permission' },
            [pscustomobject]@{ Term = 'Old.Read.All'; Kind = 'Permission' },
            [pscustomobject]@{ Term = 'AAD-1.1'; Kind = 'ControlId' }
        )
        $kept = @(Select-TPAffectedDocTerm -Term $terms -PresentBefore @('-raw', 'Group.Read.All', 'Old.Read.All', 'AAD-1.1') -PresentAfter @('-Raw', 'Group.Read.All', '-SkipAzure', 'Machine.Read.All', 'AAD-1.1'))
        @($kept.Term) | Should -Be @('-SkipAzure', 'Machine.Read.All', 'Old.Read.All', 'AAD-1.1')
    }
}

Describe 'Find-TPAffectedDoc: which documents are listed' {
    BeforeAll {
        $script:Terms = @(
            [pscustomobject]@{ Term = 'AAD-1.1'; Kind = 'ControlId' },
            [pscustomobject]@{ Term = '-SkipAzure'; Kind = 'Parameter' },
            [pscustomobject]@{ Term = 'Invoke-TPAssessment.ps1'; Kind = 'File' }
        )
        $script:Docs = [ordered]@{
            'README.md'          = "Run it.`nNothing else."
            'docs/a.md'          = "line one`nAAD-1.10 is another control`nAAD-1.1 is this one"
            'docs/b.md'          = "Use -SkipAzure to skip."
            'docs/c.md'          = "Run Invoke-TPAssessment.ps1."
            'docs/d.md'          = 'Nothing relevant.'
        }
    }
    It 'lists README.md first even when it names no term, then High rows; leaves out a file naming nothing' {
        $r = @(Find-TPAffectedDocMatch -Term $script:Terms -Document $script:Docs -ChangedPath @('docs/b.md'))
        $r[0].Document | Should -Be 'README.md'
        $r[0].Priority | Should -Be 'None'
        @($r.Document) | Should -Not -Contain 'docs/d.md'
        ($r | Where-Object Document -eq 'docs/a.md').Found | Should -Be 'AAD-1.1 (3)' -Because 'AAD-1.10 on line 2 is another control'
        ($r | Where-Object Document -eq 'docs/b.md').ChangedInBranch | Should -BeTrue
        @($r.Document)[1] | Should -Be 'docs/a.md' -Because 'a file this branch did not touch is the likelier miss'
    }
    It 'leaves out a file that names only a changed file name unless -IncludeFileOnly' {
        @((Find-TPAffectedDocMatch -Term $script:Terms -Document $script:Docs).Document) | Should -Not -Contain 'docs/c.md'
        $low = Find-TPAffectedDocMatch -Term $script:Terms -Document $script:Docs -IncludeFileOnly | Where-Object Document -eq 'docs/c.md'
        $low.Priority | Should -Be 'Low'
    }
}

Describe 'Find-TPAffectedDoc: a run against a git repository' {
    It 'finds the document that names a parameter the branch added, from the merge base, and not one the code already had' {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-fad-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $dir 'docs') -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $dir 'Config') -Force | Out-Null
        try {
            $g = { param([string[]] $A) & git -C $dir -c user.email=t@example.invalid -c user.name=t @A 2>&1 | Out-Null; if ($LASTEXITCODE -ne 0) { throw "git $($A -join ' ') failed" } }
            & $g -A @('init', '-q', '-b', 'main')
            [System.IO.File]::WriteAllText((Join-Path $dir 'Config/controls.json'), '{"controls":[{"ControlId":"AAD-1.1"}]}')
            [System.IO.File]::WriteAllText((Join-Path $dir 'Run.ps1'), "param([switch] `$Fast)`n")
            [System.IO.File]::WriteAllText((Join-Path $dir 'README.md'), "Run Run.ps1.`n")
            [System.IO.File]::WriteAllText((Join-Path $dir 'docs/usage.md'), "Pass -Slow to wait.`n")
            [System.IO.File]::WriteAllText((Join-Path $dir 'docs/other.md'), "Unrelated.`n")
            [System.IO.File]::WriteAllText((Join-Path $dir 'docs/fast.md'), "Pass -Fast to hurry.`n")
            & $g -A @('add', '-A'); & $g -A @('commit', '-q', '-m', 'base')
            & $g -A @('checkout', '-q', '-b', 'feature')
            [System.IO.File]::WriteAllText((Join-Path $dir 'Run.ps1'), "param(`n    [switch] `$Fast,`n    [switch] `$Slow`n)`n")
            & $g -A @('commit', '-q', '-am', 'add -Slow')

            $out = & pwsh -NoProfile -NonInteractive -Command "& '$($script:Tool)' -Base main -Root '$dir' | ConvertTo-Json -Depth 3"
            $LASTEXITCODE | Should -Be 0
            $rows = @($out | ConvertFrom-Json)
            @($rows.Document) | Should -Be @('README.md', 'docs/usage.md') -Because '-Fast is on a changed line but the code declared it before; docs/fast.md describes that earlier use'
            ($rows | Where-Object Document -eq 'docs/usage.md').Found | Should -Be '-Slow (1)'
            ($rows | Where-Object Document -eq 'README.md').ChangedInBranch | Should -BeFalse
        } finally {
            Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    It 'refuses a -Base that git could read as an option' {
        { & $script:Tool -Base '--output=x' -DefinitionsOnly } | Should -Throw
    }
}

# tools/Find-TPAffectedTest.ps1 is the sibling for suites: the Pester suites that
# read what a branch changed. It reuses this tool's diff reading and matching.
Describe 'Find-TPAffectedTest: the suites a change could break' {
    BeforeAll {
        $script:TestTool = Join-Path $script:RepoRoot 'tools/Find-TPAffectedTest.ps1'
        . $script:TestTool -DefinitionsOnly
        $script:Catalog = @(
            [pscustomobject]@{ ControlId = 'AAD-1.1';  EvaluatorFunction = 'Test-TPControlAADLegacyAuth'; CollectorDependency = 'AAD-CAPolicies' }
            [pscustomobject]@{ ControlId = 'AAD-1.10'; EvaluatorFunction = 'Test-TPControlAADOther';      CollectorDependency = 'AAD-Users' }
        )
    }
    It 'names the function a changed body sits in (the hunk header) and joins it to its control and raw-data key' {
        $diff = @('diff --git a/Evaluators/Test-TPControl-AAD.ps1 b/Evaluators/Test-TPControl-AAD.ps1',
                  '@@ -292,4 +321,4 @@ function Test-TPControlAADLegacyAuth {',
                  '-        @($_.Conditions.ClientAppTypes) -contains ''other''',
                  '+        Test-TPCABlocksLegacyAuth -Policy $_')
        $t = @(Get-TPAffectedTestTerm -DiffLine $diff -Catalog $script:Catalog)
        $by = @{}; foreach ($x in $t) { $by[$x.Term] = $x.Kind }
        $by['Test-TPControlAADLegacyAuth'] | Should -Be 'Function'
        $by['AAD-1.1']                     | Should -Be 'ControlId'
        $by['AAD-CAPolicies']              | Should -Be 'RawKey'
        $by.ContainsKey('AAD-1.10')        | Should -BeFalse
    }
    It 'ranks a suite: the function or a validation record is Primary, the raw-data key Related, the ID alone Secondary' {
        $terms = @(Get-TPAffectedTestTerm -ControlId 'AAD-1.1' -Catalog $script:Catalog)
        $files = [ordered]@{
            'Testing/TP.Fn.Tests.ps1'        = 'It x { Test-TPControlAADLegacyAuth }'
            'Testing/TP.Cites.Tests.ps1'     = 'Get-Content docs/validation/control-validation.json'
            'docs/validation/control-validation.json' = '{"ControlId":"AAD-1.1","Test":"x"}'
            'Testing/TP.Matrix.Tests.ps1'    = '. ./TP.Corpus.ps1'
            'Testing/TP.Corpus.ps1'          = '$pattern = ''AAD-CAPolicies'''
            'Testing/TP.Sample.Tests.ps1'    = '@{ ControlId = ''AAD-1.1''; State = ''Gap'' }'
            'Testing/TP.Neighbour.Tests.ps1' = '@{ ControlId = ''AAD-1.10'' }'
        }
        $r = @(Resolve-TPAffectedTest -Term $terms -File $files)
        $pri = @{}; foreach ($x in $r) { $pri[$x.Suite] = $x.Priority }
        $pri['Testing/TP.Fn.Tests.ps1']     | Should -Be 'Primary'
        $pri['Testing/TP.Cites.Tests.ps1']  | Should -Be 'Primary'
        $pri['Testing/TP.Matrix.Tests.ps1'] | Should -Be 'Related'
        $pri['Testing/TP.Sample.Tests.ps1'] | Should -Be 'Secondary'
        $pri.ContainsKey('Testing/TP.Neighbour.Tests.ps1') | Should -BeFalse -Because 'AAD-1.1 never matches AAD-1.10'
        $pri.ContainsKey('Testing/TP.Corpus.ps1')          | Should -BeFalse -Because 'a helper is not a suite'
    }
    It 'on this repository, lists the suites the AAD-1.1 legacy-authentication change broke' {
        # Both were missed by a hand-picked run on 2026-12-01 and caught only by the full gate.
        $r = @(Find-TPAffectedTest -Base 'HEAD' -Root $script:RepoRoot -ControlId 'AAD-1.1' -NoDiff)
        $pri = @{}; foreach ($x in $r) { $pri[$x.Suite] = $x.Priority }
        $pri['Testing/TP.IdentityTruth.Tests.ps1']     | Should -Be 'Primary'
        $pri['Testing/TP.CANarrowing.Tests.ps1']       | Should -Be 'Primary'
        $pri['Testing/TP.CAFactsRegression.Tests.ps1'] | Should -BeIn @('Primary', 'Related')
    }
    It 'refuses a -Base that git could read as an option' {
        { & $script:TestTool -Base '--output=x' -DefinitionsOnly } | Should -Throw
    }
}
