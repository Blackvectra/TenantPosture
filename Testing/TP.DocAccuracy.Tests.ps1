#Requires -Version 7.0
#
# TP.DocAccuracy.Tests.ps1
#
# Fails the build when a current-state doc (README.md, CLAUDE.md, docs/agent/,
# and the docs listed in $script:CountDocs) states a headline number that no
# longer matches the source of truth. Adding one control used to mean hand-editing
# the total in about a dozen files, and only README and CLAUDE were checked.
# A line carrying a YYYY-MM-DD date is a dated record (it describes its own time)
# and is not checked; CHANGELOG and dated reviews are not in the set at all. Every count asserted here is COMPUTED
# from Config/controls.json, the module manifest, Lib/Connect-TPServices.ps1,
# or the Testing/ folder — then checked against the prose. A control added
# without a doc update, or a doc number left stale, turns red in CI instead of
# silently misleading a reader. This closes the exact "266 exports but the
# README said 220", "24 scopes but CLAUDE said 23" class of drift that keeps
# recurring because the numbers are hand-typed.
#
# Design note: only STATICALLY DERIVABLE counts are pinned. The Pester runtime
# test count is deliberately NOT asserted — TP.FrameworkCoverage.Tests.ps1 uses
# It -ForEach, so the executed test total expands at discovery time and cannot
# be computed from source. The suite (file) count IS deterministic, so that is
# what the docs advertise and what this suite enforces.

Describe 'Documentation stays in sync with the source of truth' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:Readme = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'README.md') -Raw
        $script:Claude = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'CLAUDE.md') -Raw

        $controls = @((Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config/controls.json') -Raw | ConvertFrom-Json).controls)
        $script:ControlCount   = $controls.Count
        $script:WorkloadCount  = @($controls | Select-Object -ExpandProperty Workload -Unique).Count
        $script:ByWorkload     = $controls | Group-Object Workload |
            ForEach-Object { [pscustomobject]@{ WL = $_.Name; N = $_.Count } }
        $script:BySeverity     = @{}
        foreach ($g in ($controls | Group-Object Severity)) { $script:BySeverity[$g.Name] = $g.Count }

        $manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $script:RepoRoot 'TenantPosture.psd1')
        $script:ExportCount = @($manifest.FunctionsToExport).Count

        # Graph scopes: pull the string constants out of the `$scopes = @(...)`
        # assignment in Connect-TPServices via AST. Parsing the assignment RHS
        # (not the whole file) means the header-comment scope list and the
        # subset re-consent checks elsewhere in the file cannot inflate the count.
        $connPath = Join-Path $script:RepoRoot 'Lib/Connect-TPServices.ps1'
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($connPath, [ref]$tokens, [ref]$errors)
        $assign = $ast.FindAll({
            param($n)
            $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
            $n.Left.VariablePath.UserPath -eq 'scopes'
        }, $true) | Select-Object -First 1
        $scopeStrings = @()
        if ($assign) {
            $scopeStrings = $assign.Right.FindAll({
                param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst]
            }, $true) | ForEach-Object { $_.Value } |
                Where-Object { $_ -match '\.(Read\.All|Read\.AzureAD|Read\.PermissionGrant)$' }
        }
        $script:Scopes = @($scopeStrings | Sort-Object -Unique)
        $script:ScopeCount = $script:Scopes.Count

        # Current-state docs whose total-control claims are held to the catalog.
        $script:CountDocs = @(
            @('README.md', 'CLAUDE.md', 'docs/WHAT-CAN-I-RUN.md', 'docs/TP-BENCHMARK-MAP.md') |
                ForEach-Object { Join-Path $script:RepoRoot $_ }
            Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'docs/agent') -Filter '*.md' -File | ForEach-Object FullName
        )
        # Every undated line of those docs, with its file for the failure message.
        $script:CountLines = foreach ($f in $script:CountDocs) {
            $rel = [System.IO.Path]::GetRelativePath($script:RepoRoot, $f)
            $n = 0
            foreach ($line in (Get-Content -LiteralPath $f -Encoding utf8)) {
                $n++
                if ($line -notmatch '\d{4}-\d{2}-\d{2}') { [pscustomobject]@{ Where = "${rel}:$n"; Text = $line } }
            }
        }
        # Phrasings that state the catalog total. Kept to explicit total phrasings,
        # because a bare "<n> controls" is often a subset (a per-file evaluator count).
        $script:TotalPatterns = @(
            '(?<![\w-])(\d+)\s+(?:security|tenant|total)\s+controls\b'
            '(?<![\w-])(\d+)\s+controls\s+across\b'
            '\b[Aa]ll\s+(\d+)\s+controls\b'
            '\bevery one of the\s+(\d+)\s+controls\b'
            '\bOne tenant,\s+(\d+)\s+controls\b'
            '\b\d+\s+of\s+(\d+)\s+controls\s+are\s+mapped\b'
        )

        $script:SuiteCount = @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'Testing') -Filter '*.Tests.ps1' -File).Count
    }

    Context 'Control counts' {

        It 'README states the correct total control count' {
            $script:Readme | Should -Match ("\b{0}\b\s+(security\s+)?controls?" -f $script:ControlCount) `
                -Because "README must advertise $($script:ControlCount) controls (controls.json is the source of truth)"
        }

        It 'no "<n> controls across" / "<n> total controls" claim is stale in either doc' {
            $blob = $script:Readme + "`n" + $script:Claude
            foreach ($m in [regex]::Matches($blob, '(\d+)\s+controls across')) {
                [int]$m.Groups[1].Value | Should -Be $script:ControlCount -Because 'a "<n> controls across" phrase must equal the live control count'
            }
            foreach ($m in [regex]::Matches($blob, '(\d+)\s+total controls')) {
                [int]$m.Groups[1].Value | Should -Be $script:ControlCount
            }
            foreach ($m in [regex]::Matches($blob, 'controls-(\d+)')) {   # shields.io badge
                [int]$m.Groups[1].Value | Should -Be $script:ControlCount
            }
        }

        It 'every total-control claim in a current-state doc equals the catalog' {
            $stale = foreach ($l in $script:CountLines) {
                foreach ($pat in $script:TotalPatterns) {
                    foreach ($m in [regex]::Matches($l.Text, $pat)) {
                        if ([int]$m.Groups[1].Value -ne $script:ControlCount) { "$($l.Where): '$($m.Value)'" }
                    }
                }
            }
            @($stale) | Should -BeNullOrEmpty -Because "controls.json holds $($script:ControlCount) controls; reword without a number or state the live count"
        }

        It 'the benchmark map''s mapped and unmapped counts add up to the catalog' {
            $map = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'docs/TP-BENCHMARK-MAP.md') -Raw -Encoding utf8
            $m = [regex]::Match($map, '(\d+) of (\d+) controls are mapped[^;]*; (\d+) are not')
            $m.Success | Should -BeTrue -Because 'the map states its mapped / unmapped counts'
            [int]$m.Groups[2].Value | Should -Be $script:ControlCount
            ([int]$m.Groups[1].Value + [int]$m.Groups[3].Value) | Should -Be $script:ControlCount
        }

        It 'README states the correct workload count' {
            $script:Readme | Should -Match ("\b{0}\s+workloads\b" -f $script:WorkloadCount)
        }

        It 'no "(WL, n)" workload count in a current-state doc contradicts controls.json' {
            $stale = foreach ($l in $script:CountLines) {
                foreach ($m in [regex]::Matches($l.Text, '\(\s*([A-Z]{3})\s*,\s*(\d+)\s*\)')) {
                    $expected = ($script:ByWorkload | Where-Object { $_.WL -eq $m.Groups[1].Value }).N
                    if ($expected -and [int]$m.Groups[2].Value -ne $expected) { "$($l.Where): '$($m.Value)' (live $expected)" }
                }
            }
            @($stale) | Should -BeNullOrEmpty
        }
    }

    Context 'Manifest and scopes' {

        It 'README states the correct exported-function count' {
            $script:Readme | Should -Match ("\b{0}\b\s+export" -f $script:ExportCount)
        }

        It 'no export-count claim in README is stale' {
            foreach ($m in [regex]::Matches($script:Readme, '(\d+)\s+export(?:s|ed functions)')) {
                [int]$m.Groups[1].Value | Should -Be $script:ExportCount
            }
        }

        It 'AST scope extraction actually found the scopes array' {
            $script:ScopeCount | Should -BeGreaterThan 0 -Because 'if this is 0 the assignment shape changed and the scope guard below is meaningless'
        }

        It 'the agent scope list states the correct Graph scope count and names every scope' {
            $doc = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'docs/agent/collection-and-evaluation.md') -Raw -Encoding utf8
            $doc | Should -Match ("\b{0} scopes\b" -f $script:ScopeCount)
            foreach ($m in [regex]::Matches($doc + "`n" + $script:Claude, '(\d+) scopes\b')) {
                [int]$m.Groups[1].Value | Should -Be $script:ScopeCount
            }
            @($script:Scopes | Where-Object { $doc -notmatch [regex]::Escape("``$_``") }) | Should -BeNullOrEmpty -Because 'every scope Connect-TPServices requests is listed'
        }
    }

    Context 'Test suite advertising' {

        It 'every "<n> Pester suites" claim equals the live suite (file) count' {
            $found = [regex]::Matches($script:Readme, '(\d+)\s+Pester suites')
            $found.Count | Should -BeGreaterThan 0 -Because 'the README should advertise the suite count somewhere'
            foreach ($m in $found) {
                [int]$m.Groups[1].Value | Should -Be $script:SuiteCount
            }
        }

        It 'every bare "<n> suites" claim equals the live suite (file) count' {
            foreach ($m in [regex]::Matches($script:Readme, '(\d+)\s+suites\b')) {
                [int]$m.Groups[1].Value | Should -Be $script:SuiteCount
            }
        }
    }

    # 27 of the entry point's parameters, -IncludePurview among them, were
    # mentioned nowhere in the README.
    Context 'Entry-point parameter reference' {
        It 'the README parameter table lists every Invoke-TPAssessment.ps1 parameter, and nothing that is not one' {
            $m = [regex]::Match($script:Readme, '(?s)<!-- parameter-reference:start -->(.*?)<!-- parameter-reference:end -->')
            $m.Success | Should -BeTrue -Because 'the README carries the parameter table between its markers'
            $documented = @([regex]::Matches($m.Groups[1].Value, '`-([A-Za-z][A-Za-z0-9]*)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
            $common = @([System.Management.Automation.PSCmdlet]::CommonParameters) + @([System.Management.Automation.PSCmdlet]::OptionalCommonParameters)
            $actual = @((Get-Command (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1')).Parameters.Keys | Where-Object { $_ -notin $common } | Sort-Object)
            @($actual | Where-Object { $_ -notin $documented }) | Should -BeNullOrEmpty -Because 'every parameter is documented'
            @($documented | Where-Object { $_ -notin $actual }) | Should -BeNullOrEmpty -Because 'the table names no parameter that does not exist'
        }
    }
}
