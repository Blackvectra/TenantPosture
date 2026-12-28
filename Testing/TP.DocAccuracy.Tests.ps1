#Requires -Version 7.6
#
# TP.DocAccuracy.Tests.ps1
#
# Fails the build when a current-state doc (README.md, CLAUDE.md, docs/agent/,
# and the docs listed in $script:CountDocs) states a number that no longer
# matches the source of truth. Adding one control used to mean hand-editing
# the total in about a dozen files, and only README and CLAUDE were checked.
# A sentence carrying a YYYY-MM-DD date is a dated record (it describes its own
# time) and is not checked; the rest of its line still is. CHANGELOG and dated
# reviews are not in the set at all. Every count asserted here is COMPUTED from
# Config/ (the control catalog and the catalogs the views read), the module
# manifest, Lib/Connect-TPServices.ps1, the Evaluators/ and Testing/ folders or
# the directory layout, then checked against the prose. A control added without
# a doc update, or a doc number left stale, turns red in CI instead of silently
# misleading a reader. This closes the exact "266 exports but the README said
# 220", "24 scopes but CLAUDE said 23" class of drift that keeps recurring
# because the numbers are hand-typed.
#
# Subset counts ("<n> controls" that is not the catalog total) are held too:
# every one must be a per-file evaluator count, a per-workload count, or sit in
# a sentence whose subject (CIS, AI use, the device guide) names the catalog it
# counts. A subset count that is none of these fails, so a new number is either
# reworded away or given a computed claim here; there is no allow-list.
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
        $script:ReadmeLines = @(Get-Content -LiteralPath (Join-Path $script:RepoRoot 'README.md') -Encoding utf8)

        function Read-TPTestJson([string]$Rel) {
            Get-Content -LiteralPath (Join-Path $script:RepoRoot $Rel) -Raw -Encoding utf8 | ConvertFrom-Json
        }

        $controls = @((Read-TPTestJson 'Config/controls.json').controls)
        $script:ControlCount   = $controls.Count
        $script:WorkloadCount  = @($controls | Select-Object -ExpandProperty Workload -Unique).Count
        $script:ByWorkload     = $controls | Group-Object Workload |
            ForEach-Object { [pscustomobject]@{ WL = $_.Name; N = $_.Count } }
        $script:BySeverity     = @{}
        foreach ($g in ($controls | Group-Object Severity)) { $script:BySeverity[$g.Name] = $g.Count }

        # CIS M365 v7.0.0: the controls that cite a recommendation, the distinct
        # recommendations they cite, the benchmark's own list and the record of
        # the controls that cite none.
        $cisValues = foreach ($c in $controls) {
            $p = $c.References.PSObject.Properties['CIS']
            if ($p) { foreach ($v in @($p.Value)) { if (-not [string]::IsNullOrWhiteSpace([string]$v)) { [pscustomobject]@{ Id = $c.ControlId; Value = [string]$v } } } }
        }
        $script:CisCiting        = @($cisValues | Select-Object -ExpandProperty Id -Unique).Count
        $script:CisCitedDistinct = @($cisValues | ForEach-Object { $_.Value -split '[,;]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique).Count
        $script:CisRecs = @(Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config/framework-baselines/cis-m365-v7.0.0.txt') -Encoding utf8 |
            Where-Object { $_ -and $_ -notmatch '^\s*#' }).Count
        $script:Uncited = @((Read-TPTestJson 'Config/cis-m365-uncited-controls.json').controls.PSObject.Properties).Count

        # The Security Baseline rows: one per recommendation, the manual ones
        # carrying a CIS-* id instead of a catalog control.
        $baselineRows = @((Read-TPTestJson 'Config/tp-baseline.json').controls)
        $script:BaselineRows   = $baselineRows.Count
        $script:BaselineManual = @($baselineRows | Where-Object { $_.ControlId -like 'CIS-*' }).Count

        # The AI readiness review: its definition's Controls (placed controls plus
        # observation-only entries), and the areas only the organization can answer.
        $ai = Read-TPTestJson 'Config/ai-readiness-review.json'
        $script:AiCount = @($ai.Controls).Count
        $script:AiAreas = @($ai.organizational).Count

        # The NIST device / endpoint guide: groups, controls and their options.
        $nistGroups = @((Read-TPTestJson 'Config/nist-physical.json').groups)
        $nistItems  = @($nistGroups | ForEach-Object { $_.Items })
        $script:NistGroups  = $nistGroups.Count
        $script:NistItems   = $nistItems.Count
        $script:NistOptions = @($nistItems | ForEach-Object { $_.Options }).Count

        # Controls judged by each evaluator file: the functions it defines (AST),
        # weighted by how many catalog controls name each as EvaluatorFunction.
        $perFunction = @{}
        foreach ($c in $controls) { if ($c.EvaluatorFunction) { $perFunction[$c.EvaluatorFunction] = 1 + [int]$perFunction[$c.EvaluatorFunction] } }
        $script:EvalCounts = @{}
        foreach ($f in Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'Evaluators') -Filter '*.ps1' -File) {
            $fileAst = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $n = 0
            foreach ($fn in $fileAst.FindAll({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
                if ($perFunction.ContainsKey($fn.Name)) { $n += $perFunction[$fn.Name] }
            }
            $script:EvalCounts[$f.Name] = $n
        }

        $script:Workflows = @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot '.github/workflows') -Filter '*.yml' -File | ForEach-Object BaseName | Sort-Object)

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
                Where-Object { $_ -match '\.(Read\.All|Read\.AzureAD|Read\.PermissionGrant|Read\.Directory|ReadBasic\.All|Read)$' }
        }
        $script:Scopes = @($scopeStrings | Sort-Object -Unique)
        $script:ScopeCount = $script:Scopes.Count

        # Current-state docs whose counts are held to their sources.
        $script:CountDocs = @(
            @('README.md', 'CLAUDE.md', 'docs/WHAT-CAN-I-RUN.md', 'docs/TP-BENCHMARK-MAP.md') |
                ForEach-Object { Join-Path $script:RepoRoot $_ }
            Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'docs/agent') -Filter '*.md' -File | ForEach-Object FullName
        )
        # Every undated sentence of those docs, with its file and line for the
        # failure message. The date skip is per sentence: a paragraph that opens
        # with a dated decision still has its current-state numbers checked.
        $script:CountLines = foreach ($f in $script:CountDocs) {
            $rel = [System.IO.Path]::GetRelativePath($script:RepoRoot, $f)
            $n = 0
            foreach ($line in (Get-Content -LiteralPath $f -Encoding utf8)) {
                $n++
                foreach ($sentence in [regex]::Split($line, '(?<=[.;!?])\s+')) {
                    if ($sentence -notmatch '\d{4}-\d{2}-\d{2}') {
                        [pscustomobject]@{ Where = "${rel}:$n"; Text = $sentence; Line = $line }
                    }
                }
            }
        }

        # A number starts a count only when it is not the tail of another token:
        # "AAD-1.5 High", "Microsoft 365 workloads" and "2,100" are not counts.
        $script:NumStart = '(?<![\w.$/,-])'

        # Phrasings that state the catalog total. Kept to explicit total phrasings,
        # because a bare "<n> controls" is often a subset (checked separately).
        $script:TotalPatterns = @(
            '(?<![\w-])(\d+)\s+(?:security|tenant|total)\s+controls\b'
            '(?<![\w-])(\d+)\s+controls\s+across\b'
            '\b[Aa]ll\s+(\d+)\s+controls\b'
            '\bevery one of the\s+(\d+)\s+controls\b'
            '\bOne tenant,\s+(\d+)\s+controls\b'
            '\b\d+\s+of\s+(\d+)\s+controls\s+are\s+mapped\b'
        )

        # A count written as a word ("five areas", "Ten GitHub Actions workflows").
        $script:NumberWords = @{ one = 1; two = 2; three = 3; four = 4; five = 5; six = 6; seven = 7; eight = 8; nine = 9; ten = 10; eleven = 11; twelve = 12 }
        function ConvertFrom-TPTestCount([string]$Text) {
            if ($Text -match '^\d+$') { return [int]$Text }
            $key = $Text.ToLowerInvariant()
            if ($script:NumberWords.ContainsKey($key)) { return $script:NumberWords[$key] }
            return $null
        }

        $script:SuiteCount = @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'Testing') -Filter '*.Tests.ps1' -File).Count

        # The README's architecture block: the fenced block that lays out Collectors/.
        $script:Layout = @()
        $inFence = $false; $block = [System.Collections.Generic.List[object]]::new()
        for ($i = 0; $i -lt $script:ReadmeLines.Count; $i++) {
            $line = $script:ReadmeLines[$i]
            if ($line -match '^```') {
                if ($inFence) {
                    if (@($block | Where-Object { $_.Text -match '^Collectors/' }).Count -gt 0) { $script:Layout = @($block) }
                    $block = [System.Collections.Generic.List[object]]::new()
                }
                $inFence = -not $inFence
                continue
            }
            if ($inFence) { $block.Add([pscustomobject]@{ N = $i + 1; Text = $line }) }
        }
    }

    Context 'Control counts' {

        It 'README states the correct total control count' {
            $script:Readme | Should -Match ("\b{0}\b\s+(security\s+)?controls?" -f $script:ControlCount) `
                -Because "README must advertise $($script:ControlCount) controls (controls.json is the source of truth)"
        }

        It 'no "N controls across" / "N total controls" claim is stale in either doc' {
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

        It 'every "N controls" in a current-state doc is the total or a subset whose source this suite computes' {
            $workloadWords = @{
                AAD = 'AAD'; Entra = 'AAD'; EXO = 'EXO'; Exchange = 'EXO'; DEF = 'DEF'; Defender = 'DEF'
                TMS = 'TMS'; Teams = 'TMS'; SPO = 'SPO'; SharePoint = 'SPO'; PVW = 'PVW'; Purview = 'PVW'
                INT = 'INT'; Intune = 'INT'; PPL = 'PPL'; DNS = 'DNS'
            }
            # Each kind names the catalog a subset count is drawn from. A sentence
            # must name exactly one; the subject words are specific enough that a
            # framework list ("NIST SP 800-53") does not read as the device guide.
            $kinds = @(
                @{ Name = 'NIST device guide (Config/nist-physical.json Items)'; Pattern = 'nist-(?:physical|device)|device[ /-](?:guide|endpoint)|implementation options|Endpoint Protection|NIST controls'; Expected = $script:NistItems }
                @{ Name = 'AI readiness review (Config/ai-readiness-review.json Controls)'; Pattern = 'AiReadinessReview|ai-readiness-review|AiUseReview|ai-use-review|\bAI (?:readiness|use)\b'; Expected = $script:AiCount }
                @{ Name = 'CIS-citing controls (References.CIS)'; Pattern = '\bCIS\b|\brecommendations?\b|tool-checked'; Expected = $script:CisCiting }
            )
            $pattern = $script:NumStart + '(?<!Microsoft\s)(?<!Office\s)(\d+)\s+(?:[A-Za-z][\w-]*\s+)?controls\b'
            $problems = foreach ($l in $script:CountLines) {
                foreach ($m in [regex]::Matches($l.Text, $pattern)) {
                    $n = [int]$m.Groups[1].Value
                    if ($n -eq $script:ControlCount) { continue }
                    $file = [regex]::Match($l.Line, '^\s+(Test-TP[\w-]*\.ps1)\s+(\d+)\s+controls?\b')
                    if ($file.Success -and [int]$file.Groups[2].Value -eq $n) {
                        $expected = $script:EvalCounts[$file.Groups[1].Value]
                        if ($n -ne $expected) { "$($l.Where): '$($m.Value)' but $($file.Groups[1].Value) judges $expected" }
                        continue
                    }
                    $wl = [regex]::Match($m.Value, '^\d+\s+(\w+)\s+controls$')
                    if ($wl.Success -and $workloadWords.ContainsKey($wl.Groups[1].Value)) {
                        $code = $workloadWords[$wl.Groups[1].Value]
                        $expected = [int](($script:ByWorkload | Where-Object { $_.WL -eq $code }).N)
                        if ($n -ne $expected) { "$($l.Where): '$($m.Value)' but controls.json holds $expected $code controls" }
                        continue
                    }
                    $hits = @($kinds | Where-Object { $l.Text -match $_.Pattern })
                    if ($hits.Count -eq 1) {
                        if ($n -ne $hits[0].Expected) { "$($l.Where): '$($m.Value)' but the $($hits[0].Name) count is $($hits[0].Expected)" }
                    } elseif ($hits.Count -gt 1) {
                        "$($l.Where): '$($m.Value)' sits in a sentence naming more than one catalog ($(@($hits | ForEach-Object Name) -join '; ')); say which it counts"
                    } else {
                        "$($l.Where): '$($m.Value)' is not the catalog total ($($script:ControlCount)) and names no catalog this suite computes"
                    }
                }
            }
            @($problems) | Should -BeNullOrEmpty -Because 'a subset count must match its computed source; reword it without a number, or add a computed claim to this suite'
        }

        It 'each anchored subset claim is still stated, and states its computed value' {
            $claims = @(
                @{ Pattern = '(\d+)\s+implementation options'; Expected = @($script:NistOptions); Source = 'nist-physical.json Options' }
                @{ Pattern = 'spanning (\w+) areas'; Expected = @($script:NistGroups); Source = 'nist-physical.json groups' }
                @{ Pattern = '(\d+) rows cover'; Expected = @($script:BaselineRows); Source = 'tp-baseline.json controls' }
                @{ Pattern = ', (\d+) manual'; Expected = @($script:BaselineManual); Source = 'tp-baseline.json CIS-* rows' }
                @{ Pattern = 'all (\d+) recommendations'; Expected = @($script:CisRecs); Source = 'cis-m365-v7.0.0.txt' }
                @{ Pattern = 'cite (\d+) of the (\d+) recommendations'; Expected = @($script:CisCitedDistinct, $script:CisRecs); Source = 'distinct References.CIS values / cis-m365-v7.0.0.txt' }
                @{ Pattern = 'the other (\d+) are listed'; Expected = @($script:Uncited); Source = 'cis-m365-uncited-controls.json controls' }
                @{ Pattern = '\((\d+) of the (\d+):'; Expected = @($script:AiCount, $script:ControlCount); Source = 'ai-readiness-review.json Controls / controls.json' }
                @{ Pattern = '(\w+) areas only the organization|(\w+) `organizational` review areas'; Expected = @($script:AiAreas); Source = 'ai-readiness-review.json organizational' }
                @{ Pattern = '(\w+) GitHub Actions workflows'; Expected = @($script:Workflows.Count); Source = '.github/workflows/*.yml' }
            )
            $problems = foreach ($c in $claims) {
                $seen = 0
                foreach ($l in $script:CountLines) {
                    foreach ($m in [regex]::Matches($l.Text, $c.Pattern)) {
                        $seen++
                        $values = @($m.Groups | Select-Object -Skip 1 | Where-Object Success | ForEach-Object Value)
                        for ($i = 0; $i -lt $c.Expected.Count; $i++) {
                            $got = if ($i -lt $values.Count) { ConvertFrom-TPTestCount $values[$i] } else { $null }
                            if ($got -ne $c.Expected[$i]) { "$($l.Where): '$($m.Value)' but $($c.Source) gives $($c.Expected -join ' / ')" }
                        }
                    }
                }
                # The phrase is the only check on its number, so a rewording that
                # drops it must show here rather than leave the number unchecked.
                if ($seen -eq 0) { "no undated sentence states /$($c.Pattern)/ any more; update or remove this claim" }
            }
            @($problems) | Should -BeNullOrEmpty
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

        It 'every "N workloads" in a current-state doc equals the catalog' {
            $stale = foreach ($l in $script:CountLines) {
                foreach ($m in [regex]::Matches($l.Text, $script:NumStart + '(?<!Microsoft\s)(\d+)\s+workloads\b')) {
                    if ([int]$m.Groups[1].Value -ne $script:WorkloadCount) { "$($l.Where): '$($m.Value)' (live $($script:WorkloadCount))" }
                }
            }
            @($stale) | Should -BeNullOrEmpty
        }

        It 'no "(WL, N)" workload count in a current-state doc contradicts controls.json' {
            $stale = foreach ($l in $script:CountLines) {
                foreach ($m in [regex]::Matches($l.Text, '\(\s*([A-Z]{3})\s*,\s*(\d+)\s*\)')) {
                    $expected = ($script:ByWorkload | Where-Object { $_.WL -eq $m.Groups[1].Value }).N
                    if ($expected -and [int]$m.Groups[2].Value -ne $expected) { "$($l.Where): '$($m.Value)' (live $expected)" }
                }
            }
            @($stale) | Should -BeNullOrEmpty
        }

        It 'every "N Severity" count in a current-state doc equals controls.json' {
            $stated = 0
            $stale = foreach ($l in $script:CountLines) {
                foreach ($m in [regex]::Matches($l.Text, $script:NumStart + '(\d+)\s+(Critical|High|Medium|Low|Informational)(?![\w-])')) {
                    $stated++
                    $sev = $m.Groups[2].Value
                    $expected = if ($script:BySeverity.ContainsKey($sev)) { $script:BySeverity[$sev] } else { 0 }
                    if ([int]$m.Groups[1].Value -ne $expected) { "$($l.Where): '$($m.Value)' (live $expected)" }
                }
            }
            $stated | Should -BeGreaterThan 0 -Because 'the README states the severity distribution'
            @($stale) | Should -BeNullOrEmpty
        }
    }

    Context 'README layout' {

        It 'found the architecture block' {
            $script:Layout.Count | Should -BeGreaterThan 0 -Because 'the README lays out the folders in a fenced block that starts Collectors/; if it is gone the layout checks below are meaningless'
        }

        It 'the per-file evaluator counts add up to the catalog' {
            ($script:EvalCounts.Values | Measure-Object -Sum).Sum | Should -Be $script:ControlCount -Because 'every catalog EvaluatorFunction is defined in exactly one Evaluators/ file; otherwise the per-file counts below are meaningless'
        }

        It 'the Evaluators listing names every evaluator file, only real files, with each file''s control count' {
            $start = [array]::FindIndex([object[]]$script:Layout, [Predicate[object]]{ param($x) $x.Text -match '^Evaluators/' })
            $start | Should -BeGreaterOrEqual 0 -Because 'the architecture block lists Evaluators/'
            $listed = @{}
            $problems = for ($i = $start + 1; $i -lt $script:Layout.Count -and $script:Layout[$i].Text -match '^\s+\S'; $i++) {
                $row = $script:Layout[$i]
                $m = [regex]::Match($row.Text, '^\s+(Test-TP[\w-]*\.ps1)(?:\s+(\d+)\s+(controls?)\b)?')
                if (-not $m.Success) { continue }
                $name = $m.Groups[1].Value
                $listed[$name] = $true
                if (-not $script:EvalCounts.ContainsKey($name)) { "README.md:$($row.N): $name is not a file in Evaluators/"; continue }
                $expected = $script:EvalCounts[$name]
                if ($m.Groups[2].Success) {
                    $n = [int]$m.Groups[2].Value
                    if ($n -ne $expected) { "README.md:$($row.N): $name '$n $($m.Groups[3].Value)' but it judges $expected" }
                    elseif (($n -eq 1) -ne ($m.Groups[3].Value -eq 'control')) { "README.md:$($row.N): $name '$n $($m.Groups[3].Value)' (use 'control' for one, 'controls' otherwise)" }
                } elseif ($expected -ne 0) {
                    "README.md:$($row.N): $name states no count but judges $expected catalog controls"
                }
            }
            $missing = @($script:EvalCounts.Keys | Where-Object { -not $listed.ContainsKey($_) } | Sort-Object)
            @($problems) + @($missing | ForEach-Object { "Evaluators/$_ is not listed in the README architecture block" }) | Should -BeNullOrEmpty
        }

        It 'every "(N files)" in the architecture block counts the .ps1 files in that folder' {
            $parent = $null
            $problems = foreach ($row in $script:Layout) {
                $top = [regex]::Match($row.Text, '^([\w.]+)/')
                if ($top.Success) { $parent = $top.Groups[1].Value }
                $one = [regex]::Match($row.Text, '^(\s*)([\w.]+)/\s+\((\d+) files?\b')
                if ($one.Success) {
                    $rel = if ($one.Groups[1].Value) { "$parent/$($one.Groups[2].Value)" } else { $one.Groups[2].Value }
                    $dir = Join-Path $script:RepoRoot $rel
                    $actual = if (Test-Path -LiteralPath $dir -PathType Container) { @(Get-ChildItem -LiteralPath $dir -Filter '*.ps1' -File).Count } else { $null }
                    if ($actual -ne [int]$one.Groups[3].Value) { "README.md:$($row.N): $rel/ says $($one.Groups[3].Value) but holds $actual .ps1 files" }
                }
                $each = [regex]::Match($row.Text, '^\s+((?:[\w.]+/\s+)+)\((\d+) files? each\)')
                if ($each.Success) {
                    foreach ($name in [regex]::Matches($each.Groups[1].Value, '([\w.]+)/') | ForEach-Object { $_.Groups[1].Value }) {
                        $dir = Join-Path $script:RepoRoot "$parent/$name"
                        $actual = if (Test-Path -LiteralPath $dir -PathType Container) { @(Get-ChildItem -LiteralPath $dir -Filter '*.ps1' -File).Count } else { $null }
                        if ($actual -ne [int]$each.Groups[2].Value) { "README.md:$($row.N): $parent/$name/ says $($each.Groups[2].Value) each but holds $actual .ps1 files" }
                    }
                }
            }
            @($problems) | Should -BeNullOrEmpty
        }

        It 'the workflow line names every workflow file and states their count' {
            $m = [regex]::Match(($script:Layout | ForEach-Object Text) -join "`n", '(?m)^\.github/workflows/\s+(\d+) workflows:\s*(.+)$')
            $m.Success | Should -BeTrue -Because 'the architecture block lists the workflows'
            [int]$m.Groups[1].Value | Should -Be $script:Workflows.Count
            $named = @($m.Groups[2].Value -split ',\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object)
            @(Compare-Object $named $script:Workflows | ForEach-Object { "$($_.InputObject) ($(if ($_.SideIndicator -eq '<=') { 'named, no file' } else { 'file, not named' }))" }) | Should -BeNullOrEmpty
        }

        It 'the CI/CD table has one row per workflow' {
            $m = [regex]::Match($script:Readme, '(?s)\n## CI/CD\n(.*?)\n---')
            $m.Success | Should -BeTrue -Because 'the README has a CI/CD section'
            @([regex]::Matches($m.Groups[1].Value, '(?m)^\| \*\*[^*]+\*\* \|')).Count | Should -Be $script:Workflows.Count
        }
    }

    Context 'Manifest and scopes' {

        It 'CLAUDE.md, README, SECURITY and the newest CHANGELOG release state the manifest version' {
            $version = [string](Import-PowerShellDataFile -LiteralPath (Join-Path $script:RepoRoot 'TenantPosture.psd1')).ModuleVersion
            $stated = [ordered]@{
                'CLAUDE.md'    = '(?m)^\*\*Version:\*\* (\S+)'
                'README.md'    = '(?m)^\*TenantPosture v(\S+) '
                'SECURITY.md'  = '(?m)^\*TenantPosture v(\S+) '
                'CHANGELOG.md' = '(?m)^## v(\S+) \(\d{4}-\d{2}-\d{2}\)'
            }
            $wrong = foreach ($doc in $stated.Keys) {
                $found = [regex]::Match((Get-Content -LiteralPath (Join-Path $script:RepoRoot $doc) -Raw -Encoding utf8), $stated[$doc])
                if ($found.Groups[1].Value -ne $version) { "$doc states '$($found.Groups[1].Value)', the manifest $version" }
            }
            @($wrong) -join '; ' | Should -BeNullOrEmpty
        }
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
            @($script:Scopes | Where-Object { $doc -notmatch [regex]::Escape("``$_``") }) | Should -BeNullOrEmpty -Because 'every scope Connect-TPServices requests is listed'
        }

        It 'every "N scopes" in a current-state doc equals Connect-TPServices' {
            $stale = foreach ($l in $script:CountLines) {
                foreach ($m in [regex]::Matches($l.Text, $script:NumStart + '(\d+)\s+scopes\b')) {
                    if ([int]$m.Groups[1].Value -ne $script:ScopeCount) { "$($l.Where): '$($m.Value)' (live $($script:ScopeCount))" }
                }
            }
            @($stale) | Should -BeNullOrEmpty
        }
    }

    Context 'Repository visibility' {
        # The repository is public. The security self-assessments described it as a
        # private, protected repository after it went public; these hold them to what is true.
        It '<_> does not describe this repository as private' -ForEach @('docs/OPENSSF-BEST-PRACTICES.md', 'docs/SECURE-DEVELOPMENT.md') {
            $text = Get-Content -LiteralPath (Join-Path $script:RepoRoot $_) -Raw -Encoding utf8
            $text | Should -Not -Match '(?i)private (GitHub )?repo(sitory)?\b|private repo;'
        }

        It 'the OpenSSF self-assessment marks repo_public as met' {
            $text = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'docs/OPENSSF-BEST-PRACTICES.md') -Raw -Encoding utf8
            $text | Should -Match '(?m)^\| `repo_public` \|[^|]*\| ✓ \|'
        }
    }

    Context 'Test suite advertising' {

        It 'every "N Pester suites" claim equals the live suite (file) count' {
            $found = [regex]::Matches($script:Readme, '(\d+)\s+Pester suites')
            $found.Count | Should -BeGreaterThan 0 -Because 'the README should advertise the suite count somewhere'
            foreach ($m in $found) {
                [int]$m.Groups[1].Value | Should -Be $script:SuiteCount
            }
        }

        It 'every bare "N suites" claim equals the live suite (file) count' {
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
