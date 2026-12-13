#Requires -Version 7.6
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
#
# TP.CollectorContract.Tests.ps1
#
# Guards the contract between Config/controls.json, the collectors, and the
# evaluators. Existing suites check each side in isolation — the schema
# validates the JSON shape, EvaluatorWiring proves the evaluator functions
# exist — but nothing checked that the raw-data KEY a control claims to depend
# on is a key some collector actually produces.
#
# It had drifted: 64 controls (a third of the tool) declared keys such as
# 'Teams-Config', 'SharePoint-TenantSettings', 'Purview-AuditConfig' and
# 'PowerPlatform-DLP' that no collector ever set. Nothing broke at runtime
# because the evaluators call Get-TPRawData with the real key directly, so the
# metadata rotted silently and invisibly.
#
# That matters for more than tidiness: CollectorDependency is the documented
# link between a control and its data source, and anything built on it — a new
# evaluator wired from the metadata, dependency-aware skipping, coverage
# reporting — would read a key that never exists and degrade to a permanent,
# silent NotApplicable.

# Double-quoted deliberately. The apostrophe in "collectors'" closed the
# single-quoted string, so everything after it parsed as code and the whole
# file failed to parse — which Pester reports as a container failure, not as a
# test failure, and a container failure is easy to skim past in a green run.
# This suite was therefore guarding nothing.
Describe "controls.json CollectorDependency matches the collectors' actual keys" {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }

        $script:Controls = @((Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config/controls.json') -Raw -Encoding utf8 |
            ConvertFrom-Json).controls)

        # Every key any collector writes, taken from the Set-TPRawData calls
        # themselves so the test cannot drift from the implementation.
        $script:RealKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($f in Get-ChildItem (Join-Path $script:RepoRoot 'Collectors') -Filter '*.ps1' -Recurse -File) {
            foreach ($m in [regex]::Matches((Get-Content -LiteralPath $f.FullName -Raw), "Set-TPRawData\s+-Key\s+'([A-Za-z0-9\-]+)'")) {
                $null = $script:RealKeys.Add($m.Groups[1].Value)
            }
        }

        # Every key any evaluator reads.
        $script:ReadKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($f in Get-ChildItem (Join-Path $script:RepoRoot 'Evaluators') -Filter '*.ps1' -File) {
            foreach ($m in [regex]::Matches((Get-Content -LiteralPath $f.FullName -Raw), "Get-TPRawData\s+-Key\s+'([A-Za-z0-9\-]+)'")) {
                $null = $script:ReadKeys.Add($m.Groups[1].Value)
            }
        }
    }

    It 'the collectors expose a sane number of raw-data keys' {
        $script:RealKeys.Count | Should -BeGreaterThan 10 `
            -Because 'if the Set-TPRawData scan found almost nothing the checks below would pass vacuously'
    }

    It 'every CollectorDependency names a key some collector actually sets' {
        $bad = @()
        foreach ($c in $script:Controls) {
            if ([string]::IsNullOrWhiteSpace($c.CollectorDependency)) { continue }
            foreach ($key in ($c.CollectorDependency -split ',')) {
                $k = $key.Trim()
                if ($k -and -not $script:RealKeys.Contains($k)) {
                    $bad += ('{0} -> {1}' -f $c.ControlId, $k)
                }
            }
        }
        $bad -join "`n" | Should -BeNullOrEmpty `
            -Because 'a control pointing at a raw-data key no collector produces is false metadata; anything built on that link resolves to data that never arrives'
    }

    It 'every key an evaluator reads is a key some collector sets' {
        $orphans = @($script:ReadKeys | Where-Object { -not $script:RealKeys.Contains($_) } | Sort-Object)
        $orphans -join ', ' | Should -BeNullOrEmpty `
            -Because 'an evaluator reading a key no collector writes always gets $null, so its control silently never evaluates'
    }
}

# The collector envelope CLAUDE.md requires: every result a collector hands to
# Set-TPRawData carries CollectorId, CollectedAt, Success and Data. Seventeen
# collectors set neither CollectorId nor CollectedAt, so the baseline fell back
# to a finding's time for their evidence timestamp and the run diagnostics had
# no start time for them (found by the 2026-12-09 live AI run, which named it
# from the missing start offsets). Read from the code: the -Data variable of
# each Set-TPRawData call must be initialized, earlier in the same function, by
# a hashtable literal holding all four keys, with CollectorId equal to -Key.
Describe 'every collector result carries CollectorId, CollectedAt, Success and Data' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:Envelopes = [System.Collections.Generic.List[object]]::new()
        foreach ($f in Get-ChildItem (Join-Path $script:RepoRoot 'Collectors') -Filter '*.ps1' -Recurse -File) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Set-TPRawData' }, $true))
            foreach ($call in $calls) {
                $key = $null; $var = $null; $inline = $null
                $el = @($call.CommandElements)
                for ($i = 1; $i -lt $el.Count; $i++) {
                    if ($el[$i] -isnot [System.Management.Automation.Language.CommandParameterAst]) { continue }
                    $arg = if ($el[$i].Argument) { $el[$i].Argument } elseif ($i + 1 -lt $el.Count) { $el[$i + 1] } else { $null }
                    if ($el[$i].ParameterName -eq 'Key' -and $arg -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $key = $arg.Value }
                    if ($el[$i].ParameterName -eq 'Data') {
                        if ($arg -is [System.Management.Automation.Language.VariableExpressionAst]) { $var = $arg.VariablePath.UserPath }
                        elseif ($arg) { $inline = $arg.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true) }
                    }
                }
                $scope = $call.Parent
                while ($scope -and $scope -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $scope = $scope.Parent }
                if (-not $scope) { $scope = $ast }
                # The literal that initialized the variable: the last hashtable
                # assignment to it that starts before the call.
                $ht = $inline
                if ($var) {
                    $assigns = @($scope.FindAll({ param($n)
                                $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                                $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
                                $n.Left.VariablePath.UserPath -eq $var }, $true) |
                            Where-Object { $_.Extent.StartOffset -lt $call.Extent.StartOffset } |
                            Sort-Object { $_.Extent.StartOffset })
                    foreach ($a in $assigns) {
                        $h = $a.Right.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)
                        if ($h) { $ht = $h }
                    }
                }
                $names = @(); $cid = $null
                if ($ht) {
                    foreach ($pair in $ht.KeyValuePairs) {
                        $name = if ($pair.Item1 -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $pair.Item1.Value } else { $pair.Item1.Extent.Text }
                        $names += $name
                        if ($name -eq 'CollectorId') {
                            $s = $pair.Item2.Find({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true)
                            if ($s) { $cid = $s.Value }
                        }
                    }
                }
                $script:Envelopes.Add([pscustomobject]@{
                        Where = ('{0}:{1}' -f $f.Name, $call.Extent.StartLineNumber)
                        Key = $key; Found = [bool]$ht; Names = $names; CollectorId = $cid
                    })
            }
        }
    }

    It 'finds the Set-TPRawData calls (the checks below are not vacuous)' {
        $script:Envelopes.Count | Should -BeGreaterThan 20
    }

    It 'every result is initialized by a hashtable literal the test can read' {
        @($script:Envelopes | Where-Object { -not $_.Found } | ForEach-Object Where) -join ', ' | Should -BeNullOrEmpty `
            -Because 'a result built some other way cannot be checked for its envelope; initialize it with a literal'
    }

    It 'every result carries <_>' -ForEach @('CollectorId', 'CollectedAt', 'Success', 'Data') {
        $field = $_
        @($script:Envelopes | Where-Object { $_.Found -and $_.Names -notcontains $field } | ForEach-Object Where) -join ', ' | Should -BeNullOrEmpty `
            -Because "CLAUDE.md: every collector initializes its result with CollectorId, CollectedAt, Success = false and Data"
    }

    It 'CollectorId names the raw-data key the result is stored under' {
        @($script:Envelopes | Where-Object { $_.Key -and $_.CollectorId -and $_.CollectorId -ne $_.Key } |
                ForEach-Object { '{0} ({1} under {2})' -f $_.Where, $_.CollectorId, $_.Key }) -join ', ' | Should -BeNullOrEmpty
    }
}

# A section's state is one of a closed set (Lib/Get-TPSectionStatusName.ps1):
# Collected, Truncated, Failed or NotRun. A reader accepts a recorded state only
# from that set, so a collector that wrote another would have it read as
# unknown. The scan reads the single-line forms (a member assignment and an
# [ordered] initializer on one line), which is where the collectors write them.
Describe 'Section states come from the one closed set' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPSectionStatusName.ps1')
        $script:States = @(Get-TPSectionStatusName)
        $script:WrittenStates = [System.Collections.Generic.List[object]]::new()
        foreach ($f in Get-ChildItem (Join-Path $script:RepoRoot 'Collectors') -Filter '*.ps1' -Recurse -File) {
            $n = 0
            foreach ($line in (Get-Content -LiteralPath $f.FullName)) {
                $n++
                if ($line -notmatch 'SectionStatus' -or $line -match '^\s*#') { continue }
                foreach ($m in [regex]::Matches($line, "SectionStatus(?:\.[A-Za-z]\w*|\[[^\]]+\])\s*=\s*'([^']*)'")) {
                    $script:WrittenStates.Add([pscustomobject]@{ Where = "$($f.Name):$n"; State = $m.Groups[1].Value })
                }
                foreach ($b in [regex]::Matches($line, "SectionStatus\s*=\s*\[ordered\]@\{([^}]*)\}")) {
                    foreach ($m in [regex]::Matches($b.Groups[1].Value, "[A-Za-z]\w*\s*=\s*'([^']*)'")) {
                        $script:WrittenStates.Add([pscustomobject]@{ Where = "$($f.Name):$n"; State = $m.Groups[1].Value })
                    }
                }
            }
        }
    }

    It 'the collectors record section states (the check below is not vacuous)' {
        $script:WrittenStates.Count | Should -BeGreaterOrEqual 100
        @($script:WrittenStates | ForEach-Object State | Sort-Object -Unique) | Should -Contain 'Truncated'
    }

    It 'every state a collector records is in Get-TPSectionStatusName' {
        @($script:WrittenStates | Where-Object { $_.State -cnotin $script:States } | ForEach-Object { "$($_.Where) '$($_.State)'" }) -join ', ' | Should -BeNullOrEmpty
    }
}

# A section a collector deliberately leaves NotRun carries a reason from one
# closed set (Lib/Get-TPSectionNotRunReasonCode.ps1). The AI payload may send
# only closed-set values, so a code outside the set would be dropped there and
# read as "not recorded".
Describe 'NotRun reason codes come from the one closed set' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPSectionNotRunReasonCode.ps1')
        $script:Codes = @(Get-TPSectionNotRunReasonCode)
        $script:Written = [System.Collections.Generic.List[object]]::new()
        foreach ($f in Get-ChildItem (Join-Path $script:RepoRoot 'Collectors') -Filter '*.ps1' -Recurse -File) {
            $n = 0
            foreach ($line in (Get-Content -LiteralPath $f.FullName)) {
                $n++
                if ($line -notmatch 'SectionNotRunReason' -or $line -match '^\s*#') { continue }
                foreach ($m in [regex]::Matches($line, "=\s*'([^']*)'")) {
                    $script:Written.Add([pscustomobject]@{ Where = "$($f.Name):$n"; Code = $m.Groups[1].Value })
                }
            }
        }
    }

    It 'the collectors write reason codes (the check below is not vacuous)' {
        $script:Written.Count | Should -BeGreaterOrEqual 5
    }

    It 'every code a collector writes is in Get-TPSectionNotRunReasonCode' {
        @($script:Written | Where-Object { $_.Code -cnotin $script:Codes } | ForEach-Object { "$($_.Where) '$($_.Code)'" }) -join ', ' | Should -BeNullOrEmpty
    }

    It 'a collector that writes PrerequisiteFailed or PrerequisiteNotRun names the raw-data key it waited on, and that key is one a collector sets' {
        # The AI payload sends the key (Data.SectionPrerequisite) only when it is
        # one the tool knows; a reason without it leaves the model to guess.
        # The key is read from either form a collector writes: a literal
        # [ordered]@{ Section = 'Key' } or SectionPrerequisite[$section] = 'Key'.
        $setKeys = @(Get-ChildItem (Join-Path $script:RepoRoot 'Collectors') -Filter '*.ps1' -Recurse -File |
            Select-String -Pattern "Set-TPRawData -Key '([^']+)'" -AllMatches | ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $files = @($script:Written | Where-Object Code -cin @('PrerequisiteFailed', 'PrerequisiteNotRun') | ForEach-Object { ($_.Where -split ':')[0] } | Sort-Object -Unique)
        $files.Count | Should -BeGreaterOrEqual 4
        foreach ($name in $files) {
            $src = Get-Content -Raw -LiteralPath (Get-ChildItem (Join-Path $script:RepoRoot 'Collectors') -Filter $name -Recurse -File)[0].FullName
            $named = @(
                [regex]::Matches($src, "SectionPrerequisite'?\]?\s*=\s*\[ordered\]@\{\s*\w+\s*=\s*'([^']+)'")
                [regex]::Matches($src, "SectionPrerequisite\[[^\]]+\]\s*=\s*'([^']+)'")
            ) | ForEach-Object { $_.Groups[1].Value }
            $named.Count | Should -BeGreaterThan 0 -Because "$name writes a Prerequisite reason code"
            foreach ($k in $named) { $k | Should -BeIn $setKeys -Because "$name names $k" }
        }
    }
}
