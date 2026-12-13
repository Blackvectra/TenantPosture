#Requires -Version 7.6
#
# TP.CurrentValue.Tests.ps1
# TenantPosture
#
# Purpose:  Hold every Add-TPFinding verdict (Satisfied / Partial / Gap) in Evaluators/ that
#           passes no -CurrentValue to a reviewed baseline, so no new evaluator can emit a
#           verdict that does not say what was observed (#297).
# Data:     none (static AST scan of source files); reads tools/currentvalue-baseline.json.
# Requires: no Graph scopes or cmdlets.
#
# A verdict with a blank current value asks the reader to take the state on trust (honesty
# principle 9). The golden report test (TP.GoldenReport.Tests.ps1, invariant 3) proves it for
# the controls the fixture exercises; this scan covers every call site. A new site fails here
# until it passes -CurrentValue; an entry nothing matches fails as stale, so the baseline
# shrinks as sites are fixed. A call that splats its parameters (@args) is not judged.
# Entries are path + function + state + count, so they survive line moves.

Describe 'Verdicts state a current value' {

    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot

        function Get-TPBlankCurrentValueSite {
            param([string]$Root)
            $sites = Get-ChildItem -LiteralPath (Join-Path $Root 'Evaluators') -Recurse -Filter '*.ps1' -File | ForEach-Object {
                $rel = [System.IO.Path]::GetRelativePath($Root, $_.FullName).Replace('\', '/')
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$null, [ref]$null)
                $calls = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Add-TPFinding' }, $true)
                foreach ($c in $calls) {
                    $names = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
                    if ($names -contains 'CurrentValue') { continue }
                    if (@($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.VariableExpressionAst] -and $_.Splatted }).Count) { continue }
                    $state = '?'
                    for ($i = 0; $i -lt $c.CommandElements.Count - 1; $i++) {
                        $e = $c.CommandElements[$i]
                        if ($e -is [System.Management.Automation.Language.CommandParameterAst] -and $e.ParameterName -eq 'State') {
                            $state = $c.CommandElements[$i + 1].Extent.Text.Trim("'", '"')
                        }
                    }
                    if ($state -in 'NotApplicable', 'Error') { continue }
                    $fn = $c.Parent
                    while ($fn -and $fn -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $fn = $fn.Parent }
                    [pscustomobject]@{ Path = $rel; Function = $(if ($fn) { $fn.Name } else { '' }); State = $state }
                }
            }
            @($sites | Group-Object Path, Function, State | ForEach-Object {
                [pscustomobject]@{ Path = $_.Group[0].Path; Function = $_.Group[0].Function; State = $_.Group[0].State; Count = $_.Count }
            })
        }

        $script:Sites = Get-TPBlankCurrentValueSite -Root $script:Root
        $script:Baseline = @((Get-Content -LiteralPath (Join-Path $script:Root 'tools/currentvalue-baseline.json') -Raw | ConvertFrom-Json).entries)
        $script:Key = { param($e) "$($e.Path)|$($e.Function)|$($e.State)" }
    }

    It 'every verdict without -CurrentValue is in the baseline' {
        $allowed = @{}; foreach ($e in $script:Baseline) { $allowed[(& $script:Key $e)] = [int]$e.Count }
        $new = @($script:Sites | Where-Object { $_.Count -gt ($allowed[(& $script:Key $_)] ?? 0) } |
            ForEach-Object { "$(& $script:Key $_) x$($_.Count)" })
        $new | Should -BeNullOrEmpty -Because 'a Satisfied, Partial or Gap finding must pass -CurrentValue stating what was observed'
    }

    It 'no baseline entry is stale' {
        $found = @{}; foreach ($s in $script:Sites) { $found[(& $script:Key $s)] = [int]$s.Count }
        $stale = @($script:Baseline | Where-Object { ($found[(& $script:Key $_)] ?? 0) -lt [int]$_.Count } |
            ForEach-Object { "$(& $script:Key $_) x$($_.Count)" })
        $stale | Should -BeNullOrEmpty -Because 'a fixed site leaves the baseline in the same change'
    }

    It 'the controls named in #297 state a current value on every verdict' {
        $fixed = 'Test-TPControlAADContinuousAccess', 'Test-TPControlAADIdentityProtection', 'Test-TPControlAADNamedLocations',
                 'Test-TPControlAADNoPermanentAdmins', 'Test-TPControlAADPasswordless', 'Test-TPControlAADUserRisk',
                 'Test-TPControlAADNoGuestInPrivRoles', 'Test-TPControlInventoryOAuthApps', 'Test-TPControlInventoryStaleGuests'
        @($script:Sites | Where-Object { $_.Function -in $fixed } | ForEach-Object { & $script:Key $_ }) | Should -BeNullOrEmpty
    }
}
