#Requires -Version 7.0
#
# TP.BoolDefault.Tests.ps1
# TenantPosture
#
# Purpose:  Hold every field read in Collectors/ and Evaluators/ that defaults to a boolean
#           (-Default $false / -Default $true) to a reviewed baseline.
# Data:     none (static scan of source files); reads tools/bool-default-baseline.json.
# Requires: no Graph scopes or cmdlets.
#
# A read that defaults to a boolean turns "Graph did not return the field" into a value, and
# when that value is the passing one the control reports Satisfied on evidence it never saw
# (honesty principle 2; PR 276 fixed AuditDisabled-shaped reads in the AAD collectors). A new
# read fails here until it is changed to -Default $null and judged only when it -is [bool], or
# is added to the baseline with a reason (for example, the default is the failing value). An
# entry nothing matches fails as stale, so the baseline shrinks as the reads are fixed.
# Entries are path + the flagged line with whitespace collapsed + count, as in
# tools/injection-baseline.json, so they survive line moves.


Describe 'Boolean field defaults' {

    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        $script:Pattern = '-Default\s+\$(true|false)\b'

        function Get-TPBoolDefaultHit {
            param([string]$Root, [string]$Pattern)
            $hits = foreach ($dir in 'Collectors', 'Evaluators') {
                Get-ChildItem -LiteralPath (Join-Path $Root $dir) -Recurse -Filter '*.ps1' -File | ForEach-Object {
                    $rel = [System.IO.Path]::GetRelativePath($Root, $_.FullName).Replace('\', '/')
                    foreach ($line in [System.IO.File]::ReadAllLines($_.FullName)) {
                        if ($line -match $Pattern) { [pscustomobject]@{ Path = $rel; Text = ($line.Trim() -replace '\s+', ' ') } }
                    }
                }
            }
            @($hits | Group-Object Path, Text | ForEach-Object {
                [pscustomobject]@{ Path = $_.Group[0].Path; Text = $_.Group[0].Text; Count = $_.Count }
            })
        }

        $script:Hits = Get-TPBoolDefaultHit -Root $script:Root -Pattern $script:Pattern
        $script:Baseline = @((Get-Content -LiteralPath (Join-Path $script:Root 'tools' 'bool-default-baseline.json') -Raw | ConvertFrom-Json).entries)
        $script:Key = { param($e) '{0}|{1}' -f $e.Path, $e.Text }
    }

    It 'the scan finds the reads it is meant to find (guards against a broken pattern)' {
        $script:Hits.Count | Should -BeGreaterThan 0
    }

    It 'every baseline entry carries a reason' {
        @($script:Baseline | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.Reason) }) | Should -BeNullOrEmpty
    }

    It 'no boolean-defaulted read outside the reviewed baseline' {
        $allowed = @{}
        foreach ($e in $script:Baseline) { $allowed[(& $script:Key $e)] = [int]$e.Count }
        $new = foreach ($h in $script:Hits) {
            $k = & $script:Key $h
            if (-not $allowed.ContainsKey($k) -or $h.Count -gt $allowed[$k]) { "$($h.Path): $($h.Text) (x$($h.Count))" }
        }
        @($new) | Should -BeNullOrEmpty -Because 'read the field with -Default $null and judge it only when it -is [bool], or add it to tools/bool-default-baseline.json with a reason'
    }

    It 'no stale baseline entry' {
        $found = @{}
        foreach ($h in $script:Hits) { $found[(& $script:Key $h)] = $h.Count }
        $stale = foreach ($e in $script:Baseline) {
            $k = & $script:Key $e
            if (-not $found.ContainsKey($k) -or $found[$k] -lt [int]$e.Count) { "$($e.Path): $($e.Text)" }
        }
        @($stale) | Should -BeNullOrEmpty -Because 'remove or lower the entry when the read is fixed'
    }
}
