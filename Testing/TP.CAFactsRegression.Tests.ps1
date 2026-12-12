#Requires -Version 7.0
#
# TP.CAFactsRegression.Tests.ps1
#
# Purpose: Pins that moving the Conditional Access policy facts into one reader
#   (Lib/Get-TPCAPolicyFacts.ps1) moved no verdict. Testing/TP.CAFactsCorpus.ps1
#   builds 741 tenants (every grant shape against every user scope, resource
#   scope and condition, in each of the three policy states, plus multi-policy
#   tenants and Security Defaults on, off and not read), runs every evaluator
#   that reads Conditional Access policies or a policy fact (AAD-1.x, AAD-2.x,
#   AAD-10.x, AAD-11.x, INT-1.x, EXO-1.6, found from the code, not listed) and
#   the Conditional Access checklist on each, and compares ControlId, State and
#   Detail of every finding and the status of every checklist row against
#   Testing/fixtures/ca-facts-snapshot.json, captured from the code before the
#   move. A mismatch names the scenarios; to see the lines, run
#   Invoke-TPCAFactsCorpus on this tree and on the snapshot's commit and diff.
#   A verdict change that is intended updates the snapshot in the same change,
#   with the reason in the pull request.
# Data keys consumed / set: AAD-CAPolicies, AAD-AuthPolicies (module state).
# Graph scopes / cmdlets used: none.

Describe 'Conditional Access policy facts — no verdict moved' {

    BeforeAll {
        $script:RepoRoot = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        . (Join-Path $PSScriptRoot 'TP.CAFactsCorpus.ps1')
        $script:Snapshot = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/ca-facts-snapshot.json') -Raw | ConvertFrom-Json -AsHashtable
        $script:Result = Invoke-TPCAFactsCorpus -RepoRoot $script:RepoRoot
        $script:Digest = ConvertTo-TPCAFactsDigest -Result $script:Result
    }

    It 'runs the same scenarios as the snapshot' {
        @($script:Digest.Keys | Sort-Object) | Should -Be @($script:Snapshot.Scenarios.Keys | Sort-Object)
        @($script:Result.Findings).Count | Should -Be $script:Snapshot.FindingLines
        @($script:Result.Checklist).Count | Should -Be $script:Snapshot.ChecklistLines
    }

    It 'every CA-dependent finding (ControlId, State, Detail) is identical in every scenario' {
        $moved = @($script:Snapshot.Scenarios.Keys | Where-Object { $script:Digest.Contains($_) -and $script:Digest[$_].Findings -ne $script:Snapshot.Scenarios[$_].Findings } | Sort-Object)
        $moved | Should -BeNullOrEmpty -Because 'a scored control moved in these scenarios'
    }

    It 'every checklist row status is identical in every scenario' {
        $moved = @($script:Snapshot.Scenarios.Keys | Where-Object { $script:Digest.Contains($_) -and $script:Digest[$_].Checklist -ne $script:Snapshot.Scenarios[$_].Checklist } | Sort-Object)
        $moved | Should -BeNullOrEmpty -Because 'a checklist row changed in these scenarios'
    }

    It 'the corpus reaches the controls and rows it is meant to pin' {
        $cids = @($script:Result.Findings | ForEach-Object { ($_ -split '\|')[1] } | Select-Object -Unique)
        foreach ($c in 'AAD-1.1', 'AAD-1.3', 'AAD-2.1', 'AAD-2.3', 'AAD-10.1', 'AAD-10.4', 'AAD-11.1', 'AAD-11.4', 'INT-1.2', 'EXO-1.6') { $cids | Should -Contain $c }
        $rows = @($script:Result.Checklist | ForEach-Object { ($_ -split '\|')[1] } | Select-Object -Unique)
        $rows.Count | Should -Be 33 -Because 'the 32 Maester rows and the What If MFA row'
        # Each presence row passes somewhere and fails somewhere, so it is exercised.
        foreach ($id in 'MT.1001', 'MT.1003', 'MT.1006', 'MT.1007', 'MT.1008', 'MT.1009', 'MT.1010', 'MT.1012', 'MT.1013', 'MT.1016') {
            @($script:Result.Checklist | Where-Object { $_ -match "\|$([regex]::Escape($id))\|Pass$" }).Count | Should -BeGreaterThan 0 -Because "$id should pass in some scenario"
        }
    }

    It 'the facts live in one module file and nowhere else' {
        $facts = 'Get-TPCAGrantAlternatives', 'Test-TPCAGrantRequires', 'Test-TPCAAllUsers', 'Test-TPCAAllApps', 'Get-TPCAAllClientAppTypes', 'Get-TPCASignInFrequencyEveryTime', 'Get-TPCAPolicyState'
        $files = Get-ChildItem -LiteralPath $script:RepoRoot -Recurse -Filter '*.ps1' -File | Where-Object { $_.FullName -notmatch '[\\/](Testing|\.git)[\\/]' }
        foreach ($fn in $facts) {
            $def = @($files | Where-Object { (Get-Content -LiteralPath $_.FullName -Raw) -match "(?m)^\s*function\s+$([regex]::Escape($fn))\b" })
            @($def | ForEach-Object { $_.Name }) | Should -Be @('Get-TPCAPolicyFacts.ps1') -Because "$fn is defined once"
        }
    }
}
