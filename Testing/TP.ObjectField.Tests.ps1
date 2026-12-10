#Requires -Version 7.0
#
# TP.ObjectField.Tests.ps1
#
# Pins behavior of Lib/Get-TPObjectField.ps1 — the shape-agnostic field
# reader extracted in v4.10.1. The helper must never throw on missing keys
# under StrictMode, must handle hashtable / ordered / PSCustomObject /
# Synchronized hashtable / null inputs uniformly, and must return the
# supplied default for any miss.

Describe 'Get-TPObjectField' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) {
            Split-Path -Parent $PSScriptRoot
        } else { (Get-Location).Path }
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPObjectField.ps1')
    }

    Context 'Hashtable inputs' {
        It 'Returns the value when the key is present' {
            $h = @{ Foo = 'bar' }
            Get-TPObjectField -Item $h -Key 'Foo' | Should -Be 'bar'
        }

        It 'Returns the default when the key is missing' {
            $h = @{ Foo = 'bar' }
            Get-TPObjectField -Item $h -Key 'Missing' -Default 'fallback' | Should -Be 'fallback'
        }

        It 'Returns $null by default when key is missing and no -Default given' {
            $h = @{ Foo = 'bar' }
            Get-TPObjectField -Item $h -Key 'Missing' | Should -BeNullOrEmpty
        }

        It 'Returns the value when it is explicitly $null (does not coalesce)' {
            $h = @{ Foo = $null }
            $v = Get-TPObjectField -Item $h -Key 'Foo' -Default 'fallback'
            $v | Should -BeNullOrEmpty
        }
    }

    Context 'OrderedDictionary inputs' {
        It 'Reads from [ordered]@{} under StrictMode' {
            $o = [ordered]@{ A = 1; B = 2 }
            Get-TPObjectField -Item $o -Key 'B' | Should -Be 2
        }
    }

    # A generic Dictionary implements IDictionary.Contains explicitly, so
    # $Item.Contains($Key) threw "Cannot find an overload for Contains": the
    # reader's catch returned the default (every field read as absent), and
    # Get-TPRuleList and Test-TPFieldPresent, which have no catch, threw.
    Context 'Generic Dictionary inputs' {
        BeforeAll {
            $script:Gd = [System.Collections.Generic.Dictionary[string, object]]::new()
            $script:Gd['A'] = 1
            $script:Gd['Rules'] = @()
            $script:Gd['Names'] = @('x', 'y')
        }
        It 'Get-TPObjectField reads a present key and returns the default for a missing one' {
            Set-StrictMode -Version Latest
            Get-TPObjectField -Item $script:Gd -Key 'A' | Should -Be 1
            Get-TPObjectField -Item $script:Gd -Key 'Missing' -Default 'd' | Should -Be 'd'
        }
        It 'Get-TPRuleList keeps an empty list distinct from an absent one' {
            $empty = Get-TPRuleList -Item $script:Gd -Key 'Rules'
            $null -eq $empty | Should -BeFalse
            @($empty).Count | Should -Be 0
            $names = Get-TPRuleList -Item $script:Gd -Key 'Names'   # assigned, as callers do
            ($names -join ',') | Should -BeExactly 'x,y'
            Get-TPRuleList -Item $script:Gd -Key 'Missing' | Should -BeNullOrEmpty
        }
        It 'Test-TPFieldPresent tells a present key from an absent one' {
            Test-TPFieldPresent -Item $script:Gd -Key 'Rules' | Should -BeTrue
            Test-TPFieldPresent -Item $script:Gd -Key 'Missing' | Should -BeFalse
        }
    }

    Context 'PSCustomObject inputs (ConvertFrom-Json shape)' {
        It 'Returns the property value when present' {
            $p = [pscustomobject]@{ Foo = 'bar' }
            Get-TPObjectField -Item $p -Key 'Foo' | Should -Be 'bar'
        }

        It 'Returns the default when the property is missing under StrictMode' {
            Set-StrictMode -Version Latest
            $p = [pscustomobject]@{ Foo = 'bar' }
            Get-TPObjectField -Item $p -Key 'Missing' -Default 'fallback' | Should -Be 'fallback'
        }

        It 'Reads from real ConvertFrom-Json output' {
            $p = '{"alpha":1,"beta":"two"}' | ConvertFrom-Json
            Get-TPObjectField -Item $p -Key 'beta' | Should -Be 'two'
        }
    }

    Context 'Synchronized hashtable inputs (module-state shape)' {
        It 'Reads from a Synchronized hashtable like $script:TPRawData' {
            $sync = [System.Collections.Hashtable]::Synchronized(@{ key1 = 'val1' })
            Get-TPObjectField -Item $sync -Key 'key1' | Should -Be 'val1'
        }
    }

    Context 'Null and edge inputs' {
        It 'Returns the default when -Item is $null' {
            Get-TPObjectField -Item $null -Key 'anything' -Default 'd' | Should -Be 'd'
        }

        It 'Does not throw under StrictMode when reading a property that does not exist' {
            Set-StrictMode -Version Latest
            $p = [pscustomobject]@{ A = 1 }
            { Get-TPObjectField -Item $p -Key 'Missing' } | Should -Not -Throw
        }
    }
}

# One definition of "is this field present" (CLAUDE.md principle 10):
# Test-TPFieldPresent. Production code kept 21 private copies of the
# two-shape check (IDictionary.Contains, else PSObject.Properties[...]),
# so a fix to the shared function (a generic Dictionary, whose Contains
# PowerShell cannot call directly) reached none of them. The copies were
# folded into Test-TPFieldPresent, or, where the value is read too, into
# Get-TPRuleList (keeps an empty list apart from an absent field) or
# Get-TPObjectField; this keeps new ones out.
#
# It flags a line that tests IDictionary and, on that line or the next,
# calls .Contains( and reads PSObject.Properties[. A site that must stay
# would be listed below by file and the argument of its Contains call
# (line numbers move), with how many times it appears and why. The test
# fails on any site not listed, on more occurrences than listed, and on a
# listed site that no longer exists, so the list can only shrink. It is
# empty: every copy found has been folded. It complements the one-line
# guard below ('Test-TPFieldPresent has no inline copy'), which does not
# see a copy split across two lines.
Describe 'Field presence has one definition (Test-TPFieldPresent)' {
    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        $script:Known = @{}
        # Every tracked PowerShell file outside the tests, except the one definition.
        $script:Found = @{}
        $files = @(Get-ChildItem -LiteralPath $script:Root -Recurse -File -Include '*.ps1', '*.psm1' |
            Where-Object { $_.FullName -notmatch '[\\/](Testing|\.git|node_modules)[\\/]' })
        foreach ($file in $files) {
            $rel = [System.IO.Path]::GetRelativePath($script:Root, $file.FullName) -replace '\\', '/'
            if ($rel -eq 'Lib/Get-TPObjectField.ps1') { continue }
            $lines = @(Get-Content -LiteralPath $file.FullName)
            for ($i = 0; $i -lt $lines.Count; $i++) {
                if ($lines[$i] -notmatch 'IDictionary') { continue }
                $w = $lines[$i] + "`n" + $(if ($i + 1 -lt $lines.Count) { $lines[$i + 1] } else { '' })
                if ($w -notmatch '\.Contains\(([^)]*)\)' ) { continue }
                $arg = $Matches[1]
                if ($w -notmatch 'PSObject\.Properties\[') { continue }
                $key = "$rel|$arg"
                if (-not $script:Found.ContainsKey($key)) { $script:Found[$key] = [System.Collections.Generic.List[int]]::new() }
                $script:Found[$key].Add($i + 1)
            }
        }
    }

    It 'no file re-implements the check outside the listed sites' {
        $new = @($script:Found.Keys | Where-Object { -not $script:Known.ContainsKey($_) } | Sort-Object |
            ForEach-Object { "$_ (line $($script:Found[$_] -join ', '))" })
        $new -join '; ' | Should -BeNullOrEmpty -Because 'a field-presence check is Test-TPFieldPresent (Lib/Get-TPObjectField.ps1); call it instead of re-implementing it'
    }
    It 'a listed site does not grow' {
        $grown = @($script:Known.Keys | Where-Object { $script:Found.ContainsKey($_) -and $script:Found[$_].Count -gt $script:Known[$_].Count } | Sort-Object |
            ForEach-Object { "$_ ($($script:Found[$_].Count) found, $($script:Known[$_].Count) listed)" })
        $grown -join '; ' | Should -BeNullOrEmpty -Because 'a new copy beside a listed one is still a new copy'
    }
    It 'every listed site still exists, so the list only shrinks' {
        $stale = @($script:Known.Keys | Where-Object { -not $script:Found.ContainsKey($_) -or $script:Found[$_].Count -lt $script:Known[$_].Count } | Sort-Object |
            ForEach-Object { "$_ ($(if ($script:Found.ContainsKey($_)) { $script:Found[$_].Count } else { 0 }) found, $($script:Known[$_].Count) listed)" })
        $stale -join '; ' | Should -BeNullOrEmpty -Because 'a folded site comes off the list (or its count goes down) in the same change'
    }
    It 'finds the copies it is meant to find' {
        # The detector itself: both forms it guards against are seen.
        $one = '$p = if ($x -is [System.Collections.IDictionary]) { $x.Contains(''k'') } else { $null -ne $x.PSObject.Properties[''k''] }'
        $two = @('if ($x -is [System.Collections.IDictionary]) { $h = $x.Contains(''k'') }', 'else { $h = $null -ne $x.PSObject.Properties[''k''] }')
        foreach ($case in @(, @($one)), @(, $two)) {
            $lines = @($case)
            $w = $lines[0] + "`n" + $(if ($lines.Count -gt 1) { $lines[1] } else { '' })
            ($lines[0] -match 'IDictionary' -and $w -match '\.Contains\(' -and $w -match 'PSObject\.Properties\[') | Should -BeTrue
        }
    }
}

# Test-TPFieldPresent is the one definition of "is this field present at all"
# (CLAUDE.md honesty principle 10). The inline form,
#   if ($x -is [System.Collections.IDictionary]) { $x.Contains($k) } else { $null -ne $x.PSObject.Properties[$k] }
# was copied into collectors, evaluators and Lib helpers; each copy called
# Contains directly, which a generic Dictionary cannot answer. This guard fails
# when a production script writes that form again on one line. A copy split
# across lines is not caught here.
Describe 'Test-TPFieldPresent has no inline copy' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        # The same pattern as: git grep -nE '<pattern>' -- '*.ps1' ':!Testing'
        $script:CopyPattern = '\.Contains\(.*PSObject\.Properties\[|PSObject\.Properties\[.*\.Contains\('
        $script:Production = @(& git -C $script:RepoRoot ls-files -- '*.ps1' 2>$null |
            Where-Object { $_ -notmatch '^Testing/' -and $_ -ne 'Lib/Get-TPObjectField.ps1' })
    }

    It 'reads the tracked production scripts (an empty list would pass on nothing)' {
        $LASTEXITCODE | Should -Be 0
        $script:Production.Count | Should -BeGreaterThan 50
        $script:Production | Should -Contain 'Lib/Test-TPHubAppCredential.ps1'
    }

    It 'matches the inline form it guards against' {
        'if ($o -is [System.Collections.IDictionary]) { $o.Contains($k) } else { $null -ne $o.PSObject.Properties[$k] }' |
            Should -Match $script:CopyPattern
        'Test-TPFieldPresent -Item $o -Key $k' | Should -Not -Match $script:CopyPattern
    }

    It 'finds no production script outside Lib/Get-TPObjectField.ps1 that re-implements it' {
        $hits = @(foreach ($rel in $script:Production) {
            Select-String -LiteralPath (Join-Path $script:RepoRoot $rel) -Pattern $script:CopyPattern |
                ForEach-Object { "${rel}:$($_.LineNumber): $($_.Line.Trim())" }
        })
        $hits | Should -BeNullOrEmpty -Because 'call Test-TPFieldPresent (Lib/Get-TPObjectField.ps1) instead of an inline IDictionary/PSObject presence check'
    }
}
