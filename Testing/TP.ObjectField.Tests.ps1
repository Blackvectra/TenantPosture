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
