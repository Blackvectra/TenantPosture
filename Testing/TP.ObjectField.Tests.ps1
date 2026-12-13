#Requires -Version 7.6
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

    # -NoEnumerate replaced the AI payload's Get-TPAIFieldValue and the MCP
    # server's Get-TPMcpField, which returned a field whole: an empty or
    # one-element array stays an array (FrameworkIds of one citation became a
    # string through the pipeline). Absent and null are $null, as before.
    Context '-NoEnumerate returns a found value as stored, in every shape' {
        BeforeAll {
            function script:Shaped([string] $Kind, [System.Collections.IDictionary] $Fields) {
                switch ($Kind) {
                    'Hashtable' { $o = @{}; foreach ($k in $Fields.Keys) { $o[$k] = $Fields[$k] }; return $o }
                    'PSCustomObject' { return [pscustomobject]$Fields }
                    'GenericDictionary' { $o = [System.Collections.Generic.Dictionary[string, object]]::new(); foreach ($k in $Fields.Keys) { $o[$k] = $Fields[$k] }; return $o }
                }
            }
        }
        It 'keeps a one-element array an array (<Kind>)' -TestCases @(@{ Kind = 'Hashtable' }, @{ Kind = 'PSCustomObject' }, @{ Kind = 'GenericDictionary' }) {
            param($Kind)
            $v = Get-TPObjectField -NoEnumerate -Item (Shaped $Kind ([ordered]@{ A = @('only') })) -Key 'A'
            $v -is [array] | Should -BeTrue
            $v.Count | Should -Be 1
            $v[0] | Should -Be 'only'
        }
        It 'keeps an empty array an empty array, not $null (<Kind>)' -TestCases @(@{ Kind = 'Hashtable' }, @{ Kind = 'PSCustomObject' }, @{ Kind = 'GenericDictionary' }) {
            param($Kind)
            $v = Get-TPObjectField -NoEnumerate -Item (Shaped $Kind ([ordered]@{ A = @() })) -Key 'A'
            $null -eq $v | Should -BeFalse
            $v.Count | Should -Be 0
        }
        It 'returns a scalar, a present $null and an absent field as before (<Kind>)' -TestCases @(@{ Kind = 'Hashtable' }, @{ Kind = 'PSCustomObject' }, @{ Kind = 'GenericDictionary' }) {
            param($Kind)
            $item = Shaped $Kind ([ordered]@{ S = 'x'; N = $null })
            Get-TPObjectField -NoEnumerate -Item $item -Key 'S' | Should -Be 'x'
            $null -eq (Get-TPObjectField -NoEnumerate -Item $item -Key 'N') | Should -BeTrue
            $null -eq (Get-TPObjectField -NoEnumerate -Item $item -Key 'Missing') | Should -BeTrue
        }
        It 'returns $null for a $null item' {
            $null -eq (Get-TPObjectField -NoEnumerate -Item $null -Key 'A') | Should -BeTrue
        }
        It 'leaves the default behavior unchanged: without the switch a one-element array unrolls and an empty one reads as $null' {
            Get-TPObjectField -Item @{ A = @('only') } -Key 'A' | Should -BeExactly 'only'
            $null -eq (Get-TPObjectField -Item @{ A = @() } -Key 'A') | Should -BeTrue
        }
    }
}

# One definition of "is this field present" (CLAUDE.md principle 10):
# Test-TPFieldPresent, with its readers Get-TPObjectField and Get-TPRuleList
# (Lib/Get-TPObjectField.ps1). Production code kept private copies of the
# two-shape check (IDictionary.Contains, else PSObject.Properties[...]), so a
# fix to the shared functions (a generic Dictionary, whose Contains PowerShell
# cannot call directly) reached none of them. The copies were folded; this
# keeps new ones out.
#
# The detector parses each script and flags the smallest if statement or
# -and/-or expression in which a value is tested as IDictionary and
# .Contains( is called on that same value (directly or through an inline
# [IDictionary] cast), so a copy is caught on one line, on an if/elseif pair
# or spread over a block, with or without the PSObject.Properties[ half: the
# single-line form "$x -is [IDictionary] -and $x.Contains($k)" reads one shape
# and threw on a generic Dictionary just the same. A known site is listed below by
# file and the argument of its first Contains call (line numbers move), with
# how many times it appears and why it is not folded. The test fails on any
# site not listed, on more occurrences than listed, and on a listed site that
# no longer exists, so the list can only shrink. main's one-line guard
# ('Test-TPFieldPresent has no inline copy', below) overlaps it on the
# one-line form only.
Describe 'Field presence has one definition (Test-TPFieldPresent)' {
    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        $script:Known = @{
            "Lib/Add-TPFinding.ps1|`$segment"             = @{ Count = 1; Reason = 'Get-TPNestedProperty: the one definition of the dotted-path reader, a sibling of Get-TPObjectField (it returns the default on a failed read, which Test-TPFieldPresent does not).' }
            "Lib/Test-TPSectionCollected.ps1|`$Section"   = @{ Count = 1; Reason = 'Test-TPSectionCollected: the one definition of "this section was read" (present and not $null). Get-TPRuleList would answer it but copies the whole section list on every call, and this runs once per section per evaluator.' }
            "Lib/Get-TPAppPermissionList.ps1|`$k"         = @{ Count = 1; Reason = 'Select-TPFirstPartyServicePrincipal: both onboarding scripts (Onboard/) dot-source this file on its own, outside the module and without Lib/Get-TPObjectField.ps1. Its inputs are Graph service-principal objects.' }
            "Lib/Get-TPRemediationRoadmap.ps1|`$key"      = @{ Count = 1; Reason = 'The fallback taken only when Get-TPObjectField is not loaded (the file is dot-sourced alone); with the helper loaded, the shared reader answers.' }
            "TenantPosture.psm1|'ProfileName'"           = @{ Count = 1; Reason = 'The brand ProfileName default runs in the loader before Lib/ is dot-sourced, so Test-TPFieldPresent does not exist yet; TPBrand is the hashtable Import-PowerShellDataFile returned or the literal default.' }
            "tools/Invoke-TPTestGate.ps1|`$Name"          = @{ Count = 1; Reason = 'The test gate judges the module without loading it, so it keeps its own reader over Pester result objects.' }
        }

        # The smallest if statement or binary expression in which a value is
        # tested as IDictionary and .Contains( is called on that same value
        # (directly, or through an inline [IDictionary] cast). The PSObject
        # half is not required: the single-line form
        #   if ($x -is [IDictionary] -and $x.Contains($k)) { $x[$k] } else { $null }
        # is the same check for one shape. Requiring the same value keeps a
        # $list.Contains($y) inside a dictionary branch from being flagged.
        $script:FindCopies = {
            param([System.Management.Automation.Language.Ast] $Ast)
            $dict = '-is(not)?\s+\[(System\.Collections\.)?IDictionary\]'
            $target = {
                param([System.Management.Automation.Language.Ast] $E)
                # ([System.Collections.IDictionary]$x) is the value $x.
                while ($E -is [System.Management.Automation.Language.ParenExpressionAst]) {
                    $inner = $E.Pipeline
                    if ($inner -is [System.Management.Automation.Language.PipelineAst] -and $inner.PipelineElements.Count -eq 1 -and
                        $inner.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) {
                        $E = $inner.PipelineElements[0].Expression
                    } else { break }
                }
                if ($E -is [System.Management.Automation.Language.ConvertExpressionAst] -and $E.Type.TypeName.Name -match 'IDictionary$') { $E = $E.Child }
                return $E.Extent.Text
            }
            $match = {
                param([System.Management.Automation.Language.Ast] $N)
                $tested = @($N.FindAll({
                            param($b)
                            $b -is [System.Management.Automation.Language.BinaryExpressionAst] -and
                            $b.Operator -in @([System.Management.Automation.Language.TokenKind]::Is, [System.Management.Automation.Language.TokenKind]::IsNot) -and
                            $b.Right.Extent.Text -match '^\[(System\.Collections\.)?IDictionary\]$'
                        }, $true) | ForEach-Object { $_.Left.Extent.Text })
                if ($tested.Count -eq 0) { return $null }
                return ($N.Find({
                            param($m)
                            $m -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                            $m.Member.Extent.Text -eq 'Contains' -and @($m.Arguments).Count -eq 1 -and
                            (& $target $m.Expression) -in $tested
                        }, $true))
            }
            $cands = @(foreach ($n in $Ast.FindAll({
                            param($n)
                            ($n -is [System.Management.Automation.Language.IfStatementAst] -or
                                $n -is [System.Management.Automation.Language.BinaryExpressionAst]) -and
                            $n.Extent.Text -match $dict -and
                            $n.Extent.Text -match '\.Contains\('
                        }, $true)) {
                    $call = & $match $n
                    if ($call) { [pscustomobject]@{ Node = $n; Call = $call } }
                })
            foreach ($c in $cands) {
                $inner = @($cands | Where-Object {
                        -not [object]::ReferenceEquals($_.Node, $c.Node) -and
                        $_.Node.Extent.StartOffset -ge $c.Node.Extent.StartOffset -and $_.Node.Extent.EndOffset -le $c.Node.Extent.EndOffset })
                if ($inner.Count -gt 0) { continue }
                [pscustomobject]@{
                    Arg  = $c.Call.Arguments[0].Extent.Text
                    Line = $c.Node.Extent.StartLineNumber
                }
            }
        }

        # Every tracked PowerShell file outside the tests, except the one definition.
        # Tracked files only (git ls-files, as the one-line guard below reads them):
        # walking the checkout also reached ./.modules, where CONTRIBUTING.md
        # installs Pester, and Pester's own single-line dictionary form failed the
        # scan wherever the folder is not hidden (Windows).
        $script:Found = @{}
        $script:ParseErrors = [System.Collections.Generic.List[string]]::new()
        $script:LsFilesExit = $null
        $files = @(& git -C $script:Root ls-files -- '*.ps1' '*.psm1' 2>$null |
            Where-Object { $_ -notmatch '^Testing/' })
        $script:LsFilesExit = $LASTEXITCODE
        $script:FileCount = $files.Count
        foreach ($rel in $files) {
            if ($rel -eq 'Lib/Get-TPObjectField.ps1') { continue }
            $full = Join-Path $script:Root $rel
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($full, [ref]$tokens, [ref]$errors)
            if (@($errors).Count -gt 0) { $script:ParseErrors.Add($rel) }
            foreach ($hit in @(& $script:FindCopies $ast)) {
                $key = "$rel|$($hit.Arg)"
                if (-not $script:Found.ContainsKey($key)) { $script:Found[$key] = [System.Collections.Generic.List[int]]::new() }
                $script:Found[$key].Add($hit.Line)
            }
        }
    }

    It 'parses the production scripts it searches (a scan of nothing would pass)' {
        $script:LsFilesExit | Should -Be 0 -Because 'the scan reads the tracked files from git ls-files'
        $script:FileCount | Should -BeGreaterThan 50
        ($script:ParseErrors -join ', ') | Should -BeNullOrEmpty
    }
    It 'no file re-implements the check outside the listed sites' {
        $new = @($script:Found.Keys | Where-Object { -not $script:Known.ContainsKey($_) } | Sort-Object |
            ForEach-Object { "$_ (line $($script:Found[$_] -join ', '))" })
        $new -join '; ' | Should -BeNullOrEmpty -Because 'a field-presence check is Test-TPFieldPresent, and a read that keeps an empty list apart from an absent field is Get-TPRuleList (Lib/Get-TPObjectField.ps1); call them instead of re-implementing them'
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
    It 'finds the copies it is meant to find: <Name>' -TestCases @(
        @{ Name = 'one line'; Code = '$p = if ($x -is [System.Collections.IDictionary]) { $x.Contains(''k'') } else { $null -ne $x.PSObject.Properties[''k''] }' }
        @{ Name = 'if/elseif pair'; Code = "if (`$x -is [System.Collections.IDictionary]) { `$h = `$x.Contains('k') }`nelseif (`$null -ne `$x) { `$h = `$null -ne `$x.PSObject.Properties['k'] }" }
        @{ Name = 'block'; Code = "if (`$x -is [System.Collections.IDictionary]) {`n    if (-not `$x.Contains('k')) { return `$null }`n    `$v = `$x['k']`n} else {`n    `$p = `$x.PSObject.Properties['k']`n    if (`$null -eq `$p) { return `$null }`n    `$v = `$p.Value`n}" }
        @{ Name = '-or across lines'; Code = "`$h = (`$x -is [System.Collections.IDictionary] -and `$x.Contains('k')) -or`n     (`$x -isnot [System.Collections.IDictionary] -and `$null -ne `$x.PSObject.Properties['k'])" }
        @{ Name = 'inside a Where-Object block'; Code = "`$u = @(`$xs | Where-Object {`n    if (`$_ -is [System.Collections.IDictionary]) { -not `$_.Contains('k') }`n    else { -not `$_.PSObject.Properties['k'] } })" }
        @{ Name = 'single line, dictionary only'; Code = "`$v = if (`$x -is [System.Collections.IDictionary] -and `$x.Contains('k')) { `$x['k'] } else { `$null }" }
        @{ Name = 'nested if, dictionary only'; Code = "if (`$x -is [System.Collections.IDictionary]) { if (`$x.Contains('k')) { return `$x['k'] } else { return `$null } }" }
        @{ Name = '-isnot guard'; Code = "if (`$doc -isnot [System.Collections.IDictionary] -or -not `$doc.Contains('k')) { return }" }
        @{ Name = 'inline cast'; Code = "if (`$x -is [System.Collections.IDictionary]) { if (([System.Collections.IDictionary]`$x).Contains('k')) { return 1 } }" }
    ) {
        param($Name, $Code)
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($Code, [ref]$null, [ref]$null)
        $hits = @(& $script:FindCopies $ast)
        $hits.Count | Should -Be 1 -Because "the $Name form is a copy"
        $hits[0].Arg | Should -Be "'k'"
    }
    It 'does not flag .Contains on another value inside a dictionary branch' {
        $code = "if (`$x -is [System.Collections.IDictionary]) { if (`$list.Contains(`$y)) { `$n = 1 } }`n`$s = 'abc'.Contains('b')"
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$null, [ref]$null)
        @(& $script:FindCopies $ast).Count | Should -Be 0
    }
    It 'does not flag a call to the shared functions' {
        $code = "if (`$x -is [System.Collections.IDictionary]) { `$n = `$x.Count }`n`$h = Test-TPFieldPresent -Item `$x -Key 'k'`n`$v = Get-TPRuleList -Item `$x -Key 'k'"
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$null, [ref]$null)
        @(& $script:FindCopies $ast).Count | Should -Be 0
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

# The raw-data lookups that called .Contains on a value tested as IDictionary
# now go through Get-TPObjectField. A generic Dictionary implements
# IDictionary.Contains only explicitly, so the old inline call threw on one.
# Get-TPChangeImpactRaw is the change-impact view's lookup into module raw
# data or a restored results file.
Describe 'Raw-data lookups read every map shape through the shared reader' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:Entry = [ordered]@{ CollectorId = 'x'; Success = $true; Data = @{} }
    }
    It 'Get-TPChangeImpactRaw reads a <Kind>' -TestCases @(
        @{ Kind = 'Hashtable' }
        @{ Kind = 'PSCustomObject' }
        @{ Kind = 'GenericDictionary' }
    ) {
        param($Kind)
        $map = switch ($Kind) {
            'Hashtable' { @{ 'AAD-CAPolicies' = $script:Entry } }
            'PSCustomObject' { [pscustomobject]@{ 'AAD-CAPolicies' = $script:Entry } }
            'GenericDictionary' { $d = [System.Collections.Generic.Dictionary[string, object]]::new(); $d['AAD-CAPolicies'] = $script:Entry; $d }
        }
        $got = & $script:Mod { param($m) Get-TPChangeImpactRaw -RawData $m -Key 'AAD-CAPolicies' } $map
        $got.CollectorId | Should -Be 'x'
        $missing = & $script:Mod { param($m) Get-TPChangeImpactRaw -RawData $m -Key 'EXO-MailboxConfig' } $map
        $null -eq $missing | Should -BeTrue -Because 'an absent key is not read, never an entry'
    }
    It 'Get-TPChangeImpactRaw returns $null for no map' {
        $null -eq (& $script:Mod { Get-TPChangeImpactRaw -RawData $null -Key 'AAD-CAPolicies' }) | Should -BeTrue
    }
}
