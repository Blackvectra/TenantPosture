#Requires -Version 7.0
<#
    TP.RunConflict.Tests.ps1
    Purpose: Invoke-TPAssessment.ps1 refuses every conflicting parameter combination from
             one table (Lib/Get-TPRunConflict.ps1), before anything signs in or is
             written. Every pair of mode switches is either refused or listed as
             compatible with a reason, so a new mode cannot ship unclassified (the class
             of attack surface analysis F301: a mode dispatched first silently dropped
             the other).
    Data keys: none.  Cmdlets: none.
#>

BeforeDiscovery {
    # The data-driven cases are built at discovery, before BeforeAll runs.
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'TenantPosture.psm1') -Force -ErrorAction Stop
    $tpMod = Get-Module TenantPosture
    $script:RuleCases = @(foreach ($r in @(& $tpMod { Get-TPRunConflictRule })) { foreach ($w in $r.When) { foreach ($x in $r.With) { @{ When = $w; With = $x; Label = $r.Label; Text = $r.Text } } } })
    $script:CompatibleCases = @(foreach ($p in @(& $tpMod { Get-TPRunModeCompatible })) { @{ Pair = ($p.Pair -join ' + '); A = $p.Pair[0]; B = $p.Pair[1] } })
}

Describe 'One table of refused parameter combinations' {
    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module TenantPosture
        $script:Modes = @(& $script:Mod { Get-TPRunModeSwitch })
        $script:Compatible = @(& $script:Mod { Get-TPRunModeCompatible })
        $script:Rules = @(& $script:Mod { Get-TPRunConflictRule })
        $script:EntryPath = Join-Path $script:Root 'Invoke-TPAssessment.ps1'
        $script:EntryParams = @((Get-Command -Name $script:EntryPath).Parameters.Keys)
        $script:Refuses = {
            param([string] $A, [string] $B)
            @($script:Rules | Where-Object { ($A -in $_.When -and $B -in $_.With) -or ($B -in $_.When -and $A -in $_.With) }).Count -gt 0
        }
        $script:IsCompatible = {
            param([string] $A, [string] $B)
            @($script:Compatible | Where-Object { ($A -in $_.Pair) -and ($B -in $_.Pair) }).Count -gt 0
        }
        # A value that counts as "on" for the parameter's type.
        $script:OnValue = {
            param([string] $Name)
            $t = (Get-Command -Name $script:EntryPath).Parameters[$Name].ParameterType
            if ($t -eq [switch]) { return [switch]::new($true) }
            if ($t.IsArray) { return @('X-1.1') }
            return 'value'
        }
    }

    Context 'Classification' {
        It 'every pair of mode switches is refused or listed as compatible, never both and never neither' {
            $problems = [System.Collections.Generic.List[string]]::new()
            for ($i = 0; $i -lt $script:Modes.Count; $i++) {
                for ($j = $i + 1; $j -lt $script:Modes.Count; $j++) {
                    $a = $script:Modes[$i]; $b = $script:Modes[$j]
                    $r = & $script:Refuses $a $b; $c = & $script:IsCompatible $a $b
                    if ($r -and $c) { $problems.Add("-$a with -$b is both refused and listed as compatible") }
                    if (-not $r -and -not $c) { $problems.Add("-$a with -$b is neither refused nor listed as compatible") }
                }
            }
            $problems | Should -BeNullOrEmpty
        }
        It 'every compatible pair names two mode switches and gives a reason' {
            foreach ($p in $script:Compatible) {
                @($p.Pair).Count | Should -Be 2
                foreach ($n in $p.Pair) { $n | Should -BeIn $script:Modes }
                [string]$p.Reason | Should -Not -BeNullOrEmpty
            }
        }
        It 'every name in the table is a parameter of Invoke-TPAssessment.ps1' {
            $names = @($script:Modes) + @($script:Rules | ForEach-Object { $_.When; $_.With }) | Sort-Object -Unique
            @($names | Where-Object { $_ -notin $script:EntryParams }) | Should -BeNullOrEmpty
        }
        It 'no pair is refused twice' {
            $keys = @($script:Rules | ForEach-Object { $r = $_; foreach ($w in $r.When) { foreach ($x in $r.With) { (@($w, $x) | Sort-Object) -join '+' } } })
            @($keys | Group-Object | Where-Object Count -gt 1 | ForEach-Object Name) | Should -BeNullOrEmpty
        }
    }

    Context 'Get-TPRunConflict' {
        It 'refuses -<When> with -<With>' -ForEach $script:RuleCases {
            $bound = @{ $When = (& $script:OnValue $When); $With = (& $script:OnValue $With) }
            $out = @(Get-TPRunConflict -Bound $bound)
            $out | Should -Contain "$($Label): $Text"
        }
        It 'allows <Pair>' -ForEach $script:CompatibleCases {
            @(Get-TPRunConflict -Bound @{ $A = (& $script:OnValue $A); $B = (& $script:OnValue $B) }) | Should -BeNullOrEmpty
        }
        It 'allows each mode switch alone' {
            foreach ($m in $script:Modes) { @(Get-TPRunConflict -Bound @{ $m = (& $script:OnValue $m) }) | Should -BeNullOrEmpty -Because "-$m alone" }
        }
        It 'does not count a switch bound to $false, an empty string or an empty list' {
            @(Get-TPRunConflict -Bound @{ Web = [switch]::new($false); FromResults = 'r.json' }) | Should -BeNullOrEmpty
            @(Get-TPRunConflict -Bound @{ ManagedIdentity = [switch]::new($true); AppId = '' }) | Should -BeNullOrEmpty
            @(Get-TPRunConflict -Bound @{ ControlId = @(); Quick = [switch]::new($true) }) | Should -BeNullOrEmpty
        }
        It 'reads a real $PSBoundParameters (a generic Dictionary, not a hashtable)' {
            function Get-TPTestBound { [CmdletBinding()] param([switch] $Web, [string] $FromResults, [switch] $Quick) $PSBoundParameters }
            $b = Get-TPTestBound -Web -FromResults 'r.json'
            $b | Should -Not -BeOfType [hashtable]
            @(Get-TPRunConflict -Bound $b) | Should -HaveCount 1
            @(Get-TPRunConflict -Bound (Get-TPTestBound -Quick)) | Should -BeNullOrEmpty
        }
        It 'names every conflict at once' {
            $out = @(Get-TPRunConflict -Bound @{ WhatIfConnections = [switch]::new($true); Web = [switch]::new($true); FromResults = 'r.json' })
            $out | Should -Contain "-WhatIfConnections: $(@($script:Rules | Where-Object { 'WhatIfConnections' -in $_.When -and 'Web' -in $_.With })[0].Text)"
            ($out -match '^-WhatIfConnections: -FromResults').Count | Should -Be 1
            ($out -match '^-Web: -FromResults').Count | Should -Be 1
        }
    }

    Context 'The entry point' {
        BeforeAll {
            $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:EntryPath, [ref]$null, [ref]$null)
            $script:Calls = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
        }
        It 'calls Get-TPRunConflict once, with its bound parameters (plus the switches -ReportView turns on)' {
            $c = @($script:Calls | Where-Object { $_.GetCommandName() -eq 'Get-TPRunConflict' })
            $c.Count | Should -Be 1
            $c[0].Extent.Text | Should -Match '-Bound \$conflictBound'
            $src = Get-Content -LiteralPath $script:EntryPath -Raw
            $src | Should -Match 'foreach \(\$k in @\(\$PSBoundParameters\.Keys\)\) \{ \$conflictBound\[\$k\] = \$PSBoundParameters\[\$k\] \}'
        }
        It 'refuses before any mode is dispatched, anything signs in or a control selection is resolved' {
            $at = @($script:Calls | Where-Object { $_.GetCommandName() -eq 'Get-TPRunConflict' })[0].Extent.StartLineNumber
            foreach ($n in 'Start-TPWebServer', 'Register-TPTenantApp', 'Invoke-TPDistributionListScan', 'Connect-MgGraph', 'Connect-TPServices', 'Connect-ExchangeOnline', 'Resolve-TPControlSelection', 'Read-TPRunRecord') {
                foreach ($c in @($script:Calls | Where-Object { $_.GetCommandName() -eq $n })) {
                    $c.Extent.StartLineNumber | Should -BeGreaterThan $at -Because "$n (line $($c.Extent.StartLineNumber)) must come after the conflict check (line $at)"
                }
            }
        }
        It 'keeps no second conflict list (one definition)' {
            $src = Get-Content -LiteralPath $script:EntryPath -Raw
            $src | Should -Not -Match '\$(mi|sel|wic)Conflicts\b'
            ([regex]::Matches($src, 'Text = ''-')).Count | Should -Be 0
        }
    }
}
