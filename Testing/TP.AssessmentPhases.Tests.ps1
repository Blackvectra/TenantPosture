#Requires -Version 7.0
<#
    TP.AssessmentPhases.Tests.ps1
    Purpose: Invoke-TPAssessment.ps1 runs an assessment as four phase functions
             (connect, collect, evaluate, publish), each a function of what it is given. A phase
             that read a variable from the script around it would hide what it depends
             on and break silently when that variable moved; a parameter a call site
             did not pass would run with its default. Both are pinned here by reading
             the script, which nothing runs. The behavior of the phases is pinned by the
             suites that run the real entry point (SmokeRun, ControlSelection,
             GoldenReport, ManagedIdentity, OutputFolderProbe).
    Data keys: none.  Cmdlets: none.
#>

BeforeDiscovery {
    $script:PhaseNames = @('Invoke-TPConnectPhase', 'Invoke-TPCollectPhase', 'Invoke-TPEvaluatePhase', 'Invoke-TPPublishPhase')
}

Describe 'Assessment phases' {
    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        $script:EntryPath = Join-Path $script:Root 'Invoke-TPAssessment.ps1'
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:EntryPath, [ref]$null, [ref]$null)
        $script:Phases = @{}
        foreach ($f in $script:Ast.EndBlock.Statements) {
            if ($f -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $f.Name -like 'Invoke-TP*Phase') { $script:Phases[$f.Name] = $f }
        }
        $script:Calls = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
        # Variables PowerShell itself provides; a phase may read them.
        $script:Automatic = @('true', 'false', 'null', '_', 'PSItem', 'args', 'PSBoundParameters', 'PSCmdlet', 'Matches', 'LASTEXITCODE')
        # A fatal sign-in failure still sets the run's exit code and throws, as it did inline.
        $script:ScriptScopeAllowed = @{ 'Invoke-TPConnectPhase' = @('script:TPFatalExitCode') }
        $script:ParamNames = {
            param($Fn)
            @($Fn.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        }
    }

    It 'defines <_> at the top level of the entry point' -ForEach $script:PhaseNames {
        $script:Phases.ContainsKey($_) | Should -BeTrue
    }

    It '<_> reads only its parameters, its own variables and automatic ones' -ForEach $script:PhaseNames {
        $fn = $script:Phases[$_]
        $declared = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($p in $fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.ParameterAst] }, $true)) { [void]$declared.Add($p.Name.VariablePath.UserPath) }
        foreach ($a in $fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
            $l = $a.Left
            while ($l -is [System.Management.Automation.Language.AttributedExpressionAst]) { $l = $l.Child }
            if ($l -is [System.Management.Automation.Language.VariableExpressionAst]) { [void]$declared.Add($l.VariablePath.UserPath) }
        }
        foreach ($s in $fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.ForEachStatementAst] }, $true)) { [void]$declared.Add($s.Variable.VariablePath.UserPath) }
        # -WarningVariable w: the collector step's captured warnings.
        foreach ($c in $fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandParameterAst] -and $n.ParameterName -in 'WarningVariable', 'ErrorVariable', 'OutVariable' }, $true)) {
            $next = $c.Parent.CommandElements[[array]::IndexOf(@($c.Parent.CommandElements), $c) + 1]
            if ($next) { [void]$declared.Add([string]$next.Value) }
        }
        $allowed = @($script:ScriptScopeAllowed[$_])
        $free = @($fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true) |
            ForEach-Object { $_.VariablePath.UserPath } | Sort-Object -Unique |
            Where-Object { $_ -notin $script:Automatic -and -not $declared.Contains($_) -and $_ -notin $allowed })
        $free | Should -BeNullOrEmpty -Because "a phase is given its inputs as parameters; these come from the script around it"
    }

    It 'the connect phase takes every -Skip flag the baseline plan reads by name' {
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $flags = @(& (Get-Module TenantPosture) { Get-TPWorkloadSkipMap } | ForEach-Object { $_.Flag })
        $flags.Count | Should -BeGreaterThan 0
        $params = & $script:ParamNames $script:Phases['Invoke-TPConnectPhase']
        @($flags | Where-Object { $_ -notin $params }) | Should -BeNullOrEmpty
    }

    It '<_> is called once, with every parameter it declares' -ForEach $script:PhaseNames {
        $name = $_
        $c = @($script:Calls | Where-Object { $_.GetCommandName() -eq $name })
        $c.Count | Should -Be 1
        $passed = @($c[0].CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object ParameterName)
        $declared = & $script:ParamNames $script:Phases[$name]
        @($declared | Where-Object { $_ -notin $passed }) | Should -BeNullOrEmpty -Because 'a parameter the call does not pass runs with its default'
        @($passed | Where-Object { $_ -notin $declared }) | Should -BeNullOrEmpty
    }

    It 'calls the phases in order, after the refused combinations; connect, collect and evaluate on a live run only' {
        $lines = foreach ($n in $script:PhaseNames) { @($script:Calls | Where-Object { $_.GetCommandName() -eq $n })[0].Extent.StartLineNumber }
        ($lines | Sort-Object) -join ',' | Should -Be ($lines -join ',')
        $conflictAt = @($script:Calls | Where-Object { $_.GetCommandName() -eq 'Get-TPRunConflict' })[0].Extent.StartLineNumber
        foreach ($n in $script:PhaseNames) {
            $script:Phases[$n].Extent.StartLineNumber | Should -BeGreaterThan $conflictAt
        }
        foreach ($n in @('Invoke-TPConnectPhase', 'Invoke-TPCollectPhase', 'Invoke-TPEvaluatePhase')) {
            $call = @($script:Calls | Where-Object { $_.GetCommandName() -eq $n })[0]
            $p = $call.Parent
            while ($p -and -not ($p -is [System.Management.Automation.Language.IfStatementAst])) { $p = $p.Parent }
            $p | Should -Not -BeNullOrEmpty
            $p.Clauses[0].Item1.Extent.Text | Should -Be '-not $skipCollection'
        }
    }

    It 'publishes on every run, -FromResults included (not inside the live-run branch)' {
        $call = @($script:Calls | Where-Object { $_.GetCommandName() -eq 'Invoke-TPPublishPhase' })[0]
        $p = $call.Parent
        while ($p) {
            if ($p -is [System.Management.Automation.Language.IfStatementAst]) { $p.Clauses[0].Item1.Extent.Text | Should -Not -Match 'skipCollection' }
            $p = $p.Parent
        }
    }
}
