#Requires -Version 7.0
<#
.SYNOPSIS
    TP.AssessmentPhases.Tests.ps1 — TenantPosture
    Purpose: Invoke-TPAssessment.ps1 runs the assessment as phase functions in
             Lib/ (Test-TPAssessmentPrerequisite, Import-TPReplayedRun,
             Invoke-TPConnectPhase, Invoke-TPCollectPhase, Invoke-TPEvaluatePhase,
             Invoke-TPPublishPhase). These tests pin the contract between the
             entry script and the phases: every input a phase declares is a
             variable the entry script has when it calls the phase, nothing a
             phase produces travels through script scope, and the helper that
             fills the arguments refuses a missing variable instead of binding
             nothing.
.DESCRIPTION
    The end-to-end behavior (console, every report file, exit codes) is covered
    by TP.GoldenReport.Tests.ps1 and TP.SmokeRun.Tests.ps1, which run the real
    entry script against stub modules. These tests read the source and call
    Get-TPPhaseArgument; nothing connects anywhere.
    Data keys: none. Graph scopes / cmdlets: none.
#>

BeforeAll {
    $script:Root   = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    $script:Entry  = Join-Path $script:Root 'Invoke-TPAssessment.ps1'
    $script:Phases = [ordered]@{
        'Import-TPReplayedRun'   = 'Lib/Import-TPReplayedRun.ps1'
        'Invoke-TPConnectPhase'  = 'Lib/Invoke-TPConnectPhase.ps1'
        'Invoke-TPCollectPhase'  = 'Lib/Invoke-TPCollectPhase.ps1'
        'Invoke-TPEvaluatePhase' = 'Lib/Invoke-TPEvaluatePhase.ps1'
        'Invoke-TPPublishPhase'  = 'Lib/Invoke-TPPublishPhase.ps1'
    }
    # Get-TPPhaseArgument lives with the other entry-point helpers; dot-sourced
    # here so the test needs neither the Graph nor the Exchange module.
    . (Join-Path $script:Root 'Lib' 'Initialize-TPEntryPoint.ps1')

    $script:EntryAst = [System.Management.Automation.Language.Parser]::ParseFile($script:Entry, [ref]$null, [ref]$null)
    $script:EntrySrc = Get-Content -LiteralPath $script:Entry -Raw

    # The parameters a phase function declares, other than -Result.
    function script:Get-TPTestPhaseParam {
        param([string] $Name, [string] $File)
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root $File), [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $false)
        $fn | Should -Not -BeNullOrEmpty -Because "$File must define $Name"
        @($fn.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath } | Where-Object { $_ -ne 'Result' })
    }

    # The line of the entry script's call to a phase.
    function script:Get-TPTestCallLine {
        param([string] $Name)
        $call = $script:EntryAst.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq $Name }, $true)
        $call | Should -Not -BeNullOrEmpty -Because "Invoke-TPAssessment.ps1 must call $Name"
        $call.Extent.StartLineNumber
    }
}

Describe 'Invoke-TPAssessment.ps1 runs the assessment as phase functions' {

    It 'calls every phase, in order: prerequisites, replay or connect, collect, evaluate, publish' {
        $lines = @('Test-TPAssessmentPrerequisite', 'Import-TPReplayedRun', 'Invoke-TPConnectPhase', 'Invoke-TPCollectPhase', 'Invoke-TPEvaluatePhase', 'Invoke-TPPublishPhase' |
            ForEach-Object { Get-TPTestCallLine -Name $_ })
        $lines | Should -Be ($lines | Sort-Object) -Because 'the phases run in this order'
    }

    It '<_> declares only inputs the entry script has as variables before it calls the phase' -ForEach @(
        'Import-TPReplayedRun', 'Invoke-TPConnectPhase', 'Invoke-TPCollectPhase', 'Invoke-TPEvaluatePhase', 'Invoke-TPPublishPhase'
    ) {
        $name = $_
        $callLine = Get-TPTestCallLine -Name $name
        $declared = @($script:EntryAst.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        $assignedBefore = @($script:EntryAst.FindAll({ param($n)
                $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] }, $true) |
            Where-Object { $_.Extent.StartLineNumber -lt $callLine } |
            ForEach-Object { $_.Left.VariablePath.UserPath })
        $known = @($declared + $assignedBefore)
        foreach ($p in (Get-TPTestPhaseParam -Name $name -File $script:Phases[$name])) {
            $known | Should -Contain $p -Because "$name declares -$p, so Invoke-TPAssessment.ps1 must have `$$p before the call (Get-TPPhaseArgument fills it by name)"
        }
    }

    It '<_> never assigns a script-scope variable: what it produces goes back through -Result' -ForEach @(
        'Lib/Test-TPAssessmentPrerequisite.ps1', 'Lib/Import-TPReplayedRun.ps1', 'Lib/Invoke-TPConnectPhase.ps1',
        'Lib/Invoke-TPCollectPhase.ps1', 'Lib/Invoke-TPEvaluatePhase.ps1', 'Lib/Invoke-TPPublishPhase.ps1'
    ) {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root $_), [ref]$null, [ref]$null)
        $scoped = @($ast.FindAll({ param($n)
                $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
                -not $n.Left.VariablePath.IsUnqualified -and -not $n.Left.VariablePath.IsLocal }, $true) |
            ForEach-Object { $_.Left.Extent.Text })
        $scoped | Should -BeNullOrEmpty -Because 'inside the module, $script: is the module scope: a value set there would outlive the run and never reach the entry script'
    }

    It 'the entry script no longer carries the phase code itself' {
        $script:EntrySrc | Should -Not -Match 'Invoke-TPEvaluatorSafe'
        $script:EntrySrc | Should -Not -Match 'Running collectors'
        $script:EntrySrc | Should -Not -Match 'Connect-TPServices\s+@connectParams'
        $script:EntrySrc | Should -Not -Match 'Publish-TPAssessmentHTML'
        $script:EntrySrc | Should -Not -Match 'Install-PSResource'
    }

    It 'the entry script takes the auth exit code a phase recorded before it threw' {
        $script:EntrySrc | Should -Match "if \(-not \`$script:TPFatalExitCode -and \`$run\.Contains\('FatalExitCode'\)\)"
        $connect = Get-Content -LiteralPath (Join-Path $script:Root 'Lib/Invoke-TPConnectPhase.ps1') -Raw
        ([regex]::Matches($connect, "\`$Result\['FatalExitCode'\] = 1\s+throw")).Count | Should -Be 2 -Because 'an auth failure and a tenant mismatch both exit 1'
    }

    It 'every phase function is exported from the manifest' {
        $exports = (Import-PowerShellDataFile -LiteralPath (Join-Path $script:Root 'TenantPosture.psd1')).FunctionsToExport
        foreach ($n in @('Get-TPPhaseArgument', 'Test-TPAssessmentPrerequisite') + @($script:Phases.Keys)) {
            $exports | Should -Contain $n
        }
    }
}

Describe 'Get-TPPhaseArgument' {

    BeforeAll {
        function script:Invoke-TPTestPhase {
            [CmdletBinding()]
            param([string] $TenantDomain, [switch] $Quick, $Conn, [Parameter(Mandatory)] [System.Collections.IDictionary] $Result)
        }
        function script:New-TPTestVariable { param([string] $Name, $Value) [System.Management.Automation.PSVariable]::new($Name, $Value) }
    }

    It 'takes each declared parameter from the variable of the same name, case-insensitively, and leaves out -Result' {
        $vars = @(
            (New-TPTestVariable 'tenantDomain' 'contoso.com'), (New-TPTestVariable 'Quick' ([switch]$true)),
            (New-TPTestVariable 'conn' $null), (New-TPTestVariable 'Result' 'ignored'), (New-TPTestVariable 'Unrelated' 1)
        )
        $a = Get-TPPhaseArgument -Command 'Invoke-TPTestPhase' -Variable $vars
        @($a.Keys | Sort-Object) | Should -Be @('Conn', 'Quick', 'TenantDomain')
        $a.TenantDomain | Should -Be 'contoso.com'
        $a.Quick.IsPresent | Should -BeTrue
        $a.ContainsKey('Conn') | Should -BeTrue -Because 'a variable that holds $null is still passed: the phase sees $null, as the inline code did'
        $null -eq $a.Conn | Should -BeTrue
    }

    It 'throws, naming the parameter, when the caller has no variable for it' {
        $vars = @((New-TPTestVariable 'TenantDomain' 'contoso.com'), (New-TPTestVariable 'Quick' $false))
        { Get-TPPhaseArgument -Command 'Invoke-TPTestPhase' -Variable $vars } | Should -Throw '*declares -Conn*'
    }

    It 'passes -Verbose on only when the caller ran with it' {
        $base = @((New-TPTestVariable 'TenantDomain' ''), (New-TPTestVariable 'Quick' $false), (New-TPTestVariable 'Conn' $null))
        (Get-TPPhaseArgument -Command 'Invoke-TPTestPhase' -Variable ($base + (New-TPTestVariable 'VerbosePreference' 'SilentlyContinue'))).ContainsKey('Verbose') | Should -BeFalse
        (Get-TPPhaseArgument -Command 'Invoke-TPTestPhase' -Variable ($base + (New-TPTestVariable 'VerbosePreference' 'Continue'))).Verbose | Should -BeTrue
    }
}
