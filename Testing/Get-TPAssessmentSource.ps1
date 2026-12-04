#Requires -Version 7.6
<#
.SYNOPSIS
    Get-TPAssessmentSource.ps1 — TenantPosture (test helper, not a suite)
    Purpose: Returns the text of an assessment run in the order it executes:
             Invoke-TPAssessment.ps1 with each phase call replaced by the body of
             the phase function it calls (Lib/Test-TPAssessmentPrerequisite.ps1,
             Lib/Import-TPReplayedRun.ps1, Lib/Invoke-TP*Phase.ps1).
.DESCRIPTION
    Suites that pin how the run is wired ("the entry point computes the view
    after license gating", "the collector runs before the evaluators") read this
    instead of the entry script alone, so a regular expression or an IndexOf
    comparison still sees the code where it runs. Reads files only.
    Data keys: none. Graph scopes / cmdlets: none.
.PARAMETER Root
    The repository root.
.EXAMPLE
    $src = & (Join-Path $root 'Testing' 'Get-TPAssessmentSource.ps1') -Root $root
#>
[CmdletBinding()]
[OutputType([string])]
param([Parameter(Mandatory)] [string] $Root)

Set-StrictMode -Version Latest
$entryPath = Join-Path $Root 'Invoke-TPAssessment.ps1'
$text = Get-Content -LiteralPath $entryPath -Raw -Encoding utf8
$ast  = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)

$phaseFiles = [ordered]@{
    'Test-TPAssessmentPrerequisite' = 'Test-TPAssessmentPrerequisite.ps1'
    'Import-TPReplayedRun'          = 'Import-TPReplayedRun.ps1'
    'Invoke-TPConnectPhase'         = 'Invoke-TPConnectPhase.ps1'
    'Invoke-TPCollectPhase'         = 'Invoke-TPCollectPhase.ps1'
    'Invoke-TPEvaluatePhase'        = 'Invoke-TPEvaluatePhase.ps1'
    'Invoke-TPPublishPhase'         = 'Invoke-TPPublishPhase.ps1'
}

# Each call, from the last to the first so earlier offsets stay valid.
$calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $phaseFiles.Contains([string]$n.GetCommandName()) }, $true) |
    Sort-Object { $_.Extent.StartOffset } -Descending)
foreach ($call in $calls) {
    $name = $call.GetCommandName()
    $file = Join-Path $Root 'Lib' $phaseFiles[$name]
    $fileAst = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
    $fn = $fileAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $false)
    if (-not $fn) { throw "Get-TPAssessmentSource: $file does not define $name." }
    $text = $text.Substring(0, $call.Extent.StartOffset) + $fn.Body.Extent.Text + $text.Substring($call.Extent.EndOffset)
}
$text
