#Requires -Version 7.0
#
# Get-TPEssentialEightView.ps1
# Dependencies: Get-TPObjectField, Get-TPControlWorstFindings, Get-TPControlById
#               (optional), Get-TPFrameworkDefinitions, Config/essential-eight.json,
#               Config/frameworks.json (Id EssentialEight: the eight strategies)
#
# Purpose: Builds the ASD Essential Eight view: for each of the eight mitigation
#          strategies, the maturity-level requirements some control partly
#          evidences, the controls mapped to each (with the recorded relation and
#          note) and this run's state for each control, plus the strategy's
#          coverage statement (None, Little or Partial).
#
#          The rules:
#            * The strategies are the framework entry's (Config/frameworks.json);
#              the requirements, mappings and coverage are Config/essential-eight.json.
#            * A control's state is its worst finding (Get-TPControlWorstFindings,
#              the one worst-state order). NotApplicable, or no finding at all
#              (not selected, not run), is "not assessed".
#            * The view counts satisfied, partial, gap, error and not-assessed
#              controls. It computes no percentage and never states that a tenant
#              reaches a maturity level: every mapping is partial and most
#              requirements are endpoint, server or process practices the tool
#              does not read. Get-TPEssentialEightDisclaimer is the one copy of
#              the sentence every surface prints.
#            * This is a VIEW: no findings, no score, no module state written.
#
# Inputs:  -Findings    assessment findings (shape-agnostic).
#          -Path        optional override for Config/essential-eight.json.
#
# Outputs: [ordered] hashtable - Available, Source, Disclaimer, Strategies, Summary.
#
# Consumes: findings + Config/essential-eight.json + Config/frameworks.json.
#           No Graph, no EXO, no network.
#

$script:TPEssentialEightDisclaimer = 'This view lists the Microsoft 365 configuration evidence the tool reads for each Essential Eight mitigation strategy. It does not determine a maturity level: every mapping is partial, most requirements are endpoint, server or process practices the tool does not read, and a maturity level is decided by an Essential Eight assessment of the whole environment.'

function Get-TPEssentialEightDisclaimer {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return $script:TPEssentialEightDisclaimer
}

function Get-TPEssentialEightView {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Findings = @(),
        [string] $Path
    )

    $root = Split-Path -Parent $PSScriptRoot
    if (-not $Path) { $Path = Join-Path $root 'Config' 'essential-eight.json' }
    $view = [ordered]@{
        Available  = $false
        Source     = $null
        Disclaimer = $script:TPEssentialEightDisclaimer
        Strategies = @()
        Summary    = [ordered]@{ MappedControls = 0; Satisfied = 0; Partial = 0; Gap = 0; Error = 0; NotAssessed = 0 }
    }
    if (-not (Test-Path -LiteralPath $Path)) { return $view }
    try {
        $cat = Get-Content -LiteralPath $Path -Raw -Encoding utf8 -ErrorAction Stop | ConvertFrom-Json -Depth 20 -ErrorAction Stop
    } catch {
        Write-Verbose "Essential Eight catalog unreadable: $($_.Exception.Message)"
        return $view
    }

    # The strategies come from the framework entry, the one definition.
    $fwPath = Join-Path $root 'Config' 'frameworks.json'
    $strategies = @()
    try {
        $fw = Get-Content -LiteralPath $fwPath -Raw -Encoding utf8 -ErrorAction Stop | ConvertFrom-Json -Depth 10 -ErrorAction Stop
        $e8 = @(@(Get-TPObjectField -Item $fw -Key 'frameworks' -Default @()) | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'Id' -Default '') -eq 'EssentialEight' })
        if ($e8.Count -gt 0) { $strategies = @(Get-TPObjectField -Item $e8[0] -Key 'Strategies' -Default @()) }
    } catch {
        Write-Verbose "frameworks.json unreadable: $($_.Exception.Message)"
    }
    if ($strategies.Count -eq 0) { return $view }

    $worst = Get-TPControlWorstFindings -Findings @($Findings)
    $stateOf = {
        param([string] $cid)
        if (-not $worst.Contains($cid)) { return 'NotAssessed' }
        $s = [string](Get-TPObjectField -Item $worst[$cid] -Key 'State' -Default '')
        switch ($s) {
            'Satisfied' { 'Satisfied' }
            'Partial'   { 'Partial' }
            'Gap'       { 'Gap' }
            'Error'     { 'Error' }
            default     { 'NotAssessed' }
        }
    }
    $titleOf = {
        param([string] $cid)
        if ($worst.Contains($cid)) {
            $t = [string](Get-TPObjectField -Item $worst[$cid] -Key 'Title' -Default '')
            if ($t) { return $t }
        }
        if (Get-Command Get-TPControlById -ErrorAction SilentlyContinue) {
            $c = Get-TPControlById -ControlId $cid
            if ($c) { return [string](Get-TPObjectField -Item $c -Key 'Title' -Default '') }
        }
        return ''
    }

    $requirements = @(Get-TPObjectField -Item $cat -Key 'Requirements' -Default @())
    $mappings     = @(Get-TPObjectField -Item $cat -Key 'Mappings' -Default @())
    $coverage     = Get-TPObjectField -Item $cat -Key 'Coverage' -Default $null
    $allControls  = [System.Collections.Generic.HashSet[string]]::new()

    $rows = foreach ($s in $strategies) {
        $code = [string](Get-TPObjectField -Item $s -Key 'Code' -Default '')
        $cov  = Get-TPObjectField -Item $coverage -Key $code -Default $null
        $reqRows = foreach ($r in @($requirements | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'Strategy' -Default '') -eq $code } |
                                    Sort-Object { [int](Get-TPObjectField -Item $_ -Key 'MaturityLevel' -Default 9) }, { [string](Get-TPObjectField -Item $_ -Key 'Id' -Default '') })) {
            $rid = [string](Get-TPObjectField -Item $r -Key 'Id' -Default '')
            $ctl = foreach ($m in @($mappings | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'Requirement' -Default '') -eq $rid })) {
                $cid = [string](Get-TPObjectField -Item $m -Key 'Control' -Default '')
                [ordered]@{
                    ControlId = $cid
                    Title     = (& $titleOf $cid)
                    Relation  = [string](Get-TPObjectField -Item $m -Key 'Relation' -Default '')
                    Note      = [string](Get-TPObjectField -Item $m -Key 'Note' -Default '')
                    State     = (& $stateOf $cid)
                }
            }
            [ordered]@{
                Id            = $rid
                MaturityLevel = [int](Get-TPObjectField -Item $r -Key 'MaturityLevel' -Default 0)
                Ism           = [string](Get-TPObjectField -Item $r -Key 'Ism' -Default '')
                Requirement   = [string](Get-TPObjectField -Item $r -Key 'Requirement' -Default '')
                LevelNote     = [string](Get-TPObjectField -Item $r -Key 'LevelNote' -Default '')
                Controls      = @($ctl)
            }
        }
        $reqRows = @($reqRows)
        # Distinct controls in this strategy, each counted once by its state.
        $ids = @($reqRows | ForEach-Object { $_.Controls } | ForEach-Object { $_.ControlId } | Select-Object -Unique)
        $counts = [ordered]@{ Satisfied = 0; Partial = 0; Gap = 0; Error = 0; NotAssessed = 0 }
        foreach ($cid in $ids) { $counts[(& $stateOf $cid)]++; [void]$allControls.Add($cid) }
        [ordered]@{
            Code           = $code
            Name           = [string](Get-TPObjectField -Item $s -Key 'Name' -Default '')
            CoverageLevel  = [string](Get-TPObjectField -Item $cov -Key 'Level' -Default 'None')
            CoverageNote   = [string](Get-TPObjectField -Item $cov -Key 'Note' -Default '')
            Requirements   = $reqRows
            MappedControls = $ids.Count
            Satisfied      = $counts.Satisfied
            Partial        = $counts.Partial
            Gap            = $counts.Gap
            Error          = $counts.Error
            NotAssessed    = $counts.NotAssessed
        }
    }

    $view.Available  = $true
    $view.Source     = Get-TPObjectField -Item $cat -Key 'Source' -Default $null
    $view.Strategies = @($rows)
    $view.Summary.MappedControls = $allControls.Count
    foreach ($cid in $allControls) { $view.Summary[(& $stateOf $cid)]++ }
    return $view
}
