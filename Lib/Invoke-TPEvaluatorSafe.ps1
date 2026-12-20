#Requires -Version 7.6
#
# Invoke-TPEvaluatorSafe.ps1
# TenantPosture
#
# Purpose: the single, testable gate every entry point uses to run one evaluator
#   so that a bug in ONE evaluator can never (a) crash the whole assessment or
#   (b) silently drop a control from the report. This is the ScubaGear-grade
#   guarantee — an assessment always emits a finding for every control it owns,
#   even if the evaluator hit an unhandled property error on partial tenant data.
#
# Behavior:
#   - If the evaluator is not loaded (its file failed to load), back-fills an
#     'Error' finding for every control it owns, as below.
#   - Runs the evaluator.
#   - If it throws, records the exception (console + JSON) AND back-fills an
#     'Error' finding for every control that evaluator owns which does not
#     already have a finding — so the control surfaces as "could not be
#     assessed" rather than vanishing. 'Error' is deliberate, not
#     'NotApplicable': it flags a defect to fix, and the maturity scorer counts
#     it separately (never as a pass or a gap).
#
# Consumes: Get-TPControlDefinitions, Get-TPFindings, Add-TPFinding,
#           Register-TPException.

function Invoke-TPEvaluatorSafe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $EvaluatorFunction
    )

    # Back-fill: no control this evaluator owns may silently vanish. Shared by
    # the not-loaded path and the throw path; it must never itself throw.
    $backFill = {
        param([string] $Detail)
        try {
            $owned = @(Get-TPControlDefinitions | Where-Object { $_.EvaluatorFunction -eq $EvaluatorFunction })
            if ($owned.Count -gt 0) {
                $already = [System.Collections.Generic.HashSet[string]]::new(
                    [string[]]@(@(Get-TPFindings) | ForEach-Object { [string]$_.ControlId }),
                    [System.StringComparer]::OrdinalIgnoreCase)
                foreach ($c in $owned) {
                    if (-not $already.Contains([string]$c.ControlId)) {
                        Add-TPFinding -ControlId $c.ControlId -State 'Error' `
                            -Category ([string]$c.Category) -Title ([string]$c.Title) -Detail $Detail
                    }
                }
            }
        } catch {
            # The safety net must never itself throw.
        }
    }

    # An evaluator the catalog names but the module did not load (its file
    # failed to dot-source; TenantPosture.psm1 registers that as a
    # ModuleLoader exception) is the same defect as one that throws: its
    # controls are Error, never absent.
    if (-not (Get-Command $EvaluatorFunction -ErrorAction SilentlyContinue)) {
        Write-Warning "Evaluator $EvaluatorFunction is not loaded"
        & $backFill "Evaluator not loaded: $EvaluatorFunction is not defined in this session, so the control could not be assessed. Check the run's ModuleLoader exceptions."
        return
    }

    try {
        & $EvaluatorFunction
    } catch {
        $errMsg = $_.Exception.Message.Split([char]10)[0]
        Write-Warning "Evaluator $EvaluatorFunction — $errMsg"
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            try { Register-TPException -Source $EvaluatorFunction -Message $errMsg } catch { }
        }
        & $backFill "Evaluator error — control could not be assessed on this tenant's data: $errMsg"
    }
}
