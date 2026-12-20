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
#   - Runs the evaluator.
#   - If it throws, records the exception (console + JSON) AND back-fills an
#     'Error' finding for every control that evaluator owns which does not
#     already have a finding — so the control surfaces as "could not be
#     assessed" rather than vanishing. 'Error' is deliberate, not
#     'NotApplicable': it flags a defect to fix, and the maturity scorer counts
#     it separately (never as a pass or a gap).
#   - Also adds an 'Error' finding to the control whose finding the evaluator
#     added LAST before it threw, when that control already has one: a
#     per-domain or per-policy evaluator that throws on the second instance has
#     judged only part of the control, and its first instance's pass must not
#     stand as the control's verdict (the worst state, Error, wins over it).
#
# Consumes: Get-TPControlDefinitions, Get-TPFindings, Add-TPFinding,
#           Register-TPException.

function Invoke-TPEvaluatorSafe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $EvaluatorFunction
    )

    if (-not (Get-Command $EvaluatorFunction -ErrorAction SilentlyContinue)) { return }

    $before = try { @(Get-TPFindings).Count } catch { 0 }
    try {
        & $EvaluatorFunction
    } catch {
        $errMsg = $_.Exception.Message.Split([char]10)[0]
        Write-Warning "Evaluator $EvaluatorFunction — $errMsg"
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            try { Register-TPException -Source $EvaluatorFunction -Message $errMsg } catch { }
        }

        # Back-fill: no control this evaluator owns may silently vanish.
        try {
            $owned = @(Get-TPControlDefinitions | Where-Object { $_.EvaluatorFunction -eq $EvaluatorFunction })
            if ($owned.Count -gt 0) {
                $already = [System.Collections.Generic.HashSet[string]]::new(
                    [string[]]@(@(Get-TPFindings) | ForEach-Object { [string]$_.ControlId }),
                    [System.StringComparer]::OrdinalIgnoreCase)
                # The control in progress when the evaluator threw: the one
                # whose finding this run of the evaluator added last.
                $added = @(@(Get-TPFindings) | Select-Object -Skip $before)
                $inProgress = if ($added.Count -gt 0) { [string]$added[-1].ControlId } else { '' }
                foreach ($c in $owned) {
                    $cid = [string]$c.ControlId
                    if (-not $already.Contains($cid)) {
                        Add-TPFinding -ControlId $cid -State 'Error' `
                            -Category ([string]$c.Category) -Title ([string]$c.Title) `
                            -Detail "Evaluator error — control could not be assessed on this tenant's data: $errMsg"
                    } elseif ($cid -eq $inProgress) {
                        Add-TPFinding -ControlId $cid -State 'Error' `
                            -Category ([string]$c.Category) -Title ([string]$c.Title) `
                            -Detail "Evaluator error right after this control's last result: the evaluator may have stopped before it finished this control, so its other results are not a complete verdict and the control is not assessed: $errMsg"
                    }
                }
            }
        } catch {
            # The safety net must never itself throw.
        }
    }
}
