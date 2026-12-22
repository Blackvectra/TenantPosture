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
#   - Also adds an 'Error' finding to every control this run of the evaluator
#     wrote before it threw: a per-domain or per-policy evaluator that throws
#     on a later instance has judged those controls only part-way, and their
#     earlier passes must not stand as the verdict (the worst state, Error,
#     wins over them; a real Gap still wins over Error).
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
    # $InProgress names the controls this run of the evaluator wrote before it
    # threw: each gets an Error finding even though it already has one.
    $backFill = {
        param([string] $Detail, [string[]] $InProgress = @(), [string] $InProgressDetail = '')
        try {
            $owned = @(Get-TPControlDefinitions | Where-Object { $_.EvaluatorFunction -eq $EvaluatorFunction })
            if ($owned.Count -gt 0) {
                $already = [System.Collections.Generic.HashSet[string]]::new(
                    [string[]]@(@(Get-TPFindings) | ForEach-Object { [string]$_.ControlId }),
                    [System.StringComparer]::OrdinalIgnoreCase)
                foreach ($c in $owned) {
                    $cid = [string]$c.ControlId
                    if (-not $already.Contains($cid)) {
                        Add-TPFinding -ControlId $cid -State 'Error' `
                            -Category ([string]$c.Category) -Title ([string]$c.Title) -Detail $Detail
                    } elseif (@($InProgress) -contains $cid) {
                        Add-TPFinding -ControlId $cid -State 'Error' `
                            -Category ([string]$c.Category) -Title ([string]$c.Title) -Detail $InProgressDetail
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

    $before = try { @(Get-TPFindings).Count } catch { 0 }
    try {
        & $EvaluatorFunction
    } catch {
        $errMsg = $_.Exception.Message.Split([char]10)[0]
        Write-Warning "Evaluator $EvaluatorFunction — $errMsg"
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            try { Register-TPException -Source $EvaluatorFunction -Message $errMsg } catch { }
        }
        # Every control this run of the evaluator wrote before it threw: a
        # per-domain evaluator that writes several controls per domain and
        # throws on a later domain has judged each of them only part-way, so
        # none of their earlier passes stands as the verdict. A control it had
        # already finished is marked too, which claims less, never more.
        $inProgress = try { [string[]]@(@(@(Get-TPFindings) | Select-Object -Skip $before) | ForEach-Object { [string]$_.ControlId } | Select-Object -Unique) } catch { [string[]]@() }
        & $backFill "Evaluator error — control could not be assessed on this tenant's data: $errMsg" $inProgress `
            "Evaluator error after this control's results so far: the evaluator stopped before it finished, so these results are not a complete verdict and the control is not assessed: $errMsg"
    }
}
