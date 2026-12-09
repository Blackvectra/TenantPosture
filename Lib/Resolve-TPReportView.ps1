#Requires -Version 7.0
#
# Resolve-TPReportView.ps1
# TenantPosture
# Purpose: The one table of Invoke-TPAssessment.ps1 -ReportView values, and the
#          switches each value turns on.
#
# Sets:     nothing (pure lookup)
# Consumes: nothing
# Cmdlets:  none
#
# WHY
# ---
# Invoke-TPAssessment.ps1 has a switch for each optional deliverable (-NISTMatrix,
# -SSP, -HIPAA, ...). -ReportView names the same deliverables in one list
# (-ReportView NISTMatrix,SSP), so a run's reports can be chosen in one parameter.
# It is an addition: every switch is kept, a value does exactly what its switch
# does, and 'All' does exactly what -AllFiles does (which leaves out the client
# questionnaires and the monthly report, as -AllFiles always has).
#
# RULES
# -----
# * Each value is the name of the switch it turns on, so there is no second name
#   for a deliverable. 'All' is the one exception and turns on -AllFiles.
# * The entry point's [ValidateSet()] binds before any module loads, so it is a copy
#   of Get-TPReportViewName; Testing/TP.ReportView.Tests.ps1 pins the two equal and
#   checks that every value names a [switch] parameter of the entry point.
# * -Pdf (a format), -JsonOnly and -SkipReportSite (which turn reports off) are not
#   values: they are not deliverables.

# The -ReportView values, in the order the parameter help lists them.
function Get-TPReportViewName {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return [string[]]@(
        'All',
        'AccountLifecycle', 'BOD2501', 'CAChecklist', 'ChangeImpact', 'GroupHygiene', 'HIPAA',
        'ImprovementPlan', 'IntuneChecklist', 'ManualReviewQuestionnaire', 'MonthlyReport',
        'NISTMatrix', 'OnboardingReport', 'PhysicalReviewQuestionnaire', 'ProspectSnapshot',
        'SecurityReview', 'SSP', 'SSPQuestionnaire'
    )
}

# The entry-point switch names the given values turn on, each once, in table order.
# Throws on a value that is not in the table (the entry point's ValidateSet refuses it
# first; this keeps a direct caller honest).
function Resolve-TPReportView {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowEmptyCollection()] [string[]] $View
    )
    $names = Get-TPReportViewName
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @($View)) {
        if ([string]::IsNullOrWhiteSpace($v)) { continue }
        # -eq is case-insensitive, as ValidateSet is; the table's spelling is returned.
        $match = @($names | Where-Object { $_ -eq $v })
        if ($match.Count -eq 0) {
            throw "'$v' is not a -ReportView value. Valid values: $($names -join ', ')."
        }
        $switchName = if ($match[0] -eq 'All') { 'AllFiles' } else { $match[0] }
        if (-not $out.Contains($switchName)) { $out.Add($switchName) }
    }
    $order = @('AllFiles') + @($names | Where-Object { $_ -ne 'All' })
    return [string[]]@($order | Where-Object { $out.Contains($_) })
}
