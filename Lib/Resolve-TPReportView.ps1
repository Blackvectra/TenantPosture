#Requires -Version 7.6
#
# Resolve-TPReportView.ps1
# TenantPosture
# Purpose: The one table of Invoke-TPAssessment.ps1 -ReportView values, the
#          switches each value turns on, and the -Preset names for the usual sets.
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
# * A preset is a name for a set of -ReportView values and nothing else. It changes
#   which documents are written, never what is collected, judged or scored, and it
#   adds to -ReportView and the switches. The -Preset ValidateSet()s (the entry point
#   and the batch runner) are copies of Get-TPReportPreset, pinned by the same suite.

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

# The presets, in menu order. Views are -ReportView values; Standard adds none.
function Get-TPReportPreset {
    [CmdletBinding()]
    param()
    @(
        [pscustomobject]@{ Name = 'Standard';   Views = [string[]]@();                                                                       Help = 'The main report only.' }
        [pscustomobject]@{ Name = 'Prospect';   Views = [string[]]@('ProspectSnapshot');                                                     Help = 'Adds the two-page prospect snapshot.' }
        [pscustomobject]@{ Name = 'Onboarding'; Views = [string[]]@('OnboardingReport', 'SecurityReview', 'ChangeImpact', 'AccountLifecycle'); Help = 'Adds the 30/60/90-day plan, the security review, change impact and account lifecycle.' }
        [pscustomobject]@{ Name = 'Compliance'; Views = [string[]]@('NISTMatrix', 'SSP', 'ImprovementPlan');                                 Help = 'Adds the NIST 800-53 matrix, the 800-171 security plan and the improvement plan.' }
    )
}

# The -ReportView values a preset stands for. Throws on a name that is not in the table.
function Resolve-TPReportPreset {
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Preset)
    $all = @(Get-TPReportPreset)
    $hit = @($all | Where-Object { $_.Name -eq $Preset })
    if ($hit.Count -eq 0) { throw "'$Preset' is not a -Preset value. Valid values: $($all.Name -join ', ')." }
    return [string[]]@($hit[0].Views)
}
