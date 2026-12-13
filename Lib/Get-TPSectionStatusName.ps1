#Requires -Version 7.6
#
# Get-TPSectionStatusName.ps1
#
# Purpose: The closed set of states a collector records for one section of its
#   raw data (<raw>.Data.SectionStatus.<Section>), so every reader that accepts
#   a recorded state checks it against one list (honesty principle 10) and
#   reads any other value as unknown, never as one of these (principle 2).
#
# Sets:     nothing (pure function)
# Consumes: nothing. Collectors write one of these states per section;
#           Get-TPSectionCoverageStatus (Lib/Add-TPFinding.ps1) says what each
#           means for coverage, and Get-TPSectionNotRunReasonCode why a section
#           was left NotRun.
# Cmdlets:  none
#
# TP.CollectorContract.Tests.ps1 fails on a state a collector writes that is
# not in this list.

function Get-TPSectionStatusName {
    <#
    .SYNOPSIS
        The states a collector may record for one section of its raw data.
    .OUTPUTS
        Collected: the section was read in full.
        Truncated: the section was read up to a cap; what it holds is a lower
                   bound.
        Failed:    the read ran and did not complete.
        NotRun:    the read never ran (its reason, when recorded, is one of
                   Get-TPSectionNotRunReasonCode).
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @('Collected', 'Truncated', 'Failed', 'NotRun')
}
