#Requires -Version 7.0
#
# Get-TPSectionNotRunReasonCode.ps1
#
# Purpose: The closed set of reasons a collector records when it deliberately
#   leaves a section NotRun, so a reader (and the AI payload, which may send
#   only closed-set values) can tell "the prerequisite read failed" from "there
#   was nothing to read" from "a cap stopped it" without guessing.
#
# Sets:     nothing (pure function)
# Consumes: nothing. Collectors write one of these codes to
#           <raw>.Data.SectionNotRunReason.<Section> beside
#           <raw>.Data.SectionStatus.<Section> = 'NotRun'.
# Cmdlets:  none
#
# A section left NotRun without a code (an early abort, a collector that does
# not record one) has no reason on record: consumers report it as not recorded,
# never as one of these. TP.CollectorContract.Tests.ps1 fails on a code a
# collector writes that is not in this list, and TP.AIAnalysis.Tests.ps1 pins
# the AI payload's allowlist to it.

function Get-TPSectionNotRunReasonCode {
    <#
    .SYNOPSIS
        The reasons a section may be recorded as deliberately not run.
    .OUTPUTS
        PrerequisiteFailed: the read this section depends on did not succeed.
        NoInput:            there was nothing to read (an empty input list).
        CapReached:         a per-run cap stopped the read before this section.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @('PrerequisiteFailed', 'NoInput', 'CapReached')
}
