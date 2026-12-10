#Requires -Version 7.0
#
# Get-TPSectionNotRunReasonCode.ps1
#
# Purpose: The closed set of reasons a collector records when it deliberately
#   leaves a section NotRun, so a reader (and the AI payload, which may send
#   only closed-set values) can tell "the prerequisite read failed" from "the
#   prerequisite read was not run" from "there was nothing to read" from "a cap
#   stopped it" from "this sign-in cannot make the read" without guessing.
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
        PrerequisiteFailed: the read this section depends on ran and did not
                            succeed (its raw-data key has Success false).
        PrerequisiteNotRun: the read this section depends on was not run in
                            this assessment (its raw-data key is absent: a
                            -Skip flag, an app-only run or a control selection
                            that left it out).
        NoInput:            there was nothing to read (an empty input list).
        CapReached:         a per-run cap stopped the read before this section.
        SignInMode:         the read needs a sign-in mode this run did not use
                            (Defender for Endpoint needs an app-only or
                            managed-identity sign-in; an interactive run
                            signs in as a user).
        A collector recording either Prerequisite code names the raw-data key
        it waited on in Data.SectionPrerequisite.<Section>.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @('PrerequisiteFailed', 'PrerequisiteNotRun', 'NoInput', 'CapReached', 'SignInMode')
}
