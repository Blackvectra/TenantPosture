#Requires -Version 7.6
#
# Invoke-TPPostEvaluation.ps1
# TenantPosture
#
# Runs the passes that adjust findings after the evaluators, in their one order.
#
# Sets:     nothing new; rewrites findings in module state, or in -Findings when given
# Consumes: findings; Config/baseline-exceptions/<tenant>.psd1 (EmergencyAccess);
#           AAD-Inventory raw data (license gating); module coverage (the
#           "not available in this Microsoft cloud" notes)
# Cmdlets:  none against any tenant
#
# Why this exists. The live run and the -FromResults republish both run the same
# passes after evaluation, and each copy used to be written out in the entry
# point with its order stated only in comments. The order is the rule:
#
#   1. Third-party EDR declaration     (Set-TPThirdPartyEdr)
#   2. Third-party awareness declaration (Set-TPThirdPartyAwareness)
#   3. Approved emergency-access exclusions (Set-TPEmergencyAccessApproval)
#   4. License gating                  (Set-TPLicenseGating)
#   5. Not available in this Microsoft cloud (Set-TPCloudUnavailableNote)
#   6. Selection filter, live partial run only (Select-TPSelectedFindings)
#
# 1 and 2 come before 4 so a client with a declared product is not pitched the
# Microsoft license for checks the product covers. 3 comes before 4 because it
# unwraps a license-gated finding and gating then runs again over the result.
# 5 changes no verdict: it starts the detail of a not-assessed finding whose
# service the run's cloud does not read with that cloud's sentence, after
# every pass that can rewrite a detail, so the sentence is the first thing read.
# 6 comes last so a shared evaluator's unselected findings are dropped after
# every step that can change a verdict. Both paths call this function, so the
# order lives here once. It writes nothing to the host: it returns the counts
# and the sentences the caller prints.

function Invoke-TPPostEvaluation {
    <#
    .SYNOPSIS
        Applies the post-evaluation passes in their required order and returns
        what each one did.
    .PARAMETER Findings
        The findings to adjust. Omit to adjust the findings in module state (a
        live run). A -FromResults republish passes the loaded findings.
    .PARAMETER ThirdPartyEDR
        Declared non-Microsoft EDR product; empty means none declared.
    .PARAMETER ThirdPartyAwareness
        Declared phishing-simulation product; empty means none declared.
    .PARAMETER TenantDomain
        The CONNECTED tenant's domain, which names the approval record.
    .PARAMETER SelectedControlIds
        The controls a partial run selected. Omit for a full run. Applies only
        to findings in module state; a republish of a partial file is already
        filtered.
    .OUTPUTS
        An ordered dictionary: EdrCount, AwarenessCount, EmergencyAccessCount,
        LicenseGatedCount, CloudUnavailableCount, SelectionDropped (string[]) and Messages (string[],
        one sentence per pass that changed something, in pass order).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [object[]] $Findings,
        [AllowEmptyString()] [string] $ThirdPartyEDR = '',
        [AllowEmptyString()] [string] $ThirdPartyAwareness = '',
        [AllowEmptyString()] [string] $TenantDomain = '',
        [AllowEmptyCollection()] [string[]] $SelectedControlIds
    )

    # Each pass is given the same target the caller chose: the list it passed,
    # or module state. Splatting keeps that choice in one place.
    $target = @{}
    if ($PSBoundParameters.ContainsKey('Findings')) { $target['Findings'] = $Findings }

    $result = [ordered]@{
        EdrCount             = 0
        AwarenessCount       = 0
        EmergencyAccessCount = 0
        LicenseGatedCount    = 0
        CloudUnavailableCount = 0
        SelectionDropped     = [string[]]@()
        Messages             = [string[]]@()
    }
    $messages = [System.Collections.Generic.List[string]]::new()

    if ($ThirdPartyEDR) {
        $result.EdrCount = [int](Set-TPThirdPartyEdr -Product $ThirdPartyEDR @target)
        $messages.Add("$($result.EdrCount) Defender endpoint check(s) reported as covered by $ThirdPartyEDR (declared, not verified; not scored)")
    }
    if ($ThirdPartyAwareness) {
        $result.AwarenessCount = [int](Set-TPThirdPartyAwareness -Product $ThirdPartyAwareness @target)
        $messages.Add("$($result.AwarenessCount) phishing-simulation check(s) reported as run on $ThirdPartyAwareness (declared, not verified; not scored)")
    }

    $result.EmergencyAccessCount = [int](Set-TPEmergencyAccessApproval -TenantDomain $TenantDomain @target)
    if ($result.EmergencyAccessCount -gt 0) {
        $messages.Add("$($result.EmergencyAccessCount) Conditional Access finding(s) carry approved emergency-access exceptions (named in the finding; the exclusion stays visible)")
    }

    $result.LicenseGatedCount = [int](Set-TPLicenseGating @target)
    if ($result.LicenseGatedCount -gt 0) {
        $messages.Add("$($result.LicenseGatedCount) control(s) need a license this tenant does not hold — listed as upgrade opportunities, not scored")
    }
    $result.CloudUnavailableCount = [int](Set-TPCloudUnavailableNote @target)
    if ($result.CloudUnavailableCount -gt 0) {
        $messages.Add("$($result.CloudUnavailableCount) finding(s) read a service this tool does not read in this run's Microsoft cloud — each says so, not assessed, not scored")
    }

    if ($PSBoundParameters.ContainsKey('SelectedControlIds') -and -not $PSBoundParameters.ContainsKey('Findings')) {
        $dropped = [string[]]@(Select-TPSelectedFindings -SelectedControlIds @($SelectedControlIds))
        $result.SelectionDropped = $dropped
        if ($dropped.Count -gt 0) {
            $messages.Add("$($dropped.Count) control(s) evaluated alongside the selection by a shared evaluator were not selected; their findings are dropped, not scored: $($dropped -join ', ')")
        }
    }

    $result.Messages = [string[]]$messages.ToArray()
    return $result
}
