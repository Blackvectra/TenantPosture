#Requires -Version 7.0
#
# Get-TPFindingAdjustment.ps1
# TenantPosture
#
# Reads what the post-evaluation passes did to a finding, in one place.
#
# Sets:     nothing
# Consumes: a finding (or its State and Detail)
# Cmdlets:  none
#
# Why this exists. The passes that run after the evaluators (Lib/Invoke-TPPostEvaluation.ps1)
# record what they did in the finding's Detail: license gating wraps the evaluator's result
# ("... surfaced as a licensing upgrade opportunity ... Result before the license check:
# <State> — <detail>"), the declarations and the emergency-access approval put their marker
# first. A dozen readers then matched that prose, each with its own regex: some on
# 'upgrade opportunity', some on the full marker, one without the single-line flag, so a
# multi-line evaluator detail could be read as gated by one module and not by another. Every
# reader now asks this function, so the sentence and the reading of it change together.
#
# The Detail stays the record (a results file, the HTML report and the MCP server carry it,
# and replayed older files hold nothing else); this is the one parser of it. It reports
# facts, not a single category: each caller keeps its own precedence between them.
#
# An adjustment is a post-evaluation pass that rewrites a finding. It is not the baseline's
# Disposition (Normal / ApprovedException), which sits beside the observed state and never
# changes it. The emergency-access approval is an adjustment and does change the verdict
# (owner's decision 2026-10-15); a baseline exception is a disposition and does not. The
# selection filter is not an adjustment: it removes findings, it does not rewrite them.

function Get-TPLicenseGatedDetail {
    <#
    .SYNOPSIS
        The license-gating part of Get-TPFindingAdjustment: whether a Detail
        carries the license marker and, when license gating wrapped it, the
        evaluator's state and detail before the check.
    .DESCRIPTION
        The one parser of the gating wrapper; Get-TPFindingAdjustment returns
        its three fields unchanged. It reads no marker defined in another Lib
        file, so Invoke-TPAIAnalysis.ps1, which dot-sources a few Lib files
        without importing the module, can call it through
        Test-TPSecurityDefaultsVerdictDetail. Never throws.
    .OUTPUTS
        An ordered dictionary with LicenseGated, GatedState and GatedDetail,
        as Get-TPFindingAdjustment documents them.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Position = 0)] [AllowNull()] [AllowEmptyString()] [string] $Detail)

    $result = [ordered]@{ LicenseGated = $false; GatedState = $null; GatedDetail = $null }
    if ([string]::IsNullOrEmpty($Detail)) { return $result }
    # License gating (Set-TPLicenseGating) and the evaluators that gate themselves both
    # write the same marker; only gating adds the "Result before" wrapper. Single-line
    # mode, so an evaluator detail that spans lines is still read whole.
    if ($Detail -match 'upgrade opportunity') {
        $result.LicenseGated = $true
        if ($Detail -match '(?s)Result before the license check: (\w+)(?: — (.*))?$') {
            $result.GatedState  = $Matches[1]
            $result.GatedDetail = $(if ($Matches.Count -gt 2 -and $Matches[2]) { $Matches[2] } else { '' })
        }
    }
    return $result
}

function Get-TPFindingAdjustment {
    <#
    .SYNOPSIS
        Says which post-evaluation pass shaped a finding and, for license gating, what the
        evaluator's own result was.
    .PARAMETER Finding
        A finding (hashtable or object). Its State and Detail are read.
    .PARAMETER Detail
        The Detail text alone, for a caller that holds only the text.
    .PARAMETER State
        The State, when -Detail is given.
    .OUTPUTS
        An ordered dictionary:
          LicenseGated            the Detail carries the license marker ('upgrade opportunity'),
                                  written by license gating or by an evaluator that gates itself
          GatedState              the evaluator's state before license gating, or $null when the
                                  Detail does not carry license gating's "Result before" wrapper
          GatedDetail             the evaluator's detail before license gating ('' when it had
                                  none), or $null with GatedState
          ThirdPartyEdr           the Detail starts with the third-party EDR declaration's marker
          ThirdPartyAwareness     the Detail starts with the awareness declaration's marker
          EmergencyAccessApproved the finding is Satisfied and starts with the approval's marker
    #>
    [CmdletBinding(DefaultParameterSetName = 'Finding')]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(ParameterSetName = 'Finding', Position = 0)] [AllowNull()] $Finding,
        [Parameter(ParameterSetName = 'Text', Mandatory)] [AllowNull()] [AllowEmptyString()] [string] $Detail,
        [Parameter(ParameterSetName = 'Text')] [AllowNull()] [AllowEmptyString()] [string] $State = ''
    )

    if ($PSCmdlet.ParameterSetName -eq 'Finding') {
        $Detail = [string](Get-TPObjectField -Item $Finding -Key 'Detail' -Default '')
        $State  = [string](Get-TPObjectField -Item $Finding -Key 'State' -Default '')
    }
    if ($null -eq $Detail) { $Detail = '' }

    $result = [ordered]@{
        LicenseGated            = $false
        GatedState              = $null
        GatedDetail             = $null
        ThirdPartyEdr           = $false
        ThirdPartyAwareness     = $false
        EmergencyAccessApproved = $false
    }
    if ($Detail.Length -eq 0) { return $result }

    $gating = Get-TPLicenseGatedDetail -Detail $Detail
    $result.LicenseGated = $gating.LicenseGated
    $result.GatedState   = $gating.GatedState
    $result.GatedDetail  = $gating.GatedDetail

    $edr       = $script:TPThirdPartyEdrMarker
    $awareness = $script:TPThirdPartyAwarenessMarker
    $approval  = $script:TPEmergencyAccessMarker
    if ($edr -and $Detail.StartsWith($edr, [System.StringComparison]::Ordinal))             { $result.ThirdPartyEdr = $true }
    if ($awareness -and $Detail.StartsWith($awareness, [System.StringComparison]::Ordinal)) { $result.ThirdPartyAwareness = $true }
    if ($approval -and $State -eq 'Satisfied' -and $Detail.StartsWith($approval, [System.StringComparison]::Ordinal)) {
        $result.EmergencyAccessApproved = $true
    }
    return $result
}
