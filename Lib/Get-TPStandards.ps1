#Requires -Version 7.6
#
# Get-TPStandards.ps1
#
# Purpose: Read the operator-approved standards (Config/tp-standards.json, plus the
#          DMARC reporting address from the active profile) and
#          emit findings for controls whose expected state has several components.
#          A list holds only values the owner approved: the tool does not invent
#          NRG's standard. An empty list (PriorityUsers is one, deliberately)
#          means the component that needs it is reported as not assessed,
#          never as a pass.
#
# Data consumed: none.  Graph scopes / cmdlets: none (parsing only).

function Get-TPStandards {
    <#
    .SYNOPSIS
        Returns the approved lists from Config/tp-standards.json as string arrays
        (DmarcReportingAddresses, CommonAttachmentFileTypes, PriorityUsers,
        RequiredConditionalAccessTemplates, and the two distribution-list
        standards DistributionListMaxMembers and
        DistributionListMemberJoinRestriction, CopilotStudioDormantDays for
        PPL-4.10, and CopilotReadinessBlockers for the AI readiness review, with CopilotReadinessBlockersApproval (By, On) once approved). A missing or unreadable file yields
        empty lists, which means "not approved", never "nothing required is met".
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([string] $Path)

    $std = [ordered]@{ DmarcReportingAddresses = @(); CommonAttachmentFileTypes = @(); PriorityUsers = @(); RequiredConditionalAccessTemplates = @()
                       DistributionListMaxMembers = @(); DistributionListMemberJoinRestriction = @(); CopilotStudioDormantDays = @()
                       CopilotReadinessBlockers = @(); CopilotReadinessBlockersProposed = @(); CopilotReadinessBlockersState = 'Unreadable'
                       CopilotReadinessBlockersApproval = $null }
    # An explicit -Path is the whole truth for that call; only the shared default file is
    # completed by the active profile below.
    $usingDefaultFile = -not $Path
    if (-not $Path) { $Path = Join-Path (Split-Path -Parent $PSScriptRoot) 'Config' 'tp-standards.json' }
    if (-not (Test-Path -LiteralPath $Path)) { return $std }
    try {
        $j = Get-Content -LiteralPath $Path -Raw -Encoding utf8 | ConvertFrom-Json -Depth 10
    } catch { return $std }
    $std.CopilotReadinessBlockersState = 'NotConfigured'
    foreach ($k in @($std.Keys)) {
        $node = Get-TPObjectField -Item $j -Key $k -Default $null
        if ($null -eq $node) { continue }
        $vals = Get-TPObjectField -Item $node -Key 'Values' -Default $null
        $std[$k] = @(@($vals) | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { ([string]$_).Trim() })
    }
    # The Copilot gate list counts as approved only with a recorded approval (ApprovedBy and
    # a valid ApprovedDate on its node), like the Intune baselines. A populated list without
    # one is a proposal: it is kept as CopilotReadinessBlockersProposed and never gates.
    if (@($std.CopilotReadinessBlockers).Count -gt 0) {
        $gNode = Get-TPObjectField -Item $j -Key 'CopilotReadinessBlockers' -Default $null
        $by = [string](Get-TPObjectField -Item $gNode -Key 'ApprovedBy' -Default '')
        $on = [string](Get-TPObjectField -Item $gNode -Key 'ApprovedDate' -Default '')
        $d = [datetime]::MinValue
        # A real date no later than today: an approval dated in the future has not happened.
        $dateOk = [datetime]::TryParseExact($on.Trim(), 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$d) -and
            $d.Date -le [datetime]::UtcNow.Date
        if ([string]::IsNullOrWhiteSpace($by) -or -not $dateOk) {
            $std.CopilotReadinessBlockersProposed = @($std.CopilotReadinessBlockers)
            $std.CopilotReadinessBlockers = @()
            $std.CopilotReadinessBlockersState = 'Proposed'
        } else {
            $std.CopilotReadinessBlockersState = 'Approved'
            # Who approved the list and when, for the AI readiness review's evidence line.
            $std.CopilotReadinessBlockersApproval = [ordered]@{ By = $by.Trim(); On = $d.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) }
        }
    }
    # The DMARC reporting address is the practice's own, so the active profile
    # (DmarcReportingAddresses in Config/branding.psd1 or Config/profiles/
    # <name>.psd1) supplies it when it names one; the shared file ships none.
    $brand = if (Get-Variable -Name TPBrand -Scope Script -ErrorAction SilentlyContinue) { $script:TPBrand } else { $null }
    if ($brand -and $usingDefaultFile) {
        $fromProfile = @(@(Get-TPObjectField -Item $brand -Key 'DmarcReportingAddresses' -Default @()) |
            Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { ([string]$_).Trim() })
        if ($fromProfile.Count -gt 0) { $std.DmarcReportingAddresses = $fromProfile }
    }
    return $std
}

function Add-TPExpectedStateFinding {
    <#
    .SYNOPSIS
        Emits one finding for a control whose expected state has several components.
        An established shortfall is always reported (Gap, or Partial when something
        else was also met); otherwise a component that could not be established
        leaves the control not assessed (NotApplicable) with the verified components
        kept in the Detail; Satisfied only when every component is supported.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ControlId,
        [Parameter(Mandatory)] $Control,
        [AllowNull()] $FrameworkIds,
        [AllowNull()] [string[]] $Verified,
        [AllowNull()] [string[]] $Shortfalls,
        [AllowNull()] [string[]] $NotEstablished,
        [string] $CurrentValue,
        [string] $RequiredValue,
        [AllowNull()] [object[]] $AffectedObjects,
        [string] $Instance,
        [string] $TitleSuffix,
        [ValidateSet('Auto', 'Gap')] [string] $ShortfallState = 'Auto',
        # A related setting another control owns. Shown first in the Detail so the reader sees it, but it
        # never enters the verdict (it is not a Verified, Shortfall or Not assessed component).
        [string] $Context
    )
    $v = @($Verified | Where-Object { $_ }); $s = @($Shortfalls | Where-Object { $_ }); $n = @($NotEstablished | Where-Object { $_ })
    $parts = @()
    if ($Context) { $parts += "Related (judged under another control, not part of this verdict): $Context" }
    if ($v.Count) { $parts += "Verified: $($v -join ' ')" }
    if ($s.Count) { $parts += "Shortfall: $($s -join ' ')" }
    if ($n.Count) { $parts += "Not assessed: $($n -join ' ')" }
    $p = @{
        ControlId = $ControlId; Category = $Control.Category; Title = "$($Control.Title)$TitleSuffix"; FrameworkIds = $FrameworkIds; Detail = ($parts -join ' ').Trim()
    }
    if ($CurrentValue)  { $p.CurrentValue  = $CurrentValue }
    if ($RequiredValue) { $p.RequiredValue = $RequiredValue }
    if ($Instance)      { $p.Instance = $Instance }
    $ao = @($AffectedObjects | Where-Object { $null -ne $_ })
    # When the objects are shared Conditional Access exclusions (each carrying the
    # shortfall sentence it produced), every OTHER shortfall is recorded beside them
    # as a structured entry, so the emergency-access approval pass can see that an
    # approved exclusion is not the only reason the control is Partial.
    $exclusionSentences = @($ao | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Sentence' -Default '') } | Where-Object { $_ })
    if ($exclusionSentences.Count -gt 0) {
        foreach ($x in $s) { if ($x -notin $exclusionSentences) { $ao += [ordered]@{ Shortfall = [string]$x } } }
        # A component that could not be established is a blocker too: an approval
        # must never turn an incomplete assessment into a pass.
        foreach ($x in $n) { $ao += [ordered]@{ NotEstablished = [string]$x } }
    }
    if ($ao.Count) { $p.AffectedObjects = @($ao) }
    # Literal -State values on purpose: Get-TPControlAutomationAudit derives what a verdict
    # helper can emit from its own Add-TPFinding calls.
    if ($s.Count) {
        if ($v.Count -and $ShortfallState -eq 'Auto') {
            Add-TPFinding @p -State 'Partial' -Severity 'Medium' -Remediation $Control.Remediation
        } else {
            Add-TPFinding @p -State 'Gap' -Severity $Control.Severity -Remediation $Control.Remediation
        }
    } elseif ($n.Count) {
        Add-TPFinding @p -State 'NotApplicable'
    } else {
        Add-TPFinding @p -State 'Satisfied' -Severity 'Informational'
    }
}
