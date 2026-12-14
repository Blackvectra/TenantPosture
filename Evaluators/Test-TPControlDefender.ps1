#Requires -Version 7.6
#
# Test-TPControlDefender.ps1  (v4.5.5)
# Evaluates Defender for Office 365 controls.
# SCORING ONLY — no API calls.
#
# NIST SP 800-53: SI-3, SI-4, SI-8
# MITRE ATT&CK:   T1566, T1204.002
#

# ── Policies in force ────────────────────────────────────────────────────────
# Exchange Online applies ONE policy per recipient, by Microsoft's documented
# order of precedence: the Strict preset, then the Standard preset, then
# custom policies by rule Priority (lowest number first), then the default /
# Built-in protection policy. A preset is on when its protection-policy RULE
# is enabled. Evaluating the default policy alone reported its settings for
# recipients a preset or custom policy governs, and evaluating "any policy"
# counted a custom policy whose rule is off. This returns the set that can
# actually apply: a tier drops out only when an enabled rule above it provably
# covers every accepted domain with no exceptions; when scopes cannot be
# compared, the lower policy is kept (it may still apply to someone).
# Whether a preset is on is known per kind: EOP when the preset rules were
# read, ATP (Defender for Office 365) only when its rules were read too
# (PresetRules.ATPRead); unknown keeps the preset policy in force.
# Whether the Defender for Office 365 preset rules (Get-ATPProtectionPolicyRule)
# were read. ATPRead is absent from older results: a result without it that holds
# Defender rules evidently read them; one that holds none cannot say.
function Test-TPPresetATPRulesRead {
    [CmdletBinding()] param([AllowNull()] $PresetRules)
    if (-not $PresetRules) { return $false }
    $raw = Get-TPObjectField -Item $PresetRules -Key 'ATPRead' -Default $null
    if ($null -ne $raw) { return ($raw -eq $true) }
    return (@(Get-TPObjectField -Item $PresetRules -Key 'ATP' -Default @()).Count -gt 0)
}

# Who a protection rule's recipient conditions reach, before its exclusions: the one definition
# Get-TPInForcePolicies and DEF-2.1 share. -Preset marks a Standard or Strict preset rule
# (Get-EOPProtectionPolicyRule / Get-ATPProtectionPolicyRule). Microsoft documents that when all of a
# preset rule's conditions and exceptions are empty "there are no recipient conditions or exceptions"
# (Learn, "Preset security policies in EOP and Microsoft Defender for Office 365"), so it applies to
# everyone. A custom rule must have a condition ("At least one condition is required in custom
# policies", Learn, "Anti-phishing policies in Microsoft 365"), so an empty one is never read as
# everyone. Several rules (a preset's EOP and Defender rules) are judged together, most restrictive
# view first. Kind:
#   Named          SentTo or SentToMemberOf names recipients or groups
#   Everyone       a preset rule with no recipient condition, on a result that carries the exclusion
#                  fields (an older result cannot tell an empty field from one that was not read)
#   NoConditions   no recipient condition, and Everyone does not apply
#   AcceptedUnread names domains, but the tenant's accepted domains were not read
#   MissingDomains names domains but not every accepted domain (Missing lists them)
#   AllDomains     names every accepted domain
function Get-TPRuleRecipientScope {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Rules,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $AcceptedDomains,
        [switch] $Preset
    )
    $set = @($Rules | Where-Object { $null -ne $_ })
    $named = @($set | Where-Object {
        @(Get-TPObjectField -Item $_ -Key 'SentTo' -Default @() | Where-Object { $_ }).Count -gt 0 -or
        @(Get-TPObjectField -Item $_ -Key 'SentToMemberOf' -Default @() | Where-Object { $_ }).Count -gt 0 })
    if ($named.Count -gt 0) { return [pscustomobject]@{ Kind = 'Named'; Missing = @() } }
    $doms = @($set | ForEach-Object { @(Get-TPObjectField -Item $_ -Key 'RecipientDomainIs' -Default @()) } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
    if ($doms.Count -eq 0) {
        $shaped = $set.Count -gt 0 -and @($set | Where-Object { Test-TPFieldPresent -Item $_ -Key 'ExceptIfSentToMemberOf' }).Count -eq $set.Count
        return [pscustomobject]@{ Kind = $(if ($Preset -and $shaped) { 'Everyone' } else { 'NoConditions' }); Missing = @() }
    }
    $accepted = @(@($AcceptedDomains) | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { $_ })
    if ($accepted.Count -eq 0) { return [pscustomobject]@{ Kind = 'AcceptedUnread'; Missing = @() } }
    $missing = @($accepted | Where-Object { $_ -notin $doms })
    if ($missing.Count -gt 0) { return [pscustomobject]@{ Kind = 'MissingDomains'; Missing = $missing } }
    return [pscustomobject]@{ Kind = 'AllDomains'; Missing = @() }
}

function Get-TPInForcePolicies {
    [CmdletBinding()]
    param(
        [AllowNull()] [object[]] $Policies,
        [AllowNull()] $Rules,
        [Parameter(Mandatory)] [string] $RulePolicyKey,
        [Parameter(Mandatory)] [ValidateSet('EOP','ATP')] [string] $PresetKind,
        # The tenant's accepted domains, when the caller holds them itself (the -DistributionListsOnly run has no
        # EXO-MailboxConfig). Omitted: read from EXO-MailboxConfig, as before.
        [AllowNull()] [string[]] $AcceptedDomains = $null,
        # Receives every policy that is not in force, each as { Policy; Reason; By; ByPreset }, so a finding
        # can say why a policy it names applies to nobody. Reason:
        #   RuleDisabled  rules name it, and none of them is Enabled
        #   NoRule        no rule names it, and it cannot be the default
        #   PresetOff     its Standard or Strict preset's rule of this kind (PresetKind) is not Enabled
        #   Shadowed      a policy ahead of it covers every recipient: By names that policy, and ByPreset is
        #                 'Strict' or 'Standard' when it is a preset ('' for a custom policy)
        [ref] $NotInForce
    )
    $def = Get-TPRawData -Key 'Defender-Policies'
    $pr  = Get-TPNestedProperty -Object $def -Path 'Data.PresetRules' -Default $null
    $prKnown = [bool](Get-TPObjectField -Item $pr -Key 'Available' -Default $false)
    if ($prKnown -and $PresetKind -eq 'ATP') {
        # The ATP rules are read separately and can fail (no Defender for Office
        # 365, or the cmdlet hidden): an empty list then is unread, not "off".
        $prKnown = Test-TPPresetATPRulesRead -PresetRules $pr
    }
    $presetRules = @(if ($prKnown) { @(Get-TPObjectField -Item $pr -Key $PresetKind -Default @()) })
    $presetOn = @{ Standard = $false; Strict = $false }
    foreach ($r in $presetRules) {
        $n = [string](Get-TPObjectField -Item $r -Key 'Name' -Default '')
        $on = [string](Get-TPObjectField -Item $r -Key 'State' -Default '') -eq 'Enabled'
        if ($n -match 'Strict') { $presetOn.Strict = $presetOn.Strict -or $on } elseif ($n -match 'Standard') { $presetOn.Standard = $presetOn.Standard -or $on }
    }
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    $accepted = @()
    if ($null -ne $AcceptedDomains) {
        $accepted = @($AcceptedDomains | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { $_ })
    } elseif ($exo -and (Test-TPSectionCollected $exo 'AcceptedDomains')) {
        $accepted = @(@(Get-TPNestedProperty -Object $exo -Path 'Data.AcceptedDomains' -Default @()) | ForEach-Object { ([string](Get-TPObjectField -Item $_ -Key 'DomainName' -Default '')).ToLowerInvariant() } | Where-Object { $_ })
    }
    # An enabled rule with no exclusions whose conditions reach everyone: one naming every accepted
    # domain, or a preset rule with no recipient condition (Get-TPRuleRecipientScope).
    $coversAll = {
        param($r, [bool] $IsPreset)
        if ([string](Get-TPObjectField -Item $r -Key 'State' -Default '') -ne 'Enabled') { return $false }
        if ((Get-TPObjectField -Item $r -Key 'HasExceptions' -Default $true) -ne $false) { return $false }
        return ((Get-TPRuleRecipientScope -Rules @($r) -AcceptedDomains $accepted -Preset:$IsPreset).Kind -in @('Everyone', 'AllDomains'))
    }

    $presetTier = @{ Strict = [System.Collections.Generic.List[object]]::new(); Standard = [System.Collections.Generic.List[object]]::new() }
    $custom   = [System.Collections.Generic.List[object]]::new()   # @{ Policy; Priorities (enabled rules; $null = unknown) }
    $fallback = [System.Collections.Generic.List[object]]::new()
    $presetCovers = @{ Strict = $false; Standard = $false }
    $coverPriority = $null    # lowest Priority of an enabled custom rule that covers everyone
    $coverName     = ''       # the custom policy that rule applies
    $coverNames    = [System.Collections.Generic.List[string]]::new()   # every custom policy whose enabled rule covers everyone
    $customCovers  = $false
    $leftOut = [System.Collections.Generic.List[object]]::new()       # what -NotInForce receives
    $leaveOut = { param($p, [string] $Reason, [string] $By = '', [string] $ByPreset = '')
        $leftOut.Add([pscustomobject]@{ Policy = $p; Reason = $Reason; By = $By; ByPreset = $ByPreset }) }
    # Microsoft documents no default Safe Links or Safe Attachments policy (the Built-in
    # protection policy plays that part) and their cmdlets return no IsDefault. Every other
    # kind has a default policy, so there an IsDefault that was not read leaves open that a
    # policy no rule names is the default, which applies to everyone no other policy covers.
    # Exchange keeps exactly one default policy per kind, so once a policy is read as the
    # default, a policy whose IsDefault was not read is not it.
    $kindHasDefault = $RulePolicyKey -notin @('SafeAttachmentPolicy', 'SafeLinksPolicy') -and
        @(@($Policies | Where-Object { $null -ne $_ }) | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $null)) -eq $true }).Count -eq 0
    foreach ($p in @($Policies | Where-Object { $null -ne $_ })) {
        $name = [string](Get-TPObjectField -Item $p -Key 'Name' -Default '')
        $type = [string](Get-TPObjectField -Item $p -Key 'RecommendedPolicyType' -Default '')
        $isDefault = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $p -Key 'IsDefault' -Default $null)
        if ($isDefault -eq $true -or
            (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $p -Key 'IsBuiltInProtection' -Default $null)) -eq $true -or $name -eq 'Built-In Protection Policy') {
            $fallback.Add($p); continue
        }
        $preset = if ($type -in @('Standard','Strict')) { $type } elseif ($name -match '^(Standard|Strict) Preset Security Policy') { $Matches[1] } else { '' }
        if ($preset) {
            if (-not $prKnown -or $presetOn[$preset]) {
                $presetTier[$preset].Add($p)
                foreach ($r in $presetRules) { if ([string](Get-TPObjectField -Item $r -Key 'Name' -Default '') -match $preset -and (& $coversAll $r $true)) { $presetCovers[$preset] = $true } }
            } else { & $leaveOut $p 'PresetOff' }
            continue
        }
        if ($null -eq $Rules) { $custom.Add(@{ Policy = $p; Priorities = $null }); continue }   # rules not collected: cannot tell, keep it
        $mine = @(@($Rules) | Where-Object { [string](Get-TPObjectField -Item $_ -Key $RulePolicyKey -Default '') -eq $name })
        # Named by no rule with IsDefault not read and no other policy read as the default: possibly
        # the default policy, so it is kept as the fallback (it may apply to someone), never dropped
        # as a policy that applies to nobody.
        if ($mine.Count -eq 0 -and $null -eq $isDefault -and $kindHasDefault) { $fallback.Add($p); continue }
        $on   = @($mine | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -eq 'Enabled' })
        if ($on.Count -eq 0) { & $leaveOut $p $(if ($mine.Count -gt 0) { 'RuleDisabled' } else { 'NoRule' }); continue }
        $prios = [System.Collections.Generic.List[object]]::new()
        foreach ($r in $on) {
            $n = 0
            $prio = if ([int]::TryParse([string](Get-TPObjectField -Item $r -Key 'Priority' -Default ''), [ref]$n)) { $n } else { $null }
            $prios.Add($prio)
            if (& $coversAll $r $false) {
                $customCovers = $true
                if (-not $coverNames.Contains($name)) { $coverNames.Add($name) }
                if ($null -ne $prio -and ($null -eq $coverPriority -or $prio -lt $coverPriority)) { $coverPriority = $prio; $coverName = $name }
            }
        }
        $custom.Add(@{ Policy = $p; Priorities = $prios.ToArray() })
    }

    $inForce = [System.Collections.Generic.List[object]]::new()
    # The first preset tier that covers everyone shadows every policy below it.
    $presetCover = $null
    foreach ($tier in @('Strict', 'Standard')) {
        foreach ($p in $presetTier[$tier]) {
            if ($null -ne $presetCover) { & $leaveOut $p 'Shadowed' $presetCover.By $presetCover.Tier } else { $inForce.Add($p) }
        }
        if ($null -eq $presetCover -and $presetCovers[$tier]) {
            $presetCover = @{ Tier = $tier; By = (@($presetTier[$tier] | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '') }) -join ', ') }
        }
    }
    foreach ($c in $custom) {
        if ($null -ne $presetCover) { & $leaveOut $c.Policy 'Shadowed' $presetCover.By $presetCover.Tier; continue }
        # Shadowed only when EVERY enabled rule of the policy is provably below
        # (higher Priority number than) a rule that covers everyone; an unknown
        # priority keeps it.
        $rulePriorities = $c.Priorities
        $shadowed = ($null -ne $coverPriority) -and ($null -ne $rulePriorities) -and @($rulePriorities).Count -gt 0 -and
                    (@(@($rulePriorities) | Where-Object { $null -eq $_ -or $_ -le $coverPriority }).Count -eq 0)
        if ($shadowed) { & $leaveOut $c.Policy 'Shadowed' $coverName } else { $inForce.Add($c.Policy) }
    }
    foreach ($f in $fallback) {
        if ($null -ne $presetCover) { & $leaveOut $f 'Shadowed' $presetCover.By $presetCover.Tier }
        elseif ($customCovers) { & $leaveOut $f 'Shadowed' ($coverNames -join ', ') }
        else { $inForce.Add($f) }
    }
    if ($null -ne $NotInForce) { $NotInForce.Value = $leftOut.ToArray() }
    return @($inForce)
}

# One verdict over the policies in force: Satisfied when every one passes,
# Gap when none does, Partial when some recipients are protected and some
# are not — naming the policies that fall short.
# With -Unread, Pass may also return $null: no shortfall among the settings
# read, but a setting the verdict depends on was not returned. Such a policy is
# counted neither as protected nor as falling short; Unread names the settings
# ("<policy>: <Setting> not read"). With no shortfall anywhere the control is
# then not assessed; a shortfall among read values is still the Gap or Partial.
function Add-TPPolicySetFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ControlId, [Parameter(Mandatory)] $Control, [AllowNull()] $FrameworkIds,
        [AllowNull()] [object[]] $Policies, [Parameter(Mandatory)] [scriptblock] $Pass, [Parameter(Mandatory)] [scriptblock] $Value,
        [Parameter(Mandatory)] [string] $PassDetail, [Parameter(Mandatory)] [string] $FailDetail, [Parameter(Mandatory)] [string] $RequiredValue,
        [string] $Empty = 'No policy applies to any recipient; not assessed.',
        [AllowNull()] [scriptblock] $Unread = $null
    )
    $all = @($Policies | Where-Object { $null -ne $_ })
    if ($all.Count -eq 0) {
        Add-TPFinding -ControlId $ControlId -State 'NotApplicable' -Category $Control.Category -Title $Control.Title -FrameworkIds $FrameworkIds -Detail $Empty
        return
    }
    $good = @($all | Where-Object { & $Pass $_ })
    $unk  = @($all | Where-Object { $null -ne $Unread -and $null -eq (& $Pass $_) })
    $bad  = @($all | Where-Object { -not (& $Pass $_) -and -not ($null -ne $Unread -and $null -eq (& $Pass $_)) })
    $desc = { param($l) (@($l) | ForEach-Object { "$([string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?')) ($(& $Value $_))" }) -join '; ' }
    $unreadList = @($unk | ForEach-Object { "$([string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?')): $(@(& $Unread $_) -join ', ') not read" })
    $unreadNote = if ($unreadList.Count -gt 0) { " Not read: $((@($unreadList) | Select-Object -First 5) -join '; ')$(if ($unreadList.Count -gt 5) { "; and $($unreadList.Count - 5) more" })." } else { '' }
    if ($bad.Count -eq 0 -and $unk.Count -gt 0) {
        # No shortfall among the settings read, but a setting the verdict depends on was not
        # returned: not assessed, never a pass.
        Add-TPFinding -ControlId $ControlId -State 'NotApplicable' -Category $Control.Category -Title $Control.Title -FrameworkIds $FrameworkIds `
            -Detail "Not assessed. No policy in force falls short among the settings that were read, but $($unk.Count) polic$(if ($unk.Count -eq 1) { 'y' } else { 'ies' }) in force had a setting the verdict depends on that Exchange did not return.$unreadNote$(if ($good.Count) { " Meets the requirement: $(& $desc $good)." }) Re-run with an account that can read the policy settings, or confirm them in the Microsoft Defender portal." `
            -CurrentValue "$(if ($good.Count) { "Meets: $(& $desc $good) | " })Not read: $(& $desc $unk)" -RequiredValue $RequiredValue
    } elseif ($bad.Count -eq 0) {
        Add-TPFinding -ControlId $ControlId -State 'Satisfied' -Category $Control.Category -Title $Control.Title -Severity 'Informational' -FrameworkIds $FrameworkIds `
            -Detail "$PassDetail Policies in force: $(& $desc $good)." -CurrentValue (& $desc $good) -RequiredValue $RequiredValue
    } elseif ($good.Count -eq 0) {
        Add-TPFinding -ControlId $ControlId -State 'Gap' -Category $Control.Category -Title $Control.Title -Severity $Control.Severity -FrameworkIds $FrameworkIds `
            -Detail "$FailDetail Policies in force: $(& $desc $bad).$unreadNote" -CurrentValue (& $desc $bad) -RequiredValue $RequiredValue -Remediation $Control.Remediation
    } else {
        Add-TPFinding -ControlId $ControlId -State 'Partial' -Category $Control.Category -Title $Control.Title -Severity $Control.Severity -FrameworkIds $FrameworkIds `
            -Detail "Recipients covered by $(& $desc $good) are protected; recipients covered by $(& $desc $bad) are not. $FailDetail$unreadNote" `
            -CurrentValue "Meets: $(& $desc $good) | Falls short: $(& $desc $bad)" -RequiredValue $RequiredValue -Remediation $Control.Remediation
    }
}

# Unavailable Safe Links / Safe Attachments data: an upgrade opportunity only
# when licensing positively says the plan is missing; otherwise the read did
# not complete (never an Error that scores as a failure, never "not licensed"
# when licensing was not read).
function Add-TPDefenderUnavailableFinding {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $ControlId, [Parameter(Mandatory)] $Control, [AllowNull()] $FrameworkIds, [AllowNull()] $Section, [Parameter(Mandatory)] [string] $Feature)
    if ((Get-TPControlLicenseStatus -ControlId $ControlId) -eq 'NotMet') {
        Add-TPFinding -ControlId $ControlId -State 'NotApplicable' -Category $Control.Category -Title $Control.Title -FrameworkIds $FrameworkIds `
            -Detail "$Feature requires Defender for Office 365 Plan 1, which this tenant does not hold. Not scored as a gap — surfaced as a licensing upgrade opportunity." `
            -CurrentValue 'Defender for Office 365 P1 not licensed' -RequiredValue 'Defender for Office 365 Plan 1' -Remediation $Control.Remediation
    } else {
        $why = [string](Get-TPObjectField -Item $Section -Key 'Error' -Default '')
        Add-TPFinding -ControlId $ControlId -State 'NotApplicable' -Category $Control.Category -Title $Control.Title -FrameworkIds $FrameworkIds `
            -Detail "$Feature policies were not collected$(if ($why) { " ($why)" }); not assessed. Re-run once Exchange Online / Defender connectivity is confirmed."
    }
}

function Test-TPControlDefender {
    [CmdletBinding()] param()

    $defData = Get-TPRawData -Key 'Defender-Policies'
    if (-not $defData -or -not $defData.Success) {
        # Register NotApplicable for all Defender controls
        foreach ($cid in @('DEF-1.1','DEF-1.2','DEF-1.3','DEF-1.4','DEF-1.5','DEF-1.6')) {
            $ctrl = Get-TPControlById -ControlId $cid
            if ($ctrl) {
                Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
                    -Title $ctrl.Title -Detail 'Defender policy data not collected'
            }
        }
        return
    }

    $sa = $defData.Data['SafeAttachments']
    $sl = $defData.Data['SafeLinks']
    $ap = $defData.Data['AntiPhishing']
    $saForce = if ($sa -and $sa.Available) { @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $sa -Key 'Policies' -Default @()) -Rules (Get-TPRuleList -Item $sa -Key 'Rules') -RulePolicyKey 'SafeAttachmentPolicy' -PresetKind 'ATP') } else { @() }
    $slForce = if ($sl -and $sl.Available) { @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $sl -Key 'Policies' -Default @()) -Rules (Get-TPRuleList -Item $sl -Key 'Rules') -RulePolicyKey 'SafeLinksPolicy' -PresetKind 'ATP') } else { @() }
    $apForce = if ($ap -and $ap.Available) { @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $ap -Key 'Policies' -Default @()) -Rules (Get-TPRuleList -Item $ap -Key 'Rules') -RulePolicyKey 'AntiPhishPolicy' -PresetKind 'EOP') } else { @() }
    # The phishing threshold is a Defender for Office 365 setting: the preset whose ATP rule is on governs
    # it, which may cover other recipients than the EOP rule (Learn, "Preset security policies").
    $apForceAtp = if ($ap -and $ap.Available) { @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $ap -Key 'Policies' -Default @()) -Rules (Get-TPRuleList -Item $ap -Key 'Rules') -RulePolicyKey 'AntiPhishPolicy' -PresetKind 'ATP') } else { @() }
    $f = { param($p, $k, $d = $null) Get-TPObjectField -Item $p -Key $k -Default $d }

    # ── DEF-1.1 Safe Attachments with Block ──────────────────────────────
    $ctrl = Get-TPControlById -ControlId 'DEF-1.1'
    if ($ctrl) {
        $cit = Get-TPFrameworkCitations -ControlId 'DEF-1.1'
        if (-not $sa -or -not $sa.Available) { Add-TPDefenderUnavailableFinding -ControlId 'DEF-1.1' -Control $ctrl -FrameworkIds $cit -Section $sa -Feature 'Safe Attachments' }
        else {
            # Enable is read tri-state: not read is neither on nor off. A policy whose action is
            # not Block falls short whatever Enable is; one with Block and Enable unread is not assessed.
            $saOn = { param($p) ConvertTo-TPTriStateBool (& $f $p 'Enable') }
            Add-TPPolicySetFinding -ControlId 'DEF-1.1' -Control $ctrl -FrameworkIds $cit -Policies $saForce `
                -Pass { $en = & $saOn $_; if ([string](& $f $_ 'Action' '') -ne 'Block' -or $en -eq $false) { $false } elseif ($en -eq $true) { $true } else { $null } } `
                -Unread { param($p) if ($null -eq (& $saOn $p)) { 'Enable' } } `
                -Value { $en = & $saOn $_; "Enable=$(if ($null -eq $en) { 'not read' } else { $en }), Action=$(& $f $_ 'Action' '?')" } `
                -PassDetail 'Safe Attachments is on with the Block action for every recipient.' `
                -FailDetail 'Malicious attachments are not blocked for these recipients (Safe Attachments off, or an action other than Block).' `
                -RequiredValue "Safe Attachments enabled with Action = 'Block' in every policy in force"
        }
    }

    # ── DEF-1.2 Safe Links enabled and hardened ──────────────────────────
    $ctrl = Get-TPControlById -ControlId 'DEF-1.2'
    if ($ctrl) {
        $cit = Get-TPFrameworkCitations -ControlId 'DEF-1.2'
        if (-not $sl -or -not $sl.Available) { Add-TPDefenderUnavailableFinding -ControlId 'DEF-1.2' -Control $ctrl -FrameworkIds $cit -Section $sl -Feature 'Safe Links' }
        else {
            # Hardened = scans email, click-through blocked, clicks tracked,
            # internal senders covered, URLs rewritten. The Built-in protection
            # policy (AllowClickThrough on, internal senders off, rewrite off)
            # was called hardened because only an 'IsDefault' row was checked
            # and Safe Links policies have none.
            # Each setting is read tri-state: only a value read as the weak one is a weakening,
            # and a setting not read is named as not read, never as weak or as hardened.
            $slv = { param($p, $k) ConvertTo-TPTriStateBool (& $f $p $k) }
            $weak = { param($p) @(
                if ((& $slv $p 'EnableSafeLinksForEmail') -eq $false)  { 'email scanning off' }
                if ((& $slv $p 'AllowClickThrough') -eq $true)         { 'click-through allowed' }
                if ((& $slv $p 'TrackClicks') -eq $false)              { 'clicks not tracked' }
                if ((& $slv $p 'EnableForInternalSenders') -eq $false) { 'internal senders not covered' }
                if ((& $slv $p 'DisableUrlRewrite') -eq $true)         { 'URL rewrite disabled' }) }
            $slUnread = { param($p) @(foreach ($k in @('EnableSafeLinksForEmail', 'AllowClickThrough', 'TrackClicks', 'EnableForInternalSenders', 'DisableUrlRewrite')) {
                if ($null -eq (& $slv $p $k)) { $k } }) }
            Add-TPPolicySetFinding -ControlId 'DEF-1.2' -Control $ctrl -FrameworkIds $cit -Policies $slForce `
                -Pass { if (@(& $weak $_).Count) { $false } elseif (@(& $slUnread $_).Count) { $null } else { $true } } `
                -Unread $slUnread `
                -Value { $w = @(& $weak $_) + @(@(& $slUnread $_) | ForEach-Object { "$_ not read" }); if ($w.Count) { $w -join ', ' } else { 'hardened' } } `
                -PassDetail 'Safe Links scans email with click-through blocked, clicks tracked, internal senders covered and URLs rewritten.' `
                -FailDetail 'Safe Links is missing or not hardened for these recipients.' `
                -RequiredValue 'EnableSafeLinksForEmail, AllowClickThrough=False, TrackClicks=True, EnableForInternalSenders=True, URL rewrite on'
        }
    }

    # ── DEF-1.3 .. 1.6 anti-phishing ─────────────────────────────────────
    # One explicit call per control (literal ControlIds keep the coverage
    # audit able to see each verdict).
    $apOk = $ap -and $ap.Available
    $apGate = { param($cid) $c = Get-TPControlById -ControlId $cid
        if ($c -and -not $apOk) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $c.Category -Title $c.Title -FrameworkIds (Get-TPFrameworkCitations -ControlId $cid) -Detail 'AntiPhishing policies were not collected; not assessed.' }
        return [bool]($c -and $apOk) }
    if (& $apGate 'DEF-1.3') {
        Add-TPPolicySetFinding -ControlId 'DEF-1.3' -Control (Get-TPControlById -ControlId 'DEF-1.3') -FrameworkIds (Get-TPFrameworkCitations -ControlId 'DEF-1.3') -Policies $apForce `
            -Pass { (& $f $_ 'EnableSpoofIntelligence' $false) -eq $true } -Value { "EnableSpoofIntelligence=$(& $f $_ 'EnableSpoofIntelligence' '?')" } `
            -PassDetail 'Spoof intelligence evaluates spoofed senders.' -FailDetail 'Spoof intelligence is off for these recipients; spoofed senders are not evaluated.' -RequiredValue 'EnableSpoofIntelligence = True'
    }
    if (& $apGate 'DEF-1.4') {
        Add-TPPolicySetFinding -ControlId 'DEF-1.4' -Control (Get-TPControlById -ControlId 'DEF-1.4') -FrameworkIds (Get-TPFrameworkCitations -ControlId 'DEF-1.4') -Policies $apForce `
            -Pass { (& $f $_ 'HonorDmarcPolicy' $false) -eq $true } -Value { "HonorDmarcPolicy=$(& $f $_ 'HonorDmarcPolicy' '?')" } `
            -PassDetail 'Sender DMARC p=reject / p=quarantine is honored.' -FailDetail 'Sender DMARC policies are not honored for these recipients.' -RequiredValue 'HonorDmarcPolicy = True'
    }
    if (& $apGate 'DEF-1.5') {
        Add-TPPolicySetFinding -ControlId 'DEF-1.5' -Control (Get-TPControlById -ControlId 'DEF-1.5') -FrameworkIds (Get-TPFrameworkCitations -ControlId 'DEF-1.5') -Policies $apForceAtp `
            -Pass { $t = & $f $_ 'PhishThresholdLevel' $null; if ($null -eq $t -or "$t" -eq '') { $null } else { [int]$t -ge 3 } } `
            -Unread { param($p) if ($null -eq (& $f $p 'PhishThresholdLevel' $null) -or "$(& $f $p 'PhishThresholdLevel' '')" -eq '') { 'PhishThresholdLevel' } } `
            -Value { "PhishThresholdLevel=$(& $f $_ 'PhishThresholdLevel' '?')" } `
            -PassDetail 'Phishing threshold is 3 (More aggressive) or higher.' -FailDetail 'Phishing threshold is below 3 (More aggressive) for these recipients; CIS Microsoft 365 Foundations v7.0.0 2.1.7 requires at least 3, the level of Microsoft''s Standard preset (Strict uses 4).' -RequiredValue 'PhishThresholdLevel >= 3'
    }
    if (& $apGate 'DEF-1.6') {
        Add-TPPolicySetFinding -ControlId 'DEF-1.6' -Control (Get-TPControlById -ControlId 'DEF-1.6') -FrameworkIds (Get-TPFrameworkCitations -ControlId 'DEF-1.6') -Policies $apForce `
            -Pass { (& $f $_ 'EnableFirstContactSafetyTips' $false) -eq $true } -Value { "EnableFirstContactSafetyTips=$(& $f $_ 'EnableFirstContactSafetyTips' '?')" } `
            -PassDetail 'First contact safety tips warn users about new senders.' -FailDetail 'First contact safety tips are off for these recipients.' -RequiredValue 'EnableFirstContactSafetyTips = True'
    }
}

# ── DEF-2.1 Preset Security Policies Applied ─────────────────────────────────
function Test-TPControlDefenderPresetPolicies {
    [CmdletBinding()] param()
    $cid = 'DEF-2.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $def = Get-TPRawData -Key 'Defender-Policies'
    if (-not $def -or -not $def.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Defender data not collected'; return
    }
    # A preset is ON when its protection-policy rule is Enabled. Matching
    # policy NAMES against 'Standard|Strict' passed a custom policy called
    # "Standard users - anti-phish", and a preset policy object remains after
    # the preset is switched off.
    $pr = Get-TPNestedProperty -Object $def -Path 'Data.PresetRules' -Default $null
    if (-not $pr -or (Get-TPObjectField -Item $pr -Key 'Available' -Default $false) -ne $true) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'PresetRules (Get-EOPProtectionPolicyRule) was not collected; not assessed.'
        return
    }
    $isOn = { param($r) [string](Get-TPObjectField -Item $r -Key 'State' -Default '') -eq 'Enabled' }
    $prName = { param($r) [string](Get-TPObjectField -Item $r -Key 'Name' -Default '?') }
    $eopRules = @(Get-TPObjectField -Item $pr -Key 'EOP' -Default @() | Where-Object { $null -ne $_ })
    $atpRules = @(Get-TPObjectField -Item $pr -Key 'ATP' -Default @() | Where-Object { $null -ne $_ })
    $allOn = @(@($eopRules) + @($atpRules) | Where-Object { & $isOn $_ })
    if ($allOn.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'No Standard or Strict preset security policy is turned on. Protection depends on the default and any custom policies, which must each be kept at recommended values by hand.' -CurrentValue 'No preset turned on' -RequiredValue 'Standard or Strict preset applied' -Remediation $ctrl.Remediation
        return
    }
    # Microsoft: in an organization with Defender for Office 365 a Standard or Strict preset is
    # turned on by enabling BOTH its rules, the EOP rule (Get-EOPProtectionPolicyRule: anti-spam,
    # anti-malware, anti-phishing) and the Defender for Office 365 rule (Get-ATPProtectionPolicyRule:
    # Safe Links, Safe Attachments, impersonation). One rule on is a preset half applied. ATPRead
    # (absent from older results) says whether the Defender rules were asked for; a result without
    # it that holds Defender rules evidently read them, one that holds none cannot say.
    $atpRead = Test-TPPresetATPRulesRead -PresetRules $pr
    $presetNames = @($allOn | ForEach-Object { & $prName $_ } | Sort-Object -Unique)
    $fullNames = @(); $halfShort = @(); $halfUnknown = @()
    foreach ($pn in $presetNames) {
        $eopOn = @($eopRules | Where-Object { (& $prName $_) -eq $pn -and (& $isOn $_) }).Count -gt 0
        $atpOfName = @($atpRules | Where-Object { (& $prName $_) -eq $pn })
        $atpOn = @($atpOfName | Where-Object { & $isOn $_ }).Count -gt 0
        if ($eopOn -and $atpOn) { $fullNames += $pn; continue }
        if (-not $eopOn) { $halfShort += "$pn has its Defender for Office 365 rule on but its EOP rule (Get-EOPProtectionPolicyRule) is not Enabled, so the preset's anti-spam, anti-malware and anti-phishing settings do not apply."; continue }
        if (-not $atpRead) { $halfUnknown += "whether $pn has its Defender for Office 365 rule (Get-ATPProtectionPolicyRule) on: its EOP rule is on, but the Defender rules were not read."; continue }
        if ($atpOfName.Count -eq 0) { $halfShort += "$pn has its EOP rule on but no Defender for Office 365 rule (Get-ATPProtectionPolicyRule returned none for it), so the preset applies no Safe Links, Safe Attachments or impersonation protection."; continue }
        $halfShort += "$pn has its EOP rule on but its Defender for Office 365 rule is $([string](Get-TPObjectField -Item $atpOfName[0] -Key 'State' -Default 'not Enabled')), so the preset applies no Safe Links, Safe Attachments or impersonation protection."
    }
    if ($fullNames.Count -eq 0) {
        $eopOnly = @($presetNames | Where-Object { $pn = $_; @($eopRules | Where-Object { (& $prName $_) -eq $pn -and (& $isOn $_) }).Count -gt 0 })
        $verifiedHalf = @(); if ($eopOnly.Count) { $verifiedHalf += "EOP rule of $($eopOnly -join ', ') turned on." }
        Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verifiedHalf -Shortfalls $halfShort -NotEstablished $halfUnknown `
            -CurrentValue "Partly on: $($presetNames -join ', ')" -RequiredValue 'A Standard or Strict preset with both its EOP and its Defender for Office 365 rule Enabled, applying to every recipient'
        return
    }
    $on = @($allOn | Where-Object { (& $prName $_) -in $fullNames })
    # A preset turned on is not a preset that applies to everyone. Judge WHO it covers: a
    # rule that names every accepted domain, names no other recipient scope and has no
    # exclusions covers everyone; otherwise recipients in a scope gap or an exclusion fall
    # back to whatever else is in force (the Built-In protection policy, a custom or the
    # default policy, which DEF-1.x judge). Standard and Strict are combined: a recipient
    # excluded from one is still covered by the other unless excluded from both.
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    $accepted = @()
    if ($exo -and (Test-TPSectionCollected $exo 'AcceptedDomains')) {
        $accepted = @(@(Get-TPNestedProperty -Object $exo -Path 'Data.AcceptedDomains' -Default @()) | ForEach-Object { ([string](Get-TPObjectField -Item $_ -Key 'DomainName' -Default '')).ToLowerInvariant() } | Where-Object { $_ })
    }
    $names = ($on | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?') } | Sort-Object -Unique) -join ', '
    $byName = @($on | Group-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?') })
    $cands = @(); $scopeNotes = @(); $scopeUnknown = @(); $scopeUnread = @()
    foreach ($g in $byName) {
        $rules = @($g.Group)
        # A preset's EOP and ATP rules carry the same scope; judge the most restrictive view
        # (Get-TPRuleRecipientScope, the definition Get-TPInForcePolicies uses too).
        $scope = Get-TPRuleRecipientScope -Rules $rules -AcceptedDomains $accepted -Preset
        $ex = @($rules | ForEach-Object {
            foreach ($x in @(Get-TPObjectField -Item $_ -Key 'ExceptIfSentTo' -Default @())) { if ($x) { "recipient:$x" } }
            foreach ($x in @(Get-TPObjectField -Item $_ -Key 'ExceptIfSentToMemberOf' -Default @())) { if ($x) { "group:$x" } }
            foreach ($x in @(Get-TPObjectField -Item $_ -Key 'ExceptIfRecipientDomainIs' -Default @())) { if ($x) { "domain:$x" } }
            # An older result carries only the flag: the exclusion exists, its identity is unknown.
            if ((ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'HasExceptions' -Default $null)) -eq $true -and
                @(Get-TPObjectField -Item $_ -Key 'ExceptIfSentTo' -Default @()).Count -eq 0 -and @(Get-TPObjectField -Item $_ -Key 'ExceptIfSentToMemberOf' -Default @()).Count -eq 0 -and
                @(Get-TPObjectField -Item $_ -Key 'ExceptIfRecipientDomainIs' -Default @()).Count -eq 0) { "unnamed-exclusion:$($g.Name)" }
        } | Sort-Object -Unique)
        if ($scope.Kind -eq 'Named') { $scopeNotes += "$($g.Name) applies only to named recipients or groups" ; continue }
        # Microsoft documents that when a Standard or Strict preset rule's conditions and exceptions are
        # all empty there are no recipient restrictions: it applies to everyone. That reading is only safe
        # when the collector demonstrably read the exception fields (current results carry them); an older
        # result lacking them cannot tell "empty" from "not read", so scope stays not established.
        if ($scope.Kind -eq 'Everyone') { $cands += [pscustomobject]@{ Name = $g.Name; Exclusions = $ex }; continue }
        if ($scope.Kind -eq 'NoConditions') { $scopeUnknown += "$($g.Name): the rule returned no recipient scope and this result predates the exclusion fields, so who it applies to is not established"; continue }
        # A rule carrying neither the exclusion fields nor the HasExceptions flag says nothing about
        # exclusions: who it applies to is not established, never "no recipient exclusions".
        $exUnread = @($rules | Where-Object {
            $r0 = $_
            $hasFields = Test-TPFieldPresent -Item $r0 -Key 'ExceptIfSentToMemberOf'
            -not $hasFields -and $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r0 -Key 'HasExceptions' -Default $null)) })
        if ($exUnread.Count -gt 0) { $scopeUnknown += "$($g.Name): the rule carries neither its exclusion fields nor the HasExceptions flag, so whether it excludes any recipient is not established"; continue }
        # Unread accepted domains establish nothing either way: not assessed, never a shortfall.
        if ($scope.Kind -eq 'AcceptedUnread') { $scopeUnread += "$($g.Name): the accepted domains were not read, so whether it covers every domain is not established"; continue }
        if ($scope.Kind -eq 'MissingDomains') { $scopeNotes += "$($g.Name) does not include accepted domain(s): $($scope.Missing -join ', ')"; continue }
        $cands += [pscustomobject]@{ Name = $g.Name; Exclusions = $ex }
    }
    $cov = Get-TPExclusionCoverage -Candidates $cands
    $verified = @("Preset security policy turned on (EOP and Defender for Office 365 rules both Enabled): $names."); $short = @(); $unknown = @()
    switch ($cov.Kind) {
        'Full'       { $verified += "$($cov.FullNames -join ', ') applies to every accepted domain with no recipient exclusions." }
        'Exceptions' { $short += "Every preset that covers all domains excludes the same recipients ($($cov.Exceptions -join ', ')), so they get no preset protection and fall back to the Built-In, custom or default policies (see DEF-1.1 to DEF-1.6 for what those provide)." }
        'Unproven'   { $unknown += "whether any recipient is excluded from every preset: $((@($cov.ExcludedBy.Keys) | ForEach-Object { "$_ excludes $(@($cov.ExcludedBy[$_]).Count) recipient scope(s)" }) -join '; '); group membership was not resolved, so overlap between the excluded groups is unproven." }
        'None'       { if ($scopeUnknown.Count -eq 0 -and $scopeUnread.Count -eq 0) { $short += 'No preset applies to all recipients.' } }
    }
    foreach ($n in $scopeUnknown) { $unknown += "$n." }
    # With another preset proven to cover everyone, the unread scope cannot change the verdict.
    foreach ($n in $scopeUnread) { if ($cov.Kind -eq 'Full') { $verified += "Also: $n." } else { $unknown += "$n." } }
    foreach ($n in $scopeNotes) { if ($cov.Kind -eq 'Full') { $verified += "Also: $n." } else { $short += "$n." } }
    # A second preset only half on cannot take away what a fully-on preset covering everyone gives.
    foreach ($n in $halfShort) { if ($cov.Kind -eq 'Full') { $verified += "Also: $n" } else { $short += $n } }
    foreach ($n in $halfUnknown) { if ($cov.Kind -eq 'Full') { $verified += "Also not established: $n" } else { $unknown += $n } }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished $unknown `
        -CurrentValue $names -RequiredValue 'A Standard or Strict preset with both its EOP and its Defender for Office 365 rule Enabled that applies to every recipient, with no exclusion unless another preset covers those recipients'
}

# ── DEF-2.2 Zero-hour auto purge (spam, phishing AND malware) ────────────────
function Test-TPControlDefenderZAP {
    [CmdletBinding()] param()
    $cid = 'DEF-2.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO data not collected'; return
    }
    if (-not (Test-TPSectionCollected $exo 'AntiSpamPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'AntiSpamPolicies was not collected; not assessed.'; return
    }
    $f = { param($p, $k, $d = $null) Get-TPObjectField -Item $p -Key $k -Default $d }
    $verified = @(); $short = @(); $unknown = @()

    # Spam and phishing ZAP: anti-spam policies in force (SpamZapEnabled + PhishZapEnabled;
    # ZapEnabled is the deprecated umbrella, used only when neither is present).
    $policies = @(Get-TPInForcePolicies -Policies @(Get-TPNestedProperty -Object $exo -Path 'Data.AntiSpamPolicies' -Default @()) -Rules (Get-TPRuleList -Item $exo.Data -Key 'AntiSpamRules') -RulePolicyKey 'HostedContentFilterPolicy' -PresetKind 'EOP')
    $zap = { param($p) $s = & $f $p 'SpamZapEnabled'; $h = & $f $p 'PhishZapEnabled'
        if ($null -eq $s -and $null -eq $h) { (& $f $p 'ZapEnabled' $false) -eq $true } else { $s -eq $true -and $h -eq $true } }
    if ($policies.Count -eq 0) {
        $unknown += 'spam and phishing ZAP (no anti-spam policy in force could be identified).'
    } else {
        $bad = @($policies | Where-Object { -not (& $zap $_) })
        $names = { param($l) (@($l) | ForEach-Object { [string](& $f $_ 'Name' '?') }) -join ', ' }
        if ($bad.Count -eq 0) { $verified += "Spam and phishing ZAP is on in every anti-spam policy in force ($(& $names $policies))." }
        else {
            $goodSp = @($policies | Where-Object { & $zap $_ })
            if ($goodSp.Count) { $verified += "Spam and phishing ZAP is on in: $(& $names $goodSp)." }
            $short += "Spam or phishing ZAP is off in: $(& $names $bad)."
        }
    }

    # Malware ZAP is an anti-malware policy setting (ZapEnabled on Get-MalwareFilterPolicy).
    $def = Get-TPRawData -Key 'Defender-Policies'
    $mf  = if ($def -and $def.Success) { Get-TPObjectField -Item $def.Data -Key 'MalwareFilter' -Default $null } else { $null }
    if (-not $mf -or -not (Get-TPObjectField -Item $mf -Key 'Available' -Default $false)) {
        $unknown += 'malware ZAP (the anti-malware policies were not read).'
    } else {
        $mfForce = @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $mf -Key 'Policies' -Default @()) -Rules (Get-TPRuleList -Item $mf -Key 'Rules') -RulePolicyKey 'MalwareFilterPolicy' -PresetKind 'EOP')
        if ($mfForce.Count -eq 0) {
            $unknown += 'malware ZAP (no anti-malware policy in force could be identified).'
        } else {
            $read = @($mfForce | Where-Object { $null -ne (& $f $_ 'ZapEnabled') })
            if ($read.Count -lt $mfForce.Count) {
                $unknown += 'malware ZAP (ZapEnabled was not returned for every anti-malware policy in force).'
            } else {
                $badMf = @($mfForce | Where-Object { (& $f $_ 'ZapEnabled') -ne $true })
                if ($badMf.Count -eq 0) { $verified += 'Malware ZAP is on in every anti-malware policy in force.' }
                else {
                    $goodMf = @($mfForce | Where-Object { (& $f $_ 'ZapEnabled') -eq $true })
                    if ($goodMf.Count) { $verified += "Malware ZAP is on in: $((@($goodMf) | ForEach-Object { [string](& $f $_ 'Name' '?') }) -join ', ')." }
                    $short += "Malware ZAP is off in: $((@($badMf) | ForEach-Object { [string](& $f $_ 'Name' '?') }) -join ', ')."
                }
            }
        }
    }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished $unknown `
        -RequiredValue 'SpamZapEnabled, PhishZapEnabled and (anti-malware) ZapEnabled = True in every policy in force'
}

# ── DEF-2.3 Anti-Malware Common Attachments Blocked ─────────────────────────
function Test-TPControlDefenderCommonAttachments {
    [CmdletBinding()] param()
    $cid = 'DEF-2.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $def = Get-TPRawData -Key 'Defender-Policies'
    if (-not $def -or -not $def.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Defender data not collected'; return
    }
    $mf = $def.Data['MalwareFilter']
    if (-not $mf -or -not $mf.Available) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Malware filter data not available'; return
    }
    # Judged over the policies IN FORCE (an enabled rule, a preset, or the default when
    # nothing else applies), not "any policy has it on": a filter enabled in a policy
    # that applies to nobody protects nobody.
    $mfForce = @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $mf -Key 'Policies' -Default @()) -Rules (Get-TPRuleList -Item $mf -Key 'Rules') -RulePolicyKey 'MalwareFilterPolicy' -PresetKind 'EOP')
    if ($mfForce.Count -eq 0) {
        # Older results carry no rules: fall back to the policy-wide count, but the
        # blocked-type list still decides whether the expected state is met.
        if ($mf.FileFilterEnabledCount -gt 0) {
            Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit `
                -Verified @("The common attachments filter is on in $($mf.FileFilterEnabledCount) malware policy(ies); which policies are in force was not established.") `
                -NotEstablished @('the NRG blocked-file-type list was not compared (policies in force could not be determined).') `
                -RequiredValue 'Filter on with the approved blocked-type list in every policy in force'
        } else {
            Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Common attachments filter is disabled. High-risk file types (.exe, .js, .vbs, etc.) are not blocked at the mail gateway.' -Remediation $ctrl.Remediation
        }
        return
    }
    $fv = { param($p, $k) Get-TPObjectField -Item $p -Key $k -Default $null }
    $pname = { param($p) [string](& $fv $p 'Name') }
    $off = @($mfForce | Where-Object { (& $fv $_ 'EnableFileFilter') -ne $true })
    $on  = @($mfForce | Where-Object { (& $fv $_ 'EnableFileFilter') -eq $true })
    $verified = @(); $short = @(); $unknown = @()
    if ($off.Count -eq 0) { $verified += "The common attachments filter is on in every malware policy in force ($((@($mfForce) | ForEach-Object { & $pname $_ }) -join ', '))." }
    else {
        if ($on.Count) { $verified += "The common attachments filter is on in: $((@($on) | ForEach-Object { & $pname $_ }) -join ', ')." }
        $short += "The common attachments filter is off in: $((@($off) | ForEach-Object { & $pname $_ }) -join ', '), so high-risk file types are not blocked by type for those recipients."
    }
    $approved = @((Get-TPStandards).CommonAttachmentFileTypes | ForEach-Object { $_.TrimStart('.').ToLowerInvariant() })
    if ($approved.Count -eq 0) {
        $unknown += 'whether the filter blocks the NRG blocked-file-type list, because no list is approved (Config/tp-standards.json CommonAttachmentFileTypes is empty).'
    } elseif ($on.Count -gt 0) {
        $missing = [ordered]@{}
        foreach ($pol in $on) {
            $types = @(@(& $fv $pol 'FileTypes') | ForEach-Object { ([string]$_).TrimStart('.').ToLowerInvariant() })
            $gone = @($approved | Where-Object { $_ -notin $types })
            if ($gone.Count) { $missing[(& $pname $pol)] = $gone }
        }
        if ($missing.Count -eq 0) { $verified += "Every policy with the filter on blocks all $($approved.Count) approved file type(s)." }
        else { $short += "Approved file types not blocked: $((@($missing.Keys) | ForEach-Object { "$_ ($($missing[$_] -join ', '))" }) -join '; ')." }
    }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished $unknown `
        -RequiredValue 'EnableFileFilter = True and the approved blocked-type list in every malware policy in force'
}

# ── DEF-2.4 Quarantine Policy Admin Managed ──────────────────────────────────
function Test-TPControlDefenderQuarantine {
    [CmdletBinding()] param()
    $cid = 'DEF-2.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO data not collected'; return
    }
    if (-not (Test-TPSectionCollected $exo 'AntiSpamPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'AntiSpamPolicies was not collected; not assessed.'; return
    }
    $policies = @(Get-TPInForcePolicies -Policies @(Get-TPNestedProperty -Object $exo -Path 'Data.AntiSpamPolicies' -Default @()) -Rules (Get-TPRuleList -Item $exo.Data -Key 'AntiSpamRules') -RulePolicyKey 'HostedContentFilterPolicy' -PresetKind 'EOP')
    $f = { param($p, $k, $d = $null) Get-TPObjectField -Item $p -Key $k -Default $d }
    # Phishing to quarantine is half the requirement; the quarantine policy named by
    # PhishQuarantineTag decides whether recipients may release it themselves.
    # DefaultFullAccessPolicy, Microsoft's default, lets them. A policy is resolved
    # from the quarantine policy read (release = bit 4 of
    # EndUserQuarantinePermissionsValue, Microsoft Learn, New-QuarantinePolicy) or,
    # for a built-in policy, from its documented permission group (Learn,
    # "Quarantine policies": built-ins are read only). Unknown is not assessed.
    $qpRead = Test-TPSectionCollected $exo 'QuarantinePolicies'
    $qpList = if ($qpRead) { Get-TPRuleList -Item $exo.Data -Key 'QuarantinePolicies' } else { $null }
    $qps = @(@($qpList) | Where-Object { $null -ne $_ })
    $releases = { param([string] $tag)
        if (-not $tag) { return $null }
        $hit = $qps | Where-Object { [string](& $f $_ 'Name' '') -eq $tag } | Select-Object -First 1
        $v = if ($hit) { & $f $hit 'EndUserQuarantinePermissionsValue' $null } else { $null }
        if ($null -ne $v) { return ([int]$v -band 4) -ne 0 }
        switch ($tag) {
            'AdminOnlyAccessPolicy'                   { return $false }
            'DefaultFullAccessPolicy'                 { return $true }
            'DefaultFullAccessWithNotificationPolicy' { return $true }
            'NotificationEnabledPolicy'               { return $true }
        }
        return $null
    }
    $relText = { param($p)
        $tag = [string](& $f $p 'PhishQuarantineTag' '')
        if ([string](& $f $p 'PhishSpamAction' '') -ne 'Quarantine') { return "quarantine policy=$(if ($tag) { $tag } else { 'not read' })" }
        $r = & $releases $tag
        "quarantine policy=$(if ($tag) { $tag } else { 'not read' }), $(if ($null -eq $r) { 'whether recipients can release it not established' } elseif ($r) { 'recipients can release it' } else { 'recipients cannot release it' })" }
    # The verdict is the action. Who may release is stated, never scored: Microsoft's
    # Standard and Strict presets both quarantine phishing under
    # DefaultFullAccessWithNotificationPolicy, which lets recipients release it (Learn,
    # "Recommended email and collaboration threat policy settings").
    Add-TPPolicySetFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies $policies `
        -Pass { [string](& $f $_ 'PhishSpamAction' '') -eq 'Quarantine' } `
        -Value { "PhishSpamAction=$(& $f $_ 'PhishSpamAction' '?'), $(& $relText $_)" } `
        -PassDetail 'Phishing is quarantined rather than delivered to Junk. Whether recipients can release it themselves is stated per policy (evidence, not scored; Microsoft''s Standard and Strict presets let them).' `
        -FailDetail 'Phishing is delivered to the Junk folder for these recipients, where users can open it and click links.' `
        -RequiredValue 'PhishSpamAction = Quarantine'
}

# ── DEF-2.5 High Confidence Spam to Quarantine ──────────────────────────────
function Test-TPControlDefenderHCSpam {
    [CmdletBinding()] param()
    $cid = 'DEF-2.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO data not collected'; return
    }
    if (-not (Test-TPSectionCollected $exo 'AntiSpamPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'AntiSpamPolicies was not collected; not assessed.'; return
    }
    $policies = @(Get-TPInForcePolicies -Policies @(Get-TPNestedProperty -Object $exo -Path 'Data.AntiSpamPolicies' -Default @()) -Rules (Get-TPRuleList -Item $exo.Data -Key 'AntiSpamRules') -RulePolicyKey 'HostedContentFilterPolicy' -PresetKind 'EOP')
    $f = { param($p, $k, $d = $null) Get-TPObjectField -Item $p -Key $k -Default $d }
    Add-TPPolicySetFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies $policies `
        -Pass { [string](& $f $_ 'HighConfidenceSpamAction' '') -eq 'Quarantine' } `
        -Value { "HighConfidenceSpamAction=$(& $f $_ 'HighConfidenceSpamAction' '?')" } `
        -PassDetail 'High confidence spam is quarantined.' `
        -FailDetail 'High confidence spam reaches these recipients (Junk folder or inbox).' `
        -RequiredValue 'HighConfidenceSpamAction = Quarantine'
}

# ── DEF-2.6 Bulk Mail Threshold Configured ──────────────────────────────────
function Test-TPControlDefenderBulkThreshold {
    [CmdletBinding()] param()
    $cid = 'DEF-2.6'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    if (-not $exo -or -not $exo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO data not collected'; return
    }
    if (-not (Test-TPSectionCollected $exo 'AntiSpamPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'AntiSpamPolicies was not collected; not assessed.'; return
    }
    $policies = @(Get-TPInForcePolicies -Policies @(Get-TPNestedProperty -Object $exo -Path 'Data.AntiSpamPolicies' -Default @()) -Rules (Get-TPRuleList -Item $exo.Data -Key 'AntiSpamRules') -RulePolicyKey 'HostedContentFilterPolicy' -PresetKind 'EOP')
    $f = { param($p, $k, $d = $null) Get-TPObjectField -Item $p -Key $k -Default $d }
    # 7 is the default: left at the default is not configured.
    Add-TPPolicySetFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies $policies `
        -Pass { $t = & $f $_ 'BulkThreshold' $null; $null -ne $t -and [int]$t -le 6 } `
        -Value { "BulkThreshold=$(& $f $_ 'BulkThreshold' 'not read')" } `
        -PassDetail 'Bulk complaint level threshold is 6 or lower.' `
        -FailDetail 'Bulk mail threshold is above 6 (7 is the default) for these recipients, so more bulk mail reaches inboxes.' `
        -RequiredValue 'BulkThreshold <= 6'
}

# ── DEF-3.1 Unauthenticated Sender Indicator ─────────────────────────────────
function Test-TPControlDefenderUnauthSender {
    [CmdletBinding()] param()
    $cid = 'DEF-3.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $def = Get-TPRawData -Key 'Defender-Policies'
    if (-not $def -or -not $def.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Defender data not collected'; return
    }
    $ap = $def.Data['AntiPhishing']
    if (-not $ap -or -not $ap.Available) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'AntiPhishing policies were not collected; not assessed.'; return
    }
    $policies = @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $ap -Key 'Policies' -Default @()) -Rules (Get-TPRuleList -Item $ap -Key 'Rules') -RulePolicyKey 'AntiPhishPolicy' -PresetKind 'EOP')
    $f = { param($p, $k, $d = $null) Get-TPObjectField -Item $p -Key $k -Default $d }
    Add-TPPolicySetFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies $policies `
        -Pass { (& $f $_ 'EnableUnauthenticatedSender' $false) -eq $true } -Value { "EnableUnauthenticatedSender=$(& $f $_ 'EnableUnauthenticatedSender' '?')" } `
        -PassDetail 'Outlook marks senders that cannot be authenticated.' `
        -FailDetail 'Users get no indicator for senders that fail authentication.' `
        -RequiredValue 'EnableUnauthenticatedSender = True'
}

# ── DEF-3.2 Via Tag Enabled ──────────────────────────────────────────────────
function Test-TPControlDefenderViaTag {
    [CmdletBinding()] param()
    $cid = 'DEF-3.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $def = Get-TPRawData -Key 'Defender-Policies'
    if (-not $def -or -not $def.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Defender data not collected'; return
    }
    $ap = $def.Data['AntiPhishing']
    if (-not $ap -or -not $ap.Available) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'AntiPhishing policies were not collected; not assessed.'; return
    }
    $policies = @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $ap -Key 'Policies' -Default @()) -Rules (Get-TPRuleList -Item $ap -Key 'Rules') -RulePolicyKey 'AntiPhishPolicy' -PresetKind 'EOP')
    $f = { param($p, $k, $d = $null) Get-TPObjectField -Item $p -Key $k -Default $d }
    Add-TPPolicySetFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies $policies `
        -Pass { (& $f $_ 'EnableViaTag' $false) -eq $true } -Value { "EnableViaTag=$(& $f $_ 'EnableViaTag' '?')" } `
        -PassDetail 'Outlook shows the "via" tag when mail is sent through another domain.' `
        -FailDetail 'Users cannot see when mail was sent through a relay on behalf of a domain.' `
        -RequiredValue 'EnableViaTag = True'
}

# ── DEF-3.3 Defender for Cloud Apps Connected ────────────────────────────────
function Test-TPControlDefenderMDCA {
    [CmdletBinding()] param()
    $cid = 'DEF-3.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    # MDCA connection status requires a dedicated collector that doesn't exist
    # yet. v4.11.1: removed the unused $ca proxy read — the finding is
    # ADVISORY-ONLY (manual review) so no data dependency is needed.
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
        -Title "$($ctrl.Title) (Manual review required)" -Severity 'Medium' -FrameworkIds $cit `
        -Detail 'This control requires manual verification — Defender for Cloud Apps connection state is not exposed to the APIs this assessment uses. Confirm in Defender XDR > Settings > Cloud Apps > Connected apps that the Microsoft 365 connector is active.' `
        -Remediation $ctrl.Remediation
}

# ── DEF-3.4 Defender Alerts Email Notification ──────────────────────────────
function Test-TPControlDefenderAlertNotification {
    [CmdletBinding()] param()
    $cid = 'DEF-3.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    # v4.13.0: implemented. Reads alert POLICY configuration from
    # Get-ProtectionAlert (collected into Purview.ProtectionAlerts), which is a
    # different question from EXO-ConnectionFilter's /security/alerts_v2 feed:
    # that lists alerts which have fired, this asks whether anyone is configured
    # to be told when they do. An enabled policy with an empty NotifyUser raises
    # an alert into an empty room.
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'Purview data not collected'
        return
    }

    $status = Get-TPNestedProperty -Object $pvw -Path 'Data.SectionStatus.ProtectionAlerts' -Default $null
    if ($status -ne 'Collected') {
        $why = if ($status -eq 'Failed') {
            'the Get-ProtectionAlert query failed (see Exceptions)'
        } else {
            'Get-ProtectionAlert was unavailable — this requires a Security & Compliance (IPPS) session'
        }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title `
            -Detail "Alert policy configuration could not be read: $why. Alert notification state was not assessed.$(Get-TPSectionNotCollectedReason -Raw $pvw -Section 'ProtectionAlerts')"
        return
    }

    $policies = @($pvw.Data['ProtectionAlerts'] ?? @())
    if ($policies.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'No alert policies are configured. Nothing in the tenant will raise a security alert, so a compromise produces no notification to anyone.' `
            -CurrentValue 'Zero alert policies' -RequiredValue 'High and Critical alert policies enabled with email recipients' `
            -Remediation $ctrl.Remediation
        return
    }

    $enabled = @($policies | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Disabled' -Default $null)) -eq $false })
    $high    = @($enabled  | Where-Object { $_.Severity -in @('High','Critical') })
    $silent  = @($high     | Where-Object { @($_.NotifyUser).Count -eq 0 })
    # A High/Critical policy whose Disabled was not read (Purview collector stores $null) may be
    # an enabled one: never counted, and while nothing read falls short, the verdict waits on it.
    $highUnread = @($policies | Where-Object { $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Disabled' -Default $null)) -and $_.Severity -in @('High','Critical') })
    $unreadNote = if ($highUnread.Count -gt 0) { " Not read: whether $($highUnread.Count) High/Critical alert policy(ies) are turned on (Disabled not returned): $((@($highUnread | ForEach-Object { [string]$_.Name }) | Select-Object -First 5) -join ', ')." } else { '' }

    if ($high.Count -eq 0 -and $highUnread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed. No High or Critical alert policy was read as enabled.$unreadNote"
        return
    }

    if ($high.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "$($enabled.Count) alert policy(ies) are enabled but none are High or Critical severity, so the most serious events do not raise a prioritized alert." `
            -CurrentValue "$($enabled.Count) enabled policies, 0 at High/Critical" `
            -RequiredValue 'High and Critical alert policies enabled with email recipients' `
            -Remediation $ctrl.Remediation
        return
    }

    if ($silent.Count -eq 0) {
        # Recipients exist. Whether they are the NRG monitoring address is a separate
        # claim that needs an explicit configured list (Get-TPMonitoringAddresses).
        $routing = Get-TPAlertRouting -Policies $high -Addresses (Get-TPMonitoringAddresses)
        if (-not $routing.Configured) {
            Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
                -Title $ctrl.Title -FrameworkIds $cit `
                -Detail "Verified: all $($high.Count) enabled High/Critical alert policy(ies) have email recipients configured. Not assessed: whether any recipient is the NRG monitoring address, because no monitoring address is configured (-MonitoringAddress, MonitoringAddresses in clients.json, or MonitoringAddresses in branding.psd1).$unreadNote" `
                -CurrentValue "$($high.Count) of $($high.Count) High/Critical policies have recipients; routing to NRG not checked" `
                -RequiredValue 'Every enabled High/Critical alert policy notifies the NRG monitoring address'
        } elseif ($routing.Unrouted.Count -eq 0 -and $highUnread.Count -gt 0) {
            Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
                -Title $ctrl.Title -FrameworkIds $cit `
                -Detail "Not assessed. All $($high.Count) High/Critical alert policy(ies) read as enabled notify a configured NRG monitoring address.$unreadNote"
        } elseif ($routing.Unrouted.Count -eq 0) {
            Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
                -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
                -Detail "All $($high.Count) enabled High/Critical alert policy(ies) notify a configured NRG monitoring address."
        } else {
            $affected = @($routing.Unrouted | ForEach-Object {
                [ordered]@{ DisplayName = [string]$_.Name; Severity = [string]$_.Severity; Recipients = (@($_.NotifyUser) -join ', ') }
            })
            $st = if ($routing.Routed.Count -gt 0) { 'Partial' } else { 'Gap' }
            Add-TPFinding -ControlId $cid -State $st -Category $ctrl.Category `
                -Title $ctrl.Title -Severity $(if ($st -eq 'Gap') { $ctrl.Severity } else { 'Medium' }) -FrameworkIds $cit `
                -Detail "Verified: all $($high.Count) enabled High/Critical alert policy(ies) have recipients. Shortfall: $($routing.Unrouted.Count) of $($high.Count) do not notify a configured NRG monitoring address, so those alerts go to people who may not be watching for them.$unreadNote" `
                -CurrentValue "$($routing.Routed.Count) of $($high.Count) policies notify the NRG monitoring address" `
                -RequiredValue 'Every enabled High/Critical alert policy notifies the NRG monitoring address' `
                -Remediation $ctrl.Remediation -AffectedObjects $affected
        }
    } else {
        $affected = @($silent | ForEach-Object {
            [ordered]@{
                DisplayName = [string]$_.Name
                Severity    = [string]$_.Severity
                Recipients  = 'none configured'
            }
        })
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($silent.Count) of $($high.Count) enabled High/Critical alert policy(ies) have no email recipients. These alerts fire into the portal where nobody is watching — during an incident the tenant is generating exactly the signal that is needed and delivering it to no one.$unreadNote" `
            -CurrentValue "$($silent.Count) High/Critical policies with no recipients" `
            -RequiredValue 'Every enabled High/Critical alert policy has at least one notification recipient' `
            -Remediation $ctrl.Remediation -AffectedObjects $affected
    }
}

function Test-TPControlDefenderDLPWorkloads {
    [CmdletBinding()] param()
    $cid = 'DEF-4.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Purview DLP data not collected'; return
    }
    if (-not (Test-TPSectionCollected $pvw 'DLPPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail ('DLP policies were not collected; not assessed.' + (Get-TPSectionNotCollectedReason -Raw $pvw -Section 'DLPPolicies')); return
    }
    $dlpPolicies = @($pvw.Data['DLPPolicies'] ?? @())
    if ($dlpPolicies.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'No DLP policies configured. Sensitive data can be emailed, shared via Teams, or uploaded to SharePoint with no controls.' -Remediation $ctrl.Remediation; return
    }
    # COVERAGE only: which workloads an ENFORCING policy (Mode = Enable) is scoped to. A policy in test
    # mode or turned off protects nothing, so its workloads do not count (they are reported). Whether
    # rules detect sensitive data is DEF-4.2; whether they block is not claimed here.
    $required = @('Exchange','SharePoint','OneDriveForBusiness','Teams')
    # Mode values Microsoft documents for a DLP policy. Only Enable enforces; an empty, absent or
    # unrecognized Mode is unknown evidence, never "not enforcing": it can neither cover nor fail a workload.
    $knownOff  = @('TestWithNotifications', 'TestWithoutNotifications', 'Disable', 'PendingDeletion')
    $modeOf    = { param($p) [string](Get-TPObjectField -Item $p -Key 'Mode' -Default '') }
    $enforcing = @($dlpPolicies | Where-Object { (& $modeOf $_) -eq 'Enable' })
    $notEnforcing = @($dlpPolicies | Where-Object { (& $modeOf $_) -in $knownOff })
    $unknownMode  = @($dlpPolicies | Where-Object { (& $modeOf $_) -ne 'Enable' -and (& $modeOf $_) -notin $knownOff })
    $covered  = @($enforcing | ForEach-Object { @(Get-TPObjectField -Item $_ -Key 'Workloads' -Default @()) } | Sort-Object -Unique)
    # Workloads an unknown-mode policy names (all of them when it names none) and no enforcing policy covers.
    $maybe    = @($unknownMode | ForEach-Object { $wl = @(Get-TPObjectField -Item $_ -Key 'Workloads' -Default @() | Where-Object { $_ }); if ($wl.Count) { $wl } else { $required } } | Sort-Object -Unique)
    $modeUnknownWl = @($required | Where-Object { $_ -notin $covered -and $_ -in $maybe })
    $missing  = @($required | Where-Object { $_ -notin $covered -and $_ -notin $modeUnknownWl })
    # A workload named on a policy is not the workload covered: the policy may be scoped to a few
    # mailboxes, sites or teams. Judge the scope per workload across enforcing policies.
    $fullScope = @(); $partScope = [ordered]@{}; $scopeUnread = @()
    foreach ($w in @($required | Where-Object { $_ -in $covered })) {
        $isFull = $false; $named = @(); $unread = $false
        foreach ($pol in @($enforcing | Where-Object { $w -in @(Get-TPObjectField -Item $_ -Key 'Workloads' -Default @()) })) {
            $loc = Get-TPObjectField -Item (Get-TPObjectField -Item $pol -Key 'Locations' -Default $null) -Key $w -Default $null
            $inc = Get-TPObjectField -Item $loc -Key 'Include' -Default $null
            if ($null -eq $inc) { $unread = $true; continue }
            $exc = @(Get-TPObjectField -Item $loc -Key 'Exclude' -Default @())
            if (@($inc) -contains 'All' -and $exc.Count -eq 0) { $isFull = $true }
            else { $named += "$([string](Get-TPObjectField -Item $pol -Key 'Name' -Default '?')): $(if (@($inc) -contains 'All') { 'all, except ' + ($exc -join ', ') } else { @($inc).Count.ToString() + ' named location(s)' })" }
        }
        if ($isFull) { $fullScope += $w } elseif ($named.Count -gt 0) { $partScope[$w] = $named } elseif ($unread) { $scopeUnread += $w }
    }
    $verified = @(); $short = @(); $unknownScope = @()
    # Only a required workload that an enforcing policy covers is a verified component; an enforcing
    # policy covering none of them is reported with the shortfall, never as something met.
    if ($enforcing.Count -gt 0) {
        $line = "$($enforcing.Count) enforcing DLP polic$(if ($enforcing.Count -eq 1) { 'y' } else { 'ies' }) (Mode Enable) cover: $(($required | Where-Object { $_ -in $covered }) -join ', ')$(if (-not ($required | Where-Object { $_ -in $covered })) { 'none of the required workloads' })."
        if ($required | Where-Object { $_ -in $covered }) { $verified += $line } else { $short += $line }
    }
    if ($missing.Count -gt 0) { $short += "No enforcing policy covers: $($missing -join ', '). Data can leave those channels without policy enforcement." }
    if ($partScope.Count -gt 0) { $short += "Covered only for part of the workload: $((@($partScope.Keys) | ForEach-Object { "$_ ($($partScope[$_] -join '; '))" }) -join '; ')." }
    if ($fullScope.Count -gt 0) { $verified += "Whole-workload scope (All, no exclusions) confirmed for: $($fullScope -join ', ')." }
    if ($scopeUnread.Count -gt 0) { $unknownScope += "whether the policies cover the whole workload or only named locations for: $($scopeUnread -join ', '), because the policy location scope was not returned in this result." }
    if ($enforcing.Count -eq 0 -and $unknownMode.Count -eq 0) { $short += 'No DLP policy is in enforcing mode (Enable).' }
    if ($unknownMode.Count -gt 0) {
        $um = ($unknownMode | ForEach-Object { "$([string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?')) [unknown mode]" }) -join '; '
        if ($modeUnknownWl.Count -gt 0) { $unknownScope += "whether $($modeUnknownWl -join ', ') $(if ($modeUnknownWl.Count -eq 1) { 'is' } else { 'are' }) covered, because the Mode of $um was empty or not recognized, so whether it enforces is unknown." }
        elseif ($verified.Count -gt 0) { $verified += "Not counted (mode not read): $um." }
        else { $short += "Not counted (mode not read): $um." }
    }
    # A policy in test mode or off is reported, never credited: the note is not a verified component, so
    # it rides with the verified list only when something real was verified, else with the shortfall.
    if ($notEnforcing.Count -gt 0) {
        $nm = ($notEnforcing | ForEach-Object { "$([string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?')) [$([string](Get-TPObjectField -Item $_ -Key 'Mode' -Default 'unknown mode'))]" }) -join '; '
        if ($verified.Count -gt 0) { $verified += "Not counted (not enforcing): $nm." } else { $short += "Not counted (not enforcing): $nm." }
    }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished $unknownScope `
        -CurrentValue "Enforcing workloads: $(@($covered) -join ', ')" -RequiredValue 'Enforcing DLP policies covering Exchange, SharePoint, OneDrive and Teams'
}

# ── DEF-4.2 DLP Policy Uses Sensitive Information Types ──────────────────────
function Test-TPControlDefenderDLPSITs {
    [CmdletBinding()] param()
    $cid = 'DEF-4.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Purview DLP data not collected'; return
    }
    # Sensitive information types live on the DLP RULE
    # (ContentContainsSensitiveInformation), not the parent policy —
    # Get-DlpCompliancePolicy exposes no SIT field. This previously read
    # $policy.SensitiveInfoTypes, a property that never exists, so under
    # StrictMode it threw and the control reported Error on every tenant.
    $dlpPolicies = @($pvw.Data['DLPPolicies'] ?? @())
    $ruleStatus  = Get-TPNestedProperty -Object $pvw -Path 'Data.SectionStatus.DLPRules' -Default $null
    $dlpRules    = @($pvw.Data['DLPRules'] ?? @())

    if ($ruleStatus -ne 'Collected') {
        $why = if ($ruleStatus -eq 'Failed') { 'the Get-DlpComplianceRule query failed (see Exceptions)' }
               else { 'Get-DlpComplianceRule was unavailable — this requires a Security & Compliance (IPPS) session' }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title `
            -Detail "DLP rule configuration could not be read: $why. Sensitive information type coverage was not assessed.$(Get-TPSectionNotCollectedReason -Raw $pvw -Section 'DLPRules')"
        return
    }
    # A rule counts only inside an enforcing policy, so the policy Mode is half the evidence:
    # without the policy read, no rule can be shown enforcing or not.
    if (-not (Test-TPSectionCollected $pvw 'DLPPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail ('DLP policies were not collected, so whether any DLP rule is in an enforcing policy is unknown; sensitive information type coverage not assessed.' + (Get-TPSectionNotCollectedReason -Raw $pvw -Section 'DLPPolicies'))
        return
    }

    if ($dlpPolicies.Count -eq 0 -and $dlpRules.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'No DLP policies or rules exist, so no content is inspected for regulated data of any kind.' `
            -CurrentValue 'Zero DLP rules' -RequiredValue 'DLP rules referencing sensitive information types' `
            -Remediation $ctrl.Remediation
        return
    }

    # DETECTION: an enabled rule counts only inside a policy that is enforcing (Mode Enable). Rules in a
    # policy in test mode (or off) detect nothing that is enforced; their types are reported, not credited.
    $states      = @(Get-TPDlpRuleStates -Policies $dlpPolicies -Rules $dlpRules)
    $activeRules = @($states | Where-Object { $_.State -eq 'Enforcing' })
    $unknownRules = @($states | Where-Object { $_.State -eq 'Unknown' })
    $testRules   = @($states | Where-Object { $_.State -eq 'TestMode' })
    $unknownSit  = @($unknownRules | Where-Object { @($_.SITs).Count -gt 0 })
    $sitRules    = @($activeRules | Where-Object { @($_.SITs).Count -gt 0 })
    # LOCATION: the rule's policy has to reach mail or files, Exchange, SharePoint, OneDrive or Teams
    # (CIS Microsoft 365 Foundations v7.0.0 3.2.1, the same reading PVW-1.3 applies). An enforcing
    # Endpoint-only or Copilot-only policy protects neither. A policy whose workloads were not
    # recorded (an older results file) is not established either way.
    $core = @('Exchange', 'SharePoint', 'OneDriveForBusiness', 'Teams')
    $wlByPolicy = @{}
    foreach ($p in $dlpPolicies) {
        $pn = [string](Get-TPObjectField -Item $p -Key 'Name' -Default '')
        if ($pn) { $wlByPolicy[$pn] = @(@(Get-TPObjectField -Item $p -Key 'Workloads' -Default @()) | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
    }
    $wlOf      = { param($r) if ($wlByPolicy.ContainsKey([string]$r.Policy)) { @($wlByPolicy[[string]$r.Policy]) } else { @() } }
    $withSITs  = @($sitRules | Where-Object { @(& $wlOf $_ | Where-Object { $_ -in $core }).Count -gt 0 })
    $sitWlUnk  = @($sitRules | Where-Object { @(& $wlOf $_).Count -eq 0 })
    $sitOther  = @($sitRules | Where-Object { @(& $wlOf $_).Count -gt 0 -and @(& $wlOf $_ | Where-Object { $_ -in $core }).Count -eq 0 })

    if ($withSITs.Count -eq 0 -and $sitWlUnk.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "$($sitWlUnk.Count) enabled rule(s) in enforcing policies match sensitive information types, but which workloads their policies cover was not recorded ($((@($sitWlUnk | ForEach-Object { $_.Policy } | Sort-Object -Unique)) -join ', ')), so whether any protects Exchange, SharePoint, OneDrive or Teams is not established; not assessed."
        return
    }
    if ($withSITs.Count -eq 0 -and $sitOther.Count -gt 0) {
        $otherWl = @($sitOther | ForEach-Object { & $wlOf $_ } | Sort-Object -Unique) -join ', '
        Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -ShortfallState Gap `
            -Shortfalls @("$($sitOther.Count) enabled rule(s) in enforcing policies match sensitive information types, but their policies cover none of Exchange, SharePoint, OneDrive and Teams (they cover: $otherWl), so sensitive information in mail and files is not inspected.") `
            -CurrentValue "0 enforcing rules with sensitive information types on Exchange, SharePoint, OneDrive or Teams" `
            -RequiredValue 'An enabled rule matching sensitive information types in an enforced DLP policy covering Exchange, SharePoint, OneDrive or Teams'
        return
    }

    if ($withSITs.Count -gt 0) {
        $sitNames = @($withSITs | ForEach-Object { $_.SITs } | Sort-Object -Unique)
        $shown    = @($sitNames | Select-Object -First 8) -join ', '
        $more     = if ($sitNames.Count -gt 8) { " (+$($sitNames.Count - 8) more)" } else { '' }
        $blocking = @($withSITs | Where-Object { $_.Blocks -eq $true }).Count
        $unread   = @($withSITs | Where-Object { $null -eq $_.Blocks }).Count
        $enf = if ($unread -eq $withSITs.Count) { 'Whether they block or only notify was not read.' } else { "$blocking of $($withSITs.Count) block access; the rest notify or audit." }
        $wlCovered = @($withSITs | ForEach-Object { & $wlOf $_ } | Where-Object { $_ -in $core } | Sort-Object -Unique) -join ', '
        $verified = @("$($withSITs.Count) of $($activeRules.Count) enabled rule(s) in enforcing policies covering $wlCovered match on sensitive information types: $shown$more.", $enf)
        if ($testRules.Count -gt 0) {
            $tSits = @($testRules | ForEach-Object { $_.SITs } | Sort-Object -Unique)
            $verified += "Not counted (policy in test mode or off): $($testRules.Count) rule(s)$(if ($tSits.Count) { " that would detect $(@($tSits | Select-Object -First 6) -join ', ')" }) in $((@($testRules | ForEach-Object { $_.Policy } | Sort-Object -Unique)) -join ', ')."
        }
        $unk = @(if ($unknownRules.Count -gt 0) { "whether $($unknownRules.Count) rule(s) are in an enforcing policy, because their parent policy was not found among the collected policies or its Mode was empty or not recognized, or the rule did not return its own enabled state (Disabled)." })
        Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -NotEstablished $unk `
            -CurrentValue "$($sitNames.Count) distinct sensitive information type(s) in enforcing rules"
    } elseif ($unknownSit.Count -gt 0) {
        # A rule matching a type whose parent policy was not found may be enforcing: not a Gap. A rule
        # matching no type cannot meet the requirement in any mode, so it does not hold the Gap back.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "No rule in an enforcing policy matches a sensitive information type, but $($unknownSit.Count) enabled rule(s) that match one belong to a policy that was not found among the collected policies or whose Mode was empty or not recognized, or did not return their own enabled state (Disabled) ($((@($unknownSit | ForEach-Object { $_.Policy } | Sort-Object -Unique)) -join ', ')), so whether they enforce is unknown; not assessed."
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($activeRules.Count) enabled DLP rule(s) exist but none match on a sensitive information type. Without SITs the rules cannot automatically detect credit card numbers, national identifiers, or health data — they only act on the other conditions configured." `
            -CurrentValue "0 of $($activeRules.Count) enabled rules use sensitive information types" `
            -RequiredValue 'At least one enabled DLP rule matching on sensitive information types' `
            -Remediation $ctrl.Remediation
    }
}

# ── DEF-4.3 Risky Application Alerts Configured ──────────────────────────────
function Test-TPControlDefenderRiskyAppAlerts {
    [CmdletBinding()] param()
    $cid = 'DEF-4.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    # v4.13.0: implemented against Get-ProtectionAlert policy configuration.
    #
    # Matching caveat, stated plainly because it affects how much weight the
    # finding deserves: there is no machine-readable "this policy covers OAuth
    # consent" flag, so a policy is matched by its Name / Operation / ThreatType
    # against consent and application-permission wording. A tenant using custom
    # or non-English policy names can therefore be under-detected. The Gap text
    # says so, and the check is deliberately broad rather than exact so that it
    # errs toward finding a policy rather than declaring one missing.
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'Purview data not collected'
        return
    }

    $status = Get-TPNestedProperty -Object $pvw -Path 'Data.SectionStatus.ProtectionAlerts' -Default $null
    if ($status -ne 'Collected') {
        $why = if ($status -eq 'Failed') {
            'the Get-ProtectionAlert query failed (see Exceptions)'
        } else {
            'Get-ProtectionAlert was unavailable — this requires a Security & Compliance (IPPS) session'
        }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title `
            -Detail "Alert policy configuration could not be read: $why. OAuth consent alerting was not assessed."
        return
    }

    $policies = @($pvw.Data['ProtectionAlerts'] ?? @())
    $pattern  = 'consent|oauth|application permission|app permission|service principal|risky app'

    $matched = @($policies | Where-Object {
        $hay = @(
            [string]$_.Name
            [string]$_.ThreatType
            (@($_.Operation) -join ' ')
        ) -join ' '
        $hay -match $pattern
    })
    $active = @($matched | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Disabled' -Default $null)) -eq $false })
    # Disabled not read (Purview collector stores $null): neither coverage nor its absence.
    $stateUnread = @($matched | Where-Object { $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Disabled' -Default $null)) })
    if ($active.Count -eq 0 -and $stateUnread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed. No alert policy covering OAuth consent or application permission grants was read as enabled, but whether $($stateUnread.Count) matching policy(ies) are turned on was not read (Disabled not returned): $((@($stateUnread | ForEach-Object { [string]$_.Name }) | Select-Object -First 5) -join ', '). Confirm in the Microsoft Defender portal > Policies & rules > Alert policy."
        return
    }

    if ($active.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "No enabled alert policy was found covering OAuth consent or application permission grants. Consent phishing grants an attacker-controlled app standing access to mail and files without ever taking a password, and without an alert that grant is silent. (Detection matches policy name, operation and threat type against consent and application-permission wording, so a custom-named policy may exist and not be matched — verify in the portal before remediating.)" `
            -CurrentValue "0 of $($policies.Count) alert policies match OAuth/consent coverage" `
            -RequiredValue 'An enabled alert policy covering OAuth consent / application permission grants' `
            -Remediation $ctrl.Remediation
        return
    }

    $silent = @($active | Where-Object { @($_.NotifyUser).Count -eq 0 })
    if ($silent.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "$($active.Count) enabled alert policy(ies) cover OAuth consent / application permission activity, each with notification recipients configured."
    } else {
        $affected = @($silent | ForEach-Object {
            [ordered]@{ DisplayName = [string]$_.Name; Severity = [string]$_.Severity; Recipients = 'none configured' }
        })
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "$($silent.Count) of $($active.Count) OAuth/consent alert policy(ies) are enabled but have no notification recipients, so a consent-phishing grant is recorded without anyone being told." `
            -CurrentValue "$($silent.Count) matching policies with no recipients" `
            -RequiredValue 'OAuth consent alert policy enabled with notification recipients' `
            -Remediation $ctrl.Remediation -AffectedObjects $affected
    }
}

function Test-TPControlDefenderPriorityAccounts {
    [CmdletBinding()] param()
    $cid = 'DEF-4.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $def = Get-TPRawData -Key 'Defender-Policies'
    if (-not $def -or -not $def.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Defender data not collected'; return
    }
    # The Priority account tag IS readable. Microsoft documents `Get-User -IsVIP` as
    # the way to list priority accounts ("Manage and monitor priority accounts") and
    # `Get-EmailTenantSettings` EnablePriorityAccountProtection as the Defender for
    # Office 365 Plan 2 protection switch ("Configure and review priority account
    # protection"). This evaluator said for a year that no read surface existed and
    # asked for a screenshot; the collector now stores both reads under
    # PriorityAccounts. A results file from before that read has no section, and a
    # read that failed stores Available = $false with the reason: both are not
    # assessed, never a verdict.
    $pa = Get-TPObjectField -Item $def.Data -Key 'PriorityAccounts' -Default $null
    if ($null -eq $pa) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Priority accounts were not read (the results predate the Get-User -IsVIP read, or the Defender collector did not run it); not assessed.'
        return
    }
    if ((Get-TPObjectField -Item $pa -Key 'Available' -Default $false) -ne $true) {
        $why = [string](Get-TPObjectField -Item $pa -Key 'Error' -Default '')
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Priority accounts were not read: Get-User -IsVIP failed in the Exchange Online session$(if ($why) { " ($why)" }); not assessed. The signed-in account needs an Exchange role that can run Get-User (View-Only Recipients or above)."
        return
    }
    $accounts = @(Get-TPObjectField -Item $pa -Key 'Accounts' -Default @())
    $count    = [int](Get-TPObjectField -Item $pa -Key 'Count' -Default $accounts.Count)
    $protRead = (Get-TPObjectField -Item $pa -Key 'ProtectionRead' -Default $false) -eq $true
    $prot     = Get-TPObjectField -Item $pa -Key 'ProtectionEnabled' -Default $null
    $protWhy  = [string](Get-TPObjectField -Item $pa -Key 'ProtectionError' -Default '')
    $names = @($accounts | ForEach-Object {
        $u = [string](Get-TPObjectField -Item $_ -Key 'UserPrincipalName' -Default '')
        if ($u) { $u } else { [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '') }
    } | Where-Object { $_ })
    $sample = if ($names.Count -gt 5) { (($names | Select-Object -First 5) -join ', ') + " and $($names.Count - 5) more" } else { $names -join ', ' }
    # The protection switch is a Plan 2 feature that Microsoft turns on by default,
    # so it is a shortfall only when it was read as off. When it was not read (no
    # Plan 2, an older module, a refused cmdlet) the tag verdict stands and the
    # Detail says the switch was not read: that is context, not a component.
    $protContext = if (-not $protRead) {
        "Whether priority account protection is on was not read (Get-EmailTenantSettings EnablePriorityAccountProtection$(if ($protWhy) { ": $protWhy" })); it is a Defender for Office 365 Plan 2 setting, on by default."
    } else { '' }
    if ($count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "No account carries the Priority account tag (Get-User -IsVIP returned none), so Defender for Office 365 applies no priority-account reporting or executive-tailored heuristics to anyone.$(if ($protRead -and $prot -eq $true) { ' Priority account protection is on but protects no one until accounts are tagged.' })$(if ($protContext) { " $protContext" })" `
            -CurrentValue '0 priority accounts tagged' `
            -RequiredValue 'Executives and administrators tagged as priority accounts (up to 250); priority account protection on' `
            -Remediation $ctrl.Remediation
        return
    }
    $verified = @("$count account(s) carry the Priority account tag ($sample). Which executives and administrators belong on the list is a judgment for the reviewer; the tool verifies that the tag is in use.")
    $short = @()
    if ($protRead -and $prot -eq $false) {
        $short += 'Priority account protection is turned off (Get-EmailTenantSettings EnablePriorityAccountProtection = False), so the tagged accounts get the reporting tag but not the Plan 2 executive-tailored heuristics.'
    } elseif ($protRead -and $prot -eq $true) {
        $verified += 'Priority account protection is on (EnablePriorityAccountProtection = True).'
    }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished @() `
        -Context $protContext `
        -CurrentValue "$count priority account(s) tagged$(if ($protRead) { "; protection $(if ($prot -eq $true) { 'on' } else { 'off' })" })" `
        -RequiredValue 'Executives and administrators tagged as priority accounts; priority account protection on'
}

# ── DEF-4.5 Endpoint DLP Policy Active ───────────────────────────────────────
function Test-TPControlDefenderEndpointDLP {
    [CmdletBinding()] param()
    $cid = 'DEF-4.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Purview data not collected'; return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $pvw 'DLPPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'DLPPolicies was not collected; not assessed.'
        return
    }
    $endpointDLP = @($pvw.Data['DLPPolicies'] ?? @() | Where-Object { $_.Workloads -contains 'Devices' -or $_.Workloads -contains 'EndpointDevices' })
    if ($endpointDLP.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'No Endpoint DLP policies detected. Users can copy sensitive files to USB drives, personal cloud storage, or print them without policy controls. Requires Defender for Endpoint + E5 Compliance or Microsoft 365 E5.' -Remediation $ctrl.Remediation
        return
    }
    # A policy that names the Devices location is not a policy that protects it. Only
    # Mode Enable enforces (the same three Mode groups DEF-4.1 reads: test mode and
    # Disable enforce nothing, an empty or unrecognized Mode is unknown), and an
    # enforcing policy applies only its enabled rules (Get-TPDlpRuleStates), so one
    # with no enabled rule monitors and blocks nothing. "Any policy listing Devices"
    # reported a disabled or test-mode Endpoint DLP policy as active protection.
    $knownOff  = @('TestWithNotifications', 'TestWithoutNotifications', 'Disable', 'PendingDeletion')
    $modeOf    = { param($p) [string](Get-TPObjectField -Item $p -Key 'Mode' -Default '') }
    $nameOf    = { param($p) [string](Get-TPObjectField -Item $p -Key 'Name' -Default '?') }
    $labelOf   = { param($l) (@($l) | ForEach-Object { "$(& $nameOf $_) [$(if (& $modeOf $_) { & $modeOf $_ } else { 'mode not read' })]" }) -join '; ' }
    $enforcing    = @($endpointDLP | Where-Object { (& $modeOf $_) -eq 'Enable' })
    $notEnforcing = @($endpointDLP | Where-Object { (& $modeOf $_) -in $knownOff })
    $unknownMode  = @($endpointDLP | Where-Object { (& $modeOf $_) -ne 'Enable' -and (& $modeOf $_) -notin $knownOff })
    $verified = @(); $short = @(); $unknown = @()
    if ($enforcing.Count -gt 0) {
        $enfNames = (@($enforcing | ForEach-Object { & $nameOf $_ }) -join ', ')
        $plural = if ($enforcing.Count -eq 1) { 'y' } else { 'ies' }
        if (-not (Test-TPSectionCollected $pvw 'DLPRules')) {
            $unknown += "whether the enforcing Endpoint DLP polic$plural ($enfNames) has an enabled rule, because DLP rules were not collected; an enforcing policy with no enabled rule monitors and blocks nothing."
        } else {
            $states = @(Get-TPDlpRuleStates -Policies $enforcing -Rules @($pvw.Data['DLPRules'] ?? @()))
            $live   = @($states | Where-Object { $_.State -eq 'Enforcing' })
            $off    = @($states | Where-Object { $_.State -eq 'Disabled' })
            # Unknown here: the rule's own Disabled was not read (the parent policy is enforcing).
            $ruleUnk = @($states | Where-Object { $_.State -eq 'Unknown' })
            if ($live.Count -eq 0 -and $ruleUnk.Count -gt 0) {
                $unknown += "whether the enforcing Endpoint DLP polic$plural ($enfNames) has an enabled rule, because $($ruleUnk.Count) rule(s) did not return their enabled state (Disabled): $(($ruleUnk | ForEach-Object { "$($_.Rule) [$($_.Policy)]" }) -join ', ')."
            } elseif ($live.Count -gt 0) {
                # An endpoint rule's actions are its EndpointDlpRestrictions (Get-TPEndpointDlpAction),
                # not BlockAccess, which is the Exchange / SharePoint / Teams block action and said
                # nothing about USB, print or upload. Detail only: the verdict needs an enabled rule.
                $phrases = [ordered]@{
                    Block = 'at least one endpoint activity blocked'; Warn = 'warn with user override at most'; Audit = 'audit only'
                    None = 'no endpoint restriction returned'; Unrecognized = 'an endpoint restriction not recognized'
                }
                $how = @()
                foreach ($a in $phrases.Keys) {
                    $n = @($live | Where-Object { $_.EndpointAction -eq $a }).Count
                    if ($n -gt 0) { $how += "$n $($phrases[$a])" }
                }
                $n = @($live | Where-Object { $null -eq $_.EndpointAction }).Count
                if ($n -gt 0) { $how += "$n with endpoint restrictions not read" }
                $verified += "$($enforcing.Count) Endpoint DLP polic$plural in enforcing mode (Mode Enable) with $($live.Count) enabled rule(s) applying to the Devices location: $(($live | ForEach-Object { "$($_.Rule) [$($_.Policy)]" }) -join ', ') ($($how -join '; ')). Sensitive data actions on endpoints (copy to USB, print, upload) are monitored or blocked by those rules."
            } else {
                $short += "The Endpoint DLP polic$plural $enfNames $(if ($enforcing.Count -eq 1) { 'is' } else { 'are' }) in enforcing mode (Mode Enable) but $(if ($enforcing.Count -eq 1) { 'has' } else { 'have' }) no enabled rule ($($off.Count) disabled), so no sensitive data action on endpoints is monitored or blocked."
            }
        }
    }
    # No enforcing policy and no unknown mode: the verdict sentence first, then the policies it rests on.
    if ($enforcing.Count -eq 0 -and $unknownMode.Count -eq 0) {
        $short += 'No Endpoint DLP policy is in enforcing mode (Mode Enable), so no sensitive data action on endpoints is monitored or blocked.'
    }
    # A policy in test mode or turned off is reported, never credited, and never a shortfall beside a
    # verified or unresolved enforcing policy: it changes nothing about what that policy does.
    if ($notEnforcing.Count -gt 0) {
        $note = "Not counted (not enforcing; test mode monitors matches and enforces nothing, Disable does nothing): $(& $labelOf $notEnforcing)."
        if ($verified.Count -gt 0) { $verified += $note } elseif ($unknown.Count -gt 0) { $unknown += $note } else { $short += $note }
    }
    if ($unknownMode.Count -gt 0) {
        $um = & $labelOf $unknownMode
        if ($verified.Count -gt 0) { $verified += "Not counted (mode not read): $um." }
        else { $unknown += "whether $um enforces, because its Mode was empty or not recognized." }
    }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished $unknown `
        -CurrentValue "Endpoint DLP policies: $(& $labelOf $endpointDLP)" `
        -RequiredValue 'At least one Endpoint DLP policy in enforcing mode (Mode Enable) with an enabled rule, scoped to the Devices location'
}

# ── DEF-4.6 Attack Simulation Training Active ─────────────────────────────────
function Test-TPControlDefenderAttackSim {
    [CmdletBinding()] param()
    $cid = 'DEF-4.6'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $def = Get-TPRawData -Key 'Defender-Policies'
    if (-not $def -or -not $def.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Defender data not collected'; return
    }
    $sim = $def.Data['AttackSimulations']
    if (-not $sim -or -not (Get-TPObjectField -Item $sim -Key 'Available' -Default $false)) {
        $why = if (Test-TPGraphScopeMissing -Scope 'AttackSimulation.Read.All') { Get-TPConsentMissingDetail -Scope 'AttackSimulation.Read.All' }
               else { 'Attack Simulation Training data unavailable (requires AttackSimulation.Read.All consent + Defender for Office 365 P2; API is Global-cloud only); not assessed.' }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $why; return
    }
    $launched = [int](Get-TPObjectField -Item $sim -Key 'LaunchedCount' -Default 0)
    $total    = [int](Get-TPObjectField -Item $sim -Key 'Count' -Default 0)
    $scheduled = [int](Get-TPObjectField -Item $sim -Key 'ScheduledCount' -Default 0)
    if ($launched -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "Attack Simulation Training is in use — $launched launched/completed campaign(s) found. Users are being phishing-tested and trained."
    } elseif ($scheduled -gt 0) {
        # Scheduled but not yet run: nobody has been tested yet.
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "$scheduled simulation(s) are scheduled but none has run yet, so no user has been phishing-tested." -CurrentValue "0 launched, $scheduled scheduled" -RequiredValue 'At least one launched/recurring simulation campaign' -Remediation $ctrl.Remediation
    } else {
        $detail = if ($total -gt 0) { "Attack Simulation Training exists only as draft(s) ($total draft, 0 launched). No users have actually been phishing-tested." } else { 'No Attack Simulation Training campaigns exist. Users are never phishing-tested, so susceptibility to social-engineering attacks is unmeasured and untrained.' }
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail $detail -CurrentValue "$launched launched, $total total campaign(s)" -RequiredValue 'At least one launched/recurring simulation campaign' -Remediation $ctrl.Remediation
    }
}

# ── DEF-4.7 Safe Links Policy Protects Office Applications ───────────────────
function Test-TPControlDefenderSafeLinksOffice {
    [CmdletBinding()] param()
    $cid = 'DEF-4.7'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $def = Get-TPRawData -Key 'Defender-Policies'
    if (-not $def -or -not $def.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Defender data not collected'; return
    }
    $sl = $def.Data['SafeLinks']
    if (-not $sl -or -not $sl.Available) {
        Add-TPDefenderUnavailableFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Section $sl -Feature 'Safe Links'
        return
    }
    $policies = @(Get-TPInForcePolicies -Policies @(Get-TPObjectField -Item $sl -Key 'Policies' -Default @()) -Rules (Get-TPRuleList -Item $sl -Key 'Rules') -RulePolicyKey 'SafeLinksPolicy' -PresetKind 'ATP')
    # EnableSafeLinksForOffice (EnableSafeLinksForO365 is the old name; a bare
    # read of it threw under StrictMode and scored this control an Error).
    # Read tri-state: $true when either name reads True, $false when one reads
    # False and neither True, $null (not read) when neither was returned.
    $office = { param($p)
        $now = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $p -Key 'EnableSafeLinksForOffice' -Default $null)
        $old = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $p -Key 'EnableSafeLinksForO365' -Default $null)
        if ($now -eq $true -or $old -eq $true) { $true } elseif ($now -eq $false -or $old -eq $false) { $false } else { $null } }
    Add-TPPolicySetFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies $policies `
        -Pass { & $office $_ } -Unread { param($p) if ($null -eq (& $office $p)) { 'EnableSafeLinksForOffice' } } `
        -Value { $o = & $office $_; "EnableSafeLinksForOffice=$(if ($null -eq $o) { 'not read' } else { $o })" } `
        -PassDetail 'Safe Links checks links clicked in Office apps (Word, Excel, PowerPoint, Teams).' `
        -FailDetail 'Links in Office documents are not checked at click time for these recipients.' `
        -RequiredValue 'EnableSafeLinksForOffice = True'
}
