#Requires -Version 7.0
#
# Test-TPControlSharePoint.ps1
# Evaluates SharePoint Online controls. Reads: Get-TPRawData -Key 'SharePoint'
# (SPO-1.5 also reads Security Defaults via Get-TPSecurityDefaultsState.)
#
# Controls: SPO-1.1 through SPO-3.4 (SPO-5.x are in Test-TPControlCollabCis.ps1).
#   Config/controls.json is authoritative — each control's EvaluatorFunction
#   names the function in this file that scores it.
#

# The collector stores a Get-SPOTenant property the installed module did not
# return as $null (not read). Returns the not-assessed detail when any of
# $Keys is unread, or any of $BoolKeys does not read as True or False, else
# $null, so no evaluator scores unread as $false or 0.
function Get-TPSpoShellUnread {
    [CmdletBinding()]
    param([AllowNull()] $Shell, [Parameter(Mandatory)] [string[]] $Keys, [string[]] $BoolKeys = @())
    $missing = @(@($Keys) + @($BoolKeys) | Select-Object -Unique | Where-Object { $null -eq (Get-TPObjectField -Item $Shell -Key $_ -Default $null) })
    if ($missing.Count -gt 0) {
        return "Get-SPOTenant did not return $($missing -join ', ') (the installed SharePoint Online Management Shell may predate it), so this setting was not assessed."
    }
    # A switch is judged only when it reads as True or False: [bool]'False' is $true.
    $notBool = @($BoolKeys | Where-Object { $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $Shell -Key $_ -Default $null)) })
    if ($notBool.Count -eq 0) { return $null }
    "Get-SPOTenant returned $(@($notBool | ForEach-Object { "$_ = '$([string](Get-TPObjectField -Item $Shell -Key $_ -Default ''))'" }) -join ', '), which is neither True nor False, so this setting was not assessed."
}

function Test-TPControlSharePoint {
    [CmdletBinding()] param()
    $raw = Get-TPRawData -Key 'SharePoint'
    if (-not $raw -or -not $raw.Success -or -not $raw.Data['TenantSettings']) {
        foreach ($cid in @('SPO-1.1','SPO-1.2','SPO-1.3','SPO-1.4','SPO-1.5')) {
            $c = Get-TPControlById -ControlId $cid
            if ($c) {
                Add-TPFinding -ControlId $cid -State 'NotApplicable' `
                    -Category 'SharePoint' -Title $c.Title `
                    -Detail 'SharePoint collector did not run or tenant settings unavailable.'
            }
        }
        return
    }

    $s = $raw.Data['TenantSettings']

    # SPO-1.1 — External sharing
    $c = Get-TPControlById -ControlId 'SPO-1.1'
    if ($c) {
        $cap = [string]$s.SharingCapability
        switch ($cap) {
            'disabled' {
                Add-TPFinding -ControlId 'SPO-1.1' -State 'Satisfied' `
                    -Category 'SharePoint' -Title $c.Title -Severity 'Informational' `
                    -CurrentValue 'External sharing: disabled'
            }
            'existingExternalUserSharingOnly' {
                Add-TPFinding -ControlId 'SPO-1.1' -State 'Satisfied' `
                    -Category 'SharePoint' -Title $c.Title -Severity 'Informational' `
                    -CurrentValue 'External sharing: existing guests only'
            }
            'externalUserSharingOnly' {
                Add-TPFinding -ControlId 'SPO-1.1' -State 'Partial' `
                    -Category 'SharePoint' -Title $c.Title -Severity 'Medium' `
                    -Detail 'New and existing guests can be shared with. Anonymous (Anyone) links remain disabled.' `
                    -CurrentValue 'External sharing: new and existing guests' `
                    -RequiredValue 'existingExternalUserSharingOnly or disabled' `
                    -FrameworkIds (Get-TPFrameworkCitations -ControlId 'SPO-1.1')
            }
            'externalUserAndGuestSharing' {
                Add-TPFinding -ControlId 'SPO-1.1' -State 'Gap' `
                    -Category 'SharePoint' -Title $c.Title -Severity $c.Severity `
                    -Detail 'Anonymous (Anyone) links are enabled. Files can be shared with anyone holding a URL — primary data exfiltration vector.' `
                    -CurrentValue 'External sharing: Anyone (anonymous links)' `
                    -RequiredValue 'existingExternalUserSharingOnly or stricter' `
                    -Remediation $c.Remediation `
                    -FrameworkIds (Get-TPFrameworkCitations -ControlId 'SPO-1.1')
            }
            default {
                # An empty or unknown value is not a half-restricted tenant.
                Add-TPFinding -ControlId 'SPO-1.1' -State 'NotApplicable' `
                    -Category 'SharePoint' -Title $c.Title `
                    -Detail "External sharing setting was not read (value: '$cap'); not assessed." `
                    -FrameworkIds (Get-TPFrameworkCitations -ControlId 'SPO-1.1')
            }
        }
    }

    # SPO-1.2 .. SPO-1.5. Each block previously scored a DIFFERENT setting
    # than the control's title, description and citations name (SPO-1.2
    # "Default Sharing Link Not Anonymous" scored legacy auth, SPO-1.3 "Legacy
    # Authentication Blocked" scored unmanaged sync, SPO-1.4 "Guest Access
    # Expiration" scored external resharing, SPO-1.5 "Unmanaged Device Access"
    # scored site creation) — a false statement on every run. Each now reads
    # the setting its own Remediation cmdlet sets.
    $cap = [string]$s.SharingCapability
    $shell = Get-TPObjectField -Item $raw.Data -Key 'TenantSettingsSPO' -Default $null
    $noShell = 'Requires the SharePoint Online Management Shell (Get-SPOTenant); not connected. Not exposed by Graph. Re-run with -IncludeSharePointShell to read it.'

    # SPO-1.2 — Default sharing link restricted (Set-SPOTenant -DefaultSharingLinkType).
    # Only "Specific people" (Direct) passes, as CISA SCuBA MS.SHAREPOINT.2.1v1
    # requires (ScubaGear passes only DefaultSharingLinkType 1). "People in your
    # organization" (Internal) reaches everyone in the tenant and is part-way:
    # Partial (owner's decision 2026-12-10). AnonymousAccess is a Gap. None
    # follows the widest scope sharing allows (Set-SPOTenant: an Anyone link when
    # Anyone links are on, an organization link when they are off), so it is a
    # Gap that says which it is today. Anyone links being off tenant-wide does
    # not by itself satisfy the control, and a value not read is not assessed.
    # Set-SPOTenant documents CoreDefaultShareLinkScope (SharePoint sites) and
    # OneDriveDefaultShareLinkScope as replacing DefaultSharingLinkType, and an
    # Uninitialized scope as "not explicitly set"; how Get-SPOTenant reports a
    # tenant where they differ is not documented. So the verdict is worked out
    # under both readings: DefaultSharingLinkType alone, and the newer scope of
    # each workload where one is set (DefaultSharingLinkType where it is
    # Uninitialized or was not returned). The verdict both give is reported
    # with both settings as evidence; when they give different verdicts the
    # control is not assessed and the finding names both.
    $c = Get-TPControlById -ControlId 'SPO-1.2'
    if ($c) {
        $cit = Get-TPFrameworkCitations -ControlId 'SPO-1.2'
        $linkType = [string](Get-TPObjectField -Item $shell -Key 'DefaultSharingLinkType' -Default '')
        $anyoneOff = $cap -in @('disabled','existingExternalUserSharingOnly','externalUserSharingOnly')
        $linkRequired = 'DefaultSharingLinkType = Direct (specific people), with CoreDefaultShareLinkScope and OneDriveDefaultShareLinkScope, where set, SpecificPeople'
        $linkLevel = switch ($linkType) { 'Direct' { 'SpecificPeople' } 'Internal' { 'Organization' } 'AnonymousAccess' { 'Anyone' } 'None' { 'None' } default { '' } }
        $linkScopes = [ordered]@{}
        foreach ($k in 'CoreDefaultShareLinkScope', 'OneDriveDefaultShareLinkScope') {
            $v = [string](Get-TPObjectField -Item $shell -Key $k -Default '')
            if ($v -and $v -ne 'Uninitialized') { $linkScopes[$k] = $v }
        }
        $linkCurrent = (@("DefaultSharingLinkType = $linkType") + @($linkScopes.Keys | ForEach-Object { "$_ = $($linkScopes[$_])" })) -join '; '
        if (-not $linkType) {
            $why = if ($anyoneOff) { "Anyone links are disabled tenant-wide (sharing capability '$cap'), but that is not the default link type, which was not read." }
                   else { 'The default sharing link type was not read.' }
            Add-TPFinding -ControlId 'SPO-1.2' -State 'NotApplicable' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit `
                -Detail "$why $noShell"
        } elseif (-not $linkLevel) {
            Add-TPFinding -ControlId 'SPO-1.2' -State 'NotApplicable' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit `
                -Detail "Default sharing link type '$linkType' is not a recognized value; not assessed."
        } else {
            # What each default link meets: only Specific people passes, the
            # organization link is part-way, and Anyone or None (the widest link
            # sharing allows) fails. A value not listed here has no verdict.
            $levelVerdict = @{ SpecificPeople = 'Satisfied'; Organization = 'Partial'; Anyone = 'Gap'; None = 'Gap' }
            $levelText    = @{ SpecificPeople = '"Specific people"'; Organization = '"People in your organization"'; Anyone = '"Anyone with the link"'; None = 'the widest link sharing allows (None)' }
            $verdictText  = @{ Satisfied = 'which meets the control'; Partial = 'which meets it only in part'; Gap = 'which does not meet it' }
            # The newer reading: each workload's own scope, or DefaultSharingLinkType where none is set.
            $workloads = @(
                [pscustomobject]@{ Key = 'CoreDefaultShareLinkScope';     Name = 'SharePoint sites'; Level = [string]($linkScopes['CoreDefaultShareLinkScope'] ?? $linkLevel) }
                [pscustomobject]@{ Key = 'OneDriveDefaultShareLinkScope'; Name = 'OneDrive';         Level = [string]($linkScopes['OneDriveDefaultShareLinkScope'] ?? $linkLevel) }
            )
            $newerLinks = @($workloads | ForEach-Object {
                $t = if ($levelText.ContainsKey($_.Level)) { $levelText[$_.Level] } else { "'$($_.Level)', a value this tool does not recognize," }
                "$t on $($_.Name)$(if ($null -eq $linkScopes[$_.Key]) { " (no $($_.Key) set, so DefaultSharingLinkType applies)" })" }) -join ' and '
            $byLegacy = "by DefaultSharingLinkType alone the default link is $($levelText[$linkLevel]) on SharePoint sites and OneDrive"
            # The newer reading is as good as its worse workload (the one
            # worst-state order). A value with no verdict leaves it unknown,
            # unless the other workload already fails: nothing is worse than Gap.
            $rank = Get-TPStateSeverityRank
            $parts = @($workloads | ForEach-Object { if ($levelVerdict.ContainsKey($_.Level)) { $levelVerdict[$_.Level] } else { '' } })
            $worst = [string]($parts | Where-Object { $_ } | Sort-Object { $rank[$_] } -Descending | Select-Object -First 1)
            $newerVerdict = if ($parts -contains '' -and $worst -ne 'Gap') { '' } else { $worst }
            $legacyVerdict = $levelVerdict[$linkLevel]
            $bothWays = if (@($workloads | Where-Object { $_.Level -ne $linkLevel }).Count -gt 0) {
                " The newer default link settings differ from DefaultSharingLinkType ($linkCurrent). Set-SPOTenant documents them as replacing it for SharePoint sites and OneDrive but not how Get-SPOTenant reports a tenant where they differ, and the verdict is the same either way: $byLegacy; by the newer settings it is $newerLinks."
            } else { '' }
            if (-not $newerVerdict) {
                $odd = @($linkScopes.Keys | Where-Object { -not $levelVerdict.ContainsKey([string]$linkScopes[$_]) } | ForEach-Object { "$_ = '$($linkScopes[$_])'" })
                Add-TPFinding -ControlId 'SPO-1.2' -State 'NotApplicable' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit -CurrentValue $linkCurrent `
                    -Detail "$($odd -join ' and ') $(if ($odd.Count -gt 1) { 'are not recognized values' } else { 'is not a recognized value' }), so the default link under the newer settings, which Set-SPOTenant documents as replacing DefaultSharingLinkType for SharePoint sites and OneDrive, is not known ($linkCurrent); not assessed."
            } elseif ($newerVerdict -ne $legacyVerdict) {
                Add-TPFinding -ControlId 'SPO-1.2' -State 'NotApplicable' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit -CurrentValue $linkCurrent `
                    -Detail "The newer default link settings differ from DefaultSharingLinkType ($linkCurrent), and the verdict depends on which applies: $byLegacy, $($verdictText[$legacyVerdict]); by the newer settings, which Set-SPOTenant documents as replacing it for SharePoint sites and OneDrive, it is $newerLinks, $($verdictText[$newerVerdict]). How Get-SPOTenant reports a tenant where they differ is not documented, so which default applies is not known; not assessed."
            } elseif ($legacyVerdict -eq 'Satisfied') {
                Add-TPFinding -ControlId 'SPO-1.2' -State 'Satisfied' -Category 'SharePoint' -Title $c.Title -Severity 'Informational' `
                    -CurrentValue $linkCurrent -FrameworkIds $cit
            } elseif ($legacyVerdict -eq 'Partial') {
                Add-TPFinding -ControlId 'SPO-1.2' -State 'Partial' -Category 'SharePoint' -Title $c.Title -Severity $c.Severity `
                    -Detail "The default sharing link is ""People in your organization"" (Internal): not anonymous, but it reaches everyone in the organization rather than only the people the user names. Only ""Specific people"" (Direct) meets the control.$bothWays" `
                    -CurrentValue $linkCurrent -RequiredValue $linkRequired -Remediation $c.Remediation -FrameworkIds $cit
            } else {
                $effect = if ($linkType -eq 'AnonymousAccess' -and -not $anyoneOff) {
                    'The default sharing link is "Anyone with the link": every share a user makes without changing the option creates an unauthenticated link.'
                } elseif ($linkType -eq 'AnonymousAccess') {
                    "The default sharing link is set to ""Anyone with the link"". Anyone links are disabled tenant-wide today (sharing capability '$cap'), but the default is not restricted to specific people or the organization and becomes an unauthenticated link the moment Anyone links are enabled."
                } elseif ($cap -eq 'externalUserAndGuestSharing') {
                    "No default sharing link type is set (None), so the default is the widest link sharing allows. Anyone links are enabled (sharing capability '$cap'), so every share a user makes without changing the option creates an unauthenticated link."
                } elseif ($anyoneOff) {
                    "No default sharing link type is set (None), so the default is the widest link sharing allows. Anyone links are disabled tenant-wide today (sharing capability '$cap'), so it is a link for people in the organization, and it becomes an unauthenticated link the moment Anyone links are enabled."
                } else {
                    'No default sharing link type is set (None), so the default is the widest link sharing allows: an unauthenticated Anyone link when Anyone links are enabled, a link for people in the organization when they are off. The sharing capability was not read, so which it is today is not known.'
                }
                Add-TPFinding -ControlId 'SPO-1.2' -State 'Gap' -Category 'SharePoint' -Title $c.Title -Severity $c.Severity `
                    -Detail "$effect$bothWays" `
                    -CurrentValue $linkCurrent -RequiredValue $linkRequired `
                    -Remediation $c.Remediation -FrameworkIds $cit
            }
        }
    }

    # SPO-1.3 — Legacy authentication blocked (Set-SPOTenant -LegacyAuthProtocolsEnabled)
    $c = Get-TPControlById -ControlId 'SPO-1.3'
    if ($c) {
        $cit = Get-TPFrameworkCitations -ControlId 'SPO-1.3'
        $legacy = Get-TPObjectField -Item $s -Key 'IsLegacyAuthProtocolsEnabled' -Default $null
        if ($null -eq $legacy) {
            Add-TPFinding -ControlId 'SPO-1.3' -State 'NotApplicable' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit `
                -Detail 'Graph did not return isLegacyAuthProtocolsEnabled, so whether SharePoint accepts legacy authentication was not assessed.'
        } elseif ($legacy -eq $false) {
            Add-TPFinding -ControlId 'SPO-1.3' -State 'Satisfied' -Category 'SharePoint' -Title $c.Title -Severity 'Informational' `
                -CurrentValue 'Legacy authentication protocols: disabled' -FrameworkIds $cit
        } else {
            Add-TPFinding -ControlId 'SPO-1.3' -State 'Gap' -Category 'SharePoint' -Title $c.Title -Severity $c.Severity `
                -Detail 'Legacy authentication protocols are enabled for SharePoint. Legacy clients sign in without modern authentication, bypassing MFA and Conditional Access.' `
                -CurrentValue 'IsLegacyAuthProtocolsEnabled = true' -RequiredValue 'IsLegacyAuthProtocolsEnabled = false' `
                -Remediation $c.Remediation -FrameworkIds $cit
        }
    }

    # SPO-1.4 — Guest access expiration (Set-SPOTenant -ExternalUserExpirationRequired)
    $c = Get-TPControlById -ControlId 'SPO-1.4'
    if ($c) {
        $cit = Get-TPFrameworkCitations -ControlId 'SPO-1.4'
        $unread14 = if ($null -ne $shell) { Get-TPSpoShellUnread -Shell $shell -Keys 'ExternalUserExpirationRequired', 'ExternalUserExpireInDays' -BoolKeys 'ExternalUserExpirationRequired' } else { $null }
        if ($cap -eq 'disabled') {
            Add-TPFinding -ControlId 'SPO-1.4' -State 'NotApplicable' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit `
                -Detail 'External sharing is disabled, so there is no guest access to expire.'
        } elseif ($null -eq $shell) {
            Add-TPFinding -ControlId 'SPO-1.4' -State 'NotApplicable' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit -Detail $noShell
        } elseif ($unread14) {
            Add-TPFinding -ControlId 'SPO-1.4' -State 'NotApplicable' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit -Detail $unread14
        } else {
            # Read as True or False ($unread14 above stops any other value).
            $required = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $shell -Key 'ExternalUserExpirationRequired' -Default $null)) -eq $true
            $expDays  = [int](Get-TPObjectField -Item $shell -Key 'ExternalUserExpireInDays' -Default 0)
            # 30 days: CIS Microsoft 365 Foundations v7.0.0 7.2.9 (the setting
            # accepts 30 to 730, so 30 or less means exactly 30).
            if ($required -and $expDays -gt 0 -and $expDays -le 30) {
                Add-TPFinding -ControlId 'SPO-1.4' -State 'Satisfied' -Category 'SharePoint' -Title $c.Title -Severity 'Informational' `
                    -Detail "Guest access expires after $expDays day(s)." -FrameworkIds $cit
            } elseif ($required -and $expDays -gt 30) {
                Add-TPFinding -ControlId 'SPO-1.4' -State 'Partial' -Category 'SharePoint' -Title $c.Title -Severity $c.Severity `
                    -Detail "Guest access expires, but only after $expDays days; the requirement is 30." `
                    -CurrentValue "ExternalUserExpireInDays = $expDays" -RequiredValue 'ExternalUserExpirationRequired = True with ExternalUserExpireInDays = 30' `
                    -Remediation $c.Remediation -FrameworkIds $cit
            } else {
                Add-TPFinding -ControlId 'SPO-1.4' -State 'Gap' -Category 'SharePoint' -Title $c.Title -Severity $c.Severity `
                    -Detail 'Guest access to SharePoint never expires. External users keep access to shared content indefinitely.' `
                    -CurrentValue "ExternalUserExpirationRequired = $required" -RequiredValue 'ExternalUserExpirationRequired = True with ExternalUserExpireInDays = 30' `
                    -Remediation $c.Remediation -FrameworkIds $cit
            }
        }
    }

    # SPO-1.5 — Unmanaged device access (Set-SPOTenant -ConditionalAccessPolicy)
    $c = Get-TPControlById -ControlId 'SPO-1.5'
    if ($c) {
        $cit = Get-TPFrameworkCitations -ControlId 'SPO-1.5'
        $cap15 = [string](Get-TPObjectField -Item $shell -Key 'ConditionalAccessPolicy' -Default '')
        # Microsoft: "Blocking or limiting access on unmanaged devices relies
        # on Microsoft Entra Conditional Access policies"
        # (learn.microsoft.com/sharepoint/control-access-from-unmanaged-devices),
        # and no CA policy can be turned on while Security Defaults is enabled.
        # So beside Security Defaults a restricting value is not credited, and
        # the remediation says Conditional Access comes first.
        $sd15 = (Get-TPSecurityDefaultsState) -eq $true
        $restricting15 = $cap15 -in @('AllowLimitedAccess','BlockAccess','AuthenticationContext')
        if ($null -eq $shell -or -not $cap15) {
            Add-TPFinding -ControlId 'SPO-1.5' -State 'NotApplicable' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit -Detail $noShell
        } elseif ($sd15 -and ($restricting15 -or $cap15 -eq 'AllowFullAccess')) {
            # The generic remediation (Set-SPOTenant ... AllowLimitedAccess)
            # is already done when the value restricts, and would not close
            # this Gap, so that case names the step that would.
            $sdDetail = if ($restricting15) {
                "SharePoint's unmanaged-device setting is $cap15, but Microsoft documents that blocking or limiting access from unmanaged devices relies on Microsoft Entra Conditional Access policies, and none can be in force here, so the setting is not credited."
            } else {
                'Unmanaged devices get full access to SharePoint and OneDrive, including download and sync. Restricting them relies on Microsoft Entra Conditional Access policies.'
            }
            $sdFix = if ($restricting15) {
                "The SharePoint setting is already $cap15 and needs no change. What it relies on is a Microsoft Entra Conditional Access policy (the SharePoint admin center creates one when the setting is saved there); once Security Defaults is off, confirm that policy exists and is On."
            } else { $c.Remediation }
            Add-TPSecurityDefaultsFinding -ControlId 'SPO-1.5' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit -State 'Gap' -Severity $c.Severity `
                -Detail $sdDetail `
                -CurrentValue "ConditionalAccessPolicy = $cap15; Security Defaults enabled (no Conditional Access policy in force)" `
                -RequiredValue 'AllowLimitedAccess (browser-only) or BlockAccess, enforced by an enabled Conditional Access policy' `
                -Remediation $sdFix -NeedsConditionalAccess
        } elseif ($cap15 -eq 'AllowFullAccess') {
            Add-TPFinding -ControlId 'SPO-1.5' -State 'Gap' -Category 'SharePoint' -Title $c.Title -Severity $c.Severity `
                -Detail 'Unmanaged devices get full access to SharePoint and OneDrive, including download and sync.' `
                -CurrentValue 'ConditionalAccessPolicy = AllowFullAccess' -RequiredValue 'AllowLimitedAccess (browser-only) or BlockAccess' `
                -Remediation $c.Remediation -FrameworkIds $cit
        } elseif ($cap15 -eq 'AuthenticationContext') {
            # The restriction lives in whatever Conditional Access policy targets
            # that authentication context, which the tool does not read; Microsoft's
            # recommended values are AllowLimitedAccess or BlockAccess.
            Add-TPFinding -ControlId 'SPO-1.5' -State 'NotApplicable' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit `
                -Detail "Unmanaged device access is delegated to an authentication context (ConditionalAccessPolicy = AuthenticationContext); what it restricts depends on the Conditional Access policy that targets the context, which is not read, so it is not assessed." `
                -CurrentValue 'ConditionalAccessPolicy = AuthenticationContext'
        } elseif ($restricting15) {
            Add-TPFinding -ControlId 'SPO-1.5' -State 'Satisfied' -Category 'SharePoint' -Title $c.Title -Severity 'Informational' `
                -CurrentValue "ConditionalAccessPolicy = $cap15" -FrameworkIds $cit
        } else {
            Add-TPFinding -ControlId 'SPO-1.5' -State 'NotApplicable' -Category 'SharePoint' -Title $c.Title -FrameworkIds $cit `
                -Detail "Unmanaged device access setting '$cap15' is not a recognized value; not assessed."
        }
    }
}

# ── SPO-2.1 OneDrive Sync Client Restricted ───────────────────────────────────
function Test-TPControlSPOOneDriveSync {
    [CmdletBinding()] param()
    $cid = 'SPO-2.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'SharePoint data not collected'; return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $spo 'TenantSettings')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'TenantSettings was not collected; not assessed.'
        return
    }
    # The restriction flag decides it: Remove-SPOTenantSyncClientRestriction
    # turns the feature off but KEEPS the domain GUIDs, so a leftover GUID list
    # read as "restricted" on a tenant where sync is open to any device.
    $restricted = Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettings.IsUnmanagedSyncAppForTenantRestricted' -Default $null
    if ($null -eq $restricted) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Graph did not return isUnmanagedSyncAppForTenantRestricted, so the OneDrive sync restriction was not assessed.'
        return
    }
    $syncDomain = @(Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettings.AllowedDomainGuidsForSyncApp' -Default @())
    if ($restricted -eq $true) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "OneDrive sync is restricted to computers joined to $($syncDomain.Count) allowed Active Directory domain(s)."
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'OneDrive sync is not restricted to managed devices. Personal devices can sync all organizational data.' -Remediation $ctrl.Remediation
    }
}

# ── SPO-2.2 External Sharing Link Expiration ──────────────────────────────────
function Test-TPControlSPOLinkExpiration {
    [CmdletBinding()] param()
    $cid = 'SPO-2.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'SharePoint data not collected'; return
    }
    $sp = Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettingsSPO' -Default $null
    if ($null -eq $sp) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Requires SharePoint Online Management Shell (Connect-SPOService); not connected. Not exposed by Graph. Re-run with -IncludeSharePointShell to read it.'; return
    }
    $cap = [string](Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettings.SharingCapability' -Default '')
    if ($cap -and $cap -ne 'externalUserAndGuestSharing') {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "Anyone links are disabled tenant-wide (sharing capability '$cap'), so there are no Anyone links to expire."
        return
    }
    $unread = Get-TPSpoShellUnread -Shell $sp -Keys 'RequireAnonymousLinksExpireInDays'
    if ($unread) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $unread; return }
    $days = [int](Get-TPObjectField -Item $sp -Key 'RequireAnonymousLinksExpireInDays' -Default -1)
    # Anyone links exist only when the sharing capability allows them (SCuBA:
    # "only applicable if the external sharing slider ... is set to Anyone").
    # With the capability not read, a setting that passes still passes, but a
    # shortfall may concern links nobody can create: not assessed.
    if (-not $cap -and -not ($days -gt 0 -and $days -le 30)) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -CurrentValue "RequireAnonymousLinksExpireInDays = $days" `
            -Detail "RequireAnonymousLinksExpireInDays = $days, but the tenant sharing capability was not read, so whether Anyone links can be created at all is not known; not assessed."
        return
    }
    # The control, CISA SCuBA MS.SHAREPOINT.3.1v1 ("Expiration days for Anyone
    # links SHALL be set to 30 days or less") and its Equivalent mapping in
    # Config/scuba-alignment.json all require 30 days or less. A finite expiry
    # above 30 is part-way: the links do expire, later than required.
    if ($days -gt 0 -and $days -le 30) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "Anonymous ('Anyone') sharing links expire after $days day(s), within the 30 days required." -CurrentValue "RequireAnonymousLinksExpireInDays = $days" -RequiredValue 'RequireAnonymousLinksExpireInDays between 1 and 30'
    } elseif ($days -gt 30) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "Anonymous ('Anyone') sharing links expire, but only after $days days; 30 days or less is required. A forwarded link stays live for the whole period." -CurrentValue "RequireAnonymousLinksExpireInDays = $days" -RequiredValue 'RequireAnonymousLinksExpireInDays between 1 and 30' -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "Anonymous ('Anyone') sharing links never expire (RequireAnonymousLinksExpireInDays = $days). Shared links remain live indefinitely and cannot be recalled once distributed." -CurrentValue "RequireAnonymousLinksExpireInDays = $days (no expiry)" -RequiredValue 'RequireAnonymousLinksExpireInDays between 1 and 30' -Remediation $ctrl.Remediation
    }
}

# ── SPO-2.3 SharePoint Apps Only From Store ───────────────────────────────────
function Test-TPControlSPOAppsFromStore {
    [CmdletBinding()] param()
    $cid = 'SPO-2.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'SharePoint data not collected'; return
    }
    # AppsForSharePointEnabled is not among the fields Invoke-TPCollectSharePoint
    # reads from /admin/sharepoint/settings or Get-SPOTenant — there is no
    # collected value to score here, so the field defaulting to $true made
    # every tenant read Partial regardless of the real setting. Advisory
    # controls with no real check must emit NotApplicable, never Satisfied or
    # Partial.
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title "$($ctrl.Title) (Not collected)" -FrameworkIds $cit -Detail 'App installation from the SharePoint store is not collected by this tool. Review in SharePoint Admin Center > Advanced > API access, or the app catalog settings.'
}

# ── SPO-2.4 Custom Script Disabled ───────────────────────────────────────────
function Test-TPControlSPOCustomScript {
    [CmdletBinding()] param()
    $cid = 'SPO-2.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'SharePoint data not collected'; return
    }
    # Custom script is a PER-SITE flag (Set-SPOSite -DenyAddAndCustomizePages),
    # not a tenant Get-SPOTenant property, so there is no single tenant-wide value
    # to read. Modern tenants block custom script by default; verifying every site
    # requires Get-SPOSite enumeration (out of scope for a tenant-settings read).
    # Advisory: NotApplicable, never Partial. Partial is worth 0.5 toward the
    # compliance score, so an advisory control scored Partial hands every
    # tenant free credit for a verdict this function never computed — and this
    # one computes nothing at all, it only describes where to look. That is the
    # "advisory controls never claim compliance" rule; it was being broken here.
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title "$($ctrl.Title) (Per-site review required)" -Severity 'Low' -FrameworkIds $cit `
        -Detail 'Custom-script permission is controlled per site collection (DenyAddAndCustomizePages), not by a tenant-wide switch. Custom script is blocked by default on modern tenants. Confirm no site collection has been re-enabled for custom script.' `
        -Remediation $ctrl.Remediation
}

# ── SPO-2.5 Third-Party Storage Services Disabled ────────────────────────────
function Test-TPControlSPO3PStorage {
    [CmdletBinding()] param()
    $cid = 'SPO-2.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    # v4.13.0: implemented, and RE-SCOPED to what is actually readable.
    #
    # The control previously claimed to check the admin-center "third-party
    # storage services" toggle, but no Get-SPOTenant property exposes it, which
    # is why it sat as a manual-review placeholder. The connectors that ARE
    # readable are the Teams client third-party storage providers
    # (Get-CsTeamsClientConfiguration: AllowDropBox / AllowBox / AllowGoogleDrive
    # / AllowShareFile), already collected by the Teams collector. Those are the
    # same providers, surfaced through the collaboration client rather than the
    # SharePoint admin page, so the finding assesses them and says plainly which
    # surface it covered — rather than implying it verified a setting it cannot
    # read.
    $tms = Get-TPRawData -Key 'Teams'
    if (-not $tms -or -not $tms.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title `
            -Detail 'Teams client configuration not collected — third-party cloud storage connector state could not be assessed.'
        return
    }
    $client = Get-TPNestedProperty -Object $tms -Path 'Data.ClientConfiguration' -Default $null
    if (-not $client) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title `
            -Detail 'Teams client configuration unavailable (Get-CsTeamsClientConfiguration did not return) — third-party cloud storage connector state could not be assessed.'
        return
    }

    $st = Get-TPTeamsStorageProviderState -ClientConfiguration $client
    if ($st.Unread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "The Teams client configuration did not report $($st.Unread -join ', '), so third-party storage connector state was not assessed."
        return
    }
    $enabled = @($st.Enabled)

    $portalNote = 'Scope note: this verifies the Teams client third-party storage connectors (Get-CsTeamsClientConfiguration). The Microsoft 365 admin center "Third-party storage services" toggle is not exposed to PowerShell and is a separate manual check.'

    if ($enabled.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "No third-party cloud storage providers are enabled in the Teams client ($($st.Checked -join ', ') all off).$($st.Note) $portalNote"
    } else {
        $affected = @($enabled | ForEach-Object { [ordered]@{ DisplayName = $_; Status = 'Enabled' } })
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($enabled.Count) third-party cloud storage provider(s) are enabled in the Teams client: $($enabled -join ', '). Corporate files can be moved into storage the tenant does not control, does not audit and cannot retain or legally hold. $portalNote" `
            -CurrentValue "Enabled: $($enabled -join ', ')" `
            -RequiredValue 'All third-party cloud storage providers disabled' `
            -Remediation $ctrl.Remediation -AffectedObjects $affected
    }
}


# ── SPO-2.6 Email Attestation for Sharing ────────────────────────────────────
function Test-TPControlSPOEmailAttestation {
    [CmdletBinding()] param()
    $cid = 'SPO-2.6'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'SharePoint data not collected'; return
    }
    $sp = Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettingsSPO' -Default $null
    if ($null -eq $sp) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Requires SharePoint Online Management Shell (Connect-SPOService); not connected. Not exposed by Graph. Re-run with -IncludeSharePointShell to read it.'; return
    }
    if ([string](Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettings.SharingCapability' -Default '') -eq 'disabled') {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'External sharing is disabled, so there are no external recipients to attest.'
        return
    }
    $unread = Get-TPSpoShellUnread -Shell $sp -Keys 'EmailAttestationRequired', 'EmailAttestationReAuthDays' -BoolKeys 'EmailAttestationRequired'
    if ($unread) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $unread; return }
    # Read as True or False ($unread above stops any other value).
    $required = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $sp -Key 'EmailAttestationRequired' -Default $null)) -eq $true
    $reauth   = [int](Get-TPObjectField -Item $sp -Key 'EmailAttestationReAuthDays' -Default 0)
    # 15 days or fewer: CIS Microsoft 365 Foundations v7.0.0 7.2.10.
    if ($required -and $reauth -gt 0 -and $reauth -le 15) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "External recipients must periodically re-verify their email to keep access (re-attestation every $reauth day(s))."
    } elseif ($required) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "Email attestation is required, but recipients re-verify only every $reauth day(s); the requirement is 15 days or fewer." -CurrentValue "EmailAttestationReAuthDays = $reauth" -RequiredValue 'EmailAttestationRequired = True, EmailAttestationReAuthDays <= 15' -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Email attestation is not required for external sharing. Recipients of verification-code links are never asked to re-prove control of their mailbox, so forwarded or intercepted links grant lasting access.' -CurrentValue 'EmailAttestationRequired = False' -RequiredValue 'EmailAttestationRequired = True, EmailAttestationReAuthDays <= 15' -Remediation $ctrl.Remediation
    }
}

# ── SPO-2.7 Reauthentication Required for Sharing Links ──────────────────────
function Test-TPControlSPOReauth {
    [CmdletBinding()] param()
    $cid = 'SPO-2.7'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'SharePoint data not collected'; return
    }
    # EmailAttestationReAuthDays comes from Get-SPOTenant (TenantSettingsSPO),
    # not the Graph TenantSettings block — Graph's /admin/sharepoint/settings
    # never returns this field. Same source as SPO-2.6, which reads this exact
    # value under the correct key.
    $sp = Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettingsSPO' -Default $null
    if ($null -eq $sp) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Requires SharePoint Online Management Shell (Connect-SPOService); not connected. Not exposed by Graph. Re-run with -IncludeSharePointShell to read it.'; return
    }
    if ([string](Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettings.SharingCapability' -Default '') -eq 'disabled') {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'External sharing is disabled, so there are no sharing links to reauthenticate.'
        return
    }
    # EmailAttestationReAuthDays applies ONLY when EmailAttestationRequired is
    # on (Set-SPOTenant docs); a leftover day count with attestation off used
    # to read as "Reauthentication required every N day(s)".
    $unread = Get-TPSpoShellUnread -Shell $sp -Keys 'EmailAttestationRequired', 'EmailAttestationReAuthDays' -BoolKeys 'EmailAttestationRequired'
    if ($unread) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $unread; return }
    # Read as True or False ($unread above stops any other value).
    $attest     = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $sp -Key 'EmailAttestationRequired' -Default $null)) -eq $true
    $reauthDays = [int](Get-TPObjectField -Item $sp -Key 'EmailAttestationReAuthDays' -Default 0)
    # 15 days or fewer: CIS Microsoft 365 Foundations v7.0.0 7.2.10 (CISA
    # SCuBA MS.SHAREPOINT.3.3v2 allows 30, so a pass here meets both).
    if ($attest -and $reauthDays -gt 0 -and $reauthDays -le 15) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "External recipients must reauthenticate every $reauthDays day(s)."
    } elseif ($attest -and $reauthDays -gt 15) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "External recipients reauthenticate every $reauthDays days, longer than the required 15." -CurrentValue "EmailAttestationReAuthDays = $reauthDays" -RequiredValue '15 days or fewer' -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'External recipients are never asked to reauthenticate (email attestation is off).' -CurrentValue "EmailAttestationRequired = $attest" -RequiredValue 'EmailAttestationRequired = True, EmailAttestationReAuthDays <= 15' -Remediation $ctrl.Remediation
    }
}

# ── SPO-2.8 OneDrive Sync to Domain-Joined Only ──────────────────────────────
function Test-TPControlSPODomainSync {
    [CmdletBinding()] param()
    $cid = 'SPO-2.8'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'SharePoint data not collected'; return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $spo 'TenantSettings')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'TenantSettings was not collected; not assessed.'
        return
    }
    # These are Active Directory DOMAIN GUIDs (Set-SPOTenantSyncClientRestriction
    # -DomainGuids), not tenant GUIDs, and the setting limits which computers
    # can sync — it does not block syncing to another tenant. The flag decides:
    # a disabled restriction keeps its GUID list.
    $restricted   = Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettings.IsUnmanagedSyncAppForTenantRestricted' -Default $null
    if ($null -eq $restricted) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Graph did not return isUnmanagedSyncAppForTenantRestricted, so the OneDrive sync restriction was not assessed.'
        return
    }
    $allowedGuids = @(Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettings.AllowedDomainGuidsForSyncApp' -Default @())
    if ($restricted -eq $true -and $allowedGuids.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "OneDrive sync is restricted to computers joined to $($allowedGuids.Count) allowed Active Directory domain(s)."
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'OneDrive sync is not restricted to computers joined to allowed Active Directory domains. Personal and unmanaged computers can sync corporate data.' -Remediation $ctrl.Remediation
    }
}

# ── SPO-3.1 Site Collection Admin Access Reviewed ────────────────────────────
function Test-TPControlSPOSiteAdmins {
    [CmdletBinding()] param()
    $cid = 'SPO-3.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'SharePoint data not collected'; return
    }
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
        -Title "$($ctrl.Title) (Manual review required)" -Severity 'Medium' -FrameworkIds $cit `
        -Detail 'This control requires manual verification — enumerating site collection administrators means querying every site individually, which does not scale to a full tenant within an assessment run. Review them in SharePoint Admin Center > Sites > Active sites.' `
        -Remediation $ctrl.Remediation
}

# ── SPO-3.2 SharePoint Sharing Notifications Enabled ─────────────────────────
function Test-TPControlSPOSharingNotifications {
    [CmdletBinding()] param()
    $cid = 'SPO-3.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'SharePoint data not collected'; return
    }
    $sp = Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettingsSPO' -Default $null
    if ($null -eq $sp) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title `
            -Detail 'Requires SharePoint Online Management Shell (Connect-SPOService); not connected. Not exposed by Graph. Re-run with -IncludeSharePointShell to read it.'; return
    }
    $unread = Get-TPSpoShellUnread -Shell $sp -Keys 'NotifyOwnersWhenItemsReshared' -BoolKeys 'NotifyOwnersWhenItemsReshared'
    if ($unread) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $unread; return }
    # Read as True or False ($unread above stops any other value).
    $notify = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $sp -Key 'NotifyOwnersWhenItemsReshared' -Default $null)) -eq $true
    if ($notify) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'Site owners are notified when their content is reshared — unexpected resharing is visible for review.'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Owners are not notified when items are reshared. Content can spread to new external parties without the owner ever knowing.' -CurrentValue 'NotifyOwnersWhenItemsReshared = False' -RequiredValue 'NotifyOwnersWhenItemsReshared = True' -Remediation $ctrl.Remediation
    }
}

# ── SPO-3.3 OneDrive Version History Enabled ──────────────────────────────────
function Test-TPControlSPOVersionHistory {
    [CmdletBinding()] param()
    $cid = 'SPO-3.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'SharePoint data not collected'; return
    }
    # Assesses the ORG-WIDE version-history default (Get-SPOTenant) applied to new
    # document libraries / OneDrive accounts — the setting behind SharePoint Admin
    # Center > Settings > Version history limits, and the org's ransomware-recovery
    # baseline. Per-site overrides aren't covered (that needs per-site enumeration);
    # the tenant default is the governing, assessable signal.
    $sp = $spo.Data['TenantSettingsSPO']
    if (-not $sp) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'SharePoint Management Shell (Get-SPOTenant) data not collected — version-history default not assessed. Requires a Connect-SPOService session (re-run with -IncludeSharePointShell).'
        return
    }
    $autoTrimRaw = Get-TPObjectField -Item $sp -Key 'EnableAutoExpirationVersionTrim' -Default $null
    $majorRaw    = Get-TPObjectField -Item $sp -Key 'MajorVersionLimit' -Default $null
    $autoTrim    = $autoTrimRaw -eq $true
    $majorLimit  = [int]($majorRaw ?? 0)
    # Unread is not "off" or 0: without the limit there is no count to judge,
    # and with trimming unread a limit under 100 may not be what applies.
    if (-not $autoTrim -and ($null -eq $majorRaw -or ($null -eq $autoTrimRaw -and $majorLimit -lt 100))) {
        $unread = Get-TPSpoShellUnread -Shell $sp -Keys 'EnableAutoExpirationVersionTrim', 'MajorVersionLimit'
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $unread
        return
    }
    if ($autoTrim) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'Automatic version-history trimming is the org default (EnableAutoExpirationVersionTrim = $true). New document libraries keep an intelligent version set — files can be rolled back after ransomware encryption.' `
            -CurrentValue 'Automatic version expiration (intelligent retention)'
    } elseif ($majorLimit -ge 100) {
        # Manual limits keep versions by count AND by age. Microsoft: fewer than
        # 100 versions or an expiration under 30 days "isn't recommended"
        # (SharePoint version history limits); 0 means versions never expire.
        $expireRaw = Get-TPObjectField -Item $sp -Key 'ExpireVersionsAfterDays' -Default $null
        $expireDays = 0
        if ($null -eq $expireRaw -or -not [int]::TryParse([string]$expireRaw, [ref]$expireDays)) {
            $unread = Get-TPSpoShellUnread -Shell $sp -Keys 'ExpireVersionsAfterDays'
            Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
                -Detail "The org default keeps $majorLimit major versions per file, but how long they are kept was not read. $unread"
        } elseif ($expireDays -eq 0 -or $expireDays -ge 30) {
            $age = if ($expireDays -eq 0) { 'kept without an age limit' } else { "kept for $expireDays days" }
            Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
                -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
                -Detail "The org default keeps $majorLimit major versions per file, $age — adequate for ransomware recovery (>= 100 versions, no expiration or >= 30 days)." `
                -CurrentValue "MajorVersionLimit = $majorLimit, ExpireVersionsAfterDays = $expireDays"
        } else {
            Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category `
                -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
                -Detail "The org default keeps $majorLimit major versions per file, but versions expire after $expireDays days. Microsoft does not recommend an expiration under 30 days: an encryption noticed later than that cannot be rolled back." `
                -CurrentValue "MajorVersionLimit = $majorLimit, ExpireVersionsAfterDays = $expireDays" `
                -RequiredValue 'Automatic version trimming, or >= 100 major versions with no expiration or >= 30 days' `
                -Remediation $ctrl.Remediation
        }
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "The org-wide version-history default keeps only $majorLimit major version(s) per file and automatic trimming is off. Too few versions to reliably roll back files after ransomware encryption or accidental overwrite." `
            -CurrentValue "MajorVersionLimit = $majorLimit, EnableAutoExpirationVersionTrim = `$false" `
            -RequiredValue 'Automatic version trimming, or >= 100 major versions' `
            -Remediation $ctrl.Remediation
    }
}

# ── SPO-3.4 SharePoint Guest Access Expiration Enabled ────────────────────────
function Test-TPControlSPOGuestExpiry {
    [CmdletBinding()] param()
    $cid = 'SPO-3.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'SharePoint data not collected'; return
    }
    $sp = Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettingsSPO' -Default $null
    if ($null -eq $sp) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title `
            -Detail 'Requires SharePoint Online Management Shell (Connect-SPOService); not connected. Not exposed by Graph. Re-run with -IncludeSharePointShell to read it.'; return
    }
    if ([string](Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettings.SharingCapability' -Default '') -eq 'disabled') {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'External sharing is disabled, so there is no guest access to expire.'
        return
    }
    $unread = Get-TPSpoShellUnread -Shell $sp -Keys 'ExternalUserExpirationRequired', 'ExternalUserExpireInDays' -BoolKeys 'ExternalUserExpirationRequired'
    if ($unread) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $unread; return }
    # Read as True or False ($unread above stops any other value).
    $required = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $sp -Key 'ExternalUserExpirationRequired' -Default $null)) -eq $true
    $expDays  = [int](Get-TPObjectField -Item $sp -Key 'ExternalUserExpireInDays' -Default 0)
    # 30 days, as SPO-1.4 (CIS Microsoft 365 Foundations v7.0.0 7.2.9).
    if ($required -and $expDays -gt 0 -and $expDays -le 30) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "Guest (external user) access automatically expires after $expDays day(s)."
    } elseif ($required -and $expDays -gt 30) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "Guest access expires, but only after $expDays days; the requirement is 30." -CurrentValue "ExternalUserExpireInDays = $expDays" -RequiredValue 'ExternalUserExpirationRequired = True with ExternalUserExpireInDays = 30' -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Guest access never automatically expires (ExternalUserExpirationRequired off). External users retain access to shared content indefinitely, accumulating stale standing access.' -CurrentValue "ExternalUserExpirationRequired = $required" -RequiredValue 'ExternalUserExpirationRequired = True with ExternalUserExpireInDays = 30' -Remediation $ctrl.Remediation
    }
}