#Requires -Version 7.6
#
# Test-TPControlTeams.ps1
# Evaluates Microsoft Teams controls. Reads: Get-TPRawData -Key 'Teams'
# (TMS-1.5 and TMS-3.4 read 'Purview'; TMS-1.6 reads the Entra guest-invite
# setting from AAD-IdentityGovernance / AAD-AuthPolicies).
#
# Controls: TMS-1.1 through TMS-4.4 (TMS-5.x are in Test-TPControlCollabCis.ps1).
#   Config/controls.json is authoritative — each control's EvaluatorFunction
#   names the function in this file that scores it.
#
# Every setting is read as collected: a property the Teams module did not
# return is $null and reported "not assessed", never defaulted to the secure
# or the insecure value. A per-user policy setting is judged across every
# policy in force (Resolve-TPTeamsPolicyVerdict, Lib/Get-TPTeamsPoliciesInForce.ps1):
# Global plus each instance assigned to a user or group; Global alone never passes. Settings Microsoft has retired or that the platform
# enforces on its own are reported as such rather than scored.
#

# The collected section, or $null when it was not collected.
function Get-TPTeamsSection {
    [CmdletBinding()]
    param([AllowNull()] $Teams, [Parameter(Mandatory)] [string] $Name)
    if (-not $Teams -or -not $Teams.Success) { return $null }
    if (-not (Test-TPSectionCollected $Teams $Name)) { return $null }
    return (Get-TPNestedProperty -Object $Teams -Path "Data.$Name" -Default $null)
}

# Federation mode from Get-CsTenantFederationConfiguration:
#   Disabled  — no external (federated) access at all
#   AllowList — only the listed domains
#   BlockList — every domain except the listed ones
#   Open      — every domain
# $null when AllowFederatedUsers was not returned.
function Get-TPTeamsFederationMode {
    [CmdletBinding()]
    param([AllowNull()] $Federation)
    if (-not $Federation) { return $null }
    $on = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $Federation -Key 'AllowFederatedUsers' -Default $null)
    if ($null -eq $on) { return $null }
    if (-not $on) { return 'Disabled' }
    if (@(Get-TPObjectField -Item $Federation -Key 'AllowedDomains' -Default @() | Where-Object { $_ }).Count -gt 0) { return 'AllowList' }
    if (@(Get-TPObjectField -Item $Federation -Key 'BlockedDomains' -Default @() | Where-Object { $_ }).Count -gt 0) { return 'BlockList' }
    return 'Open'
}

# Who can federate is decided per user. The tenant federation configuration sets the
# organization's domains; each external access policy in force can turn federation off for its
# users (EnableFederationAccess), and CommunicationWithExternalOrgs either follows the tenant
# (OrganizationDefault, the default) or names its own domain rule (Learn, Set-CsExternalAccessPolicy).
# A policy that turns federation off still carries a failing tenant verdict, because the tenant
# configuration is what CIS 8.2.1 audits (so these controls are never looser than the benchmark).
# Precedence (Learn, "Manage external meetings and chat with people and organizations using
# Microsoft identities"): the domain rule of a custom policy assigned to a user "takes precedence
# over organization settings", and users on it "communicate with domains specified within the
# policy, and not domains defined at the organization settings"; with AllowFederatedUsers = False
# "the granular domain controls defined in your policies don't work", so the tenant decides. The
# Global policy is documented as always "Use organization settings"; a Global policy returning
# another rule is undocumented and not assessed. $ModeResult maps a mode (Disabled, AllowList,
# BlockList, Open) and its domain count to @{ State; Value; Detail } for the calling control.
function Resolve-TPTeamsFederationVerdict {
    [CmdletBinding()]
    param([AllowNull()] $Teams, [Parameter(Mandatory)] [scriptblock] $ModeResult)
    $fed    = Get-TPTeamsSection -Teams $Teams -Name 'FederationConfig'
    $mode   = Get-TPTeamsFederationMode -Federation $fed
    $tenant = if ($mode) {
        $n = if ($mode -eq 'AllowList') { @(Get-TPObjectField -Item $fed -Key 'AllowedDomains' -Default @() | Where-Object { $_ }).Count } elseif ($mode -eq 'BlockList') { @(Get-TPObjectField -Item $fed -Key 'BlockedDomains' -Default @() | Where-Object { $_ }).Count } else { 0 }
        & $ModeResult $mode $n
    } else { $null }
    $ctx = @{ Tenant = $tenant; Mode = $mode; ModeResult = $ModeResult }
    Resolve-TPTeamsPolicyVerdict -Teams $Teams -PolicyType 'ExternalAccessPolicy' -Context $ctx -Judge {
        param($p, $c, $entry)
        $on = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $p -Key 'EnableFederationAccess' -Default $null)
        if ($null -eq $on) { return @{ State = 'Unread'; Value = 'EnableFederationAccess not returned' } }
        if ($null -eq $c.Tenant) { return @{ State = 'Unread'; Value = 'tenant federation configuration (AllowFederatedUsers) not read' } }
        # Federation off for this policy's users. The tenant configuration is still the setting
        # the benchmark audits (CIS 8.2.1), so one that falls short keeps its verdict here.
        if ($on -eq $false) {
            if ($c.Tenant.State -eq 'Satisfied') { return @{ State = 'Satisfied'; Value = 'EnableFederationAccess = False'; Detail = 'Users on this policy cannot communicate with other organizations.' } }
            return @{ State = $c.Tenant.State; Value = "EnableFederationAccess = False; tenant: $($c.Tenant.Value)"; Detail = $c.Tenant.Detail; Severity = [string](Get-TPObjectField -Item $c.Tenant -Key 'Severity' -Default '') }
        }
        $comm = [string](Get-TPObjectField -Item $p -Key 'CommunicationWithExternalOrgs' -Default '')
        if (-not $comm) { return @{ State = 'Unread'; Value = 'CommunicationWithExternalOrgs not returned' } }
        if ($comm -eq 'OrganizationDefault') {
            $t = $c.Tenant
            return @{ State = $t.State; Value = "CommunicationWithExternalOrgs = OrganizationDefault; tenant: $($t.Value)"; Detail = $t.Detail; Severity = [string](Get-TPObjectField -Item $t -Key 'Severity' -Default '') }
        }
        $allowed = @(Get-TPObjectField -Item $p -Key 'AllowedExternalDomains' -Default @() | Where-Object { $_ })
        $blocked = @(Get-TPObjectField -Item $p -Key 'BlockedExternalDomains' -Default @() | Where-Object { $_ })
        $own = switch ($comm) {
            'BlockAllExternalDomains'      { @('Disabled', 0) }
            'AllowSpecificExternalDomains' { if ($allowed.Count -gt 0) { @('AllowList', $allowed.Count) } else { @('Disabled', 0) } }
            'BlockSpecificExternalDomains' { if ($blocked.Count -gt 0) { @('BlockList', $blocked.Count) } else { @('Open', 0) } }
            'AllowAllExternalDomains'      { @('Open', 0) }
            default                        { $null }
        }
        if ($null -eq $own) { return @{ State = 'Unread'; Value = "CommunicationWithExternalOrgs = $comm (not a documented value)" } }
        # Federation off for the organization: a policy's own domain rule has no effect.
        if ($c.Mode -eq 'Disabled') {
            $t = $c.Tenant
            return @{ State = $t.State; Value = "CommunicationWithExternalOrgs = $comm, which has no effect while AllowFederatedUsers = False; tenant: $($t.Value)"; Detail = $t.Detail; Severity = [string](Get-TPObjectField -Item $t -Key 'Severity' -Default '') }
        }
        $r = & $c.ModeResult $own[0] $own[1]
        if ($r.State -eq $c.Tenant.State) { return @{ State = $r.State; Value = "CommunicationWithExternalOrgs = $comm ($($r.Value)); tenant: $($c.Tenant.Value)"; Detail = $r.Detail; Severity = [string](Get-TPObjectField -Item $r -Key 'Severity' -Default '') } }
        # Which policy this is decides the rule, so a policy not identified as Global or custom
        # (no entry, or no Global flag) is not assessed rather than read as custom.
        $isGlobal = Get-TPObjectField -Item $entry -Key 'Global' -Default $null
        if ($isGlobal -isnot [bool]) {
            return @{ State = 'Unread'; Value = "CommunicationWithExternalOrgs = $comm on a policy not identified as Global or custom; which rule applies to its users was not established" }
        }
        if ($isGlobal) {
            return @{ State = 'Unread'; Value = "CommunicationWithExternalOrgs = $comm on the Global policy, which Learn documents as always following the organization settings; how Teams applies it there is not documented" }
        }
        # A custom policy's own domain rule takes precedence over the organization settings.
        return @{ State = $r.State; Value = "CommunicationWithExternalOrgs = $comm ($($r.Value)), which takes precedence over the tenant configuration ($($c.Tenant.Value)) for these users"; Detail = $r.Detail; Severity = [string](Get-TPObjectField -Item $r -Key 'Severity' -Default '') }
    }
}

# Teams live events were retired on June 30, 2026, but Microsoft supports events
# scheduled before that date through February 28, 2027. A date given without a
# time zone is honored everywhere on Earth: the window ends at the start of
# March 1, 2027 in the last time zone (UTC-12), which is 2027-03-01T12:00Z, so an
# assessment run anywhere on February 28 still judges the setting. A pure
# function so the boundary is testable; $Now is UTC.
function Test-TPLiveEventsSupported {
    [CmdletBinding()]
    param([datetime] $Now = [datetime]::UtcNow)
    $supportEnds = [datetime]::new(2027, 3, 1, 12, 0, 0, [System.DateTimeKind]::Utc)
    return [bool]($Now.ToUniversalTime() -lt $supportEnds)
}

# Third-party storage connectors in the Teams client (TMS-2.3, SPO-2.5).
# Egnyte is reported only by newer MicrosoftTeams modules; when absent it is
# named as unchecked rather than assumed off.
function Get-TPTeamsStorageProviderState {
    [CmdletBinding()]
    param([AllowNull()] $ClientConfiguration)
    $core = [ordered]@{ Dropbox = 'AllowDropBox'; Box = 'AllowBox'; 'Google Drive' = 'AllowGoogleDrive'; ShareFile = 'AllowShareFile' }
    $enabled = @(); $unread = @(); $checked = @()
    foreach ($k in $core.Keys) {
        $v = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $ClientConfiguration -Key $core[$k] -Default $null)
        if ($null -eq $v) { $unread += $k } else { $checked += $k; if ($v) { $enabled += $k } }
    }
    $note = ''
    $eg = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $ClientConfiguration -Key 'AllowEgnyte' -Default $null)
    if ($null -eq $eg) { $note = ' Egnyte was not reported by this MicrosoftTeams module version and was not checked.' }
    else { $checked += 'Egnyte'; if ($eg) { $enabled += 'Egnyte' } }
    return @{ Enabled = $enabled; Unread = $unread; Checked = $checked; Note = $note }
}

function Test-TPControlTeams {
    [CmdletBinding()] param()
    $raw = Get-TPRawData -Key 'Teams'
    if (-not $raw -or -not $raw.Success) {
        foreach ($cid in @('TMS-1.1','TMS-1.3','TMS-1.2','TMS-1.4','TMS-1.6')) {
            $c = Get-TPControlById -ControlId $cid
            if ($c) {
                Add-TPFinding -ControlId $cid -State 'NotApplicable' `
                    -Category 'Teams' -Title $c.Title -FrameworkIds (Get-TPFrameworkCitations -ControlId $cid) `
                    -Detail 'Teams collector did not run.'
            }
        }
        return
    }

    $fed  = Get-TPTeamsSection -Teams $raw -Name 'FederationConfig'
    $mcfg = Get-TPTeamsSection -Teams $raw -Name 'MeetingConfiguration'
    $cli  = Get-TPTeamsSection -Teams $raw -Name 'ClientConfiguration'

    # TMS-1.1 — External federation, judged on every external access policy in force.
    $c = Get-TPControlById -ControlId 'TMS-1.1'
    if ($c) {
        $v = Resolve-TPTeamsFederationVerdict -Teams $raw -ModeResult {
            param($m, $n)
            switch ($m) {
                'Disabled'  { @{ State = 'Satisfied'; Value = 'external federation disabled'; Detail = 'External federation is disabled.' } }
                'AllowList' { @{ State = 'Satisfied'; Value = "allow-list of $n domain(s)"; Detail = "Federation is restricted to $n allowlisted domain(s)." } }
                'BlockList' { @{ State = 'Partial'; Value = "blocklist of $n domain(s)"; Severity = 'Medium'; Detail = "Federation is open to every domain except $n blocked domain(s). Any other Teams tenant can reach these users." } }
                default     { @{ State = 'Gap'; Value = 'all external domains allowed'; Detail = 'Federation is enabled with no allow-list: any Teams tenant can communicate with these users.' } }
            }
        }
        Add-TPTeamsPolicyFinding -ControlId 'TMS-1.1' -Control $c -Citations (Get-TPFrameworkCitations -ControlId 'TMS-1.1') -Verdict $v -RequiredValue 'Allow-list of trusted domains, or federation disabled, for every external access policy in force'
    }

    # TMS-1.3 — Anonymous meeting join. Blocked org-wide by
    # DisableAnonymousJoin or per policy by AllowAnonymousUsersToJoinMeeting.
    # Allowed but held in the lobby is part-way; admitted straight in is the Gap.
    $c = Get-TPControlById -ControlId 'TMS-1.3'
    if ($c) {
        $cit   = Get-TPFrameworkCitations -ControlId 'TMS-1.3'
        $orgNo = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $mcfg -Key 'DisableAnonymousJoin' -Default $null)
        if ($orgNo -eq $true) {
            Add-TPFinding -ControlId 'TMS-1.3' -State 'Satisfied' -Category 'Teams' -Title $c.Title -Severity 'Informational' -FrameworkIds $cit -CurrentValue 'Anonymous join: blocked organization-wide (DisableAnonymousJoin)'
        } else {
            $v = Resolve-TPTeamsPolicyVerdict -Teams $raw -PolicyType 'MeetingPolicy' -Context $orgNo -Judge {
                param($m, $org)
                $join  = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $m -Key 'AllowAnonymousUsersToJoinMeeting' -Default $null)
                $admit = [string](Get-TPObjectField -Item $m -Key 'AutoAdmittedUsers' -Default '')
                if ($join -eq $false) { return @{ State = 'Satisfied'; Value = 'AllowAnonymousUsersToJoinMeeting = False'; Detail = 'Anonymous users cannot join meetings.' } }
                if ($null -eq $join) { return @{ State = 'Unread'; Value = 'AllowAnonymousUsersToJoinMeeting not returned' } }
                if ($null -eq $org) { return @{ State = 'Unread'; Value = 'AllowAnonymousUsersToJoinMeeting = True, and the organization-wide DisableAnonymousJoin was not read' } }
                if (-not $admit) { return @{ State = 'Unread'; Value = 'AllowAnonymousUsersToJoinMeeting = True; AutoAdmittedUsers not returned' } }
                if ($admit -eq 'Everyone') { return @{ State = 'Gap'; Value = 'AllowAnonymousUsersToJoinMeeting = True; AutoAdmittedUsers = Everyone'; Detail = 'Anonymous users can join meetings and everyone bypasses the lobby, so an unauthenticated attendee with the link is admitted without anyone letting them in.' } }
                return @{ State = 'Partial'; Value = "AllowAnonymousUsersToJoinMeeting = True; AutoAdmittedUsers = $admit"; Detail = 'Anonymous users can join meetings, but wait in the lobby until admitted.' }
            }
            Add-TPTeamsPolicyFinding -ControlId 'TMS-1.3' -Control $c -Citations $cit -Verdict $v -RequiredValue 'AllowAnonymousUsersToJoinMeeting = False (or DisableAnonymousJoin = True organization-wide)'
        }
    }

    # TMS-1.2 — Teams consumer (personal account) access
    $c = Get-TPControlById -ControlId 'TMS-1.2'
    if ($c) {
        $cit = Get-TPFrameworkCitations -ControlId 'TMS-1.2'
        $consumer = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $fed -Key 'AllowTeamsConsumer' -Default $null)
        $inbound  = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $fed -Key 'AllowTeamsConsumerInbound' -Default $null)
        if ($consumer -eq $false) {
            Add-TPFinding -ControlId 'TMS-1.2' -State 'Satisfied' -Category 'Teams' -Title $c.Title -Severity 'Informational' -FrameworkIds $cit -CurrentValue 'Consumer Teams: blocked'
        } elseif ($null -eq $consumer -or $null -eq $inbound) {
            Add-TPFinding -ControlId 'TMS-1.2' -State 'NotApplicable' -Category 'Teams' -Title $c.Title -FrameworkIds $cit `
                -Detail 'AllowTeamsConsumer / AllowTeamsConsumerInbound were not collected; not assessed.'
        } elseif ($inbound -eq $false) {
            Add-TPFinding -ControlId 'TMS-1.2' -State 'Partial' -Category 'Teams' -Title $c.Title -Severity 'Medium' -FrameworkIds $cit `
                -Detail 'Users can start chats with personal (consumer) Teams accounts, but consumer accounts cannot start a conversation with them.' `
                -CurrentValue 'AllowTeamsConsumer = True; AllowTeamsConsumerInbound = False' -RequiredValue 'AllowTeamsConsumer = False' -Remediation $c.Remediation
        } else {
            Add-TPFinding -ControlId 'TMS-1.2' -State 'Gap' -Category 'Teams' -Title $c.Title -Severity $c.Severity -FrameworkIds $cit `
                -Detail 'Personal (consumer) Teams accounts can find and message users in this tenant — an unverified identity reaching staff directly, outside email filtering.' `
                -CurrentValue 'AllowTeamsConsumer = True; AllowTeamsConsumerInbound = True' -RequiredValue 'AllowTeamsConsumer = False' -Remediation $c.Remediation
        }
    }

    # TMS-1.4 — External participants cannot take or request screen control
    $c = Get-TPControlById -ControlId 'TMS-1.4'
    if ($c) {
        $cit = Get-TPFrameworkCitations -ControlId 'TMS-1.4'
        $v = Resolve-TPTeamsPolicyVerdict -Teams $raw -PolicyType 'MeetingPolicy' -Judge {
            param($m)
            $give = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $m -Key 'AllowExternalParticipantGiveRequestControl' -Default $null)
            if ($null -eq $give) { return @{ State = 'Unread'; Value = 'AllowExternalParticipantGiveRequestControl not returned' } }
            if ($give -eq $false) { return @{ State = 'Satisfied'; Value = 'AllowExternalParticipantGiveRequestControl = False'; Detail = 'External participants cannot give or request control of a shared screen.' } }
            return @{ State = 'Gap'; Value = 'AllowExternalParticipantGiveRequestControl = True'; Detail = 'External participants can give or request control of a shared screen, so a participant from outside the organization can operate a presenter''s desktop once control is accepted.' }
        }
        Add-TPTeamsPolicyFinding -ControlId 'TMS-1.4' -Control $c -Citations $cit -Verdict $v -RequiredValue 'AllowExternalParticipantGiveRequestControl = False'
    }

    # TMS-1.5 is scored by Test-TPControlTeamsRecordingRetention (Purview).

    # TMS-1.6 — Guest access controlled: off in Teams, or on with invitations
    # limited to admins and the Guest Inviter role (Entra allowInvitesFrom).
    $c = Get-TPControlById -ControlId 'TMS-1.6'
    if ($c) {
        $cit = Get-TPFrameworkCitations -ControlId 'TMS-1.6'
        $guest = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $cli -Key 'AllowGuestUser' -Default $null)
        $invites = ''
        foreach ($src in @(@{ K = 'AAD-IdentityGovernance'; P = 'Data.ExternalCollab.AllowInvitesFrom' }, @{ K = 'AAD-AuthPolicies'; P = 'Data.AuthorizationPolicy.AllowInvitesFrom' })) {
            $r = Get-TPRawData -Key $src.K
            if ($r -and $r.Success) {
                $v = [string](Get-TPNestedProperty -Object $r -Path $src.P -Default '')
                if ($v -and $v -ne 'unknown') { $invites = $v; break }
            }
        }
        if ($null -eq $guest) {
            Add-TPFinding -ControlId 'TMS-1.6' -State 'NotApplicable' -Category 'Teams' -Title $c.Title -FrameworkIds $cit -Detail 'AllowGuestUser (Teams client configuration) was not collected; not assessed.'
        } elseif (-not $guest) {
            Add-TPFinding -ControlId 'TMS-1.6' -State 'Satisfied' -Category 'Teams' -Title $c.Title -Severity 'Informational' -FrameworkIds $cit -CurrentValue 'Teams guest access: off'
        } elseif (-not $invites) {
            Add-TPFinding -ControlId 'TMS-1.6' -State 'NotApplicable' -Category 'Teams' -Title $c.Title -FrameworkIds $cit `
                -Detail 'Teams guest access is on, but who may invite guests (Entra allowInvitesFrom) was not collected; not assessed.'
        } elseif ($invites -in @('none','adminsAndGuestInviters')) {
            Add-TPFinding -ControlId 'TMS-1.6' -State 'Satisfied' -Category 'Teams' -Title $c.Title -Severity 'Informational' -FrameworkIds $cit `
                -CurrentValue "Teams guest access on; invitations limited ($invites)"
        } elseif ($invites -eq 'adminsGuestInvitersAndAllMembers') {
            Add-TPFinding -ControlId 'TMS-1.6' -State 'Partial' -Category 'Teams' -Title $c.Title -Severity 'Medium' -FrameworkIds $cit `
                -Detail 'Teams guest access is on and every member can invite guests (guests themselves cannot).' `
                -CurrentValue "AllowGuestUser = True; allowInvitesFrom = $invites" -RequiredValue 'Invitations limited to admins and the Guest Inviter role, or Teams guest access off' -Remediation $c.Remediation
        } else {
            Add-TPFinding -ControlId 'TMS-1.6' -State 'Gap' -Category 'Teams' -Title $c.Title -Severity $c.Severity -FrameworkIds $cit `
                -Detail "Teams guest access is on and invitations are open to everyone, including existing guests (allowInvitesFrom = $invites)." `
                -CurrentValue "AllowGuestUser = True; allowInvitesFrom = $invites" -RequiredValue 'Invitations limited to admins and the Guest Inviter role, or Teams guest access off' -Remediation $c.Remediation
        }
    }
}

# ── TMS-1.5 Recording Storage in Organization ────────────────────────────────
# Meeting recordings are always saved to the organizer's OneDrive (or the
# channel's SharePoint site); what the control asks is whether an
# organization retention policy governs them there.
function Test-TPControlTeamsRecordingRetention {
    [CmdletBinding()] param()
    $cid = 'TMS-1.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success -or -not (Test-TPSectionCollected $pvw 'RetentionPolicies')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category 'Teams' -Title $ctrl.Title -FrameworkIds $cit `
            -Detail ('Purview retention policies were not collected, so whether a retention policy covers the OneDrive and SharePoint locations holding meeting recordings was not assessed.' + (Get-TPSectionNotCollectedReason -Raw $pvw -Section 'RetentionPolicies'))
        return
    }
    # Judged from the enabled policies' locations, never Workload, which Microsoft documents as
    # listing every workload whatever the policy applies to (Get-TPRetentionCoverage, PVW-2.5).
    $cov = Get-TPRetentionCoverage -Policies @(Get-TPObjectField -Item $pvw.Data -Key 'RetentionPolicies' -Default @())
    $req = 'Enabled retention policies covering OneDrive and SharePoint'
    $off = if (@($cov.DisabledNames).Count -gt 0) { " Turned off, not counted: $(@($cov.DisabledNames) -join ', ')." } else { '' }
    if ($cov.PolicyCount -gt 0 -and -not $cov.LocationsRead) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category 'Teams' -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Retention policy locations were not read with -DistributionDetail (an older results file or module), and Workload lists every workload whatever a policy covers, so whether OneDrive and SharePoint are covered was not assessed.'
        return
    }
    $od = @($cov.Covered['OneDriveForBusiness']).Count -gt 0
    $sp = @($cov.Covered['SharePoint']).Count -gt 0
    if ($od -and $sp) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category 'Teams' -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Enabled retention policies cover both OneDrive (meeting recordings; $(@($cov.Covered['OneDriveForBusiness']) -join ', ')) and SharePoint (channel meeting recordings; $(@($cov.Covered['SharePoint']) -join ', '))."
        return
    }
    $missing = @(if (-not $od) { 'OneDrive, where meeting recordings are saved' }; if (-not $sp) { 'SharePoint, where channel meeting recordings are saved' })
    if (@($cov.Adaptive).Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category 'Teams' -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "No static location covers $($missing -join ' or '), but enabled adaptive-scope policies ($(@($cov.Adaptive) -join ', ')) may; adaptive scope membership is not read, so this was not assessed.$off"
    } elseif ($od -or $sp) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category 'Teams' -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "An enabled retention policy covers one of the recording locations but not $($missing -join ' or ').$off" `
            -RequiredValue $req -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category 'Teams' -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "No enabled retention policy covers OneDrive or SharePoint, so meeting recordings can be deleted by their owner with nothing retained.$off" `
            -RequiredValue $req -Remediation $ctrl.Remediation
    }
}

# ── TMS-2.1 Skype User Contact Disabled ──────────────────────────────────────
function Test-TPControlTeamsSkype {
    [CmdletBinding()] param()
    $cid = 'TMS-2.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    # Microsoft ended Skype consumer interoperability with Teams on May 5,
    # 2025 and AllowPublicUsers can no longer be used, so there is no longer
    # a path for a Skype user to reach the tenant and nothing to score.
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
        -Detail 'Retired by Microsoft: Skype consumer interoperability with Teams ended on May 5, 2025 and the AllowPublicUsers setting no longer has any effect. Personal-account access is assessed under TMS-1.2.'
}

# ── TMS-2.2 Unverified App Publisher Blocked ─────────────────────────────────
function Test-TPControlTeamsUnverifiedApps {
    [CmdletBinding()] param()
    $cid = 'TMS-2.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    # Teams app availability is now managed per app in the Teams admin
    # center (app-centric management) and org-wide app settings; neither is
    # read by this tool. It used to look for a section no collector wrote.
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
        -Detail 'Requires manual verification: Teams app availability (Teams admin center > Teams apps > Manage apps and Org-wide app settings) is not read by this assessment. Confirm third-party apps are limited to reviewed, verified publishers.'
}

# ── TMS-2.3 Third-Party App Storage Disabled ─────────────────────────────────
function Test-TPControlTeams3PStorage {
    [CmdletBinding()] param()
    $cid = 'TMS-2.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $tms = Get-TPRawData -Key 'Teams'
    $cli = Get-TPTeamsSection -Teams $tms -Name 'ClientConfiguration'
    if (-not $cli) { Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Teams client configuration was not collected; not assessed.'; return }
    $st = Get-TPTeamsStorageProviderState -ClientConfiguration $cli
    if ($st.Unread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "The Teams client configuration did not report $($st.Unread -join ', '); not assessed."
    } elseif ($st.Enabled.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "Third-party cloud storage is disabled in Teams ($($st.Checked -join ', ') off).$($st.Note)"
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "Third-party cloud storage is enabled in Teams: $($st.Enabled -join ', '). Organizational files can be moved to unmanaged storage.$($st.Note)" -CurrentValue "Enabled: $($st.Enabled -join ', ')" -Remediation $ctrl.Remediation
    }
}

# ── TMS-2.4 Teams Email Integration Disabled ─────────────────────────────────
function Test-TPControlTeamsEmailIntegration {
    [CmdletBinding()] param()
    $cid = 'TMS-2.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $cli = Get-TPTeamsSection -Teams (Get-TPRawData -Key 'Teams') -Name 'ClientConfiguration'
    $emailInt = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $cli -Key 'AllowEmailIntoChannel' -Default $null)
    if ($null -eq $emailInt) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'AllowEmailIntoChannel (Teams client configuration) was not collected; not assessed.'
    } elseif (-not $emailInt) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'Email into Teams channels is disabled.'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Email can be sent directly into Teams channels. A channel email address is a way to put a message, and any attachment, in front of the channel''s members.' -CurrentValue 'AllowEmailIntoChannel = True' -Remediation $ctrl.Remediation
    }
}

# ── TMS-2.5 Cloud Recording Disabled for External ────────────────────────────
function Test-TPControlTeamsRecordingExternal {
    [CmdletBinding()] param()
    $cid = 'TMS-2.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    # Microsoft: external participants and guests cannot start a meeting
    # recording (third-party compliance recording aside). There is no tenant
    # setting that grants it, so there is nothing to score. The field read
    # before, AllowCloudRecordingForCalls, is the 1:1 CALL recording switch
    # in the calling policy and says nothing about external participants.
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
        -Detail 'Enforced by the platform: guests and external participants cannot start a Teams meeting recording, and no tenant setting allows it (third-party compliance recording by another organization is the only exception, and organizers are notified). Nothing to score.'
}

# ── TMS-2.6 Broad Channel Meeting Invite Restricted ──────────────────────────
# AllowChannelMeetingScheduling decides whether a user can schedule a channel
# meeting (Learn, "Manage who can start instant meetings and schedule meetings"),
# and a channel meeting reaches every member of the team, guests included. So the
# setting matters where a team has guest members, which the Teams collector reads
# from Microsoft Graph (Data.TeamGuestMembership, Invoke-TPCollectTeams):
#   Satisfied     - every meeting policy in force has the setting off
#                   (Resolve-TPTeamsPolicyVerdict, its rule for unread assignments
#                   included); or the guest read is Collected and no team read has
#                   a guest member, whatever the setting
#   Gap           - a policy in force allows it and at least one team has guest
#                   members (a truncated or partly failed guest read can show that)
#   NotApplicable - everything else, with the reason: the setting not returned, or
#                   on with the guest read not run, failed, truncated or unresolved
#                   and no guest found
# Teams are found by the 'Team' value of their group's resourceProvisioningOptions;
# Microsoft documents that certain unused old teams lack it, and the finding says so.

# What the guest read established (TMS-2.6). Returns State: NoGuests (Collected, every
# team listed was read, none has a guest, no member's userType unresolved),
# GuestsFound (at least one team read has a guest, however complete the read was) or
# NotEstablished; Found (the teams with guests, as text), Reason (why "no guests" was
# not established), TeamsRead and BlindSpot. Counts not recorded are unknown, never 0.
function Get-TPTeamGuestEvidence {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] $Teams)
    $out = [ordered]@{
        State     = 'NotEstablished'; Found = ''; Reason = ''; TeamsRead = $null
        BlindSpot = 'Teams are found by the Team value of their Microsoft 365 group''s resourceProvisioningOptions; Microsoft documents that certain unused old teams do not have it set, and such teams are not read.'
    }
    if (-not $Teams -or (Get-TPObjectField -Item $Teams -Key 'Success' -Default $null) -ne $true) {
        $out.Reason = 'the Teams collector did not return data'
        return $out
    }
    $data   = Get-TPObjectField -Item $Teams -Key 'Data' -Default $null
    $rec    = Get-TPObjectField -Item $data -Key 'TeamGuestMembership' -Default $null
    $status = [string](Get-TPNestedProperty -Object $data -Path 'SectionStatus.TeamGuestMembership' -Default '')
    if ($null -eq $rec) {
        $why = [string](Get-TPNestedProperty -Object $data -Path 'SectionErrors.TeamGuestMembership' -Default '')
        $out.Reason = if ($status -eq 'Failed') { $(if ($why) { $why.TrimEnd('.') } else { 'the list of teams was not read' }) }
                      elseif (-not $status) { 'team guest membership was not read (a results file from before it was collected)' }
                      else { 'team guest membership was not read' }
        return $out
    }
    $int = { param($k) $x = Get-TPObjectField -Item $rec -Key $k -Default $null; if ($null -ne $x -and "$x" -match '^\d+$') { [int]"$x" } else { $null } }
    $read = & $int 'TeamsRead'; $with = & $int 'TeamsWithGuests'
    $unres  = & $int 'TeamsUnresolved'; $failed = & $int 'TeamsFailed'; $beyond = & $int 'TeamsBeyondCap'; $max = & $int 'MaxTeams'
    $complete = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $rec -Key 'ListComplete' -Default $null)
    $out.TeamsRead = $read

    # Why the read was not complete, from the counts recorded.
    $gaps = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $failed -or $failed -gt 0) {
        $by = Get-TPObjectField -Item $rec -Key 'FailuresByStatus' -Default $null
        $note = ''
        if ($null -ne $by) {
            # A dictionary when collected; an object with one property per status when replayed from JSON.
            $keys = if ($by -is [System.Collections.IDictionary]) { @($by.Keys) } else { @($by.PSObject.Properties | ForEach-Object { $_.Name }) }
            $parts = @($keys | ForEach-Object { $n = Get-TPObjectField -Item $by -Key ([string]$_) -Default 0; if ("$_" -match '^\d{3}$') { "HTTP $_ x$n" } else { "$_ x$n" } })
            if ($parts.Count -gt 0) { $note = " ($($parts -join ', '))" }
            if (@($keys | Where-Object { "$_" -eq '403' }).Count -gt 0) { $note += '; a team refused with HTTP 403 may have hidden membership, which needs a permission the tool does not hold' }
        }
        $gaps.Add($(if ($null -eq $failed) { 'the number of team member reads that failed was not recorded' } else { "the member lists of $failed team(s) could not be read$note" }))
    }
    if ($null -eq $beyond -or $beyond -gt 0) {
        $gaps.Add($(if ($null -eq $beyond) { 'the number of teams left unread by the cap was not recorded' } else { "$beyond team(s) were beyond the cap of $max teams read and were not read" }))
    }
    if ($complete -ne $true) { $gaps.Add('the list of teams was not read to its last page') }
    if ($null -eq $unres -or $unres -gt 0) {
        $gaps.Add($(if ($null -eq $unres) { 'whether every member''s userType was returned was not recorded' } else { "$unres team(s) have a member whose userType was not returned" }))
    }
    if ($status -notin @('Collected', 'Truncated', 'Failed')) { $gaps.Add("the read recorded no completion status ('$status')") }

    if ($null -ne $with -and $with -gt 0) {
        $ex = @(Get-TPObjectField -Item $rec -Key 'Examples' -Default @()) | Where-Object { $null -ne $_ }
        $names = @($ex | ForEach-Object {
            $n = [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '')
            if (-not $n) { $n = '(unnamed team)' }
            "$n ($([string](Get-TPObjectField -Item $_ -Key 'GuestCount' -Default '?')) guest(s))"
        })
        $more = if ($with -gt $names.Count) { " and $($with - $names.Count) more" } else { '' }
        $of = if ($null -ne $read) { " of the $read team(s) whose member list was read" } else { '' }
        $out.State = 'GuestsFound'
        $out.Found = "Guest members were found in $with team(s)$($of): $($names -join ', ')$more."
        if ($status -ne 'Collected' -or $gaps.Count -gt 0) { $out.Found += " The guest read was incomplete ($($gaps -join '; ')), so other teams may have guests too." }
        return $out
    }
    if ($null -ne $with -and $status -eq 'Collected' -and $gaps.Count -eq 0 -and $null -ne $read) {
        $out.State = 'NoGuests'
        return $out
    }
    if ($null -eq $with) { $gaps.Add('the number of teams with guest members was not recorded') }
    $seen = if ($null -ne $read) { "; no guest member was found in the $read team(s) read" } else { '' }
    $out.Reason = "whether any team has a guest member was not established: $($gaps -join '; ')$seen"
    return $out
}

function Test-TPControlTeamsBroadChannel {
    [CmdletBinding()] param()
    $cid = 'TMS-2.6'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $tms = Get-TPRawData -Key 'Teams'
    $guest = Get-TPTeamGuestEvidence -Teams $tms
    $v = Resolve-TPTeamsPolicyVerdict -Teams $tms -PolicyType 'MeetingPolicy' -Context $guest -Judge {
        param($m, $g)
        $on = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $m -Key 'AllowChannelMeetingScheduling' -Default $null)
        if ($null -eq $on) { return @{ State = 'Unread'; Value = 'AllowChannelMeetingScheduling not returned' } }
        if (-not $on) { return @{ State = 'Satisfied'; Value = 'AllowChannelMeetingScheduling = False'; Detail = 'Channel meeting scheduling is off: users governed by these meeting policies cannot schedule a meeting in a channel.' } }
        return @{ State = 'Gap'; Value = 'AllowChannelMeetingScheduling = True'
                  Detail = "Users governed by this meeting policy can schedule a channel meeting, and a channel meeting reaches every member of the team, guests included. $($g.Found)" }
    }
    $required = 'AllowChannelMeetingScheduling off in every meeting policy in force, or no team with guest members'

    # The setting is off everywhere it applies, or it is on and guests are there to reach.
    if ($v.State -eq 'Satisfied' -or ($v.State -eq 'Gap' -and $guest.State -eq 'GuestsFound')) {
        Add-TPTeamsPolicyFinding -ControlId $cid -Control $ctrl -Citations $cit -Verdict $v -RequiredValue $required
        return
    }

    $inForce = @($v.Judged | Where-Object { $_.InForce -ne $false })
    $policies = if ($inForce.Count -gt 0) { (@($inForce | ForEach-Object { "$($_.Name) ($($_.Scope)): $($_.Value)" }) -join '; ') } else { 'not read' }

    # No team has a guest member: a channel meeting reaches no guest through team membership.
    if ($guest.State -eq 'NoGuests') {
        $n = [int]$guest.TeamsRead
        $lead = if ($n -eq 0) { 'No Teams-enabled group was found (the list of teams was read to its last page), so no team has a guest member.' }
                else { "No team has a guest member: the member lists of all $n Teams-enabled group(s) were read to their last page and none holds a user whose userType is Guest, so a channel meeting in these teams reaches no guest through team membership." }
        $values = if ($inForce.Count -gt 0) { (@($inForce | ForEach-Object { "$($_.Name): $($_.Value)" }) -join '; ') } else { 'meeting policies not read' }
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "$lead Channel meeting scheduling in the meeting policies as read: $policies. $($guest.BlindSpot)" `
            -CurrentValue "0 of $n team(s) read have guest members; $values" -RequiredValue $required
        return
    }

    # Neither established: not assessed, with the reason.
    $detail = if ($v.State -eq 'Gap') {
        $on = @($v.Judged | Where-Object { $_.InForce -eq $true -and $_.State -eq 'Gap' } | ForEach-Object { "$($_.Name) ($($_.Scope))" }) -join '; '
        "Not assessed: channel meeting scheduling is on in the meeting policy in force ($on), and a channel meeting reaches every member of the team, guests included, but $($guest.Reason)."
    } elseif ($guest.State -eq 'GuestsFound') {
        "$($v.Reason) $($guest.Found)"
    } else {
        "$($v.Reason) Team guest membership does not settle it either: $($guest.Reason)."
    }
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $detail
}

# ── TMS-2.7 Chat with External Users Restricted ──────────────────────────────
function Test-TPControlTeamsExternalChat {
    [CmdletBinding()] param()
    $cid = 'TMS-2.7'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $v = Resolve-TPTeamsFederationVerdict -Teams (Get-TPRawData -Key 'Teams') -ModeResult {
        param($m, $n)
        switch ($m) {
            'Disabled'  { @{ State = 'Satisfied'; Value = 'external federation disabled'; Detail = 'External (federated) chat is disabled.' } }
            'AllowList' { @{ State = 'Satisfied'; Value = "allow-list of $n domain(s)"; Detail = "External chat is limited to $n allowlisted domain(s)." } }
            'BlockList' { @{ State = 'Partial'; Value = "blocklist of $n domain(s)"; Severity = 'Medium'; Detail = 'Users in any external organization except the blocked domains can start chats with these users.' } }
            default     { @{ State = 'Gap'; Value = 'all external domains allowed'; Detail = 'Users in any external organization can start chats with these users: social engineering by direct Teams message bypasses email security controls.' } }
        }
    }
    Add-TPTeamsPolicyFinding -ControlId $cid -Control $ctrl -Citations $cit -Verdict $v -RequiredValue 'External chat limited to allowlisted domains, or disabled, for every external access policy in force'
}

# ── TMS-2.8 PSTN Dial-Out Restricted ────────────────────────────────────────
function Test-TPControlTeamsPSTN {
    [CmdletBinding()] param()
    $cid = 'TMS-2.8'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $v = Resolve-TPTeamsPolicyVerdict -Teams (Get-TPRawData -Key 'Teams') -PolicyType 'MeetingPolicy' -Judge {
        param($m)
        $pstn = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $m -Key 'AllowPSTNUsersToBypassLobby' -Default $null)
        if ($null -eq $pstn) { return @{ State = 'Unread'; Value = 'AllowPSTNUsersToBypassLobby not returned' } }
        if ($pstn -eq $false) { return @{ State = 'Satisfied'; Value = 'AllowPSTNUsersToBypassLobby = False'; Detail = 'PSTN dial-in users cannot bypass the lobby — they wait for admission like other external participants.' } }
        return @{ State = 'Gap'; Value = 'AllowPSTNUsersToBypassLobby = True'; Detail = 'PSTN dial-in users bypass the meeting lobby. Anyone who dials the meeting number joins directly without admission.' }
    }
    Add-TPTeamsPolicyFinding -ControlId $cid -Control $ctrl -Citations $cit -Verdict $v -RequiredValue 'AllowPSTNUsersToBypassLobby = False'
}

# ── TMS-3.1 Teams Meeting Watermarks Enabled ─────────────────────────────────
# A Teams Premium feature; license gating moves the Gap out of the score on
# tenants without it.
function Test-TPControlTeamsWatermarks {
    [CmdletBinding()] param()
    $cid = 'TMS-3.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $v = Resolve-TPTeamsPolicyVerdict -Teams (Get-TPRawData -Key 'Teams') -PolicyType 'MeetingPolicy' -Judge {
        param($m)
        $wm = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $m -Key 'AllowWatermarkForScreenSharing' -Default $null)
        if ($null -eq $wm) { return @{ State = 'Unread'; Value = 'AllowWatermarkForScreenSharing not returned' } }
        if ($wm -eq $true) { return @{ State = 'Satisfied'; Value = 'AllowWatermarkForScreenSharing = True'; Detail = 'Organizers can watermark shared content in meetings, showing each viewer''s email address over it.' } }
        return @{ State = 'Gap'; Value = 'AllowWatermarkForScreenSharing = False'; Detail = 'Watermarking of shared content is off. A leaked screenshot of a sensitive meeting cannot be traced to the participant who took it.' }
    }
    Add-TPTeamsPolicyFinding -ControlId $cid -Control $ctrl -Citations $cit -Verdict $v -RequiredValue 'AllowWatermarkForScreenSharing = True'
}

# ── TMS-3.5 External Meeting Content Sharing Restricted ──────────────────────
# ContentSharingInExternalMeetings (meeting policy, per user; Teams Premium).
# Microsoft Learn, "Prevent users from sharing content in external Teams meetings":
#   EnabledForAnyone      — share in meetings any organization hosts (default)
#   EnabledForTrustedOrgs — only in meetings trusted orgs and guests host
#   Disabled              — never in external meetings
# Any other value is outside the documented set and is not read.
function Test-TPControlTeamsExternalContentSharing {
    [CmdletBinding()] param()
    $cid = 'TMS-3.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $v = Resolve-TPTeamsPolicyVerdict -Teams (Get-TPRawData -Key 'Teams') -PolicyType 'MeetingPolicy' -Judge {
        param($m)
        $cs = [string](Get-TPObjectField -Item $m -Key 'ContentSharingInExternalMeetings' -Default '')
        switch ($cs) {
            'Disabled'              { return @{ State = 'Satisfied'; Value = 'ContentSharingInExternalMeetings = Disabled'; Detail = 'Users cannot share content in meetings other organizations host.' } }
            'EnabledForTrustedOrgs' { return @{ State = 'Satisfied'; Value = 'ContentSharingInExternalMeetings = EnabledForTrustedOrgs'; Detail = 'Users can share content only in meetings that trusted organizations and guests host.' } }
            'EnabledForAnyone'      { return @{ State = 'Gap'; Value = 'ContentSharingInExternalMeetings = EnabledForAnyone'; Detail = 'Users can present their screen or apps in meetings any organization hosts, including organizations the tenant does not trust.' } }
            ''                      { return @{ State = 'Unread'; Value = 'ContentSharingInExternalMeetings not returned' } }
            default                 { return @{ State = 'Unread'; Value = "ContentSharingInExternalMeetings = $cs (not a documented value)" } }
        }
    }
    Add-TPTeamsPolicyFinding -ControlId $cid -Control $ctrl -Citations $cit -Verdict $v -RequiredValue 'ContentSharingInExternalMeetings = EnabledForTrustedOrgs or Disabled'
}

# ── TMS-1.7 Anonymous Users Cannot Interact with Meeting Apps ────────────────
# DisableAppInteractionForAnonymousUsers is on the tenant-wide meeting
# configuration (Set-CsTeamsMeetingConfiguration), not a policy: there is no
# per-user assignment to resolve. Anonymous participants can interact with
# apps by default (Microsoft Learn, "Manage anonymous participant access to
# Teams meetings and events"). With DisableAnonymousJoin on, anonymous users
# cannot join any meeting, so the setting has nothing to act on.
function Test-TPControlTeamsAnonymousAppInteraction {
    [CmdletBinding()] param()
    $cid = 'TMS-1.7'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $mcfg = Get-TPTeamsSection -Teams (Get-TPRawData -Key 'Teams') -Name 'MeetingConfiguration'
    if ($null -eq $mcfg) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'The Teams meeting configuration (Get-CsTeamsMeetingConfiguration) was not collected; not assessed.'
        return
    }
    $off      = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $mcfg -Key 'DisableAppInteractionForAnonymousUsers' -Default $null)
    $noAnonym = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $mcfg -Key 'DisableAnonymousJoin' -Default $null)
    if ($null -eq $off) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'DisableAppInteractionForAnonymousUsers was not returned by Get-CsTeamsMeetingConfiguration; not assessed.'
    } elseif ($off -eq $true) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'Anonymous meeting participants cannot interact with apps in meetings (DisableAppInteractionForAnonymousUsers = True).' `
            -CurrentValue 'DisableAppInteractionForAnonymousUsers = True' -RequiredValue 'DisableAppInteractionForAnonymousUsers = True'
    } elseif ($noAnonym -eq $true) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Anonymous users cannot join meetings in this organization (DisableAnonymousJoin = True), so app interaction for anonymous users has nothing to act on. DisableAppInteractionForAnonymousUsers = False would take effect if anonymous join were turned on.'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'Anonymous meeting participants can interact with apps already in a meeting (the default). They inherit the Global app permission policy, so any app it allows is reachable by people who are not signed in.' `
            -CurrentValue 'DisableAppInteractionForAnonymousUsers = False' -RequiredValue 'DisableAppInteractionForAnonymousUsers = True' -Remediation $ctrl.Remediation
    }
}

# ── TMS-3.2 Auto-Admit Only Organization Users ────────────────────────────────
# Who bypasses the lobby (Microsoft):
#   OrganizerOnly / EveryoneInCompanyExcludingGuests — only the organization
#   EveryoneInCompany  — the organization and its guests
#   InvitedUsers       — whoever the organizer invited, external included
#   EveryoneInSameAndFederatedCompany — the organization and every
#                        federated (trusted) organization
#   Everyone           — anyone, anonymous included
function Test-TPControlTeamsAutoAdmit {
    [CmdletBinding()] param()
    $cid = 'TMS-3.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $v = Resolve-TPTeamsPolicyVerdict -Teams (Get-TPRawData -Key 'Teams') -PolicyType 'MeetingPolicy' -Judge {
        param($m)
        $a = [string](Get-TPObjectField -Item $m -Key 'AutoAdmittedUsers' -Default '')
        if (-not $a) { return @{ State = 'Unread'; Value = 'AutoAdmittedUsers not returned' } }
        if ($a -in @('OrganizerOnly','EveryoneInCompanyExcludingGuests')) { return @{ State = 'Satisfied'; Value = "AutoAdmittedUsers = $a"; Detail = 'Everyone outside the organization, guests included, waits in the lobby.' } }
        if ($a -in @('EveryoneInCompany','InvitedUsers')) {
            $who = if ($a -eq 'EveryoneInCompany') { 'guest accounts' } else { 'any external person the organizer invited' }
            return @{ State = 'Partial'; Value = "AutoAdmittedUsers = $a"; Detail = "Besides the organization, $who bypass the lobby." }
        }
        return @{ State = 'Gap'; Value = "AutoAdmittedUsers = $a"; Detail = 'Participants from outside the organization are admitted without waiting in the lobby.' }
    }
    Add-TPTeamsPolicyFinding -ControlId $cid -Control $ctrl -Citations $cit -Verdict $v -RequiredValue 'OrganizerOnly or EveryoneInCompanyExcludingGuests'
}

# ── TMS-3.3 Meeting Chat Managed for External Users ─────────────────────────
function Test-TPControlTeamsMeetingChat {
    [CmdletBinding()] param()
    $cid = 'TMS-3.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $v = Resolve-TPTeamsPolicyVerdict -Teams (Get-TPRawData -Key 'Teams') -PolicyType 'MeetingPolicy' -Judge {
        param($m)
        $chat = [string](Get-TPObjectField -Item $m -Key 'MeetingChatEnabledType' -Default '')
        if (-not $chat) { return @{ State = 'Unread'; Value = 'MeetingChatEnabledType not returned' } }
        if ($chat -eq 'Disabled' -or $chat -match 'ExceptAnonymous') { return @{ State = 'Satisfied'; Value = "MeetingChatEnabledType = $chat"; Detail = 'Anonymous participants cannot use meeting chat.' } }
        if ($chat -eq 'Enabled') { return @{ State = 'Gap'; Value = 'MeetingChatEnabledType = Enabled'; Detail = 'Meeting chat is open to every participant, anonymous ones included.' } }
        return @{ State = 'Unread'; Value = "MeetingChatEnabledType = '$chat', a value this tool does not recognize" }
    }
    Add-TPTeamsPolicyFinding -ControlId $cid -Control $ctrl -Citations $cit -Verdict $v -RequiredValue 'EnabledExceptAnonymous or Disabled' -Remediation 'Set-CsTeamsMeetingPolicy -Identity <policy> -MeetingChatEnabledType EnabledExceptAnonymous'
}

# ── TMS-3.4 Prevent Copying Meeting Chat ─────────────────────────────────────
function Test-TPControlTeamsChatCopy {
    [CmdletBinding()] param()
    $cid = 'TMS-3.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid

    # Teams chat content is governed by Purview DLP: is any enabled DLP
    # policy targeting the Teams workload? An unread DLP list is not "no
    # DLP policies" — it scored a Gap on every run without Purview.
    $pvw = Get-TPRawData -Key 'Purview'
    if (-not $pvw -or -not $pvw.Success -or (Get-TPNestedProperty -Object $pvw -Path 'Data.SectionStatus.DLPPolicies' -Default 'Collected') -ne 'Collected') {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail ('Purview DLP policies were not collected — Teams chat DLP coverage was not assessed.' + (Get-TPSectionNotCollectedReason -Raw $pvw -Section 'DLPPolicies'))
        return
    }

    $dlp = @(Get-TPObjectField -Item $pvw.Data -Key 'DLPPolicies' -Default @() | Where-Object { $null -ne $_ })
    if ($dlp.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'No DLP policies exist, so meeting and channel chat content is not inspected for sensitive information before it leaves the tenant.' `
            -CurrentValue 'Zero DLP policies' -RequiredValue 'An enabled DLP policy covering the Teams workload' `
            -Remediation $ctrl.Remediation
        return
    }

    $teamsPolicies  = @($dlp | Where-Object { @(Get-TPObjectField -Item $_ -Key 'Workloads' -Default @()) -match 'Teams' })
    $enabledTeams   = @($teamsPolicies | Where-Object { (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $false) -eq $true })

    # An enforcing policy applies only its enabled rules (Get-TPDlpRuleStates), so
    # one with no enabled rule inspects nothing; the same rule DEF-4.5 applies.
    $teamsNames = (@($enabledTeams | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '?') }) -join ', ')
    $liveRules  = @()
    $unknownRules = @()
    if ($enabledTeams.Count -gt 0 -and (Test-TPSectionCollected $pvw 'DLPRules')) {
        $ruleStates = @(Get-TPDlpRuleStates -Policies $enabledTeams -Rules @(Get-TPObjectField -Item $pvw.Data -Key 'DLPRules' -Default @()))
        $liveRules  = @($ruleStates | Where-Object { $_.State -eq 'Enforcing' })
        # Unknown: the rule's own Disabled was not read (or its policy's Mode was not recognized).
        $unknownRules = @($ruleStates | Where-Object { $_.State -eq 'Unknown' })
    }
    if ($enabledTeams.Count -gt 0 -and -not (Test-TPSectionCollected $pvw 'DLPRules')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "$($enabledTeams.Count) enabled DLP policy(ies) cover the Teams workload ($teamsNames), but DLP rules were not collected, so whether any of them has an enabled rule was not assessed. An enforcing policy with no enabled rule inspects nothing.$(Get-TPSectionNotCollectedReason -Raw $pvw -Section 'DLPRules')"
    } elseif ($enabledTeams.Count -gt 0 -and $liveRules.Count -eq 0 -and $unknownRules.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed. $($enabledTeams.Count) enabled DLP policy(ies) cover the Teams workload ($teamsNames) and no rule was read as enabled, but whether $($unknownRules.Count) rule(s) are enabled was not read (Disabled not returned, or the policy Mode not recognized): $((@($unknownRules | ForEach-Object { "$($_.Rule) [$($_.Policy)]" }) | Select-Object -First 5) -join ', '). Confirm the rules in Purview > Data loss prevention > Policies."
    } elseif ($enabledTeams.Count -gt 0 -and $liveRules.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($enabledTeams.Count) enabled DLP policy(ies) cover the Teams workload ($teamsNames) but none has an enabled rule, so chat content is not inspected." `
            -CurrentValue "$($enabledTeams.Count) enabled Teams DLP policies, 0 enabled rules" `
            -RequiredValue 'An enabled DLP policy covering the Teams workload with at least one enabled rule' -Remediation $ctrl.Remediation
    } elseif ($enabledTeams.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "$($enabledTeams.Count) enabled DLP policy(ies) cover the Teams workload ($teamsNames) with $($liveRules.Count) enabled rule(s): $(($liveRules | ForEach-Object { "$($_.Rule) [$($_.Policy)]" }) -join ', '). Sensitive content in chat is inspected by those rules."
    } elseif ($teamsPolicies.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "$($teamsPolicies.Count) DLP policy(ies) target Teams but none are enabled — they are in test or disabled mode, so nothing is enforced." `
            -CurrentValue "$($teamsPolicies.Count) Teams DLP policies, 0 enabled" `
            -RequiredValue 'At least one enabled DLP policy covering Teams' -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($dlp.Count) DLP policy(ies) exist but none target the Teams workload, so chat content is outside DLP inspection even though mail and files are covered." `
            -CurrentValue "0 of $($dlp.Count) DLP policies cover Teams" `
            -RequiredValue 'An enabled DLP policy covering the Teams workload' -Remediation $ctrl.Remediation
    }
}

# ── TMS-4.1 Meeting Recording Storage and Permissions Scoped ─────────────────
function Test-TPControlTeamsMeetingRecordingScope {
    [CmdletBinding()] param()
    $cid = 'TMS-4.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    # NewMeetingRecordingExpirationDays: 1-99999 = auto-expiry; -1 = never.
    $v = Resolve-TPTeamsPolicyVerdict -Teams (Get-TPRawData -Key 'Teams') -PolicyType 'MeetingPolicy' -Context ([string]$ctrl.Severity) -Judge {
        param($m, $sev)
        $e = Get-TPObjectField -Item $m -Key 'NewMeetingRecordingExpirationDays' -Default $null
        if ($null -eq $e) { return @{ State = 'Unread'; Value = 'NewMeetingRecordingExpirationDays not returned' } }
        $e = [int]$e
        if ($e -gt 0 -and $e -le 120) { return @{ State = 'Satisfied'; Value = "NewMeetingRecordingExpirationDays = $e"; Detail = "Meeting recordings auto-expire within Microsoft's 120-day default — recordings are not retained indefinitely." } }
        # A finite but long expiry (the setting accepts up to 99,999 days) keeps
        # recordings for longer than Microsoft's default for new recordings.
        if ($e -gt 120) { return @{ State = 'Partial'; Severity = $sev; Value = "NewMeetingRecordingExpirationDays = $e"; Detail = "Meeting recordings auto-expire later than Microsoft's 120-day default for new recordings, so recorded content stays in OneDrive and SharePoint longer than the default." } }
        return @{ State = 'Gap'; Value = "NewMeetingRecordingExpirationDays = $e (never expires)"; Detail = 'Meeting recordings never auto-expire (retention set to unlimited). Recorded meeting content accumulates in OneDrive/SharePoint indefinitely, expanding the data-at-rest exposure.' }
    }
    Add-TPTeamsPolicyFinding -ControlId $cid -Control $ctrl -Citations $cit -Verdict $v -RequiredValue 'An expiration of 120 days or less (Microsoft''s default)'
}

# ── TMS-4.2 Anonymous Users Cannot Start Meetings ────────────────────────────
function Test-TPControlTeamsAnonymousStart {
    [CmdletBinding()] param()
    $cid = 'TMS-4.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $v = Resolve-TPTeamsPolicyVerdict -Teams (Get-TPRawData -Key 'Teams') -PolicyType 'MeetingPolicy' -Judge {
        param($m)
        $a = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $m -Key 'AllowAnonymousUsersToStartMeeting' -Default $null)
        if ($null -eq $a) { return @{ State = 'Unread'; Value = 'AllowAnonymousUsersToStartMeeting not returned' } }
        if ($a -eq $false) { return @{ State = 'Satisfied'; Value = 'AllowAnonymousUsersToStartMeeting = False'; Detail = 'Anonymous users cannot start Teams meetings independently.' } }
        return @{ State = 'Gap'; Value = 'AllowAnonymousUsersToStartMeeting = True'; Detail = 'Anonymous users can start meetings. Unidentified external users can initiate calls into your organization.' }
    }
    Add-TPTeamsPolicyFinding -ControlId $cid -Control $ctrl -Citations $cit -Verdict $v -RequiredValue 'AllowAnonymousUsersToStartMeeting = False'
}

# ── TMS-4.3 Federated External Domain Allowlist ───────────────────────────────
function Test-TPControlTeamsFederationAllowlist {
    [CmdletBinding()] param()
    $cid = 'TMS-4.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $v = Resolve-TPTeamsFederationVerdict -Teams (Get-TPRawData -Key 'Teams') -ModeResult {
        param($m, $n)
        switch ($m) {
            'Disabled'  { @{ State = 'Satisfied'; Value = 'external federation disabled'; Detail = 'Teams federation with external domains is disabled.' } }
            'AllowList' { @{ State = 'Satisfied'; Value = "allow-list of $n domain(s)"; Detail = "Federation is limited to $n allowlisted domain(s)." } }
            'BlockList' { @{ State = 'Partial'; Value = "blocklist of $n domain(s)"; Severity = 'Medium'; Detail = "Federation uses a blocklist ($n domain(s)): every other external domain is allowed." } }
            default     { @{ State = 'Gap'; Value = 'open federation: all domains allowed'; Detail = 'Teams federation is open to all external domains. Any Teams user at any organization can contact these users.' } }
        }
    }
    Add-TPTeamsPolicyFinding -ControlId $cid -Control $ctrl -Citations $cit -Verdict $v -RequiredValue 'Allowlist specific trusted domains only, for every external access policy in force'
}

# ── TMS-4.4 Public events (town halls, webinars; live events until 2027-02-28) ─
# Microsoft retired Teams live events on June 30, 2026 (events scheduled
# before then run until February 28, 2027); town halls and webinars replace
# them, and both attendee settings default to Everyone — public and anonymous.
function Test-TPControlTeamsLiveEvents {
    [CmdletBinding()] param()
    $cid = 'TMS-4.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $tms = Get-TPRawData -Key 'Teams'
    $req = 'Every event type restricted to the organization (and guests), or turned off, in every events policy in force'
    # Per events policy: webinars and town halls, each off, restricted or open to
    # Everyone (anonymous internet users). Both must be read; one unread is unknown.
    $ev = Resolve-TPTeamsPolicyVerdict -Teams $tms -PolicyType 'EventsPolicy' -Judge {
        param($e)
        $open = @(); $closed = @(); $unread = @()
        $web = [string](Get-TPObjectField -Item $e -Key 'AllowWebinars' -Default '')
        $webAccess = [string](Get-TPObjectField -Item $e -Key 'EventAccessType' -Default '')
        if ($web -eq 'Disabled') { $closed += 'webinars off' } elseif ($webAccess -eq 'Everyone') { $open += 'webinars (EventAccessType = Everyone)' } elseif ($webAccess) { $closed += "webinars ($webAccess)" } else { $unread += 'webinars (AllowWebinars / EventAccessType not returned)' }
        $th = [string](Get-TPObjectField -Item $e -Key 'AllowTownhalls' -Default '')
        $thAccess = [string](Get-TPObjectField -Item $e -Key 'TownhallEventAttendeeAccess' -Default '')
        if ($th -eq 'Disabled') { $closed += 'town halls off' } elseif ($thAccess -eq 'Everyone') { $open += 'town halls (TownhallEventAttendeeAccess = Everyone)' } elseif ($thAccess) { $closed += "town halls ($thAccess)" } else { $unread += 'town halls (AllowTownhalls / TownhallEventAttendeeAccess not returned)' }
        $value = (@($open) + @($closed) + @($unread | ForEach-Object { "not read: $_" })) -join '; '
        if ($open.Count -gt 0 -and $closed.Count -eq 0) { return @{ State = 'Gap'; Value = $value; Detail = 'Anonymous internet users can attend Teams events. Organizers can publish company content to a fully public, unauthenticated audience.' } }
        if ($open.Count -gt 0) { return @{ State = 'Partial'; Value = $value; Detail = 'Anonymous internet users can attend one Teams event type; the other is restricted.' } }
        if ($unread.Count -gt 0) { return @{ State = 'Unread'; Value = $value } }
        return @{ State = 'Satisfied'; Value = $value; Detail = 'No Teams event type can be attended by anonymous internet users.' }
    }
    # Live events scheduled before the June 30, 2026 retirement stay attendable
    # through February 28, 2027 (Test-TPLiveEventsSupported), and the broadcast
    # policy's attendee setting still decides who can join one. The tool does not
    # read the schedule, so through that date a public setting is reported as the
    # exposure it may still be; after it the setting governs nothing and is not judged.
    # A broadcast policy not collected, or a scheduling switch or attendee setting
    # not read, is unknown: never "live events closed".
    $bc = $null
    if (Test-TPLiveEventsSupported) {
        $bc = Resolve-TPTeamsPolicyVerdict -Teams $tms -PolicyType 'BroadcastPolicy' -Judge {
            param($b)
            $sched = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $b -Key 'AllowBroadcastScheduling' -Default $null)
            $vis   = [string](Get-TPObjectField -Item $b -Key 'BroadcastAttendeeVisibilityMode' -Default '')
            if ($null -eq $sched) { return @{ State = 'Unread'; Value = 'AllowBroadcastScheduling not read' } }
            if ($sched -eq $false) { return @{ State = 'Satisfied'; Value = 'AllowBroadcastScheduling = False' } }
            if (-not $vis) { return @{ State = 'Unread'; Value = 'AllowBroadcastScheduling = True; BroadcastAttendeeVisibilityMode not read' } }
            if ($vis -eq 'Everyone') { return @{ State = 'Gap'; Value = 'BroadcastAttendeeVisibilityMode = Everyone' } }
            return @{ State = 'Satisfied'; Value = "BroadcastAttendeeVisibilityMode = $vis" }
        }
    }
    $label = { param($j) "$($j.Name) ($($j.Scope))" }
    $liveOpen = ''; $liveNote = ''
    if ($bc) {
        if ($bc.State -in @('Gap','Partial')) {
            $liveCurrent = (@($bc.Judged | Where-Object { $_.InForce -eq $true -and $_.State -in @('Gap','Partial') } | ForEach-Object { "$(& $label $_): $($_.Value)" })) -join '; '
            $liveOpen = "live events scheduled before the June 30, 2026 retirement, which Microsoft supports through February 28, 2027, are open to anonymous attendees under the live events policy in force: $liveCurrent."
        } elseif ($bc.State -eq 'NotApplicable') {
            $liveNote = " Who can attend live events scheduled before the June 30, 2026 retirement (supported through February 28, 2027) is unknown: $($bc.Reason)"
        }
    }
    $shortEv = @($ev.Judged | Where-Object { $_.InForce -eq $true -and $_.State -in @('Gap','Partial') } | ForEach-Object { "$(& $label $_): $($_.Value)" })
    $maybeEv = @($ev.Judged | Where-Object { $null -eq $_.InForce -and $_.State -ne 'Satisfied' } | ForEach-Object { "$($_.Name): $($_.Value)" })
    $maybeNote = if ($maybeEv.Count -gt 0) { " Assignments were not read ($($ev.InForce.UnreadReason)); these events policies may also govern users and do not pass: $($maybeEv -join '; ')." } else { '' }
    $liveText = if ($liveOpen) { " Also: $liveOpen" } else { '' }
    switch ($ev.State) {
        'Gap' {
            Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
                -Detail "$($ev.Worst.Detail) Open in the events policy in force: $($shortEv -join '; ').$maybeNote$liveText$liveNote" -CurrentValue ($shortEv -join '; ') -RequiredValue $req -Remediation $ctrl.Remediation
        }
        'Partial' {
            Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
                -Detail "$($ev.Worst.Detail) Open in the events policy in force: $($shortEv -join '; ').$maybeNote$liveText$liveNote" -CurrentValue ($shortEv -join '; ') -RequiredValue $req -Remediation $ctrl.Remediation
        }
        'NotApplicable' {
            if ($liveOpen) {
                # Webinars and town halls unknown, but live events read as public: still a shortfall.
                Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
                    -Detail "Anonymous internet users can attend Teams events: $liveOpen Webinar and town hall settings: $($ev.Reason)" -CurrentValue "Live events: $liveCurrent" -RequiredValue $req -Remediation $ctrl.Remediation
            } else {
                Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "$($ev.Reason)$liveNote"
            }
        }
        default {
            $inForce = @($ev.Judged | Where-Object { $_.InForce -ne $false } | ForEach-Object { "$(& $label $_): $($_.Value)" })
            if ($liveOpen) {
                Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
                    -Detail "Webinars and town halls are restricted ($($inForce -join '; ')), but $liveOpen" -CurrentValue "$($inForce -join '; '); live events: $liveCurrent" -RequiredValue $req -Remediation $ctrl.Remediation
            } elseif ($liveNote) {
                Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
                    -Detail "Not assessed. No webinar or town hall is open to anonymous internet users ($($inForce -join '; ')).$liveNote Confirm with Get-CsTeamsMeetingBroadcastPolicy."
            } else {
                Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
                    -Detail "No Teams event type can be attended by anonymous internet users in any events policy in force: $($inForce -join '; ')." -CurrentValue ($inForce -join '; ')
            }
        }
    }
}
