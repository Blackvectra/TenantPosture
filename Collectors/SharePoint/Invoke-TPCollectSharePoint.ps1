#Requires -Version 7.6
#
# Invoke-TPCollectSharePoint.ps1
# Collects SharePoint Online tenant configuration via Graph API.
#
# READ-ONLY. Uses Graph instead of PnP.PowerShell to avoid the old Graph.Core
# assembly that PnP loads, which breaks Microsoft.Graph cmdlets in the same session.
#
# Some SharePoint admin properties are only in beta — endpoints used:
#   /v1.0/admin/sharepoint/settings
#   /v1.0/sites/root  (for root site)
#
# Required Graph scopes: SharePointTenantSettings.Read.All, Sites.Read.All
# Sets: SharePoint (Data.SectionStatus TenantSettings / TenantSettingsShell; coverage family SharePoint)
#   (v4.6.4 EMERGENCY FIX Medium #9 added SharePointTenantSettings.Read.All to
#    Connect-TPServices — /admin/sharepoint/settings now requires it; the
#    Sites.Read.All path Microsoft historically permitted is being deprecated.)
#
# NIST SP 800-53: AC-3 (access enforcement), AC-17 (remote access), MP-7 (media use)
# MITRE ATT&CK:   T1567.002 (Exfiltration to Cloud Storage), T1530
#

function Invoke-TPCollectSharePoint {
    [CmdletBinding()]
    param(
        # This run signed in to the SharePoint Online Management Shell of the tenant
        # it assesses (Connect-TPServices: SharePoint = $true). Without it the shell is
        # not read, whatever session is open in the window.
        [switch] $ShellConnected
    )
    $result = @{
        CollectorId = 'SharePoint'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success = $false
        Data    = @{
            TenantSettings = $null
            RootSite       = $null
            ExternalSharing = $null
            # Populated only when a SharePoint Online Management Shell session
            # exists (Connect-SPOService). Graph /admin/sharepoint/settings does
            # NOT expose these fields; the five SPO-2.2/2.4/2.6/3.2/3.4 controls
            # depend on them. $null → those evaluators report NotApplicable.
            TenantSettingsSPO = $null
            # The reads verdicts depend on (empty-is-not-clean): a refused or
            # failed read is Failed, so the maturity label says the evidence is
            # incomplete instead of the SPO controls quietly reading "not
            # assessed". The root-site read feeds no verdict and is not listed.
            # TenantSettingsShell stays NotRun when this run has no shell session.
            SectionStatus = [ordered]@{ TenantSettings = 'NotRun'; TenantSettingsShell = 'NotRun' }
        }
    }

    try {
        # Tenant-level SharePoint settings
        # v4.6.4 EMERGENCY FIX (Medium #10): explicit null guards on every
        # property read. Under Set-StrictMode -Version Latest, accessing a
        # missing property on the response object raises a terminating error;
        # the prior `[int]$settings.deletedUserPersonalSiteRetentionPeriodInDays`
        # crashed the collector if Graph returned a partial response. Each
        # value is now read with ?? defaults appropriate to the field's type.
        try {
            $settings = Invoke-TPGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/admin/sharepoint/settings' -ErrorAction Stop
            if ($settings) {
                # $null when absent or unparseable — never 0, which read as
                # "OneDrive destroyed after 0 days" (SPO-4.1 Gap) for a value
                # nothing had returned.
                $retentionDays = $null
                $retentionRaw = Get-TPObjectField -Item $settings -Key 'deletedUserPersonalSiteRetentionPeriodInDays' -Default $null
                if ($null -ne $retentionRaw) {
                    $parsed = 0
                    if ([int]::TryParse([string]$retentionRaw, [ref]$parsed)) { $retentionDays = $parsed }
                }

                # A flag Graph did not return stays $null. A `?? $false`
                # default read an absent isLegacyAuthProtocolsEnabled as
                # "legacy auth disabled" (SPO-1.3 pass) and an absent
                # isUnmanagedSyncAppForTenantRestricted as "not restricted".
                $flag = { param([string] $k) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $settings -Key $k -Default $null) }
                $result.Data.TenantSettings = @{
                    IsLegacyAuthProtocolsEnabled         = (& $flag 'isLegacyAuthProtocolsEnabled')
                    IsLoopEnabled                        = (& $flag 'isLoopEnabled')
                    IsMacSyncAppEnabled                  = (& $flag 'isMacSyncAppEnabled')
                    IsRequireAcceptingUserToMatchInvitedUserEnabled = (& $flag 'isRequireAcceptingUserToMatchInvitedUserEnabled')
                    IsResharingByExternalUsersEnabled    = (& $flag 'isResharingByExternalUsersEnabled')
                    IsSharePointMobileNotificationEnabled = (& $flag 'isSharePointMobileNotificationEnabled')
                    IsSharePointNewsfeedEnabled          = (& $flag 'isSharePointNewsfeedEnabled')
                    IsSiteCreationEnabled                = (& $flag 'isSiteCreationEnabled')
                    IsSiteCreationUIEnabled              = (& $flag 'isSiteCreationUIEnabled')
                    IsSitePagesCreationEnabled           = (& $flag 'isSitePagesCreationEnabled')
                    IsSitesStorageLimitAutomatic         = (& $flag 'isSitesStorageLimitAutomatic')
                    IsSyncButtonHiddenOnPersonalSite     = (& $flag 'isSyncButtonHiddenOnPersonalSite')
                    IsUnmanagedSyncAppForTenantRestricted = (& $flag 'isUnmanagedSyncAppForTenantRestricted')
                    SharingCapability                    = [string](Get-TPObjectField -Item $settings -Key 'sharingCapability' -Default '')
                    SharingDomainRestrictionMode         = [string](Get-TPObjectField -Item $settings -Key 'sharingDomainRestrictionMode' -Default '')
                    AllowedDomainGuidsForSyncApp         = @(Get-TPObjectField -Item $settings -Key 'allowedDomainGuidsForSyncApp' -Default @())
                    AvailableManagedPathsForSiteCreation = @(Get-TPObjectField -Item $settings -Key 'availableManagedPathsForSiteCreation' -Default @())
                    DeletedUserPersonalSiteRetentionPeriodInDays = $retentionDays
                    SharingAllowedDomainList             = @(Get-TPObjectField -Item $settings -Key 'sharingAllowedDomainList' -Default @())
                    SharingBlockedDomainList             = @(Get-TPObjectField -Item $settings -Key 'sharingBlockedDomainList' -Default @())
                }
                $result.Data.ExternalSharing = [string](Get-TPObjectField -Item $settings -Key 'sharingCapability' -Default '')
                $result.Data.SectionStatus.TenantSettings = 'Collected'
            } else {
                $result.Data.SectionStatus.TenantSettings = 'Failed'
            }
        } catch {
            $result.Data.SectionStatus.TenantSettings = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'SPO-TenantSettings' -Message $_.Exception.Message
            }
        }

        # Root site
        try {
            $root = Invoke-TPGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/sites/root' -ErrorAction Stop
            if ($root) {
                $result.Data.RootSite = @{
                    Id          = $root.id
                    DisplayName = $root.displayName
                    WebUrl      = $root.webUrl
                }
            }
        } catch {
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'SPO-RootSite' -Message $_.Exception.Message
            }
        }

        # SharePoint Online Management Shell tenant settings — only from the session
        # this run opened (Connect-TPServices section 5). Get-SPOTenant names no
        # tenant in its answer, so a session left in the window by another client's
        # run cannot be told apart: its settings used to be stored as this client's.
        # Get-SPOTenant surfaces the sharing-governance fields Graph omits.
        # Field names verified against Set-SPOTenant docs.
        if ($ShellConnected -and (Get-Command Get-SPOTenant -ErrorAction SilentlyContinue)) {
            try {
                $t = Get-SPOTenant -ErrorAction Stop
                if ($t) {
                    # Every property through Get-TPObjectField: under StrictMode a
                    # dot-read of one the installed module lacks threw and lost the
                    # whole block. A property not returned is $null (not read),
                    # never $false or 0, which the evaluators would score.
                    $shellBool = { param([string] $k) $v = Get-TPObjectField -Item $t -Key $k -Default $null
                        if ($v -is [bool]) { $v } else { switch ([string]$v) { 'True' { $true } 'False' { $false } default { $null } } } }
                    $shellInt = { param([string] $k) $v = Get-TPObjectField -Item $t -Key $k -Default $null
                        $n = 0; if ($null -ne $v -and [int]::TryParse([string]$v, [ref]$n)) { $n } else { $null } }
                    # A string value Get-SPOTenant did not return stays $null (not read).
                    $shellStr = { param([string] $k) $v = Get-TPObjectField -Item $t -Key $k -Default $null
                        if ($null -eq $v -or [string]::IsNullOrWhiteSpace([string]$v)) { $null } else { [string]$v } }
                    # A list's size: $null when the property was not returned, else
                    # the number of non-blank entries (an empty list is 0, not unread).
                    $shellCount = { param([string] $k)
                        $p = $t.PSObject.Properties[$k]
                        if ($null -eq $p) { $null } else { @(@($p.Value) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }).Count } }
                    $result.Data.TenantSettingsSPO = @{
                        RequireAnonymousLinksExpireInDays = (& $shellInt 'RequireAnonymousLinksExpireInDays')  # SPO-2.2
                        EmailAttestationRequired          = (& $shellBool 'EmailAttestationRequired')          # SPO-2.6
                        EmailAttestationReAuthDays        = (& $shellInt 'EmailAttestationReAuthDays')         # SPO-2.6
                        NotifyOwnersWhenItemsReshared     = (& $shellBool 'NotifyOwnersWhenItemsReshared')     # SPO-3.2
                        ExternalUserExpirationRequired    = (& $shellBool 'ExternalUserExpirationRequired')    # SPO-3.4
                        ExternalUserExpireInDays          = (& $shellInt 'ExternalUserExpireInDays')           # SPO-3.4
                        # SPO-3.3: org-wide version-history default applied to NEW document
                        # libraries / OneDrive accounts. Field names per Get-SPOTenant docs.
                        # SPO-1.2 / SPO-1.5. Read through Get-TPObjectField: absent
                        # means "not read" ($null), never a default verdict.
                        DefaultSharingLinkType            = [string](Get-TPObjectField -Item $t -Key 'DefaultSharingLinkType' -Default '')
                        # SPO-1.2: Set-SPOTenant documents these two as replacing
                        # DefaultSharingLinkType for SharePoint sites and OneDrive
                        # (Anyone / Organization / SpecificPeople / Uninitialized).
                        CoreDefaultShareLinkScope         = (& $shellStr 'CoreDefaultShareLinkScope')
                        OneDriveDefaultShareLinkScope     = (& $shellStr 'OneDriveDefaultShareLinkScope')
                        ConditionalAccessPolicy           = [string](Get-TPObjectField -Item $t -Key 'ConditionalAccessPolicy' -Default '')
                        EnableAutoExpirationVersionTrim   = (& $shellBool 'EnableAutoExpirationVersionTrim')
                        MajorVersionLimit                 = (& $shellInt 'MajorVersionLimit')
                        ExpireVersionsAfterDays           = (& $shellInt 'ExpireVersionsAfterDays')
                        # CIS Microsoft 365 v7.0.0 settings judged in
                        # Evaluators/Test-TPControlCollabCis.ps1 (SPO-5.x).
                        DisallowInfectedFileDownload      = (& $shellBool 'DisallowInfectedFileDownload')      # SPO-5.1
                        EnableAzureADB2BIntegration       = (& $shellBool 'EnableAzureADB2BIntegration')       # SPO-5.2
                        OneDriveSharingCapability         = (& $shellStr 'OneDriveSharingCapability')          # SPO-5.3
                        WhoCanShareAuthenticatedGuestAllowListCount = (& $shellCount 'WhoCanShareAuthenticatedGuestAllowList')  # SPO-5.6
                        WhoCanShareAnonymousAllowListCount          = (& $shellCount 'WhoCanShareAnonymousAllowList')           # SPO-5.6 (context)
                        DefaultLinkPermission             = (& $shellStr 'DefaultLinkPermission')              # SPO-5.7
                    }
                    $result.Data.SectionStatus.TenantSettingsShell = 'Collected'
                } else {
                    $result.Data.SectionStatus.TenantSettingsShell = 'Failed'
                }
            } catch {
                $result.Data.SectionStatus.TenantSettingsShell = 'Failed'
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'SPO-TenantSettingsShell' -Message $_.Exception.Message
                }
            }
        }

        $result.Success = $true
    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'SharePoint-Collector' -Message $_.Exception.Message
        }
    }

    Set-TPRawData -Key 'SharePoint' -Data $result
    # Coverage from the sections, never a literal Collected (CLAUDE.md: every
    # collector registers coverage; this one used to register none).
    if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
        $cov = Get-TPSectionCoverageStatus -SectionStatus $result.Data.SectionStatus
        Register-TPCoverage -Family 'SharePoint' -Status $cov.Status -Note $cov.Note
    }
}
