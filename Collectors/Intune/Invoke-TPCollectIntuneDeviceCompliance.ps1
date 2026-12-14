#Requires -Version 7.6
#
# Invoke-TPCollectIntuneDeviceCompliance.ps1
# Collects Intune device compliance, configuration, update rings, WHfB, enrollment
# restrictions, and OS compliance summary.
#
# READ-ONLY: GET-only Graph calls. Does not create, modify, or remove configuration.
#
# Returns: structured hashtable under key 'Intune-DeviceCompliance' via Set-TPRawData.
# Reads:   deviceCompliancePolicies (with assignments and scheduledActionsForRule), deviceConfigurations,
#          deviceEnrollmentConfigurations, managedDevices; beta deviceEnrollmentConfigurations
#          for the priority-0 default platform restriction (DefaultPlatformRestriction, INT-3.1),
#          because v1.0 does not return its Android Enterprise work profile row.
#          Scope: DeviceManagementServiceConfig.Read.All (already requested).
#          Tenant-wide settings for the Intune checklist (MT.1054, MT.1053, MT.1105):
#          beta deviceManagement/settings, beta deviceManagement/managedDeviceCleanupRules,
#          v1.0 organization (the list, for the organization id) and
#          organization/{id}?$select=id,mobileDeviceManagementAuthority (v1.0, then beta).
#          Scopes: DeviceManagementConfiguration.Read.All, DeviceManagementManagedDevices.Read.All,
#          Organization.Read.All (all already requested).
#          Data.SectionErrors.MdmAuthority: why the MDM authority was not read.
#          Multi Admin Approval and Intune RBAC (INT-4.5): beta
#          deviceManagement/operationApprovalPolicies (ApprovalPolicies) and
#          v1.0 deviceManagement/roleAssignments (RoleAssignments: names and
#          member-group counts only). Scope: DeviceManagementRBAC.Read.All.
#          https://learn.microsoft.com/graph/api/resources/intune-rbac-operationapprovalpolicy?view=graph-rest-beta
#
# NIST SP 800-53: CM-2 (baseline configuration), CM-6 (configuration settings),
#                 CM-8 (component inventory), SI-2 (flaw remediation),
#                 IA-2 (identification and authentication — WHfB)
# MITRE ATT&CK:   T1078 (Valid Accounts), T1133 (External Remote Services)
#

# The non-compliance actions of one compliance policy as Graph returns them:
# scheduledActionsForRule[].scheduledActionConfigurations[], each with an actionType
# (block = Intune's "mark device noncompliant", retire, wipe, remoteLock,
# removeResourceAccessProfiles, pushNotification, notification, noAction), a
# gracePeriodHours and a notification template. Read is $true only when the policy
# carries the scheduledActionsForRule property at all: an absent property means the
# expand was not applied, which is "not read", never "no action".
function Get-TPComplianceActionList {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [AllowNull()] $Policy)
    if (-not (Test-TPFieldPresent -Item $Policy -Key 'scheduledActionsForRule')) { return @{ Read = $false; Actions = @() } }
    $list = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($rule in @(Get-TPObjectField -Item $Policy -Key 'scheduledActionsForRule' -Default @())) {
        if ($null -eq $rule) { continue }
        foreach ($cfg in @(Get-TPObjectField -Item $rule -Key 'scheduledActionConfigurations' -Default @())) {
            if ($null -eq $cfg) { continue }
            $list.Add(@{
                RuleName               = [string](Get-TPObjectField -Item $rule -Key 'ruleName' -Default '')
                ActionType             = [string](Get-TPObjectField -Item $cfg -Key 'actionType' -Default '')
                GracePeriodHours       = (Get-TPObjectField -Item $cfg -Key 'gracePeriodHours' -Default $null)
                NotificationTemplateId = [string](Get-TPObjectField -Item $cfg -Key 'notificationTemplateId' -Default '')
            })
        }
    }
    return @{ Read = $true; Actions = @($list.ToArray()) }
}

# Whether a policy read with $expand=assignments is assigned to anyone: $true when an
# assignment includes someone, $false when there is none or every one is an exclusion
# (an exclusionGroupAssignmentTarget names a group the policy is excluded from, Learn
# "Assign policies in Microsoft Intune", so exclusions alone include nobody), $null when the list was not
# returned or a target's type was not returned (unknown, never "unassigned"). The list is
# read off the object directly, because Get-TPObjectField hands an empty array back as
# $null, which made a policy with no assignment "not read" and so counted as assigned.
# Shared by the Intune collectors (the endpoint-security collector calls it as -Item).
function Get-TPExpandedAssignmentState {
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0)] [Alias('Item')] [AllowNull()] $Policy)
    if ($null -eq $Policy) { return $null }
    if (-not (Test-TPFieldPresent -Item $Policy -Key 'assignments')) { return $null }
    $list = Get-TPRuleList -Item $Policy -Key 'assignments'
    if ($null -eq $list) { return $null }
    $typeUnread = $false
    foreach ($a in @($list)) {
        if ($null -eq $a) { continue }
        # '@odata.type' is read by name: Get-TPNestedProperty splits on dots.
        $type = [string](Get-TPObjectField -Item (Get-TPObjectField -Item $a -Key 'target' -Default $null) -Key '@odata.type' -Default '')
        if (-not $type) { $typeUnread = $true; continue }
        if ($type -notmatch '(^|\.)exclusion') { return $true }
    }
    if ($typeUnread) { return $null }
    return $false
}

# Whom a policy read with $expand=assignments reaches, from each assignment's target as
# Graph returns it (the target's '@odata.type', and the assignment filter fields
# deviceAndAppManagementAssignmentFilterId / deviceAndAppManagementAssignmentFilterType).
# Counts and flags only, never a group id. AllUsers (allLicensedUsersAssignmentTarget) and
# AllDevices (allDevicesAssignmentTarget) are 'None' when no such target exists, else
# 'Unfiltered', 'Filtered' (an include or exclude filter narrows it) or 'FilterUnread' (the
# filter type was not returned: unknown, never "no filter"). ExclusionGroups counts
# exclusionGroupAssignmentTarget, IncludedGroups groupAssignmentTarget, and OtherTargets any
# target type not recognized here. $null when the assignments were not returned, the same
# rule as Get-TPExpandedAssignmentState (an absent list is not an empty one).
function Get-TPAssignmentTargetScope {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory, Position = 0)] [AllowNull()] $Policy)
    if ($null -eq $Policy) { return $null }
    # $null when 'assignments' is missing or null; an empty list stays an empty list.
    $list = Get-TPRuleList -Item $Policy -Key 'assignments'
    if ($null -eq $list) { return $null }
    # The state that reaches the most of one all-* target kind wins when it appears twice.
    $rank = @{ None = 0; Filtered = 1; FilterUnread = 2; Unfiltered = 3 }
    $out = [ordered]@{ AllUsers = 'None'; AllDevices = 'None'; IncludedGroups = 0; ExclusionGroups = 0; OtherTargets = 0 }
    foreach ($a in @($list)) {
        if ($null -eq $a) { continue }
        $t = Get-TPObjectField -Item $a -Key 'target' -Default $null
        # '@odata.type' is read by name: Get-TPNestedProperty splits on dots.
        $type = [string](Get-TPObjectField -Item $t -Key '@odata.type' -Default '')
        if ($type -match '(^|\.)exclusionGroupAssignmentTarget$') { $out.ExclusionGroups++; continue }
        if ($type -match '(^|\.)groupAssignmentTarget$') { $out.IncludedGroups++; continue }
        $kind = if ($type -match '(^|\.)allLicensedUsersAssignmentTarget$') { 'AllUsers' }
                elseif ($type -match '(^|\.)allDevicesAssignmentTarget$') { 'AllDevices' }
                else { '' }
        if (-not $kind) { $out.OtherTargets++; continue }
        $filterId   = [string](Get-TPObjectField -Item $t -Key 'deviceAndAppManagementAssignmentFilterId' -Default '')
        $filterType = [string](Get-TPObjectField -Item $t -Key 'deviceAndAppManagementAssignmentFilterType' -Default '')
        $state = if ($filterId -or ($filterType -and $filterType -ne 'none')) { 'Filtered' }
                 elseif (-not (Test-TPFieldPresent -Item $t -Key 'deviceAndAppManagementAssignmentFilterType')) { 'FilterUnread' }
                 else { 'Unfiltered' }
        if ($rank[$state] -gt $rank[$out[$kind]]) { $out[$kind] = $state }
    }
    return $out
}

# The five Windows Update for Business values INT-2.5 judges, read off one update ring
# (Graph windowsUpdateForBusinessConfiguration) as Graph returned them. Only properties
# PRESENT on the object are copied: an absent property is "not returned" (a value not
# read), which the evaluator keeps apart from a property returned empty ("not set").
#   automaticUpdateMode                    -> Update/AllowAutoUpdate
#   featureUpdatesDeferralPeriodInDays     -> Update/DeferFeatureUpdatesPeriodInDays
#   businessReadyUpdatesOnly               -> Update/BranchReadinessLevel (pre-release channel)
#   installationSchedule.scheduledInstallDay -> Update/ScheduledInstallDay
#   userPauseAccess                        -> Update/SetDisablePauseUXAccess
function Get-TPWufbRingSettings {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] [AllowNull()] $Ring)
    $out = [ordered]@{}
    if ($null -eq $Ring) { return $out }
    # A setting is copied only when Graph returned it (Test-TPFieldPresent).
    foreach ($pair in @(@('automaticUpdateMode', 'AutomaticUpdateMode'), @('featureUpdatesDeferralPeriodInDays', 'FeatureUpdatesDeferralPeriodInDays'),
                         @('businessReadyUpdatesOnly', 'BusinessReadyUpdatesOnly'), @('userPauseAccess', 'UserPauseAccess'))) {
        if (Test-TPFieldPresent -Item $Ring -Key $pair[0]) { $out[$pair[1]] = Get-TPObjectField -Item $Ring -Key $pair[0] -Default $null }
    }
    if (Test-TPFieldPresent -Item $Ring -Key 'installationSchedule') {
        $sch = Get-TPObjectField -Item $Ring -Key 'installationSchedule' -Default $null
        $out['InstallationSchedule'] = if ($null -eq $sch) { $null } else {
            [ordered]@{
                Type                = [string](Get-TPObjectField -Item $sch -Key '@odata.type' -Default '')
                ScheduledInstallDay = $(if (Test-TPFieldPresent -Item $sch -Key 'scheduledInstallDay') { Get-TPObjectField -Item $sch -Key 'scheduledInstallDay' -Default $null } else { $null })
            }
        }
    }
    return $out
}

# The priority-0 default device platform restriction ("All users and all devices",
# id ending _DefaultPlatformRestrictions) as the beta deviceEnrollmentConfigurations
# list returns it, reduced to the five platforms CIS Microsoft 365 Foundations
# v7.0.0 4.2 audits. Graph v1.0 omits androidForWorkRestriction, which is why this
# row is read from beta. Each platform keeps whether its restriction object was
# returned and each flag only when Graph returned a boolean ($null = not read).
function Get-TPDefaultPlatformRestriction {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Configurations)
    $def = @($Configurations | Where-Object {
        $null -ne $_ -and
        [string](Get-TPObjectField -Item $_ -Key 'id' -Default '') -match '_DefaultPlatformRestrictions$' -and
        "$(Get-TPObjectField -Item $_ -Key 'priority' -Default '')" -eq '0' })
    if ($def.Count -ne 1) { return @{ Found = $false; Count = $def.Count; Id = ''; Platforms = [ordered]@{} } }
    $d = $def[0]
    $flag = { param($o, [string] $k) $v = Get-TPObjectField -Item $o -Key $k -Default $null; if ($v -is [bool]) { $v } else { $null } }
    $platforms = [ordered]@{}
    foreach ($pair in @(@('Windows', 'windowsRestriction'), @('iOS/iPadOS', 'iosRestriction'), @('macOS', 'macOSRestriction'),
                         @('Android Enterprise (work profile)', 'androidForWorkRestriction'), @('Android device administrator', 'androidRestriction'))) {
        $r = Get-TPObjectField -Item $d -Key $pair[1] -Default $null
        $platforms[$pair[0]] = @{
            Property        = $pair[1]
            Returned        = ($null -ne $r)
            PlatformBlocked = $(if ($null -ne $r) { & $flag $r 'platformBlocked' } else { $null })
            PersonalBlocked = $(if ($null -ne $r) { & $flag $r 'personalDeviceEnrollmentBlocked' } else { $null })
        }
    }
    return @{ Found = $true; Count = 1; Id = [string](Get-TPObjectField -Item $d -Key 'id' -Default ''); Platforms = $platforms }
}

function Invoke-TPCollectIntuneDeviceCompliance {
    [CmdletBinding()] param()
    $result = @{
        CollectorId = 'Intune-DeviceCompliance'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success = $false
        Data    = @{
            CompliancePolicies     = @()
            ConfigurationProfiles  = @()
            UpdatePolicies         = @()
            WindowsHelloPolicies   = @()
            EnrollmentRestrictions = @()
            EnrollmentConfig       = @()
            DefaultPlatformRestriction = $null
            OSComplianceSummary    = @{
                TotalCount       = 0
                CompliantCount   = 0
                NonCompliantCount= 0
                ByPlatform       = @{}
            }
            # Empty is not clean. Every section above initializes to @(), so an
            # empty list is ambiguous — "queried, this tenant has none"
            # (compliant) or "the query failed" (unknown). Success cannot tell
            # them apart because it reports on the collector, not the query.
            # Each sub-query flips its own sections to 'Failed' in its catch,
            # and evaluators read this through Test-TPSectionCollected before
            # concluding anything from an empty list.
            SectionStatus          = @{
                CompliancePolicies     = 'Collected'
                ConfigurationProfiles  = 'Collected'
                UpdatePolicies         = 'Collected'
                WindowsHelloPolicies   = 'Collected'
                EnrollmentRestrictions = 'Collected'
                EnrollmentConfig       = 'Collected'
                DefaultPlatformRestriction = 'NotRun'
                OSComplianceSummary    = 'Collected'
                ApprovalPolicies       = 'NotRun'
                RoleAssignments        = 'NotRun'
            }
            # Why a section was not collected, for the views and findings that
            # depend on it (Get-TPSectionNotCollectedReason): MdmAuthority,
            # ApprovalPolicies and RoleAssignments.
            SectionErrors          = [ordered]@{}
        }
    }

    try {
        # ── Device compliance policies ───────────────────────────────────────
        # v4.6.4 EMERGENCY FIX (Critical #3): added @odata.nextLink pagination.
        # Previously truncated to first 100 policies on enterprise tenants.
        try {
            # $expand=assignments: an unassigned policy evaluates no device, so
            # "a policy exists" is not "devices are held to it".
            # scheduledActionsForRule: what the policy does to a noncompliant device
            # (mark noncompliant after a grace period, retire, wipe, lock, notify).
            # INT-1.1 is half a verdict without it. Should a tenant's Graph refuse the
            # nested expand, the plain read is kept and every policy is recorded with
            # ActionsRead = $false, so the control says "not read", never "no action".
            $plainUri   = 'https://graph.microsoft.com/v1.0/deviceManagement/deviceCompliancePolicies?$expand=assignments'
            $actionsUri = $plainUri + ',scheduledActionsForRule($expand=scheduledActionConfigurations)'
            $next = $actionsUri
            $actionsExpanded = $true
            $maxPages  = 200
            $pageCount = 0
            while ($next -and $pageCount -lt $maxPages) {
                try {
                    $page = Invoke-TPGraphRequest -Method GET -Uri $next -ErrorAction Stop
                } catch {
                    if ($pageCount -eq 0 -and $actionsExpanded) {
                        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                            Register-TPException -Source 'Intune-DeviceCompliance-Actions' `
                                -Message "The non-compliance actions could not be read with the policies (scheduledActionsForRule expand refused: $(Format-TPGraphError $_)); policies were read without them."
                        }
                        $actionsExpanded = $false
                        $next = $plainUri
                        continue
                    }
                    throw
                }
                foreach ($p in @($page.value)) {
                    $acts = Get-TPComplianceActionList -Policy $p
                    $result.Data.CompliancePolicies += @{
                        # The non-compliance actions as Graph returned them, and whether they were
                        # read at all (an absent property is not an empty action list).
                        ActionsRead          = ($actionsExpanded -and $acts.Read)
                        NonComplianceActions = $acts.Actions
                        Id          = (Get-TPObjectField -Item $p -Key 'id' -Default $null)
                        DisplayName = [string](Get-TPObjectField -Item $p -Key 'displayName' -Default '')
                        Platform    = [string](Get-TPObjectField -Item $p -Key '@odata.type' -Default '')
                        Description = [string](Get-TPObjectField -Item $p -Key 'description' -Default '')
                        Version     = (Get-TPObjectField -Item $p -Key 'version' -Default $null)
                        # Pull through fields the evaluator looks at; not all platforms expose
                        # them (deviceCompliancePolicies is polymorphic — a bare dot-read of a
                        # Windows-only key throws under StrictMode on an iOS/Android/macOS row),
                        # so read each through Get-TPObjectField and default to $null.
                        BitLockerEnabled        = Get-TPObjectField -Item $p -Key 'bitLockerEnabled' -Default $null
                        SecureBootEnabled       = Get-TPObjectField -Item $p -Key 'secureBootEnabled' -Default $null
                        PasswordRequired        = Get-TPObjectField -Item $p -Key 'passwordRequired' -Default $null
                        StorageRequireEncryption= Get-TPObjectField -Item $p -Key 'storageRequireEncryption' -Default $null
                        # iOS names the lock requirement passcodeRequired, not passwordRequired.
                        PasscodeRequired        = Get-TPObjectField -Item $p -Key 'passcodeRequired' -Default $null
                        OsMinimumVersion        = [string](Get-TPObjectField -Item $p -Key 'osMinimumVersion' -Default '')
                        # Read off the object: Get-TPObjectField returns an empty array as
                        # $null, which made an unassigned policy "not read" and so assigned.
                        IsAssigned              = (Get-TPExpandedAssignmentState -Policy $p)
                        # Inclusion targets only (an exclusion assignment reaches nobody), the
                        # count Maester's compliance checks use; $null when not read.
                        InclusionAssignmentCount = (Get-TPComplianceInclusionCount -Policy $p)
                        # The per-platform settings the Intune checklist judges, by Graph name,
                        # only those the row returned (an absent key is a setting this
                        # platform or API version does not carry, never "off").
                        Settings                = (Get-TPComplianceSettingSnapshot -Policy $p)
                    }
                }
                $next = $page['@odata.nextLink']
                $pageCount++
            }
            if ($pageCount -ge $maxPages -and $next) {
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Intune-DeviceCompliance-Policies' `
                        -Message "Pagination cap reached ($maxPages pages); compliance policy list may be truncated."
                }
            }
        } catch {
            $result.Data.SectionStatus['CompliancePolicies'] = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Intune-DeviceCompliance-Policies' -Message "Compliance policies were not read: $(Format-TPGraphError $_)."
            }
        }

        # ── Device configuration profiles (legacy + Update for Business) ─────
        # v4.6.4 EMERGENCY FIX (Critical #3): paginated.
        try {
            $next = 'https://graph.microsoft.com/v1.0/deviceManagement/deviceConfigurations?$expand=assignments'
            $maxPages  = 200
            $pageCount = 0
            while ($next -and $pageCount -lt $maxPages) {
                $page = Invoke-TPGraphRequest -Method GET -Uri $next -ErrorAction Stop
                foreach ($p in @($page.value)) {
                    $odata = [string](Get-TPObjectField -Item $p -Key '@odata.type' -Default '')
                    $entry = @{
                        Id          = (Get-TPObjectField -Item $p -Key 'id' -Default $null)
                        DisplayName = [string](Get-TPObjectField -Item $p -Key 'displayName' -Default '')
                        Platform    = $odata
                        Description = [string](Get-TPObjectField -Item $p -Key 'description' -Default '')
                        IsAssigned  = Get-TPExpandedAssignmentState -Policy $p
                    }
                    $result.Data.ConfigurationProfiles += $entry

                    # Windows Update for Business rings live in deviceConfigurations. The list
                    # returns each derived type's own properties, so the ring's values ride the
                    # same request (no per-ring read). A ring entry is its own copy: the values
                    # are INT-2.5's, not part of the generic configuration profile list.
                    if ($odata -match 'windowsUpdateForBusinessConfiguration') {
                        $ring = $entry.Clone()
                        $ring.WufbSettings = Get-TPWufbRingSettings -Ring $p
                        $result.Data.UpdatePolicies += $ring
                    }
                }
                $next = $page['@odata.nextLink']
                $pageCount++
            }
            if ($pageCount -ge $maxPages -and $next) {
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Intune-DeviceCompliance-Config' `
                        -Message "Pagination cap reached ($maxPages pages); configuration profile list may be truncated."
                }
            }
        } catch {
            $result.Data.SectionStatus['ConfigurationProfiles'] = 'Failed'
            $result.Data.SectionStatus['UpdatePolicies'] = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Intune-DeviceCompliance-Config' -Message "Configuration profiles and update policies were not read: $(Format-TPGraphError $_)."
            }
        }

        # ── Enrollment configurations (WHfB, platform restrictions, limits) ──
        # v4.6.4 EMERGENCY FIX (Critical #3): paginated.
        try {
            $next = 'https://graph.microsoft.com/v1.0/deviceManagement/deviceEnrollmentConfigurations'
            $maxPages  = 200
            $pageCount = 0
            $enrollAll = @()
            while ($next -and $pageCount -lt $maxPages) {
                $page = Invoke-TPGraphRequest -Method GET -Uri $next -ErrorAction Stop
                if ($page.value) { $enrollAll += $page.value }
                $next = $page['@odata.nextLink']
                $pageCount++
            }
            if ($pageCount -ge $maxPages -and $next) {
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Intune-DeviceCompliance-Enrollment' `
                        -Message "Pagination cap reached ($maxPages pages); enrollment configuration list may be truncated."
                }
            }
            foreach ($p in $enrollAll) {
                $odata = [string](Get-TPObjectField -Item $p -Key '@odata.type' -Default '')
                # The four configurations every tenant has (priority 0, id
                # ending _Default...) are Microsoft's defaults — present on a
                # tenant nobody configured. What a restriction does lives in
                # its per-platform blocks.
                $id = [string](Get-TPObjectField -Item $p -Key 'id' -Default '')
                $prio = Get-TPObjectField -Item $p -Key 'priority' -Default $null
                $blocks = @()
                foreach ($plat in @('windows','windowsHome','windowsMobile','ios','android','androidForWork','mac','macOS')) {
                    $r = Get-TPObjectField -Item $p -Key "${plat}Restriction" -Default $null
                    # $null = Graph did not return the flag: not read, never "not blocked".
                    if ($r) { $blocks += @{ Platform = $plat; PlatformBlocked = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'platformBlocked' -Default $null); PersonalBlocked = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'personalDeviceEnrollmentBlocked' -Default $null); OsMinimumVersion = [string](Get-TPObjectField -Item $r -Key 'osMinimumVersion' -Default '') } }
                }
                $single = Get-TPObjectField -Item $p -Key 'platformRestriction' -Default $null
                if ($single) { $blocks += @{ Platform = [string](Get-TPObjectField -Item $p -Key 'platformType' -Default ''); PlatformBlocked = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $single -Key 'platformBlocked' -Default $null); PersonalBlocked = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $single -Key 'personalDeviceEnrollmentBlocked' -Default $null); OsMinimumVersion = [string](Get-TPObjectField -Item $single -Key 'osMinimumVersion' -Default '') } }
                $entry = @{
                    Id          = $id
                    DisplayName = [string](Get-TPObjectField -Item $p -Key 'displayName' -Default '')
                    Type        = $odata
                    Priority    = $prio
                    IsDefault   = ($id -match '_Default' -or "$prio" -eq '0')
                    Limit       = Get-TPObjectField -Item $p -Key 'limit' -Default $null
                    Restrictions = @($blocks)
                }
                $result.Data.EnrollmentConfig += $entry

                if ($odata -match 'WindowsHelloForBusinessConfiguration') {
                    $result.Data.WindowsHelloPolicies += @{
                        Id                          = $id
                        DisplayName                 = [string](Get-TPObjectField -Item $p -Key 'displayName' -Default '')
                        State                       = [string](Get-TPObjectField -Item $p -Key 'state' -Default '')
                        SecurityDeviceRequired      = Get-TPObjectField -Item $p -Key 'securityDeviceRequired' -Default $null
                        UnlockWithBiometricsEnabled = Get-TPObjectField -Item $p -Key 'unlockWithBiometricsEnabled' -Default $null
                        PinMinimumLength            = Get-TPObjectField -Item $p -Key 'pinMinimumLength' -Default $null
                        PinMaximumLength            = Get-TPObjectField -Item $p -Key 'pinMaximumLength' -Default $null
                        PinExpirationInDays         = Get-TPObjectField -Item $p -Key 'pinExpirationInDays' -Default $null
                        PinPreviousBlockCount       = Get-TPObjectField -Item $p -Key 'pinPreviousBlockCount' -Default $null
                        EnhancedBiometricsState     = [string](Get-TPObjectField -Item $p -Key 'enhancedBiometricsState' -Default '')
                        Priority                    = $prio
                    }
                } elseif ($odata -match 'Limit|PlatformRestriction|EnrollmentRestriction|DeviceEnrollmentConfiguration$') {
                    $result.Data.EnrollmentRestrictions += $entry
                }
            }
        } catch {
            $result.Data.SectionStatus['EnrollmentConfig'] = 'Failed'
            $result.Data.SectionStatus['WindowsHelloPolicies'] = 'Failed'
            $result.Data.SectionStatus['EnrollmentRestrictions'] = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Intune-DeviceCompliance-Enrollment' -Message "Enrollment configurations were not read: $(Format-TPGraphError $_)."
            }
        }

        # ── Default platform restriction (beta: INT-3.1, CIS 4.2) ───────────
        # Read separately so a refused beta read leaves only this section unread.
        try {
            $betaRows = @(Get-TPGraphAllPages -Uri 'https://graph.microsoft.com/beta/deviceManagement/deviceEnrollmentConfigurations')
            $result.Data.DefaultPlatformRestriction = Get-TPDefaultPlatformRestriction -Configurations $betaRows
            $result.Data.SectionStatus['DefaultPlatformRestriction'] = 'Collected'
        } catch {
            $result.Data.SectionStatus['DefaultPlatformRestriction'] = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Intune-DeviceCompliance-DefaultPlatformRestriction' -Message "The default platform restriction was not read: $(Format-TPGraphError $_)."
            }
        }

        # ── Managed devices → OS compliance summary ──────────────────────────
        try {
            $next = 'https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,complianceState,userPrincipalName'
            $devList = @()
            # Pagination cap (v4.6.3 P2): managed device count can run into
            # tens of thousands on large tenants. Cap at 200 pages (~200k
            # devices at default $top) and surface the cap as an exception.
            $maxPages  = 200
            $pageCount = 0
            while ($next -and $pageCount -lt $maxPages) {
                $page = Invoke-TPGraphRequest -Method GET -Uri $next -ErrorAction Stop
                if ($page.value) { $devList += $page.value }
                $next = $page['@odata.nextLink']
                $pageCount++
            }
            if ($pageCount -ge $maxPages -and $next) {
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Intune-DeviceCompliance' `
                        -Message "Pagination cap reached ($maxPages pages); managed device list may be truncated."
                }
            }
            $devTruncated = [bool]($pageCount -ge $maxPages -and $next)
            $result.Data.OSComplianceSummary.TotalCount        = $devList.Count
            # complianceState is the device's OVERALL state against every rule
            # of its compliance policies — not an OS-version verdict.
            $result.Data.OSComplianceSummary.CompliantCount    = @($devList | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'complianceState' -Default '') -eq 'compliant' }).Count
            $result.Data.OSComplianceSummary.NonCompliantCount = @($devList | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'complianceState' -Default '') -ne 'compliant' }).Count
            $byPlatform = @{}
            foreach ($d in $devList) {
                $os = [string](Get-TPObjectField -Item $d -Key 'operatingSystem' -Default '')
                $p = if ($os) { $os } else { 'Unknown' }
                if (-not $byPlatform.ContainsKey($p)) { $byPlatform[$p] = 0 }
                $byPlatform[$p]++
            }
            $result.Data.OSComplianceSummary.ByPlatform = $byPlatform
            # The Windows devices by name, so endpoint results can be matched to the
            # managed inventory by identity, not by count alone.
            # Blank names are kept, not dropped: the evaluator must see a managed
            # device with no usable name to know it cannot be matched.
            $winNames = @($devList | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'operatingSystem' -Default '') -like 'Windows*' } |
                ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'deviceName' -Default '') })
            $result.Data.OSComplianceSummary.WindowsDeviceNames = $winNames
            # Each non-compliant device with its primary user, so the change-impact
            # view can name who loses access when compliance is required. Same
            # read, same scope (DeviceManagementManagedDevices.Read.All); a device
            # with no primary user keeps an empty name and is counted, never dropped.
            $result.Data.OSComplianceSummary.NonCompliantDevices = @($devList |
                Where-Object { [string](Get-TPObjectField -Item $_ -Key 'complianceState' -Default '') -ne 'compliant' } |
                ForEach-Object {
                    [ordered]@{
                        DeviceName        = [string](Get-TPObjectField -Item $_ -Key 'deviceName' -Default '')
                        OperatingSystem   = [string](Get-TPObjectField -Item $_ -Key 'operatingSystem' -Default '')
                        ComplianceState   = [string](Get-TPObjectField -Item $_ -Key 'complianceState' -Default '')
                        UserPrincipalName = [string](Get-TPObjectField -Item $_ -Key 'userPrincipalName' -Default '')
                    }
                })
            $result.Data.OSComplianceSummary.NonCompliantTruncated = $devTruncated
        } catch {
            $result.Data.SectionStatus['OSComplianceSummary'] = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Intune-DeviceCompliance-Devices' -Message "Managed devices were not read: $(Format-TPGraphError $_)."
            }
        }

        # ── Tenant-wide Intune settings (the Intune checklist, Maester MT.1054,
        # MT.1053, MT.1105). Each read is its own section; GET only, scopes held
        # (DeviceManagementConfiguration.Read.All, DeviceManagementManagedDevices.Read.All,
        # Organization.Read.All).
        $result.Data.SectionStatus['TenantSettings'] = 'NotRun'
        $result.Data.SectionStatus['CleanupRules'] = 'NotRun'
        $result.Data.SectionStatus['MdmAuthority'] = 'NotRun'
        try {
            $ts = Invoke-TPGraphRequest -Method GET -Uri 'https://graph.microsoft.com/beta/deviceManagement/settings' -ErrorAction Stop
            $sbd = Get-TPObjectField -Item $ts -Key 'secureByDefault' -Default $null
            $result.Data.TenantSettings = [ordered]@{
                # True: a device with no compliance policy assigned is marked Not compliant.
                SecureByDefault = $(if ($sbd -is [bool]) { $sbd } else { $null })
                ComplianceCheckinThresholdDays = (Get-TPObjectField -Item $ts -Key 'deviceComplianceCheckinThresholdDays' -Default $null)
            }
            $result.Data.SectionStatus['TenantSettings'] = 'Collected'
        } catch {
            $result.Data.SectionStatus['TenantSettings'] = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) { Register-TPException -Source 'Intune-DeviceCompliance-TenantSettings' -Message "Intune tenant settings were not read: $(Format-TPGraphError $_)." }
        }
        try {
            # Every page, and a response with no value collection fails the
            # section (Get-TPGraphAllPages), never an empty list of rules.
            $rules = @(Get-TPGraphAllPages -Uri 'https://graph.microsoft.com/beta/deviceManagement/managedDeviceCleanupRules' | Where-Object { $null -ne $_ })
            $result.Data.CleanupRules = @($rules | ForEach-Object {
                [ordered]@{
                    DisplayName = [string](Get-TPObjectField -Item $_ -Key 'displayName' -Default '')
                    Platform    = [string](Get-TPObjectField -Item $_ -Key 'deviceCleanupRulePlatformType' -Default '')
                    InactiveDays = (Get-TPObjectField -Item $_ -Key 'deviceInactivityBeforeRetirementInDays' -Default $null)
                }
            })
            $result.Data.SectionStatus['CleanupRules'] = 'Collected'
        } catch {
            $result.Data.SectionStatus['CleanupRules'] = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) { Register-TPException -Source 'Intune-DeviceCompliance-CleanupRules' -Message "Device cleanup rules were not read: $(Format-TPGraphError $_)." }
        }
        try {
            # What was observed, no more: on a read-only probe of one tenant
            # (2026-12-12) mobileDeviceManagementAuthority came back only from
            # v1.0 organization/{id}?$select=id,mobileDeviceManagementAuthority;
            # the list and organization/{id} without $select answered without
            # it, in v1.0 and beta. On the 2026-10-30 live run the beta list
            # with $select=id,mobileDeviceManagementAuthority answered HTTP 400.
            # So: the list for the id, then that one organization with $select,
            # v1.0 first, then beta. An answer without the property stays
            # Failed, never a value.
            # Each read that runs adds what it answered to $tried, so the reason
            # names only the reads that ran, and a failed v1.0 read still lets
            # beta answer. Errors are kept as Format-TPGraphError text (status
            # and Graph code, never a message or body).
            $authority = ''
            $tried = [System.Collections.Generic.List[string]]::new()
            $orgId = ''
            try {
                # A collection, so every page, and an answer with no value
                # collection is a failed read, never "no organization".
                $orgs = @(Get-TPGraphAllPages -Uri 'https://graph.microsoft.com/v1.0/organization')
                $orgId = if ($orgs.Count) { [string](Get-TPObjectField -Item $orgs[0] -Key 'id' -Default '') } else { '' }
                if (-not $orgId) { $tried.Add('v1.0/organization returned no organization id, so no organization was read') }
            } catch {
                $tried.Add("v1.0/organization failed: $(Format-TPGraphError $_)")
            }
            if ($orgId) {
                foreach ($ver in 'v1.0', 'beta') {
                    $readName = "$ver/organization/{id}?`$select=id,mobileDeviceManagementAuthority"
                    try {
                        $selectedOrg = Invoke-TPGraphRequest -Method GET -Uri ("https://graph.microsoft.com/$ver/organization/{0}?`$select=id,mobileDeviceManagementAuthority" -f [uri]::EscapeDataString($orgId)) -ErrorAction Stop
                        $authority = [string](Get-TPObjectField -Item $selectedOrg -Key 'mobileDeviceManagementAuthority' -Default '')
                        if ($authority) { break }
                        $tried.Add("$readName answered without the property")
                    } catch {
                        $tried.Add("$readName failed: $(Format-TPGraphError $_)")
                    }
                }
            }
            $result.Data.MdmAuthority = $authority
            if ($authority) {
                $result.Data.SectionStatus['MdmAuthority'] = 'Collected'
                if ($tried.Count) { Write-Verbose "MDM authority read from beta after: $($tried -join '; ')." }
            } else {
                # A read that answered without the property is a failed read, and
                # the run says so: a Failed section with no reason left the
                # operator nothing to act on (client run 2026-12-12).
                $why = "The MDM authority (mobileDeviceManagementAuthority) was not read: $($tried -join '; ')."
                $result.Data.SectionStatus['MdmAuthority'] = 'Failed'
                $result.Data.SectionErrors['MdmAuthority'] = $why
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) { Register-TPException -Source 'Intune-DeviceCompliance-MdmAuthority' -Message $why }
            }
        } catch {
            $why = "The MDM authority (mobileDeviceManagementAuthority) was not read: $(Format-TPGraphError $_)."
            $result.Data.SectionStatus['MdmAuthority'] = 'Failed'
            $result.Data.SectionErrors['MdmAuthority'] = $why
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) { Register-TPException -Source 'Intune-DeviceCompliance-MdmAuthority' -Message $why }
        }

        # ── Multi Admin Approval policies (beta) and Intune role assignments.
        # Each its own section (initialized NotRun above): a refused read is
        # Failed, never "no policy".
        try {
            $maa = @(Get-TPGraphAllPages -Uri 'https://graph.microsoft.com/beta/deviceManagement/operationApprovalPolicies' | Where-Object { $null -ne $_ })
            $result.Data.ApprovalPolicies = @($maa | ForEach-Object {
                [ordered]@{
                    DisplayName        = [string](Get-TPObjectField -Item $_ -Key 'displayName' -Default '')
                    PolicyType         = [string](Get-TPObjectField -Item $_ -Key 'policyType' -Default '')
                    PolicyPlatform     = [string](Get-TPObjectField -Item $_ -Key 'policyPlatform' -Default '')
                    ApproverGroupCount = @(Get-TPObjectField -Item $_ -Key 'approverGroupIds' -Default @() | Where-Object { $_ }).Count
                }
            })
            $result.Data.SectionStatus['ApprovalPolicies'] = 'Collected'
        } catch {
            $result.Data.SectionStatus['ApprovalPolicies'] = 'Failed'
            $result.Data.SectionErrors['ApprovalPolicies'] = "Multi Admin Approval policies were not read: $(Format-TPGraphError $_)."
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) { Register-TPException -Source 'Intune-DeviceCompliance-ApprovalPolicies' -Message $result.Data.SectionErrors['ApprovalPolicies'] }
        }
        try {
            $ra = @(Get-TPGraphAllPages -Uri 'https://graph.microsoft.com/v1.0/deviceManagement/roleAssignments' | Where-Object { $null -ne $_ })
            $result.Data.RoleAssignments = @($ra | ForEach-Object {
                [ordered]@{
                    DisplayName      = [string](Get-TPObjectField -Item $_ -Key 'displayName' -Default '')
                    MemberGroupCount = @(Get-TPObjectField -Item $_ -Key 'members' -Default @() | Where-Object { $_ }).Count
                    ScopeCount       = @(Get-TPObjectField -Item $_ -Key 'resourceScopes' -Default @() | Where-Object { $_ }).Count
                }
            })
            $result.Data.SectionStatus['RoleAssignments'] = 'Collected'
        } catch {
            $result.Data.SectionStatus['RoleAssignments'] = 'Failed'
            $result.Data.SectionErrors['RoleAssignments'] = "Intune role assignments were not read: $(Format-TPGraphError $_)."
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) { Register-TPException -Source 'Intune-DeviceCompliance-RoleAssignments' -Message $result.Data.SectionErrors['RoleAssignments'] }
        }

        $result.Success = $true
    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'Intune-DeviceCompliance-Collector' -Message "The Intune collector stopped: $(Format-TPGraphError $_)."
        }
    }

    Set-TPRawData -Key 'Intune-DeviceCompliance' -Data $result
    # v4.6.4 EMERGENCY FIX (Critical #3): added missing Register-TPCoverage call
    # per CLAUDE.md collector contract.
    if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
        $status = if ($result.Success) { 'Collected' } else { 'Failed' }
        $note   = "CompPolicies=$($result.Data.CompliancePolicies.Count) Devices=$($result.Data.OSComplianceSummary.TotalCount)"
        Register-TPCoverage -Family 'Intune-DeviceCompliance' -Status $status -Note $note
    }
}


# The per-platform compliance settings the Intune checklist judges (Maester's
# iOS, Android and macOS compliance tests, and the Windows device-health ones),
# copied by Graph property name. Only keys the policy row carries are kept, so
# an absent key reads "not returned", never "off".
function Get-TPComplianceSettingSnapshot {
    [CmdletBinding()]
    param([AllowNull()] $Policy)
    $names = @(
        'securityBlockJailbrokenDevices', 'passcodeRequired', 'passcodeBlockSimple', 'passcodeMinimumLength',
        'passcodeMinutesOfInactivityBeforeLock', 'osMinimumVersion', 'deviceThreatProtectionEnabled',
        'deviceThreatProtectionRequiredSecurityLevel', 'advancedThreatProtectionRequiredSecurityLevel',
        'securityDisableUsbDebugging', 'securityBlockDeviceAdministratorManagedDevices', 'minAndroidSecurityPatchLevel',
        'passwordRequired', 'passwordMinimumLength', 'passwordMinutesOfInactivityBeforeLock', 'requiredPasswordComplexity',
        'systemIntegrityProtectionEnabled', 'gatekeeperAllowedAppSource', 'bitLockerEnabled', 'secureBootEnabled',
        'codeIntegrityEnabled', 'storageRequireEncryption', 'defenderEnabled', 'rtpEnabled', 'antivirusRequired',
        'activeFirewallRequired', 'tpmRequired'
    )
    $out = [ordered]@{}
    if ($null -eq $Policy) { return $out }
    foreach ($n in $names) {
        if (Test-TPFieldPresent -Item $Policy -Key $n) { $out[$n] = Get-TPObjectField -Item $Policy -Key $n -Default $null }
    }
    return $out
}

# Assignments that include someone: an exclusion target reaches nobody.
# $null when the assignments were not returned.
function Get-TPComplianceInclusionCount {
    [CmdletBinding()]
    param([AllowNull()] $Policy)
    if ($null -eq $Policy) { return $null }
    if (-not (Test-TPFieldPresent -Item $Policy -Key 'assignments')) { return $null }
    $list = Get-TPRuleList -Item $Policy -Key 'assignments'
    return @(@($list) | Where-Object { $null -ne $_ } | Where-Object {
            # '@odata.type' is read by name: Get-TPNestedProperty splits on dots.
            $t = [string](Get-TPObjectField -Item (Get-TPObjectField -Item $_ -Key 'target' -Default $null) -Key '@odata.type' -Default '')
            $t -and $t -notmatch '(^|\.)exclusion'
        }).Count
}
