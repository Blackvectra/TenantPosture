#Requires -Version 7.6
#
# Test-TPControlEntraDirectory.ps1
#
# Purpose:  Evaluates the Entra ID group-creation and device-registration settings
#           of CIS Microsoft 365 Foundations v7.0.0 5.1.3.1, 5.1.3.4 and 5.1.4.1
#           to 5.1.4.6 (AAD-16.1 to AAD-16.8), the Microsoft 365 org settings of
#           CIS 1.3.4 and 1.3.5 (AAD-17.8, AAD-17.9), and lists federated
#           domains for review (AAD-17.7, advisory: never scored).
# Consumes: AAD-DirectorySettings (Invoke-TPCollectAADDirectorySettings):
#           Data.AuthorizationPolicy, Data.GroupUnified, Data.DeviceRegistration,
#           Data.AppsAndServices, Data.Forms, Data.LapsBackups,
#           Data.BitLockerKeys, Data.SectionStatus, Data.SectionErrors;
#           AAD-AuthPolicies: Data.Domains, Data.DomainFederation
# Scopes:   none directly (the collector reads under Policy.Read.All and
#           Directory.Read.All)
#
# Every control judges one setting the CIS audit procedure reads, with the value
# Microsoft documents for it. A setting the tenant did not return, a section
# that did not complete and an older results file without the collector are
# all not assessed, never the default and never a pass.
#
# Microsoft references:
#   https://learn.microsoft.com/graph/api/resources/defaultuserrolepermissions
#   https://learn.microsoft.com/graph/group-directory-settings
#   https://learn.microsoft.com/graph/api/resources/deviceregistrationpolicy
#   https://learn.microsoft.com/graph/api/resources/localadminsettings
#   https://learn.microsoft.com/graph/api/resources/localadminpasswordsettings

# Returns the section's data, or $null after writing the not-assessed finding.
function Get-TPEntraDirectorySettingsSection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $ControlId,
        [Parameter(Mandatory)][object] $Control,
        [AllowNull()][object] $Citations,
        [Parameter(Mandatory)][ValidateSet('AuthorizationPolicy', 'GroupSettings', 'DeviceRegistrationPolicy')][string] $Section
    )
    $raw = Get-TPRawData -Key 'AAD-DirectorySettings'
    if (-not $raw -or -not (Get-TPObjectField -Item $raw -Key 'Success' -Default $false)) {
        Add-TPFinding -ControlId $ControlId -State 'NotApplicable' -Category $Control.Category -Title $Control.Title -FrameworkIds $Citations `
            -Detail 'AAD-DirectorySettings collector did not run (or a results file from before this check); not assessed.'
        return $null
    }
    $status = [string](Get-TPNestedProperty -Object $raw -Path "Data.SectionStatus.$Section" -Default '')
    if ($status -ne 'Collected') {
        # An app-only token without Policy.Read.DeviceConfiguration cannot read
        # the device registration policy (Policy.Read.All covers it only for
        # delegated access), so a failed read there names the missing consent.
        $detail = if ($Section -eq 'DeviceRegistrationPolicy' -and $status -eq 'Failed' -and (Test-TPGraphScopeMissing -Scope 'Policy.Read.DeviceConfiguration' -Mode AppOnly)) {
            Get-TPConsentMissingDetail -Scope 'Policy.Read.DeviceConfiguration'
        } else {
            Get-TPSectionNotCollectedDetail -Raw $raw -Section $Section -CollectorSource "AAD-DirectorySettings-$Section"
        }
        Add-TPFinding -ControlId $ControlId -State 'NotApplicable' -Category $Control.Category -Title $Control.Title -FrameworkIds $Citations -Detail $detail
        return $null
    }
    $key = switch ($Section) { 'AuthorizationPolicy' { 'AuthorizationPolicy' } 'GroupSettings' { 'GroupUnified' } default { 'DeviceRegistration' } }
    $data = Get-TPNestedProperty -Object $raw -Path "Data.$key" -Default $null
    if ($null -eq $data) {
        Add-TPFinding -ControlId $ControlId -State 'NotApplicable' -Category $Control.Category -Title $Control.Title -FrameworkIds $Citations `
            -Detail "$Section was read but no data was stored; not assessed."
        return $null
    }
    return $data
}

# Microsoft's deviceRegistrationMembership derived types, by @odata.type.
function Get-TPDeviceRegistrationMembershipKind {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object] $Membership)
    $type = [string](Get-TPObjectField -Item $Membership -Key 'Type' -Default '')
    switch ($type) {
        '#microsoft.graph.allDeviceRegistrationMembership'        { return 'All' }
        '#microsoft.graph.enumeratedDeviceRegistrationMembership' { return 'Selected' }
        '#microsoft.graph.noDeviceRegistrationMembership'         { return 'None' }
    }
    return ''
}

function Get-TPDeviceRegistrationMembershipText {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object] $Membership)
    switch (Get-TPDeviceRegistrationMembershipKind -Membership $Membership) {
        'All'      { return 'All' }
        'None'     { return 'None' }
        'Selected' {
            $u = [int](Get-TPObjectField -Item $Membership -Key 'UserCount' -Default 0)
            $g = [int](Get-TPObjectField -Item $Membership -Key 'GroupCount' -Default 0)
            return "Selected ($u user(s), $g group(s))"
        }
    }
    return 'not returned'
}

# ── AAD-16.1 Users cannot create security groups (CIS 5.1.3.1) ─────────────────
function Test-TPControlEntraSecurityGroupCreation {
    [CmdletBinding()] param()
    $cid = 'AAD-16.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pol = Get-TPEntraDirectorySettingsSection -ControlId $cid -Control $ctrl -Citations $cit -Section 'AuthorizationPolicy'
    if ($null -eq $pol) { return }
    $v = Get-TPObjectField -Item $pol -Key 'AllowedToCreateSecurityGroups' -Default $null
    if ($v -isnot [bool]) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The tenant did not return defaultUserRolePermissions.allowedToCreateSecurityGroups on the authorization policy; not assessed.'
    } elseif (-not $v) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'Users cannot create security groups in the Microsoft Entra admin centers, the API or PowerShell.' `
            -CurrentValue 'allowedToCreateSecurityGroups = False'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'Any user can create a security group and becomes its owner, so a compromised account can create deceptively named groups that an administrator later grants access to or excludes from Conditional Access.' `
            -CurrentValue 'allowedToCreateSecurityGroups = True' -RequiredValue 'allowedToCreateSecurityGroups = False (Users can create security groups: No)' -Remediation $ctrl.Remediation
    }
}

# ── AAD-16.2 Users cannot create Microsoft 365 groups (CIS 5.1.3.4) ────────────
function Test-TPControlEntraM365GroupCreation {
    [CmdletBinding()] param()
    $cid = 'AAD-16.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gu = Get-TPEntraDirectorySettingsSection -ControlId $cid -Control $ctrl -Citations $cit -Section 'GroupSettings'
    if ($null -eq $gu) { return }
    $present = Get-TPObjectField -Item $gu -Key 'Present' -Default $null
    $value   = Get-TPObjectField -Item $gu -Key 'EnableGroupCreation' -Default $null
    $allowed = [string](Get-TPObjectField -Item $gu -Key 'GroupCreationAllowedGroupId' -Default '')
    if ($present -eq $false) {
        # Microsoft: a tenant has no Group.Unified object until one is created,
        # and the template default for EnableGroupCreation is True.
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'The tenant has no Group.Unified directory setting, so Microsoft''s template default applies: EnableGroupCreation is True and any user can create Microsoft 365 groups (and the Teams and SharePoint sites behind them).' `
            -CurrentValue 'Group.Unified not created (EnableGroupCreation default True)' -RequiredValue 'Group.Unified EnableGroupCreation = False' -Remediation $ctrl.Remediation
    } elseif ($present -ne $true -or $value -isnot [bool]) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The Group.Unified directory setting was read but EnableGroupCreation was not returned as True or False; not assessed.'
    } elseif (-not $value) {
        $note = if ($allowed) { " Members of the security group $allowed (GroupCreationAllowedGroupId) can still create them, as Microsoft documents." } else { '' }
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Non-admin users cannot create Microsoft 365 groups in Azure portals, the API or PowerShell.$note" `
            -CurrentValue 'Group.Unified EnableGroupCreation = False'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'The Group.Unified directory setting allows any user to create Microsoft 365 groups (and the Teams and SharePoint sites behind them).' `
            -CurrentValue 'Group.Unified EnableGroupCreation = True' -RequiredValue 'Group.Unified EnableGroupCreation = False' -Remediation $ctrl.Remediation
    }
}

# ── AAD-16.3 Joining devices to Microsoft Entra is restricted (CIS 5.1.4.1) ────
function Test-TPControlEntraDeviceJoinRestricted {
    [CmdletBinding()] param()
    $cid = 'AAD-16.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $drp = Get-TPEntraDirectorySettingsSection -ControlId $cid -Control $ctrl -Citations $cit -Section 'DeviceRegistrationPolicy'
    if ($null -eq $drp) { return }
    $m    = Get-TPObjectField -Item $drp -Key 'AllowedToJoin' -Default $null
    $kind = Get-TPDeviceRegistrationMembershipKind -Membership $m
    $text = Get-TPDeviceRegistrationMembershipText -Membership $m
    if (-not $kind) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The device registration policy did not return a recognized azureADJoin.allowedToJoin membership type; not assessed.'
    } elseif ($kind -in 'Selected', 'None') {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Users may join devices to Microsoft Entra: $text. Microsoft applies this to user-driven Microsoft Entra join on Windows 10 or later only, not to hybrid join, Azure VMs or Autopilot self-deploying mode." `
            -CurrentValue "Users may join devices to Microsoft Entra: $text"
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'Every user may join a device to Microsoft Entra, so a compromised account can enroll an attacker-controlled device that inherits device-based access.' `
            -CurrentValue 'Users may join devices to Microsoft Entra: All' -RequiredValue 'Selected or None' -Remediation $ctrl.Remediation
    }
}

# ── AAD-16.4 Maximum devices per user limited (CIS 5.1.4.2) ───────────────────
function Test-TPControlEntraDeviceQuota {
    [CmdletBinding()] param()
    $cid = 'AAD-16.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $drp = Get-TPEntraDirectorySettingsSection -ControlId $cid -Control $ctrl -Citations $cit -Section 'DeviceRegistrationPolicy'
    if ($null -eq $drp) { return }
    $max = 10   # CIS 5.1.4.2 recommended state: 10 or less
    # A replayed results file carries the number as Int64 (ConvertFrom-Json).
    $q = Get-TPObjectField -Item $drp -Key 'UserDeviceQuota' -Default $null
    if (($q -isnot [int] -and $q -isnot [long]) -or $q -lt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The device registration policy did not return userDeviceQuota as a whole number; not assessed.'
    } elseif ($q -le $max) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "A user can have at most $q Microsoft Entra joined or registered device(s)." -CurrentValue "userDeviceQuota = $q"
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "A user can have up to $q Microsoft Entra joined or registered devices (Microsoft's default is 50), so one compromised account can register many devices that look legitimate." `
            -CurrentValue "userDeviceQuota = $q" -RequiredValue "userDeviceQuota $max or less" -Remediation $ctrl.Remediation
    }
}

# ── AAD-16.5 Global Administrators not added as local admin on join (5.1.4.3) ─
function Test-TPControlEntraJoinGlobalAdminLocalAdmin {
    [CmdletBinding()] param()
    $cid = 'AAD-16.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $drp = Get-TPEntraDirectorySettingsSection -ControlId $cid -Control $ctrl -Citations $cit -Section 'DeviceRegistrationPolicy'
    if ($null -eq $drp) { return }
    $v = Get-TPObjectField -Item $drp -Key 'EnableGlobalAdmins' -Default $null
    if ($v -isnot [bool]) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The device registration policy did not return azureADJoin.localAdmins.enableGlobalAdmins; not assessed.'
    } elseif (-not $v) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'The Global Administrator role is not added to the local administrators group of devices joined to Microsoft Entra from now on (Microsoft applies the setting to future registrations only).' `
            -CurrentValue 'enableGlobalAdmins = False'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'Global Administrators become local administrators on every device joined to Microsoft Entra, which invites signing in to endpoints with the tenant''s most privileged accounts.' `
            -CurrentValue 'enableGlobalAdmins = True' -RequiredValue 'enableGlobalAdmins = False' -Remediation $ctrl.Remediation
    }
}

# ── AAD-16.6 Registering user not made local admin on join (CIS 5.1.4.4) ──────
function Test-TPControlEntraJoinRegisteringUserLocalAdmin {
    [CmdletBinding()] param()
    $cid = 'AAD-16.6'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $drp = Get-TPEntraDirectorySettingsSection -ControlId $cid -Control $ctrl -Citations $cit -Section 'DeviceRegistrationPolicy'
    if ($null -eq $drp) { return }
    $m    = Get-TPObjectField -Item $drp -Key 'RegisteringUsers' -Default $null
    $kind = Get-TPDeviceRegistrationMembershipKind -Membership $m
    $text = Get-TPDeviceRegistrationMembershipText -Membership $m
    if (-not $kind) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The device registration policy did not return a recognized azureADJoin.localAdmins.registeringUsers membership type; not assessed.'
    } elseif ($kind -in 'Selected', 'None') {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Registering user is added as local administrator during Microsoft Entra join: $text." `
            -CurrentValue "Registering user added as local administrator: $text"
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'Every user who joins a device to Microsoft Entra becomes a local administrator of it.' `
            -CurrentValue 'Registering user added as local administrator: All' -RequiredValue 'Selected or None' -Remediation $ctrl.Remediation
    }
}

# One sentence of backup evidence for AAD-16.7 (Kind Laps) or AAD-16.8 (Kind
# BitLocker): how many devices have a Windows LAPS password or a BitLocker
# recovery key stored in Microsoft Entra ID. Evidence only, never part of the
# verdict: the count of devices that should have one is not read, so it is no
# coverage ratio. Returns '' when the read did not complete or the results
# file predates it.
function Get-TPEntraBackupEvidenceText {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('Laps', 'BitLocker')][string] $Kind)
    $raw = Get-TPRawData -Key 'AAD-DirectorySettings'
    $section = if ($Kind -eq 'Laps') { 'LapsBackups' } else { 'BitLockerKeys' }
    if (-not $raw -or -not (Test-TPSectionCollected $raw $section)) { return '' }
    $d = Get-TPNestedProperty -Object $raw -Path "Data.$section" -Default $null
    if ($null -eq $d) { return '' }
    if ($Kind -eq 'Laps') {
        $n = Get-TPObjectField -Item $d -Key 'DeviceCount' -Default $null
        if ($null -eq $n) { return '' }
        $newest = [string](Get-TPObjectField -Item $d -Key 'NewestBackupUtc' -Default '')
        $tail = if ($newest) { " The most recent backup is dated $($newest.Substring(0, [Math]::Min(10, $newest.Length)))." } else { '' }
        return " Evidence (not scored): $n device(s) have a local administrator password backed up to Microsoft Entra ID.$tail The number of devices that should have one is not read."
    }
    $k = Get-TPObjectField -Item $d -Key 'KeyCount' -Default $null
    $n = Get-TPObjectField -Item $d -Key 'DeviceCount' -Default $null
    if ($null -eq $k -or $null -eq $n) { return '' }
    return " Evidence (not scored): $k BitLocker recovery key(s) for $n device(s) are stored in Microsoft Entra ID. The number of devices that should have one is not read."
}

# ── AAD-16.7 Microsoft Entra LAPS enabled (CIS 5.1.4.5) ───────────────────────
function Test-TPControlEntraLapsEnabled {
    [CmdletBinding()] param()
    $cid = 'AAD-16.7'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $drp = Get-TPEntraDirectorySettingsSection -ControlId $cid -Control $ctrl -Citations $cit -Section 'DeviceRegistrationPolicy'
    if ($null -eq $drp) { return }
    $ev = Get-TPEntraBackupEvidenceText -Kind Laps
    $v = Get-TPObjectField -Item $drp -Key 'LocalAdminPasswordEnabled' -Default $null
    if ($v -isnot [bool]) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "The device registration policy did not return localAdminPassword.isEnabled; not assessed.$ev"
    } elseif ($v) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Microsoft Entra Local Administrator Password Solution is enabled for the tenant. The tenant switch alone rotates no password: the Intune LAPS policy that does is judged by INT-4.1.$ev" `
            -CurrentValue 'localAdminPassword.isEnabled = True'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "Microsoft Entra LAPS is off for the tenant (Microsoft's default), so devices cannot back up their local administrator password to Microsoft Entra ID and a LAPS policy has nowhere to store it.$ev" `
            -CurrentValue 'localAdminPassword.isEnabled = False' -RequiredValue 'localAdminPassword.isEnabled = True' -Remediation $ctrl.Remediation
    }
}

# ── AAD-16.8 Users cannot recover BitLocker keys of their devices (5.1.4.6) ───
function Test-TPControlEntraBitLockerKeyRecovery {
    [CmdletBinding()] param()
    $cid = 'AAD-16.8'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pol = Get-TPEntraDirectorySettingsSection -ControlId $cid -Control $ctrl -Citations $cit -Section 'AuthorizationPolicy'
    if ($null -eq $pol) { return }
    $ev = Get-TPEntraBackupEvidenceText -Kind BitLocker
    $v = Get-TPObjectField -Item $pol -Key 'AllowedToReadBitlockerKeysForOwnedDevice' -Default $null
    if ($v -isnot [bool]) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "The tenant did not return defaultUserRolePermissions.allowedToReadBitlockerKeysForOwnedDevice on the authorization policy; not assessed.$ev"
    } elseif (-not $v) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Non-admin users cannot read the BitLocker recovery keys of the devices they own; recovery goes through an administrator.$ev" `
            -CurrentValue 'allowedToReadBitlockerKeysForOwnedDevice = False'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "Device owners can read their own BitLocker recovery keys, so an attacker holding a user's credentials and the device can retrieve the key and decrypt the drive.$ev" `
            -CurrentValue 'allowedToReadBitlockerKeysForOwnedDevice = True' -RequiredValue 'allowedToReadBitlockerKeysForOwnedDevice = False' -Remediation $ctrl.Remediation
    }
}

# ── AAD-17.8 User-owned apps and services restricted (CIS 1.3.4) ──────────────
# Microsoft 365 admin center > Settings > Org settings > User owned apps and
# services: "Let users access the Office Store" and "Let users start trials on
# behalf of your organization", read as isOfficeStoreEnabled and
# isAppAndServicesTrialEnabled (beta /admin/appsAndServices). Both off is the
# expected state; one off is part-way (Partial).
function Test-TPControlOrgUserOwnedApps {
    [CmdletBinding()] param()
    $cid = 'AAD-17.8'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $raw = Get-TPRawData -Key 'AAD-DirectorySettings'
    if (-not $raw -or -not (Test-TPSectionCollected $raw 'AppsAndServices') -or $null -eq (Get-TPNestedProperty -Object $raw -Path 'Data.AppsAndServices' -Default $null)) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail (Get-TPSectionNotReadDetail -Raw $raw -Section 'AppsAndServices' -Scope 'OrgSettings-AppsAndServices.Read.All' -What 'The user-owned apps and services settings (beta /admin/appsAndServices) were')
        return
    }
    $d = $raw.Data.AppsAndServices
    $store = Get-TPObjectField -Item $d -Key 'isOfficeStoreEnabled' -Default $null
    $trial = Get-TPObjectField -Item $d -Key 'isAppAndServicesTrialEnabled' -Default $null
    $cur = "isOfficeStoreEnabled = $(if ($store -is [bool]) { $store } else { 'not returned' }); isAppAndServicesTrialEnabled = $(if ($trial -is [bool]) { $trial } else { 'not returned' })"
    $req = 'isOfficeStoreEnabled = False; isAppAndServicesTrialEnabled = False'
    if ($store -isnot [bool] -or $trial -isnot [bool]) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "The org setting did not return both values; not assessed. $cur." -CurrentValue $cur
        return
    }
    $on = @(); if ($store) { $on += 'users can access the Office Store' }; if ($trial) { $on += 'users can start trials on behalf of the organization' }
    if ($on.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'Users cannot access the Office Store or start trials on behalf of the organization.' -CurrentValue $cur
    } elseif ($on.Count -eq 2) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "In User owned apps and services, $($on -join ' and '), so users can acquire apps and services outside administrator review." `
            -CurrentValue $cur -RequiredValue $req -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "In User owned apps and services, $($on -join ' and '), so users can acquire apps and services outside administrator review." `
            -CurrentValue $cur -RequiredValue $req -Remediation $ctrl.Remediation
    }
}

# ── AAD-17.9 Internal phishing protection for Forms (CIS 1.3.5) ───────────────
# Microsoft 365 admin center > Settings > Org settings > Microsoft Forms >
# "Add internal phishing protection", read as isInOrgFormsPhishingScanEnabled
# (beta /admin/forms).
function Test-TPControlOrgFormsPhishingScan {
    [CmdletBinding()] param()
    $cid = 'AAD-17.9'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $raw = Get-TPRawData -Key 'AAD-DirectorySettings'
    if (-not $raw -or -not (Test-TPSectionCollected $raw 'Forms') -or $null -eq (Get-TPNestedProperty -Object $raw -Path 'Data.Forms' -Default $null)) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail (Get-TPSectionNotReadDetail -Raw $raw -Section 'Forms' -Scope 'OrgSettings-Forms.Read.All' -What 'The Microsoft Forms org settings (beta /admin/forms) were')
        return
    }
    $v = Get-TPObjectField -Item $raw.Data.Forms -Key 'isInOrgFormsPhishingScanEnabled' -Default $null
    if ($v -isnot [bool]) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The Microsoft Forms settings did not return isInOrgFormsPhishingScanEnabled; not assessed.'
    } elseif ($v) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'Microsoft Forms scans forms created inside the organization for phishing questions.' -CurrentValue 'isInOrgFormsPhishingScanEnabled = True'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'Internal phishing protection for Microsoft Forms is off, so a form built inside the organization that asks for passwords or other credentials is not detected or blocked.' `
            -CurrentValue 'isInOrgFormsPhishingScanEnabled = False' -RequiredValue 'isInOrgFormsPhishingScanEnabled = True' -Remediation $ctrl.Remediation
    }
}

# ── AAD-17.7 Federated domains reviewed (advisory) ────────────────────────────
# A federated domain hands sign-in for its users to another identity provider,
# which is a legitimate design and also the Golden SAML / federation-backdoor
# persistence path (MITRE T1484.002). No setting value is wrong on its own, so
# this never scores: it lists each federated domain with its issuer, MFA
# behavior and signing-certificate validity and asks for a review.
function Test-TPControlFederatedDomainsReviewed {
    [CmdletBinding()] param()
    $cid = 'AAD-17.7'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $raw = Get-TPRawData -Key 'AAD-AuthPolicies'
    if (-not $raw -or -not (Test-TPSectionCollected $raw 'Domains')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The domain list was not read, so which domains are federated is not known; not assessed.'
        return
    }
    # Get-TPRuleList returns the list as one object: assign it before
    # enumerating, never wrap the call in @() (that nests the list).
    $domList = Get-TPRuleList -Item $raw.Data -Key 'Domains'
    $fed = @(@($domList) | Where-Object { $_ -and (Get-TPObjectField -Item $_ -Key 'AuthenticationType' -Default '') -eq 'Federated' })
    if ($fed.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Advisory: no domain is federated; every domain signs in through Microsoft Entra ID. Nothing to review.' -CurrentValue 'Federated domains: 0'
        return
    }
    $rowList = Get-TPRuleList -Item $raw.Data -Key 'DomainFederation'
    $rows = @($rowList)
    $status = [string](Get-TPNestedProperty -Object $raw -Path 'Data.SectionStatus.DomainFederation' -Default '')
    $now = (Get-Date).ToUniversalTime()
    $lines = [System.Collections.Generic.List[string]]::new()
    $affected = [System.Collections.Generic.List[object]]::new()
    foreach ($d in $fed) {
        $name = [string](Get-TPObjectField -Item $d -Key 'Id' -Default '')
        $row = $rows | Where-Object { $_ -and [string](Get-TPObjectField -Item $_ -Key 'Domain' -Default '') -eq $name } | Select-Object -First 1
        # Read is a boolean the collector sets; anything but $true (absent, a
        # string from an edited file) is not read.
        if (-not $row -or (Get-TPObjectField -Item $row -Key 'Read' -Default $null) -isnot [bool] -or -not (Get-TPObjectField -Item $row -Key 'Read' -Default $false)) {
            $lines.Add("$name (federation configuration not read)")
            $affected.Add([ordered]@{ Domain = $name; Issuer = $null; MfaBehavior = $null; SigningCertificateNotAfter = $null; Note = 'not read' })
            continue
        }
        $cfgList = Get-TPRuleList -Item $row -Key 'Configurations'
        foreach ($c in @($cfgList)) {
            if ($null -eq $c) { continue }
            $issuer = [string](Get-TPObjectField -Item $c -Key 'IssuerUri' -Default '')
            $mfa = [string](Get-TPObjectField -Item $c -Key 'FederatedIdpMfaBehavior' -Default '')
            $cert = Get-TPObjectField -Item $c -Key 'SigningCertificate' -Default $null
            $notAfter = [string](Get-TPObjectField -Item $cert -Key 'NotAfterUtc' -Default '')
            $certText = 'signing certificate not returned or not parsed'
            if ($notAfter) {
                $na = ConvertTo-TPUtcDateTime $notAfter
                if ($na) {
                    $certText = if ($na -lt $now) { "signing certificate EXPIRED $($na.ToString('yyyy-MM-dd'))" } else { "signing certificate valid until $($na.ToString('yyyy-MM-dd'))" }
                }
            }
            $mfaText = if ($mfa) { $mfa } else { 'federatedIdpMfaBehavior not returned (Microsoft: unset means acceptIfMfaDoneByFederatedIdp unless the older SupportsMfa setting applies)' }
            $lines.Add("$name (issuer $(if ($issuer) { $issuer } else { 'not returned' }); $mfaText; $certText)")
            $affected.Add([ordered]@{ Domain = $name; Issuer = $issuer; MfaBehavior = $mfa; SigningCertificateNotAfter = $notAfter; Note = $certText })
        }
    }
    $partial = if ($status -eq 'Failed' -and (Test-TPGraphScopeMissing -Scope 'Domain-InternalFederation.Read.All')) {
        ' ' + (Get-TPConsentMissingDetail -Scope 'Domain-InternalFederation.Read.All')
    } elseif ($status -ne 'Collected') { ' The federation configuration of at least one domain was not read, so this list is incomplete.' } else { '' }
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Remediation $ctrl.Remediation `
        -Detail "Advisory, manual review required: $($fed.Count) federated domain(s). Confirm each is expected, its issuer is your identity provider and its signing certificate is current: $($lines -join '; ').$partial" `
        -CurrentValue "Federated domains: $($fed.Count)" -AffectedObjects @($affected)
}
