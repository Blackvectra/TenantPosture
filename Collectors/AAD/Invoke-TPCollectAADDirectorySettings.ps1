#Requires -Version 7.6
#
# Invoke-TPCollectAADDirectorySettings.ps1
# Dependencies: Invoke-TPGraphRequest, Get-TPGraphAllPages, Get-TPObjectField,
#               ConvertTo-TPTriStateBool, Set-TPRawData, Register-TPException, Register-TPCoverage
#
# Purpose:  Reads the Entra ID group-creation and device-registration settings
#           the CIS Microsoft 365 Foundations v7.0.0 5.1.3.x and 5.1.4.x
#           recommendations audit, for the AAD-16.x controls, and the
#           Group.Unified naming policy values (PrefixSuffixNamingRequirement,
#           CustomBlockedWordsList) the group hygiene view shows.
#           It also reads, as evidence and for CIS 1.3.4 and 1.3.5, the
#           Microsoft 365 admin center org settings for user-owned apps and
#           services and for Microsoft Forms (beta /admin/appsAndServices and
#           /admin/forms), and counts the Windows LAPS passwords and BitLocker
#           recovery keys backed up to Entra ID (metadata only: never a
#           password, a key, a device name or a device ID).
# Sets:     AAD-DirectorySettings (Data.AuthorizationPolicy, Data.GroupUnified,
#           Data.DeviceRegistration, Data.AppsAndServices, Data.Forms,
#           Data.LapsBackups, Data.BitLockerKeys, Data.SectionStatus)
# Consumes: nothing
# Scopes:   Policy.Read.All (authorizationPolicy; deviceRegistrationPolicy lists
#           it as a higher-privileged delegated permission), Directory.Read.All
#           (groupSettings), OrgSettings-AppsAndServices.Read.All,
#           OrgSettings-Forms.Read.All, DeviceLocalCredential.ReadBasic.All
#           and BitlockerKey.ReadBasic.All (each the least-privileged
#           permission Learn lists for its read; ReadBasic returns no
#           credential). The org-settings reads are available in the Global
#           service only.
#           The signed-in account needs a role Microsoft lists for the device
#           registration policy read (Global Reader among them).
#
# Each read is its own section with its own try/catch and SectionStatus, so one
# refused read leaves the others standing and an evaluator never reads a failed
# section as a setting. A property the API did not return is stored as $null,
# never as a default: the evaluators report it not assessed.
#
# Graph references:
#   https://learn.microsoft.com/graph/api/resources/defaultuserrolepermissions
#   https://learn.microsoft.com/graph/group-directory-settings  (Group.Unified)
#   https://learn.microsoft.com/graph/api/deviceregistrationpolicy-get
#   https://learn.microsoft.com/graph/api/adminappsandservices-get?view=graph-rest-beta
#   https://learn.microsoft.com/graph/api/adminforms-get?view=graph-rest-beta
#   https://learn.microsoft.com/graph/api/directory-list-devicelocalcredentials
#   https://learn.microsoft.com/graph/api/bitlocker-list-recoverykeys

function Invoke-TPCollectAADDirectorySettings {
    [CmdletBinding()] param()

    $result = @{
        CollectorId = 'AAD-DirectorySettings'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success     = $false
        Data        = [ordered]@{
            AuthorizationPolicy = $null
            GroupUnified        = $null
            DeviceRegistration  = $null
            AppsAndServices     = $null
            Forms               = $null
            LapsBackups         = $null
            BitLockerKeys       = $null
            SectionStatus       = [ordered]@{
                AuthorizationPolicy      = 'NotRun'
                GroupSettings            = 'NotRun'
                DeviceRegistrationPolicy = 'NotRun'
                AppsAndServices          = 'NotRun'
                Forms                    = 'NotRun'
                LapsBackups              = 'NotRun'
                BitLockerKeys            = 'NotRun'
            }
            SectionErrors       = [ordered]@{}
        }
    }

    # ── Authorization policy: who may create security groups (CIS 5.1.3.1) and
    # whether device owners may read their own BitLocker keys (CIS 5.1.4.6).
    try {
        $pol  = Invoke-TPGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' -ErrorAction Stop
        $durp = Get-TPObjectField -Item $pol -Key 'defaultUserRolePermissions' -Default $null
        $result.Data.AuthorizationPolicy = [ordered]@{
            DefaultUserRolePermissionsReturned       = ($null -ne $durp)
            AllowedToCreateSecurityGroups            = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $durp -Key 'allowedToCreateSecurityGroups' -Default $null))
            AllowedToReadBitlockerKeysForOwnedDevice = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $durp -Key 'allowedToReadBitlockerKeysForOwnedDevice' -Default $null))
        }
        $result.Data.SectionStatus.AuthorizationPolicy = 'Collected'
    } catch {
        $result.Data.SectionStatus.AuthorizationPolicy = 'Failed'
        $result.Data.SectionErrors.AuthorizationPolicy = $_.Exception.Message
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-DirectorySettings-AuthorizationPolicy' -Message $_.Exception.Message
        }
    }

    # ── Group.Unified directory setting: EnableGroupCreation (CIS 5.1.3.4).
    # Microsoft: a tenant starts with no setting objects and the template
    # defaults apply (EnableGroupCreation True), so a completed read with no
    # Group.Unified object is a known value, recorded as Present = $false.
    try {
        $GROUP_UNIFIED_TEMPLATE_ID = '62375ab9-6b52-47ed-826b-58e47e0e304b'
        $rows    = @(Get-TPGraphAllPages -Uri 'https://graph.microsoft.com/v1.0/groupSettings')
        $unified = @($rows | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'templateId' -Default '') -eq $GROUP_UNIFIED_TEMPLATE_ID }) | Select-Object -First 1
        # The naming policy values (PrefixSuffixNamingRequirement,
        # CustomBlockedWordsList; group hygiene view) are strings kept as
        # returned, and $null with *Returned = $false when the setting object
        # does not carry them: not read, never "no policy".
        if ($null -eq $unified) {
            $result.Data.GroupUnified = [ordered]@{
                Present = $false; EnableGroupCreation = $null; EnableGroupCreationReturned = $false; GroupCreationAllowedGroupId = ''
                PrefixSuffixNamingRequirement = $null; PrefixSuffixNamingRequirementReturned = $false
                CustomBlockedWordsList = $null; CustomBlockedWordsListReturned = $false
            }
        } else {
            $values = @{}
            foreach ($v in @(Get-TPObjectField -Item $unified -Key 'values' -Default @())) {
                $n = [string](Get-TPObjectField -Item $v -Key 'name' -Default '')
                if ($n) { $values[$n] = Get-TPObjectField -Item $v -Key 'value' -Default $null }
            }
            $prefixReturned = ($values.ContainsKey('PrefixSuffixNamingRequirement') -and $null -ne $values['PrefixSuffixNamingRequirement'])
            $blockedReturned = ($values.ContainsKey('CustomBlockedWordsList') -and $null -ne $values['CustomBlockedWordsList'])
            $result.Data.GroupUnified = [ordered]@{
                Present                     = $true
                EnableGroupCreationReturned = $values.ContainsKey('EnableGroupCreation')
                EnableGroupCreation         = (ConvertTo-TPTriStateBool $values['EnableGroupCreation'])
                GroupCreationAllowedGroupId = [string]($values['GroupCreationAllowedGroupId'] ?? '')
                PrefixSuffixNamingRequirementReturned = $prefixReturned
                PrefixSuffixNamingRequirement         = $(if ($prefixReturned) { [string]$values['PrefixSuffixNamingRequirement'] } else { $null })
                CustomBlockedWordsListReturned        = $blockedReturned
                CustomBlockedWordsList                = $(if ($blockedReturned) { [string]$values['CustomBlockedWordsList'] } else { $null })
            }
        }
        $result.Data.SectionStatus.GroupSettings = 'Collected'
    } catch {
        $result.Data.SectionStatus.GroupSettings = 'Failed'
        $result.Data.SectionErrors.GroupSettings = $_.Exception.Message
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-DirectorySettings-GroupSettings' -Message $_.Exception.Message
        }
    }

    # ── Device registration policy (CIS 5.1.4.1 to 5.1.4.5). The membership
    # objects are stored as Microsoft's own @odata.type, never as a verdict.
    try {
        $drp  = Invoke-TPGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/policies/deviceRegistrationPolicy' -ErrorAction Stop
        $join = Get-TPObjectField -Item $drp -Key 'azureADJoin' -Default $null
        $atj  = Get-TPObjectField -Item $join -Key 'allowedToJoin' -Default $null
        $la   = Get-TPObjectField -Item $join -Key 'localAdmins' -Default $null
        $ru   = Get-TPObjectField -Item $la -Key 'registeringUsers' -Default $null
        $laps = Get-TPObjectField -Item $drp -Key 'localAdminPassword' -Default $null

        $membership = {
            param($m)
            if ($null -eq $m) { return $null }
            [ordered]@{
                Type       = [string](Get-TPObjectField -Item $m -Key '@odata.type' -Default '')
                UserCount  = @(Get-TPObjectField -Item $m -Key 'users' -Default @() | Where-Object { $_ }).Count
                GroupCount = @(Get-TPObjectField -Item $m -Key 'groups' -Default @() | Where-Object { $_ }).Count
            }
        }
        # userDeviceQuota is an Int32. A JSON number arrives as Int32 or Int64;
        # anything that is not a whole, non-negative number is not read.
        $q = Get-TPObjectField -Item $drp -Key 'userDeviceQuota' -Default $null
        $quota = $null
        if (($q -is [int] -or $q -is [long]) -and $q -ge 0 -and $q -le [int]::MaxValue) { $quota = [int]$q }
        elseif ($q -is [string] -and $q -cmatch '\A[0-9]{1,9}\z') { $quota = [int]::Parse($q, [cultureinfo]::InvariantCulture) }

        $result.Data.DeviceRegistration = [ordered]@{
            AllowedToJoin         = (& $membership $atj)
            UserDeviceQuota       = $quota
            EnableGlobalAdmins    = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $la -Key 'enableGlobalAdmins' -Default $null))
            RegisteringUsers      = (& $membership $ru)
            LocalAdminPasswordEnabled = (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $laps -Key 'isEnabled' -Default $null))
            # 'required' / 'notRequired' / 'unknownFutureValue'; '' when not
            # returned. "Require MFA to register or join devices" (the CA
            # checklist's MT.1061 row: it conflicts with a CA policy on the
            # register-device user action).
            MultiFactorAuthConfiguration = [string](Get-TPObjectField -Item $drp -Key 'multiFactorAuthConfiguration' -Default '')
        }
        $result.Data.SectionStatus.DeviceRegistrationPolicy = 'Collected'
    } catch {
        $result.Data.SectionStatus.DeviceRegistrationPolicy = 'Failed'
        $result.Data.SectionErrors.DeviceRegistrationPolicy = $_.Exception.Message
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-DirectorySettings-DeviceRegistrationPolicy' -Message $_.Exception.Message
        }
    }

    # ── Org settings (beta). Learn's example response wraps the object in a
    # "value" property; the object itself is read when it is not wrapped, so
    # either shape parses. A setting the response did not carry is $null.
    $orgSettings = {
        param($resp)
        $obj = Get-TPObjectField -Item $resp -Key 'value' -Default $null
        if ($null -eq $obj -or $obj -is [string] -or $null -eq (Get-TPObjectField -Item $obj -Key 'settings' -Default $null)) { $obj = $resp }
        Get-TPObjectField -Item $obj -Key 'settings' -Default $null
    }
    $orgReads = @(
        @{ Section = 'AppsAndServices'; Uri = 'https://graph.microsoft.com/beta/admin/appsAndServices'
           Keys = @('isOfficeStoreEnabled', 'isAppAndServicesTrialEnabled') }
        @{ Section = 'Forms'; Uri = 'https://graph.microsoft.com/beta/admin/forms'
           Keys = @('isInOrgFormsPhishingScanEnabled', 'isExternalSendFormEnabled', 'isExternalShareCollaborationEnabled',
                    'isExternalShareResultEnabled', 'isExternalShareTemplateEnabled', 'isRecordIdentityByDefaultEnabled', 'isBingImageSearchEnabled') }
    )
    foreach ($r in $orgReads) {
        try {
            $settings = & $orgSettings (Invoke-TPGraphRequest -Method GET -Uri $r.Uri -ErrorAction Stop)
            $row = [ordered]@{ SettingsReturned = ($null -ne $settings) }
            foreach ($k in $r.Keys) { $row[$k] = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $settings -Key $k -Default $null) }
            $result.Data[$r.Section] = $row
            $result.Data.SectionStatus[$r.Section] = 'Collected'
        } catch {
            $result.Data.SectionStatus[$r.Section] = 'Failed'
            $result.Data.SectionErrors[$r.Section] = $_.Exception.Message
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source "AAD-DirectorySettings-$($r.Section)" -Message $_.Exception.Message
            }
        }
    }

    # ── Backups in Entra ID: how many devices have a Windows LAPS password and
    # how many have a BitLocker recovery key stored. Counts and dates only;
    # the list reads return no credential (ReadBasic) and nothing per device
    # is kept. A paged read that stops at the cap throws and is Failed: a
    # partial count is never reported.
    try {
        $rows = @(Get-TPGraphAllPages -Uri 'https://graph.microsoft.com/v1.0/directory/deviceLocalCredentials?$select=id,lastBackupDateTime' -MaxPages 500)
        $dates = @($rows | ForEach-Object { Get-TPObjectField -Item $_ -Key 'lastBackupDateTime' -Default $null } | Where-Object { $_ } |
            ForEach-Object { ConvertTo-TPUtcDateTime $_ } | Where-Object { $_ })
        $result.Data.LapsBackups = [ordered]@{
            DeviceCount      = $rows.Count
            OldestBackupUtc  = $(if ($dates.Count) { ($dates | Measure-Object -Minimum).Minimum.ToString('o') } else { $null })
            NewestBackupUtc  = $(if ($dates.Count) { ($dates | Measure-Object -Maximum).Maximum.ToString('o') } else { $null })
        }
        $result.Data.SectionStatus.LapsBackups = 'Collected'
    } catch {
        $result.Data.SectionStatus.LapsBackups = 'Failed'
        $result.Data.SectionErrors.LapsBackups = $_.Exception.Message
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-DirectorySettings-LapsBackups' -Message $_.Exception.Message
        }
    }
    try {
        $rows = @(Get-TPGraphAllPages -Uri 'https://graph.microsoft.com/v1.0/informationProtection/bitlocker/recoveryKeys' -MaxPages 500)
        $devices = @($rows | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'deviceId' -Default '') } | Where-Object { $_ } | Sort-Object -Unique)
        $result.Data.BitLockerKeys = [ordered]@{
            KeyCount    = $rows.Count
            DeviceCount = $devices.Count
        }
        $result.Data.SectionStatus.BitLockerKeys = 'Collected'
    } catch {
        $result.Data.SectionStatus.BitLockerKeys = 'Failed'
        $result.Data.SectionErrors.BitLockerKeys = $_.Exception.Message
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-DirectorySettings-BitLockerKeys' -Message $_.Exception.Message
        }
    }

    $result.Success = $true

    if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
        Set-TPRawData -Key 'AAD-DirectorySettings' -Data $result
    }
    if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
        $statuses = @($result.Data.SectionStatus.Values)
        $failed   = @($statuses | Where-Object { $_ -ne 'Collected' }).Count
        $status   = if ($failed -eq $statuses.Count) { 'Failed' } elseif ($failed -gt 0) { 'Partial' } else { 'Collected' }
        $note     = if ($failed -gt 0) { "$failed of $($statuses.Count) directory setting reads did not complete; see Exceptions" } else { 'Group creation and device registration settings read' }
        Register-TPCoverage -Family 'AAD-DirectorySettings' -Status $status -Note $note
    }
    return $result
}
