#Requires -Version 7.0
#
# Invoke-TPCollectIntuneEndpointSecurity.ps1
# Collects Intune Endpoint Security policies (LAPS, ASR, Firewall, EDR, Antivirus),
# with the setting values of assigned ASR, Antivirus, Firewall and LAPS policies, the
# package type (Onboard, Auto from connector, Offboard) of assigned EDR policies, the
# Policy CSP Update values of assigned general Settings Catalog policies for Windows
# (INT-2.5), the Office settings of assigned Settings Catalog policies (INT-2.6),
# which assigned Administrative Templates policies hold Office settings, and the Use Windows
# Hello For Business value of assigned Windows Account protection, Settings Catalog and
# security baseline policies with whom each is assigned to (INT-4.2, WindowsHelloSettingPolicies).
#
# READ-ONLY: GET-only Graph calls. Does not create, modify, or remove configuration.
#
# Returns: structured hashtable under key 'Intune-EndpointSecurity' via Set-TPRawData.
# Reads:   Graph beta deviceManagement/configurationPolicies (with $expand=assignments) and
#          /{id}/settings (the INT-4.2 read of an Account protection policy's settings checks
#          the id is a GUID first), deviceManagement/intents and deviceManagement/groupPolicyConfigurations (and
#          /{id}/definitionValues). Scope: DeviceManagementConfiguration.Read.All (already requested).
#          Throttling (429 with Retry-After) is retried by the Microsoft Graph PowerShell SDK's
#          retry handler; a failed read is recorded without the response body.
#
# NIST SP 800-53: CM-7 (least functionality), SI-3 (malicious code protection),
#                 SI-4 (system monitoring), SC-7 (boundary protection),
#                 IA-5 (authenticator management — for LAPS local admin)
# MITRE ATT&CK:   T1078.003 (Local Accounts), T1059 (Command and Scripting Interpreter),
#                 T1190 (Exploit Public-Facing App), T1190
#

# Bucket for an endpoint security policy, from its template name first
# (templateReference.templateDisplayName), then the policy name for policies
# with no template reference. $null for anything that is not one of the five
# policy kinds the controls score.
function Get-TPIntuneEndpointBucket {
    [CmdletBinding()]
    param([string] $TemplateName, [string] $Family, [string] $PolicyName)
    if ($TemplateName) {
        if ($TemplateName -match 'LAPS|Local admin password')                   { return 'LAPS' }
        if ($TemplateName -match '^Attack Surface Reduction Rules|ASR Rules')   { return 'ASR' }
        if ($TemplateName -match 'Firewall' -and $TemplateName -notmatch 'Rules') { return 'Firewall' }
        if ($TemplateName -match 'Endpoint Detection')                          { return 'EDR' }
        if ($TemplateName -match '^(Microsoft )?Defender Antivirus$|^Microsoft Defender Antivirus$|^Antivirus$') { return 'Antivirus' }
        return $null
    }
    if ($Family -eq 'endpointSecurityEndpointDetectionAndResponse') { return 'EDR' }
    if ($PolicyName -match 'LAPS|Local admin password')                         { return 'LAPS' }
    if ($PolicyName -match 'Attack Surface Reduction|\bASR\b')                { return 'ASR' }
    if ($PolicyName -match 'Firewall' -and $PolicyName -notmatch 'Rules')       { return 'Firewall' }
    if ($PolicyName -match 'Endpoint Detection|\bEDR\b')                      { return 'EDR' }
    if ($PolicyName -match 'Antivirus' -and $PolicyName -notmatch 'exclusion')  { return 'Antivirus' }
    return $null
}

# Get-TPExpandedAssignmentState (Collectors/Intune/Invoke-TPCollectIntuneDeviceCompliance.ps1)
# tells an unassigned policy ("assignments": []) from one whose assignments were not returned.

# The Microsoft Defender for Endpoint client configuration package type of an EDR policy, for
# INT-2.1: 'AutoFromConnector', 'Onboard' or 'Offboard' (Learn, "Configure Microsoft Defender
# for Endpoint with Intune and onboard devices"; an Offboard package "disables the Defender for
# Endpoint sensor", Learn "Deploy endpoint detection and response policy"). Learn publishes no
# settingDefinitionId for it, so it is matched as LAPS and the Firewall are: on the lower-cased
# WindowsAdvancedThreatProtection CSP names in the definition and choice value ids (the CSP's
# Onboarding and Offboarding nodes). '' when the settings name neither, or name an offboarding
# and an onboarding package together: not determined, never credited. Only ids are read; the
# onboarding and offboarding blobs (simple setting values) are never walked or kept.
function Get-TPEdrPackageType {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Settings)
    $ids = [System.Collections.Generic.List[string]]::new()
    $walk = $null
    $walk = {
        param($Node)
        if ($null -eq $Node -or $Node -is [string]) { return }
        if ($Node -is [System.Collections.IDictionary] -or $Node -is [pscustomobject]) {
            $defId = ([string](Get-TPObjectField -Item $Node -Key 'settingDefinitionId' -Default '')).ToLowerInvariant()
            if ($defId) { $ids.Add($defId) }
            $choice = Get-TPObjectField -Item $Node -Key 'choiceSettingValue' -Default $null
            if ($null -ne $choice) {
                $v = ([string](Get-TPObjectField -Item $choice -Key 'value' -Default '')).ToLowerInvariant()
                if ($v) { $ids.Add($v) }
            }
            $keys = if ($Node -is [System.Collections.IDictionary]) { @($Node.Keys) } else { @($Node.PSObject.Properties.Name) }
            foreach ($k in $keys) {
                if ($k -eq 'simpleSettingValue') { continue }
                & $walk (Get-TPObjectField -Item $Node -Key $k -Default $null)
            }
        } elseif ($Node -is [System.Collections.IEnumerable]) {
            foreach ($child in $Node) { & $walk $child }
        }
    }
    & $walk $Settings
    $atp  = @($ids | Where-Object { $_ -match 'windowsadvancedthreatprotection' })
    $off  = @($atp | Where-Object { $_ -match 'offboard' }).Count -gt 0
    $auto = @($atp | Where-Object { $_ -match 'autofromconnector|onboarding_fromconnector' }).Count -gt 0
    $on   = @($atp | Where-Object { $_ -match '_onboard(ing)?$' }).Count -gt 0
    if ($off -and ($auto -or $on)) { return '' }
    if ($off)  { return 'Offboard' }
    if ($auto) { return 'AutoFromConnector' }
    if ($on)   { return 'Onboard' }
    return ''
}

# The Use Windows Hello For Business value (PassportForWork CSP, Policies/UsePassportForWork,
# device or user scope) a Settings Catalog payload sets, for INT-4.2. Microsoft publishes no
# settingDefinitionId for it on Learn, so it is matched as the repository matches LAPS and the
# Firewall: by the lower-cased CSP path at the end of the definition id
# (^(device|user)_vendor_msft_passportforwork_..._policies_usepassportforwork, the {tenantid}
# segment in between), with the choice value ending _true (on) or _false (off).
# Value: 'On' / 'Off' when every value it sets agrees; 'NotSet' when a fully read payload sets
# none; otherwise 'Unread', with the reason: the read failed, stopped at its page cap or did not
# run, a value is neither _true nor _false, or the device and user values disagree (Learn: user
# policy takes precedence over device policy, so the result is not the policy's to state).
function Get-TPWindowsHelloSettingValue {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] $Settings, [string] $Status = 'Read')
    $reasons = @{ Failed = 'SettingsReadFailed'; Partial = 'SettingsIncomplete'; InvalidId = 'InvalidPolicyId'; NotRun = 'SettingsNotRead' }
    if ($Status -ne 'Read') {
        $why = if ($reasons.ContainsKey($Status)) { $reasons[$Status] } else { 'SettingsNotRead' }
        return [ordered]@{ Value = 'Unread'; Reason = $why }
    }
    $vals = Get-TPAvSettingValues -Settings $Settings
    $states = @(foreach ($k in @($vals.Keys)) {
        if ([string]$k -notmatch '^(device|user)_vendor_msft_passportforwork_(.*_)?policies_usepassportforwork$') { continue }
        $v = [string]$vals[$k]
        if ($v -match '_true$') { 'On' } elseif ($v -match '_false$') { 'Off' } else { 'Unrecognized' }
    })
    if ($states.Count -eq 0) { return [ordered]@{ Value = 'NotSet'; Reason = '' } }
    if ($states -contains 'Unrecognized') { return [ordered]@{ Value = 'Unread'; Reason = 'UnrecognizedValue' } }
    $distinct = @($states | Select-Object -Unique)
    if ($distinct.Count -gt 1) { return [ordered]@{ Value = 'Unread'; Reason = 'DeviceAndUserDiffer' } }
    return [ordered]@{ Value = [string]$distinct[0]; Reason = '' }
}

function Invoke-TPCollectIntuneEndpointSecurity {
    [CmdletBinding()] param()
    $result = @{
        CollectorId = 'Intune-EndpointSecurity'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success = $false
        Data    = @{
            LAPSPolicies              = @()
            ASRPolicies               = @()
            FirewallPolicies          = @()
            EndpointDetectionPolicies = @()
            AntivirusPolicies         = @()
            # Aggregate union with TemplateType field — used by legacy INT-1.5 evaluator
            EndpointSecurityPolicies  = @()
            # Assigned general Settings Catalog policies (no endpoint-security template) for
            # Windows that set a Policy CSP Update node, with every Update value they set,
            # or whose settings could not be read (SettingsStatus Failed). INT-2.5 reads
            # Manage preview builds here: an update ring has no such setting.
            UpdateSettingsPolicies    = @()
            # INT-2.6: assigned Settings Catalog policies that configure Office (or whose
            # settings could not be read), and assigned Administrative Templates policies
            # that hold Office settings (or whose settings could not be read).
            OfficePolicies            = @()
            AdminTemplatePolicies     = @()
            # INT-4.2: the assigned Windows policies that set Use Windows Hello For Business
            # (Account protection, general Settings Catalog and security baseline policies), or
            # whose value could not be read. Per policy only its id, name, the value (On, Off or
            # Unread, with the reason) and whom its assignments reach (counts, no group id).
            WindowsHelloSettingPolicies = @()
            # How many such policies had their settings read in full (whether or not they set it).
            WindowsHelloPoliciesRead  = 0
        }
    }


    # Empty is not clean: every section below initializes to @(), so an empty
    # list cannot be told apart from a query that failed. Both the settings-catalog and the legacy intents endpoint feed the same sections.
    # A section is only 'Failed' when EVERY query feeding it failed —
    # one surviving feeder still yields real data.
    $cfgFailed = $false
    $cfgTruncated = $false
    $intentFailed = $false

    try {
        # ── Unified settings-catalog endpoint security policies ──────────────
        # configurationPolicies is the modern surface; templateReference.templateFamily
        # tags the policy type. Beta is used because templateReference is more reliable
        # there for endpoint-security families.
        try {
            $uri  = 'https://graph.microsoft.com/beta/deviceManagement/configurationPolicies?$select=id,name,description,platforms,templateReference,createdDateTime,lastModifiedDateTime&$expand=assignments'
            $next = $uri
            $all  = @()
            # Pagination cap (v4.6.3 P2): see Intune-DeviceCompliance / AADRoles.
            $maxPages  = 200
            $pageCount = 0
            while ($next -and $pageCount -lt $maxPages) {
                $page = Invoke-TPGraphRequest -Method GET -Uri $next -ErrorAction Stop
                if ($page.value) { $all += $page.value }
                $next = $page['@odata.nextLink']
                $pageCount++
            }
            if ($pageCount -ge $maxPages -and $next) {
                $cfgTruncated = $true
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Intune-EndpointSecurity' `
                        -Message "Pagination cap reached ($maxPages pages); configuration policy list may be truncated."
                }
            }

            foreach ($p in $all) {
                # templateReference is a $select'd field that can still come
                # back entirely absent (legacy migrated policies) — a bare
                # $p.templateReference read (even just to test truthiness)
                # throws under StrictMode when the key itself is missing.
                $tplRef    = Get-TPNestedProperty -Object $p -Path 'templateReference' -Default $null
                $tplFamily = if ($tplRef) { [string](Get-TPNestedProperty -Object $tplRef -Path 'templateFamily' -Default '') } else { $null }
                $tplName   = if ($tplRef) { [string](Get-TPNestedProperty -Object $tplRef -Path 'templateDisplayName' -Default '') } else { '' }
                $name    = [string](Get-TPObjectField -Item $p -Key 'name' -Default '')

                # A template FAMILY holds several templates: account protection
                # is LAPS, Account protection (Credential Guard, WHfB) and more;
                # attack surface reduction is ASR Rules, Device Control, App
                # Control, Exploit Protection and Web Protection; antivirus
                # includes exclusions and the Security Experience. Bucketing by
                # family counted a USB-block policy as ASR rules and Credential
                # Guard as LAPS, so the specific template name decides.
                $bucket = Get-TPIntuneEndpointBucket -TemplateName $tplName -Family $tplFamily -PolicyName $name
                # The settings this iteration read, for INT-4.2 to reuse (no second read of a policy).
                $catalogSettings = $null
                $catalogStatus   = 'NotRun'

                $entry = @{
                    Id                  = (Get-TPObjectField -Item $p -Key 'id' -Default $null)
                    DisplayName         = $name
                    Description         = [string](Get-TPObjectField -Item $p -Key 'description' -Default '')
                    Platforms           = [string](Get-TPObjectField -Item $p -Key 'platforms' -Default '')
                    TemplateFamily      = $tplFamily
                    TemplateDisplayName = $tplName
                    TemplateType        = $bucket
                    Source              = 'configurationPolicies'
                    IsAssigned          = (Get-TPExpandedAssignmentState -Item $p)
                    CreatedDateTime     = (Get-TPObjectField -Item $p -Key 'createdDateTime' -Default $null)
                    LastModifiedDateTime= (Get-TPObjectField -Item $p -Key 'lastModifiedDateTime' -Default $null)
                }

                # For an assigned ASR policy, read the rules it configures and each rule's
                # mode: a policy existing does not show Block mode. A failed read is recorded
                # on the entry, never guessed. Firewall (INT-2.3: each network profile turned
                # on) and Windows LAPS (INT-4.1: where the password is backed up) are judged
                # from their settings the same way, so their values are stored too. For an EDR
                # policy (INT-2.1) only its package type is kept, never the settings: they
                # carry the onboarding or offboarding blob.
                if ($bucket -in @('ASR','Antivirus','Firewall','LAPS','EDR') -and $entry.IsAssigned -ne $false -and $entry.Id) {
                    try {
                        $sUri = "https://graph.microsoft.com/beta/deviceManagement/configurationPolicies/$($entry.Id)/settings"
                        $sAll = @(); $sPages = 0
                        while ($sUri -and $sPages -lt 20) {
                            $sPage = Invoke-TPGraphRequest -Method GET -Uri $sUri -ErrorAction Stop
                            if ($sPage.value) { $sAll += $sPage.value }
                            $sUri = $sPage['@odata.nextLink']
                            $sPages++
                        }
                        $sStatus = $(if ($sUri) { 'Partial' } else { 'Read' })
                        $catalogSettings = $sAll; $catalogStatus = $sStatus
                        if ($bucket -eq 'ASR') {
                            $entry.AsrRuleModes = Get-TPAsrRuleModes -Settings $sAll
                            $entry.AsrSettingsStatus = $sStatus
                        } elseif ($bucket -in @('Firewall','LAPS')) {
                            # Every value the policy sets, keyed by setting definition id.
                            $entry.SettingValues  = Get-TPAvSettingValues -Settings $sAll
                            $entry.SettingsStatus = $sStatus
                        } elseif ($bucket -eq 'EDR') {
                            $entry.EdrPackageType    = Get-TPEdrPackageType -Settings $sAll
                            $entry.EdrSettingsStatus = $sStatus
                        } else {
                            $entry.AvSettings = Get-TPAvSettings -Settings $sAll
                            # Every value the policy sets, so INT-1.5 can judge the approved
                            # configuration standard from the stored policy (Get-TPAvBaselineRows).
                            $entry.AvSettingValues = Get-TPAvSettingValues -Settings $sAll
                            $entry.AvSettingsStatus = $sStatus
                        }
                    } catch {
                        $catalogStatus = 'Failed'
                        if ($bucket -eq 'ASR') { $entry.AsrSettingsStatus = 'Failed' }
                        elseif ($bucket -in @('Firewall','LAPS')) { $entry.SettingsStatus = 'Failed' }
                        elseif ($bucket -eq 'EDR') { $entry.EdrSettingsStatus = 'Failed' }
                        else { $entry.AvSettingsStatus = 'Failed' }
                        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                            Register-TPException -Source "Intune-EndpointSecurity-${bucket}Settings" -Message $_.Exception.Message
                        }
                    }
                }

                # One settings read serves two checks on an assigned Windows policy that has no
                # endpoint-security bucket (same scope, DeviceManagementConfiguration.Read.All):
                #  - INT-2.5: a general Settings Catalog policy (template family none) that sets a
                #    Policy CSP Update node (./Device/Vendor/MSFT/Policy/Config/Update/*, definition
                #    ids containing "_policy_config_update_"); an update ring has no Manage preview
                #    builds setting. Kept only when it sets one, or when the read failed or stopped
                #    at the page cap, because it may set one.
                #  - INT-2.6: Office macro and active-content settings live in Settings Catalog
                #    policies (and the Microsoft 365 Apps security baseline). The definitions are
                #    expanded so each Office setting and option is named; only the Office settings
                #    are kept. A failed or capped read is recorded: such a policy may configure
                #    Office, so its settings are not established, never assumed absent.
                $updateCandidate = (-not $bucket -and $tplFamily -in @($null, '', 'none') -and $entry.IsAssigned -ne $false -and $entry.Id -and
                    ($entry.Platforms -eq '' -or $entry.Platforms -match 'windows'))
                $officeFamily = [string]$tplFamily -in @('', 'none', 'baseline')
                $winPlatform  = (-not $entry.Platforms) -or ($entry.Platforms -match 'windows10')
                $officeCandidate = (-not $bucket -and $officeFamily -and $winPlatform -and $entry.IsAssigned -ne $false -and $entry.Id)
                if ($updateCandidate -or $officeCandidate) {
                    $sAll = @(); $sStatus = 'Read'
                    try {
                        $sUri = "https://graph.microsoft.com/beta/deviceManagement/configurationPolicies/$($entry.Id)/settings?`$expand=settingDefinitions"
                        $sPages = 0
                        while ($sUri -and $sPages -lt 20) {
                            $sPage = Invoke-TPGraphRequest -Method GET -Uri $sUri -ErrorAction Stop
                            if ($sPage.value) { $sAll += $sPage.value }
                            $sUri = $sPage['@odata.nextLink']
                            $sPages++
                        }
                        if ($sUri) { $sStatus = 'Partial' }
                    } catch {
                        $sStatus = 'Failed'
                        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                            Register-TPException -Source 'Intune-EndpointSecurity-PolicySettings' -Message $_.Exception.Message
                        }
                    }
                    $catalogSettings = $sAll; $catalogStatus = $sStatus
                    if ($updateCandidate) {
                        if ($sStatus -eq 'Failed') {
                            $result.Data.UpdateSettingsPolicies += @{
                                Id = $entry.Id; DisplayName = $entry.DisplayName; Platforms = $entry.Platforms; IsAssigned = $entry.IsAssigned
                                SettingValues = $null; SettingsStatus = 'Failed'
                            }
                        } else {
                            $vals = Get-TPAvSettingValues -Settings $sAll
                            $upd = [ordered]@{}
                            foreach ($k in @($vals.Keys)) { if ([string]$k -match '_policy_config_update_') { $upd[$k] = $vals[$k] } }
                            if ($upd.Count -gt 0 -or $sStatus -eq 'Partial') {
                                $result.Data.UpdateSettingsPolicies += @{
                                    Id = $entry.Id; DisplayName = $entry.DisplayName; Platforms = $entry.Platforms; IsAssigned = $entry.IsAssigned
                                    SettingValues = $upd; SettingsStatus = $sStatus
                                }
                            }
                        }
                    }
                    if ($officeCandidate) {
                        $officeEntry = [ordered]@{
                            Id = $entry.Id; DisplayName = $name; IsAssigned = $entry.IsAssigned
                            TemplateFamily = $tplFamily; TemplateDisplayName = $tplName
                            OfficeSettingsStatus = $sStatus; OfficeSettingValues = $null; OfficeSettingLabels = $null
                        }
                        if ($sStatus -ne 'Failed') {
                            $cap = Get-TPOfficeSettingCapture -Settings $sAll
                            $officeEntry.OfficeSettingValues = $cap.Values
                            $officeEntry.OfficeSettingLabels = $cap.Labels
                        }
                        $officeValues = $officeEntry.OfficeSettingValues
                        if ($officeEntry.OfficeSettingsStatus -ne 'Read' -or ($null -ne $officeValues -and $officeValues.Count -gt 0)) {
                            $result.Data.OfficePolicies += $officeEntry
                        }
                    }
                }

                # INT-4.2: Use Windows Hello For Business (PassportForWork CSP). Only the assigned
                # Windows policies that can carry it: the Account protection family (not its
                # Windows LAPS template), and the general Settings Catalog and security baseline
                # policies whose settings the reads above already fetched (no second read). An
                # Account protection policy is not read above, so its settings are read here,
                # without $expand (the setting resource carries only id and settingInstance),
                # after its id is checked to be a GUID. A policy no read reached is Unread.
                $whfbWindows = (-not $entry.Platforms) -or ($entry.Platforms -match 'windows')
                $whfbAccountProtection = ($tplFamily -eq 'endpointSecurityAccountProtection' -and $bucket -ne 'LAPS')
                $whfbGeneral = ([string]$tplFamily -in @('', 'none', 'baseline') -and (-not $bucket -or -not $tplName))
                if ($whfbWindows -and $entry.IsAssigned -ne $false -and $entry.Id -and ($whfbAccountProtection -or $whfbGeneral)) {
                    if ($whfbAccountProtection -and $catalogStatus -eq 'NotRun') {
                        $policyGuid = [guid]::Empty
                        if (-not [guid]::TryParse([string]$entry.Id, [ref]$policyGuid)) {
                            $catalogStatus = 'InvalidId'
                        } else {
                            try {
                                $apRead = Get-TPGraphPagesBounded -Uri "https://graph.microsoft.com/beta/deviceManagement/configurationPolicies/$($policyGuid.ToString())/settings" -MaxPages 20
                                $catalogSettings = $apRead.Items
                                $catalogStatus = $(if ($apRead.Complete) { 'Read' } else { 'Partial' })
                            } catch {
                                $catalogStatus = 'Failed'
                                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                                    Register-TPException -Source 'Intune-EndpointSecurity-WindowsHelloSettings' `
                                        -Message "The settings of Account protection policy $($policyGuid.ToString()) could not be read ($(Format-TPGraphError -ErrorRecord $_)); its Use Windows Hello For Business value is not read."
                                }
                            }
                        }
                    }
                    $whfb = Get-TPWindowsHelloSettingValue -Settings $catalogSettings -Status $catalogStatus
                    if ($catalogStatus -eq 'Read') { $result.Data.WindowsHelloPoliciesRead++ }
                    if ($whfb.Value -ne 'NotSet') {
                        $result.Data.WindowsHelloSettingPolicies += [ordered]@{
                            Id           = $entry.Id
                            DisplayName  = $name
                            WhfbValue    = $whfb.Value
                            UnreadReason = $whfb.Reason
                            IsAssigned   = $entry.IsAssigned
                            Assignment   = (Get-TPAssignmentTargetScope -Policy $p)
                        }
                    }
                }

                $result.Data.EndpointSecurityPolicies += $entry

                switch ($bucket) {
                    'LAPS'      { $result.Data.LAPSPolicies              += $entry }
                    'ASR'       { $result.Data.ASRPolicies               += $entry }
                    'Firewall'  { $result.Data.FirewallPolicies          += $entry }
                    'EDR'       { $result.Data.EndpointDetectionPolicies += $entry }
                    'Antivirus' { $result.Data.AntivirusPolicies         += $entry }
                }
            }
        } catch {
            $cfgFailed = $true
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Intune-EndpointSecurity-ConfigPolicies' -Message $_.Exception.Message
            }
        }

        # ── Legacy intents endpoint (older endpoint-security templates) ──────
        # Tenants created before unified settings catalog may have policies only here.
        # Same bucketing logic by templateDisplayName.
        # v4.6.4 EMERGENCY FIX (Critical #3): added @odata.nextLink pagination.
        try {
            $next = 'https://graph.microsoft.com/beta/deviceManagement/intents?$select=id,displayName,description,templateId,isAssigned'
            $intentAll = @()
            $maxPages  = 200
            $pageCount = 0
            while ($next -and $pageCount -lt $maxPages) {
                $page = Invoke-TPGraphRequest -Method GET -Uri $next -ErrorAction Stop
                if ($page.value) { $intentAll += $page.value }
                $next = $page['@odata.nextLink']
                $pageCount++
            }
            if ($pageCount -ge $maxPages -and $next) {
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Intune-EndpointSecurity-Intents' `
                        -Message "Pagination cap reached ($maxPages pages); intents list may be truncated."
                }
            }
            foreach ($i in $intentAll) {
                $tplName = [string](Get-TPObjectField -Item $i -Key 'displayName' -Default '')
                $bucket = Get-TPIntuneEndpointBucket -TemplateName '' -Family '' -PolicyName $tplName

                if (-not $bucket) { continue }  # not an endpoint security intent we track

                $entry = @{
                    Id                  = (Get-TPObjectField -Item $i -Key 'id' -Default $null)
                    DisplayName         = $tplName
                    Description         = [string](Get-TPObjectField -Item $i -Key 'description' -Default '')
                    TemplateId          = [string](Get-TPObjectField -Item $i -Key 'templateId' -Default '')
                    IsAssigned          = Get-TPObjectField -Item $i -Key 'isAssigned' -Default $null
                    TemplateType        = $bucket
                    Source              = 'intents'
                }

                $result.Data.EndpointSecurityPolicies += $entry
                switch ($bucket) {
                    'LAPS'      { $result.Data.LAPSPolicies              += $entry }
                    'ASR'       { $result.Data.ASRPolicies               += $entry }
                    'Firewall'  { $result.Data.FirewallPolicies          += $entry }
                    'EDR'       { $result.Data.EndpointDetectionPolicies += $entry }
                    'Antivirus' { $result.Data.AntivirusPolicies         += $entry }
                }
            }
        } catch {
            $intentFailed = $true
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Intune-EndpointSecurity-Intents' -Message $_.Exception.Message
            }
        }

        # ── Administrative Templates (groupPolicyConfigurations) ─────────────
        # INT-2.6 does not read the VALUES of these policies; it reads which assigned ones
        # hold Office settings (each definition value's category path), because an Office
        # macro setting configured only here is not visible in the Settings Catalog read,
        # and a tenant whose Office settings live only here is therefore not assessed,
        # never a Gap. A refused assignments expand falls back to the plain list, and a
        # policy whose assignment is unknown is kept.
        $gpFailed = $false
        try {
            $gpAll = @(); $gpPages = 0; $assignRead = $true
            $next = 'https://graph.microsoft.com/beta/deviceManagement/groupPolicyConfigurations?$select=id,displayName&$expand=assignments'
            try {
                while ($next -and $gpPages -lt 50) {
                    $page = Invoke-TPGraphRequest -Method GET -Uri $next -ErrorAction Stop
                    if ($page.value) { $gpAll += $page.value }
                    $next = $page['@odata.nextLink']; $gpPages++
                }
            } catch {
                $assignRead = $false; $gpAll = @(); $gpPages = 0
                $next = 'https://graph.microsoft.com/beta/deviceManagement/groupPolicyConfigurations?$select=id,displayName'
                while ($next -and $gpPages -lt 50) {
                    $page = Invoke-TPGraphRequest -Method GET -Uri $next -ErrorAction Stop
                    if ($page.value) { $gpAll += $page.value }
                    $next = $page['@odata.nextLink']; $gpPages++
                }
            }
            if ($next) { throw "Pagination cap reached ($gpPages pages); Administrative Templates list may be truncated." }
            foreach ($g in $gpAll) {
                $gid = [string](Get-TPObjectField -Item $g -Key 'id' -Default '')
                if (-not $gid) { continue }
                $isAssigned = if (-not $assignRead) { $null } else { Get-TPExpandedAssignmentState -Item $g }
                if ($isAssigned -eq $false) { continue }
                $gEntry = [ordered]@{
                    Id = $gid; DisplayName = [string](Get-TPObjectField -Item $g -Key 'displayName' -Default '')
                    IsAssigned = $isAssigned; DefinitionsStatus = 'NotRun'; OfficeDefinitionCount = 0; OfficeSettingNames = @()
                }
                try {
                    $dUri = "https://graph.microsoft.com/beta/deviceManagement/groupPolicyConfigurations/$gid/definitionValues?`$expand=definition(`$select=id,displayName,categoryPath,classType)"
                    $dAll = @(); $dPages = 0
                    while ($dUri -and $dPages -lt 20) {
                        $dPage = Invoke-TPGraphRequest -Method GET -Uri $dUri -ErrorAction Stop
                        if ($dPage.value) { $dAll += $dPage.value }
                        $dUri = $dPage['@odata.nextLink']; $dPages++
                    }
                    $office = @(foreach ($dv in $dAll) {
                        $def = Get-TPObjectField -Item $dv -Key 'definition' -Default $null
                        $cp = [string](Get-TPObjectField -Item $def -Key 'categoryPath' -Default '')
                        if ($cp -match '(^|\\)Microsoft (Access|Excel|PowerPoint|Word|Visio|Outlook|Office|Project|Publisher|OneNote) 2016(\\|$)') {
                            [string](Get-TPObjectField -Item $def -Key 'displayName' -Default '')
                        }
                    })
                    $gEntry.DefinitionsStatus = $(if ($dUri) { 'Partial' } else { 'Read' })
                    $gEntry.OfficeDefinitionCount = $office.Count
                    $gEntry.OfficeSettingNames = @($office | Where-Object { $_ } | Select-Object -First 25)
                } catch {
                    $gEntry.DefinitionsStatus = 'Failed'
                    if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                        Register-TPException -Source 'Intune-EndpointSecurity-AdminTemplates' -Message $_.Exception.Message
                    }
                }
                if ($gEntry.DefinitionsStatus -ne 'Read' -or $gEntry.OfficeDefinitionCount -gt 0) { $result.Data.AdminTemplatePolicies += $gEntry }
            }
        } catch {
            $gpFailed = $true
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Intune-EndpointSecurity-AdminTemplates' -Message $_.Exception.Message
            }
        }

        $result.Data.SectionStatus = @{
            OfficePolicies            = $(if ($cfgFailed) { 'Failed' } else { 'Collected' })
            AdminTemplatePolicies     = $(if ($gpFailed) { 'Failed' } else { 'Collected' })
            LAPSPolicies              = $(if ($cfgFailed -and $intentFailed) { 'Failed' } else { 'Collected' })
            ASRPolicies               = $(if ($cfgFailed -and $intentFailed) { 'Failed' } else { 'Collected' })
            FirewallPolicies          = $(if ($cfgFailed -and $intentFailed) { 'Failed' } else { 'Collected' })
            EndpointDetectionPolicies = $(if ($cfgFailed -and $intentFailed) { 'Failed' } else { 'Collected' })
            AntivirusPolicies         = $(if ($cfgFailed -and $intentFailed) { 'Failed' } else { 'Collected' })
            EndpointSecurityPolicies  = $(if ($cfgFailed -and $intentFailed) { 'Failed' } else { 'Collected' })
            # Fed by configurationPolicies alone: the legacy intents carry no Update settings.
            UpdateSettingsPolicies    = $(if ($cfgFailed) { 'Failed' } else { 'Collected' })
            # Fed by configurationPolicies alone (the legacy intents' settings are not read). A
            # list stopped at its page cap is Truncated: policies beyond it were never seen.
            WindowsHelloSettingPolicies = $(if ($cfgFailed) { 'Failed' } elseif ($cfgTruncated) { 'Truncated' } else { 'Collected' })
        }

        $result.Success = $true
    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'Intune-EndpointSecurity-Collector' -Message $_.Exception.Message
        }
    }

    Set-TPRawData -Key 'Intune-EndpointSecurity' -Data $result
    # v4.6.4 EMERGENCY FIX (Critical #3): added missing Register-TPCoverage call
    # per CLAUDE.md collector contract.
    if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
        $status = if ($result.Success) { 'Collected' } else { 'Failed' }
        $note   = "LAPS=$($result.Data.LAPSPolicies.Count) ASR=$($result.Data.ASRPolicies.Count) FW=$($result.Data.FirewallPolicies.Count) EDR=$($result.Data.EndpointDetectionPolicies.Count) AV=$($result.Data.AntivirusPolicies.Count) Office=$($result.Data.OfficePolicies.Count) AdminTemplates=$($result.Data.AdminTemplatePolicies.Count)"
        Register-TPCoverage -Family 'Intune-EndpointSecurity' -Status $status -Note $note
    }
}
