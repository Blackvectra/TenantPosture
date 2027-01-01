#Requires -Version 7.6
#
# Invoke-TPCollectPowerPlatform.ps1  (v4.14.0)
# TenantPosture
#
# Purpose: Collect Power Platform environments, DLP policies, tenant isolation
# and tenant settings for assessment evaluation.
#
# READ-ONLY. No tenant configuration is ever modified.
#
# Sets raw data key: 'PowerPlatform'
# Each environment row carries InstanceUrl (its Dataverse URL, empty without
# Dataverse), which the Copilot Studio collector reuses.
# Network: the run's cloud's sign-in host (token) and Power Platform admin API
# host (Get-TPRunCloud, Lib/Get-TPCloudEnvironment.ps1): login.microsoftonline.com
# and api.bap.microsoft.com in commercial; gov.api.bap.microsoft.us (GCC),
# high.api.bap.microsoft.us (GCC High) and api.bap.appsplatform.us (DoD), the
# hosts of Microsoft's own admin module, not yet confirmed on a live tenant.
#
# HOW IT READS POWER PLATFORM — IN PROCESS, NO CHILD PROCESS:
#   Microsoft.PowerApps.Administration.PowerShell is .NET Framework / Windows
#   PowerShell 5.x only (Microsoft Learn: "incompatible with PowerShell 6.0
#   and later"), so it cannot load in this PowerShell 7 tool. Running it in a
#   powershell.exe child process was tried and is not acceptable: the MSP
#   workstations this runs on block child-process creation with an ASR rule.
#   (An earlier fallback also called Get-MgGraphAccessToken, which is not a
#   Microsoft Graph PowerShell cmdlet, so Power Platform never collected.)
#
#   Instead this collector signs in to the Power Platform admin API inside the
#   current process with MSAL — the same library, and the same system-browser
#   sign-in, that Connect-MgGraph already uses on every run — then calls the
#   REST API directly:
#     - Token: public client 1950a258-227b-4e31-a9cf-717495945fc2, the
#       Microsoft first-party client the official admin module signs in with,
#       authority pinned to the Graph tenant, audience
#       https://service.powerapps.com/ (the cloud's PowerPlatformClientId and
#       PowerPlatformAudience in GCC, GCC High and DoD). The token is held in
#       memory only.
#       The sign-in itself is the shared delegated flow in
#       Get-TPResourceToken (Lib/Get-TPResourceToken.ps1).
#     - Environments:    GET  .../Microsoft.BusinessAppPlatform/scopes/admin/environments   (documented)
#     - Tenant settings: POST .../Microsoft.BusinessAppPlatform/listtenantsettings          (documented; a
#                        read-only "list" action that Microsoft defines as POST with no body)
#     - DLP policies:    GET  .../PowerPlatform.Governance/v2/policies                     (used by the admin module)
#     - Tenant isolation:GET  .../PowerPlatform.Governance/v1/tenants/{id}/tenantIsolationPolicy (used by the admin module)
#   Each section records its own SectionStatus; a failed section is Failed,
#   never an empty "compliant" list. A paged list (environments, DLP
#   policies) that stops at the 50-page cap with a further page to read is
#   Truncated, never Collected.
#
#   Each DLP policy keeps its environment scope (Type = environmentType), the
#   environments it lists (Environments: names; $null when the policy did not
#   return the list) and its default connector group
#   (DefaultConnectorsClassification; '' when not returned), so PPL-1.2 and
#   PPL-2.1 can tell which environments a policy reaches
#   (Get-TPPowerPlatformDlpCoverage). Tenant isolation keeps its
#   allowedTenants rules as Rules, $null when the policy did not return them.
#
# App-only (certificate) runs do not sign in to Power Platform: the
# assessment app would need to be registered in Power Platform as well.
# Those runs report the reason, and the PPL controls go NotApplicable.
#
# NIST SP 800-53: CM-7 (least functionality), AC-4 (information flow)
# MITRE ATT&CK:   T1567 (Exfiltration over Web Service)
#

# The Power Platform admin API of the run's cloud, https://<host>/providers.
function Get-TPBapRoot {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return "$([string](Get-TPRunCloud).PowerPlatformApiHost)/providers"
}

# True for an admin API request or next-page link on the run's cloud's
# Power Platform admin API host: https, that host exactly, the default port,
# no user information. Anything else is never sent the token.
function Test-TPPowerPlatformApiUri {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [AllowEmptyString()] [string] $Uri)
    if ([string]::IsNullOrWhiteSpace($Uri)) { return $false }
    $u = $null
    if (-not [uri]::TryCreate($Uri, [System.UriKind]::Absolute, [ref]$u)) { return $false }
    if ($u.Scheme -cne 'https' -or -not $u.IsDefaultPort -or $u.UserInfo) { return $false }
    $expected = ([uri][string](Get-TPRunCloud).PowerPlatformApiHost).Host
    return [string]::Equals([string]$u.Host, $expected, [System.StringComparison]::OrdinalIgnoreCase)
}

function Invoke-TPCollectPowerPlatform {
    [CmdletBinding()] param()
    $result = [ordered]@{
        CollectorId = 'PowerPlatform'
        CollectedAt = (Get-Date).ToString('o')
        Success     = $false
        Errors      = @()
        Data        = [ordered]@{
            Environments    = @()
            TenantIsolation = $null
            DLPPolicies     = @()
            DLPAvailable    = $false
            # Tenant governance flags (PPL-1.3). $null means "not read" — the
            # evaluator must not read absence as "creation is unrestricted".
            TenantGovernance = $null
            # PPL-2.2 / PPL-2.3. Only keys actually returned are set.
            TenantSettings   = $null
            # Empty lists cannot be told apart from failed queries without this.
            SectionStatus    = [ordered]@{
                Environments     = 'NotRun'
                DLPPolicies      = 'NotRun'
                TenantIsolation  = 'NotRun'
                TenantSettings   = 'NotRun'
                TenantGovernance = 'NotRun'
            }
            Source          = 'none'   # 'bap-api' | 'none'
        }
    }
    $note = {
        param([string] $Source, [string] $Msg)
        $result.Errors += $Msg
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source $Source -Message $Msg
        }
    }

    # ── Tenant and sign-in ────────────────────────────────────────────────────
    $tenantId = $null; $account = $null; $appOnly = $false
    try {
        $ctx = Get-MgContext -ErrorAction Stop
        if ($ctx) {
            $tenantId = [string](Get-TPObjectField -Item $ctx -Key 'TenantId' -Default '')
            $account  = [string](Get-TPObjectField -Item $ctx -Key 'Account' -Default '')
            # A managed identity is app-only too (the SDK reports it through
            # AuthType or TokenCredentialType depending on version); either
            # way there is no person to sign in to Power Platform.
            $appOnly  = (([string](Get-TPObjectField -Item $ctx -Key 'AuthType' -Default '')) -in @('AppOnly', 'ManagedIdentity')) -or
                        (([string](Get-TPObjectField -Item $ctx -Key 'TokenCredentialType' -Default '')) -eq 'ManagedIdentity')
        }
    } catch { $tenantId = $null }

    $token = $null
    if (-not $tenantId) {
        & $note 'PowerPlatform-Collector' 'Power Platform not collected: no Graph tenant context to pin the Power Platform sign-in to.'
    } elseif ($appOnly) {
        & $note 'PowerPlatform-Collector' 'Power Platform not collected: app-only (certificate or managed identity) runs do not sign in to Power Platform. Run interactively to assess PPL controls.'
    } else {
        try {
            $token = Get-TPPowerPlatformToken -TenantId $tenantId -LoginHint $account
        } catch {
            & $note 'PowerPlatform-SignIn' "Power Platform not collected: sign-in to the Power Platform admin API failed: $($_.Exception.Message)"
        }
    }

    if ($token) {
        $result.Data.Source = 'bap-api'

        # Environments (documented)
        try {
            $page = Invoke-TPPowerPlatformApi -Token $token -Paged `
                -Uri "$(Get-TPBapRoot)/Microsoft.BusinessAppPlatform/scopes/admin/environments?api-version=2020-10-01"
            $result.Data.Environments = @(@($page.Rows) | Where-Object { $_ } | ForEach-Object {
                [ordered]@{
                    Id          = [string](Get-TPObjectField -Item $_ -Key 'name' -Default '')
                    DisplayName = [string](Get-TPNestedProperty -Object $_ -Path 'properties.displayName' -Default '')
                    Type        = [string](Get-TPNestedProperty -Object $_ -Path 'properties.environmentSku' -Default '')
                    # $true for the tenant's default environment, $null when
                    # the row did not return isDefault (the coverage helper
                    # then falls back to Type = Default).
                    IsDefault   = ConvertTo-TPTriStateBool (Get-TPNestedProperty -Object $_ -Path 'properties.isDefault' -Default $null)
                    Region      = [string](Get-TPObjectField    -Item   $_ -Key  'location' -Default '')
                    State       = [string](Get-TPNestedProperty -Object $_ -Path 'properties.states.management.id' -Default '')
                    # The environment's Dataverse URL (empty when it has no
                    # Dataverse database). Read by the Copilot Studio
                    # collector, which validates the host before using it.
                    InstanceUrl = [string]$(
                        $iu = [string](Get-TPNestedProperty -Object $_ -Path 'properties.linkedEnvironmentMetadata.instanceUrl' -Default '')
                        if (-not $iu) { $iu = [string](Get-TPNestedProperty -Object $_ -Path 'properties.linkedEnvironmentMetadata.instanceApiUrl' -Default '') }
                        $iu
                    )
                }
            })
            if ($page.Truncated) {
                $result.Data.SectionStatus.Environments = 'Truncated'
                & $note 'PPL-Environments' "Power Platform environments list stopped at the page cap after $(@($result.Data.Environments).Count) environment(s); environments beyond it were not read."
            } else {
                $result.Data.SectionStatus.Environments = 'Collected'
            }
        } catch {
            $result.Data.SectionStatus.Environments = 'Failed'
            & $note 'PPL-Environments' "Power Platform environments query failed: $($_.Exception.Message)"
        }

        # DLP policies
        try {
            $page = Invoke-TPPowerPlatformApi -Token $token -Paged -Uri "$(Get-TPBapRoot)/PowerPlatform.Governance/v2/policies"
            $result.Data.DLPPolicies = @(@($page.Rows) | Where-Object { $_ } | ForEach-Object {
                $cg = @(Get-TPObjectField -Item $_ -Key 'connectorGroups' -Default @())
                # The environments a scoped policy lists (OnlyEnvironments and
                # a single-environment policy cover them; ExceptEnvironments
                # covers all others). Each element is { id, name, type } as the
                # admin module returns it (not on Learn): each entry keeps its
                # name and the last segment of its id, because which of the two
                # holds the environment's name is not documented. $null when
                # the field was not returned, or when an entry carries neither
                # (an exclusion that cannot be matched leaves coverage unknown),
                # which is "not read", never "lists none" (principle 2); it is
                # decided with Test-TPFieldPresent because Get-TPObjectField
                # returns an empty array as $null.
                $envNames = $null; $envEntries = $null
                if ((Test-TPFieldPresent -Item $_ -Key 'environments') -and $null -ne $_.environments) {
                    # A List keeps each entry its own array: @() would unwrap a
                    # lone entry into separate identifiers.
                    $entries = [System.Collections.Generic.List[object]]::new()
                    @($_.environments) | Where-Object { $null -ne $_ } | ForEach-Object {
                        $ids = [System.Collections.Generic.List[string]]::new()
                        if ($_ -is [string]) { $ids.Add(($_ -split '/')[-1]) }
                        else {
                            $n = [string](Get-TPObjectField -Item $_ -Key 'name' -Default '')
                            $idv = [string](Get-TPObjectField -Item $_ -Key 'id' -Default '')
                            if ($n) { $ids.Add($n) }
                            if ($idv) { $ids.Add(($idv -split '/')[-1]) }
                        }
                        $entries.Add([string[]]@($ids | Where-Object { $_ } | Select-Object -Unique))
                    }
                    if (@($entries | Where-Object { @($_).Count -eq 0 }).Count -eq 0) {
                        $envEntries = $entries.ToArray()
                        $envNames = @($entries | ForEach-Object { $_ })
                    }
                }
                [ordered]@{
                    PolicyName  = [string](Get-TPObjectField -Item $_ -Key 'name' -Default '')
                    DisplayName = [string](Get-TPObjectField -Item $_ -Key 'displayName' -Default '')
                    Type        = [string](Get-TPObjectField -Item $_ -Key 'environmentType' -Default '')
                    Environments = $envNames
                    EnvironmentEntries = $envEntries
                    # The group a connector not listed in any group falls into
                    # (General, Confidential or Blocked); '' when not returned.
                    DefaultConnectorsClassification = [string](Get-TPObjectField -Item $_ -Key 'defaultConnectorsClassification' -Default '')
                    # Classifications: Confidential (business), General
                    # (non-business), Blocked.
                    BusinessConnectors = @($cg | Where-Object { "$(Get-TPObjectField -Item $_ -Key 'classification' -Default '')" -match 'Confidential|Business' } | ForEach-Object { @(Get-TPObjectField -Item $_ -Key 'connectors' -Default @()) } | Where-Object { $_ })
                    BlockedConnectors  = @($cg | Where-Object { "$(Get-TPObjectField -Item $_ -Key 'classification' -Default '')" -match 'Blocked' } | ForEach-Object { @(Get-TPObjectField -Item $_ -Key 'connectors' -Default @()) } | Where-Object { $_ })
                }
            })
            # Collected with zero policies is a real answer (PPL-1.2 Gap).
            $result.Data.DLPAvailable = $true
            if ($page.Truncated) {
                $result.Data.SectionStatus.DLPPolicies = 'Truncated'
                & $note 'PPL-DLP' "Power Platform DLP policy list stopped at the page cap after $(@($result.Data.DLPPolicies).Count) policy(ies); policies beyond it were not read."
            } else {
                $result.Data.SectionStatus.DLPPolicies = 'Collected'
            }
        } catch {
            $result.Data.SectionStatus.DLPPolicies = 'Failed'
            & $note 'PPL-DLP' "Power Platform DLP policy query failed: $($_.Exception.Message)"
        }

        # Tenant isolation
        try {
            $iso = Invoke-TPPowerPlatformApi -Token $token -Uri "$(Get-TPBapRoot)/PowerPlatform.Governance/v1/tenants/$tenantId/tenantIsolationPolicy"
            # The allowed-tenant rules as returned; $null when the policy did
            # not return allowedTenants, which is "not read", never "no
            # rules" (PPL-1.1 then cannot rule out an allow-all rule).
            $isoProps = Get-TPObjectField -Item $iso -Key 'properties' -Default $null
            $isoRules = $null
            if ((Test-TPFieldPresent -Item $isoProps -Key 'allowedTenants') -and $null -ne $isoProps.allowedTenants) {
                $isoRules = @(@($isoProps.allowedTenants) | Where-Object { $null -ne $_ })
            }
            $result.Data.TenantIsolation = [ordered]@{
                # $true, $false, or $null when the policy did not return
                # isDisabled: not read, never "isolation off" (PPL-1.1).
                IsDisabled = ConvertTo-TPTriStateBool (Get-TPNestedProperty -Object $iso -Path 'properties.isDisabled' -Default $null)
                Rules      = $isoRules
            }
            $result.Data.SectionStatus.TenantIsolation = 'Collected'
        } catch {
            $result.Data.SectionStatus.TenantIsolation = 'Failed'
            & $note 'PPL-TenantIsolation' "Power Platform tenant isolation query failed: $($_.Exception.Message)"
        }

        # Tenant settings (documented POST list action, no body)
        try {
            $ts = Invoke-TPPowerPlatformApi -Token $token -Method POST `
                -Uri "$(Get-TPBapRoot)/Microsoft.BusinessAppPlatform/listtenantsettings?api-version=2020-10-01"
            # Property casing differs between Microsoft's own example and
            # its definitions table (…NonAdminUsers vs …NonAdminusers); read
            # both. Also accept the powerPlatform.governance location older
            # payloads used.
            $flag = {
                param([string[]] $Names)
                foreach ($n in $Names) {
                    foreach ($p in @($n, "powerPlatform.governance.$n")) {
                        $v = Get-TPNestedProperty -Object $ts -Path $p -Default $null
                        if ($null -ne $v) { return (ConvertTo-TPTriStateBool $v) }
                    }
                }
                return $null
            }
            $result.Data.TenantGovernance = [ordered]@{
                EnvironmentCreationRestricted      = & $flag @('disableEnvironmentCreationByNonAdminUsers', 'disableEnvironmentCreationByNonAdminusers')
                TrialEnvironmentCreationRestricted = & $flag @('disableTrialEnvironmentCreationByNonAdminUsers', 'disableTrialEnvironmentCreationByNonAdminusers')
            }
            $result.Data.SectionStatus.TenantGovernance = 'Collected'
            # Only keys the API actually returned: an absent flag must reach
            # the evaluator as "not read", never as its default.
            $settings = [ordered]@{}
            $portals = & $flag @('disablePortalsCreationByNonAdminUsers', 'disablePortalsCreationByNonAdminusers')
            if ($null -ne $portals) { $settings['DisablePortalsCreationByNonAdminUsers'] = $portals }
            $guestsMake = Get-TPNestedProperty -Object $ts -Path 'powerPlatform.powerApps.enableGuestsToMake' -Default $null
            if ($null -ne $guestsMake) { $settings['EnableGuestsToMakePowerApps'] = [bool]$guestsMake }
            $result.Data.TenantSettings = $settings
            $result.Data.SectionStatus.TenantSettings = 'Collected'
        } catch {
            $result.Data.SectionStatus.TenantSettings   = 'Failed'
            $result.Data.SectionStatus.TenantGovernance = 'Failed'
            & $note 'PPL-TenantSettings' "Power Platform tenant settings query failed: $($_.Exception.Message)"
        }

        # A list stopped at the page cap was answered in part: it counts as
        # answered, never as a failed query.
        $result.Success = @($result.Data.SectionStatus.Values | Where-Object { $_ -in @('Collected', 'Truncated') }).Count -gt 0
        if (-not $result.Success) {
            & $note 'PowerPlatform-Collector' 'Power Platform not collected: signed in, but every admin API query failed (see the other PPL exceptions). The account may lack the Power Platform Administrator role in this tenant.'
        }
    }

    if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
        Set-TPRawData -Key 'PowerPlatform' -Data $result
    }
    if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
        if ($result.Success) {
            $covNote = "Source=$($result.Data.Source) Envs=$($result.Data.Environments.Count) DLP=$($result.Data.DLPPolicies.Count)"
            $status = if ($result.Errors.Count -gt 0) { 'Partial' } else { 'Collected' }
            Register-TPCoverage -Family 'PowerPlatform' -Status $status -Note $covNote
        } else {
            Register-TPCoverage -Family 'PowerPlatform' -Status 'Failed' -Note ($result.Errors -join '; ')
        }
    }
    return $result
}

# Interactive, in-process sign-in to the Power Platform admin API, or (with
# -Audience) to one Dataverse environment's Web API for the Copilot Studio
# collector. A thin wrapper over the shared delegated sign-in in
# Get-TPResourceToken (Lib/Get-TPResourceToken.ps1): the MSAL
# (Microsoft.Identity.Client) that Microsoft.Graph.Authentication has already
# loaded for Connect-MgGraph, the same system-browser flow (no embedded web
# view, no device code, no child process), one public client application per
# tenant for the life of the PowerShell session with MSAL's default IN-MEMORY
# token cache only (nothing is written to disk), so after the first
# interactive sign-in the other audiences are answered silently. The login
# hint and NoPrompt let an existing browser session complete the sign-in
# without re-entering anything.
function Get-TPPowerPlatformToken {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F-]{36}$')] [string] $TenantId,
        [string] $LoginHint,
        [int] $TimeoutSeconds = 180,
        # The Power Platform admin API (default), or one Dataverse
        # environment's base URL, https://<host> on a Dataverse host
        # (Test-TPPowerPlatformAudience). Anything else is refused.
        # Empty for the admin API audience of the run's cloud.
        [string] $Audience = ''
    )
    if (-not $Audience) { $Audience = [string](Get-TPRunCloud).PowerPlatformAudience }
    if (-not (Test-TPPowerPlatformAudience -Audience $Audience)) {
        throw "refused: '$Audience' is not the Power Platform admin API or a Dataverse environment URL"
    }
    $signIn = [ordered]@{ Mode = 'Delegated'; TenantId = $TenantId; Account = $LoginHint }
    return Get-TPResourceToken -Resource PowerPlatform -Audience $Audience -SignIn $signIn -TimeoutSeconds $TimeoutSeconds
}

# One Power Platform admin API call. Without -Paged it returns the response
# body. With -Paged it follows nextLink for at most 50 pages and returns
# @{ Rows; Truncated; Pages }, the shape Invoke-TPDataverseApi returns:
# Truncated is $true when a next page was left unread (the cap, or a link to another
# host), so every
# caller gets the truncation with the rows and records its section Truncated,
# never Collected (principle 9).
function Invoke-TPPowerPlatformApi {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [Parameter(Mandatory)] [string] $Token,
        [ValidateSet('GET', 'POST')] [string] $Method = 'GET',
        [switch] $Paged
    )
    if (-not (Test-TPPowerPlatformApiUri -Uri $Uri)) {
        throw "refused: '$Uri' is not on the Power Platform admin API host of this run's cloud"
    }
    $headers = @{ Authorization = "Bearer $Token"; Accept = 'application/json' }
    if (-not $Paged) {
        return Invoke-RestMethod -Method $Method -Uri $Uri -Headers $headers -ContentType 'application/json' -TimeoutSec 60 -MaximumRedirection 0 -ErrorAction Stop -Debug:$false
    }
    $rows = [System.Collections.Generic.List[object]]::new()
    $next = $Uri; $pages = 0
    while ($next -and $pages -lt 50) {
        $resp = Invoke-RestMethod -Method $Method -Uri $next -Headers $headers -ContentType 'application/json' -TimeoutSec 60 -MaximumRedirection 0 -ErrorAction Stop -Debug:$false
        foreach ($r in @(Get-TPObjectField -Item $resp -Key 'value' -Default @())) { if ($null -ne $r) { $rows.Add($r) } }
        # Get-TPObjectField, not Get-TPNestedProperty: a dotted reader
        # would split '@odata.nextLink' and silently stop after page one.
        $link = [string](Get-TPObjectField -Item $resp -Key 'nextLink' -Default '')
        if (-not $link) { $link = [string](Get-TPObjectField -Item $resp -Key '@odata.nextLink' -Default '') }
        $pages++
        $next = $link
        # Another host is never sent the token. The page it names stays unread, so $next keeps it.
        if ($link -and -not (Test-TPPowerPlatformApiUri -Uri $link)) {
            Write-Verbose 'A next page on another host was not requested.'
            break
        }
    }
    # A next page still to read means the list was cut short: at the cap, or because the
    # page is on a host that is not asked.
    return [pscustomobject]@{ Rows = $rows.ToArray(); Truncated = [bool]$next; Pages = $pages }
}
