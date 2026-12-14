#Requires -Version 7.6
#
# Get-TPCloudEnvironment.ps1
# TenantPosture
#
# Purpose: The one definition of the Microsoft clouds an assessment can sign in
#   to (-Environment commercial | gcc | gcchigh | dod): their names, the
#   connection values each one needs, the services this tool does not read in
#   each one and the sentence that says so, plus the Graph host of the session
#   that is signed in.
#
# Data keys: none set. Reads module coverage (Get-TPCoverage) and findings for
#   the "not available in this Microsoft cloud" note (Set-TPCloudUnavailableNote).
# Graph scopes: none. Cmdlets: none directly; the signed-in session's
#   Environment comes from the one Get-MgContext read, Get-TPSignInContext
#   (Lib/Get-TPResourceToken.ps1).
#
# SOURCES (Microsoft Learn)
#   Graph:     "Microsoft Graph national cloud deployments" (service roots) and
#              Get-MgEnvironment / Connect-MgGraph -Environment (Global, USGov,
#              USGovDoD). GCC uses the worldwide endpoints.
#   Exchange:  "Connect to Exchange Online PowerShell": -ExchangeEnvironmentName
#              O365USGovGCCHigh / O365USGovDoD; O365Default (the default) for
#              Microsoft 365 and GCC.
#   Purview:   "Connect to Security & Compliance PowerShell": -ConnectionUri and
#              -AzureADAuthorizationEndpointUri for GCC High and DoD; neither
#              for Microsoft 365 and GCC.
#   Teams:     Connect-MicrosoftTeams -TeamsEnvironmentName TeamsGCCH /
#              TeamsDOD, a parameter of the user sign-in only (the certificate
#              parameter sets have none). None for Microsoft 365 and GCC.
#   SharePoint: Connect-SPOService -Region ITAR ("applies only to GCC High and
#              DoD tenants"); Default otherwise.
#
# THE NON-GRAPH HOSTS OF EACH CLOUD (Get-TPTokenResource, the collectors)
#   None of these has been confirmed against a live GCC, GCC High or DoD
#   tenant (docs/TP-LIVE-VALIDATION.md lists each as still to confirm). A
#   wrong value makes that read fail with its reason; it never turns into a
#   pass.
#   - LoginHost: the Microsoft Entra sign-in. login.microsoftonline.com for
#     commercial and GCC, login.microsoftonline.us for GCC High and DoD
#     ("Microsoft Defender for Endpoint for US Government customers", API
#     section; "Compare Azure Government and global Azure", guidance for
#     developers).
#   - DefenderEndpointApiHost / DefenderEndpointResource: commercial calls
#     api.security.microsoft.com with a token for the legacy audience
#     api.securitycenter.microsoft.com ("Create an app to access Microsoft
#     Defender for Endpoint without a user"). GCC calls
#     api-gcc.securitycenter.microsoft.us and GCC High and DoD
#     api-gov.securitycenter.microsoft.us (the same US Government page, API
#     section). Learn names no token audience for them; the API host is used,
#     the pattern of the commercial legacy audience. Unconfirmed.
#   - AzureResourceManagerHost: GCC is paired with Microsoft Entra ID in Azure
#     (worldwide), GCC High and DoD with Azure Government ("Feature
#     availability for US Government customers", Microsoft 365 integration),
#     whose ARM host is management.usgovcloudapi.net ("Compare Azure Government
#     and global Azure", guidance for developers).
#   - PowerPlatformApiHost / PowerPlatformAudience / PowerPlatformClientId:
#     Microsoft Learn documents the US Government portals and
#     Add-PowerAppsAccount -Endpoint usgov | usgovhigh | dod ("Power Apps US
#     Government") but not the admin API hosts. The values are those of
#     Microsoft's own Microsoft.PowerApps.Administration.PowerShell module
#     (2.0.220, Microsoft.PowerApps.AuthModule.psm1: the bapEndpoint, the
#     audience and the public client ID of each -Endpoint; GCC signs in at
#     login.microsoftonline.com, GCC High and DoD at login.microsoftonline.us).
#     Commercial keeps the client and audience it has always used ('' = the
#     default client of Get-TPResourceToken).
#   - StorageBlobSuffix: the Azure Blob Storage host suffix the Azure
#     Automation runbook (Cloud/Invoke-TPCloudRunbook.ps1) uploads to.
#     blob.core.windows.net for commercial and GCC (paired with worldwide
#     Azure), blob.core.usgovcloudapi.net for GCC High and DoD (Azure
#     Government; "Compare Azure Government and global Azure"). The token
#     resource, https://storage.azure.com/, is the same in every cloud
#     ("Authorize access to blobs using Microsoft Entra ID").
#   - DataverseDomainPattern: the Dataverse instance domain of the cloud's
#     Power Platform environments, as a regular expression for the part after
#     the organization label and the optional api. label: commercial
#     crm[N].dynamics.com (not crm9), GCC crm9.dynamics.com, GCC High
#     crm.microsoftdynamics.us, DoD crm.appsplatform.us ("Dynamics 365 US
#     Government URLs"). Test-TPDataverseHost accepts only the run's cloud's.
#   - EntraDirectory: Worldwide for commercial and GCC (GCC uses Microsoft Entra
#     Public), AzureGovernment for GCC High and DoD ("Planning identity for
#     Azure Government applications", FAQ). Test-TPTenantCloudMatch compares it
#     with the tenant's tenant_region_scope, which that page documents as USG or
#     USGov for an Azure Government tenant. No documented signal tells GCC from
#     commercial, or GCC High from DoD.
#   - SpfInclude: the Microsoft 365 SPF include a missing SPF record is told to
#     publish. spf.protection.outlook.com for commercial and GCC;
#     spf.protection.office365.us for GCC High and DoD ("DNS records for
#     Office 365 GCC High" / "... DoD"; "Set up SPF to identify valid email
#     sources for your Microsoft 365 domain").
#
# SERVICES NOT READ IN A CLOUD (NotReadServices, Get-TPCloudUnreadService)
#   A service listed here is not read in that cloud: the entry point records
#   it as coverage 'Skipped' with Get-TPCloudUnavailableNote as the note and
#   does not run its collectors, so its controls read "Not available in this
#   Microsoft cloud" (never a collection failure, an exception or exit code 3),
#   and Get-TPResourceToken refuses the token as a backstop. Every service is
#   read in every cloud now, with one exception:
#   - Teams (NotReadAppOnlyServices): only for a certificate (app-only) sign-in
#     in GCC High and DoD, whose parameter sets have no cloud parameter
#     (Connect-MicrosoftTeams: -TeamsEnvironmentName is in the UserCredential
#     set only); an interactive run reads it.

# The prefix every "not available in this Microsoft cloud" sentence starts with.
# The scope section, the report site and INT-2.1's Defender for Endpoint context
# recognize a cloud note by it, through Test-TPCloudUnavailableNote; change them
# together.
$script:TPCloudUnavailablePrefix = 'Not available in this Microsoft cloud:'

# The cloud the current run was set to (-Environment), recorded by
# Connect-TPServices and reset by Clear-TPState. '' means no run has set one.
$script:TPRunCloudEnvironment = ''

function Get-TPCloudEnvironmentTable {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    $worldwide = [ordered]@{
        GraphEnvironment                    = 'Global'
        GraphHost                           = 'https://graph.microsoft.com'
        ExchangeEnvironmentName             = 'O365Default'
        ComplianceConnectionUri             = ''
        ComplianceAuthorizationEndpointUri  = ''
        TeamsEnvironmentName                = ''
        SharePointRegion                    = 'Default'
    }
    # The non-Graph hosts (see THE NON-GRAPH HOSTS OF EACH CLOUD above).
    $hosts = @{
        commercial = [ordered]@{
            LoginHost                = 'https://login.microsoftonline.com'
            DefenderEndpointApiHost  = 'https://api.security.microsoft.com'
            DefenderEndpointResource = 'https://api.securitycenter.microsoft.com'
            AzureResourceManagerHost = 'https://management.azure.com'
            PowerPlatformApiHost     = 'https://api.bap.microsoft.com'
            PowerPlatformAudience    = 'https://service.powerapps.com/'
            PowerPlatformClientId    = ''
            SpfInclude               = 'spf.protection.outlook.com'
            StorageBlobSuffix        = 'blob.core.windows.net'
            EntraDirectory           = 'Worldwide'
            DataverseDomainPattern   = 'crm(?!9\.)[0-9]{0,2}\.dynamics\.com'
        }
        gcc = [ordered]@{
            LoginHost                = 'https://login.microsoftonline.com'
            DefenderEndpointApiHost  = 'https://api-gcc.securitycenter.microsoft.us'
            DefenderEndpointResource = 'https://api-gcc.securitycenter.microsoft.us'
            AzureResourceManagerHost = 'https://management.azure.com'
            PowerPlatformApiHost     = 'https://gov.api.bap.microsoft.us'
            PowerPlatformAudience    = 'https://gov.service.powerapps.us/'
            PowerPlatformClientId    = '689e5960-2e49-4505-98d8-369236220fc6'
            SpfInclude               = 'spf.protection.outlook.com'
            StorageBlobSuffix        = 'blob.core.windows.net'
            EntraDirectory           = 'Worldwide'
            DataverseDomainPattern   = 'crm9\.dynamics\.com'
        }
        gcchigh = [ordered]@{
            LoginHost                = 'https://login.microsoftonline.us'
            DefenderEndpointApiHost  = 'https://api-gov.securitycenter.microsoft.us'
            DefenderEndpointResource = 'https://api-gov.securitycenter.microsoft.us'
            AzureResourceManagerHost = 'https://management.usgovcloudapi.net'
            PowerPlatformApiHost     = 'https://high.api.bap.microsoft.us'
            PowerPlatformAudience    = 'https://high.service.powerapps.us/'
            PowerPlatformClientId    = '0d74f23a-a499-466e-b3fb-9b08a1afb5c7'
            SpfInclude               = 'spf.protection.office365.us'
            StorageBlobSuffix        = 'blob.core.usgovcloudapi.net'
            EntraDirectory           = 'AzureGovernment'
            DataverseDomainPattern   = 'crm\.microsoftdynamics\.us'
        }
        dod = [ordered]@{
            LoginHost                = 'https://login.microsoftonline.us'
            DefenderEndpointApiHost  = 'https://api-gov.securitycenter.microsoft.us'
            DefenderEndpointResource = 'https://api-gov.securitycenter.microsoft.us'
            AzureResourceManagerHost = 'https://management.usgovcloudapi.net'
            PowerPlatformApiHost     = 'https://api.bap.appsplatform.us'
            PowerPlatformAudience    = 'https://service.apps.appsplatform.us/'
            PowerPlatformClientId    = '800ede4f-8bf0-4947-ac19-bfa70e9b0940'
            SpfInclude               = 'spf.protection.office365.us'
            StorageBlobSuffix        = 'blob.core.usgovcloudapi.net'
            EntraDirectory           = 'AzureGovernment'
            DataverseDomainPattern   = 'crm\.appsplatform\.us'
        }
    }
    $table = [ordered]@{}
    foreach ($row in @(
            @{ Name = 'commercial'; Label = 'Microsoft 365 commercial'; Settings = $worldwide; NotRead = @(); NotReadAppOnly = @() }
            @{ Name = 'gcc'; Label = 'Microsoft 365 GCC'; Settings = $worldwide; NotRead = @(); NotReadAppOnly = @() }
            @{ Name = 'gcchigh'; Label = 'Microsoft 365 GCC High (US Government L4)'; NotRead = @(); NotReadAppOnly = @('Teams'); Settings = [ordered]@{
                    GraphEnvironment                   = 'USGov'
                    GraphHost                          = 'https://graph.microsoft.us'
                    ExchangeEnvironmentName            = 'O365USGovGCCHigh'
                    ComplianceConnectionUri            = 'https://ps.compliance.protection.office365.us/powershell-liveid/'
                    ComplianceAuthorizationEndpointUri = 'https://login.microsoftonline.us/organizations'
                    TeamsEnvironmentName               = 'TeamsGCCH'
                    SharePointRegion                   = 'ITAR'
                } }
            @{ Name = 'dod'; Label = 'Microsoft 365 DoD (US Government L5)'; NotRead = @(); NotReadAppOnly = @('Teams'); Settings = [ordered]@{
                    GraphEnvironment                   = 'USGovDoD'
                    GraphHost                          = 'https://dod-graph.microsoft.us'
                    ExchangeEnvironmentName            = 'O365USGovDoD'
                    ComplianceConnectionUri            = 'https://l5.ps.compliance.protection.office365.us/powershell-liveid/'
                    ComplianceAuthorizationEndpointUri = 'https://login.microsoftonline.us/organizations'
                    TeamsEnvironmentName               = 'TeamsDOD'
                    SharePointRegion                   = 'ITAR'
                } }
        )) {
        $rec = [ordered]@{ Name = $row.Name; Label = $row.Label }
        foreach ($k in $row.Settings.Keys) { $rec[$k] = $row.Settings[$k] }
        foreach ($k in $hosts[$row.Name].Keys) { $rec[$k] = $hosts[$row.Name][$k] }
        $rec['NotReadServices']        = [string[]]@($row.NotRead)
        $rec['NotReadAppOnlyServices'] = [string[]]@($row.NotReadAppOnly)
        $table[$row.Name] = $rec
    }
    return $table
}

function Test-TPCloudSettingValue {
    <#
    .SYNOPSIS
        True when some cloud's record has this value for this setting (for
        example LoginHost https://login.microsoftonline.us). The parameters
        that take one cloud value check it here, so the values live only in
        Get-TPCloudEnvironmentTable.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Name,
        [AllowNull()] [AllowEmptyString()] [string] $Value
    )
    foreach ($rec in (Get-TPCloudEnvironmentTable).Values) {
        if ($rec.Contains($Name) -and [string]::Equals([string]$rec[$Name], $Value, [System.StringComparison]::Ordinal)) { return $true }
    }
    return $false
}

function Get-TPCloudEnvironmentName {
    <#
    .SYNOPSIS
        The -Environment names, in order: the one list. A ValidateSet binds
        before any module loads, so each -Environment parameter carries a copy
        of it as literals; TP.CloudEnvironment.Tests.ps1 fails if a copy differs.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return [string[]]@((Get-TPCloudEnvironmentTable).Keys)
}

function Get-TPCloudEnvironment {
    <#
    .SYNOPSIS
        The connection values of one Microsoft cloud, by its -Environment name
        (commercial, gcc, gcchigh, dod). A copy: changing it changes nothing.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [ValidateSet('commercial', 'gcc', 'gcchigh', 'dod')]
        [string] $Name = 'commercial'
    )
    $rec = (Get-TPCloudEnvironmentTable)[$Name.ToLowerInvariant()]
    $copy = [ordered]@{}
    foreach ($k in $rec.Keys) { $copy[$k] = $rec[$k] }
    return $copy
}

# A value read from clients.json or a network answer, for a console sentence: shown
# only when it is a short plain word, so a record cannot put control characters on
# the operator's screen.
function Format-TPCloudValueForMessage {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Value)
    if ($Value -cmatch '\A[A-Za-z0-9._-]{1,32}\z') { return "'$Value'" }
    return 'a value that is not a plain word'
}

function Resolve-TPClientEnvironment {
    <#
    .SYNOPSIS
        The cloud a run against an onboarded client signs in to: the Environment
        its clients.json record names (Register-TPTenant.ps1 writes the cloud it
        signed in to), else -Environment. A record value that is not a cloud
        name, or one that differs from an -Environment that was typed, is an
        Error, and the caller stops before any sign-in rather than signing in
        to the wrong cloud. A record without Environment (written before this
        field existed) leaves -Environment as it is.
    .OUTPUTS
        [ordered] @{ Environment; Source ('ClientRecord' | 'Parameter'); Error ('' when none) }
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] $ClientRecord,
        [ValidateSet('commercial', 'gcc', 'gcchigh', 'dod')]
        [string] $Environment = 'commercial',
        # Set when -Environment was typed ($PSBoundParameters), not left at its default.
        [switch] $EnvironmentBound,
        [AllowEmptyString()] [string] $TenantDomain = ''
    )
    $out = [ordered]@{ Environment = $Environment.ToLowerInvariant(); Source = 'Parameter'; Error = '' }
    if ($null -eq $ClientRecord) { return $out }
    $recorded = [string](Get-TPObjectField -Item $ClientRecord -Key 'Environment' -Default '')
    if (-not $recorded) { return $out }
    $names = Get-TPCloudEnvironmentName
    # A hand-edited record may differ in case ("GCCHigh"); the name is the same cloud.
    $recorded = $recorded.ToLowerInvariant()
    if ($recorded -cnotin $names) {
        $out.Error = "clients.json records Environment $(Format-TPCloudValueForMessage $recorded) for $TenantDomain, which is not a cloud name ($($names -join ', ')). Fix the record."
        return $out
    }
    if ($EnvironmentBound -and $out.Environment -cne $recorded) {
        $out.Error = "-Environment $($out.Environment) was given, but clients.json records $TenantDomain as $recorded, the cloud it was onboarded in. Run with -Environment $recorded, or fix the record."
        return $out
    }
    $out.Environment = $recorded
    $out.Source = 'ClientRecord'
    return $out
}

function Test-TPTenantCloudMatch {
    <#
    .SYNOPSIS
        Whether the run's cloud fits the tenant's public sign-in metadata.
        Microsoft Learn ("Planning identity for Azure Government applications",
        FAQ) documents tenant_region_scope USG or USGov as an Azure Government
        tenant, which is GCC High or DoD; any other value is a worldwide
        Microsoft Entra tenant, commercial or GCC (EntraDirectory of the cloud
        record). GCC cannot be told from commercial this way, nor GCC High from
        DoD: there is no documented signal for either.
    .OUTPUTS
        [ordered] @{ Status ('Match' | 'Mismatch' | 'Unknown'); Detail }. An
        empty scope is Unknown, never a match.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('commercial', 'gcc', 'gcchigh', 'dod')]
        [string] $Environment,
        [AllowNull()] [AllowEmptyString()] [string] $RegionScope
    )
    $out = [ordered]@{ Status = 'Unknown'; Detail = "the tenant's sign-in metadata did not say which Microsoft Entra cloud the tenant is in" }
    if ([string]::IsNullOrWhiteSpace($RegionScope)) { return $out }
    $tenantDirectory = if ($RegionScope.Trim() -in @('USG', 'USGov')) { 'AzureGovernment' } else { 'Worldwide' }
    $cloud = Get-TPCloudEnvironment -Name $Environment
    if ([string]$cloud.EntraDirectory -ceq $tenantDirectory) {
        $out.Status = 'Match'
        $out.Detail = "the tenant's sign-in metadata (tenant_region_scope $(Format-TPCloudValueForMessage $RegionScope)) fits $($cloud.Label)"
        return $out
    }
    $out.Status = 'Mismatch'
    $out.Detail = if ($tenantDirectory -eq 'AzureGovernment') {
        "the tenant's sign-in metadata (tenant_region_scope $(Format-TPCloudValueForMessage $RegionScope)) says it is an Azure Government tenant, which is GCC High or DoD, but -Environment is $($cloud.Name) ($($cloud.Label)). Run with -Environment gcchigh or -Environment dod."
    } else {
        "the tenant's sign-in metadata (tenant_region_scope $(Format-TPCloudValueForMessage $RegionScope)) says it is a worldwide Microsoft Entra tenant, which is commercial or GCC, but -Environment is $($cloud.Name) ($($cloud.Label)). Run with -Environment commercial or -Environment gcc."
    }
    return $out
}

function Get-TPCloudServiceCatalog {
    <#
    .SYNOPSIS
        The services a cloud's NotReadServices / NotReadAppOnlyServices name:
        the label the deliverables use, the raw-data keys their collectors set
        (the controls.json CollectorDependency values) and the
        Get-TPResourceToken resource that reads them ('' for none).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    return [ordered]@{
        PowerPlatform        = [ordered]@{ Label = 'Power Platform and Copilot Studio'; Keys = [string[]]@('PowerPlatform', 'CopilotStudio'); TokenResource = 'PowerPlatform' }
        DefenderEndpoint     = [ordered]@{ Label = 'Microsoft Defender for Endpoint'; Keys = [string[]]@('DefenderEndpoint-Devices'); TokenResource = 'DefenderEndpoint' }
        AzureResourceManager = [ordered]@{ Label = 'Azure Resource Manager (Microsoft Sentinel and Azure Monitor)'; Keys = [string[]]@('Azure-Monitoring'); TokenResource = 'AzureResourceManager' }
        Teams                = [ordered]@{ Label = 'Microsoft Teams'; Keys = [string[]]@('Teams'); TokenResource = '' }
    }
}

function Get-TPCloudUnreadService {
    <#
    .SYNOPSIS
        The services this tool does not read in one cloud, each with its
        raw-data keys and the sentence that says why (Note, which starts with
        "Not available in this Microsoft cloud:"). Empty for commercial.
    .PARAMETER AppOnly
        The run signs in with a certificate (app-only), which adds the
        services only that sign-in cannot reach in the cloud (Teams in GCC
        High and DoD).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('commercial', 'gcc', 'gcchigh', 'dod')]
        [string] $Environment,
        [switch] $AppOnly
    )
    $cloud   = Get-TPCloudEnvironment -Name $Environment
    $catalog = Get-TPCloudServiceCatalog
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($n in @($cloud.NotReadServices)) { $names.Add([string]$n) }
    if ($AppOnly) { foreach ($n in @($cloud.NotReadAppOnlyServices)) { if (-not $names.Contains([string]$n)) { $names.Add([string]$n) } } }
    foreach ($n in $names) {
        $svc = $catalog[$n]
        [ordered]@{
            Service = $n
            Label   = [string]$svc.Label
            Keys    = [string[]]@($svc.Keys)
            Note    = Get-TPCloudUnavailableNote -Environment $cloud.Name -Service $n
        }
    }
}

function Get-TPCloudUnavailableNote {
    <#
    .SYNOPSIS
        The one sentence that says a service is not read in a cloud, for the
        coverage note, the finding detail and the scope section.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('commercial', 'gcc', 'gcchigh', 'dod')]
        [string] $Environment,
        [Parameter(Mandatory)] [string] $Service
    )
    $cloud = Get-TPCloudEnvironment -Name $Environment
    $svc = (Get-TPCloudServiceCatalog)[$Service]
    if ($null -eq $svc) { throw "Unknown service '$Service' (Get-TPCloudServiceCatalog)." }
    $where = "$($cloud.Label) (-Environment $($cloud.Name))"
    if (@($cloud.NotReadAppOnlyServices) -contains $Service -and @($cloud.NotReadServices) -notcontains $Service) {
        return "$script:TPCloudUnavailablePrefix the certificate (app-only) sign-in of $($svc.Label) has no cloud parameter, so this tool does not read it in $where with an app-only sign-in; an interactive run reads it."
    }
    return "$script:TPCloudUnavailablePrefix this tool reads $($svc.Label) only from the worldwide endpoints, and this run is set to $where."
}

function Test-TPCloudUnavailableNote {
    <#
    .SYNOPSIS
        True when a text is a "not available in this Microsoft cloud" sentence
        from Get-TPCloudUnavailableNote (a coverage note or a finding detail
        that starts with one).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    return $Text.StartsWith($script:TPCloudUnavailablePrefix, [System.StringComparison]::Ordinal)
}

function Test-TPCloudServiceRead {
    <#
    .SYNOPSIS
        True when this tool reads the service in the cloud (for that sign-in).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('commercial', 'gcc', 'gcchigh', 'dod')]
        [string] $Environment,
        [Parameter(Mandatory)] [string] $Service,
        [switch] $AppOnly
    )
    return (@(Get-TPCloudUnreadService -Environment $Environment -AppOnly:$AppOnly | Where-Object { $_.Service -ceq $Service }).Count -eq 0)
}

function Set-TPRunCloudEnvironment {
    <#
    .SYNOPSIS
        Records the cloud the current run was set to (Connect-TPServices
        -Environment). Clear-TPState resets it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('commercial', 'gcc', 'gcchigh', 'dod')]
        [string] $Name
    )
    $script:TPRunCloudEnvironment = $Name.ToLowerInvariant()
}

function Get-TPRunCloudEnvironment {
    <#
    .SYNOPSIS
        The cloud the current run was set to, or '' when no run set one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $v = Get-Variable -Name TPRunCloudEnvironment -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    return [string]$v
}

function Get-TPRunCloud {
    <#
    .SYNOPSIS
        The connection values of the cloud the run's non-Graph reads go to:
        the run's cloud (-Environment, Get-TPRunCloudEnvironment); without
        one, the cloud of the signed-in Graph session (Global reads as
        commercial); without either, commercial, the hosts this tool has
        always called. With no Graph session no token is issued either
        (Get-TPResourceToken needs its sign-in mode), so nothing is read.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    $name = Get-TPRunCloudEnvironment
    if ($name) { return (Get-TPCloudEnvironment -Name $name) }
    $session = Find-TPCloudEnvironmentByGraph -GraphEnvironment (Get-TPConnectedGraphEnvironment)
    if ($null -ne $session) { return $session }
    return (Get-TPCloudEnvironment -Name 'commercial')
}

function Get-TPConnectedGraphEnvironment {
    <#
    .SYNOPSIS
        The Environment of the signed-in Microsoft Graph session (Global,
        USGov, USGovDoD, ...), or '' when there is no session or it does not
        say. Unknown is never read as Global: Resolve-TPGraphUri then follows
        the run's cloud (Get-TPRunCloudEnvironment).
    .NOTES
        Read through Get-TPSignInContext, the one Get-MgContext read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return [string](Get-TPObjectField -Item (Get-TPSignInContext) -Key 'Environment' -Default '')
}

function Find-TPCloudEnvironmentByGraph {
    <#
    .SYNOPSIS
        The cloud whose Graph environment is this one (USGov is gcchigh,
        USGovDoD is dod), or $null. Global is shared by commercial and GCC,
        which connect alike, and is returned as commercial: a caller that must
        tell them apart reads the run's cloud (Get-TPRunCloudEnvironment).
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string] $GraphEnvironment)
    if ([string]::IsNullOrEmpty($GraphEnvironment)) { return $null }
    foreach ($rec in (Get-TPCloudEnvironmentTable).Values) {
        if ($rec.GraphEnvironment -eq $GraphEnvironment) { return (Get-TPCloudEnvironment -Name $rec.Name) }
    }
    return $null
}

function Resolve-TPGraphUri {
    <#
    .SYNOPSIS
        A Graph request URI written for the worldwide host
        (https://graph.microsoft.com/...) moved to the Graph host of the cloud
        the session is signed in to. Any other URI, and every URI when the
        session is worldwide or its cloud is not one of this tool's, is
        returned unchanged.
    .NOTES
        A session that does not say its cloud is unknown, never Global: the
        run's cloud (Get-TPRunCloudEnvironment) decides. With neither there is
        no signed-in session to send the request to, and the URI is returned
        as written for the Graph SDK to refuse.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Uri,
        # The signed-in session's Graph environment; read from the session
        # when not given.
        [AllowNull()] [AllowEmptyString()] [string] $GraphEnvironment = $null
    )
    $worldwide = 'https://graph.microsoft.com/'
    if (-not $Uri.StartsWith($worldwide, [System.StringComparison]::OrdinalIgnoreCase)) { return $Uri }
    if (-not $PSBoundParameters.ContainsKey('GraphEnvironment')) { $GraphEnvironment = Get-TPConnectedGraphEnvironment }
    $cloud = $null
    if (-not [string]::IsNullOrEmpty($GraphEnvironment)) {
        $cloud = Find-TPCloudEnvironmentByGraph -GraphEnvironment $GraphEnvironment
    } else {
        $runCloud = Get-TPRunCloudEnvironment
        if ($runCloud) { $cloud = Get-TPCloudEnvironment -Name $runCloud }
    }
    if ($null -eq $cloud -or $cloud.GraphEnvironment -eq 'Global') { return $Uri }
    return [string]$cloud.GraphHost + '/' + $Uri.Substring($worldwide.Length)
}

function Set-TPCloudUnavailableNote {
    <#
    .SYNOPSIS
        Starts the Detail of each not-assessed finding whose control reads a
        service this run's cloud does not read with that cloud's sentence
        ("Not available in this Microsoft cloud: ..."), so the finding says
        why. Changes only that Detail text: no finding's State, no verdict
        and no score; idempotent. Returns the number of findings changed.
    .PARAMETER Findings
        Findings to annotate in place. Defaults to the module's findings;
        -FromResults passes the findings it loaded.
    .PARAMETER Coverage
        Coverage to read the cloud notes from. Defaults to the module's.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [object[]] $Findings,
        [AllowNull()] [System.Collections.IDictionary] $Coverage
    )
    Initialize-TPState
    $cov = if ($PSBoundParameters.ContainsKey('Coverage')) { $Coverage } else { Get-TPCoverage }
    if ($null -eq $cov) { return 0 }
    $noteByKey = @{}
    foreach ($k in @($cov.Keys)) {
        $entry = $cov[$k]
        if ([string](Get-TPObjectField -Item $entry -Key 'Status' -Default '') -cne 'Skipped') { continue }
        $note = [string](Get-TPObjectField -Item $entry -Key 'Note' -Default '')
        if (Test-TPCloudUnavailableNote -Text $note) { $noteByKey[[string]$k] = $note }
    }
    if ($noteByKey.Count -eq 0) { return 0 }
    $targets = if ($PSBoundParameters.ContainsKey('Findings')) { @($Findings | Where-Object { $null -ne $_ }) } else { @($script:TPFindings) }
    $changed = 0
    foreach ($f in $targets) {
        # A verdict was reached from data that was read; only a finding that
        # reached none is explained by the read that was not made.
        if ([string](Get-TPObjectField -Item $f -Key 'State' -Default '') -cne 'NotApplicable') { continue }
        $detail = [string](Get-TPObjectField -Item $f -Key 'Detail' -Default '')
        if (Test-TPCloudUnavailableNote -Text $detail) { continue }
        $ctrl = $null
        try { $ctrl = Get-TPControlById -ControlId ([string](Get-TPObjectField -Item $f -Key 'ControlId' -Default '')) } catch { $ctrl = $null }
        if ($null -eq $ctrl) { continue }
        foreach ($dep in @(Split-TPCollectorDependency ([string](Get-TPObjectField -Item $ctrl -Key 'CollectorDependency' -Default '')))) {
            if (-not $noteByKey.ContainsKey([string]$dep)) { continue }
            $f.Detail = "$($noteByKey[[string]$dep])$(if ($detail) { " $detail" })"
            $changed++
            break
        }
    }
    return $changed
}
