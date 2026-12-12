#Requires -Version 7.0
#
# Get-TPCloudEnvironment.ps1
# TenantPosture
#
# Purpose: The one definition of the Microsoft clouds an assessment can sign in
#   to (-Environment commercial | gcc | gcchigh | dod) and the connection values
#   each one needs, plus the Graph host of the session that is signed in.
#
# Data keys: none (sets and reads no raw data).
# Graph scopes: none. Cmdlets: Get-MgContext (Resolve-TPGraphUri and
#   Get-TPConnectedGraphEnvironment read the signed-in session's Environment).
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
# WORLDWIDE-ONLY READS
#   The Power Platform, Defender for Endpoint and Azure Resource Manager reads
#   (Get-TPResourceToken) sign in at login.microsoftonline.com and call
#   worldwide hosts. In GCC High and DoD they are refused with the cloud named
#   (WorldwideResourceReads = $false), never requested from the wrong cloud.

function Get-TPCloudEnvironmentTable {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    $worldwide = [ordered]@{
        GraphEnvironment                    = 'Global'
        GraphHost                           = 'https://graph.microsoft.com'
        LoginHost                           = 'https://login.microsoftonline.com'
        ExchangeEnvironmentName             = 'O365Default'
        ComplianceConnectionUri             = ''
        ComplianceAuthorizationEndpointUri  = ''
        TeamsEnvironmentName                = ''
        SharePointRegion                    = 'Default'
        WorldwideResourceReads              = $true
    }
    $table = [ordered]@{}
    foreach ($row in @(
            @{ Name = 'commercial'; Label = 'Microsoft 365 commercial'; Values = $worldwide }
            @{ Name = 'gcc'; Label = 'Microsoft 365 GCC'; Values = $worldwide }
            @{ Name = 'gcchigh'; Label = 'Microsoft 365 GCC High (US Government L4)'; Values = [ordered]@{
                    GraphEnvironment                   = 'USGov'
                    GraphHost                          = 'https://graph.microsoft.us'
                    LoginHost                          = 'https://login.microsoftonline.us'
                    ExchangeEnvironmentName            = 'O365USGovGCCHigh'
                    ComplianceConnectionUri            = 'https://ps.compliance.protection.office365.us/powershell-liveid/'
                    ComplianceAuthorizationEndpointUri = 'https://login.microsoftonline.us/organizations'
                    TeamsEnvironmentName               = 'TeamsGCCH'
                    SharePointRegion                   = 'ITAR'
                    WorldwideResourceReads             = $false
                } }
            @{ Name = 'dod'; Label = 'Microsoft 365 DoD (US Government L5)'; Values = [ordered]@{
                    GraphEnvironment                   = 'USGovDoD'
                    GraphHost                          = 'https://dod-graph.microsoft.us'
                    LoginHost                          = 'https://login.microsoftonline.us'
                    ExchangeEnvironmentName            = 'O365USGovDoD'
                    ComplianceConnectionUri            = 'https://l5.ps.compliance.protection.office365.us/powershell-liveid/'
                    ComplianceAuthorizationEndpointUri = 'https://login.microsoftonline.us/organizations'
                    TeamsEnvironmentName               = 'TeamsDOD'
                    SharePointRegion                   = 'ITAR'
                    WorldwideResourceReads             = $false
                } }
        )) {
        $rec = [ordered]@{ Name = $row.Name; Label = $row.Label }
        foreach ($k in $row.Values.Keys) { $rec[$k] = $row.Values[$k] }
        $table[$row.Name] = $rec
    }
    return $table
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

function Get-TPConnectedGraphEnvironment {
    <#
    .SYNOPSIS
        The Environment of the signed-in Microsoft Graph session (Global,
        USGov, USGovDoD, ...), or '' when there is no session or it does not
        say. Unknown is never read as Global.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $ctx = $null
    try { $ctx = Get-MgContext -ErrorAction Stop } catch { $ctx = $null }
    if ($null -eq $ctx) { return '' }
    return [string](Get-TPObjectField -Item $ctx -Key 'Environment' -Default '')
}

function Find-TPCloudEnvironmentByGraph {
    <#
    .SYNOPSIS
        The cloud whose Graph environment is this one (USGov is gcchigh,
        USGovDoD is dod), or $null. Global is shared by commercial and GCC,
        which connect alike, and is returned as commercial.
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
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Uri,
        # The signed-in session's Graph environment; read from Get-MgContext
        # when not given.
        [AllowNull()] [AllowEmptyString()] [string] $GraphEnvironment = $null
    )
    $worldwide = 'https://graph.microsoft.com/'
    if (-not $Uri.StartsWith($worldwide, [System.StringComparison]::OrdinalIgnoreCase)) { return $Uri }
    if (-not $PSBoundParameters.ContainsKey('GraphEnvironment')) { $GraphEnvironment = Get-TPConnectedGraphEnvironment }
    if ([string]::IsNullOrEmpty($GraphEnvironment) -or $GraphEnvironment -eq 'Global') { return $Uri }
    $cloud = Find-TPCloudEnvironmentByGraph -GraphEnvironment $GraphEnvironment
    if ($null -eq $cloud) { return $Uri }
    return [string]$cloud.GraphHost + '/' + $Uri.Substring($worldwide.Length)
}
