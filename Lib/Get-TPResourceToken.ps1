#Requires -Version 7.6
#
# Get-TPResourceToken.ps1
# TenantPosture
#
# Purpose: An access token for one non-Graph resource from a closed set,
#   obtained the way the run signed in (delegated, app-only certificate or
#   managed identity) and held in memory only.
#
# Data keys: none (sets and reads no raw data).
# Endpoints: the sign-in host of the run's cloud (LoginHost of
#   Get-TPRunCloud: login.microsoftonline.com, or login.microsoftonline.us in
#   GCC High and DoD) for MSAL (the delegated public client and the app-only
#   certificate client); the local managed-identity endpoint
#   ($env:IDENTITY_ENDPOINT, Azure Automation). No resource API is called here.
# Permissions: none of its own. Each resource's caller names the permission
#   its read needs (Defender for Endpoint: WindowsDefenderATP Machine.Read.All;
#   Azure Resource Manager: the Azure RBAC role in
#   Onboard/TenantPosture-AzureMonitoringReader.json).
# Cmdlets: Get-MgContext (sign-in mode, tenant, application ID, certificate
#   thumbprint and cloud of the run's Graph sign-in), Invoke-RestMethod
#   (managed identity only). Each resource below is requested from the
#   sign-in host of the run's cloud, for that cloud's audience
#   (Get-TPRunCloud, Lib/Get-TPCloudEnvironment.ps1). A resource whose service
#   this tool does not read in the run's cloud (Get-TPCloudUnreadService) is
#   refused with the cloud named.
#
# THE CLOSED SET (Get-TPTokenResource; values for commercial, the other
#   clouds' in Get-TPCloudEnvironmentTable)
#   DefenderEndpoint      resource https://api.securitycenter.microsoft.com,
#                         scope https://api.securitycenter.microsoft.com/.default
#                         (Learn, "Create an app to access Microsoft Defender for
#                         Endpoint without a user": the token must be for this
#                         legacy audience; others get 403). App-only and managed
#                         identity only: Learn documents a delegated token only
#                         through a public app the customer registers
#                         (exposed-apis-create-app-nativeapp), not through a
#                         first-party client, so a delegated run is refused.
#                         GCC, GCC High and DoD: their API host
#                         (DefenderEndpointResource), unconfirmed.
#   AzureResourceManager  resource https://management.azure.com/, scope
#                         https://management.azure.com/.default (Learn, "Azure
#                         Monitor REST API walkthrough"). Every mode. Read by
#                         Invoke-TPCollectAzureMonitoring (Microsoft Sentinel
#                         and Azure Monitor rules). GCC High and DoD:
#                         https://management.usgovcloudapi.net/.
#   PowerPlatform         the cloud's Power Platform admin API audience or one
#                         Dataverse base URL (Test-TPPowerPlatformAudience).
#                         Delegated only, as the Power Platform collectors
#                         have always signed in. GCC, GCC High and DoD sign in
#                         with the public client Microsoft's admin module uses
#                         in that cloud (PowerPlatformClientId), unconfirmed.
#   Anything else is refused by the parameter's ValidateSet; no URL is taken
#   from a caller except a Power Platform audience, which is validated.
#
# HOW EACH MODE GETS THE TOKEN
#   Delegated:  MSAL public client 1950a258-227b-4e31-a9cf-717495945fc2 (the
#               Microsoft first-party client the Power Platform admin module
#               signs in with), or for Power Platform in GCC, GCC High and DoD
#               the cloud's PowerPlatformClientId; system browser, authority
#               pinned to the Graph tenant on the cloud's sign-in host, one
#               application per sign-in host, client and tenant with MSAL's
#               default IN-MEMORY cache, silent first. Moved here from
#               Get-TPPowerPlatformToken, which is now a wrapper.
#   AppOnly:    MSAL confidential client built with the certificate the run's
#               Graph sign-in used (Get-MgContext CertificateThumbprint, found in
#               Cert:\CurrentUser\My, then Cert:\LocalMachine\My). MSAL signs
#               the client assertion with the certificate's key; the key never
#               leaves the certificate object and the assertion is never seen
#               here. One application per sign-in host, tenant, client and
#               certificate, with MSAL's in-memory cache.
#   ManagedIdentity: GET $env:IDENTITY_ENDPOINT?resource=<uri>&api-version=2019-08-01
#               with X-IDENTITY-HEADER: $env:IDENTITY_HEADER and Metadata: true
#               (Learn, "Use a system-assigned managed identity for an Azure
#               Automation account"; the pattern Cloud/Invoke-TPCloudRunbook.ps1
#               uses for storage). A managed identity reaches only its own
#               tenant (Learn, managed identities FAQ).
#
# FAILURES
#   Every failure throws an ErrorRecord with FullyQualifiedErrorId
#   'TPResourceTokenFailed' whose message this file wrote: the MSAL error code,
#   the AADSTS number and the HTTP status at most (ConvertTo-TPTokenErrorText,
#   Format-TPGraphError), never a token, a client assertion, a response body or
#   a header. A caller may record that message; any other error it catches is
#   formatted with Format-TPGraphError instead.
#

$script:TPMsalPublicClientId = '1950a258-227b-4e31-a9cf-717495945fc2'
# One public client application per sign-in host, client and tenant
# (delegated), and one confidential client application per sign-in host,
# tenant, client and certificate (app-only), for the
# life of the PowerShell session. MSAL's default token caches are in memory;
# nothing is written to disk.
$script:TPMsalPublicApps       = @{}
$script:TPMsalConfidentialApps = @{}

function Get-TPSignInContext {
    <#
    .SYNOPSIS
        How this run signed in to Microsoft Graph: Mode (Delegated, AppOnly,
        ManagedIdentity, or $null when it is not known), TenantId, ClientId,
        CertificateThumbprint, Account and Environment (the Graph cloud: Global,
        USGov, USGovDoD; '' when not known, never assumed Global), read from
        Get-MgContext. The one Get-MgContext read the cloud helpers use too
        (Get-TPConnectedGraphEnvironment).
    .NOTES
        Get-MgContext documents AuthType (Delegated or AppOnly), ClientId,
        TenantId, CertificateThumbprint and Account. A managed identity is
        reported through AuthType or TokenCredentialType depending on the SDK
        version, so either one naming a managed identity is read as one. An
        AuthType that is neither is unknown, never Delegated.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    $out = [ordered]@{ Mode = $null; TenantId = ''; ClientId = ''; CertificateThumbprint = ''; Account = ''; Environment = '' }
    $ctx = $null
    try { $ctx = Get-MgContext -ErrorAction Stop } catch { $ctx = $null }
    if ($null -eq $ctx) { return $out }
    $auth = [string](Get-TPObjectField -Item $ctx -Key 'AuthType' -Default '')
    $cred = [string](Get-TPObjectField -Item $ctx -Key 'TokenCredentialType' -Default '')
    # The same reading as the Power Platform collectors' app-only check.
    if ($auth -eq 'ManagedIdentity' -or $cred -eq 'ManagedIdentity') { $out.Mode = 'ManagedIdentity' }
    elseif ($auth -eq 'AppOnly') { $out.Mode = 'AppOnly' }
    elseif ($auth -eq 'Delegated') { $out.Mode = 'Delegated' }
    $out.TenantId              = [string](Get-TPObjectField -Item $ctx -Key 'TenantId' -Default '')
    $out.ClientId              = [string](Get-TPObjectField -Item $ctx -Key 'ClientId' -Default '')
    $out.CertificateThumbprint = [string](Get-TPObjectField -Item $ctx -Key 'CertificateThumbprint' -Default '')
    $out.Account               = [string](Get-TPObjectField -Item $ctx -Key 'Account' -Default '')
    $out.Environment           = [string](Get-TPObjectField -Item $ctx -Key 'Environment' -Default '')
    return $out
}

function Get-TPTokenResource {
    <#
    .SYNOPSIS
        One entry of the closed set: the resource URI a managed identity asks
        for, the MSAL scope, and the sign-in modes it may be requested in.
        $null for a name outside the set or an invalid Power Platform audience.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Resource,
        [AllowNull()] [AllowEmptyString()] [string] $Audience,
        # The cloud's connection values (Get-TPCloudEnvironment); the run's
        # cloud (Get-TPRunCloud) when not given.
        [AllowNull()] [System.Collections.IDictionary] $Cloud
    )
    if ($null -eq $Cloud) { $Cloud = Get-TPRunCloud }
    $login = [string]$Cloud.LoginHost
    switch -CaseSensitive ($Resource) {
        'DefenderEndpoint' {
            $r = [string]$Cloud.DefenderEndpointResource
            return [ordered]@{ Name = 'DefenderEndpoint'; Label = 'Defender for Endpoint'
                ResourceUri = $r
                Scope = "$r/.default"
                LoginHost = $login; ClientId = ''
                Modes = @('AppOnly', 'ManagedIdentity') }
        }
        'AzureResourceManager' {
            $h = [string]$Cloud.AzureResourceManagerHost
            return [ordered]@{ Name = 'AzureResourceManager'; Label = 'Azure Resource Manager'
                ResourceUri = "$h/"
                Scope = "$h/.default"
                LoginHost = $login; ClientId = ''
                Modes = @('Delegated', 'AppOnly', 'ManagedIdentity') }
        }
        'PowerPlatform' {
            $aud = if ($Audience) { $Audience } else { [string]$Cloud.PowerPlatformAudience }
            if (-not (Get-Command Test-TPPowerPlatformAudience -ErrorAction SilentlyContinue)) { return $null }
            if (-not (Test-TPPowerPlatformAudience -Audience $aud -Cloud $Cloud)) { return $null }
            # The admin API's resource ends in '/', so its scope reads
            # 'https://service.powerapps.com//.default'; a Dataverse scope is
            # 'https://<host>/.default'.
            return [ordered]@{ Name = 'PowerPlatform'; Label = 'Power Platform'
                ResourceUri = $aud
                Scope = "$aud/.default"
                LoginHost = $login; ClientId = [string]$Cloud.PowerPlatformClientId
                Modes = @('Delegated') }
        }
    }
    return $null
}

function New-TPResourceTokenError {
    # The one error this file throws: a message it wrote, under an id a caller
    # can recognize (see FAILURES in the header).
    [CmdletBinding()]
    [OutputType([System.Management.Automation.ErrorRecord])]
    param([Parameter(Mandatory)] [string] $Message)
    return [System.Management.Automation.ErrorRecord]::new(
        [System.InvalidOperationException]::new($Message), 'TPResourceTokenFailed',
        [System.Management.Automation.ErrorCategory]::AuthenticationError, $null)
}

function ConvertTo-TPTokenErrorText {
    <#
    .SYNOPSIS
        A failed MSAL call as text safe to keep: the MSAL error code, the
        AADSTS number and the HTTP status, read from the exception chain.
        Never the exception message, which can carry the service's response.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowNull()] [object] $ErrorRecord)
    $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } elseif ($ErrorRecord -is [System.Exception]) { $ErrorRecord } else { $null }
    $code = ''; $aadsts = ''; $status = $null; $canceled = $false; $type = ''
    $queue = [System.Collections.Generic.Queue[System.Exception]]::new()
    if ($null -ne $ex) { $queue.Enqueue($ex) }
    $seen = 0
    while ($queue.Count -gt 0 -and $seen -lt 10) {
        $e = $queue.Dequeue(); $seen++
        $name = $e.GetType().Name
        if ($name -notin @('MethodInvocationException', 'RuntimeException', 'AggregateException')) { $type = $name }
        if ($e -is [System.OperationCanceledException]) { $canceled = $true }
        $c = [string](Get-TPObjectField -Item $e -Key 'ErrorCode' -Default '')
        if (-not $code -and $c -match '^[A-Za-z0-9_.\-]{1,80}$') { $code = $c }
        if (-not $aadsts -and [string]$e.Message -match '\bAADSTS(\d{4,7})\b') { $aadsts = "AADSTS$($Matches[1])" }
        $s = Get-TPObjectField -Item $e -Key 'StatusCode' -Default $null
        if ($null -eq $status -and $null -ne $s -and "$s" -match '^\d{3}$') { $status = [int]"$s" }
        if ($e -is [System.AggregateException]) { foreach ($i in $e.InnerExceptions) { if ($null -ne $i) { $queue.Enqueue($i) } } }
        elseif ($null -ne $e.InnerException) { $queue.Enqueue($e.InnerException) }
    }
    if ($canceled -and -not $code) { return 'the sign-in timed out or was canceled' }
    $parts = [System.Collections.Generic.List[string]]::new()
    if ($code)   { $parts.Add("MSAL error $code") }
    if ($aadsts) { $parts.Add($aadsts) }
    if ($null -ne $status -and $status -ge 100 -and $status -le 599) { $parts.Add("HTTP $status") }
    if ($parts.Count -eq 0) { return "no error code ($(if ($type) { $type } else { 'unknown' }))" }
    return ($parts -join ', ')
}

function Import-TPMsalLibrary {
    <#
    .SYNOPSIS
        $true when the MSAL (Microsoft.Identity.Client) types can be used.
    .NOTES
        Graph loads its own MSAL into a private assembly load context that
        PowerShell cannot resolve types from. Exchange Online usually puts one
        in the shared context first; if not, load the copy that ships with
        Microsoft.Graph.Authentication (same files, no child process).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    if ('Microsoft.Identity.Client.PublicClientApplicationBuilder' -as [type]) { return $true }
    $graphMod = Get-Module Microsoft.Graph.Authentication | Select-Object -First 1
    if (-not $graphMod) { $graphMod = Get-Module -ListAvailable Microsoft.Graph.Authentication | Sort-Object Version -Descending | Select-Object -First 1 }
    if ($graphMod) {
        $dep = Join-Path $graphMod.ModuleBase 'Dependencies'
        foreach ($dll in @((Join-Path $dep 'Microsoft.IdentityModel.Abstractions.dll'), (Join-Path $dep 'Core' 'Microsoft.Identity.Client.dll'))) {
            if (Test-Path -LiteralPath $dll) {
                try { Add-Type -LiteralPath $dll -ErrorAction Stop } catch { Write-Verbose "MSAL load: $dll ($($_.Exception.GetType().Name))" }
            }
        }
    }
    return [bool](('Microsoft.Identity.Client.PublicClientApplicationBuilder' -as [type]) -and ('Microsoft.Identity.Client.Prompt' -as [type]))
}

function New-TPMsalPublicClient {
    # The delegated MSAL application for one tenant (system browser redirect).
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $TenantId,
        # The cloud's sign-in host (LoginHost of Get-TPCloudEnvironmentTable);
        # the worldwide one by default.
        [ValidateScript({ Test-TPCloudSettingValue -Name 'LoginHost' -Value $_ })]
        [string] $LoginHost = 'https://login.microsoftonline.com',
        # '' for the default public client ($script:TPMsalPublicClientId).
        [AllowEmptyString()] [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
        [string] $ClientId = ''
    )
    if (-not (Import-TPMsalLibrary)) {
        throw (New-TPResourceTokenError 'the Microsoft sign-in library (Microsoft.Identity.Client) could not be loaded from Microsoft.Graph.Authentication')
    }
    $builder = 'Microsoft.Identity.Client.PublicClientApplicationBuilder' -as [type]
    $b = $builder::Create($(if ($ClientId) { $ClientId } else { $script:TPMsalPublicClientId }))
    $b = $b.WithAuthority("$LoginHost/$TenantId")
    $b = $b.WithRedirectUri('http://localhost')
    return $b.Build()
}

function New-TPMsalConfidentialClient {
    # The app-only MSAL application: the run's app, signing with the
    # certificate object (its private key is used in place, never exported).
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $TenantId,
        [Parameter(Mandatory)] [string] $ClientId,
        [Parameter(Mandatory)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        # The cloud's sign-in host (LoginHost of Get-TPCloudEnvironmentTable).
        [ValidateScript({ Test-TPCloudSettingValue -Name 'LoginHost' -Value $_ })]
        [string] $LoginHost = 'https://login.microsoftonline.com'
    )
    if (-not (Import-TPMsalLibrary) -or -not ('Microsoft.Identity.Client.ConfidentialClientApplicationBuilder' -as [type])) {
        throw (New-TPResourceTokenError 'the Microsoft sign-in library (Microsoft.Identity.Client) could not be loaded from Microsoft.Graph.Authentication')
    }
    $builder = 'Microsoft.Identity.Client.ConfidentialClientApplicationBuilder' -as [type]
    $b = $builder::Create($ClientId)
    $b = $b.WithCertificate($Certificate)
    $b = $b.WithAuthority("$LoginHost/$TenantId")
    return $b.Build()
}

function Find-TPSigningCertificate {
    <#
    .SYNOPSIS
        The certificate with this thumbprint from Cert:\CurrentUser\My, then
        Cert:\LocalMachine\My (where Connect-MgGraph -CertificateThumbprint
        finds it), or $null. The stores are opened read-only.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param([Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F]{40}$')] [string] $Thumbprint)
    foreach ($loc in @([System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)) {
        $store = $null
        try {
            $store = [System.Security.Cryptography.X509Certificates.X509Store]::new([System.Security.Cryptography.X509Certificates.StoreName]::My, $loc)
            $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
            $found = $store.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $Thumbprint, $false)
            if ($found.Count -gt 0) { return $found[0] }
        } catch {
            # A store that does not exist on this platform (LocalMachine\My on
            # Linux) or cannot be opened holds no certificate for this run.
            Write-Verbose "Certificate store $loc\My not read ($($_.Exception.GetType().Name))"
        } finally {
            if ($null -ne $store) { $store.Close() }
        }
    }
    return $null
}

function Get-TPResourceToken {
    <#
    .SYNOPSIS
        An access token for one resource of the closed set, in the run's
        sign-in mode. Returns the token as a string, held only by the caller.
    .PARAMETER Resource
        DefenderEndpoint, AzureResourceManager or PowerPlatform. Nothing else.
    .PARAMETER Audience
        PowerPlatform only: the admin API (default) or one Dataverse base URL,
        validated by Test-TPPowerPlatformAudience.
    .PARAMETER SignIn
        The run's sign-in (Get-TPSignInContext, the default). The delegated
        Power Platform wrapper passes its own tenant and login hint.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('DefenderEndpoint', 'AzureResourceManager', 'PowerPlatform', IgnoreCase = $false)]
        [string] $Resource,

        [string] $Audience,

        [AllowNull()] [System.Collections.IDictionary] $SignIn,

        [ValidateRange(1, 600)] [int] $TimeoutSeconds = 180
    )
    # The run's cloud decides the sign-in host and the audience (-Environment,
    # recorded by Connect-TPServices); without one, the signed-in Graph
    # session's (Global reads as commercial, the default).
    $cloud = Get-TPRunCloud
    $res = Get-TPTokenResource -Resource $Resource -Audience $Audience -Cloud $cloud
    if ($null -eq $res) {
        if ($Resource -ceq 'PowerPlatform') { throw (New-TPResourceTokenError "refused: '$Audience' is not the Power Platform admin API or a Dataverse environment URL") }
        throw (New-TPResourceTokenError "refused: '$Resource' is not a resource this tool requests tokens for")
    }
    # A service this tool does not read in the run's cloud
    # (Get-TPCloudUnreadService, Lib/Get-TPCloudEnvironment.ps1) is refused
    # here with the cloud's sentence. The entry point does not run those
    # collectors at all; this is the backstop.
    $catalog = Get-TPCloudServiceCatalog
    $unread = @(Get-TPCloudUnreadService -Environment ([string]$cloud.Name) | Where-Object { [string]$catalog[$_.Service].TokenResource -ceq $res.Name })
    if ($unread.Count -gt 0) { throw (New-TPResourceTokenError "refused: $($unread[0].Note)") }
    if ($null -eq $SignIn) { $SignIn = Get-TPSignInContext }
    $mode = [string](Get-TPObjectField -Item $SignIn -Key 'Mode' -Default '')
    if (-not $mode) {
        throw (New-TPResourceTokenError "no $($res.Label) token requested: the sign-in mode of this run is not known (no Graph sign-in context)")
    }
    if ($mode -notin @($res.Modes)) {
        if ($res.Name -eq 'DefenderEndpoint' -and $mode -eq 'Delegated') {
            throw (New-TPResourceTokenError 'refused: Defender for Endpoint needs an app-only or managed-identity sign-in; Microsoft documents no delegated token for it through a first-party client')
        }
        throw (New-TPResourceTokenError "refused: $($res.Label) is not read with the $mode sign-in")
    }
    $guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    $scopes = [string[]]@($res.Scope)

    switch ($mode) {
        'ManagedIdentity' {
            $endpoint = [string]$env:IDENTITY_ENDPOINT
            $secret   = [string]$env:IDENTITY_HEADER
            if (-not $endpoint -or -not $secret) {
                throw (New-TPResourceTokenError 'no managed-identity endpoint in this environment (IDENTITY_ENDPOINT and IDENTITY_HEADER are not set); run as an Azure Automation runbook with a system-assigned managed identity')
            }
            $u = $null
            if (-not [uri]::TryCreate($endpoint, [System.UriKind]::Absolute, [ref]$u) -or $u.Scheme -notin @('http', 'https') -or $u.UserInfo -or $u.Fragment) {
                throw (New-TPResourceTokenError 'IDENTITY_ENDPOINT is not an absolute http or https URL without user information')
            }
            $sep = if ($u.Query) { '&' } else { '?' }
            $uri = '{0}{1}resource={2}&api-version=2019-08-01' -f $endpoint, $sep, [uri]::EscapeDataString($res.ResourceUri)
            $resp = $null
            try {
                $resp = Invoke-RestMethod -Method Get -Uri $uri -Headers @{ 'X-IDENTITY-HEADER' = $secret; Metadata = 'true' } -MaximumRedirection 0 -TimeoutSec 30 -ErrorAction Stop -Debug:$false
            } catch {
                throw (New-TPResourceTokenError "the managed-identity token request for $($res.Label) failed: $(Format-TPGraphError -ErrorRecord $_)")
            }
            $tok = [string](Get-TPObjectField -Item $resp -Key 'access_token' -Default '')
            if (-not $tok) { throw (New-TPResourceTokenError "the managed-identity endpoint returned no $($res.Label) access token") }
            # The endpoint echoes the resource it issued for; a different one
            # is a token for something else.
            $issuedFor = [string](Get-TPObjectField -Item $resp -Key 'resource' -Default '')
            if ($issuedFor -and $issuedFor.TrimEnd('/') -ne $res.ResourceUri.TrimEnd('/')) {
                throw (New-TPResourceTokenError "the managed-identity endpoint issued a token for another resource, not $($res.Label)")
            }
            return $tok
        }
        'AppOnly' {
            $tenant = [string](Get-TPObjectField -Item $SignIn -Key 'TenantId' -Default '')
            $client = [string](Get-TPObjectField -Item $SignIn -Key 'ClientId' -Default '')
            $thumb  = [string](Get-TPObjectField -Item $SignIn -Key 'CertificateThumbprint' -Default '')
            if ($tenant -notmatch $guid -or $client -notmatch $guid -or $thumb -notmatch '^[0-9a-fA-F]{40}$') {
                throw (New-TPResourceTokenError "no $($res.Label) token requested: the app-only sign-in's tenant ID, application ID or certificate thumbprint is not in the Graph context")
            }
            $cert = Find-TPSigningCertificate -Thumbprint $thumb
            if ($null -eq $cert) { throw (New-TPResourceTokenError "certificate $thumb was not found in Cert:\CurrentUser\My or Cert:\LocalMachine\My") }
            if (-not $cert.HasPrivateKey) { throw (New-TPResourceTokenError "certificate $thumb has no private key in this certificate store") }
            $key = ('{0}|{1}|{2}|{3}' -f $res.LoginHost, $tenant, $client, $thumb).ToLowerInvariant()
            $app = $script:TPMsalConfidentialApps[$key]
            if (-not $app) {
                $app = New-TPMsalConfidentialClient -TenantId $tenant -ClientId $client -Certificate $cert -LoginHost $res.LoginHost
                $script:TPMsalConfidentialApps[$key] = $app
            }
            $cts = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($TimeoutSeconds))
            $result = $null
            try {
                $result = $app.AcquireTokenForClient($scopes).ExecuteAsync($cts.Token).GetAwaiter().GetResult()
            } catch {
                throw (New-TPResourceTokenError "the app-only $($res.Label) token request failed: $(ConvertTo-TPTokenErrorText -ErrorRecord $_)")
            } finally {
                $cts.Dispose()
            }
            if (-not $result -or -not [string](Get-TPObjectField -Item $result -Key 'AccessToken' -Default '')) {
                throw (New-TPResourceTokenError "no $($res.Label) access token returned")
            }
            $tokTenant = [string](Get-TPObjectField -Item $result -Key 'TenantId' -Default '')
            if ($tokTenant -and $tokTenant -ne $tenant) { throw (New-TPResourceTokenError "signed in to tenant $tokTenant, not $tenant") }
            return [string]$result.AccessToken
        }
        'Delegated' {
            $tenant = [string](Get-TPObjectField -Item $SignIn -Key 'TenantId' -Default '')
            $hint   = [string](Get-TPObjectField -Item $SignIn -Key 'Account' -Default '')
            if ($tenant -notmatch $guid) {
                throw (New-TPResourceTokenError "no $($res.Label) token requested: the delegated sign-in's tenant ID is not known")
            }
            $key = ('{0}|{1}|{2}' -f $res.LoginHost, $res.ClientId, $tenant).ToLowerInvariant()
            $app = $script:TPMsalPublicApps[$key]
            if (-not $app) {
                $app = New-TPMsalPublicClient -TenantId $tenant -LoginHost $res.LoginHost -ClientId $res.ClientId
                $script:TPMsalPublicApps[$key] = $app
            }
            $cts = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($TimeoutSeconds))
            $result = $null
            try {
                try {
                    $accounts = @($app.GetAccountsAsync().GetAwaiter().GetResult())
                    $acct = @($accounts | Where-Object { $_ -and (-not $hint -or [string]::Equals([string](Get-TPObjectField -Item $_ -Key 'Username' -Default ''), $hint, [System.StringComparison]::OrdinalIgnoreCase)) }) | Select-Object -First 1
                    if ($acct) { $result = $app.AcquireTokenSilent($scopes, $acct).ExecuteAsync($cts.Token).GetAwaiter().GetResult() }
                } catch {
                    # No cached account, or MSAL needs the user
                    # (MsalUiRequiredException): fall through to the
                    # interactive sign-in.
                    Write-Verbose "Silent token for $($res.Label) not available: $(ConvertTo-TPTokenErrorText -ErrorRecord $_)"
                    $result = $null
                }
                if (-not $result) {
                    try {
                        $req = $app.AcquireTokenInteractive($scopes)
                        $req = $req.WithUseEmbeddedWebView($false)
                        $prompt = 'Microsoft.Identity.Client.Prompt' -as [type]
                        if ($prompt) { $req = $req.WithPrompt($prompt::NoPrompt) }
                        if ($hint) { $req = $req.WithLoginHint($hint) }
                        $result = $req.ExecuteAsync($cts.Token).GetAwaiter().GetResult()
                    } catch {
                        throw (New-TPResourceTokenError "the $($res.Label) sign-in failed: $(ConvertTo-TPTokenErrorText -ErrorRecord $_)")
                    }
                }
            } finally {
                $cts.Dispose()
            }
            if (-not $result -or -not [string](Get-TPObjectField -Item $result -Key 'AccessToken' -Default '')) {
                throw (New-TPResourceTokenError 'no access token returned')
            }
            $tokTenant = [string](Get-TPObjectField -Item $result -Key 'TenantId' -Default '')
            if ($tokTenant -and $tokTenant -ne $tenant) { throw (New-TPResourceTokenError "signed in to tenant $tokTenant, not $tenant") }
            return [string]$result.AccessToken
        }
    }
    throw (New-TPResourceTokenError "refused: $($res.Label) is not read with the $mode sign-in")
}
