#Requires -Version 7.0
#
# TP.DefenderEndpointDevices.Tests.ps1
# TenantPosture
#
# Purpose: The resource-token helper (Get-TPResourceToken) in each sign-in
#   mode, and the Defender for Endpoint device read that adds context to
#   INT-2.1. MSAL is replaced by fake applications in module scope and
#   Invoke-RestMethod is mocked, so nothing leaves the machine. The real
#   collector (Invoke-TPCollectDefenderEndpointDevices) runs against the raw
#   List machines shape (Microsoft Learn example fields, @odata.context
#   included) and the real INT-2.1 evaluator reads what it stored. Covers:
#   a resource outside the closed set is refused; Defender for Endpoint is
#   never requested with a delegated sign-in; no token, client assertion or
#   response body reaches an error, raw data or an exception; the $top/$skip
#   paging, its cap, a short page carrying @odata.nextLink and a 404 on a
#   later page are Truncated; a 404 on the first page is "no device seen in
#   the retention period", never zero devices; 403 DisabledFeature and any
#   other 401/403 are Failed with their reasons, never retried; only counts
#   are kept; INT-2.1's state, severity and scope bucket are identical with
#   and without the Defender data; selection of INT-2.1 brings the read in;
#   the onboarding scripts request only Machine.Read.All and grant only to
#   Microsoft's own service principal.
#
# Data keys: the collector sets DefenderEndpoint-Devices; the real Intune
#   collector sets Intune-EndpointSecurity (Invoke-TPGraphRequest replaced).
# Graph / cmdlets: none. Get-MgContext, New-TPMsalConfidentialClient,
#   New-TPMsalPublicClient and Find-TPSigningCertificate are replaced in
#   module scope; Invoke-RestMethod is a Pester mock.

Describe 'Resource tokens and the Defender for Endpoint device read' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'

        $script:Tid    = '6f2c8a10-3b4d-4e5f-8a9b-0c1d2e3f4a5b'
        $script:Client = '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d'
        $script:Secret = 'SECRET-BODY-TEXT eyJ0eXAiOiJKV1QiLCJhbGciOi'

        # A certificate with a private key, made in memory: the app-only path
        # checks HasPrivateKey and hands the object to MSAL (faked here).
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=tp-test.invalid', $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $script:Cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
        $script:CertNoKey = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($script:Cert.RawData)
        $script:Thumb = $script:Cert.Thumbprint

        # Module-scope replacements. The real Get-TPSignInContext reads
        # Get-MgContext (not installed here); the MSAL builders and the
        # certificate store are replaced by fakes the tests set.
        # The script blocks are written inside the module's scope, so their
        # $script: variables are the module's (TP.IntuneTruth.Tests.ps1).
        & $script:Mod {
            Set-Item -Path 'function:script:Get-MgContext' -Value { [CmdletBinding()] param() $script:TPTCtx }
            Set-Item -Path 'function:script:New-TPMsalConfidentialClient' -Value {
                param([string] $TenantId, [string] $ClientId, $Certificate)
                $script:TPTBuilt.Add("confidential|$TenantId|$ClientId|$($Certificate.Thumbprint)"); $script:TPTApp
            }
            Set-Item -Path 'function:script:New-TPMsalPublicClient' -Value { param([string] $TenantId) $script:TPTBuilt.Add("public|$TenantId"); $script:TPTApp }
            Set-Item -Path 'function:script:Find-TPSigningCertificate' -Value { param([string] $Thumbprint) $script:TPTBuilt.Add("find|$Thumbprint"); $script:TPTCert }
        }

        function script:Set-Run {
            # One run's sign-in, fakes and Defender API pages; clears module state.
            param($Ctx, $App, $Cert = $script:Cert, [object[]] $Pages = @())
            Clear-TPState
            $built = [System.Collections.Generic.List[string]]::new()
            & $script:Mod { param($c, $a, $k, $b)
                $script:TPTCtx = $c; $script:TPTApp = $a; $script:TPTCert = $k; $script:TPTBuilt = $b
                $script:TPMsalPublicApps = @{}; $script:TPMsalConfidentialApps = @{}
            } $Ctx $App $Cert $built
            $script:Built = $built
            $script:Pages = @($Pages)
            $script:Calls = [System.Collections.Generic.List[object]]::new()
        }
        function script:Ctx {
            param([string] $AuthType, [string] $TokenType = '', [string] $Thumb = $script:Thumb)
            [pscustomobject]@{ AuthType = $AuthType; TokenCredentialType = $TokenType; TenantId = $script:Tid; ClientId = $script:Client
                               CertificateThumbprint = $Thumb; Account = $(if ($AuthType -eq 'Delegated') { 'admin@contoso.example' } else { $null }) }
        }

        # A confidential client application as MSAL shapes it:
        # AcquireTokenForClient(scopes).ExecuteAsync(ct) -> Task<AuthenticationResult>.
        function script:New-FakeConfidentialApp {
            param($Result, $Throw)
            $app = [pscustomobject]@{ Result = $Result; Throw = $Throw; Scopes = [System.Collections.Generic.List[string]]::new() }
            $app | Add-Member -MemberType ScriptMethod -Name AcquireTokenForClient -Value {
                param($scopes)
                foreach ($s in $scopes) { $this.Scopes.Add([string]$s) }
                $r = [pscustomobject]@{ App = $this }
                $r | Add-Member -MemberType ScriptMethod -Name ExecuteAsync -Value {
                    param($ct)
                    if ($this.App.Throw) { throw $this.App.Throw }
                    [System.Threading.Tasks.Task]::FromResult([object]$this.App.Result)
                }
                $r
            }
            $app
        }
        # A public client application: GetAccountsAsync, AcquireTokenSilent and
        # AcquireTokenInteractive with the builder methods the helper calls.
        function script:New-FakePublicApp {
            param([object[]] $Accounts = @(), $Silent, $Interactive, $InteractiveThrow)
            $app = [pscustomobject]@{ Accounts = @($Accounts); Silent = $Silent; Interactive = $Interactive; InteractiveThrow = $InteractiveThrow
                                      Log = [System.Collections.Generic.List[string]]::new() }
            $app | Add-Member -MemberType ScriptMethod -Name GetAccountsAsync -Value { [System.Threading.Tasks.Task]::FromResult([object]@($this.Accounts)) }
            $app | Add-Member -MemberType ScriptMethod -Name AcquireTokenSilent -Value {
                param($scopes, $acct)
                $this.Log.Add("silent|$($scopes -join ' ')|$($acct.Username)")
                $r = [pscustomobject]@{ App = $this }
                $r | Add-Member -MemberType ScriptMethod -Name ExecuteAsync -Value { param($ct) [System.Threading.Tasks.Task]::FromResult([object]$this.App.Silent) }
                $r
            }
            $app | Add-Member -MemberType ScriptMethod -Name AcquireTokenInteractive -Value {
                param($scopes)
                $this.Log.Add("interactive|$($scopes -join ' ')")
                $r = [pscustomobject]@{ App = $this }
                $r | Add-Member -MemberType ScriptMethod -Name WithUseEmbeddedWebView -Value { param($b) $this.App.Log.Add("embedded|$b"); $this }
                $r | Add-Member -MemberType ScriptMethod -Name WithPrompt -Value { param($p) $this.App.Log.Add('prompt'); $this }
                $r | Add-Member -MemberType ScriptMethod -Name WithLoginHint -Value { param($h) $this.App.Log.Add("hint|$h"); $this }
                $r | Add-Member -MemberType ScriptMethod -Name ExecuteAsync -Value {
                    param($ct)
                    if ($this.App.InteractiveThrow) { throw $this.App.InteractiveThrow }
                    [System.Threading.Tasks.Task]::FromResult([object]$this.App.Interactive)
                }
                $r
            }
            $app
        }
        function script:TokenResult([string] $Token, [string] $Tenant = $script:Tid) { [pscustomobject]@{ AccessToken = $Token; TenantId = $Tenant } }
        # An MSAL failure: a message carrying what must never be kept, and the
        # ErrorCode property MSAL exceptions carry.
        function script:MsalError([string] $Code, [string] $Text) {
            $ex = [System.InvalidOperationException]::new("$Text $($script:Secret)")
            $ex | Add-Member -MemberType NoteProperty -Name ErrorCode -Value $Code
            $ex
        }
        # An Invoke-RestMethod failure as PowerShell 7 reports one: the status on
        # the exception's response and the body in ErrorDetails.
        function script:HttpError([int] $Status, [string] $Code) {
            $resp = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]$Status)
            $ex = [Microsoft.PowerShell.Commands.HttpResponseException]::new("Response status code does not indicate success: $Status ($([System.Net.HttpStatusCode]$Status)).", $resp)
            $er = [System.Management.Automation.ErrorRecord]::new($ex, 'WebCmdletWebResponseException,Microsoft.PowerShell.Commands.InvokeRestMethodCommand',
                [System.Management.Automation.ErrorCategory]::InvalidOperation, $null)
            $er.ErrorDetails = [System.Management.Automation.ErrorDetails]::new(('{{"error":{{"code":"{0}","message":"{1}","target":"9c2a5e2b-1f7e-4d8a-b0c4-6e1f2a3b4c5d"}}}}' -f $Code, $script:Secret))
            $er
        }
        function script:Get-ThrownError([scriptblock] $Sb) { try { $null = & $Sb; return $null } catch { return $_ } }
        # The token functions are module-internal; call them in module scope.
        function script:Token {
            param([string] $Resource, [string] $Audience, $SignIn)
            & $script:Mod { param($r, $a, $s)
                $p = @{ Resource = $r }
                if ($a) { $p['Audience'] = $a }
                if ($null -ne $s) { $p['SignIn'] = $s }
                Get-TPResourceToken @p
            } $Resource $Audience $SignIn
        }
        function script:PPToken([hashtable] $P) { & $script:Mod { param($p) Get-TPPowerPlatformToken @p } $P }

        # One machine as List machines returns it (Learn, "Machine resource
        # type"): the fields a real response carries, of which the collector
        # may look only at osPlatform, onboardingStatus and healthStatus.
        $script:N = 0
        function script:Machine {
            param([string] $Os = 'Windows11', [string] $Onb = 'Onboarded', [string] $Health = 'Active', [switch] $NoOs, [switch] $NoHealth)
            $script:N++
            $m = [ordered]@{
                id = ('{0:x40}' -f $script:N); computerDnsName = "pc$($script:N).contoso.example"
                firstSeen = '2026-08-02T14:55:03.7791856Z'; lastSeen = '2026-12-09T07:27:36.052313Z'
                osPlatform = $Os; osProcessor = 'x64'; version = '24H2'; lastIpAddress = '192.0.2.46'; lastExternalIpAddress = '203.0.113.175'
                osBuild = 26100; healthStatus = $Health; deviceValue = 'Normal'; rbacGroupId = 140; rbacGroupName = 'Group-A'
                riskScore = 'Low'; exposureLevel = 'Medium'; isAadJoined = $true; aadDeviceId = '80fe8ff8-2624-418e-9591-41f0491218f9'
                machineTags = @('tag one'); onboardingStatus = $Onb
            }
            if ($NoOs) { $m.Remove('osPlatform') }
            if ($NoHealth) { $m.Remove('healthStatus') }
            $m | ConvertTo-Json -Compress -Depth 3
        }
        function script:Page {
            param([string[]] $Machines = @(), [string] $NextLink)
            $json = '{"@odata.context":"https://api.security.microsoft.com/api/$metadata#Machines","value":[' + ($Machines -join ',') + ']'
            if ($NextLink) { $json += ',"@odata.nextLink":"' + $NextLink + '"' }
            ($json + '}') | ConvertFrom-Json
        }
        # A full page ($top = 10,000): Windows, onboarded and active.
        $one = Machine
        $script:FullPage = Page -Machines (@($one) * 10000)

        Mock -ModuleName TenantPosture Invoke-RestMethod {
            $script:Calls.Add([pscustomobject]@{ Uri = [string]$Uri; Method = [string]$Method; Headers = $Headers; MaxRedirect = $MaximumRedirection })
            if ([string]$Uri -like 'https://api.security.microsoft.com/*') {
                $skip = if ([string]$Uri -match '\$skip=(\d+)$') { [int]$Matches[1] } else { -1 }
                $i = [int][math]::Floor($skip / 10000)
                if ($skip -lt 0 -or $i -ge $script:Pages.Count) { throw 'test: no page scripted' }
                $p = $script:Pages[$i]
                if ($p -is [System.Management.Automation.ErrorRecord]) { throw $p }
                return $p
            }
            if ($script:MiThrow) { throw $script:MiThrow }
            return $script:MiResponse
        }

        function script:Collect([int] $MaxPages = 10) { $null = Invoke-TPCollectDefenderEndpointDevices -MaxPages $MaxPages; Get-TPRawData -Key 'DefenderEndpoint-Devices' }
        function script:ApiCalls { @($script:Calls | Where-Object { $_.Uri -like 'https://api.security.microsoft.com/*' }) }
        function script:AppOnlyRun([object[]] $Pages) { Set-Run -Ctx (Ctx 'AppOnly') -App (New-FakeConfidentialApp -Result (TokenResult 'tok-app-123')) -Pages $Pages }
    }

    AfterAll {
        Clear-TPState
        Remove-Module 'TenantPosture' -Force -ErrorAction SilentlyContinue
    }

    Context 'the closed set of resources' {

        It 'refuses a resource outside the set, and a name in the wrong case' {
            Set-Run -Ctx (Ctx 'AppOnly') -App (New-FakeConfidentialApp -Result (TokenResult 'tok'))
            foreach ($r in 'Graph', 'https://graph.microsoft.com', 'defenderendpoint', 'AZURERESOURCEMANAGER', '') {
                { Token -Resource $r } | Should -Throw -Because "'$r' is not in the closed set"
            }
            & $script:Mod { Get-TPTokenResource -Resource 'Graph' } | Should -BeNullOrEmpty
            & $script:Mod { Get-TPTokenResource -Resource 'defenderendpoint' } | Should -BeNullOrEmpty
            @($script:Built).Count | Should -Be 0 -Because 'a refused resource never reaches MSAL or the certificate store'
        }

        It 'names each resource''s scope and the sign-ins it may be requested in' {
            $d = & $script:Mod { Get-TPTokenResource -Resource 'DefenderEndpoint' }
            $d.Scope | Should -BeExactly 'https://api.securitycenter.microsoft.com/.default'
            @($d.Modes) | Should -Be @('AppOnly', 'ManagedIdentity')
            $a = & $script:Mod { Get-TPTokenResource -Resource 'AzureResourceManager' }
            $a.Scope | Should -BeExactly 'https://management.azure.com/.default'
            @($a.Modes) | Should -Be @('Delegated', 'AppOnly', 'ManagedIdentity')
            (& $script:Mod { Get-TPTokenResource -Resource 'PowerPlatform' }).Scope | Should -BeExactly 'https://service.powerapps.com//.default'
        }

        It 'refuses a Power Platform audience that is not the admin API or a Dataverse URL, before any sign-in' {
            Set-Run -Ctx (Ctx 'Delegated') -App (New-FakePublicApp -Interactive (TokenResult 'tok'))
            $e = Get-ThrownError { Token -Resource PowerPlatform -Audience 'https://login.example.com' -SignIn ([ordered]@{ Mode = 'Delegated'; TenantId = $script:Tid }) }
            $e.FullyQualifiedErrorId | Should -BeExactly 'TPResourceTokenFailed'
            $e.Exception.Message | Should -Match "^refused: 'https://login\.example\.com' is not the Power Platform admin API"
            { PPToken @{ TenantId = $script:Tid; Audience = 'https://login.example.com' } } | Should -Throw "refused: 'https://login.example.com' is not the Power Platform admin API or a Dataverse environment URL"
            @($script:Built).Count | Should -Be 0
        }

        It 'refuses Defender for Endpoint with a delegated sign-in and never builds a public client for it' {
            Set-Run -Ctx (Ctx 'Delegated') -App (New-FakePublicApp -Interactive (TokenResult 'tok'))
            $e = Get-ThrownError { Token -Resource DefenderEndpoint }
            $e.FullyQualifiedErrorId | Should -BeExactly 'TPResourceTokenFailed'
            $e.Exception.Message | Should -Match '^refused: Defender for Endpoint needs an app-only or managed-identity sign-in'
            @($script:Built).Count | Should -Be 0
        }

        It 'requests nothing when the sign-in mode is not known (no Graph context, or an AuthType it does not recognize)' {
            Set-Run -Ctx $null -App (New-FakeConfidentialApp -Result (TokenResult 'tok'))
            (& $script:Mod { Get-TPSignInContext }).Mode | Should -BeNullOrEmpty
            (Get-ThrownError { Token -Resource AzureResourceManager }).Exception.Message | Should -Match 'sign-in mode of this run is not known'
            Set-Run -Ctx (Ctx 'UserProvidedAccessToken') -App (New-FakeConfidentialApp -Result (TokenResult 'tok'))
            (& $script:Mod { Get-TPSignInContext }).Mode | Should -BeNullOrEmpty -Because 'an AuthType that is neither is unknown, never Delegated'
            @($script:Built).Count | Should -Be 0
        }

        It 'refuses Power Platform with an app-only sign-in, as it has always been read delegated' {
            Set-Run -Ctx (Ctx 'AppOnly') -App (New-FakeConfidentialApp -Result (TokenResult 'tok'))
            (Get-ThrownError { Token -Resource PowerPlatform }).Exception.Message | Should -BeExactly 'refused: Power Platform is not read with the AppOnly sign-in'
            @($script:Built).Count | Should -Be 0
        }
    }

    Context 'app-only (certificate) tokens' {

        It 'builds one confidential client from the run''s tenant, app and certificate, asks for the resource''s .default scope, and reuses it' {
            $app = New-FakeConfidentialApp -Result (TokenResult 'tok-app-123')
            Set-Run -Ctx (Ctx 'AppOnly') -App $app
            Token -Resource DefenderEndpoint | Should -BeExactly 'tok-app-123'
            Token -Resource AzureResourceManager | Should -BeExactly 'tok-app-123'
            @($app.Scopes) | Should -Be @('https://api.securitycenter.microsoft.com/.default', 'https://management.azure.com/.default')
            @($script:Built | Where-Object { $_ -like 'confidential|*' }) | Should -Be @("confidential|$($script:Tid)|$($script:Client)|$($script:Thumb)")
            @($script:Built | Where-Object { $_ -like 'find|*' }).Count | Should -Be 2
        }

        It 'requests nothing without the tenant, application ID or certificate thumbprint' {
            Set-Run -Ctx (Ctx 'AppOnly' -Thumb '') -App (New-FakeConfidentialApp -Result (TokenResult 'tok'))
            (Get-ThrownError { Token -Resource DefenderEndpoint }).Exception.Message | Should -Match 'certificate thumbprint is not in the Graph context'
            @($script:Built).Count | Should -Be 0
        }

        It 'says so when the certificate is not in the store or has no private key there' {
            Set-Run -Ctx (Ctx 'AppOnly') -App (New-FakeConfidentialApp -Result (TokenResult 'tok')) -Cert $null
            (Get-ThrownError { Token -Resource DefenderEndpoint }).Exception.Message | Should -Match "certificate $($script:Thumb) was not found in Cert:\\CurrentUser\\My or Cert:\\LocalMachine\\My"
            Set-Run -Ctx (Ctx 'AppOnly') -App (New-FakeConfidentialApp -Result (TokenResult 'tok')) -Cert $script:CertNoKey
            (Get-ThrownError { Token -Resource DefenderEndpoint }).Exception.Message | Should -Match 'has no private key'
            @($script:Built | Where-Object { $_ -like 'confidential|*' }).Count | Should -Be 0
        }

        It 'keeps the MSAL error code and AADSTS number of a failure, never its message' {
            Set-Run -Ctx (Ctx 'AppOnly') -App (New-FakeConfidentialApp -Throw (MsalError 'invalid_client' 'AADSTS700027: Client assertion failed signature validation.'))
            $e = Get-ThrownError { Token -Resource DefenderEndpoint }
            $e.FullyQualifiedErrorId | Should -BeExactly 'TPResourceTokenFailed'
            $e.Exception.Message | Should -BeExactly 'the app-only Defender for Endpoint token request failed: MSAL error invalid_client, AADSTS700027'
            $e.Exception.Message | Should -Not -Match 'SECRET|eyJ|assertion'
        }

        It 'refuses a token issued for another tenant' {
            Set-Run -Ctx (Ctx 'AppOnly') -App (New-FakeConfidentialApp -Result (TokenResult 'tok' '11111111-2222-4333-8444-555555555555'))
            (Get-ThrownError { Token -Resource DefenderEndpoint }).Exception.Message | Should -Match "^signed in to tenant 11111111-2222-4333-8444-555555555555, not $($script:Tid)$"
        }
    }

    Context 'managed-identity tokens' {

        BeforeEach {
            $script:SavedEndpoint = $env:IDENTITY_ENDPOINT
            $script:SavedHeader = $env:IDENTITY_HEADER
            $env:IDENTITY_ENDPOINT = 'http://127.0.0.1:41000/msi/token'
            $env:IDENTITY_HEADER = 'mi-header-value'
            $script:MiThrow = $null
            $script:MiResponse = [pscustomobject]@{ access_token = 'tok-mi-456'; resource = 'https://api.securitycenter.microsoft.com'; token_type = 'Bearer'; expires_on = '1765400000' }
        }
        AfterEach {
            $env:IDENTITY_ENDPOINT = $script:SavedEndpoint
            $env:IDENTITY_HEADER = $script:SavedHeader
            $script:MiThrow = $null
        }

        It 'asks the local endpoint for the resource with the identity header, and never follows a redirect' {
            Set-Run -Ctx (Ctx 'AppOnly' -TokenType 'ManagedIdentity') -App $null
            (& $script:Mod { Get-TPSignInContext }).Mode | Should -Be 'ManagedIdentity' -Because 'a managed identity reported through TokenCredentialType is not a certificate sign-in'
            Token -Resource DefenderEndpoint | Should -BeExactly 'tok-mi-456'
            $c = @($script:Calls)[0]
            $c.Uri | Should -BeExactly 'http://127.0.0.1:41000/msi/token?resource=https%3A%2F%2Fapi.securitycenter.microsoft.com&api-version=2019-08-01'
            $c.Method | Should -Be 'Get'
            $c.Headers['X-IDENTITY-HEADER'] | Should -BeExactly 'mi-header-value'
            $c.MaxRedirect | Should -Be 0
            @($script:Built).Count | Should -Be 0 -Because 'a managed identity uses neither MSAL nor a certificate'
        }

        It 'adds to a query the endpoint already has, and asks Azure Resource Manager for its own resource' {
            Set-Run -Ctx (Ctx 'ManagedIdentity') -App $null
            $env:IDENTITY_ENDPOINT = 'http://127.0.0.1:41000/msi/token?client=1'
            $script:MiResponse = [pscustomobject]@{ access_token = 'tok-arm'; resource = 'https://management.azure.com/' }
            Token -Resource AzureResourceManager | Should -BeExactly 'tok-arm'
            @($script:Calls)[0].Uri | Should -BeExactly 'http://127.0.0.1:41000/msi/token?client=1&resource=https%3A%2F%2Fmanagement.azure.com%2F&api-version=2019-08-01'
        }

        It 'requests nothing without the endpoint, or with an endpoint that carries user information' {
            Set-Run -Ctx (Ctx 'ManagedIdentity') -App $null
            $env:IDENTITY_HEADER = ''
            (Get-ThrownError { Token -Resource DefenderEndpoint }).Exception.Message | Should -Match 'IDENTITY_ENDPOINT and IDENTITY_HEADER are not set'
            $env:IDENTITY_HEADER = 'mi-header-value'
            $env:IDENTITY_ENDPOINT = 'http://user:pw@127.0.0.1:41000/msi/token'
            (Get-ThrownError { Token -Resource DefenderEndpoint }).Exception.Message | Should -Match 'not an absolute http or https URL without user information'
            @($script:Calls).Count | Should -Be 0
        }

        It 'keeps only the status and error code of a failed request, and refuses a token for another resource or no token' {
            Set-Run -Ctx (Ctx 'ManagedIdentity') -App $null
            $script:MiThrow = HttpError 400 'invalid_request'
            $e = Get-ThrownError { Token -Resource DefenderEndpoint }
            $e.FullyQualifiedErrorId | Should -BeExactly 'TPResourceTokenFailed'
            $e.Exception.Message | Should -BeExactly 'the managed-identity token request for Defender for Endpoint failed: HTTP 400 (invalid_request)'
            $script:MiThrow = $null
            $script:MiResponse = [pscustomobject]@{ access_token = 'tok-other'; resource = 'https://graph.microsoft.com' }
            (Get-ThrownError { Token -Resource DefenderEndpoint }).Exception.Message | Should -Match 'issued a token for another resource'
            $script:MiResponse = [pscustomobject]@{ resource = 'https://api.securitycenter.microsoft.com' }
            (Get-ThrownError { Token -Resource DefenderEndpoint }).Exception.Message | Should -Match 'returned no Defender for Endpoint access token'
        }
    }

    Context 'delegated tokens (the Power Platform sign-in, now shared)' {

        It 'answers silently from a cached account that matches the login hint, with one public client per tenant' {
            $app = New-FakePublicApp -Accounts @([pscustomobject]@{ Username = 'ADMIN@contoso.example' }) -Silent (TokenResult 'tok-silent')
            Set-Run -Ctx $null -App $app
            PPToken @{ TenantId = $script:Tid; LoginHint = 'admin@contoso.example' } | Should -BeExactly 'tok-silent'
            PPToken @{ TenantId = $script:Tid; LoginHint = 'admin@contoso.example'; Audience = 'https://org1.crm.dynamics.com' } | Should -BeExactly 'tok-silent'
            @($app.Log) | Should -Be @('silent|https://service.powerapps.com//.default|ADMIN@contoso.example', 'silent|https://org1.crm.dynamics.com/.default|ADMIN@contoso.example')
            @($script:Built) | Should -Be @("public|$($script:Tid)")
        }

        It 'falls back to the system browser with the login hint when no cached account matches' {
            $app = New-FakePublicApp -Accounts @([pscustomobject]@{ Username = 'other@contoso.example' }) -Interactive (TokenResult 'tok-browser')
            Set-Run -Ctx $null -App $app
            PPToken @{ TenantId = $script:Tid; LoginHint = 'admin@contoso.example' } | Should -BeExactly 'tok-browser'
            @($app.Log | Where-Object { $_ -like 'silent|*' }).Count | Should -Be 0
            @($app.Log) | Should -Contain 'interactive|https://service.powerapps.com//.default'
            @($app.Log) | Should -Contain 'embedded|False'
            @($app.Log) | Should -Contain 'hint|admin@contoso.example'
        }

        It 'reports a failed sign-in by its MSAL error code only, and refuses a token from another tenant' {
            Set-Run -Ctx $null -App (New-FakePublicApp -InteractiveThrow (MsalError 'authentication_canceled' 'User canceled authentication.'))
            $e = Get-ThrownError { PPToken @{ TenantId = $script:Tid; LoginHint = 'admin@contoso.example' } }
            $e.Exception.Message | Should -BeExactly 'the Power Platform sign-in failed: MSAL error authentication_canceled'
            Set-Run -Ctx $null -App (New-FakePublicApp -Interactive (TokenResult 'tok' '11111111-2222-4333-8444-555555555555'))
            (Get-ThrownError { PPToken @{ TenantId = $script:Tid } }).Exception.Message | Should -Match "^signed in to tenant 11111111-2222-4333-8444-555555555555, not $($script:Tid)$"
            Set-Run -Ctx $null -App (New-FakePublicApp -Interactive $null)
            (Get-ThrownError { PPToken @{ TenantId = $script:Tid } }).Exception.Message | Should -BeExactly 'no access token returned'
        }

        It 'gives Azure Resource Manager a delegated token with the run''s own sign-in' {
            $app = New-FakePublicApp -Interactive (TokenResult 'tok-arm-user')
            Set-Run -Ctx (Ctx 'Delegated') -App $app
            Token -Resource AzureResourceManager | Should -BeExactly 'tok-arm-user'
            @($app.Log) | Should -Contain 'interactive|https://management.azure.com/.default'
            @($app.Log) | Should -Contain 'hint|admin@contoso.example'
        }
    }

    Context 'the Defender for Endpoint device read' {

        It 'pages with $top and $skip to a short page and keeps only counts' {
            $short = @(
                (Machine -Os 'Windows10' -Health 'Inactive'),
                (Machine -Os 'Linux'),
                (Machine -Onb 'CanBeOnboarded'),
                (Machine -NoOs),
                (Machine -Os 'macOS' -Onb 'Pending' -NoHealth)
            )
            AppOnlyRun -Pages @($script:FullPage, (Page -Machines $short))
            $raw = Collect
            $raw.Success | Should -BeTrue
            $raw.CollectorId | Should -BeExactly 'DefenderEndpoint-Devices'
            $d = $raw.Data
            $d.SectionStatus.Machines | Should -BeExactly 'Collected'
            $d.SignInMode | Should -BeExactly 'AppOnly'
            $d.PagesRead | Should -Be 2
            $d.NoDevicesInRetention | Should -BeFalse
            $d.Counts.Total | Should -Be 10005
            $d.Counts.Windows | Should -Be 10002
            $d.Counts.WindowsOnboardedActive | Should -Be 10000
            $d.Counts.PlatformNotReturned | Should -Be 1
            $d.Counts.ByOnboardingStatus.Onboarded | Should -Be 10003
            $d.Counts.ByOnboardingStatus.CanBeOnboarded | Should -Be 1
            $d.Counts.ByOnboardingStatus.Other | Should -Be 1 -Because 'a value outside the documented set is never read as a known one'
            $d.Counts.ByHealthStatus.Active | Should -Be 10003
            $d.Counts.ByHealthStatus.Inactive | Should -Be 1
            $d.Counts.ByHealthStatus.NotReturned | Should -Be 1
            @(ApiCalls | ForEach-Object { $_.Uri }) | Should -Be @(
                'https://api.security.microsoft.com/api/machines?$top=10000&$skip=0',
                'https://api.security.microsoft.com/api/machines?$top=10000&$skip=10000')
            foreach ($c in ApiCalls) {
                $c.Method | Should -Be 'Get'
                $c.Headers.Authorization | Should -BeExactly 'Bearer tok-app-123'
                $c.MaxRedirect | Should -Be 0
            }
            $json = $raw | ConvertTo-Json -Depth 10
            $json | Should -Not -Match 'contoso\.example|192\.0\.2|203\.0\.113|80fe8ff8|0{30}|tok-app|Group-A|tag one' -Because 'only counts are kept: no device name, address, ID, group, tag or token'
            (Get-TPCoverage)['DefenderEndpoint-Devices'].Status | Should -Be 'Collected'
        }

        It 'stops at the page cap as Truncated, with lower bounds' {
            AppOnlyRun -Pages @($script:FullPage, $script:FullPage)
            $d = (Collect -MaxPages 1).Data
            $d.SectionStatus.Machines | Should -BeExactly 'Truncated'
            $d.SectionErrors.Machines | Should -Match 'stopped at the cap of 1 page\(s\) of 10000 devices'
            $d.Counts.Total | Should -Be 10000
            @(ApiCalls).Count | Should -Be 1
            (Get-TPCoverage)['DefenderEndpoint-Devices'].Status | Should -Be 'Partial'
        }

        It 'does not follow @odata.nextLink, and a short page that carries one is Truncated' {
            AppOnlyRun -Pages @((Page -Machines @((Machine)) -NextLink 'https://api.security.microsoft.com/api/machines?$skip=1'))
            $d = (Collect).Data
            $d.NextLinkSeen | Should -BeTrue
            $d.SectionStatus.Machines | Should -BeExactly 'Truncated'
            $d.SectionErrors.Machines | Should -Match 'nextLink.*lower bounds'
            @(ApiCalls).Count | Should -Be 1
        }

        It 'reads a 404 on the first page as no device seen in the retention period, never as zero devices' {
            AppOnlyRun -Pages @((HttpError 404 'ResourceNotFound'))
            $d = (Collect).Data
            $d.SectionStatus.Machines | Should -BeExactly 'Collected'
            $d.NoDevicesInRetention | Should -BeTrue
            $d.Counts | Should -BeNullOrEmpty -Because 'a 404 is not a count'
            $d.PagesRead | Should -Be 0
        }

        It 'reads a 404 on a later page as Truncated, keeping what was read as lower bounds' {
            AppOnlyRun -Pages @($script:FullPage, (HttpError 404 'ResourceNotFound'))
            $d = (Collect).Data
            $d.SectionStatus.Machines | Should -BeExactly 'Truncated'
            $d.SectionErrors.Machines | Should -Match '^page 2 returned HTTP 404 \(ResourceNotFound\).*lower bounds'
            $d.NoDevicesInRetention | Should -BeFalse
            $d.Counts.Total | Should -Be 10000
        }

        It 'records 403 DisabledFeature as not provisioned or not licensed, an unverified mapping, without the body' {
            AppOnlyRun -Pages @((HttpError 403 'DisabledFeature'))
            $raw = Collect
            $raw.Data.SectionStatus.Machines | Should -BeExactly 'Failed'
            $raw.Data.SectionErrors.Machines | Should -Match '^HTTP 403 \(DisabledFeature\): Defender for Endpoint not provisioned or not licensed in this tenant \(unverified mapping'
            $raw.Data.Counts | Should -BeNullOrEmpty
            $raw.Data.NoDevicesInRetention | Should -BeNullOrEmpty -Because 'nothing was read, so nothing is known about the devices'
            @(ApiCalls).Count | Should -Be 1 -Because 'a 403 is never retried'
            ($raw | ConvertTo-Json -Depth 10) | Should -Not -Match 'SECRET|eyJ'
            (@(Get-TPExceptions) | ConvertTo-Json -Depth 5) | Should -Not -Match 'SECRET|eyJ|tok-app'
            (Get-TPCoverage)['DefenderEndpoint-Devices'].Status | Should -Be 'Failed'
        }

        It 'names Machine.Read.All on any other 401 or 403, and does not retry a 429' {
            foreach ($case in @(@(403, 'Forbidden'), @(401, 'Unauthorized'))) {
                AppOnlyRun -Pages @((HttpError $case[0] $case[1]))
                $d = (Collect).Data
                $d.SectionStatus.Machines | Should -BeExactly 'Failed'
                $d.SectionErrors.Machines | Should -Match "^HTTP $($case[0]) \($($case[1])\): .*WindowsDefenderATP application permission Machine\.Read\.All"
                @(ApiCalls).Count | Should -Be 1
            }
            AppOnlyRun -Pages @((HttpError 429 'TooManyRequests'))
            $d = (Collect).Data
            $d.SectionStatus.Machines | Should -BeExactly 'Failed'
            $d.SectionErrors.Machines | Should -Match '^HTTP 429 \(TooManyRequests\): .*throttled.*not retried'
            @(ApiCalls).Count | Should -Be 1
        }

        It 'fails a response with no value collection rather than reading it as no devices' {
            AppOnlyRun -Pages @(('{"@odata.context":"https://api.security.microsoft.com/api/$metadata#Machines"}' | ConvertFrom-Json))
            $d = (Collect).Data
            $d.SectionStatus.Machines | Should -BeExactly 'Failed'
            $d.SectionErrors.Machines | Should -BeExactly 'the response carried no value collection'
            $d.Counts | Should -BeNullOrEmpty
        }

        It 'does not read with a delegated sign-in: NotRun with the SignInMode reason, no token requested' {
            Set-Run -Ctx (Ctx 'Delegated') -App (New-FakePublicApp -Interactive (TokenResult 'tok'))
            $d = (Collect).Data
            $d.SignInMode | Should -BeExactly 'Delegated'
            $d.SectionStatus.Machines | Should -BeExactly 'NotRun'
            $d.SectionNotRunReason.Machines | Should -BeExactly 'SignInMode'
            & $script:Mod { Get-TPSectionNotRunReasonCode } | Should -Contain 'SignInMode'
            @($script:Calls).Count | Should -Be 0
            @($script:Built).Count | Should -Be 0
            (Get-TPCoverage)['DefenderEndpoint-Devices'].Status | Should -Be 'NotCollected'
        }

        It 'fails, without a request, when the sign-in mode is not known or no token can be had' {
            Set-Run -Ctx $null -App $null
            $d = (Collect).Data
            $d.SectionStatus.Machines | Should -BeExactly 'Failed'
            $d.SectionErrors.Machines | Should -Match 'sign-in mode of this run is not known'
            Set-Run -Ctx (Ctx 'AppOnly') -App (New-FakeConfidentialApp -Throw (MsalError 'invalid_client' 'AADSTS7000215: Invalid client secret provided.'))
            $raw = Collect
            $raw.Data.SectionStatus.Machines | Should -BeExactly 'Failed'
            $raw.Data.SectionErrors.Machines | Should -BeExactly 'no token: the app-only Defender for Endpoint token request failed: MSAL error invalid_client, AADSTS7000215'
            @(ApiCalls).Count | Should -Be 0
            ($raw | ConvertTo-Json -Depth 10) | Should -Not -Match 'SECRET|eyJ'
        }

        It 'reads with a managed identity' {
            $saved = @($env:IDENTITY_ENDPOINT, $env:IDENTITY_HEADER)
            try {
                $env:IDENTITY_ENDPOINT = 'http://127.0.0.1:41000/msi/token'; $env:IDENTITY_HEADER = 'mi-header-value'
                $script:MiThrow = $null
                $script:MiResponse = [pscustomobject]@{ access_token = 'tok-mi-456'; resource = 'https://api.securitycenter.microsoft.com' }
                Set-Run -Ctx (Ctx 'ManagedIdentity') -App $null -Pages @((Page -Machines @((Machine))))
                $d = (Collect).Data
                $d.SignInMode | Should -BeExactly 'ManagedIdentity'
                $d.SectionStatus.Machines | Should -BeExactly 'Collected'
                $d.Counts.WindowsOnboardedActive | Should -Be 1
                (ApiCalls)[0].Headers.Authorization | Should -BeExactly 'Bearer tok-mi-456'
            } finally {
                $env:IDENTITY_ENDPOINT, $env:IDENTITY_HEADER = $saved
            }
        }
    }

    Context 'INT-2.1 shows the counts as context and its verdict does not move' {

        BeforeAll {
            # The real Intune endpoint security collector, against the raw
            # configurationPolicies shape (TP.IntuneTruth.Tests.ps1).
            & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                param([string] $Uri, [string] $Method = 'GET', $Headers, $Body, [string] $OutputType = 'HashTable')
                foreach ($k in $script:TPTGraph.Keys) { if ($Uri -match $k) { return @{ value = @($script:TPTGraph[$k]) } } }
                return @{ value = @() }
            } }
            $assigned = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } })
            $edrTpl = @{ templateFamily = 'endpointSecurityEndpointDetectionAndResponse'; templateDisplayName = 'Endpoint detection and response' }
            $script:IntuneCases = [ordered]@{
                # The EDR package type is read from the policy's settings (Onboard here); a
                # policy whose type was not identified is not assessed (TypeUnread).
                Satisfied      = @{ 'configurationPolicies\?' = @(@{ id = 'w1'; name = 'Win EDR'; platforms = 'windows10'; templateReference = $edrTpl; assignments = $assigned })
                                    'configurationPolicies/w1/settings' = @(@{ id = '0'; settingInstance = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
                                        settingDefinitionId = 'device_vendor_msft_windowsadvancedthreatprotection_configurationtype'
                                        choiceSettingValue = @{ value = 'device_vendor_msft_windowsadvancedthreatprotection_configurationtype_onboard'; children = @() } } }) }
                TypeUnread     = @{ 'configurationPolicies\?' = @(@{ id = 'w1'; name = 'Win EDR'; platforms = 'windows10'; templateReference = $edrTpl; assignments = $assigned }) }
                Gap            = @{}
                NameOnly       = @{ 'configurationPolicies' = @(@{ id = 'n1'; name = 'EDR settings'; platforms = 'windows10'; assignments = $assigned }) }
                NotCollected   = $null
            }

            # Each Defender outcome, produced by the real collector once.
            $script:Mde = [ordered]@{}
            AppOnlyRun -Pages @((Page -Machines @((Machine), (Machine), (Machine -Health 'Inactive'), (Machine -Os 'Linux'), (Machine -Os 'Windows10' -Onb 'CanBeOnboarded' -Health 'Unknown'))))
            $script:Mde['Counts'] = Collect
            AppOnlyRun -Pages @($script:FullPage, (HttpError 404 'ResourceNotFound'))
            $script:Mde['Truncated'] = Collect
            AppOnlyRun -Pages @((HttpError 404 'ResourceNotFound'))
            $script:Mde['NoDevices'] = Collect
            AppOnlyRun -Pages @((HttpError 403 'DisabledFeature'))
            $script:Mde['DisabledFeature'] = Collect
            AppOnlyRun -Pages @((HttpError 403 'Forbidden'))
            $script:Mde['Forbidden'] = Collect
            Set-Run -Ctx (Ctx 'Delegated') -App $null
            $script:Mde['Delegated'] = Collect

            function script:Int21 {
                param([string] $Case, [string] $MdeCase)
                Clear-TPState
                $g = $script:IntuneCases[$Case]
                if ($null -ne $g) {
                    & $script:Mod { param($x) $script:TPTGraph = $x } $g
                    $null = Invoke-TPCollectIntuneEndpointSecurity
                }
                if ($MdeCase) { Set-TPRawData -Key 'DefenderEndpoint-Devices' -Data $script:Mde[$MdeCase] }
                Test-TPControlIntuneEDR
                @(Get-TPFindings | Where-Object { $_.ControlId -eq 'INT-2.1' })[0]
            }
            function script:Bucket($Finding) {
                $s = Get-TPAssessmentScope -Findings @($Finding) -Coverage @{}
                @($s.Keys | Where-Object { $v = $s[$_]; $v -is [System.Collections.IEnumerable] -and $v -isnot [string] -and @($v | Where-Object { $_ -and $_.PSObject.Properties['ControlId'] -and $_.ControlId -eq 'INT-2.1' }).Count -gt 0 })
            }
        }
        AfterAll { & $script:Mod { Remove-Item -Path 'function:script:Invoke-TPGraphRequest' -ErrorAction SilentlyContinue } }

        It 'adds nothing when the read is not in the raw data (an older results file, -SkipIntune)' {
            (Int21 'NotCollected' '').Detail | Should -BeExactly 'Intune endpoint security data not collected'
            (Int21 'Satisfied' '').Detail | Should -Not -Match 'Defender for Endpoint \('
        }

        It 'states the counts, whose read they are and that they are not scored' {
            (Int21 'Satisfied' 'Counts').Detail | Should -Match ([regex]::Escape(' Defender for Endpoint (app-only read of the whole tenant, context only, not scored): 2 Windows device(s) onboarded and active, of 4 Windows device(s) Defender has seen in its retention period (5 device(s) on all platforms).') + '$')
            (Int21 'Gap' 'Truncated').Detail | Should -Match 'at least 10000 Windows device\(s\) onboarded and active, of at least 10000 Windows device\(s\).*The read did not complete: page 2 returned HTTP 404.*so these are lower bounds\.$'
        }

        It 'says a 404 is no device seen in the retention period, not zero devices' {
            (Int21 'Gap' 'NoDevices').Detail | Should -Match 'returned HTTP 404, which Microsoft documents as no device seen in the retention period\. That is not a count of zero devices'
        }

        It 'says why the read did not happen: a user sign-in, a feature not enabled, a missing permission' {
            (Int21 'Satisfied' 'Delegated').Detail | Should -Match 'not read, because the Defender for Endpoint API needs an app-only or managed-identity sign-in and this run signed in as a user\.$'
            (Int21 'Gap' 'DisabledFeature').Detail | Should -Match 'not read: HTTP 403 \(DisabledFeature\): Defender for Endpoint not provisioned or not licensed in this tenant \(unverified mapping'
            (Int21 'NameOnly' 'Forbidden').Detail | Should -Match 'not read: HTTP 403 \(Forbidden\): .*Machine\.Read\.All'
            (Int21 'NotCollected' 'Counts').Detail | Should -Match '^Intune endpoint security data not collected\. Defender for Endpoint \('
        }

        It 'keeps the state, severity, values, citations and scope bucket identical with and without the Defender data' {
            foreach ($case in $script:IntuneCases.Keys) {
                $base = Int21 $case ''
                $baseBucket = Bucket $base
                if ($base.State -eq 'NotApplicable') { @($baseBucket).Count | Should -Be 1 -Because "an unscored INT-2.1 ($case) sits in exactly one scope bucket" }
                foreach ($m in $script:Mde.Keys) {
                    $f = Int21 $case $m
                    $because = "INT-2.1 $case with the Defender read '$m'"
                    $f.State | Should -BeExactly $base.State -Because $because
                    foreach ($k in 'Severity', 'CurrentValue', 'RequiredValue', 'Remediation', 'Category', 'Title') {
                        [string](Get-TPObjectField -Item $f -Key $k -Default '') | Should -BeExactly ([string](Get-TPObjectField -Item $base -Key $k -Default '')) -Because "$because ($k)"
                    }
                    (@(Get-TPObjectField -Item $f -Key 'FrameworkIds' -Default @()) -join '|') | Should -BeExactly (@(Get-TPObjectField -Item $base -Key 'FrameworkIds' -Default @()) -join '|') -Because $because
                    $f.Detail.StartsWith([string]$base.Detail, [System.StringComparison]::Ordinal) | Should -BeTrue -Because "${because}: the context is appended, never rewritten"
                    @(Bucket $f) | Should -Be @($baseBucket) -Because $because
                }
            }
            (Int21 'Satisfied' '').State | Should -Be 'Satisfied'
            (Int21 'Gap' '').State | Should -Be 'Gap'
            (Int21 'NameOnly' '').State | Should -Be 'NotApplicable'
            (Int21 'NotCollected' '').State | Should -Be 'NotApplicable'
        }

        It 'a failed Defender read never makes the maturity label provisional (the key is view-only)' {
            $findings = @(@{ ControlId = 'AAD-1.1'; State = 'Satisfied'; Severity = 'High'; Title = 't'; Category = 'Identity' })
            $with = Get-TPMaturityTier -Findings $findings -Coverage @{ 'DefenderEndpoint-Devices' = @{ Status = 'Failed'; Note = 'HTTP 403' } } -RawData @{ 'DefenderEndpoint-Devices' = $script:Mde['Forbidden'] }
            $without = Get-TPMaturityTier -Findings $findings -Coverage @{} -RawData @{}
            $with.Label | Should -Be $without.Label
            & $script:Mod { Get-TPViewOnlyRawDataKeys } | Should -Contain 'DefenderEndpoint-Devices'
        }

        It 'selecting INT-2.1 brings in the Defender read; INT-2.2 does not' {
            $sel = & $script:Mod { Resolve-TPControlSelection -Include 'INT-2.1' }
            @($sel.RawDataKeys) | Should -Contain 'DefenderEndpoint-Devices'
            @($sel.Collectors) | Should -Contain 'Invoke-TPCollectDefenderEndpointDevices'
            $sel2 = & $script:Mod { Resolve-TPControlSelection -Include 'INT-2.2' }
            @($sel2.Collectors) | Should -Not -Contain 'Invoke-TPCollectDefenderEndpointDevices'
        }
    }

    Context 'onboarding requests only Machine.Read.All, and only from Microsoft''s own service principal' {

        It 'the non-Graph list is read-only: WindowsDefenderATP Machine.Read.All and nothing else' {
            $list = @(& $script:Mod { Get-TPAppResourcePermissionList })
            $list.Count | Should -Be 1
            $list[0].Api | Should -BeExactly 'WindowsDefenderATP'
            $list[0].DisplayName | Should -Match '^[A-Za-z0-9]{1,64}$'
            $list[0].OwnerOrganizationId | Should -BeExactly 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
            @($list[0].Permissions) | Should -Be @('Machine.Read.All')
            @($list | ForEach-Object { $_.Permissions }) -join ' ' | Should -Not -Match 'Write|Score|Vulnerability|Software|SecurityRecommendation|Ti\.|Alert|Isolate|Scan'
            @(& $script:Mod { Get-TPAppPermissionList }) | Should -Not -Contain 'Machine.Read.All' -Because 'the Graph list and its consent map stay Graph-only'
        }

        It 'keeps only Microsoft''s own application: a look-alike, or two applications of that name, get nothing' {
            $real = [pscustomobject]@{ Id = 'sp1'; AppId = 'fc780465-2017-40d4-a0c5-307022471b92'; DisplayName = 'WindowsDefenderATP'; AppOwnerOrganizationId = 'F8CDEF31-A31E-4B4A-93E4-5F571E91255A' }
            $fake = [pscustomobject]@{ Id = 'sp2'; AppId = '3c1e5f4a-9d8b-4c7a-b6e5-d4c3b2a1f0e9'; DisplayName = 'WindowsDefenderATP'; AppOwnerOrganizationId = $script:Tid }
            $sel = { param($c) & $script:Mod { param($c) Select-TPFirstPartyServicePrincipal -Candidates $c -DisplayName 'WindowsDefenderATP' -OwnerOrganizationId 'f8cdef31-a31e-4b4a-93e4-5f571e91255a' } $c }
            (& $sel @($real, $fake)).Id | Should -Be 'sp1'
            & $sel @($fake) | Should -BeNullOrEmpty
            & $sel @() | Should -BeNullOrEmpty
            $twin = [pscustomobject]@{ Id = 'sp3'; AppId = '5d2b8e7f-1a3c-4e9d-8b6a-0f1e2d3c4b5a'; DisplayName = 'WindowsDefenderATP'; AppOwnerOrganizationId = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a' }
            & $sel @($real, $twin) | Should -BeNullOrEmpty -Because 'two Microsoft applications of one name is ambiguous'
            $case = [pscustomobject]@{ Id = 'sp4'; AppId = $real.AppId; DisplayName = 'windowsdefenderatp'; AppOwnerOrganizationId = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a' }
            & $sel @($case) | Should -BeNullOrEmpty
        }

        It 'both onboarding scripts resolve the role through the shared list and the first-party check, and add no write cmdlet' {
            foreach ($rel in 'Onboard/Register-TPTenantApp.ps1', 'Onboard/Grant-TPManagedIdentityAccess.ps1') {
                $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot $rel) -Raw
                $src | Should -Match 'Get-TPAppResourcePermissionList' -Because $rel
                $src | Should -Match 'Select-TPFirstPartyServicePrincipal' -Because $rel
                $src | Should -Not -Match 'Machine\.ReadWrite|Score\.Read|Vulnerability\.Read|Software\.Read' -Because $rel
            }
        }
    }
}
