#Requires -Version 7.6
#
# Register-TPTenantApp.ps1
# TenantPosture
#
# ONE-TIME tenant onboarding for unattended (app-only) assessment.
#
# Problem this solves:
#   Interactive / device-code auth gets blocked by Conditional Access
#   "Authentication Flows" policies (error AADSTS530036), and requires an
#   operator to be present at the keyboard for every scan. App-only auth with
#   a certificate bypasses both: a registered enterprise app holds read-only
#   Graph permissions, and the scanner authenticates as that app with a cert.
#   No device codes, no CA flow blocks, reproducible from Task Scheduler.
#
# What this function does (all writes are -WhatIf/-Confirm gated):
#   1. Generates a self-signed client-auth certificate in Cert:\CurrentUser\My.
#   2. Resolves the read-only Graph application-permission role IDs AT RUNTIME
#      from the target tenant's own Microsoft Graph service principal — no GUID
#      is ever hardcoded, so the permission set can never be silently wrong.
#   3. Creates an app registration (TenantPosture-Scanner by default) with
#      the cert as its credential and those application permissions requested,
#      plus Exchange.ManageAsApp on Office 365 Exchange Online (resolved the
#      same way) for app-only Exchange, and the application permissions on
#      other APIs in Get-TPAppResourcePermissionList (Machine.Read.All on
#      WindowsDefenderATP, found by display name and confirmed as Microsoft's
#      own, because its application ID is not published). The Global Reader
#      role is still a manual step; the closing note says so.
#   4. Creates the service principal for the app.
#   5. Either grants admin consent programmatically (-GrantConsent, requires the
#      operator to be Global Administrator or Privileged Role Administrator) OR
#      emits the admin-consent URL to hand to a Global Admin (the default —
#      works regardless of the operator's role).
#   6. Records ClientId / TenantId / CertThumbprint (and Environment, the cloud) in Config/clients.json so
#      future scans run app-only automatically.
#
# PREREQUISITE: an interactive Graph connection with WRITE scopes — this is a
#   privileged one-time operation, distinct from the read-only scopes the
#   scanner itself uses. Connect first with:
#       Connect-MgGraph -Scopes 'Application.ReadWrite.All','AppRoleAssignment.ReadWrite.All','Directory.Read.All'
#   (Register-TPTenant.ps1 does this for you).
#
# Read-only invariant: the APP this creates is read-only (all requested Graph
#   permissions are *.Read.All). This onboarding function itself writes to the
#   directory (creates an app) — that is the one sanctioned exception, isolated
#   here and gated behind Register-TPTenant.ps1 + ShouldProcess. It never touches tenant
#   security configuration.
#
# Not part of the module. This file writes to a tenant, so it lives in
#   Onboard/ — a folder neither the module loader nor Apply-TPBaseline loads —
#   and only Register-TPTenant.ps1 dot-sources it (Invoke-TPAssessment.ps1
#   -RegisterApp forwards there for one release). The read-only module exports nothing that can create an app.
#
# Graph cmdlets used: Get-MgServicePrincipal (by appId, and by displayName for
#   WindowsDefenderATP), New-MgApplication,
#   New-MgServicePrincipal, New-MgServicePrincipalAppRoleAssignment, Get-MgContext.

# Where clients.json is by default (this file is not in the module).
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Lib' 'Get-TPDataRoot.ps1')

function Register-TPTenantApp {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        # The customer's primary or .onmicrosoft.com domain. Used for the
        # clients.json record and the EXO -Organization value.
        [Parameter(Mandatory)]
        [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}$')]
        [string] $TenantDomain,

        # Display name of the app registration the customer will see in their
        # Entra portal. Pulled from branding when available so it is consistent
        # and recognizable across every tenant you onboard.
        [Parameter()]
        [string] $DisplayName,

        # Certificate lifetime. App-only certs can be long-lived since you
        # control them, but a 2-year default forces a rotation discipline.
        [Parameter()]
        [ValidateRange(1, 5)]
        [int] $CertValidYears = 2,

        # Programmatically grant admin consent. Requires the signed-in operator
        # to be Global Administrator or Privileged Role Administrator in the
        # target tenant. When omitted (default), the function instead prints an
        # admin-consent URL that any Global Admin can open — this works even if
        # the operator's role cannot grant consent directly.
        [Parameter()]
        [switch] $GrantConsent,

        # Path to clients.json to update with the onboarding record.
        [Parameter()]
        [ValidateScript({
            if ($_ -match '\.\.[\\/]') { throw 'Path traversal not allowed in ClientsFile.' }
            return $true
        })]
        [string] $ClientsFile = (Get-TPOperatorConfigPath -ScriptDir (Split-Path -Parent $PSScriptRoot) -Child 'clients.json'),

        # The tenant's Microsoft cloud (Get-TPCloudEnvironment). Its sign-in
        # host is used for the tenant lookup and the admin-consent URL
        # (login.microsoftonline.us for GCC High and DoD) and its Graph host
        # for the organization read. This file is dot-sourced outside the
        # module, so it calls only exported module functions.
        [Parameter()]
        [ValidateSet('commercial', 'gcc', 'gcchigh', 'dod')]
        [string] $Environment = 'commercial'
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $cloud = Get-TPCloudEnvironment -Name $Environment
    $LoginHost = [string]$cloud.LoginHost

    # ── Platform precondition ───────────────────────────────────────────────
    # New-SelfSignedCertificate and the Cert:\CurrentUser\My provider are
    # Windows-only. If we discover this mid-flight (after creating the app
    # registration) we'd leave the customer tenant in a half-onboarded state:
    # the app exists, has no cert, and clients.json has no record. Fail at the
    # top, before any write.
    #
    # PS7's `$IsWindows` is authoritative — the older `-or $env:OS = Windows_NT`
    # fallback was over-permissive (WSL or any shell with that env var inherited
    # bypassed the guard). #Requires -Version 7.6 at the file head guarantees
    # `$IsWindows` exists; no PS5.1 reach-through is possible.
    #
    # Skip the throw under -WhatIf so operators can preview from non-Windows
    # dev machines. -WhatIf is read-only by SupportsShouldProcess contract.
    if (-not $IsWindows -and -not $WhatIfPreference) {
        throw 'Register-TPTenantApp requires Windows: it uses New-SelfSignedCertificate and the Cert:\ provider, which only ship in PowerShell on Windows. Run this from a Windows workstation (or use -WhatIf to preview from any host).'
    }

    # ── clients.json must be readable BEFORE any tenant write ────────────────
    # The record is written after the app registration and service principal
    # are created; a file that fails to parse at that point would strand an
    # orphaned app in the customer tenant. Check it up front.
    if (Test-Path -LiteralPath $ClientsFile) {
        try { $null = Get-Content -LiteralPath $ClientsFile -Raw -Encoding utf8 | ConvertFrom-Json -ErrorAction Stop }
        catch { throw "clients.json ($ClientsFile) is not valid JSON; nothing was created in the tenant. Fix the file, then re-run. ($($_.Exception.Message))" }
    }

    # ── Resolve display name from branding if not supplied ───────────────────
    if (-not $DisplayName) {
        # This file is not in the module, so the module's $script:TPBrand is not in scope here. The
        # entry point has imported the module by now and its exported $TPBrand is the active
        # profile; used standalone, the name rule is the module's own (Resolve-TPProfilePath).
        $brandCo = 'TP'
        $activeBrand = if (Get-Variable -Name TPBrand -ErrorAction SilentlyContinue) { $TPBrand } else { $null }
        if ($null -eq $activeBrand) {
            $root = Split-Path -Parent $PSScriptRoot
            $resolver = Join-Path $root 'Lib' 'Resolve-TPProfilePath.ps1'
            if (Test-Path -LiteralPath $resolver) {
                . $resolver
                $res = Resolve-TPProfilePath -Root $root -Name ([string]$env:TP_PROFILE)
                if ($res.Status -in @('BadName', 'NotFound')) { throw "TP_PROFILE '$($env:TP_PROFILE)': $($res.Message)" }
                if (Test-Path -LiteralPath $res.Path) { try { $activeBrand = Import-PowerShellDataFile -LiteralPath $res.Path } catch { Write-Verbose "Profile unreadable: $($_.Exception.Message)" } }
            }
        }
        if ($activeBrand -and $activeBrand['CompanyName']) { $brandCo = [string]$activeBrand['CompanyName'] }
        $DisplayName = "$brandCo-Assessment-Scanner"
    }

    # ── Preconditions: Graph connected with write scopes ─────────────────────
    $ctx = $null
    try { $ctx = Get-MgContext -ErrorAction Stop } catch { }
    if (-not $ctx) {
        throw 'No Microsoft Graph context. Connect first with: Connect-MgGraph -Scopes Application.ReadWrite.All,AppRoleAssignment.ReadWrite.All,Directory.Read.All'
    }
    $haveScopes = @($ctx.Scopes)
    $needWrite  = 'Application.ReadWrite.All'
    if ($haveScopes -notcontains $needWrite) {
        Write-Warning "Current Graph context is missing '$needWrite'. App creation will likely fail with Authorization_RequestDenied. Reconnect with the write scopes listed in this function's header."
    }
    # The session's cloud must be -Environment's: the organization read, the
    # consent URL and the clients.json record all follow -Environment, so a
    # session in another cloud is refused before any write. A context that
    # does not say its cloud is not judged.
    $ctxCloud = [string](Get-TPObjectField -Item $ctx -Key 'Environment' -Default '')
    if ($ctxCloud -and $ctxCloud -ne [string]$cloud.GraphEnvironment) {
        throw "The Microsoft Graph session is signed in to the $ctxCloud cloud, but -Environment is $($cloud.Name), whose Graph environment is $($cloud.GraphEnvironment). Nothing was created. Reconnect with Connect-MgGraph -Environment $($cloud.GraphEnvironment), or pass the -Environment that matches the session."
    }

    # ── Tenant context binding (ATT&CK T1078.003 / T1098 hardening) ──────────
    # Pen-test finding: previously this function trusted the currently-
    # connected Get-MgContext.TenantId without verifying it matches the
    # supplied -TenantDomain. An operator who left a prior tenant connected
    # (or a malicious local hook intercepting -TenantDomain) could end up
    # registering the customer's app registration in the WRONG tenant, with
    # clients.json then mapping the wrong domain → wrong tenant for every
    # future scan. Resolve the domain to its TenantId via the well-known
    # OpenID Configuration endpoint (anonymous, read-only) and fail loudly
    # on mismatch before any tenant write.
    try {
        $oidcUrl = "$LoginHost/$([uri]::EscapeDataString($TenantDomain))/.well-known/openid-configuration"
        $oidcResp = Invoke-RestMethod -Uri $oidcUrl -Method GET -TimeoutSec 15 -ErrorAction Stop
        $expectedTenantId = $null
        if ($oidcResp.issuer -match '/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/') {
            $expectedTenantId = $Matches[1]
        }
        if (-not $expectedTenantId) {
            throw "Could not parse a TenantId from the issuer for '$TenantDomain' (issuer='$($oidcResp.issuer)')."
        }
        if ([string]$ctx.TenantId -ne [string]$expectedTenantId) {
            throw "Tenant-context mismatch: -TenantDomain '$TenantDomain' resolves to TenantId $expectedTenantId, but the connected Graph context is $($ctx.TenantId). REFUSING to onboard the wrong tenant. Reconnect to the correct tenant: Disconnect-MgGraph; Connect-MgGraph -TenantId $expectedTenantId -Scopes Application.ReadWrite.All,AppRoleAssignment.ReadWrite.All,Directory.Read.All"
        }
        Write-Host "  [+] Tenant binding verified: $TenantDomain -> $expectedTenantId matches connected context" -ForegroundColor Green
    } catch [System.Net.WebException], [System.Net.Http.HttpRequestException] {
        throw "Cannot verify tenant binding (network failure reaching $LoginHost for '$TenantDomain'): $($_.Exception.Message). Refusing to onboard without a verified tenant match."
    }

    Write-Host ''
    Write-Host '================================================================' -ForegroundColor Cyan
    Write-Host " Tenant onboarding — app-only assessment registration"          -ForegroundColor Cyan
    Write-Host '================================================================' -ForegroundColor Cyan
    Write-Host "  Tenant:    $TenantDomain"
    Write-Host "  App name:  $DisplayName"
    Write-Host "  Cert:      Cert:\CurrentUser\My (valid $CertValidYears years)"
    Write-Host "  Consent:   $(if ($GrantConsent) { 'auto-grant (operator must be Global Admin)' } else { 'emit URL for a Global Admin' })"
    Write-Host ''

    # ── Resolve the Microsoft Graph service principal in THIS tenant ─────────
    # Graph's well-known appId is constant across all tenants; its SP object id
    # and app-role GUIDs are per-tenant, so we resolve them live. This is what
    # makes the permission mapping correct-by-construction.
    $graphAppId = '00000003-0000-0000-c000-000000000000'
    Write-Host '  [*] Resolving Microsoft Graph application roles in tenant...' -ForegroundColor Cyan
    $graphSp = Get-MgServicePrincipal -Filter "appId eq '$graphAppId'" -ErrorAction Stop
    if (-not $graphSp) { throw "Could not resolve the Microsoft Graph service principal (appId $graphAppId) in this tenant." }

    # The read-only scopes the scanner needs, as APPLICATION permissions. These
    # names are matched against $graphSp.AppRoles[].Value where the role allows
    # application member type. Any name with no application-permission
    # equivalent is reported and skipped (it simply won't be granted app-only;
    # the affected workload degrades to NotApplicable in app-only mode).
    # One list, shared with Onboard/Grant-TPManagedIdentityAccess.ps1. This
    # file runs outside the module, so it loads the list's file directly.
    . (Join-Path (Split-Path -Parent $PSScriptRoot) 'Lib' 'Get-TPAppPermissionList.ps1')
    $wantedAppPerms = @(Get-TPAppPermissionList)

    $resolved   = @()
    $unresolved = @()
    foreach ($perm in $wantedAppPerms) {
        $role = $graphSp.AppRoles | Where-Object {
            $_.Value -eq $perm -and $_.AllowedMemberTypes -contains 'Application'
        } | Select-Object -First 1
        if ($role) {
            $resolved += [pscustomobject]@{ Name = $perm; Id = $role.Id }
        } else {
            $unresolved += $perm
        }
    }
    Write-Host ("  [+] Resolved {0} of {1} application permissions." -f $resolved.Count, $wantedAppPerms.Count) -ForegroundColor Green
    if ($unresolved.Count -gt 0) {
        Write-Warning ("These permissions have no application-permission equivalent and will be skipped: {0}" -f ($unresolved -join ', '))
    }
    if ($resolved.Count -eq 0) {
        throw 'No application permissions could be resolved — aborting before any write.'
    }

    # ── Resolve Exchange.ManageAsApp on the Office 365 Exchange Online SP ────
    # App-only Connect-ExchangeOnline needs this application permission AND a
    # directory role (Global Reader). Requesting only the Graph permissions
    # left every app-only Exchange connection failing with the role assigned.
    # Resolved live like the Graph roles; a tenant where it cannot be found
    # still gets the Graph app, and the closing note says what to add by hand.
    $exoAppId = '00000002-0000-0ff1-ce00-000000000000'
    $exoSp    = $null
    $exoRole  = $null
    try {
        $exoSp = Get-MgServicePrincipal -Filter "appId eq '$exoAppId'" -ErrorAction Stop | Select-Object -First 1
        if ($exoSp) {
            $exoRole = $exoSp.AppRoles | Where-Object {
                $_.Value -eq 'Exchange.ManageAsApp' -and $_.AllowedMemberTypes -contains 'Application'
            } | Select-Object -First 1
        }
    } catch {
        Write-Warning "Could not read the Office 365 Exchange Online service principal: $($_.Exception.Message)"
    }
    if ($exoRole) {
        Write-Host '  [+] Resolved Exchange.ManageAsApp (Office 365 Exchange Online).' -ForegroundColor Green
    } else {
        Write-Warning 'Exchange.ManageAsApp could not be resolved in this tenant. The app is created without it; add it by hand (API permissions > Office 365 Exchange Online > Application > Exchange.ManageAsApp) or app-only Exchange collection will not connect.'
    }

    # ── Application permissions on other APIs (Get-TPAppResourcePermissionList) ──
    # WindowsDefenderATP Machine.Read.All, for the Defender for Endpoint device
    # counts that INT-2.1 shows as context. Its application ID is not on
    # Microsoft Learn, so the service principal is found by display name and
    # kept only when Microsoft's first-party tenant owns it
    # (Select-TPFirstPartyServicePrincipal); the role is then read by value.
    # A tenant where it cannot be resolved still gets the app, and the closing
    # note says how to add it by hand.
    $otherApis = [System.Collections.Generic.List[object]]::new()
    $otherUnresolved = [System.Collections.Generic.List[string]]::new()
    foreach ($api in @(Get-TPAppResourcePermissionList)) {
        $apiSp = $null
        try {
            # The name is the module's own constant; one that is not plain
            # letters and digits is refused rather than quoted into the filter.
            if ([string]$api.DisplayName -cnotmatch '^[A-Za-z0-9]{1,64}$') { throw "the display name '$($api.DisplayName)' is not plain letters and digits" }
            $apiSp = Select-TPFirstPartyServicePrincipal -DisplayName $api.DisplayName -OwnerOrganizationId $api.OwnerOrganizationId `
                -Candidates @(Get-MgServicePrincipal -Filter "displayName eq '$($api.DisplayName)'" -All -ErrorAction Stop)
        } catch {
            Write-Warning "Could not read the $($api.Api) service principal: $($_.Exception.Message)"
        }
        $roles = [System.Collections.Generic.List[object]]::new()
        foreach ($perm in @($api.Permissions)) {
            $role = if ($apiSp) { $apiSp.AppRoles | Where-Object { $_.Value -eq $perm -and $_.AllowedMemberTypes -contains 'Application' } | Select-Object -First 1 } else { $null }
            if ($role) { $roles.Add([pscustomobject]@{ Name = $perm; Id = $role.Id }) } else { $otherUnresolved.Add("$($api.Api) > $perm") }
        }
        if ($roles.Count -gt 0) {
            $otherApis.Add([pscustomobject]@{ Api = $api.Api; Sp = $apiSp; Roles = @($roles) })
            Write-Host ("  [+] Resolved {0} ({1})." -f (($roles | ForEach-Object { $_.Name }) -join ', '), $api.Api) -ForegroundColor Green
        }
    }
    if ($otherUnresolved.Count -gt 0) {
        Write-Warning ("Not resolved in this tenant, so not requested: {0}. The app is created without it; the closing note says how to add it by hand." -f ($otherUnresolved -join ', '))
    }

    # ── Idempotency guard: refuse if an app of this name already exists ──────
    # OData filter escape: a single apostrophe in the value (e.g. "O'Brien
    # Consulting") breaks the filter syntax. The convention is to double it.
    #
    # -ErrorAction Stop (not SilentlyContinue): a throttled or 403 duplicate
    # check must abort the run, not be read as "no existing app" — otherwise a
    # transient Graph error silently creates a second app registration.
    $escapedName = $DisplayName -replace "'", "''"
    try {
        $existing = Get-MgApplication -Filter "displayName eq '$escapedName'" -ErrorAction Stop
    } catch {
        throw "Could not verify whether an app named '$DisplayName' already exists (duplicate-check query failed): $($_.Exception.Message). Refusing to proceed without confirming no duplicate exists."
    }
    if ($existing) {
        Write-Warning "An app named '$DisplayName' already exists (appId $($existing.AppId)). Refusing to create a duplicate. Delete it in Entra or use a different -DisplayName if you intend to re-onboard."
        return
    }

    # ── Generate the client-auth certificate ─────────────────────────────────
    # cA=false + DigitalSignature only: this is an authentication cert, not a CA.
    if (-not $PSCmdlet.ShouldProcess("Cert:\CurrentUser\My", "Generate self-signed client-auth certificate 'CN=$DisplayName'")) {
        Write-Host '  [WhatIf] Would generate certificate, create app registration, and update clients.json.' -ForegroundColor Yellow
        return
    }

    Write-Host '  [*] Generating client-auth certificate...' -ForegroundColor Cyan
    # NonExportable: only the public cert bytes ($cert.RawData, used below for
    # the app's keyCredential) need to leave the store. An exportable private
    # key lets anyone who can read the operator's CurrentUser store export a
    # credential that authenticates app-only — with no MFA prompt —
    # to every client tenant this cert was registered against.
    $cert = New-SelfSignedCertificate `
        -Subject "CN=$DisplayName" `
        -CertStoreLocation 'Cert:\CurrentUser\My' `
        -KeyExportPolicy NonExportable `
        -KeySpec Signature `
        -KeyUsage DigitalSignature `
        -KeyAlgorithm RSA -KeyLength 2048 `
        -NotAfter (Get-Date).AddYears($CertValidYears) `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.2', '2.5.29.19={text}cA=false')
    Write-Host "  [+] Cert thumbprint: $($cert.Thumbprint)" -ForegroundColor Green

    # ── Build requiredResourceAccess + keyCredentials ────────────────────────
    $resourceAccess = @($resolved | ForEach-Object { @{ Id = $_.Id; Type = 'Role' } })
    $requiredResourceAccess = @(
        @{
            ResourceAppId  = $graphAppId
            ResourceAccess = $resourceAccess
        }
    )
    if ($exoRole) {
        $requiredResourceAccess += @{
            ResourceAppId  = $exoAppId
            ResourceAccess = @(@{ Id = $exoRole.Id; Type = 'Role' })
        }
    }
    foreach ($o in $otherApis) {
        $requiredResourceAccess += @{
            ResourceAppId  = [string]$o.Sp.AppId
            ResourceAccess = @($o.Roles | ForEach-Object { @{ Id = $_.Id; Type = 'Role' } })
        }
    }

    $keyCredential = @(
        @{
            Type  = 'AsymmetricX509Cert'
            Usage = 'Verify'
            Key   = $cert.RawData          # public cert bytes; private key stays in the store
        }
    )

    # ── Create the application ───────────────────────────────────────────────
    Write-Host '  [*] Creating app registration...' -ForegroundColor Cyan
    $app = New-MgApplication `
        -DisplayName $DisplayName `
        -SignInAudience 'AzureADMyOrg' `
        -RequiredResourceAccess $requiredResourceAccess `
        -KeyCredentials $keyCredential `
        -ErrorAction Stop
    Write-Host "  [+] App created. AppId (ClientId): $($app.AppId)" -ForegroundColor Green

    # ── Create the service principal ─────────────────────────────────────────
    Write-Host '  [*] Creating service principal...' -ForegroundColor Cyan
    $sp = New-MgServicePrincipal -AppId $app.AppId -ErrorAction Stop
    Write-Host "  [+] Service principal object id: $($sp.Id)" -ForegroundColor Green

    # ── Consent ──────────────────────────────────────────────────────────────
    $consentUrl = "$LoginHost/$TenantDomain/adminconsent?client_id=$($app.AppId)"
    if ($GrantConsent) {
        Write-Host '  [*] Granting admin consent (app-role assignments)...' -ForegroundColor Cyan
        $granted = 0
        foreach ($r in $resolved) {
            try {
                New-MgServicePrincipalAppRoleAssignment `
                    -ServicePrincipalId $sp.Id `
                    -PrincipalId $sp.Id `
                    -ResourceId $graphSp.Id `
                    -AppRoleId $r.Id -ErrorAction Stop | Out-Null
                $granted++
            } catch {
                Write-Warning "  Could not grant '$($r.Name)': $($_.Exception.Message)"
            }
        }
        $wantedGrants = $resolved.Count
        if ($exoRole) {
            $wantedGrants++
            try {
                New-MgServicePrincipalAppRoleAssignment `
                    -ServicePrincipalId $sp.Id `
                    -PrincipalId $sp.Id `
                    -ResourceId $exoSp.Id `
                    -AppRoleId $exoRole.Id -ErrorAction Stop | Out-Null
                $granted++
            } catch {
                Write-Warning "  Could not grant 'Exchange.ManageAsApp': $($_.Exception.Message)"
            }
        }
        foreach ($o in $otherApis) {
            foreach ($r in $o.Roles) {
                $wantedGrants++
                try {
                    New-MgServicePrincipalAppRoleAssignment `
                        -ServicePrincipalId $sp.Id `
                        -PrincipalId $sp.Id `
                        -ResourceId $o.Sp.Id `
                        -AppRoleId $r.Id -ErrorAction Stop | Out-Null
                    $granted++
                } catch {
                    Write-Warning "  Could not grant '$($o.Api) $($r.Name)': $($_.Exception.Message)"
                }
            }
        }
        Write-Host ("  [+] Granted {0} of {1} permissions." -f $granted, $wantedGrants) -ForegroundColor Green
        if ($granted -lt $wantedGrants) {
            Write-Host "  [!] Some grants failed — complete consent manually at:" -ForegroundColor Yellow
            Write-Host "      $consentUrl" -ForegroundColor Yellow
        }
    } else {
        Write-Host ''
        Write-Host '  [!] Admin consent required. Send this URL to a Global Administrator' -ForegroundColor Yellow
        Write-Host '      of the customer tenant (they sign in once and click Accept):' -ForegroundColor Yellow
        Write-Host ''
        Write-Host "      $consentUrl" -ForegroundColor Cyan
        Write-Host ''
    }

    # ── Update clients.json ──────────────────────────────────────────────────
    $tenantId = $ctx.TenantId
    # The .onmicrosoft.com routing domain, for a NEW clients.json record: the
    # batch runner validates DelegatedOrg on every client and refused to run
    # at all when a -RegisterApp record lacked it. Read-only lookup on the
    # tenant this function is already connected to; blank if it cannot be read.
    $initialDomain = ''
    try {
        # The tenant's cloud's Graph host: the session was signed in to that cloud.
        $orgUri = [string]$cloud.GraphHost + '/v1.0/organization?$select=verifiedDomains'
        $org = Invoke-MgGraphRequest -Method GET -Uri $orgUri -OutputType HashTable -ErrorAction Stop
        $vd  = @(Get-TPNestedProperty -Object (@(Get-TPObjectField -Item $org -Key 'value' -Default @())[0]) -Path 'verifiedDomains' -Default @())
        $initialDomain = [string](@($vd | Where-Object { (Get-TPObjectField -Item $_ -Key 'isInitial' -Default $false) -eq $true } |
            ForEach-Object { Get-TPObjectField -Item $_ -Key 'name' -Default '' }) | Select-Object -First 1)
    } catch {
        Write-Warning "Could not read the tenant's .onmicrosoft.com domain; set DelegatedOrg for $TenantDomain in clients.json before a batch run. $($_.Exception.Message)"
    }
    Update-TPClientRecord -ClientsFile $ClientsFile -TenantDomain $TenantDomain `
        -ClientId $app.AppId -TenantId $tenantId -CertThumbprint $cert.Thumbprint -DelegatedOrg $initialDomain `
        -Environment $cloud.Name

    # ── EXO note: app-only EXO needs one more manual step ────────────────────
    # App-only Exchange needs both the Exchange.ManageAsApp permission
    # (requested above when it resolved) and a directory role. This script
    # does not assign the role: that needs a role-management write scope the
    # onboarding connection does not request.
    Write-Host '  [i] Exchange Online app-only access needs, in the customer tenant:' -ForegroundColor DarkGray
    if ($exoRole) {
        $exoConsentNote = if ($GrantConsent) { 'requested and included in the consent granted above.' } else { 'requested; granted when a Global Administrator opens the consent URL above.' }
        Write-Host "      1. Exchange.ManageAsApp: $exoConsentNote" -ForegroundColor DarkGray
    } else {
        Write-Host '      1. Exchange.ManageAsApp: NOT requested (it could not be resolved). Add it:' -ForegroundColor Yellow
        Write-Host '         App registrations > the app > API permissions > Add > APIs my organization' -ForegroundColor Yellow
        Write-Host '         uses > Office 365 Exchange Online > Application > Exchange.ManageAsApp,' -ForegroundColor Yellow
        Write-Host '         then Grant admin consent.' -ForegroundColor Yellow
    }
    Write-Host '      2. The "Global Reader" directory role, assigned by hand:' -ForegroundColor DarkGray
    Write-Host '         Entra > Roles and administrators > Global Reader > Add assignments > the app.' -ForegroundColor DarkGray
    Write-Host '      Graph-based collectors work as soon as consent is granted; Exchange' -ForegroundColor DarkGray
    Write-Host '      collectors work once both are in place.' -ForegroundColor DarkGray

    # ── Defender for Endpoint: context on INT-2.1 only ───────────────────────
    if ($otherUnresolved.Count -gt 0) {
        Write-Host '  [i] Not requested (could not be resolved in this tenant):' -ForegroundColor Yellow
        foreach ($u in $otherUnresolved) { Write-Host "      $u" -ForegroundColor Yellow }
        Write-Host '      To add it later: App registrations > the app > API permissions > Add a' -ForegroundColor Yellow
        Write-Host '      permission > APIs my organization uses > WindowsDefenderATP > Application' -ForegroundColor Yellow
        Write-Host '      permissions > Machine > Machine.Read.All, then Grant admin consent.' -ForegroundColor Yellow
        Write-Host '      Without it INT-2.1 says the Defender for Endpoint device counts were not' -ForegroundColor Yellow
        Write-Host '      read; no verdict or score depends on them.' -ForegroundColor Yellow
    }

    Write-Host ''
    Write-Host '  [+] Onboarding complete. Run an unattended scan with:' -ForegroundColor Green
    Write-Host "      .\Invoke-TPAssessment.ps1 -TenantDomain $TenantDomain" -ForegroundColor Cyan
    Write-Host '      (the orchestrator reads ClientId + CertThumbprint from clients.json)' -ForegroundColor DarkGray
    Write-Host ''

    return [pscustomobject]@{
        DisplayName    = $DisplayName
        ClientId       = $app.AppId
        TenantId       = $tenantId
        TenantDomain   = $TenantDomain
        CertThumbprint = $cert.Thumbprint
        PermissionsRequested = $resolved.Count + $(if ($exoRole) { 1 } else { 0 }) + @($otherApis | ForEach-Object { $_.Roles }).Count
        ExchangeManageAsApp  = [bool]$exoRole
        OtherApiPermissions  = @($otherApis | ForEach-Object { $a = $_.Api; $_.Roles | ForEach-Object { "$a $($_.Name)" } })
        OtherApiNotResolved  = @($otherUnresolved)
        ConsentUrl     = $consentUrl
        ConsentGranted = [bool]$GrantConsent
    }
}

# ── Helper: upsert the onboarding record into clients.json ───────────────────
function Update-TPClientRecord {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $ClientsFile,
        [Parameter(Mandatory)][string] $TenantDomain,
        [Parameter(Mandatory)][string] $ClientId,
        [Parameter(Mandatory)][string] $TenantId,
        [Parameter(Mandatory)][string] $CertThumbprint,
        # The tenant's .onmicrosoft.com domain, used only for a NEW record.
        [string] $DelegatedOrg = '',
        # The cloud the app was created in, recorded so every later run of this
        # client signs in there (Resolve-TPClientEnvironment).
        [ValidateSet('commercial', 'gcc', 'gcchigh', 'dod')]
        [string] $Environment = 'commercial'
    )
    Set-StrictMode -Version Latest

    # The shipped clients.json (and every other reader — Invoke-TPBatchAssessment.ps1,
    # Start-TPWebServer.ps1) is a { "clients": [...] } wrapper object, not a
    # bare array. Read through Get-TPObjectField (never bare dot-access under
    # StrictMode) and fall back to treating the parsed value itself as the
    # list only for a legacy bare-array file.
    $clients = @()
    if (Test-Path -LiteralPath $ClientsFile) {
        try {
            $raw = Get-Content -LiteralPath $ClientsFile -Raw -Encoding utf8 | ConvertFrom-Json
            # Test for the KEY, not its value: an empty list reads back as
            # $null through a function return, and the old value test then
            # treated the { "clients": [] } wrapper itself as a client record
            # and wrote it back into the list.
            if ($null -ne $raw -and $raw -isnot [array] -and $raw.PSObject.Properties['clients']) {
                $clients = @($raw.clients | Where-Object { $null -ne $_ })
            } elseif ($null -ne $raw) {
                $clients = @($raw)
            }
        } catch {
            # Never overwrite: a fresh file here would hold ONLY this tenant and
            # silently drop every other client's record.
            throw "clients.json could not be parsed, so it was left untouched: $($_.Exception.Message). Fix the file, then re-run."
        }
    }

    $now = (Get-Date).ToString('o')
    $existing = $clients | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'TenantDomain' -Default '') -eq $TenantDomain } | Select-Object -First 1
    if ($existing) {
        $existing | Add-Member -NotePropertyName ClientId       -NotePropertyValue $ClientId       -Force
        $existing | Add-Member -NotePropertyName TenantId       -NotePropertyValue $TenantId       -Force
        $existing | Add-Member -NotePropertyName CertThumbprint -NotePropertyValue $CertThumbprint -Force
        $existing | Add-Member -NotePropertyName AuthMode       -NotePropertyValue 'AppOnly'        -Force
        $existing | Add-Member -NotePropertyName Environment    -NotePropertyValue $Environment    -Force
        $existing | Add-Member -NotePropertyName OnboardedAt    -NotePropertyValue $now            -Force
    } else {
        # Every field the batch runner and clients.schema.json require, so a
        # tenant onboarded here can be batch-assessed without hand edits. The
        # Skip flags default to assessing everything; review them for the
        # client's license tier.
        $clients += [pscustomobject][ordered]@{
            ClientName        = $TenantDomain
            TenantDomain      = $TenantDomain
            TenantId          = $TenantId
            DelegatedOrg      = $DelegatedOrg
            DnsDomains        = @($TenantDomain)
            SkipPurview       = $false
            SkipTeams         = $false
            SkipSharePoint    = $false
            SkipIntune        = $false
            SkipPowerPlatform = $false
            SkipAzure         = $false
            SkipDNS           = $false
            Notes             = 'Added by Register-TPTenant.ps1. Review the Skip flags for this client''s license tier.'
            Active            = $true
            ClientId          = $ClientId
            CertThumbprint    = $CertThumbprint
            AuthMode          = 'AppOnly'
            Environment       = $Environment
            OnboardedAt       = $now
        }
    }

    if ($PSCmdlet.ShouldProcess($ClientsFile, 'Write onboarding record')) {
        $dir = Split-Path -Parent $ClientsFile
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            [void][System.IO.Directory]::CreateDirectory($dir)
        }
        # Always write back the { "clients": [...] } wrapper shape — the shape
        # every other reader in this codebase expects — even if the file that
        # was read was the legacy bare-array form.
        [ordered]@{ clients = $clients } | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $ClientsFile -Encoding utf8
        Write-Host "  [+] Recorded onboarding in $ClientsFile" -ForegroundColor Green
        # clients.json now holds tenant ClientIds + cert thumbprints — restrict ACL.
        if (Get-Command Set-TPSensitiveFileAcl -ErrorAction SilentlyContinue) {
            try { Set-TPSensitiveFileAcl -Path $ClientsFile } catch { }
        }
    }
}
