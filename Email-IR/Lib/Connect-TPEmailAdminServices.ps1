#Requires -Version 7.6
#
# Connect-TPEmailAdminServices.ps1  (v4.12.0)
#
# Purpose: Admin-scope Graph connection for the unified Email-IR workflow.
#          Distinct from BOTH:
#            * Connect-TPServices (posture assessment — never requests a
#              mail scope, so posture clients never see a mail consent
#              prompt)
#            * Connect-TPEmailServices (3-scope user-credential IR for
#              when the operator is signing in as the compromised user)
#
#          This connection is invoked by Invoke-TPSignInTriage when the
#          operator runs the admin-driven workflow: sign in once as a
#          tenant admin, triage sign-in logs to find suspicious users,
#          then auto-dive into each flagged user's mailbox without a
#          per-user credential prompt.
#
# Scopes (6; 4 with -SkipMailDive):
#   AuditLog.Read.All           — /auditLogs/signIns (the IoC source)
#   IdentityRiskyUser.Read.All  — /identityProtection/riskyUsers
#   Directory.Read.All          — tenant + user attribute reads, OAuth grants
#   User.Read.All               — display names, UPNs, account-enabled state
#   UserAuthenticationMethod.Read.All — registered MFA methods (EMAIL-4.2:
#                                 attacker-added phone/authenticator detection)
#   Mail.Read.Shared            — messages in a flagged user's mailbox, ONLY
#                                 where Exchange already grants the signed-in
#                                 admin access to it (for example FullAccess);
#                                 the delegated scope never widens Exchange
#                                 permissions (Microsoft Graph permissions
#                                 reference). It replaces Mail.Read.All and
#                                 MailboxSettings.Read.All, which do not exist
#                                 in Microsoft Graph.
#
# Inbox rules and mailbox settings of ANOTHER user are not requested: Graph
# has no delegated permission that reads them (List rules and Get
# mailboxSettings take MailboxSettings.Read, which a delegated token holds
# only for the signed-in user). The deep-dive records them as not read and
# names the Exchange command that answers them (Get-InboxRule -Mailbox).
#
# Mail.Read.Shared is sensitive. Some clients restrict mailbox access in their
# BAAs / MSP contracts; -SkipMailDive runs triage without requesting it.

function Connect-TPEmailAdminServices {
    [CmdletBinding()]
    param(
        [string] $TenantId,

        # Drop the two Mail.* scopes from the request when the operator
        # only wants sign-in triage and will run per-user Email-IR
        # separately with each user's credentials.
        [switch] $SkipMailDive
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    try {
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
    } catch {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    }

    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
        throw "Microsoft.Graph.Authentication module not installed. Run Install-TPPrerequisites.ps1 first."
    }
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop -Verbose:$false

    $scopes = @(
        'AuditLog.Read.All',
        'IdentityRiskyUser.Read.All',
        'Directory.Read.All',
        'User.Read.All'
    )
    if (-not $SkipMailDive) {
        $scopes += 'Mail.Read.Shared'
        # v4.12.1: deep-dive also checks attacker-added MFA methods (EMAIL-4.2).
        # Grouped with the mail scopes because it's only consumed by the
        # per-user deep-dive — triage-only runs shouldn't prompt for it.
        $scopes += 'UserAuthenticationMethod.Read.All'
    }

    Write-Host "  [*] Connecting to Microsoft Graph (admin scope, IR triage)..." -ForegroundColor Cyan
    Write-Host "      Scopes requested ($($scopes.Count)):" -ForegroundColor DarkGray
    foreach ($s in $scopes) { Write-Host "        - $s" -ForegroundColor DarkGray }
    Write-Host "      A browser sign-in window will open. Authenticate as a TENANT ADMIN." -ForegroundColor Yellow
    if (-not $SkipMailDive) {
        Write-Host "      Mail.Read.Shared reads a flagged user's messages only where Exchange" -ForegroundColor Yellow
        Write-Host "      already grants your account access to that mailbox (for example" -ForegroundColor Yellow
        Write-Host "      FullAccess). Inbox rules and mailbox settings are not readable this" -ForegroundColor Yellow
        Write-Host "      way; check them with Get-InboxRule -Mailbox <upn>. Use -SkipMailDive" -ForegroundColor Yellow
        Write-Host "      to triage sign-ins only, then run per-user IR separately." -ForegroundColor Yellow
    }

    $params = @{
        Scopes       = $scopes
        ContextScope = 'Process'
        NoWelcome    = $true
        ErrorAction  = 'Stop'
    }
    if ($TenantId) { $params['TenantId'] = $TenantId }

    Connect-MgGraph @params

    $ctx = Get-MgContext
    if (-not $ctx) { throw "Connect-MgGraph returned no context. Authentication failed." }

    # CWE-345 — tenant context binding. When -TenantId was supplied, the
    # operator named a specific tenant to triage (per clients.json in the
    # batch path). MSAL SSO can silently return a context bound to a DIFFERENT
    # tenant the operator is also a member/guest of (cached account picker,
    # browser session reuse). The triage that follows would then read sign-in
    # logs and mailboxes from the wrong tenant while writing the IoCs into the
    # expected client's output directory — a categorical GDAP/BAA boundary
    # violation and a silent assessment failure. Mirror the
    # Invoke-TPBatchAssessment.ps1 line 234 check: disconnect and throw on
    # mismatch so the caller surfaces a clear failure instead of misrouting
    # tenant data.
    if ($TenantId -and $ctx.TenantId -and ($ctx.TenantId -ne $TenantId)) {
        Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        throw "Tenant context mismatch: requested TenantId '$TenantId' but Graph returned context for '$($ctx.TenantId)'. MSAL may have used a cached account for a different tenant. Sign out, clear the MSAL token cache (Disconnect-MgGraph), and re-run."
    }

    Write-Host "  [+] Connected as admin: $($ctx.Account)" -ForegroundColor Green
    Write-Host "      Tenant: $($ctx.TenantId)" -ForegroundColor DarkGray

    # Verify the scopes we got actually contain what we requested. If the
    # admin consented to a subset (some tenants restrict consent), the
    # collector will fail in confusing ways downstream — surface here.
    $missing = @($scopes | Where-Object { $ctx.Scopes -notcontains $_ })
    if ($missing.Count -gt 0) {
        Write-Warning "Scope shortfall: $($missing -join ', ') was requested but the token does not carry it. The corresponding collectors will be skipped."
    }

    return $ctx
}

function Disconnect-TPEmailAdminServices {
    [CmdletBinding()] param()
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }
}
