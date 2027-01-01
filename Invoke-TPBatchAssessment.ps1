#Requires -Version 7.6
#Requires -Modules @{ ModuleName='Microsoft.Graph.Authentication'; ModuleVersion='2.20.0' }
#Requires -Modules @{ ModuleName='ExchangeOnlineManagement'; ModuleVersion='3.0.0' }
<#
.SYNOPSIS
    TenantPosture Batch Runner — GDAP multi-tenant mode.

.DESCRIPTION
    Authenticates ONCE using your NRG credentials via GDAP, then loops through
    every active client in Config\clients.json, switching tenant context per
    client via Connect-MgGraph -TenantId and
    Connect-ExchangeOnline -DelegatedOrganization.

    No per-client auth prompts. One browser login covers all tenants you have
    GDAP relationships with.

    Prerequisites:
    - Active GDAP relationships to all target tenants in Microsoft Partner Center
    - Graph scopes: the delegated list in Get-TPGraphScopeList (Lib/Connect-TPServices.ps1),
                    which $batchScopes below copies
    - Exchange Online: must hold an admin role in each client via GDAP

    Output per client: output\<tenantdomain>\<timestamp>\client\ (the report) and \internal\ (the results file)
                       (consolidated 2-file profile; -AllFiles adds the sidecars).
    Batch summary:     output\batch-summary-<timestamp>.md

.PARAMETER ClientsFile
    Path to clients.json. Defaults to Config\clients.json. Each assessment reads its client's record
    (declared EDR and awareness products, monitoring addresses, baseline tier, collectors) from this same
    file, so it can live outside the repository. A client record may also name a Profile
    (Config\profiles\<name>.psd1), so clients of different practices can share one batch; without one the
    run uses TP_PROFILE, else Config\branding.psd1. -WhatIf lists each client with what its record sets.

.PARAMETER OutputRoot
    Root directory for all client reports. Defaults to .\output\

.PARAMETER OnlyClient
    Run against a single client by TenantDomain. E.g. -OnlyClient example.com

.PARAMETER JsonOnly
    Write JSON findings only — no HTML or Markdown.

.PARAMETER Preset
    The set of reports to write for every client: Standard (the main report only), Prospect,
    Onboarding or Compliance (Invoke-TPAssessment.ps1 -Preset). Refused with -JsonOnly.

.PARAMETER ControlId
    Assess only the controls matching these wildcard patterns (passed to every client's
    Invoke-TPAssessment.ps1 -ControlId). Each pattern must match a control in Config\controls.json;
    one that matches nothing stops the batch (exit 4) before any sign-in.

.PARAMETER ExcludeControlId
    Leave these controls out of every client's run (Invoke-TPAssessment.ps1 -ExcludeControlId).

.PARAMETER DriftReport
    After each client's run writes a new results file, compare it with that client's previous run
    made with the same control selection (New-TPDriftReport.ps1 -Path output\<tenantdomain>, in a
    child process) and write <tenant>-drift-<time>.html / .md beside it. The batch summary gains a
    Drift column from the script's exit code: regressions, newly not assessed, no regressions, or
    not compared (for example a client's first run). Read-only and offline; the assessment's own
    status is unchanged.

.PARAMETER FleetDashboard
    After every client has run, build the fleet dashboard over the whole output folder
    (New-TPFleetDashboard.ps1 -OutputRoot <OutputRoot> -ClientsFile <ClientsFile>, in a child
    process) and write it to <OutputRoot>\fleet\. The batch summary names the outcome from the
    script's exit code: built, no runs found, or failed. Read-only and offline; it runs even when
    a client failed, so the dashboard shows the latest run that exists for each client, and it
    never changes the batch's own result.

.PARAMETER WhatIf
    Show which clients would be assessed without running.

.NOTES
    SECURITY:
    - Single auth session — no credentials stored or passed per client
    - TenantId validated as GUID format before use
    - DelegatedOrg validated as FQDN before use
    - Output paths sanitized — tenant domain stripped to safe chars
    - Sessions disconnected after each client (ASVS V7.4.1)
    - OWASP A01: path traversal prevention on all file paths
    - OWASP A05: TenantId and DelegatedOrg validated before any API call
    - OWASP A04: TLS 1.2/1.3 enforced at entry
#>

[CmdletBinding()]
param(
    [ValidateScript({
        if ([string]::IsNullOrEmpty($_)) { return $true }
        if ($_ -match '\.\.[/\\]' -or $_ -match '[/\\]\.\.' -or $_ -match '^\.\.' ) {
            throw "Path traversal not allowed in ClientsFile."
        }
        return $true
    })]
    [string] $ClientsFile,

    [ValidateScript({
        if ([string]::IsNullOrEmpty($_)) { return $true }
        if ($_ -match '\.\.[/\\]' -or $_ -match '[/\\]\.\.' -or $_ -match '^\.\.' ) {
            throw "Path traversal not allowed in OutputRoot."
        }
        return $true
    })]
    [string] $OutputRoot,

    # Single client filter — FQDN validated
    [ValidatePattern('^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')]
    [string] $OnlyClient,

    [switch] $JsonOnly,

    # Emit every sidecar deliverable per client (Markdown, playbook, executive,
    # playbook HTML, standalone remediation .ps1, XLSX). Default is the
    # consolidated 2-file profile (report HTML + JSON) per client — the report
    # carries the remediation script and findings CSV as embedded downloads,
    # which matters even more across a full batch.
    [switch] $AllFiles,

    # The set of reports for every client: see Invoke-TPAssessment.ps1 -Preset. A copy of
    # Get-TPReportPreset's names (it binds before anything loads), pinned equal by a test.
    [ValidateSet('Standard', 'Prospect', 'Onboarding', 'Compliance')]
    [string] $Preset,

    # A partial run for every client: see Invoke-TPAssessment.ps1 -ControlId. The pattern rule is
    # Get-TPControlIdPatternRule; this is a copy (it binds before anything loads), pinned equal by a test.
    [ValidatePattern('\A[A-Za-z0-9.*?-]{1,40}\z', Options = 'None')]
    [string[]] $ControlId,

    [ValidatePattern('\A[A-Za-z0-9.*?-]{1,40}\z', Options = 'None')]
    [string[]] $ExcludeControlId,

    # Compare each client's new run with its previous one (New-TPDriftReport.ps1). Offline.
    [switch] $DriftReport,

    # Build the fleet dashboard (New-TPFleetDashboard.ps1) after the last client. Offline.
    [switch] $FleetDashboard,

    [switch] $WhatIf
)

# OWASP ASVS V16.5.3 — strict mode at entry, same as single-tenant orchestrator.
Set-StrictMode -Version Latest

# ── Security baseline ─────────────────────────────────────────────────────────
$env:MSAL_ALLOW_BROKER = '0'
[System.Net.ServicePointManager]::SecurityProtocol =
    [System.Net.SecurityProtocolType]::Tls12 -bor
    [System.Net.SecurityProtocolType]::Tls13

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

. (Join-Path $scriptDir 'Lib' 'Resolve-TPProfilePath.ps1')
. (Join-Path $scriptDir 'Lib' 'Get-TPClientRecord.ps1')
# The one Markdown escape, for the batch summary; dot-sourced so the summary never
# depends on what state the module is in after the last client.
. (Join-Path $scriptDir 'Lib' 'ConvertTo-TPMarkdownSafe.ps1')
# The Exchange read-cmdlet list, for the runner's own Connect-ExchangeOnline below.
. (Join-Path $scriptDir 'Lib' 'Get-TPExoSessionCommand.ps1')
# Each client's cloud, from its record (Resolve-TPClientEnvironment), judged before any
# sign-in: the module loads only after the GDAP sign-in.
. (Join-Path $scriptDir 'Lib' 'Get-TPObjectField.ps1')
. (Join-Path $scriptDir 'Lib' 'Get-TPCloudEnvironment.ps1')

# A preset each client's run would refuse stops the batch here, before the first sign-in,
# by the same table (Get-TPRunConflict).
if ($Preset) {
    . (Join-Path $scriptDir 'Lib' 'Resolve-TPReportView.ps1')
    . (Join-Path $scriptDir 'Lib' 'Get-TPRunConflict.ps1')
    $presetBound = @{ Preset = $Preset; JsonOnly = $JsonOnly; ControlId = $ControlId; ExcludeControlId = $ExcludeControlId }
    foreach ($v in @(Resolve-TPReportView -View (Resolve-TPReportPreset -Preset $Preset))) { $presetBound[$v] = $true }
    $presetConflicts = @(Get-TPRunConflict -Bound $presetBound)
    if ($presetConflicts.Count -gt 0) {
        foreach ($c in $presetConflicts) { Write-Host "  [!] $c" -ForegroundColor Red }
        Write-Host "      Nothing was run." -ForegroundColor Red
        exit 4
    }
}

# A selection (-ControlId / -ExcludeControlId) is judged once, before the first sign-in, by the
# same resolver each client's run uses: a pattern that matches no control stops the batch here.
if ($ControlId -or $ExcludeControlId) {
    . (Join-Path $scriptDir 'Lib' 'Resolve-TPControlSelection.ps1')
    $selCatalog = @((Get-Content -LiteralPath (Join-Path $scriptDir 'Config' 'controls.json') -Raw -Encoding utf8 | ConvertFrom-Json -Depth 30).controls)
    $batchSelection = Resolve-TPControlSelection -Include $ControlId -Exclude $ExcludeControlId -Controls $selCatalog -SkipKeyDerivation
    if (-not $batchSelection.Valid) {
        foreach ($e in @($batchSelection.Errors)) { Write-Host "  [!] $e" -ForegroundColor Red }
        Write-Host "      Nothing was run." -ForegroundColor Red
        exit 4
    }
    Write-Host "Partial run for every client: $($batchSelection.SelectedCount) of $($batchSelection.TotalControls) controls selected." -ForegroundColor Yellow
}

. (Join-Path $scriptDir 'Lib' 'Get-TPDataRoot.ps1')
if (-not $ClientsFile) { $ClientsFile = Get-TPOperatorConfigPath -ScriptDir $scriptDir -Child 'clients.json' }
if (-not $OutputRoot)  { $OutputRoot  = Get-TPDefaultOutputPath -ScriptDir $scriptDir }
# The runner signs in before it loads the module, so the sensitive-file writer is
# dot-sourced here: the output root is proven to hold a protected file before the
# first sign-in (see "Output root" below, after the -WhatIf exit).
. (Join-Path $scriptDir 'Lib' 'Set-TPSensitiveFileAcl.ps1')
# The run-folder layout: a client's folder name (used by the probe below and by the
# per-client loop) and where a run's results file is found again.
. (Join-Path $scriptDir 'Lib' 'Resolve-TPRunFolder.ps1')

# ── Load clients.json ─────────────────────────────────────────────────────────
$resolvedCfg = [System.IO.Path]::GetFullPath($ClientsFile)
if (-not (Test-Path -LiteralPath $resolvedCfg)) {
    Write-Host "[!] clients.json not found: $resolvedCfg" -ForegroundColor Red
    exit 1
}

try {
    $registry = Get-Content -LiteralPath $resolvedCfg -Raw -Encoding utf8 |
        ConvertFrom-Json -ErrorAction Stop
} catch {
    Write-Host "[!] clients.json parse failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

$clients = @($registry.clients | Where-Object { $_.Active -eq $true })
if ($OnlyClient) {
    $clients = @($clients | Where-Object { $_.TenantDomain -eq $OnlyClient })
}

if ($clients.Count -eq 0) {
    Write-Host "[!] No active clients to assess." -ForegroundColor Yellow
    exit 0
}

# Validate TenantId and DelegatedOrg on every client before any auth
$GUID_PATTERN = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
$FQDN_PATTERN = '^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
foreach ($c in $clients) {
    # PSObject.Properties, not $c.DelegatedOrg: under StrictMode reading a
    # field a record lacks THROWS, which crashed the batch with a bare
    # PropertyNotFound instead of this message.
    $cName = if ($c.PSObject.Properties['ClientName']) { $c.ClientName } else { '(unnamed client)' }
    $cTid  = if ($c.PSObject.Properties['TenantId'])     { [string]$c.TenantId }     else { '' }
    $cOrg  = if ($c.PSObject.Properties['DelegatedOrg']) { [string]$c.DelegatedOrg } else { '' }
    if ($cTid -notmatch $GUID_PATTERN) {
        Write-Host "[!] ${cName}: TenantId '$cTid' is not a valid GUID. Update clients.json." -ForegroundColor Red
        exit 1
    }
    if ($cOrg -notmatch $FQDN_PATTERN) {
        Write-Host "[!] ${cName}: DelegatedOrg '$cOrg' is missing or not a valid FQDN. Set it to the tenant's .onmicrosoft.com domain in clients.json." -ForegroundColor Red
        exit 1
    }
    # The record's cloud (Environment, written by Register-TPTenant.ps1): a value that is not
    # a cloud name stops the batch here, before any sign-in.
    $cCloud = Resolve-TPClientEnvironment -ClientRecord $c -TenantDomain ([string](Get-TPObjectField -Item $c -Key 'TenantDomain' -Default ''))
    if ($cCloud.Error) {
        Write-Host "[!] ${cName}: $($cCloud.Error)" -ForegroundColor Red
        exit 1
    }
    # A client's Profile and declared products are checked now, before any sign-in: a misspelled profile
    # would otherwise stop that client's run after the whole batch had authenticated, and a product name
    # the declaration rejects would stop it only after the assessment had run.
    $cProfile = if ($c.PSObject.Properties['Profile']) { [string]$c.Profile } else { '' }
    if ($cProfile) {
        $pc = Resolve-TPProfilePath -Root $scriptDir -Name $cProfile
        if ($pc.Status -in @('BadName', 'NotFound')) {
            Write-Host "[!] ${cName}: Profile '$cProfile': $($pc.Message)" -ForegroundColor Red
            exit 1
        }
    }
    foreach ($declName in @('ThirdPartyEDR', 'ThirdPartyAwareness')) {
        $declValue = if ($c.PSObject.Properties[$declName]) { [string]$c.$declName } else { '' }
        if ($declValue -and $declValue -cnotmatch (Get-TPProductNamePattern)) {
            Write-Host "[!] ${cName}: $declName '$declValue' is not a product name (letters, digits, spaces and . & ( ) + / - only, 2 to 60 characters). Fix it in clients.json." -ForegroundColor Red
            exit 1
        }
    }
}

# ── Banner ────────────────────────────────────────────────────────────────────
Write-Host ''
Write-Host '================================================================' -ForegroundColor Cyan
Write-Host " TenantPosture Batch  —  $($clients.Count) tenant(s)" -ForegroundColor Cyan
Write-Host ' Auth: GDAP (one login covers all)' -ForegroundColor Cyan
Write-Host '================================================================' -ForegroundColor Cyan
# Each client with what ITS RECORD sets: a "-" means the record sets nothing, and whatever the profile
# declares (EdrStack, AwarenessStack) still applies to that run.
$recordField = { param($o, $n) if ($o.PSObject.Properties[$n] -and "$($o.$n)") { [string]$o.$n } else { '-' } }
# A client whose record names a cloud with its own Microsoft Entra (GCC High, DoD) is not run:
# the one GDAP sign-in is in the worldwide cloud, and GDAP does not reach across clouds.
# It is listed here and reported as Skipped; Invoke-TPAssessment.ps1 -TenantDomain runs it in its cloud.
$clientCloudOf = {
    param($o)
    Get-TPCloudEnvironment -Name (Resolve-TPClientEnvironment -ClientRecord $o -TenantDomain ([string]$o.TenantDomain)).Environment
}
foreach ($c in $clients) {
    $cc = & $clientCloudOf $c
    Write-Host "  $($c.ClientName) — $($c.TenantDomain)" -ForegroundColor White
    Write-Host "      profile: $(& $recordField $c 'Profile')   EDR: $(& $recordField $c 'ThirdPartyEDR')   awareness: $(& $recordField $c 'ThirdPartyAwareness')   cloud: $($cc.Name)" -ForegroundColor DarkGray
    if ([string]$cc.GraphEnvironment -ne 'Global') {
        Write-Host "      Skipped in this batch: $($cc.Label) is outside the worldwide cloud the GDAP sign-in uses. Run .\Invoke-TPAssessment.ps1 -TenantDomain $($c.TenantDomain)." -ForegroundColor Yellow
    }
}
Write-Host ''

if ($WhatIf) {
    if ($FleetDashboard) { Write-Host "  Then: fleet dashboard to $(Join-Path ([System.IO.Path]::GetFullPath($OutputRoot)) 'fleet')" -ForegroundColor DarkGray }
    Write-Host "WhatIf — no assessments run." -ForegroundColor Yellow
    exit 0
}

# ── Output root: proven before the first sign-in ─────────────────────────────
# Every client's results land under this root only where they can be protected.
# The root, and each selected client's folder that already exists (one could be a
# junction or mount onto another volume), is written through the real writer and
# read back; a folder that cannot hold the protection is refused with the remedy
# (exit 4) before any sign-in. -WhatIf has already returned, so a preview creates
# and probes nothing.
$probeRoot = [System.IO.Path]::GetFullPath($OutputRoot)
if (-not (Test-Path -LiteralPath $probeRoot)) { [void][System.IO.Directory]::CreateDirectory($probeRoot) }
$probeDirs = @($probeRoot) + @(foreach ($c in $clients) {
    $cp = Join-Path $probeRoot (Get-TPClientFolderName -Domain ([string]$c.TenantDomain))
    if (Test-Path -LiteralPath $cp -PathType Container) { $cp }
})
foreach ($pd in $probeDirs) {
    try { $null = Test-TPSensitiveOutputFolder -Path $pd }
    catch { Write-Host "[!] $($_.Exception.Message)" -ForegroundColor Red; exit 4 }
}

# ── Initial Graph auth — one prompt for all tenants ───────────────────────────
# GDAP: authenticate against your own NRG tenant with the scopes needed
# Partner Center GDAP relationships grant the delegated access — no per-client auth needed
Write-Host '[-] Authenticating (one-time browser login)...' -ForegroundColor Cyan
# Also used for every per-client context switch, so a re-auth there can
# never yield a context missing the scopes the orchestrator needs.
$batchScopes = @(
    'User.Read.All','Group.Read.All','Directory.Read.All',
    'Policy.Read.All','AuditLog.Read.All','Application.Read.All',
    'RoleManagement.Read.All','SecurityEvents.Read.All',
    'IdentityRiskyUser.Read.All',
    'Organization.Read.All','Sites.Read.All',
    'DeviceManagementConfiguration.Read.All',
    'DeviceManagementApps.Read.All',
    'SharePointTenantSettings.Read.All',
    'DeviceManagementManagedDevices.Read.All',
    'DeviceManagementServiceConfig.Read.All',
    'Policy.Read.PermissionGrant',
    'IdentityRiskyServicePrincipal.Read.All',
    'AttackSimulation.Read.All',
    'AccessReview.Read.All',
    'RoleManagementAlert.Read.Directory',
    'CustomDetection.Read.All',
    'Domain-InternalFederation.Read.All',
    'DeviceManagementRBAC.Read.All',
    'DeviceLocalCredential.ReadBasic.All',
    'BitlockerKey.ReadBasic.All',
    'OrgSettings-AppsAndServices.Read.All',
    'OrgSettings-Forms.Read.All',
    'CopilotPolicySettings.Read',
    'ReportSettings.Read.All'
)
try {
    # Request the SAME 30 scopes as Connect-TPServices / CLAUDE.md. This one
    # login must cover everything the per-client orchestrator needs, because the
    # orchestrator now REUSES this context instead of reconnecting (reconnecting
    # with a superset of scopes would trigger MSAL incremental-consent re-auth on
    # every client). The re-consent-only scopes (IdentityRiskyServicePrincipal,
    # AttackSimulation, AccessReview, RoleManagementAlert, CustomDetection) are
    # requested here too so AAD-11.3 / DEF-4.6 / AAD-8.2 / AAD-8.1 / AAD-10.3
    # collect in batch wherever the client tenant has granted them; where they
    # haven't, those controls report NotApplicable naming the permission.
    Connect-MgGraph -Scopes $batchScopes -ContextScope Process -NoWelcome -ErrorAction Stop
    Write-Host '  [+] Graph authenticated' -ForegroundColor Green
} catch {
    Write-Host "  [!] Graph auth failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# ── Load module ───────────────────────────────────────────────────────────────
$manifestPath = Join-Path $scriptDir 'TenantPosture.psd1'
try {
    Import-Module $manifestPath -Force -ErrorAction Stop
} catch {
    Write-Host "  [!] Module load failed: $($_.Exception.Message)" -ForegroundColor Red
    Disconnect-MgGraph -ErrorAction SilentlyContinue
    exit 1
}

# ── Batch loop ────────────────────────────────────────────────────────────────
$resolvedOutput = [System.IO.Path]::GetFullPath($OutputRoot)
$timestamp      = Get-Date -Format 'yyyyMMdd-HHmmss'
$batchResults   = [System.Collections.Generic.List[object]]::new()
$orchPath       = Join-Path $scriptDir 'Invoke-TPAssessment.ps1'

foreach ($client in $clients) {
    $clientStart = Get-Date

    # Sanitize domain for use in output path — OWASP A01
    $safeDir   = Get-TPClientFolderName -Domain ([string]$client.TenantDomain)
    $clientOut = Join-Path $resolvedOutput $safeDir

    Write-Host ''
    Write-Host "━━━ $($client.ClientName) ($($client.TenantDomain)) ━━━" -ForegroundColor Cyan

    $status = 'Success'
    $errMsg = ''
    $driftStatus = ''
    $newRunWritten = $false
    $aiReviewPath = ''

    try {
        # Clear-TPState (not Clear-TPFindings) to prevent raw-data bleed between tenants — CLAUDE.md mandates this.
        # Run BEFORE any tenant context switch so prior tenant's raw data, coverage,
        # and exception log cannot leak into the next client's evaluation pass.
        Clear-TPState

        # A GCC High or DoD client is not signed in to from the worldwide GDAP session (see the
        # banner): it is reported Skipped and nothing below runs for it.
        $clientCloud = & $clientCloudOf $client
        $cloudSkipped = ([string]$clientCloud.GraphEnvironment -ne 'Global')
        if ($cloudSkipped) {
            $status = 'Skipped'
            $errMsg = "$($clientCloud.Label) is outside the worldwide cloud the GDAP sign-in uses. Run .\Invoke-TPAssessment.ps1 -TenantDomain $($client.TenantDomain) for this client."
            Write-Host "  [i] Skipped: $errMsg" -ForegroundColor Yellow
        }

        # Switch Graph context to this client tenant via GDAP
        # TenantId already validated as GUID above
        if (-not $cloudSkipped) {
            Write-Host "  [-] Switching Graph context → $($client.TenantId)..." -ForegroundColor DarkGray
            Connect-MgGraph -TenantId $client.TenantId -Scopes $batchScopes -ContextScope Process -NoWelcome -ErrorAction Stop
        }

        # Verify Graph context actually switched to the expected tenant.
        # Connect-MgGraph can return success while leaving a cached context
        # bound to a different tenant (token still valid for prior tenant,
        # GDAP relationship pending, etc.). Trusting the return value alone
        # risks running an assessment against the WRONG tenant and writing
        # findings to the wrong client's output directory.
        # NOTE: $tenantMismatch flag short-circuits to skip EXO connect and
        # orchestrator run while still flowing through finally + batch summary,
        # so the operator sees the skipped client in the run summary table.
        # A cloud-skipped client sets it too, so nothing runs for it.
        $tenantMismatch = $cloudSkipped
        $ctx = if ($cloudSkipped) { $null } else { Get-MgContext }
        if (-not $cloudSkipped -and (-not $ctx -or $ctx.TenantId -ne $client.TenantId)) {
            $actualTenant = if ($ctx) { $ctx.TenantId } else { '<no context>' }
            Write-Warning "Tenant context mismatch for $($client.ClientName): expected $($client.TenantId), got $actualTenant. Skipping."
            $status = 'TenantMismatch'
            $errMsg = "Graph context tenant $actualTenant != expected $($client.TenantId)"
            $tenantMismatch = $true
        }

        if (-not $tenantMismatch) {
            # Connect EXO via delegated org
            Write-Host "  [-] Connecting EXO → $($client.DelegatedOrg)..." -ForegroundColor DarkGray
            # The same read-cmdlet list every TenantPosture connection loads, so the
            # assessment that reuses this session finds every cmdlet it calls.
            Connect-ExchangeOnline -DelegatedOrganization $client.DelegatedOrg `
                -CommandName (Get-TPExoSessionCommand -Session ExchangeOnline) `
                -ShowBanner:$false -ErrorAction Stop

            # Same defense-in-depth for EXO. Get-ConnectionInformation surfaces
            # the actual tenant of the established session — compare against
            # what we asked for. A mismatch means another tenant's mailbox
            # cmdlets would run, which is a categorical assessment failure.
            $exoCtx = Get-ConnectionInformation -ErrorAction SilentlyContinue |
                Where-Object { $_.State -eq 'Connected' } |
                Select-Object -First 1
            if ($exoCtx -and $exoCtx.TenantId -and $exoCtx.TenantId -ne $client.TenantId) {
                Write-Warning "EXO context mismatch for $($client.ClientName): expected $($client.TenantId), got $($exoCtx.TenantId). Skipping."
                $status = 'TenantMismatch'
                $errMsg = "EXO context tenant $($exoCtx.TenantId) != expected $($client.TenantId)"
                $tenantMismatch = $true
            }
        }

        if (-not $tenantMismatch) {
            # Build params
            # -TenantDomain pins the run to this client: the orchestrator looks
            # up TenantId and DelegatedOrg in clients.json, refuses a Graph or
            # Exchange session on any other tenant, and opens Security &
            # Compliance (Purview) with -DelegatedOrganization. -KeepSession
            # leaves the shared GDAP Graph session up for the next client;
            # this loop tears down the per-client sessions itself.
            $params = @{ OutputPath = $clientOut; TenantDomain = $client.TenantDomain; KeepSession = $true; ClientsFile = $resolvedCfg }
            # The client's own profile when its record names one (validated above); otherwise the child uses TP_PROFILE.
            if ($client.PSObject.Properties['Profile'] -and "$($client.Profile)") { $params['Profile'] = [string]$client.Profile }
            # Optional field: read through PSObject.Properties, as Profile is above, because a
            # plain read of a missing property throws under StrictMode and failed every record
            # without it.
            if ($client.PSObject.Properties['UserPrincipalName'] -and "$($client.UserPrincipalName)") { $params['UserPrincipalName'] = [string]$client.UserPrincipalName }
            if ($client.SkipPurview)       { $params['SkipPurview']       = $true }
            if ($client.SkipTeams)         { $params['SkipTeams']         = $true }
            if ($client.SkipSharePoint)    { $params['SkipSharePoint']    = $true }
            if ($client.SkipIntune)        { $params['SkipIntune']        = $true }
            if ($client.SkipPowerPlatform) { $params['SkipPowerPlatform'] = $true }
            # Optional in clients.json (a record written before the Azure read lacks it): absent is
            # not skipped, and only a JSON true skips.
            if ((Get-TPObjectField -Item $client -Key 'SkipAzure' -Default $null) -eq $true) { $params['SkipAzure'] = $true }
            if ($client.SkipDNS)           { $params['SkipDNS']           = $true }
            # Opt-in collectors from the client's Collectors block (the entry point reads the same block by -TenantDomain; passing it here keeps the batch explicit).
            if ($client.PSObject.Properties['Collectors'] -and $client.Collectors -and $client.Collectors.PSObject.Properties['SharePointShell'] -and [bool]$client.Collectors.SharePointShell) { $params['IncludeSharePointShell'] = $true }
            if ($JsonOnly)                 { $params['JsonOnly']           = $true }
            if ($AllFiles)                 { $params['AllFiles']           = $true }
            if ($Preset)                   { $params['Preset']             = $Preset }
            if ($ControlId)                { $params['ControlId']          = @($ControlId) }
            if ($ExcludeControlId)         { $params['ExcludeControlId']   = @($ExcludeControlId) }
            if ($client.DnsDomains -and @($client.DnsDomains).Count -gt 0) {
                $params['DnsDomains'] = @($client.DnsDomains)
            }
            # The client's AI readiness rules, Config/ai-readiness/<slug of ClientName>.psd1,
            # found by the one lookup the review uses; clients.json gains no field. No file:
            # nothing is passed and the review uses the default conditions. A file that is
            # found is passed even when invalid, so the run refuses it (exit 4) and says why.
            $aiRules = Get-TPAiReadinessRules -ClientName ([string]$client.ClientName)
            if ($aiRules.Available -and $aiRules.Path) { $params['AiReadinessRules'] = [string]$aiRules.Path }

            # Run assessment — collectors + evaluators + publishers
            & $orchPath @params

            # Exit-code spec (Invoke-TPAssessment.ps1): 0 success, 1 auth
            # failure, 2 no findings, 3 partial collection, 4 fatal error.
            # `& $orchPath` returning normally says nothing about how the
            # child script exited — without reading $LASTEXITCODE here a
            # client whose assessment failed auth (or worse) was recorded as
            # Success in the batch summary, and the post-run guardrail below
            # would then read back a STALE results.json from a PRIOR run and
            # report it "verified".
            $exitCode = $LASTEXITCODE
            switch ($exitCode) {
                1 { $status = 'Failed';     $errMsg = 'Assessment exited 1 (auth failure).' }
                2 { $status = 'NoFindings'; $errMsg = 'Assessment exited 2 (no findings).' }
                3 { $status = 'Partial';    $errMsg = 'Assessment exited 3 (partial collection).' }
                4 { $status = 'Fatal';      $errMsg = 'Assessment exited 4 (fatal error).' }
                default { }
            }

            # ── Post-run tenant guardrail (defense in depth) ─────────────────
            # The pre-run checks verify the Graph/EXO CONTEXT before collecting;
            # this verifies the RESULT after. Read back the report just written
            # and confirm the tenant it actually reflects matches this client.
            # Catches any path where collection ran against the wrong tenant
            # (stale session, reuse gone wrong) before the operator ships the
            # report to the wrong client.
            # -Filter LastWriteTime -gt $clientStart so a failed run (no new
            # file written) cannot be "verified" against the PREVIOUS run's
            # results.json still sitting in $clientOut.
            try {
                $latestJson = Get-TPRunResultsFile -Folder $clientOut |
                    Where-Object { $_.LastWriteTime -gt $clientStart } |
                    Sort-Object LastWriteTime -Descending | Select-Object -First 1
                if ($latestJson) {
                    $newRunWritten = $true
                    # The review the run wrote beside its results file, linked in the summary.
                    $aiCandidate = Join-Path (Get-TPRunClientFolder -ResultsPath $latestJson.FullName) ($latestJson.Name -replace '-results\.json$', '-ai-readiness-review.html')
                    if (Test-Path -LiteralPath $aiCandidate -PathType Leaf) { $aiReviewPath = $aiCandidate }
                    $collected = Get-Content -LiteralPath $latestJson.FullName -Raw -Encoding utf8 | ConvertFrom-Json -ErrorAction Stop
                    $collectedTid = ''
                    if ($collected.Connections -and $collected.Connections.TenantId) { $collectedTid = [string]$collected.Connections.TenantId }
                    elseif ($collected.Metadata -and $collected.Metadata.TenantId)    { $collectedTid = [string]$collected.Metadata.TenantId }
                    if (-not $collectedTid) {
                        # A run whose Graph session did not connect records no
                        # tenant, though its other workloads may have collected
                        # from some tenant. An empty value proves nothing, so it
                        # is not reported as verified.
                        Write-Warning "POST-RUN TENANT NOT VERIFIED for $($client.ClientName): the report records no tenant ID, so it cannot be shown to be tenant $($client.TenantId). Do NOT deliver it until checked."
                        $status = 'TenantVerifyFailed'
                        $errMsg = "Collected tenant not recorded; expected $($client.TenantId)"
                    } elseif ($collectedTid -ne $client.TenantId) {
                        Write-Warning "POST-RUN TENANT MISMATCH for $($client.ClientName): report tenant $collectedTid != expected $($client.TenantId). The report may reflect the WRONG tenant — do NOT deliver it."
                        $status = 'TenantVerifyFailed'
                        $errMsg = "Collected tenant $collectedTid != expected $($client.TenantId)"
                    } else {
                        Write-Host "  [+] Post-run tenant verified ($collectedTid)" -ForegroundColor DarkGreen
                    }
                } else {
                    Write-Warning "Post-run guardrail: no results.json found for $($client.ClientName) — cannot verify collected tenant."
                }
            } catch {
                Write-Warning "Post-run tenant verification failed to read results for $($client.ClientName): $($_.Exception.Message)"
            }

            # ── Drift (-DriftReport): this run against the client's previous run ──
            # Only when this run wrote a results file that was not flagged as another
            # tenant's. A child process, so the standalone script's exit-code contract
            # (New-TPDriftReport.ps1 .NOTES) is exactly what is read here, and its
            # module import cannot disturb this session's.
            if ($DriftReport -and $newRunWritten -and $status -ne 'TenantVerifyFailed') {
                & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File (Join-Path $scriptDir 'New-TPDriftReport.ps1') -Path $clientOut
                $driftStatus = switch ($LASTEXITCODE) {
                    0 { 'No regressions' }
                    5 { 'Regressions' }
                    6 { 'Newly not assessed' }
                    default { 'Not compared' }
                }
            } elseif ($DriftReport) {
                $driftStatus = 'Not compared'
            }
        }

    } catch {
        $status = 'Failed'
        $errMsg = Protect-TPSecretText -Text $_.Exception.Message
        Write-Host "  [!] $errMsg" -ForegroundColor Red
    } finally {
        # Always disconnect the per-client sessions before the next client —
        # ASVS V7.4.1. Disconnect-ExchangeOnline with no -ConnectionId closes
        # every Exchange AND Security & Compliance session; Teams and the
        # SharePoint shell are separate.
        try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue } catch {}
        try { if (Get-Command Disconnect-MicrosoftTeams -ErrorAction SilentlyContinue) { Disconnect-MicrosoftTeams -ErrorAction SilentlyContinue | Out-Null } } catch {}
        try { if (Get-Command Disconnect-SPOService -ErrorAction SilentlyContinue) { Disconnect-SPOService -ErrorAction SilentlyContinue | Out-Null } } catch {}
    }

    $elapsed = [int](New-TimeSpan -Start $clientStart -End (Get-Date)).TotalMinutes
    $batchResults.Add([PSCustomObject]@{
        ClientName   = $client.ClientName
        TenantDomain = $client.TenantDomain
        Status       = $status
        Error        = $errMsg
        OutputPath   = $clientOut
        ElapsedMin   = $elapsed
        Drift        = $(if ($driftStatus) { $driftStatus } else { 'Not compared' })
        AiReadinessReview = $aiReviewPath
    })
}

# ── Disconnect Graph ─────────────────────────────────────────────────────────
try { Disconnect-MgGraph -ErrorAction SilentlyContinue } catch {}

# ── Batch summary ─────────────────────────────────────────────────────────────
if (-not (Test-Path -LiteralPath $resolvedOutput)) {
    [void][System.IO.Directory]::CreateDirectory($resolvedOutput)
}

$summaryPath = Join-Path $resolvedOutput "batch-summary-$timestamp.md"

# ── Fleet dashboard (-FleetDashboard): every client's latest run on one page ──
# A child process, as with -DriftReport, so New-TPFleetDashboard.ps1's exit-code
# contract (0 built, 2 no runs found, 4 fatal) is exactly what is read here. It
# runs after a failed client too: the dashboard shows the latest run each client
# has and names the ones never assessed. Its outcome never changes the batch's.
$fleetStatus = ''
$fleetPath   = Join-Path $resolvedOutput 'fleet'
if ($FleetDashboard) {
    & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File (Join-Path $scriptDir 'New-TPFleetDashboard.ps1') -OutputRoot $resolvedOutput -ClientsFile $resolvedCfg
    $fleetStatus = switch ($LASTEXITCODE) {
        0 { 'Built' }
        2 { 'Not built: no assessment runs found' }
        default { "Not built: the dashboard script failed (exit $LASTEXITCODE)" }
    }
}

# Audit fix (v4.6.x MED #7): every tenant-sourced value gets escaped before
# Markdown interpolation. clients.json is operator-controlled today, but
# discipline + parity with Publish-TPAssessmentSummary keeps the threat
# model consistent across publishers — and a future code path that loads
# clients from a partner-portal API would inherit the same protection.
function EscMd {
    # One Markdown rule for the whole tool: Lib/ConvertTo-TPMarkdownSafe.ps1. The
    # private chain this replaced left [ and ] alone, so a client name or an error
    # message could form a link in the summary.
    param([object]$Value)
    return (ConvertTo-TPMarkdownSafe $Value)
}

$sb = [System.Text.StringBuilder]::new()
$null = $sb.AppendLine("# TenantPosture Batch Summary")
$null = $sb.AppendLine()
$null = $sb.AppendLine("**Run:** $(Get-Date -Format 'MMMM dd, yyyy HH:mm')")
$null = $sb.AppendLine("**Clients:** $($batchResults.Count) assessed")
if ($FleetDashboard) {
    $fleetLine = if ($fleetStatus -eq 'Built') { "Built in $fleetPath" } else { $fleetStatus }
    $null = $sb.AppendLine("**Fleet dashboard:** $(EscMd $fleetLine)")
}
$null = $sb.AppendLine()
if ($DriftReport) {
    $null = $sb.AppendLine("| Client | Tenant | Status | Time | Drift | Report |")
    $null = $sb.AppendLine("|--------|--------|--------|------|-------|--------|")
} else {
    $null = $sb.AppendLine("| Client | Tenant | Status | Time | Report |")
    $null = $sb.AppendLine("|--------|--------|--------|------|--------|")
}
foreach ($r in $batchResults) {
    # A client in another Microsoft cloud was not run, which is not a failure.
    $icon = switch ($r.Status) { 'Success' { '✅' } 'Skipped' { '➖' } default { '❌' } }
    $driftCell = if ($DriftReport) { " $(EscMd $r.Drift) |" } else { '' }
    $null = $sb.AppendLine("| $(EscMd $r.ClientName) | $(EscMd $r.TenantDomain) | $icon $(EscMd $r.Status) | $($r.ElapsedMin)m |$driftCell $(EscMd $r.OutputPath) |")
}

$failed = @($batchResults | Where-Object { $_.Status -notin @('Success', 'Skipped') })
if ($failed.Count -gt 0) {
    $null = $sb.AppendLine()
    $null = $sb.AppendLine("## Failed Assessments")
    foreach ($f in $failed) {
        $null = $sb.AppendLine()
        $null = $sb.AppendLine("**$(EscMd $f.ClientName):** $(EscMd $f.Error)")
    }
}
# Each AI readiness review a run wrote beside its report (a view; it changes no status).
$aiReviews = @($batchResults | Where-Object { $_.AiReadinessReview })
if ($aiReviews.Count -gt 0) {
    $null = $sb.AppendLine()
    $null = $sb.AppendLine("## AI Readiness Reviews")
    $null = $sb.AppendLine()
    foreach ($r in $aiReviews) { $null = $sb.AppendLine("- $(EscMd $r.ClientName): $(EscMd $r.AiReadinessReview)") }
}
$skipped = @($batchResults | Where-Object { $_.Status -eq 'Skipped' })
if ($skipped.Count -gt 0) {
    $null = $sb.AppendLine()
    $null = $sb.AppendLine("## Not Run in This Batch")
    foreach ($f in $skipped) {
        $null = $sb.AppendLine()
        $null = $sb.AppendLine("**$(EscMd $f.ClientName):** $(EscMd $f.Error)")
    }
}

$sb.ToString() | Out-File -LiteralPath $summaryPath -Encoding utf8

# Audit-finding fix (HIGH #2): batch summary includes per-tenant status,
# tenant domains, and exception messages — same sensitivity tier as the
# per-client baseline JSON. Apply ACL hardening if helper is loaded
# (Set-TPSensitiveFileAcl was exported by the module imported above).
if (Get-Command Set-TPSensitiveFileAcl -ErrorAction SilentlyContinue) {
    Set-TPSensitiveFileAcl -Path $summaryPath -ErrorAction SilentlyContinue
}

# ── Final ─────────────────────────────────────────────────────────────────────
$success = @($batchResults | Where-Object { $_.Status -eq 'Success' }).Count
Write-Host ''
Write-Host '================================================================' -ForegroundColor Cyan
Write-Host " Done: $success/$($batchResults.Count) succeeded" -ForegroundColor $(if ($success -eq $batchResults.Count) { 'Green' } else { 'Yellow' })
if ($skipped.Count -gt 0) { Write-Host " Not run here (another Microsoft cloud): $($skipped.Count). Run each with .\Invoke-TPAssessment.ps1 -TenantDomain <domain>." -ForegroundColor Yellow }
Write-Host " Summary: $summaryPath" -ForegroundColor White
if ($FleetDashboard) {
    Write-Host " Fleet dashboard: $(if ($fleetStatus -eq 'Built') { $fleetPath } else { $fleetStatus })" -ForegroundColor $(if ($fleetStatus -eq 'Built') { 'White' } else { 'Yellow' })
}
Write-Host ''
