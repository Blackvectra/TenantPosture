#Requires -Version 7.6
#Requires -Modules @{ ModuleName='Microsoft.Graph.Authentication'; ModuleVersion='2.20.0' }
<#
.SYNOPSIS
    Fill the clients file from the operator's GDAP relationships: add customers that are
    missing (switched off, for review) and report entries with no active relationship.

.DESCRIPTION
    Signs in once to the OPERATOR's tenant (the partner tenant holding the GDAP
    relationships) and reads every active delegated admin relationship. For each customer
    not yet in the clients file, it connects to that customer through GDAP and reads
    GET /organization for its default, .onmicrosoft.com and verified DNS domains, so the
    new entry needs no hand-typed tenant ID or routing domain.

    What it changes, and only with confirmation (-WhatIf previews it):
      - It ADDS an entry per new customer with Active = false and every Skip flag false.
        A person reviews the entry, sets the Skip flags for the client's licensing, and
        switches it on. Nothing it adds is ever assessed until then.
      - It never edits, deactivates or removes an existing entry. An entry whose tenant has
        no active relationship, and a relationship ending soon, are reported for a person
        to act on.
      - The previous file is kept beside it as <name>.bak before the new one replaces it.
    It writes nothing to any tenant: every Graph call is a GET.

    The file is written back as JSON with two-space indentation, so hand alignment in the
    existing file is not preserved; every existing entry and field is.

.PARAMETER ClientsFile
    The clients file to read and update. Default: Config\clients.json. A file that does not
    exist is created with only the new customers.

.PARAMETER NoResolve
    Do not connect to each new customer. New entries are added with TenantDomain,
    DelegatedOrg and DnsDomains empty, and their Notes say so; the batch refuses to run an
    entry like that until it is filled in and switched on.

.PARAMETER ExpiringDays
    A relationship ending within this many days is reported. Default 30.

.PARAMETER PassThru
    Return the plan (new entries, entries with no active relationship, relationships
    ending soon) and whether the file was written.

.EXAMPLE
    .\Sync-TPClientRegistry.ps1 -WhatIf
    Show what would be added and reported, without writing the file.

.EXAMPLE
    .\Sync-TPClientRegistry.ps1
    Add the missing customers to Config\clients.json (asks before writing).

.NOTES
    Graph, delegated, signed in as the operator:
      Operator tenant: DelegatedAdminRelationship.Read.All
        GET /tenantRelationships/delegatedAdminRelationships?$filter=status eq 'active'
        The account needs a Partner Center / Entra role that can read GDAP relationships,
        and the scope needs admin consent once, in the operator tenant only.
      Each new customer tenant (through GDAP): Organization.Read.All
        GET /organization?$select=id,displayName,verifiedDomains
        The tenant ID it returns must equal the relationship's, or the customer is left
        unresolved: a sign-in that landed in another tenant never names a client's domains.
    These scopes belong to this script only; the assessment never requests
    DelegatedAdminRelationship.Read.All.

    Data consumed: the clients file. Data keys: none.
    Exit codes: 0 success (including nothing to add), 1 sign-in failed, 4 fatal error
    (the relationships could not be read completely, or the file could not be read or
    written). An incomplete read never reports an entry as having no relationship.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [ValidateScript({
        if ($_ -match '\.\.[\\\/]' -or $_ -match '^\.\.') { throw 'Path traversal not allowed in ClientsFile.' }
        return $true
    })]
    [string] $ClientsFile,

    [switch] $NoResolve,

    [ValidateRange(1, 365)]
    [int] $ExpiringDays = 30,

    [switch] $PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$env:MSAL_ALLOW_BROKER = '0'

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
. (Join-Path $scriptDir 'Lib' 'Get-TPDataRoot.ps1')
if (-not $ClientsFile) { $ClientsFile = Get-TPOperatorConfigPath -ScriptDir $scriptDir -Child 'clients.json' }
$resolvedCfg = [System.IO.Path]::GetFullPath($ClientsFile)

function Write-TPSyncLine([string] $Text, [string] $Color = 'White') { Write-Host $Text -ForegroundColor $Color }

try {
    Import-Module (Join-Path $scriptDir 'TenantPosture.psm1') -Force -ErrorAction Stop
} catch {
    Write-TPSyncLine "[!] Module load failed: $($_.Exception.Message)" Red
    exit 4
}

# Get-TPGraphAllPages is module-internal (not in FunctionsToExport), so it is called in
# the module's scope, as Start-TPMcpServer.ps1 does; it is GET-only and throws at its cap.
$tpModule = Get-Module TenantPosture
function Read-TPSyncGraphCollection([string] $Uri) {
    & $tpModule { param($u) Get-TPGraphAllPages -Uri $u } $Uri
}

# ── The current file (missing is allowed: it is created) ─────────────────────
$registry = [pscustomobject]@{ clients = @() }
$fileExisted = Test-Path -LiteralPath $resolvedCfg -PathType Leaf
if ($fileExisted) {
    try {
        $registry = Get-Content -LiteralPath $resolvedCfg -Raw -Encoding utf8 | ConvertFrom-Json -ErrorAction Stop
        if (-not $registry.PSObject.Properties['clients']) { throw "it has no 'clients' array" }
    } catch {
        Write-TPSyncLine "[!] $(Split-Path -Leaf $resolvedCfg) could not be read: $($_.Exception.Message). Nothing was changed." Red
        exit 4
    }
}

# ── Operator tenant: every active GDAP relationship ──────────────────────────
try {
    Connect-MgGraph -Scopes 'DelegatedAdminRelationship.Read.All' -ContextScope Process -NoWelcome -ErrorAction Stop
} catch {
    Write-TPSyncLine "[!] Sign-in to the operator tenant failed: $($_.Exception.Message)" Red
    exit 1
}
$operatorTenant = [string](Get-MgContext).TenantId

$relationships = @()
try {
    # Read to the last page; a cap or an error stops the run rather than under-report.
    $uri = "https://graph.microsoft.com/v1.0/tenantRelationships/delegatedAdminRelationships?`$filter=status eq 'active'&`$select=id,displayName,status,customer,endDateTime"
    $relationships = @(Read-TPSyncGraphCollection -Uri $uri)
} catch {
    Write-TPSyncLine "[!] The GDAP relationships could not be read completely: $($_.Exception.Message)" Red
    Write-TPSyncLine '    The account needs a role that can read GDAP relationships, and DelegatedAdminRelationship.Read.All needs admin consent in the operator tenant. Nothing was changed.' Yellow
    Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
    exit 4
}

# First pass with nothing resolved, to learn which customers are new.
$plan = Get-TPClientRegistryPlan -Relationships $relationships -Registry $registry -ExpiringDays $ExpiringDays

# ── Each new customer: its domains, through GDAP ─────────────────────────────
$resolved = @{}
if (-not $NoResolve -and @($plan.New).Count -gt 0) {
    foreach ($n in @($plan.New)) {
        $tid = [string]$n.TenantId
        try {
            Connect-MgGraph -TenantId $tid -Scopes 'Organization.Read.All' -ContextScope Process -NoWelcome -ErrorAction Stop
            $org = @(Read-TPSyncGraphCollection -Uri 'https://graph.microsoft.com/v1.0/organization?$select=id,displayName,verifiedDomains')
            if ($org.Count -ne 1) { throw "GET /organization returned $($org.Count) items, expected 1." }
            $readId = [string](Get-TPNestedProperty -Object $org[0] -Path 'id')
            if ($readId.ToLowerInvariant() -ne $tid) { throw "the sign-in reached tenant $readId, not $tid." }
            $domains = Get-TPOrganizationDomainSet -Organization $org[0]
            if (-not $domains.InitialDomain) { throw 'no .onmicrosoft.com initial domain was listed.' }
            $resolved[$tid] = [pscustomobject]@{ Status = 'Resolved'; Domains = $domains; Reason = '' }
        } catch {
            $resolved[$tid] = [pscustomobject]@{ Status = 'Failed'; Domains = $null; Reason = $_.Exception.Message }
        }
    }
    $plan = Get-TPClientRegistryPlan -Relationships $relationships -Registry $registry -Resolved $resolved -ExpiringDays $ExpiringDays
}
Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null

# ── Report ───────────────────────────────────────────────────────────────────
Write-TPSyncLine ''
Write-TPSyncLine "Active GDAP customers: $($plan.CurrentCustomers)   already in the file: $(@($plan.AlreadyInFile).Count)   new: $(@($plan.New).Count)" Cyan
foreach ($n in @($plan.New)) {
    $state = if ($n.DelegatedOrg) { $n.DelegatedOrg } else { 'domains not resolved' }
    Write-TPSyncLine "  + $($n.ClientName)  ($state)  added switched off" Green
}
foreach ($x in @($plan.NoActiveRelationship)) {
    $flag = if ($x.Active) { 'ACTIVE in the file' } else { 'inactive in the file' }
    Write-TPSyncLine "  ! $($x.ClientName): no active GDAP relationship ($flag). Review it; nothing was changed." Yellow
}
foreach ($s in @($plan.EndingSoon)) {
    Write-TPSyncLine "  ~ $($s.DisplayName): GDAP access ends $($s.EndsUtc.ToString('yyyy-MM-dd')) UTC (within $ExpiringDays days)." Yellow
}

# ── Write (only new entries; the old file kept as .bak) ──────────────────────
$written = $false
if (@($plan.New).Count -gt 0) {
    $target = $resolvedCfg
    if ($PSCmdlet.ShouldProcess($target, "Add $(@($plan.New).Count) client(s), switched off")) {
        try {
            $all = [System.Collections.Generic.List[object]]::new()
            foreach ($e in @($registry.clients)) { $all.Add($e) }
            foreach ($n in @($plan.New)) { $all.Add([pscustomobject]$n) }
            $out = [ordered]@{}
            foreach ($p in $registry.PSObject.Properties) { $out[$p.Name] = $p.Value }
            $out['clients'] = $all.ToArray()
            $json = $out | ConvertTo-Json -Depth 20
            $dir = Split-Path -Parent $target
            if (-not (Test-Path -LiteralPath $dir -PathType Container)) { [void][System.IO.Directory]::CreateDirectory($dir) }
            if ($fileExisted) {
                Set-TPSensitiveFileContent -Path "$target.bak" -Content (Get-Content -LiteralPath $target -Raw -Encoding utf8)
            }
            Set-TPSensitiveFileContent -Path $target -Content $json
            $written = $true
            Write-TPSyncLine "Wrote $target$(if ($fileExisted) { " (previous file kept as $(Split-Path -Leaf $target).bak)" })." Cyan
            Write-TPSyncLine 'Next: review each new entry, set its Skip flags, then set Active to true.' Cyan
        } catch {
            Write-TPSyncLine "[!] The clients file could not be written: $($_.Exception.Message). It is unchanged." Red
            exit 4
        }
    }
} else {
    Write-TPSyncLine 'Nothing to add.' Cyan
}

if ($PassThru) {
    [pscustomobject]@{
        OperatorTenantId     = $operatorTenant
        ClientsFile          = $resolvedCfg
        Written              = $written
        New                  = @($plan.New)
        NoActiveRelationship = @($plan.NoActiveRelationship)
        EndingSoon           = @($plan.EndingSoon)
    }
}
exit 0
