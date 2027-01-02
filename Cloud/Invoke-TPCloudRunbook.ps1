#Requires -Version 7.6
#
# Invoke-TPCloudRunbook.ps1
# TenantPosture
#
# Purpose: An Azure Automation runbook (PowerShell 7.6 runtime) that runs one
#          assessment of the tenant it lives in, signed in as the Automation
#          account's managed identity, and stores the results in that
#          tenant's own storage account. PROTOTYPE: it also reports run time
#          and peak memory, to answer whether a full assessment fits Azure
#          Automation's cloud sandbox (400 MB memory, 1 GB disk, 3 hours).
#
# Runs:      Invoke-TPAssessment.ps1 -ManagedIdentity -OrganizationDomain <tenant>.onmicrosoft.com
#            -Environment <cloud> -NonInteractive from the TenantPosture module
#            package imported into the Automation account's runtime environment.
# Cloud:     -Environment (commercial | gcc | gcchigh | dod), else the Automation
#            variable TPEnvironment, else commercial. It decides the clouds the
#            assessment signs in to and the Blob Storage host (StorageBlobSuffix of
#            Get-TPCloudEnvironment: blob.core.windows.net, or
#            blob.core.usgovcloudapi.net for GCC High and DoD, whose Automation
#            account is in Azure Government). Not confirmed on a live US
#            Government tenant (docs/TP-LIVE-VALIDATION.md).
# Sign-in:   the managed identity only. It holds the read-only Graph
#            application permissions, Exchange.ManageAsApp and Global Reader
#            (Onboard/Grant-TPManagedIdentityAccess.ps1). No certificate or
#            secret exists anywhere in this design.
# Writes:    the run's report files to https://<StorageAccountName>.<StorageBlobSuffix>/<ContainerName>/<org>/<run time>/
#            only when -StorageAccountName is given, through the same managed
#            identity (Storage Blob Data Contributor on that container). It
#            writes nothing to the tenant. The sandbox copy is deleted at the end.
# Data keys: none directly (the assessment sets and reads its own).
# Endpoints: the Automation managed-identity token endpoint ($env:IDENTITY_ENDPOINT,
#            local to the sandbox) for a storage.azure.com token; Blob Storage.
#
# Exit:      throws (job status Failed) when the assessment exits 1 (sign-in or modules)
#            or 4 (fatal); 0, 2 and 3 complete, and the summary says which.

[CmdletBinding()]
param(
    # The tenant's routing domain, for Exchange Online. Leave empty to read the
    # Automation variable TPOrganizationDomain.
    [ValidatePattern('^$|^[a-zA-Z0-9][a-zA-Z0-9-]*\.onmicrosoft\.com$')]
    [string] $OrganizationDomain,

    # Where to store the results. Empty: the run only reports its summary
    # (enough for the sizing test). Lowercase letters and digits, 3-24.
    [ValidatePattern('^$|^[a-z0-9]{3,24}$')]
    [string] $StorageAccountName,

    [ValidatePattern('^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){2,62}$')]
    [string] $ContainerName = 'tenantposture',

    # The tenant's Microsoft cloud. Leave empty to read the Automation variable
    # TPEnvironment; without either, commercial.
    [ValidateSet('commercial', 'gcc', 'gcchigh', 'dod')]
    [string] $Environment
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-TPRunbookStorageToken {
    # Azure Automation exposes the managed identity through a local endpoint.
    [CmdletBinding()] param()
    if (-not $env:IDENTITY_ENDPOINT -or -not $env:IDENTITY_HEADER) {
        throw 'No managed-identity endpoint in this environment. Run this as an Azure Automation runbook with a system-assigned managed identity.'
    }
    $uri = '{0}?resource={1}&api-version=2019-08-01' -f $env:IDENTITY_ENDPOINT, [uri]::EscapeDataString('https://storage.azure.com/')
    $resp = Invoke-RestMethod -Method Get -Uri $uri -Headers @{ 'X-IDENTITY-HEADER' = $env:IDENTITY_HEADER; Metadata = 'true' } -ErrorAction Stop -Debug:$false
    return [string]$resp.access_token
}

function Send-TPRunbookBlob {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Token,
        [Parameter(Mandatory)] [string] $Account,
        # The cloud's Blob Storage host suffix (StorageBlobSuffix).
        [Parameter(Mandatory)] [ValidatePattern('^blob\.core\.[a-z.]+$')] [string] $BlobSuffix,
        [Parameter(Mandatory)] [string] $Container,
        [Parameter(Mandatory)] [string] $BlobName,
        [Parameter(Mandatory)] [string] $LiteralPath
    )
    $ext = [System.IO.Path]::GetExtension($LiteralPath).ToLowerInvariant()
    $type = switch ($ext) { '.json' { 'application/json' } '.html' { 'text/html; charset=utf-8' } '.md' { 'text/markdown; charset=utf-8' } '.csv' { 'text/csv; charset=utf-8' } default { 'application/octet-stream' } }
    $encoded = (($BlobName -split '/') | ForEach-Object { [uri]::EscapeDataString($_) }) -join '/'
    $uri = "https://$Account.$BlobSuffix/$Container/$encoded"
    $headers = @{
        Authorization    = "Bearer $Token"
        'x-ms-version'   = '2021-08-06'
        'x-ms-blob-type' = 'BlockBlob'
        'x-ms-date'      = [DateTime]::UtcNow.ToString('R')
    }
    Invoke-RestMethod -Method Put -Uri $uri -Headers $headers -ContentType $type -InFile $LiteralPath -ErrorAction Stop -Debug:$false | Out-Null
}

# ── Which tenant ─────────────────────────────────────────────────────────────
if (-not $OrganizationDomain) {
    if (Get-Command Get-AutomationVariable -ErrorAction SilentlyContinue) {
        $OrganizationDomain = [string](Get-AutomationVariable -Name 'TPOrganizationDomain')
    }
    if ($OrganizationDomain -notmatch '^[a-zA-Z0-9][a-zA-Z0-9-]*\.onmicrosoft\.com$') {
        throw 'Set -OrganizationDomain, or the Automation variable TPOrganizationDomain, to the tenant''s <name>.onmicrosoft.com domain.'
    }
}

# ── The assessment, from the imported module package ────────────────────────
$mod = Get-Module -ListAvailable -Name TenantPosture | Sort-Object Version -Descending | Select-Object -First 1
if (-not $mod) { throw 'The TenantPosture module package is not imported into this runbook''s runtime environment.' }
# The module object imported here, so a later call reaches this version even when the
# Automation account has loaded another one.
$tpModule = Import-Module -Name $mod.Path -ErrorAction Stop -PassThru

# ── Which cloud ──────────────────────────────────────────────────────────────
# -Environment, else the Automation variable TPEnvironment, else commercial. The
# variable is checked against the module's cloud names (Get-TPCloudEnvironment, the
# one definition) before it is used, so a misspelled value stops the run with the
# names it may take, never with a bare validation error.
if (-not $Environment) {
    $fromVariable = ''
    if (Get-Command Get-AutomationVariable -ErrorAction SilentlyContinue) {
        $fromVariable = [string](Get-AutomationVariable -Name 'TPEnvironment' -ErrorAction SilentlyContinue)
    }
    if ($fromVariable) {
        try { $null = Get-TPCloudEnvironment -Name $fromVariable -ErrorAction Stop }
        catch {
            # The value is shown only when it is a plain word (the module's one rule for it).
            $shown = & $tpModule { param($v) Format-TPCloudValueForMessage -Value $v } $fromVariable
            throw "The Automation variable TPEnvironment is $shown, which is not a cloud name. Set it to commercial, gcc, gcchigh or dod, or pass -Environment. Nothing was run."
        }
        $Environment = $fromVariable.ToLowerInvariant()
    } else {
        $Environment = 'commercial'
    }
}
$cloud = Get-TPCloudEnvironment -Name $Environment
$entry = Join-Path $mod.ModuleBase 'Invoke-TPAssessment.ps1'
if (-not (Test-Path -LiteralPath $entry)) { throw "Invoke-TPAssessment.ps1 is missing from the module package at $($mod.ModuleBase)." }

$runStamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')
$outDir = Join-Path ([System.IO.Path]::GetTempPath()) "tp-$runStamp"
[System.IO.Directory]::CreateDirectory($outDir) | Out-Null   # no wildcard expansion (New-Item has no -LiteralPath)

$watch = [System.Diagnostics.Stopwatch]::StartNew()
$exitCode = $null
try {
    Write-Output "TenantPosture $($mod.Version): assessing $OrganizationDomain ($($cloud.Label)) as the managed identity."
    # The entry script ends with exit <code>; called with &, that ends the
    # script only and leaves the code in $LASTEXITCODE.
    # -NonInteractive: a module problem exits 1 instead of waiting for an answer.
    & $entry -ManagedIdentity -OrganizationDomain $OrganizationDomain -Environment $Environment -OutputPath $outDir -NonInteractive
    $exitCode = $LASTEXITCODE
} finally {
    $watch.Stop()
}

$proc = [System.Diagnostics.Process]::GetCurrentProcess()
$files = @(Get-ChildItem -LiteralPath $outDir -File -Recurse -ErrorAction SilentlyContinue)
$summary = [ordered]@{
    Tenant        = $OrganizationDomain
    Environment   = $Environment
    ExitCode      = $exitCode
    ExitMeaning   = switch ($exitCode) { 0 { 'Success' } 1 { 'Sign-in or module check failed' } 2 { 'No findings' } 3 { 'Partial collection' } 4 { 'Fatal error' } default { 'Unknown' } }
    Minutes       = [math]::Round($watch.Elapsed.TotalMinutes, 1)
    PeakMemoryMB  = [math]::Round($proc.PeakWorkingSet64 / 1MB, 0)
    OutputFiles   = $files.Count
    OutputMB      = [math]::Round((($files | Measure-Object -Property Length -Sum).Sum) / 1MB, 2)
    StoredTo      = ''
}

try {
    if ($StorageAccountName -and $files.Count -gt 0) {
        $token = Get-TPRunbookStorageToken
        $prefix = "$($OrganizationDomain.ToLowerInvariant())/$runStamp"
        foreach ($f in $files) {
            $rel = [System.IO.Path]::GetRelativePath($outDir, $f.FullName) -replace '\\', '/'
            Send-TPRunbookBlob -Token $token -Account $StorageAccountName -BlobSuffix ([string]$cloud.StorageBlobSuffix) -Container $ContainerName -BlobName "$prefix/$rel" -LiteralPath $f.FullName
        }
        $summary.StoredTo = "$StorageAccountName/$ContainerName/$prefix"
    }
} finally {
    # Results name users and findings; nothing stays in the sandbox.
    Remove-Item -LiteralPath $outDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output ([pscustomobject]$summary)
if ($exitCode -in @(1, 4)) {
    throw "Assessment of $OrganizationDomain ended with exit code $exitCode ($($summary.ExitMeaning)). See this job's output for the cause."
}
