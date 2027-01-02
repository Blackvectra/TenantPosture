#Requires -Version 7.6
#
# Apply-TPBaseline.ps1  (v4.6.3)
# Interactive WRITE-MODE deployment tool for TenantPosture remediations.
#
# ============================================================================
# WARNING: THIS TOOL MODIFIES TENANT CONFIGURATION.
# ============================================================================
# Unlike Invoke-TPAssessment (read-only) and Publish-TPRemediationScript
# (generates a static .ps1 deliverable), this tool ACTUALLY APPLIES changes
# to a live production Microsoft 365 tenant.
#
# Safety bars:
#   * SupportsShouldProcess + ConfirmImpact='High' (free -WhatIf / -Confirm)
#   * Per-control idempotency re-read (no write if already compliant)
#   * Rollback log flushed JSON-lines per applied change (interrupt-safe audit)
#   * Tenant-ID pin: results.json Metadata.TenantId (or, with -Findings,
#     -ExpectedTenantId) must match the connected Graph session before any
#     apply executes — prevents Tenant-B-apply-to-Tenant-A.
#   * Auth gate — refuses to run if required service is not connected
#   * Filters input findings to State = Gap / Partial only
#   * Path-traversal guard on Apply/*.ps1 dot-source (mirrors psm1 loader)
#
# Apply functions are top-level script functions, NOT module exports — they are
# dot-sourced from Apply/Apply-TP*.ps1 at script start. This matches the
# Invoke-TPAssessment.ps1 convention (also a top-level orchestrator script).
#
# -Force semantics:
#   -Force skips the per-finding -Confirm prompt and sets ConfirmPreference='None'
#   for the duration of the loop. It DOES NOT:
#     * promote any CA policy from report-only to enabled
#     * bypass the tenant-ID pin / break-glass / path-traversal safety checks
#     * override -WhatIf (WhatIfPreference remains independent)
#   In short: -Force = "don't ask, just run the same safe path interactively".
#
# Usage:
#   .\Apply-TPBaseline.ps1 -ResultsPath .\output\contoso-20260524-results.json -WhatIf
#   .\Apply-TPBaseline.ps1 -ResultsPath .\output\contoso-20260524-results.json -ControlIds 'EXO-1.1','EXO-1.2'
#   .\Apply-TPBaseline.ps1 -ResultsPath .\output\contoso-20260524-results.json -Force
#

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'FromFile')]
param(
    # Not Mandatory — the block below auto-detects the newest results JSON
    # under .\output\ when -ResultsPath is omitted. The empty-prompt UX in
    # v4.6.1 ("ResultsPath:" with no hint) led operators to type "Downloads"
    # and crash. HelpMessage gives PowerShell's prompt useful context if the
    # auto-detect path fails (no files in .\output\).
    [Parameter(Mandatory = $false, ParameterSetName = 'FromFile',
        HelpMessage = 'Path to results.json from a prior Invoke-TPAssessment run. Defaults to the newest match in ./output/.')]
    [string] $ResultsPath,

    [Parameter(Mandatory, ParameterSetName = 'FromObjects')]
    [object[]] $Findings,

    # The tenant (GUID) the -Findings objects describe. Findings carry no
    # tenant of their own, so a real run with -Findings needs this for the
    # tenant-ID pin and is refused without it; -WhatIf does not need it.
    [Parameter(ParameterSetName = 'FromObjects')]
    [string] $ExpectedTenantId,

    # Scope: apply only these control IDs. Default = all v1-supported controls
    # with State Gap or Partial in the input.
    [string[]] $ControlIds,

    # Override default Reports/ output directory
    [string] $ReportsPath,

    # Skip per-control confirmation prompts (still logs everything).
    # ShouldProcess still fires for -WhatIf.
    [switch] $Force,

    # Alias for -WhatIf with verbose markdown preview output.
    [switch] $DryRun,

    # Enforce Authenticode signatures on every Apply-TP*.ps1 file and on
    # every Lib/ helper this script loads (Set-TPSensitiveFileAcl,
    # Get-TPBreakGlassExclusions, Add-TPFinding, Get-TPApplyPolicyName,
    # Test-TPSignatureStatus) before any of them runs: a helper is checked
    # before it is dot-sourced. Default: $false — emit Write-Warning per unsigned
    # script and continue. Strict mode ($true): refuse to dispatch if any
    # Apply-TP* file has Status != 'Valid' (NotSigned, HashMismatch,
    # UntrustedRoot, Expired, Error all block).
    #
    # The default is soft so the v4.6.5 transition doesn't break existing
    # operators who haven't generated or trusted a code-signing cert yet.
    # Once Build/Sign-Release.ps1 has run with an in-house self-signed cert
    # (Build/New-TPCodeSigningCert.ps1 creates one), flipping this on
    # gives you tamper detection on every apply run.
    #
    # Future default: $true once a release pipeline reliably ships signed
    # artifacts. Track via the v4.6.x polish roadmap.
    [switch] $RequireSignedCode
)

# OWASP ASVS V16.5.3 — strict mode at the entry point. Write-mode tool runs
# the same hardening as the assessor — property access on $null, uninitialized
# variables, and indexing past array end all throw rather than silently coerce
# to $null and produce a wrong remediation.
Set-StrictMode -Version Latest
# A write tool stops on an error it did not plan for. Every tenant write in
# Apply/ already passes -ErrorAction; this covers the orchestrator's own reads,
# where a non-terminating error used to let the run go on with partial input.
$ErrorActionPreference = 'Stop'

# OWASP ASVS V12.1.1 — TLS 1.2 minimum
[System.Net.ServicePointManager]::SecurityProtocol =
    [System.Net.SecurityProtocolType]::Tls12 -bor
    [System.Net.SecurityProtocolType]::Tls13

$env:MSAL_ALLOW_BROKER        = '0'
$env:MSAL_DISABLE_TOKENBROKER = '1'
$env:MSAL_DISABLE_WAM         = '1'

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

# ── DryRun forces WhatIf ─────────────────────────────────────────────────────
if ($DryRun -and -not $WhatIfPreference) {
    $WhatIfPreference = $true
}

# ── Pre-banner version probe ────────────────────────────────────────────────
# Same pattern as Invoke-TPAssessment.ps1 — read ModuleVersion from the
# manifest so the banner can't drift from the .psd1 / .psm1 single source.
$applyVersion = 'unknown'
try {
    $manifestData = Import-PowerShellDataFile -LiteralPath (Join-Path $scriptDir 'TenantPosture.psd1') -ErrorAction Stop
    if ($manifestData.ModuleVersion) { $applyVersion = [string]$manifestData.ModuleVersion }
} catch { }

# ── Banner ──────────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "================================================================" -ForegroundColor Red
Write-Host " TenantPosture v$applyVersion — Apply-TPBaseline (WRITE MODE)" -ForegroundColor Red
Write-Host "================================================================" -ForegroundColor Red
if ($WhatIfPreference) {
    Write-Host " MODE: WhatIf / DryRun — NO changes will be made"          -ForegroundColor Yellow
} elseif ($Force) {
    Write-Host " MODE: Force — prompts skipped, changes WILL be applied"   -ForegroundColor Yellow
} else {
    Write-Host " MODE: Interactive — each change requires confirmation"    -ForegroundColor Yellow
}
Write-Host ""

# ── Dot-source the shared Lib helpers we need (ACL hardening) ───────────────
# Apply-TPBaseline is a top-level orchestrator and does not Import-Module
# TenantPosture, so any Lib helper it depends on must be dot-sourced here.
# Set-TPSensitiveFileAcl is required to harden the rollback log + results
# files (tenant inventory + change history — same sensitivity tier as the
# assessor baseline JSON).
#
# Under -RequireSignedCode each helper's signature is checked before it is
# dot-sourced: a helper runs in the operator's admin session and two of them
# shape the Conditional Access policies written to the tenant, so an unsigned
# helper is the same mutable code on the guarded tree as an unsigned Apply
# script. A helper that cannot be verified (including on a host without
# Authenticode) is refused.
function Assert-TPApplyHelperSigned {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    if (-not $RequireSignedCode) { return }
    $name = 'Lib/' + [System.IO.Path]::GetFileName($Path)
    $status = 'Unknown'
    try { $status = [string](Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop).Status }
    catch { $status = "not verifiable: $($_.Exception.Message)" }
    if ($status -ne 'Valid') {
        throw "Refusing to dispatch: -RequireSignedCode is set and $name does not carry a valid Authenticode signature ($status), so it is not loaded."
    }
}

# The path guard first, by fixed name: neither Lib nor the file may be a link.
$libDir = Join-Path $scriptDir 'Lib'
$guardFile = Join-Path $scriptDir 'Lib' 'Test-TPPathInsideRoot.ps1'
if (-not (Test-Path -LiteralPath $guardFile -PathType Leaf)) { throw "Required helper not found: $guardFile" }
foreach ($guardPart in @($libDir, $guardFile)) {
    $guardItem = Get-Item -LiteralPath $guardPart -Force -ErrorAction Stop
    if ($guardItem.LinkType -in @('SymbolicLink', 'Junction') -or -not [string]::IsNullOrEmpty([string]$guardItem.LinkTarget)) {
        throw "Refusing to dispatch: '$guardPart' is a link."
    }
}
Assert-TPApplyHelperSigned -Path $guardFile
. $guardFile

# Every Lib helper is required and vetted here before its dot-source; a missing
# one stops the run. The paths are joined from the script folder where they are
# used, so the release-package test can trace them.
# A missing ACL helper used to leave the rollback log readable by
# other users, and a missing break-glass helper used to create Conditional
# Access policies with no emergency-access exclusion; both only warned.
function Assert-TPApplyHelper {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Required helper not found: $Path" }
    if (-not (Test-TPPathInsideRoot -Path $Path -Root $libDir)) { throw "Refusing to dispatch: $Path is reached through a link or lies outside Lib/." }
    Assert-TPApplyHelperSigned -Path $Path
}

$aclHelperPath = Join-Path $scriptDir 'Lib' 'Set-TPSensitiveFileAcl.ps1'
Assert-TPApplyHelper -Path $aclHelperPath
. $aclHelperPath

# Emergency access (H7): the AAD Apply functions that create a Conditional
# Access policy exclude the accounts on the client's approved record, so that
# nobody is locked out if an operator later turns the report-only policy on.
$bgHelperPath = Join-Path $scriptDir 'Lib' 'Get-TPBreakGlassExclusions.ps1'
Assert-TPApplyHelper -Path $bgHelperPath
. $bgHelperPath

# Get-TPNestedProperty (Lib/Add-TPFinding.ps1, function definitions only) and
# the Apply-owned CA policy name helpers (Lib/Get-TPApplyPolicyName.ps1) are
# called by the AAD Apply functions; without them every AAD apply fails.
# The data-folder rule and the run-folder layout find the latest results file when
# -ResultsPath is not given. Get-TPBaseline.ps1 reads the client's approved
# emergency access accounts (Get-TPBaselineExceptions).
foreach ($helper in @('Get-TPDataRoot.ps1', 'Get-TPObjectField.ps1', 'Add-TPFinding.ps1', 'Get-TPApplyPolicyName.ps1', 'Resolve-TPRunFolder.ps1', 'Get-TPBaseline.ps1')) {
    $helperPath = Join-Path $scriptDir 'Lib' $helper
    Assert-TPApplyHelper -Path $helperPath
    . $helperPath
}

# ── Dot-source the Apply functions ──────────────────────────────────────────
# OWASP A01: a shared-MSP-workstation attacker could drop Apply-TP-pwn.ps1
# into Apply/ via a malicious symlink or junction, then dot-source-time
# arbitrary code execution occurs the next time the operator runs the apply
# tool. Mirror the psm1 loader's StartsWith() guard — resolve each candidate
# path and refuse anything that escapes the Apply/ root.
$applyDir = Join-Path $scriptDir 'Apply'
if (-not (Test-Path -LiteralPath $applyDir)) {
    throw "Apply directory not found: $applyDir"
}
$applyScripts = @(Get-ChildItem -LiteralPath $applyDir -Filter 'Apply-TP*.ps1' -File -ErrorAction Stop)
Write-Host "[-] Loading $($applyScripts.Count) apply function(s)..." -ForegroundColor Cyan

# Authenticode signature preflight. Soft by default (warns and continues),
# hard when -RequireSignedCode was passed (refuses to dispatch). Test-TP-
# SignatureStatus was loaded by the TenantPosture module import above and
# distinguishes NotSigned / HashMismatch / UntrustedRoot / Expired so the
# warning text is useful instead of "Signature: Invalid."
if (-not (Get-Command Test-TPSignatureStatus -ErrorAction SilentlyContinue)) {
    # Running from an extracted release without the module imported: load the
    # helper itself rather than silently skipping the check. Under
    # -RequireSignedCode the helper is mutable code on the very tree the
    # requirement guards against, so it is checked with the built-in cmdlet
    # first and loaded only when its own signature is Valid; a helper that
    # cannot be verified (including on a host without Authenticode) is refused,
    # since nothing it reported could be trusted.
    $sigHelper = Join-Path $PSScriptRoot 'Lib' 'Test-TPSignatureStatus.ps1'
    if (Test-Path -LiteralPath $sigHelper -PathType Leaf) {
        if ($RequireSignedCode) {
            $helperSig = Get-AuthenticodeSignature -LiteralPath $sigHelper -ErrorAction Stop
            if ($helperSig.Status -ne 'Valid') {
                throw "Refusing to dispatch: -RequireSignedCode is set and Lib/Test-TPSignatureStatus.ps1 does not carry a valid Authenticode signature ($($helperSig.Status)), so it cannot be loaded to verify the Apply scripts."
            }
        }
        if (-not (Test-TPPathInsideRoot -Path $sigHelper -Root $libDir)) { throw "Refusing to dispatch: $sigHelper is reached through a link or lies outside Lib/." }
        . $sigHelper
    }
}
if (-not (Get-Command Test-TPSignatureStatus -ErrorAction SilentlyContinue) -and $RequireSignedCode) {
    throw 'Refusing to dispatch: -RequireSignedCode is set but Test-TPSignatureStatus (Lib/Test-TPSignatureStatus.ps1) could not be loaded, so no signature can be verified.'
}
if (Get-Command Test-TPSignatureStatus -ErrorAction SilentlyContinue) {
    $sigResults = foreach ($s in $applyScripts) {
        Test-TPSignatureStatus -Path $s.FullName
    }
    # Under -RequireSignedCode a signature that cannot be evaluated (Authenticode
    # is Windows-only) is a failure, not a pass: the requirement was to run only
    # signed code, and an unverifiable file is not known to be signed.
    $unsigned = @($sigResults | Where-Object { $_.Status -ne 'Valid' -and ($RequireSignedCode -or $_.Status -ne 'Unsupported') })
    if ($unsigned.Count -gt 0) {
        if ($RequireSignedCode) {
            Write-Host '' -ForegroundColor Red
            Write-Host '  [X] Signature check FAILED — -RequireSignedCode is set' -ForegroundColor Red
            foreach ($u in $unsigned) {
                Write-Host "      $($u.Path): $($u.Status) — $($u.StatusMessage)" -ForegroundColor Red
            }
            throw "Refusing to dispatch $($unsigned.Count) unsigned/invalid Apply-TP*.ps1 file(s). Sign with Build/Sign-Release.ps1 or drop -RequireSignedCode to run in soft-warning mode."
        } else {
            foreach ($u in $unsigned) {
                Write-Warning "Unsigned/invalid Apply script: $([System.IO.Path]::GetFileName($u.Path)) — $($u.Status). Pass -RequireSignedCode to refuse dispatch on this state. (To sign: Build/New-TPCodeSigningCert.ps1 -SaveThumbprintForBuild ; Build/Sign-Release.ps1)"
            }
        }
    } else {
        $signedCount = @($sigResults | Where-Object Status -eq 'Valid').Count
        if ($signedCount -gt 0) {
            Write-Host "  [+] All $signedCount Apply-TP*.ps1 files have valid Authenticode signatures" -ForegroundColor Green
        }
    }
}

$loadedCount = 0
foreach ($s in $applyScripts) {
    # A write tool fails closed: a file outside Apply/ or reached through a
    # link stops the run instead of being skipped.
    if (-not (Test-TPPathInsideRoot -Path $s.FullName -Root $applyDir)) {
        throw "Refusing to dispatch: $($s.FullName) is outside Apply/ or reached through a link."
    }
    . $s.FullName
    $loadedCount++
    Write-Verbose "  Loaded: $($s.Name)"
}
Write-Host "  [+] Loaded $loadedCount" -ForegroundColor Green

# ── Dispatch table: ControlId -> Apply function ─────────────────────────────
# Adding a new control = add a line here + drop a file into Apply/.
$script:TPApplyDispatch = @{
    'AAD-1.1' = @{ Function = 'Apply-TPAADLegacyAuth';   RequiredService = 'Graph' }
    'AAD-2.1' = @{ Function = 'Apply-TPAADMFA';          RequiredService = 'Graph' }
    'EXO-1.1' = @{ Function = 'Apply-TPEXOMailboxAudit'; RequiredService = 'EXO'   }
    'EXO-1.2' = @{ Function = 'Apply-TPEXOSmtpAuth';     RequiredService = 'EXO'   }
    'EXO-1.3' = @{ Function = 'Apply-TPEXOAutoForward';  RequiredService = 'EXO'   }
    'DEF-1.1' = @{ Function = 'Apply-TPDefenderPreset';  RequiredService = 'EXO'   }
}

# ── Tenant-ID pin (both parameter sets) ─────────────────────────────────────
# H6: the tenant the findings describe must be the tenant the Graph (and EXO)
# session is connected to, or an operator with two tenant connections open
# could apply Tenant B's remediations to Tenant A. A results file supplies
# that tenant from Metadata.TenantId; findings passed with -Findings carry
# none, so the caller names it with -ExpectedTenantId. Not called under
# -WhatIf (nothing is written, and -WhatIf is the preview path that needs no
# connection).
function Assert-TPApplyTenantPin {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ExpectedTenantId,
        [AllowEmptyString()] [string] $ExpectedTenantDomain,
        [Parameter(Mandatory)] [string] $Source
    )
    # Graph context check
    $mgCtx = $null
    try { $mgCtx = Get-MgContext -ErrorAction SilentlyContinue } catch { }
    if (-not $mgCtx -or [string]::IsNullOrWhiteSpace($mgCtx.TenantId)) {
        throw "Graph session not connected — cannot verify tenant pin. Run Connect-TPServices first."
    }
    if ($mgCtx.TenantId -ne $ExpectedTenantId) {
        throw "Tenant mismatch: $Source was generated for $ExpectedTenantId, connected Graph session is $($mgCtx.TenantId). Refusing to apply to wrong tenant."
    }
    Write-Host "  [+] Tenant pin: Graph $($mgCtx.TenantId) matches $Source" -ForegroundColor Green

    # EXO context check (only fires if EOM is loaded and a session is open,
    # and then fails closed; the auth gate further below handles the "not
    # connected at all" case for EXO-dependent controls).
    if (Get-Command Get-ConnectionInformation -ErrorAction SilentlyContinue) {
        $exoInfo = $null
        try { $exoInfo = @(Get-ConnectionInformation -ErrorAction Stop) }
        catch { throw "Tenant pin (EXO): the open Exchange Online sessions could not be read ($($_.Exception.Message)), so they cannot be verified against $Source ($ExpectedTenantId). Refusing to apply." }
        $exoActive = @($exoInfo | Where-Object { $_.State -eq 'Connected' -or $_.TokenStatus -eq 'Active' })
        if ($exoActive.Count -gt 0) {
            # Fail closed: EVERY open Exchange session must name the expected
            # tenant. Only the first was checked, and a session whose tenant ID
            # could not be read passed, so a second session to another tenant
            # (which an Exchange cmdlet can run against) went unnoticed.
            foreach ($session in $exoActive) {
                $exoTenantId = $null
                foreach ($p in 'TenantId','TenantID','TenantGuid') {
                    $exoTenantId = [string](Get-TPObjectField -Item $session -Key $p -Default '')
                    if ($exoTenantId) { break }
                }
                if (-not $exoTenantId) {
                    throw "Tenant pin (EXO): an open Exchange Online session does not report its tenant ID, so it cannot be verified against $Source ($ExpectedTenantId). Disconnect-ExchangeOnline, reconnect to the expected tenant, and run again."
                }
                if ($exoTenantId -ne $ExpectedTenantId) {
                    throw "Tenant mismatch (EXO): $Source TenantId $ExpectedTenantId, EXO session TenantId $exoTenantId. Refusing to apply."
                }
            }
            # If EXO exposes Organization (the .onmicrosoft.com routing domain)
            # and results carry TenantDomain, surface a warning on mismatch
            # but do not block — TenantDomain in results may be primary, EXO
            # always reports the routing domain.
            if ($ExpectedTenantDomain -and $exoActive[0].PSObject.Properties.Match('Organization').Count -gt 0) {
                $exoOrg = [string]$exoActive[0].Organization
                if ($exoOrg -and -not (
                    $exoOrg -eq $ExpectedTenantDomain -or
                    $ExpectedTenantDomain.StartsWith(($exoOrg -split '\.')[0], [StringComparison]::OrdinalIgnoreCase)
                )) {
                    Write-Warning "EXO Organization '$exoOrg' does not obviously match $Source TenantDomain '$ExpectedTenantDomain'. TenantId pin matched, so proceeding — verify this is intentional."
                }
            }
            Write-Host "  [+] Tenant pin: EXO session matches $Source" -ForegroundColor Green
        }
    }
}

# ── Load findings ───────────────────────────────────────────────────────────
$loadedFindings = @()
if ($PSCmdlet.ParameterSetName -eq 'FromFile') {
    # ── Auto-detect newest results JSON when -ResultsPath was not supplied ──
    # The mandatory-prompt UX in v4.6.1 had zero hint text and operators typed
    # plausible-looking nonsense ("Downloads") which crashed the script. Scan
    # ./output (where Invoke-TPAssessment writes)
    # and pick the newest. If the folder is empty, fall through to the clearer
    # error message below.
    if ([string]::IsNullOrWhiteSpace($ResultsPath)) {
        $defaultOutput = Get-TPDefaultOutputPath -ScriptDir $scriptDir
        # Both layouts, the output folder and its client folders: looking only at the
        # folder's own files would offer an old run as the latest one.
        $folders = @($defaultOutput) + @(Get-ChildItem -LiteralPath $defaultOutput -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $candidate = $folders | ForEach-Object { Get-TPRunResultsFile -Folder $_ } | Where-Object { $_.Name -notmatch '-email-results\.json\z|-signin-triage' } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($candidate) {
            $ResultsPath = $candidate.FullName
            Write-Host "[-] Using latest results: $ResultsPath  (override with -ResultsPath)" -ForegroundColor Cyan
        } else {
            throw "No -ResultsPath supplied and no results file (*-results.json) found under $defaultOutput. Run Invoke-TPAssessment first or pass -ResultsPath explicitly."
        }
    }
    if (-not (Test-Path -LiteralPath $ResultsPath)) {
        throw "Results file not found: $ResultsPath"
    }
    # OWASP A01 — refuse traversal sequences
    if ($ResultsPath -match '\.\.[\\/]') {
        throw "ResultsPath rejected: contains '..[/\\]' traversal sequence."
    }
    Write-Host "[-] Loading results from: $ResultsPath" -ForegroundColor Cyan
    try {
        # CWE-502 hardening — explicit -Depth caps deserialization at a
        # realistic-but-bounded depth so a hostile or corrupt baseline JSON
        # (recursive bomb) cannot exhaust memory at parse time. The matching
        # write side uses -Depth 10.
        $raw = Get-Content -LiteralPath $ResultsPath -Raw -Encoding utf8 | ConvertFrom-Json -Depth 20 -ErrorAction Stop
    } catch {
        throw "Failed to parse results JSON: $($_.Exception.Message)"
    }
    if (-not $raw.Findings) {
        throw "Results file contains no Findings array."
    }
    $loadedFindings = @($raw.Findings)
    Write-Host "  [+] Loaded $($loadedFindings.Count) findings" -ForegroundColor Green

    # ── Tenant-ID pin ───────────────────────────────────────────────────────
    # H6: results.json must be pinned to the connected Graph (and EXO) session.
    # An operator with two tenant connections open could otherwise apply
    # Tenant B's remediations to Tenant A. Skip in -WhatIf mode (no harm —
    # nothing is being written — and -WhatIf is the documented preview path
    # that doesn't require a real connection).
    $resultsTenantId     = $null
    $resultsTenantDomain = $null
    if ($raw.PSObject.Properties.Match('Metadata').Count -gt 0 -and $raw.Metadata) {
        if ($raw.Metadata.PSObject.Properties.Match('TenantId').Count -gt 0) {
            $resultsTenantId = [string]$raw.Metadata.TenantId
        }
        if ($raw.Metadata.PSObject.Properties.Match('TenantDomain').Count -gt 0) {
            $resultsTenantDomain = [string]$raw.Metadata.TenantDomain
        }
    }

    if (-not $WhatIfPreference) {
        if ([string]::IsNullOrWhiteSpace($resultsTenantId)) {
            throw "Results JSON has no TenantId — refusing to apply against an unverified target."
        }

        Assert-TPApplyTenantPin -ExpectedTenantId $resultsTenantId -ExpectedTenantDomain $resultsTenantDomain -Source 'results.json'
    } else {
        if ([string]::IsNullOrWhiteSpace($resultsTenantId)) {
            Write-Warning "Results JSON has no TenantId (skipped under -WhatIf, but real run will be refused)."
        }
    }
} else {
    $loadedFindings = @($Findings)
    Write-Host "[-] Using $($loadedFindings.Count) findings from -Findings parameter" -ForegroundColor Cyan
    # Findings objects carry no tenant, so the pin needs the caller to name it.
    # Without one a real run is refused, as a results file without TenantId is.
    if (-not $WhatIfPreference) {
        if ([string]::IsNullOrWhiteSpace($ExpectedTenantId) -or $ExpectedTenantId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
            throw "-Findings needs -ExpectedTenantId (the GUID of the tenant the findings describe) to apply; refusing to apply against an unverified target."
        }
        Assert-TPApplyTenantPin -ExpectedTenantId $ExpectedTenantId -Source '-ExpectedTenantId'
    } elseif ([string]::IsNullOrWhiteSpace($ExpectedTenantId)) {
        Write-Warning "-Findings without -ExpectedTenantId (allowed under -WhatIf, but a real run will be refused)."
    }
}

# ── Approved emergency access accounts ──────────────────────────────────────
# The record is keyed by the tenant's domain, which only a results file carries.
# Every approval on it is checked against the connected tenant before use.
$emergencyAccess = @{}
$recordDomain = if ($PSCmdlet.ParameterSetName -eq 'FromFile') { $resultsTenantDomain } else { $null }
if ($recordDomain) {
    $record = Get-TPBaselineExceptions -TenantDomain $recordDomain
    $emergencyAccess = $record.EmergencyAccess
    foreach ($e in @($record.EmergencyAccessRejected)) {
        Write-Warning "Emergency access record, $($e.ObjectId) $($e.UserPrincipalName): $($e.Verdict)"
    }
}

# ── Filter: Gap/Partial only ────────────────────────────────────────────────
$actionable = @($loadedFindings | Where-Object { $_.State -eq 'Gap' -or $_.State -eq 'Partial' })
Write-Host "  [+] $($actionable.Count) findings in Gap/Partial state" -ForegroundColor Green

# ── Filter: ControlIds scope (if provided) ──────────────────────────────────
if ($ControlIds -and $ControlIds.Count -gt 0) {
    $beforeCount = $actionable.Count
    # M-ControlIds typo: warn on any -ControlIds value that doesn't appear in
    # the actionable Gap/Partial set. Silently dropping a typo'd ID let the
    # operator believe the apply ran when it actually no-op'd. We compare
    # against the actionable set (post Gap/Partial filter) — an ID that exists
    # in results.json but is Satisfied / NotApplicable is still worth surfacing
    # because the operator clearly expected it to be a remediation target.
    $loadedIds     = @($loadedFindings | ForEach-Object { $_.ControlId } | Sort-Object -Unique)
    $actionableIds = @($actionable     | ForEach-Object { $_.ControlId } | Sort-Object -Unique)
    foreach ($cid in $ControlIds) {
        if ($actionableIds -notcontains $cid) {
            if ($loadedIds -contains $cid) {
                Write-Warning "ControlId '$cid' was found in results.json but is not in Gap/Partial state — nothing to apply."
            } else {
                Write-Warning "ControlId '$cid' requested but not found in results.json — typo?"
            }
        }
    }
    $actionable = @($actionable | Where-Object { $ControlIds -contains $_.ControlId })
    Write-Host "  [+] -ControlIds filter: $beforeCount -> $($actionable.Count)" -ForegroundColor Green
}

# ── Split: actionable vs no-remediation ─────────────────────────────────────
$dispatchable = @($actionable | Where-Object { $script:TPApplyDispatch.ContainsKey($_.ControlId) })
$noRemediation = @($actionable | Where-Object { -not $script:TPApplyDispatch.ContainsKey($_.ControlId) })

Write-Host ""
Write-Host "[-] Dispatchable in v1: $($dispatchable.Count)" -ForegroundColor Cyan
Write-Host "    No remediation available (manual): $($noRemediation.Count)" -ForegroundColor DarkYellow

# ── Auth gate: confirm required services are connected ──────────────────────
function Test-TPServiceConnected {
    param([string]$Service)
    switch ($Service) {
        'Graph' {
            $ctx = $null
            try { $ctx = Get-MgContext -ErrorAction SilentlyContinue } catch { }
            return [bool]$ctx
        }
        'EXO' {
            # EXO V3 exposes Get-ConnectionInformation; fall back to Get-OrganizationConfig presence
            if (Get-Command Get-ConnectionInformation -ErrorAction SilentlyContinue) {
                $info = $null
                try { $info = Get-ConnectionInformation -ErrorAction SilentlyContinue } catch { }
                return [bool]($info | Where-Object { $_.State -eq 'Connected' -or $_.TokenStatus -eq 'Active' })
            }
            return [bool](Get-Command Get-OrganizationConfig -ErrorAction SilentlyContinue)
        }
        'Teams' {
            return [bool](Get-Command Get-CsTenant -ErrorAction SilentlyContinue)
        }
        'IPPSSession' {
            # IPPS shares the EXO session model
            return [bool](Get-Command Get-ComplianceSearch -ErrorAction SilentlyContinue)
        }
        'SPO' {
            return [bool](Get-Command Get-SPOTenant -ErrorAction SilentlyContinue)
        }
    }
    return $false
}

$requiredServices = @($dispatchable | ForEach-Object { $script:TPApplyDispatch[$_.ControlId].RequiredService } | Sort-Object -Unique)
$missingServices = @{}
foreach ($svc in $requiredServices) {
    if (-not (Test-TPServiceConnected -Service $svc)) {
        $controls = @($dispatchable | Where-Object { $script:TPApplyDispatch[$_.ControlId].RequiredService -eq $svc } | Select-Object -ExpandProperty ControlId)
        $missingServices[$svc] = $controls
    }
}

if ($missingServices.Count -gt 0 -and -not $WhatIfPreference) {
    Write-Host ""
    Write-Host "[!] Required services are not connected:" -ForegroundColor Red
    foreach ($svc in $missingServices.Keys) {
        $ctrls = $missingServices[$svc] -join ', '
        Write-Host "    $svc — needed for: $ctrls" -ForegroundColor Red
    }
    throw "One or more required services are not connected. Connect Graph with Connect-TPServices and Exchange Online with Connect-ExchangeOnline (a full session; TenantPosture's own Exchange sessions load only read cmdlets), OR re-run with -WhatIf to preview without connecting."
} elseif ($missingServices.Count -gt 0 -and $WhatIfPreference) {
    Write-Warning "Required services not connected (Graph/EXO). Continuing in -WhatIf mode — a real run needs Graph from Connect-TPServices and a full Exchange Online session from Connect-ExchangeOnline."
}

# ── Command gate: every command an apply function calls must exist ──────────
# A connected session is not enough. TenantPosture's own Exchange sessions load only
# the read cmdlets the assessment uses (Get-TPExoSessionCommand), so Set-TransportConfig,
# Set-RemoteDomain, Set-OrganizationConfig and Enable-*ProtectionPolicyRule do not exist
# in them, and an apply function would fail part-way, possibly after an earlier control
# was already changed. Read each dispatched function's own calls and refuse before any
# change when one does not resolve.
$missingCommands = [ordered]@{}
foreach ($d in $dispatchable) {
    $fn = $script:TPApplyDispatch[$d.ControlId].Function
    $fnCmd = Get-Command $fn -CommandType Function -ErrorAction SilentlyContinue
    if (-not $fnCmd) { continue }   # reported per control by the dispatch loop below
    $called = @($fnCmd.ScriptBlock.Ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true) |
        ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique)
    $absent = @($called | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
    if ($absent.Count -gt 0) { $missingCommands[$d.ControlId] = $absent }
}
if ($missingCommands.Count -gt 0) {
    Write-Host ""
    Write-Host "[!] The connected sessions lack commands the apply functions call:" -ForegroundColor Red
    foreach ($cid in $missingCommands.Keys) {
        Write-Host "    $cid — $($missingCommands[$cid] -join ', ')" -ForegroundColor Red
    }
    $how = 'TenantPosture''s assessment sessions load only read cmdlets. Open a full Exchange Online session with Connect-ExchangeOnline (without -CommandName; add -DelegatedOrganization <tenant>.onmicrosoft.com for a GDAP client), then run Apply-TPBaseline.ps1 again.'
    if ($WhatIfPreference) {
        Write-Warning "Commands missing for a real run. $how"
    } else {
        throw "Nothing was changed: the connected sessions lack commands the apply functions need. $how"
    }
}

# ── Reports directory ───────────────────────────────────────────────────────
if (-not $ReportsPath) { $ReportsPath = Join-Path (Get-TPDataRoot -ScriptDir $scriptDir) 'Reports' }
if ($ReportsPath -match '\.\.[\\/]') {
    throw "ReportsPath rejected: contains '..[/\\]' traversal sequence."
}
$ReportsPath = Resolve-TPFullPath -Path $ReportsPath
if (-not (Test-Path -LiteralPath $ReportsPath)) {
    # -WhatIf:$false — Reports/ is local audit storage, not a tenant change.
    # Without this, New-Item respects $WhatIfPreference and skips the mkdir,
    # then the subsequent WriteAllText fails with "path not found".
    [void][System.IO.Directory]::CreateDirectory($ReportsPath)
}
# H5: filename uniqueness. yyyyMMdd-HHmmss alone collides under two
# concurrent invocations within the same second (same operator, two MSP
# tenants in parallel; or scheduled tasks). Append PID + short GUID so the
# rollback log of one invocation can never overwrite another's.
$ts        = Get-Date -Format 'yyyyMMdd-HHmmss'
$uniqTag   = "$PID-$([guid]::NewGuid().ToString('N').Substring(0,8))"
# H4: rollback log is now JSON-lines (.jsonl) flushed per applied change so a
# Ctrl-C mid-loop still leaves a complete audit trail of changes already
# committed to the tenant. After the loop we ALSO emit the consolidated
# .json document for human reading, but the .jsonl is the authoritative
# interrupt-safe record.
$rollbackJsonlPath = Join-Path $ReportsPath "apply-$ts-$uniqTag-rollback.jsonl"
$rollbackPath      = Join-Path $ReportsPath "apply-$ts-$uniqTag-rollback.json"
$resultsJsonPath   = Join-Path $ReportsPath "apply-$ts-$uniqTag-results.json"
$resultsMdPath     = Join-Path $ReportsPath "apply-$ts-$uniqTag-results.md"

# ── JSONL rollback helper (interrupt-safe append) ───────────────────────────
function Add-TPRollbackJsonl {
    param(
        [Parameter(Mandatory)] [object] $Entry,
        [Parameter(Mandatory)] [string] $Path
    )
    $line = (ConvertTo-Json -InputObject $Entry -Depth 8 -Compress) + "`n"
    # The file exists already, created empty and protected before the first change.
    [System.IO.File]::AppendAllText($Path, $line, [System.Text.UTF8Encoding]::new($false))
}

# ── DryRun preview (markdown to console) ────────────────────────────────────
if ($DryRun -or $WhatIfPreference) {
    Write-Host ""
    Write-Host "================================================================" -ForegroundColor Yellow
    Write-Host " DryRun / WhatIf preview — planned changes:"                       -ForegroundColor Yellow
    Write-Host "================================================================" -ForegroundColor Yellow
    foreach ($f in $dispatchable) {
        $fn = $script:TPApplyDispatch[$f.ControlId].Function
        Write-Host ""
        Write-Host "  [$($f.ControlId)] $(Get-TPObjectField -Item $f -Key 'Title' -Default '')" -ForegroundColor Cyan
        Write-Host "      State    : $(Get-TPObjectField -Item $f -Key 'State' -Default '') / $(Get-TPObjectField -Item $f -Key 'Severity' -Default '')" -ForegroundColor Gray
        Write-Host "      Apply fn : $fn" -ForegroundColor Gray
        Write-Host "      Service  : $($script:TPApplyDispatch[$f.ControlId].RequiredService)" -ForegroundColor Gray
    }
    if ($noRemediation.Count -gt 0) {
        Write-Host ""
        Write-Host "  Manual remediation required (not in v1):" -ForegroundColor DarkYellow
        foreach ($f in $noRemediation) {
            Write-Host "    - [$($f.ControlId)] $(Get-TPObjectField -Item $f -Key 'Title' -Default '')" -ForegroundColor DarkYellow
        }
    }
    Write-Host ""
}

# ── Rollback log, before the first change ───────────────────────────────────
# Created empty with its protection here. A folder that cannot hold a protected file
# stops the run now, not after a change to the tenant that could then not be recorded.
if (-not $DryRun -and -not $WhatIfPreference -and @($dispatchable).Count -gt 0) {
    try { Set-TPSensitiveFileContent -Path $rollbackJsonlPath -Content '' }
    catch { throw "Nothing was changed: the rollback log could not be created. $($_.Exception.Message)" }
}

# ── Execute apply functions ─────────────────────────────────────────────────
$applyResults = [System.Collections.Generic.List[object]]::new()
$rollbackEntries = [System.Collections.Generic.List[object]]::new()

# When -Force is set, suppress per-control prompts by overriding ConfirmPreference.
# This still leaves -WhatIf working (WhatIfPreference is independent).
$savedConfirmPreference = $ConfirmPreference
if ($Force) {
    $ConfirmPreference = 'None'
}

try {
    foreach ($finding in $dispatchable) {
        $cid = $finding.ControlId
        $fnName = $script:TPApplyDispatch[$cid].Function

        if (-not (Get-Command $fnName -ErrorAction SilentlyContinue)) {
            $applyResults.Add([PSCustomObject]@{
                ControlId = $cid
                Action    = "(dispatch error)"
                Status    = 'Failed'
                Before    = $null
                After     = $null
                Error     = "Apply function '$fnName' not found in session — did Apply/$fnName.ps1 dot-source correctly?"
                Timestamp = (Get-Date).ToString('o')
            })
            Write-Host "  [!] $cid : dispatch error — $fnName not loaded" -ForegroundColor Red
            continue
        }

        Write-Host ""
        Write-Host "[-] Applying $cid via $fnName..." -ForegroundColor Cyan

        # Forward our own -WhatIf / -Confirm to the apply function
        $invokeParams = @{ Finding = $finding }
        if ($WhatIfPreference) { $invokeParams['WhatIf'] = $true }
        if ($Force)            { $invokeParams['Confirm'] = $false }
        if ((Get-Command $fnName).Parameters.ContainsKey('EmergencyAccess')) { $invokeParams['EmergencyAccess'] = $emergencyAccess }

        $r = $null
        try {
            $r = & $fnName @invokeParams
        } catch {
            $r = [PSCustomObject]@{
                ControlId = $cid
                Action    = "(apply function threw)"
                Status    = 'Failed'
                Before    = $null
                After     = $null
                Error     = $_.Exception.Message
                Timestamp = (Get-Date).ToString('o')
            }
        }

        if ($r) {
            # An error text can name a proxy with its password; from here it is shown and saved.
            if (Get-TPObjectField -Item $r -Key 'Error' -Default $null) { $r.Error = Protect-TPSecretText -Text ([string]$r.Error) }
            if (Get-TPObjectField -Item $r -Key 'Notes' -Default $null) { $r.Notes = Protect-TPSecretText -Text ([string]$r.Notes) }
            $applyResults.Add($r)
            $color = switch ($r.Status) {
                'Applied'          { 'Green' }
                'AlreadyCompliant' { 'DarkGreen' }
                'Skipped'          { 'Yellow' }
                'Failed'           { 'Red' }
                default            { 'Gray' }
            }
            Write-Host "    Status: $($r.Status)" -ForegroundColor $color
            # Name the policy or setting actually found, not only the status.
            if ($r.Status -eq 'AlreadyCompliant' -and $r.Action) {
                Write-Host "    Found : $($r.Action)" -ForegroundColor $color
            }
            if ($r.Error) {
                Write-Host "    Error : $($r.Error)" -ForegroundColor Red
            }

            if ($r.Status -eq 'Applied') {
                $rbEntry = [PSCustomObject]@{
                    Timestamp     = $r.Timestamp
                    ControlId     = $r.ControlId
                    Action        = $r.Action
                    Before        = $r.Before
                    After         = $r.After
                    ApplyFunction = $fnName
                    ReverseHint   = "To reverse: see Before state above and run the inverse cmdlet manually."
                    # H7: surface any break-glass warning the apply function
                    # attached to the result so it lands in the rollback log,
                    # not just in the console transcript that may scroll off.
                    Notes         = if ($r.PSObject.Properties.Match('Notes').Count -gt 0) { $r.Notes } else { $null }
                }
                $rollbackEntries.Add($rbEntry)
                # H4: flush IMMEDIATELY — do not wait for end-of-loop. If the
                # operator hits Ctrl-C between this apply and the next, the
                # change to the tenant is real and the audit trail must exist.
                try {
                    Add-TPRollbackJsonl -Entry $rbEntry -Path $rollbackJsonlPath
                } catch {
                    Write-Warning "Failed to persist rollback entry for $cid : $($_.Exception.Message)"
                }
            }
        }
    }
} finally {
    $ConfirmPreference = $savedConfirmPreference
}

# ── Add no-remediation entries to result set so they appear in the report ──
foreach ($f in $noRemediation) {
    $applyResults.Add([PSCustomObject]@{
        ControlId = $f.ControlId
        Action    = '(no apply function — manual remediation required)'
        Status    = 'NoRemediationAvailable'
        Before    = $null
        After     = $null
        Error     = $null
        Timestamp = (Get-Date).ToString('o')
    })
}

# ── Write rollback log ──────────────────────────────────────────────────────
if ($rollbackEntries.Count -eq 0) {
    Remove-Item -LiteralPath $rollbackJsonlPath -Force -ErrorAction SilentlyContinue -WhatIf:$false -Confirm:$false   # nothing was changed
} else {
    # H4 ROLLBACK PERSISTENCE: at this point each entry has already been
    # flushed individually to $rollbackJsonlPath via Add-TPRollbackJsonl. The
    # consolidated .json document below is purely for human reading — the
    # .jsonl is the authoritative interrupt-safe record.
    $rollbackJson = @{
        Metadata = @{
            ToolVersion  = $applyVersion
            GeneratedAt  = (Get-Date).ToString('o')
            ResultsPath  = if ($PSCmdlet.ParameterSetName -eq 'FromFile') { $ResultsPath } else { '(in-memory findings)' }
            EntryCount   = $rollbackEntries.Count
            JsonlPath    = $rollbackJsonlPath
        }
        Entries = @($rollbackEntries)
    } | ConvertTo-Json -Depth 12
    # Local report file — always write, not gated by WhatIfPreference (this is
    # the apply tool's own audit trail, not a tenant change).
    #
    # TOCTOU fix (v4.6.3 P2): Set-TPSensitiveFileContent pre-creates the file
    # and ACL-hardens it BEFORE writing the JSON. Previously a co-resident
    # process on a shared MSP workstation could read tenant Before/After data
    # in the small window between WriteAllText and Set-Acl.
    if (Get-Command Set-TPSensitiveFileContent -ErrorAction SilentlyContinue) {
        Set-TPSensitiveFileContent -Path $rollbackPath -Content $rollbackJson
    } else {
        [System.IO.File]::WriteAllText($rollbackPath, $rollbackJson, [System.Text.UTF8Encoding]::new($false))
        if (Get-Command Set-TPSensitiveFileAcl -ErrorAction SilentlyContinue) {
            Set-TPSensitiveFileAcl -Path $rollbackPath
        }
    }
}

# ── Write results JSON + Markdown ───────────────────────────────────────────
$summary = @{
    Applied          = @($applyResults | Where-Object Status -eq 'Applied').Count
    AlreadyCompliant = @($applyResults | Where-Object Status -eq 'AlreadyCompliant').Count
    Skipped          = @($applyResults | Where-Object Status -eq 'Skipped').Count
    Failed           = @($applyResults | Where-Object Status -eq 'Failed').Count
    NoRemediation    = @($applyResults | Where-Object Status -eq 'NoRemediationAvailable').Count
    Total            = $applyResults.Count
}

$resultsJson = @{
    Metadata = @{
        ToolVersion = $applyVersion
        GeneratedAt = (Get-Date).ToString('o')
        Mode        = if ($WhatIfPreference) { 'WhatIf' } elseif ($Force) { 'Force' } else { 'Interactive' }
        ResultsPath = if ($PSCmdlet.ParameterSetName -eq 'FromFile') { $ResultsPath } else { '(in-memory findings)' }
    }
    Summary  = $summary
    Results  = @($applyResults)
} | ConvertTo-Json -Depth 12
# TOCTOU fix (v4.6.3 P2) — see rollback write above.
if (Get-Command Set-TPSensitiveFileContent -ErrorAction SilentlyContinue) {
    Set-TPSensitiveFileContent -Path $resultsJsonPath -Content $resultsJson
} else {
    [System.IO.File]::WriteAllText($resultsJsonPath, $resultsJson, [System.Text.UTF8Encoding]::new($false))
    if (Get-Command Set-TPSensitiveFileAcl -ErrorAction SilentlyContinue) {
        Set-TPSensitiveFileAcl -Path $resultsJsonPath
    }
}

# Build markdown report
$md = [System.Text.StringBuilder]::new()
[void]$md.AppendLine("# NRG Apply-Baseline Results")
[void]$md.AppendLine("")
[void]$md.AppendLine("**Generated:** $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')  ")
[void]$md.AppendLine("**Mode:** $(if ($WhatIfPreference) { 'WhatIf' } elseif ($Force) { 'Force' } else { 'Interactive' })  ")
[void]$md.AppendLine("**Tool version:** $applyVersion")
[void]$md.AppendLine("")
[void]$md.AppendLine("## Summary")
[void]$md.AppendLine("")
[void]$md.AppendLine("| Status                 | Count |")
[void]$md.AppendLine("|------------------------|-------|")
[void]$md.AppendLine("| Applied                | $($summary.Applied) |")
[void]$md.AppendLine("| AlreadyCompliant       | $($summary.AlreadyCompliant) |")
[void]$md.AppendLine("| Skipped                | $($summary.Skipped) |")
[void]$md.AppendLine("| Failed                 | $($summary.Failed) |")
[void]$md.AppendLine("| NoRemediationAvailable | $($summary.NoRemediation) |")
[void]$md.AppendLine("| **Total**              | **$($summary.Total)** |")
[void]$md.AppendLine("")
[void]$md.AppendLine("## Details")
[void]$md.AppendLine("")
foreach ($r in $applyResults) {
    [void]$md.AppendLine("### $($r.ControlId) — $($r.Status)")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- **Action:** $($r.Action)")
    [void]$md.AppendLine("- **Timestamp:** $($r.Timestamp)")
    if ($r.Error) {
        [void]$md.AppendLine("- **Error:** ``$($r.Error -replace '`','\`')``")
    }
    if ($r.Before) {
        [void]$md.AppendLine("- **Before:** ``$((ConvertTo-Json $r.Before -Depth 5 -Compress) -replace '`','\`')``")
    }
    if ($r.After) {
        [void]$md.AppendLine("- **After:** ``$((ConvertTo-Json $r.After -Depth 5 -Compress) -replace '`','\`')``")
    }
    [void]$md.AppendLine("")
}
# TOCTOU fix (v4.6.3 P2) — see rollback write above.
if (Get-Command Set-TPSensitiveFileContent -ErrorAction SilentlyContinue) {
    Set-TPSensitiveFileContent -Path $resultsMdPath -Content ($md.ToString())
} else {
    [System.IO.File]::WriteAllText($resultsMdPath, $md.ToString(), [System.Text.UTF8Encoding]::new($false))
    if (Get-Command Set-TPSensitiveFileAcl -ErrorAction SilentlyContinue) {
        Set-TPSensitiveFileAcl -Path $resultsMdPath
    }
}

# ── Final summary to console ────────────────────────────────────────────────
Write-Host ""
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host " Apply-TPBaseline complete"                                      -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "  Applied                $($summary.Applied)"                     -ForegroundColor Green
Write-Host "  AlreadyCompliant       $($summary.AlreadyCompliant)"            -ForegroundColor DarkGreen
Write-Host "  Skipped                $($summary.Skipped)"                     -ForegroundColor Yellow
Write-Host "  Failed                 $($summary.Failed)"                      -ForegroundColor Red
Write-Host "  NoRemediationAvailable $($summary.NoRemediation)"               -ForegroundColor DarkYellow
Write-Host "  Total                  $($summary.Total)"                       -ForegroundColor White
Write-Host ""
Write-Host "  Results (JSON)  : $resultsJsonPath"                             -ForegroundColor White
Write-Host "  Results (MD)    : $resultsMdPath"                               -ForegroundColor White
if ($rollbackEntries.Count -gt 0) {
    Write-Host "  Rollback (jsonl): $rollbackJsonlPath"                       -ForegroundColor White
    Write-Host "  Rollback (json) : $rollbackPath"                            -ForegroundColor White
    Write-Host "                    KEEP THESE FILES — required to reverse changes." -ForegroundColor Yellow
} else {
    Write-Host "  Rollback log    : (no changes applied — log not written)"   -ForegroundColor DarkGray
}
Write-Host ""

if ($noRemediation.Count -gt 0) {
    Write-Warning "Manual remediation required for the following controls (no v1 apply function):"
    foreach ($f in $noRemediation) {
        Write-Warning "  $($f.ControlId) — $(Get-TPObjectField -Item $f -Key 'Title' -Default '')"
    }
}

if ($summary.Failed -gt 0) {
    exit 4
} else {
    exit 0
}
