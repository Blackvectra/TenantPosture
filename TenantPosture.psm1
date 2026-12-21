#Requires -Version 7.6
#
# TenantPosture.psm1  (version sourced from TenantPosture.psd1 at runtime)
# Module loader — dot-sources all functions from Lib, Collectors, Evaluators, Publishers.
#
# SECURITY HARDENING (v4.5.5):
#   - StrictMode Latest: catches uninitialized variables, property access on $null
#   - EAP Stop at module scope: dot-source failures surface immediately
#   - LiteralPath everywhere: prevents wildcard expansion on folder/file paths
#   - Path traversal check: each dot-sourced file must resolve inside $PSScriptRoot
#   - Import-PowerShellDataFile uses -LiteralPath: prevents wildcard in branding path
#   - StrictMode stays on (Set-StrictMode -Version Latest is not disabled);
#     collectors that touch potentially-null properties use null-coalescing
#     operators or explicit null checks — never a global strict-mode disable.
#
# OWASP ASVS V16.4.1 — strict mode for early error detection
# OWASP A01          — path traversal prevention on dot-sourced files
#

# Disable WAM broker before any EOM module loads
$env:MSAL_ALLOW_BROKER = '0'
$env:MSAL_DISABLE_TOKENBROKER = '1'

$ErrorActionPreference = 'Stop'

# OWASP ASVS V16.4.1 — strict mode catches uninitialized variables, property
# access on $null, and indexing past array end. Activated module-wide so every
# dot-sourced collector/evaluator/publisher runs under the same semantics. The
# Pester invariant in Testing/TP.Security.Tests.ps1 enforces presence of this
# directive in production code going forward.
Set-StrictMode -Version Latest

# Version is resolved from the sibling manifest at load time rather than kept
# as a literal here. The literal drifted across four releases (it read 4.11.1
# while the manifest said 4.12.1), and because $TPAssessmentVersion is exported
# via VariablesToExport, module-direct callers and the report metadata saw the
# stale value. Fallback to 'unknown' is defensive: manifest parsing should never
# fail at load time, but if it does the module should load with a clearly
# flagged version rather than silently shipping a wrong one.
$script:TPModuleRoot        = $PSScriptRoot
$script:TPAssessmentVersion = try {
    $manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'TenantPosture.psd1') -ErrorAction Stop
    [string]$manifest.ModuleVersion
} catch {
    'unknown'
}

# Thread-safe collections for module state
$script:TPFindings   = [System.Collections.Generic.List[object]]::new()
$script:TPExceptions = [System.Collections.Generic.List[object]]::new()
$script:TPCoverage   = [System.Collections.Generic.Dictionary[string,string]]::new()
$script:TPRawData    = [System.Collections.Hashtable]::Synchronized(@{})

# ── Branding ──────────────────────────────────────────────────────────────────
# LiteralPath prevents wildcard expansion on the path.
# OWASP A01 / ASVS V12.3.1
# The active profile. TP_PROFILE names Config/profiles/<name>.psd1 (a short
# lower-case token, never a path); otherwise Config/branding.psd1; otherwise
# neutral defaults. A profile is data only (Import-PowerShellDataFile), never
# executed. The NRG and NLS practices ship as profiles; the neutral default is
# what the public tool runs with.
# The resolver is the one definition of which file a profile name selects; the
# entry point dot-sources the same file before it imports this module.
. (Join-Path $PSScriptRoot 'Lib' 'Resolve-TPProfilePath.ps1')
$profileResolution = Resolve-TPProfilePath -Root $PSScriptRoot -Name ([string]$env:TP_PROFILE)
# A name that is not a profile is an ERROR, never a silent fallback to the
# neutral defaults: a wrong-practice run looks like any other run.
if ($profileResolution.Status -in @('BadName', 'NotFound')) {
    throw "TP_PROFILE '$($env:TP_PROFILE)': $($profileResolution.Message)"
}
$brandPath = $profileResolution.Path
$script:TPProfileName = $profileResolution.Name
$script:TPBrand = if (Test-Path -LiteralPath $brandPath) {
    try {
        Import-PowerShellDataFile -LiteralPath $brandPath -ErrorAction Stop
    } catch {
        Write-Warning "Branding file invalid, using defaults: $_"
        $null
    }
} else {
    $null
}

if (-not $script:TPBrand) {
    $script:TPBrand = @{
        CompanyName      = 'TenantPosture'
        Phone            = ''
        Website          = ''
        Email            = ''
        PrimaryColor     = '#1a3a6b'
        SecondaryColor   = '#e87722'
        AccentColor      = '#4a7ba6'
        LogoUrl          = ''
        DefaultFramework = 'All'
    }
}
if ($script:TPBrand -is [System.Collections.IDictionary] -and -not $script:TPBrand.Contains('ProfileName')) {
    $script:TPBrand['ProfileName'] = $script:TPProfileName
}

# ── Module file loader ────────────────────────────────────────────────────────
# Each dot-sourced file is verified to resolve inside $PSScriptRoot before loading.
# This prevents a malformed filename from causing a path traversal load.
# OWASP A01 / ASVS V12.3.1
               # v4.12.0: Email-IR (incident response mode for compromised
               # single-user mailboxes) lives in its own top-level subtree
               # for visible separation from the posture assessment.
$loadOrder = @('Lib', 'Collectors', 'Evaluators', 'Publishers',
               'Email-IR/Lib', 'Email-IR/Collectors', 'Email-IR/Evaluators', 'Email-IR/Publishers')

# The loader's guard (Lib/Test-TPPathInsideRoot.ps1) is loaded first, by fixed
# name, after checking that neither Lib nor the file is a link: it is the one
# file this loop cannot vet with itself.
$guardFile = Join-Path $PSScriptRoot 'Lib' 'Test-TPPathInsideRoot.ps1'
foreach ($guardPart in @((Join-Path $PSScriptRoot 'Lib'), $guardFile)) {
    $guardItem = Get-Item -LiteralPath $guardPart -Force -ErrorAction Stop
    if ($guardItem.LinkType -in @('SymbolicLink', 'Junction') -or -not [string]::IsNullOrEmpty([string]$guardItem.LinkTarget)) {
        throw "TenantPosture: '$guardPart' is a link, so the module is not loaded."
    }
}
. $guardFile
$guardChecked = @{}

foreach ($folder in $loadOrder) {
    $folderPath = Join-Path $PSScriptRoot $folder

    if (-not (Test-Path -LiteralPath $folderPath)) {
        Write-Warning "Module folder not found: $folder"
        continue
    }

    $files = Get-ChildItem -LiteralPath $folderPath -Filter '*.ps1' -Recurse -File -ErrorAction SilentlyContinue

    foreach ($file in $files) {
        # OWASP ASVS V12.3.1 / CWE-22: dot-source only a file under the module
        # root (separator-bounded) with no symbolic link or junction anywhere
        # below the root. Resolve-Path does NOT follow links (an earlier comment
        # here said it did), so the old prefix check passed a link that pointed
        # outside the module.
        if (-not (Test-TPPathInsideRoot -Path $file.FullName -Root $PSScriptRoot -Checked $guardChecked)) {
            Write-Warning "Skipping file outside the module root or reached through a link: $($file.FullName)"
            continue
        }

        try {
            # Redirect information stream (3>) to suppress verbose module load noise
            . $file.FullName 3>$null
        } catch {
            $loadMsg = "Failed to load $($file.Name): $($_.Exception.Message)"
            Write-Warning $loadMsg
            # v4.6.3 P2: surface load failures into the run's exception list so
            # Get-TPExceptions / the JSON output includes them. Without this,
            # a dot-source failure was a Write-Warning only — operators only
            # noticed if they were watching the console. Note Register-TPException
            # may not exist yet if Add-TPFinding.ps1 was the file that failed —
            # guard with Get-Command.
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                try { Register-TPException -Source 'ModuleLoader' -Message $loadMsg } catch { }
            }
        }
    }
}

# ── Exported function list ────────────────────────────────────────────────────
# The manifest's FunctionsToExport is the only list. It is read here as data
# (Import-PowerShellDataFile never executes the file), so a module imported
# through the psm1 directly, as the tests and the standalone scripts do,
# exports exactly what the manifest advertises. There is no second list to
# keep in step: Testing/TP.ExportSync.Tests.ps1 fails if one comes back.
$script:ExportedFunctions = @((Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'TenantPosture.psd1')).FunctionsToExport)

Export-ModuleMember -Function $script:ExportedFunctions -Variable TPAssessmentVersion, TPBrand
