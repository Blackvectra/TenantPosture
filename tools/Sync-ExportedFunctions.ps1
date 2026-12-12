#Requires -Version 7.0
#
# Sync-ExportedFunctions.ps1
# TenantPosture
#
# Validates the module's one export list: FunctionsToExport in
# TenantPosture.psd1. TenantPosture.psm1 reads that list at import and passes
# it to Export-ModuleMember, so there is no second list to keep in step. This
# checks that the psm1 still reads it (and holds no literal list of its own),
# and that the list has no duplicate, no name the module does not define and
# no name that is not Verb-Noun.
#
# Sets:     nothing (read-only)
# Consumes: TenantPosture.psm1, TenantPosture.psd1, the .ps1 files the psm1 loads
# Cmdlets:  none against any tenant
#
# Usage:
#   ./tools/Sync-ExportedFunctions.ps1 -Validate   # CI: exit 1 on any problem
#
# Testing/TP.ExportSync.Tests.ps1 pins the same invariants in Pester; this
# script is the operator-facing form. The former -Fix mode rewrote the psd1
# from the psm1's list; with one list there is nothing to rewrite.

[CmdletBinding()]
param(
    # Check-only mode (for CI). The script only ever checks; the switch is
    # kept so the CI step and the documented command keep working.
    [switch] $Validate
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
$psm1Path = Join-Path $repoRoot 'TenantPosture.psm1'
$psd1Path = Join-Path $repoRoot 'TenantPosture.psd1'

$problems = [System.Collections.Generic.List[string]]::new()

# ── The one list, read as data (never executed) ──────────────────────────────
$psd1Functions = @((Import-PowerShellDataFile -LiteralPath $psd1Path).FunctionsToExport)
if ($psd1Functions.Count -eq 0) { $problems.Add('FunctionsToExport in TenantPosture.psd1 is empty or missing') }

$dupes = @($psd1Functions | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
foreach ($d in $dupes) { $problems.Add("listed more than once: $d") }

foreach ($n in @($psd1Functions | Where-Object { $_ -notmatch '^[A-Za-z]+-[A-Za-z0-9]+$' })) {
    $problems.Add("not a Verb-Noun name: $n")
}

# ── Every listed name is defined in a file the psm1 loads ────────────────────
$defined = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$roots = @('Lib', 'Collectors', 'Evaluators', 'Publishers', 'Email-IR') | ForEach-Object { Join-Path $repoRoot $_ }
foreach ($file in Get-ChildItem -Path $roots -Filter '*.ps1' -Recurse -File -ErrorAction SilentlyContinue) {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $null = $defined.Add($fn.Name)
    }
}
foreach ($n in @($psd1Functions | Where-Object { -not $defined.Contains($_) })) {
    $problems.Add("listed but never defined: $n")
}

# ── The psm1 reads the manifest's list and keeps none of its own ─────────────
$psm1Content = Get-Content -LiteralPath $psm1Path -Raw
if ($psm1Content -notmatch "\`$script:ExportedFunctions\s*=\s*@\(\(Import-PowerShellDataFile\s+-LiteralPath\s+\(Join-Path\s+\`$PSScriptRoot\s+'TenantPosture\.psd1'\)\)\.FunctionsToExport\)") {
    $problems.Add('TenantPosture.psm1 no longer reads FunctionsToExport from TenantPosture.psd1')
}
if ($psm1Content -notmatch 'Export-ModuleMember\s+-Function\s+\$script:ExportedFunctions') {
    $problems.Add('TenantPosture.psm1 no longer exports $script:ExportedFunctions')
}

if ($problems.Count -eq 0) {
    Write-Host "Export list is valid ($($psd1Functions.Count) functions, one list)." -ForegroundColor Green
    exit 0
}

Write-Host 'Export list problems:' -ForegroundColor Red
$problems | ForEach-Object { Write-Host "  - $_" }
exit 1
