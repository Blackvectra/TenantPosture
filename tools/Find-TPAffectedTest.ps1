#Requires -Version 7.0
<#
.SYNOPSIS
    Find-TPAffectedTest.ps1: lists the Pester suites that read something a
    branch changed, so a change that moves a verdict runs every suite that
    pins it before the full gate.

.DESCRIPTION
    A change to an evaluator can break a suite that names the control or the
    function without being about it: a matrix of scenarios, a validation
    record that cites a test by name, a Security Defaults case that happens to
    run the evaluator. Running only the suites one remembers misses them, and
    the 30-minute full gate is the first to say so. This script does the
    search; the full gate on the final commit stays the verdict.

    Terms come from three places, joined:
      - Get-TPAffectedDocTerm (tools/Find-TPAffectedDoc.ps1, the one reading
        of a diff): functions defined on changed lines and control IDs named
        on them.
      - The diff's hunk headers: git names the function a changed line sits
        in (@@ ... @@ function Test-TPControlAADLegacyAuth {), so a change to
        an evaluator's body still names its function.
      - -ControlId and -Function, given by hand.
    Then Config/controls.json joins them both ways: an EvaluatorFunction names
    its control IDs, and a control ID names its EvaluatorFunction and the
    raw-data keys it reads (CollectorDependency).

    It reads every tracked .ps1 under Testing/ and Email-IR/Testing/ and every
    tracked .json under docs/validation/, matches the terms with
    Find-TPAffectedDocMatch (control IDs bounded, so AAD-1.1 never matches
    AAD-1.10), and returns one object per suite (*.Tests.ps1) to run, with the
    reason and a priority:
      Primary    it names a changed function, or reads a validation record
                 that names the change (a record cites tests by name)
      Related    it names a raw-data key the changed controls read, so it
                 builds the data the change judges
      Secondary  it names only a control ID (a common sample ID such as
                 AAD-1.1 appears in many suites that are not about it)
    A matched helper (a .ps1 that is not a suite, such as TP.CAFactsCorpus.ps1)
    brings in every suite that names its file, at the helper's own priority.
    The last line of output is the -Path argument for
    tools/Invoke-TPTestGate.ps1: the Primary and Related suites, or every
    suite with -All. It finds by name: a suite that reaches the change by
    another route is not listed, so the full gate stays the verdict.

    Data keys: none. Graph scopes / cmdlets: none (offline; runs git diff,
    git ls-files and git show).
    Exit codes: 0 the list was produced (an empty list included), 4 git failed.

.PARAMETER Base
    The branch or commit the pull request merges into (default origin/main).
    The diff starts at the merge base of Base and HEAD. Ignored with -NoDiff.

.PARAMETER Root
    The repository checkout to read (default: the folder above tools/).

.PARAMETER ControlId
    Control IDs to search for besides the ones the diff yields.

.PARAMETER Function
    Function names to search for besides the ones the diff yields.

.PARAMETER NoDiff
    Search only -ControlId and -Function: no git diff (for uncommitted work).

.PARAMETER All
    Put the Secondary suites in the printed gate command as well.

.EXAMPLE
    ./tools/Find-TPAffectedTest.ps1 -Base origin/main
.EXAMPLE
    ./tools/Find-TPAffectedTest.ps1 -NoDiff -ControlId AAD-1.1
.EXAMPLE
    . ./tools/Find-TPAffectedTest.ps1 -DefinitionsOnly   # load the functions for tests
#>
[CmdletBinding()]
param(
    # A ref name only: it cannot start with '-', so git never reads it as an option.
    [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9._/~^-]{0,199}\z')]
    [string] $Base = 'origin/main',
    [string] $Root = (Split-Path -Parent $PSScriptRoot),
    [ValidatePattern('\A[A-Z]{2,5}-[0-9]+(\.[0-9]+)*\z')]
    [string[]] $ControlId = @(),
    [ValidatePattern('\A[A-Za-z]+-[A-Za-z0-9]+\z')]
    [string[]] $Function = @(),
    [switch] $NoDiff,
    # Put the Secondary suites in the gate command too.
    [switch] $All,
    [switch] $DefinitionsOnly
)

Set-StrictMode -Version Latest

# The diff reading and the term matching are Find-TPAffectedDoc's; one definition.
# Dot-sourcing runs its param block in this scope, which would overwrite this
# script's own $Base, $Root and $DefinitionsOnly, so they are kept and restored.
$ownParams = @{ Base = $Base; Root = $Root; DefinitionsOnly = $DefinitionsOnly }
. (Join-Path $PSScriptRoot 'Find-TPAffectedDoc.ps1') -DefinitionsOnly
$Base = $ownParams.Base; $Root = $ownParams.Root; $DefinitionsOnly = $ownParams.DefinitionsOnly

function Get-TPAffectedTestTerm {
    <#
    .SYNOPSIS
        The control IDs and functions a change touches, joined through the
        catalog's EvaluatorFunction both ways.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [string[]] $DiffLine = @(),
        [AllowEmptyCollection()] [string[]] $ControlId = @(),
        [AllowEmptyCollection()] [string[]] $Function = @(),
        # The catalog: objects with ControlId and EvaluatorFunction.
        [AllowEmptyCollection()] [object[]] $Catalog = @()
    )
    $ids = [System.Collections.Generic.List[string]]::new()
    $fns = [System.Collections.Generic.List[string]]::new()
    $addId = { param($v) if ($v -and -not $ids.Contains($v)) { $ids.Add($v) } }
    $addFn = { param($v) if ($v -and -not $fns.Contains($v)) { $fns.Add($v) } }

    $known = @($Catalog | ForEach-Object { [string]$_.ControlId } | Where-Object { $_ })
    foreach ($t in @(Get-TPAffectedDocTerm -DiffLine $DiffLine -ControlId $known)) {
        if ($t.Kind -eq 'ControlId') { & $addId ([string]$t.Term) }
        if ($t.Kind -eq 'Function')  { & $addFn ([string]$t.Term) }
    }
    # git's hunk header names the function a changed line sits in.
    $hunk = [regex]::new('\A@@ [^@]* @@.*?\bfunction\s+([A-Za-z]+-[A-Za-z0-9]+)\b', 'IgnoreCase', [timespan]::FromSeconds(2))
    foreach ($line in $DiffLine) {
        $m = $hunk.Match([string]$line)
        if ($m.Success) { & $addFn $m.Groups[1].Value }
    }
    foreach ($v in $ControlId) { & $addId $v }
    foreach ($v in $Function)  { & $addFn $v }

    # Join through the catalog, both ways.
    foreach ($c in $Catalog) {
        $cid = [string]$c.ControlId; $ev = [string]$c.EvaluatorFunction
        if (-not $cid -or -not $ev) { continue }
        if ($fns.Contains($ev)) { & $addId $cid }
    }
    foreach ($c in $Catalog) {
        $cid = [string]$c.ControlId; $ev = [string]$c.EvaluatorFunction
        if ($cid -and $ev -and $ids.Contains($cid)) { & $addFn $ev }
    }
    # The raw-data keys those controls read (CollectorDependency): a suite that
    # builds that data, such as a scenario matrix that runs every evaluator
    # reading AAD-CAPolicies, exercises the change without naming it.
    $keys = [System.Collections.Generic.List[string]]::new()
    foreach ($c in $Catalog) {
        if (-not $ids.Contains([string]$c.ControlId)) { continue }
        foreach ($k in (([string]$c.CollectorDependency) -split '\s*,\s*')) { if ($k -and -not $keys.Contains($k)) { $keys.Add($k) } }
    }
    foreach ($v in $ids)  { [pscustomobject][ordered]@{ Term = $v; Kind = 'ControlId' } }
    foreach ($v in $fns)  { [pscustomobject][ordered]@{ Term = $v; Kind = 'Function' } }
    foreach ($v in $keys) { [pscustomobject][ordered]@{ Term = $v; Kind = 'RawKey' } }
}

function Resolve-TPAffectedTest {
    <#
    .SYNOPSIS
        The suites to run: those naming a term, and those naming a matched
        helper or validation record.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Term,
        # Path => text: the test files, their helpers and the validation records.
        [Parameter(Mandatory)] [System.Collections.IDictionary] $File
    )
    if (@($Term).Count -eq 0) { return }
    $isSuite = { param([string] $p) $p -like '*.Tests.ps1' }
    $matched = @(Find-TPAffectedDocMatch -Term $Term -Document $File | Where-Object { $_.Priority -eq 'High' })
    $rows = [ordered]@{}
    $rank = @{}
    $order = @{ Primary = 0; Related = 1; Secondary = 2 }
    $set = { param($p, $why, $pri)
        # The higher priority wins; at the same priority the first reason is kept.
        if (-not $rows.Contains($p) -or $order[$pri] -lt $order[$rank[$p]]) { $rows[$p] = $why; $rank[$p] = $pri }
    }
    foreach ($m in $matched) {
        $kinds = [string]$m.Kinds
        $isRecord = $m.Document -like 'docs/validation/*'
        $pri = if ($kinds -match 'Function' -or ($isRecord -and $kinds -match 'ControlId')) { 'Primary' } elseif ($kinds -match 'RawKey') { 'Related' } else { 'Secondary' }
        if (& $isSuite $m.Document) {
            & $set $m.Document "names $($m.Found)" $pri
            continue
        }
        # A helper or a validation record: every suite that names its file reads it.
        $leaf = Split-Path -Leaf $m.Document
        foreach ($p in $File.Keys) {
            if (-not (& $isSuite $p)) { continue }
            if (([string]$File[$p]).Contains($leaf, [System.StringComparison]::Ordinal)) {
                & $set $p "reads $($m.Document), which names $($m.Found)" $pri
            }
        }
    }
    foreach ($p in ($rows.Keys | Sort-Object { $order[$rank[$_]] }, { $_ })) {
        [pscustomobject][ordered]@{ Suite = $p; Priority = $rank[$p]; Why = $rows[$p] }
    }
}

function Find-TPAffectedTest {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Base,
        [Parameter(Mandatory)] [string] $Root,
        [AllowEmptyCollection()] [string[]] $ControlId = @(),
        [AllowEmptyCollection()] [string[]] $Function = @(),
        [switch] $NoDiff
    )
    $git = {
        param([string[]] $GitArgs)
        $out = & git -C $Root @GitArgs 2>&1
        if ($LASTEXITCODE -ne 0) { throw "git $($GitArgs -join ' ') failed: $($out -join ' ')" }
        $out
    }
    $diff = @()
    if (-not $NoDiff) {
        # The suites' own changes are not terms: a suite that changed is run anyway.
        $diff = @(& $git -GitArgs @('-c', 'core.quotePath=false', 'diff', '-U0', '--no-color', "$Base...HEAD", '--') |
            ForEach-Object { [string]$_ })
    }
    $catalog = @()
    try {
        $catalog = @(((& $git -GitArgs @('show', 'HEAD:Config/controls.json')) -join "`n" | ConvertFrom-Json).controls)
    } catch {
        Write-Warning "Config/controls.json was not read, so control IDs and evaluators are not joined: $($_.Exception.Message)"
    }
    $terms = @(Get-TPAffectedTestTerm -DiffLine $diff -ControlId $ControlId -Function $Function -Catalog $catalog)
    Write-Verbose "Terms: $(($terms | ForEach-Object { $_.Term }) -join ', ')"

    $files = [ordered]@{}
    # Every tracked file, filtered here: a pathspec glob would be expanded by
    # PowerShell's native-argument globbing on Linux and macOS before git saw it.
    foreach ($p in @(& $git -GitArgs @('-c', 'core.quotePath=false', 'ls-files'))) {
        $keep = (($p -like 'Testing/*' -or $p -like 'Email-IR/Testing/*') -and $p -like '*.ps1') -or ($p -like 'docs/validation/*' -and $p -like '*.json')
        if (-not $keep) { continue }
        $full = Join-Path $Root $p
        if (Test-Path -LiteralPath $full -PathType Leaf) { $files[$p] = Get-Content -LiteralPath $full -Raw }
    }
    Resolve-TPAffectedTest -Term $terms -File $files
}

if ($DefinitionsOnly) { return }

try {
    $found = @(Find-TPAffectedTest -Base $Base -Root $Root -ControlId $ControlId -Function $Function -NoDiff:$NoDiff)
    if ($found.Count -eq 0) { Write-Host 'No suite names what changed; run the suites you touched, then the full gate.' }
    $found | Format-Table -Wrap -AutoSize | Out-String -Width 200 | Write-Host
    $run = @($found | Where-Object { $All -or $_.Priority -ne 'Secondary' })
    if ($run.Count -gt 0) {
        Write-Host "Run the $($run.Count) $(if ($All) { 'listed' } else { 'Primary and Related' }) suite(s) with:"
        Write-Host ("./tools/Invoke-TPTestGate.ps1 -Path " + (($run | ForEach-Object { $_.Suite }) -join ','))
    }
} catch {
    Write-Error $_.Exception.Message -ErrorAction Continue
    exit 4
}
