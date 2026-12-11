#Requires -Version 7.0
<#
.SYNOPSIS
    Find-TPAffectedDoc.ps1: lists the tracked Markdown files that name
    something a branch changed, so a pull request updates every one that is
    now wrong. README.md is always listed.

.DESCRIPTION
    A change that alters a script, function, parameter, control or permission
    updates the documents that describe it in the same pull request (CLAUDE.md,
    "Documentation maintenance"). This script does the search that rule starts
    with; it does not decide whether a document is wrong. Read every file it
    lists against the code, and say in the pull request why a listed file
    needed no change.

    From the diff between the merge base of -Base and HEAD (Markdown files
    left out), it collects these terms:
      - File: the name of every changed file (Get-TPBaselinePlan.ps1, controls.json).
      - Function: every function defined on an added or removed line.
      - Parameter: every PascalCase parameter declared on an added or removed
        line, searched for as -Name.
      - ControlId: every control ID of Config/controls.json that appears on an
        added or removed line. The IDs come from the catalog, so no second
        control-ID pattern is defined here.
      - Permission: every permission name of the form X.Read[.Y] or
        X.ReadWrite[.Y] on an added or removed line.
    A parameter or permission is kept only when the branch adds it to the code
    or removes it from the code (git grep for the whole word over the
    non-Markdown files of the merge base and of HEAD). One the code already
    used, such as Group.Read.All named in a new comment or -Raw declared on one
    more function, is dropped: the documents that name it describe the earlier
    use, which this branch did not change. A behavior change behind an existing
    name is therefore found only through the function, control or file name;
    that is what -IncludeFileOnly is for.
    It then reads every tracked Markdown file (git ls-files; CLAUDE-SECURITY-*
    folders are left out) and returns one object per file that names a term,
    with the lines, a priority (High when it names a function, parameter,
    control or permission; Low when it names only a changed file, listed with
    -IncludeFileOnly) and whether this branch changed that file. README.md is
    returned even when it names no term, so its check is never skipped.

    A dated record (a CHANGELOG release section, docs/validation/STATUS-<date>.md,
    release notes, a dated review) is listed like any other file but stays as
    written: it describes its own time.

    Data keys: none. Graph scopes / cmdlets: none (offline; runs git diff,
    git ls-files and git show).
    Exit codes: 0 the list was produced (an empty list included), 4 git failed.

.PARAMETER Base
    The branch or commit the pull request merges into (default origin/main).
    The diff starts at the merge base of Base and HEAD, as a pull request's does.

.PARAMETER Root
    The repository checkout to read (default: the folder above tools/).

.PARAMETER IncludeFileOnly
    Also list the files that name only a changed file (Priority Low). Use it
    when a script's behavior changed without a new function, parameter,
    control or permission: a hub file such as Invoke-TPAssessment.ps1 is named
    in most documents, so these are left out by default.

.EXAMPLE
    ./tools/Find-TPAffectedDoc.ps1 -Base origin/main | Format-Table -Wrap
.EXAMPLE
    . ./tools/Find-TPAffectedDoc.ps1 -DefinitionsOnly   # load the functions for tests
#>
[CmdletBinding()]
param(
    # A ref name only: it cannot start with '-', so git never reads it as an option.
    [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9._/~^-]{0,199}\z')]
    [string] $Base = 'origin/main',
    [string] $Root = (Split-Path -Parent $PSScriptRoot),
    [switch] $IncludeFileOnly,
    [switch] $DefinitionsOnly
)

Set-StrictMode -Version Latest

function Get-TPAffectedDocTerm {
    <#
    .SYNOPSIS
        The terms a changed branch could be documented under, from its changed
        paths and the added and removed lines of its diff.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [string[]] $ChangedPath = @(),
        [AllowEmptyCollection()] [string[]] $DiffLine = @(),
        [AllowEmptyCollection()] [string[]] $ControlId = @()
    )
    $terms = [ordered]@{}
    $add = { param($t, $k) if ($t -and -not $terms.Contains($t)) { $terms[$t] = $k } }

    foreach ($p in $ChangedPath) {
        if ($p -like '*.md') { continue }
        & $add (Split-Path -Leaf $p) 'File'
    }

    # Only the lines the branch added or removed; the "+++"/"---" file headers are not code.
    $changed = @($DiffLine | Where-Object { $_ -match '\A[+-]' -and $_ -notmatch '\A(\+\+\+|---)( |\z)' })

    # One alternation over the catalog's IDs, longest first so AAD-1.10 wins over
    # AAD-1.1, bounded so AAD-1.1 does not match inside AAD-1.10 or AAAD-1.1.
    $idRegex = $null
    if (@($ControlId).Count -gt 0) {
        $alt = (@($ControlId | Sort-Object -Property Length -Descending | ForEach-Object { [regex]::Escape($_) })) -join '|'
        $idRegex = [regex]::new("(?<![A-Za-z0-9.-])(?:$alt)(?!\.?[0-9])", 'None', [timespan]::FromSeconds(2))
    }
    $fnRegex   = [regex]::new('\A[+-]\s*function\s+([A-Za-z]+-[A-Za-z0-9]+)\b', 'IgnoreCase', [timespan]::FromSeconds(2))
    # A parameter declaration: one or more [attributes] then $PascalName, then
    # an optional default, then an optional comma, and nothing else on the line.
    $paramRegex = [regex]::new('\A[+-]\s*(?:\[[^\]\r\n]{1,200}\]\s*){1,6}\$([A-Z][A-Za-z0-9]{2,60})\s*(?:=[^\r\n]{0,300})?,?\s*\z', 'None', [timespan]::FromSeconds(2))
    $permRegex = [regex]::new('(?<![A-Za-z0-9.])([A-Z][A-Za-z]{1,60}(?:\.[A-Z][A-Za-z]{1,60}){0,2}\.Read(?:Write)?(?:\.[A-Z][A-Za-z]{1,40}){0,2})(?![A-Za-z0-9])', 'None', [timespan]::FromSeconds(2))

    foreach ($line in $changed) {
        $m = $fnRegex.Match($line)
        if ($m.Success) { & $add $m.Groups[1].Value 'Function' }
        $m = $paramRegex.Match($line)
        if ($m.Success) { & $add ('-' + $m.Groups[1].Value) 'Parameter' }
        if ($idRegex) {
            foreach ($id in $idRegex.Matches($line)) { & $add $id.Value 'ControlId' }
        }
        foreach ($pm in $permRegex.Matches($line)) { & $add $pm.Groups[1].Value 'Permission' }
    }

    foreach ($k in $terms.Keys) { [pscustomobject][ordered]@{ Term = $k; Kind = $terms[$k] } }
}

function Select-TPAffectedDocTerm {
    <#
    .SYNOPSIS
        Keeps a Parameter or Permission term only when the branch adds it to
        the code or removes it from the code. Every other kind is kept.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Term,
        # Terms (as Get-TPAffectedDocTerm writes them) the code of the merge base names.
        [AllowEmptyCollection()] [string[]] $PresentBefore = @(),
        # Terms the code of HEAD names.
        [AllowEmptyCollection()] [string[]] $PresentAfter = @()
    )
    $before = [System.Collections.Generic.HashSet[string]]::new([string[]]@($PresentBefore), [System.StringComparer]::OrdinalIgnoreCase)
    $after  = [System.Collections.Generic.HashSet[string]]::new([string[]]@($PresentAfter), [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($t in $Term) {
        if ($t.Kind -notin @('Parameter', 'Permission')) { $t; continue }
        # Named by the code on both sides: an existing name on a changed line.
        if ($before.Contains([string]$t.Term) -and $after.Contains([string]$t.Term)) { continue }
        $t
    }
}

function Find-TPAffectedDocMatch {
    <#
    .SYNOPSIS
        For each document, the terms it names and the lines they are on.
        README.md is always in the result.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Term,
        # Document path => its text.
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Document,
        [AllowEmptyCollection()] [string[]] $ChangedPath = @(),
        [ValidateRange(1, 50)] [int] $MaxLinesPerTerm = 5,
        # Also list a file that names only changed file names (Low priority).
        [switch] $IncludeFileOnly
    )
    $changedSet = [System.Collections.Generic.HashSet[string]]::new([string[]]@($ChangedPath), [System.StringComparer]::Ordinal)
    $rows = foreach ($path in $Document.Keys) {
        $lines = ([string]$Document[$path]) -split '\r?\n'
        $hits = [System.Collections.Generic.List[string]]::new()
        $kinds = [System.Collections.Generic.List[string]]::new()
        foreach ($t in $Term) {
            $text = [string]$t.Term
            # A control ID is bounded as in Get-TPAffectedDocTerm; the other terms are plain substrings.
            $rx = if ($t.Kind -eq 'ControlId') {
                [regex]::new('(?<![A-Za-z0-9.-])' + [regex]::Escape($text) + '(?!\.?[0-9])', 'None', [timespan]::FromSeconds(2))
            } else { $null }
            $at = [System.Collections.Generic.List[int]]::new()
            for ($i = 0; $i -lt $lines.Count -and $at.Count -lt $MaxLinesPerTerm; $i++) {
                $hit = if ($rx) { $rx.IsMatch($lines[$i]) } else { $lines[$i].Contains($text, [System.StringComparison]::Ordinal) }
                if ($hit) { $at.Add($i + 1) }
            }
            if ($at.Count -gt 0) {
                $hits.Add(('{0} ({1})' -f $text, ($at -join ', ')))
                if (-not $kinds.Contains([string]$t.Kind)) { $kinds.Add([string]$t.Kind) }
            }
        }
        # High: the file names a changed function, parameter, control or
        # permission. Low: it names only a changed file, which hub files such
        # as Invoke-TPAssessment.ps1 make common.
        $priority = if (@($kinds | Where-Object { $_ -ne 'File' }).Count -gt 0) { 'High' } elseif ($hits.Count -gt 0) { 'Low' } else { 'None' }
        $keep = $path -eq 'README.md' -or $priority -eq 'High' -or ($priority -eq 'Low' -and $IncludeFileOnly)
        if ($keep) {
            [pscustomobject][ordered]@{
                Document        = $path
                Priority        = $priority
                ChangedInBranch = $changedSet.Contains($path)
                Kinds           = $kinds -join ', '
                Found           = if ($hits.Count -gt 0) { $hits -join '; ' } else { '(no term named; read it for anything else this change makes wrong)' }
            }
        }
    }
    # README first, then High before Low, then the files this branch did not
    # touch (the likelier misses) before the ones it did.
    $rows | Sort-Object -Property @{ Expression = { $_.Document -ne 'README.md' } }, @{ Expression = { $_.Priority -ne 'High' } }, @{ Expression = { $_.ChangedInBranch } }, Document
}

function Find-TPAffectedDoc {
    <#
    .SYNOPSIS
        Runs git in the checkout, collects the terms and returns the documents
        that name them.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Base,
        [Parameter(Mandatory)] [string] $Root,
        [switch] $IncludeFileOnly
    )
    $git = {
        param([string[]] $GitArgs)
        $out = & git -C $Root @GitArgs 2>&1
        if ($LASTEXITCODE -ne 0) { throw "git $($GitArgs -join ' ') failed: $($out -join ' ')" }
        $out
    }
    $range = "$Base...HEAD"
    $paths = @(& $git -GitArgs @('diff', '--name-only', $range, '--'))
    # The Markdown hunks are dropped here rather than with a pathspec, which
    # PowerShell's native-argument globbing could rewrite on Linux and macOS.
    $diff = [System.Collections.Generic.List[string]]::new()
    $inMarkdown = $false
    foreach ($l in @(& $git -GitArgs @('-c', 'core.quotePath=false', 'diff', '-U0', '--no-color', $range, '--'))) {
        if ($l.StartsWith('diff --git ', [System.StringComparison]::Ordinal)) { $inMarkdown = $l.EndsWith('.md', [System.StringComparison]::Ordinal) }
        if (-not $inMarkdown) { $diff.Add($l) }
    }

    $ids = @()
    try {
        $catalog = (& $git -GitArgs @('show', 'HEAD:Config/controls.json')) -join "`n" | ConvertFrom-Json
        $ids = @($catalog.controls | ForEach-Object { [string]$_.ControlId } | Where-Object { $_ })
    } catch {
        Write-Warning "Config/controls.json was not read, so control IDs are not searched: $($_.Exception.Message)"
    }

    $terms = @(Get-TPAffectedDocTerm -ChangedPath $paths -DiffLine @($diff) -ControlId $ids)

    # Which parameter and permission terms the code names before and after.
    # git grep exits 1 when nothing matches, which is an answer, not a failure.
    $mergeBase = [string](@(& $git -GitArgs @('merge-base', $Base, 'HEAD'))[0])
    $inCode = {
        param([string] $Rev, [string] $Text, [bool] $IgnoreCase)
        $grepArgs = @('-c', 'core.quotePath=false', 'grep', '-F', '-w', '-l')
        if ($IgnoreCase) { $grepArgs += '-i' }
        $grepArgs += @('-e', $Text, $Rev, '--')
        $out = & git -C $Root @grepArgs 2>&1
        if ($LASTEXITCODE -gt 1) { throw "git grep failed: $($out -join ' ')" }
        if ($LASTEXITCODE -eq 1) { return $false }
        # Each line is <rev>:<path>; only code counts, so a Markdown file does not.
        @($out | Where-Object { -not ([string]$_).EndsWith('.md', [System.StringComparison]::Ordinal) }).Count -gt 0
    }
    $before = [System.Collections.Generic.List[string]]::new()
    $after  = [System.Collections.Generic.List[string]]::new()
    foreach ($t in @($terms | Where-Object { $_.Kind -in @('Parameter', 'Permission') })) {
        # A parameter is searched as its variable ($Name, any case, as PowerShell reads it).
        $isParam = $t.Kind -eq 'Parameter'
        $text = if ($isParam) { '$' + ([string]$t.Term).Substring(1) } else { [string]$t.Term }
        if (& $inCode $mergeBase $text $isParam) { $before.Add([string]$t.Term) }
        if (& $inCode 'HEAD' $text $isParam) { $after.Add([string]$t.Term) }
    }
    $terms = @(Select-TPAffectedDocTerm -Term $terms -PresentBefore $before -PresentAfter $after)
    Write-Verbose "Terms: $(($terms | ForEach-Object { $_.Term }) -join ', ')"

    $docs = [ordered]@{}
    # Every tracked file, filtered here: a '*.md' argument would be expanded by
    # PowerShell's native-argument globbing on Linux and macOS before git saw it.
    foreach ($p in @(& $git -GitArgs @('-c', 'core.quotePath=false', 'ls-files'))) {
        if ($p -notlike '*.md' -or $p -like 'CLAUDE-SECURITY-*') { continue }
        $full = Join-Path $Root $p
        if (Test-Path -LiteralPath $full -PathType Leaf) { $docs[$p] = Get-Content -LiteralPath $full -Raw }
    }
    Find-TPAffectedDocMatch -Term $terms -Document $docs -ChangedPath $paths -IncludeFileOnly:$IncludeFileOnly
}

if ($DefinitionsOnly) { return }

try {
    Find-TPAffectedDoc -Base $Base -Root $Root -IncludeFileOnly:$IncludeFileOnly
} catch {
    Write-Error $_.Exception.Message -ErrorAction Continue
    exit 4
}
