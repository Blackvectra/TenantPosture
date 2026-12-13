#Requires -Version 7.6
#
# Get-TPCodeReviewSource.ps1
#
# Purpose: What the development-time code review (tools/Invoke-TPCodeReview.ps1)
#   may read for sending, and what it reviews. Only tracked repository source
#   under a fixed allowlist is read (CLAUDE.md, docs/agent/, Config/controls.json,
#   Lib/, Collectors/, Evaluators/, Testing/). A path the client-data check
#   refuses (Get-TPNcdForbiddenPathReason, tools/Test-TPNoClientData.ps1: an
#   output/ folder, a results file, a certificate), a CLAUDE-SECURITY-* path, an
#   untracked file and anything that is not a regular file are refused. Every
#   file a request carries is recorded with its git blob id. The unit of review
#   is one evaluator function: this file indexes the evaluator functions, the
#   Lib/ helpers, the collectors that set each raw-data key and the Pester It
#   blocks, and selects the functions to review, including those a change since
#   a git ref touched.
#
# Data consumed: git (ls-files, hash-object, rev-parse, merge-base, diff, show),
#   Config/controls.json and the allowlisted tracked files. Get-TPNcdForbiddenPathReason
#   and Split-TPCollectorDependency are dot-sourced by the caller.
# Graph scopes / cmdlets: none. Connects to nothing and sends nothing.

Set-StrictMode -Version Latest

# What may be read for sending: these files, and every tracked file under these folders.
$script:TPCRAllowedFiles    = @('CLAUDE.md', 'Config/controls.json')
$script:TPCRAllowedPrefixes = @('docs/agent/', 'Lib/', 'Collectors/', 'Evaluators/', 'Testing/')

# The topic doc each workload's evaluators follow, from the CLAUDE.md topic map.
# The map names no doc for Purview: its rules sit in licensing.md (PVW-4.1) and
# exchange-teams-sharepoint.md (PVW-4.4 and the Security & Compliance session).
$script:TPCRWorkloadDocs = [ordered]@{
    AAD = @('docs/agent/identity-conditional-access.md')
    DEF = @('docs/agent/exchange-teams-sharepoint.md')
    DNS = @('docs/agent/dns-network.md')
    EXO = @('docs/agent/exchange-teams-sharepoint.md')
    INT = @('docs/agent/intune-endpoint.md')
    PPL = @('docs/agent/power-platform-copilot.md')
    PVW = @('docs/agent/exchange-teams-sharepoint.md', 'docs/agent/licensing.md')
    SPO = @('docs/agent/exchange-teams-sharepoint.md')
    TMS = @('docs/agent/exchange-teams-sharepoint.md')
}

# The shared helpers block A quotes: what every collector and evaluator builds
# on (findings, raw data, field reads, section status, coverage, paging).
$script:TPCRCoreHelpers = @(
    'Add-TPFinding', 'Register-TPException', 'Register-TPCoverage', 'Get-TPSectionCoverageStatus',
    'Set-TPRawData', 'Get-TPRawData', 'Get-TPNestedProperty', 'Get-TPObjectField', 'Test-TPFieldPresent',
    'Get-TPRuleList', 'ConvertTo-TPTriStateBool', 'Test-TPSectionCollected', 'Get-TPSectionNotRunReasonCode',
    'Get-TPSectionNotCollectedDetail', 'Get-TPGraphAllPages', 'Get-TPGraphPagesBounded'
)

# A control ID as the catalog writes it (AAD-1.1, EXO-10.2.1), standing alone in text.
$script:TPCRControlIdPattern = '(?<![A-Za-z0-9.-])([A-Z]{2,6}-\d{1,3}(?:\.\d{1,3}){1,3})(?![0-9]|\.[0-9])'

function Invoke-TPCodeReviewGit {
    <#
    .SYNOPSIS
        Runs git in the repository with UTF-8 output and returns its standard
        output lines. Throws a fixed sentence naming the git subcommand when
        git fails, or returns $null with -AllowFailure.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $RepoRoot,
        [Parameter(Mandatory)] [string[]] $Arguments,
        [AllowNull()] [string[]] $InputLines,
        [switch] $AllowFailure
    )
    $before = [Console]::OutputEncoding
    $out = @()
    try {
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        if ($null -ne $InputLines) { $out = @($InputLines | & git -C $RepoRoot @Arguments 2>$null) }
        else { $out = @(& git -C $RepoRoot @Arguments 2>$null) }
        $code = $LASTEXITCODE
    } finally {
        [Console]::OutputEncoding = $before
    }
    if ($code -ne 0) {
        if ($AllowFailure) { return $null }
        throw "git $($Arguments[0]) failed (exit $code) in '$RepoRoot'."
    }
    return [string[]]@($out | ForEach-Object { [string]$_ })
}

function Get-TPCodeReviewSorted {
    <# The strings in ordinal order (culture-independent, so two builds sort alike). #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()] [AllowEmptyCollection()] [string[]] $Items)
    $a = [string[]]@($Items | Where-Object { $null -ne $_ })
    [Array]::Sort($a, [System.StringComparer]::Ordinal)
    return $a
}

function Get-TPCodeReviewRepoIndex {
    <#
    .SYNOPSIS
        The repository as the review reads it: the HEAD commit, every tracked
        path with its git mode and blob id (git ls-files -s), a cache of file
        text, the ledger of files a request carries (Sent) and the paths the
        guard refused (Refused).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $RepoRoot)
    $root = [System.IO.Path]::GetFullPath($RepoRoot).TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    $head = @(Invoke-TPCodeReviewGit -RepoRoot $root -Arguments @('rev-parse', 'HEAD'))
    $tracked = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $raw = @(Invoke-TPCodeReviewGit -RepoRoot $root -Arguments @('ls-files', '-s', '-z')) -join "`n"
    foreach ($entry in ($raw -split "`0")) {
        $m = [regex]::Match($entry.Trim("`n"), '\A(\d{6}) ([0-9a-f]{40,64}) (\d)\t(.+)\z', [System.Text.RegularExpressions.RegexOptions]::Singleline)
        if (-not $m.Success -or $m.Groups[3].Value -ne '0') { continue }
        $tracked[$m.Groups[4].Value] = [ordered]@{ Mode = $m.Groups[1].Value; Blob = $m.Groups[2].Value }
    }
    return [ordered]@{
        Root    = $root
        Head    = [string]$head[0]
        Tracked = $tracked
        Text    = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        Lines   = [System.Collections.Generic.Dictionary[string, string[]]]::new([System.StringComparer]::Ordinal)
        Bytes   = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::Ordinal)
        Sent    = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
        Refused = [System.Collections.Generic.SortedDictionary[string, string]]::new([System.StringComparer]::Ordinal)
    }
}

function Get-TPCodeReviewPathRefusal {
    <#
    .SYNOPSIS
        Why a repository-relative path may not be read for sending, or $null
        when it may: not a plain relative path; a CLAUDE-SECURITY-* path; a path
        the client-data check forbids (Get-TPNcdForbiddenPathReason, which
        covers output/ and *-results.json); not tracked; not a regular file;
        outside the allowlist.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Index,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Path
    )
    $rel = $Path -replace '\\', '/'
    if (-not $rel -or $rel -match '\A(/|[A-Za-z]:)' -or $rel -match '(\A|/)\.{1,2}(/|\z)') { return 'not a plain repository-relative path' }
    if ($rel -match '(\A|/)CLAUDE-SECURITY-') { return 'a security scan folder (CLAUDE-SECURITY-*) is never sent' }
    $ncd = Get-TPNcdForbiddenPathReason -Path $rel
    if ($ncd) { return "refused by the client-data rules ($ncd)" }
    if (-not $Index.Tracked.ContainsKey($rel)) { return 'not tracked by git' }
    $mode = $Index.Tracked[$rel].Mode
    if ($mode -cnotin @('100644', '100755')) { return "not a regular file (git mode $mode)" }
    $allowed = ($rel -cin $script:TPCRAllowedFiles)
    foreach ($p in $script:TPCRAllowedPrefixes) { if ($rel.StartsWith($p, [System.StringComparison]::Ordinal)) { $allowed = $true } }
    if (-not $allowed) { return 'outside the allowlist (CLAUDE.md, docs/agent/, Config/controls.json, Lib/, Collectors/, Evaluators/, Testing/)' }
    return $null
}

function Get-TPCodeReviewWorktreeBlob {
    <#
    .SYNOPSIS
        The git blob ID of each path's working copy, in the order given, as git
        hash-object computes it (with the repository's own filters, such as
        line endings, so a checkout git sees as unchanged has its index blob).
        Compared with Index.Tracked[path].Blob it says whether the bytes read
        are the ones git's index holds.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Index, [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Paths)
    if ($Paths.Count -eq 0) { return [string[]]@() }
    return [string[]]@(Invoke-TPCodeReviewGit -RepoRoot $Index.Root -Arguments @('hash-object', '--stdin-paths') -InputLines $Paths)
}

function Read-TPCodeReviewFile {
    <#
    .SYNOPSIS
        The text of one allowlisted tracked file, read once (UTF-8) and cached.
        A path the guard refuses throws with the reason and is recorded in
        Index.Refused. -Send records the file in the ledger of files sent.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Index,
        [Parameter(Mandatory)] [string] $Path,
        [switch] $Send
    )
    $rel = $Path -replace '\\', '/'
    if (-not $Index.Text.ContainsKey($rel)) {
        $why = Get-TPCodeReviewPathRefusal -Index $Index -Path $rel
        if ($why) { $Index.Refused[$rel] = $why; throw "Refused to read '$rel': $why." }
        $full = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($Index.Root, $rel))
        $sep = [string][System.IO.Path]::DirectorySeparatorChar
        if (-not $full.StartsWith($Index.Root + $sep, [System.StringComparison]::Ordinal)) {
            $Index.Refused[$rel] = 'resolves outside the repository'; throw "Refused to read '$rel': it resolves outside the repository."
        }
        if (([System.IO.File]::GetAttributes($full) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $Index.Refused[$rel] = 'a link in the working tree'; throw "Refused to read '$rel': it is a link in the working tree."
        }
        $bytes = [System.IO.File]::ReadAllBytes($full)
        $text = [System.Text.UTF8Encoding]::new($false).GetString($bytes)
        if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) { $text = $text.Substring(1) }
        $Index.Bytes[$rel] = $bytes.Length
        $Index.Text[$rel] = $text
    }
    if ($Send) { [void]$Index.Sent.Add($rel) }
    return $Index.Text[$rel]
}

function Split-TPCodeReviewLines {
    <# A text's lines (CRLF or LF), without the empty entry a final line break leaves. #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowEmptyString()] [string] $Text)
    if ([string]::IsNullOrEmpty($Text)) { return [string[]]@() }
    $lines = [System.Collections.Generic.List[string]]::new([string[]]($Text -split "\r?\n"))
    if ($lines.Count -gt 0 -and $lines[$lines.Count - 1] -eq '') { $lines.RemoveAt($lines.Count - 1) }
    return [string[]]$lines.ToArray()
}

function Get-TPCodeReviewFileLines {
    <# The lines of one allowlisted tracked file (Read-TPCodeReviewFile), split once and cached. -Send records the file as sent. #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Index,
        [Parameter(Mandatory)] [string] $Path,
        [switch] $Send
    )
    $text = Read-TPCodeReviewFile -Index $Index -Path $Path -Send:$Send
    if (-not $Index.Lines.ContainsKey($Path)) { $Index.Lines[$Path] = [string[]]@(Split-TPCodeReviewLines -Text $text) }
    return $Index.Lines[$Path]
}

function Get-TPCodeReviewTrackedPaths {
    <# The tracked .ps1 paths under the given folders, in ordinal order. #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Index, [Parameter(Mandatory)] [string[]] $Folders)
    $hits = foreach ($rel in $Index.Tracked.Keys) {
        if (-not $rel.EndsWith('.ps1', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        foreach ($f in $Folders) { if ($rel.StartsWith($f.TrimEnd('/') + '/', [System.StringComparison]::Ordinal)) { $rel; break } }
    }
    return @(Get-TPCodeReviewSorted -Items @($hits))
}

function Get-TPCodeReviewCommentStart {
    <# The first line of the comment block directly above a function (no blank line between), else the function's own first line. #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [AllowEmptyString()] [string[]] $Lines, [Parameter(Mandatory)] [int] $StartLine)
    $k = $StartLine - 1
    if ($k -ge 1 -and $Lines[$k - 1].Trim().EndsWith('#>')) {
        $j = $k
        while ($j -ge 1 -and $Lines[$j - 1] -notmatch '<#') { $j-- }
        if ($j -ge 1) { return $j }
        return $StartLine
    }
    while ($k -ge 1 -and $Lines[$k - 1].TrimStart().StartsWith('#') -and $Lines[$k - 1] -notmatch '\A#Requires') { $k-- }
    return $k + 1
}

function Get-TPCodeReviewFunctionIndex {
    <#
    .SYNOPSIS
        Every function defined in the tracked .ps1 files under the given
        folders: name, file, the first line of its leading comment, its first
        and last line, its text and the commands it calls. ByName keeps the
        first definition of a name (Duplicates lists the others); ByFile keeps
        every definition in each file, for -ChangedSince.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Index, [Parameter(Mandatory)] [string[]] $Folders)
    $byName = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $byFile = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $dupes = [System.Collections.Generic.List[string]]::new()
    foreach ($rel in (Get-TPCodeReviewTrackedPaths -Index $Index -Folders $Folders)) {
        $text = Read-TPCodeReviewFile -Index $Index -Path $rel
        $lines = @(Get-TPCodeReviewFileLines -Index $Index -Path $rel)
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, $rel, [ref]$tokens, [ref]$errors)
        $defs = [System.Collections.Generic.List[object]]::new()
        foreach ($d in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            $calls = @($d.Body.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
                ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
            $entry = [ordered]@{
                Name             = $d.Name
                Path             = $rel
                StartLine        = $d.Extent.StartLineNumber
                EndLine          = $d.Extent.EndLineNumber
                CommentStartLine = (Get-TPCodeReviewCommentStart -Lines $lines -StartLine $d.Extent.StartLineNumber)
                Text             = ($d.Extent.Text -replace "\r\n", "`n")
                Calls            = @(Get-TPCodeReviewSorted -Items @($calls | Sort-Object -Unique))
            }
            $defs.Add($entry)
            if ($byName.ContainsKey($d.Name)) { $dupes.Add("$($d.Name) (${rel}:$($d.Extent.StartLineNumber))") }
            else { $byName[$d.Name] = $entry }
        }
        $byFile[$rel] = $defs
    }
    return [ordered]@{ ByName = $byName; ByFile = $byFile; Duplicates = @($dupes) }
}

function Get-TPCodeReviewCollectorMap {
    <#
    .SYNOPSIS
        Which tracked Collectors/ files call Set-TPRawData with each literal
        -Key, found by parsing (never by file name): KeyToFiles (raw-data key
        -> paths) and FileToKeys (path -> keys), both in ordinal order.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Index)
    $keyToFiles = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $fileToKeys = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal)
    foreach ($rel in (Get-TPCodeReviewTrackedPaths -Index $Index -Folders @('Collectors'))) {
        $text = Read-TPCodeReviewFile -Index $Index -Path $rel
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, $rel, [ref]$tokens, [ref]$errors)
        foreach ($cmd in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Set-TPRawData' }, $true)) {
            $els = @($cmd.CommandElements)
            for ($i = 1; $i -lt $els.Count; $i++) {
                $el = $els[$i]
                if ($el -isnot [System.Management.Automation.Language.CommandParameterAst] -or $el.ParameterName -ne 'Key') { continue }
                $arg = if ($null -ne $el.Argument) { $el.Argument } elseif ($i + 1 -lt $els.Count) { $els[$i + 1] } else { $null }
                if ($arg -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { continue }
                $key = $arg.Value
                if (-not $keyToFiles.ContainsKey($key)) { $keyToFiles[$key] = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal) }
                if (-not $fileToKeys.ContainsKey($rel)) { $fileToKeys[$rel] = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal) }
                [void]$keyToFiles[$key].Add($rel)
                [void]$fileToKeys[$rel].Add($key)
            }
        }
    }
    return [ordered]@{ KeyToFiles = $keyToFiles; FileToKeys = $fileToKeys }
}

function Get-TPCodeReviewCatalog {
    <#
    .SYNOPSIS
        Config/controls.json: per control, its fields and its entry exactly as
        written with the lines it spans. Throws when the file's layout cannot
        be matched entry for entry to what it parses to, rather than send a
        guessed span.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Index)
    $text = Read-TPCodeReviewFile -Index $Index -Path 'Config/controls.json'
    $parsed = @(($text | ConvertFrom-Json -Depth 20).controls)
    $lines = @(Split-TPCodeReviewLines -Text $text)
    $spans = [System.Collections.Generic.List[int[]]]::new()
    $open = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -cmatch '\A {4}\{\s*\z') { $open = $i }
        elseif ($open -ge 0 -and $lines[$i] -cmatch '\A {4}\},?\s*\z') { $spans.Add([int[]]@($open, $i)); $open = -1 }
    }
    if ($spans.Count -ne $parsed.Count) { throw "Config/controls.json: found $($spans.Count) entry spans for $($parsed.Count) controls; the review cannot quote the entries exactly." }
    $controls = [System.Collections.Generic.List[object]]::new()
    for ($k = 0; $k -lt $parsed.Count; $k++) {
        $c = $parsed[$k]
        $chunk = $lines[$spans[$k][0]..$spans[$k][1]]
        $m = [regex]::Match(($chunk -join "`n"), '"ControlId"\s*:\s*"([^"]+)"')
        if (-not $m.Success -or $m.Groups[1].Value -cne [string]$c.ControlId) { throw "Config/controls.json: entry $($k + 1) does not hold the control it parses to; the review cannot quote the entries exactly." }
        $controls.Add([ordered]@{
                ControlId           = [string]$c.ControlId
                Workload            = [string]$c.Workload
                CollectorDependency = [string]$c.CollectorDependency
                EvaluatorFunction   = [string]$c.EvaluatorFunction
                StartLine           = $spans[$k][0] + 1
                Lines               = [string[]]$chunk
            })
    }
    return @($controls)
}

function Get-TPCodeReviewTestIndex {
    <#
    .SYNOPSIS
        Every Pester It block in the tracked Testing/ scripts, indexed by each
        control ID its text or an enclosing Describe or Context title names:
        control ID -> blocks (Path, StartLine, EndLine, Title, Scope, Text) in
        file and line order. Scope is the enclosing Describe and Context
        titles, outermost first: a suite often names the control there and
        not in each It (TMS-2.6 in TP.TeamsTruth.Tests.ps1).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Index)
    $rx = [regex]::new($script:TPCRControlIdPattern)
    $byId = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $count = 0
    foreach ($rel in (Get-TPCodeReviewTrackedPaths -Index $Index -Folders @('Testing'))) {
        $text = Read-TPCodeReviewFile -Index $Index -Path $rel
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, $rel, [ref]$tokens, [ref]$errors)
        $its = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'It' }, $true) |
            Sort-Object { $_.Extent.StartOffset })
        foreach ($it in $its) {
            $count++
            $title = @($it.CommandElements | Select-Object -Skip 1 | Where-Object { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $_ -is [System.Management.Automation.Language.ExpandableStringExpressionAst] } | Select-Object -First 1)
            $scope = [System.Collections.Generic.List[string]]::new()
            for ($p = $it.Parent; $null -ne $p; $p = $p.Parent) {
                if ($p -isnot [System.Management.Automation.Language.CommandAst] -or $p.GetCommandName() -notin @('Describe', 'Context')) { continue }
                $st = @($p.CommandElements | Select-Object -Skip 1 | Where-Object { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $_ -is [System.Management.Automation.Language.ExpandableStringExpressionAst] } | Select-Object -First 1)
                if ($st.Count) { $scope.Insert(0, [string]$st[0].Value) }
            }
            $block = [ordered]@{ Path = $rel; StartLine = $it.Extent.StartLineNumber; EndLine = $it.Extent.EndLineNumber; Title = $(if ($title.Count) { [string]$title[0].Value } else { '' }); Scope = @($scope); Text = ($it.Extent.Text -replace "\r\n", "`n") }
            $ids = @($rx.Matches((@($block.Text) + @($scope)) -join "`n") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
            foreach ($id in $ids) {
                if (-not $byId.ContainsKey($id)) { $byId[$id] = [System.Collections.Generic.List[object]]::new() }
                $byId[$id].Add($block)
            }
        }
    }
    return [ordered]@{ ById = $byId; ItCount = $count }
}

function Select-TPCodeReviewFunction {
    <#
    .SYNOPSIS
        The evaluator functions to review: every EvaluatorFunction in the
        catalog, narrowed by each filter given. A function stays when it
        matches any value of every filter given (-ControlId: it decides one of
        them; -Workload: one of its controls is in it; -EvaluatorFunction: its
        name). A value the catalog does not hold throws. Each entry: Name,
        ControlIds (catalog order), Workloads and Dependencies (raw-data keys,
        Split-TPCollectorDependency).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object[]] $Catalog,
        [AllowEmptyCollection()] [string[]] $ControlId = @(),
        [AllowEmptyCollection()] [string[]] $Workload = @(),
        [AllowEmptyCollection()] [string[]] $EvaluatorFunction = @()
    )
    $groups = [ordered]@{}
    foreach ($c in $Catalog) {
        $fn = $c.EvaluatorFunction
        if (-not $groups.Contains($fn)) { $groups[$fn] = [System.Collections.Generic.List[object]]::new() }
        $groups[$fn].Add($c)
    }
    $ids = @($Catalog | ForEach-Object { $_.ControlId })
    $badIds = @($ControlId | Where-Object { $_ -cnotin $ids })
    if ($badIds.Count) { throw "-ControlId: not in Config/controls.json: $($badIds -join ', ')." }
    $wls = @($Catalog | ForEach-Object { $_.Workload } | Sort-Object -Unique)
    $badWl = @($Workload | Where-Object { $_ -cnotin $wls })
    if ($badWl.Count) { throw "-Workload: not a catalog workload: $($badWl -join ', '). Workloads: $($wls -join ', ')." }
    $badFn = @($EvaluatorFunction | Where-Object { -not $groups.Contains($_) })
    if ($badFn.Count) { throw "-EvaluatorFunction: not an EvaluatorFunction in Config/controls.json: $($badFn -join ', ')." }

    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($fn in $groups.Keys) {
        $ctl = @($groups[$fn])
        if ($ControlId.Count -and -not @($ctl | Where-Object { $_.ControlId -cin $ControlId }).Count) { continue }
        if ($Workload.Count -and -not @($ctl | Where-Object { $_.Workload -cin $Workload }).Count) { continue }
        if ($EvaluatorFunction.Count -and $fn -notin $EvaluatorFunction) { continue }
        $deps = @($ctl | ForEach-Object { Split-TPCollectorDependency $_.CollectorDependency })
        $out.Add([ordered]@{
                Name         = $fn
                ControlIds   = @($ctl | ForEach-Object { $_.ControlId })
                Workloads    = @(Get-TPCodeReviewSorted -Items @($ctl | ForEach-Object { $_.Workload } | Sort-Object -Unique))
                Dependencies = @(Get-TPCodeReviewSorted -Items @($deps | Sort-Object -Unique))
            })
    }
    return @($out)
}

function Get-TPCodeReviewChangedFunction {
    <#
    .SYNOPSIS
        The -ChangedSince selection. Compares the working tree with the merge
        base of Ref and HEAD (the pull-request view) and returns, for each
        affected evaluator function, why: its body changed (or is new), a
        collector file it depends on changed, or it calls a Lib/ function whose
        body changed. A function absent from the result is unaffected.
    .PARAMETER Functions
        The candidate functions: Name, Calls and CollectorFiles.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Index,
        [Parameter(Mandatory)] [string] $Ref,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Functions,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $FunctionIndex
    )
    # A ref, never an option or a path that git would read another way.
    if ($Ref -cnotmatch '\A[A-Za-z0-9_][A-Za-z0-9._/@{}~^+-]{0,199}\z') { throw '-ChangedSince takes a git ref (a branch, tag or commit).' }
    $commit = Invoke-TPCodeReviewGit -RepoRoot $Index.Root -Arguments @('rev-parse', '--verify', '--quiet', "$Ref^{commit}") -AllowFailure
    if ($null -eq $commit -or @($commit).Count -eq 0) { throw "-ChangedSince: '$Ref' does not name a commit in this repository." }
    $base = [string]@(Invoke-TPCodeReviewGit -RepoRoot $Index.Root -Arguments @('merge-base', [string]@($commit)[0], 'HEAD'))[0]
    $diff = @(Invoke-TPCodeReviewGit -RepoRoot $Index.Root -Arguments @('diff', '--name-only', '-z', $base, '--')) -join "`n"
    $changed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($p in ($diff -split "`0")) { $t = $p.Trim("`n"); if ($t) { [void]$changed.Add($t) } }

    # Functions whose text differs from the merge base (new ones included).
    $changedFns = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($rel in $changed) {
        if (-not ($rel.StartsWith('Lib/', [System.StringComparison]::Ordinal) -or $rel.StartsWith('Evaluators/', [System.StringComparison]::Ordinal))) { continue }
        if (-not $FunctionIndex.ByFile.ContainsKey($rel)) { continue }
        $old = @{}
        $oldLines = Invoke-TPCodeReviewGit -RepoRoot $Index.Root -Arguments @('show', "${base}:$rel") -AllowFailure
        if ($null -ne $oldLines) {
            $tokens = $null; $errors = $null
            $oldAst = [System.Management.Automation.Language.Parser]::ParseInput((@($oldLines) -join "`n"), [ref]$tokens, [ref]$errors)
            foreach ($d in $oldAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
                if (-not $old.ContainsKey($d.Name)) { $old[$d.Name] = ($d.Extent.Text -replace "\r\n", "`n") }
            }
        }
        foreach ($def in $FunctionIndex.ByFile[$rel]) {
            if (-not $old.ContainsKey($def.Name) -or $old[$def.Name] -cne $def.Text) { [void]$changedFns.Add($def.Name) }
        }
    }

    $out = [ordered]@{}
    foreach ($f in $Functions) {
        $why = [System.Collections.Generic.List[string]]::new()
        if ($changedFns.Contains($f.Name)) { $why.Add("its body changed since $Ref") }
        foreach ($cf in @($f.CollectorFiles)) { if ($changed.Contains($cf)) { $why.Add("its collector changed: $cf") } }
        foreach ($call in @($f.Calls)) {
            if ($call -ne $f.Name -and $changedFns.Contains($call) -and $FunctionIndex.ByName.ContainsKey($call) -and
                $FunctionIndex.ByName[$call].Path.StartsWith('Lib/', [System.StringComparison]::Ordinal)) {
                $why.Add("it calls a changed Lib/ function: $call")
            }
        }
        if ($why.Count) { $out[$f.Name] = @($why) }
    }
    return $out
}
