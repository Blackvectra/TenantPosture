#Requires -Version 7.6
#
# TP.WorkflowSecurity.Tests.ps1
# TenantPosture
#
# The GitHub Actions workflows are the supply chain of this tool: the release
# job publishes the archive and signs its provenance. zizmor
# (.github/workflows/zizmor.yml) audits them on every pull request; these
# tests pin the parts of that arrangement a later edit could quietly weaken:
# the gate's strictness, the hash-locked install, a suppression with no
# reason, an action pinned by tag, a checkout that leaves its token on disk,
# a workflow with no concurrency group or with workflow-wide write access,
# a dependency scan that could pass without reading anything, and a release
# archive that leaves out a folder a shipped root script loads.

BeforeDiscovery {
    # -ForEach data must exist at discovery; BeforeAll runs too late and
    # would leave every per-workflow case undiscovered, so nothing would run.
    $repoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    $workflowCases = @(Get-ChildItem -LiteralPath (Join-Path $repoRoot '.github/workflows') -File |
        Where-Object { $_.Extension -in '.yml', '.yaml' } |
        ForEach-Object { @{ Name = $_.Name; FullName = $_.FullName } })
}

Describe 'Workflow security' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:WorkflowDir = Join-Path $script:RepoRoot '.github/workflows'
        $script:Workflows = @(Get-ChildItem -LiteralPath $script:WorkflowDir -File | Where-Object { $_.Extension -in '.yml', '.yaml' })
        $script:Zizmor = Get-Content -LiteralPath (Join-Path $script:WorkflowDir 'zizmor.yml') -Raw
        $script:Requirements = Get-Content -LiteralPath (Join-Path $script:RepoRoot '.github/zizmor-requirements.txt') -Raw
        $script:Dependabot = Get-Content -LiteralPath (Join-Path $script:RepoRoot '.github/dependabot.yml') -Raw
    }

    It 'finds the workflows' {
        $script:Workflows.Count | Should -BeGreaterThan 5
        $script:Workflows.Name | Should -Contain 'zizmor.yml'
    }

    It 'discovered one case per workflow for each per-workflow test' -TestCases @(@{ Expected = $workflowCases.Count }) {
        $Expected | Should -Be $script:Workflows.Count
    }

    Context 'zizmor gate' {

        It 'audits at the strictest persona, every severity and confidence, and fails on any finding' {
            $script:Zizmor | Should -Match '--persona=auditor --format=plain'
            $script:Zizmor | Should -Match '--persona=auditor --format=sarif'
            $script:Zizmor | Should -Not -Match '--min-severity|--min-confidence|--no-exit-codes|--offline|--persona=(regular|pedantic)'
            $script:Zizmor | Should -Match 'exit 1'
        }

        It 'runs the online audits with the job token' {
            $script:Zizmor | Should -Match 'GH_TOKEN: \$\{\{ github\.token \}\}'
        }

        It 'installs zizmor by exact version and SHA-256, wheel only, with no dependencies' {
            $script:Zizmor | Should -Match '--require-hashes --only-binary=:all: -r \.github/zizmor-requirements\.txt'
            $script:Zizmor | Should -Match '--no-deps'
            # One or more --hash lines: Dependabot writes one per published wheel, and pip
            # still installs only a wheel whose hash is listed (--require-hashes).
            $script:Requirements | Should -Match '(?m)^zizmor==\d+\.\d+\.\d+ \\\s*\r?\n(\s+--hash=sha256:[0-9a-f]{64} \\\s*\r?\n)*\s+--hash=sha256:[0-9a-f]{64}\s*$'
            # Only zizmor is pinned: any other requirement line would be an extra package.
            @($script:Requirements -split '\r?\n' | Where-Object { $_ -match '^\S' -and $_ -notmatch '^#' }) | Should -Be @($script:Requirements -split '\r?\n' | Where-Object { $_ -match '^zizmor==' })
        }

        It 'is kept current by Dependabot with a cooldown' {
            $script:Dependabot | Should -Match 'package-ecosystem: "pip"\s+directory: "/\.github"'
            ([regex]::Matches($script:Dependabot, 'package-ecosystem:')).Count | Should -Be ([regex]::Matches($script:Dependabot, 'default-days: [7-9]|default-days: [1-9]\d')).Count
        }

        It 'installs every Python tool in CI from a hash-locked requirements file' {
            foreach ($wf in $script:Workflows) {
                # Join shell line continuations so a wrapped command is one line.
                $text = (Get-Content -LiteralPath $wf.FullName -Raw) -replace '\\\r?\n\s*', ' '
                foreach ($m in [regex]::Matches($text, 'pip"?\s+install\b[^\r\n]*')) {
                    $m.Value | Should -Match '--require-hashes' -Because "$($wf.Name): '$($m.Value.Trim())' must install by hash"
                    $m.Value | Should -Match '--only-binary=:all:'
                }
            }
            $yl = Get-Content -LiteralPath (Join-Path $script:RepoRoot '.github/yamllint-requirements.txt') -Raw
            foreach ($pkg in 'yamllint', 'pathspec', 'pyyaml') {
                $yl | Should -Match "(?m)^$pkg==\d+(\.\d+)+ \\\s*\r?\n\s+--hash=sha256:[0-9a-f]{64}"
            }
        }

        It 'runs on pull requests, on main and on a schedule' {
            $script:Zizmor | Should -Match '(?m)^  pull_request:'
            $script:Zizmor | Should -Match '(?m)^  push:'
            $script:Zizmor | Should -Match '(?m)^  schedule:'
        }
    }

    Context 'Code Scanning and the OSS Scanner image' {

        It 'uploads the PSScriptAnalyzer SARIF on every run, so an alert closes once fixed' {
            # Uploads stopped whenever there were no Errors, so the warnings a
            # 2026-05-28 run uploaded under this category could never close.
            $ci = Get-Content -LiteralPath (Join-Path $script:WorkflowDir 'ci.yml') -Raw
            $ci | Should -Not -Match 'skipping SARIF upload'
            $ci | Should -Match "Out-File -LiteralPath ./psscriptanalyzer\.sarif"
            $ci | Should -Match 'category: psscriptanalyzer\b'
        }

        It 'pins the image by digest and installs every package by hash' {
            # Every Dockerfile in the tree, the scanner pins under .github/scanners
            # included: a tag alone can be re-pointed at other content after review.
            # -Force: .github and .oss-scanner are hidden folders on Linux and would be skipped.
            $dockerfiles = @(Get-ChildItem -LiteralPath $script:RepoRoot -Recurse -File -Force -Filter Dockerfile |
                Where-Object { $_.FullName -notmatch '[\\/](\.git|node_modules|output)[\\/]' })
            $dockerfiles.Count | Should -BeGreaterOrEqual 3
            foreach ($df in $dockerfiles) {
                foreach ($m in [regex]::Matches((Get-Content -LiteralPath $df.FullName -Raw), '(?m)^FROM\s+(?<ref>\S+)')) {
                    $m.Groups['ref'].Value | Should -Match '@sha256:[0-9a-f]{64}$' -Because $df.FullName
                }
            }
            $docker = Get-Content -LiteralPath (Join-Path $script:RepoRoot '.oss-scanner/Dockerfile') -Raw
            $docker | Should -Not -Match '\b(Install-Module|Install-PSResource)\b'
            $joined = $docker -replace '\\\r?\n\s*', ' '
            foreach ($m in [regex]::Matches($joined, 'pip3?\s+install\b[^\r\n]*')) {
                $m.Value | Should -Match '--require-hashes'
                $m.Value | Should -Match '--only-binary=:all:'
            }
            $req = Get-Content -LiteralPath (Join-Path $script:RepoRoot '.oss-scanner/requirements.txt') -Raw
            foreach ($pkg in 'openpyxl', 'et-xmlfile', 'yamllint', 'pathspec', 'pyyaml') {
                $req | Should -Match "(?m)^$pkg==\d+(\.\d+)+ \\\s*\r?\n\s+--hash=sha256:[0-9a-f]{64}"
            }
        }
    }

    Context 'OSV-Scanner (known vulnerabilities in pinned packages)' {

        BeforeAll {
            $script:Osv = Get-Content -LiteralPath (Join-Path $script:WorkflowDir 'osv-scanner.yml') -Raw
            $script:OsvPin = Get-Content -LiteralPath (Join-Path $script:RepoRoot '.github/scanners/osv/Dockerfile') -Raw
        }

        It 'runs the scanner image pinned by tag and digest in its one-line Dockerfile, which Dependabot tracks' {
            $script:OsvPin | Should -Match '(?m)^FROM ghcr\.io/google/osv-scanner:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}\s*$'
            $script:Osv | Should -Match ([regex]::Escape("awk '/^FROM /{print `$2}' .github/scanners/osv/Dockerfile"))
            $script:Osv | Should -Not -Match 'osv-scanner:(latest|v\d)' -Because 'the workflow runs the reference the pin file holds, never a tag of its own'
            $script:Dependabot | Should -Match 'package-ecosystem: "docker"\s+directory: "/\.github/scanners/osv"'
        }

        It 'scans every requirement file on a change to one and weekly with no change' {
            $script:Osv | Should -Match '(?m)^  schedule:'
            ([regex]::Matches($script:Osv, "- '\*\*/\*requirements\*\.txt'")).Count | Should -Be 2 -Because 'push and pull_request both name the requirement files'
            $script:Osv | Should -Match 'scan source --recursive'
        }

        It 'fails on any finding and on a scan that read nothing, and uploads the SARIF either way' {
            $script:Osv | Should -Match '"\$\{rc\}" -eq 1 \]; then[\s\S]*?exit 1'
            $script:Osv | Should -Match '"\$\{rc\}" -ne 0 \]; then[\s\S]*?exit 1' -Because 'exit 128 (no package found) proves nothing and must not pass'
            $script:Osv | Should -Not -Match '--exit-code 0'
            # Only the upload may be non-blocking (a refused upload must not decide the job); the scan step never.
            ($script:Osv -replace 'continue-on-error: true\s+uses: github/codeql-action/upload-sarif@', '') | Should -Not -Match 'continue-on-error'
            $script:Osv | Should -Match "if: always\(\) && steps\.scan\.outputs\.sarif == 'true'"
            $script:Osv | Should -Match 'category: osv-scanner\b'
        }

        It 'mounts the checkout read-only' {
            $script:Osv | Should -Match ([regex]::Escape('-v "${GITHUB_WORKSPACE}:${GITHUB_WORKSPACE}:ro"'))
        }

        It 'accepts a finding only with an expiry and a reason a reviewer can check' {
            # -Force: .github and .oss-scanner are hidden folders on Linux and would be skipped.
            $configs = @(Get-ChildItem -LiteralPath $script:RepoRoot -Recurse -File -Force -Filter 'osv-scanner.toml' |
                Where-Object { $_.FullName -notmatch '[\\/](\.git|node_modules|output)[\\/]' })
            foreach ($cfg in $configs) {
                $blocks = @((Get-Content -LiteralPath $cfg.FullName -Raw) -split '(?m)^\s*\[\[IgnoredVulns\]\]\s*$' | Select-Object -Skip 1)
                foreach ($b in $blocks) {
                    $b | Should -Match '(?m)^\s*id\s*=\s*"[^"]+"' -Because $cfg.FullName
                    $b | Should -Match '(?m)^\s*ignoreUntil\s*=\s*\d{4}-\d{2}-\d{2}' -Because "$($cfg.FullName): an accepted finding is reviewed again"
                    $b | Should -Match '(?m)^\s*reason\s*=\s*"[^"]{61,}"' -Because "$($cfg.FullName): the reason is written where the next reader finds it"
                }
            }
        }
    }

    Context 'Secret Scan' {

        It 'runs the TruffleHog scanner at the action''s own release, by digest' {
            # The action's commit pins only its wrapper script: it runs the image
            # ghcr.io/trufflesecurity/trufflehog:<version>, and version defaults to "latest".
            $scan = Get-Content -LiteralPath (Join-Path $script:WorkflowDir 'secret-scan.yml') -Raw
            $action = [regex]::Match($scan, 'uses: trufflesecurity/trufflehog@[0-9a-f]{40} # v(?<release>\d+\.\d+\.\d+)')
            $action.Success | Should -BeTrue
            $scanner = [regex]::Match($scan, '(?m)^ {10}version: (?<release>[^@\s]+)@sha256:[0-9a-f]{64}\s*$')
            $scanner.Success | Should -BeTrue -Because 'without a version and digest the action runs whatever image "latest" names that day'
            $scanner.Groups['release'].Value | Should -Be $action.Groups['release'].Value -Because 'Dependabot updates the action only: update version and digest with it'
        }
    }

    Context 'release package' {

        BeforeAll {
            # The package job in release.yml copies the SHIP_DIRS folders and the root
            # files whose extension SHIP_ROOT_EXTENSIONS names, and nothing else.
            # Start-TPMcpServer.ps1 shipped at the root while Mcp/, which it dot-sources,
            # did not, so the MCP server in a release archive exited with "could not
            # start". These tests read the allowlist from the workflow and every folder
            # a shipped root script reaches from its own folder.
            $release = Get-Content -LiteralPath (Join-Path $script:WorkflowDir 'release.yml') -Raw
            $script:ShipDirs = @([regex]::Match($release, "(?m)^\s+SHIP_DIRS:\s*'(?<v>[^']*)'").Groups['v'].Value -split ' ' | Where-Object { $_ })
            $script:ShipRootExt = @([regex]::Match($release, "(?m)^\s+SHIP_ROOT_EXTENSIONS:\s*'(?<v>[^']*)'").Groups['v'].Value -split ' ' | Where-Object { $_ })
            # Tracked files only: the package job runs on a clean checkout, and an
            # untracked output/ or scratch script on a workstation must not count.
            $tracked = @(git -C $script:RepoRoot -c core.quotepath=off ls-files)
            $script:TrackedTopDirs = @($tracked | Where-Object { $_.Contains('/') } | ForEach-Object { $_.Split('/')[0] } | Sort-Object -Unique)
            $script:ShippedRootScripts = @($tracked | Where-Object {
                $ext = [System.IO.Path]::GetExtension($_)
                -not $_.Contains('/') -and $ext -in '.ps1', '.psm1' -and $ext -in $script:ShipRootExt
            })

            function Get-TPRootFolderReference {
                <#  Static scan (nothing is run) of the folders each file reaches from its
                    own folder: Join-Path from $PSScriptRoot or a variable set from it,
                    with a child path that is a literal, a variable assigned literals, or
                    a foreach variable over a literal list (the psm1 $loadOrder); and a
                    "$PSScriptRoot/<folder>/..." string. A join or dot-source the scan
                    cannot trace is returned as Untraced, never skipped.  #>
                param([string] $Root, [string[]] $File)
                $tCommand = [System.Management.Automation.Language.CommandAst]
                $tCmdExpr = [System.Management.Automation.Language.CommandExpressionAst]
                $tPipe    = [System.Management.Automation.Language.PipelineAst]
                $tAssign  = [System.Management.Automation.Language.AssignmentStatementAst]
                $tVar     = [System.Management.Automation.Language.VariableExpressionAst]
                $tConst   = [System.Management.Automation.Language.StringConstantExpressionAst]
                $tExpand  = [System.Management.Automation.Language.ExpandableStringExpressionAst]
                $tParen   = [System.Management.Automation.Language.ParenExpressionAst]
                $tArrExpr = [System.Management.Automation.Language.ArrayExpressionAst]
                $tArrLit  = [System.Management.Automation.Language.ArrayLiteralAst]
                $tForeach = [System.Management.Automation.Language.ForEachStatementAst]
                $binder   = [System.Management.Automation.Language.StaticParameterBinder]
                $refs     = [System.Collections.Generic.List[object]]::new()
                $untraced = [System.Collections.Generic.List[object]]::new()

                function Get-TPVarName { param($V) $V.VariablePath.UserPath -replace '^(?i)(script|global|local|private):', '' }

                function Get-TPLiteral {
                    # The literal strings an expression can hold, or $null when it holds
                    # something only running the script would tell. Descending the tree
                    # ends on its own; only a variable hop can loop ($a = $b; $b = $a),
                    # so only hops are counted.
                    param($Expr, [int] $Hops = 0)
                    if ($null -eq $Expr -or $Hops -gt 5) { return $null }
                    if ($Expr -is $tConst) { return , @($Expr.Value) }
                    if ($Expr -is $tPipe) {
                        if ($Expr.PipelineElements.Count -ne 1) { return $null }
                        return Get-TPLiteral $Expr.PipelineElements[0] $Hops
                    }
                    if ($Expr -is $tCmdExpr) { return Get-TPLiteral $Expr.Expression $Hops }
                    if ($Expr -is $tParen) { return Get-TPLiteral $Expr.Pipeline $Hops }
                    # A nested relative join: Join-Path 'output' $user starts at 'output'.
                    if ($Expr -is $tCommand -and $Expr.GetCommandName() -eq 'Join-Path') {
                        $b = $binder::BindCommand($Expr, $true)
                        if (-not $b.BoundParameters.ContainsKey('Path')) { return $null }
                        return Get-TPLiteral $b.BoundParameters['Path'].Value $Hops
                    }
                    $next = $Hops
                    $parts = if ($Expr -is $tArrLit) { @($Expr.Elements) }
                             elseif ($Expr -is $tArrExpr) { @($Expr.SubExpression.Statements) }
                             elseif ($Expr -is $tVar) {
                                 $next = $Hops + 1
                                 $name = Get-TPVarName $Expr
                                 @($assigns.Where({ (Get-TPVarName $_.Left) -eq $name }).ForEach({ $_.Right })) +
                                 @($foreachs.Where({ (Get-TPVarName $_.Variable) -eq $name }).ForEach({ $_.Condition }))
                             }
                             else { $null }
                    if (@($parts).Count -eq 0) { return $null }
                    $out = [System.Collections.Generic.List[string]]::new()
                    foreach ($p in $parts) {
                        $v = Get-TPLiteral $p $next
                        if ($null -eq $v) { return $null }
                        foreach ($s in $v) { $out.Add($s) }
                    }
                    return , $out.ToArray()
                }

                foreach ($rel in $File) {
                    $tokens = $null; $errors = $null
                    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Root $rel), [ref]$tokens, [ref]$errors)
                    if (@($errors).Count -gt 0) { $untraced.Add([pscustomobject]@{ File = $rel; Line = 0; Text = 'does not parse' }); continue }
                    $all      = @($ast.FindAll({ $true }, $true))
                    $assigns  = @($all.Where({ $_ -is $tAssign -and $_.Left -is $tVar }))
                    $foreachs = @($all.Where({ $_ -is $tForeach }))
                    # The script's own folder: $PSScriptRoot, or a variable set from it
                    # ($scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { ... }).
                    $anchors = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                    [void]$anchors.Add('PSScriptRoot')
                    foreach ($a in $assigns) {
                        if ($a.Right.Extent.Text -match '^\$PSScriptRoot$|^if\s*\(\s*\$PSScriptRoot\s*\)\s*\{\s*\$PSScriptRoot\s*\}') { [void]$anchors.Add((Get-TPVarName $a.Left)) }
                    }
                    $anchored = [System.Collections.Generic.List[object]]::new()
                    foreach ($j in $all.Where({ $_ -is $tCommand -and $_.GetCommandName() -eq 'Join-Path' })) {
                        $b = $binder::BindCommand($j, $true)
                        if (-not $b.BoundParameters.ContainsKey('Path')) { continue }
                        $p = $b.BoundParameters['Path'].Value
                        if ($p -isnot $tVar -or -not $anchors.Contains((Get-TPVarName $p))) { continue }
                        $anchored.Add($j)
                        $child = if ($b.BoundParameters.ContainsKey('ChildPath')) { $b.BoundParameters['ChildPath'].Value } else { $null }
                        $values = Get-TPLiteral $child
                        if ($null -eq $values) { $untraced.Add([pscustomobject]@{ File = $rel; Line = $j.Extent.StartLineNumber; Text = $j.Extent.Text }); continue }
                        foreach ($v in $values) { $refs.Add([pscustomobject]@{ File = $rel; Line = $j.Extent.StartLineNumber; Folder = ($v -split '[\\/]')[0] }) }
                    }
                    foreach ($s in $all.Where({ $_ -is $tExpand })) {
                        $m = [regex]::Match($s.Value, '^\$\{?(?<v>[\w:]+)\}?[\\/](?<seg>[^\\/$]+)')
                        if ($m.Success -and $anchors.Contains(($m.Groups['v'].Value -replace '^(?i)(script|global|local|private):', ''))) {
                            $anchored.Add($s)
                            $refs.Add([pscustomobject]@{ File = $rel; Line = $s.Extent.StartLineNumber; Folder = $m.Groups['seg'].Value })
                        }
                    }
                    # Every dot-source must load from a path traced above, built in the
                    # statement itself or in an assignment to the variable it names.
                    foreach ($d in $all.Where({ $_ -is $tCommand -and $_.InvocationOperator -eq 'Dot' })) {
                        $target = $d.CommandElements[0]
                        $spans = @($target)
                        if ($target -is $tVar) {
                            $name = Get-TPVarName $target
                            $spans += @($assigns.Where({ (Get-TPVarName $_.Left) -eq $name }).ForEach({ $_.Right }))
                        }
                        $traced = @($anchored.Where({
                            $an = $_
                            @($spans.Where({ $an.Extent.StartOffset -ge $_.Extent.StartOffset -and $an.Extent.EndOffset -le $_.Extent.EndOffset })).Count -gt 0
                        })).Count -gt 0
                        if (-not $traced) { $untraced.Add([pscustomobject]@{ File = $rel; Line = $d.Extent.StartLineNumber; Text = $target.Extent.Text }) }
                    }
                }
                [pscustomobject]@{ References = $refs.ToArray(); Untraced = $untraced.ToArray() }
            }

            $script:Scan = Get-TPRootFolderReference -Root $script:RepoRoot -File $script:ShippedRootScripts
            # Each reference to a tracked folder the archive leaves out, mapped to the
            # tracked folder's own spelling (the archive is built on Linux).
            $script:Unshipped = @(foreach ($r in $script:Scan.References) {
                $dir = @($script:TrackedTopDirs | Where-Object { $_ -eq $r.Folder }) | Select-Object -First 1
                if ($dir -and $script:ShipDirs -cnotcontains $dir) {
                    [pscustomobject]@{ Key = '{0} -> {1}/' -f $r.File, $dir; Where = '{0}:{1} -> {2}/' -f $r.File, $r.Line, $dir }
                }
            })
            # Known gaps, each fixed in a change of its own, keyed '<script> -> <folder>/'
            # with the reason as the value. They report as Skipped with the reason; one
            # that is no longer found fails, so the fixing change removes its entry here.
            # Empty: the installer's .github/ read was fixed by moving the runtime pins
            # to tools/.
            $script:KnownShipGaps = @{}
        }

        It 'reads the allowlist from release.yml and the shipped root scripts from git' {
            $script:ShipDirs | Should -Contain 'Lib'
            $script:ShipRootExt | Should -Contain '.ps1'
            $script:ShippedRootScripts | Should -Contain 'TenantPosture.psm1'
            $script:ShippedRootScripts | Should -Contain 'Start-TPMcpServer.ps1'
        }

        It 'names only folders the repository has, since the package job skips a missing one without a word' {
            foreach ($d in $script:ShipDirs) {
                ($script:TrackedTopDirs -ccontains $d) | Should -BeTrue -Because "SHIP_DIRS names '$d', and no tracked file is under that exact name"
            }
        }

        It 'names no dot-folder, which the archive would leave out without a word' {
            # On the Linux runner a dot-folder is hidden. The copy loop would stage its
            # files, but Compress-Archive 1.2.5 leaves a hidden folder out of the zip,
            # while FILES.sha256 (built with -Force) would still list them. So '.github'
            # on the list would ship nothing and record that it had (checked with pwsh
            # 7.4.6 and Microsoft.PowerShell.Archive 1.2.5). A file a shipped script reads
            # belongs in a listed folder instead, as the runtime requirements files moved
            # from .github/ to tools/.
            @($script:ShipDirs | Where-Object { $_.StartsWith('.') }) | Should -BeNullOrEmpty
        }

        It 'traces every dot-source and folder join in a shipped root script' {
            # Dot-sources of a path taken from a directory listing, not a join. The
            # folder each lists is joined from the script's folder, so it is checked.
            $reviewed = @{
                'TenantPosture.psm1|$file.FullName'  = 'the *.ps1 files under each $loadOrder folder; the foreach over $loadOrder is traced'
                'Apply-TPBaseline.ps1|$s.FullName'   = 'the Apply-TP*.ps1 files under Join-Path $scriptDir ''Apply'', which is traced'
                'Install-TPPrerequisites.ps1|$helper' = 'each entry of $helperPaths, every one a Join-Path $scriptDir ''Lib'' <file>, which is traced'
            }
            $keys = @($script:Scan.Untraced | ForEach-Object { '{0}|{1}' -f $_.File, $_.Text })
            $open = @($script:Scan.Untraced | Where-Object { -not $reviewed.ContainsKey(('{0}|{1}' -f $_.File, $_.Text)) } |
                ForEach-Object { '{0}:{1} {2}' -f $_.File, $_.Line, $_.Text })
            $open | Should -BeNullOrEmpty -Because 'a path the scan cannot read could load a folder the release leaves out; build it with Join-Path from the script folder or review it here'
            @($reviewed.Keys | Where-Object { $_ -notin $keys }) | Should -BeNullOrEmpty -Because 'a reviewed entry nothing matches is stale'
        }

        It 'sees the folders the module loader and the MCP server load, so a broken scan cannot pass' {
            $folders = @($script:Scan.References | ForEach-Object Folder)
            foreach ($f in 'Lib', 'Collectors', 'Evaluators', 'Publishers', 'Email-IR', 'Mcp') {
                $folders | Should -Contain $f
            }
        }

        It 'ships every repository folder a shipped root script loads from' {
            $missing = @($script:Unshipped | Where-Object { -not $script:KnownShipGaps.ContainsKey($_.Key) } | ForEach-Object Where)
            $missing | Should -BeNullOrEmpty -Because 'the package job copies only the SHIP_DIRS folders, so a shipped script that loads from any other folder fails in the release archive'
        }

        It 'reports each known gap until it is fixed' {
            $found = @($script:Unshipped | ForEach-Object Key)
            $fixed = @($script:KnownShipGaps.Keys | Where-Object { $_ -notin $found })
            if ($fixed.Count -gt 0) { throw "No longer found: remove '$($fixed -join "', '")' from `$script:KnownShipGaps." }
            $open = @($script:KnownShipGaps.Keys | Sort-Object | ForEach-Object { '{0} ({1})' -f $_, $script:KnownShipGaps[$_] })
            if ($open.Count -gt 0) { Set-ItResult -Skipped -Because ('known gap, not fixed here: ' + ($open -join '; ')) }
        }
    }

    Context 'every workflow' {

        It '<Name>: suppresses a zizmor finding only with a stated reason' -ForEach $workflowCases {
            $text = Get-Content -LiteralPath $FullName -Raw
            foreach ($m in [regex]::Matches($text, '#\s*zizmor:\s*ignore\[[^\]]*\](?<rest>[^\r\n]*)')) {
                $m.Groups['rest'].Value.Trim().Length | Should -BeGreaterThan 10 -Because "'$($m.Value)' needs a reason after the audit name"
            }
        }

        It '<Name>: pins every action to a full commit SHA' -ForEach $workflowCases {
            $text = Get-Content -LiteralPath $FullName -Raw
            foreach ($m in [regex]::Matches($text, '(?m)^\s*(?:-\s*)?uses:\s*(?<ref>\S+)')) {
                $ref = $m.Groups['ref'].Value
                if ($ref.StartsWith('./')) { continue }
                $ref | Should -Match '@[0-9a-f]{40}$' -Because 'a tag or branch can be moved to other code after review'
            }
        }

        It '<Name>: names the exact release each pinned SHA is, not a moving major tag' -ForEach $workflowCases {
            # zizmor's online ref-version-mismatch audit caught "# v6" beside the
            # SHA of checkout v7.0.1; a major tag moves, so the comment must be
            # the full version the SHA was released as.
            $text = Get-Content -LiteralPath $FullName -Raw
            foreach ($m in [regex]::Matches($text, '(?m)^\s*(?:-\s*)?uses:\s*\S+@[0-9a-f]{40}(?<rest>[^\r\n]*)')) {
                $m.Groups['rest'].Value | Should -Match '\A\s+#\s+v\d+\.\d+\.\d+\s*\z' -Because "'$($m.Value.Trim())' needs '# vX.Y.Z'"
            }
        }

        It '<Name>: never leaves the checkout token on disk' -ForEach $workflowCases {
            $lines = Get-Content -LiteralPath $FullName
            for ($i = 0; $i -lt $lines.Count; $i++) {
                if ($lines[$i] -notmatch 'uses:\s*actions/checkout@') { continue }
                $window = ($lines[($i + 1)..([Math]::Min($i + 6, $lines.Count - 1))]) -join "`n"
                $window | Should -Match 'persist-credentials:\s*false' -Because "the checkout at line $($i + 1) must not persist the token"
            }
        }

        It '<Name>: declares a concurrency group' -ForEach $workflowCases {
            (Get-Content -LiteralPath $FullName -Raw) | Should -Match '(?m)^concurrency:'
        }

        It '<Name>: grants no write access at the workflow level' -ForEach $workflowCases {
            $text = Get-Content -LiteralPath $FullName -Raw
            $text | Should -Not -Match '(?m)^permissions:\s*(read-all|write-all)\s*$'
            $top = [regex]::Match($text, '(?ms)^permissions:\s*\r?\n(?<body>(?:^[ \t]+\S[^\r\n]*\r?\n)+)')
            if ($top.Success) { $top.Groups['body'].Value | Should -Not -Match ':\s*write\b' }
        }
    }
}
