#Requires -Version 7.0
#
# TP.ForcePushHook.Tests.ps1
# TenantPosture
#
# .claude/hooks/block-force-push-open-pr.py blocks a force-push to a branch that heads an
# open pull request. Its interface is a process: the Bash tool call as JSON on stdin, exit 2
# (block) or 0 (allow) out. It first shipped with four ways to fail open that only a review
# caught, so each case runs the real hook against a throwaway git repository with a fake
# `gh` first on PATH. The fake answers the open-PR search and logs the arguments it got.
# Needs python3 and git on PATH; reads and writes only the test's own temp directory.

Describe 'Force-push hook (.claude/hooks/block-force-push-open-pr.py)' {

    BeforeAll {
        $script:Hook = Join-Path (Split-Path -Parent $PSScriptRoot) '.claude/hooks/block-force-push-open-pr.py'
        $script:Python = (Get-Command python3 -ErrorAction Stop).Source
        $script:Git = (Get-Command git -ErrorAction Stop).Source

        $script:Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-hook-' + [guid]::NewGuid().ToString('N'))
        $script:Repo = Join-Path $script:Tmp 'repo'
        $script:FakeBin = Join-Path $script:Tmp 'bin'
        $script:NoGhBin = Join-Path $script:Tmp 'nogh'
        $script:GhLog = Join-Path $script:Tmp 'gh.log'
        New-Item -ItemType Directory -Path $script:Repo, $script:FakeBin, $script:NoGhBin -Force | Out-Null

        # Fake gh: FAKE_GH_MODE=fail exits 1, =hang sleeps; otherwise a search naming
        # head:<FAKE_GH_OPEN> returns PR 7 (any head: search does with FAKE_GH_PREFIX_HIT, as
        # GitHub's prefix match does), and pulls/7 reports FAKE_GH_OPEN as its head branch, in
        # FAKE_GH_HEAD_REPO (default acme/widgets; none: a deleted fork). A repos/<r> lookup prints
        # FAKE_GH_PARENT as the fork's parent (empty: not a fork).
        $gh = Join-Path $script:FakeBin 'gh'
        Set-Content -LiteralPath $gh -Value @'
#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_GH_LOG"
case "$FAKE_GH_MODE" in
  fail) echo 'HTTP 401' >&2; exit 1 ;;
  hang) sleep 30; exit 0 ;;
esac
case "$*" in
  *"/pulls/"*)
    repo="${FAKE_GH_HEAD_REPO:-acme/widgets}"; [ "$repo" = none ] && repo=''
    printf '%s %s\n' "$repo" "$FAKE_GH_OPEN"; exit 0 ;;
  *"api repos/"*|*"api --hostname github.com repos/"*) printf '%s\n' "$FAKE_GH_PARENT"; exit 0 ;;
esac
case "$*" in
  *"head:$FAKE_GH_OPEN "*|*"head:$FAKE_GH_OPEN") echo 7 ;;
  *"head:"*) [ -n "$FAKE_GH_PREFIX_HIT" ] && echo 7 ;;
esac
exit 0
'@
        & chmod +x $gh
        # A PATH with git and python but no gh at all.
        & ln -s $script:Git (Join-Path $script:NoGhBin 'git')
        & ln -s $script:Python (Join-Path $script:NoGhBin 'python3')

        & $script:Git -C $script:Repo init -q -b feature
        & $script:Git -C $script:Repo -c user.email=t@example.invalid -c user.name=t commit -q --allow-empty -m init
        & $script:Git -C $script:Repo remote add origin 'https://github.com/acme/widgets.git'
        & $script:Git -C $script:Repo remote add fork 'git@github.com:someone/widgets-fork.git'

        # Runs the hook on one Bash command; returns the exit code and what gh was asked. Every
        # variable the hook or the fake gh reads is set here and put back afterward, so no test
        # depends on what an earlier test or the caller's shell left in the environment.
        function script:Invoke-Hook {
            param(
                [string]$Command,
                [string]$OpenBranch = '',
                [string]$Mode = '',
                [string]$Parent = '',
                [string]$PrefixHit = '',
                [string]$HeadRepo = '',
                [string]$Timeout = '',
                [string]$Path = "$($script:FakeBin):$([System.IO.Path]::GetDirectoryName($script:Git)):$([System.IO.Path]::GetDirectoryName($script:Python))",
                [string]$Cwd = $script:Repo
            )
            Remove-Item -LiteralPath $script:GhLog -ErrorAction SilentlyContinue
            $json = @{ tool_name = 'Bash'; tool_input = @{ command = $Command } } | ConvertTo-Json -Compress
            $set = [ordered]@{
                PATH = $Path; FAKE_GH_OPEN = $OpenBranch; FAKE_GH_MODE = $Mode; FAKE_GH_LOG = $script:GhLog
                FAKE_GH_PARENT = $Parent; FAKE_GH_PREFIX_HIT = $PrefixHit; FAKE_GH_HEAD_REPO = $HeadRepo; TP_HOOK_TIMEOUT = $Timeout
            }
            $saved = @{}
            foreach ($k in $set.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k) }
            try {
                # An empty value unsets the variable, which is how the fake gh reads "not set".
                foreach ($k in $set.Keys) { [Environment]::SetEnvironmentVariable($k, $(if ($set[$k]) { $set[$k] } else { $null })) }
                Push-Location -LiteralPath $Cwd
                $stderr = $json | & $script:Python $script:Hook 2>&1 | Out-String
                $code = $LASTEXITCODE
            } finally {
                Pop-Location
                foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
            }
            $calls = @()
            if (Test-Path -LiteralPath $script:GhLog) { $calls = @(Get-Content -LiteralPath $script:GhLog) }
            [pscustomobject]@{ ExitCode = $code; Stderr = $stderr; GhCalls = $calls }
        }
    }

    AfterAll {
        if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force }
    }

    Context 'Decision table' {
        It 'blocks a force-push to a branch that heads an open pull request' {
            $r = Invoke-Hook -Command 'git push --force origin feature' -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'open pull request'
        }

        It 'blocks <Command> when the branch has an open pull request' -ForEach @(
            @{ Command = 'git push -f origin feature' }
            @{ Command = 'git push --force-with-lease origin feature' }
            @{ Command = 'git push --force-with-lease=feature:abc123 origin feature' }
            @{ Command = 'git push --force-if-includes origin feature' }
            @{ Command = 'git push origin +feature' }
            @{ Command = 'git push -uf origin feature' }
            @{ Command = 'git add . && git commit -m x && git push --force origin feature' }
            @{ Command = 'git -c core.x=y push --force origin feature' }
        ) {
            (Invoke-Hook -Command $Command -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'blocks a force-push inside <Shape>' -ForEach @(
            @{ Shape = 'a subshell'; Command = '(git push --force origin feature)' }
            @{ Shape = 'a pipeline'; Command = 'git status --short | git push --force origin feature' }
            @{ Shape = 'a background job'; Command = 'git status & git push --force origin feature' }
        ) {
            (Invoke-Hook -Command $Command -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'allows an unparsable commit message that only mentions a push' {
            # An apostrophe in a heredoc leaves the quotes unbalanced; the hook once blocked this.
            $r = Invoke-Hook -Command "git commit -F - <<'EOF'`nthe fork's push target`nEOF`ngit push origin feature" -OpenBranch 'feature'
            $r.ExitCode | Should -Be 0
        }

        It 'blocks an unparsable command that holds a forced git push' {
            $r = Invoke-Hook -Command "echo it's && git push --force origin feature" -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'could not be parsed'
        }

        It 'allows a force-push to a branch with no open pull request' {
            $r = Invoke-Hook -Command 'git push --force origin feature' -OpenBranch 'other'
            $r.ExitCode | Should -Be 0
            @($r.GhCalls -match 'search/issues').Count | Should -Be 1
        }

        It 'allows <Command> without asking gh' -ForEach @(
            @{ Command = 'git push origin feature' }
            @{ Command = 'git push -u origin feature' }
            @{ Command = 'git fetch --force origin' }
            @{ Command = 'git status' }
            @{ Command = 'ls -f' }
        ) {
            $r = Invoke-Hook -Command $Command -OpenBranch 'feature'
            $r.ExitCode | Should -Be 0
            $r.GhCalls.Count | Should -Be 0
        }
    }

    Context 'Fails closed when the open-PR lookup cannot be made' {
        It 'blocks when gh is not installed' {
            $r = Invoke-Hook -Command 'git push --force origin feature' -Path $script:NoGhBin
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'could not run'
        }

        It 'blocks when gh exits nonzero' {
            $r = Invoke-Hook -Command 'git push --force origin feature' -Mode 'fail'
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'could not (check|read)'
        }

        It 'blocks when gh hangs past the lookup timeout' {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $r = Invoke-Hook -Command 'git push --force origin feature' -Mode 'hang' -Timeout '1'
            $sw.Stop()
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'could not run'
            $sw.Elapsed.TotalSeconds | Should -BeLessThan 15
        }

        It 'blocks when the remote is not a GitHub repository' {
            $r = Invoke-Hook -Command 'git push --force https://gitlab.example.invalid/a/b.git feature'
            $r.ExitCode | Should -Be 2
            $r.GhCalls.Count | Should -Be 0
        }
    }

    Context 'Resolves which branches and repository the push writes to' {
        It 'blocks <Flag> without looking anything up' -ForEach @(
            @{ Flag = '--all' }, @{ Flag = '--mirror' }, @{ Flag = '--branches' }
        ) {
            $r = Invoke-Hook -Command "git push --force $Flag origin"
            $r.ExitCode | Should -Be 2
            $r.GhCalls.Count | Should -Be 0
        }

        It 'resolves <Refspec> to the current branch' -ForEach @(
            @{ Refspec = 'HEAD' }, @{ Refspec = '@' }, @{ Refspec = '+HEAD' }, @{ Refspec = 'HEAD:refs/heads/feature' }
        ) {
            $r = Invoke-Hook -Command "git push --force origin $Refspec" -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
            ($r.GhCalls -join "`n") | Should -Match 'head:feature '
        }

        It 'uses the current branch when no refspec is given' {
            $r = Invoke-Hook -Command 'git push --force' -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
            ($r.GhCalls -join "`n") | Should -Match 'repo:acme/widgets .*head:feature '
        }

        It 'checks the destination of src:dst, not the source' {
            $r = Invoke-Hook -Command 'git push --force origin feature:refs/heads/release' -OpenBranch 'release'
            $r.ExitCode | Should -Be 2
            ($r.GhCalls -join "`n") | Should -Match 'head:release '
        }

        It 'checks every branch named in one push' {
            $r = Invoke-Hook -Command 'git push --force origin one two' -OpenBranch 'two'
            $r.ExitCode | Should -Be 2
            @($r.GhCalls -match 'search/issues').Count | Should -Be 2
        }

        It 'blocks when HEAD is detached and the destination is the current branch' {
            $sha = (& $script:Git -C $script:Repo rev-parse HEAD).Trim()
            & $script:Git -C $script:Repo checkout -q --detach $sha
            try {
                $r = Invoke-Hook -Command 'git push --force origin HEAD'
            } finally {
                & $script:Git -C $script:Repo checkout -q feature
            }
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'detached'
            @($r.GhCalls -match 'search/issues').Count | Should -Be 0
        }

        It 'checks the configured push destination when no refspec is given (push.default=upstream)' {
            & $script:Git -C $script:Repo checkout -q -b local
            & $script:Git -C $script:Repo config branch.local.remote origin
            & $script:Git -C $script:Repo config branch.local.merge refs/heads/pr-branch
            & $script:Git -C $script:Repo config push.default upstream
            try {
                $r = Invoke-Hook -Command 'git push --force origin' -OpenBranch 'pr-branch'
            } finally {
                & $script:Git -C $script:Repo config --unset push.default
                & $script:Git -C $script:Repo checkout -q feature
            }
            $r.ExitCode | Should -Be 2
            ($r.GhCalls -join "`n") | Should -Match 'head:pr-branch '
        }

        It 'also checks the parent repository of a fork' {
            # The fake gh reports widgets-fork's parent as acme/widgets, where the PR is open.
            $r = Invoke-Hook -Command 'git push --force fork feature' -Parent 'acme/widgets'
            ($r.GhCalls -join "`n") | Should -Match 'repo:acme/widgets '
        }

        It 'looks up the repository of the named remote' {
            $r = Invoke-Hook -Command 'git push --force fork feature'
            ($r.GhCalls -join "`n") | Should -Match 'repo:someone/widgets-fork '
        }

        It 'looks up the repository of a remote given as a URL' {
            $r = Invoke-Hook -Command 'git push --force https://github.com/other/thing.git feature'
            ($r.GhCalls -join "`n") | Should -Match 'repo:other/thing '
        }

        It 'resolves the remote and branch in the -C directory, not the working directory' {
            $r = Invoke-Hook -Command "git -C '$($script:Repo)' push --force" -OpenBranch 'feature' -Cwd $script:Tmp
            $r.ExitCode | Should -Be 2
            ($r.GhCalls -join "`n") | Should -Match 'repo:acme/widgets .*head:feature '
        }

        It 'resolves the push in the directory an earlier cd moved to' {
            $r = Invoke-Hook -Command "cd '$($script:Repo)' && git push --force origin feature" -OpenBranch 'feature' -Cwd $script:Tmp
            $r.ExitCode | Should -Be 2
            ($r.GhCalls -join "`n") | Should -Match 'repo:acme/widgets .*head:feature '
        }

        It 'blocks when an earlier cd cannot be followed (<Cd>)' -ForEach @(
            @{ Cd = 'cd -' }, @{ Cd = 'cd $OTHER' }, @{ Cd = 'popd' }
        ) {
            $r = Invoke-Hook -Command "$Cd && git push --force origin feature"
            $r.ExitCode | Should -Be 2
            @($r.GhCalls -match 'search/issues').Count | Should -Be 0
        }

        It 'resolves the push in the original directory after a subshell cd' {
            $r = Invoke-Hook -Command "(cd '$($script:Tmp)' && git status); git push --force origin feature" -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
            ($r.GhCalls -join "`n") | Should -Match 'repo:acme/widgets .*head:feature '
        }

        It 'keeps a # inside an unquoted branch name' {
            $r = Invoke-Hook -Command 'git push --force origin feature#fix' -OpenBranch 'feature#fix'
            $r.ExitCode | Should -Be 2
        }

        It 'blocks the matching refspec (<Spec>) without looking anything up' -ForEach @(
            @{ Spec = ':' }, @{ Spec = '+:' }
        ) {
            $r = Invoke-Hook -Command "git push --force origin $Spec" -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
            @($r.GhCalls -match 'search/issues').Count | Should -Be 0
        }

        It 'allows a branch whose name only starts the same as an open PR head' {
            $r = Invoke-Hook -Command 'git push --force origin change' -OpenBranch 'change-docs' -PrefixHit '1'
            $r.ExitCode | Should -Be 0
            @($r.GhCalls -match 'pulls/7').Count | Should -Be 1
        }

        It 'blocks git push --mirror, which force-updates without a force flag' {
            $r = Invoke-Hook -Command 'git push --mirror origin' -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
            @($r.GhCalls -match 'search/issues').Count | Should -Be 0
        }

        It 'checks the remote the current branch tracks when no remote is named' {
            & $script:Git -C $script:Repo config branch.feature.remote fork
            try {
                $r = Invoke-Hook -Command 'git push --force' -OpenBranch 'feature' -HeadRepo 'someone/widgets-fork'
            } finally {
                & $script:Git -C $script:Repo config --unset branch.feature.remote
            }
            $r.ExitCode | Should -Be 2
            ($r.GhCalls -join "`n") | Should -Match 'repo:someone/widgets-fork '
        }

        It 'reads every page of the open-PR search' {
            $r = Invoke-Hook -Command 'git push --force origin feature'
            @($r.GhCalls -match 'search/issues' -match '--paginate').Count | Should -Be 1
        }

        It 'allows a push when the open PR with that branch name comes from another fork' {
            $r = Invoke-Hook -Command 'git push --force origin feature' -OpenBranch 'feature' -HeadRepo 'bob/widgets'
            $r.ExitCode | Should -Be 0
        }

        It 'blocks when the open PR head fork was deleted' {
            $r = Invoke-Hook -Command 'git push --force origin feature' -OpenBranch 'feature' -HeadRepo 'none'
            $r.ExitCode | Should -Be 2
        }

        It 'blocks a wildcard refspec, which can push many branches' {
            $r = Invoke-Hook -Command 'git push --force origin refs/heads/*:refs/heads/*'
            $r.ExitCode | Should -Be 2
            @($r.GhCalls -match 'search/issues').Count | Should -Be 0
        }

        It 'blocks a shell variable as the destination branch' {
            $r = Invoke-Hook -Command 'branch=feature; git push --force origin "$branch"'
            $r.ExitCode | Should -Be 2
            @($r.GhCalls -match 'search/issues').Count | Should -Be 0
        }

        It 'blocks an inline -c that changes the push URL' {
            $r = Invoke-Hook -Command 'git -c remote.origin.pushurl=https://github.com/other/repo.git push --force origin feature'
            $r.ExitCode | Should -Be 2
            @($r.GhCalls -match 'search/issues').Count | Should -Be 0
        }

        It 'blocks a force flag on a continued line' {
            $r = Invoke-Hook -Command "git push origin feature \`n  --force" -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
        }

        It 'blocks git run by its full path' {
            $r = Invoke-Hook -Command '/usr/bin/git push --force origin feature' -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
        }

        It 'blocks a forced push it cannot parse: <Command>' -TestCases @(
            @{ Command = 'git push >/dev/null --force origin feature' }
            @{ Command = "bash -c 'git push --force origin feature'" }
            @{ Command = "eval 'git push -f origin feature'" }
        ) {
            param($Command)
            (Invoke-Hook -Command $Command -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'treats a configured + push refspec as forced' {
            & $script:Git -C $script:Repo config remote.origin.push '+refs/heads/feature:refs/heads/feature'
            try {
                $r = Invoke-Hook -Command 'git push origin' -OpenBranch 'feature'
            } finally {
                & $script:Git -C $script:Repo config --unset remote.origin.push
            }
            $r.ExitCode | Should -Be 2
        }

        It 'blocks a nested push beside a parsed one' {
            $r = Invoke-Hook -Command "git push --force origin scratch; bash -c 'git push --force origin feature'" -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
        }

        It 'blocks a forced push with --repo' {
            (Invoke-Hook -Command 'git push --force --repo=upstream' -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'blocks a push to a remote configured as a mirror' {
            & $script:Git -C $script:Repo config remote.origin.mirror true
            try {
                $r = Invoke-Hook -Command 'git push origin'
            } finally {
                & $script:Git -C $script:Repo config --unset remote.origin.mirror
            }
            $r.ExitCode | Should -Be 2
        }

        It 'allows an unforced push with a redirection' {
            (Invoke-Hook -Command 'git push origin feature 2>&1' -OpenBranch 'feature').ExitCode | Should -Be 0
        }

        It 'blocks a forced push with --git-dir' {
            (Invoke-Hook -Command 'git --git-dir=/other/.git push --force origin feature' -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'does not carry a cd inside a pipeline over to a later push' {
            (Invoke-Hook -Command 'cd /tmp | cat; git push --force origin feature' -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'blocks a force flag split by a line continuation' {
            (Invoke-Hook -Command "git push --fo\`nrce origin feature" -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'blocks an option whose next word could be read as a refspec' {
            (Invoke-Hook -Command 'git push --force origin --recurse-submodules no' -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'allows an option written with =value' {
            (Invoke-Hook -Command 'git push --force origin --recurse-submodules=no feature' -OpenBranch 'other').ExitCode | Should -Be 0
        }

        It 'blocks an inline -c that makes an unforced push a mirror' {
            (Invoke-Hook -Command 'git -c remote.origin.mirror=true push origin').ExitCode | Should -Be 2
        }

        It 'blocks a shell comment among the arguments' {
            (Invoke-Hook -Command 'git push --force origin #note' -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'blocks a source-only refspec when the remote maps push refspecs' {
            & $script:Git -C $script:Repo config remote.origin.push 'refs/heads/local:refs/heads/feature'
            try {
                $r = Invoke-Hook -Command 'git push --force origin local' -OpenBranch 'feature'
            } finally {
                & $script:Git -C $script:Repo config --unset remote.origin.push
            }
            $r.ExitCode | Should -Be 2
        }

        It 'reads a descriptor redirection as part of the redirection' {
            (Invoke-Hook -Command 'git push --force origin 2>/dev/null' -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'allows a forced push with a descriptor redirection to a branch with no open PR' {
            (Invoke-Hook -Command 'git push --force origin feature 2>/dev/null' -OpenBranch 'other').ExitCode | Should -Be 0
        }

        It 'does not carry a cd that may not run over to a later push' {
            (Invoke-Hook -Command 'false && cd /tmp; git push --force origin feature' -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'blocks a push to a mirror remote set with a git true value other than true' {
            & $script:Git -C $script:Repo config remote.origin.mirror 1
            try {
                $r = Invoke-Hook -Command 'git push origin'
            } finally {
                & $script:Git -C $script:Repo config --unset remote.origin.mirror
            }
            $r.ExitCode | Should -Be 2
        }

        It 'checks a configured mirror behind a push option value' {
            & $script:Git -C $script:Repo config remote.origin.mirror true
            try {
                $r = Invoke-Hook -Command 'git push origin --recurse-submodules no'
            } finally {
                & $script:Git -C $script:Repo config --unset remote.origin.mirror
            }
            $r.ExitCode | Should -Be 2
        }

        It 'blocks a --config-env that changes remote configuration' {
            (Invoke-Hook -Command 'git --config-env=remote.origin.mirror=TEST_MIRROR push origin').ExitCode | Should -Be 2
        }

        It 'checks the current branch behind a descriptor duplication' {
            (Invoke-Hook -Command 'git push --force origin 2>&1' -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'blocks an implicit push after a branch switch in the same command' {
            (Invoke-Hook -Command 'git switch other && git push --force origin' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks a URL that configuration rewrites' {
            & $script:Git -C $script:Repo config url.https://github.com/example/protected.git.insteadOf https://github.com/example/clean.git
            try {
                $r = Invoke-Hook -Command 'git push --force https://github.com/example/clean.git feature' -OpenBranch 'other'
            } finally {
                & $script:Git -C $script:Repo config --remove-section url.https://github.com/example/protected.git
            }
            $r.ExitCode | Should -Be 2
        }

        It 'blocks an implicit push after a branch rename in the same command' {
            (Invoke-Hook -Command 'git branch -m other; git push --force origin' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks a GIT_DIR assignment that selects another repository' {
            (Invoke-Hook -Command 'GIT_DIR=/elsewhere/.git git push --force origin feature' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks a forced push after git remote set-url in the same command' {
            (Invoke-Hook -Command 'git remote set-url origin /elsewhere.git; git push --force origin feature' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'resolves a heads/ short name to the branch it pushes' {
            (Invoke-Hook -Command 'git push --force origin heads/feature' -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'treats an abbreviated --mirror as --mirror' {
            (Invoke-Hook -Command 'git push --mir origin' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'checks a branch literally named heads/<name>' {
            (Invoke-Hook -Command 'git push --force origin heads/protected' -OpenBranch 'heads/protected').ExitCode | Should -Be 2
        }

        It 'blocks an unforced push after a git config change in the same command' {
            (Invoke-Hook -Command 'git config remote.origin.mirror true; git push origin' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks a forced push after an exported GIT_DIR' {
            (Invoke-Hook -Command 'export GIT_DIR=/other/.git; git push --force origin feature' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks a forced push with a brace expansion' {
            (Invoke-Hook -Command 'git push --force origin {scratch,feature}' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks a plain push from an unresolved repository' {
            (Invoke-Hook -Command 'GIT_DIR=/other/.git git push origin' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks a mirror push inside bash -c' {
            (Invoke-Hook -Command "bash -c 'git push --mirror origin'" -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks a push after an earlier push -u in the same command' {
            (Invoke-Hook -Command 'git push -u origin local:feature; git push --force origin' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks a forced push with a pathname pattern' {
            (Invoke-Hook -Command 'git push --force origin feat?re' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks a forced push after a cd inside an if block' {
            (Invoke-Hook -Command 'if true; then cd /elsewhere; fi; git push --force origin feature' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'checks the push URL when it differs from the fetch URL' {
            & $script:Git -C $script:Repo remote set-url --push origin https://github.com/acme/push-target.git
            try {
                $r = Invoke-Hook -Command 'git push --force origin feature'
            } finally {
                & $script:Git -C $script:Repo config --unset-all remote.origin.pushurl
            }
            ($r.GhCalls -join "`n") | Should -Match 'repo:acme/push-target '
            ($r.GhCalls -join "`n") | Should -Not -Match 'repo:acme/widgets is:'
        }
    }

    Context 'Runs each case in a known environment' {
        It 'puts back a variable the caller had set' {
            $env:FAKE_GH_PARENT = 'sentinel'
            try {
                $r = Invoke-Hook -Command 'git push --force fork feature' -Parent 'acme/widgets'
                ($r.GhCalls -join "`n") | Should -Match 'repo:acme/widgets '
                $env:FAKE_GH_PARENT | Should -Be 'sentinel'
            } finally {
                $env:FAKE_GH_PARENT = $null
            }
        }

        It 'does not let a variable the caller left set reach the hook' {
            $env:FAKE_GH_HEAD_REPO = 'bob/widgets'
            try {
                # Leaked, bob/widgets would read as another fork's PR and allow the push.
                (Invoke-Hook -Command 'git push --force origin feature' -OpenBranch 'feature').ExitCode | Should -Be 2
            } finally {
                $env:FAKE_GH_HEAD_REPO = $null
            }
        }
    }

    Context 'Follows git aliases, wrapper directory options and branch deletion' {
        It 'resolves an alias for a forced push and blocks it' {
            & $script:Git -C $script:Repo config alias.fp 'push --force'
            try {
                $r = Invoke-Hook -Command 'git fp origin feature' -OpenBranch 'feature'
            } finally {
                & $script:Git -C $script:Repo config --unset alias.fp
            }
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'open pull request'
        }

        It 'checks the branch an aliased forced push writes to' {
            & $script:Git -C $script:Repo config alias.fp 'push --force'
            try {
                $r = Invoke-Hook -Command 'git fp origin feature' -OpenBranch 'other'
            } finally {
                & $script:Git -C $script:Repo config --unset alias.fp
            }
            $r.ExitCode | Should -Be 0
            ($r.GhCalls -join "`n") | Should -Match 'head:feature '
        }

        It 'reads a force flag given after an alias for push' {
            & $script:Git -C $script:Repo config alias.p 'push'
            try {
                (Invoke-Hook -Command 'git p --force origin feature' -OpenBranch 'feature').ExitCode | Should -Be 2
            } finally {
                & $script:Git -C $script:Repo config --unset alias.p
            }
        }

        It 'blocks a shell alias that pushes' {
            & $script:Git -C $script:Repo config alias.fp '!git push --force origin feature'
            try {
                $r = Invoke-Hook -Command 'git fp' -OpenBranch 'other'
            } finally {
                & $script:Git -C $script:Repo config --unset alias.fp
            }
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'shell'
        }

        It 'blocks an alias defined inline with -c' {
            (Invoke-Hook -Command 'git -c "alias.fp=push --force" fp origin feature' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks an alias defined earlier in the same command' {
            (Invoke-Hook -Command 'git config alias.zz "push --force"; git zz origin feature' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'blocks when the git configuration cannot be read to resolve an alias' {
            $bad = Join-Path $script:Tmp 'broken.gitconfig'
            Set-Content -LiteralPath $bad -Value '[bad' -Encoding utf8
            $old = $env:GIT_CONFIG_GLOBAL
            $env:GIT_CONFIG_GLOBAL = $bad
            try {
                $r = Invoke-Hook -Command 'git fp origin feature' -OpenBranch 'other'
            } finally {
                $env:GIT_CONFIG_GLOBAL = $old
            }
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'alias'
        }

        It 'blocks an unknown command when help.autocorrect may run another one' {
            & $script:Git -C $script:Repo config help.autocorrect immediate
            try {
                (Invoke-Hook -Command 'git pussh --force origin feature' -OpenBranch 'other').ExitCode | Should -Be 2
            } finally {
                & $script:Git -C $script:Repo config --unset help.autocorrect
            }
        }

        It 'allows an alias for a command that is not a push, with no lookups' {
            & $script:Git -C $script:Repo config alias.st 'status'
            try {
                $r = Invoke-Hook -Command 'git st' -OpenBranch 'feature'
            } finally {
                & $script:Git -C $script:Repo config --unset alias.st
            }
            $r.ExitCode | Should -Be 0
            $r.GhCalls | Should -BeNullOrEmpty
        }

        It 'blocks a forced push run through <Wrapper>, which moves the repository' -ForEach @(
            @{ Wrapper = 'env -C /elsewhere' }
            @{ Wrapper = 'env --chdir=/elsewhere' }
            @{ Wrapper = 'env --chdir /elsewhere' }
            @{ Wrapper = 'sudo -D /elsewhere' }
            @{ Wrapper = 'sudo --chdir=/elsewhere' }
            @{ Wrapper = 'chroot /elsewhere' }
        ) {
            $r = Invoke-Hook -Command "$Wrapper git push --force origin feature" -OpenBranch 'other'
            $r.ExitCode | Should -Be 2
            @($r.GhCalls | Where-Object { $_ -match 'search/issues' }).Count | Should -Be 0 -Because 'the open-PR check in the wrong repository proves nothing'
        }

        It 'blocks a plain push run through env -C, whose configured mirror cannot be read' {
            (Invoke-Hook -Command 'env -C /elsewhere git push origin' -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'still checks a forced push run through env with only a variable' {
            $r = Invoke-Hook -Command 'env FOO=bar git push --force origin feature' -OpenBranch 'other'
            $r.ExitCode | Should -Be 0
            @($r.GhCalls | Where-Object { $_ -match 'search/issues' }).Count | Should -Be 1
        }

        # Spec, not Args: $Args is an automatic variable and would hide the -ForEach value.
        It 'blocks git push <Spec> when the branch heads an open pull request' -ForEach @(
            @{ Spec = 'origin --delete feature' }
            @{ Spec = 'origin -d feature' }
            @{ Spec = 'origin :feature' }
            @{ Spec = 'origin +:feature' }
            @{ Spec = '--delete origin feature' }
            @{ Spec = 'origin :refs/heads/feature' }
            @{ Spec = 'origin --del feature' }
        ) {
            $r = Invoke-Hook -Command "git push $Spec" -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'open pull request'
        }

        It 'allows deleting a branch that heads no open pull request' {
            $r = Invoke-Hook -Command 'git push origin --delete scratch' -OpenBranch 'feature'
            $r.ExitCode | Should -Be 0
            ($r.GhCalls -join "`n") | Should -Match 'head:scratch '
        }

        It 'blocks a deletion inside bash -c' {
            (Invoke-Hook -Command "bash -c 'git push origin --delete feature'" -OpenBranch 'feature').ExitCode | Should -Be 2
        }

        It 'blocks --prune, which deletes branches it does not name' {
            $r = Invoke-Hook -Command 'git push --prune origin feature' -OpenBranch 'other'
            $r.ExitCode | Should -Be 2
            @($r.GhCalls | Where-Object { $_ -match 'search/issues' }).Count | Should -Be 0
        }

        It 'allows a later local branch deletion after an unforced push' {
            (Invoke-Hook -Command 'git push origin feature && git branch -d scratch' -OpenBranch 'feature').ExitCode | Should -Be 0
        }
    }

    # Blackvectra/TenantPosture#303: five ways the hook could still pass a push that git forces or
    # sends somewhere else. Cases 1 and 3 were closed in #315; they are pinned here by number too.
    Context 'Closes the bypasses listed in #303' {
        It 'case 1: blocks a git alias for a forced push' {
            & $script:Git -C $script:Repo config alias.fp 'push --force'
            try {
                $r = Invoke-Hook -Command 'git fp origin feature' -OpenBranch 'feature'
            } finally {
                & $script:Git -C $script:Repo config --unset alias.fp
            }
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'open pull request'
        }

        It 'case 2: blocks an inline <Key>, whose file can configure a mirror or forced refspec' -ForEach @(
            @{ Key = 'include.path'; Command = 'git -c include.path=/tmp/mirror.cfg push origin' }
            @{ Key = 'include.path before a refspec'; Command = 'git -c include.path=/tmp/mirror.cfg push origin feature' }
            @{ Key = 'includeIf'; Command = 'git -c includeIf.gitdir:/.path=/tmp/mirror.cfg push origin' }
            @{ Key = 'INCLUDE.PATH'; Command = 'git -c INCLUDE.PATH=/tmp/mirror.cfg push origin' }
            @{ Key = '--config-env=include.path'; Command = 'git --config-env=include.path=TEST_CFG push origin' }
            @{ Key = 'include.path before a possible alias'; Command = 'git -c include.path=/tmp/alias.cfg fp origin feature' }
        ) {
            $r = Invoke-Hook -Command $Command -OpenBranch 'other'
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'include'
            @($r.GhCalls | Where-Object { $_ -match 'search/issues' }).Count | Should -Be 0
        }

        It 'case 2: still allows an unforced push with an inline -c that is not an include' {
            $r = Invoke-Hook -Command 'git -c core.quotepath=off push origin feature' -OpenBranch 'feature'
            $r.ExitCode | Should -Be 0
            $r.GhCalls.Count | Should -Be 0
        }

        It 'case 3: blocks a nested push that inherits a configured <Kind>' -ForEach @(
            @{ Kind = 'mirror'; Key = 'remote.origin.mirror'; Value = 'true' }
            @{ Kind = '+ push refspec'; Key = 'remote.origin.push'; Value = '+refs/heads/feature:refs/heads/feature' }
        ) {
            & $script:Git -C $script:Repo config $Key $Value
            try {
                $r = Invoke-Hook -Command "bash -c 'git push origin'" -OpenBranch 'other'
            } finally {
                & $script:Git -C $script:Repo config --unset $Key
            }
            $r.ExitCode | Should -Be 2
        }

        It 'case 3: blocks a nested push that may run in another repository' {
            (Invoke-Hook -Command "bash -c 'cd /elsewhere && git push origin'" -OpenBranch 'other').ExitCode | Should -Be 2
        }

        It 'case 3: allows <Shape> when no remote is configured to force' -ForEach @(
            @{ Shape = 'a nested unforced push'; Command = "bash -c 'git push origin feature'" }
            @{ Shape = 'a commit message that mentions git push'; Command = 'git commit -m "make git push quieter"' }
        ) {
            (Invoke-Hook -Command $Command -OpenBranch 'feature').ExitCode | Should -Be 0
        }

        It 'case 4: does not move to a directory named by a cd inside a heredoc body' {
            # The body is text for cat; bash never runs the cd, so the push runs in the repository
            # whose branch heads the open PR. The other repository's origin is another GitHub repo,
            # where the fake gh's PR head does not match.
            $clean = Join-Path $script:Tmp 'clean'
            if (-not (Test-Path -LiteralPath $clean)) {
                & $script:Git init -q -b feature $clean
                & $script:Git -C $clean remote add origin 'https://github.com/acme/clean.git'
            }
            $r = Invoke-Hook -Command "cat <<EOF`ncd $clean`nEOF`ngit push --force origin feature" -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'heredoc'
        }

        It 'case 4: blocks <Shape> beside a heredoc, since its verdict reads the repository' -ForEach @(
            @{ Shape = 'a forced push to a branch with no open PR'; Command = "cat <<'EOF'`nnotes`nEOF`ngit push --force origin feature" }
            @{ Shape = 'an unforced push with no refspec'; Command = "cat <<-EOF`n`tnotes`n`tEOF`ngit push origin" }
            @{ Shape = 'an unforced push with no remote'; Command = "git commit -F - <<EOF`nmsg`nEOF`ngit push" }
        ) {
            $r = Invoke-Hook -Command $Command -OpenBranch 'other'
            $r.ExitCode | Should -Be 2
            $r.Stderr | Should -Match 'heredoc'
        }

        It 'case 4: allows <Shape>' -ForEach @(
            @{ Shape = 'a commit-message heredoc, then a push naming its remote and branch'; Command = "git commit -F - <<'EOF'`nfix the push target`nEOF`ngit push origin feature" }
            @{ Shape = 'a forced push with a here-string, which has no body'; Command = "git push --force origin feature <<< 'x'" }
            @{ Shape = 'a heredoc with no push'; Command = "cat <<EOF`ncd /elsewhere`nEOF" }
        ) {
            (Invoke-Hook -Command $Command -OpenBranch 'other').ExitCode | Should -Be 0
        }

        It 'case 5: checks a remote branch literally named HEAD for <Spec>' -ForEach @(
            @{ Spec = 'feature:HEAD' }
            @{ Spec = '+feature:HEAD' }
        ) {
            # git pushes src:HEAD to refs/heads/HEAD on the remote, not to the current branch.
            $r = Invoke-Hook -Command "git push --force origin $Spec" -OpenBranch 'HEAD'
            $r.ExitCode | Should -Be 2
            ($r.GhCalls -join "`n") | Should -Match 'head:HEAD '
            ($r.GhCalls -join "`n") | Should -Not -Match 'head:feature '
        }

        It 'case 5: does not read feature:HEAD as the current branch' {
            $r = Invoke-Hook -Command 'git push --force origin feature:HEAD' -OpenBranch 'feature'
            $r.ExitCode | Should -Be 0
            ($r.GhCalls -join "`n") | Should -Match 'head:HEAD '
        }

        It 'case 5: still resolves a source-only <Spec> to the current branch' -ForEach @(
            @{ Spec = 'HEAD' }, @{ Spec = '+HEAD' }, @{ Spec = '@' }
        ) {
            $r = Invoke-Hook -Command "git push --force origin $Spec" -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
            ($r.GhCalls -join "`n") | Should -Match 'head:feature '
        }
    }
}
