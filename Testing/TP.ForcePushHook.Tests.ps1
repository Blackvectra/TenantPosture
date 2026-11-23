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

        # Fake gh: FAKE_GH_MODE=fail exits 1, =hang sleeps; otherwise prints 1 when the query
        # names head:<FAKE_GH_OPEN> (an open PR) and 0 when it does not.
        $gh = Join-Path $script:FakeBin 'gh'
        Set-Content -LiteralPath $gh -Value @'
#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_GH_LOG"
case "$FAKE_GH_MODE" in
  fail) echo 'HTTP 401' >&2; exit 1 ;;
  hang) sleep 30; exit 0 ;;
esac
case "$*" in
  *"head:$FAKE_GH_OPEN "*|*"head:$FAKE_GH_OPEN") echo 1 ;;
  *) echo 0 ;;
esac
'@
        & chmod +x $gh
        # A PATH with git and python but no gh at all.
        & ln -s $script:Git (Join-Path $script:NoGhBin 'git')
        & ln -s $script:Python (Join-Path $script:NoGhBin 'python3')

        & $script:Git -C $script:Repo init -q -b feature
        & $script:Git -C $script:Repo -c user.email=t@example.invalid -c user.name=t commit -q --allow-empty -m init
        & $script:Git -C $script:Repo remote add origin 'https://github.com/acme/widgets.git'
        & $script:Git -C $script:Repo remote add fork 'git@github.com:someone/widgets-fork.git'

        # Runs the hook on one Bash command; returns the exit code and what gh was asked.
        function script:Invoke-Hook {
            param(
                [string]$Command,
                [string]$OpenBranch = '',
                [string]$Mode = '',
                [string]$Path = "$($script:FakeBin):$([System.IO.Path]::GetDirectoryName($script:Git)):$([System.IO.Path]::GetDirectoryName($script:Python))",
                [string]$Cwd = $script:Repo
            )
            Remove-Item -LiteralPath $script:GhLog -ErrorAction SilentlyContinue
            $json = @{ tool_name = 'Bash'; tool_input = @{ command = $Command } } | ConvertTo-Json -Compress
            $saved = @{ PATH = $env:PATH; FAKE_GH_OPEN = $env:FAKE_GH_OPEN; FAKE_GH_MODE = $env:FAKE_GH_MODE; FAKE_GH_LOG = $env:FAKE_GH_LOG; TP_HOOK_TIMEOUT = $env:TP_HOOK_TIMEOUT }
            try {
                $env:PATH = $Path; $env:FAKE_GH_OPEN = $OpenBranch; $env:FAKE_GH_MODE = $Mode; $env:FAKE_GH_LOG = $script:GhLog
                Push-Location -LiteralPath $Cwd
                $stderr = $json | & $script:Python $script:Hook 2>&1 | Out-String
                $code = $LASTEXITCODE
            } finally {
                Pop-Location
                foreach ($k in $saved.Keys) { Set-Item -Path "env:$k" -Value $saved[$k] }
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

        It 'allows a force-push to a branch with no open pull request' {
            $r = Invoke-Hook -Command 'git push --force origin feature' -OpenBranch 'other'
            $r.ExitCode | Should -Be 0
            $r.GhCalls.Count | Should -Be 1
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
            $r.Stderr | Should -Match 'could not check'
        }

        It 'blocks when gh hangs past the lookup timeout' {
            $env:TP_HOOK_TIMEOUT = '1'
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $r = Invoke-Hook -Command 'git push --force origin feature' -Mode 'hang'
            } finally {
                $env:TP_HOOK_TIMEOUT = $null
            }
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
            $r.GhCalls | Should -Match 'head:feature '
        }

        It 'uses the current branch when no refspec is given' {
            $r = Invoke-Hook -Command 'git push --force' -OpenBranch 'feature'
            $r.ExitCode | Should -Be 2
            $r.GhCalls | Should -Match 'repo:acme/widgets .*head:feature '
        }

        It 'checks the destination of src:dst, not the source' {
            $r = Invoke-Hook -Command 'git push --force origin feature:refs/heads/release' -OpenBranch 'release'
            $r.ExitCode | Should -Be 2
            $r.GhCalls | Should -Match 'head:release '
        }

        It 'checks every branch named in one push' {
            $r = Invoke-Hook -Command 'git push --force origin one two' -OpenBranch 'two'
            $r.ExitCode | Should -Be 2
            $r.GhCalls.Count | Should -Be 2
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
            $r.GhCalls.Count | Should -Be 0
        }

        It 'looks up the repository of the named remote' {
            $r = Invoke-Hook -Command 'git push --force fork feature'
            $r.GhCalls | Should -Match 'repo:someone/widgets-fork '
        }

        It 'looks up the repository of a remote given as a URL' {
            $r = Invoke-Hook -Command 'git push --force https://github.com/other/thing.git feature'
            $r.GhCalls | Should -Match 'repo:other/thing '
        }

        It 'resolves the remote and branch in the -C directory, not the working directory' {
            $r = Invoke-Hook -Command "git -C '$($script:Repo)' push --force" -OpenBranch 'feature' -Cwd $script:Tmp
            $r.ExitCode | Should -Be 2
            $r.GhCalls | Should -Match 'repo:acme/widgets .*head:feature '
        }
    }
}
