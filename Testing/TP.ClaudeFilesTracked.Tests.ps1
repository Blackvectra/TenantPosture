#Requires -Version 7.6
#
# TP.ClaudeFilesTracked.Tests.ps1
# TenantPosture
#
# .gitignore ignores .claude/* and re-includes reviewed paths by name, so a new hook,
# setting or skill is skipped by `git add` with only a hint. An agent once chained
# `git add ... && git commit` and pushed nothing while the hook it had written stayed
# on its machine. Every .claude/ path a tracked file or the settings file names must
# itself be tracked.

Describe 'Files under .claude/ that the repository refers to are tracked' {

    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        $script:Tracked = @(git -C $script:Root ls-files)
        $script:Pattern = '\.claude/[A-Za-z0-9_./-]*[A-Za-z0-9_/]'
    }

    It 'git ls-files returned the repository' {
        $script:Tracked.Count | Should -BeGreaterThan 0
    }

    It 'every .claude/ path named in a tracked file or the settings file is tracked' {
        # CHANGELOG.md is a historical record: an entry may name a path another change adds or removes.
        # This file names paths as examples, not as references, so it is not scanned either.
        $self = 'Testing/TP.ClaudeFilesTracked.Tests.ps1'
        $sources = @($script:Tracked | Where-Object { $_ -match '\.(md|json|ps1|psm1|psd1|py|ya?ml)$' -and $_ -notin 'CHANGELOG.md', $self })
        $settings = '.claude/settings.json'
        if ((Test-Path -LiteralPath (Join-Path $script:Root $settings)) -and $sources -notcontains $settings) { $sources += $settings }

        $missing = [System.Collections.Generic.List[string]]::new()
        foreach ($rel in $sources) {
            $full = Join-Path $script:Root $rel
            if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
            foreach ($m in [regex]::Matches((Get-Content -LiteralPath $full -Raw), $script:Pattern)) {
                $ref = $m.Value.TrimEnd('/')
                # A file is tracked by name; a folder counts when something under it is tracked.
                $ok = ($script:Tracked -contains $ref) -or @($script:Tracked | Where-Object { $_.StartsWith("$ref/") }).Count -gt 0
                if (-not $ok) { $missing.Add("$rel -> $ref") }
            }
        }
        if ($settings -notin $script:Tracked -and (Test-Path -LiteralPath (Join-Path $script:Root $settings))) {
            $missing.Add("$settings itself (re-include it in .gitignore)")
        }
        ($missing | Sort-Object -Unique) -join "`n" | Should -BeNullOrEmpty -Because 'a path .gitignore hides is skipped by git add; re-include it by name in .gitignore'
    }
}
