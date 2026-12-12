#Requires -Version 7.6
#
# TP.NameGuard.Tests.ps1
# TenantPosture
#
# Purpose: repo-wide guard that lists every occurrence of the former practice
# name ("NRG", any case, as a whole word or as the start of a word such as
# NRGBaseline) in tracked files outside an allowlist, and reports the total.
#
# Data keys: none (reads tracked files only). Graph scopes / cmdlets: none.
#
# Why. The rename tickets need a measurable target: this suite prints the
# count they drive to zero. It is REPORT-ONLY for now and passes whatever the
# count. Setting $script:NameGuardEnforce to $true (the contract ticket does
# this once the count is zero) makes any non-allowlisted occurrence fail.
#
# Allowlist. CHANGELOG.md is history and keeps the old name as written. The
# expand ticket introduces one legacy policy-name constant; add its file and a
# pattern matching that line to $script:NameGuardAllowLines when it lands, so
# that one line, not the whole file, is exempt.

Describe 'Name guard — former practice name' {

    BeforeAll {
        # Off until the contract ticket: report the count, never fail on it.
        $script:NameGuardEnforce = $false

        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }

        # Word or word-prefix match: any case when not preceded by a letter or
        # digit (NRG, nrg, NRGBaseline, NRG-1, Get_NRG), plus the name as a
        # capitalized identifier part (TPNRGBaseline, TPNrgBaseline). Lowercase
        # inside a word ("enrgy") is not counted.
        $script:NamePattern = [regex]::new('(?i:(?<![A-Za-z0-9])nrg)|(?<=[A-Za-z0-9])N(?:RG|rg)')

        # Whole files exempt from the guard (repo-relative, forward slashes).
        $script:NameGuardAllowFiles = @(
            'CHANGELOG.md'                     # release history, left as written
            'Testing/TP.NameGuard.Tests.ps1'   # this suite names what it hunts
        )

        # Single lines exempt: @{ Path = '<repo-relative>'; Pattern = '<regex on the line>'; Reason = '...' }.
        # Reserved for the legacy policy-name constant from the expand ticket.
        $script:NameGuardAllowLines = @()

        # Tracked files from git; fall back to a filesystem walk (without .git)
        # when git or the .git folder is not available.
        $files = @()
        $git = Get-Command git -ErrorAction SilentlyContinue
        if ($git -and (Test-Path -LiteralPath (Join-Path $script:RepoRoot '.git'))) {
            $files = @(& git -C $script:RepoRoot ls-files 2>$null)
        }
        if ($files.Count -eq 0) {
            $files = @(Get-ChildItem -LiteralPath $script:RepoRoot -Recurse -File |
                Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' -and $_.FullName -notmatch '[\\/]output[\\/]' } |
                ForEach-Object { [System.IO.Path]::GetRelativePath($script:RepoRoot, $_.FullName) -replace '\\', '/' })
        }
        $script:TrackedFiles = $files

        $hits = [System.Collections.Generic.List[object]]::new()
        foreach ($rel in $script:TrackedFiles) {
            if ($script:NameGuardAllowFiles -contains $rel) { continue }
            $full = Join-Path $script:RepoRoot $rel
            if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }

            $bytes = [System.IO.File]::ReadAllBytes($full)
            # Skip binary files (a NUL byte in the first 8 KB).
            $probe = [Math]::Min($bytes.Length, 8192)
            if ([Array]::IndexOf($bytes, [byte]0, 0, $probe) -ge 0) { continue }

            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            $lineNo = 0
            foreach ($line in $text -split "`r?`n") {
                $lineNo++
                $count = $script:NamePattern.Matches($line).Count
                if ($count -eq 0) { continue }
                $exempt = $false
                foreach ($allow in $script:NameGuardAllowLines) {
                    if ($allow.Path -eq $rel -and $line -match $allow.Pattern) { $exempt = $true; break }
                }
                if ($exempt) { continue }
                $hits.Add([pscustomobject]@{ Path = $rel; Line = $lineNo; Count = $count })
            }
        }
        $script:Hits = $hits
        $script:Total = ($hits | Measure-Object -Property Count -Sum).Sum ?? 0
    }

    It 'enumerates tracked files' {
        $script:TrackedFiles.Count | Should -BeGreaterThan 0
    }

    It 'reports every non-allowlisted occurrence with its file (fails only when enforced)' {
        $byFile = @($script:Hits | Group-Object Path | Sort-Object Name)
        foreach ($g in $byFile) {
            $n = ($g.Group | Measure-Object -Property Count -Sum).Sum
            Write-Host ("  NameGuard {0,5}  {1}" -f $n, $g.Name)
            foreach ($h in $g.Group) { Write-Host ("    {0}:{1}" -f $h.Path, $h.Line) }
        }
        Write-Host ("NameGuard: {0} occurrence(s) of the former practice name in {1} file(s) outside the allowlist" -f $script:Total, $byFile.Count)

        if ($script:NameGuardEnforce) {
            $script:Total | Should -Be 0 -Because 'the former practice name must not appear outside the allowlist'
        }
    }

    It 'the allowlist names only tracked files' {
        foreach ($f in $script:NameGuardAllowFiles) {
            $script:TrackedFiles | Should -Contain $f
        }
    }
}
