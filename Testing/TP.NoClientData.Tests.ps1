#Requires -Version 7.6
#
# TP.NoClientData.Tests.ps1
# TenantPosture
#
# Fails the build when a tracked file looks like client data: assessment
# output paths, certificates, or a mail / tenant domain that is not reserved,
# not a known service and not reviewed into tools/client-data-baseline.json.
# The logic is tools/Test-TPNoClientData.ps1, which operators run locally
# before committing.
#
# Why. Real client assessment output and real client domains and staff
# mailboxes were committed to this public repository and stayed in history
# for months. Gitleaks finds secrets, not client data.
#
# The synthetic cases build the unreviewed domain by concatenation so this
# file never carries it as an address itself.

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    . (Join-Path $script:RepoRoot 'tools/Test-TPNoClientData.ps1') -DefinitionsOnly

    function New-NcdTree {
        param([hashtable] $Files, [object[]] $Baseline = @())
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-ncd-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($k in $Files.Keys) {
            $p = Join-Path $dir $k
            New-Item -ItemType Directory -Path (Split-Path -Parent $p) -Force | Out-Null
            [System.IO.File]::WriteAllText($p, [string]$Files[$k])
        }
        $bl = Join-Path $dir 'baseline.json'
        [System.IO.File]::WriteAllText($bl, (@{ entries = @($Baseline) } | ConvertTo-Json -Depth 4))
        [pscustomobject]@{ Root = $dir; Files = @($Files.Keys); Baseline = $bl }
    }
    function Invoke-Ncd { param($Tree) Test-TPNoClientData -Root $Tree.Root -Files $Tree.Files -BaselinePath $Tree.Baseline }
}

Describe 'Client data guard: the tracked tree' {
    It 'finds no forbidden path, unreviewed domain or stale baseline entry in git ls-files' {
        $r = Test-TPNoClientData -Root $script:RepoRoot
        $lines = @($r.Findings | ForEach-Object { "$($_.Path):$($_.Line): $($_.Message)" })
        $lines | Should -BeNullOrEmpty -Because ($lines -join "`n")
    }

    It 'every baseline entry has a domain and a reason' {
        $json = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'tools/client-data-baseline.json') -Raw | ConvertFrom-Json
        @($json.entries).Count | Should -BeGreaterThan 0
        foreach ($e in $json.entries) {
            [string]$e.domain | Should -Not -BeNullOrEmpty
            ([string]$e.reason).Length | Should -BeGreaterThan 20
        }
    }
}

Describe 'Client data guard: synthetic trees' {
    AfterEach { if ($script:Tree) { Remove-Item -LiteralPath $script:Tree.Root -Recurse -Force -ErrorAction SilentlyContinue } }

    It 'fails a planted output/ file' {
        $script:Tree = New-NcdTree @{ 'output/x.html' = '<html></html>' }
        $f = @((Invoke-Ncd $script:Tree).Findings)
        $f.Kind | Should -Contain 'ForbiddenPath'
        $f[0].Path | Should -Be 'output/x.html'
    }

    It 'fails an output/ folder nested anywhere' {
        $script:Tree = New-NcdTree @{ 'docs/Output/run.md' = 'x' }
        @((Invoke-Ncd $script:Tree).Findings).Kind | Should -Contain 'ForbiddenPath'
    }

    It 'fails a planted foo-results.json and the other output names' {
        $script:Tree = New-NcdTree @{
            'foo-results.json' = '{}'; 'u-20260101-email-results.json' = '{}'
            'x-signin-triage.html' = 'x'; 'y-email-incident.md' = 'x'; 'k.pfx' = 'x'; 'k.pem' = 'x'
            'batch-summary-20260101.md' = 'x'
        }
        @((Invoke-Ncd $script:Tree).Findings | Where-Object Kind -eq 'ForbiddenPath').Count | Should -Be 7
    }

    # Each of these folders holds one file per client (rules, answers, approved exceptions), or a
    # practice's own contact data. .gitignore missed one of them, and git add -f passes them all.
    It 'fails a client''s file in every per-client configuration folder, and passes its example' {
        $script:Tree = New-NcdTree @{
            'Config/baseline-exceptions/contoso.example.psd1' = '@{}'; 'Config/monthly-delta/contoso-2026-05.psd1' = '@{}'
            'Config/group-naming/contoso.example.json' = '{}';         'Config/manual-review/contoso.example.psd1' = '@{}'
            'Config/ssp/contoso.example.psd1.import-1.psd1.txt' = 'x'; 'Config/physical-review/contoso.example.psd1' = '@{}'
            'Config/ai-readiness/contoso.psd1' = '@{}';                'Config/profiles/contoso.psd1' = '@{}'
        }
        @((Invoke-Ncd $script:Tree).Findings | Where-Object Kind -eq 'ForbiddenPath').Count | Should -Be 8
        $script:Tree = New-NcdTree @{
            'Config/baseline-exceptions/example.psd1' = '@{}'; 'Config/monthly-delta/EXAMPLE-example.com-2026-05.psd1' = '@{}'
            'Config/group-naming/example.json' = '{}'; 'Config/profiles/README.md' = 'x'; 'Config/clients.json' = '{}'
        }
        @((Invoke-Ncd $script:Tree).Findings | Where-Object Kind -eq 'ForbiddenPath') | Should -BeNullOrEmpty
    }

    It 'git ignores a client''s file in every one of those folders and tracks the example (was: baseline-exceptions was not ignored)' {
        $root = Split-Path -Parent $PSScriptRoot
        foreach ($d in 'baseline-exceptions', 'monthly-delta', 'group-naming', 'manual-review', 'ssp', 'physical-review', 'ai-readiness', 'profiles') {
            $ext = if ($d -eq 'group-naming') { 'json' } else { 'psd1' }
            & git -C $root check-ignore -q --no-index "Config/$d/contoso.example.$ext"; $LASTEXITCODE | Should -Be 0 -Because "Config/$d holds one file per client"
            $ex = if ($d -eq 'monthly-delta') { 'EXAMPLE-example.com-2026-05' } else { 'example' }
            & git -C $root check-ignore -q --no-index "Config/$d/$ex.$ext"; $LASTEXITCODE | Should -Be 1 -Because "Config/$d/$ex.$ext is the tracked example"
        }
    }

    It 'passes a reserved or baselined address' {
        $script:Tree = New-NcdTree -Files @{ 'a.md' = "mail alice@contoso.com or ops@vendor.example`r`nreports@dmarc.cyber.dhs.gov x@example.org" } `
            -Baseline @(@{ domain = 'contoso.com'; reason = 'fixture' })
        @((Invoke-Ncd $script:Tree).Findings) | Should -BeNullOrEmpty
    }

    It 'fails an unreviewed address with file and line' {
        $addr = 'bob@' + 'acme-health-real.com'
        $script:Tree = New-NcdTree @{ 'notes.txt' = "first line`r`ncontact $addr today" }
        $f = @((Invoke-Ncd $script:Tree).Findings)
        $f.Count | Should -Be 1
        $f[0].Kind  | Should -Be 'Domain'
        $f[0].Path  | Should -Be 'notes.txt'
        $f[0].Line  | Should -Be 2
        $f[0].Value | Should -Be 'acme-health-real.com'
        $f[0].Message | Should -Match 'client-data-baseline\.json'
    }

    It 'fails an unreviewed onmicrosoft.com tenant and judges a DKIM or mail. host by its tenant label' {
        $t = 'realclient' + '.onmicrosoft.com'
        $script:Tree = New-NcdTree @{ 'c.json' = "`"$t`" selector1._domainkey.$t " + "realclient.mail" + ".onmicrosoft.com" }
        $f = @((Invoke-Ncd $script:Tree).Findings)
        $f.Count | Should -Be 3
        @($f.Value | Sort-Object -Unique) | Should -Be @($t)
    }

    It 'fails a stale baseline entry' {
        $script:Tree = New-NcdTree -Files @{ 'a.md' = 'nothing here' } -Baseline @(@{ domain = 'gone.com'; reason = 'old fixture' })
        $f = @((Invoke-Ncd $script:Tree).Findings)
        $f.Kind  | Should -Be 'StaleBaseline'
        $f.Value | Should -Be 'gone.com'
    }

    It 'skips binary files and notes a file over 5 MB' {
        $script:Tree = New-NcdTree @{ 'big.txt' = ('a' * (5MB + 1)) }
        [System.IO.File]::WriteAllBytes((Join-Path $script:Tree.Root 'bin.dat'), [byte[]](0, 1) + [System.Text.Encoding]::ASCII.GetBytes('x@' + 'realco.com'))
        $r = Test-TPNoClientData -Root $script:Tree.Root -Files @('big.txt', 'bin.dat') -BaselinePath $script:Tree.Baseline
        @($r.Findings) | Should -BeNullOrEmpty
        $r.Notes | Should -Contain 'skipped (over 5 MB): big.txt'
    }

    It 'does not read @odata annotations as addresses' {
        $script:Tree = New-NcdTree @{ 'f.ps1' = "`$x.'@odata.nextLink'; @{ '@odata.type' = 1 }" }
        @((Invoke-Ncd $script:Tree).Findings) | Should -BeNullOrEmpty
    }

    It 'stays linear on a long hostile line' {
        $script:Tree = New-NcdTree @{ 'h.txt' = ('a@' + ('a-' * 40000) + '.') }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $null = Invoke-Ncd $script:Tree
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 5
    }
}

Describe 'Client data guard: the local command' {
    It 'exits 1 and prints file:line on a finding' {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-ncd-git-' + [guid]::NewGuid().ToString('N'))
        try {
            New-Item -ItemType Directory -Path $dir | Out-Null
            & git -C $dir init -q
            [System.IO.File]::WriteAllText((Join-Path $dir 'n.md'), "x`n" + 'bob@' + 'acme-health-real.com')
            & git -C $dir add n.md
            $out = & pwsh -NoProfile -File (Join-Path $script:RepoRoot 'tools/Test-TPNoClientData.ps1') -Root $dir -BaselinePath (Join-Path $dir 'none.json')
            $LASTEXITCODE | Should -Be 1
            ($out -join "`n") | Should -Match 'n\.md:2: unreviewed domain'
        } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
