#Requires -Version 7.0
#
# TP.HipaaClientReport.Tests.ps1
#
# Guards the client-facing HIPAA Security Rule report and its PDF:
#   - every one of the 63 standards and specifications lands in exactly one
#     group, and the groups follow the readiness view's statuses
#   - a partial or quick run is refused; the model carries no finding detail
#   - page one says what the report is not before any number; nothing claims
#     compliance; tenant text is escaped; the page loads and runs nothing
#   - the documentation group is a checklist with a row per requirement
#   - the PDF: a missing browser is reported and the HTML is still written; a
#     non-browser named in TP_PDF_BROWSER is ignored; the browser runs with
#     its arguments as a list, a throwaway profile and no network; the PDF is
#     written byte for byte through the sensitive writer; the converter waits,
#     within its timeout (output pipes included), for a PDF that another
#     browser process finishes after the one started exits, and takes it only
#     once it ends with %%EOF; a failed conversion stops only the processes
#     named by its temp folder; a temp folder it cannot remove is named. These
#     run fake browsers (shell scripts) and are skipped on Windows (the stop
#     test also on macOS, which stops nothing).
#   - the entry point and the standalone script are wired
# Data keys consumed: synthetic findings only. Graph scopes / cmdlets: none.

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:Mod = Get-Module 'TenantPosture'
    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-hcr-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $null = New-Item -ItemType Directory -Path $script:Tmp -Force
    $script:Meta = @{ TenantDomain = 'contoso-health.com'; AssessmentTime = '2026-10-28T15:00:00Z'; ToolVersion = '9.9.9' }
    $script:Marker = 'DETAIL-MARKER-91c4'
    $script:NewFindings = {
        param([hashtable] $Override = @{})
        foreach ($c in (Get-TPControlDefinitions)) {
            $st = if ($Override.ContainsKey($c.ControlId)) { $Override[$c.ControlId] } else { 'Satisfied' }
            @{ ControlId = $c.ControlId; State = $st; Severity = $c.Severity; Title = $c.Title; Detail = "$($script:Marker) $($c.ControlId)"; Category = 'c' }
        }
    }
    $script:Fails = @{ 'AAD-1.3' = 'Gap'; 'EXO-1.1' = 'Gap'; 'PVW-4.1' = 'NotApplicable' }
    $script:M = Get-TPHipaaClientReport -Findings @(& $script:NewFindings $script:Fails) -Metadata $script:Meta -ClientName 'Contoso <script>alert(1)</script> Health' -PreparedBy 'Example Managed IT, LLC'
}

# Which headless browser can print here, decided at discovery so -Skip can read it.
# Full Chrome cannot print headless in every container; Playwright's headless
# shell can. On Windows, Edge is found by Find-TPPdfBrowser in the product.
BeforeDiscovery {
    $script:Headless = @(
        $env:TP_PDF_BROWSER,
        '/opt/pw-browsers/chromium_headless_shell-1243/chrome-headless-shell-linux64/chrome-headless-shell'
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
}

AfterAll {
    if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'HIPAA client report: the model' {
    It 'puts every one of the 63 requirements in exactly one group' {
        $script:M.Total | Should -Be 63
        ($script:M.Counts.Values | Measure-Object -Sum).Sum | Should -Be 63
        $all = @($script:M.Groups.Values | ForEach-Object { $_ } | ForEach-Object { $_.Citation })
        $all.Count | Should -Be 63
        @($all | Group-Object | Where-Object Count -gt 1).Count | Should -Be 0
    }
    It 'follows the readiness view: a shortfall needs attention, an unread check is not verified, no check is documentation' {
        $st = & $script:Mod { Get-TPHipaaStatusNames }
        $ready = Get-TPHipaaReadiness -Findings @(& $script:NewFindings $script:Fails)
        $map = @{ $st.Satisfied = 'Verified'; $st.SpecsOpen = 'Partly'; $st.Shortfall = 'Attention'; $st.NotAssessed = 'NotVerified'; $st.Attestation = 'Documentation' }
        foreach ($r in $ready.Items) {
            $g = @($script:M.Groups.Keys | Where-Object { @($script:M.Groups[$_] | ForEach-Object { $_.Citation }) -contains $r.Citation })[0]
            $g | Should -Be $map[[string]$r.Status] -Because "$($r.Citation) is '$($r.Status)'"
        }
        @($script:M.Groups.Attention).Count | Should -BeGreaterThan 0
        @($script:M.Groups.Documentation | ForEach-Object { $_.Citation }) | Should -Contain '164.308(a)(1)(ii)(A)'
    }
    It 'with every check passing, nothing needs attention and documentation still does' {
        $m = Get-TPHipaaClientReport -Findings @(& $script:NewFindings @{}) -Metadata $script:Meta
        $m.Counts.Attention | Should -Be 0
        $m.Counts.Documentation | Should -BeGreaterThan 30
        $m.ClientName | Should -Be 'contoso-health.com'
    }
    It 'a failed check is named with its severity; the passed list is kept for the sample' {
        $it = @($script:M.Groups.Attention | Where-Object { @($_.Failed.ControlId) -contains 'AAD-1.3' })[0]
        $it | Should -Not -BeNullOrEmpty
        @($it.Failed)[0].Severity | Should -Be 'Critical'
        @($script:M.Priorities.ControlId) | Should -Contain 'AAD-1.3'
    }
    It 'refuses a partial or a quick run' {
        foreach ($meta in @(
            @{ TenantDomain = 'x.com'; ControlSelection = @{ Partial = $true; SelectedCount = 1; TotalControls = 253 } },
            @{ TenantDomain = 'x.com'; QuickScan = $true })) {
            $m = Get-TPHipaaClientReport -Findings @(& $script:NewFindings @{}) -Metadata $meta
            $m.Available | Should -BeFalse
            $m.Refused | Should -BeTrue
        }
    }
    It 'carries no finding detail' {
        ($script:M | ConvertTo-Json -Depth 12) | Should -Not -Match $script:Marker
    }
    It 'the documentation group is in the rule''s own order, not sorted as text' {
        $cits = @($script:M.Groups.Documentation | Where-Object Safeguard -eq 'Administrative' | ForEach-Object Citation)
        $cits.IndexOf('164.308(a)(7)(i)') | Should -BeLessThan $cits.IndexOf('164.308(a)(7)(ii)(C)')
        if ($cits -contains '164.308(b)(1)') { $cits.IndexOf('164.308(a)(7)(i)') | Should -BeLessThan $cits.IndexOf('164.308(b)(1)') }
    }
}

Describe 'HIPAA client report: the page' {
    BeforeAll {
        Mock -ModuleName 'TenantPosture' Find-TPPdfBrowser -MockWith { $null }
        $script:Files = Publish-TPHipaaClientReport -Model $script:M -OutputPath (Join-Path $script:Tmp 'contoso-hipaa-report.html') -Pdf -GeneratedAt ([datetime]::new(2041, 1, 2, 3, 4, 0, [DateTimeKind]::Utc))
        $script:Html = Get-Content -LiteralPath $script:Files.Html -Raw
    }
    It 'says what it is not before any number' {
        $not = $script:Html.IndexOf('What this is not.')
        $not | Should -BeGreaterThan 0
        $script:Html.IndexOf('class="tp-kpis"') | Should -BeGreaterThan $not
        $script:Html | Should -Match 'not a HIPAA risk analysis'
        $script:Html | Should -Match 'not a determination that your organization is or is not compliant'
        $script:Html | Should -Match 'Addressable does not mean optional'
    }
    It 'never claims compliance' {
        $script:Html | Should -Not -Match '(?i)\b(you are|organization is|tenant is|fully|now)\s+compliant\b|\bcompliant with\b|\bHIPAA[- ]compliant\b'
    }
    It 'escapes tenant text and loads and runs nothing' {
        $script:Html | Should -Match 'Contoso &lt;script&gt;'
        $script:Html | Should -Not -Match '(?i)<script|<link|<img|<iframe|@import'
        $script:Html | Should -Match "default-src 'none'"
    }
    It 'the documentation group is a checklist with a row per requirement' {
        $section = [regex]::Match($script:Html, '(?s)id="group-documentation".*?</table>').Value
        ([regex]::Matches($section, '&#9744;')).Count | Should -Be $script:M.Counts.Documentation
    }
    It 'with no browser, says the PDF was not written and keeps the HTML' {
        $script:Files.Pdf | Should -BeNullOrEmpty
        $script:Files.PdfNote | Should -Match 'No Microsoft Edge, Chrome or Chromium was found'
        $script:Files.PdfNote | Should -Match 'print it to PDF'
        Test-Path -LiteralPath $script:Files.Html | Should -BeTrue
    }
}

Describe 'PDF printing' {
    It 'ignores a TP_PDF_BROWSER that is not a Chromium browser' {
        $prev = $env:TP_PDF_BROWSER
        try {
            $env:TP_PDF_BROWSER = (Get-Command pwsh).Source
            $found = & $script:Mod { Find-TPPdfBrowser }
            $found | Should -Not -Be (Get-Command pwsh).Source
        } finally { $env:TP_PDF_BROWSER = $prev }
    }
    It 'runs the browser with an argument list, a throwaway profile and no network' {
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib/ConvertTo-TPPdf.ps1') -Raw
        $src | Should -Match 'ArgumentList\.Add'
        $src | Should -Not -Match '(?i)Invoke-Expression|Start-Process|cmd(\.exe)? /c|\.Arguments\s*='
        $src | Should -Match ([regex]::Escape("'--host-resolver-rules=MAP * ~NOTFOUND'"))
        $src | Should -Match '--user-data-dir='
        $src | Should -Match "'%PDF-'"
        $src | Should -Match 'Set-TPSensitiveFileContent -Path \$PdfPath -Bytes'
    }
    It 'never throws: an HTML file that does not exist is a reason, not an error' {
        $r = ConvertTo-TPPdf -HtmlPath (Join-Path $script:Tmp 'missing.html') -PdfPath (Join-Path $script:Tmp 'x.pdf')
        $r.Written | Should -BeFalse
        $r.Reason | Should -Match 'not found'
    }
    It 'the sensitive writer writes bytes exactly' {
        $bytes = [byte[]](0..255) + [byte[]](37, 80, 68, 70)
        $p = Join-Path $script:Tmp 'bytes.bin'
        Set-TPSensitiveFileContent -Path $p -Bytes $bytes
        [System.IO.File]::ReadAllBytes($p) | Should -Be $bytes
        if (-not $IsWindows) { ((Get-Item -LiteralPath $p).UnixMode) | Should -Be '-rw-------' }
    }
    # Edge on Windows: msedge.exe exits with code 0 in about 220 ms and another
    # Edge process writes the PDF about 2 seconds later (probe on a Windows
    # workstation, Edge 159, 2026-12-12). The fake browser does the same, and
    # writes the file in two parts so a half-written PDF is not taken.
    It 'waits for the PDF when the browser exits before another of its processes writes it (was: "wrote no PDF (exit code 0)")' -Skip:$IsWindows {
        $fake = Join-Path $script:Tmp 'fake-msedge'
        Set-Content -LiteralPath $fake -NoNewline -Encoding utf8 -Value @'
#!/bin/sh
for a in "$@"; do case "$a" in --print-to-pdf=*) out="${a#--print-to-pdf=}";; esac; done
( sleep 1; printf '%%PDF-1.4\n' > "$out"; sleep 1; printf '1 0 obj<<>>endobj\ntrailer<<>>\n%%%%EOF\n' >> "$out" ) </dev/null >/dev/null 2>&1 &
exit 0
'@
        & chmod +x $fake
        $html = Join-Path $script:Tmp 'handoff.html'
        Set-Content -LiteralPath $html -Encoding utf8 -Value '<!doctype html><title>t</title><p>t</p>'
        $r = ConvertTo-TPPdf -HtmlPath $html -PdfPath (Join-Path $script:Tmp 'handoff.pdf') -Browser $fake -TimeoutSeconds 20
        $r.Written | Should -BeTrue -Because $r.Reason
        $text = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($r.Path))
        $text | Should -Match '\A%PDF-'
        $text | Should -Match '%%EOF\s*\z'
    }
    # A print that never finishes: the browser exits at once and leaves a
    # process of its own (its command line names the temp folder, as Edge's
    # profile and output paths do) beside a PDF whose last bytes are an
    # incremental update still being appended after an earlier %%EOF. The
    # decoy, started with another profile, stands for the operator's own Edge.
    It 'refuses a PDF that does not end with %%EOF and then stops only the processes named by its temp folder (was: taken as written; the browser left running)' -Skip:(-not $IsLinux) {
        $lingerPid = Join-Path $script:Tmp 'linger.pid'; $decoyPid = Join-Path $script:Tmp 'decoy.pid'
        $fake = Join-Path $script:Tmp 'fake-msedge-unfinished'
        $body = @'
#!/bin/sh
for a in "$@"; do case "$a" in --print-to-pdf=*) out="${a#--print-to-pdf=}";; esac; done
printf '%%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%%%EOF\n2 0 obj<<' > "$out"
sh -c 'while sleep 1; do :; done' tp-print-left-running "$out" </dev/null >/dev/null 2>&1 &
echo $! > 'LINGER_PID'
sh -c 'while sleep 1; do :; done' tp-decoy --user-data-dir=/tmp/operator-profile </dev/null >/dev/null 2>&1 &
echo $! > 'DECOY_PID'
exit 0
'@
        Set-Content -LiteralPath $fake -NoNewline -Encoding utf8 -Value $body.Replace('LINGER_PID', $lingerPid).Replace('DECOY_PID', $decoyPid)
        & chmod +x $fake
        $html = Join-Path $script:Tmp 'unfinished.html'
        Set-Content -LiteralPath $html -Encoding utf8 -Value '<!doctype html><title>t</title><p>t</p>'
        # Running, from /proc: a stopped process whose parent has exited stays a
        # zombie (state Z) until init reaps it, which can take a second.
        $running = {
            param([int] $Id)
            $stat = "/proc/$Id/stat"
            if (-not (Test-Path -LiteralPath $stat)) { return $false }
            $s = Get-Content -LiteralPath $stat -Raw
            return $s.Substring($s.LastIndexOf(')') + 2, 1) -ne 'Z'
        }
        $ids = @()
        try {
            $r = ConvertTo-TPPdf -HtmlPath $html -PdfPath (Join-Path $script:Tmp 'unfinished.pdf') -Browser $fake -TimeoutSeconds 10
            $linger = [int](Get-Content -LiteralPath $lingerPid -Raw).Trim()
            $decoy = [int](Get-Content -LiteralPath $decoyPid -Raw).Trim()
            $ids = @($linger, $decoy)
            $r.Written | Should -BeFalse
            $r.Reason | Should -Match 'did not finish writing the PDF within 10 seconds'
            Test-Path -LiteralPath (Join-Path $script:Tmp 'unfinished.pdf') | Should -BeFalse
            & $running $linger | Should -BeFalse -Because 'the process named by the temp folder is the conversion''s own'
            & $running $decoy | Should -BeTrue -Because 'a browser running with another profile is never stopped'
        } finally {
            foreach ($id in $ids) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
        }
    }
    # The browser exits after 6 seconds and leaves a process that holds its
    # output pipes; nothing is written. The pipe waits come out of the same
    # 10-second timeout instead of adding up to 10 seconds after it.
    It 'keeps the waits for the output pipes within the timeout (was: up to 10 seconds over)' -Skip:$IsWindows {
        $holdPid = Join-Path $script:Tmp 'hold.pid'
        $fake = Join-Path $script:Tmp 'fake-msedge-pipes'
        $body = @'
#!/bin/sh
for a in "$@"; do case "$a" in --print-to-pdf=*) out="${a#--print-to-pdf=}";; esac; done
sh -c 'while sleep 1; do :; done' tp-holds-the-pipes "$out" &
echo $! > 'HOLD_PID'
sleep 6
exit 0
'@
        Set-Content -LiteralPath $fake -NoNewline -Encoding utf8 -Value $body.Replace('HOLD_PID', $holdPid)
        & chmod +x $fake
        $html = Join-Path $script:Tmp 'pipes.html'
        Set-Content -LiteralPath $html -Encoding utf8 -Value '<!doctype html><title>t</title><p>t</p>'
        $hold = 0
        try {
            $clock = [System.Diagnostics.Stopwatch]::StartNew()
            $r = ConvertTo-TPPdf -HtmlPath $html -PdfPath (Join-Path $script:Tmp 'pipes.pdf') -Browser $fake -TimeoutSeconds 10
            $clock.Stop()
            $hold = [int](Get-Content -LiteralPath $holdPid -Raw).Trim()
            $r.Written | Should -BeFalse
            $r.Reason | Should -Match 'wrote no PDF within 10 seconds'
            $clock.Elapsed.TotalSeconds | Should -BeLessThan 13
        } finally {
            if ($hold) { Stop-Process -Id $hold -Force -ErrorAction SilentlyContinue }
        }
    }
    # Windows refuses to delete a file another process holds; the mock stands
    # for that. The folder can hold the browser's copy of the PDF, so it is
    # named, never left behind silently.
    It 'names a temp folder it could not remove: in the reason of a failed conversion, as a warning after a written PDF (was: left behind silently)' -Skip:$IsWindows {
        Mock -ModuleName 'TenantPosture' Remove-Item -ParameterFilter { "$LiteralPath" -match 'tp-pdf-[0-9a-f]{32}' } -MockWith {
            throw [System.IO.IOException]::new('The process cannot access the file because it is being used by another process.')
        }
        $template = @'
#!/bin/sh
for a in "$@"; do case "$a" in --print-to-pdf=*) out="${a#--print-to-pdf=}";; esac; done
WRITE > "$out"
exit 0
'@
        $okFake = Join-Path $script:Tmp 'fake-msedge-ok'
        $badFake = Join-Path $script:Tmp 'fake-msedge-notpdf'
        Set-Content -LiteralPath $okFake -NoNewline -Encoding utf8 -Value $template.Replace('WRITE', "printf '%%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%%%EOF\n'")
        Set-Content -LiteralPath $badFake -NoNewline -Encoding utf8 -Value $template.Replace('WRITE', "printf 'not a pdf'")
        & chmod +x $okFake $badFake
        $html = Join-Path $script:Tmp 'left.html'
        Set-Content -LiteralPath $html -Encoding utf8 -Value '<!doctype html><title>t</title><p>t</p>'
        $w = $null; $ok = $null; $bad = $null
        try {
            $ok = ConvertTo-TPPdf -HtmlPath $html -PdfPath (Join-Path $script:Tmp 'left.pdf') -Browser $okFake -TimeoutSeconds 10 -WarningVariable w -WarningAction SilentlyContinue
            $ok.Written | Should -BeTrue -Because $ok.Reason
            "$w" | Should -Match 'tp-pdf-[0-9a-f]{32} could not be removed'
            $bad = ConvertTo-TPPdf -HtmlPath $html -PdfPath (Join-Path $script:Tmp 'left-bad.pdf') -Browser $badFake -TimeoutSeconds 10
            $bad.Written | Should -BeFalse
            $bad.Reason | Should -Match 'not a PDF'
            $bad.Reason | Should -Match 'tp-pdf-[0-9a-f]{32} could not be removed'
        } finally {
            # Only the folders the messages name: a concurrent run's are not ours.
            foreach ($m in [regex]::Matches("$w $(if ($bad) { $bad.Reason })", 'tp-pdf-[0-9a-f]{32}')) {
                $d = Join-Path ([System.IO.Path]::GetTempPath()) $m.Value
                if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force }
            }
        }
    }
    It 'prints a real PDF when a headless browser is available' -Skip:(-not $script:Headless) -ForEach @(@{ Browser = $script:Headless }) {
        Mock -ModuleName 'TenantPosture' Find-TPPdfBrowser -MockWith { $null }
        $html = Join-Path $script:Tmp 'print.html'
        $null = Publish-TPHipaaClientReport -Model $script:M -OutputPath $html
        $r = ConvertTo-TPPdf -HtmlPath $html -PdfPath (Join-Path $script:Tmp 'print.pdf') -Browser $Browser -TimeoutSeconds 60
        $r.Written | Should -BeTrue -Because $r.Reason
        $head = [System.IO.File]::ReadAllBytes($r.Path)[0..4]
        [System.Text.Encoding]::ASCII.GetString($head) | Should -Be '%PDF-'
    }
}

Describe 'HIPAA client report: wiring' {
    It 'the entry point writes it with -HIPAA, prints it with -Pdf and takes -ClientName' {
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
        $src | Should -Match '\[switch\] \$Pdf'
        $src | Should -Match '\[string\] \$ClientName'
        $src | Should -Match 'Publish-TPHipaaClientReport -Model \$hipaaModel .*-Pdf:\$Pdf'
    }
    It 'the standalone script refuses a partial run and connects to nothing' {
        $path = Join-Path $script:RepoRoot 'New-TPHipaaReport.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
        foreach ($bad in 'Connect-TPServices', 'Connect-MgGraph', 'Invoke-TPGraphRequest', 'Invoke-RestMethod', 'Invoke-WebRequest', 'Connect-ExchangeOnline') { $cmds | Should -Not -Contain $bad }
        $cmds | Should -Contain 'Read-TPRunRecord'
        $cmds | Should -Contain 'Test-TPSensitiveOutputFolder'
    }
}
