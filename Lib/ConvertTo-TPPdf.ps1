#Requires -Version 7.6
#
# ConvertTo-TPPdf.ps1
#
# Purpose: Print one of the tool's own self-contained HTML reports to PDF with
#   the Chromium-based browser already on the workstation (Microsoft Edge on
#   Windows, else Chrome or Chromium), headless. No new module and nothing to
#   install: every supported Windows has Edge.
#
# Rules (pinned by TP.HipaaClientReport.Tests.ps1, "PDF printing"):
#   - Never throws. It returns Written = $false with the reason (no browser,
#     the browser failed, timed out, or wrote no PDF), and the caller says so;
#     the HTML stays the deliverable and prints to PDF from any browser.
#   - The browser runs with a throwaway profile in a fresh temp folder named
#     tp-pdf-<32 hex digits>, every host name resolving nowhere, and no
#     first-run, extensions or sync. The page's own policy (default-src 'none')
#     blocks every script and load; scripts are not switched off in the browser
#     because its print-to-PDF pipeline needs them and writes nothing without
#     them. Arguments go through ProcessStartInfo.ArgumentList, one per entry,
#     never a command line a path could break out of.
#   - The process started may exit before the PDF exists (msedge.exe on
#     Windows hands the print to another Edge process), so the file is awaited
#     within the same timeout until it is finished: it starts %PDF-, its last
#     bytes other than PDF whitespace are %%EOF (an earlier %%EOF followed by
#     an incremental update still being appended is not the end), and its
#     length is the same in two reads 250 ms apart. A file that does not start
#     %PDF- is refused once its length settles. The waits for the started
#     process's output pipes come out of the same timeout.
#   - When the conversion fails, the processes whose command line names that
#     unique temp folder are stopped: the browser started here and any process
#     it started for the throwaway profile. No other process is stopped, the
#     operator's own Edge included: it runs with its own profile, and a print
#     handed to it would not change its command line. Command lines are read
#     with one CIM query on Windows and from /proc on Linux; on macOS none is
#     read, so nothing is stopped there.
#   - The temp folder is removed. One that cannot be (a browser still holding
#     it) is named, in the Reason of a failed conversion and as a warning after
#     a written PDF, because it can hold the browser's copy of the PDF.
#   - The bytes are written to the target through Set-TPSensitiveFileContent,
#     so the PDF gets the same owner-only protection as every other output.
#   - Only a browser named msedge/chrome/chromium (or Microsoft Edge / Google
#     Chrome on macOS) is accepted, including through TP_PDF_BROWSER.
#   - Not verified on Windows: the tests drive fake browsers (shell scripts)
#     and are skipped there, and Edge on Windows has not run them.
#
# Data consumed: one HTML file. Graph scopes / cmdlets used: none. No network.

function Find-TPPdfBrowser {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $nameOk = { param([string] $p) [System.IO.Path]::GetFileNameWithoutExtension($p) -match '\A(msedge|chrome|chromium|chromium-browser|google-chrome|google-chrome-stable|Microsoft Edge|Google Chrome|headless_shell|chrome-headless-shell)\z' }
    $override = [string]$env:TP_PDF_BROWSER
    if ($override) {
        if ((& $nameOk $override) -and (Test-Path -LiteralPath $override -PathType Leaf)) { return (Resolve-Path -LiteralPath $override).Path }
        Write-Verbose "TP_PDF_BROWSER is not a Chromium-based browser executable; ignored."
    }
    $candidates = [System.Collections.Generic.List[string]]::new()
    if ($IsWindows) {
        foreach ($root in @(${env:ProgramFiles(x86)}, $env:ProgramFiles, $env:LOCALAPPDATA) | Where-Object { $_ }) {
            $candidates.Add((Join-Path $root 'Microsoft\Edge\Application\msedge.exe'))
            $candidates.Add((Join-Path $root 'Google\Chrome\Application\chrome.exe'))
        }
    } elseif ($IsMacOS) {
        $candidates.Add('/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge')
        $candidates.Add('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
    } else {
        foreach ($n in 'microsoft-edge', 'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser') {
            $c = Get-Command $n -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($c) { $candidates.Add([string]$c.Source) }
        }
    }
    foreach ($c in $candidates) {
        if ((Test-Path -LiteralPath $c -PathType Leaf)) {
            # A package-manager wrapper (/usr/bin/microsoft-edge) is a link to the real binary.
            $real = (Get-Item -LiteralPath $c).ResolvedTarget
            $path = if ($real) { [string]$real } else { $c }
            if ((& $nameOk $path) -or (& $nameOk $c)) { return $path }
        }
    }
    return $null
}

# Runs the browser and waits, within TimeoutSeconds, for a finished PDF in
# WorkFolder (the rules above). Returns Bytes (a finished PDF) or a Reason.
function Invoke-TPPdfBrowser {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [string] $Browser,
        [Parameter(Mandatory)] [string] $HtmlPath,
        [Parameter(Mandatory)] [string] $WorkFolder,
        [Parameter(Mandatory)] [int] $TimeoutSeconds
    )
    $done = { param([byte[]] $Bytes, [string] $Reason) [ordered]@{ Bytes = $Bytes; Reason = $Reason } }
    $out = Join-Path $WorkFolder 'report.pdf'
    $psi = [System.Diagnostics.ProcessStartInfo]::new($Browser)
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $browserArgs = @(
        '--headless', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
        '--disable-extensions', '--disable-sync', '--disable-background-networking',
        '--host-resolver-rules=MAP * ~NOTFOUND',
        '--no-pdf-header-footer', '--print-to-pdf-no-header',
        "--user-data-dir=$(Join-Path $WorkFolder 'profile')", "--print-to-pdf=$out"
    )
    # The browser's sandbox refuses to start as root; that case is a CI
    # container, never an operator's workstation.
    if (-not $IsWindows -and (& id -u 2>$null) -eq '0') { $browserArgs += '--no-sandbox' }
    foreach ($a in $browserArgs) { $psi.ArgumentList.Add($a) }
    $psi.ArgumentList.Add(([System.Uri]::new((Resolve-Path -LiteralPath $HtmlPath).Path)).AbsoluteUri)

    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $msLeft = { [int][math]::Max(0, $TimeoutSeconds * 1000 - $clock.ElapsedMilliseconds) }
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEndAsync()
    $stderr = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
        try { $proc.Kill($true) } catch { Write-Verbose "Browser already exited: $($_.Exception.Message)" }
        return (& $done $null "The browser did not finish within $TimeoutSeconds seconds.")
    }
    # Out of the same timeout: a browser process that outlives the one started
    # can hold the pipes.
    $null = $stdout.Wait([math]::Min(5000, (& $msLeft)))
    $null = $stderr.Wait([math]::Min(5000, (& $msLeft)))

    # The process started is not always the one that prints: msedge.exe
    # on Windows exits with code 0 in about 220 ms and another Edge
    # process writes the PDF about 2 seconds later (probe, Edge 159,
    # 2026-12-12). So wait, within the same timeout, for a finished PDF:
    # %PDF- first, %%EOF last (PDF whitespace after it allowed), and the same
    # length in two reads. Shared read: the writer may hold it open.
    $pdfWhitespace = [char[]]@(0, 9, 10, 12, 13, 32)
    $lastLength = -1
    while ($true) {
        if (Test-Path -LiteralPath $out -PathType Leaf) {
            $read = $null
            try {
                $fs = [System.IO.FileStream]::new($out, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
                try { $ms = [System.IO.MemoryStream]::new(); $fs.CopyTo($ms); $read = $ms.ToArray() } finally { $fs.Dispose() }
            } catch [System.IO.IOException] { Write-Verbose "PDF not readable yet: $($_.Exception.Message)" }
            if ($null -ne $read -and $read.Length -gt 0) {
                if ($read.Length -eq $lastLength) {
                    if ($read.Length -lt 5 -or [System.Text.Encoding]::ASCII.GetString($read, 0, 5) -cne '%PDF-') {
                        return (& $done $null 'The browser wrote a file that is not a PDF.')
                    }
                    $n = [math]::Min(1024, $read.Length)
                    $tail = [System.Text.Encoding]::ASCII.GetString($read, $read.Length - $n, $n).TrimEnd($pdfWhitespace)
                    if ($tail.EndsWith('%%EOF', [System.StringComparison]::Ordinal)) { return (& $done $read '') }
                }
                $lastLength = $read.Length
            }
        }
        if ($clock.Elapsed.TotalSeconds -ge $TimeoutSeconds) { break }
        Start-Sleep -Milliseconds 250
    }
    if (Test-Path -LiteralPath $out -PathType Leaf) { return (& $done $null "The browser did not finish writing the PDF within $TimeoutSeconds seconds.") }
    return (& $done $null "The browser wrote no PDF within $TimeoutSeconds seconds (exit code $($proc.ExitCode)).")
}

# Stops the processes a failed conversion left running: only those whose
# command line names its unique temp folder (the throwaway --user-data-dir and
# the --print-to-pdf target are both inside it), each with its process tree.
# Returns how many were stopped.
function Stop-TPPdfWorkProcess {
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)] [string] $WorkFolder)
    $leaf = [System.IO.Path]::GetFileName($WorkFolder.TrimEnd([char[]]@('/', '\')))
    # Made by ConvertTo-TPPdf; any other name could widen the match.
    if ($leaf -cnotmatch '\Atp-pdf-[0-9a-f]{32}\z') { return 0 }
    $ids = [System.Collections.Generic.List[int]]::new()
    try {
        if ($IsWindows) {
            foreach ($p in @(Get-CimInstance -ClassName Win32_Process -Filter "CommandLine LIKE '%$leaf%'" -ErrorAction Stop)) { $ids.Add([int]$p.ProcessId) }
        } elseif ($IsLinux) {
            foreach ($dir in [System.IO.Directory]::GetDirectories('/proc')) {
                $name = [System.IO.Path]::GetFileName($dir)
                if ($name -notmatch '\A\d+\z') { continue }
                $cmd = ''
                # A process that exited, or one this account may not read, is not ours.
                try { $cmd = [System.IO.File]::ReadAllText((Join-Path $dir 'cmdline')) } catch { continue }
                if ($cmd.Contains($leaf)) { $ids.Add([int]$name) }
            }
        }
    } catch {
        Write-Verbose "The browser processes could not be listed: $($_.Exception.Message)"
        return 0
    }
    $stopped = 0
    foreach ($id in $ids) {
        if ($id -eq $PID) { continue }
        try { [System.Diagnostics.Process]::GetProcessById($id).Kill($true); $stopped++ }
        catch { Write-Verbose "Process $id had already exited: $($_.Exception.Message)" }
    }
    if ($stopped -gt 0) { Write-Verbose "Stopped $stopped browser process(es) left in $leaf." }
    return $stopped
}

# Removes the temp folder, trying three times half a second apart (a browser
# that is exiting can still hold its profile). Returns '' once it is gone,
# otherwise a sentence naming the folder.
function Remove-TPPdfWorkFolder {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $WorkFolder)
    $why = 'it is still there'
    foreach ($attempt in 1..3) {
        try { Remove-Item -LiteralPath $WorkFolder -Recurse -Force -ErrorAction Stop } catch { $why = $_.Exception.Message }
        if (-not (Test-Path -LiteralPath $WorkFolder)) { return '' }
        if ($attempt -lt 3) { Start-Sleep -Milliseconds 500 }
    }
    return "The temporary folder $WorkFolder could not be removed ($why). It can hold the browser's copy of the PDF; delete it."
}

function ConvertTo-TPPdf {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [string] $HtmlPath,
        [Parameter(Mandatory)] [string] $PdfPath,
        [ValidateRange(10, 600)] [int] $TimeoutSeconds = 90,
        [AllowEmptyString()] [string] $Browser = ''
    )
    $fail = { param([string] $why) [ordered]@{ Written = $false; Path = ''; Browser = $Browser; Reason = $why } }
    $work = ''
    try {
        if (-not (Test-Path -LiteralPath $HtmlPath -PathType Leaf)) { return (& $fail 'The HTML report was not found.') }
        if (-not $Browser) { $Browser = Find-TPPdfBrowser }
        if (-not $Browser) { return (& $fail 'No Microsoft Edge, Chrome or Chromium was found on this computer.') }

        $work = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-pdf-' + [guid]::NewGuid().ToString('N'))
        New-TPPrivateDirectory -Path $work   # the browser's copy of the report is in here
        $printed = Invoke-TPPdfBrowser -Browser $Browser -HtmlPath $HtmlPath -WorkFolder $work -TimeoutSeconds $TimeoutSeconds
        if ($null -eq $printed.Bytes) {
            $result = & $fail $printed.Reason
        } else {
            Set-TPSensitiveFileContent -Path $PdfPath -Bytes $printed.Bytes
            $result = [ordered]@{ Written = $true; Path = $PdfPath; Browser = $Browser; Reason = '' }
        }
    } catch {
        $result = & $fail "The PDF could not be produced: $($_.Exception.Message)"
    }
    if ($work) {
        # A failed conversion (timed out, unfinished, not a PDF) can leave the
        # browser running in its temp folder.
        if (-not $result.Written) { $null = Stop-TPPdfWorkProcess -WorkFolder $work }
        $left = Remove-TPPdfWorkFolder -WorkFolder $work
        if ($left -and $result.Written) { Write-Warning $left }
        elseif ($left) { $result.Reason = "$($result.Reason) $left" }
    }
    return $result
}
