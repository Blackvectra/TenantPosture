#Requires -Version 7.6
<#
.SYNOPSIS
    Test-TPNoClientData.ps1: fails when a tracked file looks like client data
    (assessment output, a certificate, or a mail domain nobody reviewed).

.DESCRIPTION
    Real client assessment output and real client domains and staff mailboxes
    were once committed to this public repository and stayed in its history
    for months. Gitleaks looks for secrets, not client data, so this check
    looks for the shape client data takes. It reads only tracked files
    (git ls-files), so ignored and untracked output never counts.

    1. Forbidden paths: an output/ folder anywhere in the path, the tool's own
       output names (*-results.json, *-email-results.json, *-signin-triage.*,
       *-email-incident.*, batch-summary-*.md) and certificates (*.pfx, *.pem).
    2. Domains: every e-mail address domain and every *.onmicrosoft.com name
       in a tracked text file must be reserved (.example, .test, .invalid,
       .localhost, .tld, example.com/.net/.org), a known service address the
       tool references, or a reviewed entry in tools/client-data-baseline.json
       ({ "domain": "...", "reason": "..." }). A baseline entry that matches
       nothing is stale and fails, so the list only shrinks.

    Binary files (a NUL byte in the first 8 KB) and files over 5 MB are not
    read; a skipped large file is named in the output. Matching is linear:
    bounded quantifiers and a regex timeout.

    Data keys: none. Graph scopes / cmdlets: none (offline; runs git ls-files).
    Exit codes: 0 nothing found, 1 findings.

.EXAMPLE
    ./tools/Test-TPNoClientData.ps1
.EXAMPLE
    . ./tools/Test-TPNoClientData.ps1 -DefinitionsOnly   # load the function for tests
#>
[CmdletBinding()]
param(
    [string] $Root = (Split-Path -Parent $PSScriptRoot),
    [string] $BaselinePath,
    [switch] $DefinitionsOnly
)

Set-StrictMode -Version Latest

$script:TPNcdMaxBytes = 5MB
$script:TPNcdTimeout  = [timespan]::FromSeconds(2)

# Each forbidden path rule: a regex over the forward-slash relative path and
# the reason it is forbidden.
$script:TPNcdForbiddenPaths = @(
    @{ Pattern = '(^|/)output/';                   Reason = 'an output/ folder holds assessment results for a real tenant' }
    @{ Pattern = '-results\.json$';                Reason = 'assessment results JSON (<tenant>-<timestamp>-results.json)' }
    @{ Pattern = '-email-results\.json$';          Reason = 'Email-IR results JSON (<user>-<timestamp>-email-results.json)' }
    @{ Pattern = '-signin-triage\.[a-z]+$';        Reason = 'sign-in triage output (<timestamp>-signin-triage.json/.html/.md)' }
    @{ Pattern = '-email-incident\.[a-z]+$';       Reason = 'Email-IR incident report (<timestamp>-email-incident.html/.md)' }
    @{ Pattern = '(^|/)batch-summary-[^/]*\.md$';  Reason = 'batch summary, which names every client' }
    @{ Pattern = '\.(pfx|pem)$';                   Reason = 'certificate or private key file' }
    @{ Pattern = '(^|/)Config/(baseline-exceptions|monthly-delta|group-naming|manual-review|ssp|physical-review|ai-readiness|profiles)/(?!(example\.(psd1|json)|EXAMPLE-example\.com-[0-9-]+\.psd1|README\.md)$)'
       Reason = 'one client''s (or practice''s) own configuration file; only the folder''s example is tracked' }
)

# Known service addresses the tool legitimately names (exact domain or a
# subdomain of it).
$script:TPNcdServiceDomains = @(
    'microsoft.com'            # Microsoft service and sender addresses
    'sharepointonline.com'     # Microsoft Loop / SharePoint notification sender
    'docusign.net'             # DocuSign's real sender, used as the benign lure contrast in Email-IR tests
    'dmarc.cyber.dhs.gov'      # CISA's DMARC aggregate-report address (BOD 18-01 / SCuBA MS.EXO.4.3v1)
    'users.noreply.github.com' # GitHub no-reply commit identities
    'anthropic.com'            # Co-Authored-By noreply trailer
)

function Get-TPNcdForbiddenPathReason {
    <#
    .SYNOPSIS
        Why a repository-relative path may never be tracked (one of the
        forbidden path rules above), or $null when no rule matches. The one
        definition of those rules: this check and the code review's data guard
        (AI/Get-TPCodeReviewSource.ps1), which refuses to send such a path, both
        call it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Path)
    $relN = $Path -replace '\\', '/'
    foreach ($rule in $script:TPNcdForbiddenPaths) {
        if ($relN -match $rule.Pattern) { return $rule.Reason }
    }
    return $null
}

function Test-TPNcdAllowedDomain {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Domain)
    $d = $Domain.ToLowerInvariant()
    if ($d -match '\.(example|test|invalid|localhost|tld)$') { return $true }
    foreach ($r in @('example.com', 'example.net', 'example.org') + $script:TPNcdServiceDomains) {
        if ($d -eq $r -or $d.EndsWith('.' + $r)) { return $true }
    }
    return $false
}

function ConvertTo-TPNcdTenantName {
    # A DKIM CNAME target or a contoso.mail.onmicrosoft.com routing name both
    # name the tenant label; judge that one name, not every host under it.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Domain)
    $parts = $Domain.ToLowerInvariant().Split('.')
    if ($parts.Count -lt 3 -or $parts[-2] -ne 'onmicrosoft' -or $parts[-1] -ne 'com') { return $Domain.ToLowerInvariant() }
    $label = $parts[-3]
    if ($label -eq 'mail' -and $parts.Count -ge 4) { $label = $parts[-4] }
    return ('{0}.onmicrosoft.com' -f $label)
}

function Test-TPNoClientData {
    <#
    .SYNOPSIS
        Returns one finding per forbidden path, unreviewed domain and stale
        baseline entry. Files defaults to git ls-files under Root.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Root,
        [string[]] $Files,
        [string] $BaselinePath
    )
    $findings = [System.Collections.Generic.List[object]]::new()
    $notes    = [System.Collections.Generic.List[string]]::new()

    if (-not $PSBoundParameters.ContainsKey('Files')) {
        $raw = & git -C $Root ls-files -z
        if ($LASTEXITCODE -ne 0) { throw "git ls-files failed under '$Root'." }
        $Files = @(($raw -join '') -split "`0" | Where-Object { $_ })
    }
    if (-not $BaselinePath) { $BaselinePath = Join-Path $Root 'tools/client-data-baseline.json' }

    $baseline = @{}
    if (Test-Path -LiteralPath $BaselinePath) {
        $json = Get-Content -LiteralPath $BaselinePath -Raw | ConvertFrom-Json
        foreach ($e in @($json.entries)) {
            $dom = [string]$e.domain
            if (-not $dom -or -not [string]$e.reason) {
                $findings.Add([pscustomobject]@{ Kind = 'BaselineInvalid'; Path = 'tools/client-data-baseline.json'; Line = 0; Value = $dom; Message = 'baseline entry needs both domain and reason' })
                continue
            }
            $baseline[$dom.ToLowerInvariant()] = $false
        }
    }

    $opts    = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    $emailRx = [regex]::new('(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?<d>[A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24})(?![A-Za-z0-9-])', $opts, $script:TPNcdTimeout)
    $tenRx   = [regex]::new('(?<![A-Za-z0-9._-])(?<d>[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63}){0,4}\.onmicrosoft\.com)(?![A-Za-z0-9-])', $opts, $script:TPNcdTimeout)

    foreach ($rel in $Files) {
        $relN = $rel -replace '\\', '/'
        if ($relN -match '(^|/)\.git/') { continue }
        $forbidden = Get-TPNcdForbiddenPathReason -Path $relN
        if ($forbidden) {
            $findings.Add([pscustomobject]@{ Kind = 'ForbiddenPath'; Path = $relN; Line = 0; Value = $relN; Message = "forbidden path: $forbidden. Remove it from the index (git rm --cached) and keep it out of the repository." })
        }
        $full = Join-Path $Root $rel
        $info = [System.IO.FileInfo]::new($full)
        if (-not $info.Exists) { continue }
        if ($info.Length -gt $script:TPNcdMaxBytes) { $notes.Add("skipped (over 5 MB): $relN"); continue }
        $bytes = [System.IO.File]::ReadAllBytes($full)
        $probe = [Math]::Min($bytes.Length, 8192)
        if ($probe -gt 0 -and [Array]::IndexOf($bytes, [byte]0, 0, $probe) -ge 0) { continue }
        $text  = [System.Text.Encoding]::UTF8.GetString($bytes)
        $lines = $text -split "`r?`n"
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            if ($line.IndexOf('@') -lt 0 -and $line.IndexOf('onmicrosoft', [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
            $hits = [System.Collections.Generic.List[string]]::new()
            foreach ($m in $emailRx.Matches($line)) { $hits.Add($m.Groups['d'].Value.ToLowerInvariant()) }
            foreach ($m in $tenRx.Matches($line))   { $hits.Add($m.Groups['d'].Value.ToLowerInvariant()) }
            foreach ($hit in $hits) {
                $d = ConvertTo-TPNcdTenantName -Domain $hit
                if (Test-TPNcdAllowedDomain -Domain $d) { continue }
                if ($baseline.ContainsKey($d)) { $baseline[$d] = $true; continue }
                $findings.Add([pscustomobject]@{ Kind = 'Domain'; Path = $relN; Line = $i + 1; Value = $d; Message = "unreviewed domain '$d': replace with a placeholder (contoso.com, *.example) or add a reviewed entry to tools/client-data-baseline.json" })
            }
        }
    }

    foreach ($k in @($baseline.Keys | Sort-Object)) {
        if (-not $baseline[$k]) {
            $findings.Add([pscustomobject]@{ Kind = 'StaleBaseline'; Path = 'tools/client-data-baseline.json'; Line = 0; Value = $k; Message = "stale baseline entry '$k' matches nothing in the tracked files; remove it" })
        }
    }

    [pscustomobject]@{ Findings = @($findings); Notes = @($notes) }
}

if ($DefinitionsOnly) { return }

$result = Test-TPNoClientData -Root $Root -BaselinePath $BaselinePath
foreach ($n in $result.Notes) { Write-Output "NOTE: $n" }
foreach ($f in $result.Findings) {
    $loc = if ($f.Line -gt 0) { "$($f.Path):$($f.Line)" } else { $f.Path }
    Write-Output "${loc}: $($f.Message)"
}
if ($result.Findings.Count -gt 0) {
    Write-Output "FAILED: $($result.Findings.Count) client-data finding(s)."
    exit 1
}
Write-Output 'OK: no client data found in tracked files.'
exit 0
