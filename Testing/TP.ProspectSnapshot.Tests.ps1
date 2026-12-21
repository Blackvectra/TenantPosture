#Requires -Version 7.6
#
# TP.ProspectSnapshot.Tests.ps1
#
# Guards the prospect snapshot: Lib/Get-TPProspectSnapshot.ps1,
# Publishers/Publish-TPProspectSnapshot.ps1, New-TPProspectSnapshot.ps1 and
# Invoke-TPAssessment.ps1 -ProspectSnapshot:
#   - it is a view: building and publishing it changes no finding and no score
#   - top findings: Get-TPScoringFindings, Gap and Partial only, by severity
#     with Gap before Partial, at most five, the rest counted
#   - a tenant with unassessed controls lists them by scope bucket and shows
#     the maturity label as provisional
#   - no UPN or account display name reaches the page, a short one included
#     (matched as a whole word); a value whose account names were not read is
#     not shown
#   - the offline script scopes controls with the license profile from the
#     file's own SubscribedSkus, unknown when that read did not succeed
#   - the summary prints on one sheet and the trace on a second (compact
#     print stylesheet; a real print in headless Chromium when one is present)
#   - the trace follows the first top finding through five steps, names no
#     account, never shows the finding's Detail, and states how complete each
#     count is ("at least", "not established", "not determined")
#   - the page's own words never say compliant, secure, safe or "no issues found"
#   - a results file from before a field existed still renders
#   - the closing section comes from the profile, or says contact is not configured
#   - a partial or quick run and an incident-response file are refused
# Data keys consumed: synthetic raw data only (contoso.example placeholders).
# Graph scopes / cmdlets: none (stubs only).

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:Mod = Get-Module TenantPosture
    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-pss-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $null = [IO.Directory]::CreateDirectory($script:Tmp)
    $script:Now = [datetime]::new(2030, 6, 15, 12, 0, 0, [DateTimeKind]::Utc)
    $script:Banned = & $script:Mod { Get-TPProspectSnapshotBannedPattern }

    # Real controls, chosen by their own severity, so controls.json is read.
    $controls = @(Get-TPControlDefinitions)
    $links = & $script:Mod { Get-TPControlLinkMap }
    $used = [System.Collections.Generic.List[string]]::new()
    $take = {
        param([string] $Sev)
        $id = @($controls | Where-Object { $_.Severity -eq $Sev -and $_.ControlId -notin $used -and -not $links.ContainsKey([string]$_.ControlId) -and $_.BusinessRisk } | Select-Object -First 1)[0].ControlId
        $used.Add($id); $id
    }
    $script:Id = [ordered]@{
        C1 = & $take 'Critical'; C2 = & $take 'Critical'; H1 = & $take 'High'; H2 = & $take 'High'
        M1 = & $take 'Medium'; M2 = & $take 'Medium'; L1 = & $take 'Low'
        S1 = & $take 'High'; E1 = & $take 'Medium'; N1 = & $take 'Low'
    }
    foreach ($k in $script:Id.Keys) { $script:Id[$k] | Should -Not -BeNullOrEmpty -Because "a control for case $k" }

    $script:Upn = 'jane.sentinel@contoso.example'
    $script:DisplayName = 'Zedekiah Sentinelname'
    $mk = {
        param($id, $state, $sev, $cv = '', $detail = 'fixture detail')
        [pscustomobject]@{ ControlId = $id; State = $state; Severity = $sev; Title = "t $id"; Category = 'Test'; Detail = $detail; CurrentValue = $cv; Remediation = ''; FrameworkIds = @() }
    }
    $script:Findings = @(
        (& $mk $script:Id.C1 'Partial' 'Critical' 'plain current value one')
        (& $mk $script:Id.C2 'Gap' 'Critical' "Permanent: $($script:UpN)")
        (& $mk $script:Id.H1 'Gap' 'High' "Permanent: $($script:DisplayName), Another Person")
        (& $mk $script:Id.H2 'Partial' 'High' 'plain current value two')
        (& $mk $script:Id.M1 'Gap' 'Medium')
        (& $mk $script:Id.M2 'Gap' 'Medium')
        (& $mk $script:Id.L1 'Partial' 'Low')
        (& $mk $script:Id.S1 'Satisfied' 'High')
        (& $mk $script:Id.E1 'Error' 'Medium' '' 'Evaluator threw')
        (& $mk $script:Id.N1 'NotApplicable' 'Low' '' 'EXO data not collected.')
    )
    $script:Raw = @{
        'AAD-Users' = @{ Success = $true; Data = @{
            SectionStatus = @{ Users = 'Collected' }
            Users = @(@{ Id = '1'; DisplayName = $script:DisplayName; UserPrincipalName = 'zed@contoso.example'; AccountEnabled = $true },
                      @{ Id = '2'; DisplayName = 'Jane Sentinel'; UserPrincipalName = $script:Upn; AccountEnabled = $true }) } }
    }
    $script:Coverage = @{ 'AAD-Users' = @{ Status = 'Collected'; Note = '' } }
    $script:Meta = @{ TenantDomain = 'contoso.example'; TenantId = 'aaaaaaaa-1111-4111-8111-000000000001'; AssessmentTime = $script:Now.AddHours(-1).ToString('o'); ToolVersion = '4.14.3'; Operator = 'operator@msp.example' }
    $script:Build = {
        param([object] $Meta = $script:Meta, [object[]] $Findings = $script:Findings, [object] $Raw = $script:Raw, [object] $ChangeImpact = $null)
        $scope = Get-TPAssessmentScope -Findings $Findings -Coverage $script:Coverage -RawData $Raw -SelectedControls $null
        $mat = Get-TPMaturityTier -Findings $Findings -Coverage $script:Coverage -RawData $Raw
        Get-TPProspectSnapshot -Findings $Findings -Metadata $Meta -Scope $scope -Maturity $mat -AccountNames (Get-TPProspectAccountNames -RawData $Raw) -ChangeImpact $ChangeImpact
    }
    $script:M = & $script:Build
    $script:Brand = @{ CompanyName = 'Example Managed IT'; Email = 'hello@msp.example'; Phone = '555 0100'; Website = 'www.msp.example'; ProspectOffer = 'A walkthrough of these results.'; PrimaryColor = '#2563eb' }
    $script:Files = Publish-TPProspectSnapshot -Model $script:M -OutputPath (Join-Path $script:Tmp 'real-prospect-snapshot.html') -Brand $script:Brand -GeneratedAt $script:Now
    $script:Html = Get-Content -LiteralPath $script:Files.Html -Raw
    $script:Md = Get-Content -LiteralPath $script:Files.Markdown -Raw

    # A results file as Invoke-TPAssessment.ps1 writes it.
    $script:WriteResults = {
        param([string] $Name, [object] $Body)
        $p = Join-Path $script:Tmp $Name
        $Body | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $p -Encoding utf8
        $p
    }
    $script:RunScript = {
        param([string] $Results, [string] $Out)
        $cmd = "& '$(Join-Path $script:RepoRoot 'New-TPProspectSnapshot.ps1')' -ResultsPath '$Results' -OutputPath '$Out'; exit `$LASTEXITCODE"
        $text = (& (Get-Process -Id $PID).Path -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String) -replace "\e\[[0-9;]*m", ''
        [pscustomobject]@{ Code = $LASTEXITCODE; Text = $text }
    }
}

# Which headless browser can print here, decided at discovery so -Skip can
# read it (as TP.HipaaClientReport.Tests.ps1 does).
BeforeDiscovery {
    $script:Headless = @(
        $env:TP_PDF_BROWSER,
        '/opt/pw-browsers/chromium_headless_shell-1243/chrome-headless-shell-linux64/chrome-headless-shell'
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
}

AfterAll {
    if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Module 'TenantPosture' -Force -ErrorAction SilentlyContinue
}

Describe 'Prospect snapshot: a view, not a verdict' {
    It 'building and publishing it changes no finding and no score' {
        Clear-TPState
        foreach ($k in $script:Raw.Keys) { Set-TPRawData -Key $k -Data $script:Raw[$k] }
        foreach ($f in $script:Findings) {
            Add-TPFinding -ControlId $f.ControlId -State $f.State -Category 'Identity' -Title $f.Title -Severity $f.Severity -Detail $f.Detail -CurrentValue $f.CurrentValue
        }
        $before = @(Get-TPFindings) | ConvertTo-Json -Depth 10
        $scoreBefore = (Get-TPCoverageScore -Findings @(Get-TPFindings)) | ConvertTo-Json -Depth 10
        $live = @(Get-TPFindings)
        $m = Get-TPProspectSnapshot -Findings $live -Metadata $script:Meta -Scope (Get-TPAssessmentScope -Findings $live) `
            -Maturity (Get-TPMaturityTier -Findings $live) -AccountNames (Get-TPProspectAccountNames -RawData (Get-TPRawData))
        $null = Publish-TPProspectSnapshot -Model $m -OutputPath (Join-Path $script:Tmp 'view.html') -GeneratedAt $script:Now
        (@(Get-TPFindings) | ConvertTo-Json -Depth 10) | Should -Be $before
        ((Get-TPCoverageScore -Findings @(Get-TPFindings)) | ConvertTo-Json -Depth 10) | Should -Be $scoreBefore
        Clear-TPState
    }
    It 'adds no control: no control in controls.json and no evaluator names the view' {
        (Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config/controls.json') -Raw) | Should -Not -Match 'Prospect'
        @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'Evaluators') -Filter '*.ps1' -Recurse | Select-String -Pattern 'Prospect').Count | Should -Be 0
        (Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib/Get-TPProspectSnapshot.ps1') -Raw) | Should -Not -Match '(Add-TPFinding|Set-TPRawData|Register-TPCoverage|Register-TPException)\s+-'
    }
}

Describe 'Prospect snapshot: top findings' {
    It 'lists Gap and Partial controls by severity, Gap before Partial, at most five, and counts the rest' {
        @($script:M.TopFindings | ForEach-Object { $_.ControlId }) | Should -Be @($script:Id.C2, $script:Id.C1, $script:Id.H1, $script:Id.H2, $script:Id.M1)
        $script:M.OpenTotal | Should -Be 7
        $script:M.MoreOpen | Should -Be 2
        $script:Html | Should -Match '2 more open finding\(s\) are in the full report'
    }
    It 'never lists a Satisfied, Error or NotApplicable control as a finding' {
        $ids = @($script:M.TopFindings | ForEach-Object { $_.ControlId })
        $ids | Should -Not -Contain $script:Id.S1
        $ids | Should -Not -Contain $script:Id.E1
        $ids | Should -Not -Contain $script:Id.N1
    }
    It 'gives each one the business risk from controls.json and the current value where it names nobody' {
        $c1 = @($script:M.TopFindings | Where-Object { $_.ControlId -eq $script:Id.C1 })[0]
        $c1.BusinessRisk | Should -Be ([string](Get-TPControlById -ControlId $script:Id.C1).BusinessRisk)
        $c1.CurrentValue | Should -Be 'plain current value one'
        $script:Html | Should -Match 'plain current value one'
    }
    It 'uses the scoring set: linked controls are counted once' {
        (Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib/Get-TPProspectSnapshot.ps1') -Raw) | Should -Match 'Get-TPScoringFindings -Findings'
    }
}

Describe 'Prospect snapshot: evidence completeness' {
    It 'lists the unassessed controls by scope bucket, and the buckets account for every unscored control' {
        $script:M.ScopeRead | Should -BeTrue
        $script:M.BucketSum | Should -Be $script:M.UnscoredControls
        $script:M.UnscoredControls | Should -BeGreaterThan 0
        @($script:M.NotAssessed | ForEach-Object { $_.Bucket }) | Should -Contain 'CollectionIncomplete'
        @($script:M.NotAssessed | ForEach-Object { $_.Bucket }) | Should -Contain 'NoResult'
        @($script:M.NotAssessed | ForEach-Object { $_.Bucket }) | Should -Contain 'Errors'
        $script:Html | Should -Match 'could not be assessed because the data they need did not collect'
        $script:Html | Should -Match "$($script:M.ScoredControls) of $($script:M.TotalControls)"
    }
    It 'shows the maturity label as provisional when the evidence is incomplete, in Get-TPMaturityTier''s words' {
        $script:M.Provisional | Should -BeTrue
        $script:M.MaturityLabel | Should -Match '\(provisional: evidence incomplete\)'
        $script:Html | Should -Match 'provisional: evidence incomplete'
        $script:Html | Should -Match 'Provisional'
        $script:Md | Should -Match 'provisional because the evidence is incomplete'
    }
    It 'with every finding a verdict and every collection complete, the label is not provisional' {
        $clean = @($script:Findings | Where-Object { $_.State -in @('Gap', 'Partial', 'Satisfied') })
        $m = & $script:Build -Findings $clean
        $m.Provisional | Should -BeFalse
        $m.MaturityLabel | Should -Not -Match 'provisional'
    }
    It 'always says what the review does not read' {
        $script:Html | Should -Match 'reads Microsoft 365 tenant configuration only'
    }
}

Describe 'Prospect snapshot: no account is named' {
    It 'no UPN and no account display name reaches the page' {
        foreach ($text in $script:Html, $script:Md) {
            $text | Should -Not -Match ([regex]::Escape($script:Upn))
            $text | Should -Not -Match 'zed@contoso\.example'
            $text | Should -Not -Match ([regex]::Escape($script:DisplayName))
            $text | Should -Not -Match 'operator@msp\.example|fixture detail|aaaaaaaa-1111'
        }
        $c2 = @($script:M.TopFindings | Where-Object { $_.ControlId -eq $script:Id.C2 })[0]
        $c2.CurrentValue | Should -BeNullOrEmpty
        $c2.CurrentValueNote | Should -Match 'names accounts'
        $h1 = @($script:M.TopFindings | Where-Object { $_.ControlId -eq $script:Id.H1 })[0]
        $h1.CurrentValue | Should -BeNullOrEmpty
    }
    It 'no address of any kind from the tenant: the only @ on the page is the practice''s own contact' {
        $addresses = @([regex]::Matches($script:Html + $script:Md, '[\w.+-]+@[\w-]+(\.[\w-]+)+') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        $addresses | Should -Be @('hello@msp.example')
    }
    It 'a short account name (under three characters) is screened as a whole word, without masking every value' {
        $raw = @{ 'AAD-Users' = @{ Success = $true; Data = @{ SectionStatus = @{ Users = 'Collected' }
            Users = @(@{ Id = '1'; DisplayName = 'Al'; UserPrincipalName = 'al@contoso.example'; AccountEnabled = $true }) } } }
        $names = Get-TPProspectAccountNames -RawData $raw
        $names.Names | Should -Contain 'Al'
        $shown = { param([string] $v) & $script:Mod { param($v, $n) ConvertTo-TPProspectValue -Value $v -AccountNames $n } $v $names }
        (& $shown 'Break-glass owner: Al').Value | Should -BeNullOrEmpty
        (& $shown 'Break-glass owner: Al').Note | Should -Match 'names accounts'
        (& $shown 'Owner (AL), permanent').Value | Should -BeNullOrEmpty
        (& $shown 'Total: 12 policies, all enabled').Value | Should -Be 'Total: 12 policies, all enabled' -Because '"al" inside a word is not the name'
    }
    It 'a one-character account name hides only a value that is nothing but that name' {
        $raw = @{ 'AAD-Users' = @{ Success = $true; Data = @{ SectionStatus = @{ Users = 'Collected' }
            Users = @(@{ Id = '1'; DisplayName = 'A'; UserPrincipalName = 'a@contoso.example'; AccountEnabled = $true }) } } }
        $names = Get-TPProspectAccountNames -RawData $raw
        $shown = { param([string] $v) & $script:Mod { param($v, $n) ConvertTo-TPProspectValue -Value $v -AccountNames $n } $v $names }
        (& $shown 'Grant a role to every guest').Value | Should -Be 'Grant a role to every guest' -Because 'one letter names nobody'
        (& $shown ' a ').Value | Should -BeNullOrEmpty
    }
    It 'when the account names were not read, a value is not shown' {
        $m = & $script:Build -Raw @{}
        foreach ($t in $m.TopFindings) { $t.CurrentValue | Should -BeNullOrEmpty }
        @($m.TopFindings)[1].CurrentValueNote | Should -Match 'were not read'
    }
}

Describe 'Prospect snapshot: what the page says' {
    It 'the page''s own words never say compliant, secure, safe or no issues found' {
        # Data text (titles, business risk, values) is replaced so this judges
        # the page's own words, with and without findings.
        $neutral = & $script:Build
        foreach ($t in $neutral.TopFindings) { $t.Title = 'DATA'; $t.BusinessRisk = 'DATA'; $t.CurrentValue = 'DATA' }
        # The trace's catalog and tenant text is data too (a remediation can
        # say "compliant device"); its own words are judged.
        foreach ($k in 'Title', 'Risk', 'ReadText', 'Found', 'Required', 'Fix') { $neutral.Trace[$k] = 'DATA' }
        $none = & $script:Build -Findings @($script:Findings | Where-Object { $_.State -notin @('Gap', 'Partial') })
        foreach ($m in $neutral, $none) {
            foreach ($brand in $script:Brand, @{ CompanyName = 'Example Managed IT' }) {
                $f = Publish-TPProspectSnapshot -Model $m -OutputPath (Join-Path $script:Tmp ('words-' + [guid]::NewGuid().ToString('N') + '.html')) -Brand $brand -GeneratedAt $script:Now
                $text = (Get-Content -LiteralPath $f.Html -Raw) + "`n" + (Get-Content -LiteralPath $f.Markdown -Raw)
                $text | Should -Not -Match $script:Banned
            }
        }
        $none.TopFindings.Count | Should -Be 0
    }
    It 'the banned pattern covers each word the brief names' {
        foreach ($w in 'compliant', 'Secure', 'safe', 'No issues found') { $w | Should -Match $script:Banned }
        'security' | Should -Not -Match $script:Banned
    }
    It 'closes with the profile''s contact and offer' {
        $script:Html | Should -Match 'A walkthrough of these results\.'
        $script:Html | Should -Match 'hello@msp\.example'
        $script:Html | Should -Match 'href="https://www\.msp\.example/" rel="noopener noreferrer"'
        $script:Md | Should -Match 'Phone: 555 0100'
    }
    It 'with no contact configured, says so and prints no offer' {
        $f = Publish-TPProspectSnapshot -Model $script:M -OutputPath (Join-Path $script:Tmp 'nocontact.html') -Brand @{ CompanyName = '' } -GeneratedAt $script:Now
        $h = Get-Content -LiteralPath $f.Html -Raw
        $h | Should -Match 'Contact details are not configured in this profile'
        $h | Should -Not -Match 'walkthrough'
    }
    It 'renders in light and dark mode, loads nothing and keeps every section on one printed page' {
        $script:Html | Should -Match 'prefers-color-scheme:\s*dark'
        $script:Html | Should -Match 'color-scheme" content="light dark"'
        $script:Html | Should -Match "default-src 'none'"
        $script:Html | Should -Not -Match '(?i)<script|<link'
        ([regex]::Matches($script:Html, '<section class="tp-section tp-section--first"')).Count | Should -Be 4
    }
    It 'opts into the theme''s compact print stylesheet, which fits the page on one sheet' {
        $script:Html | Should -Match '<main class="tp-page tp-print-compact">'
        $script:Html | Should -Match '@page tp-compact\{margin:9mm\}'
        $script:Html | Should -Match '\.tp-print-compact\{page:tp-compact;font-size:8pt'
        # The other deliverables on the theme keep their print layout.
        $theme = Get-TPReportTheme -Brand @{ CompanyName = 'X' }
        & $script:Mod { param($t) New-TPThemeDocument -Title 'x' -Theme $t -BodyHtml '' } $theme | Should -Match '<main class="tp-page">'
    }
    It 'prints the summary on one page and the trace on a second, with five long findings and every scope bucket (headless Chromium)' -Skip:(-not $script:Headless) -ForEach @(@{ Browser = $script:Headless }) {
        # The worst case the page can hold: the five longest business-risk
        # statements in controls.json, a long current value, every bucket
        # line, errors, incomplete collections, a provisional label and a
        # full contact block.
        $defs = @(Get-TPControlDefinitions | Where-Object { $_.BusinessRisk } | Sort-Object { $_.BusinessRisk.Length } -Descending | Select-Object -First 5)
        $findings = @($defs | ForEach-Object { [pscustomobject]@{ ControlId = $_.ControlId; State = 'Gap'; Severity = 'Critical'; Title = $_.Title; Category = 'x'; Detail = 'd'; CurrentValue = '' } })
        $m = Get-TPProspectSnapshot -Findings $findings -Metadata @{ TenantDomain = 'contoso-longtenantname.example'; AssessmentTime = $script:Now.ToString('o'); ToolVersion = '4.14.3' } -Scope $null -Maturity $null -AccountNames @{ Read = $true; Names = @() }
        $lines = & $script:Mod { Get-TPProspectSnapshotBucketLines }
        $na = @(foreach ($k in $lines.Keys) { [ordered]@{ Bucket = $k; Count = 12; Text = "12 control(s) $($lines[$k])" } })
        $na += [ordered]@{ Bucket = 'Errors'; Count = 3; Text = '3 control(s) raised an error during evaluation; their true state is unknown.' }
        $na += [ordered]@{ Bucket = 'CoverageIssues'; Count = 4; Text = '4 data collection(s) did not complete. A control that reads them may have judged incomplete data.' }
        $m.ScopeRead = $true; $m.TotalControls = 254; $m.ScoredControls = 120; $m.UnscoredControls = 134; $m.NotAssessed = $na
        $m.MaturityRecorded = $true; $m.MaturityLabel = 'Managed (provisional: evidence incomplete)'; $m.Provisional = $true; $m.Score = 61
        $m.Qualification = '3 finding(s) produced no verdict (Error); incomplete collection: EXO-MailboxConfig (Partial), Purview (Failed), SharePoint (Partial), Intune SectionStatus Truncated.'
        $m.OpenTotal = 25; $m.MoreOpen = 20
        foreach ($t in $m.TopFindings) { $t.CurrentValue = 'Security defaults off; 3 of 7 Conditional Access policies in report-only mode; legacy authentication not blocked for 12 service accounts' }
        $brand = @{ CompanyName = 'Example Managed IT Services, LLC'; Email = 'hello@msp.example'; Phone = '555 0100'; Website = 'www.msp.example'; ProspectOffer = 'A free 30-minute walkthrough of these results with a senior engineer, and a fixed-price quote for the top three items.'; PrimaryColor = '#2563eb' }
        # The trace's longest case: a long remediation and every count shape.
        $m.Trace.Fix = 'x' * 400; $m.Trace.Found = 'y' * 200; $m.Trace.Required = 'z' * 200
        $m.Trace.Impact = [ordered]@{ Known = $true; Tier = 'CouldBreakAccounts'; Line = 'l' * 160; Summary = 's' * 300; Unseen = 'u' * 300
            Counts = @(foreach ($i in 1..4) { [ordered]@{ Label = "Accounts of kind $i"; Text = 'at least 12 account(s); the read did not complete, so there may be more' } }) }
        $pages = {
            param($Model, [string] $Name)
            $files = Publish-TPProspectSnapshot -Model $Model -OutputPath (Join-Path $script:Tmp "$Name.html") -Brand $brand -GeneratedAt $script:Now
            $r = ConvertTo-TPPdf -HtmlPath $files.Html -PdfPath (Join-Path $script:Tmp "$Name.pdf") -Browser $Browser -TimeoutSeconds 60
            $r.Written | Should -BeTrue -Because $r.Reason
            $pdf = [System.IO.File]::ReadAllText($r.Path, [System.Text.Encoding]::Latin1)
            ([regex]::Matches($pdf, '/Type\s*/Page(?![s\w])')).Count
        }
        # The summary alone fits one sheet; the trace adds exactly one.
        $withTrace = & $pages $m 'print-worst'
        $m.Trace = [ordered]@{ Available = $false; Note = 'x' }
        & $pages $m 'print-worst-notrace' | Should -Be 1
        $withTrace | Should -Be 2
    }
    It 'escapes hostile text' {
        $m = & $script:Build
        @($m.TopFindings)[0].BusinessRisk = '<script>alert(1)</script>[x](javascript:y)'
        $f = Publish-TPProspectSnapshot -Model $m -OutputPath (Join-Path $script:Tmp 'hostile.html') -Brand @{ CompanyName = 'X'; Website = 'javascript:alert(1)'; ProspectOffer = '<img src=x>' }
        $h = Get-Content -LiteralPath $f.Html -Raw
        $h | Should -Not -Match '<script>alert|<img src|href="javascript'
        (Get-Content -LiteralPath $f.Markdown -Raw) | Should -Not -Match '(?<!\\)\[x(?<!\\)\]\('
    }
}

Describe 'Prospect snapshot: refusals' {
    It 'refuses a partial run' {
        $meta = $script:Meta.Clone(); $meta['ControlSelection'] = @{ Partial = $true; SelectedCount = 1; TotalControls = 254; SelectedControlIds = @('AAD-1.2') }
        $m = & $script:Build -Meta $meta
        $m.Available | Should -BeFalse
        $m.Refused | Should -BeTrue
        $m.Note | Should -Match 'partial run'
        { Publish-TPProspectSnapshot -Model $m -OutputPath (Join-Path $script:Tmp 'x.html') } | Should -Throw '*not generated*'
    }
    It 'refuses a quick scan' {
        $meta = $script:Meta.Clone(); $meta['QuickScan'] = $true
        (& $script:Build -Meta $meta).Note | Should -Match 'quick scan'
    }
}

Describe 'Prospect snapshot: the trace of one finding' {
    BeforeAll {
        # A change-impact view in Get-TPChangeImpact's shape. The accounts in
        # its blocks carry names, which must never reach the page.
        $script:Block = {
            param([string] $Label, [string] $Status, [int] $Count, [bool] $Complete, [string] $Role = 'WouldBreak')
            $acc = @(foreach ($i in 1..$Count) { [ordered]@{ DisplayName = "Blocked Person$i"; UserPrincipalName = "blocked$i@contoso.example"; ObjectId = "id-$i"; Detail = 'x' } })
            [ordered]@{ Type = 'T'; Label = $Label; Role = $Role; Status = $Status; Complete = $Complete; Count = $Count; Accounts = $acc; NotShown = 0; Note = 'note naming Blocked Person1' }
        }
        $script:CI = {
            param([string] $Tier, [object] $Item)
            $v = [ordered]@{ Available = $true; ImplementNow = @(); NeedsPlanning = @(); CouldBreakAccounts = @(); LicenseDecision = @() }
            $v[$Tier] = @($Item)
            $v
        }
        $script:TopId = $script:Id.C2
    }
    It 'traces the first finding the page lists, in five steps, on its own printed page' {
        $script:M.Trace.Available | Should -BeTrue
        $script:M.Trace.ControlId | Should -Be @($script:M.TopFindings)[0].ControlId
        $script:M.Trace.ControlId | Should -Be $script:TopId
        foreach ($step in 'The risk', 'What the review read', 'Why it is open', 'Who a fix affects', 'The fix') {
            $script:Html | Should -Match ([regex]::Escape("<strong>$step.</strong>"))
            $script:Md | Should -Match ([regex]::Escape("**$step.**"))
        }
        # Not -First: the theme starts it on a new printed page.
        $script:Html | Should -Match '<section class="tp-section" id="trace"'
        $script:Html | Should -Match 'not a finding chosen for this page'
    }
    It 'states the risk with the control''s MITRE ATT&CK techniques' {
        $def = Get-TPControlDefinitions | Where-Object ControlId -eq $script:TopId
        $script:M.Trace.Risk | Should -Be $def.BusinessRisk
        @($script:M.Trace.Techniques) | Should -Be @(@($def.References.MITRE) | Where-Object { $_ -match '\AT\d{4}(\.\d{3})?\z' })
    }
    It 'shows no account in what it read, and never the finding''s Detail' {
        $script:M.Trace.Found | Should -BeNullOrEmpty
        $script:M.Trace.FoundNote | Should -Match 'names accounts'
        $script:M.Trace.Why | Should -Match 'finding is a Gap'
        foreach ($text in $script:Html, $script:Md) { $text | Should -Not -Match 'fixture detail' }
        $p = & $script:Build -Findings @($script:Findings | ForEach-Object { $c = $_.PSObject.Copy(); if ($c.ControlId -eq $script:Id.C2) { $c.State = 'Satisfied' }; $c })
        $p.Trace.ControlId | Should -Be $script:Id.C1
        $p.Trace.Why | Should -Match 'Partial\. It counts as half met'
    }
    It 'says which reads the finding stands on and whether they completed' {
        $def = Get-TPControlDefinitions | Where-Object ControlId -eq $script:TopId
        $dep = @(& $script:Mod { param($d) Split-TPCollectorDependency $d } $def.CollectorDependency)[0]
        $item = @($script:M.TopFindings)[0]
        $f = $script:Findings | Where-Object ControlId -eq $script:TopId
        $names = Get-TPProspectAccountNames -RawData $script:Raw
        $t = & $script:Mod { param($i, $f, $d, $n, $dep) Get-TPProspectTrace -Item $i -Finding $f -Definition $d -Maturity ([ordered]@{ IncompleteCollectors = @("$dep.Users (Truncated)", 'Unrelated (Failed)') }) -ChangeImpact $null -AccountNames $n } $item $f $def $names $dep
        $t.ReadText | Should -Match ([regex]::Escape("Recorded as incomplete in this run: $dep.Users (Truncated)"))
        $t.ReadText | Should -Not -Match 'Unrelated'
        $t.ReadText | Should -Match 'more may exist'
        $t = & $script:Mod { param($i, $f, $d, $n) Get-TPProspectTrace -Item $i -Finding $f -Definition $d -Maturity ([ordered]@{ IncompleteCollectors = @() }) -ChangeImpact $null -AccountNames $n } $item $f $def $names
        $t.ReadText | Should -Match 'None of these reads was recorded as incomplete'
        $t = & $script:Mod { param($i, $f, $d, $n) Get-TPProspectTrace -Item $i -Finding $f -Definition $d -Maturity $null -ChangeImpact $null -AccountNames $n } $item $f $def $names
        $t.ReadText | Should -Match 'was not determined for this run'
    }
    It 'with no change-impact view, says who a fix affects was not determined' {
        $script:M.Trace.Impact.Known | Should -BeFalse
        $script:Html | Should -Match 'Who a fix affects was not determined in this run\.'
    }
    It 'counts the accounts a fix could lock out, saying how complete each read was and naming none' {
        $item = [ordered]@{ ControlId = $script:TopId; Why = 'Users not yet registered cannot sign in.'; Unseen = 'Accounts outside this tenant.'
            Evidence = @(
                (& $script:Block 'Users not registered for MFA' 'Named' 3 $true),
                (& $script:Block 'Users signing in with one factor' 'Named' 2 $false),
                (& $script:Block 'Service accounts' 'NotEstablished' 0 $false),
                (& $script:Block 'Guests' 'NoneFound' 0 $true),
                (& $script:Block 'Devices' 'NotRead' 0 $false))
            EmergencyAccess = (& $script:Block 'Emergency access' 'Named' 1 $true 'MustExclude') }
        $m = & $script:Build -ChangeImpact (& $script:CI 'CouldBreakAccounts' $item)
        $texts = @($m.Trace.Impact.Counts | ForEach-Object { "$($_.Label): $($_.Text)" })
        $texts | Should -Contain 'Users not registered for MFA: 3 account(s)'
        $texts | Should -Contain 'Users signing in with one factor: at least 2 account(s); the read did not complete, so there may be more'
        $texts | Should -Contain 'Service accounts: not established: the read did not complete and found none'
        $texts | Should -Contain 'Guests: none found after a complete read'
        $texts | Should -Contain 'Devices: not read in this run'
        $texts | Should -Contain 'Emergency-access accounts to exclude from the change: 1 account(s)'
        $f = Publish-TPProspectSnapshot -Model $m -OutputPath (Join-Path $script:Tmp 'trace-ci.html') -Brand $script:Brand -GeneratedAt $script:Now
        foreach ($text in (Get-Content -LiteralPath $f.Html -Raw), (Get-Content -LiteralPath $f.Markdown -Raw)) {
            $text | Should -Match 'at least 2 account\(s\)'
            $text | Should -Match 'Not visible to this review: Accounts outside this tenant\.'
            $text | Should -Not -Match 'Blocked Person|blocked\d@|id-1'
            $text | Should -Not -Match $script:Banned
        }
    }
    It 'gives the tier line and impact summary for a change that needs no account count' {
        $m = & $script:Build -ChangeImpact (& $script:CI 'NeedsPlanning' ([ordered]@{ ControlId = $script:TopId; ImpactSummary = 'Users see a new prompt.' }))
        $m.Trace.Impact.Tier | Should -Be 'NeedsPlanning'
        $m.Trace.Impact.Line | Should -Match 'plan a window'
        $m.Trace.Impact.Summary | Should -Be 'Users see a new prompt.'
        $m = & $script:Build -ChangeImpact (& $script:CI 'LicenseDecision' ([ordered]@{ ControlId = $script:TopId; Reason = 'Not licensed.' }))
        $m.Trace.Impact.Line | Should -Match 'license decision'
        # A view that does not list this control is not a claim about it.
        $m = & $script:Build -ChangeImpact (& $script:CI 'ImplementNow' ([ordered]@{ ControlId = 'AAD-0.0'; ImpactSummary = 'other' }))
        $m.Trace.Impact.Known | Should -BeFalse
    }
    It 'has no trace when nothing is open' {
        $none = & $script:Build -Findings @($script:Findings | Where-Object { $_.State -notin @('Gap', 'Partial') })
        $none.Trace.Available | Should -BeFalse
        $f = Publish-TPProspectSnapshot -Model $none -OutputPath (Join-Path $script:Tmp 'trace-none.html') -Brand $script:Brand -GeneratedAt $script:Now
        (Get-Content -LiteralPath $f.Html -Raw) | Should -Not -Match 'id="trace"'
    }
    It 'is a view: building and publishing the trace changes no finding' {
        $before = ($script:Findings | ConvertTo-Json -Depth 5)
        $null = & $script:Build -ChangeImpact (& $script:CI 'ImplementNow' ([ordered]@{ ControlId = $script:TopId; ImpactSummary = 's' }))
        ($script:Findings | ConvertTo-Json -Depth 5) | Should -Be $before
    }
    It 'reads the recorded change-impact view from a saved results file, and the live run passes its own' {
        $item = [ordered]@{ ControlId = $script:TopId; Why = 'w'; Unseen = ''; Evidence = @((& $script:Block 'Users not registered for MFA' 'Named' 4 $false)); EmergencyAccess = $null }
        $f = & $script:WriteResults 'ci-results.json' ([ordered]@{
            Metadata = $script:Meta; Findings = $script:Findings; RawData = $script:Raw; Coverage = $script:Coverage; ChangeImpact = (& $script:CI 'CouldBreakAccounts' $item) })
        $run = Read-TPProspectSnapshotInput -Path $f
        $run.ChangeImpact | Should -Not -BeNullOrEmpty
        $out = Join-Path $script:Tmp 'offline-ci'
        $r = & $script:RunScript $f $out
        $r.Code | Should -Be 0 -Because $r.Text
        $html = Get-Content -LiteralPath (Join-Path $out 'ci-prospect-snapshot.html') -Raw
        $html | Should -Match 'at least 4 account\(s\)'
        $html | Should -Not -Match 'Blocked Person|blocked\d@'
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
        $src | Should -Match '-ChangeImpact \$changeImpactView'
    }
}

Describe 'Prospect snapshot: New-TPProspectSnapshot.ps1 (offline)' {
    It 'builds the page from a saved results file, with the scope and maturity recomputed from it' {
        $f = & $script:WriteResults 'contoso-20300615-110000-results.json' ([ordered]@{
            Metadata = $script:Meta; Findings = $script:Findings; RawData = $script:Raw; Coverage = $script:Coverage })
        $out = Join-Path $script:Tmp 'offline'
        $r = & $script:RunScript $f $out
        $r.Code | Should -Be 0 -Because $r.Text
        $r.Text | Should -Match 'connected to nothing'
        $html = Get-Content -LiteralPath (Join-Path $out 'contoso-20300615-110000-prospect-snapshot.html') -Raw
        $html | Should -Match 'provisional: evidence incomplete'
        $html | Should -Not -Match ([regex]::Escape($script:Upn))
        $html | Should -Not -Match ([regex]::Escape($script:DisplayName))
        Test-Path -LiteralPath (Join-Path $out 'contoso-20300615-110000-prospect-snapshot.md') | Should -BeTrue
    }
    It 'scopes the controls with the license profile from the file''s own SubscribedSkus, as the live path does' {
        # A Business Basic tenant: an Entra ID P2 control that produced no
        # verdict is license-blocked in the main report, so it must be here too.
        $p2def = @(Get-TPControlDefinitions | Where-Object { $_.LicenseRequirement -eq 'Entra ID P2' -and $_.ControlId -notin @($script:Id.Values) })[0]
        $p2 = $p2def.ControlId
        $findings = @($script:Findings) + @([pscustomobject]@{ ControlId = $p2; State = 'NotApplicable'; Severity = 'High'; Title = "t $p2"; Category = 'Test'; Detail = 'No data was returned for this check.'; CurrentValue = ''; Remediation = ''; FrameworkIds = @() })
        $skus = @(@{ SkuPartNumber = 'O365_BUSINESS_ESSENTIALS'; ServicePlans = @('EXCHANGE_S_STANDARD', 'TEAMS1') })
        $raw = @{} + $script:Raw
        $raw['AAD-Inventory'] = @{ Success = $true; Data = @{ SubscribedSkus = $skus } }
        # Its data collected, so the only reason it has no verdict is licensing.
        foreach ($dep in @(([string]$p2def.CollectorDependency) -split '\s*,\s*' | Where-Object { $_ -and $_ -ne 'AAD-Inventory' })) { $raw[$dep] = @{ Success = $true; Data = @{} } }
        $lic = Get-TPTenantLicenseProfile -SubscribedSkus $skus
        $live = Get-TPAssessmentScope -Findings $findings -Coverage $script:Coverage -RawData $raw -LicenseProfile $lic -SelectedControls $null
        @($live.LicenceBlocked).Count | Should -Be 1 -Because 'the fixture must exercise license gating'
        $f = & $script:WriteResults 'licensed-results.json' ([ordered]@{ Metadata = $script:Meta; Findings = $findings; RawData = $raw; Coverage = $script:Coverage })
        $out = Join-Path $script:Tmp 'offline-licensed'
        $r = & $script:RunScript $f $out
        $r.Code | Should -Be 0 -Because $r.Text
        $html = Get-Content -LiteralPath (Join-Path $out 'licensed-prospect-snapshot.html') -Raw
        $html | Should -Match '1 control\(s\) need a license this tenant does not hold'
    }
    It 'treats licensing as unknown, never as unlicensed, when the inventory read did not succeed' {
        $skus = @(@{ SkuPartNumber = 'O365_BUSINESS_ESSENTIALS'; ServicePlans = @('EXCHANGE_S_STANDARD') })
        Get-TPLicenseProfileFromRawData -RawData @{ 'AAD-Inventory' = @{ Success = $false; Data = @{ SubscribedSkus = $skus } } } | Should -BeNullOrEmpty
        Get-TPLicenseProfileFromRawData -RawData @{ 'AAD-Inventory' = @{ Success = $true; Data = @{ SubscribedSkus = @() } } } | Should -BeNullOrEmpty
        Get-TPLicenseProfileFromRawData -RawData @{ 'AAD-Inventory' = @{ Success = 'true'; Data = @{ SubscribedSkus = $skus } } } | Should -BeNullOrEmpty
        Get-TPLicenseProfileFromRawData -RawData @{} | Should -BeNullOrEmpty
        Get-TPLicenseProfileFromRawData -RawData $null | Should -BeNullOrEmpty
        $read = Get-TPLicenseProfileFromRawData -RawData @{ 'AAD-Inventory' = @{ Success = $true; Data = @{ SubscribedSkus = $skus } } }
        $read.HasLicenseData | Should -BeTrue
        $read.TierLabel | Should -Be 'Microsoft 365 Business Basic'
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'New-TPProspectSnapshot.ps1') -Raw
        $src | Should -Match 'Get-TPAssessmentScope[^\n]*`\s*\n\s*-LicenseProfile \(Get-TPLicenseProfileFromRawData -RawData \$run\.RawData\)'
    }
    It 'every reader of a saved results file takes its licensing from Get-TPLicenseProfileFromRawData, with one rule for Success' {
        # One definition (CLAUDE.md principle 10): the prospect snapshot, the
        # tenant comparison and the -BaselineResults plan read a saved run's
        # licensing the same way, so one file cannot be unknown in one and
        # licensed in another.
        foreach ($f in 'New-TPProspectSnapshot.ps1', 'Lib/Get-TPBaselineTenantComparison.ps1', 'Invoke-TPAssessment.ps1') {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot $f) -Raw
            $src | Should -Match 'Get-TPLicenseProfileFromRawData' -Because $f
            $src | Should -Not -Match "AAD-Inventory\.Data\.SubscribedSkus'|Path 'Data\.SubscribedSkus'" -Because "$f must not read the SKUs itself"
        }
        $skus = @(@{ SkuPartNumber = 'SPB'; ServicePlans = @('AAD_PREMIUM', 'INTUNE_A') })
        $cmp = { param($inv) & $script:Mod { param($r) Get-TPComparisonLicense -Results $r } @{ RawData = @{ 'AAD-Inventory' = $inv } } }
        (& $cmp @{ Success = $true; Data = @{ SubscribedSkus = $skus } }).Read | Should -BeTrue
        (& $cmp @{ Success = $false; Data = @{ SubscribedSkus = $skus } }).Read | Should -BeFalse
        (& $cmp @{ Data = @{ SubscribedSkus = $skus } }).Read | Should -BeFalse -Because 'an entry without Success is not a collector result: unknown, never licensed'
    }
    It 'renders a results file from before the fields existed (no time, coverage, raw data, maturity or current value)' {
        $old = @($script:Findings | ForEach-Object { [ordered]@{ ControlId = $_.ControlId; State = $_.State; Severity = $_.Severity; Title = $_.Title; Detail = $_.Detail } })
        $f = & $script:WriteResults 'old-results.json' ([ordered]@{ Metadata = [ordered]@{ TenantDomain = 'contoso.example' }; Findings = $old })
        $out = Join-Path $script:Tmp 'offline-old'
        $r = & $script:RunScript $f $out
        $r.Code | Should -Be 0 -Because $r.Text
        $html = Get-Content -LiteralPath (Join-Path $out 'old-prospect-snapshot.html') -Raw
        $html | Should -Match 'Assessed Not recorded'
        $html | Should -Match 'Top findings'
        $html | Should -Not -Match $script:Banned
    }
    It 'refuses a partial run and an incident-response output (exit 4), writing nothing' {
        $meta = $script:Meta.Clone(); $meta['ControlSelection'] = @{ Partial = $true; SelectedCount = 1; TotalControls = 254; SelectedControlIds = @('AAD-1.2') }
        $p = & $script:WriteResults 'partial-results.json' ([ordered]@{ Metadata = $meta; Findings = $script:Findings })
        $ir = & $script:WriteResults 'ir-results.json' ([ordered]@{ Metadata = $script:Meta; Findings = @([ordered]@{ ControlId = 'EMAIL-1.1'; State = 'Gap'; Severity = 'High' }); DeepDives = @() })
        $out = Join-Path $script:Tmp 'offline-refused'
        $r1 = & $script:RunScript $p $out
        $r1.Code | Should -Be 4 -Because $r1.Text
        $r1.Text | Should -Match 'partial run'
        $r2 = & $script:RunScript $ir $out
        $r2.Code | Should -Be 4 -Because $r2.Text
        $r2.Text | Should -Match 'incident-response'
        @(Get-ChildItem -LiteralPath $out -Filter '*prospect*' -ErrorAction SilentlyContinue).Count | Should -Be 0
    }
}

Describe 'Prospect snapshot: the entry point' {
    BeforeAll {
        $script:Mods = Join-Path $script:Tmp 'mods'
        $exoVersion = [string](& $script:Mod { Get-TPExoModuleFloor }).Min
        $stub = {
            param([string] $Name, [string] $Version, [string] $Guid, [string] $Body)
            $d = Join-Path $script:Mods $Name $Version
            $null = [IO.Directory]::CreateDirectory($d)
            Set-Content -LiteralPath (Join-Path $d "$Name.psd1") -Encoding utf8 -Value "@{ RootModule = '$Name.psm1'; ModuleVersion = '$Version'; GUID = '$Guid'; FunctionsToExport = '*'; CmdletsToExport = @(); AliasesToExport = @() }"
            Set-Content -LiteralPath (Join-Path $d "$Name.psm1") -Encoding utf8 -Value $Body
        }
        & $stub 'Microsoft.Graph.Authentication' '2.40.0' 'b0b0b0b0-1111-4222-8333-444444444444' 'function Connect-MgGraph { [CmdletBinding()] param($Scopes, $ContextScope, [switch] $NoWelcome, $TenantId, $Environment) throw "sign-in attempted" }; function Get-MgContext { $null }; function Disconnect-MgGraph { }; function Invoke-MgGraphRequest { @{ value = @() } }'
        & $stub 'ExchangeOnlineManagement' $exoVersion 'c0c0c0c0-1111-4222-8333-555555555555' 'function Connect-ExchangeOnline { throw "sign-in attempted" }; function Disconnect-ExchangeOnline { }; function Get-ConnectionInformation { @() }'
        & $stub 'MicrosoftTeams' '5.9.0' 'd0d0d0d0-1111-4222-8333-666666666666' 'function Connect-MicrosoftTeams { throw "sign-in attempted" }'
        $script:RunEntry = {
            param([string] $Arguments)
            $old = $env:PSModulePath
            try {
                $env:PSModulePath = $script:Mods + [System.IO.Path]::PathSeparator + $env:PSModulePath
                $cmd = "& '$(Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1')' -NonInteractive $Arguments; exit `$LASTEXITCODE"
                $text = (& (Get-Process -Id $PID).Path -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String) -replace "\e\[[0-9;]*m", ''
                [pscustomobject]@{ Code = $LASTEXITCODE; Text = $text }
            } finally { $env:PSModulePath = $old }
        }
    }
    It 'declares -ProspectSnapshot, implied by -AllFiles' {
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
        (Get-Command (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1')).Parameters.ContainsKey('ProspectSnapshot') | Should -BeTrue
        $src | Should -Match '\(\$ProspectSnapshot -or \$AllFiles\)'
        $src | Should -Match '-prospect-snapshot\.html'
    }
    It 'refuses -ProspectSnapshot with -ControlId before anything signs in (exit 4)' {
        $r = & $script:RunEntry "-ControlId AAD-1.2 -ProspectSnapshot -OutputPath '$(Join-Path $script:Tmp 'entry')'"
        $r.Code | Should -Be 4 -Because $r.Text
        $r.Text | Should -Match 'ProspectSnapshot is a first look at the whole tenant'
        $r.Text | Should -Not -Match 'Connecting to M365|sign-in attempted'
    }
    It 'writes the page from -FromResults, naming no account' {
        $f = & $script:WriteResults 'saved-results.json' ([ordered]@{
            Metadata = $script:Meta; Findings = $script:Findings; RawData = $script:Raw; Coverage = $script:Coverage })
        $out = Join-Path $script:Tmp 'republish'
        $r = & $script:RunEntry "-FromResults '$f' -ProspectSnapshot -SkipReportSite -OutputPath '$out'"
        $r.Text | Should -Not -Match 'Prospect snapshot (publish failed|not written)' -Because $r.Text
        $html = @(Get-ChildItem -LiteralPath $out -Filter '*-prospect-snapshot.html' -ErrorAction SilentlyContinue)
        $html.Count | Should -Be 1 -Because $r.Text
        @(Get-ChildItem -LiteralPath $out -Filter '*-prospect-snapshot.md').Count | Should -Be 1
        $text = Get-Content -LiteralPath $html[0].FullName -Raw
        $text | Should -Match 'Top findings'
        $text | Should -Not -Match ([regex]::Escape($script:Upn))
        $text | Should -Not -Match ([regex]::Escape($script:DisplayName))
    }
}
