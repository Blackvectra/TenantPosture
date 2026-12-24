#Requires -Version 7.6
#
# TP.PhysicalReviewQuestionnaire.Tests.ps1
#
# Guards the physical and off-tenant review questionnaire:
# Lib/ConvertFrom-TPReviewFormFields.ps1 (the shared answer rules),
# Lib/Get-TPPhysicalReviewItems.ps1, Publishers/Publish-TPPhysicalReviewQuestionnaire.ps1,
# New-/Import-TPPhysicalReviewQuestionnaire.ps1, and the attested display in
# Lib/Get-TPNISTPhysicalPosture.ps1.
#
# The properties that matter:
#   - the required-field gate is the manual-review one, applied to imported
#     and hand-edited answers alike;
#   - an existing answers file is never overwritten;
#   - an answer is shown as "Attested, not verified" and nothing else: no
#     finding, no change to a finding, no score movement (view-not-verdict).

BeforeDiscovery {
    # -Skip is evaluated at discovery, before BeforeAll runs.
    # Probed through the module's one Python check (Test-TPPythonModule) rather
    # than an inline invocation loop.
    $discoveryRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $discoveryRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:HasPdfTools = $false
    foreach ($candidate in @('python3', 'python')) {
        if ((Test-TPPythonModule -Python $candidate -Module 'reportlab') -and
            (Test-TPPythonModule -Python $candidate -Module 'pypdf')) {
            $script:HasPdfTools = $true
            break
        }
    }
}

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:OutDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-phys-test-" + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $script:OutDir -Force
    $script:PrDir = Join-Path $script:RepoRoot 'Config/physical-review'
}

AfterAll {
    if ($script:OutDir -and (Test-Path -LiteralPath $script:OutDir)) {
        Remove-Item -LiteralPath $script:OutDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Get-ChildItem -LiteralPath $script:PrDir -Filter 'tp-pester-phys*' -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
}

Describe 'Test-TPReviewAnswerComplete (shared gate)' {

    It 'passes a complete answer and an answer with no Status' {
        Test-TPReviewAnswerComplete -Id 'PE-3' -Answer @{ Status = 'Fully implemented' } | Should -BeNullOrEmpty
        Test-TPReviewAnswerComplete -Id 'PE-3' -Answer @{ Evidence = 'x' } | Should -BeNullOrEmpty
    }

    It 'rejects <Status> without its required field' -TestCases @(
        @{ Status = 'Not applicable';       Pattern = 'no reason' }
        @{ Status = 'Compensating control'; Pattern = 'nothing describes it' }
        @{ Status = 'Risk accepted';        Pattern = 'no accepting owner' }
        @{ Status = 'Mostly done';          Pattern = 'unrecognized value' }
    ) {
        param($Status, $Pattern)
        Test-TPReviewAnswerComplete -Id 'PE-3' -Answer @{ Status = $Status } | Should -Match $Pattern
    }

    It 'rejects an attested date that is not yyyy-mm-dd' {
        Test-TPReviewAnswerComplete -Id 'PE-3' -Answer @{ Status = 'Fully implemented'; AttestedDate = '11/02/2026' } |
            Should -Match 'not a yyyy-mm-dd date'
        Test-TPReviewAnswerComplete -Id 'PE-3' -Answer @{ Status = 'Fully implemented'; AttestedDate = '2026-11-02' } |
            Should -BeNullOrEmpty
    }
}

Describe 'ConvertFrom-TPReviewFormFields' {

    It 'accepts, rejects and counts blanks per item, and reads the date only when asked' {
        $fields = @{
            'q1_status' = 'Fully implemented'; 'q1_attesteddate' = '2026-11-02'; 'q1_owner' = 'Office Manager'
            'q2_status' = 'Not applicable'
            'q3_status' = '-- not answered --'
            'q4_status' = 'Fully implemented'; 'q4_attesteddate' = 'last week'
        }
        $map = @{ 1 = 'PE-3'; 2 = 'PE-6'; 3 = 'PE-8'; 4 = 'PE-13' }

        $r = ConvertFrom-TPReviewFormFields -FieldMap $fields -IndexToId $map -IncludeAttestedDate
        @($r.Accepted.Keys) | Should -Be @('PE-3')
        $r.Accepted['PE-3']['AttestedDate'] | Should -Be '2026-11-02'
        @($r.NeedsFollowUp).Count | Should -Be 2
        $r.Unanswered | Should -Be 1

        # Without the switch (the manual-review form) the date field is not read.
        $r2 = ConvertFrom-TPReviewFormFields -FieldMap $fields -IndexToId $map
        $r2.Accepted['PE-3'].Contains('AttestedDate') | Should -BeFalse
        $r2.Accepted.Contains('PE-13') | Should -BeTrue
    }
}

Describe 'Write-TPReviewAnswersFile' {

    It 'creates a new file, then never overwrites it: a second import goes to a snippet' {
        $target = Join-Path $script:OutDir 'never-overwrite.psd1'
        $a1 = [ordered]@{ 'PE-3' = [ordered]@{ Status = 'Fully implemented'; AttestedDate = '2026-11-02' } }
        $w1 = Write-TPReviewAnswersFile -Accepted $a1 -TargetPath $target -HeaderComment '# hand-written note' -SourceDescription 'test'
        $w1.Created | Should -BeTrue
        (Import-PowerShellDataFile -LiteralPath $target).Controls['PE-3'].AttestedDate | Should -Be '2026-11-02'

        $before = Get-Content -LiteralPath $target -Raw
        $a2 = [ordered]@{ 'PE-6' = [ordered]@{ Status = 'Not implemented' } }
        $w2 = Write-TPReviewAnswersFile -Accepted $a2 -TargetPath $target -HeaderComment '# other' -SourceDescription 'test'
        $w2.Created | Should -BeFalse
        $w2.Path | Should -Not -Be $target
        Test-Path -LiteralPath $w2.Path | Should -BeTrue
        Get-Content -LiteralPath $target -Raw | Should -Be $before
    }
}

Describe 'Get-TPPhysicalReviewItems and the publisher' {

    It 'asks exactly the Attested and Hybrid items, each with its questions' {
        $cfg = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config/nist-physical.json') -Raw | ConvertFrom-Json
        $expected = @($cfg.groups | ForEach-Object { $_.Items } | Where-Object { $_.Scope -ne 'Tenant' } | ForEach-Object { $_.NistControl })
        $items = @(Get-TPPhysicalReviewItems)
        @($items | ForEach-Object { $_['ControlId'] }) | Should -Be $expected
        foreach ($it in $items) { @($it['Questions']).Count | Should -BeGreaterOrEqual 2 }
        @($items | Where-Object { $_['ControlId'] -in @('AC-17', 'AC-18') }).Count | Should -Be 2
    }

    It 'writes Markdown and HTML that HTML-escape a hostile client name' {
        $out = Join-Path $script:OutDir 'pub.md'
        Publish-TPPhysicalReviewQuestionnaire -OutputPath $out -ClientName '<script>x</script>' -WarningAction SilentlyContinue
        Test-Path -LiteralPath $out | Should -BeTrue
        $html = Get-Content -LiteralPath ([System.IO.Path]::ChangeExtension($out, '.html')) -Raw
        $html | Should -Not -Match '<script>'
        $html | Should -Match 'AC-18'
    }
}

Describe 'Import-TPPhysicalReviewQuestionnaire.ps1 round trip' {

    It 'imports complete answers, rejects incomplete ones, refuses the other form, and never overwrites' -Skip:(-not $script:HasPdfTools) {
        $out = Join-Path $script:OutDir 'rt.md'
        Publish-TPPhysicalReviewQuestionnaire -OutputPath $out -ClientName 'Test'
        $pdf      = [System.IO.Path]::ChangeExtension($out, '.pdf')
        $manifest = [System.IO.Path]::ChangeExtension($out, '.manifest.json')
        (Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json).Form | Should -Be 'PhysicalReview'

        $filled = Join-Path $script:OutDir 'rt-filled.pdf'
        $fill = @'
import sys
from pypdf import PdfReader, PdfWriter
w = PdfWriter(); w.append(PdfReader(sys.argv[1]))
values = {
    'q1_status': 'Fully implemented', 'q1_owner': 'HR', 'q1_attesteddate': '2026-11-02', 'q1_evidence': 'Policy v3',
    'q2_status': 'Risk accepted',
    'q3_status': 'Partially implemented', 'q3_attesteddate': 'yesterday',
}
for p in w.pages:
    w.update_page_form_field_values(p, values)
with open(sys.argv[2], 'wb') as f:
    w.write(f)
'@
        $py = Join-Path $script:OutDir 'fill.py'
        $fill | Out-File -LiteralPath $py -Encoding utf8
        $pyCmd = 'python3'
        try { $null = & python3 -c 'import pypdf' 2>&1; if ($LASTEXITCODE -ne 0) { $pyCmd = 'python' } } catch { $pyCmd = 'python' }
        & $pyCmd $py $pdf $filled 2>&1 | Out-Null

        $script = Join-Path $script:RepoRoot 'Import-TPPhysicalReviewQuestionnaire.ps1'
        $client = 'tp-pester-phys-test'
        $res = & pwsh -NoProfile -File $script -PdfPath $filled -ManifestPath $manifest -ClientName $client 2>&1
        $LASTEXITCODE | Should -Be 0
        ($res -join "`n") | Should -Match 'no accepting owner'
        ($res -join "`n") | Should -Match 'not a yyyy-mm-dd date'

        $written = Join-Path $script:PrDir "$client.psd1"
        $parsed = Import-PowerShellDataFile -LiteralPath $written
        $firstId = [string]((Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json).Items[0].ControlId)
        @($parsed.Controls.Keys) | Should -Be @($firstId)
        $parsed.Controls[$firstId].AttestedDate | Should -Be '2026-11-02'

        # Second import: the existing file is left byte-for-byte as it was.
        $before = Get-Content -LiteralPath $written -Raw
        $null = & pwsh -NoProfile -File $script -PdfPath $filled -ManifestPath $manifest -ClientName $client 2>&1
        $LASTEXITCODE | Should -Be 0
        Get-Content -LiteralPath $written -Raw | Should -Be $before
        @(Get-ChildItem -LiteralPath $script:PrDir -Filter "$client.psd1.import-*").Count | Should -BeGreaterOrEqual 1

        # The manual-review importer refuses this form, and vice versa.
        $mr = & pwsh -NoProfile -File (Join-Path $script:RepoRoot 'Import-TPManualReviewQuestionnaire.ps1') -PdfPath $filled -ManifestPath $manifest -ClientName $client 2>&1
        $LASTEXITCODE | Should -Be 4
        ($mr -join "`n") | Should -Match "'PhysicalReview' questionnaire"
        $mfest = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
        $mfest.Form = 'ManualReview'
        $mrManifest = Join-Path $script:OutDir 'mr.manifest.json'
        $mfest | ConvertTo-Json -Depth 5 | Out-File -LiteralPath $mrManifest -Encoding utf8
        $null = & pwsh -NoProfile -File $script -PdfPath $filled -ManifestPath $mrManifest -ClientName $client 2>&1
        $LASTEXITCODE | Should -Be 4
    }
}

Describe 'Get-TPNISTPhysicalPosture shows attested answers (view, not verdict)' {

    BeforeAll {
        $script:Answers = @{ Controls = @{
            'PE-3'  = @{ Status = 'Fully implemented'; Owner = 'Office Manager'; AttestedDate = '2026-11-02'; Evidence = 'Cabinet locked' }
            'PE-6'  = @{ Status = 'Not applicable' }                       # incomplete
            'PE-8'  = @{ Status = 'Not assessed' }                         # pending
            'AC-17' = @{ Status = 'Partially implemented'; Owner = 'IT' }  # Hybrid
            'INT-1' = @{ Status = 'Fully implemented' }                    # not a physical item
        } }
        $script:Rows = { param($p) $p.Groups | ForEach-Object { $_.Items } }
    }

    It 'labels a complete Attested answer "Attested, not verified" with status, owner, date and evidence' {
        $p = Get-TPNISTPhysicalPosture -Findings @() -Answers $script:Answers
        $row = & $script:Rows $p | Where-Object { $_.NistControl -eq 'PE-3' }
        $row.Status | Should -Be 'Attested, not verified'
        $row.Attestation.Status | Should -Be 'Fully implemented'
        $row.AttestationSummary | Should -Match 'Office Manager'
        $row.AttestationSummary | Should -Match '2026-11-02'
        $row.AttestationSummary | Should -Match 'Cabinet locked'
        $p.AttestedCount | Should -Be 2
    }

    It 'keeps "Attestation required" for an incomplete or not-assessed answer, with a note' {
        $p = Get-TPNISTPhysicalPosture -Findings @() -Answers $script:Answers
        foreach ($id in 'PE-6', 'PE-8') {
            $row = & $script:Rows $p | Where-Object { $_.NistControl -eq $id }
            $row.Status | Should -Be 'Attestation required'
            $row.Attestation | Should -BeNullOrEmpty
            $row.AttestationNote | Should -Not -BeNullOrEmpty
        }
    }

    It 'leaves a Hybrid row''s tenant verdict untouched' {
        $p0 = Get-TPNISTPhysicalPosture -Findings @()
        $p1 = Get-TPNISTPhysicalPosture -Findings @() -Answers $script:Answers
        $r0 = & $script:Rows $p0 | Where-Object { $_.NistControl -eq 'AC-17' }
        $r1 = & $script:Rows $p1 | Where-Object { $_.NistControl -eq 'AC-17' }
        $r1.Status | Should -Be $r0.Status
        $r1.Attestation.Status | Should -Be 'Partially implemented'
    }

    It 'moves no score and changes no finding' {
        Clear-TPState
        $controls = @((Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config/controls.json') -Raw | ConvertFrom-Json).controls)
        foreach ($ev in @($controls | ForEach-Object { $_.EvaluatorFunction } | Sort-Object -Unique)) {
            try { Invoke-TPEvaluatorSafe -EvaluatorFunction $ev } catch { }
        }
        $findingsBefore = @(Get-TPFindings) | ConvertTo-Json -Depth 10
        $scoreBefore    = Get-TPCoverageScore -Findings @(Get-TPFindings) | ConvertTo-Json -Depth 10

        $null = Get-TPNISTPhysicalPosture -Findings @(Get-TPFindings) -Answers $script:Answers

        (@(Get-TPFindings) | ConvertTo-Json -Depth 10) | Should -Be $findingsBefore
        (Get-TPCoverageScore -Findings @(Get-TPFindings) | ConvertTo-Json -Depth 10) | Should -Be $scoreBefore
    }
}

Describe 'Invoke-TPAssessment.ps1 -PhysicalReviewQuestionnaire' {

    It 'writes the questionnaire from a saved results file, pre-filled from the tenant''s answers file' {
        $tmp  = Join-Path $script:OutDir 'invoke'
        $mods = Join-Path $tmp 'mods'
        $exoVersion = [string](& (Get-Module TenantPosture) { Get-TPExoModuleFloor }).Min
        foreach ($m in @(
                @{ N = 'Microsoft.Graph.Authentication'; V = '2.40.0'; G = 'b0b0b0b0-1111-4222-8333-444444444444' },
                @{ N = 'ExchangeOnlineManagement'; V = $exoVersion; G = 'c0c0c0c0-1111-4222-8333-555555555555' },
                @{ N = 'MicrosoftTeams'; V = '5.9.0'; G = 'd0d0d0d0-1111-4222-8333-666666666666' })) {
            $dir = Join-Path $mods $m.N $m.V
            $null = New-Item -ItemType Directory -Path $dir -Force
            Set-Content -LiteralPath (Join-Path $dir "$($m.N).psd1") -Encoding utf8 -Value "@{ RootModule = '$($m.N).psm1'; ModuleVersion = '$($m.V)'; GUID = '$($m.G)'; FunctionsToExport = '*'; CmdletsToExport = @(); AliasesToExport = @() }"
            Set-Content -LiteralPath (Join-Path $dir "$($m.N).psm1") -Encoding utf8 -Value '# stand-in: -FromResults signs in to nothing'
        }
        $domain = 'tp-pester-phys-invoke.example'
        $answers = Join-Path $script:PrDir "$(ConvertTo-TPSSPClientSlug -ClientName $domain).psd1"
        Set-Content -LiteralPath $answers -Encoding utf8 -Value "@{ Controls = @{ 'PE-3' = @{ Status = 'Fully implemented'; Owner = 'Pester Owner' } } }"
        $results = Join-Path $tmp 'saved-results.json'
        [ordered]@{
            Metadata = [ordered]@{ TenantDomain = $domain; AssessmentDate = '2026-12-03'; ToolVersion = '4.14.3' }
            Findings = @([ordered]@{ ControlId = 'AAD-1.1'; State = 'Satisfied'; Severity = 'High'; Category = 'Identity'; Title = 'Legacy Authentication Blocked'; Detail = 'blocked'; FrameworkIds = '' })
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $results -Encoding utf8
        $out = Join-Path $tmp 'out'
        $old = $env:PSModulePath
        try {
            $env:PSModulePath = $mods + [IO.Path]::PathSeparator + $env:PSModulePath
            $cmd = "& '$(Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1')' -FromResults '$results' -NonInteractive -PhysicalReviewQuestionnaire -SkipReportSite -OutputPath '$out'; exit `$LASTEXITCODE"
            $text = (& pwsh -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String)
        } finally { $env:PSModulePath = $old }
        $text | Should -Not -Match 'Physical review questionnaire publish failed' -Because $text
        $md = @(Get-ChildItem -Recurse -LiteralPath $out -Filter '*-physical-review.md' -ErrorAction SilentlyContinue)
        $md.Count | Should -Be 1 -Because $text
        $html = Get-Content -LiteralPath ([System.IO.Path]::ChangeExtension($md[0].FullName, '.html')) -Raw
        $html | Should -Match 'Pester Owner'
    }
}

Describe 'The HTML report shows an attested answer' {

    It 'renders "Attested, not verified" from the tenant''s answers file, and the physical section still renders' {
        # Pins the publisher wiring: a failed posture call is swallowed by the
        # report, so without this the section could vanish silently.
        $domain  = 'tp-pester-phys-html.example'
        $answers = Join-Path $script:PrDir "$(ConvertTo-TPSSPClientSlug -ClientName $domain).psd1"
        Set-Content -LiteralPath $answers -Encoding utf8 -Value "@{ Controls = @{ 'PE-3' = @{ Status = 'Fully implemented'; Owner = 'Pester Html Owner'; AttestedDate = '2026-11-02' } } }"
        Clear-TPState
        Add-TPFinding -ControlId 'AAD-1.1' -State 'Gap' -Severity 'High' -Category 'Identity' -Title 't' -Detail 'd'
        $out = Join-Path $script:OutDir 'report.html'
        Publish-TPAssessmentHTML -Metadata @{ TenantDomain = $domain; AssessmentDate = 'December 03, 2026'; ToolVersion = '4.14.3'; Operator = 'assessor@msp.example' } `
            -Findings @(Get-TPFindings) -Connections @{ Graph = $true } -OutputPath $out -ClientName 'Test' -ErrorAction Stop
        $html = Get-Content -LiteralPath $out -Raw
        $html | Should -BeLike '*id="nist-physical"*'
        $html | Should -Match 'Attested, not verified'
        $html | Should -Match 'Pester Html Owner'
    }
}
