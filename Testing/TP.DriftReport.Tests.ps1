#Requires -Version 7.6
#
# TP.DriftReport.Tests.ps1
#
# Guards the drift report for scheduled monitoring: Lib/Get-TPDriftReport.ps1,
# Publishers/Publish-TPDriftReport.ps1, New-TPDriftReport.ps1 and
# Invoke-TPBatchAssessment.ps1 -DriftReport. A scheduler acts on its exit
# code, so:
#   - a regression is found and exits 5; a control newly not assessed is
#     reported apart from regressions and exits 6 when it is the only change
#   - improvements are listed, after regressions and not-assessed controls
#   - two tenants, two selections, two sets of skipped collections (#451), or
#     fewer than two runs are refused (exit 4) and nothing is written; a run
#     that does not record its skipped collections is compared, with a note
#   - "regressed" is the proof of fix's verdict rule, not a second one
#   - the report creates no finding and makes no tenant or network call
# Fixtures are results JSON files (Testing/TP.MspFixtures.ps1), every tenant
# fictional. Data keys consumed: none live. Graph scopes / cmdlets: none.

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:Mod = Get-Module TenantPosture
    . (Join-Path $script:RepoRoot 'Testing' 'TP.MspFixtures.ps1')
    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-drift-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $null = [IO.Directory]::CreateDirectory($script:Tmp)
    $script:T0 = [datetime]::new(2030, 6, 1, 2, 0, 0, [DateTimeKind]::Utc)
    $script:Tid = 'aaaaaaaa-1111-4111-8111-000000000001'

    # A run named as an assessment names it, in the folder given.
    $script:Write = {
        param([string] $Folder, [object[]] $Findings, [datetime] $Time, [string] $TenantId = $script:Tid, [string] $Tag = 'contoso', [string[]] $Selected = $null, [switch] $Quick, [string] $Domain = 'contoso.example', [System.Collections.IDictionary] $Coverage = $null)
        $o = New-TPMspFixtureResults -Domain $Domain -TenantId $TenantId -Time $Time -Findings $Findings -SelectedControlIds $Selected -Quick:$Quick -Coverage $Coverage
        $name = "$Tag-$($Time.ToString('yyyyMMdd-HHmmss', [cultureinfo]::InvariantCulture))-results.json"
        Write-TPMspFixture -Object $o -Path (Join-Path $script:Tmp $Folder $name)
    }
    $script:Drift = {
        param([string] $Before, [string] $After)
        Get-TPDriftReport -Before (Read-TPRunRecord -Path $Before -Hash) -After (Read-TPRunRecord -Path $After -Hash)
    }
    $script:Script = Join-Path $script:RepoRoot 'New-TPDriftReport.ps1'
    $script:Run = {
        param([string[]] $Arguments)
        $text = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File $script:Script @Arguments *>&1 | Out-String
        [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($text -replace "\e\[[0-9;]*m", '') }
    }

    $script:Fb = @(
        @{ ControlId = 'AAD-1.1'; State = 'Satisfied'; Severity = 'Critical'; CurrentValue = 'Blocked for all users' }
        @{ ControlId = 'AAD-1.2'; State = 'Gap'; Severity = 'Critical' }
        @{ ControlId = 'AAD-1.3'; State = 'Gap'; Severity = 'High' }
        @{ ControlId = 'DEF-1.5'; State = 'Partial'; Severity = 'High' }
        @{ ControlId = 'EXO-1.6'; State = 'Satisfied'; Severity = 'High' }
        @{ ControlId = 'DNS-1.3'; State = 'Gap'; Severity = 'High' }
        @{ ControlId = 'SPO-1.1'; State = 'Partial'; Severity = 'High' }
        @{ ControlId = 'TMS-1.1'; State = 'Satisfied'; Severity = 'Medium' }
        @{ ControlId = 'AAD-1.4'; State = 'NotApplicable'; Severity = 'High' }
        @{ ControlId = 'AAD-1.5'; State = 'Error'; Severity = 'High' }
    )
    $script:Fa = @(
        @{ ControlId = 'AAD-1.1'; State = 'Gap'; Severity = 'Critical'; CurrentValue = 'Excluded: 3 users' }
        @{ ControlId = 'AAD-1.2'; State = 'Satisfied'; Severity = 'Critical' }
        @{ ControlId = 'AAD-1.3'; State = 'Partial'; Severity = 'High' }
        @{ ControlId = 'DEF-1.5'; State = 'Gap'; Severity = 'High' }
        @{ ControlId = 'EXO-1.6'; State = 'NotApplicable'; Severity = 'High' }
        @{ ControlId = 'DNS-1.3'; State = 'Error'; Severity = 'High' }
        # SPO-1.1 has no finding in the later run.
        @{ ControlId = 'TMS-1.1'; State = 'Satisfied'; Severity = 'Medium' }
        @{ ControlId = 'AAD-1.4'; State = 'Gap'; Severity = 'High' }
        @{ ControlId = 'AAD-1.5'; State = 'NotApplicable'; Severity = 'High' }
    )
    $script:Before = & $script:Write 'main' $script:Fb $script:T0
    $script:After = & $script:Write 'main' $script:Fa $script:T0.AddDays(7)
    $script:D = & $script:Drift $script:Before $script:After
    $script:Ids = { param([string] $Group) @(@($script:D[$Group]) | ForEach-Object { $_.ControlId }) }
}

AfterAll {
    if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Module 'TenantPosture' -Force -ErrorAction SilentlyContinue
}

Describe 'Drift: the comparison' {
    It 'detects a regression: Satisfied to Gap, and Partial to Gap' {
        $script:D.Available | Should -BeTrue
        (& $script:Ids 'Regressions') | Should -Be @('AAD-1.1', 'DEF-1.5')
        $script:D.HasRegressions | Should -BeTrue
        $row = @($script:D.Regressions)[0]
        $row.BeforeState | Should -Be 'Satisfied'
        $row.AfterState | Should -Be 'Gap'
        $row.AfterValue | Should -Be 'Excluded: 3 users'
    }
    It 'reports a control that stopped being assessed apart from regressions' {
        (& $script:Ids 'NewlyNotAssessed') | Should -Be @('DNS-1.3', 'EXO-1.6', 'SPO-1.1')
        foreach ($id in 'EXO-1.6', 'DNS-1.3', 'SPO-1.1') { (& $script:Ids 'Regressions') | Should -Not -Contain $id }
        (@($script:D.NewlyNotAssessed) | Where-Object { $_.ControlId -eq 'SPO-1.1' }).AfterState | Should -Be 'No finding'
        $script:D.Counts['NewlyNotAssessed'] | Should -Be 3
        ($script:D.Notes -join ' ') | Should -Match 'SPO-1\.1'
    }
    It 'lists improvements, both resolved and improved' {
        (& $script:Ids 'Improvements') | Should -Be @('AAD-1.2', 'AAD-1.3')
        @(@($script:D.Improvements) | ForEach-Object { $_.Verdict }) | Should -Be @('Resolved', 'Improved')
    }
    It 'keeps a control with no earlier verdict out of regressions and improvements' {
        (& $script:Ids 'NewlyAssessed') | Should -Be @('AAD-1.4')
        $script:D.Counts['StillNotAssessed'] | Should -Be 1 -Because 'AAD-1.5 had no verdict in either run'
        $script:D.Counts['Unchanged'] | Should -Be 1
    }
    It 'uses the proof of fix''s verdict rule: one definition of regressed' {
        foreach ($row in @($script:D.Regressions)) {
            (& $script:Mod { param($b, $a) Get-TPRemediationProofVerdict -Before $b -After $a } $row.BeforeState $row.AfterState) | Should -Be 'Regressed'
        }
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot 'Lib/Get-TPDriftReport.ps1'), [ref]$tokens, [ref]$errs)
        $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
        $cmds | Should -Contain 'Get-TPRemediationProofVerdict'
        $cmds | Should -Contain 'Get-TPRunPairRefusal' -Because 'the tenant and order guard is the proof of fix''s'
    }
    It 'a later run with only unchanged controls has no regression' {
        $same = & $script:Write 'same' $script:Fb $script:T0
        $same2 = & $script:Write 'same' $script:Fb $script:T0.AddDays(1)
        $d = & $script:Drift $same $same2
        $d.HasRegressions | Should -BeFalse
        $d.HasNewlyNotAssessed | Should -BeFalse
        $d.Headline | Should -Be '0 regression(s), 0 control(s) newly not assessed, 0 improvement(s)'
    }
}

Describe 'Drift: refusals' {
    It 'refuses two different tenants' {
        $other = & $script:Write 'other' $script:Fa $script:T0.AddDays(7) -TenantId 'bbbbbbbb-2222-4222-8222-000000000002'
        $d = & $script:Drift $script:Before $other
        $d.Available | Should -BeFalse
        $d.Refused | Should -BeTrue
        $d.Note | Should -Match 'different tenants'
        $d.Note | Should -Match 'A drift report compares one tenant with itself'
    }
    It 'refuses a file with no TenantId, a later run that is not newer, and an incident-response output' {
        $none = & $script:Write 'none' $script:Fa $script:T0.AddDays(7) -TenantId ''
        (& $script:Drift $script:Before $none).Note | Should -Match 'no TenantId'
        $d = & $script:Drift $script:After $script:Before
        $d.Refused | Should -BeTrue
        $d.Note | Should -Match 'later run .* is not newer than the earlier run'
        $ir = Write-TPMspFixture -Object ([ordered]@{ Metadata = @{ TenantId = $script:Tid }; DeepDives = @(@{ U = 1 }); Findings = @() }) -Path (Join-Path $script:Tmp 'ir' 'u-email-results.json')
        (& $script:Drift $script:Before $ir).Refused | Should -BeTrue
    }
    It 'refuses two runs made with different control selections' {
        $quick = & $script:Write 'sel' $script:Fa $script:T0.AddDays(7) -Quick
        $d = & $script:Drift $script:Before $quick
        $d.Refused | Should -BeTrue
        $d.Note | Should -Match 'different control selections .*a full run.*a quick scan'
        $p1 = & $script:Write 'sel' $script:Fb $script:T0.AddDays(8) -Selected @('AAD-1.1', 'AAD-1.2')
        $p2 = & $script:Write 'sel' $script:Fa $script:T0.AddDays(9) -Selected @('AAD-1.1')
        (& $script:Drift $p1 $p2).Note | Should -Match 'partial run of 2 selected.*partial run of 1 selected'
        $p3 = & $script:Write 'sel' $script:Fa $script:T0.AddDays(10) -Selected @('AAD-1.2', 'AAD-1.1')
        (& $script:Drift $p1 $p3).Available | Should -BeTrue -Because 'the same selected controls in another order are the same selection'
    }
    # #451: a -Skip flag leaves a run Full, but the controls that read the
    # skipped collection are not assessed, so a run with -SkipDNS against one
    # without it would show DNS controls as newly not assessed or improved.
    It 'refuses two runs made with different skipped collections (#451)' {
        $skipDns = [ordered]@{ 'DNS-EmailRecords' = [ordered]@{ Status = 'Skipped'; Note = 'Skipped for this run with -SkipDNS.' } }
        $read    = [ordered]@{ 'DNS-EmailRecords' = [ordered]@{ Status = 'Collected'; Note = '' } }
        $b = & $script:Write 'skipset' $script:Fb $script:T0 -Coverage $skipDns
        $a = & $script:Write 'skipset' $script:Fa $script:T0.AddDays(1) -Coverage $read
        $d = & $script:Drift $b $a
        $d.Refused | Should -BeTrue
        $d.Note | Should -Match 'different skipped collections'
        $d.Note | Should -Match 'DNS-EmailRecords'
    }
    # A results file written before the Coverage block was saved does not say
    # what was skipped: unknown, never "nothing skipped". The comparison goes
    # ahead, but says the skipped collections could not be compared.
    It 'compares a run that does not record its skipped collections, and says so (#451)' {
        $skipDns = [ordered]@{ 'DNS-EmailRecords' = [ordered]@{ Status = 'Skipped'; Note = 'Skipped for this run with -SkipDNS.' } }
        $b = & $script:Write 'skipunknown' $script:Fb $script:T0
        $a = & $script:Write 'skipunknown' $script:Fa $script:T0.AddDays(1) -Coverage $skipDns
        $d = & $script:Drift $b $a
        $d.Refused | Should -BeFalse
        ($d.Notes -join ' ') | Should -Match 'earlier run does not record its skipped collections'
    }
}

Describe 'Drift: the report' {
    BeforeAll {
        $script:Out = Join-Path $script:Tmp 'report'
        $script:Files = Publish-TPDriftReport -Drift $script:D -OutputPath $script:Out -GeneratedAt ([datetime]::new(2030, 6, 8, 3, 0, 0, [DateTimeKind]::Utc)) -Brand @{ CompanyName = 'Fabrikam Managed IT'; PrimaryColor = '#0f766e' }
        $script:Html = Get-Content -LiteralPath $script:Files.Html -Raw
        $script:Md = Get-Content -LiteralPath $script:Files.Markdown -Raw
    }
    It 'puts regressions first, then newly not assessed, and improvements last' {
        foreach ($text in $script:Html, $script:Md) {
            $reg = $text.IndexOf('Regressions')
            $na = $text.IndexOf('Newly not assessed')
            $imp = $text.IndexOf('Improvements')
            $reg | Should -BeGreaterThan -1
            $na | Should -BeGreaterThan $reg
            $imp | Should -BeGreaterThan $na
        }
        $script:Md | Should -Match '## Regressions \(2\)'
        $script:Md | Should -Match '## Newly not assessed \(3\)'
        $script:Md | Should -Match '## Improvements \(2\)'
    }
    It 'is named <tenant>-drift-<time>, self-contained and never says compliant, no issues or safe' {
        (Split-Path -Leaf $script:Files.Html) | Should -Be 'contoso-drift-20300608-030000.html'
        (Split-Path -Leaf $script:Files.Markdown) | Should -Be 'contoso-drift-20300608-030000.md'
        $script:Html | Should -Not -Match '(?i)<script|(https?:)?//[a-z0-9]'
        foreach ($text in $script:Html, $script:Md) { $text | Should -Not -Match '(?i)\bcompliant\b|no issues|\bsafe\b' }
    }
    It 'carries run times and hashes, never the operator, the tenant id or a finding''s detail' {
        $script:Md | Should -Match '2030-06-01 02:00:00 UTC'
        $script:Md | Should -Match (Get-FileHash -LiteralPath $script:After -Algorithm SHA256).Hash.ToLowerInvariant()
        foreach ($text in $script:Html, $script:Md) {
            $text | Should -Not -Match 'operator@msp\.example|alice@|rawdata-marker|exception-marker'
            $text | Should -Not -Match ([regex]::Escape($script:Tid))
        }
    }
    It 'escapes a hostile current value' {
        $hb = & $script:Write 'hostile' @(, @{ ControlId = 'AAD-1.1'; State = 'Satisfied'; Severity = 'High' }) $script:T0
        $ha = & $script:Write 'hostile' @(, @{ ControlId = 'AAD-1.1'; State = 'Gap'; Severity = 'High'; CurrentValue = '<img src=x onerror=alert(1)>[x](javascript:y)' }) $script:T0.AddDays(1)
        $f = Publish-TPDriftReport -Drift (& $script:Drift $hb $ha) -OutputPath (Join-Path $script:Tmp 'hostile-out')
        (Get-Content -LiteralPath $f.Html -Raw) | Should -Not -Match '<img'
        (Get-Content -LiteralPath $f.Markdown -Raw) | Should -Not -Match '(?<!\\)\[x(?<!\\)\]\('
    }
    It 'creates no finding and changes no module state' {
        Clear-TPState
        $null = Publish-TPDriftReport -Drift (& $script:Drift $script:Before $script:After) -OutputPath (Join-Path $script:Tmp 'state')
        @(Get-TPFindings).Count | Should -Be 0
        foreach ($file in 'Lib/Get-TPDriftReport.ps1', 'Publishers/Publish-TPDriftReport.ps1', 'New-TPDriftReport.ps1') {
            $tokens = $null; $errs = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot $file), [ref]$tokens, [ref]$errs)
            @($errs).Count | Should -Be 0
            $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
            foreach ($cmd in $cmds) { $cmd | Should -Not -Match '^(Connect-|Invoke-(RestMethod|WebRequest|TPGraphRequest)$|Get-Mg|Resolve-TPDns$|Start-Process$|Add-TPFinding$|Set-TPRawData$|Get-TPRawData$|Register-TPCoverage$)' }
            (@($tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' ') | Should -Not -Match 'https?://'
        }
    }
}

Describe 'Drift: the standalone script and its exit codes' {
    It 'exits 5 and writes the report when a control regressed' {
        $out = Join-Path $script:Tmp 'cli-reg'
        $r = & $script:Run @('-Path', (Join-Path $script:Tmp 'main'), '-OutputPath', $out)
        $r.Code | Should -Be 5 -Because $r.Text
        @(Get-ChildItem -LiteralPath $out -Filter 'contoso-drift-*').Count | Should -Be 2
        $r.Text | Should -Match 'Regressed\s+AAD-1\.1'
        $r.Text | Should -Match 'connected to nothing'
    }
    It 'exits 6 when controls are newly not assessed and none regressed' {
        $b = & $script:Write 'cli-na' @(@{ ControlId = 'AAD-1.1'; State = 'Satisfied'; Severity = 'High' }, @{ ControlId = 'AAD-1.2'; State = 'Gap'; Severity = 'High' }) $script:T0
        $a = & $script:Write 'cli-na' @(@{ ControlId = 'AAD-1.1'; State = 'NotApplicable'; Severity = 'High' }, @{ ControlId = 'AAD-1.2'; State = 'Gap'; Severity = 'High' }) $script:T0.AddDays(1)
        $r = & $script:Run @('-BeforeResults', $b, '-AfterResults', $a)
        $r.Code | Should -Be 6 -Because $r.Text
    }
    It 'exits 0 when nothing regressed and nothing stopped being assessed' {
        $r = & $script:Run @('-Path', (Join-Path $script:Tmp 'same'))
        $r.Code | Should -Be 0 -Because $r.Text
    }
    It 'fewer than two runs: a clear failure, exit 4, nothing written' {
        $one = & $script:Write 'single' $script:Fb $script:T0
        $out = Join-Path $script:Tmp 'cli-single'
        $r = & $script:Run @('-Path', (Split-Path -Parent $one), '-OutputPath', $out)
        $r.Code | Should -Be 4
        $r.Text | Should -Match 'Fewer than two runs'
        $r.Text | Should -Match 'Nothing was written'
        Test-Path -LiteralPath $out | Should -BeFalse
        $empty = Join-Path $script:Tmp 'empty'
        $null = [IO.Directory]::CreateDirectory($empty)
        (& $script:Run @('-Path', $empty)).Code | Should -Be 4
    }
    It 'exits 4 and writes nothing for two tenants' {
        $other = @(Get-ChildItem -LiteralPath (Join-Path $script:Tmp 'other') -Filter '*-results.json')[0].FullName
        $out = Join-Path $script:Tmp 'cli-tenants'
        $r = & $script:Run @('-BeforeResults', $script:Before, '-AfterResults', $other, '-OutputPath', $out)
        $r.Code | Should -Be 4
        $r.Text | Should -Match 'different tenants'
        Test-Path -LiteralPath $out | Should -BeFalse
    }
    It 'in a folder, skips an earlier run made with another selection and names it' {
        $folder = 'skip'
        $null = & $script:Write $folder $script:Fb $script:T0
        $null = & $script:Write $folder @(, @{ ControlId = 'AAD-1.1'; State = 'Gap'; Severity = 'High' }) $script:T0.AddDays(1) -Selected @('AAD-1.1')
        $null = & $script:Write $folder $script:Fb $script:T0.AddDays(2)
        $pair = Get-TPDriftRunPair -Path (Join-Path $script:Tmp $folder)
        $pair.Status | Should -Be 'Ok'
        (Get-TPRunRecordTime -Record $pair.Before) | Should -Be $script:T0
        @($pair.Skipped).Count | Should -Be 1
        $pair.Skipped[0] | Should -Match 'partial run of 1 selected control'
        (& $script:Run @('-Path', (Join-Path $script:Tmp $folder))).Code | Should -Be 0
    }
    It 'in a folder, skips an earlier run made with other skipped collections and names it (#451)' {
        $folder = 'skipflags'
        $read    = [ordered]@{ 'DNS-EmailRecords' = [ordered]@{ Status = 'Collected'; Note = '' } }
        $skipDns = [ordered]@{ 'DNS-EmailRecords' = [ordered]@{ Status = 'Skipped'; Note = 'Skipped for this run with -SkipDNS.' } }
        $null = & $script:Write $folder $script:Fb $script:T0 -Coverage $read
        $null = & $script:Write $folder $script:Fb $script:T0.AddDays(1) -Coverage $skipDns
        $null = & $script:Write $folder $script:Fb $script:T0.AddDays(2) -Coverage $read
        $pair = Get-TPDriftRunPair -Path (Join-Path $script:Tmp $folder)
        $pair.Status | Should -Be 'Ok'
        (Get-TPRunRecordTime -Record $pair.Before) | Should -Be $script:T0
        @($pair.Skipped).Count | Should -Be 1
        $pair.Skipped[0] | Should -Match 'DNS-EmailRecords skipped with a -Skip flag'
    }
    It 'asks for -Tenant when the folder holds several tenants, and uses it' {
        $folder = 'mixed'
        $null = & $script:Write $folder $script:Fb $script:T0
        $null = & $script:Write $folder $script:Fa $script:T0.AddDays(1)
        $null = & $script:Write $folder $script:Fb $script:T0 -Tag 'fabrikam' -Domain 'fabrikam.example' -TenantId 'bbbbbbbb-2222-4222-8222-000000000002'
        $r = & $script:Run @('-Path', (Join-Path $script:Tmp $folder))
        $r.Code | Should -Be 4
        $r.Text | Should -Match 'name one with -Tenant'
        (& $script:Run @('-Path', (Join-Path $script:Tmp $folder), '-Tenant', 'contoso')).Code | Should -Be 5
        (& $script:Run @('-Path', (Join-Path $script:Tmp $folder), '-Tenant', 'fabrikam')).Code | Should -Be 4 -Because 'one fabrikam run is fewer than two'
    }
    It '-PassThru returns the outcome, the exit code and the model' {
        $o = & $script:Script -Path (Join-Path $script:Tmp 'main') -OutputPath (Join-Path $script:Tmp 'cli-pass') -PassThru 6>$null
        $LASTEXITCODE | Should -Be 5
        $o.Outcome | Should -Be 'Regressions'
        $o.ExitCode | Should -Be 5
        @($o.Drift.Regressions).Count | Should -Be 2
        Test-Path -LiteralPath $o.Files.Html | Should -BeTrue
    }
}

Describe 'Drift: the batch runner' {
    It 'Invoke-TPBatchAssessment.ps1 -DriftReport runs the standalone script per client and reads its exit codes' {
        $path = Join-Path $script:RepoRoot 'Invoke-TPBatchAssessment.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) | Should -Contain 'DriftReport'
        $text = Get-Content -LiteralPath $path -Raw
        $text | Should -Match "New-TPDriftReport\.ps1'\) -Path \`$clientOut"
        $text | Should -Match "5 \{ 'Regressions' \}"
        $text | Should -Match "6 \{ 'Newly not assessed' \}"
    }
}
