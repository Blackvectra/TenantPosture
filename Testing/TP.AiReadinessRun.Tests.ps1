#Requires -Version 7.6
#
# TP.AiReadinessRun.Tests.ps1
#
# Guards the AI readiness run (#462): Invoke-TPAiReadinessAssessment.ps1 and
# Invoke-TPAssessment.ps1 -AiReadinessRun / -AiReadinessRules, the selection
# it records (Metadata.ControlSelection.Purpose = 'AiReadiness') and the places
# that list runs (fleet dashboard, report viewer, MCP reader).
#   - the selection is the review's catalog controls, with no Exchange service
#   - -ControlId / -ExcludeControlId / -Quick / -Framework are refused, exit 4,
#     before anything signs in; so is an invalid rules file
#   - every partial-run surface prints the one AI readiness sentence
#   - the fleet dashboard says "AI readiness run"; the viewer and MCP reader
#     carry the purpose
#   - the review is a view (principle 4): building and publishing it leaves the
#     results file byte for byte and the in-memory findings unchanged
# Data keys consumed: none live. Graph scopes / cmdlets: none.

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop 3>$null
    $script:Mod = Get-Module TenantPosture
    . (Join-Path $script:RepoRoot 'Testing' 'TP.MspFixtures.ps1')
    $script:Pwsh = (Get-Process -Id $PID).Path
    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-airun-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $null = [IO.Directory]::CreateDirectory($script:Tmp)
    $script:Sel = Resolve-TPControlSelection -Purpose AiReadiness
    # Stand-in Graph, Exchange and Teams modules so a child Invoke-TPAssessment.ps1
    # gets past its RequiredModules check; the refusals stop it before any sign-in.
    $script:Mods = Join-Path $script:Tmp 'mods'
    $exoVersion = [string](& $script:Mod { Get-TPExoModuleFloor }).Min
    foreach ($m in @(
            @{ N = 'Microsoft.Graph.Authentication'; V = '2.40.0'; G = 'b0b0b0b0-1111-4222-8333-444444444444' },
            @{ N = 'ExchangeOnlineManagement'; V = $exoVersion; G = 'c0c0c0c0-1111-4222-8333-555555555555' },
            @{ N = 'MicrosoftTeams'; V = '5.9.0'; G = 'd0d0d0d0-1111-4222-8333-666666666666' })) {
        $dir = Join-Path $script:Mods $m.N $m.V
        $null = New-Item -ItemType Directory -Path $dir -Force
        Set-Content -LiteralPath (Join-Path $dir "$($m.N).psd1") -Encoding utf8 -Value "@{ RootModule = '$($m.N).psm1'; ModuleVersion = '$($m.V)'; GUID = '$($m.G)'; FunctionsToExport = '*'; CmdletsToExport = @(); AliasesToExport = @() }"
        Set-Content -LiteralPath (Join-Path $dir "$($m.N).psm1") -Encoding utf8 -Value '# stand-in: the run is refused before sign-in'
    }
    function script:Invoke-TPChildAssessment {
        param([string[]] $Arguments)
        $old = $env:PSModulePath
        try {
            $env:PSModulePath = $script:Mods + [IO.Path]::PathSeparator + $env:PSModulePath
            & $script:Pwsh -NoProfile -File (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') @Arguments 2>&1 | Out-String
        } finally { $env:PSModulePath = $old }
    }
}

AfterAll {
    if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'AI readiness run: the selection' {
    It 'selects exactly the review catalog controls and records the purpose' {
        $cat = & $script:Mod { (Get-TPAiUseReviewCatalog).Definition }
        $script:Sel.Valid | Should -BeTrue
        @($script:Sel.SelectedControlIds | Sort-Object) | Should -Be @(@($cat.Controls) | Sort-Object -Unique)
        $script:Sel.Purpose | Should -BeExactly 'AiReadiness'
        $rec = & $script:Mod { param($s) ConvertTo-TPControlSelectionRecord -Selection $s } $script:Sel
        $rec.Purpose | Should -BeExactly 'AiReadiness'
        $rec.Partial | Should -BeTrue
    }
    It 'never connects Exchange Online, and the SharePoint shell only when asked' {
        $script:Sel.Services['Exchange'] | Should -BeFalse
        $script:Sel.Services['SharePointShell'] | Should -BeFalse
        (Resolve-TPControlSelection -Purpose AiReadiness -IncludeSharePointShell).Services['Exchange'] | Should -BeFalse
    }
    It 'refuses a -ControlId or -ExcludeControlId list beside it' {
        $r = Resolve-TPControlSelection -Purpose AiReadiness -Include 'AAD-1.1'
        $r.Valid | Should -BeFalse
        ($r.Errors -join ' ') | Should -Match 'selects its own controls'
    }
    It 'every partial-run surface prints the one AI readiness sentence' {
        Format-TPControlSelectionNotice -Selection $script:Sel |
            Should -BeExactly "This run assessed only the $($script:Sel.SelectedCount) controls the AI readiness review needs. It is not a posture assessment."
        # Other partial runs keep their own sentence.
        Format-TPControlSelectionNotice -Selection (Resolve-TPControlSelection -Include 'AAD-1.1') | Should -Match '^Partial run: 1 of '
    }
}

Describe 'AI readiness run: refusals before sign-in' {
    It 'Invoke-TPAiReadinessAssessment.ps1 refuses -Quick, -ControlId, -ExcludeControlId and -Framework with exit 4' {
        foreach ($a in @(@('-Quick'), @('-ControlId', 'AAD-1.1'), @('-ExcludeControlId', 'AAD-1.1'), @('-Framework', 'CIS'))) {
            $out = & $script:Pwsh -NoProfile -File (Join-Path $script:RepoRoot 'Invoke-TPAiReadinessAssessment.ps1') @a -NonInteractive 2>&1 | Out-String
            $LASTEXITCODE | Should -Be 4 -Because "$($a[0]) is refused"
            $out | Should -Match 'Nothing was run'
        }
    }
    It 'Invoke-TPAssessment.ps1 -AiReadinessRun refuses -JsonOnly with exit 4' {
        $out = Invoke-TPChildAssessment -Arguments @('-AiReadinessRun', '-JsonOnly', '-NonInteractive')
        $LASTEXITCODE | Should -Be 4
        $out | Should -Match 'JsonOnly is not accepted'
    }
    It 'an invalid -AiReadinessRules file stops the run with exit 4 before anything connects' {
        $bad = Join-Path $script:Tmp 'bad-rules.psd1'
        Set-Content -LiteralPath $bad -Value "@{ SchemaVersion = 'nope'; NotABlock = 1 }" -Encoding utf8
        $out = Invoke-TPChildAssessment -Arguments @('-AiReadinessRules', $bad, '-NonInteractive', '-OutputPath', (Join-Path $script:Tmp 'refused'))
        $LASTEXITCODE | Should -Be 4
        $out | Should -Match 'AI readiness rules'
        $out | Should -Not -Match 'Connecting'
    }
    It 'the batch runner looks the client''s rules file up through Get-TPAiReadinessRules and passes it on' {
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPBatchAssessment.ps1') -Raw
        $src | Should -Match 'Get-TPAiReadinessRules -ClientName'
        $src | Should -Match "\`$params\['AiReadinessRules'\]"
    }
}

Describe 'AI readiness run: where runs are listed' {
    BeforeAll {
        $script:Root = Join-Path $script:Tmp 'output'
        $t = [datetime]::new(2030, 6, 1, 9, 0, 0, [DateTimeKind]::Utc)
        $full = New-TPMspFixtureResults -Time $t -Findings @(@('AAD-1.1', 'Gap', 'High'))
        $air  = New-TPMspFixtureResults -Time $t.AddDays(2) -Findings @(@('AAD-1.1', 'Satisfied', 'High')) -SelectedControlIds @('AAD-1.1') -Purpose AiReadiness
        $script:FullPath = Write-TPMspFixture -Object $full -Path (Join-Path $script:Root 'contoso-20300601-090000-results.json')
        $script:AirPath  = Write-TPMspFixture -Object $air  -Path (Join-Path $script:Root 'contoso-20300603-090000-results.json')
    }
    It 'the fleet dashboard calls the run an AI readiness run and keeps the full-run score' {
        $m = Get-TPFleetModel -OutputRoot $script:Root -Now ([datetime]::new(2030, 6, 15, 0, 0, 0, [DateTimeKind]::Utc))
        $c = @($m.Clients)[0]
        $c.Recheck.Kind | Should -Be 'Partial'
        $c.Recheck.Purpose | Should -BeExactly 'AiReadiness'
        $files = Publish-TPFleetDashboard -Model $m -OutputPath (Join-Path $script:Tmp 'fleet') -Brand $null
        $html = Get-Content -LiteralPath $files.Html -Raw
        $html | Should -Match 'AI readiness run'
        $html | Should -Not -Match 'Partial re-check'
    }
    It 'the viewer''s metadata reader passes the purpose on, and nothing for another run' {
        . (Join-Path $script:RepoRoot 'Lib' 'Test-TPDomainName.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Resolve-TPRunFolder.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Resolve-TPWebRunPath.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPWebRunIndex.ps1')
        (Read-TPWebRunMetadata -Path $script:AirPath).Purpose | Should -BeExactly 'AiReadiness'
        (Read-TPWebRunMetadata -Path $script:FullPath).Purpose | Should -BeExactly ''
    }
    It 'the MCP run header carries the purpose' {
        . (Join-Path $script:RepoRoot 'Mcp' 'Invoke-TPMcpTool.ps1')
        $meta = (Get-Content -LiteralPath $script:AirPath -Raw | ConvertFrom-Json).Metadata
        (Get-TPMcpRunHeader -Metadata $meta -Folder '_flat' -Id 'contoso-20300603-090000').purpose | Should -BeExactly 'AiReadiness'
    }
}

Describe 'AI readiness review is a view (principle 4)' {
    It 'building and publishing the review changes neither the results file nor the findings' {
        $p = Write-TPMspFixture -Object (New-TPMspFixtureResults -Time ([datetime]::new(2030, 6, 1, 9, 0, 0, [DateTimeKind]::Utc)) -Findings @(@('AAD-1.1', 'Gap', 'High'), @('AAD-1.2', 'Satisfied', 'Critical'))) -Path (Join-Path $script:Tmp 'view' 'contoso-results.json')
        $before = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
        $n = @(Get-TPFindings).Count
        $model = Get-TPAiReadinessReview -ResultsPath $p -Rules (Get-TPAiReadinessRules)
        if ((Get-TPObjectField -Item $model -Key 'Available' -Default $true) -ne $false) {
            $null = Publish-TPAiReadinessReview -Model $model -OutputPath (Join-Path $script:Tmp 'view' 'contoso-ai-readiness-review.html')
        }
        (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash | Should -Be $before
        @(Get-TPFindings).Count | Should -Be $n
    }
}
