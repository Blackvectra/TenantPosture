#Requires -Version 7.6
<#
    TP.ReportView.Tests.ps1
    Purpose: Invoke-TPAssessment.ps1 -ReportView names the optional deliverables in one list.
             Pinned here: the parameter's ValidateSet is the table in Lib/Resolve-TPReportView.ps1
             (one definition), every value is a [switch] of the entry point and does what that
             switch does ('All' is -AllFiles), a value is refused wherever its switch is, and
             -ReportView with -JsonOnly is refused.
    Service boundary: stub Graph, Exchange and Teams modules, with PSModulePath reduced to the
             stubs and PowerShell's own modules; every stub sign-in refuses. The end-to-end cases
             republish a saved results file (-FromResults), which signs in to nothing.
    Data keys: none.  Cmdlets: none (stubs only).
#>

Describe '-ReportView' {
    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        $script:EntryPath = Join-Path $script:Root 'Invoke-TPAssessment.ps1'
        $script:Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-reportview-' + [guid]::NewGuid().ToString('N'))
        $script:Mods = Join-Path $script:Tmp 'mods'
        New-Item -ItemType Directory -Path $script:Mods -Force | Out-Null

        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module TenantPosture
        $script:Names = @(Get-TPReportViewName)
        $script:EntryCmd = Get-Command -Name $script:EntryPath
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:EntryPath, [ref]$null, [ref]$null)

        $exoVersion = [string](& $script:Mod { Get-TPExoModuleFloor }).Min
        $newStub = {
            param([string] $Name, [string] $Version, [string] $Guid, [string] $Body)
            $dir = Join-Path $script:Mods $Name $Version
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir "$Name.psd1") -Encoding utf8 -Value "@{ RootModule = '$Name.psm1'; ModuleVersion = '$Version'; GUID = '$Guid'; FunctionsToExport = '*'; CmdletsToExport = @(); AliasesToExport = @() }"
            Set-Content -LiteralPath (Join-Path $dir "$Name.psm1") -Encoding utf8 -Value $Body
        }
        & $newStub 'Microsoft.Graph.Authentication' '2.40.0' 'b3b3b3b3-1111-4222-8333-444444444444' 'function Connect-MgGraph { [CmdletBinding()] param($Scopes, $ContextScope, [switch] $NoWelcome, $TenantId, $Environment) throw "sign-in attempted" }; function Get-MgContext { $null }; function Disconnect-MgGraph { }; function Invoke-MgGraphRequest { throw "sign-in attempted" }'
        & $newStub 'ExchangeOnlineManagement' $exoVersion 'c3c3c3c3-1111-4222-8333-555555555555' 'function Connect-ExchangeOnline { throw "sign-in attempted" }; function Disconnect-ExchangeOnline { }; function Get-ConnectionInformation { @() }'
        & $newStub 'MicrosoftTeams' '5.9.0' 'd3d3d3d3-1111-4222-8333-666666666666' 'function Connect-MicrosoftTeams { throw "sign-in attempted" }'

        $script:Run = {
            param([string] $ArgText)
            $old = $env:PSModulePath
            try {
                $env:PSModulePath = $script:Mods + [System.IO.Path]::PathSeparator + (Join-Path $PSHOME 'Modules')
                $cmd = "& '$($script:EntryPath)' -NonInteractive $ArgText; exit `$LASTEXITCODE"
                $text = (& (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String)
                $code = $LASTEXITCODE
            } finally { $env:PSModulePath = $old }
            [pscustomobject]@{ Text = ($text -replace "\e\[[0-9;]*m", ''); Code = $code }
        }

        # A saved results file to republish: two findings on real catalog controls.
        $ids = @((Get-Content -LiteralPath (Join-Path $script:Root 'Config' 'controls.json') -Raw | ConvertFrom-Json).controls |
            Where-Object { $_.ControlId -like 'AAD-*' } | Select-Object -First 2 -ExpandProperty ControlId)
        $findings = @(
            [ordered]@{ ControlId = $ids[0]; State = 'Gap'; Severity = 'High'; Title = "t $($ids[0])"; Category = 'Test'; Detail = 'fixture'; CurrentValue = ''; Remediation = ''; FrameworkIds = @() }
            [ordered]@{ ControlId = $ids[1]; State = 'Satisfied'; Severity = 'High'; Title = "t $($ids[1])"; Category = 'Test'; Detail = 'fixture'; CurrentValue = ''; Remediation = ''; FrameworkIds = @() }
        )
        $meta = [ordered]@{ TenantDomain = 'contoso.example'; TenantId = 'aaaaaaaa-1111-4111-8111-000000000002'; AssessmentTime = (Get-Date).AddHours(-1).ToString('o'); ToolVersion = '4.14.3' }
        $script:Results = Join-Path $script:Tmp 'saved-results.json'
        [ordered]@{ Metadata = $meta; Findings = $findings; RawData = @{}; Coverage = @{} } |
            ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:Results -Encoding utf8
    }

    AfterAll {
        Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    Context 'one definition' {
        It 'the parameter''s ValidateSet is Get-TPReportViewName, in the same order' {
            $p = @($script:Ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'ReportView' })
            $p.Count | Should -Be 1
            $set = @($p[0].Attributes | Where-Object { $_.TypeName.Name -eq 'ValidateSet' })
            $set.Count | Should -Be 1
            @($set[0].PositionalArguments | ForEach-Object { $_.Value }) | Should -Be $script:Names
            $script:EntryCmd.Parameters['ReportView'].ParameterType | Should -Be ([string[]])
        }
        It 'every value but All is a [switch] parameter of the entry point; All is -AllFiles' {
            foreach ($n in $script:Names) {
                $sw = if ($n -eq 'All') { 'AllFiles' } else { $n }
                $script:EntryCmd.Parameters.ContainsKey($sw) | Should -BeTrue -Because "-ReportView $n turns on -$sw"
                $script:EntryCmd.Parameters[$sw].ParameterType | Should -Be ([switch]) -Because "-$sw"
            }
        }
        It 'every switch the entry point passes to the publish phase is a value, apart from the formats and the off switches' {
            $call = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-TPPublishPhase' }, $true))
            $call.Count | Should -Be 1
            $passed = @($call[0].CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.Argument } | ForEach-Object { $_.ParameterName })
            $notViews = @('JsonOnly', 'Pdf', 'SkipReportSite', 'AllFiles')
            $missing = @($passed | Where-Object { $_ -notin $notViews -and $_ -notin $script:Names })
            $missing | Should -BeNullOrEmpty -Because 'a new deliverable switch belongs in Get-TPReportViewName too'
        }
        It 'leaves out -Pdf, -JsonOnly and -SkipReportSite, which are not deliverables' {
            foreach ($n in 'Pdf', 'JsonOnly', 'SkipReportSite', 'AllFiles') { $n | Should -Not -BeIn $script:Names }
        }
    }

    Context 'Resolve-TPReportView' {
        It 'turns each value into its switch, and All into AllFiles' {
            Resolve-TPReportView -View 'NISTMatrix' | Should -Be @('NISTMatrix')
            Resolve-TPReportView -View 'All' | Should -Be @('AllFiles')
            @(Resolve-TPReportView -View 'SSP', 'All', 'HIPAA') | Should -Be @('AllFiles', 'HIPAA', 'SSP')
        }
        It 'returns each switch once, in table order, in the table''s spelling' {
            @(Resolve-TPReportView -View 'ssp', 'NISTMATRIX', 'SSP', 'nistmatrix') | Should -Be @('NISTMatrix', 'SSP')
        }
        It 'returns nothing for nothing' {
            @(Resolve-TPReportView -View @()) | Should -BeNullOrEmpty
            @(Resolve-TPReportView -View $null) | Should -BeNullOrEmpty
        }
        It 'refuses a value that is not in the table' {
            { Resolve-TPReportView -View 'Pdf' } | Should -Throw "*'Pdf' is not a -ReportView value*"
        }
    }

    Context '-Preset' {
        It 'the <_> ValidateSet is Get-TPReportPreset, in the same order' -ForEach 'Invoke-TPAssessment.ps1', 'Invoke-TPBatchAssessment.ps1' {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root $_), [ref]$null, [ref]$null)
            $p = @($ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'Preset' })
            $p.Count | Should -Be 1
            @(($p[0].Attributes | Where-Object { $_.TypeName.Name -eq 'ValidateSet' }).PositionalArguments.Value) | Should -Be @((Get-TPReportPreset).Name)
        }
        It 'every preset names only -ReportView values, and Standard adds none' {
            foreach ($p in Get-TPReportPreset) { foreach ($v in $p.Views) { $v | Should -BeIn $script:Names -Because $p.Name } }
            @(Resolve-TPReportPreset -Preset 'standard') | Should -BeNullOrEmpty
            @(Resolve-TPReportPreset -Preset 'compliance') | Should -Be @('NISTMatrix', 'SSP', 'ImprovementPlan')
            { Resolve-TPReportPreset -Preset 'Monthly' } | Should -Throw "*is not a -Preset value*"
        }
        It 'writes the same files as the switches it stands for, plus what -ReportView adds (-FromResults)' {
            $a = Join-Path $script:Tmp 'bypreset'; $b = Join-Path $script:Tmp 'byswitch2'
            $r = & $script:Run "-FromResults '$($script:Results)' -Preset Compliance -ReportView BOD2501 -SkipReportSite -OutputPath '$a'"
            $null = & $script:Run "-FromResults '$($script:Results)' -NISTMatrix -SSP -ImprovementPlan -BOD2501 -SkipReportSite -OutputPath '$b'"
            $shape = { param($d) @(Get-ChildItem -LiteralPath $d -File -Recurse | ForEach-Object { $_.Name -replace '^.*?-\d{8}-\d{6}', '' } | Sort-Object) }
            (& $shape $a) -join ' ' | Should -Match 'nist-800-53-matrix' -Because $r.Text
            & $shape $a | Should -Be (& $shape $b)
        }
        It 'is refused where one of its reports is, before anything signs in: <Line>' -ForEach @(
            @{ Line = '-Preset Prospect -ControlId AAD-1.2'; Text = '-ProspectSnapshot is a first look' }
            @{ Line = '-Preset Standard -JsonOnly'; Text = '-Preset: -JsonOnly writes only the results JSON' }
        ) {
            $r = & $script:Run "$Line -OutputPath '$(Join-Path $script:Tmp 'refusepreset')'"
            $r.Code | Should -Be 4 -Because $r.Text
            $r.Text | Should -Match $Text
            $r.Text | Should -Not -Match 'sign-in attempted'
        }
        It 'the batch runner refuses the same combinations before the first sign-in, and passes the preset on' {
            $batch = Join-Path $script:Root 'Invoke-TPBatchAssessment.ps1'
            $old = $env:PSModulePath
            try {
                $env:PSModulePath = $script:Mods + [System.IO.Path]::PathSeparator + (Join-Path $PSHOME 'Modules')
                $text = (& (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -File $batch -Preset Onboarding -ControlId 'AAD-1.2' *>&1 | Out-String)
                $LASTEXITCODE | Should -Be 4 -Because $text
            } finally { $env:PSModulePath = $old }
            $text | Should -Match '-OnboardingReport is a first look at the whole tenant'
            $text | Should -Not -Match 'sign-in attempted'
            Get-Content -LiteralPath $batch -Raw | Should -Match "params\['Preset'\]\s+= \`$Preset"
        }
    }

    Context 'the entry point' {
        It 'checks the conflict table with -ReportView''s switches turned on' {
            $src = Get-Content -LiteralPath $script:EntryPath -Raw
            $src | Should -Match 'Resolve-TPReportView -View \$ReportView'
            $resolveAt = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Resolve-TPReportView' }, $true))[0].Extent.StartLineNumber
            $conflictAt = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Get-TPRunConflict' }, $true))[0].Extent.StartLineNumber
            $resolveAt | Should -BeLessThan $conflictAt
        }
        It 'refuses a value wherever its switch is refused (-ReportView OnboardingReport with -ControlId), before anything signs in' {
            $r = & $script:Run "-ControlId AAD-1.2 -ReportView OnboardingReport -OutputPath '$(Join-Path $script:Tmp 'refuse1')'"
            $r.Code | Should -Be 4 -Because $r.Text
            $r.Text | Should -Match '-OnboardingReport is a first look at the whole tenant'
            $r.Text | Should -Match 'Nothing was run'
            $r.Text | Should -Not -Match 'sign-in attempted'
        }
        It 'refuses -ReportView with -JsonOnly' {
            $r = & $script:Run "-FromResults '$($script:Results)' -JsonOnly -ReportView NISTMatrix -OutputPath '$(Join-Path $script:Tmp 'refuse2')'"
            $r.Code | Should -Be 4 -Because $r.Text
            $r.Text | Should -Match '-ReportView: -JsonOnly writes only the results JSON'
        }
        It 'refuses a value that is not in the set when the parameters bind' {
            # A binding error stops the script before its first line; in the child's -Command
            # the exit code that follows is not the script's, so the text and the absence of
            # any work are what show it.
            $r = & $script:Run "-ReportView Pdf -OutputPath '$(Join-Path $script:Tmp 'refuse3')'"
            $r.Text | Should -Match "Cannot validate argument on parameter 'ReportView'"
            $r.Text | Should -Not -Match 'Loading TenantPosture module'
            $r.Text | Should -Not -Match 'sign-in attempted'
        }
        It 'writes what the named switches write, and no other optional deliverable (-FromResults)' {
            $out = Join-Path $script:Tmp 'pick'
            $r = & $script:Run "-FromResults '$($script:Results)' -ReportView NISTMatrix,ChangeImpact -SkipReportSite -OutputPath '$out'"
            $r.Text | Should -Not -Match 'sign-in attempted'
            @(Get-ChildItem -Recurse -LiteralPath $out -Filter '*-nist-800-53-matrix.md' -ErrorAction SilentlyContinue).Count | Should -Be 1 -Because $r.Text
            @(Get-ChildItem -Recurse -LiteralPath $out -Filter '*-change-impact.html' -ErrorAction SilentlyContinue).Count | Should -Be 1 -Because $r.Text
            @(Get-ChildItem -Recurse -LiteralPath $out -Filter '*-nist-improvement-plan.md' -ErrorAction SilentlyContinue).Count | Should -Be 0 -Because 'ImprovementPlan was not named'
            @(Get-ChildItem -Recurse -LiteralPath $out -Filter '*-ssp*' -ErrorAction SilentlyContinue).Count | Should -Be 0 -Because 'SSP was not named'
        }
        It 'writes the same files as the switches it names' {
            $a = Join-Path $script:Tmp 'byview'; $b = Join-Path $script:Tmp 'byswitch'
            $null = & $script:Run "-FromResults '$($script:Results)' -ReportView ImprovementPlan,BOD2501 -SkipReportSite -OutputPath '$a'"
            $null = & $script:Run "-FromResults '$($script:Results)' -ImprovementPlan -BOD2501 -SkipReportSite -OutputPath '$b'"
            # The file names carry the run time; compare what follows it.
            $shape = { param($d) @(Get-ChildItem -LiteralPath $d -File -Recurse | ForEach-Object { $_.Name -replace '^.*?-\d{8}-\d{6}', '' } | Sort-Object) }
            $viaView = & $shape $a
            $viaView | Should -Not -BeNullOrEmpty
            $viaView | Should -Be (& $shape $b)
        }
    }
}
