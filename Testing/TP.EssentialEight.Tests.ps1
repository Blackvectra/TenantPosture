#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
.SYNOPSIS
    TP.EssentialEight.Tests.ps1 — TenantPosture
    Purpose: Keep the ASD Essential Eight mapping honest. The framework entry in
             Config/frameworks.json defines the eight strategies; Config/essential-eight.json
             holds the cited requirements, the relation and note of every mapping and the
             coverage of each strategy; References.EssentialEight in Config/controls.json
             carries the citations. These tests keep the three in step, prove the view
             (Get-TPEssentialEightView) and the -Framework EssentialEight selection change no
             verdict and no score, and forbid wording that claims a maturity level.
    Data keys consumed: none. Graph scopes / cmdlets: none.
#>

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:E8 = Get-Content (Join-Path $script:Root 'Config' 'essential-eight.json') -Raw -Encoding utf8 | ConvertFrom-Json -Depth 20
    $fw = Get-Content (Join-Path $script:Root 'Config' 'frameworks.json') -Raw -Encoding utf8 | ConvertFrom-Json -Depth 10
    $script:Fw = @($fw.frameworks | Where-Object Id -eq 'EssentialEight')[0]
    $script:Codes = @($script:Fw.Strategies | ForEach-Object { [string]$_.Code })
    $script:Controls = @((Get-Content (Join-Path $script:Root 'Config' 'controls.json') -Raw -Encoding utf8 | ConvertFrom-Json -Depth 30).controls)
    $script:ReqById = @{}
    foreach ($r in @($script:E8.Requirements)) { $script:ReqById[[string]$r.Id] = $r }
    # Every (control, requirement) citation in controls.json.
    $script:Cited = [System.Collections.Generic.List[string]]::new()
    foreach ($c in $script:Controls) {
        $p = $c.References.PSObject.Properties['EssentialEight']
        if ($p) { foreach ($id in @($p.Value)) { $script:Cited.Add("$($c.ControlId)|$id") } }
    }
    $script:Mapped = @($script:E8.Mappings | ForEach-Object { "$($_.Control)|$($_.Requirement)" })

    # A synthetic run: every control, the five states in turn, citations from controls.json.
    function New-E8SyntheticFindings {
        param([switch] $WithoutEssentialEight)
        Clear-TPState
        $states = @('Satisfied', 'Gap', 'Partial', 'NotApplicable', 'Error')
        $n = 0
        foreach ($c in (Get-TPControlDefinitions)) {
            $n++
            $cit = @(Get-TPFrameworkCitations -ControlId $c.ControlId)
            if ($WithoutEssentialEight) { $cit = @($cit | Where-Object { $_ -notlike 'EssentialEight:*' }) }
            Add-TPFinding -ControlId $c.ControlId -State $states[$n % 5] -Severity $c.Severity `
                -Category $c.Category -Title $c.Title -Detail 'synthetic' -FrameworkIds $cit
        }
        return @(Get-TPFindings)
    }
    $script:Meta = @{ TenantDomain = 'contoso.onmicrosoft.com'; TenantId = '0'; Operator = 'a@b.com'
                      AssessmentDate = 'November 30, 2026'; AssessmentTime = '2026-11-30T00:00:00Z'
                      ToolVersion = '4.14.3'; QuickScan = $false }
    $script:Conn = @{ Graph = $true; EXO = $true; IPPSSession = $true; Teams = $true; SharePoint = $true }
}

AfterAll {
    Clear-TPState
    Remove-Module 'TenantPosture' -Force -ErrorAction SilentlyContinue
}

Describe 'The Essential Eight framework entry and its source' {
    It 'frameworks.json defines the November 2023 maturity model and exactly the eight strategies' {
        $script:Fw | Should -Not -BeNullOrEmpty
        $script:Fw.Version | Should -Be 'November 2023'
        $script:Fw.FullName | Should -Match 'Essential Eight Maturity Model \(November 2023\)'
        $script:Fw.URL | Should -Match '^https://www\.cyber\.gov\.au/'
        $names = @($script:Fw.Strategies | ForEach-Object { [string]$_.Name })
        $names | Should -Be @('Application control', 'Patch applications', 'Configure Microsoft Office macro settings',
            'User application hardening', 'Restrict administrative privileges', 'Patch operating systems',
            'Multi-factor authentication', 'Regular backups')
        @($script:Codes | Select-Object -Unique).Count | Should -Be 8
    }
    It 'the catalog records the edition, the date it was checked and where the levels came from' {
        $script:E8.Source.Edition | Should -Be $script:Fw.Version
        $script:E8.Source.CheckedOn | Should -Match '^\d{4}-\d{2}-\d{2}$'
        $script:E8.Source.Url | Should -Be $script:Fw.URL
        @($script:E8.Source.LevelSources).Count | Should -BeGreaterThan 0
        [string]$script:E8.Source.Limitation | Should -Not -BeNullOrEmpty
    }
}

Describe 'Every Essential Eight citation points to a defined strategy and requirement' {
    It 'every requirement belongs to a strategy the framework entry defines, at a level of One to Three, and its id says so' {
        foreach ($r in @($script:E8.Requirements)) {
            $script:Codes | Should -Contain ([string]$r.Strategy) -Because "$($r.Id) names strategy $($r.Strategy)"
            [int]$r.MaturityLevel | Should -BeIn @(1, 2, 3)
            [string]$r.Id | Should -Match ('^' + [regex]::Escape([string]$r.Strategy) + '-ML' + [int]$r.MaturityLevel + '-[A-Z0-9]+$')
            [string]$r.Requirement | Should -Not -BeNullOrEmpty
            if ($r.Ism) {
                [string]$r.Ism | Should -Match '^ISM-\d{4}$'
                ([string]$r.Id).Split('-')[-1] | Should -Be ([string]$r.Ism).Substring(4) -Because "$($r.Id) must end in its ISM number"
            } else {
                [string]$r.LevelNote | Should -Not -BeNullOrEmpty -Because "$($r.Id) has no confirmed ISM number and must say where it came from"
            }
        }
        @($script:E8.Requirements | ForEach-Object Id | Select-Object -Unique).Count | Should -Be @($script:E8.Requirements).Count
    }
    It 'every References.EssentialEight value names a requirement in the catalog (and so a defined strategy)' {
        $script:Cited.Count | Should -BeGreaterThan 0
        foreach ($pair in $script:Cited) {
            $rid = $pair.Split('|')[1]
            $script:ReqById.ContainsKey($rid) | Should -BeTrue -Because "$pair cites a requirement the catalog does not define"
            $script:Codes | Should -Contain ([string]$script:ReqById[$rid].Strategy)
        }
    }
    It 'citations and mappings are the same set of (control, requirement) pairs, with no duplicates' {
        @($script:Mapped | Select-Object -Unique).Count | Should -Be $script:Mapped.Count
        @($script:Cited | Select-Object -Unique).Count | Should -Be $script:Cited.Count
        @(Compare-Object -ReferenceObject @($script:Mapped) -DifferenceObject @($script:Cited)) | Should -BeNullOrEmpty
    }
    It 'every mapping has a documented relation and a note, and every mapped control exists' {
        $relations = @($script:E8.Relations.PSObject.Properties.Name)
        foreach ($m in @($script:E8.Mappings)) {
            [string]$m.Relation | Should -BeIn $relations
            [string]$m.Note | Should -Not -BeNullOrEmpty
            @($script:Controls | Where-Object ControlId -eq $m.Control).Count | Should -Be 1
        }
    }
    It 'every requirement in the catalog is cited by some control' {
        foreach ($rid in $script:ReqById.Keys) {
            @($script:Cited | Where-Object { $_.EndsWith("|$rid") }).Count | Should -BeGreaterThan 0 -Because "$rid is defined but nothing cites it"
        }
    }
    It 'every strategy states its coverage, and None means no control is mapped to it' {
        foreach ($code in $script:Codes) {
            $cov = $script:E8.Coverage.PSObject.Properties[$code].Value
            $cov | Should -Not -BeNullOrEmpty -Because "$code needs a coverage statement"
            [string]$cov.Level | Should -BeIn @('None', 'Little', 'Partial')
            [string]$cov.Note | Should -Not -BeNullOrEmpty
            $mapped = @($script:E8.Requirements | Where-Object Strategy -eq $code).Count
            if ($cov.Level -eq 'None') { $mapped | Should -Be 0 } else { $mapped | Should -BeGreaterThan 0 }
        }
    }
    It 'a control considered and not mapped exists and says why' {
        foreach ($n in @($script:E8.NotMapped)) {
            @($script:Controls | Where-Object ControlId -eq $n.Control).Count | Should -Be 1
            [string]$n.Reason | Should -Not -BeNullOrEmpty
        }
    }
    It 'controls.json still conforms to its schema with the Essential Eight citations' {
        Test-Json -Json (Get-Content (Join-Path $script:Root 'Config' 'controls.json') -Raw) `
            -SchemaFile (Join-Path $script:Root 'Config' 'schema' 'controls.schema.json') -ErrorAction SilentlyContinue | Should -BeTrue
    }
    It 'the catalog and the document use US spelling' {
        $text = (Get-Content (Join-Path $script:Root 'Config' 'essential-eight.json') -Raw) +
                (Get-Content (Join-Path $script:Root 'docs' 'TP-ESSENTIAL-EIGHT.md') -Raw)
        $text | Should -Not -Match '(?i)\b(licence|organisation|organisations|behaviour|defence|enrolment|catalogue|analyse|analysed|authorised|unauthorised|sanitised|labelled|grey|synchronised|virtualised)\b'
    }
    It 'the document lists every mapping and every strategy coverage level' {
        $doc = Get-Content (Join-Path $script:Root 'docs' 'TP-ESSENTIAL-EIGHT.md') -Raw
        foreach ($m in @($script:E8.Mappings)) {
            $doc | Should -Match ("\| $([regex]::Escape($m.Control)) [^|]+\|[^|]+\|[^|]+\| ``$([regex]::Escape($m.Requirement))``") -Because "the mapping table must list $($m.Control) -> $($m.Requirement)"
        }
        foreach ($s in @($script:Fw.Strategies)) {
            $doc | Should -Match ("\| $([regex]::Escape($s.Code)) $([regex]::Escape($s.Name)) \| $($script:E8.Coverage.PSObject.Properties[$s.Code].Value.Level) \|")
        }
        $rows = @([regex]::Matches($doc, '(?m)^\| [A-Z]{2,4}-\d+\.\d+ .*\| (Partial|Equivalent) \|')).Count
        $rows | Should -Be @($script:E8.Mappings).Count
    }
}

Describe 'Get-TPEssentialEightView is a view: no finding, no verdict, no score' {
    It 'returns the eight strategies in the framework order with counts that add up' {
        $f = New-E8SyntheticFindings
        $v = Get-TPEssentialEightView -Findings $f
        $v.Available | Should -BeTrue
        @($v.Strategies | ForEach-Object Code) | Should -Be $script:Codes
        foreach ($s in $v.Strategies) {
            ($s.Satisfied + $s.Partial + $s.Gap + $s.Error + $s.NotAssessed) | Should -Be $s.MappedControls
        }
        $sum = $v.Summary
        ($sum.Satisfied + $sum.Partial + $sum.Gap + $sum.Error + $sum.NotAssessed) | Should -Be $sum.MappedControls
        $sum.MappedControls | Should -Be @($script:E8.Mappings | ForEach-Object Control | Select-Object -Unique).Count
        # No percentage anywhere in the view.
        ($v | ConvertTo-Json -Depth 10) | Should -Not -Match '"(Score|Percent|Coverage%|MaturityLevelMet|Met)"\s*:'
    }
    It 'a NotApplicable finding and a control with no finding are both not assessed, never satisfied' {
        Clear-TPState
        Add-TPFinding -ControlId 'AAD-1.2' -State 'NotApplicable' -Category 'Identity' -Title 'MFA' -Detail 'not read'
        $v = Get-TPEssentialEightView -Findings @(Get-TPFindings)
        $mfa = @($v.Strategies | Where-Object Code -eq 'MFA')[0]
        $mfa.Satisfied | Should -Be 0
        $mfa.NotAssessed | Should -Be $mfa.MappedControls
        $req = @($mfa.Requirements | Where-Object Id -eq 'MFA-ML1-1504')[0]
        @($req.Controls)[0].State | Should -Be 'NotAssessed'
    }
    It 'a control counts by its worst finding' {
        Clear-TPState
        Add-TPFinding -ControlId 'AAD-1.2' -State 'Satisfied' -Category 'Identity' -Title 'MFA' -Detail 'a'
        Add-TPFinding -ControlId 'AAD-1.2' -State 'Gap' -Category 'Identity' -Title 'MFA' -Detail 'b'
        $v = Get-TPEssentialEightView -Findings @(Get-TPFindings)
        (@($v.Strategies | Where-Object Code -eq 'MFA')[0]).Gap | Should -Be 1
    }
    It 'building the view adds no finding and changes none' {
        $f = New-E8SyntheticFindings
        $before = (@(Get-TPFindings) | ConvertTo-Json -Depth 6)
        $null = Get-TPEssentialEightView -Findings $f
        (@(Get-TPFindings) | ConvertTo-Json -Depth 6) | Should -Be $before
    }
    It 'the Essential Eight citations move no score: overall and every scored framework are the same with and without them' {
        $with = New-E8SyntheticFindings
        $sWith = @{ All = (Get-TPCoverageScore -Findings $with -ErrorHandling 'Gap').Score }
        foreach ($fwId in 'CIS', 'SCuBA', 'NIST', 'CMMC', 'ISO27001', 'SOC2', 'HIPAA', 'PCIDSS', 'MITRE') {
            $sWith[$fwId] = (Get-TPCoverageScore -Findings $with -FrameworkId $fwId -ErrorHandling 'Gap').Score
        }
        $without = New-E8SyntheticFindings -WithoutEssentialEight
        (Get-TPCoverageScore -Findings $without -ErrorHandling 'Gap').Score | Should -Be $sWith.All
        foreach ($fwId in 'CIS', 'SCuBA', 'NIST', 'CMMC', 'ISO27001', 'SOC2', 'HIPAA', 'PCIDSS', 'MITRE') {
            (Get-TPCoverageScore -Findings $without -FrameworkId $fwId -ErrorHandling 'Gap').Score | Should -Be $sWith[$fwId] -Because "$fwId must not move"
        }
        @($with | ForEach-Object State) | Should -Be @($without | ForEach-Object State)
    }
}

Describe '-Framework EssentialEight' {
    BeforeAll {
        $script:EntryAst = [System.Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $script:Root 'Invoke-TPAssessment.ps1'), [ref]$null, [ref]$null)
        $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('e8-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Force -Path $script:Tmp | Out-Null
    }
    AfterAll { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }

    It 'the entry point and New-TPProfile accept it, and a profile DefaultFramework of EssentialEight is honored' {
        $param = $script:EntryAst.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'Framework' }
        $set = $param.Attributes | Where-Object { $_.TypeName.Name -eq 'ValidateSet' } | ForEach-Object { $_.PositionalArguments.Value }
        $set | Should -Contain 'EssentialEight'
        (Get-Command New-TPProfile).Parameters['DefaultFramework'].Attributes |
            Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } |
            ForEach-Object { $_.ValidValues } | Should -Contain 'EssentialEight'
        $src = (& (Join-Path $script:Root 'Testing' 'Get-TPAssessmentSource.ps1') -Root $script:Root)
        $src | Should -Match "-notin @\('NIST','CIS','SCuBA','CMMC','EssentialEight','All'\)"
        # All keeps meaning the four scored cards.
        $src | Should -Match "\`$Framework -eq 'All'\) \{ @\('CIS','SCuBA','NIST','CMMC'\) \}"
    }
    It 'selecting it alone renders the Essential Eight view and no scored framework cards' {
        $f = New-E8SyntheticFindings
        $p = Join-Path $script:Tmp 'e8.html'
        Publish-TPAssessmentHTML -Metadata $script:Meta -Findings $f -Connections $script:Conn -OutputPath $p -Frameworks @('EssentialEight') | Out-Null
        $h = Get-Content -LiteralPath $p -Raw
        $h | Should -Match 'id="essential-eight"'
        $h | Should -Not -Match 'id="fw-section"'
        $h | Should -Match 'data-goto="essential-eight"'
        $h | Should -Match ([regex]::Escape((ConvertTo-TPHtmlSafe (Get-TPEssentialEightDisclaimer))))
    }
    It 'the view states no percentage and claims no maturity level' {
        $f = New-E8SyntheticFindings
        $p = Join-Path $script:Tmp 'e8w.html'
        Publish-TPAssessmentHTML -Metadata $script:Meta -Findings $f -Connections $script:Conn -OutputPath $p -Frameworks @('EssentialEight') | Out-Null
        $h = Get-Content -LiteralPath $p -Raw
        $start = $h.IndexOf('<div class="card mt" id="essential-eight">')
        $start | Should -BeGreaterThan 0
        $end = $h.IndexOf('<!-- NIST 800-53 CONTROL FAMILY ROLLUP -->', $start)
        $section = $h.Substring($start, $end - $start)
        $section | Should -Not -Match '%'
        $section | Should -Not -Match '(?i)\bcompliant\b|\bcompliance\b|no issues found|\bsafe\b|\bmeets?\b|\bachieve[sd]?\b|\breaches\b|maturity level (one|two|three|1|2|3) (is )?(met|achieved|reached)'
        $section | Should -Match 'does not determine a maturity level'
    }
    It 'the default selection does not add the view, and a report with it beside NIST keeps the NIST card' {
        $f = New-E8SyntheticFindings
        $p1 = Join-Path $script:Tmp 'default.html'
        Publish-TPAssessmentHTML -Metadata $script:Meta -Findings $f -Connections $script:Conn -OutputPath $p1 | Out-Null
        (Get-Content -LiteralPath $p1 -Raw) | Should -Not -Match 'id="essential-eight"'
        $p2 = Join-Path $script:Tmp 'both.html'
        Publish-TPAssessmentHTML -Metadata $script:Meta -Findings $f -Connections $script:Conn -OutputPath $p2 -Frameworks @('NIST', 'EssentialEight') | Out-Null
        $h2 = Get-Content -LiteralPath $p2 -Raw
        $h2 | Should -Match 'id="essential-eight"'
        $h2 | Should -Match 'id="fw-section"'
        $h2 | Should -Match 'grid-template-columns:repeat\(1,1fr\)'
    }
    It 'publishing the view moves no framework score' {
        $f = New-E8SyntheticFindings
        $before = @{}
        foreach ($fwId in 'CIS', 'SCuBA', 'NIST', 'CMMC') { $before[$fwId] = (Get-TPCoverageScore -Findings $f -FrameworkId $fwId -ErrorHandling 'Gap').Score }
        $overall = (Get-TPCoverageScore -Findings $f -ErrorHandling 'Gap').Score
        Publish-TPAssessmentHTML -Metadata $script:Meta -Findings $f -Connections $script:Conn -OutputPath (Join-Path $script:Tmp 's.html') -Frameworks @('EssentialEight') | Out-Null
        foreach ($fwId in 'CIS', 'SCuBA', 'NIST', 'CMMC') {
            (Get-TPCoverageScore -Findings $f -FrameworkId $fwId -ErrorHandling 'Gap').Score | Should -Be $before[$fwId]
        }
        (Get-TPCoverageScore -Findings $f -ErrorHandling 'Gap').Score | Should -Be $overall
    }
    It 'the XLSX matrix has an Essential Eight sheet and keeps the framework out of its percentage table' {
        $src = Get-Content (Join-Path $script:Root 'Publishers' 'Publish-TPComplianceMatrix.ps1') -Raw
        $src | Should -Match "\('Essential Eight', 'EssentialEight', 'E8'"
        $src | Should -Match "EssentialEight\s+= \[string\]\(\(Get-TPNestedProperty -Object \`$ctrl -Path 'References\.EssentialEight'"
        $fws = [regex]::Match($src, "(?s)fws = \{.*?\}").Value
        $fws | Should -Not -BeNullOrEmpty
        $fws | Should -Not -Match 'EssentialEight'
    }
}
