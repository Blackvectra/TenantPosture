#Requires -Version 7.6
#
# TP.ChangeTimeline.Tests.ps1
#
# Guards the change timeline: Lib/Get-TPChangeTimeline.ps1,
# Publishers/Publish-TPChangeTimeline.ps1 and New-TPChangeTimeline.ps1. It
# tells an operator what was built or changed since a date, so:
#   - every -Since flag is pinned, and an object with no date is never placed
#     before or after the date
#   - a source that was not read (key absent, Success false, section failed)
#     is named as not read and contributes no row, never "no changes"
#   - the reader keeps only names, dates and one descriptive field, and never
#     reads user accounts
#   - an incident-response file and a file with no raw data are refused
#   - output is escaped, CSV formulas are neutralized, no finding is created
#   - the real entry point writes the files and returns the documented codes
# Data keys consumed: none live. Graph scopes / cmdlets: none.

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-changes-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $null = [IO.Directory]::CreateDirectory($script:Tmp)
    $script:Script = Join-Path $script:RepoRoot 'New-TPChangeTimeline.ps1'

    # A results file in the shape Invoke-TPAssessment.ps1 writes, with the raw
    # shapes the collectors set. Every tenant and object is fictional.
    $script:NewResults = {
        param([hashtable] $RawData, [object[]] $Findings = @())
        [ordered]@{
            Metadata = [ordered]@{ TenantDomain = 'contoso.example'; TenantId = 'aaaaaaaa-1111-4111-8111-000000000001'; AssessmentTime = '2026-12-19T09:00:00Z'; ToolVersion = '4.14.3'; Operator = 'operator@msp.example' }
            Findings = $Findings
            RawData  = $RawData
        }
    }
    $script:Save = {
        param([string] $Name, [object] $Object)
        $p = Join-Path $script:Tmp $Name
        $Object | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $p -Encoding utf8
        return $p
    }
    $script:Raw = @{
        'AAD-CAPolicies' = @{ CollectorId = 'AAD-CAPolicies'; Success = $true; CollectedAt = '2026-12-19T09:00:00Z'; Data = @{
            Policies = @(
                @{ Id = 'p1'; DisplayName = 'Block legacy authentication'; State = 'enabled'; CreatedDateTime = '2025-11-20T15:00:00Z'; ModifiedDateTime = '2025-11-20T15:00:00Z'; Conditions = @{ Users = @{ IncludeUsers = @('All'); ExcludeUsers = @('secret-object-id') } } }
                @{ Id = 'p2'; DisplayName = 'Require MFA for all users'; State = 'enabled'; CreatedDateTime = '2024-03-01T10:00:00Z'; ModifiedDateTime = '2026-02-10T12:00:00Z' }
                @{ Id = 'p3'; DisplayName = 'Old report-only policy'; State = 'enabledForReportingButNotEnforced'; CreatedDateTime = '2023-05-01T10:00:00Z'; ModifiedDateTime = '' }
            ) } }
        'Intune-EndpointSecurity' = @{ CollectorId = 'Intune-EndpointSecurity'; Success = $true; CollectedAt = '2026-12-19T09:00:00Z'; Data = @{
            EndpointSecurityPolicies = @(
                @{ DisplayName = 'Defender Antivirus baseline'; TemplateType = 'Antivirus'; Source = 'configurationPolicies'; CreatedDateTime = '2025-12-02T18:00:00Z'; LastModifiedDateTime = '2026-06-01T18:00:00Z' }
                @{ DisplayName = 'Legacy firewall intent'; TemplateType = 'Firewall'; Source = 'intents' }
            )
            SectionStatus = @{ EndpointSecurityPolicies = 'Collected' } } }
        'EXO-Inventory' = @{ CollectorId = 'EXO-Inventory'; Success = $true; CollectedAt = '2026-12-19T09:00:00Z'; Data = @{
            InboundConnectors = @(@{ Name = '=HYPERLINK("http://x")'; ConnectorType = 'Partner'; WhenCreated = '01/15/2026 14:00:00' })
            OutboundConnectors = @()
            TransportRules = @(@{ Name = '<script>alert(1)</script>'; State = 'Enabled'; WhenChanged = '03/02/2026 08:00:00' })
            SectionStatus = @{ MailFlowConnectors = 'Collected'; TransportRules = 'Failed' } } }
        'AAD-AppPermissions' = @{ CollectorId = 'AAD-AppPermissions'; Success = $false; Data = @{ Grants = @(@{ PrincipalName = 'Should not appear'; Resource = 'Microsoft Graph'; Permission = 'Mail.Read'; GrantedOn = '2026-10-11T00:00:00Z' }) } }
        'AAD-Users' = @{ CollectorId = 'AAD-Users'; Success = $true; Data = @{ Users = @(@{ UPN = 'person@contoso.example'; CreatedDateTime = '2026-01-01T00:00:00Z' }) } }
    }
    $script:File = & $script:Save 'contoso-20261219-090000-results.json' (& $script:NewResults $script:Raw)
    $script:Rec = Read-TPChangeTimelineSource -Path $script:File
    $script:Since = [datetime]::new(2025, 11, 1, 0, 0, 0, [DateTimeKind]::Utc)
    $script:T = Get-TPChangeTimeline -Record $script:Rec -Since $script:Since
}

AfterAll {
    if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Change timeline: the -Since flag' {
    It 'flags <Expected>' -ForEach @(
        @{ C = '2025-11-02'; M = $null;        Expected = 'Created since' }
        @{ C = '2024-01-01'; M = '2026-01-01'; Expected = 'Changed since' }
        @{ C = '2024-01-01'; M = '2024-06-01'; Expected = 'Before' }
        @{ C = '2024-01-01'; M = $null;        Expected = 'Before' }
        @{ C = $null;        M = $null;        Expected = 'No date recorded' }
    ) {
        $c = if ($C) { [datetime]::SpecifyKind([datetime]$C, 'Utc') } else { $null }
        $m = if ($M) { [datetime]::SpecifyKind([datetime]$M, 'Utc') } else { $null }
        Get-TPChangeTimelineFlag -Created $c -Modified $m -Since ([datetime]::new(2025, 11, 1, 0, 0, 0, [DateTimeKind]::Utc)) | Should -Be $Expected
    }
    It 'gives no flag without -Since unless the object has no date' {
        Get-TPChangeTimelineFlag -Created ([datetime]::UtcNow) -Modified $null -Since $null | Should -Be ''
        Get-TPChangeTimelineFlag -Created $null -Modified $null -Since $null | Should -Be 'No date recorded'
    }
}

Describe 'Change timeline: the reader' {
    It 'keeps only names, dates and the descriptive field of each object' {
        $p1 = @($script:Rec.Sources['CA'].Items)[0]
        @($p1.Keys) | Sort-Object | Should -Be @('CreatedDateTime', 'DisplayName', 'ModifiedDateTime', 'State')
        ($script:Rec | ConvertTo-Json -Depth 20) | Should -Not -Match 'secret-object-id'
    }
    It 'never reads user accounts or the operator' {
        ($script:Rec | ConvertTo-Json -Depth 20) | Should -Not -Match 'person@contoso'
        @((Get-TPChangeTimelineSourceMap).Key) | Should -Not -Contain 'AAD-Users'
    }
    It 'hashes the file on disk' {
        $script:Rec.Sha256 | Should -Be (Get-FileHash -LiteralPath $script:File -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

Describe 'Change timeline: the model' {
    It 'lists read objects newest first, undated last' {
        $names = @($script:T.Rows.Name)
        $names[0] | Should -Be 'Defender Antivirus baseline'
        $names[-1] | Should -Be 'Legacy firewall intent'
        $script:T.Rows[-1].Flag | Should -Be 'No date recorded'
    }
    It 'flags each object against -Since' {
        $byName = @{}; foreach ($r in $script:T.Rows) { $byName[$r.Name] = $r.Flag }
        $byName['Block legacy authentication'] | Should -Be 'Created since'
        $byName['Require MFA for all users'] | Should -Be 'Changed since'
        $byName['Old report-only policy'] | Should -Be 'Before'
        $script:T.Counts['Created since'] | Should -Be 3
        $script:T.Counts['Changed since'] | Should -Be 1
    }
    It 'does not count a modified date equal to the created date as a change' {
        ($script:T.Rows | Where-Object Name -eq 'Block legacy authentication').Modified | Should -Be ''
    }
    It 'names a source that was not read and lists none of its objects' {
        $state = @{}; foreach ($s in $script:T.Sources) { $state[$s.Kind] = $s.State }
        $state['Application permission grant'] | Should -Be 'Collection failed'
        $state['Mail flow (transport) rule'] | Should -Be 'Section Failed'
        $state['Group'] | Should -Be 'Not collected'
        $state['Conditional Access policy'] | Should -Be 'Read'
        @($script:T.Rows.Name) | Should -Not -Contain 'Should not appear'
        @($script:T.Rows.Name) | Should -Not -Contain '<script>alert(1)</script>'
    }
    It 'lists application grants only from resources whose section completed, and names the rest' {
        # The collector keeps the grants read before a resource failed, marks
        # that resource Failed and still sets Success (Invoke-TPCollectAADAppPermissions).
        $raw = @{ 'AAD-AppPermissions' = @{ CollectorId = 'AAD-AppPermissions'; Success = $true; CollectedAt = '2026-12-19T09:00:00Z'; Data = @{
            Grants = @(
                @{ PrincipalName = 'Backup app'; Resource = 'Microsoft Graph'; Permission = 'Files.Read.All'; GrantedOn = '2026-10-11T00:00:00Z'; PrincipalType = 'Application' }
                @{ PrincipalName = 'Partial read'; Resource = 'Office 365 Exchange Online'; Permission = 'full_access_as_app'; GrantedOn = '2026-10-12T00:00:00Z'; PrincipalType = 'Application' }
            )
            SectionStatus = @{ 'Microsoft Graph' = 'Collected'; 'Office 365 Exchange Online' = 'Failed'; 'SharePoint' = 'NotRun' } } } }
        $t = Get-TPChangeTimeline -Record (Read-TPChangeTimelineSource -Path (& $script:Save 'partial-grants-results.json' (& $script:NewResults $raw)))
        $src = @($t.Sources | Where-Object Kind -eq 'Application permission grant')[0]
        $src.State   | Should -Be 'Read in part'
        @($src.NotRead) | Should -Be @('Office 365 Exchange Online')
        @($t.Rows.Name) | Should -Contain 'Backup app / Microsoft Graph / Files.Read.All'
        @($t.Rows.Name) | Should -Not -Contain 'Partial read / Office 365 Exchange Online / full_access_as_app'
        ($t.Notes -join ' ') | Should -Match 'not read for Office 365 Exchange Online'
    }
    It 'reads every application grant from an older file that records no per-resource status' {
        $raw = @{ 'AAD-AppPermissions' = @{ CollectorId = 'AAD-AppPermissions'; Success = $true; CollectedAt = '2026-12-19T09:00:00Z'; Data = @{
            Grants = @(@{ PrincipalName = 'Old app'; Resource = 'Microsoft Graph'; Permission = 'Mail.Read'; GrantedOn = '2026-10-11T00:00:00Z' }) } } }
        $t = Get-TPChangeTimeline -Record (Read-TPChangeTimelineSource -Path (& $script:Save 'old-grants-results.json' (& $script:NewResults $raw)))
        @($t.Sources | Where-Object Kind -eq 'Application permission grant')[0].State | Should -Be 'Read'
        @($t.Rows.Name) | Should -Contain 'Old app / Microsoft Graph / Mail.Read'
    }
    It 'names the areas it carries no dates for and what dates cannot show' {
        @($script:T.Uncovered).Count | Should -BeGreaterThan 3
        ($script:T.Notes -join ' ') | Should -Match 'not who'
    }
    It 'refuses an incident-response output' {
        $ir = & $script:Save 'ir.json' ([ordered]@{ Metadata = @{}; DeepDives = @() })
        $t = Get-TPChangeTimeline -Record (Read-TPChangeTimelineSource -Path $ir)
        $t.Available | Should -BeFalse
        $t.Refused | Should -BeTrue
    }
    It 'refuses a file with none of the raw data it reads' {
        $empty = & $script:Save 'empty.json' (& $script:NewResults @{})
        $t = Get-TPChangeTimeline -Record (Read-TPChangeTimelineSource -Path $empty)
        $t.Refused | Should -BeTrue
    }
    It 'is not available, without refusing, when nothing read carries a date' {
        $undated = & $script:Save 'undated.json' (& $script:NewResults @{ 'Intune-EndpointSecurity' = @{ Success = $true; Data = @{ EndpointSecurityPolicies = @(@{ DisplayName = 'x'; TemplateType = 'ASR' }); SectionStatus = @{ EndpointSecurityPolicies = 'Collected' } } } })
        $t = Get-TPChangeTimeline -Record (Read-TPChangeTimelineSource -Path $undated)
        $t.Available | Should -BeFalse
        $t.Refused | Should -BeFalse
    }
}

Describe 'Change timeline: the publisher' {
    BeforeAll {
        $script:Files = Publish-TPChangeTimeline -Timeline $script:T -OutputPath (Join-Path $script:Tmp 'out') -GeneratedAt ([datetime]::new(2026, 12, 19, 10, 0, 0, [DateTimeKind]::Utc))
        $script:Html = Get-Content -LiteralPath $script:Files.Html -Raw
        $script:Md = Get-Content -LiteralPath $script:Files.Markdown -Raw
        $script:Csv = Get-Content -LiteralPath $script:Files.Csv -Raw
    }
    It 'writes the three files under the documented names' {
        Split-Path -Leaf $script:Files.Html | Should -Be 'contoso-changes-20261219-100000.html'
        Test-Path -LiteralPath $script:Files.Markdown | Should -BeTrue
        Test-Path -LiteralPath $script:Files.Csv | Should -BeTrue
    }
    It 'carries the scope statement, the source table and the not-covered list' {
        foreach ($text in $script:Html, $script:Md) {
            $text | Should -Match 'not an audit trail'
            $text | Should -Match 'Not covered'
            $text | Should -Match 'Collection failed'
            $text | Should -Not -Match '(?i)\bcompliant\b|no changes found'
        }
    }
    It 'escapes HTML and neutralizes a CSV formula' {
        $script:Html | Should -Not -Match '<script>'
        $script:Csv | Should -Match '"''=HYPERLINK'
    }
    It 'creates no finding and calls nothing outside the machine' {
        Clear-TPState
        $null = Publish-TPChangeTimeline -Timeline $script:T -OutputPath (Join-Path $script:Tmp 'state')
        @(Get-TPFindings).Count | Should -Be 0
        foreach ($file in 'Lib/Get-TPChangeTimeline.ps1', 'Publishers/Publish-TPChangeTimeline.ps1', 'New-TPChangeTimeline.ps1') {
            $tokens = $null; $errs = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot $file), [ref]$tokens, [ref]$errs)
            @($errs).Count | Should -Be 0
            $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
            foreach ($cmd in $cmds) { $cmd | Should -Not -Match '^(Connect-|Invoke-(RestMethod|WebRequest|TPGraphRequest)$|Get-Mg|Resolve-TPDns$|Start-Process$|Add-TPFinding$|Set-TPRawData$|Get-TPRawData$|Register-TPCoverage$)' }
            (@($tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' ') | Should -Not -Match 'https?://'
        }
    }
}

Describe 'Change timeline: the standalone script' {
    BeforeAll {
        $script:Run = {
            param([string[]] $Arguments)
            $text = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File $script:Script @Arguments *>&1 | Out-String
            [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($text -replace "\e\[[0-9;]*m", '') }
        }
    }
    It 'writes the files and exits 0' {
        $out = Join-Path $script:Tmp 'script-out'
        $r = & $script:Run @('-Results', $script:File, '-Since', '2025-11-01', '-OutputPath', $out)
        $r.Code | Should -Be 0 -Because $r.Text
        @(Get-ChildItem -LiteralPath $out -Filter 'contoso-changes-*').Count | Should -Be 3
        $r.Text | Should -Match 'connected to nothing'
    }
    It 'exits 4 for an incident-response output and writes nothing' {
        $ir = & $script:Save 'ir2.json' ([ordered]@{ Metadata = @{}; DeepDives = @() })
        $out = Join-Path $script:Tmp 'script-ir'
        $r = & $script:Run @('-Results', $ir, '-OutputPath', $out)
        $r.Code | Should -Be 4
        Test-Path -LiteralPath $out | Should -BeFalse
    }
}
