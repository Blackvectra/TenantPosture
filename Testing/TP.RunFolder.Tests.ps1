#Requires -Version 7.6
<#
    TP.RunFolder.Tests.ps1
    Purpose: One folder per run (<output>\<client>\<time>\client and \internal,
             Lib/Resolve-TPRunFolder.ps1), and every reader finds a run in it as well as
             one in the older flat layout: the viewer's index and path guard, the drift
             report, Apply-TPBaseline's default and the run ledger. Also the closing
             lines of a run (Get-TPRunOutcome).
    Data keys: none.  Cmdlets: none (no tenant, no network).
#>

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:Root 'Lib' 'Get-TPObjectField.ps1')
    . (Join-Path $script:Root 'Lib' 'Test-TPDomainName.ps1')
    . (Join-Path $script:Root 'Lib' 'Resolve-TPRunFolder.ps1')
    . (Join-Path $script:Root 'Lib' 'Resolve-TPWebRunPath.ps1')
    . (Join-Path $script:Root 'Lib' 'Get-TPWebRunIndex.ps1')
    . (Join-Path $script:Root 'Lib' 'Get-TPDriftReport.ps1')
    . (Join-Path $script:Root 'Lib' 'Get-TPRunOutcome.ps1')
    $script:NewRun = {
        param([string] $Out, [string] $Domain, [string] $Id)
        $f = New-TPRunFolder -OutputPath $Out -BaseName $Id -Domain $Domain
        Set-Content -LiteralPath (Join-Path $f.Internal "$Id-results.json") -Value '{"Metadata":{"TenantDomain":"contoso.onmicrosoft.com"}}'
        Set-Content -LiteralPath (Join-Path $f.Client "$Id-assessment.html") -Value "<html>$Id</html>"
        $null = New-Item -ItemType Directory -Path (Join-Path $f.Client "$Id-report")
        Set-Content -LiteralPath (Join-Path $f.Client "$Id-report" 'index.html') -Value '<html>site</html>'
        $f
    }
}

Describe 'New-TPRunFolder' {
    It 'makes <client>/<time>/client and /internal' {
        $f = New-TPRunFolder -OutputPath $TestDrive -BaseName 'contoso-20261224-093000' -Domain 'contoso.com'
        $f.Root | Should -Be (Join-Path $TestDrive 'contoso.com' '20261224-093000')
        Test-Path -LiteralPath $f.Client -PathType Container | Should -BeTrue
        Test-Path -LiteralPath $f.Internal -PathType Container | Should -BeTrue
    }
    It 'adds no second client level when the output folder is the client''s own (a batch run)' {
        $own = Join-Path $TestDrive 'batch' 'contoso.com'
        (New-TPRunFolder -OutputPath $own -BaseName 'contoso-20261224-093000' -Domain 'contoso.com').Root | Should -Be (Join-Path $own '20261224-093000')
    }
    It 'makes no empty client folder for a run that writes only the results file' {
        $f = New-TPRunFolder -OutputPath $TestDrive -BaseName 'json-20261224-093000' -Domain 'json.example' -InternalOnly
        Test-Path -LiteralPath $f.Client | Should -BeFalse
    }
    It 'keeps "<Domain>" inside the output folder' -ForEach @(@{ Domain = '../../up' }, @{ Domain = '..' }, @{ Domain = '/etc' }, @{ Domain = '' }) {
        $rootFull = [System.IO.Path]::GetFullPath((Join-Path $TestDrive 'safe')) + [System.IO.Path]::DirectorySeparatorChar
        $f = New-TPRunFolder -OutputPath (Join-Path $TestDrive 'safe') -BaseName 'x-20261224-093000' -Domain $Domain
        [System.IO.Path]::GetFullPath($f.Root).StartsWith($rootFull) | Should -BeTrue
    }
}

Describe 'Which client a run is filed under' {
    BeforeAll {
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force
        $script:Clients = Join-Path $TestDrive 'clients.json'
        Set-Content -LiteralPath $script:Clients -Value '{"clients":[{"ClientName":"Contoso","TenantDomain":"contoso.com","TenantId":"11111111-2222-3333-4444-555555555555","DelegatedOrg":"contoso.onmicrosoft.com"}]}'
        $script:Name = { param($p) & (Get-Module TenantPosture) { param($a) Resolve-TPRunClientDomain @a } $p }
    }
    It 'uses the client the run was started for' {
        & $script:Name @{ DeclaredDomain = 'asked.example'; TenantId = '11111111-2222-3333-4444-555555555555'; RecordedDomain = 'contoso.onmicrosoft.com'; ClientsFile = $script:Clients } | Should -Be 'asked.example'
    }
    It 'finds the client in clients.json by tenant ID, then by routing domain' {
        & $script:Name @{ TenantId = '11111111-2222-3333-4444-555555555555'; RecordedDomain = 'other.example'; ClientsFile = $script:Clients } | Should -Be 'contoso.com'
        & $script:Name @{ TenantId = ''; RecordedDomain = 'Contoso.onmicrosoft.com'; ClientsFile = $script:Clients } | Should -Be 'contoso.com'
    }
    It 'falls back to the domain the run recorded' {
        & $script:Name @{ TenantId = ''; RecordedDomain = 'new.example'; ClientsFile = $script:Clients } | Should -Be 'new.example'
    }
}

Describe 'Readers find a run in either layout' {
    BeforeAll {
        $script:Out = Join-Path $TestDrive 'out'
        $script:RunA = & $script:NewRun $script:Out 'contoso.com' 'contoso-20261224-093000'
        $script:RunB = & $script:NewRun $script:Out 'contoso.com' 'contoso-20261224-101500'
        Set-Content -LiteralPath (Join-Path $script:Out 'contoso-20261201-080000-results.json') -Value '{}'
        Set-Content -LiteralPath (Join-Path $script:Out 'contoso-20261201-080000-assessment.html') -Value '<html>old</html>'
    }
    It 'lists all three runs with their reports' {
        $rows = @(Get-TPWebRunList -OutputRoot $script:Out)
        @($rows.id | Sort-Object) | Should -Be @('contoso-20261201-080000', 'contoso-20261224-093000', 'contoso-20261224-101500')
        @($rows | Where-Object { -not $_.hasReport }) | Should -BeNullOrEmpty
        @($rows | Where-Object id -eq 'contoso-20261224-093000')[0].folder | Should -Be 'contoso.com'
        @($rows | Where-Object id -eq 'contoso-20261224-093000')[0].hasSite | Should -BeTrue
    }
    It 'resolves the report, a site page and the results file to the run''s own folders' {
        $a = @{ OutputRoot = $script:Out; Folder = 'contoso.com'; Id = 'contoso-20261224-093000' }
        (Resolve-TPWebRunPath @a -Kind Report).Path   | Should -Be (Join-Path $script:RunA.Client 'contoso-20261224-093000-assessment.html')
        (Resolve-TPWebRunPath @a -Kind SitePage -Page 'index.html').Path | Should -Be (Join-Path $script:RunA.Client 'contoso-20261224-093000-report' 'index.html')
        (Resolve-TPWebRunPath @a -Kind Results).Path  | Should -Be (Join-Path $script:RunA.Internal 'contoso-20261224-093000-results.json')
    }
    It 'serves nothing through a linked run folder' {
        $far = Join-Path $TestDrive 'far'
        $f = & $script:NewRun $far 'x.example' 'linked-20261224-120000'
        try { $null = New-Item -ItemType SymbolicLink -Path (Join-Path $script:Out 'contoso.com' '20261224-120000') -Target $f.Root -ErrorAction Stop }
        catch { Set-ItResult -Skipped -Because 'this host cannot create a symbolic link'; return }
        (Resolve-TPWebRunPath -OutputRoot $script:Out -Folder 'contoso.com' -Id 'linked-20261224-120000' -Kind Report).Status | Should -Be 'NotFound'
        [System.IO.Directory]::Delete((Join-Path $script:Out 'contoso.com' '20261224-120000'))
    }
    It 'does not take a file copied into another run''s folder for that run' {
        $copy = Join-Path $script:RunA.Internal 'fabrikam-20260101-000000-results.json'
        Set-Content -LiteralPath $copy -Value '{}'
        try { @(Get-TPWebRunList -OutputRoot $script:Out).id | Should -Not -Contain 'fabrikam-20260101-000000' }
        finally { Remove-Item -LiteralPath $copy }
    }
    It 'the image policy reads the run''s results file from internal' {
        Set-Content -LiteralPath (Join-Path $script:RunB.Internal 'contoso-20261224-101500-results.json') -Value '{"Metadata":{"Brand":{"LogoUrl":"https://cdn.example/l.png"}}}'
        Get-TPWebRunImageSources -ReportPath (Join-Path $script:RunB.Client 'contoso-20261224-101500-assessment.html') -Id 'contoso-20261224-101500' -ImgSrc "'self'" -Cache @{} | Should -Be "'self' https://cdn.example"
    }
    It 'drift pairs runs from the output folder (old and new) and from the client folder' {
        (Get-TPDriftRunCandidates -Path $script:Out -Tenant 'contoso').Files.Count | Should -Be 3
        $own = Get-TPDriftRunCandidates -Path (Join-Path $script:Out 'contoso.com')
        $own.Status | Should -Be 'Ok'
        Split-Path -Leaf $own.Files[0] | Should -Be 'contoso-20261224-101500-results.json'
    }
    It 'drift refuses two clients that share a first label instead of pairing them' {
        $two = Join-Path $TestDrive 'two'
        $null = & $script:NewRun $two 'contoso.com' 'contoso-20261224-093000'
        $null = & $script:NewRun $two 'contoso.net' 'contoso-20261224-101500'
        $c = Get-TPDriftRunCandidates -Path $two -Tenant 'contoso'
        $c.Status  | Should -Be 'SeveralTenants'
        $c.Message | Should -Match 'contoso\.com, contoso\.net'
    }
    It 'a client document made later goes to the run''s client folder, or beside an older file' {
        Get-TPRunClientFolder -ResultsPath (Join-Path $script:RunA.Internal 'contoso-20261224-093000-results.json') | Should -Be $script:RunA.Client
        Get-TPRunClientFolder -ResultsPath (Join-Path $script:Out 'contoso-20261201-080000-results.json') | Should -Be $script:Out
        Get-TPRunClientFolder -ResultsPath (Join-Path $script:Out 'internal' 'contoso-20261201-080000-results.json') | Should -Be (Join-Path $script:Out 'internal')
    }
}

Describe 'Get-TPRunOutcome' {
    BeforeAll {
        $script:Cov = @{ EXO = @{ Status = 'Failed'; Note = "Access denied`nsecond line" }; AAD = @{ Status = 'Collected'; Note = '' }; Teams = @{ Status = 'Partial'; Note = '2 of 3' }; DNS = @{ Status = 'Skipped'; Note = '' } }
    }
    It 'names each failed and partial read with its reason, failed first' {
        $t = @(Get-TPRunOutcome -ExitCode 3 -Coverage $script:Cov | ForEach-Object Text)
        $t[0] | Should -Match 'some reads failed.*exit code 3'
        $t[1] | Should -Match '1 failed, 1 partly read'
        $t[2] | Should -Match '\[x\] EXO: Access denied\z'
        $t[3] | Should -Match '\[!\] Teams: 2 of 3'
        $t.Count | Should -Be 4
    }
    It 'claims nothing about the reads when none is recorded (a republished run)' {
        (@(Get-TPRunOutcome -ExitCode 0 -Coverage @{}) | ForEach-Object Text) -join ' ' | Should -Not -Match 'No read reported'
        (@(Get-TPRunOutcome -ExitCode 0 -Coverage @{ AAD = @{ Status = 'Collected'; Note = '' } }) | ForEach-Object Text) -join ' ' | Should -Match 'No read reported a problem'
    }
    It 'does not call the reads clean at exit code 0 when the coverage holds a <Status> one (a republished run)' -ForEach @{ Status = 'Failed' }, @{ Status = 'Partial' } {
        $l = @(Get-TPRunOutcome -ExitCode 0 -Coverage @{ AAD = @{ Status = 'Collected'; Note = '' }; EXO = @{ Status = $Status; Note = 'why' } })
        $l[0].Text  | Should -Not -Match 'No read reported'
        $l[0].Text  | Should -Match 'not fully read.*exit code 0'
        $l[0].Color | Should -Be 'Yellow'
    }
    It 'says when the main report was not written' {
        $gone = Join-Path $TestDrive 'nope-assessment.html'
        (@(Get-TPRunOutcome -ExitCode 0 -Coverage @{} -ExpectedReport $gone) | ForEach-Object Text) -join ' ' | Should -Match 'main report was not written'
        $there = Join-Path $TestDrive 'there-assessment.html'; Set-Content -LiteralPath $there -Value 'x'
        $t = (@(Get-TPRunOutcome -ExitCode 0 -Coverage @{} -ExpectedReport $there) | ForEach-Object Text) -join ' '
        $t | Should -Not -Match 'not written'
        $t | Should -Match 'Open first\s+.*there-assessment'
    }
    It 'says how many it left out' {
        $many = @{}; 1..5 | ForEach-Object { $many["F$_"] = @{ Status = 'Failed'; Note = 'x' } }
        @(Get-TPRunOutcome -ExitCode 3 -Coverage $many -MaxProblems 2 | ForEach-Object Text)[-1] | Should -Match 'and 3 more'
    }
    It 'never says the tenant is clean (exit code <_>)' -ForEach 0, 1, 2, 3, 4, 10, 11, 12 {
        @(Get-TPRunOutcome -ExitCode $_ -Coverage @{} | ForEach-Object Text) -join ' ' | Should -Not -Match 'no issues|compliant|secure|safe|clean|passed'
    }
    It 'warns that client files carry names' {
        $f = New-TPRunFolder -OutputPath $TestDrive -BaseName 'o-20261224-093000' -Domain 'o.example'
        $t = @(Get-TPRunOutcome -ExitCode 0 -Coverage @{} -RunFolder $f | ForEach-Object Text) -join "`n"
        $t | Should -Match 'not redacted'
    }
}
