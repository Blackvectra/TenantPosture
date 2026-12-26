#Requires -Version 7.6
#
# TP.ClientRegistrySync.Tests.ps1
#
# Guards Sync-TPClientRegistry.ps1 and Lib/Get-TPClientRegistryPlan.ps1: filling the
# clients file from the operator's GDAP relationships.
#   - only an 'active' relationship makes a customer current; one entry per tenant
#   - a customer already in the file is never changed; a new one is added switched off
#   - an entry with no active relationship is reported, never removed or deactivated
#   - a placeholder (all-zero) TenantId matches nothing
#   - domains come from GET /organization in its raw shape; unresolved is said, not guessed
#   - the script only reads Graph, writes only the clients file, and only through ShouldProcess
# Fixtures are hashtables, the shape Invoke-TPGraphRequest returns.
# Data keys consumed: none. Graph scopes / cmdlets: none live.

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:Now = [datetime]::new(2030, 6, 15, 12, 0, 0, [DateTimeKind]::Utc)

    function New-Rel([string]$Tid, [string]$Name, [string]$Status = 'active', [string]$End = '2031-01-01T00:00:00Z') {
        @{ id = [guid]::NewGuid().ToString(); displayName = "rel-$Name"; status = $Status; endDateTime = $End
           customer = @{ tenantId = $Tid; displayName = $Name } }
    }
    function New-Registry([object[]]$Entries) {
        [pscustomobject]@{ clients = @($Entries | ForEach-Object { [pscustomobject]$_ }) }
    }
    $script:A = 'aaaaaaaa-1111-4111-8111-000000000001'
    $script:B = 'bbbbbbbb-2222-4222-8222-000000000002'
    $script:C = 'cccccccc-3333-4333-8333-000000000003'
    $script:Org = @{
        id = $script:B; displayName = 'Fabrikam'
        verifiedDomains = @(
            @{ name = 'fabrikam.onmicrosoft.com'; isInitial = $true; isDefault = $false; type = 'Managed' }
            @{ name = 'Fabrikam.com'; isInitial = $false; isDefault = $true; type = 'Managed' }
            @{ name = 'fabrikam.mail.onmicrosoft.com'; isInitial = $false; isDefault = $false; type = 'Managed' }
            @{ name = 'fabrikam.net'; isInitial = $false; isDefault = $false; type = 'Managed' }
        )
    }
}

Describe 'Client registry plan: who is current' {
    It 'counts one customer per tenant, from active relationships only' {
        $rels = @(
            (New-Rel $script:A 'Contoso'), (New-Rel $script:A 'Contoso' -End '2032-01-01T00:00:00Z'),
            (New-Rel $script:B 'Fabrikam' 'terminated'), (New-Rel $script:C 'Northwind' 'expired')
        )
        $p = Get-TPClientRegistryPlan -Relationships $rels -Registry (New-Registry @()) -Now $script:Now
        $p.CurrentCustomers | Should -Be 1
        @($p.New).Count | Should -Be 1
        $p.New[0].TenantId | Should -Be $script:A
    }

    It 'never counts a relationship whose status was not read' {
        $r = New-Rel $script:A 'Contoso'; $r.Remove('status')
        $p = Get-TPClientRegistryPlan -Relationships @($r) -Registry (New-Registry @()) -Now $script:Now
        $p.CurrentCustomers | Should -Be 0
    }

    It 'ignores a relationship with no usable tenant id' {
        $p = Get-TPClientRegistryPlan -Relationships @((New-Rel 'not-a-guid' 'X'), (New-Rel '00000000-0000-0000-0000-000000000000' 'Y')) -Registry (New-Registry @()) -Now $script:Now
        $p.CurrentCustomers | Should -Be 0
    }
}

Describe 'Client registry plan: what is added' {
    It 'never re-adds or changes a customer already in the file (TenantId, any case)' {
        $reg = New-Registry @(@{ ClientName = 'Contoso Ltd'; TenantId = $script:A.ToUpperInvariant(); TenantDomain = 'contoso.com'; Active = $true })
        $p = Get-TPClientRegistryPlan -Relationships @(New-Rel $script:A 'Contoso') -Registry $reg -Now $script:Now
        @($p.New).Count | Should -Be 0
        $p.AlreadyInFile[0].ClientName | Should -Be 'Contoso Ltd'
    }

    It 'adds a new customer switched off, every Skip flag false, with resolved domains' {
        $res = @{ $script:B = [pscustomobject]@{ Status = 'Resolved'; Domains = (Get-TPOrganizationDomainSet -Organization $script:Org); Reason = '' } }
        $p = Get-TPClientRegistryPlan -Relationships @(New-Rel $script:B 'Fabrikam') -Registry (New-Registry @()) -Resolved $res -Now $script:Now
        $n = $p.New[0]
        $n.Active | Should -BeFalse
        foreach ($k in 'SkipPurview', 'SkipTeams', 'SkipSharePoint', 'SkipIntune', 'SkipPowerPlatform', 'SkipDNS') { $n[$k] | Should -BeFalse }
        $n.ClientName | Should -Be 'Fabrikam'
        $n.TenantDomain | Should -Be 'fabrikam.com'
        $n.DelegatedOrg | Should -Be 'fabrikam.onmicrosoft.com'
        @($n.DnsDomains) | Should -Be @('fabrikam.com', 'fabrikam.net')
        $n.Notes | Should -Match 'Review it'
    }

    It 'a placeholder entry (all-zero TenantId) does not hide a real customer' {
        $reg = New-Registry @(@{ ClientName = 'Sample'; TenantId = '00000000-0000-0000-0000-000000000000'; Active = $false })
        $p = Get-TPClientRegistryPlan -Relationships @(New-Rel $script:B 'Fabrikam') -Registry $reg -Now $script:Now
        @($p.New).Count | Should -Be 1
        @($p.NoActiveRelationship).Count | Should -Be 0
    }

    It 'says when domains were not looked up, and leaves them empty rather than guessing' {
        $p = Get-TPClientRegistryPlan -Relationships @(New-Rel $script:B 'Fabrikam') -Registry (New-Registry @()) -Now $script:Now
        $n = $p.New[0]
        $n.TenantDomain | Should -BeNullOrEmpty
        $n.DelegatedOrg | Should -BeNullOrEmpty
        @($n.DnsDomains).Count | Should -Be 0
        $n.Notes | Should -Match 'not looked up'
    }

    It 'writes DnsDomains as a JSON array for <Label> (clients.schema.json requires an array)' -ForEach @(
        @{ Label = 'no custom domain'; Domains = @() }
        @{ Label = 'one custom domain'; Domains = @('fabrikam.com') }
        @{ Label = 'two custom domains'; Domains = @('fabrikam.com', 'fabrikam.net') }
        @{ Label = 'unresolved domains'; Domains = $null }
    ) {
        # Judged through ConvertTo-Json, the shape the script writes: an @() around the read
        # would hide a value unrolled to a string or $null.
        $res = @{}
        if ($null -ne $Domains) {
            $res[$script:B] = [pscustomobject]@{ Status = 'Resolved'; Reason = ''
                Domains = [ordered]@{ DefaultDomain = 'fabrikam.com'; InitialDomain = 'fabrikam.onmicrosoft.com'; DnsDomains = $Domains } }
        }
        $p = Get-TPClientRegistryPlan -Relationships @(New-Rel $script:B 'Fabrikam') -Registry (New-Registry @()) -Resolved $res -Now $script:Now
        $json = [pscustomobject]$p.New[0] | ConvertTo-Json -Depth 5 -Compress
        $list = @($Domains | Where-Object { $_ })
        $expected = '"DnsDomains":[' + (($list | ForEach-Object { '"' + $_ + '"' }) -join ',') + ']'
        $json | Should -Match ([regex]::Escape($expected))
    }

    It 'says why domains could not be read' {
        $res = @{ $script:B = [pscustomobject]@{ Status = 'Failed'; Domains = $null; Reason = 'the sign-in reached tenant X, not Y.' } }
        $p = Get-TPClientRegistryPlan -Relationships @(New-Rel $script:B 'Fabrikam') -Registry (New-Registry @()) -Resolved $res -Now $script:Now
        $p.New[0].DelegatedOrg | Should -BeNullOrEmpty
        $p.New[0].Notes | Should -Match 'could not be read: the sign-in reached tenant X'
    }

    It 'uses the tenant id as the name when the relationship carries none' {
        $r = New-Rel $script:B ''
        $p = Get-TPClientRegistryPlan -Relationships @($r) -Registry (New-Registry @()) -Now $script:Now
        $p.New[0].ClientName | Should -Be $script:B
    }
}

Describe 'Client registry plan: what is reported' {
    It 'reports an entry with no active relationship, active or not, and changes nothing' {
        $reg = New-Registry @(
            @{ ClientName = 'Gone Active'; TenantId = $script:A; Active = $true },
            @{ ClientName = 'Gone Inactive'; TenantId = $script:C; Active = $false })
        $before = $reg | ConvertTo-Json -Depth 10
        $p = Get-TPClientRegistryPlan -Relationships @(New-Rel $script:B 'Fabrikam') -Registry $reg -Now $script:Now
        @($p.NoActiveRelationship).Count | Should -Be 2
        ($p.NoActiveRelationship | Where-Object ClientName -eq 'Gone Active').Active | Should -BeTrue
        ($reg | ConvertTo-Json -Depth 10) | Should -Be $before
    }

    It 'reports access ending within the window, by the latest end among a customer''s relationships' {
        $rels = @(
            (New-Rel $script:A 'Contoso' -End '2030-06-20T00:00:00Z'), (New-Rel $script:A 'Contoso' -End '2030-12-01T00:00:00Z'),
            (New-Rel $script:B 'Fabrikam' -End '2030-07-01T00:00:00Z')
        )
        $p = Get-TPClientRegistryPlan -Relationships $rels -Registry (New-Registry @()) -Now $script:Now -ExpiringDays 30
        @($p.EndingSoon).Count | Should -Be 1
        $p.EndingSoon[0].TenantId | Should -Be $script:B
    }
}

Describe 'Organization domains: the raw GET /organization shape' {
    It 'reads default, initial and DNS domains, lowercased, without the .onmicrosoft.com ones' {
        $d = Get-TPOrganizationDomainSet -Organization $script:Org
        $d.DefaultDomain | Should -Be 'fabrikam.com'
        $d.InitialDomain | Should -Be 'fabrikam.onmicrosoft.com'
        @($d.DnsDomains) | Should -Be @('fabrikam.com', 'fabrikam.net')
    }

    It 'reads a boolean Graph returns as text for what it says' {
        $org = @{ verifiedDomains = @(@{ name = 'x.onmicrosoft.com'; isInitial = 'True'; isDefault = 'False' }, @{ name = 'x.com'; isInitial = 'False'; isDefault = 'True' }) }
        $d = Get-TPOrganizationDomainSet -Organization $org
        $d.InitialDomain | Should -Be 'x.onmicrosoft.com'
        $d.DefaultDomain | Should -Be 'x.com'
    }

    It 'returns empty values, not a guess, when nothing was read' {
        $d = Get-TPOrganizationDomainSet -Organization $null
        $d.InitialDomain | Should -BeNullOrEmpty
        @($d.DnsDomains).Count | Should -Be 0
        (Get-TPOrganizationDomainSet -Organization @{ id = 'x' }).InitialDomain | Should -BeNullOrEmpty
    }
}

Describe 'Sync-TPClientRegistry.ps1: reads Graph, writes only the clients file' {
    BeforeAll {
        $script:Path = Join-Path $script:RepoRoot 'Sync-TPClientRegistry.ps1'
        $script:Text = Get-Content -LiteralPath $script:Path -Raw
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Path, [ref]$null, [ref]$null)
        $script:Commands = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
            ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique)
    }

    It 'parses without errors' {
        $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($script:Path, [ref]$null, [ref]$errs)
        @($errs).Count | Should -Be 0
    }

    It 'calls only TP commands a fresh import exports, or reaches internals in the module scope' {
        # A script runs outside the module, so a module-internal helper called directly fails
        # with CommandNotFound at run time. Commands inside a script block invoked in the
        # module's scope (& $tpModule { ... }) and functions the script defines are exempt.
        $defined = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
        # A Lib file the script dot-sources itself brings its functions into the script's scope.
        $defined += @([regex]::Matches($script:Ast.Extent.Text, "(?m)^\. \(Join-Path \`$scriptDir 'Lib' '(?<f>[\w-]+\.ps1)'\)") | ForEach-Object {
            $lib = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path -Parent $script:Path) 'Lib' $_.Groups['f'].Value), [ref]$null, [ref]$null)
            $lib.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true).Name
        })
        $direct = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | Where-Object {
            $name = $_.GetCommandName()
            if (-not $name -or $name -notmatch '^\w+-TP') { return $false }
            for ($p = $_.Parent; $p; $p = $p.Parent) {
                if ($p -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -and
                    $p.Parent -is [System.Management.Automation.Language.CommandAst] -and
                    $p.Parent.InvocationOperator -eq 'Ampersand' -and $p.Parent.CommandElements[0].Extent.Text -eq '$tpModule') { return $false }
            }
            $true
        } | ForEach-Object { $_.GetCommandName() } | Sort-Object -Unique)
        $exported = @((Get-Module TenantPosture).ExportedFunctions.Keys)
        @($direct | Where-Object { $_ -notin $exported -and $_ -notin $defined }) | Should -BeNullOrEmpty
    }

    It 'supports -WhatIf and -Confirm' {
        $script:Text | Should -Match 'CmdletBinding\(SupportsShouldProcess'
    }

    It 'calls Graph only through the GET-only paging helper' {
        $script:Commands | Should -Contain 'Get-TPGraphAllPages'
        foreach ($c in 'Invoke-MgGraphRequest', 'Invoke-RestMethod', 'Invoke-WebRequest') { $script:Commands | Should -Not -Contain $c }
        @($script:Commands | Where-Object { $_ -match '^(New|Set|Update|Remove)-Mg' }) | Should -BeNullOrEmpty
    }

    It 'writes only through Set-TPSensitiveFileContent, and only inside ShouldProcess' {
        foreach ($c in 'Set-Content', 'Out-File', 'Add-Content', 'Remove-Item', 'Move-Item', 'Copy-Item') { $script:Commands | Should -Not -Contain $c }
        $should = $script:Text.IndexOf('$PSCmdlet.ShouldProcess(')
        $should | Should -BeGreaterThan 0
        foreach ($m in [regex]::Matches($script:Text, 'Set-TPSensitiveFileContent')) { $m.Index | Should -BeGreaterThan $should }
    }

    It 'requests only its two read scopes' {
        $scopes = @([regex]::Matches($script:Text, "-Scopes '([^']+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $scopes | Should -Be @('DelegatedAdminRelationship.Read.All', 'Organization.Read.All')
    }

    It 'checks the tenant a customer sign-in reached before naming its domains' {
        $script:Text | Should -Match 'if \(\$readId\.ToLowerInvariant\(\) -ne \$tid\)'
    }

    It 'stops (exit 4) when the relationships could not be read completely, instead of reporting entries as gone' {
        $script:Text | Should -Match '(?s)Read-TPSyncGraphCollection -Uri \$uri\)\s*\} catch \{.*?exit 4'
    }

    It 'the assessment never requests DelegatedAdminRelationship.Read.All' {
        @(& (Get-Module TenantPosture) { Get-TPGraphScopeList }) | Should -Not -Contain 'DelegatedAdminRelationship.Read.All'
    }
}
