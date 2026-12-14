#Requires -Version 7.6
#
# TP.ClientRegistry.Tests.ps1
# TenantPosture
#
# -RegisterApp records each onboarded tenant in Config/clients.json, whose
# shape is { "clients": [ ... ] }. An unparseable file used to be replaced by
# a new one holding only the tenant just onboarded — every other client's
# record gone — and that happened after the app registration had already
# been created in the customer tenant.

Describe 'Update-TPClientRecord' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        # Onboarding is not in the module (it writes to a tenant); the entry
        # script dot-sources it for -RegisterApp, and so does this test.
        . (Join-Path $script:RepoRoot 'Onboard' 'Register-TPTenantApp.ps1')
        $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ("tp-cr-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:Tmp -Force | Out-Null
        function Invoke-Upsert([string]$File, [string]$Domain, [string]$Org = '') {
            Update-TPClientRecord -ClientsFile $File -TenantDomain $Domain `
                -ClientId '22222222-2222-2222-2222-222222222222' -TenantId '33333333-3333-3333-3333-333333333333' `
                -CertThumbprint ('A' * 40) -DelegatedOrg $Org -Confirm:$false 3>$null
        }
    }
    AfterAll { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }

    It 'adds a client and keeps every existing one, in the { clients: [...] } shape' {
        $f = Join-Path $script:Tmp 'ok.json'
        '{ "clients": [ { "ClientName": "A", "TenantDomain": "a.com" }, { "ClientName": "B", "TenantDomain": "b.com" } ] }' | Set-Content -LiteralPath $f -Encoding utf8
        Invoke-Upsert $f 'new.com'
        $after = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json
        @($after.clients).TenantDomain | Should -Be @('a.com', 'b.com', 'new.com')
    }

    It 'a NEW client record carries every field the batch runner and schema require' {
        # A -RegisterApp record used to hold only the app fields; the batch
        # runner validates DelegatedOrg on every client before auth and so
        # refused to run for ANY client once one such record existed.
        $f = Join-Path $script:Tmp 'new.json'
        '{ "clients": [] }' | Set-Content -LiteralPath $f -Encoding utf8
        Invoke-Upsert $f 'new.com' 'newco.onmicrosoft.com'
        $raw = Get-Content -LiteralPath $f -Raw
        $rec = @(($raw | ConvertFrom-Json).clients)[0]
        foreach ($k in 'ClientName','TenantDomain','TenantId','DelegatedOrg','DnsDomains','SkipPurview','SkipTeams',
                       'SkipSharePoint','SkipIntune','SkipPowerPlatform','SkipDNS','Notes','Active') {
            $rec.PSObject.Properties[$k] | Should -Not -BeNullOrEmpty -Because "$k is required"
        }
        $rec.DelegatedOrg | Should -Be 'newco.onmicrosoft.com'
        $errs = $null
        Test-Json -Json $raw -SchemaFile (Join-Path $script:RepoRoot 'Config/schema/clients.schema.json') -ErrorVariable errs -ErrorAction SilentlyContinue |
            Should -BeTrue -Because "schema errors: $($errs -join '; ')"
    }

    It 'the batch runner reports a record missing DelegatedOrg instead of crashing on it' {
        $batch = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPBatchAssessment.ps1') -Raw
        $batch | Should -Match "PSObject\.Properties\['DelegatedOrg'\]"
        $batch | Should -Not -Match '\$c\.DelegatedOrg -notmatch'
    }

    It 'refuses to overwrite a clients.json it cannot parse' {
        $f = Join-Path $script:Tmp 'bad.json'
        $garbage = '{ "clients": [ { "TenantDomain": "a.com" }, '
        Set-Content -LiteralPath $f -Value $garbage -Encoding utf8 -NoNewline
        { Invoke-Upsert $f 'new.com' } | Should -Throw
        Get-Content -LiteralPath $f -Raw | Should -Be $garbage -Because 'the existing client records must survive'
    }

    # The record names the cloud the tenant was onboarded in, so a later
    # -TenantDomain run, the distribution-list scan and the batch runner use it.
    It 'records the cloud on a new record and on an existing one, and the file stays schema-valid' {
        $f = Join-Path $script:Tmp 'cloud.json'
        '{ "clients": [] }' | Set-Content -LiteralPath $f -Encoding utf8
        Invoke-Upsert $f 'contoso.com' 'contoso.onmicrosoft.com'
        Update-TPClientRecord -ClientsFile $f -TenantDomain 'new.com' -ClientId '22222222-2222-2222-2222-222222222222' `
            -TenantId '33333333-3333-3333-3333-333333333333' -CertThumbprint ('A' * 40) -DelegatedOrg 'newco.onmicrosoft.com' `
            -Environment gcchigh -Confirm:$false 3>$null
        Update-TPClientRecord -ClientsFile $f -TenantDomain 'contoso.com' -ClientId '44444444-4444-4444-4444-444444444444' `
            -TenantId '11111111-1111-1111-1111-111111111111' -CertThumbprint ('B' * 40) -DelegatedOrg 'contoso.onmicrosoft.com' `
            -Environment dod -Confirm:$false 3>$null
        $raw = Get-Content -LiteralPath $f -Raw
        $recs = @(($raw | ConvertFrom-Json).clients)
        ($recs | Where-Object TenantDomain -eq 'new.com').Environment | Should -Be 'gcchigh'
        ($recs | Where-Object TenantDomain -eq 'contoso.com').Environment | Should -Be 'dod'
        $errs = $null
        Test-Json -Json $raw -SchemaFile (Join-Path $script:RepoRoot 'Config/schema/clients.schema.json') -ErrorVariable errs -ErrorAction SilentlyContinue |
            Should -BeTrue -Because "schema errors: $($errs -join '; ')"
    }

    It 'a record without -Environment says commercial, the default cloud' {
        $f = Join-Path $script:Tmp 'cloud-default.json'
        '{ "clients": [] }' | Set-Content -LiteralPath $f -Encoding utf8
        Invoke-Upsert $f 'new.com' 'newco.onmicrosoft.com'
        @((Get-Content -LiteralPath $f -Raw | ConvertFrom-Json).clients)[0].Environment | Should -Be 'commercial'
    }

    It 'the schema''s cloud names are the cloud definition''s, and nothing else' {
        $schema = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config/schema/clients.schema.json') -Raw | ConvertFrom-Json -AsHashtable
        $enum = @($schema['definitions']['client']['properties']['Environment']['enum'])
        ($enum | Sort-Object) | Should -Be (@(& (Get-Module TenantPosture) { Get-TPCloudEnvironmentName }) | Sort-Object)
        $schema = $null
    }

    It 'refuses before any write when the Graph session is in another cloud than -Environment' {
        $f = Join-Path $script:Tmp 'session-cloud.json'
        '{ "clients": [] }' | Set-Content -LiteralPath $f -Encoding utf8
        # A Graph session signed in to Azure Government (GCC High or DoD).
        function Get-MgContext { [pscustomobject]@{ TenantId = '33333333-3333-3333-3333-333333333333'; Scopes = @('Application.ReadWrite.All'); Environment = 'USGov' } }
        { Register-TPTenantApp -TenantDomain 'new.com' -ClientsFile $f -Environment commercial -WhatIf 3>$null 6>$null } |
            Should -Throw -ExpectedMessage '*signed in to the USGov cloud, but -Environment is commercial*Nothing was created*'
        @((Get-Content -LiteralPath $f -Raw | ConvertFrom-Json).clients).Count | Should -Be 0
    }
}

Describe 'Tenant onboarding is outside the read-only module' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    }
    It 'the module exports nothing that creates an app' {
        (Get-Module 'TenantPosture').ExportedCommands.Keys | Should -Not -Contain 'Register-TPTenantApp'
    }
    It 'no file the module loads calls a Microsoft Graph write cmdlet' {
        $folders = 'Lib', 'Collectors', 'Evaluators', 'Publishers', 'Email-IR/Lib', 'Email-IR/Collectors', 'Email-IR/Evaluators', 'Email-IR/Publishers'
        $hits = foreach ($d in $folders) {
            # Parsed command invocations only: remediation text that NAMES a
            # write cmdlet for the reader is fine; calling one is not.
            foreach ($f in Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot $d) -Recurse -Filter '*.ps1' -ErrorAction SilentlyContinue) {
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
                $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and
                               "$($n.GetCommandName())" -match '^(New|Update|Remove|Set)-Mg[A-Z]' }, $true) |
                    ForEach-Object { "$($f.FullName):$($_.Extent.StartLineNumber) $($_.GetCommandName())" }
            }
        }
        @($hits) | Should -BeNullOrEmpty -Because 'tenant writes belong in Onboard/ or Apply/, never in the read-only module'
    }
    # The onboarding files are dot-sourced outside the module, so a call to a
    # module function that is not exported fails when the operator runs them
    # (a call to Resolve-TPGraphUri once left DelegatedOrg blank for every
    # onboarded tenant). Every *-TP* command they call must be defined in the
    # file, in a Lib file it dot-sources, or exported by the module.
    It '<_> calls only TenantPosture functions it defines, dot-sources or the module exports' -ForEach @('Onboard/Register-TPTenantApp.ps1', 'Onboard/Grant-TPManagedIdentityAccess.ps1') {
        $exported = @((Import-PowerShellDataFile (Join-Path $script:RepoRoot 'TenantPosture.psd1')).FunctionsToExport)
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot $_), [ref]$null, [ref]$null)
        $available = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($n in $exported) { [void]$available.Add([string]$n) }
        foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { [void]$available.Add($f.Name) }
        # A Lib file named in the onboarding file (the dot-sourced ones).
        $libFiles = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -match '^[A-Za-z-]+\.ps1$' }, $true) |
            ForEach-Object { Join-Path $script:RepoRoot 'Lib' $_.Value } | Where-Object { Test-Path -LiteralPath $_ })
        foreach ($lib in $libFiles) {
            $libAst = [System.Management.Automation.Language.Parser]::ParseFile($lib, [ref]$null, [ref]$null)
            foreach ($f in $libAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { [void]$available.Add($f.Name) }
        }
        $missing = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
            ForEach-Object { [string]$_.GetCommandName() } | Where-Object { $_ -match '^[A-Za-z]+-TP[A-Za-z]+$' -and -not $available.Contains($_) } | Sort-Object -Unique)
        $missing | Should -BeNullOrEmpty -Because "$_ runs outside the module and can reach only exported functions"
    }
    It 'Register-TPTenantApp sends its organization read to the cloud''s Graph host, never the worldwide one' {
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Onboard' 'Register-TPTenantApp.ps1') -Raw
        $src | Should -Not -Match 'https://graph\.microsoft\.com'
        $src | Should -Match '\$cloud\.GraphHost'
        $reg = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Register-TPTenant.ps1') -Raw
        $reg | Should -Match 'Environment = \$Environment'
    }
    It 'Register-TPTenant.ps1 loads the onboarding file, and the deprecated -RegisterApp forwards to it' {
        $reg = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Register-TPTenant.ps1') -Raw
        $reg | Should -Match "\. \(Join-Path \`$scriptDir 'Onboard' 'Register-TPTenantApp\.ps1'\)"
        $entry = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
        $entry | Should -Not -Match "Register-TPTenantApp\.ps1'\)"
        $entry | Should -Match "Switch = '-RegisterApp';\s+Script = 'Register-TPTenant\.ps1'"
    }
}
