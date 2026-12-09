#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
.SYNOPSIS
    TP.TenantBinding.Tests.ps1 — TenantPosture
    Purpose: Pins that a client's record is applied only to that client's
             results, and that a tenant check never passes on an empty tenant
             ID (attack-surface analysis F302, F303, F306).
               - F302: -FromResults with -TenantDomain refuses a results file
                 that does not record the named client's tenant ID (exit 4,
                 nothing written); the matching file is republished.
               - F303: Purview and Teams are pinned to the requested tenant
                 when Graph did not connect; the batch treats a run with no
                 recorded tenant ID as TenantVerifyFailed.
               - F306: the batch runner reads the optional UserPrincipalName
                 field through PSObject.Properties, and the clients schema
                 lists it with Profile and MonitoringAddresses.
    Data keys consumed: none. Graph scopes / cmdlets: none (-FromResults signs in to nothing).
#>

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    $script:Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-binding-" + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $script:Tmp -Force
}
AfterAll {
    if ($script:Tmp) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'F302: -FromResults with -TenantDomain republishes only the named client''s results' {
    BeforeAll {
        # Stand-in Microsoft modules: -FromResults signs in to nothing, but the
        # entry point checks that the modules are installed.
        $script:Mods = Join-Path $script:Tmp 'mods'
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPModuleInstallScope.ps1')
        $exoVersion = [string](Get-TPExoModuleFloor).Min
        foreach ($m in @(
                @{ N = 'Microsoft.Graph.Authentication'; V = '2.40.0'; G = 'b0b0b0b0-1111-4222-8333-444444444444' },
                @{ N = 'ExchangeOnlineManagement'; V = $exoVersion; G = 'c0c0c0c0-1111-4222-8333-555555555555' },
                @{ N = 'MicrosoftTeams'; V = '5.9.0'; G = 'd0d0d0d0-1111-4222-8333-666666666666' })) {
            $dir = Join-Path $script:Mods $m.N $m.V
            $null = New-Item -ItemType Directory -Path $dir -Force
            Set-Content -LiteralPath (Join-Path $dir "$($m.N).psd1") -Encoding utf8 -Value "@{ RootModule = '$($m.N).psm1'; ModuleVersion = '$($m.V)'; GUID = '$($m.G)'; FunctionsToExport = '*'; CmdletsToExport = @(); AliasesToExport = @() }"
            Set-Content -LiteralPath (Join-Path $dir "$($m.N).psm1") -Encoding utf8 -Value '# stand-in: -FromResults signs in to nothing'
        }
        $script:Domain   = 'tp-pester-binding.example'
        $script:ClientId = '11111111-2222-4333-8444-555555555555'
        $script:Clients  = Join-Path $script:Tmp 'clients.json'
        @{ clients = @([ordered]@{
                    ClientName = 'Binding Pester'; TenantDomain = $script:Domain; TenantId = $script:ClientId
                    DelegatedOrg = 'contoso.onmicrosoft.com'; DnsDomains = @($script:Domain)
                    SkipPurview = $false; SkipTeams = $false; SkipSharePoint = $false; SkipIntune = $false; SkipPowerPlatform = $false; SkipDNS = $true
                    Notes = 'test'; Active = $true }) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $script:Clients -Encoding utf8

        $script:Republish = {
            param([string] $Label, $TenantId, [string] $ExtraArgs = '')
            $meta = [ordered]@{ TenantDomain = $script:Domain; AssessmentDate = '2026-12-07'; ToolVersion = '4.14.3' }
            if ($TenantId) { $meta['TenantId'] = $TenantId }
            $results = Join-Path $script:Tmp "$Label-results.json"
            [ordered]@{
                Metadata = $meta
                Findings = @([ordered]@{ ControlId = 'AAD-1.1'; State = 'Satisfied'; Severity = 'High'; Category = 'Identity'; Title = 'Legacy Authentication Blocked'; Detail = 'blocked'; FrameworkIds = '' })
            } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $results -Encoding utf8
            $out = Join-Path $script:Tmp "$Label-out"
            $old = $env:PSModulePath
            try {
                $env:PSModulePath = $script:Mods + [IO.Path]::PathSeparator + $env:PSModulePath
                $cmd = "& '$(Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1')' -FromResults '$results' -TenantDomain '$($script:Domain)' -ClientsFile '$($script:Clients)' -NonInteractive -SkipReportSite -OutputPath '$out' $ExtraArgs; exit `$LASTEXITCODE"
                $text = (& pwsh -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String)
                $code = $LASTEXITCODE
            } finally { $env:PSModulePath = $old }
            $written = @(Get-ChildItem -LiteralPath $out -Recurse -File -ErrorAction SilentlyContinue)
            [pscustomobject]@{ Text = $text; Code = $code; Written = $written }
        }
    }

    It 'refuses a results file for another tenant, with exit 4, and writes nothing' {
        $r = & $script:Republish 'other' '99999999-8888-4777-8666-555555555555'
        $r.Code | Should -Be 4 -Because $r.Text
        $r.Text | Should -Match 'is for tenant 99999999-8888-4777-8666-555555555555, not'
        $r.Written.Count | Should -Be 0
    }
    It 'refuses a results file that records no tenant ID' {
        $r = & $script:Republish 'none' $null
        $r.Code | Should -Be 4 -Because $r.Text
        $r.Text | Should -Match 'records no TenantId'
        $r.Written.Count | Should -Be 0
    }
    It 'republishes a results file for the named client (tenant IDs compared without case)' {
        $r = & $script:Republish 'same' $script:ClientId.ToUpperInvariant()
        $r.Text | Should -Not -Match 'Tenant mismatch on -FromResults' -Because $r.Text
        @($r.Written | Where-Object Name -like '*-results.json').Count | Should -Be 1 -Because $r.Text
    }
    # Codex review on #345: automation that keeps its app-only credentials when it
    # switches to report-only mode skipped the tenant lookup, so every replay was
    # refused as "could not resolve a tenant ID".
    It 'with explicit app-only credentials, republishes the named client''s file' {
        $creds = "-AppId '22222222-3333-4444-8555-666666666666' -TenantId '$($script:ClientId)' -CertificateThumbprint '0123456789ABCDEF0123456789ABCDEF01234567'"
        $r = & $script:Republish 'creds-same' $script:ClientId $creds
        $r.Text | Should -Not -Match 'could not resolve a tenant ID' -Because $r.Text
        @($r.Written | Where-Object Name -like '*-results.json').Count | Should -Be 1 -Because $r.Text
    }
    It 'with explicit app-only credentials, still refuses another tenant''s file' {
        $creds = "-AppId '22222222-3333-4444-8555-666666666666' -TenantId '$($script:ClientId)' -CertificateThumbprint '0123456789ABCDEF0123456789ABCDEF01234567'"
        $r = & $script:Republish 'creds-other' '99999999-8888-4777-8666-555555555555' $creds
        $r.Code | Should -Be 4 -Because $r.Text
        $r.Text | Should -Match 'is for tenant 99999999-8888-4777-8666-555555555555, not'
        $r.Written.Count | Should -Be 0
    }
}

Describe 'F303: no tenant check passes on an empty tenant ID' {
    BeforeAll {
        $script:Connect = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib' 'Connect-TPServices.ps1') -Raw
        $script:Batch   = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPBatchAssessment.ps1') -Raw
    }
    It 'pins Purview and Teams to the requested tenant first, then to Graph''s' {
        $script:Connect | Should -Match '\$pinTenantId = if \(\$ExpectedTenantId\) \{ \[string\]\$ExpectedTenantId \} elseif \(\$result\[''TenantId''\]\)'
        $script:Connect | Should -Match 'if \(\$ippsTenantId -and \$ippsTenantId -ne \$pinTenantId\)'
        $script:Connect | Should -Match 'if \(\$pinTenantId\) \{ \$teamsParams\[''TenantId''\] = \$pinTenantId \}'
        $script:Connect | Should -Match 'if \(\$pinTenantId -and \$csTenantId -ne \$pinTenantId\)'
        # The Graph-only comparisons that skipped both checks when Graph was refused are gone.
        $script:Connect | Should -Not -Match '\$ippsTenantId -ne \$result\[''TenantId''\]'
        $script:Connect | Should -Not -Match '\$csTenantId -ne \$result\[''TenantId''\]'
    }
    It 'the batch reports a run that records no tenant ID as TenantVerifyFailed, never verified' {
        $script:Batch | Should -Match '(?s)if \(-not \$collectedTid\) \{.*?\$status = ''TenantVerifyFailed'''
    }
}

Describe 'F306: optional clients.json fields' {
    It 'the batch runner reads UserPrincipalName through PSObject.Properties (a plain read throws under StrictMode)' {
        $batch = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPBatchAssessment.ps1') -Raw
        $batch | Should -Match '\$client\.PSObject\.Properties\[''UserPrincipalName''\]'
        $batch | Should -Not -Match 'if \(\$client\.UserPrincipalName\)'
    }
    It 'a plain read of a missing field throws under StrictMode Latest, which is why' {
        { & { Set-StrictMode -Version Latest; $c = [pscustomobject]@{ TenantDomain = 'x' }; if ($c.UserPrincipalName) { } } } | Should -Throw
    }
    It 'the schema accepts a record with <Field>' -ForEach @(
        @{ Field = 'UserPrincipalName'; Value = 'ops@contoso.example' }
        @{ Field = 'Profile'; Value = 'nrg' }
        @{ Field = 'MonitoringAddresses'; Value = @('soc@contoso.example') }) {
        $rec = [ordered]@{
            ClientName = 'Schema Pester'; TenantDomain = 'contoso.example'; TenantId = '11111111-2222-4333-8444-555555555555'
            DelegatedOrg = 'contoso.onmicrosoft.com'; DnsDomains = @('contoso.example')
            SkipPurview = $false; SkipTeams = $false; SkipSharePoint = $false; SkipIntune = $false; SkipPowerPlatform = $false; SkipDNS = $false
            Notes = 'n'; Active = $true }
        $rec[$Field] = $Value
        $json = @{ clients = @($rec) } | ConvertTo-Json -Depth 5
        Test-Json -Json $json -SchemaFile (Join-Path $script:RepoRoot 'Config/schema/clients.schema.json') -ErrorAction SilentlyContinue | Should -BeTrue
    }
}
