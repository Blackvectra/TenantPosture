#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
.SYNOPSIS
    TP.ApplyPolicyNames.Tests.ps1 — TenantPosture
    Purpose: Runs the REAL Apply-TPBaseline.ps1 entry point in a child process
             against a stub Microsoft Graph module and pins the Conditional
             Access policy names the Apply scripts own: new policies are
             created as TP-*, and an existing policy under either the TP-* or
             the legacy NRG-* prefix counts as already present (no duplicate).
    Service boundary: a stub Microsoft.Graph.Identity.SignIns module whose
    Get-MgIdentityConditionalAccessPolicy answers from a per-test scenario file
    and whose New-MgIdentityConditionalAccessPolicy records the call. Nothing
    touches a network or a tenant.
    Data keys consumed: none. Graph scopes / cmdlets: none.
#>

Describe 'Apply-TPBaseline Conditional Access policy names (TP-* new, NRG-* legacy)' {

    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        $script:Tmp  = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-apply-names-" + [guid]::NewGuid().ToString('N'))
        $script:Mods = Join-Path $script:Tmp 'mods'
        $modDir = Join-Path $script:Mods 'Microsoft.Graph.Identity.SignIns' '2.40.0'
        New-Item -ItemType Directory -Path $modDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $modDir 'Microsoft.Graph.Identity.SignIns.psd1') -Encoding utf8 -Value "@{ RootModule = 'Microsoft.Graph.Identity.SignIns.psm1'; ModuleVersion = '2.40.0'; GUID = 'd0d0d0d0-1111-4222-8333-666666666666'; FunctionsToExport = '*'; CmdletsToExport = @(); AliasesToExport = @() }"
        Set-Content -LiteralPath (Join-Path $modDir 'Microsoft.Graph.Identity.SignIns.psm1') -Encoding utf8 -Value @'
function Get-MgContext { [pscustomobject]@{ Account = 'admin@corp.example'; TenantId = '00000000-0000-0000-0000-00000000abcd'; Scopes = @() } }
function Get-MgIdentityConditionalAccessPolicy {
    [CmdletBinding()] param([switch] $All)
    $sc = Get-Content -LiteralPath $env:TP_TEST_SCENARIO -Raw | ConvertFrom-Json -Depth 30
    @($sc.policies)
}
function New-MgIdentityConditionalAccessPolicy {
    [CmdletBinding()] param($BodyParameter)
    Add-Content -LiteralPath $env:TP_TEST_CREATED -Value ([string]$BodyParameter.displayName)
    [pscustomobject]@{ Id = 'new-1'; DisplayName = $BodyParameter.displayName; State = $BodyParameter.state }
}
'@

        $script:Policy = {
            param([string] $Name, [ValidateSet('Mfa','Legacy')] [string] $Shape)
            $p = [ordered]@{ Id = [guid]::NewGuid().ToString(); DisplayName = $Name; State = 'enabledForReportingButNotEnforced' }
            if ($Shape -eq 'Mfa') {
                $p.Conditions    = @{ Users = @{ IncludeUsers = @('All') }; ClientAppTypes = @('all') }
                $p.GrantControls = @{ BuiltInControls = @('mfa') }
            } else {
                $p.Conditions    = @{ Users = @{ IncludeUsers = @('All') }; ClientAppTypes = @('other','exchangeActiveSync') }
                $p.GrantControls = @{ BuiltInControls = @('block') }
            }
            $p
        }

        # Runs Apply-TPBaseline -Force (a real, non-WhatIf run: only the stub is written to).
        $script:Run = {
            param([object[]] $Policies)
            $case = Join-Path $script:Tmp ([guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $case -Force | Out-Null
            $scenario = Join-Path $case 'scenario.json'
            (@{ policies = @($Policies) } | ConvertTo-Json -Depth 30) | Set-Content -LiteralPath $scenario -Encoding utf8
            $created = Join-Path $case 'created.txt'
            $results = Join-Path $case 'in-results.json'
            @{
                Metadata = @{ TenantId = '00000000-0000-0000-0000-00000000abcd'; TenantDomain = 'corp.example' }
                Findings = @(
                    @{ ControlId = 'AAD-1.1'; State = 'Gap'; Title = 'Block legacy auth'; Severity = 'High' }
                    @{ ControlId = 'AAD-2.1'; State = 'Gap'; Title = 'MFA all users'; Severity = 'Critical' }
                )
            } | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $results -Encoding utf8
            $reports = Join-Path $case 'reports'
            $old = @{ P = $env:PSModulePath; S = $env:TP_TEST_SCENARIO; C = $env:TP_TEST_CREATED }
            try {
                $env:PSModulePath = $script:Mods + [System.IO.Path]::PathSeparator + $env:PSModulePath
                $env:TP_TEST_SCENARIO = $scenario
                $env:TP_TEST_CREATED = $created
                $cmd = "Import-Module Microsoft.Graph.Identity.SignIns; & '$(Join-Path $script:Root 'Apply-TPBaseline.ps1')' -ResultsPath '$results' -ReportsPath '$reports' -Force"
                $text = & pwsh -NoProfile -NonInteractive -Command $cmd 2>&1 | Out-String
            } finally { $env:PSModulePath = $old.P; $env:TP_TEST_SCENARIO = $old.S; $env:TP_TEST_CREATED = $old.C }
            $rj = @(Get-ChildItem -LiteralPath $reports -Filter '*-results.json' -ErrorAction SilentlyContinue)[0]
            [ordered]@{
                Console = $text
                Created = @(if (Test-Path -LiteralPath $created) { Get-Content -LiteralPath $created })
                Results = $(if ($rj) { @((Get-Content -LiteralPath $rj.FullName -Raw | ConvertFrom-Json -Depth 30).Results) } else { @() })
            }
        }
        $script:ResultFor = { param($run, [string] $cid) @($run.Results | Where-Object ControlId -eq $cid)[0] }
    }

    AfterAll { if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force } }

    It 'creates new policies under the TP-* names on an empty tenant' {
        $r = & $script:Run @()
        $r.Created | Should -Contain 'TP-Require-MFA-All-Users' -Because $r.Console
        $r.Created | Should -Contain 'TP-Block-Legacy-Authentication'
        $r.Created | Where-Object { $_ -like 'NRG-*' } | Should -BeNullOrEmpty
        (& $script:ResultFor $r 'AAD-1.1').Status | Should -Be 'Applied'
        (& $script:ResultFor $r 'AAD-2.1').Status | Should -Be 'Applied'
    }

    It 'reports an existing <Name> as already present and names it' -ForEach @(
        @{ Name = 'NRG-Block-Legacy-Authentication'; Shape = 'Legacy'; Cid = 'AAD-1.1' }
        @{ Name = 'NRG-Require-MFA-All-Users';       Shape = 'Mfa';    Cid = 'AAD-2.1' }
        @{ Name = 'TP-Block-Legacy-Authentication';  Shape = 'Legacy'; Cid = 'AAD-1.1' }
        @{ Name = 'TP-Require-MFA-All-Users';        Shape = 'Mfa';    Cid = 'AAD-2.1' }
    ) {
        $r = & $script:Run @(& $script:Policy $Name $Shape)
        $res = & $script:ResultFor $r $Cid
        $res.Status | Should -Be 'AlreadyCompliant' -Because $r.Console
        $res.Action | Should -Match ([regex]::Escape($Name))
        $res.Action | Should -Not -Match '^Create'
        $r.Console  | Should -Match ("Found : .*" + [regex]::Escape($Name))
        $r.Created | Should -Not -Contain ($Name -replace '^(NRG|TP)-', 'TP-')
        $r.Created | Should -Not -Contain ($Name -replace '^(NRG|TP)-', 'NRG-')
    }

    It 'keeps the legacy prefix in one definition (no NRG- string literal in Apply code)' {
        $files = @(Get-ChildItem -LiteralPath (Join-Path $script:Root 'Apply') -Filter '*.ps1') + @(Get-Item -LiteralPath (Join-Path $script:Root 'Apply-TPBaseline.ps1'))
        $hits = foreach ($f in $files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true) |
                Where-Object { $_.Value -match '(?i)\bNRG-' } | ForEach-Object { "$($f.Name): $($_.Extent.Text)" }
        }
        @($hits) | Should -BeNullOrEmpty
    }

    It 'names an enabled third-party policy it found instead of a create action' {
        $p = & $script:Policy 'ACME-Block-Legacy-Authentication' 'Legacy'
        $p.State = 'enabled'
        $r = & $script:Run @($p)
        $res = & $script:ResultFor $r 'AAD-1.1'
        $res.Status | Should -Be 'AlreadyCompliant' -Because $r.Console
        $res.Action | Should -Match 'ACME-Block-Legacy-Authentication'
        $r.Console  | Should -Not -Match 'Found : Create'
        $r.Created  | Should -Not -Contain 'TP-Block-Legacy-Authentication'
    }

    It 'does not treat a third-party prefix as owned' {
        $r = & $script:Run @(& $script:Policy 'ACME-Block-Legacy-Authentication' 'Legacy')
        (& $script:ResultFor $r 'AAD-1.1').Status | Should -Be 'Applied' -Because $r.Console
        $r.Created | Should -Contain 'TP-Block-Legacy-Authentication'
    }
}
