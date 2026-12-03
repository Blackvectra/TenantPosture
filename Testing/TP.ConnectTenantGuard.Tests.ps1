#Requires -Version 7.0
#
# TP.ConnectTenantGuard.Tests.ps1
#
# Dependencies: TenantPosture.psm1 (Connect-TPServices), Pester 5
# TenantPosture
# Purpose: Pin the two checks that keep one interactive run on one tenant.
#          Graph must be signed in as the account the operator named: the SDK
#          takes no login hint, so a cached account from another tenant was
#          used silently. Exchange must be on the Graph tenant when no tenant
#          was named: Purview and Teams already refused a mismatch, Exchange
#          did not, and a report could mix two tenants' results.
#          Also pins that the onboarding script requests Exchange.ManageAsApp,
#          without which app-only Exchange never connects.
#
# Consumes: nothing (Microsoft Graph and Exchange cmdlets are stubbed).
# Sets:     nothing.

Describe 'An interactive run stays on one tenant' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop

        $script:TenantA = '11111111-1111-1111-1111-111111111111'
        $script:TenantB = '22222222-2222-2222-2222-222222222222'
        $script:CoreScopes = @('Directory.Read.All', 'Policy.Read.All', 'User.Read.All', 'Organization.Read.All')

        # Stubs stand in for the Graph and Exchange modules, which are not
        # installed on the test host. A Graph context that already holds the
        # core scopes is reused, so Connect-MgGraph itself is never reached.
        function global:Get-MgContext {
            [pscustomobject]@{ Account = $global:TPStubGraphAccount; TenantId = $global:TPStubGraphTenant; Scopes = $script:CoreScopes }
        }
        function global:Connect-MgGraph { throw 'Connect-MgGraph should not be called: the stub context is reused.' }
        function global:Get-ConnectionInformation {
            @($global:TPStubExoSessions)
        }
        function global:Connect-ExchangeOnline {
            $global:TPStubExoConnectCalls++
            $global:TPStubExoSessions = @([pscustomobject]@{ State = 'Connected'; TenantID = $global:TPStubExoTenant; ConnectionUri = 'https://outlook.office365.com'; UserPrincipalName = 'x' })
        }

        function script:Connect([string] $Upn) {
            Clear-TPState
            $p = @{ SkipPurview = $true; SkipTeams = $true; SkipSharePoint = $true }
            if ($Upn) { $p['UserPrincipalName'] = $Upn }
            Connect-TPServices @p 6>$null 3>$null
        }
    }

    AfterAll {
        foreach ($f in 'Get-MgContext', 'Connect-MgGraph', 'Get-ConnectionInformation', 'Connect-ExchangeOnline') {
            Remove-Item -Path "function:global:$f" -ErrorAction SilentlyContinue
        }
        Remove-Variable -Scope Global -Name TPStubGraphAccount, TPStubGraphTenant, TPStubExoSessions, TPStubExoTenant, TPStubExoConnectCalls -ErrorAction SilentlyContinue
    }

    BeforeEach {
        $global:TPStubGraphAccount   = 'admin@corp.example'
        $global:TPStubGraphTenant    = $script:TenantA
        $global:TPStubExoSessions    = @()
        $global:TPStubExoTenant      = $script:TenantA
        $global:TPStubExoConnectCalls = 0
    }

    Context 'Graph is signed in as the named account' {
        It 'refuses a Graph session for a different account' {
            $global:TPStubGraphAccount = 'someone@other.example'
            $r = Connect 'admin@corp.example'
            $r.Graph | Should -BeFalse
            @(Get-TPExceptions | Where-Object { $_.Source -eq 'Connect-Graph' -and $_.Message -match 'someone@other\.example' }).Count | Should -Be 1
        }
        It 'accepts the named account in any letter case' {
            $global:TPStubGraphAccount = 'Admin@Corp.Example'
            (Connect 'admin@corp.example').Graph | Should -BeTrue
        }
        It 'leaves Graph alone when no account was named' {
            $global:TPStubGraphAccount = 'someone@other.example'
            (Connect '').Graph | Should -BeTrue
        }
    }

    Context 'Exchange is on the Graph tenant' {
        It 'refuses an Exchange session for another tenant' {
            $global:TPStubExoTenant = $script:TenantB
            $r = Connect 'admin@corp.example'
            $r.Graph | Should -BeTrue
            $r.EXO   | Should -BeFalse
            @(Get-TPExceptions | Where-Object { $_.Source -eq 'Connect-EXO' -and $_.Message -match $script:TenantB -and $_.Message -match 'Graph tenant' }).Count | Should -Be 1
        }
        It 'accepts an Exchange session on the Graph tenant' {
            (Connect 'admin@corp.example').EXO | Should -BeTrue
        }
        It 'does not reuse a leftover Exchange session for another tenant' {
            $global:TPStubExoSessions = @([pscustomobject]@{ State = 'Connected'; TenantID = $script:TenantB; ConnectionUri = 'https://outlook.office365.com'; UserPrincipalName = 'x' })
            $r = Connect 'admin@corp.example'
            $global:TPStubExoConnectCalls | Should -Be 1 -Because 'the other tenant''s session is not reused, so a fresh one is opened'
            $r.EXO | Should -BeTrue
        }
    }

    Context 'Onboarding requests what app-only Exchange needs' {
        It 'requests and grants Exchange.ManageAsApp on Office 365 Exchange Online' {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Onboard/Register-TPTenantApp.ps1') -Raw
            $src | Should -Match "00000002-0000-0ff1-ce00-000000000000"
            $src | Should -Match "Value -eq 'Exchange\.ManageAsApp'"
            $src | Should -Match 'ResourceAppId\s*=\s*\$exoAppId'
            $src | Should -Match '-ResourceId \$exoSp\.Id'
        }
        It 'no source file points at a document that does not exist' {
            $conn = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib/Connect-TPServices.ps1') -Raw
            foreach ($m in [regex]::Matches($conn, 'docs/[A-Za-z0-9/_.-]+\.md')) {
                Test-Path -LiteralPath (Join-Path $script:RepoRoot $m.Value) | Should -BeTrue -Because "$($m.Value) is referenced"
            }
        }
    }
}
