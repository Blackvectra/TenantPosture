#Requires -Version 7.6
#
# TP.ManagedIdentity.Tests.ps1
# TenantPosture
#
# Purpose: Pin the managed-identity (Azure Automation) sign-in path. It must
#          sign in to Graph and Exchange as the identity and nothing else,
#          leave Teams, Purview and SharePoint not assessed rather than
#          passing them, refuse every credential or mode that would mix in
#          another sign-in, and the Power Platform collectors must treat it as
#          app-only. Also pins that the cloud runbook and the onboarding
#          grant script only read the tenant.
#
# Dependencies: TenantPosture.psm1 (Connect-TPServices), Pester 5
# Consumes: nothing (Microsoft Graph and Exchange cmdlets are stubbed).
# Sets:     nothing.

Describe 'Managed-identity runs' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Tenant = '33333333-3333-3333-3333-333333333333'

        # Stubs for the Graph and Exchange modules, which are not installed on
        # the test host. Each records how it was called.
        function global:Connect-MgGraph {
            [CmdletBinding()] param([switch]$Identity, [string]$ContextScope, [switch]$NoWelcome, [string]$TenantId, [string]$ClientId, [string]$CertificateThumbprint, [string[]]$Scopes)
            $global:TPStubMgCalls.Add($PSBoundParameters)
        }
        function global:Get-MgContext {
            [CmdletBinding()] param()
            [pscustomobject]@{ Account = $null; TenantId = $script:Tenant; Scopes = @('Directory.Read.All', 'Organization.Read.All'); AuthType = 'ManagedIdentity' }
        }
        function global:Connect-ExchangeOnline {
            [CmdletBinding()] param([switch]$ManagedIdentity, [string]$Organization, [bool]$ShowBanner, [string]$AppId, [string]$CertificateThumbprint, [switch]$DisableWAM, [string[]]$CommandName)
            $global:TPStubExoCalls.Add($PSBoundParameters)
        }
        function global:Get-ConnectionInformation { @() }
    }

    AfterAll {
        foreach ($f in 'Connect-MgGraph', 'Get-MgContext', 'Connect-ExchangeOnline', 'Get-ConnectionInformation') {
            Remove-Item -Path "function:global:$f" -ErrorAction SilentlyContinue
        }
        Remove-Variable -Scope Global -Name TPStubMgCalls, TPStubExoCalls -ErrorAction SilentlyContinue
    }

    BeforeEach {
        $global:TPStubMgCalls  = [System.Collections.Generic.List[object]]::new()
        $global:TPStubExoCalls = [System.Collections.Generic.List[object]]::new()
        Clear-TPState
    }

    Context 'Connect-TPServices -ManagedIdentity' {
        It 'signs in to Graph as the identity, with no app ID, certificate or delegated scopes' {
            $r = Connect-TPServices -ManagedIdentity -OrganizationDomain 'contoso.onmicrosoft.com' -SkipPurview -SkipTeams -SkipSharePoint 6>$null 3>$null
            $r.Graph | Should -BeTrue
            $global:TPStubMgCalls.Count | Should -Be 1
            $call = $global:TPStubMgCalls[0]
            $call['Identity'] | Should -BeTrue
            foreach ($k in 'ClientId', 'CertificateThumbprint', 'Scopes', 'TenantId') { $call.ContainsKey($k) | Should -BeFalse -Because "$k belongs to another sign-in" }
            $r.TenantId | Should -Be $script:Tenant
        }
        It 'signs in to Exchange as the identity, for the named routing domain' {
            $r = Connect-TPServices -ManagedIdentity -OrganizationDomain 'contoso.onmicrosoft.com' -SkipPurview -SkipTeams -SkipSharePoint 6>$null 3>$null
            $r.EXO | Should -BeTrue
            $global:TPStubExoCalls.Count | Should -Be 1
            $call = $global:TPStubExoCalls[0]
            $call['ManagedIdentity'] | Should -BeTrue
            $call['Organization'] | Should -Be 'contoso.onmicrosoft.com'
            foreach ($k in 'AppId', 'CertificateThumbprint') { $call.ContainsKey($k) | Should -BeFalse }
            # Read-only session: the managed-identity connection loads the same cmdlet list as every other.
            @($call['CommandName']) | Should -Contain 'Get-OrganizationConfig'
            @($call['CommandName']) | Where-Object { $_ -notlike 'Get-*' } | Should -BeNullOrEmpty
        }
        It 'leaves Teams not connected (not assessed), never a pass' {
            $r = Connect-TPServices -ManagedIdentity -OrganizationDomain 'contoso.onmicrosoft.com' -SkipPurview -SkipSharePoint 6>$null 3>$null
            [bool]$r.Teams | Should -BeFalse
        }
        It 'needs the routing domain' {
            (Get-Command Connect-TPServices).Parameters['OrganizationDomain'].ParameterSets['ManagedIdentity'].IsMandatory | Should -BeTrue
        }
        It 'cannot be combined with a certificate sign-in' {
            { Connect-TPServices -ManagedIdentity -OrganizationDomain 'contoso.onmicrosoft.com' -AppId ([guid]::NewGuid().Guid) -ErrorAction Stop } | Should -Throw
        }
    }

    Context 'Invoke-TPAssessment.ps1 -ManagedIdentity' {
        BeforeAll {
            $script:Entry = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
        }
        It 'refuses <Name> alongside -ManagedIdentity' -TestCases @(
            @{ Name = 'AppId' }, @{ Name = 'TenantId' }, @{ Name = 'CertificateThumbprint' },
            @{ Name = 'UserPrincipalName' }, @{ Name = 'TenantDomain' }, @{ Name = 'RegisterApp' },
            @{ Name = 'Web' }, @{ Name = 'FromResults' }, @{ Name = 'DistributionListsOnly' }
        ) {
            # The one conflict table (Lib/Get-TPRunConflict.ps1) refuses the pair.
            $value = if ((Get-Command -Name (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1')).Parameters[$Name].ParameterType -eq [switch]) { [switch]::new($true) } else { 'value' }
            $out = @(Get-TPRunConflict -Bound @{ ManagedIdentity = [switch]::new($true); $Name = $value })
            @($out | Where-Object { $_ -like '-ManagedIdentity: *' }).Count | Should -Be 1 -Because ($out -join '; ')
        }
        It 'accepts only a .onmicrosoft.com routing domain' {
            $script:Entry | Should -Match ([regex]::Escape("'^[a-zA-Z0-9][a-zA-Z0-9-]*\.onmicrosoft\.com$'"))
        }
    }

    Context 'Power Platform collectors' {
        It '<File> treats a managed-identity sign-in as app-only' -TestCases @(
            @{ File = 'Collectors/PowerPlatform/Invoke-TPCollectPowerPlatform.ps1' }
            @{ File = 'Collectors/PowerPlatform/Invoke-TPCollectCopilotStudio.ps1' }
        ) {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot $File) -Raw
            $src | Should -Match "-in @\('AppOnly', 'ManagedIdentity'\)"
            $src | Should -Match "TokenCredentialType.*-eq 'ManagedIdentity'"
        }
    }

    Context 'Cloud runbook and onboarding stay within their writes' {
        It 'the runbook writes only to Blob Storage, never to the tenant' {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Cloud/Invoke-TPCloudRunbook.ps1') -Raw
            $src | Should -Not -Match '\b(New|Update|Remove|Set)-Mg'
            $src | Should -Not -Match 'Invoke-MgGraphRequest'
            # Its only PUT goes to the storage account's blob endpoint.
            @([regex]::Matches($src, '-Method\s+(\w+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique) -join ',' | Should -Be 'Get,Put'
            # The blob host is the cloud's (StorageBlobSuffix), and the cloud reaches the assessment.
            $src | Should -Not -Match 'blob\.core\.windows\.net/'
            $src | Should -Match '\$Account\.\$BlobSuffix/'
            $src | Should -Match 'StorageBlobSuffix'
            $src | Should -Match '-ManagedIdentity -OrganizationDomain \$OrganizationDomain -Environment \$Environment'
        }
        It 'the runbook checks the TPEnvironment variable against the cloud names before it uses it' {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Cloud/Invoke-TPCloudRunbook.ps1') -Raw
            $src | Should -Match '(?s)Import-Module -Name \$mod\.Path.*# ── Which cloud'
            $src | Should -Match '(?s)Get-TPCloudEnvironment -Name \$fromVariable -ErrorAction Stop.*Format-TPCloudValueForMessage -Value \$v.*TPEnvironment is \$shown, which is not a cloud name.*Nothing was run'
            $src | Should -Not -Match "TPEnvironment is '\$fromVariable'"
            # The message shows a plain word and never anything else.
            Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
            (& (Get-Module TenantPosture) { Format-TPCloudValueForMessage -Value 'usgov' }) | Should -BeExactly "'usgov'"
            (& (Get-Module TenantPosture) { Format-TPCloudValueForMessage -Value "gcc`e[2J" }) | Should -BeExactly 'a value that is not a plain word'
        }
        It 'the runbook deletes the sandbox copy of the results' {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Cloud/Invoke-TPCloudRunbook.ps1') -Raw
            $src | Should -Match '(?s)finally \{.*Remove-Item -LiteralPath \$outDir -Recurse'
        }
        It 'the grant script grants only to a managed identity and supports -WhatIf' {
            $cmd = Get-Command (Join-Path $script:RepoRoot 'Onboard/Grant-TPManagedIdentityAccess.ps1')
            $cmd.Parameters.ContainsKey('WhatIf') | Should -BeTrue
            $src = Get-Content -LiteralPath $cmd.Source -Raw
            $src | Should -Match "ServicePrincipalType -ne 'ManagedIdentity'"
            # Writes only role assignments, nothing else.
            @([regex]::Matches($src, '\b(New|Update|Remove|Set)-Mg\w+') | ForEach-Object { $_.Value } | Sort-Object -Unique) -join ',' |
                Should -Be 'New-MgRoleManagementDirectoryRoleAssignment,New-MgServicePrincipalAppRoleAssignment'
        }
    }
}
