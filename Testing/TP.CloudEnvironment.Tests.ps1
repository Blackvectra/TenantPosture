#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
.SYNOPSIS
    TP.CloudEnvironment.Tests.ps1 — TenantPosture
    Purpose: -Environment on Invoke-TPAssessment.ps1 reaches every sign-in and
             every Graph request (issue #450). The parameter was declared and
             validated but nothing read it, so -Environment gcchigh ran a
             commercial assessment with no warning.
    Seam: the real entry point, run in a fresh child process against stand-in
          Microsoft Graph, Exchange Online and Teams modules that write each
          sign-in's cloud parameters and each Graph request's URI to a log.
    Invariants:
      - commercial and gcc sign in to the worldwide cloud, exactly as before
        (no cloud parameter is passed), and every Graph request goes to
        graph.microsoft.com
      - gcchigh and dod sign Graph, Exchange Online, Security & Compliance and
        Teams in to the US Government cloud with the values Microsoft Learn
        documents, and every Graph request goes to that cloud's Graph host,
        never to graph.microsoft.com
      - a resource this tool reads only from worldwide endpoints (Azure
        Resource Manager here) is refused in gcchigh and dod with the cloud
        named, never requested from the worldwide sign-in
      - the results file records the cloud the run signed in to
    Service boundary: stub modules on PSModulePath. Nothing touches a network
    or a tenant. Data keys consumed: Azure-Monitoring (read back from the
    results file). Graph scopes / cmdlets: none.
#>

Describe '-Environment reaches every sign-in and every Graph request' {

    BeforeAll {
        $script:Root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:Tmp  = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-cloud-" + [guid]::NewGuid().ToString('N'))
        $script:Mods = Join-Path $script:Tmp 'mods'
        New-Item -ItemType Directory -Path $script:Mods -Force | Out-Null

        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $exoVersion = [string](& (Get-Module TenantPosture) { Get-TPExoModuleFloor }).Min

        $stub = {
            param([string] $Name, [string] $Version, [string] $Guid, [string] $Body)
            $d = Join-Path $script:Mods $Name $Version
            New-Item -ItemType Directory -Path $d -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $d "$Name.psd1") -Encoding utf8 -Value "@{ RootModule = '$Name.psm1'; ModuleVersion = '$Version'; GUID = '$Guid'; FunctionsToExport = '*'; CmdletsToExport = @(); AliasesToExport = @() }"
            Set-Content -LiteralPath (Join-Path $d "$Name.psm1") -Encoding utf8 -Value $Body
        }
        # The Graph stand-in remembers the -Environment it was signed in with and
        # reports it from Get-MgContext, as Microsoft.Graph.Authentication does.
        & $stub 'Microsoft.Graph.Authentication' '2.40.0' 'b0b0b0b0-1111-4222-8333-444444444444' @'
$script:StubEnvironment = 'Global'
function Connect-MgGraph {
    [CmdletBinding()] param($Scopes, $ContextScope, [switch] $NoWelcome, $TenantId, $Environment, $ClientId, $CertificateThumbprint, [switch] $Identity)
    if ($PSBoundParameters.ContainsKey('Environment')) { $script:StubEnvironment = [string]$Environment }
    Add-Content -LiteralPath $env:TP_CLOUD_LOG -Value ("Connect-MgGraph Environment=" + $(if ($PSBoundParameters.ContainsKey('Environment')) { [string]$Environment } else { '<none>' }))
}
function Disconnect-MgGraph { [CmdletBinding()] param() }
function Get-MgContext { [pscustomobject]@{ Account = 'admin@contoso.com'; TenantId = '00000000-0000-0000-0000-00000000c10d'; Scopes = @(); AuthType = 'Delegated'; Environment = $script:StubEnvironment } }
function Invoke-MgGraphRequest {
    [CmdletBinding()] param($Uri, $Method, $OutputType, $Headers, $Body, $ContentType)
    Add-Content -LiteralPath $env:TP_CLOUD_LOG -Value ("Graph " + [string]$Uri)
    @{ value = @() }
}
'@
        & $stub 'ExchangeOnlineManagement' $exoVersion 'c0c0c0c0-1111-4222-8333-555555555555' @'
function Connect-ExchangeOnline {
    [CmdletBinding()] param([switch] $ShowBanner, [switch] $DisableWAM, $Organization, $UserPrincipalName, $DelegatedOrganization, [switch] $SkipLoadingFormatData, [string[]] $CommandName, $ExchangeEnvironmentName, $ConnectionUri, $AzureADAuthorizationEndpointUri)
    Add-Content -LiteralPath $env:TP_CLOUD_LOG -Value ("Connect-ExchangeOnline ExchangeEnvironmentName=" + $(if ($PSBoundParameters.ContainsKey('ExchangeEnvironmentName')) { [string]$ExchangeEnvironmentName } else { '<none>' }))
}
function Connect-IPPSSession {
    [CmdletBinding()] param([switch] $ShowBanner, [switch] $DisableWAM, $UserPrincipalName, $DelegatedOrganization, [string[]] $CommandName, $ConnectionUri, $AzureADAuthorizationEndpointUri)
    Add-Content -LiteralPath $env:TP_CLOUD_LOG -Value ("Connect-IPPSSession ConnectionUri=" + $(if ($PSBoundParameters.ContainsKey('ConnectionUri')) { [string]$ConnectionUri } else { '<none>' }) + " AzureADAuthorizationEndpointUri=" + $(if ($PSBoundParameters.ContainsKey('AzureADAuthorizationEndpointUri')) { [string]$AzureADAuthorizationEndpointUri } else { '<none>' }))
}
function Disconnect-ExchangeOnline { [CmdletBinding()] param($Confirm) }
function Get-ConnectionInformation { @() }
'@
        & $stub 'MicrosoftTeams' '5.9.0' 'd0d0d0d0-1111-4222-8333-666666666666' @'
function Connect-MicrosoftTeams {
    [CmdletBinding()] param($TenantId, $TeamsEnvironmentName, $ApplicationId, $CertificateThumbprint)
    Add-Content -LiteralPath $env:TP_CLOUD_LOG -Value ("Connect-MicrosoftTeams TeamsEnvironmentName=" + $(if ($PSBoundParameters.ContainsKey('TeamsEnvironmentName')) { [string]$TeamsEnvironmentName } else { '<none>' }))
}
function Disconnect-MicrosoftTeams { }
function Get-CsTenant { [CmdletBinding()] param() [pscustomobject]@{ TenantId = '00000000-0000-0000-0000-00000000c10d' } }
'@

        # One partial run per cloud, reading Graph, Exchange Online, Security &
        # Compliance and Teams (AAD-1.2, EXO-1.6, PVW-1.1, TMS-1.1), and, outside
        # the worldwide clouds, Azure Resource Manager (PVW-3.1).
        $script:Run = {
            param([string] $Cloud, [string] $Extra)
            $out = Join-Path $script:Tmp $(if ($Cloud) { $Cloud } else { 'default' })
            $log = Join-Path $script:Tmp "$(if ($Cloud) { $Cloud } else { 'default' }).log"
            $old = $env:PSModulePath; $oldLog = $env:TP_CLOUD_LOG
            try {
                $env:TP_CLOUD_LOG = $log
                $env:PSModulePath = $script:Mods + [System.IO.Path]::PathSeparator + $env:PSModulePath
                $envArg = if ($Cloud) { "-Environment $Cloud" } else { '' }
                $cmd = "& '$(Join-Path $script:Root 'Invoke-TPAssessment.ps1')' -NonInteractive $envArg -ControlId AAD-1.2,EXO-1.6,PVW-1.1,TMS-1.1$Extra -JsonOnly -OutputPath '$out'; exit `$LASTEXITCODE"
                $text = (& pwsh -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String)
                $code = $LASTEXITCODE
            } finally { $env:PSModulePath = $old; $env:TP_CLOUD_LOG = $oldLog }
            $file = Get-ChildItem -LiteralPath $out -Filter '*-results.json' -ErrorAction SilentlyContinue | Select-Object -First 1
            [pscustomobject]@{
                Output   = ($text -replace "\e\[[0-9;]*m", '')
                ExitCode = $code
                Log      = @(if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log })
                Results  = $(if ($file) { Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json -AsHashtable -Depth 40 } else { $null })
            }
        }
        $script:Runs = @{
            default = & $script:Run '' ''
            gcc     = & $script:Run 'gcc' ''
            gcchigh = & $script:Run 'gcchigh' ',PVW-3.1'
            dod     = & $script:Run 'dod' ',PVW-3.1'
        }
        $script:LogValue = {
            param($Run, [string] $Prefix)
            @($Run.Log | Where-Object { $_.StartsWith("$Prefix ") } | ForEach-Object { $_.Substring($Prefix.Length + 1) })
        }
    }

    AfterAll {
        if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) {
            Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'every run finishes with a reported result and a results file (<_>)' -ForEach @('default', 'gcc', 'gcchigh', 'dod') {
        $r = $script:Runs[$_]
        $r.ExitCode | Should -BeIn @(0, 3) -Because $r.Output
        $r.Results | Should -Not -BeNullOrEmpty -Because $r.Output
        @(& $script:LogValue $r 'Graph').Count | Should -BeGreaterThan 0 -Because 'the Graph assertions below would be vacuous without a request'
    }

    Context 'Worldwide clouds: the sign-ins are unchanged' {
        It 'signs in with no cloud parameter and reads Graph from graph.microsoft.com (<_>)' -ForEach @('default', 'gcc') {
            $r = $script:Runs[$_]
            & $script:LogValue $r 'Connect-MgGraph' | Should -Be @('Environment=<none>')
            & $script:LogValue $r 'Connect-ExchangeOnline' | Should -Be @('ExchangeEnvironmentName=<none>')
            & $script:LogValue $r 'Connect-IPPSSession' | Should -Be @('ConnectionUri=<none> AzureADAuthorizationEndpointUri=<none>')
            & $script:LogValue $r 'Connect-MicrosoftTeams' | Should -Be @('TeamsEnvironmentName=<none>')
            foreach ($u in @(& $script:LogValue $r 'Graph')) { $u | Should -Match '^https://graph\.microsoft\.com/' }
        }
        It 'records the cloud in the results file (<Run> -> <Name>)' -ForEach @(@{ Run = 'default'; Name = 'commercial' }, @{ Run = 'gcc'; Name = 'gcc' }) {
            $script:Runs[$Run].Results.Metadata.Environment | Should -Be $Name
        }
    }

    Context 'US Government clouds: Microsoft Learn''s connection values' {
        It 'signs Graph in to <Graph>, Exchange to <Exo>, Purview to <Scc> and Teams to <Teams> (<Run>)' -ForEach @(
            @{ Run = 'gcchigh'; Graph = 'USGov'; Exo = 'O365USGovGCCHigh'; Teams = 'TeamsGCCH'; Scc = 'https://ps.compliance.protection.office365.us/powershell-liveid/' }
            @{ Run = 'dod'; Graph = 'USGovDoD'; Exo = 'O365USGovDoD'; Teams = 'TeamsDOD'; Scc = 'https://l5.ps.compliance.protection.office365.us/powershell-liveid/' }
        ) {
            $r = $script:Runs[$Run]
            & $script:LogValue $r 'Connect-MgGraph' | Should -Be @("Environment=$Graph")
            & $script:LogValue $r 'Connect-ExchangeOnline' | Should -Be @("ExchangeEnvironmentName=$Exo")
            & $script:LogValue $r 'Connect-IPPSSession' | Should -Be @("ConnectionUri=$Scc AzureADAuthorizationEndpointUri=https://login.microsoftonline.us/organizations")
            & $script:LogValue $r 'Connect-MicrosoftTeams' | Should -Be @("TeamsEnvironmentName=$Teams")
        }
        It 'sends every Graph request to <GraphHost>, none to graph.microsoft.com (<Run>)' -ForEach @(
            @{ Run = 'gcchigh'; GraphHost = 'https://graph.microsoft.us/' }
            @{ Run = 'dod'; GraphHost = 'https://dod-graph.microsoft.us/' }
        ) {
            $uris = @(& $script:LogValue $script:Runs[$Run] 'Graph')
            foreach ($u in $uris) { $u.StartsWith($GraphHost, [System.StringComparison]::OrdinalIgnoreCase) | Should -BeTrue -Because "$u went elsewhere" }
        }
        It 'refuses the Azure Resource Manager token with the cloud named, never asking the worldwide sign-in (<_>)' -ForEach @('gcchigh', 'dod') {
            $arm = $script:Runs[$_].Results.RawData['Azure-Monitoring']
            $arm | Should -Not -BeNullOrEmpty
            $arm.Data.SectionStatus['Subscriptions'] | Should -Be 'Failed'
            [string]$arm.Data.SectionErrors['Subscriptions'] | Should -Match "refused: .*$_"
        }
        It 'records the cloud in the results file and names it on the console (<_>)' -ForEach @('gcchigh', 'dod') {
            $r = $script:Runs[$_]
            $r.Results.Metadata.Environment | Should -Be $_
            $r.Output | Should -Match "Microsoft cloud: .*\($_\)"
        }
    }
}
