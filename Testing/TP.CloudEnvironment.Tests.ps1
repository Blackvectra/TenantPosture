#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
.SYNOPSIS
    TP.CloudEnvironment.Tests.ps1 — TenantPosture
    Purpose: -Environment on Invoke-TPAssessment.ps1 reaches every sign-in and
             every Graph request (issue #450), and a service this tool does not
             read in the chosen cloud is named "Not available in this Microsoft
             cloud", never a failure. The parameter was declared and validated
             but nothing read it, so -Environment gcchigh ran a commercial
             assessment with no warning.
    Seam: the real entry points, run in a fresh child process against stand-in
          Microsoft Graph, Exchange Online and Teams modules that write each
          sign-in's cloud parameters and each Graph request's URI to a log; and
          the cloud functions in module scope.
    Invariants:
      - commercial and gcc sign in to the worldwide cloud, exactly as before
        (no cloud parameter is passed), and every Graph request goes to
        graph.microsoft.com
      - gcchigh and dod sign Graph, Exchange Online, Security & Compliance and
        Teams in to the US Government cloud with the values Microsoft Learn
        documents, and every Graph request goes to that cloud's Graph host,
        never to graph.microsoft.com
      - Power Platform, Defender for Endpoint and Azure Resource Manager are
        read in every cloud, from that cloud's sign-in host and API hosts
        (Microsoft Learn; Microsoft's Power Platform admin module for its US
        Government hosts), none of them confirmed on a live tenant
      - a service this tool cannot read in the cloud (Teams with a certificate
        sign-in, in GCC High and DoD) is not read: its coverage is 'Skipped'
        with the cloud's sentence, its controls' detail and scope reason start
        with "Not available in this Microsoft cloud", it gets its own
        limitation line and report-site label, and no exception is registered
        for it, so it never makes the run exit 3
      - the results file records the cloud the run signed in to
      - the cloud names are one list (Get-TPCloudEnvironmentName); every
        ValidateSet of them is a copy of it, and an unknown session cloud is
        never read as the worldwide one
      - the distribution-list scan signs Exchange Online in to the cloud, and the
        onboarding script signs Graph in to it
    Service boundary: stub modules on PSModulePath. Nothing touches a network
    or a tenant. Data keys consumed: Azure-Monitoring, PowerPlatform,
    CopilotStudio, DefenderEndpoint-Devices, Teams (read back from the results
    file). Graph scopes / cmdlets: none.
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
        # The Graph stand-in remembers the -Environment and the certificate it
        # was signed in with and reports them from Get-MgContext, as
        # Microsoft.Graph.Authentication does.
        & $stub 'Microsoft.Graph.Authentication' '2.40.0' 'b0b0b0b0-1111-4222-8333-444444444444' @'
$script:StubEnvironment = 'Global'
$script:StubApp = $null
function Connect-MgGraph {
    [CmdletBinding()] param($Scopes, $ContextScope, [switch] $NoWelcome, $TenantId, $Environment, $ClientId, $CertificateThumbprint, [switch] $Identity)
    if ($PSBoundParameters.ContainsKey('Environment')) { $script:StubEnvironment = [string]$Environment }
    if ($ClientId) { $script:StubApp = @{ ClientId = [string]$ClientId; CertificateThumbprint = [string]$CertificateThumbprint } }
    Add-Content -LiteralPath $env:TP_CLOUD_LOG -Encoding utf8 -Value ("Connect-MgGraph Environment=" + $(if ($PSBoundParameters.ContainsKey('Environment')) { [string]$Environment } else { '<none>' }))
}
function Disconnect-MgGraph { [CmdletBinding()] param() }
function Get-MgContext {
    if ($script:StubApp) {
        return [pscustomobject]@{ Account = $null; TenantId = '00000000-0000-0000-0000-00000000c10d'; Scopes = @(); AuthType = 'AppOnly'; ClientId = $script:StubApp.ClientId; CertificateThumbprint = $script:StubApp.CertificateThumbprint; Environment = $script:StubEnvironment }
    }
    [pscustomobject]@{ Account = 'admin@contoso.com'; TenantId = '00000000-0000-0000-0000-00000000c10d'; Scopes = @(); AuthType = 'Delegated'; Environment = $script:StubEnvironment }
}
function Invoke-MgGraphRequest {
    [CmdletBinding()] param($Uri, $Method, $OutputType, $Headers, $Body, $ContentType)
    Add-Content -LiteralPath $env:TP_CLOUD_LOG -Encoding utf8 -Value ("Graph " + [string]$Uri)
    @{ value = @() }
}
'@
        & $stub 'ExchangeOnlineManagement' $exoVersion 'c0c0c0c0-1111-4222-8333-555555555555' @'
function Connect-ExchangeOnline {
    [CmdletBinding()] param([switch] $ShowBanner, [switch] $DisableWAM, $Organization, $UserPrincipalName, $DelegatedOrganization, [switch] $SkipLoadingFormatData, [string[]] $CommandName, $ExchangeEnvironmentName, $ConnectionUri, $AzureADAuthorizationEndpointUri, $AppId, $CertificateThumbprint, [switch] $ManagedIdentity)
    Add-Content -LiteralPath $env:TP_CLOUD_LOG -Encoding utf8 -Value ("Connect-ExchangeOnline ExchangeEnvironmentName=" + $(if ($PSBoundParameters.ContainsKey('ExchangeEnvironmentName')) { [string]$ExchangeEnvironmentName } else { '<none>' }))
}
function Connect-IPPSSession {
    [CmdletBinding()] param([switch] $ShowBanner, [switch] $DisableWAM, $UserPrincipalName, $DelegatedOrganization, [string[]] $CommandName, $ConnectionUri, $AzureADAuthorizationEndpointUri)
    Add-Content -LiteralPath $env:TP_CLOUD_LOG -Encoding utf8 -Value ("Connect-IPPSSession ConnectionUri=" + $(if ($PSBoundParameters.ContainsKey('ConnectionUri')) { [string]$ConnectionUri } else { '<none>' }) + " AzureADAuthorizationEndpointUri=" + $(if ($PSBoundParameters.ContainsKey('AzureADAuthorizationEndpointUri')) { [string]$AzureADAuthorizationEndpointUri } else { '<none>' }))
}
function Disconnect-ExchangeOnline { [CmdletBinding()] param($Confirm) }
function Get-ConnectionInformation { @() }
'@
        & $stub 'MicrosoftTeams' '5.9.0' 'd0d0d0d0-1111-4222-8333-666666666666' @'
function Connect-MicrosoftTeams {
    [CmdletBinding()] param($TenantId, $TeamsEnvironmentName, $ApplicationId, $CertificateThumbprint)
    Add-Content -LiteralPath $env:TP_CLOUD_LOG -Encoding utf8 -Value ("Connect-MicrosoftTeams TeamsEnvironmentName=" + $(if ($PSBoundParameters.ContainsKey('TeamsEnvironmentName')) { [string]$TeamsEnvironmentName } else { '<none>' }))
}
function Disconnect-MicrosoftTeams { }
function Get-CsTenant { [CmdletBinding()] param() [pscustomobject]@{ TenantId = '00000000-0000-0000-0000-00000000c10d' } }
'@

        # A command in a fresh pwsh with the stand-ins first on PSModulePath and
        # the sign-in log in TP_CLOUD_LOG.
        $script:Child = {
            param([string] $Label, [string] $Command)
            $log = Join-Path $script:Tmp "$Label.log"
            $old = $env:PSModulePath; $oldLog = $env:TP_CLOUD_LOG
            try {
                $env:TP_CLOUD_LOG = $log
                $env:PSModulePath = $script:Mods + [System.IO.Path]::PathSeparator + $env:PSModulePath
                $text = (& pwsh -NoProfile -NonInteractive -Command "$Command; exit `$LASTEXITCODE" *>&1 | Out-String)
                $code = $LASTEXITCODE
            } finally { $env:PSModulePath = $old; $env:TP_CLOUD_LOG = $oldLog }
            [pscustomobject]@{
                Output   = ($text -replace "\e\[[0-9;]*m", '')
                ExitCode = $code
                Log      = @(if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log })
            }
        }
        # One partial run per cloud, reading Graph, Exchange Online, Security &
        # Compliance and Teams (AAD-1.2, EXO-1.6, PVW-1.1, TMS-1.1). The two
        # certificate (app-only) runs show Teams read with a certificate in GCC
        # and not in GCC High (TMS-1.1). The non-Graph hosts (Power Platform,
        # Defender for Endpoint, Azure Resource Manager) would need a real
        # token, so they are pinned in module scope below.
        $script:AppOnly = "-AppId 11111111-1111-4111-8111-111111111111 -TenantId 00000000-0000-0000-0000-00000000c10d -CertificateThumbprint $('A' * 40) -OrganizationDomain contoso.onmicrosoft.com"
        $script:Run = {
            param([string] $Label, [string] $Cloud, [string] $Controls, [string] $SignIn = '')
            $out = Join-Path $script:Tmp $Label
            $envArg = if ($Cloud) { "-Environment $Cloud" } else { '' }
            # A certificate run asks the tenant's cloud by tenant ID before signing in; the
            # stand-in refuses that one request (no answer is no conclusion) and passes every
            # other call through, so nothing reaches a network.
            $noLookup = if ($SignIn) { 'function global:Invoke-RestMethod { if (($args -join '' '') -like ''*/.well-known/openid-configuration*'') { throw ''stand-in: no tenant lookup in this test'' }; Microsoft.PowerShell.Utility\Invoke-RestMethod @args }; ' } else { '' }
            $r = & $script:Child $Label "$noLookup& '$(Join-Path $script:Root 'Invoke-TPAssessment.ps1')' -NonInteractive $envArg $SignIn -ControlId $Controls -JsonOnly -OutputPath '$out'"
            $file = Get-ChildItem -Recurse -LiteralPath $out -Filter '*-results.json' -ErrorAction SilentlyContinue | Select-Object -First 1
            $r | Add-Member -NotePropertyName Results -NotePropertyValue $(if ($file) { Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json -AsHashtable -Depth 40 } else { $null })
            $r
        }
        $script:Runs = @{
            default       = & $script:Run 'default' '' 'AAD-1.2,EXO-1.6,PVW-1.1,TMS-1.1'
            gcc           = & $script:Run 'gcc' 'gcc' 'AAD-1.2,EXO-1.6,PVW-1.1,TMS-1.1'
            gcchigh       = & $script:Run 'gcchigh' 'gcchigh' 'AAD-1.2,EXO-1.6,PVW-1.1,TMS-1.1'
            dod           = & $script:Run 'dod' 'dod' 'AAD-1.2,EXO-1.6,PVW-1.1,TMS-1.1'
            'gcc-app'     = & $script:Run 'gcc-app' 'gcc' 'AAD-1.2,TMS-1.1' $script:AppOnly
            'gcchigh-app' = & $script:Run 'gcchigh-app' 'gcchigh' 'AAD-1.2,TMS-1.1' $script:AppOnly
        }
        $script:LogValue = {
            param($Run, [string] $Prefix)
            @($Run.Log | Where-Object { $_.StartsWith("$Prefix ") } | ForEach-Object { $_.Substring($Prefix.Length + 1) })
        }
        $script:Scope = {
            param($Results)
            & (Get-Module TenantPosture) { param($R) Get-TPAssessmentScope -Findings @($R.Findings) -Coverage $R.Coverage -RawData $R.RawData } $Results
        }
    }

    AfterAll {
        if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) {
            Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'every run finishes with a reported result and a results file (<_>)' -ForEach @('default', 'gcc', 'gcchigh', 'dod', 'gcc-app', 'gcchigh-app') {
        $r = $script:Runs[$_]
        $r.ExitCode | Should -BeIn @(0, 3) -Because $r.Output
        $r.Results | Should -Not -BeNullOrEmpty -Because $r.Output
        @(& $script:LogValue $r 'Graph').Count | Should -BeGreaterThan 0 -Because 'the Graph assertions below would be vacuous without a request'
        # Exit 3 means a registered exception (partial collection) and nothing
        # else; the services a cloud does not read register none (below).
        $exceptions = @($r.Results.Exceptions)
        $r.ExitCode | Should -Be $(if ($exceptions.Count -gt 0) { 3 } else { 0 }) -Because (@($exceptions | ForEach-Object { "$($_.Source): $($_.Message)" }) -join '; ')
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
            @{ Run = 'gcchigh-app'; GraphHost = 'https://graph.microsoft.us/' }
        ) {
            $uris = @(& $script:LogValue $script:Runs[$Run] 'Graph')
            foreach ($u in $uris) { $u.StartsWith($GraphHost, [System.StringComparison]::OrdinalIgnoreCase) | Should -BeTrue -Because "$u went elsewhere" }
        }
        It 'records the cloud in the results file and names it on the console (<_>)' -ForEach @('gcchigh', 'dod') {
            $r = $script:Runs[$_]
            $r.Results.Metadata.Environment | Should -Be $_
            $r.Output | Should -Match "Microsoft cloud: .*\($_\)"
        }
    }

    Context 'A service this tool does not read in the cloud is named, never failed' {
        It 'records <Key> as Skipped with the <Cloud> sentence, runs nothing for it and registers no exception (<Run>)' -ForEach @(
            @{ Run = 'gcchigh-app'; Cloud = 'gcchigh'; Key = 'Teams'; Says = 'certificate \(app-only\) sign-in of Microsoft Teams'; Exc = 'Teams' }
        ) {
            $r = $script:Runs[$Run]
            $cov = $r.Results.Coverage[$Key]
            $cov | Should -Not -BeNullOrEmpty -Because $r.Output
            $cov.Status | Should -BeExactly 'Skipped'
            $cov.Note | Should -Match ("^Not available in this Microsoft cloud: .*$Says.*\(-Environment $Cloud\)")
            $r.Results.RawData.ContainsKey($Key) | Should -BeFalse -Because 'its collector is not run in this cloud'
            @($r.Results.Exceptions | Where-Object { "$($_.Source) $($_.Message)" -match $Exc }) | Should -BeNullOrEmpty -Because 'a service the cloud does not read is not a collection failure'
            $r.Output | Should -Match ([regex]::Escape([string]$cov.Note)) -Because 'the console says it too'
        }
        It 'does not sign Teams in with a certificate in GCC High, where that sign-in has no cloud parameter' {
            @(& $script:LogValue $script:Runs['gcchigh-app'] 'Connect-MicrosoftTeams').Count | Should -Be 0
        }
        It 'signs Teams in with a certificate in GCC, which uses the worldwide Teams' {
            & $script:LogValue $script:Runs['gcc-app'] 'Connect-MicrosoftTeams' | Should -Be @('TeamsEnvironmentName=<none>')
            $script:Runs['gcc-app'].Results.Coverage['Teams'].Note | Should -Not -Match 'Not available in this Microsoft cloud'
        }
        It 'starts <ControlId>''s detail with the sentence and files it as not assessed, with its own limitation (<Run>)' -ForEach @(
            @{ Run = 'gcchigh-app'; ControlId = 'TMS-1.1'; Key = 'Teams' }
        ) {
            $r = $script:Runs[$Run]
            $note = [string]$r.Results.Coverage[$Key].Note
            $note | Should -Not -BeNullOrEmpty -Because $r.Output
            $f = @($r.Results.Findings | Where-Object { $_.ControlId -eq $ControlId })
            $f.Count | Should -BeGreaterThan 0 -Because $r.Output
            foreach ($x in $f) {
                $x.State | Should -BeExactly 'NotApplicable'
                ([string]$x.Detail).StartsWith($note, [System.StringComparison]::Ordinal) | Should -BeTrue -Because ([string]$x.Detail)
            }
            $scope = & $script:Scope $r.Results
            $row = @($scope.SkippedByOperator | Where-Object { $_.ControlId -eq $ControlId })
            $row.Count | Should -Be 1
            ([string]$row[0].Reason).StartsWith("Not assessed: $note Neither a pass nor a failure.", [System.StringComparison]::Ordinal) | Should -BeTrue -Because ([string]$row[0].Reason)
            @($scope.CollectionIncomplete | Where-Object { $_.ControlId -eq $ControlId }) | Should -BeNullOrEmpty
            @($scope.Limitations | Where-Object { $_ -match 'does not read their service in the Microsoft cloud this run was set to' }).Count | Should -Be 1
            @($scope.Limitations | Where-Object { $_ -match 'the operator skipped their workload' }).Count | Should -Be 0 -Because 'no -Skip flag was given'
        }
    }

    Context 'The distribution-list scan and onboarding sign in to the tenant''s cloud' {
        It '<Label> signs <Service> in with <Expected>' -ForEach @(
            @{ Label = 'dl-dod'; Script = 'Invoke-TPDistributionListAssessment.ps1'; Arguments = '-UserPrincipalName admin@contoso.com -Environment dod -OutputPath <out>'; Service = 'Connect-ExchangeOnline'; Expected = 'ExchangeEnvironmentName=O365USGovDoD' }
            @{ Label = 'dl-forwarded-gcchigh'; Script = 'Invoke-TPAssessment.ps1'; Arguments = '-DistributionListsOnly -UserPrincipalName admin@contoso.com -Environment gcchigh -OutputPath <out>'; Service = 'Connect-ExchangeOnline'; Expected = 'ExchangeEnvironmentName=O365USGovGCCHigh' }
            @{ Label = 'dl-gcc'; Script = 'Invoke-TPDistributionListAssessment.ps1'; Arguments = '-UserPrincipalName admin@contoso.com -Environment gcc -OutputPath <out>'; Service = 'Connect-ExchangeOnline'; Expected = 'ExchangeEnvironmentName=<none>' }
            @{ Label = 'register-gcchigh'; Script = 'Register-TPTenant.ps1'; Arguments = '-TenantDomain contoso.com -Environment gcchigh -WhatIf'; Service = 'Connect-MgGraph'; Expected = 'Environment=USGov'; Login = 'https://login.microsoftonline.us/' }
            @{ Label = 'register-dod'; Script = 'Register-TPTenant.ps1'; Arguments = '-TenantDomain contoso.com -Environment dod -WhatIf'; Service = 'Connect-MgGraph'; Expected = 'Environment=USGovDoD'; Login = 'https://login.microsoftonline.us/' }
            @{ Label = 'register-commercial'; Script = 'Register-TPTenant.ps1'; Arguments = '-TenantDomain contoso.com -WhatIf'; Service = 'Connect-MgGraph'; Expected = 'Environment=Global'; Login = 'https://login.microsoftonline.com/' }
        ) {
            $out = Join-Path $script:Tmp $Label
            # Onboarding's tenant lookup is an anonymous HTTPS GET; the stand-in
            # logs its URI and stops the run there, so nothing reaches a network.
            $prelude = if ($Login) { 'function global:Invoke-RestMethod { param($Uri, $Method, $TimeoutSec, $ErrorAction) Add-Content -LiteralPath $env:TP_CLOUD_LOG -Encoding utf8 -Value ("Rest " + [string]$Uri) -WhatIf:$false; throw ''stand-in: no network in this test'' }; ' } else { '' }
            $r = & $script:Child $Label "$prelude& '$(Join-Path $script:Root $Script)' $($Arguments.Replace('<out>', "'$out'"))"
            $r.Output | Should -Not -Match 'Nothing was run' -Because $r.Output
            $r.Output | Should -Not -Match 'so ignored: .*-Environment' -Because 'the forwarder passes -Environment on'
            & $script:LogValue $r $Service | Should -Be @($Expected) -Because $r.Output
            if ($Login) {
                $rest = @(& $script:LogValue $r 'Rest')
                $rest.Count | Should -Be 1 -Because $r.Output
                $rest[0].StartsWith($Login + 'contoso.com/', [System.StringComparison]::Ordinal) | Should -BeTrue -Because $rest[0]
            }
        }
    }

    Context 'A client''s cloud: its clients.json record and its tenant''s sign-in metadata' {
        BeforeAll {
            # One client record naming GCC High, on the stand-in tenant ID; no ClientId, so the run is interactive.
            $script:CloudClients = Join-Path $script:Tmp 'cloud-clients.json'
            '{ "clients": [ { "ClientName": "Contoso", "TenantDomain": "contoso.com", "TenantId": "00000000-0000-0000-0000-00000000c10d", "DelegatedOrg": "contoso.onmicrosoft.com", "Environment": "gcchigh" } ] }' |
                Set-Content -LiteralPath $script:CloudClients -Encoding utf8
            $script:NoClients = Join-Path $script:Tmp 'no-clients.json'
            # A record onboarded before clients.json carried Environment: its tenant ID, no cloud.
            $script:OldClients = Join-Path $script:Tmp 'old-clients.json'
            '{ "clients": [ { "ClientName": "Contoso", "TenantDomain": "contoso.com", "TenantId": "00000000-0000-0000-0000-00000000c10d", "DelegatedOrg": "contoso.onmicrosoft.com" } ] }' |
                Set-Content -LiteralPath $script:OldClients -Encoding utf8
            '{ "clients": [] }' | Set-Content -LiteralPath $script:NoClients -Encoding utf8
            # The tenant-ID lookup answers with a tenant_region_scope (Learn: USG or USGov is
            # Azure Government); any other request stops, so nothing reaches a network.
            $script:OidcPrelude = {
                param([string] $Scope)
                $body = 'param($Uri, $Method, $TimeoutSec, $ErrorAction, $Headers) ' +
                    'if ([string]$Uri -like "*/.well-known/openid-configuration") { ' +
                    'Add-Content -LiteralPath $env:TP_CLOUD_LOG -Encoding utf8 -Value ("Rest " + [string]$Uri) -WhatIf:$false; ' +
                    'return [pscustomobject]@{ issuer = "https://login.microsoftonline.com/00000000-0000-0000-0000-00000000c10d/v2.0"; tenant_region_scope = "' + $Scope + '" } }; ' +
                    'throw "stand-in: no network in this test"'
                "function global:Invoke-RestMethod { $body }; "
            }
            $script:Entry = Join-Path $script:Root 'Invoke-TPAssessment.ps1'
        }

        It 'a record naming GCC High signs the run in there without -Environment' {
            $out = Join-Path $script:Tmp 'rec-gcchigh'
            $r = & $script:Child 'rec-gcchigh' "& '$script:Entry' -NonInteractive -TenantDomain contoso.com -ClientsFile '$script:CloudClients' -ControlId AAD-1.2 -JsonOnly -OutputPath '$out'"
            $r.Output | Should -Not -Match 'Nothing was run' -Because $r.Output
            $r.Output | Should -Match 'Cloud from clients\.json for contoso\.com: gcchigh'
            & $script:LogValue $r 'Connect-MgGraph' | Should -Be @('Environment=USGov') -Because $r.Output
        }

        It 'a typed -Environment that differs from the record stops the run before any sign-in (exit 4)' {
            $out = Join-Path $script:Tmp 'rec-conflict'
            $r = & $script:Child 'rec-conflict' "& '$script:Entry' -NonInteractive -TenantDomain contoso.com -ClientsFile '$script:CloudClients' -Environment commercial -ControlId AAD-1.2 -JsonOnly -OutputPath '$out'"
            $r.ExitCode | Should -Be 4 -Because $r.Output
            $r.Output | Should -Match 'clients\.json records contoso\.com as gcchigh'
            @(& $script:LogValue $r 'Connect-MgGraph') | Should -BeNullOrEmpty
        }

        It 'the distribution-list scan takes the record''s cloud too' {
            $out = Join-Path $script:Tmp 'dl-rec'
            $r = & $script:Child 'dl-rec' "& '$(Join-Path $script:Root 'Invoke-TPDistributionListAssessment.ps1')' -TenantDomain contoso.com -ClientsFile '$script:CloudClients' -UserPrincipalName admin@contoso.com -OutputPath '$out'"
            $r.Output | Should -Not -Match 'Nothing was run' -Because $r.Output
            & $script:LogValue $r 'Connect-ExchangeOnline' | Should -Be @('ExchangeEnvironmentName=O365USGovGCCHigh') -Because $r.Output
        }

        It 'tenant_region_scope <Scope> run as <Cloud> is refused before any sign-in (exit 4)' -ForEach @(
            @{ Scope = 'USG'; Cloud = 'commercial'; Says = 'Azure Government tenant' }
            @{ Scope = 'USGov'; Cloud = 'gcc'; Says = 'Azure Government tenant' }
            @{ Scope = 'NA'; Cloud = 'gcchigh'; Says = 'worldwide Microsoft Entra tenant' }
        ) {
            $label = "oidc-$Scope-$Cloud"
            $r = & $script:Child $label "$(& $script:OidcPrelude $Scope)& '$script:Entry' -NonInteractive -TenantDomain contoso.com -ClientsFile '$script:NoClients' -Environment $Cloud -ControlId AAD-1.2 -JsonOnly -OutputPath '$(Join-Path $script:Tmp $label)'"
            $r.ExitCode | Should -Be 4 -Because $r.Output
            $r.Output | Should -Match $Says
            @(& $script:LogValue $r 'Rest').Count | Should -Be 1 -Because 'the cloud signal comes from the tenant-ID lookup, not a second request'
            @(& $script:LogValue $r 'Connect-MgGraph') | Should -BeNullOrEmpty
        }

        It 'a record from before Environment existed is checked against the tenant''s metadata, with one request' {
            $label = 'old-rec-usg'
            $r = & $script:Child $label "$(& $script:OidcPrelude 'USG')& '$script:Entry' -NonInteractive -TenantDomain contoso.com -ClientsFile '$script:OldClients' -Environment commercial -ControlId AAD-1.2 -JsonOnly -OutputPath '$(Join-Path $script:Tmp $label)'"
            $r.ExitCode | Should -Be 4 -Because $r.Output
            $r.Output | Should -Match 'Azure Government tenant'
            @(& $script:LogValue $r 'Rest').Count | Should -Be 1
            @(& $script:LogValue $r 'Connect-MgGraph') | Should -BeNullOrEmpty
        }

        It 'a record that names its cloud needs no lookup' {
            $label = 'rec-no-lookup'
            $r = & $script:Child $label "$(& $script:OidcPrelude 'NA')& '$script:Entry' -NonInteractive -TenantDomain contoso.com -ClientsFile '$script:CloudClients' -ControlId AAD-1.2 -JsonOnly -OutputPath '$(Join-Path $script:Tmp $label)'"
            $r.Output | Should -Not -Match 'Nothing was run' -Because $r.Output
            @(& $script:LogValue $r 'Rest') | Should -BeNullOrEmpty
        }

        It 'explicit app-only credentials for an Azure Government tenant run as commercial are refused before any sign-in (exit 4)' {
            $label = 'cred-usg-commercial'
            $r = & $script:Child $label "$(& $script:OidcPrelude 'USG')& '$script:Entry' -NonInteractive $script:AppOnly -Environment commercial -ControlId AAD-1.2 -JsonOnly -OutputPath '$(Join-Path $script:Tmp $label)'"
            $r.ExitCode | Should -Be 4 -Because $r.Output
            $r.Output | Should -Match 'Tenant 00000000-0000-0000-0000-00000000c10d: .*Azure Government tenant'
            $rest = @(& $script:LogValue $r 'Rest')
            $rest.Count | Should -Be 1 -Because 'one OpenID request, asked by the tenant ID the run was given'
            $rest[0] | Should -BeExactly 'https://login.microsoftonline.com/00000000-0000-0000-0000-00000000c10d/v2.0/.well-known/openid-configuration'
            @(& $script:LogValue $r 'Connect-MgGraph') | Should -BeNullOrEmpty
        }

        It 'explicit app-only credentials whose tenant fits the cloud sign in as usual' {
            $label = 'cred-usg-gcchigh'
            $r = & $script:Child $label "$(& $script:OidcPrelude 'USG')& '$script:Entry' -NonInteractive $script:AppOnly -Environment gcchigh -ControlId AAD-1.2 -JsonOnly -OutputPath '$(Join-Path $script:Tmp $label)'"
            $r.Output | Should -Not -Match 'Nothing was run' -Because $r.Output
            @(& $script:LogValue $r 'Rest').Count | Should -Be 1
            & $script:LogValue $r 'Connect-MgGraph' | Should -Be @('Environment=USGov') -Because $r.Output
        }

        It 'an answer about another tenant is no conclusion, so the run is not refused' {
            $label = 'cred-other-tenant'
            $other = $script:AppOnly.Replace('00000000-0000-0000-0000-00000000c10d', '22222222-2222-4222-8222-222222222222')
            $r = & $script:Child $label "$(& $script:OidcPrelude 'USG')& '$script:Entry' -NonInteractive $other -Environment commercial -ControlId AAD-1.2 -JsonOnly -OutputPath '$(Join-Path $script:Tmp $label)'"
            $r.Output | Should -Not -Match 'Nothing was run' -Because $r.Output
            @(& $script:LogValue $r 'Rest').Count | Should -Be 1
            @(& $script:LogValue $r 'Connect-MgGraph').Count | Should -Be 1 -Because $r.Output
        }

        It 'the distribution-list scan refuses explicit credentials for a tenant in another cloud before any sign-in (exit 4)' {
            $label = 'dl-cred-usg'
            $r = & $script:Child $label "$(& $script:OidcPrelude 'USG')& '$(Join-Path $script:Root 'Invoke-TPDistributionListAssessment.ps1')' $script:AppOnly -Environment commercial -OutputPath '$(Join-Path $script:Tmp $label)'"
            $r.ExitCode | Should -Be 4 -Because $r.Output
            $r.Output | Should -Match 'Azure Government tenant'
            @(& $script:LogValue $r 'Rest').Count | Should -Be 1
            @(& $script:LogValue $r 'Connect-ExchangeOnline') | Should -BeNullOrEmpty
        }

        It 'a tenant whose metadata fits the cloud is signed in to as usual' {
            $label = 'oidc-fit'
            $r = & $script:Child $label "$(& $script:OidcPrelude 'USG')& '$script:Entry' -NonInteractive -TenantDomain contoso.com -ClientsFile '$script:NoClients' -Environment gcchigh -ControlId AAD-1.2 -JsonOnly -OutputPath '$(Join-Path $script:Tmp $label)'"
            $r.Output | Should -Not -Match 'Nothing was run' -Because $r.Output
            & $script:LogValue $r 'Connect-MgGraph' | Should -Be @('Environment=USGov') -Because $r.Output
        }
    }
}

Describe 'One definition of the Microsoft clouds (Lib/Get-TPCloudEnvironment.ps1)' {

    BeforeAll {
        $script:Root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
    }

    AfterAll { & (Get-Module TenantPosture) { Clear-TPState } }

    It 'every ValidateSet of cloud names is Get-TPCloudEnvironmentName, in order and in case' {
        $names = [string[]]@(& (Get-Module TenantPosture) { Get-TPCloudEnvironmentName })
        $names | Should -BeExactly @('commercial', 'gcc', 'gcchigh', 'dod')
        $found = [System.Collections.Generic.List[string]]::new()
        foreach ($rel in @(git -C $script:Root ls-files '*.ps1' '*.psm1')) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root $rel), [ref]$null, [ref]$null)
            foreach ($p in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ParameterAst] }, $true)) {
                foreach ($a in @($p.Attributes | Where-Object { $_.TypeName.Name -eq 'ValidateSet' })) {
                    $vals = [string[]]@($a.PositionalArguments | ForEach-Object { [string]$_.SafeGetValue() })
                    if (@($vals | Where-Object { $_ -in $names }).Count -eq 0) { continue }
                    $found.Add("${rel}:$($p.Extent.StartLineNumber)")
                    $vals | Should -BeExactly $names -Because "$rel line $($p.Extent.StartLineNumber) is a copy of the cloud names"
                }
            }
        }
        foreach ($consumer in 'Invoke-TPAssessment.ps1', 'Invoke-TPDistributionListAssessment.ps1', 'Register-TPTenant.ps1', 'Lib/Connect-TPServices.ps1', 'Lib/Get-TPCloudEnvironment.ps1') {
            @($found | Where-Object { $_ -like "${consumer}:*" }).Count | Should -BeGreaterThan 0 -Because "$consumer takes a cloud name"
        }
    }

    It 'names the services this tool does not read in <Cloud> (app-only: <AppOnly>)' -ForEach @(
        @{ Cloud = 'commercial'; AppOnly = $false; Expected = '' }
        @{ Cloud = 'commercial'; AppOnly = $true;  Expected = '' }
        @{ Cloud = 'gcc';        AppOnly = $false; Expected = '' }
        @{ Cloud = 'gcc';        AppOnly = $true;  Expected = '' }
        @{ Cloud = 'gcchigh';    AppOnly = $false; Expected = '' }
        @{ Cloud = 'gcchigh';    AppOnly = $true;  Expected = 'Teams' }
        @{ Cloud = 'dod';        AppOnly = $false; Expected = '' }
        @{ Cloud = 'dod';        AppOnly = $true;  Expected = 'Teams' }
    ) {
        $svc = @(& (Get-Module TenantPosture) { param($c, $a) Get-TPCloudUnreadService -Environment $c -AppOnly:$a } $Cloud $AppOnly)
        (@($svc | ForEach-Object { $_['Service'] }) -join ',') | Should -BeExactly $Expected
        foreach ($s in $svc) {
            $s['Note'] | Should -Match "^Not available in this Microsoft cloud: .*\(-Environment $Cloud\)"
            (& (Get-Module TenantPosture) { param($t) Test-TPCloudUnavailableNote -Text $t } $s['Note']) | Should -BeTrue
            @($s['Keys']).Count | Should -BeGreaterThan 0
        }
    }

    It 'recognizes the cloud sentence and nothing else' {
        & (Get-Module TenantPosture) {
            Test-TPCloudUnavailableNote -Text 'Skipped for this run with -SkipPurview.' | Should -BeFalse
            Test-TPCloudUnavailableNote -Text '' | Should -BeFalse
            Test-TPCloudUnavailableNote -Text $null | Should -BeFalse
            Test-TPCloudUnavailableNote -Text 'not available in this microsoft cloud: lower case' | Should -BeFalse
        }
    }

    It 'ties every service to the raw-data keys its collectors set and to a token resource Get-TPResourceToken knows' {
        & (Get-Module TenantPosture) {
            $collectorKeys = @(Get-TPCollectorCatalog | ForEach-Object { @($_['Keys']) })
            $catalog = Get-TPCloudServiceCatalog
            foreach ($name in @($catalog.Keys)) {
                foreach ($k in @($catalog[$name]['Keys'])) { $collectorKeys | Should -Contain $k -Because "$name names $k" }
                $tr = [string]$catalog[$name]['TokenResource']
                if ($tr) { Get-TPTokenResource -Resource $tr | Should -Not -BeNullOrEmpty -Because "$name reads through $tr" }
            }
            foreach ($c in Get-TPCloudEnvironmentName) {
                $rec = Get-TPCloudEnvironment -Name $c
                foreach ($n in @($rec.NotReadServices) + @($rec.NotReadAppOnlyServices)) { $catalog.Contains($n) | Should -BeTrue -Because "$c names $n" }
            }
        }
    }

    It 'never reads an unknown session cloud as the worldwide one: the run''s cloud decides, and with neither the URI is left alone' {
        & (Get-Module TenantPosture) {
            $uri = 'https://graph.microsoft.com/v1.0/organization'
            try {
                Clear-TPState
                Resolve-TPGraphUri -Uri $uri -GraphEnvironment '' | Should -BeExactly $uri
                Set-TPRunCloudEnvironment -Name gcchigh
                Resolve-TPGraphUri -Uri $uri -GraphEnvironment '' | Should -BeExactly 'https://graph.microsoft.us/v1.0/organization'
                Resolve-TPGraphUri -Uri $uri -GraphEnvironment 'USGovDoD' | Should -BeExactly 'https://dod-graph.microsoft.us/v1.0/organization'
                Set-TPRunCloudEnvironment -Name gcc
                Resolve-TPGraphUri -Uri $uri -GraphEnvironment '' | Should -BeExactly $uri
                # A session whose context does not say its cloud is unknown, read
                # through the one Get-MgContext read (Get-TPSignInContext).
                function script:Get-MgContext { [pscustomobject]@{ AuthType = 'Delegated'; TenantId = '00000000-0000-0000-0000-00000000c10d'; Account = 'admin@contoso.com' } }
                (Get-TPSignInContext).Environment | Should -BeExactly ''
                Get-TPConnectedGraphEnvironment | Should -BeExactly ''
                Set-TPRunCloudEnvironment -Name dod
                Resolve-TPGraphUri -Uri $uri | Should -BeExactly 'https://dod-graph.microsoft.us/v1.0/organization'
            } finally {
                Remove-Item -LiteralPath 'Function:\Get-MgContext' -ErrorAction SilentlyContinue
                Clear-TPState
            }
            Get-TPRunCloudEnvironment | Should -BeExactly '' -Because 'Clear-TPState resets the run''s cloud for the next client'
        }
    }

    It 'requests each non-Graph token from the cloud''s sign-in host and for its audience (<Cloud>)' -ForEach @(
        @{ Cloud = 'commercial'; Login = 'https://login.microsoftonline.com'; Mde = 'https://api.securitycenter.microsoft.com'; Arm = 'https://management.azure.com/'; Pp = 'https://service.powerapps.com/'; PpClient = '' }
        @{ Cloud = 'gcc'; Login = 'https://login.microsoftonline.com'; Mde = 'https://api-gcc.securitycenter.microsoft.us'; Arm = 'https://management.azure.com/'; Pp = 'https://gov.service.powerapps.us/'; PpClient = '689e5960-2e49-4505-98d8-369236220fc6' }
        @{ Cloud = 'gcchigh'; Login = 'https://login.microsoftonline.us'; Mde = 'https://api-gov.securitycenter.microsoft.us'; Arm = 'https://management.usgovcloudapi.net/'; Pp = 'https://high.service.powerapps.us/'; PpClient = '0d74f23a-a499-466e-b3fb-9b08a1afb5c7' }
        @{ Cloud = 'dod'; Login = 'https://login.microsoftonline.us'; Mde = 'https://api-gov.securitycenter.microsoft.us'; Arm = 'https://management.usgovcloudapi.net/'; Pp = 'https://service.apps.appsplatform.us/'; PpClient = '800ede4f-8bf0-4947-ac19-bfa70e9b0940' }
    ) {
        # Expected values: Microsoft Learn ("Microsoft Defender for Endpoint for
        # US Government customers", API section; "Compare Azure Government and
        # global Azure") and, for Power Platform, Microsoft's own admin module
        # (Microsoft.PowerApps.AuthModule.psm1, 2.0.220).
        & (Get-Module TenantPosture) {
            param($Cloud, $Login, $Mde, $Arm, $Pp, $PpClient)
            try {
                Clear-TPState
                Set-TPRunCloudEnvironment -Name $Cloud
                $d = Get-TPTokenResource -Resource DefenderEndpoint
                $d.ResourceUri | Should -BeExactly $Mde
                $d.Scope | Should -BeExactly "$Mde/.default"
                $d.LoginHost | Should -BeExactly $Login
                $a = Get-TPTokenResource -Resource AzureResourceManager
                $a.ResourceUri | Should -BeExactly $Arm
                $a.Scope | Should -BeExactly ($Arm.TrimEnd('/') + '/.default')
                $a.LoginHost | Should -BeExactly $Login
                $a.ClientId | Should -BeExactly '' -Because 'Azure Resource Manager keeps the default public client'
                $p = Get-TPTokenResource -Resource PowerPlatform
                $p.ResourceUri | Should -BeExactly $Pp
                $p.Scope | Should -BeExactly "$Pp/.default"
                $p.LoginHost | Should -BeExactly $Login
                $p.ClientId | Should -BeExactly $PpClient
                # The cloud's own Dataverse audience is accepted; another cloud's
                # Dataverse or admin API audience is not.
                $dv = @{ commercial = 'https://org1.crm.dynamics.com'; gcc = 'https://org1.crm9.dynamics.com'; gcchigh = 'https://org1.crm.microsoftdynamics.us'; dod = 'https://org1.crm.appsplatform.us' }
                (Get-TPTokenResource -Resource PowerPlatform -Audience $dv[$Cloud]).ResourceUri | Should -BeExactly $dv[$Cloud]
                $otherDv = if ($Cloud -eq 'gcchigh') { $dv['dod'] } else { $dv['gcchigh'] }
                Get-TPTokenResource -Resource PowerPlatform -Audience $otherDv | Should -BeNullOrEmpty
                $other = if ($Cloud -eq 'commercial') { 'https://high.service.powerapps.us/' } else { 'https://service.powerapps.com/' }
                Get-TPTokenResource -Resource PowerPlatform -Audience $other | Should -BeNullOrEmpty
            } finally { Clear-TPState }
        } $Cloud $Login $Mde $Arm $Pp $PpClient
    }

    It 'sends the non-Graph reads to the cloud''s own API hosts and to no other (<Cloud>)' -ForEach @(
        @{ Cloud = 'commercial'; Mde = 'https://api.security.microsoft.com/api/machines'; Arm = 'management.azure.com'; Bap = 'https://api.bap.microsoft.com/providers' }
        @{ Cloud = 'gcc'; Mde = 'https://api-gcc.securitycenter.microsoft.us/api/machines'; Arm = 'management.azure.com'; Bap = 'https://gov.api.bap.microsoft.us/providers' }
        @{ Cloud = 'gcchigh'; Mde = 'https://api-gov.securitycenter.microsoft.us/api/machines'; Arm = 'management.usgovcloudapi.net'; Bap = 'https://high.api.bap.microsoft.us/providers' }
        @{ Cloud = 'dod'; Mde = 'https://api-gov.securitycenter.microsoft.us/api/machines'; Arm = 'management.usgovcloudapi.net'; Bap = 'https://api.bap.appsplatform.us/providers' }
    ) {
        & (Get-Module TenantPosture) {
            param($Cloud, $Mde, $Arm, $Bap)
            try {
                Clear-TPState
                Set-TPRunCloudEnvironment -Name $Cloud
                Get-TPDefenderEndpointMachinesUri | Should -BeExactly $Mde
                Get-TPArmHost | Should -BeExactly $Arm
                Get-TPBapRoot | Should -BeExactly $Bap
                Test-TPArmRequestUri -Uri "https://$Arm/subscriptions?api-version=2022-12-01" | Should -BeTrue
                $otherArm = if ($Arm -eq 'management.azure.com') { 'management.usgovcloudapi.net' } else { 'management.azure.com' }
                Test-TPArmRequestUri -Uri "https://$otherArm/subscriptions?api-version=2022-12-01" | Should -BeFalse -Because 'a token for one cloud is never sent to another cloud''s host'
                Test-TPPowerPlatformApiUri -Uri "$Bap/PowerPlatform.Governance/v2/policies" | Should -BeTrue
                $otherBap = if ($Cloud -eq 'commercial') { 'https://high.api.bap.microsoft.us/providers' } else { 'https://api.bap.microsoft.com/providers' }
                Test-TPPowerPlatformApiUri -Uri "$otherBap/PowerPlatform.Governance/v2/policies" | Should -BeFalse
                Test-TPPowerPlatformApiUri -Uri ($Bap.Replace('https://', 'http://') + '/x') | Should -BeFalse
                { Invoke-TPPowerPlatformApi -Uri "$otherBap/x" -Token 't' } | Should -Throw '*refused*'
                # The machines list accepts only the run's cloud's host: a token for
                # one cloud is never sent to another cloud's Defender host.
                { Invoke-TPDefenderEndpointApi -Uri 'https://api.security.contoso.example/api/machines?$top=1&$skip=0' -Token 't' } | Should -Throw '*refused*'
                $otherMde = if ($Cloud -eq 'commercial') { 'https://api-gov.securitycenter.microsoft.us/api/machines' } else { 'https://api.security.microsoft.com/api/machines' }
                { Invoke-TPDefenderEndpointApi -Uri ($otherMde + '?$top=1&$skip=0') -Token 't' } | Should -Throw '*refused*'
                { Invoke-TPDefenderEndpointApi -Uri ($Mde + '?$top=1&$skip=0&x=1') -Token 't' } | Should -Throw '*refused*'
                Mock Invoke-RestMethod { [pscustomobject]@{ value = @() } }
                { Invoke-TPDefenderEndpointApi -Uri ($Mde + '?$top=1&$skip=0') -Token 't' } | Should -Not -Throw
                # Each Dataverse host is accepted only in its own cloud.
                foreach ($dv in @(
                        @{ Host = 'contoso.crm.dynamics.com'; Cloud = 'commercial' }
                        @{ Host = 'contoso.api.crm4.dynamics.com'; Cloud = 'commercial' }
                        @{ Host = 'contoso.crm9.dynamics.com'; Cloud = 'gcc' }
                        @{ Host = 'contoso.api.crm9.dynamics.com'; Cloud = 'gcc' }
                        @{ Host = 'contoso.crm.microsoftdynamics.us'; Cloud = 'gcchigh' }
                        @{ Host = 'contoso.api.crm.appsplatform.us'; Cloud = 'dod' }
                        @{ Host = 'contoso.crm.dynamics.cn'; Cloud = 'none' }
                    )) {
                    Test-TPDataverseHost -HostName $dv.Host | Should -Be ($dv.Cloud -eq $Cloud) -Because "$($dv.Host) in $Cloud"
                }
            } finally { Clear-TPState }
        } $Cloud $Mde $Arm $Bap
    }

    It 'builds each MSAL application on the cloud''s sign-in host, one per host, client and tenant' {
        & (Get-Module TenantPosture) {
            $signIn = [ordered]@{ Mode = 'Delegated'; TenantId = '00000000-0000-0000-0000-00000000c10d'; Account = 'admin@contoso.example'; Environment = '' }
            $script:T_Built = [System.Collections.Generic.List[string]]::new()
            $fake = [pscustomobject]@{}
            $fake | Add-Member -MemberType ScriptMethod -Name GetAccountsAsync -Value { throw 'no cached account' }
            $fake | Add-Member -MemberType ScriptMethod -Name AcquireTokenInteractive -Value { param($s) throw 'stand-in: no browser in this test' }
            Mock New-TPMsalPublicClient { $script:T_Built.Add("$LoginHost|$ClientId|$TenantId"); $fake }
            try {
                foreach ($c in 'gcchigh', 'commercial', 'dod') {
                    Clear-TPState
                    $script:TPMsalPublicApps = @{}
                    Set-TPRunCloudEnvironment -Name $c
                    try { $null = Get-TPResourceToken -Resource PowerPlatform -SignIn $signIn -TimeoutSeconds 1 } catch { $_.Exception.Message | Should -Match 'sign-in failed' }
                    try { $null = Get-TPResourceToken -Resource AzureResourceManager -SignIn $signIn -TimeoutSeconds 1 } catch { $_.Exception.Message | Should -Match 'sign-in failed' }
                }
                @($script:T_Built) | Should -Be @(
                    'https://login.microsoftonline.us|0d74f23a-a499-466e-b3fb-9b08a1afb5c7|00000000-0000-0000-0000-00000000c10d'
                    'https://login.microsoftonline.us||00000000-0000-0000-0000-00000000c10d'
                    # Commercial Power Platform and Azure Resource Manager share the default
                    # client on one host, so the second read reuses the first application.
                    'https://login.microsoftonline.com||00000000-0000-0000-0000-00000000c10d'
                    'https://login.microsoftonline.us|800ede4f-8bf0-4947-ac19-bfa70e9b0940|00000000-0000-0000-0000-00000000c10d'
                    'https://login.microsoftonline.us||00000000-0000-0000-0000-00000000c10d'
                )
            } finally {
                $script:TPMsalPublicApps = @{}
                Clear-TPState
            }
        }
    }

    It 'gives the missing-SPF finding the <Cloud> include' -ForEach @(
        @{ Cloud = 'commercial'; Include = 'spf.protection.outlook.com' }
        @{ Cloud = 'gcc'; Include = 'spf.protection.outlook.com' }
        @{ Cloud = 'gcchigh'; Include = 'spf.protection.office365.us' }
        @{ Cloud = 'dod'; Include = 'spf.protection.office365.us' }
    ) {
        # Learn: "DNS records for Office 365 GCC High" / "... DoD" and "Set up
        # SPF to identify valid email sources for your Microsoft 365 domain".
        & (Get-Module TenantPosture) {
            param($Cloud, $Include)
            try {
                Clear-TPState
                Set-TPRunCloudEnvironment -Name $Cloud
                Set-TPRawData -Key 'DNS-EmailRecords' -Data ([ordered]@{ CollectorId = 'DNS-EmailRecords'; CollectedAt = '2026-01-01T00:00:00Z'; Success = $true
                    Data = [ordered]@{ DomainCount = 1; Domains = [ordered]@{ 'contoso.example' = [ordered]@{ SPF = $null; SPFRecordCount = 0; LookupStatus = [ordered]@{ SPF = 'Collected' } } } } })
                Test-TPControlDNSSPF
                $f = @(Get-TPFindings | Where-Object { $_.ControlId -eq 'DNS-1.1' })
                $f.Count | Should -Be 1
                $f[0].State | Should -BeExactly 'Gap'
                $f[0].RequiredValue | Should -BeExactly "v=spf1 include:$Include -all"
            } finally { Clear-TPState }
        } $Cloud $Include
    }

    It 'starts only a not-assessed finding''s detail with the sentence, once, and files it apart from an operator''s -Skip flag' {
        & (Get-Module TenantPosture) {
            try {
                Clear-TPState
                $note = Get-TPCloudUnavailableNote -Environment gcc -Service PowerPlatform
                Register-TPCoverage -Family 'PowerPlatform' -Status 'Skipped' -Note $note
                Register-TPCoverage -Family 'Purview' -Status 'Skipped' -Note 'Skipped for this run with -SkipPurview.'
                $findings = @(
                    [pscustomobject]@{ ControlId = 'PPL-1.1'; State = 'NotApplicable'; Detail = 'Power Platform data not collected.' }
                    [pscustomobject]@{ ControlId = 'PVW-1.1'; State = 'NotApplicable'; Detail = 'Purview data not collected; not assessed.' }
                    [pscustomobject]@{ ControlId = 'AAD-1.2'; State = 'Gap'; Detail = 'MFA gap.' }
                )
                (Set-TPCloudUnavailableNote -Findings $findings) | Should -Be 1
                $findings[0].Detail | Should -BeExactly "$note Power Platform data not collected."
                $findings[0].State | Should -BeExactly 'NotApplicable'
                $findings[1].Detail | Should -BeExactly 'Purview data not collected; not assessed.'
                $findings[2].Detail | Should -BeExactly 'MFA gap.'
                (Set-TPCloudUnavailableNote -Findings $findings) | Should -Be 0 -Because 'the pass is idempotent'
                $findings[0].Detail | Should -BeExactly "$note Power Platform data not collected."

                $s = Get-TPAssessmentScope -Findings $findings
                $ppl = @($s.SkippedByOperator | Where-Object { $_.ControlId -eq 'PPL-1.1' })
                $ppl.Count | Should -Be 1
                $ppl[0].Reason | Should -BeExactly "Not assessed: $note Neither a pass nor a failure. Power Platform data not collected."
                $pvw = @($s.SkippedByOperator | Where-Object { $_.ControlId -eq 'PVW-1.1' })
                $pvw.Count | Should -Be 1
                $pvw[0].Reason | Should -Match "^Not assessed: the 'Purview' collector was skipped for this run by the operator"
                @($s.Limitations | Where-Object { $_ -match '^1 control\(s\) were not assessed because this tool does not read their service in the Microsoft cloud' }).Count | Should -Be 1
                @($s.Limitations | Where-Object { $_ -match '^1 control\(s\) were not assessed because the operator skipped their workload' }).Count | Should -Be 1
                @($s.CoverageIssues | Where-Object { $_.Family -eq 'PowerPlatform' }) | Should -BeNullOrEmpty

                # The report site labels it apart from an operator's skip.
                $kinds = Get-TPSiteScopeKind -Findings $findings
                $kinds['PPL-1.1'] | Should -BeExactly 'NotInCloud'
                $kinds['PVW-1.1'] | Should -BeExactly 'Skipped'
                (Get-TPSiteVerdict -Finding $findings[0] -Kind 'NotInCloud').Label | Should -BeExactly 'Not assessed (not available in this Microsoft cloud)'
            } finally { Clear-TPState }
        }
    }

    It 'takes a client''s cloud from its record, and refuses a typed one that differs or a record that is not a cloud' {
        $m = Get-Module TenantPosture
        $rec = [pscustomobject]@{ TenantDomain = 'contoso.com'; Environment = 'gcchigh' }
        $r = & $m { param($r) Resolve-TPClientEnvironment -ClientRecord $r -TenantDomain contoso.com } $rec
        $r.Environment | Should -BeExactly 'gcchigh'; $r.Source | Should -BeExactly 'ClientRecord'; $r.Error | Should -BeExactly ''
        # The same cloud typed is not a conflict.
        $r = & $m { param($r) Resolve-TPClientEnvironment -ClientRecord $r -Environment gcchigh -EnvironmentBound -TenantDomain contoso.com } $rec
        $r.Error | Should -BeExactly ''
        $r = & $m { param($r) Resolve-TPClientEnvironment -ClientRecord $r -Environment commercial -EnvironmentBound -TenantDomain contoso.com } $rec
        $r.Error | Should -Match '^-Environment commercial was given, but clients\.json records contoso\.com as gcchigh'
        # A hand-edited value in another case is the same cloud.
        $mixed = [pscustomobject]@{ TenantDomain = 'contoso.com'; Environment = 'GCCHigh' }
        $r = & $m { param($r) Resolve-TPClientEnvironment -ClientRecord $r -Environment gcchigh -EnvironmentBound -TenantDomain contoso.com } $mixed
        $r.Environment | Should -BeExactly 'gcchigh'; $r.Error | Should -BeExactly ''
        # A record written before the field existed leaves -Environment as it is.
        $old = [pscustomobject]@{ TenantDomain = 'contoso.com' }
        $r = & $m { param($r) Resolve-TPClientEnvironment -ClientRecord $r -Environment gcc -EnvironmentBound -TenantDomain contoso.com } $old
        $r.Environment | Should -BeExactly 'gcc'; $r.Source | Should -BeExactly 'Parameter'; $r.Error | Should -BeExactly ''
        $r = & $m { Resolve-TPClientEnvironment -ClientRecord $null }
        $r.Environment | Should -BeExactly 'commercial'; $r.Error | Should -BeExactly ''
        # A value that is not a cloud name is refused; one that is not a plain word is not echoed.
        $bad = [pscustomobject]@{ TenantDomain = 'contoso.com'; Environment = 'usgov' }
        (& $m { param($r) Resolve-TPClientEnvironment -ClientRecord $r -TenantDomain contoso.com } $bad).Error | Should -Match "records Environment 'usgov' for contoso\.com, which is not a cloud name"
        $odd = [pscustomobject]@{ TenantDomain = 'contoso.com'; Environment = "gcc`e[31m" }
        $e = (& $m { param($r) Resolve-TPClientEnvironment -ClientRecord $r -TenantDomain contoso.com } $odd).Error
        $e | Should -Match 'a value that is not a plain word'
        $e | Should -Not -Match "`e"
    }

    It 'judges tenant_region_scope <Scope> against <Cloud> as <Status>' -ForEach @(
        @{ Scope = 'USG';   Cloud = 'gcchigh';    Status = 'Match' }
        @{ Scope = 'USGov'; Cloud = 'dod';        Status = 'Match' }
        @{ Scope = 'USG';   Cloud = 'commercial'; Status = 'Mismatch' }
        @{ Scope = 'USGov'; Cloud = 'gcc';        Status = 'Mismatch' }
        @{ Scope = 'NA';    Cloud = 'gcchigh';    Status = 'Mismatch' }
        @{ Scope = 'NA';    Cloud = 'gcc';        Status = 'Match' }
        @{ Scope = 'EU';    Cloud = 'commercial'; Status = 'Match' }
        @{ Scope = '';      Cloud = 'commercial'; Status = 'Unknown' }
        @{ Scope = '';      Cloud = 'dod';        Status = 'Unknown' }
    ) {
        # Learn ("Planning identity for Azure Government applications", FAQ):
        # USG or USGov is an Azure Government tenant; nothing documents GCC
        # apart from commercial or DoD apart from GCC High, so those are never told apart.
        $r = & (Get-Module TenantPosture) { param($e, $s) Test-TPTenantCloudMatch -Environment $e -RegionScope $s } $Cloud $Scope
        $r.Status | Should -BeExactly $Status
        if ($Status -eq 'Mismatch') { $r.Detail | Should -Match 'Run with -Environment' }
    }

    It 'returns the tenant ID and tenant_region_scope from one OpenID request with -IncludeCloudSignal' {
        $m = Get-Module TenantPosture
        Mock -ModuleName TenantPosture Invoke-RestMethod {
            [pscustomobject]@{ issuer = 'https://login.microsoftonline.com/00000000-0000-0000-0000-00000000C10D/v2.0'; tenant_region_scope = 'USG' }
        }
        $r = & $m { Resolve-TPTenantId -Domain contoso.com -IncludeCloudSignal }
        $r.TenantId | Should -BeExactly '00000000-0000-0000-0000-00000000c10d'
        $r.RegionScope | Should -BeExactly 'USG'
        Should -Invoke -ModuleName TenantPosture Invoke-RestMethod -Times 1 -Exactly
        # Without the switch the ID alone, as before.
        (& $m { Resolve-TPTenantId -Domain contoso.com }) | Should -BeExactly '00000000-0000-0000-0000-00000000c10d'
        $t = & $m { Resolve-TPClientTarget -TenantDomain contoso.com -ClientRecord $null }
        $t.TenantRegionScope | Should -BeExactly 'USG'
        # A record without Environment is looked up once; the signal is kept only for the record's tenant.
        $old = [pscustomobject]@{ TenantDomain = 'contoso.com'; TenantId = '00000000-0000-0000-0000-00000000c10d' }
        (& $m { param($r) Resolve-TPClientTarget -TenantDomain contoso.com -ClientRecord $r } $old).TenantRegionScope | Should -BeExactly 'USG'
        $other = [pscustomobject]@{ TenantDomain = 'contoso.com'; TenantId = '11111111-1111-1111-1111-111111111111' }
        $t = & $m { param($r) Resolve-TPClientTarget -TenantDomain contoso.com -ClientRecord $r } $other
        $t.TenantRegionScope | Should -BeExactly ''
        $t.TargetTenantId | Should -BeExactly '11111111-1111-1111-1111-111111111111'
        $named = [pscustomobject]@{ TenantDomain = 'contoso.com'; TenantId = '00000000-0000-0000-0000-00000000c10d'; Environment = 'gcchigh' }
        (& $m { param($r) Resolve-TPClientTarget -TenantDomain contoso.com -ClientRecord $r } $named).TenantRegionScope | Should -BeExactly ''
        # Three calls above, one per record without Environment, none for the record that names it.
        Should -Invoke -ModuleName TenantPosture Invoke-RestMethod -Times 5 -Exactly
        # Asked by tenant ID: the same endpoint with the ID in place of the domain, and the
        # answer kept only when its issuer is that ID.
        Mock -ModuleName TenantPosture Invoke-RestMethod {
            [pscustomobject]@{ issuer = 'https://login.microsoftonline.com/00000000-0000-0000-0000-00000000C10D/v2.0'; tenant_region_scope = 'USGov' }
        } -ParameterFilter { $Uri -eq 'https://login.microsoftonline.com/00000000-0000-0000-0000-00000000c10d/v2.0/.well-known/openid-configuration' }
        Mock -ModuleName TenantPosture Invoke-RestMethod {
            [pscustomobject]@{ issuer = 'https://login.microsoftonline.com/00000000-0000-0000-0000-00000000c10d/v2.0'; tenant_region_scope = 'USG' }
        } -ParameterFilter { $Uri -like '*/22222222-2222-4222-8222-222222222222/*' }
        $byId = & $m { Resolve-TPTenantId -TenantId 00000000-0000-0000-0000-00000000C10D -IncludeCloudSignal }
        $byId.TenantId | Should -BeExactly '00000000-0000-0000-0000-00000000c10d'
        $byId.RegionScope | Should -BeExactly 'USGov'
        $wrong = & $m { Resolve-TPTenantId -TenantId 22222222-2222-4222-8222-222222222222 -IncludeCloudSignal }
        $wrong.TenantId | Should -BeNullOrEmpty
        $wrong.RegionScope | Should -BeExactly '' -Because 'an answer about another tenant says nothing about this one'
        { & $m { Resolve-TPTenantId -TenantId 'contoso.com' } } | Should -Throw
        # A response without the field is unknown, never worldwide.
        Mock -ModuleName TenantPosture Invoke-RestMethod { [pscustomobject]@{ issuer = 'https://login.microsoftonline.com/00000000-0000-0000-0000-00000000c10d/v2.0' } }
        (& $m { Resolve-TPTenantId -Domain contoso.com -IncludeCloudSignal }).RegionScope | Should -BeExactly ''
    }
}
