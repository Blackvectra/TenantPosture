#Requires -Version 7.0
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
      - a service this tool reads only from worldwide endpoints the cloud does
        not use (Power Platform and Defender for Endpoint outside commercial;
        Azure Resource Manager, and Teams with a certificate sign-in, in GCC
        High and DoD) is not read: its coverage is 'Skipped' with the cloud's
        sentence, its controls' detail and scope reason start with "Not
        available in this Microsoft cloud", it gets its own limitation line and
        report-site label, and no exception is registered for it, so it never
        makes the run exit 3
      - the results file records the cloud the run signed in to
      - the cloud names are one list (Get-TPCloudEnvironmentName); every
        ValidateSet of them is a copy of it, and an unknown session cloud is
        never read as the worldwide one
      - the distribution-list scan and the onboarding script, which sign in to
        the worldwide cloud only, refuse GCC High and DoD before any sign-in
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
        # Compliance and Teams (AAD-1.2, EXO-1.6, PVW-1.1, TMS-1.1), and, outside
        # the worldwide clouds, Azure Resource Manager (PVW-3.1). The two
        # certificate (app-only) runs read what an interactive run cannot reach
        # without a browser: Power Platform and Defender for Endpoint in GCC
        # (PPL-1.1, INT-2.1's context) and Teams in GCC High (TMS-1.1).
        $script:AppOnly = "-AppId 11111111-1111-4111-8111-111111111111 -TenantId 00000000-0000-0000-0000-00000000c10d -CertificateThumbprint $('A' * 40) -OrganizationDomain contoso.onmicrosoft.com"
        $script:Run = {
            param([string] $Label, [string] $Cloud, [string] $Controls, [string] $SignIn = '')
            $out = Join-Path $script:Tmp $Label
            $envArg = if ($Cloud) { "-Environment $Cloud" } else { '' }
            $r = & $script:Child $Label "& '$(Join-Path $script:Root 'Invoke-TPAssessment.ps1')' -NonInteractive $envArg $SignIn -ControlId $Controls -JsonOnly -OutputPath '$out'"
            $file = Get-ChildItem -LiteralPath $out -Filter '*-results.json' -ErrorAction SilentlyContinue | Select-Object -First 1
            $r | Add-Member -NotePropertyName Results -NotePropertyValue $(if ($file) { Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json -AsHashtable -Depth 40 } else { $null })
            $r
        }
        $script:Runs = @{
            default       = & $script:Run 'default' '' 'AAD-1.2,EXO-1.6,PVW-1.1,TMS-1.1'
            gcc           = & $script:Run 'gcc' 'gcc' 'AAD-1.2,EXO-1.6,PVW-1.1,TMS-1.1'
            gcchigh       = & $script:Run 'gcchigh' 'gcchigh' 'AAD-1.2,EXO-1.6,PVW-1.1,TMS-1.1,PVW-3.1'
            dod           = & $script:Run 'dod' 'dod' 'AAD-1.2,EXO-1.6,PVW-1.1,TMS-1.1,PVW-3.1'
            'gcc-app'     = & $script:Run 'gcc-app' 'gcc' 'AAD-1.2,PPL-1.1,INT-2.1' $script:AppOnly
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
            @{ Run = 'gcchigh'; Cloud = 'gcchigh'; Key = 'Azure-Monitoring'; Says = 'Azure Resource Manager'; Exc = 'Azure Resource Manager|Azure-Monitoring|AzureResourceManager' }
            @{ Run = 'dod'; Cloud = 'dod'; Key = 'Azure-Monitoring'; Says = 'Azure Resource Manager'; Exc = 'Azure Resource Manager|Azure-Monitoring|AzureResourceManager' }
            @{ Run = 'gcc-app'; Cloud = 'gcc'; Key = 'PowerPlatform'; Says = 'Power Platform'; Exc = 'Power ?Platform' }
            @{ Run = 'gcc-app'; Cloud = 'gcc'; Key = 'CopilotStudio'; Says = 'Power Platform and Copilot Studio'; Exc = 'Copilot' }
            @{ Run = 'gcc-app'; Cloud = 'gcc'; Key = 'DefenderEndpoint-Devices'; Says = 'Defender for Endpoint'; Exc = 'Defender ?for ?Endpoint|DefenderEndpoint' }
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
        It 'starts <ControlId>''s detail with the sentence and files it as not assessed, with its own limitation (<Run>)' -ForEach @(
            @{ Run = 'gcchigh'; ControlId = 'PVW-3.1'; Key = 'Azure-Monitoring' }
            @{ Run = 'dod'; ControlId = 'PVW-3.1'; Key = 'Azure-Monitoring' }
            @{ Run = 'gcc-app'; ControlId = 'PPL-1.1'; Key = 'PowerPlatform' }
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
        It 'says on INT-2.1 that the Defender for Endpoint context was not read in this cloud' {
            $r = $script:Runs['gcc-app']
            $note = [string]$r.Results.Coverage['DefenderEndpoint-Devices'].Note
            $note | Should -Not -BeNullOrEmpty -Because $r.Output
            $f = @($r.Results.Findings | Where-Object { $_.ControlId -eq 'INT-2.1' })
            $f.Count | Should -BeGreaterThan 0 -Because $r.Output
            foreach ($x in $f) { ([string]$x.Detail).Contains("Defender for Endpoint device onboarding (context only, not scored): not read. $note") | Should -BeTrue -Because ([string]$x.Detail) }
        }
    }

    Context 'Entry points that sign in to the worldwide cloud only refuse the US Government clouds' {
        It '<Label> stops with exit 4 before any sign-in' -ForEach @(
            @{ Label = 'register-gcchigh'; Script = 'Register-TPTenant.ps1'; Arguments = '-TenantDomain contoso.com -Environment gcchigh'; Says = 'Onboarding signs in to the worldwide Microsoft Graph only' }
            @{ Label = 'dl-dod'; Script = 'Invoke-TPDistributionListAssessment.ps1'; Arguments = '-UserPrincipalName admin@contoso.com -Environment dod -OutputPath <out>'; Says = 'The distribution-list scan signs in to the worldwide Exchange Online only' }
            @{ Label = 'dl-forwarded-gcchigh'; Script = 'Invoke-TPAssessment.ps1'; Arguments = '-DistributionListsOnly -UserPrincipalName admin@contoso.com -Environment gcchigh -OutputPath <out>'; Says = 'The distribution-list scan signs in to the worldwide Exchange Online only' }
        ) {
            $out = Join-Path $script:Tmp $Label
            $r = & $script:Child $Label "& '$(Join-Path $script:Root $Script)' $($Arguments.Replace('<out>', "'$out'"))"
            $r.ExitCode | Should -Be 4 -Because $r.Output
            $r.Output | Should -Match ([regex]::Escape($Says))
            $r.Output | Should -Match 'Nothing was run'
            $r.Output | Should -Not -Match 'so ignored: .*-Environment' -Because 'the forwarder passes -Environment on'
            @($r.Log | Where-Object { $_ -match '^Connect-' }) | Should -BeNullOrEmpty -Because 'nothing signs in to the worldwide cloud for a US Government tenant'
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
        @{ Cloud = 'gcc';        AppOnly = $false; Expected = 'PowerPlatform,DefenderEndpoint' }
        @{ Cloud = 'gcc';        AppOnly = $true;  Expected = 'PowerPlatform,DefenderEndpoint' }
        @{ Cloud = 'gcchigh';    AppOnly = $false; Expected = 'PowerPlatform,DefenderEndpoint,AzureResourceManager' }
        @{ Cloud = 'gcchigh';    AppOnly = $true;  Expected = 'PowerPlatform,DefenderEndpoint,AzureResourceManager,Teams' }
        @{ Cloud = 'dod';        AppOnly = $false; Expected = 'PowerPlatform,DefenderEndpoint,AzureResourceManager' }
        @{ Cloud = 'dod';        AppOnly = $true;  Expected = 'PowerPlatform,DefenderEndpoint,AzureResourceManager,Teams' }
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

    It 'refuses a token for a service the run''s cloud does not read, with the cloud''s sentence, before any sign-in' {
        & (Get-Module TenantPosture) {
            $signIn = [ordered]@{ Mode = 'AppOnly'; TenantId = '00000000-0000-0000-0000-00000000c10d'; ClientId = '11111111-1111-4111-8111-111111111111'; CertificateThumbprint = ('A' * 40); Account = ''; Environment = '' }
            try {
                Set-TPRunCloudEnvironment -Name gcc
                { Get-TPResourceToken -Resource PowerPlatform -SignIn $signIn } | Should -Throw '*refused: Not available in this Microsoft cloud:*Power Platform*-Environment gcc*'
                { Get-TPResourceToken -Resource DefenderEndpoint -SignIn $signIn } | Should -Throw '*refused: Not available in this Microsoft cloud:*Defender for Endpoint*-Environment gcc*'
                # GCC reads Azure Resource Manager at the worldwide host: it is not
                # refused for the cloud (it stops here only because the test
                # certificate does not exist).
                $err = $null
                try { $null = Get-TPResourceToken -Resource AzureResourceManager -SignIn $signIn } catch { $err = $_.Exception.Message }
                $err | Should -Not -BeNullOrEmpty
                $err | Should -Not -Match 'Not available in this Microsoft cloud'
                Set-TPRunCloudEnvironment -Name dod
                { Get-TPResourceToken -Resource AzureResourceManager -SignIn $signIn } | Should -Throw '*refused: Not available in this Microsoft cloud:*Azure Resource Manager*-Environment dod*'
            } finally { Clear-TPState }
        }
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
}
