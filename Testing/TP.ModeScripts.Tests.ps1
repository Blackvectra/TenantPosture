#Requires -Version 7.6
<#
    TP.ModeScripts.Tests.ps1
    Purpose: -Web, -RegisterApp and -DistributionListsOnly moved out of Invoke-TPAssessment.ps1 into
             Start-TPViewer.ps1, Register-TPTenant.ps1 and Invoke-TPDistributionListAssessment.ps1.
             New-TPAiUseReview.ps1 forwards to New-TPAiReadinessReview.ps1 the same way and refuses
             -User. The old switches forward to the new scripts for one release. Pinned here: each switch
             runs its script with the parameters that script takes and names the ones it ignores,
             the exit code is the script's, a refused combination is still refused before anything
             forwards, and the shared helpers (Get-TPForwardedParameter, Resolve-TPEntryOutputPath,
             Resolve-TPClientTarget) behave as the scripts rely on.
    Service boundary: stub Graph and Exchange modules, with PSModulePath reduced to the stubs and
             PowerShell's own modules, so no installed module (Pode, a real Exchange module) changes
             the result and nothing reaches a network. Every stub sign-in refuses.
    Data keys: none.  Cmdlets: none (stubs only).
#>

Describe 'Mode scripts and the deprecated switches that forward to them' {
    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        $script:Tmp  = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-modes-' + [guid]::NewGuid().ToString('N'))
        $script:Mods = Join-Path $script:Tmp 'mods'
        New-Item -ItemType Directory -Path $script:Mods -Force | Out-Null

        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $exoVersion = [string](& (Get-Module TenantPosture) { Get-TPExoModuleFloor }).Min
        . (Join-Path $script:Root 'Lib' 'Resolve-TPProfilePath.ps1')
        . (Join-Path $script:Root 'Lib' 'Initialize-TPEntryScript.ps1')

        $newStub = {
            param([string] $Name, [string] $Version, [string] $Guid, [string] $Body)
            $dir = Join-Path $script:Mods $Name $Version
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir "$Name.psd1") -Encoding utf8 -Value "@{ RootModule = '$Name.psm1'; ModuleVersion = '$Version'; GUID = '$Guid'; FunctionsToExport = '*'; CmdletsToExport = @(); AliasesToExport = @() }"
            Set-Content -LiteralPath (Join-Path $dir "$Name.psm1") -Encoding utf8 -Value $Body
        }
        & $newStub 'Microsoft.Graph.Authentication' '2.40.0' 'b2b2b2b2-1111-4222-8333-444444444444' @'
function Connect-MgGraph { [CmdletBinding()] param($Scopes, $ContextScope, [switch] $NoWelcome, $TenantId, $Environment) throw 'stub refuses Graph sign-in' }
function Disconnect-MgGraph { [CmdletBinding()] param() }
function Get-MgContext { $null }
function Invoke-MgGraphRequest { [CmdletBinding()] param($Uri, $Method, $OutputType, $Headers, $Body) throw 'stub refuses Graph' }
'@
        & $newStub 'ExchangeOnlineManagement' $exoVersion 'c2c2c2c2-1111-4222-8333-555555555555' @'
function Connect-ExchangeOnline { [CmdletBinding()] param([switch] $ShowBanner, [switch] $DisableWAM, $Organization, $UserPrincipalName, [switch] $SkipLoadingFormatData, $AppId, $CertificateThumbprint, $DelegatedOrganization, [string[]] $CommandName) throw 'stub refuses Exchange sign-in' }
function Disconnect-ExchangeOnline { [CmdletBinding()] param($Confirm) }
function Get-ConnectionInformation { @() }
'@

        # Runs a script in a fresh pwsh that sees only the stubs and PowerShell's own modules.
        $script:Run = {
            param([string] $ScriptName, [string] $ArgText)
            $old = $env:PSModulePath
            try {
                $env:PSModulePath = $script:Mods + [System.IO.Path]::PathSeparator + (Join-Path $PSHOME 'Modules')
                # A run with explicit app-only credentials asks the tenant's cloud by tenant ID;
                # the stand-in refuses that one request (no conclusion), so nothing reaches a network.
                $noLookup = 'function global:Invoke-RestMethod { if (($args -join '' '') -like ''*/.well-known/openid-configuration*'') { throw ''stand-in: no tenant lookup in this test'' }; Microsoft.PowerShell.Utility\Invoke-RestMethod @args }; '
                $cmd = "$noLookup& '$(Join-Path $script:Root $ScriptName)' $ArgText; exit `$LASTEXITCODE"
                $text = (& (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String)
                $code = $LASTEXITCODE
            } finally { $env:PSModulePath = $old }
            [pscustomobject]@{ Output = ($text -replace "\e\[[0-9;]*m", ''); ExitCode = $code }
        }
        $script:Out = Join-Path $script:Tmp 'out'
    }

    AfterAll {
        Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    Context 'the deprecated switches forward' {

        It '-Web runs Start-TPViewer.ps1 with -WebPort as -Port, names what it ignores, and returns its exit code' {
            # With Pode hidden the viewer explains the install and stops (exit 0): that it got
            # that far proves the forward, and -WebPort passed its ValidateRange as -Port.
            $r = & $script:Run 'Invoke-TPAssessment.ps1' "-Web -WebPort 9000 -TenantDomain fwd.example -OutputPath '$($script:Out)'"
            $r.Output | Should -Match '-Web is deprecated and will be removed in the next release\. Run \.\\Start-TPViewer\.ps1 instead'
            $r.Output | Should -Match 'Not used by Start-TPViewer\.ps1, so ignored: -TenantDomain'
            $r.Output | Should -Match 'TenantPosture report viewer'
            $r.Output | Should -Match 'Pode module is required for the report viewer'
            $r.Output | Should -Not -Match 'ignored:.*-WebPort' -Because '-WebPort is passed on as -Port'
            $r.ExitCode | Should -Be 0
        }

        It '-RegisterApp runs Register-TPTenant.ps1, which signs in with the onboarding scopes and stops when the sign-in fails' {
            $r = & $script:Run 'Invoke-TPAssessment.ps1' "-RegisterApp -TenantDomain fwd.example -SkipPurview -OutputPath '$($script:Out)'"
            $r.Output | Should -Match '-RegisterApp is deprecated'
            $r.Output | Should -Match 'Register-TPTenant\.ps1'
            $r.Output | Should -Match 'Not used by Register-TPTenant\.ps1, so ignored: .*-SkipPurview'
            $r.Output | Should -Match 'tenant onboarding \(creates a read-only app in fwd\.example\)'
            $r.Output | Should -Match 'Graph connect failed: stub refuses Graph sign-in'
            $r.ExitCode | Should -Be 1
        }

        It '-DistributionListsOnly runs Invoke-TPDistributionListAssessment.ps1, which signs in to Exchange only' {
            $r = & $script:Run 'Invoke-TPAssessment.ps1' "-DistributionListsOnly -UserPrincipalName admin@fwd.example -AppId 00000000-0000-0000-0000-0000000000aa -TenantId 00000000-0000-0000-0000-000000000001 -CertificateThumbprint 0123456789ABCDEF0123456789ABCDEF01234567 -OrganizationDomain contoso.onmicrosoft.com -SkipPurview -MaxLists 10 -OutputPath '$($script:Out)'"
            $r.Output | Should -Match '-DistributionListsOnly is deprecated'
            $r.Output | Should -Match 'Not used by Invoke-TPDistributionListAssessment\.ps1, so ignored: .*-SkipPurview'
            $r.Output | Should -Not -Match 'ignored:.*-MaxLists' -Because 'the scan takes -MaxLists'
            $r.Output | Should -Match 'stub refuses Exchange sign-in'
            $r.Output | Should -Not -Match 'stub refuses Graph' -Because 'the scan signs in to nothing but Exchange'
            $r.ExitCode | Should -Not -Be 0
        }

        It 'New-TPAiUseReview.ps1 forwards to New-TPAiReadinessReview.ps1 with a warning and returns its exit code' {
            # A results file that does not exist: the new script refuses it (exit 4), and that the
            # refusal is the new script's proves the forward.
            $missing = Join-Path $script:Tmp 'missing-20260101-000000-results.json'
            $r = & $script:Run 'New-TPAiUseReview.ps1' "-ResultsPath '$missing' -OutputPath '$($script:Out)'"
            $r.Output | Should -Match 'New-TPAiUseReview\.ps1 is deprecated and will be removed in the next release\. Run \.\\New-TPAiReadinessReview\.ps1 instead'
            $r.ExitCode | Should -Be 4
        }

        It 'New-TPAiUseReview.ps1 refuses -User (exit 4) before anything forwards, naming Appendix A' {
            $r = & $script:Run 'New-TPAiUseReview.ps1' "-ResultsPath '$(Join-Path $script:Tmp 'x-results.json')' -User adele@contoso.com"
            $r.ExitCode | Should -Be 4
            $r.Output | Should -Match 'Appendix A'
            $r.Output | Should -Match 'Nothing was written'
        }

        It 'a refused pair of modes is still refused before anything forwards' {
            $r = & $script:Run 'Invoke-TPAssessment.ps1' "-Web -DistributionListsOnly -OutputPath '$($script:Out)'"
            $r.ExitCode | Should -Be 4
            $r.Output | Should -Match 'Nothing was run'
            $r.Output | Should -Not -Match 'is deprecated'
        }
    }

    Context 'the new scripts run on their own' {

        It 'Start-TPViewer.ps1 refuses an output path with a traversal segment' {
            $r = & $script:Run 'Start-TPViewer.ps1' "-OutputPath '$($script:Tmp)/../x'"
            $r.Output | Should -Match "OutputPath rejected: contains '\.\.\[/\\\\\]' traversal sequence"
            $r.ExitCode | Should -Not -Be 0
        }

        It 'Register-TPTenant.ps1 requires -TenantDomain and supports -WhatIf' {
            $cmd = Get-Command (Join-Path $script:Root 'Register-TPTenant.ps1')
            $cmd.Parameters['TenantDomain'].Attributes.Where({ $_ -is [System.Management.Automation.ParameterAttribute] }).Mandatory | Should -Contain $true
            $cmd.Parameters.Keys | Should -Contain 'WhatIf'
            $cmd.Parameters.Keys | Should -Contain 'Confirm'
        }

        It 'Register-TPTenant.ps1 stops on a -ClientsFile it cannot read, before any sign-in' {
            $bad = Join-Path $script:Tmp 'bad-clients.json'
            Set-Content -LiteralPath $bad -Value '{ not json' -Encoding utf8
            $r = & $script:Run 'Register-TPTenant.ps1' "-TenantDomain fwd.example -ClientsFile '$bad'"
            $r.ExitCode | Should -Be 4
            $r.Output | Should -Match 'Nothing was run'
            $r.Output | Should -Not -Match 'Graph connect failed'
        }

        It 'Invoke-TPDistributionListAssessment.ps1 stops on a named -ClientsFile that does not exist' {
            $r = & $script:Run 'Invoke-TPDistributionListAssessment.ps1' "-TenantDomain fwd.example -ClientsFile '$(Join-Path $script:Tmp 'missing.json')' -OutputPath '$($script:Out)'"
            $r.ExitCode | Should -Be 4
            $r.Output | Should -Not -Match 'stub refuses'
        }

        It 'each new script validates -<Name> exactly as Invoke-TPAssessment.ps1 does, where it takes it' -ForEach @(
                foreach ($n in 'Profile', 'TenantDomain', 'ClientsFile', 'MaxMembersPerList', 'MaxLists', 'UserPrincipalName', 'AppId', 'TenantId', 'CertificateThumbprint', 'OrganizationDomain') { @{ Name = $n } }) {
            # Attribute source text (ValidatePattern, ValidateScript, ValidateRange ...): an
            # attribute binds before any module loads, so each script carries a copy.
            $attrText = {
                param([string] $File, [string] $Param)
                $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root $File), [ref]$null, [ref]$null)
                $p = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq $Param }
                if (-not $p) { return $null }
                @($p.Attributes | Where-Object { $_.TypeName.Name -like 'Validate*' } | ForEach-Object { $_.Extent.Text -replace '\s+', ' ' })
            }
            $theirs = & $attrText 'Invoke-TPAssessment.ps1' $Name
            $checked = 0
            foreach ($s in 'Start-TPViewer.ps1', 'Register-TPTenant.ps1', 'Invoke-TPDistributionListAssessment.ps1') {
                $mine = & $attrText $s $Name
                if ($null -eq $mine) { continue }
                $checked++
                $mine | Should -Be $theirs -Because "$s -$Name must validate as Invoke-TPAssessment.ps1 does"
            }
            if ($Name -in 'Profile', 'TenantDomain') { $checked | Should -BeGreaterThan 0 }
        }
    }

    Context 'Get-TPForwardedParameter' {

        It 'passes the parameters the target takes, renames, drops the mode switch and names the rest' {
            $f = Get-TPForwardedParameter -Bound @{ Web = $true; WebPort = 9000; OutputPath = 'x'; TenantDomain = 'a.example'; Verbose = $true } `
                -TargetScript (Join-Path $script:Root 'Start-TPViewer.ps1') -Rename @{ WebPort = 'Port' } -Drop 'Web'
            $f.Parameters['Port'] | Should -Be 9000
            $f.Parameters['OutputPath'] | Should -Be 'x'
            $f.Parameters['Verbose'] | Should -BeTrue -Because 'a common parameter the target takes is passed on'
            $f.Parameters.ContainsKey('Web') | Should -BeFalse
            $f.Parameters.ContainsKey('WebPort') | Should -BeFalse
            $f.Ignored | Should -Be @('-TenantDomain')
        }

        It 'never reports a common parameter as ignored' {
            $f = Get-TPForwardedParameter -Bound @{ RegisterApp = $true; TenantDomain = 'a.example'; ErrorAction = 'Stop' } `
                -TargetScript (Join-Path $script:Root 'Register-TPTenant.ps1') -Drop 'RegisterApp'
            $f.Ignored | Should -BeNullOrEmpty
            $f.Parameters['TenantDomain'] | Should -Be 'a.example'
        }
    }

    Context 'Resolve-TPEntryOutputPath' {

        It 'defaults to the output folder beside the script and creates it' {
            $dir = Join-Path $script:Tmp 'scriptdir'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Resolve-TPEntryOutputPath -ScriptDir $dir -OutputPath '' | Should -Be (Join-Path $dir 'output')
            Test-Path -LiteralPath (Join-Path $dir 'output') | Should -BeTrue
        }

        It 'refuses a path with a traversal segment' {
            { Resolve-TPEntryOutputPath -ScriptDir $script:Tmp -OutputPath 'a/../b' } | Should -Throw '*traversal*'
            { Resolve-TPEntryOutputPath -ScriptDir $script:Tmp -OutputPath 'a\..\b' } | Should -Throw '*traversal*'
        }
    }

    Context 'Resolve-TPClientTarget' {

        It 'an onboarded record supplies the tenant, the routing domain and the app-only credentials' {
            $rec = [pscustomobject]@{ TenantDomain = 'rec.example'; TenantId = 'AAAAAAAA-1111-2222-3333-444444444444'; DelegatedOrg = 'contoso.onmicrosoft.com'; ClientId = 'app-1'; CertThumbprint = 'THUMB' }
            $t = Resolve-TPClientTarget -TenantDomain 'rec.example' -ClientRecord $rec
            $t.TargetTenantId | Should -BeExactly 'aaaaaaaa-1111-2222-3333-444444444444'
            $t.TargetDelegatedOrg | Should -Be 'contoso.onmicrosoft.com'
            $t.AppId | Should -Be 'app-1'
            $t.CertificateThumbprint | Should -Be 'THUMB'
            $t.OrganizationDomain | Should -Be 'rec.example'
            $t.FromRecord | Should -BeTrue
        }

        It 'keeps an -OrganizationDomain given on the command line' {
            $rec = [pscustomobject]@{ TenantDomain = 'rec.example'; TenantId = 'AAAAAAAA-1111-2222-3333-444444444444'; ClientId = 'app-1'; CertThumbprint = 'T' }
            (Resolve-TPClientTarget -TenantDomain 'rec.example' -ClientRecord $rec -OrganizationDomain 'fabrikam.onmicrosoft.com').OrganizationDomain | Should -Be 'fabrikam.onmicrosoft.com'
        }

        It 'a record without a ClientId gives the tenant to confirm but no credentials, and a routing domain only when it is .onmicrosoft.com' {
            $rec = [pscustomobject]@{ TenantDomain = 'rec.example'; TenantId = 'AAAAAAAA-1111-2222-3333-444444444444'; DelegatedOrg = 'rec.example' }
            $t = Resolve-TPClientTarget -TenantDomain 'rec.example' -ClientRecord $rec -AppId '' -TenantId '' -CertificateThumbprint '' -OrganizationDomain ''
            $t.TargetTenantId | Should -Be 'aaaaaaaa-1111-2222-3333-444444444444'
            $t.TargetDelegatedOrg | Should -BeNullOrEmpty
            $t.FromRecord | Should -BeFalse
            $t.AppId | Should -BeNullOrEmpty
        }

        It 'with no usable record the tenant ID comes from the OpenID lookup' {
            InModuleScope TenantPosture {
                Mock Resolve-TPTenantId { 'bbbbbbbb-1111-2222-3333-444444444444' } -ParameterFilter { $Domain -eq 'none.example' }
                $t = Resolve-TPClientTarget -TenantDomain 'none.example' -ClientRecord $null
                $t.TargetTenantId | Should -Be 'bbbbbbbb-1111-2222-3333-444444444444'
                $t.FromRecord | Should -BeFalse
                Should -Invoke Resolve-TPTenantId -Times 1 -Exactly
            }
        }
    }
}
