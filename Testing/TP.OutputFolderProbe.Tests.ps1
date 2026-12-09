#Requires -Version 7.0
<#
    TP.OutputFolderProbe.Tests.ps1
    Purpose: The output folder is proven to hold a protected file before any sign-in
             (Test-TPSensitiveOutputFolder), a refusal names the volume and the remedy,
             the probe file never survives, and every entry point probes before it connects.
    Data keys: none.  Cmdlets: none (local file system only).
#>

Describe 'Output folder probe: the writer is proven before any sign-in' {
    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module TenantPosture
        $script:Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-probe-' + [guid]::NewGuid().ToString('N'))
        $null = [System.IO.Directory]::CreateDirectory($script:Tmp)
        $script:OrigHandleAcl = & $script:Mod { ${function:script:Set-TPSensitiveHandleAcl} }
        $script:OrigFormat    = & $script:Mod { ${function:script:Get-TPVolumeFormat} }
        $script:Inject = {
            param([scriptblock] $HandleAcl, [scriptblock] $Format)
            & $script:Mod { param($a, $f) if ($a) { Set-Item -Path function:script:Set-TPSensitiveHandleAcl -Value $a }; if ($f) { Set-Item -Path function:script:Get-TPVolumeFormat -Value $f } } $HandleAcl $Format
        }
    }
    AfterAll { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
    AfterEach { & $script:Inject $script:OrigHandleAcl $script:OrigFormat }

    It 'passes on a folder the writer can protect and leaves no probe file behind' {
        $r = Test-TPSensitiveOutputFolder -Path $script:Tmp
        $r.Ok | Should -BeTrue
        @(Get-ChildItem -LiteralPath $script:Tmp -Force -Filter '.tp-write-probe-*').Count | Should -Be 0
    }

    It 'refuses a folder whose file cannot be hardened, names the volume and the remedy, and leaves no probe file behind' {
        & $script:Inject { param($Stream) throw 'Attempted to perform an unauthorized operation.' } { param($Path) 'exFAT' }
        $msg = $null
        try { $null = Test-TPSensitiveOutputFolder -Path $script:Tmp } catch { $msg = $_.Exception.Message }
        $msg | Should -Not -BeNullOrEmpty
        $msg | Should -Match 'cannot hold a protected results file'
        $msg | Should -Match "reports 'exFAT'"
        $msg | Should -Match 'cannot hold an access control list'
        $msg | Should -Match 'unauthorized operation'
        $msg | Should -Match '-OutputPath'
        $msg | Should -Match '-OutputRoot' -Because 'the batch runners take -OutputRoot, not -OutputPath'
        @(Get-ChildItem -LiteralPath $script:Tmp -Force -Filter '.tp-write-probe-*').Count | Should -Be 0
    }

    It 'blames the volume only for the FAT family: ext4, an SMB share and NTFS over FUSE keep the format and the reason without the no-ACL claim' {
        foreach ($fmt in 'ext4', 'network share', 'fuseblk', 'apfs') {
            & $script:Inject { param($Stream) throw 'chmod refused' } ([scriptblock]::Create("param(`$Path) '$fmt'"))
            $msg = $null
            try { $null = Test-TPSensitiveOutputFolder -Path $script:Tmp } catch { $msg = $_.Exception.Message }
            $msg | Should -Match ("reports '{0}'" -f [regex]::Escape($fmt)) -Because $fmt
            $msg | Should -Not -Match 'cannot hold an access control list' -Because $fmt
            $msg | Should -Match 'chmod refused'
            $msg | Should -Match '-OutputPath'
        }
        foreach ($fmt in 'FAT32', 'exFAT', 'vfat', 'fat') {
            & $script:Inject { param($Stream) throw 'no' } ([scriptblock]::Create("param(`$Path) '$fmt'"))
            $msg = $null
            try { $null = Test-TPSensitiveOutputFolder -Path $script:Tmp } catch { $msg = $_.Exception.Message }
            $msg | Should -Match 'cannot hold an access control list' -Because $fmt
        }
    }

    It 'an NTFS volume is not blamed: the refusal still carries the reason and the remedy' {
        & $script:Inject { param($Stream) throw 'boom' } { param($Path) 'NTFS' }
        $msg = $null
        try { $null = Test-TPSensitiveOutputFolder -Path $script:Tmp } catch { $msg = $_.Exception.Message }
        $msg | Should -Match "reports 'NTFS'"
        $msg | Should -Not -Match 'cannot hold an access control list'
        $msg | Should -Match 'boom'
        $msg | Should -Match '-OutputPath'
    }

    It 'a refused probe is not reported as a pass' {
        & $script:Inject { param($Stream) throw 'no' } $null
        { Test-TPSensitiveOutputFolder -Path $script:Tmp } | Should -Throw
    }

    It 'the writer itself names the volume format when it refuses, and writes nothing' {
        & $script:Inject { param($Stream) throw 'Attempted to perform an unauthorized operation.' } { param($Path) 'FAT32' }
        $target = Join-Path $script:Tmp 'results.json'
        $msg = $null
        try { Set-TPSensitiveFileContent -Path $target -Content '{}' } catch { $msg = $_.Exception.Message }
        $msg | Should -Match "reports 'FAT32'"
        $msg | Should -Match '-OutputPath'
        Test-Path -LiteralPath $target | Should -BeFalse
        @(Get-ChildItem -LiteralPath $script:Tmp -Force).Count | Should -Be 0 -Because 'the temp file is removed on refusal'
    }

    It 'Get-TPVolumeFormat never throws: a string or nothing for a local folder, "network share" for a UNC path' {
        $f = & $script:Mod { param($p) Get-TPVolumeFormat -Path $p } $script:Tmp
        ($null -eq $f -or $f -is [string]) | Should -BeTrue
        (& $script:Mod { Get-TPVolumeFormat -Path '\\server\share\folder' }) | Should -Be 'network share'
        (& $script:Mod { Get-TPVolumeFormat -Path "$([char]0)bad" }) | Should -BeNullOrEmpty
    }

    Context 'every entry point proves its output folder before its first sign-in' {
        It '<Name>' -ForEach @(
            @{ Name = 'Invoke-TPAssessment.ps1';       SignIn = @('Connect-TPServices', 'Connect-TPExchangeOnly', 'Connect-MgGraph', 'Connect-ExchangeOnline') }
            @{ Name = 'Invoke-TPBatchAssessment.ps1';  SignIn = @('Connect-MgGraph', 'Connect-TPServices') }
            @{ Name = 'Invoke-TPSignInTriage.ps1';     SignIn = @('Connect-TPServices', 'Connect-MgGraph') }
            @{ Name = 'Invoke-TPEmailAssessment.ps1';  SignIn = @('Connect-TPServices', 'Connect-MgGraph') }
            @{ Name = 'Invoke-TPBatchSignInTriage.ps1'; SignIn = @('Connect-MgGraph', 'Connect-TPServices') }
        ) {
            $path = Join-Path $script:Root $Name
            $t = $null; $e = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$t, [ref]$e)
            @($e).Count | Should -Be 0
            $calls = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
            $probe = @($calls | Where-Object { $_.GetCommandName() -eq 'Test-TPSensitiveOutputFolder' })
            $probe.Count | Should -BeGreaterOrEqual 1 -Because "$Name must prove its output folder"
            $first = ($probe | ForEach-Object { $_.Extent.StartLineNumber } | Measure-Object -Minimum).Minimum
            foreach ($s in $SignIn) {
                foreach ($c in @($calls | Where-Object { $_.GetCommandName() -eq $s })) {
                    $c.Extent.StartLineNumber | Should -BeGreaterThan $first -Because "$Name must prove the output folder before $s (line $($c.Extent.StartLineNumber))"
                }
            }
            # The batch runners declare their own -WhatIf switch (no SupportsShouldProcess), so
            # $WhatIfPreference never reflects it: the probe sits after the -WhatIf exit instead.
            (Get-Content -LiteralPath $path -Raw) | Should -Not -Match '\$WhatIfPreference' -Because 'the runners own -WhatIf is not $WhatIfPreference'
            if ($Name -like 'Invoke-TPBatch*') {
                $whatIfExit = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -match '^\$WhatIf$' }, $true))
                $whatIfExit.Count | Should -BeGreaterOrEqual 1
                $first | Should -BeGreaterThan ($whatIfExit | ForEach-Object { $_.Extent.StartLineNumber } | Measure-Object -Minimum).Minimum -Because 'a -WhatIf preview creates and probes nothing'
            }
        }
        It 'the single-tenant entry point skips the probe for -RegisterApp and -WhatIfConnections, which write nothing under -OutputPath' {
            (Get-Content -LiteralPath (Join-Path $script:Root 'Invoke-TPAssessment.ps1') -Raw) | Should -Match '-not \$RegisterApp -and -not \$WhatIfConnections'
        }
    }

    # The probe skip above is safe only because a -WhatIfConnections run stops after
    # connecting. -DistributionListsOnly, -FromResults, -RegisterApp and -Web are
    # dispatched before that stop, so with one of them the switch was ignored and the
    # other mode ran in full: for the first two it wrote tenant data under -OutputPath
    # with the probe skipped (attack surface analysis F301). The entry point now refuses
    # each pair before anything signs in or is written. Driven through the real entry
    # point in a child process with stub Graph and Exchange modules that leave a mark
    # on any sign-in.
    Context '-WhatIfConnections is refused with a mode it cannot stop' {
        BeforeAll {
            $script:RunTmp = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-wic-' + [guid]::NewGuid().ToString('N'))
            $script:Mods = Join-Path $script:RunTmp 'mods'
            $null = [System.IO.Directory]::CreateDirectory($script:Mods)
            $script:Mark = Join-Path $script:RunTmp 'signin-called.txt'
            $exoVersion = [string](& $script:Mod { Get-TPExoModuleFloor }).Min
            $stub = {
                param([string] $Name, [string] $Version, [string] $Guid, [string] $Body)
                $d = Join-Path $script:Mods $Name $Version
                $null = [System.IO.Directory]::CreateDirectory($d)
                Set-Content -LiteralPath (Join-Path $d "$Name.psd1") -Encoding utf8 -Value "@{ RootModule = '$Name.psm1'; ModuleVersion = '$Version'; GUID = '$Guid'; FunctionsToExport = '*'; CmdletsToExport = @(); AliasesToExport = @() }"
                Set-Content -LiteralPath (Join-Path $d "$Name.psm1") -Encoding utf8 -Value $Body
            }
            & $stub 'Microsoft.Graph.Authentication' '2.40.0' 'b1b1b1b1-1111-4222-8333-444444444444' @'
function Connect-MgGraph { [CmdletBinding()] param($Scopes, $ContextScope, [switch] $NoWelcome, $TenantId, $Environment) Add-Content -LiteralPath $env:TP_WIC_SIGNIN_MARK -Value 'Connect-MgGraph' }
function Disconnect-MgGraph { [CmdletBinding()] param() }
function Get-MgContext { $null }
function Invoke-MgGraphRequest { [CmdletBinding()] param($Uri, $Method, $OutputType, $Headers, $Body) @{ value = @() } }
'@
            & $stub 'ExchangeOnlineManagement' $exoVersion 'c1c1c1c1-1111-4222-8333-555555555555' @'
function Connect-ExchangeOnline { [CmdletBinding()] param([switch] $ShowBanner, [switch] $DisableWAM, $Organization, $UserPrincipalName, $DelegatedOrganization, [switch] $SkipLoadingFormatData, [string[]] $CommandName) Add-Content -LiteralPath $env:TP_WIC_SIGNIN_MARK -Value 'Connect-ExchangeOnline' }
function Connect-IPPSSession { Add-Content -LiteralPath $env:TP_WIC_SIGNIN_MARK -Value 'Connect-IPPSSession' }
function Disconnect-ExchangeOnline { [CmdletBinding()] param($Confirm) }
function Get-ConnectionInformation { @() }
'@
            & $stub 'MicrosoftTeams' '5.9.0' 'd1d1d1d1-1111-4222-8333-666666666666' @'
function Connect-MicrosoftTeams { Add-Content -LiteralPath $env:TP_WIC_SIGNIN_MARK -Value 'Connect-MicrosoftTeams' }
function Disconnect-MicrosoftTeams { }
'@
            $script:Prior =Join-Path $script:RunTmp 'prior-results.json'
            Set-Content -LiteralPath $script:Prior -Value '{"Metadata":{},"Findings":[]}' -Encoding utf8
            $script:RunEntry = {
                param([string] $ArgText, [string] $Out)
                $old = $env:PSModulePath; $oldMark = $env:TP_WIC_SIGNIN_MARK
                try {
                    $env:TP_WIC_SIGNIN_MARK = $script:Mark
                    $env:PSModulePath = $script:Mods + [System.IO.Path]::PathSeparator + $env:PSModulePath
                    $cmd = "& '$(Join-Path $script:Root 'Invoke-TPAssessment.ps1')' -NonInteractive -WhatIfConnections $ArgText -OutputPath '$Out'; exit `$LASTEXITCODE"
                    $text = (& pwsh -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String)
                    $code = $LASTEXITCODE
                } finally { $env:PSModulePath = $old; $env:TP_WIC_SIGNIN_MARK = $oldMark }
                [pscustomobject]@{ Output = ($text -replace "\e\[[0-9;]*m", ''); ExitCode = $code }
            }
        }
        AfterAll { Remove-Item -LiteralPath $script:RunTmp -Recurse -Force -ErrorAction SilentlyContinue }
        BeforeEach { Remove-Item -LiteralPath $script:Mark -Force -ErrorAction SilentlyContinue }

        It 'refuses -WhatIfConnections with <Mode> before anything signs in or is written (exit 4)' -ForEach @(
            @{ Mode = '-FromResults'; ArgText = "-FromResults '{prior}'" }
            @{ Mode = '-DistributionListsOnly'; ArgText = '-DistributionListsOnly' }
            @{ Mode = '-RegisterApp'; ArgText = '-RegisterApp -TenantDomain contoso.example' }
            @{ Mode = '-Web'; ArgText = '-Web' }
        ) {
            $out = Join-Path $script:RunTmp ('out-' + $Mode.TrimStart('-'))
            $r = & $script:RunEntry ($ArgText -replace '\{prior\}', $script:Prior) $out
            $r.ExitCode | Should -Be 4 -Because $r.Output
            $r.Output | Should -Match ([regex]::Escape("-WhatIfConnections: $Mode"))
            $r.Output | Should -Match 'Nothing was run'
            Test-Path -LiteralPath $script:Mark | Should -BeFalse -Because 'nothing may sign in'
            @(Get-ChildItem -LiteralPath $out -Recurse -File -Force -ErrorAction SilentlyContinue).Count | Should -Be 0 -Because 'nothing may be written under -OutputPath'
        }

        It 'names every conflicting mode at once' {
            $out = Join-Path $script:RunTmp 'out-both'
            $r = & $script:RunEntry "-FromResults '$($script:Prior)' -Web" $out
            $r.ExitCode | Should -Be 4 -Because $r.Output
            $r.Output | Should -Match '-WhatIfConnections: -FromResults'
            $r.Output | Should -Match '-WhatIfConnections: -Web'
        }

        It 'still runs the connection diagnosis on its own: it signs in, then stops with no results file (the refusal is not the cause)' {
            $out = Join-Path $script:RunTmp 'out-alone'
            $r = & $script:RunEntry '' $out
            $r.ExitCode | Should -Not -Be 4 -Because $r.Output
            $r.Output | Should -Not -Match '-WhatIfConnections:'
            Test-Path -LiteralPath $script:Mark | Should -BeTrue -Because "the diagnosis signs in: $($r.Output)"
            @(Get-ChildItem -LiteralPath $out -Recurse -File -Filter '*-results.json' -ErrorAction SilentlyContinue).Count | Should -Be 0
        }
    }
}
