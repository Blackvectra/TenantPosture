#Requires -Version 7.6
<#
.SYNOPSIS
    TP.EntryPointForwarding.Tests.ps1 — TenantPosture
    Purpose: Invoke-TPAssessment.ps1 -Web, -RegisterApp and -DistributionListsOnly
             forward to their own entry scripts (Start-TPWebViewer.ps1,
             Register-TPAssessmentApp.ps1, Start-TPDistributionListScan.ps1). These
             tests run the switch and the script side by side and require the same
             exit code and the same message, and pin the refusals that stay with the
             switch (-ManagedIdentity, a control selection).
.DESCRIPTION
    Every run here stops before the module loads (a profile that does not exist,
    a clients file that is not there, a refused combination), so no test needs the
    Graph or Exchange module, a tenant or a network. Each run gets its own temp
    output folder, so nothing is created under the repository.
    Data keys: none. Graph scopes / cmdlets: none.
#>

BeforeAll {
    $script:Root  = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    $script:Pwsh  = (Get-Process -Id $PID).Path
    $script:Entry = Join-Path $script:Root 'Invoke-TPAssessment.ps1'
    $script:Tmp   = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-fwd-" + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $script:Tmp -Force

    # Runs a script in a child pwsh and returns its exit code and output.
    function script:Invoke-TPChild {
        param([string] $Script, [string[]] $Arguments)
        $out = & $script:Pwsh -NoProfile -NonInteractive -File (Join-Path $script:Root $Script) @Arguments 2>&1 | Out-String
        [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $out }
    }
}

AfterAll { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'The separate workflows forward to their own entry scripts' {

    Context 'the switch and the script give the same result' {

        It '-<Switch> and <Script> both refuse a profile that does not exist with exit 4, before the full run starts' -ForEach @(
            @{ Switch = 'Web';                   Script = 'Start-TPWebViewer.ps1';            Out = $true  }
            @{ Switch = 'RegisterApp';           Script = 'Register-TPAssessmentApp.ps1';     Out = $false }
            @{ Switch = 'DistributionListsOnly'; Script = 'Start-TPDistributionListScan.ps1'; Out = $true  }
        ) {
            $args1 = @("-$Switch", '-Profile', 'nosuch')
            $args2 = @('-Profile', 'nosuch')
            if ($Out) {
                $args1 += @('-OutputPath', (Join-Path $script:Tmp "a-$Switch"))
                $args2 += @('-OutputPath', (Join-Path $script:Tmp "b-$Switch"))
            }
            $viaSwitch = Invoke-TPChild -Script 'Invoke-TPAssessment.ps1' -Arguments $args1
            $direct    = Invoke-TPChild -Script $Script -Arguments $args2
            $viaSwitch.ExitCode | Should -Be 4
            $direct.ExitCode    | Should -Be 4
            $viaSwitch.Output | Should -Match "Profile 'nosuch'"
            $direct.Output    | Should -Match "Profile 'nosuch'"
            $viaSwitch.Output | Should -Not -Match 'Read-Only M365 Security Assessment' -Because 'the switch forwards before the full run prints its banner'
            $viaSwitch.Output | Should -Not -Match 'Loading TenantPosture module'
        }

        It '-DistributionListsOnly and Start-TPDistributionListScan.ps1 both refuse a named clients file that is not there with exit 4' {
            $missing = Join-Path $script:Tmp 'no-such-clients.json'
            $viaSwitch = Invoke-TPChild -Script 'Invoke-TPAssessment.ps1' -Arguments @('-DistributionListsOnly', '-TenantDomain', 'one.example', '-ClientsFile', $missing, '-OutputPath', (Join-Path $script:Tmp 'dl-a'))
            $direct    = Invoke-TPChild -Script 'Start-TPDistributionListScan.ps1' -Arguments @('-TenantDomain', 'one.example', '-ClientsFile', $missing, '-OutputPath', (Join-Path $script:Tmp 'dl-b'))
            $viaSwitch.ExitCode | Should -Be 4
            $direct.ExitCode    | Should -Be 4
            $viaSwitch.Output | Should -Match 'Nothing was run'
            $direct.Output    | Should -Match 'Nothing was run'
            $viaSwitch.Output | Should -Not -Match 'Loading TenantPosture module' -Because 'the clients file is checked before anything loads'
        }

        It 'the new scripts refuse a -TenantDomain that is not a domain name with exit 4 (the switch refuses it when binding)' -ForEach @(
            @{ Script = 'Register-TPAssessmentApp.ps1';     Out = $false }
            @{ Script = 'Start-TPDistributionListScan.ps1'; Out = $true  }
        ) {
            $a = @('-TenantDomain', 'not a domain')
            if ($Out) { $a += @('-OutputPath', (Join-Path $script:Tmp "td-$Script")) }
            $r = Invoke-TPChild -Script $Script -Arguments $a
            $r.ExitCode | Should -Be 4
            $r.Output | Should -Match 'is not a domain name'
        }
    }

    Context 'the refusals that stay with the switch' {

        It '-<Switch> with -ManagedIdentity exits 4 before anything loads' -ForEach @(
            @{ Switch = 'Web' }, @{ Switch = 'RegisterApp' }, @{ Switch = 'DistributionListsOnly' }
        ) {
            $r = Invoke-TPChild -Script 'Invoke-TPAssessment.ps1' -Arguments @("-$Switch", '-ManagedIdentity', '-OrganizationDomain', 'contoso.onmicrosoft.com')
            $r.ExitCode | Should -Be 4
            $r.Output | Should -Match "-ManagedIdentity: -$Switch"
            $r.Output | Should -Match 'Nothing was run'
            $r.Output | Should -Not -Match 'Loading TenantPosture module'
        }

        It '-<Switch> with -ControlId exits 4 before anything loads' -ForEach @(
            @{ Switch = 'Web' }, @{ Switch = 'RegisterApp' }, @{ Switch = 'DistributionListsOnly' }
        ) {
            $r = Invoke-TPChild -Script 'Invoke-TPAssessment.ps1' -Arguments @("-$Switch", '-ControlId', 'AAD-1.1')
            $r.ExitCode | Should -Be 4
            $r.Output | Should -Match "-ControlId / -ExcludeControlId: -$Switch"
            $r.Output | Should -Not -Match 'Loading TenantPosture module'
        }
    }

    Context 'the forwarding table' {

        BeforeAll {
            $script:EntryAst = [System.Management.Automation.Language.Parser]::ParseFile($script:Entry, [ref]$null, [ref]$null)
            $script:EntryParams = @($script:EntryAst.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
            # Each forwarding entry: the target script and the map from the switch's parameters to the script's.
            $script:Forwards = @(
                $script:EntryAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] -and
                    @($n.KeyValuePairs | Where-Object { $_.Item1.Extent.Text -eq 'Script' }).Count -eq 1 -and
                    @($n.KeyValuePairs | Where-Object { $_.Item1.Extent.Text -eq 'Map' }).Count -eq 1 }, $true) |
                ForEach-Object {
                    $h = $_
                    $scriptName = (@($h.KeyValuePairs | Where-Object { $_.Item1.Extent.Text -eq 'Script' })[0].Item2.Extent.Text).Trim("'")
                    $mapAst = @($h.KeyValuePairs | Where-Object { $_.Item1.Extent.Text -eq 'Map' })[0].Item2.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)
                    [pscustomobject]@{
                        Script = $scriptName
                        Pairs  = @($mapAst.KeyValuePairs | ForEach-Object { [pscustomobject]@{ From = $_.Item1.Extent.Text; To = ($_.Item2.Extent.Text).Trim("'") } })
                    }
                })
        }

        It 'has one entry per separate workflow' {
            @($script:Forwards.Script | Sort-Object) | Should -Be @('Register-TPAssessmentApp.ps1', 'Start-TPDistributionListScan.ps1', 'Start-TPWebViewer.ps1')
        }

        It 'maps only parameters that exist on both sides' {
            foreach ($f in $script:Forwards) {
                $target = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root $f.Script), [ref]$null, [ref]$null)
                $targetParams = @($target.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
                foreach ($p in $f.Pairs) {
                    $script:EntryParams | Should -Contain $p.From -Because "Invoke-TPAssessment.ps1 must declare -$($p.From) to forward it"
                    $targetParams | Should -Contain $p.To -Because "$($f.Script) must accept -$($p.To)"
                }
            }
        }

        It 'forwards before the full run loads the module or prints its banner' {
            $src = Get-Content -LiteralPath $script:Entry -Raw
            $exit = $src.IndexOf('exit $LASTEXITCODE')
            $exit | Should -BeGreaterThan 0
            $exit | Should -BeLessThan $src.IndexOf('Import-TPEntryModule -ScriptDir')
            $exit | Should -BeLessThan $src.IndexOf('Read-Only M365 Security Assessment')
        }

        It 'the full run no longer carries the forwarded workflows' {
            $src = Get-Content -LiteralPath $script:Entry -Raw
            $src | Should -Not -Match 'Start-TPWebServer\s+-Port'
            $src | Should -Not -Match 'Register-TPTenantApp @regParams'
            $src | Should -Not -Match 'Invoke-TPDistributionListScan @dlParams'
            $src | Should -Not -Match "Connect-MgGraph -Scopes 'Application\.ReadWrite\.All'" -Because 'the write-scope sign-in belongs to onboarding alone'
        }
    }
}
