#Requires -Version 7.6
<#
    TP.Cli.Tests.ps1
    Purpose: The `tp` command (tp.ps1, Cli/): each command starts the right entry script with
             the right arguments, a name that is not one client is never guessed, nothing it
             offers can change a tenant, a client run that saved nothing is not reported as a
             success, and the launcher never replaces another program's tp.
    Data keys: none.  Cmdlets: none (no tenant, no network; every prompt, process and file
             opening goes through a stand-in, except the real child process in one test).
#>

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    foreach ($f in 'Get-TPDataRoot', 'Get-TPObjectField', 'Test-TPDomainName', 'Resolve-TPRunFolder', 'Resolve-TPWebRunPath', 'Get-TPWebRunIndex', 'Resolve-TPReportView', 'Get-TPModuleInstallScope', 'Get-TPModuleHealth', 'Set-TPSensitiveFileAcl', 'Invoke-TPPython') { . (Join-Path $script:Root 'Lib' "$f.ps1") }
    foreach ($f in 'Get-TPCliPlan', 'Install-TPCliLauncher', 'Test-TPCliSetup', 'Invoke-TPCli') { . (Join-Path $script:Root 'Cli' "$f.ps1") }
    $script:Clients = @(
        [pscustomobject]@{ Name = 'Contoso Ltd'; Domain = 'contoso.com'; Active = $true }
        [pscustomobject]@{ Name = 'Contoso Health'; Domain = 'contoso.net'; Active = $true }
        [pscustomobject]@{ Name = 'Fabrikam'; Domain = 'fabrikam.org'; Active = $true }
        [pscustomobject]@{ Name = 'Northwind'; Domain = 'northwind.example'; Active = $false }
    )
    $script:Out = Join-Path $TestDrive 'output'
    $null = New-Item -ItemType Directory -Path $script:Out
    $script:Plan = { param($c, [string[]] $a = @()) Get-TPCliPlan -Command $c -Argument $a -Client $script:Clients -OutputRoot $script:Out }
    # Answers in order, then '' (the end of input).
    $script:NewIo = {
        param([string[]] $Answers = @(), [int] $Exit = 0, [scriptblock] $OnRun = {})
        $log = @{ Text = [System.Collections.Generic.List[string]]::new(); Ran = [System.Collections.Generic.List[object]]::new(); Opened = [System.Collections.Generic.List[string]]::new() }
        $q = [System.Collections.Generic.Queue[string]]::new([string[]]$Answers)
        @{
            Log   = $log
            Ask   = { param($p) $log.Text.Add($p); if ($q.Count) { $q.Dequeue() } else { '' } }.GetNewClosure()
            Write = { param($t, $c) $log.Text.Add([string]$t) }.GetNewClosure()
            Run   = { param($s, $a) $log.Ran.Add([pscustomobject]@{ Script = (Split-Path -Leaf $s); Arguments = $a }); $null = & $OnRun; $Exit }.GetNewClosure()
            Open  = { param($p) $log.Opened.Add($p) }.GetNewClosure()
        }
    }
    $script:SaveRun = {
        param([string] $Domain, [string] $Id)
        $f = New-TPRunFolder -OutputPath $script:Out -BaseName $Id -Domain $Domain
        Set-Content -LiteralPath (Join-Path $f.Internal "$Id-results.json") -Value '{}'
        Set-Content -LiteralPath (Join-Path $f.Client "$Id-assessment.html") -Value '<html></html>'
    }
}

Describe 'What a command runs' {
    It 'tp <Line> runs <Script>' -ForEach @(
        @{ Line = 'assess fabrikam'; C = 'assess'; A = @('fabrikam'); Script = 'Invoke-TPBatchAssessment.ps1'; Expect = '-OnlyClient fabrikam.org' }
        @{ Line = 'assess "Contoso H"'; C = 'assess'; A = @('Contoso H'); Script = 'Invoke-TPBatchAssessment.ps1'; Expect = '-OnlyClient contoso.net' }
        @{ Line = 'assess admin@contoso.com -Quick'; C = 'assess'; A = @('admin@contoso.com', '-Quick'); Script = 'Invoke-TPAssessment.ps1'; Expect = '-UserPrincipalName admin@contoso.com -Quick' }
        @{ Line = 'assess-all -DriftReport'; C = 'assess-all'; A = @('-DriftReport'); Script = 'Invoke-TPBatchAssessment.ps1'; Expect = '-DriftReport' }
        @{ Line = 'investigate a@contoso.com'; C = 'investigate'; A = @('a@contoso.com'); Script = 'Invoke-TPEmailAssessment.ps1'; Expect = '-UserPrincipalName a@contoso.com' }
        @{ Line = 'triage'; C = 'triage'; A = @(); Script = 'Invoke-TPSignInTriage.ps1'; Expect = '' }
        @{ Line = 'fleet'; C = 'fleet'; A = @(); Script = 'New-TPFleetDashboard.ps1'; Expect = '' }
        @{ Line = 'add-clients'; C = 'add-clients'; A = @(); Script = 'Sync-TPClientRegistry.ps1'; Expect = '' }
        @{ Line = 'assess fabrikam prospect -Quick'; C = 'assess'; A = @('fabrikam', 'prospect', '-Quick'); Script = 'Invoke-TPBatchAssessment.ps1'; Expect = '-OnlyClient fabrikam.org -Preset Prospect -Quick' }
        @{ Line = 'assess admin@contoso.com Compliance'; C = 'assess'; A = @('admin@contoso.com', 'Compliance'); Script = 'Invoke-TPAssessment.ps1'; Expect = '-UserPrincipalName admin@contoso.com -Preset Compliance' }
        @{ Line = 'assess-all onboarding'; C = 'assess-all'; A = @('onboarding'); Script = 'Invoke-TPBatchAssessment.ps1'; Expect = '-Preset Onboarding' }
        @{ Line = 'viewer'; C = 'viewer'; A = @(); Script = 'Start-TPViewer.ps1'; Expect = '' }
    ) {
        $p = & $script:Plan $C $A
        $p.Kind | Should -Be 'Run'
        $p.Script | Should -Be $Script
        $p.Arguments -join ' ' | Should -Be $Expect
    }
    It 'every script it can start exists and takes the parameters it is given' {
        foreach ($c in @(@('assess', 'fabrikam', 'prospect'), @('assess', 'a@b.com', 'prospect'), @('assess-all', 'prospect'), @('compare', 'zzz.example'), @('investigate', 'a@b.com'), @('triage'), @('fleet'), @('add-clients'), @('setup'), @('viewer'))) {
            $p = & $script:Plan $c[0] @($c | Select-Object -Skip 1)
            $cmd = Get-Command (Join-Path $script:Root $p.Script) -ErrorAction Stop
            foreach ($a in @($p.Arguments | Where-Object { $_ -match '\A-' })) { $cmd.Parameters.Keys | Should -Contain $a.Substring(1) -Because $p.Script }
        }
    }
    It 'refuses a name that means two clients, no client, or one switched off, and runs nothing' {
        $two = & $script:Plan 'assess' @('contoso')
        $two.Kind | Should -Be 'Error'
        $two.Message | Should -Match 'contoso\.com, contoso\.net'
        (& $script:Plan 'assess' @('nobody')).Message | Should -Match 'No client called'
        (& $script:Plan 'assess' @('northwind')).Message | Should -Match 'switched off'
    }
    It 'refuses a second word that is not a set of reports, and names the sets' {
        foreach ($p in (& $script:Plan 'assess' @('Contoso', 'Health')), (& $script:Plan 'assess-all' @('fabrikam'))) {
            $p.Kind | Should -Be 'Error'
            $p.Message | Should -Match 'Standard, Prospect, Onboarding, Compliance'
        }
    }
    It 'compares in the client''s folder with two runs there, else by name across the output folder' {
        & $script:SaveRun 'cmp.example' 'cmp-20261201-080000'
        (& $script:Plan 'compare' @('cmp.example')).Arguments -join ' ' | Should -Be "-Path $($script:Out) -Tenant cmp"
        & $script:SaveRun 'cmp.example' 'cmp-20261202-080000'
        (& $script:Plan 'compare' @('cmp.example')).Arguments -join ' ' | Should -Be "-Path $(Join-Path $script:Out 'cmp.example')"
    }
}

Describe 'Nothing it offers changes a tenant' {
    It 'refuses <_>' -ForEach '-RegisterApp', '-registerapp', '-Reg', '-RegisterApp:$true', "$([char]0x2013)RegisterApp" {
        $p = & $script:Plan 'assess' @('a@b.com', '-Quick', $_)
        $p.Kind | Should -Be 'Error'
        $p.Message | Should -Match 'changes a tenant'
    }
    It 'names no script that writes to a tenant except to send the operator to it' {
        $code = foreach ($f in @(Get-ChildItem (Join-Path $script:Root 'Cli') -Filter *.ps1) + @(Get-Item (Join-Path $script:Root 'tp.ps1'))) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true).Value
        }
        @($code | Where-Object { $_ -match '\A(Apply-TPBaseline|Register-TPTenant|Grant-TPGraphConsent)' }) | Should -BeNullOrEmpty
        $code | Should -Contain 'Invoke-TPBatchAssessment.ps1'
    }
}

Describe 'Running a plan' {
    BeforeAll {
        $script:Go = { param($p, $io) Invoke-TPCliPlan -Plan $p -Io $io -ScriptDir $script:Root -OutputRoot $script:Out -ClientsFile (Join-Path $TestDrive 'none.json') }
    }
    It 'opens the report the run saved and returns the script''s exit code' {
        $io = & $script:NewIo -Exit 3 -OnRun { & $script:SaveRun 'fabrikam.org' 'fabrikam-20261224-093000' }
        & $script:Go (& $script:Plan 'assess' @('fabrikam')) $io | Should -Be 3
        $io.Log.Opened.Count | Should -Be 1
        $io.Log.Opened[0] | Should -Match 'fabrikam-20261224-093000-assessment\.html\z'
    }
    It 'does not open an old report or report success when the run saved nothing' {
        $io = & $script:NewIo -Exit 0
        & $script:Go (& $script:Plan 'assess' @('fabrikam')) $io | Should -Be 4
        $io.Log.Opened.Count | Should -Be 0
        $io.Log.Text -join ' ' | Should -Match 'No new run was saved'
    }
    It 'tp report opens the latest one, and says so when there is none' {
        & $script:SaveRun 'fabrikam.org' 'fabrikam-20261224-093000'
        $io = & $script:NewIo
        & $script:Go (& $script:Plan 'report' @('fabrikam')) $io | Should -Be 0
        $io.Log.Opened[0] | Should -Match 'fabrikam'
        $io = & $script:NewIo
        & $script:Go (& $script:Plan 'report' @('nobody.example')) $io | Should -Be 2
        $io.Log.Opened.Count | Should -Be 0
    }
    It 'the real runner passes each argument whole and returns the exit code' {
        $probe = Join-Path $TestDrive 'probe script.ps1'
        $seen  = Join-Path $TestDrive 'seen.txt'
        Set-Content -LiteralPath $probe -Value "param([string] `$Name, [switch] `$Flag) Set-Content -LiteralPath '$seen' -Value `"`$Name|`$Flag`"; exit 7"
        & (New-TPCliIo).Run $probe @('-Name', 'a "b"; $(1+1) & c', '-Flag') | Should -Be 7
        Get-Content -LiteralPath $seen | Should -Be 'a "b"; $(1+1) & c|True'
    }
}

Describe 'tp setup' {
    BeforeAll {
        $script:Cf2 = Join-Path $TestDrive 'setup-clients.json'
        Set-Content -LiteralPath $script:Cf2 -Value '{"clients":[{"ClientName":"Fabrikam","TenantDomain":"fabrikam.org","Active":true}]}'
        $script:Mod = { param([string[]] $v, [string] $base = '/m') foreach ($x in $v) { [pscustomobject]@{ Version = [version]$x; ModuleBase = $base } } }
        $script:Good = @{ 'Microsoft.Graph.Authentication' = @(& $script:Mod '2.30.0'); ExchangeOnlineManagement = @(& $script:Mod '3.10.0'); MicrosoftTeams = @(& $script:Mod '6.0.0') }
        $script:Look = {
            param([hashtable] $Change = @{})
            $i = $script:Good.Clone(); foreach ($k in $Change.Keys) { $i[$k] = $Change[$k] }
            Get-TPCliSetupCheck -OutputRoot $script:Out -ClientsFile $script:Cf2 -SkipPython -Health (Get-TPModuleHealth -InstalledOverride $i) -Scope (Get-TPModuleInstallScope -UserModulePathOverride '/m' -IsElevatedOverride $false) -PodeVersion @()
        }
        $script:SetupIo = {
            param([string[]] $Answers, [string[]] $Arguments = @())
            $io = & $script:NewIo -Answers $Answers
            $code = Invoke-TPCliPlan -Plan (& $script:Plan 'setup' $Arguments) -Io $io -ScriptDir $script:Root -OutputRoot $script:Out -ClientsFile $script:Cf2
            @{ Io = $io; Code = $code }
        }
        $script:AllOk = @([pscustomobject]@{ Name = 'x'; Status = 'Ready'; Text = '' }, [pscustomobject]@{ Name = 'y'; Status = 'Note'; Text = '' })
        $script:Missing = @([pscustomobject]@{ Name = 'x'; Status = 'Fix'; Text = 'Not installed.' })
    }
    It 'a computer with every module in range has nothing to fix' {
        @(& $script:Look | Where-Object { $_.Status -in 'Fix', 'Stop' }) | Should -BeNullOrEmpty
    }
    It '<Case> is <Status>' -ForEach @(
        @{ Case = 'a missing Graph module'; Name = 'Microsoft.Graph.Authentication'; Have = @(); Status = 'Fix' }
        @{ Case = 'a Graph module older than the manifest requires'; Name = 'Microsoft.Graph.Authentication'; Have = @('2.9.1'); Status = 'Fix' }
        @{ Case = 'a Graph module only newer than the manifest allows'; Name = 'Microsoft.Graph.Authentication'; Have = @('3.1.0'); Status = 'Stop' }
        @{ Case = 'an Exchange module older than this PowerShell needs'; Name = 'ExchangeOnlineManagement'; Have = @('3.9.2'); Status = 'Fix' }
        @{ Case = 'two Exchange versions side by side'; Name = 'ExchangeOnlineManagement'; Have = @('3.10.0', '3.9.2'); Status = 'Note' }
    ) {
        $v = if ($Have.Count) { @(& $script:Mod $Have) } else { @() }
        (& $script:Look @{ $Name = $v } | Where-Object Name -EQ $Name).Status | Should -Be $Status
    }
    It 'names a module folder in OneDrive and a drive that cannot protect results' {
        $od = & $script:Look @{ MicrosoftTeams = @(& $script:Mod '6.0.0' 'C:\Users\x\OneDrive - Contoso\Documents') }
        ($od | Where-Object Name -EQ 'Module folder').Status | Should -Be 'Note'
        Mock Get-TPVolumeFormat { 'exFAT' }
        (& $script:Look | Where-Object Name -EQ 'Output folder').Status | Should -Be 'Stop'
    }
    It 'an installed copy names its data folder; a cloned one has no such row' {
        @(& $script:Look | Where-Object Name -EQ 'Data folder') | Should -BeNullOrEmpty
        $copy = Join-Path $TestDrive 'Programs' '1.0.0'
        $null = New-Item -ItemType Directory -Path $copy -Force
        Set-Content -LiteralPath (Join-Path $TestDrive 'Programs' (Get-TPInstallMarkerName)) -Value '{}'
        $io = & $script:NewIo
        $null = Invoke-TPCliSetup -Plan (& $script:Plan 'setup' @('-SkipPython')) -Io $io -ScriptDir $copy -OutputRoot $script:Out -ClientsFile $script:Cf2
        ($io.Log.Text -join "`n") | Should -Match ([regex]::Escape((Get-TPDataRoot -ScriptDir $copy)))
    }
    It 'installs nothing without a yes, and says the computer is not ready' {
        Mock Get-TPCliSetupCheck { $script:Missing }
        foreach ($a in 'n', '') {
            $r = & $script:SetupIo @($a)
            $r.Code | Should -Be 4
            $r.Io.Log.Ran.Count | Should -Be 0
        }
    }
    It 'runs the installer on a yes, then looks again and reports what it finds' {
        $script:Calls = 0
        Mock Get-TPCliSetupCheck { $script:Calls++; if ($script:Calls -eq 1) { $script:Missing } else { $script:AllOk } }
        $r = & $script:SetupIo @('y') @('-SkipPython')
        $r.Code | Should -Be 0
        $r.Io.Log.Ran[0].Script | Should -Be 'Install-TPPrerequisites.ps1'
        $r.Io.Log.Ran[0].Arguments | Should -Be '-SkipPython'
    }
    It 'does not report ready when the installer did not fix it' {
        Mock Get-TPCliSetupCheck { $script:Missing }
        (& $script:SetupIo @('y')).Code | Should -Be 4
    }
    It 'does not offer the installer when nothing is missing, unless -Force is typed' {
        Mock Get-TPCliSetupCheck { $script:AllOk }
        $r = & $script:SetupIo @('y')
        $r.Code | Should -Be 0
        $r.Io.Log.Ran.Count | Should -Be 0
        (& $script:SetupIo @('y') @('-Force')).Io.Log.Ran.Count | Should -Be 1
    }
    It 'the check itself calls nothing that installs, writes or connects' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root 'Cli' 'Test-TPCliSetup.ps1'), [ref]$null, [ref]$null)
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
        @($calls | Where-Object { $_ -match '\A(Install|Uninstall|Update|Set|New|Remove|Repair|Out|Add|Connect|Import|Start)-' }) | Should -BeNullOrEmpty
    }
}

Describe 'The menu' {
    BeforeAll {
        $script:Cf = Join-Path $TestDrive 'clients.json'
        Set-Content -LiteralPath $script:Cf -Value '{"clients":[{"ClientName":"Fab\u001b[31mrikam","TenantDomain":"fabrikam.org","Active":true},{"ClientName":"Off","TenantDomain":"off.example","Active":false}]}'
        $script:Menu = { param($io) Show-TPCliMenu -Io $io -ScriptDir $script:Root -OutputRoot $script:Out -ClientsFile $script:Cf }
    }
    It 'assesses the client chosen by number, then quits on Enter' {
        $io = & $script:NewIo -Answers '1', '1' -OnRun { & $script:SaveRun 'fabrikam.org' 'fabrikam-20261225-093000' }
        & $script:Menu $io | Should -Be 0
        $io.Log.Ran.Count | Should -Be 1
        $io.Log.Ran[0].Arguments -join ' ' | Should -Be '-OnlyClient fabrikam.org -Preset Standard'
    }
    It 'asks which reports to write, and runs nothing on q' {
        $io = & $script:NewIo -Answers '1', '1', '2'
        $null = & $script:Menu $io
        $io.Log.Ran[0].Arguments -join ' ' | Should -Be '-OnlyClient fabrikam.org -Preset Prospect'
        $io = & $script:NewIo -Answers '1', '1', 'q'
        $null = & $script:Menu $io
        $io.Log.Ran.Count | Should -Be 0
    }
    It 'offers only clients that are switched on, with no control characters in a name' {
        $io = & $script:NewIo -Answers '1'
        $null = & $script:Menu $io
        $text = $io.Log.Text -join "`n"
        $text | Should -Not -Match 'off\.example'
        $text | Should -Not -Match '\x1b'
        $text | Should -Match 'fabrikam\.org'
    }
    It 'asks before assessing every client, and runs nothing without a yes' {
        $io = & $script:NewIo -Answers '2', '', 'n'
        $null = & $script:Menu $io
        $io.Log.Ran.Count | Should -Be 0
    }
    It 'ends when there is nobody to answer' {
        $io = & $script:NewIo
        & $script:Menu $io | Should -Be 0
    }
}

Describe 'tp update' {
    It 'runs the installer from an installed copy, with a version when one is typed' {
        $copy = Join-Path $TestDrive 'upd' '1.0.0'
        $null = New-Item -ItemType Directory -Path $copy -Force
        $go = {
            param([string[]] $a = @())
            $io = & $script:NewIo
            $code = Invoke-TPCliPlan -Plan (& $script:Plan 'update' $a) -Io $io -ScriptDir $copy -OutputRoot $script:Out -ClientsFile 'none'
            @{ Code = $code; Ran = $io.Log.Ran; Text = $io.Log.Text -join "`n" }
        }
        $r = & $go
        $r.Code | Should -Be 4
        $r.Ran.Count | Should -Be 0
        $r.Text | Should -Match 'git pull'
        Set-Content -LiteralPath (Join-Path $TestDrive 'upd' (Get-TPInstallMarkerName)) -Value '{}'
        $r = & $go @('-Version', '4.15.0')
        $r.Code | Should -Be 0
        $r.Ran[0].Script | Should -Be 'Install-TenantPosture.ps1'
        $r.Ran[0].Arguments | Should -Be @('-Version', '4.15.0')
        (& $script:Plan 'update' @('4.15.0')).Kind | Should -Be 'Error'
    }
}

Describe 'The launcher' {
    It 'installs, is recognized, and is removed' {
        $p = Join-Path $TestDrive 'bin' 'tp'
        $null = Install-TPCliLauncher -ScriptPath (Join-Path $script:Root 'tp.ps1') -LauncherPath $p -NoShortcut
        Test-TPCliLauncherIsOurs -Path $p | Should -BeTrue
        $null = Uninstall-TPCliLauncher -LauncherPath $p -NoShortcut
        Test-Path -LiteralPath $p | Should -BeFalse
    }
    It 'never replaces or removes another program''s tp' {
        $p = Join-Path $TestDrive 'other-tp'
        Set-Content -LiteralPath $p -Value 'someone else'
        { Install-TPCliLauncher -ScriptPath '/x/tp.ps1' -LauncherPath $p -NoShortcut } | Should -Throw '*Another program*'
        $null = Uninstall-TPCliLauncher -LauncherPath $p -NoShortcut
        Get-Content -LiteralPath $p | Should -Be 'someone else'
    }
    It 'quotes the folder name for each shell and sets no execution policy' {
        $w = Get-TPCliLauncherText -ScriptPath 'C:\My 100% Tools\tp.ps1' -Windows $true
        $w | Should -Match ([regex]::Escape('-File "C:\My 100%% Tools\tp.ps1" %*'))
        $w | Should -Not -Match 'ExecutionPolicy'
        Get-TPCliLauncherText -ScriptPath "/o'neil/tp.ps1" -Windows $false | Should -Match ([regex]::Escape("-File '/o'\''neil/tp.ps1' `"`$@`""))
        { Get-TPCliLauncherText -ScriptPath "/a`nb/tp.ps1" -Windows $false } | Should -Throw
    }
    It 'names an installed copy through LOCALAPPDATA, so any user name works, and only there' {
        $la = "C:\Users\J`u{00F6}rg\AppData\Local"
        Get-TPCliLauncherText -ScriptPath "$la\Programs\TenantPosture\1.2.3\tp.ps1" -Windows $true -LocalAppData $la |
            Should -Match ([regex]::Escape('-File "%LOCALAPPDATA%\Programs\TenantPosture\1.2.3\tp.ps1" %*'))
        { Get-TPCliLauncherText -ScriptPath "$la-other\tp.ps1" -Windows $true -LocalAppData $la } | Should -Throw '*plain name*'
    }
    It 'reads nothing after the program ends, so an update can rewrite it while it runs' {
        $lines = (Get-TPCliLauncherText -ScriptPath 'C:\t\tp.ps1' -Windows $true -LocalAppData '' -PwshPath 'C:\Program Files\PowerShell\7\pwsh.exe').TrimEnd() -split "`r`n"
        $lines[-1] | Should -Be '"C:\Program Files\PowerShell\7\pwsh.exe" -NoLogo -NoProfile -File "C:\t\tp.ps1" %* & exit /b'
    }
    It 'names PowerShell by its full path: cmd looks for a bare pwsh in the current folder first (was: ran a planted pwsh.exe)' {
        $la = "C:\Users\J`u{00F6}rg\AppData\Local"
        Get-TPCliLauncherText -ScriptPath 'C:\t\tp.ps1' -Windows $true -LocalAppData $la -PwshPath "$la\Microsoft\WindowsApps\pwsh.exe" |
            Should -Match ([regex]::Escape("`n" + '"%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe" -NoLogo'))
        $default = Get-TPCliLauncherText -ScriptPath 'C:\t\tp.ps1' -Windows $true -LocalAppData ''
        $default | Should -Match ('"' + [regex]::Escape((Get-Command pwsh -CommandType Application | Select-Object -First 1).Source) + '" -NoLogo')
        $default | Should -Not -Match '(?m)^pwsh'
        { Get-TPCliLauncherText -ScriptPath 'C:\t\tp.ps1' -Windows $true -PwshPath 'pwsh.exe' } | Should -Throw '*full path*'
    }
    It 'tp.cmd passes on the exit code' {
        if (-not $IsWindows) { Set-ItResult -Skipped -Because 'tp.cmd is for Windows'; return }
        $s = Join-Path $TestDrive 'code.ps1'; Set-Content -LiteralPath $s -Value 'exit 4'
        $c = Join-Path $TestDrive 'code.cmd'; Set-Content -LiteralPath $c -Value (Get-TPCliLauncherText -ScriptPath $s -Windows $true) -NoNewline
        & $c; $LASTEXITCODE | Should -Be 4
    }
    It 'the installed command runs from another folder' {
        if ($IsWindows) { Set-ItResult -Skipped -Because 'the shell launcher is for Linux and macOS'; return }
        $p = Join-Path $TestDrive 'bin2' 'tp'
        $null = Install-TPCliLauncher -ScriptPath (Join-Path $script:Root 'tp.ps1') -LauncherPath $p -NoShortcut
        Push-Location $TestDrive
        try { $out = (& $p help 2>&1 | Out-String); $LASTEXITCODE | Should -Be 0 } finally { Pop-Location }
        $out | Should -Match 'tp assess <client'
    }
}
