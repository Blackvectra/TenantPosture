#Requires -Version 7.6
<#
.SYNOPSIS
    TP.ExchangeCommandName.Tests.ps1 — TenantPosture
    Purpose: The read-only Exchange Online session holds exactly the cmdlets the
             collectors run. Get-TPExchangeReadCommand is the list passed to
             Connect-ExchangeOnline -CommandName; these tests derive the set from
             the code and fail when the list misses a cmdlet a collector calls
             (that read would find the cmdlet absent and go unassessed), keeps one
             nothing calls, or holds anything but a Get-* cmdlet. They also pin
             who passes the list: the assessment, the batch runner and the
             distribution-list scan do; the write paths (Apply-TPBaseline.ps1 and
             the generated remediation scripts) do not.
.DESCRIPTION
    Exchange cmdlets are stubbed; nothing connects anywhere. The derivation
    reads the source: every Exchange cmdlet a Collectors/EXO file calls or
    names as a string, and every name any file resolves through
    Get-TPExoCommand for the Exchange Online session. An "Exchange cmdlet" there
    is a Verb-Noun command the repository does not define and a PowerShell with
    only its own modules cannot resolve (worked out in a child pwsh, so stub
    modules loaded by other suites cannot hide one), other than the
    ExchangeOnlineManagement module's own commands, which no session imports.
    Data keys: none. Graph scopes / cmdlets: none.
#>

BeforeAll {
    $script:Root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:List = @(Get-TPExchangeReadCommand)

    $parse = { param($p) [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$null) }

    # Functions the repository defines anywhere it ships code.
    $shipped = @(Get-ChildItem -LiteralPath $script:Root -Recurse -Include '*.ps1', '*.psm1' -File |
        Where-Object { $_.FullName -notmatch '[\\/](Testing|\.git)[\\/]' })
    $defined = @{}
    foreach ($f in $shipped) {
        foreach ($fn in (& $parse $f.FullName).FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $defined[$fn.Name] = $true }
    }

    # Every Verb-Noun name the Collectors/EXO files call or spell as a string,
    # and every literal -Name given to Get-TPExoCommand without a Security &
    # Compliance session, in any shipped file.
    # A string counts only when it starts with an approved PowerShell verb, so
    # names such as the 'Defender-SafeLinks' coverage keys are not cmdlets.
    $verbs = '^(' + ((Get-Verb).Verb -join '|') + ')-[A-Z][A-Za-z]+$'
    $candidates = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $script:Root 'Collectors/EXO') -Filter '*.ps1' -File)) {
        $ast = & $parse $f.FullName
        foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $name = $c.GetCommandName(); if ($name -match '^[A-Za-z]+-[A-Za-z]+$') { $candidates[$name] = $f.Name }
        }
        foreach ($s in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.StringConstantType -ne 'BareWord' }, $true)) {
            if ($s.Value -cmatch $verbs) { $candidates[$s.Value] = $f.Name }
        }
    }
    $script:ExoCommandCalls = @()
    foreach ($f in $shipped) {
        foreach ($c in (& $parse $f.FullName).FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Get-TPExoCommand' }, $true)) {
            $b = [System.Management.Automation.Language.StaticParameterBinder]::BindCommand($c, $true)
            $nameArg = $b.BoundParameters['Name']; $sessionArg = $b.BoundParameters['Session']
            $session = if ($sessionArg) { [string]$sessionArg.ConstantValue } else { 'ExchangeOnline' }
            $script:ExoCommandCalls += [pscustomobject]@{ File = $f.Name; Name = $(if ($nameArg) { $nameArg.ConstantValue } else { $null }); Session = $session; Text = $c.Extent.Text }
            if ($nameArg -and $nameArg.ConstantValue -and $session -eq 'ExchangeOnline') { $candidates[[string]$nameArg.ConstantValue] = $f.Name }
        }
    }

    # What PowerShell resolves with nothing but its own modules: a child process,
    # so a stub Exchange module another suite imported cannot make a cmdlet look built in.
    $names = @($candidates.Keys | Where-Object { -not $defined[$_] })
    $probe = 'param($n) $env:PSModulePath = Join-Path $PSHOME ''Modules''; foreach ($x in $n) { if (Get-Command -Name $x -ErrorAction SilentlyContinue) { $x } }'
    $builtIn = @(& (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -Command "& { $probe } -n @('$($names -join "','")')")
    # ExchangeOnlineManagement's own commands: the module provides them, the session does not.
    $moduleOwn = '^(Connect-ExchangeOnline|Connect-IPPSSession|Disconnect-ExchangeOnline|Get-ConnectionInformation|Get-EXO[A-Za-z]+)$'
    $script:Derived = @($names | Where-Object { $_ -notin $builtIn -and $_ -notmatch $moduleOwn } | Sort-Object -Unique)
    $script:Where = $candidates
}

Describe 'Get-TPExchangeReadCommand is the complete list of Exchange cmdlets the collectors run' {

    It 'the derivation found the collectors (a derivation that finds nothing would pass every check below)' {
        $script:Derived.Count | Should -BeGreaterThan 20
        $script:Derived | Should -Contain 'Get-OrganizationConfig'
        $script:Derived | Should -Contain 'Get-AdminAuditLogConfig' -Because 'Get-TPExoCommand resolutions count too'
    }

    It 'lists every Exchange cmdlet a collector calls or resolves' {
        $missing = @($script:Derived | Where-Object { $_ -notin $script:List })
        $missing | Should -BeNullOrEmpty -Because "a cmdlet missing from the list is not in the read-only session, so the read fails (add to Lib/Get-TPExchangeReadCommand.ps1: $(@($missing | ForEach-Object { "$_ from $($script:Where[$_])" }) -join '; '))"
    }

    It 'lists nothing the collectors no longer run' {
        $stale = @($script:List | Where-Object { $_ -notin $script:Derived })
        $stale | Should -BeNullOrEmpty -Because 'an entry nothing calls is a cmdlet the session imports for no reason'
    }

    It 'holds only Get-* cmdlets, each once, in order' {
        @($script:List | Where-Object { $_ -notmatch '^Get-[A-Za-z]+$' }) | Should -BeNullOrEmpty -Because 'the read-only session must not import a cmdlet that can change the tenant'
        ($script:List | Sort-Object -Unique).Count | Should -Be $script:List.Count
        ($script:List -join ',') | Should -Be (($script:List | Sort-Object) -join ',') -Because 'sorted, so a change reads as one line'
    }

    It 'every Get-TPExoCommand call names its cmdlet literally, so the derivation can see it' {
        # Two exceptions: the Purview collector resolves its Security & Compliance
        # cmdlets from a table (that session is not restricted), and
        # Write-TPExchangeReadGap walks the list itself.
        $dynamic = @($script:ExoCommandCalls | Where-Object { -not $_.Name -and $_.Session -ne 'SecurityCompliance' -and $_.File -ne 'Get-TPExchangeReadCommand.ps1' })
        $dynamic | ForEach-Object { "$($_.File): $($_.Text)" } | Should -BeNullOrEmpty
    }
}

Describe 'Who opens the read-only Exchange session' {

    BeforeAll {
        # Get-Command Connect-IPPSSession inside Connect-TPServices would
        # autoload an installed ExchangeOnlineManagement, whose import replaces
        # these stubs. Off for this block, restored after it.
        $script:AutoLoad = $global:PSModuleAutoLoadingPreference
        $global:PSModuleAutoLoadingPreference = 'None'
        $script:Tenant = '11111111-1111-1111-1111-111111111111'
        function global:Get-MgContext { [pscustomobject]@{ Account = 'admin@corp.example'; TenantId = $script:Tenant; Scopes = @('Directory.Read.All', 'Policy.Read.All', 'User.Read.All', 'Organization.Read.All') } }
        function global:Connect-MgGraph { throw 'Connect-MgGraph should not be called: the stub context is reused.' }
        function global:Get-ConnectionInformation { @($global:TPStubExoSessions) }
        function global:Connect-ExchangeOnline {
            [CmdletBinding()]
            param([switch] $ShowBanner, [switch] $DisableWAM, $UserPrincipalName, $DelegatedOrganization, $Organization, $AppId, $CertificateThumbprint, [string[]] $CommandName)
            $global:TPStubExoBound = @{} + $PSBoundParameters
            $global:TPStubExoSessions = @([pscustomobject]@{ State = 'Connected'; TenantID = $script:Tenant; ConnectionUri = 'https://outlook.office365.com'; UserPrincipalName = 'x' })
        }
        function script:Connect {
            param([switch] $ReadOnly)
            Clear-TPState
            $p = @{ SkipPurview = $true; SkipTeams = $true; SkipSharePoint = $true; UserPrincipalName = 'admin@corp.example' }
            if ($ReadOnly) { $p['ReadOnlyExchange'] = $true }
            Connect-TPServices @p 6>&1 3>$null
        }
    }

    AfterAll {
        $global:PSModuleAutoLoadingPreference = $script:AutoLoad
        foreach ($f in 'Get-MgContext', 'Connect-MgGraph', 'Get-ConnectionInformation', 'Connect-ExchangeOnline', 'Get-OrganizationConfig') {
            Remove-Item -Path "function:global:$f" -ErrorAction SilentlyContinue
        }
        Remove-Variable -Scope Global -Name TPStubExoSessions, TPStubExoBound -ErrorAction SilentlyContinue
    }

    BeforeEach { $global:TPStubExoSessions = @(); $global:TPStubExoBound = $null }

    It 'Connect-TPServices -ReadOnlyExchange passes the list as -CommandName' {
        $out = @(Connect -ReadOnly)
        ($out | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1).EXO | Should -BeTrue
        @($global:TPStubExoBound['CommandName']) | Should -Be $script:List
        ($out | Where-Object { $_ -isnot [hashtable] }) -join "`n" | Should -Match 'Exchange Online connected \(read cmdlets only\)'
    }

    It 'names the listed cmdlets the session did not bring in' {
        function global:Get-OrganizationConfig { }
        $text = @(Connect -ReadOnly | Where-Object { $_ -isnot [hashtable] }) -join "`n"
        $line = @($text -split "`n" | Where-Object { $_ -match 'Not in this Exchange session' })
        $line.Count | Should -Be 1
        $line[0] | Should -Match 'Get-TransportRule'
        $line[0] | Should -Not -Match 'Get-OrganizationConfig' -Because 'a cmdlet the session has is not named'
    }

    It 'without -ReadOnlyExchange the session is the full one the write paths need' {
        $null = Connect
        $global:TPStubExoBound.ContainsKey('CommandName') | Should -BeFalse
    }

    It 'a Connect-ExchangeOnline without -CommandName still connects, with the full session' {
        function global:Connect-ExchangeOnline {
            [CmdletBinding()] param([switch] $ShowBanner, $UserPrincipalName)
            $global:TPStubExoBound = @{} + $PSBoundParameters
            $global:TPStubExoSessions = @([pscustomobject]@{ State = 'Connected'; TenantID = $script:Tenant; ConnectionUri = 'https://outlook.office365.com'; UserPrincipalName = 'x' })
        }
        (Connect -ReadOnly | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1).EXO | Should -BeTrue
        $global:TPStubExoBound.ContainsKey('CommandName') | Should -BeFalse
    }

    It 'the assessment, the batch runner and the distribution-list scan open the read-only session' {
        Get-Content -LiteralPath (Join-Path $script:Root 'Lib/Invoke-TPConnectPhase.ps1') -Raw | Should -Match "\`$connectParams\['ReadOnlyExchange'\] = \`$true"
        Get-Content -LiteralPath (Join-Path $script:Root 'Lib/Connect-TPExchangeOnly.ps1') -Raw | Should -Match "\`$params\['CommandName'\] = Get-TPExchangeReadCommand"
        $batch = Get-Content -LiteralPath (Join-Path $script:Root 'Invoke-TPBatchAssessment.ps1') -Raw
        $batch | Should -Match "\`$batchExoParams\['CommandName'\] = Get-TPExchangeReadCommand"
        $batch | Should -Match 'Connect-ExchangeOnline @batchExoParams'
    }

    It 'the write paths keep the full session' {
        foreach ($f in 'Apply-TPBaseline.ps1', 'Publishers/Publish-TPRemediationScript.ps1') {
            Get-Content -LiteralPath (Join-Path $script:Root $f) -Raw | Should -Not -Match 'ReadOnlyExchange|CommandName' -Because "$f runs Set-* cmdlets"
        }
    }
}
