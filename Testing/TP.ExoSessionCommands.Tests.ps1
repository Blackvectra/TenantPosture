#Requires -Version 7.0
#
# TP.ExoSessionCommands.Tests.ps1
# TenantPosture
#
# Every Exchange Online and Security & Compliance connection TenantPosture opens loads
# only the read cmdlets in Get-TPExoSessionCommand (-CommandName). A cmdlet a collector
# calls but the list lacks is simply not there at run time, and its section fails, so
# this suite derives the set of Exchange cmdlets the code calls and holds the list to it:
#
#   * direct command calls (CommandAst);
#   * Get-TPExoCommand -Name '<literal>' with its -Session, which must be a literal: a
#     name built at run time cannot be checked against the list;
#   * cmdlet names passed as plain strings (the Purview collector's $scc helper takes
#     the cmdlet name as an argument, and `Get-Command Get-X` probes do the same).
#
# A Verb-Noun name the code uses that is not defined in the repository, not a built-in,
# and not on the explicit list of other modules' commands below is treated as an
# Exchange cmdlet and must be in one of the two lists. A new non-Exchange external
# command therefore fails here until someone classifies it, which is the point: nothing
# is assumed to be "not Exchange".
#
# Apply/ and Apply-TPBaseline.ps1 are out of scope: they write, and they need a full
# session the operator opens. Their own gate is pinned at the end.

Describe 'The Exchange session command lists match the cmdlets the code calls' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPExoSessionCommand.ps1')
        $script:Exo = @(Get-TPExoSessionCommand -Session ExchangeOnline)
        $script:Scc = @(Get-TPExoSessionCommand -Session SecurityCompliance)

        # Commands of other modules or platforms that the scanned code uses. Each needs a
        # reason; anything not here, not built in and not defined in the repository is
        # judged an Exchange cmdlet.
        $script:NotExchange = @(
            # ExchangeOnlineManagement's own commands: part of the module, not of a session.
            'Connect-ExchangeOnline', 'Connect-IPPSSession', 'Disconnect-ExchangeOnline', 'Get-ConnectionInformation'
            # Microsoft Teams module.
            'Connect-MicrosoftTeams', 'Disconnect-MicrosoftTeams'
            # Windows-only or platform cmdlets (absent from PowerShell on Linux).
            'Get-Acl', 'Set-Acl', 'Get-AuthenticodeSignature', 'Set-AuthenticodeSignature', 'New-SelfSignedCertificate', 'Resolve-DnsName', 'Get-CimInstance', 'Get-WinEvent'
            # Azure Automation runbook sandbox.
            'Get-AutomationVariable'
            # Microsoft.PowerShell.SecretManagement: the AI commentary reads the operator's API key from a vault.
            'Get-Secret'
            # A repository function, defined in tools/Test-TPNoClientData.ps1 (a folder this scan
            # skips): the code review's source guard (AI/Get-TPCodeReviewSource.ps1) calls it for
            # the client-data path rule, which lives in that one place.
            'Get-TPNcdForbiddenPathReason'
        )
        # '-Team' is the Microsoft Teams module (Get-Team, Get-TeamUser, Get-TeamsApp), but
        # Get-TeamsProtectionPolicy and Get-TeamsProtectionPolicyRule are Exchange Online
        # cmdlets (Defender for Office 365, DEF-6.4). A bare '-Team' prefix once hid them,
        # so they were left off the session list and DEF-6.4 was never collected.
        $otherModulePattern = '-(Mg|Cs[A-Z]|Team(?!sProtectionPolicy)|SPO|PnP|Az[A-Z]|Pode|Entra|EXO[A-Z])'
        $verbNoun = '^(Get|Set|New|Remove|Enable|Disable|Search|Export|Start|Add|Update|Test|Connect|Disconnect|Invoke)-[A-Za-z][A-Za-z0-9]+$'
        # Strings are read only for the read verbs a session list can hold, case-sensitively,
        # so exception labels ('Connect-EXO') and prose fragments are not taken for cmdlets.
        $readName = '^(Get|Search|Export)-[A-Z][A-Za-z0-9]+$'

        # Top-level folders only: Collectors/Device is in scope, the endpoint script Device/ is not.
        $skip = '^[\\/](Testing|tools|\.claude|CLAUDE-SECURITY-[^\\/]+|Device|Build|Apply|\.git|attack-surface-regression)[\\/]'
        $files = @(Get-ChildItem -LiteralPath $script:RepoRoot -Recurse -Filter '*.ps1' -File | Where-Object {
            $rel = $_.FullName.Substring($script:RepoRoot.Length)
            $rel -notmatch $skip -and $_.Name -ne 'Apply-TPBaseline.ps1' })
        $script:FileCount = $files.Count

        $defined = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $script:Asts = @{}
        foreach ($f in $files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $script:Asts[$f.FullName.Substring($script:RepoRoot.Length + 1)] = $ast
            foreach ($fd in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { [void]$defined.Add(($fd.Name -replace '^(script|global|local|private):', '')) }
        }

        # The one Get-TPExoCommand call allowed a computed name: the Purview collector's $scc
        # helper, whose callers pass the cmdlet as a literal and are pinned to Security &
        # Compliance here.
        $script:SccHelperFile = 'Collectors' + [System.IO.Path]::DirectorySeparatorChar + 'Purview' + [System.IO.Path]::DirectorySeparatorChar + 'Invoke-TPCollectPurview.ps1'
        $script:SccHelperCall = 'Get-TPExoCommand -Name $Cmdlet -Session SecurityCompliance'
        $script:Used = @{}            # name -> list of places
        $script:Pinned = @()          # Get-TPExoCommand calls: Name, Session, Where
        $script:NonLiteral = @()      # Get-TPExoCommand calls whose -Name is not a literal
        $add = { param($n, $where) if (-not $script:Used.ContainsKey($n)) { $script:Used[$n] = [System.Collections.Generic.List[string]]::new() }; $script:Used[$n].Add($where) }
        foreach ($rel in $script:Asts.Keys) {
            $ast = $script:Asts[$rel]
            foreach ($c in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $where = "${rel}:$($c.Extent.StartLineNumber)"
                $n = $c.GetCommandName()
                if ($n -eq 'Get-TPExoCommand') {
                    $e = $c.CommandElements; $name = $null; $nameSeen = $false; $sess = 'ExchangeOnline'
                    for ($i = 1; $i -lt $e.Count; $i++) {
                        if ($e[$i] -is [System.Management.Automation.Language.CommandParameterAst]) {
                            $v = if ($i + 1 -lt $e.Count) { $e[$i + 1] } else { $null }
                            if ($e[$i].ParameterName -eq 'Name') {
                                $nameSeen = $true
                                if ($v -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $name = $v.Value }
                            }
                            if ($e[$i].ParameterName -eq 'Session' -and $v -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $sess = $v.Value }
                            $i++
                        } elseif (-not $nameSeen) {
                            $nameSeen = $true
                            if ($e[$i] -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $name = $e[$i].Value }
                        }
                    }
                    if ($name) { $script:Pinned += [pscustomobject]@{ Name = $name; Session = $sess; Where = $where } }
                    elseif ($c.Extent.Text -eq $script:SccHelperCall -and $rel -eq $script:SccHelperFile) { }   # its callers are checked below
                    else { $script:NonLiteral += "${where}: $($c.Extent.Text)" }
                }
                if ($n -and $n -match $verbNoun) { & $add $n $where }
                # The Purview collector's helper: & $scc '<Section>' '<Cmdlet>' { ... }.
                if (-not $n -and $rel -eq $script:SccHelperFile -and $c.InvocationOperator -eq 'Ampersand' -and
                    $c.CommandElements[0].Extent.Text -eq '$scc') {
                    $arg = $c.CommandElements[2]
                    if ($arg -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                        $script:Pinned += [pscustomobject]@{ Name = $arg.Value; Session = 'SecurityCompliance'; Where = $where }
                    } else { $script:NonLiteral += "${where}: $($c.Extent.Text)" }
                }
            }
            # Cmdlet names passed as strings: whole-string constants only, so prose is not read.
            foreach ($s in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true)) {
                if ($s.Value -cmatch $readName) { & $add $s.Value "${rel}:$($s.Extent.StartLineNumber)" }
            }
        }

        # Built-ins come from a clean child process: in a shared test run, other suites define
        # global stubs of Exchange cmdlets (Get-SafeLinksRule, ...), and reading this process's
        # commands would count them as built-ins and hide them from the scan.
        $builtin = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $pwsh = (Get-Process -Id $PID).Path
        foreach ($n in @(& $pwsh -NoProfile -NonInteractive -Command 'Get-Command -CommandType Cmdlet, Function -ListImported -ErrorAction SilentlyContinue | ForEach-Object Name; Get-Command -CommandType Cmdlet -ErrorAction SilentlyContinue | ForEach-Object Name')) {
            if ($n) { [void]$builtin.Add([string]$n) }
        }
        $builtin.Count | Should -BeGreaterThan 100 -Because 'the clean process must list the built-in cmdlets'
        $notEx = [System.Collections.Generic.HashSet[string]]::new([string[]]$script:NotExchange, [StringComparer]::OrdinalIgnoreCase)
        $script:ExchangeCalled = @($script:Used.Keys | Where-Object {
            -not $defined.Contains($_) -and -not $builtin.Contains($_) -and -not $notEx.Contains($_) -and $_ -notmatch $otherModulePattern
        } | Sort-Object -Unique)
    }

    It 'scans the code it should (sanity)' {
        $script:FileCount | Should -BeGreaterThan 100
        $script:ExchangeCalled | Should -Contain 'Get-OrganizationConfig'
        # Reached only through the $scc helper as a string: proves strings are read.
        $script:ExchangeCalled | Should -Contain 'Get-SupervisoryReviewRule'
        @($script:Pinned | Where-Object { $_.Name -eq 'Get-SupervisoryReviewRule' -and $_.Session -eq 'SecurityCompliance' }).Count | Should -BeGreaterThan 0
    }

    It 'every Get-TPExoCommand call names its cmdlet as a literal string' {
        $script:NonLiteral | Should -BeNullOrEmpty -Because 'a cmdlet name built at run time cannot be checked against Get-TPExoSessionCommand'
    }

    It 'every Exchange or Purview cmdlet the code calls is in a session list' {
        $union = @($script:Exo) + @($script:Scc)
        $missing = @($script:ExchangeCalled | Where-Object { $_ -notin $union } | ForEach-Object { "$_ ($(@($script:Used[$_])[0]))" })
        $missing | Should -BeNullOrEmpty -Because 'a cmdlet not in -CommandName is not loaded, and its section fails; add it to Get-TPExoSessionCommand under its session, or to the NotExchange list here with a reason'
    }

    It 'a cmdlet pinned to a session is in that session''s list' {
        $wrong = @($script:Pinned | Where-Object {
            ($_.Session -eq 'SecurityCompliance' -and $_.Name -notin $script:Scc) -or
            ($_.Session -eq 'ExchangeOnline' -and $_.Name -notin $script:Exo) } | ForEach-Object { "$($_.Name) [$($_.Session)] $($_.Where)" })
        $wrong | Should -BeNullOrEmpty
    }

    It 'every listed cmdlet is still called somewhere' {
        $stale = @((@($script:Exo) + @($script:Scc)) | Where-Object { $_ -notin $script:ExchangeCalled })
        $stale | Should -BeNullOrEmpty -Because 'a listed cmdlet nothing calls only widens the session'
    }

    It 'the lists hold read cmdlets only, once each, and no cmdlet in both sessions' {
        @(@($script:Exo) + @($script:Scc) | Where-Object { $_ -notlike 'Get-*' }) | Should -BeNullOrEmpty
        @($script:Exo | Group-Object | Where-Object Count -gt 1) | Should -BeNullOrEmpty
        @($script:Scc | Group-Object | Where-Object Count -gt 1) | Should -BeNullOrEmpty
        # Loading a name into both sessions brings back the shadowing Get-TPExoCommand works around.
        @($script:Exo | Where-Object { $_ -in $script:Scc }) | Should -BeNullOrEmpty
    }

    It 'every Connect-ExchangeOnline and Connect-IPPSSession call loads its session''s list' {
        $bad = @()
        foreach ($rel in $script:Asts.Keys) {
            $ast = $script:Asts[$rel]
            foreach ($c in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -in 'Connect-ExchangeOnline', 'Connect-IPPSSession' }, $true)) {
                $want = if ($c.GetCommandName() -eq 'Connect-IPPSSession') { 'SecurityCompliance' } else { 'ExchangeOnline' }
                $needle = "Get-TPExoSessionCommand -Session $want"
                $direct = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'CommandName' })
                $ok = $false
                if ($direct.Count -gt 0) {
                    $ok = $c.Extent.Text.Contains($needle)
                } else {
                    $splat = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.VariableExpressionAst] -and $_.Splatted })
                    if ($splat.Count -eq 1) {
                        $var = [regex]::Escape($splat[0].VariablePath.UserPath)
                        # The splatted table gets CommandName from the list in the same function.
                        $scope = $c.Parent
                        while ($scope -and $scope -isnot [System.Management.Automation.Language.FunctionDefinitionAst] -and $scope -isnot [System.Management.Automation.Language.ScriptBlockAst]) { $scope = $scope.Parent }
                        $text = $scope.Extent.Text
                        $ok = ($text -match "\`$$var\['CommandName'\]\s*=\s*Get-TPExoSessionCommand -Session $want") -or
                              ($text -match "\`$$var\s*=\s*@\{[^}]*CommandName\s*=\s*\(Get-TPExoSessionCommand -Session $want\)")
                    }
                }
                if (-not $ok) { $bad += "${rel}:$($c.Extent.StartLineNumber) $($c.GetCommandName()) does not load Get-TPExoSessionCommand -Session $want" }
            }
        }
        $bad | Should -BeNullOrEmpty
    }
}

Describe 'Get-TPExoSessionMissingCommand names what a reused session lacks' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        # A narrow Exchange session: two of the listed cmdlets only.
        New-Module -Name 'tmpEXO_narrow.abc' -ScriptBlock {
            function Get-OrganizationConfig { }
            function Get-Mailbox { }
            Export-ModuleMember -Function *
        } | Import-Module -Global -Force
        function Set-Connections([object[]]$Conns) {
            & $script:Mod { param($c) $script:FakeConns = $c
                Set-Item -Path 'function:script:Get-ConnectionInformation' -Value { @($script:FakeConns) } } $Conns
        }
    }
    AfterAll {
        Remove-Module 'tmpEXO_narrow.abc' -Force -ErrorAction SilentlyContinue
        & $script:Mod { Remove-Item -Path 'function:script:Get-ConnectionInformation' -ErrorAction SilentlyContinue }
    }

    It 'lists every listed cmdlet the session does not export' {
        Set-Connections @([pscustomobject]@{ State = 'Connected'; IsEopSession = $false; ModuleName = '/tmp/tmpEXO_narrow.abc' })
        $missing = @(& $script:Mod { Get-TPExoSessionMissingCommand -Session ExchangeOnline })
        $all = @(& $script:Mod { Get-TPExoSessionCommand -Session ExchangeOnline })
        $missing.Count | Should -Be ($all.Count - 2)
        $missing | Should -Not -Contain 'Get-OrganizationConfig'
        $missing | Should -Contain 'Get-TransportConfig'
    }

    It 'returns $null, not an empty list, when the session''s module cannot be found' {
        Set-Connections @([pscustomobject]@{ State = 'Connected'; IsEopSession = $false; ModuleName = '/tmp/tmpEXO_gone' })
        $r = & $script:Mod { Get-TPExoSessionMissingCommand -Session ExchangeOnline }
        $null -eq $r | Should -BeTrue -Because 'an unread session is unknown, never "nothing missing"'
    }

    It 'does not read the Exchange session as the Security & Compliance one' {
        Set-Connections @([pscustomobject]@{ State = 'Connected'; IsEopSession = $false; ModuleName = '/tmp/tmpEXO_narrow.abc' })
        $r = & $script:Mod { Get-TPExoSessionMissingCommand -Session SecurityCompliance }
        $null -eq $r | Should -BeTrue
    }
}

# Exchange loads only the cmdlets the signed-in account's roles grant (Learn, "Connect
# to Exchange Online PowerShell"), so a session this run OPENED can lack listed cmdlets
# too. Only a reused session used to be checked: an account with too narrow a role gave
# one "not recognized" failure per section and no record of the common cause.
Describe 'Register-TPExoSessionGap records once why a session lacks cmdlets, opened or reused' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        New-Module -Name 'tmpEXO_gap.abc' -ScriptBlock {
            function Get-OrganizationConfig { }
            function Get-Mailbox { }
            Export-ModuleMember -Function *
        } | Import-Module -Global -Force
        function Set-Connections([object[]]$Conns) {
            & $script:Mod { param($c) $script:FakeConns = $c
                Set-Item -Path 'function:script:Get-ConnectionInformation' -Value { @($script:FakeConns) } } $Conns
        }
        $script:Narrow = [pscustomobject]@{ State = 'Connected'; IsEopSession = $false; ModuleName = '/tmp/tmpEXO_gap.abc' }
    }
    BeforeEach { Clear-TPState }
    AfterAll {
        Clear-TPState
        Remove-Module 'tmpEXO_gap.abc' -Force -ErrorAction SilentlyContinue
        & $script:Mod { Remove-Item -Path 'function:script:Get-ConnectionInformation' -ErrorAction SilentlyContinue }
    }

    It 'a session this run opened: one Connect-EXO exception naming every missing cmdlet and the role cause' {
        Set-Connections @($script:Narrow)
        $text = & $script:Mod { Register-TPExoSessionGap -Session ExchangeOnline -Origin Opened }
        $all = @(& $script:Mod { Get-TPExoSessionCommand -Session ExchangeOnline })
        $text | Should -Match "^The Exchange Online session this run opened lacks $($all.Count - 2) cmdlet\(s\) this assessment uses: "
        $text | Should -Match 'Get-TransportConfig'
        $text | Should -Not -Match 'Get-OrganizationConfig'
        $text | Should -Match "account's roles grant"
        $text | Should -Not -Match 'Disconnect-ExchangeOnline' -Because 'reconnecting does not add a cmdlet the role leaves out'
        $x = @(Get-TPExceptions | Where-Object { $_.Source -eq 'Connect-EXO' })
        $x.Count | Should -Be 1
        $x[0].Message | Should -Be $text
    }
    It 'a reused session: names both causes, the narrower -CommandName first' {
        Set-Connections @($script:Narrow)
        $text = & $script:Mod { Register-TPExoSessionGap -Session ExchangeOnline -Origin Reused }
        $text | Should -Match '^The reused Exchange Online session lacks '
        $text | Should -Match 'Disconnect-ExchangeOnline'
        $text | Should -Match "account's roles do not grant them"
        @(Get-TPExceptions | Where-Object { $_.Source -eq 'Connect-EXO' }).Count | Should -Be 1
    }
    It 'a session that exports every listed cmdlet records nothing' {
        $all = @(& $script:Mod { Get-TPExoSessionCommand -Session ExchangeOnline })
        # Each listed cmdlet defined by name through the function: drive, so no
        # code is built from text ([scriptblock]::Create, InjectionHunter).
        New-Module -Name 'tmpEXO_full.abc' -ArgumentList (, $all) -ScriptBlock {
            param([string[]] $Names)
            foreach ($n in $Names) { Set-Item -Path "function:script:$n" -Value { } }
            Export-ModuleMember -Function *
        } | Import-Module -Global -Force
        try {
            Set-Connections @([pscustomobject]@{ State = 'Connected'; IsEopSession = $false; ModuleName = '/tmp/tmpEXO_full.abc' })
            $text = & $script:Mod { Register-TPExoSessionGap -Session ExchangeOnline -Origin Opened }
            $null -eq $text | Should -BeTrue
            @(Get-TPExceptions).Count | Should -Be 0
        } finally { Remove-Module 'tmpEXO_full.abc' -Force -ErrorAction SilentlyContinue }
    }
    It 'a session whose cmdlets cannot be read records nothing: unknown is not a gap' {
        Set-Connections @([pscustomobject]@{ State = 'Connected'; IsEopSession = $false; ModuleName = '/tmp/tmpEXO_gone' })
        $text = & $script:Mod { Register-TPExoSessionGap -Session ExchangeOnline -Origin Opened }
        $null -eq $text | Should -BeTrue
        @(Get-TPExceptions).Count | Should -Be 0
    }
    It 'every Exchange Online connect in the module checks the session it opened, and every reuse checks the session it reused' {
        foreach ($f in @('Lib/Connect-TPServices.ps1', 'Lib/Connect-TPExchangeOnly.ps1')) {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot $f) -Raw
            $connects = ([regex]::Matches($src, 'Connect-ExchangeOnline\s+@')).Count
            $connects | Should -BeGreaterThan 0 -Because "$f opens an Exchange Online session"
            ([regex]::Matches($src, 'Register-TPExoSessionGap -Session ExchangeOnline -Origin Opened')).Count | Should -Be $connects -Because "each connect in $f is checked"
            ([regex]::Matches($src, 'Register-TPExoSessionGap -Session ExchangeOnline -Origin Reused')).Count | Should -Be 1 -Because "$f reuses a session in one place"
        }
    }
    It 'the text is written in one place (one definition)' {
        $hits = @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'Lib') -Filter '*.ps1' |
            Where-Object { (Get-Content -LiteralPath $_.FullName -Raw) -match 'lacks \$\([^)]*Count\) cmdlet\(s\)' } | ForEach-Object Name)
        $hits | Should -Be @('Get-TPExoSessionCommand.ps1')
    }
}

Describe 'Apply-TPBaseline checks its own commands before changing anything' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        # -WhatIf skips the tenant pin and reaches the gates; nothing is connected here, so
        # the Exchange write cmdlets do not exist and the gate must name them.
        $script:WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-apply-cmd-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:WorkDir | Out-Null
        $results = Join-Path $script:WorkDir 'probe-results.json'
        @{ Findings = @(@{ ControlId = 'EXO-1.2'; State = 'Gap'; Severity = 'High' }) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $results -Encoding utf8
        $pwsh = (Get-Process -Id $PID).Path
        $out = (& $pwsh -NoProfile -NonInteractive -File (Join-Path $script:RepoRoot 'Apply-TPBaseline.ps1') -ResultsPath $results -ReportsPath $script:WorkDir -WhatIf 2>&1 | Out-String)
        $script:Flat = (($out -replace '\x1b\[[0-9;]*m', '') -replace '(?m)^\s*\|\s?', '') -replace '\s+', ' '
    }
    AfterAll { Remove-Item -LiteralPath $script:WorkDir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'names the missing write cmdlet per control' {
        $script:Flat | Should -Match 'EXO-1\.2 — [^\[]*Set-TransportConfig'
    }

    It 'says how to get a full session' {
        $script:Flat | Should -Match 'Open a full Exchange Online session with Connect-ExchangeOnline'
    }

    It 'runs the gate before the first dispatch' {
        $gate = $script:Flat.IndexOf('lack commands the apply functions call')
        $first = $script:Flat.IndexOf('Applying EXO-1.2')
        $gate | Should -BeGreaterOrEqual 0
        $gate | Should -BeLessThan $first
    }

    It 'refuses a real run (not -WhatIf) when a command is missing' {
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Apply-TPBaseline.ps1') -Raw
        $src | Should -Match 'throw "Nothing was changed: the connected sessions lack commands the apply functions need'
    }
}
