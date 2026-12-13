#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
.SYNOPSIS
    TP.RunLog.Tests.ps1 — TenantPosture
    Purpose: Pins the run diagnostics log (Lib/Write-TPRunEvent.ps1, ADR 0002
             decision 1) and the Graph request counters it reads
             (Lib/Invoke-TPGraphRequest.ps1):
               - each event is one JSON line, on disk as soon as it is written;
               - a run that never reaches Stop-TPRunLog has no run.end;
               - tenant-shaped strings (address, domain, GUID) never reach the file;
               - a failure to open or write the log never throws into the run;
               - Invoke-TPAssessment.ps1 starts the log inside its main try and
                 ends it in the finally with the same exit code it exits with.
             The end-to-end check (a real run's log) is in TP.GoldenReport.Tests.ps1.
    Data keys consumed: none. Graph scopes / cmdlets: none (Invoke-MgGraphRequest
    is replaced by a local function).
#>

Describe 'Run log: Start-TPRunLog, Write-TPRunEvent, Stop-TPRunLog' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPCloudEnvironment.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPResourceToken.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Invoke-TPGraphRequest.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Write-TPRunEvent.ps1')
        $script:Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-runlog-" + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $script:Tmp

        function Read-RunLog([string] $Dir) {
            $f = @(Get-ChildItem -LiteralPath $Dir -Filter 'run-*.jsonl')
            if ($f.Count -ne 1) { throw "expected one run log in $Dir, found $($f.Count)" }
            # FileShare.ReadWrite: the writer may still hold the file open.
            $fs = [System.IO.FileStream]::new($f[0].FullName, 'Open', 'Read', 'ReadWrite')
            try { $text = [System.IO.StreamReader]::new($fs).ReadToEnd() } finally { $fs.Dispose() }
            return [ordered]@{
                Name   = $f[0].Name
                Text   = $text
                Events = @($text -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable })
            }
        }
        function New-RunDir { $d = Join-Path $script:Tmp ([guid]::NewGuid().ToString('N')); $null = New-Item -ItemType Directory -Path $d; $d }
    }
    AfterAll {
        Close-TPRunLogFile
        if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
    AfterEach { Close-TPRunLogFile }

    It 'writes run.start, the events in order and run.end, one JSON object per line' {
        $dir = New-RunDir
        $info = Start-TPRunLog -OutputPath $dir -Mode 'Assessment' -ToolVersion '4.14.3' -Settings ([ordered]@{ Quick = $true; Framework = 'NIST'; Skipped = @('SkipDNS') })
        $info.RunId    | Should -Match '^[0-9a-f]{32}$'
        $info.FileName | Should -Match '^run-\d{8}-\d{6}-[0-9a-f]{8}\.jsonl$'
        Write-TPRunEvent -Name 'phase.start' -Data ([ordered]@{ phase = 'collect' })
        Write-TPRunEvent -Name 'collector.end' -Data ([ordered]@{ label = 'Users and MFA registration'; seconds = 1.5; outcome = 'Ok' })
        Stop-TPRunLog -ExitCode 3 -Outcome 'Completed' -Data ([ordered]@{ findings = 12 })

        $log = Read-RunLog $dir
        $log.Name | Should -Be $info.FileName
        @($log.Events | ForEach-Object { $_.event }) | Should -Be @('run.start', 'phase.start', 'collector.end', 'run.end')
        @($log.Events | ForEach-Object { $_.seq }) | Should -Be @(1, 2, 3, 4)
        @($log.Events | Where-Object { $_.runId -ne $info.RunId }).Count | Should -Be 0
        $start = $log.Events[0].data
        $start.schema      | Should -Be 1
        $start.mode        | Should -Be 'Assessment'
        $start.toolVersion | Should -Be '4.14.3'
        $start.settings.Quick | Should -BeTrue
        $start.settings.Framework | Should -Be 'NIST'
        @($start.settings.Skipped) | Should -Be @('SkipDNS')
        $end = $log.Events[3].data
        $end.exitCode | Should -Be 3
        $end.outcome  | Should -Be 'Completed'
        $end.findings | Should -Be 12
        $end.graph.Keys | Should -Contain 'requests'
    }

    It 'has each event on disk before the run ends (append and flush)' {
        $dir = New-RunDir
        $null = Start-TPRunLog -OutputPath $dir -Mode 'Assessment'
        Write-TPRunEvent -Name 'collector.start' -Data ([ordered]@{ label = 'Directory role assignments' })
        # Read while the writer still holds the file.
        $log = Read-RunLog $dir
        @($log.Events | ForEach-Object { $_.event }) | Should -Be @('run.start', 'collector.start')
    }

    It 'creates an output folder that does not exist yet' {
        $dir = Join-Path (New-RunDir) 'not' 'yet'
        $info = Start-TPRunLog -OutputPath $dir -Mode 'Assessment'
        Stop-TPRunLog -ExitCode 0 -Outcome 'Completed'
        $info | Should -Not -BeNullOrEmpty
        Test-Path -LiteralPath (Join-Path $dir $info.FileName) | Should -BeTrue
    }

    It 'leaves no run.end when the run never reaches Stop-TPRunLog, so an interrupted run shows where it stopped' {
        $dir = New-RunDir
        $null = Start-TPRunLog -OutputPath $dir -Mode 'Assessment'
        Write-TPRunEvent -Name 'collector.start' -Data ([ordered]@{ label = 'Sign-in evidence (30 days)' })
        # The process dies here; closing the handle is all the OS would do.
        Close-TPRunLogFile
        $log = Read-RunLog $dir
        $log.Events[-1].event | Should -Be 'collector.start'
        $log.Events[-1].data.label | Should -Be 'Sign-in evidence (30 days)'
        @($log.Events | Where-Object { $_.event -eq 'run.end' }).Count | Should -Be 0
    }

    It 'a second Start-TPRunLog in the same session closes the first log without a run.end and starts a new file' {
        $dir = New-RunDir
        $first = Start-TPRunLog -OutputPath $dir -Mode 'Assessment'
        $second = Start-TPRunLog -OutputPath $dir -Mode 'Assessment'
        $second.RunId | Should -Not -Be $first.RunId
        Stop-TPRunLog -ExitCode 0 -Outcome 'Completed'
        $files = @(Get-ChildItem -LiteralPath $dir -Filter 'run-*.jsonl')
        $files.Count | Should -Be 2
        $firstText = Get-Content -LiteralPath (Join-Path $dir $first.FileName) -Raw
        $firstText | Should -Not -Match '"run.end"'
    }

    It 'withholds every string shaped like an address, a domain name or a GUID, at any depth' {
        $dir = New-RunDir
        $null = Start-TPRunLog -OutputPath $dir -Mode 'Assessment' -Settings ([ordered]@{ Tenant = 'contoso.onmicrosoft.com' })
        Write-TPRunEvent -Name 'collector.end' -Data ([ordered]@{
            label    = 'admin@contoso.com'
            coverage = @([ordered]@{ family = 'AAD-Users'; status = 'Collected'; note = 'tenant 3f2a1b4c-1111-4222-8333-444455556666' })
            nested   = [ordered]@{ host = 'mail.fabrikam.com' }
        })
        Stop-TPRunLog -ExitCode 0 -Outcome 'Completed'
        $log = Read-RunLog $dir
        $log.Text | Should -Not -Match 'contoso|fabrikam|3f2a1b4c|@'
        $ev = $log.Events[1].data
        $ev.label | Should -Be '[withheld]'
        $ev.coverage[0].family | Should -Be 'AAD-Users'
        $ev.coverage[0].note | Should -Be '[withheld]'
        $ev.nested.host | Should -Be '[withheld]'
        $log.Events[0].data.settings.Tenant | Should -Be '[withheld]'
    }

    It 'keeps the plain values the log is for: versions, control IDs, names, counts and bools' {
        foreach ($s in '4.14.3', '7.4.6', 'AAD-1.1', 'Invoke-TPCollectAADUsers', 'Sign-in evidence (30 days)', 'Guests, stale accounts, OAuth, licenses', 'EXO-MailboxConfig') {
            ConvertTo-TPRunEventValue $s | Should -Be $s
        }
        ConvertTo-TPRunEventValue 42 | Should -Be 42
        ConvertTo-TPRunEventValue $true | Should -BeTrue
        ConvertTo-TPRunEventValue $null | Should -BeNullOrEmpty
        # An object of another type is named by its type, never written out.
        ConvertTo-TPRunEventValue ([System.Uri]'https://contoso.sharepoint.com') | Should -Be '[withheld: Uri]'
    }

    It 'Get-TPRunExceptionSources counts the sources registered after a point, never their messages' {
        $script:Exc = @(
            [pscustomobject]@{ Source = 'AAD-CAPolicies'; Message = 'first, before the step' }
            [pscustomobject]@{ Source = 'Purview-DlpPolicies'; Message = 'admin@contoso.com was denied' }
            [pscustomobject]@{ Source = 'Purview-DlpPolicies'; Message = 'again' }
            [pscustomobject]@{ Source = 'Teams-Get-CsTeamsMeetingPolicy'; Message = 'x' })
        function Get-TPExceptions { $script:Exc }
        $by = Get-TPRunExceptionSources -Skip 1
        @($by.Keys) | Should -Be @('Purview-DlpPolicies', 'Teams-Get-CsTeamsMeetingPolicy')
        $by['Purview-DlpPolicies'] | Should -Be 2
        (Get-TPRunExceptionSources -Skip 4).Count | Should -Be 0
        Remove-Item Function:\Get-TPExceptions
    }

    It 'writes no event of a name it does not know' {
        $dir = New-RunDir
        $null = Start-TPRunLog -OutputPath $dir -Mode 'Assessment'
        Write-TPRunEvent -Name 'tenant.dump' -Data ([ordered]@{ x = 1 }) -WarningAction SilentlyContinue -WarningVariable w
        @($w).Count | Should -Be 1
        $log = Read-RunLog $dir
        @($log.Events | ForEach-Object { $_.event }) | Should -Be @('run.start')
    }

    It 'does nothing, and throws nothing, when no log is open' {
        Close-TPRunLogFile
        { Write-TPRunEvent -Name 'phase.start' -Data @{ phase = 'collect' } } | Should -Not -Throw
        { Stop-TPRunLog -ExitCode 0 -Outcome 'Completed' } | Should -Not -Throw
        Get-TPRunLogInfo | Should -BeNullOrEmpty
    }

    It 'returns $null with a warning, never a throw, when the log cannot be opened' {
        # A file where the folder should be: the folder cannot be created.
        $blocker = Join-Path $script:Tmp ('blocker-' + [guid]::NewGuid().ToString('N'))
        Set-Content -LiteralPath $blocker -Value 'x'
        $r = Start-TPRunLog -OutputPath (Join-Path $blocker 'out') -Mode 'Assessment' -WarningAction SilentlyContinue -WarningVariable w
        $r | Should -BeNullOrEmpty
        @($w).Count | Should -BeGreaterThan 0
        Get-TPRunLogInfo | Should -BeNullOrEmpty
    }
}

Describe 'Graph request counters (Get-TPGraphRequestStats)' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPCloudEnvironment.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPResourceToken.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Invoke-TPGraphRequest.ps1')
        # Get-TPRuleList / Get-TPObjectField for the paging helper.
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPObjectField.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Write-TPRunEvent.ps1')
        function Invoke-MgGraphRequest {
            param([string] $Uri, [string] $Method, [System.Collections.IDictionary] $Headers, [string] $OutputType)
            if ($Uri -match 'forbidden') { throw 'Response status code does not indicate success: 403 (Forbidden).' }
            if ($Uri -match 'page1') { return @{ value = @(@{ id = '1' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/page2' } }
            return @{ value = @(@{ id = '2' }) }
        }
    }
    BeforeEach { Reset-TPGraphRequestStats }

    It 'counts every request sent, every page of a paged read included' {
        $null = Get-TPGraphAllPages -Uri 'https://graph.microsoft.com/v1.0/page1'
        $null = Invoke-TPGraphRequest -Uri 'https://graph.microsoft.com/v1.0/one'
        $s = Get-TPGraphRequestStats
        $s.Requests | Should -Be 3
        $s.Failed   | Should -Be 0
        $s.ByStatus.Count | Should -Be 0
    }

    It 'counts a failed request by its HTTP status and still throws it to the caller' {
        { Invoke-TPGraphRequest -Uri 'https://graph.microsoft.com/v1.0/forbidden' } | Should -Throw '*403*'
        $s = Get-TPGraphRequestStats
        $s.Requests | Should -Be 1
        $s.Failed   | Should -Be 1
        $s.ByStatus['403'] | Should -Be 1
    }

    It 'returns a copy, so a snapshot taken before a step does not move with it' {
        $before = Get-TPGraphRequestStats
        $null = Invoke-TPGraphRequest -Uri 'https://graph.microsoft.com/v1.0/one'
        $before.Requests | Should -Be 0
        (Get-TPGraphRequestStats).Requests | Should -Be 1
    }

    It 'Get-TPRunGraphCounts gives what a step sent since a snapshot, in the log''s field names' {
        $null = Invoke-TPGraphRequest -Uri 'https://graph.microsoft.com/v1.0/one'
        { Invoke-TPGraphRequest -Uri 'https://graph.microsoft.com/v1.0/forbidden' } | Should -Throw
        $before = Get-TPGraphRequestStats
        $null = Invoke-TPGraphRequest -Uri 'https://graph.microsoft.com/v1.0/one'
        { Invoke-TPGraphRequest -Uri 'https://graph.microsoft.com/v1.0/forbidden' } | Should -Throw
        { Invoke-TPGraphRequest -Uri 'https://graph.microsoft.com/v1.0/forbidden' } | Should -Throw
        $step = Get-TPRunGraphCounts -Since $before
        $step.requests | Should -Be 3
        $step.failed   | Should -Be 2
        $step.failedByStatus['403'] | Should -Be 2
        $all = Get-TPRunGraphCounts
        $all.requests | Should -Be 5
        $all.failedByStatus['403'] | Should -Be 3
    }

    It 'Reset-TPGraphRequestStats starts the counts from zero' {
        $null = Invoke-TPGraphRequest -Uri 'https://graph.microsoft.com/v1.0/one'
        Reset-TPGraphRequestStats
        (Get-TPGraphRequestStats).Requests | Should -Be 0
    }
}

Describe 'Invoke-TPAssessment.ps1 writes the run log around the run' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:Path = Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1'
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Path, [ref]$null, [ref]$null)
        $script:Src = Get-Content -LiteralPath $script:Path -Raw
        # The script's top-level try/catch/finally: the one whose finally disconnects.
        $script:MainTry = @($script:Ast.EndBlock.Statements | Where-Object {
                $_ -is [System.Management.Automation.Language.TryStatementAst] -and $_.Finally -and $_.Finally.Extent.Text -match 'Disconnect-TPServices' })[0]
        function Get-Calls($Ast, [string] $Name) {
            @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq $Name }, $true))
        }
    }

    It 'has one main try whose finally disconnects' {
        $script:MainTry | Should -Not -BeNullOrEmpty
    }
    It 'starts the log once, inside the main try, before the phases' {
        @(Get-Calls $script:Ast 'Start-TPRunLog').Count | Should -Be 1
        @(Get-Calls $script:MainTry.Body 'Start-TPRunLog').Count | Should -Be 1
    }
    It 'writes no log on a -FromResults republish, which collects nothing and must write nothing when refused (F302)' {
        $call = @(Get-Calls $script:MainTry.Body 'Start-TPRunLog')[0]
        $if = $call.Parent
        while ($if -and $if -isnot [System.Management.Automation.Language.IfStatementAst]) { $if = $if.Parent }
        $if | Should -Not -BeNullOrEmpty
        $if.Clauses[0].Item1.Extent.Text | Should -Be '-not $FromResults'
        $if.ElseClause | Should -BeNullOrEmpty
    }
    It 'ends the log in the finally, so a failed or stopped run still records how it ended' {
        @(Get-Calls $script:Ast 'Stop-TPRunLog').Count | Should -Be 1
        @(Get-Calls $script:MainTry.Finally 'Stop-TPRunLog').Count | Should -Be 1
        $script:MainTry.Finally.Extent.Text | Should -Match 'Stop-TPRunLog -ExitCode \(Resolve-TPRunExitCode\)'
    }
    It 'exits with the same code the log records (one definition, Resolve-TPRunExitCode)' {
        $script:Src | Should -Match '(?m)^exit \(Resolve-TPRunExitCode\)\s*$'
        @([regex]::Matches($script:Src, '(?m)^exit \$script:TP\w+ExitCode')).Count | Should -Be 0
    }
    It 'marks the outcome Completed at the end of the try and Failed in the catch' {
        $script:MainTry.Body.Extent.Text | Should -Match "\`$runOutcome = 'Completed'\s*\}\s*$"
        $script:MainTry.CatchClauses[0].Body.Extent.Text | Should -Match "\`$runOutcome = 'Failed'"
    }
    It 'writes collector.start and collector.end from the collector step' {
        $step = $script:Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-TPCollectorStep' }, $true)
        $step | Should -Not -BeNullOrEmpty
        $step.Extent.Text | Should -Match "Write-TPRunEvent -Name 'collector.start'"
        $step.Extent.Text | Should -Match "Write-TPRunEvent -Name 'collector.end'"
        # The coverage note can carry exception text; the event logs status only.
        $text = $step.Extent.Text
        $at = $text.IndexOf("Write-TPRunEvent -Name 'collector.end'")
        $block = $text.Substring($at, $text.IndexOf('})', $at) - $at)
        $block | Should -Match 'status = \[string\]\$_\.Value\.Status'
        $block | Should -Not -Match '(?m)\.Note\b|=\s*\$threw\s*$|Message'
    }
    It 'records a phase.start and phase.end for connect, collect, evaluate and publish' {
        foreach ($p in 'connect', 'collect', 'evaluate', 'publish') {
            $script:Src | Should -Match "-Name 'phase.start' -Data \(\[ordered\]@\{ phase = '$p'"
            $script:Src | Should -Match "-Name 'phase.end' -Data \(\[ordered\]@\{ phase = '$p'"
        }
    }
}
