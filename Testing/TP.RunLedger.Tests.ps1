#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
.SYNOPSIS
    TP.RunLedger.Tests.ps1 — TenantPosture
    Purpose: Pins the run ledger (Lib/Get-TPRunLedger.ps1, Invoke-TPRunLedger.ps1):
               - run logs are written by the real run-log writer
                 (Lib/Write-TPRunEvent.ps1), so the ledger reads the shape a run
                 actually writes;
               - a half-written log is read as far as it goes and its run is
                 Interrupted, never Completed;
               - a fingerprint seen again counts up, and counts a clean run only
                 when a later run ran its collector without it (a run that
                 skipped the collector says nothing);
               - the same run is never counted twice, also after its summary
                 was pruned, and Add returns the summary it built;
               - the counts follow when the runs started, in every order their
                 logs are added (two folders updated in turn included);
               - a log with no run.end written to recently is left for a later
                 Update, never recorded as Interrupted while its run goes on;
               - a run counts clean only when it ran every function of the
                 step the fingerprint recorded (the grouped PIM and EXO
                 steps), and never for a run-level fingerprint when partial;
               - a ledger of a newer schema, or a file that is not a ledger, is
                 refused and left unchanged;
               - the ledger and the issue text carry no tenant-shaped string;
               - the entry script refuses a ledger inside the repository, files
                 nothing, and exits 2 when there is no run log.
    Data keys consumed: none. Graph scopes / cmdlets: none.
#>

Describe 'Run ledger' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPCloudEnvironment.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPResourceToken.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Invoke-TPGraphRequest.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Write-TPRunEvent.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'ConvertTo-TPMarkdownSafe.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Set-TPSensitiveFileAcl.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPRunLedger.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPObjectField.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPDataRoot.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Initialize-TPEntryScript.ps1')
        $script:Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-ledger-' + [guid]::NewGuid().ToString('N'))
        if (-not (Test-Path -LiteralPath $script:Tmp)) { $null = New-Item -ItemType Directory -Path $script:Tmp }

        function New-RunDir { $d = Join-Path $script:Tmp ([guid]::NewGuid().ToString('N')); if (-not (Test-Path -LiteralPath $d)) { $null = New-Item -ItemType Directory -Path $d }; $d }

        # Writes one run log through the real writer. Each collector is a hashtable:
        # Label, Outcome (Ok|Failed|Issues), Threw, Coverage (family -> status),
        # Status (HTTP status -> count), Sources (source -> count).
        # Functions: the functions the step ran (collector.start); default one.
        # -Ended:$false leaves the log as a killed run leaves it (no run.end),
        # last written a day ago unless -Recent; -LeaveOpen returns while the
        # writer still holds it, as a running assessment does.
        function New-RunLog {
            param([string] $Dir, [object[]] $Collectors = @(), [bool] $Ended = $true, [string] $Outcome = 'Completed',
                [string] $Version = '4.14.3', [System.Collections.IDictionary] $Settings = [ordered]@{ Authentication = 'Interactive'; ControlSelection = $false },
                [System.Collections.IDictionary] $EvaluateSources = [ordered]@{}, [switch] $Recent, [switch] $LeaveOpen)
            $info = Start-TPRunLog -OutputPath $Dir -Mode 'Assessment' -ToolVersion $Version -Settings $Settings
            Write-TPRunEvent -Name 'phase.start' -Data ([ordered]@{ phase = 'collect' })
            foreach ($c in $Collectors) {
                Write-TPRunEvent -Name 'collector.start' -Data ([ordered]@{ label = $c.Label; functions = @($(if ($c.Functions) { $c.Functions } else { 'Get-TPX' })) })
                if ($c.ContainsKey('Hang') -and $c.Hang) { break }
                $cov = @(foreach ($k in @(($c.Coverage ?? @{}).Keys)) { [ordered]@{ family = $k; status = $c.Coverage[$k] } })
                $statuses = if ($c.Status) { $c.Status } else { [ordered]@{} }
                $failed = 0; foreach ($v in $statuses.Values) { $failed += $v }
                Write-TPRunEvent -Name 'collector.end' -Data ([ordered]@{
                        label = $c.Label; seconds = 0.4; outcome = ($c.Outcome ?? 'Ok'); threw = [bool]$c.Threw
                        coverage = $cov; newExceptions = 0
                        exceptionSources = $(if ($c.Sources) { $c.Sources } else { [ordered]@{} })
                        warnings = 0; graph = [ordered]@{ requests = 3; failed = $failed; failedByStatus = $statuses }
                    })
            }
            $path = Join-Path $Dir $info.FileName
            if ($LeaveOpen) { return $path }
            if ($Ended) {
                Write-TPRunEvent -Name 'phase.end' -Data ([ordered]@{ phase = 'collect' })
                Write-TPRunEvent -Name 'phase.start' -Data ([ordered]@{ phase = 'evaluate' })
                Write-TPRunEvent -Name 'phase.end' -Data ([ordered]@{ phase = 'evaluate'; findings = 10; exceptionSources = $EvaluateSources })
                Stop-TPRunLog -ExitCode $(if ($Outcome -eq 'Failed') { 4 } else { 0 }) -Outcome $Outcome
            } else {
                Close-TPRunLogFile
                if (-not $Recent) { (Get-Item -LiteralPath $path).LastWriteTimeUtc = [datetime]::UtcNow.AddDays(-1) }
            }
            # Two runs never share a start time to the millisecond.
            Start-Sleep -Milliseconds 3
            return $path
        }
        # The current proposal's ID, as List shows it; a well-formed placeholder when there is none.
        function Get-CurrentProposalId($L, [string] $F) {
            $c = Get-TPLedgerCurrentProposal -Fingerprint $L.fingerprints[$F]
            if ($c) { Get-TPLedgerProposalId -FingerprintId $F -Proposal $c } else { 'P-00000000' }
        }
        # Every order of the items 0..N-1.
        function Get-Orders([int] $N) {
            if ($N -le 1) { return , @(0) }
            $out = [System.Collections.Generic.List[object]]::new()
            foreach ($rest in (Get-Orders ($N - 1))) {
                for ($i = 0; $i -le $rest.Count; $i++) {
                    $o = [System.Collections.Generic.List[int]]::new([int[]]$rest)
                    $o.Insert($i, $N - 1)
                    $out.Add($o.ToArray())
                }
            }
            return $out.ToArray()
        }
        $script:CA = 'Conditional Access policies'
        $script:CaFailing = @{ Label = $script:CA; Outcome = 'Failed'; Coverage = [ordered]@{ 'AAD-CAPolicies' = 'Failed' }; Status = [ordered]@{ '403' = 1 }; Sources = [ordered]@{ 'AAD-CAPolicies' = 1 } }
        $script:CaClean = @{ Label = $script:CA; Outcome = 'Ok'; Coverage = [ordered]@{ 'AAD-CAPolicies' = 'Collected' } }
        $script:Users = @{ Label = 'Users and MFA registration'; Outcome = 'Ok'; Coverage = [ordered]@{ 'AAD-Users' = 'Collected' } }
    }
    AfterAll {
        Close-TPRunLogFile
        if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }

    Context 'Reading a run log' {
        It 'reads a completed run into a summary with each collector''s outcome' {
            $p = New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing, $script:Users)
            $log = Read-TPRunLogFile -Path $p
            $log.RunId | Should -Match '^[0-9a-f]{32}$'
            $log.Skipped | Should -Be 0
            $s = Get-TPRunSummary -Log $log
            $s.Ended | Should -BeTrue
            $s.Outcome | Should -Be 'Completed'
            $s.ExitCode | Should -Be 0
            $s.ToolVersion | Should -Be '4.14.3'
            $s.Authentication | Should -Be 'Interactive'
            $s.Collectors[$script:CA].Outcome | Should -Be 'Failed'
            $s.Collectors['Users and MFA registration'].Outcome | Should -Be 'Ok'
            $s.LastCollector | Should -Be ''
            # ConvertFrom-Json makes a DateTime of it; the ledger keeps the writer's text, to the millisecond.
            $s.StartedAt | Should -Match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$'
        }
        It 'a log with no run.end is Interrupted and names the collector it stopped in, never Completed' {
            $p = New-RunLog -Dir (New-RunDir) -Collectors @($script:Users, @{ Label = $script:CA; Hang = $true }) -Ended $false
            $s = Get-TPRunSummary -Log (Read-TPRunLogFile -Path $p)
            $s.Ended | Should -BeFalse
            $s.Outcome | Should -Be 'Interrupted'
            $s.ExitCode | Should -BeNullOrEmpty
            $s.LastCollector | Should -Be $script:CA
            $s.LastPhase | Should -Be 'collect'
        }
        It 'skips a half-written last line and a line that is not a run event, and counts them' {
            $p = New-RunLog -Dir (New-RunDir) -Collectors @($script:Users) -Ended $false
            Add-Content -LiteralPath $p -Value '{"seq":9,"time":"2026-12-11T00:00:00.000Z","event":"collector.st'
            Add-Content -LiteralPath $p -Value '{"note":"not an event"}'
            $log = Read-TPRunLogFile -Path $p
            $log.Skipped | Should -Be 2
            @($log.Events).Count | Should -BeGreaterThan 2
            (Get-TPRunSummary -Log $log).SkippedLines | Should -Be 2
        }
    }

    Context 'Run IDs (#493)' {
        It 'skips an event whose runId is not the writer''s 32 hex digits, and one of another run' {
            $p = New-RunLog -Dir (New-RunDir) -Collectors @($script:Users) -Ended $false
            $own = (Read-TPRunLogFile -Path $p).RunId
            $foreign = [guid]::NewGuid().ToString('N')
            foreach ($bad in @('x', '', 'ABCDEF0123456789ABCDEF0123456789', "$own`n", ($own + '0'), $foreign)) {
                Add-Content -LiteralPath $p -Value (ConvertTo-Json -Compress -InputObject ([ordered]@{ seq = 99; time = '2026-12-11T00:00:00.000Z'; event = 'run.end'; runId = $bad; data = [ordered]@{ exitCode = 0; outcome = 'Completed' } }))
            }
            Add-Content -LiteralPath $p -Value '{"seq":100,"event":"run.end","runId":12345}'
            $log = Read-TPRunLogFile -Path $p
            $log.RunId | Should -Be $own
            $log.Skipped | Should -Be 7
            # None of the foreign run.end events ended this run.
            (Get-TPRunSummary -Log $log).Ended | Should -BeFalse
        }
        It 'a log whose first event has a malformed runId takes the first valid one, and a log with none has no run ID' {
            $d = New-RunDir
            $p = Join-Path $d 'run-fuzz.jsonl'
            $id = [guid]::NewGuid().ToString('N')
            Set-Content -LiteralPath $p -Value @(
                '{"seq":1,"time":"2026-12-11T00:00:00.000Z","event":"run.start","runId":"short"}'
                ('{"seq":2,"time":"2026-12-11T00:00:00.000Z","event":"run.start","runId":"' + $id + '"}')
            )
            $log = Read-TPRunLogFile -Path $p
            $log.RunId | Should -Be $id
            $log.Skipped | Should -Be 1
            Set-Content -LiteralPath $p -Value '{"seq":1,"event":"run.start","runId":"a"}'
            (Read-TPRunLogFile -Path $p).RunId | Should -Be ''
        }
        It 'never throws on random bytes, random JSON or truncated lines, and keeps only well-formed run IDs' {
            $rng = [System.Random]::new(493)
            $d = New-RunDir
            $good = (Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($script:CaFailing))).RunId
            $src = @(Get-Content -LiteralPath (Get-ChildItem -LiteralPath $d -Filter 'run-*.jsonl')[0].FullName)
            for ($i = 0; $i -lt 60; $i++) {
                $lines = foreach ($line in $src) {
                    switch ($rng.Next(6)) {
                        0 { $line.Substring(0, $rng.Next(0, $line.Length)) }
                        1 { $b = [byte[]]::new($rng.Next(1, 40)); $rng.NextBytes($b); [System.Text.Encoding]::Latin1.GetString($b) }
                        2 { $line -replace '"runId":"[0-9a-f]+"', ('"runId":' + @('null', '1', '[]', '{}', '"ZZ"')[$rng.Next(5)]) }
                        default { $line }
                    }
                }
                $p = Join-Path $d "run-f$i.jsonl"
                Set-Content -LiteralPath $p -Value $lines
                $log = Read-TPRunLogFile -Path $p
                if ($log.RunId) { $log.RunId | Should -Be $good }
                foreach ($e in @($log.Events)) { [string]$e['runId'] | Should -BeExactly $good }
                { Get-TPRunSummary -Log $log } | Should -Not -Throw
            }
        }
    }

    Context 'Fingerprints' {
        It 'names each problem a collector met, with the same ID in every run' {
            $a = @(Get-TPRunFingerprints -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing, $script:Users))))
            $b = @(Get-TPRunFingerprints -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing))))
            @($a | ForEach-Object Kind | Sort-Object) | Should -Be @('CollectorFailed', 'ExceptionSource', 'GraphStatus', 'SectionFailed')
            ($a | Where-Object Kind -EQ 'GraphStatus').Subject | Should -Be "${script:CA}: 403"
            ($a | Where-Object Kind -EQ 'SectionFailed').Subject | Should -Be 'AAD-CAPolicies'
            @($a | ForEach-Object Collector | Sort-Object -Unique) | Should -Be @($script:CA)
            @($a | ForEach-Object Id | Sort-Object) | Should -Be @($b | ForEach-Object Id | Sort-Object)
            foreach ($f in $a) { $f.Id | Should -Match '^FP-[0-9a-f]{10}$' }
        }
        It 'a clean run has no fingerprint' {
            @(Get-TPRunFingerprints -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaClean, $script:Users)))).Count | Should -Be 0
        }
        It 'an interrupted run and a failed run are each named for the run as a whole' {
            $i = @(Get-TPRunFingerprints -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @(@{ Label = $script:CA; Hang = $true }) -Ended $false)))
            ($i | Where-Object Kind -EQ 'RunInterrupted').Subject | Should -Be $script:CA
            ($i | Where-Object Kind -EQ 'RunInterrupted').Collector | Should -Be ''
            $f = @(Get-TPRunFingerprints -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:Users) -Outcome 'Failed')))
            ($f | Where-Object Kind -EQ 'RunFailed').Subject | Should -Be 'phase evaluate'
        }
        It 'an exception the evaluation registered belongs to no collector' {
            $p = New-RunLog -Dir (New-RunDir) -Collectors @($script:Users) -EvaluateSources ([ordered]@{ 'Evaluator-AAD' = 2 })
            $e = @(Get-TPRunFingerprints -Log (Read-TPRunLogFile -Path $p))
            $e.Count | Should -Be 1
            $e[0].Kind | Should -Be 'ExceptionSource'
            $e[0].Subject | Should -Be 'Evaluator-AAD'
            $e[0].Collector | Should -Be ''
        }
    }

    Context 'The ledger' {
        It 'counts a recurring fingerprint, counts clean runs only when the collector ran, and never counts a run twice' {
            $ledger = New-TPRunLedger
            $r1 = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version '4.14.2'))
            $r1.Added | Should -BeTrue
            @($r1.New).Count | Should -Be 4
            $log2 = Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing))
            $r2 = Add-TPRunLogToLedger -Ledger $ledger -Log $log2
            @($r2.Recurring).Count | Should -Be 4
            @($r2.New).Count | Should -Be 0
            $sec = @($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'SectionFailed' })[0]
            $sec['RunCount'] | Should -Be 2
            @($sec['ToolVersions']) | Should -Be @('4.14.2', '4.14.3')
            @($sec['RunIds']).Count | Should -Be 2

            # The same run again: not counted.
            (Add-TPRunLogToLedger -Ledger $ledger -Log $log2).Added | Should -BeFalse
            $sec['RunCount'] | Should -Be 2
            $ledger.runs.Count | Should -Be 2

            # A run that skipped the collector says nothing about it.
            $r3 = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:Users)))
            @($r3.Clean).Count | Should -Be 0
            $sec['CleanRunsSince'] | Should -Be 0

            # A run that ran it without the problem counts a clean run.
            $r4 = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaClean)))
            @($r4.Clean).Count | Should -Be 4
            $sec['CleanRunsSince'] | Should -Be 1
            $sec['LastCleanRun'] | Should -Not -BeNullOrEmpty

            # And seeing it again resets the clean count.
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $sec['CleanRunsSince'] | Should -Be 0
            $sec['RunCount'] | Should -Be 3
        }
        It 'a run whose collector step ran but did not collect the section counts no clean run for it (was: clean)' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $byKind = @{}; foreach ($f in $ledger.fingerprints.Values) { $byKind[[string]$f['Kind']] = $f }

            # The step ran and was not available (the section was not collected):
            # nothing showed whether the failure is gone.
            $na = @{ Label = $script:CA; Outcome = 'NotAvailable'; Coverage = [ordered]@{ 'AAD-CAPolicies' = 'NotCollected' } }
            $r = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($na)))
            @($r.Clean).Count | Should -Be 0
            $byKind['SectionFailed']['CleanRunsSince'] | Should -Be 0
            $byKind['CollectorFailed']['CleanRunsSince'] | Should -Be 0

            # The step ran and succeeded but recorded nothing for that section:
            # the collector is clean, the section says nothing.
            $quiet = @{ Label = $script:CA; Outcome = 'Ok'; Coverage = [ordered]@{ 'AAD-Other' = 'Collected' } }
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($quiet)))
            $byKind['CollectorFailed']['CleanRunsSince'] | Should -Be 1
            $byKind['SectionFailed']['CleanRunsSince'] | Should -Be 0

            # Collected: now it is a clean run for the section too.
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaClean)))
            $byKind['SectionFailed']['CleanRunsSince'] | Should -Be 1
        }
        It 'a stored run summary without section coverage (an older ledger) counts no clean run for a section' {
            $ledger = New-TPRunLedger
            $s = Get-TPRunSummary -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaClean)))
            $s.Collectors[$script:CA].Remove('Coverage')
            $fp = [ordered]@{ Kind = 'SectionFailed'; Subject = 'AAD-CAPolicies'; Collector = $script:CA; Functions = @('Get-TPX') }
            Test-TPRunCoversFingerprint -Summary $s -Fingerprint $fp | Should -BeFalse
        }
        It 'an interrupted run counts no clean run for a run-level fingerprint, an ended one does' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:Users) -Outcome 'Failed'))
            $id = @($ledger.fingerprints.Keys)[0]
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @(@{ Label = $script:CA; Hang = $true }) -Ended $false))
            $ledger.fingerprints[$id]['CleanRunsSince'] | Should -Be 0
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:Users)))
            $ledger.fingerprints[$id]['CleanRunsSince'] | Should -Be 1
        }
        It 'saves and reads back the same counts, and leaves no temporary file' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $dir = New-RunDir
            $path = Join-Path $dir 'sub' 'run-ledger.json'
            Save-TPRunLedger -Ledger $ledger -Path $path
            @(Get-ChildItem -LiteralPath (Split-Path $path) | ForEach-Object Name) | Should -Be @('run-ledger.json')
            $back = Read-TPRunLedger -Path $path
            $back.runs.Count | Should -Be 2
            $back.fingerprints.Count | Should -Be 4
            $back.runs[0]['StartedAt'] | Should -Be $ledger.runs[0]['StartedAt']
            $back.runs[0]['StartedAt'] | Should -Match '\.\d{3}Z$'
            foreach ($id in $ledger.fingerprints.Keys) { $back.fingerprints[$id]['RunCount'] | Should -Be 2 }
            # It keeps counting after a round trip.
            $null = Add-TPRunLogToLedger -Ledger $back -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            foreach ($id in $back.fingerprints.Keys) { $back.fingerprints[$id]['RunCount'] | Should -Be 3 }
        }
        It 'refuses to save over a ledger another Update or AI pass saved after it was read, and writes nothing (#493)' {
            $path = Join-Path (New-RunDir) 'run-ledger.json'
            $l0 = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $l0 -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            Save-TPRunLedger -Ledger $l0 -Path $path
            # Two sessions read the same file; the second saves first.
            $a = Read-TPRunLedger -Path $path
            $bytesA = [System.IO.File]::ReadAllBytes($path)
            $b = Read-TPRunLedger -Path $path
            $null = Add-TPRunLogToLedger -Ledger $b -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:Users)))
            Save-TPRunLedger -Ledger $b -Path $path
            $afterB = [System.IO.File]::ReadAllBytes($path)
            [System.Linq.Enumerable]::SequenceEqual($afterB, $bytesA) | Should -BeFalse
            # The first session's read is stale: as one process, it records the hash of its own last read,
            # so the stale state is restored the way a second process would hold it.
            $script:TPRunLedgerReadHash[[System.IO.Path]::GetFullPath($path)] = Get-TPRunLedgerBytesHash -Bytes $bytesA
            $null = Add-TPRunLogToLedger -Ledger $a -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaClean)))
            { Save-TPRunLedger -Ledger $a -Path $path } | Should -Throw '*changed by another Update or AI pass*'
            [System.Linq.Enumerable]::SequenceEqual([System.IO.File]::ReadAllBytes($path), $afterB) | Should -BeTrue
            # Read again, the save goes through.
            $c = Read-TPRunLedger -Path $path
            Save-TPRunLedger -Ledger $c -Path $path
            (Read-TPRunLedger -Path $path).runs.Count | Should -Be 2
        }
        It 'refuses to save over a ledger created by another session after this one found none' {
            $path = Join-Path (New-RunDir) 'run-ledger.json'
            $mine = Read-TPRunLedger -Path $path
            Set-Content -LiteralPath $path -Value '{"schema":1,"runs":[],"fingerprints":{}}'
            { Save-TPRunLedger -Ledger $mine -Path $path } | Should -Throw '*changed by another*'
            Get-Content -LiteralPath $path -Raw | Should -Match '"runs":\[\]'
        }
        It 'saves through the repository''s one safe writer, never a temporary file and Move-Item of its own' {
            $text = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib' 'Get-TPRunLedger.ps1') -Raw
            $save = [regex]::Match($text, '(?s)function Save-TPRunLedger \{.*?\n\}').Value
            $save | Should -Match 'Set-TPSensitiveFileContent -Path \$full -Content \$json'
            $save | Should -Not -Match 'Move-Item|WriteAllText|\.tmp'
            $entry = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPRunLedger.ps1') -Raw
            $entry | Should -Not -Match 'WriteAllText|Set-Content|Out-File'
        }
        It 'a missing file is a new ledger; a newer schema or a file that is not a ledger is refused' {
            $dir = New-RunDir
            (Read-TPRunLedger -Path (Join-Path $dir 'none.json')).runs.Count | Should -Be 0
            $newer = Join-Path $dir 'newer.json'
            Set-Content -LiteralPath $newer -Value '{"schema":99,"runs":[],"fingerprints":{}}'
            { Read-TPRunLedger -Path $newer } | Should -Throw '*newer version*'
            $other = Join-Path $dir 'other.json'
            Set-Content -LiteralPath $other -Value '{"ControlId":"AAD-1.1"}'
            { Read-TPRunLedger -Path $other } | Should -Throw '*not a run ledger*'
            Get-Content -LiteralPath $newer -Raw | Should -Match '"schema":99'
        }
        It 'Set-TPLedgerFingerprintStatus marks a fingerprint and refuses an unknown one' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $id = @($ledger.fingerprints.Keys)[0]
            Set-TPLedgerFingerprintStatus -Ledger $ledger -FingerprintId $id -Status 'Dismissed' -Note "expected`r`nno license"
            $ledger.fingerprints[$id]['Status'] | Should -Be 'Dismissed'
            $ledger.fingerprints[$id]['StatusNote'] | Should -Be 'expected no license'
            { Set-TPLedgerFingerprintStatus -Ledger $ledger -FingerprintId 'FP-0000000000' -Status 'Open' } | Should -Throw
        }
    }

    Context 'Proposals' {
        It 'a fingerprint keeps the functions its collector step ran; a run-level one has none' {
            $ledger = New-TPRunLedger
            $ca = $script:CaFailing.Clone(); $ca.Functions = @('Invoke-TPCollectA', 'Invoke-TPCollectB')
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($ca)))
            foreach ($f in $ledger.fingerprints.Values) { @($f['Functions']) | Should -Be @('Invoke-TPCollectA', 'Invoke-TPCollectB') }
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:Users) -Outcome 'Failed'))
            @(@($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'RunFailed' })[0]['Functions']).Count | Should -Be 0
            # Seen again with other functions: the latest run's list.
            $ca.Functions = @('Invoke-TPCollectA')
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($ca)))
            @(@($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'SectionFailed' })[0]['Functions']) | Should -Be @('Invoke-TPCollectA')
            # Stored as a list whatever its length, so the file keeps one shape (was: a string or null).
            $path = Join-Path (New-RunDir) 'ledger.json'
            Save-TPRunLedger -Ledger $ledger -Path $path
            $json = Get-Content -LiteralPath $path -Raw
            $json | Should -Match '"Functions":\s*\[\s*"Invoke-TPCollectA"\s*\]'
            $json | Should -Match '"Functions":\s*\[\s*\]'
        }
        It 'a proposal starts Proposed; a newer one supersedes it; history is capped' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $id = @($ledger.fingerprints.Keys)[0]
            (Get-TPLedgerCurrentProposal -Fingerprint $ledger.fingerprints[$id]) | Should -BeNullOrEmpty
            $p = [ordered]@{ CauseClass = 'MissingPermission'; Hypothesis = 'The app lacks Policy.Read.All.'; NextCheck = 'Read the 403 body.'; Evidence = @('F1', 'R1'); Confidence = 'medium' }
            $first = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $id -Proposal $p -Model 'claude-opus-5-5'
            $first['State'] | Should -Be 'Proposed'
            $first['ToolVersion'] | Should -Be '4.14.3'
            $first['Model'] | Should -Be 'claude-opus-5-5'
            $first['Created'] | Should -Match '\.\d{3}Z$'
            (Get-TPLedgerCurrentProposal -Fingerprint $ledger.fingerprints[$id])['Hypothesis'] | Should -Be 'The app lacks Policy.Read.All.'
            $p.Hypothesis = 'second'
            $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $id -Proposal $p -Model 'claude-opus-5-5'
            $all = @($ledger.fingerprints[$id]['Proposals'])
            $all.Count | Should -Be 2
            $all[0]['State'] | Should -Be 'Superseded'
            (Get-TPLedgerCurrentProposal -Fingerprint $ledger.fingerprints[$id])['Hypothesis'] | Should -Be 'second'
            # The owner's decision on a superseded proposal stays in the history.
            Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $id -ProposalId (Get-CurrentProposalId $ledger $id) -State 'Rejected' -Note 'wrong scope'
            $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $id -Proposal $p -Model 'm'
            $old = @($ledger.fingerprints[$id]['Proposals'])[1]
            $old['State'] | Should -Be 'Superseded'
            $old['SupersededState'] | Should -Be 'Rejected'
            $old['StateNote'] | Should -Be 'wrong scope'
            1..8 | ForEach-Object { $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $id -Proposal $p -Model 'm' }
            @($ledger.fingerprints[$id]['Proposals']).Count | Should -Be 5
            @(@($ledger.fingerprints[$id]['Proposals']) | Where-Object { $_['State'] -ne 'Superseded' }).Count | Should -Be 1
        }
        It 'refuses a cause class outside the closed list and an unknown fingerprint' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $id = @($ledger.fingerprints.Keys)[0]
            $bad = [ordered]@{ CauseClass = 'Compliant'; Hypothesis = 'h'; NextCheck = 'n'; Evidence = @('F1'); Confidence = 'low' }
            { Add-TPLedgerProposal -Ledger $ledger -FingerprintId $id -Proposal $bad -Model 'm' } | Should -Throw '*cause class*'
            $bad.CauseClass = 'Unknown'
            { Add-TPLedgerProposal -Ledger $ledger -FingerprintId 'FP-0000000000' -Proposal $bad -Model 'm' } | Should -Throw '*No fingerprint*'
            @(Get-TPLedgerCauseClasses) | Should -Be @('ToolDefect', 'MissingPermission', 'MissingLicense', 'ServiceSide', 'Expected', 'Unknown')
        }
        It 'the owner accepts or rejects the current proposal; a rejection needs a reason' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $id = @($ledger.fingerprints.Keys)[0]
            { Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $id -ProposalId (Get-CurrentProposalId $ledger $id) -State 'Accepted' } | Should -Throw '*no proposal*'
            $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $id -Proposal ([ordered]@{ CauseClass = 'ToolDefect'; Hypothesis = 'h'; NextCheck = 'n'; Evidence = @('F1'); Confidence = 'low' }) -Model 'm'
            { Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $id -ProposalId (Get-CurrentProposalId $ledger $id) -State 'Rejected' } | Should -Throw '*reason*'
            Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $id -ProposalId (Get-CurrentProposalId $ledger $id) -State 'Rejected' -Note "the 403 is`r`nexpected"
            $cur = Get-TPLedgerCurrentProposal -Fingerprint $ledger.fingerprints[$id]
            $cur['State'] | Should -Be 'Rejected'
            $cur['StateNote'] | Should -Be 'the 403 is expected'
            Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $id -ProposalId (Get-CurrentProposalId $ledger $id) -State 'Accepted'
            (Get-TPLedgerCurrentProposal -Fingerprint $ledger.fingerprints[$id])['State'] | Should -Be 'Accepted'
        }
        It 'a decision names the current proposal by its ID; one a later AI pass replaced is refused (#493)' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $id = @($ledger.fingerprints.Keys)[0]
            $first = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $id -Proposal ([ordered]@{ CauseClass = 'ToolDefect'; Hypothesis = 'first'; NextCheck = 'n'; Evidence = @('F1'); Confidence = 'low' }) -Model 'm'
            $seen = Get-TPLedgerProposalId -FingerprintId $id -Proposal $first
            $seen | Should -Match '\AP-[0-9a-f]{8}\z'
            # The same on every read: it is worked out from what was fixed when the proposal was written.
            $path = Join-Path (New-RunDir) 'l.json'
            Save-TPRunLedger -Ledger $ledger -Path $path
            Get-CurrentProposalId (Read-TPRunLedger -Path $path) $id | Should -Be $seen
            Start-Sleep -Milliseconds 5
            $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $id -Proposal ([ordered]@{ CauseClass = 'ToolDefect'; Hypothesis = 'second'; NextCheck = 'n'; Evidence = @('F1'); Confidence = 'low' }) -Model 'm'
            { Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $id -ProposalId $seen -State 'Accepted' } | Should -Throw '*not P-*'
            (Get-TPLedgerCurrentProposal -Fingerprint $ledger.fingerprints[$id])['State'] | Should -Be 'Proposed'
            Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $id -ProposalId (Get-CurrentProposalId $ledger $id) -State 'Accepted'
            (Get-TPLedgerCurrentProposal -Fingerprint $ledger.fingerprints[$id])['Hypothesis'] | Should -Be 'second'
        }
        It 'candidates: open fingerprints with no current proposal, or seen again on another tool version since it, most frequent first' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version '4.14.2'))
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version '4.14.2'))
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:Users) -Outcome 'Failed' -Version '4.14.2'))
            $ids = @(Get-TPLedgerProposalCandidates -Ledger $ledger | ForEach-Object { $_['Id'] })
            $ids.Count | Should -Be 5
            # The run-level fingerprint was seen once, the collector ones twice: it comes last.
            $ledger.fingerprints[$ids[-1]]['Kind'] | Should -Be 'RunFailed'

            $sec = @($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'SectionFailed' })[0]['Id']
            $dis = @($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'GraphStatus' })[0]['Id']
            $p = [ordered]@{ CauseClass = 'Unknown'; Hypothesis = 'h'; NextCheck = 'n'; Evidence = @('F1'); Confidence = 'low' }
            $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $sec -Proposal $p -Model 'm'
            Set-TPLedgerFingerprintStatus -Ledger $ledger -FingerprintId $dis -Status 'Dismissed' -Note 'expected'
            $ids = @(Get-TPLedgerProposalCandidates -Ledger $ledger | ForEach-Object { $_['Id'] })
            $ids | Should -Not -Contain $sec
            $ids | Should -Not -Contain $dis

            # Seen again on the same version: still not a candidate. On another version: a candidate again.
            Start-Sleep -Milliseconds 20
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version '4.14.2'))
            @(Get-TPLedgerProposalCandidates -Ledger $ledger | ForEach-Object { $_['Id'] }) | Should -Not -Contain $sec
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version '4.14.3'))
            @(Get-TPLedgerProposalCandidates -Ledger $ledger | ForEach-Object { $_['Id'] }) | Should -Contain $sec
            # A run that started before the proposal but was added after it still counts (was: compared by start time).
            $early = New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version '4.14.1'
            $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $sec -Proposal $p -Model 'm'
            @(Get-TPLedgerProposalCandidates -Ledger $ledger | ForEach-Object { $_['Id'] }) | Should -Not -Contain $sec
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path $early)
            @(Get-TPLedgerProposalCandidates -Ledger $ledger | ForEach-Object { $_['Id'] }) | Should -Contain $sec
            # Seen on another version and then again on the proposal's own: still a candidate (was: latest version only).
            $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $sec -Proposal $p -Model 'm'
            $v = $ledger.fingerprints[$sec]['LastToolVersion']
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version '4.15.0'))
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version $v))
            @(Get-TPLedgerProposalCandidates -Ledger $ledger | ForEach-Object { $_['Id'] }) | Should -Contain $sec
            # A rejected proposal is the owner's decision: the same rule applies to it.
            $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $sec -Proposal $p -Model 'm'
            Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $sec -ProposalId (Get-CurrentProposalId $ledger $sec) -State 'Rejected' -Note 'no'
            @(Get-TPLedgerProposalCandidates -Ledger $ledger | ForEach-Object { $_['Id'] }) | Should -Not -Contain $sec
        }
        It 'a promoted fingerprint says whether it was seen again, and never credits a proposal' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version '4.14.2'))
            $id = @($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'SectionFailed' })[0]['Id']
            Get-TPLedgerPromotionOutcome -Fingerprint $ledger.fingerprints[$id] | Should -BeNullOrEmpty
            Set-TPLedgerFingerprintStatus -Ledger $ledger -FingerprintId $id -Status 'Promoted'
            Get-TPLedgerPromotionOutcome -Fingerprint $ledger.fingerprints[$id] | Should -Be 'no run of its collector since it was promoted'
            Start-Sleep -Milliseconds 20
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaClean) -Version '4.14.3'))
            Get-TPLedgerPromotionOutcome -Fingerprint $ledger.fingerprints[$id] | Should -Be 'not seen since it was promoted: 1 clean run(s), the latest on tool version 4.14.3'
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version '4.14.4'))
            Get-TPLedgerPromotionOutcome -Fingerprint $ledger.fingerprints[$id] | Should -Be 'seen again since it was promoted, on tool version 4.14.4'
        }
        It 'a run that started before the promotion but was added after it counts as seen again (was: compared by start time)' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version '4.14.2'))
            $early = New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing) -Version '4.14.2'
            $id = @($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'SectionFailed' })[0]['Id']
            Start-Sleep -Milliseconds 20
            Set-TPLedgerFingerprintStatus -Ledger $ledger -FingerprintId $id -Status 'Promoted'
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path $early)
            Get-TPLedgerPromotionOutcome -Fingerprint $ledger.fingerprints[$id] | Should -Be 'seen again since it was promoted, on tool version 4.14.2'
            # Promoted before the counts were recorded: not judged, never "not seen".
            $ledger.fingerprints[$id].Remove('LastSeenAtStatus')
            Get-TPLedgerPromotionOutcome -Fingerprint $ledger.fingerprints[$id] | Should -Match '^not known'
        }
        It 'a run older than the latest one that showed it, added after the promotion, is not "seen again since it was promoted"' {
            $d = New-RunDir
            $older = Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($script:CaFailing) -Version '4.14.1')
            $latest = Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($script:CaFailing) -Version '4.14.2')
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log $latest
            $id = @($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'SectionFailed' })[0]['Id']
            Set-TPLedgerFingerprintStatus -Ledger $ledger -FingerprintId $id -Status 'Promoted'
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log $older
            $ledger.fingerprints[$id]['RunCount'] | Should -Be 2
            Get-TPLedgerPromotionOutcome -Fingerprint $ledger.fingerprints[$id] | Should -Be 'no run of its collector since it was promoted'
            # A clean run after it is.
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($script:CaClean)))
            Get-TPLedgerPromotionOutcome -Fingerprint $ledger.fingerprints[$id] | Should -Match '^not seen since it was promoted: 1 clean run'
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($script:CaFailing) -Version '4.14.4'))
            Get-TPLedgerPromotionOutcome -Fingerprint $ledger.fingerprints[$id] | Should -Be 'seen again since it was promoted, on tool version 4.14.4'
        }
        It 'the ledger path is refused with a traversal segment or inside the repository, by one rule' {
            { Resolve-TPRunLedgerPath -Path (Join-Path $script:Tmp '..' 'x.json') -RepoRoot $script:RepoRoot } | Should -Throw '*traversal*'
            { Resolve-TPRunLedgerPath -Path (Join-Path $script:RepoRoot 'output' 'l.json') -RepoRoot $script:RepoRoot } | Should -Throw '*inside the repository*'
            Resolve-TPRunLedgerPath -Path (Join-Path $script:Tmp 'l.json') -RepoRoot $script:RepoRoot | Should -Be ([System.IO.Path]::GetFullPath((Join-Path $script:Tmp 'l.json')))
        }
        It 'the issue text carries an accepted proposal, labeled as an unverified AI hypothesis, and never a proposed or rejected one' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $id = @($ledger.fingerprints.Keys)[0]
            $p = [ordered]@{ CauseClass = 'MissingPermission'; Hypothesis = 'HYPOTHESIS-TEXT | pipe'; NextCheck = 'NEXT-CHECK-TEXT'; Evidence = @('F1', 'R2'); Confidence = 'medium' }
            $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $id -Proposal $p -Model 'claude-opus-5-5'
            ConvertTo-TPLedgerIssueText -Ledger $ledger -FingerprintId $id | Should -Not -Match 'HYPOTHESIS-TEXT|AI hypothesis'
            Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $id -ProposalId (Get-CurrentProposalId $ledger $id) -State 'Rejected' -Note 'no'
            ConvertTo-TPLedgerIssueText -Ledger $ledger -FingerprintId $id | Should -Not -Match 'HYPOTHESIS-TEXT|AI hypothesis'
            Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $id -ProposalId (Get-CurrentProposalId $ledger $id) -State 'Accepted'
            $md = ConvertTo-TPLedgerIssueText -Ledger $ledger -FingerprintId $id
            $md | Should -Match '## AI hypothesis \(not verified\)'
            $md | Should -Match 'claude-opus-5-5'
            $md | Should -Match 'MissingPermission'
            $md | Should -Match ([regex]::Escape('HYPOTHESIS-TEXT \| pipe'))
            $md | Should -Match 'NEXT-CHECK-TEXT'
        }
    }

    Context 'Order, logs still being written, pruning and partial runs' {
        It 'the counts follow when the runs happened, not the order they are added in (every order of four runs)' {
            $d = New-RunDir
            # Failing, clean, failing, clean: in time order.
            $logs = @(foreach ($c in @($script:CaFailing, $script:CaClean, $script:CaFailing, $script:CaClean)) { Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($c)) })
            $t = @($logs | ForEach-Object { (Get-TPRunSummary -Log $_).StartedAt })
            for ($i = 1; $i -lt $t.Count; $i++) { [string]::CompareOrdinal($t[$i], $t[$i - 1]) | Should -BeGreaterThan 0 }
            $sec = Get-TPRunFingerprintId -Kind 'SectionFailed' -Subject 'AAD-CAPolicies'
            $expected = "FirstSeen=$($t[0]) LastSeen=$($t[2]) RunCount=2 CleanRunsSince=1 LastCleanRun=$($t[3])"
            $orders = @(Get-Orders 4)
            $orders.Count | Should -Be 24
            foreach ($order in $orders) {
                $ledger = New-TPRunLedger
                foreach ($i in $order) { $null = Add-TPRunLogToLedger -Ledger $ledger -Log $logs[$i] }
                $f = $ledger.fingerprints[$sec]
                "FirstSeen=$($f['FirstSeen']) LastSeen=$($f['LastSeen']) RunCount=$($f['RunCount']) CleanRunsSince=$($f['CleanRunsSince']) LastCleanRun=$($f['LastCleanRun'])" |
                    Should -Be $expected -Because "logs added in the order $($order -join ',')"
            }
        }
        It 'a newer failing run then an older clean one: no clean run, and LastSeen stays on the newer run' {
            $d = New-RunDir
            $clean = Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($script:CaClean))
            $fail = Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($script:CaFailing))
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log $fail
            $r = Add-TPRunLogToLedger -Ledger $ledger -Log $clean
            @($r.Clean).Count | Should -Be 0
            foreach ($f in $ledger.fingerprints.Values) {
                $f['CleanRunsSince'] | Should -Be 0
                $f['LastSeen'] | Should -Be (Get-TPRunSummary -Log $fail).StartedAt
                $f['LastCleanRun'] | Should -Be ''
            }
        }
        It 'an older failing run added late moves FirstSeen back and leaves LastSeen and the clean count alone' {
            $d = New-RunDir
            $old = Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($script:CaFailing) -Version '4.14.1')
            $fail = Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($script:CaFailing) -Version '4.14.2')
            $clean = Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($script:CaClean))
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log $fail
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log $clean
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log $old
            foreach ($f in $ledger.fingerprints.Values) {
                $f['FirstSeen'] | Should -Be (Get-TPRunSummary -Log $old).StartedAt
                $f['LastSeen'] | Should -Be (Get-TPRunSummary -Log $fail).StartedAt
                $f['FirstToolVersion'] | Should -Be '4.14.1'
                $f['LastToolVersion'] | Should -Be '4.14.2'
                $f['RunCount'] | Should -Be 2
                $f['CleanRunsSince'] | Should -Be 1
                [string]::CompareOrdinal([string]$f['FirstSeen'], [string]$f['LastSeen']) | Should -BeLessOrEqual 0
            }
        }
        It 'a log its run is still writing is not added; once the run ends, it is added as Completed with no RunInterrupted' {
            $p = New-RunLog -Dir (New-RunDir) -Collectors @($script:CaClean) -LeaveOpen
            $ledger = New-TPRunLedger
            $r1 = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path $p)
            $r1.Added | Should -BeFalse
            $r1.Deferred | Should -BeTrue
            $ledger.runs.Count | Should -Be 0
            $ledger.fingerprints.Count | Should -Be 0
            Write-TPRunEvent -Name 'phase.end' -Data ([ordered]@{ phase = 'collect' })
            Stop-TPRunLog -ExitCode 0 -Outcome 'Completed'
            $r2 = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path $p)
            $r2.Added | Should -BeTrue
            $ledger.runs[0]['Outcome'] | Should -Be 'Completed'
            @($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'RunInterrupted' }).Count | Should -Be 0
        }
        It 'a log with no run.end is deferred while it was written within the window, and added as Interrupted once it is older' {
            $p = New-RunLog -Dir (New-RunDir) -Collectors @($script:Users, @{ Label = $script:CA; Hang = $true }) -Ended $false -Recent
            $ledger = New-TPRunLedger
            (Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path $p)).Deferred | Should -BeTrue
            (Get-Item -LiteralPath $p).LastWriteTimeUtc = [datetime]::UtcNow.AddHours(-($script:TPRunLogInProgressHours + 1))
            $r = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path $p)
            $r.Added | Should -BeTrue
            $r.Summary['Outcome'] | Should -Be 'Interrupted'
            @($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'RunInterrupted' }).Count | Should -Be 1
        }
        It 'pruning the run summaries never lets a run be added twice, and Add returns the summary it built' {
            $cap = $script:TPRunLedgerMaxRuns
            $script:TPRunLedgerMaxRuns = 3
            try {
                $d = New-RunDir
                $logs = @(1..5 | ForEach-Object { Read-TPRunLogFile -Path (New-RunLog -Dir $d -Collectors @($script:CaFailing)) })
                $ledger = New-TPRunLedger
                foreach ($log in $logs) {
                    $r = Add-TPRunLogToLedger -Ledger $ledger -Log $log
                    $r.Added | Should -BeTrue
                    $r.Summary['RunId'] | Should -Be $log.RunId
                    $r.Summary['Outcome'] | Should -Be 'Completed'
                }
                $ledger.runs.Count | Should -Be 3
                @($ledger.ingestedRunIds).Count | Should -Be 5
                foreach ($log in $logs) { (Add-TPRunLogToLedger -Ledger $ledger -Log $log).Added | Should -BeFalse }
                foreach ($f in $ledger.fingerprints.Values) { $f['RunCount'] | Should -Be 5 }
                # The record of runs added survives a save and read.
                $path = Join-Path (New-RunDir) 'run-ledger.json'
                Save-TPRunLedger -Ledger $ledger -Path $path
                $back = Read-TPRunLedger -Path $path
                @($back.ingestedRunIds).Count | Should -Be 5
                foreach ($log in $logs) { (Add-TPRunLogToLedger -Ledger $back -Log $log).Added | Should -BeFalse }
            } finally { $script:TPRunLedgerMaxRuns = $cap }
        }
        It 'a step that ran only some of the functions behind a fingerprint counts no clean run for it (<Label>)' -ForEach @(
            @{ Label = 'PIM schedules and access reviews'; Functions = @('Invoke-TPCollectAADPIM', 'Invoke-TPCollectAADIdentityGovernance'); Partial = @('Invoke-TPCollectAADIdentityGovernance'); Family = 'AAD-PIM' }
            @{ Label = 'Organization and transport settings'; Functions = @('Invoke-TPCollectEXOMailboxConfig', 'Invoke-TPCollectEXOConnectionFilter'); Partial = @('Invoke-TPCollectEXOMailboxConfig'); Family = 'EXO-ConnectionFilter' }
        ) {
            $full = @{ Label = $Label; Functions = $Functions; Outcome = 'Issues'; Coverage = [ordered]@{ $Family = 'Failed' } }
            $part = @{ Label = $Label; Functions = $Partial; Outcome = 'Ok' }
            $fixed = @{ Label = $Label; Functions = $Functions; Outcome = 'Ok'; Coverage = [ordered]@{ $Family = 'Collected' } }
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($full)))
            $id = Get-TPRunFingerprintId -Kind 'SectionFailed' -Subject $Family
            $partial = [ordered]@{ Authentication = 'Interactive'; ControlSelection = $true }
            $r = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($part) -Settings $partial))
            @($r.Clean) | Should -Not -Contain $id
            $ledger.fingerprints[$id]['CleanRunsSince'] | Should -Be 0
            $r = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($fixed)))
            @($r.Clean) | Should -Contain $id
            $ledger.fingerprints[$id]['CleanRunsSince'] | Should -Be 1
        }
        It 'a partial run counts no clean run for a run-level fingerprint; a full run that ended does' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:Users) -EvaluateSources ([ordered]@{ 'Evaluator-AAD' = 1 })))
            $id = Get-TPRunFingerprintId -Kind 'ExceptionSource' -Subject 'Evaluator-AAD'
            $ledger.fingerprints.Contains($id) | Should -BeTrue
            $partial = [ordered]@{ Authentication = 'Interactive'; ControlSelection = $true }
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:Users) -Settings $partial))
            $ledger.fingerprints[$id]['CleanRunsSince'] | Should -Be 0
            # A run whose log does not say whether it was partial is not counted either.
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:Users) -Settings ([ordered]@{ Authentication = 'Interactive' })))
            $ledger.fingerprints[$id]['CleanRunsSince'] | Should -Be 0
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:Users)))
            $ledger.fingerprints[$id]['CleanRunsSince'] | Should -Be 1
        }
    }

    Context 'No tenant data' {
        It 'a tenant-shaped string handed to the run log never reaches the ledger or the issue text' {
            $settings = [ordered]@{ Authentication = 'Interactive'; Note = 'admin@contoso.onmicrosoft.com' }
            $tenantCa = @{ Label = $script:CA; Outcome = 'Failed'; Coverage = [ordered]@{ 'contoso.com' = 'Failed' }; Sources = [ordered]@{ '0b7e1a52-9c1d-4f6e-8a3b-2d5c7e9f1a04' = 1 } }
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($tenantCa) -Settings $settings))
            $path = Join-Path (New-RunDir) 'run-ledger.json'
            Save-TPRunLedger -Ledger $ledger -Path $path
            $text = Get-Content -LiteralPath $path -Raw
            foreach ($id in $ledger.fingerprints.Keys) { $text += ConvertTo-TPLedgerIssueText -Ledger $ledger -FingerprintId $id }
            $text | Should -Not -Match 'contoso'
            $text | Should -Not -Match '0b7e1a52'
            $text | Should -Not -Match '@'
        }
        It 'the issue text prints a field only when it has the field''s shape: a hand-edited ledger reaches it as [withheld] (#493)' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            # Every kind a real run writes prints with nothing withheld.
            foreach ($id in $ledger.fingerprints.Keys) { ConvertTo-TPLedgerIssueText -Ledger $ledger -FingerprintId $id | Should -Not -Match 'withheld' }
            $id = @($ledger.fingerprints.Keys)[0]
            $f = $ledger.fingerprints[$id]
            $f['Subject'] = 'Sync for contoso.com'
            $f['Collector'] = 'admin@contoso.example'
            $f['ToolVersions'] = @('4.14.3', 'tenant contoso')
            $f['RunIds'] = @('0b7e1a52-9c1d-4f6e-8a3b-2d5c7e9f1a04')
            $f['FirstSeen'] = 'yesterday at contoso'
            $f['Kind'] = 'Contoso'
            $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $id -Proposal ([ordered]@{ CauseClass = 'ToolDefect'; Hypothesis = 'h'; NextCheck = 'n'; Evidence = @('F1'); Confidence = 'low' }) -Model 'm'
            $cur = Get-TPLedgerCurrentProposal -Fingerprint $f
            $cur['Model'] = 'contoso model'
            $cur['Confidence'] = 'contoso'
            $cur['EvidenceMap'] = @([ordered]@{ Ref = 'F1'; Kind = 'Fingerprint'; FingerprintId = 'contoso.com' })
            Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $id -ProposalId (Get-CurrentProposalId $ledger $id) -State 'Accepted'
            $md = ConvertTo-TPLedgerIssueText -Ledger $ledger -FingerprintId $id
            $md | Should -Not -Match 'contoso'
            $md | Should -Not -Match '0b7e1a52'
            $md | Should -Match ([regex]::Escape('| Tool versions | 4.14.3, \[withheld\] |'))
            $md | Should -Match ([regex]::Escape('# Run ledger: [withheld]'))
        }
        It 'the issue text escapes a subject for Markdown and says nothing was filed' {
            $ledger = New-TPRunLedger
            $pipe = @{ Label = 'Step | with pipe'; Outcome = 'Failed' }
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($pipe)))
            $id = @($ledger.fingerprints.Keys)[0]
            $md = ConvertTo-TPLedgerIssueText -Ledger $ledger -FingerprintId $id
            $md | Should -Match ([regex]::Escape("| Fingerprint | $id |"))
            $md | Should -Match ([regex]::Escape('Step \| with pipe'))
            $md | Should -Match 'Nothing was filed automatically'
        }
    }

    Context 'Invoke-TPRunLedger.ps1' {
        BeforeAll {
            $script:Entry = Join-Path $script:RepoRoot 'Invoke-TPRunLedger.ps1'
            function Invoke-Entry([string[]] $Arguments) {
                $out = & pwsh -NoProfile -NonInteractive -File $script:Entry @Arguments 2>&1
                return [pscustomobject]@{ Code = $LASTEXITCODE; Output = ($out | Out-String) }
            }
        }
        It 'Update, List, Promote and Dismiss work end to end and file nothing' {
            $logs = New-RunDir
            $null = New-RunLog -Dir $logs -Collectors @($script:CaFailing)
            $null = New-RunLog -Dir $logs -Collectors @($script:CaClean)
            $ledgerPath = Join-Path (New-RunDir) 'run-ledger.json'

            $u = Invoke-Entry @('-Path', $logs, '-LedgerPath', $ledgerPath)
            $u.Code | Should -Be 0 -Because $u.Output
            $u.Output | Should -Match '2 run log\(s\) read, 2 new run\(s\) added'
            $ledger = Read-TPRunLedger -Path $ledgerPath
            $ledger.runs.Count | Should -Be 2
            # Oldest first: the failing run came first, so the clean one counted clean.
            foreach ($f in $ledger.fingerprints.Values) { $f['CleanRunsSince'] | Should -Be 1 }

            # Running it again adds nothing.
            $again = Invoke-Entry @('-Path', $logs, '-LedgerPath', $ledgerPath)
            $again.Code | Should -Be 0
            $again.Output | Should -Match '0 new run\(s\) added'

            $l = Invoke-Entry @('-Action', 'List', '-LedgerPath', $ledgerPath)
            $l.Code | Should -Be 0
            $l.Output | Should -Match 'SectionFailed: AAD-CAPolicies'

            $id = @($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'SectionFailed' })[0]['Id']
            $issue = Join-Path (New-RunDir) 'issue.md'
            $p = Invoke-Entry @('-Action', 'Promote', '-Fingerprint', $id, '-LedgerPath', $ledgerPath, '-OutFile', $issue)
            $p.Code | Should -Be 0 -Because $p.Output
            Get-Content -LiteralPath $issue -Raw | Should -Match ([regex]::Escape($id))
            (Read-TPRunLedger -Path $ledgerPath).fingerprints[$id]['Status'] | Should -Be 'Promoted'

            $other = @($ledger.fingerprints.Keys | Where-Object { $_ -ne $id })[0]
            $d = Invoke-Entry @('-Action', 'Dismiss', '-Fingerprint', $other, '-LedgerPath', $ledgerPath, '-Reason', 'expected')
            $d.Code | Should -Be 0
            (Read-TPRunLedger -Path $ledgerPath).fingerprints[$other]['Status'] | Should -Be 'Dismissed'
            (Invoke-Entry @('-Action', 'List', '-LedgerPath', $ledgerPath)).Output | Should -Not -Match ([regex]::Escape($other))
        }
        It 'Accept and Reject decide the current proposal; List shows its cause and state and a promoted fingerprint''s outcome' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $id = @($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'SectionFailed' })[0]['Id']
            $other = @($ledger.fingerprints.Values | Where-Object { $_['Kind'] -eq 'GraphStatus' })[0]['Id']
            $null = Add-TPLedgerProposal -Ledger $ledger -FingerprintId $id -Proposal ([ordered]@{ CauseClass = 'MissingPermission'; Hypothesis = 'h'; NextCheck = 'n'; Evidence = @('F1'); Confidence = 'low' }) -Model 'm'
            $ledgerPath = Join-Path (New-RunDir) 'run-ledger.json'
            Save-TPRunLedger -Ledger $ledger -Path $ledgerPath

            $pid0 = Get-CurrentProposalId $ledger $id
            $l = Invoke-Entry @('-Action', 'List', '-LedgerPath', $ledgerPath)
            $l.Output | Should -Match ([regex]::Escape($id) + '.*proposal ' + [regex]::Escape($pid0) + ': MissingPermission, Proposed')
            # The owner reads the hypothesis before deciding (#493).
            $l.Output | Should -Match 'hypothesis: h'

            # Accept and Reject name the proposal (#493).
            $n = Invoke-Entry @('-Action', 'Accept', '-Fingerprint', $id, '-LedgerPath', $ledgerPath)
            $n.Code | Should -Be 4
            $n.Output | Should -Match 'needs -ProposalId'
            $n.Output | Should -Match 'Nothing was written'
            $stale = Invoke-Entry @('-Action', 'Accept', '-Fingerprint', $id, '-ProposalId', 'P-00000000', '-LedgerPath', $ledgerPath)
            $stale.Code | Should -Be 4
            $stale.Output | Should -Match ([regex]::Escape("current proposal for $id is $pid0"))
            $r = Invoke-Entry @('-Action', 'Reject', '-Fingerprint', $id, '-ProposalId', $pid0, '-LedgerPath', $ledgerPath)
            $r.Code | Should -Be 4
            $r.Output | Should -Match 'reason'
            (Invoke-Entry @('-Action', 'Reject', '-Fingerprint', $other, '-ProposalId', $pid0, '-LedgerPath', $ledgerPath, '-Reason', 'x')).Code | Should -Be 4
            (Get-TPLedgerCurrentProposal -Fingerprint (Read-TPRunLedger -Path $ledgerPath).fingerprints[$id])['State'] | Should -Be 'Proposed'
            $r = Invoke-Entry @('-Action', 'Reject', '-Fingerprint', $id, '-ProposalId', $pid0, '-LedgerPath', $ledgerPath, '-Reason', 'the app has the scope')
            $r.Code | Should -Be 0 -Because $r.Output
            (Get-TPLedgerCurrentProposal -Fingerprint (Read-TPRunLedger -Path $ledgerPath).fingerprints[$id])['State'] | Should -Be 'Rejected'
            $a = Invoke-Entry @('-Action', 'Accept', '-Fingerprint', $id, '-ProposalId', $pid0, '-LedgerPath', $ledgerPath)
            $a.Code | Should -Be 0 -Because $a.Output
            (Get-TPLedgerCurrentProposal -Fingerprint (Read-TPRunLedger -Path $ledgerPath).fingerprints[$id])['State'] | Should -Be 'Accepted'

            $issue = Join-Path (New-RunDir) 'issue.md'
            $null = Invoke-Entry @('-Action', 'Promote', '-Fingerprint', $id, '-LedgerPath', $ledgerPath, '-OutFile', $issue)
            Get-Content -LiteralPath $issue -Raw | Should -Match 'AI hypothesis \(not verified\)'
            (Invoke-Entry @('-Action', 'List', '-All', '-LedgerPath', $ledgerPath)).Output | Should -Match 'no run of its collector since it was promoted'
        }
        It 'two folders updated in turn give the counts of the order the runs happened (a batch client''s folder)' {
            $x = New-RunDir; $y = New-RunDir
            $null = New-RunLog -Dir $y -Collectors @($script:CaClean)
            $failPath = New-RunLog -Dir $x -Collectors @($script:CaFailing)
            $ledgerPath = Join-Path (New-RunDir) 'run-ledger.json'
            (Invoke-Entry @('-Path', $x, '-LedgerPath', $ledgerPath)).Code | Should -Be 0
            (Invoke-Entry @('-Path', $y, '-LedgerPath', $ledgerPath)).Code | Should -Be 0
            $ledger = Read-TPRunLedger -Path $ledgerPath
            foreach ($f in $ledger.fingerprints.Values) {
                $f['CleanRunsSince'] | Should -Be 0
                $f['LastSeen'] | Should -Be (Get-TPRunSummary -Log (Read-TPRunLogFile -Path $failPath)).StartedAt
            }
        }
        It 'Update adds a run whose summary was pruned only once, and leaves a log still being written for later' {
            $cap = $script:TPRunLedgerMaxRuns
            $script:TPRunLedgerMaxRuns = 3
            try {
                $logs = New-RunDir
                $paths = @(1..5 | ForEach-Object { New-RunLog -Dir $logs -Collectors @($script:CaFailing) })
                $ledger = New-TPRunLedger
                foreach ($p in $paths) { $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path $p) }
                $ledgerPath = Join-Path (New-RunDir) 'run-ledger.json'
                Save-TPRunLedger -Ledger $ledger -Path $ledgerPath
            } finally { $script:TPRunLedgerMaxRuns = $cap }
            $null = New-RunLog -Dir $logs -Collectors @($script:CaFailing) -LeaveOpen
            try {
                $u = Invoke-Entry @('-Path', $logs, '-LedgerPath', $ledgerPath)
            } finally { Close-TPRunLogFile }
            $u.Code | Should -Be 0 -Because $u.Output
            $u.Output | Should -Match '6 run log\(s\) read, 0 new run\(s\) added'
            $u.Output | Should -Match '1 run log\(s\) still being written'
            foreach ($f in (Read-TPRunLedger -Path $ledgerPath).fingerprints.Values) { $f['RunCount'] | Should -Be 5 }
        }
        It 'exits 2 when the folder has no run log, and writes no ledger' {
            $ledgerPath = Join-Path (New-RunDir) 'run-ledger.json'
            $r = Invoke-Entry @('-Path', (New-RunDir), '-LedgerPath', $ledgerPath)
            $r.Code | Should -Be 2
            Test-Path -LiteralPath $ledgerPath | Should -BeFalse
        }
        It 'refuses a ledger inside the repository (exit 4) and an unknown fingerprint (exit 4)' {
            $inside = Join-Path $script:RepoRoot 'output' 'run-ledger-test.json'
            $r = Invoke-Entry @('-Action', 'List', '-LedgerPath', $inside)
            $r.Code | Should -Be 4
            $r.Output | Should -Match 'inside the repository'
            Test-Path -LiteralPath $inside | Should -BeFalse
            # Refused when the parameter is bound (PowerShell's own exit code, 1), before anything is read.
            $t = Invoke-Entry @('-Action', 'List', '-LedgerPath', (Join-Path (New-RunDir) '..' 'l.json'))
            $t.Code | Should -Not -Be 0
            $t.Output | Should -Match 'traversal'
            $u = Invoke-Entry @('-Action', 'Dismiss', '-Fingerprint', 'FP-0000000000', '-LedgerPath', (Join-Path (New-RunDir) 'l.json'))
            $u.Code | Should -Be 4
        }
        It 'every documented refusal exits 4, says why and writes nothing (#493)' {
            $ledger = New-TPRunLedger
            $null = Add-TPRunLogToLedger -Ledger $ledger -Log (Read-TPRunLogFile -Path (New-RunLog -Dir (New-RunDir) -Collectors @($script:CaFailing)))
            $id = @($ledger.fingerprints.Keys)[0]
            $ledgerPath = Join-Path (New-RunDir) 'run-ledger.json'
            Save-TPRunLedger -Ledger $ledger -Path $ledgerPath
            $before = Get-Content -LiteralPath $ledgerPath -Raw
            $cases = @(
                @{ Args = @('-Action', 'Dismiss', '-Fingerprint', $id); Says = 'needs a reason' }
                @{ Args = @('-Action', 'Dismiss', '-Fingerprint', $id, '-Reason', ' '); Says = 'needs a reason' }
                @{ Args = @('-Action', 'Dismiss'); Says = 'Dismiss needs -Fingerprint' }
                @{ Args = @('-Action', 'Promote'); Says = 'Promote needs -Fingerprint' }
                @{ Args = @('-Action', 'Accept'); Says = 'Accept needs -Fingerprint' }
                @{ Args = @('-Action', 'Reject', '-Fingerprint', $id, '-ProposalId', 'P-00000000', '-Reason', 'r'); Says = 'no proposal' }
                @{ Args = @('-Action', 'Promote', '-Fingerprint', $id, '-OutFile', (Join-Path (New-RunDir) 'missing' 'i.md')); Says = 'folder for -OutFile does not exist' }
            )
            foreach ($c in $cases) {
                $r = Invoke-Entry (@($c.Args) + @('-LedgerPath', $ledgerPath))
                $r.Code | Should -Be 4 -Because ($c.Args -join ' ')
                $r.Output | Should -Match ([regex]::Escape($c.Says)) -Because ($c.Args -join ' ')
                $r.Output | Should -Match 'Nothing was written' -Because ($c.Args -join ' ')
                Get-Content -LiteralPath $ledgerPath -Raw | Should -Be $before -Because ($c.Args -join ' ')
            }
            # Refused by PowerShell before the script runs: a malformed ID or an unknown action.
            foreach ($bad in @(@('-Action', 'Accept', '-Fingerprint', $id, '-ProposalId', 'P-XYZ'), @('-Action', 'Promote', '-Fingerprint', 'fp-1'), @('-Action', 'Erase'))) {
                (Invoke-Entry (@($bad) + @('-LedgerPath', $ledgerPath))).Code | Should -Be 1 -Because ($bad -join ' ')
            }
            # A ledger that is not one: 4, and left as it is.
            $other = Join-Path (New-RunDir) 'other.json'
            Set-Content -LiteralPath $other -Value '{"ControlId":"AAD-1.1"}'
            $r = Invoke-Entry @('-Action', 'List', '-LedgerPath', $other)
            $r.Code | Should -Be 4
            $r.Output | Should -Match 'could not be read'
            # Promote writes the issue text owner-only through the safe writer, after the ledger.
            $issue = Join-Path (New-RunDir) 'issue.md'
            $p = Invoke-Entry @('-Action', 'Promote', '-Fingerprint', $id, '-OutFile', $issue, '-LedgerPath', $ledgerPath)
            $p.Code | Should -Be 0 -Because $p.Output
            Test-Path -LiteralPath $issue | Should -BeTrue
            if (-not $IsWindows) { ([int](Get-Item -LiteralPath $issue).UnixFileMode -band 0x3F) | Should -Be 0 }
        }
    }

    Context 'Wiring' {
        It 'the entry script imports through the shared entry helper and never calls Graph, Exchange or a web API' {
            $text = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPRunLedger.ps1') -Raw
            $text | Should -Match 'Import-TPEntryModule -ScriptDir \$scriptDir -ProfileName '''' -Loader'
            $text | Should -Not -Match 'Invoke-MgGraphRequest|Invoke-TPGraphRequest|Connect-|Invoke-RestMethod|Invoke-WebRequest'
            $lib = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib' 'Get-TPRunLedger.ps1') -Raw
            $lib | Should -Not -Match 'Invoke-MgGraphRequest|Invoke-TPGraphRequest|Invoke-RestMethod|Invoke-WebRequest'
        }
        It 'the entry script''s help and DEPLOYMENT.md state the in-progress window the ledger uses' {
            foreach ($file in 'Invoke-TPRunLedger.ps1', 'DEPLOYMENT.md') {
                $text = (Get-Content -LiteralPath (Join-Path $script:RepoRoot $file) -Raw) -replace '\s+', ' '
                $text | Should -Match ([regex]::Escape("in the last $($script:TPRunLogInProgressHours) hours")) -Because $file
            }
        }
    }
}
