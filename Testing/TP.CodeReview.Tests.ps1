#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
#
# TP.CodeReview.Tests.ps1
#
# Purpose: Pins the development-time code review (tools/Invoke-TPCodeReview.ps1,
#   AI/Get-TPCodeReviewSource.ps1, AI/New-TPCodeReviewRequest.ps1,
#   AI/Read-TPCodeReviewResult.ps1, AI/Invoke-TPAIBatch.ps1): Plan sends
#   nothing and builds byte-identical requests from one tree; the cache
#   breakpoints, the custom_ids and the output schema follow the API's rules;
#   only allowlisted tracked source is read; Submit refuses a batch over the cap
#   or without a key and never writes the key; Collect keys results by
#   custom_id, counts every failed request as not reviewed, accepts enums in any
#   case, computes the cost from usage and deletes the batch unless told not to;
#   the verify stage reads record_verdict, treats a missing call as unresolved,
#   continues a paused request with its content unchanged and records a web
#   search error; -ChangedSince selects on a fixture repository.
#
# No network: every test mocks Invoke-WebRequest (and Start-Sleep). No key: a
# fake one is set in an environment variable for the Submit and Collect tests.
# Data consumed: the repository's tracked source (read-only) and fixtures in
# TestDrive. Graph scopes / cmdlets used: none.

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'Lib' 'ConvertTo-TPMarkdownSafe.ps1')
    . (Join-Path $script:RepoRoot 'Lib' 'Set-TPSensitiveFileAcl.ps1')
    . (Join-Path $script:RepoRoot 'Lib' 'Initialize-TPEntryScript.ps1')
    . (Join-Path $script:RepoRoot 'Lib' 'Split-TPCollectorDependency.ps1')
    . (Join-Path $script:RepoRoot 'tools' 'Test-TPNoClientData.ps1') -DefinitionsOnly
    foreach ($f in 'Get-TPAIConfig.ps1', 'Invoke-TPAIClaude.ps1', 'Invoke-TPAIBatch.ps1', 'Get-TPCodeReviewSource.ps1', 'New-TPCodeReviewRequest.ps1', 'Read-TPCodeReviewResult.ps1') {
        . (Join-Path $script:RepoRoot 'AI' $f)
    }
    $script:Entry = Join-Path $script:RepoRoot 'tools' 'Invoke-TPCodeReview.ps1'
    # Three small evaluators in two part-B groups (SharePoint twice, Power Platform once).
    $script:Fns = 'Test-TPControlSPOAppsFromStore,Test-TPControlSPOCustomScript,Test-TPControlPPLPowerApps'
    $script:FakeKey = 'k-cr-FAKEKEY-7f3a9c41'
    # What the fake API sees and answers. A mock body runs inside the entry script,
    # where $script: is that script's own scope, so mocks read and write this table
    # by its unqualified name (found up the call stack), never through $script:.
    $script:CRFake = @{ PlanCalls = 0; SentBody = $null; Results = ''; Status = 'ended'; Key = $script:FakeKey }
    # The configured default model and prices (Config/ai-models.json); the cost arithmetic uses its own price table.
    $script:Models = Get-TPAISupportedModels -RepoRoot $script:RepoRoot
    $script:Prices = $script:Models['Models']
    $script:Model = [string]$script:Models['DefaultModel']
    $script:Settings = [ordered]@{ Model = $script:Model; Effort = 'high'; MaxOutputTokens = 32000; Prices = $script:Prices }

    $script:Cfg = Join-Path $TestDrive 'ai.json'
    '{ "Enabled": true, "KeySource": { "Type": "Environment", "Name": "TP_CR_TEST_KEY" }, "MaxRetries": 2 }' | Set-Content -LiteralPath $script:Cfg

    function script:Invoke-CR {
        param([hashtable] $Params)
        $global:LASTEXITCODE = 0
        & $script:Entry @Params *>$null
        $global:LASTEXITCODE
    }
    function script:New-ApiResponse {
        param([int] $Status = 200, [AllowNull()] $Content = '', [hashtable] $Headers = @{})
        [pscustomobject]@{ StatusCode = $Status; Headers = $Headers; Content = $Content }
    }
    function script:Read-Json { param([string] $Path) ConvertFrom-TPCodeReviewJson -Json ([System.IO.File]::ReadAllText($Path)) }
    function script:Get-Lines { param([string] $Path) @([System.IO.File]::ReadAllText($Path) -split "`n" | Where-Object { $_ }) }
    function script:Copy-Run { param([string] $From, [string] $Name) $to = Join-Path $TestDrive $Name; Copy-Item -LiteralPath $From -Destination $to -Recurse; $to }
    function script:New-Finding {
        param([hashtable] $Override = @{})
        $f = [ordered]@{ title = 'Empty list read as clean'; defect_class = 'empty_is_not_clean'; verdict_effect = 'false_pass'; file = 'Evaluators/x.ps1'; line = 12
            code_quote = 'if (-not $list) {'; failure_scenario = 'The read failed and returned an empty list.'; depends_on_microsoft_behavior = ''
            suggested_test = 'Feed a Failed section and expect NotApplicable.'; confidence = 'high' }
        foreach ($k in $Override.Keys) { $f[$k] = $Override[$k] }
        $f
    }
    function script:New-Answer {
        param([string] $Fn, [object[]] $Findings = @(), [hashtable] $Override = @{})
        $a = [ordered]@{ function_name = $Fn; control_ids = @('SPO-2.3'); verdict_paths_examined = @([ordered]@{ state = 'Gap'; on_input = 'the setting is on' }); findings = @($Findings); not_assessed = @() }
        foreach ($k in $Override.Keys) { $a[$k] = $Override[$k] }
        ConvertTo-Json -Compress -Depth 20 -InputObject $a
    }
    function script:New-ResultLine {
        param([string] $Id, [string] $Type = 'succeeded', [object[]] $Content = @(), [string] $StopReason = 'end_turn',
            [System.Collections.IDictionary] $Usage = ([ordered]@{ input_tokens = 100; output_tokens = 50 }), [string] $Model = $script:Model)
        $result = [ordered]@{ type = $Type }
        if ($Type -eq 'succeeded') { $result.message = [ordered]@{ id = 'msg_1'; type = 'message'; role = 'assistant'; model = $Model; content = @($Content); stop_reason = $StopReason; usage = $Usage } }
        if ($Type -eq 'errored') { $result.error = [ordered]@{ type = 'error'; error = [ordered]@{ type = 'invalid_request_error'; message = 'max_tokens: too large' } } }
        ConvertTo-Json -Compress -Depth 30 -InputObject ([ordered]@{ custom_id = $Id; result = $result })
    }
    function script:New-TextBlock { param([string] $Text) [ordered]@{ type = 'text'; text = $Text } }
    function script:New-BatchJson {
        param([string] $Status = 'in_progress')
        ConvertTo-Json -Compress -InputObject ([ordered]@{ id = 'msgbatch_test01'; type = 'message_batch'; processing_status = $Status
                request_counts = [ordered]@{ processing = 0; succeeded = 3; errored = 0; canceled = 0; expired = 0 }
                created_at = '2026-12-10T10:00:00Z'; expires_at = '2026-12-11T10:00:00Z'; ended_at = $null; results_url = 'https://api.anthropic.com/v1/messages/batches/msgbatch_test01/results' })
    }
    # The whole API, faked: create, status, results, delete.
    function script:Set-FakeApi {
        param([string] $ResultsText, [string] $Status = 'ended')
        $script:CRFake.Results = $ResultsText; $script:CRFake.Status = $Status
        Mock Invoke-WebRequest {
            if ("$Method" -eq 'Post') { return (New-ApiResponse -Content (New-BatchJson)) }
            if ("$Method" -eq 'Delete') { return (New-ApiResponse -Content '{"id":"msgbatch_test01","type":"message_batch_deleted"}') }
            if ($Uri -like '*/results') { return (New-ApiResponse -Content ([System.Text.Encoding]::UTF8.GetBytes($CRFake.Results))) }
            return (New-ApiResponse -Content (New-BatchJson -Status $CRFake.Status))
        }
    }

    # One plan of the three functions, built twice from the same tree. A call to the
    # network would be counted here (and fail the plan).
    Mock Invoke-WebRequest { $CRFake.PlanCalls++; throw 'must not be called' }
    $script:Run1 = Join-Path $TestDrive 'run1'
    $script:Run2 = Join-Path $TestDrive 'run2'
    $script:PlanExit1 = Invoke-CR @{ EvaluatorFunction = $script:Fns; RunDirectory = $script:Run1 }
    $script:PlanExit2 = Invoke-CR @{ EvaluatorFunction = $script:Fns; RunDirectory = $script:Run2 }
    $script:Lines = @(Get-Lines (Join-Path $script:Run1 'requests.jsonl'))
    $script:Requests = @($script:Lines | ForEach-Object { ConvertFrom-TPCodeReviewJson -Json $_ })
    $script:Manifest = Read-Json (Join-Path $script:Run1 'manifest.json')
}

Describe 'Code review: Plan' {
    It 'sends nothing and writes only requests.jsonl, manifest.json and estimate.json' {
        $script:PlanExit1 | Should -Be 0
        @(Get-ChildItem -LiteralPath $script:Run1 | ForEach-Object Name | Sort-Object) | Should -Be @('estimate.json', 'manifest.json', 'requests.jsonl')
        $script:CRFake.PlanCalls | Should -Be 0
        $script:Lines.Count | Should -Be 3
        $script:Manifest.RequestCount | Should -Be 3
    }

    It 'two builds from the same tree write byte-identical request files' {
        $script:PlanExit2 | Should -Be 0
        $a = [System.IO.File]::ReadAllBytes((Join-Path $script:Run1 'requests.jsonl'))
        $b = [System.IO.File]::ReadAllBytes((Join-Path $script:Run2 'requests.jsonl'))
        $a.Length | Should -BeGreaterThan 1000
        [System.Linq.Enumerable]::SequenceEqual($a, $b) | Should -BeTrue
        $script:Manifest.RequestsSha256 | Should -Be (Get-TPCodeReviewSha256 -Bytes $a)
    }

    It 'orders requests by part B, then function name, and marks the first of each group' {
        @($script:Requests | ForEach-Object { $_.custom_id }) | Should -Be @('rv-Test-TPControlSPOAppsFromStore', 'rv-Test-TPControlSPOCustomScript', 'rv-Test-TPControlPPLPowerApps')
        @($script:Manifest.Requests | ForEach-Object { $_.FirstInGroup }) | Should -Be @($true, $false, $true)
        $script:Requests[0].params.messages[0].content[0].text | Should -BeExactly $script:Requests[1].params.messages[0].content[0].text
        $script:Requests[0].params.system[0].text | Should -BeExactly $script:Requests[2].params.system[0].text
    }

    It 'puts a one-hour cache breakpoint on part A and part B only (two of the four allowed)' {
        foreach ($r in $script:Requests) {
            $found = [System.Collections.Generic.List[string]]::new()
            $walk = {
                param($node, [string] $path)
                if ($node -is [System.Collections.IDictionary]) {
                    foreach ($k in $node.Keys) { if ($k -ceq 'cache_control') { $found.Add($path) } else { & $walk $node[$k] "$path.$k" } }
                } elseif ($node -is [System.Array]) { for ($i = 0; $i -lt $node.Count; $i++) { & $walk $node[$i] "$path[$i]" } }
            }
            & $walk $r '$'
            @($found) | Should -Be @('$.params.system[0]', '$.params.messages[0].content[0]')
            $r.params.system[0].cache_control.type | Should -BeExactly 'ephemeral'
            $r.params.system[0].cache_control.ttl | Should -BeExactly '1h'
            $r.params.messages[0].content[0].cache_control.ttl | Should -BeExactly '1h'
            @($r.params.messages[0].content).Count | Should -Be 3
        }
    }

    It 'gives every request a unique custom_id the Batches API accepts' {
        $ids = @($script:Requests | ForEach-Object { $_.custom_id })
        foreach ($id in $ids) { $id | Should -Match '\A[a-zA-Z0-9_-]{1,64}\z' }
        @($ids | Sort-Object -Unique).Count | Should -Be $ids.Count
        $used = [System.Collections.Generic.HashSet[string]]::new()
        $long = New-TPCodeReviewCustomId -Prefix 'rv-' -Name ('Test-TP' + ('X' * 80)) -Used $used
        $long | Should -Match '\A[a-zA-Z0-9_-]{1,64}\z'
        $again = New-TPCodeReviewCustomId -Prefix 'rv-' -Name ('Test-TP' + ('X' * 80)) -Used $used
        $again | Should -Not -Be $long
        $again | Should -Match '\A[a-zA-Z0-9_-]{1,64}\z'
    }

    It 'sends no fallbacks, stream, temperature, top_p, top_k, assistant prefill or forced tool_choice' {
        foreach ($r in $script:Requests) {
            foreach ($k in 'fallbacks', 'stream', 'temperature', 'top_p', 'top_k', 'speed', 'tool_choice', 'tools') { $r.params.Contains($k) | Should -BeFalse -Because $k }
            @($r.params.messages | ForEach-Object { $_.role }) | Should -Be @('user')
            $r.params.thinking.type | Should -BeExactly 'adaptive'
            $r.params.output_config.effort | Should -BeExactly 'high'
            $r.params.output_config.format.type | Should -BeExactly 'json_schema'
            $r.params.max_tokens | Should -Be 32000
        }
    }

    It 'closes every object of the output schemas, requires every property and uses no unsupported keyword' {
        $allowed = @('type', 'properties', 'required', 'additionalProperties', 'items', 'enum', 'description')
        $check = {
            param($s, [string] $path)
            foreach ($k in $s.Keys) { $k | Should -BeIn $allowed -Because "$path uses '$k'" }
            if ($s['type'] -ceq 'object') {
                $s['additionalProperties'] | Should -BeExactly $false -Because $path
                @($s['required'] | Sort-Object) | Should -Be @($s['properties'].Keys | Sort-Object) -Because $path
                foreach ($p in $s['properties'].Keys) { & $check $s['properties'][$p] "$path.$p" }
            }
            if ($s['type'] -ceq 'array') { & $check $s['items'] "$path[]" }
            $s['type'] | Should -BeIn @('object', 'array', 'string', 'integer', 'boolean', 'number')
        }
        & $check $script:Requests[0].params.output_config.format.schema '$'
        & $check (ConvertFrom-TPCodeReviewJson -Json (ConvertTo-TPCodeReviewJson -InputObject (Get-TPCodeReviewVerdictSchema))) 'record_verdict'
    }

    It 'numbers every quoted line and quotes the function from its own file' {
        $c = $script:Requests[0].params.messages[0].content[1].text
        $src = $script:Manifest.Requests[0].Source
        $c | Should -Match ([regex]::Escape("===== $($src.Path), lines "))
        $fileLines = [System.IO.File]::ReadAllLines((Join-Path $script:RepoRoot $src.Path))
        $c | Should -Match ([regex]::Escape("$($src.StartLine)| $($fileLines[$src.StartLine - 1])"))
        foreach ($l in ($c -split "`n")) { if ($l -and $l -notmatch '\A=====' -and $l -notmatch '\A\d+\| ') { $l | Should -BeNullOrEmpty } }
    }

    It 'lists every file sent with its git blob id and the HEAD commit' {
        $script:Manifest.Head | Should -Be (& git -C $script:RepoRoot rev-parse HEAD)
        $index = @{}
        foreach ($e in ((& git -C $script:RepoRoot ls-files -s -z) -split "`0")) { if ($e -match '\A\d{6} ([0-9a-f]+) 0\t(.+)\z') { $index[$Matches[2]] = $Matches[1] } }
        @($script:Manifest.FilesSent).Count | Should -BeGreaterThan 10
        foreach ($f in $script:Manifest.FilesSent) {
            $f.Blob | Should -Be $index[$f.Path] -Because $f.Path
            $f.Bytes | Should -Be ([System.IO.FileInfo]::new((Join-Path $script:RepoRoot $f.Path))).Length
        }
        $sentPaths = @($script:Manifest.FilesSent | ForEach-Object { $_.Path })
        foreach ($r in $script:Manifest.Requests) { foreach ($p in @($r.FilesPartB) + @($r.FilesPartC)) { $sentPaths | Should -Contain $p } }
        foreach ($p in @($script:Manifest.PartA.Files)) { $sentPaths | Should -Contain $p }
        $ix = Get-TPCodeReviewRepoIndex -RepoRoot $script:RepoRoot
        foreach ($p in $sentPaths) { Get-TPCodeReviewPathRefusal -Index $ix -Path $p | Should -BeNullOrEmpty }
    }

    It 'writes the estimate with its label, its basis and the prices date' {
        $e = Read-Json (Join-Path $script:Run1 'estimate.json')
        $e.Label | Should -BeExactly 'list-price estimate; your invoice is the authority'
        $e.PricesAsOf | Should -Be (Get-TPAISupportedModels -RepoRoot $script:RepoRoot)['PricesAsOf']
        $sum = 0.0; foreach ($r in $script:Manifest.Requests) { $sum += $r.WorstCaseUsd }
        $e.WorstCaseUsd | Should -Be ([math]::Round($sum, 4))
        $e.ExpectedUsd | Should -BeLessThan $e.WorstCaseUsd
        $e.SpendLimit | Should -Match 'workspace spend limit'
    }

    It 'refuses a run folder inside the repository but outside output/, a .. segment and a folder that is not empty' {
        $inRepo = Join-Path $script:RepoRoot 'Lib' 'cr-run-should-not-exist'
        Invoke-CR @{ EvaluatorFunction = 'Test-TPControlSPOAppsFromStore'; RunDirectory = $inRepo } | Should -Be 4
        Test-Path -LiteralPath $inRepo | Should -BeFalse
        Invoke-CR @{ EvaluatorFunction = 'Test-TPControlSPOAppsFromStore'; RunDirectory = (Join-Path $TestDrive 'a' '..' 'b') } | Should -Be 4
        Test-Path -LiteralPath (Join-Path $TestDrive 'b') | Should -BeFalse
        Invoke-CR @{ EvaluatorFunction = 'Test-TPControlSPOAppsFromStore'; RunDirectory = $script:Run1 } | Should -Be 4
    }

    It 'refuses a control, workload or function the catalog does not hold' {
        Invoke-CR @{ ControlId = 'AAD-999.9'; RunDirectory = (Join-Path $TestDrive 'bad1') } | Should -Be 4
        Invoke-CR @{ Workload = 'XYZ'; RunDirectory = (Join-Path $TestDrive 'bad2') } | Should -Be 4
        Invoke-CR @{ EvaluatorFunction = 'Test-TPNoSuchFunction'; RunDirectory = (Join-Path $TestDrive 'bad3') } | Should -Be 4
        Invoke-CR @{ Model = 'claude-not-listed'; EvaluatorFunction = 'Test-TPControlSPOAppsFromStore'; RunDirectory = (Join-Path $TestDrive 'bad4') } | Should -Be 4
    }
}

Describe 'Code review: what may be read' {
    BeforeAll {
        $script:Index = Get-TPCodeReviewRepoIndex -RepoRoot $script:RepoRoot
        # A fixture repository: one tracked file, one untracked, one tracked link.
        $script:Fx = Join-Path $TestDrive 'guard-fixture'
        $null = New-Item -ItemType Directory -Path (Join-Path $script:Fx 'Lib') -Force
        & git -C $script:Fx init -q 2>$null
        Set-Content -LiteralPath (Join-Path $script:Fx 'Lib' 'Tracked.ps1') -Value 'function Get-TPTracked { 1 }'
        Set-Content -LiteralPath (Join-Path $script:Fx 'Lib' 'Untracked.ps1') -Value 'function Get-TPUntracked { 2 }'
        $null = New-Item -ItemType SymbolicLink -Path (Join-Path $script:Fx 'Lib' 'Link.ps1') -Target (Join-Path $script:Fx 'Lib' 'Tracked.ps1') -ErrorAction SilentlyContinue
        & git -C $script:Fx add Lib/Tracked.ps1 Lib/Link.ps1 2>$null
        & git -C $script:Fx -c user.email=t@example.com -c user.name=t commit -q -m init 2>$null
        $script:FxIndex = Get-TPCodeReviewRepoIndex -RepoRoot $script:Fx
    }

    It 'refuses output/, a results file, a security scan folder and anything outside the allowlist' {
        Get-TPCodeReviewPathRefusal -Index $script:Index -Path 'output/contoso-20261201-100000-results.json' | Should -Match 'client-data rules'
        Get-TPCodeReviewPathRefusal -Index $script:Index -Path 'Testing/contoso-20261201-100000-results.json' | Should -Match 'client-data rules'
        Get-TPCodeReviewPathRefusal -Index $script:Index -Path 'Lib/output/x.ps1' | Should -Match 'client-data rules'
        Get-TPCodeReviewPathRefusal -Index $script:Index -Path 'CLAUDE-SECURITY-20261201/report.md' | Should -Match 'security scan'
        Get-TPCodeReviewPathRefusal -Index $script:Index -Path 'README.md' | Should -Match 'outside the allowlist'
        Get-TPCodeReviewPathRefusal -Index $script:Index -Path 'Config/clients.json' | Should -Match 'outside the allowlist'
        Get-TPCodeReviewPathRefusal -Index $script:Index -Path 'Lib/../README.md' | Should -Match 'plain repository-relative'
        Get-TPCodeReviewPathRefusal -Index $script:Index -Path '/etc/passwd' | Should -Match 'plain repository-relative'
        Get-TPCodeReviewPathRefusal -Index $script:Index -Path 'Lib/Add-TPFinding.ps1' | Should -BeNullOrEmpty
        { Read-TPCodeReviewFile -Index $script:Index -Path 'output/contoso-20261201-100000-results.json' } | Should -Throw '*client-data*'
        $script:Index.Refused.Keys | Should -Contain 'output/contoso-20261201-100000-results.json'
    }

    It 'refuses an untracked file and a tracked link, and reads a tracked file' {
        Read-TPCodeReviewFile -Index $script:FxIndex -Path 'Lib/Tracked.ps1' | Should -Match 'Get-TPTracked'
        { Read-TPCodeReviewFile -Index $script:FxIndex -Path 'Lib/Untracked.ps1' } | Should -Throw '*not tracked*'
        if (Test-Path -LiteralPath (Join-Path $script:Fx 'Lib' 'Link.ps1')) {
            { Read-TPCodeReviewFile -Index $script:FxIndex -Path 'Lib/Link.ps1' } | Should -Throw '*not a regular file*'
        }
    }

    It 'gives the working copy''s blob ID, which matches the index blob until the file is edited, and again once the edit is staged' {
        $f = Join-Path $script:Fx 'Lib' 'Edited.ps1'
        Set-Content -LiteralPath $f -Value 'function Get-TPEdited { 1 }'
        & git -C $script:Fx add Lib/Edited.ps1 2>$null
        $idx = Get-TPCodeReviewRepoIndex -RepoRoot $script:Fx
        @(Get-TPCodeReviewWorktreeBlob -Index $idx -Paths @('Lib/Edited.ps1'))[0] | Should -BeExactly $idx.Tracked['Lib/Edited.ps1'].Blob
        Add-Content -LiteralPath $f -Value '# an edit not staged'
        @(Get-TPCodeReviewWorktreeBlob -Index $idx -Paths @('Lib/Edited.ps1'))[0] | Should -Not -Be $idx.Tracked['Lib/Edited.ps1'].Blob
        # The code review still quotes the working tree (manifest: ModifiedSinceCommit).
        Read-TPCodeReviewFile -Index $idx -Path 'Lib/Edited.ps1' | Should -Match 'an edit not staged'
        & git -C $script:Fx add Lib/Edited.ps1 2>$null
        $idx = Get-TPCodeReviewRepoIndex -RepoRoot $script:Fx
        @(Get-TPCodeReviewWorktreeBlob -Index $idx -Paths @('Lib/Edited.ps1'))[0] | Should -BeExactly $idx.Tracked['Lib/Edited.ps1'].Blob
        @(Get-TPCodeReviewWorktreeBlob -Index $idx -Paths @()).Count | Should -Be 0
    }

    It 'reuses the client-data rules instead of copying them' {
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'AI' 'Get-TPCodeReviewSource.ps1') -Raw
        $src | Should -Match 'Get-TPNcdForbiddenPathReason'
        $src | Should -Not -Match ([regex]::Escape('-results\.json'))
        $src | Should -Not -Match ([regex]::Escape('pfx|pem'))
    }

    # A suite often names the control in a Context title and not in each It
    # (TMS-2.6 in TP.TeamsTruth.Tests.ps1); its tests were counted as none.
    It 'indexes an It block by a control ID in an enclosing Describe or Context title (was: only its own text)' {
        $root = Join-Path $TestDrive 'test-index-fixture'
        $null = New-Item -ItemType Directory -Path (Join-Path $root 'Testing') -Force
        & git -C $root init -q 2>$null
        Set-Content -LiteralPath (Join-Path $root 'Testing' 'TP.Fx.Tests.ps1') -Value @(
            "Describe 'Fixture suite' {"
            "    Context 'ZZZ-9.1 judges the setting' {"
            "        It 'is Satisfied when it is off' { 1 | Should -Be 1 }"
            "    }"
            "    It 'names ZZZ-9.2 itself' { 1 | Should -Be 1 }"
            "}")
        & git -C $root add -A 2>$null
        & git -C $root -c user.email=t@example.com -c user.name=t commit -q -m init 2>$null
        $ti = Get-TPCodeReviewTestIndex -Index (Get-TPCodeReviewRepoIndex -RepoRoot $root)
        $ti.ItCount | Should -Be 2
        @($ti.ById['ZZZ-9.1']).Count | Should -Be 1
        $ti.ById['ZZZ-9.1'][0].Title | Should -Be 'is Satisfied when it is off'
        @($ti.ById['ZZZ-9.1'][0].Scope) | Should -Be @('Fixture suite', 'ZZZ-9.1 judges the setting')
        @($ti.ById['ZZZ-9.2']).Count | Should -Be 1
        @($ti.ById['ZZZ-9.2'][0].Scope) | Should -Be @('Fixture suite')
        # The case that was missed: the Teams channel-meeting control's It blocks
        # name it only in their Context. The ID is built from parts so that this
        # block is not itself indexed under it and sent with that control's request.
        $real = Get-TPCodeReviewTestIndex -Index $script:Index
        $tms = 'TMS-' + '2.6'
        @($real.ById[$tms] | Where-Object { $_.Path -eq 'Testing/TP.TeamsTruth.Tests.ps1' }).Count | Should -BeGreaterThan 0
        @($real.ById[$tms] | Where-Object { $_.Path -eq 'Testing/TP.CodeReview.Tests.ps1' }).Count | Should -Be 0
    }

    It 'quotes the reviewed function in part C and records a cut it makes, in the request and the manifest' {
        $fi = Get-TPCodeReviewFunctionIndex -Index $script:Index -Folders @('Lib', 'Evaluators')
        $cm = Get-TPCodeReviewCollectorMap -Index $script:Index
        $cat = Get-TPCodeReviewCatalog -Index $script:Index
        $ti = Get-TPCodeReviewTestIndex -Index $script:Index
        $sel = @(Select-TPCodeReviewFunction -Catalog $cat -EvaluatorFunction @('Test-TPControlSPOCustomScript'))
        $saved = $script:TPCRCaps.EvaluatorBytes
        try {
            $script:TPCRCaps.EvaluatorBytes = 400
            $plan = New-TPCodeReviewReviewPlan -Index $script:Index -FunctionIndex $fi -CollectorMap $cm -Catalog $cat -TestIndex $ti -Functions $sel -Settings $script:Settings
        } finally { $script:TPCRCaps.EvaluatorBytes = $saved }
        $note = @($plan.Entries[0].Truncated | Where-Object { $_ -match '\Atruncated: lines \d+-\d+ of \d+-\d+ of Evaluators/' })
        $note.Count | Should -Be 1
        (Get-TPCodeReviewRequestText -RequestLine $plan.Lines[0] -Part C) | Should -Match ([regex]::Escape($note[0]))
        # Every note the real plan recorded is written into its request.
        for ($i = 0; $i -lt $script:Lines.Count; $i++) { foreach ($n in @($script:Manifest.Requests[$i].Truncated)) { $script:Lines[$i] | Should -Match ([regex]::Escape($n)) } }
    }
}

Describe 'Code review: Submit' {
    BeforeEach { $env:TP_CR_TEST_KEY = $null; Mock Start-Sleep {} }
    AfterEach { $env:TP_CR_TEST_KEY = $null }

    It 'refuses without -MaxCostUsd and above it, before reading the configuration' {
        Mock Invoke-WebRequest { throw 'must not be called' }
        Mock Get-TPAIConfig { throw 'must not be read' }
        $run = Copy-Run $script:Run1 'sub-cap'
        Invoke-CR @{ Action = 'Submit'; RunDirectory = $run; ConfigPath = $script:Cfg } | Should -Be 4
        Invoke-CR @{ Action = 'Submit'; RunDirectory = $run; ConfigPath = $script:Cfg; MaxCostUsd = 0.01 } | Should -Be 4
        Test-Path -LiteralPath (Join-Path $run 'state.json') | Should -BeFalse
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        Should -Invoke Get-TPAIConfig -Times 0 -Exactly
    }

    It 'refuses when the API is off or no key is configured, and sends nothing' {
        Mock Invoke-WebRequest { throw 'must not be called' }
        $run = Copy-Run $script:Run1 'sub-nokey'
        Invoke-CR @{ Action = 'Submit'; RunDirectory = $run; ConfigPath = (Join-Path $TestDrive 'missing.json'); MaxCostUsd = 100 } | Should -Be 1
        Invoke-CR @{ Action = 'Submit'; RunDirectory = $run; ConfigPath = $script:Cfg; MaxCostUsd = 100 } | Should -Be 1
        Test-Path -LiteralPath (Join-Path $run 'state.json') | Should -BeFalse
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
    }

    It 'refuses a request file changed after it was planned' {
        Mock Invoke-WebRequest { throw 'must not be called' }
        $env:TP_CR_TEST_KEY = $script:FakeKey
        $run = Copy-Run $script:Run1 'sub-changed'
        $p = Join-Path $run 'requests.jsonl'
        [System.IO.File]::WriteAllText($p, ([System.IO.File]::ReadAllText($p) -replace 'rv-Test-TPControlPPLPowerApps', 'rv-Test-TPControlPPLPowerAppz'))
        Invoke-CR @{ Action = 'Submit'; RunDirectory = $run; ConfigPath = $script:Cfg; MaxCostUsd = 100 } | Should -Be 4
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
    }

    It 'creates one batch from the planned bytes, records its id and never writes the key' {
        $env:TP_CR_TEST_KEY = $script:FakeKey
        $script:CRFake.SentBody = $null
        Mock Invoke-WebRequest { $CRFake.SentBody = [System.Text.Encoding]::UTF8.GetString($Body); New-ApiResponse -Content (New-BatchJson) } -ParameterFilter {
            $Uri -eq 'https://api.anthropic.com/v1/messages/batches' -and "$Method" -eq 'Post' -and $Headers['x-api-key'] -ceq $CRFake.Key -and $Headers['anthropic-version'] -eq '2026-10-21' -and $ContentType -eq 'application/json'
        }
        Mock Invoke-WebRequest { throw 'unexpected call' }
        $run = Copy-Run $script:Run1 'sub-ok'
        Invoke-CR @{ Action = 'Submit'; RunDirectory = $run; ConfigPath = $script:Cfg; MaxCostUsd = 100 } | Should -Be 0
        $script:CRFake.SentBody | Should -BeExactly ('{"requests":[' + ((Get-Lines (Join-Path $run 'requests.jsonl')) -join ',') + ']}')
        $state = Read-Json (Join-Path $run 'state.json')
        $state.Rounds[0].BatchId | Should -BeExactly 'msgbatch_test01'
        $state.Rounds[0].Round | Should -Be 1
        foreach ($f in Get-ChildItem -LiteralPath $run -File) { [System.IO.File]::ReadAllText($f.FullName) | Should -Not -Match ([regex]::Escape($script:FakeKey)) -Because $f.Name }
        # Never twice.
        Invoke-CR @{ Action = 'Submit'; RunDirectory = $run; ConfigPath = $script:Cfg; MaxCostUsd = 100 } | Should -Be 4
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter { "$Method" -eq 'Post' }
    }

    It 'records a create whose answer was lost and does not retry it' {
        $env:TP_CR_TEST_KEY = $script:FakeKey
        Mock Invoke-WebRequest { throw [System.TimeoutException]::new("timed out; x-api-key: $($CRFake.Key)") }
        $run = Copy-Run $script:Run1 'sub-lost'
        Invoke-CR @{ Action = 'Submit'; RunDirectory = $run; ConfigPath = $script:Cfg; MaxCostUsd = 100 } | Should -Be 3
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly
        $state = Read-Json (Join-Path $run 'state.json')
        $state.Rounds[0].OutcomeUnknown | Should -BeTrue
        [System.IO.File]::ReadAllText((Join-Path $run 'state.json')) | Should -Not -Match ([regex]::Escape($script:FakeKey))
        Invoke-CR @{ Action = 'Submit'; RunDirectory = $run; ConfigPath = $script:Cfg; MaxCostUsd = 100 } | Should -Be 4
    }
}

Describe 'Code review: Collect' {
    BeforeAll {
        $script:Ids = @($script:Requests | ForEach-Object { $_.custom_id })
        function script:New-SubmittedRun {
            param([string] $Name)
            $run = Copy-Run $script:Run1 $Name
            $state = [ordered]@{ Stage = 'Review'; PlannedAt = 'x'; Rounds = @([ordered]@{ Round = 1; BatchId = 'msgbatch_test01'; RequestsFile = 'requests.jsonl'; Collected = $false; Deleted = $false }) }
            Set-Content -LiteralPath (Join-Path $run 'state.json') -Value (ConvertTo-Json -Depth 5 -InputObject $state)
            $run
        }
    }
    BeforeEach { $env:TP_CR_TEST_KEY = $script:FakeKey; Mock Start-Sleep {} }
    AfterEach { $env:TP_CR_TEST_KEY = $null }

    It 'keys results by custom_id in any order, writes findings and report, and deletes the batch' {
        $finding = New-Finding
        $lines = @(
            (New-ResultLine -Id $script:Ids[2] -Content @(New-TextBlock (New-Answer -Fn 'Test-TPControlPPLPowerApps')))
            (New-ResultLine -Id $script:Ids[0] -Content @(New-TextBlock (New-Answer -Fn 'Test-TPControlSPOAppsFromStore' -Findings @($finding))))
            (New-ResultLine -Id $script:Ids[1] -Content @(New-TextBlock (New-Answer -Fn 'Test-TPControlSPOCustomScript')))
        )
        Set-FakeApi -ResultsText ($lines -join "`n")
        $run = New-SubmittedRun 'col-ok'
        Invoke-CR @{ Action = 'Collect'; RunDirectory = $run; ConfigPath = $script:Cfg } | Should -Be 0
        $f = Read-Json (Join-Path $run 'findings.json')
        @($f.Items | ForEach-Object { $_.status }) | Should -Be @('reviewed', 'reviewed', 'reviewed')
        @($f.Items | ForEach-Object { $_.custom_id }) | Should -Be $script:Ids
        @($f.Items[0].findings).Count | Should -Be 1
        $f.Items[0].findings[0].title | Should -BeExactly 'Empty list read as clean'
        $md = [System.IO.File]::ReadAllText((Join-Path $run 'report.md'))
        $md | Should -Match ([regex]::Escape('AI review finding: unverified until a failing test reproduces it.'))
        $md | Should -Match 'no findings returned'
        $md | Should -Not -Match '(?i)\bclean result\b|no issues found|\bcompliant\b'
        (Read-Json (Join-Path $run 'state.json')).Rounds[0].Deleted | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $run 'results.raw.jsonl') | Should -BeTrue
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter { "$Method" -eq 'Delete' -and $Uri -eq 'https://api.anthropic.com/v1/messages/batches/msgbatch_test01' }
        foreach ($x in Get-ChildItem -LiteralPath $run -File) { [System.IO.File]::ReadAllText($x.FullName) | Should -Not -Match ([regex]::Escape($script:FakeKey)) -Because $x.Name }
    }

    It 'keeps the batch with -KeepBatch' {
        Set-FakeApi -ResultsText ((New-ResultLine -Id $script:Ids[0] -Content @(New-TextBlock (New-Answer -Fn 'Test-TPControlSPOAppsFromStore'))))
        $run = New-SubmittedRun 'col-keep'
        Invoke-CR @{ Action = 'Collect'; RunDirectory = $run; ConfigPath = $script:Cfg; KeepBatch = $true } | Should -Be 3
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly -ParameterFilter { "$Method" -eq 'Delete' }
        (Read-Json (Join-Path $run 'state.json')).Rounds[0].Deleted | Should -BeFalse
    }

    It 'counts errored, expired, canceled, refused, truncated, invalid and missing results as not reviewed' {
        $outcomes = [ordered]@{
            errored   = (New-ResultLine -Id 'rv-a' -Type 'errored')
            expired   = (New-ResultLine -Id 'rv-a' -Type 'expired')
            canceled  = (New-ResultLine -Id 'rv-a' -Type 'canceled')
            refused   = (New-ResultLine -Id 'rv-a' -Content @(New-TextBlock '') -StopReason 'refusal')
            truncated = (New-ResultLine -Id 'rv-a' -Content @(New-TextBlock '{"function_name":') -StopReason 'max_tokens')
            invalid   = (New-ResultLine -Id 'rv-a' -Content @(New-TextBlock 'not json'))
            missing   = $null
        }
        $entry = [ordered]@{ CustomId = 'rv-a'; Function = 'Test-TPControlSPOAppsFromStore' }
        foreach ($k in $outcomes.Keys) {
            $o = Get-TPCodeReviewReviewOutcome -Line $outcomes[$k] -Entry $entry -Settings $script:Settings
            $o.Status | Should -BeExactly $k
            $o.Answer | Should -BeNullOrEmpty
            $o.Reason | Should -Not -BeNullOrEmpty
        }
        # An answer the schema refuses: a missing field, an extra property, an unknown enum value, a string line, another function.
        $bad = @(
            (New-Answer -Fn 'Test-TPControlSPOAppsFromStore' -Override @{ not_assessed = $null }) -replace ',"not_assessed":null', ''
            (New-Answer -Fn 'Test-TPControlSPOAppsFromStore' -Override @{ extra = 1 })
            (New-Answer -Fn 'Test-TPControlSPOAppsFromStore' -Findings @(New-Finding @{ verdict_effect = 'catastrophic' }))
            (New-Answer -Fn 'Test-TPControlSPOAppsFromStore' -Findings @(New-Finding @{ line = '12' }))
            (New-Answer -Fn 'Test-TPControlSomethingElse')
        )
        foreach ($b in $bad) {
            $o = Get-TPCodeReviewReviewOutcome -Line (New-ResultLine -Id 'rv-a' -Content @(New-TextBlock $b)) -Entry $entry -Settings $script:Settings
            $o.Status | Should -BeExactly 'invalid' -Because $b
        }
        # The same through the entry script: the report lists them as not reviewed.
        Set-FakeApi -ResultsText ((New-ResultLine -Id $script:Ids[0] -Type 'expired'), (New-ResultLine -Id $script:Ids[1] -Content @(New-TextBlock '') -StopReason 'refusal') -join "`n")
        $run = New-SubmittedRun 'col-bad'
        Invoke-CR @{ Action = 'Collect'; RunDirectory = $run; ConfigPath = $script:Cfg } | Should -Be 3
        $f = Read-Json (Join-Path $run 'findings.json')
        @($f.Items | ForEach-Object { $_.status }) | Should -Be @('expired', 'refused', 'missing')
        $f.Coverage.ByStatus.reviewed | Should -Be 0
        $md = [System.IO.File]::ReadAllText((Join-Path $run 'report.md'))
        $md | Should -Match '### Not reviewed \(3\)'
        $md | Should -Match 'That is not a clean result'
    }

    It 'lists every request whose source was cut, with its note, in the coverage section' {
        Set-FakeApi -ResultsText (New-ResultLine -Id $script:Ids[0] -Content @(New-TextBlock (New-Answer -Fn 'Test-TPControlSPOAppsFromStore')))
        $run = New-SubmittedRun 'col-cut'
        $mp = Join-Path $run 'manifest.json'
        $m = Read-Json $mp
        $m.Requests[0].Truncated = @('truncated: 2 of 9 It blocks included')
        Set-Content -LiteralPath $mp -Value (ConvertTo-Json -Depth 40 -InputObject $m)
        Invoke-CR @{ Action = 'Collect'; RunDirectory = $run; ConfigPath = $script:Cfg } | Should -Be 3
        $md = [System.IO.File]::ReadAllText((Join-Path $run 'report.md'))
        $md | Should -Match '### Source cut to fit \(1\)'
        $md | Should -Match ([regex]::Escape("($($script:Ids[0])): truncated: 2 of 9 It blocks included"))
        (Read-Json (Join-Path $run 'findings.json')).Coverage.InputTruncated | Should -Be 1
    }

    It 'reads a result line that is not valid text as not reviewed, never a crash' {
        # An unpaired surrogate is valid JSON but no .NET string (found by the fuzzer).
        $line = '{"custom_id":"rv-a","result":{"type":"succeeded","message":{"\ud800":1,"content":[{"type":"text","text":"\udc00"}],"stop_reason":"end_turn"}}}'
        $o = Get-TPCodeReviewReviewOutcome -Line $line -Entry ([ordered]@{ CustomId = 'rv-a'; Function = 'Test-TPControlSPOAppsFromStore' }) -Settings $script:Settings
        $o.Status | Should -BeExactly 'other'
        $o.Reason | Should -BeExactly 'the result line could not be read'
        (Get-TPCodeReviewVerifyOutcome -Line $line -Settings $script:Settings).Verdict | Should -BeExactly 'unresolved'
        # Negative token counts never lower the cost.
        (Get-TPCodeReviewUsage -Message ([ordered]@{ usage = [ordered]@{ input_tokens = -5000L; output_tokens = 10L } })).input_tokens | Should -Be 0
    }

    It 'accepts enum values in another case and returns them in the schema casing' {
        $a = New-Answer -Fn 'test-tpcontrolspoappsfromstore' -Findings @(New-Finding @{ defect_class = 'Empty_Is_Not_Clean'; verdict_effect = 'FALSE_PASS'; confidence = 'High' }) -Override @{ verdict_paths_examined = @(@{ state = 'notapplicable'; on_input = 'x' }) }
        $o = Get-TPCodeReviewReviewOutcome -Line (New-ResultLine -Id 'rv-a' -Content @(New-TextBlock $a)) -Entry ([ordered]@{ CustomId = 'rv-a'; Function = 'Test-TPControlSPOAppsFromStore' }) -Settings $script:Settings
        $o.Status | Should -BeExactly 'reviewed'
        $o.Answer.findings[0].defect_class | Should -BeExactly 'empty_is_not_clean'
        $o.Answer.findings[0].verdict_effect | Should -BeExactly 'false_pass'
        $o.Answer.findings[0].confidence | Should -BeExactly 'high'
        $o.Answer.verdict_paths_examined[0].state | Should -BeExactly 'NotApplicable'
    }

    It 'computes the cost from usage as hand-computed: base, cache write 2x, cache read 0.1x, output, all x0.5, plus searches' {
        $u = [ordered]@{ input_tokens = 1000L; cache_creation_input_tokens = 2000L; cache_read_input_tokens = 10000L; output_tokens = 500L; web_search_requests = 2L }
        # 0.5 x (1000x4 + 2000x4x2 + 10000x4x0.1 + 500x20) / 1e6 + 2 x 0.01 = 0.5 x 0.034 + 0.02
        $hand = @{ 'test-model' = @{ InputPerMTok = 4.0; OutputPerMTok = 20.0 } }
        Get-TPCodeReviewActualCost -Usage $u -Prices $hand -Model 'test-model' -ServedModel 'test-model' | Should -Be 0.037
        # A served model with no listed price is priced as the requested one.
        Get-TPCodeReviewActualCost -Usage $u -Prices $hand -Model 'test-model' -ServedModel 'test-unlisted' | Should -Be 0.037
        $line = New-ResultLine -Id 'rv-a' -Model 'test-model' -Content @(New-TextBlock (New-Answer -Fn 'Test-TPControlSPOAppsFromStore')) -Usage ([ordered]@{ input_tokens = 1000; cache_creation_input_tokens = 2000; cache_read_input_tokens = 10000; output_tokens = 500; server_tool_use = [ordered]@{ web_search_requests = 2 } })
        $hs = [ordered]@{ Model = 'test-model'; Effort = 'high'; MaxOutputTokens = 32000; Prices = $hand }
        (Get-TPCodeReviewReviewOutcome -Line $line -Entry ([ordered]@{ CustomId = 'rv-a'; Function = 'Test-TPControlSPOAppsFromStore' }) -Settings $hs).CostUsd | Should -Be 0.037
        # The plan's worst case for a request: 0.5 x (tokens x 4 x 2 + max_tokens x 20) / 1e6.
        $json = 'x' * 20000
        (Get-TPCodeReviewRequestCost -Stage Review -ParamsJson $json -ABytes 0 -BBytes 0 -FirstInGroup $true -Prices $hand -Model 'test-model' -MaxOutputTokens 32000).WorstCaseUsd | Should -Be 0.36
    }

    It 'prices a cache read at the model''s own rate: 0.05x on Opus 5.5 and Sonnet 5.5, 0.1x on the others (was: 0.1x for every model)' {
        # Anthropic list prices: a cache read is $0.20 on Opus 5.5's $4 input and $0.10 on Sonnet 5.5's $2.
        $models = (Get-TPAISupportedModels -RepoRoot $script:RepoRoot)['Models']
        (Get-TPAIModelRate -Prices $models -Model 'claude-opus-5-5' -InputTokens 1000).CacheReadMultiplier   | Should -Be 0.05
        (Get-TPAIModelRate -Prices $models -Model 'claude-sonnet-5-5' -InputTokens 1000).CacheReadMultiplier | Should -Be 0.05
        (Get-TPAIModelRate -Prices $models -Model 'claude-haiku-5-5' -InputTokens 1000).CacheReadMultiplier  | Should -Be 0.1
        (Get-TPAIModelRate -Prices $models -Model 'claude-opus-4-8' -InputTokens 1000).CacheReadMultiplier   | Should -Be 0.1
        # Every listed model states it, so none falls back to the general rate unseen.
        foreach ($m in $models.Keys) { $models[$m].Contains('CacheReadMultiplier') | Should -BeTrue -Because $m }

        $hand = @{ 'cached-model' = @{ InputPerMTok = 4.0; OutputPerMTok = 20.0; CacheReadMultiplier = 0.05 } }
        $u = [ordered]@{ input_tokens = 1000L; cache_creation_input_tokens = 2000L; cache_read_input_tokens = 10000L; output_tokens = 500L; web_search_requests = 2L }
        # 0.5 x (1000x4 + 2000x4x2 + 10000x4x0.05 + 500x20) / 1e6 + 2 x 0.01 = 0.5 x 0.032 + 0.02 (0.037 at 0.1x)
        Get-TPCodeReviewActualCost -Usage $u -Prices $hand -Model 'cached-model' -ServedModel 'cached-model' | Should -Be 0.036
        # Expected case of a request that reads parts A and B from the cache: input 20,000 bytes / 2 = 10,000 tokens,
        # A 5,000 + B 3,000 read at 0.05x, the other 2,000 at base, 8,000 output tokens:
        # 0.5 x ((8000x0.05 + 2000) x 4 + 8000 x 20) / 1e6 = 0.0848 (0.0856 at 0.1x).
        $json = 'x' * 20000
        (Get-TPCodeReviewRequestCost -Stage Review -ParamsJson $json -ABytes 10000 -BBytes 6000 -FirstInGroup $false -Prices $hand -Model 'cached-model' -MaxOutputTokens 32000).ExpectedUsd | Should -Be 0.0848
    }

    It 'reports a batch still processing (exit 3) and polls a bounded number of times with -Wait' {
        Set-FakeApi -ResultsText '' -Status 'in_progress'
        $run = New-SubmittedRun 'col-wait'
        Invoke-CR @{ Action = 'Collect'; RunDirectory = $run; ConfigPath = $script:Cfg } | Should -Be 3
        Invoke-CR @{ Action = 'Collect'; RunDirectory = $run; ConfigPath = $script:Cfg; Wait = $true; PollSeconds = 30; WaitMinutes = 1 } | Should -Be 3
        Should -Invoke Start-Sleep -Times 2 -Exactly
        Should -Invoke Invoke-WebRequest -Times 4 -Exactly
        Test-Path -LiteralPath (Join-Path $run 'findings.json') | Should -BeFalse
    }

    It 'escapes model text in the report' {
        $evil = New-Finding @{ title = '<img src=x onerror=alert(1)> [click](https://evil.example) ![i](https://evil.example/i.png)'; code_quote = '`rm -rf /`' }
        Set-FakeApi -ResultsText (New-ResultLine -Id $script:Ids[0] -Content @(New-TextBlock (New-Answer -Fn 'Test-TPControlSPOAppsFromStore' -Findings @($evil))))
        $run = New-SubmittedRun 'col-escape'
        Invoke-CR @{ Action = 'Collect'; RunDirectory = $run; ConfigPath = $script:Cfg } | Should -Be 3
        $md = [System.IO.File]::ReadAllText((Join-Path $run 'report.md'))
        $md | Should -Not -Match '(?<!\\)<img'
        $md | Should -Not -Match '(?<!\\)\[click(?<!\\)\]\('
        $md | Should -Match ([regex]::Escape('\<img'))
    }
}

Describe 'Code review: Verify' {
    BeforeAll {
        # A collected review run with one finding on the first function.
        $env:TP_CR_TEST_KEY = $script:FakeKey
        Mock Start-Sleep {}
        $script:VFinding = New-Finding @{ depends_on_microsoft_behavior = 'The cmdlet returns $null when the setting was never changed.' }
        $script:ReviewRun = Copy-Run $script:Run1 'review-for-verify'
        Set-Content -LiteralPath (Join-Path $script:ReviewRun 'state.json') -Value (ConvertTo-Json -Depth 5 -InputObject ([ordered]@{ Stage = 'Review'; Rounds = @([ordered]@{ Round = 1; BatchId = 'msgbatch_test01'; Collected = $false }) }))
        $ids = @($script:Requests | ForEach-Object { $_.custom_id })
        Set-FakeApi -ResultsText (@(
                (New-ResultLine -Id $ids[0] -Content @(New-TextBlock (New-Answer -Fn 'Test-TPControlSPOAppsFromStore' -Findings @($script:VFinding))))
                (New-ResultLine -Id $ids[1] -Content @(New-TextBlock (New-Answer -Fn 'Test-TPControlSPOCustomScript')))
                (New-ResultLine -Id $ids[2] -Content @(New-TextBlock (New-Answer -Fn 'Test-TPControlPPLPowerApps')))) -join "`n")
        $script:ReviewExit = Invoke-CR @{ Action = 'Collect'; RunDirectory = $script:ReviewRun; ConfigPath = $script:Cfg }
        $script:VerifyRun = Join-Path $TestDrive 'verify1'
        Mock Invoke-WebRequest { throw 'must not be called' }
        $script:VerifyExit = Invoke-CR @{ Stage = 'Verify'; FromRun = $script:ReviewRun; RunDirectory = $script:VerifyRun }
        $script:VLines = @(Get-Lines (Join-Path $script:VerifyRun 'requests.jsonl'))
        $script:VReq = ConvertFrom-TPCodeReviewJson -Json $script:VLines[0]
        $env:TP_CR_TEST_KEY = $null
        function script:New-VerdictCall {
            param([string] $Verdict = 'confirmed', [string[]] $Urls = @('https://learn.microsoft.com/en-us/powershell/module/x'))
            [ordered]@{ type = 'tool_use'; id = 'toolu_1'; name = 'record_verdict'; input = [ordered]@{ verdict = $Verdict; reason = 'The collector writes an empty list on a 403.'; evidence_lines = @('Evaluators/x.ps1:12'); learn_urls = @($Urls); corrected_failure_scenario = '' } }
        }
    }

    It 'plans one request per finding, with the review part C, Learn-only server tools and a strict record_verdict tool' {
        $script:ReviewExit | Should -Be 0
        $script:VerifyExit | Should -Be 0
        $script:VLines.Count | Should -Be 1
        $p = $script:VReq.params
        $script:VReq.custom_id | Should -BeExactly 'vf-Test-TPControlSPOAppsFromStore-1'
        $p.messages[0].content[1].text | Should -BeExactly (Get-TPCodeReviewRequestText -RequestLine $script:Lines[0] -Part C)
        $p.system[0].text | Should -BeExactly $script:Requests[0].params.system[0].text
        $p.messages[0].content[0].text | Should -BeExactly $script:Requests[0].params.messages[0].content[0].text
        $p.messages[0].content[2].text | Should -Match ([regex]::Escape('"depends_on_microsoft_behavior":"The cmdlet returns $null'))
        $p.tool_choice.type | Should -BeExactly 'auto'
        $p.Contains('output_config') | Should -BeTrue
        $p.output_config.Contains('format') | Should -BeFalse
        @($p.tools | ForEach-Object { $_.name }) | Should -Be @('web_search', 'web_fetch', 'record_verdict')
        $p.tools[0].type | Should -BeExactly 'web_search_20260318'
        $p.tools[0].max_uses | Should -Be 3
        @($p.tools[0].allowed_domains) | Should -Be @('learn.microsoft.com')
        $p.tools[1].type | Should -BeExactly 'web_fetch_20260318'
        $p.tools[1].max_content_tokens | Should -Be 20000
        @($p.tools[1].allowed_domains) | Should -Be @('learn.microsoft.com')
        $p.tools[2].strict | Should -BeTrue
        foreach ($k in 'fallbacks', 'stream', 'temperature', 'top_p', 'top_k') { $p.Contains($k) | Should -BeFalse }
        $m = Read-Json (Join-Path $script:VerifyRun 'manifest.json')
        $m.Requests[0].PartAMatchesReview | Should -BeTrue
        $m.Requests[0].PartBMatchesReview | Should -BeTrue
        (Read-Json (Join-Path $script:VerifyRun 'estimate.json')).WorstCaseBasis -join ' ' | Should -Match 'Verify is an estimate'
    }

    It 'reads the verdict from record_verdict, in any case, and keeps only Microsoft Learn https URLs' {
        $content = @(
            [ordered]@{ type = 'server_tool_use'; id = 'srvtoolu_1'; name = 'web_fetch'; input = [ordered]@{ url = 'https://learn.microsoft.com/en-us/powershell/module/x' } }
            [ordered]@{ type = 'web_fetch_tool_result'; tool_use_id = 'srvtoolu_1'; content = [ordered]@{ type = 'web_fetch_result'; url = 'https://learn.microsoft.com/en-us/powershell/module/x' } }
            (New-VerdictCall -Verdict 'Refuted' -Urls @('https://learn.microsoft.com/en-us/powershell/module/x', 'https://learn.microsoft.com/en-us/graph/other', 'http://learn.microsoft.com/x', 'https://evil.example/x', 'https://user@learn.microsoft.com/x'))
        )
        $o = Get-TPCodeReviewVerifyOutcome -Line (New-ResultLine -Id 'vf-a' -Content $content -StopReason 'tool_use') -Settings $script:Settings
        $o.Status | Should -BeExactly 'checked'
        $o.Verdict | Should -BeExactly 'refuted'
        @($o.LearnUrls | ForEach-Object { $_.Url }) | Should -Be @('https://learn.microsoft.com/en-us/powershell/module/x', 'https://learn.microsoft.com/en-us/graph/other')
        @($o.LearnUrls | ForEach-Object { $_.Retrieved }) | Should -Be @($true, $false)
        $o.DroppedUrls | Should -Be 3
    }

    It 'treats a missing call, a refusal, a cut answer and a search that did not run as unresolved' {
        $cases = @(
            (New-ResultLine -Id 'vf-a' -Content @(New-TextBlock 'I think it is real.'))
            (New-ResultLine -Id 'vf-a' -Content @() -StopReason 'refusal')
            (New-ResultLine -Id 'vf-a' -Content @(New-TextBlock 'partial') -StopReason 'max_tokens')
            (New-ResultLine -Id 'vf-a' -StopReason 'tool_use' -Content @(
                    [ordered]@{ type = 'server_tool_use'; id = 'srvtoolu_9'; name = 'web_search'; input = [ordered]@{ query = 'x' } }
                    (New-VerdictCall)))
            (New-ResultLine -Id 'vf-a' -StopReason 'tool_use' -Content @([ordered]@{ type = 'tool_use'; id = 'toolu_1'; name = 'record_verdict'; input = [ordered]@{ verdict = 'maybe' } }))
            (New-ResultLine -Id 'vf-a' -Type 'errored')
            $null
        )
        foreach ($c in $cases) {
            $o = Get-TPCodeReviewVerifyOutcome -Line $c -Settings $script:Settings
            $o.Verdict | Should -BeExactly 'unresolved'
            $o.Status | Should -Not -Be 'checked'
            $o.Reason | Should -Not -BeNullOrEmpty
        }
    }

    It 'records a web search error object and still reads the verdict' {
        $content = @(
            [ordered]@{ type = 'server_tool_use'; id = 'srvtoolu_1'; name = 'web_search'; input = [ordered]@{ query = 'Get-SPOTenant' } }
            [ordered]@{ type = 'web_search_tool_result'; tool_use_id = 'srvtoolu_1'; content = [ordered]@{ type = 'web_search_tool_result_error'; error_code = 'max_uses_exceeded' } }
            (New-VerdictCall -Verdict 'unresolved' -Urls @())
        )
        $o = Get-TPCodeReviewVerifyOutcome -Line (New-ResultLine -Id 'vf-a' -Content $content -StopReason 'tool_use') -Settings $script:Settings
        $o.Status | Should -BeExactly 'checked'
        $o.ToolErrors | Should -Be @('web_search_tool_result: max_uses_exceeded')
    }

    It 'continues a paused request once, with the paused content appended unchanged, and reads the verdict from the continuation' {
        $paused = '[{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{"query":"Get-SPOTenant"}},{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[{"type":"web_search_result","url":"https://learn.microsoft.com/en-us/powershell/module/sharepoint-online/get-spotenant","title":"Get-SPOTenant","encrypted_content":"EqQBCioIAhgCIiQ0NGFlNjc2Yy1iY2Y5LTRhNjQ=","page_age":null}]}]'
        $line1 = '{"custom_id":"' + $script:VReq.custom_id + '","result":{"type":"succeeded","message":{"id":"msg_1","type":"message","role":"assistant","model":"' + $script:Model + '","content":' + $paused + ',"stop_reason":"pause_turn","usage":{"input_tokens":100,"output_tokens":10,"server_tool_use":{"web_search_requests":1}}}}}'
        $o = Get-TPCodeReviewVerifyOutcome -Line $line1 -Settings $script:Settings
        $o.Status | Should -BeExactly 'pending_continuation'
        $o.ContinuationContentJson | Should -BeExactly $paused
        $next = New-TPCodeReviewContinuation -RequestLine $script:VLines[0] -OriginalCustomId $script:VReq.custom_id -NewCustomId 'vf-x-r2' -AssistantContentJson $o.ContinuationContentJson
        $next | Should -Match ([regex]::Escape(',{"role":"assistant","content":' + $paused + '}]}}'))
        $n = ConvertFrom-TPCodeReviewJson -Json $next
        $n.custom_id | Should -BeExactly 'vf-x-r2'
        @($n.params.messages | ForEach-Object { $_.role }) | Should -Be @('user', 'assistant')
        # Nothing else changed: the request up to the messages' end is the original's.
        $orig = $script:VLines[0]
        $next.Substring($next.IndexOf('"params"')) | Should -BeExactly ($orig.Substring($orig.IndexOf('"params"'), $orig.Length - $orig.IndexOf('"params"') - 3) + ',{"role":"assistant","content":' + $paused + '}]}}')
        { New-TPCodeReviewContinuation -RequestLine $script:VLines[0] -OriginalCustomId 'vf-other' -NewCustomId 'x' -AssistantContentJson '[]' } | Should -Throw

        # Through the entry script: Collect plans the round, Submit sends it, Collect reads it.
        $env:TP_CR_TEST_KEY = $script:FakeKey
        try {
            $run = Copy-Run $script:VerifyRun 'verify-pause'
            Set-Content -LiteralPath (Join-Path $run 'state.json') -Value (ConvertTo-Json -Depth 5 -InputObject ([ordered]@{ Stage = 'Verify'; Rounds = @([ordered]@{ Round = 1; BatchId = 'msgbatch_test01'; Collected = $false }) }))
            Set-FakeApi -ResultsText $line1
            Invoke-CR @{ Action = 'Collect'; RunDirectory = $run; ConfigPath = $script:Cfg } | Should -Be 3
            $cont = Read-Json (Join-Path $run 'continuation.json')
            $r2Id = $cont.Map[$script:VReq.custom_id]
            $r2 = @(Get-Lines (Join-Path $run 'requests.round2.jsonl'))
            $r2.Count | Should -Be 1
            $r2[0] | Should -BeExactly (New-TPCodeReviewContinuation -RequestLine $script:VLines[0] -OriginalCustomId $script:VReq.custom_id -NewCustomId $r2Id -AssistantContentJson $paused)
            (Read-Json (Join-Path $run 'findings.json')).Items[0].status | Should -BeExactly 'pending_continuation'
            Invoke-CR @{ Action = 'Submit'; RunDirectory = $run; ConfigPath = $script:Cfg; MaxCostUsd = 100 } | Should -Be 0
            $final = New-ResultLine -Id $r2Id -StopReason 'tool_use' -Content @((New-VerdictCall -Verdict 'confirmed' -Urls @('https://learn.microsoft.com/en-us/powershell/module/sharepoint-online/get-spotenant')))
            Set-FakeApi -ResultsText $final
            Invoke-CR @{ Action = 'Collect'; RunDirectory = $run; ConfigPath = $script:Cfg } | Should -Be 0
            $f = Read-Json (Join-Path $run 'findings.json')
            $f.Items[0].verdict | Should -BeExactly 'confirmed'
            $f.Items[0].rounds | Should -Be 2
            $f.Items[0].learn_urls[0].Retrieved | Should -BeTrue
            $f.Items[0].cost_usd | Should -BeGreaterThan 0.01
            $md = [System.IO.File]::ReadAllText((Join-Path $run 'report.md'))
            $md | Should -Match 'confirmed'
            $md | Should -Match ([regex]::Escape('https://learn.microsoft.com/en-us/powershell/module/sharepoint-online/get-spotenant'))
            foreach ($x in Get-ChildItem -LiteralPath $run -File) { [System.IO.File]::ReadAllText($x.FullName) | Should -Not -Match ([regex]::Escape($script:FakeKey)) -Because $x.Name }
        } finally { $env:TP_CR_TEST_KEY = $null }
        # A second pause after the continuation is unresolved.
        (Get-TPCodeReviewVerifyOutcome -Line $line1 -Settings $script:Settings -Round 2).Verdict | Should -BeExactly 'unresolved'
    }
}

Describe 'Code review: -ChangedSince on a fixture repository' {
    BeforeAll {
        $script:Cs = Join-Path $TestDrive 'changed-fixture'
        foreach ($d in 'Lib', 'Evaluators', 'Collectors/X', 'Config') { $null = New-Item -ItemType Directory -Path (Join-Path $script:Cs $d) -Force }
        function script:Write-Fx { param([string] $Rel, [string] $Text) [System.IO.File]::WriteAllText((Join-Path $script:Cs $Rel), $Text) }
        Write-Fx 'Lib/Helper.ps1' "function Get-TPFxHelper {`n    return 1`n}`n"
        Write-Fx 'Evaluators/Fx.ps1' "function Test-TPFxA {`n    Get-TPFxHelper`n}`n`nfunction Test-TPFxB {`n    return 'b'`n}`n`nfunction Test-TPFxC {`n    return 'c'`n}`n"
        Write-Fx 'Collectors/X/Invoke-TPCollectX.ps1' "function Invoke-TPCollectX {`n    Set-TPRawData -Key 'X-Key' -Value @{}`n}`n"
        $entry = { param($id, $fn, $dep) "    {`n      `"ControlId`": `"$id`",`n      `"Workload`": `"AAD`",`n      `"CollectorDependency`": `"$dep`",`n      `"EvaluatorFunction`": `"$fn`"`n    }" }
        Write-Fx 'Config/controls.json' ("{`n  `"controls`": [`n" + ((& $entry 'AAD-1.1' 'Test-TPFxA' 'Y-Key'), (& $entry 'AAD-1.2' 'Test-TPFxB' 'Y-Key'), (& $entry 'AAD-1.3' 'Test-TPFxC' 'X-Key') -join ",`n") + "`n  ]`n}`n")
        & git -C $script:Cs init -q 2>$null
        & git -C $script:Cs add -A 2>$null
        & git -C $script:Cs -c user.email=t@example.com -c user.name=t commit -q -m base 2>$null
        & git -C $script:Cs branch fxbase 2>$null
        function script:Get-Changed {
            $ix = Get-TPCodeReviewRepoIndex -RepoRoot $script:Cs
            $fi = Get-TPCodeReviewFunctionIndex -Index $ix -Folders @('Lib', 'Evaluators')
            $cm = Get-TPCodeReviewCollectorMap -Index $ix
            $cat = Get-TPCodeReviewCatalog -Index $ix
            $sel = @(Select-TPCodeReviewFunction -Catalog $cat)
            $cand = @(foreach ($s in $sel) { [ordered]@{ Name = $s.Name; Calls = @($fi.ByName[$s.Name].Calls); CollectorFiles = @((Get-TPCodeReviewGroup -Function $s -CollectorMap $cm).CollectorFiles) } })
            Get-TPCodeReviewChangedFunction -Index $ix -Ref 'fxbase' -Functions $cand -FunctionIndex $fi
        }
    }

    It 'selects nothing when nothing changed' {
        @((Get-Changed).Keys).Count | Should -Be 0
    }

    It 'selects a function whose body changed, one whose collector changed and one that calls a changed Lib/ function' {
        Write-Fx 'Evaluators/Fx.ps1' "function Test-TPFxA {`n    Get-TPFxHelper`n}`n`nfunction Test-TPFxB {`n    return 'B changed'`n}`n`nfunction Test-TPFxC {`n    return 'c'`n}`n"
        $r = Get-Changed
        @($r.Keys) | Should -Be @('Test-TPFxB')
        $r['Test-TPFxB'] | Should -Match 'body changed'

        Write-Fx 'Collectors/X/Invoke-TPCollectX.ps1' "function Invoke-TPCollectX {`n    Set-TPRawData -Key 'X-Key' -Value @{ Changed = 1 }`n}`n"
        Write-Fx 'Lib/Helper.ps1' "function Get-TPFxHelper {`n    return 2`n}`n"
        $r = Get-Changed
        @($r.Keys | Sort-Object) | Should -Be @('Test-TPFxA', 'Test-TPFxB', 'Test-TPFxC')
        $r['Test-TPFxA'] | Should -Match 'calls a changed Lib/ function: Get-TPFxHelper'
        $r['Test-TPFxC'] | Should -Match 'collector changed: Collectors/X/Invoke-TPCollectX.ps1'
    }

    It 'refuses something that is not a ref' {
        $ix = Get-TPCodeReviewRepoIndex -RepoRoot $script:Cs
        $fi = Get-TPCodeReviewFunctionIndex -Index $ix -Folders @('Lib', 'Evaluators')
        { Get-TPCodeReviewChangedFunction -Index $ix -Ref '--output=/tmp/x' -Functions @() -FunctionIndex $fi } | Should -Throw '*takes a git ref*'
        { Get-TPCodeReviewChangedFunction -Index $ix -Ref 'no-such-branch' -Functions @() -FunctionIndex $fi } | Should -Throw '*does not name a commit*'
    }
}

# The static boundaries (no module import, no connect code, the dot-sourced files, the
# batch endpoint through the shared transport) are pinned with the commentary's own, in
# TP.AIAnalysis.Tests.ps1, Context 'Static boundaries'.
