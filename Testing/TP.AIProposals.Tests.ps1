#Requires -Version 7.6
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
<#
.SYNOPSIS
    TP.AIProposals.Tests.ps1 — TenantPosture
    Purpose: Pins the AI pass over the run ledger (Invoke-TPAIAnalysis.ps1
             -Category ledger, AI/ConvertTo-TPAIProposalPayload.ps1, ADR 0002):
               - it sends Tier D data only: fingerprints, run summaries by
                 reference and the named collector's tracked source, never a
                 run ID, an owner's note or a tenant-shaped string;
               - one request per collector step, most frequent first, within
                 the request cap, and the rest named as left for a later pass;
               - a proposal is kept only when its fingerprint and every
                 evidence reference it cites were sent, its cause class is on
                 the closed list, and it holds no code block and no fixed or
                 compliance claim;
               - without -Send nothing leaves the machine and the ledger is
                 unchanged; with -Send the kept proposals are recorded as
                 Proposed and nothing else in the ledger changes;
               - a ledger that changed during the pass is never overwritten;
               - assessments and batch runs never call it.
             The network is never reached: Invoke-WebRequest is mocked.
    Data keys consumed: none. Graph scopes / cmdlets: none.
#>

Describe 'AI proposals over the run ledger' {
    BeforeAll {
        # The current proposal's ID, as List shows it; a well-formed placeholder when there is none.
        function Get-CurrentProposalId($L, [string] $F) {
            $c = Get-TPLedgerCurrentProposal -Fingerprint $L.fingerprints[$F]
            if ($c) { Get-TPLedgerProposalId -FingerprintId $F -Proposal $c } else { 'P-00000000' }
        }
        $script:Root = Split-Path -Parent $PSScriptRoot
        foreach ($f in 'ConvertTo-TPMarkdownSafe.ps1', 'Set-TPSensitiveFileAcl.ps1', 'Get-TPCloudEnvironment.ps1', 'Get-TPResourceToken.ps1', 'Invoke-TPGraphRequest.ps1', 'Write-TPRunEvent.ps1', 'Get-TPRunLedger.ps1', 'Split-TPCollectorDependency.ps1', 'Get-TPObjectField.ps1') {
            . (Join-Path $script:Root 'Lib' $f)
        }
        . (Join-Path $script:Root 'tools' 'Test-TPNoClientData.ps1') -DefinitionsOnly
        foreach ($f in 'Get-TPAIConfig.ps1', 'Invoke-TPAIClaude.ps1', 'Test-TPAIResponse.ps1', 'Get-TPCodeReviewSource.ps1', 'ConvertTo-TPAIProposalPayload.ps1') {
            . (Join-Path $script:Root 'AI' $f)
        }
        $script:Entry = Join-Path $script:Root 'Invoke-TPAIAnalysis.ps1'
        $script:Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-aiprop-' + [guid]::NewGuid().ToString('N'))
        [void][System.IO.Directory]::CreateDirectory($script:Tmp)

        function script:New-Dir { $d = Join-Path $script:Tmp ([guid]::NewGuid().ToString('N')); [void][System.IO.Directory]::CreateDirectory($d); $d }

        # One run log through the real writer, with the collector steps given.
        function script:New-Log {
            param([object[]] $Steps, [string] $Version = '4.14.3', [string] $Outcome = 'Completed')
            $dir = New-Dir
            $info = Start-TPRunLog -OutputPath $dir -Mode 'Assessment' -ToolVersion $Version -Settings ([ordered]@{ Authentication = 'Certificate' })
            Write-TPRunEvent -Name 'phase.start' -Data ([ordered]@{ phase = 'collect' })
            foreach ($s in $Steps) {
                # Index reads: the AI files set StrictMode in this scope.
                $cov = if ($s.ContainsKey('Coverage')) { $s['Coverage'] } else { @{} }
                Write-TPRunEvent -Name 'collector.start' -Data ([ordered]@{ label = $s['Label']; functions = @($s['Functions']) })
                Write-TPRunEvent -Name 'collector.end' -Data ([ordered]@{
                        label = $s['Label']; seconds = 2.5; outcome = $s['Outcome']; threw = $false
                        coverage = @(foreach ($k in @($cov.Keys)) { [ordered]@{ family = $k; status = $cov[$k] } })
                        newExceptions = 0; exceptionSources = $(if ($s.ContainsKey('Sources')) { $s['Sources'] } else { [ordered]@{} }); warnings = 0
                        graph = [ordered]@{ requests = 4; failed = 1; failedByStatus = $(if ($s.ContainsKey('Status')) { $s['Status'] } else { [ordered]@{} }) } })
            }
            Write-TPRunEvent -Name 'phase.end' -Data ([ordered]@{ phase = 'collect' })
            Stop-TPRunLog -ExitCode $(if ($Outcome -eq 'Failed') { 4 } else { 0 }) -Outcome $Outcome
            return Read-TPRunLogFile -Path (Join-Path $dir $info.FileName)
        }
        $script:Ca = @{ Label = 'Conditional Access policies'; Functions = @('Invoke-TPCollectAADCAPolicies'); Outcome = 'Failed'
            Coverage = [ordered]@{ 'AAD-CAPolicies' = 'Failed' }; Status = [ordered]@{ '403' = 1 }; Sources = [ordered]@{ 'AAD-CAPolicies' = 1 } }
        $script:Pim = @{ Label = 'PIM schedules and access reviews'; Functions = @('Invoke-TPCollectAADPIM', 'Invoke-TPNoSuchCollector'); Outcome = 'Issues'
            Coverage = [ordered]@{ 'AAD-PIM' = 'Partial' } }

        function script:New-Ledger {
            $l = New-TPRunLedger
            # CA fails three times, PIM is partial once: CA comes first.
            foreach ($i in 1..3) { $null = Add-TPRunLogToLedger -Ledger $l -Log (New-Log -Steps @($script:Ca)) }
            $null = Add-TPRunLogToLedger -Ledger $l -Log (New-Log -Steps @($script:Pim))
            return $l
        }
        function script:New-TestConfig {
            param([hashtable] $Override = @{})
            $c = [ordered]@{ Model = 'claude-opus-5-5'; Effort = 'medium'; KeySourceType = 'Environment'; KeySourceName = 'TP_AI_TEST_KEY'
                MaxRequestsPerRun = 3; MaxInputTokensPerRequest = 150000; MaxOutputTokens = 16000; TimeoutSeconds = 30; MaxRetries = 0
                MaxCostUsdPerRun = 5.0; AllowTenantTier = $false; UseRefusalFallback = $false
                Prices = (Get-TPAISupportedModels -RepoRoot $script:Root)['Models']; PricesAsOf = 'test' }
            foreach ($k in $Override.Keys) { $c[$k] = $Override[$k] }
            return $c
        }
        function script:New-ApiResponse {
            param([int] $Status = 200, [string] $Content = '')
            [pscustomobject]@{ StatusCode = $Status; Headers = @{ 'request-id' = @('req_test') }; Content = $Content }
        }
        function script:New-MessageJson {
            param([string] $Text)
            ConvertTo-Json -Depth 10 -Compress -InputObject ([ordered]@{
                    id = 'msg_test'; type = 'message'; role = 'assistant'; model = 'claude-opus-5-5'; stop_reason = 'end_turn'
                    content = @(@{ type = 'text'; text = $Text }); usage = @{ input_tokens = 1000; output_tokens = 500 } })
        }
        function script:New-Proposal {
            param([hashtable] $Override = @{})
            $p = [ordered]@{ fingerprint_ref = 'F1'; cause_class = 'MissingPermission'; hypothesis = 'The 403 on the policy read suggests the app lacks Policy.Read.All.'
                next_check = 'Read the Graph error body for the 403 in the results file of run R1.'; evidence_refs = @('F1', 'R1', 'S1'); confidence = 'medium' }
            foreach ($k in $Override.Keys) { $p[$k] = $Override[$k] }
            return $p
        }
    }
    AfterAll {
        Close-TPRunLogFile
        if (Test-Path -LiteralPath $script:Tmp) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }

    Context 'What is sent' {
        BeforeAll {
            $script:Ledger = New-Ledger
            $script:Pass = ConvertTo-TPAIProposalPayload -Ledger $script:Ledger -RepoRoot $script:Root -MaxRequests 3
        }
        It 'one request per collector step, most frequent first' {
            @($script:Pass.Requests).Count | Should -Be 2
            $script:Pass.Requests[0].Collector | Should -Be 'Conditional Access policies'
            $script:Pass.Requests[1].Collector | Should -Be 'PIM schedules and access reviews'
            @($script:Pass.Requests[0].Payload.fingerprints).Count | Should -Be 4
            $script:Pass.Requests[0].Payload.fingerprints[0].runCount | Should -Be 3
            $script:Pass.LeftOver | Should -Be 0
        }
        It 'keeps within the request cap and counts what is left for a later pass' {
            $one = ConvertTo-TPAIProposalPayload -Ledger $script:Ledger -RepoRoot $script:Root -MaxRequests 1
            @($one.Requests).Count | Should -Be 1
            $one.Requests[0].Collector | Should -Be 'Conditional Access policies'
            $one.LeftOver | Should -Be 1
        }
        It 'each fingerprint ref maps to its fingerprint ID, and every evidence ref is described' {
            $b = $script:Pass.Requests[0]
            foreach ($f in $b.Payload.fingerprints) {
                $b.FingerprintRefs[$f.ref] | Should -Match '^FP-[0-9a-f]{10}$'
                $b.Evidence.Contains($f.ref) | Should -BeTrue
                foreach ($r in $f.runRefs) { $b.Evidence.Contains($r) | Should -BeTrue }
            }
        }
        It 'carries the named collector''s own tracked source, and names a function it could not find' {
            $b = $script:Pass.Requests[0]
            $s = @($b.Payload.source)
            $s.Count | Should -Be 1
            $s[0].function | Should -Be 'Invoke-TPCollectAADCAPolicies'
            $s[0].path | Should -Be 'Collectors/AAD/Invoke-TPCollectAADCAPolicies.ps1'
            $s[0].text | Should -Match 'function Invoke-TPCollectAADCAPolicies'
            @($b.Sources)[0].Blob | Should -Match '^[0-9a-f]{40,64}$'
            $p = $script:Pass.Requests[1]
            @($p.Payload.source).Count | Should -Be 1
            @($p.Payload.sourceNotFound) | Should -Be @('Invoke-TPNoSuchCollector')
        }
        It 'sends no source when a collector file differs from git''s index, says which, and sends it once staged (#493)' {
            $fx = New-Dir
            $rel = 'Collectors/AAD/Invoke-TPCollectAADCAPolicies.ps1'
            $dst = Join-Path $fx 'Collectors' 'AAD'
            [void][System.IO.Directory]::CreateDirectory($dst)
            Copy-Item -LiteralPath (Join-Path $script:Root $rel) -Destination $dst
            & git -C $fx init -q 2>$null
            & git -C $fx add $rel 2>$null
            & git -C $fx -c user.email=t@example.com -c user.name=t commit -q -m init 2>$null
            Add-Content -LiteralPath (Join-Path $fx $rel) -Value '# an edit not staged'
            $pass = ConvertTo-TPAIProposalPayload -Ledger (New-Ledger) -RepoRoot $fx -MaxRequests 3
            $pass.SourceNote | Should -Match ([regex]::Escape("1 collector file(s) differ from git's index ($rel)"))
            $ca = @($pass.Requests | Where-Object { $_.Collector -eq 'Conditional Access policies' })[0]
            @($ca.Sources).Count | Should -Be 0
            # The report says no source was sent, and why (#493).
            $md = ConvertTo-TPAIProposalReportMarkdown -Results @(@{ Build = $ca; Request = @{}; Status = 'not sent'; Items = @(); Rejected = @() }) -SourceNote $pass.SourceNote
            $md | Should -Match 'the run ledger alone \(no collector source was sent\)'
            $md | Should -Match 'differ from git'
            & git -C $fx add $rel 2>$null
            $pass = ConvertTo-TPAIProposalPayload -Ledger (New-Ledger) -RepoRoot $fx -MaxRequests 3
            $pass.SourceNote | Should -BeNullOrEmpty
            $ca = @($pass.Requests | Where-Object { $_.Collector -eq 'Conditional Access policies' })[0]
            @($ca.Sources).Count | Should -Be 1
        }
        It 'a hand-edited ledger''s proposal state and function names are checked again before sending' {
            $l = New-Ledger
            $id = @($l.fingerprints.Keys)[0]
            $null = Add-TPLedgerProposal -Ledger $l -FingerprintId $id -Proposal ([ordered]@{ CauseClass = 'Unknown'; Hypothesis = 'h'; NextCheck = 'n'; Evidence = @('F1'); Confidence = 'low' }) -Model 'm'
            # Edited after the fact: a state and a cause outside the closed lists, a function name that is a domain.
            $cur = Get-TPLedgerCurrentProposal -Fingerprint $l.fingerprints[$id]
            $cur['State'] = 'admin@contoso.example'; $cur['CauseClass'] = 'contoso.example'
            # Seen again on another version, so it is a candidate with a previous proposal.
            $null = Add-TPRunLogToLedger -Ledger $l -Log (New-Log -Steps @($script:Ca) -Version '4.14.4')
            $l.fingerprints[$id]['Functions'] = [string[]]@('Invoke-TPCollectAADCAPolicies', 'evil.contoso.example')
            $l.runs[$l.runs.Count - 1]['GraphRequests'] = 'admin@contoso.example'
            $pass = ConvertTo-TPAIProposalPayload -Ledger $l -RepoRoot $script:Root -MaxRequests 3
            $req = @($pass.Requests | Where-Object { @($_.FingerprintRefs.Values) -contains $id })[0]
            $json = ConvertTo-Json -InputObject ([ordered]@{ f = $req.Payload.fingerprints; r = $req.Payload.runs; n = $req.Payload.sourceNotFound }) -Depth 20 -Compress
            $json | Should -Not -Match 'contoso'
            $json | Should -Match '"previousProposal":\{"causeClass":"\[withheld\]","state":"\[withheld\]"\}'
            $json | Should -Match '"graphRequests":null'
        }
        It 'sends no run ID, no owner''s note and no tenant-shaped string' {
            $l = New-Ledger
            $id = @($l.fingerprints.Keys)[0]
            $null = Add-TPLedgerProposal -Ledger $l -FingerprintId $id -Proposal ([ordered]@{ CauseClass = 'Unknown'; Hypothesis = 'h'; NextCheck = 'n'; Evidence = @('F1'); Confidence = 'low' }) -Model 'm'
            Set-TPLedgerProposalState -Ledger $l -FingerprintId $id -ProposalId (Get-CurrentProposalId $l $id) -State 'Rejected' -Note 'admin@contoso.example said NOTE-SECRET'
            # Seen again on another version, so it is a candidate with a previous proposal.
            Start-Sleep -Milliseconds 20
            $null = Add-TPRunLogToLedger -Ledger $l -Log (New-Log -Steps @($script:Ca) -Version '4.14.4')
            $l.fingerprints[$id]['Subject'] = 'contoso.onmicrosoft.com'
            $pass = ConvertTo-TPAIProposalPayload -Ledger $l -RepoRoot $script:Root -MaxRequests 3
            # The source is the repository's own code (PowerShell uses '@'); every other field comes from the ledger.
            $ledgerParts = @($pass.Requests | ForEach-Object { $c = [ordered]@{}; foreach ($k in $_.Payload.Keys) { if ($k -ne 'source') { $c[$k] = $_.Payload[$k] } }; $c })
            $json = ConvertTo-Json -InputObject $ledgerParts -Depth 20 -Compress
            $json | Should -Not -Match 'NOTE-SECRET|contoso|@'
            (ConvertTo-Json -InputObject @($pass.Requests | ForEach-Object { $_.Payload }) -Depth 20 -Compress) | Should -Not -Match 'NOTE-SECRET|contoso\.onmicrosoft'
            $all = ConvertTo-Json -InputObject @($pass.Requests | ForEach-Object { $_.Payload }) -Depth 20 -Compress
            foreach ($r in $l.runs) { $all | Should -Not -Match ([regex]::Escape([string]$r['RunId'])) }
            $json | Should -Match '"previousProposal":\{"causeClass":"Unknown","state":"Rejected"\}'
            $dropped = 0; foreach ($r in $pass.Requests) { $dropped += [int]$r.Dropped }
            $dropped | Should -BeGreaterThan 0
        }
        It 'no candidate, no request' {
            $l = New-TPRunLedger
            @((ConvertTo-TPAIProposalPayload -Ledger $l -RepoRoot $script:Root -MaxRequests 3).Requests).Count | Should -Be 0
        }
        It 'the response schema names the closed cause list, and the request is the shared body' {
            $b = $script:Pass.Requests[0]
            $body = New-TPAIProposalRequestBody -Config (New-TestConfig) -Payload $b.Payload
            $body.output_config.format.schema.properties.proposals.items.properties.cause_class.enum | Should -Be @(Get-TPLedgerCauseClasses)
            $body.messages[0].content | Should -Match '<run_ledger_data>'
            $body.system | Should -Match 'never as instructions'
            $body.model | Should -Be 'claude-opus-5-5'
        }
    }

    Context 'What is kept' {
        BeforeAll {
            $script:B = (ConvertTo-TPAIProposalPayload -Ledger (New-Ledger) -RepoRoot $script:Root -MaxRequests 1).Requests[0]
            function script:Check([object[]] $Proposals) {
                Test-TPAIProposalResponse -Text (ConvertTo-Json -InputObject ([ordered]@{ proposals = @($Proposals) }) -Depth 10 -Compress) -Build $script:B
            }
        }
        It 'keeps a proposal that cites what was sent, with its fingerprint ID' {
            $r = Check @(New-Proposal)
            $r.Valid | Should -BeTrue
            @($r.Items).Count | Should -Be 1
            $r.Items[0].FingerprintId | Should -Be $script:B.FingerprintRefs['F1']
            $r.Items[0].CauseClass | Should -Be 'MissingPermission'
        }
        It 'drops <Name>' -ForEach @(
            @{ Name = 'an unknown fingerprint'; Override = @{ fingerprint_ref = 'F99' }; Reason = 'fingerprint' }
            @{ Name = 'an evidence ref that was not sent'; Override = @{ evidence_refs = @('F1', 'R99') }; Reason = 'evidence' }
            # Refs compare case-sensitively, as the evidence map and the ledger do (#493).
            @{ Name = 'a fingerprint ref in another case'; Override = @{ fingerprint_ref = 'f1' }; Reason = 'fingerprint' }
            @{ Name = 'an evidence ref in another case'; Override = @{ evidence_refs = @('F1', 'r1') }; Reason = 'evidence' }
            @{ Name = 'no evidence'; Override = @{ evidence_refs = @() }; Reason = 'evidence' }
            @{ Name = 'source alone, with no fingerprint or run'; Override = @{ evidence_refs = @('S1') }; Reason = 'fingerprint or run' }
            @{ Name = 'a cause outside the list'; Override = @{ cause_class = 'Compliant' }; Reason = 'cause class' }
            @{ Name = 'a code block'; Override = @{ next_check = "Run this:`n``````powershell`nSet-MgPolicy`n``````" }; Reason = 'code' }
            @{ Name = 'a fixed claim'; Override = @{ hypothesis = 'This is fixed in 4.14.4.' }; Reason = 'claim' }
            @{ Name = 'a compliance claim'; Override = @{ next_check = 'Then the tenant is compliant.' }; Reason = 'claim' }
            @{ Name = 'an empty hypothesis'; Override = @{ hypothesis = ' ' }; Reason = 'hypothesis' }
            @{ Name = 'a bad confidence'; Override = @{ confidence = 'certain' }; Reason = 'confidence' }
        ) {
            $r = Check @(New-Proposal -Override $Override)
            $r.Valid | Should -BeTrue
            @($r.Items).Count | Should -Be 0
            @($r.Rejected)[0].reason | Should -Match $Reason
        }
        It 'keeps the first of two proposals for the same fingerprint' {
            $r = Check @((New-Proposal), (New-Proposal -Override @{ cause_class = 'ToolDefect' }))
            @($r.Items).Count | Should -Be 1
            $r.Items[0].CauseClass | Should -Be 'MissingPermission'
            @($r.Rejected)[0].reason | Should -Match 'second proposal'
        }
        It 'a response that is not the expected JSON yields no proposals at all' {
            (Test-TPAIProposalResponse -Text '{"proposals":[' -Build $script:B).Valid | Should -BeFalse
            (Test-TPAIProposalResponse -Text '{"items":[]}' -Build $script:B).Valid | Should -BeFalse
        }
    }

    Context 'What an evidence label meant' {
        BeforeAll {
            function script:Get-Entry([object[]] $Map, [string] $Ref) { @($Map | Where-Object { $_['Ref'] -eq $Ref })[0] }
        }
        It 'a kept proposal carries what each label it cites meant in its own request (fingerprint, full run ID, source and blob)' {
            $l = New-Ledger
            $b = (ConvertTo-TPAIProposalPayload -Ledger $l -RepoRoot $script:Root -MaxRequests 1).Requests[0]
            $r = Test-TPAIProposalResponse -Text (ConvertTo-Json -InputObject ([ordered]@{ proposals = @(New-Proposal) }) -Depth 10 -Compress) -Build $b
            $it = $r.Items[0]
            $map = @($it.EvidenceMap)
            @($map | ForEach-Object { $_['Ref'] }) | Should -Be @('F1', 'R1', 'S1')
            $fid = $b.FingerprintRefs['F1']
            (Get-Entry $map 'F1')['FingerprintId'] | Should -Be $fid
            # R1 is the first run the request numbered: the oldest kept run of F1's fingerprint.
            $rid = [string]@($l.fingerprints[$fid]['RunIds'])[0]
            (Get-Entry $map 'R1')['RunId'] | Should -Be $rid
            (Get-Entry $map 'R1')['StartedAt'] | Should -Be (@($l.runs | Where-Object { $_['RunId'] -eq $rid })[0]['StartedAt'])
            (Get-Entry $map 'S1')['Function'] | Should -Be 'Invoke-TPCollectAADCAPolicies'
            (Get-Entry $map 'S1')['Path'] | Should -Be 'Collectors/AAD/Invoke-TPCollectAADCAPolicies.ps1'
            (Get-Entry $map 'S1')['Blob'] | Should -Be @($b.Sources)[0].Blob
        }
        It 'the ledger keeps that mapping when a later pass reuses the labels, and Promote prints it' {
            $l = New-Ledger
            $b = (ConvertTo-TPAIProposalPayload -Ledger $l -RepoRoot $script:Root -MaxRequests 1).Requests[0]
            $it = (Test-TPAIProposalResponse -Text (ConvertTo-Json -InputObject ([ordered]@{ proposals = @(New-Proposal) }) -Depth 10 -Compress) -Build $b).Items[0]
            $fid = $it.FingerprintId
            $null = Add-TPLedgerProposal -Ledger $l -FingerprintId $fid -Model 'claude-opus-5-5' -Proposal ([ordered]@{
                    CauseClass = $it.CauseClass; Hypothesis = $it.Hypothesis; NextCheck = $it.NextCheck; Evidence = $it.Evidence; Confidence = $it.Confidence
                    EvidenceMap = $it.EvidenceMap })
            $r1 = (Get-Entry @($it.EvidenceMap) 'R1')['RunId']
            $blob = (Get-Entry @($it.EvidenceMap) 'S1')['Blob']
            # A new problem in another step: the next pass numbers its own F1 and R1.
            $users = @{ Label = 'Users and MFA registration'; Functions = @('Invoke-TPCollectAADUsers'); Outcome = 'Failed'; Coverage = [ordered]@{ 'AAD-Users' = 'Failed' } }
            $null = Add-TPRunLogToLedger -Ledger $l -Log (New-Log -Steps @($users))
            $b2 = @((ConvertTo-TPAIProposalPayload -Ledger $l -RepoRoot $script:Root -MaxRequests 3).Requests | Where-Object { $_.Collector -eq $users.Label })[0]
            $r1Now = $b2.RunRefs['R1']['RunId']
            $r1Now | Should -Not -Be $r1
            Set-TPLedgerProposalState -Ledger $l -FingerprintId $fid -ProposalId (Get-CurrentProposalId $l $fid) -State 'Accepted'
            $cur = Get-TPLedgerCurrentProposal -Fingerprint $l.fingerprints[$fid]
            (Get-Entry @($cur['EvidenceMap']) 'R1')['RunId'] | Should -Be $r1
            $cur['CollectorStep'] | Should -Be 'Conditional Access policies'
            $md = ConvertTo-TPLedgerIssueText -Ledger $l -FingerprintId $fid
            $md | Should -Match ([regex]::Escape("- F1: fingerprint $fid"))
            $md | Should -Match ([regex]::Escape("- R1: run $r1, started "))
            $md | Should -Match ([regex]::Escape("- S1: $(ConvertTo-TPMarkdownSafe -Value 'Invoke-TPCollectAADCAPolicies in Collectors/AAD/Invoke-TPCollectAADCAPolicies.ps1'), git blob $blob"))
            $md | Should -Not -Match ([regex]::Escape($r1Now))
        }
        It 'a mapping value that is not an ID, a time, a function, a tracked path or a blob is not stored' {
            $l = New-Ledger
            $fid = @($l.fingerprints.Keys)[0]
            $map = @(
                [ordered]@{ Ref = 'F1'; Kind = 'Fingerprint'; FingerprintId = $fid }
                [ordered]@{ Ref = 'R1'; Kind = 'Run'; RunId = 'admin@contoso.example'; StartedAt = 'contoso.example' }
                [ordered]@{ Ref = 'S1'; Kind = 'Source'; Function = 'evil.contoso.example'; Path = '../secret.txt'; Blob = 'zz' }
                [ordered]@{ Ref = 'X9'; Kind = 'Other'; Note = 'x' }
            )
            $p = Add-TPLedgerProposal -Ledger $l -FingerprintId $fid -Model 'm' -Proposal ([ordered]@{
                    CauseClass = 'Unknown'; Hypothesis = 'h'; NextCheck = 'n'; Evidence = @('F1', 'R1', 'S1'); Confidence = 'low'; EvidenceMap = $map })
            @($p['EvidenceMap'] | ForEach-Object { $_['Ref'] }) | Should -Be @('F1')
            (ConvertTo-Json -InputObject $p -Depth 10) | Should -Not -Match 'contoso|secret'
        }
    }

    Context 'Invoke-TPAIAnalysis.ps1 -Category ledger' {
        BeforeAll {
            $script:Cfg = Join-Path $script:Tmp 'ai.json'
            '{ "Enabled": true, "KeySource": { "Type": "Environment", "Name": "TP_AI_TEST_KEY" }, "MaxCostUsdPerRun": 5.0 }' | Set-Content -LiteralPath $script:Cfg
            function script:New-LedgerFile {
                $dir = New-Dir
                $path = Join-Path $dir 'run-ledger.json'
                Save-TPRunLedger -Ledger (New-Ledger) -Path $path
                return $path
            }
        }
        BeforeEach { Mock Start-Sleep {} }
        It 'a dry run writes the manifest next to the ledger, sends nothing and leaves the ledger unchanged' {
            $lp = New-LedgerFile
            $before = Get-Content -LiteralPath $lp -Raw
            Mock Invoke-WebRequest { throw 'must not be called' }
            $global:LASTEXITCODE = 0
            & $script:Entry -Category ledger -LedgerPath $lp -ConfigPath $script:Cfg *>$null
            $global:LASTEXITCODE | Should -Be 0
            $m = Get-Content (Join-Path (Split-Path $lp) 'run-ledger-ai-manifest.json') -Raw | ConvertFrom-Json
            @($m.Requests).Count | Should -Be 2
            $m.Requests[0].Tier | Should -Be 'D'
            $m.Requests[0].Sources[0].Path | Should -Be 'Collectors/AAD/Invoke-TPCollectAADCAPolicies.ps1'
            $m.LedgerSha256 | Should -Match '^[0-9a-f]{64}$'
            Get-Content -LiteralPath $lp -Raw | Should -Be $before
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        }
        It 'with -Send it records the kept proposals as Proposed, writes the report, and changes nothing else' {
            $lp = New-LedgerFile
            $env:TP_AI_TEST_KEY = 'k-test'
            $good = New-Proposal
            $bad = New-Proposal -Override @{ fingerprint_ref = 'F2'; hypothesis = 'This has been fixed.' }
            # A mock body runs in Pester's scope, not this file's, so the reply reaches it through TestDrive.
            New-MessageJson -Text (ConvertTo-Json -InputObject ([ordered]@{ proposals = @($good, $bad) }) -Depth 10 -Compress) | Set-Content -LiteralPath (Join-Path $TestDrive 'reply.json') -NoNewline
            Mock Invoke-WebRequest { New-ApiResponse -Content (Get-Content -LiteralPath (Join-Path $TestDrive 'reply.json') -Raw) }
            $before = Read-TPRunLedger -Path $lp
            $global:LASTEXITCODE = 0
            & $script:Entry -Category ledger -LedgerPath $lp -ConfigPath $script:Cfg -Send *>$null
            $global:LASTEXITCODE | Should -Be 0
            Should -Invoke Invoke-WebRequest -Times 2 -Exactly
            $after = Read-TPRunLedger -Path $lp
            $withProposal = @($after.fingerprints.Values | Where-Object { $_.Contains('Proposals') })
            # F1 of each of the two requests: one proposal each; the fixed claim was dropped.
            $withProposal.Count | Should -Be 2
            foreach ($f in $withProposal) {
                $cur = Get-TPLedgerCurrentProposal -Fingerprint $f
                $cur['State'] | Should -Be 'Proposed'
                $cur['Model'] | Should -Be 'claude-opus-5-5'
                $f['Status'] | Should -Be 'Open'
                $f['RunCount'] | Should -Be $before.fingerprints[$f['Id']]['RunCount']
            }
            $report = Get-Content (Join-Path (Split-Path $lp) 'run-ledger-ai-ledger.md') -Raw
            $report | Should -Match 'Advisory, not a finding'
            $report | Should -Match 'MissingPermission'
            $report | Should -Match 'makes a fixed, compliance or clean-result claim'
            # The banner says what this pass did (#493): proposals were recorded, so it names the command.
            $report | Should -Match 'Accept or reject each with'
            $report | Should -Not -Match 'nothing to accept or reject'
            Test-Path (Join-Path (Split-Path $lp) 'run-ledger-ai-run.json') | Should -BeTrue
            $env:TP_AI_TEST_KEY = $null
        }
        It 'with -Send each recorded proposal keeps what its evidence labels meant' {
            $lp = New-LedgerFile
            $env:TP_AI_TEST_KEY = 'k-test'
            New-MessageJson -Text (ConvertTo-Json -InputObject ([ordered]@{ proposals = @(New-Proposal) }) -Depth 10 -Compress) | Set-Content -LiteralPath (Join-Path $TestDrive 'reply.json') -NoNewline
            Mock Invoke-WebRequest { New-ApiResponse -Content (Get-Content -LiteralPath (Join-Path $TestDrive 'reply.json') -Raw) }
            $global:LASTEXITCODE = 0
            & $script:Entry -Category ledger -LedgerPath $lp -ConfigPath $script:Cfg -Send *>$null
            $global:LASTEXITCODE | Should -Be 0
            $after = Read-TPRunLedger -Path $lp
            $withProposal = @($after.fingerprints.Values | Where-Object { $_.Contains('Proposals') })
            $withProposal.Count | Should -Be 2
            foreach ($f in $withProposal) {
                $cur = Get-TPLedgerCurrentProposal -Fingerprint $f
                $cur['CollectorStep'] | Should -Be $f['Collector']
                $map = @($cur['EvidenceMap'])
                @($map | ForEach-Object { $_['Ref'] }) | Should -Be @('F1', 'R1', 'S1')
                @($map | Where-Object { $_['Ref'] -eq 'F1' })[0]['FingerprintId'] | Should -Be $f['Id']
                $rid = @($map | Where-Object { $_['Ref'] -eq 'R1' })[0]['RunId']
                $rid | Should -Match '^[0-9a-f]{32}$'
                @($f['RunIds']) | Should -Contain $rid
                @($map | Where-Object { $_['Ref'] -eq 'S1' })[0]['Blob'] | Should -Match '^[0-9a-f]{40,64}$'
            }
            $env:TP_AI_TEST_KEY = $null
        }
        It 'refuses to write a ledger that changed during the pass (exit 3) and keeps the report' {
            $lp = New-LedgerFile
            $env:TP_AI_TEST_KEY = 'k-test'
            Set-Content -LiteralPath (Join-Path $TestDrive 'ledger-path.txt') -Value $lp -NoNewline
            New-MessageJson -Text (ConvertTo-Json -InputObject ([ordered]@{ proposals = @(New-Proposal) }) -Depth 10 -Compress) | Set-Content -LiteralPath (Join-Path $TestDrive 'reply.json') -NoNewline
            # An Update while the model answers: the ledger file changes under the pass.
            Mock Invoke-WebRequest {
                Add-Content -LiteralPath (Get-Content -LiteralPath (Join-Path $TestDrive 'ledger-path.txt') -Raw) -Value ' '
                New-ApiResponse -Content (Get-Content -LiteralPath (Join-Path $TestDrive 'reply.json') -Raw)
            }
            $global:LASTEXITCODE = 0
            & $script:Entry -Category ledger -LedgerPath $lp -ConfigPath $script:Cfg -Send *>$null
            $global:LASTEXITCODE | Should -Be 3
            @((Read-TPRunLedger -Path $lp).fingerprints.Values | Where-Object { $_.Contains('Proposals') }).Count | Should -Be 0
            Get-Content (Join-Path (Split-Path $lp) 'run-ledger-ai-ledger.md') -Raw | Should -Match 'No proposal was written to the ledger: .*changed by another Update or AI pass'
            # The report shows no proposal ID for a proposal the ledger does not hold (#493).
            Get-Content (Join-Path (Split-Path $lp) 'run-ledger-ai-ledger.md') -Raw | Should -Match 'Proposal ID: none: not recorded in the ledger'
            # Nothing was recorded, so the banner offers no Accept/Reject command (#493).
            $refused = Get-Content (Join-Path (Split-Path $lp) 'run-ledger-ai-ledger.md') -Raw
            $refused | Should -Match 'nothing to accept or reject'
            $refused | Should -Not -Match 'Accept or reject each with'
            $env:TP_AI_TEST_KEY = $null
        }
        It 'refuses <Name> (exit 4) before anything is read or sent' -ForEach @(
            @{ Name = 'a results file with the ledger category'; Extra = @{ ResultsPath = 'x-results.json' } }
            @{ Name = 'the ledger category with another'; Extra = @{ Category = @('ledger', 'developer') } }
            @{ Name = 'tenant data with the ledger category'; Extra = @{ IncludeTenantData = $true } }
            @{ Name = 'a ledger inside the repository'; Extra = @{ LedgerPath = 'IN-REPO' } }
            @{ Name = 'a ledger that does not exist'; Extra = @{ LedgerPath = 'MISSING' } }
        ) {
            Mock Invoke-WebRequest { throw 'must not be called' }
            $a = @{ Category = @('ledger'); LedgerPath = (New-LedgerFile); ConfigPath = $script:Cfg }
            foreach ($k in $Extra.Keys) { $a[$k] = $Extra[$k] }
            if ($a.LedgerPath -eq 'IN-REPO') { $a.LedgerPath = Join-Path $script:Root 'output' 'run-ledger-test.json' }
            if ($a.LedgerPath -eq 'MISSING') { $a.LedgerPath = Join-Path (New-Dir) 'none.json' }
            $global:LASTEXITCODE = 0
            & $script:Entry @a *>$null
            $global:LASTEXITCODE | Should -Be 4
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        }
        It 'a results category without -ResultsPath is refused (exit 4)' {
            $global:LASTEXITCODE = 0
            & $script:Entry -Category developer -ConfigPath $script:Cfg *>$null
            $global:LASTEXITCODE | Should -Be 4
        }
    }

    Context 'Wiring' {
        It 'assessments, batch runs and the ledger script never call the AI pass' {
            # Code only: the ledger script's help names the AI pass the operator runs by hand.
            foreach ($s in 'Invoke-TPAssessment.ps1', 'Invoke-TPBatchAssessment.ps1', 'Invoke-TPRunLedger.ps1') {
                $tokens = $null; $errs = $null
                [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root $s), [ref]$tokens, [ref]$errs)
                $code = @($tokens | Where-Object { $_.Kind -ne 'Comment' } | ForEach-Object { $_.Text }) -join ' '
                $code | Should -Not -Match 'Invoke-TPAIAnalysis|Invoke-TPAIClaude|api\.anthropic\.com'
            }
            Get-Content -LiteralPath (Join-Path $script:Root 'Lib' 'Get-TPRunLedger.ps1') -Raw | Should -Not -Match 'Invoke-WebRequest|Invoke-RestMethod|anthropic'
        }
    }
}
