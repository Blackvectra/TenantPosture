#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
.SYNOPSIS
    TP.GoldenReport.Tests.ps1 — TenantPosture
    Purpose: Golden-report test (#294). Runs the REAL Invoke-TPAssessment.ps1 in a
             child process against a hand-made fictional tenant (stub Microsoft
             Graph / Exchange / Teams modules that answer with raw API shapes
             only, no derived fields), then checks the four credibility
             invariants across the console summary, the results JSON and the
             HTML report:
               1. every count the HTML summary labels "Critical" equals the
                  number of Critical-severity Gap controls (#295)
               2. scored / not-scored / total counts agree on every surface and
                  equal Get-TPAssessmentScope (#296)
               3. no Satisfied / Partial / Gap finding has a blank CurrentValue (#297)
               4. with a failed and a partial collector, EvidenceComplete is
                  false and the maturity label is provisional (#298)
             and one review check: every warning the run writes and every
             exception it records is listed, with a reason, in
             tools/warnings-baseline.json (exact count; an entry nothing
             matches fails as stale).
    Fixture: tenant golden.example (fictional). One Business Premium SKU; an
             authorizationPolicy that lets users consent to any app (a Critical
             Gap, AAD-6.2); weak smart-lockout settings; the Conditional Access
             policy read refused with 403 (a FAILED collector); Copilot reads
             that come back partial (a PARTIAL collector); DNS and four other
             workloads skipped by flag (SKIPPED collectors). Exchange Online
             connects, but the stub module exports no read cmdlet, so every
             Exchange and Defender read fails and no Exchange or Defender
             control gets a verdict.
    Known defects: an invariant still red because its fix has not landed is
             listed in $script:KnownDefects with the ticket that fixes it. Its
             failure reports as Skipped with that ticket's link (Pester 6 has no
             Pending); if it starts passing while still listed, the test FAILS
             so the marker is removed in the fixing change.
    Service boundary: stub modules on PSModulePath. Nothing touches a network
    or a tenant. Data keys consumed: none. Graph scopes / cmdlets: none.
#>

Describe 'Golden report: a fictional tenant end to end, the four credibility invariants' {

    BeforeAll {
        $script:Root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:Tmp  = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-golden-" + [guid]::NewGuid().ToString('N'))
        $script:Mods = Join-Path $script:Tmp 'mods'
        New-Item -ItemType Directory -Path $script:Mods -Force | Out-Null

        # Invariant name -> the ticket whose fix turns it green. Remove an entry in
        # the change that fixes it; a listed invariant that passes fails the test.
        $script:KnownDefects = @{
        }
        $script:IssueBase = 'https://github.com/Blackvectra/TenantPosture/issues/'

        # Runs one invariant check under the known-defect rule above.
        $script:Invariant = {
            param([string] $Name, [scriptblock] $Check)
            $ticket = $script:KnownDefects[$Name]
            $failure = $null
            try { & $Check } catch { $failure = $_ }
            if ($null -eq $ticket) {
                if ($failure) { throw $failure }
                return
            }
            if ($failure) {
                Set-ItResult -Skipped -Because "known defect, fixed by $($script:IssueBase)$ticket : $($failure.Exception.Message)"
                return
            }
            throw "Invariant '$Name' now passes: remove it from `$script:KnownDefects (fixed by #$ticket)."
        }

        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $exoVersion = [string](& (Get-Module TenantPosture) { Get-TPExoModuleFloor }).Min

        function script:New-StubModule {
            param([string] $Name, [string] $Version, [string] $Guid, [string] $Body)
            $dir = Join-Path $script:Mods $Name $Version
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir "$Name.psd1") -Encoding utf8 -Value "@{ RootModule = '$Name.psm1'; ModuleVersion = '$Version'; GUID = '$Guid'; FunctionsToExport = '*'; CmdletsToExport = @(); AliasesToExport = @() }"
            Set-Content -LiteralPath (Join-Path $dir "$Name.psm1") -Encoding utf8 -Value $Body
        }

        # The fictional tenant. Every answer is the shape Graph returns (raw
        # property names, string-typed group setting values), never a field the
        # collectors derive. Anything not listed answers as an empty collection.
        New-StubModule 'Microsoft.Graph.Authentication' '2.40.0' 'b0b0b0b0-1111-4222-8333-444444444444' @'
function Connect-MgGraph { [CmdletBinding()] param($Scopes, $ContextScope, [switch] $NoWelcome, $TenantId, $Environment) }
function Disconnect-MgGraph { [CmdletBinding()] param() }
function Get-MgContext { [pscustomobject]@{ Account = 'admin@golden.example'; TenantId = '00000000-0000-0000-0000-0000000060d1'; Scopes = @(); Environment = 'Global' } }
function Invoke-MgGraphRequest {
    [CmdletBinding()] param($Uri, $Method, $OutputType, $Headers, $Body)
    $u = [string]$Uri
    # FAILED collector: the Conditional Access policy read is refused.
    if ($u -match '/identity/conditionalAccess/policies') { throw [System.Exception]::new('Response status code does not indicate success: Forbidden (Forbidden).') }
    if ($u -match '/v1\.0/organization') {
        return @{ value = @(@{ id = '00000000-0000-0000-0000-0000000060d1'; displayName = 'Golden Fixture Co (fictional)'
            verifiedDomains = @(@{ name = 'golden.example'; isDefault = $true; isInitial = $true; type = 'Managed' }) }) }
    }
    if ($u -match '/subscribedSkus') {
        return @{ value = @(@{ skuId = 'cbdc14ab-d96c-4c30-b9f4-6ada7cdc1d46'; skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; appliesTo = 'User'; consumedUnits = 5
            prepaidUnits = @{ enabled = 10; suspended = 0; warning = 0 }
            servicePlans = @(
                @{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success'; appliesTo = 'User' },
                @{ servicePlanName = 'EXCHANGE_S_STANDARD'; provisioningStatus = 'Success'; appliesTo = 'User' },
                @{ servicePlanName = 'ATP_ENTERPRISE'; provisioningStatus = 'Success'; appliesTo = 'User' },
                @{ servicePlanName = 'INTUNE_A'; provisioningStatus = 'Success'; appliesTo = 'User' }) }) }
    }
    # Users may consent to any app (legacy policy): a Critical Gap on AAD-6.2.
    if ($u -match '/policies/authorizationPolicy') {
        return @{ id = 'authorizationPolicy'; displayName = 'Authorization Policy'; allowInvitesFrom = 'everyone'; allowedToSignUpEmailBasedSubscriptions = $true
            guestUserRoleId = '10dae51f-b6af-4016-8d66-8c2a99b929b3'
            defaultUserRolePermissions = @{ allowedToCreateApps = $true; allowedToCreateSecurityGroups = $true; allowedToCreateTenants = $true; allowedToReadOtherUsers = $true
                permissionGrantPoliciesAssigned = @('ManagePermissionGrantsForSelf.microsoft-user-default-legacy') } }
    }
    # Password Rule Settings with weak smart lockout (values are strings, as Graph returns them).
    if ($u -match '/v1\.0/groupSettings') {
        return @{ value = @(@{ id = '11111111-2222-4333-8444-555555555555'; displayName = 'Password Rule Settings'; templateId = '5cf42378-d67d-4f36-ba46-e8b86229381d'
            values = @(@{ name = 'LockoutThreshold'; value = '100' }, @{ name = 'LockoutDurationInSeconds'; value = '30' },
                       @{ name = 'EnableBannedPasswordCheck'; value = 'False' }, @{ name = 'BannedPasswordList'; value = '' }) }) }
    }
    if ($u -match '/policies/identitySecurityDefaultsEnforcementPolicy') { return @{ id = '00000000-0000-0000-0000-000000000005'; isEnabled = $false } }
    @{ value = @() }
}
'@
        New-StubModule 'ExchangeOnlineManagement' $exoVersion 'c0c0c0c0-1111-4222-8333-555555555555' @'
function Connect-ExchangeOnline {
    # Every parameter Connect-TPServices passes, under the real module's names.
    [CmdletBinding()] param([switch] $ShowBanner, [switch] $DisableWAM, $Organization, $UserPrincipalName, [switch] $SkipLoadingFormatData,
        [string[]] $CommandName, $DelegatedOrganization, $AppId, $CertificateThumbprint, [switch] $ManagedIdentity)
    $script:GoldenExoConnected = $true
}
function Disconnect-ExchangeOnline { [CmdletBinding()] param($Confirm) $script:GoldenExoConnected = $false }
# No session before the connect (so the run opens its own, not reuses one), and
# one afterwards, for the Graph stub's tenant, whose module is this stub. It
# exports no read cmdlet, so the session check after the connect names every
# listed cmdlet as missing, as it would for an account whose roles grant none.
function Get-ConnectionInformation {
    if (-not $script:GoldenExoConnected) { return @() }
    [pscustomobject]@{ State = 'Connected'; Name = 'ExchangeOnline_1'; ModuleName = 'ExchangeOnlineManagement'
        ConnectionUri = 'https://outlook.office365.com'; TenantID = '00000000-0000-0000-0000-0000000060d1'
        IsEopSession = $false; UserPrincipalName = 'admin@golden.example' }
}
'@
        New-StubModule 'MicrosoftTeams' '5.9.0' 'd0d0d0d0-1111-4222-8333-666666666666' '# stand-in'

        $script:Out = Join-Path $script:Tmp 'out'
        $old = $env:PSModulePath
        try {
            $env:PSModulePath = $script:Mods + [System.IO.Path]::PathSeparator + $env:PSModulePath
            $skips = '-SkipPurview -SkipTeams -SkipSharePoint -SkipIntune -SkipPowerPlatform -SkipDNS'
            # Warnings go to a file of their own, one message per entry, so the
            # review check below reads exactly what the run warned about. A
            # missing file means the capture failed, never "no warnings".
            $script:WarnFile = Join-Path $script:Tmp 'warnings.json'
            $cmd = "`$w = [System.Collections.Generic.List[string]]::new(); " +
                   "& '$(Join-Path $script:Root 'Invoke-TPAssessment.ps1')' -NonInteractive $skips -AllFiles -OutputPath '$script:Out' 3>&1 | " +
                   "ForEach-Object { if (`$_ -is [System.Management.Automation.WarningRecord]) { `$w.Add(`$_.Message) } else { `$_ } }; " +
                   "`$c = `$LASTEXITCODE; ConvertTo-Json -InputObject @(`$w) -AsArray | Set-Content -LiteralPath '$script:WarnFile' -Encoding utf8; exit `$c"
            $text = (& pwsh -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String)
            $script:ExitCode = $LASTEXITCODE
        } finally { $env:PSModulePath = $old }
        $script:Console = $text -replace "\e\[[0-9;]*m", ''
        $script:Warnings = if (Test-Path -LiteralPath $script:WarnFile) {
            @(Get-Content -LiteralPath $script:WarnFile -Raw | ConvertFrom-Json)
        } else { $null }

        $resultsFile = Get-ChildItem -Recurse -LiteralPath $script:Out -Filter '*-results.json' -ErrorAction SilentlyContinue | Select-Object -First 1
        $htmlFile    = Get-ChildItem -Recurse -LiteralPath $script:Out -Filter '*-assessment.html' -ErrorAction SilentlyContinue | Select-Object -First 1
        $script:Results = if ($resultsFile) { Get-Content -LiteralPath $resultsFile.FullName -Raw | ConvertFrom-Json -AsHashtable -Depth 40 } else { $null }
        $script:Html    = if ($htmlFile) { Get-Content -LiteralPath $htmlFile.FullName -Raw } else { '' }

        # The findings as objects (as the publishers receive them) and the scope
        # the report's own section is built from: the one source of truth for counts.
        $script:FindingObjects = @()
        if ($resultsFile) { $script:FindingObjects = @((Get-Content -LiteralPath $resultsFile.FullName -Raw | ConvertFrom-Json -Depth 40).Findings) }
        $script:Scope = & (Get-Module TenantPosture) {
            param($f, $cov) Get-TPAssessmentScope -Findings $f -Coverage $cov
        } $script:FindingObjects $script:Results.Coverage

        # Critical-severity Gap controls, one worst-state finding per control.
        $script:CriticalGaps = @(& (Get-Module TenantPosture) {
                param($f) Get-TPScoringFindings -Findings $f
            } $script:FindingObjects | Where-Object { $_.State -eq 'Gap' -and $_.Severity -eq 'Critical' }).Count

        # The HTML executive summary (score ring to service coverage) as plain text.
        $start = $script:Html.IndexOf('class="score-c"')
        $end   = $script:Html.IndexOf('class="conn-col"', [Math]::Max($start, 0))
        $block = if ($start -ge 0 -and $end -gt $start) { $script:Html.Substring($start, $end - $start) } else { '' }
        $script:SummaryText = [System.Net.WebUtility]::HtmlDecode(($block -replace '<[^>]+>', ' ')) -replace '\s+', ' '
    }

    AfterAll {
        if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) {
            Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Context 'The fixture is what it claims to be' {
        It 'finishes with a reported result (partial collection), never an auth or fatal failure' {
            $script:ExitCode | Should -BeIn @(0, 3) -Because $script:Console
            $script:Results | Should -Not -BeNullOrEmpty
            $script:Html | Should -Not -BeNullOrEmpty
        }
        It 'has one failed collector, one partial collector and one skipped by flag' {
            [string]$script:Results.Coverage['AAD-CAPolicies'].Status   | Should -Be 'Failed'
            [string]$script:Results.Coverage['M365Copilot'].Status      | Should -Be 'Partial'
            [string]$script:Results.Coverage['DNS-EmailRecords'].Status | Should -Be 'Skipped'
        }
        It 'connects Exchange Online through the stub, so the Exchange and Defender collectors run' {
            # The stub must accept every parameter Connect-TPServices passes. When it
            # fell behind (-CommandName), the connect threw a parameter-binding error,
            # no Exchange or Defender collector ran, and the run still exited 3.
            # The only Connect-EXO record allowed is the session check below.
            $exoConnect = @($script:Results.Exceptions | Where-Object {
                    $_['Source'] -eq 'Connect-EXO' -and [string]$_['Message'] -notmatch '^The Exchange Online session this run opened lacks \d+ cmdlet' })
            $exoConnect.Count | Should -Be 0 -Because (@($exoConnect | ForEach-Object { $_['Message'] }) -join '; ')
            @($script:Results.RawData.Keys) | Should -Contain 'EXO-MailboxConfig'
        }
        It 'names, once, the listed cmdlets the session it opened lacks (Register-TPExoSessionGap)' {
            # Every section that needs a missing cmdlet still fails on its own; this
            # record names the common cause once, as a real tenant run would.
            $gap = @($script:Results.Exceptions | Where-Object {
                    $_['Source'] -eq 'Connect-EXO' -and [string]$_['Message'] -match '^The Exchange Online session this run opened lacks (\d+) cmdlet' })
            $gap.Count | Should -Be 1
            $listed = @(& (Get-Module TenantPosture) { Get-TPExoSessionCommand -Session ExchangeOnline }).Count
            [string]$gap[0]['Message'] | Should -Match "lacks $listed cmdlet\(s\)"
            [string]$gap[0]['Message'] | Should -Match '\bGet-TransportConfig\b'
        }
        It 'has at least one Critical-severity Gap and a score low enough to show the Critical Risk posture' {
            $script:CriticalGaps | Should -BeGreaterThan 0
            $script:SummaryText | Should -Match 'Critical Risk'
        }
    }

    Context 'The run log (Lib/Write-TPRunEvent.ps1): how the run went, and nothing of the tenant' {
        BeforeAll {
            $script:RunLogFiles = @(Get-ChildItem -Recurse -LiteralPath $script:Out -Filter 'run-*.jsonl' -ErrorAction SilentlyContinue)
            $script:RunLogText = if ($script:RunLogFiles.Count -eq 1) { Get-Content -LiteralPath $script:RunLogFiles[0].FullName -Raw } else { '' }
            $script:RunEvents = @($script:RunLogText -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable })
        }
        It 'writes one run log next to the results, opening with run.start and closing with run.end' {
            $script:RunLogFiles.Count | Should -Be 1
            $script:RunEvents[0].event  | Should -Be 'run.start'
            $script:RunEvents[-1].event | Should -Be 'run.end'
            $script:RunEvents[0].data.settings.NonInteractive | Should -BeTrue
            @($script:RunEvents[0].data.settings.Skipped) | Should -Contain 'SkipDNS'
        }
        It 'run.end records the exit code the process ended with, and a completed run' {
            $end = $script:RunEvents[-1].data
            $end.exitCode | Should -Be $script:ExitCode
            $end.outcome  | Should -Be 'Completed'
            $end.findings | Should -Be @($script:Results.Findings).Count
        }
        It 'pairs every collector.start with a collector.end, and every phase.start with a phase.end' {
            $starts = @($script:RunEvents | Where-Object { $_.event -eq 'collector.start' } | ForEach-Object { $_.data.label })
            $ends   = @($script:RunEvents | Where-Object { $_.event -eq 'collector.end' } | ForEach-Object { $_.data.label })
            $starts.Count | Should -BeGreaterThan 0
            $ends | Should -Be $starts
            @($script:RunEvents | Where-Object { $_.event -eq 'phase.end' } | ForEach-Object { $_.data.phase }) | Should -Be @('connect', 'collect', 'evaluate', 'publish')
        }
        It 'records the refused Conditional Access read as a failed collector with its 403' {
            $ca = @($script:RunEvents | Where-Object { $_.event -eq 'collector.end' -and $_.data.label -eq 'Conditional Access policies' })
            $ca.Count | Should -Be 1
            $ca[0].data.outcome | Should -Be 'Failed'
            @($ca[0].data.coverage | Where-Object { $_.family -eq 'AAD-CAPolicies' -and $_.status -eq 'Failed' }).Count | Should -Be 1
            $ca[0].data.graph.failedByStatus['403'] | Should -BeGreaterThan 0
            # Where the failure was registered, by source name only.
            @($ca[0].data.exceptionSources.Keys).Count | Should -BeGreaterThan 0
            $ca[0].data.Keys | Should -Not -Contain 'message'
        }
        It 'counts every Graph request the run sent and names the loaded service modules' {
            $end = $script:RunEvents[-1].data
            $end.graph.requests | Should -BeGreaterThan 0
            $collectorRequests = (@($script:RunEvents | Where-Object { $_.event -eq 'collector.end' } | ForEach-Object { [int]$_.data.graph.requests }) | Measure-Object -Sum).Sum
            $collectorRequests | Should -BeLessOrEqual $end.graph.requests
            $connect = @($script:RunEvents | Where-Object { $_.event -eq 'phase.end' -and $_.data.phase -eq 'connect' })[0].data
            $connect.services.Graph | Should -BeTrue
            $connect.modules.Keys | Should -Contain 'Microsoft_Graph_Authentication'
        }
        It 'the results file names its run log and run ID, so each is found from the other' {
            $script:Results.Metadata.RunLog | Should -Be $script:RunLogFiles[0].Name
            $script:Results.Metadata.RunId  | Should -Be $script:RunEvents[0].runId
        }
        It 'carries no tenant name, tenant ID, account or exception text' {
            $script:RunLogText | Should -Not -Match 'golden|example|60d1|@'
            # No token or credential shape: a JWT, a bearer header, a thumbprint.
            $script:RunLogText | Should -Not -Match 'eyJ[A-Za-z0-9_-]{10,}|Bearer\s|Authorization\s*:|\b[0-9A-Fa-f]{40}\b'
            foreach ($e in @($script:Results.Exceptions)) {
                $msg = [string]$e['Message']
                if ($msg.Length -ge 12) { $script:RunLogText.Contains($msg) | Should -BeFalse }
            }
        }
    }

    Context 'Invariant 1: the Critical count is Critical-severity Gaps only (#295)' {
        It 'every number the HTML summary labels Critical equals the Critical Gap control count' {
            & $script:Invariant 'CriticalTile' {
                $expected = $script:CriticalGaps
                $text = $script:SummaryText
                # The count tile under the "Critical Risk" posture pill, and every "<n> Critical"
                # (sev pill, narrative) that is not the posture label itself ("100 Critical Risk").
                $after  = [regex]::Matches($text, 'Critical Risk\s+[A-Za-z ]{1,30}?\s(\d+)') | ForEach-Object { [int]$_.Groups[1].Value }
                $before = [regex]::Matches($text, '(\d+)\s+critical\b(?!\s+Risk)', 'IgnoreCase') | ForEach-Object { [int]$_.Groups[1].Value }
                $shown = @(@($after) + @($before))
                $shown.Count | Should -BeGreaterThan 0 -Because 'the summary shows a Critical count'
                $wrong = @($shown | Where-Object { $_ -ne $expected })
                $wrong | Should -BeNullOrEmpty -Because "the summary shows Critical counts '$($shown -join ', ')' but $expected Critical-severity Gap control(s) exist: $text"
            }
        }
    }

    Context 'Invariant 2: one set of totals on every surface, from Get-TPAssessmentScope (#296)' {
        It 'the HTML header, the console summary and the JSON maturity counts equal the assessment scope' {
            & $script:Invariant 'Totals' {
                $s = $script:Scope
                $s.Available | Should -BeTrue
                $problems = [System.Collections.Generic.List[string]]::new()

                $m = [regex]::Match($script:Html, '(\d+) controls assessed[^0-9]{0,20}(\d+) scored[^0-9]{0,20}(\d+) not scored')
                if (-not $m.Success) { $problems.Add('HTML: no "N controls assessed · S scored · U not scored" header') }
                else {
                    if ([int]$m.Groups[1].Value -ne $s.TotalControls)    { $problems.Add("HTML total $($m.Groups[1].Value) <> scope $($s.TotalControls)") }
                    if ([int]$m.Groups[2].Value -ne $s.ScoredControls)   { $problems.Add("HTML scored $($m.Groups[2].Value) <> scope $($s.ScoredControls)") }
                    if ([int]$m.Groups[3].Value -ne $s.UnscoredControls) { $problems.Add("HTML not scored $($m.Groups[3].Value) <> scope $($s.UnscoredControls)") }
                }

                $na = [regex]::Match($script:Console, '(?m)^\s*Not Applicable\s+(\d+)')
                if ($na.Success -and [int]$na.Groups[1].Value -ne $s.UnscoredControls) { $problems.Add("console Not Applicable $($na.Groups[1].Value) <> scope not scored $($s.UnscoredControls)") }
                $tot = [regex]::Match($script:Console, '(?m)^\s*Total\s+(\d+)')
                if ($tot.Success -and [int]$tot.Groups[1].Value -ne $s.TotalControls) { $problems.Add("console Total $($tot.Groups[1].Value) <> scope $($s.TotalControls)") }

                $mat = $script:Results.Metadata.Maturity
                if ([int]$mat.ScoredControls -ne $s.ScoredControls) { $problems.Add("JSON Maturity.ScoredControls $($mat.ScoredControls) <> scope $($s.ScoredControls)") }
                if ($mat.ContainsKey('NotApplicable') -and [int]$mat.NotApplicable -ne $s.UnscoredControls) { $problems.Add("JSON Maturity.NotApplicable $($mat.NotApplicable) <> scope not scored $($s.UnscoredControls)") }
                if ($mat.ContainsKey('Total') -and [int]$mat.Total -ne $s.TotalControls) { $problems.Add("JSON Maturity.Total $($mat.Total) <> scope $($s.TotalControls)") }

                $problems | Should -BeNullOrEmpty -Because ($problems -join '; ')
            }
        }
    }

    Context 'Invariant 3: every verdict states an observed current value (#297)' {
        It 'no Satisfied, Partial or Gap finding has a blank CurrentValue' {
            & $script:Invariant 'CurrentValue' {
                $blank = @($script:Results.Findings | Where-Object {
                        $_.State -in 'Satisfied', 'Partial', 'Gap' -and [string]::IsNullOrWhiteSpace([string]$_.CurrentValue)
                    } | ForEach-Object { "$($_.ControlId) ($($_.State))" })
                $blank | Should -BeNullOrEmpty -Because ($blank -join ', ')
            }
        }
    }

    Context 'Invariant 4: incomplete evidence makes the maturity label provisional (#298)' {
        It 'EvidenceComplete is false and the label is provisional in the JSON and the console' {
            & $script:Invariant 'Evidence' {
                $mat = $script:Results.Metadata.Maturity
                $mat.EvidenceComplete | Should -BeFalse -Because 'AAD-CAPolicies failed and M365Copilot was partial'
                [string]$mat.Label | Should -Match 'provisional'
                $script:Console | Should -Match '(?m)^\s*Maturity\s+.*provisional'
            }
        }
    }

    # Every warning and recorded exception is reviewed. A warning that scrolls
    # past in a console is how a silent failure ships: this check turns each new
    # one into a test failure until it is fixed or listed, with a reason, in
    # tools/warnings-baseline.json. Counts are exact, so a warning that starts
    # firing more often fails too, and an entry nothing matches fails as stale,
    # so a fixed warning leaves the baseline in the same change. The run's temp
    # folder is written <tmp> in messages so entries do not depend on it.
    Context 'Review: every warning and recorded exception is in tools/warnings-baseline.json' {
        BeforeAll {
            $script:WarnBaseline = Get-Content -LiteralPath (Join-Path $script:Root 'tools/warnings-baseline.json') -Raw | ConvertFrom-Json
            $tmpPattern = [regex]::Escape($script:Tmp)
            $script:Normalize = { param([string] $m) ($m -replace $tmpPattern, '<tmp>') }

            # Matches each observed item to the first entry whose Source (when the
            # entry has one) is equal and whose Match regex matches the message.
            # Returns the items no entry matches and the entries whose observed
            # count differs from their Count.
            $script:Tally = {
                param([object[]] $Observed, [object[]] $Entries)
                $seen = @{}
                $unlisted = [System.Collections.Generic.List[string]]::new()
                foreach ($o in $Observed) {
                    $hit = -1
                    for ($i = 0; $i -lt $Entries.Count; $i++) {
                        $e = $Entries[$i]
                        if ($e.PSObject.Properties['Source'] -and [string]$e.Source -ne [string]$o.Source) { continue }
                        if ([string]$o.Message -match [string]$e.Match) { $hit = $i; break }
                    }
                    if ($hit -lt 0) {
                        $unlisted.Add($(if ($o.Source) { "[$($o.Source)] $($o.Message)" } else { [string]$o.Message }))
                    } else { $seen[$hit] = 1 + [int]$seen[$hit] }
                }
                $drift = [System.Collections.Generic.List[string]]::new()
                for ($i = 0; $i -lt $Entries.Count; $i++) {
                    $n = [int]$seen[$i]
                    if ($n -ne [int]$Entries[$i].Count) { $drift.Add("$($Entries[$i].Match): listed $($Entries[$i].Count), seen $n") }
                }
                [pscustomobject]@{ Unlisted = $unlisted.ToArray(); Drift = $drift.ToArray() }
            }

            $script:WarnObserved = @($script:Warnings | ForEach-Object { [pscustomobject]@{ Source = $null; Message = (& $script:Normalize $_) } })
            $script:ExcObserved  = @($script:Results.Exceptions | ForEach-Object {
                    [pscustomobject]@{ Source = [string]$_['Source']; Message = (& $script:Normalize ([string]$_['Message'])) } })
            $script:WarnTally = & $script:Tally $script:WarnObserved @($script:WarnBaseline.warnings)
            $script:ExcTally  = & $script:Tally $script:ExcObserved  @($script:WarnBaseline.exceptions)
        }

        It 'the warning stream was captured (a missing file is unknown, never "no warnings")' {
            Test-Path -LiteralPath $script:WarnFile | Should -BeTrue -Because 'the run must finish writing its captured warnings, even when there are none'
        }

        It 'every baseline entry is anchored, counted and has a reason' {
            $bad = foreach ($e in @($script:WarnBaseline.warnings) + @($script:WarnBaseline.exceptions)) {
                if (-not ([string]$e.Match).StartsWith('^')) { "not anchored with ^: $($e.Match)" }
                if ([int]$e.Count -lt 1) { "count below 1: $($e.Match)" }
                if ([string]::IsNullOrWhiteSpace([string]$e.Reason)) { "no reason: $($e.Match)" }
            }
            @($bad) | Should -BeNullOrEmpty -Because (@($bad) -join '; ')
        }

        It 'every warning the run writes is listed' {
            $script:WarnTally.Unlisted | Should -BeNullOrEmpty -Because ("unlisted warnings:`n" + ($script:WarnTally.Unlisted -join "`n"))
        }

        It 'every warning entry is seen exactly its Count times (none drifted or stale)' {
            $script:WarnTally.Drift | Should -BeNullOrEmpty -Because ($script:WarnTally.Drift -join "`n")
        }

        It 'every exception the run records is listed' {
            $script:ExcTally.Unlisted | Should -BeNullOrEmpty -Because ("unlisted exceptions:`n" + ($script:ExcTally.Unlisted -join "`n"))
        }

        It 'every exception entry is seen exactly its Count times (none drifted or stale)' {
            $script:ExcTally.Drift | Should -BeNullOrEmpty -Because ($script:ExcTally.Drift -join "`n")
        }
    }
}
