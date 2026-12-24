#Requires -Version 7.6
#
# TP.AiReadinessReview.Tests.ps1
#
# Guards the client-facing AI readiness review (Config/ai-readiness-review.json,
# Lib/Get-TPAiReadinessReview.ps1, Publishers/Publish-TPAiReadinessReview.ps1,
# New-TPAiReadinessReview.ps1 and the New-TPAiUseReview.ps1 forwarder):
#   - the catalog is valid and a duplicate id, an id not in controls.json, a
#     non-Microsoft or plaintext reference and a role outside the fixed set
#     are errors, never dropped
#   - every catalog control lands in exactly one group; PPL-3.3 is only ever
#     an observation; a control with no finding is named as such
#   - a partial run that does not cover the review, a quick scan and an
#     incident-response file are refused (model and script), while a full run
#     with failed reads is rendered with its gaps visible
#   - counts: collected zero, complete count, lower bound, not established and
#     not read are five different renderings; missing inventory never reads
#     as zero; the Copilot Studio contract (list status, truncation, cap)
#   - licensing state comes from Get-TPCopilotLicensingState and the older
#     compatibility counts are never read
#   - the facts reader is an allowlist: no finding detail, account, object id,
#     agent or environment name, error text, operator or tenant identifier
#     reaches the model or the page; tenant text is escaped; the page loads
#     and runs nothing
#   - the offline scope matches Get-TPAssessmentScope on the same objects, the
#     source file is unchanged, no finding is emitted and the score is unmoved
#   - the PDF is optional: no browser is a note and the HTML stays
#   - the list to fix before any rollout (section 2): the outcome code is
#     model data for the commentary payload only; a missing verdict is never
#     a pass; the page prints no verdict word and nothing says safe
#   - slice 1 (issue #458): the 13 sections, their evidence lines and
#     Appendix B, the reason codes and gap phrases, accepted and refused runs,
#     Secure Score, and the entry scripts, against Testing/TP.AiReadinessFixtures.ps1
# Data keys consumed: synthetic results files only. Graph scopes / cmdlets: none.

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:Mod = Get-Module 'TenantPosture'
    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-aiur-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $null = New-Item -ItemType Directory -Path $script:Tmp -Force

    # Non-exported helpers are reached in module scope (the export list adds only the four public functions).
    $script:LoadCatalog = { param([string] $p = '') & $script:Mod { param($x) Get-TPAiUseReviewCatalog -ConfigPath $x } $p }
    $script:NewCount    = { param($v, [string] $c = 'NotRead') & $script:Mod { param($a, $b) New-TPAiUseCount -Kind k -Label l -Value $a -Completeness $b } $v $c }
    $script:Scoring     = { param([object[]] $f) & $script:Mod { param($x) Get-TPScoringFindings -Findings $x } $f }
    $script:ChatNote    = { & $script:Mod { Get-TPCopilotChatEligibilityNote } }
    $script:Catalog = & $script:LoadCatalog
    $script:CatalogIds = @(@($script:Catalog.Controls | ForEach-Object ControlId) + @($script:Catalog.Observations | ForEach-Object ControlId))
    $script:Defs = @{}
    foreach ($c in (Get-TPControlDefinitions)) { $script:Defs[$c.ControlId] = $c }

    # Sentinels: anything from the results file that must never reach the model or the page.
    $script:S = @{
        Marker   = 'DETAIL-MARKER-7a1f'
        Upn      = 'victim@contoso-sentinel.example'
        TenantId = '11111111-2222-3333-4444-555555555555'
        Operator = 'operator@msp-sentinel.example'
        Domain   = 'contoso-sentinel.onmicrosoft.com'
        EnvName  = 'ENV-NAME-SENTINEL'
        EnvId    = 'ENVID-SENTINEL-0001'
        Agent    = 'AGENT-NAME-SENTINEL'
        Error    = 'ERROR-TEXT-SENTINEL'
        SkuId    = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        Compat   = '31337'
    }
    $script:EdrMarker = & $script:Mod { $script:TPThirdPartyEdrMarker }

    $script:FullMeta = {
        @{ TenantDomain = $script:S.Domain; TenantId = $script:S.TenantId; Operator = $script:S.Operator
           AssessmentTime = '2026-11-01T14:30:00Z'; ToolVersion = '9.9.9'; QuickScan = $false }
    }
    $script:Finding = {
        param([string] $Id, [string] $State, [string] $Detail = '')
        $d = $script:Defs[$Id]
        @{ ControlId = $Id; State = $State; Severity = $(if ($d) { $d.Severity } else { 'Medium' }); Title = $(if ($d) { $d.Title } else { $Id })
           Category = 'Governance'; Detail = "$($script:S.Marker) $Detail"; CurrentValue = $script:S.Upn; RequiredValue = 'x'; FrameworkIds = 'NIST:AC-1' }
    }
    # The main scenario: a full run whose Purview collector failed, with every
    # kind of verdict the review has to place.
    $script:MainOverrides = @{
        'PPL-3.4' = @('Gap', 'no Copilot Studio DLP policy')
        'SPO-1.1' = @('Partial', 'anyone links allowed on one site')
        'PPL-4.1' = @('Gap', "agent $($script:S.Agent) allows anonymous access")
        'PPL-3.2' = @('NotApplicable', 'Not licensed (upgrade opportunity): original result Gap')
        'SPO-5.3' = @('NotApplicable', 'This control requires manual verification.')
        'AAD-6.4' = @('Error', "$($script:S.Error) 400")
        'PPL-3.3' = @('NotApplicable', 'share not established')
        'PVW-1.4' = @('NotApplicable', 'Purview was not collected; not assessed.')
        'PVW-4.3' = @('NotApplicable', 'Purview was not collected; not assessed.')
        'DEF-4.2' = @('NotApplicable', 'Purview was not collected; not assessed.')
        'DEF-4.5' = @('NotApplicable', 'Purview was not collected; not assessed.')
        'PVW-1.3' = @('NotApplicable', 'Purview was not collected; not assessed.')
        'DEF-4.3' = @('NotApplicable', 'Purview was not collected; not assessed.')
        'DEF-4.1' = @('Satisfied', 'stale pass beside a failed collector')
    }
    $script:MainFindings = {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($id in $script:CatalogIds) {
            if ($id -eq 'TMS-2.2') { continue }   # no finding at all
            if ($id -eq 'AAD-6.3') { $list.Add((& $script:Finding $id 'NotApplicable' '')); $list[$list.Count - 1].Detail = "$($script:EdrMarker) Cortex XDR. Original result: Gap. $($script:S.Marker)"; continue }
            $o = $script:MainOverrides[$id]
            if ($o) { $list.Add((& $script:Finding $id $o[0] $o[1])) } else { $list.Add((& $script:Finding $id 'Satisfied' 'ok')) }
        }
        $list.Add((& $script:Finding 'AAD-4.1' 'Gap' 'duplicate row: worst state wins'))        # AAD-4.1 twice
        $list.Add((& $script:Finding 'EXO-1.1' 'Gap' 'outside the catalog'))
        $list.Add(@{ ControlId = 'bogus'; State = 'Gap'; Severity = 'High'; Title = 'malformed'; Category = 'Governance'; Detail = $script:S.Marker })
        $list.ToArray()
    }
    $script:MainCopilotData = {
        [ordered]@{
            SectionStatus = @{ Licensing = 'Collected'; Users = 'Truncated' }
            SectionErrors = @{ Users = "$($script:S.Error) page cap" }
            LicensingMeasurements = @{
                RecognizedSkuCount     = @{ Value = 1;   Completeness = 'Complete';   Source = 'SubscribedSkus' }
                PurchasedSeats         = @{ Value = 25;  Completeness = 'Complete';   Source = 'SubscribedSkus' }
                SkuConsumedUnits       = @{ Value = 12;  Completeness = 'Complete';   Source = 'SubscribedSkus' }
                EnabledMembers         = @{ Value = 100; Completeness = 'Incomplete'; Source = 'Users' }
                AssignedUsers          = @{ Value = 7;   Completeness = 'Incomplete'; Source = 'Users' }
                AssignedEnabledMembers = @{ Value = 6;   Completeness = 'Incomplete'; Source = 'Users' }
            }
            UserEnumeration = @{ StopReason = 'PageCap'; PagesRead = 200; DistinctAccounts = 100; DuplicateRows = 0; RowsWithoutId = 0; AccountEnabledUnknown = 0 }
            LicensedSkus = @(@{ SkuId = $script:S.SkuId; SkuPartNumber = 'Microsoft_365_Copilot'; PrepaidUnits = 25; ConsumedUnits = 12 })
            Users = @(@{ UserPrincipalName = $script:S.Upn; Id = $script:S.TenantId; AccountEnabled = $true })
            CopilotLicensedUserCount = [int]$script:S.Compat
            TotalUserCount = [int]$script:S.Compat
        }
    }
    $script:MainStudioData = {
        [ordered]@{
            SectionStatus = @{ Environments = 'Collected'; ($script:S.EnvId) = 'Collected' }
            SectionErrors = @{ ($script:S.EnvId + '-b') = $script:S.Error }
            Environments = @(
                @{ Id = $script:S.EnvId; DisplayName = $script:S.EnvName; HasDataverse = $true; AgentsStatus = 'Collected'; AgentCount = 2; ManagedAgentCount = 1 },
                @{ Id = $script:S.EnvId + '-b'; DisplayName = $script:S.EnvName + '-b'; HasDataverse = $true; AgentsStatus = 'Truncated'; AgentCount = 5; ManagedAgentCount = 0 },
                @{ Id = $script:S.EnvId + '-c'; DisplayName = $script:S.EnvName + '-c'; HasDataverse = $false; AgentsStatus = 'NotRun'; AgentCount = $null; ManagedAgentCount = $null }
            )
            Agents = @(@{ Name = $script:S.Agent; EnvironmentId = $script:S.EnvId; OwnerId = $script:S.TenantId })
            Limits = @{ MaxEnvironments = 50 }
        }
    }
    $script:Skus = @(
        @{ SkuPartNumber = 'Microsoft_365_Copilot'; SkuId = $script:S.SkuId; ServicePlans = @('M365_COPILOT_APPS', 'M365_COPILOT_BUSINESS_CHAT', 'M365_COPILOT_TEAMS') },
        @{ SkuPartNumber = 'SPB'; SkuId = $script:S.SkuId; ServicePlans = @('EXCHANGE_S_STANDARD', 'AAD_PREMIUM', 'INTUNE_A') }
    )
    $script:NewRun = {
        param([object] $Metadata, [object[]] $Findings, [object] $CopilotData, [object] $StudioData, [object[]] $Skus, [hashtable] $FailedCollectors = @{ Purview = $true })
        $deps = @($script:CatalogIds | ForEach-Object { $script:Defs[$_].CollectorDependency } | Sort-Object -Unique)
        $raw = [ordered]@{}; $cov = [ordered]@{}
        foreach ($k in $deps) {
            $ok = -not $FailedCollectors.ContainsKey($k)
            $raw[$k] = [ordered]@{ CollectorId = $k; CollectedAt = '2026-11-01T14:00:00Z'; Success = $ok; Data = [ordered]@{ Sentinel = $script:S.Upn } }
            $cov[$k] = @{ Status = $(if ($ok) { 'Collected' } else { 'Failed' }); Note = "$($script:S.Error) $k" }
        }
        if ($null -ne $CopilotData) { $raw['M365Copilot'].Data = $CopilotData } else { $raw.Remove('M365Copilot'); $cov.Remove('M365Copilot') }
        if ($null -ne $StudioData) { $raw['CopilotStudio'].Data = $StudioData } else { $raw.Remove('CopilotStudio'); $cov.Remove('CopilotStudio') }
        $raw['AAD-Inventory'].Data = [ordered]@{ SubscribedSkus = @($Skus); Users = @(@{ UserPrincipalName = $script:S.Upn }) }
        [ordered]@{ Metadata = $Metadata; Findings = @($Findings); Coverage = $cov; RawData = $raw; Exceptions = @(@{ Source = 'Purview'; Message = $script:S.Error }) }
    }
    $script:WriteRun = {
        param([object] $Run, [string] $Name)
        $p = Join-Path $script:Tmp $Name
        ($Run | ConvertTo-Json -Depth 24) | Set-Content -LiteralPath $p -Encoding utf8
        $p
    }
    $script:Hash = { param([string] $p) (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }

    # Build the main scenario the way the standalone script does.
    $script:MainRun = & $script:NewRun (& $script:FullMeta) (& $script:MainFindings) (& $script:MainCopilotData) (& $script:MainStudioData) $script:Skus
    $script:MainPath = & $script:WriteRun $script:MainRun 'main-results.json'
    $script:MainHashBefore = & $script:Hash $script:MainPath
    $script:ScoreBefore = (& $script:Scoring @($script:MainRun.Findings) | ForEach-Object { "$($_.ControlId)=$($_.State)" }) -join ';'
    $script:FindingsInModuleBefore = @(Get-TPFindings).Count

    $script:Rec   = Read-TPRunRecord -Path $script:MainPath
    $script:Facts = Read-TPAiUseFacts -Path $script:MainPath
    $script:Scope = Get-TPAiUseReviewScope -Path $script:MainPath
    $script:M = Get-TPAiReadinessReview -Findings @($script:Rec.Findings) -Metadata $script:Rec.Metadata -Facts $script:Facts -ScopeBuckets $script:Scope.Buckets -ClientName 'Contoso <script>alert(1)</script> & Co' -PreparedBy 'Example Managed IT, LLC' -BlockerControlIds @('AAD-1.2', 'AAD-1.1', 'SPO-1.1', 'SPO-1.2', 'AAD-6.2', 'AAD-15.1', 'PVW-1.1', 'PPL-3.5', 'PPL-4.1', 'PPL-4.2')
    $script:GroupOf = { param([string] $id) @($script:M.Groups.Keys | Where-Object { @($script:M.Groups[$_] | ForEach-Object ControlId) -contains $id }) }
    $script:ItemOf  = { param([string] $id) @($script:M.Groups.Values | ForEach-Object { $_ } | Where-Object { $_.ControlId -eq $id })[0] }

    # In-memory facts for the count scenarios (no file; ScopeBuckets empty).
    $script:FactsWith = {
        param([object] $CopilotData, [object] $Studio = $null, [object[]] $Skus = @())
        [ordered]@{ Available = $true; IsIncidentResponse = $false
                    Copilot = $(if ($null -ne $CopilotData) { @{ Success = $true; Data = $CopilotData } } else { $null })
                    CopilotStudio = $Studio; SubscribedSkus = $Skus; Coverage = @{}; RawDataSuccess = @{} }
    }
    $script:ModelWith = {
        param([object] $CopilotData, [object] $Studio = $null)
        Get-TPAiReadinessReview -Findings @(& $script:MainFindings) -Metadata (& $script:FullMeta) -Facts (& $script:FactsWith $CopilotData $Studio) -ScopeBuckets @{}
    }
    $script:CountOf = { param($model, [string] $kind, [string] $label) @($model.Observed.Copilot.Counts | Where-Object { $_.Label -eq $label })[0] }
}

BeforeDiscovery {
    $script:Headless = @(
        $env:TP_PDF_BROWSER,
        '/opt/pw-browsers/chromium_headless_shell-1243/chrome-headless-shell-linux64/chrome-headless-shell'
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
}

AfterAll {
    if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'AI readiness review model: the catalog' {
    It 'is versioned, dated, and names 48 controls that all exist in controls.json' {
        $script:Catalog.Version | Should -Not -BeNullOrEmpty
        $script:Catalog.VendorFactsRetrieved | Should -Match '^\d{4}-\d{2}-\d{2}$'
        $script:CatalogIds.Count | Should -Be 48
        @($script:CatalogIds | Sort-Object -Unique).Count | Should -Be 48
        foreach ($id in $script:CatalogIds) { $script:Defs.ContainsKey($id) | Should -BeTrue -Because "$id must be a control" }
        $script:CatalogIds | Should -Contain 'PPL-3.3'
        @($script:Catalog.Observations | ForEach-Object ControlId) | Should -Be @('PPL-3.3')
        $script:Catalog.ControlsJsonTotal | Should -Be $script:Defs.Count
    }
    It 'every reference and vendor source is an https Microsoft URL with a retrieval date' {
        $refs = @($script:Catalog.Controls | ForEach-Object Reference | Where-Object { $_ }) + @($script:Catalog.VendorFacts | ForEach-Object Source)
        $refs.Count | Should -BeGreaterThan 5
        foreach ($r in $refs) {
            $r.Url | Should -Match '^https://([a-z0-9-]+\.)*microsoft\.com/'
            $r.Retrieved | Should -Match '^\d{4}-\d{2}-\d{2}$'
            $r.Title | Should -Not -BeNullOrEmpty
        }
    }
    It 'the five organizational areas carry an evidence type and roles from the fixed set; the sensitive-information area has both wordings' {
        $areas = @($script:Catalog.Organizational)
        $areas.Count | Should -Be 5
        $roles = & $script:Mod { Get-TPAiUseReviewRoles }
        foreach ($a in $areas) {
            $a.EvidenceType | Should -Not -BeNullOrEmpty
            @($a.SuggestedRoles).Count | Should -BeGreaterThan 0
            foreach ($r in $a.SuggestedRoles) { $roles | Should -Contain $r }
        }
        $si = @($areas | Where-Object Id -eq 'sensitive-information')[0]
        $si.HipaaWording | Should -Match 'ePHI'
        $si.GeneralWording | Should -Not -Match 'ePHI'
    }
    Context 'a defective catalog is an error, never a silent drop' {
        BeforeAll {
            $script:Raw = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config' 'ai-readiness-review.json') -Raw | ConvertFrom-Json -AsHashtable -Depth 32
            $script:Bad = {
                param([scriptblock] $Mutate, [string] $Name)
                $copy = $script:Raw | ConvertTo-Json -Depth 32 | ConvertFrom-Json -AsHashtable -Depth 32
                & $Mutate $copy
                $p = Join-Path $script:Tmp "catalog-$Name.json"
                ($copy | ConvertTo-Json -Depth 32) | Set-Content -LiteralPath $p -Encoding utf8
                $p
            }
        }
        It 'a control listed twice' {
            $p = & $script:Bad { param($c) $c.placements += @{ ControlId = 'SPO-1.1'; Relationship = 'General'; Scope = 's'; Explanation = 'e'; Reference = $null } } 'dup'
            { & $script:LoadCatalog $p } | Should -Throw '*lists SPO-1.1 twice*'
        }
        It 'an observation that repeats a control' {
            $p = & $script:Bad { param($c) $c.observations += @{ ControlId = 'SPO-1.1'; Why = 'w' } } 'dup2'
            { & $script:LoadCatalog $p } | Should -Throw '*lists SPO-1.1 twice*'
        }
        It 'an id not in controls.json' {
            $p = & $script:Bad { param($c) $c.placements += @{ ControlId = 'ZZZ-9.9'; Relationship = 'General'; Scope = 's'; Explanation = 'e'; Reference = $null } } 'unknown'
            { & $script:LoadCatalog $p } | Should -Throw '*ZZZ-9.9, which is not in controls.json*'
        }
        It 'an id that is not a control id' {
            $p = & $script:Bad { param($c) $c.placements += @{ ControlId = 'drop table'; Relationship = 'General'; Scope = 's'; Explanation = 'e'; Reference = $null } } 'shape'
            { & $script:LoadCatalog $p } | Should -Throw '*not a control id*'
        }
        It 'an unknown relationship' {
            $p = & $script:Bad { param($c) $c.placements[0].Relationship = 'Vibes' } 'rel'
            { & $script:LoadCatalog $p } | Should -Throw '*unknown relationship*'
        }
        It 'a reference that is not https or not Microsoft' {
            $plain = 'ht' + 'tp://learn.microsoft.com/x'
            $p = & $script:Bad { param($c) $c.placements[0].Reference = @{ Title = 't'; Url = $plain; Retrieved = '2026-11-10' } } 'http'
            { & $script:LoadCatalog $p } | Should -Throw '*not an https Microsoft URL*'
            $p = & $script:Bad { param($c) $c.vendorFacts[0].Source = @{ Title = 't'; Url = 'https://example.com/microsoft.com/x'; Retrieved = '2026-11-10' } } 'host'
            { & $script:LoadCatalog $p } | Should -Throw '*not an https Microsoft URL*'
        }
        It 'a reference without a retrieval date' {
            $p = & $script:Bad { param($c) $c.placements[0].Reference = @{ Title = 't'; Url = 'https://learn.microsoft.com/x' } } 'date'
            { & $script:LoadCatalog $p } | Should -Throw '*retrieval date*'
        }
        It 'a definition that is not exactly the placed and observed controls' {
            $p = & $script:Bad { param($c) $c.Controls = @($c.Controls | Where-Object { $_ -ne 'SPO-1.1' }) } 'def-missing'
            { & $script:LoadCatalog $p } | Should -Throw '*places SPO-1.1, which is not in the definition*'
            $p = & $script:Bad { param($c) $c.Controls = @($c.Controls) + 'EXO-1.1' } 'def-extra'
            { & $script:LoadCatalog $p } | Should -Throw '*names EXO-1.1, which is neither placed nor observed*'
        }
        It 'RawDataKeys that leave out a dependency or name a key no collector sets' {
            $p = & $script:Bad { param($c) $c.RawDataKeys = @($c.RawDataKeys | Where-Object { $_ -ne 'Purview' }) } 'keys-missing'
            { & $script:LoadCatalog $p } | Should -Throw '*leaves out Purview*'
            $p = & $script:Bad { param($c) $c.RawDataKeys = @($c.RawDataKeys) + 'Not-A-Key' } 'keys-unknown'
            { & $script:LoadCatalog $p } | Should -Throw '*Not-A-Key, which no collector sets*'
        }
        It 'ViewOnlyRawDataKeys that repeat a key, name a key no view-only collector sets, or repeat a RawDataKeys entry' {
            $p = & $script:Bad { param($c) $c.ViewOnlyRawDataKeys = @('AAD-MfaCoverage', 'AAD-MfaCoverage') } 'view-dup'
            { & $script:LoadCatalog $p } | Should -Throw '*(ViewOnlyRawDataKeys) lists AAD-MfaCoverage twice*'
            $p = & $script:Bad { param($c) $c.ViewOnlyRawDataKeys = @('AAD-Users') } 'view-unknown'
            { & $script:LoadCatalog $p } | Should -Throw '*names AAD-Users, which no view-only collector sets*'
            $p = & $script:Bad { param($c) $c.RawDataKeys = @($c.RawDataKeys) + 'AAD-MfaCoverage' } 'view-both'
            { & $script:LoadCatalog $p } | Should -Throw '*AAD-MfaCoverage in both RawDataKeys and ViewOnlyRawDataKeys*'
        }
        It 'a suggested role outside the fixed set' {
            $p = & $script:Bad { param($c) $c.organizational[0].SuggestedRoles = @('Business owner', 'Chief Vibes Officer') } 'role'
            { & $script:LoadCatalog $p } | Should -Throw '*outside the fixed set*'
        }
    }
}

Describe 'AI readiness review model: placement' {
    It 'puts every catalog control in exactly one group and the counts sum to the catalog' {
        $script:M.Available | Should -BeTrue
        $script:M.CatalogControls | Should -Be 48
        ($script:M.Counts.Values | Measure-Object -Sum).Sum | Should -Be 48
        $all = @($script:M.Groups.Values | ForEach-Object { $_ } | ForEach-Object ControlId)
        $all.Count | Should -Be 48
        @($all | Group-Object | Where-Object Count -gt 1).Count | Should -Be 0
        foreach ($id in $script:CatalogIds) { @(& $script:GroupOf $id).Count | Should -Be 1 -Because "$id must be placed once" }
    }
    It 'PPL-3.3 is an observation and never a safeguard, whatever its finding says' {
        (& $script:GroupOf 'PPL-3.3') | Should -Be @('Observed')
        $passing = @(& $script:MainFindings | ForEach-Object { if ($_.ControlId -eq 'PPL-3.3') { $_.State = 'Satisfied' }; $_ })
        $m = Get-TPAiReadinessReview -Findings $passing -Metadata (& $script:FullMeta) -Facts $script:Facts -ScopeBuckets @{}
        @($m.Groups.Verified | ForEach-Object ControlId) | Should -Not -Contain 'PPL-3.3'
        @($m.Groups.Observed | ForEach-Object ControlId) | Should -Be @('PPL-3.3')
    }
    It 'Satisfied is in place; Gap and Partial need attention; a duplicate finding collapses to its worst state' {
        (& $script:GroupOf 'SPO-1.2') | Should -Be @('Verified')
        (& $script:GroupOf 'PPL-3.4') | Should -Be @('Attention')
        (& $script:GroupOf 'SPO-1.1') | Should -Be @('Attention')
        (& $script:ItemOf 'SPO-1.1').Text | Should -Match 'only partly in place'
        (& $script:GroupOf 'AAD-4.1') | Should -Be @('Attention')
        (& $script:ItemOf 'AAD-4.1').State | Should -Be 'Gap'
        $script:M.Reconciliation.DuplicateFindingsCollapsed | Should -Be 1
    }
    It 'DEF-4.2, SPO-1.4 and SPO-3.4 are link-grouped for the score and still placed by their own finding here' {
        foreach ($id in 'DEF-4.2', 'SPO-1.4', 'SPO-3.4') { (& $script:ItemOf $id).State | Should -Not -Be 'NoFinding' -Because $id }
        (& $script:ItemOf 'DEF-4.2').Reason | Should -Be 'NotCollected'
        (& $script:GroupOf 'SPO-1.4') | Should -Be @('Verified')
    }
    It 'a malformed finding is dropped and counted; a finding outside the catalog is not reviewed' {
        # Through the record reader the malformed row is dropped before the model sees it (and counted there);
        # fed directly, the model applies the same replay rule itself.
        $script:Rec.DroppedFindings | Should -Be 1
        $script:M.Reconciliation.FindingsSupplied | Should -Be (@($script:MainRun.Findings).Count - 1)
        $script:M.Reconciliation.FindingsDropped | Should -Be 0
        $direct = Get-TPAiReadinessReview -Findings @(& $script:MainFindings) -Metadata (& $script:FullMeta) -Facts $script:Facts -ScopeBuckets @{}
        $direct.Reconciliation.FindingsDropped | Should -Be 1
        $direct.Reconciliation.DuplicateFindingsCollapsed | Should -Be 1
        $direct.Counts.Verified | Should -Be $script:M.Counts.Verified
        $all = @($script:M.Groups.Values | ForEach-Object { $_ } | ForEach-Object ControlId)
        $all | Should -Not -Contain 'EXO-1.1'
        $all | Should -Not -Contain 'bogus'
    }
    It 'a control with no finding is named as such, never dropped and never a pass' {
        (& $script:GroupOf 'TMS-2.2') | Should -Be @('NotVerified')
        $it = & $script:ItemOf 'TMS-2.2'
        $it.Reason | Should -Be 'NoFinding'
        $it.State | Should -Be 'NoFinding'
        $it.Text | Should -Match 'No finding for this control'
    }
    It 'every NotApplicable reason comes from the scope classifier, and the attested one is its own group' {
        (& $script:ItemOf 'PVW-4.3').Reason | Should -Be 'NotCollected'
        (& $script:ItemOf 'PVW-4.3').ScopeBucket | Should -Be 'CollectionIncomplete'
        (& $script:ItemOf 'PVW-1.4').Reason | Should -Be 'NotCollected' -Because 'a failed collector is named before any license signal'
        (& $script:ItemOf 'PPL-3.2').Reason | Should -Be 'LicenseNotHeld'
        (& $script:ItemOf 'SPO-5.3').Reason | Should -Be 'ManualReview'
        (& $script:ItemOf 'AAD-6.4').Reason | Should -Be 'CheckErrored'
        (& $script:GroupOf 'AAD-6.3') | Should -Be @('Attested')
        (& $script:ItemOf 'AAD-6.3').Reason | Should -Be 'ThirdPartyDeclared'
        (& $script:ItemOf 'AAD-6.3').Text | Should -Match 'not verified by this assessment'
        $script:M.Counts.Attested | Should -Be 1
    }
    It 'a Satisfied finding beside a collector that did not complete is a conflict, not a safeguard' {
        (& $script:GroupOf 'DEF-4.1') | Should -Be @('NotVerified')
        (& $script:ItemOf 'DEF-4.1').Reason | Should -Be 'EvidenceConflict'
        (& $script:ItemOf 'DEF-4.1').CoverageStatus | Should -Be 'Failed'
    }
    It 'the group counts follow from the scenario' {
        $script:M.Counts.Observed | Should -Be 1
        $script:M.Counts.Attention | Should -Be 4
        $script:M.Counts.Attested | Should -Be 1
        $script:M.Counts.NotVerified | Should -Be 14 -Because 'PVW-1.1, PVW-2.5 and PVW-2.6 read Satisfied beside the failed Purview collector'
        $script:M.Counts.Verified | Should -Be 28
        $script:M.EvidenceGaps.NotCollected | Should -Be 6
    }
    It 'refuses a partial run that does not cover the review, a quick scan and an incident-response file with a reason' {
        foreach ($meta in @(
            @{ TenantDomain = 'x.com'; ControlSelection = @{ Partial = $true; SelectedCount = 1; TotalControls = 253 } },
            @{ TenantDomain = 'x.com'; QuickScan = $true })) {
            $m = Get-TPAiReadinessReview -Findings @(& $script:MainFindings) -Metadata $meta -Facts $script:Facts -ScopeBuckets @{}
            $m.Available | Should -BeFalse
            $m.Refused | Should -BeTrue
            $m.Note | Should -Match 'not written from (this partial run|a quick scan)'
        }
        $ir = Get-TPAiReadinessReview -Findings @() -Metadata (& $script:FullMeta) -Facts @{ IsIncidentResponse = $true } -ScopeBuckets @{}
        $ir.Refused | Should -BeTrue
        $ir.Note | Should -Match 'incident-response'
    }
    It 'an eligible run whose reads failed is rendered, with the gaps visible' {
        $m = Get-TPAiReadinessReview -Findings @(& $script:MainFindings) -Metadata (& $script:FullMeta) -Facts (& $script:FactsWith @{ SectionStatus = @{ Licensing = 'Failed'; Users = 'NotRun' } } @{ Success = $false; ListStatus = 'Failed'; Environments = @(); MaxEnvironments = 50 }) -ScopeBuckets @{}
        $m.Available | Should -BeTrue
        $m.Observed.Copilot.Summary | Should -Match 'was not read, so whether any Copilot seat exists is unknown'
        $m.Observed.CopilotStudio.Summary | Should -Match 'could not be read, so the agent inventory is unknown'
        $m.Observed.CopilotStudio.Summary | Should -Match 'does not show that no agent exists'
    }
}

Describe 'AI readiness review model: counts' {
    It 'the main scenario: a complete count, a lower bound and a truncated enumeration are told apart' {
        $cp = $script:M.Observed.Copilot
        $cp.Assignment | Should -Be 'Assigned'
        $cp.Reason | Should -Be 'AtLeast'
        $cp.Summary | Should -Match 'at least 7 account\(s\); the user enumeration did not complete'
        (& $script:CountOf $script:M 'x' 'Copilot seats purchased').Display | Should -Be '25'
        (& $script:CountOf $script:M 'x' 'Copilot seats purchased').Status | Should -Be 'Complete'
        (& $script:CountOf $script:M 'x' 'Distinct accounts holding a seat').Display | Should -Be 'at least 7'
        (& $script:CountOf $script:M 'x' 'Distinct accounts holding a seat').Status | Should -Be 'LowerBound'
        (& $script:CountOf $script:M 'x' 'Enabled member accounts').Display | Should -Be 'at least 100'
        $cp.UsersRead | Should -Be 'Truncated'
        (& $script:ItemOf 'PPL-3.3').Text | Should -Match 'user enumeration did not complete'
    }
    It 'a collected zero is zero, stated with the Chat note and never as "no AI"' {
        $m = & $script:ModelWith @{
            SectionStatus = @{ Licensing = 'Collected'; Users = 'Collected' }
            LicensingMeasurements = @{
                RecognizedSkuCount = @{ Value = 1; Completeness = 'Complete' }; PurchasedSeats = @{ Value = 10; Completeness = 'Complete' }
                SkuConsumedUnits = @{ Value = 0; Completeness = 'Complete' }; EnabledMembers = @{ Value = 40; Completeness = 'Complete' }
                AssignedUsers = @{ Value = 0; Completeness = 'Complete' }; AssignedEnabledMembers = @{ Value = 0; Completeness = 'Complete' } } }
        $m.Observed.Copilot.Assignment | Should -Be 'NoneAssigned'
        $m.Observed.Copilot.Summary | Should -Match 'no seat is assigned\. This does not show that AI tools are unused'
        (& $script:CountOf $m 'x' 'Distinct accounts holding a seat').Display | Should -Be '0'
        (& $script:CountOf $m 'x' 'Distinct accounts holding a seat').Status | Should -Be 'Complete'
        (& $script:ItemOf 'PPL-3.3') | Out-Null
        @($m.Groups.Observed)[0].Text | Should -Be '0 of 40 enabled member accounts hold a Copilot seat'
        $m.Observed.Statements.Chat | Should -Be (& $script:ChatNote)
    }
    It 'an incomplete read that found none is "not established", never zero' {
        $m = & $script:ModelWith @{
            SectionStatus = @{ Licensing = 'Collected'; Users = 'Truncated' }
            LicensingMeasurements = @{
                RecognizedSkuCount = @{ Value = 1; Completeness = 'Complete' }
                EnabledMembers = @{ Value = 40; Completeness = 'Incomplete' }
                AssignedUsers = @{ Value = 0; Completeness = 'Incomplete' }; AssignedEnabledMembers = @{ Value = 0; Completeness = 'Incomplete' } } }
        $m.Observed.Copilot.Assignment | Should -Be 'Unknown'
        $m.Observed.Copilot.Summary | Should -Match 'could not be determined'
        $c = & $script:CountOf $m 'x' 'Distinct accounts holding a seat'
        $c.Status | Should -Be 'NotEstablished'
        $c.Display | Should -Match 'Not established'
        $c.Value | Should -BeNullOrEmpty
        (& $script:CountOf $m 'x' 'Seat assignments the subscriptions report').Status | Should -Be 'NotRead'
    }
    It 'a failed subscription read is "not read" on every count and the state is unknown' {
        $m = & $script:ModelWith @{ SectionStatus = @{ Licensing = 'Failed'; Users = 'NotRun' }; SectionErrors = @{ Licensing = $script:S.Error } }
        $m.Observed.Copilot.Reason | Should -Be 'LicensingNotCollected'
        foreach ($c in $m.Observed.Copilot.Counts) { $c.Status | Should -Be 'NotRead'; $c.Display | Should -Be 'Not read' }
        ($m | ConvertTo-Json -Depth 20) | Should -Not -Match $script:S.Error
    }
    It 'a recognized SKU with nothing assigned is not "no AI": the Chat and add-on statements are always present' {
        $m = & $script:ModelWith @{
            SectionStatus = @{ Licensing = 'Collected'; Users = 'Collected' }
            LicensingMeasurements = @{ RecognizedSkuCount = @{ Value = 0; Completeness = 'Complete' } } }
        $m.Observed.Copilot.RecognizedSku | Should -Be 'None'
        $m.Observed.Copilot.Summary | Should -Match 'no SKU this tool recognizes as Microsoft Copilot'
        $m.Observed.Statements.AddOn | Should -Match 'does not establish that AI is unavailable or unused'
        $m.Observed.Statements.Usage | Should -Match 'not usage'
    }
    It 'an older file without read statuses is unknown completeness, and its compatibility counts are not read' {
        $legacy = & $script:NewRun (& $script:FullMeta) (& $script:MainFindings) ([ordered]@{
            LicensedSkus = @(@{ SkuId = $script:S.SkuId; SkuPartNumber = 'Microsoft_365_Copilot'; PrepaidUnits = 10; ConsumedUnits = 0 })
            CopilotLicensedUserCount = [int]$script:S.Compat; TotalUserCount = [int]$script:S.Compat }) $null $script:Skus
        $p = & $script:WriteRun $legacy 'legacy-results.json'
        $facts = Read-TPAiUseFacts -Path $p
        ($facts | ConvertTo-Json -Depth 20) | Should -Not -Match $script:S.Compat
        $m = Get-TPAiReadinessReview -Findings @(& $script:MainFindings) -Metadata (& $script:FullMeta) -Facts $facts -ScopeBuckets @{}
        $m.Observed.Copilot.Basis | Should -Be 'Legacy'
        $m.Observed.Copilot.Reason | Should -Be 'StatusNotRecorded'
        $m.Observed.Copilot.Summary | Should -Match 'does not record whether the subscription list was read'
        ($m | ConvertTo-Json -Depth 20) | Should -Not -Match "\b$($script:S.Compat)\b"
        $m.Observed.CopilotStudio.Available | Should -BeFalse
        $m.Observed.CopilotStudio.Agents.Display | Should -Be 'Not read'
    }
    It 'an older file whose SKU rows carry consumed seats is positive evidence of unknown completeness' {
        $m = & $script:ModelWith ([ordered]@{ LicensedSkus = @(@{ SkuId = 'x'; SkuPartNumber = 'Microsoft_365_Copilot'; ConsumedUnits = 3 }) })
        $m.Observed.Copilot.Assignment | Should -Be 'Assigned'
        $m.Observed.Copilot.Summary | Should -Match 'the number of accounts holding them was not established'
    }
    It 'the Copilot Studio inventory follows the collector contract' {
        $cs = $script:M.Observed.CopilotStudio
        $cs.ListStatus | Should -Be 'Collected'
        $cs.EnvironmentsListed | Should -Be 3
        $cs.DataverseEnvironments | Should -Be 2
        $cs.EnvironmentsRead | Should -Be 1
        $cs.EnvironmentsTruncated | Should -Be 1
        $cs.EnvironmentsNotRead | Should -Be 1
        $cs.CapApplied | Should -BeFalse
        $cs.Agents.Status | Should -Be 'LowerBound'
        $cs.Agents.Display | Should -Be 'at least 7'
        $cs.ManagedAgents.Display | Should -Be 'at least 1'
        $cs.Summary | Should -Match 'lower bounds, not a tenant-wide total'
    }
    It 'Copilot Studio: complete, capped, failed, unread-count and absent inventories render differently' {
        $sum = { param($s) & $script:Mod { param($x) Get-TPAiUseCopilotStudioSummary -Summary $x } $s }
        $complete = & $sum @{ ListStatus = 'Collected'; Environments = @(@{ HasDataverse = $true; AgentsStatus = 'Collected'; AgentCount = 2; ManagedAgentCount = 0 }, @{ HasDataverse = $true; AgentsStatus = 'Collected'; AgentCount = 3; ManagedAgentCount = 1 }); MaxEnvironments = 50 }
        $complete.Agents.Status | Should -Be 'Complete'; $complete.Agents.Display | Should -Be '5'; $complete.Summary | Should -Match 'read in full'
        $capped = & $sum @{ ListStatus = 'Collected'; Environments = @(@{ HasDataverse = $true; AgentsStatus = 'Collected'; AgentCount = 1 }, @{ HasDataverse = $true; AgentsStatus = 'Collected'; AgentCount = 1 }, @{ HasDataverse = $true; AgentsStatus = 'NotRun' }); MaxEnvironments = 2 }
        $capped.CapApplied | Should -BeTrue; $capped.Agents.Status | Should -Be 'LowerBound'; $capped.Summary | Should -Match 'environment cap applied'
        $failed = & $sum @{ ListStatus = 'Failed'; Environments = @(); MaxEnvironments = 50 }
        $failed.Agents.Status | Should -Be 'NotRead'; $failed.Summary | Should -Match 'could not be read'
        $noCount = & $sum @{ ListStatus = 'Collected'; Environments = @(@{ HasDataverse = $true; AgentsStatus = 'Collected' }); MaxEnvironments = 50 }
        $noCount.Agents.Status | Should -Be 'NotRead' -Because 'a read with no recorded count is not zero'
        $absent = & $sum $null
        $absent.Available | Should -BeFalse; $absent.Summary | Should -Match 'did not run'
        $zero = & $sum @{ ListStatus = 'Collected'; Environments = @(@{ HasDataverse = $true; AgentsStatus = 'Collected'; AgentCount = 0; ManagedAgentCount = 0 }); MaxEnvironments = 50 }
        $zero.Agents.Status | Should -Be 'Complete'; $zero.Agents.Display | Should -Be '0'
    }
    It 'New-TPAiUseCount: a value that is not a whole number is not read' {
        foreach ($bad in @('7a', 7.5, -1, '', $true)) { (& $script:NewCount $bad 'Complete').Status | Should -Be 'NotRead' -Because "'$bad'" }
        (& $script:NewCount '12' 'Complete').Value | Should -Be 12
        (& $script:NewCount 3 'Weird').Status | Should -Be 'NotRead'
    }
    It 'entitlement is read from the recorded SKUs through the license profile, and "not read" when there are none' {
        $ent = @($script:M.Observed.Entitlement)
        @($ent | Where-Object Label -eq 'Microsoft Copilot (paid add-on)')[0].Status | Should -Be 'Detected'
        @($ent | Where-Object Label -eq 'Copilot Studio')[0].Status | Should -Be 'NotDetected'
        $script:M.Observed.LicensingRead | Should -BeTrue
        $m = & $script:ModelWith (& $script:MainCopilotData)
        $m.Observed.LicensingRead | Should -BeFalse
        foreach ($e in $m.Observed.Entitlement) { $e.Status | Should -Be 'NotRead'; $e.Display | Should -Match 'not read' }
    }
}

Describe 'AI readiness review model: organizational areas and next steps' {
    It 'the five areas are always present and never recorded by the assessment; roles are suggestions' {
        $areas = @($script:M.Organizational)
        $areas.Count | Should -Be 5
        foreach ($a in $areas) { $a.Status | Should -Be 'NotRecorded'; $a.Evidence | Should -Be 'Not recorded in this assessment' }
        $steps = @($script:M.NextSteps.ClientDecisions)
        $steps.Count | Should -Be 5
        foreach ($s in $steps) { $s.ResponsibleRole | Should -Match '\(suggested\)$'; $s.Effort | Should -Be 'Review only' }
    }
    It 'the HIPAA switch selects the ePHI wording only and says so' {
        $h = Get-TPAiReadinessReview -Findings @($script:Rec.Findings) -Metadata $script:Rec.Metadata -Facts $script:Facts -ScopeBuckets $script:Scope.Buckets -Hipaa
        @($h.Organizational | Where-Object Id -eq 'sensitive-information')[0].Wording | Should -Match 'ePHI'
        $h.Statements.Hipaa | Should -Match 'does not assess, verify or determine HIPAA compliance'
        @($script:M.Organizational | Where-Object Id -eq 'sensitive-information')[0].Wording | Should -Not -Match 'ePHI'
        $script:M.Statements.Hipaa | Should -Be ''
        ($h | ConvertTo-Json -Depth 20) | Should -Not -Match '(?i)HIPAA[- ]compliant|compliant with HIPAA'
    }
    It 'steps are grouped by what each needs, with an evidence basis and a verification' {
        $ns = $script:M.NextSteps
        @($ns.LicensingOrProjects | ForEach-Object ControlId) | Should -Contain 'PPL-3.4'
        @($ns.LicensingOrProjects | Where-Object ControlId -eq 'PPL-3.4')[0].Dependency | Should -Be 'License: Power Platform + Copilot Studio license'
        @($ns.LicensingOrProjects | ForEach-Object ControlId) | Should -Contain 'PPL-3.2'
        @($ns.CurrentCapabilities | ForEach-Object ControlId) | Should -Contain 'SPO-1.1'
        @($ns.CurrentCapabilities | ForEach-Object ControlId) | Should -Contain 'PPL-4.1'
        @($ns.AdditionalCollection | ForEach-Object ControlId) | Should -Contain 'DEF-4.1'
        @($ns.AdditionalCollection | ForEach-Object ControlId) | Should -Contain 'TMS-2.2'
        @($ns.AdditionalCollection | ForEach-Object ControlId) | Should -Not -Contain 'PPL-3.2'
        foreach ($s in @($ns.Values | ForEach-Object { $_ })) {
            $s.EvidenceBasis | Should -Not -BeNullOrEmpty
            $s.Verification | Should -Not -BeNullOrEmpty
            $s.Effort | Should -Not -Match '\d+\s*(h|hrs?|hours?|days?|weeks?)\b'
        }
    }
    It 'a control with no operational-impact entry says so, never "no impact"' {
        $it = @($script:M.Groups.Attention | Where-Object { $null -eq $_.Impact })
        foreach ($x in $it) { @($script:M.NextSteps.CurrentCapabilities + $script:M.NextSteps.LicensingOrProjects | Where-Object ControlId -eq $x.ControlId)[0].OperationalImpact | Should -Match 'not documented' }
        ($script:M | ConvertTo-Json -Depth 20) | Should -Not -Match '(?i)"no impact"'
    }
}

Describe 'AI readiness review model: privacy' {
    It 'the facts reader keeps only the allowlisted aggregates' {
        $json = $script:Facts | ConvertTo-Json -Depth 20
        # #460: the facts keep SKU ids (Microsoft's product identifiers, the same
        # in every tenant), because the eligible-license catalog is keyed by them;
        # the model below still carries none.
        foreach ($k in 'Marker', 'Upn', 'TenantId', 'Operator', 'Domain', 'EnvName', 'EnvId', 'Agent', 'Error', 'Compat') { $json | Should -Not -Match ([regex]::Escape($script:S[$k])) -Because "facts must not carry $k" }
        $script:Facts.Copilot.Data.LicensedSkus[0].SkuId | Should -Be 'present'
        $script:Facts.Coverage.Purview | Should -Be 'Failed'
        $script:Facts.RawDataSuccess.Purview | Should -BeFalse
        $script:Facts.RawDataSuccess.M365Copilot | Should -BeTrue
    }
    It 'the model carries no detail, account, identifier, name or error text' {
        $json = $script:M | ConvertTo-Json -Depth 24
        foreach ($k in 'Marker', 'Upn', 'TenantId', 'Operator', 'Domain', 'EnvName', 'EnvId', 'Agent', 'Error', 'SkuId', 'Compat') { $json | Should -Not -Match ([regex]::Escape($script:S[$k])) -Because "model must not carry $k" }
        $json | Should -Not -Match '(?i)TenantId|TenantDomain|Operator"'
    }
    It 'the scope helper returns bucket names only' {
        $json = $script:Scope | ConvertTo-Json -Depth 8
        foreach ($k in 'Marker', 'Upn', 'TenantId', 'Error') { $json | Should -Not -Match ([regex]::Escape($script:S[$k])) }
        $script:Scope.RunScope | Should -Be 'Full'
        $script:Scope.DroppedFindings | Should -Be 1
    }
    It 'refuses a file that is not JSON, not an object, or too large, with a fixed sentence' {
        $p = Join-Path $script:Tmp 'notjson.json'; Set-Content -LiteralPath $p -Value "{ not json $($script:S.Upn)" -Encoding utf8
        { Read-TPAiUseFacts -Path $p } | Should -Throw 'The results file is not valid JSON.'
        $p = Join-Path $script:Tmp 'array.json'; Set-Content -LiteralPath $p -Value "[1,2,`"$($script:S.Upn)`"]" -Encoding utf8
        { Read-TPAiUseFacts -Path $p } | Should -Throw 'The file is not an assessment results file.'
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib' 'Get-TPAiReadinessReview.ps1') -Raw
        $src | Should -Match 'Get-TPRunRecordMaxBytes'
        $src | Should -Match '\$refusal\.TooLarge' -Because 'the oversized file is refused with the one fixed sentence'
    }
    It 'the fixed refusal sentences are written once (Get-TPResultsFileRefusal) and the review copies none' {
        $refusals = & $script:Mod { Get-TPResultsFileRefusal }
        @($refusals.Keys) | Should -Be @('NotAFile', 'TooLarge', 'NotJson', 'NotResults')
        $review = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib' 'Get-TPAiReadinessReview.ps1') -Raw
        $reader = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib' 'Read-TPRunRecord.ps1') -Raw
        foreach ($s in @($refusals.Values)) {
            $review | Should -Not -Match ([regex]::Escape($s)) -Because 'the review throws and recognizes the one definition'
            ([regex]::Matches($reader, [regex]::Escape($s))).Count | Should -Be 1 -Because "'$s' is written once, in Get-TPResultsFileRefusal"
        }
    }
    It 'an incident-response file is recognized by DeepDives or by EMAIL-/SIGNIN- findings' {
        $ir1 = & $script:WriteRun @{ Metadata = (& $script:FullMeta); DeepDives = @(@{ User = $script:S.Upn }); Findings = @() } 'ir1.json'
        (Read-TPAiUseFacts -Path $ir1).IsIncidentResponse | Should -BeTrue
        $ir2 = & $script:WriteRun @{ Metadata = (& $script:FullMeta); Findings = @(@{ ControlId = 'SIGNIN-1.1'; State = 'Gap'; Severity = 'High' }) } 'ir2.json'
        (Read-TPAiUseFacts -Path $ir2).IsIncidentResponse | Should -BeTrue
        (Read-TPAiUseFacts -Path $ir2).Available | Should -BeFalse
    }
}

Describe 'AI readiness review model: the page' {
    BeforeAll {
        Mock -ModuleName 'TenantPosture' Find-TPPdfBrowser -MockWith { $null }
        $script:Files = Publish-TPAiReadinessReview -Model $script:M -OutputPath (Join-Path $script:Tmp 'contoso-ai-readiness-review.html') -Pdf -GeneratedAt ([datetime]::new(2041, 1, 2, 3, 4, 0, [DateTimeKind]::Utc))
        $script:Html = Get-Content -LiteralPath $script:Files.Html -Raw
        $h = Get-TPAiReadinessReview -Findings @($script:Rec.Findings) -Metadata $script:Rec.Metadata -Facts $script:Facts -ScopeBuckets $script:Scope.Buckets -ClientName 'Clinic' -Hipaa
        $script:HipaaHtml = Get-Content -LiteralPath (Publish-TPAiReadinessReview -Model $h -OutputPath (Join-Path $script:Tmp 'clinic-ai-readiness-review.html')).Html -Raw
    }
    It 'says what it is and is not before any number' {
        $not = $script:Html.IndexOf('What this is not.')
        $not | Should -BeGreaterThan 0
        $script:Html.IndexOf('id="fix-before-rollout"') | Should -BeGreaterThan $not
        $script:Html | Should -Match 'not an AI risk assessment'
        $script:Html | Should -Match 'not a determination of compliance'
        $script:Html | Should -Match 'not a statement that AI use is safe, approved or governed'
        $script:Html | Should -Match 'not a score'
    }
    It 'never claims compliance, safety, approval or readiness' {
        foreach ($page in @($script:Html, $script:HipaaHtml)) {
            $page | Should -Not -Match '(?i)\b(you are|organization is|tenant is|fully|now)\s+compliant\b|\bcompliant with\b|\bHIPAA[- ]compliant\b'
            $page | Should -Not -Match '(?i)\bAI[- ]ready\b|\bready for AI\b|\bsafe to (use|deploy|enable)\b|\bapproved for AI\b|\bis governed\b'
        }
    }
    It 'escapes tenant text and loads and runs nothing' {
        $script:Html | Should -Match 'Contoso &lt;script&gt;alert\(1\)&lt;/script&gt; &amp; Co'
        $script:Html | Should -Not -Match '(?i)<script|<link|<img|<iframe|@import|<object|<embed'
        $script:Html | Should -Match "default-src 'none'"
        foreach ($m in [regex]::Matches($script:Html, 'href="([^"]*)"')) { $m.Groups[1].Value | Should -Match '^https://([a-z0-9-]+\.)*microsoft\.com/' }
        ([regex]::Matches($script:Html, '<a ')).Count | Should -BeGreaterThan 3
    }
    It 'carries none of the sentinels' {
        foreach ($k in 'Marker', 'Upn', 'TenantId', 'Operator', 'Domain', 'EnvName', 'EnvId', 'Agent', 'Error', 'SkuId', 'Compat') { $script:Html | Should -Not -Match ([regex]::Escape($script:S[$k])) -Because "page must not carry $k" }
    }
    It 'renders every count with its status, and a lower bound as such' {
        $script:Html | Should -Match 'at least 7'
        $script:Html | Should -Match 'Lower bound'
        $script:Html | Should -Match 'Not established'
        $script:Html | Should -Match 'lower bounds, not a tenant-wide total'
        $script:Html | Should -Not -Match '>0</td>' -Because 'the main scenario has no collected zero'
    }
    It 'keeps technical evidence, third-party declarations and unrecorded organizational evidence apart' {
        $script:Html | Should -Match 'the declaration was not verified by this assessment'
        $script:Html | Should -Match 'Not recorded'
        $script:Html | Should -Match '>In place<'
        $script:Html | Should -Match 'Not read in this run: '
        $script:Html | Should -Match 'The two records disagree'
        $script:Html | Should -Match 'Operational impact not documented|If changed:'
    }
    It 'carries the three dates as three things' {
        $script:Html | Should -Match 'Assessment date: 2026-11-01'
        $script:Html | Should -Match ([regex]::Escape("Read from Microsoft Learn on $($script:Catalog.VendorFactsRetrieved)"))
        $script:Html | Should -Match ([regex]::Escape("catalog version $($script:Catalog.Version)"))
        $script:Html | Should -Match 'TenantPosture 9\.9\.9'
        $script:Html | Should -Match '2041-01-02'
    }
    It 'the HIPAA page uses the ePHI wording and says it is wording only' {
        $script:HipaaHtml | Should -Match 'ePHI'
        $script:HipaaHtml | Should -Match 'does not assess, verify or determine HIPAA compliance'
        $script:Html | Should -Not -Match 'ePHI'
    }
    It 'with no browser, says the PDF was not written and keeps the HTML' {
        $script:Files.Pdf | Should -BeNullOrEmpty
        $script:Files.PdfNote | Should -Match '^HTML generated; PDF unavailable: '
        $script:Files.PdfNote | Should -Match 'print it to PDF'
        Test-Path -LiteralPath $script:Files.Html | Should -BeTrue
        if (-not $IsWindows) { (Get-Item -LiteralPath $script:Files.Html).UnixMode | Should -Be '-rw-------' }
    }
    It 'refuses to render a refused model' {
        { Publish-TPAiReadinessReview -Model @{ Available = $false; Note = 'refused' } -OutputPath (Join-Path $script:Tmp 'never.html') } | Should -Throw '*not generated*'
        Test-Path -LiteralPath (Join-Path $script:Tmp 'never.html') | Should -BeFalse
    }
    It 'prints a real PDF when a headless browser is available' -Skip:(-not $script:Headless) -ForEach @(@{ Browser = $script:Headless }) {
        $r = ConvertTo-TPPdf -HtmlPath $script:Files.Html -PdfPath (Join-Path $script:Tmp 'print.pdf') -Browser $Browser -TimeoutSeconds 60
        $r.Written | Should -BeTrue -Because $r.Reason
        [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($r.Path)[0..4]) | Should -Be '%PDF-'
    }
}

Describe 'AI readiness review model: parity, immutability and reuse' {
    It 'the section states the review accepts are the one closed set (Get-TPSectionStatusName), never a copy' {
        (& $script:Mod { Get-TPSectionStatusName }) | Should -Be @('Collected', 'Truncated', 'Failed', 'NotRun')
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib' 'Get-TPAiReadinessReview.ps1') -Raw
        # A literal list of all four names is a second definition of the set.
        $copies = [regex]::Matches($src, "@\(\s*'(?:Collected|Truncated|Failed|NotRun)'(?:\s*,\s*'(?:Collected|Truncated|Failed|NotRun)'){3}\s*\)")
        $copies.Count | Should -Be 0
        $src | Should -Match 'Get-TPSectionStatusName'
    }
    It 'the offline scope equals Get-TPAssessmentScope on the same objects' {
        $full = Get-Content -LiteralPath $script:MainPath -Raw | ConvertFrom-Json -AsHashtable -Depth 64
        $dropped = @()
        $findings = @(Select-TPReplayedFinding -Findings @($full.Findings) -Dropped ([ref]$dropped))
        $cov = @{}
        foreach ($k in $full.Coverage.Keys) { $cov[$k] = @{ Status = $full.Coverage[$k].Status; Note = $full.Coverage[$k].Note } }
        $direct = Get-TPAssessmentScope -Findings $findings -Coverage $cov -RawData $full.RawData
        $expected = @{}
        foreach ($b in 'LicenceBlocked', 'CollectionIncomplete', 'NoProgrammaticCheck', 'ThirdPartyAttested', 'StandardNotApproved', 'NotApplicableToTenant', 'NotEvaluatedThisMode', 'NotSelected', 'SkippedByOperator', 'NoResult') {
            foreach ($row in @($direct[$b])) { if (-not $expected.ContainsKey($row.ControlId)) { $expected[$row.ControlId] = $b } }
        }
        $expected.Count | Should -BeGreaterThan 10
        foreach ($id in $expected.Keys) { $script:Scope.Buckets[$id] | Should -Be $expected[$id] -Because $id }
        foreach ($id in $script:Scope.Buckets.Keys) { $expected[$id] | Should -Be $script:Scope.Buckets[$id] -Because $id }
        $script:Scope.Buckets['AAD-6.3'] | Should -Be 'ThirdPartyAttested'
        $script:Scope.Buckets['TMS-2.2'] | Should -Be 'NoResult'
    }
    It 'the source file is unchanged, no finding was emitted and the score is unmoved' {
        (& $script:Hash $script:MainPath) | Should -Be $script:MainHashBefore
        @(Get-TPFindings).Count | Should -Be $script:FindingsInModuleBefore
        ((& $script:Scoring @($script:MainRun.Findings) | ForEach-Object { "$($_.ControlId)=$($_.State)" }) -join ';') | Should -Be $script:ScoreBefore
        $script:M.Keys | Should -Not -Contain 'Score'
        ($script:M | ConvertTo-Json -Depth 24) | Should -Not -Match '(?i)"(score|percent|rank|grade)"'
    }
    It 'licensing state is read through Get-TPCopilotLicensingState; no SKU regex, no compatibility count, no network' {
        $lib = Join-Path $script:RepoRoot 'Lib' 'Get-TPAiReadinessReview.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($lib, [ref]$null, [ref]$null)
        $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
        $cmds | Should -Contain 'Get-TPCopilotLicensingState'
        $cmds | Should -Contain 'Get-TPCopilotChatEligibilityNote'
        $cmds | Should -Contain 'Get-TPAssessmentScope'
        $cmds | Should -Contain 'Select-TPReplayedFinding'
        foreach ($bad in 'Invoke-TPGraphRequest', 'Connect-MgGraph', 'Invoke-RestMethod', 'Invoke-WebRequest', 'Connect-ExchangeOnline', 'Get-TPRawData', 'Add-TPFinding', 'Set-TPRawData') { $cmds | Should -Not -Contain $bad }
        foreach ($f in @($lib, (Join-Path $script:RepoRoot 'Publishers' 'Publish-TPAiReadinessReview.ps1'), (Join-Path $script:RepoRoot 'New-TPAiReadinessReview.ps1'))) {
            $text = Get-Content -LiteralPath $f -Raw
            $text | Should -Not -Match 'CopilotLicensed[U]serCount|Total[U]serCount' -Because (Split-Path -Leaf $f)
            $text | Should -Not -Match 'Microsoft_365_Copilot|M365_Copilot' -Because 'SKU recognition belongs to the collector'
        }
    }
    It 'the four public functions are exported and the headers are in place' {
        foreach ($fn in 'Get-TPAiReadinessReview', 'Publish-TPAiReadinessReview', 'Read-TPAiUseFacts', 'Get-TPAiUseReviewScope') { (Get-Command $fn -Module TenantPosture -ErrorAction SilentlyContinue) | Should -Not -BeNullOrEmpty -Because $fn }
        $manifest = Import-PowerShellDataFile -Path (Join-Path $script:RepoRoot 'TenantPosture.psd1')
        $manifest.FunctionsToExport | Should -Contain 'Get-TPAiReadinessReview'
        foreach ($gone in 'Get-TPAiUseReview', 'Publish-TPAiUseReview', 'Read-TPAiUseUserFacts', 'Get-TPAiUseUserReadiness') {
            $manifest.FunctionsToExport | Should -Not -Contain $gone
            (Get-Command $gone -Module TenantPosture -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty -Because "$gone was removed"
        }
    }
}

Describe 'AI readiness review model: the standalone script' {
    BeforeAll {
        $script:Script = Join-Path $script:RepoRoot 'New-TPAiReadinessReview.ps1'
        $script:Run = {
            param([string] $Results, [string[]] $More = @())
            $out = Join-Path $script:Tmp ('out-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
            $null = New-Item -ItemType Directory -Path $out -Force
            $log = & pwsh -NoProfile -NonInteractive -File $script:Script -ResultsPath $Results -OutputPath $out -ClientName 'Contoso & Co' @More 2>&1 | Out-String
            [ordered]@{ Exit = $LASTEXITCODE; Out = $out; Log = $log; Html = @(Get-ChildItem -Recurse -LiteralPath $out -Filter '*.html' -File -ErrorAction SilentlyContinue) }
        }
    }
    It 'connects to nothing and proves the output folder first' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Script, [ref]$null, [ref]$null)
        $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
        foreach ($bad in 'Connect-TPServices', 'Connect-MgGraph', 'Invoke-TPGraphRequest', 'Invoke-RestMethod', 'Invoke-WebRequest', 'Connect-ExchangeOnline', 'Invoke-TPAssessment.ps1', 'Start-Process') { $cmds | Should -Not -Contain $bad }
        foreach ($need in 'Get-TPAiReadinessReview', 'Publish-TPAiReadinessReview', 'Test-TPSensitiveOutputFolder') { $cmds | Should -Contain $need }
        $src = Get-Content -LiteralPath $script:Script -Raw
        $src | Should -Match '\[switch\] \$HIPAA'
        $src | Should -Match '\[switch\] \$Pdf'
        $src | Should -Not -Match 'Invoke-TPAssessment'
    }
    It 'writes the HTML from a full run (exit 0) and uses the ePHI wording with -HIPAA' {
        $r = & $script:Run $script:MainPath @('-HIPAA')
        $r.Exit | Should -Be 0 -Because $r.Log
        $r.Html.Count | Should -Be 1
        $r.Html[0].Name | Should -Match '^ContosoCo-ai-readiness-review-\d{8}-\d{6}\.html$'
        $html = Get-Content -LiteralPath $r.Html[0].FullName -Raw
        $html | Should -Match 'ePHI'
        $html | Should -Not -Match ([regex]::Escape($script:S.Upn))
        $r.Log | Should -Match 'connected to nothing and did not modify the results file'
        (& $script:Hash $script:MainPath) | Should -Be $script:MainHashBefore
    }
    It 'refuses a partial run that does not cover the review (exit 4) and writes nothing' {
        $meta = & $script:FullMeta
        $meta.ControlSelection = @{ Partial = $true; SelectedCount = 3; TotalControls = 253; SelectedControlIds = @('SPO-1.1') }
        $p = & $script:WriteRun (& $script:NewRun $meta (& $script:MainFindings) (& $script:MainCopilotData) (& $script:MainStudioData) $script:Skus) 'partial-results.json'
        $r = & $script:Run $p
        $r.Exit | Should -Be 4
        $r.Html.Count | Should -Be 0
        $r.Log | Should -Match 'not written from this partial run'
    }
    It 'refuses an incident-response output (exit 4) and writes nothing' {
        $p = & $script:WriteRun @{ Metadata = (& $script:FullMeta); DeepDives = @(@{ User = $script:S.Upn }); Findings = @() } 'ir-results.json'
        $r = & $script:Run $p
        $r.Exit | Should -Be 4
        $r.Html.Count | Should -Be 0
        $r.Log | Should -Match 'incident-response output'
    }
}

Describe 'AI readiness review model: Copilot deployment gate' {
    BeforeAll {
        $script:Blockers = @('AAD-1.2', 'AAD-1.1', 'SPO-1.1', 'SPO-1.2', 'AAD-6.2', 'AAD-15.1', 'PVW-1.1', 'PPL-3.5', 'PPL-4.1', 'PPL-4.2')
        $script:GateModel = {
            param([hashtable] $States, [hashtable] $Buckets = @{}, [object] $Ids = $script:Blockers)
            $f = @(foreach ($id in $script:Blockers) { $st = if ($States.ContainsKey($id)) { $States[$id] } else { 'Satisfied' }; if ($st) { & $script:Finding $id $st 'x' } })
            Get-TPAiReadinessReview -Findings $f -Metadata (& $script:FullMeta) -Facts (& $script:FactsWith $null) -ScopeBuckets $Buckets -BlockerControlIds $Ids
        }
    }
    It 'every listed blocker (approved or proposed) is a real control with a reason' {
        $s = Get-TPStandards -Path (Join-Path $script:RepoRoot 'Config' 'tp-standards.json')
        $std = @(@($s.CopilotReadinessBlockers) + @($s.CopilotReadinessBlockersProposed))
        $std.Count | Should -BeGreaterThan 0
        foreach ($id in $std) { $script:Defs.ContainsKey($id) | Should -BeTrue; $script:Catalog.Readiness.BlockerReasons[$id] | Should -Not -BeNullOrEmpty -Because $id }
        @($script:Catalog.Readiness.NotChecked | ForEach-Object Id) | Should -Contain 'internal-oversharing'
        foreach ($src in $script:Catalog.Readiness.Sources) { $src.Url | Should -Match '^https://learn\.microsoft\.com/' }
    }
    It 'one shortfall on a blocker is "not ready", whatever else passed' {
        $m = & $script:GateModel @{ 'SPO-1.2' = 'Partial' }
        $m.Readiness.Outcome | Should -Be 'BlockersFound'
        @($m.Readiness.Blockers | ForEach-Object ControlId) | Should -Be @('SPO-1.2')
        $m.Readiness.Passed.Count | Should -Be 9
        $m.Readiness.Summary | Should -Match '1 of the 10 listed control'
    }
    It 'a missing verdict is "cannot be determined", never a pass' -ForEach @(
        @{ Label = 'no finding'; State = $null }, @{ Label = 'an errored check'; State = 'Error' }, @{ Label = 'an unclassified not-applicable'; State = 'NotApplicable' }
    ) {
        $m = & $script:GateModel @{ 'PVW-1.1' = $State }
        $m.Readiness.Outcome | Should -Be 'NotDetermined'
        @($m.Readiness.NotVerified | ForEach-Object ControlId) | Should -Be @('PVW-1.1')
        $m.Readiness.Summary | Should -Match 'never counted as a pass'
    }
    It 'a shortfall beats a missing verdict' {
        (& $script:GateModel @{ 'PVW-1.1' = $null; 'AAD-1.2' = 'Gap' }).Readiness.Outcome | Should -Be 'BlockersFound'
    }
    It 'a Satisfied blocker beside a failed collector is no verdict' {
        $f = @(foreach ($id in $script:Blockers) { & $script:Finding $id 'Satisfied' 'x' })
        $facts = & $script:FactsWith $null
        $facts.Coverage = @{ ($script:Defs['SPO-1.1'].CollectorDependency) = 'Failed' }
        $m = Get-TPAiReadinessReview -Findings $f -Metadata (& $script:FullMeta) -Facts $facts -ScopeBuckets @{} -BlockerControlIds $script:Blockers
        $m.Readiness.Outcome | Should -Be 'NotDetermined'
        @($m.Readiness.NotVerified | ForEach-Object Reason | Sort-Object -Unique) | Should -Be @('EvidenceConflict')
    }
    It 'every blocker in place reads "no blockers found in the controls checked", beside what is not checked' {
        $m = & $script:GateModel @{ 'PPL-4.1' = 'NotApplicable'; 'PPL-4.2' = 'NotApplicable' } @{ 'PPL-4.1' = 'NotApplicableToTenant'; 'PPL-4.2' = 'NotApplicableToTenant' }
        $m.Readiness.Outcome | Should -Be 'NoBlockersInCheckedControls'
        $m.Readiness.DoesNotApply.Count | Should -Be 2
        $m.Readiness.Passed.Count | Should -Be 8
        $m.Readiness.Summary | Should -Match 'only the controls checked'
        $m.Readiness.Statement | Should -Match 'makes no safety determination'
        @($m.Readiness.NotChecked).Count | Should -BeGreaterThan 3
    }
    It 'a populated list gates only with a recorded approval' {
        $w = { param($node) $p = Join-Path $TestDrive ([Guid]::NewGuid().ToString('N') + '.json'); @{ CopilotReadinessBlockers = $node } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $p -Encoding utf8; Get-TPStandards -Path $p }
        $prop = & $w @{ Values = @('SPO-1.1') }
        $prop.CopilotReadinessBlockersState | Should -Be 'Proposed'
        @($prop.CopilotReadinessBlockers).Count | Should -Be 0
        @($prop.CopilotReadinessBlockersProposed) | Should -Be @('SPO-1.1')
        (& $w @{ Values = @('SPO-1.1'); ApprovedBy = 'Owner'; ApprovedDate = '11/12/2026' }).CopilotReadinessBlockersState | Should -Be 'Proposed'
        (& $w @{ Values = @('SPO-1.1'); ApprovedBy = ''; ApprovedDate = '2026-11-12' }).CopilotReadinessBlockersState | Should -Be 'Proposed'
        # A future or impossible date is not an approval; today's date is.
        (& $w @{ Values = @('SPO-1.1'); ApprovedBy = 'Owner'; ApprovedDate = '2999-01-01' }).CopilotReadinessBlockersState | Should -Be 'Proposed'
        (& $w @{ Values = @('SPO-1.1'); ApprovedBy = 'Owner'; ApprovedDate = [datetime]::UtcNow.AddDays(2).ToString('yyyy-MM-dd') }).CopilotReadinessBlockersState | Should -Be 'Proposed'
        (& $w @{ Values = @('SPO-1.1'); ApprovedBy = 'Owner'; ApprovedDate = '2026-02-30' }).CopilotReadinessBlockersState | Should -Be 'Proposed'
        (& $w @{ Values = @('SPO-1.1'); ApprovedBy = 'Owner'; ApprovedDate = [datetime]::UtcNow.ToString('yyyy-MM-dd') }).CopilotReadinessBlockersState | Should -Be 'Approved'
        $ok = & $w @{ Values = @('SPO-1.1'); ApprovedBy = 'Owner'; ApprovedDate = '2026-11-12' }
        $ok.CopilotReadinessBlockersState | Should -Be 'Approved'
        @($ok.CopilotReadinessBlockers) | Should -Be @('SPO-1.1')
        (Get-TPStandards -Path (Join-Path $TestDrive 'missing.json')).CopilotReadinessBlockersState | Should -Be 'Unreadable'
        $shipped = Get-TPStandards -Path (Join-Path $script:RepoRoot 'Config' 'tp-standards.json')
        $shipped.CopilotReadinessBlockersState | Should -BeIn @('Proposed', 'Approved', 'NotConfigured')
    }
    It 'the no-verdict summary names why: proposed, unreadable or empty' {
        foreach ($c in @(@{ S = 'Proposed'; R = 'no recorded approval' }, @{ S = 'Unreadable'; R = 'missing or could not be read' }, @{ S = 'NotConfigured'; R = 'No list of controls to fix before any rollout is recorded' })) {
            $st = [ordered]@{ CopilotReadinessBlockers = @(); CopilotReadinessBlockersProposed = @('SPO-1.1'); CopilotReadinessBlockersState = $c.S }
            Mock -ModuleName 'TenantPosture' Get-TPStandards -MockWith { $st }.GetNewClosure()
            $m = Get-TPAiReadinessReview -Findings @() -Metadata (& $script:FullMeta) -Facts (& $script:FactsWith $null) -ScopeBuckets @{}
            $m.Readiness.Outcome | Should -Be 'NotConfigured'
            $m.Readiness.GateState | Should -Be $c.S
            $m.Readiness.Summary | Should -Match $c.R
        }
    }
    It 'a satisfied blocker is never a pass when any collector it depends on did not complete' {
        $f = @(& $script:Finding 'AAD-1.2' 'Satisfied' 'x')
        $run = { param($cov, $ok) $fx = & $script:FactsWith $null; $fx.Coverage = $cov; $fx.RawDataSuccess = $ok
                 Get-TPAiReadinessReview -Findings $f -Metadata (& $script:FullMeta) -Facts $fx -ScopeBuckets @{} -BlockerControlIds @('AAD-1.2') }
        (& $run @{ 'AAD-CAPolicies' = 'Collected'; 'AAD-AuthPolicies' = 'Collected' } @{}).Readiness.Outcome | Should -Be 'NoBlockersInCheckedControls'
        foreach ($bad in @('Failed', 'Skipped', 'NotCollected')) {
            $m = & $run @{ 'AAD-CAPolicies' = 'Collected'; 'AAD-AuthPolicies' = $bad } @{}
            $m.Readiness.Outcome | Should -Be 'NotDetermined' -Because "second collector $bad"
            $m.Readiness.NotVerified[0].Reason | Should -Be 'EvidenceConflict'
        }
        (& $run @{ 'AAD-CAPolicies' = 'Collected'; 'AAD-AuthPolicies' = 'Collected' } @{ 'AAD-AuthPolicies' = $false }).Readiness.Outcome | Should -Be 'NotDetermined'
        (& $run @{ 'AAD-CAPolicies' = 'Collected'; 'AAD-AuthPolicies' = 'Collected' } @{ 'AAD-AuthPolicies' = $true }).Readiness.Outcome | Should -Be 'NoBlockersInCheckedControls'
    }
    It 'no approved list prints no verdict; an id that is not a control is never a pass' {
        $none = & $script:GateModel @{} @{} @()
        $none.Readiness.Outcome | Should -Be 'NotConfigured'
        $none.Readiness.Total | Should -Be 0
        $bad = & $script:GateModel @{} @{} @('SPO-1.1', 'ZZZ-9.9', '<b>x</b>')
        $bad.Readiness.Outcome | Should -Be 'NotDetermined'
        $bad.Readiness.InvalidIds.Count | Should -Be 2
        $dup = & $script:GateModel @{} @{} @('SPO-1.1', 'spo-1.1', 'SPO-1.1')
        $dup.Readiness.Total | Should -Be 1
    }
    It 'the main scenario records blockers in the model, and the page lists them with what is not checked and prints no verdict' {
        $script:M.Readiness.Outcome | Should -Be 'BlockersFound'
        @($script:M.Readiness.Blockers | ForEach-Object ControlId | Sort-Object) | Should -Be @('PPL-4.1', 'SPO-1.1')
        @($script:M.Readiness.NotVerified | ForEach-Object ControlId | Sort-Object) | Should -Be @('PVW-1.1')
        Mock -ModuleName 'TenantPosture' Find-TPPdfBrowser -MockWith { $null }
        $html = Get-Content -LiteralPath (Publish-TPAiReadinessReview -Model $script:M -OutputPath (Join-Path $script:Tmp 'gate.html')).Html -Raw
        $html | Should -Match 'id="fix-before-rollout"'
        $html | Should -Match 'Internal oversharing of sites and files'
        $html | Should -Match 'not a safety determination'
        $html.IndexOf('What this is not.') | Should -BeLessThan $html.IndexOf('id="fix-before-rollout"')
        $clean = & $script:GateModel @{}
        $page = Get-Content -LiteralPath (Publish-TPAiReadinessReview -Model $clean -OutputPath (Join-Path $script:Tmp 'gate-clean.html')).Html -Raw
        foreach ($p in @($html, $page)) {
            # Settled gap 3: the outcome is data for the commentary payload; the page prints no verdict word.
            $p | Should -Not -Match '(?i)\bnot ready\b|\bblockers found\b|\bno blockers\b'
            $p | Should -Not -Match '(?i)\bCopilot is safe\b|\bCopilot[- ]ready\b|\bready to deploy\b|\bsafe to (use|deploy|enable)\b|\bapproved for\b'
            $p | Should -Not -Match '(?i)<script|<img|<iframe'
        }
        $page | Should -Not -Match 'id="accounts"'
    }
}

# ── Slice 1 of the AI readiness review (issue #458) ─────────────────────────
# Every block below runs against the shared contoso.com fixture builder
# (Testing/TP.AiReadinessFixtures.ps1) through the seams the spec names: the
# view model Get-TPAiReadinessReview, the rendered page, the entry scripts and
# the AAD-Inventory collector (TP.SecureScore.Tests.ps1).

Describe 'AI readiness review: the shared fixture and the review definition' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:FxDir = Join-Path $script:Tmp 'fx'
        $script:Fx = Write-TPAiReadinessFixtureSet -Directory $script:FxDir -RepoRoot $script:RepoRoot
        $script:Def = Get-TPAiReadinessFixtureDefinition -RepoRoot $script:RepoRoot
        $script:Review = { param([string] $Path, [hashtable] $Extra = @{}) Get-TPAiReadinessReview -ResultsPath $Path @Extra }
    }
    It 'the fixture builder writes the nine results files every slice starts from' {
        foreach ($k in 'Full', 'SkipSharePoint', 'CoveringPartial', 'PartialMissingControl', 'PartialMissingKey', 'Quick', 'IncidentResponse', 'SecureScoreComplete', 'SecureScoreLegacy') {
            Test-Path -LiteralPath $script:Fx[$k] -PathType Leaf | Should -BeTrue -Because $k
        }
        $full = Get-Content -LiteralPath $script:Fx.Full -Raw | ConvertFrom-Json -AsHashtable -Depth 64
        # #460: the fixture's guests live in AAD-Inventory.GuestUsers, as the
        # collector reads members only; AAD-Users holds the 28 members.
        @($full.RawData['AAD-Users'].Data.Users).Count | Should -Be 28
        @($full.RawData['AAD-Users'].Data.Users | Where-Object { $_.UserPrincipalName -notmatch '@contoso\.com$' }).Count | Should -Be 0
        @((Get-Content -LiteralPath $script:Fx.SecureScoreLegacy -Raw | ConvertFrom-Json -AsHashtable -Depth 64).RawData['AAD-Inventory'].Data.SecureScore.ControlScores).Count | Should -Be 20
    }
    It 'the definition holds exactly 48 controls, all in controls.json, each placed once' {
        $script:Def.Controls.Count | Should -Be 48
        @($script:Def.Controls | Sort-Object -Unique).Count | Should -Be 48
        foreach ($id in $script:Def.Controls) { $script:Defs.ContainsKey($id) | Should -BeTrue -Because $id }
        foreach ($id in 'AAD-1.1', 'AAD-1.2', 'PVW-1.1', 'PVW-2.5', 'PVW-2.6') { $script:Def.Controls | Should -Contain $id }
        $cat = & $script:LoadCatalog
        @(@($cat.Controls | ForEach-Object ControlId) + @($cat.Observations | ForEach-Object ControlId) | Sort-Object) | Should -Be @($script:Def.Controls | Sort-Object)
        @($cat.Definition.Controls | Sort-Object) | Should -Be @($script:Def.Controls | Sort-Object)
    }
    It 'RawDataKeys is the set of keys those controls'' collectors set' {
        $sel = Resolve-TPControlSelection -Include $script:Def.Controls
        $sel.Valid | Should -BeTrue
        @($script:Def.RawDataKeys | Sort-Object) | Should -Be @($sel.RawDataKeys | Sort-Object)
    }
    It 'every Copilot readiness blocker, proposed or approved, is a review control' {
        $std = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config' 'tp-standards.json') -Raw | ConvertFrom-Json
        foreach ($id in @($std.CopilotReadinessBlockers.Values)) { $script:Def.Controls | Should -Contain $id }
    }
    It 'the review reads no raw-data key outside RawDataKeys and ViewOnlyRawDataKeys' {
        # Statically: the facts reader reaches RawData through one guarded accessor, and every
        # key it names is in RawDataKeys or ViewOnlyRawDataKeys; the scope helper filters RawData to RawDataKeys.
        $src = (Get-Command Read-TPAiUseFacts).Definition
        ([regex]::Matches($src, '\$prop \$rawData\b')).Count | Should -Be 1 -Because 'only the guarded accessor touches RawData'
        $named = @([regex]::Matches($src, "& \`$readKey '([^']+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $named.Count | Should -BeGreaterThan 2
        $allowed = @($script:Def.RawDataKeys) + @((& $script:LoadCatalog).Definition.ViewOnlyRawDataKeys)
        foreach ($k in $named) { $allowed | Should -Contain $k }
        (Get-Command Get-TPAiUseReviewScope).Definition | Should -Match 'RawDataKeys'
        # Dynamically: a definition without a key the reader reads is refused, never read anyway.
        foreach ($k in @($named | Where-Object { $script:Def.RawDataKeys -contains $_ })) {
            { Read-TPAiUseFacts -Path $script:Fx.Full -RawDataKeys @($script:Def.RawDataKeys | Where-Object { $_ -ne $k }) } | Should -Throw "*$k*outside RawDataKeys*"
        }
    }
}

Describe 'AI readiness review: accepted and refused runs' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:Fx = Write-TPAiReadinessFixtureSet -Directory (Join-Path $script:Tmp 'fx-runs') -RepoRoot $script:RepoRoot
        $script:Ids = @('summary', 'fix-before-rollout', 'who-meets', 'copilot-licensing', 'data-exposure', 'third-party-ai', 'agents', 'adoption', 'tenant-controls', 'organizational-decisions', 'next-steps', 'appendix-a', 'appendix-b')
    }
    It 'accepts <Name> and carries the thirteen sections in the fixed order' -ForEach @(
        @{ Name = 'Full' }, @{ Name = 'SkipSharePoint' }, @{ Name = 'CoveringPartial' }, @{ Name = 'SecureScoreComplete' }, @{ Name = 'SecureScoreLegacy' }) {
        $m = Get-TPAiReadinessReview -ResultsPath $script:Fx[$Name]
        $m.Available | Should -BeTrue -Because $m.Note
        @($m.Sections).Count | Should -Be 13
        @($m.Sections | ForEach-Object Id) | Should -Be $script:Ids
        @($m.Sections | ForEach-Object Number) | Should -Be (1..13)
        foreach ($s in $m.Sections) {
            $s.Title | Should -Not -BeNullOrEmpty
            $s.Evidence.Text | Should -Match '^Based on: .+\. Complete: .+\. Not read: .+\. Declared: .+\.$' -Because $s.Id
        }
    }
    It 'a run with -SkipSharePoint reads "Not read in this run (skipped with -SkipSharePoint)" where the flag removed the read' {
        $m = Get-TPAiReadinessReview -ResultsPath $script:Fx.SkipSharePoint
        $de = @($m.Sections | Where-Object Id -eq 'data-exposure')[0]
        $de.Assessed | Should -BeFalse
        $de.NotAssessed.Text | Should -Match '^Not read in this run \(skipped with `-SkipSharePoint`\)'
        $tc = @($m.Sections | Where-Object Id -eq 'tenant-controls')[0]
        $spo = @($tc.Content.Items | Where-Object { $_.ControlId -like 'SPO-*' })
        $spo.Count | Should -BeGreaterThan 5
        foreach ($i in $spo) { $i.Text | Should -Match 'Not read in this run \(skipped with `-SkipSharePoint`\)' -Because $i.ControlId }
        $full = Get-TPAiReadinessReview -ResultsPath $script:Fx.Full
        (@($full.Sections | Where-Object Id -eq 'data-exposure')[0]).NotAssessed.Text | Should -Match '^Not checked by this tool'
    }
    It 'refuses <Name> with a reason naming what is missing' -ForEach @(
        @{ Name = 'PartialMissingControl'; Want = 'PVW-2\.6' }
        @{ Name = 'PartialMissingKey'; Want = 'AAD-SignInEvidence' }
        @{ Name = 'Quick'; Want = 'quick scan' }
        @{ Name = 'IncidentResponse'; Want = 'incident-response' }) {
        $m = Get-TPAiReadinessReview -ResultsPath $script:Fx[$Name]
        $m.Available | Should -BeFalse
        $m.Refused | Should -BeTrue
        $m.Note | Should -Match $Want
        $m.Contains('Sections') | Should -BeFalse
    }
    It 'the selection coverage keeps the run kind Get-TPRunScope decides, and a quick scan never covers' {
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -RunKind Partial
        $r.Metadata.QuickScan = $true
        $kind = & $script:Mod { param($m) Get-TPRunScope -Metadata $m } $r.Metadata
        $cov = & $script:Mod { param($m) Get-TPRunSelectionCoverage -Metadata $m -ControlIds @('AAD-1.1') -RawDataKeys @('AAD-Inventory') } $r.Metadata
        $cov.RunScope | Should -Be $kind -Because 'the run kind is decided in one place (Get-TPRunScope)'
        $cov.QuickScan | Should -BeTrue
        $cov.Covers | Should -BeFalse -Because 'a quick scan evaluates Critical and High controls only, whatever it selected'
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory (Join-Path $script:Tmp 'fx-runs') -Name 'quick-partial-results.json')
        $m.Refused | Should -BeTrue
        $m.RefusalReason | Should -Be 'QuickScan'
    }
    It 'a partial run whose selection lists every review key but whose raw data lacks one is refused, naming the key' {
        # Settled gap 8: the raw data, not only the selection's declared keys, holds every review key.
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -RunKind Partial
        $r.RawData.Remove('AAD-SignInEvidence')
        $r.Coverage['AAD-SignInEvidence'] = [ordered]@{ Status = 'Failed'; Note = 'Fixture: the collector stopped before it set raw data.' }
        @($r.Metadata.ControlSelection.RawDataKeys) | Should -Contain 'AAD-SignInEvidence'
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory (Join-Path $script:Tmp 'fx-runs') -Name 'partial-nokey-results.json')
        $m.Refused | Should -BeTrue
        $m.RefusalReason | Should -Be 'PartialNotCovering'
        @($m.Missing.RawDataKeys) | Should -Be @('AAD-SignInEvidence')
        @($m.Missing.ControlIds).Count | Should -Be 0
        $m.Note | Should -Match 'AAD-SignInEvidence'
        # The same file as a full run is accepted: a full run covers, and the read is named per control.
        $r.Metadata.Remove('ControlSelection')
        $f = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory (Join-Path $script:Tmp 'fx-runs') -Name 'full-nokey-results.json')
        $f.Available | Should -BeTrue -Because $f.Note
    }
    It 'refuses an oversized or non-results file with a fixed sentence' {
        $notJson = Join-Path $script:Tmp 'not-json-results.json'; Set-Content -LiteralPath $notJson -Value 'not json {' -Encoding utf8
        $array = Join-Path $script:Tmp 'array-results.json'; Set-Content -LiteralPath $array -Value '[1,2,3]' -Encoding utf8
        foreach ($p in $notJson, $array) {
            $m = Get-TPAiReadinessReview -ResultsPath $p
            $m.Refused | Should -BeTrue
            $m.Note | Should -Match 'not valid JSON|not an assessment results file'
        }
        $big = Join-Path $script:Tmp 'big-results.json'
        $fs = [System.IO.File]::Create($big); $fs.SetLength((& $script:Mod { Get-TPRunRecordMaxBytes }) + 1); $fs.Dispose()
        $m = Get-TPAiReadinessReview -ResultsPath $big
        $m.Refused | Should -BeTrue
        $m.Note | Should -Match 'larger than this tool reads'
    }
}

Describe 'AI readiness review: what stopped a read in a full run' {
    # Found when a full run was rendered offline: "Not read in this run" named
    # a fix the run did not need. The reason comes from what stopped the
    # control: the section it reads, the shell connection, or, when the file
    # cannot tell, the assessment report. Never "a full assessment run" for a
    # full run, and never a fix copied from the finding's Detail.
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:StopDir = Join-Path $script:Tmp 'fx-stopped'
        $script:StopItem = { param($m, [string] $id) @($m.Groups.Values | ForEach-Object { $_ } | Where-Object ControlId -eq $id)[0] }
        $script:StopFallback = 'a full assessment run that records a verdict'
    }
    It 'a full run whose SharePoint shell did not connect names -IncludeSharePointShell and the SharePoint Administrator role' {
        $ids = @('SPO-1.2', 'SPO-1.4', 'SPO-2.2', 'SPO-3.4', 'SPO-5.3')
        $states = @{}; $details = @{}
        foreach ($id in $ids) { $states[$id] = 'NotApplicable'; $details[$id] = 'Requires the SharePoint Online Management Shell (Get-SPOTenant); not connected. Not exposed by Graph. Re-run with -IncludeSharePointShell to read it.' }
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -SharePointShell NotConnected -States $states -Details $details
        $r.Connections.SharePoint | Should -BeFalse
        $r.RawData['SharePoint'].Success | Should -BeTrue
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory $script:StopDir -Name 'contoso-20261201-150000-results.json')
        $m.Available | Should -BeTrue -Because $m.Note
        $m.RunScope | Should -Be 'Full'
        foreach ($id in $ids) {
            $i = & $script:StopItem $m $id
            $i.Group | Should -Be 'NotVerified' -Because $id
            $i.Text | Should -Match '^Not read in this run: .+ It needs `?-IncludeSharePointShell`?' -Because $id
            $i.Text | Should -Match 'SharePoint Administrator role' -Because $id
            $i.Text | Should -Not -Match ([regex]::Escape($script:StopFallback)) -Because $id
            $i.Text | Should -Not -Match 'Re-run with' -Because "${id}: the fix comes from a fixed table, not the finding Detail"
        }
    }
    It 'a full run where one Purview section failed inside a collected key names the role that section needs' {
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -SectionStatus @{ 'Purview' = @{ AuditConfig = 'Collected'; DLPPolicies = 'Collected'; AutoLabelPolicies = 'Failed' } } `
            -States @{ 'PVW-2.6' = 'NotApplicable' } -Details @{ 'PVW-2.6' = 'AutoLabelPolicies was not collected; not assessed.' }
        $r.Coverage['Purview'].Status | Should -Be 'Partial'
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory $script:StopDir -Name 'contoso-20261201-150100-results.json')
        $m.Available | Should -BeTrue -Because $m.Note
        $i = & $script:StopItem $m 'PVW-2.6'
        $i.Group | Should -Be 'NotVerified'
        $i.Text | Should -Match '^Not read in this run: .+ It needs the Purview role that exposes Get-AutoSensitivityLabelPolicy'
        $i.Text | Should -Match 'Information Protection Administrator|Compliance Administrator'
        $i.Text | Should -Not -Match ([regex]::Escape($script:StopFallback))
        $i.Text | Should -Not -Match 'a run without -SkipPurview' -Because 'the Security & Compliance session worked; another section collected'
        $i.ReadCode | Should -Be 'ReadFailed'
        (& $script:Mod { param($c) Get-TPAiReadinessEvidence -ReasonCode $c } $i.ReadCode) | Should -Not -BeNullOrEmpty
    }
    It 'a section the collector left NotRun did not fail: it names what the read needs and carries no ReadFailed code' {
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -SectionStatus @{ 'Purview' = @{ AuditConfig = 'Collected'; DLPPolicies = 'Collected'; ProtectionAlerts = 'NotRun' } } `
            -States @{ 'DEF-4.3' = 'NotApplicable' } -Details @{ 'DEF-4.3' = 'ProtectionAlerts was not collected; not assessed.' }
        $r.Coverage['Purview'].Status | Should -Be 'Collected' -Because 'a NotRun section does not make the coverage Partial (Get-TPSectionCoverageStatus)'
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory $script:StopDir -Name 'contoso-20261201-150150-results.json')
        $m.Available | Should -BeTrue -Because $m.Note
        $i = & $script:StopItem $m 'DEF-4.3'
        $i.Group | Should -Be 'NotVerified'
        $i.Text | Should -Match '^Not read in this run: .+ It needs the Purview role that exposes Get-ProtectionAlert'
        $i.ReadCode | Should -Be '' -Because 'a NotRun section never ran, so "ran and did not complete" (ReadFailed) is not its reason'
    }
    It 'a full run where an unrelated section failed in the key a control reads points to the assessment report, not the key''s permissions' {
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -SectionStatus @{ 'AAD-AuthPolicies' = @{ AgentBlueprintCreation = 'Collected'; RiskyUsers = 'Failed'; RiskyServicePrincipals = 'Failed' } } `
            -States @{ 'AAD-6.4' = 'NotApplicable' } -Details @{ 'AAD-6.4' = 'Microsoft Graph did not return the setting; not assessed.' }
        $r.Coverage['AAD-AuthPolicies'].Status | Should -Be 'Partial'
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory $script:StopDir -Name 'contoso-20261201-150200-results.json')
        $m.Available | Should -BeTrue -Because $m.Note
        $i = & $script:StopItem $m 'AAD-6.4'
        $i.Group | Should -Be 'NotVerified'
        $i.Text | Should -Match '^Not read in this run: .+ assessment report'
        $i.Text | Should -Not -Match 'Policy\.Read\.All and Directory\.Read\.All' -Because 'the section AAD-6.4 reads was collected'
        $i.Text | Should -Not -Match ([regex]::Escape($script:StopFallback))
        $i.Text | Should -Not -Match 'Microsoft Graph did not return' -Because 'the finding Detail is never copied'
        $i.ReadCode | Should -Be ''
    }
    It 'a full run whose SharePoint shell connected but recorded no settings says the shell read failed' {
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -SharePointShell ConnectedNoSettings -States @{ 'SPO-2.2' = 'NotApplicable' } `
            -Details @{ 'SPO-2.2' = 'Requires the SharePoint Online Management Shell (Get-SPOTenant); not connected. Not exposed by Graph. Re-run with -IncludeSharePointShell to read it.' }
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory $script:StopDir -Name 'contoso-20261201-150300-results.json')
        $i = & $script:StopItem $m 'SPO-2.2'
        $i.Text | Should -Match 'It needs a SharePoint Online Management Shell read \(Get-SPOTenant\) that completes'
        $i.Text | Should -Not -Match 'IncludeSharePointShell'
        $i.ReadCode | Should -Be 'ReadFailed'
    }
    It 'a partial run that covers the review keeps the full-run sentence; a full run never prints it' {
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -RunKind Partial -States @{ 'AAD-6.4' = 'NotApplicable' } -Details @{ 'AAD-6.4' = 'Microsoft Graph did not return the setting; not assessed.' }
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory $script:StopDir -Name 'contoso-20261201-150400-results.json')
        $m.RunScope | Should -Be 'Partial'
        (& $script:StopItem $m 'AAD-6.4').Text | Should -Match ([regex]::Escape("$($script:StopFallback) for AAD-6.4"))
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -States @{ 'AAD-6.4' = 'NotApplicable' } -Details @{ 'AAD-6.4' = 'Microsoft Graph did not return the setting; not assessed.' }
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory $script:StopDir -Name 'contoso-20261201-150500-results.json')
        @($m.Groups.Values | ForEach-Object { $_ } | Where-Object { $_.Text -match [regex]::Escape($script:StopFallback) }).Count | Should -Be 0
        (& $script:StopItem $m 'AAD-6.4').Text | Should -Match 'assessment report gives the reason'
    }
    It 'each section a review control is said to read is read by that control''s evaluator' {
        $vocab = & $script:Mod { Get-TPAiReadinessEvidence }
        $catalog = (Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config' 'controls.json') -Raw | ConvertFrom-Json).controls
        foreach ($cid in @($vocab.SectionReads.Keys)) {
            $def = @($catalog | Where-Object ControlId -eq $cid)[0]
            $def | Should -Not -BeNullOrEmpty -Because $cid
            $src = & $script:Mod { param($n) (Get-Command $n).Definition } ([string]$def.EvaluatorFunction)
            foreach ($r in @($vocab.SectionReads[$cid])) {
                $key, $sec = $r -split '/', 2
                @(([string]$def.CollectorDependency) -split ',' | ForEach-Object { $_.Trim() }) | Should -Contain $key -Because "$cid reads $r"
                if ($sec -eq 'Shell') { $src | Should -Match 'TenantSettingsSPO|Get-TPCollabSpoContext' -Because "$cid reads the SharePoint shell" }
                else { $src | Should -Match "['.]$sec\b" -Because "$cid reads $r" }
            }
        }
        $said = @($vocab.SectionReads.Values | ForEach-Object { $_ })
        foreach ($k in @($vocab.SectionFixes.Keys)) { $said | Should -Contain $k -Because 'a section fix belongs to a section a review control reads' }
        { & $script:Mod { Get-TPAiReadinessEvidence -Gap NotRead -Subject 'Agents' } } | Should -Throw '*points to the assessment report*'
    }
}

Describe 'AI readiness review: sections, evidence lines and Appendix B' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:Fx = Write-TPAiReadinessFixtureSet -Directory (Join-Path $script:Tmp 'fx-sections') -RepoRoot $script:RepoRoot
        $script:FullM = Get-TPAiReadinessReview -ResultsPath $script:Fx.Full
        $script:Sec = { param($m, [string] $id) @($m.Sections | Where-Object Id -eq $id)[0] }
    }
    It 'a section with no evidence prints Not assessed with its reason and what would enable it' {
        foreach ($id in 'data-exposure', 'third-party-ai', 'adoption') {
            $s = & $script:Sec $script:FullM $id
            $s.Assessed | Should -BeFalse -Because $id
            $s.NotAssessed.Gap | Should -Be 'NotChecked'
            $s.NotAssessed.Text | Should -Match '^Not checked by this tool: .+\. What you can do instead: .+\.$'
            $s.Evidence.NotRead.Count | Should -BeGreaterThan 0 -Because $id
        }
        foreach ($id in 'who-meets', 'appendix-a', 'copilot-licensing', 'agents', 'tenant-controls', 'organizational-decisions', 'next-steps', 'appendix-b') { (& $script:Sec $script:FullM $id).Assessed | Should -BeTrue -Because $id }
    }
    It 'a section whose read was removed names the flag; one whose read failed names the permission or role' {
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results (New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -Skip SkipPowerPlatform) -Directory (Join-Path $script:Tmp 'fx-sections') -Name 'skippp-results.json')
        (& $script:Sec $m 'agents').NotAssessed.Text | Should -Match '^Not read in this run \(skipped with `-SkipPowerPlatform`\): .+ A run without `-SkipPowerPlatform` reads it\.$'
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results (New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -OmitRawDataKey CopilotStudio) -Directory (Join-Path $script:Tmp 'fx-sections') -Name 'nocs-results.json')
        (& $script:Sec $m 'agents').NotAssessed.Text | Should -Match '^Not read in this run: .+ It needs a Dataverse security role'
    }
    It 'every evidence line comes from the one shared function, and Appendix B is generated from them' {
        $b = & $script:Sec $script:FullM 'appendix-b'
        @($b.Content.Rows).Count | Should -Be 12
        foreach ($row in $b.Content.Rows) {
            $s = @($script:FullM.Sections | Where-Object Number -eq $row.Number)[0]
            $row.Title | Should -Be $s.Title
            @($row.NotRead) | Should -Be @($s.Evidence.NotRead)
            @($row.Incomplete | ForEach-Object { "$($_.Label) $($_.Display)" }) | Should -Be @($s.Evidence.Complete | Where-Object Status -ne 'Collected' | ForEach-Object { "$($_.Label) $($_.Display)" })
            $row.NotAssessed | Should -Be $(if ($s.Assessed) { '' } else { $s.NotAssessed.Text })
        }
        $b.Content.NotAssessedCount | Should -Be @($script:FullM.Sections | Where-Object { -not $_.Assessed }).Count
        (& $script:Sec $script:FullM 'summary').Content.AppendixPointer | Should -Match "^$($b.Content.NotAssessedCount) of the 13 parts of this review were not assessed"
    }
    It 'a change to one evidence line is the same change in Appendix B' {
        $t = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results (New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -CopilotStudioTruncated) -Directory (Join-Path $script:Tmp 'fx-sections') -Name 'cs-trunc-results.json')
        $before = & $script:Sec $script:FullM 'agents'
        $after = & $script:Sec $t 'agents'
        $after.Evidence.Text | Should -Not -Be $before.Evidence.Text
        @($after.Evidence.Complete | Where-Object Status -eq 'Truncated').Count | Should -Be 1
        $rowBefore = @((& $script:Sec $script:FullM 'appendix-b').Content.Rows | Where-Object Number -eq 7)[0]
        $rowAfter = @((& $script:Sec $t 'appendix-b').Content.Rows | Where-Object Number -eq 7)[0]
        @($rowBefore.Incomplete).Count | Should -Be 0
        @($rowAfter.Incomplete | ForEach-Object { "$($_.Label) $($_.Display)" }) | Should -Be @($after.Evidence.Complete | Where-Object Status -eq 'Truncated' | ForEach-Object { "$($_.Label) $($_.Display)" })
        foreach ($n in 1..6 + 8..12) {
            $r1 = @((& $script:Sec $script:FullM 'appendix-b').Content.Rows | Where-Object Number -eq $n)[0]
            $r2 = @((& $script:Sec $t 'appendix-b').Content.Rows | Where-Object Number -eq $n)[0]
            ($r2 | ConvertTo-Json -Depth 8) | Should -Be ($r1 | ConvertTo-Json -Depth 8) -Because "section $n did not change"
        }
    }
}

Describe 'AI readiness review: reason codes and gap phrases' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:Ev = { param([hashtable] $P = @{}) & $script:Mod { param($x) Get-TPAiReadinessEvidence @x } $P }
        $script:Vocab = & $script:Ev
    }
    It 'the reason-code set is exactly the fourteen codes, each with one fixed sentence' {
        @($script:Vocab.ReasonCodes.Keys) | Should -Be @('AccountStateUnread', 'LicenseNotInCatalog', 'ReadFailed', 'ReadTruncated', 'GroupMembershipIncomplete', 'PerUserMfaUnread', 'RoleMissing', 'ReportConcealed', 'ReportConcealedInferred', 'NotInUsageReport', 'DeviceStateIndeterminate', 'SecurityDefaultsUnread', 'NotAvailableInCloud', 'NotJudgedInThisVersion')
        @($script:Vocab.ReasonCodes.Values | Sort-Object -Unique).Count | Should -Be 14
        foreach ($k in $script:Vocab.ReasonCodes.Keys) { (& $script:Ev @{ ReasonCode = $k }) | Should -Be $script:Vocab.ReasonCodes[$k] }
        $script:Vocab.ReasonCodes.ReportConcealed | Should -Not -Be $script:Vocab.ReasonCodes.ReportConcealedInferred
        $script:Vocab.ReasonCodes.ReportConcealedInferred | Should -Match 'setting was not read'
        $script:Vocab.ReasonCodes.NotAvailableInCloud | Should -Be 'Not available in this Microsoft cloud.'
        { & $script:Ev @{ ReasonCode = 'SomethingFreeText' } } | Should -Throw '*not an AI readiness reason code*'
    }
    It 'the three gap phrases: "Not licensed" only when licensing was read; "Not read" names its fix; "Not checked" names what the client can do' {
        @($script:Vocab.GapPhrases.Values) | Should -Be @('Not licensed', 'Not read in this run', 'Not checked by this tool')
        { & $script:Ev @{ Gap = 'NotLicensed'; Subject = 'x' } } | Should -Throw '*only said when licensing was read*'
        (& $script:Ev @{ Gap = 'NotLicensed'; Subject = 'Auto-labeling'; LicensingRead = $true; Fix = 'M365 E5 Compliance add-on' }).Text | Should -Be 'Not licensed: Auto-labeling. It needs M365 E5 Compliance add-on.'
        { & $script:Ev @{ Gap = 'NotRead'; Subject = 'x' } } | Should -Throw '*names the flag, permission or role*'
        (& $script:Ev @{ Gap = 'NotRead'; Subject = 'Agents'; SkipFlag = '-SkipPowerPlatform' }).Text | Should -Match 'skipped with `-SkipPowerPlatform`'
        (& $script:Ev @{ Gap = 'NotRead'; Subject = 'Agents'; Fix = 'the Reports Reader role' }).Text | Should -Be 'Not read in this run: Agents. It needs the Reports Reader role.'
        { & $script:Ev @{ Gap = 'NotChecked'; Subject = 'x' } } | Should -Throw '*names what the client can do*'
        (& $script:Ev @{ Gap = 'NotChecked'; Subject = 'Adoption'; Fix = 'read the usage report' }).Text | Should -Be 'Not checked by this tool: Adoption. What you can do instead: read the usage report.'
    }
    It 'the evidence line says "Not collected" for a read that did not run and "Completeness not recorded" for a status it does not know' {
        # GLOSSARY "Not run": not a reason a client sees directly; it surfaces as not collected.
        $line = & $script:Ev @{ BasedOn = @(); Complete = @(@{ Label = 'a read' }, @{ Label = 'b read'; Status = 'Bogus' }, @{ Label = 'c read'; Status = 'NotRun' }) }
        @($line.Complete | ForEach-Object { $_.Status }) | Should -Be @('Unknown', 'Unknown', 'NotRun') -Because 'an absent or unknown status is not known to be NotRun'
        @($line.Complete | ForEach-Object { $_.Display }) | Should -Be @('Completeness not recorded', 'Completeness not recorded', 'Not collected')
        $line.Text | Should -Not -Match 'Not run'
    }
    It '"Not licensed" appears only when licensing was read and the license is absent' {
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results (New-TPAiReadinessFixture -RepoRoot $script:RepoRoot) -Directory (Join-Path $script:Tmp 'fx-gap') -Name 'lic-results.json')
        $tc = @($m.Sections | Where-Object Id -eq 'tenant-controls')[0]
        (@($tc.Content.Items | Where-Object ControlId -eq 'PVW-2.6')[0]).Text | Should -Match '^Not licensed: '
        # The same file with the license read failed: no item says Not licensed.
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot
        $r.RawData['AAD-Inventory'].Data.SubscribedSkus = @()
        $r.RawData['AAD-Inventory'].Data.SectionStatus.SubscribedSkus = 'Failed'
        $m2 = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory (Join-Path $script:Tmp 'fx-gap') -Name 'nolic-results.json')
        ($m2 | ConvertTo-Json -Depth 32) | Should -Not -Match 'Not licensed'
    }
    It 'no free-text reason reaches the model' {
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -FailedRawDataKey Purview
        $r.RawData['M365Copilot'].Data['SectionErrors'] = @{ Users = 'FREE-TEXT-SENTINEL page cap' }
        $r.Coverage['Purview'].Note = 'FREE-TEXT-SENTINEL coverage'
        $r.Exceptions = @(@{ Source = 'Purview'; Message = 'FREE-TEXT-SENTINEL exception' })
        foreach ($f in $r.Findings) { $f.Detail = "FREE-TEXT-SENTINEL $($f.Detail)" }
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory (Join-Path $script:Tmp 'fx-gap') -Name 'free-results.json')
        ($m | ConvertTo-Json -Depth 32) | Should -Not -Match 'FREE-TEXT-SENTINEL'
    }
}

Describe 'AI readiness review: section 2, the proposed blockers' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:Fx = Write-TPAiReadinessFixtureSet -Directory (Join-Path $script:Tmp 'fx-s2') -RepoRoot $script:RepoRoot
        $script:Std = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config' 'tp-standards.json') -Raw | ConvertFrom-Json -AsHashtable -Depth 16
        $script:Approved = Join-Path $script:Tmp 'tp-standards-approved.json'
        $a = $script:Std | ConvertTo-Json -Depth 16 | ConvertFrom-Json -AsHashtable -Depth 16
        $a.CopilotReadinessBlockers.ApprovedBy = 'Owner Name'; $a.CopilotReadinessBlockers.ApprovedDate = '2026-12-01'
        ($a | ConvertTo-Json -Depth 16) | Set-Content -LiteralPath $script:Approved -Encoding utf8
        $script:S2 = { param($m) @($m.Sections | Where-Object Id -eq 'fix-before-rollout')[0] }
        $script:Verdict = '(?i)\b(not ready|ready|blockers found|no blockers)\b'
    }
    It 'lists the CopilotReadinessBlockers controls with state and evidence, titled "proposed" while ApprovedBy is empty' {
        $m = Get-TPAiReadinessReview -ResultsPath $script:Fx.Full
        $s = & $script:S2 $m
        $s.Title | Should -Match 'proposed'
        @($s.Content.Items | ForEach-Object ControlId | Sort-Object) | Should -Be @($script:Std.CopilotReadinessBlockers.Values | Sort-Object)
        foreach ($i in $s.Content.Items) { $i.State | Should -Not -BeNullOrEmpty; $i.Text | Should -Not -BeNullOrEmpty }
        (@($s.Content.Items | Where-Object ControlId -eq 'AAD-6.2')[0]).State | Should -Be 'Gap'
        ($s | ConvertTo-Json -Depth 12) | Should -Not -Match $script:Verdict
    }
    It 'a list supplied with -BlockerControlIds gates this run but is recorded and shown as supplied, never as approved' {
        $m = Get-TPAiReadinessReview -ResultsPath $script:Fx.Full -BlockerControlIds @('AAD-6.2')
        $m.Readiness.GateState | Should -Be 'Supplied'
        $m.Readiness.Outcome | Should -Be 'BlockersFound' -Because 'the supplied list is still this run''s gate'
        $s = & $script:S2 $m
        $s.Title | Should -Be 'Fix before any rollout (proposed)' -Because 'the title says proposed until an approval is recorded'
        $s.Content.ListState | Should -Be 'Supplied'
        $s.Content.Note | Should -Match 'supplied for this run'
        $s.Content.Note | Should -Not -Match '(?i)\bapproved\b'
        @($s.Evidence.Declared).Count | Should -Be 0 -Because 'no approval was recorded'
        @($s.Content.Items | ForEach-Object ControlId) | Should -Be @('AAD-6.2')
        # An empty supplied list says so; it is not "no list is recorded".
        $e = Get-TPAiReadinessReview -ResultsPath $script:Fx.Full -BlockerControlIds @()
        $e.Readiness.GateState | Should -Be 'Supplied'
        $e.Readiness.Outcome | Should -Be 'NotConfigured'
        $e.Readiness.Summary | Should -Match 'supplied for this run'
    }
    It 'with ApprovedBy set the title drops "proposed" and still no verdict word is printed' {
        $m = Get-TPAiReadinessReview -ResultsPath $script:Fx.Full -StandardsPath $script:Approved
        $s = & $script:S2 $m
        $s.Title | Should -Not -Match 'proposed'
        ($s | ConvertTo-Json -Depth 12) | Should -Not -Match $script:Verdict
        $m.Readiness.Outcome | Should -Be 'BlockersFound' -Because 'the closed outcome code stays as data for the AI commentary payload'
        $f = Publish-TPAiReadinessReview -Model $m -OutputPath (Join-Path $script:Tmp 'approved-ai-readiness-review.html')
        $html = Get-Content -LiteralPath $f.Html -Raw
        ($html -replace '<[^>]+>', ' ') | Should -Not -Match $script:Verdict
    }
}

Describe 'AI readiness review: section 9 and Secure Score' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:Fx = Write-TPAiReadinessFixtureSet -Directory (Join-Path $script:Tmp 'fx-s9') -RepoRoot $script:RepoRoot
        $script:S9 = { param($m) @($m.Sections | Where-Object Id -eq 'tenant-controls')[0] }
    }
    It 'orders Gap and Partial, then Satisfied, then not assessed' {
        $s = & $script:S9 (Get-TPAiReadinessReview -ResultsPath $script:Fx.Full)
        $order = @($s.Content.Items | ForEach-Object Standing)
        $rank = @{ Shortfall = 0; InPlace = 1; NotAssessed = 2 }
        for ($i = 1; $i -lt $order.Count; $i++) { $rank[$order[$i]] | Should -BeGreaterOrEqual $rank[$order[$i - 1]] }
        $order | Should -Contain 'Shortfall'; $order | Should -Contain 'InPlace'; $order | Should -Contain 'NotAssessed'
        # Every review control except the observations (PPL-3.3, the seat share, in section 4).
        $def = Get-TPAiReadinessFixtureDefinition -RepoRoot $script:RepoRoot
        @($s.Content.Items).Count | Should -Be ($def.Controls.Count - 1)
        @($s.Content.Items | ForEach-Object ControlId) | Should -Not -Contain 'PPL-3.3'
    }
    It 'prints the Secure Score as Microsoft reported it, never compared, with category totals only when the read is marked complete' {
        $c = & $script:S9 (Get-TPAiReadinessReview -ResultsPath $script:Fx.SecureScoreComplete)
        $c.Content.SecureScore.Text | Should -Be 'Microsoft Secure Score, as reported by Microsoft: 387 of 697'
        @($c.Content.SecureScore.CategoryTotals).Count | Should -Be 4
        ((@($c.Content.SecureScore.CategoryTotals) | ForEach-Object ControlScores | Measure-Object -Sum).Sum) | Should -Be 24
        ($c.Content.SecureScore | ConvertTo-Json -Depth 8) | Should -Not -Match '(?i)average|benchmark|percent|peer|industry|ready'
        $l = & $script:S9 (Get-TPAiReadinessReview -ResultsPath $script:Fx.SecureScoreLegacy)
        $l.Content.SecureScore.Text | Should -Be 'Microsoft Secure Score, as reported by Microsoft: 387 of 697'
        @($l.Content.SecureScore.CategoryTotals).Count | Should -Be 0
        $l.Content.SecureScore.CategoryNote | Should -Match 'not shown'
    }
}

Describe 'AI readiness review: sections 10 and 11, and principle 4' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:Fx = Write-TPAiReadinessFixtureSet -Directory (Join-Path $script:Tmp 'fx-p4') -RepoRoot $script:RepoRoot
    }
    It 'organizational decisions read "Not recorded" when nothing was declared' {
        $m = Get-TPAiReadinessReview -ResultsPath $script:Fx.Full
        $s = @($m.Sections | Where-Object Id -eq 'organizational-decisions')[0]
        @($s.Content.Areas).Count | Should -BeGreaterThan 0
        foreach ($a in $s.Content.Areas) { $a.Display | Should -Be 'Not recorded' }
        $s.Evidence.Declared.Count | Should -Be 0
    }
    It 'next steps point to section 2 first, then the four groups' {
        $m = Get-TPAiReadinessReview -ResultsPath $script:Fx.Full
        $s = @($m.Sections | Where-Object Id -eq 'next-steps')[0]
        $s.Content.Pointer | Should -Match 'section 2'
        @($s.Content.Groups.Keys) | Should -Be @('CurrentCapabilities', 'ClientDecisions', 'AdditionalCollection', 'LicensingOrProjects')
    }
    It 'rendering leaves the results file, the score and the finding count unchanged and creates no finding; the model has no score key' {
        $p = $script:Fx.Full
        $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
        $findings = @((Get-Content -LiteralPath $p -Raw | ConvertFrom-Json -AsHashtable -Depth 64).Findings)
        $score = ((& $script:Scoring $findings) | ForEach-Object { "$($_.ControlId)=$($_.State)" }) -join ';'
        $count = @(Get-TPFindings).Count
        $m = Get-TPAiReadinessReview -ResultsPath $p
        $null = Publish-TPAiReadinessReview -Model $m -OutputPath (Join-Path $script:Tmp 'p4-ai-readiness-review.html')
        (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash | Should -Be $hash
        @(Get-TPFindings).Count | Should -Be $count
        (((& $script:Scoring $findings) | ForEach-Object { "$($_.ControlId)=$($_.State)" }) -join ';') | Should -Be $score
        $keys = [System.Collections.Generic.List[string]]::new()
        $walk = { param($o) if ($o -is [System.Collections.IDictionary]) { foreach ($k in $o.Keys) { $keys.Add([string]$k); & $walk $o[$k] } } elseif ($o -is [System.Collections.IEnumerable] -and $o -isnot [string]) { foreach ($x in $o) { & $walk $x } } }
        & $walk $m
        @($keys | Where-Object { $_ -match '(?i)^(score|percent\w*|percentage|rank\w*|grade\w*|maturity\w*)$' }) | Should -BeNullOrEmpty
    }
}

Describe 'AI readiness review: the page' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:Fx = Write-TPAiReadinessFixtureSet -Directory (Join-Path $script:Tmp 'fx-page') -RepoRoot $script:RepoRoot
        $script:PM = Get-TPAiReadinessReview -ResultsPath $script:Fx.SkipSharePoint -ClientName 'Contoso'
        $script:PHtml = Get-Content -LiteralPath (Publish-TPAiReadinessReview -Model $script:PM -OutputPath (Join-Path $script:Tmp 'page-ai-readiness-review.html')).Html -Raw
    }
    It 'carries the thirteen sections in order, each ending with its evidence line' {
        $pos = -1
        foreach ($s in $script:PM.Sections) {
            $at = $script:PHtml.IndexOf("id=""$($s.Id)""")
            $at | Should -BeGreaterThan $pos -Because "$($s.Number) $($s.Id) comes after the section before it"
            $pos = $at
            $script:PHtml | Should -Match ([regex]::Escape((ConvertTo-TPHtmlSafe $s.Evidence.Text)))
        }
        $script:PHtml | Should -Match 'AI readiness review'
        $script:PHtml | Should -Not -Match 'AI use readiness review'
    }
    It 'prints Not assessed with the reason for every section without evidence, and Appendix B with the same lines' {
        foreach ($s in @($script:PM.Sections | Where-Object { -not $_.Assessed })) {
            $script:PHtml | Should -Match ([regex]::Escape((ConvertTo-TPHtmlSafe $s.NotAssessed.Text)))
        }
        $script:PHtml | Should -Match 'Not read in this run \(skipped with <code>-SkipSharePoint</code>\)|Not read in this run \(skipped with `-SkipSharePoint`\)'
        $script:PHtml | Should -Match 'Microsoft Secure Score, as reported by Microsoft: 387 of 697'
    }
    It 'names no account until Appendix A lists them' {
        $at = $script:PHtml.IndexOf('id="appendix-a-h"')
        $at | Should -BeGreaterThan 0
        $script:PHtml.Substring(0, $at) | Should -Not -Match '@contoso\.com'
    }
    It 'prints the glossary words for a read that did not run, never the internal status name' {
        $script:PHtml | Should -Match 'SharePoint and OneDrive settings Not collected' -Because 'the fixture skipped SharePoint'
        $script:PHtml | Should -Not -Match '\bNot run\b'
        $script:PHtml | Should -Not -Match '\bNotRun\b|\bNotRecorded\b'
    }
    It 'an environment list with no recorded status says so in words, not with a status code' {
        $r = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -SectionStatus @{ 'CopilotStudio' = @{ Environments = 'Unrecognized' } }
        $m = Get-TPAiReadinessReview -ResultsPath (Write-TPAiReadinessFixture -Results $r -Directory (Join-Path $script:Tmp 'fx-page') -Name 'cs-norecord-results.json')
        $s7 = @($m.Sections | Where-Object Id -eq 'agents')[0]
        $s7.Content.CopilotStudio.ListStatus | Should -Be 'NotRecorded'
        $html = Get-Content -LiteralPath (Publish-TPAiReadinessReview -Model $m -OutputPath (Join-Path $script:Tmp 'page-cs-norecord.html')).Html -Raw
        $html | Should -Match 'Environment list: Completeness not recorded\.'
        $html | Should -Not -Match '\bNotRecorded\b'
    }
}

Describe 'AI readiness review: the entry scripts' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:Fx = Write-TPAiReadinessFixtureSet -Directory (Join-Path $script:Tmp 'fx-scripts') -RepoRoot $script:RepoRoot
        $script:NewScript = Join-Path $script:RepoRoot 'New-TPAiReadinessReview.ps1'
        $script:OldScript = Join-Path $script:RepoRoot 'New-TPAiUseReview.ps1'
        $script:RunScript = {
            param([string] $Script, [string[]] $ScriptArgs)
            $log = & pwsh -NoProfile -NonInteractive -File $Script @ScriptArgs 2>&1 | Out-String
            [ordered]@{ Exit = $LASTEXITCODE; Log = ($log -replace "\e\[[0-9;]*m", '') }
        }
    }
    It 'New-TPAiReadinessReview.ps1 connects to nothing, takes no -User and imports through Import-TPEntryModule -Loader' {
        $cmd = Get-Command $script:NewScript
        foreach ($p in 'ResultsPath', 'ClientName', 'PreparedBy', 'Profile', 'OutputPath', 'HIPAA', 'Pdf') { $cmd.Parameters.Keys | Should -Contain $p }
        $cmd.Parameters.Keys | Should -Not -Contain 'User'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:NewScript, [ref]$null, [ref]$null)
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
        $names = @($calls | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
        foreach ($bad in 'Connect-TPServices', 'Connect-MgGraph', 'Invoke-TPGraphRequest', 'Invoke-RestMethod', 'Invoke-WebRequest', 'Connect-ExchangeOnline', 'Start-Process', 'Import-Module') { $names | Should -Not -Contain $bad }
        @($calls | Where-Object { $_.GetCommandName() -eq 'Import-TPEntryModule' })[0].Extent.Text | Should -Match '-Loader\b'
    }
    It 'exits 0 on an accepted file and writes the renamed output beside it' {
        $dir = Join-Path $script:Tmp 'beside'
        $null = New-Item -ItemType Directory -Path $dir -Force
        $p = Join-Path $dir 'contoso-20261201-143000-results.json'
        Copy-Item -LiteralPath $script:Fx.Full -Destination $p
        $r = & $script:RunScript $script:NewScript @('-ResultsPath', $p, '-ClientName', 'Contoso')
        $r.Exit | Should -Be 0 -Because $r.Log
        @(Get-ChildItem -LiteralPath $dir -Filter 'Contoso-ai-readiness-review-*.html').Count | Should -Be 1
        $r.Log | Should -Match 'connected to nothing'
    }
    It 'exits 4 on a refused file (<Name>) and writes nothing' -ForEach @(@{ Name = 'Quick' }, @{ Name = 'PartialMissingControl' }, @{ Name = 'IncidentResponse' }) {
        $dir = Join-Path $script:Tmp ('refused-' + $Name)
        $null = New-Item -ItemType Directory -Path $dir -Force
        $r = & $script:RunScript $script:NewScript @('-ResultsPath', $script:Fx[$Name], '-OutputPath', $dir)
        $r.Exit | Should -Be 4
        @(Get-ChildItem -LiteralPath $dir -Filter '*.html').Count | Should -Be 0
    }
    It 'New-TPAiUseReview.ps1 forwards with a warning and returns the new script''s exit code' {
        $dir = Join-Path $script:Tmp 'fwd'
        $null = New-Item -ItemType Directory -Path $dir -Force
        $r = & $script:RunScript $script:OldScript @('-ResultsPath', $script:Fx.Full, '-OutputPath', $dir, '-ClientName', 'Contoso')
        $r.Log | Should -Match 'New-TPAiUseReview\.ps1 is deprecated.*New-TPAiReadinessReview\.ps1'
        $r.Exit | Should -Be 0 -Because $r.Log
        @(Get-ChildItem -LiteralPath $dir -Filter 'Contoso-ai-readiness-review-*.html').Count | Should -Be 1
        $r = & $script:RunScript $script:OldScript @('-ResultsPath', $script:Fx.Quick, '-OutputPath', $dir)
        $r.Exit | Should -Be 4
    }
    It 'New-TPAiUseReview.ps1 refuses -User with exit 4 and names Appendix A' {
        $dir = Join-Path $script:Tmp 'fwd-user'
        $null = New-Item -ItemType Directory -Path $dir -Force
        $r = & $script:RunScript $script:OldScript @('-ResultsPath', $script:Fx.Full, '-OutputPath', $dir, '-User', 'adele.1@contoso.com')
        $r.Exit | Should -Be 4
        $r.Log | Should -Match 'Appendix A'
        @(Get-ChildItem -LiteralPath $dir -Filter '*.html').Count | Should -Be 0
    }
}

Describe 'AI readiness review: readiness rules (#459)' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:Fx = Write-TPAiReadinessFixtureSet -Directory (Join-Path $script:Tmp 'fx-rules') -RepoRoot $script:RepoRoot
        $script:RulesDir = Join-Path $script:Tmp 'rules'
        $script:Rf = { param([string] $v) Write-TPAiReadinessRulesFixture -Directory $script:RulesDir -Variant $v }
        $script:Load = { param([string] $p) Get-TPAiReadinessRules -Path $p -AsOf ([datetime]'2026-12-16') }
        $script:With = { param($r) Get-TPAiReadinessReview -ResultsPath $script:Fx.Full -Rules $r }
        $script:Sec = { param($m, [string] $id) @($m.Sections | Where-Object Id -eq $id)[0] }
    }
    It 'the tracked example validates' {
        $r = & $script:Load (Join-Path $script:RepoRoot 'Config' 'ai-readiness' 'example.psd1')
        $r.Valid | Should -BeTrue -Because ($r.Errors -join '; ')
        @($r.Blocks.Keys) | Should -Contain 'OrganizationalDecisions'
    }
    It 'a refused file lists every error with its file and key, and applies nothing' {
        $r = & $script:Load (& $script:Rf 'Invalid')
        $r.Valid | Should -BeFalse
        $e = $r.Errors -join "`n"
        $e | Should -Match 'rules-invalid\.psd1: \(file\)\.Unknown: unknown key'
        $e | Should -Match 'Conditions.DeclaredBy'
        $e | Should -Match 'Conditions.MfaEnforced'
        $e | Should -Match 'Exclusions.Accounts\[1\].UPN'
        $r.Blocks.Count | Should -Be 0
        $r.Conditions.MfaEnforced | Should -BeTrue
    }
    It 'a named file that does not exist is refused, never read as "no rules"; no file for a client is the default' {
        $r = Get-TPAiReadinessRules -Path (Join-Path $script:RulesDir 'missing.psd1')
        $r.Available | Should -BeTrue; $r.Valid | Should -BeFalse
        (Get-TPAiReadinessRules -ClientName 'No Such Client 459').Available | Should -BeFalse
    }
    It 'refuses each kind of error the issue lists, every one named' {
        $bad = Join-Path $script:RulesDir 'rules-every-error.psd1'
        Set-Content -LiteralPath $bad -Encoding utf8 -Value @'
@{ FormatVersion = 2; Bogus = 1
   Conditions = @{ DeclaredOn = '2026-13-01'; EligibleLicense = $false; MfaEnforced = $false; AppActivity = @{ Apps = 'Teams'; PeriodDays = 14 } }
   Exclusions = @{ DeclaredBy = 'x'; DeclaredOn = '2026-01-01'; Accounts = @(@{ UPN = '*@contoso.com'; Kind = 'Shared' }) }
   RolloutGroups = @{ DeclaredBy = 'x'; DeclaredOn = '2026-01-01'; Groups = @(@{ Name = 'a'; Priority = 1; Department = 'F'; EntraGroupId = '00000000-0000-0000-0000-000000000001' }, @{ Name = 'b'; Priority = 1 }) }
   CandidateBlockers = @{ DeclaredBy = 'x'; DeclaredOn = '2026-01-01'; Entries = @(@{ Id = 'AAD-1.1'; Decision = 'Kept'; DeclaredBy = 'x'; DeclaredOn = '2026-01-01' }) } }
'@
        $r = & $script:Load $bad
        $r.Valid | Should -BeFalse
        $e = $r.Errors -join "`n"
        foreach ($k in 'Bogus', 'FormatVersion', 'Conditions.DeclaredBy', 'Conditions.DeclaredOn', 'Conditions.EligibleLicense', 'Conditions.MfaEnforced', 'Conditions.AppActivity.PeriodDays',
                       'Exclusions.Accounts\[1\].UPN', 'Exclusions.Accounts\[1\].Reason', 'RolloutGroups.Groups\[1\]', 'RolloutGroups.Groups\[2\]', 'CandidateBlockers.Entries\[1\].Decision', 'CandidateBlockers.Entries\[1\].Reason') {
            $e | Should -Match $k
        }
        $e | Should -Match 'FormatVersion.*1'
    }
    It 'an explicit path wins over the client slug; the slug finds the client file under Config/ai-readiness' {
        $p = & $script:Rf 'Blockers'
        (Get-TPAiReadinessRules -Path $p -ClientName 'Example').FileName | Should -Be 'rules-blockers.psd1'
        (Get-TPAiReadinessRules -ClientName 'Example').FileName | Should -Be 'example.psd1'
        (& $script:Load $p).Blocks.CandidateBlockers.Content.Count | Should -Be 1
    }
    It 'a block past its ReviewDate is marked overdue' {
        (& $script:Load (& $script:Rf 'Overdue')).Blocks.Conditions.Declaration.Overdue | Should -BeTrue
        (& $script:Load (& $script:Rf 'Valid')).Blocks.Conditions.Declaration.Overdue | Should -BeFalse
    }
    It 'with no rules, section 1 says the default conditions applied and Appendix B says no file was used' {
        $m = Get-TPAiReadinessReview -ResultsPath $script:Fx.Full
        (& $script:Sec $m 'summary').Content.Conditions | Should -Be 'No readiness rules were declared; the default conditions were applied.'
        (& $script:Sec $m 'appendix-b').Content.Rules.Text | Should -Be 'No readiness rules file was used.'
    }
    It 'with rules, section 1 names the file, its hash and the conditions, and the evidence line says who declared them' {
        $r = & $script:Load (& $script:Rf 'Valid')
        $s = & $script:Sec (& $script:With $r) 'summary'
        $s.Content.Conditions | Should -Match "rules-valid\.psd1 \(SHA-256 $($r.Sha12)\)"
        $s.Content.Conditions | Should -Match 'MFA enforced; use of Teams, Outlook in the last 30 days'
        $s.Evidence.Declared[0].By | Should -Be 'Jordan Example, IT manager'
    }
    It 'MFA dropped is said with its reason, and section 2 still lists the Conditional Access blockers' {
        $base = & $script:Sec (Get-TPAiReadinessReview -ResultsPath $script:Fx.Full) 'fix-before-rollout'
        $m = & $script:With (& $script:Load (& $script:Rf 'MfaDropped'))
        (& $script:Sec $m 'summary').Content.Conditions | Should -Match "MFA enforcement is not a condition, at the client's choice: Hardware tokens"
        ((& $script:Sec $m 'fix-before-rollout') | ConvertTo-Json -Depth 20) | Should -Be ($base | ConvertTo-Json -Depth 20)
    }
    It 'section 10 shows a declared area as declared, with owner and summary; undeclared areas stay Not recorded' {
        $s = & $script:Sec (& $script:With (& $script:Load (& $script:Rf 'Valid'))) 'organizational-decisions'
        $a = @($s.Content.Areas | Where-Object Id -eq 'approved-tools')[0]
        $a.Status | Should -Be 'Declared'; $a.Display | Should -Be 'Decided'; $a.Owner | Should -Be 'IT manager'
        $a.Evidence | Should -Be 'Declared by Jordan Example, IT manager on 2026-11-02'
        @($s.Content.Areas | Where-Object Id -ne 'approved-tools' | Where-Object Display -ne 'Not recorded') | Should -BeNullOrEmpty
        $s.Evidence.Declared.Count | Should -Be 1
    }
    It 'Appendix B names the file, its hash and each block, with "review overdue" past the review date' {
        $r = & $script:Load (& $script:Rf 'Overdue')
        $b = (& $script:Sec (& $script:With $r) 'appendix-b').Content.Rules
        $b.Text | Should -Match "SHA-256 $($r.Sha12)"
        (& $script:Sec (& $script:With $r) 'summary').Evidence.Declared[0].On | Should -Be '2026-11-02; review overdue'
        @($b.Blocks | Where-Object Block -eq 'Conditions')[0].Text | Should -Be 'declared by Jordan Example, IT manager, declared on 2026-11-02; review overdue'
    }
    It 'the page prints the conditions, the declared answers and the rules file' {
        $r = & $script:Load (& $script:Rf 'Overdue')
        $f = Publish-TPAiReadinessReview -Model (& $script:With $r) -OutputPath (Join-Path $script:Tmp 'rules-page.html')
        $html = Get-Content -LiteralPath $f.Html -Raw
        $html | Should -Match 'Readiness conditions\.</strong> Readiness rules were declared in rules-overdue\.psd1'
        $html | Should -Match 'Owner: IT manager\. Copilot Chat only'
        $html | Should -Match 'not verified by this review'
        $html | Should -Match "SHA-256 $($r.Sha12)"
        $html | Should -Match 'declared on 2026-11-02; review overdue'
    }
    It 'a refused rules file refuses the review' {
        $m = & $script:With (& $script:Load (& $script:Rf 'Invalid'))
        $m.Available | Should -BeFalse; $m.RefusalReason | Should -Be 'InvalidRules'
    }
    It 'rules change no finding, no score and not the results file (principle 4)' {
        $p = $script:Fx.Full; $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash; $count = @(Get-TPFindings).Count
        $a = Get-TPAiReadinessReview -ResultsPath $p
        $b = & $script:With (& $script:Load (& $script:Rf 'Valid'))
        (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash | Should -Be $hash
        @(Get-TPFindings).Count | Should -Be $count
        foreach ($id in 'fix-before-rollout', 'tenant-controls', 'copilot-licensing') { ((& $script:Sec $b $id) | ConvertTo-Json -Depth 20) | Should -Be ((& $script:Sec $a $id) | ConvertTo-Json -Depth 20) -Because $id }
    }
    It 'the script: -ValidateOnly exits 0 on a valid file and 4 on a refused one, and writes nothing; a refused file stops a render' {
        $script = Join-Path $script:RepoRoot 'New-TPAiReadinessReview.ps1'
        foreach ($c in @(@{ V = 'Valid'; X = 0; More = @('-ValidateOnly') }, @{ V = 'Invalid'; X = 4; More = @('-ValidateOnly') }, @{ V = 'Invalid'; X = 4; More = @() })) {
            $out = Join-Path $script:Tmp ('rules-out-' + [Guid]::NewGuid().ToString('N').Substring(0, 6)); $null = New-Item -ItemType Directory -Path $out -Force
            $more = $c.More
            $log = & pwsh -NoProfile -NonInteractive -File $script -ResultsPath $script:Fx.Full -OutputPath $out -ClientName 'Contoso' -AiReadinessRules (& $script:Rf $c.V) @more 2>&1 | Out-String
            $LASTEXITCODE | Should -Be $c.X -Because $log
            @(Get-ChildItem -Recurse -LiteralPath $out -File).Count | Should -Be 0
            if ($c.V -eq 'Invalid') { $log | Should -Match 'Conditions.DeclaredBy' }
        }
    }
}

Describe 'AI readiness review: per-user statuses and the eligible-license catalog (#460)' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Testing' 'TP.AiReadinessFixtures.ps1')
        $script:UDir = Join-Path $script:Tmp 'fx-users'
        $null = New-Item -ItemType Directory -Path $script:UDir -Force
        $script:UPath = Join-Path $script:UDir 'users-results.json'
        New-TPAiReadinessFixture -RepoRoot $script:RepoRoot -UserScenario | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $script:UPath -Encoding utf8
        $script:URules = Get-TPAiReadinessRules -Path (Write-TPAiReadinessRulesFixture -Directory $script:UDir -Variant Users) -AsOf ([datetime]'2026-12-16')
        $script:UFacts = & $script:Mod { param($p) Read-TPAiUseFacts -Path $p } $script:UPath
        $script:US = Get-TPAiReadinessUserStatus -Facts $script:UFacts -Rules $script:URules
        $script:UM = Get-TPAiReadinessReview -ResultsPath $script:UPath -Rules $script:URules
        $script:USec = { param($m, [string] $id) @($m.Sections | Where-Object Id -eq $id)[0] }
        $script:Acct = { param([string] $upn) @($script:US.Accounts | Where-Object UPN -eq $upn)[0] }
    }
    It 'places every enabled member in exactly one status, and the counts sum to the total' {
        $c = $script:US.Counts
        $c.HasCopilot | Should -Be 4; $c.Meets | Should -Be 17; $c.DoesNotMeet | Should -Be 3; $c.NotAssessed | Should -Be 3
        $c.Total | Should -Be 27
        ($c.HasCopilot + $c.Meets + $c.DoesNotMeet + $c.NotAssessed) | Should -Be $c.Total
        @($script:US.Accounts).Count | Should -Be $c.Total
        @($script:US.Accounts.UPN | Sort-Object -Unique).Count | Should -Be $c.Total
    }
    It 'an uncatalogued license, an unread enabled state and an unread license are not assessed, never Does not meet' {
        $a = & $script:Acct 'lynne.21@contoso.com'
        $a.Status | Should -Be 'NotAssessed'; $a.Conditions[0].Reason | Should -Be 'LicenseNotInCatalog'
        $a.Conditions[0].Detail | Should -Match 'FIXTURE_UNCATALOGUED'
        (& $script:Acct 'miriam.23@contoso.com').Conditions[0].Reason | Should -Be 'AccountStateUnread'
        (& $script:Acct 'nestor.24@contoso.com').Conditions[0].Reason | Should -Be 'ReadFailed'
        @($script:US.UncataloguedParts) | Should -Be @('FIXTURE_UNCATALOGUED')
    }
    It 'disabled accounts are not counted, and a licensed one is flagged; guests are counted apart' {
        @($script:US.Disabled.UPN) | Should -Be @('raul.27@contoso.com', 'sasha.28@contoso.com')
        @($script:US.Disabled | Where-Object Licensed).UPN | Should -Be 'raul.27@contoso.com'
        $script:US.Accounts.UPN | Should -Not -Contain 'raul.27@contoso.com'
        $script:US.GuestStatus | Should -Be 'Collected'; $script:US.GuestCount | Should -Be 3
    }
    It 'exclusions say whether the account was found, and a found excluded Copilot holder is kept visible' {
        $fd = @($script:US.Excluded | Where-Object UPN -eq 'frontdesk@contoso.com')[0]
        $fd.Found | Should -Be 'Found'; $fd.Kind | Should -Be 'Shared'; $fd.HoldsCopilot | Should -BeTrue
        (@($script:US.Excluded | Where-Object UPN -eq 'former.contractor@contoso.com')[0]).Found | Should -Be 'NotFound'
        $script:US.Accounts.UPN | Should -Not -Contain 'frontdesk@contoso.com'
    }
    It 'rollout groups take each account once, in priority order; an unread group is named, never zero' {
        $g = @($script:US.Groups)
        @($g.Name) | Should -Be @('Finance pilot', 'Everyone in finance', 'Sales', 'Board')
        @($g | ForEach-Object Total) | Should -Be @(7, 0, 4, 0)
        $g[3].Found | Should -Be 'NotRead'
        $s3 = & $script:USec $script:UM 'who-meets'
        @($s3.Content.Groups)[1].Note | Should -Match 'higher-priority group'
        @($s3.Content.Groups)[3].Note | Should -Match 'not read'
    }
    It 'with no MFA coverage read, MFA, device and app conditions in force are not assessed, with their reason' {
        $r = Get-TPAiReadinessRules -Path (Write-TPAiReadinessRulesFixture -Directory $script:UDir -Variant Valid) -AsOf ([datetime]'2026-12-16')
        $us = Get-TPAiReadinessUserStatus -Facts $script:UFacts -Rules $r
        # miriam.23 has no enabled state read, so every condition there is AccountStateUnread.
        $mfa = @($us.Accounts | Where-Object UPN -ne 'miriam.23@contoso.com' | ForEach-Object { $_.Conditions } | Where-Object Condition -eq 'MfaEnforced')
        $mfa.Count | Should -BeGreaterThan 0
        @($mfa.Status | Sort-Object -Unique) | Should -Be @('NotAssessed')
        @($mfa.Reason | Sort-Object -Unique) | Should -Be @('NotJudgedInThisVersion')
        $us.Counts.Meets | Should -Be 0
    }
    It 'MFA in force is judged from the MFA coverage read, and an unknown or missing account is not assessed' {
        $r = Get-TPAiReadinessRules -Path (Write-TPAiReadinessRulesFixture -Directory $script:UDir -Variant Valid) -AsOf ([datetime]'2026-12-16')
        $u = @($script:US.Accounts | Where-Object Status -eq 'Meets' | Select-Object -First 5).UPN
        $f = [ordered]@{}; foreach ($k in $script:UFacts.Keys) { $f[$k] = $script:UFacts[$k] }
        $by = [ordered]@{}
        $by[$u[0].ToLowerInvariant()] = [ordered]@{ Status = 'Meets'; Reason = ''; Basis = 'ConditionalAccess'; Policies = @('MFA all'); Note = 'Reached by MFA all.' }
        $by[$u[1].ToLowerInvariant()] = [ordered]@{ Status = 'DoesNotMeet'; Reason = ''; Basis = 'None'; Policies = @(); Note = 'No policy reaches it.' }
        $by[$u[2].ToLowerInvariant()] = [ordered]@{ Status = 'NotAssessed'; Reason = 'RoleMissing'; Basis = 'None'; Policies = @(); Note = '' }
        $by[$u[3].ToLowerInvariant()] = [ordered]@{ Status = 'NotAssessed'; Reason = 'Made-Up'; Basis = 'None'; Policies = @(); Note = '' }
        $f['MfaCoverage'] = [ordered]@{ Success = $true; SectionStatus = [ordered]@{}; ByUpn = $by }
        $us = Get-TPAiReadinessUserStatus -Facts $f -Rules $r
        $c = { param([string] $upn) @(@($us.Accounts | Where-Object UPN -eq $upn)[0].Conditions | Where-Object Condition -eq 'MfaEnforced')[0] }
        (& $c $u[0]).Status | Should -Be 'Meets'
        (& $c $u[0]).Detail | Should -Be 'Reached by MFA all.'
        (& $c $u[1]).Status | Should -Be 'DoesNotMeet'
        (& $c $u[2]).Reason | Should -Be 'RoleMissing'
        (& $c $u[3]).Reason | Should -Be 'ReadFailed'
        (& $c $u[4]).Status | Should -Be 'NotAssessed'
        (& $c $u[4]).Reason | Should -Be 'ReadFailed'
        (& $c $u[4]).Detail | Should -Match 'did not reach this account'
    }
    It 'section 3 carries the headline, the status counts, the most-failed condition and the Copilot holders line' {
        $s3 = & $script:USec $script:UM 'who-meets'
        $s3.Assessed | Should -BeTrue
        $s3.Content.Headline | Should -Be "Of 27 accounts: 17 meet the client's conditions, 4 have Copilot, 3 do not meet, 3 not assessed."
        $lines = $s3.Content.Lines -join "`n"
        $lines | Should -Match '1 of the 4 Copilot holders does not meet the conditions: an eligible license\.'
        $lines | Should -Match 'Service plans switched off inside a license are not judged'
        $lines | Should -Not -Match 'conditions: \.'
        @($s3.Evidence.Declared).Count | Should -BeGreaterThan 0
        (& $script:USec $script:UM 'summary').Content.Headline | Should -Be $s3.Content.Headline
    }
    It 'Appendix A lists each account under its status, with excluded and disabled accounts apart' {
        $a = (& $script:USec $script:UM 'appendix-a').Content
        @($a.ByStatus | ForEach-Object { @($_.Accounts).Count }) | Should -Be @(4, 17, 3, 3)
        @($a.Excluded).Count | Should -Be 2
        @($a.Disabled).Count | Should -Be 2
        $html = Join-Path $script:UDir 'users-review.html'
        $null = Publish-TPAiReadinessReview -Model $script:UM -OutputPath $html
        $h = Get-Content -LiteralPath $html -Raw
        $h | Should -Match 'Disabled, not counted'
        $h | Should -Match 'lynne\.21@contoso\.com'
    }
    It 'without the user read, sections 3 and 12 say the read did not happen and carry no counts' {
        $o = New-TPAiReadinessFixture -RepoRoot $script:RepoRoot; $o.RawData.Remove('AAD-Users')
        $p = Join-Path $script:UDir 'no-users.json'; $o | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $p -Encoding utf8
        $m = Get-TPAiReadinessReview -ResultsPath $p
        foreach ($id in 'who-meets', 'appendix-a') { (& $script:USec $m $id).Assessed | Should -BeFalse }
        (& $script:USec $m 'summary').Content.Headline | Should -BeNullOrEmpty
    }
    It 'the review leaves the results file, the score and the finding count unchanged' {
        $hash = (Get-FileHash -LiteralPath $script:UPath -Algorithm SHA256).Hash
        $findings = @((Get-Content -LiteralPath $script:UPath -Raw | ConvertFrom-Json -AsHashtable -Depth 64).Findings)
        $score = ((& $script:Scoring $findings) | ForEach-Object { "$($_.ControlId)=$($_.State)" }) -join ';'
        $count = @(Get-TPFindings).Count
        $null = Get-TPAiReadinessReview -ResultsPath $script:UPath -Rules $script:URules
        (Get-FileHash -LiteralPath $script:UPath -Algorithm SHA256).Hash | Should -Be $hash
        @(Get-TPFindings).Count | Should -Be $count
        (((& $script:Scoring $findings) | ForEach-Object { "$($_.ControlId)=$($_.State)" }) -join ';') | Should -Be $score
    }
    It 'the catalog validates against its schema and never calls a license ineligible' {
        $cat = Join-Path $script:RepoRoot 'Config' 'copilot-eligible-licenses.json'
        $sch = Join-Path $script:RepoRoot 'Config' 'schema' 'copilot-eligible-licenses.schema.json'
        Test-Json -Json (Get-Content -LiteralPath $cat -Raw) -SchemaFile $sch | Should -BeTrue
        $hits = @(Select-String -Path @($cat, $sch, (Join-Path $script:RepoRoot 'Lib' 'Get-TPAiReadinessUserStatus.ps1'), (Join-Path $script:RepoRoot 'Publishers' 'Publish-TPAiReadinessReview.ps1')) -Pattern 'ineligible')
        $hits.Count | Should -Be 0
    }
    It 'the user read adds only the department to each user, and blank is unknown' {
        & $script:Mod {
            function script:Invoke-TPGraphRequest { param($Method, $Uri)
                if ($Uri -like '*/users?*') {
                    return @{ value = @(
                        @{ id = '00000001-0000-0000-0000-000000000001'; displayName = 'Pat'; userPrincipalName = 'pat@contoso.com'; accountEnabled = $true; userType = 'Member'; department = ' Finance '; onPremisesSyncEnabled = $null; lastPasswordChangeDateTime = '2026-01-01T00:00:00Z'; createdDateTime = '2025-01-01T00:00:00Z'; assignedLicenses = @(); licenseAssignmentStates = @()
                           jobTitle = 'Analyst'; mobilePhone = '+1 555 0100'; officeLocation = 'HQ'; mail = 'pat@contoso.com' },
                        @{ id = '00000001-0000-0000-0000-000000000002'; displayName = 'Sam'; userPrincipalName = 'sam@contoso.com'; accountEnabled = $true; userType = 'Member'; department = '  '; onPremisesSyncEnabled = $null; lastPasswordChangeDateTime = '2026-01-01T00:00:00Z'; createdDateTime = '2025-01-01T00:00:00Z'; assignedLicenses = @(); licenseAssignmentStates = @() }) }
                }
                return @{ value = @() }
            }
        }
        try {
            $r = & $script:Mod { Invoke-TPCollectAADUsers }
            $r.Data.Users[0].Department | Should -Be 'Finance'
            $r.Data.Users[1].Department | Should -BeNullOrEmpty
            $json = $r | ConvertTo-Json -Depth 8
            $json | Should -Not -Match 'Analyst|555 0100|officeLocation|"HQ"|jobTitle|mobilePhone'
            @($r.Data.Users[0].Keys) | Should -Not -Contain 'Mail'
        } finally {
            & $script:Mod { Remove-Item -Path 'function:script:Invoke-TPGraphRequest' -ErrorAction SilentlyContinue }
            Clear-TPState
        }
    }
}
