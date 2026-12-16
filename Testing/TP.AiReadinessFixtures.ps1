#Requires -Version 7.6
#
# TP.AiReadinessFixtures.ps1
#
# Purpose: The shared fixture builder of the AI readiness review (dot-sourced;
#   not a suite). It writes synthetic results files for one fictional tenant,
#   contoso.com, of about 30 accounts, in the shape Invoke-TPAssessment.ps1
#   writes them: Metadata, Findings, Coverage and RawData, where each RawData
#   entry is the envelope its collector stores (CollectorId, CollectedAt,
#   Success, Data). Data carries the collector's stored shape, never a value
#   the review derives. Later slices of the AI readiness review grow this file
#   (rules files, per-user reads, usage reports, app lookups); keep it the one
#   builder.
#
# Entry points:
#   New-TPAiReadinessFixture         one results object (an ordered dictionary)
#   Write-TPAiReadinessFixture       one results file (path returned)
#   Write-TPAiReadinessFixtureSet    the named files every slice starts from
#   Get-TPAiReadinessFixtureDefinition  the review definition (Controls, RawDataKeys)
#                                    read from Config/ai-readiness-review.json
#
# Every name, domain and id is fictional (contoso.com, 00000000-... GUIDs).
# Data keys consumed / set: none (files only). Graph scopes / cmdlets used: none.

Set-StrictMode -Version Latest

function Get-TPAiReadinessFixtureDefinition {
    [CmdletBinding()]
    param([string] $RepoRoot = (Split-Path -Parent $PSScriptRoot))
    $j = Get-Content -LiteralPath (Join-Path $RepoRoot 'Config' 'ai-readiness-review.json') -Raw -Encoding utf8 | ConvertFrom-Json
    [ordered]@{ Controls = @($j.Controls | ForEach-Object { [string]$_ }); RawDataKeys = @($j.RawDataKeys | ForEach-Object { [string]$_ }) }
}

# The thirty contoso.com accounts. Index 1 to 26 are enabled members, 27 and 28
# disabled members, 29 and 30 guests. Display names are fictional.
function Get-TPAiReadinessFixtureAccounts {
    [CmdletBinding()]
    param([int] $Count = 30)
    $first = @('Adele', 'Alex', 'Allan', 'Bianca', 'Brian', 'Carmen', 'Chris', 'Debra', 'Diego', 'Elena', 'Emily', 'Enrico', 'Grady', 'Henrietta', 'Irvin', 'Isaiah',
               'Johanna', 'Joni', 'Lee', 'Lidia', 'Lynne', 'Megan', 'Miriam', 'Nestor', 'Patti', 'Pradeep', 'Raul', 'Sasha', 'Tomas', 'Wanda')
    for ($i = 1; $i -le $Count; $i++) {
        $name = $first[($i - 1) % $first.Count]
        $guest = $i -gt ($Count - 2)
        $disabled = (-not $guest) -and $i -gt ($Count - 4)
        [ordered]@{
            Id                = ('00000000-0000-4000-8000-{0:D12}' -f $i)
            DisplayName       = "$name Contoso$i"
            UserPrincipalName = $(if ($guest) { "$($name.ToLowerInvariant())$($i)_fabrikam.com#EXT#@contoso.com" } else { "$($name.ToLowerInvariant()).$i@contoso.com" })
            AccountEnabled    = (-not $disabled)
            UserType          = $(if ($guest) { 'Guest' } else { 'Member' })
            Department        = $null
            AssignedSkuIds    = @(if (-not $guest) { '00000000-0000-4000-8000-0000000005b0' }; if ($i -le 3) { '00000000-0000-4000-8000-0000000c0b17' })
        }
    }
}

# The per-user scenario (#460): thirty contoso.com members, one of each case the
# readiness statuses must handle, plus three guests that are only counted.
#   1-3   eligible license + Copilot (1 in Finance)        -> Has Copilot
#   4     Copilot only, no eligible license (Sales)        -> Has Copilot, failing
#   5     frontdesk@contoso.com, eligible + Copilot         -> excluded by declaration
#   6-17  eligible license (6-9 Finance, 10-12 Sales)       -> Meets
#   18-19 a license not on the eligible list               -> Does not meet
#   20    no license                                       -> Does not meet
#   21    a license not in the catalog                     -> Not assessed
#   22    eligible + a license not in the catalog          -> Meets
#   23    enabled state not returned                       -> Not assessed
#   24    assigned licenses not returned                   -> Not assessed
#   25-26 eligible license                                 -> Meets
#   27    disabled, licensed; 28 disabled, unlicensed       -> Disabled, not counted
#   29-30 eligible license, Finance                        -> Meets
function Get-TPAiReadinessFixtureScenarioAccounts {
    [CmdletBinding()]
    param()
    $spb = '00000000-0000-4000-8000-0000000005b0'; $cop = '00000000-0000-4000-8000-0000000c0b17'
    $int = '00000000-0000-4000-8000-0000000001a7'; $unk = '00000000-0000-4000-8000-0000000f1c70'
    $base = @(Get-TPAiReadinessFixtureAccounts -Count 30)
    for ($i = 1; $i -le 30; $i++) {
        $a = $base[$i - 1]
        $a.UserType = 'Member'; $a.AccountEnabled = $true
        if ($a.UserPrincipalName -like '*#EXT#*') { $a.UserPrincipalName = "member.$i@contoso.com" }
        $ids = if ($i -le 3 -or $i -eq 5) { @($spb, $cop) } elseif ($i -eq 4) { @($cop) } elseif ($i -in 18, 19) { @($int) }
               elseif ($i -in 20, 28) { @() } elseif ($i -eq 21) { @($unk) } elseif ($i -eq 22) { @($spb, $unk) } else { @($spb) }
        $a.AssignedSkuIds = [string[]]@($ids)
        if ($i -eq 5) { $a.UserPrincipalName = 'frontdesk@contoso.com'; $a.DisplayName = 'Front Desk' }
        if ($i -in 27, 28) { $a.AccountEnabled = $false }
        if ($i -eq 23) { $a.AccountEnabled = $null }
        if ($i -eq 24) { $a.Remove('AssignedSkuIds') }
        $a.Department = $(if ($i -in 1, 6, 7, 8, 9, 29, 30) { 'Finance' } elseif ($i -in 4, 10, 11, 12) { 'Sales' } else { $null })
        $a
    }
}

function New-TPAiReadinessFixture {
    <#
    .SYNOPSIS
        One synthetic contoso.com results object.
    .PARAMETER RunKind
        Full (default), Partial (Metadata.ControlSelection with Partial = true),
        Quick (Metadata.QuickScan) or IncidentResponse (a DeepDives block and
        EMAIL- findings, as Invoke-TPEmailAssessment.ps1 writes).
    .PARAMETER Skip
        -Skip* switch names without the dash ('SkipSharePoint'): each one's
        raw-data keys (Get-TPWorkloadSkipMap) are recorded as coverage Skipped
        with no raw data, as the entry point records them.
    .PARAMETER OmitControlId
        Partial runs: control ids left out of the selection (and their findings).
    .PARAMETER OmitRawDataKey
        Raw-data keys left out of RawData and Coverage (and, in a partial run,
        out of the selection's RawDataKeys).
    .PARAMETER SecureScore
        Complete: every control score kept and the read marked complete.
        Legacy: an older file, at most 20 control scores and no marker.
        None: no Secure Score recorded.
    .PARAMETER States
        ControlId -> state overrides for the findings ('Gap', 'Partial',
        'Satisfied', 'NotApplicable', 'Error').
    .PARAMETER FailedRawDataKey
        Raw-data keys whose envelope records Success = false (coverage Failed).
    .PARAMETER CopilotStudioTruncated
        The second Copilot Studio environment reads Truncated.
    .PARAMETER AccountCount
        How many contoso.com accounts AAD-Users lists (default 30).
    .PARAMETER SectionStatus
        Raw-data key -> @{ section = status } merged into that key's
        Data.SectionStatus, as the collector records it. A Failed or Truncated
        section makes the key's coverage Partial (Get-TPSectionCoverageStatus).
    .PARAMETER SharePointShell
        Connected (default): Data.TenantSettingsSPO holds the shell's settings
        and Connections.SharePoint is true. NotConnected: no shell session, so
        TenantSettingsSPO is null and Connections.SharePoint false.
        ConnectedNoSettings: the shell connected and Get-SPOTenant returned
        nothing (TenantSettingsSPO null, Connections.SharePoint true).
    .PARAMETER Details
        ControlId -> finding Detail overrides.
    .PARAMETER UserScenario
        AAD-Users lists the thirty per-user scenario members
        (Get-TPAiReadinessFixtureScenarioAccounts) and the subscribed SKUs add a
        license not on the eligible list and one not in the catalog.
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Full', 'Partial', 'Quick', 'IncidentResponse')] [string] $RunKind = 'Full',
        [ValidateSet('SkipPurview', 'SkipTeams', 'SkipSharePoint', 'SkipIntune', 'SkipPowerPlatform', 'SkipAzure', 'SkipDNS', 'SkipSignInEvidence')]
        [string[]] $Skip = @(),
        [string[]] $OmitControlId = @(),
        [string[]] $OmitRawDataKey = @(),
        [ValidateSet('Complete', 'Legacy', 'None')] [string] $SecureScore = 'Complete',
        [hashtable] $States = @{},
        [string[]] $FailedRawDataKey = @(),
        [switch] $CopilotStudioTruncated,
        [int] $AccountCount = 30,
        [hashtable] $SectionStatus = @{},
        [ValidateSet('Connected', 'NotConnected', 'ConnectedNoSettings')] [string] $SharePointShell = 'Connected',
        [hashtable] $Details = @{},
        [switch] $UserScenario,
        [datetime] $AssessmentTime = [datetime]::new(2026, 12, 1, 14, 30, 0, [System.DateTimeKind]::Utc),
        [string] $RepoRoot = (Split-Path -Parent $PSScriptRoot)
    )
    $def = Get-TPAiReadinessFixtureDefinition -RepoRoot $RepoRoot
    $catalog = (Get-Content -LiteralPath (Join-Path $RepoRoot 'Config' 'controls.json') -Raw -Encoding utf8 | ConvertFrom-Json).controls
    $defs = @{}
    foreach ($c in $catalog) { $defs[[string]$c.ControlId] = $c }
    $when = $AssessmentTime.ToUniversalTime().ToString('o', [cultureinfo]::InvariantCulture)
    $collectedAt = $AssessmentTime.AddMinutes(-20).ToUniversalTime().ToString('o', [cultureinfo]::InvariantCulture)

    # Skipped keys, from the same table the entry point records.
    $skipMap = @{
        SkipPurview = @('Purview'); SkipTeams = @('Teams'); SkipSharePoint = @('SharePoint')
        SkipIntune = @('Intune-EndpointSecurity', 'Intune-DeviceCompliance', 'Intune-AppProtection', 'DefenderEndpoint-Devices')
        SkipPowerPlatform = @('PowerPlatform', 'CopilotStudio'); SkipAzure = @('Azure-Monitoring'); SkipDNS = @('DNS-EmailRecords'); SkipSignInEvidence = @('AAD-SignInEvidence')
    }
    $skipped = @{}
    foreach ($s in $Skip) { foreach ($k in $skipMap[$s]) { $skipped[$k] = "-$s" } }

    # Findings: every review control, Satisfied unless overridden; a skipped or
    # omitted collector leaves its controls not assessed, as the evaluators do.
    $defaultStates = @{ 'AAD-6.2' = 'Gap'; 'SPO-1.1' = 'Partial'; 'PPL-4.1' = 'Gap'; 'PVW-2.6' = 'NotApplicable' }
    $findings = [System.Collections.Generic.List[object]]::new()
    foreach ($cid in $def.Controls) {
        if ($RunKind -eq 'Partial' -and $cid -in $OmitControlId) { continue }
        $d = $defs[$cid]
        $deps = @(([string]$d.CollectorDependency) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $state = if ($States.ContainsKey($cid)) { [string]$States[$cid] } elseif ($defaultStates.ContainsKey($cid)) { $defaultStates[$cid] } else { 'Satisfied' }
        $detail = "Fixture detail for $cid (adele.1@contoso.com)."
        $skipDep = @($deps | Where-Object { $skipped.ContainsKey($_) })
        $goneDep = @($deps | Where-Object { $_ -in $OmitRawDataKey -or $_ -in $FailedRawDataKey })
        if ($skipDep.Count) { $state = 'NotApplicable'; $detail = "$($skipDep[0]) data not collected; not assessed." }
        elseif ($goneDep.Count) { $state = 'NotApplicable'; $detail = "$($goneDep[0]) data not collected; not assessed." }
        elseif ($state -eq 'NotApplicable' -and $cid -eq 'PVW-2.6') { $detail = 'Not licensed (upgrade opportunity): original result Gap' }
        if ($Details.ContainsKey($cid)) { $detail = [string]$Details[$cid] }
        $findings.Add([ordered]@{
            ControlId = $cid; State = $state; Severity = [string]$d.Severity; Category = [string]$d.Category; Title = [string]$d.Title
            Detail = $detail; CurrentValue = 'fixture'; RequiredValue = 'fixture'; FrameworkIds = 'NIST:AC-1'
        })
    }

    $accounts = @(if ($UserScenario) { Get-TPAiReadinessFixtureScenarioAccounts } else { Get-TPAiReadinessFixtureAccounts -Count $AccountCount })
    # Guests are not in AAD-Users (the user read asks Graph for members only);
    # the inventory's GuestUsers lists them. The scenario adds three.
    $guests = @($accounts | Where-Object { $_.UserType -eq 'Guest' } | ForEach-Object { [ordered]@{ DisplayName = $_.DisplayName; UPN = $_.UserPrincipalName; IsStale = $null } })
    if ($UserScenario) { $guests = @(1..3 | ForEach-Object { [ordered]@{ DisplayName = "Guest Fabrikam$_"; UPN = "guest$($_)_fabrikam.com#EXT#@contoso.com"; IsStale = $null } }) }
    $members = @($accounts | Where-Object { $_.UserType -ne 'Guest' })
    $skus = @(
        [ordered]@{ SkuPartNumber = 'SPB'; SkuId = '00000000-0000-4000-8000-0000000005b0'; ServicePlans = @('EXCHANGE_S_STANDARD', 'AAD_PREMIUM', 'INTUNE_A', 'SHAREPOINTSTANDARD', 'MCOSTANDARD') }
        [ordered]@{ SkuPartNumber = 'Microsoft_365_Copilot'; SkuId = '00000000-0000-4000-8000-0000000c0b17'; ServicePlans = @('M365_COPILOT_APPS', 'M365_COPILOT_BUSINESS_CHAT', 'M365_COPILOT_TEAMS') }
    )
    if ($UserScenario) {
        $skus += [ordered]@{ SkuPartNumber = 'INTUNE_A'; SkuId = '00000000-0000-4000-8000-0000000001a7'; ServicePlans = @('INTUNE_A') }
        $skus += [ordered]@{ SkuPartNumber = 'FIXTURE_UNCATALOGUED'; SkuId = '00000000-0000-4000-8000-0000000f1c70'; ServicePlans = @('EXCHANGE_S_STANDARD') }
    }
    $enabledMembers = @($accounts | Where-Object { $_.AccountEnabled -and $_.UserType -eq 'Member' }).Count
    $copilotHolders = @($accounts | Where-Object { $_['AssignedSkuIds'] -contains '00000000-0000-4000-8000-0000000c0b17' }).Count

    # Secure Score as the collector stores it. Twenty-four control scores in
    # four categories, so a file that kept only the first 20 is visibly cut.
    $controlScores = for ($i = 1; $i -le 24; $i++) {
        $cat = @('Identity', 'Data', 'Device', 'Apps')[($i - 1) % 4]
        [ordered]@{ ControlName = "FixtureControl$i"; Score = [double]($i % 5); MaxScore = 0.0; ControlCategory = $cat; Description = "Fixture control score $i" }
    }
    $secure = switch ($SecureScore) {
        'Complete' { [ordered]@{ CurrentScore = 387.0; MaxScore = 697.0; Percentage = 55; CreatedDate = '2026-12-01T00:00:00Z'; AverageComparativeScores = @(); ActiveProfiles = @(0)
                                 ControlScores = @($controlScores); ControlScoresComplete = $true } }
        'Legacy'   { [ordered]@{ CurrentScore = 387.0; MaxScore = 697.0; Percentage = 55; CreatedDate = '2026-12-01T00:00:00Z'; AverageComparativeScores = @(); ActiveProfiles = @(0)
                                 ControlScores = @($controlScores | Select-Object -First 20) } }
        default    { $null }
    }
    $invSection = [ordered]@{ GuestUsers = 'Collected'; StaleMembers = 'Collected'; OAuthGrantedApps = 'Collected'; AppCredentials = 'Collected'; AppManagementPolicy = 'Collected'; SubscribedSkus = 'Collected'; SecureScoreStates = 'Collected' }
    if ($SecureScore -eq 'Complete') { $invSection['SecureScore'] = 'Collected' }

    $dataFor = @{
        'AAD-Inventory' = [ordered]@{ SectionStatus = $invSection; SubscribedSkus = @($skus); SecureScore = $secure; GuestUsers = @($guests); StaleMembers = @(); OAuthGrantedApps = @() }
        'AAD-Users'     = [ordered]@{ SectionStatus = [ordered]@{ Users = 'Collected'; MFARegistration = 'Collected' }; Users = @($members)
                                      MFARegistration = [ordered]@{ RegistrationDetails = @() } }
        'M365Copilot'   = [ordered]@{
            SectionStatus = [ordered]@{ Licensing = 'Collected'; Users = 'Collected' }
            LicensingMeasurements = [ordered]@{
                RecognizedSkuCount     = [ordered]@{ Value = 1; Completeness = 'Complete'; Source = 'SubscribedSkus' }
                PurchasedSeats         = [ordered]@{ Value = 5; Completeness = 'Complete'; Source = 'SubscribedSkus' }
                SkuConsumedUnits       = [ordered]@{ Value = $copilotHolders; Completeness = 'Complete'; Source = 'SubscribedSkus' }
                EnabledMembers         = [ordered]@{ Value = $enabledMembers; Completeness = 'Complete'; Source = 'Users' }
                AssignedUsers          = [ordered]@{ Value = $copilotHolders; Completeness = 'Complete'; Source = 'Users' }
                AssignedEnabledMembers = [ordered]@{ Value = $copilotHolders; Completeness = 'Complete'; Source = 'Users' }
            }
            UserEnumeration = [ordered]@{ StopReason = 'Complete'; PagesRead = 1; DistinctAccounts = $accounts.Count; DuplicateRows = 0; RowsWithoutId = 0; AccountEnabledUnknown = 0 }
            LicensedSkus = @([ordered]@{ SkuId = '00000000-0000-4000-8000-0000000c0b17'; SkuPartNumber = 'Microsoft_365_Copilot'; PrepaidUnits = 5; ConsumedUnits = $copilotHolders })
        }
        'CopilotStudio' = [ordered]@{
            SectionStatus = [ordered]@{ Environments = 'Collected' }
            Environments = @(
                [ordered]@{ Id = '00000000-0000-4000-8000-00000000e001'; DisplayName = 'Contoso (default)'; HasDataverse = $true; AgentsStatus = 'Collected'; AgentCount = 2; ManagedAgentCount = 1 }
                [ordered]@{ Id = '00000000-0000-4000-8000-00000000e002'; DisplayName = 'Contoso Sales'; HasDataverse = $true; AgentsStatus = $(if ($CopilotStudioTruncated) { 'Truncated' } else { 'Collected' }); AgentCount = 1; ManagedAgentCount = 0 }
            )
            Limits = [ordered]@{ MaxEnvironments = 50 }
        }
        # The SharePoint collector records no SectionStatus: Graph's tenant
        # settings, and the shell's (Get-SPOTenant) only when a shell session ran.
        'SharePoint'    = [ordered]@{
            TenantSettings    = [ordered]@{ SharingCapability = 'ExternalUserSharingOnly'; SharingDomainRestrictionMode = 'none'; IsResharingByExternalUsersEnabled = $false }
            TenantSettingsSPO = $(if ($SharePointShell -eq 'Connected') {
                [ordered]@{ RequireAnonymousLinksExpireInDays = 30; ExternalUserExpirationRequired = $true; ExternalUserExpireInDays = 60; DefaultSharingLinkType = 'Internal'
                            EnableAzureADB2BIntegration = $true; OneDriveSharingCapability = 'ExternalUserSharingOnly'; WhoCanShareAuthenticatedGuestAllowListCount = 1; DefaultLinkPermission = 'View' }
            } else { $null })
        }
    }

    $raw = [ordered]@{}
    $cov = [ordered]@{}
    foreach ($k in $def.RawDataKeys) {
        if ($k -in $OmitRawDataKey) { continue }
        if ($skipped.ContainsKey($k)) { $cov[$k] = [ordered]@{ Status = 'Skipped'; Note = "Skipped for this run with $($skipped[$k])." }; continue }
        $ok = $k -notin $FailedRawDataKey
        $data = if ($dataFor.ContainsKey($k)) { $dataFor[$k] } else { [ordered]@{ SectionStatus = [ordered]@{} } }
        $partly = $false
        if ($SectionStatus.ContainsKey($k)) {
            if (-not $data.Contains('SectionStatus')) { $data['SectionStatus'] = [ordered]@{} }
            foreach ($sec in @($SectionStatus[$k].Keys)) {
                $data.SectionStatus[[string]$sec] = [string]$SectionStatus[$k][$sec]
                if ([string]$SectionStatus[$k][$sec] -in @('Failed', 'Truncated')) { $partly = $true }
            }
        }
        $raw[$k] = [ordered]@{ CollectorId = $k; CollectedAt = $collectedAt; Success = $ok; Data = $data }
        $status = if (-not $ok) { 'Failed' } elseif ($partly) { 'Partial' } else { 'Collected' }
        $cov[$k] = [ordered]@{ Status = $status; Note = $(if ($ok) { 'Fixture read.' } else { 'Fixture read failed.' }) }
    }

    $meta = [ordered]@{
        TenantDomain   = 'contoso.com'
        TenantId       = '00000000-0000-4000-8000-0000000000c0'
        Operator       = 'operator@fabrikam-msp.example'
        AssessmentDate = $AssessmentTime.ToString('MMMM dd, yyyy', [cultureinfo]::InvariantCulture)
        AssessmentTime = $when
        ToolVersion    = '4.14.3'
        QuickScan      = ($RunKind -eq 'Quick')
    }
    if ($RunKind -eq 'Partial') {
        $selected = @($def.Controls | Where-Object { $_ -notin $OmitControlId })
        $meta['ControlSelection'] = [ordered]@{
            Include = @($selected); Exclude = @(); SelectedCount = $selected.Count; TotalControls = @($catalog).Count; Partial = $true
            SelectedControlIds = @($selected); EvaluatorFunctions = @(); RawDataKeys = @($def.RawDataKeys | Where-Object { $_ -notin $OmitRawDataKey }); Services = @('Graph', 'Purview', 'Teams', 'PowerPlatform'); Fallback = $false; DroppedFindings = @()
        }
    }
    # Connections as Invoke-TPAssessment.ps1 records them; SharePoint is the shell session.
    $conn = [ordered]@{
        Graph = $true; EXO = $true; IPPSSession = ('SkipPurview' -notin $Skip); Teams = ('SkipTeams' -notin $Skip)
        SharePoint = ($SharePointShell -ne 'NotConnected' -and 'SkipSharePoint' -notin $Skip)
        TenantDomain = 'contoso.com'; TenantId = '00000000-0000-4000-8000-0000000000c0'; AuthMode = 'Interactive'
    }
    $results = [ordered]@{ Metadata = $meta; Connections = $conn; Findings = $findings.ToArray(); Coverage = $cov; RawData = $raw; Exceptions = @() }
    if ($RunKind -eq 'IncidentResponse') {
        $results['DeepDives'] = @([ordered]@{ User = 'adele.1@contoso.com'; Window = 30 })
        $results['Findings'] = @([ordered]@{ ControlId = 'EMAIL-1.1'; State = 'Gap'; Severity = 'High'; Category = 'IR'; Title = 'Inbox rule'; Detail = 'Fixture'; CurrentValue = ''; RequiredValue = '' })
    }
    return $results
}

function Write-TPAiReadinessFixture {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Results,
        [Parameter(Mandatory)] [string] $Directory,
        [Parameter(Mandatory)] [string] $Name
    )
    $null = New-Item -ItemType Directory -Path $Directory -Force
    $path = Join-Path $Directory $Name
    ConvertTo-Json -InputObject $Results -Depth 32 | Set-Content -LiteralPath $path -Encoding utf8
    return $path
}

function Write-TPAiReadinessFixtureSet {
    <#
    .SYNOPSIS
        Writes the named results files the AI readiness review is tested
        against and returns name -> path: Full, SkipSharePoint, CoveringPartial,
        PartialMissingControl, PartialMissingKey, Quick, IncidentResponse,
        SecureScoreComplete, SecureScoreLegacy. Also MissingControlId and
        MissingRawDataKey: what the two refused partial runs lack.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Directory, [string] $RepoRoot = (Split-Path -Parent $PSScriptRoot))
    $missingControl = 'PVW-2.6'
    $missingKey = 'AAD-SignInEvidence'
    $set = [ordered]@{
        Full                  = (New-TPAiReadinessFixture -RepoRoot $RepoRoot)
        SkipSharePoint        = (New-TPAiReadinessFixture -RepoRoot $RepoRoot -Skip SkipSharePoint)
        CoveringPartial       = (New-TPAiReadinessFixture -RepoRoot $RepoRoot -RunKind Partial)
        PartialMissingControl = (New-TPAiReadinessFixture -RepoRoot $RepoRoot -RunKind Partial -OmitControlId $missingControl)
        PartialMissingKey     = (New-TPAiReadinessFixture -RepoRoot $RepoRoot -RunKind Partial -OmitRawDataKey $missingKey)
        Quick                 = (New-TPAiReadinessFixture -RepoRoot $RepoRoot -RunKind Quick)
        IncidentResponse      = (New-TPAiReadinessFixture -RepoRoot $RepoRoot -RunKind IncidentResponse)
        SecureScoreComplete   = (New-TPAiReadinessFixture -RepoRoot $RepoRoot -SecureScore Complete)
        SecureScoreLegacy     = (New-TPAiReadinessFixture -RepoRoot $RepoRoot -SecureScore Legacy)
    }
    $out = [ordered]@{}
    $n = 0
    foreach ($k in $set.Keys) {
        $n++
        $out[$k] = Write-TPAiReadinessFixture -Results $set[$k] -Directory $Directory -Name ('contoso-202612{0:D2}-143000-results.json' -f $n)
    }
    $out['MissingControlId'] = $missingControl
    $out['MissingRawDataKey'] = $missingKey
    return $out
}

# A readiness rules file for the #459 tests, written as the operator would write
# it. Variants: Valid (every block), MfaDropped (MFA not a condition, with a
# reason), Overdue (Conditions past its ReviewDate), Invalid (several errors),
# Blockers (a dropped candidate blocker). Placeholders only (contoso.com).
function Write-TPAiReadinessRulesFixture {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Directory,
        [Parameter(Mandatory)] [ValidateSet('Valid', 'MfaDropped', 'Overdue', 'Invalid', 'Blockers', 'Users')] [string] $Variant
    )
    $by = "DeclaredBy = 'Jordan Example, IT manager'; DeclaredOn = '2026-11-02'"
    $mfa = if ($Variant -eq 'MfaDropped') { "MfaEnforced = @{ Enabled = `$false; Reason = 'Hardware tokens are issued at sign-in kiosks.' }" } else { 'MfaEnforced = $true' }
    $review = if ($Variant -eq 'Overdue') { "ReviewDate = '2026-12-01'" } else { "ReviewDate = '2027-05-02'" }
    $body = switch ($Variant) {
        'Invalid' {
@'
@{ FormatVersion = 1; Unknown = 1
   Conditions = @{ DeclaredOn = '2026-11-02'; MfaEnforced = $false }
   Exclusions = @{ DeclaredBy = 'x'; DeclaredOn = '2026-11-02'; Accounts = @(@{ UPN = '*@contoso.com'; Kind = 'Shared'; Reason = 'r' }) } }
'@
        }
        'Users' {
            # The per-user scenario's rules: MFA dropped with a reason and no
            # app-activity condition, so the license decides; two groups share
            # a department (the first by priority wins), one group is an Entra
            # group (not read in this version) and one exclusion is not found.
@"
@{ FormatVersion = 1
   Conditions = @{ $by; $review; MfaEnforced = @{ Enabled = `$false; Reason = 'Hardware tokens are issued at sign-in kiosks.' }; DeviceCompliant = `$false }
   Exclusions = @{ $by; Accounts = @(
       @{ UPN = 'FrontDesk@contoso.com'; Kind = 'Shared'; Reason = 'Shared front-desk mailbox.' }
       @{ UPN = 'former.contractor@contoso.com'; Kind = 'Service'; Reason = 'Contract ended; account to be removed.' }) }
   RolloutGroups = @{ $by; Groups = @(
       @{ Name = 'Finance pilot'; Priority = 1; Department = 'Finance' }
       @{ Name = 'Everyone in finance'; Priority = 2; Department = 'Finance' }
       @{ Name = 'Sales'; Priority = 3; Department = 'Sales' }
       @{ Name = 'Board'; Priority = 4; EntraGroupId = '00000000-0000-0000-0000-0000000000b0' }) } }
"@
        }
        'Blockers' {
@"
@{ FormatVersion = 1
   CandidateBlockers = @{ $by; Entries = @(@{ Id = 'SPO-1.1'; Decision = 'Dropped'; Reason = 'External sharing is reviewed per site by the records team.'; $by }) } }
"@
        }
        default {
@"
@{ FormatVersion = 1
   Conditions = @{ $by; $review; $mfa; DeviceCompliant = `$false; AppActivity = @{ Apps = @('Teams', 'Outlook'); PeriodDays = 30 } }
   Exclusions = @{ $by; Accounts = @(@{ UPN = 'frontdesk@contoso.com'; Kind = 'Shared'; Reason = 'Shared front-desk mailbox.' }) }
   OrganizationalDecisions = @{ $by
       'approved-tools' = @{ Status = 'Decided'; Owner = 'IT manager'; Summary = 'Copilot Chat only, through work accounts.' } } }
"@
        }
    }
    $null = New-Item -ItemType Directory -Path $Directory -Force
    $path = Join-Path $Directory ("rules-$($Variant.ToLowerInvariant()).psd1")
    Set-Content -LiteralPath $path -Value $body -Encoding utf8
    return $path
}
