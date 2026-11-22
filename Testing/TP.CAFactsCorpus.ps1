#Requires -Version 7.0
#
# TP.CAFactsCorpus.ps1
#
# Purpose: A fixed corpus of Conditional Access scenarios and the driver that
#   runs every Conditional Access-dependent evaluator and the CA checklist on
#   it (dot-sourced by TP.CAFactsRegression.Tests.ps1; not a suite). The
#   snapshot Testing/fixtures/ca-facts-snapshot.json was captured from the
#   code before the policy-fact readers moved to Lib/Get-TPCAPolicyFacts.ps1,
#   so a difference is a moved verdict, never noise. Policies carry the shape
#   Invoke-TPCollectAADCAPolicies stores; every id is fixed so a run is
#   deterministic.
# Data keys set: AAD-CAPolicies, AAD-AuthPolicies (module state, inside the
#   driver only). Graph scopes / cmdlets used: none.

function New-TPCAFactsPolicy {
    [CmdletBinding()]
    param([string] $Name, [string] $State = 'enabled', [hashtable] $Over = @{})
    $p = [ordered]@{
        Id = "pol-$Name"; DisplayName = $Name; State = $State
        Conditions = [ordered]@{
            ClientAppTypes = @('all'); SignInRiskLevels = @(); UserRiskLevels = @(); ServicePrincipalRiskLevels = @(); AuthFlows = @(); Platforms = @(); ExcludePlatforms = @()
            Locations = [ordered]@{ Include = @(); Exclude = @() }
            Users = [ordered]@{ IncludeUsers = @('All'); ExcludeUsers = @('99999999-9999-9999-9999-999999999999'); IncludeGroups = @(); ExcludeGroups = @(); IncludeRoles = @(); ExcludeRoles = @(); IncludeGuestsOrExternalUsers = $null; ExcludeGuestsOrExternalUsers = $null }
            Applications = [ordered]@{ Include = @('All'); Exclude = @(); UserActions = @(); AuthenticationContext = @(); ApplicationFilterPresent = $false }
            Devices = [ordered]@{ FilterMode = ''; FilterRule = '' }
            ClientApplications = [ordered]@{ IncludeServicePrincipals = @(); ExcludeServicePrincipals = @() }
            AgentIdRiskLevels = @()
        }
        GrantControls = [ordered]@{ Operator = 'OR'; BuiltInControls = @('mfa'); CustomControls = @(); TermsOfUse = @(); AuthStrengthId = ''; AuthStrengthRequirementsSatisfied = '' }
        SessionControls = [ordered]@{ SignInFrequency = $null; PersistentBrowser = $null; ApplicationEnforcedRestrictions = $null }
    }
    foreach ($k in @($Over.Keys | Sort-Object)) {
        $parts = $k -split '\.'
        $node = $p
        for ($i = 0; $i -lt $parts.Count - 1; $i++) { $node = $node[$parts[$i]] }
        $node[$parts[-1]] = $Over[$k]
    }
    $p
}

function Get-TPCAFactsScenarios {
    [CmdletBinding()]
    param()
    $admin = @('62e90394-69f5-4237-9190-012177145e10', '194ae4cb-b126-40b2-bd5b-6091b380977d', 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c', '29232cdf-9323-42fd-ade2-1d097af3e4de',
        'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9', '729827e3-9c14-49f7-bb1b-9608f156bbb8', 'b0f54661-2d74-4c50-afa3-1ec803f12efe', 'fe930be7-5e62-47db-91af-98c3a49a38b1',
        'c4e39bd9-1100-46d3-8c65-fb160da0071f', '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3', '158c047a-c907-4556-b7ef-446551a6b5f7', '966707d0-3269-4727-9be2-8c3a10f19b9d',
        '7be44c8a-adaf-4e2a-84d6-ab2649e08a13', 'e8611ab8-c189-46e8-94e1-60213ab1f814')
    $grants = [ordered]@{
        mfa          = @{ 'GrantControls.BuiltInControls' = @('mfa') }
        block        = @{ 'GrantControls.BuiltInControls' = @('block') }
        compliant    = @{ 'GrantControls.BuiltInControls' = @('compliantDevice') }
        mfaOrDevice  = @{ 'GrantControls.BuiltInControls' = @('mfa', 'compliantDevice'); 'GrantControls.Operator' = 'OR' }
        mfaAndDevice = @{ 'GrantControls.BuiltInControls' = @('mfa', 'compliantDevice'); 'GrantControls.Operator' = 'AND' }
        deviceOrHybrid = @{ 'GrantControls.BuiltInControls' = @('compliantDevice', 'domainJoinedDevice'); 'GrantControls.Operator' = 'OR' }
        strengthMfa  = @{ 'GrantControls.BuiltInControls' = @(); 'GrantControls.AuthStrengthId' = '00000000-0000-0000-0000-000000000002'; 'GrantControls.AuthStrengthRequirementsSatisfied' = 'mfa' }
        strengthPhish = @{ 'GrantControls.BuiltInControls' = @(); 'GrantControls.AuthStrengthId' = '00000000-0000-0000-0000-000000000004'; 'GrantControls.AuthStrengthRequirementsSatisfied' = 'mfa' }
        strengthIdOnly = @{ 'GrantControls.BuiltInControls' = @(); 'GrantControls.AuthStrengthId' = '00000000-0000-0000-0000-000000000004' }
        mfaOrCustom  = @{ 'GrantControls.BuiltInControls' = @('mfa'); 'GrantControls.CustomControls' = @('Duo') }
        pwdChange    = @{ 'GrantControls.BuiltInControls' = @('mfa', 'passwordChange'); 'GrantControls.Operator' = 'AND' }
        riskRemed    = @{ 'GrantControls.BuiltInControls' = @('riskRemediation') }
        tou          = @{ 'GrantControls.BuiltInControls' = @(); 'GrantControls.TermsOfUse' = @('tou-1') }
        appProt      = @{ 'GrantControls.BuiltInControls' = @('compliantApplication') }
        none         = @{ 'GrantControls.BuiltInControls' = @() }
    }
    $users = [ordered]@{
        all        = @{}
        allNoExc   = @{ 'Conditions.Users.ExcludeUsers' = @() }
        allExcGrp  = @{ 'Conditions.Users.ExcludeGroups' = @('grp-excluded') }
        admins     = @{ 'Conditions.Users.IncludeUsers' = @(); 'Conditions.Users.IncludeRoles' = $admin }
        oneRole    = @{ 'Conditions.Users.IncludeUsers' = @(); 'Conditions.Users.IncludeRoles' = @('62e90394-69f5-4237-9190-012177145e10') }
        allExcRole = @{ 'Conditions.Users.ExcludeRoles' = @('62e90394-69f5-4237-9190-012177145e10') }
        group      = @{ 'Conditions.Users.IncludeUsers' = @(); 'Conditions.Users.IncludeGroups' = @('grp-1') }
        guests     = @{ 'Conditions.Users.IncludeUsers' = @('GuestsOrExternalUsers') }
        noneUsers  = @{ 'Conditions.Users.IncludeUsers' = @('None') }
    }
    $apps = [ordered]@{
        all      = @{}
        o365     = @{ 'Conditions.Applications.Include' = @('Office365') }
        exo      = @{ 'Conditions.Applications.Include' = @('00000002-0000-0ff1-ce00-000000000000') }
        azure    = @{ 'Conditions.Applications.Include' = @('797f4846-ba00-4fd7-ba43-dac1f8f63013') }
        portals  = @{ 'Conditions.Applications.Include' = @('MicrosoftAdminPortals') }
        allExc   = @{ 'Conditions.Applications.Exclude' = @('00000003-0000-0ff1-ce00-000000000000') }
        register = @{ 'Conditions.Applications.Include' = @(); 'Conditions.Applications.UserActions' = @('urn:user:registersecurityinfo'); 'Conditions.Locations.Include' = @('All'); 'Conditions.Locations.Exclude' = @('AllTrusted') }
        devReg   = @{ 'Conditions.Applications.Include' = @(); 'Conditions.Applications.UserActions' = @('urn:user:registerdevice') }
    }
    $other = [ordered]@{
        legacy      = @{ 'Conditions.ClientAppTypes' = @('exchangeActiveSync', 'other'); 'GrantControls.BuiltInControls' = @('block') }
        legacyOther = @{ 'Conditions.ClientAppTypes' = @('other'); 'GrantControls.BuiltInControls' = @('block') }
        easOnly     = @{ 'Conditions.ClientAppTypes' = @('exchangeActiveSync'); 'GrantControls.BuiltInControls' = @('block'); 'Conditions.Applications.Include' = @('00000002-0000-0ff1-ce00-000000000000') }
        fourApps    = @{ 'Conditions.ClientAppTypes' = @('browser', 'mobileAppsAndDesktopClients', 'exchangeActiveSync', 'other') }
        browserOnly = @{ 'Conditions.ClientAppTypes' = @('browser') }
        userRiskHi  = @{ 'Conditions.UserRiskLevels' = @('high'); 'GrantControls.BuiltInControls' = @('mfa', 'passwordChange'); 'GrantControls.Operator' = 'AND' }
        userRiskHiSif = @{ 'Conditions.UserRiskLevels' = @('high'); 'GrantControls.BuiltInControls' = @('mfa', 'passwordChange'); 'GrantControls.Operator' = 'AND'; 'SessionControls.SignInFrequency' = @{ IsEnabled = $true; FrequencyInterval = 'everyTime'; Type = $null; Value = $null } }
        userRiskHiSif4 = @{ 'Conditions.UserRiskLevels' = @('high'); 'Conditions.ClientAppTypes' = @('browser', 'mobileAppsAndDesktopClients', 'exchangeActiveSync', 'other'); 'GrantControls.BuiltInControls' = @('mfa', 'passwordChange'); 'GrantControls.Operator' = 'AND'; 'SessionControls.SignInFrequency' = @{ IsEnabled = $true; FrequencyInterval = 'everyTime' } }
        userRiskMed = @{ 'Conditions.UserRiskLevels' = @('high', 'medium'); 'GrantControls.BuiltInControls' = @('block') }
        signInRisk  = @{ 'Conditions.SignInRiskLevels' = @('high', 'medium'); 'GrantControls.BuiltInControls' = @('mfa') }
        signInRiskSif = @{ 'Conditions.SignInRiskLevels' = @('high', 'medium'); 'Conditions.ClientAppTypes' = @('browser', 'mobileAppsAndDesktopClients', 'exchangeActiveSync', 'other'); 'GrantControls.BuiltInControls' = @('mfa'); 'SessionControls.SignInFrequency' = @{ IsEnabled = $true; FrequencyInterval = 'everyTime' } }
        signInRiskHiBlock = @{ 'Conditions.SignInRiskLevels' = @('high'); 'GrantControls.BuiltInControls' = @('block') }
        combinedRisk = @{ 'Conditions.SignInRiskLevels' = @('high'); 'Conditions.UserRiskLevels' = @('high'); 'GrantControls.BuiltInControls' = @('mfa') }
        sif4h       = @{ 'SessionControls.SignInFrequency' = @{ IsEnabled = $true; FrequencyInterval = 'timeBased'; Value = 4; Type = 'hours' } }
        sif24h      = @{ 'SessionControls.SignInFrequency' = @{ IsEnabled = $true; FrequencyInterval = 'timeBased'; Value = 24; Type = 'hours' } }
        sifTypeOnly = @{ 'SessionControls.SignInFrequency' = @{ IsEnabled = $true; Value = 1; Type = 'hours' } }
        sifBare     = @{ 'SessionControls.SignInFrequency' = @{ IsEnabled = $true } }
        persistNever = @{ 'SessionControls.PersistentBrowser' = @{ IsEnabled = $true; Mode = 'never' } }
        tokenProt   = @{ 'SessionControls.SecureSignInSession' = $true; 'Conditions.Platforms' = @('windows'); 'Conditions.ClientAppTypes' = @('mobileAppsAndDesktopClients'); 'Conditions.Applications.Include' = @('00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000', 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe') }
        devFilter   = @{ 'Conditions.Devices.FilterMode' = 'include'; 'Conditions.Devices.FilterRule' = 'device.extensionAttribute1 -eq "PAW"'; 'GrantControls.BuiltInControls' = @('block') }
        platforms   = @{ 'Conditions.Platforms' = @('android', 'iOS'); 'GrantControls.BuiltInControls' = @('compliantApplication') }
        unknownPlat = @{ 'Conditions.Platforms' = @('all'); 'Conditions.ExcludePlatforms' = @('android', 'iOS', 'windows', 'macOS', 'linux'); 'GrantControls.BuiltInControls' = @('block') }
        location    = @{ 'Conditions.Locations.Include' = @('All'); 'Conditions.Locations.Exclude' = @('AllTrusted'); 'GrantControls.BuiltInControls' = @('block') }
        authFlow    = @{ 'Conditions.AuthFlows' = @('deviceCodeFlow'); 'GrantControls.BuiltInControls' = @('block') }
        spRisk      = @{ 'Conditions.Users.IncludeUsers' = @('None'); 'Conditions.ClientApplications.IncludeServicePrincipals' = @('sp-1'); 'Conditions.ServicePrincipalRiskLevels' = @('high'); 'GrantControls.BuiltInControls' = @('block') }
        appEnforced = @{ 'SessionControls.ApplicationEnforcedRestrictions' = @{ IsEnabled = $true }; 'Conditions.Applications.Include' = @('Office365'); 'GrantControls.BuiltInControls' = @() }
        noSession   = @{ 'SessionControls' = [ordered]@{} }
        nullGrant   = @{ 'GrantControls' = $null }
    }

    # Later parts override earlier ones (hashtable + throws on a repeated key).
    $m = { $h = @{}; foreach ($part in $args) { foreach ($k in $part.Keys) { $h[$k] = $part[$k] } }; $h }
    $s = [System.Collections.Generic.List[object]]::new()
    $add = { param([string] $Id, [object[]] $Policies, [string] $Sd = 'off') $s.Add([ordered]@{ Id = $Id; Policies = @($Policies); SecurityDefaults = $Sd }) }

    & $add 'empty' @()
    & $add 'empty-sd-on' @() 'on'
    & $add 'mfa-all-sd-on' @((New-TPCAFactsPolicy -Name 'mfa-all' -State 'disabled')) 'on'
    & $add 'mfa-all-sd-unknown' @((New-TPCAFactsPolicy -Name 'mfa-all')) 'unknown'
    foreach ($st in @('enabled', 'enabledForReportingButNotEnforced', 'disabled')) {
        foreach ($g in $grants.Keys) { foreach ($u in $users.Keys) {
            $over = & $m $grants[$g] $users[$u]
            & $add "g-$g.u-$u.$st" @((New-TPCAFactsPolicy -Name "g-$g.u-$u" -State $st -Over $over))
        } }
        foreach ($a in $apps.Keys) { foreach ($g in @('mfa', 'block', 'strengthPhish')) {
            $over = & $m $grants[$g] $apps[$a]
            & $add "a-$a.g-$g.$st" @((New-TPCAFactsPolicy -Name "a-$a.g-$g" -State $st -Over $over))
        } }
        foreach ($o in $other.Keys) { foreach ($u in @('all', 'admins', 'guests')) {
            $over = & $m $users[$u] $other[$o]
            & $add "o-$o.u-$u.$st" @((New-TPCAFactsPolicy -Name "o-$o.u-$u" -State $st -Over $over))
        } }
    }
    # Multi-policy tenants: the combinations a single-policy scenario cannot show.
    $p = { param([string] $n, [hashtable] $o, [string] $st = 'enabled') New-TPCAFactsPolicy -Name $n -State $st -Over $o }
    & $add 'multi-risk-pair' @((& $p 'ur' $other.userRiskHiSif4), (& $p 'sr' $other.signInRiskSif))
    & $add 'multi-risk-pair-report' @((& $p 'ur' $other.userRiskHiSif4 'enabledForReportingButNotEnforced'), (& $p 'sr' $other.signInRiskSif))
    & $add 'multi-mfa-and-legacy' @((& $p 'mfa' @{}), (& $p 'legacy' $other.legacy), (& $p 'eas' $other.easOnly))
    & $add 'multi-admin-split' @((& $p 'admins-mfa' (& $m $users.admins)), (& $p 'all-device' (& $m $grants.compliant)))
    & $add 'multi-device-paw' @((& $p 'device' (& $m $grants.compliant)), (& $p 'paw' (& $m $users.oneRole $other.devFilter)))
    & $add 'multi-phish-admins' @((& $p 'phish' (& $m $grants.strengthPhish $users.admins)), (& $p 'mfa-all' @{}))
    & $add 'multi-sif-populations' @((& $p 'admins-4h' (& $m $users.admins $other.sif4h)), (& $p 'guests-24h' (& $m $users.guests $other.sif24h)), (& $p 'persist' $other.persistNever))
    & $add 'multi-everything' @((& $p 'mfa' @{}), (& $p 'legacy' $other.legacy), (& $p 'ur' $other.userRiskHiSif4), (& $p 'sr' $other.signInRiskSif),
        (& $p 'admins' (& $m $users.admins $grants.strengthPhish)), (& $p 'device' (& $m $grants.compliant)), (& $p 'reg' (& $m $apps.register)),
        (& $p 'devreg' (& $m $apps.devReg)), (& $p 'flow' $other.authFlow), (& $p 'tok' $other.tokenProt), (& $p 'tou' (& $m $grants.tou)),
        (& $p 'sp' $other.spRisk), (& $p 'azure' (& $m $apps.azure)), (& $p 'plat' $other.unknownPlat), (& $p 'appprot' $other.platforms))
    return , $s.ToArray()
}

function Invoke-TPCAFactsCorpus {
    <#
    .SYNOPSIS
        Runs the corpus and returns { Findings = 'scenario|ControlId|State|Detail' lines;
        Checklist = 'scenario|RowId|Status' lines } in a stable order.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $RepoRoot)
    $controls = @((Get-Content -LiteralPath (Join-Path $RepoRoot 'Config/controls.json') -Raw | ConvertFrom-Json -AsHashtable).controls)
    $scenarios = Get-TPCAFactsScenarios
    & (Get-Module TenantPosture) {
        param($Controls, $Scenarios)
        # Every control whose evaluator reads Conditional Access policies or a policy fact.
        $pattern = 'AAD-CAPolicies|Get-TPCA|Test-TPCA|Get-TPLegacyAuthBlockState|Get-TPEffective'
        $byFn = [ordered]@{}
        foreach ($c in $Controls) {
            $fn = [string]$c.EvaluatorFunction
            $cmd = Get-Command -Name $fn -ErrorAction SilentlyContinue
            if (-not $cmd -or $cmd.Definition -notmatch $pattern) { continue }
            if (-not $byFn.Contains($fn)) { $byFn[$fn] = [System.Collections.Generic.List[string]]::new() }
            $byFn[$fn].Add([string]$c.ControlId)
        }
        $wanted = @($byFn.Values | ForEach-Object { $_ })
        $findings = [System.Collections.Generic.List[string]]::new()
        $rows = [System.Collections.Generic.List[string]]::new()
        foreach ($sc in $Scenarios) {
            Clear-TPState
            $ca = [ordered]@{ CollectorId = 'AAD-CAPolicies'; CollectedAt = '2026-11-22T00:00:00Z'; Success = $true
                Data = [ordered]@{ Policies = @($sc.Policies); NamedLocations = @([ordered]@{ Id = 'loc-1'; DisplayName = 'Office'; IsTrusted = $true })
                    SectionStatus = [ordered]@{ ReferencedObjects = 'Collected'; PolicyCompleteness = 'Collected'; TokenProtection = 'Collected' }; ReferencedObjects = @{ Objects = @() } } }
            Set-TPRawData -Key 'AAD-CAPolicies' -Data $ca
            if ($sc.SecurityDefaults -ne 'unknown') {
                Set-TPRawData -Key 'AAD-AuthPolicies' -Data ([ordered]@{ CollectorId = 'AAD-AuthPolicies'; CollectedAt = '2026-11-22T00:00:00Z'; Success = $true
                    Data = [ordered]@{ SecurityDefaults = [ordered]@{ IsEnabled = ($sc.SecurityDefaults -eq 'on') } } })
            }
            foreach ($fn in $byFn.Keys) {
                try { & $fn *> $null } catch { $findings.Add("$($sc.Id)|$fn|THREW|$($_.Exception.Message)") }
            }
            foreach ($f in @(Get-TPFindings | Where-Object { $_.ControlId -in $wanted })) {
                $findings.Add(('{0}|{1}|{2}|{3}' -f $sc.Id, $f.ControlId, $f.State, ([string]$f.Detail -replace '\r?\n', ' ')))
            }
            $raw = @{ 'AAD-CAPolicies' = $ca }
            if ($sc.SecurityDefaults -ne 'unknown') { $raw['AAD-AuthPolicies'] = Get-TPRawData -Key 'AAD-AuthPolicies' }
            $view = Get-TPCAChecklist -RawData $raw -EmergencyAccessRecord @{ EmergencyAccess = @{ 'user:99999999-9999-9999-9999-999999999999' = 1 } }
            foreach ($r in @($view.Rows)) { $rows.Add(('{0}|{1}|{2}' -f $sc.Id, $r.Id, $r.Status)) }
        }
        Clear-TPState
        [ordered]@{ Findings = @($findings); Checklist = @($rows) }
    } $controls $scenarios
}

function ConvertTo-TPCAFactsDigest {
    <#
    .SYNOPSIS
        Folds a corpus result into one digest per scenario (the full lines run to
        5 MB): { scenarioId = { Findings = sha256-16; Checklist = sha256-16 } }.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Result)
    $hash = { param([string[]] $Lines)
        $bytes = [System.Text.Encoding]::UTF8.GetBytes(($Lines -join "`n"))
        ([System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes))).Substring(0, 16).ToLowerInvariant()
    }
    $group = { param([string[]] $Lines)
        $g = [ordered]@{}
        foreach ($l in $Lines) {
            $id = ($l -split '\|', 2)[0]
            if (-not $g.Contains($id)) { $g[$id] = [System.Collections.Generic.List[string]]::new() }
            $g[$id].Add($l)
        }
        $g
    }
    $f = & $group @($Result.Findings); $c = & $group @($Result.Checklist)
    $out = [ordered]@{}
    foreach ($id in @(@($f.Keys) + @($c.Keys) | Select-Object -Unique | Sort-Object)) {
        $out[$id] = [ordered]@{
            Findings  = & $hash @($(if ($f.Contains($id)) { $f[$id] } else { @() }))
            Checklist = & $hash @($(if ($c.Contains($id)) { $c[$id] } else { @() }))
        }
    }
    $out
}
