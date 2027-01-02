#Requires -Version 7.6
#
# TP.PowerPlatformApi.Tests.ps1
# TenantPosture
#
# Power Platform (PPL-*) never collected. Microsoft documents
# Microsoft.PowerApps.Administration.PowerShell as .NET Framework / Windows
# PowerShell 5.x only, so it cannot load in this PowerShell 7 tool; the
# fallback called Get-MgGraphAccessToken, which is not a Microsoft Graph
# PowerShell cmdlet; and running the module in a powershell.exe child is
# blocked by an ASR rule on the workstations this runs on. The collector now
# signs in to the Power Platform admin API in-process (MSAL, system browser,
# the same flow Connect-MgGraph uses) and calls its REST endpoints.
#
# The interactive sign-in itself can only run on a real workstation. These
# tests pin everything around it: section mapping, every failure reason, the
# tenant pin, that nothing spawns a process, and the evaluator fixes that
# collecting tenant settings exposed (PPL-2.2 / PPL-2.3 read absent settings
# through a $false default and scored Partial on every tenant).

Describe 'Power Platform admin API collector' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:Src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Collectors/PowerPlatform/Invoke-TPCollectPowerPlatform.ps1') -Raw
        $script:RealToken = & $script:Mod { ${function:Get-TPPowerPlatformToken} }
        $script:RealApi   = & $script:Mod { ${function:Invoke-TPPowerPlatformApi} }

        # Stand-ins in MODULE scope, where the collector resolves them.
        & $script:Mod {
            Set-Item -Path 'function:script:Get-MgContext' -Value {
                if ($script:T_NoGraph) { return $null }
                [pscustomobject]@{ TenantId = 'abcdef01-2345-4678-9abc-def012345678'; Account = 'op@contoso.com'; AuthType = $script:T_AuthType }
            }
            Set-Item -Path 'function:script:Get-TPPowerPlatformToken' -Value {
                param([string] $TenantId, [string] $LoginHint)
                $script:T_TokenTenant = $TenantId
                if ($script:T_TokenFails) { throw 'AADSTS50076: MFA required' }
                'fake-token'
            }
            Set-Item -Path 'function:script:Invoke-TPPowerPlatformApi' -Value {
                param([string] $Uri, [string] $Token, [string] $Method = 'GET', [switch] $Paged)
                $script:T_Calls += "$Method $Uri"
                foreach ($k in $script:T_Fail) { if ($Uri -match $k) { throw "403 Forbidden ($k)" } }
                if ($Paged) {
                    # A paged list as the real helper returns it: the rows, and whether
                    # it stopped at the page cap with a next page left.
                    $rows = @()
                    if ($Uri -match '/environments') { $rows = @($script:T_Envs) }
                    elseif ($Uri -match '/v2/policies') { $rows = @($script:T_Dlp) }
                    return [pscustomobject]@{ Rows = $rows; Truncated = [bool]($script:T_Capped -and $Uri -match $script:T_Capped); Pages = 1 }
                }
                if ($Uri -match 'tenantIsolationPolicy') { if ($script:T_Iso) { return ($script:T_Iso | ConvertFrom-Json) }; return ('{"properties":{"isDisabled":false,"allowedTenants":[{"tenantId":"x"}]}}' | ConvertFrom-Json) }
                if ($Uri -match 'listtenantsettings')    { return $script:T_Settings }
            }
        }

        function script:Invoke-Collector {
            param([hashtable] $Scenario = @{})
            & $script:Mod { param($s)
                Clear-TPState
                $script:T_NoGraph     = [bool]$s['NoGraph']
                $script:T_AuthType    = if ($s['AuthType']) { $s['AuthType'] } else { 'Delegated' }
                $script:T_TokenFails  = [bool]$s['TokenFails']
                $script:T_Fail        = @($s['Fail'] | Where-Object { $_ })
                $script:T_Capped      = $s['Capped']
                $script:T_Calls       = @()
                $script:T_TokenTenant = $null
                $script:T_Iso         = $s['Iso']
                $script:T_Envs = if ($s.ContainsKey('Envs')) { $s['Envs'] } else {
                    @('{"name":"Default-375e","location":"unitedstates","properties":{"displayName":"Contoso (default)","environmentSku":"Default","states":{"management":{"id":"Ready"}}}}' | ConvertFrom-Json) }
                $script:T_Dlp = if ($s.ContainsKey('Dlp')) { $s['Dlp'] } else {
                    @('{"name":"p1","displayName":"Tenant DLP","environmentType":"AllEnvironments","connectorGroups":[{"classification":"Confidential","connectors":[{"id":"shared_office365"}]},{"classification":"Blocked","connectors":[{"id":"shared_twitter"}]}]}' | ConvertFrom-Json) }
                $script:T_Settings = if ($s.ContainsKey('Settings')) { $s['Settings'] } else {
                    ('{"disableEnvironmentCreationByNonAdminUsers":true,"disableTrialEnvironmentCreationByNonAdminUsers":false,"disablePortalsCreationByNonAdminUsers":true,"powerPlatform":{"powerApps":{"enableGuestsToMake":false}}}' | ConvertFrom-Json) }
            } $Scenario
            Invoke-TPCollectPowerPlatform
        }
        function script:Get-Calls { & $script:Mod { $script:T_Calls } }
        function script:Get-Verdict([string]$Fn, [string]$Cid) {
            & $Fn | Out-Null
            @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0]
        }
    }

    AfterAll {
        & $script:Mod { param($t, $a)
            Remove-Item -Path 'function:script:Get-MgContext' -ErrorAction SilentlyContinue
            Set-Item -Path 'function:script:Get-TPPowerPlatformToken' -Value $t
            Set-Item -Path 'function:script:Invoke-TPPowerPlatformApi' -Value $a
        } $script:RealToken $script:RealApi
    }

    # Learn, "Data loss prevention policies": a tenant policy can add or exclude environments and an
    # environment policy covers one. Learn, "Cross-tenant inbound and outbound restrictions": the "*"
    # pattern allows all tenants in a direction while isolation is on.
    Context 'DLP scope and the allow-all tenant rule (real collector)' {
        BeforeAll {
            # A v2 policies API row as the admin module returns it: environments are { id, name, type }
            # (not on Learn), defaultConnectorsClassification the group an unlisted connector falls into.
            # -Envs omitted leaves the environments field out; -Default omitted leaves the default group out.
            function script:Pol([string] $Type, [string] $Groups = '[{"classification":"Confidential","connectors":[{"id":"shared_office365"}]}]', [string[]] $Envs, [string] $Default, [string] $Name) {
                $t = if ($Type) { ",`"environmentType`":`"$Type`"" } else { '' }
                $e = if ($PSBoundParameters.ContainsKey('Envs')) {
                    ',"environments":[' + ((@($Envs) | ForEach-Object { "{`"id`":`"/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments/$_`",`"name`":`"$_`",`"type`":`"Microsoft.BusinessAppPlatform/scopes/environments`"}" }) -join ',') + ']'
                } else { '' }
                $d = if ($Default) { ",`"defaultConnectorsClassification`":`"$Default`"" } else { '' }
                $n = if ($Name) { $Name } else { "DLP $Type" }
                ("{`"name`":`"p-$Type`",`"displayName`":`"$n`"$t$e$d,`"connectorGroups`":$Groups}" | ConvertFrom-Json)
            }
            # The default environment, a production and a sandbox environment, as the BAP admin API returns them.
            $script:ThreeEnvs = @(
                ('{"name":"Default-375e","location":"unitedstates","properties":{"displayName":"Contoso (default)","environmentSku":"Default","isDefault":true,"states":{"management":{"id":"Ready"}}}}' | ConvertFrom-Json),
                ('{"name":"prod-1","location":"unitedstates","properties":{"displayName":"Production","environmentSku":"Production","isDefault":false}}' | ConvertFrom-Json),
                ('{"name":"sbx-1","location":"unitedstates","properties":{"displayName":"Sandbox","environmentSku":"Sandbox","isDefault":false}}' | ConvertFrom-Json)
            )
        }
        It 'a DLP policy for all environments passes PPL-1.2 and PPL-2.1' {
            Invoke-Collector @{ Dlp = @(Pol 'AllEnvironments') } | Out-Null
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2').State | Should -Be 'Satisfied'
            (Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1').State | Should -Be 'Satisfied'
        }
        It 'the collector keeps each policy''s environments and default group (were: dropped)' {
            $id = ('{"name":"p-id","displayName":"By id","environmentType":"OnlyEnvironments","environments":[{"id":"/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments/prod-1"}],"connectorGroups":[]}' | ConvertFrom-Json)
            $r = Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @((Pol 'OnlyEnvironments' -Envs 'sbx-1' -Default 'Blocked'), $id, (Pol 'ExceptEnvironments' -Envs @()), (Pol 'OnlyEnvironments')) }
            @($r.Data.DLPPolicies[0].Environments) | Should -Be @('sbx-1')
            $r.Data.DLPPolicies[0].DefaultConnectorsClassification | Should -Be 'Blocked'
            @($r.Data.DLPPolicies[1].Environments) | Should -Be @('prod-1') -Because 'an element without name falls back to the last segment of its id'
            $r.Data.DLPPolicies[1].DefaultConnectorsClassification | Should -Be '' -Because 'not returned is empty, never a guessed group'
            $r.Data.DLPPolicies[2].Contains('Environments') | Should -BeTrue
            $null -eq $r.Data.DLPPolicies[2].Environments | Should -BeFalse -Because 'an empty list is read'
            @($r.Data.DLPPolicies[2].Environments).Count | Should -Be 0
            $null -eq $r.Data.DLPPolicies[3].Environments | Should -BeTrue -Because 'an absent list is not read, never "lists none"'
            $r.Data.Environments[0].IsDefault | Should -BeTrue
            $r.Data.Environments[1].IsDefault | Should -BeFalse
        }
        It 'scoped policies that leave the default environment out are a Gap naming it (was: Partial, "can include the default")' {
            foreach ($p in @((Pol 'OnlyEnvironments' -Envs 'sbx-1' -Default 'General'), (Pol 'ExceptEnvironments' -Envs 'Default-375e' -Default 'General'))) {
                Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @($p) } | Out-Null
                $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2'
                $f.State | Should -Be 'Gap' -Because $p.environmentType
                $f.Detail | Should -Match 'Contoso \(default\) \(default\)'
                $f.Detail | Should -Not -Match 'can include'
                $f.Detail | Should -Match ([regex]::Escape($p.environmentType))
                (Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1').State | Should -Be 'Gap' -Because "$($p.environmentType): the default environment has no connector classification"
            }
        }
        It 'scoped policies that cover the default but not every environment are Partial, naming the rest' {
            Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @(Pol 'OnlyEnvironments' -Envs 'Default-375e', 'prod-1' -Default 'General') } | Out-Null
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2'
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match '1 of 3 environments are covered by none'
            $f.Detail | Should -Match 'Sandbox'
            $f.Detail | Should -Match 'The default environment \(Contoso \(default\)\) is covered by DLP OnlyEnvironments'
            $f.CurrentValue | Should -Be '1 of 3 environments covered by no DLP policy'
            (Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1').State | Should -Be 'Partial'
        }
        It 'all-except-production plus production-only covers every environment: Satisfied (was: Partial)' {
            # Learn ("Data policy strategy"): one policy for all environments except production, another for production.
            Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @((Pol 'ExceptEnvironments' -Envs 'prod-1' -Default 'General' -Name 'Non-prod'), (Pol 'OnlyEnvironments' -Envs 'prod-1' -Default 'General' -Name 'Prod')) } | Out-Null
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2'
            $f.State | Should -Be 'Satisfied'
            $f.CurrentValue | Should -Be '3 of 3 environments covered by a DLP policy'
            (Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1').State | Should -Be 'Satisfied'
        }
        # Excluded or listed entries are matched by name and by the last
        # segment of their id; an entry that matches no environment read, or
        # carries neither, leaves coverage unknown, never Covered (principle 2).
        It 'an excluded entry whose name is not the environment name still excludes it by id (was: covered everything)' {
            $p = ('{"name":"p-x","displayName":"All but prod","environmentType":"ExceptEnvironments","defaultConnectorsClassification":"General","environments":[{"id":"/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments/prod-1","name":"Production"}],"connectorGroups":[]}' | ConvertFrom-Json)
            Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @($p) } | Out-Null
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2'
            $f.State | Should -Not -Be 'Satisfied'
            $f.CurrentValue | Should -Be '1 of 3 environments covered by no DLP policy'
        }
        It 'an excluded entry that matches no environment read is not assessed (was: Satisfied)' {
            $p = ('{"name":"p-x","displayName":"All but ghost","environmentType":"ExceptEnvironments","defaultConnectorsClassification":"General","environments":[{"id":"/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments/ghost-9","name":"Ghost"}],"connectorGroups":[{"classification":"Confidential","connectors":[{"id":"shared_office365"}]}]}' | ConvertFrom-Json)
            Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @($p) } | Out-Null
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2'
            $f.State | Should -Be 'NotApplicable'
            # The reason is named, never left empty ("was not established: ").
            $f.Detail | Should -Match 'lists an environment that matches none of the environments read \(All but ghost\)'
            $f.Detail | Should -Not -Match 'not established: [;.]'
            (Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1').State | Should -Be 'NotApplicable'
        }
        It 'an excluded entry with neither a name nor an id is not assessed (was: dropped, so Satisfied)' {
            $p = ('{"name":"p-x","displayName":"All but ?","environmentType":"ExceptEnvironments","defaultConnectorsClassification":"General","environments":[{"type":"Microsoft.BusinessAppPlatform/scopes/environments"}],"connectorGroups":[]}' | ConvertFrom-Json)
            Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @($p) } | Out-Null
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2').State | Should -Be 'NotApplicable'
        }
        It 'a scoped policy whose environment list was not returned is not assessed (was: Partial)' {
            Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @(Pol 'OnlyEnvironments' -Default 'General') } | Out-Null
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'environment list of 1 policy\(ies\) was not returned'
            (Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1').State | Should -Be 'NotApplicable'
        }
        It 'scoped coverage with the environment list unread is not assessed, never a shortfall' {
            Invoke-Collector @{ Fail = @('/environments'); Dlp = @(Pol 'OnlyEnvironments' -Envs 'sbx-1' -Default 'General') } | Out-Null
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'environment list was not read \(status: Failed\)'
            (Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1').State | Should -Be 'NotApplicable'
        }
        It 'an uncovered environment whose type was not returned: Partial, and whether the default is among them is not established' {
            $envs = @(('{"name":"env-a","properties":{"displayName":"Env A"}}' | ConvertFrom-Json), ('{"name":"prod-1","properties":{"displayName":"Production","environmentSku":"Production"}}' | ConvertFrom-Json))
            Invoke-Collector @{ Envs = $envs; Dlp = @(Pol 'OnlyEnvironments' -Envs 'prod-1' -Default 'General') } | Out-Null
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2'
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match 'Whether the default environment is among them was not established'
        }
        It 'a DLP or environment list stopped at the page cap is Truncated, and only what it shows is concluded' {
            $r = Invoke-Collector @{ Envs = $script:ThreeEnvs; Capped = '/v2/policies'; Dlp = @(Pol 'OnlyEnvironments' -Envs 'sbx-1' -Default 'General') }
            $r.Data.SectionStatus.DLPPolicies | Should -Be 'Truncated'
            ($r.Errors -join ' ') | Should -Match 'DLP policy list stopped at the page cap'
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2'
            $f.State | Should -Be 'NotApplicable' -Because 'a policy past the cap may cover the default environment'
            $f.Detail | Should -Match 'page cap'
            (Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1').State | Should -Be 'NotApplicable'
            Invoke-Collector @{ Envs = $script:ThreeEnvs; Capped = '/v2/policies'; Dlp = @(Pol 'AllEnvironments' -Default 'General') } | Out-Null
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2').State | Should -Be 'Satisfied' -Because 'a policy read for all environments covers them whatever else exists'
            $r = Invoke-Collector @{ Envs = $script:ThreeEnvs; Capped = '/environments'; Dlp = @(Pol 'ExceptEnvironments' -Envs @() -Default 'General') }
            $r.Data.SectionStatus.Environments | Should -Be 'Truncated'
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2'
            $f.State | Should -Be 'NotApplicable' -Because 'every environment read is covered, but not every environment was read'
            $f.Detail | Should -Match 'environment list stopped at the page cap'
            Invoke-Collector @{ Envs = $script:ThreeEnvs; Capped = '/environments'; Dlp = @(Pol 'OnlyEnvironments' -Envs 'prod-1' -Default 'General') } | Out-Null
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2').State | Should -Be 'Gap' -Because 'the default environment read is uncovered, whatever lies past the cap'
        }
        It 'PPL-2.1: a block-by-default policy with nothing moved classifies (was: Gap, "equal access")' {
            Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @(Pol 'AllEnvironments' '[]' -Default 'Blocked') } | Out-Null
            $f = Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1'
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'block every connector they do not list'
        }
        It 'PPL-2.1: nothing moved is "equal access" only when the default group was read; unread is not assessed' {
            foreach ($g in 'General', 'Confidential') {
                Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @(Pol 'AllEnvironments' '[]' -Default $g) } | Out-Null
                $f = Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1'
                $f.State | Should -Be 'Gap' -Because "every connector is in the $g group"
                $f.Detail | Should -Match 'equal access'
            }
            Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @(Pol 'AllEnvironments' '[]') } | Out-Null
            $f = Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1'
            $f.State | Should -Be 'NotApplicable' -Because 'an unread default group may block every connector'
            $f.Detail | Should -Match 'that group was not returned'
        }
        It 'a policy whose environment scope was not returned is not assessed' {
            Invoke-Collector @{ Dlp = @(Pol '') } | Out-Null
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2').State | Should -Be 'NotApplicable'
            (Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1').State | Should -Be 'NotApplicable'
        }
        It 'a scoped policy beside one whose scope was not returned is not assessed (was: Partial, "none applies to all environments")' {
            # The unread policy may be the all-environments one, so no shortfall is established.
            Invoke-Collector @{ Dlp = @((Pol 'OnlyEnvironments'), (Pol '')) } | Out-Null
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'not returned'
            (Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1').State | Should -Be 'NotApplicable'
        }
        It 'classification only in a scoped policy beside an unclassified all-environments policy is Partial' {
            Invoke-Collector @{ Envs = $script:ThreeEnvs; Dlp = @((Pol 'AllEnvironments' '[]' -Default 'General'), (Pol 'OnlyEnvironments' -Envs 'Default-375e', 'prod-1' -Default 'General')) } | Out-Null
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2').State | Should -Be 'Satisfied'
            $f = Get-Verdict 'Test-TPControlPPLConnectorClassification' 'PPL-2.1'
            $f.State | Should -Be 'Partial'
            $f.Detail | Should -Match 'Sandbox'
        }
        It 'isolation on with "*" allowed inbound and outbound is a Gap (was: Satisfied)' {
            Invoke-Collector @{ Iso = '{"properties":{"isDisabled":false,"allowedTenants":[{"tenantId":"*","direction":{"inbound":true,"outbound":true}}]}}' } | Out-Null
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1'
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'allow-all'
        }
        It '"*" in one direction is Partial; "*" with its direction not returned is not assessed' {
            Invoke-Collector @{ Iso = '{"properties":{"isDisabled":false,"allowedTenants":[{"tenantId":"*","direction":{"inbound":false,"outbound":true}}]}}' } | Out-Null
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1').State | Should -Be 'Partial'
            Invoke-Collector @{ Iso = '{"properties":{"isDisabled":false,"allowedTenants":[{"tenantId":"*"}]}}' } | Out-Null
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1').State | Should -Be 'NotApplicable'
        }
        It 'named tenant rules alone still pass' {
            Invoke-Collector | Out-Null
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1').State | Should -Be 'Satisfied'
        }
        It 'isolation on with allowedTenants not returned is not assessed (was: Satisfied, "0 allow-listed tenant rule(s)")' {
            $r = Invoke-Collector @{ Iso = '{"properties":{"isDisabled":false}}' }
            $null -eq $r.Data.TenantIsolation.Rules | Should -BeTrue
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'allowed-tenant rules \(allowedTenants\)'
            Invoke-Collector @{ Iso = '{"properties":{"isDisabled":false,"allowedTenants":[]}}' } | Out-Null
            $f = Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1'
            $f.State | Should -Be 'Satisfied' -Because 'an empty list returned is read: no tenant is allowed'
            $f.Detail | Should -Match 'except 0 allow-listed'
        }
    }

    Context 'collection' {

        It 'maps every section into the shape the evaluators read' {
            $r = Invoke-Collector
            $r.Success | Should -BeTrue
            $r.Data.Source | Should -Be 'bap-api'
            foreach ($sec in 'Environments', 'DLPPolicies', 'TenantIsolation', 'TenantSettings', 'TenantGovernance') {
                $r.Data.SectionStatus[$sec] | Should -Be 'Collected' -Because $sec
            }
            $r.Data.Environments[0].Type | Should -Be 'Default'
            $r.Data.DLPAvailable | Should -BeTrue
            @($r.Data.DLPPolicies[0].BusinessConnectors).Count | Should -Be 1
            @($r.Data.DLPPolicies[0].BlockedConnectors).Count  | Should -Be 1
            $r.Data.TenantIsolation.IsDisabled | Should -BeFalse
            $r.Data.TenantGovernance.EnvironmentCreationRestricted      | Should -BeTrue
            $r.Data.TenantGovernance.TrialEnvironmentCreationRestricted | Should -BeFalse
            $r.Data.TenantSettings['DisablePortalsCreationByNonAdminUsers'] | Should -BeTrue
        }

        It 'reads the lower-case "...NonAdminusers" spelling from Microsoft''s definitions table too' {
            $r = Invoke-Collector @{ Settings = ('{"disableEnvironmentCreationByNonAdminusers":true,"disablePortalsCreationByNonAdminusers":false}' | ConvertFrom-Json) }
            $r.Data.TenantGovernance.EnvironmentCreationRestricted | Should -BeTrue
            $r.Data.TenantSettings['DisablePortalsCreationByNonAdminUsers'] | Should -BeFalse
        }

        It 'a setting the API did not return stays absent, never defaulted' {
            $r = Invoke-Collector @{ Settings = ('{}' | ConvertFrom-Json) }
            $r.Data.TenantSettings.Contains('DisablePortalsCreationByNonAdminUsers') | Should -BeFalse
            $r.Data.TenantGovernance.EnvironmentCreationRestricted | Should -BeNullOrEmpty
        }

        It 'pins the Power Platform sign-in to the Graph tenant' {
            Invoke-Collector | Out-Null
            (& $script:Mod { $script:T_TokenTenant }) | Should -Be 'abcdef01-2345-4678-9abc-def012345678'
        }

        It 'zero DLP policies is collected (a real Gap), not "not available"' {
            $r = Invoke-Collector @{ Dlp = @() }
            $r.Data.DLPAvailable | Should -BeTrue
            $r.Data.SectionStatus.DLPPolicies | Should -Be 'Collected'
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.2').State | Should -Be 'Gap'
        }

        It 'a failed section is Failed with its reason, and the others still collect' {
            $r = Invoke-Collector @{ Fail = @('/environments') }
            $r.Success | Should -BeTrue
            $r.Data.SectionStatus.Environments | Should -Be 'Failed'
            $r.Data.SectionStatus.DLPPolicies  | Should -Be 'Collected'
            ($r.Errors -join ' ') | Should -Match 'environments query failed: 403'
        }

        It 'PPL-1.1 scores tenant isolation, and a failed isolation read is not assessed' {
            $null = Invoke-Collector @{ Fail = @('tenantIsolationPolicy') }
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.1').State | Should -Be 'NotApplicable' -Because 'a failed read is not "isolation off"'
        }

        It 'reads answered only at the page cap are answered, never "every admin API query failed" (was: Success false)' {
            $r = Invoke-Collector @{ Capped = '/environments|/v2/policies'; Fail = @('tenantIsolationPolicy', 'listtenantsettings') }
            $r.Data.SectionStatus.Environments | Should -Be 'Truncated'
            $r.Data.SectionStatus.DLPPolicies  | Should -Be 'Truncated'
            $r.Success | Should -BeTrue -Because 'a list read up to the page cap was answered in part'
            ($r.Errors -join ' ') | Should -Not -Match 'every admin API query failed'
            (Get-TPCoverage)['PowerPlatform'].Status | Should -Be 'Partial'
        }

        It 'every section failing is a failure that suggests the missing admin role' {
            $r = Invoke-Collector @{ Fail = @('.') }
            $r.Success | Should -BeFalse
            ($r.Errors -join ' ') | Should -Match 'Power Platform Administrator'
        }

        It 'a failed sign-in stops before any API call and says why' {
            $r = Invoke-Collector @{ TokenFails = $true }
            $r.Success | Should -BeFalse
            @(Get-Calls) | Should -BeNullOrEmpty
            ($r.Errors -join ' ') | Should -Match 'sign-in to the Power Platform admin API failed: AADSTS50076'
        }

        It 'app-only runs do not attempt the interactive sign-in' {
            $r = Invoke-Collector @{ AuthType = 'AppOnly' }
            (& $script:Mod { $script:T_TokenTenant }) | Should -BeNullOrEmpty
            ($r.Errors -join ' ') | Should -Match 'app-only'
        }

        It 'no Graph context, no sign-in' {
            $r = Invoke-Collector @{ NoGraph = $true }
            (& $script:Mod { $script:T_TokenTenant }) | Should -BeNullOrEmpty
            ($r.Errors -join ' ') | Should -Match 'no Graph tenant context'
        }
    }

    Context 'the evaluators do not score what was not read' {

        It 'PPL-2.2: no documented guest-flow setting, so it requires manual verification rather than Partial' {
            Invoke-Collector | Out-Null
            $f = Get-Verdict 'Test-TPControlPPLAutomate' 'PPL-2.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'requires manual verification'
        }

        It 'PPL-2.3 scores the real portal setting both ways, and not at all when absent' {
            Invoke-Collector @{ Settings = ('{"disablePortalsCreationByNonAdminUsers":true}' | ConvertFrom-Json) } | Out-Null
            (Get-Verdict 'Test-TPControlPPLPowerApps' 'PPL-2.3').State | Should -Be 'Satisfied'
            Invoke-Collector @{ Settings = ('{"disablePortalsCreationByNonAdminUsers":false}' | ConvertFrom-Json) } | Out-Null
            (Get-Verdict 'Test-TPControlPPLPowerApps' 'PPL-2.3').State | Should -Be 'Partial'
            Invoke-Collector @{ Settings = ('{}' | ConvertFrom-Json) } | Out-Null
            (Get-Verdict 'Test-TPControlPPLPowerApps' 'PPL-2.3').State | Should -Be 'NotApplicable'
        }

        It 'PPL-1.3 scores from the documented tenant setting' {
            Invoke-Collector @{ Settings = ('{"disableEnvironmentCreationByNonAdminUsers":false}' | ConvertFrom-Json) } | Out-Null
            (Get-Verdict 'Test-TPControlPowerPlatform' 'PPL-1.3').State | Should -Be 'Gap'
        }
    }

    Context 'no child process, API guarded' {

        It 'the collector starts no process of any kind' {
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($script:Src, [ref]$null, [ref]$null)
            $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { "$($_.GetCommandName())" })
            $cmds | Should -Not -Contain 'Start-Process'
            $cmds | Should -Not -Contain 'Start-Job'
            $cmds | Should -Not -Contain 'Start-ThreadJob'
            $cmds | Where-Object { $_ -match '(?i)(powershell|pwsh|cmd)(\.exe)?$' } | Should -BeNullOrEmpty
            $script:Src | Should -Not -Match 'System\.Diagnostics\.Process'
            $script:Src | Should -Not -Match '-EncodedCommand\s'
        }

        It 'the API helper refuses any host but the Power Platform admin API' {
            { & $script:RealApi -Uri 'https://evil.example/x' -Token 't' } | Should -Throw
        }

        It 'the API helper follows nextLink across pages' {
            & $script:Mod {
                $script:T_Page = 0
                Set-Item -Path 'function:script:Invoke-RestMethod' -Value {
                    param($Method, $Uri, $Headers, $ContentType, $TimeoutSec, $MaximumRedirection, $ErrorAction)
                    $script:T_Page++
                    if ($script:T_Page -eq 1) { return [pscustomobject]@{ value = @(1, 2); nextLink = 'https://api.bap.microsoft.com/next' } }
                    [pscustomobject]@{ value = @(3) }
                }
            }
            try {
                $page = & $script:Mod { param($api) & $api -Uri 'https://api.bap.microsoft.com/x' -Token 't' -Paged } $script:RealApi
                @($page.Rows) | Should -Be @(1, 2, 3)
                $page.Truncated | Should -BeFalse -Because 'the last page had no next link'
                $page.Pages | Should -Be 2
            } finally {
                & $script:Mod { Remove-Item -Path 'function:script:Invoke-RestMethod' -ErrorAction SilentlyContinue }
            }
        }

        It 'the API helper flags a list it stopped at the page cap (was: silently complete)' {
            & $script:Mod {
                $script:T_Page = 0
                Set-Item -Path 'function:script:Invoke-RestMethod' -Value {
                    param($Method, $Uri, $Headers, $ContentType, $TimeoutSec, $MaximumRedirection, $ErrorAction)
                    $script:T_Page++
                    [pscustomobject]@{ value = @($script:T_Page); nextLink = 'https://api.bap.microsoft.com/next' }
                }
            }
            try {
                $page = & $script:Mod { param($api) & $api -Uri 'https://api.bap.microsoft.com/x' -Token 't' -Paged } $script:RealApi
                @($page.Rows).Count | Should -Be 50
                $page.Truncated | Should -BeTrue -Because 'the truncation travels with the rows, never in a flag each caller must reset and read'
            } finally {
                & $script:Mod { Remove-Item -Path 'function:script:Invoke-RestMethod' -ErrorAction SilentlyContinue }
            }
        }

        It 'a next page on another host is never requested, and the list says it was cut short (was: reported complete)' {
            & $script:Mod {
                $script:T_Uris = [System.Collections.Generic.List[string]]::new(); $script:T_Redirect = @()
                Set-Item -Path 'function:script:Invoke-RestMethod' -Value {
                    param($Method, $Uri, $Headers, $ContentType, $TimeoutSec, $MaximumRedirection, $ErrorAction)
                    $script:T_Uris.Add([string]$Uri); $script:T_Redirect += $MaximumRedirection
                    [pscustomobject]@{ value = @(1); nextLink = 'https://other.example/next' }
                }
            }
            try {
                $page = & $script:Mod { param($api) & $api -Uri 'https://api.bap.microsoft.com/x' -Token 't' -Paged } $script:RealApi
                @(& $script:Mod { $script:T_Uris }) | Should -Be @('https://api.bap.microsoft.com/x')
                $page.Truncated | Should -BeTrue -Because 'a page was left unread'
                @(& $script:Mod { $script:T_Redirect }) | Should -Be @(0) -Because 'a redirect is never followed with the token'
            } finally {
                & $script:Mod { Remove-Item -Path 'function:script:Invoke-RestMethod' -ErrorAction SilentlyContinue }
            }
        }

        It 'the token helper fails with a clear reason when it cannot sign in' {
            # No browser (CI) or no sign-in library: either way it must throw a
            # reason, never return an empty token.
            { & $script:Mod { param($t) & $t -TenantId 'abcdef01-2345-4678-9abc-def012345678' -TimeoutSeconds 5 } $script:RealToken } | Should -Throw
        }
    }
}
