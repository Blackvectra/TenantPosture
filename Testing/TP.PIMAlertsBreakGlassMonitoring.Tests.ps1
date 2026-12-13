#Requires -Version 7.0
#
# TP.PIMAlertsBreakGlassMonitoring.Tests.ps1
# TenantPosture
#
# Purpose: AAD-8.1 (PIM Alerts Configured) and AAD-10.3 (Break-Glass Account
#   Sign-In Monitoring) judge real reads. The Graph layer is stubbed with the
#   raw beta alertConfiguration / unifiedRoleManagementAlert shapes and the
#   v1.0 security detectionRule shape (Microsoft Learn examples, @odata.type
#   included), the real collectors (Invoke-TPCollectAADPIM,
#   Invoke-TPCollectAADIdentityGovernance) run, then the real evaluators.
#   Covers every verdict path, the 403 without consent (a Failed section
#   naming the permission, never a pass and never another endpoint), the
#   request shape ($filter, $select, page cap, no per-alert or incident read,
#   no account name in a URL) and what raw data keeps (no query text, no
#   response body in an error).
#
# Data keys: sets AAD-DirectoryRoles, AAD-CAPolicies, Graph-Consent (fixtures);
#   the collectors set AAD-PIMSchedules and AAD-IdentityGovernance.
# Graph / cmdlets: none (Invoke-TPGraphRequest is replaced in module scope).

Describe 'AAD-8.1 and AAD-10.3 judge the PIM alert and detection rule reads' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'

        # The stub lives in MODULE scope (the collectors resolve
        # Invoke-TPGraphRequest there), and so do the scenario variables it
        # reads (TP.AccessReviews.Tests.ps1 explains why).
        & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
[CmdletBinding()]
param([string] $Uri, [string] $Method = 'GET', $Body, $Headers, [string] $OutputType = 'HashTable')
$script:TPT.Uris.Add($Uri)
if ($Uri -like '*roleEligibilitySchedules?$top=1*') { return @{ value = @() } }
if ($Uri -like '*roleManagementAlerts/alertConfigurations*') {
    if ($script:TPT.CfgError) { throw $script:TPT.CfgError }
    $r = @{ value = @($script:TPT.Cfg) }
    if ($script:TPT.CfgEndless) { $r['@odata.nextLink'] = 'https://graph.microsoft.com/beta/identityGovernance/roleManagementAlerts/alertConfigurations?$skiptoken=next' }
    return $r
}
if ($Uri -like '*roleManagementAlerts/alerts*') {
    if ($script:TPT.AlertError) { throw $script:TPT.AlertError }
    return @{ value = @($script:TPT.Alerts) }
}
return @{ value = @() }
} }

        $script:Tenant = '19356be4-7e93-4ed6-a7c6-0ae28454d125'
        # A Graph failure as Invoke-MgGraphRequest reports one: the status in
        # the message and the response body after it. The body carries text
        # that must never reach raw data, an exception or a finding.
        $script:Forbidden = 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges SECRET-BODY-TEXT Bearer eyJ0eXAiOiJKV1QiLCJhbGciOi"}}'

        # alertConfiguration, as the beta List alertConfigurations returns it.
        function script:Cfg {
            param([string] $Suffix, [string] $Type, $Enabled, [switch] $NoEnabled, [switch] $NoType)
            $h = @{ id = "DirectoryRole_$($script:Tenant)_$Suffix"; alertDefinitionId = "DirectoryRole_$($script:Tenant)_$Suffix" }
            if (-not $NoType) { $h['@odata.type'] = "#microsoft.graph.$Type" }
            if (-not $NoEnabled) { $h['isEnabled'] = $Enabled }
            $h
        }
        function script:AllCfg {
            param([hashtable] $Enabled = @{}, [string[]] $Drop = @(), [string[]] $NoEnabled = @(), [switch] $NoType)
            # One pair per line, each kept whole (a bare @() line would unroll).
            $rows = @(
                , @('StaleSignInAlert', 'staleSignInAlertConfiguration')
                , @('RedundantAssignmentAlert', 'redundantAssignmentAlertConfiguration')
                , @('RolesAssignedOutsidePimAlert', 'rolesAssignedOutsidePrivilegedIdentityManagementAlertConfiguration')
                , @('TooManyGlobalAdminsAssignedToTenantAlert', 'tooManyGlobalAdminsAssignedToTenantAlertConfiguration')
                , @('NoMfaOnRoleActivationAlert', 'noMfaOnRoleActivationAlertConfiguration')
                , @('SequentialActivationRenewalsAlert', 'sequentialActivationRenewalsAlertConfiguration')
                , @('InvalidLicenseAlert', 'invalidLicenseAlertConfiguration')
            )
            foreach ($r in $rows) {
                if ($Drop -contains $r[0]) { continue }
                $on = if ($Enabled.ContainsKey($r[0])) { $Enabled[$r[0]] } else { $true }
                Cfg -Suffix $r[0] -Type $r[1] -Enabled $on -NoEnabled:($NoEnabled -contains $r[0]) -NoType:$NoType
            }
        }
        # unifiedRoleManagementAlert, as the beta List alerts returns it.
        function script:Alert {
            param([string] $Suffix, [bool] $Active, [int] $Count)
            @{ id = "DirectoryRole_$($script:Tenant)_$Suffix"; alertDefinitionId = "DirectoryRole_$($script:Tenant)_$Suffix"
               scopeId = '/'; scopeType = 'DirectoryRole'; isActive = $Active; incidentCount = $Count
               lastModifiedDateTime = '2026-11-27T19:16:09.643Z'; lastScannedDateTime = '2026-12-09T23:01:35.21Z' }
        }
        function script:Set-Scenario {
            param($Cfg = @(), $Alerts = @(), $CfgError = $null, $AlertError = $null, [switch] $CfgEndless)
            Clear-TPState
            $state = @{ Uris = [System.Collections.Generic.List[string]]::new(); Cfg = @($Cfg); Alerts = @($Alerts)
                        CfgError = $CfgError; AlertError = $AlertError; CfgEndless = [bool]$CfgEndless }
            & $script:Mod { param($s) $script:TPT = $s } $state
            $script:State = $state
        }
        function script:Set-Consent {
            param([string[]] $Without)
            $all = @(& $script:Mod { Get-TPGraphScopeList })
            $g = @($all | Where-Object { $Without -notcontains $_ })
            & $script:Mod { param($g, $all) Set-TPGraphConsentState -Mode Delegated -GrantedScopes $g -RequestedScopes $all | Out-Null } $g $all
        }
        # Every Graph read throws $Message, as the PIM probe sees a refusal.
        function script:Set-ProbeError {
            param([string] $Message)
            $script:State['ProbeError'] = $Message
            & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
[CmdletBinding()]
param([string] $Uri, [string] $Method = 'GET', $Body, $Headers, [string] $OutputType = 'HashTable')
$script:TPT.Uris.Add($Uri)
throw $script:TPT.ProbeError
} }
        }
        # One human holding a permanent privileged role, read in full: what
        # AAD-3.2 reports as a Gap when it reaches the role checks.
        function script:Set-StandingAdmin {
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data @{ CollectorId = 'AAD-DirectoryRoles'; Success = $true
                Data = @{ SectionStatus = @{ RoleAssignments = 'Collected' }
                    RoleAssignments = @([pscustomobject]@{ IsPriv = $true; PrincipalType = 'user'; PrincipalId = 'u1'
                        PrincipalDisplayName = 'Standing Admin'; RoleDefinitionName = 'Exchange Administrator'; RoleDefinitionId = 'r1' }) } }
        }
        function script:Run-PIM { $null = Invoke-TPCollectAADPIM; Test-TPControlAADPIMAlerts; Find 'AAD-8.1' }
        function script:Find([string] $Cid) { @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0] }
        function script:Uris([string] $Like) { @($script:State.Uris | Where-Object { $_ -like $Like }) }
    }

    Context 'AAD-8.1 PIM security alerts' {

        It 'Satisfied when all four alerts are enabled, and the Detail lists the active alerts with their incident counts' {
            Set-Scenario -Cfg (AllCfg) -Alerts @((Alert 'TooManyGlobalAdminsAssignedToTenantAlert' $true 2), (Alert 'StaleSignInAlert' $false 0))
            $f = Run-PIM
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Match "There are too many Global Administrators \(2 incident\(s\)\)"
            $f.Detail | Should -Match 'Potential stale accounts in a privileged role'
            @($f.FrameworkIds).Count | Should -BeGreaterThan 0
        }

        It 'identifies a configuration by its ID suffix when @odata.type is not returned' {
            Set-Scenario -Cfg (AllCfg -NoType)
            (Run-PIM).State | Should -Be 'Satisfied'
        }

        It 'Partial when some of the four are enabled and some disabled, naming the disabled ones' {
            Set-Scenario -Cfg (AllCfg -Enabled @{ StaleSignInAlert = $false; RolesAssignedOutsidePimAlert = $false })
            $f = Run-PIM
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match 'Roles are being assigned outside of Privileged Identity Management'
            $f.Detail | Should -Match 'PIM does not raise a disabled alert'
            $f.CurrentValue | Should -Match "Disabled: 'Potential stale accounts"
        }

        It 'Gap when all four are present and disabled, whatever the other alerts are' {
            Set-Scenario -Cfg (AllCfg -Enabled @{ StaleSignInAlert = $false; RedundantAssignmentAlert = $false; RolesAssignedOutsidePimAlert = $false; TooManyGlobalAdminsAssignedToTenantAlert = $false })
            $f = Run-PIM
            $f.State    | Should -Be 'Gap'
            $f.Severity | Should -Be 'Medium'
        }

        It 'NotApplicable, never a pass, when one of the four configurations is missing' {
            Set-Scenario -Cfg (AllCfg -Drop 'RolesAssignedOutsidePimAlert')
            $f = Run-PIM
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match "no configuration was returned for 'Roles are being assigned outside"
        }

        It 'NotApplicable when isEnabled is absent: an omitted field is unknown, not enabled and not disabled' {
            Set-Scenario -Cfg (AllCfg -NoEnabled 'StaleSignInAlert')
            $f = Run-PIM
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'enabled state of .Potential stale accounts'
            (Get-TPRawData -Key 'AAD-PIMSchedules').Data.PIMAlertConfigurations.Where({ $_.AlertType -eq 'StaleSignInAlert' })[0].IsEnabled | Should -BeNullOrEmpty
        }

        It 'NotApplicable when the PIM invalid-license alert is active, and says so' {
            Set-Scenario -Cfg (AllCfg) -Alerts @((Alert 'InvalidLicenseAlert' $true 1))
            $f = Run-PIM
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match "PIM reports its own alert as active: 'The organization doesn't have Microsoft Entra ID P2"
        }

        It 'a 403 without consent is a Failed section naming RoleManagementAlert.Read.Directory, and the finding names the consent fix' {
            Set-Scenario -CfgError $script:Forbidden -AlertError $script:Forbidden
            Set-Consent -Without 'RoleManagementAlert.Read.Directory'
            $f = Run-PIM
            $raw = Get-TPRawData -Key 'AAD-PIMSchedules'
            $raw.Data.SectionStatus.PIMAlertConfigurations | Should -Be 'Failed'
            $raw.Data.SectionStatus.PIMAlerts | Should -Be 'Failed'
            $raw.Data.SectionErrors.PIMAlertConfigurations | Should -Match 'HTTP 403 \(Authorization_RequestDenied\)'
            $raw.Data.SectionErrors.PIMAlertConfigurations | Should -Match 'RoleManagementAlert\.Read\.Directory'
            $raw.Data.SectionErrors.PIMAlertConfigurations | Should -Match 'Security Reader or Global Reader'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match ([regex]::Escape('has not granted admin consent for the RoleManagementAlert.Read.Directory'))
            # Read once each; a 403 is not retried and not answered elsewhere.
            (Uris '*roleManagementAlerts/alertConfigurations*').Count | Should -Be 1
            (Uris '*roleManagementAlerts/alerts*').Count | Should -Be 1
            (Uris '*privilegedAccess*').Count | Should -Be 0
        }

        It 'a 403 with no consent record keeps the collector''s reason, which names the permission' {
            Set-Scenario -CfgError $script:Forbidden -AlertError $script:Forbidden
            $f = Run-PIM
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'PIMAlertConfigurations was not collected'
            $f.Detail | Should -Match 'RoleManagementAlert\.Read\.Directory'
            $f.Detail | Should -Not -Match 'has not granted admin consent'
        }

        It 'no response body, token or header text reaches raw data, an exception or the finding' {
            Set-Scenario -CfgError $script:Forbidden -AlertError $script:Forbidden
            $f = Run-PIM
            $json = (Get-TPRawData -Key 'AAD-PIMSchedules') | ConvertTo-Json -Depth 8
            $json | Should -Not -Match 'SECRET-BODY-TEXT|eyJ0eXAi|Insufficient privileges'
            $f.Detail | Should -Not -Match 'SECRET-BODY-TEXT|eyJ0eXAi'
            $ex = @(Get-TPExceptions | Where-Object { $_.Source -like 'AAD-PIM-Alert*' })
            $ex.Count | Should -Be 2
            ($ex.Message -join ' ') | Should -Not -Match 'SECRET-BODY-TEXT|eyJ0eXAi|Insufficient privileges'
            ($ex.Message -join ' ') | Should -Match 'HTTP 403'
        }

        It 'the configurations decide even when the alert-state read failed' {
            Set-Scenario -Cfg (AllCfg) -AlertError 'Response status code does not indicate success: ServiceUnavailable (Service Unavailable).'
            $f = Run-PIM
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'Alert states were not read \(HTTP 503\)'
        }

        It 'a configuration list cut at the page cap is never a pass' {
            Set-Scenario -Cfg (AllCfg) -CfgEndless
            $f = Run-PIM
            (Get-TPRawData -Key 'AAD-PIMSchedules').Data.SectionStatus.PIMAlertConfigurations | Should -Be 'Truncated'
            (Uris '*roleManagementAlerts/alertConfigurations*').Count | Should -Be 5
            $f.State | Should -Be 'NotApplicable'
        }

        It 'a results file from before the read is not assessed, never a pass' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-PIMSchedules' -Data ([ordered]@{ CollectorId = 'AAD-PIM'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $true; PIMAvailable = $true
                Data = @{ EligibleSchedules = @(); ActiveSchedules = @(); AccessReviews = @()
                          SectionStatus = @{ EligibleSchedules = 'Collected'; ActiveSchedules = 'Collected'; AccessReviews = 'Collected' } } })
            Test-TPControlAADPIMAlerts
            $f = Find 'AAD-8.1'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'was not read: this results file predates'
        }

        It 'PIM availability that was not recorded is unknown, never "PIM not available"' {
            foreach ($avail in @($null, 'True')) {
                Clear-TPState
                $envelope = [ordered]@{ CollectorId = 'AAD-PIM'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $true
                    Data = @{ EligibleSchedules = @(); ActiveSchedules = @(); AccessReviews = @() } }
                # $null: the field is absent; 'True': a string, which is never read as a boolean.
                if ($null -ne $avail) { $envelope['PIMAvailable'] = $avail }
                Set-TPRawData -Key 'AAD-PIMSchedules' -Data $envelope
                Test-TPControlAADPIMAlerts
                $f = Find 'AAD-8.1'
                $f.State  | Should -Be 'NotApplicable' -Because "PIMAvailable = '$avail'"
                $f.Detail | Should -Match 'Whether PIM is available was not read'
                $f.Detail | Should -Not -Match 'PIM not available'
            }
            Clear-TPState
            Test-TPControlAADPIMAlerts
            (Find 'AAD-8.1').Detail | Should -Match 'Whether PIM is available was not read'
        }

        It 'reads only the two filtered lists, with $select, and keeps no alert ID, incident or account' {
            Set-Scenario -Cfg (AllCfg) -Alerts @((Alert 'TooManyGlobalAdminsAssignedToTenantAlert' $true 2))
            $null = Run-PIM
            $alertUris = @(Uris '*roleManagementAlerts*')
            $alertUris.Count | Should -Be 2
            foreach ($u in $alertUris) {
                $u | Should -Match ([regex]::Escape("`$filter=scopeId eq '/' and scopeType eq 'DirectoryRole'"))
                $u | Should -Match '\$select='
                $u | Should -Not -Match 'expand|alertIncidents|DirectoryRole_'
            }
            $alertUris[0] | Should -Match '\$select=id,alertDefinitionId,isEnabled$'
            $alertUris[1] | Should -Match '\$select=id,alertDefinitionId,isActive,incidentCount,lastScannedDateTime$'
            $data = (Get-TPRawData -Key 'AAD-PIMSchedules').Data
            @($data.PIMAlertConfigurations[0].Keys) -join ',' | Should -Be 'AlertType,ODataType,IsEnabled'
            @($data.PIMAlerts[0].Keys) -join ',' | Should -Be 'AlertType,IsActive,IncidentCount,LastScannedDateTime'
            ($data | ConvertTo-Json -Depth 8) | Should -Not -Match $script:Tenant
        }

        It 'a tenant without PIM is not assessed and the alert endpoints are not called' {
            Set-Scenario
            & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
[CmdletBinding()]
param([string] $Uri, [string] $Method = 'GET', $Body, $Headers, [string] $OutputType = 'HashTable')
$script:TPT.Uris.Add($Uri)
throw 'Response status code does not indicate success: Forbidden (Forbidden).'
} }
            $f = Run-PIM
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'PIM not available'
            (Uris '*roleManagementAlerts*').Count | Should -Be 0
        }

        # Client run 2026-12-12: every PIM read answered 400 and the run kept
        # only "Response status code does not indicate success: BadRequest", the
        # same text for every cause. The reason is the status and Graph's error
        # code (Format-TPGraphError), as the alert sections already record it,
        # never the response body.
        It 'a probe 400 records the status and Graph error code, never the body text (was: "BadRequest (Bad Request)")' {
            Set-Scenario
            & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
[CmdletBinding()]
param([string] $Uri, [string] $Method = 'GET', $Body, $Headers, [string] $OutputType = 'HashTable')
$script:TPT.Uris.Add($Uri)
$er = [System.Management.Automation.ErrorRecord]::new([System.Net.Http.HttpRequestException]::new('Response status code does not indicate success: BadRequest (Bad Request).'), 'GraphBadRequest', 'InvalidOperation', $null)
$er.ErrorDetails = [System.Management.Automation.ErrorDetails]::new("GET $Uri`nHTTP/1.1 400 Bad Request`n`n{`"error`":{`"code`":`"ExampleCode`",`"message`":`"BODY-TEXT-NOT-KEPT`"}}")
throw $er
} }
            $null = Invoke-TPCollectAADPIM
            $raw = Get-TPRawData -Key 'AAD-PIMSchedules'
            $raw.Data.SectionErrors['Probe'] | Should -Match 'HTTP 400 \(ExampleCode\)'
            $msgs = @(Get-TPExceptions | ForEach-Object { [string]$_.Message })
            ($msgs -join "`n") | Should -Match 'HTTP 400 \(ExampleCode\)'
            ($msgs -join "`n") | Should -Not -Match 'BODY-TEXT-NOT-KEPT|does not indicate success'
        }

        # Probe of a client tenant (2026-12-12) holding Entra ID P1 with its P2
        # plan suspended: every PIM list (eligibility, active schedules, policies,
        # policy assignments, alerts), with or without $top or $expand, answered
        # HTTP 400 with Graph code AadPremiumLicenseRequired, while the role
        # assignments list answered 200. Microsoft Learn ("Microsoft Entra ID
        # Governance licensing fundamentals", what happens to PIM when a license
        # expires): eligible assignments are removed and the PIM API is no longer
        # available. The collector took that 400 for a failed read, so AAD-3.2,
        # AAD-8.1 and AAD-8.2 said "not read" for a tenant without P2.
        BeforeAll {
            # An unbound copy of the stub (Ast.GetScriptBlock) is made into a
            # function inside the module (below), so $script:TPT is the module's
            # test state, as in the stubs above.
            $script:LicenseRequired400 = {
[CmdletBinding()]
param([string] $Uri, [string] $Method = 'GET', $Body, $Headers, [string] $OutputType = 'HashTable')
$script:TPT.Uris.Add($Uri)
$er = [System.Management.Automation.ErrorRecord]::new([System.Net.Http.HttpRequestException]::new('Response status code does not indicate success: BadRequest (Bad Request).'), 'GraphBadRequest', 'InvalidOperation', $null)
$er.ErrorDetails = [System.Management.Automation.ErrorDetails]::new("GET $Uri`nHTTP/1.1 400 Bad Request`nContent-Type: application/json`n`n{`"error`":{`"code`":`"AadPremiumLicenseRequired`",`"message`":`"The tenant needs to have Microsoft Entra ID P2 or Microsoft Entra ID Governance license.`",`"innerError`":{`"date`":`"2026-12-12T00:00:00`",`"request-id`":`"00000000-0000-0000-0000-000000000000`",`"client-request-id`":`"00000000-0000-0000-0000-000000000000`"}}}")
throw $er
            }
            function script:Set-LicenseRequired400 {
                & $script:Mod { param($b) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $b.Ast.GetScriptBlock() } $script:LicenseRequired400
            }
        }

        It 'a probe 400 AadPremiumLicenseRequired is a tenant without P2, never a failed read (was: not read)' {
            Set-Scenario
            Set-LicenseRequired400
            $null = Invoke-TPCollectAADPIM
            $raw = Get-TPRawData -Key 'AAD-PIMSchedules'
            $raw.Success           | Should -BeTrue
            $raw.PIMAvailable      | Should -BeFalse
            $raw.Data.PimLicense   | Should -Be 'Absent'
            (& $script:Mod { param($r) Get-TPPIMAvailability -Raw $r } $raw) | Should -Be 'NotAvailable'
            $raw.Data.SectionErrors['Probe'] | Should -Match 'HTTP 400 \(AadPremiumLicenseRequired\)'
            $msgs = @(Get-TPExceptions | ForEach-Object { [string]$_.Message })
            ($msgs -join "`n") | Should -Not -Match 'was not read'
        }

        # Graph's code is positive evidence the tenant is not licensed, so the
        # three P2 controls are license-gated (not scored, an upgrade
        # opportunity), as the inventory controls are when Graph says
        # signInActivity is unlicensed; never "not assessed", and AAD-3.2 never
        # the Gap it reached when the PIM probe succeeded at saying no.
        It 'a tenant without P2 by Graph''s code is not scored on AAD-3.2, AAD-8.1 and AAD-8.2, naming the code (was: not read)' {
            Set-Scenario
            Set-LicenseRequired400
            $null = Invoke-TPCollectAADPIM
            Test-TPControlAADNoPermanentAdmins; Test-TPControlAADPIMAlerts; Test-TPControlAADAccessReviews
            foreach ($cid in 'AAD-3.2', 'AAD-8.1', 'AAD-8.2') {
                $f = Find $cid
                $f.State  | Should -Be 'NotApplicable' -Because $cid
                $f.Detail | Should -Match '^Not available due to licensing:' -Because "$cid leads with what the reader needs"
                $f.CurrentValue | Should -Be 'Not available due to licensing (Entra ID P2 or Entra ID Governance not held)' -Because $cid
                $f.Detail | Should -Match 'Entra ID P2' -Because $cid
                $f.Detail | Should -Match 'HTTP 400 \(AadPremiumLicenseRequired\)' -Because "$cid states the evidence that the tenant has no P2"
                (& $script:Mod { param($d) (Get-TPFindingAdjustment -Detail $d).LicenseGated } $f.Detail) | Should -BeTrue -Because "$cid is license-gated, not a collection gap"
            }
        }

        It 'a probe 403 with no Graph code is still "PIM not available" and claims no license code' {
            Set-Scenario
            & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
[CmdletBinding()]
param([string] $Uri, [string] $Method = 'GET', $Body, $Headers, [string] $OutputType = 'HashTable')
$script:TPT.Uris.Add($Uri)
throw 'Response status code does not indicate success: Forbidden (Forbidden).'
} }
            $null = Invoke-TPCollectAADPIM
            $raw = Get-TPRawData -Key 'AAD-PIMSchedules'
            (& $script:Mod { param($r) Get-TPPIMAvailability -Raw $r } $raw) | Should -Be 'NotAvailable'
            $raw.Data.PimLicense | Should -Not -Be 'Absent' -Because 'a 403 can be a missing permission; only Graph''s license code is evidence the tenant has no P2'
        }

        # A probe that answers 401, 403 or 404 leaves Success $true and
        # PIMAvailable $false. AAD-3.2 gated its "PIM not available" branch on
        # Success being false, so it never ran: AAD-3.2 went on to the role
        # checks and reported a standing admin as a Gap, while AAD-8.1 and
        # AAD-8.2 said "PIM not available" for the same probe. The owner's
        # decision (2026-12-13): a bare 401/403/404 is "PIM not available" on
        # all three.
        It 'a probe answering <Status> is "PIM not available" on AAD-3.2, AAD-8.1 and AAD-8.2, and AAD-3.2 runs no role check' -TestCases @(
            @{ Status = 'Forbidden';    Message = 'Response status code does not indicate success: Forbidden (Forbidden).' }
            @{ Status = 'NotFound';     Message = 'Response status code does not indicate success: NotFound (Not Found).' }
            @{ Status = 'Unauthorized'; Message = 'Response status code does not indicate success: Unauthorized (Unauthorized).' }
        ) {
            param($Status, $Message)
            Set-Scenario
            Set-ProbeError $Message
            Set-StandingAdmin
            $null = Invoke-TPCollectAADPIM
            $raw = Get-TPRawData -Key 'AAD-PIMSchedules'
            $raw.Success      | Should -BeTrue
            $raw.PIMAvailable | Should -BeFalse
            Test-TPControlAADNoPermanentAdmins; Test-TPControlAADPIMAlerts; Test-TPControlAADAccessReviews
            foreach ($cid in 'AAD-3.2', 'AAD-8.1', 'AAD-8.2') {
                $f = Find $cid
                $f.State  | Should -Be 'NotApplicable' -Because $cid
                $f.Detail | Should -Match 'PIM not available' -Because $cid
                # Only Graph's license code is evidence of no P2 (Get-TPPIMReadFailure):
                # a bare 401/403/404 names both causes, never the license alone.
                $f.Detail | Should -Not -Match 'PIM not available \(requires' -Because "$cid on a bare $Status"
                $f.Detail | Should -Match 'permission' -Because "$cid on a bare $Status can be a missing permission or reader role"
            }
            $f = Find 'AAD-3.2'
            $f.Detail | Should -Not -Match '(?<!Whether )PIM is available|permanent' -Because 'the role checks do not run when the probe says PIM is not available'
            @(Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-3.2' }).Count | Should -Be 1
        }

        # "PIM is available but no eligible ..." claimed PIM had answered. Only
        # a probe that answered (PIMAvailable $true) supports the Gap; a results
        # file that did not record availability is not assessed.
        It 'AAD-3.2 says PIM answered only when it did; an unrecorded probe with no eligible assignment is not assessed' {
            foreach ($avail in @($true, $null)) {
                Clear-TPState
                $envelope = [ordered]@{ CollectorId = 'AAD-PIMSchedules'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $true
                    Data = @{ EligibleSchedules = @(); ActiveSchedules = @(); SectionStatus = @{ EligibleSchedules = 'Collected'; ActiveSchedules = 'Collected' } } }
                if ($null -ne $avail) { $envelope['PIMAvailable'] = $avail }
                Set-TPRawData -Key 'AAD-PIMSchedules' -Data $envelope
                Set-TPRawData -Key 'AAD-DirectoryRoles' -Data @{ CollectorId = 'AAD-DirectoryRoles'; Success = $true
                    Data = @{ RoleAssignments = @(); SectionStatus = @{ RoleAssignments = 'Collected' } } }
                Test-TPControlAADNoPermanentAdmins
                $f = Find 'AAD-3.2'
                # The claim, not the question "whether PIM is available".
                $f.Detail | Should -Not -Match '(?<!Whether )PIM is available' -Because "PIMAvailable = '$avail'"
                if ($avail) {
                    $f.State  | Should -Be 'Gap'
                    $f.Detail | Should -Match 'PIM answered the eligibility read, but no eligible'
                } else {
                    $f.State  | Should -Be 'NotApplicable'
                    $f.Detail | Should -Match 'Whether PIM is available was not read'
                }
            }
        }

        # The collector starts PIMAvailable at $false, and an unexpected probe
        # error (not a 403 or 404) leaves it there with Success $false. That is
        # a failed read, not a tenant without P2: AAD-3.2, AAD-8.1 and AAD-8.2
        # all said "PIM not available (requires Entra P2)" for it.
        It 'an unexpected PIM probe failure is not read, never "PIM not available", on AAD-3.2, AAD-8.1 and AAD-8.2' {
            Set-Scenario
            & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
[CmdletBinding()]
param([string] $Uri, [string] $Method = 'GET', $Body, $Headers, [string] $OutputType = 'HashTable')
$script:TPT.Uris.Add($Uri)
throw 'Response status code does not indicate success: BadGateway (Bad Gateway).'
} }
            $null = Invoke-TPCollectAADPIM
            $raw = Get-TPRawData -Key 'AAD-PIMSchedules'
            $raw.Success      | Should -BeFalse
            $raw.PIMAvailable | Should -BeFalse
            Test-TPControlAADNoPermanentAdmins; Test-TPControlAADPIMAlerts; Test-TPControlAADAccessReviews
            foreach ($cid in 'AAD-3.2', 'AAD-8.1', 'AAD-8.2') {
                $f = Find $cid
                $f.State  | Should -Be 'NotApplicable' -Because $cid
                $f.Detail | Should -Not -Match 'PIM not available|requires Entra P2' -Because "$cid was not read, which is not a tenant without P2"
                $f.Detail | Should -Match 'not read|not collected' -Because $cid
            }
        }

        # The identity governance collector reads the PIM role management
        # policies AAD-3.3 to AAD-3.6 judge. On a tenant without P2 that list
        # answers the same 400 AadPremiumLicenseRequired (client probe,
        # 2026-12-12), and the four controls said "PIM policy data not
        # collected", a collection gap, for a tenant Graph said is unlicensed.
        It 'a role-policy read answered with Graph''s license code is "Not available due to licensing" on AAD-3.3 to AAD-3.6 (was: not collected)' {
            Set-Scenario
            Set-LicenseRequired400
            $null = Invoke-TPCollectAADIdentityGovernance
            $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
            $gov.Data.PimLicense | Should -Be 'Absent'
            $gov.Data.SectionStatus.PIMRolePolicies | Should -Be 'NotRun' -Because 'a tenant without the license has no policy to read, which is not a failed read'
            $gov.Data.SectionErrors['PIMRolePolicies'] | Should -Match 'HTTP 400 \(AadPremiumLicenseRequired\)'
            @(Get-TPExceptions | Where-Object { [string]$_.Source -like 'AAD-PIMPolic*' }).Count | Should -Be 0 -Because 'a tenant without the license is not a collection failure'
            Test-TPControlAADPIMMFA; Test-TPControlAADPIMJustification; Test-TPControlAADPIMApproval; Test-TPControlAADPIMDuration
            foreach ($cid in 'AAD-3.3', 'AAD-3.4', 'AAD-3.5', 'AAD-3.6') {
                $f = Find $cid
                $f.State  | Should -Be 'NotApplicable' -Because $cid
                $f.Detail | Should -Match '^Not available due to licensing:' -Because "$cid leads with what the reader needs"
                $f.Detail | Should -Match 'HTTP 400 \(AadPremiumLicenseRequired\)' -Because "$cid states the evidence that the tenant has no P2"
                $f.CurrentValue | Should -Be 'Not available due to licensing (Entra ID P2 or Entra ID Governance not held)' -Because $cid
                (& $script:Mod { param($d) (Get-TPFindingAdjustment -Detail $d).LicenseGated } $f.Detail) | Should -BeTrue -Because "$cid is license-gated, not a collection gap"
            }
        }

        It 'a role-policy read refused with 403 is not collected, names the status and claims no license' {
            Set-Scenario
            & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
[CmdletBinding()]
param([string] $Uri, [string] $Method = 'GET', $Body, $Headers, [string] $OutputType = 'HashTable')
$script:TPT.Uris.Add($Uri)
throw 'Response status code does not indicate success: Forbidden (Forbidden).'
} }
            $null = Invoke-TPCollectAADIdentityGovernance
            $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
            $gov.Data.PimLicense | Should -Not -Be 'Absent' -Because 'a 403 can be a missing permission; only Graph''s license code is evidence the tenant has no P2'
            $gov.Data.SectionStatus.PIMRolePolicies | Should -Be 'Failed'
            Test-TPControlAADPIMMFA; Test-TPControlAADPIMJustification; Test-TPControlAADPIMApproval; Test-TPControlAADPIMDuration
            foreach ($cid in 'AAD-3.3', 'AAD-3.4', 'AAD-3.5', 'AAD-3.6') {
                $f = Find $cid
                $f.State  | Should -Be 'NotApplicable' -Because $cid
                $f.Detail | Should -Not -Match 'licens' -Because "$cid was refused, which is not a tenant without P2"
                $f.Detail | Should -Match 'not collected' -Because $cid
                $f.Detail | Should -Match 'HTTP 403' -Because "$cid names the reason the collector recorded"
            }
        }

        It 'reads Data.PimLicense only through Test-TPPIMLicenseAbsent' {
            # One definition (CLAUDE.md): the collectors set PimLicense and one
            # function reads it; a second comparison is how two meanings of
            # "no PIM license" ship. A write (the member on the left of an
            # assignment, or a hashtable key) is allowed; any other mention
            # outside the reader's file is a second reader. The field is named
            # as a member, a key or a path ('Data.PimLicense'), never as part of
            # a word, so the reader's own name is not counted.
            $dirs = foreach ($d in 'Lib', 'Collectors', 'Evaluators', 'Publishers', 'Email-IR') { Join-Path $script:RepoRoot $d }
            $readers = foreach ($file in (Get-ChildItem -Path $dirs -Filter '*.ps1' -Recurse)) {
                if ($file.Name -eq 'Get-TPPIMAlertCatalog.ps1') { continue }
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
                $named = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -match '(^|\.)PimLicense$' }, $true)
                foreach ($node in $named) {
                    $parent  = $node.Parent
                    $isWrite = ($parent -is [System.Management.Automation.Language.HashtableAst]) -or
                               ($parent -is [System.Management.Automation.Language.MemberExpressionAst] -and
                                [object]::ReferenceEquals($parent.Member, $node) -and
                                $parent.Parent -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                                [object]::ReferenceEquals($parent.Parent.Left, $parent))
                    if (-not $isWrite) { "$($file.Name):$($node.Extent.StartLineNumber)" }
                }
            }
            @($readers) | Should -BeNullOrEmpty -Because 'Test-TPPIMLicenseAbsent is the one reader of Data.PimLicense'
        }
    }
}

Describe 'AAD-10.3 judges Defender XDR custom detection rules against the emergency access accounts' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
[CmdletBinding()]
param([string] $Uri, [string] $Method = 'GET', $Body, $Headers, [string] $OutputType = 'HashTable')
$script:TPT.Uris.Add($Uri)
if ($Uri -like '*/security/rules/detectionRules*') {
    if ($script:TPT.RuleError) { throw $script:TPT.RuleError }
    $r = @{ value = @($script:TPT.Rules) }
    if ($script:TPT.RulesEndless) { $r['@odata.nextLink'] = 'https://graph.microsoft.com/v1.0/security/rules/detectionRules?$select=id,displayName,status,queryCondition&$skip=1' }
    return $r
}
return @{ value = @() }
} }
        $script:Bg1 = '0d6f3c1e-1f0a-4c55-9a43-5f7e9b2a6c11'
        $script:Bg2 = '7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d'
        $script:Adm = '5b9e8d7c-6a5f-4e3d-2c1b-0a9f8e7d6c5b'
        $script:Forbidden = 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Authorization_RequestDenied","message":"SECRET-BODY-TEXT"}}'

        function script:Rule {
            param([string] $Id, [string] $Name, [string] $Status = 'enabled', [string] $Query, [switch] $NoQuery)
            $r = @{ '@odata.type' = '#microsoft.graph.security.detectionRule'; id = $Id; displayName = $Name; status = $Status
                    createdBy = 'secops@contoso.example'; schedule = @{ frequency = 'PT1H' } }
            if (-not $NoQuery) { $r['queryCondition'] = @{ queryText = $Query } }
            $r
        }
        function script:Set-Scenario {
            param($Rules = @(), $RuleError = $null, [switch] $RulesEndless, [switch] $NoExclusion)
            Clear-TPState
            $state = @{ Uris = [System.Collections.Generic.List[string]]::new(); Rules = @($Rules); RuleError = $RuleError; RulesEndless = [bool]$RulesEndless }
            & $script:Mod { param($s) $script:TPT = $s } $state
            $script:State = $state
            $ga = { param($id, $name, $upn, $src) @{ PrincipalId = $id; PrincipalDisplayName = $name; PrincipalUPN = $upn; PrincipalType = '#microsoft.graph.user'; RoleDefinitionName = 'Global Administrator'; IsPriv = $true; Source = $src; OnPremisesSyncEnabled = $null } }
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data ([ordered]@{ CollectorId = 'AAD-DirectoryRoles'; CollectedAt = '2026-12-10T00:00:00Z'; Success = $true
                Data = @{ AllPrivilegedAssignments = @(
                    (& $ga $script:Bg1 'Emergency One' 'bg1@contoso.example' 'permanent'),
                    (& $ga $script:Bg1 'Emergency One' 'bg1@contoso.example' 'eligible'),
                    (& $ga $script:Bg2 'Emergency Two' 'bg2@contoso.example' 'permanent'),
                    (& $ga $script:Adm 'Admin' 'admin@contoso.example' 'permanent')) } })
            $exclude = if ($NoExclusion) { @() } else { @($script:Bg1, $script:Bg2) }
            Set-TPRawData -Key 'AAD-CAPolicies' -Data ([ordered]@{ CollectorId = 'AAD-CAPolicies'; CollectedAt = '2026-12-10T00:00:00Z'; Success = $true
                Data = @{ Policies = @(@{ DisplayName = 'Require MFA for all users'; State = 'enabled'
                    Conditions = @{ Users = @{ IncludeUsers = @('All'); IncludeRoles = @(); ExcludeUsers = $exclude; ExcludeGroups = @() } }
                    GrantControls = @{ BuiltInControls = @('mfa') } }) } })
        }
        function script:Set-Consent {
            param([string[]] $Without)
            $all = @(& $script:Mod { Get-TPGraphScopeList })
            $g = @($all | Where-Object { $Without -notcontains $_ })
            & $script:Mod { param($g, $all) Set-TPGraphConsentState -Mode Delegated -GrantedScopes $g -RequestedScopes $all | Out-Null } $g $all
        }
        function script:Run-Gov { $null = Invoke-TPCollectAADIdentityGovernance; Test-TPControlAADBreakGlassMonitoring; @(Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-10.3' })[0] }
        function script:Uris([string] $Like) { @($script:State.Uris | Where-Object { $_ -like $Like }) }

        $script:ByUpn  = "SigninLogs`n| where UserPrincipalName =~ 'BG2@contoso.example'`n| project TimeGenerated, UserPrincipalName, IPAddress"
        $script:ById   = "AADSignInEventsBeta`n| where AccountObjectId == '$($script:Bg1)'"
        $script:Exclude = "AADSignInEventsBeta`n| where AccountObjectId !in (`n  '$($script:Bg1)',`n  '$($script:Bg2)')`n| where ErrorCode == 0"
    }

    It 'Satisfied when an enabled rule names every identified account, naming the rules' {
        Set-Scenario -Rules @((Rule 'bg-signin-1' 'Emergency account 1 sign-in' -Query $script:ById), (Rule 'bg-signin-2' 'Emergency account 2 sign-in' -Query $script:ByUpn))
        $f = Run-Gov
        $f.State  | Should -Be 'Satisfied'
        $f.Detail | Should -Match "Emergency One \(bg1@contoso\.example\) by 'Emergency account 1 sign-in'"
        $f.Detail | Should -Match "Emergency Two \(bg2@contoso\.example\) by 'Emergency account 2 sign-in'"
        $f.Detail | Should -Not -Match 'Admin \(admin@'
    }

    It 'Partial when some accounts are named in an enabled rule and others are not' {
        Set-Scenario -Rules @((Rule 'bg-signin-1' 'Emergency account 1 sign-in' -Query $script:ById), (Rule 'other' 'Office PowerShell' -Query "DeviceProcessEvents | where FileName == 'powershell.exe'"))
        $f = Run-Gov
        $f.State    | Should -Be 'Partial'
        $f.Severity | Should -Be 'High'
        $f.Detail   | Should -Match 'Not named in any enabled rule: Emergency Two'
        $f.Detail   | Should -Match 'Microsoft Sentinel analytics rules and Azure Monitor log search alert rules were not read'
    }

    It 'a rule that is not enabled does not count, and the Detail says so' {
        Set-Scenario -Rules @((Rule 'bg-signin-1' 'Emergency account 1 sign-in' -Query $script:ById), (Rule 'bg-signin-2' 'Emergency account 2 sign-in' -Status 'autoDisabled' -Query $script:ByUpn))
        $f = Run-Gov
        $f.State  | Should -Be 'Partial'
        $f.Detail | Should -Match "Emergency Two \(bg2@contoso\.example\) is named in 'Emergency account 2 sign-in' \(Defender XDR\), which is not enabled"
    }

    It 'never a Gap: no rule naming an account is not assessed, and the surfaces not read are named' {
        Set-Scenario -Rules @((Rule 'other' 'Office PowerShell' -Query "DeviceProcessEvents | where FileName == 'powershell.exe'"))
        $f = Run-Gov
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'Microsoft Sentinel analytics rules and Azure Monitor log search alert rules were not read'
        $f.Detail | Should -Match 'permitted to see'
    }

    It 'an account named only in an exclusion (!in across lines) is not counted as monitored' {
        Set-Scenario -Rules @((Rule 'failed-signins' 'Failed admin sign-ins' -Query $script:Exclude))
        $f = Run-Gov
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'only where the mention is not counted'
        $rule = (Get-TPRawData -Key 'AAD-IdentityGovernance').Data.DetectionRules[0]
        @($rule.MatchedPrincipalIds).Count | Should -Be 0
        @($rule.NotCountedPrincipalIds) | Should -Contain $script:Bg1
    }

    It 'a 403 is a Failed section naming CustomDetection.Read.All, read once, with no other endpoint tried' {
        Set-Scenario -RuleError $script:Forbidden
        Set-Consent -Without 'CustomDetection.Read.All'
        $f = Run-Gov
        $raw = Get-TPRawData -Key 'AAD-IdentityGovernance'
        $raw.Data.SectionStatus.DetectionRules | Should -Be 'Failed'
        $raw.Data.SectionErrors.DetectionRules | Should -Match 'HTTP 403 \(Authorization_RequestDenied\).*CustomDetection\.Read\.All.*Security Reader or Global Reader'
        ($raw | ConvertTo-Json -Depth 8) | Should -Not -Match 'SECRET-BODY-TEXT'
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match ([regex]::Escape('has not granted admin consent for the CustomDetection.Read.All'))
        (Uris '*/security/*').Count | Should -Be 1
    }

    It 'no account identified: the rules are not read and the control is not assessed' {
        Set-Scenario -NoExclusion -Rules @((Rule 'bg-signin-1' 'Emergency account 1 sign-in' -Query $script:ById))
        $f = Run-Gov
        $raw = Get-TPRawData -Key 'AAD-IdentityGovernance'
        $raw.Data.SectionStatus.DetectionRules | Should -Be 'NotRun'
        (Uris '*/security/rules/*').Count | Should -Be 0
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'No emergency access account was identified'
    }

    It 'a rule list cut at the page cap is never a pass, and stops at five requests' {
        Set-Scenario -RulesEndless -Rules @((Rule 'bg-signin-1' 'Emergency account 1 sign-in' -Query $script:ById), (Rule 'bg-signin-2' 'Emergency account 2 sign-in' -Query $script:ByUpn))
        $f = Run-Gov
        (Get-TPRawData -Key 'AAD-IdentityGovernance').Data.SectionStatus.DetectionRules | Should -Be 'Truncated'
        (Uris '*/security/rules/detectionRules*').Count | Should -Be 5
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'cut at the page cap'
    }

    It 'a rule whose query was not returned blocks a Partial' {
        Set-Scenario -Rules @((Rule 'bg-signin-1' 'Emergency account 1 sign-in' -Query $script:ById), (Rule 'hidden' 'Hidden rule' -NoQuery))
        $f = Run-Gov
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'query of one or more rules was not returned'
    }

    It 'keeps no query text, selects only the fields it uses and sends no account in the request' {
        Set-Scenario -Rules @((Rule 'bg-signin-1' 'Emergency account 1 sign-in' -Query $script:ById), (Rule 'bg-signin-2' 'Emergency account 2 sign-in' -Query $script:ByUpn))
        $null = Run-Gov
        $uri = @(Uris '*/security/rules/detectionRules*')
        $uri.Count | Should -Be 1
        $uri[0] | Should -Be 'https://graph.microsoft.com/v1.0/security/rules/detectionRules?$select=id,displayName,status,queryCondition'
        foreach ($u in $script:State.Uris) { $u | Should -Not -Match 'bg1@|bg2@|contoso\.example' }
        $data = (Get-TPRawData -Key 'AAD-IdentityGovernance').Data
        $json = $data.DetectionRules | ConvertTo-Json -Depth 6
        $json | Should -Not -Match 'queryText|queryCondition|SigninLogs|AADSignInEventsBeta|bg2@contoso|secops@'
        @($data.DetectionRules[0].Keys) -join ',' | Should -Be 'Id,DisplayName,Status,QueryRead,MatchedPrincipalIds,NotCountedPrincipalIds'
        $want = @($script:Bg1, $script:Bg2) | Sort-Object
        @($data.DetectionRulesCheckedIds | Sort-Object) | Should -Be $want
    }

    It 'a results file from before the read is not assessed' {
        Clear-TPState
        Set-TPRawData -Key 'AAD-IdentityGovernance' -Data ([ordered]@{ CollectorId = 'AAD-IdentityGovernance'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $true
            Data = @{ BreakGlassIndicators = @(@{ PrincipalId = $script:Bg1; DisplayName = 'Emergency One'; UPN = 'bg1@contoso.example'; CAExcluded = $true; Synced = $false })
                      SectionStatus = @{ BreakGlassIndicators = 'Collected' } } })
        Test-TPControlAADBreakGlassMonitoring
        $f = @(Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-10.3' })[0]
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match 'were not read: this results file predates the read'
    }
}

Describe 'Get-TPQueryAccountMention reads a mention as monitoring only in a positive condition' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        function script:M([string] $q) { & $script:Mod { param($q) Get-TPQueryAccountMention -QueryText $q -Terms @('bg@contoso.example', '0d6f3c1e-1f0a-4c55-9a43-5f7e9b2a6c11') } $q }
    }
    It '<Name>' -TestCases @(
        @{ Name = 'equality on the UPN, any case';           Q = "SigninLogs | where UserPrincipalName =~ 'BG@contoso.example'"; Want = 'Named' }
        @{ Name = 'equality on the object ID';               Q = "AADSignInEventsBeta | where AccountObjectId == '0d6f3c1e-1f0a-4c55-9a43-5f7e9b2a6c11'"; Want = 'Named' }
        @{ Name = 'in a positive in~ list';                  Q = "X | where AccountUpn in~ ('a@x.com','bg@contoso.example')"; Want = 'Named' }
        @{ Name = 'after an and that follows an exclusion';  Q = "X | where AccountUpn != 'a@x.com' and AccountUpn =~ 'bg@contoso.example'"; Want = 'Named' }
        @{ Name = 'a !in list split across lines';           Q = "X`n| where AccountUpn !in~ (`n 'a@x.com',`n 'bg@contoso.example')"; Want = 'NotCounted' }
        @{ Name = 'inside not( a or b )';                    Q = "X | where not(AccountUpn == 'a@x.com' or AccountUpn == 'bg@contoso.example')"; Want = 'NotCounted' }
        @{ Name = 'a let binding whose use is not followed'; Q = "let bg = dynamic(['bg@contoso.example']);`nX | where AccountUpn !in (bg)"; Want = 'NotCounted' }
        @{ Name = 'a longer domain is another account';      Q = "X | where AccountUpn == 'bg@contoso.example.test'"; Want = 'None' }
        @{ Name = 'a whole-line comment is ignored';         Q = "// bg@contoso.example`nX | where AccountUpn == 'other@contoso.example'"; Want = 'None' }
    ) {
        M $Q | Should -Be $Want
    }
}
