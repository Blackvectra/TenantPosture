#Requires -Version 7.6
#
# TP.GraphConsent.Tests.ps1
# TenantPosture
#
# AAD-8.1, AAD-8.2, AAD-10.3, AAD-11.3, DEF-4.6 and the Tier 2 reads (AAD-17.7,
# AAD-17.8, AAD-17.9, INT-4.5, PPL-3.6) need a Graph permission that each client
# tenant must consent to once. Without it they reported a generic "not
# collected" that did not say which permission, why, or how to fix it.
# Connect-TPServices now records the token's granted scopes, and these
# controls name the missing consent — but ONLY when the granted list was
# actually read. No record, or an empty list, is "unknown" and keeps the
# generic message: absence of evidence is never evidence.

Describe 'Graph consent is named, never guessed' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:AllScopes = @(& $script:Mod { Get-TPGraphScopeList })

        function script:Set-Consent {
            param([string[]]$Granted, [string]$Mode = 'Delegated')
            & $script:Mod { param($g, $m, $all) Set-TPGraphConsentState -Mode $m -GrantedScopes $g -RequestedScopes $all | Out-Null } $Granted $Mode $script:AllScopes
        }
        function script:Set-Unreadable {
            # The PIM alert reads and the detection-rule read failed (a 403
            # leaves them Failed); the break-glass account they match is known.
            Set-TPRawData -Key 'AAD-PIMSchedules' -Data ([ordered]@{
                CollectorId = 'AAD-PIM'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $true
                PIMAvailable = $true; AccessReviewsCollected = $false
                Data = @{ AccessReviews = @(); PIMAlertConfigurations = $null; PIMAlerts = $null
                          SectionStatus = @{ PIMAlertConfigurations = 'Failed'; PIMAlerts = 'Failed' } } })
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data ([ordered]@{
                CollectorId = 'AAD-IdentityGovernance'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $true
                Data = @{
                    BreakGlassIndicators = @(@{ PrincipalId = '0d6f3c1e-1f0a-4c55-9a43-5f7e9b2a6c11'; DisplayName = 'Emergency 1'; UPN = 'bg1@contoso.example'; CAExcluded = $true; Synced = $false })
                    DetectionRules = $null; DetectionRulesCheckedIds = @()
                    SectionStatus = @{ BreakGlassIndicators = 'Collected'; DetectionRules = 'Failed' } } })
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data ([ordered]@{
                CollectorId = 'AAD-AuthPolicies'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $true
                Data = @{ Domains = @(@{ Id = 'fed.contoso.example'; AuthenticationType = 'Federated' }); DomainFederation = @()
                          SectionStatus = @{ Domains = 'Collected'; DomainFederation = 'Failed' } } })
            Set-TPRawData -Key 'AAD-DirectorySettings' -Data ([ordered]@{
                CollectorId = 'AAD-DirectorySettings'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $true
                Data = @{ AppsAndServices = $null; Forms = $null; SectionStatus = @{ AppsAndServices = 'Failed'; Forms = 'Failed' } } })
            Set-TPRawData -Key 'Intune-DeviceCompliance' -Data ([ordered]@{
                CollectorId = 'Intune-DeviceCompliance'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $true
                Data = @{ ApprovalPolicies = $null; SectionStatus = @{ ApprovalPolicies = 'Failed' } } })
            Set-TPRawData -Key 'M365Copilot' -Data ([ordered]@{
                CollectorId = 'M365Copilot'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $true
                Data = @{ WebSearchSetting = $null; SectionStatus = @{ WebSearchSetting = 'Failed' } } })
            Set-TPRawData -Key 'Defender-Policies' -Data ([ordered]@{
                CollectorId = 'Defender'; CollectedAt = '2026-09-24T00:00:00Z'; Success = $true
                Data = @{ AttackSimulations = @{ Available = $false } } })
        }
        function script:Get-Detail([string]$Fn, [string]$Cid) {
            & $Fn | Out-Null
            @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0]
        }
    }

    BeforeEach { Clear-TPState; Set-Unreadable }

    $cases = @(
        @{ Cid = 'AAD-8.2';  Fn = 'Test-TPControlAADAccessReviews';          Scope = 'AccessReview.Read.All' }
        @{ Cid = 'AAD-11.3'; Fn = 'Test-TPControlAADRiskyServicePrincipals'; Scope = 'IdentityRiskyServicePrincipal.Read.All' }
        @{ Cid = 'DEF-4.6';  Fn = 'Test-TPControlDefenderAttackSim';         Scope = 'AttackSimulation.Read.All' }
        @{ Cid = 'AAD-8.1';  Fn = 'Test-TPControlAADPIMAlerts';              Scope = 'RoleManagementAlert.Read.Directory' }
        @{ Cid = 'AAD-10.3'; Fn = 'Test-TPControlAADBreakGlassMonitoring';   Scope = 'CustomDetection.Read.All' }
        @{ Cid = 'AAD-17.7'; Fn = 'Test-TPControlFederatedDomainsReviewed';  Scope = 'Domain-InternalFederation.Read.All' }
        @{ Cid = 'AAD-17.8'; Fn = 'Test-TPControlOrgUserOwnedApps';          Scope = 'OrgSettings-AppsAndServices.Read.All' }
        @{ Cid = 'AAD-17.9'; Fn = 'Test-TPControlOrgFormsPhishingScan';      Scope = 'OrgSettings-Forms.Read.All' }
        @{ Cid = 'INT-4.5';  Fn = 'Test-TPControlIntuneMultiAdminApproval';  Scope = 'DeviceManagementRBAC.Read.All' }
        @{ Cid = 'PPL-3.6';  Fn = 'Test-TPControlCopilotWebSearchSetting';   Scope = 'CopilotPolicySettings.Read' }
    )
    # CopilotPolicySettings.Read is delegated only (Learn: "Application: Not
    # supported"); an app-only run reports the section NotRun, never a consent gap.
    $appCases = @($cases | Where-Object { $_.Cid -ne 'PPL-3.6' })

    It '<Cid>: names the missing consent and how to fix it when the token lacks <Scope>' -TestCases $cases {
        Set-Consent -Granted @($script:AllScopes | Where-Object { $_ -ne $Scope })
        $f = Get-Detail $Fn $Cid
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Match ([regex]::Escape("has not granted admin consent for the $Scope"))
        $f.Detail | Should -Match 'Grant-TPGraphConsent\.ps1'
        $f.Detail | Should -Match 'not a pass'
    }

    It '<Cid>: app-only mode points at the app registration, not the delegated script' -TestCases $appCases {
        Set-Consent -Mode AppOnly -Granted @('Directory.Read.All')
        $f = Get-Detail $Fn $Cid
        $f.Detail | Should -Match 'APPLICATION permission'
        $f.Detail | Should -Not -Match 'Grant-TPGraphConsent'
    }

    It '<Cid>: keeps the generic message when the scope WAS granted (the cause is elsewhere, e.g. licensing)' -TestCases $cases {
        Set-Consent -Granted $script:AllScopes
        (Get-Detail $Fn $Cid).Detail | Should -Not -Match 'has not granted admin consent'
    }

    It '<Cid>: never claims missing consent when the granted list is unknown' -TestCases $cases {
        (Get-Detail $Fn $Cid).Detail | Should -Not -Match 'has not granted admin consent' -Because 'no Graph-Consent record at all'
        Set-Consent -Granted @()
        (Get-Detail $Fn $Cid).Detail | Should -Not -Match 'has not granted admin consent' -Because 'an empty scope list is unknown, not "nothing granted"'
    }

    It '<Cid>: the consent-missing finding keeps its framework citations' -TestCases $cases {
        Set-Consent -Granted @('Directory.Read.All')
        (@((Get-Detail $Fn $Cid).FrameworkIds) -join ' ') | Should -Match 'NIST:'
    }

    It 'PPL-3.6 in an app-only run never advises an application permission that does not exist' {
        Set-Consent -Mode AppOnly -Granted @('Directory.Read.All')
        (Get-Detail 'Test-TPControlCopilotWebSearchSetting' 'PPL-3.6').Detail | Should -Not -Match 'APPLICATION permission'
    }

    It 'the scope-to-control map covers exactly the consent controls' {
        $map = @(& $script:Mod { Get-TPConsentScopeMap })
        ($map.ControlId | Sort-Object) -join ',' | Should -Be 'AAD-10.3,AAD-11.3,AAD-17.7,AAD-17.8,AAD-17.9,AAD-8.1,AAD-8.2,DEF-4.6,INT-4.5,PPL-3.6'
        foreach ($m in $map) { $script:AllScopes | Should -Contain $m.Scope }
    }

    It 'app-only adds the application-only permission and the five device registration controls it blocks' {
        $map = @(& $script:Mod { Get-TPConsentScopeMap -Mode AppOnly })
        ($map.ControlId | Sort-Object) -join ',' | Should -Be 'AAD-10.3,AAD-11.3,AAD-16.3,AAD-16.4,AAD-16.5,AAD-16.6,AAD-16.7,AAD-17.7,AAD-17.8,AAD-17.9,AAD-8.1,AAD-8.2,DEF-4.6,INT-4.5'
        $map.Scope | Should -Not -Contain 'CopilotPolicySettings.Read' -Because 'it has no application permission'
        $app = @(& $script:Mod { Get-TPAppPermissionList })
        foreach ($m in $map) { $app | Should -Contain $m.Scope -Because 'app-only onboarding grants every scope it compares' }
        $script:AllScopes | Should -Not -Contain 'Policy.Read.DeviceConfiguration' -Because 'a delegated token reads the policy under Policy.Read.All'
        $script:AllScopes | Should -Contain 'Policy.Read.All'
    }

    It 'the missing list reaches the console as scope names, not "System.Object[]"' {
        # Connect-TPServices wraps the call in @(); a function that returned
        # ,$missing handed it a one-element array holding the array, so the
        # console printed System.Object[] and the blocked-control line (which
        # matches scope names) never printed at all.
        $granted = @($script:AllScopes | Where-Object { $_ -ne 'AccessReview.Read.All' -and $_ -ne 'AttackSimulation.Read.All' })
        # Joined inside module scope, exactly as Connect-TPServices does:
        # returning the array out of the scriptblock would unroll it and hide the bug.
        $line = & $script:Mod { param($g, $all)
            $m = @(Set-TPGraphConsentState -Mode Delegated -GrantedScopes $g -RequestedScopes $all)
            "$($m.Count)|$(($m | Sort-Object) -join ', ')" } $granted $script:AllScopes
        $line | Should -Be '2|AccessReview.Read.All, AttackSimulation.Read.All'
        $connect = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib/Connect-TPServices.ps1') -Raw
        $connect | Should -Match '\$missingScopes = @\(Set-TPGraphConsentState'
    }

    It 'app-only onboarding (certificate app and managed identity) requests the five consent permissions' {
        # One list, Lib/Get-TPAppPermissionList.ps1, feeds both onboarding scripts.
        $perms = @(& $script:Mod { Get-TPAppPermissionList })
        foreach ($s in 'IdentityRiskyServicePrincipal.Read.All', 'AttackSimulation.Read.All', 'AccessReview.Read.All', 'RoleManagementAlert.Read.Directory', 'CustomDetection.Read.All') {
            $perms | Should -Contain $s
        }
        foreach ($file in 'Onboard/Register-TPTenantApp.ps1', 'Onboard/Grant-TPManagedIdentityAccess.ps1') {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot $file) -Raw
            $src | Should -Match 'Get-TPAppPermissionList' -Because "$file must request the shared list, not a copy"
        }
    }

    It 'the application permission list asks only to read' {
        $perms = @(& $script:Mod { Get-TPAppPermissionList })
        $perms.Count | Should -BeGreaterThan 0
        # ReadBasic (LAPS, BitLocker) is narrower than Read: metadata only, never the secret.
        $perms | Where-Object { $_ -notmatch '\.Read(Basic)?(\.|$)' } | Should -BeNullOrEmpty
        $perms | Should -Not -Contain 'CopilotPolicySettings.Read' -Because 'Learn lists no application permission for it'
    }

    It 'the delegated list asks only to read, and the PIM alert and detection rule reads use the Read permissions' {
        $script:AllScopes | Where-Object { $_ -notmatch '\.Read(Basic)?(\.|$)' } | Should -BeNullOrEmpty
        foreach ($s in 'DeviceLocalCredential.ReadBasic.All', 'BitlockerKey.ReadBasic.All') { $script:AllScopes | Should -Contain $s -Because 'the Basic variants never return a password or a recovery key' }
        foreach ($s in 'RoleManagementAlert.Read.Directory', 'CustomDetection.Read.All') { $script:AllScopes | Should -Contain $s }
        foreach ($list in @($script:AllScopes), @(& $script:Mod { Get-TPAppPermissionList })) {
            $list | Where-Object { $_ -match '^(RoleManagementAlert|CustomDetection)\.ReadWrite' } | Should -BeNullOrEmpty
        }
    }

    It 'Grant-TPGraphConsent.ps1 only signs in and reads — no Graph write cmdlets' {
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Grant-TPGraphConsent.ps1') -Raw
        $src | Should -Not -Match '\b(New|Update|Remove|Set)-Mg'
        $src | Should -Not -Match 'Invoke-(MgGraphRequest|RestMethod|WebRequest)'
        $src | Should -Match 'Get-TPGraphScopeList'
    }

    # Found by tracing the reads against Microsoft Learn ("Get
    # deviceRegistrationPolicy", Permissions): the application permission is
    # Policy.Read.DeviceConfiguration; Policy.Read.All is listed for delegated
    # access only. App-only and managed-identity runs requested neither, so
    # AAD-16.3 to AAD-16.7 fell to a generic "not collected".
    Context 'device registration policy (AAD-16.3 to AAD-16.7)' {
        BeforeEach {
            Set-TPRawData -Key 'AAD-DirectorySettings' -Data ([ordered]@{
                CollectorId = 'AAD-DirectorySettings'; CollectedAt = '2026-12-10T00:00:00Z'; Success = $true
                Data = [ordered]@{
                    SectionStatus = [ordered]@{ AuthorizationPolicy = 'Collected'; GroupSettings = 'Collected'; DeviceRegistrationPolicy = 'Failed' }
                    SectionErrors = [ordered]@{ DeviceRegistrationPolicy = 'Response status code does not indicate success: Forbidden (Forbidden).' }
                } })
        }
        $dr = @(
            @{ Cid = 'AAD-16.3'; Fn = 'Test-TPControlEntraDeviceJoinRestricted' }
            @{ Cid = 'AAD-16.4'; Fn = 'Test-TPControlEntraDeviceQuota' }
            @{ Cid = 'AAD-16.5'; Fn = 'Test-TPControlEntraJoinGlobalAdminLocalAdmin' }
            @{ Cid = 'AAD-16.6'; Fn = 'Test-TPControlEntraJoinRegisteringUserLocalAdmin' }
            @{ Cid = 'AAD-16.7'; Fn = 'Test-TPControlEntraLapsEnabled' }
        )
        It '<Cid>: an app-only token without the permission names it and the app registration fix' -TestCases $dr {
            Set-Consent -Mode AppOnly -Granted @('Directory.Read.All', 'Policy.Read.All')
            $f = Get-Detail $Fn $Cid
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match ([regex]::Escape('has not granted admin consent for the Policy.Read.DeviceConfiguration'))
            $f.Detail | Should -Match 'APPLICATION permission'
        }
        It '<Cid>: a delegated token never blames that permission (Policy.Read.All covers the read)' -TestCases $dr {
            Set-Consent -Granted @($script:AllScopes)
            (Get-Detail $Fn $Cid).Detail | Should -Not -Match 'Policy\.Read\.DeviceConfiguration'
        }
        It '<Cid>: an app-only token that holds it keeps the generic section message' -TestCases $dr {
            Set-Consent -Mode AppOnly -Granted @('Directory.Read.All', 'Policy.Read.DeviceConfiguration')
            (Get-Detail $Fn $Cid).Detail | Should -Not -Match 'has not granted admin consent'
        }
        It 'the app-only sign-in record lists it as missing; a delegated one does not' {
            $m = @(& $script:Mod { @(Set-TPGraphConsentState -Mode AppOnly -GrantedScopes @('Directory.Read.All') -RequestedScopes @()) })
            $m | Should -Contain 'Policy.Read.DeviceConfiguration'
            $d = @(& $script:Mod { param($all) @(Set-TPGraphConsentState -Mode Delegated -GrantedScopes $all -RequestedScopes $all) } $script:AllScopes)
            $d | Should -Not -Contain 'Policy.Read.DeviceConfiguration'
        }
    }
}
