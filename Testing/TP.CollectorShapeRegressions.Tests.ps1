#Requires -Version 7.0
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
#
# TP.CollectorShapeRegressions.Tests.ps1
# TenantPosture
#
# Regression pins for a live-tenant run (2026-09-24, contoso tenant) that hit the
# exact "Microsoft APIs OMIT optional properties" StrictMode landmine
# TP.ExternalShapes.Tests.ps1 exists to prevent, in three collectors the
# static guard doesn't reach because the reads are single-level (bare
# `$_.Key`), not the nested `$_.a.b` pattern that guard scans for:
#
#   - Invoke-TPCollectDefender: Get-SafeAttachmentPolicy /
#     Get-SafeLinksPolicy rows omitting IsDefault/OperationMode threw and
#     landed DEF-1.1/DEF-1.2/DEF-4.7 in State='Error' on a live tenant.
#   - Invoke-TPCollectEXOMailboxConfig: Get-DkimSigningConfig rows omitting
#     Selector1 threw the same way.
#   - Invoke-TPCollectM365Copilot: Measure-Object -Property on
#     [ordered]@{} rows threw "Cannot process argument ... ConsumedUnits" —
#     a different bug (Measure-Object -Property reads the ETS/Get-Member
#     adapter, which does not expose Hashtable keys), same live symptom
#     class (a Critical/High collector section dying instead of degrading).
#
# Fixtures below carry the OMISSION shape — a policy/config object that
# simply does not have the field — never a $null-valued field, per the
# ExternalShapes suite's own rule: a fixture that sets the property to
# $null passes against the broken code.

Describe 'Collector shape regressions — live-tenant-confirmed omissions' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        # ExchangeOnlineManagement isn't installed in this test environment, so
        # Pester's Mock -ModuleName has nothing to shim over — Get-Command must
        # resolve the name before a mock can be attached. Stub them out first;
        # each Mock below then replaces the stub for the duration of its test.
        $script:CreatedStubs = @()
        foreach ($cmd in @(
            'Get-SafeAttachmentPolicy', 'Get-SafeAttachmentRule',
            'Get-SafeLinksPolicy', 'Get-SafeLinksRule',
            'Get-AntiPhishPolicy', 'Get-AntiPhishRule',
            'Get-MalwareFilterPolicy', 'Get-DkimSigningConfig'
        )) {
            if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
                Set-Item -Path "function:global:$cmd" -Value { @() }
                $script:CreatedStubs += $cmd
            }
        }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    }

    # The stubs are GLOBAL; left behind they make later suites see Exchange
    # cmdlets that "succeed" with nothing (it made SectionHonesty fail when
    # run after this file). The Function provider ignores a scope qualifier on
    # Remove-Item: "function:global:<name>" names no item, so it removed nothing
    # and, with SilentlyContinue, said nothing; every later suite saw the stubs.
    # A plain provider path removes the nearest definition, which here is the
    # global stub (the mocks are gone by AfterAll).
    AfterAll {
        foreach ($cmd in $script:CreatedStubs) { Remove-Item -LiteralPath "Function:\$cmd" -ErrorAction SilentlyContinue }
        foreach ($cmd in $script:CreatedStubs) {
            if (Get-Command $cmd -CommandType Function -ErrorAction SilentlyContinue) { throw "TP.CollectorShapeRegressions left the global stub '$cmd' behind." }
        }
    }

    Context 'Invoke-TPCollectDefender — Safe Attachments / Safe Links rows omitting fields' {

        BeforeEach {
            # A row shaped like the live tenant's Get-SafeAttachmentPolicy /
            # Get-SafeLinksPolicy return: no IsDefault, no OperationMode.
            # Omitted, not $null — see file header.
            Mock -CommandName Get-SafeAttachmentPolicy -ModuleName TenantPosture -MockWith {
                @([pscustomobject]@{ Name = 'Default'; Enable = $true; Action = 'Block' })
            }
            Mock -CommandName Get-SafeAttachmentRule -ModuleName TenantPosture -MockWith { @() }
            # Full realistic shape for every OTHER field the collector reads —
            # only IsDefault is omitted, matching what was actually observed
            # (Get-SafeLinksPolicy's return was otherwise intact). A fixture
            # that omits fields nothing has ever shown missing would just be
            # testing the fixture, not the bug.
            Mock -CommandName Get-SafeLinksPolicy -ModuleName TenantPosture -MockWith {
                @([pscustomobject]@{
                    Name = 'Default'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true
                    EnableSafeLinksForOffice = $true; ScanUrls = $true; EnableForInternalSenders = $true
                    AllowClickThrough = $false; TrackClicks = $true; DisableUrlRewrite = $false
                    DeliverMessageAfterScan = $true
                })
            }
            Mock -CommandName Get-SafeLinksRule -ModuleName TenantPosture -MockWith { @() }
            Mock -CommandName Get-AntiPhishPolicy -ModuleName TenantPosture -MockWith {
                @([pscustomobject]@{
                    Name = 'Default'; Enabled = $true; EnableMailboxIntelligence = $true
                    EnableMailboxIntelligenceProtection = $true; EnableOrganizationDomainsProtection = $true
                    EnableTargetedUserProtection = $true; EnableSimilarUsersSafetyTips = $true
                    EnableSimilarDomainsSafetyTips = $true; EnableUnusualCharactersSafetyTips = $true
                    EnableSpoofIntelligence = $true; EnableFirstContactSafetyTips = $true
                    EnableUnauthenticatedSender = $true; EnableViaTag = $true; HonorDmarcPolicy = $true
                    PhishThresholdLevel = 3; TargetedUserProtectionAction = 'Quarantine'
                    TargetedDomainProtectionAction = 'Quarantine'; MailboxIntelligenceProtectionAction = 'Quarantine'
                    SpoofQuarantineTag = 'AdminOnlyAccessPolicy'; TargetedUsersToProtect = @(); TargetedDomainsToProtect = @()
                })
            }
            Mock -CommandName Get-AntiPhishRule -ModuleName TenantPosture -MockWith { @() }
            Mock -CommandName Get-MalwareFilterPolicy -ModuleName TenantPosture -MockWith {
                @([pscustomobject]@{
                    Name = 'Default'; EnableFileFilter = $true; FileTypes = @('exe')
                    EnableInternalSenderAdminNotifications = $false
                })
            }
        }

        It 'does not throw and reports SafeAttachments Available when IsDefault/OperationMode are omitted' {
            $result = Invoke-TPCollectDefender
            $result.Data['SafeAttachments'].Available | Should -Be $true
            # An omitted IsDefault is not read ($null), never "not the default" (unknown-as-a-value).
            $result.Data['SafeAttachments'].Policies[0].IsDefault     | Should -Be $null
            $result.Data['SafeAttachments'].Policies[0].OperationMode | Should -Be 'Delay'
            $result.Data['SafeAttachments'].EnabledNonDefaultCount    | Should -Be 1
        }

        It 'does not throw and reports SafeLinks Available when IsDefault is omitted' {
            $result = Invoke-TPCollectDefender
            $result.Data['SafeLinks'].Available | Should -Be $true
            $result.Data['SafeLinks'].Policies[0].IsDefault        | Should -Be $null
            $result.Data['SafeLinks'].EnabledNonDefaultCount       | Should -Be 1
        }

        It 'does not throw and reports AntiPhishing/MalwareFilter Available when IsDefault is omitted' {
            $result = Invoke-TPCollectDefender
            $result.Data['AntiPhishing'].Available  | Should -Be $true
            $result.Data['AntiPhishing'].Policies[0].IsDefault | Should -Be $null
            $result.Data['MalwareFilter'].Available | Should -Be $true
            $result.Data['MalwareFilter'].Policies[0].IsDefault | Should -Be $null
        }
    }

    Context 'Invoke-TPCollectEXOMailboxConfig — DKIM config row omitting Selector1' {

        BeforeEach {
            # Only the DKIM cmdlet is mocked; every other section's cmdlets are
            # unavailable in this environment and fail into their own
            # try/catch (SectionStatus = 'Failed'), which is exactly how a
            # real tenant missing a scope/license degrades — it does not
            # affect whether the DKIM section itself throws.
            Mock -CommandName Get-DkimSigningConfig -ModuleName TenantPosture -MockWith {
                @([pscustomobject]@{ Domain = 'contoso.com'; Status = 'Valid' })
            }
        }

        It 'does not throw and reports DkimSigningConfigs Collected when Selector1/Selector2 are omitted' {
            $result = Invoke-TPCollectEXOMailboxConfig
            $result.Data.SectionStatus.DkimSigningConfigs | Should -Be 'Collected'
            $result.Data.DkimSigningConfigs[0].Selector1   | Should -Be ''
            $result.Data.DkimSigningConfigs[0].Selector2   | Should -Be ''
            $result.Data.DkimSigningConfigs[0].Domain      | Should -Be 'contoso.com'
        }
    }

    Context 'Invoke-TPCollectM365Copilot — Measure-Object over ordered-hashtable SKU rows' {

        BeforeEach {
            Mock -CommandName Invoke-TPGraphRequest -ModuleName TenantPosture -MockWith {
                @{
                    value = @(
                        @{ skuId = 'sku-1'; skuPartNumber = 'Microsoft_365_Copilot'; consumedUnits = 5; prepaidUnits = @{ enabled = 10 }; servicePlans = @() }
                        @{ skuId = 'sku-2'; skuPartNumber = 'Microsoft_365_Copilot_Addon'; consumedUnits = 3; prepaidUnits = @{ enabled = 4 }; servicePlans = @() }
                    )
                }
            }
        }

        It 'does not throw "Cannot process argument ConsumedUnits" and sums the consumed units correctly' {
            # The sum of consumed units is a seat measurement, not a count of
            # accounts (one account can hold seats on two SKUs), so it lives in
            # LicensingMeasurements.SkuConsumedUnits; CopilotLicensedUserCount is
            # the number of distinct accounts from a complete user enumeration.
            $result = Invoke-TPCollectM365Copilot
            $result.Data.LicensedSkus.Count                              | Should -Be 2
            $result.Data.LicensingMeasurements.SkuConsumedUnits.Value    | Should -Be 8
            $result.Data.LicensingMeasurements.SkuConsumedUnits.Completeness | Should -Be 'Complete'
            $result.Data.LicensingMeasurements.PurchasedSeats.Value      | Should -Be 14
            $result.Errors -join ' ' | Should -Not -Match 'ConsumedUnits'
        }
    }
}
