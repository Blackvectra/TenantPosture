#Requires -Version 7.6
#
# TP.Tier2GraphReads.Tests.ps1
# TenantPosture
#
# Pins the seven Graph reads added with the seven least-privilege scopes, and the
# judgments built on them. Each case drives the REAL collector with a stand-in for
# Invoke-TPGraphRequest (Get-TPGraphAllPages calls it too) that returns the shape
# Microsoft Learn documents, then runs the real evaluator:
#
#   * /domains/{id}/federationConfiguration (Domain-InternalFederation.Read.All):
#     AAD-17.7 is advisory. It lists each federated domain with its issuer, MFA
#     behavior and signing certificate expiry, and it never scores.
#   * beta /admin/appsAndServices and /admin/forms (OrgSettings-*.Read.All): AAD-17.8
#     (CIS 1.3.4) and AAD-17.9 (CIS 1.3.5). Learn's example wraps the object in
#     "value"; a plain object is accepted too. A value not returned is not assessed.
#   * beta /deviceManagement/operationApprovalPolicies (DeviceManagementRBAC.Read.All):
#     INT-4.5 is a Gap with no policy, Partial without both wipe-class actions and
#     scripts, Satisfied with both; a failed read is not assessed.
#   * /directory/deviceLocalCredentials and /informationProtection/bitlocker/recoveryKeys
#     (ReadBasic): counts added as evidence to AAD-16.7 and AAD-16.8; no device name
#     reaches the raw data, and the verdict is unchanged.
#   * beta /copilot/admin/policySettings/microsoft.copilot.allowwebsearch
#     (CopilotPolicySettings.Read, delegated only): PPL-3.6 is advisory, and an
#     app-only run never calls it (NotRun, reason SignInMode).
#
# Data keys: AAD-AuthPolicies, AAD-DirectorySettings, Intune-DeviceCompliance, M365Copilot.

Describe 'Tier 2 Graph reads (federation, org settings, Multi Admin Approval, LAPS/BitLocker evidence, Copilot web search)' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'

        # Stand-in responses are keyed by -like pattern; '?' is a wildcard there,
        # so a literal query mark is written '[?]'.
        # Stand-ins live in the module's script scope, where the collectors resolve
        # them; their knobs are module-scope variables set through & $script:Mod.
        & $script:Mod {
            function script:Invoke-TPGraphRequest {
                [CmdletBinding()]
                param([string] $Uri, [string] $Method = 'GET', $Body, $Headers, [string] $OutputType = 'HashTable')
                foreach ($k in @($script:T2Responses.Keys)) {
                    if ($Uri -like $k) {
                        $r = $script:T2Responses[$k]
                        if ($r -is [string] -and $r.StartsWith('throw:')) { throw $r.Substring(6) }
                        $script:T2Called.Add($Uri)
                        return $r
                    }
                }
                $script:T2Called.Add($Uri)
                return @{ value = @() }
            }
            function script:Get-TPSignInContext {
                [CmdletBinding()] param()
                [pscustomobject]@{ Mode = $script:T2Mode; TenantId = $null; ClientId = $null; CertificateThumbprint = $null; Account = $null; Environment = 'Global' }
            }
        }

        function script:Set-Graph {
            param([hashtable] $Responses = @{}, [string] $Mode = 'Delegated')
            Clear-TPState
            & $script:Mod {
                param($r, $m)
                $script:T2Responses = $r
                $script:T2Mode = $m
                $script:T2Called = [System.Collections.Generic.List[string]]::new()
            } $Responses $Mode
        }
        function script:Get-Called { & $script:Mod { @($script:T2Called) } }
        function script:Get-Finding([string] $Fn, [string] $Cid) {
            & $Fn | Out-Null
            @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0]
        }
        # A real X.509 certificate as Graph returns it (Base64 DER), self-signed here.
        function script:New-TestCertificate([datetime] $NotAfterUtc) {
            $rsa = [System.Security.Cryptography.RSA]::Create(2048)
            try {
                $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=sts.contoso.example', $rsa,
                    [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
                $cert = $req.CreateSelfSigned([datetimeoffset]::new($NotAfterUtc.AddYears(-1), [timespan]::Zero), [datetimeoffset]::new($NotAfterUtc, [timespan]::Zero))
                try { [Convert]::ToBase64String($cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)) } finally { $cert.Dispose() }
            } finally { $rsa.Dispose() }
        }
    }

    AfterAll {
        & $script:Mod {
            Remove-Item -Path 'function:script:Invoke-TPGraphRequest' -ErrorAction SilentlyContinue
            Remove-Item -Path 'function:script:Get-TPSignInContext' -ErrorAction SilentlyContinue
        }
    }

    Context 'AAD-17.8 / AAD-17.9: org settings (beta /admin/appsAndServices, /admin/forms)' {

        It 'reads the shape Learn documents (wrapped in value) and passes both when restricted and enabled' {
            Set-Graph @{
                '*/beta/admin/appsAndServices' = @{ value = @{ settings = @{ isOfficeStoreEnabled = $false; isAppAndServicesTrialEnabled = $false } } }
                '*/beta/admin/forms'           = @{ value = @{ settings = @{ isInOrgFormsPhishingScanEnabled = $true; isBingImageSearchEnabled = $true } } }
            }
            $null = Invoke-TPCollectAADDirectorySettings
            (Get-TPRawData -Key 'AAD-DirectorySettings').Data.SectionStatus.AppsAndServices | Should -Be 'Collected'
            (Get-Finding 'Test-TPControlOrgUserOwnedApps' 'AAD-17.8').State | Should -Be 'Satisfied'
            (Get-Finding 'Test-TPControlOrgFormsPhishingScan' 'AAD-17.9').State | Should -Be 'Satisfied'
        }

        It 'reads a plain object too; one setting on is Partial, both on a Gap, the scan off a Gap' {
            Set-Graph @{
                '*/beta/admin/appsAndServices' = @{ settings = @{ isOfficeStoreEnabled = $true; isAppAndServicesTrialEnabled = $false } }
                '*/beta/admin/forms'           = @{ settings = @{ isInOrgFormsPhishingScanEnabled = $false } }
            }
            $null = Invoke-TPCollectAADDirectorySettings
            $f = Get-Finding 'Test-TPControlOrgUserOwnedApps' 'AAD-17.8'
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match 'Office Store'
            (Get-Finding 'Test-TPControlOrgFormsPhishingScan' 'AAD-17.9').State | Should -Be 'Gap'

            Set-Graph @{ '*/beta/admin/appsAndServices' = @{ settings = @{ isOfficeStoreEnabled = $true; isAppAndServicesTrialEnabled = $true } } }
            $null = Invoke-TPCollectAADDirectorySettings
            (Get-Finding 'Test-TPControlOrgUserOwnedApps' 'AAD-17.8').State | Should -Be 'Gap'
        }

        It 'a setting not returned is not assessed, never the safe value' {
            Set-Graph @{
                '*/beta/admin/appsAndServices' = @{ settings = @{ isOfficeStoreEnabled = $false } }
                '*/beta/admin/forms'           = @{ settings = @{ isBingImageSearchEnabled = $true } }
            }
            $null = Invoke-TPCollectAADDirectorySettings
            (Get-Finding 'Test-TPControlOrgUserOwnedApps' 'AAD-17.8').State | Should -Be 'NotApplicable'
            (Get-Finding 'Test-TPControlOrgFormsPhishingScan' 'AAD-17.9').State | Should -Be 'NotApplicable'
        }

        It 'a failed read is Failed and not assessed, with the error' {
            Set-Graph @{
                '*/beta/admin/appsAndServices' = 'throw:Forbidden (403)'
                '*/beta/admin/forms'           = 'throw:Forbidden (403)'
            }
            $null = Invoke-TPCollectAADDirectorySettings
            (Get-TPRawData -Key 'AAD-DirectorySettings').Data.SectionStatus.Forms | Should -Be 'Failed'
            $f = Get-Finding 'Test-TPControlOrgFormsPhishingScan' 'AAD-17.9'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'not read'
            $f.Detail | Should -Match '403'
        }
    }

    Context 'AAD-16.7 / AAD-16.8: LAPS and BitLocker backups are evidence, never names' {

        It 'keeps counts and dates only; the findings carry the evidence and keep their verdict' {
            Set-Graph @{
                '*/directory/deviceLocalCredentials*' = @{ value = @(
                    @{ id = 'b8e5e3a4-0d1f-4c2b-9f1e-1a2b3c4d5e6f'; deviceName = 'LAPTOP-CONTOSO-01'; lastBackupDateTime = '2026-11-01T08:00:00Z' }
                    @{ id = 'c9f6f4b5-1e2a-4d3c-8a2f-2b3c4d5e6f70'; deviceName = 'LAPTOP-CONTOSO-02'; lastBackupDateTime = '2026-12-01T08:00:00Z' }
                ) }
                '*/informationProtection/bitlocker/recoveryKeys*' = @{ value = @(
                    @{ id = 'k1'; createdDateTime = '2026-10-01T00:00:00Z'; volumeType = 1; deviceId = 'd1' }
                    @{ id = 'k2'; createdDateTime = '2026-10-02T00:00:00Z'; volumeType = 2; deviceId = 'd1' }
                    @{ id = 'k3'; createdDateTime = '2026-10-03T00:00:00Z'; volumeType = 1; deviceId = 'd2' }
                ) }
                '*/policies/deviceRegistrationPolicy*' = @{ localAdminPassword = @{ isEnabled = $true } }
            }
            $null = Invoke-TPCollectAADDirectorySettings
            $raw = Get-TPRawData -Key 'AAD-DirectorySettings'
            $raw.Data.LapsBackups.DeviceCount     | Should -Be 2
            $raw.Data.LapsBackups.NewestBackupUtc | Should -Match '^2026-12-01'
            $raw.Data.BitLockerKeys.KeyCount      | Should -Be 3
            $raw.Data.BitLockerKeys.DeviceCount   | Should -Be 2
            ($raw | ConvertTo-Json -Depth 12) | Should -Not -Match 'LAPTOP-CONTOSO' -Because 'no device name is kept'

            $laps = Get-Finding 'Test-TPControlEntraLapsEnabled' 'AAD-16.7'
            $laps.Detail | Should -Match 'Evidence \(not scored\): 2 device'
            $bl = Get-Finding 'Test-TPControlEntraBitLockerKeyRecovery' 'AAD-16.8'
            $bl.Detail | Should -Match 'Evidence \(not scored\): 3 BitLocker recovery key\(s\) for 2 device'
        }

        It 'a failed backup read adds no evidence and changes no verdict' {
            Set-Graph @{
                '*/directory/deviceLocalCredentials*'             = 'throw:Forbidden (403)'
                '*/informationProtection/bitlocker/recoveryKeys*' = 'throw:Forbidden (403)'
                '*/policies/deviceRegistrationPolicy*'            = @{ localAdminPassword = @{ isEnabled = $true } }
            }
            $null = Invoke-TPCollectAADDirectorySettings
            (Get-TPRawData -Key 'AAD-DirectorySettings').Data.SectionStatus.LapsBackups | Should -Be 'Failed'
            $without = Get-Finding 'Test-TPControlEntraLapsEnabled' 'AAD-16.7'
            $without.Detail | Should -Not -Match 'Evidence \(not scored\)'

            Set-Graph @{
                '*/directory/deviceLocalCredentials*'  = @{ value = @(@{ id = 'x'; lastBackupDateTime = '2026-12-01T08:00:00Z' }) }
                '*/policies/deviceRegistrationPolicy*' = @{ localAdminPassword = @{ isEnabled = $true } }
            }
            $null = Invoke-TPCollectAADDirectorySettings
            (Get-Finding 'Test-TPControlEntraLapsEnabled' 'AAD-16.7').State | Should -Be $without.State
        }
    }

    Context 'AAD-17.7: federated domains are listed, never scored' {

        It 'lists each federated domain with its issuer, MFA behavior and certificate expiry' {
            $expired = New-TestCertificate ([datetime]::new(2026, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc))
            Set-Graph @{
                '*/v1.0/domains[?]*' = @{ value = @(
                    @{ id = 'contoso.example'; isVerified = $true; authenticationType = 'Federated' }
                    @{ id = 'contoso.onmicrosoft.com'; isVerified = $true; authenticationType = 'Managed' }
                ) }
                '*/domains/contoso.example/federationConfiguration' = @{ value = @(@{
                    displayName = 'Contoso STS'; issuerUri = 'http://sts.contoso.example/adfs/services/trust'
                    federatedIdpMfaBehavior = 'acceptIfMfaDoneByFederatedIdp'; signingCertificate = $expired
                }) }
            }
            $null = Invoke-TPCollectAADAuthPolicies
            $raw = Get-TPRawData -Key 'AAD-AuthPolicies'
            $raw.Data.SectionStatus.DomainFederation | Should -Be 'Collected'
            @(Get-Called | Where-Object { $_ -like '*contoso.onmicrosoft.com/federationConfiguration*' }).Count | Should -Be 0 -Because 'a managed domain has no federation configuration to read'
            ($raw | ConvertTo-Json -Depth 12) | Should -Not -Match ([regex]::Escape($expired.Substring(0, 40))) -Because 'the certificate is summarized, never stored'

            $f = Get-Finding 'Test-TPControlFederatedDomainsReviewed' 'AAD-17.7'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Advisory'
            $f.Detail | Should -Match 'sts\.contoso\.example'
            $f.Detail | Should -Match 'acceptIfMfaDoneByFederatedIdp'
            $f.Detail | Should -Match 'EXPIRED 2026-01-01'
            @($f.AffectedObjects).Count | Should -Be 1
        }

        It 'no federated domain says so; an unread domain list says which are federated is not known' {
            Set-Graph @{ '*/v1.0/domains[?]*' = @{ value = @(@{ id = 'contoso.onmicrosoft.com'; isVerified = $true; authenticationType = 'Managed' }) } }
            $null = Invoke-TPCollectAADAuthPolicies
            (Get-Finding 'Test-TPControlFederatedDomainsReviewed' 'AAD-17.7').Detail | Should -Match 'no domain is federated'

            Set-Graph @{ '*/v1.0/domains[?]*' = 'throw:Forbidden (403)' }
            $null = Invoke-TPCollectAADAuthPolicies
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SectionStatus.DomainFederation | Should -Be 'NotRun'
            (Get-Finding 'Test-TPControlFederatedDomainsReviewed' 'AAD-17.7').Detail | Should -Match 'not known'
        }

        It 'a federation row whose Read is the string ''True'' (an edited file) is not read, never listed as reviewed' {
            Clear-TPState
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data ([ordered]@{
                CollectorId = 'AAD-AuthPolicies'; CollectedAt = '2026-12-14T00:00:00Z'; Success = $true
                Data = [ordered]@{
                    SectionStatus    = [ordered]@{ Domains = 'Collected'; DomainFederation = 'Collected' }
                    Domains          = @([ordered]@{ Id = 'contoso.example'; AuthenticationType = 'Federated' })
                    DomainFederation = @([ordered]@{ Domain = 'contoso.example'; Read = 'True'; Configurations = @([ordered]@{ IssuerUri = 'http://sts.contoso.example/adfs/services/trust'; FederatedIdpMfaBehavior = 'enforceMfaByFederatedIdp' }) })
                }
            })
            $f = Get-Finding 'Test-TPControlFederatedDomainsReviewed' 'AAD-17.7'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'contoso\.example \(federation configuration not read\)'
            $f.Detail | Should -Not -Match 'enforceMfaByFederatedIdp'
        }

        It 'a failed federation read fails the section and the list says it is incomplete' {
            Set-Graph @{
                '*/v1.0/domains[?]*' = @{ value = @(@{ id = 'contoso.example'; isVerified = $true; authenticationType = 'Federated' }) }
                '*/domains/contoso.example/federationConfiguration' = 'throw:Forbidden (403)'
            }
            $null = Invoke-TPCollectAADAuthPolicies
            (Get-TPRawData -Key 'AAD-AuthPolicies').Data.SectionStatus.DomainFederation | Should -Be 'Failed'
            $f = Get-Finding 'Test-TPControlFederatedDomainsReviewed' 'AAD-17.7'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'not read'
            $f.Detail | Should -Match 'incomplete'
        }
    }

    Context 'INT-4.5: Intune Multi Admin Approval (beta /deviceManagement/operationApprovalPolicies)' {

        It 'no policy is a Gap' {
            Set-Graph @{ '*/beta/deviceManagement/operationApprovalPolicies*' = @{ value = @() } }
            $null = Invoke-TPCollectIntuneDeviceCompliance
            (Get-TPRawData -Key 'Intune-DeviceCompliance').Data.SectionStatus.ApprovalPolicies | Should -Be 'Collected'
            (Get-Finding 'Test-TPControlIntuneMultiAdminApproval' 'INT-4.5').State | Should -Be 'Gap'
        }

        It 'a wipe policy without scripts is Partial; wipe and scripts is Satisfied' {
            Set-Graph @{ '*/beta/deviceManagement/operationApprovalPolicies*' = @{ value = @(
                @{ id = 'p1'; displayName = 'Wipe needs approval'; policyType = 'deviceWipe'; policyPlatform = 'notApplicable'; approverGroupIds = @('g1') }
            ) } }
            $null = Invoke-TPCollectIntuneDeviceCompliance
            (Get-Finding 'Test-TPControlIntuneMultiAdminApproval' 'INT-4.5').State | Should -Be 'Partial'

            Set-Graph @{
                '*/beta/deviceManagement/operationApprovalPolicies*' = @{ value = @(
                    @{ id = 'p1'; displayName = 'Wipe needs approval'; policyType = 'deviceWipe'; policyPlatform = 'notApplicable'; approverGroupIds = @('g1') }
                    @{ id = 'p2'; displayName = 'Scripts need approval'; policyType = 'script'; policyPlatform = 'windows10AndLater'; approverGroupIds = @('g1') }
                ) }
                '*/v1.0/deviceManagement/roleAssignments*' = @{ value = @(@{ id = 'r1'; displayName = 'Help desk'; members = @('g2'); scopeMembers = @() }) }
            }
            $null = Invoke-TPCollectIntuneDeviceCompliance
            $f = Get-Finding 'Test-TPControlIntuneMultiAdminApproval' 'INT-4.5'
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'Help desk'
        }

        # Learn, "operationApprovalPolicyType enum type": a deviceRetire or
        # deviceDelete policy protects only that action, so it never counts as
        # protecting a wipe (was: credited as wipe-class coverage).
        It 'retire and delete policies with scripts are Partial, never Satisfied; wipe is named as missing' {
            Set-Graph @{ '*/beta/deviceManagement/operationApprovalPolicies*' = @{ value = @(
                @{ id = 'p1'; displayName = 'Retire needs approval'; policyType = 'deviceRetire'; policyPlatform = 'notApplicable'; approverGroupIds = @('g1') }
                @{ id = 'p2'; displayName = 'Delete needs approval'; policyType = 'deviceDelete'; policyPlatform = 'notApplicable'; approverGroupIds = @('g1') }
                @{ id = 'p3'; displayName = 'Scripts need approval'; policyType = 'script'; policyPlatform = 'windows10AndLater'; approverGroupIds = @('g1') }
            ) } }
            $null = Invoke-TPCollectIntuneDeviceCompliance
            $f = Get-Finding 'Test-TPControlIntuneMultiAdminApproval' 'INT-4.5'
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match 'does not cover device wipe'
            $f.Detail | Should -Match 'deviceDelete and deviceRetire polic\(ies\) protect only that action'
        }

        It 'a failed role-assignment read is Failed with the status and code only, and registers that reason' {
            Set-Graph @{ '*/v1.0/deviceManagement/roleAssignments*' = 'throw:Response status code does not indicate success: 403 (Forbidden). {"error":{"code":"Forbidden","message":"stand-in detail"}}' }
            $null = Invoke-TPCollectIntuneDeviceCompliance
            $raw = Get-TPRawData -Key 'Intune-DeviceCompliance'
            $raw.Data.SectionStatus.RoleAssignments | Should -Be 'Failed'
            $raw.Data.SectionErrors.RoleAssignments | Should -BeExactly 'Intune role assignments were not read: HTTP 403 (Forbidden).'
            $ex = @(Get-TPExceptions | Where-Object { $_.Source -eq 'Intune-DeviceCompliance-RoleAssignments' })
            $ex.Count | Should -Be 1
            $ex[0].Message | Should -BeExactly $raw.Data.SectionErrors.RoleAssignments
        }

        It 'every other failed Intune Graph read registers the status and code, never the response body' {
            $body = 'Response status code does not indicate success: 403 (Forbidden). {"error":{"code":"Forbidden","message":"stand-in detail"}}'
            Set-Graph @{
                '*/deviceManagement/deviceCompliancePolicies*'    = "throw:$body"
                '*/deviceManagement/deviceManagementPartners*'    = "throw:$body"
                '*/deviceManagement/managedDevices*'              = "throw:$body"
                '*/deviceManagement/deviceEnrollmentConfigurations*' = "throw:$body"
            }
            $null = Invoke-TPCollectIntuneDeviceCompliance
            $ex = @(Get-TPExceptions | Where-Object { $_.Source -like 'Intune-DeviceCompliance-*' })
            $ex.Count | Should -BeGreaterThan 0
            foreach ($e in $ex) { $e.Message | Should -Not -Match 'stand-in detail' -Because $e.Source }
            @($ex | Where-Object { $_.Source -eq 'Intune-DeviceCompliance-Policies' })[0].Message | Should -BeExactly 'Compliance policies were not read: HTTP 403 (Forbidden).'
        }

        It 'a failed read is not assessed, never a Gap' {
            Set-Graph @{ '*/beta/deviceManagement/operationApprovalPolicies*' = 'throw:Forbidden (403)' }
            $null = Invoke-TPCollectIntuneDeviceCompliance
            (Get-TPRawData -Key 'Intune-DeviceCompliance').Data.SectionStatus.ApprovalPolicies | Should -Be 'Failed'
            (Get-Finding 'Test-TPControlIntuneMultiAdminApproval' 'INT-4.5').State | Should -Be 'NotApplicable'
        }
    }

    Context 'PPL-3.6: Copilot web search (delegated only)' {

        It 'a delegated run reads the tenant-level value and reports it, never scored' {
            Set-Graph -Mode Delegated @{ '*/copilot/admin/policySettings/microsoft.copilot.allowwebsearch' = @{
                id = 'microsoft.copilot.allowwebsearch'; value = 'disabled'; policyId = '7a3e5c1d-2b4f-4e6a-9c8d-0f1e2d3c4b5a' } }
            $null = Invoke-TPCollectM365Copilot
            (Get-TPRawData -Key 'M365Copilot').Data.SectionStatus.WebSearchSetting | Should -Be 'Collected'
            $f = Get-Finding 'Test-TPControlCopilotWebSearchSetting' 'PPL-3.6'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'allowwebsearch = disabled'
        }

        It 'no tenant-level policy is reported as not set, never as on or off' {
            Set-Graph -Mode Delegated @{ '*/copilot/admin/policySettings/microsoft.copilot.allowwebsearch' = @{
                id = 'microsoft.copilot.allowwebsearch'; value = $null; policyId = $null } }
            $null = Invoke-TPCollectM365Copilot
            (Get-Finding 'Test-TPControlCopilotWebSearchSetting' 'PPL-3.6').Detail | Should -Match 'not set \(no tenant-level policy\)'
        }

        # docs/agent/collection-and-evaluation.md: a Graph failure is kept as its
        # status and Graph error code (Format-TPGraphError), never its message.
        It 'a failed delegated read is Failed with the status and code only, and registers an exception (was: no exception)' {
            Set-Graph -Mode Delegated @{ '*/copilot/admin/policySettings/microsoft.copilot.allowwebsearch' = 'throw:Response status code does not indicate success: 403 (Forbidden). {"error":{"code":"Authorization_RequestDenied","message":"stand-in detail for admin@contoso.example"}}' }
            $null = Invoke-TPCollectM365Copilot
            $raw = Get-TPRawData -Key 'M365Copilot'
            $raw.Data.SectionStatus.WebSearchSetting | Should -Be 'Failed'
            $raw.Data.SectionErrors.WebSearchSetting | Should -BeExactly 'HTTP 403 (Authorization_RequestDenied)'
            $ex = @(Get-TPExceptions | Where-Object { $_.Source -eq 'M365Copilot-WebSearch' })
            $ex.Count | Should -Be 1
            ($ex[0].Message + ($raw | ConvertTo-Json -Depth 8)) | Should -Not -Match 'stand-in detail'
            (Get-Finding 'Test-TPControlCopilotWebSearchSetting' 'PPL-3.6').State | Should -Be 'NotApplicable'
        }

        It 'a failed auto-label policy read is Failed and registers an exception' {
            Set-Graph -Mode AppOnly @{}
            & $script:Mod { function script:Get-AutoSensitivityLabelPolicy { [CmdletBinding()] param() throw 'stand-in: the Purview session is not connected' } }
            try {
                $null = Invoke-TPCollectM365Copilot
                $raw = Get-TPRawData -Key 'M365Copilot'
                $raw.Data.SectionStatus.AutoLabelPolicies | Should -Be 'Failed'
                $raw.Data.SectionErrors.AutoLabelPolicies | Should -BeExactly 'AutoLabelPolicy query failed: RuntimeException'
                $raw.Data.SectionErrors.AutoLabelPolicies | Should -Not -Match 'stand-in'
                @(Get-TPExceptions | Where-Object { $_.Source -eq 'M365Copilot-AutoLabel' }).Count | Should -Be 1
            } finally {
                & $script:Mod { Remove-Item -LiteralPath 'function:Get-AutoSensitivityLabelPolicy' -ErrorAction SilentlyContinue }
            }
        }

        It 'an app-only run never calls the API and names the reason' {
            Set-Graph -Mode AppOnly @{}
            $null = Invoke-TPCollectM365Copilot
            @(Get-Called | Where-Object { $_ -like '*copilot/admin/policySettings*' }).Count | Should -Be 0
            $raw = Get-TPRawData -Key 'M365Copilot'
            $raw.Data.SectionStatus.WebSearchSetting      | Should -Be 'NotRun'
            $raw.Data.SectionNotRunReason.WebSearchSetting | Should -Be 'SignInMode'
            (Get-Finding 'Test-TPControlCopilotWebSearchSetting' 'PPL-3.6').Detail | Should -Match 'delegated sign-in only'
        }
    }

    Context 'Permissions: least privilege' {

        It 'the app-only permission list leaves out the delegated-only Copilot permission and adds the six others' {
            $app = @(& $script:Mod { Get-TPAppPermissionList })
            $app | Should -Not -Contain 'CopilotPolicySettings.Read'
            foreach ($p in 'Domain-InternalFederation.Read.All', 'DeviceManagementRBAC.Read.All', 'DeviceLocalCredential.ReadBasic.All',
                           'BitlockerKey.ReadBasic.All', 'OrgSettings-AppsAndServices.Read.All', 'OrgSettings-Forms.Read.All') {
                $app | Should -Contain $p
            }
        }

        It 'never asks for the secret-reading variants of the LAPS and BitLocker permissions' {
            $all = @(& $script:Mod { Get-TPGraphScopeList }) + @(& $script:Mod { Get-TPAppPermissionList })
            $all | Should -Not -Contain 'DeviceLocalCredential.Read.All'
            $all | Should -Not -Contain 'BitlockerKey.Read.All'
        }
    }
}
