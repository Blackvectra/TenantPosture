#Requires -Version 7.6
#
# TP.SharePointSettings.Tests.ps1
# TenantPosture
#
# SPO-1.2 .. SPO-1.5 each scored a DIFFERENT setting than the control's
# title, description and citations name (SPO-1.2 "Default Sharing Link Not
# Anonymous" scored legacy auth, and so on) — a false statement on every run.
# Also pinned: guest/link controls do not score a tenant whose external
# sharing is disabled; sync restriction needs the restriction flag (a
# disabled restriction keeps its domain GUIDs); reauthentication needs email
# attestation; a missing retention value is not "0 days".

Describe 'SharePoint settings are read for the control that names them' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop

        function script:Set-Spo([hashtable] $Graph = @{}, $Shell = $null) {
            $ts = @{
                IsLegacyAuthProtocolsEnabled = $false; IsUnmanagedSyncAppForTenantRestricted = $false
                SharingCapability = 'externalUserAndGuestSharing'; AllowedDomainGuidsForSyncApp = @()
                DeletedUserPersonalSiteRetentionPeriodInDays = 365
            }
            foreach ($k in $Graph.Keys) { $ts[$k] = $Graph[$k] }
            Set-TPRawData -Key 'SharePoint' -Data ([ordered]@{ CollectorId = 'SharePoint'; CollectedAt = '2026-09-25T00:00:00Z'; Success = $true
                Data = @{ TenantSettings = $ts; TenantSettingsSPO = $Shell; ExternalSharing = $ts.SharingCapability } })
        }
        function script:Verdict([string] $Fn, [string] $Cid) {
            Clear-TPState
            & $Fn | Out-Null
            @(Get-TPFindings | Where-Object ControlId -eq $Cid)[0]
        }
        function script:Run([string] $Fn, [string] $Cid, [hashtable] $Graph = @{}, $Shell = $null) {
            Clear-TPState; Set-Spo -Graph $Graph -Shell $Shell
            & $Fn | Out-Null
            @(Get-TPFindings | Where-Object ControlId -eq $Cid)[0]
        }
    }

    Context 'SPO-1.2 .. SPO-1.5 read their own settings' {
        It 'SPO-1.3 (legacy auth) is decided by IsLegacyAuthProtocolsEnabled' {
            (Run 'Test-TPControlSharePoint' 'SPO-1.3' @{ IsLegacyAuthProtocolsEnabled = $true }).State  | Should -Be 'Gap'
            (Run 'Test-TPControlSharePoint' 'SPO-1.3' @{ IsLegacyAuthProtocolsEnabled = $false }).State | Should -Be 'Satisfied'
        }
        It 'SPO-1.2 (default link not Anyone) is decided by the default link type, not legacy auth' {
            (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{ IsLegacyAuthProtocolsEnabled = $false } @{ DefaultSharingLinkType = 'AnonymousAccess' }).State | Should -Be 'Gap'
            (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{} @{ DefaultSharingLinkType = 'Direct' }).State | Should -Be 'Satisfied'
            (Run 'Test-TPControlSharePoint' 'SPO-1.2').State | Should -Be 'NotApplicable' -Because 'Anyone links on and the link type was not read'
        }
        # Owner's decision 2026-12-10: only "Specific people" passes (CISA SCuBA
        # MS.SHAREPOINT.2.1v1); "People in your organization" is part-way.
        It 'SPO-1.2 passes only Direct (specific people); Internal is Partial; AnonymousAccess and None are a Gap, whatever the sharing capability (was: Internal passed)' {
            foreach ($cap in @('disabled','existingExternalUserSharingOnly','externalUserSharingOnly','externalUserAndGuestSharing')) {
                (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{ SharingCapability = $cap } @{ DefaultSharingLinkType = 'Direct' }).State   | Should -Be 'Satisfied' -Because "$cap with Direct"
                (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{ SharingCapability = $cap } @{ DefaultSharingLinkType = 'Internal' }).State | Should -Be 'Partial' -Because "$cap with Internal reaches the whole organization"
                (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{ SharingCapability = $cap } @{ DefaultSharingLinkType = 'AnonymousAccess' }).State | Should -Be 'Gap' -Because "$cap with AnonymousAccess"
                (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{ SharingCapability = $cap } @{ DefaultSharingLinkType = 'None' }).State | Should -Be 'Gap' -Because "$cap with None"
            }
        }
        # Set-SPOTenant: None "will default 'get a link' to the most permissive link
        # available": an Anyone link when Anyone links are on, internal when off.
        It 'SPO-1.2 None says what the default link is under each sharing capability (was: "not restricted" whatever the capability)' {
            (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{ SharingCapability = 'externalUserAndGuestSharing' } @{ DefaultSharingLinkType = 'None' }).Detail | Should -Match 'Anyone links are enabled.*unauthenticated link'
            (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{ SharingCapability = 'disabled' } @{ DefaultSharingLinkType = 'None' }).Detail | Should -Match 'link for people in the organization, and it becomes an unauthenticated link the moment'
            (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{ SharingCapability = '' } @{ DefaultSharingLinkType = 'None' }).Detail | Should -Match 'sharing capability was not read'
        }
        # Set-SPOTenant documents CoreDefaultShareLinkScope / OneDriveDefaultShareLinkScope
        # as replacing DefaultSharingLinkType, and an Uninitialized scope as "not explicitly
        # set"; how Get-SPOTenant reports a tenant where they differ is not documented. So
        # the verdict is worked out under both readings: DefaultSharingLinkType alone, and
        # the newer scope for each workload where one is set (the legacy value where not).
        It 'SPO-1.2 reports the verdict both readings of the newer link scopes agree on and is not assessed only when they differ, naming both (was: any disagreement not assessed)' {
            $f = Run 'Test-TPControlSharePoint' 'SPO-1.2' @{} @{ DefaultSharingLinkType = 'Direct'; CoreDefaultShareLinkScope = 'Anyone'; OneDriveDefaultShareLinkScope = 'SpecificPeople' }
            $f.State  | Should -Be 'NotApplicable' -Because 'DefaultSharingLinkType alone passes; the newer settings give SharePoint sites an Anyone link'
            $f.Detail | Should -Match 'CoreDefaultShareLinkScope = Anyone'
            $f.Detail | Should -Match 'by DefaultSharingLinkType alone [^;]*"Specific people"[^;]*, which meets the control'
            $f.Detail | Should -Match 'by the newer settings[^.]*"Anyone with the link" on SharePoint sites[^.]*, which does not meet it'
            $f = Run 'Test-TPControlSharePoint' 'SPO-1.2' @{} @{ DefaultSharingLinkType = 'Direct'; CoreDefaultShareLinkScope = 'SpecificPeople'; OneDriveDefaultShareLinkScope = 'Uninitialized' }
            $f.State        | Should -Be 'Satisfied'
            $f.CurrentValue | Should -Be 'DefaultSharingLinkType = Direct; CoreDefaultShareLinkScope = SpecificPeople'
            (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{} @{ DefaultSharingLinkType = 'Internal'; OneDriveDefaultShareLinkScope = 'Organization' }).State | Should -Be 'Partial'
            (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{} @{ DefaultSharingLinkType = 'Internal'; CoreDefaultShareLinkScope = 'Anyone' }).State | Should -Be 'NotApplicable' -Because 'Partial by DefaultSharingLinkType alone, a Gap by the newer settings'
            (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{} @{ DefaultSharingLinkType = 'Direct'; OneDriveDefaultShareLinkScope = 'Organization' }).State | Should -Be 'NotApplicable' -Because 'Satisfied by DefaultSharingLinkType alone, Partial by the newer settings'
        }
        It 'SPO-1.2 Internal with SharePoint sites on Specific people is Partial either way: OneDrive keeps the organization link (was: not assessed)' {
            $f = Run 'Test-TPControlSharePoint' 'SPO-1.2' @{} @{ DefaultSharingLinkType = 'Internal'; CoreDefaultShareLinkScope = 'SpecificPeople' }
            $f.State        | Should -Be 'Partial' -Because 'Uninitialized or unset, the OneDrive scope keeps DefaultSharingLinkType Internal under the newer reading too'
            $f.CurrentValue | Should -Be 'DefaultSharingLinkType = Internal; CoreDefaultShareLinkScope = SpecificPeople'
            $f.Detail       | Should -Match 'People in your organization'
            $f.Detail       | Should -Match 'the verdict is the same either way'
            $f.Detail       | Should -Match '"Specific people" on SharePoint sites and "People in your organization" on OneDrive \(no OneDriveDefaultShareLinkScope set, so DefaultSharingLinkType applies\)'
        }
        It 'SPO-1.2 None with Anyone links on and SharePoint sites on Anyone is a Gap under either reading (was: not assessed)' {
            $f = Run 'Test-TPControlSharePoint' 'SPO-1.2' @{ SharingCapability = 'externalUserAndGuestSharing' } @{ DefaultSharingLinkType = 'None'; CoreDefaultShareLinkScope = 'Anyone' }
            $f.State        | Should -Be 'Gap'
            $f.CurrentValue | Should -Be 'DefaultSharingLinkType = None; CoreDefaultShareLinkScope = Anyone'
            $f.Detail       | Should -Match 'No default sharing link type is set \(None\)'
            $f.Detail       | Should -Match 'CoreDefaultShareLinkScope = Anyone'
            $f.Detail       | Should -Match 'the verdict is the same either way'
        }
        It 'SPO-1.2 AnonymousAccess with SharePoint sites on Anyone and OneDrive on Specific people is a Gap under either reading (was: not assessed)' {
            $f = Run 'Test-TPControlSharePoint' 'SPO-1.2' @{} @{ DefaultSharingLinkType = 'AnonymousAccess'; CoreDefaultShareLinkScope = 'Anyone'; OneDriveDefaultShareLinkScope = 'SpecificPeople' }
            $f.State        | Should -Be 'Gap'
            $f.CurrentValue | Should -Be 'DefaultSharingLinkType = AnonymousAccess; CoreDefaultShareLinkScope = Anyone; OneDriveDefaultShareLinkScope = SpecificPeople'
            $f.Detail       | Should -Match '"Anyone with the link" on SharePoint sites and "Specific people" on OneDrive'
        }
        It 'SPO-1.2 with a newer scope value it does not recognize is not assessed, unless the other settings fail under every reading' {
            $f = Run 'Test-TPControlSharePoint' 'SPO-1.2' @{} @{ DefaultSharingLinkType = 'Direct'; CoreDefaultShareLinkScope = 'Teammates' }
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match "CoreDefaultShareLinkScope = 'Teammates' is not a recognized value"
            (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{} @{ DefaultSharingLinkType = 'AnonymousAccess'; CoreDefaultShareLinkScope = 'Teammates' }).State | Should -Be 'Gap' -Because 'OneDrive keeps the Anyone link under the newer reading, and an Anyone link fails whatever the other workload gets'
        }
        It 'SPO-1.2 does not pass from Anyone links being off: the link type unread is not assessed' {
            $f = Run 'Test-TPControlSharePoint' 'SPO-1.2' @{ SharingCapability = 'externalUserSharingOnly' }
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'IncludeSharePointShell'
            (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{ SharingCapability = 'disabled' } @{ DefaultSharingLinkType = '' }).State | Should -Be 'NotApplicable'
            (Run 'Test-TPControlSharePoint' 'SPO-1.2' @{} @{ DefaultSharingLinkType = 'Teammates' }).State | Should -Be 'NotApplicable' -Because 'an unrecognized value is not judged'
        }
        It 'SPO-1.2 cites CIS Microsoft 365 v7.0.0 7.2.7' {
            (Get-TPControlById -ControlId 'SPO-1.2').References.CIS | Should -Be '7.2.7'
        }
        It 'SPO-1.4 (guest expiration) is decided by ExternalUserExpirationRequired' {
            (Run 'Test-TPControlSharePoint' 'SPO-1.4' @{} @{ ExternalUserExpirationRequired = $false; ExternalUserExpireInDays = 0 }).State | Should -Be 'Gap'
            (Run 'Test-TPControlSharePoint' 'SPO-1.4' @{} @{ ExternalUserExpirationRequired = $true; ExternalUserExpireInDays = 30 }).State | Should -Be 'Satisfied'
            (Run 'Test-TPControlSharePoint' 'SPO-1.4' @{} @{ ExternalUserExpirationRequired = $true; ExternalUserExpireInDays = 60 }).State | Should -Be 'Partial' -Because 'CIS Microsoft 365 Foundations v7.0.0 7.2.9 requires 30 days'
            (Run 'Test-TPControlSharePoint' 'SPO-1.4').State | Should -Be 'NotApplicable'
        }
        It 'SPO-1.5 (unmanaged devices) is decided by ConditionalAccessPolicy' {
            (Run 'Test-TPControlSharePoint' 'SPO-1.5' @{} @{ ConditionalAccessPolicy = 'AllowFullAccess' }).State    | Should -Be 'Gap'
            (Run 'Test-TPControlSharePoint' 'SPO-1.5' @{} @{ ConditionalAccessPolicy = 'AllowLimitedAccess' }).State | Should -Be 'Satisfied'
            (Run 'Test-TPControlSharePoint' 'SPO-1.5').State | Should -Be 'NotApplicable'
        }
        It 'SPO-1.1 does not give half credit for an unreadable sharing value' {
            (Run 'Test-TPControlSharePoint' 'SPO-1.1' @{ SharingCapability = '' }).State | Should -Be 'NotApplicable'
        }
    }

    Context 'guest and link controls on a tenant with external sharing disabled' {
        It 'SPO-2.2 / 2.6 / 2.7 / 3.4 do not raise gaps about links or guests that cannot exist' {
            $shell = @{ RequireAnonymousLinksExpireInDays = 0; EmailAttestationRequired = $false; EmailAttestationReAuthDays = 0; ExternalUserExpirationRequired = $false; ExternalUserExpireInDays = 0 }
            foreach ($p in @(@('Test-TPControlSPOLinkExpiration','SPO-2.2'), @('Test-TPControlSPOEmailAttestation','SPO-2.6'),
                             @('Test-TPControlSPOReauth','SPO-2.7'), @('Test-TPControlSPOGuestExpiry','SPO-3.4'))) {
                (Run $p[0] $p[1] @{ SharingCapability = 'disabled' } $shell).State | Should -Be 'NotApplicable' -Because $p[1]
            }
        }
        It 'SPO-2.2 applies only when Anyone links are enabled' {
            (Run 'Test-TPControlSPOLinkExpiration' 'SPO-2.2' @{ SharingCapability = 'externalUserSharingOnly' } @{ RequireAnonymousLinksExpireInDays = 0 }).State | Should -Be 'NotApplicable'
            (Run 'Test-TPControlSPOLinkExpiration' 'SPO-2.2' @{} @{ RequireAnonymousLinksExpireInDays = 0 }).State | Should -Be 'Gap'
        }
        It 'SPO-2.2 with the sharing capability not read: a shortfall is not assessed, a passing value still passes (was: 0 days was a Gap)' {
            $f = Run 'Test-TPControlSPOLinkExpiration' 'SPO-2.2' @{ SharingCapability = '' } @{ RequireAnonymousLinksExpireInDays = 0 }
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'sharing capability was not read'
            (Run 'Test-TPControlSPOLinkExpiration' 'SPO-2.2' @{ SharingCapability = '' } @{ RequireAnonymousLinksExpireInDays = 60 }).State | Should -Be 'NotApplicable'
            (Run 'Test-TPControlSPOLinkExpiration' 'SPO-2.2' @{ SharingCapability = '' } @{ RequireAnonymousLinksExpireInDays = 30 }).State | Should -Be 'Satisfied'
        }
        # CISA SCuBA MS.SHAREPOINT.3.1v1: "Expiration days for Anyone links SHALL
        # be set to 30 days or less" (mapped Equivalent in Config/scuba-alignment.json).
        It 'SPO-2.2 passes 1 to 30 days; a longer finite expiry is Partial, never a pass (was: up to 730 passed)' {
            (Run 'Test-TPControlSPOLinkExpiration' 'SPO-2.2' @{} @{ RequireAnonymousLinksExpireInDays = 30 }).State | Should -Be 'Satisfied'
            (Run 'Test-TPControlSPOLinkExpiration' 'SPO-2.2' @{} @{ RequireAnonymousLinksExpireInDays = 7 }).State  | Should -Be 'Satisfied'
            foreach ($d in 31, 365, 730) {
                $f = Run 'Test-TPControlSPOLinkExpiration' 'SPO-2.2' @{} @{ RequireAnonymousLinksExpireInDays = $d }
                $f.State        | Should -Be 'Partial' -Because "$d days"
                $f.CurrentValue | Should -Be "RequireAnonymousLinksExpireInDays = $d"
            }
        }
    }

    Context 'sync restriction and reauthentication read the switch that governs them' {
        It 'SPO-2.1 / SPO-2.8 do not pass on a leftover domain list with the restriction off' {
            $g = @{ IsUnmanagedSyncAppForTenantRestricted = $false; AllowedDomainGuidsForSyncApp = @('11111111-1111-1111-1111-111111111111') }
            (Run 'Test-TPControlSPOOneDriveSync' 'SPO-2.1' $g).State | Should -Be 'Gap'
            (Run 'Test-TPControlSPODomainSync'   'SPO-2.8' $g).State | Should -Be 'Gap'
            $g.IsUnmanagedSyncAppForTenantRestricted = $true
            (Run 'Test-TPControlSPOOneDriveSync' 'SPO-2.1' $g).State | Should -Be 'Satisfied'
            (Run 'Test-TPControlSPODomainSync'   'SPO-2.8' $g).State | Should -Be 'Satisfied'
        }
        It 'SPO-2.7 needs email attestation on; a leftover day count is not reauthentication' {
            (Run 'Test-TPControlSPOReauth' 'SPO-2.7' @{} @{ EmailAttestationRequired = $false; EmailAttestationReAuthDays = 30 }).State | Should -Be 'Gap'
            (Run 'Test-TPControlSPOReauth' 'SPO-2.7' @{} @{ EmailAttestationRequired = $true;  EmailAttestationReAuthDays = 15 }).State | Should -Be 'Satisfied'
            (Run 'Test-TPControlSPOReauth' 'SPO-2.7' @{} @{ EmailAttestationRequired = $true;  EmailAttestationReAuthDays = 30 }).State | Should -Be 'Partial' -Because 'CIS Microsoft 365 Foundations v7.0.0 7.2.10 requires 15 days or fewer'
            (Run 'Test-TPControlSPOReauth' 'SPO-2.7' @{} @{ EmailAttestationRequired = $true;  EmailAttestationReAuthDays = 90 }).State | Should -Be 'Partial'
        }
    }

    Context 'departed-user OneDrive retention' {
        It 'a retention value Graph did not return is not "0 days"' {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Collectors/SharePoint/Invoke-TPCollectSharePoint.ps1') -Raw
            $src | Should -Match '\$retentionDays = \$null'
            $src | Should -Not -Match 'catch \{ \$retentionDays = 0 \}'
        }
    }

    Context 'SharePoint Online Management Shell (opt-in child process)' {
        It 'is off unless -IncludeSharePointShell is given, and is imported the way PowerShell 7 requires' {
            # Microsoft: in PowerShell 7 the module "must" be imported with
            # -UseWindowsPowerShell, which starts powershell.exe. MSP machines
            # can block that with an ASR rule, so it is opt-in.
            $entry = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
            $entry | Should -Match '\[switch\] \$IncludeSharePointShell'
            $entry | Should -Match "if \(-not \`$IncludeSharePointShell -or \`$SkipSharePoint\) \{ \`$connectParams\['SkipSharePoint'\] = \`$true \}"
            $connect = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib/Connect-TPServices.ps1') -Raw
            $connect | Should -Match "PSEdition -eq 'Core'"
            $connect | Should -Match 'Import-Module \$spoTarget -UseWindowsPowerShell'
        }
        It 'a control that needs the shell says how to get it' {
            Clear-TPState
            Set-TPRawData -Key 'SharePoint' -Data @{ Success = $true; Data = @{ SectionStatus = @{ TenantSettings = 'Collected' }; TenantSettings = @{ SharingCapability = 'ExternalUserAndGuestSharing' } } }
            Test-TPControlSharePoint 3>$null | Out-Null
            $f = @(Get-TPFindings | Where-Object ControlId -eq 'SPO-1.4')[0]
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match '-IncludeSharePointShell'
        }
    }

    # A Get-SPOTenant property the installed module did not return is stored
    # as $null. It used to be a dot-read that threw under StrictMode (losing
    # every shell setting) and a ?? $false / ?? 0 default the evaluators scored.
    Context 'a shell property that was not returned is not read, never $false or 0' {
        It 'each shell control reports not assessed, naming the property, instead of scoring it' {
            $full = @{ RequireAnonymousLinksExpireInDays = 30; EmailAttestationRequired = $true; EmailAttestationReAuthDays = 15
                       NotifyOwnersWhenItemsReshared = $true; ExternalUserExpirationRequired = $true; ExternalUserExpireInDays = 60
                       EnableAutoExpirationVersionTrim = $true; MajorVersionLimit = 500 }
            foreach ($case in @(
                    @{ Fn = 'Test-TPControlSharePoint';             Cid = 'SPO-1.4'; Key = 'ExternalUserExpireInDays' },
                    @{ Fn = 'Test-TPControlSPOLinkExpiration';      Cid = 'SPO-2.2'; Key = 'RequireAnonymousLinksExpireInDays' },
                    @{ Fn = 'Test-TPControlSPOEmailAttestation';    Cid = 'SPO-2.6'; Key = 'EmailAttestationRequired' },
                    @{ Fn = 'Test-TPControlSPOReauth';              Cid = 'SPO-2.7'; Key = 'EmailAttestationReAuthDays' },
                    @{ Fn = 'Test-TPControlSPOSharingNotifications'; Cid = 'SPO-3.2'; Key = 'NotifyOwnersWhenItemsReshared' },
                    @{ Fn = 'Test-TPControlSPOGuestExpiry';         Cid = 'SPO-3.4'; Key = 'ExternalUserExpirationRequired' })) {
                $shell = $full.Clone(); $shell[$case.Key] = $null
                $f = Run $case.Fn $case.Cid @{} $shell
                $f.State  | Should -Be 'NotApplicable' -Because "$($case.Cid) with $($case.Key) not returned"
                $f.Detail | Should -Match ([regex]::Escape($case.Key))
            }
        }
        It 'SPO-3.3: unread auto-trim is not "off"; a limit of 100 or more passes either way' {
            (Run 'Test-TPControlSPOVersionHistory' 'SPO-3.3' @{} @{ EnableAutoExpirationVersionTrim = $null; MajorVersionLimit = 50 }).State  | Should -Be 'NotApplicable'
            (Run 'Test-TPControlSPOVersionHistory' 'SPO-3.3' @{} @{ EnableAutoExpirationVersionTrim = $null; MajorVersionLimit = 500; ExpireVersionsAfterDays = 0 }).State | Should -Be 'Satisfied'
            (Run 'Test-TPControlSPOVersionHistory' 'SPO-3.3' @{} @{ EnableAutoExpirationVersionTrim = $false; MajorVersionLimit = $null }).State | Should -Be 'NotApplicable'
        }
        It 'the collector keeps every property it can read when the module lacks a newer one' {
            $mod = Get-Module 'TenantPosture'
            $origGraph = & $mod { ${function:Invoke-TPGraphRequest} }
            & $mod {
                Set-Item -Path 'function:script:Get-SPOTenant' -Value {
                    # An older module: no EnableAutoExpirationVersionTrim at all.
                    [pscustomobject]@{ RequireAnonymousLinksExpireInDays = 30; EmailAttestationRequired = $false; EmailAttestationReAuthDays = 30
                                       NotifyOwnersWhenItemsReshared = $true; ExternalUserExpirationRequired = $true; ExternalUserExpireInDays = 60
                                       DefaultSharingLinkType = 'Internal'; ConditionalAccessPolicy = 'AllowFullAccess'; MajorVersionLimit = 500; ExpireVersionsAfterDays = 0
                                       CoreDefaultShareLinkScope = 'Organization' }
                }
                Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value { throw 'no Graph in this test' }
            }
            try {
                Clear-TPState
                Invoke-TPCollectSharePoint -ShellConnected 3>$null | Out-Null
                $sh = (Get-TPRawData -Key 'SharePoint').Data.TenantSettingsSPO
                $sh | Should -Not -BeNullOrEmpty -Because 'one missing property must not lose the whole block'
                $sh['NotifyOwnersWhenItemsReshared'] | Should -BeExactly $true
                $sh['EmailAttestationRequired']      | Should -BeExactly $false
                $sh['MajorVersionLimit']             | Should -Be 500
                $null -eq $sh['EnableAutoExpirationVersionTrim'] | Should -BeTrue -Because 'not returned is not read, never $false'
                $sh['CoreDefaultShareLinkScope']     | Should -Be 'Organization'
                $null -eq $sh['OneDriveDefaultShareLinkScope'] | Should -BeTrue -Because 'not returned is not read'
            } finally {
                & $mod { param($o)
                    Remove-Item -Path 'function:script:Get-SPOTenant' -ErrorAction SilentlyContinue
                    Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o
                } $origGraph
            }
        }
    }

    # The cmdlet being there says nothing about which tenant it is signed in to: the
    # operator may have connected another client's shell in this window, and a batch
    # keeps the module loaded from one client to the next.
    Context 'the shell is read only when this run signed in to it' {
        BeforeAll {
            $script:SpoMod  = Get-Module 'TenantPosture'
            $script:SpoOrig = & $script:SpoMod { ${function:Invoke-TPGraphRequest} }
            & $script:SpoMod {
                Remove-Item -LiteralPath 'function:Get-SPOTenant' -ErrorAction Ignore
                Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value { param($Method, $Uri, $ErrorAction)
                    if ($Uri -match 'sites/root') { @{ id = 'b'; displayName = 'Client B'; webUrl = 'https://clientb.sharepoint.com' } } else { @{ sharingCapability = 'disabled' } } }
            }
            function global:Get-SPOTenant { [CmdletBinding()] param() [pscustomobject]@{ ConditionalAccessPolicy = 'AnotherClient'; EmailAttestationRequired = $true } }
        }
        AfterAll {
            Remove-Item -Path 'function:global:Get-SPOTenant' -ErrorAction SilentlyContinue
            & $script:SpoMod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $script:SpoOrig
        }
        It 'a session opened before the run is not read, and the section says not run (was: stored as this client''s settings)' {
            Clear-TPState
            Invoke-TPCollectSharePoint 3>$null | Out-Null
            $d = (Get-TPRawData -Key 'SharePoint').Data
            $null -eq $d.TenantSettingsSPO | Should -BeTrue
            $d.SectionStatus.TenantSettingsShell | Should -Be 'NotRun'
            $d.ExternalSharing | Should -Be 'disabled' -Because 'the Graph settings are still read'
        }
        It 'the run''s own session is read' {
            Clear-TPState
            Invoke-TPCollectSharePoint -ShellConnected 3>$null | Out-Null
            $d = (Get-TPRawData -Key 'SharePoint').Data
            $d.TenantSettingsSPO.ConditionalAccessPolicy | Should -Be 'AnotherClient'
            $d.SectionStatus.TenantSettingsShell | Should -Be 'Collected'
        }
        It 'the assessment tells the collector whether its own sign-in succeeded' {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
            $src | Should -Match "'Invoke-TPCollectSharePoint' -Params @\{ ShellConnected = \[bool\]\`$conn\.SharePoint \}"
        }
        It 'the batch signs out of the shell before the next client' {
            $src  = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPBatchAssessment.ps1') -Raw
            $tail = $src.Substring($src.LastIndexOf('Always disconnect the per-client sessions'))
            $tail | Should -Match 'Disconnect-SPOService'
        }
    }

    # The collector registered no coverage, so a refused settings read left the
    # SPO controls not assessed under a maturity label that did not say so.
    Context 'a refused tenant-settings read is recorded as failed coverage' {
        BeforeAll {
            $script:Collect = {
                param([scriptblock] $Graph)
                $mod = Get-Module 'TenantPosture'
                $orig = & $mod { ${function:Invoke-TPGraphRequest} }
                & $mod { param($g)
                    # No shell session: a stand-in another test left in the
                    # module (Remove-Item ignores the script: prefix) goes too.
                    Remove-Item -LiteralPath 'function:Get-SPOTenant' -ErrorAction Ignore
                    Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $g
                } $Graph
                try {
                    Clear-TPState
                    Invoke-TPCollectSharePoint 3>$null | Out-Null
                    [pscustomobject]@{ Sections = (Get-TPRawData -Key 'SharePoint').Data['SectionStatus']; Coverage = (Get-TPCoverage)['SharePoint'] }
                } finally { & $mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $orig }
            }
        }
        It 'a 403 is Failed, and the maturity label becomes provisional' {
            $r = & $script:Collect { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            $r.Sections.TenantSettings | Should -Be 'Failed'
            $r.Coverage.Status | Should -Be 'Failed'
            $r.Coverage.Note   | Should -Match 'TenantSettings'
            $pass = @(Get-TPControlDefinitions | Select-Object -First 40 | ForEach-Object { [pscustomobject]@{ ControlId = $_.ControlId; State = 'Satisfied'; Severity = $_.Severity } })
            (Get-TPMaturityTier -Findings $pass).Label | Should -Be 'Optimizing' -Because 'the findings alone are complete'
            (Get-TPMaturityTier -Findings $pass -Coverage @{ SharePoint = $r.Coverage }).Label | Should -Be 'Optimizing (provisional: evidence incomplete)'
        }
        It 'a read that answered is Collected, and a shell that was never opened does not count against it' {
            $r = & $script:Collect { @{ sharingCapability = 'disabled' } }
            $r.Sections.TenantSettings      | Should -Be 'Collected'
            $r.Sections.TenantSettingsShell | Should -Be 'NotRun'
            $r.Coverage.Status | Should -Be 'Collected'
        }
    }

    # CIS Microsoft 365 v7.0.0 SharePoint / OneDrive recommendations no earlier
    # control read (SPO-5.x, Evaluators/Test-TPControlCollabCis.ps1).
    Context 'CIS v7 SharePoint settings (SPO-5.1 .. SPO-5.7)' {
        It 'SPO-5.1 (7.3.1) / SPO-5.2 (7.2.2): True passes, False is a Gap, no shell or not returned is not assessed' {
            foreach ($p in @(@('Test-TPControlSPOInfectedFileDownload','SPO-5.1','DisallowInfectedFileDownload'), @('Test-TPControlSPOB2BIntegration','SPO-5.2','EnableAzureADB2BIntegration'))) {
                (Run $p[0] $p[1] @{} @{ $p[2] = $true }).State  | Should -Be 'Satisfied' -Because $p[1]
                (Run $p[0] $p[1] @{} @{ $p[2] = $false }).State | Should -Be 'Gap' -Because $p[1]
                $f = Run $p[0] $p[1]
                $f.State  | Should -Be 'NotApplicable'
                $f.Detail | Should -Match '-IncludeSharePointShell'
                $f = Run $p[0] $p[1] @{} @{ $p[2] = $null }
                $f.State  | Should -Be 'NotApplicable'
                $f.Detail | Should -Match ([regex]::Escape($p[2]))
                @($f.FrameworkIds).Count | Should -BeGreaterThan 0
            }
        }
        It 'SPO-5.3 (7.2.4): Disabled passes; guest-only levels are part-way; Anyone is a Gap; SharePoint sharing off passes from Graph alone' {
            (Run 'Test-TPControlSPOOneDriveSharing' 'SPO-5.3' @{} @{ OneDriveSharingCapability = 'Disabled' }).State                        | Should -Be 'Satisfied'
            (Run 'Test-TPControlSPOOneDriveSharing' 'SPO-5.3' @{} @{ OneDriveSharingCapability = 'ExistingExternalUserSharingOnly' }).State  | Should -Be 'Partial'
            (Run 'Test-TPControlSPOOneDriveSharing' 'SPO-5.3' @{} @{ OneDriveSharingCapability = 'ExternalUserAndGuestSharing' }).State      | Should -Be 'Gap'
            (Run 'Test-TPControlSPOOneDriveSharing' 'SPO-5.3' @{ SharingCapability = 'disabled' }).State | Should -Be 'Satisfied' -Because 'OneDrive cannot be more permissive than SharePoint'
            (Run 'Test-TPControlSPOOneDriveSharing' 'SPO-5.3').State | Should -Be 'NotApplicable' -Because 'sharing on and the shell not connected'
            (Run 'Test-TPControlSPOOneDriveSharing' 'SPO-5.3' @{} @{ OneDriveSharingCapability = $null }).State | Should -Be 'NotApplicable'
        }
        It 'SPO-5.4 (7.2.5): reads Graph isResharingByExternalUsersEnabled; not returned is not assessed, never a pass' {
            (Run 'Test-TPControlSPOGuestResharing' 'SPO-5.4' @{ IsResharingByExternalUsersEnabled = $false }).State | Should -Be 'Satisfied'
            (Run 'Test-TPControlSPOGuestResharing' 'SPO-5.4' @{ IsResharingByExternalUsersEnabled = $true }).State  | Should -Be 'Gap'
            (Run 'Test-TPControlSPOGuestResharing' 'SPO-5.4' @{ IsResharingByExternalUsersEnabled = $null }).State  | Should -Be 'NotApplicable'
        }
        It 'SPO-5.5 (7.2.6): an allow list naming a domain passes, a block list or none is a Gap, an empty allow list is not assessed' {
            (Run 'Test-TPControlSPODomainAllowList' 'SPO-5.5' @{ SharingDomainRestrictionMode = 'allowList'; SharingAllowedDomainList = @('partner.example') }).State | Should -Be 'Satisfied'
            (Run 'Test-TPControlSPODomainAllowList' 'SPO-5.5' @{ SharingDomainRestrictionMode = 'blockList'; SharingBlockedDomainList = @('bad.example') }).State   | Should -Be 'Gap'
            (Run 'Test-TPControlSPODomainAllowList' 'SPO-5.5' @{ SharingDomainRestrictionMode = 'none' }).State | Should -Be 'Gap'
            (Run 'Test-TPControlSPODomainAllowList' 'SPO-5.5' @{ SharingDomainRestrictionMode = 'allowList'; SharingAllowedDomainList = @() }).State | Should -Be 'NotApplicable'
            (Run 'Test-TPControlSPODomainAllowList' 'SPO-5.5' @{ SharingDomainRestrictionMode = '' }).State | Should -Be 'NotApplicable'
            (Run 'Test-TPControlSPODomainAllowList' 'SPO-5.5' @{ SharingCapability = 'disabled'; SharingDomainRestrictionMode = 'none' }).State | Should -Be 'Satisfied'
        }
        It 'SPO-5.6 (7.2.8): a group sharing with authenticated guests passes; Anyone-only groups or none is a Gap' {
            (Run 'Test-TPControlSPOSharingGroups' 'SPO-5.6' @{} @{ WhoCanShareAuthenticatedGuestAllowListCount = 1; WhoCanShareAnonymousAllowListCount = 0 }).State | Should -Be 'Satisfied'
            $f = Run 'Test-TPControlSPOSharingGroups' 'SPO-5.6' @{} @{ WhoCanShareAuthenticatedGuestAllowListCount = 0; WhoCanShareAnonymousAllowListCount = 2 }
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'share with Anyone'
            (Run 'Test-TPControlSPOSharingGroups' 'SPO-5.6' @{ SharingCapability = 'disabled' }).State | Should -Be 'Satisfied'
            $f = Run 'Test-TPControlSPOSharingGroups' 'SPO-5.6' @{} @{ WhoCanShareAuthenticatedGuestAllowListCount = $null }
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'WhoCanShareAuthenticatedGuestAllowList\b'
        }
        It 'SPO-5.7 (7.2.11): View passes, Edit is a Gap, anything else is not assessed' {
            (Run 'Test-TPControlSPODefaultLinkPermission' 'SPO-5.7' @{} @{ DefaultLinkPermission = 'View' }).State | Should -Be 'Satisfied'
            (Run 'Test-TPControlSPODefaultLinkPermission' 'SPO-5.7' @{} @{ DefaultLinkPermission = 'Edit' }).State | Should -Be 'Gap'
            (Run 'Test-TPControlSPODefaultLinkPermission' 'SPO-5.7' @{} @{ DefaultLinkPermission = 'None' }).State | Should -Be 'NotApplicable'
        }
        It 'the collector reads the new shell values from Get-SPOTenant; an empty group list is 0 and an absent one is not read' {
            $mod = Get-Module 'TenantPosture'
            $origGraph = & $mod { ${function:Invoke-TPGraphRequest} }
            & $mod {
                Set-Item -Path 'function:script:Get-SPOTenant' -Value {
                    # No WhoCanShareAnonymousAllowList: an older module.
                    [pscustomobject]@{ DisallowInfectedFileDownload = $true; EnableAzureADB2BIntegration = $false; OneDriveSharingCapability = 'Disabled'
                                       DefaultLinkPermission = 'Edit'; WhoCanShareAuthenticatedGuestAllowList = @() }
                }
                Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value { throw 'no Graph in this test' }
            }
            try {
                Clear-TPState
                Invoke-TPCollectSharePoint -ShellConnected 3>$null | Out-Null
                $sh = (Get-TPRawData -Key 'SharePoint').Data.TenantSettingsSPO
                $sh['DisallowInfectedFileDownload'] | Should -BeExactly $true
                $sh['EnableAzureADB2BIntegration']  | Should -BeExactly $false
                $sh['OneDriveSharingCapability']    | Should -Be 'Disabled'
                $sh['DefaultLinkPermission']        | Should -Be 'Edit'
                $sh['WhoCanShareAuthenticatedGuestAllowListCount'] | Should -Be 0
                $null -eq $sh['WhoCanShareAnonymousAllowListCount'] | Should -BeTrue -Because 'not returned is not read'
                Test-TPControlSPOSharingGroups | Out-Null
                @(Get-TPFindings | Where-Object ControlId -eq 'SPO-5.6')[0].State | Should -Be 'NotApplicable' -Because 'an empty group list with the sharing capability unread cannot tell sharing off from open'
            } finally {
                & $mod { param($o)
                    Remove-Item -Path 'function:script:Get-SPOTenant' -ErrorAction SilentlyContinue
                    Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o
                } $origGraph
            }
        }
    }
}
