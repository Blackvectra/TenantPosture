#Requires -Version 7.0
#
# TP.FieldPresenceCallSites.Tests.ps1
#
# Purpose: Pins the behavior of the call sites that used to carry their own
#          field-presence check and now call the shared readers in
#          Lib/Get-TPObjectField.ps1 (Test-TPFieldPresent, Get-TPRuleList,
#          Get-TPObjectField). TP.ObjectField.Tests.ps1 pins the readers
#          themselves and fails on a new private copy; this suite proves each
#          folded caller still tells "absent" (not read) from "present but
#          empty" (a read answer), for every container shape a caller can be
#          handed: a hashtable, a PSCustomObject (ConvertFrom-Json, a replayed
#          results file) and a generic Dictionary[string,object] (on which the
#          old private checks threw, because the type implements
#          IDictionary.Contains explicitly).
#
# Data keys set: AAD-IdentityGovernance, EXO-MailboxConfig, DNS-EmailRecords
#                (synthetic, module state only; Clear-TPState before each case).
# Graph / cmdlets: none. Invoke-MgGraphRequest is replaced inside the module
#                  for the What If cases; nothing connects to a tenant.

Describe 'Folded field-presence call sites tell absent from empty' -ForEach @(
    @{ Kind = 'Hashtable' }
    @{ Kind = 'PSCustomObject' }
    @{ Kind = 'GenericDictionary' }
) {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'

        # The container under test, in the shape this block runs for. Only the
        # top level is reshaped: that is the object each folded check reads.
        function script:Shape([string] $Kind, [System.Collections.IDictionary] $Fields) {
            switch ($Kind) {
                'Hashtable' {
                    $o = @{}
                    foreach ($k in $Fields.Keys) { $o[$k] = $Fields[$k] }
                    return $o
                }
                'PSCustomObject' {
                    return [pscustomobject]$Fields
                }
                'GenericDictionary' {
                    $o = [System.Collections.Generic.Dictionary[string, object]]::new()
                    foreach ($k in $Fields.Keys) { $o[$k] = $Fields[$k] }
                    return $o
                }
                default { throw "unknown shape $Kind" }
            }
        }
        function script:Bag([hashtable] $Data) {
            [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-12-10T00:00:00Z'; Success = $true; Data = $Data }
        }
        function script:Finding([string] $Fn, [string] $Cid) {
            & $Fn 3>$null | Out-Null
            @(Get-TPFindings | Where-Object ControlId -eq $Cid)
        }
    }

    Context 'Get-TPNestedProperty walks every shape' {
        # Its catch turns a throw into -Default, so a shape it cannot walk reads
        # as the caller's default (often the safe value), never as an error.
        It 'reads a value through the shape' {
            $o = [ordered]@{ Outer = (Shape $Kind ([ordered]@{ Inner = 'v' })) }
            Get-TPNestedProperty -Object $o -Path 'Outer.Inner' -Default 'DEFAULT' | Should -Be 'v'
        }
        It 'a missing segment is the default' {
            $o = [ordered]@{ Outer = (Shape $Kind ([ordered]@{ Other = 'v' })) }
            Get-TPNestedProperty -Object $o -Path 'Outer.Inner' -Default 'DEFAULT' | Should -Be 'DEFAULT'
        }
        It 'the shape as the root object is walked too' {
            Get-TPNestedProperty -Object (Shape $Kind ([ordered]@{ Inner = 'v' })) -Path 'Inner' -Default 'DEFAULT' | Should -Be 'v'
        }
    }

    Context 'Get-TPGroupHygieneType (Get-TPRuleList on GroupTypes)' {
        BeforeAll {
            function script:GroupType([System.Collections.IDictionary] $Fields) {
                $g = Shape $Kind $Fields
                & $script:Mod { param($Group) Get-TPGroupHygieneType -Group $Group } $g
            }
        }
        It 'an absent GroupTypes is Unknown, never a guessed type' {
            GroupType ([ordered]@{ SecurityEnabled = $true; MailEnabled = $false }) | Should -Be 'Unknown'
        }
        It 'a null GroupTypes is Unknown' {
            GroupType ([ordered]@{ GroupTypes = $null; SecurityEnabled = $true; MailEnabled = $false }) | Should -Be 'Unknown'
        }
        It 'an empty GroupTypes is a read answer: a plain security group' {
            GroupType ([ordered]@{ GroupTypes = @(); SecurityEnabled = $true; MailEnabled = $false }) | Should -Be 'Security'
        }
        It 'Unified is a Microsoft 365 group' {
            GroupType ([ordered]@{ GroupTypes = @('Unified'); SecurityEnabled = $false; MailEnabled = $true }) | Should -Be 'Microsoft365'
        }
    }

    Context 'Get-TPCAGuestScope (Test-TPFieldPresent on ExternalTenantsMembers)' {
        BeforeAll {
            function script:GuestScope([System.Collections.IDictionary] $Extra) {
                $f = [ordered]@{ GuestOrExternalUserTypes = 'b2bCollaborationGuest'; ExternalTenantsMembershipKind = 'enumerated' }
                foreach ($k in $Extra.Keys) { $f[$k] = $Extra[$k] }
                $s = Shape $Kind $f
                & $script:Mod { param($Scope) Get-TPCAGuestScope -Scope $Scope } $s
            }
        }
        It 'enumerated tenants whose member list is absent are not known' {
            $r = GuestScope ([ordered]@{})
            $r.AllTenants | Should -BeFalse
            $r.TenantsKnown | Should -BeFalse
        }
        It 'an empty member list names no tenant, so the tenants are still not known' {
            (GuestScope ([ordered]@{ ExternalTenantsMembers = @() })).TenantsKnown | Should -BeFalse
        }
        It 'a read member list is known and kept' {
            $r = GuestScope ([ordered]@{ ExternalTenantsMembers = @('11111111-1111-1111-1111-111111111111') })
            $r.TenantsKnown | Should -BeTrue
            @($r.Tenants) | Should -Be @('11111111-1111-1111-1111-111111111111')
        }
    }

    Context 'Get-TPWufbRingVerdict (Test-TPFieldPresent on each WufbSettings key)' {
        It 'an absent setting is NotRead; a present one, even null, is judged' {
            $ws = Shape $Kind ([ordered]@{ AutomaticUpdateMode = $null; UserPauseAccess = 'disabled' })
            $rows = @(& $script:Mod { param($Ring) Get-TPWufbRingVerdict -Ring $Ring } ([ordered]@{ DisplayName = 'Ring A'; WufbSettings = $ws }))
            $by = @{}; foreach ($r in $rows) { $by[$r.Cis] = $r.State }
            $by['104.1'] | Should -Be 'Short' -Because 'automaticUpdateMode was returned (as null), so it is judged, not NotRead'
            $by['104.2'] | Should -Be 'NotRead'
            $by['104.3'] | Should -Be 'NotRead'
            $by['104.4'] | Should -Be 'NotRead'
            $by['104.5'] | Should -Be 'Met'
        }
    }

    Context 'Invoke-TPCAWhatIfEvaluation (Test-TPFieldPresent on value and policyApplies)' {
        BeforeAll {
            $script:User = '00000000-0000-0000-0000-00000000000a'
            $script:App  = '00000003-0000-0ff1-ce00-000000000000'
            function script:WhatIf($Response) {
                & $script:Mod {
                    param($Resp, $User, $App)
                    $script:TPTestWhatIfResponse = $Resp
                    function script:Invoke-MgGraphRequest {
                        [CmdletBinding()]
                        param([string] $Method, [string] $Uri, $Body, [string] $ContentType, [string] $OutputType)
                        $script:TPTestWhatIfResponse
                    }
                    try { @(Invoke-TPCAWhatIfEvaluation -UserId $User -ApplicationId $App -ClientAppType 'browser') }
                    finally {
                        Remove-Item -Path function:script:Invoke-MgGraphRequest -ErrorAction SilentlyContinue
                        Remove-Variable -Name TPTestWhatIfResponse -Scope Script -ErrorAction SilentlyContinue
                    }
                } $Response $script:User $script:App
            }
        }
        It 'a response with no value collection is a failed evaluation, never "no policy applies"' {
            { WhatIf (Shape $Kind ([ordered]@{ '@odata.context' = 'x' })) } | Should -Throw '*no value collection*'
        }
        It 'an empty value collection is a read answer: no policy applies' {
            @(WhatIf (Shape $Kind ([ordered]@{ value = @() }))).Count | Should -Be 0
        }
        It 'a result row without policyApplies is a failed evaluation' {
            $row = Shape $Kind ([ordered]@{ id = 'p1'; displayName = 'P1' })
            { WhatIf ([ordered]@{ value = @($row) }) } | Should -Throw '*no policyApplies*'
        }
        It 'a row that applies is read' {
            $row = Shape $Kind ([ordered]@{ id = 'p1'; displayName = 'P1'; state = 'enabled'; policyApplies = $true
                                            grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } })
            $r = @(WhatIf ([ordered]@{ value = @($row) }))
            $r.Count | Should -Be 1
            $r[0].RequiresMfa | Should -BeTrue
        }
    }

    Context 'AAD-6.2 Test-TPControlAADUserConsent (Get-TPRuleList on PermissionGrantPolicies)' {
        BeforeAll {
            function script:Consent([System.Collections.IDictionary] $Fields) {
                Clear-TPState
                Set-TPRawData -Key 'AAD-IdentityGovernance' -Data (Bag @{
                        ExternalCollab = (Shape $Kind $Fields)
                        SectionStatus  = @{ ExternalCollab = 'Collected' } })
                Finding 'Test-TPControlAADUserConsent' 'AAD-6.2'
            }
        }
        AfterAll { Clear-TPState }
        It 'an absent setting is not assessed' {
            $f = Consent ([ordered]@{ AllowInvitesFrom = 'everyone' })
            $f.Count | Should -Be 1
            $f[0].State | Should -Be 'NotApplicable'
            $f[0].Detail | Should -Match 'was not returned'
        }
        It 'a null setting is not assessed' {
            (Consent ([ordered]@{ PermissionGrantPolicies = $null }))[0].State | Should -Be 'NotApplicable'
        }
        It 'an empty list (no user consent at all) is Satisfied, not "not returned"' {
            $f = Consent ([ordered]@{ PermissionGrantPolicies = @() })
            $f[0].State | Should -Be 'Satisfied'
            $f[0].Detail | Should -Match 'Users cannot consent'
        }
        It 'the legacy any-app consent policy is a Gap' {
            (Consent ([ordered]@{ PermissionGrantPolicies = @('ManagePermissionGrantsForSelf.microsoft-user-default-legacy') }))[0].State | Should -Be 'Gap'
        }
    }

    Context 'EXO-5.3 Test-TPControlEXOSafeSenderOverride (Test-TPFieldPresent on AllowedSenderDomains)' {
        BeforeAll {
            function script:SafeSender([System.Collections.IDictionary] $Fields) {
                Clear-TPState
                Set-TPRawData -Key 'EXO-MailboxConfig' -Data (Bag @{
                        AntiSpamPolicies = @((Shape $Kind $Fields))
                        SectionStatus    = @{ AntiSpamPolicies = 'Collected' } })
                Finding 'Test-TPControlEXOSafeSenderOverride' 'EXO-5.3'
            }
            $script:Unread = 'allowed sender and domain lists of the anti-spam policies were not collected'
        }
        AfterAll { Clear-TPState }
        It 'a policy without the allowed-domain list is not assessed' {
            $f = SafeSender ([ordered]@{ Name = 'Default'; IsDefault = $true })
            $f[0].State | Should -Be 'NotApplicable'
            $f[0].Detail | Should -Match $script:Unread
        }
        It 'a policy whose allowed-domain list was read (empty) is judged, not reported unread' {
            $f = SafeSender ([ordered]@{ Name = 'Default'; IsDefault = $true; AllowedSenderDomains = @(); AllowedSenders = @() })
            $f.Count | Should -BeGreaterThan 0
            $f[0].Detail | Should -Not -Match $script:Unread
        }
    }

    Context 'DNS-2.3 Test-TPControlDNSTLSCertExpiry (Get-TPRuleList on Errors)' {
        BeforeAll {
            function script:Tls([System.Collections.IDictionary] $Fields) {
                Clear-TPState
                Set-TPRawData -Key 'DNS-EmailRecords' -Data (Bag @{
                        DomainCount = 1
                        Domains     = @{ 'contoso.example' = (Shape $Kind $Fields) } })
                Finding 'Test-TPControlDNSTLSCertExpiry' 'DNS-2.3'
            }
        }
        AfterAll { Clear-TPState }
        It 'with no Errors field, missing TLS data is reported as not collected' {
            $f = Tls ([ordered]@{ MX = @() })
            $f[0].State | Should -Be 'NotApplicable'
            $f[0].Detail | Should -Match 'has no TLS cert data collected'
        }
        It 'a null Errors field reads as no errors, not as one null error' {
            (Tls ([ordered]@{ Errors = $null }))[0].Detail | Should -Match 'has no TLS cert data collected'
        }
        It 'a recorded time-budget error explains why TLS was not probed' {
            (Tls ([ordered]@{ Errors = @('TimeBudget: stopped before TLS probe') }))[0].Detail | Should -Match 'time budget exceeded before TLS probe'
        }
    }
}
