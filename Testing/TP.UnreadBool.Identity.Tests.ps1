#Requires -Version 7.6
#
# TP.UnreadBool.Identity.Tests.ps1
# TenantPosture
#
# Pins the identity-area boolean reads that took an unread value as a value
# (Honesty Principle 2: not-read-is-not-a-pass). Each case names the old verdict.
#   1. AAD-Users: isMfaRegistered / isAdmin / isMfaCapable / isPasswordlessCapable
#      not returned were [bool]-cast to $false ("not registered", "not an admin").
#   2. AAD-1.2: a registration row without isMfaRegistered counted as registered
#      (false Satisfied, false "all registered" under Security Defaults).
#   3. AAD-12.1: a row without the MFA flags counted as no MFA (false Gap), a member
#      whose accountEnabled was not read silently left the population (false
#      Satisfied), and the string 'False' read as registered.
#   4. AAD-DirectoryRoles / AAD-AppPermissions: isBuiltIn, isEnabled and the
#      grantee's accountEnabled not returned were stored as values.
#   5. Named locations: isTrusted not returned was "not trusted" (AAD-2.2 Partial;
#      CA checklist MT.1011 Fail); a country location is untrusted by its type.
#   6. AAD-CAWhatIf sampled only accounts read as enabled (pinned).
#   7. AAD-10.4: a session control whose on/off setting was not read was "off"
#      (false Partial on sign-in frequency and on the persistent browser session).
#   8. AAD-11.7: a role whose Microsoft isPrivileged flag was not read was "not
#      privileged" (false Gap).
#   9. EXO-6.1 / EXO-6.2: a forwarding row with no classification read as internal,
#      and a shared mailbox account whose accountEnabled was not read as blocked
#      (false Satisfied).
#  10. AAD-12.2: SignInActivityLicensed absent is not "licensed" (pinned; no change).
#  11. Change impact and AI use review: an unread registration or admin flag is
#      named as not established, never listed or cleared.
#
# Data keys: AAD-Users, AAD-AuthPolicies, AAD-CAPolicies, AAD-DirectoryRoles,
# AAD-AppPermissions, AAD-CAWhatIf, AAD-Inventory, EXO-Inventory.
# Collector cases stub Invoke-TPGraphRequest in module scope and feed raw Graph
# shapes with the property OMITTED, never set to $null.

Describe 'Identity boolean reads: unread is unknown' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:GA  = '62e90394-69f5-4237-9190-012177145e10'
        function script:Raw { param([hashtable] $Data) [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-11-30T00:00:00Z'; Success = $true; Data = $Data } }
        function script:Verdict { param([string] $Fn, [string] $Cid) & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[-1] }
        function script:Members {
            Set-TPRawData -Key 'AAD-Users' -Data (Raw @{
                Users = @(
                    @{ UserPrincipalName = 'a@corp.example'; DisplayName = 'A'; AccountEnabled = $true; UserType = 'Member' }
                    @{ UserPrincipalName = 'b@corp.example'; DisplayName = 'B'; AccountEnabled = $true; UserType = 'Member' })
                MFARegistration = @{ RegistrationDetails = @(
                    @{ UserPrincipalName = 'a@corp.example'; IsMfaRegistered = $true; IsMfaCapable = $true }
                    @{ UserPrincipalName = 'b@corp.example' }) } })
        }
        function script:Pol {
            param([string] $Name = 'p', [string] $State = 'enabled', [string[]] $Users = @('All'), [string[]] $Roles = @(),
                  [string[]] $Grant = @(), [hashtable] $Session = @{}, [string] $FilterMode = '', [string] $FilterRule = '')
            @{ DisplayName = $Name; State = $State
               Conditions = @{ ClientAppTypes = @('all'); SignInRiskLevels = @(); UserRiskLevels = @(); Platforms = @(); ExcludePlatforms = @()
                   Users = @{ IncludeUsers = $Users; IncludeGroups = @(); IncludeRoles = $Roles; ExcludeUsers = @(); ExcludeGroups = @(); ExcludeRoles = @() }
                   Applications = @{ Include = @('All'); Exclude = @() }
                   Locations = @{ Include = @(); Exclude = @() }
                   Devices = @{ FilterMode = $FilterMode; FilterRule = $FilterRule }
                   ClientApplications = @{ IncludeServicePrincipals = @() } }
               GrantControls = @{ Operator = 'OR'; BuiltInControls = $Grant; AuthStrengthId = ''; TermsOfUse = @() }
               SessionControls = $Session }
        }
        function script:Ca { param([object[]] $Policies, [object[]] $Locations = @(), [switch] $GuestRead)
            $d = @{ Policies = @($Policies); NamedLocations = @($Locations); SectionStatus = @{ TokenProtection = 'Collected'; PolicyCompleteness = 'Collected'; NamedLocations = 'Collected' } }
            if ($GuestRead) { $d.GuestConditionsRead = $true }
            Set-TPRawData -Key 'AAD-CAPolicies' -Data (Raw $d)
        }
    }

    BeforeEach { Clear-TPState }

    Context '1. AAD-Users collector stores the registration flags tri-state' {
        It 'an omitted flag is $null, the string False is $false, and the totals count only read flags' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest {
                if ($Uri -match 'userRegistrationDetails') {
                    return @{ value = @(
                        @{ id = '1'; userPrincipalName = 'a@corp.example'; isAdmin = $true; isMfaRegistered = $true; isMfaCapable = $true; isPasswordlessCapable = $false; methodsRegistered = @('microsoftAuthenticatorPush') }
                        @{ id = '2'; userPrincipalName = 'b@corp.example'; methodsRegistered = @() }
                        @{ id = '3'; userPrincipalName = 'c@corp.example'; isAdmin = 'False'; isMfaRegistered = 'False'; isMfaCapable = 'False'; isPasswordlessCapable = 'False'; methodsRegistered = @() }) }
                }
                return @{ value = @() }
            }
            Invoke-TPCollectAADUsers 3>$null | Out-Null
            $reg = (Get-TPRawData -Key 'AAD-Users').Data.MFARegistration
            $b = @($reg.RegistrationDetails | Where-Object { $_.UserPrincipalName -eq 'b@corp.example' })[0]
            foreach ($k in 'IsAdmin', 'IsMfaRegistered', 'IsMfaCapable', 'IsPasswordlessCapable') {
                $null -eq $b[$k] | Should -BeTrue -Because "$k was not returned (was: [bool] `$false)"
            }
            $c = @($reg.RegistrationDetails | Where-Object { $_.UserPrincipalName -eq 'c@corp.example' })[0]
            foreach ($k in 'IsAdmin', 'IsMfaRegistered', 'IsMfaCapable', 'IsPasswordlessCapable') {
                $c[$k] | Should -BeOfType [bool]
                $c[$k] | Should -BeFalse -Because "the string 'False' is false, not truthy"
            }
            $reg.TotalUsersWithMFA    | Should -Be 1
            $reg.TotalUsersWithoutMFA | Should -Be 1 -Because 'the row whose flag was not returned is in neither total'
        }
    }

    Context '2. AAD-1.2 does not count an unread registration flag either way' {
        It 'Conditional Access path: full enforcement with one flag unread is not assessed (was: Satisfied)' {
            Members
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Raw @{ SecurityDefaults = @{ IsEnabled = $false } })
            Set-TPRawData -Key 'AAD-CAPolicies' -Data (Raw @{ Policies = @(@{ DisplayName = 'Require MFA'; State = 'enabled'
                Conditions = @{ Users = @{ IncludeUsers = @('All') }; Applications = @{ Include = @('All') } }
                GrantControls = @{ Operator = 'OR'; BuiltInControls = @('mfa'); AuthStrengthId = '' } }) })
            $f = Verdict 'Test-TPControlAADMFA' 'AAD-1.2'
            $f.State        | Should -Be 'NotApplicable'
            $f.Detail       | Should -Match 'did not return isMfaRegistered'
            $f.Detail       | Should -Match 'b@corp\.example'
            $f.CurrentValue | Should -Match '1 not read'
        }
        It 'Security Defaults path: no "all registered" claim when a flag was not read' {
            Members
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Raw @{ SecurityDefaults = @{ IsEnabled = $true } })
            $f = Verdict 'Test-TPControlAADMFA' 'AAD-1.2'
            $f.State        | Should -Be 'Partial'
            $f.Detail       | Should -Not -Match 'all 2 enabled member account\(s\) have registered'
            $f.Detail       | Should -Match '1 of 2 enabled member account\(s\) have registered, and none was read as unregistered'
            $f.CurrentValue | Should -Not -Match '100% registered'
        }
    }

    Context '3. AAD-12.1 names what it could not judge' {
        It 'a registration row with neither MFA flag is not assessed (was: Gap, counted as no MFA)' {
            Members
            $f = Verdict 'Test-TPControlInventoryMFAUsers' 'AAD-12.1'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'b@corp\.example: isMfaCapable and isMfaRegistered not read'
        }
        It 'a member whose accountEnabled was not read and is not MFA capable is not assessed (was: dropped, Satisfied)' {
            Set-TPRawData -Key 'AAD-Users' -Data (Raw @{
                Users = @(
                    @{ UserPrincipalName = 'a@corp.example'; DisplayName = 'A'; AccountEnabled = $true; UserType = 'Member' }
                    @{ UserPrincipalName = 'c@corp.example'; DisplayName = 'C'; UserType = 'Member' })
                MFARegistration = @{ RegistrationDetails = @(@{ UserPrincipalName = 'a@corp.example'; IsMfaRegistered = $true; IsMfaCapable = $true }) } })
            $f = Verdict 'Test-TPControlInventoryMFAUsers' 'AAD-12.1'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'c@corp\.example: accountEnabled not read'
        }
        It "the string 'False' for isMfaRegistered reads as not registered (was: registered)" {
            Set-TPRawData -Key 'AAD-Users' -Data (Raw @{
                Users = @(@{ UserPrincipalName = 'a@corp.example'; DisplayName = 'A'; AccountEnabled = $true; UserType = 'Member' })
                MFARegistration = @{ RegistrationDetails = @(@{ UserPrincipalName = 'a@corp.example'; IsMfaRegistered = 'False' }) } })
            (Verdict 'Test-TPControlInventoryMFAUsers' 'AAD-12.1').State | Should -Be 'Gap'
        }
    }

    Context '4. Role definitions and app grantees keep unread flags unread' {
        It 'the roles collector stores $null for isBuiltIn and isEnabled not returned (was: $false and $true)' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest {
                if ($Uri -match 'roleDefinitions') { return @{ value = @(@{ id = 'r1'; displayName = 'Custom Reader' }) } }
                return @{ value = @() }
            }
            $r = Invoke-TPCollectAADRoles 3>$null
            $d = @($r.Data.RoleDefinitions | Where-Object { $_.Id -eq 'r1' })[0]
            $null -eq $d.IsBuiltIn | Should -BeTrue
            $null -eq $d.IsEnabled | Should -BeTrue
        }
        It 'the app permissions collector stores $null for an unread or unknown grantee accountEnabled (was: enabled)' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest {
                if ($Uri -like '*/organization?*') { return @{ value = @(@{ id = '11111111-1111-1111-1111-111111111111' }) } }
                if ($Uri -like '*servicePrincipals?*$select=id,appId,displayName,appOwnerOrganizationId*') {
                    return @{ value = @(@{ id = 'sp-x'; appId = 'xxxx'; displayName = 'X App'; appOwnerOrganizationId = '99999999-9999-9999-9999-999999999999'; servicePrincipalType = 'Application' }) }
                }
                if ($Uri -like "*appId eq '00000003-0000-0000-c000-000000000000'*") {
                    return @{ value = @(@{ id = 'sp-graph'; displayName = 'Microsoft Graph'; appRoles = @(@{ id = 'role-userr'; value = 'User.Read.All' }) }) }
                }
                if ($Uri -like '*sp-graph/appRoleAssignedTo*') {
                    return @{ value = @(
                        @{ principalId = 'sp-x';    principalDisplayName = 'X App';    principalType = 'ServicePrincipal'; appRoleId = 'role-userr'; createdDateTime = '2026-01-01T00:00:00Z' }
                        @{ principalId = 'sp-gone'; principalDisplayName = 'Gone App'; principalType = 'ServicePrincipal'; appRoleId = 'role-userr'; createdDateTime = '2026-01-01T00:00:00Z' }) }
                }
                return @{ value = @() }
            }
            $r = Invoke-TPCollectAADAppPermissions 3>$null
            $null -eq $r.Data.Principals['sp-x'].Enabled | Should -BeTrue
            $grants = @($r.Data.Grants)
            $grants.Count | Should -Be 2
            foreach ($g in $grants) { $null -eq $g.AccountEnabled | Should -BeTrue -Because "$($g.PrincipalId) accountEnabled was not read" }
        }
    }

    Context '5. Named locations: isTrusted not read is not "not trusted"' {
        It 'the CA collector stores a country location as untrusted by type and an IP location without isTrusted as $null' {
            Mock -ModuleName TenantPosture Invoke-TPGraphRequest {
                if ($Uri -match 'namedLocations') {
                    return @{ value = @(
                        @{ '@odata.type' = '#microsoft.graph.countryNamedLocation'; id = 'l-c'; displayName = 'Countries'; countriesAndRegions = @('US') }
                        @{ '@odata.type' = '#microsoft.graph.ipNamedLocation'; id = 'l-ip'; displayName = 'HQ'; ipRanges = @(@{ cidrAddress = '203.0.113.0/24' }) }) }
                }
                return @{ value = @() }
            }
            Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
            $locs = @((Get-TPRawData -Key 'AAD-CAPolicies').Data.NamedLocations)
            (@($locs | Where-Object { $_.Id -eq 'l-c' })[0]).IsTrusted | Should -BeFalse
            $null -eq (@($locs | Where-Object { $_.Id -eq 'l-ip' })[0]).IsTrusted | Should -BeTrue -Because 'isTrusted was not returned (was: $false)'
        }
        It 'AAD-2.2 with no trusted location and one whose flag was not read is not assessed (was: Partial)' {
            Ca @() @(@{ Id = 'l-ip'; DisplayName = 'HQ'; OdataType = '#microsoft.graph.ipNamedLocation' })
            $f = Verdict 'Test-TPControlAADNamedLocations' 'AAD-2.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'HQ: isTrusted not read'
        }
        It 'CA checklist MT.1011 is not assessed when the excluded location''s trusted flag was not read (was: Fail)' {
            $bg = '99999999-9999-9999-9999-999999999999'
            $pol = @{ Id = 'p1'; DisplayName = 'Sec info'; State = 'enabled'
                Conditions = @{ ClientAppTypes = @('all'); SignInRiskLevels = @(); UserRiskLevels = @(); AuthFlows = @(); Platforms = @(); ExcludePlatforms = @()
                    Locations = @{ Include = @('All'); Exclude = @('l-ip') }
                    Users = @{ IncludeUsers = @('All'); ExcludeUsers = @($bg); IncludeGroups = @(); ExcludeGroups = @(); IncludeRoles = @(); ExcludeRoles = @(); IncludeGuestsOrExternalUsers = $null; ExcludeGuestsOrExternalUsers = $null }
                    Applications = @{ Include = @(); Exclude = @(); UserActions = @('urn:user:registersecurityinfo'); AuthenticationContext = @(); ApplicationFilterPresent = $false }
                    Devices = @{ FilterMode = ''; FilterRule = '' }
                    ClientApplications = @{ IncludeServicePrincipals = @(); ExcludeServicePrincipals = @() }
                    AgentIdRiskLevels = @() }
                GrantControls = @{ Operator = 'OR'; BuiltInControls = @('mfa'); CustomControls = @(); AuthStrengthId = ''; AuthStrengthRequirementsSatisfied = '' }
                SessionControls = @{ SignInFrequency = $null; PersistentBrowser = $null; ApplicationEnforcedRestrictions = $null } }
            $raw = { param($loc) @{ 'AAD-CAPolicies' = @{ Success = $true; Data = @{ Policies = @($pol); NamedLocations = @($loc)
                SectionStatus = @{ ReferencedObjects = 'Collected'; PolicyCompleteness = 'Collected' }; ReferencedObjects = @{ Objects = @() } } } } }
            $ea = @{ EmergencyAccess = @{ "user:$bg" = 1 } }
            $row = @((Get-TPCAChecklist -RawData (& $raw @{ Id = 'l-ip'; DisplayName = 'HQ' }) -EmergencyAccessRecord $ea).Rows | Where-Object { $_.Id -eq 'MT.1011' })[0]
            $row.Status | Should -Be 'NotAssessed'
            $row.Detail | Should -Match 'trusted flag of a named location excluded by Sec info was not read'
            $row = @((Get-TPCAChecklist -RawData (& $raw @{ Id = 'l-ip'; DisplayName = 'HQ'; IsTrusted = $true }) -EmergencyAccessRecord $ea).Rows | Where-Object { $_.Id -eq 'MT.1011' })[0]
            $row.Status | Should -Be 'Pass' -Because 'a location read as trusted still passes'
        }
    }

    Context '6. The What If collector samples only accounts read as enabled' {
        It 'an account whose accountEnabled was not read is not sampled' {
            & $script:Mod {
                Set-TPRawData -Key 'AAD-Users' -Data @{ Success = $true; Data = @{ Users = @(
                    @{ Id = '00000000-0000-0000-0000-00000000000a'; UserPrincipalName = 'a@contoso.com'; AccountEnabled = $true; UserType = 'Member' },
                    @{ Id = '00000000-0000-0000-0000-00000000000b'; UserPrincipalName = 'b@contoso.com'; UserType = 'Member' }) } }
                function script:Invoke-TPCAWhatIfEvaluation { param($UserId, $ApplicationId, $ClientAppType) @() }
                try {
                    $r = Invoke-TPCollectAADCAWhatIf -SampleSize 5
                    @(@($r.Data.Users | Where-Object Kind -eq 'Regular').UserPrincipalName) | Should -Be @('a@contoso.com')
                } finally { Remove-Item function:Invoke-TPCAWhatIfEvaluation -ErrorAction SilentlyContinue }
            }
        }
    }

    Context '7. AAD-10.4 session controls whose on/off setting was not read' {
        BeforeAll {
            $script:Catalog104 = {
                Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Raw @{ RoleDefinitions = @(@{ Id = $script:GA; DisplayName = 'Global Administrator'; IsPriv = $true; IsPrivileged = $true }) })
            }
            $script:AdminRoles = @(@($script:GA) + @(& $script:Mod { @(Get-TPCisAdminRoles | ForEach-Object { $_.Id }) }) | Select-Object -Unique)
            $script:GuestPol = {
                $p = Pol -Name 'Guests SIF' -Users @() -Session @{ SignInFrequency = @{ IsEnabled = $true; FrequencyInterval = 'timeBased'; Value = 8; Type = 'hours' } }
                $p.Conditions.Users.IncludeGuestsOrExternalUsers = @{ GuestOrExternalUserTypes = 'internalGuest,b2bCollaborationGuest,b2bCollaborationMember,b2bDirectConnectUser,otherExternalUser,serviceProvider'; ExternalTenantsMembershipKind = 'all' }
                $p
            }
        }
        It 'a 4-hour sign-in frequency whose on/off setting was not read is not a shortfall (was: Partial)' {
            & $script:Catalog104
            $admins = Pol -Name 'Admins 4h' -Users @() -Roles $script:AdminRoles -Session @{
                SignInFrequency = @{ FrequencyInterval = 'timeBased'; Value = 4; Type = 'hours' }
                PersistentBrowser = @{ IsEnabled = $true; Mode = 'never' } }
            Ca @($admins, (& $script:GuestPol)) -GuestRead
            $f = Verdict 'Test-TPControlAADSignInFrequency' 'AAD-10.4'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Admins 4h turn their sign-in frequency control on, because its on/off setting was not read'
        }
        It 'a never-persistent browser control whose on/off setting was not read is not a shortfall (was: Partial)' {
            & $script:Catalog104
            $admins = Pol -Name 'Admins 4h' -Users @() -Roles $script:AdminRoles -Session @{
                SignInFrequency = @{ IsEnabled = $true; FrequencyInterval = 'timeBased'; Value = 4; Type = 'hours' }
                PersistentBrowser = @{ Mode = 'never' } }
            Ca @($admins, (& $script:GuestPol)) -GuestRead
            $f = Verdict 'Test-TPControlAADSignInFrequency' 'AAD-10.4'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Admins 4h turn on their never-persistent browser session control, because its on/off setting was not read'
        }
    }

    Context '8. AAD-11.7 a role whose isPrivileged flag was not read' {
        It 'both halves scoped only to such a role are not assessed (was: Gap, "no privileged role included")' {
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Raw @{ RoleDefinitions = @(
                @{ Id = $script:GA; DisplayName = 'Global Administrator'; IsPriv = $true },
                @{ Id = 'custom'; DisplayName = 'Custom Ops'; IsPriv = $false }) })
            $comp = Pol -Name 'Ops compliant' -Users @() -Roles @('custom') -Grant @('compliantDevice')
            $paw  = Pol -Name 'Ops PAW' -Users @() -Roles @('custom') -Grant @('block') -FilterMode 'exclude' -FilterRule 'device.extensionAttribute1 -eq "PAW"'
            Ca @($comp, $paw)
            $f = Verdict 'Test-TPControlAADPrivilegedWorkstation' 'AAD-11.7'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match "Microsoft's isPrivileged flag was not read for the role\(s\) they include \(Custom Ops\)"
            $f.Detail | Should -Not -Match 'no privileged role included'
        }
    }

    Context '9. EXO-6.1 and EXO-6.2 against unread classification and sign-in state' {
        It 'a forwarding row with neither IsExternal nor Classification is not assessed (was: Satisfied as internal)' {
            Set-TPRawData -Key 'EXO-Inventory' -Data (Raw @{ SectionStatus = @{ ForwardingMailboxes = 'Collected' }
                ForwardingMailboxes = @(@{ DisplayName = 'Sales'; UPN = 'sales@contoso.com'; ForwardingAddress = 'x@fabrikam.example' }) })
            (Verdict 'Test-TPControlInventoryExternalForwarding' 'EXO-6.1').State | Should -Be 'NotApplicable'
        }
        It "IsExternal as the string 'False' is not external" {
            Set-TPRawData -Key 'EXO-Inventory' -Data (Raw @{ SectionStatus = @{ ForwardingMailboxes = 'Collected' }
                ForwardingMailboxes = @(@{ DisplayName = 'Sales'; UPN = 'sales@contoso.com'; ForwardingAddress = 'ops@contoso.com'; IsExternal = 'False'; Classification = 'Internal' }) })
            (Verdict 'Test-TPControlInventoryExternalForwarding' 'EXO-6.1').State | Should -Be 'Satisfied'
        }
        It 'a shared mailbox whose account accountEnabled was not read is not assessed (was: Satisfied as blocked)' {
            Set-TPRawData -Key 'EXO-Inventory' -Data (Raw @{ SectionStatus = @{ AllSharedMailboxes = 'Collected'; SharedMailboxes = 'Collected' }
                AllSharedMailboxes = @(@{ DisplayName = 'Info'; UPN = 'info@contoso.com'; PrimarySmtp = 'info@contoso.com' }) })
            Set-TPRawData -Key 'AAD-Users' -Data (Raw @{ Users = @(@{ UserPrincipalName = 'info@contoso.com'; UserType = 'Member' }) })
            $f = Verdict 'Test-TPControlInventorySharedMailboxSignIn' 'EXO-6.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'info@contoso\.com: accountEnabled not read'
        }
    }

    Context '10. AAD-12.2 SignInActivityLicensed' {
        It 'absent is not "unlicensed" and not "licensed": the replay gate decides; the string False is unlicensed' {
            $guests = @(@{ DisplayName = 'G'; UPN = 'g@fabrikam.example'; AccountEnabled = $true })
            Set-TPRawData -Key 'AAD-Inventory' -Data (Raw @{ GuestUsers = $guests })
            $f = Verdict 'Test-TPControlInventoryStaleGuests' 'AAD-12.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'predates recording'
            Clear-TPState
            Set-TPRawData -Key 'AAD-Inventory' -Data (Raw @{ GuestUsers = $guests; SignInActivityLicensed = 'False' })
            (Verdict 'Test-TPControlInventoryStaleGuests' 'AAD-12.2').Detail | Should -Match 'requires Microsoft Entra ID P1 or P2'
        }
    }

    Context '11. Change impact and the AI use review' {
        BeforeAll {
            $script:ImpactRaw = { param([object[]] $Rows)
                @{ 'AAD-Users' = @{ Success = $true; Data = @{ Users = @(); SectionStatus = @{ MFARegistration = 'Collected' }; MFARegistration = @{ RegistrationDetails = @($Rows) } } } } }
            $script:Impact = { param([string] $Type, $Raw) & $script:Mod { param($s, $r) Get-TPChangeImpactEvidence -Spec $s -RawData $r -EmergencyAccessRecord $null } @{ Type = $Type } $Raw }
        }
        It 'MfaUnregistered: an unread isMfaRegistered is not listed and the list is not complete (was: listed as no method)' {
            $b = & $script:Impact 'MfaUnregistered' (& $script:ImpactRaw @(@{ Id = '2'; UserPrincipalName = 'b@corp.example'; UserDisplayName = 'B' }))
            $b.Status | Should -Be 'NotEstablished'
            $b.Count  | Should -Be 0
            $b.Note   | Should -Match '1 account\(s\) were not read for whether a method is registered'
            $b = & $script:Impact 'MfaUnregistered' (& $script:ImpactRaw @(@{ Id = '1'; UserPrincipalName = 'a@corp.example'; UserDisplayName = 'A'; IsMfaRegistered = $false }))
            $b.Status | Should -Be 'Named'
            $b.Complete | Should -BeTrue
        }
        It 'AdminsWithoutPhishResistant: an unread isAdmin is not cleared (was: "not an admin", NoneFound)' {
            $b = & $script:Impact 'AdminsWithoutPhishResistant' (& $script:ImpactRaw @(@{ Id = '2'; UserPrincipalName = 'b@corp.example'; UserDisplayName = 'B'; AuthMethodsRegistered = @('mobilePhone') }))
            $b.Status | Should -Be 'NotEstablished'
            $b.Note   | Should -Match 'whether the account is an administrator \(isAdmin\)'
        }
        It 'AI use review: a registration row without the MFA flags is not established (was: NotMet, "no method registered")' {
            $r = & $script:Mod { param($f) Get-TPAiUseUserReadiness -UserFacts $f } @{ UserPrincipalName = 'a@b.example'; UsersRead = 'Collected'; Found = $true; AccountEnabled = $true; UserType = 'Member'; AssignedSkuIds = @(); MfaRead = 'Collected'; MfaFound = $true }
            $row = @($r.Rows | Where-Object { $_.Requirement -eq 'Multifactor authentication registered' })[0]
            $row.Status | Should -Be 'NotEstablished'
            $r = & $script:Mod { param($f) Get-TPAiUseUserReadiness -UserFacts $f } @{ UserPrincipalName = 'a@b.example'; UsersRead = 'Collected'; Found = $true; AccountEnabled = $true; UserType = 'Member'; AssignedSkuIds = @(); MfaRead = 'Collected'; MfaFound = $true; IsMfaRegistered = $false }
            @($r.Rows | Where-Object { $_.Requirement -eq 'Multifactor authentication registered' })[0].Status | Should -Be 'NotMet'
        }
    }
}
