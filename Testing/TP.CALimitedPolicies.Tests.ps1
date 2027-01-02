#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
#
# TP.CALimitedPolicies.Tests.ps1
# TenantPosture
#
# Purpose: no Conditional Access check passes on a limited policy.
#   For every control that judges Conditional Access policies, this suite builds
#   a tenant the control passes, then limits ONE policy ONE way at a time (an
#   excluded application, one platform, trusted locations left out, a device
#   filter, a single user, report-only, ...) and requires the verdict to drop to
#   the state the limit deserves:
#     Narrow   the policy no longer reaches everyone on everything  -> Gap
#     Exclude  named principals are left out of a policy that does   -> Partial
#     Staged   report-only, which enforces nothing                   -> never a pass
#   A limit a control rightly disregards is listed in its row's Accept with the
#   reason, and the test fails if that exception stops being true. A control
#   that starts reading Conditional Access without a row here fails the last
#   Context, so a new check cannot ship without the same questions asked of it.
#   The same limits are applied to every template of the Conditional Access view
#   ("Enforced" must become "Similar").
# Data keys consumed: none (raw data is built here, in the shape the collectors store).
# Graph scopes / cmdlets: none.

BeforeDiscovery {
    # Row ids only; the policies are built in BeforeAll. The last Context fails when
    # this list and the rows differ.
    $rowIds = @('AAD-1.1', 'AAD-1.2', 'AAD-1.3', 'AAD-1.3 standard MFA', 'AAD-1.4', 'AAD-1.5', 'AAD-2.1', 'AAD-2.1 admins only', 'AAD-2.3', 'AAD-3.3',
                'AAD-10.1', 'AAD-10.4', 'AAD-11.1', 'AAD-11.4', 'AAD-11.5', 'AAD-11.7', 'AAD-11.8', 'AAD-11.9', 'AAD-11.10', 'EXO-1.6', 'EXO-12.2', 'INT-1.2')
    $templateIds = @('block-legacy-auth', 'mfa-all-users', 'mfa-admins', 'admin-phish-resistant-mfa', 'mfa-azure-mgmt', 'block-device-code', 'sign-in-risk',
                     'user-risk', 'device-compliance-all-users', 'compliant-hybrid-or-mfa-all-users', 'persistent-browser')
}

Describe 'No Conditional Access check passes on a limited policy' {

    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        # Every administrator role any of these controls asks about.
        $script:Roles = @(& $script:Mod { @(Get-TPCisAdminRoles | ForEach-Object { $_.Id }) + @($script:TPCis5225AdminRoles.Keys) } | Sort-Object -Unique)
        $script:GA = '62e90394-69f5-4237-9190-012177145e10'

        function script:Bag([hashtable] $Data) { [ordered]@{ CollectorId = 'x'; CollectedAt = '2027-01-02T00:00:00Z'; Success = $true; Data = $Data } }

        # One enabled policy for all users on all resources, as the collector stores
        # it, with every condition present and empty.
        function script:New-Pol {
            param([string] $Name, [hashtable] $Set = @{})
            $v = @{ Users = @('All'); Roles = @(); Guests = $null; Apps = @('All'); Context = @(); ClientApps = @('all'); Grant = @('mfa'); Op = 'OR'; SignInRisk = @(); UserRisk = @()
                    Flows = @(); Session = @{}; Strength = ''; Terms = @(); Platforms = @(); FilterMode = ''; FilterRule = ''; Sp = @(); SpRisk = @(); Agent = @(); AgentRisk = @() }
            foreach ($k in $Set.Keys) { if (-not $v.ContainsKey($k)) { throw "New-Pol has no '$k'." }; $v[$k] = $Set[$k] }
            $session = @{ SignInFrequency = $null; ContinuousAccessEvaluation = ''; ApplicationEnforcedRestrictions = $null; SecureSignInSession = $null; PersistentBrowser = $null }
            foreach ($k in $v.Session.Keys) { $session[$k] = $v.Session[$k] }
            @{ Id = $Name; DisplayName = $Name; State = 'enabled'; CreatedDateTime = ''; ModifiedDateTime = ''
               Conditions = @{
                   ClientAppTypes = @($v.ClientApps); SignInRiskLevels = @($v.SignInRisk); UserRiskLevels = @($v.UserRisk); InsiderRiskLevels = @(); AuthFlows = @($v.Flows)
                   Platforms = @($v.Platforms); ExcludePlatforms = @(); Locations = @{ Include = @(); Exclude = @() }
                   Users = @{ IncludeUsers = @($v.Users); ExcludeUsers = @(); IncludeGroups = @(); ExcludeGroups = @(); IncludeRoles = @($v.Roles); ExcludeRoles = @()
                              IncludeGuestsOrExternalUsers = $(if ($v.Guests) { $v.Guests.Clone() }); ExcludeGuestsOrExternalUsers = $null }
                   Applications = @{ Include = @($v.Apps); Exclude = @(); UserActions = @(); AuthenticationContext = @($v.Context); ApplicationFilterPresent = $false }
                   Devices = @{ FilterMode = $v.FilterMode; FilterRule = $v.FilterRule; ExcludedStates = @() }
                   ClientApplications = @{ IncludeServicePrincipals = @($v.Sp); ExcludeServicePrincipals = @(); ServicePrincipalFilterPresent = $false
                                           IncludeAgentIdServicePrincipals = @($v.Agent); ExcludeAgentIdServicePrincipals = @(); AgentIdFilterPresent = $false }
                   ServicePrincipalRiskLevels = @($v.SpRisk); AgentIdRiskLevels = @($v.AgentRisk) }
               GrantControls = @{ Operator = $v.Op; BuiltInControls = @($v.Grant); CustomControls = @(); AuthStrengthId = $v.Strength; AuthStrengthName = ''
                                  AuthStrengthCombinations = @($(if ($v.Strength) { 'fido2' })); AuthStrengthRequirementsSatisfied = $(if ($v.Strength) { 'mfa' } else { '' }); TermsOfUse = @($v.Terms) }
               SessionControls = $session }
        }

        $every   = @{ IsEnabled = $true; Value = $null; Type = ''; FrequencyInterval = 'everyTime'; AuthenticationType = 'primaryAndSecondaryAuthentication' }
        $fourHrs = @{ IsEnabled = $true; Value = 4; Type = 'hours'; FrequencyInterval = 'timeBased'; AuthenticationType = 'primaryAndSecondaryAuthentication' }
        $never   = @{ IsEnabled = $true; Mode = 'never' }
        $phish   = '00000000-0000-0000-0000-000000000004'
        $deviceCode = @{ transferMethods = 'deviceCodeFlow' }
        $guestTypes = 'internalGuest,b2bCollaborationGuest,b2bCollaborationMember,b2bDirectConnectUser,otherExternalUser,serviceProvider'
        $allGuests = @{ GuestOrExternalUserTypes = $guestTypes; ExternalTenantsMembershipKind = 'all'; ExternalTenantsMembers = @() }
        $officeApps = @('00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000', 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe')
        $roles = $script:Roles

        # The ways one policy can be limited. For: which kind of policy the limit
        # exists on (people, service principals, agents). Apply returns nothing and
        # edits the policy; a limit that changes nothing (the policy already has that
        # condition, or the condition does not fit it) is skipped.
        $script:Limits = [ordered]@{
            appFilter    = @{ Kind = 'Narrow';  For = 'User', 'Sp', 'Agent'; Apply = { param($p) $p.Conditions.Applications.ApplicationFilterPresent = $true } }
            exclApp      = @{ Kind = 'Narrow';  For = 'User', 'Sp', 'Agent'; Apply = { param($p) $p.Conditions.Applications.Exclude = @('11111111-aaaa-4aaa-8aaa-111111111111') } }
            oneApp       = @{ Kind = 'Narrow';  For = 'User', 'Sp', 'Agent'; Apply = { param($p) $p.Conditions.Applications.Include = @('11111111-aaaa-4aaa-8aaa-111111111111'); $p.Conditions.Applications.AuthenticationContext = @() } }
            noApp        = @{ Kind = 'Narrow';  For = 'User', 'Sp', 'Agent'; Apply = { param($p) $p.Conditions.Applications.Include = @('None'); $p.Conditions.Applications.AuthenticationContext = @() } }
            someLocation = @{ Kind = 'Narrow';  For = 'User', 'Sp', 'Agent'; Apply = { param($p) $p.Conditions.Locations.Include = @('loc-1') } }
            exclLocation = @{ Kind = 'Narrow';  For = 'User', 'Sp', 'Agent'; Apply = { param($p) $p.Conditions.Locations.Exclude = @('AllTrusted') } }
            platform     = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) $p.Conditions.Platforms = @('windows') } }
            exclPlatform = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) $p.Conditions.Platforms = @('all'); $p.Conditions.ExcludePlatforms = @('android') } }
            deviceFilter = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) if (-not $p.Conditions.Devices.FilterMode) { $p.Conditions.Devices.FilterMode = 'exclude'; $p.Conditions.Devices.FilterRule = 'device.trustType -eq "Workplace"' } } }
            deviceState  = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) $p.Conditions.Devices.ExcludedStates = @('Compliant') } }
            browserOnly  = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) $p.Conditions.ClientAppTypes = @('browser') } }
            oneUser      = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) if ($p.Conditions.Users.IncludeUsers -contains 'All') { $p.Conditions.Users.IncludeUsers = @('31111111-1111-4111-8111-111111111111') } } }
            oneGroup     = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) if ($p.Conditions.Users.IncludeUsers -contains 'All') { $p.Conditions.Users.IncludeUsers = @(); $p.Conditions.Users.IncludeGroups = @('41111111-1111-4111-8111-111111111111') } } }
            oneRole      = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) if (@($p.Conditions.Users.IncludeRoles).Count -gt 1) { $p.Conditions.Users.IncludeRoles = @('62e90394-69f5-4237-9190-012177145e10') } } }
            someGuests   = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) if ($p.Conditions.Users.IncludeGuestsOrExternalUsers) { $p.Conditions.Users.IncludeGuestsOrExternalUsers.GuestOrExternalUserTypes = 'b2bCollaborationGuest' } } }
            someOrgs     = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) if ($p.Conditions.Users.IncludeGuestsOrExternalUsers) { $p.Conditions.Users.IncludeGuestsOrExternalUsers.ExternalTenantsMembershipKind = 'enumerated'; $p.Conditions.Users.IncludeGuestsOrExternalUsers.ExternalTenantsMembers = @('b1111111-1111-4111-8111-111111111111') } } }
            otherRisk    = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) if (@($p.Conditions.UserRiskLevels).Count -eq 0) { $p.Conditions.UserRiskLevels = @('high') } else { $p.Conditions.SignInRiskLevels = @('high') } } }
            insiderRisk  = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) $p.Conditions.InsiderRiskLevels = @('elevated') } }
            lowRisk      = @{ Kind = 'Narrow';  For = 'User', 'Sp', 'Agent'; Apply = { param($p) foreach ($k in 'SignInRiskLevels', 'UserRiskLevels', 'ServicePrincipalRiskLevels', 'AgentIdRiskLevels') { if (@($p.Conditions[$k]).Count) { $p.Conditions[$k] = @('low') } } } }
            authFlow     = @{ Kind = 'Narrow';  For = 'User'; Apply = { param($p) if (@($p.Conditions.AuthFlows).Count -eq 0) { $p.Conditions.AuthFlows = @(@{ transferMethods = 'authenticationTransfer' }) } } }
            orOther      = @{ Kind = 'Weaken';  For = 'User'; Apply = { param($p) if (($p.GrantControls.BuiltInControls.Count -or $p.GrantControls.AuthStrengthId -or $p.GrantControls.TermsOfUse.Count) -and $p.GrantControls.BuiltInControls -notcontains 'block') { $p.GrantControls.Operator = 'OR'; $p.GrantControls.BuiltInControls = @($p.GrantControls.BuiltInControls) + 'approvedApplication' } } }
            oneSp        = @{ Kind = 'Narrow';  For = 'Sp'; Apply = { param($p) $p.Conditions.ClientApplications.IncludeServicePrincipals = @('51111111-1111-4111-8111-111111111111') } }
            spFilter     = @{ Kind = 'Narrow';  For = 'Sp'; Apply = { param($p) $p.Conditions.ClientApplications.ServicePrincipalFilterPresent = $true } }
            oneAgent     = @{ Kind = 'Narrow';  For = 'Agent'; Apply = { param($p) $p.Conditions.ClientApplications.IncludeAgentIdServicePrincipals = @('61111111-1111-4111-8111-111111111111') } }
            agentFilter  = @{ Kind = 'Narrow';  For = 'Agent'; Apply = { param($p) $p.Conditions.ClientApplications.AgentIdFilterPresent = $true } }
            exclUser     = @{ Kind = 'Exclude'; For = 'User'; Apply = { param($p) $p.Conditions.Users.ExcludeUsers = @('71111111-1111-4111-8111-111111111111') } }
            exclGroup    = @{ Kind = 'Exclude'; For = 'User'; Apply = { param($p) $p.Conditions.Users.ExcludeGroups = @('81111111-1111-4111-8111-111111111111') } }
            exclGuests   = @{ Kind = 'Exclude'; For = 'User'; Apply = { param($p) if ($p.Conditions.Users.IncludeUsers -contains 'All') { $p.Conditions.Users.ExcludeGuestsOrExternalUsers = @{ GuestOrExternalUserTypes = 'b2bCollaborationGuest'; ExternalTenantsMembershipKind = 'all'; ExternalTenantsMembers = @() } } } }
            exclSp       = @{ Kind = 'Exclude'; For = 'Sp'; Apply = { param($p) $p.Conditions.ClientApplications.ExcludeServicePrincipals = @('91111111-1111-4111-8111-111111111111') } }
            exclAgent    = @{ Kind = 'Exclude'; For = 'Agent'; Apply = { param($p) $p.Conditions.ClientApplications.ExcludeAgentIdServicePrincipals = @('a1111111-1111-4111-8111-111111111111') } }
            reportOnly   = @{ Kind = 'Staged';  For = 'User', 'Sp', 'Agent'; Apply = { param($p) $p.State = 'enabledForReportingButNotEnforced' } }
        }

        # One row per judgment. Policies: the tenant the control passes (Base, default
        # Satisfied). Narrow / Exclude / Weaken / Staged: the states a limit of that
        # kind may leave. Expect: '<policy>:<limit>' or '<limit>' = its own states.
        # Accept: '<limit>' (or '<policy>:<limit>') = why the verdict rightly stays.
        $script:Rows = [ordered]@{
            'AAD-1.1' = @{ Fn = 'Test-TPControlAADLegacyAuth'; Policies = { New-Pol 'Legacy' @{ ClientApps = @('exchangeActiveSync', 'other'); Grant = @('block') } } }
            'AAD-1.2' = @{ Fn = 'Test-TPControlAADMFA'; Policies = { New-Pol 'MFA' } }
            'AAD-1.3' = @{ Fn = 'Test-TPControlAADPhishResistantMFA'; Policies = { New-Pol 'Admins' @{ Users = @(); Roles = $roles; Grant = @(); Strength = $phish } } }
            # Standard MFA for administrators is the control's own part-way state.
            'AAD-1.3 standard MFA' = @{ Fn = 'Test-TPControlAADPhishResistantMFA'; Base = 'Partial'; Weaken = 'Gap'; Staged = 'Gap'; Exclude = @('Partial'); Policies = { New-Pol 'Admins MFA' @{ Users = @(); Roles = $roles } } }
            'AAD-1.4' = @{ Fn = 'Test-TPControlAADSignInRisk'; Policies = { New-Pol 'Sign-in risk' @{ SignInRisk = @('high', 'medium'); Session = @{ SignInFrequency = $every } } }; Weaken = 'Gap' }
            'AAD-1.5' = @{ Fn = 'Test-TPControlAADUserRisk'; Policies = { New-Pol 'User risk' @{ UserRisk = @('high'); Grant = @('mfa', 'passwordChange'); Op = 'AND'; Session = @{ SignInFrequency = $every } } }; Weaken = 'Gap' }
            'AAD-2.1' = @{ Fn = 'Test-TPControlAADCA'; Narrow = 'Partial'; Weaken = 'Partial'; Staged = 'Partial'
                Policies = { @((New-Pol 'Legacy' @{ ClientApps = @('exchangeActiveSync', 'other'); Grant = @('block') }), (New-Pol 'MFA'),
                               (New-Pol 'Admins' @{ Users = @(); Roles = $roles; Grant = @(); Strength = $phish }), (New-Pol 'Device code' @{ Grant = @('block'); Flows = @($deviceCode) })) }
                Accept = @{ exclUser = 'who is left out is judged by AAD-1.1, AAD-1.2, AAD-1.3 and AAD-11.1, which name the principals'
                            exclGroup = 'as for a user'; exclGuests = 'as for a user'
                            'Admins:*' = 'the all-users MFA policy beside it covers administrators on its own' } }
            'AAD-2.1 admins only' = @{ Fn = 'Test-TPControlAADCA'; Base = 'Partial'; Narrow = 'Gap'; Weaken = 'Gap'; Staged = 'Gap'; Policies = { New-Pol 'Admins MFA' @{ Users = @(); Roles = $roles } }
                Accept = @{ exclUser = 'judged by AAD-1.3'; exclGroup = 'judged by AAD-1.3' } }
            'AAD-2.3' = @{ Fn = 'Test-TPControlAADDeviceComplianceCA'; Policies = { New-Pol 'Device' @{ Grant = @('compliantDevice') } } }
            'INT-1.2' = @{ Fn = 'Test-TPControlIntune'; Policies = { New-Pol 'Device' @{ Grant = @('compliantDevice') } } }
            # An activation context is a label: what it requires is this policy, which
            # names the context and no application.
            'AAD-3.3' = @{ Fn = 'Test-TPControlAADPIMMFA'; Exclude = 'NotApplicable'; Weaken = 'Gap'; Staged = 'Gap'; Policies = { New-Pol 'PIM context' @{ Apps = @(); Context = @('c1') } } }
            'AAD-10.1' = @{ Fn = 'Test-TPControlAADIdentityProtection'; Weaken = 'Gap'; Staged = 'Gap'; Policies = { New-Pol 'User risk' @{ UserRisk = @('high'); Grant = @('mfa', 'passwordChange'); Op = 'AND'; Session = @{ SignInFrequency = $every } } } }
            'AAD-10.4' = @{ Fn = 'Test-TPControlAADSignInFrequency'; Narrow = @('Partial', 'Gap'); Exclude = @('Partial', 'NotApplicable'); Staged = @('Partial', 'Gap')
                Policies = { @((New-Pol 'Admins frequency' @{ Users = @(); Roles = $roles; Session = @{ SignInFrequency = $fourHrs; PersistentBrowser = $never } }),
                               (New-Pol 'Guests frequency' @{ Users = @(); Guests = $allGuests; Session = @{ SignInFrequency = $fourHrs; PersistentBrowser = $never } })) }
                Accept = @{ orOther = 'sign-in frequency is a session control: it applies whichever grant control is met' } }
            'AAD-11.1' = @{ Fn = 'Test-TPControlAADDeviceCode'; Policies = { New-Pol 'Device code' @{ Grant = @('block'); Flows = @($deviceCode) } } }
            'AAD-11.4' = @{ Fn = 'Test-TPControlAADTokenProtection'; Policies = { New-Pol 'Token protection' @{ Apps = $officeApps; ClientApps = @('mobileAppsAndDesktopClients'); Grant = @(); Platforms = @('windows'); Session = @{ SecureSignInSession = $true } } }
                # CIS 5.2.2.16 asks only that the policy includes users, so a pilot is part-way.
                Expect = @{ oneUser = 'Partial'; oneGroup = 'Partial'; oneRole = 'Partial' }
                Accept = @{ exclApp = 'the excluded application is none of the three token protection supports' } }
            'AAD-11.5' = @{ Fn = 'Test-TPControlAADContinuousAccess'; Staged = 'Gap'; Policies = { New-Pol 'Strict location' @{ Grant = @(); Session = @{ ContinuousAccessEvaluation = 'strictLocation' } } }
                Accept = @{ someLocation = 'strict location enforcement belongs in a location-based policy (Microsoft Learn, strict location enforcement)'; exclLocation = 'as for an included location' } }
            'AAD-11.7' = @{ Fn = 'Test-TPControlAADPrivilegedWorkstation'; Narrow = 'Partial'; Weaken = 'Partial'; Staged = 'Partial'
                Policies = { @((New-Pol 'PAW block' @{ Users = @(); Roles = $roles; Grant = @('block'); FilterMode = 'exclude'; FilterRule = 'device.extensionAttribute1 -eq "PAW"' }),
                               (New-Pol 'Admins compliant' @{ Users = @(); Roles = $roles; Grant = @('compliantDevice') })) } }
            'AAD-11.8' = @{ Fn = 'Test-TPControlAADTermsOfUse'; Weaken = 'Gap'; Policies = { New-Pol 'Terms' @{ Grant = @(); Terms = @('tou-1') } } }
            'AAD-11.9' = @{ Fn = 'Test-TPControlAADWorkloadIdentityCA'; Policies = { New-Pol 'Workload risk' @{ Users = @('None'); Grant = @('block'); Sp = @('ServicePrincipalsInMyTenant'); SpRisk = @('high') } } }
            'AAD-11.10' = @{ Fn = 'Test-TPControlAADRiskyAgentsBlocked'; Policies = { New-Pol 'Agent risk' @{ Users = @('None'); Grant = @('block'); Agent = @('All'); AgentRisk = @('high') } } }
            'EXO-1.6' = @{ Fn = 'Test-TPControlEXOModernAuth'; Narrow = 'Partial'; Policies = { New-Pol 'Legacy' @{ ClientApps = @('exchangeActiveSync', 'other'); Grant = @('block') } } }
            'EXO-12.2' = @{ Fn = 'Test-TPControlEXOOwaUnmanagedAttachments'; Narrow = @('Gap', 'NotApplicable'); Exclude = @('Partial', 'Gap'); Weaken = 'Gap'; Staged = 'Gap'; Policies = { New-Pol 'Device' @{ Grant = @('compliantDevice') } }
                Accept = @{ exclApp = 'the excluded application is not Exchange Online, the only service this control judges'; browserOnly = 'Outlook on the web is reached only from a browser' } }
        }

        function script:Get-Verdict([string] $ControlId, [string] $Fn, [object[]] $Policies) {
            Clear-TPState
            Set-TPRawData -Key 'AAD-CAPolicies' -Data (Bag @{ Policies = @($Policies); NamedLocations = @(); AuthStrengths = @(); GuestConditionsRead = $true
                SectionStatus = @{ TokenProtection = 'Collected'; PolicyCompleteness = 'Collected'; ContinuousAccessEvaluation = 'Collected'; NamedLocations = 'Collected' } })
            Set-TPRawData -Key 'AAD-AuthPolicies' -Data (Bag @{ SecurityDefaults = @{ IsEnabled = $false } })
            Set-TPRawData -Key 'AAD-Users' -Data (Bag @{ Users = @(@{ Id = 'u-1'; UserPrincipalName = 'a@contoso.example'; AccountEnabled = $true; UserType = 'Member' })
                MFARegistration = @{ RegistrationDetails = @(@{ UserPrincipalName = 'a@contoso.example'; IsMfaRegistered = $true }) }; SectionStatus = @{ MFARegistration = 'Collected' } })
            Set-TPRawData -Key 'Intune-DeviceCompliance' -Data (Bag @{ Policies = @(); Devices = @(); SectionStatus = @{} })
            Set-TPRawData -Key 'AAD-DirectoryRoles' -Data (Bag @{ RoleDefinitions = @($script:Roles | ForEach-Object { @{ Id = $_; DisplayName = "role-$_"; IsPriv = $true; IsPrivileged = $true } }); PrivilegedRoleIds = $script:Roles; SectionStatus = @{} })
            Set-TPRawData -Key 'AAD-IdentityGovernance' -Data (Bag @{ PIMRolePolicies = @(@{ PolicyId = 'pim-1'; RoleDefinitionId = $script:GA; RequiresMFA = $true; MfaViaEnablement = $false; AuthContextEnabled = $true; AuthContextClaimValue = 'c1'; RequiresJustification = $true; RequiresApproval = $true; MaxDurationHours = 4; MaxDuration = 'PT4H' })
                SectionStatus = @{ PIMRolePolicies = 'Collected' } })
            Set-TPRawData -Key 'EXO-MailboxConfig' -Data (Bag @{ OrganizationConfig = @{ OAuth2ClientProfileEnabled = $true }; TransportConfig = @{ SmtpClientAuthenticationDisabled = $false }
                OwaMailboxPolicies = @(@{ Name = 'OwaMailboxPolicy-Default'; ConditionalAccessPolicy = 'Off' }); SectionStatus = @{ OwaMailboxPolicies = 'Collected' } })
            & $Fn 3>$null | Out-Null
            @(Get-TPFindings | Where-Object { $_.ControlId -eq $ControlId })[0]
        }

        function script:Get-PolicyKind($Policy) {
            if (@($Policy.Conditions.ClientApplications.IncludeAgentIdServicePrincipals).Count) { 'Agent' } elseif (@($Policy.Conditions.ClientApplications.IncludeServicePrincipals).Count) { 'Sp' } else { 'User' }
        }

        # $true when the limit changed the policy.
        function script:Set-Limit($Policy, [string] $Limit) {
            if ((Get-PolicyKind $Policy) -notin @($script:Limits[$Limit].For)) { return $false }
            $before = ConvertTo-Json -InputObject $Policy -Depth 10 -Compress
            & $script:Limits[$Limit].Apply $Policy
            return ((ConvertTo-Json -InputObject $Policy -Depth 10 -Compress) -cne $before)
        }

        # Which admin role ids the view counts as privileged.
        $script:PrivRoleIds = @{}; foreach ($r in $script:Roles) { $script:PrivRoleIds[$r] = $true }
        $script:Templates = [ordered]@{
            'block-legacy-auth'                 = @{ Policy = { New-Pol 'Legacy' @{ ClientApps = @('exchangeActiveSync', 'other'); Grant = @('block') } } }
            'mfa-all-users'                     = @{ Policy = { New-Pol 'MFA' } }
            'mfa-admins'                        = @{ Policy = { New-Pol 'Admins' @{ Users = @(); Roles = $roles } } }
            'admin-phish-resistant-mfa'         = @{ Policy = { New-Pol 'Admins phishing-resistant' @{ Users = @(); Roles = $roles; Grant = @(); Strength = $phish } } }
            'mfa-azure-mgmt'                    = @{ Policy = { New-Pol 'Azure management' @{ Apps = @('797f4846-ba00-4fd7-ba43-dac1f8f63013') } }
                Accept = @{ exclApp = 'the template targets Azure management alone; leaving out another application changes nothing for it' } }
            'block-device-code'                 = @{ Policy = { New-Pol 'Device code' @{ Grant = @('block'); Flows = @($deviceCode) } } }
            'sign-in-risk'                      = @{ Policy = { New-Pol 'Sign-in risk' @{ SignInRisk = @('high', 'medium'); Session = @{ SignInFrequency = $every } } } }
            'user-risk'                         = @{ Policy = { New-Pol 'User risk' @{ UserRisk = @('high'); Grant = @('mfa', 'passwordChange'); Op = 'AND'; Session = @{ SignInFrequency = $every } } } }
            'device-compliance-all-users'       = @{ Policy = { New-Pol 'Device' @{ Grant = @('compliantDevice') } } }
            'compliant-hybrid-or-mfa-all-users' = @{ Policy = { New-Pol 'Device or MFA' @{ Grant = @('compliantDevice', 'domainJoinedDevice', 'mfa') } } }
            'persistent-browser'                = @{ Policy = { New-Pol 'Browser session' @{ Session = @{ SignInFrequency = $fourHrs; PersistentBrowser = $never } } }
                Accept = @{ browserOnly = 'a browser session setting reaches the browser only'
                            orOther = 'a session control applies whichever grant control is met' } }
        }
    }

    AfterAll { Clear-TPState; Remove-Module TenantPosture -Force -ErrorAction SilentlyContinue }

    Context 'every control, every limit' {
        It '<_>: the passing tenant passes, and each limit on each of its policies lowers the verdict' -ForEach $rowIds {
            $row = $script:Rows[$_]; $cid = ($_ -split ' ')[0]
            $accept = if ($row.Accept) { $row.Accept } else { @{} }; $expect = if ($row.Expect) { $row.Expect } else { @{} }
            $base = if ($row.Base) { $row.Base } else { 'Satisfied' }
            $state = @{ Narrow = 'Gap'; Exclude = 'Partial'; Weaken = @('Partial', 'Gap'); Staged = @('Partial', 'Gap') }
            foreach ($k in @($state.Keys)) { if ($row[$k]) { $state[$k] = $row[$k] } }

            $f = Get-Verdict $cid $row.Fn @(& $row.Policies)
            $f.State | Should -Be $base -Because "the unlimited tenant is the starting point (got: $($f.Detail))"

            $wrong = [System.Collections.Generic.List[string]]::new(); $tried = 0
            $count = @(& $row.Policies).Count
            for ($i = 0; $i -lt $count; $i++) {
                foreach ($limit in $script:Limits.Keys) {
                    $pols = @(& $row.Policies); $name = $pols[$i].DisplayName
                    if (-not (Set-Limit $pols[$i] $limit)) { continue }
                    $tried++
                    $got = Get-Verdict $cid $row.Fn $pols
                    $reason = @("${name}:$limit", "${name}:*", $limit | Where-Object { $accept.ContainsKey($_) })
                    if ($reason.Count) {
                        if ($got.State -ne $base) { $wrong.Add("$name + $limit is $($got.State); the Accept entry '$($reason[0])' is no longer true") }
                        continue
                    }
                    $want = @("${name}:$limit", $limit | Where-Object { $expect.ContainsKey($_) } | ForEach-Object { $expect[$_] })
                    if ($want.Count -eq 0) { $want = @($state[$script:Limits[$limit].Kind]) }
                    if ($got.State -notin $want) { $wrong.Add("$name + $limit is $($got.State), not $($want -join ' or '): $(([string]$got.Detail).Substring(0, [Math]::Min(150, ([string]$got.Detail).Length)))") }
                }
            }
            $tried | Should -BeGreaterThan 7 -Because 'a matrix that applied no limit would prove nothing'
            $wrong | Should -BeNullOrEmpty
        }
    }

    Context 'every template of the Conditional Access view' {
        It '<_>: a limited policy is not shown as Enforced' -ForEach $templateIds {
            $row = $script:Templates[$_]; $accept = if ($row.Accept) { $row.Accept } else { @{} }
            $match = { param($t, $p) & $script:Mod { param($t, $p, $r) Test-TPCATemplateMatch -TemplateId $t -Policy $p -PrivRoleIds $r } $t $p $script:PrivRoleIds }
            & $match $_ (& $row.Policy) | Should -Be 'Enforced'
            $wrong = [System.Collections.Generic.List[string]]::new()
            foreach ($limit in $script:Limits.Keys) {
                $p = & $row.Policy
                if (-not (Set-Limit $p $limit)) { continue }
                $got = & $match $_ $p
                # Microsoft's templates exclude emergency access accounts themselves, so an
                # excluded principal is the scored controls' question, not the view's.
                $stays = $script:Limits[$limit].Kind -eq 'Exclude' -or $accept.ContainsKey($limit)
                if ($stays -and $got -ne 'Enforced') { $wrong.Add("$limit is $got; expected to stay Enforced") }
                if (-not $stays -and $got -eq 'Enforced') { $wrong.Add("$limit is still Enforced") }
            }
            $wrong | Should -BeNullOrEmpty
        }
        # Microsoft Learn, "Require reauthentication and disable browser persistence": the
        # template itself includes devices matching this rule.
        It 'the device filter of Microsoft''s own browser session template is not a limit; any other is' {
            $match = { param($rule, $mode) $p = New-Pol 'Browser session' @{ Session = @{ SignInFrequency = $fourHrs; PersistentBrowser = $never }; FilterMode = $mode; FilterRule = $rule }
                & $script:Mod { param($p) Test-TPCATemplateMatch -TemplateId 'persistent-browser' -Policy $p } $p }
            & $match 'device.trustType -ne "ServerAD" -or device.isCompliant -ne True' 'include' | Should -Be 'Enforced'
            & $match 'device.trustType -ne "ServerAD" -or device.isCompliant -ne True' 'exclude' | Should -Be 'Similar'
            & $match 'device.operatingSystem -eq "Linux"' 'include' | Should -Be 'Similar'
        }
    }

    Context 'the collector reads the conditions these checks judge' {
        It 'device states, insider risk levels and a service principal filter reach the policy, the filter by presence only, and each limits it' {
            $orig = & $script:Mod { ${function:Invoke-TPGraphRequest} }
            try {
                & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, $Body, [string] $OutputType = 'HashTable')
                    if ($Uri -notmatch 'conditionalAccess/policies') { return @{ value = @() } }
                    $beta = $Uri -notmatch '/v1\.0/'
                    $mk = { param($Id, $Extra)
                        $c = @{ clientAppTypes = @('all'); users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }
                        foreach ($x in $Extra.Keys) { $c[$x] = $Extra[$x] }
                        @{ id = $Id; displayName = $Id; state = 'enabled'; conditions = $c; grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } } }
                    # The device state condition is in the beta shape only, under three names.
                    return @{ value = @(
                        (& $mk 'plain' @{})
                        (& $mk 'insider' @{ insiderRiskLevels = 'moderate,elevated' })
                        (& $mk 'devicesA' $(if ($beta) { @{ devices = @{ excludeDevices = @('Compliant') } } } else { @{} }))
                        (& $mk 'devicesB' $(if ($beta) { @{ devices = @{ excludeDeviceStates = @('DomainJoined') } } } else { @{} }))
                        (& $mk 'devicesC' $(if ($beta) { @{ deviceStates = @{ includeStates = @('All'); excludeStates = @('Compliant', 'DomainJoined') } } } else { @{} }))
                        (& $mk 'sp' @{ clientApplications = @{ includeServicePrincipals = @('ServicePrincipalsInMyTenant'); servicePrincipalFilter = @{ mode = 'exclude'; rule = 'CustomSecurityAttribute.Secret_Rule -eq "x"' } } }) ) }
                } }
                Clear-TPState
                Invoke-TPCollectAADCAPolicies 3>$null | Out-Null
                $raw = Get-TPRawData -Key 'AAD-CAPolicies'
                $by = @{}; foreach ($p in $raw.Data.Policies) { $by[$p.Id] = $p }
                @($by['insider'].Conditions.InsiderRiskLevels) | Should -Be @('moderate', 'elevated')
                @($by['devicesA'].Conditions.Devices.ExcludedStates) | Should -Be @('Compliant')
                @($by['devicesB'].Conditions.Devices.ExcludedStates) | Should -Be @('DomainJoined')
                @($by['devicesC'].Conditions.Devices.ExcludedStates) | Should -Be @('Compliant', 'DomainJoined')
                $by['sp'].Conditions.ClientApplications.ServicePrincipalFilterPresent | Should -BeTrue
                $by['plain'].Conditions.ClientApplications.ServicePrincipalFilterPresent | Should -BeExactly $false
                @($by['plain'].Conditions.Devices.ExcludedStates).Count | Should -Be 0
                ($raw | ConvertTo-Json -Depth 20) | Should -Not -Match 'Secret_Rule' -Because 'only its presence is kept'
                $why = { param($p, $s = 'User') & $script:Mod { param($p, $s) @(Get-TPCANarrowing -Policy $p -Subject $s) } $p $s }
                @(& $why $by['plain']).Count | Should -Be 0
                foreach ($id in 'insider', 'devicesA', 'devicesB', 'devicesC') { @(& $why $by[$id]).Count | Should -Be 1 -Because "$id applies to only some sign-ins" }
                @(& $why $by['sp'] 'ServicePrincipal') | Should -Contain 'limited by a service principal attribute filter'
            } finally {
                & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $orig
                Clear-TPState
            }
        }
    }

    Context 'which administrator roles a set of policies covers' {
        BeforeAll {
            $script:Two = [ordered]@{ 'r-ga' = 'Global Administrator'; 'r-ex' = 'Exchange Administrator' }
            $script:Cover = { param([object[]] $Pols) & $script:Mod { param($p, $r) Get-TPCARoleCoverage -Policies $p -Roles $r } $Pols $script:Two }
        }
        It 'two policies may split the roles; a role no policy names is uncovered; an all-users policy covers them all' {
            @((& $script:Cover @((New-Pol 'A' @{ Users = @(); Roles = @('r-ga') }), (New-Pol 'B' @{ Users = @(); Roles = @('r-ex') }))).Uncovered).Count | Should -Be 0
            @((& $script:Cover @((New-Pol 'A' @{ Users = @(); Roles = @('r-ga') }))).Uncovered) | Should -Be @('Exchange Administrator')
            @((& $script:Cover @((New-Pol 'All'))).Uncovered).Count | Should -Be 0
            @((& $script:Cover @()).Uncovered).Count | Should -Be 2
        }
        It 'an excluded role is uncovered; a user every policy excludes is named; different exclusions are unproven' {
            $mk = { param($Name, $User, $Role) $p = New-Pol $Name; if ($User) { $p.Conditions.Users.ExcludeUsers = @($User) }; if ($Role) { $p.Conditions.Users.ExcludeRoles = @($Role) }; $p }
            @((& $script:Cover @((& $mk 'A' '' 'r-ga'))).Uncovered) | Should -Be @('Global Administrator')
            @((& $script:Cover @((& $mk 'A' 'u-1'))).Exceptions) | Should -Be @('user:u-1')
            $r = & $script:Cover @((& $mk 'A' 'u-1'), (& $mk 'B' 'u-2'))
            @($r.Exceptions).Count | Should -Be 0; @($r.Unproven).Count | Should -Be 2
        }
    }

    Context 'the finding says what is covered only in part' {
        It 'a service principal policy names whose sign-ins it was judged for; a policy for no application is said to protect nothing' {
            $say = { param($p, $a) & $script:Mod { param($p, $a) @((Get-TPCACoverageVerdict -Coverage (Get-TPCAEffectiveCoverage -Policies @($p) @a) -What 'High risk is blocked' -Who $(if ($a.Count) { 'every service principal' } else { 'all users' })).Shortfalls) } $p $a }
            & $say (New-Pol 'one' @{ Users = @('None'); Sp = @('11111111-aaaa-4aaa-8aaa-111111111111') }) @{ Subject = 'ServicePrincipal' } |
                Should -Be "High risk is blocked only in part: 'one' applies to only selected service principals, so it is not counted as covering every service principal on all applications."
            & $say (New-Pol 'pc' @{ Platforms = @('windows'); FilterMode = 'exclude'; FilterRule = 'device.isCompliant -eq True' }) @{} |
                Should -Be "High risk is blocked only in part: 'pc' is limited to some device platforms; is limited by a device filter, so it is not counted as covering all users on all applications."
            & $say (New-Pol 'none' @{ Apps = @('None') }) @{} | Should -Be "'none' is enabled but applies to no application, so it provides no protection and is not counted."
        }
    }

    Context 'nothing is left out' {
        It 'the rows and templates above are the ones run' -ForEach @(@{ RowIds = $rowIds; TemplateIds = $templateIds }) {
            @($script:Rows.Keys | Sort-Object) | Should -Be @($RowIds | Sort-Object)
            @($script:Templates.Keys | Sort-Object) | Should -Be @($TemplateIds | Sort-Object)
            $catalog = (Get-Content -LiteralPath (Join-Path $script:Root 'Config/conditional-access-baseline.json') -Raw | ConvertFrom-Json).templates
            @($script:Templates.Keys | Sort-Object) | Should -Be @($catalog.id | Sort-Object)
        }
        It 'every control that reads Conditional Access policies has a row, or a reason it has none' {
            $none = @{
                'AAD-2.2' = 'reads named locations; it judges no policy'
                'DEF-3.3' = 'manual review: never scored from a policy'
                'INT-1.1' = 'the same evaluator as INT-1.2; this control reads Intune only'
                'INT-1.3' = 'the same evaluator as INT-1.2; this control reads Intune only'
                'INT-1.4' = 'the same evaluator as INT-1.2; this control reads Intune only'
                'INT-1.5' = 'the same evaluator as INT-1.2; this control reads Intune only'
            }
            $controls = (Get-Content -LiteralPath (Join-Path $script:Root 'Config/controls.json') -Raw | ConvertFrom-Json -AsHashtable).controls
            $readers = @(& $script:Mod {
                param($Controls)
                foreach ($c in $Controls) {
                    $cmd = Get-Command -Name ([string]$c.EvaluatorFunction) -ErrorAction SilentlyContinue
                    $reads = [string]$c.CollectorDependency -match 'AAD-CAPolicies' -or ($cmd -and $cmd.Definition -match 'AAD-CAPolicies|Get-TPCA[A-Z]|Test-TPCA[A-Z]|Get-TPLegacyAuthBlockState|Get-TPPIMAuthContextMfa')
                    if ($reads) { [string]$c.ControlId }
                }
            } $controls)
            $readers.Count | Should -BeGreaterThan 20
            $rowControls = @($script:Rows.Keys | ForEach-Object { ($_ -split ' ')[0] } | Sort-Object -Unique)
            @($readers | Where-Object { $_ -notin $rowControls -and -not $none.ContainsKey($_) }) | Should -BeNullOrEmpty -Because 'a control that reads Conditional Access needs a row in this matrix'
            @($none.Keys | Where-Object { $_ -notin $readers }) | Should -BeNullOrEmpty -Because 'a listed exception that reads no policy is stale'
        }
    }
}
