#Requires -Version 7.6
#
# Invoke-TPCollectAADIdentityGovernance.ps1  (v4.5.5)
# Collects SSPR config, guest access settings, app registration/consent policies,
# the condition sets of custom permission grant policies (AAD-6.2), OAuth
# consent grants, and identifies break-glass account patterns, then matches
# Defender XDR custom detection rules against those accounts (AAD-10.3).
# READ-ONLY.
#
# Sets:     AAD-IdentityGovernance (Data.SSPRPolicy, ExternalCollab,
#           AppRegistrationPolicy, ConsentPolicy,
#           PermissionGrantPolicyConditions (assigned custom policies only),
#           OAuthHighRiskGrants, BreakGlassIndicators, PasswordProtection,
#           PIMRolePolicies, DetectionRules, DetectionRulesCheckedIds,
#           SectionStatus, SectionErrors (DetectionRules, PIMRolePolicies);
#           PimLicense: 'Absent' only when Graph answered the role policy
#           read with its license code AadPremiumLicenseRequired, otherwise
#           not set)
# Consumes: AAD-DirectoryRoles, AAD-CAPolicies (break-glass identification)
# Graph (GET, v1.0) includes /policies/authorizationPolicy,
#   /policies/permissionGrantPolicies (includes and excludes expanded on GET)
#   and /security/rules/detectionRules.
# Required Graph scopes: Policy.Read.All, Directory.Read.All,
#                        Application.Read.All, RoleManagement.Read.All,
#                        Policy.Read.PermissionGrant (permission grant policies),
#                        CustomDetection.Read.All (AAD-10.3 detection rules)
#
# NIST SP 800-53: AC-2, AC-3, IA-5, AC-6
# MITRE ATT&CK:   T1078, T1098, T1528
#

# One permissionGrantConditionSet as Microsoft Graph v1.0 documents it. Each
# list keeps $null when the property was not returned (never an empty list),
# and each boolean is tri-state. certifiedClientApplicationsOnly is a beta-only
# property: a v1.0 read leaves it $null, which is unknown, never false.
function ConvertTo-TPPermissionGrantConditionSet {
    [CmdletBinding()]
    param([AllowNull()] [object] $Set)
    $list = { param($k) $v = Get-TPRuleList -Item $Set -Key $k; if ($null -eq $v) { $null } else { , [string[]]@($v | ForEach-Object { [string]$_ }) } }
    [ordered]@{
        Id                                          = [string](Get-TPObjectField -Item $Set -Key 'id' -Default '')
        PermissionType                              = [string](Get-TPObjectField -Item $Set -Key 'permissionType' -Default '')
        PermissionClassification                    = [string](Get-TPObjectField -Item $Set -Key 'permissionClassification' -Default '')
        Permissions                                 = (& $list 'permissions')
        ResourceApplication                         = [string](Get-TPObjectField -Item $Set -Key 'resourceApplication' -Default '')
        ClientApplicationIds                        = (& $list 'clientApplicationIds')
        ClientApplicationTenantIds                  = (& $list 'clientApplicationTenantIds')
        ClientApplicationPublisherIds               = (& $list 'clientApplicationPublisherIds')
        ClientApplicationsFromVerifiedPublisherOnly = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $Set -Key 'clientApplicationsFromVerifiedPublisherOnly' -Default $null)
        CertifiedClientApplicationsOnly             = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $Set -Key 'certifiedClientApplicationsOnly' -Default $null)
    }
}

# One permission grant policy: its id and its include and exclude condition
# sets ($null when Graph did not return them).
function ConvertTo-TPPermissionGrantPolicy {
    [CmdletBinding()]
    param([AllowNull()] [object] $Policy)
    $sets = { param($k) $v = Get-TPRuleList -Item $Policy -Key $k; if ($null -eq $v) { $null } else { , @($v | Where-Object { $null -ne $_ } | ForEach-Object { ConvertTo-TPPermissionGrantConditionSet -Set $_ }) } }
    [ordered]@{
        Id       = [string](Get-TPObjectField -Item $Policy -Key 'id' -Default '')
        Includes = (& $sets 'includes')
        Excludes = (& $sets 'excludes')
    }
}

function Invoke-TPCollectAADIdentityGovernance {
    [CmdletBinding()] param()

    $result = @{
        CollectorId = 'AAD-IdentityGovernance'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success = $false
        Data    = @{
            SSPRPolicy           = $null
            ExternalCollab       = $null
            AppRegistrationPolicy= $null
            ConsentPolicy        = $null
            PermissionGrantPolicyConditions = $null
            OAuthHighRiskGrants  = @()
            BreakGlassIndicators = @()
            PasswordProtection   = $null
            PIMRolePolicies      = @()
            # AAD-10.3: Defender XDR custom detection rules matched against the
            # emergency access accounts in this collector, so the rules' query
            # text is never kept (it can hold sensitive KQL). Per rule: Id,
            # DisplayName, Status, QueryRead and the object IDs of the accounts
            # it names (MatchedPrincipalIds) or mentions only where a mention is
            # not counted (NotCountedPrincipalIds). $null until read, so an older
            # results file reads as "not read", never as "no rules".
            DetectionRules           = $null
            # The object IDs (lowercase) of the accounts the rules were matched
            # against, so the evaluator judges the same set the match used.
            DetectionRulesCheckedIds = @()
            # Empty is not clean: each sub-query below is independently
            # try/catch'd and Success stays $true regardless, so a failed
            # query and "queried, found nothing" are otherwise indistinguishable.
            # Downstream evaluators must consult this before trusting an
            # empty/default section (Test-TPSectionCollected).
            SectionStatus = @{
                SSPRPolicy           = 'NotRun'
                ExternalCollab       = 'NotRun'
                ConsentPolicy        = 'NotRun'
                PermissionGrantPolicyConditions = 'NotRun'
                OAuthHighRiskGrants  = 'NotRun'
                BreakGlassIndicators = 'NotRun'
                PIMRolePolicies      = 'NotRun'
                DetectionRules       = 'NotRun'
            }
            # Why a section was not collected: the HTTP status and Graph error
            # code only, and on a 403 the permission the read needs. Read by
            # Get-TPSectionNotCollectedDetail.
            SectionErrors = @{}
        }
    }

    try {
        # SSPR / Combined registration policy
        try {
            $sspr = Invoke-TPGraphRequest -Method GET `
                -Uri 'https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy' `
                -ErrorAction Stop
            # registrationEnforcement (and its nested campaign block) is an
            # OPTIONAL sub-object on authenticationMethodsPolicy, omitted
            # entirely on a tenant that has never touched registration
            # campaign settings — a bare chained read throws at the first
            # absent intermediate under StrictMode.
            $result.Data.SSPRPolicy = @{
                RegistrationEnforcementState = [string](Get-TPNestedProperty -Object $sspr -Path 'registrationEnforcement.authenticationMethodsRegistrationCampaign.state' -Default 'unknown')
                SnoozeDays                   = [int](Get-TPNestedProperty -Object $sspr -Path 'registrationEnforcement.authenticationMethodsRegistrationCampaign.snoozeDurationInDays' -Default 0)
                MethodsConfigured            = @(@(Get-TPObjectField -Item $sspr -Key 'authenticationMethodConfigurations' -Default @()) | ForEach-Object {
                    @{ Id = [string](Get-TPObjectField -Item $_ -Key 'id' -Default ''); State = [string](Get-TPObjectField -Item $_ -Key 'state' -Default '') }
                })
            }
            $result.Data.SectionStatus.SSPRPolicy = 'Collected'
        } catch {
            $result.Data.SectionStatus.SSPRPolicy = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-SSPR' -Message $_.Exception.Message
            }
        }

        # External collaboration / guest invite settings
        try {
            $extCollab = Invoke-TPGraphRequest -Method GET `
                -Uri 'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' `
                -ErrorAction Stop
            # Graph returns permissionGrantPoliciesAssigned INSIDE
            # defaultUserRolePermissions. Read at the top level it was always
            # empty, so every tenant — including ones where users can consent
            # to ANY app — scored "consent restricted" (AAD-6.2). Two
            # statements, never an if-expression: an empty list (no user
            # consent at all, the best setting) would unroll to $null.
            # $null means "not returned", which is not "none".
            # Read by key presence: the property helpers return an empty
            # array as $null (pipeline unrolling), and empty is the answer
            # that matters most here.
            $permGrant = $null
            foreach ($holder in @((Get-TPNestedProperty -Object $extCollab -Path 'defaultUserRolePermissions' -Default $null), $extCollab)) {
                if ($null -eq $holder) { continue }
                if (Test-TPFieldPresent -Item $holder -Key 'permissionGrantPoliciesAssigned') {
                    $permGrant = [string[]]@(Get-TPObjectField -Item $holder -Key 'permissionGrantPoliciesAssigned' -Default $null | Where-Object { $_ }); break
                }
            }
            # defaultUserRolePermissions is an OPTIONAL nested object on
            # authorizationPolicy — a tenant relying entirely on defaults can
            # omit it, so a bare $extCollab.defaultUserRolePermissions.* read
            # throws under StrictMode at the first absent intermediate.
            $result.Data.ExternalCollab = @{
                # Not returned is unknown, never "everyone" (that default scored
                # a Gap on tenants whose read simply lacked the field).
                AllowInvitesFrom             = [string](Get-TPObjectField -Item $extCollab -Key 'allowInvitesFrom' -Default '')
                AllowedToSignUpEmailBased    = (Get-TPObjectField -Item $extCollab -Key 'allowedToSignUpEmailBasedSubscriptions' -Default $null)
                GuestUserRoleId              = [string](Get-TPObjectField -Item $extCollab -Key 'guestUserRoleId' -Default '')
                DefaultUserRolePermissions   = @{
                    AllowedToCreateApps      = (Get-TPNestedProperty -Object $extCollab -Path 'defaultUserRolePermissions.allowedToCreateApps' -Default $null)
                    AllowedToCreateGroups    = (Get-TPNestedProperty -Object $extCollab -Path 'defaultUserRolePermissions.allowedToCreateGroups' -Default $null)
                    # Kept as returned: absent is $null (unknown), never the default (AAD-4.2, AAD-6.1).
                    AllowedToCreateTenants   = (Get-TPNestedProperty -Object $extCollab -Path 'defaultUserRolePermissions.allowedToCreateTenants' -Default $null)
                }
                PermissionGrantPolicies      = $permGrant
                BlockMsolPowerShell          = (Get-TPObjectField -Item $extCollab -Key 'blockMsolPowerShell' -Default $null)
            }
            $result.Data.SectionStatus.ExternalCollab = 'Collected'
        } catch {
            $result.Data.SectionStatus.ExternalCollab = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-ExternalCollab' -Message $_.Exception.Message
            }
        }

        # Admin consent request policy
        try {
            $consentPol = Invoke-TPGraphRequest -Method GET `
                -Uri 'https://graph.microsoft.com/v1.0/policies/adminConsentRequestPolicy' `
                -ErrorAction Stop
            $result.Data.ConsentPolicy = @{
                IsEnabled = (Get-TPObjectField -Item $consentPol -Key 'isEnabled' -Default $null)
                Version   = [int](Get-TPObjectField -Item $consentPol -Key 'version' -Default 0)
                Reviewers = @(Get-TPObjectField -Item $consentPol -Key 'reviewers' -Default @())
            }
            $result.Data.SectionStatus.ConsentPolicy = 'Collected'
        } catch {
            $result.Data.SectionStatus.ConsentPolicy = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-ConsentPolicy' -Message $_.Exception.Message
            }
        }

        # Custom permission grant policies (AAD-6.2). A policy assigned to users
        # through permissionGrantPoliciesAssigned that is not one of Microsoft's
        # built-ins (ids beginning "microsoft-", which Learn reserves for them)
        # is judged from its condition sets. The list is read only when such a
        # policy is assigned; otherwise the section stays NotRun (nothing to
        # read), and the built-ins are judged by their ids. includes and
        # excludes are "automatically expanded on GET" (Learn,
        # permissionGrantPolicy resource), so the v1.0 list returns them; one
        # that comes back without them is kept as $null (not returned), never
        # as an empty list. Only the assigned custom policies are kept. Read
        # under Policy.Read.PermissionGrant, the least-privileged permission
        # Learn documents for it. A failure keeps only the HTTP status and the
        # Graph error code.
        $assignedCustom = @()
        if ($result.Data.SectionStatus.ExternalCollab -eq 'Collected') {
            $assignedCustom = Get-TPUserConsentPolicyId @($result.Data.ExternalCollab.PermissionGrantPolicies) -CustomOnly
        }
        if ($assignedCustom.Count -gt 0) {
            try {
                $pgpRows = @(Get-TPGraphAllPages -Uri 'https://graph.microsoft.com/v1.0/policies/permissionGrantPolicies')
                $custom = [System.Collections.Generic.List[object]]::new()
                foreach ($pgp in $pgpRows) {
                    $pgpId = [string](Get-TPObjectField -Item $pgp -Key 'id' -Default '')
                    if ($pgpId -and $assignedCustom -contains $pgpId) { $custom.Add((ConvertTo-TPPermissionGrantPolicy -Policy $pgp)) }
                }
                $result.Data.PermissionGrantPolicyConditions = $custom.ToArray()
                $result.Data.SectionStatus.PermissionGrantPolicyConditions = 'Collected'
            } catch {
                $result.Data.SectionStatus.PermissionGrantPolicyConditions = 'Failed'
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'AAD-PermissionGrantPolicies' -Message "The permission grant policy list was not read ($(Format-TPGraphError -ErrorRecord $_))."
                }
            }
        }

        # Tenant-wide OAuth consent grants: delegated grants an admin consented for
        # every user (consentType AllPrincipals). App-only permissions are
        # appRoleAssignments and never appear in this table.
        # Paged by Get-TPGraphAllPages, as the inventory collector reads the
        # same table: at the page cap it throws and the section reads Failed.
        # This read used to take the first page of 200 and report it Collected.
        try {
            $grants = @(Get-TPGraphAllPages -MaxPages 200 `
                -Uri 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$top=200&$filter=consentType eq ''AllPrincipals''')
            $result.Data.OAuthHighRiskGrants = @($grants | ForEach-Object {
                @{
                    ClientId   = [string]$_.clientId
                    ResourceId = [string]$_.resourceId
                    Scope      = [string]$_.scope
                    Type       = [string]$_.consentType
                }
            })
            $result.Data.SectionStatus.OAuthHighRiskGrants = 'Collected'
        } catch {
            $result.Data.SectionStatus.OAuthHighRiskGrants = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-OAuthGrants' -Message $_.Exception.Message
            }
        }

        # Break-glass indicator: look for GA accounts excluded from all CA policies
        # A properly configured break-glass account is a GA with CA exclusions documented
        try {
            $rawRoles = if (Get-Command Get-TPRawData -ErrorAction SilentlyContinue) {
                Get-TPRawData -Key 'AAD-DirectoryRoles'
            } else { $null }

            $caPolicies = if (Get-Command Get-TPRawData -ErrorAction SilentlyContinue) {
                Get-TPRawData -Key 'AAD-CAPolicies'
            } else { $null }

            $breakGlass = @()
            # v4.6.4 EMERGENCY FIX (High #8): the old logic compared
            # $ga.PrincipalId against ExcludeGroups which holds GROUP IDs —
            # group IDs do not match user IDs, so the check always returned
            # false-negative on group-based exclusions. That produced a
            # false-positive "GA missing CA exclusion" finding on every tenant
            # with the documented break-glass pattern of "Global Admin in
            # CA-Exclude group".
            #
            # Fix: when a policy excludes a group, resolve the group's
            # transitive members from Graph and check if $ga.PrincipalId
            # is in the resolved set. Memberships are cached at the
            # per-collector run level — repeated checks across many CA
            # policies and many GAs do not re-fetch the same group.
            $groupMemberCache = @{}
            $resolveGroupMembers = {
                param([string]$groupId)
                if ([string]::IsNullOrWhiteSpace($groupId)) { return @() }
                if ($groupMemberCache.ContainsKey($groupId)) {
                    return $groupMemberCache[$groupId]
                }
                $members = @()
                try {
                    # transitiveMembers expands nested groups; default Graph
                    # uses paginated 100-per-page responses.
                    $next = "https://graph.microsoft.com/v1.0/groups/$groupId/transitiveMembers?`$select=id&`$top=999"
                    $pageCount = 0
                    while ($next -and $pageCount -lt 50) {
                        $page = Invoke-TPGraphRequest -Method GET -Uri $next -ErrorAction Stop
                        foreach ($m in @($page.value ?? @())) {
                            if ($m.id) { $members += [string]$m.id }
                        }
                        $next = $page['@odata.nextLink']
                        $pageCount++
                    }
                } catch {
                    # An unreadable group is UNKNOWN membership, not "no
                    # members": returning an empty set called every
                    # group-excluded break-glass account "not excluded" and
                    # scored AAD-7.2 a Gap. $null marks it unresolved.
                    $members = $null
                    if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                        Register-TPException -Source 'AAD-BreakGlass-GroupResolve' `
                            -Message "transitiveMembers for $groupId failed: $($_.Exception.Message)"
                    }
                }
                $groupMemberCache[$groupId] = $members
                return $members
            }

            if ($rawRoles -and $rawRoles.Success) {
                # Use AllPrivilegedAssignments where available (covers both
                # permanent and PIM-eligible GAs from the Roles collector
                # v4.6.4 fix), falling back to legacy RoleAssignments for
                # backward compat with older raw-data shapes.
                $candidatePool = if ($rawRoles.Data.AllPrivilegedAssignments) {
                    @($rawRoles.Data.AllPrivilegedAssignments)
                } else {
                    @($rawRoles.Data.RoleAssignments)
                }
                $gaAccounts = @($candidatePool | Where-Object {
                    $_.RoleDefinitionName -eq 'Global Administrator' -and
                    $_.PrincipalType -notmatch 'servicePrincipal'
                })

                # A break-glass account must be excluded from every enabled
                # policy that would otherwise reach it — the all-users and
                # Global Administrator policies. Excluded from ANY one policy
                # used to count, so an admin excluded from a single pilot
                # policy was reported as an emergency access path.
                $gaRoleId = '62e90394-69f5-4237-9190-012177145e10'
                # Microsoft: exclude emergency access accounts from policies
                # that block OR RESTRICT sign-in; report-only policies need no
                # exclusion. So the requirement is every ENABLED policy that
                # reaches the account, whatever its controls (CAExcluded,
                # NotExcludedFrom). A session-only policy can still restrict
                # (sign-in frequency, token protection, app control), so it is
                # never assumed harmless. Separately, an account excluded from
                # every policy with a GRANT control (block, MFA, device,
                # strength, terms of use) is recorded as a candidate
                # (BlockingExcluded) so the finding can say "this looks like
                # the break-glass account; these session policies still reach
                # it" instead of "no emergency access path".
                $hasGrant = {
                    param($p)
                    $n = @(@(Get-TPNestedProperty -Object $p -Path 'GrantControls.BuiltInControls' -Default @()) | Where-Object { $_ }).Count
                    $n += @(@(Get-TPNestedProperty -Object $p -Path 'GrantControls.TermsOfUse' -Default @()) | Where-Object { $_ }).Count
                    $n += @(@(Get-TPNestedProperty -Object $p -Path 'GrantControls.CustomControls' -Default @()) | Where-Object { $_ }).Count
                    ($n -gt 0) -or [bool][string](Get-TPNestedProperty -Object $p -Path 'GrantControls.AuthStrengthId' -Default '')
                }
                $reaching = @()
                if ($caPolicies -and $caPolicies.Success) {
                    $reaching = @(@($caPolicies.Data.Policies) | Where-Object {
                        $_.State -eq 'enabled' -and (
                            @(Get-TPNestedProperty -Object $_ -Path 'Conditions.Users.IncludeUsers' -Default @()) -contains 'All' -or
                            @(Get-TPNestedProperty -Object $_ -Path 'Conditions.Users.IncludeRoles' -Default @()) -contains $gaRoleId)
                    })
                }
                $reachingGrant = @($reaching | Where-Object { & $hasGrant $_ })
                foreach ($ga in $gaAccounts) {
                    $isExcluded = $false
                    $blockingExcluded = $false
                    # Every enabled policy that reaches this account and does
                    # not exclude it, and the subset with a grant control.
                    $notExcludedFrom  = [System.Collections.Generic.List[string]]::new()
                    $grantNotExcluded = [System.Collections.Generic.List[string]]::new()
                    if ($caPolicies -and $caPolicies.Success) {
                        $unknown = $false; $grantUnknown = $false
                        foreach ($policy in $reaching) {
                            $excludeUsers  = @(Get-TPNestedProperty -Object $policy -Path 'Conditions.Users.ExcludeUsers'  -Default @())
                            $excludeGroups = @(Get-TPNestedProperty -Object $policy -Path 'Conditions.Users.ExcludeGroups' -Default @())
                            if ($excludeUsers -contains $ga.PrincipalId) { continue }
                            $matched = $false; $groupUnknown = $false
                            foreach ($gid in $excludeGroups) {
                                $members = & $resolveGroupMembers $gid
                                if ($null -eq $members) { $groupUnknown = $true; continue }
                                if ($members -contains $ga.PrincipalId) { $matched = $true; break }
                            }
                            if ($matched) { continue }
                            $isGrant = & $hasGrant $policy
                            if ($groupUnknown) { $unknown = $true; if ($isGrant) { $grantUnknown = $true }; continue }
                            $name = [string](Get-TPObjectField -Item $policy -Key 'DisplayName' -Default '(unnamed policy)')
                            $notExcludedFrom.Add($name)
                            if ($isGrant) { $grantNotExcluded.Add($name) }
                        }
                        # $null = could not tell (a group membership was unreadable).
                        $isExcluded = if ($notExcludedFrom.Count -gt 0) { $false } elseif ($unknown) { $null } elseif ($reaching.Count -gt 0) { $true } else { $false }
                        $blockingExcluded = if ($grantNotExcluded.Count -gt 0) { $false } elseif ($grantUnknown) { $null } elseif ($reachingGrant.Count -gt 0) { $true } else { $false }
                    }
                    $breakGlass += @{
                        PrincipalId  = [string]$ga.PrincipalId
                        DisplayName  = [string]$ga.PrincipalDisplayName
                        UPN          = [string]$ga.PrincipalUPN
                        CAExcluded   = $isExcluded
                        Synced       = $ga.OnPremisesSyncEnabled -eq $true
                        Source       = [string]($ga.Source ?? 'permanent')
                        NotExcludedFrom  = [string[]]@($notExcludedFrom)
                        BlockingExcluded = $blockingExcluded
                        GrantNotExcludedFrom = [string[]]@($grantNotExcluded)
                    }
                }
            }
            $result.Data.BreakGlassIndicators = $breakGlass

            # Section status reflects what CAExcluded actually means. Without
            # role data there is no GA list to check at all — Failed, not an
            # empty "clean" list. With roles but no CA data, every CAExcluded
            # defaulted to $false above and cannot be trusted as "not
            # excluded" — NotRun, since the exclusion check itself never ran.
            if (-not ($rawRoles -and $rawRoles.Success)) {
                $result.Data.SectionStatus.BreakGlassIndicators = 'Failed'
            } elseif (-not ($caPolicies -and $caPolicies.Success)) {
                $result.Data.SectionStatus.BreakGlassIndicators = 'NotRun'
                # Reason code (Get-TPSectionNotRunReasonCode) and the raw-data key
                # of the read it waited on: the CA read ran and failed, or was not
                # run in this assessment (its key is absent).
                $result.Data['SectionNotRunReason'] = [ordered]@{ BreakGlassIndicators = 'PrerequisiteFailed' }
                if ($null -eq $caPolicies) { $result.Data.SectionNotRunReason['BreakGlassIndicators'] = 'PrerequisiteNotRun' }
                $result.Data['SectionPrerequisite'] = [ordered]@{ BreakGlassIndicators = 'AAD-CAPolicies' }
            } else {
                $result.Data.SectionStatus.BreakGlassIndicators = 'Collected'
            }
        } catch {
            $result.Data.SectionStatus.BreakGlassIndicators = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-BreakGlass' -Message $_.Exception.Message
            }
        }

        # Defender XDR custom detection rules that name an emergency access
        # account (AAD-10.3). v1.0 GET /security/rules/detectionRules under
        # CustomDetection.Read.All (Microsoft Learn, "List detectionRule
        # objects"), read only when the accounts are known: the match is local
        # and nothing about an account is sent in the request. $select keeps
        # the read to the four fields the match needs; queryCondition (the KQL)
        # is read, matched and dropped. The API's quota is low (10 calls a
        # minute per app), so the read stops at five pages (Truncated) and adds
        # no retry of its own; the Graph SDK waits out a 429 as Retry-After
        # says. A 403 is a Failed section naming the permission.
        if ($result.Data.SectionStatus.BreakGlassIndicators -ne 'Collected') {
            $result.Data.SectionErrors['DetectionRules'] = 'Not read: the emergency access accounts could not be identified, because BreakGlassIndicators was not collected.'
        } else {
            # Object ID (lowercase GUID) -> the terms a query is matched on.
            $bgAccounts = Get-TPBreakGlassMatchTerms -Indicators $result.Data.BreakGlassIndicators
            if ($bgAccounts.Count -eq 0) {
                $result.Data.SectionErrors['DetectionRules'] = 'Not read: no emergency access account was identified to match rules against.'
            } else {
                try {
                    $ruleRead = Get-TPGraphPagesBounded -MaxPages 5 `
                        -Uri 'https://graph.microsoft.com/v1.0/security/rules/detectionRules?$select=id,displayName,status,queryCondition'
                    $ruleRows = [System.Collections.Generic.List[object]]::new()
                    foreach ($r in @($ruleRead.Items)) {
                        $queryText = [string](Get-TPNestedProperty -Object $r -Path 'queryCondition.queryText' -Default '')
                        $matched = [System.Collections.Generic.List[string]]::new()
                        $notCounted = [System.Collections.Generic.List[string]]::new()
                        foreach ($key in $bgAccounts.Keys) {
                            switch (Get-TPQueryAccountMention -QueryText $queryText -Terms $bgAccounts[$key]) {
                                'Named'      { $matched.Add($key) }
                                'NotCounted' { $notCounted.Add($key) }
                            }
                        }
                        $ruleRows.Add([ordered]@{
                            Id                     = [string](Get-TPObjectField -Item $r -Key 'id' -Default '')
                            DisplayName            = [string](Get-TPObjectField -Item $r -Key 'displayName' -Default '')
                            Status                 = [string](Get-TPObjectField -Item $r -Key 'status' -Default '')
                            QueryRead              = -not [string]::IsNullOrWhiteSpace($queryText)
                            MatchedPrincipalIds    = [string[]]$matched.ToArray()
                            NotCountedPrincipalIds = [string[]]$notCounted.ToArray()
                        })
                        $queryText = $null
                    }
                    $result.Data.DetectionRules = $ruleRows.ToArray()
                    $result.Data.DetectionRulesCheckedIds = [string[]]@($bgAccounts.Keys)
                    $result.Data.SectionStatus.DetectionRules = if ($ruleRead.Complete) { 'Collected' } else { 'Truncated' }
                } catch {
                    $result.Data.SectionStatus.DetectionRules = 'Failed'
                    $result.Data.SectionErrors['DetectionRules'] = Get-TPGraphReadFailureNote -ErrorRecord $_ `
                        -Permission 'CustomDetection.Read.All' -DelegatedRoles 'Security Reader or Global Reader'
                    if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                        Register-TPException -Source 'AAD-DetectionRules' -Message ('Defender XDR custom detection rules not read: ' + (Format-TPGraphError -ErrorRecord $_))
                    }
                }
            }
        }

        # PIM role management policy details (activation rules)
        try {
            # List roleManagementPolicies REQUIRES $filter on both scopeId and
            # scopeType (Microsoft Learn) — scopeType alone is rejected by
            # Graph, so every tenant's PIM policies previously came back empty.
            # No $top: the endpoint does not document it, and with $top=50 Graph
            # returned 50 policies and no nextLink, so a tenant's ~130 role
            # policies were cut to 50 and the Global Administrator policy was
            # missing (AAD-3.5 not assessed; AAD-3.3/3.4/3.6 judged 4 roles).
            $pimNext   = 'https://graph.microsoft.com/v1.0/policies/roleManagementPolicies?$filter=scopeId eq ''/'' and scopeType eq ''DirectoryRole''&$expand=rules'
            $pimRaw    = [System.Collections.Generic.List[object]]::new()
            $pimPages  = 0
            $maxPimPages = 20
            while ($pimNext -and $pimPages -lt $maxPimPages) {
                $pimResp = Invoke-TPGraphRequest -Method GET -Uri $pimNext -ErrorAction Stop
                foreach ($p in @($pimResp.value ?? @())) { $pimRaw.Add($p) }
                $pimNext = [string](Get-TPObjectField -Item $pimResp -Key '@odata.nextLink' -Default '')
                $pimPages++
            }
            if ($pimPages -ge $maxPimPages -and $pimNext) {
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'AAD-PIMPolicies' `
                        -Message "Pagination cap reached ($maxPimPages pages); role management policy list may be truncated."
                }
            }

            $projectPolicy = {
                param($policy)
                # Extract key rules. Enablement_EndUser_Assignment is a
                # unifiedRoleManagementPolicyEnablementRule — it carries an
                # 'enabledRules' array (e.g. 'MultiFactorAuthentication',
                # 'Justification'), not 'isEnabled'; reading isEnabled off it
                # threw under StrictMode and emptied PIMRolePolicies on every
                # tenant. Graph also never emits a rule id of
                # 'Justification_EndUser_Assignment', so that lookup always
                # missed — justification is read from enabledRules too.
                $enablementRule  = @($policy.rules ?? @()) | Where-Object { $_.id -eq 'Enablement_EndUser_Assignment' } | Select-Object -First 1
                $authContextRule = @($policy.rules ?? @()) | Where-Object { $_['@odata.type'] -match 'authenticationContext' } | Select-Object -First 1
                $approvalRule    = @($policy.rules ?? @()) | Where-Object { $_['@odata.type'] -match 'approvalSetting' -or $_.id -eq 'Approval_EndUser_Assignment' } | Select-Object -First 1
                $expiryRule      = @($policy.rules ?? @()) | Where-Object { $_.id -eq 'Expiration_EndUser_Assignment' } | Select-Object -First 1
                $enabledRuleNames = @(Get-TPObjectField -Item $enablementRule -Key 'enabledRules' -Default @())

                # PIM offers MFA on activation two ways — "Azure MFA" (an entry in
                # the enablement rule's enabledRules) or a Conditional Access
                # authentication context (its own rule, isEnabled). Either one
                # satisfies the requirement; the enablement rule is always present,
                # so checking the context rule only in its absence never ran.
                $mfaViaEnablement = [bool]($enabledRuleNames -contains 'MultiFactorAuthentication')
                # isEnabled as returned: a context rule without it is unknown, not off.
                $mfaViaAuthCtx    = Get-TPObjectField -Item $authContextRule -Key 'isEnabled' -Default $null
                if ($mfaViaAuthCtx -isnot [bool]) { $mfaViaAuthCtx = $null }
                @{
                    PolicyId              = [string]$policy.id
                    DisplayName           = [string]$policy.displayName
                    ScopeId               = [string]$policy.scopeId
                    RequiresMFA           = if ($mfaViaEnablement -or $mfaViaAuthCtx -eq $true) { $true } elseif ($authContextRule -and $null -eq $mfaViaAuthCtx) { $null } elseif ($enablementRule -or $authContextRule) { $false } else { $null }
                    # The two routes kept apart (AAD-3.3): an authentication
                    # context is MFA only when the Conditional Access policy that
                    # targets its claim value requires MFA, which the evaluator
                    # checks against AAD-CAPolicies. $null = rule absent.
                    MfaViaEnablement      = if ($enablementRule) { $mfaViaEnablement } else { $null }
                    AuthContextEnabled    = if ($authContextRule) { $mfaViaAuthCtx } else { $null }
                    AuthContextClaimValue = [string](Get-TPObjectField -Item $authContextRule -Key 'claimValue' -Default '')
                    RequiresJustification = if ($enablementRule) { [bool]($enabledRuleNames -contains 'Justification') } else { $null }
                    RequiresApproval      = if ($approvalRule) { $ar = Get-TPNestedProperty -Object $approvalRule -Path 'setting.isApprovalRequired' -Default $null; if ($ar -is [bool]) { $ar } else { $null } } else { $null }
                    # The ISO 8601 duration as Graph returned it (PT8H, PT30M, PT1H30M,
                    # P1D) and the hours it allows. 'PT(\d+)H' read PT30M as nothing
                    # and PT4H30M as 4; ConvertTo-TPDurationHours reads every part
                    # and returns $null for anything it cannot read.
                    MaxDuration           = [string](Get-TPObjectField -Item $expiryRule -Key 'maximumDuration' -Default '')
                    MaxDurationHours      = ConvertTo-TPDurationHours -Duration ([string](Get-TPObjectField -Item $expiryRule -Key 'maximumDuration' -Default ''))
                }
            }
            $result.Data.PIMRolePolicies = @($pimRaw | ForEach-Object { & $projectPolicy $_ })
            $result.Data.SectionStatus.PIMRolePolicies = 'Collected'

            # Graph names every directory-role PIM policy "DirectoryRole"; which
            # role a policy governs lives only in roleManagementPolicyAssignments.
            # Without this map AAD-3.5 could never find the Global Administrator
            # policy and AAD-3.3/3.4/3.6 weighed every role equally. Its own
            # try/catch: a failure here leaves RoleDefinitionId absent and the
            # evaluators fall back to all-policy scoring, saying so.
            try {
                $asgNext  = 'https://graph.microsoft.com/v1.0/policies/roleManagementPolicyAssignments?$filter=scopeId eq ''/'' and scopeType eq ''DirectoryRole'''
                $policyToRole = @{}
                $asgPages = 0
                while ($asgNext -and $asgPages -lt 20) {
                    $asgResp = Invoke-TPGraphRequest -Method GET -Uri $asgNext -ErrorAction Stop
                    foreach ($a in @(Get-TPObjectField -Item $asgResp -Key 'value' -Default @())) {
                        $pid_ = [string](Get-TPObjectField -Item $a -Key 'policyId' -Default '')
                        $rid  = [string](Get-TPObjectField -Item $a -Key 'roleDefinitionId' -Default '')
                        if ($pid_ -and $rid) { $policyToRole[$pid_] = $rid }
                    }
                    $asgNext = [string](Get-TPObjectField -Item $asgResp -Key '@odata.nextLink' -Default '')
                    $asgPages++
                }
                # Any assigned policy the list did not return is read by ID,
                # so a short list never leaves a role unassessed.
                $have = [System.Collections.Generic.HashSet[string]]::new([string[]]@($result.Data.PIMRolePolicies | ForEach-Object { [string]$_.PolicyId }))
                $missingIds = @($policyToRole.Keys | Where-Object { -not $have.Contains($_) })
                $extra = [System.Collections.Generic.List[object]]::new()
                foreach ($mid in ($missingIds | Select-Object -First 300)) {
                    try {
                        $one = Invoke-TPGraphRequest -Method GET -ErrorAction Stop `
                            -Uri "https://graph.microsoft.com/v1.0/policies/roleManagementPolicies/$([uri]::EscapeDataString($mid))?`$expand=rules"
                        $extra.Add((& $projectPolicy $one))
                    } catch {
                        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                            Register-TPException -Source 'AAD-PIMPolicies' -Message "Role management policy $mid could not be read: $(Format-TPGraphError $_)"
                        }
                    }
                }
                if ($extra.Count -gt 0) { $result.Data.PIMRolePolicies = @($result.Data.PIMRolePolicies) + @($extra) }
                foreach ($row in @($result.Data.PIMRolePolicies)) {
                    if ($policyToRole.ContainsKey($row.PolicyId)) { $row['RoleDefinitionId'] = $policyToRole[$row.PolicyId] }
                }
                $result.Data.SectionStatus.PIMPolicyAssignments = 'Collected'
            } catch {
                $result.Data.SectionStatus.PIMPolicyAssignments = 'Failed'
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'AAD-PIMPolicyAssignments' -Message "PIM role policy assignments not read: $(Format-TPGraphError $_)"
                }
            }
        } catch {
            # Why the list was not read, as the status and Graph error code
            # (and on a 401 or 403 the permission), for AAD-3.3 to AAD-3.6.
            $result.Data.SectionErrors['PIMRolePolicies'] = Get-TPGraphReadFailureNote -ErrorRecord $_ -Permission 'RoleManagement.Read.Directory'
            # The one reading of a failed PIM read (Get-TPPIMReadFailure), shared
            # with the PIM and directory roles collectors. Graph's license code
            # AadPremiumLicenseRequired (a tenant without Entra ID P2 or Entra ID
            # Governance) is positive evidence there is no policy to read: the
            # section stays NotRun and no exception is registered, so AAD-3.3 to
            # AAD-3.6 say "Not available due to licensing" and the run is not a
            # partial collection. Anything else, a 403 included (it can be a
            # missing permission), is a failed read.
            if ((Get-TPPIMReadFailure -ErrorRecord $_).Kind -eq 'NotLicensed') {
                $result.Data.PimLicense = 'Absent'
            } else {
                $result.Data.SectionStatus.PIMRolePolicies = 'Failed'
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'AAD-PIMPolicies' -Message "PIM role policies not read: $(Format-TPGraphError $_)"
                }
            }
        }

        $result.Success = $true
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            # From the sections, never a literal Collected: each read has its
            # own try/catch, so this path runs when every one of them failed.
            $cov = Get-TPSectionCoverageStatus -SectionStatus $result.Data.SectionStatus
            Register-TPCoverage -Family 'AAD-IdentityGovernance' -Status $cov.Status -Note $cov.Note
        }

    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-IdentityGovernance' -Message $_.Exception.Message
        }
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            Register-TPCoverage -Family 'AAD-IdentityGovernance' -Status 'Failed' -Note $_.Exception.Message
        }
    }

    if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
        Set-TPRawData -Key 'AAD-IdentityGovernance' -Data $result
    }
    return $result
}
