#Requires -Version 7.6
#
# Invoke-TPCollectAADCAPolicies.ps1  (v4.5.5)
# Collects Conditional Access policies and named locations.
# READ-ONLY.
#
# Required Graph scopes: Policy.Read.All
# Sets: AAD-CAPolicies
# Consumes: AAD-AuthPolicies (Security Defaults, for the coverage note only)
#
# NIST SP 800-53: AC-17 (remote access), IA-2 (MFA)
# MITRE ATT&CK:   T1078.004 (Cloud Accounts), T1110 (Brute Force)
#

function Invoke-TPCollectAADCAPolicies {
    [CmdletBinding()] param()

    $result = @{
        CollectorId = 'AAD-CAPolicies'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success = $false
        Data    = @{
            Policies       = @()
            NamedLocations = @()
            AuthStrengths  = @()
            # NamedLocations and AuthStrengths are independent sub-queries with
            # their own try/catch below, and Success only tracks the primary
            # Policies fetch. An empty NamedLocations is therefore ambiguous —
            # "no named locations defined" vs. "the query throttled/failed" —
            # and AAD-2.2 must not read the former from the latter. See
            # Test-TPSectionCollected.
            SectionStatus  = @{
                NamedLocations = 'NotRun'
                AuthStrengths  = 'NotRun'
            }
        }
    }

    # Tracks whether the PRIMARY section (CA policies) actually collected. If it
    # throws, the tool must NOT report Success — otherwise every CA-derived
    # evaluator reads an empty-but-"successful" policy list and emits confident
    # false gaps (0 CA policies, legacy auth open, device code open, ...). A
    # genuinely empty tenant still sets this $true (the fetch succeeded, returned
    # nothing); only an EXCEPTION leaves it $false.
    $policiesCollected = $false

    try {
        # Conditional Access Policies
        try {
            $policyRows = @(Get-TPGraphAllPages `
                -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$top=250' `
                -Headers @{ Prefer = 'include-unknown-enum-members' })
            # Prefer header: 'riskRemediation' (require risk remediation, the
            # control Microsoft's user-risk template uses) is an evolvable enum
            # member. Without the header Graph returns it as
            # 'unknownFutureValue', and AAD-1.5 could not see the policy.
            # Shape-safe projection. A CA policy's optional condition blocks
            # (platforms, locations, applications, grantControls, sessionControls)
            # are frequently ABSENT. A bare deep read like
            # $_.conditions.platforms.includePlatforms then THROWS — on PS 7.4 at
            # the missing '.platforms' key, on 7.5+ at '$null.includePlatforms',
            # and on PSCustomObject responses on every version. One such policy
            # aborted this whole ForEach-Object, leaving Policies empty while
            # Success stayed $true — the root cause of false "0 CA policies" +
            # every derived AAD gap. Get-TPNestedProperty walks each hop with a
            # null guard and is safe on all supported versions.
            # One projection for both endpoints: the v1.0 list below, and any policy only the beta list returns.
            $projectPolicy = { param($p)
                $g = { param($path, $def = @()) Get-TPNestedProperty -Object $p -Path $path -Default $def }
                $sif = & $g 'sessionControls.signInFrequency' $null
                $pb  = & $g 'sessionControls.persistentBrowser' $null
                $projectGuests = { param($path)
                    $o = & $g $path $null
                    if ($null -eq $o) { return $null }
                    # Members: the tenant ids of an 'enumerated' externalTenants (Graph
                    # v1.0 conditionalAccessEnumeratedExternalTenants). Coverage needs
                    # them to tell whether two policies exclude the same organizations;
                    # without them such exclusions are never treated as the same.
                    @{
                        GuestOrExternalUserTypes      = [string](Get-TPObjectField -Item $o -Key 'guestOrExternalUserTypes' -Default '')
                        ExternalTenantsMembershipKind = [string](Get-TPNestedProperty -Object $o -Path 'externalTenants.membershipKind' -Default '')
                        ExternalTenantsMembers        = @(@(Get-TPNestedProperty -Object $o -Path 'externalTenants.members' -Default @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
                    }
                }
                @{
                    Id               = [string](& $g 'id' '')
                    DisplayName      = [string](& $g 'displayName' '')
                    State            = [string](& $g 'state' '')
                    CreatedDateTime  = [string](& $g 'createdDateTime' '')
                    ModifiedDateTime = [string](& $g 'modifiedDateTime' '')
                    Conditions       = @{
                        ClientAppTypes    = @(& $g 'conditions.clientAppTypes')
                        SignInRiskLevels  = @(& $g 'conditions.signInRiskLevels')
                        UserRiskLevels    = @(& $g 'conditions.userRiskLevels')
                        # Purview Adaptive Protection: the policy applies only to users at
                        # these levels. One multivalued enum, so Graph returns the levels
                        # joined with commas.
                        InsiderRiskLevels = @(@(& $g 'conditions.insiderRiskLevels') | ForEach-Object { [string]$_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                        AuthFlows         = @(& $g 'conditions.authenticationFlows')
                        Platforms         = @(& $g 'conditions.platforms.includePlatforms')
                        # 'All' in Platforms is "Any device"; only an exclusion
                        # beside it narrows the policy (Get-TPCANarrowing).
                        ExcludePlatforms  = @(& $g 'conditions.platforms.excludePlatforms')
                        Locations         = @{
                            Include = @(& $g 'conditions.locations.includeLocations')
                            Exclude = @(& $g 'conditions.locations.excludeLocations')
                        }
                        Users             = @{
                            IncludeUsers  = @(& $g 'conditions.users.includeUsers')
                            ExcludeUsers  = @(& $g 'conditions.users.excludeUsers')
                            IncludeGroups = @(& $g 'conditions.users.includeGroups')
                            ExcludeGroups = @(& $g 'conditions.users.excludeGroups')
                            IncludeRoles  = @(& $g 'conditions.users.includeRoles')
                            ExcludeRoles  = @(& $g 'conditions.users.excludeRoles')
                            # The 'Guest or external users' selection (AAD-10.4's guest
                            # half). $null when the policy does not select it; a results
                            # file from before this read has no key and GuestConditionsRead
                            # below is absent, so the guest half is not assessed.
                            IncludeGuestsOrExternalUsers = & $projectGuests 'conditions.users.includeGuestsOrExternalUsers'
                            ExcludeGuestsOrExternalUsers = & $projectGuests 'conditions.users.excludeGuestsOrExternalUsers'
                        }
                        Applications      = @{
                            Include = @(& $g 'conditions.applications.includeApplications')
                            Exclude = @(& $g 'conditions.applications.excludeApplications')
                            UserActions = @(& $g 'conditions.applications.includeUserActions')
                            # Authentication context claim values (c1..c99) the
                            # policy targets; AAD-3.3 reads which policy backs a
                            # PIM activation context.
                            AuthenticationContext = @(& $g 'conditions.applications.includeAuthenticationContextClassReferences')
                            # An application filter targets resources by attribute;
                            # only its presence is kept (the CA checklist's
                            # "no target resources" row).
                            ApplicationFilterPresent = ($null -ne (& $g 'conditions.applications.applicationFilter' $null))
                        }
                        # Read by AAD-11.7 (device filter for admins) and
                        # AAD-11.9 (workload identities); never projected before,
                        # so both reported "None" on tenants that had them.
                        Devices           = @{
                            FilterMode = [string](& $g 'conditions.devices.deviceFilter.mode' '')
                            FilterRule = [string](& $g 'conditions.devices.deviceFilter.rule' '')
                            # The deprecated device state condition is in the beta shape
                            # only; $null until the beta list answers for this policy.
                            ExcludedStates = $null
                        }
                        ClientApplications = @{
                            IncludeServicePrincipals = @(& $g 'conditions.clientApplications.includeServicePrincipals')
                            ExcludeServicePrincipals = @(& $g 'conditions.clientApplications.excludeServicePrincipals')
                            # Whether a custom security attribute rule includes or
                            # excludes service principals (servicePrincipalFilter): only
                            # its presence, never the rule. AAD-11.9 reads it.
                            ServicePrincipalFilterPresent = ($null -ne (& $g 'conditions.clientApplications.servicePrincipalFilter' $null))
                            # Agent identities (beta only; filled from the beta list
                            # below, AAD-11.10 reads them). A results file from before
                            # this read has no key at all.
                            IncludeAgentIdServicePrincipals = @(& $g 'conditions.clientApplications.includeAgentIdServicePrincipals')
                            ExcludeAgentIdServicePrincipals = @(& $g 'conditions.clientApplications.excludeAgentIdServicePrincipals')
                            # Whether a custom security attribute rule includes or
                            # excludes agent identities (beta agentIdServicePrincipalFilter):
                            # only its presence, never the rule. $null until the beta
                            # list answers for this policy.
                            AgentIdFilterPresent = $null
                        }
                        # Service principal risk levels (workload identity risk
                        # policies, AAD-11.9). Empty when the policy sets none; a
                        # results file from before this read has no key at all.
                        ServicePrincipalRiskLevels = @(& $g 'conditions.servicePrincipalRiskLevels')
                        # Agent identity risk (beta only; filled from the beta
                        # list below, the CA checklist's MT.1181 row reads it).
                        AgentIdRiskLevels = @(& $g 'conditions.agentIdRiskLevels')
                    }
                    GrantControls    = @{
                        Operator             = [string](& $g 'grantControls.operator' '')
                        BuiltInControls      = @(& $g 'grantControls.builtInControls')
                        CustomControls       = @(& $g 'grantControls.customAuthenticationFactors')
                        AuthStrengthId       = [string](& $g 'grantControls.authenticationStrength.id' '')
                        AuthStrengthName     = [string](& $g 'grantControls.authenticationStrength.displayName' '')
                        # Returned inline on the CA policy — so AAD-1.3 can tell a
                        # phishing-resistant strength from a custom one that allows
                        # SMS/voice without depending on the separate
                        # authenticationStrengthPolicies call (which can fail).
                        AuthStrengthCombinations = @(& $g 'grantControls.authenticationStrength.allowedCombinations')
                        # 'mfa' for every multifactor strength (built-in or custom).
                        AuthStrengthRequirementsSatisfied = [string](& $g 'grantControls.authenticationStrength.requirementsSatisfied' '')
                        TermsOfUse           = @(& $g 'grantControls.termsOfUse')
                    }
                    SessionControls  = @{
                        SignInFrequency  = if ($sif) {
                            @{
                                IsEnabled         = [bool](& $g 'sessionControls.signInFrequency.isEnabled' $false)
                                Value             = (& $g 'sessionControls.signInFrequency.value' $null)
                                Type              = [string](& $g 'sessionControls.signInFrequency.type' '')
                                FrequencyInterval = [string](& $g 'sessionControls.signInFrequency.frequencyInterval' '')
                                AuthenticationType = [string](& $g 'sessionControls.signInFrequency.authenticationType' '')
                            }
                        } else { $null }
                        # Beta only: v1.0 conditionalAccessSessionControls has no
                        # continuousAccessEvaluation, so the v1.0 row is always empty here.
                        # The beta read below fills it (section ContinuousAccessEvaluation).
                        ContinuousAccessEvaluation = [string](& $g 'sessionControls.continuousAccessEvaluation.mode' '')
                        # $null when the policy sets no app-enforced restriction.
                        ApplicationEnforcedRestrictions = (& $g 'sessionControls.applicationEnforcedRestrictions.isEnabled' $null)
                        # Token protection lives only in the beta shape; filled below.
                        SecureSignInSession = $null
                        PersistentBrowser = if ($pb) {
                            @{ IsEnabled = [bool](& $g 'sessionControls.persistentBrowser.isEnabled' $false); Mode = [string](& $g 'sessionControls.persistentBrowser.mode' '') }
                        } else { $null }
                    }
                }
            }
            $result.Data.Policies = @($policyRows | ForEach-Object { & $projectPolicy $_ })
            $policiesCollected = $true
            # Every policy above carries the guest selection read from Graph.
            $result.Data.GuestConditionsRead = $true

            # Token protection (sessionControls.secureSignInSession) is not in
            # the v1.0 shape, so AAD-11.4 said "None" on every tenant. Read it
            # from beta per policy; a failure leaves the section unread and the
            # control reports not assessed instead of a gap.
            $result.Data.SectionStatus['TokenProtection'] = 'NotRun'
            $result.Data.SectionStatus['PolicyCompleteness'] = 'NotRun'
            $result.Data.SectionStatus['ContinuousAccessEvaluation'] = 'NotRun'
            try {
                # The v1.0 list withholds some policies. On the first full run it returned 15 policies where
                # ScubaGear's beta read returned 17: the two missing were user-risk (risk remediation) policies,
                # so the policy list, "every policy's true state" and the risk controls were incomplete. The
                # beta list is read in full; a policy only it returns is projected the same way and kept.
                $betaRows = @(Get-TPGraphAllPages `
                    -Uri 'https://graph.microsoft.com/beta/identity/conditionalAccess/policies?$top=250' `
                    -Headers @{ Prefer = 'include-unknown-enum-members' })
                $byId = @{}
                $agentRisk = @{}
                $caeMode = @{}
                $agentInc = @{}; $agentExc = @{}; $agentFilter = @{}; $deviceStates = @{}
                $knownIds = @{}
                foreach ($pol in $result.Data.Policies) { $knownIds[[string]$pol['Id']] = $true }
                $betaOnly = [System.Collections.Generic.List[string]]::new()
                foreach ($bp in $betaRows) {
                    $id  = [string](Get-TPObjectField -Item $bp -Key 'id' -Default '')
                    $ssi = Get-TPNestedProperty -Object $bp -Path 'sessionControls.secureSignInSession.isEnabled' -Default $null
                    if ($id) { $byId[$id] = $ssi }
                    if ($id) { $caeMode[$id] = [string](Get-TPNestedProperty -Object $bp -Path 'sessionControls.continuousAccessEvaluation.mode' -Default '') }
                    if ($id) { $agentRisk[$id] = @(Get-TPNestedProperty -Object $bp -Path 'conditions.agentIdRiskLevels' -Default @() | Where-Object { $_ }) }
                    if ($id) {
                        $agentInc[$id] = @(Get-TPNestedProperty -Object $bp -Path 'conditions.clientApplications.includeAgentIdServicePrincipals' -Default @() | Where-Object { $_ })
                        $agentExc[$id] = @(Get-TPNestedProperty -Object $bp -Path 'conditions.clientApplications.excludeAgentIdServicePrincipals' -Default @() | Where-Object { $_ })
                        $agentFilter[$id] = ($null -ne (Get-TPNestedProperty -Object $bp -Path 'conditions.clientApplications.agentIdServicePrincipalFilter' -Default $null))
                        # Three names for one deprecated condition (beta conditionalAccessDevices
                        # and conditionalAccessDeviceStates).
                        $deviceStates[$id] = @(@('conditions.devices.excludeDevices', 'conditions.devices.excludeDeviceStates', 'conditions.deviceStates.excludeStates') |
                            ForEach-Object { Get-TPNestedProperty -Object $bp -Path $_ -Default @() } | Where-Object { $_ } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
                    }
                    if ($id -and -not $knownIds.ContainsKey($id)) {
                        $extra = & $projectPolicy $bp
                        $extra['Source'] = 'beta'
                        $result.Data.Policies = @($result.Data.Policies) + @($extra)
                        $knownIds[$id] = $true
                        $betaOnly.Add([string]$extra['DisplayName'])
                    }
                }
                $result.Data.PoliciesOnlyInBeta = @($betaOnly)
                $result.Data.SectionStatus['PolicyCompleteness'] = 'Collected'
                foreach ($pol in $result.Data.Policies) {
                    $polId = [string]$pol['Id']
                    if ($byId.ContainsKey($polId) -and $null -ne $byId[$polId]) { $pol['SessionControls']['SecureSignInSession'] = [bool]$byId[$polId] }
                    if ($caeMode.ContainsKey($polId)) { $pol['SessionControls']['ContinuousAccessEvaluation'] = $caeMode[$polId] }
                    if ($agentRisk.ContainsKey($polId)) { $pol['Conditions']['AgentIdRiskLevels'] = @($agentRisk[$polId]) }
                    if ($agentInc.ContainsKey($polId)) {
                        $pol['Conditions']['ClientApplications']['IncludeAgentIdServicePrincipals'] = @($agentInc[$polId])
                        $pol['Conditions']['ClientApplications']['ExcludeAgentIdServicePrincipals'] = @($agentExc[$polId])
                        $pol['Conditions']['ClientApplications']['AgentIdFilterPresent'] = $agentFilter[$polId]
                        $pol['Conditions']['Devices']['ExcludedStates'] = @($deviceStates[$polId])
                    }
                }
                $result.Data.SectionStatus['TokenProtection'] = 'Collected'
                $result.Data.SectionStatus['ContinuousAccessEvaluation'] = 'Collected'
            } catch {
                $result.Data.SectionStatus['TokenProtection'] = 'Failed'
                $result.Data.SectionStatus['ContinuousAccessEvaluation'] = 'Failed'
                $result.Data.SectionStatus['PolicyCompleteness'] = 'Failed'
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'AAD-CAPolicies-TokenProtection' -Message $_.Exception.Message
                }
            }
        } catch {
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-CAPolicies' -Message $_.Exception.Message
            }
        }

        # Named Locations
        try {
            # Paged: a tenant may hold up to 195 named locations, and a single
            # $top=100 read dropped the rest, so a trusted location on page two
            # could make AAD-2.2 report none marked as trusted.
            $locRows = @(Get-TPGraphAllPages `
                -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations?$top=100')
            # Shape-safe projection. namedLocations is polymorphic: an
            # ipNamedLocation row has no countriesAndRegions, and a
            # countryNamedLocation row has no ipRanges/isTrusted. A bare dot
            # read of the type-specific keys THROWS under StrictMode on the
            # first row of the other subtype — aborting this whole
            # ForEach-Object and leaving NamedLocations empty while Success
            # (tracked only off the Policies fetch) stays $true, the root
            # cause of a false AAD-2.2 "No named locations defined" on a
            # tenant that has them. Get-TPObjectField never throws on an
            # absent key.
            $result.Data.NamedLocations = @($locRows | ForEach-Object {
                $odataType = [string](Get-TPObjectField -Item $_ -Key '@odata.type' -Default '')
                @{
                    Id          = [string](Get-TPObjectField -Item $_ -Key 'id' -Default '')
                    DisplayName = [string](Get-TPObjectField -Item $_ -Key 'displayName' -Default '')
                    OdataType   = $odataType
                    # Microsoft offers "Mark as trusted location" for IP range
                    # locations only, so a country location is not trusted by
                    # its type. Any other row's isTrusted not returned is $null
                    # (not read), never "not trusted".
                    IsTrusted   = $(if ($odataType -eq '#microsoft.graph.countryNamedLocation') { $false } else { ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'isTrusted' -Default $null) })
                    IpRanges    = @(Get-TPObjectField -Item $_ -Key 'ipRanges' -Default @() | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'cidrAddress' -Default '') })
                    CountriesAndRegions = @(Get-TPObjectField -Item $_ -Key 'countriesAndRegions' -Default @())
                }
            })
            $result.Data.SectionStatus.NamedLocations = 'Collected'
        } catch {
            $result.Data.SectionStatus.NamedLocations = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-NamedLocations' -Message $_.Exception.Message
            }
        }

        # Authentication Strength Policies. No $top — the collection is always a
        # handful of built-in policies plus whatever custom ones the tenant has
        # defined, never large enough to need paging, and a live BadRequest was
        # observed against this endpoint with $top=50 on it (root cause not yet
        # confirmed against a live tenant; dropped as the safe simplification).
        try {
            $strengthResp = Invoke-TPGraphRequest -Method GET `
                -Uri 'https://graph.microsoft.com/v1.0/policies/authenticationStrengthPolicies' `
                -ErrorAction Stop
            # $strengthResp is a Hashtable (Invoke-TPGraphRequest pins -OutputType
            # HashTable) — a bare dot-read on an absent key throws under StrictMode
            # identically to a PSObject; only index access / Get-TPObjectField is safe.
            $result.Data.AuthStrengths = @(Get-TPObjectField -Item $strengthResp -Key 'value' -Default @() | ForEach-Object {
                @{
                    Id                  = [string](Get-TPObjectField -Item $_ -Key 'id' -Default '')
                    DisplayName         = [string](Get-TPObjectField -Item $_ -Key 'displayName' -Default '')
                    PolicyType          = [string](Get-TPObjectField -Item $_ -Key 'policyType' -Default '')
                    AllowedCombinations = @(Get-TPObjectField -Item $_ -Key 'allowedCombinations' -Default @())
                }
            })
            $result.Data.SectionStatus.AuthStrengths = 'Collected'
        } catch {
            $result.Data.SectionStatus.AuthStrengths = 'Failed'
            # ErrorDetails.Message carries the actual Graph error body (a JSON
            # object with a real reason) when present; $_.Exception.Message alone
            # is just the generic "Response status code does not indicate success"
            # text and gives no way to diagnose a BadRequest after the fact.
            $detail = $_.Exception.Message
            $errBody = [string](Get-TPNestedProperty -Object $_ -Path 'ErrorDetails.Message' -Default '')
            if ($errBody) {
                $detail = "$detail | $errBody"
            }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-AuthStrengths' -Message $detail
            }
        }

        # Objects the policies name (Maester MT.1035, MT.1038, MT.1066). Each
        # user, group and role id in an include or exclude list is read by id:
        # a 404 is an object that no longer exists (the policy names a deleted
        # object), any other error leaves that object unread. Groups are read
        # from beta for isManagementRestricted (a restricted management
        # administrative unit) beside isAssignableToRole. GET only, scopes
        # already held (Directory.Read.All, RoleManagement.Read.All).
        $result.Data.SectionStatus['ReferencedObjects'] = 'NotRun'
        if ($policiesCollected) {
            try {
                $result.Data.ReferencedObjects = Get-TPCAReferencedObjects -Policies @($result.Data.Policies)
                $result.Data.SectionStatus['ReferencedObjects'] = if ($result.Data.ReferencedObjects.Truncated -or $result.Data.ReferencedObjects.Unread -gt 0) { 'Partial' } else { 'Collected' }
            } catch {
                $result.Data.SectionStatus['ReferencedObjects'] = 'Failed'
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'AAD-CAPolicies-ReferencedObjects' -Message $_.Exception.Message
                }
            }
        } else {
            # The referenced objects come from the policy list, which did not
            # succeed: a reason code (Get-TPSectionNotRunReasonCode), not a guess,
            # and the read it waited on, this collector's own policy read.
            $result.Data['SectionNotRunReason'] = [ordered]@{ ReferencedObjects = 'PrerequisiteFailed' }
            $result.Data['SectionPrerequisite'] = [ordered]@{ ReferencedObjects = 'AAD-CAPolicies' }
        }

        # Honest success: only if the CA-policies fetch itself succeeded. A
        # failed policies fetch -> Success=$false -> evaluators route CA controls
        # to NotApplicable ("couldn't assess"), never to a false Gap.
        $result.Success = $policiesCollected
        # While Security Defaults is on, CA policies can be created but not
        # turned on, so the console line says so instead of reading as an
        # unprotected tenant. The AuthPolicies step runs just before this one;
        # a state that was not read ($null) leaves the notes as they were.
        # Data is unchanged: AAD-AuthPolicies stays the single source of truth.
        $sd = if (Get-Command Get-TPSecurityDefaultsState -ErrorAction SilentlyContinue) { Get-TPSecurityDefaultsState } else { $null }
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            if ($policiesCollected) {
                # The policies were read; the named location, authentication
                # strength and beta reads have their own try/catch, so coverage
                # comes from their sections, never a literal Collected.
                # The policy read itself has no section status (Success carries
                # it), so it is counted here: policies read with every other
                # section failed is Partial, never Failed.
                $sdNote = if ($sd -eq $true) { "Security Defaults on: CA policies cannot be turned on ($(@($result.Data.Policies).Count) found)" } else { '' }
                $reads = [ordered]@{ Policies = 'Collected' }
                foreach ($k in @($result.Data.SectionStatus.Keys)) { $reads[[string]$k] = $result.Data.SectionStatus[$k] }
                $cov = Get-TPSectionCoverageStatus -SectionStatus $reads -Note $sdNote
                Register-TPCoverage -Family 'AAD-CAPolicies' -Status $cov.Status -Note $cov.Note
            } elseif ($sd -eq $true) {
                Register-TPCoverage -Family 'AAD-CAPolicies' -Status 'Failed' -Note 'CA read failed; Security Defaults is on (see Exceptions)'
            } else {
                Register-TPCoverage -Family 'AAD-CAPolicies' -Status 'Failed' -Note 'CA policies fetch/parse failed — see exceptions'
            }
        }

    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-CAPolicies' -Message $_.Exception.Message
        }
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            Register-TPCoverage -Family 'AAD-CAPolicies' -Status 'Failed' -Note $_.Exception.Message
        }
    }

    if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
        Set-TPRawData -Key 'AAD-CAPolicies' -Data $result
    }
    return $result
}


function Get-TPCAReferencedObjects {
    <#
    .SYNOPSIS
        Reads every user, group and role a Conditional Access policy names, by
        id, and says which exist. A 404 is "does not exist"; any other error
        is "not read" and is never reported as a deleted object.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Policies,
        [ValidateRange(1, 2000)] [int] $MaxObjects = 300
    )
    $guid = '\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z'
    $wanted = [ordered]@{}
    foreach ($p in $Policies) {
        foreach ($pair in @(@('User', 'IncludeUsers'), @('User', 'ExcludeUsers'), @('Group', 'IncludeGroups'), @('Group', 'ExcludeGroups'), @('Role', 'IncludeRoles'), @('Role', 'ExcludeRoles'))) {
            foreach ($id in @(Get-TPNestedProperty -Object $p -Path "Conditions.Users.$($pair[1])" -Default @())) {
                $v = ([string]$id).ToLowerInvariant()
                if ($v -cmatch $guid) { $wanted["$($pair[0]):$v"] = [ordered]@{ Kind = $pair[0]; Id = $v } }
            }
        }
    }
    $objects = [System.Collections.Generic.List[object]]::new()
    $unread = 0
    $keys = @($wanted.Keys)
    $truncated = $keys.Count -gt $MaxObjects
    foreach ($k in ($keys | Select-Object -First $MaxObjects)) {
        $w = $wanted[$k]
        $uri = switch ($w.Kind) {
            'User'  { "https://graph.microsoft.com/v1.0/users/$($w.Id)?`$select=id,displayName,userPrincipalName,accountEnabled" }
            'Group' { "https://graph.microsoft.com/beta/groups/$($w.Id)?`$select=id,displayName,isAssignableToRole,isManagementRestricted" }
            'Role'  { "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions/$($w.Id)?`$select=id,displayName" }
        }
        $row = [ordered]@{ Kind = $w.Kind; Id = $w.Id; Exists = $null; DisplayName = ''; UserPrincipalName = ''; IsAssignableToRole = $null; IsManagementRestricted = $null }
        try {
            $o = Invoke-TPGraphRequest -Method GET -Uri $uri -ErrorAction Stop
            $row.Exists = $true
            $row.DisplayName = [string](Get-TPObjectField -Item $o -Key 'displayName' -Default '')
            $row.UserPrincipalName = [string](Get-TPObjectField -Item $o -Key 'userPrincipalName' -Default '')
            if ($w.Kind -eq 'Group') {
                # Graph returns both properties as null on an ordinary group:
                # Microsoft documents null as the default, with false as the
                # behavior (isManagementRestricted), and isAssignableToRole is
                # true only when set at creation. A property RETURNED as null is
                # therefore false; a property NOT returned stays unknown ($null),
                # never false (2026-10-30 live run: null-as-unknown left a plain
                # group "not assessed" on MT.1035).
                $returned = { param([string] $k) Test-TPFieldPresent -Item $o -Key $k }
                $a = Get-TPObjectField -Item $o -Key 'isAssignableToRole' -Default $null
                $m = Get-TPObjectField -Item $o -Key 'isManagementRestricted' -Default $null
                $row.IsAssignableToRole = if ($a -is [bool]) { $a } elseif ($null -eq $a -and (& $returned 'isAssignableToRole')) { $false } else { $null }
                $row.IsManagementRestricted = if ($m -is [bool]) { $m } elseif ($null -eq $m -and (& $returned 'isManagementRestricted')) { $false } else { $null }
            }
        } catch {
            $status = Get-TPNestedProperty -Object $_ -Path 'Exception.Response.StatusCode' -Default $null
            $text = "$($_.Exception.Message) $([string](Get-TPNestedProperty -Object $_ -Path 'ErrorDetails.Message' -Default ''))"
            # The status code decides when there is one; the message text only
            # when no status was returned, so another error whose text happens
            # to say "does not exist" is never reported as a deleted object.
            $notFound = if ($null -ne $status -and [string]$status) { [string]$status -in @('NotFound', '404') } else { $text -match '\b404\b|Request_ResourceNotFound|ResourceNotFound|does not exist' }
            if ($notFound) {
                $row.Exists = $false
            } else {
                $unread++
            }
        }
        $objects.Add($row)
    }
    return [ordered]@{ Objects = $objects.ToArray(); Requested = $keys.Count; Unread = $unread; Truncated = $truncated }
}
