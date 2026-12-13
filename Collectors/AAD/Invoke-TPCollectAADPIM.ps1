#Requires -Version 7.0
#
# Invoke-TPCollectAADPIM.ps1  (v4.5.5)
# Collects PIM eligible/active role schedules, privileged-role access reviews
# and the PIM security alert configurations and alert states (AAD-8.1).
# Requires Entra ID P2 license. Gracefully skips if PIM not available.
# READ-ONLY.
#
# Sets:     AAD-PIMSchedules (Data.EligibleSchedules, ActiveSchedules,
#           AccessReviews, PIMAlertConfigurations, PIMAlerts, SectionStatus,
#           SectionErrors: Probe, EligibleSchedules, ActiveSchedules,
#           AccessReviews, PIMAlertConfigurations, PIMAlerts;
#           PimLicense: 'Absent' only when Graph answered the probe with its
#           license code AadPremiumLicenseRequired, otherwise not set)
# Required Graph scopes: RoleManagement.Read.All, PrivilegedEligibilitySchedule.Read.AzureADGroup,
#   AccessReview.Read.All (AAD-8.2), RoleManagementAlert.Read.Directory (AAD-8.1;
#   beta GET /identityGovernance/roleManagementAlerts/alertConfigurations and /alerts)
#
# NIST SP 800-53: AC-6 (least privilege), AC-6(5) (privileged accounts)
# MITRE ATT&CK:   T1548 (Abuse Elevation Control Mechanism)
#

function Invoke-TPCollectAADPIM {
    [CmdletBinding()] param()

    $result = @{
        CollectorId = 'AAD-PIMSchedules'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success  = $false
        PIMAvailable = $false
        # AAD-8.2: set $true only when the access-review definitions were actually
        # read. Stays $false when AccessReview.Read.All hasn't been consented, so
        # the evaluator reports NotApplicable rather than a false "no reviews" gap.
        AccessReviewsCollected = $false
        Data     = @{
            EligibleSchedules = @()
            ActiveSchedules   = @()
            AccessReviews     = @()
            # AAD-8.1. $null until read: an older results file has neither key,
            # and the evaluator reads that as "not read", never as "none set".
            PIMAlertConfigurations = $null
            PIMAlerts              = $null
            # Every section above is pre-initialised to @() and every query below
            # has its own try/catch, so presence alone cannot distinguish "queried,
            # this tenant has none" from "the query failed". Test-TPSectionCollected
            # reads a present-but-empty array as collected, so without this map a
            # failed PIM query looked like a tenant with no PIM adoption.
            SectionStatus = @{
                EligibleSchedules = 'NotRun'
                ActiveSchedules   = 'NotRun'
                AccessReviews     = 'NotRun'
                PIMAlertConfigurations = 'NotRun'
                PIMAlerts              = 'NotRun'
            }
            # Why a section was not collected: the HTTP status and Graph error
            # code only, and on a 403 the permission the read needs
            # (Get-TPGraphReadFailureNote). Read by Get-TPSectionNotCollectedDetail.
            SectionErrors = @{}
        }
    }

    try {
        # Probe whether PIM is available. The response body is intentionally
        # discarded: only whether the call answered matters. How a refusal is
        # read is in the catch below and in Get-TPPIMAvailability.
        try {
            $null = Invoke-TPGraphRequest -Method GET `
                -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilitySchedules?$top=1' `
                -ErrorAction Stop
            $result.PIMAvailable = $true
        } catch {
            # The reason is the status and Graph's error code, never the
            # exception text alone: a client run (2026-12-12) kept only
            # "BadRequest (Bad Request)" for every PIM read, which names no cause.
            $result.Data.SectionErrors['Probe'] = Get-TPGraphReadFailureNote -ErrorRecord $_ -Permission 'RoleManagement.Read.Directory'
            $probeInfo   = Get-TPGraphErrorInfo -ErrorRecord $_
            $probeStatus = $probeInfo.StatusCode
            # Graph answers HTTP 400 with code AadPremiumLicenseRequired when the
            # tenant holds neither Entra ID P2 nor Entra ID Governance (probe of a
            # client tenant, 2026-12-12: every PIM list, with or without $top or
            # $expand). Microsoft Learn, "Microsoft Entra ID Governance licensing
            # fundamentals": once the license expires the PIM API is no longer
            # available and eligible assignments are removed. That code is the
            # only positive evidence of no license, so only it sets PimLicense;
            # a 403 or 404 is still "not available" but can also be a missing
            # permission.
            $licenseAbsent = ([string]$probeInfo.GraphCode -eq 'AadPremiumLicenseRequired')
            if ($licenseAbsent) { $result.Data.PimLicense = 'Absent' }
            # Graph's license code is reported as not licensed
            # (Get-TPPIMNotLicensedDetail). A 401, 403 or 404 is reported as
            # "PIM not available" by AAD-3.2, AAD-8.1 and AAD-8.2 (the owner's
            # decision, 2026-12-13), although a 403 can also be a missing
            # permission or delegated reader role (Microsoft Learn, "List
            # roleEligibilitySchedules").
            if ($licenseAbsent -or $probeStatus -in 401, 403, 404 -or ($null -eq $probeStatus -and $_.Exception.Message -match '403|Forbidden|Unauthorized|NotFound')) {
                if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
                    Register-TPCoverage -Family 'AAD-PIM' -Status 'NotCollected' `
                        -Note 'PIM not available (requires Entra P2 license)'
                }
                $result.Success = $true  # Not a failure — expected on E3 tenants
                if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
                    Set-TPRawData -Key 'AAD-PIMSchedules' -Data $result
                }
                return $result
            }
            # Any other answer: whether PIM is available is unknown (Success
            # stays $false, so Get-TPPIMAvailability says 'Unknown').
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-PIM' -Message "Whether PIM is available was not read: $($result.Data.SectionErrors['Probe'])."
            }
            if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
                Register-TPCoverage -Family 'AAD-PIM' -Status 'Failed' -Note "PIM availability not read: $($result.Data.SectionErrors['Probe'])"
            }
            if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
                Set-TPRawData -Key 'AAD-PIMSchedules' -Data $result
            }
            return $result
        }

        # Eligible schedules (PIM configured but not active)
        try {
            $eligLink = 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilitySchedules?$expand=principal,roleDefinition&$top=200'
            $eligList = [System.Collections.Generic.List[object]]::new()
            # Pagination cap (v4.6.3 P2): see AADRoles for rationale.
            $maxPages  = 200
            $pageCount = 0

            while ($eligLink -and $pageCount -lt $maxPages) {
                $resp = Invoke-TPGraphRequest -Method GET -Uri $eligLink -ErrorAction Stop
                foreach ($s in @($resp.value ?? @())) {
                    # The expanded 'principal' is a directoryObject that may be a
                    # user, GROUP, or SERVICE PRINCIPAL (group-based / workload PIM
                    # eligibility). Groups/SPs have no userPrincipalName, so a bare
                    # $s.principal.userPrincipalName THROWS on those rows and aborts
                    # the whole enumeration. Same shape-safe read as AADRoles.ps1.
                    $pr = Get-TPObjectField -Item $s -Key 'principal' -Default @{}
                    $eligList.Add(@{
                        Id                 = [string]$s.id
                        RoleDefinitionId   = [string]$s.roleDefinitionId
                        # $expand=roleDefinition can come back absent (e.g. a
                        # deleted or inaccessible role definition), and a bare
                        # $s.roleDefinition.displayName throws at that point
                        # under StrictMode.
                        RoleDisplayName    = [string](Get-TPNestedProperty -Object $s -Path 'roleDefinition.displayName' -Default '')
                        PrincipalId        = [string]$s.principalId
                        PrincipalUPN       = [string](Get-TPObjectField -Item $pr -Key 'userPrincipalName' -Default '')
                        PrincipalType      = [string](Get-TPObjectField -Item $pr -Key '@odata.type' -Default '')
                        Status             = [string]$s.status
                        MemberType         = [string]$s.memberType
                        StartDateTime      = [string](Get-TPNestedProperty -Object $s -Path 'scheduleInfo.startDateTime' -Default '')
                        Expiration         = [string](Get-TPNestedProperty -Object $s -Path 'scheduleInfo.expiration.type' -Default 'noExpiration')
                        DirectoryScopeId   = [string]$s.directoryScopeId
                    })
                }
                $eligLink = $resp['@odata.nextLink']
                $pageCount++
            }
            if ($pageCount -ge $maxPages -and $eligLink) {
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'AAD-PIM-Eligible' `
                        -Message "Pagination cap reached ($maxPages pages); eligible schedule list may be truncated."
                }
            }
            $result.Data.EligibleSchedules = $eligList.ToArray()
            $result.Data.SectionStatus.EligibleSchedules = 'Collected'
        } catch {
            $result.Data.SectionStatus.EligibleSchedules = 'Failed'
            $result.Data.SectionErrors['EligibleSchedules'] = Get-TPGraphReadFailureNote -ErrorRecord $_ -Permission 'RoleManagement.Read.Directory'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-PIM-Eligible' -Message "PIM eligible schedules not read: $($result.Data.SectionErrors['EligibleSchedules'])"
            }
        }

        # Active schedules (PIM-activated roles currently active)
        try {
            $activeLink = 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentSchedules?$expand=principal,roleDefinition&$top=200'
            $activeList = [System.Collections.Generic.List[object]]::new()
            # Pagination cap (v4.6.3 P2)
            $maxPages   = 200
            $pageCount2 = 0

            while ($activeLink -and $pageCount2 -lt $maxPages) {
                $resp = Invoke-TPGraphRequest -Method GET -Uri $activeLink -ErrorAction Stop
                foreach ($s in @($resp.value ?? @())) {
                    # Same shape-safe principal read as the eligible-schedules block
                    # above — the expanded principal may be a group or service
                    # principal with no userPrincipalName.
                    $pr = Get-TPObjectField -Item $s -Key 'principal' -Default @{}
                    $activeList.Add(@{
                        Id               = [string]$s.id
                        RoleDefinitionId = [string]$s.roleDefinitionId
                        # See rationale above (eligible-schedules block) —
                        # $expand=roleDefinition can come back absent.
                        RoleDisplayName  = [string](Get-TPNestedProperty -Object $s -Path 'roleDefinition.displayName' -Default '')
                        PrincipalId      = [string]$s.principalId
                        PrincipalUPN     = [string](Get-TPObjectField -Item $pr -Key 'userPrincipalName' -Default '')
                        PrincipalType    = [string](Get-TPObjectField -Item $pr -Key '@odata.type' -Default '')
                        AssignmentType   = [string]$s.assignmentType
                        MemberType       = [string]$s.memberType
                        Status           = [string]$s.status
                        StartDateTime    = [string](Get-TPNestedProperty -Object $s -Path 'scheduleInfo.startDateTime' -Default '')
                        Expiration       = [string](Get-TPNestedProperty -Object $s -Path 'scheduleInfo.expiration.type' -Default 'noExpiration')
                    })
                }
                $activeLink = $resp['@odata.nextLink']
                $pageCount2++
            }
            if ($pageCount2 -ge $maxPages -and $activeLink) {
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'AAD-PIM-Active' `
                        -Message "Pagination cap reached ($maxPages pages); active schedule list may be truncated."
                }
            }
            $result.Data.ActiveSchedules = $activeList.ToArray()
            $result.Data.SectionStatus.ActiveSchedules = 'Collected'
        } catch {
            $result.Data.SectionStatus.ActiveSchedules = 'Failed'
            $result.Data.SectionErrors['ActiveSchedules'] = Get-TPGraphReadFailureNote -ErrorRecord $_ -Permission 'RoleManagement.Read.Directory'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-PIM-Active' -Message "PIM active schedules not read: $($result.Data.SectionErrors['ActiveSchedules'])"
            }
        }

        # PIM security alerts for Microsoft Entra roles (AAD-8.1). Two filtered
        # list reads under RoleManagementAlert.Read.Directory, beta only
        # (Microsoft Learn, "List alertConfigurations" and "List alerts"; both
        # take this filter and $select). No per-alert and no incident read: the
        # incident list names the affected accounts and is not needed for the
        # verdict. Each read is its own section, and a 403 (the permission not
        # consented, or a delegated caller without a reader role) is a Failed
        # section naming the permission, never a read elsewhere that needs
        # broader rights. Only the status and Graph error code are recorded.
        $pimAlertBase   = 'https://graph.microsoft.com/beta/identityGovernance/roleManagementAlerts'
        $pimAlertFilter = '$filter=scopeId eq ''/'' and scopeType eq ''DirectoryRole'''
        $pimAlertRoles  = 'Security Reader or Global Reader'
        try {
            $cfgRead = Get-TPGraphPagesBounded -MaxPages 5 `
                -Uri ($pimAlertBase + '/alertConfigurations?' + $pimAlertFilter + '&$select=id,alertDefinitionId,isEnabled')
            $cfgRows = [System.Collections.Generic.List[object]]::new()
            foreach ($c in @($cfgRead.Items)) {
                $odataType = [string](Get-TPObjectField -Item $c -Key '@odata.type' -Default '')
                $alertType = Resolve-TPPIMAlertType -ODataType $odataType -Id ([string](Get-TPObjectField -Item $c -Key 'id' -Default ''))
                if (-not $alertType) {
                    $alertType = Resolve-TPPIMAlertType -Id ([string](Get-TPObjectField -Item $c -Key 'alertDefinitionId' -Default ''))
                }
                # A boolean only: an absent or non-boolean isEnabled is unknown,
                # and the evaluator does not read it as either state.
                $enabled = Get-TPObjectField -Item $c -Key 'isEnabled' -Default $null
                $cfgRows.Add([ordered]@{
                    AlertType = $alertType
                    ODataType = $odataType
                    IsEnabled = if ($enabled -is [bool]) { $enabled } else { $null }
                })
            }
            $result.Data.PIMAlertConfigurations = $cfgRows.ToArray()
            $result.Data.SectionStatus.PIMAlertConfigurations = if ($cfgRead.Complete) { 'Collected' } else { 'Truncated' }
        } catch {
            $result.Data.SectionStatus.PIMAlertConfigurations = 'Failed'
            $result.Data.SectionErrors['PIMAlertConfigurations'] = Get-TPGraphReadFailureNote -ErrorRecord $_ `
                -Permission 'RoleManagementAlert.Read.Directory' -DelegatedRoles $pimAlertRoles
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-PIM-AlertConfigurations' -Message ('PIM alert configurations not read: ' + (Format-TPGraphError -ErrorRecord $_))
            }
        }
        try {
            $alertRead = Get-TPGraphPagesBounded -MaxPages 5 `
                -Uri ($pimAlertBase + '/alerts?' + $pimAlertFilter + '&$select=id,alertDefinitionId,isActive,incidentCount,lastScannedDateTime')
            $alertRows = [System.Collections.Generic.List[object]]::new()
            foreach ($a in @($alertRead.Items)) {
                $alertType = Resolve-TPPIMAlertType -Id ([string](Get-TPObjectField -Item $a -Key 'id' -Default ''))
                if (-not $alertType) {
                    $alertType = Resolve-TPPIMAlertType -Id ([string](Get-TPObjectField -Item $a -Key 'alertDefinitionId' -Default ''))
                }
                $active  = Get-TPObjectField -Item $a -Key 'isActive' -Default $null
                $countIn = Get-TPObjectField -Item $a -Key 'incidentCount' -Default $null
                $count   = 0
                $hasCount = ($null -ne $countIn -and $countIn -isnot [bool] -and
                    [int]::TryParse([string]$countIn, [System.Globalization.NumberStyles]::None, [cultureinfo]::InvariantCulture, [ref]$count))
                $scanned = ConvertTo-TPUtcDateTime (Get-TPObjectField -Item $a -Key 'lastScannedDateTime' -Default $null)
                $alertRows.Add([ordered]@{
                    AlertType           = $alertType
                    IsActive            = if ($active -is [bool]) { $active } else { $null }
                    IncidentCount       = if ($hasCount) { $count } else { $null }
                    LastScannedDateTime = if ($null -ne $scanned) { $scanned.ToString('o') } else { '' }
                })
            }
            $result.Data.PIMAlerts = $alertRows.ToArray()
            $result.Data.SectionStatus.PIMAlerts = if ($alertRead.Complete) { 'Collected' } else { 'Truncated' }
        } catch {
            $result.Data.SectionStatus.PIMAlerts = 'Failed'
            $result.Data.SectionErrors['PIMAlerts'] = Get-TPGraphReadFailureNote -ErrorRecord $_ `
                -Permission 'RoleManagementAlert.Read.Directory' -DelegatedRoles $pimAlertRoles
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-PIM-Alerts' -Message ('PIM alerts not read: ' + (Format-TPGraphError -ErrorRecord $_))
            }
        }

        # PIM role management policies are collected (correctly filtered, with
        # rules expanded and mapped to roles) by Invoke-TPCollectAADIdentityGovernance
        # as PIMRolePolicies, which is what AAD-3.3..3.6 read. The copy that lived
        # here sent a scopeType-only filter Graph rejects, so it logged an
        # AAD-PIM-Policies BadRequest on every run for data nothing used.

        # Access review definitions for privileged roles (AAD-8.2). Requires the
        # AccessReview.Read.All scope — a re-consent scope. On 403 (scope not yet
        # consented) leave AccessReviewsCollected = $false so the evaluator reports
        # NotApplicable, not a false gap. Read-only GET.
        try {
            $arList  = [System.Collections.Generic.List[object]]::new()
            $arLink  = 'https://graph.microsoft.com/v1.0/identityGovernance/accessReviews/definitions?$top=100'
            $arPages = 0
            while ($arLink -and $arPages -lt 50) {
                $arResp = Invoke-TPGraphRequest -Method GET -Uri $arLink -ErrorAction Stop
                foreach ($d in @($arResp.value ?? @())) {
                    $scopeQuery = [string](Get-TPNestedProperty -Object $d -Path 'scope.query' -Default '')
                    # A principalResourceMembershipsScope (the shape Microsoft's
                    # Graph tutorial uses for role reviews) carries its target in
                    # resourceScopes[].query, not scope.query, so a genuine role
                    # review read as "none target privileged roles".
                    $resQueries = @(@(Get-TPNestedProperty -Object $d -Path 'scope.resourceScopes' -Default @()) | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'query' -Default '') })
                    $enumQuery  = [string](Get-TPNestedProperty -Object $d -Path 'instanceEnumerationScope.query' -Default '')
                    $allQueries = (@($scopeQuery) + $resQueries + @($enumQuery) | Where-Object { $_ }) -join ' | '
                    $recurType  = [string](Get-TPNestedProperty -Object $d -Path 'settings.recurrence.pattern.type' -Default 'noRecurrence')
                    $arList.Add(@{
                        Id           = [string]$d.id
                        DisplayName  = [string]($d.displayName ?? '')
                        Status       = [string]($d.status ?? '')
                        ScopeQuery   = $scopeQuery
                        IsRecurring  = [bool]($recurType -and $recurType -ne 'noRecurrence')
                        # A review targets privileged directory roles when its scope
                        # queries roleManagement/directory (the PIM role-assignment
                        # instances) rather than a group or app.
                        TargetsRoles = [bool]($allQueries -match 'roleManagement/directory|roleAssignmentScheduleInstances|roleEligibilitySchedule|directoryRole')
                    })
                }
                $arLink = [string](Get-TPObjectField -Item $arResp -Key '@odata.nextLink' -Default '')
                $arPages++
            }
            $result.Data.AccessReviews = @($arList)
            $result.Data.SectionStatus.AccessReviews = 'Collected'
            $result.AccessReviewsCollected = $true
        } catch {
            $arStatus = (Get-TPGraphErrorInfo -ErrorRecord $_).StatusCode
            if ($arStatus -in 401, 403 -or ($null -eq $arStatus -and $_.Exception.Message -match '403|Forbidden|Unauthorized|Authorization_RequestDenied|Accepted')) {
                if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
                    Register-TPCoverage -Family 'AAD-AccessReviews' -Status 'NotCollected' `
                        -Note 'AccessReview.Read.All not consented (re-consent required for AAD-8.2)'
                }
            } else {
                $result.Data.SectionStatus.AccessReviews = 'Failed'
                $result.Data.SectionErrors['AccessReviews'] = Get-TPGraphReadFailureNote -ErrorRecord $_ -Permission 'AccessReview.Read.All'
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'AAD-AccessReviews' -Message "Access review definitions not read: $($result.Data.SectionErrors['AccessReviews'])"
                }
            }
        }

        $result.Success = $true
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            # From the sections, never a literal Collected: each schedule read
            # has its own try/catch, so this path runs when they failed. Access
            # reviews without consent stay NotRun (their own family says so).
            $cov = Get-TPSectionCoverageStatus -SectionStatus $result.Data.SectionStatus `
                -Note "Eligible=$($result.Data.EligibleSchedules.Count) Active=$($result.Data.ActiveSchedules.Count)"
            Register-TPCoverage -Family 'AAD-PIM' -Status $cov.Status -Note $cov.Note
        }

    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-PIM' -Message $_.Exception.Message
        }
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            Register-TPCoverage -Family 'AAD-PIM' -Status 'Failed' -Note $_.Exception.Message
        }
    }

    if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
        Set-TPRawData -Key 'AAD-PIMSchedules' -Data $result
    }
    return $result
}
