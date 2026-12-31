#Requires -Version 7.6
#
# Invoke-TPCollectAADUsers.ps1  (v4.5.5)
# Collects member users (userType eq 'Member'; guests are counted in
# AAD-Inventory.GuestUsers), each one's department (trimmed, $null when blank;
# read for the AI readiness review's rollout groups), their MFA registration
# state, and how each user's
# licenses were assigned (licenseAssignmentStates: direct or through a group,
# SKU ids only).
# Data set: AAD-Users (Users, TotalCount, LicenseAssignmentSourcesRead,
#           MFARegistration (RegistrationDetails with the MFA flags and, for
#           AAD-5.1, UserType / IsSsprEnabled / IsSsprRegistered; Truncated),
#           SectionStatus).
# READ-ONLY. Uses paged Graph requests.
#
# Graph (GET, v1.0): /users; /reports/authenticationMethods/userRegistrationDetails
#   (Microsoft Entra ID P1 or P2 per Microsoft; up to 36 hours behind; omits
#   disabled users).
# Required Graph scopes: User.Read.All, AuditLog.Read.All (signInActivity, and
#                        the documented least-privileged and only permission
#                        for userRegistrationDetails; Microsoft Learn lists no
#                        higher one, so Reports.Read.All does not serve it)
# Least-privileged operator role for the registration report: Reports Reader
# or Security Reader.
#
# NIST SP 800-53: IA-2 (MFA), AC-2 (account management)
# MITRE ATT&CK:   T1078 (Valid Accounts)
#

# The SKU ids of a user's licenseAssignmentStates, split by how each was
# assigned: Direct (assignedByGroup null, empty or absent) and Group. The group
# ids are not kept. A state Microsoft reports with an error is still an
# assignment and is kept.
function ConvertTo-TPLicenseAssignmentSources {
    [CmdletBinding()]
    param([AllowNull()] [object] $States)
    $direct = [System.Collections.Generic.List[string]]::new()
    $group = [System.Collections.Generic.List[string]]::new()
    foreach ($st in @($States | Where-Object { $null -ne $_ })) {
        $sku = [string](Get-TPObjectField -Item $st -Key 'skuId' -Default '')
        if (-not $sku) { continue }
        $by = [string](Get-TPObjectField -Item $st -Key 'assignedByGroup' -Default '')
        # Two statements, never `$target = if ...`: an empty list returned from
        # an if block is unrolled to $null.
        if ($by) { if (-not $group.Contains($sku)) { $group.Add($sku) } }
        elseif (-not $direct.Contains($sku)) { $direct.Add($sku) }
    }
    return @{ Direct = $direct.ToArray(); Group = $group.ToArray() }
}

# One assignedLicenses entry as its SKU id and the ids of the service plans
# switched off in it; DisabledPlansReturned False when Graph omitted the property.
function ConvertTo-TPAssignedLicensePlan {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $License)
    $off = Get-TPObjectField -Item $License -Key 'disabledPlans' -Default $null
    $returned = if ($License -is [System.Collections.IDictionary]) { $License.Contains('disabledPlans') } else { $null -ne $License.PSObject.Properties['disabledPlans'] }
    $ids = [string[]]@(@($off) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    return [ordered]@{ SkuId = [string](Get-TPObjectField -Item $License -Key 'skuId' -Default ''); DisabledPlansReturned = [bool]$returned; DisabledPlanIds = $ids }
}

function Invoke-TPCollectAADUsers {
    [CmdletBinding()] param()

    $result = @{
        CollectorId = 'AAD-Users'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success = $false
        Data    = @{
            Users             = @()
            TotalCount        = 0
            SectionStatus     = @{
                # The member list: 'Truncated' when the page cap was reached,
                # so a consumer that needs every account (PPL-4.9) can tell.
                Users           = 'NotRun'
                MFARegistration = 'NotRun'
            }
            MFARegistration   = @{
                TotalUsersWithMFA    = 0
                TotalUsersWithoutMFA = 0
                RegistrationDetails  = @()
            }
        }
    }

    try {
        # Collect users — paged, select only needed fields
        $allUsers  = [System.Collections.Generic.List[object]]::new()
        $nextLink  = 'https://graph.microsoft.com/v1.0/users?$select=id,displayName,userPrincipalName,accountEnabled,department,userType,onPremisesSyncEnabled,assignedLicenses,licenseAssignmentStates,lastPasswordChangeDateTime,createdDateTime&$top=500&$filter=userType eq ''Member'''

        $pageCount = 0
        # v4.6.4 EMERGENCY FIX (High #4): raised from 20 → 200 to match the
        # other AAD collectors (AAD-Roles, AAD-IdentityGovernance). The old
        # cap of 10,000 users silently truncated mid-size enterprise tenants
        # and produced inconsistent counts vs. other AAD passes. At $top=500
        # × 200 pages = 100k user ceiling, which still bounds memory but
        # covers any realistic single tenant.
        $maxPages  = 200

        while ($nextLink -and $pageCount -lt $maxPages) {
            $pageResp = Invoke-TPGraphRequest -Method GET -Uri $nextLink -ErrorAction Stop
            foreach ($u in @($pageResp.value ?? @())) {
                $allUsers.Add(@{
                    Id                       = [string]$u.id
                    DisplayName              = [string]$u.displayName
                    UserPrincipalName        = [string]$u.userPrincipalName
                    # Tri-state: not returned is unknown, never "disabled"
                    # (a $false here dropped the account from EXO-2.6 and the
                    # lifecycle views). Read through Get-TPObjectField: a dot
                    # read of an omitted property throws under StrictMode.
                    AccountEnabled           = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $u -Key 'accountEnabled' -Default $null)
                    # The AI readiness review's rollout groups by department
                    # (SECURITY.md, documented exception). Not returned or
                    # blank is unknown ($null), never an empty value.
                    Department               = $(if ([string]::IsNullOrWhiteSpace([string](Get-TPObjectField -Item $u -Key 'department' -Default $null))) { $null } else { ([string](Get-TPObjectField -Item $u -Key 'department' -Default $null)).Trim() })
                    UserType                 = [string]($u.userType ?? 'Member')
                    OnPremisesSyncEnabled    = $u.onPremisesSyncEnabled  # $null = cloud-only
                    LicenseCount             = @($u.assignedLicenses ?? @()).Count
                    # The subscription ids behind the count, so a licensed
                    # capability (Audit (Premium), PVW-4.1) can be judged per
                    # user; SKU ids are not personal data.
                    AssignedSkuIds           = @(@($u.assignedLicenses ?? @()) | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'skuId' -Default '') } | Where-Object { $_ })
                    # Per license, the service plans switched off (ids only), so
                    # AAD-18.3 can tell a plan that is on from one that is off.
                    # DisabledPlansReturned False is not known, never "none off".
                    # Absent from older results files.
                    AssignedLicensePlans     = @(@($u.assignedLicenses ?? @()) | Where-Object { $null -ne $_ } | ForEach-Object { ConvertTo-TPAssignedLicensePlan -License $_ })
                    # How each license was assigned (account lifecycle view, D1):
                    # only the SKU ids by source. assignedByGroup null or absent
                    # is a direct assignment; the group id itself is not kept.
                    LicenseAssignmentSources = (ConvertTo-TPLicenseAssignmentSources -States (Get-TPObjectField -Item $u -Key 'licenseAssignmentStates' -Default @()))
                    CreatedDateTime          = [string]($u.createdDateTime ?? '')
                    LastPasswordChange       = [string]($u.lastPasswordChangeDateTime ?? '')
                })
            }
            $nextLink = $pageResp['@odata.nextLink']
            $pageCount++
        }
        $result.Data.SectionStatus.Users = if ($pageCount -ge $maxPages -and $nextLink) { 'Truncated' } else { 'Collected' }
        if ($pageCount -ge $maxPages -and $nextLink) {
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-Users' `
                    -Message "Pagination cap reached ($maxPages pages); user list may be truncated."
            }
        }

        $result.Data.Users      = $allUsers.ToArray()
        # Marks a results file whose users carry LicenseAssignmentSources; an
        # older file has neither, and the view reads that as not read.
        $result.Data.LicenseAssignmentSourcesRead = $true
        $result.Data.TotalCount = $allUsers.Count

        # MFA Registration via reports/authenticationMethods/userRegistrationDetails
        # (AuditLog.Read.All required).
        # v4.12.2 FIX (High): this used to hit
        # /v1.0/reports/credentialUserRegistrationDetails, which only ever
        # existed under /beta and was deprecated (stopped returning data on
        # June 30, 2024) — the v1.0 route is not valid, so the request 404'd
        # on every run, landed in the catch below, and RegistrationDetails
        # stayed empty on every tenant. AAD-12.1 then reported NotApplicable
        # with a misleading "requires Reports.Read.All" detail even when the
        # scope was fully consented.
        try {
            $regDetails = [System.Collections.Generic.List[object]]::new()
            $regLink = 'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?$top=500'
            $regPage = 0

            while ($regLink -and $regPage -lt $maxPages) {
                $regResp = Invoke-TPGraphRequest -Method GET -Uri $regLink -ErrorAction Stop
                foreach ($r in @($regResp.value ?? @())) {
                    # userRegistrationDetails carries no top-level "isEnabled" —
                    # that was the legacy per-user MFA enable/enforce/disable
                    # state, retired along with the old API. Every row this
                    # endpoint returns is a user in scope for registration
                    # reporting, so IsEnabled is fixed $true to preserve the
                    # shape existing evaluators (Test-TPControlInventoryMFAUsers)
                    # already read. Fields read via Get-TPObjectField since this
                    # is unverified live shape and optional keys may be omitted.
                    # The four flags are tri-state: a flag not returned stays
                    # $null (not read), never "not registered" or "not an
                    # admin", and the string 'False' reads as $false.
                    $methodsRegistered = @(Get-TPObjectField -Item $r -Key 'methodsRegistered' -Default @())
                    $regDetails.Add(@{
                        Id                    = [string](Get-TPObjectField -Item $r -Key 'id' -Default '')
                        UserPrincipalName     = [string](Get-TPObjectField -Item $r -Key 'userPrincipalName' -Default '')
                        UserDisplayName       = [string](Get-TPObjectField -Item $r -Key 'userDisplayName' -Default '')
                        IsAdmin               = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'isAdmin' -Default $null)
                        IsRegistered          = ($methodsRegistered.Count -gt 0)
                        IsEnabled             = $true
                        IsMfaRegistered       = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'isMfaRegistered' -Default $null)
                        IsMfaCapable          = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'isMfaCapable' -Default $null)
                        AuthMethodsRegistered = $methodsRegistered
                        IsPasswordlessCapable = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'isPasswordlessCapable' -Default $null)
                        # AAD-5.1 (SSPR) judges member users who are not admins:
                        # userType ('' when not returned, never assumed member) and
                        # the per-user SSPR policy and registration flags, tri-state.
                        # Only the fields a control reads are kept.
                        UserType              = [string](Get-TPObjectField -Item $r -Key 'userType' -Default '')
                        IsSsprEnabled         = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'isSsprEnabled' -Default $null)
                        IsSsprRegistered      = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'isSsprRegistered' -Default $null)
                    })
                }
                $regLink = $regResp['@odata.nextLink']
                $regPage++
            }
            # The page cap leaves the list incomplete. The section status stays
            # as the MFA controls read it; Truncated tells AAD-5.1 that "every
            # user" and "no user" cannot be concluded from this list (absent
            # from an older results file, which is read as complete).
            $regTruncated = [bool]($regPage -ge $maxPages -and $regLink)
            if ($regTruncated) {
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'AAD-MFARegistration' `
                        -Message "Pagination cap reached ($maxPages pages); MFA registration list may be truncated."
                }
            }

            # Counted only from a read flag: a row whose isMfaRegistered was not
            # returned is in neither total.
            $mfaRegistered   = @($regDetails | Where-Object { $_.IsMfaRegistered -eq $true }).Count
            $mfaUnregistered = @($regDetails | Where-Object { $_.IsMfaRegistered -eq $false }).Count

            $result.Data.MFARegistration = @{
                TotalUsersWithMFA    = $mfaRegistered
                TotalUsersWithoutMFA = $mfaUnregistered
                RegistrationDetails  = $regDetails.ToArray()
                Truncated            = $regTruncated
            }
            $result.Data.SectionStatus.MFARegistration = 'Collected'
        } catch {
            # AuditLog.Read.All may not be consented, or the tenant may lack
            # Entra ID P1/P2 — non-fatal, record exception
            $result.Data.SectionStatus.MFARegistration = 'Failed'
            # Microsoft documents that this report requires Microsoft Entra ID
            # P1 or P2 and refuses it on other tenants ("Neither tenant is B2C
            # or tenant doesn't have premium license",
            # Authentication_RequestFromNonPremiumTenantOrB2CTenant). Recorded
            # so AAD-1.2 can say re-running will not help; any other failure
            # leaves the field absent.
            $regWhy = "$($_.Exception.Message) $([string](Get-TPObjectField -Item $_.ErrorDetails -Key 'Message' -Default ''))"
            if ($regWhy -match 'RequestFromNonPremiumTenant|premium license') {
                $result.Data.MFARegistrationFailure = 'PremiumLicenseRequired'
            }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-MFARegistration' -Message $_.Exception.Message
            }
        }

        $result.Success = $true
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            # From the sections, never a literal Collected: the registration
            # report has its own try/catch, so this path runs when it failed,
            # and a user list stopped at the page cap is Truncated.
            $cov = Get-TPSectionCoverageStatus -SectionStatus $result.Data.SectionStatus -Note "$($allUsers.Count) users collected"
            Register-TPCoverage -Family 'AAD-Users' -Status $cov.Status -Note $cov.Note
        }

    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-Users' -Message $_.Exception.Message
        }
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            Register-TPCoverage -Family 'AAD-Users' -Status 'Failed' -Note $_.Exception.Message
        }
    }

    if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
        Set-TPRawData -Key 'AAD-Users' -Data $result
    }
    return $result
}