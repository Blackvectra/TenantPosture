#Requires -Version 7.0
#
# Invoke-NRGCollectAADUsers.ps1  (v4.5.5)
# Collects users and their MFA registration state.
# READ-ONLY. Uses paged Graph requests.
#
# Required Graph scopes: User.Read.All, UserAuthenticationMethod.Read.All,
#                        Reports.Read.All
#
# NIST SP 800-53: IA-2 (MFA), AC-2 (account management)
# MITRE ATT&CK:   T1078 (Valid Accounts)
#

function Invoke-NRGCollectAADUsers {
    [CmdletBinding()] param()

    $result = @{
        Success = $false
        Data    = @{
            Users             = @()
            TotalCount        = 0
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
        $nextLink  = 'https://graph.microsoft.com/v1.0/users?$select=id,displayName,userPrincipalName,accountEnabled,userType,onPremisesSyncEnabled,assignedLicenses,lastPasswordChangeDateTime,createdDateTime&$top=500&$filter=userType eq ''Member'''

        $pageCount = 0
        $maxPages  = 20   # Cap at 10,000 users to prevent memory exhaustion (ASVS — resource limits)

        while ($nextLink -and $pageCount -lt $maxPages) {
            $pageResp = Invoke-MgGraphRequest -Method GET -Uri $nextLink -ErrorAction Stop
            foreach ($u in @($pageResp.value ?? @())) {
                $allUsers.Add(@{
                    Id                       = [string]$u.id
                    DisplayName              = [string]$u.displayName
                    UserPrincipalName        = [string]$u.userPrincipalName
                    AccountEnabled           = [bool]($u.accountEnabled ?? $false)
                    UserType                 = [string]($u.userType ?? 'Member')
                    OnPremisesSyncEnabled    = $u.onPremisesSyncEnabled  # $null = cloud-only
                    LicenseCount             = @($u.assignedLicenses ?? @()).Count
                    CreatedDateTime          = [string]($u.createdDateTime ?? '')
                    LastPasswordChange       = [string]($u.lastPasswordChangeDateTime ?? '')
                })
            }
            $nextLink = $pageResp.'@odata.nextLink'
            $pageCount++
        }

        $result.Data.Users      = $allUsers.ToArray()
        $result.Data.TotalCount = $allUsers.Count

        # MFA Registration via credentialUserRegistrationDetails (Reports.Read.All required)
        try {
            $regDetails = [System.Collections.Generic.List[object]]::new()
            $regLink = 'https://graph.microsoft.com/v1.0/reports/credentialUserRegistrationDetails?$top=500'
            $regPage = 0

            while ($regLink -and $regPage -lt $maxPages) {
                $regResp = Invoke-MgGraphRequest -Method GET -Uri $regLink -ErrorAction Stop
                foreach ($r in @($regResp.value ?? @())) {
                    $regDetails.Add(@{
                        Id                    = [string]$r.id
                        UserPrincipalName     = [string]$r.userPrincipalName
                        IsRegistered          = [bool]($r.isRegistered ?? $false)
                        IsEnabled             = [bool]($r.isEnabled ?? $false)
                        IsMfaRegistered       = [bool]($r.isMfaRegistered ?? $false)
                        IsMfaCapable          = [bool]($r.isMfaCapable ?? $false)
                        AuthMethodsRegistered = @($r.authMethods ?? @())
                        IsPasswordlessCapable = [bool]($r.isPasswordlessCapable ?? $false)
                    })
                }
                $regLink = $regResp.'@odata.nextLink'
                $regPage++
            }

            $mfaRegistered   = @($regDetails | Where-Object { $_.IsMfaRegistered }).Count
            $mfaUnregistered = @($regDetails | Where-Object { -not $_.IsMfaRegistered }).Count

            $result.Data.MFARegistration = @{
                TotalUsersWithMFA    = $mfaRegistered
                TotalUsersWithoutMFA = $mfaUnregistered
                RegistrationDetails  = $regDetails.ToArray()
            }
        } catch {
            # Reports.Read.All may not be consented — non-fatal, record exception
            if (Get-Command Register-NRGException -ErrorAction SilentlyContinue) {
                Register-NRGException -Source 'AAD-MFARegistration' -Message $_.Exception.Message
            }
        }

        $result.Success = $true
        if (Get-Command Register-NRGCoverage -ErrorAction SilentlyContinue) {
            Register-NRGCoverage -Family 'AAD-Users' -Status 'Collected' `
                -Note "$($allUsers.Count) users collected"
        }

    } catch {
        if (Get-Command Register-NRGException -ErrorAction SilentlyContinue) {
            Register-NRGException -Source 'AAD-Users' -Message $_.Exception.Message
        }
        if (Get-Command Register-NRGCoverage -ErrorAction SilentlyContinue) {
            Register-NRGCoverage -Family 'AAD-Users' -Status 'Failed' -Note $_.Exception.Message
        }
    }

    if (Get-Command Set-NRGRawData -ErrorAction SilentlyContinue) {
        Set-NRGRawData -Key 'AAD-Users' -Data $result
    }
    return $result
}


# ── AAD Inventory (merged for reliable loading) ─────────────────────────────
function Invoke-NRGCollectAADInventory {
    [CmdletBinding()] param()

    $result = @{
        Success = $false
        Data = @{
            GuestUsers          = @()
            StaleMembers        = @()
            OAuthGrantedApps    = @()
            LegacyAuthOnlyUsers = @()
            RecentRiskEvents    = @()
            SecureScore         = $null
            LastSignInSummary   = @{}
        }
    }

    $cutoff90  = (Get-Date).AddDays(-90).ToString('o')
    $cutoff30  = (Get-Date).AddDays(-30).ToString('o')

    try {
        # Guest users + last sign-in
        try {
            $guests = Invoke-MgGraphRequest -Method GET `
                -Uri "https://graph.microsoft.com/v1.0/users?`$select=id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime,signInActivity&`$filter=userType eq 'Guest'&`$top=500" `
                -ErrorAction Stop
            $result.Data.GuestUsers = @($guests.value ?? @() | ForEach-Object {
                $lastSign = [string]($_.signInActivity.lastSignInDateTime ?? '')
                $daysSince = if ($lastSign) { [int]((Get-Date) - [datetime]$lastSign).TotalDays } else { 9999 }
                @{
                    DisplayName       = [string]$_.displayName
                    UPN               = [string]$_.userPrincipalName
                    AccountEnabled    = [bool]($_.accountEnabled ?? $false)
                    CreatedDateTime   = [string]($_.createdDateTime ?? '')
                    LastSignIn        = $lastSign
                    DaysSinceSignIn   = $daysSince
                    IsStale           = $daysSince -gt 90
                }
            })
        } catch {
            if (Get-Command Register-NRGException -ErrorAction SilentlyContinue) {
                Register-NRGException -Source 'AAD-GuestInventory' -Message $_.Exception.Message
            }
        }

        # Stale member accounts (signInActivity requires AuditLog.Read.All)
        try {
            $staleResp = Invoke-MgGraphRequest -Method GET `
                -Uri "https://graph.microsoft.com/v1.0/users?`$select=id,displayName,userPrincipalName,accountEnabled,signInActivity,assignedLicenses&`$filter=userType eq 'Member' and accountEnabled eq true&`$top=500" `
                -ErrorAction Stop
            $stale = @($staleResp.value ?? @() | Where-Object {
                $lastSign = $_.signInActivity.lastSignInDateTime
                if (-not $lastSign) { return $true }  # never signed in
                ((Get-Date) - [datetime]$lastSign).TotalDays -gt 90
            } | ForEach-Object {
                $lastSign = [string]($_.signInActivity.lastSignInDateTime ?? 'Never')
                $days = if ($lastSign -ne 'Never') { [int]((Get-Date) - [datetime]$lastSign).TotalDays } else { 9999 }
                @{
                    DisplayName     = [string]$_.displayName
                    UPN             = [string]$_.userPrincipalName
                    LastSignIn      = $lastSign
                    DaysSinceSignIn = $days
                    HasLicense      = (@($_.assignedLicenses ?? @()).Count -gt 0)
                }
            })
            $result.Data.StaleMembers = $stale
        } catch {
            if (Get-Command Register-NRGException -ErrorAction SilentlyContinue) {
                Register-NRGException -Source 'AAD-StaleAccounts' -Message $_.Exception.Message
            }
        }

        # AllPrincipals OAuth grants (app-level consent visible to all users)
        try {
            $grants = Invoke-MgGraphRequest -Method GET `
                -Uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=consentType eq 'AllPrincipals'&`$top=200&`$expand=clientId" `
                -ErrorAction Stop
            if (@($grants.value ?? @()).Count -gt 0) {
                $clientIds = @($grants.value | Select-Object -ExpandProperty clientId -Unique)
                $appNames  = @{}
                foreach ($cid in ($clientIds | Select-Object -First 30)) {
                    try {
                        $sp = Invoke-MgGraphRequest -Method GET `
                            -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$cid?`$select=displayName,appId,publisherName" `
                            -ErrorAction Stop
                        $appNames[$cid] = [string]($sp.displayName ?? $cid)
                    } catch { $appNames[$cid] = $cid }
                }
                $result.Data.OAuthGrantedApps = @($grants.value ?? @() | ForEach-Object {
                    @{
                        AppName     = $appNames[$_.clientId] ?? [string]$_.clientId
                        ClientId    = [string]$_.clientId
                        Scope       = [string]$_.scope
                        ResourceId  = [string]$_.resourceId
                        ConsentType = 'AllPrincipals'
                    }
                })
            }
        } catch {
            if (Get-Command Register-NRGException -ErrorAction SilentlyContinue) {
                Register-NRGException -Source 'AAD-OAuthGrants' -Message $_.Exception.Message
            }
        }

        # Microsoft Secure Score
        try {
            $ss = Invoke-MgGraphRequest -Method GET `
                -Uri 'https://graph.microsoft.com/v1.0/security/secureScores?$top=1' `
                -ErrorAction Stop
            $latest = @($ss.value ?? @()) | Select-Object -First 1
            if ($latest) {
                $result.Data.SecureScore = @{
                    CurrentScore   = [double]($latest.currentScore ?? 0)
                    MaxScore       = [double]($latest.maxScore ?? 0)
                    Percentage     = if ($latest.maxScore -gt 0) { [int](($latest.currentScore / $latest.maxScore) * 100) } else { 0 }
                    CreatedDate    = [string]($latest.createdDateTime ?? '')
                    ActiveProfiles = @($latest.activeUserCount ?? 0)
                    ControlScores  = @($latest.controlScores ?? @() | Select-Object -First 20 | ForEach-Object {
                        @{
                            ControlName  = [string]$_.controlName
                            Score        = [double]($_.score ?? 0)
                            MaxScore     = [double]($_.controlCategory ?? 0)
                            Description  = [string]($_.description ?? '')
                        }
                    })
                }
            }
        } catch {
            if (Get-Command Register-NRGException -ErrorAction SilentlyContinue) {
                Register-NRGException -Source 'AAD-SecureScore' -Message $_.Exception.Message
            }
        }

        $result.Success = $true
        if (Get-Command Register-NRGCoverage -ErrorAction SilentlyContinue) {
            Register-NRGCoverage -Family 'AAD-Inventory' -Status 'Collected'
        }
    } catch {
        if (Get-Command Register-NRGException -ErrorAction SilentlyContinue) {
            Register-NRGException -Source 'AAD-Inventory' -Message $_.Exception.Message
        }
    }

    if (Get-Command Set-NRGRawData -ErrorAction SilentlyContinue) {
        Set-NRGRawData -Key 'AAD-Inventory' -Data $result
    }
    return $result
}