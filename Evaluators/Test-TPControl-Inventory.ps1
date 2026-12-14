#Requires -Version 7.6
#
# Test-TPControl-Inventory.ps1  (v4.5.5)
# Named/per-object inventory evaluators — these produce findings with
# AffectedObjects arrays so the HTML report can show specific named users,
# mailboxes, and apps rather than just counts.
#
# These are the "blood test" findings — they name EXACTLY who and what is at risk.
#

# Returns $true only when the named collector section was actually collected.
# Used for both EXO-Inventory and AAD-Inventory, which share this shape.
#
# Every such list defaults to @() and each query has its own
# try/catch, so the collector reports Success = $true even when an individual
# query failed (throttling and transient 403s are routine on real tenants).
# That makes an empty list ambiguous — "scanned, found nothing" or "never
# scanned" — and reading it as compliance produces a false clean bill of health
# on exactly the checks a client is paying for. Any evaluator about to conclude
# Satisfied from an EMPTY list must gate on this first.
#
# Absent SectionStatus (data captured before this map existed) is treated as
# collected so a replayed older JSON keeps its previous behavior rather than
# silently turning every inventory finding into NotApplicable.
function Test-TPInventorySectionCollected {
    [CmdletBinding()]
    param(
        [AllowNull()] $Inventory,
        [Parameter(Mandatory)] [string] $Section
    )
    $status = Get-TPNestedProperty -Object $Inventory -Path "Data.SectionStatus.$Section" -Default $null
    if ($null -eq $status) { return $true }
    return ($status -eq 'Collected')
}

# ── INV-1.1 Users Without MFA — Named List ────────────────────────────────────
function Test-TPControlInventoryMFAUsers {
    [CmdletBinding()] param()
    $cid = 'AAD-12.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $users = Get-TPRawData -Key 'AAD-Users'
    if (-not $users -or -not $users.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'User data not collected'; return
    }
    $regDetails = @(Get-TPNestedProperty -Object $users -Path 'Data.MFARegistration.RegistrationDetails' -Default @())
    if ($regDetails.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'MFA registration details not available (requires AuditLog.Read.All and Microsoft Entra ID P1 or P2)'; return
    }

    # Population = enabled MEMBER accounts, the same one AAD-1.2 uses. The
    # registration report also lists guests and disabled accounts, and the
    # collector marks every row enabled — on a live tenant that made this
    # control say "185 users have no MFA" (mostly guests, who authenticate
    # in their home tenant) while AAD-1.2 in the same report said 49.5% of
    # 103 members. Fall back to the raw report only if the user list is absent.
    # An account whose enabled state was not read is neither enabled nor
    # disabled: it is not in the population, and when it is not shown MFA
    # capable it is named as not judged (a disabled account without MFA is no gap).
    $enabledOf = { param($u) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $u -Key 'AccountEnabled' -Default $null) }
    $memberRows = @(Get-TPNestedProperty -Object $users -Path 'Data.Users' -Default @() | Where-Object {
        $null -ne $_ -and [string](Get-TPObjectField -Item $_ -Key 'UserType' -Default '') -eq 'Member'
    })
    $memberAll = @($memberRows | Where-Object { (& $enabledOf $_) -eq $true })
    # The directory-sync service account is left out here as in AAD-1.2, or the
    # two controls report different populations for the same tenant.
    $memberList = @($memberAll | Where-Object { -not (Test-TPDirectorySyncAccount $_) })
    $memberUnknown = @($memberRows | Where-Object { $null -eq (& $enabledOf $_) -and -not (Test-TPDirectorySyncAccount $_) })
    $syncNote = if ($memberAll.Count -gt $memberList.Count) { " ($($memberAll.Count - $memberList.Count) Entra Connect sync service account(s) excluded; they cannot register MFA.)" } else { '' }
    $fromUsers = ($memberList.Count -gt 0 -or $memberUnknown.Count -gt 0)
    $enabledUnknown = @()
    if ($fromUsers) {
        $byUpn = @{}
        foreach ($r in $regDetails) { $u = [string](Get-TPObjectField -Item $r -Key 'UserPrincipalName' -Default ''); if ($u) { $byUpn[$u.ToLowerInvariant()] = $r } }
        $toRow = { param($m)
            $upn = [string](Get-TPObjectField -Item $m -Key 'UserPrincipalName' -Default '')
            $rec = $byUpn[$upn.ToLowerInvariant()]
            @{ UserPrincipalName = $upn
               UserDisplayName   = [string](Get-TPObjectField -Item $m -Key 'DisplayName' -Default $upn)
               # No registration record = no registered method (as AAD-1.2
               # treats it); a record that did not return the flag is $null.
               IsMfaRegistered   = $(if ($rec) { ConvertTo-TPTriStateBool (Get-TPObjectField -Item $rec -Key 'IsMfaRegistered' -Default $null) } else { $false })
               IsMfaCapable      = if ($rec) { Get-TPObjectField -Item $rec -Key 'IsMfaCapable' -Default $null } else { $false } }
        }
        $enabled = @($memberList | ForEach-Object { & $toRow $_ })
        $enabledUnknown = @($memberUnknown | ForEach-Object { & $toRow $_ })
    } else {
        $enabled = @($regDetails | Where-Object { $_.IsEnabled -eq $true } | ForEach-Object {
            @{ UserPrincipalName = [string](Get-TPObjectField -Item $_ -Key 'UserPrincipalName' -Default '')
               UserDisplayName   = [string](Get-TPObjectField -Item $_ -Key 'UserDisplayName' -Default '')
               IsMfaRegistered   = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsMfaRegistered' -Default $null)
               IsMfaCapable      = Get-TPObjectField -Item $_ -Key 'IsMfaCapable' -Default $null }
        })
    }
    # The verdict is MFA CAPABLE, not registered (CIS Microsoft 365 Foundations
    # v7.0.0 5.2.3.4): Microsoft's registration report marks a user capable
    # when a strong method is registered AND the authentication methods policy
    # allows it, so a user registered only with a method the policy has since
    # turned off is registered and still cannot complete MFA. A results file
    # from before the collector stored isMfaCapable carries no such value; a
    # user registered there is "capability not recorded", never a pass.
    $popLabel  = if ($fromUsers) { 'enabled member accounts (guests excluded)' } else { 'enabled users' }
    $withMFA   = @($enabled    | Where-Object { $_.IsMfaCapable -eq $true })
    $noMFA     = @($enabled    | Where-Object { $_.IsMfaCapable -eq $false -or $_.IsMfaRegistered -eq $false })
    $unknown   = @($enabled    | Where-Object { $_.IsMfaRegistered -eq $true -and $null -eq $_.IsMfaCapable })
    $total     = $enabled.Count
    $pct       = if ($total -gt 0) { [Math]::Round($withMFA.Count * 100 / $total, 1) } else { 0 }
    # Not read, counted neither way: an enabled account whose registration
    # report row returned neither flag, and an account not shown MFA capable
    # whose enabled state was not read.
    $unread = [System.Collections.Generic.List[string]]::new()
    foreach ($e in @($enabled | Where-Object { $null -eq $_.IsMfaCapable -and $null -eq $_.IsMfaRegistered })) { $unread.Add("$($e.UserPrincipalName): isMfaCapable and isMfaRegistered not read") }
    foreach ($e in @($enabledUnknown | Where-Object { $_.IsMfaCapable -ne $true })) { $unread.Add("$($e.UserPrincipalName): accountEnabled not read") }
    $unreadNote = if ($unread.Count -gt 0) { " Not read: $((@($unread) | Select-Object -First 5) -join '; ')$(if ($unread.Count -gt 5) { " and $($unread.Count - 5) more" })." } else { '' }

    if ($noMFA.Count -eq 0 -and $unread.Count -gt 0) {
        $oldNote = if ($unknown.Count -gt 0) { " MFA capability was also not recorded for $($unknown.Count) user(s) who have a method registered (a results file from before the collector read isMfaCapable)." } else { '' }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -CurrentValue "$($withMFA.Count)/$total users MFA capable; $($unread.Count) account(s) not judged" `
            -Detail "Not assessed. No account that was read is short of MFA capability ($($withMFA.Count) of $total $popLabel are MFA capable), but $($unread.Count) account(s) could not be judged because a value the verdict depends on was not returned.$unreadNote$oldNote Confirm each one's registered methods and sign-in state in the Microsoft Entra admin center.$syncNote"
    } elseif ($noMFA.Count -eq 0 -and $unknown.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "MFA capability was not recorded for $($unknown.Count) of $total $popLabel (a results file from before the collector read isMfaCapable); every one of them has a method registered, but whether the authentication methods policy allows it was not read. Not assessed.$syncNote"
    } elseif ($noMFA.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Informational' -FrameworkIds $cit `
            -Detail "$($withMFA.Count) of $total $popLabel ($pct%) are MFA capable (a strong method registered and allowed by the authentication methods policy).$syncNote"
    } else {
        $objects = @($noMFA | Select-Object -First 100 | ForEach-Object {
            "$($_.UserDisplayName) ($($_.UserPrincipalName))"
        })
        $remaining = if ($noMFA.Count -gt 100) { " ($($noMFA.Count - 100) additional users in full results)" } else { '' }
        if ($unknown.Count -gt 0) { $remaining += " MFA capability was not recorded for $($unknown.Count) other user(s) who have a method registered (a results file from before the collector read isMfaCapable); they are counted neither way." }
        if ($unread.Count -gt 0) { $remaining += " A further $($unread.Count) account(s) were not judged and are counted neither way.$unreadNote" }
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($withMFA.Count) of $total $popLabel ($pct%) are MFA capable. The $($noMFA.Count) user(s) listed below are not: they have no strong method registered, or only one the authentication methods policy does not allow. That is a registration gap: it does not show whether a sign-in was attempted or succeeded, or which Conditional Access policies apply to the account, but a password alone may be enough to sign in wherever no policy requires more.$remaining$syncNote" `
            -CurrentValue "$($withMFA.Count)/$total users MFA capable ($pct%)" `
            -RequiredValue '100% of enabled member users MFA capable' `
            -Remediation $ctrl.Remediation -AffectedObjects $objects
    }
}

# ── INV-1.2 Stale Guest Accounts ─────────────────────────────────────────────
function Test-TPControlInventoryStaleGuests {
    [CmdletBinding()] param()
    $cid = 'AAD-12.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'AAD-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Inventory data not collected'; return
    }
    # Last sign-in needs Entra ID P1 or P2; without it the collector re-read the
    # guest list and recorded the licensing fact. A license is an upgrade
    # opportunity, never a collection failure and never a pass. A results file
    # from before the flag (#162) is not read as licensed: it takes neither
    # branch here, and the replay gates below (no LastSuccessfulSignIn here, no
    # StaleMembersThresholdDays in AAD-12.3) decide what it can support.
    if ((ConvertTo-TPTriStateBool (Get-TPObjectField -Item $inv.Data -Key 'SignInActivityLicensed' -Default $null)) -eq $false) {
        $n = @(Get-TPObjectField -Item $inv.Data -Key 'GuestUsers' -Default @()).Count
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not scored: last sign-in (Graph signInActivity) requires Microsoft Entra ID P1 or P2, which this tenant does not hold, so whether any of the $n guest account(s) read is stale is not known — surfaced as a licensing upgrade opportunity, not counted against the score. Review guest accounts by last sign-in in Entra ID > Users, or license Entra ID P1."
        return
    }
    # Judged as Microsoft's inactive-guest check judges it: ENABLED guests whose
    # last successful sign-in (or, with none recorded, the account's creation)
    # is more than 90 days ago. A disabled guest cannot sign in and is reported,
    # not scored. Rows from before the collector recorded the last successful
    # sign-in are not assessed: their staleness came from the last interactive
    # attempt, which a failed sign-in refreshes.
    $rows = @(Get-TPObjectField -Item $inv.Data -Key 'GuestUsers' -Default @() | Where-Object { $null -ne $_ })
    $allGuests = $rows.Count
    if ($allGuests -eq 0 -and -not (Test-TPInventorySectionCollected -Inventory $inv -Section 'GuestUsers')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Guest account enumeration did not complete (see Exceptions) — stale guest access could not be assessed.'
        return
    }
    if (@($rows | Where-Object { -not (Test-TPFieldPresent -Item $_ -Key 'LastSuccessfulSignIn') }).Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "$allGuests guest account(s) were read, but this results file predates recording each guest's last successful sign-in, and the last interactive attempt it holds is refreshed by a failed sign-in. Not assessed."
        return
    }
    $enabledOf = { param($r) Get-TPObjectField -Item $r -Key 'AccountEnabled' -Default $null }
    $enabled  = @($rows | Where-Object { (& $enabledOf $_) -eq $true })
    $disabled = @($rows | Where-Object { (& $enabledOf $_) -eq $false })
    $enUnknown = @($rows | Where-Object { $null -eq (& $enabledOf $_) })
    $staleGuests = @($enabled | Where-Object { (Get-TPObjectField -Item $_ -Key 'IsStale' -Default $null) -eq $true })
    $staleUnknown = @(@($enabled + $enUnknown) | Where-Object { $null -eq (Get-TPObjectField -Item $_ -Key 'IsStale' -Default $null) })
    $staleDisabled = @($disabled | Where-Object { (Get-TPObjectField -Item $_ -Key 'IsStale' -Default $null) -eq $true }).Count
    $disabledNote = if ($staleDisabled) { " $staleDisabled disabled guest account(s) are also inactive for 90+ days; disabled accounts cannot sign in and are not scored, but consider removing them." } else { '' }
    $unknownNote = ''
    if ($enUnknown.Count) { $unknownNote += " Whether $($enUnknown.Count) guest account(s) are enabled was not recorded." }
    if ($staleUnknown.Count) { $unknownNote += " Neither a successful sign-in nor a creation date could be read for $($staleUnknown.Count) guest account(s)." }
    if ($staleGuests.Count -gt 0) {
        $objects = @($staleGuests | Sort-Object DaysSinceSignIn -Descending | Select-Object -First 50 | ForEach-Object {
            $basis = [string](Get-TPObjectField -Item $_ -Key 'LastSignInBasis' -Default 'last successful sign-in')
            "$($_.DisplayName) ($($_.UPN)) — $($_.DaysSinceSignIn) days since $basis"
        })
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($staleGuests.Count) enabled guest account(s) with no successful sign-in in 90+ days (judged from account creation where none is recorded). These are likely ex-vendors, ex-contractors, or test accounts that retain access to SharePoint, Teams, and shared resources.$disabledNote$unknownNote" `
            -CurrentValue "$($staleGuests.Count) stale enabled guests of $allGuests total" -RequiredValue 'Every enabled guest has signed in successfully within 90 days, or is disabled or removed' `
            -Remediation $ctrl.Remediation -AffectedObjects $objects
    } elseif ($enUnknown.Count -or $staleUnknown.Count) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "No enabled guest account was found inactive for 90+ days, but$unknownNote Not assessed.$disabledNote"
    } else {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "$allGuests guest account(s) found; all $($enabled.Count) enabled guest(s) have signed in successfully within the past 90 days (or were created within it). No stale guest access detected.$disabledNote" -CurrentValue "0 stale enabled guests of $allGuests total"
    }
}

# ── INV-1.3 Stale Member Accounts (DISA Entra ID STIG V-270204) ─────────────
# Owner's decision (2026-10-26, kept 2026-12-10): ENTR-ID-000090 / V-270204,
# every ENABLED member account (licensed or not) whose last sign-in is more than
# Get-TPInactiveAccountDays days old, or that never signed in and was created
# longer ago than that; the collector also counts a last successful sign-in older
# than the limit. Each listed account states its last successful sign-in
# (Get-TPStaleMemberEvidence). Guests are AAD-12.2's.
# A results file from before the 35-day read (no StaleMembersThresholdDays) held
# only accounts idle for 90+ days: those are named, and a clean list from it is
# not assessed.
function Test-TPControlInventoryStaleMembers {
    [CmdletBinding()] param()
    $cid = 'AAD-12.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'AAD-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Inventory data not collected'; return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $inv 'StaleMembers')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'StaleMembers was not collected; not assessed.'
        return
    }
    if ((ConvertTo-TPTriStateBool (Get-TPObjectField -Item $inv.Data -Key 'SignInActivityLicensed' -Default $null)) -eq $false) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Not scored: last sign-in (Graph signInActivity) requires Microsoft Entra ID P1 or P2, which this tenant does not hold, so no member account can be judged inactive — surfaced as a licensing upgrade opportunity, not counted against the score. Review accounts by last sign-in in Entra ID > Users, or license Entra ID P1.'
        return
    }
    $rows = @(@(Get-TPNestedProperty -Object $inv -Path 'Data.StaleMembers' -Default @()) | Where-Object { $null -ne $_ })
    if ($rows.Count -eq 0 -and -not (Test-TPInventorySectionCollected -Inventory $inv -Section 'StaleMembers')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Dormant account enumeration did not complete (see Exceptions) — inactive member accounts could not be assessed.'
        return
    }
    $threshold = Get-TPObjectField -Item $inv.Data -Key 'StaleMembersThresholdDays' -Default $null
    $limit = Get-TPInactiveAccountDays
    $current = ([string]$threshold -eq [string]$limit)
    $undetermined = 0
    [void][int]::TryParse([string](Get-TPObjectField -Item $inv.Data -Key 'StaleMembersUndetermined' -Default '0'), [ref]$undetermined)
    $eaNote = ' Emergency-access (break-glass) accounts are counted like any other account: they sign in rarely by design, so one listed here is expected and is reviewed rather than disabled.'
    $rule = "enabled member accounts (licensed or not) whose last sign-in is more than $limit days old, or that never signed in and were created more than $limit days ago (DISA Microsoft Entra ID STIG V-270204); guest accounts are judged by AAD-12.2"
    if ($rows.Count -gt 0) {
        $objects = @($rows | Sort-Object { [int](Get-TPObjectField -Item $_ -Key 'DaysSinceSignIn' -Default 0) } -Descending | Select-Object -First 50 | ForEach-Object {
            $upn = [string](Get-TPObjectField -Item $_ -Key 'UPN' -Default '')
            $dn  = [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default $upn)
            $days = [int](Get-TPObjectField -Item $_ -Key 'DaysSinceSignIn' -Default 0)
            $why = if ($current) { Get-TPStaleMemberEvidence -Row $_ } elseif ($days -eq 9999) { 'Never signed in' } else { "$days days since $([string](Get-TPObjectField -Item $_ -Key 'LastSignInBasis' -Default 'last sign-in'))" }
            $lic = if ((Get-TPObjectField -Item $_ -Key 'HasLicense' -Default $null) -eq $true) { 'licensed' } else { 'unlicensed' }
            "$dn ($upn) [$lic] — $why"
        })
        $licensed = @($rows | Where-Object { (Get-TPObjectField -Item $_ -Key 'HasLicense' -Default $null) -eq $true }).Count
        $oldNote = if ($current) { '' } else { " This results file predates the $limit-day read and lists only accounts idle for 90+ days, so further accounts inactive for $($limit + 1) to 90 days may exist." }
        $undNote = if ($undetermined -gt 0) { " A further $undetermined account(s) have no sign-in and no readable creation date and were not judged." } else { '' }
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($rows.Count) enabled member account(s) are inactive ($licensed licensed): $rule. Inactive accounts are likely departed employees whose accounts were not offboarded — each is a dormant attack surface.$oldNote$undNote$eaNote" `
            -CurrentValue "$($rows.Count) inactive enabled member account(s) ($licensed licensed)" -RequiredValue "No enabled member account inactive for more than $limit days (disable it, or confirm it is still needed)" `
            -Remediation $ctrl.Remediation -AffectedObjects $objects
    } elseif (-not $current) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed: this results file predates the $limit-day inactivity read (DISA Microsoft Entra ID STIG V-270204) and recorded only accounts idle for 90+ days; none were, but accounts inactive for $($limit + 1) to 90 days were not recorded."
    } elseif ($undetermined -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "No enabled member account was found inactive for more than $limit days, but $undetermined account(s) have no sign-in and no readable creation date, so whether they are inactive is not known. Not assessed."
    } else {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "No inactive account found among $rule.$eaNote" `
            -CurrentValue "No enabled member account inactive for more than $limit days" -RequiredValue "No enabled member account inactive for more than $limit days (disable it, or confirm it is still needed)"
    }
}

# ── INV-1.4 OAuth Apps with AllPrincipals Consent ────────────────────────────
function Test-TPControlInventoryOAuthApps {
    [CmdletBinding()] param()
    $cid = 'AAD-12.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'AAD-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Inventory data not collected'; return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $inv 'OAuthGrantedApps')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'OAuthGrantedApps was not collected; not assessed.'
        return
    }
    $apps = @($inv.Data['OAuthGrantedApps'] ?? @())
    if ($apps.Count -eq 0 -and -not (Test-TPInventorySectionCollected -Inventory $inv -Section 'OAuthGrantedApps')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'OAuth consent grant enumeration did not complete (see Exceptions) — tenant-wide app consent could not be assessed.'
        return
    }
    if ($apps.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'No tenant-wide (AllPrincipals) OAuth consent grants found. Third-party app access is properly scoped to consenting individuals only.' -CurrentValue '0 tenant-wide consent grants'
    } else {
        # Scopes that only sign the user in (OpenID Connect plus reading the
        # signed-in user's own profile) are what every "Sign in with
        # Microsoft" app needs; granting them tenant-wide exposes nobody's
        # data. offline_access keeps the token refreshable and grants no data.
        $signInOnly = @('openid','profile','email','offline_access','User.Read')
        $sensitive  = @('Mail.Read','Mail.ReadBasic','Mail.ReadWrite','Mail.Send','Mail.Read.Shared','Mail.ReadWrite.Shared','Mail.Send.Shared',
                        'Files.Read','Files.ReadWrite','Files.Read.All','Files.ReadWrite.All','Sites.Read.All','Sites.ReadWrite.All','Sites.FullControl.All',
                        'User.Read.All','User.ReadWrite.All','Directory.Read.All','Directory.ReadWrite.All','Directory.AccessAsUser.All',
                        'Calendars.Read','Calendars.ReadWrite','Contacts.Read','Contacts.ReadWrite','Notes.Read.All','Notes.ReadWrite.All',
                        'Chat.Read','Chat.ReadWrite','ChannelMessage.Read.All','EWS.AccessAsUser.All','full_access_as_user',
                        'RoleManagement.ReadWrite.Directory','Application.ReadWrite.All','AppRoleAssignment.ReadWrite.All')
        $tokens = { param($a) @(([string](Get-TPObjectField -Item $a -Key 'Scope' -Default '')) -split '\s+' | Where-Object { $_ }) }
        $name   = { param($a) $n = [string](Get-TPObjectField -Item $a -Key 'AppName' -Default ''); if ($n) { $n } else { [string](Get-TPObjectField -Item $a -Key 'ClientId' -Default '?') } }
        $dataApps = @($apps | Where-Object { @(& $tokens $_ | Where-Object { $_ -notin $signInOnly }).Count -gt 0 })
        if ($dataApps.Count -eq 0) {
            Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
                -Detail "$($apps.Count) tenant-wide consent grant(s) exist, and each carries only sign-in permissions ($($signInOnly -join ', ')), which read nothing beyond the signed-in user's own basic profile: $((@($apps | ForEach-Object { & $name $_ } | Sort-Object -Unique)) -join ', ')." `
                -CurrentValue "$($apps.Count) tenant-wide grant(s), all sign-in scopes only"
            return
        }
        $highRisk = @($dataApps | Where-Object { @(& $tokens $_ | Where-Object { $_ -in $sensitive }).Count -gt 0 })
        $objects = @($dataApps | Select-Object -First 30 | ForEach-Object {
            $risky = @(& $tokens $_ | Where-Object { $_ -in $sensitive })
            $riskLabel = if ($risky.Count) { ' [HIGH RISK SCOPE]' } else { '' }
            "$(& $name $_)$riskLabel — Scopes: $((& $tokens $_) -join ' | ')"
        })
        $sev = if ($highRisk.Count -gt 0) { 'High' } else { 'Medium' }
        $signInNote = if ($apps.Count -gt $dataApps.Count) { " A further $($apps.Count - $dataApps.Count) grant(s) carry sign-in permissions only and are not counted." } else { '' }
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $sev -FrameworkIds $cit `
            -Detail "$($dataApps.Count) application(s) have been granted data permissions across ALL users in this tenant; $($highRisk.Count) include sensitive scopes (mail, files, directory, chat). Each can act on data for every user — if the app or its publisher is compromised, the impact is tenant-wide.$signInNote" `
            -CurrentValue "$($dataApps.Count) apps with tenant-wide data consent" -RequiredValue 'All tenant-wide grants reviewed and justified' `
            -Remediation $ctrl.Remediation -AffectedObjects $objects
    }
}

# ── INV-2.1 Mailboxes with External Forwarding Rules ─────────────────────────
function Test-TPControlInventoryExternalForwarding {
    [CmdletBinding()] param()
    $cid = 'EXO-6.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'EXO inventory not collected'; return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $inv 'ForwardingMailboxes')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'ForwardingMailboxes was not collected; not assessed.'
        return
    }
    $allFwd = @($inv.Data['ForwardingMailboxes'] ?? @())
    if ($allFwd.Count -eq 0 -and -not (Test-TPInventorySectionCollected -Inventory $inv -Section 'ForwardingMailboxes')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'Forwarding mailbox enumeration did not complete (see Exceptions) — external forwarding could not be assessed. Re-run before relying on this control.'
        return
    }

    # Score the EXTERNAL subset only. The collector already classified every
    # row; counting all forwarding mailboxes reported internal forwarding —
    # a delegation pattern in normal use — as external exfiltration, which is
    # a false Critical on a correctly-configured tenant.
    # Via the helper: StrictMode throws on a missing property, and result JSON
    # from a run before this collector change carries no Classification field.
    # IsExternal is compared, never used as a truth value (the string 'False'
    # is truthy). A row with neither IsExternal nor Classification recorded
    # was not classified: it is counted with the unresolved targets, never
    # read as internal (tri-state classification).
    $extOf      = { param($r) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'IsExternal' -Default $null) }
    $fwd        = @($allFwd | Where-Object { (& $extOf $_) -eq $true })
    $unresolved = @($allFwd | Where-Object {
        $cls = [string](Get-TPObjectField -Item $_ -Key 'Classification' -Default '')
        $cls -eq 'Unresolved' -or (-not $cls -and $null -eq (& $extOf $_)) })

    if ($fwd.Count -eq 0 -and $unresolved.Count -gt 0) {
        # A forwarding target we could not resolve is not evidence of internal
        # forwarding. Claiming clean here is the same mistake as reading an
        # empty list as compliance.
        $objects = @($unresolved | ForEach-Object {
            $mech = [string](Get-TPObjectField -Item $_ -Key 'ForwardingMechanism' -Default 'ForwardingSmtpAddress')
            "$($_.DisplayName) ($($_.UPN)) → $($_.ForwardingAddress) [$mech]"
        })
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -Detail "$($unresolved.Count) forwarding target(s) could not be resolved to an address (or their classification was not recorded), so they could not be classified as internal or external. Not assessed — resolve these manually before treating this control as clean." `
            -AffectedObjects $objects
        return
    }

    if ($fwd.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "No mailboxes forward to an external address. $($allFwd.Count) mailbox forwarding configuration(s) were found and all resolve to accepted domains in this tenant."
    } else {
        $mailboxCount = @($fwd | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'UPN' -Default '') } | Sort-Object -Unique).Count
        $objects = @($fwd | ForEach-Object {
            $deliver = if ($_.DeliverToMailboxAndForward) { ' [copy kept]' } else { ' [forward only — emails not in mailbox]' }
            $mech    = [string](Get-TPObjectField -Item $_ -Key 'ForwardingMechanism' -Default 'ForwardingSmtpAddress')
            "$($_.DisplayName) ($($_.UPN)) → $($_.ForwardingAddress) [$mech]$deliver"
        })
        $unresolvedNote = if ($unresolved.Count -gt 0) { " A further $($unresolved.Count) forwarding target(s) could not be resolved or classified and are not counted here." } else { '' }
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$mailboxCount mailbox(es) are configured to forward email to external addresses. This is the primary BEC data exfiltration technique — compromised accounts set forwarding rules to silently copy all incoming mail to attacker-controlled addresses. Each of these should be verified as intentional.$unresolvedNote" `
            -CurrentValue "$mailboxCount mailboxes forwarding externally" -RequiredValue 'All external forwarding rules reviewed and approved' `
            -Remediation $ctrl.Remediation -AffectedObjects $objects
    }
}

# ── INV-2.2 Shared Mailboxes with Direct Sign-In Enabled ─────────────────────
function Test-TPControlInventorySharedMailboxSignIn {
    [CmdletBinding()] param()
    $cid = 'EXO-6.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'EXO inventory not collected'; return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $inv 'AllSharedMailboxes')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'AllSharedMailboxes was not collected; not assessed.'
        return
    }
    $shared = @($inv.Data['AllSharedMailboxes'] ?? @())
    # Section status is authoritative whatever the list holds (see EXO-2.6).
    if (-not (Test-TPInventorySectionCollected -Inventory $inv -Section 'SharedMailboxes')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'Shared mailbox sign-in state was not collected (the SharedMailboxes section did not complete; see Exceptions) — not assessed.'
        return
    }
    if ($shared.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'No shared mailboxes found.'; return
    }
    # Cross-reference with AAD users to find which shared mailboxes have enabled accounts
    $users = Get-TPRawData -Key 'AAD-Users'
    # The sign-in state of a shared mailbox is only knowable by joining against
    # AAD users. Without that data the join silently yields zero matches, and
    # the branch below would report "all have interactive sign-in blocked" —
    # a definitive compliance claim about a check that never ran.
    if (-not $users -or -not $users.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -Detail "$($shared.Count) shared mailbox(es) found, but AAD user data was not collected — sign-in state could not be determined."
        return
    }
    # Join on the mailbox's UPN first — a shared mailbox's UPN routinely
    # differs from its primary SMTP address, and joining on SMTP alone missed
    # 6 of 18 sign-in-enabled mailboxes on a live tenant (EXO-2.6 in the same
    # report found all 18). A mailbox that matches no account is UNKNOWN,
    # never "blocked".
    $enabledShared = @()
    $unmatched     = @()
    $stateUnread   = @()
    $userIndex = @{}
    foreach ($u in @($users.Data['Users'])) {
        $k = [string](Get-TPObjectField -Item $u -Key 'UserPrincipalName' -Default '')
        if ($k) { $userIndex[$k.ToLowerInvariant()] = $u }
    }
    foreach ($mb in $shared) {
        $acct = $null
        foreach ($key in @((Get-TPObjectField -Item $mb -Key 'UPN' -Default ''), (Get-TPObjectField -Item $mb -Key 'PrimarySmtp' -Default ''))) {
            $k = ([string]$key).ToLowerInvariant()
            if ($k -and $userIndex.ContainsKey($k)) { $acct = $userIndex[$k]; break }
        }
        if (-not $acct) { $unmatched += $mb; continue }
        # accountEnabled not returned is unknown, never "blocked".
        $on = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $acct -Key 'AccountEnabled' -Default $null)
        if ($on -eq $true) { $enabledShared += $mb }
        elseif ($null -eq $on) { $stateUnread += $mb }
    }
    $stateUnreadNote = if ($stateUnread.Count -gt 0) { " Not read: $((@($stateUnread | Select-Object -First 5 | ForEach-Object { "$(Get-TPObjectField -Item $_ -Key 'PrimarySmtp' -Default ''): accountEnabled not read" })) -join '; ')$(if ($stateUnread.Count -gt 5) { " and $($stateUnread.Count - 5) more" })." } else { '' }
    if ($enabledShared.Count -eq 0 -and $unmatched.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "$($unmatched.Count) of $($shared.Count) shared mailbox(es) could not be matched to an Entra account, so their sign-in state is unknown; not assessed.$stateUnreadNote"
        return
    }
    if ($enabledShared.Count -eq 0 -and $stateUnread.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -CurrentValue "0 shared mailboxes with sign-in enabled; $($stateUnread.Count) not read" `
            -Detail "Not assessed. No shared mailbox read has sign-in enabled, but the sign-in state of $($stateUnread.Count) of $($shared.Count) shared mailbox(es) was not returned by Entra ID.$stateUnreadNote Confirm their Block sign-in setting in the Microsoft 365 admin center."
        return
    }
    if ($enabledShared.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "$($shared.Count) shared mailbox(es) found — all have interactive sign-in blocked. Access is via Outlook delegation only, as intended."
    } else {
        $objects = @($enabledShared | ForEach-Object { "$($_.DisplayName) ($($_.PrimarySmtp))" })
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($enabledShared.Count) of $($shared.Count) shared mailbox(es) have sign-in enabled. Shared mailboxes should have BlockCredential = true — they are accessed via delegation, not direct login. An enabled shared mailbox account can be compromised and is not subject to MFA.$stateUnreadNote" `
            -CurrentValue "$($enabledShared.Count) shared mailboxes with sign-in enabled" -RequiredValue 'All shared mailboxes: BlockCredential = $true' `
            -Remediation $ctrl.Remediation -AffectedObjects $objects
    }
}

# ── INV-2.3 Mailboxes with Audit Logging Disabled ────────────────────────────
function Test-TPControlInventoryMailboxAuditDisabled {
    [CmdletBinding()] param()
    $cid = 'EXO-6.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO inventory not collected'; return
    }
    $st = Get-TPMailboxAuditBypassState -Inventory $inv
    if ($st.Kind -eq 'Bypass') {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($st.Names.Count) account(s) have a mailbox audit bypass: nothing they do in any mailbox — their own, a shared mailbox, or one they administer — is recorded. A BEC incident involving these accounts cannot be investigated.$($st.UnreadNote)" `
            -CurrentValue "$($st.Names.Count) account(s) with AuditBypassEnabled = True" -RequiredValue 'No mailbox audit bypass associations' `
            -Remediation 'For each account: Set-MailboxAuditBypassAssociation -Identity <account> -AuditBypassEnabled $false. Bypass is only appropriate for high-volume service accounts whose actions are logged elsewhere.' -AffectedObjects $st.Names
    } elseif ($st.Kind -eq 'Clean') {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail $st.Detail
    } else {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $st.Detail
    }
}

# ── INV-2.4 Per-User SMTP AUTH Override Enabled ───────────────────────────────
function Test-TPControlInventorySMTPAuthUsers {
    [CmdletBinding()] param()
    $cid = 'EXO-6.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'EXO inventory not collected'; return
    }
    if (-not (Test-TPSectionCollected $inv 'SmtpAuthEnabledPerUser')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'SmtpAuthEnabledPerUser was not collected; not assessed.'
        return
    }
    $st = Get-TPSmtpAuthOverrideState -Inventory $inv
    if ($st.OrgDisabled -eq $false) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'SMTP AUTH is enabled for the whole organization, so every mailbox can use it whether or not it has a per-user override. Scored under EXO-1.2.'
        return
    }
    $orgNote = if ($st.OrgDisabled -eq $true) { 'The organization-level SMTP AUTH disable applies to every other mailbox.' } else { 'The organization-level SMTP AUTH setting was not read.' }
    if ($st.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "No mailbox re-enables SMTP AUTH individually. $orgNote"
    } else {
        $objects = @($st.List | ForEach-Object { "$([string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '')) ($([string](Get-TPObjectField -Item $_ -Key 'UPN' -Default '')))" })
        $capNote = if ($st.Count -gt $objects.Count) { " The first $($objects.Count) are listed." } else { '' }
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($st.Count) mailbox(es) have SMTP AUTH individually re-enabled. $orgNote These accounts can submit mail over SMTP AUTH, a password-spray target that bypasses MFA wherever basic authentication is still accepted.$capNote" `
            -CurrentValue "$($st.Count) users with SMTP AUTH enabled" -RequiredValue 'Zero per-user SMTP AUTH overrides' `
            -Remediation $ctrl.Remediation -AffectedObjects $objects
    }
}

# AAD-13.1 context: the Secure Score control profiles the tenant set to
# ThirdParty or Ignored (Data.SecureScoreStates). A sentence only when the
# profiles were read (Collected, or Truncated with the counts as lower bounds);
# '' otherwise. It never changes the verdict. It names the Graph state strings
# and says they are self-attested; it does not translate them into portal
# statuses or say whether they earn points, which Learn does not document.
function Get-TPSecureScoreStateNote {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Inventory)
    Set-StrictMode -Version Latest
    $status = [string](Get-TPNestedProperty -Object $Inventory -Path 'Data.SectionStatus.SecureScoreStates' -Default '')
    if ($status -notin @('Collected', 'Truncated')) { return '' }
    $st = Get-TPNestedProperty -Object $Inventory -Path 'Data.SecureScoreStates' -Default $null
    if ($null -eq $st) { return '' }
    $tc = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $st -Key 'ThirdPartyCount' -Default $null)
    $ic = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $st -Key 'IgnoredCount' -Default $null)
    if ($null -eq $tc -or $null -eq $ic) { return '' }
    $names = { param($key, $count)
        $t = @(@(Get-TPObjectField -Item $st -Key $key -Default @()) | Where-Object { $_ } | Select-Object -First 5 | ForEach-Object { [string]$_ })
        if ($t.Count -eq 0) { return '' }
        $more = if ($count -gt $t.Count) { ", and $($count - $t.Count) more" } else { '' }
        " ($($t -join '; ')$more)" }
    $lower = if ($status -eq 'Truncated') { 'at least ' } else { '' }
    $text = "Secure Score context: $lower$tc control profile(s) carry the tenant-set state ThirdParty$(& $names 'ThirdPartyTitles' $tc) and $lower$ic carry Ignored$(& $names 'IgnoredTitles' $ic). These are self-attested states that Microsoft cannot verify."
    if ($status -eq 'Truncated') {
        $pages = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $st -Key 'Pages' -Default $null)
        $text += " Counted from $(if ($null -ne $pages) { "$pages page$(if ($pages -ne 1) { 's' })" } else { 'the pages read' }), truncated."
    }
    return $text
}

# ── INV-3.1 Microsoft Secure Score ────────────────────────────────────────────
function Test-TPControlInventorySecureScore {
    [CmdletBinding()] param()
    $cid = 'AAD-13.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'AAD-Inventory'
    if (-not $inv -or -not $inv.Success -or -not $inv.Data['SecureScore']) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Secure Score data not collected (requires SecurityEvents.Read.All)'; return
    }
    $ss  = $inv.Data['SecureScore']
    $pct = [int](Get-TPObjectField -Item $ss -Key 'Percentage' -Default 0)
    $cur = [int](Get-TPObjectField -Item $ss -Key 'CurrentScore' -Default 0)
    $max = [int](Get-TPObjectField -Item $ss -Key 'MaxScore' -Default 0)
    # The collector writes Percentage 0 when there is no maximum, which would
    # grade an unread score "0% - Critical".
    if ($max -le 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Secure Score data not collected: Microsoft returned no maximum score, so no percentage can be computed.'; return
    }
    # Context only: appended to the Detail, never part of the verdict.
    $stateNote = Get-TPSecureScoreStateNote -Inventory $inv
    $stateNote = if ($stateNote) { " $stateNote" } else { '' }

    # Prefer Microsoft's OWN peer benchmark (averageComparativeScores) over an
    # arbitrary percentage: are you at/above the average tenant of your size?
    # AllTenants is the broadest, most stable basis; fall back to TotalSeats.
    $benchScore = $null
    $benchBasis = ''
    $comps = @(Get-TPObjectField -Item $ss -Key 'AverageComparativeScores' -Default @())
    foreach ($basis in @('AllTenants', 'TotalSeats', 'IndustryTypes')) {
        $hit = @($comps | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'Basis') -eq $basis }) | Select-Object -First 1
        if ($hit) {
            $benchScore = [double](Get-TPObjectField -Item $hit -Key 'AverageScore' -Default 0)
            $benchBasis = $basis
            break
        }
    }

    if ($null -ne $benchScore -and $max -gt 0 -and $benchScore -gt 0) {
        # Benchmark available — judge against Microsoft's peer average.
        # averageScore arrives on a 0-100 scale (a live tenant scoring 807 of
        # 1165 reported 53.99 for AllTenants). Dividing it by the tenant's
        # maxScore printed "the 5% average for all Microsoft 365 tenants".
        # A value above 100 can only be points, and is converted.
        $benchPct = if ($benchScore -le 100) { [int][math]::Round($benchScore) } else { [int](($benchScore / $max) * 100) }
        $basisLabel = switch ($benchBasis) { 'AllTenants' {'all Microsoft 365 tenants'} 'TotalSeats' {'tenants of similar size'} default {'tenants in your industry'} }
        if ($pct -ge $benchPct) {
            Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title `
                -Severity 'Informational' -FrameworkIds $cit `
                -Detail "Microsoft Secure Score $cur / $max ($pct%) is at or above the $benchPct% average for $basisLabel. Score as of $($ss.CreatedDate).$stateNote" `
                -CurrentValue "$pct% (peer average $benchPct%)"
        } else {
            Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title `
                -Severity $ctrl.Severity -FrameworkIds $cit `
                -Detail "Microsoft Secure Score $cur / $max ($pct%) is BELOW the $benchPct% average for $basisLabel. Work the ranked improvement actions in the Microsoft Secure Score portal to close the gap.$stateNote" `
                -CurrentValue "$pct% (peer average $benchPct%)" `
                -RequiredValue "At or above the peer benchmark ($benchPct%)" `
                -Remediation $ctrl.Remediation
        }
    } else {
        # No comparative benchmark returned — fall back to an absolute posture band.
        $posture = if ($pct -ge 70) { 'Strong' } elseif ($pct -ge 50) { 'Moderate' } elseif ($pct -ge 30) { 'At Risk' } else { 'Critical' }
        Add-TPFinding -ControlId $cid -State $(if ($pct -ge 70) {'Satisfied'} elseif ($pct -ge 50) {'Partial'} else {'Gap'}) `
            -Category $ctrl.Category -Title $ctrl.Title -Severity $(if ($pct -lt 30) {'High'} elseif ($pct -lt 50) {'Medium'} else {'Low'}) `
            -FrameworkIds $cit `
            -Detail "Microsoft Secure Score: $cur / $max ($pct%) — $posture. Microsoft's own assessment of your tenant configuration across identity, data, apps, and devices (peer benchmark unavailable in this run). Score as of $($ss.CreatedDate).$stateNote" `
            -CurrentValue "Score: $cur/$max ($pct%)" -RequiredValue 'Target: 70%+ (Strong posture)' -Remediation $ctrl.Remediation
    }
}

# Shared reading for EXO-6.3 / EXO-7.3. With mailbox auditing on by default,
# Exchange IGNORES a mailbox's AuditEnabled = False and Get-Mailbox reports
# True regardless (Microsoft, "Manage mailbox auditing"), so the old
# AuditEnabled -eq $false sweep could neither find a gap nor prove its
# absence. Per-user audit is switched off only by an audit bypass
# association; org-wide, by OrganizationConfig.AuditDisabled (EXO-5.1).
function Get-TPMailboxAuditBypassState {
    [CmdletBinding()] param([Parameter(Mandatory)] $Inventory)
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    $orgOff = $null
    if ($exo -and $exo.Success -and (Test-TPSectionCollected $exo 'OrganizationConfig')) {
        $orgOff = Get-TPNestedProperty -Object $exo -Path 'Data.OrganizationConfig.AuditDisabled' -Default $null
    }
    if ($orgOff -eq $true) {
        return @{ Kind = 'OrgOff'; Names = @(); Detail = 'Mailbox auditing is turned off for the whole organization (AuditDisabled = True), so no mailbox is audited and per-user settings are ignored. Scored under EXO-5.1.' }
    }
    $status = Get-TPNestedProperty -Object $Inventory -Path 'Data.SectionStatus.AuditBypassAccounts' -Default $null
    if ($status -ne 'Collected') {
        return @{ Kind = 'NotRead'; Names = @(); Detail = 'Mailbox audit bypass associations (Get-MailboxAuditBypassAssociation) were not read, so whether any account is exempt from mailbox auditing was not assessed. (A mailbox''s AuditEnabled flag is ignored while organization auditing is on and cannot answer this.)' }
    }
    $names = @(@(Get-TPObjectField -Item $Inventory.Data -Key 'AuditBypassAccounts' -Default @()) | ForEach-Object {
        $n = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
        if (-not $n) { $n = [string](Get-TPObjectField -Item $_ -Key 'Identity' -Default '') }
        $n } | Where-Object { $_ })
    # Associations whose AuditBypassEnabled was not returned (absent from older
    # results: none counted). Never read as "not exempt": named beside a bypass,
    # and with no bypass found they leave the question not assessed.
    $unreadCount = [int](Get-TPObjectField -Item $Inventory.Data -Key 'AuditBypassUnreadCount' -Default 0)
    $unreadNames = @(@(Get-TPObjectField -Item $Inventory.Data -Key 'AuditBypassUnread' -Default @()) | ForEach-Object {
        $n = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
        if (-not $n) { $n = [string](Get-TPObjectField -Item $_ -Key 'Identity' -Default '') }
        $n } | Where-Object { $_ })
    $unreadList = if ($unreadNames.Count) { " ($((@($unreadNames) | Select-Object -First 5) -join ', ')$(if ($unreadCount -gt 5) { ', ...' }))" } else { '' }
    $unreadNote = if ($unreadCount -gt 0) { " AuditBypassEnabled was not returned for $unreadCount further association(s)$unreadList; not counted." } else { '' }
    if ($names.Count -gt 0) { return @{ Kind = 'Bypass'; Names = $names; Detail = ''; UnreadNote = $unreadNote } }
    if ($unreadCount -gt 0) {
        return @{ Kind = 'NotRead'; Names = @(); UnreadNote = $unreadNote; Detail = "No account was read with a mailbox audit bypass, but AuditBypassEnabled was not returned for $unreadCount association(s)$unreadList, so whether those accounts are exempt from mailbox auditing was not assessed." }
    }
    if ($null -eq $orgOff) {
        return @{ Kind = 'OrgUnknown'; Names = @(); Detail = 'No account has a mailbox audit bypass, but whether mailbox auditing is on for the organization (Get-OrganizationConfig AuditDisabled) was not read; not assessed.' }
    }
    return @{ Kind = 'Clean'; Names = @(); Detail = 'Mailbox auditing is on for the organization and no account has an audit bypass association, so every mailbox action is recorded. (Per-mailbox AuditEnabled flags are ignored by Exchange while organization auditing is on.)' }
}

# Shared reading for EXO-6.4 / EXO-7.4: per-user SMTP AUTH overrides only
# mean something while the organization disables SMTP AUTH.
function Get-TPSmtpAuthOverrideState {
    [CmdletBinding()] param([Parameter(Mandatory)] $Inventory)
    $exo = Get-TPRawData -Key 'EXO-MailboxConfig'
    $orgDisabled = $null
    if ($exo -and $exo.Success) {
        $orgDisabled = Get-TPNestedProperty -Object $exo -Path 'Data.TransportConfig.SmtpClientAuthenticationDisabled' -Default $null
    }
    $list  = @(Get-TPObjectField -Item $Inventory.Data -Key 'SmtpAuthEnabledPerUser' -Default @())
    # The list is capped at 100 names; the count is the full total.
    $count = [int](Get-TPObjectField -Item $Inventory.Data -Key 'SmtpAuthEnabledPerUserCount' -Default $list.Count)
    return @{ OrgDisabled = $orgDisabled; List = $list; Count = $count }
}
