#Requires -Version 7.6
#
# Test-TPControlRecoverability.ps1
# Dependencies: Test-TPSectionCollected, Get-TPNestedProperty, Get-TPObjectField,
#               Get-TPControlById, Get-TPFrameworkCitations, Add-TPFinding
#
# Purpose: Contingency planning — what survives a deletion.
#
#          800-53 CP was the thinnest evidenceable family in the tool: two
#          controls, one of them break-glass accounts. That is the family a
#          client asks about the morning after ransomware, and the tool had
#          almost nothing to say.
#
#          The gap matters because of an assumption clients make and nobody
#          corrects: Microsoft is hosting the mail, so the mail is backed up.
#          It is not. Exchange Online keeps deleted items for a configurable
#          window that defaults to 14 days, keeps a deleted mailbox for 30 days
#          and then destroys it, and keeps a departed user's OneDrive for a
#          configurable period after which it is gone. None of that is a
#          backup, and all three windows are shorter than the time it usually
#          takes to notice something is missing.
#
# Controls: EXO-9.1 (hold or retention coverage), EXO-9.2 (deleted item
#           window), SPO-4.1 (departed-user OneDrive retention).
#
# Consumes: EXO-Inventory and SharePoint raw data. No Graph, no direct EXO calls.
#

# ── EXO-9.1 Mailboxes Protected by Hold or Retention Policy ──────────────────
function Test-TPControlEXOMailboxHoldCoverage {
    [CmdletBinding()] param()
    $cid = 'EXO-9.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'EXO inventory not collected'
        return
    }
    if (-not (Test-TPSectionCollected $inv 'MailboxRecoverability')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Mailbox recoverability was not collected; not assessed.'
        return
    }

    $rec   = Get-TPNestedProperty -Object $inv -Path 'Data.MailboxRecoverability' -Default $null
    $total = [int](Get-TPObjectField -Item $rec -Key 'TotalMailboxes' -Default 0)
    $none  = [int](Get-TPObjectField -Item $rec -Key 'WithoutHold'    -Default 0)

    # A tenant with no mailboxes is not a pass — it is a query that returned
    # nothing useful, and there is no posture to report either way.
    if ($total -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'No mailboxes were enumerated, so hold coverage could not be assessed.'
        return
    }

    # Without the organization's hold list, a mailbox with no hold of its own
    # may still be covered by an org-wide retention policy. OrgHoldsRead is
    # tri-state: a results file without it does not say the list was read, so
    # it is not assessed rather than read as complete.
    $orgHoldsRead = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $rec -Key 'OrgHoldsRead' -Default $null)
    if ($none -gt 0 -and $orgHoldsRead -ne $true) {
        $why = if ($orgHoldsRead -eq $false) { 'could not be read' } else { 'were not recorded as read (OrgHoldsRead not in the results)' }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "$none mailbox(es) carry no hold of their own, but the organization-wide retention policies (Get-OrganizationConfig InPlaceHolds) $why, so whether a tenant-wide policy covers them was not assessed."
        return
    }

    # Mailboxes with no hold found whose LitigationHoldEnabled was not read
    # (absent from older results: none). Their hold state is unknown: never
    # counted as unprotected, and never part of a pass.
    $holdUnread = [int](Get-TPObjectField -Item $rec -Key 'HoldUnreadCount' -Default 0)
    $holdUnreadNote = if ($holdUnread -gt 0) { " LitigationHoldEnabled was not read for $holdUnread further mailbox(es) with no other hold found; not counted." } else { '' }
    if ($none -eq 0 -and $holdUnread -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -CurrentValue "$holdUnread of $total mailboxes with hold state not read" `
            -Detail "Not assessed. No mailbox was found without a hold, but $holdUnread mailbox(es) carry no In-Place or organization-wide hold and their LitigationHoldEnabled was not read, so whether they are held is not established. Confirm with Get-Mailbox -ResultSize Unlimited | Format-List UserPrincipalName,LitigationHoldEnabled,InPlaceHolds." `
            -AffectedObjects @(Get-TPObjectField -Item $rec -Key 'HoldUnreadSample' -Default @())
        return
    }

    if ($none -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Informational' -FrameworkIds $cit `
            -CurrentValue "All $total mailboxes covered by a hold or retention policy" `
            -Detail "Every mailbox is covered by a litigation hold, a Purview retention policy or an eDiscovery hold (organization-wide policies applied unless the mailbox is excluded), so content survives deletion of the item, the mailbox and the account."
        return
    }

    $pct = [int][Math]::Round(100 * $none / $total)
    $sample = @(Get-TPObjectField -Item $rec -Key 'WithoutHoldSample' -Default @())

    # Partial rather than Gap when it is a minority: a tenant part-way through
    # a retention rollout is in a materially better position than one with
    # nothing, and collapsing both to Gap tells the operator nothing about
    # which they are.
    #
    # Written as two branches with LITERAL state values rather than one call
    # taking -State $state. Get-TPControlAutomationAudit proves a control can
    # discriminate by reading the literal -State arguments out of the syntax
    # tree; a variable is opaque to it and the control gets classified
    # SingleVerdict — indistinguishable from one that can only ever return one
    # answer.
    $current  = "$none of $total mailboxes ($pct%) have no hold and no retention policy"
    $required = 'Every mailbox covered by a retention policy or litigation hold'
    $detail   = "$none mailbox(es) are covered by no hold and no retention policy. If one of those accounts is deleted, Microsoft keeps the mailbox for 30 days and then destroys it permanently — there is no backup behind that. A tenant-wide Purview retention policy is the maintainable fix; per-mailbox litigation hold does not follow new starters.$holdUnreadNote"

    if ($pct -ge 50) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity $ctrl.Severity -FrameworkIds $cit `
            -CurrentValue $current -RequiredValue $required -Detail $detail `
            -Remediation $ctrl.Remediation -AffectedObjects $sample
    } else {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Medium' -FrameworkIds $cit `
            -CurrentValue $current -RequiredValue $required -Detail $detail `
            -Remediation $ctrl.Remediation -AffectedObjects $sample
    }
}

# ── EXO-9.2 Deleted Item Retention Window at Maximum ─────────────────────────
function Test-TPControlEXODeletedItemRetention {
    [CmdletBinding()] param()
    $cid = 'EXO-9.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $inv = Get-TPRawData -Key 'EXO-Inventory'
    if (-not $inv -or -not $inv.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'EXO inventory not collected'
        return
    }
    if (-not (Test-TPSectionCollected $inv 'MailboxRecoverability')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Mailbox recoverability was not collected; not assessed.'
        return
    }

    $rec   = Get-TPNestedProperty -Object $inv -Path 'Data.MailboxRecoverability' -Default $null
    $total = [int](Get-TPObjectField -Item $rec -Key 'TotalMailboxes'      -Default 0)
    $short = [int](Get-TPObjectField -Item $rec -Key 'ShortRetentionCount' -Default 0)
    $min   =      Get-TPObjectField -Item $rec -Key 'MinRetentionDays'     -Default $null

    if ($total -eq 0 -or $null -eq $min) {
        # RetainDeletedItemsFor arrives in a shape that varies by EXO module
        # version. If nothing parsed, that is an unknown, not a pass.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'The deleted-item retention window could not be read from any mailbox, so it was not assessed.'
        return
    }

    if ($short -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Informational' -FrameworkIds $cit `
            -CurrentValue "All $total mailboxes retain deleted items for 30 days" `
            -Detail 'Every mailbox retains deleted items for the full 30-day maximum, so an item deleted by a user or an attacker stays recoverable for as long as Exchange Online allows without a hold.'
        return
    }

    $sample = @(Get-TPObjectField -Item $rec -Key 'ShortRetentionSample' -Default @())
    # A hold keeps purged items in Recoverable Items for the hold's duration,
    # whatever this window says. Saying the mail is "unrecoverable" on a tenant
    # whose every mailbox is held (EXO-9.1) was false.
    $withoutHold  = [int](Get-TPObjectField -Item $rec -Key 'WithoutHold' -Default -1)
    # Known only when the organization's hold list was read (OrgHoldsRead True,
    # tri-state) and no mailbox's litigation hold went unread.
    $holdsKnown   = $withoutHold -ge 0 -and (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $rec -Key 'OrgHoldsRead' -Default $null)) -eq $true -and
                    [int](Get-TPObjectField -Item $rec -Key 'HoldUnreadCount' -Default 0) -eq 0
    $consequence = if ($holdsKnown -and $withoutHold -eq 0) {
        "Every mailbox is also under a hold (EXO-9.1), so items purged after the window are kept in Recoverable Items for the hold's duration and remain reachable through eDiscovery. What the short window costs is self-service recovery: after $min days neither the user nor a mailbox administrator can restore a deleted item without an eDiscovery search."
    } elseif ($holdsKnown) {
        "$withoutHold mailbox(es) have no hold, and on those, mail deleted (including by an attacker covering their tracks) is unrecoverable once the window closes. Business email compromise is routinely discovered later than that. 30 days is the maximum without a hold."
    } else {
        "Unless a hold covers the mailbox, mail deleted (including by an attacker covering their tracks) is unrecoverable once the window closes, and business email compromise is routinely discovered later than that. 30 days is the maximum without a hold."
    }
    Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title `
        -Severity $ctrl.Severity -FrameworkIds $cit `
        -CurrentValue "$short of $total mailboxes retain deleted items for under 30 days (lowest: $min)" `
        -RequiredValue 'RetainDeletedItemsFor = 30 on every mailbox' `
        -Detail "$short mailbox(es) keep deleted items for fewer than 30 days, the lowest being $min. $consequence" `
        -Remediation $ctrl.Remediation -AffectedObjects $sample
}

# ── SPO-4.1 Departed-User OneDrive Retention Configured ──────────────────────
function Test-TPControlSPODepartedUserRetention {
    [CmdletBinding()] param()
    $cid = 'SPO-4.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $spo = Get-TPRawData -Key 'SharePoint'
    if (-not $spo -or -not $spo.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'SharePoint data not collected'
        return
    }
    if (-not (Test-TPSectionCollected $spo 'TenantSettings')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'TenantSettings was not collected; not assessed.'
        return
    }

    $days = Get-TPNestedProperty -Object $spo -Path 'Data.TenantSettings.DeletedUserPersonalSiteRetentionPeriodInDays' -Default $null
    if ($null -eq $days) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'DeletedUserPersonalSiteRetentionPeriodInDays was not returned by the tenant, so departed-user OneDrive retention was not assessed.'
        return
    }

    $d = [int]$days
    # 30 is the Microsoft default and the value that bites: it is routinely
    # shorter than the time it takes anyone to discover that a leaver held the
    # only copy of something.
    if ($d -ge 365) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Informational' -FrameworkIds $cit `
            -CurrentValue "$d days" `
            -Detail "A departed user's OneDrive is retained for $d days, which leaves a realistic window to discover and retrieve content only that person held."
    } elseif ($d -gt 30) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity 'Low' -FrameworkIds $cit `
            -CurrentValue "$d days" -RequiredValue 'At least 365 days' `
            -Detail "A departed user's OneDrive is retained for $d days — longer than the 30-day default, but still short of a full business cycle. Content nobody realises is missing until year-end is already gone." `
            -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title `
            -Severity $ctrl.Severity -FrameworkIds $cit `
            -CurrentValue "$d days (Microsoft default is 30)" -RequiredValue 'At least 365 days' `
            -Detail "A departed user's OneDrive is destroyed after $d days. That is frequently shorter than the time it takes anyone to realise the leaver held the only copy of a document, and once the period elapses the content is unrecoverable — there is no backup behind it." `
            -Remediation $ctrl.Remediation
    }
}
