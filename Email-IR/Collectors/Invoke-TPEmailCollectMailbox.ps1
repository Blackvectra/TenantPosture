#Requires -Version 7.6
#
# Invoke-TPEmailCollectMailbox.ps1  (v4.12.0)
#
# Purpose: Collect mailbox data for incident response — the compromised
#          user's sent items, inbox (for phish hunting), inbox rules,
#          mailbox forwarding settings, and recoverable items (the
#          "deleted items dumpster" where attackers hide the phish
#          they used to compromise the account).
#
#          Per-user mode (no -TargetUpn): the signed-in user's own mailbox
#          (Mail.Read + MailboxSettings.Read). Admin mode (-TargetUpn, sign-in
#          triage): another user's messages through Mail.Read.Shared, which
#          works only where Exchange grants the signed-in admin access to
#          that mailbox. Inbox rules and mailbox settings are NOT read in
#          admin mode: no delegated Graph permission reads them for another
#          user, so both sections record NotReadReason instead of calling
#          Graph. Never touches tenant policy.
#
# Sets:    IR-MailboxSentItems     — recent sent messages (window-filtered)
#          IR-MailboxInbox         — recent inbox (for phish ranking)
#          IR-MailboxRecoverable   — recoverable items (deleted phish recovery)
#          IR-MailboxRules         — inbox rules (forward/delete/hide IoCs)
#          IR-MailboxForwarding    — server-side forwarding settings
#          IR-MailboxProfile       — /me basics (UPN, display name, tenant)
#
# Graph cmdlets: Invoke-TPGraphRequest (REST), all GET-only.
#
# Privacy: Bodies are NOT collected — only headers + a stripped URL list.
#          Subjects + recipients + URLs are retained because they're the
#          IoCs the IR report needs. Operator's responsibility to handle
#          the resulting JSON under their incident-response data handling
#          policy.

function Invoke-TPEmailCollectMailbox {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 90)]
        [int] $WindowDays = 7,

        # v4.12.0 admin-scope IR triage: when supplied, read /users/<upn>/mailFolders/...
        # instead of /me/mailFolders/... so an admin holding Mail.Read.Shared and
        # Exchange access to the mailbox can deep-dive into a flagged user's
        # mailbox without that user's credentials.
        # When omitted, falls back to /me/ (delegated user-scope IR — original behavior).
        [Parameter(Mandatory = $false)]
        [ValidatePattern('^$|^[a-zA-Z0-9][a-zA-Z0-9._+-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}$')]
        [string] $TargetUpn
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $cutoff      = (Get-Date).ToUniversalTime().AddDays(-$WindowDays).ToString('o')
    # v4.12.0: pivot the URI prefix when running in admin -TargetUpn mode
    $userPrefix = if ($TargetUpn) { "users/$([uri]::EscapeDataString($TargetUpn))" } else { 'me' }
    $collectorId = 'IR-Mailbox'
    # Coverage is registered at the END from what completed (it was 'Collected'
    # before any query ran). Its own family, so a mailbox read cannot overwrite
    # the sign-in collector's status.

    # ── Profile ──────────────────────────────────────────────────────────────
    $profileBag = [ordered]@{
        CollectorId = "$collectorId-Profile"
        CollectedAt = (Get-Date -Format 'o')
        Success     = $false
        Data        = $null
    }
    try {
        $me = Invoke-TPGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/${userPrefix}?`$select=id,displayName,mail,userPrincipalName" -ErrorAction Stop
        $profileBag.Data = [ordered]@{
            Id                = $me.id
            DisplayName       = $me.displayName
            Mail              = $me.mail
            UserPrincipalName = $me.userPrincipalName
        }
        $profileBag.Success = $true
    } catch {
        Register-TPException -Source "$collectorId-Profile" -Message $_.Exception.Message
    }
    Set-TPRawData -Key 'IR-MailboxProfile' -Data $profileBag

    # ── Sent Items (the attacker's outbound activity) ────────────────────────
    $sentOut = [ordered]@{
        CollectorId = "$collectorId-SentItems"
        CollectedAt = (Get-Date -Format 'o')
        Success     = $false
        Data        = $null
    }
    try {
        $sentItems = @()
        $uri = "https://graph.microsoft.com/v1.0/$userPrefix/mailFolders/SentItems/messages?`$top=200&`$filter=sentDateTime ge $cutoff&`$select=id,subject,sentDateTime,toRecipients,ccRecipients,bccRecipients,bodyPreview,hasAttachments,internetMessageHeaders,from,sender,webLink"
        $pageCap = 5  # Hard cap to keep collection bounded
        $pages   = 0
        while ($uri -and $pages -lt $pageCap) {
            $resp = Invoke-TPGraphRequest -Method GET -Uri $uri -ErrorAction Stop
            if ($resp.value) { $sentItems += $resp.value }
            $uri = if ($resp['@odata.nextLink']) { $resp['@odata.nextLink'] } else { $null }
            $pages++
        }
        # A next link still set means the cap stopped the read before the window ended.
        $sentTruncated = [bool]$uri

        # Sanitize: extract URLs from bodyPreview (the first ~250 chars), don't
        # retain bodies. Subject and recipients stay (they're the IoCs). A URL
        # is kept for its host and path; a credential-bearing query value (a
        # SAS `sig=`, an `access_token=`) is redacted before it is stored.
        $normalized = foreach ($m in $sentItems) {
            $urls = @()
            if ($m.bodyPreview) {
                $urlMatches = [regex]::Matches([string]$m.bodyPreview, 'https?://[^\s"''<>)]+')
                foreach ($mm in $urlMatches) { $urls += ConvertTo-TPRedactedUrl $mm.Value }
            }
            $recipients = @()
            # emailAddress is an optional nested object on a recipient row —
            # a bare $r.emailAddress.address chain throws under StrictMode at
            # the first absent intermediate, which the truthy-guard here does
            # not prevent (the guard's own dot-reads can throw first).
            foreach ($r in @($m.toRecipients) + @($m.ccRecipients) + @($m.bccRecipients)) {
                $addr = [string](Get-TPNestedProperty -Object $r -Path 'emailAddress.address' -Default '')
                if ($addr) { $recipients += $addr.ToLowerInvariant() }
            }
            $sentUtc = ConvertTo-TPUtcDateTime $m.sentDateTime
            [ordered]@{
                Id              = $m.id
                Subject         = [string]$m.subject
                # ISO 8601, so the order and the reading do not depend on culture.
                SentDateTime    = $(if ($sentUtc) { $sentUtc.ToString('o', [cultureinfo]::InvariantCulture) } else { $m.sentDateTime })
                FromAddress     = Get-TPNestedProperty -Object $m -Path 'from.emailAddress.address' -Default $null
                Recipients      = $recipients
                HasAttachments  = [bool]$m.hasAttachments
                BodyURLs        = @($urls | Select-Object -Unique)
                # Body itself NOT retained.
            }
        }
        $sentDates = @($normalized | ForEach-Object { [string]$_.SentDateTime } | Where-Object { $_ } | Sort-Object)
        $sentOut.Data = [ordered]@{
            WindowDays       = $WindowDays
            Cutoff           = $cutoff
            Count            = @($normalized).Count
            PagesRead        = $pages
            PageCap          = $pageCap
            Truncated        = $sentTruncated
            EarliestObserved = $(if ($sentDates.Count -gt 0) { $sentDates[0] } else { $null })
            LatestObserved   = $(if ($sentDates.Count -gt 0) { $sentDates[-1] } else { $null })
            Messages         = @($normalized)
        }
        $sentOut.Success = $true
    } catch {
        Register-TPException -Source "$collectorId-SentItems" -Message $_.Exception.Message
    }
    Set-TPRawData -Key 'IR-MailboxSentItems' -Data $sentOut

    # ── Inbox (for phish hunting — what got the user compromised?) ───────────
    $inboxOut = [ordered]@{
        CollectorId = "$collectorId-Inbox"
        CollectedAt = (Get-Date -Format 'o')
        Success     = $false
        Data        = $null
    }
    try {
        # Wider window for inbox — the phish that compromised the account
        # may have been received days/weeks before the first attacker
        # outbound. Default 30-day cutoff.
        $inboxCutoff = (Get-Date).ToUniversalTime().AddDays(-30).ToString('o')
        $inboxItems = @()
        $uri = "https://graph.microsoft.com/v1.0/$userPrefix/mailFolders/Inbox/messages?`$top=200&`$filter=receivedDateTime ge $inboxCutoff&`$select=id,subject,receivedDateTime,from,sender,bodyPreview,internetMessageHeaders,webLink"
        $pages = 0
        while ($uri -and $pages -lt 5) {
            $resp = Invoke-TPGraphRequest -Method GET -Uri $uri -ErrorAction Stop
            if ($resp.value) { $inboxItems += $resp.value }
            $uri = if ($resp['@odata.nextLink']) { $resp['@odata.nextLink'] } else { $null }
            $pages++
        }
        $inboxTruncated = [bool]$uri
        $normalized = foreach ($m in $inboxItems) {
            $urls = @()
            $bodyPreview = [string](Get-TPObjectField -Item $m -Key 'bodyPreview' -Default '')
            if ($bodyPreview) {
                $urlMatches = [regex]::Matches($bodyPreview, 'https?://[^\s"''<>)]+')
                foreach ($mm in $urlMatches) { $urls += ConvertTo-TPRedactedUrl $mm.Value }
            }
            # from.emailAddress is an optional nested object — a bare chained
            # read throws under StrictMode at the first absent intermediate.
            $fromAddr = Get-TPNestedProperty -Object $m -Path 'from.emailAddress.address' -Default $null
            $fromName = Get-TPNestedProperty -Object $m -Path 'from.emailAddress.name' -Default $null
            [ordered]@{
                Id               = $m.id
                Subject          = [string]$m.subject
                ReceivedDateTime = $m.receivedDateTime
                FromAddress      = $fromAddr
                FromName         = $fromName
                BodyURLs         = @($urls | Select-Object -Unique)
                BodyPreviewLen   = $bodyPreview.Length
            }
        }
        $inboxDates = @($normalized | ForEach-Object { [string]$_.ReceivedDateTime } | Where-Object { $_ } | Sort-Object)
        $inboxOut.Data = [ordered]@{
            WindowDays       = 30
            Cutoff           = $inboxCutoff
            Count            = @($normalized).Count
            PagesRead        = $pages
            PageCap          = 5
            Truncated        = $inboxTruncated
            EarliestObserved = $(if ($inboxDates.Count -gt 0) { $inboxDates[0] } else { $null })
            LatestObserved   = $(if ($inboxDates.Count -gt 0) { $inboxDates[-1] } else { $null })
            Messages         = @($normalized)
        }
        $inboxOut.Success = $true
    } catch {
        Register-TPException -Source "$collectorId-Inbox" -Message $_.Exception.Message
    }
    Set-TPRawData -Key 'IR-MailboxInbox' -Data $inboxOut

    # ── Recoverable Items (the dumpster — where attacker-deleted phish lives) ─
    $recOut = [ordered]@{
        CollectorId = "$collectorId-Recoverable"
        CollectedAt = (Get-Date -Format 'o')
        Success     = $false
        Data        = $null
    }
    try {
        # The Recoverable Items "Deletions" folder is hidden under
        # RecoverableItemsRoot. Microsoft hides this from the standard
        # mailFolders listing — we navigate to it by name via the
        # well-known childFolders path.
        $recItems = @()
        $recTruncated = $false
        $recUri = "https://graph.microsoft.com/v1.0/$userPrefix/mailFolders/recoverableitemsdeletions/messages?`$top=200&`$select=id,subject,receivedDateTime,from,bodyPreview"
        try {
            $resp = Invoke-TPGraphRequest -Method GET -Uri $recUri -ErrorAction Stop
            if ($resp.value) { $recItems = $resp.value }
            $recTruncated = [bool]($resp['@odata.nextLink'])
        } catch {
            # Some tenant configurations + scopes return 404 for this path;
            # if so, skip silently — Recoverable Items not always accessible
            # via delegated Graph. Operator can still check via Outlook
            # "Recover deleted items" if scope is insufficient.
            $recOut.Data = [ordered]@{
                WindowDays         = 30
                Cutoff             = $cutoff
                Count              = 0
                Messages           = @()
                CollectionLimitation = 'Recoverable Items folder not accessible via delegated Graph in this tenant'
            }
            $recOut.Success = $true
            Set-TPRawData -Key 'IR-MailboxRecoverable' -Data $recOut
            $recItems = $null  # signal we already wrote
        }
        if ($null -ne $recItems) {
            $normalized = foreach ($m in $recItems) {
                $urls = @()
                $bodyPreview = [string](Get-TPObjectField -Item $m -Key 'bodyPreview' -Default '')
                if ($bodyPreview) {
                    $urlMatches = [regex]::Matches($bodyPreview, 'https?://[^\s"''<>)]+')
                    foreach ($mm in $urlMatches) { $urls += ConvertTo-TPRedactedUrl $mm.Value }
                }
                # from.emailAddress is an optional nested object — a bare
                # chained read throws under StrictMode at the first absent
                # intermediate.
                $fromAddr = Get-TPNestedProperty -Object $m -Path 'from.emailAddress.address' -Default $null
                [ordered]@{
                    Id               = $m.id
                    Subject          = [string]$m.subject
                    ReceivedDateTime = $m.receivedDateTime
                    FromAddress      = $fromAddr
                    BodyURLs         = @($urls | Select-Object -Unique)
                }
            }
            $recOut.Data = [ordered]@{
                Count     = @($normalized).Count
                Truncated = $recTruncated
                Scope     = 'first page (200 items) of the Recoverable Items Deletions folder'
                Messages  = @($normalized)
            }
            $recOut.Success = $true
            Set-TPRawData -Key 'IR-MailboxRecoverable' -Data $recOut
        }
    } catch {
        Register-TPException -Source "$collectorId-Recoverable" -Message $_.Exception.Message
        Set-TPRawData -Key 'IR-MailboxRecoverable' -Data $recOut
    }

    # ── Inbox Rules (persistence + cover-tracks IoCs) ────────────────────────
    # Admin mode cannot read another user's rules or settings with delegated
    # Graph (Microsoft Learn, "List rules" and "Get mailboxSettings": only
    # MailboxSettings.Read, which a delegated token holds for the signed-in
    # user). The sections say so instead of producing a 403 per user.
    $adminNotRead = if ($TargetUpn) {
        'Not read: Microsoft Graph has no delegated permission that reads another user''s inbox rules or mailbox settings. Check them in Exchange Online: Get-InboxRule -Mailbox <upn>, and Get-Mailbox <upn> | Select ForwardingSmtpAddress,ForwardingAddress,DeliverToMailboxAndForward.'
    } else { $null }

    $rulesOut = [ordered]@{
        CollectorId   = "$collectorId-Rules"
        CollectedAt   = (Get-Date -Format 'o')
        Success       = $false
        Data          = $null
        NotReadReason = $adminNotRead
    }
    if (-not $adminNotRead) { try {
        $rules = Invoke-TPGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/$userPrefix/mailFolders/Inbox/messageRules" -ErrorAction Stop
        # Bracket/helper access, not dot-access with ?? — a hashtable's dot
        # read of an absent key throws under StrictMode before ?? applies.
        $ruleValues = @(Get-TPObjectField -Item $rules -Key 'value' -Default @())
        $rulesOut.Data = [ordered]@{
            Count = $ruleValues.Count
            Rules = $ruleValues
        }
        $rulesOut.Success = $true
    } catch {
        Register-TPException -Source "$collectorId-Rules" -Message $_.Exception.Message
    } }
    Set-TPRawData -Key 'IR-MailboxRules' -Data $rulesOut

    # ── Mailbox Settings (server-side forwarding, AutoReplies) ───────────────
    $settingsOut = [ordered]@{
        CollectorId   = "$collectorId-Forwarding"
        CollectedAt   = (Get-Date -Format 'o')
        Success       = $false
        Data          = $null
        NotReadReason = $adminNotRead
    }
    if (-not $adminNotRead) { try {
        $settings = Invoke-TPGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/$userPrefix/mailboxSettings" -ErrorAction Stop
        # The automatic-replies setting carries the reply TEXTS
        # (internalReplyMessage, externalReplyMessage): an out-of-office body,
        # a signature, whatever the user typed. The results JSON retains no
        # message body, so only the state, audience and schedule are kept.
        $autoRaw = Get-TPObjectField -Item $settings -Key 'automaticRepliesSetting' -Default $null
        $autoReplies = if ($null -ne $autoRaw) {
            [ordered]@{
                status                 = Get-TPObjectField -Item $autoRaw -Key 'status' -Default $null
                externalAudience       = Get-TPObjectField -Item $autoRaw -Key 'externalAudience' -Default $null
                scheduledStartDateTime = Get-TPObjectField -Item $autoRaw -Key 'scheduledStartDateTime' -Default $null
                scheduledEndDateTime   = Get-TPObjectField -Item $autoRaw -Key 'scheduledEndDateTime' -Default $null
                # Whether a text is set is an indicator (an attacker's reply); its content is not stored.
                hasInternalReplyMessage = [bool](Get-TPObjectField -Item $autoRaw -Key 'internalReplyMessage' -Default '')
                hasExternalReplyMessage = [bool](Get-TPObjectField -Item $autoRaw -Key 'externalReplyMessage' -Default '')
            }
        } else { $null }
        $settingsOut.Data = [ordered]@{
            DelegateMeetingMessageDeliveryOptions = Get-TPObjectField -Item $settings -Key 'delegateMeetingMessageDeliveryOptions' -Default $null
            AutomaticRepliesSetting               = $autoReplies
            # Server-side forwarding lives in the Outlook setting object
            # which Graph exposes only partially via mailboxSettings; the
            # forwarding rule itself comes through messageRules. Graph omits
            # settings that are not set, so each is read through
            # Get-TPObjectField (a bare dot-read throws under StrictMode).
            Language                              = Get-TPObjectField -Item $settings -Key 'language' -Default $null
            TimeZone                              = Get-TPObjectField -Item $settings -Key 'timeZone' -Default $null
            WorkingHours                          = Get-TPObjectField -Item $settings -Key 'workingHours' -Default $null
        }
        $settingsOut.Success = $true
    } catch {
        Register-TPException -Source "$collectorId-Forwarding" -Message $_.Exception.Message
    } }
    Set-TPRawData -Key 'IR-MailboxForwarding' -Data $settingsOut

    # ── Coverage from what completed ─────────────────────────────────────────
    $mbxRequired = @($profileBag, $sentOut, $inboxOut, $rulesOut)
    $mbxFailed   = @($mbxRequired | Where-Object { -not $_.Success } | ForEach-Object { $_.CollectorId })
    $mbxPartial  = @(@($sentOut, $inboxOut, $recOut) | Where-Object { $_.Success -and $_.Data -and [bool](Get-TPObjectField -Item $_.Data -Key 'Truncated' -Default $false) } | ForEach-Object { $_.CollectorId })
    if ($mbxFailed.Count -eq $mbxRequired.Count) {
        Register-TPCoverage -Family 'Email-IR-Mailbox' -Status 'Failed' -Note "No mailbox read completed ($($mbxFailed -join ', '))."
    } elseif ($mbxFailed.Count -gt 0 -or $mbxPartial.Count -gt 0) {
        $why = if ($adminNotRead) { ' Inbox rules are not readable with delegated Graph for another user (admin deep-dive).' } else { '' }
        Register-TPCoverage -Family 'Email-IR-Mailbox' -Status 'Partial' -Note "Did not complete: $($mbxFailed -join ', '). Stopped at the page cap: $($mbxPartial -join ', ').$why"
    } else {
        Register-TPCoverage -Family 'Email-IR-Mailbox' -Status 'Collected'
    }
}
