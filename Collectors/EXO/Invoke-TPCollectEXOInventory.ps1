#Requires -Version 7.0
#
# Invoke-TPCollectEXOInventory.ps1  (v4.5.6)
# Per-mailbox inventory for named findings the EXO/Inventory evaluators consume.
#
# READ-ONLY: Uses EXO V3 Get-* cmdlets and Graph GET for AAD cross-reference only.
#
# Returns: structured hashtable under key 'EXO-Inventory' via Set-TPRawData.
# Reads:   Get-Mailbox, Get-CASMailbox, Get-InboxRule, Get-AcceptedDomain,
#          Get-Recipient (resolves legacy-DN rule recipients),
#          plus AAD-Users raw data (set by Invoke-TPCollectAADUsers).
#
# Data populated:
#   - ForwardingMailboxes      mailboxes with ForwardingSmtpAddress OR
#                              ForwardingAddress set; one row per mechanism,
#                              each classified External/Internal/Orphaned/Unresolved
#   - InboxRulesForwarding     mailbox rules forwarding to external recipients
#                              (actual exfil vector after credential compromise)
#   - UnparseableRules         rules Exchange could not interpret — a coverage
#                              gap, never evidence of a rule that does nothing
#   - SharedMailboxSignIn      shared mailboxes whose AAD account is not blocked
#                              (sign-in attack surface — should be BlockCredential)
#   - SharedMailboxUnconfirmed shared mailboxes whose sign-in state was not read
#                              from AAD-Users (EXO-2.6 cannot pass while any remain)
#   - AllSharedMailboxes       inventory join key for evaluators
#   - AuditDisabledMailboxes   mailboxes with AuditEnabled = $false
#   - SmtpAuthEnabledPerUser   per-user SMTP AUTH override bypassing org disable
#
# NIST SP 800-53: AU-2 (audit events), AC-6 (least privilege), SI-8 (spam protection)
# MITRE ATT&CK:   T1114.003 (Email Forwarding Rule), T1098 (Account Manipulation),
#                 T1078 (Valid Accounts)
#

function Invoke-TPCollectEXOInventory {
    [CmdletBinding()] param(
        # Cap how many mailboxes we scan inbox rules on for very large tenants.
        # A real attacker only needs one compromised mailbox to set up exfil, so
        # sampling is not a substitute; we want full coverage when feasible.
        # 0 = unlimited.
        [int] $InboxRuleScanLimit = 2000
    )

    $result = @{
        CollectorId = 'EXO-Inventory'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success = $false
        Data = @{
            ForwardingMailboxes    = @()
            InboxRulesForwarding   = @()
            SharedMailboxSignIn    = @()
            AllSharedMailboxes     = @()
            AuditDisabledMailboxes = @()
            SmtpAuthEnabledPerUser = @()
            SmtpAuthEnabledPerUserCount = 0
            AuditBypassAccounts    = @()
            # Bypass associations whose AuditBypassEnabled was not returned:
            # neither exempt nor audited, so EXO-1.1 / 6.3 / 7.3 cannot pass on them.
            AuditBypassUnread      = @()
            AuditBypassUnreadCount = 0
            InboundConnectors      = @()
            OutboundConnectors     = @()
            TransportRules         = @()
            TenantAllowBlockList   = @()
            MailboxRecoverability  = $null
            # Rules Exchange returned a "contains errors" warning for. Their
            # action properties come back empty, so they are rules we could not
            # read — never rules with nothing in them.
            UnparseableRules       = @()
            Stats = @{
                MailboxesScanned         = 0
                MailboxesRuleScanFailed  = 0
                InboxRulesEvaluated      = 0
                UnparseableRuleWarnings  = 0
                AcceptedDomainsKnown     = 0
                ScanLimitReached         = $false
                HiddenRulesIncluded      = $false
            }
            # Per-section collection outcome. Every list above defaults to @(),
            # and each query below has its own try/catch so one failure does not
            # abort the rest — but that means an EMPTY list is ambiguous: it can
            # mean "scanned, found nothing" (good) or "the query failed" (unknown).
            # Success alone cannot distinguish them, so evaluators that would
            # otherwise read an empty list as compliance MUST consult this map.
            # Reporting "no external forwarding found" after a throttled
            # Get-Mailbox is a false clean bill of health on the primary BEC
            # exfiltration check.
            SectionStatus = @{
                ForwardingMailboxes    = 'NotRun'
                InboxRulesForwarding   = 'NotRun'
                SharedMailboxes        = 'NotRun'
                AuditDisabledMailboxes = 'NotRun'
                SmtpAuthEnabledPerUser = 'NotRun'
                AuditBypassAccounts    = 'NotRun'
                MailFlowConnectors     = 'NotRun'
                TransportRules         = 'NotRun'
                TenantAllowBlockList   = 'NotRun'
                MailboxRecoverability  = 'NotRun'
            }
        }
    }

    try {
        # ── Build the tenant's accepted-domain set up front ──────────────────
        # We use it to classify rule recipients as internal vs external.
        $acceptedDomains = @()
        # Set when Get-AcceptedDomain itself failed (as opposed to legitimately
        # returning no domains). $acceptedDomains staying @() gives the
        # classifier no basis for a verdict — Get-TPRecipientClass treats an
        # empty accepted-domain set as "nothing is internal" and returns
        # External for every recipient, so a throttled read here would score
        # every internal forward and delegation as BEC exfiltration. The
        # sections built from it below are marked 'Failed' rather than
        # 'Collected' so evaluators do not trust that verdict.
        $acceptedDomainsFailed = $false
        try {
            $acc = @(Get-AcceptedDomain -ErrorAction Stop)
            # Read the field before calling a method on it: a null DomainName
            # would throw here and leave $acceptedDomains empty, which classifies
            # every recipient in the tenant as External.
            $acceptedDomains = @($acc | ForEach-Object {
                [string](Get-TPObjectField -Item $_ -Key 'DomainName' -Default '')
            } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
            $result.Data.Stats.AcceptedDomainsKnown = $acceptedDomains.Count
        } catch {
            $acceptedDomainsFailed = $true
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-Inventory-AcceptedDomains' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Recipient classification: External / Internal / Orphaned / Unresolved
        # Tri-state on purpose. The old boolean collapsed "we know it is
        # internal" and "we could not tell" into the same $false, which is the
        # same class of mistake as reading an empty list as compliance.
        # Orphaned is the fourth answer: a legacy DN the directory was asked
        # about and holds no object for (by LegacyExchangeDN and by X500 proxy
        # address). Mail to it is not delivered, so it is neither an external
        # forward nor a blind spot; filing it as Unresolved left EXO-7.2
        # unassessed on every run of a tenant with one deleted mailbox in an
        # old rule.
        #
        # Exchange renders rule recipients as:
        #     "Display Name" [SMTP:user@dom.tld]     <- address appears TWICE
        #     "Display Name" [EX:/o=ExchangeLabs/...] <- legacy DN, no address
        # while ForwardingSmtpAddress is a bare  smtp:user@dom.tld.
        #
        # A naive  -split '@'  on the first form yields THREE elements, so the
        # old  if ($atSplit.Count -ne 2) { return $false }  guard rejected every
        # genuine external rule recipient and classified it internal. Mailbox
        # forwarding parsed correctly only by luck, because its shape has one
        # '@'. That is why EXO-7.2 reported clean on a tenant with external
        # forwarding rules: the list was not empty-from-failure, it was
        # empty-from-wrong-answer, so every SectionStatus guard passed.

        # Distinct-recipient cache; resolution costs an EXO round trip and the
        # same recipient recurs across mailboxes.
        $recipientClassCache = @{}

        # Read-only resolution for legacy DNs and unparseable display names.
        # Injected rather than called inline so the classifier is testable
        # without a live Exchange session — the absence of exactly that was
        # why the old parser shipped broken.
        # Get-Recipient exists in the Security & Compliance session too; an
        # unqualified call resolves there once Purview is connected, and legacy
        # DNs stop resolving (2 unresolved rules without Purview, 13 with, on a
        # live tenant). Pin it to the Exchange Online session.
        # Resolve-TPExoRecipient's contract is the classifier's: an object,
        # $null only when the directory answered "no such object", a throw
        # when it could not be asked. The throw is recorded here (the
        # classifier swallows it into 'Unresolved'), so a results file says
        # WHY a recipient went unresolved: no session, throttling, a refused
        # identifier.
        $getRecipientCmd = (Get-TPExoCommand -Name 'Get-Recipient' -Session ExchangeOnline).Command
        # Captured as command objects, like $getRecipientCmd: GetNewClosure
        # binds the resolver to its own dynamic module, where a module-private
        # function cannot be resolved by name, and a name that does not
        # resolve is swallowed by the classifier as 'Unresolved' — silently,
        # on every recipient.
        $resolveRecipientFn  = Get-Command -Name 'Resolve-TPExoRecipient' -ErrorAction Stop
        $registerExceptionFn = Get-Command -Name 'Register-TPException' -ErrorAction SilentlyContinue
        $recipientResolver = {
            param([string] $Lookup)
            try {
                & $resolveRecipientFn -Lookup $Lookup -Command $getRecipientCmd
            } catch {
                if ($registerExceptionFn) {
                    # The error id carries the shape the module used (FailureCategory, request id),
                    # which is what tells a REST-rendered error from an RPS one when a new wording appears.
                    $fqid = [string](Get-TPObjectField -Item $_ -Key 'FullyQualifiedErrorId' -Default '')
                    & $registerExceptionFn -Source 'EXO-RecipientLookup' -Message "[$Lookup] $($_.Exception.Message)$(if ($fqid) { " (error id: $fqid)" })"
                }
                throw
            }
        }.GetNewClosure()

        $classifyRecipient = {
            param([string] $Recipient)
            Get-TPRecipientClass -Recipient $Recipient -AcceptedDomains $acceptedDomains `
                -Cache $recipientClassCache -Resolver $recipientResolver
        }

        # ── Forwarding via ForwardingSmtpAddress OR ForwardingAddress ────────
        # Both properties forward mail and either one alone is a complete exfil
        # channel. Filtering on ForwardingSmtpAddress only made every mailbox
        # using ForwardingAddress invisible to the whole assessment — and
        # ForwardingAddress points at a recipient object, which a mail contact
        # satisfies, so that blind spot covers forwarding to an external
        # contact: exactly the case the control exists to catch.
        try {
            $fwd = @(Get-Mailbox -ResultSize Unlimited `
                -Filter "ForwardingSmtpAddress -ne `$null -or ForwardingAddress -ne `$null" -ErrorAction Stop)

            $fwdRows = [System.Collections.Generic.List[object]]::new()
            foreach ($mbx in $fwd) {
                # A mailbox can carry both. Emit one row per mechanism rather
                # than picking a winner — hiding either one hides a live
                # forwarding path. Evaluators count distinct mailboxes.
                $targets = @()
                $smtpTarget = [string](Get-TPObjectField -Item $mbx -Key 'ForwardingSmtpAddress' -Default '')
                $objTarget  = [string](Get-TPObjectField -Item $mbx -Key 'ForwardingAddress' -Default '')
                if (-not [string]::IsNullOrWhiteSpace($smtpTarget)) { $targets += , @('ForwardingSmtpAddress', $smtpTarget) }
                if (-not [string]::IsNullOrWhiteSpace($objTarget))  { $targets += , @('ForwardingAddress', $objTarget) }

                foreach ($t in $targets) {
                    $class = & $classifyRecipient $t[1]
                    $fwdRows.Add(@{
                        DisplayName                = [string]$mbx.DisplayName
                        UPN                        = [string]$mbx.UserPrincipalName
                        ForwardingAddress          = [string]$t[1]
                        ForwardingMechanism        = [string]$t[0]
                        Classification             = $class
                        IsExternal                 = ($class -eq 'External')
                        DeliverToMailboxAndForward = [bool]$mbx.DeliverToMailboxAndForward
                        MailboxType                = [string]$mbx.RecipientTypeDetails
                    })
                }
            }
            $result.Data.ForwardingMailboxes = @($fwdRows)
            # Every row above was classified against $acceptedDomains; if that
            # read failed, every classification is a false External and this
            # section is not evidence, whatever the mailbox query itself did.
            $result.Data.SectionStatus.ForwardingMailboxes = if ($acceptedDomainsFailed) { 'Failed' } else { 'Collected' }
        } catch {
            $result.Data.SectionStatus.ForwardingMailboxes = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-ForwardingMailboxes' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Inbox rules with ForwardTo / ForwardAsAttachmentTo / RedirectTo ──
        # This is the post-credential-compromise exfil pattern: attacker creates
        # an Outlook rule that quietly forwards or redirects mail to a domain
        # they control. ForwardingSmtpAddress alone misses this entirely.
        try {
            $boxes = if ($InboxRuleScanLimit -le 0) {
                @(Get-Mailbox -ResultSize Unlimited -ErrorAction Stop)
            } else {
                @(Get-Mailbox -ResultSize $InboxRuleScanLimit -ErrorAction Stop)
            }
            $result.Data.Stats.MailboxesScanned = $boxes.Count
            if ($InboxRuleScanLimit -gt 0 -and $boxes.Count -eq $InboxRuleScanLimit) {
                $result.Data.Stats.ScanLimitReached = $true
            }

            # -IncludeHidden surfaces rules planted through EWS or Graph rather
            # than Outlook. That is the actual attacker path, and without it the
            # sweep cannot see the rules it exists to find. Probed rather than
            # assumed: on an EXO module that lacks the parameter a hard splat
            # would throw per mailbox and fail the entire sweep.
            $supportsIncludeHidden = $false
            $gcInboxRule = Get-Command Get-InboxRule -ErrorAction SilentlyContinue
            if ($gcInboxRule -and $gcInboxRule.Parameters -and $gcInboxRule.Parameters.ContainsKey('IncludeHidden')) {
                $supportsIncludeHidden = $true
            }
            $result.Data.Stats.HiddenRulesIncluded = $supportsIncludeHidden

            $rulesFound      = [System.Collections.Generic.List[object]]::new()
            $unparseableList = [System.Collections.Generic.List[object]]::new()
            foreach ($mbx in $boxes) {
                try {
                    $ruleParams = @{
                        Mailbox         = $mbx.UserPrincipalName
                        ErrorAction     = 'Stop'
                        WarningAction   = 'SilentlyContinue'
                        WarningVariable = 'ruleWarn'
                    }
                    if ($supportsIncludeHidden) { $ruleParams['IncludeHidden'] = $true }
                    $ruleWarn = $null
                    $rules = @(Get-InboxRule @ruleParams)

                    # Exchange warns rather than throws on a rule whose actions
                    # it cannot interpret, and returns the rule with its action
                    # properties empty. Swallowing that warning turns a rule we
                    # could NOT read into a rule with no forwarding — a coverage
                    # gap reported as a pass, on the BEC persistence check.
                    foreach ($w in @($ruleWarn)) {
                        if ($null -eq $w) { continue }
                        if ($unparseableList.Count -ge 250) { break }
                        $unparseableList.Add([ordered]@{
                            Mailbox = [string]$mbx.UserPrincipalName
                            Warning = [string]$w
                        })
                    }

                    foreach ($r in $rules) {
                        $result.Data.Stats.InboxRulesEvaluated++

                        # Aggregate every recipient surface: ForwardTo,
                        # ForwardAsAttachmentTo, RedirectTo. Each is a string[]
                        # of SMTP / display-name entries.
                        $recipients = @()
                        if ($r.ForwardTo)             { $recipients += @($r.ForwardTo) }
                        if ($r.ForwardAsAttachmentTo) { $recipients += @($r.ForwardAsAttachmentTo) }
                        if ($r.RedirectTo)            { $recipients += @($r.RedirectTo) }
                        if ($recipients.Count -eq 0)  { continue }

                        $classified = @($recipients | ForEach-Object {
                            $rcptStr = [string]$_
                            @{ Recipient = $rcptStr; Class = (& $classifyRecipient $rcptStr) }
                        })
                        $externalHits = @($classified | Where-Object { $_.Class -eq 'External' } |
                            ForEach-Object { [string]$_.Recipient })
                        $unresolvedHits = @($classified | Where-Object { $_.Class -eq 'Unresolved' } |
                            ForEach-Object { [string]$_.Recipient })
                        $orphanedHits = @($classified | Where-Object { $_.Class -eq 'Orphaned' } |
                            ForEach-Object { [string]$_.Recipient })

                        # Only surface a rule when it's forwarding or when it's
                        # disabled (disabled rules can be re-enabled silently —
                        # attackers stage them ahead of activation). An orphaned
                        # target is surfaced too: a rule forwarding to a
                        # recipient the directory no longer holds is a stale
                        # rule the evaluator names, not a rule that forwards
                        # nowhere and can be dropped from the record.
                        if ($externalHits.Count -gt 0 -or $unresolvedHits.Count -gt 0 -or
                            $orphanedHits.Count -gt 0 -or -not $r.Enabled) {
                            $rulesFound.Add([ordered]@{
                                Mailbox      = [string]$mbx.UserPrincipalName
                                DisplayName  = [string]$mbx.DisplayName
                                RuleName     = [string]$r.Name
                                Enabled      = [bool]$r.Enabled
                                Priority     = $r.Priority
                                Recipients   = @($recipients | ForEach-Object { [string]$_ })
                                ExternalRecipients = $externalHits
                                UnresolvedRecipients = $unresolvedHits
                                OrphanedRecipients = $orphanedHits
                                IsExternal   = ($externalHits.Count -gt 0)
                                IsUnresolved = ($unresolvedHits.Count -gt 0)
                                IsOrphaned   = ($orphanedHits.Count -gt 0)
                                ForwardAction = @(
                                    if ($r.ForwardTo)             { 'ForwardTo' }
                                    if ($r.ForwardAsAttachmentTo) { 'ForwardAsAttachmentTo' }
                                    if ($r.RedirectTo)            { 'RedirectTo' }
                                ) -join ','
                            })
                        }
                    }
                } catch {
                    # Per-mailbox failure is non-fatal — record it and continue.
                    # But COUNT it: a sweep where most mailboxes threw is not a
                    # clean sweep, and the section status alone cannot say so.
                    $result.Data.Stats.MailboxesRuleScanFailed++
                    if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                        Register-TPException -Source 'EXO-InboxRule' `
                            -Message "[$($mbx.UserPrincipalName)] $(Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)"
                    }
                }
            }
            $result.Data.InboxRulesForwarding = @($rulesFound)
            $result.Data.UnparseableRules     = @($unparseableList)
            $result.Data.Stats.UnparseableRuleWarnings = $unparseableList.Count
            # Same basis problem as ForwardingMailboxes above: every recipient
            # here was run through the same accepted-domain classifier.
            $result.Data.SectionStatus.InboxRulesForwarding = if ($acceptedDomainsFailed) { 'Failed' } else { 'Collected' }
        } catch {
            $result.Data.SectionStatus.InboxRulesForwarding = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-InboxRulesForwarding' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Shared mailboxes — cross-reference AAD for real sign-in state ────
        # The previous proxy via LicenseReconciliationNeeded was unreliable.
        # AAD-Users raw data (set by Invoke-TPCollectAADUsers) holds the truth:
        # accountEnabled = $true on a shared mailbox account means sign-in is
        # possible. Each licensed shared mailbox with accountEnabled is an
        # attack-surface entry that should be BlockCredential / disabled.
        try {
            $shared = @(Get-Mailbox -RecipientTypeDetails SharedMailbox -ResultSize Unlimited -ErrorAction Stop)
            $result.Data.AllSharedMailboxes = @($shared | ForEach-Object {
                @{
                    DisplayName          = [string]$_.DisplayName
                    PrimarySmtp          = [string]$_.PrimarySmtpAddress
                    Guid                 = [string]$_.Guid
                    UPN                  = [string]$_.UserPrincipalName
                    ExternalEmailAddress = [string](Get-TPObjectField -Item $_ -Key 'ExternalEmailAddress' -Default '')
                }
            })

            # Pull AAD user data; if collector didn't run, fall back to the
            # weaker LicenseReconciliationNeeded heuristic.
            $aadUsers = $null
            if (Get-Command Get-TPRawData -ErrorAction SilentlyContinue) {
                $aad = Get-TPRawData -Key 'AAD-Users'
                if ($aad -and $aad.Success -and $aad.Data.Users) {
                    $aadUsers = @{}
                    foreach ($u in @($aad.Data.Users)) {
                        if ($u.UserPrincipalName) {
                            $aadUsers[[string]$u.UserPrincipalName] = $u
                        }
                    }
                }
            }

            # Every shared mailbox whose sign-in state was NOT read from Entra (no AAD-Users data,
            # or its UPN not found there). EXO-2.6 passes only when this list is empty: a mailbox
            # judged by the license heuristic alone was never established as blocked.
            $unconfirmed = [System.Collections.Generic.List[object]]::new()
            $signInRisky = foreach ($mbx in $shared) {
                $upn = [string]$mbx.UserPrincipalName
                $aadHit = if ($aadUsers) { $aadUsers[$upn] } else { $null }
                if (-not $aadHit) {
                    $unconfirmed.Add([ordered]@{ DisplayName = [string]$mbx.DisplayName; UPN = $upn
                        Reason = $(if ($aadUsers) { 'Not found in AAD-Users' } else { 'AAD-Users data unavailable' }) })
                }
                if ($aadHit) {
                    # accountEnabled comes through Graph; if missing assume $true
                    # for shared mailboxes (default state) which is the unsafe side
                    $enabled = if ($null -ne $aadHit.AccountEnabled) { [bool]$aadHit.AccountEnabled } else { $true }
                    if (-not $enabled) { continue }
                    [ordered]@{
                        DisplayName = [string]$mbx.DisplayName
                        UPN         = $upn
                        PrimarySmtp = [string]$mbx.PrimarySmtpAddress
                        SignInState = 'Enabled'
                        Source      = 'AAD-Users'
                    }
                } else {
                    # No AAD data — fall back to the per-mailbox heuristic
                    # Get-Mailbox omitted LicenseReconciliationNeeded on a live tenant and
                    # the dot-access threw under StrictMode, failing the whole section
                    # (and EXO-2.6 then read the empty sign-in list as a pass).
                    # Tri-state: a flag not returned is not read, and a string 'False'
                    # (remoting) is $false, where a [bool] cast read it as $true. The
                    # mailbox is already in $unconfirmed; only a flag read as True
                    # marks it Probable.
                    $licRecon = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $mbx -Key 'LicenseReconciliationNeeded' -Default $null)
                    $skuAsg   = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $mbx -Key 'SkuAssigned' -Default $null)
                    if ($licRecon -eq $true -or $skuAsg -eq $true) {
                        [ordered]@{
                            DisplayName = [string]$mbx.DisplayName
                            UPN         = $upn
                            PrimarySmtp = [string]$mbx.PrimarySmtpAddress
                            SignInState = 'Probable'  # weaker signal
                            Source      = 'LicenseProxy'
                        }
                    }
                }
            }
            $result.Data.SharedMailboxSignIn = @($signInRisky)
            $result.Data.SharedMailboxUnconfirmed = @($unconfirmed)
            $result.Data.SectionStatus.SharedMailboxes = 'Collected'
        } catch {
            $result.Data.SectionStatus.SharedMailboxes = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-SharedMailbox' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Audit explicitly disabled per mailbox ────────────────────────────
        try {
            $noAudit = @(Get-Mailbox -ResultSize Unlimited -Filter "AuditEnabled -eq `$false" -ErrorAction Stop)
            $result.Data.AuditDisabledMailboxes = @($noAudit | ForEach-Object {
                @{
                    DisplayName = [string]$_.DisplayName
                    UPN         = [string]$_.UserPrincipalName
                    MailboxType = [string]$_.RecipientTypeDetails
                }
            })
            $result.Data.SectionStatus.AuditDisabledMailboxes = 'Collected'
        } catch {
            $result.Data.SectionStatus.AuditDisabledMailboxes = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-AuditDisabled' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Mailbox audit bypass (EXO-6.3, EXO-7.3) ──────────────────────────
        # With mailbox auditing on by default, Exchange IGNORES a mailbox's
        # AuditEnabled = False (Microsoft: "Manage mailbox auditing"). The only
        # per-user way to stop mailbox actions being logged is an audit
        # bypass association, which silences everything the account does in
        # any mailbox. That is what these controls must read.
        try {
            # AuditBypassEnabled is tri-state: an association whose flag was not
            # returned is unknown, never "not exempt". Those are counted and
            # named (first 25) so the evaluators do not read them as audited.
            $assoc  = @(Get-MailboxAuditBypassAssociation -ResultSize Unlimited -ErrorAction Stop)
            $bypassFlag = { param($a) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $a -Key 'AuditBypassEnabled' -Default $null) }
            $bypass = @($assoc | Where-Object { (& $bypassFlag $_) -eq $true })
            $bypassUnread = @($assoc | Where-Object { $null -eq (& $bypassFlag $_) })
            $result.Data.AuditBypassAccounts = @($bypass | ForEach-Object {
                @{
                    Name     = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    Identity = [string](Get-TPObjectField -Item $_ -Key 'Identity' -Default '')
                }
            })
            $result.Data.AuditBypassUnreadCount = $bypassUnread.Count
            $result.Data.AuditBypassUnread = @($bypassUnread | Select-Object -First 25 | ForEach-Object {
                @{
                    Name     = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    Identity = [string](Get-TPObjectField -Item $_ -Key 'Identity' -Default '')
                }
            })
            $result.Data.SectionStatus.AuditBypassAccounts = 'Collected'
        } catch {
            $result.Data.SectionStatus.AuditBypassAccounts = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-AuditBypass' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Per-user SMTP AUTH overrides (bypass org-level disable) ──────────
        try {
            $smtpEnabled = @(Get-CASMailbox -ResultSize Unlimited -ErrorAction Stop |
                Where-Object { (Get-TPObjectField -Item $_ -Key 'SmtpClientAuthenticationDisabled' -Default $null) -eq $false })
            # The named list is capped; the count is not. Reporting the capped
            # list's length said "100 users" on a tenant with 250.
            $result.Data.SmtpAuthEnabledPerUserCount = $smtpEnabled.Count
            $result.Data.SmtpAuthEnabledPerUser = @($smtpEnabled | Select-Object -First 100 | ForEach-Object {
                $id = [string](Get-TPObjectField -Item $_ -Key 'PrimarySmtpAddress' -Default '')
                if (-not $id) { $id = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '') }
                @{
                    DisplayName = [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '')
                    UPN         = $id
                }
            })
            $result.Data.SectionStatus.SmtpAuthEnabledPerUser = 'Collected'
        } catch {
            $result.Data.SectionStatus.SmtpAuthEnabledPerUser = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-SMTPAuthPerUser' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Mailbox recoverability (EXO-9.1, EXO-9.2) ────────────────────────
        # What survives a deletion. Two independent windows:
        #
        #   A hold — litigation hold, an In-Place hold, or a retention policy —
        #   preserves content past a user hard-delete and past the mailbox
        #   itself being removed. Without one, a departing employee's mailbox is
        #   gone 30 days after the account is deleted, and a hard-deleted item
        #   is gone as soon as the recoverable-items window closes.
        #
        #   RetainDeletedItemsFor is that window. It defaults to 14 days and
        #   caps at 30. Fourteen days is a fortnight to notice that mail is
        #   missing, which is routinely not long enough — ransomware and BEC are
        #   frequently discovered later than that.
        #
        # Counts and a capped named list, not a full dump: this is inventory,
        # not a mailbox export, and the JSON already carries UPNs elsewhere.
        try {
            $mbx = @(Get-Mailbox -ResultSize Unlimited -ErrorAction Stop |
                     Where-Object { $_.RecipientTypeDetails -notin @('DiscoveryMailbox') })
            # Organization-wide Purview retention policies are stamped on the
            # ORGANIZATION's InPlaceHolds ("mbx<guid>:<n>"), not on each
            # mailbox; a mailbox excluded from one carries "-mbx<guid>". The
            # mailbox's RetentionPolicy is the MRM policy ("Default MRM
            # Policy" on every mailbox) — it moves and deletes mail and holds
            # nothing, so counting it made every mailbox look held.
            $orgHolds = @()
            $orgHoldsRead = $false
            try {
                $orgCfg = Get-OrganizationConfig -ErrorAction Stop
                $orgHolds = @(@(Get-TPObjectField -Item $orgCfg -Key 'InPlaceHolds' -Default @()) |
                    ForEach-Object { ([string]$_ -split ':')[0] } | Where-Object { $_ -and -not $_.StartsWith('-') })
                $orgHoldsRead = $true
            } catch {
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'EXO-OrgHolds' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
                }
            }
            $noHold = @()
            # Mailboxes with no hold found but LitigationHoldEnabled not read:
            # their hold state is unknown, so they are counted apart from
            # WithoutHold rather than as unprotected.
            $holdUnread = @()
            $shortWindow = @()
            $windowDays = @()
            foreach ($m in $mbx) {
                $lit   = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $m -Key 'LitigationHoldEnabled' -Default $null)
                $inPl  = @(@(Get-TPObjectField -Item $m -Key 'InPlaceHolds' -Default @()) | ForEach-Object { [string]$_ } | Where-Object { $_ })
                $excluded = @($inPl | Where-Object { $_.StartsWith('-') } | ForEach-Object { ($_.Substring(1) -split ':')[0] })
                $ownHold  = @($inPl | Where-Object { -not $_.StartsWith('-') }).Count -gt 0
                $orgHold  = @($orgHolds | Where-Object { $_ -notin $excluded }).Count -gt 0
                $held  = $lit -eq $true -or $ownHold -or $orgHold
                $upn   = [string](Get-TPObjectField -Item $m -Key 'UserPrincipalName')
                if (-not $held -and $null -eq $lit) { $holdUnread += @{ UPN = $upn; DisplayName = [string](Get-TPObjectField -Item $m -Key 'DisplayName') } }
                elseif (-not $held) { $noHold += @{ UPN = $upn; DisplayName = [string](Get-TPObjectField -Item $m -Key 'DisplayName') } }

                # RetainDeletedItemsFor arrives as a timespan-ish object whose
                # shape varies by EXO module version; read it as a string and
                # take the day component rather than trusting a .Days property.
                $raw = [string](Get-TPObjectField -Item $m -Key 'RetainDeletedItemsFor')
                $days = $null
                if ($raw -match '^(\d+)\.') { $days = [int]$Matches[1] }
                elseif ($raw -match '^(\d+):') { $days = 0 }
                if ($null -ne $days) {
                    $windowDays += $days
                    if ($days -lt 30) { $shortWindow += @{ UPN = $upn; Days = $days } }
                }
            }
            $result.Data.MailboxRecoverability = @{
                TotalMailboxes      = $mbx.Count
                OrgHoldsRead        = $orgHoldsRead
                WithHold            = ($mbx.Count - $noHold.Count - $holdUnread.Count)
                WithoutHold         = $noHold.Count
                WithoutHoldSample   = @($noHold | Select-Object -First 100)
                HoldUnreadCount     = $holdUnread.Count
                HoldUnreadSample    = @($holdUnread | Select-Object -First 100)
                ShortRetentionCount = $shortWindow.Count
                ShortRetentionSample= @($shortWindow | Select-Object -First 100)
                MinRetentionDays    = $(if ($windowDays.Count) { ($windowDays | Measure-Object -Minimum).Minimum } else { $null })
            }
            $result.Data.SectionStatus.MailboxRecoverability = 'Collected'
        } catch {
            $result.Data.SectionStatus.MailboxRecoverability = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-MailboxRecoverability' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Mail flow connectors (EXO-8.1) ───────────────────────────────────
        # An inbound or outbound connector is how mail is routed into or out of
        # the tenant, and a connector an attacker adds is durable persistence
        # that survives a password reset: it is not in anybody's mailbox and
        # nothing about it looks like an inbox rule.
        try {
            $inb = @()
            # A missing cmdlet (EXO not connected, or the signed-in role cannot run it -
            # Exchange RBAC hides such cmdlets) is a FAILED read, never "none exist".
            if (-not (Get-Command Get-InboundConnector -ErrorAction SilentlyContinue)) { throw (Format-TPMissingCmdletMessage -Name 'Get-InboundConnector' -Session ExchangeOnline) }
            $inb = @(Get-InboundConnector -ErrorAction Stop)
            $result.Data.InboundConnectors = @($inb | ForEach-Object {
                @{
                    Name             = [string](Get-TPObjectField -Item $_ -Key 'Name')
                    # Every flag is tri-state: a property the cmdlet did not return
                    # is unknown ($null), never "off", and a string 'False' (results
                    # JSON, remoting) is $false, where a [bool] cast reads it as $true.
                    Enabled          = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null)
                    ConnectorType    = [string](Get-TPObjectField -Item $_ -Key 'ConnectorType')
                    # @() around the WHOLE pipeline: wrapped only around its input,
                    # a one-entry list unrolls to a bare string and an empty list
                    # to $null (read as "not collected").
                    SenderDomains    = @(@(Get-TPObjectField -Item $_ -Key 'SenderDomains' -Default @()) | ForEach-Object { [string]$_ })
                    SenderIPAddresses= @(@(Get-TPObjectField -Item $_ -Key 'SenderIPAddresses' -Default @()) | ForEach-Object { [string]$_ })
                    RequireTls       = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'RequireTls' -Default $null)
                    RestrictDomainsToIPAddresses = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'RestrictDomainsToIPAddresses' -Default $null)
                    # A connector can instead be scoped to the sending server's TLS
                    # certificate (hybrid and partner connectors): the certificate
                    # subject is the sender check, so SenderDomains '*' and no IP
                    # range is not "accepts any domain from anywhere".
                    TlsSenderCertificateName     = [string](Get-TPObjectField -Item $_ -Key 'TlsSenderCertificateName' -Default '')
                    RestrictDomainsToCertificate = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'RestrictDomainsToCertificate' -Default $null)
                    WhenCreated      = [string](Get-TPObjectField -Item $_ -Key 'WhenCreated')
                }
            })

            $outb = @()
            # A missing cmdlet (EXO not connected, or the signed-in role cannot run it -
            # Exchange RBAC hides such cmdlets) is a FAILED read, never "none exist".
            if (-not (Get-Command Get-OutboundConnector -ErrorAction SilentlyContinue)) { throw (Format-TPMissingCmdletMessage -Name 'Get-OutboundConnector' -Session ExchangeOnline) }
            # Test-mode connectors are omitted unless asked for (Exchange warns
            # "at least one test mode connector which is not included"), and a
            # connector left out is a connector never reviewed.
            $outb = @(Get-OutboundConnector -IncludeTestModeConnectors $true -ErrorAction Stop)
            $result.Data.OutboundConnectors = @($outb | ForEach-Object {
                @{
                    Name          = [string](Get-TPObjectField -Item $_ -Key 'Name')
                    Enabled       = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null)
                    ConnectorType = [string](Get-TPObjectField -Item $_ -Key 'ConnectorType')
                    SmartHosts    = @(@(Get-TPObjectField -Item $_ -Key 'SmartHosts' -Default @()) | ForEach-Object { [string]$_ })
                    RecipientDomains = @(@(Get-TPObjectField -Item $_ -Key 'RecipientDomains' -Default @()) | ForEach-Object { [string]$_ })
                    TlsSettings   = [string](Get-TPObjectField -Item $_ -Key 'TlsSettings')
                    IsTransportRuleScoped = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsTransportRuleScoped' -Default $null)
                    TestMode      = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'TestMode' -Default $null)
                    WhenCreated   = [string](Get-TPObjectField -Item $_ -Key 'WhenCreated')
                }
            })
            $result.Data.SectionStatus.MailFlowConnectors = 'Collected'
        } catch {
            $result.Data.SectionStatus.MailFlowConnectors = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-MailFlowConnectors' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Transport rule CONTENTS (EXO-8.2) ────────────────────────────────
        # EXO-3.5 audits whether transport-rule CHANGES are logged. It does not
        # look at what the rules do. A transport rule that redirects or blind-
        # copies mail to an external address is org-wide exfiltration that
        # bypasses the per-mailbox forwarding controls entirely — EXO-1.3 and
        # EXO-7.1 never see it, because no mailbox is forwarding.
        try {
            $rules = @()
            # A missing cmdlet (EXO not connected, or the signed-in role cannot run it -
            # Exchange RBAC hides such cmdlets) is a FAILED read, never "none exist".
            if (-not (Get-Command Get-TransportRule -ErrorAction SilentlyContinue)) { throw (Format-TPMissingCmdletMessage -Name 'Get-TransportRule' -Session ExchangeOnline) }
            $rules = @(Get-TransportRule -ErrorAction Stop)
            $result.Data.TransportRules = @($rules | ForEach-Object {
                @{
                    Name         = [string](Get-TPObjectField -Item $_ -Key 'Name')
                    State        = [string](Get-TPObjectField -Item $_ -Key 'State')
                    Priority     = [string](Get-TPObjectField -Item $_ -Key 'Priority')
                    Mode         = [string](Get-TPObjectField -Item $_ -Key 'Mode')
                    # The three redirection verbs. Each takes a recipient list;
                    # any entry outside an accepted domain is an external hop.
                    RedirectMessageTo = @(@(Get-TPObjectField -Item $_ -Key 'RedirectMessageTo' -Default @()) | ForEach-Object { [string]$_ })
                    BlindCopyTo       = @(@(Get-TPObjectField -Item $_ -Key 'BlindCopyTo'       -Default @()) | ForEach-Object { [string]$_ })
                    CopyTo            = @(@(Get-TPObjectField -Item $_ -Key 'CopyTo'            -Default @()) | ForEach-Object { [string]$_ })
                    # A rule that routes through a named connector is the other
                    # way mail leaves without a forwarding flag anywhere.
                    RouteMessageOutboundConnector = [string](Get-TPObjectField -Item $_ -Key 'RouteMessageOutboundConnector')
                    # The other actions that hand a message (or a copy) to another
                    # recipient: Bcc-style adds, an incident report carrying the
                    # original, and moderation (the moderator receives the message).
                    AddToRecipients        = @(@(Get-TPObjectField -Item $_ -Key 'AddToRecipients'        -Default @()) | ForEach-Object { [string]$_ })
                    GenerateIncidentReport = @(@(Get-TPObjectField -Item $_ -Key 'GenerateIncidentReport' -Default @()) | ForEach-Object { [string]$_ } | Where-Object { $_ })
                    IncidentReportContent  = @(@(Get-TPObjectField -Item $_ -Key 'IncidentReportContent'  -Default @()) | ForEach-Object { [string]$_ })
                    ModerateMessageByUser  = @(@(Get-TPObjectField -Item $_ -Key 'ModerateMessageByUser'  -Default @()) | ForEach-Object { [string]$_ })
                    # SCL -1 skips spam filtering outright.
                    SetSCL       = [string](Get-TPObjectField -Item $_ -Key 'SetSCL')
                    WhenChanged  = [string](Get-TPObjectField -Item $_ -Key 'WhenChanged')
                }
            })
            $result.Data.SectionStatus.TransportRules = 'Collected'
        } catch {
            $result.Data.SectionStatus.TransportRules = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-TransportRules' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Tenant Allow/Block List (DEF-5.1) ────────────────────────────────
        # Separate surface from the anti-spam allowed-sender list EXO-5.3
        # checks. An allow entry here overrides filtering verdicts outright, and
        # entries added during an incident to "unblock" a sender routinely
        # outlive the incident.
        try {
            $tabl = @()
            # Pinned to the Exchange Online session: the Security & Compliance
            # copy fails "Value cannot be null. Parameter name: exchangeConfigUnit".
            $tablCmd = (Get-TPExoCommand -Name 'Get-TenantAllowBlockListItems' -Session ExchangeOnline).Command
            # A cmdlet missing from the session is a failed read, as in every other
            # Exchange section: skipping it left the section 'NotRun', which coverage
            # does not count, with no exception, so DEF-5.1 was not assessed and the
            # run gave no reason. The throw lands in the catch below.
            if (-not $tablCmd) { throw (Format-TPMissingCmdletMessage -Name 'Get-TenantAllowBlockListItems' -Session ExchangeOnline) }
            if ($tablCmd) {
                # Track how many of the six list-type/allow combinations actually
                # succeeded. A per-combination failure used to be logged to
                # -Verbose only and then ignored, so the section still reported
                # 'Collected' with an empty Allow list even when every read
                # failed — the exact condition DEF-5.1 scores as clean.
                $tablFailures = 0
                # -Allow / -Block are switches; -Allow:$false does not mean
                # "blocks only". IP (IPv6) entries are a list type of their own.
                foreach ($t in @('Sender', 'Url', 'FileHash', 'IP')) {
                    foreach ($mode in @('Allow', 'Block')) {
                        $allow = $mode -eq 'Allow'
                        try {
                            $modeArg = @{ $mode = $true }
                            $items = @(& $tablCmd -ListType $t @modeArg -ErrorAction Stop)
                            # Which allow entries never expire is asked of the cmdlet itself
                            # (-NoExpiration "filters the results by entries that are set to
                            # never expire"). An entry with no ExpirationDate is normally one
                            # that expires 45 days after it was last used, Microsoft's default
                            # for allows, so an empty date was never evidence of "permanent";
                            # reading it that way scored every default allow as a Gap. When the
                            # filter cannot be read the entries carry ExpiryRead = $false and
                            # DEF-5.1 does not judge them.
                            $neverValues = $null
                            if ($allow -and $items.Count -gt 0) {
                                try { $neverValues = @(@(& $tablCmd -ListType $t -Allow -NoExpiration -ErrorAction Stop) | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Value') }) }
                                catch {
                                    $neverValues = $null
                                    if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                                        Register-TPException -Source 'EXO-TenantAllowBlockList' -Message "[$t/Allow -NoExpiration] $(Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)"
                                    }
                                }
                            }
                            foreach ($i in $items) {
                                $val = [string](Get-TPObjectField -Item $i -Key 'Value')
                                $tabl += @{
                                    ListType       = $t
                                    Action         = $mode
                                    Value          = $val
                                    ExpirationDate = [string](Get-TPObjectField -Item $i -Key 'ExpirationDate')
                                    RemoveAfter    = [string](Get-TPObjectField -Item $i -Key 'RemoveAfter' -Default '')
                                    LastUsedDate   = [string](Get-TPObjectField -Item $i -Key 'LastUsedDate' -Default '')
                                    # Allow entries: $true only when the cmdlet lists the entry as never
                                    # expiring; ExpiryRead says whether that filter answered at all.
                                    ExpiryRead     = [bool]((-not $allow) -or ($null -ne $neverValues))
                                    # Tri-state: $null when the never-expiring filter did not
                                    # answer (allow) or the property was not returned (block).
                                    NoExpiration   = $(if ($allow) { if ($null -ne $neverValues) { $neverValues -contains $val } else { $null } } else { ConvertTo-TPTriStateBool (Get-TPObjectField -Item $i -Key 'NoExpiration' -Default $null) })
                                    Notes          = [string](Get-TPObjectField -Item $i -Key 'Notes')
                                }
                            }
                        } catch {
                            # One list type unavailable (license/role) must not
                            # lose the others; the section only fails if the
                            # cmdlet itself is unusable, handled by the outer catch.
                            $tablFailures++
                            Write-Verbose "TABL $t/$allow unavailable: $(Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)"
                            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                                Register-TPException -Source 'EXO-TenantAllowBlockList' -Message "[$t/$allow] $(Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)"
                            }
                        }
                    }
                }
                # Spoofed-sender entries live on their own cmdlet and an allow
                # there never expires — the most durable bypass in the list.
                $spoofCmd = (Get-TPExoCommand -Name 'Get-TenantAllowBlockListSpoofItems' -Session ExchangeOnline).Command
                if ($spoofCmd) {
                    try {
                        foreach ($i in @(& $spoofCmd -ErrorAction Stop)) {
                            $act = [string](Get-TPObjectField -Item $i -Key 'Action' -Default '')
                            $tabl += @{
                                ListType       = 'Spoof'
                                Action         = $act
                                Value          = "$([string](Get-TPObjectField -Item $i -Key 'SpoofedUser' -Default '')) via $([string](Get-TPObjectField -Item $i -Key 'SendingInfrastructure' -Default ''))"
                                ExpirationDate = ''
                                NoExpiration   = $true    # by design: Microsoft says allow entries for spoofed senders never expire
                                ExpiryRead     = $true
                                Notes          = [string](Get-TPObjectField -Item $i -Key 'SpoofType' -Default '')
                            }
                        }
                    } catch {
                        $tablFailures++
                        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                            Register-TPException -Source 'EXO-TenantAllowBlockList' -Message "[Spoof] $(Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)"
                        }
                    }
                } else {
                    $tablFailures++
                    if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                        Register-TPException -Source 'EXO-TenantAllowBlockList' -Message ('[Spoof] ' + (Format-TPMissingCmdletMessage -Name 'Get-TenantAllowBlockListSpoofItems' -Session ExchangeOnline))
                    }
                }
                $result.Data.TenantAllowBlockList = @($tabl)
                # Any failed read means the Allow list this section exists to
                # surface for DEF-5.1 cannot be trusted as complete — an unread
                # allow entry is indistinguishable from "no allow entries" once
                # the list is treated as clean.
                $result.Data.SectionStatus.TenantAllowBlockList = if ($tablFailures -eq 0) { 'Collected' } else { 'Failed' }
            }
        } catch {
            $result.Data.SectionStatus.TenantAllowBlockList = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-TenantAllowBlockList' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        $result.Success = $true
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            $note = "Scanned $($result.Data.Stats.MailboxesScanned) mailboxes / $($result.Data.Stats.InboxRulesEvaluated) inbox rules"
            # From the sections, never a literal Collected: Success is true even
            # when every section failed (each has its own try/catch).
            $cov = Get-TPSectionCoverageStatus -SectionStatus $result.Data.SectionStatus -Note $note
            Register-TPCoverage -Family 'EXO-Inventory' -Status $cov.Status -Note $cov.Note
        }
    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'EXO-Inventory' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
        }
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            Register-TPCoverage -Family 'EXO-Inventory' -Status 'Failed' -Note (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
        }
    }

    if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
        Set-TPRawData -Key 'EXO-Inventory' -Data $result
    }
    return $result
}
