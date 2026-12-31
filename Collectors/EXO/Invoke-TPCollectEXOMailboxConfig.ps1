#Requires -Version 7.6
#
# Invoke-TPCollectEXOMailboxConfig.ps1  (v4.5.5)
# Collects Exchange Online transport, mailbox audit, SMTP AUTH, and accepted domain data,
# sharing policies (Get-SharingPolicy) and Outlook on the web mailbox policies
# (Get-OwaMailboxPolicy).
# READ-ONLY. Uses EXO V3 Get-* cmdlets only.
#
# Required session: Exchange Online (Connect-ExchangeOnline)
#
# NIST SP 800-53: AU-2 (audit), SI-8 (spam protection), SC-7 (boundary protection)
# MITRE ATT&CK:   T1114.003 (Email Forwarding Rule), T1078 (Valid Accounts)
#

function Invoke-TPCollectEXOMailboxConfig {
    [CmdletBinding()] param()

    $result = @{
        CollectorId = 'EXO-MailboxConfig'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success = $false
        Data    = @{
            TransportConfig          = $null
            OutboundSpamPolicies     = @()
            CASMailboxPlans          = @()
            RemoteDomains            = @()
            AcceptedDomains          = @()
            OrganizationConfig       = $null
            MailboxAuditSummary      = @{
                AuditDisabledOrg     = $null
                SampleMailboxAudit   = $null
            }
            SmtpAuthConfig           = $null
            DkimSigningConfigs       = @()
            AntiPhishPolicies        = @()
            AntiSpamPolicies         = @()
            OutboundSpamRules        = $null
            AdminAuditLogConfig      = $null
            ExternalInOutlook        = $null
            SharingPolicies          = @()
            OwaMailboxPolicies       = @()
            QuarantinePolicies       = @()
            JournalRules             = @()
            MailboxAuditActions      = $null
            # Each of these seven sections runs its own independent try/catch
            # below so one query failing does not abort the rest, and Success
            # is set $true for the whole collector regardless. That makes an
            # empty list ambiguous ("queried, found nothing" vs. "the query
            # failed") — SectionStatus is the explicit contract that tells
            # Test-TPSectionCollected which is which, per CLAUDE.md.
            SectionStatus            = @{
                OutboundSpamPolicies = 'NotRun'
                CASMailboxPlans      = 'NotRun'
                RemoteDomains        = 'NotRun'
                AcceptedDomains      = 'NotRun'
                DkimSigningConfigs   = 'NotRun'
                AntiPhishPolicies    = 'NotRun'
                AntiSpamPolicies     = 'NotRun'
                TransportConfig      = 'NotRun'
                OrganizationConfig   = 'NotRun'
                SmtpAuthConfig       = 'NotRun'
                CASMailboxProtocols  = 'NotRun'
                AdminAuditLogConfig  = 'NotRun'
                ExternalInOutlook    = 'NotRun'
                SharingPolicies      = 'NotRun'
                OwaMailboxPolicies   = 'NotRun'
                QuarantinePolicies   = 'NotRun'
                JournalRules         = 'NotRun'
                MailboxAuditActions  = 'NotRun'
            }
        }
    }

    try {
        # Transport Config (auto-forwarding, modern auth)
        try {
            $tc = Get-TransportConfig -ErrorAction Stop
            $result.Data.TransportConfig = @{
                SmtpClientAuthenticationDisabled = if ($null -ne $tc.SmtpClientAuthenticationDisabled) { [bool]$tc.SmtpClientAuthenticationDisabled } else { $null }
                # Tri-state: a property not returned is $null (not read), never
                # "on"; a string 'False' is $false, where a [bool] cast read $true.
                AutoForwardEnabled               = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $tc -Key 'AutoForwardEnabled' -Default $null)
                MaxRecipientEnvelopeLimit        = try {
                    $raw = [string]$tc.MaxRecipientEnvelopeLimit
                    if ($raw -match '^\d+$') { [int]$raw } else { $null }  # 'Unlimited' → $null
                } catch { $null }
            }
            $result.Data.SectionStatus.TransportConfig = 'Collected'
        } catch {
            $result.Data.SectionStatus.TransportConfig = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-TransportConfig' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Outbound Spam Filter Policies (auto-forward blocking)
        try {
            $policies = @(Get-HostedOutboundSpamFilterPolicy -ErrorAction Stop)
            $readLimit = { param($p, $k)
                $v = Get-TPObjectField -Item $p -Key $k -Default $null; $n = 0
                if ($null -ne $v -and [int]::TryParse([string]$v, [System.Globalization.NumberStyles]::Integer, [cultureinfo]::InvariantCulture, [ref]$n)) { $n } else { $null } }
            $readText = { param($p, $k) $v = Get-TPObjectField -Item $p -Key $k -Default $null; if ($null -ne $v -and [string]$v) { [string]$v } else { $null } }
            $result.Data.OutboundSpamPolicies = @($policies | ForEach-Object {
                @{
                    Name                          = [string]$_.Name
                    IsDefault                     = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $null)
                    RecommendedPolicyType         = [string](Get-TPObjectField -Item $_ -Key 'RecommendedPolicyType' -Default '')
                    AutoForwardingMode            = [string](Get-TPObjectField -Item $_ -Key 'AutoForwardingMode' -Default '')
                    Enabled                       = [bool]$_.Enabled
                    # EXO-3.2: admin notification on outbound spam (CIS/MDO recommend $true)
                    # Tri-state: $null when not returned (or not a boolean), never $false.
                    NotifyOutboundSpam            = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'NotifyOutboundSpam' -Default $null)
                    NotifyOutboundSpamRecipients  = @(Get-TPObjectField -Item $_ -Key 'NotifyOutboundSpamRecipients' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
                    # DEF-6.2 (CIS 2.1.6): whether NotifyOutboundSpam was read as True or
                    # False (a results file from before the field above was tri-state
                    # stored $false for "not returned"), and the Bcc copy of messages
                    # from a sender over the limits. Not returned stays $null.
                    NotifyOutboundSpamReturned    = ($null -ne (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'NotifyOutboundSpam' -Default $null)))
                    BccSuspiciousOutboundMail     = (Get-TPObjectField -Item $_ -Key 'BccSuspiciousOutboundMail' -Default $null)
                    BccSuspiciousOutboundAdditionalRecipients = @(Get-TPObjectField -Item $_ -Key 'BccSuspiciousOutboundAdditionalRecipients' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
                    # EXO-3.2: the sending limits, kept as returned. An absent or unreadable
                    # value stays $null (not read), never 0, which is Exchange's own value
                    # for "use the service default" and would be judged as such.
                    ActionWhenThresholdReached    = (& $readText $_ 'ActionWhenThresholdReached')
                    RecipientLimitExternalPerHour = (& $readLimit $_ 'RecipientLimitExternalPerHour')
                    RecipientLimitInternalPerHour = (& $readLimit $_ 'RecipientLimitInternalPerHour')
                    RecipientLimitPerDay          = (& $readLimit $_ 'RecipientLimitPerDay')
                }
            })
            # Which custom outbound policies actually apply: a custom policy
            # only governs the senders its enabled rule scopes, and an "On"
            # forwarding policy with an enabled rule overrides the default's
            # "Off" for those senders. $null = rules not read.
            try {
                $result.Data.OutboundSpamRules = @(@(Get-HostedOutboundSpamFilterRule -ErrorAction Stop) | ForEach-Object {
                    @{
                        Name  = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                        HostedOutboundSpamFilterPolicy = [string](Get-TPObjectField -Item $_ -Key 'HostedOutboundSpamFilterPolicy' -Default '')
                        State = [string](Get-TPObjectField -Item $_ -Key 'State' -Default '')
                    }
                })
            } catch {
                $result.Data.OutboundSpamRules = $null
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'EXO-OutboundSpamRules' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
                }
            }
            $result.Data.SectionStatus.OutboundSpamPolicies = 'Collected'
        } catch {
            $result.Data.SectionStatus.OutboundSpamPolicies = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-OutboundSpam' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # CAS mailbox plans — org-level default POP3/IMAP enablement (EXO-2.3/2.4).
        # POP/IMAP are legacy basic-auth protocols; CIS recommends disabling them.
        # Get-CASMailboxPlan exposes the per-license default that new mailboxes
        # inherit — a tenant-scope, read-only signal (no per-user enumeration).
        try {
            $plans = @(Get-CASMailboxPlan -ErrorAction Stop)
            $result.Data.CASMailboxPlans = @($plans | ForEach-Object {
                @{
                    Name        = [string]$_.Name
                    DisplayName = [string]$_.DisplayName
                    PopEnabled  = if ($null -ne $_.PopEnabled)  { [bool]$_.PopEnabled }  else { $true }
                    ImapEnabled = if ($null -ne $_.ImapEnabled) { [bool]$_.ImapEnabled } else { $true }
                }
            })
            $result.Data.SectionStatus.CASMailboxPlans = 'Collected'
        } catch {
            $result.Data.SectionStatus.CASMailboxPlans = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-CASMailboxPlans' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Remote Domains (catch-all auto-forward setting)
        try {
            $domains = @(Get-RemoteDomain -ErrorAction Stop)
            $result.Data.RemoteDomains = @($domains | ForEach-Object {
                @{
                    DomainName         = [string]$_.DomainName
                    Name               = [string]$_.Name
                    # Tri-state: a value not returned is $null (not read), never "forwarding
                    # off", and a string 'False' is $false, where a [bool] cast read $true.
                    # A direct read of an omitted property threw under StrictMode and
                    # failed the whole section.
                    AutoForwardEnabled = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'AutoForwardEnabled' -Default $null)
                    IsDefault          = $_.DomainName -eq '*'
                }
            })
            $result.Data.SectionStatus.RemoteDomains = 'Collected'
        } catch {
            $result.Data.SectionStatus.RemoteDomains = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-RemoteDomains' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Accepted Domains (used by DNS collector to determine domains to check)
        try {
            $accepted = @(Get-AcceptedDomain -ErrorAction Stop)
            $result.Data.AcceptedDomains = @($accepted | ForEach-Object {
                @{
                    Name         = [string]$_.Name
                    DomainName   = [string]$_.DomainName
                    DomainType   = [string]$_.DomainType
                    IsDefault    = [bool]$_.Default
                }
            })
            $result.Data.SectionStatus.AcceptedDomains = 'Collected'
        } catch {
            $result.Data.SectionStatus.AcceptedDomains = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-AcceptedDomains' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Organization Config (mailbox audit, modern auth)
        try {
            $org = Get-OrganizationConfig -ErrorAction Stop
            # CustomerLockBoxEnabled is on Get-OrganizationConfig for every
            # tenant; $null only when the property was not returned.
            # Each flag is tri-state ($null = not returned); a [bool] cast read
            # the string 'False' as $true.
            $result.Data.OrganizationConfig = @{
                AuditDisabled             = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $org -Key 'AuditDisabled' -Default $null)
                OAuth2ClientProfileEnabled= ConvertTo-TPTriStateBool (Get-TPObjectField -Item $org -Key 'OAuth2ClientProfileEnabled' -Default $null)
                DefaultMinimumNumberOfDaysForDumpster = Get-TPObjectField -Item $org -Key 'DefaultMinimumNumberOfDaysForDumpster' -Default $null
                CustomerLockBoxEnabled    = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $org -Key 'CustomerLockBoxEnabled' -Default $null)
                # Direct Send blocked for the organization (EXO-12.1).
                RejectDirectSend          = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $org -Key 'RejectDirectSend' -Default $null)
                Name                      = [string](Get-TPObjectField -Item $org -Key 'Name' -Default '')
            }
            $result.Data.MailboxAuditSummary.AuditDisabledOrg = $result.Data.OrganizationConfig.AuditDisabled
            $result.Data.SectionStatus.OrganizationConfig = 'Collected'
        } catch {
            $result.Data.SectionStatus.OrganizationConfig = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-OrgConfig' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Sample mailbox audit config (check first 10 user mailboxes). -WarningAction
        # SilentlyContinue suppresses EXO's expected "more results available" warning
        # — the 10-mailbox cap is intentional sampling, not an undercount.
        try {
            $mailboxes = @(Get-Mailbox -RecipientTypeDetails UserMailbox -ResultSize 10 -WarningAction SilentlyContinue -ErrorAction Stop)
            if ($mailboxes.Count -gt 0) {
                $sample = $mailboxes[0]
                # AuditLogAgeLimit per sampled mailbox: EXO-4.1 judges the
                # shortest, not whichever mailbox happened to come first.
                $ages = @($mailboxes | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'AuditLogAgeLimit' -Default '') } | Where-Object { $_ })
                # Per-mailbox AuditEnabled, tri-state: a mailbox whose flag was not
                # returned is unknown, neither on nor off. AllEnabled is $false when
                # any sampled mailbox reads False, $null when none does but one was
                # not read, and $true only when every one reads True.
                $auditFlag   = { param($m) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $m -Key 'AuditEnabled' -Default $null) }
                $auditOff    = @($mailboxes | Where-Object { (& $auditFlag $_) -eq $false }).Count
                $auditUnread = @($mailboxes | Where-Object { $null -eq (& $auditFlag $_) }).Count
                $result.Data.MailboxAuditSummary.SampleMailboxAudit = @{
                    AuditEnabled      = (& $auditFlag $sample)
                    AuditLogAgeLimit  = [string](Get-TPObjectField -Item $sample -Key 'AuditLogAgeLimit' -Default '')
                    AuditLogAgeLimits = $ages
                    AuditDelegate     = @(Get-TPObjectField -Item $sample -Key 'AuditDelegate' -Default @())
                    AuditOwner        = @(Get-TPObjectField -Item $sample -Key 'AuditOwner' -Default @())
                    AuditAdmin        = @(Get-TPObjectField -Item $sample -Key 'AuditAdmin' -Default @())
                    SampleCount       = $mailboxes.Count
                    AllEnabled        = $(if ($auditOff -gt 0) { $false } elseif ($auditUnread -gt 0) { $null } else { $true })
                }
            }
        } catch {
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-MailboxAudit' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # SMTP Auth per-mailbox (check for any explicitly enabled)
        # v4.6.4 EMERGENCY FIX (Medium #10): if Get-TransportConfig threw
        # earlier in this collector, $result.Data.TransportConfig is $null
        # and the subsequent .SmtpClientAuthenticationDisabled access would
        # crash under Set-StrictMode -Version Latest. Read TransportConfig
        # via a local guard variable.
        try {
            # CASMailbox carries no UserPrincipalName (reading it threw under
            # StrictMode and discarded the section); identify by
            # PrimarySmtpAddress, then Name.
            $cas = @(Get-CASMailbox -ResultSize Unlimited -ErrorAction Stop)
            $smtpEnabled = @($cas | Where-Object { (Get-TPObjectField -Item $_ -Key 'SmtpClientAuthenticationDisabled' -Default $null) -eq $false })
            # POP / IMAP on EXISTING mailboxes (EXO-2.3 / 2.4). The CAS
            # mailbox PLANS only set the default for new mailboxes; a mailbox
            # created before the plan changed keeps POP / IMAP on.
            $casId = { param($m) $i = [string](Get-TPObjectField -Item $m -Key 'PrimarySmtpAddress' -Default ''); if (-not $i) { $i = [string](Get-TPObjectField -Item $m -Key 'Name' -Default '') }; $i }
            $popOn  = @($cas | Where-Object { (Get-TPObjectField -Item $_ -Key 'PopEnabled'  -Default $null) -eq $true })
            $imapOn = @($cas | Where-Object { (Get-TPObjectField -Item $_ -Key 'ImapEnabled' -Default $null) -eq $true })
            $result.Data.CASMailboxProtocols = @{
                Total            = $cas.Count
                PopEnabledCount  = $popOn.Count
                ImapEnabledCount = $imapOn.Count
                PopSample        = @($popOn  | Select-Object -First 25 | ForEach-Object { & $casId $_ })
                ImapSample       = @($imapOn | Select-Object -First 25 | ForEach-Object { & $casId $_ })
            }
            $result.Data.SectionStatus.CASMailboxProtocols = 'Collected'
            $transportConfig = $result.Data.TransportConfig
            $tenantSmtpDisabled = if ($transportConfig) {
                $transportConfig.SmtpClientAuthenticationDisabled
            } else { $null }
            $result.Data.SmtpAuthConfig = @{
                TenantDisabled        = $tenantSmtpDisabled
                PerMailboxEnabledCount= $smtpEnabled.Count
                SampleEnabled         = @($smtpEnabled | Select-Object -First 5 | ForEach-Object {
                    $id = [string](Get-TPObjectField -Item $_ -Key 'PrimarySmtpAddress' -Default '')
                    if (-not $id) { $id = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '') }
                    $id })
            }
            $result.Data.SectionStatus.SmtpAuthConfig = 'Collected'
        } catch {
            $result.Data.SectionStatus.SmtpAuthConfig = 'Failed'
            $result.Data.SectionStatus.CASMailboxProtocols = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-SmtpAuth' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # DKIM Signing Configs
        try {
            $dkimConfigs = @(Get-DkimSigningConfig -ErrorAction Stop)
            $result.Data.DkimSigningConfigs = @($dkimConfigs | ForEach-Object {
                @{
                    Domain          = [string]$_.Domain
                    # Tri-state: an Enabled flag not returned is $null (not read), never "off".
                    Enabled         = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null)
                    Status          = [string](Get-TPObjectField -Item $_ -Key 'Status' -Default '')
                    KeySize         = Get-TPObjectField -Item $_ -Key 'KeySize' -Default $null
                    # The documented properties; KeySize is not one of them.
                    Selector1KeySize = Get-TPObjectField -Item $_ -Key 'Selector1KeySize' -Default $null
                    Selector2KeySize = Get-TPObjectField -Item $_ -Key 'Selector2KeySize' -Default $null
                    LastChecked     = [string](Get-TPObjectField -Item $_ -Key 'LastChecked' -Default '')
                    Selector1       = [string](Get-TPObjectField -Item $_ -Key 'Selector1' -Default '')
                    Selector2       = [string](Get-TPObjectField -Item $_ -Key 'Selector2' -Default '')
                    # KeyCreationTime and RotateOnDate let the DNS evaluator
                    # compute key rotation age. NIST 800-53 SC-12 / SC-17 expects
                    # cryptographic keys to be rotated on a documented cadence;
                    # Microsoft auto-rotates DKIM but only if explicitly enabled.
                    KeyCreationTime = [string](Get-TPObjectField -Item $_ -Key 'KeyCreationTime' -Default '')
                    RotateOnDate    = [string](Get-TPObjectField -Item $_ -Key 'RotateOnDate' -Default '')
                    # Which selector signs before and after RotateOnDate, so
                    # the report can say which key is active.
                    SelectorBeforeRotateOnDate = [string](Get-TPObjectField -Item $_ -Key 'SelectorBeforeRotateOnDate' -Default '')
                    SelectorAfterRotateOnDate  = [string](Get-TPObjectField -Item $_ -Key 'SelectorAfterRotateOnDate' -Default '')
                }
            })
            $result.Data.SectionStatus.DkimSigningConfigs = 'Collected'
        } catch {
            $result.Data.SectionStatus.DkimSigningConfigs = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-DKIM' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Anti-phish policies
        try {
            $apPolicies = @(Get-AntiPhishPolicy -ErrorAction Stop)
            $result.Data.AntiPhishPolicies = @($apPolicies | ForEach-Object {
                @{
                    Name                             = [string]$_.Name
                    IsDefault                        = [bool]$_.IsDefault
                    Enabled                          = [bool]$_.Enabled
                    EnableTargetedUserProtection     = [bool]$_.EnableTargetedUserProtection
                    EnableOrganizationDomainsProtection = [bool]$_.EnableOrganizationDomainsProtection
                    EnableMailboxIntelligence        = [bool]$_.EnableMailboxIntelligence
                    EnableMailboxIntelligenceProtection = [bool]($_.EnableMailboxIntelligenceProtection ?? $false)
                    EnableExternalSenderTag          = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'EnableExternalSenderTag' -Default $null)
                    HonorDmarcPolicy                 = [bool]($_.HonorDmarcPolicy ?? $false)
                    TargetedUsersToProtect           = @($_.TargetedUsersToProtect ?? @())
                    TargetedDomainsToProtect         = @($_.TargetedDomainsToProtect ?? @())
                }
            })
            $result.Data.SectionStatus.AntiPhishPolicies = 'Collected'
        } catch {
            $result.Data.SectionStatus.AntiPhishPolicies = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-AntiPhish' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Anti-spam / inbound policies
        try {
            $spamPolicies = @(Get-HostedContentFilterPolicy -ErrorAction Stop)
            # Every field through Get-TPObjectField: ZapEnabled is deprecated
            # (SpamZapEnabled / PhishZapEnabled replace it) and absent from
            # current output, and a bare read threw under StrictMode and failed
            # the whole anti-spam section.
            $result.Data.AntiSpamPolicies = @($spamPolicies | ForEach-Object {
                @{
                    Name                = [string]$_.Name
                    IsDefault           = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $null)
                    RecommendedPolicyType = [string](Get-TPObjectField -Item $_ -Key 'RecommendedPolicyType' -Default '')
                    HighConfidenceSpamAction = [string](Get-TPObjectField -Item $_ -Key 'HighConfidenceSpamAction' -Default '')
                    SpamAction          = [string](Get-TPObjectField -Item $_ -Key 'SpamAction' -Default '')
                    PhishSpamAction     = [string](Get-TPObjectField -Item $_ -Key 'PhishSpamAction' -Default '')
                    HighConfidencePhishAction = [string](Get-TPObjectField -Item $_ -Key 'HighConfidencePhishAction' -Default '')
                    PhishQuarantineTag  = [string](Get-TPObjectField -Item $_ -Key 'PhishQuarantineTag' -Default '')
                    BulkThreshold       = (Get-TPObjectField -Item $_ -Key 'BulkThreshold' -Default $null)
                    SpamZapEnabled      = (Get-TPObjectField -Item $_ -Key 'SpamZapEnabled' -Default $null)
                    PhishZapEnabled     = (Get-TPObjectField -Item $_ -Key 'PhishZapEnabled' -Default $null)
                    ZapEnabled          = (Get-TPObjectField -Item $_ -Key 'ZapEnabled' -Default $null)
                    AllowedSenderDomains = @(Get-TPObjectField -Item $_ -Key 'AllowedSenderDomains' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
                    AllowedSenders      = @(Get-TPObjectField -Item $_ -Key 'AllowedSenders' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
                }
            })
            # Which custom policies are actually applied (an enabled rule).
            $result.Data.AntiSpamRules = @()
            try {
                $result.Data.AntiSpamRules = @(@(Get-HostedContentFilterRule -ErrorAction Stop) | ForEach-Object {
                    @{
                        Name = [string]$_.Name
                        HostedContentFilterPolicy = [string](Get-TPObjectField -Item $_ -Key 'HostedContentFilterPolicy' -Default '')
                        State = [string](Get-TPObjectField -Item $_ -Key 'State' -Default '')
                        RecipientDomainIs = @(Get-TPObjectField -Item $_ -Key 'RecipientDomainIs' -Default @())
                        SentTo = @(Get-TPObjectField -Item $_ -Key 'SentTo' -Default @())
                        SentToMemberOf = @(Get-TPObjectField -Item $_ -Key 'SentToMemberOf' -Default @())
                        HasExceptions = [bool]@(@(Get-TPObjectField -Item $_ -Key 'ExceptIfSentTo' -Default @()) + @(Get-TPObjectField -Item $_ -Key 'ExceptIfSentToMemberOf' -Default @()) + @(Get-TPObjectField -Item $_ -Key 'ExceptIfRecipientDomainIs' -Default @()) | Where-Object { $_ }).Count
                    }
                })
            } catch {
                $result.Data.AntiSpamRules = $null
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'EXO-AntiSpamRules' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
                }
            }
            $result.Data.SectionStatus.AntiSpamPolicies = 'Collected'
        } catch {
            $result.Data.SectionStatus.AntiSpamPolicies = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-AntiSpam' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Admin audit log (EXO-4.2) and Unified Audit Log ingestion (EXO-3.5).
        # Read from the Exchange Online session: Security & Compliance
        # PowerShell always reports UnifiedAuditLogIngestionEnabled as False.
        # The cmdlet exists in both sessions, so it is pinned to Exchange
        # Online (Lib/Get-TPExoCommand.ps1); a value read from anywhere else
        # is not recorded.
        try {
            $auditCmd = Get-TPExoCommand -Name 'Get-AdminAuditLogConfig' -Session ExchangeOnline
            if (-not $auditCmd.Command) { throw (Format-TPMissingCmdletMessage -Name 'Get-AdminAuditLogConfig' -Session ExchangeOnline) }
            $aal = & $auditCmd.Command -ErrorAction Stop
            $fromExo = [string]$auditCmd.Source -eq 'ExchangeOnline'
            $result.Data.AdminAuditLogConfig = @{
                AdminAuditLogEnabled            = Get-TPObjectField -Item $aal -Key 'AdminAuditLogEnabled' -Default $null
                UnifiedAuditLogIngestionEnabled = $(if ($fromExo) { Get-TPObjectField -Item $aal -Key 'UnifiedAuditLogIngestionEnabled' -Default $null } else { $null })
                Source                          = [string]$auditCmd.Source
            }
            $result.Data.SectionStatus.AdminAuditLogConfig = 'Collected'
        } catch {
            $result.Data.SectionStatus.AdminAuditLogConfig = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-AdminAuditLogConfig' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # External sender tag (EXO-1.5). The anti-phish EnableExternalSenderTag
        # property does not exist; the Outlook "External" tag is this setting.
        try {
            $ext = @(Get-ExternalInOutlook -ErrorAction Stop) | Select-Object -First 1
            $result.Data.ExternalInOutlook = @{ Enabled = Get-TPObjectField -Item $ext -Key 'Enabled' -Default $null }
            $result.Data.SectionStatus.ExternalInOutlook = 'Collected'
        } catch {
            $result.Data.SectionStatus.ExternalInOutlook = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-ExternalInOutlook' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Sharing policies (EXO-10.1, CIS 1.3.3): which policies let users share
        # calendars outside the organization. Domains are kept as returned
        # ("<domain>:<action>, <action>", with * for every domain and Anonymous
        # for published links); Enabled and Default are $null when not returned.
        try {
            $sp = @(Get-SharingPolicy -ErrorAction Stop)
            $result.Data.SharingPolicies = @($sp | ForEach-Object {
                @{
                    Name    = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    Default = (Get-TPObjectField -Item $_ -Key 'Default' -Default $null)
                    Enabled = (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null)
                    Domains = @(@(Get-TPObjectField -Item $_ -Key 'Domains' -Default @()) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
                }
            })
            $result.Data.SectionStatus.SharingPolicies = 'Collected'
        } catch {
            $result.Data.SectionStatus.SharingPolicies = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-SharingPolicies' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Outlook on the web mailbox policies (EXO-10.2, CIS 6.5.3):
        # AdditionalStorageProvidersAvailable, $null when not returned.
        try {
            $owa = @(Get-OwaMailboxPolicy -ErrorAction Stop)
            $result.Data.OwaMailboxPolicies = @($owa | ForEach-Object {
                @{
                    Name      = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    IsDefault = (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $null)
                    AdditionalStorageProvidersAvailable = (Get-TPObjectField -Item $_ -Key 'AdditionalStorageProvidersAvailable' -Default $null)
                    # Off / ReadOnly / ReadOnlyPlusAttachmentsBlocked (EXO-12.2); $null when not returned.
                    ConditionalAccessPolicy = $(if ([string](Get-TPObjectField -Item $_ -Key 'ConditionalAccessPolicy' -Default '')) { [string](Get-TPObjectField -Item $_ -Key 'ConditionalAccessPolicy' -Default '') } else { $null })
                }
            })
            $result.Data.SectionStatus.OwaMailboxPolicies = 'Collected'
        } catch {
            $result.Data.SectionStatus.OwaMailboxPolicies = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-OwaMailboxPolicies' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Quarantine policies (DEF-2.4): what recipients may do with a message
        # quarantined under each policy. EndUserQuarantinePermissionsValue is the
        # permission bitmask (Microsoft Learn, New-QuarantinePolicy); $null when not
        # returned, never "no access".
        try {
            $qp = @(Get-QuarantinePolicy -ErrorAction Stop)
            $result.Data.QuarantinePolicies = @($qp | ForEach-Object {
                $val = Get-TPObjectField -Item $_ -Key 'EndUserQuarantinePermissionsValue' -Default $null
                [ordered]@{
                    Name                              = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    EndUserQuarantinePermissionsValue = $(if ([string]$val -match '^\d+$') { [int]$val } else { $null })
                    ESNEnabled                        = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'ESNEnabled' -Default $null)
                }
            })
            $result.Data.SectionStatus.QuarantinePolicies = 'Collected'
        } catch {
            $result.Data.SectionStatus.QuarantinePolicies = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-QuarantinePolicies' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Journal rules (EXO-11.2): in Exchange Online a journal rule delivers a copy
        # of each message it covers to an address outside Exchange Online (Microsoft
        # Learn, "Journaling in Exchange Online"). Enabled is tri-state.
        try {
            $jr = @(Get-JournalRule -ErrorAction Stop)
            $result.Data.JournalRules = @($jr | Where-Object { $null -ne $_ } | ForEach-Object {
                [ordered]@{
                    Name                = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    Enabled             = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null)
                    Scope               = [string](Get-TPObjectField -Item $_ -Key 'Scope' -Default '')
                    Recipient           = [string](Get-TPObjectField -Item $_ -Key 'Recipient' -Default '')
                    JournalEmailAddress = [string](Get-TPObjectField -Item $_ -Key 'JournalEmailAddress' -Default '')
                }
            })
            $result.Data.SectionStatus.JournalRules = 'Collected'
        } catch {
            $result.Data.SectionStatus.JournalRules = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-JournalRules' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # Audited mailbox actions on every user and shared mailbox (EXO-11.1), up to
        # $auditCap mailboxes; one more is requested so a cut-off read is Truncated,
        # never Collected. A sign-in type named in DefaultAuditSet uses the actions
        # Microsoft manages, so only mailboxes with a customized (or unreturned)
        # DefaultAuditSet keep their action lists; the rest are counted. Group
        # mailboxes are left out: their actions cannot be customized (Microsoft
        # Learn, "Manage mailbox auditing"). Get-EXOMailbox is the module's own REST
        # cmdlet, not one loaded into the session by name.
        try {
            $auditCap = 5000
            $mbx = @(Get-EXOMailbox -RecipientTypeDetails UserMailbox, SharedMailbox -PropertySets Minimum, Audit -ResultSize ($auditCap + 1) -ErrorAction Stop -WarningAction SilentlyContinue)
            $truncated = $mbx.Count -gt $auditCap
            if ($truncated) { $mbx = @($mbx | Select-Object -First $auditCap) }
            $types = @('Admin', 'Delegate', 'Owner')
            $list = { param($m, $k)
                if (-not (Test-TPFieldPresent -Item $m -Key $k)) { return $null }
                ,[string[]]@(@(Get-TPObjectField -Item $m -Key $k -Default @()) | Where-Object { $null -ne $_ -and [string]$_ -ne '' } | ForEach-Object { [string]$_ }) }
            $managed = 0
            $customized = [System.Collections.Generic.List[object]]::new()
            foreach ($m in $mbx) {
                $setRead = Test-TPFieldPresent -Item $m -Key 'DefaultAuditSet'
                # DefaultAuditSet comes back as one string ("Admin, Delegate, Owner") or
                # as a list; blank means every sign-in type is customized.
                $set = @(if ($setRead) { (@(Get-TPObjectField -Item $m -Key 'DefaultAuditSet' -Default @()) | ForEach-Object { [string]$_ }) -join ',' -split '[,\s]+' | Where-Object { $_ } })
                if ($setRead -and @($types | Where-Object { $_ -notin $set }).Count -eq 0) { $managed++; continue }
                $id = [string](Get-TPObjectField -Item $m -Key 'UserPrincipalName' -Default '')
                if (-not $id) { $id = [string](Get-TPObjectField -Item $m -Key 'PrimarySmtpAddress' -Default '') }
                $customized.Add([ordered]@{
                    Mailbox             = $id
                    DefaultAuditSetRead = $setRead
                    DefaultAuditSet     = [string[]]@($set)
                    AuditAdmin          = (& $list $m 'AuditAdmin')
                    AuditDelegate       = (& $list $m 'AuditDelegate')
                    AuditOwner          = (& $list $m 'AuditOwner')
                })
            }
            $result.Data.MailboxAuditActions = [ordered]@{
                MailboxesRead = $mbx.Count
                Cap           = $auditCap
                Truncated     = $truncated
                ManagedCount  = $managed
                Customized    = @($customized)
            }
            $result.Data.SectionStatus.MailboxAuditActions = $(if ($truncated) { 'Truncated' } else { 'Collected' })
        } catch {
            $result.Data.SectionStatus.MailboxAuditActions = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'EXO-MailboxAuditActions' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        $result.Success = $true
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            # From the sections, never a literal Collected: Success is true even
            # when every section failed (each has its own try/catch).
            $cov = Get-TPSectionCoverageStatus -SectionStatus $result.Data.SectionStatus
            Register-TPCoverage -Family 'EXO-MailboxConfig' -Status $cov.Status -Note $cov.Note
        }

    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'EXO-MailboxConfig' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
        }
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            Register-TPCoverage -Family 'EXO-MailboxConfig' -Status 'Failed' -Note (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
        }
    }

    if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
        Set-TPRawData -Key 'EXO-MailboxConfig' -Data $result
    }
    return $result
}

function Invoke-TPCollectEXOConnectionFilter {
    [CmdletBinding()] param()

    # EXO-3.1. The entry point never called this collector, so EXO-3.1
    # reported "not collected" on every run.
    $result = @{ CollectorId = 'EXO-ConnectionFilter'; CollectedAt = (Get-Date).ToString('o'); Success = $false; Data = @{} }
    try {
        $cmd = Get-TPExoCommand -Name 'Get-HostedConnectionFilterPolicy'
        if (-not $cmd.Command) { throw (Format-TPMissingCmdletMessage -Name 'Get-HostedConnectionFilterPolicy' -Session ExchangeOnline) }
        $cf = @(& $cmd.Command -ErrorAction Stop)
        $result.Data['ConnectionFilter'] = @($cf | ForEach-Object {
            @{
                Name            = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                IsDefault       = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $null)
                IPAllowList     = @(@(Get-TPObjectField -Item $_ -Key 'IPAllowList' -Default @()) | ForEach-Object { [string]$_ })
                # EXO-10.3 (CIS 2.1.12): an empty list above is also what an
                # omitted property reads as, so record whether it was returned.
                IPAllowListReturned = Test-TPFieldPresent -Item $_ -Key 'IPAllowList'
                IPBlockList     = @(@(Get-TPObjectField -Item $_ -Key 'IPBlockList' -Default @()) | ForEach-Object { [string]$_ })
                EnableSafeList  = Get-TPObjectField -Item $_ -Key 'EnableSafeList' -Default $null
            }
        })
        $result.Success = $true
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            Register-TPCoverage -Family 'EXO-ConnectionFilter' -Status 'Collected' -Note "$($cf.Count) connection filter policy(ies)"
        }
    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'EXO-ConnectionFilter' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
        }
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            Register-TPCoverage -Family 'EXO-ConnectionFilter' -Status 'Failed' -Note (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
        }
    }
    if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
        Set-TPRawData -Key 'EXO-ConnectionFilter' -Data $result
    }
    return $result
}