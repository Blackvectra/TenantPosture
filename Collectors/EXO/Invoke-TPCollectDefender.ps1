#Requires -Version 7.6
#
# Invoke-TPCollectDefender.ps1  (v4.5.5)
# Collects Defender for Office 365 policy configuration.
# READ-ONLY. Each policy type collected independently — MDO P1/P2 not required
# (cmdlets throw if unlicensed; caught per-section, registered as exceptions).
#
# Required session: Exchange Online (Connect-ExchangeOnline)
# Also reads: Get-User -IsVIP and Get-EmailTenantSettings (priority accounts, DEF-4.4),
#             Get-TeamsProtectionPolicy / Get-TeamsProtectionPolicyRule (ZAP for Teams, DEF-6.4)
# Requires Defender for Office 365 Plan 1 or Plan 2 for Safe Attachments/Links.
#
# NIST SP 800-53: SI-3 (malicious code protection), SI-4 (system monitoring), SI-8 (spam protection)
# MITRE ATT&CK:   T1566 (Phishing), T1204.002 (Malicious File), T1598 (Phishing for Info)
#

function Invoke-TPCollectDefender {
    [CmdletBinding()] param()

    $result = @{
        CollectorId = 'Defender-Policies'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success    = $false
        Timestamp  = [DateTime]::UtcNow.ToString('o')
        Data       = @{}
    }

    # The reads nested inside another (a rule list read after its policies, the
    # priority-account switch read after the VIP list), named here when they
    # fail; see the coverage note at the end.
    $nestedFailed = [System.Collections.Generic.List[string]]::new()

    try {
        # ── Safe Attachments ──────────────────────────────────────────────
        # SI-3: Attachment sandboxing — Defender for Office 365 P1+
        try {
            $saPolicies = @(Get-SafeAttachmentPolicy -ErrorAction Stop)
            $saRules    = @(Get-SafeAttachmentRule   -ErrorAction Stop)

            # A switch read through ConvertTo-TPTriStateBool is $true, $false, or $null when
            # Exchange did not return it. An unread switch is unknown, never "off" and never "on".
            $result.Data['SafeAttachments'] = @{
                Available              = $true
                Policies               = @($saPolicies | ForEach-Object {
                    @{
                        Name             = [string]$_.Name
                        IsDefault        = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $null)
                        IsBuiltInProtection = [bool](Get-TPObjectField -Item $_ -Key 'IsBuiltInProtection' -Default ([string]$_.Name -eq 'Built-In Protection Policy'))
                        RecommendedPolicyType = [string](Get-TPObjectField -Item $_ -Key 'RecommendedPolicyType' -Default '')
                        Enable           = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enable' -Default $null)
                        Action           = [string](Get-TPObjectField -Item $_ -Key 'Action' -Default 'Allow')
                        ActionOnError    = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'ActionOnError' -Default $null)
                        Redirect         = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Redirect' -Default $null)
                        RedirectAddress  = [string](Get-TPObjectField -Item $_ -Key 'RedirectAddress' -Default '')
                        OperationMode    = [string](Get-TPObjectField -Item $_ -Key 'OperationMode' -Default 'Delay')
                    }
                })
                Rules                  = @($saRules | ForEach-Object {
                    @{
                        Name                  = [string]$_.Name
                        SafeAttachmentPolicy  = [string]$_.SafeAttachmentPolicy
                        State                 = [string]$_.State
                        Priority              = $_.Priority
                        RecipientDomainIs     = @(Get-TPObjectField -Item $_ -Key 'RecipientDomainIs' -Default @())
                        SentTo            = @(Get-TPObjectField -Item $_ -Key 'SentTo' -Default @())
                        SentToMemberOf    = @(Get-TPObjectField -Item $_ -Key 'SentToMemberOf' -Default @())
                        HasExceptions     = [bool]@(@(Get-TPObjectField -Item $_ -Key 'ExceptIfSentTo' -Default @()) + @(Get-TPObjectField -Item $_ -Key 'ExceptIfSentToMemberOf' -Default @()) + @(Get-TPObjectField -Item $_ -Key 'ExceptIfRecipientDomainIs' -Default @()) | Where-Object { $_ }).Count
                    }
                })
                # Counted from the values read: an Enable that was not read leaves the count and
                # AnyBlockEnabled unknown ($null), never a lower count or "no Block policy on".
                # Microsoft documents no default Safe Attachments or Safe Links policy and the
                # cmdlets return no IsDefault, so a policy is non-default unless read as default.
                EnabledNonDefaultCount = $(
                    $saNonDef = @($saPolicies | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $null)) -ne $true })
                    if (@($saNonDef | Where-Object { $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enable' -Default $null)) }).Count -gt 0) { $null }
                    else { @($saNonDef | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enable' -Default $null)) -eq $true }).Count })
                BlockActionCount       = @($saPolicies | Where-Object { (Get-TPObjectField -Item $_ -Key 'Action' -Default 'Allow') -eq 'Block' }).Count
                AnyBlockEnabled        = $(
                    $saBlock = @($saPolicies | Where-Object { (Get-TPObjectField -Item $_ -Key 'Action' -Default 'Allow') -eq 'Block' })
                    if (@($saBlock | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enable' -Default $null)) -eq $true }).Count -gt 0) { $true }
                    elseif (@($saBlock | Where-Object { $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enable' -Default $null)) }).Count -gt 0) { $null }
                    else { $false })
            }
        } catch {
            $result.Data['SafeAttachments'] = @{ Available = $false; Error = (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline) }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Defender-SafeAttachments' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Safe Links ────────────────────────────────────────────────────
        # SI-3: URL detonation and time-of-click protection — Defender P1+
        try {
            $slPolicies = @(Get-SafeLinksPolicy -ErrorAction Stop)
            $slRules    = @(Get-SafeLinksRule   -ErrorAction Stop)

            $result.Data['SafeLinks'] = @{
                Available              = $true
                Policies               = @($slPolicies | ForEach-Object {
                    @{
                        Name                         = [string]$_.Name
                        IsDefault                    = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $null)
                        IsBuiltInProtection = [bool](Get-TPObjectField -Item $_ -Key 'IsBuiltInProtection' -Default ([string]$_.Name -eq 'Built-In Protection Policy'))
                        RecommendedPolicyType = [string](Get-TPObjectField -Item $_ -Key 'RecommendedPolicyType' -Default '')
                        EnableSafeLinksForEmail      = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'EnableSafeLinksForEmail' -Default $null)
                        EnableSafeLinksForTeams      = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'EnableSafeLinksForTeams' -Default $null)
                        EnableSafeLinksForOffice     = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'EnableSafeLinksForOffice' -Default $null)
                        ScanUrls                     = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'ScanUrls' -Default $null)
                        EnableForInternalSenders     = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'EnableForInternalSenders' -Default $null)
                        AllowClickThrough            = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'AllowClickThrough' -Default $null)
                        TrackClicks                  = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'TrackClicks' -Default $null)
                        DisableUrlRewrite            = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'DisableUrlRewrite' -Default $null)
                        DeliverMessageAfterScan      = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'DeliverMessageAfterScan' -Default $null)
                    }
                })
                Rules                  = @($slRules | ForEach-Object {
                    @{
                        Name              = [string]$_.Name
                        SafeLinksPolicy   = [string]$_.SafeLinksPolicy
                        State             = [string]$_.State
                        Priority          = $_.Priority
                        RecipientDomainIs = @(Get-TPObjectField -Item $_ -Key 'RecipientDomainIs' -Default @())
                        SentTo            = @(Get-TPObjectField -Item $_ -Key 'SentTo' -Default @())
                        SentToMemberOf    = @(Get-TPObjectField -Item $_ -Key 'SentToMemberOf' -Default @())
                        HasExceptions     = [bool]@(@(Get-TPObjectField -Item $_ -Key 'ExceptIfSentTo' -Default @()) + @(Get-TPObjectField -Item $_ -Key 'ExceptIfSentToMemberOf' -Default @()) + @(Get-TPObjectField -Item $_ -Key 'ExceptIfRecipientDomainIs' -Default @()) | Where-Object { $_ }).Count
                    }
                })
                # As for Safe Attachments: an EnableSafeLinksForEmail not read leaves the count unknown ($null).
                EnabledNonDefaultCount = $(
                    $slNonDef = @($slPolicies | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $null)) -ne $true })
                    if (@($slNonDef | Where-Object { $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'EnableSafeLinksForEmail' -Default $null)) }).Count -gt 0) { $null }
                    else { @($slNonDef | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'EnableSafeLinksForEmail' -Default $null)) -eq $true }).Count })
            }
        } catch {
            $result.Data['SafeLinks'] = @{ Available = $false; Error = (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline) }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Defender-SafeLinks' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Safe Attachments for SharePoint / OneDrive / Teams (EXO-4.3) ──
        # A tenant-wide switch on Get-AtpPolicyForO365, independent of every
        # Safe Attachments mail policy.
        try {
            $atpO365 = @(Get-AtpPolicyForO365 -ErrorAction Stop) | Select-Object -First 1
            $result.Data['AtpPolicyForO365'] = @{
                Available               = $true
                EnableATPForSPOTeamsODB = Get-TPObjectField -Item $atpO365 -Key 'EnableATPForSPOTeamsODB' -Default $null
                EnableSafeDocs          = Get-TPObjectField -Item $atpO365 -Key 'EnableSafeDocs' -Default $null
            }
        } catch {
            $result.Data['AtpPolicyForO365'] = @{ Available = $false; Error = (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline) }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Defender-AtpPolicyForO365' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Anti-Phishing (Defender layer) ────────────────────────────────
        # SI-4: Impersonation and spoof detection
        try {
            $apPolicies = @(Get-AntiPhishPolicy -ErrorAction Stop)
            $apRules    = @(Get-AntiPhishRule   -ErrorAction Stop)

            $result.Data['AntiPhishing'] = @{
                Available = $true
                Policies  = @($apPolicies | ForEach-Object {
                    @{
                        Name                                     = [string]$_.Name
                        IsDefault                                = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $null)
                        IsBuiltInProtection = [bool](Get-TPObjectField -Item $_ -Key 'IsBuiltInProtection' -Default ([string]$_.Name -eq 'Built-In Protection Policy'))
                        RecommendedPolicyType = [string](Get-TPObjectField -Item $_ -Key 'RecommendedPolicyType' -Default '')

                        # Tri-state: an omitted Enabled is $null (not read), never "on".
                        Enabled                                  = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null)
                        EnableMailboxIntelligence                = [bool]($_.EnableMailboxIntelligence ?? $false)
                        EnableMailboxIntelligenceProtection      = [bool]($_.EnableMailboxIntelligenceProtection ?? $false)
                        EnableOrganizationDomainsProtection      = [bool]($_.EnableOrganizationDomainsProtection ?? $false)
                        EnableTargetedUserProtection             = [bool]($_.EnableTargetedUserProtection ?? $false)
                        EnableSimilarUsersSafetyTips             = [bool]($_.EnableSimilarUsersSafetyTips ?? $false)
                        EnableSimilarDomainsSafetyTips           = [bool]($_.EnableSimilarDomainsSafetyTips ?? $false)
                        EnableUnusualCharactersSafetyTips        = [bool]($_.EnableUnusualCharactersSafetyTips ?? $false)
                        EnableSpoofIntelligence                  = [bool]($_.EnableSpoofIntelligence ?? $false)
                        EnableFirstContactSafetyTips             = [bool]($_.EnableFirstContactSafetyTips ?? $false)
                        EnableUnauthenticatedSender              = [bool]($_.EnableUnauthenticatedSender ?? $false)
                        EnableViaTag                             = [bool]($_.EnableViaTag ?? $false)
                        HonorDmarcPolicy                         = [bool]($_.HonorDmarcPolicy ?? $false)
                        PhishThresholdLevel                      = $_.PhishThresholdLevel
                        TargetedUserProtectionAction             = [string]($_.TargetedUserProtectionAction ?? 'NoAction')
                        TargetedDomainProtectionAction           = [string]($_.TargetedDomainProtectionAction ?? 'NoAction')
                        MailboxIntelligenceProtectionAction      = [string]($_.MailboxIntelligenceProtectionAction ?? 'NoAction')
                        SpoofQuarantineTag                       = [string]($_.SpoofQuarantineTag ?? '')
                        TargetedUsersToProtect                   = @($_.TargetedUsersToProtect ?? @())
                        TargetedDomainsToProtect                 = @($_.TargetedDomainsToProtect ?? @())
                    }
                })
                Rules = @($apRules | ForEach-Object {
                    @{
                        Name             = [string]$_.Name
                        AntiPhishPolicy  = [string]$_.AntiPhishPolicy
                        State            = [string]$_.State
                        Priority         = $_.Priority
                        RecipientDomainIs = @(Get-TPObjectField -Item $_ -Key 'RecipientDomainIs' -Default @())
                        SentTo            = @(Get-TPObjectField -Item $_ -Key 'SentTo' -Default @())
                        SentToMemberOf    = @(Get-TPObjectField -Item $_ -Key 'SentToMemberOf' -Default @())
                        HasExceptions     = [bool]@(@(Get-TPObjectField -Item $_ -Key 'ExceptIfSentTo' -Default @()) + @(Get-TPObjectField -Item $_ -Key 'ExceptIfSentToMemberOf' -Default @()) + @(Get-TPObjectField -Item $_ -Key 'ExceptIfRecipientDomainIs' -Default @()) | Where-Object { $_ }).Count

                    }
                })
            }
        } catch {
            $result.Data['AntiPhishing'] = @{ Available = $false; Error = (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline) }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Defender-AntiPhishing' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Priority accounts (DEF-4.4) ───────────────────────────────────
        # Readable, and documented as such: Microsoft's "Manage and monitor
        # priority accounts" lists `Get-User -IsVIP` as the way to list them,
        # and "Configure and review priority account protection" gives
        # `Get-EmailTenantSettings` EnablePriorityAccountProtection as the
        # Defender for Office 365 Plan 2 switch. Two facts, read separately:
        # the tag is per user and the switch is per tenant (on by default), and
        # a tenant without Plan 2, or an older module, may refuse the second
        # read while the first works, so the second never fails the first.
        # Get-User also exists in the Security & Compliance session, so it is
        # pinned to Exchange Online like Get-Recipient.
        try {
            $getUserCmd = (Get-TPExoCommand -Name 'Get-User' -Session ExchangeOnline).Command
            if (-not $getUserCmd) { throw (Format-TPMissingCmdletMessage -Name 'Get-User' -Session ExchangeOnline) }
            $vips = @(& $getUserCmd -IsVIP -ResultSize Unlimited -ErrorAction Stop | Where-Object { $null -ne $_ })
            $accounts = @($vips | ForEach-Object {
                [ordered]@{
                    DisplayName       = [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '')
                    UserPrincipalName = [string](Get-TPObjectField -Item $_ -Key 'UserPrincipalName' -Default '')
                    RecipientType     = [string](Get-TPObjectField -Item $_ -Key 'RecipientTypeDetails' -Default '')
                }
            })
            $protRead = $false; $protEnabled = $null; $protError = ''
            try {
                $etsCmd = (Get-TPExoCommand -Name 'Get-EmailTenantSettings' -Session ExchangeOnline).Command
                if (-not $etsCmd) { throw (Format-TPMissingCmdletMessage -Name 'Get-EmailTenantSettings' -Session ExchangeOnline) }
                $ets = @(& $etsCmd -ErrorAction Stop | Where-Object { $null -ne $_ }) | Select-Object -First 1
                $raw = Get-TPObjectField -Item $ets -Key 'EnablePriorityAccountProtection' -Default $null
                if ($raw -is [bool]) { $protEnabled = $raw; $protRead = $true }
                elseif ([string]$raw -in @('True', 'False')) { $protEnabled = ([string]$raw -eq 'True'); $protRead = $true }
                else { $protError = 'EnablePriorityAccountProtection was not returned' }
            } catch {
                $protError = (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
                $nestedFailed.Add('PriorityAccountProtection')
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Defender-PriorityAccountProtection' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
                }
            }
            $result.Data['PriorityAccounts'] = @{
                Available         = $true
                Count             = $accounts.Count
                Accounts          = $accounts
                ProtectionRead    = $protRead
                ProtectionEnabled = $protEnabled
                ProtectionError   = $protError
            }
        } catch {
            $result.Data['PriorityAccounts'] = @{ Available = $false; Error = (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline) }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Defender-PriorityAccounts' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── User reported settings (TMS-5.6, CIS 8.6.1) ──────────────────
        # Get-ReportSubmissionPolicy holds where user-reported email and Teams
        # messages go (Microsoft Learn, "User reported settings in Microsoft
        # Teams" and Set-ReportSubmissionPolicy). Its own section: a refused or
        # absent cmdlet leaves it unread (Available = $false, reason kept),
        # never "not configured". A tenant that returns no policy is recorded
        # as Exists = $false, which the evaluator reports. Pinned to Exchange
        # Online, where Microsoft documents the cmdlet.
        try {
            $rspCmd = (Get-TPExoCommand -Name 'Get-ReportSubmissionPolicy' -Session ExchangeOnline).Command
            if (-not $rspCmd) { throw (Format-TPMissingCmdletMessage -Name 'Get-ReportSubmissionPolicy' -Session ExchangeOnline) }
            $rsp = @(& $rspCmd -ErrorAction Stop | Where-Object { $null -ne $_ }) | Select-Object -First 1
            # A switch is True/False (bool, or the string form); anything else is not read ($null).
            $rspBool = { param([string] $k)
                $v = Get-TPObjectField -Item $rsp -Key $k -Default $null
                if ($v -is [bool]) { $v } elseif ([string]$v -in @('True', 'False')) { [string]$v -eq 'True' } else { $null } }
            # An address list: $null when the property was not returned, else the non-blank entries.
            $rspList = { param([string] $k)
                if (-not (Test-TPFieldPresent -Item $rsp -Key $k)) { return $null }
                ,@(@(Get-TPObjectField -Item $rsp -Key $k -Default @()) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [string]$_ }) }
            if ($null -eq $rsp) {
                $result.Data['ReportSubmissionPolicy'] = @{ Available = $true; Exists = $false }
            } else {
                $result.Data['ReportSubmissionPolicy'] = @{
                    Available                                   = $true
                    Exists                                      = $true
                    Identity                                    = [string](Get-TPObjectField -Item $rsp -Key 'Identity' -Default '')
                    ReportJunkToCustomizedAddress               = (& $rspBool 'ReportJunkToCustomizedAddress')
                    ReportNotJunkToCustomizedAddress            = (& $rspBool 'ReportNotJunkToCustomizedAddress')
                    ReportPhishToCustomizedAddress              = (& $rspBool 'ReportPhishToCustomizedAddress')
                    ReportJunkAddresses                         = (& $rspList 'ReportJunkAddresses')
                    ReportNotJunkAddresses                      = (& $rspList 'ReportNotJunkAddresses')
                    ReportPhishAddresses                        = (& $rspList 'ReportPhishAddresses')
                    ReportChatMessageEnabled                    = (& $rspBool 'ReportChatMessageEnabled')
                    ReportChatMessageToCustomizedAddressEnabled = (& $rspBool 'ReportChatMessageToCustomizedAddressEnabled')
                    ReportChatMessageAddresses                  = (& $rspList 'ReportChatMessageAddresses')
                }
            }
        } catch {
            $result.Data['ReportSubmissionPolicy'] = @{ Available = $false; Error = (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline) }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Defender-ReportSubmissionPolicy' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Preset security policy rules ──────────────────────────────────
        # Standard / Strict presets are switched on and scoped by these rules
        # (EOP = anti-spam/anti-phish/anti-malware, ATP = Safe Links /
        # Safe Attachments). A preset POLICY object stays after the preset is
        # turned off, so its presence says nothing; the rule State does.
        $result.Data['PresetRules'] = @{ Available = $false; EOP = @(); ATP = @(); ATPRead = $false }
        try {
            $mkPr = { param($r) @{
                Name = [string](Get-TPObjectField -Item $r -Key 'Name' -Default '')
                State = [string](Get-TPObjectField -Item $r -Key 'State' -Default '')
                RecipientDomainIs = @(@(Get-TPObjectField -Item $r -Key 'RecipientDomainIs' -Default @()) | Where-Object { $_ })
                SentTo = @(@(Get-TPObjectField -Item $r -Key 'SentTo' -Default @()) | Where-Object { $_ })
                SentToMemberOf = @(@(Get-TPObjectField -Item $r -Key 'SentToMemberOf' -Default @()) | Where-Object { $_ })
                # WHO the preset does not apply to: the exclusions, by identity, so a reader (and the
                # coverage judgment) can see them instead of a bare HasExceptions flag.
                ExceptIfSentTo = @(@(Get-TPObjectField -Item $r -Key 'ExceptIfSentTo' -Default @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
                ExceptIfSentToMemberOf = @(@(Get-TPObjectField -Item $r -Key 'ExceptIfSentToMemberOf' -Default @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
                ExceptIfRecipientDomainIs = @(@(Get-TPObjectField -Item $r -Key 'ExceptIfRecipientDomainIs' -Default @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
                HasExceptions = [bool]@(@(Get-TPObjectField -Item $r -Key 'ExceptIfSentTo' -Default @()) + @(Get-TPObjectField -Item $r -Key 'ExceptIfSentToMemberOf' -Default @()) + @(Get-TPObjectField -Item $r -Key 'ExceptIfRecipientDomainIs' -Default @()) | Where-Object { $_ }).Count } }
            $eop = @(Get-EOPProtectionPolicyRule -ErrorAction Stop)
            $atp = @()
            # ATPRead says whether the Defender for Office 365 rules were asked for at all: an
            # empty ATP list from a session without the cmdlet is "not read", never "no rule".
            $atpRead = $false
            if (Get-Command Get-ATPProtectionPolicyRule -ErrorAction SilentlyContinue) { $atp = @(Get-ATPProtectionPolicyRule -ErrorAction Stop); $atpRead = $true }
            $result.Data['PresetRules'] = @{ Available = $true; EOP = @($eop | ForEach-Object { & $mkPr $_ }); ATP = @($atp | ForEach-Object { & $mkPr $_ }); ATPRead = $atpRead }
        } catch {
            $result.Data['PresetRules'] = @{ Available = $false; EOP = @(); ATP = @(); ATPRead = $false; Error = (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline) }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Defender-PresetRules' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Malware Filter ────────────────────────────────────────────────
        try {
            $mfPolicies = @(Get-MalwareFilterPolicy -ErrorAction Stop)
            # Which policies are actually applied (an enabled rule) decides who the
            # attachment filter covers; a policy that exists but applies to nobody
            # protects nobody. A failed rule read leaves Rules $null, never an empty
            # list, so the evaluator cannot mistake it for "no custom rules".
            $mfRules = $null
            try { $mfRules = @(Get-MalwareFilterRule -ErrorAction Stop) } catch {
                $nestedFailed.Add('MalwareFilterRules')
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Defender-MalwareFilterRules' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
                }
            }

            $result.Data['MalwareFilter'] = @{
                Available = $true
                Rules     = $(if ($null -eq $mfRules) { $null } else { @($mfRules | ForEach-Object {
                    @{
                        Name              = [string]$_.Name
                        MalwareFilterPolicy = [string](Get-TPObjectField -Item $_ -Key 'MalwareFilterPolicy' -Default '')
                        State             = [string](Get-TPObjectField -Item $_ -Key 'State' -Default '')
                        Priority          = (Get-TPObjectField -Item $_ -Key 'Priority' -Default $null)
                        RecipientDomainIs = @(Get-TPObjectField -Item $_ -Key 'RecipientDomainIs' -Default @())
                        SentTo            = @(Get-TPObjectField -Item $_ -Key 'SentTo' -Default @())
                        SentToMemberOf    = @(Get-TPObjectField -Item $_ -Key 'SentToMemberOf' -Default @())
                        HasExceptions     = [bool]@(@(Get-TPObjectField -Item $_ -Key 'ExceptIfSentTo' -Default @()) + @(Get-TPObjectField -Item $_ -Key 'ExceptIfSentToMemberOf' -Default @()) + @(Get-TPObjectField -Item $_ -Key 'ExceptIfRecipientDomainIs' -Default @()) | Where-Object { $_ })
                    }
                }) })
                Policies  = @($mfPolicies | ForEach-Object {
                    @{
                        Name                     = [string]$_.Name
                        RecommendedPolicyType    = [string](Get-TPObjectField -Item $_ -Key 'RecommendedPolicyType' -Default '')
                        IsDefault                = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsDefault' -Default $null)
                        EnableFileFilter         = [bool]($_.EnableFileFilter ?? $false)
                        ZapEnabled               = (Get-TPObjectField -Item $_ -Key 'ZapEnabled' -Default $null)
                        FileTypes                = @($_.FileTypes ?? @())
                        Action                   = [string](Get-TPObjectField -Item $_ -Key 'Action' -Default 'DeleteAttachmentAndUseDefaultAlertText')
                        EnableInternalSenderAdminNotifications = [bool]($_.EnableInternalSenderAdminNotifications ?? $false)
                        # DEF-6.1 (CIS 2.1.3): the address the internal-sender notification goes to.
                        InternalSenderAdminAddress = $($adm = [string](Get-TPObjectField -Item $_ -Key 'InternalSenderAdminAddress' -Default ''); if ($adm) { $adm } else { $null })
                    }
                })
                FileFilterEnabledCount = @($mfPolicies | Where-Object { $_.EnableFileFilter }).Count
                # Results files written before DEF-6.1 carry no InternalSenderAdminAddress;
                # this marks that the address was read (an empty one is $null above).
                AdminAddressRead = $true
            }
        } catch {
            $result.Data['MalwareFilter'] = @{ Available = $false; Error = (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline) }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Defender-MalwareFilter' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── ZAP for Microsoft Teams — DEF-6.4 (CIS 2.4.4) ─────────────────
        # One Teams protection policy per organization (ZapEnabled); its rule
        # holds the recipient exceptions. Defender for Office 365 Plan 1 or 2.
        # A failed rule read leaves Rules $null, never an empty list.
        try {
            $tpPolicies = @(Get-TeamsProtectionPolicy -ErrorAction Stop)
            $tpRules = $null
            try { $tpRules = @(Get-TeamsProtectionPolicyRule -ErrorAction Stop) } catch {
                $nestedFailed.Add('TeamsProtectionRules')
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Defender-TeamsProtectionRule' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
                }
            }
            $strs = { param($o, $k) @(@(Get-TPObjectField -Item $o -Key $k -Default @()) | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
            $result.Data['TeamsProtection'] = @{
                Available = $true
                Policies  = @($tpPolicies | ForEach-Object {
                    @{
                        Name       = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                        ZapEnabled = (Get-TPObjectField -Item $_ -Key 'ZapEnabled' -Default $null)
                    }
                })
                Rules     = $(if ($null -eq $tpRules) { $null } else { @($tpRules | ForEach-Object {
                    @{
                        Name                      = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                        ExceptIfSentTo            = @(& $strs $_ 'ExceptIfSentTo')
                        ExceptIfSentToMemberOf    = @(& $strs $_ 'ExceptIfSentToMemberOf')
                        ExceptIfRecipientDomainIs = @(& $strs $_ 'ExceptIfRecipientDomainIs')
                    }
                }) })
            }
        } catch {
            $result.Data['TeamsProtection'] = @{ Available = $false; Error = (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline) }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Defender-TeamsProtection' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        # ── Attack Simulation Training campaigns — DEF-4.6 ────────────────
        # Graph endpoint (not an EXO cmdlet): needs AttackSimulation.Read.All
        # (v4.13 re-consent) and Defender for Office 365 P2. GLOBAL CLOUD ONLY —
        # US Gov L4/L5/DoD and China 21Vianet return 404. Caught either way so
        # AttackSimulations stays Available=$false and the evaluator routes to
        # NotApplicable in those clouds, never a false Gap.
        try {
            if (Get-Command Invoke-TPGraphRequest -ErrorAction SilentlyContinue) {
                # Paged: counting launched campaigns from the first 100 alone
                # could report none launched on a tenant with a long history.
                $simRows = @(Get-TPGraphAllPages `
                    -Uri 'https://graph.microsoft.com/v1.0/security/attackSimulation/simulations?$top=100')
                $sims = @($simRows | ForEach-Object {
                    @{
                        DisplayName    = [string]($_.displayName ?? '')
                        Status         = [string]($_.status ?? 'unknown')
                        AttackType     = [string]($_.attackType ?? 'unknown')
                        LaunchDateTime = [string]($_.launchDateTime ?? '')
                        IsAutomated    = [bool]($_.isAutomated ?? $false)
                    }
                })
                $result.Data['AttackSimulations'] = @{
                    Available = $true
                    Count     = $sims.Count
                    Simulations = $sims
                    # A launched/completed campaign — anything past draft — proves a
                    # real training program, not just a saved draft.
                    # 'scheduled' has not run yet: nobody has been tested.
                    LaunchedCount = @($sims | Where-Object { $_.Status -in @('running','succeeded','completed') }).Count
                    ScheduledCount = @($sims | Where-Object { $_.Status -eq 'scheduled' }).Count
                }
            } else {
                $result.Data['AttackSimulations'] = @{ Available = $false; Error = 'Graph proxy unavailable' }
            }
        } catch {
            $result.Data['AttackSimulations'] = @{ Available = $false; Error = (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline) }
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Defender-AttackSimulations' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
            }
        }

        $result.Success = $true
        # Data.SectionStatus: each read below leaves Available = $true only when it
        # completed (every catch sets $false), and a nested read is named only when
        # it fails. Published so a consumer can tell which reads failed (coverage
        # alone cannot), and coverage is derived from it, never a literal Collected:
        # Success is true even when every read failed.
        # TP.CoverageFromSections.Tests.ps1 holds this list to the keys the
        # collector writes.
        $reads = [ordered]@{}
        foreach ($k in @('SafeAttachments', 'SafeLinks', 'AtpPolicyForO365', 'AntiPhishing', 'PriorityAccounts',
                         'ReportSubmissionPolicy', 'PresetRules', 'MalwareFilter', 'TeamsProtection', 'AttackSimulations')) {
            $reads[$k] = if ((Get-TPObjectField -Item $result.Data[$k] -Key 'Available' -Default $null) -eq $true) { 'Collected' } else { 'Failed' }
        }
        foreach ($k in $nestedFailed) { $reads[$k] = 'Failed' }
        $result.Data.SectionStatus = $reads
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            $cov = Get-TPSectionCoverageStatus -SectionStatus $reads
            Register-TPCoverage -Family 'Defender' -Status $cov.Status -Note $cov.Note
        }

    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'Defender-Collector' -Message (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
        }
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            Register-TPCoverage -Family 'Defender' -Status 'Failed' -Note (Get-TPErrorRecordMessage -ErrorRecord $_ -Session ExchangeOnline)
        }
    }

    if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) {
        Set-TPRawData -Key 'Defender-Policies' -Data $result
    }
    return $result
}
