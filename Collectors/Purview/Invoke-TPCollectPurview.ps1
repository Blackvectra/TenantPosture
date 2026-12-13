#Requires -Version 7.6
#
# Invoke-TPCollectPurview.ps1
# Collects Purview audit retention, DLP policy state, and retention configuration.
#
# READ-ONLY. Uses IPPS session (already established by Connect-TPServices) for
# DLP and retention. Audit retention queried via Get-AdminAuditLogConfig.
#
# Required session: IPPSSession (Connect-IPPSSession).
#
# NIST SP 800-53: AU-11 (audit retention), MP-7 (media use), AC-4 (info flow)
# MITRE ATT&CK:   T1562.008 (Impair Defenses: Disable Cloud Logs), T1530 (Cloud Storage)
#

function Invoke-TPCollectPurview {
    [CmdletBinding()] param()
    $result = @{
        CollectorId = 'Purview'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success = $false
        Data    = @{
            AuditConfig         = $null
            # $null until read: an unread switch is unknown, never "off".
            UnifiedAuditEnabled = $null
            DLPPolicies         = @()
            # DLP RULES, not policies. Sensitive information types are defined on
            # the rule (ContentContainsSensitiveInformation), never on the parent
            # policy — Get-DlpCompliancePolicy exposes no SIT field at all. DEF-4.2
            # previously read $policy.SensitiveInfoTypes, which does not exist, so
            # it could only ever throw under StrictMode or report a false Gap.
            DLPRules            = @()
            RetentionPolicies   = @()
            # Get-AppRetentionCompliancePolicy: the newer locations, among them
            # "Microsoft Copilot experiences" (Applications User:M365Copilot).
            AppRetentionPolicies = @()
            SensitivityLabels   = @()
            # Alert POLICY configuration (Get-ProtectionAlert), not fired alerts.
            # EXO-ConnectionFilter separately collects /security/alerts_v2, which
            # is the list of alerts that have triggered — a different question
            # from whether anyone is configured to be told when they do.
            ProtectionAlerts    = @()
            # Per-section outcome: an empty list means "no alert policies
            # configured" (or "no DLP policies", "no retention policies", etc.)
            # only when the query actually ran. Without a status entry per
            # section, a failed query and a genuinely empty tenant are
            # indistinguishable and the evaluators would report a confident
            # Gap/Partial either way — see CLAUDE.md "Empty is not clean".
            # Read by PVW-4.2 / 2.6 / 4.3 / 4.4 / 2.2 / 2.3. These evaluators
            # existed before anything collected their data, so they could
            # never produce a verdict (PVW-4.3 even scored a false Partial —
            # "labels defined but none published" — from the missing list).
            AuditRetentionPolicies  = @()
            AutoLabelPolicies       = @()
            LabelPolicies           = @()
            RetentionLabels         = @()
            CommCompliancePolicies  = @()
            # Communication compliance RULES (PVW-2.2): which locations each
            # policy's rule captures, read from the rule XML, so a policy is
            # credited for Copilot interactions only when its rule names them.
            CommComplianceRules     = @()
            InformationBarriersMode = $null
            # The reason a section failed, by section name, so the finding that
            # depends on it can say what to fix (Get-TPSectionNotCollectedDetail).
            SectionErrors       = @{}
            SectionStatus       = @{
                AuditConfig       = 'NotRun'
                DLPPolicies       = 'NotRun'
                DLPRules          = 'NotRun'
                RetentionPolicies = 'NotRun'
                AppRetentionPolicies = 'NotRun'
                SensitivityLabels = 'NotRun'
                ProtectionAlerts  = 'NotRun'
                AuditRetentionPolicies  = 'NotRun'
                AutoLabelPolicies       = 'NotRun'
                LabelPolicies           = 'NotRun'
                RetentionLabels         = 'NotRun'
                CommCompliancePolicies  = 'NotRun'
                CommComplianceRules     = 'NotRun'
                InformationBarriersMode = 'NotRun'
            }
        }
    }

    try {
        # Audit configuration
        # Must run in the EXCHANGE ONLINE session: Microsoft documents
        # UnifiedAuditLogIngestionEnabled as always False in Security &
        # Compliance PowerShell, and an unqualified call here resolves to the
        # Purview session (connected last). See Lib/Get-TPExoCommand.ps1.
        $auditCmd = Get-TPExoCommand -Name 'Get-AdminAuditLogConfig' -Session ExchangeOnline
        if ($auditCmd.Command) {
            try {
                $audit = & $auditCmd.Command -ErrorAction Stop
                if ($audit) {
                    # Each switch is True, False or $null (not returned): an
                    # unread switch is unknown, never "off".
                    $result.Data.AuditConfig = @{
                        UnifiedAuditLogIngestionEnabled = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $audit -Key 'UnifiedAuditLogIngestionEnabled' -Default $null)
                        AdminAuditLogEnabled            = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $audit -Key 'AdminAuditLogEnabled' -Default $null)
                        AdminAuditLogAgeLimit           = [string](Get-TPObjectField -Item $audit -Key 'AdminAuditLogAgeLimit' -Default '')
                        # ExchangeOnline / SecurityCompliance / Unknown. A False
                        # read from anything but ExchangeOnline is not evidence.
                        Source                          = $auditCmd.Source
                    }
                    $result.Data.UnifiedAuditEnabled = $result.Data.AuditConfig.UnifiedAuditLogIngestionEnabled
                }
                $result.Data.SectionStatus.AuditConfig = 'Collected'
            } catch {
                $result.Data.SectionStatus.AuditConfig = 'Failed'
                $result.Data.SectionErrors.AuditConfig = [string]$_.Exception.Message
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Purview-Audit' -Message $_.Exception.Message
                }
            }
        }

        # DLP policies
        if (Get-Command Get-DlpCompliancePolicy -ErrorAction SilentlyContinue) {
            try {
                $dlp = Get-DlpCompliancePolicy -ErrorAction Stop
                if ($dlp) {
                    $result.Data.DLPPolicies = @($dlp | ForEach-Object {
                        @{
                            Name       = $_.Name
                            Enabled    = ($_.Mode -eq 'Enable')
                            Mode       = [string]$_.Mode
                            # Microsoft returns 'Exchange, SharePoint, EndpointDevices' — comma AND
                            # space. Untrimmed, ' EndpointDevices' never matched: DEF-4.5 said
                            # 'No Endpoint DLP' and PVW-2.5 called covered workloads missing.
                            Workloads  = @(if ($_.Workload) { @(([string]$_.Workload) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) })
                            # Who each workload is scoped to (All, or named mailboxes/sites/teams) and what is excluded.
                            Locations  = (Get-TPDlpLocationScope -Policy $_)
                            # EnforcementPlanes names where the policy is enforced; Microsoft's Copilot
                            # policy carries CopilotExperiences (New-DlpCompliancePolicy, example 4).
                            # PlanesRead says whether the property was returned at all.
                            PlanesRead        = ($null -ne $_.PSObject.Properties['EnforcementPlanes'])
                            EnforcementPlanes = @(@(Get-TPObjectField -Item $_ -Key 'EnforcementPlanes' -Default @()) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { [string]$_ })
                        }
                    })
                }
                $result.Data.SectionStatus.DLPPolicies = 'Collected'
            } catch {
                $result.Data.SectionStatus.DLPPolicies = 'Failed'
                $result.Data.SectionErrors.DLPPolicies = [string]$_.Exception.Message
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Purview-DLP' -Message $_.Exception.Message
                }
            }
        }

        # DLP rules — carries the sensitive information types (DEF-4.2).
        if (Get-Command Get-DlpComplianceRule -ErrorAction SilentlyContinue) {
            try {
                $rules = Get-DlpComplianceRule -ErrorAction Stop
                $result.Data.DLPRules = @($rules | ForEach-Object {
                    $r = $_
                    # ContentContainsSensitiveInformation is an array of hashtables,
                    # each naming one SIT. Read every field through Get-TPObjectField:
                    # rule shape varies by workload and StrictMode is active.
                    # Flat entries AND grouped conditions (template rules such as HIPAA nest the types).
                    $sitNames = @(Get-TPDlpSensitiveTypeNames -Conditions (Get-TPObjectField -Item $r -Key 'ContentContainsSensitiveInformation' -Default @()))
                    # Endpoint DLP actions (Print, RemovableMedia, CopyPaste ... set to Audit, Block,
                    # Warn or Ignore) are in EndpointDlpRestrictions, not BlockAccess (DEF-4.5).
                    # $null when the property was not returned at all (not read); a property
                    # returned empty or null is an empty list (no endpoint restriction returned).
                    # (Assigned in statements: an if-expression would unroll a one- or zero-entry list.)
                    $edr = $null
                    if (Test-TPFieldPresent -Item $r -Key 'EndpointDlpRestrictions') {
                        $edr = @(ConvertTo-TPEndpointDlpRestrictions -Restrictions (Get-TPObjectField -Item $r -Key 'EndpointDlpRestrictions' -Default $null))
                    }
                    @{
                        Name             = [string](Get-TPObjectField -Item $r -Key 'Name'             -Default '')
                        ParentPolicyName = [string](Get-TPObjectField -Item $r -Key 'ParentPolicyName' -Default '')
                        # $null when not returned: unknown, never read as on or off.
                        Disabled         = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'Disabled' -Default $null)
                        # Enforcement: $null when the property is not returned (never assumed to block).
                        BlockAccess      = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'BlockAccess' -Default $null)
                        SensitiveInfoTypes = @($sitNames)
                        EndpointDlpRestrictions = $edr
                    }
                })
                $result.Data.SectionStatus.DLPRules = 'Collected'
            } catch {
                $result.Data.SectionStatus.DLPRules = 'Failed'
                $result.Data.SectionErrors.DLPRules = [string]$_.Exception.Message
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Purview-DLPRules' -Message $_.Exception.Message
                }
            }
        }

        # Retention policies
        if (Get-Command Get-RetentionCompliancePolicy -ErrorAction SilentlyContinue) {
            try {
                # Microsoft: Workload "shows all workloads ... It doesn't show the actual workload on
                # which the policy is applied", and -DistributionDetail returns "accurate values for
                # the DistributionStatus and *Location properties". PVW-2.5 judges the locations, so
                # they are kept only when read with -DistributionDetail (LocationsRead).
                $retCmd = Get-Command Get-RetentionCompliancePolicy -ErrorAction Stop
                $retArgs = @{ ErrorAction = 'Stop' }
                $retParams = $retCmd.Parameters
                $withDetail = [bool]($retParams -and $retParams.ContainsKey('DistributionDetail'))
                if ($withDetail) { $retArgs['DistributionDetail'] = $true }
                $ret = & $retCmd @retArgs
                if ($ret) {
                    $result.Data.RetentionPolicies = @($ret | Where-Object { $_ } | ForEach-Object {
                        $rp = $_
                        $en = Get-TPObjectField -Item $rp -Key 'Enabled' -Default $null
                        $wl = [string](Get-TPObjectField -Item $rp -Key 'Workload' -Default '')
                        @{
                            Name          = [string](Get-TPObjectField -Item $rp -Key 'Name' -Default '')
                            Enabled       = $(if ($null -eq $en) { $null } else { [bool]$en })
                            Workloads     = @(if ($wl) { @($wl -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) })
                            LocationsRead = $withDetail
                            Locations     = (Get-TPRetentionPolicyLocations -Policy $rp)
                        }
                    })
                }
                $result.Data.SectionStatus.RetentionPolicies = 'Collected'
            } catch {
                $result.Data.SectionStatus.RetentionPolicies = 'Failed'
                $result.Data.SectionErrors.RetentionPolicies = [string]$_.Exception.Message
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Purview-Retention' -Message $_.Exception.Message
                }
            }
        }

        # App retention policies (the newer locations). Microsoft: Copilot interactions
        # are retained by a policy on the "Microsoft Copilot experiences" location,
        # which only the *-AppRetentionCompliance* cmdlets read; from 2027-01-15 the
        # older "Teams chats and Copilot interactions" policies cover Teams only.
        # https://learn.microsoft.com/purview/retention-cmdlets
        # https://learn.microsoft.com/purview/create-retention-policies
        if (Get-Command Get-AppRetentionCompliancePolicy -ErrorAction SilentlyContinue) {
            try {
                $appRet = @(Get-AppRetentionCompliancePolicy -ErrorAction Stop)
                $result.Data.AppRetentionPolicies = @($appRet | Where-Object { $_ } | ForEach-Object {
                    $ap = $_
                    $en = Get-TPObjectField -Item $ap -Key 'Enabled' -Default $null
                    # $null when the property was not returned: not read, never "no application".
                    # Assigned outside a subexpression so a returned empty list stays an empty
                    # list ($(...) unrolls @() to $null, which would read as "not read").
                    $apps = $null
                    if (Test-TPFieldPresent -Item $ap -Key 'Applications') {
                        $apps = @(@(Get-TPObjectField -Item $ap -Key 'Applications' -Default @()) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { [string]$_ })
                    }
                    @{
                        Name         = [string](Get-TPObjectField -Item $ap -Key 'Name' -Default '')
                        Enabled      = $(if ($null -eq $en) { $null } else { ConvertTo-TPTriStateBool $en })
                        Applications = $apps
                    }
                })
                $result.Data.SectionStatus.AppRetentionPolicies = 'Collected'
            } catch {
                $result.Data.SectionStatus.AppRetentionPolicies = 'Failed'
                $result.Data.SectionErrors.AppRetentionPolicies = [string]$_.Exception.Message
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Purview-AppRetention' -Message $_.Exception.Message
                }
            }
        }

        # Sensitivity labels
        if (Get-Command Get-Label -ErrorAction SilentlyContinue) {
            try {
                $labels = Get-Label -ErrorAction Stop
                if ($labels) {
                    $result.Data.SensitivityLabels = @($labels | ForEach-Object {
                        @{
                            Name        = $_.Name
                            DisplayName = $_.DisplayName
                            IsValid     = [bool]$_.IsValid
                        }
                    })
                }
                $result.Data.SectionStatus.SensitivityLabels = 'Collected'
            } catch {
                $result.Data.SectionStatus.SensitivityLabels = 'Failed'
                $result.Data.SectionErrors.SensitivityLabels = [string]$_.Exception.Message
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Purview-Labels' -Message $_.Exception.Message
                }
            }
        }

        # Alert policies (Purview / Defender alert configuration).
        # NotifyUser is the list of recipients emailed when the policy fires; an
        # enabled policy with an empty NotifyUser raises an alert nobody is told
        # about, which is the failure mode DEF-3.4 exists to catch.
        if (Get-Command Get-ProtectionAlert -ErrorAction SilentlyContinue) {
            try {
                $alerts = Get-ProtectionAlert -ErrorAction Stop
                # Read every field through Get-TPObjectField rather than direct
                # property access. Set-StrictMode -Version Latest is active
                # module-wide, and under it referencing a property the object
                # does not have THROWS before a ?? default can apply. The exact
                # shape of Get-ProtectionAlert output is not guaranteed across
                # tenants and module versions, so a single missing field would
                # otherwise abort the whole section and silently disable
                # DEF-3.4 / DEF-4.3 / EXO-3.4.
                $result.Data.ProtectionAlerts = @($alerts | ForEach-Object {
                    $a = $_
                    @{
                        Name         = [string](Get-TPObjectField -Item $a -Key 'Name'       -Default '')
                        Category     = [string](Get-TPObjectField -Item $a -Key 'Category'   -Default '')
                        Severity     = [string](Get-TPObjectField -Item $a -Key 'Severity'   -Default '')
                        # $null when not returned: neither enabled nor turned off.
                        Disabled     = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $a -Key 'Disabled' -Default $null)
                        NotifyUser   = @(       Get-TPObjectField -Item $a -Key 'NotifyUser' -Default @())
                        ThreatType   = [string](Get-TPObjectField -Item $a -Key 'ThreatType' -Default '')
                        Operation    = @(       Get-TPObjectField -Item $a -Key 'Operation'  -Default @())
                    }
                })
                $result.Data.SectionStatus.ProtectionAlerts = 'Collected'
            } catch {
                $result.Data.SectionStatus.ProtectionAlerts = 'Failed'
                $result.Data.SectionErrors.ProtectionAlerts = [string]$_.Exception.Message
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Purview-ProtectionAlerts' -Message $_.Exception.Message
                }
            }
        }

        # A section above whose cmdlet the session did not export never ran.
        # It stays NotRun (nothing was attempted, so nothing failed), and the
        # reason goes into SectionErrors in the one missing-cmdlet wording, so
        # the finding that depends on it can say which cmdlet was absent
        # (Get-TPSectionNotCollectedDetail) instead of only "not collected".
        $guarded = [ordered]@{
            AuditConfig          = @('Get-AdminAuditLogConfig', 'ExchangeOnline')
            DLPPolicies          = @('Get-DlpCompliancePolicy', 'SecurityCompliance')
            DLPRules             = @('Get-DlpComplianceRule', 'SecurityCompliance')
            RetentionPolicies    = @('Get-RetentionCompliancePolicy', 'SecurityCompliance')
            AppRetentionPolicies = @('Get-AppRetentionCompliancePolicy', 'SecurityCompliance')
            SensitivityLabels    = @('Get-Label', 'SecurityCompliance')
            ProtectionAlerts     = @('Get-ProtectionAlert', 'SecurityCompliance')
        }
        foreach ($section in $guarded.Keys) {
            if ($result.Data.SectionStatus[$section] -ne 'NotRun' -or $result.Data.SectionErrors.ContainsKey($section)) { continue }
            $result.Data.SectionErrors[$section] = Format-TPMissingCmdletMessage -Name $guarded[$section][0] -Session $guarded[$section][1] -Section $section
        }

        # ── Security & Compliance sections added in v4.14.0 ──────────────────
        # Each runs only when its cmdlet resolves to the Security & Compliance
        # session (Get-SupervisoryReviewPolicyV2 also exists, non-functional,
        # in Exchange Online), and records Collected / Failed on its own so a
        # failed query is never read as "none configured".
        $scc = {
            param([string] $Section, [string] $Cmdlet, [scriptblock] $Project, [hashtable] $Params = @{})
            $cmd = Get-TPExoCommand -Name $Cmdlet -Session SecurityCompliance
            # Not resolvable in the Security & Compliance session is a failed
            # section, logged by name. Returning silently left it NotRun, and
            # six controls reported "not collected" with nothing in Exceptions
            # to say why.
            if (-not $cmd.Command -or $cmd.Source -eq 'ExchangeOnline') {
                $result.Data.SectionStatus[$Section] = 'Failed'
                    # Microsoft exposes each Security & Compliance cmdlet only to accounts holding the role that
                    # grants it, so when the session works (other sections collected) a single absent cmdlet
                    # usually means a missing Purview role, not a tool fault. Stated as a likely cause, not proven.
                $hint = if (-not $cmd.Command) { ' The session itself works if other Purview sections collected; Microsoft exposes each cmdlet only to accounts holding the role that grants it, so this usually means the signed-in account lacks that Purview role (for example Information Protection or Compliance Administrator). Check with: Get-Command ' + $Cmdlet + ' in the Security & Compliance session.' } else { '' }
                $why = if (-not $cmd.Command) { Format-TPMissingCmdletMessage -Name $Cmdlet -Session SecurityCompliance -Section $Section } else { "$Cmdlet resolved only to the Exchange Online session in the Security & Compliance session, so $Section was not collected." }
                $result.Data.SectionErrors[$Section] = "$why$hint"
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source "Purview-$Section" -Message $result.Data.SectionErrors[$Section]
                }
                return
            }
            try {
                $rows = @(& $cmd.Command @Params -ErrorAction Stop)
                & $Project $rows
                $result.Data.SectionStatus[$Section] = 'Collected'
            } catch {
                $result.Data.SectionStatus[$Section] = 'Failed'
                $result.Data.SectionErrors[$Section] = [string]$_.Exception.Message
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source "Purview-$Section" -Message $_.Exception.Message
                }
            }
        }

        # Audit log retention policies (PVW-4.2). RetentionDuration is an enum
        # (ThreeMonths/SixMonths/NineMonths/TwelveMonths/TenYears); anything
        # else maps to $null days and never counts toward long-term retention.
        # The default policy is not returned by this cmdlet (Microsoft docs).
        # Priority, Operations and UserIds decide whom a policy covers and which
        # policy wins (Learn, "Manage audit log retention policies": a blank
        # Users, Record type or Activities box means all; a lower Priority wins,
        # and every custom policy outranks the default). A field the cmdlet did
        # not return is left out of the row, so "not read" stays apart from
        # "blank" in this and every older results file. UserIds is kept as a
        # count: whom it names is not needed to judge the scope.
        & $scc 'AuditRetentionPolicies' 'Get-UnifiedAuditLogRetentionPolicy' {
            param($rows)
            $days = @{ ThreeMonths = 90; SixMonths = 180; NineMonths = 270; TwelveMonths = 365; TenYears = 3650 }
            $named = { param($o, [string] $k) @(@(Get-TPObjectField -Item $o -Key $k -Default @()) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [string]$_ }) }
            $result.Data.AuditRetentionPolicies = @($rows | Where-Object { $_ } | ForEach-Object {
                $dur = [string](Get-TPObjectField -Item $_ -Key 'RetentionDuration' -Default '')
                $row = [ordered]@{
                    Name              = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    RetentionDuration = $dur
                    RetentionDays     = $(if ($days.ContainsKey($dur)) { $days[$dur] } else { $null })
                    RecordTypes       = @(& $named $_ 'RecordTypes')
                }
                $prio = 0
                if ((Test-TPFieldPresent -Item $_ -Key 'Priority') -and [int]::TryParse([string](Get-TPObjectField -Item $_ -Key 'Priority' -Default ''), [ref]$prio)) { $row.Priority = $prio }
                if (Test-TPFieldPresent -Item $_ -Key 'Operations') { $row.Operations = @(& $named $_ 'Operations') }
                if (Test-TPFieldPresent -Item $_ -Key 'UserIds') { $row.UserCount = @(& $named $_ 'UserIds').Count }
                $row
            })
        }

        # Auto-labeling policies (PVW-2.6). Mode: Enable / TestWithNotifications
        # / TestWithoutNotifications / Disable / PendingDeletion.
        # Enabled is a separate switch (Set-AutoSensitivityLabelPolicy -Enabled), so a policy in
        # Mode Enable can still be turned off; $null when the property is not returned.
        & $scc 'AutoLabelPolicies' 'Get-AutoSensitivityLabelPolicy' {
            param($rows)
            $result.Data.AutoLabelPolicies = @($rows | Where-Object { $_ } | ForEach-Object {
                $en = Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null
                @{
                    Name    = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    Mode    = [string](Get-TPObjectField -Item $_ -Key 'Mode' -Default '')
                    Enabled = $(if ($null -eq $en) { $null } else { [bool]$en })
                }
            })
        }

        # Sensitivity label publishing policies (PVW-4.3).
        & $scc 'LabelPolicies' 'Get-LabelPolicy' {
            param($rows)
            $result.Data.LabelPolicies = @($rows | Where-Object { $_ } | ForEach-Object {
                # The labels the policy publishes; $null when it did not
                # return Labels, which is "not read", never "publishes none"
                # (Get-TPLabelPolicyPublishing counts only a policy listing one).
                $lbl = $null
                if ((Test-TPFieldPresent -Item $_ -Key 'Labels') -and $null -ne $_.Labels) { $lbl = @(@($_.Labels) | Where-Object { $null -ne $_ }) }
                @{
                    Name   = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    Labels = $lbl
                }
            })
        }

        # Retention labels (PVW-4.4). IsRecordLabel marks a records label;
        # Regulatory marks a regulatory record. Each is $null when not returned.
        & $scc 'RetentionLabels' 'Get-ComplianceTag' {
            param($rows)
            $result.Data.RetentionLabels = @($rows | Where-Object { $_ } | ForEach-Object {
                @{
                    Name          = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    IsRecordLabel = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsRecordLabel' -Default $null)
                    Regulatory    = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'Regulatory' -Default $null)
                }
            })
        }

        # Communication compliance policies (PVW-2.2). Guid joins a policy to
        # its rules (a rule's Policy property); ReviewMailbox is where the
        # policy's matches are sent for review. ReviewMailboxRead says whether
        # the property was returned at all, so an absent one is never read as
        # "no review mailbox".
        & $scc 'CommCompliancePolicies' 'Get-SupervisoryReviewPolicyV2' {
            param($rows)
            $result.Data.CommCompliancePolicies = @($rows | Where-Object { $_ } | ForEach-Object {
                $mbxRead = ($null -ne $_.PSObject.Properties['ReviewMailbox'])
                @{
                    Name              = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    Guid              = [string](Get-TPObjectField -Item $_ -Key 'Guid' -Default '')
                    Enabled           = Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null
                    ReviewMailboxRead = $mbxRead
                    ReviewMailbox     = $(if ($mbxRead) { [string](Get-TPObjectField -Item $_ -Key 'ReviewMailbox' -Default '') } else { $null })
                }
            })
        }

        # Communication compliance rules (PVW-2.2). Microsoft's Zero Trust
        # Assessment test 35039 reads the locations a rule captures from the
        # JSON values inside its RuleXml (Workloads, 'Copilot' for Microsoft
        # Copilot interactions); RuleXml is returned only with -IncludeRuleXml.
        # Only the workload names are kept, never the XML (it can carry the
        # reviewed users and keyword lists).
        & $scc 'CommComplianceRules' 'Get-SupervisoryReviewRule' {
            param($rows)
            $result.Data.CommComplianceRules = @($rows | Where-Object { $_ } | ForEach-Object {
                $wl = Get-TPCommComplianceRuleWorkloads -RuleXml ([string](Get-TPObjectField -Item $_ -Key 'RuleXml' -Default ''))
                @{
                    Name        = [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '')
                    Policy      = [string](Get-TPObjectField -Item $_ -Key 'Policy' -Default '')
                    RuleXmlRead = [bool]$wl.Read
                    Workloads   = @($wl.Workloads)
                }
            })
        } @{ IncludeRuleXml = $true }

        # Information barriers mode (PVW-2.3): Legacy / SingleSegment / MultiSegment.
        & $scc 'InformationBarriersMode' 'Get-PolicyConfig' {
            param($rows)
            $mode = [string](Get-TPObjectField -Item @($rows)[0] -Key 'InformationBarrierMode' -Default '')
            if (-not $mode) { throw 'Get-PolicyConfig returned no InformationBarrierMode.' }
            $result.Data.InformationBarriersMode = $mode
        }

        $result.Success = $true
    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'Purview-Collector' -Message $_.Exception.Message
        }
    }

    Set-TPRawData -Key 'Purview' -Data $result
}

# Reads the workloads a communication compliance rule captures from its
# RuleXml, the way Microsoft's Zero Trust Assessment test 35039 does: every
# <value> element whose text is a JSON object or array is parsed and its
# Workloads entries collected. Read is $false when the XML is empty or cannot
# be parsed, so an unread rule is never taken to capture nothing. The XML is
# read with DTD processing prohibited and no resolver.
function Get-TPCommComplianceRuleWorkloads {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string] $RuleXml)
    $out = @{ Read = $false; Workloads = @() }
    if ([string]::IsNullOrWhiteSpace($RuleXml)) { return $out }
    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.ConformanceLevel = [System.Xml.ConformanceLevel]::Fragment
    $doc = [System.Xml.XmlDocument]::new()
    $doc.XmlResolver = $null
    $sr = $null; $xr = $null
    try {
        $sr = [System.IO.StringReader]::new("<root>$RuleXml</root>")
        $xr = [System.Xml.XmlReader]::Create($sr, $settings)
        $doc.Load($xr)
    } catch {
        return $out
    } finally {
        if ($xr) { $xr.Dispose() }
        if ($sr) { $sr.Dispose() }
    }
    $found = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @($doc.GetElementsByTagName('value'))) {
        $text = ([string]$v.InnerText).Trim()
        if ($text -notmatch '^[\{\[]') { continue }
        try { $json = $text | ConvertFrom-Json -ErrorAction Stop } catch { continue }
        foreach ($item in @($json)) {
            foreach ($w in @(Get-TPObjectField -Item $item -Key 'Workloads' -Default @())) {
                if ($null -ne $w -and "$w" -ne '' -and -not $found.Contains([string]$w)) { $found.Add([string]$w) }
            }
        }
    }
    $out.Read = $true
    $out.Workloads = @($found)
    $out
}
