#Requires -Version 7.6
#
# Get-TPAiReadinessEvidence.ps1
#
# Purpose: The one place the AI readiness review's wording of evidence lives
#   (honesty principle 10): the closed set of not-assessed reason codes, each
#   with one fixed sentence; the three gap phrases ("Not licensed", "Not read
#   in this run", "Not checked by this tool"); the sentences the review gives a
#   control with no verdict (the reasons Get-TPAiReadinessReview places a
#   control by); what fixes a read of each raw-data key the review reads, of
#   each collector section a review control reads (and which sections those
#   are), and of the SharePoint shell; and the four-part evidence line every section ends with (Based on, Complete,
#   Not read, Declared). Appendix B is built from those lines, so the two
#   cannot disagree.
#
#   No free text reaches the review through this function: a reason is a code
#   from the closed set, a gap is one of three phrases, and the only values a
#   caller adds are catalog text it already holds (a section subject, a
#   control's license requirement, a -Skip flag name).
#
#   It builds on the collectors' own closed set of NotRun reasons
#   (Get-TPSectionNotRunReasonCode): a section a collector deliberately left
#   NotRun is "Not read in this run", never one of the per-account codes.
#
# Parameter sets:
#   Vocabulary (no parameter)  the whole table, for tests and renderers
#   Reason  -ReasonCode        one code's fixed sentence; an unknown code throws
#   Gap     -Gap               one gap phrase with its subject and fix
#   Line    -BasedOn ...       one evidence line
#
# Data keys consumed: none (pure). Graph scopes / cmdlets used: none.

function Get-TPAiReadinessEvidence {
    [CmdletBinding(DefaultParameterSetName = 'Vocabulary')]
    [OutputType([System.Collections.Specialized.OrderedDictionary], [string])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Reason')]
        [string] $ReasonCode,

        [Parameter(Mandatory, ParameterSetName = 'Gap')]
        [ValidateSet('NotLicensed', 'NotRead', 'NotChecked')]
        [string] $Gap,
        # What was not assessed, in catalog words ("Copilot Studio agents").
        [Parameter(Mandatory, ParameterSetName = 'Gap')]
        [string] $Subject,
        # NotRead: the permission or role that fixes it; NotChecked: what the
        # client can do instead; NotLicensed: the license (optional).
        [Parameter(ParameterSetName = 'Gap')]
        [AllowEmptyString()] [string] $Fix = '',
        # NotRead: the -Skip flag that removed the read ('-SkipSharePoint').
        [Parameter(ParameterSetName = 'Gap')]
        [AllowEmptyString()] [string] $SkipFlag = '',
        # NotLicensed: only when licensing was read and the license is absent.
        [Parameter(ParameterSetName = 'Gap')]
        [switch] $LicensingRead,
        # NotRead: the results file does not record what stopped the read, so
        # the sentence points to the assessment report instead of naming a fix.
        [Parameter(ParameterSetName = 'Gap')]
        [switch] $ReasonInReport,

        # Each read: @{ Label; CollectedAt } (CollectedAt an ISO 8601 string or '').
        [Parameter(Mandatory, ParameterSetName = 'Line')]
        [AllowEmptyCollection()] [object[]] $BasedOn,
        # Each read: @{ Label; Status } with Status Collected / Partial / Truncated / Failed / NotRun / Unknown
        # (absent or any other value is Unknown).
        [Parameter(ParameterSetName = 'Line')]
        [AllowEmptyCollection()] [object[]] $Complete = @(),
        # What the section never checks, in catalog words.
        [Parameter(ParameterSetName = 'Line')]
        [AllowEmptyCollection()] [string[]] $NotRead = @(),
        # Each client input: @{ Input; By; On }.
        [Parameter(ParameterSetName = 'Line')]
        [AllowEmptyCollection()] [object[]] $Declared = @()
    )
    Set-StrictMode -Version Latest

    # The closed set of reasons a condition or an account is not assessed. Each
    # sentence names what was not read and what would fix it. Two concealment
    # codes, fixed and different: the setting was read as concealed, or it was
    # not read and the report rows matched no user (settled gap 10).
    $reasons = [ordered]@{
        AccountStateUnread        = 'Whether this account is enabled was not returned by the user read, so its conditions were not judged. A run in which the user read returns the enabled state of every account fixes it.'
        LicenseNotInCatalog       = 'The account holds only licenses that are on neither of the tool''s lists (eligible for the Copilot add-on, or not on Microsoft''s list of eligible plans), so the eligible-license condition was not judged. Adding the license to the tool''s list fixes it.'
        ReadFailed                = 'The read this condition depends on ran and did not complete, so it was not judged. A run in which that read completes fixes it.'
        ReadTruncated             = 'The read this condition depends on stopped at its limit before reaching this account, so it was not judged. The count of accounts past the limit is in the section''s evidence line.'
        GroupMembershipIncomplete = 'The membership of a group a Conditional Access policy targets was not read in full (the read failed, stopped at its cap, or the membership is hidden), so whether the policy covers this account was not judged.'
        PerUserMfaUnread          = 'The account''s per-user MFA state could not be read, so the MFA condition was not judged. A run in which the per-user MFA read completes fixes it.'
        RoleMissing               = 'The signed-in account lacks a role this read needs, so the condition was not judged. Assigning the role named in the section''s evidence line and running again fixes it.'
        ReportConcealed           = 'The tenant''s report setting hides user names in Microsoft 365 usage reports, so per-account activity could not be matched. Showing user names in reports (Microsoft 365 admin center, Settings, Org settings, Reports) and running again fixes it.'
        ReportConcealedInferred   = 'The report-concealment setting was not read, and no usage report row matched a user of this tenant, so user names were evidently hidden and per-account activity was not judged. Granting ReportSettings.Read.All, or showing user names in reports, and running again fixes it.'
        NotInUsageReport          = 'The account has no row in the usage report for the period, so its app activity was not judged.'
        DeviceStateIndeterminate  = 'The account''s Intune-managed device reported a compliance state other than compliant or noncompliant, so the compliant-device condition was not judged.'
        SecurityDefaultsUnread    = 'No counting Conditional Access policy covers this account and the Security Defaults state was not read, so whether MFA is enforced for it was not judged. A run in which the Security Defaults read completes fixes it.'
        NotAvailableInCloud       = 'Not available in this Microsoft cloud.'
        NotJudgedInThisVersion    = 'The client declared this condition, and this version of the tool does not judge it, so it was not judged. It is never counted as met.'
    }
    $phrases = [ordered]@{
        NotLicensed = 'Not licensed'
        NotRead     = 'Not read in this run'
        NotChecked  = 'Not checked by this tool'
    }
    # A control the review places with no verdict: the reason, its gap phrase
    # and its fixed sentence. Satisfied, Shortfall, ThirdPartyDeclared and
    # NotApplicableToTenant are verdicts or outcomes, not gaps.
    $controlReasons = [ordered]@{
        Satisfied             = [ordered]@{ Gap = '';           Text = 'The Microsoft 365 setting this control checks was in place when the assessment ran.' }
        Shortfall             = [ordered]@{ Gap = '';           Text = 'The setting is missing or not enforced.' }
        ShortfallPartial      = [ordered]@{ Gap = '';           Text = 'The setting is only partly in place.' }
        ThirdPartyDeclared    = [ordered]@{ Gap = '';           Text = 'The assessor declared a third-party product covers this; the declaration was not verified by this assessment.' }
        NotApplicableToTenant = [ordered]@{ Gap = '';           Text = 'The check ran and does not apply to this tenant (the reason is in the assessment report).' }
        NoFinding             = [ordered]@{ Gap = 'NotRead';    Text = 'No finding for this control is recorded in the results file.' }
        NotSelected           = [ordered]@{ Gap = 'NotRead';    Text = 'The control was not selected for this run.' }
        NotEvaluatedThisMode  = [ordered]@{ Gap = 'NotRead';    Text = 'The control was not evaluated in this run mode.' }
        CheckErrored          = [ordered]@{ Gap = 'NotRead';    Text = 'The check errored; it produced no verdict.' }
        EvidenceConflict      = [ordered]@{ Gap = 'NotRead';    Text = 'The finding is recorded as satisfied, but the collector that supplies its evidence did not complete (coverage Failed, Skipped or NotCollected, or its collector recorded a failure). The two records disagree, so nothing is claimed either way.' }
        LicenseNotHeld        = [ordered]@{ Gap = 'NotLicensed'; Text = 'The tenant does not hold the license this setting needs, so it was not scored.' }
        NotCollected          = [ordered]@{ Gap = 'NotRead';    Text = 'The data this control needs was not collected in this run.' }
        ManualReview          = [ordered]@{ Gap = 'NotChecked'; Text = 'This item has no automated check; it is reviewed manually.' }
        SkippedByOperator     = [ordered]@{ Gap = 'NotRead';    Text = 'The operator skipped this workload for the run.' }
        StandardNotApproved   = [ordered]@{ Gap = 'NotChecked'; Text = 'The standard this check judges against is not yet approved, so nothing was judged.' }
        NotAssessed           = [ordered]@{ Gap = 'NotRead';    Text = 'The check produced no verdict in this run.' }
    }
    # What fixes a read of each raw-data key the review reads, from each
    # collector's own header: a permission, a role, a connection or a flag.
    $readFixes = [ordered]@{
        'AAD-AppPermissions'     = 'Application.Read.All and Directory.Read.All on Microsoft Graph'
        'AAD-AuthPolicies'       = 'Policy.Read.All and Directory.Read.All on Microsoft Graph'
        'AAD-CAPolicies'         = 'Policy.Read.All on Microsoft Graph'
        'AAD-DirectoryRoles'     = 'RoleManagement.Read.All and Directory.Read.All on Microsoft Graph'
        'AAD-IdentityGovernance' = 'Policy.Read.All, RoleManagement.Read.All and Policy.Read.PermissionGrant on Microsoft Graph'
        'AAD-Inventory'          = 'Organization.Read.All (the subscription list) and SecurityEvents.Read.All with the Security Reader or Global Reader role (Secure Score) on Microsoft Graph'
        'AAD-SignInEvidence'     = 'AuditLog.Read.All on Microsoft Graph, with a role that reads sign-in logs (Global Reader, Reports Reader or Security Reader)'
        'AAD-Users'              = 'User.Read.All and AuditLog.Read.All on Microsoft Graph, with the Reports Reader role for the registration report'
        'CopilotStudio'          = 'a Dataverse security role that can read the agent tables in each environment (for example System Administrator)'
        'M365Copilot'            = 'Organization.Read.All and User.Read.All on Microsoft Graph'
        'PowerPlatform'          = 'the Power Platform admin sign-in (a run without -SkipPowerPlatform, by an account with the Power Platform administrator role)'
        'Purview'                = 'the Security & Compliance PowerShell session (a run without -SkipPurview)'
        'SharePoint'             = 'SharePointTenantSettings.Read.All on Microsoft Graph (and -IncludeSharePointShell for the settings only the SharePoint shell reads)'
        'Teams'                  = 'the Microsoft Teams PowerShell session (a run without -SkipTeams)'
    }
    # The collector sections each review control's evaluator reads ('Key/Section';
    # 'SharePoint/Shell' is the SharePoint Online Management Shell's settings,
    # Data.TenantSettingsSPO). A control not listed is judged by its keys alone.
    # A test holds each entry to the evaluator's own source.
    $sectionReads = [ordered]@{
        'AAD-4.1'  = @('AAD-IdentityGovernance/ExternalCollab')
        'AAD-6.2'  = @('AAD-IdentityGovernance/ConsentPolicy', 'AAD-IdentityGovernance/ExternalCollab', 'AAD-IdentityGovernance/PermissionGrantPolicyConditions')
        'AAD-6.3'  = @('AAD-IdentityGovernance/ConsentPolicy')
        'AAD-6.4'  = @('AAD-AuthPolicies/AgentBlueprintCreation')
        'AAD-12.4' = @('AAD-Inventory/OAuthGrantedApps')
        'DEF-4.1'  = @('Purview/DLPPolicies')
        'DEF-4.2'  = @('Purview/DLPPolicies', 'Purview/DLPRules')
        'DEF-4.3'  = @('Purview/ProtectionAlerts')
        'DEF-4.5'  = @('Purview/DLPPolicies', 'Purview/DLPRules')
        'PVW-1.1'  = @('Purview/AuditConfig')
        'PVW-1.3'  = @('Purview/DLPPolicies', 'Purview/DLPRules')
        'PVW-1.4'  = @('Purview/LabelPolicies', 'Purview/SensitivityLabels')
        'PVW-2.5'  = @('Purview/RetentionPolicies')
        'PVW-2.6'  = @('Purview/AutoLabelPolicies')
        'PVW-4.3'  = @('Purview/LabelPolicies', 'Purview/SensitivityLabels')
        'SPO-1.2'  = @('SharePoint/Shell')
        'SPO-1.4'  = @('SharePoint/Shell')
        'SPO-2.2'  = @('SharePoint/Shell')
        'SPO-3.4'  = @('SharePoint/Shell')
        'SPO-5.2'  = @('SharePoint/Shell')
        'SPO-5.3'  = @('SharePoint/Shell')
        'SPO-5.6'  = @('SharePoint/Shell')
        'SPO-5.7'  = @('SharePoint/Shell')
    }
    # What fixes a section that was not read. A section not listed takes its
    # key's fix (ReadFixes). Each Security & Compliance cmdlet is exposed only
    # to an account holding the role that grants it, so a section that failed
    # while the session worked names that role; the collector's exception says
    # whether the cmdlet was missing or the query failed.
    $purviewRole = { param([string] $cmdlet) "the Purview role that exposes $cmdlet to the signed-in account (for example Information Protection Administrator or Compliance Administrator); the exception in the assessment report says whether the cmdlet was missing or the query failed" }
    $sectionFixes = [ordered]@{
        'Purview/AuditConfig'       = 'an Exchange Online session in which Get-AdminAuditLogConfig completes (the exception is listed in the assessment report)'
        'Purview/DLPPolicies'       = (& $purviewRole 'Get-DlpCompliancePolicy')
        'Purview/DLPRules'          = (& $purviewRole 'Get-DlpComplianceRule')
        'Purview/LabelPolicies'     = (& $purviewRole 'Get-LabelPolicy')
        'Purview/SensitivityLabels' = (& $purviewRole 'Get-Label')
        'Purview/RetentionPolicies' = (& $purviewRole 'Get-RetentionCompliancePolicy')
        'Purview/AutoLabelPolicies' = (& $purviewRole 'Get-AutoSensitivityLabelPolicy')
        'Purview/ProtectionAlerts'  = (& $purviewRole 'Get-ProtectionAlert')
    }
    # The SharePoint Online Management Shell: not connected in the run, or
    # connected with no settings recorded.
    $shellFixes = [ordered]@{
        NotConnected = '`-IncludeSharePointShell`, run by an account with the SharePoint Administrator role (the SharePoint Online Management Shell was not connected in this run, and Microsoft Graph does not expose this setting)'
        Failed       = 'a SharePoint Online Management Shell read (Get-SPOTenant) that completes, by an account with the SharePoint Administrator role (the shell connected but recorded no settings; the exception is listed in the assessment report)'
    }
    # What each raw-data key is called on the page.
    $readLabels = [ordered]@{
        'AAD-AppPermissions'     = 'Microsoft Entra application permissions'
        'AAD-AuthPolicies'       = 'Microsoft Entra authentication policies'
        'AAD-CAPolicies'         = 'Conditional Access policies'
        'AAD-DirectoryRoles'     = 'Microsoft Entra directory roles'
        'AAD-IdentityGovernance' = 'Microsoft Entra identity governance'
        'AAD-Inventory'          = 'Microsoft Entra inventory (subscriptions and Secure Score)'
        'AAD-SignInEvidence'     = 'Microsoft Entra sign-in evidence'
        'AAD-Users'              = 'Microsoft Entra users'
        'CopilotStudio'          = 'Copilot Studio environments and agents'
        'M365Copilot'            = 'Microsoft Copilot licensing'
        'PowerPlatform'          = 'Power Platform settings'
        'Purview'                = 'Microsoft Purview settings'
        'SharePoint'             = 'SharePoint and OneDrive settings'
        'Teams'                  = 'Microsoft Teams settings'
    }
    # The status of one read, as the Complete part prints it. NotRun is never
    # printed as "Not run": a client sees a read that did not run as not
    # collected (GLOSSARY.md, "Not run").
    $statusWords = [ordered]@{ Collected = 'Collected'; Partial = 'Partly read'; Truncated = 'Truncated'; Failed = 'Failed'; NotRun = 'Not collected'; Unknown = 'Completeness not recorded' }

    switch ($PSCmdlet.ParameterSetName) {
        'Vocabulary' {
            return [ordered]@{
                ReasonCodes    = $reasons
                GapPhrases     = $phrases
                ControlReasons = $controlReasons
                ReadFixes      = $readFixes
                SectionReads   = $sectionReads
                SectionFixes   = $sectionFixes
                ShellFixes     = $shellFixes
                ReadLabels     = $readLabels
                StatusWords    = $statusWords
                LineParts      = @('Based on', 'Complete', 'Not read', 'Declared')
                NotRunCodes    = @(Get-TPSectionNotRunReasonCode)
            }
        }
        'Reason' {
            if (-not $reasons.Contains($ReasonCode)) { throw "'$($ReasonCode -replace '[^\x20-\x7E]', '?')' is not an AI readiness reason code." }
            return [string]$reasons[$ReasonCode]
        }
        'Gap' {
            $subjectText = $Subject.Trim().TrimEnd('.')
            switch ($Gap) {
                'NotLicensed' {
                    # Only when licensing was read and the license is absent: an
                    # unread license list is never "not licensed".
                    if (-not $LicensingRead) { throw 'Not licensed is only said when licensing was read and the license is absent.' }
                    $text = "$($phrases.NotLicensed): $subjectText.$(if ($Fix) { " It needs $($Fix.Trim().TrimEnd('.'))." })"
                }
                'NotRead' {
                    if ($SkipFlag) {
                        $flag = $SkipFlag.Trim()
                        $text = "$($phrases.NotRead) (skipped with ``$flag``): $subjectText. A run without ``$flag`` reads it."
                    } elseif ($Fix) {
                        $text = "$($phrases.NotRead): $subjectText. It needs $($Fix.Trim().TrimEnd('.'))."
                    } elseif ($ReasonInReport) {
                        # Fixed: the file does not say which read stopped it, so no fix is invented.
                        $text = "$($phrases.NotRead): $subjectText. The results file does not record which read stopped it; this control's finding in the assessment report gives the reason and the fix."
                    } else { throw 'Not read in this run names the flag, permission or role that fixes it, or points to the assessment report.' }
                }
                'NotChecked' {
                    if (-not $Fix) { throw 'Not checked by this tool names what the client can do instead.' }
                    $text = "$($phrases.NotChecked): $subjectText. What you can do instead: $($Fix.Trim().TrimEnd('.'))."
                }
            }
            return [ordered]@{ Gap = $Gap; Phrase = [string]$phrases[$Gap]; Subject = $subjectText; Fix = $Fix; SkipFlag = $SkipFlag; Text = $text }
        }
        'Line' {
            $based = @(foreach ($r in @($BasedOn | Where-Object { $null -ne $_ })) {
                $at = [string](Get-TPObjectField -Item $r -Key 'CollectedAt' -Default '')
                $when = ''
                $dt = ConvertTo-TPUtcDateTime $at
                if ($null -ne $dt) { $when = $dt.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) + ' UTC' }
                [ordered]@{ Label = [string](Get-TPObjectField -Item $r -Key 'Label' -Default ''); CollectedAt = $when }
            })
            $comp = @(foreach ($r in @($Complete | Where-Object { $null -ne $_ })) {
                # An absent or unrecognized status is not known to be anything
                # (principle 2): Unknown, never a guessed NotRun.
                $st = [string](Get-TPObjectField -Item $r -Key 'Status' -Default 'Unknown')
                if (-not $statusWords.Contains($st)) { $st = 'Unknown' }
                [ordered]@{ Label = [string](Get-TPObjectField -Item $r -Key 'Label' -Default ''); Status = $st; Display = [string]$statusWords[$st] }
            })
            $notReadList = @($NotRead | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { ([string]$_).Trim() })
            $decl = @(foreach ($d in @($Declared | Where-Object { $null -ne $_ })) {
                [ordered]@{ Input = [string](Get-TPObjectField -Item $d -Key 'Input' -Default ''); By = [string](Get-TPObjectField -Item $d -Key 'By' -Default ''); On = [string](Get-TPObjectField -Item $d -Key 'On' -Default '') }
            })
            $join = { param([object[]] $items) if (@($items).Count) { @($items) -join '; ' } else { 'none' } }
            $text = 'Based on: ' + (& $join @($based | ForEach-Object { if ($_.CollectedAt) { "$($_.Label) (collected $($_.CollectedAt))" } else { $_.Label } })) + '. ' +
                    'Complete: ' + (& $join @($comp | ForEach-Object { "$($_.Label) $($_.Display)" })) + '. ' +
                    'Not read: ' + (& $join $notReadList) + '. ' +
                    'Declared: ' + (& $join @($decl | ForEach-Object { "$($_.Input), declared by $($_.By) on $($_.On)" })) + '.'
            return [ordered]@{ BasedOn = $based; Complete = $comp; NotRead = $notReadList; Declared = $decl; Text = $text }
        }
    }
}
