#Requires -Version 7.6
#
# Get-TPExoSessionCommand.ps1
# TenantPosture
# Purpose: The one list of Exchange Online and Security & Compliance cmdlets the tool
#          loads into a session (Connect-ExchangeOnline / Connect-IPPSSession
#          -CommandName), and a check that names any of them a session lacks.
#
# Sets:     nothing (pure lookup); Register-TPExoSessionGap registers one exception
#           (Source 'Connect-EXO') when a connected session lacks listed cmdlets
# Consumes: nothing
# Cmdlets:  Get-ConnectionInformation (ExchangeOnlineManagement 3.0+), Get-Module
#
# WHY
# ---
# Without -CommandName each connection imports every cmdlet the signed-in account's
# roles allow, writes included. Microsoft recommends -CommandName for scripts that use
# a known set of cmdlets, and names it as the way to avoid the memory leak that repeated
# Connect-ExchangeOnline / Disconnect-ExchangeOnline cause in one process, which is what
# the batch runner does once per client ("About the Exchange Online PowerShell module").
# Loading only these read cmdlets also means a write cmdlet does not exist in an
# assessment session at all, and fewer same-named cmdlets are left in the Security &
# Compliance session to shadow the Exchange Online ones (see Get-TPExoCommand.ps1).
#
# RULES
# -----
# * Every connection that a TenantPosture run may later reuse loads the SAME list for its
#   session (Connect-TPServices, Connect-TPExchangeOnly and the batch runner), so a session
#   opened by one path is never narrower than another path needs.
# * Only read cmdlets (Get-*). Apply-TPBaseline.ps1 needs a full session that the operator
#   opens with Connect-ExchangeOnline; it checks its own commands before changing anything.
# * A cmdlet a collector calls but this list lacks is not loaded, and that collector's
#   section fails. Testing/TP.ExoSessionCommands.Tests.ps1 scans the code (command calls,
#   Get-TPExoCommand -Name literals and cmdlet names passed as strings) and fails when a
#   called cmdlet is missing here, sits in the wrong session's list, or is listed but no
#   longer called.

function Get-TPExoSessionCommand {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [ValidateSet('ExchangeOnline', 'SecurityCompliance')] [string] $Session
    )
    if ($Session -eq 'SecurityCompliance') {
        return [string[]]@(
            'Get-AppRetentionCompliancePolicy'
            'Get-AutoSensitivityLabelPolicy'
            'Get-ComplianceTag'
            'Get-DlpCompliancePolicy'
            'Get-DlpComplianceRule'
            'Get-Label'
            'Get-LabelPolicy'
            'Get-PolicyConfig'
            'Get-ProtectionAlert'
            'Get-RetentionCompliancePolicy'
            'Get-SupervisoryReviewPolicyV2'
            'Get-SupervisoryReviewRule'
            'Get-UnifiedAuditLogRetentionPolicy'
        )
    }
    return [string[]]@(
        'Get-AcceptedDomain'
        'Get-AdminAuditLogConfig'
        'Get-AntiPhishPolicy'
        'Get-AntiPhishRule'
        'Get-AtpPolicyForO365'
        'Get-ATPProtectionPolicyRule'
        'Get-CASMailbox'
        'Get-CASMailboxPlan'
        'Get-DistributionGroup'
        'Get-DistributionGroupMember'
        'Get-DkimSigningConfig'
        'Get-DynamicDistributionGroup'
        'Get-DynamicDistributionGroupMember'
        'Get-EmailTenantSettings'
        'Get-EOPProtectionPolicyRule'
        'Get-ExternalInOutlook'
        'Get-HostedConnectionFilterPolicy'
        'Get-HostedContentFilterPolicy'
        'Get-HostedContentFilterRule'
        'Get-HostedOutboundSpamFilterPolicy'
        'Get-HostedOutboundSpamFilterRule'
        'Get-InboundConnector'
        'Get-InboxRule'
        'Get-JournalRule'
        'Get-Mailbox'
        'Get-MailboxAuditBypassAssociation'
        'Get-MalwareFilterPolicy'
        'Get-MalwareFilterRule'
        'Get-OrganizationConfig'
        'Get-OutboundConnector'
        'Get-OwaMailboxPolicy'
        'Get-QuarantinePolicy'
        'Get-Recipient'
        'Get-RemoteDomain'
        'Get-ReportSubmissionPolicy'
        'Get-SafeAttachmentPolicy'
        'Get-SafeAttachmentRule'
        'Get-SafeLinksPolicy'
        'Get-SafeLinksRule'
        'Get-SharingPolicy'
        'Get-TeamsProtectionPolicy'
        'Get-TeamsProtectionPolicyRule'
        'Get-TenantAllowBlockListItems'
        'Get-TenantAllowBlockListSpoofItems'
        'Get-TransportConfig'
        'Get-TransportRule'
        'Get-User'
    )
}

# The listed cmdlets that the connected session of this kind does not export. Used when a
# run REUSES a session it did not open: one opened elsewhere with a narrower -CommandName
# (or by an older TenantPosture) lacks cmdlets, and the sections that need them would fail
# one by one with "not recognized". Returns $null when the session's module cannot be
# identified, because unknown is not "nothing missing".
function Get-TPExoSessionMissingCommand {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [ValidateSet('ExchangeOnline', 'SecurityCompliance')] [string] $Session
    )
    if (-not (Get-Command Get-ConnectionInformation -ErrorAction SilentlyContinue)) { return $null }
    $wantEop = ($Session -eq 'SecurityCompliance')
    $conns = @()
    try {
        $conns = @(Get-ConnectionInformation -ErrorAction Stop | Where-Object {
            [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -eq 'Connected' -and
            (Test-TPEopConnection -Connection $_) -eq $wantEop })
    } catch { return $null }
    $exported = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $found = $false
    foreach ($c in $conns) {
        $modPath = [string](Get-TPObjectField -Item $c -Key 'ModuleName' -Default '')
        if (-not $modPath) { continue }
        $leaf = @($modPath -split '[\\/]' | Where-Object { $_ })[-1]
        foreach ($m in @(Get-Module | Where-Object {
                    $_.Name -eq $leaf -or $_.Name -eq $modPath -or
                    ($_.Path -and ($_.Path -like "$modPath*" -or (Split-Path -Path $_.Path -Parent) -eq $modPath)) })) {
            $found = $true
            foreach ($k in @($m.ExportedCommands.Keys)) { [void]$exported.Add([string]$k) }
        }
    }
    if (-not $found) { return $null }
    return [string[]]@(Get-TPExoSessionCommand -Session $Session | Where-Object { -not $exported.Contains($_) })
}

# One record of the listed cmdlets a connected session lacks, for a session this run
# OPENED as well as one it REUSED. Exchange loads only the cmdlets the signed-in
# account's RBAC roles grant ("Connect to Exchange Online PowerShell": after you
# connect, RBAC controls the cmdlets you have access to), so -CommandName cannot add
# a cmdlet the role leaves out. Without this record every section that needs one fails
# on its own with "not recognized" and the run never names the common cause. Registers
# one exception (Source 'Connect-EXO') and returns its text for the caller to print;
# returns $null and registers nothing when nothing is missing or the session's cmdlets
# could not be read (unknown is never "nothing missing", and never a guessed gap).
function Register-TPExoSessionGap {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [ValidateSet('ExchangeOnline', 'SecurityCompliance')] [string] $Session,
        # Opened: this run connected the session. Reused: a session already open was reused.
        [Parameter(Mandatory)] [ValidateSet('Opened', 'Reused')] [string] $Origin
    )
    $missing = Get-TPExoSessionMissingCommand -Session $Session
    if ($null -eq $missing) {
        Write-Verbose "Could not read which cmdlets the $Session session exports."
        return $null
    }
    $missing = @($missing)
    if ($missing.Count -eq 0) { return $null }
    $name = Get-TPSessionDisplayName -Session $Session
    $which = if ($Origin -eq 'Reused') { "The reused $name session" } else { "The $name session this run opened" }
    $cause = if ($Origin -eq 'Reused') {
        'A session opened elsewhere may have a narrower -CommandName: run Disconnect-ExchangeOnline and start again so TenantPosture opens its own. If they are still missing, the signed-in account''s roles do not grant them.'
    } else {
        'Exchange loads only the cmdlets the signed-in account''s roles grant (for an app-only connection, the app''s roles), so those roles do not include these (Microsoft Learn, "Find the permissions required to run any Exchange cmdlet", lists the roles that do), or the ExchangeOnlineManagement module predates them.'
    }
    $text = "$which lacks $($missing.Count) cmdlet(s) this assessment uses: $($missing -join ', '). Sections that need them will not be collected. $cause"
    if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
        Register-TPException -Source 'Connect-EXO' -Message $text
    }
    return $text
}
