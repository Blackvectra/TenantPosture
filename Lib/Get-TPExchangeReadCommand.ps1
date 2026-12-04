#Requires -Version 7.0
#
# Get-TPExchangeReadCommand.ps1
# TenantPosture
# Purpose: The Exchange Online cmdlets the read-only paths run, passed to
#          Connect-ExchangeOnline -CommandName so their session holds only these.
#
# Sets:     nothing (returns a list)
# Consumes: nothing
# Cmdlets:  Get-TPExoCommand (Write-TPExchangeReadGap). Connect-TPServices
#           -ReadOnlyExchange, Connect-TPExchangeOnly and Invoke-TPBatchAssessment.ps1
#           pass the list to Connect-ExchangeOnline -CommandName.
#
# WHY
# ---
# Without -CommandName, Connect-ExchangeOnline imports every cmdlet the signed-in
# role may run, Set-*, New-* and Remove-* included. An assessment never calls
# them, but they sit in the session. With this list the session the assessment,
# the batch runner and the distribution-list scan open holds only these Get-*
# cmdlets, so the read-only rule is also true of what the session can do, and
# the session is smaller and faster to build (Microsoft recommends -CommandName
# for scripts that use a known set of cmdlets).
#
# This is the ONE list. TP.ExchangeCommandName.Tests.ps1 derives the set from
# the code (every Exchange cmdlet the Collectors/EXO files call or name, and every
# name resolved through Get-TPExoCommand for the Exchange Online session) and fails
# when a cmdlet is missing here, when an entry is no longer used, or when an entry
# is not a Get-* cmdlet. A collector that calls a cmdlet missing from this list
# would find it absent from the session and report its section as not collected,
# so the test is what keeps a new read from silently going unassessed.
#
# Not restricted: Security & Compliance (Connect-IPPSSession), and a session the
# caller opened before Connect-TPServices reused it. The write paths
# (Apply-TPBaseline.ps1 and the generated remediation scripts) do not pass
# -ReadOnlyExchange and keep the full session they need.

function Get-TPExchangeReadCommand {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    # Sorted, one per line, so a change reads as one added or removed line.
    [string[]] @(
        'Get-AcceptedDomain'
        'Get-AdminAuditLogConfig'
        'Get-AntiPhishPolicy'
        'Get-AntiPhishRule'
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
        'Get-Mailbox'
        'Get-MailboxAuditBypassAssociation'
        'Get-MalwareFilterPolicy'
        'Get-MalwareFilterRule'
        'Get-OrganizationConfig'
        'Get-OutboundConnector'
        'Get-OwaMailboxPolicy'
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

# After a read-only Exchange Online sign-in: names each listed cmdlet the
# session did not bring in. Whether a cmdlet is offered depends on the signed-in
# role and the tenant's services, and the service decides what -CommandName
# imports, so a gap is shown at sign-in instead of surfacing only as a failed
# section later. Console only: the collectors that call a missing cmdlet record
# their own failure in the results, as they did with the full session.
function Write-TPExchangeReadGap {
    [CmdletBinding()]
    param()
    $missing = @(Get-TPExchangeReadCommand | Where-Object { -not (Get-TPExoCommand -Name $_ -Session ExchangeOnline).Command })
    if ($missing.Count -gt 0) {
        Write-Host "      Not in this Exchange session, so the sections that read them will show as not collected: $($missing -join ', ')" -ForegroundColor DarkGray
    }
}
