#Requires -Version 7.0
#
# Format-TPMissingCmdletMessage.ps1
# TenantPosture
# Purpose: The one wording for "a cmdlet this read needs is not in the session",
#          used by every collector that checks for a cmdlet before calling it and
#          by every catch that records a failed Exchange read.
#
# Sets:     nothing (pure formatting)
# Consumes: nothing
# Cmdlets:  none
#
# WHY
# ---
# The same cause was reported four ways: "<cmdlet> is not available in the
# Exchange Online session.", "... from the Exchange Online session.", "... in this
# session." and, from every section that called the cmdlet directly, PowerShell's
# own "The term '<cmdlet>' is not recognized as a name of a cmdlet, function,
# script file, or executable program...". One cause, one sentence, naming the
# session, so a reader (and tools/warnings-baseline.json) sees one thing.
# Get-TPAIErrorClass still reads the older wordings, which results files written
# before this change carry.

# The display name of a session kind. Register-TPExoSessionGap uses it too.
function Get-TPSessionDisplayName {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [ValidateSet('ExchangeOnline', 'SecurityCompliance', 'Teams')] [string] $Session
    )
    switch ($Session) {
        'ExchangeOnline'     { 'Exchange Online' }
        'SecurityCompliance' { 'Security & Compliance' }
        'Teams'              { 'Microsoft Teams' }
    }
}

# "<Name> is not available in the <session> session." With -Section, the sentence
# ends ", so <Section> was not collected." instead.
function Format-TPMissingCmdletMessage {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Name,
        [Parameter(Mandatory)] [ValidateSet('ExchangeOnline', 'SecurityCompliance', 'Teams')] [string] $Session,
        [string] $Section
    )
    $text = "$Name is not available in the $(Get-TPSessionDisplayName -Session $Session) session"
    if ($Section) { return "$text, so $Section was not collected." }
    return "$text."
}

# The message to record for a caught error. A command that was not found (a cmdlet
# the session does not export, called directly) is reported in the one wording
# above; any other error keeps its own message.
function Get-TPErrorRecordMessage {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowNull()] $ErrorRecord,
        [Parameter(Mandatory)] [ValidateSet('ExchangeOnline', 'SecurityCompliance', 'Teams')] [string] $Session
    )
    if ($null -eq $ErrorRecord) { return '' }
    $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } elseif ($ErrorRecord -is [System.Exception]) { $ErrorRecord } else { $null }
    if ($null -eq $ex) { return [string]$ErrorRecord }
    if ($ex -is [System.Management.Automation.CommandNotFoundException]) {
        $name = [string]$ex.CommandName
        if (-not $name -and $ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $name = [string]$ErrorRecord.TargetObject }
        if ($name) { return (Format-TPMissingCmdletMessage -Name $name -Session $Session) }
    }
    return [string]$ex.Message
}
