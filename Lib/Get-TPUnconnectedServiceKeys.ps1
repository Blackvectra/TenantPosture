#Requires -Version 7.6
#
# Get-TPUnconnectedServiceKeys.ps1
#
# Purpose: the services a run meant to read but has no session for, each with
#          the raw-data keys its collectors would have set and the sentence
#          that says why. Invoke-TPAssessment's connect phase records each key
#          as coverage Failed, so a failed Exchange, Teams or Purview sign-in
#          (or Graph, in an Exchange-only run) makes the maturity label
#          provisional instead of leaving the controls silently not assessed.
#
# Consumes: the Connect-TPServices result (Graph, EXO, IPPSSession, Teams) and
#           the parameters the connect phase passed it (SkipExchange,
#           SkipPurview, SkipTeams); Get-TPControlDefinitions and
#           Split-TPCollectorDependency for the Graph keys.
# Sets:     nothing.
# Graph scopes / cmdlets: none.

function Get-TPUnconnectedServiceKeys {
    <#
    .SYNOPSIS
        The services this run attempted (or meant to attempt) and has no
        session for, with their raw-data keys and a note.
    .PARAMETER Connection
        Connect-TPServices output: Graph, EXO, IPPSSession, Teams booleans.
    .PARAMETER ConnectParams
        The parameters passed to Connect-TPServices. SkipExchange, SkipPurview
        and SkipTeams mean the run did not want the service (a -Skip flag or a
        control selection that does not need it), so it is not returned.
    .PARAMETER AppOnly
        A certificate or managed-identity sign-in, which cannot open the
        Security and Compliance (Purview) session.
    .PARAMETER ManagedIdentity
        A managed-identity sign-in, which this tool does not connect to Teams.
    .OUTPUTS
        [ordered] @{ Service; Keys = [string[]]; Note } per service not read.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Connection,
        [AllowNull()] [System.Collections.IDictionary] $ConnectParams,
        [switch] $AppOnly,
        [switch] $ManagedIdentity
    )
    if ($null -eq $ConnectParams) { $ConnectParams = @{} }
    $wanted = { param($Name) -not [bool]($ConnectParams.Contains($Name) -and $ConnectParams[$Name]) }
    $on     = { param($Name) [bool]($Connection.Contains($Name) -and $Connection[$Name]) }

    $exoKeys     = [string[]]@('EXO-MailboxConfig', 'EXO-ConnectionFilter', 'EXO-Inventory', 'Defender-Policies')
    $purviewKeys = [string[]]@('Purview')
    $teamsKeys   = [string[]]@('Teams')

    if (-not (& $on 'Graph')) {
        # Every key a control reads that a Graph-session collector sets: all
        # but Exchange's, Purview's, Teams' and DNS (which falls back to the
        # Exchange accepted-domain list).
        $notGraph = [System.Collections.Generic.HashSet[string]]::new([string[]]@($exoKeys + $purviewKeys + $teamsKeys + @('DNS-EmailRecords')), [System.StringComparer]::OrdinalIgnoreCase)
        $graphKeys = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
        try {
            foreach ($c in @(Get-TPControlDefinitions)) {
                foreach ($k in @(Split-TPCollectorDependency ([string]$c.CollectorDependency))) {
                    if ($k -and -not $notGraph.Contains($k)) { [void]$graphKeys.Add([string]$k) }
                }
            }
        } catch { Write-Verbose "controls.json unavailable, so the Graph keys are not recorded: $($_.Exception.Message)" }
        if ($graphKeys.Count -gt 0) {
            [ordered]@{ Service = 'Graph'; Keys = [string[]]@($graphKeys); Note = 'Microsoft Graph did not connect, so the controls that read Graph were not assessed in this run.' }
        }
    }
    if ((& $wanted 'SkipExchange') -and -not (& $on 'EXO')) {
        [ordered]@{ Service = 'Exchange'; Keys = $exoKeys; Note = 'Exchange Online did not connect, so the Exchange Online and Defender for Office 365 controls were not assessed in this run.' }
    }
    if ((& $wanted 'SkipPurview') -and -not (& $on 'IPPSSession')) {
        $note = if ($AppOnly) { 'Purview was not read: the Security and Compliance session does not support a certificate or managed-identity sign-in, so the Purview controls were not assessed in this run (run interactively, or use -SkipPurview to record it as skipped).' }
                else { 'The Security and Compliance (Purview) session did not connect, so the Purview controls were not assessed in this run.' }
        [ordered]@{ Service = 'Purview'; Keys = $purviewKeys; Note = $note }
    }
    if ((& $wanted 'SkipTeams') -and -not (& $on 'Teams')) {
        $note = if ($ManagedIdentity) { 'Teams was not read: this tool does not sign in to Teams with a managed identity, so the Teams controls were not assessed in this run (use -SkipTeams to record it as skipped).' }
                else { 'Microsoft Teams did not connect, so the Teams controls were not assessed in this run.' }
        [ordered]@{ Service = 'Teams'; Keys = $teamsKeys; Note = $note }
    }
}
