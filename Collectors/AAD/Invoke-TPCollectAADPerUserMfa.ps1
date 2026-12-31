#Requires -Version 7.6
#
# Invoke-TPCollectAADPerUserMfa.ps1
# Dependencies: Invoke-TPGraphRequest, Get-TPGraphPagesBounded, Format-TPGraphError,
#               Get-TPPerUserMfaState (Lib/Get-TPUserMfaCoverage.ps1),
#               Get-TPObjectField, ConvertTo-TPTriStateBool, Set-TPRawData,
#               Register-TPException, Register-TPCoverage
#
# Purpose:  Which accounts still have legacy per-user MFA turned on (AAD-18.2).
# Sets:     AAD-PerUserMfa (Data.Accounts: UserPrincipalName / State / UserType /
#           AccountEnabled, only for accounts whose state is enabled or enforced;
#           Data.Counts Accounts / Read / Disabled / Failed / NotRead;
#           Data.StoppedBy '' / ReadLimit / TimeLimit; Data.SectionStatus Accounts /
#           PerUserMfa, each NotRun / Collected / Truncated / Failed / RoleMissing).
# Scopes:   User.Read.All, Policy.Read.All, both already in the tool's scope list
#           (no re-consent). GET only.
#
# Reads:
#   GET /v1.0/users?$select=id,userPrincipalName,userType,accountEnabled, members
#       and guests, to the last page or 200 pages (Truncated).
#   GET /beta/users/{id}/authentication/requirements, one per account, in the
#       order enabled members, enabled guests, everyone else, at most
#       -MaxReads and -MaxMinutes (Truncated: a capped read can show that an
#       account is left on, never that none is).
#
# Data minimization: an account whose per-user MFA is off is counted, not named.

function Invoke-TPCollectAADPerUserMfa {
    [CmdletBinding()]
    param(
        [ValidateRange(1, 100000)] [int] $MaxReads = 2000,
        [ValidateRange(0, 240)] [double] $MaxMinutes = 10
    )

    $result = [ordered]@{
        CollectorId = 'AAD-PerUserMfa'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success     = $false
        Data        = [ordered]@{
            Accounts      = @()
            Counts        = [ordered]@{ Accounts = 0; Read = 0; Disabled = 0; Failed = 0; NotRead = 0 }
            StoppedBy     = ''
            SectionStatus = [ordered]@{ Accounts = 'NotRun'; PerUserMfa = 'NotRun' }
        }
    }
    try {
        $page = Get-TPGraphPagesBounded -Uri 'https://graph.microsoft.com/v1.0/users?$select=id,userPrincipalName,userType,accountEnabled&$top=999' -MaxPages 200
        $result.Data.SectionStatus.Accounts = if ($page.Complete) { 'Collected' } else { 'Truncated' }
        $accounts = @($page.Items | ForEach-Object {
            $on   = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'accountEnabled' -Default $null)
            $type = [string](Get-TPObjectField -Item $_ -Key 'userType' -Default '')
            [pscustomobject]@{
                Id = [string](Get-TPObjectField -Item $_ -Key 'id' -Default ''); Upn = [string](Get-TPObjectField -Item $_ -Key 'userPrincipalName' -Default '')
                Type = $type; Enabled = $on
                Order = $(if ($on -eq $false) { 2 } elseif ($type -eq 'Guest') { 1 } else { 0 })
            }
        } | Where-Object { $_.Id } | Sort-Object -Property Order -Stable)
        $counts = $result.Data.Counts
        $counts.Accounts = $accounts.Count

        $left = [System.Collections.Generic.List[object]]::new()
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $denied = $false; $asked = 0
        foreach ($a in $accounts) {
            if ($asked -ge $MaxReads) { $result.Data.StoppedBy = 'ReadLimit'; break }
            if ($clock.Elapsed.TotalMinutes -ge $MaxMinutes) { $result.Data.StoppedBy = 'TimeLimit'; break }
            $asked++
            $one = Get-TPPerUserMfaState -UserId $a.Id
            if ($one.State -eq 'RoleMissing') {
                $denied = $true
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) { Register-TPException -Source 'AAD-PerUserMfa' -Message $one.Note }
                break
            }
            if ($one.State -eq 'Failed') {
                $counts.Failed++
                if ($counts.Failed -le 5 -and (Get-Command Register-TPException -ErrorAction SilentlyContinue)) { Register-TPException -Source 'AAD-PerUserMfa' -Message $one.Note }
                continue
            }
            $counts.Read++
            if ($one.State -eq 'disabled') { $counts.Disabled++; continue }
            $left.Add([ordered]@{ UserPrincipalName = $a.Upn; State = $one.State; UserType = $a.Type; AccountEnabled = $a.Enabled })
        }
        $counts.NotRead = $accounts.Count - $counts.Read - $counts.Failed
        if ($counts.Failed -gt 5 -and (Get-Command Register-TPException -ErrorAction SilentlyContinue)) {
            Register-TPException -Source 'AAD-PerUserMfa' -Message "$($counts.Failed) accounts' per-user MFA states were not read in all; the first five are recorded."
        }
        $result.Data.Accounts = $left.ToArray()
        # An empty list is not a tenant without accounts: the signed-in account at
        # least exists, so nothing was established.
        $result.Data.SectionStatus.PerUserMfa =
            if ($denied) { 'RoleMissing' }
            elseif ($counts.Failed -gt 0 -or $accounts.Count -eq 0) { 'Failed' }
            elseif ($result.Data.StoppedBy -or $result.Data.SectionStatus.Accounts -ne 'Collected') { 'Truncated' }
            else { 'Collected' }
        $result.Success = $true
    } catch {
        $result.Data.SectionStatus.Accounts = 'Failed'
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-PerUserMfa' -Message "The accounts whose per-user MFA state to read were not listed: $(Format-TPGraphError $_)."
        }
    } finally {
        Set-TPRawData -Key 'AAD-PerUserMfa' -Data $result
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            $status = if (-not $result.Success) { 'Failed' } elseif ($result.Data.SectionStatus.PerUserMfa -eq 'Collected') { 'Collected' } else { 'Partial' }
            Register-TPCoverage -Family 'AAD-PerUserMfa' -Status $status -Note "$($result.Data.Counts.Read) of $($result.Data.Counts.Accounts) account(s) read; section $($result.Data.SectionStatus.PerUserMfa)"
        }
    }
    return $result
}
