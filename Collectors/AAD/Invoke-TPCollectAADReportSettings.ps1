#Requires -Version 7.0
#
# Invoke-TPCollectAADReportSettings.ps1
# Dependencies: Invoke-TPGraphRequest, Get-TPObjectField, Get-TPGraphReadFailureNote,
#               Get-TPRunCloudEnvironment, Get-TPCloudEnvironment (Lib/),
#               Set-TPRawData, Register-TPException, Register-TPCoverage
#
# Purpose:  Whether the tenant hides user, group and site names in Microsoft 365
#           usage reports (adminReportSettings.displayConcealedNames), for the
#           AI readiness review's app activity condition. No control reads it:
#           a view-only key (Get-TPCollectorCatalog ViewOnly), so its
#           completeness never moves a score or the maturity label.
# Sets:     AAD-ReportSettings (Data.DisplayConcealedNames: $true / $false, or
#           $null when not read; Data.Note; Data.SectionStatus.ReportSettings:
#           NotRun / Collected / Failed).
# Consumes: nothing.
# Scopes:   ReportSettings.Read.All (delegated and application; the least
#           privileged permission for this read). GET only.
#
# Reads:
#   GET /v1.0/admin/reportSettings. Microsoft Learn marks it unavailable in US
#   Government L4 (GCC High), L5 (DoD) and 21Vianet, so with -Environment
#   gcchigh or dod it is not called and the section stays NotRun with the
#   "Not available in this Microsoft cloud" note: never a failed read.

function Invoke-TPCollectAADReportSettings {
    [CmdletBinding()]
    param([AllowNull()] [scriptblock] $Progress)

    $say = { param($m) if ($Progress) { & $Progress $m } else { Write-Verbose $m } }
    $result = [ordered]@{
        CollectorId = 'AAD-ReportSettings'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success     = $false
        Data        = [ordered]@{
            DisplayConcealedNames = $null
            Note                  = ''
            SectionStatus         = [ordered]@{ ReportSettings = 'NotRun' }
        }
    }
    $coverage = 'Failed'
    try {
        $cloudName = Get-TPRunCloudEnvironment
        if ($cloudName -in @('gcchigh', 'dod')) {
            $cloud = Get-TPCloudEnvironment -Name $cloudName
            $result.Data.Note = "$script:TPCloudUnavailablePrefix Microsoft Graph does not offer the Microsoft 365 report settings (GET /admin/reportSettings) in $($cloud.Label) (-Environment $($cloud.Name)), so whether report names are hidden is not read."
            $result.Success = $true
            $coverage = 'Skipped'
            & $say $result.Data.Note
            return $result
        }
        try {
            $resp = Invoke-TPGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/admin/reportSettings' -ErrorAction Stop
            $value = Get-TPObjectField -Item $resp -Key 'displayConcealedNames' -Default $null
            # A JSON boolean only: a missing or non-boolean value is unread, never "names shown".
            if ($value -is [bool]) {
                $result.Data.DisplayConcealedNames = $value
                $result.Data.SectionStatus.ReportSettings = 'Collected'
            } else {
                $result.Data.SectionStatus.ReportSettings = 'Failed'
                $result.Data.Note = 'The report settings did not return displayConcealedNames as true or false; whether report names are hidden is not read.'
            }
        } catch {
            $result.Data.SectionStatus.ReportSettings = 'Failed'
            $result.Data.Note = Get-TPGraphReadFailureNote -ErrorRecord $_ -Permission 'ReportSettings.Read.All' -DelegatedRoles 'Reports Reader or Global Reader'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'AAD-ReportSettings' -Message $result.Data.Note
            }
        }
        $result.Success = $true
        $coverage = if ($result.Data.SectionStatus.ReportSettings -eq 'Collected') { 'Collected' } else { 'Partial' }
        & $say "Report settings: $($result.Data.SectionStatus.ReportSettings)."
    } catch {
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'AAD-ReportSettings' -Message "Report settings were not read: $($_.Exception.Message)"
        }
    } finally {
        if (Get-Command Set-TPRawData -ErrorAction SilentlyContinue) { Set-TPRawData -Key 'AAD-ReportSettings' -Data $result }
        if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
            $note = if ($result.Data.Note) { $result.Data.Note } else { "displayConcealedNames = $($result.Data.DisplayConcealedNames)" }
            Register-TPCoverage -Family 'AAD-ReportSettings' -Status $coverage -Note $note
        }
    }
    return $result
}
