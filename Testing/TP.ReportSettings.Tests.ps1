#Requires -Version 7.0
#
# TP.ReportSettings.Tests.ps1
#
# Guards the Microsoft 365 report settings read for the AI readiness review
# (Collectors/AAD/Invoke-TPCollectAADReportSettings.ps1) and the view scope
# ReportSettings.Read.All in Lib/Get-TPGraphConsent.ps1:
#   - true and false are stored; a missing or non-boolean value is Failed, never
#     "names shown"; a 403 is Failed with a note naming the scope
#   - GCC High and DoD make no Graph call: the section is NotRun, coverage is
#     Skipped and the note carries the not-available-in-this-cloud prefix
#   - the scope is requested (delegated, application, batch) and is a view
#     scope, never a control in the consent control map
#   - it is a view: it adds no finding and is a view-only collector key
# Data keys consumed: synthetic Graph responses only.
# Graph scopes / cmdlets: none (Invoke-TPGraphRequest is replaced in the module).

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:Mod = Get-Module TenantPosture
    # Response: a hashtable to return, or a string starting 'throw:' to throw.
    function Run($Response, [string] $Cloud = '') {
        Clear-TPState
        & $script:Mod {
            param($resp, $cloud)
            if ($cloud) { Set-TPRunCloudEnvironment -Name $cloud }
            $script:TPFakeResp = $resp
            $script:TPFakeCalls = [System.Collections.Generic.List[string]]::new()
            function script:Invoke-TPGraphRequest {
                param([string] $Uri, [string] $Method = 'GET', $Headers, $OutputType)
                $script:TPFakeCalls.Add("$Method $Uri")
                if ($script:TPFakeResp -is [string] -and $script:TPFakeResp.StartsWith('throw:')) { throw $script:TPFakeResp.Substring(6) }
                return $script:TPFakeResp
            }
            $null = Invoke-TPCollectAADReportSettings
            Remove-Item function:script:Invoke-TPGraphRequest -ErrorAction SilentlyContinue
        } $Response $Cloud
    }
    function Calls { @(& $script:Mod { $script:TPFakeCalls }) }
}

AfterAll { Clear-TPState }

Describe 'Report settings read (AAD-ReportSettings)' {
    It 'stores displayConcealedNames = true as Collected' {
        Run @{ id = 'x'; displayConcealedNames = $true }
        $r = Get-TPRawData -Key 'AAD-ReportSettings'
        $r.Success | Should -BeTrue
        $r.Data.DisplayConcealedNames | Should -BeTrue
        $r.Data.SectionStatus.ReportSettings | Should -Be 'Collected'
        (Get-TPCoverage)['AAD-ReportSettings'].Status | Should -Be 'Collected'
        Calls | Should -Be @('GET https://graph.microsoft.com/v1.0/admin/reportSettings')
    }
    It 'stores displayConcealedNames = false as Collected (names shown), not as unread' {
        Run @{ id = 'x'; displayConcealedNames = $false }
        $r = Get-TPRawData -Key 'AAD-ReportSettings'
        $r.Data.DisplayConcealedNames | Should -BeFalse
        $r.Data.DisplayConcealedNames | Should -Not -BeNullOrEmpty
        $r.Data.SectionStatus.ReportSettings | Should -Be 'Collected'
    }
    It 'a missing or string value is Failed and left $null, never read as "names shown"' -TestCases @(
        @{ Resp = @{ id = 'x' } }
        @{ Resp = @{ id = 'x'; displayConcealedNames = 'false' } }
    ) {
        Run $Resp
        $r = Get-TPRawData -Key 'AAD-ReportSettings'
        $r.Data.DisplayConcealedNames | Should -BeNullOrEmpty
        $r.Data.SectionStatus.ReportSettings | Should -Be 'Failed'
        (Get-TPCoverage)['AAD-ReportSettings'].Status | Should -Be 'Partial'
    }
    It 'a 403 is Failed with a note naming ReportSettings.Read.All, and is registered' {
        Run 'throw:Response status code does not indicate success: 403 (Forbidden).'
        $r = Get-TPRawData -Key 'AAD-ReportSettings'
        $r.Success | Should -BeTrue
        $r.Data.SectionStatus.ReportSettings | Should -Be 'Failed'
        $r.Data.DisplayConcealedNames | Should -BeNullOrEmpty
        $r.Data.Note | Should -Match 'ReportSettings\.Read\.All'
        @(Get-TPExceptions | Where-Object { $_.Source -eq 'AAD-ReportSettings' }).Count | Should -Be 1
    }
    It 'in <Cloud> makes no Graph call and records the cloud, not a failed read' -TestCases @(@{ Cloud = 'gcchigh' }, @{ Cloud = 'dod' }) {
        Run @{ displayConcealedNames = $true } -Cloud $Cloud
        Calls | Should -HaveCount 0
        $r = Get-TPRawData -Key 'AAD-ReportSettings'
        $r.Success | Should -BeTrue
        $r.Data.SectionStatus.ReportSettings | Should -Be 'NotRun'
        $r.Data.DisplayConcealedNames | Should -BeNullOrEmpty
        (& $script:Mod { param($n) Test-TPCloudUnavailableNote $n } $r.Data.Note) | Should -BeTrue
        (Get-TPCoverage)['AAD-ReportSettings'].Status | Should -Be 'Skipped'
    }
    It 'in GCC (moderate) still reads it' {
        Run @{ displayConcealedNames = $true } -Cloud 'gcc'
        Calls | Should -HaveCount 1
        (Get-TPRawData -Key 'AAD-ReportSettings').Data.SectionStatus.ReportSettings | Should -Be 'Collected'
    }
    It 'adds no finding and is a view-only collector key' {
        Run @{ displayConcealedNames = $true }
        @(Get-TPFindings).Count | Should -Be 0
        $entry = @(& $script:Mod { Get-TPCollectorCatalog } | Where-Object { $_.Function -eq 'Invoke-TPCollectAADReportSettings' })
        $entry.Count | Should -Be 1
        $entry[0].Keys | Should -Be @('AAD-ReportSettings')
        $entry[0].ViewOnly | Should -BeTrue
        $cfg = Get-Content (Join-Path $PSScriptRoot '..' 'Config' 'ai-readiness-review.json') -Raw | ConvertFrom-Json
        $cfg.ViewOnlyRawDataKeys | Should -Contain 'AAD-ReportSettings'
    }
}

Describe 'ReportSettings.Read.All is requested as a view scope' {
    It 'is in the delegated, application and batch scope lists' {
        @(& $script:Mod { Get-TPGraphScopeList }) | Should -Contain 'ReportSettings.Read.All'
        @(& $script:Mod { Get-TPAppPermissionList }) | Should -Contain 'ReportSettings.Read.All'
        (Get-Content (Join-Path $PSScriptRoot '..' 'Invoke-TPBatchAssessment.ps1') -Raw) | Should -Match "'ReportSettings\.Read\.All'"
    }
    It 'names the AI readiness view and no control' {
        $views = @(& $script:Mod { Get-TPConsentViewScopeMap })
        @($views | Where-Object Scope -eq 'ReportSettings.Read.All').View | Should -Be @('AI readiness review: app activity condition (whether report names are hidden)')
        @(& $script:Mod { Get-TPConsentScopeMap } | Where-Object Scope -eq 'ReportSettings.Read.All') | Should -HaveCount 0
        @(& $script:Mod { Get-TPConsentScopeMap -Mode AppOnly } | Where-Object Scope -eq 'ReportSettings.Read.All') | Should -HaveCount 0
    }
    It 'an app-only run without it reports it missing' {
        $missing = @(& $script:Mod {
            $all = @(Get-TPAppPermissionList | Where-Object { $_ -ne 'ReportSettings.Read.All' })
            Set-TPGraphConsentState -Mode AppOnly -GrantedScopes $all -RequestedScopes @()
        })
        $missing | Should -Contain 'ReportSettings.Read.All'
    }
    It 'a delegated run that granted it reports nothing missing for it' {
        $missing = @(& $script:Mod {
            $s = @(Get-TPGraphScopeList)
            Set-TPGraphConsentState -Mode Delegated -GrantedScopes $s -RequestedScopes $s
        })
        $missing | Should -Not -Contain 'ReportSettings.Read.All'
    }
}
