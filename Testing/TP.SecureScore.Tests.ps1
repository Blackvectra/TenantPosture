#Requires -Version 7.0
#
# TP.SecureScore.Tests.ps1
#
# Proves AAD-13.1 (Microsoft Secure Score) discriminates against Microsoft's OWN
# peer benchmark (averageComparativeScores) — at/above the peer average is
# Satisfied, below is Gap — with a threshold fallback when no benchmark is
# returned, and NotApplicable when Secure Score wasn't collected or carries no
# maximum score. The Secure Score control profiles the tenant set to ThirdParty
# or Ignored are context only: read by the real inventory collector, they add a
# sentence to the Detail and never move the verdict (present, failed, absent).

Describe 'AAD-13.1 Secure Score control discriminates on the peer benchmark' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop

        function Set-SS {
            param($SecureScore)
            Clear-TPState
            $data = @{ SubscribedSkus = @() }
            if ($null -ne $SecureScore) { $data['SecureScore'] = $SecureScore }
            Set-TPRawData -Key 'AAD-Inventory' -Data ([pscustomobject]@{
                CollectorId = 'x'; CollectedAt = 'n'; Success = $true; Data = $data
            })
        }
        function State { (Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-13.1' } | Select-Object -First 1).State }
    }

    It 'Satisfied when the tenant is AT/ABOVE the AllTenants peer average' {
        # tenant 60/100 = 60%, peer average 45/100 = 45% -> at/above -> Satisfied
        Set-SS -SecureScore @{
            CurrentScore = 60; MaxScore = 100; Percentage = 60; CreatedDate = '2026-07-10'
            AverageComparativeScores = @(@{ Basis = 'AllTenants'; AverageScore = 45 })
        }
        Test-TPControlInventorySecureScore
        State | Should -Be 'Satisfied'
    }

    It 'Gap when the tenant is BELOW the peer average' {
        # tenant 30%, peer average 45% -> below -> Gap
        Set-SS -SecureScore @{
            CurrentScore = 30; MaxScore = 100; Percentage = 30; CreatedDate = '2026-07-10'
            AverageComparativeScores = @(@{ Basis = 'AllTenants'; AverageScore = 45 })
        }
        Test-TPControlInventorySecureScore
        State | Should -Be 'Gap'
    }

    It 'reads the peer average as a percentage, not points (live shape: max 1165, AllTenants 53.99)' {
        # The fixtures above use MaxScore = 100, where points and percent are
        # the same number, which hid the bug: dividing 53.99 by 1165 printed a
        # "5% average" and passed a tenant sitting at 40%.
        Set-SS -SecureScore @{
            CurrentScore = 466; MaxScore = 1165; Percentage = 40; CreatedDate = '2026-09-25'
            AverageComparativeScores = @(@{ Basis = 'AllTenants'; AverageScore = 53.99 })
        }
        Test-TPControlInventorySecureScore
        State | Should -Be 'Gap'
        Clear-TPState
        Set-SS -SecureScore @{
            CurrentScore = 807; MaxScore = 1165; Percentage = 69; CreatedDate = '2026-09-25'
            AverageComparativeScores = @(@{ Basis = 'AllTenants'; AverageScore = 53.99 })
        }
        Test-TPControlInventorySecureScore
        $f = Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-13.1' } | Select-Object -First 1
        $f.State  | Should -Be 'Satisfied'
        $f.Detail | Should -Match '54% average'
    }

    It 'falls back to the absolute band when NO benchmark is returned' {
        # No AverageComparativeScores -> 75% -> Satisfied on the >=70 band
        Set-SS -SecureScore @{ CurrentScore = 75; MaxScore = 100; Percentage = 75; CreatedDate = '2026-07-10'; AverageComparativeScores = @() }
        Test-TPControlInventorySecureScore
        State | Should -Be 'Satisfied'
        # 40% -> Gap on the <50 band
        Set-SS -SecureScore @{ CurrentScore = 40; MaxScore = 100; Percentage = 40; CreatedDate = '2026-07-10'; AverageComparativeScores = @() }
        Test-TPControlInventorySecureScore
        State | Should -Be 'Gap'
    }

    It 'NotApplicable when Secure Score was not collected' {
        Set-SS -SecureScore $null
        Test-TPControlInventorySecureScore
        State | Should -Be 'NotApplicable'
    }

    It 'names the benchmark it compared against, never "comparable organizations" for the all-tenants average' {
        # AllTenants is every Microsoft 365 tenant, not a peer group of similar ones.
        Set-SS -SecureScore @{
            CurrentScore = 30; MaxScore = 100; Percentage = 30; CreatedDate = '2026-07-10'
            AverageComparativeScores = @(@{ Basis = 'AllTenants'; AverageScore = 45 })
        }
        Test-TPControlInventorySecureScore
        $f = Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-13.1' } | Select-Object -First 1
        $f.State  | Should -Be 'Gap'
        $f.Detail | Should -Match 'average for all Microsoft 365 tenants'
        $f.Detail | Should -Not -Match 'comparable'
    }

    It 'NotApplicable, never "0% - Critical", when Microsoft returned no maximum score' {
        # The collector writes Percentage 0 when maxScore is absent or 0.
        Set-SS -SecureScore @{ CurrentScore = 0; MaxScore = 0; Percentage = 0; CreatedDate = ''; AverageComparativeScores = @() }
        Test-TPControlInventorySecureScore
        $f = Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-13.1' } | Select-Object -First 1
        $f.State  | Should -Be 'NotApplicable'
        $f.Detail | Should -Not -Match 'Critical'
    }
}

Describe 'AAD-13.1 Secure Score control profile states are context, never the verdict (real inventory collector)' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod  = Get-Module 'TenantPosture'
        $script:Orig = & $script:Mod { ${function:Invoke-TPGraphRequest} }
        # Raw Graph v1.0 shapes. secureScore: tenant 60 of 100, all-tenant average 45.
        $script:Score = @{ value = @(@{ id = 't_2026-12-01'; createdDateTime = '2026-12-01T00:00:00Z'; currentScore = 60.0; maxScore = 100.0; activeUserCount = 10
                                       averageComparativeScores = @(@{ basis = 'AllTenants'; averageScore = 45.0 }); controlScores = @() }) }
        function script:Upd([string] $State, [string] $When) {
            @{ assignedTo = ''; comment = 'Covered by our other vendor, ticket 4411'; state = $State; updatedBy = 'secadmin@contoso.example'; updatedDateTime = $When }
        }
        function script:Prof([string] $Id, [string] $Title, [object[]] $Updates) {
            @{ id = $Id; azureTenantId = '00000000-0000-0000-0000-0000000000aa'; title = $Title; actionType = 'Config'; controlCategory = 'Identity'; service = 'AzureAD'
               maxScore = 10.0; tier = 'Core'; deprecated = $false; rank = 1; controlStateUpdates = @($Updates); complianceInformation = $null
               vendorInformation = @{ provider = 'SecureScore'; vendor = 'Microsoft' } }
        }
        $script:Profiles = @{ value = @(
            (Prof 'MFARegistrationV2' 'Ensure all users can complete multifactor authentication' @(Upd 'Default' '2026-10-01T00:00:00Z'; Upd 'ThirdParty' '2026-11-01T00:00:00Z')),
            (Prof 'BlockLegacyAuthentication' 'Enable policy to block legacy authentication' @(Upd 'ignored' '2026-11-02T00:00:00Z')),
            (Prof 'SelfServicePasswordReset' 'Enable self-service password reset' @(Upd 'Ignored' '2026-09-01T00:00:00Z'; Upd 'Default' '2026-11-03T00:00:00Z')),
            (Prof 'DLPEnabled' 'Turn on DLP' @(Upd 'Default' '2026-11-04T00:00:00Z')),
            (Prof 'NoUpdates' 'A profile nobody touched' @())) }
        # $Mode: Collected (one page), Failed (403), Endless (nextLink forever).
        function script:Run([string] $Mode = 'Collected') {
            & $script:Mod { param($score, $profiles, $mode)
                $script:T_Score = $score; $script:T_Prof = $profiles; $script:T_Mode = $mode
                Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match '/security/secureScores\?') { return $script:T_Score }
                    if ($Uri -match '/security/secureScoreControlProfiles') {
                        if ($script:T_Mode -eq 'Failed') { throw [System.Exception]::new('Response status code does not indicate success: Forbidden (Forbidden).') }
                        if ($script:T_Mode -eq 'Endless') { return @{ value = $script:T_Prof.value; '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/security/secureScoreControlProfiles?$skip=50' } }
                        return $script:T_Prof }
                    throw "no route: $Uri" } } $script:Score $script:Profiles $Mode
            Clear-TPState
            Invoke-TPCollectAADInventory 3>$null | Out-Null
            Test-TPControlInventorySecureScore
            Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-13.1' } | Select-Object -First 1
        }
    }
    AfterAll { & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $script:Orig }

    It 'counts the latest state of each profile, case-insensitively, and keeps only counts and titles' {
        $f = Run
        $d = (Get-TPRawData -Key 'AAD-Inventory').Data
        $d.SectionStatus.SecureScoreStates | Should -Be 'Collected'
        $d.SecureScoreStates.ProfileCount | Should -Be 5
        $d.SecureScoreStates.ThirdPartyCount | Should -Be 1
        $d.SecureScoreStates.IgnoredCount | Should -Be 1 -Because 'lower-case "ignored" counts; an Ignored later set back to Default does not'
        @($d.SecureScoreStates.IgnoredTitles) | Should -Be @('Enable policy to block legacy authentication')
        $json = $d.SecureScoreStates | ConvertTo-Json -Depth 5
        $json | Should -Not -Match 'secadmin|ticket 4411|assignedTo|updatedBy|comment' -Because 'the owner asked for titles and state only'
        $f.State | Should -Be 'Satisfied'
        $f.Detail | Should -Match 'Secure Score context: 1 control profile\(s\) carry the tenant-set state ThirdParty \(Ensure all users can complete multifactor authentication\) and 1 carry Ignored \(Enable policy to block legacy authentication\)\. These are self-attested states that Microsoft cannot verify\.'
        $f.Detail | Should -Not -Match 'points|Risk accepted|Resolved through'
    }
    It 'a failed profile read leaves the verdict and Detail as they were, and records only the status' {
        $ref = Run
        $f = Run 'Failed'
        (Get-TPRawData -Key 'AAD-Inventory').Data.SectionStatus.SecureScoreStates | Should -Be 'Failed'
        $f.State | Should -Be $ref.State
        $f.Detail | Should -Not -Match 'Secure Score context'
        $ex = @(Get-TPExceptions | Where-Object { $_.Source -eq 'AAD-SecureScoreProfiles' })
        $ex.Count | Should -Be 1; $ex[0].Message | Should -Match 'HTTP 403'; $ex[0].Message | Should -Not -Match 'does not indicate success'
    }
    It 'a results file from before the read (section absent) gives the same verdict with no context sentence' {
        $ref = Run
        $raw = Get-TPRawData -Key 'AAD-Inventory'
        $raw.Data.Remove('SecureScoreStates'); $raw.Data.SectionStatus.Remove('SecureScoreStates')
        Clear-TPState; Set-TPRawData -Key 'AAD-Inventory' -Data $raw
        Test-TPControlInventorySecureScore
        $f = Get-TPFindings | Where-Object { $_.ControlId -eq 'AAD-13.1' } | Select-Object -First 1
        $f.State | Should -Be $ref.State
        $f.Detail | Should -Not -Match 'Secure Score context'
    }
    It 'a list cut at the page cap is Truncated, its counts lower bounds, and the verdict unchanged' {
        $ref = Run
        $f = Run 'Endless'
        (Get-TPRawData -Key 'AAD-Inventory').Data.SectionStatus.SecureScoreStates | Should -Be 'Truncated'
        $f.State | Should -Be $ref.State
        $f.Detail | Should -Match 'at least 20 control profile\(s\) carry the tenant-set state ThirdParty'
        $f.Detail | Should -Match 'Counted from 20 pages, truncated\.'
    }
}

Describe 'Secure Score controlScores: every score kept and the read marked complete (real inventory collector, AI readiness review section 9)' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod  = Get-Module 'TenantPosture'
        $script:Orig = & $script:Mod { ${function:Invoke-TPGraphRequest} }
        # The secureScore resource as GET /security/secureScores?$top=1 returns it
        # (Microsoft Graph v1.0): controlScores carry controlCategory, controlName,
        # description and score, and no per-control maximum.
        $cats = 'Identity', 'Data', 'Device', 'Apps'
        $controls = @(1..27 | ForEach-Object {
            @{ controlCategory = $cats[$_ % 4]; controlName = "ControlName$_"; description = "Description $_"; score = [double]($_ % 5) } })
        $script:ScoreBody = @{ '@odata.context' = 'https://graph.microsoft.com/v1.0/$metadata#security/secureScores'
            value = @(@{ id = '00000000-0000-0000-0000-0000000000aa_2026-12-01'; azureTenantId = '00000000-0000-0000-0000-0000000000aa'
                activeUserCount = 30; createdDateTime = '2026-12-01T00:00:00Z'; currentScore = 387.0; enabledServices = @('HasExchange', 'HasSharePoint')
                licensedUserCount = 30; maxScore = 697.0
                averageComparativeScores = @(@{ basis = 'AllTenants'; averageScore = 79.0 }, @{ basis = 'TotalSeats'; averageScore = 80.0 })
                controlScores = $controls
                vendorInformation = @{ provider = 'SecureScore'; providerVersion = $null; subProvider = $null; vendor = 'Microsoft' } }) }
        function script:RunInv([string] $Mode = 'Collected', $Body = $script:ScoreBody) {
            & $script:Mod { param($score, $mode)
                $script:T_Score = $score; $script:T_Mode = $mode
                Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match '/security/secureScores\?') {
                        if ($script:T_Mode -eq 'Failed') { throw [System.Exception]::new('Response status code does not indicate success: Forbidden (Forbidden).') }
                        return $script:T_Score }
                    if ($Uri -match '/security/secureScoreControlProfiles') { return @{ value = @() } }
                    throw "no route: $Uri" } } $Body $Mode
            Clear-TPState
            Invoke-TPCollectAADInventory 3>$null | Out-Null
            (Get-TPRawData -Key 'AAD-Inventory').Data
        }
    }
    AfterAll { & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $script:Orig }

    It 'keeps every controlScore Microsoft returned, not the first 20, and marks the read complete' {
        $d = RunInv
        @($d.SecureScore.ControlScores).Count | Should -Be 27
        $d.SecureScore.ControlScoresComplete | Should -BeTrue
        $d.SectionStatus.SecureScore | Should -Be 'Collected'
        @($d.SecureScore.ControlScores | ForEach-Object ControlCategory | Sort-Object -Unique) | Should -Be @('Apps', 'Data', 'Device', 'Identity')
        $d.SecureScore.CurrentScore | Should -Be 387
        $d.SecureScore.MaxScore | Should -Be 697
    }
    It 'a response without a controlScores list is not marked complete' {
        $b = $script:ScoreBody | ConvertTo-Json -Depth 8 | ConvertFrom-Json -AsHashtable
        $b.value[0].Remove('controlScores')
        $d = RunInv 'Collected' $b
        $d.SecureScore.ControlScoresComplete | Should -BeFalse
    }
    It 'a failed read is recorded as Failed, never as an empty score' {
        $d = RunInv 'Failed'
        $d.SectionStatus.SecureScore | Should -Be 'Failed'
        $d.SecureScore | Should -BeNullOrEmpty
    }
}
