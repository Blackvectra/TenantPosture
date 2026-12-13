#Requires -Version 7.6
#
# TP.TenantCreation.Tests.ps1
# TenantPosture
#
# AAD-4.2 (CIS 5.1.2.3, "non-admin users restricted from creating tenants") judges
# authorizationPolicy.defaultUserRolePermissions.allowedToCreateTenants. The collector
# cast the value to [bool] with a default of $true, so a response that omitted the
# property (the object is optional on authorizationPolicy) scored a Partial nobody's
# configuration earned, and a $null in the raw data scored Satisfied. Not returned is
# unknown: NotApplicable, never a verdict. The setting is the control's only judged
# component, so a tenant that allows creation is a Gap, not part-way (Partial).

Describe 'AAD-4.2 tenant creation reads the documented authorizationPolicy shape' {

    BeforeAll {
        $script:RepoRoot = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:OrigGraph = & $script:Mod { ${function:Invoke-TPGraphRequest} }
        # Drives the real collector over a raw Graph response, then the real evaluator.
        function script:Run([string] $Json) {
            Clear-TPState
            & $script:Mod { param($j) $script:T_Auth = $j | ConvertFrom-Json -AsHashtable
                Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match 'authorizationPolicy') { return $script:T_Auth }
                    throw "no route: $Uri" } } $Json
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            Test-TPControlAADExternalCollab 3>$null | Out-Null
            @(Get-TPFindings | Where-Object ControlId -eq 'AAD-4.2')[0]
        }
        $script:Head = '{"id":"authorizationPolicy","allowInvitesFrom":"adminsAndGuestInviters","guestUserRoleId":"2af84b1e-32c8-42b7-82bc-daa82404023b"'
    }
    AfterAll { & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $script:OrigGraph }

    It 'creation restricted (false) is Satisfied' {
        (Run ($script:Head + ',"defaultUserRolePermissions":{"allowedToCreateApps":false,"allowedToCreateTenants":false}}')).State | Should -Be 'Satisfied'
    }

    It 'creation allowed (true, the Microsoft default) is a Gap' {
        $f = Run ($script:Head + ',"defaultUserRolePermissions":{"allowedToCreateApps":false,"allowedToCreateTenants":true}}')
        $f.State | Should -Be 'Gap' -Because 'the only judged setting is wrong; Partial is for configuration part-way'
        $f.Detail | Should -Match 'create new tenants'
    }

    It 'property omitted inside defaultUserRolePermissions is not assessed' {
        $f = Run ($script:Head + ',"defaultUserRolePermissions":{"allowedToCreateApps":false}}')
        $f.State | Should -Be 'NotApplicable' -Because 'not returned is unknown, never the default'
        $f.Detail | Should -Match 'not returned'
    }

    It 'defaultUserRolePermissions omitted entirely is not assessed' {
        (Run ($script:Head + '}')).State | Should -Be 'NotApplicable'
    }

    It 'a null value in raw data (replayed results) is not assessed, not Satisfied' {
        Clear-TPState
        Set-TPRawData -Key 'AAD-IdentityGovernance' -Data @{ Success = $true; Data = @{ SectionStatus = @{ ExternalCollab = 'Collected' }; ExternalCollab = @{ DefaultUserRolePermissions = @{ AllowedToCreateTenants = $null } } } }
        Test-TPControlAADExternalCollab 3>$null | Out-Null
        @(Get-TPFindings | Where-Object ControlId -eq 'AAD-4.2')[0].State | Should -Be 'NotApplicable'
    }

    It 'a string value is not cast to a verdict' {
        Clear-TPState
        Set-TPRawData -Key 'AAD-IdentityGovernance' -Data @{ Success = $true; Data = @{ SectionStatus = @{ ExternalCollab = 'Collected' }; ExternalCollab = @{ DefaultUserRolePermissions = @{ AllowedToCreateTenants = 'false' } } } }
        Test-TPControlAADExternalCollab 3>$null | Out-Null
        @(Get-TPFindings | Where-Object ControlId -eq 'AAD-4.2')[0].State | Should -Be 'NotApplicable'
    }
}
