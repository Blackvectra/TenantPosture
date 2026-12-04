#Requires -Version 7.6
#
# TP.UserAppCreation.Tests.ps1
# TenantPosture
#
# AAD-6.1 judges authorizationPolicy.defaultUserRolePermissions.allowedToCreateApps, read
# by two collectors (AAD-IdentityGovernance and AAD-AuthPolicies). Both cast the value to
# [bool] with a default of $true, so a response that omitted the property scored a Gap and
# the evaluator's "neither source returned it" branch could never run. Not returned is
# unknown: NotApplicable. The tests drive both real collectors over one raw Graph response.

Describe 'AAD-6.1 user app registration reads the documented authorizationPolicy shape' {

    BeforeAll {
        $script:RepoRoot = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:OrigGraph = & $script:Mod { ${function:Invoke-TPGraphRequest} }
        function script:Run([string] $Json) {
            Clear-TPState
            & $script:Mod { param($j) $script:T_Auth = $j | ConvertFrom-Json -AsHashtable
                Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                    param([Parameter(Position = 0)][string] $Uri, [Parameter(Position = 1)][string] $Method = 'GET', $Headers, [string] $OutputType = 'HashTable')
                    if ($Uri -match 'authorizationPolicy') { return $script:T_Auth }
                    throw "no route: $Uri" } } $Json
            Invoke-TPCollectAADIdentityGovernance 3>$null | Out-Null
            Invoke-TPCollectAADAuthPolicies 3>$null | Out-Null
            Test-TPControlAADUserAppReg 3>$null | Out-Null
            @(Get-TPFindings | Where-Object ControlId -eq 'AAD-6.1')[0]
        }
        $script:Head = '{"id":"authorizationPolicy","allowInvitesFrom":"adminsAndGuestInviters","guestUserRoleId":"2af84b1e-32c8-42b7-82bc-daa82404023b"'
    }
    AfterAll { & $script:Mod { param($o) Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value $o } $script:OrigGraph }

    It 'registration restricted (false) is Satisfied' {
        (Run ($script:Head + ',"defaultUserRolePermissions":{"allowedToCreateApps":false}}')).State | Should -Be 'Satisfied'
    }

    It 'registration allowed (true) is a Gap' {
        (Run ($script:Head + ',"defaultUserRolePermissions":{"allowedToCreateApps":true}}')).State | Should -Be 'Gap'
    }

    It 'property omitted by both sources is not assessed, not a Gap' {
        $f = Run ($script:Head + ',"defaultUserRolePermissions":{"allowedToCreateTenants":false}}')
        $f.State | Should -Be 'NotApplicable' -Because 'not returned is unknown, never the default'
        $f.Detail | Should -Match 'not collected'
    }

    It 'a string value in raw data is not cast to a verdict' {
        Clear-TPState
        Set-TPRawData -Key 'AAD-IdentityGovernance' -Data @{ Success = $true; Data = @{ ExternalCollab = @{ DefaultUserRolePermissions = @{ AllowedToCreateApps = 'false' } } } }
        Test-TPControlAADUserAppReg 3>$null | Out-Null
        @(Get-TPFindings | Where-Object ControlId -eq 'AAD-6.1')[0].State | Should -Be 'NotApplicable' -Because "[bool]'false' is true"
    }
}
