#Requires -Version 7.0
#
# TP.HubSelfCheck.Tests.ps1
#
# Guards the cloud hub's security controls that can be proven without Azure
# (docs/CLOUD-HUB-SECURITY.md):
#   T1/T6 Test-TPHubAppCredential: the hub app holds no secret or certificate, exactly one
#         federated credential for the expected managed identity, issuer and audience, and
#         app instance property lock on for every property. Unread is a failure.
#   T8    No Cloud/ runbook writes a token to any output stream or interpolates it into text
#         other than an Authorization header.
# Fixtures are hashtables, the shape Invoke-TPGraphRequest returns.
# Data keys consumed: none. Graph scopes / cmdlets: none live.

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:Mi = '11111111-2222-4333-8444-555555555555'
    $script:Issuer = 'https://login.microsoftonline.com/99999999-8888-4777-8666-555555555555/v2.0'
    function New-App([object[]]$Pw = @(), [object[]]$Keys = @(), $Lock = @{ isEnabled = $true; allProperties = $true }) {
        $a = @{ id = 'obj'; appId = 'app'; passwordCredentials = $Pw; keyCredentials = $Keys }
        if ($null -ne $Lock) { $a.servicePrincipalLockConfiguration = $Lock } else { $a.servicePrincipalLockConfiguration = $null }
        $a
    }
    function New-Fic([string]$Subject = $script:Mi, [string]$Issuer = $script:Issuer, [string[]]$Aud = @('api://AzureADTokenExchange'), [string]$Name = 'hub-mi') {
        @{ id = [guid]::NewGuid().ToString(); name = $Name; subject = $Subject; issuer = $Issuer; audiences = $Aud }
    }
    function Invoke-Check($App, $Fics) {
        Test-TPHubAppCredential -Application $App -FederatedCredentials $Fics -ManagedIdentityObjectId $script:Mi -Issuer $script:Issuer
    }
}

Describe 'Hub self-check (T1, T6): the app registration' {
    It 'passes the expected shape: no credential, one federated credential, full lock' {
        $r = Invoke-Check (New-App) @(New-Fic)
        $r.Passed | Should -BeTrue
        @($r.Problems).Count | Should -Be 0
    }

    It 'fails on a client secret' {
        $r = Invoke-Check (New-App -Pw @(@{ keyId = 'k'; displayName = 'added' })) @(New-Fic)
        $r.Passed | Should -BeFalse
        ($r.Problems -join ' ') | Should -Match 'client secret'
    }

    It 'fails on a certificate' {
        $r = Invoke-Check (New-App -Keys @(@{ keyId = 'k'; type = 'AsymmetricX509Cert' })) @(New-Fic)
        $r.Passed | Should -BeFalse
        ($r.Problems -join ' ') | Should -Match 'certificate'
    }

    It 'fails when the credential lists were not read (absent is unknown, not none)' {
        $app = New-App; $app.Remove('passwordCredentials'); $app.Remove('keyCredentials')
        $r = Invoke-Check $app @(New-Fic)
        $r.Passed | Should -BeFalse
        @($r.Problems | Where-Object { $_ -match 'were not read' }).Count | Should -Be 2
    }

    It 'fails when the app could not be read at all' {
        (Invoke-Check $null @(New-Fic)).Passed | Should -BeFalse
    }

    It 'fails a second federated credential, even one that looks harmless' {
        $r = Invoke-Check (New-App) @((New-Fic), (New-Fic -Name 'github' -Subject 'repo:someone/x:ref:refs/heads/main' -Issuer 'https://token.actions.githubusercontent.com'))
        $r.Passed | Should -BeFalse
        ($r.Problems -join ' ') | Should -Match 'exactly one'
    }

    It 'fails a federated credential for another subject, issuer or audience' {
        (Invoke-Check (New-App) @(New-Fic -Subject '00000000-1111-4222-8333-444444444444')).Passed | Should -BeFalse
        (Invoke-Check (New-App) @(New-Fic -Issuer 'https://login.microsoftonline.com/00000000-1111-4222-8333-444444444444/v2.0')).Passed | Should -BeFalse
        (Invoke-Check (New-App) @(New-Fic -Aud @('api://AzureADTokenExchange', 'api://other'))).Passed | Should -BeFalse
    }

    It 'fails with no federated credential, or when they could not be read' {
        (Invoke-Check (New-App) @()).Passed | Should -BeFalse
        (Test-TPHubAppCredential -Application (New-App) -FederatedCredentials $null -ManagedIdentityObjectId $script:Mi -Issuer $script:Issuer).Passed | Should -BeFalse
    }

    It 'fails when instance lock is off, absent, or leaves a property unlocked' {
        (Invoke-Check (New-App -Lock @{ isEnabled = $false; allProperties = $true }) @(New-Fic)).Passed | Should -BeFalse
        (Invoke-Check (New-App -Lock $null) @(New-Fic)).Passed | Should -BeFalse
        $r = Invoke-Check (New-App -Lock @{ isEnabled = $true; allProperties = $false; credentialsWithUsageVerify = $true; credentialsWithUsageSign = $true }) @(New-Fic)
        $r.Passed | Should -BeFalse
        ($r.Problems -join ' ') | Should -Match 'tokenEncryptionKeyId'
    }

    It 'accepts a lock that names every property instead of allProperties' {
        $lock = @{ isEnabled = $true; allProperties = $false; credentialsWithUsageVerify = $true; credentialsWithUsageSign = $true; tokenEncryptionKeyId = $true }
        (Invoke-Check (New-App -Lock $lock) @(New-Fic)).Passed | Should -BeTrue
    }

    It 'reads a boolean Graph returns as text for what it says' {
        (Invoke-Check (New-App -Lock @{ isEnabled = 'False'; allProperties = 'True' }) @(New-Fic)).Passed | Should -BeFalse
        (Invoke-Check (New-App -Lock @{ isEnabled = 'True'; allProperties = 'True' }) @(New-Fic)).Passed | Should -BeTrue
    }
}

Describe 'Hub (T8): no runbook writes a token anywhere' {
    BeforeAll {
        $script:CloudFiles = @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'Cloud') -Filter '*.ps1' -File)
    }

    It 'there are runbooks to check' {
        $script:CloudFiles.Count | Should -BeGreaterThan 0
    }

    It '<_.Name>: a token variable reaches only an Authorization header or a parameter' -ForEach @(Get-ChildItem -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'Cloud') -Filter '*.ps1' -File) {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$null, [ref]$null)
        # A token variable: assigned from anything that reads .access_token, or from a
        # function whose name says it returns a token.
        $tokenVars = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($a in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
            $rhs = $a.Right.Extent.Text
            if ($rhs -match 'access_token|Get-\w*Token\b|-AsSecureString:\$false') {
                $v = $a.Left
                if ($v -is [System.Management.Automation.Language.ConvertExpressionAst]) { $v = $v.Child }
                if ($v -is [System.Management.Automation.Language.VariableExpressionAst]) { [void]$tokenVars.Add($v.VariablePath.UserPath) }
            }
        }
        foreach ($p in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ParameterAst] }, $true)) {
            if ($p.Name.VariablePath.UserPath -match 'Token$') { [void]$tokenVars.Add($p.Name.VariablePath.UserPath) }
        }
        $bad = [System.Collections.Generic.List[string]]::new()
        foreach ($use in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)) {
            $name = $use.VariablePath.UserPath
            if (-not $tokenVars.Contains($name)) { continue }
            $parent = $use.Parent
            # Allowed: its own declaration as a parameter.
            if ($parent -is [System.Management.Automation.Language.ParameterAst]) { continue }
            # Allowed: the left side of its own assignment.
            if ($parent -is [System.Management.Automation.Language.AssignmentStatementAst] -and $parent.Left -eq $use) { continue }
            if ($parent -is [System.Management.Automation.Language.ConvertExpressionAst] -and $parent.Parent -is [System.Management.Automation.Language.AssignmentStatementAst]) { continue }
            # Allowed: passed as a named parameter value (e.g. -Token $token, -AccessToken $t).
            if ($parent -is [System.Management.Automation.Language.CommandAst] -or $parent -is [System.Management.Automation.Language.CommandParameterAst]) {
                $cmd = if ($parent -is [System.Management.Automation.Language.CommandAst]) { $parent } else { $parent.Parent }
                $cmdName = $cmd.GetCommandName()
                if ($cmdName -match '^(Write-|Out-|Tee-|Set-Content|Add-Content|Export-)') { $bad.Add("line $($use.Extent.StartLineNumber): passed to $cmdName"); continue }
                $i = $cmd.CommandElements.IndexOf($use)
                if ($i -gt 0 -and $cmd.CommandElements[$i - 1] -is [System.Management.Automation.Language.CommandParameterAst]) { continue }
                $bad.Add("line $($use.Extent.StartLineNumber): passed positionally to $cmdName"); continue
            }
            # Allowed: inside the string "Bearer $token" that is the value of an Authorization key.
            if ($parent -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -and $parent.Value -match '^Bearer ') {
                $pair = $parent.Parent
                while ($pair -and -not ($pair -is [System.Management.Automation.Language.HashtableAst])) { $pair = $pair.Parent }
                if ($pair) {
                    $key = @($pair.KeyValuePairs | Where-Object { $_.Item2.Extent.StartOffset -le $parent.Extent.StartOffset -and $_.Item2.Extent.EndOffset -ge $parent.Extent.EndOffset }) | Select-Object -First 1
                    if ($key -and ($key.Item1.Extent.Text -replace "['""]", '') -eq 'Authorization') { continue }
                }
            }
            # Allowed: a truth test (if ($token)), never its value.
            if ($parent -is [System.Management.Automation.Language.PipelineAst] -and $parent.Parent -is [System.Management.Automation.Language.IfStatementAst]) { continue }
            if ($parent -is [System.Management.Automation.Language.UnaryExpressionAst] -and $parent.Extent.Text -match '^-not\b') { continue }
            $bad.Add("line $($use.Extent.StartLineNumber): `$$name used as '$($parent.Extent.Text.Substring(0, [Math]::Min(60, $parent.Extent.Text.Length)))'")
        }
        @($bad) | Should -BeNullOrEmpty -Because "a token is a credential to a client tenant or to storage; $($_.Name) may only send it in an Authorization header"
    }
}
