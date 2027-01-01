#Requires -Version 7.6
#
# TP.SecretText.Tests.ps1
# TenantPosture
#
# A credential inside an error text never reaches a saved file or a report.
# .NET names a proxy in full when it refuses a connection, password included:
# "The proxy tunnel request to proxy 'http://user:password@host:port/' failed
# with status code '403'". With HTTPS_PROXY set that way and a proxy that
# blocks public DNS-over-HTTPS, the password was in the results JSON and in the
# client's "lookup did not complete" findings.

BeforeDiscovery {
    $script:Root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    # Every request in production code that carries headers of its own.
    $script:HeaderCalls = @(
        foreach ($rel in @(git -C $script:Root ls-files -- '*.ps1' '*.psm1' | Where-Object { $_ -notmatch '(^|/)Testing/' })) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root $rel), [ref]$null, [ref]$null)
            foreach ($c in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -in 'Invoke-RestMethod', 'Invoke-WebRequest' }, $true)) {
                $splat = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.VariableExpressionAst] -and $_.Splatted } | ForEach-Object { $_.VariablePath.UserPath })
                $named = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
                if ('Headers' -notin $named -and $splat.Count -eq 0) { continue }
                @{ Where = "${rel}:$($c.Extent.StartLineNumber)"; File = $rel; Splat = [string]($splat | Select-Object -First 1); Text = $c.Extent.Text }
            }
        }
    )
}

Describe 'A credential in an error text is not saved' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        $script:ProxyText = "The proxy tunnel request to proxy 'http://svc-proxy:Made-Up_Pass1@proxy.contoso.example:8080/' failed with status code '403'."
    }

    Context 'Protect-TPSecretText' {
        It 'replaces <Name>' -ForEach @(
            @{ Name = 'a proxy user and password'; In = "proxy 'http://u:p4ss@h.example:8080/' failed"; Out = "proxy 'http://[redacted]@h.example:8080/' failed" }
            @{ Name = 'userinfo that holds an @ itself'; In = 'https://op@contoso.example:p4ss@h.example/x'; Out = 'https://[redacted]@h.example/x' }
            @{ Name = 'a token given as the user name'; In = 'https://ghp_madeup@h.example/x'; Out = 'https://[redacted]@h.example/x' }
            @{ Name = 'a bearer token'; In = 'header Authorization: Bearer abcdefghij0123456789abcdef.x-y was refused'; Out = 'header Authorization: Bearer [redacted] was refused' }
            @{ Name = 'a JSON web token on its own'; In = 'got eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJtYWRldXAifQ.c2lnbmF0dXJl here'; Out = 'got [redacted] here' }
            @{ Name = 'a SAS signature'; In = 'PUT https://x.blob.core.windows.net/c/b?sv=2024-01-01&sig=Made%2BUp%3D&se=1 failed'; Out = 'PUT https://x.blob.core.windows.net/c/b?sv=2024-01-01&sig=[redacted]&se=1 failed' }
            @{ Name = 'an Anthropic key'; In = 'key sk-ant-api03-MadeUpMadeUp_1 rejected'; Out = 'key [redacted] rejected' }
        ) {
            & $script:Mod { param($t) Protect-TPSecretText -Text $t } $In | Should -BeExactly $Out
        }
        It 'leaves ordinary text as it is: <_>' -ForEach @(
            '', 'The remote server returned an error: (403) Forbidden.', 'admin@contoso.example was not found at https://graph.microsoft.com/v1.0/users/admin@contoso.example',
            'Bearer token expired', 'https://contoso.example/path?next=a@b', 'mode: bearer-only'
        ) {
            & $script:Mod { param($t) Protect-TPSecretText -Text $t } $_ | Should -BeExactly $_
        }
        It 'keeps a results file readable JSON with the same content around the secret' {
            $json = [ordered]@{ A = "x `"quoted`" $script:ProxyText"; B = 'https://contoso.example\n'; C = @('admin@contoso.example', 'http://h.example') } | ConvertTo-Json -Depth 4
            $out  = & $script:Mod { param($t) Protect-TPSecretText -Text $t } $json
            $back = $out | ConvertFrom-Json
            $out    | Should -Not -Match 'Made-Up_Pass1'
            $back.A | Should -BeExactly "x `"quoted`" $($script:ProxyText.Replace('svc-proxy:Made-Up_Pass1', '[redacted]'))"
            $back.B | Should -BeExactly 'https://contoso.example\n'
            $back.C | Should -Be @('admin@contoso.example', 'http://h.example')
        }
    }

    Context 'every way an error text is kept' {
        BeforeEach { Clear-TPState }
        It 'an exception (was: the password, word for word)' {
            Register-TPException -Source 'DNS-Resolve' -Message $script:ProxyText
            $m = [string]@(Get-TPExceptions)[0].Message
            $m | Should -Not -Match 'Made-Up_Pass1'
            $m | Should -Match 'proxy\.contoso\.example:8080' -Because 'the operator still sees which proxy refused'
        }
        It 'a coverage note' {
            Register-TPCoverage -Family 'DNS' -Status 'Failed' -Note $script:ProxyText
            (Get-TPCoverage)['DNS'].Note | Should -Not -Match 'Made-Up_Pass1'
        }
        It 'a finding''s reason and its current value' {
            Add-TPFinding -ControlId 'DNS-1.1' -State 'NotApplicable' -Category 'Email' -Title 't' -Detail "Not read. $script:ProxyText" -CurrentValue "QueryError: $script:ProxyText"
            $f = @(Get-TPFindings)[0]
            $f.Detail       | Should -Not -Match 'Made-Up_Pass1'
            $f.CurrentValue | Should -Not -Match 'Made-Up_Pass1'
        }
        It 'a reason a collector records, which the checklists and views print' {
            Set-TPRawData -Key 'AAD-CAPolicies' -Data ([ordered]@{ Success = $true; Data = [ordered]@{ Policies = @(); SectionErrors = [ordered]@{ Policies = $script:ProxyText; Other = $null; Count = 3 } } })
            $e = (Get-TPRawData -Key 'AAD-CAPolicies').Data.SectionErrors
            $e.Policies | Should -Not -Match 'Made-Up_Pass1'
            $e.Policies | Should -Match 'proxy\.contoso\.example:8080'
            $e.Other    | Should -BeNullOrEmpty
            $e.Count    | Should -Be 3
        }
        It 'raw data of any other shape is stored as it is' {
            foreach ($d in @{ Success = $true }, [pscustomobject]@{ Data = $null }, [pscustomobject]@{ Data = 'text' }, @(1, 2)) {
                { Set-TPRawData -Key 'AAD-Users' -Data $d } | Should -Not -Throw
            }
        }
        It 'the raw data of a results file: <_> passes the file text through it' -ForEach @('Invoke-TPAssessment.ps1', 'Invoke-TPSignInTriage.ps1', 'Invoke-TPEmailAssessment.ps1') {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot $_) -Raw
            $src | Should -Match 'Set-TPSensitiveFileContent -Path \$jsonPath -Content \(Protect-TPSecretText -Text \$jsonPayload\)'
            $src | Should -Not -Match '-Content \$jsonPayload'
        }
        It 'the entry scripts can call it: the manifest exports it' {
            (Import-PowerShellDataFile -LiteralPath (Join-Path $script:RepoRoot 'TenantPosture.psd1')).FunctionsToExport | Should -Contain 'Protect-TPSecretText'
        }
        It 'a failed sign-in printed on the screen' {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib/Connect-TPServices.ps1') -Raw
            [regex]::Matches($src, 'Write-Host[^\r\n]*\$\(\$_\.Exception\.Message\)').Count | Should -Be 0
        }
    }

    Context 'a request that carries a credential does not print it under -Debug' {
        # PowerShell's web cmdlets write the request headers to the debug stream, so
        # $DebugPreference = 'Continue' put live tokens and API keys on the screen.
        It 'there are such requests to check' { @($HeaderCalls).Count | Should -BeGreaterThan 8 } -TestCases @(@{ HeaderCalls = $script:HeaderCalls })
        It '<Where>' -ForEach $script:HeaderCalls {
            if ($Splat) {
                $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot $File) -Raw
                $src | Should -Match ('\$' + [regex]::Escape($Splat) + '\s*=\s*@\{[^}]*\bDebug\s*=\s*\$false')
            } else {
                $Text | Should -Match '-Debug:\$false'
            }
        }
    }
}
