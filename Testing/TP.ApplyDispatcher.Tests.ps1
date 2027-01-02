#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
.SYNOPSIS
    TP.ApplyDispatcher.Tests.ps1 — TenantPosture
    Purpose: Pins that Apply-TPBaseline.ps1 loads every write-mode script in
             Apply/. The loader once filtered on a name prefix the Apply files
             no longer carried, so it loaded nothing and the signature
             preflight checked nothing, silently. The test runs the real entry
             point in a child process, without -WhatIf, on a results file that
             has no TenantId: it loads the Apply scripts, then refuses at the
             tenant pin, before any connection or dispatch. (Under -WhatIf the
             pin is skipped and dispatch runs, so -WhatIf is not used.)
    Data keys consumed: none. Graph scopes / cmdlets: none (stops before connecting).
#>

Describe 'Apply-TPBaseline loads every Apply script' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:ApplyFiles = @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'Apply') -Filter '*.ps1' -File)

        # A results file with a Gap finding but no TenantId: the entry point
        # loads its Apply scripts, then refuses at the tenant pin.
        $script:WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-apply-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:WorkDir | Out-Null
        $results = Join-Path $script:WorkDir 'probe-results.json'
        @{ Findings = @(@{ ControlId = 'AAD-1.1'; State = 'Gap' }) } |
            ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $results -Encoding utf8

        $pwsh = (Get-Process -Id $PID).Path
        $entry = Join-Path $script:RepoRoot 'Apply-TPBaseline.ps1'
        $script:Output = (& $pwsh -NoProfile -NonInteractive -File $entry -ResultsPath $results -ReportsPath $script:WorkDir 2>&1 | Out-String)
    }
    AfterAll { Remove-Item -LiteralPath $script:WorkDir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'finds at least one Apply script in the repository' {
        $script:ApplyFiles.Count | Should -BeGreaterThan 0
    }

    It 'announces loading every Apply script' {
        $script:Output | Should -Match ("Loading {0} apply function" -f $script:ApplyFiles.Count)
    }

    It 'reports every Apply script loaded' {
        $script:Output | Should -Match ("Loaded {0}\b" -f $script:ApplyFiles.Count)
    }

    It 'stops at the tenant pin, before any connection or dispatch' {
        $script:Output | Should -Match 'no TenantId'
        $script:Output | Should -Not -Match 'Apply fn'
    }
}

# F304: findings passed as objects carry no tenant, so a real run needs the
# caller to name it, and is held to the same Graph pin as a results file.
Describe 'Apply-TPBaseline -Findings is held to the tenant pin' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-applyobj-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:WorkDir | Out-Null
        $script:Pwsh  = (Get-Process -Id $PID).Path
        $script:Entry = Join-Path $script:RepoRoot 'Apply-TPBaseline.ps1'
        $script:RunWith = {
            param([string] $Extra)
            $cmd = "& '$($script:Entry)' -Findings @([pscustomobject]@{ ControlId = 'AAD-1.1'; State = 'Gap' }) -ReportsPath '$($script:WorkDir)' $Extra"
            (& $script:Pwsh -NoProfile -NonInteractive -Command $cmd 2>&1 | Out-String)
        }
    }
    AfterAll { Remove-Item -LiteralPath $script:WorkDir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'refuses a real run with no -ExpectedTenantId, before any connection or dispatch' {
        $out = & $script:RunWith ''
        $out | Should -Match 'needs -ExpectedTenantId'
        $out | Should -Not -Match 'Apply fn'
    }
    It 'refuses an -ExpectedTenantId that is not a GUID' {
        (& $script:RunWith "-ExpectedTenantId 'contoso.com'") | Should -Match 'needs -ExpectedTenantId'
    }
    It 'with -ExpectedTenantId, runs the same Graph pin a results file does' {
        $out = & $script:RunWith "-ExpectedTenantId '00000000-0000-0000-0000-0000000000aa'"
        $out | Should -Match 'Graph session not connected'
        $out | Should -Not -Match 'Apply fn'
    }
    It 'the pin is one function shared by both parameter sets' {
        $src = Get-Content -LiteralPath $script:Entry -Raw
        ([regex]::Matches($src, 'Assert-TPApplyTenantPin -ExpectedTenantId')).Count | Should -Be 2
    }
}

# F305: under -RequireSignedCode every Lib helper is checked before it is
# dot-sourced, not only the Apply-TP*.ps1 files.
Describe 'Apply-TPBaseline -RequireSignedCode covers the Lib helpers' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:Src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Apply-TPBaseline.ps1') -Raw
    }
    # The path guard is checked and loaded by fixed name; every other helper
    # goes through Assert-TPApplyHelper, which checks the signature, before its
    # dot-source.
    It 'checks each helper before its dot-source: <Helper>' -ForEach @(
        @{ Helper = 'guardFile';     Check = 'Assert-TPApplyHelperSigned' }
        @{ Helper = 'aclHelperPath'; Check = 'Assert-TPApplyHelper' }
        @{ Helper = 'bgHelperPath';  Check = 'Assert-TPApplyHelper' }
        @{ Helper = 'helperPath';    Check = 'Assert-TPApplyHelper' }) {
        $at   = $script:Src.IndexOf("$Check -Path `$$Helper")
        $load = $script:Src.IndexOf(". `$$Helper")
        $at | Should -BeGreaterThan 0
        $at | Should -BeLessThan $load
    }
    It 'Assert-TPApplyHelper refuses a missing, linked or unsigned helper' {
        $fn = $script:Src.Substring($script:Src.IndexOf('function Assert-TPApplyHelper {'))
        $fn = $fn.Substring(0, $fn.IndexOf("`n}") + 2)
        $fn | Should -Match 'throw "Required helper not found'
        $fn | Should -Match 'Test-TPPathInsideRoot -Path \$Path -Root \$libDir'
        $fn | Should -Match 'Assert-TPApplyHelperSigned -Path \$Path'
    }
    It 'refuses an unsigned helper in a real run, before loading any Apply script' -Skip:($IsWindows) {
        # Off Windows no signature can be verified, so the first helper is refused.
        $wd = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-applysig-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $wd | Out-Null
        try {
            $results = Join-Path $wd 'probe-results.json'
            @{ Findings = @(@{ ControlId = 'AAD-1.1'; State = 'Gap' }) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $results -Encoding utf8
            $out = (& (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File (Join-Path $script:RepoRoot 'Apply-TPBaseline.ps1') -ResultsPath $results -ReportsPath $wd -RequireSignedCode 2>&1 | Out-String)
            # The error view wraps a long message to the console width and
            # prefixes each line with '| ' (and CI adds ANSI colors), so the
            # sentence is matched on the output with those taken out.
            $flat = (($out -replace '\x1b\[[0-9;]*m', '') -replace '(?m)^\s*\|\s?', '') -replace '\s+', ' '
            $flat | Should -Match 'Lib/Test-TPPathInsideRoot\.ps1 does not carry a valid Authenticode signature'
            $flat | Should -Not -Match 'Loading \d+ apply function'
        } finally { Remove-Item -LiteralPath $wd -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# The Conditional Access policies exclude the accounts on the client's approved
# emergency-access record, and nobody else. They once excluded any group whose
# name started with "Break Glass" or "Emergency Access", and any Global
# Administrator with such a name: whoever can name a group could put themselves
# outside the MFA policy, and the prompt gave only a count.
Describe 'Apply-TPBaseline excludes only approved emergency access accounts' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        $script:Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("tp-applyea-" + [guid]::NewGuid().ToString('N'))
        # A copy of the program folder, so that the client record is written to the copy.
        $script:App = Join-Path $script:Tmp 'app'
        $recordDir  = Join-Path $script:App 'Config' 'baseline-exceptions'
        New-Item -ItemType Directory -Path $recordDir -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $script:RepoRoot 'Apply-TPBaseline.ps1') -Destination $script:App
        foreach ($d in 'Apply', 'Lib') { Copy-Item -LiteralPath (Join-Path $script:RepoRoot $d) -Destination $script:App -Recurse }
        $script:Record = Join-Path $recordDir 'corp.example.psd1'
        $modDir = Join-Path $script:Tmp 'mods' 'Microsoft.Graph.Identity.SignIns' '2.40.0'
        New-Item -ItemType Directory -Path $modDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $modDir 'Microsoft.Graph.Identity.SignIns.psd1') -Encoding utf8 -Value "@{ RootModule = 'Microsoft.Graph.Identity.SignIns.psm1'; ModuleVersion = '2.40.0'; GUID = '$([guid]::NewGuid())'; FunctionsToExport = '*' }"
        Set-Content -LiteralPath (Join-Path $modDir 'Microsoft.Graph.Identity.SignIns.psm1') -Encoding utf8 -Value @'
function Get-MgContext { [CmdletBinding()] param() [pscustomobject]@{ Account = 'admin@corp.example'; TenantId = '00000000-0000-0000-0000-00000000abcd'; Scopes = @() } }
function Get-MgIdentityConditionalAccessPolicy { [CmdletBinding()] param([switch] $All) @() }
function New-MgIdentityConditionalAccessPolicy {
    [CmdletBinding()] param($BodyParameter)
    if ($env:TP_TEST_PROXY_REFUSES -eq 'create') { throw "The proxy tunnel request to proxy 'http://svc-proxy:Made-Up_Pass1@proxy.corp.example:8080/' failed with status code '403'." }
    Add-Content -LiteralPath $env:TP_TEST_CREATED -Value ($BodyParameter | ConvertTo-Json -Depth 10 -Compress)
    [pscustomobject]@{ Id = 'new-1'; DisplayName = $BodyParameter.displayName; State = $BodyParameter.state }
}
# The tenant: a group anyone could have named, a Global Administrator named like one, and two real accounts.
function Get-MgGroup { [CmdletBinding()] param($Filter, $Top) [pscustomobject]@{ Id = '99999999-9999-9999-9999-999999999999'; DisplayName = 'Break Glass - Lunch Club' } }
function Get-MgDirectoryRole { [CmdletBinding()] param([switch] $All) [pscustomobject]@{ Id = 'ga'; DisplayName = 'Global Administrator' } }
function Get-MgDirectoryRoleMember { [CmdletBinding()] param($DirectoryRoleId, [switch] $All) [pscustomobject]@{ Id = '88888888-8888-8888-8888-888888888888'; AdditionalProperties = @{ '@odata.type' = '#microsoft.graph.user'; displayName = 'Emergency Contact'; userPrincipalName = 'contact@corp.example' } } }
function Invoke-MgGraphRequest {
    [CmdletBinding()] param($Method, $Uri, $OutputType)
    if ($Method -ne 'GET') { throw "unexpected $Method" }
    if ($env:TP_TEST_PROXY_REFUSES -eq 'lookup') { throw "The proxy tunnel request to proxy 'http://svc-proxy:Made-Up_Pass1@proxy.corp.example:8080/' failed with status code '403'." }
    switch -Regex ([string]$Uri) {
        '/v1\.0/users/11111111-1111-1111-1111-111111111111\?'  { return @{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'BG One'; userPrincipalName = 'bg1@corp.example' } }
        '/v1\.0/groups/22222222-2222-2222-2222-222222222222\?' { return @{ id = '22222222-2222-2222-2222-222222222222'; displayName = 'Emergency Accounts' } }
    }
    throw 'Response status code does not indicate success: NotFound (Not Found).'
}
'@
        $script:Entry = { param($Id, $Kind, $Review = '2099-01-01') "        @{ ObjectId = '$Id'; Kind = '$Kind'; UserPrincipalName = 'from-the-record'; Reason = 'r'; Approver = 'a@msp.example'; ApprovedDate = '2026-01-01'; ReviewDate = '$Review' }" }
        $script:RunEa = {
            param([string[]] $Entries, [string] $Switch = '-Force')
            if ($Entries) { Set-Content -LiteralPath $script:Record -Encoding utf8 -Value "@{`n    EmergencyAccess = @(`n$($Entries -join "`n")`n    )`n}" }
            elseif (Test-Path -LiteralPath $script:Record) { Remove-Item -LiteralPath $script:Record }
            $case = Join-Path $script:Tmp ([guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $case | Out-Null
            $results = Join-Path $case 'in-results.json'
            @{ Metadata = @{ TenantId = '00000000-0000-0000-0000-00000000abcd'; TenantDomain = 'corp.example' }
               Findings = @(@{ ControlId = 'AAD-1.1'; State = 'Gap'; Title = 'Block legacy auth'; Severity = 'High' }, @{ ControlId = 'AAD-2.1'; State = 'Gap'; Title = 'MFA all users'; Severity = 'Critical' })
            } | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $results -Encoding utf8
            $created = Join-Path $case 'created.jsonl'
            $old = @{ P = $env:PSModulePath; C = $env:TP_TEST_CREATED }
            try {
                $env:PSModulePath = (Join-Path $script:Tmp 'mods') + [System.IO.Path]::PathSeparator + $env:PSModulePath
                $env:TP_TEST_CREATED = $created
                $cmd = "Import-Module Microsoft.Graph.Identity.SignIns; & '$(Join-Path $script:App 'Apply-TPBaseline.ps1')' -ResultsPath '$results' -ReportsPath '$(Join-Path $case 'reports')' $Switch"
                $text = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -Command $cmd 2>&1 | Out-String -Width 4000
            } finally { $env:PSModulePath = $old.P; $env:TP_TEST_CREATED = $old.C }
            [pscustomobject]@{ Console = $text; Reports = (Join-Path $case 'reports'); Users = @(if (Test-Path -LiteralPath $created) { Get-Content -LiteralPath $created | ForEach-Object { ($_ | ConvertFrom-Json).conditions.users } }) }
        }
    }
    AfterAll { if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force } }

    It 'with no record, excludes nobody whatever a group or an administrator is called, and says so (was: the lunch club left MFA)' {
        $r = & $script:RunEa @()
        $r.Users.Count | Should -Be 2 -Because $r.Console
        foreach ($u in $r.Users) { @($u.excludeUsers).Count + @($u.excludeGroups).Count | Should -Be 0 }
        $r.Console | Should -Match 'No approved emergency access account'
        $r.Console | Should -Match 'baseline-exceptions'
    }
    It 'excludes the approved user and group, in both policies' {
        $r = & $script:RunEa @((& $script:Entry '11111111-1111-1111-1111-111111111111' 'User'), (& $script:Entry '22222222-2222-2222-2222-222222222222' 'Group'))
        $r.Users.Count | Should -Be 2 -Because $r.Console
        foreach ($u in $r.Users) {
            @($u.excludeUsers)  | Should -Be @('11111111-1111-1111-1111-111111111111')
            @($u.excludeGroups) | Should -Be @('22222222-2222-2222-2222-222222222222')
        }
        $r.Console | Should -Not -Match 'No approved emergency access account'
    }
    It 'names who is excluded, by the tenant''s own names, where the change is approved' {
        $r = & $script:RunEa @((& $script:Entry '11111111-1111-1111-1111-111111111111' 'User'), (& $script:Entry '22222222-2222-2222-2222-222222222222' 'Group')) '-WhatIf'
        $r.Users.Count | Should -Be 0
        $r.Console | Should -Match "TP-Require-MFA-All-Users.*excluding emergency access: bg1@corp\.example, group 'Emergency Accounts'"
        $r.Console | Should -Match "TP-Block-Legacy-Authentication.*excluding emergency access: bg1@corp\.example, group 'Emergency Accounts'"
    }
    It 'excludes no lapsed approval and no account the tenant does not have, and names each' {
        $r = & $script:RunEa @((& $script:Entry '11111111-1111-1111-1111-111111111111' 'User' '2026-02-01'), (& $script:Entry '33333333-3333-3333-3333-333333333333' 'User'))
        foreach ($u in $r.Users) { @($u.excludeUsers).Count + @($u.excludeGroups).Count | Should -Be 0 }
        $r.Console | Should -Match '33333333-3333-3333-3333-333333333333'
        $r.Console | Should -Match 'review date 2026-02-01 has passed'
    }
    It 'a proxy that refuses the <Name> puts no password in a saved file or on the screen' -ForEach @(
        @{ Name = 'policy request'; Refuses = 'create' }
        @{ Name = 'account lookup'; Refuses = 'lookup' }
    ) {
        try {
            $env:TP_TEST_PROXY_REFUSES = $Refuses
            $r = & $script:RunEa @((& $script:Entry '11111111-1111-1111-1111-111111111111' 'User'))
        } finally { $env:TP_TEST_PROXY_REFUSES = $null }
        $files = @(Get-ChildItem -LiteralPath $r.Reports -File)
        $files.Count | Should -BeGreaterThan 1 -Because $r.Console
        $saved = ($files | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw }) -join "`n"
        $saved     | Should -Match 'proxy\.corp\.example:8080' -Because 'the operator still sees which proxy refused'
        $saved     | Should -Not -Match 'Made-Up_Pass1'
        $r.Console | Should -Not -Match 'Made-Up_Pass1'
    }
}
