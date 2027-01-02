#Requires -Version 7.6
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
#
# TP.RelativePaths.Tests.ps1
# A relative path given to a script means the folder PowerShell is in, as for every cmdlet.
# .NET reads a relative path against the folder pwsh was STARTED in, which Set-Location does
# not change, so after a 'cd' an output folder was created, and a clients file looked for, in
# the wrong place. Resolve-TPFullPath (Lib/Get-TPDataRoot.ps1) is the one rule.
# Data: synthetic saved runs under a temporary folder. Network: none.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    . (Join-Path $PSScriptRoot 'TP.MspFixtures.ps1')
    . (Join-Path $script:Root 'Lib' 'Get-TPDataRoot.ps1')
    . (Join-Path $script:Root 'Lib' 'Initialize-TPEntryScript.ps1')
    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-rel-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    # pwsh starts in 'started'; the operator then changes to 'here'.
    $script:Started = Join-Path $script:Tmp 'started'
    $script:Here = Join-Path $script:Tmp 'here'
    foreach ($d in $script:Started, (Join-Path $script:Here 'runs')) { $null = New-Item -ItemType Directory -Path $d -Force }
}
AfterAll { if ($script:Tmp) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue } }

Describe 'Resolve-TPFullPath' {
    BeforeAll { Push-Location -LiteralPath $script:Here }
    AfterAll { Pop-Location }

    It 'reads a relative path against the PowerShell location, not the folder pwsh was started in' {
        [Environment]::CurrentDirectory | Should -Not -Be $script:Here -Because 'Set-Location does not change it: the cause of the fault'
        Resolve-TPFullPath -Path 'out' | Should -Be (Join-Path $script:Here 'out')
        Resolve-TPFullPath -Path (Join-Path '.' 'a' 'b') | Should -Be (Join-Path $script:Here 'a' 'b')
    }
    It 'keeps a full path, and a name with wildcard characters, as they are' {
        $full = Join-Path $script:Tmp 'else' 'where'
        Resolve-TPFullPath -Path $full | Should -Be $full
        Resolve-TPFullPath -Path 'Contoso [2026]' | Should -Be (Join-Path $script:Here 'Contoso [2026]')
    }
    It 'refuses a path that is not on a drive of files' {
        { Resolve-TPFullPath -Path 'Env:\PATH' } | Should -Throw '*not a file or folder path*'
    }
    It 'Resolve-TPEntryOutputPath creates the folder there and returns its full path' {
        $out = Resolve-TPEntryOutputPath -ScriptDir $script:Root -OutputPath 'entry-out'
        $out | Should -Be (Join-Path $script:Here 'entry-out')
        Test-Path -LiteralPath (Join-Path $script:Here 'entry-out') -PathType Container | Should -BeTrue
    }
}

Describe 'The scripts that read saved files, after a change of folder' {
    BeforeAll {
        $fx = { param([string] $Name, [datetime] $Time, [string] $State)
            $o = New-TPMspFixtureResults -Domain 'contoso.example' -TenantId 'aaaaaaaa-1111-4111-8111-000000000001' -Time $Time -Findings @(
                @{ ControlId = 'AAD-1.1'; State = $State; Severity = 'Critical' }, @{ ControlId = 'AAD-1.2'; State = 'Gap'; Severity = 'Critical' }) -BaselineRows @(, @('AAD-1.2', 'Failed'))
            # What the change timeline and the security review need before they write anything.
            $o.RawData['AAD-CAPolicies'] = @{ CollectorId = 'AAD-CAPolicies'; Success = $true; Data = @{ Policies = @(
                @{ Id = 'p1'; DisplayName = 'Block legacy authentication'; State = 'enabled'; CreatedDateTime = '2025-11-20T15:00:00Z'; ModifiedDateTime = '2025-11-20T15:00:00Z' }) } }
            $o['CAChecklist'] = @{ Available = $true; SecurityDefaults = $false; Fixes = @(); Rows = @(
                @{ Id = 'MT.1007'; Kind = 'Presence'; Title = 'Check MT.1007'; Why = 'Why'; Severity = 'High'; Status = 'Fail'; Recommended = 'Do it'; LicenseRequirement = ''; Detail = ''; Items = @() }) }
            $null = Write-TPMspFixture -Object $o -Path (Join-Path $script:Here 'runs' $Name) }
        $t = [datetime]::new(2026, 10, 1, 9, 0, 0, [DateTimeKind]::Utc)
        & $fx 'contoso-20261001-090000-results.json' $t 'Gap'
        & $fx 'contoso-20261008-090000-results.json' $t.AddDays(7) 'Satisfied'
        '{ "clients": [] }' | Set-Content -LiteralPath (Join-Path $script:Here 'my-clients.json') -Encoding utf8

        # One process for every script: started in 'started', moved to 'here'.
        $driver = Join-Path $script:Tmp 'driver.ps1'
        @'
param([string] $Root, [string] $Here, [string] $Log)
Set-Location -LiteralPath $Here
$one = Join-Path 'runs' 'contoso-20261001-090000-results.json'
$two = Join-Path 'runs' 'contoso-20261008-090000-results.json'
$cases = [ordered]@{
    'New-TPChangeTimeline.ps1'              = @{ Results = $two; OutputPath = 'o-timeline' }
    'New-TPDriftReport.ps1'                 = @{ BeforeResults = $one; AfterResults = $two; OutputPath = 'o-drift' }
    'New-TPRemediationProof.ps1'            = @{ BeforeResults = $one; AfterResults = $two; OutputPath = 'o-proof' }
    'New-TPProspectSnapshot.ps1'            = @{ ResultsPath = $two; OutputPath = 'o-prospect' }
    'New-TPHipaaReport.ps1'                 = @{ ResultsPath = $two; OutputPath = 'o-hipaa'; NoPdf = $true; ClientName = 'Contoso' }
    'New-TPSecurityReview.ps1'              = @{ ResultsPath = $two; OutputPath = 'o-security'; NoPdf = $true; ClientName = 'Contoso' }
    'New-TPAiReadinessReview.ps1'           = @{ ResultsPath = $two; OutputPath = 'o-ai'; ClientName = 'Contoso' }
    'New-TPReportSite.ps1'                  = @{ ResultsPath = $two; OutputPath = 'o-site' }
    'New-TPDeviceGuide.ps1'                 = @{ OutputPath = (Join-Path 'o-device' 'guide.md'); ClientName = 'Contoso' }
    'New-TPPhysicalReviewQuestionnaire.ps1' = @{ OutputPath = 'o-physical'; ClientName = 'Contoso' }
    'New-TPFleetDashboard.ps1'              = @{ OutputRoot = 'runs'; ClientsFile = 'my-clients.json'; OutPath = 'o-fleet' }
    'Compare-TPTenantBaseline.ps1'          = @{ ResultsA = $one; ResultsB = $two; OutputPath = 'o-compare' }
}
foreach ($name in $cases.Keys) {
    $a = $cases[$name]
    $text = try { & (Join-Path $Root $name) @a *>&1 | Out-String } catch { "THREW $($_.Exception.Message)" }
    [pscustomobject]@{ Script = $name; Text = $text } | ConvertTo-Json -Compress | Add-Content -LiteralPath $Log -Encoding utf8
}
'@ | Set-Content -LiteralPath $driver -Encoding utf8
        $log = Join-Path $script:Tmp 'driver.log'
        $pwsh = (Get-Process -Id $PID).Path
        $p = Start-Process -FilePath $pwsh -WorkingDirectory $script:Started -PassThru -Wait -RedirectStandardOutput (Join-Path $script:Tmp 'stdout.txt') -RedirectStandardError (Join-Path $script:Tmp 'stderr.txt') -ArgumentList @(
            '-NoProfile', '-NonInteractive', '-File', "`"$driver`"", '-Root', "`"$script:Root`"", '-Here', "`"$script:Here`"", '-Log', "`"$log`"")
        $script:Exit = $p.ExitCode
        $script:Text = @{}
        foreach ($line in @(Get-Content -LiteralPath $log -Encoding utf8)) { $r = $line | ConvertFrom-Json; $script:Text[$r.Script] = $r.Text }
    }

    It '<Script> writes under the folder the operator is in' -ForEach @(
        @{ Script = 'New-TPChangeTimeline.ps1'; Out = 'o-timeline' }
        @{ Script = 'New-TPDriftReport.ps1'; Out = 'o-drift' }
        @{ Script = 'New-TPRemediationProof.ps1'; Out = 'o-proof' }
        @{ Script = 'New-TPProspectSnapshot.ps1'; Out = 'o-prospect' }
        @{ Script = 'New-TPHipaaReport.ps1'; Out = 'o-hipaa' }
        @{ Script = 'New-TPSecurityReview.ps1'; Out = 'o-security' }
        @{ Script = 'New-TPAiReadinessReview.ps1'; Out = 'o-ai' }
        @{ Script = 'New-TPReportSite.ps1'; Out = 'o-site' }
        @{ Script = 'New-TPDeviceGuide.ps1'; Out = 'o-device' }
        @{ Script = 'New-TPPhysicalReviewQuestionnaire.ps1'; Out = 'o-physical' }
        @{ Script = 'New-TPFleetDashboard.ps1'; Out = 'o-fleet' }
        @{ Script = 'Compare-TPTenantBaseline.ps1'; Out = 'o-compare' }
    ) {
        Test-Path -LiteralPath (Join-Path $script:Started $Out) | Should -BeFalse -Because "nothing belongs in the folder pwsh was started in. Output: $($script:Text[$Script])"
        @(Get-ChildItem -LiteralPath (Join-Path $script:Here $Out) -File -Recurse -ErrorAction SilentlyContinue).Count | Should -BeGreaterThan 0 -Because "the files go where the operator is. Output: $($script:Text[$Script])"
    }
    It 'leaves the folder pwsh was started in empty' {
        $script:Exit | Should -Be 0
        @(Get-ChildItem -LiteralPath $script:Started -Recurse -Force | ForEach-Object Name) | Should -BeNullOrEmpty
    }
}

Describe 'The rule: a path parameter reaches .NET only as a full path' {
    BeforeAll {
        # Every script-level parameter of the entry scripts that a [System.IO.*] call, or a
        # publisher that makes one, could receive: resolved by one of these three first.
        $script:Resolvers = 'Resolve-TPFullPath', 'Resolve-TPEntryOutputPath', 'Resolve-TPRunLedgerPath'
        $script:PathNames = '\A(OutputPath|OutputRoot|OutPath|OutFile|ClientsFile|ReportsPath|LedgerPath|ConfigPath)\z'
        # Not resolved by the script itself, each for the reason given.
        $script:ResolvedElsewhere = @{
            'Get-TPBaselinePlan.ps1:OutputPath'               = 'written only by Set-TPSensitiveFileContent, which resolves it'
            'Get-TPControlStatus.ps1:OutputPath'              = 'written only by Set-TPSensitiveFileContent, which resolves it'
            'Invoke-TPAiReadinessAssessment.ps1:OutputPath'   = 'passed to Invoke-TPAssessment.ps1, which resolves it'
            'Invoke-TPAiReadinessAssessment.ps1:ClientsFile'  = 'passed to Invoke-TPAssessment.ps1, which resolves it'
            'New-TPAiUseReview.ps1:OutputPath'                = 'passed to New-TPAiReadinessReview.ps1, which resolves it'
            'New-TPReportSite.ps1:OutputPath'                 = 'Publish-TPReportSite resolves it'
        }
        $script:Rows = foreach ($f in Get-ChildItem -LiteralPath $script:Root -Filter '*.ps1' -File) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref] $null, [ref] $null)
            if (-not $ast.ParamBlock) { continue }
            foreach ($p in $ast.ParamBlock.Parameters) {
                $name = $p.Name.VariablePath.UserPath
                $uses = { param($node) @($node.FindAll({ param($a) $a -is [System.Management.Automation.Language.VariableExpressionAst] -and $a.VariablePath.UserPath -eq $name }, $true)).Count -gt 0 }
                $resolvedAt = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] -and $a.GetCommandName() -in $script:Resolvers }, $true) |
                    Where-Object { & $uses $_ } | ForEach-Object { $_.Extent.StartOffset } | Sort-Object)
                # [System.IO.Directory]::CreateDirectory($X), [IO.Path]::GetFullPath($X), ... in the script body.
                $netAt = @($ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $a.Static -and
                            $a.Expression -is [System.Management.Automation.Language.TypeExpressionAst] -and $a.Expression.TypeName.FullName -match '\A(System\.)?IO\.(Path|File|Directory|DirectoryInfo|FileInfo)\z' -and
                            "$($a.Member)" -notin 'GetFileName', 'GetFileNameWithoutExtension', 'GetExtension', 'IsPathRooted' }, $true) |
                    Where-Object { @($_.Arguments | Where-Object { & $uses $_ }).Count -gt 0 } | ForEach-Object { $_.Extent.StartOffset } | Sort-Object)
                [pscustomobject]@{ Key = "$($f.Name):$name"; Name = $name; ResolvedAt = $resolvedAt; NetAt = $netAt }
            }
        }
    }
    It 'every output, clients-file, ledger and configuration path parameter is resolved, or named here with the reason it need not be' {
        $named = @($script:Rows | Where-Object { $_.Name -match $script:PathNames })
        $named.Count | Should -BeGreaterThan 30 -Because 'the scan must see the scripts'
        $open = @($named | Where-Object { $_.ResolvedAt.Count -eq 0 } | ForEach-Object Key | Sort-Object)
        $open | Should -Be @($script:ResolvedElsewhere.Keys | Sort-Object)
    }
    It 'no script hands a parameter to a [System.IO] call before it is resolved' {
        $bad = @($script:Rows | Where-Object { $_.NetAt.Count -gt 0 -and ($_.ResolvedAt.Count -eq 0 -or $_.NetAt[0] -lt $_.ResolvedAt[0]) } | ForEach-Object Key)
        $bad | Should -BeNullOrEmpty -Because 'Set-Location does not change the folder .NET reads a relative path against; call Resolve-TPFullPath first'
    }
}
