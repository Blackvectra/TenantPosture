#Requires -Version 7.6
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
<#
.SYNOPSIS
    TP.LoaderGuard.Tests.ps1: the guard on what the module loader and the
    write tool dot-source, the write tool's tenant pin and required helpers,
    and the version caps on the modules the tool re-imports.
.DESCRIPTION
    Each case is one a security review of main (513c944) found:
    - The loader's comment said Resolve-Path follows symbolic links; it does
      not, so its prefix check passed a link pointing outside the module, and
      the prefix had no separator after the root. Apply-TPBaseline.ps1 used
      GetFullPath the same way and only skipped the file.
    - Assert-TPApplyTenantPin checked only the first Exchange session and
      passed one whose tenant ID it could not read; a failed read of the
      sessions counted as no session.
    - Apply-TPBaseline.ps1 only warned when the ACL or break-glass helper was
      missing, and did not stop on an unplanned error.
    - Connect-TPServices force-imported the newest Graph authentication module
      installed, past the manifest's MaximumVersion; Pode was imported with no
      upper bound.
    Data: writes only under a temporary folder. Network: none.
#>

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:Root 'Lib' 'Test-TPPathInsideRoot.ps1')
    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-guard-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $script:ModRoot = Join-Path $script:Tmp 'TP'
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $script:ModRoot 'Lib')
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $script:Tmp 'TP-evil')
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $script:Tmp 'outside')
    Set-Content -LiteralPath (Join-Path $script:ModRoot 'Lib' 'ok.ps1') -Value '# ok'
    Set-Content -LiteralPath (Join-Path $script:Tmp 'TP-evil' 'x.ps1') -Value '# evil'
    Set-Content -LiteralPath (Join-Path $script:Tmp 'outside' 'payload.ps1') -Value '# payload'
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $script:Tmp 'outside' 'Nested')
    foreach ($n in 'a', 'b', 'c') { Set-Content -LiteralPath (Join-Path $script:Tmp 'outside' 'Nested' "$n.ps1") -Value "# $n" }
    $script:CanLink = $true
    try {
        $null = New-Item -ItemType SymbolicLink -Path (Join-Path $script:ModRoot 'Lib' 'linked.ps1') -Target (Join-Path $script:Tmp 'outside' 'payload.ps1') -ErrorAction Stop
        $null = New-Item -ItemType SymbolicLink -Path (Join-Path $script:ModRoot 'Collectors') -Target (Join-Path $script:Tmp 'outside') -ErrorAction Stop
    } catch { $script:CanLink = $false }   # Windows without Developer Mode or elevation
    $script:Psm1  = Get-Content -LiteralPath (Join-Path $script:Root 'TenantPosture.psm1') -Raw
    $script:Apply = Get-Content -LiteralPath (Join-Path $script:Root 'Apply-TPBaseline.ps1') -Raw
}
AfterAll { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'Test-TPPathInsideRoot' {
    It 'accepts a plain file under the root' {
        Test-TPPathInsideRoot -Path (Join-Path $script:ModRoot 'Lib' 'ok.ps1') -Root $script:ModRoot | Should -BeTrue
    }
    It 'refuses a sibling folder whose name starts with the root''s (was: no separator after the root)' {
        Test-TPPathInsideRoot -Path (Join-Path $script:Tmp 'TP-evil' 'x.ps1') -Root $script:ModRoot | Should -BeFalse
    }
    It 'refuses a path that climbs out of the root' {
        Test-TPPathInsideRoot -Path (Join-Path $script:ModRoot 'Lib' '..' '..' 'outside' 'payload.ps1') -Root $script:ModRoot | Should -BeFalse
    }
    It 'refuses a file that is a link to a file outside the root (was: Resolve-Path kept the link''s own path)' {
        if (-not $script:CanLink) { Set-ItResult -Skipped -Because 'this host cannot create a symbolic link'; return }
        $link = Join-Path $script:ModRoot 'Lib' 'linked.ps1'
        (Resolve-Path -LiteralPath $link).ProviderPath | Should -Be $link -Because 'Resolve-Path does not follow the link: the bug class'
        Test-TPPathInsideRoot -Path $link -Root $script:ModRoot | Should -BeFalse
    }
    It 'refuses a file reached through a linked folder' {
        if (-not $script:CanLink) { Set-ItResult -Skipped -Because 'this host cannot create a symbolic link'; return }
        Test-TPPathInsideRoot -Path (Join-Path $script:ModRoot 'Collectors' 'payload.ps1') -Root $script:ModRoot | Should -BeFalse
    }
    It 'refuses a path that does not exist' {
        Test-TPPathInsideRoot -Path (Join-Path $script:ModRoot 'Lib' 'missing.ps1') -Root $script:ModRoot | Should -BeFalse
    }
    It 'the cache still refuses a link after a plain sibling was accepted' {
        if (-not $script:CanLink) { Set-ItResult -Skipped -Because 'this host cannot create a symbolic link'; return }
        $c = @{}
        Test-TPPathInsideRoot -Path (Join-Path $script:ModRoot 'Lib' 'ok.ps1') -Root $script:ModRoot -Checked $c | Should -BeTrue
        Test-TPPathInsideRoot -Path (Join-Path $script:ModRoot 'Lib' 'linked.ps1') -Root $script:ModRoot -Checked $c | Should -BeFalse
    }
    It 'the cache does not accept a later file in a real folder below a linked one (was: only the first was refused)' {
        if (-not $script:CanLink) { Set-ItResult -Skipped -Because 'this host cannot create a symbolic link'; return }
        $c = @{}
        foreach ($n in 'a', 'b', 'c') {
            Test-TPPathInsideRoot -Path (Join-Path $script:ModRoot 'Collectors' 'Nested' "$n.ps1") -Root $script:ModRoot -Checked $c | Should -BeFalse -Because "$n.ps1 is reached through the linked Collectors folder"
        }
        $c.Count | Should -Be 0 -Because 'a refused path vouches for no folder'
    }
}

Describe 'The loader and the write tool use the guard' {
    It 'the module loader dot-sources only what the guard accepts' {
        $script:Psm1 | Should -Match 'Test-TPPathInsideRoot -Path \$file\.FullName -Root \$PSScriptRoot'
        $script:Psm1 | Should -Not -Match 'Resolve-Path which follows'
    }
    It 'the module imports with the guard in place' {
        { Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -WarningAction Stop -ErrorAction Stop } | Should -Not -Throw
        Get-Command -Module TenantPosture -Name Get-TPMaturityTier | Should -Not -BeNullOrEmpty
    }
    It 'the real loader does not run a linked file that points outside the module (was: it ran)' {
        if (-not $script:CanLink) { Set-ItResult -Skipped -Because 'this host cannot create a symbolic link'; return }
        $copy = Join-Path $script:Tmp 'copy'
        $null = New-Item -ItemType Directory -Path $copy
        foreach ($part in 'TenantPosture.psm1', 'TenantPosture.psd1', 'Lib', 'Config') {
            Copy-Item -LiteralPath (Join-Path $script:Root $part) -Destination $copy -Recurse
        }
        $marker = Join-Path $script:Tmp 'ran.txt'
        $payload = Join-Path $script:Tmp 'outside' 'marker.ps1'
        Set-Content -LiteralPath $payload -Value "Set-Content -LiteralPath '$marker' -Value 'ran'"
        $null = New-Item -ItemType SymbolicLink -Path (Join-Path $copy 'Lib' 'Zz-linked.ps1') -Target $payload
        # A linked code folder holding a real folder with several scripts.
        $far = Join-Path $script:Tmp 'far'
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $far 'Nested')
        foreach ($n in 'one', 'two', 'three') {
            Set-Content -LiteralPath (Join-Path $far 'Nested' "$n.ps1") -Value "Set-Content -LiteralPath '$(Join-Path $script:Tmp "far-$n.txt")' -Value 'ran'"
        }
        $null = New-Item -ItemType SymbolicLink -Path (Join-Path $copy 'Collectors') -Target $far
        $pwsh = (Get-Process -Id $PID).Path
        $out = & $pwsh -NoProfile -Command "Import-Module '$(Join-Path $copy 'TenantPosture.psm1')'; if (Get-Command Get-TPObjectField -ErrorAction Ignore) { 'loaded' }" 3>&1 2>&1 | Out-String
        Test-Path -LiteralPath $marker | Should -BeFalse -Because 'the linked file must not run'
        @(Get-ChildItem -LiteralPath $script:Tmp -Filter 'far-*.txt').Name | Should -BeNullOrEmpty -Because 'no script below the linked folder may run'
        $out | Should -Match 'Zz-linked\.ps1' -Because 'the skipped file is named'
        $out | Should -Match '(?m)^loaded' -Because 'the rest of the module still loads'
    }
    It 'Apply-TPBaseline refuses (throws) an Apply file outside Apply/ or reached through a link, rather than skipping it' {
        $script:Apply | Should -Match 'Test-TPPathInsideRoot -Path \$s\.FullName -Root \$applyDir'
        $script:Apply | Should -Not -Match 'GetFullPath\(\$s\.FullName\)'
    }
    It 'Apply-TPBaseline requires its helpers (was: a missing ACL or break-glass helper only warned)' {
        $script:Apply | Should -Not -Match 'will not be ACL-hardened'
        $script:Apply | Should -Not -Match 'empty exclusion lists'
        $script:Apply | Should -Match '(?m)^Assert-TPApplyHelper -Path \$aclHelperPath'
        $script:Apply | Should -Match '(?m)^Assert-TPApplyHelper -Path \$bgHelperPath'
    }
    It 'Apply-TPBaseline stops on an unplanned error' {
        $script:Apply | Should -Match "(?m)^\`$ErrorActionPreference = 'Stop'"
    }
}

Describe 'Assert-TPApplyTenantPin checks every Exchange session' {
    BeforeAll {
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($script:Apply, [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-TPApplyTenantPin' }, $true)
        $script:PinSrc = $fn.Extent.Text
        $script:Expected = '11111111-1111-1111-1111-111111111111'
        $script:Other    = '22222222-2222-2222-2222-222222222222'
        # The function alone, written to a file with stand-ins for the two
        # session reads, so the write tool itself is never run.
        $script:PinFile = Join-Path $script:Tmp 'pin.ps1'
        $stub = @'
param($Sessions, [string] $Expected, [string] $FieldHelper, [switch] $ReadFails)
. $FieldHelper
function Get-MgContext { [pscustomobject]@{ TenantId = $Expected } }
function Get-ConnectionInformation { [CmdletBinding()] param() if ($ReadFails) { Write-Error 'module fault' } else { $Sessions } }
function Write-Host { }
'@
        $call = "Assert-TPApplyTenantPin -ExpectedTenantId `$Expected -ExpectedTenantDomain '' -Source 'the results file'"
        Set-Content -LiteralPath $script:PinFile -Value ($stub, $script:PinSrc, $call -join "`n") -Encoding utf8
        $script:Pin = {
            param($Sessions, [switch] $ReadFails)
            & $script:PinFile -Sessions $Sessions -Expected $script:Expected -ReadFails:$ReadFails -FieldHelper (Join-Path $script:Root 'Lib' 'Get-TPObjectField.ps1')
        }
    }
    It 'passes when every session is the expected tenant' {
        { & $script:Pin @([pscustomobject]@{ State = 'Connected'; TenantID = $script:Expected }, [pscustomobject]@{ State = 'Connected'; TenantID = $script:Expected }) } | Should -Not -Throw
    }
    It 'refuses a second session to another tenant (was: only the first was checked)' {
        { & $script:Pin @([pscustomobject]@{ State = 'Connected'; TenantID = $script:Expected }, [pscustomobject]@{ State = 'Connected'; TenantID = $script:Other }) } | Should -Throw '*Tenant mismatch (EXO)*'
    }
    It 'refuses a session whose tenant ID cannot be read (was: it passed)' {
        { & $script:Pin @([pscustomobject]@{ State = 'Connected'; Organization = 'contoso.onmicrosoft.com' }) } | Should -Throw '*does not report its tenant ID*'
    }
    It 'refuses when the open sessions cannot be read (was: read as no session, so it passed)' {
        { & $script:Pin @() -ReadFails } | Should -Throw '*could not be read*'
    }
    It 'needs no Exchange session at all' {
        { & $script:Pin @() } | Should -Not -Throw
    }
}

Describe 'Module re-imports stay inside their version caps' {
    It 'Connect-TPServices re-imports Graph authentication within the manifest''s range' {
        $src = Get-Content -LiteralPath (Join-Path $script:Root 'Lib' 'Connect-TPServices.ps1') -Raw
        $src | Should -Match "Get-TPRequiredModuleRange -Name 'Microsoft\.Graph\.Authentication'"
        $src | Should -Match '\$_\.Version -le \[version\]\$mgRange\.Max'
    }
    It 'the viewer imports Pode 2.x only' {
        $src = Get-Content -LiteralPath (Join-Path $script:Root 'Lib' 'Start-TPWebServer.ps1') -Raw
        $src | Should -Match 'Import-Module Pode -MinimumVersion 2\.10\.0 -MaximumVersion 2\.99\.99'
    }
}
