#Requires -Version 7.6
#Requires -Modules @{ ModuleName='Pester'; ModuleVersion='5.5.0' }
<#
.SYNOPSIS
    The release signing path: Build/Invoke-TPReleaseSigning.ps1, Build/Test-TPReleaseSignature.ps1
    and the jobs of release.yml that run them.
.DESCRIPTION
    Windows, SignTool and Azure are stood in for, so this proves the scripts' own rules
    (what they refuse, and what they pass on), not that Microsoft's service signs. That is
    proved by the workflow's rehearsal run (docs/RELEASING.md).
#>

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Yml = Get-Content -LiteralPath (Join-Path $script:Root '.github' 'workflows' 'release.yml') -Raw -Encoding utf8
    $script:Eku = '1.3.6.1.4.1.311.97.990309390.766961637.194916062.941502583'

    function New-TPTestSigner {
        param([string[]] $Eku)
        $key = [System.Security.Cryptography.RSA]::Create(2048)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Contoso', $key, 'SHA256', [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $oids = [System.Security.Cryptography.OidCollection]::new()
        foreach ($e in @('1.3.6.1.5.5.7.3.3', '1.3.6.1.4.1.311.97.1.0') + $Eku) { $null = $oids.Add([System.Security.Cryptography.Oid]::new($e)) }
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
        return $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(2))
    }
    $global:TPTestSigner = New-TPTestSigner $script:Eku
    $script:OtherDay = New-TPTestSigner $script:Eku
    $script:Stranger = New-TPTestSigner '1.3.6.1.4.1.311.97.1.2.3.4'

    # The Windows commands the scripts call. A signature is Valid when the file ends with the
    # stand-in block; the tests change the status, signer and timestamp per file.
    $global:TPTestSignature = @{}
    function global:Get-AuthenticodeSignature {
        param([string] $LiteralPath)
        $default = @{ Status = 'NotSigned'; SignerCertificate = $null; TimeStamperCertificate = $null }
        if ([System.IO.File]::ReadAllText($LiteralPath).TrimEnd().EndsWith('# SIG # End signature block')) { $default = @{ Status = 'Valid'; SignerCertificate = $global:TPTestSigner; TimeStamperCertificate = $global:TPTestSigner } }
        $change = $global:TPTestSignature[(Split-Path -Leaf $LiteralPath)]
        if ($change) { foreach ($k in $change.Keys) { $default[$k] = $change[$k] } }
        return [pscustomobject]$default
    }
    function global:New-FileCatalog {
        param([string] $Path, [string] $CatalogFilePath, $CatalogVersion)
        $names = @(Get-ChildItem -LiteralPath $Path -Recurse -File | Sort-Object FullName | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName).Hash })
        Set-Content -LiteralPath $CatalogFilePath -Value ($names -join "`n")
    }
    function global:Test-FileCatalog {
        param([string] $Path, [string] $CatalogFilePath, [string[]] $FilesToSkip, [switch] $Detailed)
        $now = @(Get-ChildItem -LiteralPath $Path -Recurse -File | Where-Object Name -NotIn $FilesToSkip | Sort-Object FullName | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName).Hash }) -join "`n"
        $same = [System.IO.File]::ReadAllText($CatalogFilePath).StartsWith($now)
        [pscustomobject]@{ Status = $(if ($same) { 'Valid' } else { 'ValidationFailed' }); Signature = Get-AuthenticodeSignature -LiteralPath $CatalogFilePath }
    }

    function New-TPTestTree {
        param([string] $Name)
        $tree = Join-Path $TestDrive $Name
        $null = [System.IO.Directory]::CreateDirectory((Join-Path $tree 'Web'))
        Set-Content -LiteralPath (Join-Path $tree 'run.ps1') -Value "Write-Output 'é'" -Encoding utf8BOM
        Set-Content -LiteralPath (Join-Path $tree 'mod.psd1') -Value '@{ }' -NoNewline
        Set-Content -LiteralPath (Join-Path $tree 'Web' 'app.js') -Value 'let a = 1'
        return $tree
    }
    # A copy of Build/ whose pins name the stand-in tool, served by a stand-in nuget.org.
    function New-TPTestBuild {
        param([string] $Name, [int] $Exit = 0, [switch] $WrongHash)
        $build = Join-Path $TestDrive $Name
        $null = [System.IO.Directory]::CreateDirectory((Join-Path $build 'pkg'))
        Copy-Item -LiteralPath (Join-Path $script:Root 'Build' 'Invoke-TPReleaseSigning.ps1') -Destination $build
        Set-Content -LiteralPath (Join-Path $build 'pkg' 'client.dll') -Value 'client'
        Set-Content -LiteralPath (Join-Path $build 'pkg' 'signtool.ps1') -Value @'
Add-Content -LiteralPath (Join-Path $global:TPTestTool.Build 'calls.txt') -Value ($args -join ' ')
Copy-Item -LiteralPath $args[($args.IndexOf('/dmdf') + 1)] -Destination (Join-Path $global:TPTestTool.Build 'metadata.json')
foreach ($f in $args[($args.IndexOf('/dmdf') + 2)..($args.Count - 1)]) { [IO.File]::AppendAllText($f, "`r`n# SIG # Begin signature block`r`n# MIIabc`r`n# SIG # End signature block`r`n") }
exit $global:TPTestTool.Exit
'@
        $global:TPTestTool = @{ Build = $build; Exit = $Exit }
        $zip = Join-Path $build 'tool.zip'
        [System.IO.Compression.ZipFile]::CreateFromDirectory((Join-Path $build 'pkg'), $zip)
        $hash = if ($WrongHash) { 'ab' * 32 } else { (Get-FileHash -LiteralPath $zip).Hash.ToLower() }
        Set-Content -LiteralPath (Join-Path $build 'signing-tools.psd1') -Value "@{ SigningClient = @{ Package='c'; Version='1'; Sha256='$hash'; File='client.dll' }; SignTool = @{ Package='s'; Version='1'; Sha256='$hash'; File='signtool.ps1' } }"
        return $build
    }
    $script:Where = @{ Endpoint = 'https://eus.codesigning.azure.net'; AccountName = 'contoso-signing'; ProfileName = 'contoso-public' }
}

AfterAll {
    Remove-Item -LiteralPath 'Function:\Get-AuthenticodeSignature', 'Function:\New-FileCatalog', 'Function:\Test-FileCatalog' -ErrorAction SilentlyContinue
    Remove-Variable -Name TPTestSignature, TPTestSigner, TPTestTool -Scope Global -ErrorAction SilentlyContinue
}

Describe 'Signing a release tree' {
    BeforeEach { $global:TPTestSignature = @{}; Mock Write-Host { } }

    It 'signs every script and a catalog of everything, and the check accepts the result' {
        $build = New-TPTestBuild 'b1'; $plain = New-TPTestTree 'plain1'; $signed = New-TPTestTree 'signed1'
        Mock Invoke-WebRequest { Copy-Item -LiteralPath (Join-Path $build 'tool.zip') -Destination $OutFile }
        & (Join-Path $build 'Invoke-TPReleaseSigning.ps1') -Tree $signed @script:Where
        Test-Path -LiteralPath (Join-Path $signed 'TenantPosture.cat') | Should -BeTrue
        { & (Join-Path $script:Root 'Build' 'Test-TPReleaseSignature.ps1') -SignedTree $signed -UnsignedTree $plain -SignerEku $script:Eku } | Should -Not -Throw

        $calls = Get-Content -LiteralPath (Join-Path $build 'calls.txt') -Raw
        $calls | Should -Match '/fd SHA256 /tr http://timestamp\.acs\.microsoft\.com /td SHA256' -Because 'a signature with no timestamp ends with its three-day certificate'
        $calls | Should -Not -Match 'app\.js'
        $meta = Get-Content -LiteralPath (Join-Path $build 'metadata.json') -Raw | ConvertFrom-Json
        $meta.CodeSigningAccountName | Should -Be 'contoso-signing'
        $meta.ExcludeCredentials | Should -Not -Contain 'AzureCliCredential'
        $meta.ExcludeCredentials | Should -Contain 'EnvironmentCredential'
    }

    It 'does not unpack or run a tool whose hash is not the pinned one' {
        $build = New-TPTestBuild 'b2' -WrongHash; $signed = New-TPTestTree 'signed2'
        Mock Invoke-WebRequest { Copy-Item -LiteralPath (Join-Path $build 'tool.zip') -Destination $OutFile }
        { & (Join-Path $build 'Invoke-TPReleaseSigning.ps1') -Tree $signed @script:Where } | Should -Throw '*not the pinned*'
        Test-Path -LiteralPath (Join-Path $build 'calls.txt') | Should -BeFalse
    }

    It 'stops when the signing tool fails' {
        $build = New-TPTestBuild 'b3' -Exit 1; $signed = New-TPTestTree 'signed3'
        Mock Invoke-WebRequest { Copy-Item -LiteralPath (Join-Path $build 'tool.zip') -Destination $OutFile }
        { & (Join-Path $build 'Invoke-TPReleaseSigning.ps1') -Tree $signed @script:Where } | Should -Throw '*signtool failed*'
        Test-Path -LiteralPath (Join-Path $signed 'TenantPosture.cat') | Should -BeFalse
    }

    It 'refuses a tree that is already signed' {
        $signed = New-TPTestTree 'signed4'
        Add-Content -LiteralPath (Join-Path $signed 'run.ps1') -Value '# SIG # Begin signature block'
        { & (Join-Path $script:Root 'Build' 'Invoke-TPReleaseSigning.ps1') -Tree $signed @script:Where } | Should -Throw '*already carry a signature*'
    }

    It 'refuses a script whose signature would depend on the computer''s code page' {
        $signed = New-TPTestTree 'signed5'
        Set-Content -LiteralPath (Join-Path $signed 'run.ps1') -Value "Write-Output 'é'" -Encoding utf8NoBOM
        { & (Join-Path $script:Root 'Build' 'Invoke-TPReleaseSigning.ps1') -Tree $signed @script:Where } | Should -Throw '*byte-order mark*run.ps1*'
    }

    It 'sends nothing to an endpoint that is not Artifact Signing' {
        $cmd = Get-Command (Join-Path $script:Root 'Build' 'Invoke-TPReleaseSigning.ps1')
        { & $cmd -Tree $TestDrive -Endpoint 'https://codesigning.azure.net.example.com' -AccountName 'contoso' -ProfileName 'contoso' } | Should -Throw '*Endpoint*'
    }

    It 'pins both real packages by exact version and SHA-256' {
        $pins = Import-PowerShellDataFile -LiteralPath (Join-Path $script:Root 'Build' 'signing-tools.psd1')
        $pins.Keys | Sort-Object | Should -Be @('SigningClient', 'SignTool')
        foreach ($p in $pins.Values) { $p.Version | Should -Match '^\d+(\.\d+)+$'; $p.Sha256 | Should -Match '^[0-9a-f]{64}$' }
    }
}

Describe 'Checking a signed release tree' {
    BeforeEach {
        $global:TPTestSignature = @{}
        Mock Write-Host { }
        $id = [guid]::NewGuid().ToString('N')
        $script:Plain = New-TPTestTree "p$id"; $script:Signed = New-TPTestTree "s$id"
        $build = New-TPTestBuild "b$id"
        Mock Invoke-WebRequest { Copy-Item -LiteralPath (Join-Path $build 'tool.zip') -Destination $OutFile }
        & (Join-Path $build 'Invoke-TPReleaseSigning.ps1') -Tree $script:Signed @script:Where
        $script:Check = { & (Join-Path $script:Root 'Build' 'Test-TPReleaseSignature.ps1') -SignedTree $script:Signed -UnsignedTree $script:Plain -SignerEku $script:Eku }
        $script:Refuses = { param($Like) $script:Check | Should -Throw '*must not be published*'; Should -Invoke Write-Host -ParameterFilter { $Object -like $Like } }
    }

    It 'passes the tree the signing script made' { $script:Check | Should -Not -Throw }
    It 'refuses a script whose code changed' {
        $f = Join-Path $script:Signed 'run.ps1'
        [IO.File]::WriteAllText($f, [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($f)).Replace('Write-Output', 'Write-Error '), [Text.Encoding]::Latin1)  # Latin1: every other byte stays as it was
        & $script:Refuses '*run.ps1 does not start with its unsigned bytes*'
    }
    It 'refuses code added before the signature block' {
        $f = Join-Path $script:Signed 'run.ps1'
        [IO.File]::WriteAllText($f, [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($f)).Replace('# SIG # Begin', "Remove-Item x`r`n# SIG # Begin"), [Text.Encoding]::Latin1)
        & $script:Refuses '*run.ps1 gained something other than a signature block*'
    }
    It 'refuses a changed file no script signature covers' {
        Add-Content -LiteralPath (Join-Path $script:Signed 'Web' 'app.js') -Value 'evil()'
        & $script:Refuses '*Web/app.js changed while signing*'
        Should -Invoke Write-Host -ParameterFilter { $Object -like '*catalog does not match*' }
    }
    It 'refuses an added file and a missing one' {
        Set-Content -LiteralPath (Join-Path $script:Signed 'extra.ps1') -Value '1'
        Remove-Item -LiteralPath (Join-Path $script:Signed 'mod.psd1')
        & $script:Refuses '*extra.ps1 was added*'
        Should -Invoke Write-Host -ParameterFilter { $Object -like '*mod.psd1 is missing*' }
    }
    It 'refuses a missing catalog' {
        Remove-Item -LiteralPath (Join-Path $script:Signed 'TenantPosture.cat')
        & $script:Refuses '*TenantPosture.cat is missing*'
    }
    It 'refuses a signature that is <Name>' -TestCases @(
        @{ Name = 'not valid'; Change = { @{ Status = 'HashMismatch' } }; Says = '*signature status HashMismatch*' }
        @{ Name = 'not timestamped'; Change = { @{ TimeStamperCertificate = $null } }; Says = '*not timestamped*' }
        @{ Name = 'from another Artifact Signing customer'; Change = { @{ SignerCertificate = $script:Stranger } }; Says = '*not by the expected certificate profile*' }
        @{ Name = 'from the next day''s certificate'; Change = { @{ SignerCertificate = $script:OtherDay } }; Says = '*2 certificates signed this release*' }
    ) {
        $global:TPTestSignature = @{ 'mod.psd1' = (& $Change) }
        & $script:Refuses $Says
    }
    It 'does not accept the EKU every Artifact Signing customer shares' {
        { & (Join-Path $script:Root 'Build' 'Test-TPReleaseSignature.ps1') -SignedTree $script:Signed -UnsignedTree $script:Plain -SignerEku '1.3.6.1.4.1.311.97.1.0' } | Should -Throw '*SignerEku*'
    }
}

Describe 'The signing jobs of release.yml' {
    BeforeAll {
        $script:Job = { param($Name) [regex]::Match($script:Yml, "(?ms)^  ${Name}:\r?\n.*?(?=^  [a-z-]+:\r?\n|\z)").Value }
    }
    It 'signs in one job, in its own environment, with no stored secret' {
        $sign = & $script:Job 'sign'
        $sign | Should -Match "if: vars\.TP_RELEASE_SIGNING == 'azure'"
        $sign | Should -Match '(?m)^    environment: release-signing\r?$'
        $sign | Should -Match 'id-token: write'
        $script:Yml | Should -Not -Match 'secrets\.'
        ([regex]::Matches($script:Yml, 'uses: azure/login@')).Count | Should -Be 1
    }
    It 'checks the result in a job that cannot sign' {
        $verify = & $script:Job 'verify-signature'
        $verify | Should -Match 'Test-TPReleaseSignature\.ps1'
        $verify | Should -Not -Match 'id-token|environment:|azure/login'
    }
    It 'packages only a tag, and a signed tree only once it was verified' {
        $package = & $script:Job 'package'
        $package | Should -Match "github\.event_name == 'push'"
        $package | Should -Match "vars\.TP_RELEASE_SIGNING == 'azure' && needs\.verify-signature\.result == 'success'"
        $package | Should -Match "vars\.TP_RELEASE_SIGNING != 'azure' && needs\.sign\.result == 'skipped'"
        $package | Should -Match "TP_RELEASE_SIGNING == 'azure' && 'release-tree-signed' \|\| 'release-tree'"
    }
    It 'stops on a signing setting it does not know, rather than shipping unsigned' {
        (& $script:Job 'stage') | Should -Match "-cne 'azure'\) \{ throw"
    }
}
