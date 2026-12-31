#Requires -Version 7.6
<#
.SYNOPSIS
    Signs a staged release tree with Azure Artifact Signing. Run by release.yml on Windows.

.DESCRIPTION
    Signs every PowerShell file under -Tree, then writes and signs TenantPosture.cat, a
    catalog of every file in the tree, so the JavaScript, HTML and configuration that ship
    are covered too. Every signature is SHA-256 and timestamped: the certificates Artifact
    Signing issues are valid for three days, and an untimestamped signature dies with them.

    The caller is already signed in to Azure (azure/login, OpenID Connect). No key,
    certificate or secret reaches this script: the private key stays in Microsoft's service.
    The signing tools are the two packages Build/signing-tools.psd1 pins by SHA-256.

    It signs only. Build/Test-TPReleaseSignature.ps1 judges the result, in a job that
    cannot sign. For a certificate you hold yourself, use Build/Sign-Release.ps1.

.PARAMETER Tree
    The folder to sign: the release's files, as they will be packaged.
.PARAMETER Endpoint
    The Artifact Signing endpoint of the account's region, e.g. https://eus.codesigning.azure.net
.PARAMETER AccountName
    The Artifact Signing account.
.PARAMETER ProfileName
    The certificate profile.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Tree,
    [Parameter(Mandatory)] [ValidatePattern('^https://[a-z0-9]+\.codesigning\.azure\.net/?\z')] [string] $Endpoint,
    [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z][A-Za-z0-9-]{1,98}[A-Za-z0-9]\z')] [string] $AccountName,
    [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z][A-Za-z0-9-]{1,98}[A-Za-z0-9]\z')] [string] $ProfileName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-TPSigningTool {
    <# Downloads one pinned package, refuses it on a hash mismatch, and returns the path of the file it is wanted for. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Pin, [Parameter(Mandatory)] [string] $Folder)
    $name = '{0}.{1}' -f $Pin.Package, $Pin.Version
    $archive = Join-Path $Folder "$name.nupkg"
    Invoke-WebRequest -Uri ('https://api.nuget.org/v3-flatcontainer/{0}/{1}/{2}.nupkg' -f $Pin.Package, $Pin.Version, $name) -OutFile $archive
    $actual = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    if ($actual -ne $Pin.Sha256) { throw "$name has SHA-256 $actual, not the pinned $($Pin.Sha256). Not unpacked." }
    $unpacked = Join-Path $Folder $name
    [System.IO.Compression.ZipFile]::ExtractToDirectory($archive, $unpacked)
    $file = Join-Path $unpacked $Pin.File
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "$name does not contain $($Pin.File)." }
    return $file
}

function Invoke-TPSignTool {
    <# Signs the files in batches (Windows limits a command line to 32,767 characters) and stops at the first failure. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $SignTool, [Parameter(Mandatory)] [string] $Client,
          [Parameter(Mandatory)] [string] $Metadata, [Parameter(Mandatory)] [string[]] $Path)
    for ($i = 0; $i -lt $Path.Count; $i += 50) {
        $batch = @($Path[$i..([Math]::Min($i + 49, $Path.Count - 1))])
        & $SignTool sign /v /fd SHA256 /tr 'http://timestamp.acs.microsoft.com' /td SHA256 /dlib $Client /dmdf $Metadata @batch | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "signtool failed (exit $LASTEXITCODE). The tree is partly signed and must not be packaged." }
    }
}

$root = (Resolve-Path -LiteralPath $Tree).ProviderPath
$catalog = Join-Path $root 'TenantPosture.cat'
if (Test-Path -LiteralPath $catalog) { throw 'The tree already holds a TenantPosture.cat. Sign the unsigned files the stage job produced.' }
$scripts = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1', '.ps1xml' } | Sort-Object FullName)
if ($scripts.Count -eq 0) { throw "No PowerShell file under $root." }
# A second signature would replace the first and hide who made it.
$already = @($scripts | Where-Object { Select-String -LiteralPath $_.FullName -SimpleMatch '# SIG # Begin signature block' -CaseSensitive | Where-Object { $_.Line -ceq '# SIG # Begin signature block' } })
if ($already.Count -gt 0) { throw "$($already.Count) file(s) already carry a signature block, the first $($already[0].Name). The commit is signed locally or is not the source: sign one way, not both." }

# Without a byte-order mark Windows can read a UTF-8 script in the computer's own code page, and the
# signature then fails on a computer with another one (Microsoft KB5135999). The stage job adds it.
$unmarked = @($scripts | Where-Object {
    $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
    -not [System.Text.Ascii]::IsValid($bytes) -and [Convert]::ToHexString($bytes, 0, 3) -ne 'EFBBBF'
})
if ($unmarked.Count -gt 0) { throw "$($unmarked.Count) file(s) hold non-ASCII text without a UTF-8 byte-order mark, the first $($unmarked[0].Name). Their signatures would fail on some computers." }

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('tp-sign-' + [guid]::NewGuid().ToString('N'))
$null = [System.IO.Directory]::CreateDirectory($work)
try {
    $pins = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'signing-tools.psd1')
    $tool = @{
        SignTool = Get-TPSigningTool -Pin $pins.SignTool -Folder $work
        Client   = Get-TPSigningTool -Pin $pins.SigningClient -Folder $work
        Metadata = Join-Path $work 'metadata.json'
    }
    # Only the Azure CLI sign-in the workflow made is used; every other source is turned off,
    # so a credential that happens to be on the machine can never sign a release.
    [ordered]@{
        Endpoint               = $Endpoint
        CodeSigningAccountName = $AccountName
        CertificateProfileName = $ProfileName
        ExcludeCredentials     = @('EnvironmentCredential', 'WorkloadIdentityCredential', 'ManagedIdentityCredential',
            'SharedTokenCacheCredential', 'VisualStudioCredential', 'VisualStudioCodeCredential',
            'AzurePowerShellCredential', 'AzureDeveloperCliCredential', 'InteractiveBrowserCredential')
    } | ConvertTo-Json | Out-File -LiteralPath $tool.Metadata -Encoding utf8NoBOM

    Invoke-TPSignTool @tool -Path @($scripts.FullName)
    # After the scripts: the catalog records the signed bytes. Written outside the tree, so it never lists itself.
    $made = Join-Path $work 'TenantPosture.cat'
    $null = New-FileCatalog -Path $root -CatalogFilePath $made -CatalogVersion 2.0
    Invoke-TPSignTool @tool -Path @($made)
    Move-Item -LiteralPath $made -Destination $catalog
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "Signed $($scripts.Count) PowerShell file(s) and the catalog."
