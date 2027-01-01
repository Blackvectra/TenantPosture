#Requires -Version 7.6
<#
.SYNOPSIS
    Checks a signed release tree against the unsigned one it was made from. Run by release.yml on Windows.

.DESCRIPTION
    Passes only when all of this holds, and otherwise names every problem and throws:
      - the signed tree holds the same files as the unsigned one, plus TenantPosture.cat
      - signing only added a signature: a PowerShell file starts with its unsigned bytes and
        the rest is the signature block; every other file is byte for byte the same
      - every PowerShell file and the catalog carry a Valid, timestamped signature
      - the signer is the expected certificate profile. Artifact Signing replaces its
        certificates daily, so a thumbprint cannot be pinned; the profile's own Extended Key
        Usage value stays the same (Learn, "Artifact Signing certificate management":
        "Certificates issued from the same profile contain the same profile-specific EKU for
        the lifetime of that profile")
      - one certificate signed everything, because Install-TPPrerequisites.ps1 unblocks only
        files whose signer matches its own. A release signed across the daily change fails
        here; run the workflow again
      - the catalog matches every file

.PARAMETER SignedTree
    The tree the signing job produced.
.PARAMETER UnsignedTree
    The tree the stage job produced.
.PARAMETER SignerEku
    The certificate profile's EKU value, 1.3.6.1.4.1.311.97.<numbers>.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $SignedTree,
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $UnsignedTree,
    # Never 1.3.6.1.4.1.311.97.1.0, which every Artifact Signing customer's certificate carries.
    [Parameter(Mandatory)] [ValidatePattern('^1\.3\.6\.1\.4\.1\.311\.97(\.\d+){3,}\z')] [string] $SignerEku
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$signedRoot = (Resolve-Path -LiteralPath $SignedTree).ProviderPath
$unsignedRoot = (Resolve-Path -LiteralPath $UnsignedTree).ProviderPath
$problems = [System.Collections.Generic.List[string]]::new()
$thumbprints = [System.Collections.Generic.HashSet[string]]::new()

$listFiles = { param($Root) @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force | ForEach-Object { [System.IO.Path]::GetRelativePath($Root, $_.FullName).Replace('\', '/') } | Sort-Object) }
$signedFiles = & $listFiles $signedRoot
$unsignedFiles = & $listFiles $unsignedRoot
if ($unsignedFiles.Count -eq 0) { throw "No file under $unsignedRoot." }
foreach ($rel in $unsignedFiles) { if ($rel -cnotin $signedFiles) { $problems.Add("$rel is missing from the signed tree") } }
foreach ($rel in $signedFiles) { if ($rel -cne 'TenantPosture.cat' -and $rel -cnotin $unsignedFiles) { $problems.Add("$rel was added to the signed tree") } }

$checkSignature = {
    param($Rel, $Signature)
    if ([string]$Signature.Status -ne 'Valid') { $problems.Add("$Rel has signature status $($Signature.Status)"); return }
    if (-not $Signature.TimeStamperCertificate) { $problems.Add("$Rel is not timestamped, so its signature ends with the three-day certificate") }
    $ekus = @($Signature.SignerCertificate.Extensions |
        Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } |
        ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value })
    if ($SignerEku -cnotin $ekus) { $problems.Add("$Rel is signed by '$($Signature.SignerCertificate.Subject)', not by the expected certificate profile (its Artifact Signing EKUs: $(@($ekus | Where-Object { $_ -like '1.3.6.1.4.1.311.97.*' }) -join ', '))") }
    $null = $thumbprints.Add([string]$Signature.SignerCertificate.Thumbprint)
}

$scripts = 0
foreach ($rel in @($unsignedFiles | Where-Object { $_ -cin $signedFiles })) {
    $path = Join-Path $signedRoot $rel
    $before = [System.IO.File]::ReadAllBytes((Join-Path $unsignedRoot $rel))
    $after = [System.IO.File]::ReadAllBytes($path)
    if ([System.IO.Path]::GetExtension($rel) -notin '.ps1', '.psm1', '.psd1', '.ps1xml') {
        if ([Convert]::ToHexString($before) -cne [Convert]::ToHexString($after)) { $problems.Add("$rel changed while signing") }
        continue
    }
    $scripts++
    if ($after.Length -le $before.Length -or
        [Convert]::ToHexString($before) -cne [Convert]::ToHexString($after, 0, $before.Length)) {
        $problems.Add("$rel does not start with its unsigned bytes")
    } else {
        # Nothing but the block: a line after "Begin" that is not a comment would be code nobody reviewed.
        $added = [System.Text.Encoding]::Latin1.GetString($after, $before.Length, $after.Length - $before.Length).Trim()
        $line = if ($rel -like '*.ps1xml') { '<!-- [^\r\n]* -->' } else { '# [^\r\n]*' }
        if ($added -cnotmatch "\A(?:$line\r?\n)*$line\z") { $problems.Add("$rel gained something other than a signature block") }
    }
    & $checkSignature $rel (Get-AuthenticodeSignature -LiteralPath $path)
}
if ($scripts -eq 0) { $problems.Add('the tree holds no PowerShell file') }

$catalog = Join-Path $signedRoot 'TenantPosture.cat'
if (-not (Test-Path -LiteralPath $catalog -PathType Leaf)) { $problems.Add('TenantPosture.cat is missing') }
else {
    $result = Test-FileCatalog -Path $signedRoot -CatalogFilePath $catalog -FilesToSkip 'TenantPosture.cat' -Detailed
    & $checkSignature 'TenantPosture.cat' $result.Signature
    if ([string]$result.Status -ne 'Valid') { $problems.Add("the catalog does not match the tree ($($result.Status))") }
}
if ($thumbprints.Count -gt 1) { $problems.Add("$($thumbprints.Count) certificates signed this release; run the workflow again so one signs all of it") }

if ($problems.Count -gt 0) {
    $problems | ForEach-Object { Write-Host "  [X] $_" -ForegroundColor Red }
    throw "$($problems.Count) problem(s) with the signed release; it must not be published."
}
Write-Host "Verified $scripts PowerShell file(s) and the catalog over $($unsignedFiles.Count) file(s), all by the expected certificate profile."
