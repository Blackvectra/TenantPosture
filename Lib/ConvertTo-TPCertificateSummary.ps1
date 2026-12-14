#Requires -Version 7.6
#
# ConvertTo-TPCertificateSummary.ps1
# Purpose:  Reduces a Base64 public certificate (a federation signing
#           certificate from /domains/{id}/federationConfiguration) to its
#           subject, issuer, thumbprint and validity dates, so the raw data
#           keeps no certificate blob.
# Sets:     nothing. Consumed by Invoke-TPCollectAADAuthPolicies (AAD-17.7).
# Graph:    none (parses a value already read; no network, no key material:
#           the property holds only the public portion).
#
# An absent value returns $null (no certificate configured). A value that does
# not parse returns Parsed = $false with no dates: unknown, never "valid".

function ConvertTo-TPCertificateSummary {
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowNull()]
        $Base64
    )
    if ($null -eq $Base64 -or [string]::IsNullOrWhiteSpace([string]$Base64)) { return $null }
    try {
        $bytes = [Convert]::FromBase64String(([string]$Base64).Trim())
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
        try {
            return [ordered]@{
                Parsed       = $true
                Subject      = $cert.Subject
                Issuer       = $cert.Issuer
                Thumbprint   = $cert.Thumbprint
                NotBeforeUtc = $cert.NotBefore.ToUniversalTime().ToString('o')
                NotAfterUtc  = $cert.NotAfter.ToUniversalTime().ToString('o')
            }
        } finally {
            $cert.Dispose()
        }
    } catch {
        Write-Verbose "Certificate did not parse: $($_.Exception.Message)"
        return [ordered]@{ Parsed = $false; Subject = $null; Issuer = $null; Thumbprint = $null; NotBeforeUtc = $null; NotAfterUtc = $null }
    }
}
