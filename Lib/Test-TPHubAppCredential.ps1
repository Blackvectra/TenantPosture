#Requires -Version 7.0
#
# Test-TPHubAppCredential.ps1
# TenantPosture
#
# Purpose: The hub's self-check (docs/CLOUD-HUB-SECURITY.md, T1 and T6). Judge the hub
#          app registration as Graph returns it: no password or key credential, exactly
#          one federated credential and it trusts only the expected managed identity,
#          and app instance property lock on with every property locked. Any doubt is a
#          failure: the runbook refuses to sign in to any client unless this passes.
#          Pure: it reads only its arguments, connects to nothing and writes nothing.
#
# Data keys: none (not part of an assessment).
# Graph:     none here. The caller reads, in the operator tenant,
#            GET /applications(appId='{appId}')?$select=id,appId,passwordCredentials,keyCredentials,servicePrincipalLockConfiguration
#            GET /applications/{id}/federatedIdentityCredentials
#            (Application.Read.All for the hub's managed identity, operator tenant only).
# Needs:     Get-TPNestedProperty (Lib/Add-TPFinding.ps1) and Test-TPFieldPresent
#            (Lib/Get-TPObjectField.ps1), both loaded by the module before any call; no
#            script dot-sources this file on its own.

function Test-TPHubAppCredential {
    <#
    .SYNOPSIS
        Pass only when the hub app holds no credential but the one federated credential
        for the expected managed identity, and its instance lock covers every property.
    .PARAMETER Application
        The application object as Graph returns it (hashtable or object).
    .PARAMETER FederatedIdentities
        The federatedIdentityCredential objects as Graph returns them (every page).
    .PARAMETER ManagedIdentityObjectId
        The managed identity's object (principal) ID: the only subject allowed.
    .PARAMETER Issuer
        The only issuer allowed: https://login.microsoftonline.com/<operator tenant id>/v2.0
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowNull()] [object] $Application,
        [Parameter(Mandatory)] [AllowNull()] [AllowEmptyCollection()] [object[]] $FederatedIdentities,
        [Parameter(Mandatory)]
        [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
        [string] $ManagedIdentityObjectId,
        [Parameter(Mandatory)]
        [ValidatePattern('^https://login\.microsoftonline\.com/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/v2\.0$')]
        [string] $Issuer
    )

    $problems = [System.Collections.Generic.List[string]]::new()
    $audience = 'api://AzureADTokenExchange'

    if ($null -eq $Application) {
        $problems.Add('The hub app registration could not be read, so its credentials are unknown.')
        return [ordered]@{ Passed = $false; Problems = $problems.ToArray() }
    }

    # Absent is unknown, never "none": the select must have returned each property.
    foreach ($prop in 'passwordCredentials', 'keyCredentials') {
        if (-not (Test-TPFieldPresent -Item $Application -Key $prop)) { $problems.Add("The app's $prop were not read, so whether it holds one is unknown."); continue }
        $list = @(Get-TPNestedProperty -Object $Application -Path $prop) | Where-Object { $null -ne $_ }
        if (@($list).Count -gt 0) {
            $kind = if ($prop -eq 'passwordCredentials') { 'client secret' } else { 'certificate' }
            $problems.Add("The app holds $(@($list).Count) $kind(s). The hub must have none: remove it, then find out who added it.")
        }
    }

    # App instance property lock: on, covering every sensitive property.
    $lock = Get-TPNestedProperty -Object $Application -Path 'servicePrincipalLockConfiguration'
    if ($null -eq $lock) {
        $problems.Add('App instance property lock was not read or is not configured.')
    } else {
        $enabled = "$(Get-TPNestedProperty -Object $lock -Path 'isEnabled')" -eq 'True'
        $all = "$(Get-TPNestedProperty -Object $lock -Path 'allProperties')" -eq 'True'
        $each = @('credentialsWithUsageVerify', 'credentialsWithUsageSign', 'tokenEncryptionKeyId' | Where-Object { "$(Get-TPNestedProperty -Object $lock -Path $_)" -ne 'True' })
        if (-not $enabled) { $problems.Add('App instance property lock is off.') }
        elseif (-not $all -and $each.Count -gt 0) { $problems.Add("App instance property lock leaves unlocked: $($each -join ', ').") }
    }

    # Federated credentials: exactly one, for this identity, issuer and audience.
    if ($null -eq $FederatedIdentities) {
        $problems.Add('The federated credentials could not be read, so who can sign in as the hub is unknown.')
    } else {
        $fics = @($FederatedIdentities | Where-Object { $null -ne $_ })
        if ($fics.Count -eq 0) { $problems.Add('The app has no federated credential, so the hub cannot sign in.') }
        if ($fics.Count -gt 1) { $problems.Add("The app has $($fics.Count) federated credentials; the hub must have exactly one. Each extra one lets another identity sign in as the hub.") }
        foreach ($f in $fics) {
            $name = [string](Get-TPNestedProperty -Object $f -Path 'name')
            $subject = [string](Get-TPNestedProperty -Object $f -Path 'subject')
            $iss = [string](Get-TPNestedProperty -Object $f -Path 'issuer')
            $aud = @(@(Get-TPNestedProperty -Object $f -Path 'audiences') | ForEach-Object { [string]$_ })
            if ($subject -ne $ManagedIdentityObjectId) { $problems.Add("Federated credential '$name' trusts subject '$subject', not the hub's managed identity.") }
            if ($iss -ne $Issuer) { $problems.Add("Federated credential '$name' trusts issuer '$iss', not the operator tenant.") }
            if (@($aud).Count -ne 1 -or $aud[0] -ne $audience) { $problems.Add("Federated credential '$name' audiences are '$(@($aud) -join ', ')', not only $audience.") }
        }
    }

    return [ordered]@{ Passed = ($problems.Count -eq 0); Problems = $problems.ToArray() }
}
