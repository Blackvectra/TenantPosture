#Requires -Version 7.6
#
# Invoke-TPCAWhatIf.ps1
# Dependencies: Get-TPObjectField, Get-TPNestedProperty, Get-TPCAGrantMfaRequirement, Resolve-TPGraphUri
#
# Purpose: Ask Microsoft's Conditional Access What If evaluation which policies
#   would apply to one simulated sign-in, the way Maester's MT.1033 and MT.1034
#   do. The answer comes from Entra itself, so it accounts for group
#   membership, nested groups and role assignments the tool cannot resolve by
#   reading the policies.
#
# THE ONE POST (owner's decision, 2026-10-28: "follow the way Maester does it")
# ----------------------------------------------------------------------------
# The evaluate action is a POST, and the rest of the tool sends GET only. It is
# allowed here, in this one function, because Microsoft documents it as an
# evaluation of the policies already in the tenant: it changes nothing, it is
# granted by Policy.Read.ConditionalAccess or Policy.Read.All (already held, no
# re-consent), and it is the same call the Entra admin center's What If tool
# makes. The guard is structural, and TP.CAChecklist.Tests.ps1 pins it:
#   - the URI is a constant (v1.0 /identity/conditionalAccess/evaluate) on the
#     Graph host of the run's Microsoft cloud (Resolve-TPGraphUri: the worldwide
#     host, or the US Government one with -Environment gcchigh or dod); no
#     caller can point this function anywhere else;
#   - the body is built here from a validated user id (GUID), a validated
#     application id (GUID) and a client app type from Microsoft's fixed set;
#     no caller text reaches it;
#   - Invoke-TPGraphRequest stays GET-only, and no other file under Lib/,
#     Collectors/ or Evaluators/ calls Invoke-MgGraphRequest with POST.
#
# Data consumed: the Microsoft cloud of the Graph session, or of the run when the
#   session does not say (Resolve-TPGraphUri). Graph: POST
#   /identity/conditionalAccess/evaluate (v1.0), Policy.Read.All.

function Invoke-TPCAWhatIfEvaluation {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [ValidatePattern('\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z', Options = 'None')]
        [string] $UserId,

        [Parameter(Mandatory)]
        [ValidatePattern('\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z', Options = 'None')]
        [string] $ApplicationId,

        [Parameter(Mandatory)]
        [ValidateSet('browser', 'mobileAppsAndDesktopClients', 'exchangeActiveSync', 'easSupported', 'other')]
        [string] $ClientAppType
    )
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $body = [ordered]@{
        signInIdentity      = [ordered]@{ '@odata.type' = '#microsoft.graph.userSignIn'; userId = $UserId.ToLowerInvariant() }
        signInContext       = [ordered]@{ '@odata.type' = '#microsoft.graph.applicationContext'; includeApplications = @($ApplicationId.ToLowerInvariant()) }
        signInConditions    = [ordered]@{ clientAppType = $ClientAppType }
        appliedPoliciesOnly = $true
    }
    $json = $body | ConvertTo-Json -Depth 5 -Compress
    # As Invoke-TPGraphRequest: nothing is asked of a session the run refused.
    if (Test-TPGraphSessionRefused) { throw 'Microsoft Graph was not connected for this run; not read.' }
    # The constant URI, on the Graph host of the cloud the session signed in
    # to (Resolve-TPGraphUri, Lib/Get-TPCloudEnvironment.ps1).
    $resp = Invoke-MgGraphRequest -Method POST -Uri (Resolve-TPGraphUri -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/evaluate') `
        -Body $json -ContentType 'application/json' -OutputType HashTable -ErrorAction Stop

    # A response this function cannot read is a failed evaluation, never "no
    # policy applies": MT.1034 passes on an empty list, so an unread shape
    # (no value collection, a row without policyApplies, a next page this
    # action is not documented to return) throws and the collector records
    # the sign-in as not read. Presence is Test-TPFieldPresent's
    # (Lib/Get-TPObjectField.ps1), whatever the field's value.
    if (-not (Test-TPFieldPresent -Item $resp -Key 'value')) { throw 'The What If evaluation returned no value collection; the result was not read.' }
    if ($null -ne (Get-TPObjectField -Item $resp -Key '@odata.nextLink' -Default $null)) { throw 'The What If evaluation returned a further page, which this action is not documented to return; the result was not read.' }

    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @(Get-TPObjectField -Item $resp -Key 'value' -Default @())) {
        if ($null -eq $r) { continue }
        if (-not (Test-TPFieldPresent -Item $r -Key 'policyApplies')) { throw 'A What If result row carried no policyApplies; the result was not read.' }
        # appliedPoliciesOnly asks for the policies that apply; policyApplies is
        # checked again so a response that lists every policy is read right.
        if ((Get-TPObjectField -Item $r -Key 'policyApplies' -Default $false) -ne $true) { continue }
        $grants = @(Get-TPNestedProperty -Object $r -Path 'grantControls.builtInControls' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $strengthId = [string](Get-TPNestedProperty -Object $r -Path 'grantControls.authenticationStrength.id' -Default '')
        $strength = [string](Get-TPNestedProperty -Object $r -Path 'grantControls.authenticationStrength.requirementsSatisfied' -Default '')
        $op = [string](Get-TPNestedProperty -Object $r -Path 'grantControls.operator' -Default '')
        # Every way to satisfy the grant, as Get-TPCAGrantAlternatives counts
        # them from the stored shape: built-in controls, an authentication
        # strength, terms of use and custom controls, read here from Graph's
        # own shape. Whether they require MFA is the one rule,
        # Get-TPCAGrantMfaRequirement (Lib/Get-TPCAPolicyFacts.ps1): a strength
        # counts only when its requirementsSatisfied is 'mfa', and under OR a
        # compliant device or a custom control beside MFA lets a sign-in
        # through without it. A requirement not read is not MFA here either.
        $alts = [System.Collections.Generic.List[string]]::new()
        foreach ($g in $grants) { $alts.Add($g) }
        if ($strengthId -or $strength) { $alts.Add('authStrength') }
        foreach ($t in @(Get-TPNestedProperty -Object $r -Path 'grantControls.termsOfUse' -Default @() | Where-Object { $_ })) { $alts.Add('termsOfUse') }
        foreach ($c in @(Get-TPNestedProperty -Object $r -Path 'grantControls.customAuthenticationFactors' -Default @() | Where-Object { $_ })) { $alts.Add('customControl') }
        # The operator as returned; the rule reads a missing one (Get-TPCAGrantOperator).
        $grant = [pscustomobject]@{ Operator = $op; Controls = @($alts) }
        $requiresMfa = ((Get-TPCAGrantMfaRequirement -Grant $grant -StrengthRequirement $strength) -eq 'Required')
        $rows.Add([ordered]@{
            Id           = [string](Get-TPObjectField -Item $r -Key 'id' -Default '')
            DisplayName  = [string](Get-TPObjectField -Item $r -Key 'displayName' -Default '')
            State        = [string](Get-TPObjectField -Item $r -Key 'state' -Default '')
            Grants       = $grants
            Blocks       = ($grants -contains 'block')
            RequiresMfa  = $requiresMfa
        })
    }
    return $rows.ToArray()
}
