#Requires -Version 7.6
#
# Get-TPBreakGlassExclusions.ps1
# TenantPosture
#
# Purpose: Turns the client's APPROVED emergency-access record into the
#   exclusions of a Conditional Access policy that Apply-TPBaseline creates, so
#   the policy does not lock those accounts out if an operator later turns it on.
#
#   Only the record counts (EmergencyAccess in
#   Config/baseline-exceptions/<tenant-domain>.psd1, read by
#   Get-TPBaselineExceptions). A name proves nothing: this function used to
#   exclude every group whose name started with "Break Glass" or "Emergency
#   Access" and every Global Administrator named like one, so whoever can name a
#   group could put themselves outside the MFA policy.
#
#   Each approved object ID is read from the connected tenant. One it does not
#   have (a typo, another client's record) is never excluded and is named in
#   NotFound; the names returned are the tenant's own, never the record's.
#
# Data keys set/consumed: none — direct Graph reads (GET only).
# Required Graph scopes: Group.Read.All, Directory.Read.All (already in the
#   assessment's scope set). Cmdlets: Invoke-MgGraphRequest.
#
# Microsoft Learn, "Manage emergency access accounts in Microsoft Entra ID".

function Get-TPBreakGlassExclusions {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # Get-TPBaselineExceptions' EmergencyAccess: 'user:<id>' / 'group:<id>' of each approval in force.
        [Parameter()] [AllowNull()] [System.Collections.IDictionary] $Approved
    )
    $users    = [System.Collections.Generic.List[string]]::new()
    $groups   = [System.Collections.Generic.List[string]]::new()
    $upns     = [System.Collections.Generic.List[string]]::new()
    $names    = [System.Collections.Generic.List[string]]::new()
    $notFound = [System.Collections.Generic.List[string]]::new()
    foreach ($key in @(if ($Approved) { $Approved.Keys | Sort-Object })) {
        if ([string]$key -notmatch '^(?<kind>user|group):(?<id>[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$') { continue }
        $kind = $Matches.kind; $id = $Matches.id
        $path = if ($kind -eq 'user') { "/v1.0/users/${id}?`$select=id,displayName,userPrincipalName" } else { "/v1.0/groups/${id}?`$select=id,displayName" }
        try {
            $found = Invoke-MgGraphRequest -Method GET -Uri $path -OutputType HashTable -ErrorAction Stop
            if ([string]$found['id'] -ne $id) { throw 'Microsoft Graph returned another object.' }
        } catch {
            $notFound.Add("$kind $id (not read from this tenant: $(Protect-TPSecretText -Text $_.Exception.Message))")
            continue
        }
        if ($kind -eq 'user') { $users.Add($id); $upns.Add([string]$found['userPrincipalName']) }
        else { $groups.Add($id); $names.Add([string]$found['displayName']) }
    }
    return [pscustomobject]@{
        ExcludeUsers  = @($users)
        ExcludeGroups = @($groups)
        UserUPNs      = @($upns)
        GroupNames    = @($names)
        NotFound      = @($notFound)
        Found         = ($users.Count + $groups.Count -gt 0)
        # For the prompt that approves the change.
        Summary       = $(if ($users.Count + $groups.Count -gt 0) { "excluding emergency access: $((@($upns) + @($names | ForEach-Object { "group '$_'" })) -join ', ')" } else { 'excluding nobody' })
    }
}

# What an operator is told when no approved account could be excluded.
function Get-TPBreakGlassWarning {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $PolicyName, [Parameter()] [AllowEmptyCollection()] [string[]] $NotFound = @())
    $missing = if ($NotFound.Count -gt 0) { " On the record but not excluded: $($NotFound -join '; ')." } else { '' }
    return "WARNING: No approved emergency access account is excluded from '$PolicyName'.$missing It is created in report-only mode, which blocks nobody. Turned on as it is, it applies to every account, the emergency ones included. Before turning it on, add the accounts to EmergencyAccess in Config/baseline-exceptions/<tenant-domain>.psd1 (example.psd1 shows the form) and exclude them in the policy."
}
