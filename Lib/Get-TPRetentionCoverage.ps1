#Requires -Version 7.0
#
# Get-TPRetentionCoverage.ps1
#
# Purpose: Judge which workloads ENABLED retention policies cover from the policies' location
#          properties, never from Workload. Microsoft documents that Get-RetentionCompliancePolicy's
#          Workload "shows all workloads (Exchange, SharePoint, OneDriveForBusiness, Skype,
#          ModernGroup). It doesn't show the actual workload on which the policy is applied", and
#          that -DistributionDetail returns "accurate values for the ... *Location properties".
#
# Data consumed: Purview (RetentionPolicies: Enabled, LocationsRead, Locations, AdaptiveScopes;
#                AppRetentionPolicies: Enabled, Applications).
# Graph scopes / cmdlets: none (Get-RetentionCompliancePolicy and Get-AppRetentionCompliancePolicy
#                are read by the Purview collector).

function Get-TPRetentionPolicyLocations {
    <#
    .SYNOPSIS
        The location properties of one Get-RetentionCompliancePolicy row, as name lists per
        location (empty list = the location is not in the policy), plus its adaptive scopes.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] $Policy)
    $asNames = { param($v) @(@($v) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { $n = Get-TPObjectField -Item $_ -Key 'Name' -Default $null; if ($n) { [string]$n } else { [string]$_ } }) }
    $map = [ordered]@{}
    $fields = [ordered]@{
        Exchange = 'ExchangeLocation'; SharePoint = 'SharePointLocation'; OneDriveForBusiness = 'OneDriveLocation'
        TeamsChannel = 'TeamsChannelLocation'; TeamsChat = 'TeamsChatLocation'; AdaptiveScopes = 'AdaptiveScopeLocation'
    }
    foreach ($k in $fields.Keys) { $map[$k] = @(& $asNames (Get-TPObjectField -Item $Policy -Key $fields[$k] -Default $null)) }
    return $map
}

function Get-TPRetentionCoverage {
    <#
    .SYNOPSIS
        Which of Exchange, SharePoint, OneDrive and Teams the enabled retention policies cover.
        Returns LocationsRead = $false when any policy's locations were not read with
        -DistributionDetail (an older results file), since Workload cannot answer the question.
        An enabled policy scoped by adaptive scopes covers workloads its static locations do not
        show, so a workload no static location covers is then not established, never missing.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies)
    $all = @($Policies | Where-Object { $null -ne $_ })
    $read = @($all | Where-Object { (Get-TPObjectField -Item $_ -Key 'LocationsRead' -Default $false) -ne $true }).Count -eq 0
    $enabled = @($all | Where-Object { (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null) -eq $true })
    $enabledUnknown = @($all | Where-Object { $null -eq (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null) })
    $loc = { param($p, $k) @(@(Get-TPNestedProperty -Object $p -Path "Locations.$k" -Default @()) | Where-Object { $null -ne $_ -and "$_" -ne '' }) }
    $workloads = [ordered]@{ Exchange = @('Exchange'); SharePoint = @('SharePoint'); OneDriveForBusiness = @('OneDriveForBusiness'); Teams = @('TeamsChannel', 'TeamsChat') }
    $covered = [ordered]@{}
    foreach ($w in $workloads.Keys) {
        $covered[$w] = @($enabled | Where-Object { $p = $_; @($workloads[$w] | Where-Object { @(& $loc $p $_).Count -gt 0 }).Count -gt 0 } |
            ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '') })
    }
    [pscustomobject]@{
        LocationsRead   = $read
        PolicyCount     = $all.Count
        EnabledCount    = $enabled.Count
        DisabledNames   = @($all | Where-Object { (Get-TPObjectField -Item $_ -Key 'Enabled' -Default $null) -eq $false } | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '') })
        EnabledUnknown  = $enabledUnknown.Count
        Adaptive        = @($enabled | Where-Object { @(& $loc $_ 'AdaptiveScopes').Count -gt 0 } | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'Name' -Default '') })
        Covered         = $covered
    }
}

# The day Microsoft Purview starts treating "Teams chats and Copilot interactions" policies as
# Teams-only: from then they no longer retain or delete Microsoft 365 Copilot interactions,
# previously retained ones included. https://learn.microsoft.com/purview/create-retention-policies
$script:TPLegacyCopilotRetentionEnd = [datetime]::new(2027, 1, 15, 0, 0, 0, [DateTimeKind]::Utc)

function Get-TPCopilotRetentionCoverage {
    <#
    .SYNOPSIS
        How Copilot interactions are retained, judged from policy locations:
        'copilot-location'  an enabled app retention policy includes User:M365Copilot
                            ("Microsoft Copilot experiences");
        'policy-defined'    only an enabled policy on the older "Teams chats and Copilot
                            interactions" location (TeamsChatLocation), before 2027-01-15;
        'legacy-ended'      only such an older policy, on or after 2027-01-15, when it no
                            longer covers Copilot;
        'unread'            no positive coverage, but an app retention policy that is not known
                            to be disabled had its applications not read, or names
                            User:M365Copilot with its enabled state not read: coverage unknown;
        $null               no covering policy among those read.
    .DESCRIPTION
        Judged from the location, never the policy name or Workload (Microsoft: Workload "doesn't
        show the actual workload"). $null means "no covering policy found among those read", not
        "none exists": the caller checks whether both retention sections were read. An app
        policy's Applications is $null when the cmdlet did not return it (not read) and an
        empty list when it returned none; only a read list can rule the location out.
        https://learn.microsoft.com/purview/retention-cmdlets
    #>
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Policies, [AllowNull()] [object[]] $AppPolicies, [datetime] $AsOf = [datetime]::UtcNow)
    $unread = $false
    foreach ($a in @($AppPolicies)) {
        if ($null -eq $a) { continue }
        # Enabled can be a string in replayed JSON; 'True' covers, 'False' never does, anything else is unread.
        $en = "$(Get-TPObjectField -Item $a -Key 'Enabled' -Default $null)"
        if ($en -eq 'False') { continue }
        # Read the field directly and assign inside each branch: a function's output, or an
        # if-expression's, unrolls an empty list to $null.
        $apps = $null
        if ($a -is [System.Collections.IDictionary]) {
            if ($a.Contains('Applications')) { $apps = $a['Applications'] }
        } elseif ($null -ne $a.PSObject.Properties['Applications']) {
            $apps = $a.PSObject.Properties['Applications'].Value
        }
        if ($null -eq $apps) { $unread = $true; continue }
        if (@(@($apps) | Where-Object { "$_" -match '(^|:)M365Copilot$' }).Count -gt 0) {
            if ($en -eq 'True') { return 'copilot-location' }
            $unread = $true
        }
    }
    $legacy = $false
    foreach ($p in @($Policies)) {
        if ($null -eq $p) { continue }
        # Enabled can be a string in replayed JSON; only a positive true counts.
        if ("$(Get-TPObjectField -Item $p -Key 'Enabled' -Default $null)" -ne 'True') { continue }
        if ("$(Get-TPObjectField -Item $p -Key 'LocationsRead' -Default $null)" -ne 'True') { continue }
        $loc  = Get-TPObjectField -Item $p -Key 'Locations' -Default $null
        $chat = @(Get-TPObjectField -Item $loc -Key 'TeamsChat' -Default @()) | Where-Object { "$_" -ne '' }
        if (@($chat).Count -gt 0) { $legacy = $true; break }
    }
    if ($legacy -and $AsOf.ToUniversalTime() -lt $script:TPLegacyCopilotRetentionEnd) { return 'policy-defined' }
    if ($unread) { return 'unread' }
    if (-not $legacy) { return $null }
    return 'legacy-ended'
}
