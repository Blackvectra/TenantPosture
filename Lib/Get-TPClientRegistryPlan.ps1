#Requires -Version 7.0
#
# Get-TPClientRegistryPlan.ps1
# TenantPosture
#
# Purpose: Decide what Sync-TPClientRegistry.ps1 adds to and reports about a
#          clients file, from the operator's GDAP relationships. Pure: it reads
#          only its arguments, connects to nothing and writes nothing.
#
# Data keys: none (not part of an assessment).
# Graph:     none here. The caller reads
#            GET /tenantRelationships/delegatedAdminRelationships (operator tenant,
#            DelegatedAdminRelationship.Read.All) and, per new customer,
#            GET /organization (customer tenant, Organization.Read.All through GDAP).
#
# Rules:
#   - Only a relationship whose status is exactly 'active' makes a customer current.
#     Any other status, or none, is not current; nothing is assumed from absence.
#   - A customer already in the file (matched by TenantId, case-insensitive) is never
#     changed. A new one is added with Active = $false: a person reviews it and
#     switches it on, so a tenant NRG may reach but should not assess is never run.
#   - An existing entry with no active relationship is reported, never removed or
#     deactivated: the file is the operator's, and the read may be incomplete.
#   - A placeholder TenantId (all zeros) matches nothing.

function Get-TPOrganizationDomainSet {
    <#
    .SYNOPSIS
        The default, initial (.onmicrosoft.com) and DNS domains from one GET /organization item.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowNull()] [object] $Organization)

    $empty = [ordered]@{ DefaultDomain = ''; InitialDomain = ''; DnsDomains = @() }
    if ($null -eq $Organization) { return $empty }
    $domains = @(Get-TPNestedProperty -Object $Organization -Path 'verifiedDomains')
    $default = ''; $initial = ''
    $dns = [System.Collections.Generic.List[string]]::new()
    foreach ($d in $domains) {
        if ($null -eq $d) { continue }
        $name = [string](Get-TPNestedProperty -Object $d -Path 'name')
        if (-not $name) { continue }
        $name = $name.ToLowerInvariant()
        # Booleans as Graph returns them; a string 'True' is read for what it says, never [bool]-cast.
        $isDefault = "$(Get-TPNestedProperty -Object $d -Path 'isDefault')" -eq 'True'
        $isInitial = "$(Get-TPNestedProperty -Object $d -Path 'isInitial')" -eq 'True'
        if ($isDefault) { $default = $name }
        if ($isInitial -and $name -like '*.onmicrosoft.com') { $initial = $name }
        if ($name -notlike '*.onmicrosoft.com') { $dns.Add($name) }
    }
    return [ordered]@{
        DefaultDomain = $default
        InitialDomain = $initial
        DnsDomains    = @($dns | Sort-Object -Unique)
    }
}

function Get-TPClientRegistryPlan {
    <#
    .SYNOPSIS
        Compare GDAP relationships with a clients file: new customers to add, entries with no
        active relationship, relationships ending soon.
    .PARAMETER Relationships
        The delegatedAdminRelationship objects as Graph returns them (every page).
    .PARAMETER Registry
        The parsed clients file (an object with a 'clients' array).
    .PARAMETER Resolved
        TenantId -> result of resolving that customer's domains: an object with Status
        ('Resolved' or 'Failed'), Domains (from Get-TPOrganizationDomainSet) and Reason.
        A new customer with no entry here is added with its domains unresolved.
    .PARAMETER Now
        The time "ending soon" is measured from.
    .PARAMETER ExpiringDays
        How many days ahead counts as ending soon.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Relationships,
        [Parameter(Mandatory)] [object] $Registry,
        [hashtable] $Resolved = @{},
        [datetime] $Now = [datetime]::UtcNow,
        [ValidateRange(1, 365)] [int] $ExpiringDays = 30
    )

    $guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    $zero = '00000000-0000-0000-0000-000000000000'

    # ── Current customers: one per tenant, from active relationships only ──
    $customers = [ordered]@{}
    foreach ($r in @($Relationships)) {
        if ($null -eq $r) { continue }
        if ([string](Get-TPNestedProperty -Object $r -Path 'status') -ne 'active') { continue }
        $tid = [string](Get-TPNestedProperty -Object $r -Path 'customer.tenantId')
        if ($tid -notmatch $guid -or $tid -eq $zero) { continue }
        $tid = $tid.ToLowerInvariant()
        $name = [string](Get-TPNestedProperty -Object $r -Path 'customer.displayName')
        $endRaw = Get-TPNestedProperty -Object $r -Path 'endDateTime'
        $end = $null
        if ($endRaw) {
            $parsed = [datetimeoffset]::MinValue
            if ($endRaw -is [datetime]) { $end = ([datetimeoffset]$endRaw).UtcDateTime }
            elseif ([datetimeoffset]::TryParse([string]$endRaw, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) { $end = $parsed.UtcDateTime }
        }
        if (-not $customers.Contains($tid)) {
            $customers[$tid] = [ordered]@{ TenantId = $tid; DisplayName = $name; LatestEnd = $end; Relationships = 0 }
        }
        $c = $customers[$tid]
        $c.Relationships++
        if (-not $c.DisplayName -and $name) { $c.DisplayName = $name }
        # The latest end among a customer's active relationships is when access actually stops.
        if ($null -ne $end -and ($null -eq $c.LatestEnd -or $end -gt $c.LatestEnd)) { $c.LatestEnd = $end }
    }

    # ── The file's entries by TenantId ──
    $entries = @()
    if ($null -ne $Registry -and $Registry.PSObject.Properties['clients']) { $entries = @($Registry.clients) }
    $known = @{}
    foreach ($e in $entries) {
        if ($null -eq $e -or -not $e.PSObject.Properties['TenantId']) { continue }
        $t = [string]$e.TenantId
        if ($t -match $guid -and $t -ne $zero) { $known[$t.ToLowerInvariant()] = $e }
    }

    $new = [System.Collections.Generic.List[object]]::new()
    $inFile = [System.Collections.Generic.List[object]]::new()
    foreach ($tid in $customers.Keys) {
        $c = $customers[$tid]
        if ($known.ContainsKey($tid)) {
            $inFile.Add([ordered]@{ TenantId = $tid; ClientName = [string]$known[$tid].ClientName })
            continue
        }
        $res = if ($Resolved.ContainsKey($tid)) { $Resolved[$tid] } else { $null }
        $resolvedOk = $null -ne $res -and [string]$res.Status -eq 'Resolved' -and $res.Domains.InitialDomain
        $d = if ($resolvedOk) { $res.Domains } else { $null }
        $note = if ($resolvedOk) {
            "Added by Sync-TPClientRegistry from an active GDAP relationship on $($Now.ToString('yyyy-MM-dd')). Review it, set its Skip flags, then set Active to true."
        } else {
            $why = if ($null -eq $res) { 'domains were not looked up (-NoResolve)' } else { "its domains could not be read: $([string]$res.Reason)" }
            "Added by Sync-TPClientRegistry from an active GDAP relationship on $($Now.ToString('yyyy-MM-dd')), but $why. Fill in TenantDomain, DelegatedOrg and DnsDomains before setting Active to true."
        }
        $tenantDomain = if ($d) { if ($d.DefaultDomain) { $d.DefaultDomain } else { $d.InitialDomain } } else { '' }
        $new.Add([ordered]@{
            ClientName        = $(if ($c.DisplayName) { $c.DisplayName } else { $tid })
            TenantDomain      = $tenantDomain
            TenantId          = $tid
            DelegatedOrg      = $(if ($d) { $d.InitialDomain } else { '' })
            # @(...) around the whole conditional: $(...) would unroll one domain to a string
            # and none to $null, and clients.schema.json requires an array.
            DnsDomains        = @(if ($d) { $d.DnsDomains })
            SkipPurview       = $false
            SkipTeams         = $false
            SkipSharePoint    = $false
            SkipIntune        = $false
            SkipPowerPlatform = $false
            SkipAzure         = $false
            SkipDNS           = $false
            Notes             = $note
            Active            = $false
        })
    }

    # ── Entries with no active relationship (reported, never changed) ──
    $noRelationship = [System.Collections.Generic.List[object]]::new()
    foreach ($tid in $known.Keys) {
        if ($customers.Contains($tid)) { continue }
        $e = $known[$tid]
        $active = $e.PSObject.Properties['Active'] -and $e.Active -eq $true
        $noRelationship.Add([ordered]@{ TenantId = $tid; ClientName = [string]$e.ClientName; Active = [bool]$active })
    }

    $soon = [System.Collections.Generic.List[object]]::new()
    $limit = $Now.AddDays($ExpiringDays)
    foreach ($tid in $customers.Keys) {
        $c = $customers[$tid]
        if ($null -ne $c.LatestEnd -and $c.LatestEnd -le $limit) {
            $soon.Add([ordered]@{ TenantId = $tid; DisplayName = $c.DisplayName; EndsUtc = $c.LatestEnd; InFile = $known.ContainsKey($tid) })
        }
    }

    return [ordered]@{
        CurrentCustomers = $customers.Count
        New              = $new.ToArray()
        AlreadyInFile    = $inFile.ToArray()
        NoActiveRelationship = @($noRelationship | Sort-Object { $_.ClientName })
        EndingSoon       = @($soon | Sort-Object { $_.EndsUtc })
        ExpiringDays     = $ExpiringDays
    }
}
