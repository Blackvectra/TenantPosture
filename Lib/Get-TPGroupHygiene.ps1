#Requires -Version 7.6
#
# Get-TPGroupHygiene.ps1
# Dependencies: Get-TPObjectField, Get-TPNestedProperty, Get-TPRawData, Get-TPChangeImpactRaw and
#   Get-TPChangeImpactSection (Lib/Get-TPChangeImpact.ps1),
#   ConvertTo-TPBaselineClientSlug (Lib/Get-TPBaseline.ps1)
#
# Purpose: The group hygiene view: Entra ID groups whose names do not match the
#   client's naming convention, groups that are likely duplicates for review,
#   and what Entra ID's own group naming policy is set to. From the AAD-Groups
#   read (Invoke-TPCollectAADGroups) and the Group.Unified setting
#   (AAD-DirectorySettings).
#
#     Naming convention  regexes from Config/group-naming/<tenant-domain>.json
#                        (Get-TPGroupNamingConvention), per group type; with
#                        none configured the section judges nothing
#     SameName           display names equal once case, white space,
#                        punctuation and separators are removed
#     NearName           display names (8 or more letters and digits) at most
#                        two edits apart (optimal string alignment, the
#                        restricted Damerau-Levenshtein distance): typos;
#                        not compared above 3,000 names or 3,000,000
#                        deletion variants (the index grows with length^2)
#     SameMembers        identical non-empty member sets, only where both
#                        memberships were read completely from the beta
#                        endpoint (v1.0 omits service principals, so a
#                        results file read from v1.0 compares nothing)
#     Naming policy      Group.Unified PrefixSuffixNamingRequirement and
#                        CustomBlockedWordsList, as read
#
# HONESTY RULES (pinned by TP.GroupHygiene.Tests.ps1):
#   - Each section is Named / NoneFound / NotEstablished / NotRead, and the
#     naming convention also NotConfigured. NoneFound is said only after a
#     complete read and covers only what was read. A truncated list, a group
#     whose type or name was not read, or an unread membership that found
#     nothing is NotEstablished. A source not read is NotRead with the reason.
#   - Unread membership is unknown, never "same" and never "different": only
#     two complete reads are compared.
#   - A naming policy value the setting did not return is "not read", never
#     "no policy".
#   - Duplicates are "likely duplicates for review", never an error. Renames
#     and merges are suggested, never performed.
#   - A group is its display name, object id, type, labels and member count:
#     no member is named.
#   - It is a VIEW: it creates no finding, changes none, and moves no score.
#
# Inputs:  -RawData (defaults to module state), -NamingConvention (from
#          Get-TPGroupNamingConvention; none means not configured), caps.
# Consumes raw data keys: AAD-Groups, AAD-DirectorySettings (read, not required).
# Graph scopes / cmdlets used: none. No network.

# The Graph version group membership is read from, recorded by the collector
# as Data.MembersEndpoint and required by the SameMembers rule. beta because
# GET /v1.0/groups/{id}/members does not return service principals (Microsoft
# Graph known issue; beta is the documented workaround), so a v1.0 member set
# is never known to be complete.
function Get-TPGroupMembersEndpoint {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return 'beta'
}

function Get-TPGroupHygieneStatusNames {
    [CmdletBinding()]
    param()
    return [ordered]@{
        Named          = 'Groups named'
        NoneFound      = 'None found in what was read'
        NotEstablished = 'Not established'
        NotRead        = 'Not read'
        NotConfigured  = 'Not configured; not assessed'
    }
}

# The convention file's type keys and their display names. One definition,
# read by the loader, the view and the publisher.
function Get-TPGroupHygieneTypeNames {
    [CmdletBinding()]
    param()
    return [ordered]@{
        Security            = 'Security'
        Microsoft365        = 'Microsoft 365'
        MailEnabledSecurity = 'Mail-enabled security'
        Distribution        = 'Distribution'
        Unknown             = 'Type not established'
    }
}

function Get-TPGroupHygieneRuleCatalog {
    [CmdletBinding()]
    param()
    return @(
        [ordered]@{ Id = 'SameName'; Title = 'Same name once case, spaces and punctuation are ignored'
            Why = 'Two groups whose names differ only in case, spacing or separators ("HR Managers", "hr-managers") are usually one group created twice; access granted to one is missing from the other.' }
        [ordered]@{ Id = 'NearName'; Title = 'Names one or two edits apart (likely typos)'
            Why = 'A misspelled copy of a group ("Sales Memebers" beside "Sales Members") collects members and permissions that the correctly named group was meant to hold.' }
        [ordered]@{ Id = 'SameMembers'; Title = 'Exactly the same members'
            Why = 'Two groups with the same members often exist for the same role; keeping both doubles the places where access must be granted and removed.' }
    )
}

# The comparison key of a display name: Unicode compatibility form, lower
# case, and only letters and digits kept (white space, punctuation, symbols and
# separators removed).
function ConvertTo-TPGroupNameKey {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    return (($Name.Normalize([System.Text.NormalizationForm]::FormKC).ToLowerInvariant()) -replace '[^\p{L}\p{N}]', '')
}

# Optimal string alignment distance (restricted Damerau-Levenshtein: insert,
# delete, substitute, swap two adjacent characters), stopping at -Max: returns
# Max + 1 for anything farther. Ordinal, case-sensitive comparison; callers
# compare name keys, which are already lower case.
function Get-TPGroupNameDistance {
    [CmdletBinding()]
    [OutputType([int])]
    param([AllowEmptyString()] [string] $A, [AllowEmptyString()] [string] $B, [ValidateRange(0, 10)] [int] $Max = 2)
    $la = $A.Length; $lb = $B.Length
    if ([math]::Abs($la - $lb) -gt $Max) { return $Max + 1 }
    if ($la -eq 0 -or $lb -eq 0) { return [math]::Min([math]::Max($la, $lb), $Max + 1) }
    $prev2 = [int[]]::new($lb + 1)
    $prev = [int[]]::new($lb + 1)
    $cur = [int[]]::new($lb + 1)
    for ($j = 0; $j -le $lb; $j++) { $prev[$j] = $j }
    for ($i = 1; $i -le $la; $i++) {
        $cur[0] = $i
        $rowMin = $i
        $ca = $A[$i - 1]
        for ($j = 1; $j -le $lb; $j++) {
            $cb = $B[$j - 1]
            $cost = 1
            if ($ca -ceq $cb) { $cost = 0 }
            $d = [math]::Min([math]::Min($prev[$j] + 1, $cur[$j - 1] + 1), $prev[$j - 1] + $cost)
            if ($i -gt 1 -and $j -gt 1 -and $ca -ceq $B[$j - 2] -and $A[$i - 2] -ceq $cb) { $d = [math]::Min($d, $prev2[$j - 2] + 1) }
            $cur[$j] = $d
            if ($d -lt $rowMin) { $rowMin = $d }
        }
        # A row whose smallest value is over Max cannot come back under it.
        if ($rowMin -gt $Max) { return $Max + 1 }
        $t = $prev2; $prev2 = $prev; $prev = $cur; $cur = $t
    }
    return [math]::Min($prev[$lb], $Max + 1)
}

# The group type from what Graph returned: Microsoft 365 when groupTypes holds
# 'Unified', else from securityEnabled and mailEnabled, both read as booleans.
# Anything not read is Unknown, never guessed.
function Get-TPGroupHygieneType {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Group)
    $types = $null
    if ($Group -is [System.Collections.IDictionary]) { if ($Group.Contains('GroupTypes')) { $types = $Group['GroupTypes'] } }
    elseif ($null -ne $Group -and $null -ne $Group.PSObject.Properties['GroupTypes']) { $types = $Group.PSObject.Properties['GroupTypes'].Value }
    if ($null -eq $types) { return 'Unknown' }
    if (@(@($types) | Where-Object { [string]$_ -ieq 'Unified' }).Count -gt 0) { return 'Microsoft365' }
    $sec = Get-TPObjectField -Item $Group -Key 'SecurityEnabled' -Default $null
    $mail = Get-TPObjectField -Item $Group -Key 'MailEnabled' -Default $null
    if ($sec -isnot [bool] -or $mail -isnot [bool]) { return 'Unknown' }
    if ($sec -and -not $mail) { return 'Security' }
    if ($sec -and $mail) { return 'MailEnabledSecurity' }
    if ($mail) { return 'Distribution' }
    return 'Unknown'
}

# Reads Config/group-naming/<tenant-domain>.json (or -Path), validates it
# against Config/schema/group-naming.schema.json and compiles every pattern.
# Configured is $true only for a file that passed both; a missing file is not
# configured, and a file that fails says why in Error.
function Get-TPGroupNamingConvention {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $TenantDomain,
        [AllowNull()] [AllowEmptyString()] [string] $Path
    )
    Set-StrictMode -Version Latest
    $out = [ordered]@{ Configured = $false; Source = ''; Error = ''; Description = ''; IgnoreCase = $false; Patterns = [ordered]@{} }
    $moduleRoot = if ((Get-Variable -Name TPModuleRoot -Scope Script -ErrorAction SilentlyContinue) -and $script:TPModuleRoot) { $script:TPModuleRoot }
                  elseif ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot }
                  else { (Get-Location).Path }
    $resolved = ''
    if ($Path) {
        if ($Path -match '\.\.[\\/]') { throw 'Path traversal not allowed in -Path.' }
        $resolved = $Path
    } elseif ($TenantDomain) {
        $slug = ConvertTo-TPBaselineClientSlug -TenantDomain $TenantDomain
        if (-not $slug) { return $out }
        $resolved = Join-Path $moduleRoot 'Config' 'group-naming' "$slug.json"
    } else {
        return $out
    }
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) { return $out }
    $out.Source = Split-Path -Leaf $resolved
    try {
        if ((Get-Item -LiteralPath $resolved).Length -gt 1MB) { throw 'the file is larger than 1 MB.' }
        $raw = Get-Content -LiteralPath $resolved -Raw -Encoding utf8
        $schema = Join-Path $moduleRoot 'Config' 'schema' 'group-naming.schema.json'
        $errs = $null
        $ok = Test-Json -Json $raw -SchemaFile $schema -ErrorVariable errs -ErrorAction SilentlyContinue
        if (-not $ok) {
            $first = @($errs | ForEach-Object { [string]$_.Exception.Message } | Where-Object { $_ }) | Select-Object -First 1
            throw "it does not match Config/schema/group-naming.schema.json ($first)."
        }
        $data = $raw | ConvertFrom-Json -AsHashtable -ErrorAction Stop
        $ignore = ($data.Contains('IgnoreCase') -and $data['IgnoreCase'] -eq $true)
        $opts = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
        if ($ignore) { $opts = $opts -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
        $patterns = [ordered]@{}
        foreach ($k in @('All') + @((Get-TPGroupHygieneTypeNames).Keys | Where-Object { $_ -ne 'Unknown' })) {
            if (-not $data['Patterns'].Contains($k)) { continue }
            $list = [System.Collections.Generic.List[string]]::new()
            foreach ($p in @($data['Patterns'][$k])) {
                try { $null = [regex]::new([string]$p, $opts, [TimeSpan]::FromMilliseconds(200)) }
                catch { throw "the $k pattern '$p' is not a valid regular expression: $($_.Exception.Message)" }
                $list.Add([string]$p)
            }
            $patterns[$k] = $list.ToArray()
        }
        $out.Patterns = $patterns
        $out.IgnoreCase = $ignore
        $out.Description = [string]($data['Description'] ?? '')
        $out.Configured = $true
    } catch {
        $out.Configured = $false
        $out.Patterns = [ordered]@{}
        $out.Error = "The naming convention file $($out.Source) could not be used: $($_.Exception.Message)"
    }
    return $out
}

function Get-TPGroupHygiene {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] [object] $RawData,
        [AllowNull()] [object] $NamingConvention,
        [ValidateRange(1, 5000)] [int] $ListCap = 100,
        [ValidateRange(1, 5000)] [int] $CandidateCap = 50,
        [ValidateRange(2, 100000)] [int] $MaxNearNameGroups = 3000,
        # The most deletion variants (comparison keys) NearName builds. A name
        # of L letters and digits has up to 1 + L + L(L-1)/2 of them, so the
        # index grows with name length squared: 3,000 names of 200 characters
        # would need about 60 million strings. Above the bound the rule is not
        # compared and says so. The default was measured (2026-12-01, pwsh 7.4,
        # Linux): about 210 bytes and 10 microseconds per variant, so 3,000,000
        # is about 650 MB and 30 seconds at most and still compares 3,000 names
        # averaging 44 letters and digits.
        [ValidateRange(1, 100000000)] [long] $MaxNearNameVariants = 3000000
    )
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    if (-not $PSBoundParameters.ContainsKey('RawData')) { $RawData = try { Get-TPRawData } catch { $null } }
    $statusNames = Get-TPGroupHygieneStatusNames
    $typeNames = Get-TPGroupHygieneTypeNames
    $catalog = @(Get-TPGroupHygieneRuleCatalog)

    # ── The group list ────────────────────────────────────────────────────────
    $entry = Get-TPChangeImpactRaw -RawData $RawData -Key 'AAD-Groups'
    $listStatus = Get-TPChangeImpactSection -Entry $entry -Section 'Groups'
    $groupsRead = ($listStatus -in @('Collected', 'Truncated'))
    $groupsWhole = ($listStatus -eq 'Collected')
    $data = Get-TPObjectField -Item $entry -Key 'Data' -Default $null
    $listNotRead = switch ($listStatus) {
        'NotRead' { 'The group list was not read in this run.' }
        'Failed'  { 'The group list read did not complete in this run.' }
        default   { 'The group list was not read in this run.' }
    }
    $truncNote = 'The group list stopped at its page cap, so it may not be whole.'

    $groups = [System.Collections.Generic.List[object]]::new()
    if ($groupsRead) {
        foreach ($g in @(Get-TPObjectField -Item $data -Key 'Groups' -Default @() | Where-Object { $null -ne $_ })) {
            $type = Get-TPGroupHygieneType -Group $g
            $rule = [string](Get-TPObjectField -Item $g -Key 'MembershipRule' -Default '')
            $typeList = $null
            if ($g -is [System.Collections.IDictionary]) { if ($g.Contains('GroupTypes')) { $typeList = $g['GroupTypes'] } }
            elseif ($null -ne $g.PSObject.Properties['GroupTypes']) { $typeList = $g.PSObject.Properties['GroupTypes'].Value }
            $dynamic = ($rule.Trim() -ne '') -or (@(@($typeList) | Where-Object { [string]$_ -ieq 'DynamicMembership' }).Count -gt 0)
            $labels = [System.Collections.Generic.List[string]]::new()
            if ($dynamic) { $labels.Add('Dynamic membership') }
            if ((Get-TPObjectField -Item $g -Key 'OnPremisesSyncEnabled' -Default $null) -eq $true) { $labels.Add('Synced from on-premises') }
            if ((Get-TPObjectField -Item $g -Key 'IsAssignableToRole' -Default $null) -eq $true) { $labels.Add('Role-assignable') }
            $membersRead = [string](Get-TPObjectField -Item $g -Key 'MembersRead' -Default 'NotRequested')
            $countRaw = Get-TPObjectField -Item $g -Key 'MemberCount' -Default $null
            $count = $null
            $n = 0
            if ($null -ne $countRaw -and [int]::TryParse([string]$countRaw, [ref]$n)) { $count = $n }
            $name = [string](Get-TPObjectField -Item $g -Key 'DisplayName' -Default '')
            $groups.Add([ordered]@{
                Id          = [string](Get-TPObjectField -Item $g -Key 'Id' -Default '')
                DisplayName = $name
                Key         = (ConvertTo-TPGroupNameKey -Name $name)
                TypeId      = $type
                Type        = $typeNames[$type]
                Dynamic     = $dynamic
                Synced      = ($labels -contains 'Synced from on-premises')
                RoleAssign  = ($labels -contains 'Role-assignable')
                Labels      = $labels.ToArray()
                MembersRead = $membersRead
                MemberCount = $count
                Hash        = [string](Get-TPObjectField -Item $g -Key 'MemberSetHash' -Default '')
            })
        }
    }
    $sortedGroups = @($groups | Sort-Object { $_.DisplayName }, { $_.Id })
    # A group as the view shows it: no member is named.
    $row = { param($r, [string] $Detail = '')
        [ordered]@{
            Id          = $r.Id
            DisplayName = $r.DisplayName
            Type        = $r.Type
            Labels      = @($r.Labels)
            MemberCount = $r.MemberCount
            MembersRead = $r.MembersRead
            Detail      = $Detail
        }
    }

    # ── Inventory ─────────────────────────────────────────────────────────────
    $byType = [ordered]@{}
    foreach ($k in $typeNames.Keys) { $byType[$typeNames[$k]] = @($groups | Where-Object { $_.TypeId -eq $k }).Count }
    $membersRequested = ((Get-TPObjectField -Item $data -Key 'MembersRequested' -Default $null) -eq $true)
    $memberStatus = Get-TPChangeImpactSection -Entry $entry -Section 'Members'
    $inventory = [ordered]@{
        Status           = $(if ($groupsRead) { $listStatus } else { 'NotRead' })
        GroupCount       = $groups.Count
        ByType           = $byType
        Dynamic          = @($groups | Where-Object { $_.Dynamic }).Count
        Synced           = @($groups | Where-Object { $_.Synced }).Count
        RoleAssignable   = @($groups | Where-Object { $_.RoleAssign }).Count
        MembersRequested = $membersRequested
        MembersComplete  = @($groups | Where-Object { $_.MembersRead -eq 'Complete' }).Count
        Note             = $(if (-not $groupsRead) { $listNotRead } elseif (-not $groupsWhole) { $truncNote } else { '' })
    }

    # ── Entra ID's group naming policy (Group.Unified) ────────────────────────
    $ds = Get-TPChangeImpactRaw -RawData $RawData -Key 'AAD-DirectorySettings'
    $gsStatus = Get-TPChangeImpactSection -Entry $ds -Section 'GroupSettings'
    $gu = Get-TPNestedProperty -Object $ds -Path 'Data.GroupUnified' -Default $null
    $policyNote = 'Entra ID''s group naming policy applies to Microsoft 365 groups only, when users create or rename them (some administrator roles are exempt), and Microsoft requires Microsoft Entra ID P1 licenses to use it. It is shown as read; this view does not judge it.'
    $setting = { param([string] $Key, [string] $NotSetText)
        $value = Get-TPObjectField -Item $gu -Key $Key -Default $null
        $returned = Get-TPObjectField -Item $gu -Key "${Key}Returned" -Default $null
        if ((Get-TPObjectField -Item $gu -Key 'Present' -Default $null) -eq $false) {
            return [ordered]@{ State = 'NotSet'; Value = ''; Text = "No Group.Unified directory setting exists, so Microsoft's template default applies: $NotSetText" }
        }
        if ($null -eq $returned) {
            return [ordered]@{ State = 'NotRead'; Value = ''; Text = 'Not read: this results file predates the read of this value.' }
        }
        if ($returned -ne $true -or $null -eq $value) {
            return [ordered]@{ State = 'NotRead'; Value = ''; Text = 'Not read: the Group.Unified setting did not return this value.' }
        }
        if ([string]::IsNullOrWhiteSpace([string]$value)) {
            return [ordered]@{ State = 'NotSet'; Value = ''; Text = "Set to empty: $NotSetText" }
        }
        return [ordered]@{ State = 'Set'; Value = [string]$value; Text = 'Set.' }
    }
    if ($gsStatus -ne 'Collected' -or $null -eq $gu) {
        $why = if ($gsStatus -eq 'NotRead') { 'The directory group settings were not read in this run.' } elseif ($gsStatus -ne 'Collected') { 'The directory group settings read did not complete in this run.' } else { 'The Group.Unified setting was not recorded in this results file.' }
        $notRead = [ordered]@{ State = 'NotRead'; Value = ''; Text = "Not read. $why" }
        $namingPolicy = [ordered]@{ Status = 'NotRead'; PrefixSuffix = $notRead; BlockedWords = [ordered]@{ State = 'NotRead'; Value = ''; Text = "Not read. $why"; Count = 0; Words = @() }; Note = $policyNote }
    } else {
        $prefix = & $setting 'PrefixSuffixNamingRequirement' 'no prefix or suffix is required.'
        $blocked = & $setting 'CustomBlockedWordsList' 'no custom blocked words.'
        $words = @(([string]$blocked.Value -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $blocked['Count'] = $words.Count
        $blocked['Words'] = @($words | Select-Object -First 50)
        $namingPolicy = [ordered]@{ Status = 'Read'; PrefixSuffix = $prefix; BlockedWords = $blocked; Note = $policyNote }
    }

    # ── Naming convention ─────────────────────────────────────────────────────
    $configured = ((Get-TPObjectField -Item $NamingConvention -Key 'Configured' -Default $null) -eq $true)
    $convError = [string](Get-TPObjectField -Item $NamingConvention -Key 'Error' -Default '')
    $convPatterns = Get-TPObjectField -Item $NamingConvention -Key 'Patterns' -Default $null
    $ignoreCase = ((Get-TPObjectField -Item $NamingConvention -Key 'IgnoreCase' -Default $null) -eq $true)
    $patternView = [ordered]@{}
    $naming = [ordered]@{
        Status = 'NotConfigured'; Source = [string](Get-TPObjectField -Item $NamingConvention -Key 'Source' -Default '')
        IgnoreCase = $ignoreCase; Patterns = $patternView; Count = 0; Shown = 0; Groups = @(); Judged = 0; Note = ''
    }
    if (-not $configured) {
        $naming.Note = (@('No naming convention configured; not assessed.', $convError) | Where-Object { $_ }) -join ' '
    } elseif (-not $groupsRead) {
        $naming.Status = 'NotRead'
        $naming.Note = $listNotRead
    } else {
        $opts = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
        if ($ignoreCase) { $opts = $opts -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
        $compiled = @{}
        foreach ($k in @('All') + @($typeNames.Keys | Where-Object { $_ -ne 'Unknown' })) {
            $list = @(Get-TPObjectField -Item $convPatterns -Key $k -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
            if ($list.Count -eq 0) { continue }
            $patternView[$k] = $list
            $compiled[$k] = @($list | ForEach-Object { [regex]::new($_, $opts, [TimeSpan]::FromMilliseconds(200)) })
        }
        $rows = [System.Collections.Generic.List[object]]::new()
        $outOfScope = 0
        $unknown = 0
        $judged = 0
        foreach ($r in $sortedGroups) {
            $applies = $null
            $basis = ''
            if ($r.TypeId -ne 'Unknown' -and $compiled.ContainsKey($r.TypeId)) { $applies = $compiled[$r.TypeId]; $basis = $r.TypeId }
            elseif ($compiled.ContainsKey('All')) { $applies = $compiled['All']; $basis = 'All' }
            if ($null -eq $applies) {
                if ($r.TypeId -eq 'Unknown') { $unknown++ } else { $outOfScope++ }
                continue
            }
            if (-not $r.DisplayName) { $unknown++; continue }
            $matched = $false
            $timedOut = $false
            foreach ($rx in $applies) {
                try { if ($rx.IsMatch($r.DisplayName)) { $matched = $true; break } }
                catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $timedOut = $true }
            }
            if (-not $matched -and $timedOut) { $unknown++; continue }
            $judged++
            if (-not $matched) {
                $label = if ($basis -eq 'All') { 'the All patterns' } else { "the $($typeNames[$basis]) patterns" }
                $rows.Add((& $row $r "Does not match $label."))
            }
        }
        $notes = [System.Collections.Generic.List[string]]::new()
        if (-not $groupsWhole) { $notes.Add($truncNote) }
        if ($unknown -gt 0) { $notes.Add("$unknown group(s) were not judged: their type or name was not read, or a pattern timed out on the name.") }
        if ($outOfScope -gt 0) { $notes.Add("$outOfScope group(s) are of a type the convention has no pattern for, and no All pattern is set; they are not judged.") }
        $notes.Add('A name matches when it matches any pattern for its type, or the All patterns when its type has none. A synced group is renamed in on-premises Active Directory; a Microsoft 365 group may also carry the prefix or suffix of Entra ID''s naming policy.')
        $naming.Status = if ($rows.Count -gt 0) { 'Named' } elseif ($groupsWhole -and $unknown -eq 0) { 'NoneFound' } else { 'NotEstablished' }
        $naming.Count = $rows.Count
        $naming.Groups = @($rows | Select-Object -First $ListCap)
        $naming.Shown = @($naming.Groups).Count
        $naming.Judged = $judged
        $naming.Note = $notes -join ' '
    }

    # ── Likely duplicates ─────────────────────────────────────────────────────
    $suggest = { param([string] $RuleId, [object[]] $Members)
        $s = [System.Collections.Generic.List[string]]::new()
        $s.Add('Review with the group owners whether these serve the same purpose. If they do, move the members and every license, app, policy and permission assignment to one group, then retire the other.')
        if ($RuleId -eq 'NearName') { $s.Add('If one name is a misspelling of the other, renaming it may be all that is needed.') }
        if ($RuleId -eq 'SameMembers' -and @($Members | ForEach-Object { $_.TypeId } | Sort-Object -Unique).Count -gt 1) { $s.Add('Groups of different types can hold the same people on purpose (for example a Microsoft 365 group for collaboration and a security group for access); the same members alone does not make them duplicates.') }
        if (@($Members | Where-Object { $_.Synced }).Count) { $s.Add('A group synced from on-premises Active Directory is renamed or merged there; a change made in Entra ID is overwritten by sync.') }
        if (@($Members | Where-Object { $_.Dynamic }).Count) { $s.Add('A dynamic group''s members come from its rule: compare the rules rather than moving members.') }
        if (@($Members | Where-Object { $_.RoleAssign }).Count) { $s.Add('A role-assignable group grants directory roles: check its role assignments before retiring it.') }
        $s.Add('TenantPosture renames, merges and deletes nothing.')
        $s -join ' '
    }
    $newCandidate = { param([string] $RuleId, [object[]] $Members, [string] $Detail)
        [ordered]@{
            Rule       = $RuleId
            Detail     = $Detail
            Groups     = @($Members | ForEach-Object { & $row $_ })
            Suggestion = (& $suggest $RuleId $Members)
        }
    }
    $named = @($sortedGroups | Where-Object { $_.Key })
    $noName = $sortedGroups.Count - $named.Count
    $ruleOut = [System.Collections.Generic.List[object]]::new()
    $finish = { param([string] $Id, [System.Collections.Generic.List[object]] $Found, [string] $Status, [string[]] $Notes)
        $def = @($catalog | Where-Object { $_.Id -eq $Id })[0]
        $shown = @($Found | Sort-Object { $_.Groups[0].DisplayName }, { $_.Groups[0].Id } | Select-Object -First $CandidateCap)
        [ordered]@{
            Id         = $Id
            Title      = $def.Title
            Why        = $def.Why
            Status     = $Status
            Count      = $Found.Count
            Shown      = $shown.Count
            Candidates = $shown
            Note       = (@($Notes | Where-Object { $_ }) -join ' ')
        }
    }

    # SameName
    $found = [System.Collections.Generic.List[object]]::new()
    if (-not $groupsRead) {
        $ruleOut.Add((& $finish 'SameName' $found 'NotRead' @($listNotRead)))
    } else {
        foreach ($set in @($named | Group-Object -Property { $_.Key } -CaseSensitive | Where-Object { $_.Count -gt 1 })) {
            $found.Add((& $newCandidate 'SameName' @($set.Group) "Names compared as ""$($set.Name)""."))
        }
        $notes = @($(if (-not $groupsWhole) { $truncNote }), $(if ($noName) { "$noName group(s) have no letter or digit in their name, or no name was read; they are not compared." }))
        $status = if ($found.Count) { 'Named' } elseif ($groupsWhole -and $noName -eq 0) { 'NoneFound' } else { 'NotEstablished' }
        $ruleOut.Add((& $finish 'SameName' $found $status $notes))
    }

    # NearName: candidates share a string reached by deleting at most two
    # characters from each name (every pair within two edits does), then the
    # distance is computed for those pairs only.
    $found = [System.Collections.Generic.List[object]]::new()
    $longNames = @($named | Where-Object { $_.Key.Length -ge 8 })
    # The index's upper bound, counted before anything is built: a name of L
    # letters and digits has at most 1 + L + L(L-1)/2 deletion variants.
    $variantBound = [long]0
    foreach ($candidate in $longNames) {
        $keyLength = [long]$candidate.Key.Length
        $variantBound += [long](1 + $keyLength + ($keyLength * ($keyLength - 1)) / 2)
    }
    $nearScope = 'Names of 8 or more letters and digits only, compared after removing case, spaces and punctuation. Names that differ only in their numbers ("Floor 1", "Floor 2") are a numbered series and are not listed.'
    if (-not $groupsRead) {
        $ruleOut.Add((& $finish 'NearName' $found 'NotRead' @($listNotRead)))
    } elseif ($longNames.Count -gt $MaxNearNameGroups) {
        $ruleOut.Add((& $finish 'NearName' $found 'NotEstablished' @("Not compared: $($longNames.Count) group names exceed the $MaxNearNameGroups this view compares by edit distance.", $nearScope)))
    } elseif ($variantBound -gt $MaxNearNameVariants) {
        $longest = [int](($longNames | ForEach-Object { $_.Key.Length } | Measure-Object -Maximum).Maximum)
        $ruleOut.Add((& $finish 'NearName' $found 'NotEstablished' @("Not compared: these $($longNames.Count) group names (the longest $longest letters and digits) would need up to $variantBound comparison keys, more than the $MaxNearNameVariants this view builds.", $nearScope)))
    } else {
        $index = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[int]]]::new([System.StringComparer]::Ordinal)
        for ($x = 0; $x -lt $longNames.Count; $x++) {
            $k = $longNames[$x].Key
            $variants = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $null = $variants.Add($k)
            for ($i = 0; $i -lt $k.Length; $i++) {
                $d1 = $k.Remove($i, 1)
                $null = $variants.Add($d1)
                for ($j = $i; $j -lt $d1.Length; $j++) { $null = $variants.Add($d1.Remove($j, 1)) }
            }
            foreach ($v in $variants) {
                $bucket = $null
                if (-not $index.TryGetValue($v, [ref]$bucket)) { $bucket = [System.Collections.Generic.List[int]]::new(); $index[$v] = $bucket }
                $bucket.Add($x)
            }
        }
        $pairs = [System.Collections.Generic.HashSet[long]]::new()
        foreach ($bucket in $index.Values) {
            if ($bucket.Count -lt 2) { continue }
            for ($a = 0; $a -lt $bucket.Count - 1; $a++) {
                for ($b = $a + 1; $b -lt $bucket.Count; $b++) { $null = $pairs.Add([long]$bucket[$a] * 1000000 + $bucket[$b]) }
            }
        }
        foreach ($p in $pairs) {
            $ga = $longNames[[int][math]::Floor($p / 1000000)]
            $gb = $longNames[[int]($p % 1000000)]
            if ($ga.Key -ceq $gb.Key) { continue }
            if (($ga.Key -creplace '\d+', '#') -ceq ($gb.Key -creplace '\d+', '#')) { continue }
            $dist = Get-TPGroupNameDistance -A $ga.Key -B $gb.Key -Max 2
            if ($dist -gt 2) { continue }
            $pair = @($ga, $gb | Sort-Object { $_.DisplayName }, { $_.Id })
            $found.Add((& $newCandidate 'NearName' $pair "$dist edit(s) apart, compared as ""$($pair[0].Key)"" and ""$($pair[1].Key)""."))
        }
        $notes = @($(if (-not $groupsWhole) { $truncNote }), $(if ($noName) { "$noName group(s) have no letter or digit in their name, or no name was read; they are not compared." }), $nearScope)
        $status = if ($found.Count) { 'Named' } elseif ($groupsWhole -and $noName -eq 0) { 'NoneFound' } else { 'NotEstablished' }
        $ruleOut.Add((& $finish 'NearName' $found $status $notes))
    }

    # SameMembers: only complete reads are compared; an unread or partly read
    # membership is unknown and never matched.
    $found = [System.Collections.Generic.List[object]]::new()
    $sameScope = 'Direct members of any kind (users, groups, devices, service principals) are compared through a fingerprint of their object ids; groups with no members are not compared.'
    if (-not $groupsRead) {
        $ruleOut.Add((& $finish 'SameMembers' $found 'NotRead' @($listNotRead)))
    } elseif (-not $membersRequested) {
        $ruleOut.Add((& $finish 'SameMembers' $found 'NotRead' @('Group membership was not read in this run (it is read with -GroupHygiene or -AllFiles).')))
    } elseif ([string](Get-TPObjectField -Item $data -Key 'MembersEndpoint' -Default '') -cne (Get-TPGroupMembersEndpoint)) {
        # A results file from before the beta read: Graph v1.0 /members does
        # not return service principals (a documented known issue), so none of
        # its member sets is known to be complete and none is compared.
        $ruleOut.Add((& $finish 'SameMembers' $found 'NotEstablished' @('Not compared: this run read group membership from Microsoft Graph v1.0, which does not list service principals as group members (a documented known issue), so no member set is known to be complete. Re-run the assessment to compare members.', $sameScope)))
    } else {
        $complete = @($sortedGroups | Where-Object { $_.MembersRead -eq 'Complete' -and $_.Hash -and $null -ne $_.MemberCount -and $_.MemberCount -gt 0 })
        $unreadCount = @($sortedGroups | Where-Object { $_.MembersRead -ne 'Complete' }).Count
        foreach ($set in @($complete | Group-Object -Property { $_.Hash } | Where-Object { $_.Count -gt 1 })) {
            $members = @($set.Group)
            $found.Add((& $newCandidate 'SameMembers' $members "The same $($members[0].MemberCount) member(s)."))
        }
        $notes = @(
            $(if (-not $groupsWhole) { $truncNote }),
            $(if ($unreadCount) { "$unreadCount group(s) whose membership was not read completely (the read was capped, failed or not reached) are never matched: their members are not known." }),
            $sameScope)
        $status = if ($found.Count) { 'Named' } elseif ($groupsWhole -and $unreadCount -eq 0) { 'NoneFound' } else { 'NotEstablished' }
        $ruleOut.Add((& $finish 'SameMembers' $found $status $notes))
    }

    $counts = [ordered]@{}
    foreach ($k in $statusNames.Keys) { $counts[$k] = @(@($ruleOut | ForEach-Object { $_.Status }) + @($naming.Status) | Where-Object { $_ -eq $k }).Count }
    return [ordered]@{
        Available        = $true
        Note             = ''
        ListCap          = $ListCap
        CandidateCap     = $CandidateCap
        StatusNames      = $statusNames
        Inventory        = $inventory
        NamingPolicy     = $namingPolicy
        NamingConvention = $naming
        Duplicates       = @($ruleOut.ToArray())
        Counts           = $counts
        Statement        = 'This view lists Entra ID groups whose names do not match the naming convention configured for this client, and groups that are likely duplicates for review, from the data this run read. It changes no finding and no score, and it renames, merges and deletes nothing. "None found" covers only what was read; a section that is not established or not read is not a list of every group affected. Confirm each group with its owner before renaming or merging it.'
    }
}
