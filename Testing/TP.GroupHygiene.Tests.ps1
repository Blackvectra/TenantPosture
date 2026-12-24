#Requires -Version 7.6
#
# TP.GroupHygiene.Tests.ps1
#
# Guards the group hygiene view (Collectors/AAD/Invoke-TPCollectAADGroups.ps1,
# the Group.Unified naming values in Invoke-TPCollectAADDirectorySettings.ps1,
# Lib/Get-TPGroupHygiene.ps1, Publishers/Publish-TPGroupHygiene.ps1,
# Config/group-naming/ and Config/schema/group-naming.schema.json):
#   - the real collectors run against raw Graph response shapes (a stand-in
#     for Invoke-TPGraphRequest serving pages with @odata.nextLink): the group
#     list and each membership are read to the last page; a page cap is
#     Truncated; a failed or unread membership is never compared; membership
#     is read from beta (v1.0 omits service principals) and a v1.0 read in an
#     older results file is never compared; a read that fails part-way is
#     charged to the run's page budget
#   - NearName is bounded by the size of its deletion-variant index
#   - the naming convention comes from a validated file; none configured is
#     "not assessed" and judges nothing
#   - each duplicate rule (same name once normalized, one or two edits apart
#     including a typo, identical complete member sets) names its candidates
#     and says which rule matched; a numbered series is not a typo
#   - an unread Group.Unified naming value is "not read", never "no policy"
#   - it is a view: computing it changes no finding and no score
#   - group names are escaped in HTML and Markdown; nothing says compliant
#   - the entry point writes the files with -GroupHygiene from a saved results
#     file, and an older results file without the read still renders
# Data keys consumed: synthetic Graph responses only (contoso placeholders).
# Graph scopes / cmdlets: none (Invoke-TPGraphRequest is replaced in the module).

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:Mod = Get-Module 'TenantPosture'
    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-gh-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $null = New-Item -ItemType Directory -Path $script:Tmp -Force

    $script:Gid = { param([int] $n) 'aaaa{0:d4}-0000-4000-8000-{0:d12}' -f $n }
    $script:Uid = { param([int] $n) 'bbbb{0:d4}-0000-4000-8000-{0:d12}' -f $n }
    # A group as Graph returns it for the collector's $select: camelCase keys,
    # groupTypes an array (often empty), membershipRule and
    # onPremisesSyncEnabled null when not set.
    $script:G = { param([int] $n, [string] $name, [string[]] $types, $sec, $mail, $rule = $null, $synced = $null, $roleAssign = $false)
        @{ id = (& $script:Gid $n); displayName = $name; mailNickname = ($name -replace '[^A-Za-z0-9]', ''); groupTypes = $types
           securityEnabled = $sec; mailEnabled = $mail; createdDateTime = '2025-01-01T00:00:00Z'; membershipRule = $rule
           onPremisesSyncEnabled = $synced; isAssignableToRole = $roleAssign }
    }
    $script:M = { param([int[]] $ids) @($ids | ForEach-Object { @{ '@odata.type' = '#microsoft.graph.user'; id = (& $script:Uid $_) } }) }

    # The tenant: two pages of groups; g3's members span two pages.
    $script:NewFixture = {
        $groups = @(
            (& $script:G 1 'SG-FIN-Payroll' @() $true $false),
            (& $script:G 2 'SG-FIN-PayrollApprovers' @() $true $false),
            (& $script:G 3 'Sales Members' @('Unified') $false $true),
            (& $script:G 4 'Sales Memebers' @('Unified') $false $true),
            (& $script:G 5 'HR Managers' @() $true $false),
            (& $script:G 6 'hr-managers' @() $false $true),
            (& $script:G 7 'Floor 1 Printers' @() $true $false),
            (& $script:G 8 'Floor 2 Printers' @() $true $false),
            (& $script:G 9 'SG-IT-Admins' @('DynamicMembership') $true $false 'user.department -eq "IT"'),
            (& $script:G 10 'SG-IT-AdminsSync' @() $true $false $null $true $true))
        @{
            GroupPages = @(@($groups[0..4]), @($groups[5..9]))
            Members    = @{
                (& $script:Gid 1)  = @(, (& $script:M 1, 2, 3))
                (& $script:Gid 2)  = @(, (& $script:M 3, 2, 1))
                (& $script:Gid 3)  = @((& $script:M 4, 5), (& $script:M 6))
                (& $script:Gid 4)  = @(, (& $script:M 7))
                (& $script:Gid 5)  = @(, @())
                (& $script:Gid 6)  = @(, @())
                (& $script:Gid 7)  = @(, (& $script:M 8))
                (& $script:Gid 8)  = @(, (& $script:M 9))
                (& $script:Gid 9)  = @(, (& $script:M 10, 11))
                (& $script:Gid 10) = @(, (& $script:M 10, 11))
            }
            Fail          = @{}
            GroupSettings = @(@{ id = 's1'; displayName = 'Group.Unified'; templateId = '62375ab9-6b52-47ed-826b-58e47e0e304b'
                values = @(@{ name = 'EnableGroupCreation'; value = 'true' }, @{ name = 'PrefixSuffixNamingRequirement'; value = 'GRP_[Department]_[GroupName]' }, @{ name = 'CustomBlockedWordsList'; value = 'CEO, Payroll,HR' }) })
            GroupSettingsFail = $false
        }
    }

    # Runs the real collectors against the fixture and returns the raw data a
    # run would hold (and a results file would replay).
    $script:Collect = { param([hashtable] $Fixture, [hashtable] $Params = @{ ReadMembers = $true })
        & $script:Mod {
            param($fx)
            $script:TPFakeGraph = $fx
            $script:TPFakeCalls = [System.Collections.Generic.List[string]]::new()
            function script:Invoke-TPGraphRequest {
                param([string] $Uri, [string] $Method = 'GET', $Headers, $OutputType)
                $script:TPFakeCalls.Add("$Method $Uri")
                $fx = $script:TPFakeGraph
                $page = 0
                if ($Uri -match '[?&]\$skiptoken=(\d+)') { $page = [int]$Matches[1] }
                if ($Uri -match '/groupSettings') {
                    if ($fx.GroupSettingsFail) { throw 'Forbidden' }
                    return @{ value = @($fx.GroupSettings) }
                }
                if ($Uri -match '/groups/([0-9a-f-]{36})/members') {
                    $id = $Matches[1]
                    if ($fx.Fail.ContainsKey($id)) { throw 'Request throttled' }
                    if ($fx.ContainsKey('FailAtPage') -and $fx.FailAtPage.ContainsKey($id) -and $page -ge $fx.FailAtPage[$id]) { throw 'Request throttled' }
                    $pages = @($fx.Members[$id])
                    $resp = @{ value = @($pages[$page]) }
                    if ($page + 1 -lt $pages.Count) { $resp['@odata.nextLink'] = "https://graph.microsoft.com/v1.0/groups/$id/members?`$select=id&`$skiptoken=$($page + 1)" }
                    return $resp
                }
                # The directory-settings collector's LAPS and BitLocker reads
                # answer empty, as Graph does for a tenant with none.
                if ($Uri -match '/v1\.0/(directory/deviceLocalCredentials|informationProtection/bitlocker/recoveryKeys)') { return @{ value = @() } }
                if ($Uri -match '/v1\.0/groups\?') {
                    $resp = @{ value = @($fx.GroupPages[$page]) }
                    if ($page + 1 -lt @($fx.GroupPages).Count) { $resp['@odata.nextLink'] = "https://graph.microsoft.com/v1.0/groups?`$skiptoken=$($page + 1)" }
                    return $resp
                }
                return @{}
            }
        } $Fixture
        try {
            Clear-TPState
            $null = Invoke-TPCollectAADGroups @Params
            $null = & $script:Mod { Invoke-TPCollectAADDirectorySettings 3>$null }
            $raw = @{}
            foreach ($k in @('AAD-Groups', 'AAD-DirectorySettings')) { $raw[$k] = Get-TPRawData -Key $k }
            $script:Calls = @(& $script:Mod { $script:TPFakeCalls.ToArray() })
            $script:Exceptions = @(Get-TPExceptions)
            return $raw
        } finally {
            & $script:Mod { Remove-Item -Path 'function:script:Invoke-TPGraphRequest' -ErrorAction SilentlyContinue; $script:TPFakeGraph = $null }
            Clear-TPState
        }
    }
    $script:Convention = { param([hashtable] $Body)
        $path = Join-Path $script:Tmp ('conv-' + [Guid]::NewGuid().ToString('N').Substring(0, 6) + '.json')
        $Body | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path -Encoding utf8
        Get-TPGroupNamingConvention -Path $path
    }
    $script:Rule = { param($v, [string] $id) @($v.Duplicates | Where-Object { $_.Id -eq $id })[0] }
    $script:Names = { param($c) @($c.Groups | ForEach-Object { $_.DisplayName }) }
}

AfterAll {
    if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Group hygiene: collection from raw Graph shapes' {
    BeforeAll { $script:Raw = & $script:Collect (& $script:NewFixture) }

    It 'reads the group list to the last page, selecting only the fields it needs, with GET only' {
        $d = $script:Raw['AAD-Groups'].Data
        $d.SectionStatus.Groups | Should -Be 'Collected'
        $d.GroupCount | Should -Be 10
        $first = @($script:Calls | Where-Object { $_ -match '/v1\.0/groups\?\$select=' })[0]
        $first | Should -Match '\$select=id,displayName,mailNickname,groupTypes,securityEnabled,mailEnabled,createdDateTime,membershipRule,onPremisesSyncEnabled,isAssignableToRole&\$top=999'
        @($script:Calls | Where-Object { $_ -notmatch '^GET ' }) | Should -BeNullOrEmpty
    }
    It 'reads each membership to the last page and keeps a count and fingerprint, never a member id' {
        $d = $script:Raw['AAD-Groups'].Data
        $g3 = @($d.Groups | Where-Object { $_.DisplayName -eq 'Sales Members' })[0]
        $g3.MembersRead | Should -Be 'Complete'
        $g3.MemberCount | Should -Be 3
        $d.SectionStatus.Members | Should -Be 'Collected'
        ($script:Raw | ConvertTo-Json -Depth 12) | Should -Not -Match 'bbbb0001'
        $g1 = @($d.Groups | Where-Object { $_.DisplayName -eq 'SG-FIN-Payroll' })[0]
        $g2 = @($d.Groups | Where-Object { $_.DisplayName -eq 'SG-FIN-PayrollApprovers' })[0]
        $g1.MemberSetHash | Should -Match '\A[0-9a-f]{64}\z'
        $g1.MemberSetHash | Should -Be $g2.MemberSetHash -Because 'the same members in another order are the same set'
    }
    It 'keeps an empty groupTypes as an empty list (type read), and an omitted one as not read' {
        $d = $script:Raw['AAD-Groups'].Data
        $g1 = @($d.Groups | Where-Object { $_.DisplayName -eq 'SG-FIN-Payroll' })[0]
        $null -ne $g1.GroupTypes | Should -BeTrue
        @($g1.GroupTypes).Count | Should -Be 0
        & $script:Mod { param($g) Get-TPGroupHygieneType -Group $g } $g1 | Should -Be 'Security'
        $fx = & $script:NewFixture
        $fx.GroupPages = @(, @(@{ id = (& $script:Gid 1); displayName = 'No type fields' }))
        $raw = & $script:Collect $fx
        $g = $raw['AAD-Groups'].Data.Groups[0]
        $g.GroupTypes | Should -BeNullOrEmpty
        $g.SecurityEnabled | Should -BeNullOrEmpty
        & $script:Mod { param($g) Get-TPGroupHygieneType -Group $g } $g | Should -Be 'Unknown'
    }
    It 'a group list stopped at its page cap is Truncated and recorded' {
        $raw = & $script:Collect (& $script:NewFixture) @{ ReadMembers = $true; MaxGroupPages = 1 }
        $raw['AAD-Groups'].Data.SectionStatus.Groups | Should -Be 'Truncated'
        $raw['AAD-Groups'].Data.GroupCount | Should -Be 5
        @($script:Exceptions | Where-Object { $_.Source -eq 'AAD-Groups' }).Count | Should -Be 1
    }
    It 'per-group and whole-run membership caps leave groups Truncated or NotRead, and a failed read Failed' {
        $fx = & $script:NewFixture
        $fx.Fail[(& $script:Gid 7)] = $true
        $raw = & $script:Collect $fx @{ ReadMembers = $true; MaxMemberPagesPerGroup = 1; MaxMemberGroups = 8 }
        $d = $raw['AAD-Groups'].Data
        $by = @{}; foreach ($g in $d.Groups) { $by[$g.DisplayName] = $g }
        $by['Sales Members'].MembersRead | Should -Be 'Truncated'
        $by['Sales Members'].MemberCount | Should -Be 2
        $by['Sales Members'].MemberSetHash | Should -Be ''
        $by['Floor 1 Printers'].MembersRead | Should -Be 'Failed'
        $by['SG-IT-Admins'].MembersRead | Should -Be 'NotRead'
        $by['SG-IT-AdminsSync'].MembersRead | Should -Be 'NotRead'
        $d.SectionStatus.Members | Should -Be 'Failed'
        @($script:Exceptions | Where-Object { $_.Source -eq 'AAD-Groups-Members' }).Count | Should -BeGreaterThan 0
    }
    It 'reads membership from the beta endpoint, which lists service principals (v1.0 does not), and records it' {
        # Microsoft Graph known issue: GET /v1.0/groups/{id}/members does not
        # return service principals; the beta endpoint is the documented
        # workaround. A v1.0 set could look complete while missing members.
        $memberCalls = @($script:Calls | Where-Object { $_ -match '/members' })
        $memberCalls.Count | Should -BeGreaterThan 0
        foreach ($c in $memberCalls | Select-Object -First 1) { $c | Should -Match '^GET https://graph\.microsoft\.com/beta/groups/[0-9a-f-]{36}/members\?\$select=id&\$top=999' }
        @($memberCalls | Where-Object { $_ -match '/v1\.0/groups/[0-9a-f-]{36}/members\?\$select=id&\$top=999' }).Count | Should -Be 0
        $script:Raw['AAD-Groups'].Data.MembersEndpoint | Should -Be 'beta'
        $sp = & $script:NewFixture
        $sp.Members[(& $script:Gid 1)] = @(, @(@{ '@odata.type' = '#microsoft.graph.servicePrincipal'; id = (& $script:Uid 90) }))
        $raw = & $script:Collect $sp
        @($raw['AAD-Groups'].Data.Groups | Where-Object { $_.DisplayName -eq 'SG-FIN-Payroll' })[0].MemberCount | Should -Be 1
    }
    It 'charges the run''s page budget for every request a membership read sent, including one that failed part-way' {
        # g3's members span two pages; the second request fails. Budget 4:
        # g1 (1) + g2 (1) + g3 (2 sent) spends it, so g4 onward is not reached.
        $fx = & $script:NewFixture
        $fx.FailAtPage = @{ (& $script:Gid 3) = 1 }
        $raw = & $script:Collect $fx @{ ReadMembers = $true; MaxTotalMemberPages = 4 }
        $d = $raw['AAD-Groups'].Data
        $by = @{}; foreach ($g in $d.Groups) { $by[$g.DisplayName] = $g }
        $by['Sales Members'].MembersRead | Should -Be 'Failed'
        $by['Sales Memebers'].MembersRead | Should -Be 'NotRead' -Because 'the failed read''s two requests were charged'
        @($script:Calls | Where-Object { $_ -match '/members' }).Count | Should -Be 4
        $d.MembersNotReachedByBudget | Should -Be 7
    }
    It 'without -ReadMembers no membership is requested' {
        $raw = & $script:Collect (& $script:NewFixture) @{}
        @($script:Calls | Where-Object { $_ -match '/members' }).Count | Should -Be 0
        $raw['AAD-Groups'].Data.MembersRequested | Should -BeFalse
        @($raw['AAD-Groups'].Data.Groups | ForEach-Object { $_.MembersRead } | Sort-Object -Unique) | Should -Be @('NotRequested')
    }
    It 'captures the Group.Unified naming values as returned' {
        $gu = $script:Raw['AAD-DirectorySettings'].Data.GroupUnified
        $gu.PrefixSuffixNamingRequirementReturned | Should -BeTrue
        $gu.PrefixSuffixNamingRequirement | Should -Be 'GRP_[Department]_[GroupName]'
        $gu.CustomBlockedWordsList | Should -Be 'CEO, Payroll,HR'
    }
}

Describe 'Group hygiene: the naming convention' {
    BeforeAll { $script:Raw = & $script:Collect (& $script:NewFixture) }

    It 'names the groups that break a configured pattern, per type, with the rule that applied' {
        $conv = & $script:Convention @{ Patterns = @{ Security = @('^SG-[A-Z]+-'); Microsoft365 = @('^M365-'); All = @('^GRP-') } }
        $conv.Configured | Should -BeTrue
        $v = Get-TPGroupHygiene -RawData $script:Raw -NamingConvention $conv
        $v.NamingConvention.Status | Should -Be 'Named'
        $named = @($v.NamingConvention.Groups | ForEach-Object { $_.DisplayName })
        $named | Should -Contain 'Sales Members'
        $named | Should -Contain 'HR Managers'
        $named | Should -Contain 'hr-managers'
        $named | Should -Not -Contain 'SG-FIN-Payroll'
        (@($v.NamingConvention.Groups | Where-Object DisplayName -eq 'hr-managers')[0]).Detail | Should -Match 'All patterns'
        (@($v.NamingConvention.Groups | Where-Object DisplayName -eq 'Sales Members')[0]).Detail | Should -Match 'Microsoft 365 patterns'
        (@($v.NamingConvention.Groups | Where-Object DisplayName -eq 'Sales Members')[0]).Id | Should -Be (& $script:Gid 3)
    }
    It 'with no convention configured the section is not assessed and judges nothing' {
        foreach ($conv in @($null, (Get-TPGroupNamingConvention -TenantDomain 'unconfigured.example.org'))) {
            $v = Get-TPGroupHygiene -RawData $script:Raw -NamingConvention $conv
            $v.NamingConvention.Status | Should -Be 'NotConfigured'
            $v.NamingConvention.Note | Should -Match 'No naming convention configured; not assessed'
            @($v.NamingConvention.Groups).Count | Should -Be 0
            $v.NamingConvention.Count | Should -Be 0
        }
    }
    It 'a file that fails the schema or holds a bad pattern is not used, and says why' {
        $bad = & $script:Convention @{ Patterns = @{ Security = @('^SG-(') } }
        $bad.Configured | Should -BeFalse
        $bad.Error | Should -Match 'not a valid regular expression'
        $extra = & $script:Convention @{ Patterns = @{ Teams = @('^T-') } }
        $extra.Configured | Should -BeFalse
        $extra.Error | Should -Match 'schema'
        $v = Get-TPGroupHygiene -RawData $script:Raw -NamingConvention $bad
        $v.NamingConvention.Status | Should -Be 'NotConfigured'
        $v.NamingConvention.Note | Should -Match 'could not be used'
    }
    It 'the tracked example passes the schema, and a tenant named example never loads it' {
        (Get-TPGroupNamingConvention -Path (Join-Path $script:RepoRoot 'Config/group-naming/example.json')).Configured | Should -BeTrue
        (Get-TPGroupNamingConvention -TenantDomain 'example').Configured | Should -BeFalse
    }
    It 'a truncated group list that breaks nothing is not established, never none found' {
        $raw = & $script:Collect (& $script:NewFixture) @{ ReadMembers = $true; MaxGroupPages = 1 }
        $conv = & $script:Convention @{ Patterns = @{ All = @('.') } }
        (Get-TPGroupHygiene -RawData $raw -NamingConvention $conv).NamingConvention.Status | Should -Be 'NotEstablished'
        (Get-TPGroupHygiene -RawData $script:Raw -NamingConvention $conv).NamingConvention.Status | Should -Be 'NoneFound'
    }
}

Describe 'Group hygiene: likely duplicates' {
    BeforeAll {
        $script:Raw = & $script:Collect (& $script:NewFixture)
        $script:V = Get-TPGroupHygiene -RawData $script:Raw
    }

    It 'the distance counts a substitution, an insertion and an adjacent swap as one edit each' {
        & $script:Mod { Get-TPGroupNameDistance -A 'salesmembers' -B 'salesmemebers' } | Should -Be 1
        & $script:Mod { Get-TPGroupNameDistance -A 'financeteam' -B 'fianceteam' } | Should -Be 1
        & $script:Mod { Get-TPGroupNameDistance -A 'financeteam' -B 'fnianceteam' } | Should -Be 1
        & $script:Mod { Get-TPGroupNameDistance -A 'financeteam' -B 'marketingteam' } | Should -Be 3
    }
    It 'SameName: names equal once case, spaces and punctuation are removed' {
        $r = & $script:Rule $script:V 'SameName'
        $r.Status | Should -Be 'Named'
        @($r.Candidates).Count | Should -Be 1
        @(& $script:Names $r.Candidates[0] | Sort-Object -CaseSensitive) | Should -Be @(@('HR Managers', 'hr-managers') | Sort-Object -CaseSensitive)
        $r.Candidates[0].Rule | Should -Be 'SameName'
        $r.Candidates[0].Detail | Should -Match 'hrmanagers'
    }
    It 'NearName: catches the typo, and not a numbered series or a pair already the same' {
        $r = & $script:Rule $script:V 'NearName'
        $r.Status | Should -Be 'Named'
        $pairs = @($r.Candidates | ForEach-Object { (& $script:Names $_) -join ' / ' })
        $pairs | Should -Contain 'Sales Members / Sales Memebers'
        $pairs | Should -Not -Contain 'Floor 1 Printers / Floor 2 Printers'
        @($r.Candidates | Where-Object { (& $script:Names $_) -contains 'HR Managers' }).Count | Should -Be 0
        (@($r.Candidates | Where-Object { (& $script:Names $_) -contains 'Sales Members' })[0]).Detail | Should -Match '1 edit'
        (@($r.Candidates | Where-Object { (& $script:Names $_) -contains 'Sales Members' })[0]).Suggestion | Should -Match 'misspelling'
    }
    It 'SameMembers: identical complete member sets, labeled dynamic, synced and role-assignable' {
        $r = & $script:Rule $script:V 'SameMembers'
        $r.Status | Should -Be 'Named'
        $sets = @($r.Candidates | ForEach-Object { (& $script:Names $_) -join ' / ' })
        $sets | Should -Contain 'SG-FIN-Payroll / SG-FIN-PayrollApprovers'
        $sets | Should -Contain 'SG-IT-Admins / SG-IT-AdminsSync'
        $sets | Should -Not -Contain 'HR Managers / hr-managers' -Because 'two empty groups are not duplicates'
        $it = @($r.Candidates | Where-Object { (& $script:Names $_) -contains 'SG-IT-Admins' })[0]
        @($it.Groups[0].Labels) | Should -Contain 'Dynamic membership'
        @($it.Groups[1].Labels) | Should -Contain 'Synced from on-premises'
        @($it.Groups[1].Labels) | Should -Contain 'Role-assignable'
        $it.Suggestion | Should -Match 'on-premises Active Directory'
        $it.Suggestion | Should -Match 'compare the rules'
        $it.Suggestion | Should -Match 'renames, merges and deletes nothing'
    }
    It 'unread membership is never matched: a capped, failed or unread group is not compared' {
        $fx = & $script:NewFixture
        $fx.Members[(& $script:Gid 2)] = @((& $script:M 3), (& $script:M 2, 1))
        $fx.Fail[(& $script:Gid 10)] = $true
        $raw = & $script:Collect $fx @{ ReadMembers = $true; MaxMemberPagesPerGroup = 1 }
        $r = & $script:Rule (Get-TPGroupHygiene -RawData $raw) 'SameMembers'
        @($r.Candidates | Where-Object { (& $script:Names $_) -contains 'SG-FIN-Payroll' }).Count | Should -Be 0
        @($r.Candidates | Where-Object { (& $script:Names $_) -contains 'SG-IT-Admins' }).Count | Should -Be 0
        $r.Status | Should -Be 'NotEstablished'
        $r.Note | Should -Match 'never matched'
    }
    It 'a results file whose membership was read from v1.0 (before the beta read) compares no member set' {
        # Replayed as -FromResults restores it: JSON, without MembersEndpoint.
        $old = $script:Raw | ConvertTo-Json -Depth 12 | ConvertFrom-Json -AsHashtable
        $old['AAD-Groups']['Data'].Remove('MembersEndpoint')
        $r = & $script:Rule (Get-TPGroupHygiene -RawData $old) 'SameMembers'
        $r.Status | Should -Be 'NotEstablished'
        @($r.Candidates).Count | Should -Be 0
        $r.Note | Should -Match 'service principals'
        (& $script:Rule (Get-TPGroupHygiene -RawData $script:Raw) 'SameMembers').Status | Should -Be 'Named' -Because 'a beta read is compared'
    }
    It 'NearName: bounds the deletion-variant index by its size and says not established when the bound is hit' {
        # The index grows with name length squared (1 + L + L(L-1)/2 variants
        # per name); the bound is checked before anything is built.
        $rng = [System.Random]::new(7)
        $letters = 'abcdefghijklmnopqrstuvwxyz'
        $long = @(foreach ($n in 1..300) { (-join (1..150 | ForEach-Object { $letters[$rng.Next(26)] })) })
        $groups = @(for ($i = 0; $i -lt $long.Count; $i++) {
            [ordered]@{ Id = (& $script:Gid ($i + 1)); DisplayName = $long[$i]; GroupTypes = @(); SecurityEnabled = $true; MailEnabled = $false; MembersRead = 'NotRequested' } })
        $raw = @{ 'AAD-Groups' = @{ Success = $true; Data = @{ Groups = $groups; GroupCount = $groups.Count; MembersRequested = $false; SectionStatus = @{ Groups = 'Collected'; Members = 'NotRun' } } } }
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $r = & $script:Rule (Get-TPGroupHygiene -RawData $raw) 'NearName'
        $watch.Stop()
        $r.Status | Should -Be 'NotEstablished' -Because '300 names of 150 letters need about 3.4 million variants, over the default bound'
        $r.Note | Should -Match 'comparison keys, more than the 3000000'
        @($r.Candidates).Count | Should -Be 0
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 20
        # A small explicit bound refuses the normal fixture too, and a large one compares it.
        (& $script:Rule (Get-TPGroupHygiene -RawData $script:Raw -MaxNearNameVariants 10) 'NearName').Status | Should -Be 'NotEstablished'
        (& $script:Rule (Get-TPGroupHygiene -RawData $script:Raw -MaxNearNameVariants 100000) 'NearName').Status | Should -Be 'Named'
    }
    It 'membership not read in the run is NotRead for SameMembers, with the reason' {
        $raw = & $script:Collect (& $script:NewFixture) @{}
        $r = & $script:Rule (Get-TPGroupHygiene -RawData $raw) 'SameMembers'
        $r.Status | Should -Be 'NotRead'
        $r.Note | Should -Match '-GroupHygiene'
        @($r.Candidates).Count | Should -Be 0
    }
    It 'nothing read: every section is NotRead (or not configured) and names nothing' {
        $v = Get-TPGroupHygiene -RawData @{}
        foreach ($r in $v.Duplicates) { $r.Status | Should -Be 'NotRead' -Because $r.Id; @($r.Candidates).Count | Should -Be 0 }
        $v.Inventory.Status | Should -Be 'NotRead'
        $v.NamingPolicy.Status | Should -Be 'NotRead'
    }
}

Describe 'Group hygiene: Entra ID naming policy as read' {
    It 'shows the values that were returned' {
        $v = Get-TPGroupHygiene -RawData (& $script:Collect (& $script:NewFixture) @{})
        $v.NamingPolicy.PrefixSuffix.State | Should -Be 'Set'
        $v.NamingPolicy.PrefixSuffix.Value | Should -Be 'GRP_[Department]_[GroupName]'
        $v.NamingPolicy.BlockedWords.Count | Should -Be 3
    }
    It 'a Group.Unified setting that does not carry a value is not read, never "no policy"' {
        $fx = & $script:NewFixture
        $fx.GroupSettings[0].values = @(@{ name = 'EnableGroupCreation'; value = 'true' })
        $v = Get-TPGroupHygiene -RawData (& $script:Collect $fx @{})
        $v.NamingPolicy.PrefixSuffix.State | Should -Be 'NotRead'
        $v.NamingPolicy.BlockedWords.State | Should -Be 'NotRead'
        $v.NamingPolicy.PrefixSuffix.Text | Should -Match 'did not return'
    }
    It 'an older results file without the naming values is not read, and a failed read is not read' {
        $raw = & $script:Collect (& $script:NewFixture) @{}
        foreach ($k in 'PrefixSuffixNamingRequirement', 'PrefixSuffixNamingRequirementReturned', 'CustomBlockedWordsList', 'CustomBlockedWordsListReturned') { $raw['AAD-DirectorySettings'].Data.GroupUnified.Remove($k) }
        $v = Get-TPGroupHygiene -RawData $raw
        $v.NamingPolicy.PrefixSuffix.State | Should -Be 'NotRead'
        $v.NamingPolicy.PrefixSuffix.Text | Should -Match 'predates'
        $fx = & $script:NewFixture
        $fx.GroupSettingsFail = $true
        $v = Get-TPGroupHygiene -RawData (& $script:Collect $fx @{})
        $v.NamingPolicy.Status | Should -Be 'NotRead'
        $v.NamingPolicy.PrefixSuffix.State | Should -Be 'NotRead'
    }
    It 'no Group.Unified setting at all is the documented template default, stated as such' {
        $fx = & $script:NewFixture
        $fx.GroupSettings = @()
        $v = Get-TPGroupHygiene -RawData (& $script:Collect $fx @{})
        $v.NamingPolicy.PrefixSuffix.State | Should -Be 'NotSet'
        $v.NamingPolicy.PrefixSuffix.Text | Should -Match 'template default'
    }
}

Describe 'Group hygiene: a view, not a verdict' {
    It 'computing it changes no finding and no score' {
        $raw = & $script:Collect (& $script:NewFixture)
        Clear-TPState
        foreach ($k in $raw.Keys) { Set-TPRawData -Key $k -Data $raw[$k] }
        Add-TPFinding -ControlId 'AAD-16.1' -State 'Gap' -Category 'Identity' -Title 'Group creation' -Severity 'Medium' -Detail 'd'
        Add-TPFinding -ControlId 'AAD-1.1' -State 'Satisfied' -Category 'Identity' -Title 'Legacy auth' -Severity 'High' -Detail 'd'
        $before = @(Get-TPFindings) | ConvertTo-Json -Depth 10
        $scoreBefore = (Get-TPCoverageScore -Findings @(Get-TPFindings)) | ConvertTo-Json -Depth 10
        $conv = & $script:Convention @{ Patterns = @{ All = @('^GRP-') } }
        $v = Get-TPGroupHygiene -NamingConvention $conv
        $v.NamingConvention.Status | Should -Be 'Named'
        (@(Get-TPFindings) | ConvertTo-Json -Depth 10) | Should -Be $before
        ((Get-TPCoverageScore -Findings @(Get-TPFindings)) | ConvertTo-Json -Depth 10) | Should -Be $scoreBefore
        Clear-TPState
    }
    It 'an incomplete group read never makes the maturity label provisional, while a control''s read still does' {
        $raw = & $script:Collect (& $script:NewFixture) @{ ReadMembers = $true; MaxGroupPages = 1; MaxMemberPagesPerGroup = 1 }
        $raw['AAD-Groups'].Data.SectionStatus.Groups | Should -Be 'Truncated'
        $findings = @(@{ ControlId = 'AAD-1.1'; State = 'Satisfied'; Severity = 'High'; Title = 't'; Category = 'Identity' })
        $with = Get-TPMaturityTier -Findings $findings -Coverage @{ 'AAD-Groups' = @{ Status = 'Partial'; Note = 'capped' } } -RawData $raw
        $without = Get-TPMaturityTier -Findings $findings -Coverage @{} -RawData @{}
        $with.Label | Should -Be $without.Label
        @($with.IncompleteCollectors).Count | Should -Be 0
        $other = @{ 'AAD-Users' = @{ Success = $true; Data = @{ SectionStatus = @{ Users = 'Truncated' } } } }
        (Get-TPMaturityTier -Findings $findings -Coverage @{} -RawData $other).Label | Should -Match 'provisional'
        & $script:Mod { Get-TPViewOnlyRawDataKeys } | Should -Be @('AAD-Groups', 'AAD-MfaCoverage', 'AAD-ReportSettings', 'DefenderEndpoint-Devices')
    }
    It 'adds no control: no control and no evaluator reads the view or its raw data' {
        $controls = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config/controls.json') -Raw
        $controls | Should -Not -Match 'GroupHygiene|AAD-Groups'
        @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'Evaluators') -Filter '*.ps1' -Recurse | Select-String -Pattern 'GroupHygiene|AAD-Groups').Count | Should -Be 0
    }
}

Describe 'Group hygiene: the files' {
    It 'escapes tenant-controlled group names in HTML and Markdown, loads nothing and never says compliant' {
        $fx = & $script:NewFixture
        $fx.GroupPages[0][0].displayName = '<script>alert(1)</script>'
        $fx.GroupPages[1][0].displayName = '| [x](http://evil.example) **b**'
        $conv = & $script:Convention @{ Patterns = @{ All = @('^GRP-') } }
        $v = Get-TPGroupHygiene -RawData (& $script:Collect $fx) -NamingConvention $conv
        $f = Publish-TPGroupHygiene -Model $v -OutputPath (Join-Path $script:Tmp 'contoso-group-hygiene.html') -TenantDomain 'contoso.com'
        $h = Get-Content -LiteralPath $f.Html -Raw
        $md = Get-Content -LiteralPath $f.Markdown -Raw
        $h | Should -Not -Match '<script|<link |src="http|href="http|@import'
        $h | Should -Match '&lt;script&gt;'
        $md | Should -Not -Match '(?<!\\)\[x\]\(http'
        $md | Should -Match '\\\| \\\[x\\\]'
        foreach ($t in $h, $md) {
            $t | Should -Not -Match '(?i)\bcompliant\b|\bno issues\b|\bis secure\b|\bis safe\b'
            $t | Should -Match 'Sales Memebers'
            $t | Should -Match 'Likely duplicates for review'
            $t | Should -Not -Match 'bbbb0001'
        }
    }
    It 'renders when nothing was read, saying so' {
        $f = Publish-TPGroupHygiene -Model (Get-TPGroupHygiene -RawData @{}) -OutputPath (Join-Path $script:Tmp 'empty-group-hygiene.html')
        $md = Get-Content -LiteralPath $f.Markdown -Raw
        $md | Should -Match 'Not read in this run'
        $md | Should -Match 'No naming convention configured; not assessed'
    }
}

Describe 'Group hygiene: wiring and replay' {
    BeforeAll {
        $script:StubModules = {
            $mods = Join-Path $script:Tmp 'mods'
            $exoVersion = [string](& $script:Mod { Get-TPExoModuleFloor }).Min
            foreach ($m in @(
                    @{ N = 'Microsoft.Graph.Authentication'; V = '2.40.0'; G = 'b0b0b0b0-1111-4222-8333-444444444444' },
                    @{ N = 'ExchangeOnlineManagement'; V = $exoVersion; G = 'c0c0c0c0-1111-4222-8333-555555555555' },
                    @{ N = 'MicrosoftTeams'; V = '5.9.0'; G = 'd0d0d0d0-1111-4222-8333-666666666666' })) {
                $dir = Join-Path $mods $m.N $m.V
                $null = New-Item -ItemType Directory -Path $dir -Force
                Set-Content -LiteralPath (Join-Path $dir "$($m.N).psd1") -Encoding utf8 -Value "@{ RootModule = '$($m.N).psm1'; ModuleVersion = '$($m.V)'; GUID = '$($m.G)'; FunctionsToExport = '*'; CmdletsToExport = @(); AliasesToExport = @() }"
                Set-Content -LiteralPath (Join-Path $dir "$($m.N).psm1") -Encoding utf8 -Value '# stand-in: -FromResults signs in to nothing'
            }
            $mods
        }
        $script:Replay = { param([object] $RawData, [string] $Name)
            $results = Join-Path $script:Tmp "$Name-results.json"
            [ordered]@{
                Metadata = [ordered]@{ TenantDomain = 'contoso.onmicrosoft.com'; AssessmentDate = '2026-11-30'; ToolVersion = '4.14.3' }
                Findings = @([ordered]@{ ControlId = 'AAD-1.2'; State = 'Gap'; Severity = 'High'; Category = 'Identity'; Title = 'MFA Required for All Users'; Detail = 'not enforced'; FrameworkIds = '' })
                RawData  = $RawData
            } | ConvertTo-Json -Depth 14 | Set-Content -LiteralPath $results -Encoding utf8
            $out = Join-Path $script:Tmp "out-$Name"
            $old = $env:PSModulePath
            try {
                $env:PSModulePath = (& $script:StubModules) + [IO.Path]::PathSeparator + $env:PSModulePath
                $cmd = "& '$(Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1')' -FromResults '$results' -NonInteractive -GroupHygiene -SkipReportSite -OutputPath '$out'; exit `$LASTEXITCODE"
                $text = (& pwsh -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String)
            } finally { $env:PSModulePath = $old }
            [ordered]@{ Text = $text; Out = $out }
        }
    }
    It 'the entry point has the switch, implies it with -AllFiles, reads members only for it, and writes the JSON section' {
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
        $src | Should -Match '\[switch\] \$GroupHygiene'
        $src | Should -Match '\(\$GroupHygiene -or \$AllFiles\) -and \$null -ne \$groupHygieneView'
        $src | Should -Match "'Invoke-TPCollectAADGroups' -Params @\{ ReadMembers = \[bool\]\(\`$GroupHygiene -or \`$AllFiles\) \}"
        $src | Should -Match 'GroupHygiene\s+= \$groupHygieneView'
        $src | Should -Not -Match '(?m)^\s*\$groupHygiene\s*='
    }
    It 'writes the files with -GroupHygiene from a saved results file, and the results JSON carries the view' {
        $raw = & $script:Collect (& $script:NewFixture)
        $r = & $script:Replay $raw 'current'
        $r.Text | Should -Not -Match 'Group hygiene (view|publish) failed' -Because $r.Text
        $md = @(Get-ChildItem -Recurse -LiteralPath $r.Out -Filter '*-group-hygiene.md' -ErrorAction SilentlyContinue)
        $md.Count | Should -Be 1 -Because $r.Text
        @(Get-ChildItem -Recurse -LiteralPath $r.Out -Filter '*-group-hygiene.html').Count | Should -Be 1
        (Get-Content -LiteralPath $md[0].FullName -Raw) | Should -Match 'Sales Memebers'
        $json = Get-ChildItem -Recurse -LiteralPath $r.Out -Filter '*-results.json' | Select-Object -First 1
        $saved = Get-Content -LiteralPath $json.FullName -Raw | ConvertFrom-Json -AsHashtable
        $saved.GroupHygiene.Available | Should -BeTrue
        @($saved.GroupHygiene.Duplicates | Where-Object { $_.Id -eq 'NearName' })[0].Status | Should -Be 'Named'
        @($saved.Findings).Count | Should -Be 1
    }
    It 'an older results file without the group read or the section still renders, saying not read' {
        $r = & $script:Replay @{ 'AAD-Users' = @{ Success = $true; Data = @{ Users = @() } } } 'older'
        $r.Text | Should -Not -Match 'Group hygiene (view|publish) failed' -Because $r.Text
        $md = @(Get-ChildItem -Recurse -LiteralPath $r.Out -Filter '*-group-hygiene.md' -ErrorAction SilentlyContinue)
        $md.Count | Should -Be 1 -Because $r.Text
        (Get-Content -LiteralPath $md[0].FullName -Raw) | Should -Match 'Not read in this run'
    }
}
