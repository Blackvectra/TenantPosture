#Requires -Version 7.6
#
# TP.AccountLifecycle.Tests.ps1
#
# Guards the account lifecycle view (Lib/Get-TPAccountLifecycle.ps1,
# Publishers/Publish-TPAccountLifecycle.ps1, its section in the client
# security review, and the licenseAssignmentStates read in
# Collectors/AAD/Invoke-TPCollectAADUsers.ps1):
#   - each check (L1-L4 leavers, D1-D2 direct access) reaches each of its four
#     statuses: Named, NoneFound (complete read only), NotEstablished
#     (incomplete read, nobody found) and NotRead (with the reason)
#   - up to 25 accounts per check are kept, with the total
#   - an older results file without the license assignment read is NotRead
#     for D1; without signInActivity licensing L4 is NotRead, never "none"
#   - it is a view: computing it changes no finding and no score
#   - only display name and UPN of accounts reach the client security review
#     model (no object id, no detail, no other field), from a live view and
#     from a results file read by Read-TPRunRecord
#   - the collector keeps SKU ids by assignment source and no group id
#   - the entry point writes the files with -AccountLifecycle (end to end,
#     -FromResults, stub modules) and shadows no parameter
# Data keys consumed: synthetic raw data only (contoso.com placeholders).
# Graph scopes / cmdlets: none.

BeforeAll {
    $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
    Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
    $script:Mod = Get-Module 'TenantPosture'
    $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-al-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    $null = New-Item -ItemType Directory -Path $script:Tmp -Force

    $script:SkuE3 = '05e9a617-0261-4cee-bb44-138d3ef5d965'
    $script:SkuEms = 'efccb6f7-5641-4e0e-bd10-b4976e1bf68e'
    $script:GroupId = 'abababab-abab-abab-abab-abababababab'
    $script:Id = { param([int] $n) '{0:d8}-0000-0000-0000-{0:d12}' -f $n }
    $script:User = { param([int] $n, [string] $upn, [bool] $enabled, [string[]] $skus = @(), [object] $sources = $null)
        $u = @{ Id = (& $script:Id $n); DisplayName = ($upn -split '@')[0]; UserPrincipalName = $upn; AccountEnabled = $enabled; UserType = 'Member'; LicenseCount = $skus.Count; AssignedSkuIds = $skus }
        if ($null -ne $sources) { $u.LicenseAssignmentSources = $sources }
        $u
    }
    # The raw shapes the collectors write (AAD-Users, AAD-DirectoryRoles,
    # AAD-Inventory, EXO-Inventory), as a live run or a results file holds them.
    $script:NewRaw = {
        @{
            'AAD-Users' = @{ Success = $true; Data = @{
                SectionStatus = @{ Users = 'Collected'; MFARegistration = 'Collected' }
                LicenseAssignmentSourcesRead = $true
                Users = @(
                    (& $script:User 1 'leaver1@contoso.com' $false @($script:SkuE3) @{ Direct = @($script:SkuE3); Group = @() }),
                    (& $script:User 2 'leaver2@contoso.com' $false @() @{ Direct = @(); Group = @() }),
                    (& $script:User 3 'active@contoso.com' $true @($script:SkuE3, $script:SkuEms) @{ Direct = @(); Group = @($script:SkuE3, $script:SkuEms) }),
                    (& $script:User 4 'mixed@contoso.com' $true @($script:SkuE3, $script:SkuEms) @{ Direct = @($script:SkuEms); Group = @($script:SkuE3) }))
                MFARegistration = @{ RegistrationDetails = @() } } }
            'AAD-DirectoryRoles' = @{ Success = $true; Data = @{
                SectionStatus = @{ RoleAssignments = 'Collected'; RoleEligibilitySchedules = 'Collected' }
                RoleAssignments = @(
                    @{ PrincipalId = (& $script:Id 2); PrincipalDisplayName = 'leaver2'; PrincipalUPN = 'leaver2@contoso.com'; PrincipalType = '#microsoft.graph.user'; RoleDefinitionName = 'Exchange Administrator'; IsPriv = $true },
                    @{ PrincipalId = (& $script:Id 3); PrincipalDisplayName = 'active'; PrincipalUPN = 'active@contoso.com'; PrincipalType = '#microsoft.graph.user'; RoleDefinitionName = 'Global Administrator'; IsPriv = $true })
                RoleEligibilitySchedules = @(
                    @{ PrincipalId = (& $script:Id 1); PrincipalDisplayName = 'leaver1'; PrincipalUPN = 'leaver1@contoso.com'; PrincipalType = '#microsoft.graph.user'; RoleDefinitionName = 'Global Administrator'; IsPriv = $true; MemberType = 'Direct' }) } }
            'AAD-Inventory' = @{ Success = $true; Data = @{
                SectionStatus = @{ StaleMembers = 'Collected' }
                SubscribedSkus = @(@{ SkuId = $script:SkuE3; SkuPartNumber = 'ENTERPRISEPACK' }, @{ SkuId = $script:SkuEms; SkuPartNumber = 'EMS' })
                SignInActivityLicensed = $true; StaleMembersThresholdDays = 35; StaleMembersUndetermined = 0
                StaleMembers = @(@{ DisplayName = 'idle'; UPN = 'idle@contoso.com'; Id = (& $script:Id 9); LastSignIn = '2026-09-01T00:00:00Z'; LastSignInBasis = 'last sign-in 81 days ago'; DaysSinceSignIn = 81; HasLicense = $true }) } }
            'EXO-Inventory' = @{ Success = $true; Data = @{
                SectionStatus = @{ ForwardingMailboxes = 'Collected' }
                ForwardingMailboxes = @(
                    @{ DisplayName = 'leaver1'; UPN = 'LEAVER1@contoso.com'; ForwardingAddress = 'someone@fabrikam.com'; ForwardingMechanism = 'ForwardingSmtpAddress'; Classification = 'External'; IsExternal = $true; DeliverToMailboxAndForward = $false; MailboxType = 'UserMailbox' },
                    @{ DisplayName = 'active'; UPN = 'active@contoso.com'; ForwardingAddress = 'boss@contoso.com'; ForwardingMechanism = 'ForwardingAddress'; Classification = 'Internal'; IsExternal = $false; DeliverToMailboxAndForward = $true; MailboxType = 'UserMailbox' }) } }
        }
    }
    $script:Check = { param($v, [string] $id) @($v.Checks | Where-Object { $_.Id -eq $id })[0] }
    $script:Upns = { param($c) @($c.Accounts | ForEach-Object { $_.UserPrincipalName }) }
}

AfterAll {
    if ($script:Tmp -and (Test-Path -LiteralPath $script:Tmp)) { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Account lifecycle: Named from a complete read' {
    BeforeAll { $script:V = Get-TPAccountLifecycle -RawData (& $script:NewRaw) }

    It 'lists the six checks in order, leavers first' {
        @($script:V.Checks | ForEach-Object { $_.Id }) | Should -Be @('L1', 'L2', 'L3', 'L4', 'D1', 'D2')
        $script:V.Available | Should -BeTrue
    }
    It 'L1 names the disabled account that holds a license, and not the one that holds none' {
        $c = & $script:Check $script:V 'L1'
        $c.Status | Should -Be 'Named'
        & $script:Upns $c | Should -Be @('leaver1@contoso.com')
        $c.Accounts[0].Detail | Should -Match 'ENTERPRISEPACK'
    }
    It 'L2 names a disabled account with a permanent role and one with an eligible role, not the enabled admin' {
        $c = & $script:Check $script:V 'L2'
        $c.Status | Should -Be 'Named'
        & $script:Upns $c | Should -Be @('leaver1@contoso.com', 'leaver2@contoso.com')
        ($c.Accounts | Where-Object UserPrincipalName -eq 'leaver1@contoso.com').Detail | Should -Match 'Global Administrator \(eligible\)'
        ($c.Accounts | Where-Object UserPrincipalName -eq 'leaver2@contoso.com').Detail | Should -Match 'Exchange Administrator \(permanent\)'
    }
    It 'L3 names the disabled account whose mailbox forwards (matched by UPN in any case), not the enabled one' {
        $c = & $script:Check $script:V 'L3'
        $c.Status | Should -Be 'Named'
        & $script:Upns $c | Should -Be @('leaver1@contoso.com')
        $c.Accounts[0].Detail | Should -Match 'outside the organization'
        $c.Accounts[0].Detail | Should -Not -Match 'fabrikam'
    }
    It 'L4 names the inactive member from AAD-12.3''s read and says guests are out of scope' {
        $c = & $script:Check $script:V 'L4'
        $c.Status | Should -Be 'Named'
        & $script:Upns $c | Should -Be @('idle@contoso.com')
        $c.Note | Should -Match 'guest accounts are out of scope'
        $c.Note | Should -Match '35 days'
    }
    It 'D1 names direct assignments, including one also granted through a group, and not a group-only user' {
        $c = & $script:Check $script:V 'D1'
        $c.Status | Should -Be 'Named'
        & $script:Upns $c | Should -Be @('leaver1@contoso.com', 'mixed@contoso.com')
        ($c.Accounts | Where-Object UserPrincipalName -eq 'mixed@contoso.com').Detail | Should -Match 'Assigned directly: EMS'
    }
    It 'D2 names users with an active role assignment, not an eligible one' {
        $c = & $script:Check $script:V 'D2'
        $c.Status | Should -Be 'Named'
        & $script:Upns $c | Should -Be @('active@contoso.com', 'leaver2@contoso.com')
    }
    It 'keeps no object id anywhere in the view' {
        ($script:V | ConvertTo-Json -Depth 20) | Should -Not -Match '0000-0000-0000|ObjectId|abababab'
    }
}

Describe 'Account lifecycle: NoneFound only after a complete read' {
    It 'every check is NoneFound when the complete reads find nobody, and the wording covers only what was read' {
        $raw = & $script:NewRaw
        $raw['AAD-Users'].Data.Users = @((& $script:User 3 'active@contoso.com' $true @($script:SkuE3) @{ Direct = @(); Group = @($script:SkuE3) }))
        $raw['AAD-DirectoryRoles'].Data.RoleAssignments = @()
        $raw['AAD-DirectoryRoles'].Data.RoleEligibilitySchedules = @()
        $raw['AAD-Inventory'].Data.StaleMembers = @()
        $raw['EXO-Inventory'].Data.ForwardingMailboxes = @()
        $v = Get-TPAccountLifecycle -RawData $raw
        foreach ($c in $v.Checks) { $c.Status | Should -Be 'NoneFound' -Because $c.Id; $c.Complete | Should -BeTrue }
        $text = & $script:Mod { param($c) Get-TPAccountLifecycleStatusText -Check $c } (& $script:Check $v 'L1')
        $text | Should -Match 'covers only'
        $text | Should -Match 'does not mean none exist'
    }
}

Describe 'Account lifecycle: NotEstablished from an incomplete read' {
    It 'a truncated member list that names nobody is NotEstablished for L1, L3 and D1' {
        $raw = & $script:NewRaw
        $raw['AAD-Users'].Data.SectionStatus.Users = 'Truncated'
        $raw['AAD-Users'].Data.Users = @((& $script:User 3 'active@contoso.com' $true @() @{ Direct = @(); Group = @() }))
        $v = Get-TPAccountLifecycle -RawData $raw
        foreach ($id in 'L1', 'L3', 'D1') { (& $script:Check $v $id).Status | Should -Be 'NotEstablished' -Because $id }
        (& $script:Check $v 'L1').Note | Should -Match 'page cap'
    }
    It 'L2: a role held by a group leaves "none" not established, and says members are not resolved' {
        $raw = & $script:NewRaw
        $raw['AAD-DirectoryRoles'].Data.RoleAssignments = @(@{ PrincipalId = $script:GroupId; PrincipalDisplayName = 'Admins'; PrincipalType = '#microsoft.graph.group'; RoleDefinitionName = 'Global Administrator' })
        $raw['AAD-DirectoryRoles'].Data.RoleEligibilitySchedules = @()
        $c = & $script:Check (Get-TPAccountLifecycle -RawData $raw) 'L2'
        $c.Status | Should -Be 'NotEstablished'
        $c.Note | Should -Match 'held by a group'
        $c.Note | Should -Match 'not resolved'
    }
    It 'L2: unread PIM eligibility is not complete' {
        $raw = & $script:NewRaw
        $raw['AAD-DirectoryRoles'].Data.SectionStatus.RoleEligibilitySchedules = 'Failed'
        $raw['AAD-DirectoryRoles'].Data.RoleAssignments = @()
        $c = & $script:Check (Get-TPAccountLifecycle -RawData $raw) 'L2'
        $c.Status | Should -Be 'NotEstablished'
        $c.Note | Should -Match 'PIM-eligible'
    }
    It 'L4: undetermined accounts, or an older 90-day file, leave "none" not established' {
        $raw = & $script:NewRaw
        $raw['AAD-Inventory'].Data.StaleMembers = @(); $raw['AAD-Inventory'].Data.StaleMembersUndetermined = 2
        (& $script:Check (Get-TPAccountLifecycle -RawData $raw) 'L4').Status | Should -Be 'NotEstablished'
        $raw = & $script:NewRaw
        $raw['AAD-Inventory'].Data.StaleMembers = @(); $raw['AAD-Inventory'].Data.Remove('StaleMembersThresholdDays')
        $c = & $script:Check (Get-TPAccountLifecycle -RawData $raw) 'L4'
        $c.Status | Should -Be 'NotEstablished'
        $c.Note | Should -Match '36 to 90 days'
    }
    It 'D1: a user record with no assignment data is not known, never "direct" or "none"' {
        $raw = & $script:NewRaw
        $raw['AAD-Users'].Data.Users = @((& $script:User 3 'active@contoso.com' $true @($script:SkuE3)))
        (& $script:Check (Get-TPAccountLifecycle -RawData $raw) 'D1').Status | Should -Be 'NotEstablished'
    }
    It 'L1: a disabled account with no license data at all is not known' {
        $raw = & $script:NewRaw
        $raw['AAD-Users'].Data.Users = @(@{ Id = (& $script:Id 5); DisplayName = 'x'; UserPrincipalName = 'x@contoso.com'; AccountEnabled = $false })
        (& $script:Check (Get-TPAccountLifecycle -RawData $raw) 'L1').Status | Should -Be 'NotEstablished'
    }
}

Describe 'Account lifecycle: NotRead with the reason' {
    It 'nothing read: every check is NotRead and says why' {
        $v = Get-TPAccountLifecycle -RawData @{}
        foreach ($c in $v.Checks) { $c.Status | Should -Be 'NotRead' -Because $c.Id; $c.Note | Should -Not -BeNullOrEmpty; @($c.Accounts).Count | Should -Be 0 }
        $v.Counts.NotRead | Should -Be 6
    }
    It 'D1 on an older results file without the license assignment read is NotRead, not "none"' {
        $raw = & $script:NewRaw
        $raw['AAD-Users'].Data.Remove('LicenseAssignmentSourcesRead')
        $c = & $script:Check (Get-TPAccountLifecycle -RawData $raw) 'D1'
        $c.Status | Should -Be 'NotRead'
        $c.Note | Should -Match 'predates'
    }
    It 'L4 without signInActivity licensing is NotRead with the license reason' {
        $raw = & $script:NewRaw
        $raw['AAD-Inventory'].Data.SignInActivityLicensed = $false
        $raw['AAD-Inventory'].Data.StaleMembers = @()
        $c = & $script:Check (Get-TPAccountLifecycle -RawData $raw) 'L4'
        $c.Status | Should -Be 'NotRead'
        $c.Note | Should -Match 'Entra ID P1 or P2'
    }
    It 'L3 when the Exchange forwarding read failed, and L2/D2 when roles were not read' {
        $raw = & $script:NewRaw
        $raw['EXO-Inventory'].Data.SectionStatus.ForwardingMailboxes = 'Failed'
        $raw.Remove('AAD-DirectoryRoles')
        $v = Get-TPAccountLifecycle -RawData $raw
        (& $script:Check $v 'L3').Status | Should -Be 'NotRead'
        (& $script:Check $v 'L3').Note | Should -Match 'did not complete'
        (& $script:Check $v 'L2').Status | Should -Be 'NotRead'
        (& $script:Check $v 'D2').Status | Should -Be 'NotRead'
    }
    It 'a member list that failed is NotRead for every check that needs it' {
        $raw = & $script:NewRaw
        $raw['AAD-Users'].Success = $false
        $v = Get-TPAccountLifecycle -RawData $raw
        foreach ($id in 'L1', 'L2', 'L3', 'D1') { (& $script:Check $v $id).Status | Should -Be 'NotRead' -Because $id }
    }
}

Describe 'Account lifecycle: the cap and the count' {
    It 'keeps 25 accounts per check and the total, and says "25 of 31 shown"' {
        $raw = & $script:NewRaw
        $raw['AAD-Users'].Data.Users = @(1..31 | ForEach-Object { & $script:User (100 + $_) ('gone{0:d2}@contoso.com' -f $_) $false @($script:SkuE3) @{ Direct = @(); Group = @($script:SkuE3) } })
        $c = & $script:Check (Get-TPAccountLifecycle -RawData $raw) 'L1'
        $c.Count | Should -Be 31
        $c.Shown | Should -Be 25
        @($c.Accounts).Count | Should -Be 25
        & $script:Mod { param($c) Get-TPAccountLifecycleStatusText -Check $c } $c | Should -Be '25 of 31 shown'
    }
}

Describe 'Account lifecycle: a view, not a verdict' {
    It 'computing it changes no finding and no score' {
        Clear-TPState
        foreach ($k in (& $script:NewRaw).Keys) { Set-TPRawData -Key $k -Data (& $script:NewRaw)[$k] }
        Add-TPFinding -ControlId 'AAD-12.3' -State 'Gap' -Category 'Identity' -Title 'Inactive accounts' -Severity 'High' -Detail 'd'
        Add-TPFinding -ControlId 'AAD-1.1' -State 'Satisfied' -Category 'Identity' -Title 'Legacy auth' -Severity 'High' -Detail 'd'
        $before = @(Get-TPFindings) | ConvertTo-Json -Depth 10
        $scoreBefore = (Get-TPCoverageScore -Findings @(Get-TPFindings)) | ConvertTo-Json -Depth 10
        $null = Get-TPAccountLifecycle
        (@(Get-TPFindings) | ConvertTo-Json -Depth 10) | Should -Be $before
        ((Get-TPCoverageScore -Findings @(Get-TPFindings)) | ConvertTo-Json -Depth 10) | Should -Be $scoreBefore
        Clear-TPState
    }
    It 'adds no control: no control in controls.json and no evaluator names the view' {
        $controls = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config/controls.json') -Raw
        $controls | Should -Not -Match 'AccountLifecycle'
        @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'Evaluators') -Filter '*.ps1' -Recurse | Select-String -Pattern 'AccountLifecycle').Count | Should -Be 0
    }
}

Describe 'Account lifecycle: the client security review' {
    BeforeAll {
        $script:Meta = @{ TenantDomain = 'contoso.onmicrosoft.com'; AssessmentTime = '2026-11-21T09:00:00Z'; ToolVersion = '9.9.9' }
        $script:Ca = @{ Available = $true; Rows = @(@{ Id = 'MT.1007'; Kind = 'Presence'; Title = 'T'; Why = 'W'; Severity = 'High'; Status = 'Fail'; Recommended = 'R' }) }
        $script:View = Get-TPAccountLifecycle -RawData (& $script:NewRaw)
        $script:Allowed = @('DisplayName', 'UserPrincipalName')
        $script:AssertAllowlist = { param($life)
            $life.Available | Should -BeTrue
            foreach ($c in $life.Checks) {
                @($c.Keys) | Should -Be @('Id', 'Group', 'Title', 'Why', 'Status', 'StatusLabel', 'Count', 'Shown', 'Note', 'Accounts')
                foreach ($a in @($c.Accounts)) { @($a.Keys | ForEach-Object { [string]$_ }) | Should -Be $script:Allowed }
            }
            ($life | ConvertTo-Json -Depth 20) | Should -Not -Match '0000-0000-0000|Detail|ENTERPRISEPACK|Global Administrator \('
        }
    }
    It 'carries only display name and UPN of each account into the PDF model (live view)' {
        $m = Get-TPSecurityReviewReport -CAChecklist $script:Ca -IntuneChecklist $null -AccountLifecycle $script:View -Metadata $script:Meta
        & $script:AssertAllowlist $m.AccountLifecycle
        @((@($m.AccountLifecycle.Checks | Where-Object Id -eq 'L1')[0]).Accounts.UserPrincipalName) | Should -Be @('leaver1@contoso.com')
        $m.Statements.AccountLifecycle | Should -Match 'display name and sign-in name only'
    }
    It 'Read-TPRunRecord materializes only the allowed fields from a results file, and ignores a forged title or status' {
        $life = Get-TPAccountLifecycle -RawData (& $script:NewRaw)
        $life.Checks[0].Title = '<b>forged</b>'; $life.Checks[1].Status = 'Compliant'
        $life.Checks[0].Accounts[0]['ObjectId'] = '12345678-0000-0000-0000-000000000000'
        $path = Join-Path $script:Tmp 'contoso-20261121-090000-results.json'
        @{ Metadata = $script:Meta; Findings = @(); CAChecklist = $script:Ca; AccountLifecycle = $life } | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $path -Encoding UTF8
        $rec = Read-TPRunRecord -Path $path -IncludeChecklists
        & $script:AssertAllowlist $rec.AccountLifecycle
        $rec.AccountLifecycle.Checks[0].Title | Should -Not -Match 'forged'
        $rec.AccountLifecycle.Checks[1].Status | Should -Be 'NotRead'
        (Read-TPRunRecord -Path $path).AccountLifecycle | Should -BeNullOrEmpty
        $m = Get-TPSecurityReviewReport -CAChecklist $rec.CAChecklist -IntuneChecklist $null -AccountLifecycle $rec.AccountLifecycle -Metadata $rec.Metadata
        & $script:AssertAllowlist $m.AccountLifecycle
    }
    It 'renders the Account lifecycle section with names and no ids, escapes, and never says compliant' {
        $view = Get-TPAccountLifecycle -RawData (& $script:NewRaw)
        $view.Checks[0].Accounts[0].DisplayName = '<img src=x onerror=alert(1)>'
        $m = Get-TPSecurityReviewReport -CAChecklist $script:Ca -IntuneChecklist $null -AccountLifecycle $view -Metadata $script:Meta
        $f = Publish-TPSecurityReviewReport -Model $m -OutputPath (Join-Path $script:Tmp 'contoso-security-review.html')
        $h = Get-Content -LiteralPath $f.Html -Raw
        $h | Should -Match 'Account lifecycle'
        $h | Should -Match 'leaver2@contoso\.com'
        $h | Should -Not -Match '<img src=x|0000-0000-0000|ENTERPRISEPACK'
        $h | Should -Not -Match '(?i)\bis compliant\b|\bno issues\b|\bis secure\b'
    }
    It 'a review without the view has no Account lifecycle section' {
        $m = Get-TPSecurityReviewReport -CAChecklist $script:Ca -IntuneChecklist $null -Metadata $script:Meta
        $m.AccountLifecycle.Available | Should -BeFalse
        $f = Publish-TPSecurityReviewReport -Model $m -OutputPath (Join-Path $script:Tmp 'nolife-security-review.html')
        (Get-Content -LiteralPath $f.Html -Raw) | Should -Not -Match 'id="account-lifecycle"'
    }
}

Describe 'Account lifecycle: the standalone file' {
    It 'writes HTML and Markdown that escape tenant text, load nothing and never say compliant' {
        $view = Get-TPAccountLifecycle -RawData (& $script:NewRaw)
        $view.Checks[0].Accounts[0].DisplayName = '<script>alert(1)</script>'
        $f = Publish-TPAccountLifecycle -Model $view -OutputPath (Join-Path $script:Tmp 'contoso-account-lifecycle.html') -TenantDomain 'contoso.com'
        $h = Get-Content -LiteralPath $f.Html -Raw
        $md = Get-Content -LiteralPath $f.Markdown -Raw
        $h | Should -Not -Match '<script|<link |src="http|@import'
        foreach ($t in $h, $md) { $t | Should -Not -Match '(?i)\bis compliant\b|\bno issues\b|\bis secure\b'; $t | Should -Match 'leaver1@contoso\.com' }
        $md | Should -Match 'Leavers'
    }
}

Describe 'Account lifecycle: collection and wiring' {
    It 'the collector selects licenseAssignmentStates and keeps SKU ids by source, never the group id' {
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Collectors/AAD/Invoke-TPCollectAADUsers.ps1') -Raw
        $src | Should -Match '\$select=[^'']*licenseAssignmentStates'
        $states = @(
            [pscustomobject]@{ skuId = $script:SkuE3; assignedByGroup = $null; state = 'Active'; disabledPlans = @() },
            [pscustomobject]@{ skuId = $script:SkuEms; assignedByGroup = $script:GroupId; state = 'Active'; disabledPlans = @() },
            [pscustomobject]@{ skuId = $script:SkuE3; assignedByGroup = $script:GroupId; state = 'Active' },
            [pscustomobject]@{ skuId = 'cccccccc-0000-0000-0000-000000000001'; state = 'Error'; error = 'CountViolation' })
        $r = & $script:Mod { param($s) ConvertTo-TPLicenseAssignmentSources -States $s } $states
        @($r.Direct) | Should -Be @($script:SkuE3, 'cccccccc-0000-0000-0000-000000000001')
        @($r.Group) | Should -Be @($script:SkuEms, $script:SkuE3)
        ($r | ConvertTo-Json -Depth 5) | Should -Not -Match 'abababab'
        $empty = & $script:Mod { ConvertTo-TPLicenseAssignmentSources -States $null }
        @($empty.Direct).Count | Should -Be 0
    }
    It 'the collector run records the sources and the marker that the read happened' {
        & $script:Mod {
            function script:Invoke-TPGraphRequest { param($Method, $Uri)
                if ($Uri -like '*/users?*') {
                    return @{ value = @(@{ id = '00000001-0000-0000-0000-000000000001'; displayName = 'Pat'; userPrincipalName = 'pat@contoso.com'; accountEnabled = $true; userType = 'Member'; onPremisesSyncEnabled = $null; lastPasswordChangeDateTime = '2026-01-01T00:00:00Z'; createdDateTime = '2025-01-01T00:00:00Z'
                        assignedLicenses = @(@{ skuId = '05e9a617-0261-4cee-bb44-138d3ef5d965' })
                        licenseAssignmentStates = @(@{ skuId = '05e9a617-0261-4cee-bb44-138d3ef5d965'; assignedByGroup = $null; state = 'Active' }) }) }
                }
                return @{ value = @() }
            }
        }
        try {
            $r = & $script:Mod { Invoke-TPCollectAADUsers }
            $r.Data.LicenseAssignmentSourcesRead | Should -BeTrue
            @($r.Data.Users[0].LicenseAssignmentSources.Direct) | Should -Be @('05e9a617-0261-4cee-bb44-138d3ef5d965')
        } finally {
            & $script:Mod { Remove-Item -Path 'function:script:Invoke-TPGraphRequest' -ErrorAction SilentlyContinue }
            Clear-TPState
        }
    }
    It 'the entry point computes the view on both paths, writes it to the results JSON and passes it to the security review' {
        $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
        $src | Should -Match '\[switch\] \$AccountLifecycle'
        $src | Should -Match 'AccountLifecycle\s+= \$accountLifecycleView'
        $src | Should -Match '\(\$AccountLifecycle -or \$AllFiles\)'
        $src | Should -Match 'Get-TPSecurityReviewReport [^\r\n]*-AccountLifecycle \$accountLifecycleView'
        $src | Should -Not -Match '(?m)^\s*\$accountLifecycle\s*='
        (Get-Content -LiteralPath (Join-Path $script:RepoRoot 'New-TPSecurityReview.ps1') -Raw) | Should -Match '-AccountLifecycle \$run\.AccountLifecycle'
    }
    It 'writes the files with -AccountLifecycle from a saved results file' {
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
        $results = Join-Path $script:Tmp 'saved-results.json'
        [ordered]@{
            Metadata = [ordered]@{ TenantDomain = 'contoso.onmicrosoft.com'; AssessmentDate = '2026-11-21'; ToolVersion = '4.14.3' }
            Findings = @([ordered]@{ ControlId = 'AAD-1.2'; State = 'Gap'; Severity = 'High'; Category = 'Identity'; Title = 'MFA Required for All Users'; Detail = 'not enforced'; FrameworkIds = '' })
            RawData  = (& $script:NewRaw)
        } | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $results -Encoding utf8
        $out = Join-Path $script:Tmp 'republish'
        $old = $env:PSModulePath
        try {
            $env:PSModulePath = $mods + [IO.Path]::PathSeparator + $env:PSModulePath
            $cmd = "& '$(Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1')' -FromResults '$results' -NonInteractive -AccountLifecycle -SkipReportSite -OutputPath '$out'; exit `$LASTEXITCODE"
            $text = (& pwsh -NoProfile -NonInteractive -Command $cmd *>&1 | Out-String)
        } finally { $env:PSModulePath = $old }
        $text | Should -Not -Match 'Account lifecycle (view|publish) failed' -Because $text
        $md = @(Get-ChildItem -Recurse -LiteralPath $out -Filter '*-account-lifecycle.md' -ErrorAction SilentlyContinue)
        $md.Count | Should -Be 1 -Because $text
        @(Get-ChildItem -Recurse -LiteralPath $out -Filter '*-account-lifecycle.html').Count | Should -Be 1
        (Get-Content -LiteralPath $md[0].FullName -Raw) | Should -Match 'leaver1@contoso\.com'
        $json = Get-ChildItem -Recurse -LiteralPath $out -Filter '*-results.json' | Select-Object -First 1
        $saved = Get-Content -LiteralPath $json.FullName -Raw | ConvertFrom-Json -AsHashtable
        $saved.AccountLifecycle.Available | Should -BeTrue
        @($saved.AccountLifecycle.Checks | Where-Object { $_.Id -eq 'D1' })[0].Status | Should -Be 'Named'
    }
}
