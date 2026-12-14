#Requires -Version 7.6
#
# TP.ExchangeTier2Reads.Tests.ps1
# TenantPosture
#
# Pins three Exchange Online reads and the judgments built on them:
#
#   * Get-QuarantinePolicy: DEF-2.4 resolves the quarantine policy that each
#     anti-spam policy's phishing action uses (PhishQuarantineTag) and states whether
#     recipients can release quarantined phishing. That is evidence, never a verdict:
#     Microsoft's Standard and Strict presets allow it. The release permission is bit 4 of EndUserQuarantinePermissionsValue
#     (Microsoft Learn, New-QuarantinePolicy, -EndUserQuarantinePermissionsValue).
#     The built-in policies are read only, and their permission groups are documented
#     (Learn, "Quarantine policies", appendix), so they resolve by name.
#   * Get-JournalRule: EXO-11.2 is advisory. It lists every enabled journal rule and
#     its destination, and it never scores.
#   * Get-EXOMailbox -PropertySets Audit: EXO-11.1 judges the audited mailbox actions
#     on every user and shared mailbox read. A sign-in type listed in DefaultAuditSet
#     is Microsoft-managed. A customized one must still include every action that
#     Microsoft audits by default (Learn, "Manage mailbox auditing"). A capped read
#     can support a Gap, never a pass.
#
# Collector cases inject cmdlet stand-ins into module scope and feed raw cmdlet
# shapes. A property that was not returned is OMITTED, never set to $null.
#
# Data keys: EXO-MailboxConfig.

Describe 'Exchange quarantine, journal and mailbox audit action reads' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        function script:Raw { param([hashtable] $Data) [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-12-14T00:00:00Z'; Success = $true; Data = $Data } }
        function script:Verdict { param([string] $Fn, [string] $Cid) & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0] }
        function script:Inject { param([string] $Name, [scriptblock] $Body)
            & $script:Mod { param($n, $b) Set-Item -Path "function:script:$n" -Value $b.Ast.GetScriptBlock() } $Name $Body }
        function script:Remove { param([string] $Name)
            & $script:Mod { param($n) Remove-Item -Path "function:$n" -ErrorAction SilentlyContinue } $Name }
        function script:Exo { param([hashtable] $Data) Set-TPRawData -Key 'EXO-MailboxConfig' -Data (Raw $Data) }

        # Microsoft's default audited actions for user and shared mailboxes, per sign-in
        # type, from the "Manage mailbox auditing" table (the actions marked as logged
        # by default; AttachmentAccess is left out because it cannot be configured).
        $script:AdminDefault    = @('ApplyRecord','Create','HardDelete','MailItemsAccessed','MoveToDeletedItems','Send','SendAs','SendOnBehalf','SoftDelete','Update','UpdateCalendarDelegation','UpdateFolderPermissions','UpdateInboxRules')
        $script:DelegateDefault = @('ApplyRecord','Create','HardDelete','MailItemsAccessed','MoveToDeletedItems','SendAs','SendOnBehalf','SoftDelete','Update','UpdateFolderPermissions','UpdateInboxRules')
        $script:OwnerDefault    = @('ApplyRecord','Create','HardDelete','MailItemsAccessed','MoveToDeletedItems','Send','SoftDelete','Update','UpdateCalendarDelegation','UpdateFolderPermissions','UpdateInboxRules')

        # An anti-spam policy in the collector's stored shape (the default policy).
        function script:Spam { param([string] $Action = 'Quarantine', [string] $Tag = 'DefaultFullAccessPolicy')
            @{ Name = 'Default'; IsDefault = $true; RecommendedPolicyType = ''; PhishSpamAction = $Action; PhishQuarantineTag = $Tag } }
    }
    BeforeEach { Clear-TPState }
    AfterAll   { Clear-TPState }

    Context 'Collector: quarantine policies' {
        It 'stores each policy with its permission value, and an omitted value is $null' {
            Inject 'Get-QuarantinePolicy' {
                [pscustomobject]@{ Name = 'AdminOnlyAccessPolicy'; EndUserQuarantinePermissionsValue = 0; ESNEnabled = $false }
                [pscustomobject]@{ Name = 'Custom phish'; ESNEnabled = 'True' } }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.SectionStatus.QuarantinePolicies | Should -Be 'Collected'
                $r.Data.QuarantinePolicies.Count | Should -Be 2
                $r.Data.QuarantinePolicies[0].EndUserQuarantinePermissionsValue | Should -Be 0
                $null -eq $r.Data.QuarantinePolicies[1].EndUserQuarantinePermissionsValue | Should -BeTrue -Because 'a value Exchange did not return is not read, never "no access"'
                $r.Data.QuarantinePolicies[1].ESNEnabled | Should -BeTrue
            } finally { Remove 'Get-QuarantinePolicy' }
        }
        It 'marks the section Failed when the cmdlet throws' {
            Inject 'Get-QuarantinePolicy' { throw 'denied' }
            try {
                (Invoke-TPCollectEXOMailboxConfig 3>$null).Data.SectionStatus.QuarantinePolicies | Should -Be 'Failed'
            } finally { Remove 'Get-QuarantinePolicy' }
        }
    }

    Context 'Collector: journal rules' {
        It 'stores each rule with tri-state Enabled, scope, recipient and destination' {
            Inject 'Get-JournalRule' {
                [pscustomobject]@{ Name = 'Archive'; Enabled = $true; Scope = 'Global'; JournalEmailAddress = 'journal@archive.example' }
                [pscustomobject]@{ Name = 'Old'; Enabled = 'False'; Scope = 'External'; Recipient = 'cfo@contoso.com'; JournalEmailAddress = 'x@example.net' }
                [pscustomobject]@{ Name = 'Unknown'; Scope = 'Internal'; JournalEmailAddress = 'y@example.net' } }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.SectionStatus.JournalRules | Should -Be 'Collected'
                $j = $r.Data.JournalRules
                $j.Count | Should -Be 3
                $j[0].Enabled | Should -BeTrue
                $j[0].Recipient | Should -Be ''
                $j[1].Enabled | Should -BeFalse -Because "a string 'False' is off"
                $null -eq $j[1].Enabled | Should -BeFalse
                $null -eq $j[2].Enabled | Should -BeTrue
                $j[1].JournalEmailAddress | Should -Be 'x@example.net'
            } finally { Remove 'Get-JournalRule' }
        }
        It 'an empty answer is Collected with an empty list, a throw is Failed' {
            Inject 'Get-JournalRule' { }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.SectionStatus.JournalRules | Should -Be 'Collected'
                @($r.Data.JournalRules).Count | Should -Be 0
            } finally { Remove 'Get-JournalRule' }
            Inject 'Get-JournalRule' { throw 'denied' }
            try { (Invoke-TPCollectEXOMailboxConfig 3>$null).Data.SectionStatus.JournalRules | Should -Be 'Failed' }
            finally { Remove 'Get-JournalRule' }
        }
    }

    Context 'Collector: audited mailbox actions on every mailbox' {
        It 'keeps customized mailboxes only, counts the Microsoft-managed ones, and asks for the Audit property set' {
            Inject 'Get-EXOMailbox' { param($RecipientTypeDetails, $PropertySets, $ResultSize, [Parameter(ValueFromRemainingArguments)] $Rest)
                $script:TPTestExoArgs = @{ PropertySets = $PropertySets; ResultSize = $ResultSize; Types = $RecipientTypeDetails }
                [pscustomobject]@{ UserPrincipalName = 'a@contoso.com'; DefaultAuditSet = 'Admin, Delegate, Owner'; AuditAdmin = @('Update'); AuditDelegate = @('Update'); AuditOwner = @('Update') }
                [pscustomobject]@{ UserPrincipalName = 'b@contoso.com'; DefaultAuditSet = @('Owner'); AuditAdmin = @('Update'); AuditDelegate = @('SendAs'); AuditOwner = @('Update') }
                [pscustomobject]@{ UserPrincipalName = 'c@contoso.com'; AuditAdmin = @('Update'); AuditDelegate = @('Update'); AuditOwner = @('Update') } }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.SectionStatus.MailboxAuditActions | Should -Be 'Collected'
                $a = $r.Data.MailboxAuditActions
                $a.MailboxesRead | Should -Be 3
                $a.ManagedCount | Should -Be 1
                $a.Truncated | Should -BeFalse
                @($a.Customized).Count | Should -Be 2
                $b = @($a.Customized | Where-Object { $_.Mailbox -eq 'b@contoso.com' })[0]
                $b.DefaultAuditSet | Should -Be @('Owner')
                $b.AuditDelegate | Should -Be @('SendAs')
                $c = @($a.Customized | Where-Object { $_.Mailbox -eq 'c@contoso.com' })[0]
                $c.DefaultAuditSetRead | Should -BeFalse -Because 'an omitted DefaultAuditSet is not "all customized"'
                $got = & $script:Mod { $script:TPTestExoArgs }
                @($got.PropertySets) | Should -Contain 'Audit'
                @($got.Types) | Should -Contain 'UserMailbox'
                @($got.Types) | Should -Contain 'SharedMailbox'
            } finally { Remove 'Get-EXOMailbox' }
        }
        It 'a dictionary-shaped mailbox is read the same as an object (was: every field missed)' {
            Inject 'Get-EXOMailbox' { param([Parameter(ValueFromRemainingArguments)] $Rest)
                [ordered]@{ UserPrincipalName = 'e@contoso.com'; DefaultAuditSet = @('Owner'); AuditAdmin = @('Update'); AuditDelegate = @('SendAs'); AuditOwner = @('Update') } }
            try {
                $a = (Invoke-TPCollectEXOMailboxConfig 3>$null).Data.MailboxAuditActions
                $e = @($a.Customized)[0]
                $e.Mailbox | Should -Be 'e@contoso.com'
                $e.DefaultAuditSetRead | Should -BeTrue
                $e.AuditDelegate | Should -Be @('SendAs')
            } finally { Remove 'Get-EXOMailbox' }
        }
        It 'a blank DefaultAuditSet means every sign-in type is customized' {
            Inject 'Get-EXOMailbox' { param([Parameter(ValueFromRemainingArguments)] $Rest)
                [pscustomobject]@{ UserPrincipalName = 'd@contoso.com'; DefaultAuditSet = ''; AuditAdmin = @(); AuditDelegate = @(); AuditOwner = @() } }
            try {
                $a = (Invoke-TPCollectEXOMailboxConfig 3>$null).Data.MailboxAuditActions
                $d = @($a.Customized)[0]
                $d.DefaultAuditSetRead | Should -BeTrue
                @($d.DefaultAuditSet).Count | Should -Be 0
            } finally { Remove 'Get-EXOMailbox' }
        }
        It 'more mailboxes than the cap is Truncated, never Collected' {
            Inject 'Get-EXOMailbox' { param($RecipientTypeDetails, $PropertySets, $ResultSize, [Parameter(ValueFromRemainingArguments)] $Rest)
                1..([int]$ResultSize) | ForEach-Object { [pscustomobject]@{ UserPrincipalName = "u$_@contoso.com"; DefaultAuditSet = 'Admin, Delegate, Owner' } } }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.SectionStatus.MailboxAuditActions | Should -Be 'Truncated'
                $r.Data.MailboxAuditActions.Truncated | Should -BeTrue
                $r.Data.MailboxAuditActions.MailboxesRead | Should -Be $r.Data.MailboxAuditActions.Cap
            } finally { Remove 'Get-EXOMailbox' }
        }
        It 'a throw is Failed' {
            Inject 'Get-EXOMailbox' { param([Parameter(ValueFromRemainingArguments)] $Rest) throw 'denied' }
            try { (Invoke-TPCollectEXOMailboxConfig 3>$null).Data.SectionStatus.MailboxAuditActions | Should -Be 'Failed' }
            finally { Remove 'Get-EXOMailbox' }
        }
    }

    Context 'DEF-2.4 states whether recipients can release quarantined phishing (evidence, not scored)' {
        # Microsoft's Standard and Strict presets quarantine phishing under
        # DefaultFullAccessWithNotificationPolicy, which allows release, so release
        # is stated and never moves the verdict.
        It 'phishing quarantined under DefaultFullAccessPolicy stays Satisfied and says recipients can release it' {
            Exo @{ AntiSpamPolicies = @(Spam -Tag 'DefaultFullAccessPolicy'); AntiSpamRules = @(); QuarantinePolicies = @()
                   SectionStatus = @{ AntiSpamPolicies = 'Collected'; QuarantinePolicies = 'Collected' } }
            $f = Verdict 'Test-TPControlDefenderQuarantine' 'DEF-2.4'
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'recipients can release it'
        }
        It 'AdminOnlyAccessPolicy resolves by name with the quarantine policies unread' {
            Exo @{ AntiSpamPolicies = @(Spam -Tag 'AdminOnlyAccessPolicy'); AntiSpamRules = @()
                   SectionStatus = @{ AntiSpamPolicies = 'Collected'; QuarantinePolicies = 'Failed' } }
            $f = Verdict 'Test-TPControlDefenderQuarantine' 'DEF-2.4'
            $f.State | Should -Be 'Satisfied'
            $f.Detail | Should -Match 'recipients cannot release it'
        }
        It 'a custom quarantine policy is resolved by its release bit (value 4)' {
            Exo @{ AntiSpamPolicies = @(Spam -Tag 'Limited'); AntiSpamRules = @()
                   QuarantinePolicies = @(@{ Name = 'Other'; EndUserQuarantinePermissionsValue = 39 }, @{ Name = 'Limited'; EndUserQuarantinePermissionsValue = 43 })
                   SectionStatus = @{ AntiSpamPolicies = 'Collected'; QuarantinePolicies = 'Collected' } }
            (Verdict 'Test-TPControlDefenderQuarantine' 'DEF-2.4').Detail | Should -Match 'Limited, recipients cannot release it' -Because '43 is Limited access: request release, no release'
            Clear-TPState
            Exo @{ AntiSpamPolicies = @(Spam -Tag 'Full'); AntiSpamRules = @()
                   QuarantinePolicies = @(@{ Name = 'Full'; EndUserQuarantinePermissionsValue = 39 })
                   SectionStatus = @{ AntiSpamPolicies = 'Collected'; QuarantinePolicies = 'Collected' } }
            (Verdict 'Test-TPControlDefenderQuarantine' 'DEF-2.4').Detail | Should -Match 'Full, recipients can release it' -Because '39 is Full access, which includes release'
        }
        It 'a custom quarantine policy not read, or without a permission value, is "not established", never "cannot release"' {
            Exo @{ AntiSpamPolicies = @(Spam -Tag 'Custom'); AntiSpamRules = @()
                   SectionStatus = @{ AntiSpamPolicies = 'Collected'; QuarantinePolicies = 'Failed' } }
            (Verdict 'Test-TPControlDefenderQuarantine' 'DEF-2.4').Detail | Should -Match 'not established'
            Clear-TPState
            Exo @{ AntiSpamPolicies = @(Spam -Tag 'Custom'); AntiSpamRules = @(); QuarantinePolicies = @(@{ Name = 'Custom' })
                   SectionStatus = @{ AntiSpamPolicies = 'Collected'; QuarantinePolicies = 'Collected' } }
            (Verdict 'Test-TPControlDefenderQuarantine' 'DEF-2.4').Detail | Should -Match 'not established'
        }
        It 'phishing to Junk is still the Gap' {
            Exo @{ AntiSpamPolicies = @(Spam -Action 'MoveToJmf' -Tag 'AdminOnlyAccessPolicy'); AntiSpamRules = @()
                   SectionStatus = @{ AntiSpamPolicies = 'Collected'; QuarantinePolicies = 'Collected' }; QuarantinePolicies = @() }
            (Verdict 'Test-TPControlDefenderQuarantine' 'DEF-2.4').State | Should -Be 'Gap'
        }
    }

    Context 'EXO-11.2 journal rules are advisory' {
        It 'names every enabled rule and its destination, and never scores' {
            Exo @{ JournalRules = @(@{ Name = 'Archive'; Enabled = $true; Scope = 'Global'; Recipient = ''; JournalEmailAddress = 'journal@archive.example' }
                                    @{ Name = 'Old'; Enabled = $false; Scope = 'External'; Recipient = ''; JournalEmailAddress = 'old@example.net' })
                   SectionStatus = @{ JournalRules = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOJournalRules' 'EXO-11.2'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Manual review required'
            $f.Detail | Should -Match 'journal@archive\.example'
            $f.Detail | Should -Not -Match 'old@example\.net' -Because 'a disabled rule copies nothing'
        }
        It 'no enabled rule says so, still without a verdict' {
            Exo @{ JournalRules = @(); SectionStatus = @{ JournalRules = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOJournalRules' 'EXO-11.2'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'No enabled journal rule'
        }
        It 'an unread rule list is not "no rules"' {
            Exo @{ JournalRules = @(); SectionStatus = @{ JournalRules = 'Failed' } }
            $f = Verdict 'Test-TPControlEXOJournalRules' 'EXO-11.2'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Not -Match 'No enabled journal rule'
            $f.Detail | Should -Match 'not read'
        }
        It 'a rule whose Enabled flag was not returned is listed as unknown' {
            Exo @{ JournalRules = @(@{ Name = 'Maybe'; Enabled = $null; Scope = 'Global'; Recipient = ''; JournalEmailAddress = 'm@example.net' })
                   SectionStatus = @{ JournalRules = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOJournalRules' 'EXO-11.2'
            $f.Detail | Should -Match 'Maybe'
            $f.Detail | Should -Not -Match 'No enabled journal rule'
        }
    }

    Context 'EXO-11.1 audited mailbox actions' {
        It 'a read that returned no mailbox is not assessed, never Satisfied (was: Satisfied with 0 of 0)' {
            Exo @{ MailboxAuditActions = @{ MailboxesRead = 0; ManagedCount = 0; Cap = 5000; Truncated = $false; Customized = @() }
                   SectionStatus = @{ MailboxAuditActions = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOMailboxAuditActions' 'EXO-11.1'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'no user or shared mailbox'
        }
        It 'every mailbox Microsoft-managed is Satisfied' {
            Exo @{ MailboxAuditActions = @{ MailboxesRead = 40; ManagedCount = 40; Cap = 5000; Truncated = $false; Customized = @() }
                   SectionStatus = @{ MailboxAuditActions = 'Collected' } }
            (Verdict 'Test-TPControlEXOMailboxAuditActions' 'EXO-11.1').State | Should -Be 'Satisfied'
        }
        It 'a customized sign-in type that still includes every default action passes' {
            Exo @{ MailboxAuditActions = @{ MailboxesRead = 2; ManagedCount = 1; Cap = 5000; Truncated = $false
                     Customized = @(@{ Mailbox = 'b@contoso.com'; DefaultAuditSetRead = $true; DefaultAuditSet = @('Admin','Owner')
                                       AuditAdmin = @('Update'); AuditDelegate = @($script:DelegateDefault + 'FolderBind'); AuditOwner = @() }) }
                   SectionStatus = @{ MailboxAuditActions = 'Collected' } }
            (Verdict 'Test-TPControlEXOMailboxAuditActions' 'EXO-11.1').State | Should -Be 'Satisfied'
        }
        It 'a customized sign-in type missing a default action is the Gap, naming the mailbox and the actions' {
            Exo @{ MailboxAuditActions = @{ MailboxesRead = 2; ManagedCount = 1; Cap = 5000; Truncated = $false
                     Customized = @(@{ Mailbox = 'b@contoso.com'; DefaultAuditSetRead = $true; DefaultAuditSet = @('Admin','Owner')
                                       AuditAdmin = @(); AuditDelegate = @('SendAs'); AuditOwner = @() }) }
                   SectionStatus = @{ MailboxAuditActions = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOMailboxAuditActions' 'EXO-11.1'
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'b@contoso\.com'
            $f.Detail | Should -Match 'UpdateInboxRules'
            $f.Detail | Should -Match 'Delegate'
        }
        It 'an omitted DefaultAuditSet is judged by the action lists alone' {
            Exo @{ MailboxAuditActions = @{ MailboxesRead = 1; ManagedCount = 0; Cap = 5000; Truncated = $false
                     Customized = @(@{ Mailbox = 'c@contoso.com'; DefaultAuditSetRead = $false; DefaultAuditSet = @()
                                       AuditAdmin = $script:AdminDefault; AuditDelegate = $script:DelegateDefault; AuditOwner = $script:OwnerDefault }) }
                   SectionStatus = @{ MailboxAuditActions = 'Collected' } }
            (Verdict 'Test-TPControlEXOMailboxAuditActions' 'EXO-11.1').State | Should -Be 'Satisfied'
        }
        It 'an action list that was not returned is unknown: not assessed when nothing else falls short' {
            Exo @{ MailboxAuditActions = @{ MailboxesRead = 1; ManagedCount = 0; Cap = 5000; Truncated = $false
                     Customized = @(@{ Mailbox = 'e@contoso.com'; DefaultAuditSetRead = $true; DefaultAuditSet = @('Admin','Owner')
                                       AuditAdmin = $null; AuditDelegate = $null; AuditOwner = $null }) }
                   SectionStatus = @{ MailboxAuditActions = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOMailboxAuditActions' 'EXO-11.1'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'e@contoso\.com'
        }
        It 'a truncated read with no shortfall is not assessed, never a pass' {
            Exo @{ MailboxAuditActions = @{ MailboxesRead = 5000; ManagedCount = 5000; Cap = 5000; Truncated = $true; Customized = @() }
                   SectionStatus = @{ MailboxAuditActions = 'Truncated' } }
            $f = Verdict 'Test-TPControlEXOMailboxAuditActions' 'EXO-11.1'
            $f.State | Should -Be 'NotApplicable'
            $f.Detail | Should -Match '5000'
        }
        It 'a truncated read with a shortfall is still the Gap, and says the read was partial' {
            Exo @{ MailboxAuditActions = @{ MailboxesRead = 5000; ManagedCount = 4999; Cap = 5000; Truncated = $true
                     Customized = @(@{ Mailbox = 'b@contoso.com'; DefaultAuditSetRead = $true; DefaultAuditSet = @(); AuditAdmin = @(); AuditDelegate = @(); AuditOwner = @() }) }
                   SectionStatus = @{ MailboxAuditActions = 'Truncated' } }
            $f = Verdict 'Test-TPControlEXOMailboxAuditActions' 'EXO-11.1'
            $f.State | Should -Be 'Gap'
            $f.Detail | Should -Match 'first 5000'
        }
        It 'a failed read is not assessed' {
            Exo @{ SectionStatus = @{ MailboxAuditActions = 'Failed' } }
            (Verdict 'Test-TPControlEXOMailboxAuditActions' 'EXO-11.1').State | Should -Be 'NotApplicable'
        }
        It 'a results file from before the read is not assessed' {
            Exo @{ SectionStatus = @{ AntiSpamPolicies = 'Collected' } }
            (Verdict 'Test-TPControlEXOMailboxAuditActions' 'EXO-11.1').State | Should -Be 'NotApplicable'
        }
    }
}
