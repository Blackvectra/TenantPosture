#Requires -Version 7.6
#
# TP.UnreadBool.Exchange.Tests.ps1
# TenantPosture
#
# Pins the boolean reads of the Exchange collectors (EXO-MailboxConfig,
# EXO-ConnectionFilter, EXO-Inventory) and of the EXO, mail flow and
# recoverability evaluators to the tri-state rule (CLAUDE.md honesty principles
# 1, 2, 6 and 9): a value that was not read is unknown ($null), never the
# passing value and never "off", and a string 'False' is $false, where a [bool]
# cast read it as $true. Each case names the old behavior.
#
# Data keys: EXO-MailboxConfig, EXO-ConnectionFilter, EXO-Inventory,
#            Defender-Policies, Purview.
# Collector cases inject cmdlet stand-ins into module scope and feed raw cmdlet
# shapes with the property OMITTED, never set to $null.

Describe 'Exchange boolean reads: a value not read is unknown' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'
        function script:Raw { param([hashtable] $Data) [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-11-30T00:00:00Z'; Success = $true; Data = $Data } }
        function script:Verdict { param([string] $Fn, [string] $Cid) & $Fn 3>$null | Out-Null; @(Get-TPFindings | Where-Object { $_.ControlId -eq $Cid })[0] }
        # The stand-in is unbound from this file (Ast.GetScriptBlock) so it runs in
        # module scope and reads the module's $script: variables.
        function script:Inject { param([string] $Name, [scriptblock] $Body)
            & $script:Mod { param($n, $b) Set-Item -Path "function:script:$n" -Value $b.Ast.GetScriptBlock() } $Name $Body }
        function script:Remove { param([string] $Name)
            & $script:Mod { param($n) Remove-Item -Path "function:$n" -ErrorAction SilentlyContinue } $Name }
        function script:Exo { param([hashtable] $Data) Set-TPRawData -Key 'EXO-MailboxConfig' -Data (Raw $Data) }
        function script:Inv { param([hashtable] $Data) Set-TPRawData -Key 'EXO-Inventory' -Data (Raw $Data) }
        function script:AntiPhish { param([object[]] $Policies, [object[]] $Rules = @())
            Set-TPRawData -Key 'Defender-Policies' -Data (Raw @{ AntiPhishing = @{ Available = $true; Policies = @($Policies); Rules = @($Rules) } }) }
        # The completed-sweep shape the inventory collector always writes.
        $script:Swept = @{ MailboxesScanned = 10; ScanLimitReached = $false; MailboxesRuleScanFailed = 0 }
    }
    BeforeEach { Clear-TPState }
    AfterAll   { Clear-TPState }

    Context 'EXO-MailboxConfig and EXO-ConnectionFilter collectors store an unread flag as $null' {
        It 'TransportConfig AutoForwardEnabled not returned is $null (was: $true); a string False is $false' {
            Inject 'Get-TransportConfig' { [pscustomobject]@{ SmtpClientAuthenticationDisabled = $true } }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.SectionStatus.TransportConfig | Should -Be 'Collected'
                $null -eq $r.Data.TransportConfig.AutoForwardEnabled | Should -BeTrue
            } finally { Remove 'Get-TransportConfig' }
            Inject 'Get-TransportConfig' { [pscustomobject]@{ SmtpClientAuthenticationDisabled = $true; AutoForwardEnabled = 'False' } }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.TransportConfig.AutoForwardEnabled | Should -BeFalse
                $null -eq $r.Data.TransportConfig.AutoForwardEnabled | Should -BeFalse
            } finally { Remove 'Get-TransportConfig' }
        }
        It 'Remote domain AutoForwardEnabled not returned is $null (was: $false, "forwarding blocked"); a string False is $false' {
            Inject 'Get-RemoteDomain' { @([pscustomobject]@{ DomainName = '*'; Name = 'Default' }
                                          [pscustomobject]@{ DomainName = 'fabrikam.com'; Name = 'Partner'; AutoForwardEnabled = 'False' }) }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.SectionStatus.RemoteDomains | Should -Be 'Collected'
                $default = @($r.Data.RemoteDomains | Where-Object { $_.IsDefault })[0]
                $partner = @($r.Data.RemoteDomains | Where-Object { -not $_.IsDefault })[0]
                $null -eq $default.AutoForwardEnabled | Should -BeTrue -Because 'a value Exchange did not return is not read, never "forwarding off"'
                $partner.AutoForwardEnabled | Should -BeFalse
                $null -eq $partner.AutoForwardEnabled | Should -BeFalse
            } finally { Remove 'Get-RemoteDomain' }
        }
        It 'outbound spam IsDefault and NotifyOutboundSpam are tri-state (was: a string False read as True, an omitted NotifyOutboundSpam stored $false)' {
            Inject 'Get-HostedOutboundSpamFilterPolicy' {
                [pscustomobject]@{ Name = 'Custom'; IsDefault = 'False'; Enabled = $true; AutoForwardingMode = 'Off' }
                [pscustomobject]@{ Name = 'Default'; IsDefault = $true; Enabled = $true; AutoForwardingMode = 'Off'; NotifyOutboundSpam = 'False' } }
            Inject 'Get-HostedOutboundSpamFilterRule' { @() }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.SectionStatus.OutboundSpamPolicies | Should -Be 'Collected'
                $custom = $r.Data.OutboundSpamPolicies[0]; $default = $r.Data.OutboundSpamPolicies[1]
                $custom.IsDefault | Should -BeFalse -Because "[bool]'False' is `$true, which made a custom policy the default"
                $null -eq $custom.IsDefault | Should -BeFalse
                $null -eq $custom.NotifyOutboundSpam | Should -BeTrue
                $custom.NotifyOutboundSpamReturned | Should -BeFalse
                $default.NotifyOutboundSpam | Should -BeFalse
                $null -eq $default.NotifyOutboundSpam | Should -BeFalse
                $default.NotifyOutboundSpamReturned | Should -BeTrue
            } finally { Remove 'Get-HostedOutboundSpamFilterPolicy'; Remove 'Get-HostedOutboundSpamFilterRule' }
        }
        It 'a sampled mailbox AuditEnabled not returned is $null and AllEnabled is not claimed (was: $false and "mixed")' {
            Inject 'Get-Mailbox' { param($RecipientTypeDetails, $ResultSize, [Parameter(ValueFromRemainingArguments)] $Rest)
                [pscustomobject]@{ AuditLogAgeLimit = '90.00:00:00' }
                [pscustomobject]@{ AuditEnabled = $true; AuditLogAgeLimit = '90.00:00:00' } }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $s = $r.Data.MailboxAuditSummary.SampleMailboxAudit
                $null -eq $s.AuditEnabled | Should -BeTrue
                $null -eq $s.AllEnabled   | Should -BeTrue
            } finally { Remove 'Get-Mailbox' }
        }
        It 'a sampled mailbox AuditEnabled of string False makes AllEnabled $false (was: counted as enabled)' {
            Inject 'Get-Mailbox' { param($RecipientTypeDetails, $ResultSize, [Parameter(ValueFromRemainingArguments)] $Rest)
                [pscustomobject]@{ AuditEnabled = 'True'; AuditLogAgeLimit = '90.00:00:00' }
                [pscustomobject]@{ AuditEnabled = 'False'; AuditLogAgeLimit = '90.00:00:00' } }
            try {
                $s = (Invoke-TPCollectEXOMailboxConfig 3>$null).Data.MailboxAuditSummary.SampleMailboxAudit
                $s.AuditEnabled | Should -BeTrue
                $s.AllEnabled   | Should -BeFalse
                $null -eq $s.AllEnabled | Should -BeFalse
            } finally { Remove 'Get-Mailbox' }
        }
        It 'DKIM Enabled not returned is $null (was: $false, "not signing"); a string False is $false (was: $true)' {
            Inject 'Get-DkimSigningConfig' {
                [pscustomobject]@{ Domain = 'contoso.com'; Status = 'Valid' }
                [pscustomobject]@{ Domain = 'fabrikam.com'; Enabled = 'False'; Status = 'Valid' } }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.SectionStatus.DkimSigningConfigs | Should -Be 'Collected'
                $null -eq $r.Data.DkimSigningConfigs[0].Enabled | Should -BeTrue
                $r.Data.DkimSigningConfigs[1].Enabled | Should -BeFalse
                $null -eq $r.Data.DkimSigningConfigs[1].Enabled | Should -BeFalse
            } finally { Remove 'Get-DkimSigningConfig' }
        }
        It 'anti-phish EnableExternalSenderTag not returned is $null (was: $false)' {
            Inject 'Get-AntiPhishPolicy' {
                [pscustomobject]@{ Name = 'Default'; IsDefault = $true; Enabled = $true; EnableTargetedUserProtection = $false
                    EnableOrganizationDomainsProtection = $false; EnableMailboxIntelligence = $true; EnableMailboxIntelligenceProtection = $false
                    HonorDmarcPolicy = $true; TargetedUsersToProtect = @(); TargetedDomainsToProtect = @() } }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.SectionStatus.AntiPhishPolicies | Should -Be 'Collected'
                $null -eq $r.Data.AntiPhishPolicies[0].EnableExternalSenderTag | Should -BeTrue
            } finally { Remove 'Get-AntiPhishPolicy' }
        }
        It 'anti-spam IsDefault is tri-state: a string False is $false (was: $true), an omitted one $null (was: $false)' {
            Inject 'Get-HostedContentFilterPolicy' {
                [pscustomobject]@{ Name = 'Custom'; IsDefault = 'False' }
                [pscustomobject]@{ Name = 'Unflagged' } }
            Inject 'Get-HostedContentFilterRule' { @() }
            try {
                $r = Invoke-TPCollectEXOMailboxConfig 3>$null
                $r.Data.SectionStatus.AntiSpamPolicies | Should -Be 'Collected'
                $r.Data.AntiSpamPolicies[0].IsDefault | Should -BeFalse
                $null -eq $r.Data.AntiSpamPolicies[0].IsDefault | Should -BeFalse
                $null -eq $r.Data.AntiSpamPolicies[1].IsDefault | Should -BeTrue
            } finally { Remove 'Get-HostedContentFilterPolicy'; Remove 'Get-HostedContentFilterRule' }
        }
        It 'a connection filter policy returned with IsDefault False is not the default, so EXO-3.1 is not assessed (was: taken as the default and judged)' {
            Mock -ModuleName 'TenantPosture' Get-TPExoCommand { [pscustomobject]@{ Command = $null; Source = 'ExchangeOnline' } }
            Mock -ModuleName 'TenantPosture' Get-TPExoCommand -ParameterFilter { $Name -eq 'Get-HostedConnectionFilterPolicy' } {
                [pscustomobject]@{ Command = { [pscustomobject]@{ Name = 'Custom'; IsDefault = 'False'; EnableSafeList = $false; IPAllowList = @() } }; Source = 'ExchangeOnline' } }
            $r = Invoke-TPCollectEXOConnectionFilter
            $r.Data.ConnectionFilter[0].IsDefault | Should -BeFalse
            $null -eq $r.Data.ConnectionFilter[0].IsDefault | Should -BeFalse
            $f = Verdict 'Test-TPControlEXOConnectionFilter' 'EXO-3.1'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'No default connection filter'
        }
    }

    Context 'EXO-Inventory collector stores an unread flag as unknown' {
        It 'shared mailbox license flags of string False are not a license signal (was: Probable), nor is an omitted flag' {
            Inject 'Get-Mailbox' { param($RecipientTypeDetails, $ResultSize, $Identity, [Parameter(ValueFromRemainingArguments)] $Rest)
                if ($RecipientTypeDetails -eq 'SharedMailbox') { @($script:SharedMbx) } else { @() } }
            try {
                & $script:Mod { $script:SharedMbx = @(
                    [pscustomobject]@{ DisplayName = 'Info'; PrimarySmtpAddress = 'info@contoso.com'; Guid = 'g1'; UserPrincipalName = 'info@contoso.com'; LicenseReconciliationNeeded = 'False'; SkuAssigned = 'False' }
                    [pscustomobject]@{ DisplayName = 'HR'; PrimarySmtpAddress = 'hr@contoso.com'; Guid = 'g2'; UserPrincipalName = 'hr@contoso.com' }) }
                $r = Invoke-TPCollectEXOInventory 3>$null
                $r.Data.SectionStatus.SharedMailboxes | Should -Be 'Collected'
                @($r.Data.SharedMailboxSignIn).Count | Should -Be 0
                @($r.Data.SharedMailboxUnconfirmed).Count | Should -Be 2 -Because 'neither was read from Entra'
                & $script:Mod { $script:SharedMbx = @([pscustomobject]@{ DisplayName = 'Info'; PrimarySmtpAddress = 'info@contoso.com'; Guid = 'g1'; UserPrincipalName = 'info@contoso.com'; SkuAssigned = 'True' }) }
                $r = Invoke-TPCollectEXOInventory 3>$null
                @($r.Data.SharedMailboxSignIn)[0].SignInState | Should -Be 'Probable'
            } finally { Remove 'Get-Mailbox' }
        }
        It 'an audit bypass association without AuditBypassEnabled is counted unread, not audited (was: dropped); a string False is no bypass' {
            Inject 'Get-MailboxAuditBypassAssociation' { param($ResultSize, [Parameter(ValueFromRemainingArguments)] $Rest)
                [pscustomobject]@{ Name = 'svc-unread'; Identity = 'svc-unread' }
                [pscustomobject]@{ Name = 'user1'; Identity = 'user1'; AuditBypassEnabled = 'False' }
                [pscustomobject]@{ Name = 'svc-bypass'; Identity = 'svc-bypass'; AuditBypassEnabled = 'True' } }
            try {
                $r = Invoke-TPCollectEXOInventory 3>$null
                $r.Data.SectionStatus.AuditBypassAccounts | Should -Be 'Collected'
                @($r.Data.AuditBypassAccounts | ForEach-Object { $_.Name }) | Should -Be @('svc-bypass')
                $r.Data.AuditBypassUnreadCount | Should -Be 1
                @($r.Data.AuditBypassUnread)[0].Name | Should -Be 'svc-unread'
            } finally { Remove 'Get-MailboxAuditBypassAssociation' }
        }
        It 'a mailbox whose LitigationHoldEnabled was not returned is counted unread, not unprotected (was: WithoutHold)' {
            Inject 'Get-AcceptedDomain' { [pscustomobject]@{ DomainName = 'contoso.com' } }
            Inject 'Get-OrganizationConfig' { [pscustomobject]@{ InPlaceHolds = @() } }
            Inject 'Get-Mailbox' { param([Parameter(ValueFromRemainingArguments)] $Rest)
                [pscustomobject]@{ UserPrincipalName = 'a@contoso.com'; DisplayName = 'A'; RecipientTypeDetails = 'UserMailbox'; InPlaceHolds = @(); RetainDeletedItemsFor = '30.00:00:00' }
                [pscustomobject]@{ UserPrincipalName = 'b@contoso.com'; DisplayName = 'B'; RecipientTypeDetails = 'UserMailbox'; LitigationHoldEnabled = 'False'; InPlaceHolds = @(); RetainDeletedItemsFor = '30.00:00:00' }
                [pscustomobject]@{ UserPrincipalName = 'c@contoso.com'; DisplayName = 'C'; RecipientTypeDetails = 'UserMailbox'; LitigationHoldEnabled = $true; InPlaceHolds = @(); RetainDeletedItemsFor = '30.00:00:00' } }
            try {
                $rec = (Invoke-TPCollectEXOInventory 3>$null).Data.MailboxRecoverability
                $rec.TotalMailboxes  | Should -Be 3
                $rec.WithoutHold     | Should -Be 1
                $rec.WithoutHoldSample[0].UPN | Should -Be 'b@contoso.com'
                $rec.HoldUnreadCount | Should -Be 1
                $rec.HoldUnreadSample[0].UPN | Should -Be 'a@contoso.com'
                $rec.WithHold        | Should -Be 1
            } finally { Remove 'Get-AcceptedDomain'; Remove 'Get-OrganizationConfig'; Remove 'Get-Mailbox' }
        }
        It 'a tenant allow/block entry whose expiry was not read stores NoExpiration $null (was: $false, "expires")' {
            Mock -ModuleName 'TenantPosture' Get-TPExoCommand -MockWith { [pscustomobject]@{ Command = $null; Source = 'ExchangeOnline' } }
            Mock -ModuleName 'TenantPosture' Get-TPExoCommand -ParameterFilter { $Name -eq 'Get-TenantAllowBlockListItems' } -MockWith {
                [pscustomobject]@{ Command = {
                    param($ListType, [switch]$Allow, [switch]$Block, [switch]$NoExpiration)
                    if ($NoExpiration) { throw 'A parameter cannot be found that matches parameter name ''NoExpiration''.' }
                    if ($ListType -ne 'Sender') { return @() }
                    if ($Allow) { return @([pscustomobject]@{ Value = 'allow.example'; ExpirationDate = $null; Notes = '' }) }
                    @([pscustomobject]@{ Value = 'block-unread.example'; Notes = '' }, [pscustomobject]@{ Value = 'block-str.example'; NoExpiration = 'False'; Notes = '' })
                }; Source = 'ExchangeOnline' } }
            Mock -ModuleName 'TenantPosture' Get-TPExoCommand -ParameterFilter { $Name -eq 'Get-TenantAllowBlockListSpoofItems' } -MockWith { [pscustomobject]@{ Command = { @() }; Source = 'ExchangeOnline' } }
            $rows = @((Invoke-TPCollectEXOInventory 3>$null).Data.TenantAllowBlockList)
            $allow = @($rows | Where-Object { $_.Value -eq 'allow.example' })[0]
            $allow.ExpiryRead | Should -BeFalse
            $null -eq $allow.NoExpiration | Should -BeTrue
            $null -eq @($rows | Where-Object { $_.Value -eq 'block-unread.example' })[0].NoExpiration | Should -BeTrue
            $str = @($rows | Where-Object { $_.Value -eq 'block-str.example' })[0].NoExpiration
            $str | Should -BeFalse
            $null -eq $str | Should -BeFalse
        }
    }

    Context 'EXO-1.3 external auto-forwarding' {
        It 'the default remote domain AutoForwardEnabled not read: still a Gap on the policies, but no claim that the remote domain allows forwarding (was: "allows it")' {
            Exo @{ OutboundSpamPolicies = @(@{ Name = 'Default'; IsDefault = $true; AutoForwardingMode = 'On' }); OutboundSpamRules = @()
                RemoteDomains = @(@{ IsDefault = $true; DomainName = '*' })
                SectionStatus = @{ OutboundSpamPolicies = 'Collected'; RemoteDomains = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOAutoForward' 'EXO-1.3'
            $f.State  | Should -Be 'Gap' -Because 'no outbound spam policy in force blocks forwarding, which was read'
            $f.Detail | Should -Match 'Whether the default remote domain blocks it was not read'
            $f.Detail | Should -Not -Match 'the default remote domain allows it'
        }
        It 'a string False on the default remote domain is a block, so Partial (was: read as True, Gap)' {
            Exo @{ OutboundSpamPolicies = @(@{ Name = 'Default'; IsDefault = $true; AutoForwardingMode = 'On' }); OutboundSpamRules = @()
                RemoteDomains = @(@{ IsDefault = $true; DomainName = '*'; AutoForwardEnabled = 'False' })
                SectionStatus = @{ OutboundSpamPolicies = 'Collected'; RemoteDomains = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOAutoForward' 'EXO-1.3'
            $f.State        | Should -Be 'Partial'
            $f.CurrentValue | Should -Match 'AutoForwardEnabled = False'
        }
        It 'a Partial with the default remote domain unread says "not read" (was: AutoForwardEnabled = True)' {
            Exo @{ OutboundSpamPolicies = @(@{ Name = 'Default'; IsDefault = $true; AutoForwardingMode = 'Off' }, @{ Name = 'Finance'; IsDefault = $false; AutoForwardingMode = 'On' })
                OutboundSpamRules = @(@{ Name = 'Finance'; HostedOutboundSpamFilterPolicy = 'Finance'; State = 'Enabled' })
                RemoteDomains = @(@{ IsDefault = $true; DomainName = '*' })
                SectionStatus = @{ OutboundSpamPolicies = 'Collected'; RemoteDomains = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOAutoForward' 'EXO-1.3'
            $f.State        | Should -Be 'Partial'
            $f.CurrentValue | Should -Match 'AutoForwardEnabled = not read'
        }
        It 'a named remote domain read as string False is not listed as allowing forwarding (was: listed); one not read is named as not read' {
            Exo @{ OutboundSpamPolicies = @(@{ Name = 'Default'; IsDefault = $true; AutoForwardingMode = 'Off' }); OutboundSpamRules = @()
                RemoteDomains = @(@{ IsDefault = $true; DomainName = '*'; AutoForwardEnabled = $false }
                                  @{ IsDefault = $false; DomainName = 'a.example'; AutoForwardEnabled = 'False' }
                                  @{ IsDefault = $false; DomainName = 'b.example' })
                SectionStatus = @{ OutboundSpamPolicies = 'Collected'; RemoteDomains = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOAutoForward' 'EXO-1.3'
            $f.State  | Should -Be 'Satisfied'
            $f.Detail | Should -Not -Match 'explicitly allow forwarding'
            $f.Detail | Should -Match 'AutoForwardEnabled was not read for remote domain\(s\): b\.example'
        }
    }

    Context 'EXO-1.4 DKIM' {
        BeforeAll {
            function script:Dkim { param([object[]] $Configs)
                Exo @{ DkimSigningConfigs = @($Configs); AcceptedDomains = @(@($Configs) | ForEach-Object { @{ DomainName = $_.Domain } })
                    SectionStatus = @{ DkimSigningConfigs = 'Collected'; AcceptedDomains = 'Collected' } } }
        }
        It 'Enabled not read, Status Valid, is not assessed (was: Gap "not signing")' {
            Dkim @(@{ Domain = 'contoso.com'; Status = 'Valid'; Selector1KeySize = 2048 })
            $f = Verdict 'Test-TPControlEXODKIM' 'EXO-1.4'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Enabled setting \(Get-DkimSigningConfig\) was not read for contoso\.com'
        }
        It 'Enabled of string False is not signing (was: read as enabled, Satisfied)' {
            Dkim @(@{ Domain = 'contoso.com'; Enabled = 'False'; Status = 'Valid'; Selector1KeySize = 2048 })
            (Verdict 'Test-TPControlEXODKIM' 'EXO-1.4').State | Should -Be 'Gap'
        }
        It 'a domain read as not signing is still the Gap beside one not read, which is named and not counted' {
            Dkim @(@{ Domain = 'contoso.com'; Enabled = $false; Status = 'Valid'; Selector1KeySize = 2048 }, @{ Domain = 'fabrikam.com'; Status = 'Valid'; Selector1KeySize = 2048 })
            $f = Verdict 'Test-TPControlEXODKIM' 'EXO-1.4'
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'whose Enabled setting was read: contoso\.com'
            $f.Detail | Should -Match 'not read for fabrikam\.com; not judged'
        }
    }

    Context 'EXO-1.7 HonorDmarcPolicy' {
        It 'not read on the only policy in force is not assessed (was: Gap)' {
            AntiPhish @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $true })
            $f = Verdict 'Test-TPControlEXOHonorDMARC' 'EXO-1.7'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'HonorDmarcPolicy was not read for Office365 AntiPhish Default'
        }
        It 'a string False is a Gap whose value reads False (was: the value displayed "HonorDmarcPolicy = True")' {
            AntiPhish @(@{ Name = 'Office365 AntiPhish Default'; IsDefault = $true; HonorDmarcPolicy = 'False' })
            $f = Verdict 'Test-TPControlEXOHonorDMARC' 'EXO-1.7'
            $f.State        | Should -Be 'Gap'
            $f.CurrentValue | Should -Match 'HonorDmarcPolicy = False'
        }
        It 'a policy read as False is still the Gap; the one not read is named and not counted' {
            AntiPhish @(@{ Name = 'Default'; IsDefault = $true; HonorDmarcPolicy = $false }, @{ Name = 'Exec'; IsDefault = $false }) `
                      @(@{ Name = 'Exec rule'; AntiPhishPolicy = 'Exec'; State = 'Enabled'; Priority = 0 })
            $f = Verdict 'Test-TPControlEXOHonorDMARC' 'EXO-1.7'
            $f.State        | Should -Be 'Gap'
            $f.CurrentValue | Should -Not -Match 'Exec'
            $f.Detail       | Should -Match 'HonorDmarcPolicy was not read for Exec; not counted'
        }
    }

    Context 'EXO-3.2 context: notification and alert flags' {
        It 'NotifyOutboundSpam not read is named, and an alert policy whose Disabled flag was not read is not called enabled (was: "is enabled")' {
            Exo @{ OutboundSpamPolicies = @(@{ Name = 'Default'; IsDefault = $true; RecipientLimitExternalPerHour = 500; RecipientLimitInternalPerHour = 1000; RecipientLimitPerDay = 1000; ActionWhenThresholdReached = 'BlockUser' })
                OutboundSpamRules = @(); SectionStatus = @{ OutboundSpamPolicies = 'Collected' } }
            Set-TPRawData -Key 'Purview' -Data (Raw @{ ProtectionAlerts = @(@{ Name = 'User restricted from sending email' }); SectionStatus = @{ ProtectionAlerts = 'Collected' } })
            $f = Verdict 'Test-TPControlEXOOutboundLimits' 'EXO-3.2'
            $f.State  | Should -Be 'Satisfied' -Because 'the context is not part of the verdict'
            $f.Detail | Should -Match "alert policy 'User restricted from sending email' was found, but whether it is enabled was not read"
            $f.Detail | Should -Not -Match 'is enabled;|is enabled\.'
            $f.Detail | Should -Match 'NotifyOutboundSpam was not read on Default'
        }
    }

    Context 'EXO-5.2 priority account protection' {
        It 'EnableTargetedUserProtection not read on a policy that lists users with an action is not assessed (was: Gap)' {
            AntiPhish @(@{ Name = 'Default'; IsDefault = $true; TargetedUsersToProtect = @('CEO;ceo@contoso.com'); TargetedUserProtectionAction = 'Quarantine' })
            $f = Verdict 'Test-TPControlEXOPriorityAccountProtection' 'EXO-5.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'EnableTargetedUserProtection was not read for Default'
        }
        It 'a string False is still the Gap' {
            AntiPhish @(@{ Name = 'Default'; IsDefault = $true; EnableTargetedUserProtection = 'False'; TargetedUsersToProtect = @('CEO;ceo@contoso.com'); TargetedUserProtectionAction = 'Quarantine' })
            (Verdict 'Test-TPControlEXOPriorityAccountProtection' 'EXO-5.2').State | Should -Be 'Gap'
        }
    }

    Context 'EXO-7.1 / EXO-7.2 forwarding' {
        It 'EXO-7.1: a forwarding row with no classification recorded is not assessed (was: Satisfied, "all to accepted domains")' {
            Inv @{ ForwardingMailboxes = @(@{ UPN = 'a@contoso.com'; ForwardingAddress = 'smtp:x@elsewhere.example' }); SectionStatus = @{ ForwardingMailboxes = 'Collected' } }
            (Verdict 'Test-TPControlEXOMailboxForwarding' 'EXO-7.1').State | Should -Be 'NotApplicable'
        }
        It 'EXO-7.2: a sweep whose scan-limit flag was not recorded is not clean (was: Satisfied)' {
            Inv @{ InboxRulesForwarding = @(); UnparseableRules = @(); Stats = @{ MailboxesScanned = 10 }; SectionStatus = @{ InboxRulesForwarding = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOInboxRulesForwarding' 'EXO-7.2'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'Stats\.ScanLimitReached not read'
        }
        It 'EXO-7.2: the same sweep with the flag read as False stays Satisfied' {
            Inv @{ InboxRulesForwarding = @(); UnparseableRules = @(); Stats = $script:Swept; SectionStatus = @{ InboxRulesForwarding = 'Collected' } }
            (Verdict 'Test-TPControlEXOInboxRulesForwarding' 'EXO-7.2').State | Should -Be 'Satisfied'
        }
        It 'EXO-7.2: a non-external rule whose IsUnresolved was not recorded is a blind spot (was: Satisfied, "every recipient resolved")' {
            Inv @{ UnparseableRules = @(); Stats = $script:Swept; SectionStatus = @{ InboxRulesForwarding = 'Collected' }
                InboxRulesForwarding = @(@{ Mailbox = 'a@contoso.com'; RuleName = 'Old'; Enabled = $true; IsExternal = $false; ExternalRecipients = @() }) }
            (Verdict 'Test-TPControlEXOInboxRulesForwarding' 'EXO-7.2').State | Should -Be 'NotApplicable'
        }
        It 'EXO-7.2: an external rule whose Enabled flag was not read is not counted enabled (was: "1 enabled")' {
            Inv @{ UnparseableRules = @(); Stats = $script:Swept; SectionStatus = @{ InboxRulesForwarding = 'Collected' }
                InboxRulesForwarding = @(@{ Mailbox = 'a@contoso.com'; RuleName = 'x'; IsExternal = $true; IsUnresolved = $false; ExternalRecipients = @('e@evil.example') }) }
            $f = Verdict 'Test-TPControlEXOInboxRulesForwarding' 'EXO-7.2'
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match '\(0 enabled, 1 with enabled state not read\)'
        }
        It 'EXO-7.2: an orphaned rule whose Enabled flag was not read is named as not read, never as enabled (was: "1 enabled", Enabled = True)' {
            Inv @{ UnparseableRules = @(); Stats = $script:Swept; SectionStatus = @{ InboxRulesForwarding = 'Collected' }
                InboxRulesForwarding = @(@{ Mailbox = 'a@contoso.com'; RuleName = 'Old feed'; IsExternal = $false; IsUnresolved = $false; IsOrphaned = $true
                    ExternalRecipients = @(); UnresolvedRecipients = @(); OrphanedRecipients = @('"Gone" [EX:/o=x/cn=gone]') }) }
            $f = Verdict 'Test-TPControlEXOInboxRulesForwarding' 'EXO-7.2'
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match '\(0 enabled, 1 with enabled state not read\)'
            $f.Detail | Should -Match "'Old feed' \(enabled state not read\) forwards to Gone"
            @($f.AffectedObjects)[0].Enabled | Should -Be 'not read'
        }
        It 'EXO-7.2: an orphaned rule whose IsExternal was not recorded is not an orphaned-only rule; it stays a blind spot' {
            Inv @{ UnparseableRules = @(); Stats = $script:Swept; SectionStatus = @{ InboxRulesForwarding = 'Collected' }
                InboxRulesForwarding = @(@{ Mailbox = 'a@contoso.com'; RuleName = 'Old feed'; Enabled = $true; IsUnresolved = $false; IsOrphaned = $true
                    ExternalRecipients = @(); UnresolvedRecipients = @(); OrphanedRecipients = @('"Gone" [EX:/o=x/cn=gone]') }) }
            (Verdict 'Test-TPControlEXOInboxRulesForwarding' 'EXO-7.2').State | Should -Be 'NotApplicable'
        }
    }

    Context 'EXO-1.1 / EXO-6.3 / EXO-7.3 audit bypass associations not read' {
        BeforeEach {
            Exo @{ OrganizationConfig = @{ AuditDisabled = $false }; SectionStatus = @{ OrganizationConfig = 'Collected' } }
        }
        It 'no bypass read but one association unread is not assessed (was: Satisfied)' {
            Inv @{ AuditBypassAccounts = @(); AuditBypassUnreadCount = 1; AuditBypassUnread = @(@{ Name = 'svc-unread'; Identity = 'svc-unread' })
                SectionStatus = @{ AuditBypassAccounts = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOAuditDisabledMailboxes' 'EXO-7.3'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'AuditBypassEnabled was not returned for 1 association\(s\) \(svc-unread\)'
            (Verdict 'Test-TPControlInventoryMailboxAuditDisabled' 'EXO-6.3').State | Should -Be 'NotApplicable'
            (Verdict 'Test-TPControlEXOMailboxAudit' 'EXO-1.1').State | Should -Be 'NotApplicable'
        }
        It 'a bypass read beside an unread association is the Gap, naming the unread one' {
            Inv @{ AuditBypassAccounts = @(@{ Name = 'svc-bypass'; Identity = 'svc-bypass' }); AuditBypassUnreadCount = 1; AuditBypassUnread = @(@{ Name = 'svc-unread' })
                SectionStatus = @{ AuditBypassAccounts = 'Collected' } }
            $f = Verdict 'Test-TPControlEXOAuditDisabledMailboxes' 'EXO-7.3'
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'not returned for 1 further association\(s\) \(svc-unread\); not counted'
            (Verdict 'Test-TPControlEXOMailboxAudit' 'EXO-1.1').Detail | Should -Match 'svc-unread'
        }
        It 'a results file without the unread count keeps its previous reading' {
            Inv @{ AuditBypassAccounts = @(); SectionStatus = @{ AuditBypassAccounts = 'Collected' } }
            (Verdict 'Test-TPControlEXOAuditDisabledMailboxes' 'EXO-7.3').State | Should -Be 'Satisfied'
        }
    }

    Context 'DEF-5.1 tenant allow list expiry' {
        It 'an allow entry whose NoExpiration was not read is not assessed (was: Satisfied, "expires")' {
            Inv @{ TenantAllowBlockList = @(@{ ListType = 'Sender'; Action = 'Allow'; Value = 'v.example'; ExpiryRead = $true }); SectionStatus = @{ TenantAllowBlockList = 'Collected' } }
            (Verdict 'Test-TPControlDefenderTenantAllowBlockList' 'DEF-5.1').State | Should -Be 'NotApplicable'
        }
        It 'an ExpiryRead of string False is not read (was: [bool] read it as True and judged the entry a permanent Gap)' {
            Inv @{ TenantAllowBlockList = @(@{ ListType = 'Sender'; Action = 'Allow'; Value = 'v.example'; ExpiryRead = 'False'; NoExpiration = $true }); SectionStatus = @{ TenantAllowBlockList = 'Collected' } }
            (Verdict 'Test-TPControlDefenderTenantAllowBlockList' 'DEF-5.1').State | Should -Be 'NotApplicable'
        }
        It 'an entry read as never expiring is still the Gap' {
            Inv @{ TenantAllowBlockList = @(@{ ListType = 'Sender'; Action = 'Allow'; Value = 'v.example'; ExpiryRead = $true; NoExpiration = $true }); SectionStatus = @{ TenantAllowBlockList = 'Collected' } }
            (Verdict 'Test-TPControlDefenderTenantAllowBlockList' 'DEF-5.1').State | Should -Be 'Gap'
        }
    }

    Context 'EXO-9.1 / EXO-9.2 hold coverage' {
        BeforeAll {
            function script:Rec { param([hashtable] $Rec) Inv @{ MailboxRecoverability = $Rec; SectionStatus = @{ MailboxRecoverability = 'Collected' } } }
        }
        It 'EXO-9.1: OrgHoldsRead not recorded, with mailboxes holding nothing of their own, is not assessed (was: Gap)' {
            Rec @{ TotalMailboxes = 2; WithHold = 1; WithoutHold = 1; WithoutHoldSample = @(@{ UPN = 'b@contoso.com' }) }
            $f = Verdict 'Test-TPControlEXOMailboxHoldCoverage' 'EXO-9.1'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'not recorded as read'
        }
        It 'EXO-9.1: a mailbox whose litigation hold was not read is not counted as held (was: Satisfied for the shape)' {
            Rec @{ TotalMailboxes = 2; OrgHoldsRead = $true; WithHold = 1; WithoutHold = 0; WithoutHoldSample = @(); HoldUnreadCount = 1; HoldUnreadSample = @(@{ UPN = 'a@contoso.com' }) }
            $f = Verdict 'Test-TPControlEXOMailboxHoldCoverage' 'EXO-9.1'
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'LitigationHoldEnabled was not read'
        }
        It 'EXO-9.1: mailboxes without a hold are still the Gap, with the unread ones named and not counted' {
            Rec @{ TotalMailboxes = 3; OrgHoldsRead = $true; WithHold = 0; WithoutHold = 2; WithoutHoldSample = @(@{ UPN = 'b@contoso.com' }, @{ UPN = 'c@contoso.com' }); HoldUnreadCount = 1 }
            $f = Verdict 'Test-TPControlEXOMailboxHoldCoverage' 'EXO-9.1'
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match 'not read for 1 further mailbox\(es\)'
        }
        It 'EXO-9.2: with OrgHoldsRead not recorded the finding does not claim every mailbox is held (was: "Every mailbox is also under a hold")' {
            Rec @{ TotalMailboxes = 2; WithHold = 2; WithoutHold = 0; ShortRetentionCount = 2; ShortRetentionSample = @(); MinRetentionDays = 14 }
            $f = Verdict 'Test-TPControlEXODeletedItemRetention' 'EXO-9.2'
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Not -Match 'Every mailbox is also under a hold'
        }
    }
}
