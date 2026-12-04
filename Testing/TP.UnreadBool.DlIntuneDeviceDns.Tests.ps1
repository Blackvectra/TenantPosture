#Requires -Version 7.6
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
#
# TP.UnreadBool.DlIntuneDeviceDns.Tests.ps1
# TenantPosture
#
# Purpose: Pins the boolean reads the 2026-11-30 bool-default review changed in the
#          endpoint ingest (DEV-*), the Intune device-compliance collector and the
#          distribution-list scan (DL-*): an omitted or unreadable boolean is $null
#          ("not read"), never the passing value and never "off", and the string
#          'False' is false where a [bool] cast read it as true. Each case names the
#          old behavior.
#   1. Device-Compliance: an Elevated the result file did not record is $null, not
#      "ran without administrative rights"; ElevatedCount counts $true only, and the
#      run summary counts $false only.
#   2. Intune-DeviceCompliance: platformBlocked / personalDeviceEnrollmentBlocked
#      omitted are $null in EnrollmentConfig[].Restrictions, and text is read as text.
#   3. EXO-DistributionLists collector: IsDefault (connection filter and anti-spam
#      policies) and HasExceptions (anti-spam rules) are tri-state.
#   4. Test-TPDistributionLists: an unrecorded ListsTruncated / MembersTruncated is not
#      "every list" / "every member", and an anti-spam policy that did not return
#      IsDefault is neither judged nor skipped as bypassing nothing.
#
# Data keys: Device-Compliance, Intune-DeviceCompliance, EXO-DistributionLists,
#            EXO-ConnectionFilter (set here as fixtures or by the collectors under test).
# Graph scopes / cmdlets: none. Invoke-TPGraphRequest and the Exchange Get-* cmdlets
#            are stand-ins injected into module scope, fed raw shapes with the
#            property OMITTED, never set to a derived value.

Describe 'Unread booleans: endpoint ingest, Intune enrollment restrictions and the distribution-list scan' {

    BeforeAll {
        $script:Root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Mod = Get-Module 'TenantPosture'

        # Stand-ins placed in MODULE scope, where the collectors resolve them.
        # The body is re-created from its AST inside the module, so it runs in module scope (its $script: is the module's).
        function script:Inject { param([string] $Name, [scriptblock] $Body)
            & $script:Mod { param($n, $b) Set-Item -Path "function:script:$n" -Value $b.Ast.GetScriptBlock() } $Name $Body }
        # Unqualified 'function:' inside the module scope: 'function:script:X' silently removes nothing.
        function script:Remove { param([string] $Name)
            & $script:Mod { param($n) Remove-Item -Path "function:$n" -ErrorAction SilentlyContinue } $Name }
        function script:IsFalse { param($Value) ($Value -is [bool]) -and ($Value -eq $false) }
        function script:F { param([string] $Id, [string] $Instance = '*')
            @(Get-TPFindings | Where-Object { $_.ControlId -eq $Id -and [string]$_.Instance -like $Instance }) }
    }
    BeforeEach { Clear-TPState }
    AfterAll {
        Clear-TPState
        Remove-Module 'TenantPosture' -Force -ErrorAction SilentlyContinue
    }

    # ═════════════════════════════════════════════════════════════════════════════
    Context '1. Device-Compliance: Elevated' {

        BeforeAll {
            $script:Tmp = Join-Path ([IO.Path]::GetTempPath()) ('tp-ub-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
            New-Item -ItemType Directory -Force -Path $script:Tmp | Out-Null
            # A result file as the endpoint script writes it; -OmitElevated drops the field the way an
            # older or foreign writer would.
            function script:DeviceFile {
                param([string] $Folder, [string] $Hostname, [string] $Serial, $Elevated, [switch] $OmitElevated, [hashtable] $Results)
                $checks = @(foreach ($k in $Results.Keys) { [ordered]@{ Id = $k; Result = $Results[$k]; Observed = 'obs'; Detail = '' } })
                $doc = [ordered]@{ Schema = 'tp-device-compliance/1.0'; ScriptVersion = '1.0.0'; CollectedAt = (Get-Date).ToUniversalTime().ToString('o') }
                if (-not $OmitElevated) { $doc.Elevated = $Elevated }
                $doc.Device = [ordered]@{ Hostname = $Hostname; Serial = $Serial; OSCaption = 'Windows 11 Pro'; OSBuild = '22631'; JoinType = 'EntraJoined' }
                $doc.Checks = $checks
                [System.IO.File]::WriteAllText((Join-Path $Folder "$Hostname.json"), ($doc | ConvertTo-Json -Depth 6), [System.Text.UTF8Encoding]::new($false))
            }
            function script:NewFolder { param([string] $Name)
                $d = Join-Path $script:Tmp $Name; New-Item -ItemType Directory -Force -Path $d | Out-Null; $d }
        }
        AfterAll { Remove-Item -LiteralPath $script:Tmp -Recurse -Force -ErrorAction SilentlyContinue }

        It 'stores an omitted Elevated as $null and the string False as $false (was: $false "not elevated" and $true "elevated")' {
            $d = NewFolder 'shape'
            DeviceFile -Folder $d -Hostname 'OMIT' -Serial 'S1' -OmitElevated -Results @{ 'DEV-2.1' = 'Pass' }
            DeviceFile -Folder $d -Hostname 'TEXT' -Serial 'S2' -Elevated 'False' -Results @{ 'DEV-2.1' = 'Pass' }
            DeviceFile -Folder $d -Hostname 'YES' -Serial 'S3' -Elevated $true -Results @{ 'DEV-2.1' = 'Pass' }
            Invoke-TPCollectDeviceCompliance -ResultsPath $d
            $raw = Get-TPRawData -Key 'Device-Compliance'
            $by = @{}; foreach ($x in $raw.Data.Devices) { $by[[string]$x.Hostname] = $x }
            $by['OMIT'].Contains('Elevated') | Should -BeTrue -Because 'the field is kept, holding "not read"'
            ($null -eq $by['OMIT'].Elevated) | Should -BeTrue -Because 'a file that did not record elevation is not a non-elevated run'
            (IsFalse $by['TEXT'].Elevated) | Should -BeTrue -Because "[bool]'False' is `$true"
            $by['YES'].Elevated | Should -BeTrue
            $raw.Data.ElevatedCount | Should -Be 1 -Because 'only a recorded $true is an elevated run'
        }

        It 'does not say the collector ran without administrative rights when the file did not record it (was: it did)' {
            $d = NewFolder 'eval-omit'
            DeviceFile -Folder $d -Hostname 'A' -Serial 'S1' -OmitElevated -Results @{ 'DEV-1.1' = 'NotAssessed' }
            Invoke-TPCollectDeviceCompliance -ResultsPath $d
            Test-TPControlDevice
            $f = @(F 'DEV-1.1')[0]
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Not -Match 'ran without administrative rights'
            $f.Detail | Should -Match 'whether the collector had administrative rights was not recorded on 1 device'
        }

        It 'reads the string False as a non-elevated run and says so (was: read as elevated, so the reason was missing)' {
            $d = NewFolder 'eval-text'
            DeviceFile -Folder $d -Hostname 'A' -Serial 'S1' -Elevated 'False' -Results @{ 'DEV-1.1' = 'NotAssessed' }
            Invoke-TPCollectDeviceCompliance -ResultsPath $d
            Test-TPControlDevice
            $f = @(F 'DEV-1.1')[0]
            $f.Detail | Should -Match 'ran without administrative rights on 1 device'
            $f.Detail | Should -Not -Match 'was not recorded'
        }

        It 'the run summary counts devices with Elevated = $false, not DeviceCount - ElevatedCount (was: an unrecorded value counted as non-elevated)' {
            # The summary line is in the collect phase (Lib/Invoke-TPCollectPhase.ps1).
            $path = Join-Path $script:Root 'Lib' 'Invoke-TPCollectPhase.ps1'
            $tok = $null; $err = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tok, [ref]$err)
            $assign = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$ne' }, $true)
            $assign | Should -Not -BeNullOrEmpty
            $sb = [scriptblock]::Create("param(`$devRaw) $($assign.Right.Extent.Text)")
            $devRaw = @{ Success = $true; Data = @{ DeviceCount = 3; ElevatedCount = 1
                Devices = @([ordered]@{ Hostname = 'A'; Elevated = $null }, [ordered]@{ Hostname = 'B'; Elevated = $false }, [ordered]@{ Hostname = 'C'; Elevated = $true }) } }
            (& $sb $devRaw) | Should -Be 1
        }
    }

    # ═════════════════════════════════════════════════════════════════════════════
    Context '2. Intune-DeviceCompliance: enrollment restriction flags' {

        BeforeAll {
            & $script:Mod { Set-Item -Path 'function:script:Invoke-TPGraphRequest' -Value {
                param([string] $Uri, [string] $Method = 'GET', $Headers, $Body, [string] $OutputType = 'HashTable')
                foreach ($k in $script:UbGraph.Keys) { if ($Uri -match $k) { return @{ value = @($script:UbGraph[$k]) } } }
                return @{ value = @() }
            } }
        }

        It 'stores an omitted platformBlocked / personalDeviceEnrollmentBlocked as $null and reads True / False text (was: $false "not blocked", and ''False'' read as blocked)' {
            $multi = @{ '@odata.type' = '#microsoft.graph.deviceEnrollmentPlatformRestrictionsConfiguration'; id = 'tid_CustomRestriction'; displayName = 'Custom'; priority = 1
                        windowsRestriction = @{ platformBlocked = 'False' }
                        iosRestriction     = @{ platformBlocked = $true; personalDeviceEnrollmentBlocked = 'True' } }
            $single = @{ '@odata.type' = '#microsoft.graph.deviceEnrollmentPlatformRestrictionConfiguration'; id = 'tid_AndroidRestriction'; displayName = 'Android'; priority = 2
                         platformType = 'android'; platformRestriction = @{ personalDeviceEnrollmentBlocked = $false } }
            & $script:Mod { param($g) $script:UbGraph = $g } @{ 'deviceEnrollmentConfigurations' = @($multi, $single) }
            Invoke-TPCollectIntuneDeviceCompliance | Out-Null
            $raw = Get-TPRawData -Key 'Intune-DeviceCompliance'
            $cfg = @{}; foreach ($e in @($raw.Data.EnrollmentConfig)) { $cfg[[string]$e.Id] = $e }
            $win = @($cfg['tid_CustomRestriction'].Restrictions | Where-Object { $_.Platform -eq 'windows' })[0]
            (IsFalse $win.PlatformBlocked) | Should -BeTrue -Because "[bool]'False' is `$true"
            ($null -eq $win.PersonalBlocked) | Should -BeTrue -Because 'Graph did not return the flag: not read, never "not blocked"'
            $ios = @($cfg['tid_CustomRestriction'].Restrictions | Where-Object { $_.Platform -eq 'ios' })[0]
            $ios.PlatformBlocked | Should -BeTrue
            $ios.PersonalBlocked | Should -BeTrue
            $and = @($cfg['tid_AndroidRestriction'].Restrictions)[0]
            $and.Platform | Should -Be 'android'
            ($null -eq $and.PlatformBlocked) | Should -BeTrue
            (IsFalse $and.PersonalBlocked) | Should -BeTrue
        }
    }

    # ═════════════════════════════════════════════════════════════════════════════
    Context '3. EXO-DistributionLists collector: IsDefault and HasExceptions' {

        BeforeAll {
            $script:ExoStubs = [ordered]@{
                'Get-AcceptedDomain'                 = { foreach ($d in @('contoso.com', 'contoso.onmicrosoft.com')) { [pscustomobject]@{ DomainName = $d } } }
                'Get-DistributionGroup'              = { }
                'Get-DynamicDistributionGroup'       = { }
                'Get-DistributionGroupMember'        = { param($Identity, $ResultSize) }
                'Get-DynamicDistributionGroupMember' = { param($Identity, $ResultSize) }
                'Get-TransportRule'                  = { }
                'Get-HostedConnectionFilterPolicy'   = { foreach ($x in $script:UbExo.ConnFilter) { $x } }
                'Get-HostedContentFilterPolicy'      = { foreach ($x in $script:UbExo.AntiSpam) { $x } }
                'Get-HostedContentFilterRule'        = { foreach ($x in $script:UbExo.AntiSpamRules) { $x } }
            }
            function script:Use-Exo { param([hashtable] $S)
                $d = @{ ConnFilter = @(); AntiSpam = @(); AntiSpamRules = @() }
                foreach ($k in $S.Keys) { $d[$k] = $S[$k] }
                & $script:Mod { param($s) $script:UbExo = $s } $d
                foreach ($n in $script:ExoStubs.Keys) { Inject $n $script:ExoStubs[$n] }
            }
        }
        AfterEach { foreach ($n in $script:ExoStubs.Keys) { Remove $n } }

        It 'reads IsDefault and HasExceptions as text, and keeps an omitted or unreadable value $null (was: omitted IsDefault $false, ''False'' $true; HasExceptions $null or ''False'' $true)' {
            Use-Exo @{
                ConnFilter = @([pscustomobject]@{ Name = 'Default'; IsDefault = $true; IPAllowList = @() }
                               [pscustomobject]@{ Name = 'Text'; IsDefault = 'False'; IPAllowList = @() }
                               [pscustomobject]@{ Name = 'NoFlag'; IPAllowList = @() })
                AntiSpam = @([pscustomobject]@{ Name = 'Default'; IsDefault = 'True'; AllowedSenders = @(); AllowedSenderDomains = @() }
                             [pscustomobject]@{ Name = 'Text'; IsDefault = 'False'; AllowedSenders = @(); AllowedSenderDomains = @() }
                             [pscustomobject]@{ Name = 'NoFlag'; AllowedSenders = @(); AllowedSenderDomains = @() })
                AntiSpamRules = @([pscustomobject]@{ Name = 'r-text'; HostedContentFilterPolicy = 'Text'; State = 'Enabled'; HasExceptions = 'False' }
                                  [pscustomobject]@{ Name = 'r-null'; HostedContentFilterPolicy = 'Text'; State = 'Enabled'; HasExceptions = $null }
                                  [pscustomobject]@{ Name = 'r-computed'; HostedContentFilterPolicy = 'Text'; State = 'Enabled'; ExceptIfSentTo = @('boss@contoso.com') }) }
            $r = Invoke-TPCollectDistributionLists -ThrottleBaseDelaySeconds 0
            $r.Data.SectionStatus.ConnectionFilter | Should -Be 'Collected'
            $r.Data.SectionStatus.AntiSpam | Should -Be 'Collected'
            $cf = @{}; foreach ($x in $r.Data.BypassInputs.ConnectionFilter) { $cf[[string]$x.Name] = $x }
            $cf['Default'].IsDefault | Should -BeTrue
            (IsFalse $cf['Text'].IsDefault) | Should -BeTrue -Because "[bool]'False' is `$true"
            ($null -eq $cf['NoFlag'].IsDefault) | Should -BeTrue -Because 'Exchange did not return it: not read, never "not the default"'
            $as = @{}; foreach ($x in $r.Data.BypassInputs.AntiSpamPolicies) { $as[[string]$x.Name] = $x }
            $as['Default'].IsDefault | Should -BeTrue
            (IsFalse $as['Text'].IsDefault) | Should -BeTrue
            ($null -eq $as['NoFlag'].IsDefault) | Should -BeTrue
            $ru = @{}; foreach ($x in $r.Data.BypassInputs.AntiSpamRules) { $ru[[string]$x.Name] = $x }
            (IsFalse $ru['r-text'].HasExceptions) | Should -BeTrue -Because "[bool]'False' is `$true"
            ($null -eq $ru['r-null'].HasExceptions) | Should -BeTrue -Because 'a present but empty value is not read, and was $true'
            $ru['r-computed'].HasExceptions | Should -BeTrue -Because 'computed from ExceptIf* when HasExceptions is absent, unchanged'
        }

        It 'reads IsDefault the same way from a reused EXO-ConnectionFilter' {
            Use-Exo @{}
            Set-TPRawData -Key 'EXO-ConnectionFilter' -Data @{ CollectorId = 'EXO-ConnectionFilter'; Success = $true
                Data = @{ ConnectionFilter = @(@{ Name = 'Text'; IsDefault = 'False'; IPAllowList = @() }, @{ Name = 'NoFlag'; IPAllowList = @() }) } }
            $r = Invoke-TPCollectDistributionLists -ThrottleBaseDelaySeconds 0
            $r.Data.BypassInputs.Source.ConnectionFilter | Should -Be 'Reused EXO-ConnectionFilter'
            $cf = @{}; foreach ($x in $r.Data.BypassInputs.ConnectionFilter) { $cf[[string]$x.Name] = $x }
            (IsFalse $cf['Text'].IsDefault) | Should -BeTrue
            ($null -eq $cf['NoFlag'].IsDefault) | Should -BeTrue
        }
    }

    # ═════════════════════════════════════════════════════════════════════════════
    Context '4. Test-TPDistributionLists: truncation and IsDefault not read' {

        BeforeAll {
            # The EXO-DistributionLists shape the collector writes, every section collected.
            function script:DlRaw {
                param([object[]] $Lists = @(), [hashtable] $Limits = @{ MaxMembersPerList = 500; MaxLists = 5000; ListsSeen = 0; ListsTruncated = $false },
                      [object[]] $AntiSpam = @(), [object[]] $AntiSpamRules = @())
                [ordered]@{ CollectorId = 'EXO-DistributionLists'; CollectedAt = '2026-11-30T00:00:00Z'; Success = $true
                    Data = @{
                        Lists = @($Lists); AcceptedDomains = @('contoso.com', 'contoso.onmicrosoft.com')
                        BypassInputs = @{ TransportRules = @(); ConnectionFilter = @(); AntiSpamPolicies = @($AntiSpam); AntiSpamRules = @($AntiSpamRules); AntiSpamRulesRead = $true }
                        Limits = $Limits
                        SectionStatus = @{ Lists = 'Collected'; DynamicLists = 'Collected'; Members = 'Collected'; AcceptedDomains = 'Collected'
                                           TransportRules = 'Collected'; ConnectionFilter = 'Collected'; AntiSpam = 'Collected' } } }
            }
            # One list row as the collector writes it; -Omit drops a field.
            function script:DlRow { param([string] $Name, [int] $Count, [hashtable] $With = @{}, [string[]] $Omit = @())
                $o = [ordered]@{ Name = $Name; DisplayName = $Name; PrimarySmtpAddress = "$($Name.ToLowerInvariant())@contoso.com"; Kind = 'Distribution'
                    Owners = @('Owner One'); OwnerCount = 1; OwnersKnown = $true; RequireSenderAuthenticationEnabled = $true; AllowedSenders = @(); AllowedSendersKnown = $true
                    ModerationEnabled = $false; ModeratedBy = @(); ModeratedByKnown = $true; MemberJoinRestriction = 'Closed'; MemberDepartRestriction = 'Closed'
                    MemberStatus = 'Collected'; MemberCount = $Count; MembersTruncated = $false; ExternalMemberCount = 0; UnresolvedMemberCount = 0; Members = @() }
                foreach ($k in $With.Keys) { $o[$k] = $With[$k] }
                foreach ($k in $Omit) { $o.Remove($k) }
                $o }
            $script:Approved = {
                [ordered]@{ DmarcReportingAddresses = @(); CommonAttachmentFileTypes = @(); PriorityUsers = @(); RequiredConditionalAccessTemplates = @()
                            DistributionListMaxMembers = @('50'); DistributionListMemberJoinRestriction = @('Closed', 'ApprovalRequired') } }
            function script:TenantDl11 { @(F 'DL-1.1' | Where-Object { -not [string]$_.Instance }) }
        }

        It 'DL-1.1: an unrecorded ListsTruncated is not a complete inventory (was: "Exchange returned no distribution list")' {
            Set-TPRawData -Key 'EXO-DistributionLists' -Data (DlRaw -Limits @{ MaxMembersPerList = 500; MaxLists = 5000; ListsSeen = 0 })
            Test-TPDistributionLists
            $t = @(TenantDl11)
            $t.Count | Should -Be 1
            $t[0].State  | Should -Be 'NotApplicable'
            $t[0].Detail | Should -Match 'Limits\.ListsTruncated, was not recorded'
            $t[0].Detail | Should -Not -Match 'Exchange returned no distribution list'
        }

        It 'DL-1.1: an unrecorded ListsTruncated is named even when lists were read (was: no tenant-level limitation)' {
            Set-TPRawData -Key 'EXO-DistributionLists' -Data (DlRaw -Lists @(DlRow 'Sales' 3) -Limits @{ MaxMembersPerList = 500; MaxLists = 5000; ListsSeen = 1 })
            Test-TPDistributionLists
            @(TenantDl11).Count | Should -Be 1
            (@(TenantDl11)[0]).Detail | Should -Match 'was not recorded'
            (@(F 'DL-1.1' 'sales@*')[0]).State | Should -Be 'Satisfied' -Because 'a list that was read is still judged on what was read'
        }

        It 'DL-1.1: ListsTruncated as the string False is not truncation (was: [bool] read it as "lists beyond the first N")' {
            Set-TPRawData -Key 'EXO-DistributionLists' -Data (DlRaw -Limits @{ MaxMembersPerList = 500; MaxLists = 5000; ListsSeen = 0; ListsTruncated = 'False' })
            Test-TPDistributionLists
            $t = @(TenantDl11)
            $t.Count | Should -Be 1
            $t[0].Detail | Should -Match 'Exchange returned no distribution list'
            $t[0].Detail | Should -Not -Match 'lists beyond the first'
        }

        It 'DL-2.4: an unrecorded MembersTruncated under the cap is not assessed (was: Satisfied)' {
            Mock -ModuleName 'TenantPosture' Get-TPStandards -MockWith { & $script:Approved }
            Set-TPRawData -Key 'EXO-DistributionLists' -Data (DlRaw -Lists @(DlRow 'Cut' 10 -Omit 'MembersTruncated') -Limits @{ MaxMembersPerList = 500; MaxLists = 5000; ListsSeen = 1; ListsTruncated = $false })
            Test-TPDistributionLists
            $f = @(F 'DL-2.4' 'cut@*')[0]
            $f.State  | Should -Be 'NotApplicable'
            $f.Detail | Should -Match 'MembersTruncated not read'
        }

        It 'DL-2.4: an unrecorded MembersTruncated over the cap is still a Gap, without claiming "more than"' {
            Mock -ModuleName 'TenantPosture' Get-TPStandards -MockWith { & $script:Approved }
            Set-TPRawData -Key 'EXO-DistributionLists' -Data (DlRaw -Lists @(DlRow 'Big' 60 -Omit 'MembersTruncated') -Limits @{ MaxMembersPerList = 500; MaxLists = 5000; ListsSeen = 1; ListsTruncated = $false })
            Test-TPDistributionLists
            $f = @(F 'DL-2.4' 'big@*')[0]
            $f.State | Should -Be 'Gap'
            $f.CurrentValue | Should -Be '60 member(s)'
        }

        It 'DL-2.4: MembersTruncated as the string False is a complete read (was: [bool] read it as truncated, so not assessed)' {
            Mock -ModuleName 'TenantPosture' Get-TPStandards -MockWith { & $script:Approved }
            Set-TPRawData -Key 'EXO-DistributionLists' -Data (DlRaw -Lists @(DlRow 'Small' 10 -With @{ MembersTruncated = 'False' }) -Limits @{ MaxMembersPerList = 500; MaxLists = 5000; ListsSeen = 1; ListsTruncated = $false })
            Test-TPDistributionLists
            (@(F 'DL-2.4' 'small@*')[0]).State | Should -Be 'Satisfied'
        }

        # IsDefault not read is decided once, in Get-TPInForcePolicies: a policy no rule names is kept
        # in force as the possible default unless another policy of the kind is read as the default.
        It 'DL-3.3: allow entries on a policy that did not return IsDefault, with no policy read as the default, are judged (was: skipped, Satisfied)' {
            Set-TPRawData -Key 'EXO-DistributionLists' -Data (DlRaw -AntiSpam @(
                @{ Name = 'Mystery'; AllowedSenders = @('a@partner.example'); AllowedSenderDomains = @() }))
            Test-TPDistributionLists
            $f = @(F 'DL-3.3')[0]
            $f.State  | Should -Be 'Gap'
            $f.Detail | Should -Match "policy 'Mystery'"
        }

        It 'DL-3.3: a policy that did not return IsDefault is not the default when another policy is read as the default (bypasses nothing)' {
            Set-TPRawData -Key 'EXO-DistributionLists' -Data (DlRaw -AntiSpam @(
                @{ Name = 'Default'; IsDefault = $true; AllowedSenders = @(); AllowedSenderDomains = @() }
                @{ Name = 'Mystery'; AllowedSenders = @('a@partner.example'); AllowedSenderDomains = @() }))
            Test-TPDistributionLists
            (@(F 'DL-3.3')[0]).State | Should -Be 'Satisfied'
        }

        It 'DL-3.3: a policy with IsDefault $false and no enabled rule still bypasses nothing (Satisfied, unchanged)' {
            Set-TPRawData -Key 'EXO-DistributionLists' -Data (DlRaw -AntiSpam @(
                @{ Name = 'Default'; IsDefault = $true; AllowedSenders = @(); AllowedSenderDomains = @() }
                @{ Name = 'Unused'; IsDefault = $false; AllowedSenders = @('a@partner.example'); AllowedSenderDomains = @() }))
            Test-TPDistributionLists
            (@(F 'DL-3.3')[0]).State | Should -Be 'Satisfied'
        }

        It 'DL-3.3: an entry on the default policy is a Gap; an unread-IsDefault policy beside it is not judged' {
            Set-TPRawData -Key 'EXO-DistributionLists' -Data (DlRaw -AntiSpam @(
                @{ Name = 'Default'; IsDefault = $true; AllowedSenders = @(); AllowedSenderDomains = @('x.example') }
                @{ Name = 'Mystery'; AllowedSenders = @('a@partner.example'); AllowedSenderDomains = @() }))
            Test-TPDistributionLists
            $f = @(F 'DL-3.3')[0]
            $f.State | Should -Be 'Gap'
            @($f.AffectedObjects).Count | Should -Be 1 -Because 'Mystery cannot be the default policy, so it applies to nobody'
        }

        It 'DL-3.4: an own-domain entry on a policy that did not return IsDefault, with no policy read as the default, is judged (was: Satisfied)' {
            Set-TPRawData -Key 'EXO-DistributionLists' -Data (DlRaw -AntiSpam @(
                @{ Name = 'Mystery'; AllowedSenders = @(); AllowedSenderDomains = @('contoso.com') }))
            Test-TPDistributionLists
            $f = @(F 'DL-3.4')[0]
            $f.State  | Should -Be 'Partial'
            $f.Detail | Should -Match 'contoso\.com'
        }
    }
}
