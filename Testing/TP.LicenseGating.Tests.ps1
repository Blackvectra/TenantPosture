#Requires -Version 7.6
#
# TP.LicenseGating.Tests.ps1
# TenantPosture
#
# The scoring rule (owner's decision, 2026-09-25):
#   - Licensed but not configured -> Gap. No half credit for what is not there.
#   - Not licensed               -> not scored; reported as "requires <license>"
#                                   (an upgrade opportunity, not a deduction).
#   - Partial only for configuration that is genuinely part-way.
#
# Before this, only three Defender evaluators routed unlicensed controls out
# of the score; every other unlicensed control scored a Gap and was docked
# while ALSO being listed as a license gap. And the license profile read
# Microsoft 365 Business STANDARD (skuPartNumber O365_BUSINESS_PREMIUM) as
# Business Premium, while E3 tenants failed "Business Premium or E3+".

Describe 'License gating and the not-configured rule' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop

        # Service plans from Microsoft's licensing reference.
        $script:BusinessStandard = @(@{ SkuPartNumber = 'O365_BUSINESS_PREMIUM'; ServicePlans = @('EXCHANGE_S_STANDARD','INTUNE_O365','TEAMS1','SHAREPOINTSTANDARD','RMS_S_BASIC') })
        $script:BusinessPremium  = @(@{ SkuPartNumber = 'SPB'; ServicePlans = @('AAD_PREMIUM','INTUNE_A','ATP_ENTERPRISE','MDE_SMB','MFA_PREMIUM') })
        $script:O365E3           = @(@{ SkuPartNumber = 'ENTERPRISEPACK'; ServicePlans = @('EXCHANGE_S_ENTERPRISE','SHAREPOINTENTERPRISE','TEAMS1') })

        function script:Profile($skus) { Get-TPTenantLicenseProfile -SubscribedSkus $skus }
        function script:Add-F([string]$Cid, [string]$State, [string]$Detail = 'Nothing configured.') {
            Add-TPFinding -ControlId $Cid -State $State -Category 'Identity' -Title "$Cid title" -Severity 'High' -Detail $Detail
        }
        function script:One([string]$Cid) { @(Get-TPFindings | Where-Object ControlId -eq $Cid)[0] }
    }

    BeforeEach { Clear-TPState }

    Context 'license profile' {
        It 'Business Standard (O365_BUSINESS_PREMIUM) is NOT Business Premium' {
            $p = Profile $script:BusinessStandard
            $p.HasBusinessPremium | Should -BeFalse
            $p.HasEntraP1         | Should -BeFalse
            $p.HasIntune          | Should -BeFalse
            $p.TierLabel          | Should -Be 'Microsoft 365 Business Standard'
            Test-TPLicenseRequirementMet -LicenseRequirement 'M365 Business Premium or Entra ID P1' -LicenseProfile $p | Should -BeFalse
        }
        It 'Business Premium without Teams is Business Premium' {
            (Profile @(@{ SkuPartNumber = 'Office_365_w/o_Teams_Bundle_Business_Premium'; ServicePlans = @('AAD_PREMIUM','INTUNE_A') })).HasBusinessPremium | Should -BeTrue
        }
        It 'Office 365 E3 satisfies "M365 Business Premium or E3+" and is labeled Office 365 E3' {
            $p = Profile $script:O365E3
            Test-TPLicenseRequirementMet -LicenseRequirement 'M365 Business Premium or E3+' -LicenseProfile $p | Should -BeTrue
            $p.TierLabel | Should -Be 'Office 365 E3'
        }
    }

    Context 'gating pass' {
        It 'an unlicensed Gap leaves the score and becomes an upgrade opportunity' {
            Add-F 'AAD-3.2' 'Gap' 'PIM is available but no eligible assignments.'   # Entra ID P2
            Add-F 'AAD-1.1' 'Satisfied' 'ok'
            $before = (Get-TPCoverageScore -Findings @(Get-TPFindings)).Score
            (Set-TPLicenseGating -LicenseProfile (Profile $script:BusinessStandard)) | Should -Be 1
            $f = One 'AAD-3.2'
            $f.State        | Should -Be 'NotApplicable'
            $f.Detail       | Should -Match 'upgrade opportunity'
            $f.Detail       | Should -Match 'requires Entra ID P2'
            $f.Detail       | Should -Match 'Result before the license check: Gap'
            $f.CurrentValue | Should -Be 'Requires Entra ID P2 (not licensed)'
            (Get-TPCoverageScore -Findings @(Get-TPFindings)).Score | Should -BeGreaterThan $before
        }

        It 'a licensed Gap stays a Gap — not configured is not partly configured' {
            Add-F 'INT-2.5' 'Gap'    # M365 Business Premium or Intune Plan 1
            Set-TPLicenseGating -LicenseProfile (Profile $script:BusinessPremium) | Out-Null
            (One 'INT-2.5').State | Should -Be 'Gap'
        }

        It 'never moves anything when license data was not collected' {
            Add-F 'AAD-3.2' 'Gap'
            (Set-TPLicenseGating -LicenseProfile (Profile @())) | Should -Be 0
            (One 'AAD-3.2').State | Should -Be 'Gap'
        }

        It 'a configured (passing) control keeps its verdict whatever the license says' {
            Add-F 'AAD-3.2' 'Satisfied' 'ok'
            Set-TPLicenseGating -LicenseProfile (Profile $script:BusinessStandard) | Out-Null
            (One 'AAD-3.2').State | Should -Be 'Satisfied'
        }

        It 'a third-party EDR declaration wins: a Cortex client is not pitched Defender for Endpoint' {
            Add-F 'INT-2.1' 'Gap'
            Set-TPThirdPartyEdr -Product 'Cortex XDR' | Out-Null
            Set-TPLicenseGating -LicenseProfile (Profile $script:BusinessStandard) | Out-Null
            (One 'INT-2.1').Detail | Should -Match '^Third-party EDR declared:'
            (One 'INT-2.1').Detail | Should -Not -Match 'upgrade opportunity'
        }

        It 'the scope section files gated controls as license gated' {
            Add-F 'AAD-3.2' 'Gap'
            Set-TPLicenseGating -LicenseProfile (Profile $script:BusinessStandard) | Out-Null
            $s = Get-TPAssessmentScope -Findings @(Get-TPFindings)
            @($s.LicenceBlocked | ForEach-Object { $_.ControlId }) | Should -Contain 'AAD-3.2'
        }

        It 'works on findings loaded by -FromResults (hashtables)' {
            $loaded = @(@{ ControlId = 'AAD-3.2'; State = 'Gap'; Detail = 'x'; CurrentValue = '' })
            (Set-TPLicenseGating -Findings $loaded -LicenseProfile (Profile $script:BusinessStandard)) | Should -Be 1
            $loaded[0].State | Should -Be 'NotApplicable'
        }
    }

    Context 'not configured scores Gap, not Partial' {
        BeforeAll {
            function script:Bag([hashtable] $Data) {
                [ordered]@{ CollectorId = 'x'; CollectedAt = '2026-09-25T00:00:00Z'; Success = $true; Data = $Data }
            }
        }
        It 'Endpoint DLP (DEF-4.5): none is a Gap, and a policy listing EndpointDevices after other workloads is found' {
            Set-TPRawData -Key 'Purview' -Data (Bag @{ DLPPolicies = @(); SectionStatus = @{ DLPPolicies = 'Collected' } })
            Test-TPControlDefenderEndpointDLP | Out-Null
            (One 'DEF-4.5').State | Should -Be 'Gap'
            Clear-TPState
            # The collector's trimmed projection of Workload 'Exchange, SharePoint, EndpointDevices'. The
            # policy must be enforcing (Mode Enable) with an enabled rule: the Devices label alone is not
            # protection (TP.FalsePassPaths.Tests.ps1).
            Set-TPRawData -Key 'Purview' -Data (Bag @{ DLPPolicies = @(@{ Name = 'p'; Mode = 'Enable'; Workloads = @('Exchange','SharePoint','EndpointDevices') })
                                                        DLPRules = @(@{ Name = 'r'; ParentPolicyName = 'p'; Disabled = $false; BlockAccess = $true; SensitiveInfoTypes = @('Credit Card Number') })
                                                        SectionStatus = @{ DLPPolicies = 'Collected'; DLPRules = 'Collected' } })
            Test-TPControlDefenderEndpointDLP | Out-Null
            (One 'DEF-4.5').State | Should -Be 'Satisfied'
        }
        It 'the Purview collector trims workload names' {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Collectors/Purview/Invoke-TPCollectPurview.ps1') -Raw
            $src | Should -Not -Match "Workloads\s*=\s*if \(\`$_\.Workload\) \{ \(\`$_\.Workload -split ','\) \}"
            $src | Should -Match "-split ',' \| ForEach-Object \{ \`$_\.Trim\(\) \}"
        }
    }

    Context 'the post-evaluation pipeline (Invoke-TPPostEvaluation)' {
        # Both entry-point paths call this one function; the order of the passes
        # is the rule, so it is pinned here by the calls themselves.
        BeforeEach {
            $global:TPPostOrder = [System.Collections.Generic.List[string]]::new()
            Mock -ModuleName TenantPosture Set-TPThirdPartyEdr           { $global:TPPostOrder.Add('Edr'); 2 }
            Mock -ModuleName TenantPosture Set-TPThirdPartyAwareness     { $global:TPPostOrder.Add('Awareness'); 1 }
            Mock -ModuleName TenantPosture Set-TPEmergencyAccessApproval { $global:TPPostOrder.Add('EmergencyAccess'); 3 }
            Mock -ModuleName TenantPosture Set-TPLicenseGating           { $global:TPPostOrder.Add('LicenseGating'); 4 }
            Mock -ModuleName TenantPosture Select-TPSelectedFindings     { $global:TPPostOrder.Add('Selection'); @('DEF-1.2') }
        }
        AfterEach { Remove-Variable -Name TPPostOrder -Scope Global -ErrorAction SilentlyContinue }

        It 'runs the declarations, then emergency access, then license gating, then the selection filter' {
            $r = Invoke-TPPostEvaluation -ThirdPartyEDR 'Cortex XDR' -ThirdPartyAwareness 'KnowBe4' -TenantDomain 'one.example' -SelectedControlIds @('DEF-1.1')
            @($global:TPPostOrder) | Should -Be @('Edr', 'Awareness', 'EmergencyAccess', 'LicenseGating', 'Selection')
            $r.EdrCount             | Should -Be 2
            $r.AwarenessCount       | Should -Be 1
            $r.EmergencyAccessCount | Should -Be 3
            $r.LicenseGatedCount    | Should -Be 4
            @($r.SelectionDropped)  | Should -Be @('DEF-1.2')
            @($r.Messages).Count    | Should -Be 5 -Because 'one sentence per pass that changed something'
            Should -Invoke -ModuleName TenantPosture Set-TPEmergencyAccessApproval -Times 1 -Exactly -ParameterFilter { $TenantDomain -eq 'one.example' }
        }

        It 'skips a declaration that was not made and still applies the approval record and license gating' {
            $r = Invoke-TPPostEvaluation -TenantDomain 'one.example'
            @($global:TPPostOrder) | Should -Be @('EmergencyAccess', 'LicenseGating')
            Should -Invoke -ModuleName TenantPosture Set-TPThirdPartyEdr -Times 0 -Exactly
            Should -Invoke -ModuleName TenantPosture Set-TPThirdPartyAwareness -Times 0 -Exactly
            Should -Invoke -ModuleName TenantPosture Select-TPSelectedFindings -Times 0 -Exactly -Because 'a full run selects nothing'
            $r.EdrCount | Should -Be 0
        }

        It 'on a republish, passes the loaded findings to every pass and never filters by selection' {
            $loaded = @([pscustomobject]@{ ControlId = 'AAD-1.1'; State = 'Gap'; Detail = '' })
            $null = Invoke-TPPostEvaluation -Findings $loaded -ThirdPartyEDR 'Cortex XDR' -ThirdPartyAwareness 'KnowBe4' -TenantDomain 'one.example' -SelectedControlIds @('AAD-1.1')
            foreach ($fn in 'Set-TPThirdPartyEdr', 'Set-TPThirdPartyAwareness', 'Set-TPEmergencyAccessApproval', 'Set-TPLicenseGating') {
                Should -Invoke -ModuleName TenantPosture $fn -Times 1 -Exactly -ParameterFilter { $null -ne $Findings -and @($Findings)[0].ControlId -eq 'AAD-1.1' }
            }
            Should -Invoke -ModuleName TenantPosture Select-TPSelectedFindings -Times 0 -Exactly -Because 'a republished partial file is already filtered'
        }

        It 'on a live run, works on module state: no pass is handed a list' {
            $null = Invoke-TPPostEvaluation -ThirdPartyEDR 'Cortex XDR' -TenantDomain 'one.example'
            Should -Invoke -ModuleName TenantPosture Set-TPLicenseGating -Times 1 -Exactly -ParameterFilter { $null -eq $Findings }
            Should -Invoke -ModuleName TenantPosture Set-TPThirdPartyEdr -Times 1 -Exactly -ParameterFilter { $null -eq $Findings }
        }

        It 'writes nothing to the host: the caller prints the sentences' {
            $src = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Lib/Invoke-TPPostEvaluation.ps1') -Raw
            $src | Should -Not -Match '(?im)^\s*[^#\r\n]*\bWrite-Host\b'
        }

        It 'both entry-point paths call it, and neither calls a pass directly' {
            $entry = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Invoke-TPAssessment.ps1') -Raw
            $entry | Should -Match ([regex]::Escape('Invoke-TPPostEvaluation -Findings $findings'))
            $entry | Should -Match ([regex]::Escape('Invoke-TPPostEvaluation @postParams'))
            foreach ($fn in 'Set-TPThirdPartyEdr -Product', 'Set-TPThirdPartyAwareness -Product', 'Set-TPEmergencyAccessApproval -TenantDomain', 'Set-TPLicenseGating', 'Select-TPSelectedFindings -SelectedControlIds') {
                $entry | Should -Not -Match ([regex]::Escape($fn)) -Because "$fn runs through the pipeline, so its order cannot drift between the paths"
            }
        }
    }

    Context 'one reader of what the passes did (Get-TPFindingAdjustment)' {
        It 'reads license gating''s wrapper, keeping the evaluator''s state and detail' {
            $d = Get-TPFindingAdjustment -Detail "Not scored: this control requires X, which this tenant does not hold — surfaced as a licensing upgrade opportunity, not counted against the score. Result before the license check: Partial — Two of three users registered."
            $d.LicenseGated | Should -BeTrue
            $d.GatedState   | Should -Be 'Partial'
            $d.GatedDetail  | Should -Be 'Two of three users registered.'
        }
        It 'reads an evaluator detail that spans lines whole (the awareness pass once did not)' {
            $d = Get-TPFindingAdjustment -Detail "Not scored: x — surfaced as a licensing upgrade opportunity. Result before the license check: Gap — line one`nline two"
            $d.GatedState  | Should -Be 'Gap'
            $d.GatedDetail | Should -Be "line one`nline two"
        }
        It 'tells an evaluator that gated itself (no wrapper) from license gating' {
            $d = Get-TPFindingAdjustment -Detail 'Defender for Office 365 Plan 1 is not held. Not scored as a gap — surfaced as a licensing upgrade opportunity.'
            $d.LicenseGated | Should -BeTrue
            $d.GatedState   | Should -BeNullOrEmpty
        }
        It 'reads the declarations and the approval only from the start of the detail' {
            (Get-TPFindingAdjustment -Detail 'Third-party EDR declared: endpoint protection ...').ThirdPartyEdr | Should -BeTrue
            (Get-TPFindingAdjustment -Detail 'Policy text that mentions Third-party EDR declared: later').ThirdPartyEdr | Should -BeFalse
            (Get-TPFindingAdjustment -Detail 'Third-party security awareness declared: ...').ThirdPartyAwareness | Should -BeTrue
            (Get-TPFindingAdjustment -Detail 'Approved emergency-access exceptions: one' -State 'Satisfied').EmergencyAccessApproved | Should -BeTrue
            (Get-TPFindingAdjustment -Detail 'Approved emergency-access exceptions: one' -State 'Partial').EmergencyAccessApproved | Should -BeFalse
        }
        It 'reads nothing into an empty or plain detail' {
            $d = Get-TPFindingAdjustment -Finding @{ State = 'Gap'; Detail = 'MFA is not required.' }
            @($d.Values | Where-Object { $_ }) | Should -BeNullOrEmpty
            (Get-TPFindingAdjustment -Finding $null).LicenseGated | Should -BeFalse
        }
        It 'is the only reader: no other module file matches the markers itself' {
            # A private regex is how the readers drifted (one lacked the single-line
            # flag). The writers and this reader may name the markers; nothing else.
            $allowed = 'Lib[\\/](Get-TPFindingAdjustment|Set-TPLicenseGating|Set-TPThirdPartyEdr|Set-TPThirdPartyAwareness|Set-TPEmergencyAccessApproval|Invoke-TPPostEvaluation)\.ps1$'
            $readerRx = "(-match|-like|-notmatch|\.Contains\(|\.StartsWith\()\s*[^\r\n]*(upgrade opportunit|TPUpgradeMarker|Third-party EDR declared|TPThirdPartyEdrMarker|Third-party security awareness declared|TPThirdPartyAwarenessMarker|Result before the license check)"
            $roots = @('Lib', 'Collectors', 'Evaluators', 'Publishers', 'Email-IR', 'Mcp') | ForEach-Object { Join-Path $script:RepoRoot $_ }
            $hits = @(Get-ChildItem -Path $roots -Filter '*.ps1' -Recurse -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -notmatch $allowed } |
                    Select-String -Pattern $readerRx |
                    Where-Object { $_.Line -notmatch '^\s*#' } |
                    ForEach-Object { "$($_.Path):$($_.LineNumber)" })
            $hits | Should -BeNullOrEmpty -Because "read through Get-TPFindingAdjustment instead: $($hits -join ', ')"
        }
    }
}

# One definition of "a saved run's license profile" (CLAUDE.md principle 10).
# Four readers built it from SubscribedSkus on their own and disagreed about an
# AAD-Inventory entry whose Success was false or absent (the prospect snapshot,
# the tenant comparison, both -BaselineResults plans), and two JsonDocument
# readers (the AI use review, the MCP server) checked no Success at all, so one
# results file could be "licensing unknown" in one deliverable and licensed in
# another. Only Get-TPLicenseProfileFromRawData may hand SKUs to the profile.
Describe 'License profile from saved SKUs: one definition' {
    It 'Get-TPTenantLicenseProfile -SubscribedSkus is called only inside Lib/Get-TPTenantLicenseProfile.ps1' {
        $root = Split-Path -Parent $PSScriptRoot
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Include '*.ps1', '*.psm1' |
            Where-Object { $_.FullName -notmatch '[\\/](Testing|\.git|node_modules)[\\/]' })
        $files.Count | Should -BeGreaterThan 50 -Because 'the scan must reach the code'
        $offenders = foreach ($f in $files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $calls = $ast.FindAll({ param($n)
                $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Get-TPTenantLicenseProfile' -and
                @($n.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -like 'Subscribed*' }).Count -gt 0
            }, $true)
            foreach ($c in $calls) {
                $rel = [System.IO.Path]::GetRelativePath($root, $f.FullName) -replace '\\', '/'
                if ($rel -ne 'Lib/Get-TPTenantLicenseProfile.ps1') { "${rel}:$($c.Extent.StartLineNumber)" }
            }
        }
        @($offenders) | Should -BeNullOrEmpty -Because 'a saved run''s licensing is read through Get-TPLicenseProfileFromRawData, which refuses an inventory read that did not succeed'
    }
    It 'the JsonDocument readers apply the same Success rule' {
        $skus = @(@{ SkuPartNumber = 'SPB'; ServicePlans = @('AAD_PREMIUM', 'INTUNE_A') })
        $mod = Get-Module TenantPosture
        if (-not $mod) { $mod = Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'TenantPosture.psm1') -Force -PassThru }
        . (Join-Path (Split-Path -Parent $PSScriptRoot) 'Mcp/Invoke-TPMcpTool.ps1')
        $run = { param($ok) @{ SubscribedSkus = $skus; RawDataStatus = @{ 'AAD-Inventory' = @{ Success = $ok } } } }
        (Get-TPMcpRunLicenseProfile -Run (& $run $true)).HasLicenseData | Should -BeTrue
        Get-TPMcpRunLicenseProfile -Run (& $run $false) | Should -BeNullOrEmpty
        Get-TPMcpRunLicenseProfile -Run @{ SubscribedSkus = $skus; RawDataStatus = @{} } | Should -BeNullOrEmpty -Because 'no recorded Success is not success'
    }
}
