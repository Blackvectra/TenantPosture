#Requires -Version 7.0
#
# TP.HtmlReport.Tests.ps1
#
# End-to-end smoke test for Publishers/Publish-TPAssessmentHTML.ps1 — the
# paid client deliverable. The report generator is ~1000 lines of string
# interpolation and, until now, nothing rendered it: schema validation checks
# the JSON, PSScriptAnalyzer checks style, EvaluatorWiring checks the function
# graph — but a broken here-string or an unescaped tenant value would sail
# through every one of those and land in front of a client. This suite builds a
# report from synthetic findings spanning every State/Severity/workload and
# asserts the output is well-formed, complete, leak-free, and injection-safe.
#
# Findings are constructed through the REAL Add-TPFinding so the finding shape
# can never drift from what evaluators actually emit at runtime.

Describe 'Publish-TPAssessmentHTML end-to-end render' {

    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        Import-Module (Join-Path $script:RepoRoot 'TenantPosture.psm1') -Force -ErrorAction Stop

        Clear-TPState

        $states     = @('Satisfied', 'Gap', 'Partial', 'NotApplicable', 'Error')
        $severities = @('Critical', 'High', 'Medium', 'Low', 'Informational')
        $workloads  = @('AAD', 'EXO', 'DEF', 'TMS', 'PVW', 'SPO', 'INT', 'PPL', 'DNS')

        # Real citations are emitted by Get-TPFrameworkCitations as
        # "Framework:value" pairs. Keep the synthetic set in that shape — the
        # NIST family rollup parses the NIST: prefix off this exact string, so
        # a fixture using a different separator would silently exercise none of
        # that code path.
        $script:NistRefs = @('AC-2, IA-2', 'AU-6', 'SC-8(1)', 'SI-4', 'CM-6, AC-3')

        $script:TitleMarker = 'ZZUNIQUEFINDINGTITLE'
        $script:GapCount    = 0
        $n = 0
        foreach ($wl in $workloads) {
            foreach ($st in $states) {
                $n++
                $sev = $severities[$n % $severities.Count]
                if ($st -eq 'Gap') { $script:GapCount++ }
                Add-TPFinding -ControlId ("{0}-{1}.{2}" -f $wl, $n, ($n % 9)) `
                    -State $st -Severity $sev -Category 'Identity' `
                    -Title ("{0} {1} {2}" -f $script:TitleMarker, $wl, $st) `
                    -Detail ("Synthetic detail for {0} {1}" -f $wl, $st) `
                    -CurrentValue 'current-x' -RequiredValue 'required-y' `
                    -Remediation 'Do the thing.' `
                    -FrameworkIds @('CIS:1.1', 'SCuBA:MS.AAD.1.1v1',
                                    ("NIST:{0}" -f $script:NistRefs[$n % $script:NistRefs.Count]))
            }
        }

        # Injection probe: a hostile finding value must be HTML-escaped by
        # ConvertTo-TPHtmlSafe, never emitted as live markup.
        $script:XssMarker = 'nrgxssprobe'
        Add-TPFinding -ControlId 'AAD-9.9' -State 'Gap' -Severity 'High' -Category 'Identity' `
            -Title ("<script>{0}</script>" -f $script:XssMarker) `
            -Detail ("<img src=x onerror={0}>" -f $script:XssMarker) `
            -Remediation 'Escape me.'
        $script:GapCount++

        $script:findings    = Get-TPFindings
        $script:metadata    = @{
            TenantDomain   = 'contoso.onmicrosoft.com'
            TenantId       = '00000000-0000-0000-0000-000000000000'
            Operator       = 'assessor@msp.example'
            AssessmentDate = 'July 30, 2026'
            AssessmentTime = '2026-07-30T00:00:00.0000000+00:00'
            ToolVersion    = '4.12.1'
            QuickScan      = $false
        }
        $script:connections = @{ Graph = $true; EXO = $true; IPPSSession = $true; Teams = $true; SharePoint = $true }

        $script:tmp     = Join-Path ([IO.Path]::GetTempPath()) ("tp-html-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Force -Path $script:tmp | Out-Null
        $script:outPath = Join-Path $script:tmp 'report.html'

        $script:renderError = $null
        try {
            Publish-TPAssessmentHTML -Metadata $script:metadata -Findings $script:findings `
                -Connections $script:connections -OutputPath $script:outPath -ClientName 'Contoso Ltd' -ErrorAction Stop
        } catch {
            $script:renderError = $_
        }

        $script:html = if (Test-Path -LiteralPath $script:outPath) {
            Get-Content -LiteralPath $script:outPath -Raw
        } else { '' }
    }

    AfterAll {
        if ($script:tmp -and (Test-Path -LiteralPath $script:tmp)) {
            Remove-Item -LiteralPath $script:tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
        Clear-TPState
    }

    It 'renders without throwing' {
        $script:renderError | Should -BeNullOrEmpty `
            -Because 'the generator must never throw on a valid finding set — a throw here is a broken deliverable'
    }

    It 'writes a non-trivial HTML file' {
        Test-Path -LiteralPath $script:outPath | Should -BeTrue
        $script:html.Length | Should -BeGreaterThan 5000
    }

    It 'is a well-formed HTML document' {
        $script:html | Should -Match '<!DOCTYPE html>'
        $script:html | Should -Match '</html>'
    }

    It 'contains the core report sections' {
        foreach ($anchor in 'id="exec"', 'id="findings"', 'id="fw-section"', 'id="nist-families"', 'id="nist-physical"') {
            $script:html | Should -BeLike "*$anchor*" -Because "section marker $anchor must render"
        }
    }

    It 'renders the NIST 800-53 family rollup with its cited families' {
        # The fixture cites AC, IA, AU, SC, SI and CM. Each must appear as a
        # family row with its full 800-53 name — a rollup that rendered the
        # section shell but no rows would still satisfy the anchor check above.
        foreach ($fam in 'Access Control', 'Identification and Authentication',
                         'Audit and Accountability', 'System and Communications Protection',
                         'System and Information Integrity', 'Configuration Management') {
            $script:html | Should -BeLike "*$fam*" -Because "NIST family '$fam' is cited by the fixture and must roll up"
        }
        # The control enhancement must survive parsing intact, not be truncated
        # to its base control.
        $script:html | Should -BeLike '*SC-8(1)*'
    }

    It 'resolves each 800-53 identifier to its official Rev 5 title' {
        # A bare "AC-2, AC-3, AC-6" only tells a reader which controls were
        # exercised if they already know 800-53 by heart, and the client
        # reading this report does not. Titles come from the same catalog the
        # standalone NIST matrix uses, so the two deliverables cannot drift.
        $script:html | Should -BeLike "*<span class='nf-cid'>*" -Because 'identifiers must render as marked-up codes, not a flat string'
        foreach ($pair in @('AC-2', 'Account Management'), @('IA-2', 'Identification and Authentication')) {
            $script:html | Should -BeLike "*$($pair[0])</span> $($pair[1])*" `
                -Because "$($pair[0]) must render beside its official Rev 5 title"
        }
    }

    It 'renders the family control list as markup, not escaped text' {
        # $ctlList carries HTML now. Passing it back through the escaper would
        # print the tags literally — a regression that looks like garbled text
        # rather than a crash, so nothing else would catch it.
        $script:html | Should -Not -BeLike '*&lt;span class=&#39;nf-cid&#39;*'
        $script:html | Should -Not -BeLike '*&lt;span class=*nf-cid*'
    }

    It 'states that NIST family rows do not sum to the assessment total' {
        # A cross-family control is counted in every family it cites. Without
        # this caveat on the page, a reader adding the Assessed column and
        # getting more than the control count would reasonably conclude the
        # numbers are wrong.
        $script:html | Should -BeLike '*do not sum to the assessment total*'
    }

    It 'renders the physical/device section without claiming compliance for attested controls' {
        # The section is rendered from Config/nist-physical.json, so it appears
        # regardless of what the synthetic findings contain. What must hold in
        # the OUTPUT is that the not-observable controls carry the attestation
        # label and the page says the section is unscored — the two sentences
        # that stop a reader inferring a physical pass from a clean NIST table.
        $script:html | Should -BeLike '*Attestation required*'
        $script:html | Should -BeLike '*Nothing in this section is scored*'
        # A representative control from each family the tenant cannot see.
        foreach ($c in 'MP-6', 'PE-3', 'MA-5') {
            $script:html | Should -BeLike "*$c*" -Because "$c is not observable from M365 and must still be listed"
        }
        # And the section must actually offer options, not just verdicts.
        $script:html | Should -BeLike '*Implementation options*'
    }

    It 'renders findings from every workload (report is not empty)' {
        $count = ([regex]::Matches($script:html, [regex]::Escape($script:TitleMarker))).Count
        # At minimum every Gap finding (one per workload) must reach the report.
        $count | Should -BeGreaterOrEqual 9 `
            -Because 'a report that dropped its findings would render near-empty and still pass the structural checks'
    }

    It 'HTML-escapes hostile finding content (no live markup injection)' {
        # No LIVE markup may survive: the raw tags (with a literal '<') must be
        # turned into &lt;...&gt; entities by ConvertTo-TPHtmlSafe. We assert on
        # the raw TAG, not on the "onerror=" attribute substring — that inert
        # text legitimately survives *inside* the escaped entity and its presence
        # is not a vulnerability.
        $script:html | Should -Not -Match ('<script>{0}' -f [regex]::Escape($script:XssMarker))
        $script:html | Should -Not -Match ('<img[^>]*onerror={0}' -f [regex]::Escape($script:XssMarker))
        # ...but the payload text must still be present (escaped), proving it
        # rendered through the escaper rather than being silently dropped.
        $script:html | Should -Match ([regex]::Escape($script:XssMarker))
    }

    It 'defaults to every framework when -Frameworks is not passed' {
        # The publisher default stays multi-framework; the NRG entry point is
        # what narrows it. Changing the publisher default would silently narrow
        # NLS and every direct caller too.
        foreach ($fw in 'CIS', 'SCuBA', 'NIST', 'CMMC') {
            $script:html | Should -BeLike "*>$fw<*" -Because "$fw must appear by default"
        }
    }

    Context 'Single-framework report (-Frameworks NIST)' {

        BeforeAll {
            $script:NistOnlyPath = Join-Path $script:tmp 'nist-only.html'
            Publish-TPAssessmentHTML -Metadata $script:metadata -Findings $script:findings `
                -Connections $script:connections -OutputPath $script:NistOnlyPath `
                -ClientName 'Contoso Ltd' -Frameworks @('NIST')
            $script:NistOnly = Get-Content -LiteralPath $script:NistOnlyPath -Raw
        }

        It 'renders exactly one framework card' {
            ([regex]::Matches($script:NistOnly, "class='fw-card'")).Count | Should -Be 1
        }

        It 'sizes the grid to the number of cards, not a hardcoded four' {
            # Otherwise a single card renders at a quarter width with three
            # empty columns beside it.
            $script:NistOnly | Should -Match 'fw-grid\{display:grid;grid-template-columns:repeat\(1,1fr\)'
        }

        It 'names no other framework in the matrix card or the footer' {
            $script:NistOnly | Should -Not -Match 'card-label">Framework Compliance Matrix'
            $script:NistOnly | Should -BeLike '*NIST SP 800-53 Rev 5 Compliance*'
            foreach ($fw in 'CIS M365 Foundations', 'CISA SCuBA', 'CMMC 2.0') {
                $script:NistOnly | Should -Not -BeLike "*$fw*" -Because "a NIST-only report must not advertise $fw"
            }
        }

        It 'still carries the NIST family and physical sections' {
            $script:NistOnly | Should -BeLike '*id="nist-families"*'
            $script:NistOnly | Should -BeLike '*id="nist-physical"*'
        }

        It 'still renders every finding — narrowing the report never narrows the assessment' {
            $full = ([regex]::Matches($script:html,      [regex]::Escape($script:TitleMarker))).Count
            $nist = ([regex]::Matches($script:NistOnly,  [regex]::Escape($script:TitleMarker))).Count
            $nist | Should -Be $full -Because 'the framework selection is presentation only'
        }

        It 'falls back to NIST rather than rendering an empty matrix on an unknown framework' {
            $p = Join-Path $script:tmp 'bogus.html'
            Publish-TPAssessmentHTML -Metadata $script:metadata -Findings $script:findings `
                -Connections $script:connections -OutputPath $p -Frameworks @('NOTAFRAMEWORK')
            $txt = Get-Content -LiteralPath $p -Raw
            ([regex]::Matches($txt, "class='fw-card'")).Count | Should -Be 1
            $txt | Should -BeLike '*NIST SP 800-53 Rev 5*'
        }
    }

    # The header's "Framework(s)" line must name every framework the report
    # shows. With -Frameworks EssentialEight alone, no scored card is shown, and
    # the line used to print the word "Frameworks" with nothing after it. The
    # expected name is read from Config/frameworks.json, the one definition of a
    # framework, never from the publisher.
    Context 'Header names every framework shown' {

        BeforeAll {
            $defs = (Get-Content -LiteralPath (Join-Path $script:RepoRoot 'Config/frameworks.json') -Raw -Encoding utf8 |
                ConvertFrom-Json).frameworks
            $script:E8Name = [string]($defs | Where-Object Id -eq 'EssentialEight').FullName

            # Returns the word ("Framework" or "Frameworks") and the value after it.
            $script:HeaderOf = {
                param([string]$Html)
                $m = [regex]::Match($Html, '<span><strong>(Frameworks?)</strong>\s*([^<]*)</span>')
                if (-not $m.Success) { return $null }
                [pscustomobject]@{ Word = $m.Groups[1].Value; Value = $m.Groups[2].Value.Trim() }
            }
            $script:RenderWith = {
                param([string[]]$Frameworks, [string]$Name)
                $p = Join-Path $script:tmp $Name
                Publish-TPAssessmentHTML -Metadata $script:metadata -Findings $script:findings `
                    -Connections $script:connections -OutputPath $p -ClientName 'Contoso Ltd' `
                    -Frameworks $Frameworks
                Get-Content -LiteralPath $p -Raw
            }
        }

        It 'the definition names Essential Eight (the oracle this context relies on)' {
            $script:E8Name | Should -Not -BeNullOrEmpty
        }

        It 'Essential Eight alone: the header names it (was: "Frameworks" followed by nothing)' {
            $h = & $script:HeaderOf (& $script:RenderWith @('EssentialEight') 'e8-only.html')
            $h | Should -Not -BeNullOrEmpty -Because 'the header line must be present'
            $h.Value | Should -Be ([System.Net.WebUtility]::HtmlEncode($script:E8Name))
            $h.Word  | Should -Be 'Framework' -Because 'one framework is shown'
        }

        It 'Essential Eight with NIST: the header names both' {
            $h = & $script:HeaderOf (& $script:RenderWith @('NIST', 'EssentialEight') 'e8-nist.html')
            $h.Word  | Should -Be 'Frameworks'
            $h.Value | Should -BeLike '*NIST SP 800-53 Rev 5*'
            $h.Value | Should -BeLike ('*' + [System.Net.WebUtility]::HtmlEncode($script:E8Name) + '*')
        }

        It 'a definition without the Essential Eight name warns and shows the Id, never a blank line' {
            Mock Get-TPFrameworkDefinitions -ModuleName TenantPosture { @() }
            $p = Join-Path $script:tmp 'e8-nodef.html'
            $w = $null
            Publish-TPAssessmentHTML -Metadata $script:metadata -Findings $script:findings `
                -Connections $script:connections -OutputPath $p -ClientName 'Contoso Ltd' `
                -Frameworks @('EssentialEight') -WarningVariable w -WarningAction SilentlyContinue
            $h = & $script:HeaderOf (Get-Content -LiteralPath $p -Raw)
            $h.Value | Should -Be 'EssentialEight'
            @($w | Where-Object { "$_" -like '*no name for EssentialEight*' }).Count | Should -Be 1 -Because 'the fallback must be reported, not silent'
        }
    }

    It 'leaks no object-stringification artifacts' {
        # These strings only appear when a hashtable/array is accidentally
        # interpolated instead of formatted — never in intentional report HTML.
        $script:html | Should -Not -Match 'System\.Collections\.Hashtable'
        $script:html | Should -Not -Match 'System\.Object\[\]'
        $script:html | Should -Not -Match 'System\.Collections\.Generic'
    }
}
