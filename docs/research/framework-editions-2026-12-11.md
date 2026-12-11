# Framework editions and publisher mappings for the six lenses (2026-12-11)

Dated research record for issue #414. It describes the publishers' sites and the repository's `main` branch (commit `7efe2d7`) as read on 2026-12-11; it is not a current-state document and changes no control, citation, score or test. Every claim cites the URL it was read from. **[Unverified]** marks a claim that could not be confirmed against a primary source in this session.

## Question

For each of six frameworks (CIS Microsoft 365 Foundations Benchmark, NIST SP 800-53, the HIPAA Security Rule, CMMC Level 2 / NIST SP 800-171, CISA SCuBA, ASD Essential Eight):

1. What is the current published edition, and is a revision announced that is not yet in force (with its transition dates)?
2. Where is the authoritative list of requirement IDs published?
3. Does the publisher, or a body it names, publish its own mapping to Microsoft 365 settings?

Then compare each answer with what the repository encodes (`Config/frameworks.json`, `Config/framework-baselines/`, the `References` citation keys in `Config/controls.json`) and name every edition mismatch.

## Answer at a glance

| Framework | Current edition (2026-12-11) | ID list source | Publisher Microsoft 365 mapping | Repo says | Mismatch |
|---|---|---|---|---|---|
| CIS Microsoft 365 Foundations | v7.0.0 ([CIS](https://www.cisecurity.org/benchmark/microsoft_365)); no successor announced on the public page | Benchmark PDF via CIS WorkBench (licensed; not read here) | The benchmark itself is a Microsoft 365 settings benchmark; CIS-CAT Pro assesses it ([CIS-CAT list](https://www.cisecurity.org/cybersecurity-tools/cis-cat-pro/cis-benchmarks-supported-by-cis-cat-pro)) | `frameworks.json` CIS `Version` 7.0.0; `cis-m365-v7.0.0.txt` | None |
| NIST SP 800-53 | Rev 5, Release 5.2.0 (2025-08-27) ([CSRC](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)) | OSCAL catalog in `usnistgov/oscal-content` (5.2.0) and CPRT | None from NIST. CISA's ScubaGear publishes a SCuBA-to-800-53 Rev 5 (FedRAMP High) mapping | `frameworks.json` NIST `Version` "Rev 5"; `nist-800-53-catalog.json` "Revision 5" | None in edition. The release (5.2.0) is not recorded; all 63 cited identifiers exist and none is withdrawn in 5.2.0 |
| HIPAA Security Rule | 45 CFR part 164 subpart C, last substantive amendment 2013; eCFR current through 2026-12-09 ([eCFR API](https://www.ecfr.gov/api/versioner/v1/versions/title-45.json?part=164&subpart=C)). NPRM (90 FR 898, 2025-01-06) not final; agenda target 07/2027 | eCFR, 45 CFR 164.302 to 164.318 | None from HHS. HHS-related NIST SP 800-66r2 maps to CSF and 800-53, not to Microsoft 365 | `frameworks.json` HIPAA `Version` "2013 (as amended)" | None for the Security Rule. Privacy Rule sections the repo also cites (164.502, 164.524) are amended by a final rule effective 2027-01-19 |
| CMMC Level 2 / NIST SP 800-171 | 32 CFR part 170 (effective 2024-12-16), which incorporates SP 800-171 **Rev 2**; DFARS rule effective 2025-11-10, Phase 2 began 2026-11-10. NIST's current 800-171 is Rev 3 (2024-05-14); Rev 2 is withdrawn by NIST but still the CMMC standard | 32 CFR 170.14(c) (numbering `DD.L#-REQ`, REQ = 800-171 R2 number) and SP 800-171 R2 | None from DoD or NIST **[Unverified for DoD CIO pages: HTTP 403]** | `frameworks.json` CMMC "2.0 Level 2"; citations follow R2 numbering; `nist-800-171-r2.json` cites "Class Deviation 2023-O0006" | Label "2.0" is not in the rule. The deviation number is wrong (the Rev 2 deviation is 2024-O0013, Rev 1). Five cited requirements are withdrawn in Rev 3 |
| CISA SCuBA (ScubaGear M365) | ScubaGear v2.0.0 (tag commit `6e5a1a4`, 2026-10-22), the latest tag; `main` carries unreleased baseline changes | `PowerShell/ScubaGear/baselines/*.md` in `cisagov/ScubaGear` | The baselines are Microsoft 365 settings by design; CISA also publishes the 800-53 mapping above | `frameworks.json` SCuBA 2.0.0; `scuba-ids-v2.0.0.txt` (109 ids) | None for the release: the list equals the v2.0.0 tag exactly. Unreleased on `main`: MS.AAD.2.3v1 becomes v2 (cited by AAD-1.4) and 56 new ids |
| ASD Essential Eight | Essential Eight Maturity Model, November 2023 edition is the last E8MM edition. ASD appears to have released a successor, the **ASD Essentials** series, in October 2026 **[Unverified: search index only, cyber.gov.au unreachable]** | E8MM and the "Essential Eight maturity model and ISM mapping" PDF on cyber.gov.au (not readable here) | ASD's own Blueprint for Secure Cloud (configuration guides for Entra ID, Intune, Exchange Online, Defender, SharePoint, Teams) | `frameworks.json` and `essential-eight.json` "November 2023"; `essential-eight.json` says no replacement had been released (2026-11-30) | Edition label still right for the E8MM. The "no replacement released" statement appears outdated **[Unverified]** |

### Mismatches, in one list

1. `Config/nist-800-171-r2.json` `note` (also `README.md` line 822 and the comment at `Testing/TP.SSP.Tests.ps1` line 131): says "Class Deviation 2023-O0006". The DFARS class deviation that requires SP 800-171 Rev 2 is **2024-O0013, Revision 1** (2024-05-22, superseding the 2024-05-02 original). No document numbered 2023-O0006 was found. For CMMC itself the controlling text is 32 CFR 170.14(c)(3), not a class deviation.
2. `Config/frameworks.json` CMMC `FullName` "Cybersecurity Maturity Model Certification 2.0 Level 2" and `Version` "2.0 Level 2": the program rule (32 CFR part 170) contains no "2.0"; the edition that governs Level 2 is 32 CFR part 170 (89 FR 83092, effective 2024-12-16) with NIST SP 800-171 R2 incorporated by reference.
3. `Config/nist-800-171-r2.json` `note`: "An interim rule moving CMMC to Rev 3 was targeted for July 2026". The Fall 2025 agenda entry (RIN 0790-AM01) did give 07/2026, but no such rule appears in the Federal Register through 2026-12-11; the target passed without publication.
4. `Config/essential-eight.json` `Source.EditionEvidence` and `docs/TP-ESSENTIAL-EIGHT.md` ("Source and edition"): "ASD consulted on a successor (the ASD Essentials series) in mid-2026; no replacement had been released". cyber.gov.au search results show ASD Essentials publications dated 2026-10, including "Transitioning from the Essential Eight" (published 2026-10-15). **[Unverified]**: the pages could not be fetched; confirm before editing.
5. Not an edition mismatch, recorded for completeness: `Config/frameworks.json` NIST `Version` "Rev 5" and `Config/nist-800-53-catalog.json` do not name a release; the current one is 5.2.0. No cited control changed requirement in 5.2.0.

Announced or pending, not yet in force:

- CMMC: Rev 3 transition rule (RIN 0790-AM01), target 07/2026 missed; CMMC Phase 3 begins 2027-11-10 and Phase 4 2028-11-10.
- HIPAA: Security Rule NPRM (RIN 0945-AA22) final action targeted 07/2027; Privacy Rule final rule (91 FR 74848) effective 2027-01-19, compliance 240 days after publication.
- SCuBA: baseline changes merged to `cisagov/ScubaGear` `main` after v2.0.0 (MS.AAD.2.3v2, MS.AAD.2.4v1, MS.SECURITYSUITE.9.1v1 and 9.2v1, a draft `si.md` baseline), not in a release.

## CIS Microsoft 365 Foundations Benchmark

**Edition.** The CIS product page lists "Microsoft 365 Foundations (7.0.0)" as the only version, under both the benchmark and CIS-CAT Pro ([cisecurity.org/benchmark/microsoft_365](https://www.cisecurity.org/benchmark/microsoft_365)). The "CIS Benchmarks June 2026 Update" announces v7.0.0: 12 recommendations relocated from the Azure Foundations Benchmark, 22 added, 2 removed, 68 updated, revised control mappings ([CIS blog](https://www.cisecurity.org/insights/blog/cis-benchmarks-june-2026-update)). No later version or draft is listed on either page. The public pages give no release date.

**ID list.** The recommendation numbers and audit procedures are in the benchmark PDF, distributed through CIS WorkBench under CIS's license; it was not read in this session. The CIS product page confirms only the version.

**Microsoft 365 mapping.** The benchmark is itself a list of Microsoft 365 settings with audit procedures. CIS-CAT Pro lists "Microsoft 365 Foundations v7.0.0" as a supported automated assessment ([CIS-CAT supported benchmarks](https://www.cisecurity.org/cybersecurity-tools/cis-cat-pro/cis-benchmarks-supported-by-cis-cat-pro)). The v7.0.0 announcement says the benchmark's own control mappings (to CIS Controls) were revised ([CIS blog](https://www.cisecurity.org/insights/blog/cis-benchmarks-june-2026-update)).

**Repo.** `Config/frameworks.json` `CIS`: `FullName` "CIS Microsoft 365 Foundations Benchmark v7.0.0", `Version` "7.0.0". `Config/framework-baselines/cis-m365-v7.0.0.txt` names v7.0.0 and 160 recommendations (transcribed 2026-10-25). On 2026-12-11, 119 controls carry a non-empty `References.CIS`. **Matches.** The 160 count was not re-verified (licensed PDF).

Outside the six lenses, noticed while reading CIS's pages: the CIS Intune page lists "Microsoft Intune for Windows 11 (5.0.1)" and "Microsoft Intune for Microsoft Defender Antivirus (1.0.1)" ([cisecurity.org/benchmark/intune](https://www.cisecurity.org/benchmark/intune)), while the repo encodes `cis-intune-windows11-v5.0.0.txt` and `Config/cis-intune-defender-av.json` `Version` 1.0.0. Whether the cited numbers changed between those editions was not checked.

## NIST SP 800-53

**Edition.** SP 800-53 Rev. 5 (final 2020-12-10) with Release 5.2.0 issued 2025-08-27 ([CSRC SP 800-53 Rev 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)). The 5.2.0 change summary lists new SA-15(13), SA-24, SI-02(07), a revised SI-07(12), and discussion-only updates to SA-04, SA-05, SA-08(14), SI-02 and SI-02(05) ([5.2.0 changes PDF](https://csrc.nist.gov/files/projects/Risk-Management/800-53%20Comment%20Site/SP800-53-r5.2.0-changes.pdf)). NIST's release criteria describe minor releases (published May and November when needed) and major releases (every two years in November when needed) ([NIST more information](https://csrc.nist.gov/projects/risk-management/sp800-53-controls/public-comments-home/more-info)); no release after 5.2.0 and no Rev 6 draft was found on CSRC on 2026-12-11.

**ID list.** NIST's OSCAL catalog: `NIST_SP-800-53_rev5_catalog.json` in `usnistgov/oscal-content`, metadata version "5.2.0", last modified 2026-10-22 ([raw file](https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json)); the same release is in CPRT ([CPRT 5.2.0](https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_2_0/home)).

**Microsoft 365 mapping.** NIST publishes none. The CSRC page lists mappings to the CSF, the Privacy Framework and ISO/IEC 27001 only ([CSRC](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)). CISA, not NIST, publishes `scuba-to-nist-sp-800-53-r5-fedramp-high.csv` mapping each SCuBA Microsoft 365 policy to 800-53 Rev 5 controls in the FedRAMP High baseline ([ScubaGear mappings doc](https://github.com/cisagov/ScubaGear/blob/main/docs/misc/mappings.md)); it is present in the v2.0.0 tag.

**Repo.** `Config/frameworks.json` `NIST`: "NIST SP 800-53 Revision 5", `Version` "Rev 5"; its URL redirects (301) to the current CSRC page. `Config/nist-800-53-catalog.json` says "Revision 5" with no release. Checked on 2026-12-11 against the 5.2.0 OSCAL catalog: all 63 distinct identifiers cited in `References.NIST` exist and none carries a `withdrawn` status; none of them changed requirement in 5.2.0 (SI-2 changed discussion only). The catalog's titles differ from OSCAL only in form (the repo prefixes an enhancement with its base title, "AC-6(9) Least Privilege | Log Use of Privileged Functions", and title-cases words OSCAL keeps lower case, such as "Role-Based Training" against "Role-based Training"). **No edition mismatch**; the release is unrecorded.

## HIPAA Security Rule

**Edition in force.** 45 CFR part 164 subpart C (164.302 to 164.318). The eCFR versioner reports the subpart's latest amendment date as 2020-11-24 and latest issue 2026-10-28, with Title 45 up to date as of 2026-12-09 ([eCFR versions API](https://www.ecfr.gov/api/versioner/v1/versions/title-45.json?part=164&subpart=C), [titles API](https://www.ecfr.gov/api/versioner/v1/titles.json)). Comparing 164.314 on 2020-11-23 and 2020-11-24 through the same API shows only punctuation changes (hyphens to em dashes), so the last substantive text remains the 2013 amendments the repo records.

**Announced, not in force.** HHS's Security Rule NPRM, "HIPAA Security Rule To Strengthen the Cybersecurity of Electronic Protected Health Information", 90 FR 898, published 2025-01-06, comments closed 2025-03-07, RIN 0945-AA22 ([Federal Register API](https://www.federalregister.gov/api/v1/documents/2024-30983.json)). The Unified Agenda lists it under Long-Term Actions with final action "07/00/2027" ([reginfo.gov RIN 0945-AA22](https://www.reginfo.gov/public/do/eAgendaViewRule?pubId=202510&RIN=0945-AA22)). No final Security Rule was found in the Federal Register through 2026-12-11.

**Related rule now final.** "HIPAA Privacy Rule: Changes To Support Coordinated Care and Individual Engagement and Reduce Regulatory Burdens", 91 FR 74848, published 2026-11-19, effective 2027-01-19, RIN 0945-AA00 ([Federal Register API](https://www.federalregister.gov/api/v1/documents/2026-23429.json)). Its public-inspection text sets compliance 240 days after publication and amends 160.103, 164.501, 164.502, 164.506, 164.512, 164.514, 164.520, revises and republishes 164.524, adds 164.525 and amends 164.532; it does not amend subpart C ([public inspection PDF](https://public-inspection.federalregister.gov/2026-23429.pdf)).

**ID list.** eCFR, 45 CFR part 164 subpart C ([eCFR](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C)); the standard and implementation-specification paragraph numbers are the IDs.

**Microsoft 365 mapping.** None found from HHS; hhs.gov returned HTTP 403 to this session, so HHS's guidance index could not be read **[Unverified]**. NIST SP 800-66 Rev. 2 (February 2024) is a HIPAA Security Rule resource guide whose CPRT dataset maps the Security Rule's standards to CSF subcategories and SP 800-53r5 controls; it names no product ([CSRC SP 800-66r2](https://csrc.nist.gov/pubs/sp/800/66/r2/final)).

**Repo.** `Config/frameworks.json` `HIPAA`: "HIPAA Security Rule (45 CFR Part 164)", `Version` "2013 (as amended)". `Config/hipaa-security-rule.json` takes its text from the 2026-10-02 eCFR issue and records the NPRM as not implemented. **No mismatch for the Security Rule.** Two observations:

- `References.HIPAA` also cites sections outside subpart C. On 2026-12-11: 164.502 by 14 controls, 164.402 (breach notification) by 5, 164.524 by 1 (PVW-3.2) and 164.530 by 1 (PVW-4.4). 164.502 and 164.524 are amended by 91 FR 74848 from 2027-01-19; whether those citations still describe the evaluators after the amendment was not checked.
- `FullName` says "45 CFR Part 164" where the Security Rule is subpart C of that part.

## CMMC Level 2 and NIST SP 800-171

**Program rule.** 32 CFR part 170, "Cybersecurity Maturity Model Certification (CMMC) Program", 89 FR 83092, effective 2024-12-16 ([Federal Register API](https://www.federalregister.gov/api/v1/documents/2024-22905.json)); the eCFR shows no amendment since ([eCFR versions API](https://www.ecfr.gov/api/versioner/v1/versions/title-32.json?part=170)). 170.2 incorporates "SP 800-171 ... Revision 2, February 2020 (includes updates as of January 28, 2021)" and "SP 800-171A ... June 2018". 170.14(c)(3): "The security requirements in CMMC Level 2 are identical to the requirements in NIST SP 800-171 R2." 170.14(c)(1) defines the ID format `DD.L#-REQ`, REQ being the 800-171 R2 requirement number ([eCFR part 170](https://www.ecfr.gov/current/title-32/subtitle-A/chapter-I/subchapter-G/part-170), read through the eCFR versioner API). The text of part 170 contains no "2.0".

**Acquisition rule and phases.** DFARS Case 2019-D041, 90 FR 43560, effective 2025-11-10 ([Federal Register API](https://www.federalregister.gov/api/v1/documents/2025-17359.json)). 170.3(e): Phase 1 begins on that rule's effective date (2025-11-10); Phases 2, 3 and 4 each begin one calendar year after the previous, so Phase 2 began 2026-11-10, Phase 3 begins 2027-11-10 and Phase 4 (full implementation) 2028-11-10 (dates derived from the rule text).

**NIST's current edition.** SP 800-171 Rev. 3, final 2024-05-14, supersedes Rev. 2 ([CSRC r3](https://csrc.nist.gov/pubs/sp/800/171/r3/final)); NIST lists Rev. 2 as "Withdrawn on May 14, 2024" ([CSRC r2](https://csrc.nist.gov/pubs/sp/800/171/r2/upd1/final)). No Rev 4 or draft is mentioned.

**Announced transition to Rev 3.** RIN 0790-AM01 (Fall 2025 Unified Agenda, Final Rule Stage): "This amendment defines a deadline and period for transition from the requirement to comply with NIST SP 800-171 Revision 2, to a requirement to comply with NIST SP 800-171 Revision 3", Interim Final Rule "07/00/2026" ([reginfo.gov RIN 0790-AM01](https://www.reginfo.gov/public/do/eAgendaViewRule?pubId=202510&RIN=0790-AM01)). A Federal Register API search for "Cybersecurity Maturity Model Certification" and for "800-171" with "Revision 3" since 2024-10-01 returned no such rule through 2026-12-11. No transition dates exist yet.

**DFARS class deviation.** "Class Deviation 2024-O0013, Revision 1", signed 2024-05-22, revises and supersedes 2024-O0013 of 2024-05-02, and requires contractors subject to DFARS 252.204-7012 "to comply with NIST SP 800-171 Revision 2, instead of the version of NIST SP 800-171 in effect at the time the solicitation is issued"; it "remains in effect until rescinded" ([DPC memo PDF](https://www.acq.osd.mil/dpap/policy/policyvault/USA001074-24-DPC.pdf)). A web search for "2023-O0006" found nothing.

**ID list.** 800-171 R2 requirement numbers (CSRC, withdrawn but incorporated by 32 CFR 170.2) combined with 170.14(c)'s numbering. Rev 3 uses `03.01.01`-style identifiers; NIST's Rev 2 to Rev 3 change analysis maps each Rev 2 requirement ([sp800-171r2-to-r3-analysis.xlsx](https://csrc.nist.gov/files/pubs/sp/800/171/r3/final/docs/sp800-171r2-to-r3-analysis.xlsx)). DoD CIO's Level 2 Assessment Guide also lists the practice IDs, but dodcio.defense.gov returned HTTP 403 to every request **[Unverified]**.

**Microsoft 365 mapping.** None found from DoD or NIST. dodcio.defense.gov could not be read **[Unverified]**.

**Repo.**

- `Config/frameworks.json` `CMMC`: `FullName` "Cybersecurity Maturity Model Certification 2.0 Level 2", `Version` "2.0 Level 2". **Mismatch in label**: the rule names no "2.0"; the edition is 32 CFR part 170 (effective 2024-12-16) with SP 800-171 R2.
- `References.CMMC` cites 42 distinct 800-171 requirement numbers (2026-12-11) in R2 numbering with the 170.14(c) format (for example `IA.L2-3.5.3`); every number is in `Config/nist-800-171-r2.json` and in NIST's Rev 2 list. **Follows Rev 2, as 32 CFR 170 requires.** Whether each `L1`/`L2` prefix matches the Level 1 set was not checked.
- Five cited requirements are withdrawn in Rev 3 per NIST's change analysis: 3.1.19 (incorporated into 03.01.18), 3.5.10 (into 03.05.07), 3.13.16 (into 03.13.08), 3.14.5 (addressed by 03.14.02), 3.14.7 (into 03.14.06). These citations will need re-pointing when CMMC moves to Rev 3.
- `Config/nist-800-171-r2.json` `note`: "Class Deviation 2023-O0006" is **wrong** (see above), and the July 2026 target it quotes has passed without a rule.

## CISA SCuBA (ScubaGear Microsoft 365 baselines)

**Edition.** The newest tag in `cisagov/ScubaGear` is `v2.0.0` (tag list read with `git ls-remote` on 2026-12-11; previous tags v1.8.0, v1.7.1). The tag's commit `6e5a1a421b36c5a1fb3fd983b8c4bcd5b7a6c61d` is dated 2026-10-22 and its manifest says `ModuleVersion = '2.0.0'`. CISA's SCuBA page says agencies "are expected to utilize the most recent version of ScubaGear" and links the baselines on the `main` branch ([CISA SCuBA](https://www.cisa.gov/resources-tools/services/secure-cloud-business-applications-scuba-project)); it gives no baseline version and lists Microsoft Copilot as "Coming Soon".

**Not yet released.** `main` at commit `90acfae` (2026-12-08) still says `ModuleVersion = '2.0.0'` but its baselines differ from the tag: MS.AAD.2.3v1 ("Sign-ins detected as high-risk SHALL be blocked") is replaced by MS.AAD.2.3v2 (medium or high risk SHALL require phishing-resistant MFA and reauthentication every time for passwordless users), MS.AAD.2.4v1 is added for password users, MS.SECURITYSUITE.9.1v1 and 9.2v1 are added, and a draft `si.md` baseline (text still marked "TBD") adds 53 `MS.SI.*` ids; the migration file on `main` records the MS.AAD.2.3 change ([aad.md on main](https://github.com/cisagov/ScubaGear/blob/main/PowerShell/ScubaGear/baselines/aad.md), [migrations CSV](https://github.com/cisagov/ScubaGear/blob/main/PowerShell/ScubaGear/mappings/scuba-baseline-policy-migrations.csv)). Because CISA's page links `main`, a reader following CISA's links today sees these unreleased rules.

**ID list.** The policy headings in `PowerShell/ScubaGear/baselines/*.md` (excluding `removedpolicies.md`) of the release tag ([baselines](https://github.com/cisagov/ScubaGear/tree/v2.0.0/PowerShell/ScubaGear/baselines)).

**Microsoft 365 mapping.** The baselines are Microsoft 365 settings with instructions; CISA additionally publishes the 800-53 Rev 5 mapping and MITRE ATT&CK mappings ([mappings doc](https://github.com/cisagov/ScubaGear/blob/main/docs/misc/mappings.md)).

**Repo.** `Config/frameworks.json` `SCuBA` `Version` "2.0.0"; `Config/scuba-alignment.json` pins tag v2.0.0 at the same commit. The 109 ids in `Config/framework-baselines/scuba-ids-v2.0.0.txt` equal, one for one, the policy headings of the v2.0.0 tag (compared on 2026-12-11). **Matches the release.** AAD-1.4 cites MS.AAD.2.3v1, which `main` replaces with a different requirement; that matters only when a release carries it.

## ASD Essential Eight

**Reachability.** www.cyber.gov.au did not answer this session (WebFetch timed out; curl returned HTTP/2 stream errors, timeouts and empty replies). Everything below about cyber.gov.au comes from search-engine results restricted to that domain, not from reading the pages. **[Unverified]** throughout this paragraph and the next.

**Edition.** Search results show the maturity model PDF at `/sites/default/files/2026-10/Essential Eight maturity model (November 2023).pdf` ("First published: June 2017") and the earlier `/2023-11/` copy, and the "Essential Eight maturity model and ISM mapping (October 2024)" PDF ([search-result URL](https://www.cyber.gov.au/sites/default/files/2025-03/Essential%20Eight%20maturity%20model%20and%20ISM%20mapping%20%28October%202024%29.pdf)). No E8MM edition later than November 2023 was found. The same results show an ASD Essentials series dated 2026-10: "Transitioning from the Essential Eight" (published and last reviewed 2026-10-15, per the result summary), "ASD Essentials for enterprise IT", "ASD Essentials for cloud", a reading guide and an implementation planning guide ([transition page](https://www.cyber.gov.au/publication/transitioning-from-the-essential-eight), [news item](https://www.cyber.gov.au/news/asd-essentials-evolving-our-approach-to-cyber-security-resilience)). The summaries say the Essentials replace maturity levels with eight domains and a four-tier effectiveness rating, that Essential Eight ratings do not convert automatically, and that organizations should keep meeting obligations that require Essential Eight implementation. Whether the PSPF has moved off Essential Eight Maturity Level Two was not found.

**ID list.** ASD identifies requirements by ISM control number; the authoritative list is the "Essential Eight maturity model and ISM mapping" PDF (above). Not read.

**Microsoft 365 mapping.** ASD's Blueprint for Secure Cloud, reachable and read on 2026-12-11, describes itself as "an online tool to support the design, configuration and deployment of collaborative and secure cloud and hybrid workspaces" with a Microsoft 365 focus, and its navigation has configuration sections for Entra ID, Intune, Exchange Online, Defender, SharePoint, Teams, Purview, OneDrive and Power Platform ([blueprint.asd.gov.au](https://blueprint.asd.gov.au/)). Its Essential Eight pages are documentation templates per strategy and state that the Blueprint "does not itself achieve any particular Essential Eight Maturity levels" ([Blueprint Essential Eight](https://blueprint.asd.gov.au/security-and-governance/essential-eight/)). Its change log's latest entries are v1.4 (2026-09-18) and v1.3.13 (2026-09-16, "Updates to align with June 2026 ISM"), with no mention of the Essentials series ([Blueprint change log](https://blueprint.asd.gov.au/changelog/)).

**Repo.** `Config/frameworks.json` `EssentialEight`: "ASD Essential Eight Maturity Model (November 2023)"; `Config/essential-eight.json` `Source.Edition` "November 2023", checked 2026-11-30, with requirement levels from the Blueprint and wording and ISM numbers from Microsoft Learn (March 2025 ISM) because cyber.gov.au returned HTTP 503 then. The requirement ids (`MFA-ML1-1504`, `RAP-ML2-CRED` and so on) are the repository's own composition, not ASD identifiers; 16 controls carry `References.EssentialEight` (2026-12-11). **Edition label consistent with the last E8MM edition.** The statement that no replacement had been released appears outdated **[Unverified]**.

## Method

- Repository values were read from `Config/frameworks.json`, `Config/framework-baselines/*.txt`, `Config/controls.json`, `Config/nist-800-171-r2.json`, `Config/nist-800-53-catalog.json`, `Config/hipaa-security-rule.json`, `Config/scuba-alignment.json` and `Config/essential-eight.json` on `main` commit `7efe2d7`.
- NIST 800-53: cited identifiers split from `References.NIST` and matched against the OSCAL catalog's unpadded `label` property and `status` property.
- 800-171: cited numbers taken from `References.CMMC` after the `DD.L#-` prefix and looked up in NIST's change-analysis workbook (sheet "Change Analysis 800-171 R2-R3").
- SCuBA: `#### MS.*` headings extracted from the baseline Markdown at tag `v2.0.0` and at `main`, and compared with the repo list.
- Federal Register and eCFR: their public JSON APIs (federalregister.gov's HTML pages and ecfr.gov's HTML pages redirect automated clients to an unblock page).

## Unverified

- CIS v7.0.0 recommendation count (160), numbering and release date: the benchmark PDF is licensed and was not read; only the version is confirmed from CIS's public pages.
- Whether a CIS Microsoft 365 Foundations successor (v7.0.1 or v8) is in draft: not visible on public pages.
- DoD CIO CMMC pages (Level 2 Assessment Guide, FAQ, any Microsoft 365 guidance, any memo on Rev 3 organization-defined parameters): dodcio.defense.gov returned HTTP 403.
- That no document numbered 2023-O0006 exists: only a web search was run; the DPC class deviation index was not read.
- Whether the Rev 3 CMMC interim rule has been re-targeted in a 2026 Unified Agenda: only the Fall 2025 entry (pubId 202510) could be read.
- The Privacy Rule's exact compliance date: the public-inspection text says 240 days after publication; the computed date (2027-07-17) was not read from the published Federal Register page.
- HHS guidance index and any HHS Microsoft 365 material: hhs.gov returned HTTP 403.
- Everything about cyber.gov.au: the E8MM edition, the ISM mapping PDF, the ASD Essentials release and its dates, and the PSPF requirement. Search-index summaries only.
- Whether ScubaGear's next release will carry the `main` changes listed above, and when.
