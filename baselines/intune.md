# Microsoft Intune Baseline

**TenantPosture — Baseline Documentation**
*Product: Microsoft Intune*

---

## Introduction

This baseline lists the 18 Microsoft Intune controls evaluated by TenantPosture. Each control produces a finding of **Satisfied**, **Partial**, **Gap**, **Not Applicable** or **Error**.

This file is generated from `Config/controls.json`, which is the single source of truth for control IDs, titles, severities, remediation and framework citations. Do not edit it by hand — change the control definition and regenerate, or the two will disagree. `Testing/*.BaselineDocs.Tests.ps1` fails the build if they do.

**Severity breakdown:** 1 Critical · 13 High · 3 Medium · 1 Low

---

## Controls

### INT-1.1 — Device Compliance Policies Configured

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
Intune compliance policies are configured and evaluating enrolled devices against security baselines.

**Business risk:**
Without compliance policies, enrolled devices have no enforced security requirements. Non-compliant devices access corporate resources unchecked.

**Remediation:**
Create compliance policies per platform in Intune > Devices > Compliance. Require encryption, password, and OS version minimums.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | CM-2, CM-6 |
| CIS Controls v8.1 | 4.1 |
| CMMC 2.0 | CM.L2-3.4.1 |
| ISO/IEC 27001:2022 | A.8.1 |
| SOC 2 | CC6.1, CC6.6 |
| HIPAA | §164.310(d)(1), §164.312(a)(1) |
| PCI DSS | Req 1.3 |
| MITRE ATT&CK | T1078, T1082 |

---

### INT-1.2 — Non-Compliant Device Access Blocked via CA

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
CA policies block or limit M365 access from devices marked non-compliant by Intune.

**Business risk:**
Compliance policies without CA enforcement are informational only. Non-compliant devices continue accessing data.

**Remediation:**
Create CA policy: require compliant device or hybrid join for all cloud apps.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-3, CM-7 |
| CIS Controls v8.1 | 13.5 |
| CMMC 2.0 | AC.L1-3.1.2 |
| ISO/IEC 27001:2022 | A.8.1, A.8.3 |
| SOC 2 | CC6.1 |
| HIPAA | §164.312(a)(1), §164.310(d)(1) |
| PCI DSS | Req 1.3 |
| MITRE ATT&CK | T1078 |

---

### INT-1.3 — BitLocker Encryption Required on Windows

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
Every assigned Windows compliance policy requires BitLocker (Device Health Attestation: Require BitLocker = Require). Requiring encryption of data storage on the device is a different rule and is not counted.

**Business risk:**
Unencrypted laptops allow physical theft to result in data breach.

**Remediation:**
In each assigned Windows compliance policy set Device Health > Require BitLocker = Require. This only reports encryption state (measured at boot); to turn encryption on, assign an Endpoint security > Disk encryption (BitLocker) profile that requires device encryption and stores recovery information in Microsoft Entra ID.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SC-28 |
| CIS Controls v8.1 | 3.6 |
| CMMC 2.0 | MP.L2-3.8.9 |
| ISO/IEC 27001:2022 | A.8.1, A.8.24 |
| SOC 2 | CC6.7, CC6.1 |
| HIPAA | §164.312(a)(2)(iv), §164.310(d)(1) |
| PCI DSS | Req 3.5.1 |
| MITRE ATT&CK | T1005, T1025 |

---

### INT-1.4 — Mobile Application Management Configured

**Severity:** Medium  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
Intune app protection policies enforce data containment on iOS and Android.

**Business risk:**
On BYOD devices without MAM, users can copy corporate data from managed apps to personal apps with no controls.

**Remediation:**
Create app protection policies in Intune > Apps > App protection policies for iOS and Android targeting Office apps.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-19, SC-28 |
| CIS Controls v8.1 | 3.3, 4.12 |
| CMMC 2.0 | AC.L2-3.1.19 |
| ISO/IEC 27001:2022 | A.8.1 |
| SOC 2 | CC6.1 |
| HIPAA | §164.310(d)(1), §164.312(a)(1) |
| PCI DSS | Req 1.3 |
| MITRE ATT&CK | T1005 |

---

### INT-1.5 — Antivirus Policy Deployed via Intune

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
An assigned Intune endpoint security antivirus policy configures Microsoft Defender Antivirus on Windows devices to the approved standard: the CIS Microsoft Intune for Microsoft Defender Antivirus Benchmark v1.0.0, Level 1 - Workstation (Config/cis-intune-defender-av.json).

**Business risk:**
Without enforced AV policy, users can disable Defender or create exclusions, leaving endpoints unprotected.

**Remediation:**
In Intune, create an Endpoint security > Antivirus policy (Microsoft Defender Antivirus), assign it to every Windows device, and set each setting the CIS Microsoft Intune for Microsoft Defender Antivirus Benchmark v1.0.0, Level 1 - Workstation, lists: archive, behavior, email, removable-drive, on-access, real-time, download and script scanning allowed; cloud protection allowed with Cloud Block Level High or above and Cloud Extended Timeout 1 to 50 seconds; signatures checked before a scan and updated every 4 hours or less; network protection in block mode; PUA protection on; file hash computation, dynamic signature dropped-event reporting, OOBE real-time protection and quick-scan-of-exclusions enabled; exclusions hidden from local users; bi-directional real-time scanning; a quick or full scheduled scan on a set day and time with a 7-day catch-up; samples sent automatically; quarantine or remove for moderate, high and severe threats. The finding lists each setting that is not set or set below the benchmark. Tamper protection is a separate Windows Security experience setting.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-3 |
| CIS Controls v8.1 | 10.1, 10.2 |
| CMMC 2.0 | SI.L1-3.14.2 |
| ISO/IEC 27001:2022 | A.8.7 |
| SOC 2 | CC6.8 |
| HIPAA | §164.308(a)(5)(ii)(B) |
| PCI DSS | Req 5.2 |
| MITRE ATT&CK | T1562.001 |

---

### INT-2.1 — Endpoint Detection and Response Policy Deployed

**Severity:** Critical  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** Microsoft Defender for Endpoint Plan 2

**Description:**
MDE onboarding policy is deployed via Intune, enrolling endpoints into Defender for Endpoint.

**Business risk:**
Without EDR, endpoint threats are invisible. Lateral movement, persistence, and data theft go undetected.

**Remediation:**
Intune > Endpoint security > Endpoint detection and response > Create policy for Windows.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-3, SI-4 |
| CIS Controls v8.1 | 10.7, 13.2 |
| CMMC 2.0 | SI.L2-3.14.7 |
| ISO/IEC 27001:2022 | A.8.7, A.8.16 |
| SOC 2 | CC6.8, CC7.2, CC7.3 |
| HIPAA | §164.308(a)(5)(ii)(B), §164.308(a)(6) |
| PCI DSS | Req 11.5 |
| MITRE ATT&CK | T1055, T1562.001 |

---

### INT-2.2 — Attack Surface Reduction Rules Enabled

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** Microsoft Defender for Endpoint Plan 1+

**Description:**
ASR rules are deployed via Intune endpoint security policy to block common malware delivery techniques.

**Business risk:**
ASR rules block Office macro abuse, credential theft from LSASS, and script-based attacks. Without them, commodity malware delivery succeeds.

**Remediation:**
In Intune, open Endpoint security > Attack surface reduction and create (or edit) an Attack Surface Reduction Rules policy assigned to every Windows device. Set the 17 rules of the CIS Microsoft Intune for Microsoft Defender Antivirus Benchmark v1.0.0, Level 1 (2.10 to 2.26). Set these 11 to Block: abuse of exploited vulnerable signed drivers, Adobe Reader child processes, credential stealing from LSASS, executable content from email and webmail, JavaScript or VBScript launching downloaded executables, Office applications creating executable content, Office applications injecting code into other processes, persistence through WMI event subscription, rebooting in Safe Mode, untrusted and unsigned processes from USB, and Win32 API calls from Office macros. Set these 6 to Audit or higher: all Office applications creating child processes, executables that do not meet a prevalence, age or trusted-list criterion, potentially obfuscated scripts, Office communication applications creating child processes, process creation from PSExec and WMI commands (it conflicts with Configuration Manager), and advanced ransomware protection. Run a rule in Audit first where line-of-business software might trip it, then move it to Block. The finding names each rule that is missing or in the wrong mode.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-3, CM-7 |
| CIS Controls v8.1 | 10.5 |
| CMMC 2.0 | SI.L1-3.14.2 |
| ISO/IEC 27001:2022 | A.8.7 |
| SOC 2 | CC6.8 |
| HIPAA | §164.308(a)(5)(ii)(B) |
| PCI DSS | Req 5.4 |
| MITRE ATT&CK | T1059, T1003 |

---

### INT-2.3 — Windows Firewall Policy Deployed via Intune

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
Windows Defender Firewall is managed and enforced via Intune endpoint security policy: the assigned Windows Firewall policies turn on the domain, private and public network firewall.

**Business risk:**
Without managed firewall policy, users can disable the firewall or create rules that expose services to lateral movement.

**Remediation:**
Intune > Endpoint security > Firewall > Create Windows Firewall policy. Enable domain, private, and public profiles.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SC-7 |
| CIS Controls v8.1 | 4.5 |
| CMMC 2.0 | SC.L1-3.13.1 |
| ISO/IEC 27001:2022 | A.8.20, A.8.21 |
| SOC 2 | CC6.6 |
| HIPAA | §164.312(a)(1), §164.312(e)(1) |
| PCI DSS | Req 1.2 |
| MITRE ATT&CK | T1021, T1590 |

---

### INT-2.4 — macOS FileVault Encryption Required

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
macOS compliance policy requires FileVault disk encryption.

**Business risk:**
Stolen or lost Macs without FileVault expose all organizational data stored locally, including cached credentials and documents.

**Remediation:**
Intune > Devices > Compliance > macOS > Create policy > System Security > Require encryption = Require.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SC-28 |
| CIS Controls v8.1 | 3.6 |
| CMMC 2.0 | MP.L2-3.8.9 |
| ISO/IEC 27001:2022 | A.8.1, A.8.24 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(a)(2)(iv), §164.310(d)(1) |
| PCI DSS | Req 3.5.1 |
| MITRE ATT&CK | T1005, T1025 |

---

### INT-2.5 — Windows Update Compliance Policy Deployed

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
Every assigned Windows Update for Business ring in Intune sets the five Level 1 Windows Update for Business values of the CIS Microsoft Intune for Windows 11 Benchmark v5.0.0: automatic updates on (104.1), feature updates deferred 180 days or more (104.2), preview builds disabled (104.3, set through a Settings Catalog policy because an update ring has no documented setting for it, and no ring on a pre-release channel), a scheduled install day of every day (104.4), and users blocked from pausing updates (104.5).

**Business risk:**
Unpatched endpoints are the most exploited attack surface. Without managed update policy, critical patches may sit unapplied for months.

**Remediation:**
In the Intune admin center, Devices > By platform > Windows > Manage updates > Windows updates > Update rings, assign a ring to every Windows device and set in each: Automatic update behavior = Auto install and restart at a scheduled time with Scheduled install day = Every day; Feature update deferral period = 180 days or more; Enable pre-release builds = Not configured; Option to pause Windows updates = Disable. Then assign a Settings Catalog policy that sets Windows Update For Business > Manage preview builds = Disable Preview builds. The finding names each ring and setting that falls short.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-2 |
| CIS Controls v8.1 | 7.3 |
| CMMC 2.0 | SI.L1-3.14.1 |
| ISO/IEC 27001:2022 | A.8.8 |
| SOC 2 | CC7.1, CC8.1 |
| HIPAA | §164.308(a)(1)(ii)(B), §164.308(a)(8) |
| PCI DSS | Req 6.3.3 |
| MITRE ATT&CK | T1190, T1068 |

---

### INT-2.6 — Office Macro and Active-Content Hardening Deployed

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** Intune Plan 1 + Microsoft 365 Apps for enterprise (E3/E5)

**Description:**
The assigned Intune policies that configure Microsoft 365 Apps (Settings Catalog policies, including the Microsoft 365 Apps security baseline) set the approved standard: the macro and active-content core of the CIS Microsoft Intune for Office Benchmark v1.1.0, Level 1 (Config/cis-intune-office-macro.json) for Word, Excel, PowerPoint and Access. Macros in files from the internet are blocked, VBA macro notification allows digitally signed macros only, Excel XLM macros and DDE server launch and lookup are off, Protected View is kept on for internet files, unsafe locations and Outlook attachments, trusted locations on the network are not allowed, and application add-ins must be signed by a trusted publisher.

**Business risk:**
A macro-enabled attachment or download is still one of the most common ways ransomware and remote-access malware reach a workstation. Where a user can enable macros, turn off Protected View, trust a network share or load an unsigned add-in, one convincing phishing email runs attacker code with the user's access.

**Remediation:**
In Intune, create a Settings Catalog configuration profile for Windows 10 and later (or deploy the Microsoft 365 Apps for Enterprise security baseline) assigned to the users of Microsoft 365 Apps for enterprise, and set for Word, Excel, PowerPoint and Access: Block macros from running in Office files from the Internet = Enabled; VBA Macro Notification Settings = Enabled: Disable all except digitally signed macros (Word, Excel, PowerPoint); Allow Trusted Locations on the network = Disabled; Require that application add-ins are signed by Trusted Publisher = Enabled. For Word, Excel and PowerPoint set Do not open files from the Internet zone in Protected View, Do not open files in unsafe locations in Protected View and Turn off Protected View for attachments opened from Outlook to Disabled. For Excel also set Prevent Excel from running XLM macros, Don't allow Dynamic Data Exchange (DDE) server launch in Excel and Don't allow Dynamic Data Exchange (DDE) server lookup in Excel to Enabled. Pilot with the teams that rely on macros first and sign the macros they need. The finding names each setting that is not set or set to another state. Microsoft documents these policies as applying to Microsoft 365 Apps for enterprise, not Microsoft 365 Apps for business.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | CM-6, CM-7, SI-3 |
| CIS Controls v8.1 | 2.7, 4.1 |
| CMMC 2.0 | CM.L2-3.4.2 |
| ISO/IEC 27001:2022 | A.8.7, A.8.9 |
| SOC 2 | CC6.8 |
| HIPAA | §164.308(a)(5)(ii)(B) |
| PCI DSS | Req 2.2 |
| MITRE ATT&CK | T1566.001, T1204.002, T1559.002 |

---

### INT-3.1 — Device Enrollment Restrictions Configured

**Severity:** Medium  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
The default (priority 0, All users and all devices) Intune device platform restriction blocks personally owned devices, or blocks the platform, on Windows, iOS/iPadOS, macOS, Android Enterprise (work profile) and Android device administrator. A minimum OS version or a block in a custom restriction does not meet it; a platform whose restriction was not read is not assessed.

**Business risk:**
Without enrollment restrictions, any device — including unmanaged personal or obsolete devices — can enroll and receive corporate app access.

**Remediation:**
Intune > Devices > Enrollment > Device platform restriction: edit the default All users and all devices restriction for each of Windows, iOS/iPadOS, macOS and Android (Android Enterprise work profile and device administrator) and set Personally owned devices to Block, or set the platform to Block where it is not used. Enroll corporate devices through Autopilot, Automated Device Enrollment or corporate identifiers first.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | CM-7, AC-3 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 4.2 |
| CIS Controls v8.1 | 4.1 |
| CMMC 2.0 | CM.L2-3.4.1 |
| ISO/IEC 27001:2022 | A.8.1 |
| SOC 2 | CC6.2 |
| HIPAA | §164.308(a)(4)(ii)(C), §164.310(d)(1) |
| PCI DSS | Req 7.2.4 |
| MITRE ATT&CK | T1078 |

---

### INT-3.2 — Mobile App Configuration Policies Deployed

**Severity:** Low  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
App configuration policies push security settings to managed mobile apps.

**Business risk:**
Without app config policies, managed apps use default settings which may not meet security baselines. Outlook, Teams, and Edge on mobile all have security-relevant configuration options.

**Remediation:**
Intune > Apps > App configuration policies > Create policy for iOS/Android targeting Outlook, Teams, Edge.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | CM-6, AC-19 |
| CIS Controls v8.1 | 4.1 |
| CMMC 2.0 | CM.L2-3.4.2 |
| ISO/IEC 27001:2022 | A.8.1 |
| SOC 2 | CC6.1 |
| HIPAA | §164.310(d)(1) |
| PCI DSS | Req 1.3 |
| MITRE ATT&CK | T1078 |

---

### INT-3.3 — Conditional Launch Policies Configured

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
App protection policies include conditional launch settings to block jailbroken devices and enforce OS version requirements.

**Business risk:**
Jailbroken and rooted devices bypass OS security controls. Without conditional launch, compromised devices access corporate apps with full permissions.

**Remediation:**
Intune > Apps > App protection policies > Conditional launch > Add: Jailbroken/rooted devices = Block, Min OS version = current-1.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SC-28, CM-7 |
| CIS Controls v8.1 | 4.1 |
| CMMC 2.0 | CM.L2-3.4.1 |
| ISO/IEC 27001:2022 | A.8.1 |
| SOC 2 | CC6.1 |
| HIPAA | §164.312(a)(1), §164.310(d)(1) |
| PCI DSS | Req 7.2, Req 1.3 |
| MITRE ATT&CK | T1078 |

---

### INT-4.1 — Windows LAPS Deployed via Intune

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
Windows Local Administrator Password Solution (LAPS) is deployed via Intune, generating unique randomized local admin passwords escrowed in Entra ID: every assigned Windows LAPS policy sets Backup Directory to Microsoft Entra ID.

**Business risk:**
Shared or static local admin passwords enable pass-the-hash lateral movement — one compromised endpoint hands the attacker credentials that work on every other endpoint with the same password.

**Remediation:**
Intune > Endpoint security > Account protection > Create Windows LAPS policy. Configure: Admin account managed = Yes, Password age = 30 days, Password complexity = Large letters + small letters + numbers + special characters.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-2, IA-5 |
| CIS Controls v8.1 | 5.4, 4.7 |
| CMMC 2.0 | IA.L1-3.5.1 |
| ISO/IEC 27001:2022 | A.5.17, A.8.2 |
| SOC 2 | CC6.1 |
| HIPAA | §164.308(a)(5)(ii)(D) |
| PCI DSS | Req 2.2.2 |
| MITRE ATT&CK | T1110, T1021.002 |

---

### INT-4.2 — Windows Hello for Business Deployed

**Severity:** Medium  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
Windows Hello for Business is turned on by Intune policy for all users or all devices: an Account protection, settings-catalog or security baseline policy sets Use Windows Hello For Business to true with no exclusion group or assignment filter (or the tenant-wide enrollment policy is Enabled), and no policy sets it to false, enabling phishing-resistant passwordless authentication on enrolled Windows endpoints.

**Business risk:**
WHfB eliminates password-based credential theft on enrolled endpoints — LSASS dumping yields nothing, phishing yields nothing. It is the highest-value passwordless deployment available at no extra license cost.

**Remediation:**
Intune admin center > Endpoint security > Account protection > Create policy (platform Windows, profile Account protection): set Use Windows Hello For Business = true and assign it to All users or All devices with no exclusion group; remove any policy that sets it to false. The tenant-wide policy (Devices > Enrollment > Windows > Windows Hello for Business) applies only when a device enrolls, and Microsoft documents it as usually disabled in favor of a targeted Account protection policy.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | IA-2(1) |
| CMMC 2.0 | IA.L2-3.5.3 |
| ISO/IEC 27001:2022 | A.5.17, A.8.5 |
| SOC 2 | CC6.1 |
| HIPAA | §164.312(d) |
| PCI DSS | Req 8.4 |
| MITRE ATT&CK | T1078, T1110 |

---

### INT-4.3 — Device OS Version Compliance Enforced

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
Device compliance policies enforce minimum OS versions and compliance rate is ≥90% across enrolled devices.

**Business risk:**
Endpoints running outdated OS versions contain unpatched known exploits. KEV-listed vulnerabilities are actively exploited by ransomware operators and nation-state actors.

**Remediation:**
Intune > Devices > Compliance policies > Create policy > OS minimum version = latest-1. Review noncompliant devices report and address outliers.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-2 |
| CIS Controls v8.1 | 7.3 |
| CMMC 2.0 | SI.L1-3.14.1 |
| ISO/IEC 27001:2022 | A.8.8 |
| SOC 2 | CC7.1, CC8.1 |
| HIPAA | §164.308(a)(1)(ii)(B) |
| PCI DSS | Req 6.3.3 |
| MITRE ATT&CK | T1190, T1068 |

---

### INT-4.4 — Mobile Device Compliance Requires PIN or Biometric

**Severity:** High  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
iOS and Android compliance policies require a PIN or biometric lock before accessing managed apps.

**Business risk:**
Unlocked mobile devices give physical access to all managed apps, corporate email, Teams conversations, and OneDrive files — no attacker credential required.

**Remediation:**
Intune > Devices > Compliance > iOS/Android policy > System security > Require password = Require. Set minimum length = 6, complexity = Numeric + symbols.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | IA-5, AC-11 |
| CIS Controls v8.1 | 4.3, 4.10 |
| CMMC 2.0 | IA.L1-3.5.1 |
| ISO/IEC 27001:2022 | A.5.17, A.8.1 |
| SOC 2 | CC6.1 |
| HIPAA | §164.312(a)(2)(iii), §164.312(d) |
| PCI DSS | Req 8.4 |
| MITRE ATT&CK | T1078, T1005 |

---

### INT-4.5 — Multi Admin Approval Protects Destructive Intune Actions

**Severity:** Medium  |  **Category:** Endpoint  |  **Automated:** Yes

**License required:** M365 Business Premium or Intune Plan 1

**Description:**
Intune Multi Admin Approval requires a second administrator to approve device wipe (a deviceWipe policy, or the deviceErase or deviceAction type, which Microsoft lists as not in use; deviceRetire and deviceDelete policies protect only those actions) and scripts (beta deviceManagement/operationApprovalPolicies). No approval policy is a Gap; policies that miss wipe or scripts are Partial. Intune role assignments are listed as evidence and not judged.

**Business risk:**
Without a second approval, one compromised Intune administrator account can wipe every managed device or push a script that runs on every device, the pattern of destructive attacks that abused endpoint management consoles.

**Remediation:**
Intune admin center > Tenant administration > Multi Admin Approval > Access policies > Create: add a policy for Device actions (wipe, retire, delete) and one for Scripts, each with an approver group that does not include the administrators who request the change.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-5, CM-3 |
| CIS Controls v8.1 | 6.8 |
| CMMC 2.0 | AC.L2-3.1.4 |
| ISO/IEC 27001:2022 | A.5.3 |
| SOC 2 | CC6.3 |
| HIPAA | §164.308(a)(3)(ii)(A) |
| PCI DSS v4.0 | Req 7.2 |
| MITRE ATT&CK | T1485, T1072 |

---

*Generated from `Config/controls.json`*
