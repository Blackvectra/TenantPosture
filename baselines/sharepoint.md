# SharePoint Online and OneDrive Baseline

**TenantPosture — Baseline Documentation**
*Product: SharePoint Online and OneDrive*

---

## Introduction

This baseline lists the 26 SharePoint Online and OneDrive controls evaluated by TenantPosture. Each control produces a finding of **Satisfied**, **Partial**, **Gap**, **Not Applicable** or **Error**.

This file is generated from `Config/controls.json`, which is the single source of truth for control IDs, titles, severities, remediation and framework citations. Do not edit it by hand — change the control definition and regenerate, or the two will disagree. `Testing/*.BaselineDocs.Tests.ps1` fails the build if they do.

**Severity breakdown:** 6 High · 15 Medium · 5 Low

---

## Controls

### SPO-1.1 — External Sharing Restricted

**Severity:** High  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
SharePoint external sharing is set to Existing Guests or less — not Anyone (anonymous links).

**Business risk:**
Anonymous sharing links can be accessed by anyone with the URL, with no authentication or audit trail.

**Remediation:**
Set-SPOTenant -SharingCapability ExistingExternalUserSharingOnly

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-3, AC-17 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.3 |
| CIS Controls v8.1 | 3.3, 6.8 |
| CISA SCuBA | MS.SHAREPOINT.1.1v1 |
| CMMC 2.0 | AC.L2-3.1.3 |
| ISO/IEC 27001:2022 | A.5.19, A.5.21 |
| SOC 2 | CC6.2, CC6.7 |
| HIPAA | §164.308(a)(4)(ii)(B), §164.312(e)(1) |
| PCI DSS | Req 7.2.4 |
| MITRE ATT&CK | T1213.002 |

---

### SPO-1.2 — Default Sharing Link Not Anonymous

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
The tenant default sharing link (Get-SPOTenant DefaultSharingLinkType) is Direct (specific people). Internal (people in the organization) is part-way: the default link still reaches everyone in the organization. AnonymousAccess and None are a Gap: None gives the widest link allowed, an unauthenticated Anyone link whenever Anyone links are enabled. Read from the SharePoint Online Management Shell; Anyone links being disabled tenant-wide does not by itself satisfy it. Where the newer CoreDefaultShareLinkScope or OneDriveDefaultShareLinkScope is set and differs from it, the verdict is reported when DefaultSharingLinkType alone and the newer scopes give the same one, and not assessed when they give different verdicts; a value not read is not assessed.

**Business risk:**
Defaulting to anonymous links means users create them accidentally, without understanding the exposure.

**Remediation:**
Set-SPOTenant -DefaultSharingLinkType Direct (specific people). Where CoreDefaultShareLinkScope or OneDriveDefaultShareLinkScope is set, set it to SpecificPeople as well: Set-SPOTenant -CoreDefaultShareLinkScope SpecificPeople -OneDriveDefaultShareLinkScope SpecificPeople.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-3 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.7 |
| CIS Controls v8.1 | 3.3 |
| CISA SCuBA | MS.SHAREPOINT.2.1v1 |
| CMMC 2.0 | AC.L2-3.1.3 |
| ISO/IEC 27001:2022 | A.5.16, A.5.18 |
| SOC 2 | CC6.2 |
| HIPAA | §164.308(a)(4)(ii)(B), §164.312(a)(2)(i) |
| PCI DSS | Req 8.2.1 |
| MITRE ATT&CK | T1213.002 |

---

### SPO-1.3 — SharePoint Legacy Authentication Blocked

**Severity:** High  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
SharePoint blocks legacy authentication, requiring modern auth for all access.

**Business risk:**
Legacy auth to SharePoint bypasses MFA and CA, allowing password-only access to documents.

**Remediation:**
Set-SPOTenant -LegacyAuthProtocolsEnabled $false

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | IA-2, SC-8 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.1 |
| CMMC 2.0 | IA.L2-3.5.3 |
| ISO/IEC 27001:2022 | A.5.17, A.8.5 |
| SOC 2 | CC6.1 |
| HIPAA | §164.312(d) |
| PCI DSS | Req 8.3 |
| MITRE ATT&CK | T1078, T1110 |

---

### SPO-1.4 — Guest Access Expiration Configured

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Guest access to SharePoint is configured to expire and require re-authentication.

**Business risk:**
Permanent guest access means departed vendors and compromised external accounts retain access indefinitely.

**Remediation:**
Set-SPOTenant -ExternalUserExpirationRequired $true -ExternalUserExpireInDays 60

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-2(3) |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.9 |
| CIS Controls v8.1 | 6.2, 3.4 |
| CMMC 2.0 | AC.L1-3.1.1 |
| ISO/IEC 27001:2022 | A.5.18 |
| SOC 2 | CC6.3 |
| HIPAA | §164.308(a)(4)(ii)(C) |
| PCI DSS | Req 8.2.4 |
| MITRE ATT&CK | T1078 |

---

### SPO-1.5 — Unmanaged Device Access Restricted

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** M365 Business Premium or Entra ID P1

**Description:**
SharePoint access from unmanaged devices is limited to browser-only or blocked.

**Business risk:**
Unmanaged devices have no endpoint controls. Data downloaded leaves the organization's security boundary.

**Remediation:**
Set-SPOTenant -ConditionalAccessPolicy AllowLimitedAccess

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-3, AC-17 |
| CIS Controls v8.1 | 3.3, 13.5 |
| CMMC 2.0 | AC.L1-3.1.2 |
| ISO/IEC 27001:2022 | A.8.1 |
| SOC 2 | CC6.6 |
| HIPAA | §164.310(d)(1), §164.312(a)(1) |
| PCI DSS | Req 1.3 |
| MITRE ATT&CK | T1213.002 |

---

### SPO-2.1 — OneDrive Sync Client Restricted to Managed Devices

**Severity:** High  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
OneDrive sync is restricted to computers joined to allowed Active Directory domains (the AD domain GUID allow-list).

**Business risk:**
Unrestricted sync allows personal, unmanaged devices to mirror all SharePoint and OneDrive content locally.

**Remediation:**
For computers joined to Active Directory: Set-SPOTenantSyncClientRestriction -Enable -DomainGuids '<AD domain GUID>' (the GUID from (Get-ADDomain).ObjectGUID, not the tenant ID). This restriction does not apply to Microsoft Entra-joined-only devices; for those, require a compliant device in Conditional Access and use SharePoint unmanaged-device access control (SPO-1.5).

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SC-28, AC-19 |
| CIS Controls v8.1 | 3.3, 13.5 |
| CMMC 2.0 | MP.L2-3.8.1 |
| ISO/IEC 27001:2022 | A.8.1 |
| SOC 2 | CC6.6, CC6.7 |
| HIPAA | §164.310(d)(1) |
| PCI DSS | Req 1.3 |
| MITRE ATT&CK | T1005 |

---

### SPO-2.2 — External Sharing Link Expiration Configured

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Anonymous sharing links are configured to expire after 30 days or less.

**Business risk:**
Permanent anonymous links remain accessible indefinitely even after the sharing need ends.

**Remediation:**
Set-SPOTenant -RequireAnonymousLinksExpireInDays 30

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-3 |
| CIS Controls v8.1 | 3.4 |
| CISA SCuBA | MS.SHAREPOINT.3.1v1 |
| CMMC 2.0 | AC.L2-3.1.3 |
| ISO/IEC 27001:2022 | A.5.18 |
| SOC 2 | CC6.3 |
| HIPAA | §164.308(a)(4)(ii)(C) |
| PCI DSS | Req 7.2.4 |
| MITRE ATT&CK | T1213.002 |

---

### SPO-2.3 — SharePoint Third-Party Apps From Store Restricted

**Severity:** Low  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Third-party app installation from the SharePoint store is disabled or restricted.

**Business risk:**
Store apps can access SharePoint data with user-granted permissions. Malicious or compromised apps exfiltrate data.

**Remediation:**
SharePoint Admin Center > Settings > Apps > disable apps from the SharePoint store.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | CM-7 |
| CIS Controls v8.1 | 2.5 |
| CMMC 2.0 | CM.L2-3.4.6 |
| ISO/IEC 27001:2022 | A.5.23, A.8.19 |
| SOC 2 | CC6.3, CC8.1 |
| HIPAA | §164.308(a)(4)(ii)(B) |
| PCI DSS | Req 6.4.3 |
| MITRE ATT&CK | T1195 |

---

### SPO-2.4 — Custom Script Disabled on SharePoint Sites

**Severity:** High  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Custom script execution is disabled on personal and all SharePoint sites.

**Business risk:**
Custom scripts enable JavaScript injection into SharePoint pages — XSS, credential harvesting, and data exfiltration.

**Remediation:**
Custom script is blocked by default. Review Active sites for any site where it is allowed: an allow set with Set-SPOSite -Identity <site URL> -DenyAddAndCustomizePages 0 reverts to not allowed within 24 hours. To block new custom script permanently, turn on Baseline security mode.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SC-18, SI-3 |
| CIS Controls v8.1 | 2.7 |
| CMMC 2.0 | SI.L1-3.14.2 |
| ISO/IEC 27001:2022 | A.8.28 |
| SOC 2 | CC6.8, CC8.1 |
| HIPAA | §164.312(c)(1), §164.308(a)(5)(ii)(B) |
| PCI DSS | Req 6.4.1 |
| MITRE ATT&CK | T1059 |

---

### SPO-2.5 — Third-Party Cloud Storage Connectors Disabled

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Third-party cloud storage providers (Dropbox, Box, Google Drive, ShareFile) are disabled so corporate files cannot be moved into storage the tenant does not control or audit. Verified against the Teams client configuration, which is the connector surface exposed to PowerShell; the Microsoft 365 admin center "Third-party storage services" toggle is not readable via API and remains a manual check.

**Business risk:**
Third-party storage integration allows organizational data to move to unmanaged cloud services outside DLP policy coverage.

**Remediation:**
Disable the connectors: Set-CsTeamsClientConfiguration -Identity Global -AllowDropBox $false -AllowBox $false -AllowGoogleDrive $false -AllowShareFile $false. Then confirm the separate Microsoft 365 admin center setting: admin.microsoft.com > Settings > Org settings > Services > Third-party storage services > off.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-4 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 8.1.1 |
| CIS Controls v8.1 | 3.3 |
| CMMC 2.0 | MP.L2-3.8.1 |
| ISO/IEC 27001:2022 | A.5.23 |
| SOC 2 | CC6.7 |
| HIPAA | §164.308(a)(4)(ii)(B), §164.312(e)(1) |
| PCI DSS | Req 7.2.4 |
| MITRE ATT&CK | T1048, T1567 |

---

### SPO-2.6 — Email Attestation Required for Sharing

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
External users must verify their email address before accessing shared SharePoint content.

**Business risk:**
Without email attestation, anonymous link recipients have no identity verification — links shared to wrong address are accessed by unintended parties.

**Remediation:**
Set-SPOTenant -EmailAttestationRequired $true -EmailAttestationReAuthDays 30

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | IA-3, AC-3 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.10 |
| CIS Controls v8.1 | 3.3 |
| CMMC 2.0 | IA.L1-3.5.2 |
| ISO/IEC 27001:2022 | A.5.17, A.5.18 |
| SOC 2 | CC6.2 |
| HIPAA | §164.308(a)(4)(ii)(C), §164.312(d) |
| PCI DSS | Req 8.3 |
| MITRE ATT&CK | T1078 |

---

### SPO-2.7 — Reauthentication Required for Sharing Links

**Severity:** Low  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Users accessing SharePoint via sharing links must reauthenticate periodically.

**Business risk:**
Persistent sharing link sessions allow access after the sharing intent has ended or the account has been compromised.

**Remediation:**
Set-SPOTenant -EmailAttestationReAuthDays 30

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-12 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.10 |
| CIS Controls v8.1 | 6.2 |
| CISA SCuBA | MS.SHAREPOINT.3.3v1 |
| CMMC 2.0 | AC.L2-3.1.11 |
| ISO/IEC 27001:2022 | A.5.17 |
| SOC 2 | CC6.1 |
| HIPAA | §164.312(d) |
| PCI DSS | Req 8.3 |
| MITRE ATT&CK | T1078 |

---

### SPO-2.8 — OneDrive Sync Restricted to Allowed AD Domain Computers

**Severity:** High  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
OneDrive sync is restricted to computers joined to allowed Active Directory domains (the AD domain GUID allow-list). This limits which computers can sync; it does not stop syncing to another organization's tenant, which is the OneDrive device policy AllowTenantList and is not read here.

**Business risk:**
Without the restriction, personal and unmanaged computers can sync organizational data. Syncing to another organization's tenant is controlled separately, on the device (AllowTenantList).

**Remediation:**
For computers joined to Active Directory: Set-SPOTenantSyncClientRestriction -Enable -DomainGuids '<AD domain GUID>' (the GUID from (Get-ADDomain).ObjectGUID, not the tenant ID). This restriction does not apply to Microsoft Entra-joined-only devices; for those, require a compliant device in Conditional Access and use SharePoint unmanaged-device access control (SPO-1.5). To stop syncing to other organizations' tenants, deploy the OneDrive policy 'Allow syncing OneDrive accounts for only specific organizations' (AllowTenantList) through Intune or Group Policy.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-4, SC-28 |
| CIS Controls v8.1 | 3.3, 13.5 |
| CMMC 2.0 | MP.L2-3.8.1 |
| ISO/IEC 27001:2022 | A.5.23, A.8.1 |
| SOC 2 | CC6.6, CC6.7 |
| HIPAA | §164.310(d)(1) |
| PCI DSS | Req 7.2.4 |
| MITRE ATT&CK | T1005 |

---

### SPO-3.1 — Site Collection Admin Access Reviewed

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Site collection administrators are reviewed periodically to ensure no excessive accumulation.

**Business risk:**
Site collection admins have full read/write access to all site content. Stale or excessive site admins are a data exfiltration risk.

**Remediation:**
Review site admins: Get-SPOSite -Limit ALL | ForEach-Object { Get-SPOUser -Site $_.Url -Group 'Site Collection Administrators' }

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-6(7) |
| CIS Controls v8.1 | 5.4, 6.8 |
| CMMC 2.0 | AC.L2-3.1.5 |
| ISO/IEC 27001:2022 | A.5.18, A.8.2 |
| SOC 2 | CC6.3 |
| HIPAA | §164.308(a)(4) |
| PCI DSS | Req 7.2.4 |
| MITRE ATT&CK | T1078 |

---

### SPO-3.2 — SharePoint Sharing Notifications Enabled

**Severity:** Low  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Content owners receive notifications when their files or folders are re-shared.

**Business risk:**
Silent re-sharing allows data to spread beyond intended recipients without the owner's awareness.

**Remediation:**
Set-SPOTenant -NotifyOwnersWhenItemsReshared $true

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-3, AU-12 |
| CIS Controls v8.1 | 3.14 |
| CMMC 2.0 | AC.L1-3.1.1 |
| ISO/IEC 27001:2022 | A.8.16 |
| SOC 2 | CC7.2 |
| HIPAA | §164.308(a)(1)(ii)(D) |
| PCI DSS | Req 10.7 |
| MITRE ATT&CK | T1213.002 |

---

### SPO-3.3 — OneDrive Version History Enabled

**Severity:** High  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Version history is enabled in OneDrive and SharePoint for ransomware recovery capability.

**Business risk:**
Without version history, ransomware-encrypted files cannot be recovered to a clean state. Version history is the primary ransomware recovery control for cloud storage.

**Remediation:**
Verify via SharePoint Admin Center > Settings that versioning is enabled and version limits are adequate (≥100 versions).

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | CP-9, CP-10 |
| CIS Controls v8.1 | 11.1, 11.2 |
| CMMC 2.0 | CM.L2-3.4.2 |
| ISO/IEC 27001:2022 | A.8.13 |
| SOC 2 | A1.2 |
| HIPAA | §164.312(c)(1), §164.308(a)(7)(ii)(A) |
| PCI DSS | Req 10.5 |
| MITRE ATT&CK | T1486 |

---

### SPO-3.4 — SharePoint Guest Access Expiration Required

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
External guest access to SharePoint requires periodic re-authentication and is configured to expire.

**Business risk:**
Permanent guest access accumulates over time — departed vendors and ex-clients retain access to organizational data indefinitely.

**Remediation:**
Set-SPOTenant -ExternalUserExpirationRequired $true -ExternalUserExpireInDays 60

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-2(3) |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.9 |
| CIS Controls v8.1 | 6.2, 3.4 |
| CMMC 2.0 | AC.L1-3.1.1 |
| ISO/IEC 27001:2022 | A.5.18 |
| SOC 2 | CC6.3 |
| HIPAA | §164.308(a)(4)(ii)(C) |
| PCI DSS | Req 8.2.4 |
| MITRE ATT&CK | T1078 |

### SPO-4.1 — Departed-User OneDrive Retention Configured

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
A deleted user OneDrive is retained long enough for the business to retrieve its contents before permanent deletion.

**Business risk:**
When a user account is deleted their OneDrive is kept for a configurable period and then destroyed. The default is 30 days, which is frequently shorter than the time it takes anyone to realise a departing employee was the only person holding a document. Once the period elapses the content is unrecoverable — there is no backup behind it.

**Remediation:**
Set-SPOTenant -DeletedUserPersonalSiteRetentionPeriodInDays 365 (maximum 3650). Pair it with an offboarding step that reassigns ownership of the OneDrive before the account is deleted, so retention is a safety net rather than the plan.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | CP-9, CP-10, SI-12 |
| CIS Controls v8.1 | 11.1, 3.4 |
| CMMC 2.0 | MP.L2-3.8.9 |
| MITRE ATT&CK | T1485, T1531 |
| ISO/IEC 27001:2022 | A.8.13 |
| SOC 2 | A1.2 |
| HIPAA | §164.308(a)(7)(ii)(A) |
| PCI DSS v4.0 | Req 10.5 |

---

### SPO-5.1 — SharePoint Infected Files Cannot Be Downloaded

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
A file SharePoint, OneDrive or Teams has detected as infected cannot be downloaded from the Virus Found page (Set-SPOTenant DisallowInfectedFileDownload = True).

**Business risk:**
By default users can still download a file detected as malicious, so a single click reintroduces malware the platform already caught onto an endpoint.

**Remediation:**
Set-SPOTenant -DisallowInfectedFileDownload $true

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-3 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.3.1 |
| CIS Controls v8.1 | 10.1 |
| CMMC 2.0 | SI.L1-3.14.2 |
| ISO/IEC 27001:2022 | A.8.7 |
| SOC 2 | CC6.8 |
| HIPAA | §164.308(a)(5)(ii)(B) |
| PCI DSS | Req 5.2 |
| MITRE ATT&CK | T1204.002, T1105 |

---

### SPO-5.2 — SharePoint and OneDrive Integration With Entra B2B Enabled

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Sharing a SharePoint or OneDrive file or folder with an external person creates a Microsoft Entra guest account (Set-SPOTenant EnableAzureADB2BIntegration = True), so Entra guest settings, access reviews and Conditional Access apply.

**Business risk:**
Without the integration, files are shared through SharePoint's own one-time passcodes with no guest account, so external recipients sit outside Entra access policies, MFA and access reviews and are hard to audit.

**Remediation:**
Set-SPOTenant -EnableAzureADB2BIntegration $true

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-2, AC-20 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.2 |
| CIS Controls v8.1 | 6.7 |
| CMMC 2.0 | AC.L1-3.1.1 |
| ISO/IEC 27001:2022 | A.5.16, A.5.19 |
| SOC 2 | CC6.2 |
| HIPAA | §164.312(a)(1) |
| PCI DSS | Req 8.2 |
| MITRE ATT&CK | T1078.004 |

---

### SPO-5.3 — OneDrive Content Sharing Restricted

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
OneDrive content can be shared only with people in the organization (OneDriveSharingCapability = Disabled), or SharePoint external sharing is off, which OneDrive cannot exceed.

**Business risk:**
Open OneDrive sharing lets users send personal and work files to anyone outside the organization, often without the file owner noticing, through links that are hard to track.

**Remediation:**
Set-SPOTenant -OneDriveSharingCapability Disabled. SharePoint admin center > Policies > Sharing > External sharing: set OneDrive to Only people in your organization; move external collaboration to governed SharePoint sites.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-3, AC-4 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.4 |
| CIS Controls v8.1 | 3.3 |
| CISA SCuBA | MS.SHAREPOINT.1.2v1 |
| CMMC 2.0 | AC.L1-3.1.1 |
| ISO/IEC 27001:2022 | A.5.14, A.8.12 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(1) |
| PCI DSS | Req 7.2 |
| MITRE ATT&CK | T1567.002, T1530 |

---

### SPO-5.4 — SharePoint Guests Cannot Share Items They Do Not Own

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Guests cannot reshare files, folders or sites they do not own (Set-SPOTenant PreventExternalUsersFromResharing = True, read from Graph isResharingByExternalUsersEnabled = False).

**Business risk:**
When guests can reshare, content reaches people its owner never chose, and the organization loses control of who outside it holds access.

**Remediation:**
Set-SPOTenant -PreventExternalUsersFromResharing $true. SharePoint admin center > Policies > Sharing > More external sharing settings: clear "Allow guests to share items they don't own".

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-3 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.5 |
| CIS Controls v8.1 | 3.3 |
| CMMC 2.0 | AC.L1-3.1.1 |
| ISO/IEC 27001:2022 | A.5.14, A.5.15 |
| SOC 2 | CC6.2 |
| HIPAA | §164.312(a)(1) |
| PCI DSS | Req 7.2 |
| MITRE ATT&CK | T1213.002, T1530 |

---

### SPO-5.5 — SharePoint External Sharing Limited to Allowed Domains

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
External sharing in SharePoint and OneDrive is limited to an allow list naming at least one approved domain (SharingDomainRestrictionMode = AllowList), or external sharing is off.

**Business risk:**
Without a domain allow list, a user can share content with any external domain, including one an attacker controls, an easy route for sending data out of the tenant.

**Remediation:**
Set-SPOTenant -SharingDomainRestrictionMode AllowList -SharingAllowedDomainList "partner1.com partner2.com". SharePoint admin center > Policies > Sharing > More external sharing settings > Limit external sharing by domain > Allow only specific domains.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-4, SC-7 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.6 |
| CIS Controls v8.1 | 3.3 |
| CISA SCuBA | MS.SHAREPOINT.1.3v1 |
| CMMC 2.0 | AC.L1-3.1.20 |
| ISO/IEC 27001:2022 | A.5.14, A.8.12 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(1) |
| PCI DSS | Req 1.4 |
| MITRE ATT&CK | T1567.002, T1537 |

---

### SPO-5.6 — SharePoint External Sharing Restricted by Security Group

**Severity:** Medium  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Only members of named security groups can share SharePoint and OneDrive content externally, with authenticated guests only (Get-SPOTenant WhoCanShareAuthenticatedGuestAllowList names at least one group), or external sharing is off.

**Business risk:**
When every user can share externally, one compromised account can send files to any outside address; limiting external sharing to a group keeps that right with the people who need it.

**Remediation:**
SharePoint admin center > Policies > Sharing > More external sharing settings: select "Allow only users in specific security groups to share externally", add the security group, and keep "Can share with" at Authenticated guests only.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-3, AC-6 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.8 |
| CIS Controls v8.1 | 6.8 |
| CMMC 2.0 | AC.L2-3.1.5 |
| ISO/IEC 27001:2022 | A.5.15, A.8.2 |
| SOC 2 | CC6.3 |
| HIPAA | §164.312(a)(1) |
| PCI DSS | Req 7.2 |
| MITRE ATT&CK | T1567.002, T1530 |

---

### SPO-5.7 — SharePoint Default Sharing Link Permission Is View

**Severity:** Low  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Sharing links default to view-only (Set-SPOTenant DefaultLinkPermission = View), so a user must deliberately choose edit.

**Business risk:**
With edit as the default, a link shared without changing the option lets every recipient change or delete the content, granting more access than the share usually needs.

**Remediation:**
Set-SPOTenant -DefaultLinkPermission View. SharePoint admin center > Policies > Sharing > File and folder links: set the default permission to View.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-6 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 7.2.11 |
| CIS Controls v8.1 | 3.3 |
| CISA SCuBA | MS.SHAREPOINT.2.2v1 |
| CMMC 2.0 | AC.L2-3.1.5 |
| ISO/IEC 27001:2022 | A.5.15, A.8.2 |
| SOC 2 | CC6.3 |
| HIPAA | §164.312(c)(1) |
| PCI DSS | Req 7.2 |
| MITRE ATT&CK | T1565.001 |

---

### SPO-5.8 — SharePoint Site Creation Restricted to Administrators

**Severity:** Low  |  **Category:** Collaboration  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Users cannot create SharePoint sites from SharePoint, OneDrive, PnP PowerShell or the REST API (Graph isSiteCreationEnabled = False). Creating a Microsoft 365 group or team still creates its connected site; AAD-16.2 judges that.

**Business risk:**
When any user can create a site, sites appear with no agreed owner, sharing setting or retention, and content the organization does not know about is hard to protect or hand over.

**Remediation:**
SharePoint admin center > Settings > Site creation: clear "Users can create SharePoint sites", Save. Agree first how a user asks for a site. Restrict Microsoft 365 group creation as well (AAD-16.2), because a group brings its own site.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | CM-7, AC-6 |
| CIS Controls v8.1 | 3.3 |
| CMMC 2.0 | CM.L2-3.4.6 |
| ISO/IEC 27001:2022 | A.5.9, A.8.3 |
| SOC 2 | CC6.1 |
| HIPAA | §164.308(a)(4)(ii)(B) |
| PCI DSS v4.0 | Req 7.2 |
| MITRE ATT&CK | T1213.002 |

---

*Generated from `Config/controls.json`*
