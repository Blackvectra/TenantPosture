# Exchange Online Baseline

**TenantPosture — Baseline Documentation**
*Product: Exchange Online*

---

## Introduction

This baseline lists the 42 Exchange Online controls evaluated by TenantPosture. Each control produces a finding of **Satisfied**, **Partial**, **Gap**, **Not Applicable** or **Error**.

This file is generated from `Config/controls.json`, which is the single source of truth for control IDs, titles, severities, remediation and framework citations. Do not edit it by hand — change the control definition and regenerate, or the two will disagree. `Testing/*.BaselineDocs.Tests.ps1` fails the build if they do.

**Severity breakdown:** 3 Critical · 20 High · 18 Medium · 1 Low

---

## Controls

### EXO-1.1 — Mailbox Audit Logging Enabled

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Organization-level mailbox audit logging is enabled and not disabled at the tenant or per-mailbox level.

**Business risk:**
Without mailbox auditing, there is no record of who accessed, sent, or deleted emails. BEC and data exfiltration investigation is impossible.

**Remediation:**
Set-OrganizationConfig -AuditDisabled $false

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AU-2, AU-12 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 6.1.1 |
| CIS Controls v8.1 | 8.2, 8.5 |
| CISA SCuBA | MS.EXO.13.1v1 |
| CMMC 2.0 | AU.L2-3.3.1 |
| ISO/IEC 27001:2022 | A.8.15 |
| SOC 2 | CC7.2 |
| HIPAA | §164.312(b) |
| PCI DSS | Req 10.2 |
| MITRE ATT&CK | T1114, T1070.008 |

---

### EXO-1.2 — SMTP Client Authentication Disabled

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
SMTP AUTH is disabled at the tenant level with no per-mailbox exceptions.

**Business risk:**
SMTP AUTH accepts passwords directly. Compromised accounts with SMTP AUTH enabled can send email without MFA, enabling BEC campaigns.

**Remediation:**
Set-TransportConfig -SmtpClientAuthenticationDisabled $true

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SC-8, IA-2 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 6.5.4 |
| CIS Controls v8.1 | 4.8 |
| CISA SCuBA | MS.EXO.5.1v1 |
| CMMC 2.0 | SC.L2-3.13.8 |
| ISO/IEC 27001:2022 | A.8.24 |
| SOC 2 | CC6.7, CC6.1 |
| HIPAA | §164.312(e)(1) |
| PCI DSS | Req 4.2.1 |
| MITRE ATT&CK | T1078, T1114.002 |

---

### EXO-1.3 — External Auto-Forwarding Blocked

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Outbound spam policy blocks automatic forwarding to external recipients. Remote domain wildcard has AutoForwardEnabled = false.

**Business risk:**
Compromised accounts set forwarding rules to exfiltrate all email to attacker addresses. Without this control, BEC exfiltration runs indefinitely.

**Remediation:**
Set AutoForwardingMode Off in every outbound spam policy in force: Default and each custom policy the finding names (Set-HostedOutboundSpamFilterPolicy -Identity <name> -AutoForwardingMode Off). Decide approved forwarding exceptions first, then run Set-RemoteDomain -Identity Default -AutoForwardEnabled $false: when one setting allows external forwarding and another blocks it, the block typically wins, so the remote-domain block also stops forwarding an exception policy allows.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SC-7, SI-8 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 6.2.1 |
| CIS Controls v8.1 | 3.13 |
| CISA SCuBA | MS.EXO.1.1v2 |
| CMMC 2.0 | SC.L1-3.13.1 |
| ISO/IEC 27001:2022 | A.8.12 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(1), §164.402 |
| PCI DSS | Req 3.4, Req 4.2 |
| MITRE ATT&CK | T1114.003 |

---

### EXO-1.4 — DKIM Signing Enabled for All Domains

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
DKIM signing is enabled for all accepted domains with 2048-bit keys on selector1 and selector2.

**Business risk:**
Without DKIM, email cannot be cryptographically verified and messages can be modified in transit without detection.

**Remediation:**
Enable-DkimSigningConfig -Identity domain.com. Publish the CNAME records from M365 admin center.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SC-8, SC-13 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 2.1.9 |
| CIS Controls v8.1 | 9.5 |
| CISA SCuBA | MS.EXO.3.1v1 |
| CMMC 2.0 | SC.L2-3.13.8 |
| ISO/IEC 27001:2022 | A.8.23, A.8.24 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(2)(i) |
| PCI DSS | Req 4.2 |
| MITRE ATT&CK | T1566, T1036.005 |

---

### EXO-1.5 — Anti-Phishing Impersonation Protection Enabled

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Every anti-phishing policy in force (a Strict or Standard preset whose Defender for Office 365 rule covers the recipients, then custom policies by priority, then the default) detects and acts on impersonation of the organization's own domains (organization domain protection) and of each user's frequent contacts (mailbox intelligence with intelligence-based protection), and protects the approved priority users with user impersonation protection. With no priority users approved, that part is not assessed.

**Business risk:**
Impersonation attacks are the primary BEC vector. Without protection, lookalike domains and display name spoofs reach inboxes undetected.

**Remediation:**
In every anti-phishing policy in force (Defender portal > Policies & rules > Threat policies > Anti-phishing), turn on "Enable domains to protect" including your own domains and "Enable mailbox intelligence" with "Enable intelligence for impersonation protection", and set each action to Quarantine or Move to Junk rather than Don't apply any action. Or: Set-AntiPhishPolicy -Identity <policy> -EnableOrganizationDomainsProtection $true -TargetedDomainProtectionAction Quarantine -EnableMailboxIntelligence $true -EnableMailboxIntelligenceProtection $true -MailboxIntelligenceProtectionAction MoveToJmf. The Standard or Strict preset security policy sets all of this.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-3, SI-8 |
| CIS Controls v8.1 | 9.7, 10.1 |
| CISA SCuBA | MS.DEFENDER.2.1v1 |
| CMMC 2.0 | SI.L1-3.14.2 |
| ISO/IEC 27001:2022 | A.8.7, A.8.23 |
| SOC 2 | CC6.8 |
| HIPAA | §164.308(a)(5)(ii)(B) |
| PCI DSS | Req 5.4.1 |
| MITRE ATT&CK | T1566.001, T1598.003 |

---

### EXO-1.6 — Modern Authentication Enabled

**Severity:** Critical  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Modern authentication (OAuth2) is enabled for Exchange Online.

**Business risk:**
Disabling modern auth forces basic authentication, making MFA ineffective for email clients and bypassing Conditional Access.

**Remediation:**
Set-OrganizationConfig -OAuth2ClientProfileEnabled $true

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | IA-2, SC-8 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 6.5.1 |
| CIS Controls v8.1 | 9.1 |
| CMMC 2.0 | IA.L2-3.5.3 |
| ISO/IEC 27001:2022 | A.5.17 |
| SOC 2 | CC6.1 |
| HIPAA | §164.312(d) |
| PCI DSS | Req 8.3 |
| MITRE ATT&CK | T1078, T1110 |

---

### EXO-1.7 — Honor DMARC Policy Enabled

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Anti-phishing policy honors the DMARC policy of sending domains, applying reject or quarantine as specified.

**Business risk:**
Without this setting, EXO ignores p=reject DMARC records from legitimate senders, accepting spoofed email from well-protected domains.

**Remediation:**
Set-AntiPhishPolicy -Identity "Office365 AntiPhish Default" -HonorDmarcPolicy $true

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-8 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 2.1.7 |
| CIS Controls v8.1 | 9.5 |
| CMMC 2.0 | SI.L1-3.14.2 |
| ISO/IEC 27001:2022 | A.8.23 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(2)(i) |
| PCI DSS | Req 5.4.1 |
| MITRE ATT&CK | T1566, T1036.005 |

---

### EXO-2.3 — POP3 Access Disabled

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
POP3 is disabled at the tenant level. POP3 uses basic authentication and cannot be protected by MFA.

**Business risk:**
POP3 allows credential-based email access that bypasses MFA and Conditional Access.

**Remediation:**
Disable for newly licensed mailboxes: Get-CASMailboxPlan -Filter {PopEnabled -eq $true} | Set-CASMailboxPlan -PopEnabled $false. Disable for existing mailboxes: Get-CASMailbox -ResultSize Unlimited | Set-CASMailbox -PopEnabled $false

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SC-8, IA-2 |
| CIS Controls v8.1 | 4.8 |
| CMMC 2.0 | SC.L2-3.13.8 |
| ISO/IEC 27001:2022 | A.8.24 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(2)(ii) |
| PCI DSS | Req 4.2.1 |
| MITRE ATT&CK | T1078, T1110 |

---

### EXO-2.4 — IMAP Access Disabled

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
IMAP is disabled at the tenant level. IMAP uses basic authentication and cannot be protected by MFA.

**Business risk:**
IMAP allows credential-based email access bypassing MFA and CA policies.

**Remediation:**
Disable for newly licensed mailboxes: Get-CASMailboxPlan -Filter {ImapEnabled -eq $true} | Set-CASMailboxPlan -ImapEnabled $false. Disable for existing mailboxes: Get-CASMailbox -ResultSize Unlimited | Set-CASMailbox -ImapEnabled $false

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SC-8, IA-2 |
| CIS Controls v8.1 | 4.8 |
| CMMC 2.0 | SC.L2-3.13.8 |
| ISO/IEC 27001:2022 | A.8.24 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(2)(ii) |
| PCI DSS | Req 4.2.1 |
| MITRE ATT&CK | T1078, T1110 |

---

### EXO-2.5 — Customer Lockbox Enabled

**Severity:** Medium  |  **Category:** Governance  |  **Automated:** Yes

**License required:** M365 E5 or E5 Compliance add-on

**Description:**
Customer Lockbox requires explicit admin approval before Microsoft support can access tenant data.

**Business risk:**
Without Customer Lockbox, Microsoft support can access tenant data without notification or approval during support cases.

**Remediation:**
Enable in M365 admin center > Settings > Security & privacy > Customer Lockbox. Requires E5 or E5 Compliance add-on.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-3, PE-18 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 1.3.6 |
| CIS Controls v8.1 | 3.3 |
| CMMC 2.0 | PE.L1-3.10.1 |
| ISO/IEC 27001:2022 | A.5.23, A.8.16 |
| SOC 2 | CC6.1, CC6.6 |
| HIPAA | §164.312(b) |
| PCI DSS | Req 7.2.5 |
| MITRE ATT&CK | T1078.004 |

---

### EXO-2.6 — Shared Mailboxes Block Direct Sign-In

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Shared mailbox accounts are blocked from direct sign-in (no active user account associated).

**Business risk:**
Shared mailboxes with active accounts can be signed into directly with a password, bypassing MFA. Attackers target shared mailboxes for persistence.

**Remediation:**
Get-Mailbox -ResultSize Unlimited -RecipientTypeDetails SharedMailbox | ForEach-Object { Update-MgUser -UserId $_.ExternalDirectoryObjectId -AccountEnabled:$false }

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-2, IA-2 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 1.2.2 |
| CIS Controls v8.1 | 5.3 |
| CMMC 2.0 | AC.L1-3.1.1 |
| ISO/IEC 27001:2022 | A.5.16, A.8.5 |
| SOC 2 | CC6.1 |
| HIPAA | §164.312(a)(2)(i) |
| PCI DSS | Req 8.2.1 |
| MITRE ATT&CK | T1078, T1098 |

---

### EXO-3.1 — Connection Filter Safe List Bypass Disabled

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Microsoft safe list bypass is disabled on the default connection filter policy.

**Business risk:**
Safe list bypass allows senders on Microsoft-maintained lists to skip all EOP filtering — third-party senders can exploit this.

**Remediation:**
Set-HostedConnectionFilterPolicy -Identity Default -EnableSafeList $false

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-8 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 2.1.13 |
| CIS Controls v8.1 | 9.7 |
| CMMC 2.0 | SI.L2-3.14.7 |
| ISO/IEC 27001:2022 | A.8.7 |
| SOC 2 | CC6.8 |
| HIPAA | §164.308(a)(5)(ii)(B) |
| PCI DSS | Req 5.4.1 |
| MITRE ATT&CK | T1566 |

---

### EXO-3.2 — Outbound Spam Sending Limits Configured

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Outbound spam policy is configured with appropriate per-user sending limits and admin notification.

**Business risk:**
Compromised accounts can send mass phishing without rate limiting. Limits and alerts provide early BEC detection.

**Remediation:**
Set-HostedOutboundSpamFilterPolicy: configure RecipientLimitInternalPerHour, RecipientLimitExternalPerHour, ActionWhenThresholdReached = Alert.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-8, AU-12 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 2.1.15 |
| CIS Controls v8.1 | 9.7 |
| CMMC 2.0 | SI.L2-3.14.7 |
| ISO/IEC 27001:2022 | A.8.7, A.8.16 |
| SOC 2 | CC6.8, CC7.2 |
| HIPAA | §164.308(a)(5)(ii)(B), §164.402 |
| PCI DSS | Req 5.4 |
| MITRE ATT&CK | T1078, T1114.003 |

---

### EXO-3.3 — Alert Policy — Email Forwarding Rules

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
An alert policy notifies admins when new email forwarding rules are created.

**Business risk:**
Forwarding rules are the primary BEC persistence mechanism. Without alerts, silent exfiltration continues indefinitely.

**Remediation:**
Defender portal > Policies > Alert policies > Enable: Email forwarding activities.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AU-12, SI-4 |
| CIS Controls v8.1 | 8.11, 13.1 |
| CISA SCuBA | MS.DEFENDER.5.1v1 |
| CMMC 2.0 | AU.L2-3.3.1 |
| ISO/IEC 27001:2022 | A.8.16 |
| SOC 2 | CC7.2, CC7.3 |
| HIPAA | §164.308(a)(1)(ii)(D), §164.308(a)(6) |
| PCI DSS | Req 10.7 |
| MITRE ATT&CK | T1114.003 |

---

### EXO-3.4 — Alert Policy — Unusual Mail Volume

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
An alert policy detects unusual increases in email reported as phish by users.

**Business risk:**
Volume spikes indicate active phishing campaigns. Without alerts, campaigns run until users complain.

**Remediation:**
Defender portal > Policies > Alert policies > Enable: Unusual increase in email reported as phish.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-4, AU-12 |
| CIS Controls v8.1 | 13.1, 8.11 |
| CISA SCuBA | MS.DEFENDER.5.1v1 |
| CMMC 2.0 | SI.L2-3.14.6 |
| ISO/IEC 27001:2022 | A.8.16 |
| SOC 2 | CC7.2, CC7.3 |
| HIPAA | §164.308(a)(1)(ii)(D), §164.308(a)(6) |
| PCI DSS | Req 10.7 |
| MITRE ATT&CK | T1566 |

---

### EXO-3.5 — Transport Rules Changes Audited

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Organization-level audit logging captures transport rule creation and modification.

**Business risk:**
Attackers create transport rules to reroute or intercept mail. Without audit logs, rule changes are invisible.

**Remediation:**
Set-OrganizationConfig -AuditDisabled $false

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AU-2, AU-12 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 3.1.1 |
| CIS Controls v8.1 | 8.2, 8.5 |
| CISA SCuBA | MS.DEFENDER.6.1v1 |
| CMMC 2.0 | AU.L2-3.3.1 |
| ISO/IEC 27001:2022 | A.8.15, A.8.32 |
| SOC 2 | CC7.2, CC8.1 |
| HIPAA | §164.312(b), §164.308(a)(1)(ii)(D) |
| PCI DSS | Req 10.2, Req 6.5.3 |
| MITRE ATT&CK | T1114, T1070.008 |

---

### EXO-4.1 — Mailbox Audit Log Age Limit Sufficient

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Mailbox audit log retention is set to at least 90 days (180 days recommended).

**Business risk:**
Short audit retention prevents investigation of incidents discovered after the retention window closes. 90 days is the absolute minimum for most IR scenarios.

**Remediation:**
Get-Mailbox -ResultSize Unlimited | Set-Mailbox -AuditLogAgeLimit 180

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AU-11 |
| CIS Controls v8.1 | 8.10 |
| CISA SCuBA | MS.DEFENDER.6.3v1 |
| CMMC 2.0 | AU.L2-3.3.2 |
| ISO/IEC 27001:2022 | A.8.15 |
| SOC 2 | CC7.2, A1.2 |
| HIPAA | §164.312(b) |
| PCI DSS | Req 10.5 |
| MITRE ATT&CK | T1070.008 |

---

### EXO-4.2 — Admin Audit Log Enabled

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Exchange admin audit logging captures all cmdlet execution by administrators.

**Business risk:**
Without admin audit logs, malicious or accidental admin changes (transport rules, forwarding, policy changes) are not recorded.

**Remediation:**
Set-AdminAuditLogConfig -AdminAuditLogEnabled $true

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AU-2, AU-12 |
| CIS Controls v8.1 | 8.2, 8.5 |
| CISA SCuBA | MS.DEFENDER.6.1v1 |
| CMMC 2.0 | AU.L2-3.3.1 |
| ISO/IEC 27001:2022 | A.8.15, A.8.18 |
| SOC 2 | CC7.2, CC8.1 |
| HIPAA | §164.312(b) |
| PCI DSS | Req 10.2 |
| MITRE ATT&CK | T1070.008 |

---

### EXO-4.3 — Safe Attachments for SharePoint OneDrive Teams Enabled

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Safe Attachments ATP protection is enabled globally for SharePoint, OneDrive, and Teams file scanning.

**Business risk:**
Without this setting, malicious files uploaded to SharePoint/OD/Teams are not sandboxed. Files can be shared across the tenant before detection.

**Remediation:**
Defender portal > Policies > Safe Attachments > Global settings > Enable Defender for Office 365 for SharePoint, OneDrive, and Teams.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-3 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 2.1.5 |
| CIS Controls v8.1 | 9.7, 10.1 |
| CISA SCuBA | MS.DEFENDER.1.1v1 |
| CMMC 2.0 | SI.L1-3.14.2 |
| ISO/IEC 27001:2022 | A.8.7 |
| SOC 2 | CC6.8 |
| HIPAA | §164.308(a)(5)(ii)(B) |
| PCI DSS | Req 5.2 |
| MITRE ATT&CK | T1566.001, T1204.002 |

---

### EXO-4.4 — Anti-Spam Inbound Policy Properly Configured

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
Every inbound anti-spam policy in force (preset, custom and default, in Microsoft's order of precedence) moves spam to Junk Email or quarantines it (SpamAction), uses a bulk email threshold of 6 or lower (BulkThreshold), and has zero-hour auto purge on for spam and phishing (SpamZapEnabled, PhishZapEnabled).

**Business risk:**
Misconfigured inbound anti-spam allows higher volumes of spam and phishing to reach user inboxes.

**Remediation:**
Set-HostedContentFilterPolicy -Identity Default -SpamAction MoveToJmf -BulkThreshold 6 -SpamZapEnabled $true -PhishZapEnabled $true, and the same on every custom anti-spam policy in force, or apply the Standard or Strict preset security policy.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-8 |
| CIS Controls v8.1 | 9.7 |
| CISA SCuBA | MS.DEFENDER.1.2v1 |
| CMMC 2.0 | SI.L1-3.14.2 |
| ISO/IEC 27001:2022 | A.8.7 |
| SOC 2 | CC6.8 |
| HIPAA | §164.308(a)(5)(ii)(B) |
| PCI DSS | Req 5.4 |
| MITRE ATT&CK | T1566 |

---

### EXO-5.1 — Per-User Mailbox Audit Logging Enabled for All Mailboxes

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
AuditEnabled is set to $true on all mailboxes — no mailboxes have audit logging explicitly disabled.

**Business risk:**
Mailboxes without audit logging cannot be investigated after a BEC incident. Inbox rules, delegation grants, and mail access are not recorded for unaudited mailboxes.

**Remediation:**
Get-Mailbox -ResultSize Unlimited | Where-Object { $_.AuditEnabled -eq $false } | Set-Mailbox -AuditEnabled $true.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AU-2, AU-12 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 6.1.1 |
| CIS Controls v8.1 | 8.2, 8.5 |
| CISA SCuBA | MS.EXO.13.1v1 |
| CMMC 2.0 | AU.L2-3.3.1 |
| ISO/IEC 27001:2022 | A.8.15 |
| SOC 2 | CC7.2 |
| HIPAA | §164.312(b) |
| PCI DSS | Req 10.2 |
| MITRE ATT&CK | T1114, T1070.008 |

---

### EXO-5.2 — Priority Account Protection Active in Anti-Phishing Policy

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Defender for Office 365 Plan 1 (M365 Business Premium)

**Description:**
Tagged priority accounts are explicitly protected by targeted user impersonation protection in Defender anti-phishing policy.

**Business risk:**
Priority accounts are the highest-value BEC targets. Without explicit impersonation protection, spoofed executive emails are handled the same as general spam.

**Remediation:**
Set-AntiPhishPolicy > TargetedUsersToProtect — add executive UPNs. Enable EnableTargetedUserProtection.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-3 |
| CIS Controls v8.1 | 9.7, 10.1 |
| CISA SCuBA | MS.DEFENDER.2.1v1 |
| CMMC 2.0 | SI.L1-3.14.2 |
| ISO/IEC 27001:2022 | A.8.2 |
| SOC 2 | CC6.1 |
| HIPAA | Not cited: no Security Rule specification matches what this control checks (docs/HIPAA-CITATION-CORRECTIONS.md) |
| PCI DSS | Req 7.2.4 |
| MITRE ATT&CK | T1566, T1036.005 |

---

### EXO-5.3 — No Allowed Sender Domains Bypassing Anti-Spam Filtering

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
The anti-spam policy contains no allowed sender domains that would cause all mail from those domains to bypass EOP filtering.

**Business risk:**
Allowed sender domains are one of the most common misconfigurations in M365. If a permitted domain is compromised, all mail from it bypasses spam and malware filtering entirely.

**Remediation:**
Set-HostedContentFilterPolicy -Identity Default -AllowedSenderDomains @() — remove all allowed sender domains. Use mail flow rules for legitimate trusted partner exemptions with scoped conditions instead.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-8 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 2.1.14 |
| CIS Controls v8.1 | 9.7 |
| CMMC 2.0 | SI.L1-3.14.2 |
| ISO/IEC 27001:2022 | A.8.7 |
| SOC 2 | CC6.8 |
| HIPAA | §164.308(a)(5)(ii)(B) |
| PCI DSS | Req 5.4.1 |
| MITRE ATT&CK | T1566 |

---

### EXO-6.1 — Mailboxes with External Email Forwarding — Named List

**Severity:** Critical  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
Identifies every mailbox with a ForwardingSmtpAddress set to an external domain.

**Business risk:**
External email forwarding is the #1 BEC persistence technique. An attacker who compromises a mailbox sets forwarding to maintain access even after a password reset. Forwarding to a personal account also creates an unauthorized data copy outside organizational control.

**Remediation:**
For each listed mailbox: verify the forwarding is intentional and business-justified. Remove unauthorized: Set-Mailbox -Identity <upn> -ForwardingSmtpAddress $null. Also set transport rule to block auto-forward and create an alert policy for new forwarding rules.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-4 |
| CIS Controls v8.1 | 3.13, 8.11 |
| CISA SCuBA | MS.EXO.1.1v2 |
| CMMC 2.0 | AC.L1-3.1.2 |
| ISO/IEC 27001:2022 | A.8.12 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(1), §164.402 |
| PCI DSS | Req 3.4, Req 4.2 |
| MITRE ATT&CK | T1114.003 |

---

### EXO-6.2 — Shared Mailboxes with Sign-In Enabled — Named List

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
Identifies shared mailboxes where the associated user account has interactive sign-in enabled.

**Business risk:**
Shared mailboxes are designed to be accessed via delegation, not direct login. An enabled shared mailbox account bypasses the per-user MFA requirement — it's a permanent backdoor into email with no authentication strength requirement.

**Remediation:**
Update-MgUser -UserId <guid> -AccountEnabled:$false for each shared mailbox account. Or in M365 Admin: Active users > select user > Block sign-in. Verify delegates can still access via Outlook.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | IA-5 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 1.2.2 |
| CIS Controls v8.1 | 5.3 |
| CMMC 2.0 | IA.L1-3.5.1 |
| ISO/IEC 27001:2022 | A.5.16 |
| SOC 2 | CC6.1 |
| HIPAA | §164.312(a)(2)(i) |
| PCI DSS | Req 8.2.1 |
| MITRE ATT&CK | T1078 |

---

### EXO-6.3 — Mailboxes with Audit Logging Disabled — Named List

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
Identifies mailboxes with AuditEnabled explicitly set to $false.

**Business risk:**
A compromised mailbox with audit disabled cannot be investigated. After a BEC incident, forensics cannot determine what emails were read, what rules were created, who accessed the mailbox, or when the compromise began.

**Remediation:**
Get-Mailbox -ResultSize Unlimited | Where-Object { $_.AuditEnabled -eq $false } | Set-Mailbox -AuditEnabled $true

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AU-2 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 6.1.3 |
| CIS Controls v8.1 | 8.2, 8.5 |
| CISA SCuBA | MS.EXO.13.1v1 |
| CMMC 2.0 | AU.L2-3.3.1 |
| ISO/IEC 27001:2022 | A.8.15 |
| SOC 2 | CC7.2 |
| HIPAA | §164.312(b) |
| PCI DSS | Req 10.2 |
| MITRE ATT&CK | T1114, T1070.008 |

---

### EXO-6.4 — Per-User SMTP AUTH Override — Named List

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
Identifies users with individual SMTP AUTH enabled, bypassing the org-level SMTP AUTH disable.

**Business risk:**
SMTP AUTH does not support MFA. Users with per-user SMTP AUTH enabled can authenticate to Exchange via legacy protocols with just a password — bypassing all Conditional Access policies and MFA requirements.

**Remediation:**
For each listed user: Set-CASMailbox -Identity <upn> -SmtpClientAuthenticationDisabled $true. If SMTP AUTH is required (printer, scanner, legacy app) use a dedicated service account with a strong password and IP restriction.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | IA-2 |
| CIS Controls v8.1 | 4.8 |
| CISA SCuBA | MS.EXO.5.1v1 |
| CMMC 2.0 | IA.L2-3.5.3 |
| ISO/IEC 27001:2022 | A.8.24 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(1) |
| PCI DSS | Req 4.2.1 |
| MITRE ATT&CK | T1078, T1110 |

---

### EXO-7.1 — No Mailbox Forwarding to External Addresses

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
No mailboxes have a ForwardingSmtpAddress configured to an external recipient. Server-side mailbox forwarding is a common BEC persistence channel that silently exfiltrates all inbound mail.

**Business risk:**
ForwardingSmtpAddress is set at the mailbox level and survives password resets and license changes. Attackers who compromise a single mailbox use it to maintain visibility into the victim's mail after the initial intrusion is contained. It is also a common insider exfil vector for departing employees.

**Remediation:**
Get-Mailbox -ResultSize Unlimited -Filter "ForwardingSmtpAddress -ne `$null" | Set-Mailbox -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false. Also block at transport layer: Set-RemoteDomain Default -AutoForwardEnabled $false.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AU-6, IR-4, SI-4 |
| CIS Controls v8.1 | 3.13, 8.11 |
| CISA SCuBA | MS.EXO.1.1v2 |
| CMMC 2.0 | AU.L2-3.3.5, IR.L2-3.6.1, SI.L2-3.14.6 |
| ISO/IEC 27001:2022 | A.8.12 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(1), §164.402 |
| PCI DSS | Req 3.4 |
| MITRE ATT&CK | T1114.003 |

---

### EXO-7.2 — No Inbox Rules Forwarding Externally

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
No mailbox inbox rules use ForwardTo, RedirectTo, or ForwardAsAttachmentTo to deliver mail to external recipients. Inbox rules are the classic post-credential-compromise persistence channel (MITRE T1114.003).

**Business risk:**
Inbox rules created by an attacker after credential compromise will quietly forward mail of interest (finance, executives, password resets) to an attacker-controlled address. They bypass ForwardingSmtpAddress monitoring and survive sign-in revocation if the rule was created before the revoke.

**Remediation:**
Audit: foreach ($m in Get-Mailbox -ResultSize Unlimited) { Get-InboxRule -Mailbox $m.UserPrincipalName | Where-Object { $_.ForwardTo -or $_.RedirectTo -or $_.ForwardAsAttachmentTo } }. Disable: Disable-InboxRule -Mailbox <UPN> -Identity <RuleName>. Block at transport: Set-RemoteDomain Default -AutoForwardEnabled $false.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AU-6, IR-4, SI-4 |
| CIS Controls v8.1 | 3.13, 8.11 |
| CISA SCuBA | MS.EXO.1.1v2 |
| CMMC 2.0 | AU.L2-3.3.5, IR.L2-3.6.1, SI.L2-3.14.6 |
| ISO/IEC 27001:2022 | A.8.12 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(1), §164.402 |
| PCI DSS | Req 3.4 |
| MITRE ATT&CK | T1114.003 |

---

### EXO-7.3 — No Mailboxes with Per-User Audit Explicitly Disabled

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
No mailboxes have AuditEnabled = $false set explicitly. As of January 2019, mailbox audit is on by default org-wide; explicit per-user disable is a deliberate override and almost always wrong.

**Business risk:**
Mailboxes with audit explicitly disabled cannot be investigated after a compromise. Inbox-rule creation, mail access by delegates, and sent-item modification are not captured for the disabled mailbox — a deliberate or accidental blind spot that thwarts incident response.

**Remediation:**
Get-Mailbox -ResultSize Unlimited | Where-Object { $_.AuditEnabled -eq $false } | Set-Mailbox -AuditEnabled $true. For a single mailbox: Set-Mailbox -Identity <UPN> -AuditEnabled $true.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AU-2, AU-3, AU-12 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 6.1.3 |
| CIS Controls v8.1 | 8.2, 8.5 |
| CISA SCuBA | MS.EXO.13.1v1 |
| CMMC 2.0 | AU.L2-3.3.1, AU.L2-3.3.2 |
| ISO/IEC 27001:2022 | A.8.15 |
| SOC 2 | CC7.2 |
| HIPAA | §164.312(b) |
| PCI DSS | Req 10.2 |
| MITRE ATT&CK | T1070.008 |

---

### EXO-7.4 — No Per-User SMTP AUTH Overrides

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
No mailboxes have SmtpClientAuthenticationDisabled = $false set at the mailbox level. Per-user overrides bypass the tenant-level SMTP AUTH disable and re-enable basic authentication for that mailbox.

**Business risk:**
Per-user SMTP AUTH exceptions re-enable basic auth for the affected mailboxes — bypassing MFA and Conditional Access. They are a classic password-spray and credential-stuffing target, and they are usually granted ad-hoc for legacy scanners or line-of-business apps and then forgotten.

**Remediation:**
For each affected mailbox: Set-CASMailbox -Identity <UPN> -SmtpClientAuthenticationDisabled $true. Migrate senders to OAuth-based SMTP (Microsoft Graph sendMail API) or App Passwords with MFA. For multifunction devices/scanners, prefer SMTP relay via on-prem connector with IP allowlist, or Direct Send (anonymous) — neither requires basic auth.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | IA-2, SC-8, SI-4 |
| CIS Controls v8.1 | 4.8 |
| CISA SCuBA | MS.EXO.5.1v1 |
| CMMC 2.0 | IA.L2-3.5.3, SC.L2-3.13.8, SI.L2-3.14.6 |
| ISO/IEC 27001:2022 | A.8.24 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(1) |
| PCI DSS | Req 4.2.1 |
| MITRE ATT&CK | T1110.003, T1078 |

### EXO-8.1 — Mail Flow Connectors Reviewed and Hardened

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (EOP)

**Description:**
Every enabled inbound and outbound connector is recognized, TLS-enforced, and scoped to known senders or recipients.

**Business risk:**
A connector reroutes mail into or out of the tenant at the transport layer. An attacker who adds one has persistence that survives every password reset and MFA enrollment, because it lives in no mailbox and looks nothing like an inbox rule. An inbound connector scoped to no sender IP or domain will accept mail claiming to be from any domain; an outbound connector routing all mail through a smart host puts every outbound message through infrastructure that may not be yours.

**Remediation:**
Exchange admin center > Mail flow > Connectors. Review every enabled connector against a known list. Delete any nobody recognizes. On inbound connectors set RequireTls $true and scope to specific SenderIPAddresses, SenderDomains or the sending server's TLS certificate (TlsSenderCertificateName with RestrictDomainsToCertificate). On outbound connectors set TlsSettings to EncryptionOnly or better and avoid a * recipient domain unless a smart host genuinely handles all mail.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-4, SC-7, SC-8, SI-4 |
| CIS Controls v8.1 | 4.1, 13.4 |
| CMMC 2.0 | SC.L1-3.13.1, SC.L2-3.13.8 |
| MITRE ATT&CK | T1071.003, T1114.003, T1090 |
| ISO/IEC 27001:2022 | A.8.20 |
| SOC 2 | CC6.6 |
| HIPAA | §164.312(e)(1) |
| PCI DSS v4.0 | Req 1.3 |

### EXO-8.2 — No Transport Rule Redirects Mail Externally

**Severity:** Critical  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (EOP)

**Description:**
No enforced transport rule redirects, copies, adds a recipient, moderates or routes mail to a destination outside the tenant, and no rule sends an incident report outside it.

**Business risk:**
A transport rule that sends mail to an external address is organization-wide exfiltration applied at the transport layer. No mailbox carries a forwarding flag, so the per-mailbox forwarding controls (EXO-1.3, EXO-7.1, EXO-7.2) are blind to it. One rule can copy every inbound invoice or every message matching a keyword to an attacker, silently and indefinitely.

**Remediation:**
Exchange admin center > Mail flow > Rules. Inspect every enabled rule for RedirectMessageTo, BlindCopyTo, CopyTo, AddToRecipients, ModerateMessageByUser and GenerateIncidentReport recipients outside your accepted domains, and for RouteMessageOutboundConnector naming a connector whose smart host is not yours. Rules in test mode (Audit, AuditAndNotify) run no delivery action but still send incident reports. Remove any not documented and approved. Also review rules setting SCL -1, which bypass spam filtering for whatever they match.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-4, AC-20, SC-7, SI-4 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 6.2.1 |
| CIS Controls v8.1 | 3.3, 13.4 |
| CMMC 2.0 | AC.L1-3.1.3, SC.L1-3.13.1 |
| MITRE ATT&CK | T1114.003, T1020, T1537 |
| ISO/IEC 27001:2022 | A.8.12 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(1) |
| PCI DSS v4.0 | Req 1.3 |

### EXO-9.1 — Mailboxes Protected by Hold or Retention Policy

**Severity:** High  |  **Category:** Email  |  **Automated:** Yes

**License required:** Exchange Online Plan 2 or Exchange Online Archiving (M365 Business Premium, E3, E5)

**Description:**
Every mailbox is covered by a litigation hold, an In-Place hold, or a retention policy, so content survives deletion of the item, the mailbox, or the account.

**Business risk:**
Without a hold, a mailbox is not recoverable once the account is deleted — Microsoft keeps it 30 days and then it is gone permanently. A hard-deleted item is gone as soon as the recoverable-items window closes. This is the control that decides whether a ransomware or insider incident is a recovery exercise or a permanent loss, and it is the one clients assume is already in place because Microsoft is hosting the mail.

**Remediation:**
Apply a Purview retention policy scoped to all Exchange mailboxes (Purview > Data lifecycle management > Retention policies), or enable litigation hold per mailbox: Set-Mailbox -Identity <UPN> -LitigationHoldEnabled $true -LitigationHoldDuration <days>. A tenant-wide retention policy is the maintainable option; per-mailbox litigation hold does not follow new starters.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | CP-9, CP-10, AU-11, SI-12 |
| CIS Controls v8.1 | 11.1, 11.2 |
| CMMC 2.0 | AU.L2-3.3.1, MP.L2-3.8.9 |
| MITRE ATT&CK | T1485, T1486, T1070.008 |
| ISO/IEC 27001:2022 | A.8.13 |
| SOC 2 | A1.2 |
| HIPAA | §164.308(a)(7)(ii)(A) |
| PCI DSS v4.0 | Req 10.5 |

### EXO-9.2 — Deleted Item Retention Window at Maximum

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
Mailboxes retain deleted items for the full 30 days rather than the 14-day default.

**Business risk:**
RetainDeletedItemsFor is the window in which a user, an administrator or an attacker-deleted message can still be recovered without a hold. It defaults to 14 days. Business email compromise and ransomware are routinely discovered later than a fortnight, and mail deleted by an attacker covering their tracks is unrecoverable once the window closes — including the evidence of what they did.

**Remediation:**
Set-Mailbox -Identity <UPN> -RetainDeletedItemsFor 30. Apply tenant-wide with: Get-Mailbox -ResultSize Unlimited | Set-Mailbox -RetainDeletedItemsFor 30. 30 days is the maximum; beyond it requires a hold (EXO-9.1).

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | CP-10, AU-11, SI-12 |
| CIS Controls v8.1 | 11.1 |
| CMMC 2.0 | AU.L2-3.3.1 |
| MITRE ATT&CK | T1070.008, T1485 |
| ISO/IEC 27001:2022 | A.8.13 |
| SOC 2 | A1.2 |
| HIPAA | §164.308(a)(7)(ii)(A) |
| PCI DSS v4.0 | Req 10.5 |

---

### EXO-10.1 — External Calendar Sharing Not Available

**Severity:** Low  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
The Default Sharing Policy is disabled (Enabled = False), so users cannot share their calendars with people outside the organization, and no other enabled sharing policy shares calendars with every domain (*) or through anonymous published links (Anonymous).

**Business risk:**
A calendar shared outside the organization tells an attacker who works with whom, when an executive is traveling or out of the office, and which meetings to imitate, the reconnaissance behind a convincing business email compromise or a well-timed payment fraud.

**Remediation:**
Microsoft 365 admin center > Settings > Org settings > Services > Calendar: clear 'Let your users share their calendars with people outside of your organization'. Or: Set-SharingPolicy -Identity 'Default Sharing Policy' -Enabled $false. Review any other enabled sharing policy that shares calendars with * or Anonymous and disable it or limit it to named partner domains.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-3 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 1.3.3 |
| CIS Controls v8.1 | 3.3 |
| CISA SCuBA | MS.EXO.6.2v1 |
| CMMC 2.0 | AC.L2-3.1.3 |
| ISO/IEC 27001:2022 | A.5.14 |
| SOC 2 | CC6.7 |
| HIPAA | §164.308(a)(4)(ii)(B) |
| PCI DSS v4.0 | Req 7.2 |
| MITRE ATT&CK | T1591 |

---

### EXO-10.2 — Additional Storage Providers Restricted in Outlook on the Web

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (M365 Business Standard+)

**Description:**
The default Outlook on the web mailbox policy, and every other Outlook on the web mailbox policy, sets AdditionalStorageProvidersAvailable = False, so users cannot open or attach files from third-party storage services (Box, Dropbox, Google Drive, personal OneDrive and others) in Outlook on the web.

**Business risk:**
Third-party storage services sit outside the organization's control and data protection: a user can attach company files from, or save them to, a personal account, and a file from an untrusted service reaches the mailbox without the organization's own scanning and sharing rules.

**Remediation:**
Set-OwaMailboxPolicy -Identity OwaMailboxPolicy-Default -AdditionalStorageProvidersAvailable $false, and the same on any other Outlook on the web mailbox policy (Get-OwaMailboxPolicy).

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-20, CM-7 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 6.5.3 |
| CIS Controls v8.1 | 4.8 |
| CMMC 2.0 | AC.L1-3.1.20 |
| ISO/IEC 27001:2022 | A.5.23 |
| SOC 2 | CC6.7 |
| HIPAA | §164.308(a)(4)(ii)(B) |
| PCI DSS v4.0 | Req 12.3.4 |
| MITRE ATT&CK | T1567.002 |

---

### EXO-10.3 — Connection Filter IP Allow List Not Used

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (EOP)

**Description:**
The IP Allow List of the connection filter policy is empty, so no source IP address skips spam filtering and sender authentication checks.

**Business risk:**
Mail from an IP address on the allow list skips spam filtering and SPF, DKIM and DMARC checks; only malware and high confidence phishing are still filtered. A shared or compromised sending service on the list delivers spoofed and phishing mail straight to the inbox.

**Remediation:**
Microsoft Defender portal > Email & collaboration > Policies & rules > Threat policies > Anti-spam > Connection filter policy (Default) > Edit connection filter policy: remove every entry under 'Always allow messages from the following IP addresses or address range'. Or: Set-HostedConnectionFilterPolicy -Identity Default -IPAllowList @{}. Allow a trusted sender with a mail flow rule that also checks authentication, not by IP alone.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-8 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 2.1.12 |
| CIS Controls v8.1 | 9.7 |
| CMMC 2.0 | SI.L1-3.14.2 |
| ISO/IEC 27001:2022 | A.8.7 |
| SOC 2 | CC6.8 |
| HIPAA | §164.308(a)(5)(ii)(B) |
| PCI DSS v4.0 | Req 5.4.1 |
| MITRE ATT&CK | T1566 |

### EXO-11.1 — Mailbox Audit Actions Configured

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
Every user and shared mailbox audits the mailbox actions Microsoft audits by default for the Admin, Delegate and Owner sign-in types: either the sign-in type is Microsoft-managed (listed in DefaultAuditSet) or its customized list still includes every default action. Judged on every mailbox read, up to a cap of 5,000.

**Business risk:**
A mailbox whose audited actions were customized records only the actions on its list, and Microsoft does not add new default actions to it. Actions left off the list, such as inbox rule changes or MailItemsAccessed, leave no mailbox audit record, so a compromise of that mailbox cannot be reconstructed.

**Remediation:**
Restore Microsoft's managed audit actions on each mailbox the finding names: Set-Mailbox -Identity <mailbox> -DefaultAuditSet Admin,Delegate,Owner. If the organization must audit a custom list, keep every default action in it and add new ones as Microsoft releases them (Microsoft Learn, "Manage mailbox auditing").

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AU-2 |
| CIS Controls v8.1 | 8.2, 8.5 |
| CMMC 2.0 | AU.L2-3.3.1 |
| ISO/IEC 27001:2022 | A.8.15 |
| SOC 2 | CC7.2 |
| HIPAA | §164.312(b) |
| PCI DSS v4.0 | Req 10.2 |
| MITRE ATT&CK | T1114, T1070.008 |

### EXO-11.2 — Journal Rules Reviewed

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
Advisory: lists every enabled journal rule with its scope, recipient and destination. In Exchange Online a journal rule delivers a copy of the mail it covers to an address outside Exchange Online. Whether a destination is an authorized archive is for the organization to confirm, so this control is never scored.

**Business risk:**
A journal rule copies mail out of the tenant continuously and silently. One pointed at an address the organization does not control, whether left over from a former archive vendor or created by an attacker with admin access, exfiltrates every message it covers.

**Remediation:**
Review each journal rule the finding lists (Get-JournalRule | Format-List Name,Enabled,Scope,Recipient,JournalEmailAddress). Confirm that each destination is an archive the organization authorized and contracted. Disable or remove any other rule: Disable-JournalRule -Identity <rule>, or Remove-JournalRule -Identity <rule>.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-4 |
| CIS Controls v8.1 | 3.3 |
| CMMC 2.0 | AC.L2-3.1.3 |
| ISO/IEC 27001:2022 | A.8.12 |
| SOC 2 | CC6.7 |
| HIPAA | §164.312(e)(1) |
| PCI DSS v4.0 | Req 7.2 |
| MITRE ATT&CK | T1114.003, T1020 |

---

### EXO-12.1 — Direct Send Rejected

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** Included (all plans)

**Description:**
Exchange Online rejects Direct Send: unauthenticated mail sent straight to the tenant's own mail host that claims to come from one of the organization's domains (Get-OrganizationConfig RejectDirectSend = True).

**Business risk:**
Anyone on the internet can use Direct Send to deliver mail that looks like it came from a colleague, without an account or a password. Phishing sent this way looks internal to the person who receives it.

**Remediation:**
First find what uses Direct Send: printers, scanners and applications that send unauthenticated mail to the tenant's MX host. Move each one to a connector that identifies it by IP address or certificate, or to an authenticated method; anything left stops delivering. Then run Set-OrganizationConfig -RejectDirectSend $true.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | SI-8, SC-7 |
| CIS Microsoft 365 Foundations Benchmark v7.0.0 | 6.5.5 |
| CIS Controls v8.1 | 9.5 |
| CMMC 2.0 | SC.L1-3.13.1 |
| ISO/IEC 27001:2022 | A.8.20, A.8.21 |
| SOC 2 | CC6.6 |
| HIPAA | §164.312(e)(1) |
| PCI DSS v4.0 | Req 5.4 |
| MITRE ATT&CK | T1566, T1656 |

---

### EXO-12.2 — Outlook on the Web Attachments Limited on Unmanaged Devices

**Severity:** Medium  |  **Category:** Email  |  **Automated:** Yes

**License required:** M365 Business Premium or Entra ID P1

**Description:**
On a device the organization does not manage, Outlook on the web and the new Outlook for Windows let users view attachments but not download them, or block attachments: every Outlook on the web mailbox policy sets ConditionalAccessPolicy to ReadOnly or ReadOnlyPlusAttachmentsBlocked, and an enabled Conditional Access policy applies app-enforced restrictions to all users on Exchange Online. A Conditional Access policy that keeps unmanaged devices out of Exchange Online also meets it.

**Business risk:**
A personal or public computer keeps every attachment downloaded to it. The organization cannot encrypt, wipe or audit those copies, and they stay after the person signs out or leaves.

**Remediation:**
Set-OwaMailboxPolicy -Identity OwaMailboxPolicy-Default -ConditionalAccessPolicy ReadOnly, and the same on every other Outlook on the web mailbox policy (Get-OwaMailboxPolicy). Then create a Conditional Access policy: Users = All users (exclude emergency access accounts only), Target resources = Office 365 Exchange Online, Session = Use app enforced restrictions, Enable policy = On. Neither step does anything without the other. Computers the organization manages must be compliant in Intune or hybrid joined, or they are limited too.

**Framework mappings:**

| Framework | Reference |
|---|---|
| NIST SP 800-53 Rev 5 | AC-19, AC-20 |
| CIS Controls v8.1 | 3.3, 4.12 |
| CMMC 2.0 | AC.L1-3.1.20 |
| ISO/IEC 27001:2022 | A.8.1, A.8.12 |
| SOC 2 | CC6.7 |
| HIPAA | §164.310(d)(1), §164.312(a)(1) |
| PCI DSS v4.0 | Req 3.4 |
| MITRE ATT&CK | T1114.002, T1005 |

---

*Generated from `Config/controls.json`*
