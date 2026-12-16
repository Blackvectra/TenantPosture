# Required Permissions

The NRG Assessment Tool requires read-only permissions across Microsoft Graph, Exchange Online, SharePoint and Teams, and, in app-only and managed-identity runs, one application permission on the Microsoft Defender for Endpoint API (`Machine.Read.All`), and optionally a read-only Azure role for Azure Resource Manager. **No write permissions are required or requested.**

---

## Microsoft Graph API Permissions (Application or Delegated)

The complete delegated list is `Get-TPGraphScopeList` (`Lib/Connect-TPServices.ps1`, listed in `docs/agent/collection-and-evaluation.md#graph-scopes`) and the application list is `Get-TPAppPermissionList`; the table below names some of them.

| Permission | Scope | Used By |
|---|---|---|
| `Policy.Read.All` | Delegated | Conditional Access, auth policies |
| `Directory.Read.All` | Delegated | Users, groups, roles, directory objects |
| `RoleManagement.Read.All` | Delegated | Directory role assignments, PIM schedules and policies (`RoleManagement.Read.Directory` is the application permission) |
| `IdentityRiskyUser.Read.All` | Delegated and application | Identity Protection risky users |
| `SecurityEvents.Read.All` | Delegated | Secure Score, security alerts |
| `DeviceManagementConfiguration.Read.All` | Delegated | Intune compliance policies |
| `Organization.Read.All` | Delegated | Tenant config, auth settings |
| `AuditLog.Read.All` | Delegated and application | Sign-in activity, the MFA registration report (`userRegistrationDetails`) |
| `RoleManagementAlert.Read.Directory` | Delegated and application | PIM security alert configurations and alert states (AAD-8.1); a delegated sign-in also needs Security Reader or Global Reader |
| `CustomDetection.Read.All` | Delegated and application | Defender XDR custom detection rules matched against the emergency access accounts (AAD-10.3); a delegated sign-in also needs Security Reader or Global Reader |
| `Domain-InternalFederation.Read.All` | Delegated and application | Each federated domain's federation configuration: issuer, MFA behavior, signing certificate (AAD-17.7, advisory) |
| `DeviceManagementRBAC.Read.All` | Delegated and application | Intune Multi Admin Approval policies (beta) and Intune role assignments (INT-4.5) |
| `DeviceLocalCredential.ReadBasic.All` | Delegated and application | Count and backup dates of Windows LAPS passwords backed up to Entra ID, as evidence on AAD-16.7; metadata only, never a password |
| `BitlockerKey.ReadBasic.All` | Delegated and application | Count of BitLocker recovery keys escrowed to Entra ID, as evidence on AAD-16.8; metadata only, never a key |
| `OrgSettings-AppsAndServices.Read.All` | Delegated and application | User owned apps and services settings (beta, AAD-17.8, CIS 1.3.4) |
| `OrgSettings-Forms.Read.All` | Delegated and application | Microsoft Forms internal phishing protection (beta, AAD-17.9, CIS 1.3.5) |
| `CopilotPolicySettings.Read` | Delegated only | Tenant-level Copilot web search setting (beta, PPL-3.6, advisory); Microsoft Learn lists no application permission, so an app-only run does not read it |
| `ReportSettings.Read.All` | Delegated and application | Microsoft 365 report settings (`GET /v1.0/admin/reportSettings`): whether usage reports hide user names, evidence for the AI readiness review's app activity condition; no control reads it. Not called in GCC High or DoD, where Graph does not offer it |

---

## Exchange Online Roles

| Role | Used By |
|---|---|
| `View-Only Recipients` | Mailbox audit, forwarding rules |
| `View-Only Configuration` | Transport config, anti-spam, DKIM, DMARC |
| `Security Reader` | Anti-phishing, Safe Attachments, Safe Links |

The built-in **Security Reader** role in Exchange Online covers all required Exchange access.

---

## SharePoint Online

| Permission | Used By |
|---|---|
| SharePoint `read` site collection admin | External sharing settings |
| `Sites.Read.All` (Graph) | OneDrive sync config |

---

## Microsoft Defender for Endpoint API (Application only)

| Permission | Type | Granted to | Used By |
|---|---|---|---|
| WindowsDefenderATP `Machine.Read.All` | Application, with admin consent | The certificate app (`Register-TPTenant.ps1`, from `Get-TPAppResourcePermissionList`) or the managed identity (`Onboard/Grant-TPManagedIdentityAccess.ps1`) | Defender for Endpoint device counts by onboarding and health status, shown as context on INT-2.1 (`Invoke-TPCollectDefenderEndpointDevices`) |

This is the only permission requested on this API: no score, recommendation, vulnerability or software permission. The read is `GET https://api.security.microsoft.com/api/machines`, with a token for `https://api.securitycenter.microsoft.com`, and only counts are kept (in GCC the host is `api-gcc.securitycenter.microsoft.us`, and in GCC High and DoD `api-gov.securitycenter.microsoft.us`, as Microsoft Learn documents; the token is asked for that host, which Learn does not state, so it is unconfirmed). It runs only in an app-only or managed-identity run; an interactive run records it as not read, because Microsoft documents a delegated token for this API only through an app the customer registers. Neither the read nor its absence changes INT-2.1's result or the score. Without the grant, the run reports the counts as not read with HTTP 403 and the permission's name. The onboarding scripts find the WindowsDefenderATP service principal by display name and use it only when Microsoft's first-party tenant owns it; a tenant where it is not found gets everything else, with a warning.

---

## Azure Resource Manager (Azure RBAC role, optional)

AAD-10.3 also credits a Microsoft Sentinel analytics rule or an Azure Monitor log search alert rule that names an emergency access account, and PVW-3.1 credits the Microsoft Sentinel Microsoft 365 (Office365) data connector. Both are read through Azure Resource Manager (`Invoke-TPCollectAzureMonitoring`, raw key `Azure-Monitoring`). That needs an Azure role on the subscriptions, not a Graph permission, and nothing about it is in the app registration. `-SkipAzure` (or `"SkipAzure": true` in `clients.json`) skips the read.

The role is the custom role in [`Onboard/TenantPosture-AzureMonitoringReader.json`](../../Onboard/TenantPosture-AzureMonitoringReader.json), "TenantPosture Azure Monitoring Reader": six read actions and no data action.

| Action | Read |
|---|---|
| `Microsoft.Resources/subscriptions/read` | `GET /subscriptions?api-version=2022-12-01`, the subscriptions the sign-in can see |
| `Microsoft.OperationalInsights/workspaces/read` | `GET /subscriptions/{id}/providers/Microsoft.OperationalInsights/workspaces?api-version=2026-03-01` |
| `Microsoft.SecurityInsights/onboardingStates/read` | `GET {workspace}/providers/Microsoft.SecurityInsights/onboardingStates?api-version=2025-09-01` (is Microsoft Sentinel on the workspace) |
| `Microsoft.SecurityInsights/alertRules/read` | `GET {workspace}/providers/Microsoft.SecurityInsights/alertRules?api-version=2025-09-01` |
| `Microsoft.SecurityInsights/dataConnectors/read` | `GET {workspace}/providers/Microsoft.SecurityInsights/dataConnectors?api-version=2025-09-01` |
| `Microsoft.Insights/ScheduledQueryRules/Read` | `GET /subscriptions/{id}/providers/Microsoft.Insights/scheduledQueryRules?api-version=2021-08-01` |

**The tool never creates or assigns a role.** An Owner or User Access Administrator of the subscriptions (or of a management group above them) does, once per tenant:

1. Copy the JSON file and replace `/subscriptions/REPLACE-WITH-SUBSCRIPTION-ID` in `AssignableScopes` with each subscription to read, or with one management group (`/providers/Microsoft.Management/managementGroups/{groupId}`).
2. Create the role, with Azure PowerShell or the Azure CLI:

   ```powershell
   New-AzRoleDefinition -InputFile .\TenantPosture-AzureMonitoringReader.json
   ```

   ```bash
   az role definition create --role-definition ./TenantPosture-AzureMonitoringReader.json
   ```

3. Assign it, at each subscription or at the management group, to the identity the run signs in with:

   ```powershell
   New-AzRoleAssignment -ObjectId <object ID> -RoleDefinitionName 'TenantPosture Azure Monitoring Reader' -Scope /subscriptions/<subscription ID>
   ```

   ```bash
   az role assignment create --assignee-object-id <object ID> --assignee-principal-type <User|ServicePrincipal> \
     --role 'TenantPosture Azure Monitoring Reader' --scope /subscriptions/<subscription ID>
   ```

| Sign-in mode | Assign the role to |
|---|---|
| Interactive (delegated) | The account that runs the assessment. Under GDAP, a partner account reaches a customer's Azure subscriptions only through the Admin Agents group on CSP subscriptions (Partner Center, "Workloads supported by GDAP"); whether this read works that way is not verified (`docs/TP-LIVE-VALIDATION.md`). The token is a second browser sign-in for Azure Resource Manager, usually completed without a prompt. |
| App-only (certificate) | The app's service principal (its object ID in Enterprise applications, not the application ID). |
| Managed identity (Azure Automation) | The Automation account's managed identity. It reaches only its own tenant. |

The built-in roles Reader and Monitoring Reader also grant all six reads, because each carries `*/read`: the configuration of every resource in the scope, and Monitoring Reader also runs log searches and opens support tickets. Use one of them only when a custom role cannot be created. Microsoft Sentinel Reader is not a substitute: it lacks the subscription list and the Azure Monitor rule read, lets the holder query the workspace's log data, and includes `Microsoft.Insights/alertRules/*` and `Microsoft.Resources/deployments/*`, which are not read-only (Learn, "Azure built-in roles for Security" and "for Monitor").

Without the role, the subscription list comes back empty, or the read is refused with HTTP 403. The run then reports Azure as not visible to the sign-in, or the read as failed with the action it lacks, and the findings name the role and who assigns it (AAD-10.3 does not when a Defender XDR rule already names every emergency access account, which passes it without Azure); nothing is scored against the tenant. Only subscriptions whose `tenantId` is the assessed tenant, in the Enabled or PastDue state, are read further. Raw data keeps ordinal labels (`subscription 1`, `workspace 1`), states and counts, never a rule's query, a subscription ID, a resource group, a workspace name or a token. **Microsoft Entra diagnostic settings are not read.**

---

## DNS (No Authentication)

DNS collectors perform public DNS lookups only. No credentials required.

---

## Recommended Account Setup

Create a dedicated assessment account per tenant:

```
display name:  NRG Assessment (Read-Only)
UPN:           tp-assessment@<tenant>.onmicrosoft.com
license:       None required (cloud-only service account)
roles:         Security Reader (Entra ID + Defender)
               View-Only Organization Management (Exchange)
               SharePoint Admin (read-only delegation)
               TenantPosture Azure Monitoring Reader (Azure, on the subscriptions; optional)
```

Exclude this account from Conditional Access policies that would block non-interactive sign-in or require compliant device.

---

## Interactive Authentication

The tool uses **interactive browser authentication** (MSAL). On first run per service, a browser window opens for admin login with MFA. The token is cached for the session duration. No credentials are stored to disk.

See [setup.md](../installation/setup.md) for first-run walkthrough.
