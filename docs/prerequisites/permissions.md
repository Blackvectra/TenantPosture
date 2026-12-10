# Required Permissions

The NRG Assessment Tool requires read-only permissions across Microsoft Graph, Exchange Online, SharePoint and Teams, and, in app-only and managed-identity runs, one application permission on the Microsoft Defender for Endpoint API (`Machine.Read.All`). **No write permissions are required or requested.**

---

## Microsoft Graph API Permissions (Application or Delegated)

The complete delegated list is `Get-TPGraphScopeList` (`Lib/Connect-TPServices.ps1`, listed in `docs/agent/collection-and-evaluation.md#graph-scopes`) and the application list is `Get-TPAppPermissionList`; the table below names some of them.

| Permission | Scope | Used By |
|---|---|---|
| `Policy.Read.All` | Delegated | Conditional Access, auth policies |
| `Directory.Read.All` | Delegated | Users, groups, roles, directory objects |
| `RoleManagement.Read.Directory` | Delegated | Directory role assignments |
| `IdentityRiskEvent.Read.All` | Delegated | Identity Protection risk detections |
| `SecurityEvents.Read.All` | Delegated | Secure Score, security alerts |
| `DeviceManagementConfiguration.Read.All` | Delegated | Intune compliance policies |
| `Organization.Read.All` | Delegated | Tenant config, auth settings |
| `ReportSettings.Read.All` | Delegated | Audit log settings |
| `PrivilegedAccess.Read.AzureAD` | Delegated | PIM role assignments |
| `RoleManagementAlert.Read.Directory` | Delegated and application | PIM security alert configurations and alert states (AAD-8.1); a delegated sign-in also needs Security Reader or Global Reader |
| `CustomDetection.Read.All` | Delegated and application | Defender XDR custom detection rules matched against the emergency access accounts (AAD-10.3); a delegated sign-in also needs Security Reader or Global Reader |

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

This is the only permission requested on this API: no score, recommendation, vulnerability or software permission. The read is `GET https://api.security.microsoft.com/api/machines`, with a token for `https://api.securitycenter.microsoft.com`, and only counts are kept. It runs only in an app-only or managed-identity run; an interactive run records it as not read, because Microsoft documents a delegated token for this API only through an app the customer registers. Neither the read nor its absence changes INT-2.1's result or the score. Without the grant, the run reports the counts as not read with HTTP 403 and the permission's name. The onboarding scripts find the WindowsDefenderATP service principal by display name and use it only when Microsoft's first-party tenant owns it; a tenant where it is not found gets everything else, with a warning.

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
```

Exclude this account from Conditional Access policies that would block non-interactive sign-in or require compliant device.

---

## Interactive Authentication

The tool uses **interactive browser authentication** (MSAL). On first run per service, a browser window opens for admin login with MFA. The token is cached for the session duration. No credentials are stored to disk.

See [setup.md](../installation/setup.md) for first-run walkthrough.
