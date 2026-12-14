# App-Only Authentication — TenantPosture

App-only (certificate) sign-in is implemented. It is how a run is scheduled: interactive browser sign-in and the GDAP batch runner both need a person at the keyboard. The run signs in as an app registration in the client tenant with a certificate, and reads with application permissions.

The source of truth for what follows is the code: `Invoke-TPAssessment.ps1` (parameters), `Lib/Connect-TPServices.ps1` (what each service does in app-only mode) and `Onboard/Register-TPTenantApp.ps1` (what `Register-TPTenant.ps1` creates). Check the parameter names with:

```powershell
(Get-Command ./Invoke-TPAssessment.ps1).Parameters.Keys
```

---

## The parameters

| Parameter | Meaning |
|---|---|
| `-AppId` | The app registration's application (client) ID, a GUID. |
| `-TenantId` | The client tenant's ID, a GUID. |
| `-CertificateThumbprint` | The certificate's 40-character SHA-1 thumbprint. The certificate and its private key must be in the certificate store of the account the run uses. |
| `-OrganizationDomain` | The tenant's `.onmicrosoft.com` routing domain. Exchange Online app-only sign-in needs it; without it, the run uses the connected tenant domain only when that is an `.onmicrosoft.com` name, and otherwise Exchange Online is not connected. |
| `-TenantDomain` | Reads `ClientId`, `TenantId`, `CertThumbprint` and `TenantDomain` from the tenant's record in `Config/clients.json` (written by `Register-TPTenant.ps1`), so none of the above is typed. A tenant with no `ClientId` falls back to interactive sign-in and says so. |

App-only mode is used when `-AppId`, `-TenantId` and `-CertificateThumbprint` are all set, directly or through `-TenantDomain`.

---

## Setup, once per tenant: `Register-TPTenant.ps1`

```powershell
.\Register-TPTenant.ps1 -TenantDomain contoso.com
```

`Invoke-TPAssessment.ps1 -RegisterApp -TenantDomain contoso.com` still works for one release: it warns that the switch is deprecated and forwards to this script.

It signs in to the Microsoft Graph of the tenant's cloud: pass `-Environment gcchigh` or `-Environment dod` for a US Government tenant, whose admin consent then opens on `login.microsoftonline.us`. It refuses, before creating anything, a Graph session signed in to another cloud than `-Environment`, and it records the cloud as the client's `Environment` in `clients.json`, so later `-TenantDomain` runs sign in there without `-Environment` (a typed one that differs is refused). Onboarding in those two clouds follows Microsoft's documented endpoints and has not yet been run against a live tenant; in particular, whether the WindowsDefenderATP service principal is found there by the same owner tenant is unconfirmed (`docs/TP-LIVE-VALIDATION.md`).

Run it on Windows (it uses `New-SelfSignedCertificate` and the `Cert:\` provider; `-WhatIf` previews it anywhere) with an account that can create app registrations. You sign in interactively with write scopes for this one operation. It then:

1. creates a self-signed client-authentication certificate in `Cert:\CurrentUser\My` with a non-exportable private key;
2. resolves the read-only Microsoft Graph application permissions it requests from the tenant's own Graph service principal (the list is `$wantedAppPerms` in `Onboard/Register-TPTenantApp.ps1`; it mirrors the delegated list in [the Graph scope list](agent/collection-and-evaluation.md#graph-scopes), with `RoleManagement.Read.Directory` as the application equivalent of `RoleManagement.Read.All`, plus `Policy.Read.DeviceConfiguration`, which the device registration policy needs for application access because Microsoft accepts `Policy.Read.All` there only for delegated access), **Exchange.ManageAsApp** from the tenant's Office 365 Exchange Online service principal, and the application permissions on other APIs in `Get-TPAppResourcePermissionList` (`Lib/Get-TPAppPermissionList.ps1`): today only **WindowsDefenderATP > Machine.Read.All**, for the Defender for Endpoint device counts INT-2.1 shows as context. That service principal is found by its display name and used only when Microsoft's first-party tenant owns it and no second application of that name does, because its application ID is not documented; a tenant where it is not found gets the app without that permission, with a warning and a closing note on adding it by hand;
3. creates the app registration and its service principal with that certificate;
4. grants admin consent for all of them, `Exchange.ManageAsApp` and `Machine.Read.All` included, when you add `-GrantConsent` (Global Administrator or Privileged Role Administrator), or prints the admin-consent URL to hand to one;
5. records `ClientId`, `TenantId`, `CertThumbprint` and the `.onmicrosoft.com` domain (`DelegatedOrg`) in `Config/clients.json`.

### Manual steps for Exchange Online

For Exchange Online app-only sign-in, Microsoft requires two things in the client tenant ([Microsoft Learn: App-only authentication for unattended scripts](https://learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2)):

- the application permission **Office 365 Exchange Online > Exchange.ManageAsApp** on the app, with admin consent. `Register-TPTenant.ps1` requests it, and it is granted with the rest of the consent. If the tenant's Exchange Online service principal cannot be read, the app is created without it: the script warns and its closing note says to add it by hand (App registrations > the app > API permissions > Add > APIs my organization uses > Office 365 Exchange Online > Application > Exchange.ManageAsApp, then Grant admin consent);
- a directory role on the app's service principal. **Global Reader** is the read-only role this tool uses (Entra admin center > Roles and administrators > Global Reader > Add assignments > the app). The script does not assign it, because that needs a role-management write scope its sign-in does not request; it prints this reminder when it finishes.

Graph-based collectors work as soon as consent is granted; Exchange collectors work once the permission is consented and the role is assigned.

### Defender for Endpoint device counts

INT-2.1 adds, as context only, how many Windows devices Microsoft Defender for Endpoint lists as onboarded and active. The read is GET `https://api.security.microsoft.com/api/machines` with a token for `https://api.securitycenter.microsoft.com`, and it needs the application permission **WindowsDefenderATP > Machine.Read.All** with admin consent, nothing broader (Microsoft Learn: [List machines API](https://learn.microsoft.com/defender-endpoint/api/get-machines)). Only counts are kept. It is read only in an app-only or managed-identity run: an interactive run records it as not read (`SignInMode`), because Microsoft documents a delegated token for this API only through an app the customer registers. A missing grant shows as HTTP 403 naming the permission; HTTP 403 `DisabledFeature` is reported as Defender for Endpoint not provisioned or not licensed, a mapping Microsoft does not confirm. Neither changes INT-2.1's result or the score.

### Microsoft Sentinel and Azure Monitor (Azure role, not an app permission)

AAD-10.3 also credits a Microsoft Sentinel analytics rule or an Azure Monitor log search alert rule, and PVW-3.1 the Microsoft Sentinel Microsoft 365 (Office365) data connector, read through Azure Resource Manager with a token for `https://management.azure.com/.default`. That access is an Azure role on the subscriptions, so `Register-TPTenant.ps1` adds nothing for it and admin consent does not grant it. An Owner or User Access Administrator assigns the custom role in `Onboard/TenantPosture-AzureMonitoringReader.json` (six read actions, no data action) to **the app's service principal** (its object ID under Enterprise applications) on each subscription to read, or on a management group above them; for a managed identity, to the Automation account's identity. The commands are in [docs/prerequisites/permissions.md](prerequisites/permissions.md#azure-resource-manager-azure-rbac-role-optional). The tool never creates or assigns a role. Without it the subscription list comes back empty or HTTP 403, and PVW-3.1, and AAD-10.3 unless a Defender XDR rule already names every emergency access account, report Azure as not visible or not read, naming the role; nothing is scored against the tenant. `-SkipAzure` (or `"SkipAzure": true` in `clients.json`) skips the read.

### Adding a permission to an app registered earlier

`Register-TPTenant.ps1` refuses to change an app that already exists, so a permission added to the list after a tenant was registered is added by hand: Entra admin center > App registrations > the app > API permissions > Add a permission > Microsoft Graph > Application permissions > the permission > Add, then **Grant admin consent**. The run says which one is missing: the Graph line prints "Graph permissions not granted in this tenant" and the controls it blocks, and each of those controls is reported as not assessed with the same fix, never as a pass. For **Machine.Read.All**, an app registered before it was added: API permissions > Add a permission > APIs my organization uses > WindowsDefenderATP > Application permissions > Machine > Machine.Read.All > Add, then **Grant admin consent**. The Graph line does not name it; without it the run records the Defender for Endpoint read's own `Machines` section as `Failed`, naming the permission, and INT-2.1 is judged as before. For a managed identity, run `Onboard/Grant-TPManagedIdentityAccess.ps1` again; it grants only what is missing.

### Registering the app by hand instead

If you do not use `Register-TPTenant.ps1`, create an app registration with the same Graph application permissions (from `Onboard/Register-TPTenantApp.ps1`) and WindowsDefenderATP > Machine.Read.All, grant admin consent, add Exchange.ManageAsApp and Global Reader as above, and upload the public part of a certificate whose private key is in the store of the account that runs the scan. Microsoft recommends a certificate from a trusted authority for production.

---

## Running app-only

```powershell
# After Register-TPTenant.ps1: everything is read from clients.json
.\Invoke-TPAssessment.ps1 -TenantDomain contoso.com
```

```powershell
# Explicit parameters
.\Invoke-TPAssessment.ps1 -AppId <app-guid> -TenantId <tenant-guid> -CertificateThumbprint <40-hex-thumbprint> -OrganizationDomain contoso.onmicrosoft.com
```

The README's "Scheduled drift monitoring" section shows a Task Scheduler command and a cron line.

---

## What app-only sign-in does not cover

These are skipped in app-only mode, so their controls are reported as not assessed in those runs (not as passed):

- **Purview / Security & Compliance PowerShell** (`Connect-IPPSSession`): the run does not attempt app-only sign-in there and prints a note.
- **SharePoint Online Management Shell** (`-IncludeSharePointShell`): skipped with a note; SharePoint is read through Graph only.
- **Power Platform**: its admin API sign-in is interactive.

Microsoft Teams signs in app-only with the same certificate. Exchange Online reads a thumbprint only on Windows (Microsoft Learn: "The CertificateThumbprint parameter is supported only in Microsoft Windows"). Keep every scheduled run of a tenant app-only: an app-only run compared with an earlier interactive run lists the skipped controls as newly not assessed.

There is no device-code sign-in: interactive runs use browser sign-in (`-UserPrincipalName`), because device-code flow is the flow AAD-11.1 tells clients to block.
