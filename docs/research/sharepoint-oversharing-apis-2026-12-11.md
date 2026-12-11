# SharePoint exposure and internal oversharing: read-only APIs and licenses (2026-12-11)

Dated research record for Blackvectra/TenantPosture#428, a research ticket on the AI readiness review map (Blackvectra/TenantPosture#426). It answers which read-only APIs show, per SharePoint site and OneDrive, external sharing, "Anyone" links, owners and internal oversharing, and the tenant state of Restricted Content Discovery (RCD), Restricted Access Control (RAC) and Restricted SharePoint Search (RSS). It changes no code, permission or control. Every claim cites the Microsoft Learn or Microsoft Graph reference page it was read from on 2026-12-11. **[Unverified]** marks a claim not confirmed against a primary source in this session, with what would confirm it.

## Short answer

- **No Microsoft Graph API reports oversharing.** The only Microsoft-built per-site measures of internal oversharing (permissioned-user count, "Everyone except external users" (EEEU) and "Everyone" grants, broken inheritance, Anyone and People-in-your-org link counts, site label, external sharing) are the SharePoint Advanced Management (SAM) **Data access governance (DAG) reports**, reachable only through the SharePoint admin center and the SharePoint Online Management Shell (`*-SPODataAccessGovernanceInsight`). No Graph endpoint for them was found.
- **Reading a DAG report and generating one are different acts.** `Get-SPODataAccessGovernanceInsight` lists reports that already exist, with their status and site counts. `Start-SPODataAccessGovernanceInsight` creates a report job in the client's tenant, and the organization-wide snapshot can then not be run again for 30 days. Per-site rows come only from `Export-SPODataAccessGovernanceInsight`, which writes a CSV file to disk. Neither `Start-` nor `Export-` fits the tool's read-only, memory-only rules as they stand.
- **Per-site sharing capability and site label need one `Get-SPOSite -Identity` call per site.** `Get-SPOSite -Limit All` lists every site but leaves `SharingCapability` and `SensitivityLabel` unpopulated. The Graph `site` resource has neither property.
- **RCD, RAC and RSS state is readable** with `Get-SPOSite`, `Get-SPOTenant` and `Get-SPOTenantRestrictedSearch*` through the SharePoint Online Management Shell session the tool already opens. RCD and RAC are per site, so a tenant-wide view is again one call per site, or an insights report created with a `Start-` cmdlet.
- **Item-level reads through Graph are out of reach under the read-only rule.** Microsoft's own scanning guidance says permission processing needs `Sites.FullControl.All`, and the site permissions endpoint requires it outright.
- **A site inventory with owners needs no new permission.** `getSharePointSiteUsageDetail` under `Reports.Read.All` (already requested) returns site URL, owner and activity per site, subject to the tenant's report-concealment setting. Under delegated access the signed-in account needs a limited administrator role, and Global Reader gets tenant-level data only.
- **Licensing.** The DAG snapshot reports, RCD and RAC come with SAM, which a tenant gets when at least one user has a Microsoft Copilot license, or with the SAM Plan 1 add-on, or with Microsoft 365 E7. A Microsoft 365 E5 tenant without SAM gets DAG activity reports only (no snapshots, up to 10,000 sites, after enabling data collection).
- **Sites.Read.All.** None of the reads recommended here needs Graph `Sites.Read.All`; the SharePoint shell path needs the SharePoint admin address, which is exactly what the `Sites.Read.All` call supplies today. See "Relation to the `Sites.Read.All` reduction research".

## Access paths

| Path | Identity the tool would use | What it needs | Source |
|---|---|---|---|
| SharePoint Online Management Shell (`Connect-SPOService`), delegated | The assessment account, interactive | Connect-SPOService's page says the caller must be a SharePoint Administrator or SharePoint Embedded Administrator. The Entra built-in roles page says Global Reader "has read access to SharePoint Online PowerShell cmdlets and Read APIs". The two pages disagree; see Unverified 1 | https://learn.microsoft.com/powershell/module/microsoft.online.sharepoint.powershell/connect-sposervice?view=sharepoint-ps, https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference#global-reader |
| SharePoint Online Management Shell, app-only | Certificate app (`-ClientId -TenantId -Certificate*`) or managed identity (`-ManagedIdentity`) | Both parameter sets are now documented. The application permission they need is not stated on the page (Unverified 4) | https://learn.microsoft.com/powershell/module/microsoft.online.sharepoint.powershell/connect-sposervice?view=sharepoint-ps |
| SAM-only reports | Delegated | SharePoint Administrator for DAG reports; the **SharePoint Advanced Management Administrator** role for the item-level EEEU/Everyone report. That role "includes all SharePoint Administrator capabilities" plus viewing names, paths and URLs across content and "removing permissions from content at scale" | https://learn.microsoft.com/sharepoint/sharepoint-advanced-management-prerequisites, https://learn.microsoft.com/sharepoint/powershell-for-data-access-governance |
| Microsoft Graph | The tool's existing delegated or app-only token | Per endpoint, below | Per row |

The SharePoint shell is loaded in PowerShell 7 through Windows PowerShell compatibility; that constraint is the repo's, recorded in `Lib/Connect-TPServices.ps1`, and is unchanged by this note.

## Signals

Columns: the endpoint or cmdlet; whether calling it changes anything; the least-privileged permission or role; the license; limits at a few thousand sites; what an unlicensed tenant returns; the source.

### 1. Site and OneDrive inventory, and owners

| Endpoint or cmdlet | Read-only? | Least privilege | License | Scale limits | Unlicensed behavior | Source |
|---|---|---|---|---|---|---|
| `Get-SPOSite -Limit All` (add `-IncludePersonalSite $true` for OneDrive) | Yes | SharePoint Administrator (see Access paths). The page also says "be a site collection administrator", which conflicts with the admin role model (Unverified 1) | None beyond SharePoint | One paged call set; default limit 200 without `-Limit All`. With `-Limit` or `-Filter`, `SharingCapability`, `SensitivityLabel` and other properties "will not be populated and may contain a default value". `-Filter` supports `Owner`, `Template`, `LockState`, `Url`, `IsAuthoritative` | Not license-gated | https://learn.microsoft.com/powershell/module/microsoft.online.sharepoint.powershell/get-sposite?view=sharepoint-ps |
| `GET /sites/getAllSites` | Yes (GET) | Application `Sites.Read.All`; **delegated not supported** | None | `@odata.nextLink` paging | Not license-gated | https://learn.microsoft.com/graph/api/site-getallsites?view=graph-rest-1.0 |
| `GET /sites?search={query}` | Yes (GET) | Delegated or application `Sites.Read.All`; not `Sites.Selected` | None | Free-text search. In the delegated model "you are restricted to content that the current user has access to" | Not license-gated | https://learn.microsoft.com/graph/api/site-search?view=graph-rest-1.0, https://learn.microsoft.com/onedrive/developer/rest-api/concepts/scan-guidance?view=odsp-graph-online |
| `GET /reports/getSharePointSiteUsageDetail(period='D30')` | Yes (GET; 302 to a short-lived download URL, CSV) | `Reports.Read.All` (**already requested**). A delegated caller must also hold a limited administrator role (for example SharePoint Administrator or Reports Reader); "Global Reader and Usage Summary Reports Reader roles will only have access to tenant-level data, without visibility into detailed metrics" | None | One CSV for the tenant. Columns include Site Id, Site URL, Owner Display Name, Owner Principal Name, Last Activity Date, File Count, Root Web Template. Global service only (not US Government L4/L5) | Not license-gated. User, group and site names are concealed when the tenant's report setting conceals them; a concealed name is "not matched", never absent | https://learn.microsoft.com/graph/api/reportroot-getsharepointsiteusagedetail?view=graph-rest-1.0, https://learn.microsoft.com/graph/reportroot-authorization, https://learn.microsoft.com/microsoftteams/teams-analytics-and-reports/teams-reporting-reference#make-the-user-specific-data-anonymous |
| DAG site permissions snapshot CSV (see signal 4) | Generating it is not; see "Fit with the read-only rule" | SharePoint Administrator | SAM | Up to 1 million sites per CSV | Snapshot not available without SAM | https://learn.microsoft.com/sharepoint/data-access-governance-site-permissions-report |

The DAG CSV names the "Primary admin" and "Primary admin email" per site, which is closer to "owner" than the usage report's single owner column for group-connected sites. The usage report's Site URL being populated and unconcealed is Unverified 6.

### 2. Per-site external sharing capability

| Endpoint or cmdlet | Read-only? | Least privilege | License | Scale limits | Unlicensed behavior | Source |
|---|---|---|---|---|---|---|
| `Get-SPOSite -Identity <url>` → `SharingCapability` (effective: site and tenant policy combined); `-Detailed` adds `SiteDefinedSharingCapability` (the stored site value) | Yes | SharePoint Administrator | None | **One call per site.** Not populated by `-Limit All`. The page says `-Detailed` "has been deprecated" | Not license-gated | https://learn.microsoft.com/powershell/module/microsoft.online.sharepoint.powershell/get-sposite?view=sharepoint-ps |
| Graph `site` resource | n/a | n/a | n/a | n/a | The resource has no sharing-capability property (beta lists `shareByEmailEnabled` only) | https://learn.microsoft.com/graph/api/resources/site?view=graph-rest-beta |
| DAG site permissions snapshot → `ExternalSharing` (Yes/No per site) | See section on the read-only rule | SharePoint Administrator | SAM | Once per 30 days; first report up to 5 days | Not available | https://learn.microsoft.com/sharepoint/data-access-governance-site-permissions-report |

The tenant-level values (`SharingCapability`, `OneDriveSharingCapability`) are already read by `Invoke-TPCollectSharePoint.ps1` through `Get-SPOTenant`.

### 3. "Anyone" and "People in your organization" links

| Endpoint or cmdlet | Read-only? | Least privilege | License | Scale limits | Unlicensed behavior | Source |
|---|---|---|---|---|---|---|
| DAG site permissions snapshot → "Anyone link count", "People In Your Org link count" per site (existing links, not only new ones) | See read-only section | SharePoint Administrator | SAM | As signal 2 | Not available | https://learn.microsoft.com/sharepoint/data-access-governance-site-permissions-report |
| `Start-SPODataAccessGovernanceInsight -ReportEntity SharingLinks_Anyone` (also `_PeopleInYourOrg`, `_Guests`) `-ReportType RecentActivity -Workload SharePoint|OneDriveForBusiness` | **No**: creates a report job | SharePoint Administrator | SAM; without SAM, E5 tenants get activity reports after data collection is enabled | Links **created in the last 28 days** only; without SAM "can return only up to 10,000 sites" | Without SAM: collection must first be enabled with `Start-SPOAuditDataCollectionForActivityInsights` (a write); reports contain data only from enablement; collection pauses after 3 months without a report | https://learn.microsoft.com/sharepoint/powershell-for-data-access-governance, https://learn.microsoft.com/sharepoint/data-access-governance-reports |
| `GET /drives/{drive-id}/items/{item-id}/permissions` | Yes (GET) | Application `Files.Read.All`. Microsoft's scanning guidance adds: "In order to process permissions correctly you will also need to request **Sites.FullControl.All**" | None | **One call per item.** `permissions` cannot be `$expand`ed on a driveItem collection. Permission operations cost 5 resource units each | Not license-gated | https://learn.microsoft.com/graph/api/driveitem-list-permissions?view=graph-rest-1.0, https://learn.microsoft.com/onedrive/developer/rest-api/concepts/scan-guidance?view=odsp-graph-online, https://learn.microsoft.com/sharepoint/dev/general-development/how-to-avoid-getting-throttled-or-blocked-in-sharepoint-online |

### 4. Internal oversharing: EEEU, Everyone, permissioned users, broken inheritance

| Endpoint or cmdlet | Read-only? | Least privilege | License | Scale limits | Unlicensed behavior | Source |
|---|---|---|---|---|---|---|
| DAG **site permissions for your organization** snapshot: `Start-SPODataAccessGovernanceInsight -ReportEntity PermissionedUsers -ReportType Snapshot -Workload SharePoint|OneDriveForBusiness -CountOfUsersMoreThan 0`; per-site CSV columns "Number of users having access", "Items with unique permissions count" (broken inheritance), "EEEU permission count", "Everyone permission count", "Guest user permissions", "Microsoft Entra group permission count", "Site Sensitivity" | **No** (`Start-`); reading status with `Get-` is | SharePoint Administrator | SAM | Two reports (one per workload); first takes up to 5 days, later ones within 24 hours; data up to 48 hours old; rerun once every 30 days; CSV up to 1 million sites; NoAccess-locked and archived sites excluded | Snapshot reports unavailable; E5 without SAM gets no snapshot | https://learn.microsoft.com/sharepoint/powershell-for-data-access-governance, https://learn.microsoft.com/sharepoint/data-access-governance-site-permissions-report, https://learn.microsoft.com/sharepoint/data-access-governance-reports |
| DAG **sites and files shared via special SharePoint groups** snapshot: `Start-SPODataAccessGovernanceInsight -ReportEntity EveryoneExceptExternalUsers` (or `Everyone`) `-ReportType Snapshot`; one row per item | **No** | **SharePoint Advanced Management Administrator**; module 16.0.27215.12000 or later | SAM | Both workloads together; 1 million rows; once every 30 days; requires the organization-wide report to have run once | Not available | https://learn.microsoft.com/sharepoint/data-access-governance-detailed-eeeu-everyone-permissions-report |
| DAG EEEU activity: `-ReportEntity EveryoneExceptExternalUsersAtSite` / `EveryoneExceptExternalUsersForItems -ReportType RecentActivity` | **No** | SharePoint Administrator | SAM, or E5 with data collection enabled | Last 28 days only; OneDrive supports item level only | As signal 3 | https://learn.microsoft.com/sharepoint/powershell-for-data-access-governance |
| `Get-SPODataAccessGovernanceInsight -ReportEntity <entity>` or `-ReportID <guid>` | **Yes** | SharePoint Administrator | SAM to have reports | Returns report metadata such as status, report ID and type; PermissionedUsers entries also show `CountOfSitesInReport` and `CountOfSitesInTenant`. Per-site rows are not in the documented output | Unverified 2 | https://learn.microsoft.com/powershell/module/microsoft.online.sharepoint.powershell/get-spodataaccessgovernanceinsight?view=sharepoint-ps, https://learn.microsoft.com/sharepoint/powershell-for-data-access-governance |
| `Export-SPODataAccessGovernanceInsight -ReportID <guid> [-DownloadPath]` | Changes nothing in the tenant, but **writes a CSV to local disk** (default: Downloads) | SharePoint Administrator | SAM | Per report | n/a | https://learn.microsoft.com/powershell/module/microsoft.online.sharepoint.powershell/export-spodataaccessgovernanceinsight?view=sharepoint-ps |
| Graph delta crawl with `Prefer: hierarchicalsharing` (sharing facet on the root of each permission hierarchy, i.e. broken inheritance) | Yes (GET) | Application `Files.Read.All` plus `Sites.FullControl.All` "to process permissions correctly" | None | Every drive in every site; delta without a token 2 resource units, with a token 1 | Not license-gated | https://learn.microsoft.com/onedrive/developer/rest-api/concepts/scan-guidance?view=odsp-graph-online, https://learn.microsoft.com/sharepoint/dev/general-development/how-to-avoid-getting-throttled-or-blocked-in-sharepoint-online |
| `GET /sites/{id}/permissions` | Yes (GET) | **`Sites.FullControl.All`**, delegated and application; no lower option. It lists application grants on the site (`Sites.Selected`), not who can open content | None | Per site | n/a | https://learn.microsoft.com/graph/api/site-list-permissions?view=graph-rest-1.0 |

The DAG documentation distinguishes "current exposure" (users with permissions) from "potential exposure" (sharing links and EEEU grants, which do not raise the user count until used). A report built on it has to keep the two apart. EEEU and Everyone counts exclude hidden system files and groups by design (same source as the snapshot rows).

### 5. Sensitivity-label coverage

| Endpoint or cmdlet | Read-only? | Least privilege | License | Scale limits | Unlicensed behavior | Source |
|---|---|---|---|---|---|---|
| Site (container) label: `Get-SPOSite -Identity <url>` → `SensitivityLabel` | Yes | SharePoint Administrator | Labels for groups and sites need at least one active Microsoft Entra ID P1 license in the tenant | One call per site; not populated by `-Limit All` | Unverified 2 (how "no label" and "not read" differ in the output) | https://learn.microsoft.com/powershell/module/microsoft.online.sharepoint.powershell/get-sposite?view=sharepoint-ps, https://learn.microsoft.com/entra/identity/users/groups-assign-sensitivity-labels |
| Group-connected sites: `GET /groups/{id}?$select=assignedLabels` | Yes (GET) | Group read (the tool already requests `Group.Read.All`); the property "requires `$select`" | Microsoft Entra ID P1 | One call per group | Unverified 2 | https://learn.microsoft.com/graph/api/resources/group?view=graph-rest-1.0#properties |
| DAG **sensitivity label for files** snapshot: `Start-SPODataAccessGovernanceInsight -ReportEntity SensitivityLabelForFiles -Workload SharePoint -ReportType Snapshot -FileSensitivityLabelGUID <guid>` | **No** | SharePoint Administrator | SAM, and the SAM-in-Copilot table says "Requires E5 or G5" | One label per report; OneDrive not supported | Not available | https://learn.microsoft.com/sharepoint/powershell-for-data-access-governance, https://learn.microsoft.com/sharepoint/sharepoint-advanced-management-features-copilot-license |
| `Export-ContentExplorerData -TagType Sensitivity -TagName <label> -Workload SharePoint` (Security & Compliance PowerShell) | Yes (no tenant change; returns item records with file names) | Content Explorer List Viewer role group | Unverified 7 | Paged with `-PageSize` and `-PageCookie`; counts can lag 14 days for SharePoint files | Unverified 7 | https://learn.microsoft.com/powershell/module/exchangepowershell/export-contentexplorerdata?view=exchange-ps, https://learn.microsoft.com/purview/data-classification-content-explorer |
| `POST /drives/{id}/items/{id}/extractSensitivityLabels` | **No**: a POST that "update[s] the metadata of a drive item" when the stored label is stale | `Files.Read.All` | None | Per item | n/a | https://learn.microsoft.com/graph/api/driveitem-extractsensitivitylabels?view=graph-rest-1.0 |

### 6. Restricted Content Discovery (RCD)

| Endpoint or cmdlet | Read-only? | Least privilege | License | Scale limits | Unlicensed behavior | Source |
|---|---|---|---|---|---|---|
| `Get-SPOSite -Identity <url>` → `RestrictContentOrgWideSearch` | Yes | SharePoint Administrator | Copilot license and SAM | One call per site; SharePoint sites only (not OneDrive) | Unverified 2 | https://learn.microsoft.com/sharepoint/restricted-content-discovery |
| `Get-SPOTenant` → `DelegateRestrictedContentDiscoverabilityManagement` | Yes | SharePoint Administrator | As above | One call | Unverified 2 | https://learn.microsoft.com/sharepoint/restricted-content-discovery |
| `Start-SPORestrictedContentDiscoverabilityReport`, then `Get-SPORestrictedContentDiscoverabilityReport` (status), `Get-SPORestrictedContentDiscoverabilityReport -Action Download -ReportId <guid>` | `Start-` creates a report; `Get-` reads; `-Action Download` writes a file | SharePoint Administrator | As above | Tenant-wide list of RCD sites | Unverified 2 | https://learn.microsoft.com/sharepoint/restricted-content-discovery |

RCD changes discoverability, not permissions: users with access keep it, and the setting can take more than a week to apply to sites over 500,000 items (same source). A site marked RCD is therefore not evidence that its content is unreachable.

### 7. Restricted Access Control (RAC, "restricted site access")

| Endpoint or cmdlet | Read-only? | Least privilege | License | Scale limits | Unlicensed behavior | Source |
|---|---|---|---|---|---|---|
| `Get-SPOSite -Identity <url>` → `RestrictedAccessControl`, `RestrictedAccessControlGroups` | Yes | SharePoint Administrator | SAM | One call per site; up to 10 groups per site; shared and private channel sites are separate sites | Unverified 2 | https://learn.microsoft.com/sharepoint/restricted-access-control |
| `Get-SPOTenant` → `DelegateRestrictedAccessControlManagement`, `RestrictedAccessControlForSitesErrorHelpLink`; the tenant switch is set with `Set-SPOTenant -EnableRestrictedAccessControl` and `-AllowSharingOutsideRestrictedAccessControlGroups` | Yes | SharePoint Administrator | SAM | One call; run per geo in Multi-Geo | Unverified 2. That `Get-SPOTenant` returns properties named `EnableRestrictedAccessControl` and `AllowSharingOutsideRestrictedAccessControlGroups` is Unverified 3 | https://learn.microsoft.com/sharepoint/restricted-access-control |
| `Start-SPORestrictedAccessForSitesInsights -RACProtectedSites`, then `Get-SPORestrictedAccessForSitesInsights -RACProtectedSites -ReportId <guid> [-InsightsSummary]` | `Start-` creates a report; `Get-` reads | SharePoint Administrator | SAM | The view shows the top 100 sites by page views; `-InsightsSummary` gives the percentage of sites protected; full list by download | Unverified 2 | https://learn.microsoft.com/sharepoint/restricted-access-control |

RAC for OneDrive was not researched here.

### 8. Restricted SharePoint Search (RSS)

| Endpoint or cmdlet | Read-only? | Least privilege | License | Scale limits | Unlicensed behavior | Source |
|---|---|---|---|---|---|---|
| `Get-SPOTenantRestrictedSearchMode` ("Enabled" or "Disabled"); `Get-SPOTenantRestrictedSearchAllowedList` | Yes | SharePoint Administrator | Not stated on the page read **[Unverified]** | Allow list up to 100 URLs | Unverified 2 | https://learn.microsoft.com/sharepoint/restricted-sharepoint-search-admin-scripts |

RSS is retiring: "Starting July 31, 2026, new enablement is blocked", and Microsoft directs customers to RCD (same source). A tenant still showing Enabled is on a retired, temporary control.

## Microsoft's own Copilot oversharing guidance, and whether it has an API

| Guidance or report | What it is | API | Source |
|---|---|---|---|
| Secure and govern Microsoft Copilot: foundational deployment guidance (the deployment blueprint) | Three pillars: remediate oversharing, set up guardrails, meet regulations. States that SAM "is included with your Microsoft Copilot license". Downloadable PDF and PowerPoint | Guidance, not data; nothing to read | https://learn.microsoft.com/copilot/plan/secure-govern-copilot-foundational-deployment-guidance |
| Get ready for Copilot with SAM, step 3 "Prevent accidental oversharing" | Points to the site permissions baseline, the user report, the EEEU activity report (top 100 sites) and sharing-link activity reports | DAG reports through PowerShell only (above) | https://learn.microsoft.com/sharepoint/get-ready-copilot-sharepoint-advanced-management |
| Data access governance reports | Snapshot and activity reports described above | SharePoint Online Management Shell: `Start-`, `Get-`, `Export-`, `Remove-SPODataAccessGovernanceInsight`. **No Graph API was found** (Unverified 8) | https://learn.microsoft.com/sharepoint/powershell-for-data-access-governance |
| Purview DSPM for AI data risk assessments | A default assessment runs weekly on the top 100 SharePoint sites by usage; custom assessments are optional | Portal only in the pages read; **no API was found** (Unverified 8) | https://learn.microsoft.com/purview/dspm-for-ai |
| Microsoft Graph Data Connect SharePoint datasets (`SharePointSites_v1`, `SharePointPermissions_v1`, `SharePointGroups_v1`) | Bulk datasets delivered to Azure storage | Requires Azure resources in the same Entra tenant ("Cross-tenant dataset access isn't available today"), so an MSP cannot read a client's data from its own tenant | https://learn.microsoft.com/graph/data-connect-datasets, https://learn.microsoft.com/graph/data-connect-faq |

## Licensing

| Capability | License | Source |
|---|---|---|
| SAM features (DAG snapshots, RCD, RAC, site access review) | At least one user assigned a Microsoft Copilot license, **or** SharePoint K/P1/P2 plus the SAM Plan 1 add-on, **or** Microsoft 365 E7. Base subscription must be Office 365 E3/E5/A5, Microsoft 365 E1/E3/E5/A5, or Microsoft 365 GCC/GCC-High/DoD | https://learn.microsoft.com/sharepoint/sharepoint-advanced-management-prerequisites |
| DAG without SAM | Microsoft 365 E5 admins get activity reports only, no snapshots or remedial actions, up to 10,000 sites, after enabling data collection | https://learn.microsoft.com/sharepoint/data-access-governance-reports |
| DAG sensitivity-label report | SAM plus E5 or G5 | https://learn.microsoft.com/sharepoint/sharepoint-advanced-management-features-copilot-license |
| Restricted site creation by apps | SAM Plan 1 add-on only (not in the Copilot license) | https://learn.microsoft.com/sharepoint/sharepoint-advanced-management-features-copilot-license |
| Group and site sensitivity labels | At least one active Microsoft Entra ID P1 license in the organization | https://learn.microsoft.com/entra/identity/users/groups-assign-sensitivity-labels |
| DAG and RAC insights in Microsoft 365 operated by 21Vianet | Unavailable "even if you have the required licenses" | https://learn.microsoft.com/sharepoint/data-access-governance-reports, https://learn.microsoft.com/sharepoint/restricted-access-control |

So "has SAM" cannot be read from a SKU list alone: it follows from a Copilot assignment the tool already measures (`Get-TPCopilotLicensingState`), an add-on SKU, or E7. The tool's licensing rule applies: unknown licensing blocks nothing and is named (`docs/agent/licensing.md`).

## Scale at a few thousand sites

- **SharePoint throttling applies per app per tenant and per user, across Graph, CSOM and REST.** Per app per tenant: 1,250 resource units a minute and 1,200,000 a day for tenants with up to 1,000 licenses, rising by license band to 6,250 a minute and 6,000,000 a day above 50,000. Per user: 3,000 requests per 5 minutes. Graph costs 1 unit for a single item, 2 for a multi-item query, 5 for any permission operation. CSOM and REST "don't have a predetermined resource unit cost" and "usually consume more". Throttled calls return 429 or 503 with `Retry-After`, and throttled requests still count. Source: https://learn.microsoft.com/sharepoint/dev/general-development/how-to-avoid-getting-throttled-or-blocked-in-sharepoint-online
- **Per-site `Get-SPOSite -Identity` calls.** For 3,000 sites that is 3,000 calls. The Learn pages read do not state which protocol the SharePoint Online Management Shell uses or what each call costs in resource units, so whether that fits a run is Unverified 9.
- **DAG reports do the scan server-side,** which is why they are the only route Microsoft documents at a million sites; the cost is latency (up to 5 days for the first snapshot) and the 30-day rerun limit.
- **Graph item-level scanning** is one permissions call per item at 5 units each; for a tenant with millions of files that alone exceeds the daily per-app budget. It also needs the permissions ruled out below.

## Fit with the tool's read-only rule

The rule (CLAUDE.md, "Security Requirements"): GET only, read-only cmdlets only, raw data in memory and never written to disk unencrypted.

| Operation | Problem |
|---|---|
| `Start-SPODataAccessGovernanceInsight`, `Start-SPORestrictedContentDiscoverabilityReport`, `Start-SPORestrictedAccessForSitesInsights` | Create report objects in the client's tenant. For the organization-wide snapshot this also starts the 30-day wait before the client's own administrators can run it again. Not a read |
| `Start-SPOAuditDataCollectionForActivityInsights` | Turns on audit data collection. A configuration write |
| `Export-SPODataAccessGovernanceInsight`, `Get-SPORestrictedContentDiscoverabilityReport -Action Download`, `Get-SPORestrictedAccessForSitesInsights ... -Action Download` | Write a CSV of site URLs, admin names and emails to local disk, outside the memory-only rule |
| `POST .../extractSensitivityLabels` | POST that can update item metadata |
| `Sites.FullControl.All` (site permissions, Graph permission scanning) | A write-capable permission; `Get-TPAppPermissionList` admits only `.Read` permissions and `TP.GraphConsent.Tests.ps1` enforces that (`docs/CLOUD-HUB-SECURITY.md`) |
| SharePoint Advanced Management Administrator role | Includes "removing permissions from content at scale"; broader than SharePoint Administrator |

What fits as it stands: `Get-SPOSite` (list and per site), `Get-SPOTenant`, `Get-SPOTenantRestrictedSearchMode`, `Get-SPOTenantRestrictedSearchAllowedList`, `Get-SPODataAccessGovernanceInsight` (metadata of reports the client already generated), `getSharePointSiteUsageDetail`, `GET /groups/{id}?$select=assignedLabels`, and the Security & Compliance `Export-ContentExplorerData` (a read despite the verb; its records hold file names). A report the client has not generated would be named "not checked by this tool" under the map's rule, never read as zero oversharing. Whether the tool may ever read DAG rows (which needs `Export-` and a file) is an owner decision; this note does not make it.

## Relation to the `Sites.Read.All` reduction research

Earlier research is in Blackvectra/TenantPosture#357, summarized in [`TP-AI-COMMENTARY-PLAN.md`](../TP-AI-COMMENTARY-PLAN.md#least-privilege-sitesreadall), with the standing decision D2 and residual risk R4 in [`CLOUD-HUB-SECURITY.md`](../CLOUD-HUB-SECURITY.md). Its finding: the tool's only use of `Sites.Read.All` is `GET /v1.0/sites/root`, to derive the SharePoint admin address for `Connect-SPOService`.

- **The recommended reads do not need `Sites.Read.All`.** Everything in "What fits" above runs in the SharePoint shell session, in Security & Compliance PowerShell, or under `Reports.Read.All` and group read permissions the tool already holds. Oversharing work therefore adds no new reason to keep the scope.
- **But it raises the stakes of the admin address.** Every per-site read goes through `Connect-SPOService`, which needs the admin URL that `/sites/root` supplies. #357's open question 2 (an operator-supplied admin address per client, validated at connect) becomes the gate for both removing the scope and keeping the oversharing reads working on renamed, vanity-domain and government-cloud tenants.
- **Graph inventory would make the scope load-bearing.** `getAllSites` is application-only under `Sites.Read.All`; `/sites?search=` is delegated `Sites.Read.All` but security-trimmed to the signed-in account. Choosing either for the site inventory would turn `Sites.Read.All` from incidental into required, for app-only (hub) runs in particular, and would weigh on D2. `getSharePointSiteUsageDetail` gives an inventory without it.
- **Graph item-level oversharing needs more, not less.** `Files.Read.All` plus `Sites.FullControl.All` per Microsoft's scanning guidance, and `Sites.FullControl.All` for site permissions. Both conflict with the read-only rule; neither is a candidate.
- **App-only SharePoint shell.** `Connect-SPOService` now documents certificate and managed-identity sign-in. `Lib/Connect-TPServices.ps1` says "App-only cert auth isn't supported by this module" and skips the shell for app-only runs. The code comment looks outdated against the current Learn page; the permission an app-only shell needs, and whether it is read-only, are not documented on that page (Unverified 4). This note does not change either; it is flagged for the owner.

## Unverified, and what would confirm it

1. **Which role the read cmdlets need.** Connect-SPOService says SharePoint Administrator (or SharePoint Embedded Administrator); Get-SPOSite adds "site collection administrator"; the Entra roles page says Global Reader has read access to SharePoint Online PowerShell cmdlets and Read APIs. Confirm: in a lab tenant, sign in with Global Reader only and run `Get-SPOTenant`, `Get-SPOSite -Limit All`, `Get-SPOSite -Identity`, `Get-SPODataAccessGovernanceInsight`, `Get-SPOTenantRestrictedSearchMode`, recording each result.
2. **Unlicensed and not-configured behavior.** What `Get-SPODataAccessGovernanceInsight`, `RestrictContentOrgWideSearch`, `RestrictedAccessControl`, `SensitivityLabel`, `assignedLabels` and the RSS cmdlets return in a tenant without SAM or Copilot: an error, an empty value or `False`. The tool must tell "not licensed" and "not set" apart from "off". Confirm: the same calls in a lab tenant with and without a Copilot license assigned.
3. **`Get-SPOTenant` property names for the RAC tenant switch** (`EnableRestrictedAccessControl`, `AllowSharingOutsideRestrictedAccessControlGroups`). Learn documents them as `Set-SPOTenant` parameters and shows `Get-SPOTenant | Select` only for the delegation and help-link properties. Confirm: `Get-SPOTenant | Get-Member` in a lab tenant.
4. **App-only SharePoint shell permission.** The application permission, and whether a read-only one exists, for `Connect-SPOService -ClientId -TenantId -Certificate*` or `-ManagedIdentity`. Confirm: a Learn page stating it, or a lab grant test.
5. **What `Files.Read.All` alone returns** from `driveItem` permissions under app-only access, given the scanning guidance's statement that `Sites.FullControl.All` is needed "to process permissions correctly". Not needed if item-level Graph scanning stays out of scope.
6. **The usage report's Site URL column**: whether it is populated and how concealment affects it, and what a delegated Global Reader receives given "tenant-level data, without visibility into detailed metrics". Confirm: one call in a lab tenant with concealment on and off, as Global Reader and as Reports Reader.
7. **License and role details for content explorer** (`Export-ContentExplorerData`). The cmdlet page names the role group but not the license. Confirm: the Purview service description.
8. **Absence of a Graph API for DAG reports and DSPM for AI data risk assessments.** Searches of Learn and the Graph reference found none; an absence cannot be proven from documentation. Confirm: the Graph changelog, or Microsoft confirmation.
9. **Throughput of per-site `Get-SPOSite -Identity` at a few thousand sites.** CSOM cost is not published. Confirm: a timed run against a large lab or synthetic tenant, counting 429 and 503 responses.
10. **Whether `Get-SPODataAccessGovernanceInsight` lists reports created by other administrators** and the reports created in the admin center, not only those started from the same session. The page says it lists "DAG reports available in SharePoint admin center", which suggests all. Confirm: create one report in the admin center, list it from PowerShell.
