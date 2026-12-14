# Cloud Hub — Security Design (draft)

Status: **design only, nothing built.** This document sets the security rules for the "hub": scheduled, unattended assessments of every client tenant from one Azure Automation account in the operator's own tenant. Building starts only after the open decisions at the end are settled and `Test-TPHubSignIn` proves the sign-in works. The interactive batch (`Invoke-TPBatchAssessment.ps1`, signed in through GDAP) stays the full-coverage path and is unaffected.

## 1. What the hub is

```
Operator tenant                                   Each client tenant
┌─────────────────────────────────────────┐       ┌──────────────────────────────────┐
│ Resource group (hub only)               │       │ Enterprise app (the hub app)     │
│  ├ Automation account                   │       │  ├ read-only Graph app perms     │
│  │   └ system-assigned managed identity │       │  ├ Exchange.ManageAsApp          │
│  │       │ (no secret exists)           │       │  └ Global Reader                 │
│  └ Storage account (reports)            │       │                                  │
│ App registration (multitenant)          │ token │                                  │
│  └ federated credential: trusts ONLY ───┼──────►│ Graph + Exchange reads           │
│    that managed identity                │       │                                  │
└─────────────────────────────────────────┘       └──────────────────────────────────┘
```

Sign-in chain per run: the managed identity gets a token for `api://AzureADTokenExchange` → it presents that token as the app's client assertion to the **client tenant's** token endpoint → the client tenant issues an app token only if the client consented to the app. No password, secret or certificate exists anywhere.

**Trust boundaries**

| Boundary | Who is on the inside | Why it matters |
|---|---|---|
| B1: the Automation account | Anyone who can edit or start a runbook in it | Any code running there gets the managed identity's token, and through it every client. |
| B2: the hub app registration | Owners of the app, Application Administrator, Cloud Application Administrator, Global Administrator in the operator tenant | Anyone who can add a credential or federated credential to the app *is* the hub in every client tenant. |
| B3: the storage account | Its readers and the managed identity | Reports name users and describe each client's weaknesses. |
| B4: each client tenant | The client's admins, and the operator through GDAP | They consent, can revoke at any time, and can see every sign-in the hub makes. |

## 2. What a compromise would give an attacker

| Compromised | Attacker gains | Main control |
|---|---|---|
| The app registration (B2) | Read access to every consented client tenant, unattended, until noticed | T1, T11 |
| The Automation account (B1) | The same, by running their own code as the identity | T2 |
| The storage account (B3) | Every client's findings, past and present | T5 |
| One client's service principal | Nothing beyond that tenant, if instance lock holds | T6 |

The hub concentrates risk: one identity reaches every client. Every control below exists to keep that identity **read-only, narrow and watched**.

## 3. Threats and controls

Each control says how it is checked: **[test]** a Pester test in this repository, **[runbook]** checked by the runbook on every run, **[setup]** a one-time configuration recorded in the setup checklist, **[review]** a periodic human check.

**T1 — A secret or certificate is added to the hub app.** A credential would let anyone, anywhere, sign in as the hub.
- The app has no password or key credentials, ever. Its only credential is the one federated credential for the managed identity. [setup]
- Each run, before touching any client, the runbook reads its own app registration (in the operator tenant) and **refuses to run** if it finds any password credential, any key credential, or any federated credential other than the expected one. The operator sees a failed job. [runbook] The judgment is built and tested: `Test-TPHubAppCredential` (`Lib/Test-TPHubAppCredential.ps1`, `TP.HubSelfCheck.Tests.ps1`). A list that was not read fails the check, as does a second federated credential of any kind. Reading its own app needs one more permission for the managed identity, **`Application.Read.All` in the operator tenant only** (not in any client tenant).
- The app has no owners; changes go through an admin role (T11). [setup]

**T2 — Someone runs their own code as the managed identity.**
- The Automation account sits in its own resource group and holds only the hub runbooks. No other workload shares it. [setup]
- No webhooks (a webhook URL lets anyone holding it start a job with their own parameters) and no Hybrid Runbook Workers (they would move the identity's reach onto a machine). [setup] [review]
- Write access to the resource group is limited to named people (T11). Nobody has standing Contributor on the subscription for convenience. [setup]
- The runbook and module package are built from a tagged release. The runbook checks the package's SHA-256 against the release before running, and stops if they differ. [runbook]
- A `CanNotDelete` lock on the resource group guards against accidental removal. Locks do not stop edits, so they are not the control for this threat. [setup]

**T3 — The hub holds more access in client tenants than it uses.**
- Graph application permissions come only from `Get-TPAppPermissionList`, and every one must be a `.Read` permission. The existing test `TP.GraphConsent.Tests.ps1` enforces this. [test]
- **The hub keeps the full permission set (decided: nothing is dropped).** It holds the same Graph application permissions as every other app-only route, taken from the one list, plus **Global Reader** for Exchange Online. One list means one definition of what the tool may read (Honesty Principle 10); a hub-only subset would be a second definition.
- Two grants give the hub more access than it strictly needs. They are accepted as residual risk R4 rather than narrowed:
  - `Sites.Read.All`: the module only reads `/sites/root` (to find the SharePoint address), but as an application permission it lets the app read every SharePoint site and OneDrive file in every consented client.
  - Global Reader: Exchange app-only sign-in needs a role. Global Reader works, but it also grants read access across every admin portal. A narrower option exists, the Exchange View-Only Organization Management role group ([option 2](https://learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2#assign-custom-role-groups-to-the-application-using-service-principals)), and can be revisited if a client asks for it.
- What keeps these grants safe is that only the hub runbook can use them. Controls T1, T2, T6 and T11 carry this risk.
- Sensitive reads remain and are named here so nobody is surprised: `AuditLog.Read.All` (sign-in logs and the MFA registration report, which lists each user's registered method types). `UserAuthenticationMethod.Read.All` is no longer granted: no assessment read needs it. The assessment masks or omits these per SECURITY.md, "Data the Tool Writes".

**T4 — One client's data ends up in another client's report.**
- One Automation job per client, each from its own schedule with that client's tenant ID and routing domain as parameters. No state carries over between clients; each job gets a fresh sandbox, and each stays inside the sandbox's 3-hour and memory limits. [setup]
- Before collecting, the runbook reads `GET /organization` and `Get-OrganizationConfig` and stops with a failure unless the tenant ID and the `.onmicrosoft.com` domain both match the job's parameters. [runbook]
- Reports are written under a path built from the verified tenant ID, never from a display name. [runbook]

**T5 — Stored reports are exposed.**
- Storage account: shared-key access **off** (Entra ID only, so no account keys or SAS tokens can leak), anonymous blob access **off**, HTTPS only, TLS 1.2 minimum. [setup]
- The managed identity holds **Storage Blob Data Contributor on the reports container only**, nothing at account or subscription scope. People who read reports get Storage Blob Data Reader through one named group. [setup]
- A lifecycle rule deletes blobs **400 days** after creation, the agreed retention. Soft delete is on for 7 days to recover mistakes. [setup]
- Private endpoints, customer-managed keys and Defender for Storage are off: they cost money, and the controls above cover the main risk. This is an accepted residual risk (R2).

**T6 — A client admin tampers with the hub's service principal in their own tenant.** For example, an admin adds a secret to the service principal and signs in as it.
- App instance property lock: on, with all properties locked. This blocks credentials from being added to the app's service principal in any tenant ([app instance property lock](https://learn.microsoft.com/entra/identity-platform/howto-configure-app-instance-property-locks)). Since June 2026 the lock is on by default for new apps; the setup checklist still verifies it. [setup] [runbook: the self-check in T1 reads `servicePrincipalLockConfiguration` too]

**T7 — Access outlives the client relationship.**
- Offboarding checklist: delete the client's schedule; remove the enterprise app from the client tenant (the client can do this, or the operator through GDAP); then delete or hand over the client's reports according to the retention agreement. [setup]
- Quarterly review: for each schedule, compare the client against the current client list and GDAP relationships (`Sync-TPClientRegistry.ps1`, when built). Remove any schedule with no matching current client. [review]
- **Kill switch:** disabling sign-in on the hub app's service principal in the operator tenant, or deleting its federated credential, stops every client at once. Write this down where the on-call person can find it. [setup]

**T8 — Tokens leak through logs or output.**
- Tokens live only in memory. Job output is the summary object, nothing else. Verbose and debug output stay off in scheduled runs. [runbook]
- A test fails if a runbook writes a variable that holds a token to any output stream, puts it in any string other than an `Authorization: Bearer` header value, or passes it positionally to a command. Built: `TP.HubSelfCheck.Tests.ps1` (T8), run against every `Cloud/*.ps1`. [test]
- The sandbox copy of each run's reports is deleted in a `finally` block. The current prototype already does this. [test]

**T9 — Supply chain: a tampered module runs with the hub's reach.**
- Microsoft.Graph and ExchangeOnlineManagement are installed into the Automation runtime environment at the versions pinned in `tools/pinned-modules.psd1` and checked against their SHA-256 hashes. No floating "latest". [setup] [runbook]
- The TenantPosture package is built only from a tagged release (T2).

**T10 — Misuse goes unnoticed.**
- Each client's own sign-in logs record every hub sign-in under the service principal's name, coming from Azure. During onboarding, tell the client the app ID and the schedule, so they can tell an expected sign-in from an unexpected one. [setup]
- Operator tenant: review the audit log monthly for changes to the hub app, its federated credentials and the Automation account. A free tenant keeps audit logs for 7 days and Entra ID P1/P2 keeps them for 30, so a monthly review only works with P1 or P2, or with an export (which costs money). (Decision D5.) [review]
- Optional, and licensed separately: clients with Microsoft Entra Workload ID can put a Conditional Access policy on the service principal (for example, allow it only from Azure). The hub does not need this, but it does not get in the way either.

**T11 — An admin account in the operator tenant is compromised.** Whoever holds Application Administrator, Cloud Application Administrator or Global Administrator, or Owner on the hub's subscription, effectively holds every client.
- Keep standing membership of those roles minimal, and name each person in the setup record. Use PIM just-in-time activation where the tenant is licensed for it (Entra ID P2 / ID Governance). [setup] [review]
- A Conditional Access policy requires phishing-resistant MFA for those roles. Emergency-access accounts are excluded, as usual. [setup]
- These are the same accounts that already hold GDAP access to the clients. The hub does not create a new class of key holder, but it does make the app registration one more door.

**T12 — A client consents to a look-alike app.**
- Onboarding hands each client the exact application ID and a consent URL built from it. The onboarding script checks the consented service principal's `appId` and the publisher tenant before it assigns any role. [setup]

## 4. What onboarding writes in a client tenant

Onboarding is a write in the client tenant, so it lives outside the read-only module, like `Onboard/Grant-TPManagedIdentityAccess.ps1`: `SupportsShouldProcess`, `ConfirmImpact = 'High'`, and only the calls listed here. Per client:

1. Admin consent to the hub app (creates its service principal and grants the read permissions).
2. Assigning the Global Reader directory role to that service principal.

Through GDAP, the operator can do both only if NRG's GDAP roles include **Cloud Application Administrator** or **Application Administrator** (step 1) and **Privileged Role Administrator** (step 2). Otherwise the client's admin does them once. Every step is reversible by deleting the enterprise app.

## 5. Accepted residual risks

- **R1.** A full compromise of an operator-tenant admin account (T11) reaches every client. GDAP has the same risk today.
- **R2.** The storage account accepts connections from the internet, protected by Entra ID only (no private endpoint), to keep cost at zero.
- **R3.** Detection relies on human review of free logs (T10), not real-time alerts.
- **R4.** The hub keeps `Sites.Read.All` and Global Reader (T3). A compromise of the hub could therefore read every client's files and every admin portal, not only the settings the assessment uses. Decided: every route keeps the same permission set.

## 6. Open decisions

| # | Decision | Recommendation |
|---|---|---|
| D1 | Does the operator tenant have an Azure subscription for the hub, and who owns it? | A dedicated subscription or resource group owned by named security staff |
| D2 | Drop `Sites.Read.All` for the hub | **Decided: no.** Kept; risk R4 |
| D3 | Exchange View-Only Organization Management instead of Global Reader | **Decided: no.** Global Reader kept; risk R4 |
| D4 | Do NRG's GDAP relationships include Cloud Application Administrator and Privileged Role Administrator, so NRG can onboard without the client? | Check in Partner Center. If not, the client onboards with one consent click and one role step |
| D5 | Audit-log retention for the T10 review: P1/P2, or accept a 7-day window? | Use P1/P2 if the operator tenant has it |
| D6 | Who receives failed-job and review duties? | A named owner and a deputy |

## 7. Gates before building

1. `Test-TPHubSignIn` passes in a test tenant for Graph and Exchange.
2. D1 and D4–D6 are answered.
3. The tests named in T2 and T3 are written before the runbook changes (test first). T1's judgment and T8's test exist already.
