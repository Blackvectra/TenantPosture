# Exchange Online and Defender Scan Findings

Research note answering the owner's question: "what should I focus on, and how do I make these functions work better so this class of bug does not happen again?"

Scope: seven findings from a code scan of the Exchange Online (EXO) and Defender for Office 365 (DEF) collectors and evaluators. Each was checked against the code at the lines cited and against Microsoft Learn. No code was changed. Line numbers are from the working tree on 2026-11-23.

Labels used below:

- **Documented**: Microsoft Learn states it (URL given).
- **Code**: what the repository does (file:line given).
- **Inference**: what follows from the two above, but no source states it directly and no live tenant run confirmed it.

All seven findings reproduced in the code. None was confirmed against a live tenant.

---

## (a) Priority order

The order follows the honesty principles in `CLAUDE.md`: a false `Satisfied` (principles 1 and 2) is the worst class because it tells a client they are protected when they are not, or when nobody checked. A false `Gap` or `Partial` is next: it is wrong and costs credibility, but it fails toward "go look".

| Rank | # | Control(s) | Wrong verdict | Why this rank |
|---|---|---|---|---|
| 1 | 1 | EXO-8.2 | False **Satisfied** | Transport-rule exfiltration (BEC persistence) is missed when the rule uses `AddToRecipients` or `RouteMessageOutboundConnector`. This is the same class as the BEC false clean bills that `CLAUDE.md` principle 1 cites. |
| 2 | 2 | EXO-1.1, EXO-5.1, the inventory audit-bypass check | False **Satisfied** for unknown data | `AuditDisabled` that was not returned is stored as `$false` ("auditing on"), which defeats the evaluators' own `$null` guards. |
| 3 | 3 | EXO-2.6 | False **Satisfied** (a mailbox is dropped from the list) | Missing `accountEnabled` becomes "disabled", so shared mailboxes with sign-in enabled can be skipped. |
| 4 | 4 | DEF-1.1, DEF-1.2 (and the other users of `Get-TPInForcePolicies`) | Usually a false **Gap**; a false **Satisfied** is possible | Unread Defender preset rules are treated as "preset off". |
| 5 | 5 | DEF-1.1 to DEF-1.6, DEF-2.2, DEF-2.3 | False **Partial** or **Gap** | Policies shadowed by a higher-precedence preset are still counted as "in force". |
| 6 | 6 | EXO-8.2 | False **Gap** | Rules in test mode (`Audit` or `AuditAndNotify`) are judged as if enforced. |
| 7 | 7 | EXO-8.1 | False **Gap** | Inbound connectors scoped by certificate are reported as "accepts any domain". |

Fix ranks 1 to 3 first. Each is a small change in one or two places, and together they remove every known false-Satisfied path in this scan. Fix 4 and 5 together, because both belong in one preset-precedence resolver (section c).

---

## (b) Per-finding detail

### Finding 1: EXO-8.2 checks only three redirect actions

**Code.**
- The evaluator loops over `'RedirectMessageTo', 'BlindCopyTo', 'CopyTo'` only: `Evaluators/Test-TPControlMailFlow.ps1:202`.
- `RouteMessageOutboundConnector` is collected (`Collectors/EXO/Invoke-TPCollectEXOInventory.ps1:682`), and the collector comment calls it "the other way mail leaves" (`:680-681`). No evaluator reads it: grep finds it only in the collector.
- `AddToRecipients` is not collected. The rule shape is built at `Invoke-TPCollectEXOInventory.ps1:670-686`.
- With no flagged entry, the control reports `Satisfied` (the branch after `:202`).

**Documented.** `New-TransportRule` has `-AddToRecipients <RecipientIdParameter[]>`, `-RouteMessageOutboundConnector <OutboundConnectorIdParameter>`, `-GenerateIncidentReport <RecipientIdParameter>` and `-ModerateMessageByUser <RecipientIdParameter[]>`, next to `-RedirectMessageTo`, `-BlindCopyTo` and `-CopyTo` (https://learn.microsoft.com/powershell/module/exchangepowershell/new-transportrule?view=exchange-ps). `GenerateIncidentReport` "sends an incident report that contains the specified content to the specified recipients" and "is going to be executed even if the rule is in Audit or AuditAndNotify mode" (https://learn.microsoft.com/exchange/security-and-compliance/mail-flow-rules/mail-flow-rule-actions#actions-for-mail-flow-rules-in-exchange-online).

**Inference.**
- A rule with `AddToRecipients` set to an external address delivers a copy outside the organization, the same as `CopyTo`.
- `GenerateIncidentReport` to an external address with `IncidentReportContent` that includes the original message is an exfiltration path, and it works even in test mode.
- `ModerateMessageByUser` sends the message to the moderator before delivery. An external moderator would receive it.
- A rule that routes through a connector sends mail to that connector's smart host. Whether that leaves the organization depends on the outbound connector, which the tool collects separately.

**Fix shape.**
1. Collect `AddToRecipients`, `GenerateIncidentReport`, `IncidentReportContent` and `ModerateMessageByUser` with `Get-TPObjectField` (arrays through `@(...)`).
2. Keep the recipient-verb list in one place (for example `$script:TPTransportRecipientActions`) that both the collector and the evaluator read. That way a verb cannot be collected but go unread, or be read but never collected.
3. For `RouteMessageOutboundConnector`, resolve the connector name against `Data.OutboundConnectors`. Flag the rule as **unresolved** (listed with the other unknown entries, not counted as a pass) when the connector is missing or its smart host cannot be classified.
4. Rules collected before the new fields existed have no value for them. Read the fields with `Get-TPObjectField`. When a rule has no value for a verb, report "not read" in the finding's Detail instead of treating the rule as clean (principle 2).

**Regression test.** Add a fixture to `Testing/TP.ExchangeTruth.Tests.ps1`: an `EXO-Inventory` entry with `SectionStatus.TransportRules = 'Collected'`, accepted domains `contoso.com`, and one enabled rule in the raw `Get-TransportRule` shape: `State = 'Enabled'`, `Mode = 'Enforce'`, `AddToRecipients = @('drop@evil.example')`, every other verb empty. Assert `Gap`. Add a second rule with only `RouteMessageOutboundConnector = 'Partner'` and no matching outbound connector. Assert that it is not `Satisfied`.

### Finding 2: `AuditDisabled` turns unknown into "auditing on"

**Code.**
- `AuditDisabled = [bool](Get-TPObjectField -Item $org -Key 'AuditDisabled' -Default $false)`: `Collectors/EXO/Invoke-TPCollectEXOMailboxConfig.ps1:211`.
- Every consumer already treats `$null` as "not read":
  - `Evaluators/Test-TPControlEXO.ps1:28` and `:56` (EXO-1.1 NotApplicable branch)
  - `Evaluators/Test-TPControlEXO.ps1:1143-1145` (EXO-5.1)
  - `Evaluators/Test-TPControlEXO.ps1:1322-1323`
  - `Evaluators/Test-TPControl-Inventory.ps1:585` and `:600` (the "OrgUnknown" path)

  Because the collector stores `$false`, those `$null` branches can never run on fresh data.
- The same file shows the correct pattern a few lines away: `CustomerLockBoxEnabled` keeps `$null` (`:209`, `:214`). `OAuth2ClientProfileEnabled` on `:212` has the same defect.

**Documented.**
- `Get-OrganizationConfig | Format-List AuditDisabled`: "The value False indicates that mailbox auditing on by default is turned on."
- With `AuditDisabled $true`, "no mailbox actions are audited, even if … AuditEnabled … is True", and bypass associations are ignored.
- "If mailbox auditing on by default is turned on … the AuditEnabled property returned by the Get-Mailbox cmdlet always displays True."

  Sources: https://learn.microsoft.com/purview/audit-mailboxes#verify-mailbox-auditing-on-by-default-is-turned-on and https://learn.microsoft.com/purview/audit-mailboxes#turn-off-mailbox-auditing-on-by-default-for-your-organization.

**Inference.** A missing property is rare, but it does happen: a reduced RBAC role, a deserialization difference, or a future shape change. When it does, EXO-1.1 reports `Satisfied` for an organization whose auditing state is unknown. Under principle 2 that must be NotApplicable.

**Fix shape.** In the collector, read the field with `Get-TPTriStateBool` (section c). It stores `$true`, `$false` or `$null`. Do not change the evaluators: they are already correct.

**Regression test.** Mock `Get-OrganizationConfig` to return a `PSCustomObject` without `AuditDisabled`, run the real collector, then run `Test-TPControlEXOMailboxAudit` (EXO-1.1). Assert `NotApplicable`, and assert that `Data.OrganizationConfig.AuditDisabled` is `$null`. A companion test with `AuditDisabled = $true` should give `Gap`.

### Finding 3: `accountEnabled` turns unknown into "disabled", so EXO-2.6 drops shared mailboxes

**Code.**
- `AccountEnabled = [bool]($u.accountEnabled ?? $false)`: `Collectors/AAD/Invoke-TPCollectAADUsers.ps1:82` (the `$select` that asks for it is at `:64`).
- The consumer is written for unknown values: "if missing assume $true for shared mailboxes … which is the unsafe side" (`Collectors/EXO/Invoke-TPCollectEXOInventory.ps1:421-424`). The collector has already turned `$null` into `$false`, so `if (-not $enabled) { continue }` drops the mailbox.

**Documented.** `accountEnabled` (Boolean): "`true` if the account is enabled; otherwise, `false` … Requires `$select` to retrieve" (https://learn.microsoft.com/graph/api/resources/user?view=graph-rest-1.0#properties). The value is only present when it is selected. A select that is changed, dropped or ignored leaves it absent.

**Inference.** The current `$select` asks for it, so on today's code path this fires only on a partial response or a replayed fixture. The defect is still real: the downstream guard in the inventory collector is dead code, and a shared mailbox with sign-in enabled (the risk EXO-2.6 exists to find) can disappear from the list. The list then reads as shorter or empty, which leads to a false `Satisfied`.

**Fix shape.** `AccountEnabled = Get-TPTriStateBool -Value (Get-TPObjectField -Item $u -Key 'accountEnabled')`. Check every other consumer of `AccountEnabled` (`grep -rn "AccountEnabled" Evaluators Lib`) so that each one treats `$null` as unknown.

**Regression test.** Mock a Graph page in the raw shape (`value = @(@{ id='1'; userPrincipalName='shared@contoso.com'; userType='Member' })`, with no `accountEnabled`) together with an EXO shared mailbox of the same UPN. Assert that the mailbox appears in the EXO-2.6 list. A Graph-shaped record with `accountEnabled = $false` should be excluded.

### Finding 4: preset "known-ness" ignores `PresetRules.ATPRead`

**Code.**
- `Get-TPInForcePolicies` sets `$prKnown` from `PresetRules.Available` only (`Evaluators/Test-TPControlDefender.ps1:33`).
- With `-PresetKind 'ATP'`, it then reads `PresetRules.ATP` (`:34`). When the Defender rules were not read, that list is empty. `$presetOn` stays false, and the Standard or Strict Safe Links and Safe Attachments policies are dropped (`:71`).
- The collector records the distinction: `ATPRead` (`Collectors/EXO/Invoke-TPCollectDefender.ps1:296`, `:312-316`).
- `Test-TPControlDefenderPresetPolicies` already uses it correctly (`Evaluators/Test-TPControlDefender.ps1:263-264`, `:275`).

**Documented.** In an organization with Defender for Office 365, a preset is turned on by enabling both the `Get-EOPProtectionPolicyRule` rule and the `Get-ATPProtectionPolicyRule` rule. "The State property value of the rule shows whether the rule is Enabled or Disabled." If the preset was never turned on, "the associated rules … don't exist" (https://learn.microsoft.com/defender-office-365/preset-security-policies#preset-security-policies-in-exchange-online-powershell; https://learn.microsoft.com/powershell/module/exchangepowershell/get-eopprotectionpolicyrule?view=exchange-ps).

**Inference.** When ATP rules were not read, an organization that has Strict turned on is judged on its default, Built-in protection and custom Safe Links and Safe Attachments policies. That is usually a false Gap, because Built-in protection allows click-through. It is a false Satisfied if those happen to pass while the real state is unknown. Either way the verdict rests on data that was not read.

**Fix shape.** In the resolver, compute "known" per kind: `EOP` is known when `Available`; `ATP` is known when `Available -and (ATPRead -or ATP.Count -gt 0)`. Use the same back-compat rule as `:264`. When the kind is not known, keep the preset policies in force and add a note to the finding's Detail. Do not drop them.

**Regression test.** Build `Defender-Policies` with `PresetRules = @{ Available = $true; EOP = @(<Strict, State='Enabled'>); ATP = @(); ATPRead = $false }`, a Strict Safe Links policy (`RecommendedPolicyType = 'Strict'`), and a weak Built-in policy. Assert that the Strict policy is in the in-force set and that DEF-2.x does not report `Gap` solely on the Built-in policy.

### Finding 5: precedence is wrong, so shadowed policies stay "in force"

**Code.**
- The header comment states that a custom policy applies first, "else an enabled preset … else the default" (`Evaluators/Test-TPControlDefender.ps1:12-15`). That order is backwards.
- The resolver drops only the default and Built-in fallback when something covers everyone (`:84`). A custom policy whose rule is enabled stays in force (`:79-82`), and so does Standard when Strict covers everyone (`:70-74`).
- `Add-TPPolicySetFinding` then reports `Partial` or `Gap` whenever any in-force policy fails (`:107-114`).

**Documented.** "When a recipient is defined in multiple policies, the policies are applied in the following order: 1. The Strict preset … 2. The Standard preset … 3. Defender for Office 365 evaluation policies 4. Custom threat policies based on priority … 5. The Built-in protection preset … ; the default threat policies." Also: "the Strict preset security policy is always applied first, followed by the Standard … and then any default or custom threat policies" (https://learn.microsoft.com/defender-office-365/preset-security-policies#order-of-precedence-for-preset-security-policies-and-other-threat-policies).

**Inference.**
- A tenant with Strict applied to all accepted domains and an old, weak custom anti-spam policy gets DEF-1.x `Partial` for recipients that the custom policy never governs.
- The reverse direction (a custom policy shadowing a preset) cannot happen. So the current comment, if anyone "fixed" the code to match it, would add a false Satisfied.
- Partial coverage needs care. A preset scoped to some recipients shadows lower policies only for those recipients. Exact shadowing is decidable only when scopes can be compared: the same `RecipientDomainIs`, a superset with no exceptions, or a covers-everyone rule. When they cannot be compared, keep the lower policy in force. That is the conservative choice and it never produces a false Satisfied.

**Fix shape.** Build one resolver, `Resolve-TPEffectivePolicies` (section c), that orders the candidates as Strict > Standard > custom (by `Priority`) > Built-in or default. It walks down the list and removes every policy below the first one whose rule provably covers every accepted domain with no exceptions (the existing `$coversAll`, `:47-55`). Correct the header comment in the same change.

**Regression test.** Fixture: Strict EOP and ATP rules `Enabled`, `RecipientDomainIs = @('contoso.com')`, no exceptions; accepted domains `contoso.com`; one custom anti-spam policy with its rule `Enabled` and weak settings; the default policy. Assert that DEF-1.x is `Satisfied`, judged on Strict. Second case: the Strict rule has `ExceptIfSentTo` set. Assert that the custom policy stays in force.

### Finding 6: transport rule `Mode` is ignored

**Code.** `$active` filters on `State -ne 'Disabled'` only (`Evaluators/Test-TPControlMailFlow.ps1:178`). `Mode` is collected (`Collectors/EXO/Invoke-TPCollectEXOInventory.ps1:674`) and never read by the evaluator.

**Documented.**
- Rule modes are Enforce ("All actions on the rule are taken"), Test with Policy Tips and Test without Policy Tips ("no actions related to message delivery are taken") (https://learn.microsoft.com/exchange/security-and-compliance/mail-flow-rules/manage-mail-flow-rules#create-a-mail-flow-rule).
- `New-TransportRule -Mode <RuleMode>` (https://learn.microsoft.com/powershell/module/exchangepowershell/new-transportrule?view=exchange-ps).
- Two actions are exceptions: `GenerateIncidentReport` runs even in `Audit` and `AuditAndNotify`, and `GenerateNotification` runs in `AuditAndNotify` (https://learn.microsoft.com/exchange/security-and-compliance/mail-flow-rules/mail-flow-rule-actions#actions-for-mail-flow-rules-in-exchange-online).

**Inference.**
- In `Audit` or `AuditAndNotify`, a `RedirectMessageTo`, `CopyTo`, `BlindCopyTo` or `AddToRecipients` action does not move mail, so flagging it as a Gap is wrong.
- An external `GenerateIncidentReport` is still live in those modes and must still be flagged.
- An empty or unknown `Mode` should be read as Enforce for flagging purposes, which is the conservative choice. Microsoft documents Enforce as the default value for Exchange Server (https://learn.microsoft.com/exchange/policy-and-compliance/mail-flow-rules/mail-flow-rule-procedures#create-mail-flow-rules).

**Fix shape.**
1. Judge each action by the modes in which it runs: delivery actions only under `Enforce` or an unknown mode; incident reports under every mode.
2. List test-mode rules that hold an external action in the Detail ("would redirect when enforced"), without scoring them.

**Regression test.** A rule with `Mode = 'Audit'` and `RedirectMessageTo = @('x@evil.example')` should not give `Gap` (and the rule should be named in Detail). The same rule with `GenerateIncidentReport = 'x@evil.example'` should give `Gap`.

### Finding 7: EXO-8.1 flags certificate-scoped inbound connectors

**Code.**
- The concern fires when `SenderIPAddresses` is empty and `SenderDomains` is `*` or empty (`Evaluators/Test-TPControlMailFlow.ps1:129-130`).
- The collector does not collect `TlsSenderCertificateName` or `RestrictDomainsToCertificate`, and it does not collect `ConnectorType`'s partner or on-premises meaning beyond the raw string (`Collectors/EXO/Invoke-TPCollectEXOInventory.ps1:616-624`).
- `RestrictDomainsToIPAddresses` is collected (`:623`) but not read, and it is cast with `[bool](... -Default $false)`.

**Documented.**
- `Set-InboundConnector` and `New-InboundConnector` take `-TlsSenderCertificateName`, `-RestrictDomainsToCertificate` and `-RestrictDomainsToIPAddresses` (https://learn.microsoft.com/powershell/module/exchangepowershell/set-inboundconnector?view=exchange-ps; https://learn.microsoft.com/powershell/module/exchangepowershell/new-inboundconnector?view=exchange-ps).
- Tenant Configuration Management describes them this way. `RestrictDomainsToCertificate`: eligible messages are identified "by verifying that the remote server authenticates using a TLS certificate that has the TlsSenderCertificateName in the Subject". `RestrictDomainsToIPAddresses`: "automatically rejects mail from the domains specified by the SenderDomains parameter if the mail originates from an IP address that isn't specified by the SenderIPAddresses parameter" (https://learn.microsoft.com/graph/utcm-exchange-resources#inboundconnector-resource-type).

**Inference.**
- A connector identified by its certificate (common for on-premises hybrid and for third-party filtering gateways) is scoped by that certificate even with no IP list. The "accepts mail claiming any domain from anywhere" text is wrong for it.
- `RestrictDomainsToIPAddresses` only tightens a connector that already has an IP list, so on its own it does not change the "no IP, any domain" case. Collect it and show it, but do not use it as a pass.
- The `[bool](... -Default $false)` cast hides "not read". Change it to tri-state.

**Fix shape.**
1. Collect `TlsSenderCertificateName` (as a string) and `RestrictDomainsToCertificate` (tri-state).
2. In the evaluator, a connector with `RequireTls -eq $true` and a non-empty `TlsSenderCertificateName` (or `RestrictDomainsToCertificate -eq $true`) is scoped by certificate. Name the certificate subject in Detail so the analyst can confirm it is theirs.
3. If those fields are absent (older results JSON), keep today's concern but word it as "scope not fully read".

**Regression test.** Inbound connector in the raw shape: `Enabled = $true`, `RequireTls = $true`, `SenderDomains = @('smtp:*;1')`, `SenderIPAddresses = @()`, `TlsSenderCertificateName = 'mail.contoso.com'`, `RestrictDomainsToCertificate = $true`. Assert that it raises no "accepts any domain" concern. The same connector without the two certificate fields should keep the concern.

---

## (c) Structural prevention

The seven findings come from three root causes:

1. **Unknown collapsed to a safe value at collection** (findings 2 and 3, the `RestrictDomainsToIPAddresses` cast in 7). The evaluators were written correctly for `$null`, but the collector never lets `$null` through.
2. **A field was collected but not judged, or judged but never collected** (findings 1, 6 and 7). The collector and the evaluator each keep their own list of fields.
3. **A Microsoft semantic was implemented in more than one place, one of them wrong** (findings 4 and 5). The precedence order and the "preset known" rule each exist twice in `Test-TPControlDefender.ps1`, and the two copies disagree. This breaks principle 10 (One-definition).

### c.1 Shared helpers

**`Get-TPTriStateBool`** (new, in `Lib/`). It returns `$true`, `$false` or `$null`. It never casts a string with `[bool]` (principle 6). It accepts real booleans, `'True'`/`'False'` strings in any case, and `0`/`1`, and returns `$null` for anything else.

```powershell
function Get-TPTriStateBool {
    [CmdletBinding()] param([AllowNull()] $Item, [Parameter(Mandatory)] [string] $Key)
    $v = Get-TPObjectField -Item $Item -Key $Key -Default $null
    if ($null -eq $v)      { return $null }
    if ($v -is [bool])     { return $v }
    switch -Regex ([string]$v) { '^(?i)true|1$' { return $true } '^(?i)false|0$' { return $false } }
    return $null
}
```

Collectors use it for every boolean they will later judge. A raw-value default other than `$null` is only allowed with a comment that cites the Microsoft Learn page documenting that default.

**`Resolve-TPEffectivePolicies`** (replaces the body of `Get-TPInForcePolicies`). It is the one place that encodes the documented order (Strict > Standard > custom by `Priority` > Built-in or default) and the "preset known" rule per kind (EOP or ATP, using `ATPRead`). It returns `@{ InForce = ...; Shadowed = ...; Unknown = ... }`, so the findings can say why a policy was or was not judged (principle 9). `Test-TPControlDefenderPresetPolicies` reads preset state from the same function instead of recomputing it.

**`$script:TPTransportRuleActions`** (one table): verb → `{ Kind = 'Recipient' | 'Connector'; RunsInModes = @('Enforce') | @('Enforce','Audit','AuditAndNotify') }`. The collector builds its projection from the table, and the evaluator loops over the same table. A Pester test asserts that every key in the table appears in the collected rule hashtable.

### c.2 Static check: unknown-to-false coercion

**Current count** (`grep -rnE` over `*.ps1`, excluding `Testing/`, run on 2026-11-23):

| Pattern | Sites |
|---|---|
| `[bool](... -Default $false)` | 165 |
| `?? $false` (any) | 22 |
| `[bool](... ?? $false)` | 21 |

Files with the most matches for either pattern:

| File | Sites |
|---|---|
| `Collectors/EXO/Invoke-TPCollectDefender.ps1` | 30 |
| `Lib/Get-TPChangeImpact.ps1` | 12 |
| `Collectors/EXO/Invoke-TPCollectEXOMailboxConfig.ps1` | 11 |
| `Evaluators/Test-TPDistributionLists.ps1` | 9 |
| `Collectors/EXO/Invoke-TPCollectEXOInventory.ps1` | 7 |
| `Mcp/Invoke-TPMcpTool.ps1`, `Lib/Get-TPDistributionListWorksheet.ps1` | 6 each |
| `Collectors/AAD/Invoke-TPCollectAADUsers.ps1`, `Collectors/AAD/Invoke-TPCollectAADAuthPolicies.ps1`, `Collectors/Purview/Invoke-TPCollectPurview.ps1`, `Evaluators/Test-TPControlSharePoint.ps1`, `Lib/Get-TPBaselinePlan.ps1`, `Lib/Get-TPAiUseReview.ps1` | 5 each |

Not every site is a bug. `Enabled = [bool](... -Default $false)` on an object that exists, or a display-only field, can be harmless. These counts are a triage list, not a defect count. Expect a minority to matter: those where the field feeds a `Satisfied` path, or where `$false` is the compliant value.

**Proposed gate** (`Testing/TP.UnknownCoercion.Tests.ps1`). It parses every file under `Collectors/` (and later `Evaluators/`) with the PowerShell AST. It fails on a `ConvertExpressionAst` to `[bool]` whose child is a `Get-TPObjectField` call with `-Default $false`, or a `??` binary expression with a `$false` right-hand side. It compares the findings to an allow-list file (`tools/unknown-coercion-baseline.json`, with one reason per entry). This follows the pattern `tools/injection-baseline.json` already uses for InjectionHunter, so the count can only go down. Run it through `tools/Invoke-TPTestGate.ps1` as `CLAUDE.md` requires.

### c.3 Checklist for a new or changed evaluator

1. **Every field you judge is collected, and every field you collect for a judgment is judged.** Name both lists in the header block. Keep shared verb or field lists in one table.
2. **The collector keeps unknown as `$null`.** Use `Get-TPTriStateBool` for booleans. Use no `-Default $false` or `?? $false` unless a cited Microsoft Learn page documents that default.
3. **`$null` never reaches a `Satisfied` branch.** Write the unknown branch first, and test it with a fixture that omits the property.
4. **Judge the effective state, not the object's existence.** That includes rule `State` and `Mode`, preset rule `State` for both EOP and ATP, and precedence through the shared resolver (principle 7).
5. **Cite the Microsoft Learn page** for any precedence, default or mode semantics in a comment next to the code that encodes it. A comment that states the semantics without a citation should be treated as unverified. The wrong header comment at `Test-TPControlDefender.ps1:12-15` is the example.
6. **Fixtures carry the raw API shape**: raw `Get-TransportRule`, `Get-InboundConnector`, `Get-OrganizationConfig` and Graph `value[]` objects driven through the real collector, never pre-derived fields (principle 6).
7. **Every new control gets three tests**: one fixture each for a Gap, a Satisfied and a not-read case. The not-read case asserts NotApplicable, or that the item is listed as unresolved.
8. **Older results JSON must still evaluate.** A new field read with `Get-TPObjectField` that comes back absent produces "not read" wording, not a verdict change toward the safe side.

---

## Verification log

- Every code line cited above was read on 2026-11-23. All seven findings reproduced in the code.
- Counts in c.2 come from `grep -rnE` over `*.ps1`, excluding `Testing/`. They were not cross-checked with an AST parse.
- Not done: no Pester run, no live tenant run, and no check of how often `AuditDisabled` or `accountEnabled` is actually absent in practice. The `Mode` default for Exchange Online (as opposed to Exchange Server) was not found stated on Microsoft Learn, so treating an empty value as Enforce is the conservative inference above, not a documented fact.
