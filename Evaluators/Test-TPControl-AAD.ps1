#Requires -Version 7.6

# Safe property accessor — prevents throw on null nested object access

# ── Collection Guard ────────────────────────────────────────────────────────
# Returns $true if AAD data was successfully collected
function Test-TPAADDataAvailable {
    $ca   = Get-TPRawData -Key 'AAD-CAPolicies'
    $auth = Get-TPRawData -Key 'AAD-AuthPolicies'
    $usr  = Get-TPRawData -Key 'AAD-Users'
    # 'AAD-DirectoryRoles' is the key Invoke-TPCollectAADRoles actually writes.
    # This previously read 'AAD-Roles', which no collector sets, so the clause
    # below was always false — the helper could not see role data even when it
    # had been collected successfully.
    $rol  = Get-TPRawData -Key 'AAD-DirectoryRoles'
    # At least one AAD collector must have succeeded
    return ($ca   -and $ca.Success)   -or
           ($auth -and $auth.Success) -or
           ($usr  -and $usr.Success)  -or
           ($rol  -and $rol.Success)
}


# Returns $true only when the named AAD-DirectoryRoles section was collected.
#
# Invoke-TPCollectAADRoles sets Success = (assignments -OR- eligibility), so a
# tenant whose permanent-assignment read failed while eligibility succeeded
# still reports Success = $true with RoleAssignments and PrivRoles empty. Every
# real tenant has at least one privileged assignment, so an empty list there is
# a failed read — never a clean tenant — and reporting "no guest admins" or "no
# synced admins" from it is a false pass on the tenant-takeover controls.
#
# Absent SectionStatus (older captured data) is treated as collected so a
# replayed results JSON keeps its previous behavior.
function Test-TPRoleSectionCollected {
    [CmdletBinding()]
    param(
        [AllowNull()] $Roles,
        [Parameter(Mandatory)] [string] $Section
    )
    $status = Get-TPNestedProperty -Object $Roles -Path "Data.SectionStatus.$Section" -Default $null
    if ($null -eq $status) { return $true }
    return ($status -eq 'Collected')
}

# Returns $true when every RoleAssignment's RoleDefinitionName resolved to a
# human-readable name, $false if any degraded to the raw role-template GUID.
#
# Invoke-TPCollectAADRoles builds $roleMap from a SEPARATE roleDefinitions
# sub-query; when that query fails, the catch only registers an exception (no
# SectionStatus flag for it) and RoleDefinitionName falls back to the bare GUID
# for every assignment, while RoleAssignments itself still reports 'Collected',
# because the assignments read succeeded. IsPriv does not depend on the name
# (the collector keys it on the role template id), but every filter that
# matches a role by display name (AAD-11.2's name list, AAD-3.6, the
# 'Global Administrator' checks) then matches nothing. The GUID-shaped name is
# the only evaluator-side signal of that failure without a collector change.
function Test-TPRoleNamesResolved {
    [CmdletBinding()]
    param([AllowNull()] $Assignments)
    # Service-principal rows are excluded: Microsoft first-party apps (e.g.
    # "Microsoft Office 365 Portal") hold hidden internal roles that the
    # roleDefinitions endpoint never lists, so their names never resolve even
    # when the lookup worked. Both callers assess USER principals only, and a
    # genuinely failed lookup degrades the user rows too, so it is still caught.
    $list = @(@($Assignments) | Where-Object {
        [string](Get-TPObjectField -Item $_ -Key 'PrincipalType' -Default '') -notmatch 'servicePrincipal'
    })
    if ($list.Count -eq 0) { return $true }
    $guidPattern = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    $unresolved = @($list | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'RoleDefinitionName') -match $guidPattern })
    return ($unresolved.Count -eq 0)
}

# Three-tier verdict for "is there a Conditional Access policy doing X":
#   enabled                              -> Satisfied  ('Enabled')
#   only report-only (audit mode)        -> Partial    ('Audit mode (report-only)')
#   none, or only disabled policies      -> Gap        ('None')
# Report-only logs what the policy would do but blocks nothing, so it earns
# half credit — it is real progress toward enforcement. Nothing configured
# earns none: half credit for an absent control inflates the score.
function Add-TPCAPolicyTierFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$ControlId,
        [Parameter(Mandatory)] $Control,
        [AllowNull()] $FrameworkIds,
        [AllowNull()] $Policies,
        [Parameter(Mandatory)] [scriptblock]$Match,
        [Parameter(Mandatory)] [string]$What,
        [Parameter(Mandatory)] [string]$EnabledDetail,
        [Parameter(Mandatory)] [string]$MissingDetail,
        [Parameter(Mandatory)] [string]$RequiredValue
    )
    $matched  = @(@($Policies) | Where-Object { $null -ne $_ } | Where-Object $Match)
    $enabled  = @($matched | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'State') -eq 'enabled' })
    $auditing = @($matched | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'State') -eq 'enabledForReportingButNotEnforced' })
    $names    = { param($list) (@($list) | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'DisplayName') } | Select-Object -First 5) -join ', ' }
    if ($enabled.Count -gt 0) {
        Add-TPFinding -ControlId $ControlId -State 'Satisfied' -Category $Control.Category -Title $Control.Title `
            -Severity 'Informational' -FrameworkIds $FrameworkIds `
            -Detail "Enabled: $EnabledDetail Policies: $(& $names $enabled)." `
            -CurrentValue "Enabled ($($enabled.Count) policy(ies))" -RequiredValue $RequiredValue
    } elseif ($auditing.Count -gt 0) {
        Add-TPFinding -ControlId $ControlId -State 'Partial' -Category $Control.Category -Title $Control.Title `
            -Severity $Control.Severity -FrameworkIds $FrameworkIds `
            -Detail "Audit mode: $What is configured only in report-only mode ($(& $names $auditing)). Sign-ins are logged against it but nothing is enforced. Review the report-only results, then switch the policy to On." `
            -CurrentValue "Audit mode (report-only, $($auditing.Count) policy(ies))" -RequiredValue $RequiredValue `
            -Remediation $Control.Remediation
    } else {
        Add-TPFinding -ControlId $ControlId -State 'Gap' -Category $Control.Category -Title $Control.Title `
            -Severity $Control.Severity -FrameworkIds $FrameworkIds `
            -Detail "None: $MissingDetail" `
            -CurrentValue 'None' -RequiredValue $RequiredValue `
            -Remediation $Control.Remediation
    }
}

# Is a CA grant's authentication strength phishing-resistant? $true / $false,
# or $null when the allowed methods are not visible. Built-in strength IDs are
# Microsoft constants (…0002 MFA, …0003 passwordless MFA, …0004 phishing-
# resistant). A custom strength passes only if EVERY allowed combination is
# made solely of FIDO2/passkey, Windows Hello for Business, or certificate MFA.
function Test-TPAuthStrengthPhishResistant {
    [CmdletBinding()]
    param([AllowNull()] $GrantControls)
    $id = [string](Get-TPObjectField -Item $GrantControls -Key 'AuthStrengthId' -Default '')
    if (-not $id) { return $null }
    switch ($id) {
        '00000000-0000-0000-0000-000000000004' { return $true }
        '00000000-0000-0000-0000-000000000002' { return $false }
        '00000000-0000-0000-0000-000000000003' { return $false }
    }
    $combos = @(Get-TPObjectField -Item $GrantControls -Key 'AuthStrengthCombinations' -Default @() | Where-Object { $_ })
    if ($combos.Count -eq 0) { return $null }
    $strong = @('fido2', 'windowsHelloForBusiness', 'x509CertificateMultiFactor')
    foreach ($c in $combos) {
        foreach ($factor in ([string]$c -split '\s*,\s*' | Where-Object { $_ })) {
            if ($strong -notcontains $factor) { return $false }
        }
    }
    return $true
}

# PIM policies scoped to PRIVILEGED directory roles, with role names attached.
# Needs RoleDefinitionId on each policy (collector's policy-assignment map) and
# the IsPriv role catalog from AAD-DirectoryRoles. When either is missing it
# returns every policy with Scoped = $false, so callers can say what they scored.
function Get-TPPIMScopedPolicies {
    [CmdletBinding()]
    param([AllowNull()] $Policies)
    $all = @($Policies)
    $roles = Get-TPRawData -Key 'AAD-DirectoryRoles'
    $defs = @{}
    foreach ($d in @(Get-TPNestedProperty -Object $roles -Path 'Data.RoleDefinitions' -Default @())) {
        $id = [string](Get-TPObjectField -Item $d -Key 'Id' -Default '')
        if ($id) { $defs[$id] = $d }
    }
    $mapped = @($all | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'RoleDefinitionId' -Default '') })
    if ($mapped.Count -eq 0 -or $defs.Count -eq 0) {
        return [pscustomobject]@{ Scoped = $false; Policies = $all }
    }
    $priv = foreach ($p in $mapped) {
        $d = $defs[[string]$p.RoleDefinitionId]
        if ($d -and (Get-TPObjectField -Item $d -Key 'IsPriv' -Default $false) -eq $true) {
            @{
                PolicyId              = Get-TPObjectField -Item $p -Key 'PolicyId'
                RoleDefinitionId      = [string]$p.RoleDefinitionId
                RoleName              = [string](Get-TPObjectField -Item $d -Key 'DisplayName' -Default '')
                RequiresMFA           = Get-TPObjectField -Item $p -Key 'RequiresMFA'
                MfaViaEnablement      = Get-TPObjectField -Item $p -Key 'MfaViaEnablement' -Default $null
                AuthContextEnabled    = Get-TPObjectField -Item $p -Key 'AuthContextEnabled' -Default $null
                AuthContextClaimValue = [string](Get-TPObjectField -Item $p -Key 'AuthContextClaimValue' -Default '')
                RequiresJustification = Get-TPObjectField -Item $p -Key 'RequiresJustification'
                RequiresApproval      = Get-TPObjectField -Item $p -Key 'RequiresApproval'
                MaxDurationHours      = Get-TPObjectField -Item $p -Key 'MaxDurationHours'
                MaxDuration           = [string](Get-TPObjectField -Item $p -Key 'MaxDuration' -Default '')
            }
        }
    }
    return [pscustomobject]@{ Scoped = $true; Policies = @($priv) }
}

# The one finding for a PIM control on a tenant Graph says holds no PIM
# license (Get-TPPIMNotLicensedDetail): not scored, a licensing upgrade
# opportunity. AAD-3.2, AAD-8.1 and AAD-8.2 read that evidence from the PIM
# probe (AAD-PIMSchedules, section Probe); AAD-3.3 to AAD-3.6 from their own
# role policy read (AAD-IdentityGovernance, section PIMRolePolicies). Emits the
# finding and returns $true when the record says so; otherwise emits nothing
# and returns $false.
function Add-TPPIMNotLicensedFinding {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $ControlId,
        [Parameter(Mandatory)] [object] $Control,
        [AllowNull()] [object] $FrameworkIds,
        [AllowNull()] [object] $Raw,
        [Parameter(Mandatory)] [string] $Feature,
        [ValidateNotNullOrEmpty()] [string] $Section = 'Probe'
    )
    $detail = Get-TPPIMNotLicensedDetail -Raw $Raw -Feature $Feature -Section $Section
    if (-not $detail) { return $false }
    Add-TPFinding -ControlId $ControlId -State 'NotApplicable' -Category $Control.Category -Title $Control.Title -FrameworkIds $FrameworkIds `
        -Detail $detail -CurrentValue 'Not available due to licensing (Entra ID P2 or Entra ID Governance not held)' -RequiredValue 'Microsoft Entra ID P2 or Microsoft Entra ID Governance'
    return $true
}

# AAD-3.3 to AAD-3.6 judge the PIM role management policies the identity
# governance collector read. When there is none to judge, one finding says
# why: not licensed when Graph answered the read with its license code
# (Add-TPPIMNotLicensedFinding), otherwise the reason the collector recorded
# for the section. Emits the finding and returns $true, or returns $false when
# there are policies to judge.
function Add-TPPIMPolicyUnreadFinding {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $ControlId,
        [Parameter(Mandatory)] [object] $Control,
        [AllowNull()] [object] $FrameworkIds,
        [AllowNull()] [object] $Raw,
        [Parameter(Mandatory)] [string] $Feature
    )
    if (Add-TPPIMNotLicensedFinding -ControlId $ControlId -Control $Control -FrameworkIds $FrameworkIds -Raw $Raw -Feature $Feature -Section 'PIMRolePolicies') { return $true }
    $ok = (Get-TPObjectField -Item $Raw -Key 'Success' -Default $null) -eq $true
    $policies = @(Get-TPNestedProperty -Object $Raw -Path 'Data.PIMRolePolicies' -Default @() | Where-Object { $null -ne $_ })
    if ($ok -and $policies.Count -gt 0) { return $false }
    $detail = if (-not $ok) { 'PIM role management policies were not collected (the AAD-IdentityGovernance collection is missing or failed); not assessed.' }
              elseif (Test-TPSectionCollected $Raw 'PIMRolePolicies') { 'Microsoft Graph returned no PIM role management policy for directory roles; not assessed.' }
              else { Get-TPSectionNotCollectedDetail -Raw $Raw -Section 'PIMRolePolicies' -CollectorSource 'AAD-PIMPolicies' }
    Add-TPFinding -ControlId $ControlId -State 'NotApplicable' -Category $Control.Category -Title $Control.Title -FrameworkIds $FrameworkIds -Detail $detail
    return $true
}

# The Conditional Access policy facts (grant alternatives, all users / all apps,
# client app types, sign-in frequency) live in Lib/Get-TPCAPolicyFacts.ps1.

function Get-SafeProp {
    param($obj, [string]$prop, $default = $null)
    if ($null -eq $obj) { return $default }
    try {
        $val = $obj.$prop
        if ($null -eq $val) { return $default }
        return $val
    } catch { return $default }
}

#
# Test-TPControl-AAD.ps1  (v4.5.5)
# Evaluates Entra ID (AAD) security controls.
# SCORING ONLY — no API calls, no data collection.
# Reads from module state via Get-TPRawData; writes findings via Add-TPFinding.
#
# NIST SP 800-53: IA-2, IA-5, AC-6, AC-2, AC-7
# MITRE ATT&CK:   T1078, T1110, T1621, T1528
#

# ── AAD-1.1 Legacy Authentication Block ──────────────────────────────────────
# The one definition of "this Conditional Access policy blocks legacy
# authentication", used by AAD-1.1, Get-TPLegacyAuthBlockState (EXO-1.6) and the
# AAD-2.1 coverage track. The policy must reach legacy clients (client app types
# 'other', or 'all') and its grant must be one a legacy client cannot satisfy.
# Microsoft Learn, Conditional Access: Conditions (Client apps): "Sign-ins from
# legacy authentication clients don't support multifactor authentication (MFA)
# and don't pass device state information, so they're blocked by Conditional
# Access grant controls, like requiring MFA or compliant devices"; for Exchange
# ActiveSync, required MFA, terms of use or custom controls block the user.
# So Block access, MFA, a device requirement, terms of use and a custom control
# all block, and an authentication strength does when its
# requirementsSatisfied is 'mfa' (not read: not counted). Approved client app,
# app protection and password change are left out: they are not documented
# here as blocking. With operator OR every alternative must be one of these;
# with AND one suffices (Test-TPCAGrantRequires). Enabled state, users,
# applications and narrowing are judged by the callers' coverage helpers. The
# CA view's Microsoft template match and the Maester checklist (MT.1009) keep
# their own external definitions (Block access).
function Test-TPCABlocksLegacyAuth {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Policy)
    $types = @(Get-TPCAPolicyList -Policy $Policy -Path 'Conditions.ClientAppTypes')
    if ($types -notcontains 'other' -and $types -notcontains 'all') { return $false }
    $unsatisfiable = @('block', 'mfa', 'compliantDevice', 'domainJoinedDevice', 'termsOfUse', 'customControl')
    if ([string](Get-TPNestedProperty -Object $Policy -Path 'GrantControls.AuthStrengthRequirementsSatisfied' -Default '') -eq 'mfa') {
        $unsatisfiable += 'authStrength'
    }
    return (Test-TPCAGrantRequires -Policy $Policy -Any $unsatisfiable)
}

function Get-TPLegacyAuthBlockState {
    <#
    .SYNOPSIS
        Whether password ("Basic") sign-in through legacy protocols is blocked
        tenant-wide, read from Security Defaults and Conditional Access exactly as
        AAD-1.1 judges it. Returns an [ordered] Kind and Detail:
          Blocked         Security Defaults is on, or an enabled CA policy blocks
                          the 'other' client-app type (IMAP, POP, SMTP AUTH and the
                          rest) for all users (Test-TPCABlocksLegacyAuth)
          PartlyBlocked   a block exists only for some users or only in report-only
          NotBlocked      the CA read succeeded and nothing blocks legacy clients
          Unknown         CA data absent, or the Security Defaults state unresolved
        Used by EXO-1.6, which must not infer "passwords are allowed" from SMTP AUTH
        being enabled: SMTP AUTH also carries OAuth.
    #>
    [CmdletBinding()] param()
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        return [ordered]@{ Kind = 'Blocked'; Detail = 'Security Defaults is on and blocks legacy authentication tenant-wide' }
    }
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not (Get-TPObjectField -Item $ca -Key 'Success' -Default $false)) {
        return [ordered]@{ Kind = 'Unknown'; Detail = 'Conditional Access data was not collected' }
    }
    if (Test-TPSecurityDefaultsUnresolved) {
        return [ordered]@{ Kind = 'Unknown'; Detail = 'the Security Defaults state was not read and no Conditional Access policy is On' }
    }
    $legacy = @($ca.Data['Policies'] | Where-Object { Test-TPCABlocksLegacyAuth -Policy $_ })
    $cov = Get-TPCAEffectiveCoverage -Policies @($legacy | Where-Object { $_.State -eq 'enabled' })
    if ($cov.Kind -eq 'Full') {
        return [ordered]@{ Kind = 'Blocked'; Detail = "Conditional Access blocks legacy authentication (Other clients) for all users on all applications: $($cov.FullNames -join ', ')" }
    }
    if ($cov.Kind -eq 'Exceptions') {
        return [ordered]@{ Kind = 'PartlyBlocked'; Detail = "Conditional Access blocks legacy authentication but every qualifying policy excludes $($cov.Exceptions -join ', ')" }
    }
    if ($cov.Kind -eq 'Unproven') {
        return [ordered]@{ Kind = 'PartlyBlocked'; Detail = 'Conditional Access blocks legacy authentication but each qualifying policy excludes different users or groups, so combined coverage is unproven' }
    }
    if ($legacy.Count -gt 0) {
        return [ordered]@{ Kind = 'PartlyBlocked'; Detail = 'a legacy-authentication block exists only for some users or applications, or only in report-only mode' }
    }
    return [ordered]@{ Kind = 'NotBlocked'; Detail = 'no Conditional Access policy blocks legacy authentication and Security Defaults is off' }
}

function Test-TPControlAADLegacyAuth {
    [CmdletBinding()] param()

    $controlId = 'AAD-1.1'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    # Security Defaults blocks legacy authentication tenant-wide and cannot be
    # scoped, which is exactly what this control requires. It runs before the
    # CA gate: no CA policy can be turned on beside it, so CA data cannot
    # change this verdict.
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $controlId -Category $control.Category -Title $control.Title -FrameworkIds $citations `
            -State 'Satisfied' -Severity 'Informational' `
            -Detail 'Legacy authentication is blocked by Security Defaults: Microsoft documents that it blocks every authentication request made by an older protocol tenant-wide, including clients that do not use modern authentication, IMAP, SMTP and POP3, and Exchange ActiveSync basic authentication, and that it cannot be scoped or customized.' `
            -CurrentValue 'Legacy authentication blocked for all users by Security Defaults' `
            -RequiredValue 'Legacy authentication blocked for all users (Conditional Access policy blocking Other clients, or Security Defaults)'
        return
    }

    $caData = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $caData -or -not $caData.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -Detail 'Conditional Access data not collected'
        return
    }
    # Security Defaults not read and no CA policy On: it may be on (Satisfied)
    # or off (the CA verdict below). An unread state is never "disabled".
    if (Test-TPSecurityDefaultsUnresolved) {
        Add-TPSecurityDefaultsUnreadFinding -ControlId $controlId -Category $control.Category -Title $control.Title -FrameworkIds $citations `
            -Question 'whether legacy authentication is blocked' `
            -IfOn 'it blocks every authentication request made by an older protocol tenant-wide' `
            -IfOff 'no Conditional Access policy blocks it'
        return
    }

    # 'other' is the client-app type that carries IMAP, POP, SMTP AUTH and the
    # other legacy protocols. A policy blocking only exchangeActiveSync leaves
    # them open, and one scoped to a pilot group leaves everyone else open —
    # both were reported "Legacy auth blocked". Test-TPCABlocksLegacyAuth also
    # counts a grant legacy clients cannot satisfy (MFA, an MFA strength, a
    # device requirement), which Microsoft documents blocks them.
    $legacy = @($caData.Data['Policies'] | Where-Object { Test-TPCABlocksLegacyAuth -Policy $_ })
    # Combined coverage (Get-TPCAEffectiveCoverage): a policy must cover all users on all
    # applications with no extra condition to count; user exclusions are judged across
    # every qualifying policy, so one policy excluding a break-glass account is not a gap
    # when another covers them, and is reported as an exception when none does.
    $cov     = Get-TPCAEffectiveCoverage -Policies @($legacy | Where-Object { $_.State -eq 'enabled' })
    $scoped  = @($cov.Narrowed)
    $staged  = Get-TPCAEffectiveCoverage -Policies @($legacy | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' })
    $reasons = { param($l) (@($l) | ForEach-Object { "$($_.Name): $($_.Why)" }) -join '; ' }

    if ($cov.Kind -ne 'None') {
        $cv = Get-TPCACoverageVerdict -Coverage $cov -What 'Legacy authentication (Other clients) is blocked'
        # Name a block that rests on a grant rather than on Block access: it is
        # effective, but it is not the form CIS 5.2.2.3 audits.
        $byGrant = @(@($legacy | Where-Object { $_.State -eq 'enabled' -and -not (Test-TPCAGrantRequires -Policy $_ -Any @('block')) }) | ForEach-Object { $_.DisplayName })
        $verified = @($cv.Verified)
        if ($byGrant.Count -gt 0 -and @($verified).Count -gt 0) {
            $verified += "$($byGrant -join ', ') does not use Block access: it requires a grant control legacy clients cannot satisfy (MFA, an MFA authentication strength or a device requirement), which Microsoft documents blocks their sign-ins. CIS 5.2.2.3 audits a policy with Block access; a dedicated Block access policy states the intent and survives a later change to the grant."
        }
        Add-TPExpectedStateFinding -ControlId $controlId -Control $control -FrameworkIds $citations `
            -Verified $verified -Shortfalls $cv.Shortfalls -NotEstablished $cv.NotEstablished -AffectedObjects $cv.AffectedObjects `
            -CurrentValue "Legacy block: $($cov.Kind) coverage by $($cov.Names -join ', ')" `
            -RequiredValue 'CA policy blocking Other clients for all users on all applications, or Security Defaults'
    } elseif (@($staged.Names).Count -gt 0) {
        # Report-only for everyone is the last step before enforcement: half credit.
        Add-TPFinding -ControlId $controlId -State 'Partial' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail "A policy that would block legacy authentication for all users is only in report-only mode ($(@($staged.Names) -join ', ')); nothing is blocked.$(if ($scoped.Count) { " Enabled but limited, so not counted: $(& $reasons $scoped)." })" `
            -CurrentValue 'Legacy auth block not enforced for all users' -RequiredValue 'CA policy blocking Other clients for all users' `
            -Remediation $control.Remediation
    } elseif ($scoped.Count -gt 0 -or @($staged.Narrowed).Count -gt 0) {
        # A block that leaves someone out is a Gap, not half a block: a password sprayed over
        # IMAP needs one account the policy does not reach (AAD-1.5 and AAD-2.3 judge a
        # narrower policy the same way).
        $why = @(
            if ($scoped.Count) { "blocked only for a subset of users, groups or applications, or under a narrowing condition ($(& $reasons $scoped))" }
            if (@($staged.Narrowed).Count) { "covered only in part by policies in report-only mode, which block nothing ($(& $reasons $staged.Narrowed))" }
        ) -join ', and '
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail "Legacy authentication is $why; everyone else can still use legacy protocols." `
            -CurrentValue 'Legacy auth block not enforced for all users' -RequiredValue 'CA policy blocking Other clients for all users' `
            -Remediation $control.Remediation
    } else {
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail 'No Conditional Access policy found that blocks legacy authentication (Other clients).' `
            -CurrentValue 'No blocking CA policy' -RequiredValue 'CA policy blocking Other clients for all users' `
            -Remediation $control.Remediation
    }
}

# ── AAD-1.3 Phishing-Resistant MFA for Admins ────────────────────────────────
# The 15 administrator roles CIS Microsoft 365 Foundations Benchmark v7.0.0
# recommendation 5.2.2.5 requires the policy to name (built-in role template ids,
# which equal the role definition ids in every tenant). The list is the one
# Maester's CIS v7.0.0 check for 5.2.2.5 uses (Get-MtCisAdministratorRole,
# shared with its 5.2.2.1 and 5.2.2.4 checks). It is AAD-1.3's own set: the
# collector's 17-role privileged list that other controls use lacks Global
# Reader and Password Administrator and is deliberately left unchanged.
$script:TPCis5225AdminRoles = [ordered]@{
    '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' = 'Application Administrator'
    'c4e39bd9-1100-46d3-8c65-fb160da0071f' = 'Authentication Administrator'
    'b0f54661-2d74-4c50-afa3-1ec803f12efe' = 'Billing Administrator'
    '158c047a-c907-4556-b7ef-446551a6b5f7' = 'Cloud Application Administrator'
    'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9' = 'Conditional Access Administrator'
    '29232cdf-9323-42fd-ade2-1d097af3e4de' = 'Exchange Administrator'
    '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
    'f2ef992c-3afb-46b9-b7cf-a126ee74c451' = 'Global Reader'
    '729827e3-9c14-49f7-bb1b-9608f156bbb8' = 'Helpdesk Administrator'
    '966707d0-3269-4727-9be2-8c3a10f19b9d' = 'Password Administrator'
    '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' = 'Privileged Authentication Administrator'
    'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
    'f28a1f50-f6e7-4571-818b-6a12f2af6b6c' = 'SharePoint Administrator'
    'fe930be7-5e62-47db-91af-98c3a49a38b1' = 'User Administrator'
}

# Why a role-scoped policy falls short of CIS 5.2.2.5's role list: the roles it
# does not include, or includes and then excludes. '' when every one is covered.
function Get-TPCis5225RoleShortfall {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Policy)
    $inc = @(Get-TPNestedProperty -Object $Policy -Path 'Conditions.Users.IncludeRoles' -Default @() | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $exc = @(Get-TPNestedProperty -Object $Policy -Path 'Conditions.Users.ExcludeRoles' -Default @() | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $missing = @($script:TPCis5225AdminRoles.Keys | Where-Object { $_ -notin $inc -or $_ -in $exc } | ForEach-Object { $script:TPCis5225AdminRoles[$_] })
    if ($missing.Count -eq 0) { return '' }
    return "does not cover $($missing.Count) of the $($script:TPCis5225AdminRoles.Count) administrator roles CIS 5.2.2.5 lists ($($missing -join ', '))"
}

# The roles Microsoft "recommends requiring phishing-resistant multifactor authentication
# for at least" (Microsoft Learn, "Require phishing-resistant multifactor authentication
# for administrators"): the CIS list above without Global Reader.
function Get-TPAdminRoleMinimum {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()
    $o = [ordered]@{}
    foreach ($id in @($script:TPCis5225AdminRoles.Keys)) { if ($script:TPCis5225AdminRoles[$id] -ne 'Global Reader') { $o[$id] = $script:TPCis5225AdminRoles[$id] } }
    return $o
}

function Get-TPCAAdminCoverage {
    <#
    .SYNOPSIS
        Whether a set of enabled policies, which already require the control asked about,
        reaches every administrator: nothing narrows them but the users they name, and
        between them they cover every role in Get-TPAdminRoleMinimum (an all-users policy
        covers them all).
    .DESCRIPTION
        Returns Covers, Whole (the policies nothing narrows), Names, Missing (roles none of
        them covers) and Limited ("'name' why" for each narrowed policy). Excluded users
        and groups are not judged here; AAD-1.3 judges them for the policies it counts.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies)
    $whole = @(); $limited = @()
    foreach ($p in @($Policies | Where-Object { $null -ne $_ })) {
        $why = @(Get-TPCANarrowing -Policy $p -RequiredClientAppTypes (Get-TPCAInteractiveClientAppTypes) -Ignore @('applies to only some users, groups or roles'))
        if ($why.Count) { $limited += "'$([string](Get-TPObjectField -Item $p -Key 'DisplayName' -Default '?'))' $($why -join '; ')" } else { $whole += $p }
    }
    $missing = @((Get-TPCARoleCoverage -Policies $whole -Roles (Get-TPAdminRoleMinimum)).Uncovered)
    return [ordered]@{
        Covers  = ($whole.Count -gt 0 -and $missing.Count -eq 0); Whole = $whole; Missing = $missing; Limited = $limited
        Names   = @($whole | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '?') })
    }
}

function Test-TPControlAADPhishResistantMFA {
    [CmdletBinding()] param()

    $controlId = 'AAD-1.3'
    $control   = Get-TPControlById -ControlId $controlId
    if (-not $control) { return }
    $citations = Get-TPFrameworkCitations -ControlId $controlId

    # Security Defaults requires MFA of 16 administrator roles at every
    # sign-in; it has them register Authenticator notifications (or use OATH
    # TOTP codes) and requires no phishing-resistant method. Standard admin
    # MFA scores Partial (Medium) on the CA path below, so it scores the same
    # here — never the Critical "no MFA for admins" Gap.
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $controlId -Category $control.Category -Title $control.Title -FrameworkIds $citations `
            -State 'Partial' -Severity 'Medium' `
            -Detail 'The 16 administrator roles Security Defaults names (among them Global Administrator, Privileged Role Administrator, Security Administrator, Exchange Administrator and SharePoint Administrator) must complete MFA at every sign-in. Security Defaults requires them to register for Microsoft Authenticator notifications (or use OATH TOTP codes) and does not require a phishing-resistant method: Microsoft''s phishing-resistant MFA strength allows only Windows Hello for Business or platform credential, FIDO2 security keys and certificate-based MFA. Requiring it for administrators is done with a Conditional Access authentication-strength policy.' `
            -CurrentValue 'Security Defaults: MFA at every sign-in for 16 administrator roles; no phishing-resistant method required' `
            -RequiredValue 'CA policy with Authentication Strength targeting admin roles' `
            -Remediation $control.Remediation -NeedsConditionalAccess
        return
    }

    $caData = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $caData -or -not $caData.Success) {
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -Detail 'Conditional Access data not collected'
        return
    }
    # Security Defaults not read and no CA policy On: it may be on (Partial,
    # admin MFA at every sign-in) or off (the Critical Gap below).
    if (Test-TPSecurityDefaultsUnresolved) {
        Add-TPSecurityDefaultsUnreadFinding -ControlId $controlId -Category $control.Category -Title $control.Title -FrameworkIds $citations `
            -Question 'whether administrators are required to complete MFA' `
            -IfOn 'the 16 administrator roles it names must complete MFA at every sign-in, with no requirement that the method be phishing-resistant' `
            -IfOff 'no Conditional Access policy requires MFA of administrators'
        return
    }

    # Any authentication strength used to count as phishing-resistant — but the
    # built-in "Multifactor authentication" strength and custom strengths can
    # allow SMS, voice or push. Classify each admin-role strength: $true /
    # $false / $null (methods not visible). Only $true is a pass.
    # A policy for ALL users covers admins too (admins are users); only
    # role-targeted policies used to count, so a tenant enforcing
    # phishing-resistant MFA for everyone read "no MFA for admins".
    $coversAdmins = { param($p) @($p.Conditions.Users.IncludeRoles).Count -gt 0 -or (Test-TPCAAllUsers $p) }
    # Whether the grant's strength is phishing-resistant is its own question
    # (Test-TPAuthStrengthPhishResistant), so this list reads the strength the
    # grant requires, not the MFA rule.
    $roleStrengthPolicies = @($caData.Data['Policies'] | Where-Object {
        $_.State -eq 'enabled' -and (& $coversAdmins $_) -and
        (-not [string]::IsNullOrEmpty($_.GrantControls.AuthStrengthId)) -and
        (Test-TPCAGrantRequires -Policy $_ -Any @('authStrength'))
    })
    $phishResistantPolicies = @($roleStrengthPolicies | Where-Object { (Test-TPAuthStrengthPhishResistant -GrantControls $_.GrantControls) -eq $true })
    # A strength that is not phishing-resistant earns the Partial below only when
    # it requires MFA by the one rule (Get-TPCAGrantMfaRequirement): a strength
    # that does not grant the MFA claim (a password or SMS sign-in alone) is not MFA.
    $weakStrengthPolicies   = @($roleStrengthPolicies | Where-Object { (Test-TPAuthStrengthPhishResistant -GrantControls $_.GrantControls) -eq $false -and (Get-TPCAGrantMfaRequirement -Policy $_) -eq 'Required' })
    $unknownStrengthPolicies = @($roleStrengthPolicies | Where-Object { $null -eq (Test-TPAuthStrengthPhishResistant -GrantControls $_.GrantControls) })

    # Also check for policies targeting roles with MFA (lower bar — Partial).
    # "Requires MFA" is the one rule; a policy whose strength requirement was not
    # returned is named in the Gap, never credited.
    $adminPolicies = @($caData.Data['Policies'] | Where-Object { $_.State -eq 'enabled' -and (& $coversAdmins $_) } |
        ForEach-Object { [pscustomobject]@{ Policy = $_; Rule = (Get-TPCAGrantMfaRequirement -Policy $_) } })
    $mfaForRolePolicies = @($adminPolicies | Where-Object { $_.Rule -eq 'Required' } | ForEach-Object { $_.Policy })
    $mfaRoleNotRead     = @($adminPolicies | Where-Object { $_.Rule -eq 'NotRead' } | ForEach-Object { $_.Policy })
    # MFA that is not phishing-resistant is this control's part-way state, and only when it
    # reaches every administrator. One policy for one role, or for one application, used to
    # earn the same half credit.
    $anyMfa  = Get-TPCAAdminCoverage -Policies $mfaForRolePolicies
    $unknown = Get-TPCAAdminCoverage -Policies $unknownStrengthPolicies

    if ($phishResistantPolicies.Count -gt 0) {
        # Coverage of the administrator population, not just "a policy exists": an
        # all-users policy covers admins; a role-scoped one must include every privileged
        # role this tenant's own role catalog lists (never Microsoft's fixed list, which
        # the tool cannot verify here); exclusions are judged across every qualifying policy.
        $privIds = $null
        $roleRaw = Get-TPRawData -Key 'AAD-DirectoryRoles'
        if ($roleRaw -and (Get-TPObjectField -Item $roleRaw -Key 'Success' -Default $null) -eq $true) {
            $defs = @(Get-TPNestedProperty -Object $roleRaw -Path 'Data.RoleDefinitions' -Default @())
            if ($defs.Count -gt 0) {
                $privIds = @{}
                foreach ($d in $defs) { if ((Get-TPObjectField -Item $d -Key 'IsPriv' -Default $false) -eq $true) { $privIds[[string](Get-TPObjectField -Item $d -Key 'Id' -Default '')] = $true } }
            }
        }
        $cands = @(); $narrowed = @(); $roleUnverified = @(); $cisNamed = @()
        foreach ($p in $phishResistantPolicies) {
            $nm = [string]$p.DisplayName
            # Role scope is judged below; a policy that reaches only the browser (or
            # only the desktop clients) leaves the other sign-ins unprotected.
            # CIS 5.2.2.5 accepts no narrowing condition: every client app type
            # (legacy ones included), no platform, location, device-filter, risk or
            # authentication-flow condition, all resources with none excluded.
            # The authentication-flow condition is one of the shared narrowing reasons
            # (Get-TPCANarrowing); this check no longer keeps its own copy.
            $nar = @(Get-TPCANarrowing -Policy $p -RequiredClientAppTypes @('browser', 'mobileAppsAndDesktopClients', 'exchangeActiveSync', 'other') -Ignore @('applies to only some users, groups or roles'))
            # A block beside the strength makes the policy a block, not a
            # phishing-resistant MFA requirement (CIS 5.2.2.5 audits the strength).
            if (@((Get-TPCAGrantAlternatives -Policy $p).Controls) -contains 'block') { $nar += 'also blocks access, so it is a block rather than a phishing-resistant MFA requirement' }
            if (-not (Test-TPCAAllUsers $p)) {
                $rc = Get-TPCAAdminRoleCoverage -Policy $p -PrivRoleIds $privIds
                if ($null -eq $rc) { $roleUnverified += $nm }
                elseif ($rc.CoveredCount -lt $rc.TotalPriv) { $nar += "covers $($rc.CoveredCount) of $($rc.TotalPriv) privileged roles" }
                $cisShort = Get-TPCis5225RoleShortfall -Policy $p
                if ($cisShort) { $nar += $cisShort } else { $cisNamed += $nm }
            }
            if ($nar.Count -gt 0) { $narrowed += [pscustomobject]@{ Name = $nm; Why = ($nar -join '; ') } }
            else { $cands += [pscustomobject]@{ Name = $nm; Exclusions = @(Get-TPCAPrincipalExclusions -Policy $p) } }
        }
        $cov = Get-TPExclusionCoverage -Candidates $cands
        $cov['Narrowed'] = @($narrowed)
        $cv = Get-TPCACoverageVerdict -Coverage $cov -What 'Phishing-resistant MFA (Authentication Strength) is required' -Who 'every administrator role'
        if ($cov.Kind -ne 'None' -and $roleUnverified.Count -gt 0 -and @($cov.FullNames | Where-Object { $_ -notin $roleUnverified }).Count -eq 0) {
            $cv.NotEstablished = @($cv.NotEstablished) + "whether $($roleUnverified -join ', ') covers every privileged role, because this tenant's role catalog was not read."
        }
        # No policy gives every administrator a phishing-resistant method, but MFA of some
        # kind does reach them all: part-way, as when no such policy exists.
        if ($cov.Kind -eq 'None' -and $anyMfa.Covers) {
            $cv.Verified = @($cv.Verified) + "MFA is required of every administrator role Microsoft names as a minimum by: $($anyMfa.Names -join ', ')."
        }
        # CIS 5.2.2.5's audit looks for a policy that names the administrator roles.
        # An All users policy covers administrators too, but does not pass that audit
        # as written, so it is credited for the coverage and the missing role-scoped
        # policy is a shortfall of its own.
        if ($cov.Kind -ne 'None' -and @($cands | Where-Object { $_.Name -in $cisNamed }).Count -eq 0) {
            $cv.Shortfalls = @($cv.Shortfalls) + "no qualifying policy names the $($script:TPCis5225AdminRoles.Count) administrator roles CIS 5.2.2.5 lists ($(@($script:TPCis5225AdminRoles.Values) -join ', ')); the coverage comes from a policy targeting All users, which protects administrators but does not pass that recommendation's audit."
        }
        Add-TPExpectedStateFinding -ControlId $controlId -Control $control -FrameworkIds $citations `
            -Verified $cv.Verified -Shortfalls $cv.Shortfalls -NotEstablished $cv.NotEstablished -AffectedObjects $cv.AffectedObjects `
            -CurrentValue "Phishing-resistant MFA for admins: $($cov.Kind) coverage" `
            -RequiredValue 'CA policy with a phishing-resistant authentication strength naming every CIS 5.2.2.5 administrator role and every privileged role in the tenant catalog, on all resources with no narrowing condition'
    } elseif ($unknown.Covers) {
        # A strength is required of every administrator, but which methods it allows
        # could not be read, so phishing resistance is unverified in either direction.
        # A narrower policy leaves administrators out whichever way it reads.
        Add-TPFinding -ControlId $controlId -State 'NotApplicable' -Category $control.Category `
            -Title $control.Title -FrameworkIds $citations `
            -Detail "Admin roles require an authentication strength ($(($unknownStrengthPolicies | ForEach-Object { "$($_.DisplayName) [$(Get-TPObjectField -Item $_.GrantControls -Key 'AuthStrengthName' -Default 'custom strength')]" }) -join ', ')), but its allowed methods could not be read, so whether it is phishing-resistant is not assessed. Verify in Entra > Protection > Authentication methods > Authentication strengths."
    } elseif ($anyMfa.Covers -and @($anyMfa.Whole | Where-Object { $_ -in $weakStrengthPolicies }).Count -gt 0) {
        Add-TPFinding -ControlId $controlId -State 'Partial' -Category $control.Category `
            -Title $control.Title -Severity 'Medium' -FrameworkIds $citations `
            -Detail "Admin roles require an authentication strength that is NOT phishing-resistant — it allows methods such as SMS, voice, or app push that AiTM phishing can relay: $(($weakStrengthPolicies | ForEach-Object { "$($_.DisplayName) [$(Get-TPObjectField -Item $_.GrantControls -Key 'AuthStrengthName' -Default 'custom strength')]" }) -join ', ')." `
            -CurrentValue 'Authentication strength for admins allows non-phishing-resistant methods' `
            -RequiredValue 'Phishing-resistant MFA strength (FIDO2/passkey, Windows Hello for Business, certificate-based MFA) for admin roles' `
            -Remediation $control.Remediation
    } elseif ($anyMfa.Covers) {
        Add-TPFinding -ControlId $controlId -State 'Partial' -Category $control.Category `
            -Title $control.Title -Severity 'Medium' -FrameworkIds $citations `
            -Detail 'Admin roles have MFA required via CA, but not using Authentication Strength (phishing-resistant). AiTM attacks can bypass standard MFA.' `
            -CurrentValue 'CA requires standard MFA for admin roles' `
            -RequiredValue 'CA using Authentication Strength (phishing-resistant MFA) for admin roles' `
            -Remediation $control.Remediation
    } else {
        $short = @(
            if (@($anyMfa.Whole).Count) { " $($anyMfa.Names -join ', ') $(if (@($anyMfa.Whole).Count -eq 1) { 'requires' } else { 'require' }) MFA but not of $(@($anyMfa.Missing).Count) of the $((Get-TPAdminRoleMinimum).Count) administrator roles Microsoft names as a minimum: $($anyMfa.Missing -join ', ')." }
            if (@($anyMfa.Limited).Count) { " Limited, so not counted: $($anyMfa.Limited -join '; ')." }
            $unreadLimits = @(@($unknown.Limited) + @(if (@($unknown.Whole).Count) { "$($unknown.Names -join ', ') does not cover $($unknown.Missing -join ', ')" }))
            if ($unreadLimits.Count) { " An authentication strength whose methods could not be read is required only in part: $($unreadLimits -join '; ')." }
        ) -join ''
        Add-TPFinding -ControlId $controlId -State 'Gap' -Category $control.Category `
            -Title $control.Title -Severity $control.Severity -FrameworkIds $citations `
            -Detail "$(if ($short) { 'No Conditional Access policy requires MFA of every administrator.' } else { 'No CA policy found that requires MFA for privileged directory roles.' })$short$(if ($mfaRoleNotRead.Count) { " Not assessed: $(Get-TPCAMfaNotReadText -Policies $mfaRoleNotRead) If $(if ($mfaRoleNotRead.Count -eq 1) { 'it does' } else { 'any does' }), administrators have MFA that is not phishing-resistant, which is Partial." })" `
            -CurrentValue 'No phishing-resistant MFA for admins' `
            -RequiredValue 'CA policy with Authentication Strength targeting admin roles' `
            -Remediation $control.Remediation
    }
}

# ── AAD-1.4 Sign-in Risk CA Policy ───────────────────────────────────────────
function Test-TPControlAADSignInRisk {
    [CmdletBinding()] param()
    $cid = 'AAD-1.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $req14 = 'One enabled CA policy for all users, all applications and every client app type: signInRiskLevels = high and medium + require MFA (or an authentication strength) with sign-in frequency every time, or block'
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail 'No Conditional Access sign-in risk policy can be in force while Security Defaults is enabled, and Security Defaults has no configurable sign-in risk policy of its own: it prompts registered users for MFA when Microsoft decides it is necessary. Conditional Access risk policies need Microsoft Entra ID P2. The legacy Identity Protection sign-in risk policy (retiring October 1, 2026) is not read by this tool.' `
            -CurrentValue 'Security Defaults enabled; no Conditional Access sign-in risk policy in force' -RequiredValue $req14 `
            -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca  = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'CA data not collected'; return
    }
    $riskPolicies = @($ca.Data['Policies'] | Where-Object {
        # Block is the strongest response to a risky sign-in, not a miss.
        # This asks whether the grant RESPONDS to the risk (MFA, a strength or
        # block), not the MFA rule's question, so it still credits any
        # authentication strength (Get-TPCAGrantMfaRequirement has no "or block"
        # form yet; docs/agent/identity-conditional-access.md lists it).
        $_.State -eq 'enabled' -and @($_.Conditions.SignInRiskLevels).Count -gt 0 -and
        (Test-TPCAGrantRequires -Policy $_ -Any @('mfa','authStrength','block'))
    })
    # Risk levels are discrete: a policy applies only to the levels it
    # selects. Microsoft's template selects High and Medium. Each level is
    # judged on WHO the policies selecting it protect (Get-TPRiskLevelCoverage):
    # all users on all applications, every interactive client app type, no
    # platform, location or device-filter narrowing, with exclusions combined
    # across the policies that select the level. Merging the levels of every
    # enabled policy, whatever its scope, credited a pilot-group policy and a
    # policy excluding a group with tenant-wide protection.
    $levels = @($riskPolicies | ForEach-Object { @($_.Conditions.SignInRiskLevels) } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
    $names = (@($riskPolicies | ForEach-Object { [string]$_.DisplayName }) -join ', ')
    $perLevel = Get-TPRiskLevelCoverage -Policies $riskPolicies -Condition 'SignInRiskLevels' -RequiredLevels @('high', 'medium')
    $fullLevels = @($perLevel.Keys | Where-Object { $perLevel[$_].Kind -eq 'Full' })
    $ro14 = Get-TPRiskReportOnlyPolicies -Policies $ca.Data['Policies'] -Condition 'SignInRiskLevels' -RequiredLevels @('high','medium') -GrantAny @('mfa','authStrength','block')
    if ($fullLevels.Count -lt 2 -and (Get-TPPolicyListIncomplete -CA $ca)) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed: the Conditional Access policy list could not be read in full (the beta list failed and the v1.0 list withholds some policies), so whether a complete sign-in risk policy exists was not established.$(if ($names) { " Enabled sign-in risk policies read: $names." })"
        return
    }
    if ($riskPolicies.Count -gt 0 -and @($perLevel.Keys | Where-Object { @($perLevel[$_].Selecting).Count -gt 0 }).Count -gt 0) {
        $cv = Get-TPRiskCoverageVerdict -PerLevel $perLevel -Noun 'sign-in risk' -Consequence 'is let through without a challenge'
        # CIS 5.2.2.7 audits ONE policy (both levels, MFA with sign-in frequency every
        # time, or a block) on top of the per-level coverage above.
        $cis = Get-TPCisRiskPolicyVerdict -Policies $ca.Data['Policies'] -Kind 'SignIn'
        $cv = Merge-TPExpectedStateParts -A $cv -B $cis
        Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit `
            -Verified $cv.Verified -Shortfalls $cv.Shortfalls -NotEstablished $cv.NotEstablished -AffectedObjects $cv.AffectedObjects `
            -CurrentValue "signInRiskLevels = $($levels -join ', '); all-user coverage: $(($perLevel.Keys | ForEach-Object { "$_ $($perLevel[$_].Kind)" }) -join ', '); one policy meeting CIS 5.2.2.7: $(if (@($cis.Shortfalls).Count) { 'no' } elseif (@($cis.NotEstablished).Count -and -not @($cis.Verified).Count) { 'not read' } else { 'yes' })" `
            -RequiredValue $req14
    } elseif ($riskPolicies.Count -eq 0 -and @($ro14.Qualifying).Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "A sign-in risk policy meets every requirement (high and medium sign-in risk, all users and applications, a responding control) but is in report-only mode, which collects evaluation data and enforces nothing: $(@($ro14.Qualifying) -join ', '). Until it is turned on, a risky sign-in is let through without a challenge; Partial is still a failed baseline requirement.$(Get-TPRiskReportOnlyNote -ReportOnly $ro14)" `
            -CurrentValue "Report-only: $(@($ro14.Qualifying) -join ', ')" -RequiredValue $req14 -Remediation $ctrl.Remediation
    } elseif ($riskPolicies.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "The enabled sign-in risk policies ($names) apply to $($levels -join ', ') risk only, so a medium- or high-risk sign-in (password spray, anonymous IP, token replay) is let through without a challenge." `
            -CurrentValue "signInRiskLevels = $($levels -join ', ')" -RequiredValue $req14 -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail ('No enabled Conditional Access policy uses the sign-in risk condition, so a sign-in Identity Protection rates risky (password spray, anonymous IP, token replay) is let through without a challenge. (Sign-in risk policies need Entra ID P2; on a tenant without it this control is not scored.)' + (Get-TPRiskReportOnlyNote -ReportOnly $ro14)) -CurrentValue 'No sign-in risk policy' -RequiredValue $req14 -Remediation $ctrl.Remediation
    }
}

# Risk-based Conditional Access policies in report-only (audit) mode. Report-only collects evaluation
# telemetry and enforces nothing, so it is never a pass. One that would satisfy the requirement if it were
# enforced (every required risk level, a responding grant, and a scope of all users and all applications with no
# platform, location, device-filter or application-exclusion narrowing) is part-way (Partial); anything else
# is a Gap. Both remain failed baseline requirements.
# True only when the collector says the Conditional Access list could not be proven complete. A key that is
# absent (results collected before the beta merge existed) counts as complete, so older results replay unchanged.
function Get-TPPolicyListIncomplete {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $CA)
    $st = [string](Get-TPNestedProperty -Object $CA -Path 'Data.SectionStatus.PolicyCompleteness' -Default '')
    return ($st -in @('Failed', 'NotRun'))
}

function Get-TPRiskReportOnlyPolicies {
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Policies, [Parameter(Mandatory)] [ValidateSet('SignInRiskLevels', 'UserRiskLevels')] [string] $Condition,
          [Parameter(Mandatory)] [string[]] $RequiredLevels, [Parameter(Mandatory)] [string[]] $GrantAny)
    $qualifying = [System.Collections.Generic.List[string]]::new()
    $other = [System.Collections.Generic.List[string]]::new()
    foreach ($pol in @($Policies)) {
        if ($null -eq $pol) { continue }
        if ([string](Get-TPObjectField -Item $pol -Key 'State' -Default '') -ne 'enabledForReportingButNotEnforced') { continue }
        $levels = @(Get-TPNestedProperty -Object $pol -Path "Conditions.$Condition" -Default @() | ForEach-Object { [string]$_ } | Where-Object { $_ })
        if ($levels.Count -eq 0) { continue }
        $name = [string](Get-TPObjectField -Item $pol -Key 'DisplayName' -Default '')
        $why = [System.Collections.Generic.List[string]]::new()
        $missing = @($RequiredLevels | Where-Object { $_ -notin $levels })
        if ($missing.Count -gt 0) { $why.Add("does not select $($missing -join '/') risk") }
        if (-not (Test-TPCAGrantRequires -Policy $pol -Any $GrantAny)) { $why.Add('does not require a responding control') }
        foreach ($n in @(Get-TPCANarrowing -Policy $pol -RequiredClientAppTypes (Get-TPCAInteractiveClientAppTypes) -Ignore @('applies only at certain risk levels'))) { $why.Add($n) }
        if ($why.Count -eq 0) { $qualifying.Add($name) } else { $other.Add("$name ($($why -join '; '))") }
    }
    [pscustomobject]@{ Qualifying = @($qualifying); Other = @($other) }
}

function Get-TPRiskReportOnlyNote {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $ReportOnly)
    if ($null -eq $ReportOnly -or @($ReportOnly.Other).Count -eq 0) { return '' }
    return " Report-only (audit mode, not enforcing) and not meeting the full requirement: $(@($ReportOnly.Other) -join '; ')."
}

function Get-TPRiskLevelCoverage {
    <#
    .SYNOPSIS
        Per required risk level, the combined coverage (Get-TPCAEffectiveCoverage) of the
        enabled, responding policies that select that level: a policy counts for a level
        only when it selects it AND covers all users on all applications and every
        interactive client app type with no platform, location or device-filter
        narrowing; exclusions are judged across the policies selecting the level. The
        risk condition itself is expected and not a narrowing. Each entry also carries
        Selecting, the names of the policies that select the level at all.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies, [Parameter(Mandatory)] [ValidateSet('SignInRiskLevels', 'UserRiskLevels')] [string] $Condition,
          [Parameter(Mandatory)] [string[]] $RequiredLevels)
    $out = [ordered]@{}
    foreach ($lvl in $RequiredLevels) {
        $sel = @($Policies | Where-Object { $null -ne $_ -and (@(Get-TPNestedProperty -Object $_ -Path "Conditions.$Condition" -Default @() | ForEach-Object { [string]$_ }) -contains $lvl) })
        $cov = Get-TPCAEffectiveCoverage -Policies $sel -RequiredClientAppTypes (Get-TPCAInteractiveClientAppTypes) -Ignore @('applies only at certain risk levels')
        $cov['Selecting'] = @($sel | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '') })
        $out[$lvl] = $cov
    }
    return $out
}

function Get-TPRiskCoverageVerdict {
    <#
    .SYNOPSIS
        Verified / Shortfalls / NotEstablished statements for a per-level coverage map
        (Get-TPRiskLevelCoverage). A level no enabled policy selects is a shortfall; a
        level selected only by narrower policies, or excluded for the same principals
        everywhere, is a shortfall (Get-TPCACoverageVerdict); different exclusions leave
        it not established.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $PerLevel, [Parameter(Mandatory)] [string] $Noun, [Parameter(Mandatory)] [string] $Consequence)
    $v = @(); $s = @(); $u = @(); $ao = @(); $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($lvl in @($PerLevel.Keys)) {
        $cov = $PerLevel[$lvl]
        if (@($cov.Selecting).Count -eq 0) {
            $s += "No enabled policy responds to $lvl $Noun; a policy applies only to the risk levels it selects, so a $lvl-risk sign-in $Consequence."
            continue
        }
        $cv = Get-TPCACoverageVerdict -Coverage $cov -What "A responding policy applies to $lvl $Noun"
        $v += @($cv.Verified); $s += @($cv.Shortfalls); $u += @($cv.NotEstablished)
        # One structured entry per excluded principal per level sentence, so every
        # exclusion sentence a level produced stays matched to its principals.
        foreach ($o in @($cv.AffectedObjects)) { if ($seen.Add("$([string]$o.Principal)|$([string]$o.Sentence)")) { $ao += $o } }
    }
    return [ordered]@{ Verified = $v; Shortfalls = $s; NotEstablished = $u; AffectedObjects = $ao }
}

function Get-TPCisRiskPolicyCheck {
    <#
    .SYNOPSIS
        Judges ONE Conditional Access risk policy against the CIS Microsoft 365 v7.0.0 audit:
        5.2.2.7 (-Kind SignIn: high AND medium sign-in risk, MFA or an authentication
        strength with sign-in frequency every time, or a block on its own) or 5.2.2.6
        (-Kind User: high user risk, password change AND MFA or an authentication strength,
        operator AND, sign-in frequency every time). Both need all users on all
        applications, every client app type, and no other narrowing condition. Returns
        Problems (why it fails) and NotRead (what an older results file does not hold).
    #>
    [CmdletBinding()]
    param([AllowNull()] $Policy, [Parameter(Mandatory)] [ValidateSet('SignIn', 'User')] [string] $Kind)
    $problems = [System.Collections.Generic.List[string]]::new()
    $notRead  = [System.Collections.Generic.List[string]]::new()
    $cond  = if ($Kind -eq 'SignIn') { 'SignInRiskLevels' } else { 'UserRiskLevels' }
    $need  = if ($Kind -eq 'SignIn') { @('high', 'medium') } else { @('high') }
    $levels = @(Get-TPNestedProperty -Object $Policy -Path "Conditions.$cond" -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $missing = @($need | Where-Object { $_ -notin $levels })
    if ($missing.Count -gt 0) { $problems.Add("does not select $($missing -join ' and ') risk") }
    foreach ($n in @(Get-TPCANarrowing -Policy $Policy -RequiredClientAppTypes (Get-TPCAAllClientAppTypes) -Ignore @('applies only at certain risk levels'))) { $problems.Add($n) }
    $g = Get-TPCAGrantAlternatives -Policy $Policy
    $ctl = @($g.Controls)
    $mfa = ($ctl -contains 'mfa' -or $ctl -contains 'authStrength')
    $blocks = $false
    if ($ctl -contains 'block') {
        if ($Kind -eq 'User') { $problems.Add('blocks access instead of requiring MFA and a password change') }
        elseif ($ctl.Count -gt 1) { $problems.Add('combines block with other grant controls') }
        else { $blocks = $true }
    } else {
        if ($Kind -eq 'User' -and $ctl -notcontains 'passwordChange') {
            $why = 'does not require a password change'
            if ($ctl -contains 'riskRemediation' -or $ctl -contains 'unknownFutureValue') { $why += ' (it requires risk remediation, Microsoft''s newer grant, which is not the password-change grant CIS 5.2.2.6 audits)' }
            $problems.Add($why)
        }
        if (-not $mfa) { $problems.Add('does not require MFA or an authentication strength') }
        elseif ($ctl.Count -gt 1 -and $g.Operator -ne 'AND') { $problems.Add('requires one of several grant controls (operator OR), so MFA is not required') }
    }
    if (-not $blocks) {
        switch (Get-TPCASignInFrequencyEveryTime -Policy $Policy) {
            'Other'   { $problems.Add('does not set sign-in frequency to every time') }
            'NotRead' { $notRead.Add('its sign-in frequency session control (this results file predates the read)') }
        }
    }
    [pscustomobject]@{ Problems = @($problems); NotRead = @($notRead) }
}

function Get-TPCisRiskPolicyVerdict {
    <#
    .SYNOPSIS
        The CIS one-policy component of AAD-1.4 / AAD-1.5: at least one enabled policy that
        passes Get-TPCisRiskPolicyCheck, judged on its exclusions like every coverage
        component (Get-TPCACoverageVerdict). Verified / Shortfalls / NotEstablished /
        AffectedObjects for Add-TPExpectedStateFinding.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies, [Parameter(Mandatory)] [ValidateSet('SignIn', 'User')] [string] $Kind)
    $cond = if ($Kind -eq 'SignIn') { 'SignInRiskLevels' } else { 'UserRiskLevels' }
    $req = if ($Kind -eq 'SignIn') {
        'CIS 5.2.2.7 (one policy for all users on all applications and every client app type that selects both high and medium sign-in risk and either blocks access or requires MFA, or an authentication strength, with sign-in frequency every time)'
    } else {
        'CIS 5.2.2.6 (one policy for all users on all applications and every client app type that selects high user risk and requires a password change AND MFA, or an authentication strength, with sign-in frequency every time)'
    }
    $cands = @($Policies | Where-Object { $null -ne $_ -and [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -eq 'enabled' -and
        @(Get-TPNestedProperty -Object $_ -Path "Conditions.$cond" -Default @() | Where-Object { $_ }).Count -gt 0 })
    $qual = @(); $unread = @(); $why = @()
    foreach ($p in $cands) {
        $name = [string](Get-TPObjectField -Item $p -Key 'DisplayName' -Default '')
        $c = Get-TPCisRiskPolicyCheck -Policy $p -Kind $Kind
        if (@($c.Problems).Count -gt 0) { $why += "'$name' $(@($c.Problems) -join '; ')" }
        elseif (@($c.NotRead).Count -gt 0) { $unread += "'$name' ($(@($c.NotRead) -join '; '))" }
        else { $qual += $p }
    }
    $v = @(); $s = @(); $u = @(); $ao = @()
    if ($qual.Count -gt 0) {
        $cov = Get-TPCAEffectiveCoverage -Policies $qual -RequiredClientAppTypes (Get-TPCAAllClientAppTypes) -Ignore @('applies only at certain risk levels')
        $what = if ($Kind -eq 'SignIn') { 'One policy selects both high and medium sign-in risk and blocks or requires MFA every time (CIS 5.2.2.7)' } else { 'One policy selects high user risk and requires a password change AND MFA every time (CIS 5.2.2.6)' }
        $cv = Get-TPCACoverageVerdict -Coverage $cov -What $what
        $v = @($cv.Verified); $s = @($cv.Shortfalls); $u = @($cv.NotEstablished); $ao = @($cv.AffectedObjects)
    } elseif ($unread.Count -gt 0) {
        $u += "whether an enabled policy meets $req, because the setting was not read for: $($unread -join '; ')."
    } else {
        $s += "No enabled policy meets $req$(if ($why.Count) { ": $(($why | Select-Object -First 5) -join '; ')$(if ($why.Count -gt 5) { "; and $($why.Count - 5) more" })" })."
    }
    return [ordered]@{ Verified = $v; Shortfalls = $s; NotEstablished = $u; AffectedObjects = $ao }
}

# Merges two Verified / Shortfalls / NotEstablished / AffectedObjects results, keeping
# each sentence once (a shared exclusion produces the same sentence in both) and each
# exclusion entry once per principal and sentence.
function Merge-TPExpectedStateParts {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $A, [Parameter(Mandatory)] $B)
    $uniq = { param($x) $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); @($x | Where-Object { $_ -and $seen.Add([string]$_) }) }
    $seenAo = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $ao = @(@(@($A.AffectedObjects) + @($B.AffectedObjects)) | Where-Object { $null -ne $_ -and $seenAo.Add("$([string](Get-TPObjectField -Item $_ -Key 'Principal' -Default ''))|$([string](Get-TPObjectField -Item $_ -Key 'Sentence' -Default ''))") })
    return [ordered]@{
        Verified        = & $uniq (@($A.Verified) + @($B.Verified))
        Shortfalls      = & $uniq (@($A.Shortfalls) + @($B.Shortfalls))
        NotEstablished  = & $uniq (@($A.NotEstablished) + @($B.NotEstablished))
        AffectedObjects = $ao
    }
}

# The grants that answer a risky user: any of them makes the account prove itself,
# change its password or stay out. One list for AAD-1.5 and AAD-10.1.
function Get-TPUserRiskResponse {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @('mfa', 'authStrength', 'passwordChange', 'riskRemediation', 'unknownFutureValue', 'block')
}

# ── AAD-1.5 User Risk CA Policy ───────────────────────────────────────────────
function Test-TPControlAADUserRisk {
    [CmdletBinding()] param()
    $cid = 'AAD-1.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $req15 = 'One enabled CA policy for all users, all applications and every client app type: userRiskLevels = high + require password change AND MFA (or an authentication strength), sign-in frequency every time'
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail 'No Conditional Access user risk policy can be in force while Security Defaults is enabled, and Security Defaults has no configurable user risk policy of its own, so neither forces an account Identity Protection rates as likely compromised to change its password or blocks it. Conditional Access risk policies need Microsoft Entra ID P2. The legacy Identity Protection user risk policy (retiring October 1, 2026) is not read by this tool.' `
            -CurrentValue 'Security Defaults enabled; no Conditional Access user risk policy in force' -RequiredValue $req15 `
            -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca  = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'CA data not collected'; return
    }
    # riskRemediation ("require risk remediation", Microsoft's current template)
    # arrives as unknownFutureValue from data collected without the Prefer header;
    # block and auth strengths are responses too (Get-TPUserRiskResponse). As for
    # AAD-1.4 this asks whether the grant responds to the risk, not the MFA rule's
    # question, so any authentication strength still counts.
    $riskPolicies = @($ca.Data['Policies'] | Where-Object {
        $_.State -eq 'enabled' -and @($_.Conditions.UserRiskLevels).Count -gt 0 -and
        (Test-TPCAGrantRequires -Policy $_ -Any (Get-TPUserRiskResponse))
    })
    # Microsoft's template is "Require password change for high-risk users":
    # a policy without the High level never applies to those accounts, and
    # one that selects High is judged on who it protects (Get-TPRiskLevelCoverage),
    # as for AAD-1.4.
    $levels = @($riskPolicies | ForEach-Object { @($_.Conditions.UserRiskLevels) } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
    $names = (@($riskPolicies | ForEach-Object { [string]$_.DisplayName }) -join ', ')
    $perLevel = Get-TPRiskLevelCoverage -Policies $riskPolicies -Condition 'UserRiskLevels' -RequiredLevels @('high')
    $ro15 = Get-TPRiskReportOnlyPolicies -Policies $ca.Data['Policies'] -Condition 'UserRiskLevels' -RequiredLevels @('high') -GrantAny (Get-TPUserRiskResponse)
    # Microsoft's v1.0 list withholds some policies (the risk-remediation ones were withheld on the first full
    # run), so with the beta list unread, "no qualifying policy" is not a conclusion the evidence supports.
    if ($perLevel['high'].Kind -ne 'Full' -and (Get-TPPolicyListIncomplete -CA $ca)) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed: the Conditional Access policy list could not be read in full (the beta list failed and the v1.0 list withholds some policies), so whether a user risk policy exists was not established.$(if ($names) { " Enabled user risk policies read: $names." })"
        return
    }
    if (@($perLevel['high'].Selecting).Count -gt 0) {
        $cv = Get-TPRiskCoverageVerdict -PerLevel $perLevel -Noun 'user risk' -Consequence 'is not forced to change its password or blocked'
        # CIS 5.2.2.6 audits ONE policy: high user risk, password change AND MFA (or an
        # authentication strength), sign-in frequency every time.
        $cis = Get-TPCisRiskPolicyVerdict -Policies $ca.Data['Policies'] -Kind 'User'
        $cv = Merge-TPExpectedStateParts -A $cv -B $cis
        Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit `
            -Verified $cv.Verified -Shortfalls $cv.Shortfalls -NotEstablished $cv.NotEstablished -AffectedObjects $cv.AffectedObjects `
            -CurrentValue "userRiskLevels = $($levels -join ', '); all-user coverage for high: $($perLevel['high'].Kind); one policy meeting CIS 5.2.2.6: $(if (@($cis.Shortfalls).Count) { 'no' } elseif (@($cis.NotEstablished).Count -and -not @($cis.Verified).Count) { 'not read' } else { 'yes' })" `
            -RequiredValue $req15
    } elseif ($riskPolicies.Count -eq 0 -and @($ro15.Qualifying).Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "A user risk policy meets every requirement (high user risk, all users and applications, a responding control) but is in report-only mode, which collects evaluation data and enforces nothing: $(@($ro15.Qualifying) -join ', '). Until it is turned on, an account Identity Protection rates high risk is not forced to change its password or blocked; Partial is still a failed baseline requirement.$(Get-TPRiskReportOnlyNote -ReportOnly $ro15)" `
            -CurrentValue "Report-only: $(@($ro15.Qualifying) -join ', ')" -RequiredValue $req15 -Remediation $ctrl.Remediation
    } elseif ($riskPolicies.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "The enabled user risk policies ($names) apply to $($levels -join ', ') risk only, so an account Identity Protection rates high risk (likely compromised) is not forced to change its password or blocked." `
            -CurrentValue "userRiskLevels = $($levels -join ', ')" -RequiredValue $req15 -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail ('No enabled Conditional Access policy uses the user risk condition, so an account Identity Protection rates as likely compromised is not forced to change its password or blocked. (User risk policies need Entra ID P2; on a tenant without it this control is not scored.)' + (Get-TPRiskReportOnlyNote -ReportOnly $ro15)) -CurrentValue 'No enabled Conditional Access policy with a user risk condition' -RequiredValue $req15 -Remediation $ctrl.Remediation
    }
}

# ── AAD-2.2 Named Locations Defined ──────────────────────────────────────────
function Test-TPControlAADNamedLocations {
    [CmdletBinding()] param()
    $cid = 'AAD-2.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $ca  = Get-TPRawData -Key 'AAD-CAPolicies'
    # Named locations are a Conditional Access condition, and beside Security
    # Defaults no policy in force can use them. Licensed but not configured
    # is still a Gap: none defined is the same Gap as with Security Defaults
    # off (an unlicensed tenant is moved out of the score by license gating,
    # not here). Locations that exist earn no credit, because nothing can use
    # them until Security Defaults is off. Not read is not assessed.
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        $sdLoc = @{ ControlId = $cid; Category = $ctrl.Category; Title = $ctrl.Title; FrameworkIds = $cit; RequiredValue = 'At least one trusted IP range defined' }
        if ((Get-TPObjectField -Item $ca -Key 'Success' -Default $null) -ne $true -or -not (Test-TPSectionCollected $ca 'NamedLocations')) {
            Add-TPSecurityDefaultsFinding @sdLoc -State 'NotApplicable' `
                -Detail 'Named locations were not collected, so whether any are defined was not assessed.' `
                -CurrentValue 'Security Defaults enabled; named locations: not read'
            return
        }
        $locs = @(@(Get-TPNestedProperty -Object $ca -Path 'Data.NamedLocations' -Default @()) | Where-Object { $null -ne $_ })
        if ($locs.Count -eq 0) {
            Add-TPSecurityDefaultsFinding @sdLoc -State 'Gap' -Severity $ctrl.Severity `
                -Detail 'No named locations are defined. Named locations are a Conditional Access condition, and Security Defaults has no location conditions an administrator can configure.' `
                -CurrentValue 'Security Defaults enabled; named locations: 0 defined' `
                -Remediation $ctrl.Remediation -NeedsConditionalAccess
            return
        }
        $trusted = @($locs | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsTrusted' -Default $null)) -eq $true }).Count
        $trustUnread = @($locs | Where-Object { $null -eq (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsTrusted' -Default $null)) }).Count
        Add-TPSecurityDefaultsFinding @sdLoc -State 'NotApplicable' `
            -Detail "$($locs.Count) named location(s) are defined ($trusted marked trusted$(if ($trustUnread) { "; whether $trustUnread more are trusted was not read" })), but named locations are a Conditional Access condition and Security Defaults has no location conditions an administrator can configure, so no policy in force can use them and they earn no credit. The absence of Conditional Access is reported under AAD-2.1." `
            -CurrentValue "Security Defaults enabled; named locations: $($locs.Count) defined ($trusted trusted)"
        return
    }
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'CA data not collected'; return
    }
    # Empty is not clean. NamedLocations is an independent sub-query from the
    # primary CA-policies fetch (which is all $ca.Success reflects) — a
    # throttled or failed namedLocations call leaves the list empty while
    # Success stays $true, and reading that as "no named locations defined"
    # is a false Gap on a tenant that has them.
    if (-not (Test-TPSectionCollected $ca 'NamedLocations')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'NamedLocations was not collected; not assessed.'
        return
    }
    $namedLocations   = @(Get-TPNestedProperty -Object $ca -Path 'Data.NamedLocations' -Default @())
    # IsTrusted compared, never used as a truth value: the string 'False' is
    # truthy, and $null (not read) is neither trusted nor untrusted.
    $trustOf          = { param($l) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $l -Key 'IsTrusted' -Default $null) }
    $trustedLocations = @($namedLocations | Where-Object { (& $trustOf $_) -eq $true })
    $trustUnread      = @($namedLocations | Where-Object { $null -ne $_ -and $null -eq (& $trustOf $_) })
    if ($trustedLocations.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "$($trustedLocations.Count) trusted named location(s) defined." -CurrentValue "$($trustedLocations.Count) trusted of $($namedLocations.Count) named location(s)"
    } elseif ($trustUnread.Count -gt 0) {
        $names = (@($trustUnread | Select-Object -First 5 | ForEach-Object { "$([string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '')): isTrusted not read" })) -join '; '
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Not assessed. $($namedLocations.Count) named location(s) are defined and none was read as trusted, but whether $($trustUnread.Count) of them are marked trusted was not returned by Graph. Not read: $names. Confirm the trusted flag under Conditional Access > Named locations in the Microsoft Entra admin center." `
            -CurrentValue "$($namedLocations.Count) named location(s); trusted flag not read for $($trustUnread.Count)" -RequiredValue 'At least one trusted IP range defined'
    } elseif ($namedLocations.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Low' -FrameworkIds $cit -Detail "$($namedLocations.Count) named location(s) defined but none marked as trusted." -CurrentValue 'Named locations defined, none trusted' -RequiredValue 'At least one trusted IP range defined'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'No named locations defined. Cannot enforce location-based CA conditions or exclude trusted office IPs.' -CurrentValue '0 named locations defined' -RequiredValue 'At least one trusted IP range defined' -Remediation $ctrl.Remediation
    }
}

# ── AAD-2.3 Device Compliance Enforced via CA ─────────────────────────────────
function Test-TPControlAADDeviceComplianceCA {
    [CmdletBinding()] param()
    $cid = 'AAD-2.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail 'No policy in force requires a compliant or hybrid-joined device. Security Defaults has no device requirement: its MFA prompts do not require the device to be compliant, managed or hybrid-joined, so unmanaged devices can reach corporate resources.' `
            -CurrentValue 'Security Defaults enabled; no compliant-device requirement in force' -RequiredValue 'Compliant or hybrid-joined device required by an enabled CA policy' `
            -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca  = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'CA data not collected'; return
    }
    # One judgment shared with INT-1.2 (Get-TPCADeviceComplianceCoverage): the
    # requirement counts only from enabled policies that require a device of all
    # users on all applications with no narrowing, reaching the browser and the
    # desktop and mobile clients, exclusions combined across policies. This used to
    # credit ANY enabled policy requiring a device, whatever its scope, so a policy
    # on one group passed the control for the tenant (2026-10-15 review).
    # "Compliant OR hybrid-joined OR MFA" (a Microsoft template) lets MFA alone
    # through on an unmanaged device, so it enforces nothing and is a named Gap.
    $pols = @(Get-TPObjectField -Item $ca.Data -Key 'Policies' -Default @() | Where-Object { $null -ne $_ })
    Add-TPCADeviceComplianceFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit `
        -Model (Get-TPCADeviceComplianceCoverage -Policies $pols) `
        -Consequence 'Unmanaged personal devices access corporate resources unchecked.' `
        -RequiredValue 'Compliant or hybrid-joined device required by an enabled CA policy for all users on all applications'
}

# ── AAD-3.2 No Permanent Admin Assignments ────────────────────────────────────
function Test-TPControlAADNoPermanentAdmins {
    [CmdletBinding()] param()
    $cid = 'AAD-3.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pim = Get-TPRawData -Key 'AAD-PIMSchedules'
    $roles = Get-TPRawData -Key 'AAD-DirectoryRoles'
    # Graph said the tenant holds no PIM license: not scored, before any other read.
    if (Add-TPPIMNotLicensedFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Raw $pim -Feature 'Replacing permanent admin role assignments with eligible ones') { return }
    # Availability next, the same reading as AAD-8.1 and AAD-8.2. A probe that
    # answered 401, 403 or 404 returns with Success $true, so this used to sit
    # inside the "not Success" branch, where it could never run: AAD-3.2 went
    # on to the role checks and reported a standing admin as a Gap for the
    # probe the other two called "PIM not available". A failed collection is
    # unknown, never "PIM not available".
    $pimAvailability = Get-TPPIMAvailability -Raw $pim
    if ($pimAvailability -eq 'NotAvailable' -or -not $pim -or -not $pim.Success) {
        $why = if ($pimAvailability -eq 'Available') { 'The PIM probe answered, but the AAD-PIMSchedules collection then failed, so PIM eligibility was not read; not assessed.' }
               else { Get-TPPIMAvailabilityDetail -Availability $pimAvailability }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $why; return
    }
    # "No permanent privileged role assignments" is a claim about the ROLE data,
    # so it cannot be made without it. Previously $permanentPriv simply stayed
    # empty when AAD-DirectoryRoles was missing or its section had not landed,
    # and the Satisfied branch below fired anyway — producing a clean bill of
    # health on a privilege-escalation control, worded identically to a genuinely
    # clean tenant, from data that never arrived.
    if (-not $roles -or -not $roles.Success -or -not (Test-TPSectionCollected $roles 'RoleAssignments')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'Directory role assignments were not collected, so permanent privileged assignments could not be evaluated. Not assessed — re-run before treating this control as clean.'
        return
    }
    $permanentPriv = @($roles.Data['RoleAssignments'] | Where-Object {
        $_.IsPriv -and $_.PrincipalType -notmatch 'servicePrincipal'
    })
    # An ACTIVATED eligible assignment appears in roleAssignments for the
    # activation window; it is PIM working, not a standing assignment. The
    # schedule's assignmentType says which ('Activated' vs 'Assigned').
    $activated = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($sch in @(Get-TPNestedProperty -Object $pim -Path 'Data.ActiveSchedules' -Default @())) {
        if ([string](Get-TPObjectField -Item $sch -Key 'AssignmentType' -Default '') -eq 'Activated') {
            $null = $activated.Add("$(Get-TPObjectField -Item $sch -Key 'PrincipalId' -Default '')|$(Get-TPObjectField -Item $sch -Key 'RoleDefinitionId' -Default '')")
        }
    }
    # Break-glass accounts are permanent BY DESIGN (Microsoft: emergency access
    # accounts must not depend on PIM activation). Cloud-only Global Admins
    # excluded from Conditional Access are set aside and named in the detail.
    # Not while Security Defaults is enabled: an administrator cannot exclude
    # any account from it and no CA policy can be on beside it, so a CA
    # exclusion (even a stale CAExcluded = $true) is never credited, and every
    # verdict that depends on that goes through Add-TPSecurityDefaultsFinding,
    # which reports a CA read contradicting Security Defaults as not assessed.
    $sdOn = (Get-TPSecurityDefaultsState) -eq $true
    $bgIds = [System.Collections.Generic.HashSet[string]]::new()
    if (-not $sdOn) {
        $govBg = Get-TPRawData -Key 'AAD-IdentityGovernance'
        foreach ($b in @(Get-TPNestedProperty -Object $govBg -Path 'Data.BreakGlassIndicators' -Default @())) {
            if ((Get-TPObjectField -Item $b -Key 'CAExcluded' -Default $false) -eq $true -and -not (Get-TPObjectField -Item $b -Key 'Synced' -Default $false)) {
                $null = $bgIds.Add([string](Get-TPObjectField -Item $b -Key 'PrincipalId' -Default ''))
            }
        }
    }
    $pidOf = { param($a) [string](Get-TPObjectField -Item $a -Key 'PrincipalId' -Default '') }
    $ridOf = { param($a) [string](Get-TPObjectField -Item $a -Key 'RoleDefinitionId' -Default '') }
    $setAside = @($permanentPriv | Where-Object { (& $pidOf $_) -and $bgIds.Contains((& $pidOf $_)) -and $_.RoleDefinitionName -eq 'Global Administrator' })
    $permanentPriv = @($permanentPriv | Where-Object {
        -not $activated.Contains("$(& $pidOf $_)|$(& $ridOf $_)") -and
        -not ((& $pidOf $_) -and $bgIds.Contains((& $pidOf $_)) -and $_.RoleDefinitionName -eq 'Global Administrator')
    })
    $bgNote = if ($setAside.Count -gt 0) { " $($setAside.Count) break-glass Global Administrator account(s) set aside (permanent by design): $(($setAside | ForEach-Object { $_.PrincipalDisplayName }) -join ', ')." } else { '' }

    # Same rule for the PIM half. The collector pre-initialises every section to
    # @(), so an empty EligibleSchedules is ambiguous between "no PIM adoption"
    # and "the query failed" — and only the section status can tell them apart.
    $eligibleCollected = Test-TPSectionCollected $pim 'EligibleSchedules'
    $eligibleCount = @($pim.Data['EligibleSchedules']).Count

    # Under Security Defaults the two cloud-only emergency access accounts
    # Microsoft recommends keeping permanently assigned Global Administrator
    # cannot be told apart from standing access (no exclusion exists to mark
    # them). Only when what remains is exactly that shape — at most two
    # cloud-only principals holding nothing but Global Administrator, beside
    # real PIM adoption — does the verdict turn on that unknown. Every other
    # shape is a Gap whatever those accounts are.
    if ($sdOn -and $permanentPriv.Count -gt 0 -and $eligibleCollected -and $eligibleCount -gt 0) {
        $keyOf = {
            param($a)
            foreach ($k in 'PrincipalId', 'PrincipalUPN', 'PrincipalDisplayName') {
                $v = [string](Get-TPObjectField -Item $a -Key $k -Default '')
                if ($v) { return $v }
            }
            return ''
        }
        # OnPremisesSyncEnabled is $null for an account never synchronized
        # (Graph's documented cloud-only value) and for one whose value was
        # not read, so the prose says "not marked as synchronized" — what was
        # read — never "cloud-only".
        $nonGa  = @($permanentPriv | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'RoleDefinitionName' -Default '') -ne 'Global Administrator' })
        $synced = @($permanentPriv | Where-Object { (Get-TPObjectField -Item $_ -Key 'OnPremisesSyncEnabled' -Default $null) -eq $true })
        $people = @($permanentPriv | ForEach-Object { & $keyOf $_ } | Sort-Object -Unique)
        if ($nonGa.Count -eq 0 -and $synced.Count -eq 0 -and $people.Count -le 2) {
            $gaNames = @($permanentPriv | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'PrincipalDisplayName' -Default '') } | Where-Object { $_ } | Sort-Object -Unique) -join ', '
            # One account or two: the prose follows what was read.
            $which = if ($people.Count -eq 1) { 'whether this account is one of' } else { 'whether these accounts are' }
            $conv  = if ($people.Count -eq 1) { 'if it is, no standing privileged access exists outside it; if it is not, convert it to a PIM-eligible assignment' } else { 'if they are, no standing privileged access exists outside them; if they are not, convert them to PIM-eligible assignments' }
            Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'NotApplicable' `
                -Detail "$($permanentPriv.Count) permanent privileged assignment(s) remain on $($people.Count) account(s), all of them Global Administrator on accounts not marked as synchronized from on-premises, and $eligibleCount PIM-eligible assignment(s) are configured. An administrator cannot exclude any account from Security Defaults (its only exclusion is Microsoft's automatic one for directory synchronization accounts), so this control cannot tell $which the two cloud-only emergency access accounts Microsoft recommends keeping permanently assigned Global Administrator. That requires manual verification: $conv." `
                -CurrentValue "Permanent Global Administrator (not marked as synchronized from on-premises): $gaNames" `
                -RequiredValue 'All privileged roles via PIM eligible assignments only'
            return
        }
    }
    if ($permanentPriv.Count -gt 0) {
        $g = @{ ControlId = $cid; Category = $ctrl.Category; Title = $ctrl.Title; FrameworkIds = $cit; Severity = $ctrl.Severity; Remediation = $ctrl.Remediation
                CurrentValue = "Permanent: $($permanentPriv.PrincipalDisplayName -join ', ')"; RequiredValue = 'All privileged roles via PIM eligible assignments only' }
        $gapText = "$($permanentPriv.Count) permanent privileged role assignment(s) found. Admins should be eligible in PIM and activate only when needed."
        if ($sdOn) {
            # Nothing was set aside because of Security Defaults, so the Gap
            # says so through the one emitter (prefix, and a CA read that
            # contradicts Security Defaults makes it not assessed).
            Add-TPSecurityDefaultsFinding @g -State 'Gap' -Detail ($gapText + $script:TPSecurityDefaultsNoExclusionNote)
        } else {
            Add-TPFinding @g -State 'Gap' -Detail "$gapText$bgNote"
        }
    } elseif (-not $eligibleCollected) {
        # Roles are clean, but we cannot say whether PIM is in use.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title `
            -Detail 'No permanent privileged assignments were found, but the PIM eligible-schedule query did not complete, so PIM adoption could not be confirmed. Not assessed.'
    } elseif ($eligibleCount -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "No permanent privileged role assignments. $eligibleCount eligible (PIM) assignment(s) configured.$bgNote" -CurrentValue "0 permanent privileged assignments; $eligibleCount eligible (PIM) assignment(s)"
    } elseif ($pimAvailability -ne 'Available') {
        # An empty eligibility list says "PIM is in use for no role" only when
        # the probe answered; a results file that did not record availability
        # cannot tell that from a tenant where PIM never answered.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "No permanent privileged assignments and no PIM-eligible assignments were found. $(Get-TPPIMAvailabilityDetail -Availability $pimAvailability)"
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'PIM answered the eligibility read, but no eligible (just-in-time) role assignments are configured. Privileged roles are not managed through PIM.' -CurrentValue '0 eligible (PIM) role assignments' -RequiredValue 'Privileged roles assigned as eligible through PIM' -Remediation $ctrl.Remediation
    }
}

# ── AAD-3.3 PIM Requires MFA on Activation ───────────────────────────────────
# PIM offers two routes: "Azure MFA" ('MultiFactorAuthentication' in the
# enablement rule) and a Conditional Access authentication context. A context
# is only a label; what it requires is whatever the Conditional Access policy
# targeting its claim value grants, which may be terms of use or a compliant
# device. So the context route counts as MFA only when an enabled policy that
# targets the claim value requires MFA by the one rule (Get-TPCAGrantMfaRequirement:
# the mfa control, or a strength whose requirementsSatisfied is 'mfa') and reaches
# everyone (Get-TPCAEffectiveCoverage; an authentication-context policy names no
# application, so that reason is expected). A policy with neither route is a
# Gap; a context whose backing policy could not be judged (its strength's
# requirement not returned included), or a results file from before the two
# routes were recorded apart, is not assessed.
function Get-TPPIMAuthContextMfa {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $ClaimValue)
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or (Get-TPObjectField -Item $ca -Key 'Success' -Default $false) -ne $true) {
        return [pscustomobject]@{ State = 'Unknown'; Why = "Conditional Access policies were not read, so what authentication context '$ClaimValue' requires is not known" }
    }
    $pols = @(Get-TPNestedProperty -Object $ca -Path 'Data.Policies' -Default @() | Where-Object { $null -ne $_ })
    $ctxRead = @($pols | Where-Object { Test-TPFieldPresent -Item (Get-TPNestedProperty -Object $_ -Path 'Conditions.Applications' -Default $null) -Key 'AuthenticationContext' }).Count -eq $pols.Count
    if ($pols.Count -gt 0 -and -not $ctxRead) {
        return [pscustomobject]@{ State = 'Unknown'; Why = "the Conditional Access read predates the authentication-context field, so the policy behind '$ClaimValue' could not be identified" }
    }
    $targeting = @($pols | Where-Object {
        [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -eq 'enabled' -and
        @(Get-TPNestedProperty -Object $_ -Path 'Conditions.Applications.AuthenticationContext' -Default @()) -contains $ClaimValue })
    $byRule = @($targeting | ForEach-Object { [pscustomobject]@{ Policy = $_; Rule = (Get-TPCAGrantMfaRequirement -Policy $_) } })
    $mfa = @($byRule | Where-Object { $_.Rule -eq 'Required' } | ForEach-Object { $_.Policy })
    $mfaNotRead = @($byRule | Where-Object { $_.Rule -eq 'NotRead' } | ForEach-Object { $_.Policy })
    $cov = Get-TPCAEffectiveCoverage -Policies $mfa -RequiredClientAppTypes (Get-TPCAInteractiveClientAppTypes) -Ignore @('applies to no application')
    switch ($cov.Kind) {
        'Full' { return [pscustomobject]@{ State = 'Mfa'; Why = "authentication context '$ClaimValue' requires MFA for all users through $(@($cov.FullNames) -join ', ')" } }
        'Exceptions' { return [pscustomobject]@{ State = 'Unknown'; Why = "the policy requiring MFA for authentication context '$ClaimValue' excludes $(@($cov.Exceptions).Count) principal(s) ($(@($cov.Exceptions) -join ', ')); whether any of them is eligible for the role was not read" } }
        'Unproven' { return [pscustomobject]@{ State = 'Unknown'; Why = "the policies requiring MFA for authentication context '$ClaimValue' exclude different users or groups and group membership was not resolved" } }
    }
    # A targeting policy whose strength requirement was not returned could give
    # what the counted ones do not: not assessed, never "does not require MFA".
    if ($mfaNotRead.Count -gt 0) {
        return [pscustomobject]@{ State = 'Unknown'; Why = "for authentication context '$ClaimValue', $(Get-TPCAMfaNotReadText -Policies $mfaNotRead)" }
    }
    $complete = Test-TPSectionCollected $ca 'PolicyCompleteness'
    $narrow = @($cov.Narrowed | ForEach-Object { "'$($_.Name)' $($_.Why)" })
    if (-not $complete) {
        return [pscustomobject]@{ State = 'Unknown'; Why = "no enabled policy read requires MFA for every user on authentication context '$ClaimValue', but the Conditional Access list could not be proven complete" }
    }
    $why = if ($narrow.Count) { "authentication context '$ClaimValue' requires MFA only through a narrower policy ($($narrow -join '; '))" }
           elseif ($targeting.Count) { "the enabled policy targeting authentication context '$ClaimValue' ($(@($targeting | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '?') }) -join ', ')) does not require MFA" }
           else { "no enabled Conditional Access policy targets authentication context '$ClaimValue', so it requires nothing" }
    return [pscustomobject]@{ State = 'NoMfa'; Why = $why }
}

function Test-TPControlAADPIMMFA {
    [CmdletBinding()] param()
    $cid = 'AAD-3.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    # Not licensed (Graph's code on the role policy read), not read, or none returned.
    if (Add-TPPIMPolicyUnreadFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Raw $gov -Feature 'Requiring MFA to activate a privileged role') { return }
    $sc = Get-TPPIMScopedPolicies -Policies $gov.Data['PIMRolePolicies']
    $scope = if ($sc.Scoped) { 'privileged-role' } else { 'PIM role' }
    $note  = if ($sc.Scoped) { '' } else { ' (Policy-to-role mapping was unavailable, so every role was scored, not only privileged ones.)' }
    $label = { param($p) if ($sc.Scoped) { [string](Get-TPObjectField -Item $p -Key 'RoleName' -Default '?') } else { [string](Get-TPObjectField -Item $p -Key 'PolicyId' -Default '?') } }
    $ctxCache = @{}
    $viaMfa = @(); $viaCtx = @(); $noMfa = @(); $unknown = @()
    foreach ($p in @($sc.Policies)) {
        $req = Get-TPObjectField -Item $p -Key 'RequiresMFA' -Default $null
        $enab = Get-TPObjectField -Item $p -Key 'MfaViaEnablement' -Default $null
        $ctxOn = Get-TPObjectField -Item $p -Key 'AuthContextEnabled' -Default $null
        $claim = [string](Get-TPObjectField -Item $p -Key 'AuthContextClaimValue' -Default '')
        if ($enab -eq $true) { $viaMfa += $p; continue }
        if ($req -eq $false) { $noMfa += [pscustomobject]@{ P = $p; Why = 'neither MFA nor an authentication context is required on activation' }; continue }
        if ($null -eq $req) { $unknown += [pscustomobject]@{ P = $p; Why = 'the activation rules could not be read' }; continue }
        # RequiresMFA is true but not through the enablement rule: the context route.
        if ($null -eq $enab -and $null -eq $ctxOn) { $unknown += [pscustomobject]@{ P = $p; Why = 'the results file predates recording the MFA and authentication-context routes apart' }; continue }
        if ($ctxOn -ne $true) { $noMfa += [pscustomobject]@{ P = $p; Why = 'neither MFA nor an authentication context is required on activation' }; continue }
        if (-not $claim) { $unknown += [pscustomobject]@{ P = $p; Why = 'an authentication context is required but its claim value was not recorded' }; continue }
        if (-not $ctxCache.ContainsKey($claim)) { $ctxCache[$claim] = Get-TPPIMAuthContextMfa -ClaimValue $claim }
        $r = $ctxCache[$claim]
        switch ($r.State) {
            'Mfa'   { $viaCtx += $p }
            'NoMfa' { $noMfa += [pscustomobject]@{ P = $p; Why = $r.Why } }
            default { $unknown += [pscustomobject]@{ P = $p; Why = $r.Why } }
        }
    }
    $total = @($sc.Policies).Count
    $ctxNote = if ($viaCtx.Count) { " $($viaCtx.Count) through an authentication context backed by an MFA policy ($((@($ctxCache.Values | Where-Object { $_.State -eq 'Mfa' } | ForEach-Object { $_.Why }) | Sort-Object -Unique) -join '; '))." } else { '' }
    $why = { param($list) ((@($list | Group-Object Why | ForEach-Object {
        $names = if ($sc.Scoped) { ' (' + ((@($_.Group | ForEach-Object { & $label $_.P }) | Sort-Object -Unique) -join ', ') + ')' } else { '' }
        "$($_.Count): $($_.Name)$names" })) -join '; ') }
    if ($noMfa.Count -gt 0) {
        $extra = if ($unknown.Count) { " Not assessed for $($unknown.Count) other policy(ies): $(& $why $unknown)." } else { '' }
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "$($noMfa.Count) of $total $scope policy(ies) do not require MFA on activation. $(& $why $noMfa).$extra$note" -CurrentValue "$($noMfa.Count) without MFA on activation" -RequiredValue 'MFA required on activation (Azure MFA, or an authentication context whose Conditional Access policy requires MFA)' -Remediation $ctrl.Remediation
    } elseif ($total -eq 0 -or $unknown.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "Activation MFA could not be established for $($unknown.Count) $scope policy(ies): $(& $why $unknown). Not assessed.$note"
    } else {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "All $total $scope policies require MFA on activation: $($viaMfa.Count) through Azure MFA in the activation rules.$ctxNote$note"
    }
}

# ── AAD-3.4 PIM Requires Justification ───────────────────────────────────────
function Test-TPControlAADPIMJustification {
    [CmdletBinding()] param()
    $cid = 'AAD-3.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    # Not licensed (Graph's code on the role policy read), not read, or none returned.
    if (Add-TPPIMPolicyUnreadFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Raw $gov -Feature 'Requiring a justification to activate a privileged role') { return }
    $sc = Get-TPPIMScopedPolicies -Policies $gov.Data['PIMRolePolicies']
    $scope = if ($sc.Scoped) { 'privileged-role' } else { 'PIM role' }
    $note  = if ($sc.Scoped) { '' } else { ' (Policy-to-role mapping was unavailable, so every role was scored, not only privileged ones.)' }
    $noJust = @($sc.Policies | Where-Object { $_.RequiresJustification -eq $false })
    $unknown = @($sc.Policies | Where-Object { $null -eq $_.RequiresJustification })
    if ($noJust.Count -gt 0) {
        $names = if ($sc.Scoped) { ' Roles: ' + (($noJust | ForEach-Object { $_.RoleName } | Sort-Object) -join ', ') + '.' } else { '' }
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "$($noJust.Count) of $(@($sc.Policies).Count) $scope policy(ies) do not require justification — no audit trail for why privilege was elevated.$names$note" -Remediation $ctrl.Remediation
    } elseif (@($sc.Policies).Count -eq 0 -or $unknown.Count -gt 0) {
        # A $null RequiresJustification means the rule could not be read — never a pass.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "Activation justification setting could not be read for $($unknown.Count) $scope policy(ies); not assessed."
    } else {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "All $(@($sc.Policies).Count) $scope policies require justification on activation.$note"
    }
}

# ── AAD-3.5 PIM GA Activation Requires Approval ──────────────────────────────
function Test-TPControlAADPIMApproval {
    [CmdletBinding()] param()
    $cid = 'AAD-3.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    # Not licensed (Graph's code on the role policy read), not read, or none returned.
    if (Add-TPPIMPolicyUnreadFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Raw $gov -Feature 'Requiring approval to activate Global Administrator') { return }
    # Graph names every directory-role policy "DirectoryRole", so the GA policy
    # is found by its role, via the collector's policy->role map. The Global
    # Administrator built-in role template ID is a Microsoft constant, identical
    # in every tenant.
    $gaTemplateId = '62e90394-69f5-4237-9190-012177145e10'
    $gaPolicy = @($gov.Data['PIMRolePolicies'] | Where-Object {
        [string](Get-TPObjectField -Item $_ -Key 'RoleDefinitionId' -Default '') -eq $gaTemplateId
    }) | Select-Object -First 1
    if (-not $gaPolicy) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Global Administrator PIM policy could not be identified (policy-to-role assignment data not collected); not assessed.'; return
    }
    if ($null -eq (Get-TPObjectField -Item $gaPolicy -Key 'RequiresApproval')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Global Administrator PIM approval setting could not be read; not assessed.'; return
    }
    if ($gaPolicy.RequiresApproval -eq $true) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'Global Administrator PIM activation requires approval.'
    } else {
        # Approval off is the setting not configured: a Gap, not half credit.
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Global Administrator PIM activation does not require approval, so any user eligible for Global Administrator can activate it alone.' -CurrentValue 'Approval not required' -RequiredValue 'Approval required to activate Global Administrator' -Remediation $ctrl.Remediation
    }
}

# ── AAD-3.6 PIM Max Activation Duration ──────────────────────────────────────
function Test-TPControlAADPIMDuration {
    # Owner's decision (2026-10-26), after Microsoft's Zero Trust guide (Phase 1,
    # Step 6, Configure activation settings: "Set maximum activation duration (for
    # example: 1-4 hours for high-impact roles)"): the high-impact roles, which are
    # Microsoft's stated minimum set of privileged roles (Global, Privileged Role,
    # Security, Exchange and SharePoint Administrator), allow at most 4 hours; every
    # other role in the tool's privileged list at most 8. The duration is read from
    # the ISO 8601 value Graph returns (PT30M, PT1H30M, P1D); a results file from
    # before that read kept only the hour part, so a stored value equal to a limit
    # may have hidden minutes and is not assessed.
    [CmdletBinding()] param()
    $cid = 'AAD-3.6'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    # Not licensed (Graph's code on the role policy read), not read, or none returned.
    if (Add-TPPIMPolicyUnreadFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Raw $gov -Feature 'Limiting how long a privileged role activation lasts') { return }
    $highImpact = @('Global Administrator', 'Privileged Role Administrator', 'Security Administrator', 'Exchange Administrator', 'SharePoint Administrator')
    $required = "Maximum activation duration 4 hours or less for $($highImpact -join ', '); 8 hours or less for the other privileged roles"
    $sc = Get-TPPIMScopedPolicies -Policies $gov.Data['PIMRolePolicies']
    $fmt = { param($h) if ($h -lt 1) { "$([math]::Round($h * 60)) minutes" } else { "$([math]::Round($h, 2)) hours" } }
    $over = @(); $okHigh = @(); $okOther = @(); $unread = @()
    foreach ($p in @($sc.Policies)) {
        $role = [string](Get-TPObjectField -Item $p -Key 'RoleName' -Default '')
        $label = if ($role) { $role } else { [string](Get-TPObjectField -Item $p -Key 'PolicyId' -Default 'policy') }
        $isHigh = $sc.Scoped -and ($role -in $highImpact)
        $limit = if ($isHigh) { 4 } else { 8 }
        $raw = [string](Get-TPObjectField -Item $p -Key 'MaxDuration' -Default '')
        $legacy = $false
        if ($raw) {
            $h = ConvertTo-TPDurationHours -Duration $raw
        } else {
            # Older results: only the hour part of the duration was kept.
            $legacy = $true
            $h = $null
            $stored = [string](Get-TPObjectField -Item $p -Key 'MaxDurationHours' -Default '')
            $n = 0
            if ($stored -match '^\d{1,5}$' -and [int]::TryParse($stored, [System.Globalization.NumberStyles]::None, [cultureinfo]::InvariantCulture, [ref]$n)) { $h = [double]$n }
        }
        if ($null -eq $h -or ($legacy -and $h -eq $limit)) { $unread += $label; continue }
        if ($h -gt $limit) { $over += "$label ($(& $fmt $h); limit $limit hours)"; continue }
        if ($isHigh) { $okHigh += $role } else { $okOther += $label }
    }
    $v = @(); $s = @(); $u = @()
    if ($sc.Scoped) {
        $seen = @(@($sc.Policies) | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'RoleName' -Default '') })
        $missingHigh = @($highImpact | Where-Object { $_ -notin $seen })
        if ($okHigh.Count -gt 0) { $v += "High-impact roles allowing activation for 4 hours or less (the set judged at 4 hours is Microsoft's minimum privileged set: $($highImpact -join ', ')): $((@($highImpact | Where-Object { $_ -in $okHigh })) -join ', ')." }
        if ($okOther.Count -gt 0) { $v += "$($okOther.Count) other privileged-role policy(ies) allow activation for 8 hours or less." }
        if ($missingHigh.Count -gt 0) { $u += "the activation duration of $($missingHigh -join ', '), because no PIM policy was mapped to the role." }
    } else {
        if ($okOther.Count -gt 0) { $v += "$($okOther.Count) PIM role policy(ies) allow activation for 8 hours or less." }
        $u += "whether the high-impact roles ($($highImpact -join ', ')) allow 4 hours or less, because the policy-to-role mapping was unavailable (every role policy was judged against 8 hours)."
    }
    if ($over.Count -gt 0) { $s += "$($over.Count) $(if ($sc.Scoped) { 'privileged-role' } else { 'PIM role' }) policy(ies) allow activation longer than their limit, so a compromised activation stays usable longer: $((@($over) | Select-Object -First 10) -join ', ')$(if ($over.Count -gt 10) { " and $($over.Count - 10) more" })." }
    if ($unread.Count -gt 0) { $u += "the maximum activation duration of $($unread.Count) policy(ies), because the value was not returned, could not be read, or (in a results file from before the full duration was read) equals the limit and may have hidden minutes: $((@($unread) | Select-Object -First 10) -join ', ')." }
    if (@($sc.Policies).Count -eq 0) { $u += 'any privileged-role PIM policy, because none was mapped to a privileged role.' }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $v -Shortfalls $s -NotEstablished $u `
        -CurrentValue "$(@($sc.Policies).Count) policy(ies): $($over.Count) over the limit, $($unread.Count) not read" -RequiredValue $required
}

# ── AAD-4.1 Guest Invite Permissions Restricted ───────────────────────────────
function Test-TPControlAADGuestInvite {
    [CmdletBinding()] param()
    $cid = 'AAD-4.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    if (-not $gov -or -not $gov.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Identity governance data not collected'; return
    }
    # A failed authorizationPolicy read defaulted to 'everyone' and scored a
    # Gap ("Anyone can invite guests") on tenants that restrict invitations.
    if (-not (Test-TPSectionCollected $gov 'ExternalCollab')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'ExternalCollab was not collected; not assessed.'
        return
    }
    $inviteFrom = [string](Get-TPNestedProperty -Object $gov -Path 'Data.ExternalCollab.AllowInvitesFrom' -Default '')
    if (-not $inviteFrom) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'The guest-invitation setting (allowInvitesFrom) was not returned; not assessed.'
        return
    }
    $secure     = @('adminsAndGuestInviters','admins','none')
    if ($inviteFrom -in $secure) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "Guest invitations restricted to: $inviteFrom"
    } elseif ($inviteFrom -eq 'adminsGuestInvitersAndAllMembers') {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit -Detail 'All members can invite guests — restrict to admins only.' -CurrentValue $inviteFrom -RequiredValue 'adminsAndGuestInviters or admins'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "Anyone can invite guest users ($inviteFrom). This allows uncontrolled external access provisioning." -CurrentValue $inviteFrom -RequiredValue 'adminsAndGuestInviters' -Remediation $ctrl.Remediation
    }
}

# ── AAD-4.2 External Collaboration Settings ───────────────────────────────────
function Test-TPControlAADExternalCollab {
    [CmdletBinding()] param()
    $cid = 'AAD-4.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    if (-not $gov -or -not $gov.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Identity governance data not collected'; return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $gov 'ExternalCollab')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'ExternalCollab was not collected; not assessed.'
        return
    }
    $collab = Get-TPNestedProperty -Object $gov -Path 'Data.ExternalCollab'
    # allowedToCreateTenants is the only judged setting (CIS 5.1.2.3). Only a
    # real boolean is a verdict: $null (not returned) or any other shape is
    # unknown, never the Microsoft default, and a string is never [bool]-cast.
    # blockMsolPowerShell is no longer scored: Microsoft retired the MSOnline
    # module (April-May 2025), so the setting no longer gates any access.
    $create = Get-TPNestedProperty -Object $collab -Path 'DefaultUserRolePermissions.AllowedToCreateTenants'
    if ($create -isnot [bool]) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'allowedToCreateTenants was not returned by the authorization policy; not assessed.'
    } elseif (-not $create) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'Non-admin users cannot create new tenants (allowedToCreateTenants = false).' -CurrentValue 'false' -RequiredValue 'false'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Users can create new tenants (allowedToCreateTenants = true).' -CurrentValue 'true' -RequiredValue 'false' -Remediation $ctrl.Remediation
    }
}

# ── AAD-4.3 B2B Guest Default Permissions Restricted ─────────────────────────
function Test-TPControlAADGuestPermissions {
    [CmdletBinding()] param()
    $cid = 'AAD-4.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    if (-not $gov -or -not $gov.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Identity governance data not collected'; return
    }
    # GuestUserRoleId: 10dae51f-b6af-4016-8d66-8c2a99b929b3 = Guest User (restricted)
    # 2af84b1e-32c8-42b7-82bc-daa82404023b = Guest User (very restricted, recommended)
    # bf6b3c49-c849-4f4c-b32d-... = Member user role (too permissive)
    # The control asks for the RESTRICTED Guest User role (2af84b1e). The
    # default Guest User role (10dae51f) is limited but still lets guests
    # enumerate groups and members. It is Microsoft's default — nothing was
    # configured — so it is a Gap (the not-configured rule), not half credit.
    $guestRoleId = [string]((Get-SafeProp (Get-SafeProp $gov.Data 'ExternalCollab') 'GuestUserRoleId') ?? '')
    if ($guestRoleId -eq '2af84b1e-32c8-42b7-82bc-daa82404023b') {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'Guests have the Restricted Guest User role: they can read only their own directory objects.'
    } elseif ($guestRoleId -eq '10dae51f-b6af-4016-8d66-8c2a99b929b3') {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Guests have the same access as members (guestUserRoleId 10dae51f-b6af-4016-8d66-8c2a99b929b3), the most permissive setting: a guest can enumerate every user, group and membership in the directory. Set guest user access to Restricted (2af84b1e-32c8-42b7-82bc-daa82404023b).' -CurrentValue "RoleId: $guestRoleId (same as members)" -RequiredValue 'Restricted Guest User role' -Remediation $ctrl.Remediation
    } elseif ($guestRoleId -eq 'a0b1b346-4d3e-4e8b-98f8-753987be4970') {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Guests have the default Guest User role (guestUserRoleId a0b1b346-4d3e-4e8b-98f8-753987be4970, limited access): a guest can read the properties and memberships of the users and groups it can see. Microsoft documents this as the default; the baseline wants Restricted (2af84b1e-32c8-42b7-82bc-daa82404023b), which limits a guest to its own objects.' -CurrentValue "RoleId: $guestRoleId (limited access, the default)" -RequiredValue 'Restricted Guest User role' -Remediation $ctrl.Remediation
    } elseif ([string]::IsNullOrEmpty($guestRoleId)) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Guest role ID not available in collected data'
    } else {
        # Only the three ids Microsoft documents are judged; a fourth is not read as
        # permissive or restrictive.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "Guest user access is set to role id $guestRoleId, which is not one of the three roles Microsoft documents (restricted, limited, same as members); not assessed." -CurrentValue "RoleId: $guestRoleId"
    }
}

# ── AAD-5.1 SSPR Enabled ──────────────────────────────────────────────────────
function Test-TPControlAADSSPR {
    [CmdletBinding()] param()
    $cid = 'AAD-5.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    # Microsoft Graph has no documented read of the tenant setting (None /
    # Selected / All; authorizationPolicy.allowedToUseSSPR is the ADMINISTRATOR
    # switch). userRegistrationDetails.isSsprEnabled is "whether the user is
    # allowed to perform self-service password reset by policy", so the verdict
    # is inferred from the per-user flags of member users who are not admins
    # (admins have their own SSPR policy; guests are out of scope), and the
    # Detail says so. Every caveat of the report goes into every Detail.
    $basis = 'Microsoft Graph has no documented read of the tenant SSPR setting (None, Selected or All), so this is inferred from each user''s isSsprEnabled flag in the authentication methods registration report, which lags by up to 36 hours and omits disabled users.'
    $users = Get-TPRawData -Key 'AAD-Users'
    if (-not $users -or -not $users.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'User data (AAD-Users) was not collected; not assessed.'; return
    }
    if (-not (Test-TPSectionCollected $users 'MFARegistration')) {
        $why = if ([string](Get-TPNestedProperty -Object $users -Path 'Data.MFARegistrationFailure' -Default '') -eq 'PremiumLicenseRequired') {
            ' Microsoft refused the registration report because the tenant has no Microsoft Entra ID P1 or P2 license, which the report requires.'
        } else { '' }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "The authentication methods registration report (userRegistrationDetails) was not collected; not assessed.$why"
        return
    }
    $rows = @(Get-TPNestedProperty -Object $users -Path 'Data.MFARegistration.RegistrationDetails' -Default @() | Where-Object { $null -ne $_ })
    # Judged only when a boolean came back. Absent means a results file from
    # before the flag, whose rows also lack isSsprEnabled and are not assessed
    # below, so an absent flag never turns into a pass.
    $truncFlag = Get-TPNestedProperty -Object $users -Path 'Data.MFARegistration.Truncated' -Default $null
    $truncated = $truncFlag -is [bool] -and $truncFlag
    # A row without the flag (or a results file from before this check) is
    # unknown, never "disabled".
    $flagRead = @($rows | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsSsprEnabled' -Default $null)) -is [bool] })
    if ($rows.Count -gt 0 -and $flagRead.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The registration report rows carry no isSsprEnabled flag (not returned, or a results file from before this check); not assessed.'
        return
    }
    $inScope = [System.Collections.Generic.List[object]]::new(); $unclassified = [System.Collections.Generic.List[object]]::new()
    $admins = 0; $guests = 0
    foreach ($r in $rows) {
        $type    = [string](Get-TPObjectField -Item $r -Key 'UserType' -Default '')
        $isAdmin = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'IsAdmin' -Default $null)
        if ($type -ieq 'guest') { $guests++ }
        elseif ($isAdmin -eq $true) { $admins++ }
        elseif ($type -ieq 'member' -and $isAdmin -eq $false) { $inScope.Add($r) }
        else { $unclassified.Add($r) }
    }
    $flagOf = { param($r) ConvertTo-TPTriStateBool (Get-TPObjectField -Item $r -Key 'IsSsprEnabled' -Default $null) }
    $enabled  = @($inScope | Where-Object { (& $flagOf $_) -eq $true })
    $disabled = @($inScope | Where-Object { (& $flagOf $_) -eq $false })
    $unknown  = @($inScope | Where-Object { (& $flagOf $_) -isnot [bool] })
    $registered = @($enabled | Where-Object { (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $_ -Key 'IsSsprRegistered' -Default $null)) -eq $true }).Count
    # Rows whose user type or admin flag was not returned could be member
    # non-admins: one not positively enabled blocks "every user", and one not
    # positively disabled blocks "no user".
    $unclassNotOn  = @($unclassified | Where-Object { (& $flagOf $_) -ne $true }).Count
    $unclassNotOff = @($unclassified | Where-Object { (& $flagOf $_) -ne $false }).Count
    $excluded = "$admins administrator(s) (a separate administrator SSPR policy applies) and $guests guest(s) are excluded."
    $unclassNote = if ($unclassified.Count) { " $($unclassified.Count) row(s) without a user type or admin flag could not be placed." } else { '' }
    $unknownNote = if ($unknown.Count) { " $($unknown.Count) in-scope user(s) have no isSsprEnabled flag." } else { '' }
    $truncNote   = if ($truncated) { ' The report was read only to the collector''s page cap, so it does not list every user.' } else { '' }
    $counts = "$($enabled.Count) of $($inScope.Count) member user(s) who are not administrators have SSPR enabled by policy ($registered of them have registered the methods it requires), $($disabled.Count) do not."
    $cv = "$($enabled.Count) of $($inScope.Count) member non-admin users SSPR-enabled"
    $rv = 'Self service password reset enabled = All (every member user)'
    if ($enabled.Count -gt 0 -and $disabled.Count -gt 0) {
        # Consistent with "Selected" covering a subset; a capped read still shows both.
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "SSPR is enabled for some member users but not all, consistent with the Selected setting covering a subset. $counts $excluded$unclassNote$unknownNote$truncNote $basis" `
            -CurrentValue $cv -RequiredValue $rv -Remediation $ctrl.Remediation
    } elseif ($inScope.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "The registration report lists no member user who is not an administrator, so SSPR coverage was not assessed. $excluded$unclassNote$truncNote $basis"
    } elseif ($truncated -or $unknown.Count -gt 0 -or ($disabled.Count -eq 0 -and $unclassNotOn -gt 0) -or ($enabled.Count -eq 0 -and $unclassNotOff -gt 0)) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Whether SSPR covers every member user was not established, so not assessed. $counts $excluded$unclassNote$unknownNote$truncNote $basis" -CurrentValue $cv
    } elseif ($disabled.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Every listed member user who is not an administrator has SSPR enabled by policy, consistent with the All setting (or Selected covering all of them; the report cannot tell the two apart). $counts $excluded $basis" `
            -CurrentValue $cv
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "No listed member user who is not an administrator has SSPR enabled by policy, consistent with the None setting (or Selected naming a group these users are not in). Password resets go through the helpdesk, the social-engineering target. $counts $excluded $basis" `
            -CurrentValue $cv -RequiredValue $rv -Remediation $ctrl.Remediation
    }
}

# ── AAD-5.2 SSPR Requires Multiple Auth Methods ───────────────────────────────
function Test-TPControlAADSSPRMethods {
    [CmdletBinding()] param()
    $cid = 'AAD-5.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    # The number of methods required to reset (1 or 2) lives in the legacy
    # SSPR policy, which has no supported read API; counting the methods
    # ENABLED in the authentication methods policy ("6 methods enabled")
    # answered a different question and passed tenants requiring one method.
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title "$($ctrl.Title) (Manual review required)" -FrameworkIds $cit `
        -Detail 'This control requires manual verification — the number of methods required to reset a password is not exposed by a supported read API. Check Entra ID > Protection > Password reset > Authentication methods (Number of methods required to reset = 2).'
}

# ── AAD-6.1 User App Registration Disabled ────────────────────────────────────
function Test-TPControlAADUserAppReg {
    [CmdletBinding()] param()
    $cid = 'AAD-6.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    if (-not $gov -or -not $gov.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Identity governance data not collected'; return
    }
    # The setting is collected in two places (identity governance and the
    # AAD-AuthPolicies authorization policy). A missing value used to default
    # to "users CAN register apps" and score a High Gap — on a live tenant
    # whose raw data showed AllowedToCreateApps = false. Read either source;
    # with neither, say so instead of guessing.
    $canCreateRaw = Get-TPNestedProperty -Object $gov -Path 'Data.ExternalCollab.DefaultUserRolePermissions.AllowedToCreateApps' -Default $null
    if ($null -eq $canCreateRaw) {
        $authPol = Get-TPRawData -Key 'AAD-AuthPolicies'
        $canCreateRaw = Get-TPNestedProperty -Object $authPol -Path 'Data.AuthorizationPolicy.DefaultUserRolePermissions.AllowedToCreateApps' -Default $null
    }
    # Only a real boolean is a verdict; [bool]'false' is $true.
    if ($canCreateRaw -isnot [bool]) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'The user app-registration setting (defaultUserRolePermissions.allowedToCreateApps) was not collected; not assessed.'; return
    }
    $canCreate = $canCreateRaw
    if (-not $canCreate) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'Users cannot register applications. Only admins can create app registrations.'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Any user can register applications. Malicious OAuth apps or accidental exposure of sensitive API permissions is possible.' -CurrentValue 'AllowedToCreateApps = $true' -RequiredValue 'AllowedToCreateApps = $false' -Remediation $ctrl.Remediation
    }
}

# ── AAD-6.4 Users Cannot Create Agent Identity Blueprints ───────────────────
function Test-TPControlAADAgentBlueprintCreation {
    [CmdletBinding()] param()
    $cid = 'AAD-6.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $auth = Get-TPRawData -Key 'AAD-AuthPolicies'
    if (-not $auth -or -not $auth.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'AAD-AuthPolicies collector did not run; not assessed.'; return
    }
    # Microsoft: by default users can create agent identity blueprints, and restricting
    # app registration (AAD-6.1) does not restrict them; "Users can create agent
    # blueprints" = No limits creation to administrators and the Agent ID Developer and
    # Agent ID Administrator roles. A blueprint's creator owns it and can create agent
    # identities from it without any Agent ID role.
    $status = Get-TPNestedProperty -Object $auth -Path 'Data.SectionStatus.AgentBlueprintCreation' -Default $null
    if ([string]$status -ne 'Collected') {
        $why = if ($null -eq $status) { 'was not read (a results file from before this check)' } else { "was not read (section $status)" }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "The agent blueprint creation setting $why; not assessed."; return
    }
    $allowed = Get-TPNestedProperty -Object $auth -Path 'Data.AgentBlueprintCreation' -Default $null
    if ($null -eq $allowed) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The tenant did not return defaultUserRolePermissions.allowedToCreateAgentIdentityBlueprints (Microsoft Graph beta authorization policy). Microsoft is rolling the setting out (no rollout date is published on an official Microsoft page), on by default; until the tenant returns it, check Entra ID > Users > User settings > Users can create agent blueprints by hand. Not assessed.'
    } elseif ($allowed -eq $false) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail 'Users cannot create agent identity blueprints: only administrators and holders of the Agent ID Developer or Agent ID Administrator role can.' -CurrentValue 'allowedToCreateAgentIdentityBlueprints = False'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'Any user can create an agent identity blueprint, becomes its owner, and can then create agent identities from it and give them credentials and permissions, outside the app-registration restriction.' `
            -CurrentValue 'allowedToCreateAgentIdentityBlueprints = True' -RequiredValue 'allowedToCreateAgentIdentityBlueprints = False (Users can create agent blueprints: No)' -Remediation $ctrl.Remediation
    }
}

# ── AAD-6.2 User Consent to Apps Restricted ───────────────────────────────────
function Test-TPControlAADUserConsent {
    [CmdletBinding()] param()
    $cid = 'AAD-6.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    if (-not $gov -or -not $gov.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Identity governance data not collected'; return
    }
    # Empty is not clean. A failed ExternalCollab sub-query leaves no consent
    # policies to inspect, and "no unrestricted consent policy found" then reads
    # as "user consent is restricted" — a false pass on the control that stops
    # consent phishing.
    if (-not (Test-TPSectionCollected $gov 'ExternalCollab')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'ExternalCollab was not collected; not assessed.'
        return
    }
    # Key presence, not the property helper: an empty list (no user consent
    # at all) would come back as $null and read as "not returned".
    $ec  = Get-TPNestedProperty -Object $gov -Path 'Data.ExternalCollab' -Default $null
    # Get-TPRuleList: $null when the field is absent or null (not returned),
    # @() for an empty list, which is a read answer.
    $raw = Get-TPRuleList -Item $ec -Key 'PermissionGrantPolicies'
    if ($null -eq $raw) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'The user-consent setting (permissionGrantPoliciesAssigned) was not returned, so it was not assessed.'
        return
    }
    # Get-TPUserConsentPolicyId: the prefix in any case, owned-resource entries left out.
    # Assigned directly: it hands back the list itself, and an empty list (no user consent) matters.
    $policyIds = Get-TPUserConsentPolicyId @($raw)
    $consentPolicies = @($policyIds | ForEach-Object { "ManagePermissionGrantsForSelf.$_" })
    # Microsoft's built-in user consent policies (Manage app consent policies, Learn); the
    # "microsoft-" id prefix is reserved for built-ins:
    #   microsoft-user-default-legacy        users can consent to ANY app permission.
    #   microsoft-user-default-low           verified publishers, low-impact permissions only.
    #   microsoft-user-default-recommended   the Microsoft-managed policy ("Let Microsoft manage your
    #                                        consent settings"), the default for new tenants: users can
    #                                        consent to any user-consentable delegated permission EXCEPT
    #                                        the file, site, mail, calendar, chat, online-meeting,
    #                                        contacts, tasks and people scopes Microsoft lists and the
    #                                        legacy mail-protocol scopes; Microsoft updates the list.
    #   microsoft-user-default-allow-consent-apps  companion policy, on by default: named mail clients
    #                                        (Apple Mail, Thunderbird, ...) may be consented for mail scopes.
    # Reading the managed policy as "custom" filed every new tenant as not assessed; it is a documented,
    # partial restriction and is judged as one. A custom policy (an id without the "microsoft-" prefix)
    # is judged from its condition sets (Get-TPConsentPolicyEquivalence): the same as the built-in low
    # policy passes, the same as legacy is a Gap, and anything else stays manual review. Another
    # Microsoft built-in assigned to users is not judged here and stays manual review too.
    $mailRx   = '^microsoft-user-(default-allow|allow-default)-consent-apps$'
    $legacy   = @($policyIds | Where-Object { $_ -eq 'microsoft-user-default-legacy' })
    $managed  = @($policyIds | Where-Object { $_ -eq 'microsoft-user-default-recommended' })
    $mailApps = @($policyIds | Where-Object { $_ -match $mailRx })
    $customIds    = Get-TPUserConsentPolicyId @($raw) -CustomOnly
    $builtInOther = @($policyIds | Where-Object { $_ -notin $customIds -and $_ -notmatch '^microsoft-user-default-(legacy|low|recommended)$' -and $_ -notmatch $mailRx })
    $mailNote = if ($mailApps.Count -gt 0) { " The companion mail-client policy ($($mailApps -join ', ')) also lets users consent to the mail clients Microsoft names (Apple Mail, Thunderbird and others) for mail scopes." } else { '' }

    # Custom policies, from the condition sets the collector read. Unread
    # definitions (section failed, or a results file from before the read)
    # are a collection gap, never a pass and never a Gap.
    $customLegacy = @(); $customLow = @(); $customReview = @(); $customUnread = @()
    if ($customIds.Count -gt 0) {
        $defsRead = Test-TPSectionCollected $gov 'PermissionGrantPolicyConditions'
        $defs = @(); $tenantId = ''
        if ($defsRead) {
            # Assigned, not wrapped in @(): Get-TPRuleList hands back the list itself.
            $defs = Get-TPRuleList -Item (Get-TPObjectField -Item $gov -Key 'Data' -Default $null) -Key 'PermissionGrantPolicyConditions'
            if ($null -eq $defs) { $defs = @() }
            # "Registered in your tenant" (the built-in low policy) needs this tenant's id; it comes
            # from the app-permissions collector's /organization read and is used only when it is a GUID.
            $appPerm = Get-TPRawData -Key 'AAD-AppPermissions'
            $tid = [string](Get-TPNestedProperty -Object $appPerm -Path 'Data.TenantId' -Default '')
            if ($tid -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { $tenantId = $tid }
        }
        foreach ($id in $customIds) {
            if (-not $defsRead) { $customUnread += $id; continue }
            $def = @($defs | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'Id' -Default '') -eq $id }) | Select-Object -First 1
            $j = Get-TPConsentPolicyEquivalence -Policy $def -TenantId $tenantId
            switch ($j.Kind) {
                'Legacy' { $customLegacy += $j }
                'Low'    { $customLow += $j }
                default  { $customReview += [ordered]@{ Id = $id; Summary = $j.Summary } }
            }
        }
    }

    # Expected state: users cannot consent freely (disabled, or limited to low-impact permissions from
    # verified publishers). The admin consent workflow is a different safeguard that AAD-6.3 owns; it is
    # shown here as related context and never decides this verdict, so one disabled workflow costs one
    # baseline failure (AAD-6.3), not two. A user needs only one assigned policy to approve a consent
    # ("each policy is evaluated separately"), so the most permissive one decides.
    $verified = @(); $short = @(); $unknown = @()
    $unrestricted = ($legacy.Count + $customLegacy.Count) -gt 0
    if ($consentPolicies.Count -eq 0) {
        $verified += 'Users cannot consent to applications (no user consent policy assigned).'
    } elseif ($unrestricted) {
        if ($legacy.Count -gt 0) {
            $short += 'Users can consent to any app permissions. Consent phishing attacks grant attacker apps access to mailbox, files, and contacts without admin awareness.'
        }
        foreach ($c in $customLegacy) {
            $short += "Custom permission grant policy $($c.Id) lets users consent to any delegated permission for any app, as the built-in microsoft-user-default-legacy policy does: an include condition set covers every permission (classification all), resource, client, client tenant and publisher without requiring a verified publisher, and no exclude condition set narrows delegated permissions.$(if ($c.CertifiedUnread) { ' Microsoft Graph v1.0 does not return certifiedClientApplicationsOnly (beta only), so a limit to Microsoft 365 certified apps was not read; users can consent to any permission for the apps it covers either way.' })"
        }
    } elseif ($customUnread.Count -gt 0 -or $customReview.Count -gt 0 -or $builtInOther.Count -gt 0) {
        if ($customUnread.Count -gt 0) {
            $why = if ($null -eq (Get-TPNestedProperty -Object $gov -Path 'Data.SectionStatus.PermissionGrantPolicyConditions' -Default $null)) { 'a results file from before this read' } else { "section $([string](Get-TPNestedProperty -Object $gov -Path 'Data.SectionStatus.PermissionGrantPolicyConditions' -Default ''))" }
            $unknown += "what user consent allows, because the condition sets of the custom permission grant policy ($($customUnread -join ', ')) were not read ($why)."
        }
        foreach ($r in $customReview) {
            $unknown += "what user consent allows under the custom permission grant policy $($r.Id), which matches neither the built-in low policy nor the legacy one and requires manual verification. Its condition sets: $($r.Summary)"
        }
        if ($builtInOther.Count -gt 0) {
            $unknown += "what user consent allows under the Microsoft built-in permission grant policy ($($builtInOther -join ', ')) assigned to users, which this check does not judge and requires manual verification."
        }
    } elseif ($managed.Count -gt 0) {
        # Partial on purpose: the managed policy is a real, Microsoft-maintained restriction (verified),
        # and still lets users consent to every other delegated permission from any publisher (shortfall).
        $verified += "The Microsoft-managed consent policy ($($managed -join ', ')) blocks user consent to the file, site, mail, calendar, chat, online-meeting, contacts, tasks and people scopes and the legacy mail-protocol scopes Microsoft lists.$mailNote"
        $short += 'Users can still consent to every other user-consentable delegated permission, from any publisher; the baseline expects user consent disabled, or limited to low-impact permissions from verified publishers.'
    } else {
        $builtInLow = @($policyIds | Where-Object { $_ -eq 'microsoft-user-default-low' })
        if ($builtInLow.Count -gt 0 -or $customLow.Count -eq 0) {
            $verified += "User consent is limited to low-impact permissions for apps from verified publishers ($($consentPolicies -join ', ')).$mailNote"
        }
        foreach ($c in $customLow) {
            $verified += "Custom permission grant policy $($c.Id) limits user consent to delegated permissions classified low impact, for apps from verified publishers or apps registered in this tenant, as the built-in microsoft-user-default-low policy does (every include condition set read).$(if ($builtInLow.Count -eq 0) { $mailNote })"
        }
    }
    $context = ''
    if (Test-TPSectionCollected $gov 'ConsentPolicy') {
        $wf = Get-TPNestedProperty -Object $gov -Path 'Data.ConsentPolicy.IsEnabled' -Default $null
        if ($wf -is [bool] -and $wf) { $context = 'the admin consent workflow is enabled (AAD-6.3).' }
        elseif ($wf -is [bool]) { $context = 'the admin consent workflow is disabled, so users who need an app have no approval path (scored under AAD-6.3).' }
    }
    # Unrestricted consent is a Gap outright; the Microsoft-managed policy's shortfall sits beside a
    # verified restriction and takes the helper's Partial.
    $shortfallState = if ($managed.Count -gt 0 -and -not $unrestricted) { 'Auto' } else { 'Gap' }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $verified -Shortfalls $short -NotEstablished $unknown `
        -ShortfallState $shortfallState -Context $context `
        -CurrentValue $(if ($consentPolicies.Count) { $consentPolicies -join ', ' } else { 'No user consent policy assigned' }) `
        -RequiredValue 'User consent disabled, or limited to low-impact permissions from verified publishers'
}

# One custom permission grant policy (AAD-6.2) compared with the two built-ins
# whose meaning Learn documents. A consent matches a policy when it matches at
# least one include condition set and no exclude condition set; within a set,
# every condition must hold (permissionGrantPolicy and
# permissionGrantConditionSet resources, Graph v1.0).
#   Legacy  an include set allows any delegated permission (permissions all,
#           classification all, resource any) for any client (client ids,
#           client tenants and publishers all, verified publisher not
#           required), and every exclude set is about application
#           permissions, so none narrows delegated consent.
#   Low     every include set is delegated, classification low, and limited
#           to verified publishers or to clients registered in this tenant
#           (the built-in low policy: "apps from verified publishers and apps
#           that are registered in your tenant"); exclude sets only narrow it.
#   Review  anything else, including definitions not returned.
# A list or flag Graph did not return is unknown, never its documented
# default. certifiedClientApplicationsOnly is beta only: absent is unknown and
# does not stop the Legacy match (any permission is allowed either way); a
# positive true does (the clients are then limited) and leaves the policy for
# review.
function Get-TPConsentPolicyEquivalence {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] [object] $Policy,
        [AllowEmptyString()] [string] $TenantId = ''
    )
    Set-StrictMode -Version Latest
    $id  = [string](Get-TPObjectField -Item $Policy -Key 'Id' -Default '')
    $out = [ordered]@{ Id = $id; Kind = 'Review'; CertifiedUnread = $false; Summary = '' }
    if ($null -eq $Policy) { $out.Summary = 'its definition was not returned by the permission grant policy list.'; return $out }
    $inc = Get-TPRuleList -Item $Policy -Key 'Includes'
    $exc = Get-TPRuleList -Item $Policy -Key 'Excludes'
    $out.Summary = Get-TPConsentConditionSummary -Includes $inc -Excludes $exc -TenantId $TenantId
    if ($null -eq $inc -or @($inc).Count -eq 0) { return $out }

    $delegated = @('delegated', 'delegatedUserConsentable')
    $str  = { param($set, $k) [string](Get-TPObjectField -Item $set -Key $k -Default '') }
    $flag = { param($set, $k) $v = Get-TPObjectField -Item $set -Key $k -Default $null; if ($v -is [bool]) { $v } else { $null } }
    $all  = { param($set, $k) $v = Get-TPRuleList -Item $set -Key $k; $null -ne $v -and @($v).Count -eq 1 -and [string]@($v)[0] -eq 'all' }

    $wide = @(@($inc) | Where-Object {
        (& $str $_ 'PermissionType') -in $delegated -and (& $str $_ 'PermissionClassification') -eq 'all' -and
        (& $all $_ 'Permissions') -and (& $str $_ 'ResourceApplication') -eq 'any' -and
        (& $all $_ 'ClientApplicationIds') -and (& $all $_ 'ClientApplicationTenantIds') -and (& $all $_ 'ClientApplicationPublisherIds') -and
        ((& $flag $_ 'ClientApplicationsFromVerifiedPublisherOnly') -eq $false) -and
        ((& $flag $_ 'CertifiedClientApplicationsOnly') -ne $true)
    })
    # $null -eq $exc: the exclude sets were not returned, so nothing is known about what they remove.
    $narrowing = if ($null -eq $exc) { -1 } else { @(@($exc) | Where-Object { (& $str $_ 'PermissionType') -ne 'application' }).Count }
    if ($wide.Count -gt 0 -and $narrowing -eq 0) {
        $out.Kind = 'Legacy'
        $out.CertifiedUnread = @($wide | Where-Object { $null -eq (& $flag $_ 'CertifiedClientApplicationsOnly') }).Count -gt 0
        return $out
    }

    $low = @(@($inc) | Where-Object {
        $tids = Get-TPRuleList -Item $_ -Key 'ClientApplicationTenantIds'
        $inTenant = [bool]($TenantId -and $null -ne $tids -and @($tids).Count -gt 0 -and @(@($tids) | Where-Object { [string]$_ -ne $TenantId }).Count -eq 0)
        (& $str $_ 'PermissionType') -in $delegated -and (& $str $_ 'PermissionClassification') -eq 'low' -and
        (((& $flag $_ 'ClientApplicationsFromVerifiedPublisherOnly') -eq $true) -or $inTenant)
    })
    if ($low.Count -eq @($inc).Count) { $out.Kind = 'Low' }
    return $out
}

# A short readable account of a custom policy's condition sets, for the
# manual-review detail of AAD-6.2. Lists of ids are counted, not printed.
function Get-TPConsentConditionSummary {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [object[]] $Includes,
        [AllowNull()] [object[]] $Excludes,
        [AllowEmptyString()] [string] $TenantId = ''
    )
    Set-StrictMode -Version Latest
    $list = { param($set, $k)
        $v = Get-TPRuleList -Item $set -Key $k
        if ($null -eq $v) { 'not returned' }
        elseif (@($v).Count -eq 0) { 'none' }
        elseif (@($v).Count -eq 1 -and [string]@($v)[0] -eq 'all') { 'all' }
        elseif ($k -eq 'ClientApplicationTenantIds' -and $TenantId -and @(@($v) | Where-Object { [string]$_ -ne $TenantId }).Count -eq 0) { 'this tenant' }
        else { "$(@($v).Count) listed" } }
    $one = { param($set)
        $pt = [string](Get-TPObjectField -Item $set -Key 'PermissionType' -Default '')
        $cl = [string](Get-TPObjectField -Item $set -Key 'PermissionClassification' -Default '')
        $ra = [string](Get-TPObjectField -Item $set -Key 'ResourceApplication' -Default '')
        $vp = Get-TPObjectField -Item $set -Key 'ClientApplicationsFromVerifiedPublisherOnly' -Default $null
        $raTxt = if (-not $ra) { 'not returned' } elseif ($ra -eq 'any') { 'any' } else { 'one API' }
        $vpTxt = if ($vp -is [bool]) { if ($vp) { 'yes' } else { 'no' } } else { 'not returned' }
        "$(if ($pt) { $pt } else { 'type not returned' }) (classification $(if ($cl) { $cl } else { 'not returned' }); permissions $(& $list $set 'Permissions'); resource $raTxt; clients $(& $list $set 'ClientApplicationIds'); client tenants $(& $list $set 'ClientApplicationTenantIds'); publishers $(& $list $set 'ClientApplicationPublisherIds'); verified publishers only $vpTxt)" }
    $side = { param($sets, $label)
        if ($null -eq $sets) { return "$label not returned" }
        $a = @($sets)
        if ($a.Count -eq 0) { return "$label none" }
        $shown = @($a | Select-Object -First 3 | ForEach-Object { & $one $_ })
        $more = if ($a.Count -gt 3) { "; and $($a.Count - 3) more" } else { '' }
        "$label $($shown -join '; ')$more" }
    return "$(& $side $Includes 'includes'). $(& $side $Excludes 'excludes')."
}

# ── AAD-6.3 Admin Consent Workflow Enabled ────────────────────────────────────
function Test-TPControlAADAdminConsentWorkflow {
    [CmdletBinding()] param()
    $cid = 'AAD-6.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    if (-not $gov -or -not $gov.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Identity governance data not collected'; return
    }
    # A failed adminConsentRequestPolicy read (403) left IsEnabled at its
    # $false default and scored "admin consent workflow disabled".
    if (-not (Test-TPSectionCollected $gov 'ConsentPolicy')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'ConsentPolicy was not collected; not assessed.'
        return
    }
    # Judged only when Graph returned a boolean: an omitted isEnabled is unknown.
    $consentEnabled = Get-TPNestedProperty -Object $gov -Path 'Data.ConsentPolicy.IsEnabled' -Default $null
    if ($consentEnabled -isnot [bool]) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'adminConsentRequestPolicy did not return isEnabled; not assessed.'
        return
    }
    if ($consentEnabled) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail 'Admin consent workflow enabled — users can request app access via approval process.'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Admin consent workflow disabled. Users who need app access have no path to request it — may bypass controls or use unmanaged alternatives.' -Remediation $ctrl.Remediation
    }
}

# ── AAD-7.1 Password Protection Lockout Configured ───────────────────────────
function Test-TPControlAADPasswordProtection {
    [CmdletBinding()] param()
    $cid = 'AAD-7.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $auth = Get-TPRawData -Key 'AAD-AuthPolicies'
    if (-not $auth -or -not $auth.Success -or -not $auth.Data['PasswordProtection']) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Password protection data not collected (the Password Rule Settings read from /v1.0/groupSettings failed or did not run).'; return
    }
    # CIS 5.2.3.8: a lockout threshold of 10 or fewer failed attempts. The
    # lockout duration (5.2.3.9) is AAD-7.3's and shows here as context only, so
    # one setting never costs two baseline failures. The collector stores
    # Microsoft's template defaults (10 and 60) when the setting was never
    # customized, and $null for a value that was present but not a whole number.
    $pp = $auth.Data['PasswordProtection']
    $lockout  = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $pp -Key 'LockoutThreshold' -Default $null)
    $duration = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $pp -Key 'LockoutDurationSeconds' -Default $null)
    $v = @(); $sf = @(); $ne = @()
    if ($null -eq $lockout) { $ne += 'the lockout threshold was not read as a number.' }
    elseif ($lockout -le 10) { $v += "Lockout threshold: $lockout failed attempts (10 or fewer)." }
    else { $sf += "Lockout threshold is $lockout failed attempts; it must be 10 or fewer to limit the brute-force window." }
    $ctx = if ($null -ne $duration) { "lockout duration $duration seconds (AAD-7.3)." } else { 'lockout duration not read (AAD-7.3).' }
    $tTxt = if ($null -ne $lockout) { "$lockout" } else { 'not read' }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $v -Shortfalls $sf -NotEstablished $ne -Context $ctx `
        -CurrentValue "LockoutThreshold = $tTxt" -RequiredValue 'Lockout threshold 10 or fewer failed attempts'
}

# Parses a Password Rule Settings number: an int from the collector, or a
# string of ASCII digits from an older results file; anything else is $null.
function ConvertTo-TPWholeNumber {
    [CmdletBinding()]
    param([AllowNull()] $Value)
    if ($Value -is [int] -or $Value -is [long]) { return [long]$Value }
    $n = [long]0
    if ($null -ne $Value -and ([string]$Value) -cmatch '\A[0-9]{1,10}\z' -and [long]::TryParse([string]$Value, [ref]$n)) { return $n }
    return $null
}

# ── AAD-7.3 Smart Lockout Duration at Least 60 Seconds ───────────────────────
function Test-TPControlAADLockoutDuration {
    [CmdletBinding()] param()
    $cid = 'AAD-7.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $auth = Get-TPRawData -Key 'AAD-AuthPolicies'
    if (-not $auth -or -not $auth.Success -or -not $auth.Data['PasswordProtection']) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Password protection data not collected (the Password Rule Settings read from /v1.0/groupSettings failed or did not run).'; return
    }
    # CIS 5.2.3.9: lockout duration of at least 60 seconds (Microsoft's
    # default). An absent value in an instantiated setting, or a setting never
    # created, is that default in effect.
    $duration = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $auth.Data['PasswordProtection'] -Key 'LockoutDurationSeconds' -Default $null)
    if ($null -eq $duration) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'The lockout duration was not read as a whole number of seconds; not assessed.'
    } elseif ($duration -ge 60) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Smart lockout holds an account for $duration seconds after the lockout threshold is reached (at least 60)." -CurrentValue "LockoutDurationInSeconds = $duration"
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "Smart lockout holds an account for only $duration seconds; at least 60 is required, so an attacker can resume guessing almost at once." `
            -CurrentValue "LockoutDurationInSeconds = $duration" -RequiredValue 'Lockout duration at least 60 seconds' -Remediation $ctrl.Remediation
    }
}

# ── AAD-7.4 Custom Banned Password List Enforced ─────────────────────────────
function Test-TPControlAADBannedPasswords {
    [CmdletBinding()] param()
    $cid = 'AAD-7.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $auth = Get-TPRawData -Key 'AAD-AuthPolicies'
    if (-not $auth -or -not $auth.Success -or -not $auth.Data['PasswordProtection']) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Password protection data not collected (the Password Rule Settings read from /v1.0/groupSettings failed or did not run).'; return
    }
    # CIS 5.2.3.2: enforcement of the custom list on, and the list holding
    # entries. The entries themselves are never collected, only their count
    # (BannedPasswordCount; an older results file carries only whether the list
    # was non-empty).
    $pp = $auth.Data['PasswordProtection']
    $enforced = Get-TPObjectField -Item $pp -Key 'EnableBannedPasswordCheck' -Default $null
    $count = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $pp -Key 'BannedPasswordCount' -Default $null)
    $present = Get-TPObjectField -Item $pp -Key 'BannedPasswordListPresent' -Default $null
    $v = @(); $sf = @(); $ne = @()
    if ($enforced -eq $true) { $v += 'Enforce custom list is on.' }
    elseif ($enforced -eq $false) { $sf += 'Enforce custom list is off, so the custom banned passwords are not applied.' }
    else { $ne += 'whether the custom list is enforced was not read.' }
    if ($null -ne $count) {
        if ($count -gt 0) { $v += "The custom banned password list holds $count entries." } else { $sf += 'The custom banned password list is empty.' }
    } elseif ($present -eq $true) { $v += 'The custom banned password list holds entries.' }
    elseif ($present -eq $false) { $sf += 'The custom banned password list is empty.' }
    else { $ne += 'whether the custom list holds entries was not read.' }
    $cv = "EnableBannedPasswordCheck = $(if ($null -eq $enforced) { 'not read' } else { $enforced }); entries = $(if ($null -ne $count) { $count } elseif ($null -ne $present) { if ($present) { 'some' } else { 0 } } else { 'not read' })"
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $v -Shortfalls $sf -NotEstablished $ne `
        -CurrentValue $cv -RequiredValue 'Enforce custom list on, with the organization''s own terms in the list'
}

# ── AAD-7.5 Passwords Set to Never Expire ────────────────────────────────────
function Test-TPControlAADPasswordExpiry {
    [CmdletBinding()] param()
    $cid = 'AAD-7.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $auth = Get-TPRawData -Key 'AAD-AuthPolicies'
    if (-not $auth -or -not $auth.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'AAD-AuthPolicies collector did not run; not assessed.'; return
    }
    # The Domains section is new: an older results file has no status for it and
    # no list, and must not read as "no domains, nothing expires".
    $status = Get-TPNestedProperty -Object $auth -Path 'Data.SectionStatus.Domains' -Default $null
    if ([string]$status -ne 'Collected') {
        $why = if ($null -eq $status) { 'were not read (a results file from before this check)' } else { "were not read (section $status)" }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "Domain password validity periods $why; not assessed."; return
    }
    # CIS 1.3.1: every domain's passwordValidityPeriodInDays is 2147483647
    # ("never expire"). Microsoft: an unset value means the 90-day default.
    # Unverified domains cannot be used to sign in and are not judged.
    $never = 2147483647
    $doms = @(@(Get-TPNestedProperty -Object $auth -Path 'Data.Domains' -Default @()) | Where-Object { $null -ne $_ -and (Get-TPObjectField -Item $_ -Key 'IsVerified' -Default $null) -eq $true })
    if ($doms.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'No verified domain was returned; not assessed.'; return
    }
    $ok = @(); $bad = @(); $unk = @(); $fed = @()
    foreach ($d in $doms) {
        $id = [string](Get-TPObjectField -Item $d -Key 'Id' -Default '')
        if ([string](Get-TPObjectField -Item $d -Key 'AuthenticationType' -Default '') -eq 'Federated') { $fed += $id }
        $set = Get-TPObjectField -Item $d -Key 'PasswordValiditySet' -Default $null
        $days = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $d -Key 'PasswordValidityPeriodInDays' -Default $null)
        if ($null -ne $days -and $days -eq $never) { $ok += $id }
        elseif ($null -ne $days) { $bad += "$id ($days days)" }
        elseif ($set -eq $false) { $bad += "$id (not set: Microsoft's 90-day default)" }
        else { $unk += $id }
    }
    $v = @(); $sf = @(); $ne = @()
    if ($ok.Count)  { $v  += "Passwords never expire on $($ok.Count) verified domain(s): $(@($ok | Select-Object -First 5) -join ', ')$(if ($ok.Count -gt 5) { ", and $($ok.Count - 5) more" })." }
    if ($bad.Count) { $sf += "Passwords expire on $($bad.Count) verified domain(s): $(@($bad | Select-Object -First 5) -join ', ')$(if ($bad.Count -gt 5) { ", and $($bad.Count - 5) more" }). Forced periodic changes push users to predictable patterns (NIST SP 800-63B)." }
    if ($unk.Count) { $ne += "the password validity period of $($unk -join ', ') was not read as a number." }
    $ctx = if ($fed.Count) { "federated domain(s) $($fed -join ', ') take their password policy from the federation provider, which this check does not read." } else { '' }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $v -Shortfalls $sf -NotEstablished $ne -Context $ctx `
        -CurrentValue "$($ok.Count) of $($doms.Count) verified domain(s) set to never expire" -RequiredValue 'passwordValidityPeriodInDays = 2147483647 (never expire) on every verified domain'
}

# ── AAD-7.2 Break-Glass Accounts Configured ───────────────────────────────────
function Test-TPControlAADBreakGlass {
    [CmdletBinding()] param()
    $cid = 'AAD-7.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    if (-not $gov -or -not $gov.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Identity governance data not collected'; return
    }
    # Security Defaults cannot be scoped, so an administrator cannot exclude
    # any account from it, and this control recognizes break-glass accounts
    # only by CA exclusion — never credit for a stale CAExcluded, and never
    # the "if CA policies break" Gap. What the role data CAN prove still
    # decides: Microsoft recommends two cloud-only emergency access accounts
    # PERMANENTLY assigned Global Administrator, so with fewer than two
    # permanent Global Administrator assignments on accounts not marked as
    # synchronized, the recommendation is provably unmet (a Gap). Only with
    # two or more such candidates does the answer turn on which accounts they
    # are, and the finding says that requires manual verification
    # (Get-TPAssessmentScope files it for manual review). Runs before the
    # BreakGlassIndicators gate, which reads NotRun whenever the CA read
    # failed.
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        $sdBg = @{ ControlId = $cid; Category = $ctrl.Category; Title = $ctrl.Title; FrameworkIds = $cit }
        $noExclusion = "It cannot be scoped or customized (Microsoft: 'No customization (on or off)'), so an administrator cannot exclude any account from it (its only exclusion is Microsoft's automatic one for directory synchronization accounts), and this control recognizes emergency access (break-glass) accounts only by their exclusion from Conditional Access policies in force."
        $verify = "confirm they exist, that their credentials are held offline, and that each has an MFA method registered, because Security Defaults requires Global Administrators to complete MFA at every sign-in"
        if (-not (Test-TPSectionCollected $gov 'BreakGlassIndicators')) {
            Add-TPSecurityDefaultsFinding @sdBg -State 'NotApplicable' `
                -Detail "$noExclusion Microsoft recommends two cloud-only emergency access accounts permanently assigned Global Administrator; the Global Administrator list this check reads (BreakGlassIndicators) was not collected, so whether they exist was not assessed." `
                -RequiredValue 'Two cloud-only emergency access Global Administrator accounts, permanently assigned (confirm manually while Security Defaults is on)'
            return
        }
        $all = @(@(Get-TPNestedProperty -Object $gov -Path 'Data.BreakGlassIndicators' -Default @()) | Where-Object { $null -ne $_ })
        if ($all.Count -eq 0) {
            Add-TPSecurityDefaultsFinding @sdBg -State 'NotApplicable' -Detail 'No Global Administrator accounts were found to evaluate.'
            return
        }
        # Synced is OnPremisesSyncEnabled -eq $true, so $null (Graph's
        # never-synchronized value, or a value not read) is a candidate: the
        # prose says "not marked as synchronized", what was read. Source is
        # 'permanent' or 'eligible' (the collector defaults a missing one to
        # 'permanent'); a PIM-eligible Global Administrator is not the
        # permanently assigned account Microsoft recommends.
        $seen = [System.Collections.Generic.HashSet[string]]::new()
        $cand = @($all | Where-Object {
            (Get-TPObjectField -Item $_ -Key 'Synced' -Default $false) -ne $true -and
            [string](Get-TPObjectField -Item $_ -Key 'Source' -Default 'permanent') -eq 'permanent'
        } | Where-Object {
            $k = [string](Get-TPObjectField -Item $_ -Key 'PrincipalId' -Default '')
            if (-not $k) { $k = [string](Get-TPObjectField -Item $_ -Key 'UPN' -Default ([guid]::NewGuid().ToString())) }
            $seen.Add($k)
        })
        $syncedN   = @($all | Where-Object { (Get-TPObjectField -Item $_ -Key 'Synced' -Default $false) -eq $true }).Count
        $eligibleN = @($all | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'Source' -Default 'permanent') -ne 'permanent' }).Count
        $names = @($cand | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '') } | Where-Object { $_ }) -join ', '
        $read  = "$($all.Count) Global Administrator assignment(s) were read ($syncedN on accounts marked as synchronized from on-premises, $eligibleN PIM-eligible)"
        $current = "Permanent Global Administrator assignments on accounts not marked as synchronized from on-premises: $($cand.Count)$(if ($names) { " ($names)" })"
        $required = 'Two cloud-only emergency access Global Administrator accounts, permanently assigned'
        $bgFix = 'Keep two cloud-only emergency access accounts permanently assigned Global Administrator (create whichever are missing), and register a passwordless method for each: a passkey (FIDO2), recommended, or certificate-based authentication, which satisfies the MFA Security Defaults requires of Global Administrators at every sign-in; keep the keys in separate secure locations. When Conditional Access replaces Security Defaults, exclude both from every policy that would otherwise reach them, and monitor their sign-ins.'
        if ($cand.Count -eq 0) {
            Add-TPSecurityDefaultsFinding @sdBg -State 'Gap' -Severity $ctrl.Severity `
                -Detail "$read, and none is a permanent assignment on an account not marked as synchronized from on-premises. Microsoft recommends two cloud-only emergency access accounts permanently assigned Global Administrator, so no emergency access account of the recommended kind exists." `
                -CurrentValue $current -RequiredValue $required -Remediation $bgFix
        } elseif ($cand.Count -eq 1) {
            Add-TPSecurityDefaultsFinding @sdBg -State 'Gap' -Severity $ctrl.Severity `
                -Detail "$read, and only one is a permanent assignment on an account not marked as synchronized from on-premises. Microsoft recommends two cloud-only emergency access accounts permanently assigned Global Administrator, so the two-account recommendation is not met. Whether this one account is kept as an emergency access account could not be determined, because Security Defaults offers no exclusion to recognize it by." `
                -CurrentValue $current -RequiredValue $required -Remediation $bgFix
        } else {
            Add-TPSecurityDefaultsFinding @sdBg -State 'NotApplicable' `
                -Detail "$noExclusion Microsoft recommends two cloud-only emergency access accounts permanently assigned Global Administrator. $($cand.Count) permanent Global Administrator assignment(s) are on accounts not marked as synchronized from on-premises; whether two of them are emergency access accounts requires manual verification: $verify." `
                -CurrentValue $current -RequiredValue "$required (confirm manually while Security Defaults is on)"
        }
        return
    }
    # Without the CA data the exclusion check never ran (NotRun): every
    # CAExcluded is a default $false, and reading that as "no break-glass
    # accounts" was a false Gap.
    if (-not (Test-TPSectionCollected $gov 'BreakGlassIndicators')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'BreakGlassIndicators was not collected (role or Conditional Access data missing); not assessed.'
        return
    }
    # Get-TPBreakGlassAccounts is the one definition AAD-10.3 and the
    # detection-rule match also use.
    $bgAccounts = @(Get-TPBreakGlassAccounts -Indicators $gov.Data['BreakGlassIndicators'])
    $unknownBg  = @($gov.Data['BreakGlassIndicators'] | Where-Object { $null -eq $_.CAExcluded -and -not $_.Synced })
    $allGAs     = @($gov.Data['BreakGlassIndicators'])
    # The requirement is unchanged: excluded from EVERY enabled Conditional
    # Access policy that reaches the account (Microsoft: policies that block or
    # restrict sign-in; report-only ones are not counted). What is new is
    # naming. A cloud-only GA excluded from every policy with a grant control
    # but still reached by session-only policies is a CANDIDATE: probably the
    # break-glass account, with named policies left to exclude. A GA still
    # reached by one or two grant policies is named the same way. Older
    # results carry neither list and add nothing.
    $nameOf = { param($a) "$([string](Get-TPObjectField -Item $a -Key 'DisplayName' -Default '')) ($([string](Get-TPObjectField -Item $a -Key 'UPN' -Default '')))" }
    $quote  = { param($list) (@($list | ForEach-Object { "'$_'" })) -join ', ' }
    $candidates = @($allGAs | Where-Object { $_.CAExcluded -eq $false -and -not $_.Synced -and (Get-TPObjectField -Item $_ -Key 'BlockingExcluded' -Default $false) -eq $true })
    $candidateNotes = @($candidates | ForEach-Object {
        $left = @(@(Get-TPObjectField -Item $_ -Key 'NotExcludedFrom' -Default @()) | Where-Object { $_ })
        "$(& $nameOf $_) is excluded from every policy with a grant control but is still reached by $(& $quote $left) (session controls only)"
    })
    $nearMiss = @($allGAs | Where-Object { $_.CAExcluded -eq $false -and -not $_.Synced -and (Get-TPObjectField -Item $_ -Key 'BlockingExcluded' -Default $false) -ne $true } | ForEach-Object {
        $left = @(@(Get-TPObjectField -Item $_ -Key 'NotExcludedFrom' -Default @()) | Where-Object { $_ })
        if ($left.Count -ge 1 -and $left.Count -le 2) { "$(& $nameOf $_) is still reached by $(& $quote $left)" }
    })
    $notes = @($candidateNotes) + @($nearMiss)
    $nearNote = if ($notes.Count -gt 0) { " Not excluded from every enabled policy: $($notes -join '; '). Microsoft recommends excluding emergency access accounts from policies that block or restrict sign-in; exclude these accounts from the named policies too." } else { '' }
    if ($bgAccounts.Count -lt 2 -and $unknownBg.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail "$($unknownBg.Count) Global Administrator account(s) may be excluded through a group whose membership could not be read, so break-glass coverage was not assessed."
    } elseif ($bgAccounts.Count -ge 2) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "$($bgAccounts.Count) cloud-only GA account(s) are excluded from every enabled Conditional Access policy that reaches them, consistent with the break-glass pattern."
    } elseif ($bgAccounts.Count -eq 1) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit -Detail "Only one cloud-only GA is excluded from every enabled Conditional Access policy that reaches it. Best practice is two break-glass accounts for redundancy.$nearNote" -CurrentValue '1 break-glass account' -RequiredValue '2 break-glass accounts'
    } elseif ($candidates.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit -Detail "No cloud-only GA is excluded from every enabled Conditional Access policy, but $($candidates.Count) is excluded from every policy that can deny sign-in through a grant control.$nearNote" -CurrentValue "$($candidates.Count) candidate break-glass account(s), still reached by session-only policies" -RequiredValue '2 break-glass accounts excluded from every enabled policy' -Remediation $ctrl.Remediation
    } elseif ($allGAs.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "No cloud-only GA account is excluded from every enabled Conditional Access policy that reaches it, so a misconfigured policy could leave no emergency access path to the tenant.$nearNote" -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'No GA accounts found to evaluate'
    }
}

# ── AAD-8.1 PIM Alerts Configured ────────────────────────────────────────────
# Judges the four PIM security alerts for Microsoft Entra roles that the
# control names (Get-TPPIMAlertCatalog, RequiredByAAD81) by their alert
# configuration's isEnabled, read from beta
# /identityGovernance/roleManagementAlerts/alertConfigurations:
#   Satisfied     the read completed and all four are present and enabled.
#   Partial       all four present with a known state, some enabled, some not.
#   Gap           all four present and disabled.
#   NotApplicable PIM not available, or whether it is available not recorded;
#                 the read failed or never ran (a 403 names
#                 RoleManagementAlert.Read.Directory); an older results file;
#                 any of the four missing or with no boolean isEnabled; a
#                 truncated read with all four enabled; or PIM's own
#                 invalid-license alert active, which says PIM is not licensed
#                 to raise the others.
# The alert states (beta /alerts: isActive, incidentCount) are reported, never
# judged: an active alert is a finding of PIM's, not of this control.
function Test-TPControlAADPIMAlerts {
    [CmdletBinding()] param()
    $cid = 'AAD-8.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pim = Get-TPRawData -Key 'AAD-PIMSchedules'
    # Graph said the tenant holds no PIM license: not scored, before any other read.
    if (Add-TPPIMNotLicensedFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Raw $pim -Feature 'PIM security alerts') { return }
    # Absent, unread or a failed probe means unknown, never "PIM not
    # available" (Get-TPPIMAvailability).
    $pimAvailability = Get-TPPIMAvailability -Raw $pim
    if ($pimAvailability -ne 'Available') {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit -Detail (Get-TPPIMAvailabilityDetail -Availability $pimAvailability); return
    }
    $perm   = 'RoleManagementAlert.Read.Directory'
    $common = @{ Category = $ctrl.Category; Title = $ctrl.Title; FrameworkIds = $cit }
    $catalog = @(Get-TPPIMAlertCatalog)
    $nameOf  = { param($type) $hit = @($catalog | Where-Object { $_.AlertType -eq $type }) | Select-Object -First 1; if ($hit) { [string]$hit.PortalName } else { $type } }

    # What a section's read established: Collected, Truncated, '' (a results
    # file from before the read, which has no such section) or a failure.
    $stateOf = {
        param($section)
        $s = [string](Get-TPNestedProperty -Object $pim -Path "Data.SectionStatus.$section" -Default '')
        if (-not $s -and (Test-TPSectionCollected $pim $section)) { $s = 'Collected' }
        $s
    }
    $whyNot = {
        param($section, $source, $state)
        if (-not $state) { return "$section was not read: this results file predates the PIM alert read; not assessed." }
        if ($state -eq 'Failed' -and (Test-TPGraphScopeMissing -Scope $perm)) { return (Get-TPConsentMissingDetail -Scope $perm) }
        Get-TPSectionNotCollectedDetail -Raw $pim -Section $section -CollectorSource $source
    }

    # Alert states, for the Detail. Read separately; a failure here does not
    # block the verdict on the configurations.
    $alertState = & $stateOf 'PIMAlerts'
    $alerts = @()
    $alertNote = ''
    if ($alertState -in @('Collected', 'Truncated')) {
        $alerts = @(@(Get-TPNestedProperty -Object $pim -Path 'Data.PIMAlerts' -Default @()) | Where-Object { $null -ne $_ })
        $activeRows = @($alerts | Where-Object { (Get-TPObjectField -Item $_ -Key 'IsActive' -Default $null) -eq $true })
        $activeText = @($activeRows | ForEach-Object {
            $n = Get-TPObjectField -Item $_ -Key 'IncidentCount' -Default $null
            $label = & $nameOf ([string](Get-TPObjectField -Item $_ -Key 'AlertType' -Default ''))
            if (-not $label) { $label = 'an alert this assessment does not recognize' }
            if ($null -ne $n) { "$label ($n incident(s))" } else { "$label (incident count not returned)" }
        })
        $alertNote = if ($activeText.Count -gt 0) { " Active PIM alerts: $($activeText -join '; ')." }
                     else { " No PIM alert is active$(if ($alertState -eq 'Truncated') { ' on the pages read (the alert list was cut at the page cap)' })." }
        # PIM's own license alert: while it is active, PIM says the tenant is
        # not licensed for the alerts this control judges.
        $invalid = @($activeRows | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'AlertType' -Default '') -eq 'InvalidLicenseAlert' })
        if ($invalid.Count -gt 0) {
            Add-TPFinding -ControlId $cid @common -State 'NotApplicable' `
                -Detail "PIM reports its own alert as active: '$(& $nameOf 'InvalidLicenseAlert')'. PIM security alerts need Microsoft Entra ID P2 or Microsoft Entra ID Governance, so whether the four alerts this control names are configured is not assessed until the license is in place.$alertNote"
            return
        }
    } else {
        $alertWhy = if (-not $alertState) { 'this results file predates the read' }
                    elseif ($alertState -eq 'Failed' -and (Test-TPGraphScopeMissing -Scope $perm)) { "admin consent for $perm has not been granted" }
                    else { [string](Get-TPNestedProperty -Object $pim -Path 'Data.SectionErrors.PIMAlerts' -Default '') }
        $alertNote = " Alert states were not read$(if ($alertWhy) { " ($($alertWhy.TrimEnd('.')))" })."
    }

    $cfgState = & $stateOf 'PIMAlertConfigurations'
    if ($cfgState -notin @('Collected', 'Truncated')) {
        Add-TPFinding -ControlId $cid @common -State 'NotApplicable' -Detail (& $whyNot 'PIMAlertConfigurations' 'AAD-PIM-AlertConfigurations' $cfgState)
        return
    }
    $rows = @(@(Get-TPNestedProperty -Object $pim -Path 'Data.PIMAlertConfigurations' -Default @()) | Where-Object { $null -ne $_ })
    $enabled = @(); $disabled = @(); $unknown = @(); $missing = @()
    foreach ($c in @($catalog | Where-Object { $_.RequiredByAAD81 })) {
        $match = @($rows | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'AlertType' -Default '') -eq $c.AlertType })
        if ($match.Count -eq 0) { $missing += $c.PortalName; continue }
        $values = @($match | ForEach-Object { Get-TPObjectField -Item $_ -Key 'IsEnabled' -Default $null })
        if (@($values | Where-Object { $_ -isnot [bool] }).Count -gt 0 -or $values.Count -eq 0) { $unknown += $c.PortalName }
        elseif (@($values | Where-Object { -not $_ }).Count -eq 0) { $enabled += $c.PortalName }
        elseif (@($values | Where-Object { $_ }).Count -eq 0) { $disabled += $c.PortalName }
        else { $unknown += $c.PortalName }
    }
    $quote = { param($list) (@($list | ForEach-Object { "'$_'" })) -join ', ' }
    $required = "All four PIM alerts enabled: $(& $quote @($catalog | Where-Object { $_.RequiredByAAD81 } | ForEach-Object PortalName))"
    $offNote = ' PIM does not raise a disabled alert, so the condition it watches for goes unreported.'
    if ($missing.Count -gt 0 -or $unknown.Count -gt 0) {
        $parts = @()
        if ($missing.Count -gt 0) { $parts += "no configuration was returned for $(& $quote $missing)$(if ($cfgState -eq 'Truncated') { ' (the list was cut at the page cap)' })" }
        if ($unknown.Count -gt 0) { $parts += "the enabled state of $(& $quote $unknown) was not returned" }
        Add-TPFinding -ControlId $cid @common -State 'NotApplicable' `
            -Detail "PIM alert configurations were read ($($rows.Count) returned), but $($parts -join ', and '), so whether all four alerts are enabled could not be determined; not assessed.$alertNote"
        return
    }
    $current = "Enabled: $(if ($enabled.Count) { & $quote $enabled } else { 'none' }). Disabled: $(if ($disabled.Count) { & $quote $disabled } else { 'none' })."
    if ($disabled.Count -eq 0) {
        if ($cfgState -ne 'Collected') {
            Add-TPFinding -ControlId $cid @common -State 'NotApplicable' `
                -Detail "The four PIM alerts read are enabled, but the configuration list was cut at the page cap, so the read did not complete; not assessed.$alertNote"
            return
        }
        Add-TPFinding -ControlId $cid @common -State 'Satisfied' -Severity 'Informational' `
            -Detail "All four PIM security alerts for Microsoft Entra roles are enabled: $(& $quote $enabled). PIM scans for these conditions and raises an alert when one occurs.$alertNote" `
            -CurrentValue $current
    } elseif ($enabled.Count -gt 0) {
        Add-TPFinding -ControlId $cid @common -State 'Partial' -Severity $ctrl.Severity `
            -Detail "$($enabled.Count) of the four PIM security alerts are enabled; $(& $quote $disabled) $(if ($disabled.Count -eq 1) { 'is' } else { 'are' }) disabled.$offNote$alertNote" `
            -CurrentValue $current -RequiredValue $required -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid @common -State 'Gap' -Severity $ctrl.Severity `
            -Detail "All four PIM security alerts this control names are disabled: $(& $quote $disabled).$offNote$alertNote" `
            -CurrentValue $current -RequiredValue $required -Remediation $ctrl.Remediation
    }
}

# ── AAD-8.2 Access Reviews for Privileged Roles ───────────────────────────────
function Test-TPControlAADAccessReviews {
    [CmdletBinding()] param()
    $cid = 'AAD-8.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $pim = Get-TPRawData -Key 'AAD-PIMSchedules'
    # Graph said the tenant holds no PIM license: not scored, before any other read.
    if (Add-TPPIMNotLicensedFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Raw $pim -Feature 'Access reviews of privileged roles') { return }
    $pimAvailability = Get-TPPIMAvailability -Raw $pim
    if ($pimAvailability -ne 'Available') {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit -Detail (Get-TPPIMAvailabilityDetail -Availability $pimAvailability); return
    }
    # Access review definitions need the AccessReview.Read.All scope, which is a
    # re-consent scope (like AAD-11.3 / DEF-4.6). Until the enterprise app is
    # re-consented the collector can't read them — report NotApplicable, never a
    # false "no reviews" gap.
    if (-not $pim.AccessReviewsCollected) {
        $why = if (Test-TPGraphScopeMissing -Scope 'AccessReview.Read.All') { Get-TPConsentMissingDetail -Scope 'AccessReview.Read.All' }
               else { 'Access review data not collected — requires the AccessReview.Read.All scope (re-consent the enterprise app in each tenant). Verify manually in PIM > Microsoft Entra roles > Access reviews.' }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit -Detail $why
        return
    }
    $reviews = @($pim.Data['AccessReviews'] ?? @())
    $activeStatuses = @('InProgress', 'NotStarted', 'Applying', 'Applied')
    $roleReviews = @($reviews | Where-Object {
        (Get-TPObjectField -Item $_ -Key 'TargetsRoles') -eq $true -and
        ([string](Get-TPObjectField -Item $_ -Key 'Status')) -in $activeStatuses
    })
    # A role review that ran once and finished recertified access at one point
    # in time; nothing re-reviews it. Part-way, not "no role reviews".
    $pastRoleReviews = @($reviews | Where-Object {
        (Get-TPObjectField -Item $_ -Key 'TargetsRoles') -eq $true -and
        ([string](Get-TPObjectField -Item $_ -Key 'Status')) -notin $activeStatuses
    })
    if ($roleReviews.Count -eq 0 -and $pastRoleReviews.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "$($pastRoleReviews.Count) access review(s) of privileged roles exist but none is active or recurring ($(($pastRoleReviews | ForEach-Object { "$(Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '?') [$(Get-TPObjectField -Item $_ -Key 'Status' -Default '?')]" }) -join ', ')). Role assignments are not re-attested going forward." `
            -CurrentValue 'Role review completed, not recurring' -RequiredValue 'A recurring access review scoped to privileged directory roles' -Remediation $ctrl.Remediation
    } elseif ($roleReviews.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "$($roleReviews.Count) active access review(s) recertify privileged directory-role assignments. Standing admin access is periodically re-attested instead of accumulating unchecked." `
            -CurrentValue "$($roleReviews.Count) role access review(s) active"
    } elseif ($reviews.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Partial' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Medium' -FrameworkIds $cit `
            -Detail "$($reviews.Count) access review(s) exist but none target privileged directory roles. Groups/apps are reviewed, but Global Admin and other privileged role assignments are not recertified." `
            -CurrentValue 'Access reviews present, none for privileged roles' `
            -RequiredValue 'A recurring access review scoped to privileged directory roles' `
            -Remediation $ctrl.Remediation
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail 'No access reviews are configured. Privileged role assignments are never recertified, so stale or over-provisioned admin access accumulates unnoticed.' `
            -CurrentValue 'No access reviews configured' `
            -RequiredValue 'A recurring access review scoped to privileged directory roles' `
            -Remediation $ctrl.Remediation
    }
}

# ── AAD-9.1 Authenticator Number Matching Enabled ────────────────────────────
function Test-TPControlAADAuthenticatorNumberMatch {
    [CmdletBinding()] param()
    $cid = 'AAD-9.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $auth = Get-TPRawData -Key 'AAD-AuthPolicies'
    if (-not $auth -or -not $auth.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'Auth policy data not collected'; return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $auth 'AuthMethodsPolicy')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'AuthMethodsPolicy was not collected; not assessed.'
        return
    }
    # Enforced by the platform. Microsoft has required number matching for every
    # Microsoft Authenticator push notification since May 2023 and users cannot
    # opt out (Learn: How number matching works in MFA push notifications). The
    # property this control used to read, featureSettings.numberMatchingRequiredState,
    # no longer exists in Graph v1.0 (microsoftAuthenticatorFeatureSettings defines
    # only displayAppInformationRequiredState and displayLocationInformationRequiredState),
    # so the read always came back empty and the control scored Satisfied from
    # nothing on every tenant. There is no tenant setting to read or score; the
    # TMS-2.5 pattern applies: not applicable, never a pass.
    Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
        -Detail 'Enforced by the platform: Microsoft requires number matching for every Microsoft Authenticator push notification (since May 2023) and users cannot opt out, so there is no tenant setting to read or score. The Graph property this control once read (numberMatchingRequiredState) no longer exists. Not scored; MFA fatigue protection beyond number matching is the additional-context settings (application name and location), which this assessment does not score.'
}

# ── AAD-9.2 Passwordless Auth Methods Available ───────────────────────────────
function Test-TPControlAADPasswordless {
    [CmdletBinding()] param()
    $cid = 'AAD-9.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $auth = Get-TPRawData -Key 'AAD-AuthPolicies'
    if (-not $auth -or -not $auth.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'Auth policy data not collected'; return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $auth 'AuthMethodsPolicy')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'AuthMethodsPolicy was not collected; not assessed.'
        return
    }
    $ampConfigs = @(Get-TPNestedProperty -Object $auth -Path 'Data.AuthMethodsPolicy.AuthenticationMethodConfigs' -Default @())
    # Passwordless methods in the authentication methods policy: FIDO2 /
    # passkeys, Microsoft Authenticator in passwordless-capable mode ('any' or
    # 'deviceBasedPush'), and certificate-based authentication. There is no
    # 'WindowsHello' method configuration (WHfB is device-side), so reading it
    # found nothing, and Authenticator phone sign-in was ignored.
    $on = { param($id) $ampConfigs | Where-Object { (Get-SafeProp $_ 'Id') -eq $id -and [string](Get-SafeProp $_ 'State') -eq 'enabled' } | Select-Object -First 1 }
    $methods = @()
    if (& $on 'Fido2') { $methods += 'FIDO2 / passkeys' }
    $ma = & $on 'MicrosoftAuthenticator'
    if ($ma -and @(@(Get-TPObjectField -Item $ma -Key 'AuthenticationModes' -Default @()) | Where-Object { $_ -in @('any','deviceBasedPush') }).Count -gt 0) { $methods += 'Microsoft Authenticator phone sign-in' }
    if (& $on 'X509Certificate') { $methods += 'certificate-based authentication' }
    if ($methods.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit `
            -Detail "Passwordless methods enabled: $($methods -join ', ')." `
            -CurrentValue "Enabled: $($methods -join ', ')"
    } else {
        # Nothing enabled is not configured: a Gap, not half credit.
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category `
            -Title $ctrl.Title -Severity 'Low' -FrameworkIds $cit `
            -Detail 'No passwordless authentication method is enabled (FIDO2/passkeys, Authenticator phone sign-in, or certificate-based authentication).' `
            -CurrentValue 'No passwordless method enabled' -RequiredValue 'FIDO2/passkeys, Authenticator phone sign-in or certificate-based authentication enabled' `
            -Remediation $ctrl.Remediation
    }
}

# AAD-10.1 context: how many users Identity Protection lists as at risk or
# confirmed compromised (AAD-AuthPolicies Data.RiskyUsers). A sentence only
# when the list was read (Collected, or Truncated with the counts as lower
# bounds and the pages named); '' otherwise. Counts only, never an account. It
# never changes the verdict.
function Get-TPRiskyUserNote {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    Set-StrictMode -Version Latest
    $auth = Get-TPRawData -Key 'AAD-AuthPolicies'
    $status = [string](Get-TPNestedProperty -Object $auth -Path 'Data.SectionStatus.RiskyUsers' -Default '')
    if ($status -notin @('Collected', 'Truncated')) { return '' }
    $ru = Get-TPNestedProperty -Object $auth -Path 'Data.RiskyUsers' -Default $null
    if ($null -eq $ru) { return '' }
    $byLevel = { param($key)
        $c = Get-TPObjectField -Item $ru -Key $key -Default $null
        $parts = @(foreach ($l in @('high', 'medium', 'low', 'hidden', 'none', 'other')) {
            $n = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $c -Key $l -Default $null)
            if ($n) { "$l $n" } })
        if ($parts.Count) { " ($($parts -join ', '))" } else { '' } }
    $atRisk = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $ru -Key 'AtRiskTotal' -Default $null)
    $comp   = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $ru -Key 'ConfirmedCompromisedTotal' -Default $null)
    if ($null -eq $atRisk -or $null -eq $comp) { return '' }
    $lower = if ($status -eq 'Truncated') { 'at least ' } else { '' }
    $text = "Identity Protection context: $lower$atRisk user(s) are at risk$(& $byLevel 'AtRisk') and $lower$comp confirmed compromised$(& $byLevel 'ConfirmedCompromised') in the risky users list (counts only)."
    if ($status -eq 'Truncated') {
        $pages = ConvertTo-TPWholeNumber (Get-TPObjectField -Item $ru -Key 'Pages' -Default $null)
        $text += " Counted from $(if ($null -ne $pages) { "$pages page$(if ($pages -ne 1) { 's' })" } else { 'the pages read' }), truncated."
    }
    return $text
}

# ── AAD-10.1 Identity Protection Risky User Workflow ─────────────────────────
function Test-TPControlAADIdentityProtection {
    [CmdletBinding()] param()
    $cid = 'AAD-10.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    # Context only: appended to the Detail, never part of the verdict.
    $riskNote = Get-TPRiskyUserNote
    $riskNote = if ($riskNote) { " $riskNote" } else { '' }
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail "No Conditional Access user risk policy can be turned on while Security Defaults is enabled, and Security Defaults has no configurable user risk policy of its own (Microsoft lists user and sign-in risk-based policies as what organizations with Microsoft Entra ID P2 add after moving to Conditional Access), so neither provides an automated response to user risk. The legacy Identity Protection user risk policy (retiring October 1, 2026) is not read by this tool.$riskNote" `
            -CurrentValue 'Security Defaults enabled; no Conditional Access user risk policy in force' -RequiredValue 'Enabled CA policy with a user risk condition' `
            -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -Detail 'CA data not collected'; return
    }
    # Judged on who the response protects, with AAD-1.5's reading of it: high user risk
    # (the level Identity Protection gives a likely compromised account), a grant that
    # responds, all users on all applications and every interactive client type. A
    # policy for some users, or for low risk alone, used to pass. AAD-1.5 adds the one
    # policy CIS 5.2.2.6 audits; this control asks only that the response is automatic.
    $userRisk = @(@($ca.Data['Policies']) | Where-Object { $null -ne $_ -and @(Get-TPNestedProperty -Object $_ -Path 'Conditions.UserRiskLevels' -Default @() | Where-Object { $_ }).Count -gt 0 })
    $answers  = { param($p) @(Get-TPNestedProperty -Object $p -Path 'Conditions.UserRiskLevels' -Default @()) -contains 'high' -and (Test-TPCAGrantRequires -Policy $p -Any (Get-TPUserRiskResponse)) }
    $weak = @($userRisk | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -eq 'enabled' -and -not (& $answers $_) } | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '?') })
    $weakNote = if ($weak.Count) { "Not counted (does not select high user risk, or its grant does not respond to it): $($weak -join ', ')." } else { '' }
    Add-TPCACoverageFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies @($userRisk | Where-Object { & $answers $_ }) `
        -What 'High user risk is answered automatically' `
        -Missing 'no enabled Conditional Access policy responds to high user risk.' `
        -Consequence 'Accounts Identity Protection detects as compromised are not remediated until someone acts on the alert. (Needs Entra ID P2; on a tenant without it this control is not scored.)' `
        -Note "$weakNote$riskNote".Trim() -StagedIsGap -ListIncomplete:(Get-TPPolicyListIncomplete -CA $ca) `
        -Limits @{ RequiredClientAppTypes = (Get-TPCAInteractiveClientAppTypes); Ignore = @('applies only at certain risk levels') } `
        -RequiredValue 'An enabled Conditional Access policy for all users on all applications that answers high user risk (password change, risk remediation, MFA or block)'
}

# ── AAD-10.2 Privileged Accounts Dedicated Cloud-Only ────────────────────────
# CIS Microsoft 365 Foundations Benchmark v7.0.0 recommendation 1.1.1 audits the
# holders of every directory role whose name contains "Administrator", plus Global
# Reader, for onPremisesSyncEnabled. The role set is taken from THIS tenant's role
# catalog by name (AAD-DirectoryRoles RoleDefinitions), never from the collector's
# 17-name privileged list, which leaves out Global Reader, Password Administrator,
# Hybrid Identity Administrator and many more. Active assignments are what the
# CIS audit lists; PIM-eligible ones are judged too when they were read, because
# an eligible synced account escalates on-premises compromise just the same.
function Test-TPCis111RoleName {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [string] $Name)
    if (-not $Name) { return $false }
    return ($Name -like '*Administrator*' -or $Name -eq 'Global Reader')
}

function Test-TPControlAADPrivCloudOnly {
    [CmdletBinding()] param()
    $cid = 'AAD-10.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $roles = Get-TPRawData -Key 'AAD-DirectoryRoles'
    if (-not $roles -or -not $roles.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -FrameworkIds $cit `
            -Title $ctrl.Title -Detail 'Directory role data not collected'; return
    }
    if (-not (Test-TPRoleSectionCollected -Roles $roles -Section 'RoleAssignments')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -FrameworkIds $cit `
            -Title $ctrl.Title `
            -Detail 'Role assignment enumeration did not complete (see Exceptions) — on-premises synced administrator accounts could not be assessed.'
        return
    }
    # The role set comes from the tenant's own role catalog. Without it, which
    # assignments belong to an administrator role cannot be told from their ids.
    $catalog = @{}
    foreach ($d in @(Get-TPNestedProperty -Object $roles -Path 'Data.RoleDefinitions' -Default @() | Where-Object { $null -ne $_ })) {
        $rid = ([string](Get-TPObjectField -Item $d -Key 'Id' -Default '')).ToLowerInvariant()
        if ($rid) { $catalog[$rid] = [string](Get-TPObjectField -Item $d -Key 'DisplayName' -Default '') }
    }
    if ($catalog.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'The tenant role catalog (role definitions) was not read, so which role assignments belong to an administrator role (every role whose name contains "Administrator", plus Global Reader) could not be established. Not assessed.'
        return
    }
    $cisRoleIds = @($catalog.Keys | Where-Object { Test-TPCis111RoleName $catalog[$_] })

    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($a in @(Get-TPNestedProperty -Object $roles -Path 'Data.RoleAssignments' -Default @() | Where-Object { $null -ne $_ })) { $rows.Add([pscustomobject]@{ Row = $a; Source = 'active' }) }
    $eligRead = Test-TPRoleSectionCollected -Roles $roles -Section 'RoleEligibilitySchedules'
    if ($eligRead) {
        foreach ($e in @(Get-TPNestedProperty -Object $roles -Path 'Data.RoleEligibilitySchedules' -Default @() | Where-Object { $null -ne $_ })) { $rows.Add([pscustomobject]@{ Row = $e; Source = 'eligible' }) }
    }

    $synced = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $unreadSync = [System.Collections.Generic.HashSet[string]]::new()
    $unknownRole = [System.Collections.Generic.HashSet[string]]::new()
    $holders = [System.Collections.Generic.HashSet[string]]::new()
    $rolesHeld = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($r in $rows) {
        $x = $r.Row
        if ([string](Get-TPObjectField -Item $x -Key 'PrincipalType' -Default '') -match 'servicePrincipal') { continue }
        $prin = [string](Get-TPObjectField -Item $x -Key 'PrincipalId' -Default '')
        $rid = ([string](Get-TPObjectField -Item $x -Key 'RoleDefinitionId' -Default '')).ToLowerInvariant()
        $sync = Get-TPObjectField -Item $x -Key 'OnPremisesSyncEnabled' -Default $null
        if (-not $catalog.ContainsKey($rid)) {
            # A role the catalog does not list cannot be told apart; it matters
            # only when its holder is (or may be) synchronized.
            if ($sync -ne $false) { [void]$unknownRole.Add($rid) }
            continue
        }
        if ($rid -notin $cisRoleIds) { continue }
        [void]$holders.Add($prin); [void]$rolesHeld.Add($catalog[$rid])
        if ($sync -eq $true) {
            if ($seen.Add($prin)) {
                $synced.Add([ordered]@{
                    DisplayName    = [string](Get-TPObjectField -Item $x -Key 'PrincipalUPN' -Default '')
                    Role           = $catalog[$rid]
                    Assignment     = $r.Source
                    AssignmentType = 'OnPremSyncedPrivilegedRole'
                })
            }
            continue
        }
        # $null is Graph's value for an account never synchronized, but it is also
        # what an absent property reads as; only a row recording that the property
        # was returned is cloud-only evidence. Results from before that record are
        # not assessed.
        if ((Get-TPObjectField -Item $x -Key 'OnPremisesSyncReturned' -Default $null) -ne $true) { [void]$unreadSync.Add($prin) }
    }

    $v = @(); $s = @(); $n = @()
    $scope = "the $($cisRoleIds.Count) roles in this tenant's catalog whose name contains ""Administrator"", plus Global Reader"
    $eligNote = if ($eligRead) { 'active and PIM-eligible assignments' } else { "active assignments (PIM-eligible assignments were not read: status $([string](Get-TPNestedProperty -Object $roles -Path 'Data.SectionStatus.RoleEligibilitySchedules' -Default 'unknown')))" }
    if ($synced.Count -gt 0) {
        $s += "$($synced.Count) account(s) holding one of $scope are synchronized from on-premises Active Directory, so an on-premises compromise reaches the tenant's administration. See AffectedObjects for the per-account list."
    } elseif ($holders.Count -gt 0 -and $unreadSync.Count -lt $holders.Count) {
        $v += "No account holding one of $scope is synchronized from on-premises ($eligNote; $($holders.Count) holder(s) of: $(@($rolesHeld | Sort-Object) -join ', '))."
    } elseif ($holders.Count -eq 0) {
        $v += "No user holds any of $scope ($eligNote)."
    }
    if ($unreadSync.Count -gt 0) {
        $n += "whether $($unreadSync.Count) administrator role holder(s) are synchronized from on-premises, because the role data does not record that the account's onPremisesSyncEnabled property was returned (a results file from before that was recorded, or the property was not returned)."
    }
    if ($unknownRole.Count -gt 0) {
        $n += "which role $($unknownRole.Count) role definition id(s) held by possibly synchronized accounts are, because the tenant role catalog does not list them."
    }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit `
        -Verified $v -Shortfalls $s -NotEstablished $n -AffectedObjects @($synced) -ShortfallState 'Gap' `
        -CurrentValue "Synced administrator role holders: $($synced.Count)" `
        -RequiredValue 'No account holding a role whose name contains "Administrator", or Global Reader, is synchronized from on-premises'
}

# ── AAD-10.3 Emergency Access Account Monitoring ─────────────────────────────
# Judges whether an enabled alert rule names each emergency access account the
# assessment identifies (AAD-7.2's definition, Get-TPBreakGlassAccounts), on
# three surfaces: Microsoft Defender XDR custom detection rules (Graph,
# AAD-IdentityGovernance Data.DetectionRules), and Microsoft Sentinel analytics
# rules and Azure Monitor log search alert rules (Azure Resource Manager,
# Azure-Monitoring). Each collector matched the rules' query text against each
# account's object ID and user principal name (Get-TPQueryAccountMention) and
# kept only the result, never the query. A rule counts for an account when it
# names the account in a counted position, is enabled (Defender XDR status
# 'enabled'; Sentinel and Azure Monitor enabled returned as $true), came from a
# list read in full, is of a kind that alerts on a query (Sentinel Scheduled;
# Azure Monitor LogAlert, the default when no kind is returned) and, for Azure
# Monitor, names at least one action group. A rule of a kind the API version
# read does not document is counted and reported, never credited.
#   Satisfied     every identified account is named by a counting rule on some
#                 surface; the rules and their surfaces are named.
#   Partial       some accounts are, the others are named by no rule that could
#                 count, no account is undecided, and every surface was either
#                 read in full or not read at all (each one not read is named).
#   NotApplicable everything else, never a Gap: no account identified; the
#                 accounts not read; an account named by a rule that could not
#                 be judged (enabled state or action group not returned, an
#                 undocumented kind, a list not read in full); a surface read
#                 in part; or no account named. A surface read in full still
#                 shows only what the signed-in account or app may see, so "no
#                 rule here" is not "no alert" (owner decision pending on
#                 whether a tenant read in full with no rule becomes a Gap).
function Test-TPControlAADBreakGlassMonitoring {
    [CmdletBinding()] param()
    $cid = 'AAD-10.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $gov = Get-TPRawData -Key 'AAD-IdentityGovernance'
    if (-not $gov -or -not $gov.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit -Detail 'Identity governance data not collected'; return
    }
    $common = @{ Category = $ctrl.Category; Title = $ctrl.Title; FrameworkIds = $cit }
    if (-not (Test-TPSectionCollected $gov 'BreakGlassIndicators')) {
        Add-TPFinding -ControlId $cid @common -State 'NotApplicable' `
            -Detail 'BreakGlassIndicators was not collected (role or Conditional Access data missing), so the emergency access accounts could not be identified; sign-in monitoring not assessed.'
        return
    }
    # One entry per account (the indicator rows repeat per role assignment),
    # keyed as the collectors key their checked IDs: the object ID as a
    # lowercase GUID.
    $accounts = [ordered]@{}
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($row in @(Get-TPBreakGlassAccounts -Indicators @(Get-TPNestedProperty -Object $gov -Path 'Data.BreakGlassIndicators' -Default @()))) {
        $raw = [string](Get-TPObjectField -Item $row -Key 'PrincipalId' -Default '')
        $g = [guid]::Empty
        $key = if ([guid]::TryParse($raw, [ref]$g)) { $g.ToString() } else { $raw.ToLowerInvariant() }
        if (-not $key -or -not $seen.Add($key)) { continue }
        $dn  = [string](Get-TPObjectField -Item $row -Key 'DisplayName' -Default '')
        $upn = [string](Get-TPObjectField -Item $row -Key 'UPN' -Default '')
        $accounts[$key] = if ($dn -and $upn) { "$dn ($upn)" } elseif ($upn) { $upn } elseif ($dn) { $dn } else { $key }
    }
    if ($accounts.Count -eq 0) {
        Add-TPFinding -ControlId $cid @common -State 'NotApplicable' `
            -Detail 'No emergency access account was identified (a Global Administrator not synchronized from on-premises and excluded from every enabled Conditional Access policy that reaches it), so there is no account whose sign-in monitoring to judge. AAD-7.2 reports whether such accounts exist.'
        return
    }

    # Per account: the rules that count, the reasons it could not be decided,
    # and notes (a rule not enabled, a mention that is not counted, a rule
    # that cannot alert).
    $covered   = @{}; $undecided = @{}; $notes = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $accounts.Keys) { $covered[$k] = [System.Collections.Generic.List[string]]::new(); $undecided[$k] = [System.Collections.Generic.List[string]]::new() }
    $readText   = [System.Collections.Generic.List[string]]::new()   # what each surface read
    $partial    = [System.Collections.Generic.List[string]]::new()   # surfaces read in part (block a Partial)
    $unreadText = [System.Collections.Generic.List[string]]::new()   # surfaces not read at all
    $ids = { param($r, $field) @(@(Get-TPObjectField -Item $r -Key $field -Default @()) | ForEach-Object { ([string]$_).ToLowerInvariant() }) }
    $quote = { param([string] $n, [string] $fallback) if ($n) { "'$n'" } else { "'$fallback'" } }
    # One rule's verdict for the accounts it names. $credit: it counts;
    # $why: it would count but cannot be judged ('' when it cannot count).
    $apply = {
        param($r, [string] $label, [bool] $credit, [string] $why, [string] $offNote)
        foreach ($k in @(& $ids $r 'MatchedPrincipalIds')) {
            if (-not $accounts[$k]) { continue }
            if ($credit) { $covered[$k].Add($label) }
            elseif ($why) { $undecided[$k].Add("$label $why") }
            elseif ($offNote) { $notes.Add("$($accounts[$k]) is named in $label, $offNote") }
        }
        foreach ($k in @(& $ids $r 'NotCountedPrincipalIds')) {
            if ($accounts[$k]) { $notes.Add("$($accounts[$k]) is mentioned in $label only where the mention is not counted (an exclusion, not(...), or a let statement)") }
        }
    }

    # Defender XDR custom detection rules (Graph).
    $xState = [string](Get-TPNestedProperty -Object $gov -Path 'Data.SectionStatus.DetectionRules' -Default '')
    if ($xState -notin @('Collected', 'Truncated')) {
        $why = if (-not $xState) { 'Defender XDR custom detection rules were not read: this results file predates the read.' }
               elseif ($xState -eq 'Failed' -and (Test-TPGraphScopeMissing -Scope 'CustomDetection.Read.All')) { Get-TPConsentMissingDetail -Scope 'CustomDetection.Read.All' }
               else { Get-TPSectionNotCollectedDetail -Raw $gov -Section 'DetectionRules' -CollectorSource 'AAD-DetectionRules' }
        $unreadText.Add($why)
    } else {
        $xRules = @(@(Get-TPNestedProperty -Object $gov -Path 'Data.DetectionRules' -Default @()) | Where-Object { $null -ne $_ })
        $xChecked = @(@(Get-TPNestedProperty -Object $gov -Path 'Data.DetectionRulesCheckedIds' -Default @()) | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $readText.Add("Defender XDR: $($xRules.Count) custom detection rule(s) read$(if ($xState -eq 'Truncated') { ' (the list was cut at the page cap)' })")
        if ($xState -eq 'Truncated') { $partial.Add('Defender XDR: the rule list was cut at the page cap') }
        if (@($xRules | Where-Object { $q = Get-TPObjectField -Item $_ -Key 'QueryRead' -Default $null; -not ($q -is [bool] -and $q) }).Count -gt 0) {
            $partial.Add('Defender XDR: the query of one or more rules was not returned, so those rules could not be matched')
        }
        foreach ($r in $xRules) {
            $label = "$(& $quote ([string](Get-TPObjectField -Item $r -Key 'DisplayName' -Default '')) ([string](Get-TPObjectField -Item $r -Key 'Id' -Default '?'))) (Defender XDR)"
            $on = [string](Get-TPObjectField -Item $r -Key 'Status' -Default '') -eq 'enabled'
            $credit = $on -and $xState -eq 'Collected'
            $why = if ($on -and -not $credit) { 'is enabled, but its list was cut at the page cap' } else { '' }
            & $apply $r $label $credit $why 'which is not enabled'
        }
        foreach ($k in $accounts.Keys) { if ($xChecked -notcontains $k) { $undecided[$k].Add('not matched against the Defender XDR rules') } }
    }

    # Microsoft Sentinel analytics rules and Azure Monitor log search alert
    # rules (Azure Resource Manager).
    $az  = Get-TPRawData -Key 'Azure-Monitoring'
    $sum = Get-TPAzureMonitoringSummary -Raw $az
    if ($sum.SentinelRules.State -in @('NotRead', 'NotVisible') -and $sum.AzureMonitor.State -in @('NotRead', 'NotVisible')) {
        $unreadText.Add("Microsoft Sentinel analytics rules and Azure Monitor log search alert rules were not read. $($sum.SentinelRules.Text)")
    } else {
        $azChecked = @(@(Get-TPNestedProperty -Object $az -Path 'Data.BreakGlassCheckedIds' -Default @()) | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $readText.Add("Azure: $($sum.Subscriptions.Text)")
        $listOf = @{}
        foreach ($w in @(Get-TPNestedProperty -Object $az -Path 'Data.Workspaces' -Default @())) { $listOf["w|$([string](Get-TPObjectField -Item $w -Key 'Workspace' -Default ''))"] = [string](Get-TPObjectField -Item $w -Key 'AlertRuleList' -Default '') }
        foreach ($s in @(Get-TPNestedProperty -Object $az -Path 'Data.Subscriptions' -Default @())) { $listOf["s|$([string](Get-TPObjectField -Item $s -Key 'Subscription' -Default ''))"] = [string](Get-TPObjectField -Item $s -Key 'AzureMonitorRuleList' -Default '') }
        $undocumented = [System.Collections.Generic.List[string]]::new()

        foreach ($surface in @('SentinelRules', 'AzureMonitor')) {
            $isSentinel = $surface -eq 'SentinelRules'
            $name = if ($isSentinel) { 'Microsoft Sentinel' } else { 'Azure Monitor' }
            if ($sum[$surface].State -in @('NotRead', 'NotVisible')) { $unreadText.Add("$name rules were not read. $($sum[$surface].Text)"); continue }
            $readText.Add($sum[$surface].Text)
            if ($sum[$surface].State -ne 'Complete') { $partial.Add("$name rules were not read in full") }
            $rows = @(@(Get-TPNestedProperty -Object $az -Path $(if ($isSentinel) { 'Data.SentinelRules' } else { 'Data.AzureMonitorRules' }) -Default @()) | Where-Object { $null -ne $_ })
            $queryMissing = $false
            foreach ($r in $rows) {
                $kind = [string](Get-TPObjectField -Item $r -Key 'Kind' -Default '')
                $class = if ($isSentinel) { Get-TPSentinelRuleKindClass -Kind $kind } else { Get-TPLogAlertRuleKindClass -Kind $kind }
                $where = if ($isSentinel) { [string](Get-TPObjectField -Item $r -Key 'Workspace' -Default '') } else { [string](Get-TPObjectField -Item $r -Key 'Subscription' -Default '') }
                $full = $listOf[$(if ($isSentinel) { "w|$where" } else { "s|$where" })] -eq 'Collected'
                $label = "$(& $quote ([string](Get-TPObjectField -Item $r -Key 'DisplayName' -Default '')) '(no name)') ($name, $where)"
                $enabled = Get-TPObjectField -Item $r -Key 'Enabled' -Default $null
                $group = if ($isSentinel) { $true } else { Get-TPObjectField -Item $r -Key 'HasActionGroup' -Default $null }
                $alerts = if ($isSentinel) { $class -eq 'Query' } else { $class -eq 'Alert' }
                $q = Get-TPObjectField -Item $r -Key 'QueryRead' -Default $null
                if (-not ($q -is [bool] -and $q) -and $class -ne $(if ($isSentinel) { 'NoQuery' } else { 'NotAlert' }) -and -not ($enabled -is [bool] -and -not $enabled)) { $queryMissing = $true }
                $credit = $false; $why = ''; $off = ''
                if ($enabled -is [bool] -and -not $enabled) { $off = 'which is not enabled' }
                elseif (-not $isSentinel -and $class -eq 'NotAlert') { $off = 'a LogToMetric rule, which writes a metric and raises no alert' }
                elseif ($group -is [bool] -and -not $group) { $off = 'which names no action group, so it notifies no one' }
                elseif ($class -eq 'Undocumented') { $why = "is of kind '$kind', which the API version read does not document, so it is not credited" }
                elseif (-not ($enabled -is [bool])) { $why = 'did not return whether it is enabled' }
                elseif (-not ($group -is [bool])) { $why = 'did not return its action groups' }
                elseif (-not $full) { $why = 'is enabled, but its list was not read in full' }
                elseif ($alerts) { $credit = $true }
                & $apply $r $label $credit $why $off
            }
            if ($queryMissing) { $partial.Add("$($name): the query of one or more rules was not returned, so those rules could not be matched") }
            $kinds = Get-TPNestedProperty -Object $az -Path $(if ($isSentinel) { 'Data.SentinelRuleKinds' } else { 'Data.AzureMonitorRuleKinds' }) -Default $null
            if ($kinds -is [System.Collections.IDictionary]) {
                foreach ($k in @($kinds.Keys | Sort-Object)) {
                    $c = if ($isSentinel) { Get-TPSentinelRuleKindClass -Kind ([string]$k) } else { Get-TPLogAlertRuleKindClass -Kind $(if ($k -eq '(not returned)') { '' } else { [string]$k }) }
                    if ($c -eq 'Undocumented') { $undocumented.Add("$name $k ($($kinds[$k]))") }
                }
            }
        }
        if ($undocumented.Count -gt 0) { $notes.Add("rules of a kind the API version read does not document were counted, not credited: $($undocumented -join ', ')") }
        foreach ($k in $accounts.Keys) { if ($azChecked -notcontains $k) { $undecided[$k].Add('not matched against the Azure rules') } }
    }

    $yes = [System.Collections.Generic.List[string]]::new(); $no = [System.Collections.Generic.List[string]]::new(); $unsure = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $accounts.Keys) {
        if ($covered[$k].Count -gt 0) { $yes.Add("$($accounts[$k]) by $(@($covered[$k] | Select-Object -Unique) -join ', ')") }
        elseif ($undecided[$k].Count -gt 0) { $unsure.Add("$($accounts[$k]) ($(@($undecided[$k] | Select-Object -Unique) -join '; '))") }
        else { $no.Add($accounts[$k]) }
    }
    $read     = "Read: $($readText -join '. ')"
    if ($readText.Count -eq 0) { $read = 'No alert rule surface was read' }
    $current  = "Emergency access accounts named in an enabled alert rule: $($yes.Count) of $($accounts.Count)"
    $required = 'An enabled alert rule on any sign-in by each emergency access account'
    $caveat   = ' The match reads each rule''s query text for the account''s object ID or user principal name; a rule that names the account concerns its activity, so confirm in the portal that it alerts on every sign-in, and for a Microsoft Sentinel or Azure Monitor rule that its workspace receives the Microsoft Entra sign-in logs.'
    $sight    = ' Each list shows only the rules the signed-in account or app is permitted to see, so an alert configured out of its sight is not seen here.'
    $noteText = if ($notes.Count -gt 0) { " $(@($notes | Select-Object -Unique) -join '; ')." } else { '' }
    $unread   = if ($unreadText.Count -gt 0) { " Not read: $($unreadText -join ' ')" } else { '' }
    $role     = if ($sum.RoleHint) { " $($sum.RoleHint)" } else { '' }
    if ($yes.Count -eq $accounts.Count) {
        Add-TPFinding -ControlId $cid @common -State 'Satisfied' -Severity 'Informational' `
            -Detail "Every emergency access account identified is named in an enabled alert rule: $($yes -join '; '). $read.$caveat" `
            -CurrentValue $current
    } elseif ($yes.Count -gt 0 -and $unsure.Count -eq 0 -and $partial.Count -eq 0) {
        Add-TPFinding -ControlId $cid @common -State 'Partial' -Severity $ctrl.Severity `
            -Detail "Named in an enabled rule: $($yes -join '; '). Not named in any enabled rule: $($no -join '; ').$noteText A sign-in by an account no rule names raises no alert from these rules. $read.$unread$sight$role$caveat" `
            -CurrentValue $current -RequiredValue $required -Remediation $ctrl.Remediation
    } else {
        $parts = @()
        if ($yes.Count -gt 0) { $parts += "named in an enabled rule: $($yes -join '; ')" }
        if ($no.Count -gt 0 -and $readText.Count -gt 0) { $parts += "not named in any enabled rule read: $($no -join '; ')" }
        if ($unsure.Count -gt 0) { $parts += "not decided: $($unsure -join '; ')" }
        foreach ($p in $partial) { $parts += $p }
        $lead = if ($parts.Count -gt 0) { "$($parts -join '; ')." } else { '' }
        Add-TPFinding -ControlId $cid @common -State 'NotApplicable' `
            -Detail "$lead$noteText Whether every emergency access account's sign-in raises an alert could not be determined; not assessed. $read.$unread$sight$role".Trim() `
            -CurrentValue $current
    }
}

# ── AAD-10.4 User Sign-in Frequency Session Control ─────────────────────────
# Judged per population, as Microsoft's Zero Trust Assessment does (owner's
# decision, 2026-10-26):
#   Privileged roles (test 21825, "Privileged users have short-lived sign-in
#   sessions"): every privileged role in this tenant's role catalog (the tool's
#   list, IsPriv, and Microsoft's isPrivileged flag, IsPrivileged) is named in
#   IncludeRoles of an enabled policy whose sign-in frequency is on, of type
#   hours, at 4 or less. The test counts only policies that name the role, so an
#   all-users policy is not credited here either.
#   Guests (test 21824, "Guests don't have long lived sign-in sessions"): an
#   enabled policy selecting 'Guest or external users'
#   (includeGuestsOrExternalUsers) whose frequency is 24 hours or less, 1 day, or
#   every time. The test asks no more; this control also names each guest type no
#   such policy selects for every organization (Get-TPCAGuestTypeNames), because
#   those accounts keep the long session.
# Beyond the tests, a counted policy must reach every application and the
# interactive client app types with no platform, location, device-filter or risk
# narrowing, and user or group exclusions are judged across the counted policies
# (Get-TPExclusionCoverage). One half met is Partial; neither is a Gap. A results
# file from before the guest selection was read leaves the guest half not
# assessed, and an unread role catalog the privileged half.
function Get-TPSignInFrequencyHours {
    # Hours a sign-in frequency session control allows: [double], 0 for every
    # time, or $null when it is off, its on/off setting was not read, or its
    # value is not a positive number. -AssumeOn reads the value whatever the
    # on/off setting says (AAD-10.4 uses it to tell whether a control whose
    # setting was not read could matter).
    [CmdletBinding()]
    param([AllowNull()] $Policy, [switch] $AssumeOn)
    $sif = Get-TPNestedProperty -Object $Policy -Path 'SessionControls.SignInFrequency' -Default $null
    if ($null -eq $sif) { return $null }
    if (-not $AssumeOn -and (ConvertTo-TPTriStateBool (Get-TPObjectField -Item $sif -Key 'IsEnabled' -Default $null)) -ne $true) { return $null }
    $type = [string](Get-TPObjectField -Item $sif -Key 'Type' -Default '')
    if (-not $type -and [string](Get-TPObjectField -Item $sif -Key 'FrequencyInterval' -Default '') -eq 'everyTime') { return [double]0 }
    $raw = [string](Get-TPObjectField -Item $sif -Key 'Value' -Default '')
    $n = 0
    if ($raw -notmatch '^\d{1,6}$' -or -not [int]::TryParse($raw, [System.Globalization.NumberStyles]::None, [cultureinfo]::InvariantCulture, [ref]$n) -or $n -le 0) { return $null }
    switch ($type) { 'hours' { return [double]$n } 'days' { return [double]($n * 24) } }
    return $null
}

# The administrative directory roles CIS Microsoft 365 v7.0.0 lists for its
# administrator Conditional Access recommendations (5.2.2.1, 5.2.2.4), by built-in
# role template id (Microsoft Entra built-in roles reference).
function Get-TPCisAdminRoles {
    [CmdletBinding()]
    param()
    @(
        [pscustomobject]@{ Id = '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3'; Name = 'Application Administrator' }
        [pscustomobject]@{ Id = 'c4e39bd9-1100-46d3-8c65-fb160da0071f'; Name = 'Authentication Administrator' }
        [pscustomobject]@{ Id = 'b0f54661-2d74-4c50-afa3-1ec803f12efe'; Name = 'Billing Administrator' }
        [pscustomobject]@{ Id = '158c047a-c907-4556-b7ef-446551a6b5f7'; Name = 'Cloud Application Administrator' }
        [pscustomobject]@{ Id = 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9'; Name = 'Conditional Access Administrator' }
        [pscustomobject]@{ Id = '29232cdf-9323-42fd-ade2-1d097af3e4de'; Name = 'Exchange Administrator' }
        [pscustomobject]@{ Id = '62e90394-69f5-4237-9190-012177145e10'; Name = 'Global Administrator' }
        [pscustomobject]@{ Id = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'; Name = 'Global Reader' }
        [pscustomobject]@{ Id = '729827e3-9c14-49f7-bb1b-9608f156bbb8'; Name = 'Helpdesk Administrator' }
        [pscustomobject]@{ Id = '966707d0-3269-4727-9be2-8c3a10f19b9d'; Name = 'Password Administrator' }
        [pscustomobject]@{ Id = '7be44c8a-adaf-4e2a-84d6-ab2649e08a13'; Name = 'Privileged Authentication Administrator' }
        [pscustomobject]@{ Id = 'e8611ab8-c189-46e8-94e1-60213ab1f814'; Name = 'Privileged Role Administrator' }
        [pscustomobject]@{ Id = '194ae4cb-b126-40b2-bd5b-6091b380977d'; Name = 'Security Administrator' }
        [pscustomobject]@{ Id = 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c'; Name = 'SharePoint Administrator' }
        [pscustomobject]@{ Id = 'fe930be7-5e62-47db-91af-98c3a49a38b1'; Name = 'User Administrator' }
    )
}

function Test-TPControlAADSignInFrequency {
    [CmdletBinding()] param()
    $cid = 'AAD-10.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $required = 'Enabled CA policies with a sign-in frequency session control: every privileged role (the tool''s list, Microsoft''s isPrivileged roles and the administrative roles CIS 5.2.2.4 lists) at 4 hours or less with persistent browser session never, named in the policy''s roles, all applications, and at least one such policy naming every CIS 5.2.2.4 role, and guest or external users at 24 hours or less (or every time)'
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail 'No sign-in frequency session control is in force: session controls are a Conditional Access feature Security Defaults does not provide, so sign-in sessions follow the default rolling window of up to 90 days and a stolen token stays usable within it.' `
            -CurrentValue 'Security Defaults enabled; no Conditional Access policy in force' -RequiredValue $required `
            -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category `
            -Title $ctrl.Title -FrameworkIds $cit -Detail 'CA data not collected'; return
    }
    $policies = @(@(Get-TPNestedProperty -Object $ca -Path 'Data.Policies' -Default @()) | Where-Object { $null -ne $_ })
    $listIncomplete = Get-TPPolicyListIncomplete -CA $ca
    $nameOf = { param($p) [string](Get-TPObjectField -Item $p -Key 'DisplayName' -Default '') }
    $stateOf = { param($p) [string](Get-TPObjectField -Item $p -Key 'State' -Default '') }
    $userGroupExclusions = { param($p) @(Get-TPCAPrincipalExclusions -Policy $p | Where-Object { $_ -notlike 'role:*' }) }
    $narrowingOf = { param($p) @(Get-TPCANarrowing -Policy $p -RequiredClientAppTypes (Get-TPCAInteractiveClientAppTypes) -Ignore @('applies to only some users, groups or roles')) }
    $fmt = { param($p)
        if ((Get-TPSignInFrequencyHours -Policy $p) -eq 0) { return 'every time' }
        $t = [string](Get-TPNestedProperty -Object $p -Path 'SessionControls.SignInFrequency.Type' -Default '')
        "$([string](Get-TPNestedProperty -Object $p -Path 'SessionControls.SignInFrequency.Value' -Default '')) $(if ($t -eq 'days') { 'day(s)' } else { 'hour(s)' })" }

    $v = @(); $s = @(); $u = @(); $ao = @(); $cur = @()
    $sharedExclusions = [System.Collections.Generic.List[string]]::new()
    $byExclusionNote = ''

    # ── Privileged roles: 4 hours or less, type hours (ZTA 21825), and persistent
    # browser session never (CIS 5.2.2.4) ──
    $privFreq = { param($p)
        $h = Get-TPSignInFrequencyHours -Policy $p
        $type = [string](Get-TPNestedProperty -Object $p -Path 'SessionControls.SignInFrequency.Type' -Default '')
        $null -ne $h -and $type -eq 'hours' -and $h -le 4
    }
    # 'Never' (persistent browser session on and set to never persistent), 'Other',
    # 'NotRead' for a results file from before the session control was read, or
    # 'OnOffNotRead' for a never-persistent control whose on/off setting was not
    # returned (neither on nor off; named, like 'NotRead', never a shortfall).
    $pbState = { param($p)
        $sc = Get-TPObjectField -Item $p -Key 'SessionControls' -Default $null
        if (-not (Test-TPFieldPresent -Item $sc -Key 'PersistentBrowser')) { return 'NotRead' }
        $pb = Get-TPObjectField -Item $sc -Key 'PersistentBrowser' -Default $null
        if ($null -eq $pb -or [string](Get-TPObjectField -Item $pb -Key 'Mode' -Default '') -ne 'never') { return 'Other' }
        $pbOn = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $pb -Key 'IsEnabled' -Default $null)
        if ($pbOn -eq $true) { return 'Never' }
        if ($null -eq $pbOn) { return 'OnOffNotRead' }
        return 'Other'
    }
    $privMet = { param($p) (& $privFreq $p) -and (& $pbState $p) -ne 'Other' }
    $hasRoles = { param($p) @(Get-TPNestedProperty -Object $p -Path 'Conditions.Users.IncludeRoles' -Default @() | Where-Object { $_ }).Count -gt 0 }
    $roleRaw = Get-TPRawData -Key 'AAD-DirectoryRoles'
    $privRoles = [ordered]@{}; $flagsRead = $false
    if ($roleRaw -and (Get-TPObjectField -Item $roleRaw -Key 'Success' -Default $null) -eq $true) {
        foreach ($d in @(Get-TPNestedProperty -Object $roleRaw -Path 'Data.RoleDefinitions' -Default @())) {
            $rid = [string](Get-TPObjectField -Item $d -Key 'Id' -Default '')
            $flag = Get-TPObjectField -Item $d -Key 'IsPrivileged' -Default $null
            if ($null -ne $flag) { $flagsRead = $true }
            if ($rid -and ((Get-TPObjectField -Item $d -Key 'IsPriv' -Default $false) -eq $true -or $flag -eq $true)) {
                $privRoles[$rid] = [string](Get-TPObjectField -Item $d -Key 'DisplayName' -Default $rid)
            }
        }
        # Every administrative role CIS 5.2.2.4 lists is required too, whether or not
        # the tool's list or Microsoft's isPrivileged flag marks it (Global Reader,
        # Password Administrator).
        if ($privRoles.Count -gt 0) {
            foreach ($r in @(Get-TPCisAdminRoles)) { if (-not $privRoles.Contains($r.Id)) { $privRoles[$r.Id] = $r.Name } }
        }
    }
    $privEnabled = @($policies | Where-Object { (& $stateOf $_) -eq 'enabled' -and (& $privMet $_) -and (& $hasRoles $_) })
    $privStaged = @($policies | Where-Object { (& $stateOf $_) -eq 'enabledForReportingButNotEnforced' -and (& $privMet $_) -and (& $hasRoles $_) } | ForEach-Object { & $nameOf $_ })
    # Short frequency but a persistent browser session that is not "never": named, not counted.
    $privPbShort = @($policies | Where-Object { (& $stateOf $_) -eq 'enabled' -and (& $privFreq $_) -and (& $hasRoles $_) -and (& $pbState $_) -eq 'Other' } | ForEach-Object { & $nameOf $_ })
    $privPbUnread = @($privEnabled | Where-Object { (& $pbState $_) -eq 'NotRead' } | ForEach-Object { & $nameOf $_ })
    if ($privPbUnread.Count -gt 0) {
        $u += "whether $($privPbUnread -join ', ') also set the persistent browser session to never persistent, because this results file predates the read of that session control."
    }
    $privPbOnOffUnread = @($privEnabled | Where-Object { (& $pbState $_) -eq 'OnOffNotRead' } | ForEach-Object { & $nameOf $_ })
    if ($privPbOnOffUnread.Count -gt 0) {
        $u += "whether $($privPbOnOffUnread -join ', ') turn on their never-persistent browser session control, because its on/off setting was not read."
    }
    # A sign-in frequency control whose on/off setting was not read is neither
    # on nor off: it is not counted, and when its value could meet a requirement
    # (24 hours or less, or every time) the shortfalls are not asserted either.
    $sifOnOf = { param($p)
        $sif = Get-TPNestedProperty -Object $p -Path 'SessionControls.SignInFrequency' -Default $null
        if ($null -eq $sif) { return $false }
        ConvertTo-TPTriStateBool (Get-TPObjectField -Item $sif -Key 'IsEnabled' -Default $null)
    }
    $sifCouldMeet = { param($p) $h = Get-TPSignInFrequencyHours -Policy $p -AssumeOn; $null -ne $h -and $h -le 24 }
    $sifUnread = @($policies | Where-Object { (& $stateOf $_) -eq 'enabled' -and $null -eq (& $sifOnOf $_) -and (& $sifCouldMeet $_) } | ForEach-Object { & $nameOf $_ })
    $privNarrowed = [ordered]@{}
    if ($privRoles.Count -eq 0 -and $privEnabled.Count -eq 0 -and -not $listIncomplete) {
        # Every tenant has a Global Administrator role; with no enabled role-scoped
        # policy at 4 hours or less, no privileged role can be covered, whatever the
        # catalog holds.
        $s += 'No enabled policy that names privileged directory roles sets a sign-in frequency of 4 hours or less (type hours) and a persistent browser session of never persistent, so no privileged role has a short-lived session (the role catalog was not read, so the roles are not listed).'
        $cur += 'Privileged roles: no policy at 4 hours or less with persistent browser never'
    } elseif ($privRoles.Count -eq 0) {
        $u += 'whether every privileged role has a sign-in frequency of 4 hours or less and a persistent browser session of never persistent, because this tenant''s role catalog was not read.'
        $cur += 'Privileged roles: not assessed (role catalog not read)'
    } else {
        $setNote = if ($flagsRead) { 'the tool''s privileged-role list, every role Microsoft marks isPrivileged and the administrative roles CIS 5.2.2.4 lists' } else { 'the tool''s privileged-role list and the administrative roles CIS 5.2.2.4 lists (Microsoft''s isPrivileged flags were not read)' }
        $uncovered = @(); $unproven = @(); $byExclusion = @()
        foreach ($rid in @($privRoles.Keys)) {
            $cands = @()
            foreach ($p in $privEnabled) {
                $inc = @(Get-TPNestedProperty -Object $p -Path 'Conditions.Users.IncludeRoles' -Default @() | ForEach-Object { [string]$_ })
                $exc = @(Get-TPNestedProperty -Object $p -Path 'Conditions.Users.ExcludeRoles' -Default @() | ForEach-Object { [string]$_ })
                if ($inc -notcontains $rid -or $exc -contains $rid) { continue }
                $nar = @(& $narrowingOf $p)
                if ($nar.Count -gt 0) { $privNarrowed[(& $nameOf $p)] = ($nar -join '; '); continue }
                $cands += [pscustomobject]@{ Name = (& $nameOf $p); Exclusions = @(& $userGroupExclusions $p) }
            }
            $cov = Get-TPExclusionCoverage -Candidates $cands
            switch ($cov.Kind) {
                'Full'       { }
                'Exceptions' { $byExclusion += $privRoles[$rid]; foreach ($x in @($cov.Exceptions)) { if (-not $sharedExclusions.Contains([string]$x)) { $sharedExclusions.Add([string]$x) } } }
                'Unproven'   { $unproven += $privRoles[$rid] }
                default      { $uncovered += $privRoles[$rid] }
            }
        }
        $total = $privRoles.Count
        $list = { param($names) $a = @($names); "$(($a | Select-Object -First 10) -join ', ')$(if ($a.Count -gt 10) { " and $($a.Count - 10) more" })" }
        if ($uncovered.Count -eq 0 -and $privEnabled.Count -gt 0) {
            $v += "Every one of the $total privileged roles ($setNote) is named in an enabled policy whose sign-in frequency is 4 hours or less and a persistent browser session of never persistent: $((@($privEnabled | ForEach-Object { "$(& $nameOf $_) [$(& $fmt $_)]" })) -join ', ')."
        } elseif ($uncovered.Count -eq 0) {
            $v += "Every one of the $total privileged roles is named in an enabled policy whose sign-in frequency is 4 hours or less and a persistent browser session of never persistent."
        } elseif ($uncovered.Count -lt $total) {
            $v += "$($total - $uncovered.Count) of $total privileged roles ($setNote) are named in an enabled policy whose sign-in frequency is 4 hours or less and a persistent browser session of never persistent."
        }
        if ($uncovered.Count -gt 0) {
            if ($listIncomplete) {
                $u += "whether $($uncovered.Count) of $total privileged roles have a sign-in frequency of 4 hours or less and a persistent browser session of never persistent, because the Conditional Access policy list could not be read in full: $(& $list $uncovered)."
            } else {
                $s += "$($uncovered.Count) of $total privileged roles ($setNote) are not named in any enabled policy with a sign-in frequency of 4 hours or less (type hours) and a persistent browser session of never persistent, so a stolen session for them stays usable for longer: $(& $list $uncovered)."
            }
        }
        if ($unproven.Count -gt 0) {
            $u += "whether any holder of $(& $list $unproven) is excluded from every counted policy; the policies exclude different users or groups and group membership was not resolved."
        }
        # A policy that is not counted is named only beside a shortfall; it never
        # enters -Verified (that would turn a Gap into Partial).
        if ($uncovered.Count -gt 0 -and -not $listIncomplete) {
            foreach ($n in @($privNarrowed.Keys)) { $s += "'$n' sets a short sign-in frequency for privileged roles but $($privNarrowed[$n]), so it is not counted." }
            if ($privStaged.Count -gt 0) { $s += "Report-only for privileged roles (enforces nothing, not counted): $($privStaged -join ', ')." }
            if ($privPbShort.Count -gt 0) { $s += "Sets 4 hours or less for privileged roles but not a persistent browser session of never persistent, so not counted: $($privPbShort -join ', ')." }
        }
        $cur += "Privileged roles: $($total - $uncovered.Count - $unproven.Count) of $total covered at 4 hours or less with persistent browser never"
        if ($byExclusion.Count -gt 0) { $byExclusionNote = "privileged roles $(& $list $byExclusion)" } else { $byExclusionNote = '' }
    }

    # ── CIS 5.2.2.4: one enabled policy names every administrative role CIS lists, on
    # all applications with no other narrowing, at 4 hours or less (type hours) with a
    # persistent browser session of never persistent. Per-role coverage above can be
    # met by several policies; the CIS audit reads one policy. ──
    $cisRoles = @(Get-TPCisAdminRoles)
    $cisMissingOf = { param($p)
        $inc = @(Get-TPNestedProperty -Object $p -Path 'Conditions.Users.IncludeRoles' -Default @() | ForEach-Object { [string]$_ })
        $exc = @(Get-TPNestedProperty -Object $p -Path 'Conditions.Users.ExcludeRoles' -Default @() | ForEach-Object { [string]$_ })
        @($cisRoles | Where-Object { $inc -notcontains $_.Id -or $exc -contains $_.Id } | ForEach-Object { $_.Name })
    }
    $cisCands = @($privEnabled | Where-Object { @(& $narrowingOf $_).Count -eq 0 })
    $cisPolicies = @($cisCands | Where-Object { @(& $cisMissingOf $_).Count -eq 0 })
    if ($cisPolicies.Count -gt 0) {
        $v += "One enabled policy names every one of the $($cisRoles.Count) administrative roles CIS 5.2.2.4 lists, on all applications, at 4 hours or less with a persistent browser session of never persistent: $((@($cisPolicies | ForEach-Object { & $nameOf $_ })) -join ', ')."
    } elseif ($listIncomplete) {
        $u += "whether one policy names every administrative role CIS 5.2.2.4 lists at 4 hours or less with a persistent browser session of never persistent, because the Conditional Access policy list could not be read in full."
    } else {
        $closest = @($cisCands | ForEach-Object { "'$(& $nameOf $_)' leaves out $(@(& $cisMissingOf $_).Count) ($((@(& $cisMissingOf $_) | Select-Object -First 5) -join ', ')$(if (@(& $cisMissingOf $_).Count -gt 5) { ', ...' }))" } | Select-Object -First 3)
        $s += "No single enabled policy names every one of the $($cisRoles.Count) administrative roles CIS 5.2.2.4 lists ($(($cisRoles | ForEach-Object { $_.Name }) -join ', ')) on all applications at 4 hours or less (type hours) with a persistent browser session of never persistent$(if ($closest.Count) { "; counted policies: $($closest -join '; ')" })."
    }

    # ── Guests and external users: 24 hours or less, 1 day, or every time (ZTA 21824) ──
    $guestMet = { param($p) $h = Get-TPSignInFrequencyHours -Policy $p; $null -ne $h -and $h -le 24 }
    # The older includeUsers value GuestsOrExternalUsers selects every guest type.
    $legacyGuests  = { param($p) @(Get-TPNestedProperty -Object $p -Path 'Conditions.Users.IncludeUsers' -Default @()) -contains 'GuestsOrExternalUsers' }
    $targetsGuests = { param($p) (& $legacyGuests $p) -or $null -ne (Get-TPNestedProperty -Object $p -Path 'Conditions.Users.IncludeGuestsOrExternalUsers' -Default $null) }
    $guestScopeOf  = { param($p) if (& $legacyGuests $p) { Get-TPCAGuestScope -Legacy } else { Get-TPCAGuestScope -Scope (Get-TPNestedProperty -Object $p -Path 'Conditions.Users.IncludeGuestsOrExternalUsers' -Default $null) } }
    $guestNote = ''
    $anyShortEnabled = @($policies | Where-Object { (& $stateOf $_) -eq 'enabled' -and (& $guestMet $_) -and @(& $narrowingOf $_).Count -eq 0 }).Count -gt 0
    if ((Get-TPNestedProperty -Object $ca -Path 'Data.GuestConditionsRead' -Default $false) -ne $true -and -not $anyShortEnabled -and -not $listIncomplete) {
        # No enabled policy at 24 hours or less exists at all, so none can cover guests,
        # whichever users the policies select.
        $s += 'No enabled policy sets a sign-in frequency of 24 hours or less (or every time) for anyone, so guest or external users have no short-lived session either.'
        $cur += 'Guests: no policy at 24 hours or less'
    } elseif ((Get-TPNestedProperty -Object $ca -Path 'Data.GuestConditionsRead' -Default $false) -ne $true) {
        $u += 'whether guest or external users have a sign-in frequency of 24 hours or less, because this results file predates the read of each policy''s ''Guest or external users'' selection.'
        $cur += 'Guests: not assessed (guest selection not read)'
    } else {
        $gEnabled = @($policies | Where-Object { (& $stateOf $_) -eq 'enabled' -and (& $targetsGuests $_) -and (& $guestMet $_) })
        $gStaged = @($policies | Where-Object { (& $stateOf $_) -eq 'enabledForReportingButNotEnforced' -and (& $targetsGuests $_) -and (& $guestMet $_) } | ForEach-Object { & $nameOf $_ })
        # A policy names guest types, and may limit them to some organizations. Each of the
        # six types is covered only by a policy that selects it for every organization.
        $guestTypes = Get-TPCAGuestTypeNames
        $cands = @(); $gNarrowed = [ordered]@{}; $gTypesUnread = @(); $byType = [ordered]@{}
        foreach ($type in @($guestTypes.Keys)) { $byType[$type] = @() }
        foreach ($p in $gEnabled) {
            $nar = @(& $narrowingOf $p)
            $scope = & $guestScopeOf $p
            if ($null -ne $scope -and -not $scope.AllTenants) { $nar += 'applies to guests from only some organizations' }
            if ($nar.Count -gt 0) { $gNarrowed[(& $nameOf $p)] = ($nar -join '; '); continue }
            $cand = [pscustomobject]@{ Name = (& $nameOf $p); Exclusions = @(& $userGroupExclusions $p) }
            $cands += $cand
            if ($null -eq $scope) { $gTypesUnread += $cand.Name; continue }
            foreach ($type in @($scope.Types)) { if ($byType.Contains($type)) { $byType[$type] += $cand } }
        }
        $gcov = Get-TPExclusionCoverage -Candidates $cands
        $kinds = @(); $typesMissing = @(); $typeExceptions = @()
        foreach ($type in @($guestTypes.Keys)) {
            $tc = Get-TPExclusionCoverage -Candidates $byType[$type]
            $kinds += $tc.Kind
            if ($tc.Kind -eq 'None') { $typesMissing += $guestTypes[$type] }
            if ($tc.Kind -eq 'Exceptions') { $typeExceptions += @($tc.Exceptions) }
        }
        # Exclusions are judged type by type. A policy whose types were not returned
        # answers for no type in particular, so then the policies are judged as one set.
        if ($cands.Count -gt 0 -and $gTypesUnread.Count -eq 0) {
            $kind = if ($kinds -contains 'Exceptions') { 'Exceptions' } elseif ($kinds -contains 'Unproven') { 'Unproven' } elseif ($kinds -contains 'Full') { 'Full' } else { 'None' }
            $names = @($cands | ForEach-Object { $_.Name })
            $gcov = [ordered]@{ Kind = $kind; Names = $names; FullNames = $names; Exceptions = @($typeExceptions | Sort-Object -Unique) }
        }
        $typesOf = { param($p) if (& $legacyGuests $p) { return 'all' }; $t = [string](Get-TPNestedProperty -Object $p -Path 'Conditions.Users.IncludeGuestsOrExternalUsers.GuestOrExternalUserTypes' -Default ''); if ($t) { $t } else { 'types not returned' } }
        $describe = { param($names) (@($gEnabled | Where-Object { (& $nameOf $_) -in @($names) } | ForEach-Object { "$(& $nameOf $_) [$(& $fmt $_); guest types: $(& $typesOf $_)]" })) -join ', ' }
        switch ($gcov.Kind) {
            'Full' {
                $v += "Guest or external users have a sign-in frequency of 24 hours or less (or every time) from an enabled policy selecting them: $(& $describe $gcov.FullNames)."
                $cur += 'Guests: covered at 24 hours or less'
            }
            'Exceptions' {
                $v += "Guest or external users have a sign-in frequency of 24 hours or less from: $(& $describe $gcov.Names)."
                $guestNote = 'guest or external users'
                foreach ($x in @($gcov.Exceptions)) { if (-not $sharedExclusions.Contains([string]$x)) { $sharedExclusions.Add([string]$x) } }
                $cur += 'Guests: covered at 24 hours or less, with shared exclusions'
            }
            'Unproven' {
                $v += "Guest or external users have a sign-in frequency of 24 hours or less from: $(& $describe $gcov.Names)."
                $u += 'whether any guest is excluded from every counted guest policy; the policies exclude different users or groups and group membership was not resolved.'
                $cur += 'Guests: covered at 24 hours or less, exclusions unproven'
            }
            default {
                if ($listIncomplete) {
                    $u += 'whether guest or external users have a sign-in frequency of 24 hours or less, because the Conditional Access policy list could not be read in full.'
                    $cur += 'Guests: not assessed (policy list incomplete)'
                } else {
                    # "All users in the directory, including B2B guests" (Microsoft Learn,
                    # "Conditional Access: Users, groups, agents, and workload identities"). Microsoft's
                    # test counts only a policy that selects guests, and so does this control, but
                    # the sessions are then not unlimited and the finding does not say they are.
                    $everyone = @($policies | Where-Object { (& $stateOf $_) -eq 'enabled' -and (Test-TPCAAllUsers -Policy $_) -and (& $guestMet $_) -and @(& $narrowingOf $_).Count -eq 0 } | ForEach-Object { & $nameOf $_ })
                    $s += "No enabled policy that selects guest or external users sets a sign-in frequency of 24 hours or less (or every time)$(if ($everyone.Count) { ". $($everyone -join ', ') limits the sessions of all users, which includes B2B guests, but Microsoft's check counts only a policy that selects guests." } else { ', so a guest''s session follows the default rolling window of up to 90 days.' })"
                    $cur += 'Guests: no policy at 24 hours or less'
                }
            }
        }
        if ($gcov.Kind -ne 'None' -and $typesMissing.Count -gt 0) {
            $missingText = $typesMissing -join ', '
            if ($gTypesUnread.Count -gt 0) {
                $u += "whether these guest or external user types are covered, because the guest types $($gTypesUnread -join ', ') selects were not returned: $missingText."
            } elseif ($listIncomplete) {
                $u += "whether these guest or external user types have a sign-in frequency of 24 hours or less, because the Conditional Access policy list could not be read in full: $missingText."
            } else {
                $s += "These guest or external user types have no sign-in frequency of 24 hours or less, because no counted policy selects them for every organization: $missingText."
            }
            $cur += "Guest types not covered: $missingText"
        }
        if (($gcov.Kind -eq 'None' -or $typesMissing.Count -gt 0) -and -not $listIncomplete) {
            foreach ($n in @($gNarrowed.Keys)) { $s += "'$n' sets a short sign-in frequency for guests but $($gNarrowed[$n]), so it is not counted." }
            if ($gStaged.Count -gt 0) { $s += "Report-only for guests (enforces nothing, not counted): $($gStaged -join ', ')." }
        }
    }

    if ($sharedExclusions.Count -gt 0) {
        $who = @(@($byExclusionNote, $guestNote) | Where-Object { $_ }) -join ' and '
        $sentence = "every counted policy for $who excludes the same principal(s), so their sessions are not limited: $((@($sharedExclusions) | ForEach-Object { Get-TPCAPrincipalLabel -Principal $_ }) -join ', '). If these are emergency-access accounts, record them as an approved exception (the tenant's EmergencyAccess record in Config/baseline-exceptions), which reports the exclusion as approved and keeps it named."
        $s += $sentence
        $ao = @(@($sharedExclusions) | ForEach-Object { [ordered]@{ Principal = [string]$_; Exclusion = 'SharedByEveryQualifyingPolicy'; Sentence = $sentence } })
    }
    if ($sifUnread.Count -gt 0) {
        $u += "whether $($sifUnread -join ', ') turn their sign-in frequency control on, because its on/off setting was not read; they are not counted."
        if ($s.Count -gt 0) {
            # A policy not counted could meet what these say is missing, so
            # they are not asserted.
            $u += "whether the following stand, since a policy whose sign-in frequency setting was not read may cover them: $($s -join ' ')"
            $s = @()
        }
    }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit `
        -Verified $v -Shortfalls $s -NotEstablished $u -AffectedObjects $ao `
        -CurrentValue ($cur -join '; ') -RequiredValue $required
}

# ── AAD-11.1 Device Code Authentication Flow Blocked ─────────────────────────
function Test-TPControlAADDeviceCode {
    [CmdletBinding()] param()
    $cid = 'AAD-11.1'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Satisfied' -Severity 'Informational' `
            -Detail 'Device code flow is blocked by Security Defaults. Microsoft documents: ''After security defaults are enabled in your tenant, authentication requests that use device code flow are blocked''; applications or devices that depend on it cannot complete sign-in while Security Defaults is enabled.' `
            -CurrentValue 'Device code flow blocked by Security Defaults' -RequiredValue 'Device code flow blocked for all users (Conditional Access policy or Security Defaults)'
        return
    }
    # The signal IS collected: Invoke-TPCollectAADCAPolicies stores each policy's
    # authentication-flow condition as Conditions.AuthFlows (the raw Graph
    # authenticationFlows object, which carries transferMethods). A CA policy that
    # blocks device code has transferMethods containing 'deviceCode'.
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Conditional Access policy data not collected'; return
    }
    # Security Defaults not read and no CA policy On: it may be on (Satisfied)
    # or off (the Gap below). An unread state is never "disabled".
    if (Test-TPSecurityDefaultsUnresolved) {
        Add-TPSecurityDefaultsUnreadFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Question 'whether device code flow is blocked' `
            -IfOn 'it blocks authentication requests that use device code flow' `
            -IfOff 'no Conditional Access policy blocks it'
        return
    }
    $dcPolicies = @($ca.Data['Policies'] | Where-Object {
        $_.State -eq 'enabled' -and
        ((@($_.Conditions.AuthFlows) | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'transferMethods') }) -join ',') -match 'deviceCode' -and
        # A policy that scopes device code but only requires MFA still lets
        # the flow run — the phishing kits relay the MFA prompt too.
        (Test-TPCAGrantRequires -Policy $_ -Any @('block'))
    })
    # Combined coverage: all users, all applications, no extra condition; exclusions are
    # judged across every qualifying policy (see Get-TPCAEffectiveCoverage). The
    # device-code flow condition is what this control judges, so it does not narrow.
    $cov = Get-TPCAEffectiveCoverage -Policies $dcPolicies -RequiredClientAppTypes (Get-TPCAInteractiveClientAppTypes) -AllowAuthFlows
    if ($cov.Kind -ne 'None' -or @($cov.Narrowed).Count -gt 0) {
        $cv = Get-TPCACoverageVerdict -Coverage $cov -What 'The device code authentication flow is blocked'
        Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit `
            -Verified $cv.Verified -Shortfalls $cv.Shortfalls -NotEstablished $cv.NotEstablished -AffectedObjects $cv.AffectedObjects `
            -CurrentValue "Device code flow block: $($cov.Kind) coverage$(if ($cov.Names.Count) { ' by ' + ($cov.Names -join ', ') })" `
            -RequiredValue 'CA policy blocking the device code flow for all users on all applications (or Security Defaults)'
    } else {
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail 'Device code authentication flow is not blocked. Attackers use this flow in phishing campaigns where victims visit a URL and enter a code — no password required to compromise the account.' -CurrentValue 'No CA policy blocks deviceCodeFlow' -RequiredValue 'CA policy blocking deviceCodeFlow for all users' -Remediation $ctrl.Remediation
    }
}

# ── AAD-11.2 No Guest Users in Highly Privileged Roles ───────────────────────
# A guest is a user whose userType is Guest (Microsoft's definition, the one the
# Zero Trust check reads) or whose UPN carries #EXT#; a privileged role is one in
# the tool's own lists or one Microsoft marks isPrivileged (beta role
# definitions, read by the roles collector as IsPrivileged / PrivilegedRoleIds).
# Permanent AND eligible assignments count: an eligible guest can activate.
# Satisfied needs every input that could hide a guest: both assignment reads,
# Microsoft's privileged flags, resolved role names, and a userType on every
# user principal. A results file from before userType or the flags were read is
# not assessed, never a pass.
function Test-TPControlAADNoGuestInPrivRoles {
    [CmdletBinding()] param()
    $cid = 'AAD-11.2'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $roles = Get-TPRawData -Key 'AAD-DirectoryRoles'
    if (-not $roles -or -not $roles.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'Directory role data not collected'; return
    }
    $privRoleNames = @(
        'Global Administrator','Privileged Role Administrator','Security Administrator',
        'Exchange Administrator','SharePoint Administrator','Teams Administrator',
        'Application Administrator','Cloud Application Administrator','Conditional Access Administrator',
        'Intune Administrator','User Administrator','Authentication Policy Administrator'
    )
    if (@($roles.Data['RoleAssignments']).Count -eq 0 -and -not (Test-TPRoleSectionCollected -Roles $roles -Section 'RoleAssignments')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Role assignment enumeration did not complete (see Exceptions) — guest privileged access could not be assessed.'
        return
    }
    # The collector's roleDefinitions sub-query is independent of the
    # assignments read; a failed lookup degrades every RoleDefinitionName to the
    # raw role-template GUID, so the name match finds nothing.
    if (-not (Test-TPRoleNamesResolved -Assignments $roles.Data['RoleAssignments'])) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Role definition names did not resolve (role-template lookup failed), so guest privileged-role membership could not be reliably identified by role name. Not assessed.'
        return
    }
    $flagsRead = [string](Get-TPNestedProperty -Object $roles -Path 'Data.SectionStatus.PrivilegedRoleFlags' -Default '') -eq 'Collected'
    $msPriv = @{}
    foreach ($rid in @(Get-TPNestedProperty -Object $roles -Path 'Data.PrivilegedRoleIds' -Default @() | Where-Object { $_ })) { $msPriv[[string]$rid] = $true }
    $eligStatus = [string](Get-TPNestedProperty -Object $roles -Path 'Data.SectionStatus.RoleEligibilitySchedules' -Default '')
    $eligRead = $eligStatus -eq 'Collected'
    $pool = @(@(Get-TPNestedProperty -Object $roles -Path 'Data.RoleAssignments' -Default @()) +
              @(Get-TPNestedProperty -Object $roles -Path 'Data.RoleEligibilitySchedules' -Default @()) +
              @(Get-TPNestedProperty -Object $roles -Path 'Data.AllPrivilegedAssignments' -Default @())) | Where-Object { $null -ne $_ }
    $isPrivRole = { param($a)
        ([string](Get-TPObjectField -Item $a -Key 'RoleDefinitionName' -Default '')) -in $privRoleNames -or
        (Get-TPObjectField -Item $a -Key 'IsPriv' -Default $false) -eq $true -or
        $msPriv.ContainsKey([string](Get-TPObjectField -Item $a -Key 'RoleDefinitionId' -Default '')) }
    $isUser = { param($a) [string](Get-TPObjectField -Item $a -Key 'PrincipalType' -Default '') -match 'user$' }
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $guestPriv = [System.Collections.Generic.List[object]]::new()
    $typeUnknown = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($a in $pool) {
        if (-not (& $isPrivRole $a)) { continue }
        $upn  = [string](Get-TPObjectField -Item $a -Key 'PrincipalUPN' -Default '')
        $type = [string](Get-TPObjectField -Item $a -Key 'PrincipalUserType' -Default '')
        $guest = ($type -eq 'Guest') -or ($upn -like '*#EXT#*')
        if (-not $guest) {
            if ((& $isUser $a) -and -not $type) { $null = $typeUnknown.Add($(if ($upn) { $upn } else { [string](Get-TPObjectField -Item $a -Key 'PrincipalId' -Default '') })) }
            continue
        }
        $key = "$(Get-TPObjectField -Item $a -Key 'PrincipalId' -Default $upn)|$(Get-TPObjectField -Item $a -Key 'RoleDefinitionId' -Default (Get-TPObjectField -Item $a -Key 'RoleDefinitionName' -Default ''))"
        if ($seen.Add($key)) { $guestPriv.Add($a) }
    }
    if ($guestPriv.Count -gt 0) {
        $named = @($guestPriv | ForEach-Object {
            $how = if ([string](Get-TPObjectField -Item $_ -Key 'Source' -Default '') -eq 'eligible' -or (Get-TPObjectField -Item $_ -Key 'MemberType' -Default $null)) { 'eligible' } else { 'assigned' }
            "$([string](Get-TPObjectField -Item $_ -Key 'PrincipalDisplayName' -Default '?')) ($([string](Get-TPObjectField -Item $_ -Key 'RoleDefinitionName' -Default '?')), $how)" } | Sort-Object -Unique)
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "$($guestPriv.Count) guest role assignment(s) to privileged roles: $($named -join ', '). Guest accounts are outside your identity governance — compromised guest accounts escalate to tenant admin." -CurrentValue "Guest admins: $($guestPriv.Count)" -RequiredValue 'Zero guest accounts in privileged roles, assigned or eligible' -Remediation $ctrl.Remediation
        return
    }
    $missing = @()
    if (-not $eligRead) { $missing += "PIM eligible assignments were not read (status: $(if ($eligStatus) { $eligStatus } else { 'not recorded' })), so a guest eligible for a privileged role would not be seen" }
    if (-not $flagsRead) { $missing += "Microsoft's privileged-role flags (isPrivileged) were not read, so only the tool's fixed role list was checked and a guest in another privileged role would not be seen" }
    if ($typeUnknown.Count -gt 0) { $missing += "the user type of $($typeUnknown.Count) privileged role holder(s) was not recorded, so a guest without #EXT# in the UPN would not be seen ($((@($typeUnknown) | Select-Object -First 5) -join ', '))" }
    if ($missing.Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "No guest was found in a privileged role, but $($missing -join '; '). Not assessed."
        return
    }
    Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "No guest account (user type Guest, or #EXT# in the UPN) holds or is eligible for a privileged directory role ($($msPriv.Count) role(s) Microsoft marks privileged, plus the tool's own list). Role-assignable groups are not expanded." -CurrentValue '0 guest accounts in privileged roles'
}

# ── AAD-11.3 Risky Service Principals and Applications Reviewed ───────────────
function Test-TPControlAADRiskyServicePrincipals {
    [CmdletBinding()] param()
    $cid = 'AAD-11.3'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $auth = Get-TPRawData -Key 'AAD-AuthPolicies'
    if (-not $auth -or -not $auth.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Auth policy data not collected'; return
    }
    # $null = endpoint not reachable (scope not consented, or no Workload Identities
    # Premium so detections never run) — honest NotApplicable, not a false pass.
    $risky = Get-TPNestedProperty -Object $auth -Path 'Data.RiskyServicePrincipals' -Default $null
    if ($null -eq $risky) {
        $why = if (Test-TPGraphScopeMissing -Scope 'IdentityRiskyServicePrincipal.Read.All') { Get-TPConsentMissingDetail -Scope 'IdentityRiskyServicePrincipal.Read.All' }
               else { 'Risky workload-identity data unavailable (requires IdentityRiskyServicePrincipal.Read.All consent and Workload Identities Premium); not assessed.' }
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail $why; return
    }
    $risky = @($risky)
    # atRisk / confirmedCompromised are the states that demand action; remediated,
    # dismissed, confirmedSafe and none are resolved or benign.
    $active = @($risky | Where-Object { (Get-TPObjectField -Item $_ -Key 'RiskState') -in @('atRisk','confirmedCompromised') })
    if ($active.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "No service principals are currently flagged at-risk by Identity Protection ($($risky.Count) workload identities evaluated)."
    } else {
        $names = @($active | ForEach-Object { $n = [string](Get-TPObjectField -Item $_ -Key 'DisplayName'); if ($n) { $n } else { [string](Get-TPObjectField -Item $_ -Key 'AppId') } }) | Select-Object -First 10
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit `
            -Detail "$($active.Count) service principal(s) are flagged at-risk or confirmed compromised by Identity Protection. Compromised workload identities can hold OAuth grants that persist through user password resets and MFA. Investigate and remediate." `
            -CurrentValue "$($active.Count) risky SP(s): $($names -join ', ')" `
            -RequiredValue 'Zero at-risk / confirmed-compromised service principals' `
            -Remediation $ctrl.Remediation `
            -AffectedObjects $active
    }
}

# ── AAD-11.4 Token Protection (Binding) Conditional Access ───────────────────
function Test-TPControlAADTokenProtection {
    [CmdletBinding()] param()
    $cid = 'AAD-11.4'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail 'No token protection (binding) is in force: it is a Conditional Access session control Security Defaults does not provide. AiTM phishing steals session tokens and replays them from attacker infrastructure; token binding ties tokens to the originating device.' `
            -CurrentValue 'Security Defaults enabled; no Conditional Access policy in force' -RequiredValue 'Enabled CA policy requiring token protection' `
            -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'CA data not collected'; return
    }
    # Token protection is sessionControls.secureSignInSession, readable only in
    # the beta shape. Without that section it cannot be seen either way. (The
    # old match on signInFrequency.authenticationType read "re-authenticate
    # every time" as token binding.)
    if (-not (Test-TPSectionCollected $ca 'TokenProtection')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'TokenProtection was not collected (the beta Conditional Access read did not complete); not assessed.'
        return
    }
    # A token-protection policy counts only when it is what Microsoft's Windows
    # deployment guide builds and CIS 5.2.2.16 audits: some users (not None); the
    # three resources token protection supports, Office 365 Exchange Online, Office
    # 365 SharePoint Online and Microsoft Teams Services, each selected and none
    # excluded (Microsoft warns the policy should be configured for these
    # applications only, so All resources is not counted); the Windows platform
    # selected (not "any device", and not excluded); the client apps condition set to
    # mobile apps and desktop clients only (the guide warns that browser leaves
    # MSAL.js apps blocked); and no location, device-filter or risk condition
    # narrowing it. A policy scoped to All resources, without Windows, or without the
    # client-app condition used to pass.
    $exo = '00000002-0000-0ff1-ce00-000000000000'; $spo = '00000003-0000-0ff1-ce00-000000000000'; $teams = 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe'
    $appNames = @{ $exo = 'Office 365 Exchange Online'; $spo = 'Office 365 SharePoint Online'; $teams = 'Microsoft Teams Services' }
    $tpShort = { param($p)
        $why = @()
        $inc = @(Get-TPNestedProperty -Object $p -Path 'Conditions.Platforms' -Default @() | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $exc = @(Get-TPNestedProperty -Object $p -Path 'Conditions.ExcludePlatforms' -Default @() | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        if ($inc -notcontains 'windows' -or $exc -contains 'windows') { $why += $(if ($inc -contains 'all') { 'targets any device rather than selecting the Windows platform' } else { 'does not include the Windows platform' }) }
        $u = @(@(Get-TPNestedProperty -Object $p -Path 'Conditions.Users.IncludeUsers' -Default @()) + @(Get-TPNestedProperty -Object $p -Path 'Conditions.Users.IncludeGroups' -Default @()) + @(Get-TPNestedProperty -Object $p -Path 'Conditions.Users.IncludeRoles' -Default @()) | Where-Object { $_ -and $_ -ne 'None' })
        if ($u.Count -eq 0) { $why += 'includes no users' }
        $apps = @(Get-TPNestedProperty -Object $p -Path 'Conditions.Applications.Include' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $appX = @(Get-TPNestedProperty -Object $p -Path 'Conditions.Applications.Exclude' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
        if ($apps -contains 'All') { $why += 'targets All resources rather than Office 365 Exchange Online, Office 365 SharePoint Online and Microsoft Teams Services (Microsoft says to configure token protection for these applications only)' }
        else {
            $missing = @(@($exo, $spo, $teams) | Where-Object { $apps -notcontains $_ -or $appX -contains $_ } | ForEach-Object { $appNames[$_] })
            if ($missing.Count) { $why += "does not target $($missing -join ', ')" }
        }
        $types = @(Get-TPNestedProperty -Object $p -Path 'Conditions.ClientAppTypes' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
        if (($types -join ',') -ne 'mobileAppsAndDesktopClients') { $why += "does not limit client apps to mobile apps and desktop clients (client apps: $(if ($types.Count) { $types -join ', ' } else { 'not configured' }))" }
        foreach ($n in @(Get-TPCANarrowing -Policy $p -Ignore @('applies to only some users, groups or roles', 'applies to only some applications', 'applies to no application', 'excludes some applications', 'limited to some device platforms'))) { $why += $n }
        $why }
    $tpPolicies = @(@($ca.Data['Policies']) | Where-Object { $null -ne $_ -and (Get-TPNestedProperty -Object $_ -Path 'SessionControls.SecureSignInSession' -Default $null) -eq $true })
    $narrow = @($tpPolicies | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -in @('enabled','enabledForReportingButNotEnforced') -and @(& $tpShort $_).Count -gt 0 } |
        ForEach-Object { "'$([string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '?'))' requires token protection but $((& $tpShort $_) -join ' and ')" })
    $narrowNote = if ($narrow.Count) { " Not counted: $($narrow -join '; ')." } else { '' }
    $required = 'Enabled CA policy requiring token protection of all users, Windows platform, client apps = mobile apps and desktop clients only, target resources = Office 365 Exchange Online, Office 365 SharePoint Online and Microsoft Teams Services'
    # CIS 5.2.2.16 audits the policy and asks only that it includes users. Who is left out
    # is a shortfall of its own: a policy for one pilot account used to pass. The scope the
    # guide prescribes (applications, platform, client apps) is judged above, so only the
    # users are left to judge here.
    $live = @($tpPolicies | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -eq 'enabled' -and @(& $tpShort $_).Count -eq 0 })
    if ($live.Count -gt 0) {
        $cov = Get-TPCAEffectiveCoverage -Policies $live -Ignore @('applies to only some applications', 'limited to some device platforms', 'excludes some applications')
        $cv  = Get-TPCACoverageVerdict -Coverage $cov -What 'Token protection (binding) is required' -Scope 'in Exchange Online, SharePoint Online and Teams on Windows desktop clients'
        $v = @("A token protection policy is enabled for Office 365 Exchange Online, Office 365 SharePoint Online and Microsoft Teams Services on Windows mobile apps and desktop clients: $(@($live | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '?') }) -join ', ').") + @($cv.Verified)
        if ($narrowNote) { $v += $narrowNote.Trim() }
        Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $v -Shortfalls $cv.Shortfalls -NotEstablished $cv.NotEstablished -AffectedObjects $cv.AffectedObjects `
            -CurrentValue "Enabled ($($live.Count) policy(ies)), all-user coverage: $($cov.Kind)" -RequiredValue $required
        return
    }
    Add-TPCAPolicyTierFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies $tpPolicies `
        -Match { @(& $tpShort $_).Count -eq 0 } `
        -What 'Token protection (binding) for Exchange Online, SharePoint Online and Teams on Windows desktop clients' `
        -EnabledDetail 'token protection binds session tokens to the originating device.' `
        -MissingDetail "no enabled token protection (binding) Conditional Access policy covers Office 365 Exchange Online, Office 365 SharePoint Online and Microsoft Teams Services on Windows mobile apps and desktop clients. AiTM phishing steals session tokens and replays them from attacker infrastructure; token binding ties tokens to the originating device.$narrowNote" `
        -RequiredValue $required
}

# ── AAD-11.5 Continuous Access Evaluation Enabled ────────────────────────────
function Test-TPControlAADContinuousAccess {
    [CmdletBinding()] param()
    $cid = 'AAD-11.5'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail 'Continuous access evaluation strict enforcement is not in force: it is a Conditional Access session control Security Defaults does not provide.' `
            -CurrentValue 'Security Defaults enabled; no Conditional Access policy in force' -RequiredValue 'Enabled CA policy with continuous access evaluation strict enforcement' `
            -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'CA data not collected'; return
    }
    # Continuous access evaluation itself is on by default; what this control asks for is
    # strict location enforcement, which a Conditional Access policy turns on: "immediately
    # stopping access if the IP address detected by the resource provider isn't allowed by
    # Conditional Access policy" (Microsoft Learn, "Strictly enforce location policies using
    # continuous access evaluation"). Graph values are strictEnforcement / strictLocation;
    # 'strict' never matched. Stored as the mode string; older data nested it under .Mode.
    $caePolicies = @($ca.Data['Policies'] | Where-Object {
        $cae = Get-TPNestedProperty -Object $_ -Path 'SessionControls.ContinuousAccessEvaluation' -Default ''
        if ($cae -is [System.Collections.IDictionary] -or $cae -is [pscustomobject]) { $cae = Get-TPObjectField -Item $cae -Key 'Mode' -Default '' }
        [string]$cae -in @('strictEnforcement','strictLocation')
    })
    if (@($caePolicies | Where-Object { $_.State -eq 'enabled' }).Count -eq 0) {
        # The mode is read from the beta policy list (v1.0 has no such session control).
        # A failed beta read, or results from before that read (a status table without
        # the key), leave the mode unread: not assessed, never a Gap. Results with no
        # status table at all keep their earlier behavior.
        $status = Get-TPObjectField -Item $ca.Data -Key 'SectionStatus' -Default $null
        if ($null -ne $status) {
            $caeStatus = [string](Get-TPObjectField -Item $status -Key 'ContinuousAccessEvaluation' -Default '')
            if ($caeStatus -ne 'Collected') {
                $why = if ($caeStatus) { "the beta Conditional Access read was $caeStatus" } else { 'these results predate reading it from the beta Conditional Access list' }
                Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
                    -Detail "Continuous access evaluation mode not read: $why. Graph v1.0 does not return the session control, so its absence there is not evidence."
                return
            }
        }
    }
    # Judged on who it covers: the same page ends its rollout when the setting is "applied
    # across the target user base". It belongs in a location-based policy, so the policy's
    # own location condition is how it works and does not limit it.
    Add-TPCACoverageFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies $caePolicies `
        -What 'Strict location enforcement (continuous access evaluation) is turned on' `
        -Missing 'no enabled Conditional Access policy turns on strict location enforcement (the default; continuous access evaluation itself is active).' `
        -Consequence 'In the default mode, a client whose address the resource sees as not allowed can be given a short-lived token instead of being blocked, so a stolen token replayed from elsewhere is not stopped at once.' `
        -StagedIsGap `
        -Limits @{ RequiredClientAppTypes = (Get-TPCAInteractiveClientAppTypes); Ignore = @('limited to some locations', 'excludes some locations') } `
        -RequiredValue 'Enabled CA policy for all users on all applications with continuous access evaluation strict location enforcement'
}

# ── AAD-11.6 Cross-Tenant Access Inbound Trust Settings ──────────────────────
function Test-TPControlAADCrossTenantAccess {
    [CmdletBinding()] param()
    $cid = 'AAD-11.6'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    $auth = Get-TPRawData -Key 'AAD-AuthPolicies'
    if (-not $auth -or -not $auth.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'Auth policy data not collected'; return
    }
    # Empty is not clean. The collector reported success, but this section
    # may not have landed — a failed sub-query leaves it absent or empty,
    # and reading that as compliance is a false pass on a control nobody
    # checked. Not assessed is the only honest verdict.
    if (-not (Test-TPSectionCollected $auth 'CrossTenantAccess')) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'CrossTenantAccess was not collected; not assessed.'
        return
    }
    $xtap = Get-TPNestedProperty -Object $auth -Path 'Data.CrossTenantAccess'
    if (-not $xtap) {
        # No data is not half credit.
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'The cross-tenant access default policy was not returned; not assessed. Verify in Entra ID > External Identities > Cross-tenant access settings that inbound defaults do not trust MFA or device compliance from other tenants.'
        return
    }
    # Either trust returned true is a Gap; Satisfied needs both returned false.
    # An omitted value is unknown, and defaulting it to false was a false pass.
    $trustsMFA    = Get-TPNestedProperty -Object $xtap -Path 'InboundTrust.IsMfaAccepted' -Default $null
    $trustsDevice = Get-TPNestedProperty -Object $xtap -Path 'InboundTrust.IsCompliantDeviceAccepted' -Default $null
    $anyTrusted = ($trustsMFA -eq $true) -or ($trustsDevice -eq $true)
    if (-not $anyTrusted -and ($trustsMFA -isnot [bool] -or $trustsDevice -isnot [bool])) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'The cross-tenant default policy did not return its inbound MFA and device trust settings; not assessed.'
        return
    }
    # Partner configurations. The control judges the default: trusting a named
    # partner is the documented way to grant trust deliberately, so a partner
    # does not change the verdict. Each partner whose effective trust accepts
    # MFA or compliant devices is named for confirmation. A flag the partner
    # leaves null inherits the default (Microsoft Learn,
    # crossTenantAccessPolicyConfigurationPartner), and a list that was not
    # read is said, never read as "no partner trusts".
    $partnerNote = ''
    # Get-TPRuleList keeps "no partners" (an empty list) distinct from "not
    # read" ($null, including a results file from before partners were read).
    $partners = Get-TPRuleList -Item (Get-TPObjectField -Item $auth -Key 'Data' -Default $null) -Key 'CrossTenantPartners'
    if ($null -eq $partners -or -not (Test-TPSectionCollected $auth 'CrossTenantPartners')) {
        $partnerNote = ' The cross-tenant partner configurations could not be read, so partner-specific trust was not checked.'
    } else {
        $effective = { param($p, [string] $Key, $Default)
            $v = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $p -Key $Key -Default $null)
            if ($null -eq $v) { $Default } else { $v } }
        $trusting = @(foreach ($p in @($partners | Where-Object { $null -ne $_ })) {
            $what = @()
            if ((& $effective $p 'IsMfaAccepted' $trustsMFA) -eq $true) { $what += 'MFA' }
            if ((& $effective $p 'IsCompliantDeviceAccepted' $trustsDevice) -eq $true) { $what += 'Device Compliance' }
            if ($what.Count) { "$([string](Get-TPObjectField -Item $p -Key 'TenantId' -Default '?')) ($($what -join ', '))" }
        })
        if ($trusting.Count) {
            $shown = @($trusting | Select-Object -First 10) -join '; '
            $more = if ($trusting.Count -gt 10) { " and $($trusting.Count - 10) more" } else { '' }
            $partnerNote = " $($trusting.Count) partner tenant configuration(s) trust external claims: $shown$more. Confirm each partner trust is intended."
        }
    }
    if (-not $anyTrusted) {
        Add-TPFinding -ControlId $cid -State 'Satisfied' -Category $ctrl.Category -Title $ctrl.Title -Severity 'Informational' -FrameworkIds $cit -Detail "Cross-tenant default inbound settings do not trust external MFA or device compliance claims.$partnerNote"
    } else {
        $trusted = @(); if ($trustsMFA -eq $true) { $trusted += 'MFA' }; if ($trustsDevice -eq $true) { $trusted += 'Device Compliance' }
        Add-TPFinding -ControlId $cid -State 'Gap' -Category $ctrl.Category -Title $ctrl.Title -Severity $ctrl.Severity -FrameworkIds $cit -Detail "Default inbound cross-tenant trust accepts: $($trusted -join ', ') from all external tenants. An attacker in any tenant could satisfy your MFA/compliance requirements using their own tenant's weaker controls.$partnerNote" -CurrentValue "Trusts: $($trusted -join ', ')" -RequiredValue 'No trust of external MFA or device compliance by default' -Remediation $ctrl.Remediation
    }
}

# ── AAD-11.7 Privileged Access Workstation Indicator ─────────────────────────
function Test-TPControlAADPrivilegedWorkstation {
    [CmdletBinding()] param()
    $cid = 'AAD-11.7'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail 'No device-scoped policy for privileged roles is in force: Security Defaults requires 16 administrator roles to complete MFA at every sign-in but does not restrict the devices they sign in from.' `
            -CurrentValue 'Security Defaults enabled; no Conditional Access policy in force' -RequiredValue 'Enabled CA policy restricting privileged roles to managed devices' `
            -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'CA data not collected'; return
    }
    # Microsoft's privileged access workstation check needs BOTH halves: an
    # enabled policy for a privileged role that requires a compliant device, and
    # an enabled policy for a privileged role that blocks every device outside a
    # device filter (filter mode exclude, grant block), which is what keeps
    # administrators on the designated workstations. Either alone, a hybrid-join
    # requirement, a filter of any other mode, or a policy for a role that is not
    # privileged used to pass. Privileged = a role this tenant's catalog marks
    # (the tool's list, IsPriv, or Microsoft's isPrivileged flag). Each half is
    # judged on the policy's other scope with Get-TPCANarrowing (role scope, and
    # for the block half its device filter, are expected); a narrower policy is
    # named, not counted, and a report-only one is a shortfall naming it.
    $roleRaw = Get-TPRawData -Key 'AAD-DirectoryRoles'
    $privIds = @{}
    # Roles not on the tool's list whose Microsoft isPrivileged flag was not
    # read: neither privileged nor not privileged. A policy scoped only to them
    # is neither counted nor called "no privileged role included".
    $flagUnread = @{}
    if ($roleRaw -and (Get-TPObjectField -Item $roleRaw -Key 'Success' -Default $false) -eq $true) {
        foreach ($d in @(Get-TPNestedProperty -Object $roleRaw -Path 'Data.RoleDefinitions' -Default @())) {
            $did = [string](Get-TPObjectField -Item $d -Key 'Id' -Default '')
            $msFlag = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $d -Key 'IsPrivileged' -Default $null)
            if ((Get-TPObjectField -Item $d -Key 'IsPriv' -Default $false) -eq $true -or $msFlag -eq $true) {
                $privIds[$did] = $true
            } elseif ($null -eq $msFlag -and $did) {
                $flagUnread[$did] = [string](Get-TPObjectField -Item $d -Key 'DisplayName' -Default $did)
            }
        }
        foreach ($rid in @(Get-TPNestedProperty -Object $roleRaw -Path 'Data.PrivilegedRoleIds' -Default @() | Where-Object { $_ })) { $privIds[[string]$rid] = $true }
        foreach ($rid in @($flagUnread.Keys)) { if ($privIds.ContainsKey($rid)) { $flagUnread.Remove($rid) } }
    }
    $pols = @(@($ca.Data['Policies']) | Where-Object { $null -ne $_ })
    $nameOf = { param($p) [string](Get-TPObjectField -Item $p -Key 'DisplayName' -Default '?') }
    $stateOf = { param($p) [string](Get-TPObjectField -Item $p -Key 'State' -Default '') }
    $rolesOf = { param($p) @(Get-TPNestedProperty -Object $p -Path 'Conditions.Users.IncludeRoles' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
    $roleScoped = @($pols | Where-Object { @(& $rolesOf $_).Count -gt 0 })
    # An all-users policy covers administrators too, whatever roles it names.
    $privScoped = @($pols | Where-Object { (Test-TPCAAllUsers $_) -or @(& $rolesOf $_ | Where-Object { $privIds.ContainsKey($_) }).Count -gt 0 })
    $unknownScoped = @($roleScoped | Where-Object { $_ -notin $privScoped -and @(& $rolesOf $_ | Where-Object { $flagUnread.ContainsKey($_) }).Count -gt 0 })
    $usersIgnore = 'applies to only some users, groups or roles'
    $judge = { param([object[]] $Candidates, [string[]] $Ignore, [string[]] $Clients)
        $ok = @(); $okPolicies = @(); $narrow = @(); $staged = @()
        foreach ($p in $Candidates) {
            $nar = @(Get-TPCANarrowing -Policy $p -RequiredClientAppTypes $Clients -Ignore $Ignore)
            if ($nar.Count) { if ((& $stateOf $p) -in @('enabled','enabledForReportingButNotEnforced')) { $narrow += "'$(& $nameOf $p)' $($nar -join '; ')" }; continue }
            if ((& $stateOf $p) -eq 'enabled') { $ok += (& $nameOf $p); $okPolicies += $p } elseif ((& $stateOf $p) -eq 'enabledForReportingButNotEnforced') { $staged += (& $nameOf $p) }
        }
        [pscustomobject]@{ Ok = $ok; OkPolicies = $okPolicies; Narrow = $narrow; Staged = $staged } }
    $needsCompliant = { param($p) Test-TPCAGrantRequires -Policy $p -Any @('compliantDevice') }
    $pawSel = { param($p)
            [string](Get-TPNestedProperty -Object $p -Path 'Conditions.Devices.FilterMode' -Default '') -eq 'exclude' -and
            [string](Get-TPNestedProperty -Object $p -Path 'Conditions.Devices.FilterRule' -Default '') -and
            @(Get-TPNestedProperty -Object $p -Path 'GrantControls.BuiltInControls' -Default @()) -contains 'block' }
    $compliant = & $judge @($privScoped | Where-Object { & $needsCompliant $_ }) @($usersIgnore) (Get-TPCAInteractiveClientAppTypes)
    $pawBlock  = & $judge @($privScoped | Where-Object { & $pawSel $_ }) @($usersIgnore, 'limited by a device filter') (Get-TPCAInteractiveClientAppTypes)
    # The same judgment over policies scoped only to roles whose flag was not
    # read: one that would count leaves its half not established, never a shortfall.
    $compliantMaybe = @((& $judge @($unknownScoped | Where-Object { & $needsCompliant $_ }) @($usersIgnore) (Get-TPCAInteractiveClientAppTypes)).Ok)
    $pawMaybe       = @((& $judge @($unknownScoped | Where-Object { & $pawSel $_ }) @($usersIgnore, 'limited by a device filter') (Get-TPCAInteractiveClientAppTypes)).Ok)
    # Every role on the tool's privileged list must be covered, and nobody left out: a
    # policy naming one administrator role, or excluding a group, used to pass for all.
    # A role whose flag was not recorded, or a role list that failed beside the flags, leaves
    # open which roles that is: never "every role is covered".
    $mustCover = [ordered]@{}; $mayNeedCover = [ordered]@{}
    foreach ($d in @(Get-TPNestedProperty -Object $roleRaw -Path 'Data.RoleDefinitions' -Default @())) {
        $did = [string](Get-TPObjectField -Item $d -Key 'Id' -Default '')
        if (-not $did) { continue }
        $onList = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $d -Key 'IsPriv' -Default $null)
        if ($onList -eq $true) { $mustCover[$did] = [string](Get-TPObjectField -Item $d -Key 'DisplayName' -Default $did) }
        elseif ($null -eq $onList) { $mayNeedCover[$did] = [string](Get-TPObjectField -Item $d -Key 'DisplayName' -Default $did) }
    }
    $v = @(); $sf = @(); $ne = @(); $ao = @()
    foreach ($half in @(
            @{ R = $compliant; Maybe = $compliantMaybe; Ok = 'A privileged role must use a compliant device'; Miss = 'no enabled Conditional Access policy for a privileged role requires a compliant device' },
            @{ R = $pawBlock;  Maybe = $pawMaybe; Ok = 'Privileged roles are blocked outside the designated devices (device filter, exclude mode, block)'; Miss = 'no enabled Conditional Access policy for a privileged role blocks every device outside a device filter (filter mode exclude, grant block), so administrators are not kept on designated workstations' })) {
        $r = $half.R
        if (@($r.Ok).Count) {
            $v += "$($half.Ok): $(@($r.Ok) -join ', ')."
            $rc = Get-TPCARoleCoverage -Policies $r.OkPolicies -Roles $mustCover
            if (@($rc.Uncovered).Count) { $sf += "$(@($r.Ok) -join ', ') $(if (@($r.Ok).Count -eq 1) { 'does' } else { 'do' }) not cover $(@($rc.Uncovered).Count) of the $($mustCover.Count) privileged roles in this tenant's role catalog: $(@($rc.Uncovered) -join ', ')." }
            $open = @((Get-TPCARoleCoverage -Policies $r.OkPolicies -Roles $mayNeedCover).Uncovered)
            if ($open.Count) { $ne += "whether $(@($r.Ok) -join ', ') must also cover $($open -join ', '), because whether that is a privileged role was not recorded." }
            elseif ($mustCover.Count + $mayNeedCover.Count -eq 0 -and @($r.OkPolicies | Where-Object { Test-TPCAAllUsers $_ }).Count -eq 0) { $ne += "whether $(@($r.Ok) -join ', ') covers every privileged role, because the tenant's list of directory roles was not read." }
            if (@($rc.Unproven).Count) { $ne += "whether any holder of $(@($rc.Unproven) -join ', ') is excluded from every one of $(@($r.Ok) -join ', '); each excludes different users or groups and group membership was not resolved." }
            if (@($rc.Exceptions).Count) {
                $cv = Get-TPCACoverageVerdict -Coverage ([ordered]@{ Kind = 'Exceptions'; Names = @($r.Ok); FullNames = @(); Exceptions = @($rc.Exceptions); Narrowed = @() }) -What $half.Ok
                # Both halves usually exclude the same emergency account: said once.
                if (@($cv.Shortfalls | Where-Object { $_ -notin $sf }).Count) { $sf += @($cv.Shortfalls | Where-Object { $_ -notin $sf }); $ao += @($cv.AffectedObjects) }
            }
        }
        else {
            $m = $half.Miss
            if (@($r.Staged).Count) { $m += "; report-only, which enforces nothing: $(@($r.Staged) -join ', ')" }
            if (@($r.Narrow).Count) { $m += "; narrower and not counted: $(@($r.Narrow) -join '; ')" }
            if ($privIds.Count -eq 0) { $ne += "whether a privileged role is targeted: the tenant's role catalog was not read." }
            elseif (@($half.Maybe).Count) {
                $roleNames = @(@($unknownScoped | ForEach-Object { & $rolesOf $_ }) | Where-Object { $flagUnread.ContainsKey($_) } | ForEach-Object { $flagUnread[$_] } | Sort-Object -Unique | Select-Object -First 5) -join ', '
                $ne += "whether $($half.Ok.Substring(0,1).ToLowerInvariant() + $half.Ok.Substring(1)): $(@($half.Maybe) -join ', ') include no role known to be privileged, and Microsoft's isPrivileged flag was not read for the role(s) they include ($roleNames)."
            }
            else { $sf += "$m." }
        }
    }
    $other = @($roleScoped | Where-Object { $_ -notin $privScoped -and $_ -notin $unknownScoped -and (& $stateOf $_) -eq 'enabled' -and ([string](Get-TPNestedProperty -Object $_ -Path 'Conditions.Devices.FilterRule' -Default '') -or (Test-TPCAGrantRequires -Policy $_ -Any @('compliantDevice','domainJoinedDevice'))) } | ForEach-Object { & $nameOf $_ })
    if ($other.Count -and $privIds.Count) { if ($sf.Count) { $sf += "Not counted (no privileged role included): $($other -join ', ')." } else { $v += "Not counted (no privileged role included): $($other -join ', ')." } }
    Add-TPExpectedStateFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Verified $v -Shortfalls $sf -NotEstablished $ne -AffectedObjects $ao `
        -CurrentValue "Compliant-device policy: $(if (@($compliant.Ok).Count) { @($compliant.Ok) -join ', ' } else { 'none' }); PAW device-filter block: $(if (@($pawBlock.Ok).Count) { @($pawBlock.Ok) -join ', ' } else { 'none' })" `
        -RequiredValue 'Enabled CA policy for privileged roles requiring a compliant device, and an enabled CA policy for privileged roles blocking devices outside a device filter (exclude mode)'
}

# ── AAD-11.8 Terms of Use for External Access ─────────────────────────────────
function Test-TPControlAADTermsOfUse {
    [CmdletBinding()] param()
    $cid = 'AAD-11.8'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail 'No Terms of Use acceptance is required: Terms of Use is a Conditional Access grant control Security Defaults does not provide.' `
            -CurrentValue 'Security Defaults enabled; no Conditional Access policy in force' -RequiredValue 'Enabled CA policy requiring Terms of Use acceptance' `
            -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'CA data not collected'; return
    }
    # Required, not one alternative beside MFA, and of everyone on every application: a
    # policy for one group, one application or one platform used to pass. Microsoft requires
    # one exclusion, because per-device terms of use do not support the Microsoft Intune
    # Enrollment app: "Ensure that it's excluded from any Conditional Access policy requiring
    # Terms of Use" (Microsoft Learn, "Microsoft Entra terms of use").
    $touListed = @(@($ca.Data['Policies']) | Where-Object { $null -ne $_ -and @(Get-TPNestedProperty -Object $_ -Path 'GrantControls.TermsOfUse' -Default @() | Where-Object { $_ }).Count -gt 0 })
    $required  = @($touListed | Where-Object { Test-TPCAGrantRequires -Policy $_ -Any @('termsOfUse') })
    $optional  = @($touListed | Where-Object { $_ -notin $required -and [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -eq 'enabled' } | ForEach-Object { [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '?') })
    Add-TPCACoverageFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies $required `
        -What 'Terms of use acceptance is required' `
        -Missing 'no enabled Conditional Access policy requires everyone to accept terms of use.' `
        -Consequence 'Terms of use record that a person acknowledged acceptable use; for guests and external contractors they are often the only such record.' `
        -Note $(if ($optional.Count) { "Not counted (terms of use is only one alternative in the grant, so it can be skipped): $($optional -join ', ')." } else { '' }) `
        -Limits @{ RequiredClientAppTypes = (Get-TPCAInteractiveClientAppTypes); AllowExcludedApps = @('d4ebce55-015a-49b5-a083-c84d1797ae8c') } `
        -RequiredValue 'Enabled CA policy requiring terms of use acceptance of all users on all applications (the Microsoft Intune Enrollment app may be excluded)'
}

# ── AAD-11.9 Workload Identity CA Policy ─────────────────────────────────────
function Test-TPControlAADWorkloadIdentityCA {
    [CmdletBinding()] param()
    $cid = 'AAD-11.9'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail 'No Conditional Access policy applies to workload identities: Security Defaults has no policy for service principals, and Conditional Access for workload identities also needs the Workload Identities Premium license.' `
            -CurrentValue 'Security Defaults enabled; no Conditional Access policy in force' -RequiredValue 'Enabled CA policy scoped to workload identities' `
            -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -Detail 'CA data not collected'; return
    }
    # Microsoft's risk-based policy for workload identities: every service principal the
    # tenant owns, All resources, high service principal risk, block (Microsoft Learn,
    # "Microsoft Entra Conditional Access for workload identities"). A policy for a few
    # selected service principals, or for low risk alone, used to pass. A location-only
    # workload policy is named, not counted.
    $isSp  = { param($p) @(Get-TPNestedProperty -Object $p -Path 'Conditions.ClientApplications.IncludeServicePrincipals' -Default @() | Where-Object { $_ }).Count -gt 0 }
    $live  = @(@($ca.Data['Policies']) | Where-Object { $null -ne $_ -and (& $isSp $_) -and [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -in @('enabled', 'enabledForReportingButNotEnforced') })
    $nameOf = { param($p) [string](Get-TPObjectField -Item $p -Key 'DisplayName' -Default '?') }
    $blocksHigh = { param($p) @(Get-TPNestedProperty -Object $p -Path 'Conditions.ServicePrincipalRiskLevels' -Default @()) -contains 'high' -and (Test-TPCAGrantRequires -Policy $p -Any @('block')) }
    $limits = @{ Subject = 'ServicePrincipal'; Ignore = @('applies only at certain risk levels') }
    $wholeAndEnabled = { param($p) [string](Get-TPObjectField -Item $p -Key 'State' -Default '') -eq 'enabled' -and (& $blocksHigh $p) -and @(Get-TPCANarrowing -Policy $p @limits).Count -eq 0 }
    # Settings an older results file does not hold: the risk condition, and whether an
    # attribute filter limits the service principals. Not assessed, unless another policy
    # answers the question.
    $riskUnread = @($live | Where-Object { -not (Test-TPFieldPresent -Item (Get-TPObjectField -Item $_ -Key 'Conditions' -Default $null) -Key 'ServicePrincipalRiskLevels') })
    $filterUnread = @($live | Where-Object { $_ -notin $riskUnread -and (& $wholeAndEnabled $_) -and $null -eq (Get-TPNestedProperty -Object $_ -Path 'Conditions.ClientApplications.ServicePrincipalFilterPresent' -Default $null) })
    if (@($live | Where-Object { $_ -notin $riskUnread -and $_ -notin $filterUnread -and (& $wholeAndEnabled $_) }).Count -eq 0 -and ($riskUnread.Count + $filterUnread.Count) -gt 0) {
        $what = @(
            if ($riskUnread.Count) { "the service principal risk condition of $(@($riskUnread | ForEach-Object { & $nameOf $_ }) -join ', ')" }
            if ($filterUnread.Count) { "whether an attribute filter limits $(@($filterUnread | ForEach-Object { & $nameOf $_ }) -join ', ')" }
        ) -join ' and '
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "Workload identity Conditional Access policies were found, but $what was not recorded (a results file from before it was collected), so whether every service principal is blocked at high risk is not known. Not assessed."
        return
    }
    $other = @($live | Where-Object { -not (& $blocksHigh $_) } | ForEach-Object { & $nameOf $_ })
    Add-TPCACoverageFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies @($live | Where-Object { & $blocksHigh $_ }) `
        -What 'High service principal risk is blocked' -Who 'every service principal this tenant owns' -Limits $limits `
        -Missing 'no enabled Conditional Access policy blocks workload identities (service principals) at high service principal risk.' `
        -Consequence 'A compromised service principal keeps its access until someone revokes it by hand.' `
        -Note $(if ($other.Count) { "Not counted (applies to workload identities without blocking them at high service principal risk): $($other -join ', ')." } else { '' }) `
        -RequiredValue 'Enabled CA policy: all service principals this tenant owns, all resources, service principal risk High, grant Block'
}


function Test-TPControlAADRiskyAgentsBlocked {
    [CmdletBinding()] param()
    # CISA SCuBA MS.AAD.9.1v1, "Risky AI agents SHALL be blocked". Microsoft's
    # policy: Agents > All agent identities, All resources, Agent risk = High,
    # Grant = Block (https://learn.microsoft.com/entra/identity/conditional-access/policy-agent-block-high-risk).
    # Graph beta: conditions.agentIdRiskLevels is a flags enum that can read
    # "medium,high"; targeting is conditions.clientApplications.includeAgentIdServicePrincipals.
    $cid = 'AAD-11.10'; $ctrl = Get-TPControlById -ControlId $cid; if (-not $ctrl) { return }
    $cit = Get-TPFrameworkCitations -ControlId $cid
    if ((Get-TPSecurityDefaultsState) -eq $true) {
        Add-TPSecurityDefaultsFinding -ControlId $cid -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -State 'Gap' -Severity $ctrl.Severity `
            -Detail 'No Conditional Access policy blocks risky agent identities: Security Defaults has no agent policy, and Conditional Access does not apply while it is on.' `
            -CurrentValue 'Security Defaults enabled; no Conditional Access policy in force' -RequiredValue 'Enabled CA policy blocking all agent identities at high agent risk' `
            -Remediation $ctrl.Remediation -NeedsConditionalAccess
        return
    }
    $ca = Get-TPRawData -Key 'AAD-CAPolicies'
    if (-not $ca -or -not $ca.Success) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit -Detail 'CA data not collected'; return
    }
    # Agent risk and agent targeting are read only from the beta policy list.
    $ss = Get-TPObjectField -Item $ca.Data -Key 'SectionStatus' -Default $null
    $beta = if ($ss) { [string](Get-TPObjectField -Item $ss -Key 'PolicyCompleteness' -Default 'Collected') } else { 'Collected' }
    if ($beta -ne 'Collected') {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "The beta Conditional Access policy list, the only read that returns agent identity targeting and agent risk, did not complete ($beta). Not assessed."
        return
    }
    $pols = @(@($ca.Data['Policies']) | Where-Object { $null -ne $_ })
    $live = @($pols | Where-Object { [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -in @('enabled','enabledForReportingButNotEnforced') })
    $cap = { param($p) Get-TPNestedProperty -Object $p -Path 'Conditions.ClientApplications' -Default $null }
    if (@($live | Where-Object { $c = & $cap $_; -not $c -or -not (Test-TPFieldPresent -Item $c -Key 'IncludeAgentIdServicePrincipals') }).Count -gt 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail 'Agent identity targeting was not recorded on the Conditional Access policies (a results file from before it was collected), so whether any policy blocks risky agents is not known. Not assessed.'
        return
    }
    # The flags enum arrives as an array or as one comma-separated string.
    $riskOf = { param($p) @(@(Get-TPNestedProperty -Object $p -Path 'Conditions.AgentIdRiskLevels' -Default @()) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ }) }
    $agentsOf = { param($p) @(Get-TPNestedProperty -Object $p -Path 'Conditions.ClientApplications.IncludeAgentIdServicePrincipals' -Default @() | Where-Object { $_ }) }
    # Matches ScubaGear v2.0.0's MS.AAD.9.1v1 check (AADConfig.rego,
    # AIAgentsBaseCheck): resources "All" or "AllAgentIdResources", client app
    # types "all", agent risk includes high, grant block, and agent identities
    # include the literal "All" (All agent identities). A GUID list is selected
    # agents, which leaves every other agent unprotected.
    $blocksHigh = { param($p) (& $riskOf $p) -contains 'high' -and @(Get-TPNestedProperty -Object $p -Path 'GrantControls.BuiltInControls' -Default @()) -contains 'block' -and
                              @(@(Get-TPNestedProperty -Object $p -Path 'Conditions.Applications.Include' -Default @()) | Where-Object { $_ -in @('All','AllAgentIdResources') }).Count -gt 0 -and
                              @(Get-TPNestedProperty -Object $p -Path 'Conditions.ClientAppTypes' -Default @('all')) -contains 'all' }
    $nameOf = { param($p) [string](Get-TPObjectField -Item $p -Key 'DisplayName' -Default '?') }
    # "All resources" and "All agent identities" hold only when nothing narrows them: an
    # application filter ("Filters for applications are evaluated at token issuance runtime,
    # not configuration", Learn, "Conditional Access: Filter for applications"), an excluded
    # application, a platform, location or device condition, or an agent identity attribute
    # filter (Graph beta agentIdServicePrincipalFilter: rules on custom security attributes
    # "to include/exclude agent identities in the policy"). The tool reads none of those
    # attributes, so who and what such a policy reaches is not known: it is named with the
    # reason and not counted (Get-TPCANarrowing -Subject Agent). $blocksHigh has already
    # judged the include scope, where AllAgentIdResources counts beside All, and the risk.
    $limits = @{ Subject = 'Agent'; Ignore = @('applies to only some applications', 'applies only at certain risk levels') }
    $whole  = { param($p) (& $blocksHigh $p) -and @(Get-TPCANarrowing -Policy $p @limits).Count -eq 0 }
    $filterOf = { param($p) Get-TPNestedProperty -Object $p -Path 'Conditions.ClientApplications.AgentIdFilterPresent' -Default $null }
    # A results file from before the attribute filter was read: a policy that would pass is
    # not known to cover every agent.
    $unreadFilter = @($live | Where-Object { (& $whole $_) -and $null -eq (& $filterOf $_) })
    $read = @($live | Where-Object { (& $whole $_) -and $null -ne (& $filterOf $_) -and [string](Get-TPObjectField -Item $_ -Key 'State' -Default '') -eq 'enabled' })
    if ($unreadFilter.Count -gt 0 -and $read.Count -eq 0) {
        Add-TPFinding -ControlId $cid -State 'NotApplicable' -Category $ctrl.Category -Title $ctrl.Title -FrameworkIds $cit `
            -Detail "A risky-agent block policy was found ($(@($unreadFilter | ForEach-Object { & $nameOf $_ }) -join ', ')), but whether an agent identity attribute filter limits it was not recorded (a results file from before it was collected), so whether it covers every agent is not known. Not assessed."
        return
    }
    # Agents every such policy excludes are not protected: Partial, named (ScubaGear fails a
    # policy whose agent exclusions are not approved in its configuration).
    Add-TPCACoverageFinding -ControlId $cid -Control $ctrl -FrameworkIds $cit -Policies @($live | Where-Object { (& $blocksHigh $_) -and @(& $agentsOf $_).Count -gt 0 }) `
        -What 'High agent risk is blocked' -Who 'all agent identities' -Scope 'on all resources' -Limits $limits `
        -Missing 'no enabled Conditional Access policy blocks all agent identities at high agent risk on all resources.' `
        -Consequence 'A compromised or misused agent keeps its access until someone revokes it by hand.' `
        -RequiredValue 'Enabled CA policy: all agent identities, all resources, agent risk High, grant Block'
}
