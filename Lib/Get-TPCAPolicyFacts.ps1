#Requires -Version 7.6
#
# Get-TPCAPolicyFacts.ps1
#
# Purpose: The one place that reads Conditional Access policy FACTS: primitive
#   readings of a single policy (its state, its grant controls and grant
#   alternatives, whether it targets all users and all resources, the users,
#   roles and resources it includes or excludes, its client app types, its
#   risk-level conditions, its sign-in frequency). A fact says what the policy
#   object holds; it never decides whether that is enough. Judgments stay with
#   their owners: the scored evaluators (Evaluators/Test-TPControl*.ps1), the
#   effective-coverage helpers (Lib/Get-TPEffectiveCoverage.ps1), the CA view
#   (Lib/Get-TPConditionalAccessView.ps1), What If (Lib/Invoke-TPCAWhatIf.ps1)
#   and the Maester-style checklist (Lib/Get-TPCAChecklist.ps1) all read
#   through these functions and judge on their own terms.
#   Module scope only (not exported), like the other Lib helpers.
# Dependencies: Get-TPNestedProperty, Get-TPObjectField, Test-TPFieldPresent.
# Data keys consumed / set: none (each function takes one policy object, in the
#   shape Invoke-TPCollectAADCAPolicies stores). Graph scopes / cmdlets: none.

# ── Conditional Access reading helpers ───────────────────────────────────────
# A grant with operator OR is satisfied by ANY of its controls, so "requires
# MFA" holds only when every alternative is MFA (or an authentication
# strength). "compliantDevice OR mfa" requires neither. A custom control
# (grantControls.customAuthenticationFactors, a third-party MFA provider) is
# an alternative like any other: "mfa OR custom control" lets the custom
# provider satisfy the grant, so it does not require Entra MFA; left out of
# this list, that grant read as MFA mandatory.
function Get-TPCAGrantAlternatives {
    [CmdletBinding()]
    param([AllowNull()] $Policy)
    $builtIn = @(Get-TPNestedProperty -Object $Policy -Path 'GrantControls.BuiltInControls' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $alts = [System.Collections.Generic.List[string]]::new()
    foreach ($b in $builtIn) { $alts.Add($b) }
    if ([string](Get-TPNestedProperty -Object $Policy -Path 'GrantControls.AuthStrengthId' -Default '')) { $alts.Add('authStrength') }
    foreach ($t in @(Get-TPNestedProperty -Object $Policy -Path 'GrantControls.TermsOfUse' -Default @() | Where-Object { $_ })) { $alts.Add('termsOfUse') }
    foreach ($c in @(Get-TPNestedProperty -Object $Policy -Path 'GrantControls.CustomControls' -Default @() | Where-Object { $_ })) { $alts.Add('customControl') }
    $op = [string](Get-TPNestedProperty -Object $Policy -Path 'GrantControls.Operator' -Default '')
    [pscustomobject]@{ Operator = (Get-TPCAGrantOperator -Operator $op -ControlCount $alts.Count); Controls = @($alts) }
}

# The grant operator, read one way for every caller (Get-TPCAGrantAlternatives,
# the MFA rule below and What If): 'OR' when the grant combines several
# controls with OR, in any letter case, otherwise 'AND'. One control needs no
# operator. With several, a missing operator is AND, the default Microsoft
# Learn documents (Conditional Access: Grant: "By default, Conditional Access
# requires all selected controls"); Graph documents no other value than AND
# and OR (conditionalAccessGrantControls resource type).
function Get-TPCAGrantOperator {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Operator, [int] $ControlCount)
    if ($ControlCount -gt 1 -and ([string]$Operator).Trim() -eq 'OR') { return 'OR' }
    return 'AND'
}

function Test-TPCAGrantRequires {
    <# True when satisfying the grant NECESSARILY involves one of $Any. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Policy, [Parameter(Mandatory)] [string[]] $Any)
    $g = Get-TPCAGrantAlternatives -Policy $Policy
    if ($g.Controls.Count -eq 0) { return $false }
    if ($g.Operator -eq 'OR') { return (@($g.Controls | Where-Object { $_ -notin $Any }).Count -eq 0) }
    return (@($g.Controls | Where-Object { $_ -in $Any }).Count -gt 0)
}

# ── The one rule for "this grant requires MFA" (issue #441) ─────────────────
# AAD-1.2, What If (Invoke-TPCAWhatIfEvaluation) and the AI readiness review's
# MFA condition read this function; none keeps a copy. An alternative is MFA
# when it is the 'mfa' built-in control, or an authentication strength whose
# requirementsSatisfied is 'mfa'. Microsoft Learn: an authentication strength
# "may or may not fulfill the requirements to grant an MFA claim", and
# requirementsSatisfied ("whether this authentication strength grants the MFA
# claim") is 'none' or 'mfa' (authenticationStrengthPolicy resource type); a
# custom strength can allow single-factor combinations such as a password, SMS
# sign-in or a QR code (Conditional Access authentication strengths; Create and
# manage custom authentication strengths). So a strength's id alone says
# nothing about MFA. Under AND one MFA alternative makes MFA required; under
# OR every alternative must be MFA, so a device, terms of use, a custom control
# or a non-MFA strength beside it lets a sign-in through without MFA.
#
# A strength whose requirementsSatisfied was not returned (a results file from
# before the collector stored it, or a response without it) is not read: it is
# never counted as MFA and never as a non-MFA alternative, so the result is
# 'NotRead' when it decides the answer. -Offered asks the weaker question
# "is MFA one of the ways to satisfy the grant" (AAD-1.2's part-way finding).
#
# Returns 'Required', 'NotRequired' or 'NotRead'. -Policy takes the shape the
# collector stores; -Grant takes Get-TPCAGrantAlternatives' shape (Operator,
# Controls) with -StrengthRequirement, for a caller that reads Graph's own
# shape (What If), and the operator as Graph returned it: the rule reads it
# through Get-TPCAGrantOperator.
function Get-TPCAGrantMfaRequirement {
    [CmdletBinding(DefaultParameterSetName = 'Policy')]
    [OutputType([string])]
    param(
        [Parameter(ParameterSetName = 'Policy', Position = 0)] [AllowNull()] $Policy,
        [Parameter(Mandatory, ParameterSetName = 'Grant')] [AllowNull()] $Grant,
        [Parameter(ParameterSetName = 'Grant')] [AllowNull()] [AllowEmptyString()] [string] $StrengthRequirement = '',
        [switch] $Offered
    )
    if ($PSCmdlet.ParameterSetName -eq 'Policy') {
        $Grant = Get-TPCAGrantAlternatives -Policy $Policy
        $StrengthRequirement = [string](Get-TPNestedProperty -Object $Policy -Path 'GrantControls.AuthStrengthRequirementsSatisfied' -Default '')
    }
    $controls = @(Get-TPObjectField -Item $Grant -Key 'Controls' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ })
    if ($controls.Count -eq 0) { return 'NotRequired' }
    $kinds = @(foreach ($c in $controls) {
        if ($c -eq 'mfa') { 'Mfa' }
        elseif ($c -eq 'authStrength') {
            if ([string]::IsNullOrEmpty($StrengthRequirement)) { 'NotRead' } elseif ($StrengthRequirement -eq 'mfa') { 'Mfa' } else { 'Other' }
        }
        else { 'Other' }
    })
    $isOr = ((Get-TPCAGrantOperator -Operator ([string](Get-TPObjectField -Item $Grant -Key 'Operator' -Default '')) -ControlCount $controls.Count) -eq 'OR')
    # "Some alternative must be satisfied" (OR, or -Offered) asks for every
    # alternative to be MFA; "every control must be satisfied" (AND) for one.
    if ($isOr -and -not $Offered) {
        if ($kinds -contains 'Other') { return 'NotRequired' }
        if ($kinds -contains 'NotRead') { return 'NotRead' }
        return 'Required'
    }
    if ($kinds -contains 'Mfa') { return 'Required' }
    if ($kinds -contains 'NotRead') { return 'NotRead' }
    return 'NotRequired'
}

# The words a finding uses for policies the rule answered NotRead: which
# policies, why (the strength's requirementsSatisfied was not returned) and
# what to check. One sentence so every caller names the same cause.
# -Offered words it for the part-way question ("asks for MFA").
function Get-TPCAMfaNotReadText {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object[]] $Policies, [switch] $Offered)
    $named = @(@($Policies) | Where-Object { $null -ne $_ } | ForEach-Object {
        $n = [string](Get-TPObjectField -Item $_ -Key 'DisplayName' -Default '')
        $sn = [string](Get-TPNestedProperty -Object $_ -Path 'GrantControls.AuthStrengthName' -Default '')
        "'$n'$(if ($sn) { " (authentication strength '$sn')" })"
    })
    $one = $named.Count -eq 1
    $verb = if ($Offered) { if ($one) { 'asks for MFA' } else { 'ask for MFA' } } else { if ($one) { 'requires MFA' } else { 'require MFA' } }
    "whether $($named -join ', ') $verb`: the requirementsSatisfied of $(if ($one) { 'its authentication strength' } else { 'their authentication strengths' }) was not returned, so whether $(if ($one) { 'it grants' } else { 'they grant' }) the MFA claim was not read. Check under Authentication methods > Authentication strengths in the Microsoft Entra admin center whether $(if ($one) { 'the strength allows' } else { 'each strength allows' }) only multifactor combinations; a results file written before the collector stored requirementsSatisfied lacks it, and a new assessment reads it."
}

function Test-TPCAAllUsers {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Policy)
    return (@(Get-TPNestedProperty -Object $Policy -Path 'Conditions.Users.IncludeUsers' -Default @()) -contains 'All')
}

function Test-TPCAAllApps {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Policy)
    return (@(Get-TPNestedProperty -Object $Policy -Path 'Conditions.Applications.Include' -Default @()) -contains 'All')
}

# Whether the policy also selects its applications by a filter. Graph v1.0
# (conditionalAccessApplications): applicationFilter "defines the
# dynamic-application-syntax rule to include/exclude cloud applications" by custom
# security attributes. The tool does not read those attributes, so which
# applications such a policy reaches is not known.
function Test-TPCAApplicationFilter {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Policy)
    return ((Get-TPNestedProperty -Object $Policy -Path 'Conditions.Applications.ApplicationFilterPresent' -Default $false) -eq $true)
}

# ── Raw lists ────────────────────────────────────────────────────────────────
# Each returns the stored strings of one policy field: $null and empty entries
# dropped, every entry a [string], an absent field an empty array (absent is
# "nothing listed", which the CALLER judges: a fact does not decide whether a
# missing condition means "not read").
function Get-TPCAPolicyList {
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()] $Policy, [Parameter(Mandatory)] [string] $Path)
    return @(Get-TPNestedProperty -Object $Policy -Path $Path -Default @() | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { [string]$_ })
}

function Get-TPCAPolicyState {
    <# The policy's stored state ('enabled', 'enabledForReportingButNotEnforced', 'disabled'), or '' when absent. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Policy)
    return [string](Get-TPNestedProperty -Object $Policy -Path 'State' -Default '')
}

function Get-TPCABuiltInGrantControls { [CmdletBinding()] [OutputType([string[]])] param([AllowNull()] $Policy) return @(Get-TPCAPolicyList -Policy $Policy -Path 'GrantControls.BuiltInControls') }
function Get-TPCACustomGrantControls  { [CmdletBinding()] [OutputType([string[]])] param([AllowNull()] $Policy) return @(Get-TPCAPolicyList -Policy $Policy -Path 'GrantControls.CustomControls') }
function Get-TPCAIncludedUsers        { [CmdletBinding()] [OutputType([string[]])] param([AllowNull()] $Policy) return @(Get-TPCAPolicyList -Policy $Policy -Path 'Conditions.Users.IncludeUsers') }
function Get-TPCAIncludedRoles        { [CmdletBinding()] [OutputType([string[]])] param([AllowNull()] $Policy) return @(Get-TPCAPolicyList -Policy $Policy -Path 'Conditions.Users.IncludeRoles') }
function Get-TPCAExcludedRoles        { [CmdletBinding()] [OutputType([string[]])] param([AllowNull()] $Policy) return @(Get-TPCAPolicyList -Policy $Policy -Path 'Conditions.Users.ExcludeRoles') }
function Get-TPCAIncludedApps         { [CmdletBinding()] [OutputType([string[]])] param([AllowNull()] $Policy) return @(Get-TPCAPolicyList -Policy $Policy -Path 'Conditions.Applications.Include') }
function Get-TPCAClientAppTypes       { [CmdletBinding()] [OutputType([string[]])] param([AllowNull()] $Policy) return @(Get-TPCAPolicyList -Policy $Policy -Path 'Conditions.ClientAppTypes') }
function Get-TPCAUserRiskLevels       { [CmdletBinding()] [OutputType([string[]])] param([AllowNull()] $Policy) return @(Get-TPCAPolicyList -Policy $Policy -Path 'Conditions.UserRiskLevels') }
function Get-TPCASignInRiskLevels     { [CmdletBinding()] [OutputType([string[]])] param([AllowNull()] $Policy) return @(Get-TPCAPolicyList -Policy $Policy -Path 'Conditions.SignInRiskLevels') }

# Every client app type a policy can select. CIS Microsoft 365 v7.0.0 audits the
# risk policies (5.2.2.6, 5.2.2.7) as scoped to every client app, so a policy that
# leaves some out is reported, not counted toward the CIS requirement.
function Get-TPCAAllClientAppTypes {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @('browser', 'mobileAppsAndDesktopClients', 'exchangeActiveSync', 'other')
}

function Get-TPCASignInFrequencyEveryTime {
    <#
    .SYNOPSIS
        'EveryTime' when a policy's sign-in frequency session control is on and set to every
        time, 'Other' when it is off, absent or periodic, 'NotRead' when a results file
        predates the read (no SignInFrequency key, or an enabled control with neither a
        FrequencyInterval nor a Type to tell the two apart).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Policy)
    $sc = Get-TPObjectField -Item $Policy -Key 'SessionControls' -Default $null
    if (-not (Test-TPFieldPresent -Item $sc -Key 'SignInFrequency')) { return 'NotRead' }
    $sif = Get-TPObjectField -Item $sc -Key 'SignInFrequency' -Default $null
    if ($null -eq $sif -or (Get-TPObjectField -Item $sif -Key 'IsEnabled' -Default $false) -ne $true) { return 'Other' }
    if (Test-TPFieldPresent -Item $sif -Key 'FrequencyInterval') {
        return $(if ([string](Get-TPObjectField -Item $sif -Key 'FrequencyInterval' -Default '') -eq 'everyTime') { 'EveryTime' } else { 'Other' })
    }
    if ([string](Get-TPObjectField -Item $sif -Key 'Type' -Default '')) { return 'Other' }
    return 'NotRead'
}
