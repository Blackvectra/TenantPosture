#Requires -Version 7.6
#
# Get-TPRunConflict.ps1
# TenantPosture
# Purpose: The one table of Invoke-TPAssessment.ps1 parameter combinations that are
#          refused before anything signs in or is written, and the check that applies it.
#
# Sets:     nothing (pure lookup)
# Consumes: nothing
# Cmdlets:  none
#
# WHY
# ---
# Invoke-TPAssessment.ps1 has several modes that take over the run: -Web, -RegisterApp,
# -DistributionListsOnly and -FromResults each dispatch on their own path, and
# -WhatIfConnections stops after connecting. The first three are deprecated switches that
# forward to Start-TPViewer.ps1, Register-TPTenant.ps1 and
# Invoke-TPDistributionListAssessment.ps1; the entry point checks this table before it
# forwards, so their pairs are still refused for as long as the switches exist. A mode that is dispatched first silently
# drops the others, so a combination the script does not refuse runs something the
# operator did not ask for (attack surface analysis F301: -WhatIfConnections with
# -FromResults wrote every report with the output-folder check skipped). Parameter sets
# would refuse such pairs with PowerShell's generic "Parameter set cannot be resolved";
# this table refuses them with a reason and exit 4.
#
# RULES
# -----
# * Every refusal lives here. The entry point calls Get-TPRunConflict once, right after
#   the module loads, prints each conflict and exits 4 ("Nothing was run.").
# * Every pair of mode switches (Get-TPRunModeSwitch) is either refused here or listed in
#   Get-TPRunModeCompatible with the reason it is safe; Testing/TP.RunConflict.Tests.ps1
#   fails on a pair that is neither, so a new mode cannot ship unclassified.
# * A rule fires when any parameter in When AND any parameter in With are bound to a
#   true value (-Web:$false does not count). Requirements that are not pairs (the
#   managed identity's routing domain, -RegisterApp's -TenantDomain) stay at their mode.

# The switches that choose what the run does. Each pair of them is classified below.
function Get-TPRunModeSwitch {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return [string[]]@('Web', 'RegisterApp', 'DistributionListsOnly', 'FromResults', 'WhatIfConnections', 'ManagedIdentity', 'ControlId', 'ExcludeControlId')
}

# Mode pairs that are allowed, each with the reason. A pair in neither this list nor the
# rules fails the test.
function Get-TPRunModeCompatible {
    [CmdletBinding()]
    param()
    return @(
        [ordered]@{ Pair = @('ControlId', 'ExcludeControlId');         Reason = 'Two halves of one control selection.' }
        [ordered]@{ Pair = @('ManagedIdentity', 'WhatIfConnections'); Reason = 'Diagnoses the managed-identity sign-in: it connects as the identity and stops.' }
        [ordered]@{ Pair = @('ManagedIdentity', 'ControlId');         Reason = 'A partial run signed in as the managed identity.' }
        [ordered]@{ Pair = @('ManagedIdentity', 'ExcludeControlId');  Reason = 'A partial run signed in as the managed identity.' }
        [ordered]@{ Pair = @('WhatIfConnections', 'ControlId');       Reason = 'Diagnoses the connections a partial run would make, then stops before collecting.' }
        [ordered]@{ Pair = @('WhatIfConnections', 'ExcludeControlId'); Reason = 'Diagnoses the connections a partial run would make, then stops before collecting.' }
    )
}

function Get-TPRunConflictRule {
    [CmdletBinding()]
    param()
    $sel = @('ControlId', 'ExcludeControlId')
    $selLabel = '-ControlId / -ExcludeControlId'
    return @(
        # ── Action modes: each runs its own path and exits, so only one per run.
        [ordered]@{ When = @('Web');                   Label = '-Web';                   With = @('RegisterApp');           Text = '-RegisterApp onboards a tenant; -Web starts the report viewer. Run them separately.' }
        [ordered]@{ When = @('Web');                   Label = '-Web';                   With = @('DistributionListsOnly'); Text = '-DistributionListsOnly runs the distribution-list scan; -Web starts the report viewer. Run them separately.' }
        [ordered]@{ When = @('Web');                   Label = '-Web';                   With = @('FromResults');           Text = '-FromResults republishes an earlier run; -Web starts the report viewer, which already shows past runs. Run them separately.' }
        [ordered]@{ When = @('RegisterApp');           Label = '-RegisterApp';           With = @('DistributionListsOnly'); Text = '-DistributionListsOnly runs the distribution-list scan; -RegisterApp onboards a tenant. Run them separately.' }
        [ordered]@{ When = @('RegisterApp');           Label = '-RegisterApp';           With = @('FromResults');           Text = '-FromResults republishes an earlier run; -RegisterApp onboards a tenant. Run them separately.' }
        [ordered]@{ When = @('DistributionListsOnly'); Label = '-DistributionListsOnly'; With = @('FromResults');           Text = '-FromResults republishes an earlier assessment; the distribution-list scan reads the tenant. Run them separately.' }

        # ── Connection diagnosis: it stops after connecting, and the output-folder check
        # is skipped for it on that premise. These modes are dispatched before the stop.
        [ordered]@{ When = @('WhatIfConnections'); Label = '-WhatIfConnections'; With = @('DistributionListsOnly'); Text = '-DistributionListsOnly runs the distribution-list scan, which reads every list and its members and writes the worksheets; -WhatIfConnections would not stop it.' }
        [ordered]@{ When = @('WhatIfConnections'); Label = '-WhatIfConnections'; With = @('FromResults');           Text = '-FromResults republishes an earlier run and signs in to nothing, so there is no connection to show; it would write every report.' }
        [ordered]@{ When = @('WhatIfConnections'); Label = '-WhatIfConnections'; With = @('RegisterApp');           Text = '-RegisterApp creates the app registration in the tenant; -WhatIfConnections would not stop it.' }
        [ordered]@{ When = @('WhatIfConnections'); Label = '-WhatIfConnections'; With = @('Web');                   Text = '-Web starts the report viewer, which signs in to nothing.' }

        # ── Managed identity: one sign-in method per run.
        [ordered]@{ When = @('ManagedIdentity'); Label = '-ManagedIdentity'; With = @('AppId', 'TenantId', 'CertificateThumbprint'); Text = '-AppId, -TenantId and -CertificateThumbprint are certificate sign-in; a managed identity uses none of them.' }
        [ordered]@{ When = @('ManagedIdentity'); Label = '-ManagedIdentity'; With = @('UserPrincipalName');     Text = '-UserPrincipalName is interactive sign-in; a managed identity has no account.' }
        [ordered]@{ When = @('ManagedIdentity'); Label = '-ManagedIdentity'; With = @('TenantDomain');          Text = '-TenantDomain looks up a certificate record in clients.json; a managed identity reaches only the tenant it lives in, so name that tenant with -OrganizationDomain.' }
        [ordered]@{ When = @('ManagedIdentity'); Label = '-ManagedIdentity'; With = @('RegisterApp');           Text = '-RegisterApp creates a certificate app; a managed identity needs none.' }
        [ordered]@{ When = @('ManagedIdentity'); Label = '-ManagedIdentity'; With = @('Web');                   Text = '-Web starts the report viewer, which signs in to nothing.' }
        [ordered]@{ When = @('ManagedIdentity'); Label = '-ManagedIdentity'; With = @('FromResults');           Text = '-FromResults republishes an earlier run and signs in to nothing.' }
        [ordered]@{ When = @('ManagedIdentity'); Label = '-ManagedIdentity'; With = @('DistributionListsOnly'); Text = '-DistributionListsOnly signs in on its own path, which has no managed-identity sign-in yet.' }

        # ── Control selection: resolved before anything signs in.
        [ordered]@{ When = $sel; Label = $selLabel; With = @('Quick');                 Text = '-Quick drops evaluators by severity and -ControlId selects controls by ID; choose one.' }
        [ordered]@{ When = $sel; Label = $selLabel; With = @('FromResults');           Text = '-FromResults republishes what an earlier run assessed; selecting controls there would hide results that run produced. Re-run against the tenant with -ControlId instead.' }
        [ordered]@{ When = $sel; Label = $selLabel; With = @('Web');                   Text = '-Web starts the report viewer, which assesses nothing; -ControlId applies to a command-line run.' }
        [ordered]@{ When = $sel; Label = $selLabel; With = @('RegisterApp');           Text = '-RegisterApp onboards a tenant and assesses nothing.' }
        [ordered]@{ When = $sel; Label = $selLabel; With = @('DistributionListsOnly'); Text = '-DistributionListsOnly runs the distribution-list scan, which has its own DL-* checks.' }
        [ordered]@{ When = $sel; Label = $selLabel; With = @('DeviceResults');         Text = '-DeviceResults adds the DEV-* endpoint checks, which are not in Config/controls.json and cannot be selected; run the endpoint checks in a full assessment.' }
        [ordered]@{ When = $sel; Label = $selLabel; With = @('SSPQuestionnaire');      Text = '-SSPQuestionnaire would ask the client about requirements this partial run did not evidence only because their controls were not selected.' }
        [ordered]@{ When = $sel; Label = $selLabel; With = @('MonthlyReport');         Text = '-MonthlyReport is a whole-tenant client deliverable; a partial run cannot feed it.' }
        [ordered]@{ When = $sel; Label = $selLabel; With = @('OnboardingReport');      Text = '-OnboardingReport is a first look at the whole tenant; a partial run cannot feed it. Run it on a full assessment.' }
        [ordered]@{ When = $sel; Label = $selLabel; With = @('ProspectSnapshot');      Text = '-ProspectSnapshot is a first look at the whole tenant; a partial run cannot feed it. Run it on a full assessment.' }

        # ── Report choice: -ReportView names reports, -JsonOnly writes none. (The entry
        # point turns -ReportView's switches on before this table is checked, so each
        # value is also refused wherever its switch is.)
        [ordered]@{ When = @('ReportView'); Label = '-ReportView'; With = @('JsonOnly'); Text = '-JsonOnly writes only the results JSON, so none of the reports -ReportView names would be written. Drop one of them.' }
        [ordered]@{ When = @('Preset'); Label = '-Preset'; With = @('JsonOnly'); Text = '-JsonOnly writes only the results JSON, so none of the reports of a preset would be written. Drop one of them.' }
    )
}

# The conflicts among the bound parameters, one "<label>: <reason>" line each, in table
# order. Empty when the combination is allowed.
function Get-TPRunConflict {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        # The entry point's $PSBoundParameters (or any name -> value map).
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Bound
    )
    $isOn = {
        param([string] $Name)
        # Keys, not Contains(): $PSBoundParameters is a generic Dictionary, which has no
        # public IDictionary.Contains, while a hashtable has no ContainsKey on every host.
        if (@($Bound.Keys) -notcontains $Name) { return $false }
        $v = $Bound[$Name]
        if ($v -is [System.Management.Automation.SwitchParameter]) { return $v.IsPresent }
        if ($v -is [array]) { return (@($v | Where-Object { $_ }).Count -gt 0) }
        return [bool]$v
    }
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($r in Get-TPRunConflictRule) {
        $when = @($r.When | Where-Object { & $isOn $_ })
        if ($when.Count -eq 0) { continue }
        $with = @($r.With | Where-Object { & $isOn $_ })
        if ($with.Count -eq 0) { continue }
        $out.Add("$($r.Label): $($r.Text)")
    }
    return [string[]]$out.ToArray()
}
