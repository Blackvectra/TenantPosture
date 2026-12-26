#Requires -Version 7.6
#
# Get-TPCliPlan.ps1
# TenantPosture
# Purpose: What each `tp` command means: which entry script runs, with which arguments.
#          Pure functions, no prompt and no process, so the whole command line is
#          testable. `tp` adds no assessment logic of its own: a client run is the batch
#          runner with -OnlyClient (the client's Skip flags, tenant pin and post-run
#          tenant check come with it), and every other command is one existing script.
#          Nothing here can reach Apply-TPBaseline.ps1 or an app registration: those
#          change a tenant, so they are run by name, on purpose, outside `tp`.
#
# Data consumed: Config/clients.json (names and domains). Graph scopes / cmdlets: none.

# The commands, in help and menu order. Menu is '' for a command the menu leaves out.
function Get-TPCliCommand {
    [CmdletBinding()]
    param()
    @(
        [pscustomobject]@{ Name = 'assess';      Usage = 'assess <client or address> [preset]'; Menu = 'Assess a client';             Help = 'Assess one client from clients.json, or the tenant you sign in to.' }
        [pscustomobject]@{ Name = 'assess-all';  Usage = 'assess-all [preset]';                Menu = 'Assess all active clients';   Help = 'Assess every active client in clients.json, one after another.' }
        [pscustomobject]@{ Name = 'report';      Usage = 'report [client]';                    Menu = 'Open a report';               Help = 'Open the latest report of a client, or pick one from the list.' }
        [pscustomobject]@{ Name = 'compare';     Usage = 'compare [client]';                   Menu = 'Compare with the last run';   Help = 'Show what got worse since the client''s previous run.' }
        [pscustomobject]@{ Name = 'fleet';       Usage = 'fleet';                              Menu = 'See all clients on one page'; Help = 'Build the dashboard of every client''s latest run.' }
        [pscustomobject]@{ Name = 'investigate'; Usage = 'investigate <user@client.com>';      Menu = 'Investigate a user';          Help = 'Check one mailbox for signs of compromise.' }
        [pscustomobject]@{ Name = 'triage';      Usage = 'triage';                             Menu = 'Find risky sign-ins';         Help = 'Rank the users in a tenant most likely to be compromised.' }
        [pscustomobject]@{ Name = 'add-clients'; Usage = 'add-clients';                        Menu = 'Add clients from GDAP';       Help = 'Add missing GDAP customers to clients.json, switched off for review.' }
        [pscustomobject]@{ Name = 'setup';       Usage = 'setup';                              Menu = 'Check this computer';         Help = 'Check that this computer is ready, and offer to install what is missing.' }
        [pscustomobject]@{ Name = 'viewer';      Usage = 'viewer';                             Menu = '';                            Help = 'Start the local report viewer (needs the Pode module).' }
        [pscustomobject]@{ Name = 'update';      Usage = 'update';                             Menu = '';                            Help = 'Install the latest release, if this copy was installed. Reports are kept.' }
        [pscustomobject]@{ Name = 'install';     Usage = 'install';                            Menu = '';                            Help = 'Make `tp` available in every terminal.' }
        [pscustomobject]@{ Name = 'uninstall';   Usage = 'uninstall';                          Menu = '';                            Help = 'Remove what `tp install` added. Reports are kept.' }
    )
}

# Text from a clients file or a folder name, safe to print: one line, no control
# characters (an escape sequence in a client name must not drive the terminal).
function ConvertTo-TPCliText {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Value)
    $t = ($Value -replace '\p{C}', '').Trim()
    if ($t.Length -gt 80) { $t = $t.Substring(0, 77) + '...' }
    return $t
}

# The clients file as rows: Name, Domain, Active. Status: Ok, NoFile, Unreadable.
# Active is read exactly as the batch runner reads it, so a client this offers is
# one the batch runner accepts.
function Get-TPCliClient {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $ClientsFile)
    $out = [ordered]@{ Status = 'Ok'; Clients = @() }
    if (-not (Test-Path -LiteralPath $ClientsFile -PathType Leaf)) { $out.Status = 'NoFile'; return $out }
    try { $raw = Get-Content -LiteralPath $ClientsFile -Raw -Encoding utf8 | ConvertFrom-Json -ErrorAction Stop }
    catch { $out.Status = 'Unreadable'; return $out }
    $out.Clients = @(foreach ($c in @(Get-TPObjectField -Item $raw -Key 'clients' -Default @())) {
        $domain = [string](Get-TPObjectField -Item $c -Key 'TenantDomain' -Default '')
        if (-not (Test-TPDomainName -Value $domain)) { continue }
        $name = ConvertTo-TPCliText ([string](Get-TPObjectField -Item $c -Key 'ClientName' -Default ''))
        [pscustomobject]@{ Name = $(if ($name) { $name } else { $domain }); Domain = $domain; Active = ((Get-TPObjectField -Item $c -Key 'Active' -Default $false) -eq $true) }
    })
    return $out
}

# The clients a typed name means. The first rule that matches anything decides:
# the whole domain or name, the domain's first label, then the start of a name.
# Several matches are all returned, never one of them guessed.
function Find-TPCliClient {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Client = @(), [Parameter(Mandatory)] [AllowEmptyString()] [string] $Query)
    $q = $Query.Trim()
    if (-not $q) { return }
    $rules = @(
        { param($c) $c.Domain -eq $q -or $c.Name -eq $q }
        { param($c) ($c.Domain -split '\.')[0] -eq $q }
        { param($c) $c.Name.StartsWith($q, [System.StringComparison]::OrdinalIgnoreCase) }
    )
    foreach ($rule in $rules) {
        $hit = @($Client | Where-Object { & $rule $_ })
        if ($hit.Count -gt 0) { return $hit }
    }
}

# A sign-in address, by the rule Invoke-TPEmailAssessment.ps1 applies.
function Test-TPCliAddress {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [AllowEmptyString()] [string] $Value)
    return ($Value -match '\A[a-zA-Z0-9][a-zA-Z0-9._%+-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}\z')
}

# The switch in -Argument that would change a tenant, or ''. PowerShell accepts
# any unambiguous start of a parameter name and several dash characters, so the
# comparison does too.
function Get-TPCliRefusedArgument {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()] [string[]] $Argument = @())
    foreach ($a in $Argument) {
        $m = [regex]::Match($a, '\A[-\u2013\u2014\u2015](?<n>[A-Za-z]{2,})')
        if ($m.Success -and 'RegisterApp'.StartsWith($m.Groups['n'].Value, [System.StringComparison]::OrdinalIgnoreCase)) { return $a }
    }
    return ''
}

# The preset a typed word means, in the table's spelling, or ''.
function Get-TPCliPreset {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Value)
    foreach ($p in Get-TPReportPreset) { if ($p.Name -eq $Value) { return $p.Name } }
    return ''
}

# One command as a plan. Kind: Run (Script and Arguments for a child process),
# Setup (Script and Arguments of the installer it may offer), Update (the same, for an
# installed copy only), Report, Install, Uninstall, Help, Menu, or Error (Message says what to type).
# After: 'NewReport' when the run writes a report worth opening.
function Get-TPCliPlan {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $Command,
        [AllowEmptyCollection()] [string[]] $Argument = @(),
        [AllowEmptyCollection()] [object[]] $Client = @(),
        [Parameter(Mandatory)] [string] $OutputRoot
    )
    $plan = [ordered]@{ Kind = 'Error'; Script = ''; Arguments = @(); Client = $null; After = ''; Message = '' }
    $fail = { param($text) $plan.Message = $text; $plan }

    $rest = @($Argument | Where-Object { $null -ne $_ })
    $target = ''
    if ($rest.Count -gt 0 -and $rest[0] -notmatch '\A[-\u2013\u2014\u2015]') { $target = $rest[0]; $rest = @($rest | Select-Object -Skip 1) }
    $refused = Get-TPCliRefusedArgument -Argument $rest
    if ($refused) { return (& $fail "$refused changes a tenant, so it is not available here. Run Register-TPTenant.ps1 by name instead.") }

    # The word after a client is a report preset. Any other word is refused: passed on, a
    # script would bind it to whatever parameter comes first.
    $word = ''
    if ($Command -eq 'assess-all') { $word = $target; $target = '' }
    elseif ($rest.Count -gt 0 -and $rest[0] -notmatch '\A[-\u2013\u2014\u2015]' -and $Command -eq 'assess') { $word = $rest[0]; $rest = @($rest | Select-Object -Skip 1) }
    if ($word) {
        $preset = Get-TPCliPreset $word
        if (-not $preset) { return (& $fail "'$(ConvertTo-TPCliText $word)' is not a set of reports. Choose $(@((Get-TPReportPreset).Name) -join ', '), and put a client name with spaces in quotes.") }
        $rest = @('-Preset', $preset) + $rest
    }

    # The one client a typed name means, or a message.
    $pick = {
        $hit = @(Find-TPCliClient -Client $Client -Query $target)
        if ($hit.Count -eq 1) { return $hit[0] }
        if ($hit.Count -gt 1) { $plan.Message = "'$(ConvertTo-TPCliText $target)' matches $($hit.Count) clients: $(@($hit.Domain) -join ', '). Type the domain." }
        else { $plan.Message = "No client called '$(ConvertTo-TPCliText $target)' in Config/clients.json." }
        return $null
    }
    $set = { param($script, $arguments, $after) $plan.Kind = 'Run'; $plan.Script = $script; $plan.Arguments = [string[]]@($arguments); $plan.After = $after; $plan }

    switch ($Command) {
        { -not $_ -or $_ -eq 'menu' } { $plan.Kind = 'Menu'; return $plan }
        { $_ -in 'help', '-h', '--help', '-?', '/?' } { $plan.Kind = 'Help'; return $plan }
        'assess' {
            if (-not $target) { return (& $fail 'Say which client: tp assess <client>, or tp assess you@client.com to sign in to a tenant.') }
            if (Test-TPCliAddress $target) { return (& $set 'Invoke-TPAssessment.ps1' (@('-UserPrincipalName', $target) + $rest) 'NewReport') }
            $c = & $pick
            if ($null -eq $c) { $plan.Message += ' To sign in to a tenant that is not listed: tp assess you@client.com'; return $plan }
            if (-not $c.Active) { return (& $fail "$($c.Name) is switched off in Config/clients.json. Check its entry, set Active to true, then run this again.") }
            $plan.Client = $c
            return (& $set 'Invoke-TPBatchAssessment.ps1' (@('-OnlyClient', $c.Domain) + $rest) 'NewReport')
        }
        'assess-all' {
            if (@($Client | Where-Object Active).Count -eq 0) { return (& $fail 'No client is switched on in Config/clients.json.') }
            return (& $set 'Invoke-TPBatchAssessment.ps1' $rest '')
        }
        'report' {
            if ($target) {
                # A client that is not in clients.json is found by its folder or label later.
                $hit = @(Find-TPCliClient -Client $Client -Query $target)
                if ($hit.Count -gt 1) { $null = & $pick; return $plan }
                $plan.Client = if ($hit.Count -eq 1) { $hit[0] } else { [pscustomobject]@{ Name = (ConvertTo-TPCliText $target); Domain = $target; Active = $false } }
            }
            $plan.Kind = 'Report'
            return $plan
        }
        'compare' {
            if (-not $target) { return (& $set 'New-TPDriftReport.ps1' (@('-Path', $OutputRoot) + $rest) '') }
            $hit = @(Find-TPCliClient -Client $Client -Query $target)
            if ($hit.Count -gt 1) { $null = & $pick; return $plan }
            $domain = if ($hit.Count -eq 1) { $hit[0].Domain } else { $target }
            $folder = Join-Path $OutputRoot (Get-TPClientFolderName -Domain $domain)
            if (Test-Path -LiteralPath $folder -PathType Container) {
                # Two runs in the client's own folder settle it. With fewer, the earlier
                # one may be in the older layout, directly in the output folder.
                if (@(Get-TPRunResultsFile -Folder $folder).Count -ge 2) { return (& $set 'New-TPDriftReport.ps1' (@('-Path', $folder) + $rest) '') }
            }
            $tag = ($domain -split '\.')[0]
            if ($tag -notmatch '\A[A-Za-z0-9-]{1,63}\z') { return (& $fail "'$(ConvertTo-TPCliText $target)' is not a client name.") }
            return (& $set 'New-TPDriftReport.ps1' (@('-Path', $OutputRoot, '-Tenant', $tag) + $rest) '')
        }
        'investigate' {
            if (-not (Test-TPCliAddress $target)) { return (& $fail 'Type the address of the mailbox: tp investigate user@client.com') }
            return (& $set 'Invoke-TPEmailAssessment.ps1' (@('-UserPrincipalName', $target) + $rest) '')
        }
        'setup' {
            if ($target) { return (& $fail 'tp setup takes no name.') }
            $null = & $set 'Install-TPPrerequisites.ps1' $rest ''
            $plan.Kind = 'Setup'
            return $plan
        }
        { $_ -in 'triage', 'fleet', 'add-clients', 'viewer' } {
            if ($target) { return (& $fail "tp $Command takes no name.") }
            $script = @{ triage = 'Invoke-TPSignInTriage.ps1'; fleet = 'New-TPFleetDashboard.ps1'; 'add-clients' = 'Sync-TPClientRegistry.ps1'; viewer = 'Start-TPViewer.ps1' }[$Command]
            return (& $set $script $rest '')
        }
        'update' {
            if ($target) { return (& $fail 'tp update takes no name. For one version: tp update -Version 4.15.0') }
            $null = & $set 'Install-TenantPosture.ps1' $rest ''
            $plan.Kind = 'Update'
            return $plan
        }
        'install'   { $plan.Kind = 'Install'; return $plan }
        'uninstall' { $plan.Kind = 'Uninstall'; return $plan }
    }
    return (& $fail "There is no command '$(ConvertTo-TPCliText $Command)'. Type tp help for the list.")
}
