#Requires -Version 7.0
<#
.SYNOPSIS
    Invoke-TPCollectPhase.ps1 — TenantPosture
    Purpose: Phase 2 of an assessment: runs every collector the connections and the
             control selection allow, one aligned console line per collector.
.DESCRIPTION
    One phase of Invoke-TPAssessment.ps1. The code was moved here from the
    entry script unchanged except where noted inline; it reads its inputs from
    its parameters (filled by name from the entry script by Get-TPPhaseArgument)
    and writes what a later step needs into -Result, never into script scope.
    It returns nothing on purpose: any pipeline output passes through to the
    caller as it did when this code ran inline.
    Data keys: every key the collectors set (Set-TPRawData); reads Device-Compliance after the endpoint step.
    Graph scopes / cmdlets: through the collectors (Collectors/); this file calls none itself.
#>

function Invoke-TPCollectPhase {
    <#
    .SYNOPSIS
        Runs the collectors. Everything it produces is in module state (raw data, coverage, exceptions).
    #>
    [CmdletBinding()]
    param(
        [switch] $AllFiles,
        [switch] $GroupHygiene,
        [int] $SignInEvidenceBudgetMinutes,
        [switch] $SkipCAWhatIf,
        [string[]] $DnsDomains,
        [string] $DeviceResults,
        [switch] $ManagedIdentity,
        [string] $AppId,
        [string] $TenantId,
        [string] $CertificateThumbprint,
        [switch] $SkipPurview,
        [switch] $SkipTeams,
        [switch] $SkipSharePoint,
        [switch] $SkipIntune,
        [switch] $SkipPowerPlatform,
        [switch] $SkipDNS,
        [switch] $SkipSignInEvidence,
        $Conn,
        $ControlSelection
    )

    # ── Run collectors ───────────────────────────────────────────────────────
    Write-Host ""
    Write-Host "[-] Running collectors..." -ForegroundColor Cyan

    # One aligned line per collector: [+] collected, [!] collected with issues
    # logged, [x] failed, [-] not available in this tenant. The status comes
    # from what the collector itself recorded (coverage and the Exceptions
    # array), never from the fact that it returned. Third-party warnings are
    # captured and printed under the line rather than breaking into it.
    $stepTally = [ordered]@{ Ok = 0; Issues = 0; Failed = 0; NotAvailable = 0 }
    # A partial run (-ControlId) runs only the collectors its selected controls
    # read (Resolve-TPControlSelection); $null runs every collector.
    $selectedCollectors = if ($null -ne $controlSelection) {
        [System.Collections.Generic.HashSet[string]]::new([string[]]@($controlSelection.Collectors), [System.StringComparer]::OrdinalIgnoreCase)
    } else { $null }
    function Test-TPCollectorWanted {
        param([string[]] $Function)
        if ($null -eq $selectedCollectors) { return $true }
        return (@($Function | Where-Object { $selectedCollectors.Contains($_) }).Count -gt 0)
    }
    function Write-TPCollectorGroup {
        param([string] $Name, [string[]] $Function = @())
        if ($Function.Count -gt 0 -and -not (Test-TPCollectorWanted -Function $Function)) { return }
        Write-Host "  $Name" -ForegroundColor Cyan
    }
    function Invoke-TPCollectorStep {
        param([string] $Label, [string[]] $Function, [hashtable] $Params = @{})
        $fns = @($Function | Where-Object { (Test-TPCollectorWanted -Function $_) -and (Get-Command $_ -ErrorAction SilentlyContinue) })
        if ($fns.Count -eq 0) { return }
        $covBefore = @{}
        foreach ($kv in (Get-TPCoverage).GetEnumerator()) { $covBefore[$kv.Key] = "$($kv.Value.Status)|$($kv.Value.Note)" }
        $excBefore = @(Get-TPExceptions).Count
        $line = '  [*] {0,-50}' -f $Label
        Write-Host $line -NoNewline -ForegroundColor DarkGray
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $threw = $null
        $warn = [System.Collections.Generic.List[object]]::new()
        # A collector that takes -Progress reports each step on this same line,
        # so a long one is visibly moving. The collector never writes to the
        # host itself; it calls this.
        $progressLine = {
            param([string] $Message)
            $m = if ($Message.Length -gt 60) { $Message.Substring(0, 57) + '...' } else { $Message }
            Write-Host (("`r  [*] {0,-50}{1,6:N0}s  {2}" -f $Label, $sw.Elapsed.TotalSeconds, $m).PadRight(130)) -NoNewline -ForegroundColor DarkGray
        }.GetNewClosure()   # it runs from inside the module; bind $Label and $sw here
        foreach ($fn in $fns) {
            $callParams = @{} + $Params
            if ((Get-Command $fn).Parameters.ContainsKey('Progress') -and -not $callParams.ContainsKey('Progress')) { $callParams['Progress'] = $progressLine }
            try {
                & $fn @callParams -WarningAction SilentlyContinue -WarningVariable w | Out-Null
                foreach ($x in @($w)) { $warn.Add($x) }
            } catch { $threw = $_.Exception.Message.Split([char]10)[0].Trim() }
        }
        $sw.Stop()
        $changed = @((Get-TPCoverage).GetEnumerator() | Where-Object { $covBefore[$_.Key] -ne "$($_.Value.Status)|$($_.Value.Note)" })
        $statuses = @($changed | ForEach-Object { $_.Value.Status })
        $newExc = @(Get-TPExceptions).Count - $excBefore

        $failNote = @($changed | Where-Object { $_.Value.Status -eq 'Failed' } | ForEach-Object { $_.Value.Note } | Where-Object { $_ }) | Select-Object -First 1
        $okNote   = (@($changed | Where-Object { $_.Value.Status -in 'Collected', 'Partial' } | ForEach-Object { $_.Value.Note } | Where-Object { $_ }) -join '; ')
        $naNote   = @($changed | Where-Object { $_.Value.Status -eq 'NotCollected' } | ForEach-Object { $_.Value.Note } | Where-Object { $_ }) | Select-Object -First 1
        $okCount  = @($statuses | Where-Object { $_ -in 'Collected', 'Partial' }).Count

        if ($threw -or ('Failed' -in $statuses -and $okCount -eq 0)) {
            $mark = '[x]'; $color = 'Red'; $stepTally.Failed++
            $detail = 'failed: ' + $(if ($threw) { $threw } elseif ($failNote) { $failNote } else { 'see Exceptions' })
        } elseif ('Failed' -in $statuses -or 'Partial' -in $statuses -or $newExc -gt 0) {
            $mark = '[!]'; $color = 'Yellow'; $stepTally.Issues++
            $detail = "$(if ($okNote) { "$okNote; " })$newExc issue(s) logged"
        } elseif ($statuses.Count -gt 0 -and $okCount -eq 0 -and 'NotCollected' -in $statuses) {
            $mark = '[-]'; $color = 'DarkGray'; $stepTally.NotAvailable++
            $detail = $(if ($naNote) { $naNote } else { 'not available' })
        } else {
            $mark = '[+]'; $color = 'Green'; $stepTally.Ok++
            $detail = $okNote
        }
        if ($detail.Length -gt 70) { $detail = $detail.Substring(0, 67) + '...' }
        Write-Host (("`r  {0} {1,-50}{2,6:N1}s  {3}" -f $mark, $Label, $sw.Elapsed.TotalSeconds, $detail).PadRight(130)) -ForegroundColor $color
        foreach ($x in ($warn | Select-Object -Unique)) {
            $msg = "$x".Split([char]10)[0].Trim()
            if ($msg.Length -gt 100) { $msg = $msg.Substring(0, 97) + '...' }
            Write-Host "        warning: $msg" -ForegroundColor DarkYellow
        }
    }

    if ($conn.Graph) {
        Write-TPCollectorGroup 'Identity (Entra ID)' -Function 'Invoke-TPCollectAADAuthPolicies', 'Invoke-TPCollectAADCAPolicies', 'Invoke-TPCollectAADUsers', 'Invoke-TPCollectAADRoles', 'Invoke-TPCollectAADPIM', 'Invoke-TPCollectAADIdentityGovernance', 'Invoke-TPCollectAADInventory', 'Invoke-TPCollectAADAppPermissions', 'Invoke-TPCollectAADDirectorySettings', 'Invoke-TPCollectAADGroups', 'Invoke-TPCollectAADSignInEvidence', 'Invoke-TPCollectAADCAWhatIf'
        Invoke-TPCollectorStep 'Auth and authorization policies'        'Invoke-TPCollectAADAuthPolicies'
        Invoke-TPCollectorStep 'Conditional Access policies'            'Invoke-TPCollectAADCAPolicies'
        Invoke-TPCollectorStep 'Users and MFA registration'             'Invoke-TPCollectAADUsers'
        Invoke-TPCollectorStep 'Directory role assignments'             'Invoke-TPCollectAADRoles'
        Invoke-TPCollectorStep 'PIM schedules and access reviews'       'Invoke-TPCollectAADPIM', 'Invoke-TPCollectAADIdentityGovernance'
        Invoke-TPCollectorStep 'Guests, stale accounts, OAuth, licenses' 'Invoke-TPCollectAADInventory'
        Invoke-TPCollectorStep 'Application (app-only) permissions'     'Invoke-TPCollectAADAppPermissions'
        Invoke-TPCollectorStep 'Group creation and device settings'     'Invoke-TPCollectAADDirectorySettings'
        # The group list for the group hygiene view; members (a request or more
        # per group) only when its files are asked for.
        Invoke-TPCollectorStep 'Groups (names, types, members)'          'Invoke-TPCollectAADGroups' -Params @{ ReadMembers = [bool]($GroupHygiene -or $AllFiles) }
        # Only a budget the operator gave is passed; otherwise the collector's
        # own default stands (one definition, in the collector).
        $signInParams = @{}
        if ($SignInEvidenceBudgetMinutes -gt 0) { $signInParams['TimeBudgetSeconds'] = $SignInEvidenceBudgetMinutes * 60 }
        if (-not $SkipSignInEvidence) {
            Invoke-TPCollectorStep 'Sign-in evidence (30 days)'         'Invoke-TPCollectAADSignInEvidence' -Params $signInParams
        }
        if (-not $SkipCAWhatIf) {
            # Microsoft's What If evaluation for a sample of users and the approved
            # break-glass accounts (Maester MT.1033 / MT.1034). Read-only: the
            # evaluate action changes nothing; see Lib/Invoke-TPCAWhatIf.ps1.
            $whatIfEmergency = @()
            try {
                $eaRecord = Get-TPBaselineExceptions -TenantDomain ([string]$conn.TenantDomain)
                $eaMap = Get-TPObjectField -Item $eaRecord -Key 'EmergencyAccess' -Default $null
                if ($eaMap -is [System.Collections.IDictionary]) { $whatIfEmergency = @($eaMap.Keys | Where-Object { [string]$_ -like 'user:*' } | ForEach-Object { ([string]$_).Substring(5) }) }
            } catch { Write-Verbose "Emergency access record not read: $($_.Exception.Message)" }
            Invoke-TPCollectorStep 'Conditional Access What If (sample)'    'Invoke-TPCollectAADCAWhatIf' -Params @{ EmergencyAccessUserIds = $whatIfEmergency }
        }

        if (-not $SkipSharePoint) {
            Write-TPCollectorGroup 'SharePoint and OneDrive' -Function 'Invoke-TPCollectSharePoint'
            Invoke-TPCollectorStep 'Tenant sharing settings'            'Invoke-TPCollectSharePoint'
        }
        if (-not $SkipIntune) {
            Write-TPCollectorGroup 'Intune' -Function 'Invoke-TPCollectIntuneEndpointSecurity', 'Invoke-TPCollectIntuneDeviceCompliance', 'Invoke-TPCollectIntuneAppProtection'
            Invoke-TPCollectorStep 'Endpoint security (LAPS, ASR, AV, EDR)' 'Invoke-TPCollectIntuneEndpointSecurity'
            Invoke-TPCollectorStep 'Compliance, enrollment, WHfB, updates'  'Invoke-TPCollectIntuneDeviceCompliance'
            Invoke-TPCollectorStep 'App protection and configuration'       'Invoke-TPCollectIntuneAppProtection'
        }
        if (-not $SkipPowerPlatform -and (Test-TPCollectorWanted -Function 'Invoke-TPCollectPowerPlatform', 'Invoke-TPCollectCopilotStudio')) {
            Write-TPCollectorGroup 'Power Platform'
            if (-not $ManagedIdentity -and -not ($AppId -and $TenantId -and $CertificateThumbprint)) {
                Write-Host "      A browser sign-in may open (same account). Use -SkipPowerPlatform to skip." -ForegroundColor DarkGray
            }
            Invoke-TPCollectorStep 'Environments, tenant isolation, DLP'    'Invoke-TPCollectPowerPlatform'
            # After the Power Platform collector: it reuses that environment list.
            Invoke-TPCollectorStep 'Copilot Studio agents (Dataverse)'      'Invoke-TPCollectCopilotStudio'
        }
    }

    if ($conn.EXO) {
        Write-TPCollectorGroup 'Exchange Online and Defender' -Function 'Invoke-TPCollectEXOMailboxConfig', 'Invoke-TPCollectEXOConnectionFilter', 'Invoke-TPCollectEXOInventory', 'Invoke-TPCollectDefender'
        Invoke-TPCollectorStep 'Organization and transport settings'   'Invoke-TPCollectEXOMailboxConfig', 'Invoke-TPCollectEXOConnectionFilter'
        Invoke-TPCollectorStep 'Mailboxes: forwarding, audit, SMTP AUTH' 'Invoke-TPCollectEXOInventory'
        Invoke-TPCollectorStep 'Defender for Office 365 policies'       'Invoke-TPCollectDefender'
    }

    # DNS is public: it needs a domain list, not an Exchange session. The
    # collector takes accepted domains from Exchange when they were collected
    # and falls back to Graph verifiedDomains otherwise, so an Exchange
    # connection failure must not take the DNS controls with it (it did on
    # the first live run: three Minimum controls lost to a session error).
    if (-not $SkipDNS -and ($conn.Graph -or $conn.EXO)) {
        Write-TPCollectorGroup 'DNS' -Function 'Invoke-TPCollectDNSEmailRecords'
        $dnsParams = if ($DnsDomains) { @{ Domains = $DnsDomains } } else { @{} }
        Invoke-TPCollectorStep 'SPF, DKIM, DMARC, MTA-STS, DNSSEC, CAA' 'Invoke-TPCollectDNSEmailRecords' -Params $dnsParams
    }

    if ($conn.Teams -and -not $SkipTeams) {
        Write-TPCollectorGroup 'Teams' -Function 'Invoke-TPCollectTeams'
        Invoke-TPCollectorStep 'Meetings, external access, messaging'   'Invoke-TPCollectTeams'
    }

    if ($conn.IPPSSession -and -not $SkipPurview) {
        Write-TPCollectorGroup 'Purview' -Function 'Invoke-TPCollectPurview'
        Invoke-TPCollectorStep 'Audit, DLP, retention, labels'          'Invoke-TPCollectPurview'
    }

    # Copilot collector runs after Purview so it can reuse label/DLP/audit raw data
    if ($conn.Graph) {
        Write-TPCollectorGroup 'Microsoft 365 Copilot' -Function 'Invoke-TPCollectM365Copilot'
        Invoke-TPCollectorStep 'Licensing, labels, DLP, Copilot Studio' 'Invoke-TPCollectM365Copilot'
    }

    # Endpoint compliance results. No connection required: the endpoints already
    # ran the collector and the RMM already gathered the output. This reads
    # files, nothing else.
    if ($DeviceResults) {
        Write-TPCollectorGroup 'Endpoints'
        Invoke-TPCollectorStep 'Device compliance results'              'Invoke-TPCollectDeviceCompliance' -Params @{ ResultsPath = $DeviceResults }
        $devRaw = Get-TPRawData -Key 'Device-Compliance'
        if ($devRaw -and $devRaw.Success) {
            # Counted from the devices, not as DeviceCount - ElevatedCount: a result file that did
            # not record Elevated ($null) is not a device known to have run without administrative rights.
            $ne = @(@($devRaw.Data.Devices) | Where-Object { (Get-TPObjectField -Item $_ -Key 'Elevated' -Default $null) -eq $false }).Count
            if ($ne -gt 0) {
                Write-Host "        $ne device(s) ran without administrative rights — encryption, TPM, Secure Boot and audit-policy checks are unassessed on those, not passed." -ForegroundColor DarkYellow
            }
        }
    }

    $t = $stepTally
    $tallyColor = if ($t.Failed -gt 0) { 'Red' } elseif ($t.Issues -gt 0) { 'Yellow' } else { 'Green' }
    $tallyText = "$($t.Ok) collected, $($t.Issues) with issues, $($t.Failed) failed"
    if ($t.NotAvailable -gt 0) { $tallyText += ", $($t.NotAvailable) not available" }
    if ($t.Issues + $t.Failed -gt 0) { $tallyText += '. Details: Exceptions array in the results JSON' }
    Write-Host ""
    Write-Host "  $tallyText" -ForegroundColor $tallyColor
}
