#Requires -Version 7.6
#
# Invoke-TPCollectDefenderEndpointDevices.ps1
# TenantPosture
#
# Purpose: Count the devices Microsoft Defender for Endpoint has seen, by
#   onboarding and health status, as context on INT-2.1 (no verdict reads it).
#
# READ-ONLY: one GET list call, paged. Nothing is changed in the tenant.
#
# Sets raw data key: 'DefenderEndpoint-Devices'
#   Data.SignInMode            Delegated | AppOnly | ManagedIdentity | $null (not known)
#   Data.SectionStatus.Machines   NotRun | Collected | Failed | Truncated
#   Data.SectionNotRunReason.Machines  SignInMode (a delegated run)
#   Data.SectionErrors.Machines   why the read did not complete (HTTP status
#                                 and the service's error code, never a body)
#   Data.NoDevicesInRetention  $true on a 404 to the first page (Learn: "If
#                              there are no recent machines, you see 404 Not
#                              Found"), never read as zero devices; $false when
#                              a page was read; $null when nothing was read
#   Data.Counts                Total, ByOnboardingStatus, ByHealthStatus,
#                              Windows, WindowsOnboardedActive,
#                              PlatformNotReturned; $null when nothing was read
#   Data.PagesRead, Data.PageSize, Data.MaxPages, Data.NextLinkSeen
#   No device name, ID, IP address or user is kept: only counts.
# Consumes: the run's sign-in (Get-TPSignInContext, from Get-MgContext).
#
# Endpoint: GET <host>/api/machines?$top=10000&$skip=<n>, where <host> is the
#   run's cloud's DefenderEndpointApiHost (Get-TPRunCloud): api.security.microsoft.com
#   in commercial, api-gcc.securitycenter.microsoft.us in GCC and
#   api-gov.securitycenter.microsoft.us in GCC High and DoD (Learn, "Microsoft
#   Defender for Endpoint for US Government customers", API section; the US
#   Government hosts are not yet confirmed on a live tenant).
#   (Learn, "List machines API": $top up to 10,000 and $skip are supported;
#   $select is not documented, so the whole object is read and only the three
#   counted fields are looked at; 100 calls a minute and 1,500 an hour.)
#   Paged with $skip until a page shorter than $top, up to -MaxPages pages
#   (10 by default: 100,000 devices); reaching the cap is Truncated. Learn does
#   not document @odata.nextLink for this list: it is not followed, and a
#   short page that carries one is Truncated (the counts are lower bounds).
# Token: Get-TPResourceToken -Resource DefenderEndpoint (scope
#   https://api.securitycenter.microsoft.com/.default in commercial; the
#   cloud's DefenderEndpointResource elsewhere).
# Permission: the WindowsDefenderATP APPLICATION permission Machine.Read.All,
#   granted with admin consent to the app (certificate sign-in) or to the
#   managed identity (Onboard/Grant-TPManagedIdentityAccess.ps1). A delegated
#   run does not read it: Learn documents no delegated token for this API
#   through a first-party client, so the section is NotRun (SignInMode).
#
# Errors (Learn, "Common Microsoft Defender for Endpoint API errors"): 403
# DisabledFeature ("Tenant feature isn't enabled") is recorded as "not
# provisioned or not licensed (unverified mapping)"; any other 401 or 403 names
# Machine.Read.All. A 401, 403 or 429 is never retried and never answered from
# another endpoint.
#
# NIST SP 800-53: SI-4 (system monitoring), CM-8 (system component inventory)
# MITRE ATT&CK:   T1562.001 (Impair Defenses: disable or modify tools)
#

# The machines list on the run's cloud's Defender for Endpoint API host.
function Get-TPDefenderEndpointMachinesUri {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return "$([string](Get-TPRunCloud).DefenderEndpointApiHost)/api/machines"
}

function Invoke-TPCollectDefenderEndpointDevices {
    [CmdletBinding()]
    param(
        # Pages of 10,000 read before the read is Truncated.
        [ValidateRange(1, 100)] [int] $MaxPages = 10
    )
    $pageSize = 10000
    $result = [ordered]@{
        CollectorId = 'DefenderEndpoint-Devices'
        CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        Success     = $false
        Data        = [ordered]@{
            SignInMode           = $null
            NoDevicesInRetention = $null
            Counts               = $null
            PagesRead            = 0
            PageSize             = $pageSize
            MaxPages             = $MaxPages
            NextLinkSeen         = $false
            SectionStatus        = [ordered]@{ Machines = 'NotRun' }
            SectionErrors        = [ordered]@{}
        }
    }
    $fail = {
        param([string] $Why, [string] $Status = 'Failed')
        $result.Data.SectionStatus['Machines'] = $Status
        $result.Data.SectionErrors['Machines'] = $Why
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'DefenderEndpoint-Devices' -Message "Defender for Endpoint devices: $Why"
        }
    }

    $signIn = Get-TPSignInContext
    $mode = $signIn.Mode
    $result.Data.SignInMode = $mode

    if ($mode -eq 'Delegated') {
        # Reason code (Get-TPSectionNotRunReasonCode): this sign-in cannot make the read.
        $result.Data['SectionNotRunReason'] = [ordered]@{ Machines = 'SignInMode' }
        $result.Data.SectionErrors['Machines'] = 'not read: Defender for Endpoint needs an app-only or managed-identity sign-in, and this run signed in as a user.'
    } elseif (-not $mode) {
        & $fail 'not read: the sign-in mode of this run is not known (no Graph sign-in context), so no Defender for Endpoint token was requested.'
    } else {
        $token = $null
        try {
            $token = Get-TPResourceToken -Resource DefenderEndpoint -SignIn $signIn
        } catch {
            # Get-TPResourceToken writes its own messages (no token, assertion
            # or body); anything else is reduced to its status and code.
            $why = if ([string]$_.FullyQualifiedErrorId -like 'TPResourceTokenFailed*') { [string]$_.Exception.Message } else { Format-TPGraphError -ErrorRecord $_ }
            & $fail "no token: $why"
        }

        if ($token) {
            $counts = [ordered]@{
                Total                  = 0
                ByOnboardingStatus     = [ordered]@{}
                ByHealthStatus         = [ordered]@{}
                Windows                = 0
                WindowsOnboardedActive = 0
                PlatformNotReturned    = 0
            }
            $skip = 0; $pages = 0; $state = $null; $why = $null
            $machinesUri = Get-TPDefenderEndpointMachinesUri
            try {
                while ($pages -lt $MaxPages) {
                    $uri = '{0}?$top={1}&$skip={2}' -f $machinesUri, $pageSize, $skip
                    $resp = $null
                    try {
                        $resp = Invoke-TPDefenderEndpointApi -Uri $uri -Token $token
                    } catch {
                        $info = Get-TPGraphErrorInfo -ErrorRecord $_
                        if ($info.StatusCode -ne 404) { throw }
                        if ($pages -eq 0) {
                            # Learn: "If there are no recent machines, you see
                            # 404 Not Found". Not zero devices, not "not onboarded".
                            $result.Data.NoDevicesInRetention = $true
                            $state = 'Collected'
                        } else {
                            # What a $skip past the end returns is not
                            # documented; a 404 there is not taken as the end.
                            $state = 'Truncated'
                            $why = "page $($pages + 1) returned $(Format-TPGraphError -ErrorRecord $_); Microsoft does not document a 404 after the first page, so the counts are lower bounds."
                        }
                        break
                    }
                    $vals = Get-TPObjectField -Item $resp -Key 'value' -Default $null
                    if ($null -eq $vals -and -not (Test-TPFieldPresent -Item $resp -Key 'value')) {
                        throw [System.InvalidOperationException]::new('the response carried no value collection')
                    }
                    $rows = @(@($vals) | Where-Object { $null -ne $_ })
                    Add-TPDefenderEndpointDeviceCount -Counts $counts -Machines $rows
                    $pages++
                    # Get-TPObjectField, never a dotted reader: '@odata.nextLink' is one key.
                    $link = [string](Get-TPObjectField -Item $resp -Key '@odata.nextLink' -Default '')
                    if ($link) { $result.Data.NextLinkSeen = $true }
                    if ($rows.Count -lt $pageSize) {
                        if ($link) {
                            $state = 'Truncated'
                            $why = 'a page shorter than $top carried @odata.nextLink, which Microsoft does not document for this list; it was not followed, so the counts are lower bounds.'
                        } else {
                            $state = 'Collected'
                        }
                        break
                    }
                    $skip += $pageSize
                }
                if (-not $state) {
                    $state = 'Truncated'
                    $why = "stopped at the cap of $MaxPages page(s) of $pageSize devices; the counts are lower bounds."
                }
                $result.Data.PagesRead = $pages
                if ($pages -gt 0) {
                    $result.Data.NoDevicesInRetention = $false
                    $result.Data.Counts = $counts
                }
                $result.Data.SectionStatus['Machines'] = $state
                if ($why) { $result.Data.SectionErrors['Machines'] = $why }
            } catch {
                $result.Data.PagesRead = $pages
                & $fail (Get-TPDefenderEndpointFailureNote -ErrorRecord $_)
            }
        }
    }

    $result.Success = $true
    Set-TPRawData -Key 'DefenderEndpoint-Devices' -Data $result
    if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
        $note = if ($result.Data.SectionErrors.Contains('Machines')) { [string]$result.Data.SectionErrors['Machines'] } else { '' }
        $cov = Get-TPSectionCoverageStatus -SectionStatus $result.Data.SectionStatus -Note $note
        Register-TPCoverage -Family 'DefenderEndpoint-Devices' -Status $cov.Status -Note $cov.Note
    }
    return $result
}

# One GET to the Defender for Endpoint machines list. Only that path on the
# run's cloud's API host (Get-TPDefenderEndpointMachinesUri), so a token for
# one cloud is never sent to another cloud's host; redirects are not followed.
function Invoke-TPDefenderEndpointApi {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [Parameter(Mandatory)] [string] $Token
    )
    $machines = [regex]::Escape((Get-TPDefenderEndpointMachinesUri))
    if ($Uri -cnotmatch ('\A' + $machines + '\?\$top=\d{1,5}&\$skip=\d{1,9}\z')) {
        throw "refused: '$Uri' is not the machines list on this cloud's Defender for Endpoint API host"
    }
    $headers = @{ Authorization = "Bearer $Token"; Accept = 'application/json' }
    return Invoke-RestMethod -Method Get -Uri $Uri -Headers $headers -MaximumRedirection 0 -TimeoutSec 120 -ErrorAction Stop -Debug:$false
}

# Adds one page of machines to the counts. Only osPlatform, onboardingStatus
# and healthStatus are read (Learn, "Machine resource type"); a value outside
# the documented set is 'Other', an absent or non-string one 'NotReturned',
# never a known value. A page holds up to 10,000 machines, so the three fields
# of the objects Invoke-RestMethod returns are read in place (by name, ignoring
# case, as Get-TPObjectField reads them) rather than through three function
# calls per machine; a dictionary goes through Get-TPObjectField.
function Add-TPDefenderEndpointDeviceCount {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Counts,
        [Parameter(Mandatory)] [AllowNull()] [AllowEmptyCollection()] [object[]] $Machines
    )
    $onbSet = @('Onboarded', 'CanBeOnboarded', 'Unsupported', 'InsufficientInfo')
    $hltSet = @('Active', 'Inactive', 'ImpairedCommunication', 'NoSensorData', 'NoSensorDataImpairedCommunication', 'Unknown')
    foreach ($m in @($Machines)) {
        if ($null -eq $m) { continue }
        $onbV = $null; $hltV = $null; $osV = $null
        if ($m -is [System.Collections.IDictionary]) {
            $onbV = Get-TPObjectField -Item $m -Key 'onboardingStatus' -Default $null
            $hltV = Get-TPObjectField -Item $m -Key 'healthStatus' -Default $null
            $osV  = Get-TPObjectField -Item $m -Key 'osPlatform' -Default $null
        } else {
            $p = $m.PSObject.Properties['onboardingStatus']; if ($p) { $onbV = $p.Value }
            $p = $m.PSObject.Properties['healthStatus'];     if ($p) { $hltV = $p.Value }
            $p = $m.PSObject.Properties['osPlatform'];       if ($p) { $osV = $p.Value }
        }
        $onb = 'NotReturned'
        if ($onbV -is [string] -and -not [string]::IsNullOrWhiteSpace($onbV)) {
            $onb = 'Other'
            foreach ($v in $onbSet) { if ([string]::Equals($onbV, $v, [System.StringComparison]::OrdinalIgnoreCase)) { $onb = $v; break } }
        }
        $hlt = 'NotReturned'
        if ($hltV -is [string] -and -not [string]::IsNullOrWhiteSpace($hltV)) {
            $hlt = 'Other'
            foreach ($v in $hltSet) { if ([string]::Equals($hltV, $v, [System.StringComparison]::OrdinalIgnoreCase)) { $hlt = $v; break } }
        }
        $Counts['Total'] = [int]$Counts['Total'] + 1
        $Counts['ByOnboardingStatus'][$onb] = [int]$Counts['ByOnboardingStatus'][$onb] + 1
        $Counts['ByHealthStatus'][$hlt] = [int]$Counts['ByHealthStatus'][$hlt] + 1
        if ($osV -isnot [string] -or [string]::IsNullOrWhiteSpace($osV)) {
            $Counts['PlatformNotReturned'] = [int]$Counts['PlatformNotReturned'] + 1
        } elseif ($osV.StartsWith('Windows', [System.StringComparison]::OrdinalIgnoreCase)) {
            $Counts['Windows'] = [int]$Counts['Windows'] + 1
            if ($onb -eq 'Onboarded' -and $hlt -eq 'Active') { $Counts['WindowsOnboardedActive'] = [int]$Counts['WindowsOnboardedActive'] + 1 }
        }
    }
}

# The reason a failed machines read records: the HTTP status and the service's
# error code (Format-TPGraphError), and what to do about a refusal.
function Get-TPDefenderEndpointFailureNote {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowNull()] [object] $ErrorRecord)
    $info = Get-TPGraphErrorInfo -ErrorRecord $ErrorRecord
    $text = Format-TPGraphError -ErrorRecord $ErrorRecord
    if ($info.StatusCode -eq 403 -and $info.GraphCode -eq 'DisabledFeature') {
        return "${text}: Defender for Endpoint not provisioned or not licensed in this tenant (unverified mapping: Microsoft documents DisabledFeature as 'Tenant feature isn't enabled')."
    }
    if ($info.StatusCode -eq 401 -or $info.StatusCode -eq 403) {
        return "${text}: the Defender for Endpoint API refused the read. It needs the WindowsDefenderATP application permission Machine.Read.All, granted with admin consent to the app (or to the managed identity with Onboard/Grant-TPManagedIdentityAccess.ps1)."
    }
    if ($info.StatusCode -eq 429) {
        return "${text}: the Defender for Endpoint API throttled the read (100 calls a minute, 1,500 an hour); it was not retried."
    }
    if ($null -eq $info.StatusCode -and $ErrorRecord -is [System.Management.Automation.ErrorRecord] -and $ErrorRecord.Exception -is [System.InvalidOperationException] -and $ErrorRecord.Exception.Message -ceq 'the response carried no value collection') {
        return 'the response carried no value collection'
    }
    return $text
}
