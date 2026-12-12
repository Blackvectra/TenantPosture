#Requires -Version 7.0
#
# Invoke-TPCollectDeviceCompliance.ps1
#
# Purpose: Ingests the JSON result files written by
#          Device/Invoke-TPDeviceCompliance.ps1 on the endpoints, and publishes
#          them as the `Device-Compliance` raw-data key.
#
#          This collector reads FILES, not a tenant. There is no Graph call and
#          no endpoint contact — the endpoint script already ran, the RMM already
#          collected its output, and this turns a folder of those files into
#          fleet-level raw data.
#
# Sets:    Device-Compliance
# Reads:   a folder of *.json written by the endpoint collector.
# Scopes:  none. No Graph, no EXO.
#

function Invoke-TPCollectDeviceCompliance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({
            if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
            return $true
        })]
        [string] $ResultsPath
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $result = [ordered]@{
        CollectorId = 'Device-Compliance'
        CollectedAt = (Get-Date).ToString('o')
        Success     = $false
        Data        = [ordered]@{
            Devices       = @()
            DeviceCount   = 0
            ElevatedCount = 0
            SourcePath    = [string]$ResultsPath
            # Same contract as every other multi-query collector: an empty
            # Devices list is ambiguous between "no files supplied" and "the
            # files were unreadable", and the evaluators must be able to tell
            # those apart before concluding anything.
            SectionStatus = @{ DeviceResults = 'NotRun' }
        }
    }

    try {
        $files = @()
        if (Test-Path -LiteralPath $ResultsPath -PathType Container) {
            $files = @(Get-ChildItem -LiteralPath $ResultsPath -Filter '*.json' -File -ErrorAction Stop)
        } elseif (Test-Path -LiteralPath $ResultsPath -PathType Leaf) {
            $files = @(Get-Item -LiteralPath $ResultsPath -ErrorAction Stop)
        } else {
            $result.Data.SectionStatus.DeviceResults = 'Failed'
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Device-Compliance' -Message "Device results path not found: $ResultsPath"
            }
            Set-TPRawData -Key 'Device-Compliance' -Data $result
            if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
                Register-TPCoverage -Family 'Device' -Status 'Failed' -Note 'Device results path not found.'
            }
            return
        }

        $devices  = [System.Collections.Generic.List[object]]::new()
        $rejected = 0

        foreach ($f in $files) {
            try {
                # -Raw then ConvertFrom-Json: Windows PowerShell 5.1 writes a BOM
                # with -Encoding UTF8, and ConvertFrom-Json chokes on a leading
                # BOM. Trim it rather than requiring the endpoint to write
                # BOM-less UTF-8, which 5.1 cannot do without extra ceremony.
                $raw = Get-Content -LiteralPath $f.FullName -Raw -Encoding utf8 -ErrorAction Stop
                $raw = $raw.TrimStart([char]0xFEFF)
                $obj = $raw | ConvertFrom-Json -ErrorAction Stop

                $schema = [string](Get-TPObjectField -Item $obj -Key 'Schema' -Default '')
                # The endpoint script's schema, major version 1, under either its current
                # (tp-) or its earlier (nrg-) name: results an RMM collected before the
                # rename are still ours. Another major version is refused by name rather
                # than parsed into checks that may not mean what this version expects.
                if ($schema -match '^(tp|nrg)-device-compliance/' -and $schema -notmatch '^(tp|nrg)-device-compliance/1(\.\d+)?$') {
                    $rejected++
                    if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                        Register-TPException -Source 'Device-Compliance' `
                            -Message "Skipped $($f.Name): unsupported device-compliance schema version '$schema' (this version reads 1.x)."
                    }
                    continue
                }
                if ($schema -notmatch '^(tp|nrg)-device-compliance/') {
                    # Not one of ours. Skipped loudly rather than parsed
                    # optimiztically — a stray JSON in the collection folder must
                    # not become a device with no checks, which would read as a
                    # device that passed nothing.
                    $rejected++
                    if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                        Register-TPException -Source 'Device-Compliance' `
                            -Message "Skipped $($f.Name): not a device-compliance result (schema '$schema')."
                    }
                    continue
                }

                $dev = Get-TPObjectField -Item $obj -Key 'Device' -Default $null
                $devices.Add([ordered]@{
                    File        = [string]$f.Name
                    Hostname    = [string](Get-TPObjectField -Item $dev -Key 'Hostname' -Default $f.BaseName)
                    OSCaption   = [string](Get-TPObjectField -Item $dev -Key 'OSCaption' -Default '')
                    OSBuild     = [string](Get-TPObjectField -Item $dev -Key 'OSBuild'   -Default '')
                    Serial      = [string](Get-TPObjectField -Item $dev -Key 'Serial'    -Default '')
                    JoinType    = [string](Get-TPObjectField -Item $dev -Key 'JoinType'  -Default 'Unknown')
                    CollectedAt = [string](Get-TPObjectField -Item $obj -Key 'CollectedAt' -Default '')
                    # $null = the file did not say whether the endpoint script ran elevated: not read,
                    # never "not elevated". A [bool] cast also read the string 'False' as elevated.
                    Elevated    = ConvertTo-TPTriStateBool (Get-TPObjectField -Item $obj -Key 'Elevated' -Default $null)
                    Checks      = @(Get-TPObjectField -Item $obj -Key 'Checks' -Default @())
                })
            } catch {
                $rejected++
                if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                    Register-TPException -Source 'Device-Compliance' `
                        -Message "Could not read $($f.Name): $($_.Exception.Message)"
                }
            }
        }

        # One result per device: the RMM share accumulates a file per run, and
        # counting March's "BitLocker off" beside September's "on" reported a
        # fixed laptop as failing and inflated the device count. The latest
        # CollectedAt per DEVICE wins; older files are counted, not scored.
        # A device is its host name AND its serial number: a result file is
        # written by whatever runs on an endpoint, so a file that merely claims
        # another machine's host name must not replace that machine's result.
        # One host name seen with two serial numbers is a conflict, recorded on
        # every result for that name; the evaluator counts none of them as a
        # pass or a failure and says why.
        $latest = [ordered]@{}
        foreach ($d in $devices) {
            $key = ([string]$d.Hostname).ToUpperInvariant() + '|' + ([string]$d.Serial).Trim().ToUpperInvariant()
            $ts = [datetime]::MinValue
            $null = [datetime]::TryParse([string]$d.CollectedAt, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$ts)
            $d['CollectedAtUtc'] = $ts.ToUniversalTime()
            if (-not $latest.Contains($key) -or $latest[$key]['CollectedAtUtc'] -lt $d['CollectedAtUtc']) { $latest[$key] = $d }
        }
        $superseded = $devices.Count - $latest.Count
        $serialsByHost = @{}
        foreach ($v in $latest.Values) {
            $h = ([string]$v.Hostname).ToUpperInvariant()
            if (-not $serialsByHost.ContainsKey($h)) { $serialsByHost[$h] = [System.Collections.Generic.HashSet[string]]::new() }
            $null = $serialsByHost[$h].Add(([string]$v.Serial).Trim().ToUpperInvariant())
        }
        $conflictedHosts = [System.Collections.Generic.List[string]]::new()
        $devices = [System.Collections.Generic.List[object]]::new()
        foreach ($v in $latest.Values) {
            $d2 = $v; $d2.Remove('CollectedAtUtc')
            $h = ([string]$d2.Hostname).ToUpperInvariant()
            $conflict = $serialsByHost[$h].Count -gt 1
            $d2['Conflict'] = $conflict
            if ($conflict) {
                $serials = @($serialsByHost[$h] | ForEach-Object { if ($_) { $_ } else { '(none)' } } | Sort-Object)
                $d2['ConflictReason'] = "host name $($d2.Hostname) was reported by $($serials.Count) devices with different serial numbers ($($serials -join ', '))"
                if ($h -notin $conflictedHosts) { $conflictedHosts.Add($h) }
            }
            $devices.Add($d2)
        }
        foreach ($h in $conflictedHosts) {
            if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
                Register-TPException -Source 'Device-Compliance' `
                    -Message "Host name $h appears in result files from more than one device (serial numbers differ); none of its results are counted as a pass or a failure."
            }
        }
        $result.Data.SupersededFiles = $superseded
        $result.Data.ConflictedHosts = @($conflictedHosts)

        $result.Data.Devices       = $devices.ToArray()
        $result.Data.DeviceCount   = $devices.Count
        $result.Data.ElevatedCount = @($devices | Where-Object { $_.Elevated -eq $true }).Count
        $result.Data.RejectedFiles = $rejected

        # Collected means the folder was read. Zero usable devices from a folder
        # that had files in it is a Failed section, not an empty one — otherwise
        # every DEV control reports a confident NotApplicable on what is really
        # a broken collection.
        if ($devices.Count -gt 0) {
            $result.Data.SectionStatus.DeviceResults = 'Collected'
        } elseif ($files.Count -gt 0) {
            $result.Data.SectionStatus.DeviceResults = 'Failed'
        } else {
            $result.Data.SectionStatus.DeviceResults = 'NotRun'
            # Reason code (Get-TPSectionNotRunReasonCode): no result file was supplied.
            $result.Data['SectionNotRunReason'] = [ordered]@{ DeviceResults = 'NoInput' }
        }

        $result.Success = $true

    } catch {
        $result.Data.SectionStatus.DeviceResults = 'Failed'
        if (Get-Command Register-TPException -ErrorAction SilentlyContinue) {
            Register-TPException -Source 'Device-Compliance' -Message $_.Exception.Message
        }
    }

    Set-TPRawData -Key 'Device-Compliance' -Data $result
    if (Get-Command Register-TPCoverage -ErrorAction SilentlyContinue) {
        Register-TPCoverage -Family 'Device' -Status $(if ($result.Success) { 'Collected' } else { 'Failed' }) -Note "$($result.Data.DeviceCount) device result(s) ingested."
    }
}
