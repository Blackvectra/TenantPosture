#Requires -Version 7.6
<#
.SYNOPSIS
    The run ledger: what the tool has learned about its own runs. Reads the run
    logs an assessment writes (run-*.jsonl) into one ledger file outside the
    repository, lists the problems they show, and drafts issue text for the
    ones the owner promotes. Offline: it connects to nothing.

.DESCRIPTION
    Each run log adds a run summary and its fingerprints to the ledger
    (Lib/Get-TPRunLedger.ps1). A fingerprint is a deterministic name for a
    problem a run met: a collector that failed or threw, a coverage family
    that was Failed or Partial, Graph requests that failed with a status, an
    exception source, a run that was interrupted or failed. Seen again, it
    counts up; when a later run ran the same collector without it, it counts
    clean runs, so a fix shows up as a fingerprint that went quiet. A run
    counts clean only when it ran every function of the collector step the
    fingerprint recorded, and, for a fingerprint of the run as a whole, only
    when it ended and was not a partial (-ControlId) run. The counts follow
    when each run started, not the order logs are added in, so folders
    updated in turn give the same ledger.

    Actions:
      Update   (default) add every run log in -Path not yet in the ledger,
               oldest first, and print what is new, recurring and clean. A
               log with no run.end written to in the last 6 hours may be a
               run still going: it is left for a later Update. A run is
               never added twice, also after its summary was pruned.
      List     print the open fingerprints, most frequent first (-All adds
               promoted and dismissed ones), with each one's current AI
               proposal (its ID, cause class, state and hypothesis) and, for a
               promoted one, what the runs since the promotion show.
      Promote  write issue text for -Fingerprint to -OutFile and mark it
               Promoted. Nothing is filed: the owner reviews and posts it.
      Dismiss  mark -Fingerprint Dismissed with -Reason (expected, not a
               defect; required). It keeps counting.
      Accept   accept the current AI proposal of -Fingerprint, named by
               -ProposalId (as List shows it). Promote then includes it,
               labeled as an unverified AI hypothesis.
      Reject   reject the current AI proposal of -Fingerprint, named by
               -ProposalId, with -Reason. An AI pass writes no new one for it
               until the fingerprint is seen again on another tool version.

    AI proposals are written by Invoke-TPAIAnalysis.ps1 -Category ledger
    (state Proposed); this script never calls a model and only records the
    owner's decision on them.

    The ledger holds what the run logs hold: code-defined names, statuses,
    counts, durations and versions. No tenant, account or exception text, so
    run logs of every tenant go into one ledger. It is kept outside the
    repository; a -LedgerPath inside it is refused.

.PARAMETER Action
    Update, List, Promote, Dismiss, Accept or Reject. Default: Update.
.PARAMETER Path
    The folder holding run logs (Update). Default: <script folder>\output. Not
    recursive: for a batch client, pass its output\<domain> folder too, in
    any order.
.PARAMETER LedgerPath
    The ledger file. Default: $env:TP_RUN_LEDGER, else
    <application data>\TenantPosture\run-ledger.json.
.PARAMETER Fingerprint
    The fingerprint ID (FP- and ten hex digits) for Promote, Dismiss, Accept
    and Reject.
.PARAMETER ProposalId
    The proposal ID (P- and eight hex digits) for Accept and Reject, as List
    and the AI pass's report show it. It must be the fingerprint's current
    proposal: one a later AI pass replaced is refused.
.PARAMETER OutFile
    Where Promote writes the issue text. Default:
    .\ledger-issue-<fingerprint>.md in the current folder.
.PARAMETER Reason
    Why a fingerprint is dismissed or a proposal rejected (required for
    both), or a note on a promotion or acceptance (500 characters).
.PARAMETER All
    List: include promoted and dismissed fingerprints.
.PARAMETER PassThru
    Also return a result object: Action, ExitCode, Message and the action's
    data (Update: the runs added; List: the fingerprints; Promote: the file).

.EXAMPLE
    .\Invoke-TPRunLedger.ps1
.EXAMPLE
    .\Invoke-TPRunLedger.ps1 -Action List
.EXAMPLE
    .\Invoke-TPRunLedger.ps1 -Action Promote -Fingerprint FP-0123456789
.EXAMPLE
    .\Invoke-TPRunLedger.ps1 -Action Reject -Fingerprint FP-0123456789 -ProposalId P-01234567 -Reason 'The app has the scope; the 403 is a Conditional Access block.'

.NOTES
    Data consumed: run-*.jsonl files; the ledger file. Graph scopes / cmdlets:
    none.
    Exit codes: 0 done; 2 Update found no run log to read (no output folder,
    or no run-*.jsonl in it), with nothing written; 4 refused or failed (a
    ledger path inside the repository, a ledger it cannot read, a missing
    -Fingerprint, an unknown fingerprint, a dismissal or rejection with no
    reason, a missing or stale -ProposalId, no proposal to accept or reject,
    a Promote output folder that does not exist, a ledger another Update or
    AI pass changed since it was read), with nothing written, or a failure
    after the ledger was saved, which says so. A -Path, -LedgerPath or
    -OutFile with a '..' segment, a malformed -Fingerprint or -ProposalId,
    or an unknown -Action is refused by PowerShell before the script runs
    (exit 1).
#>
[CmdletBinding()]
param(
    [ValidateSet('Update', 'List', 'Promote', 'Dismiss', 'Accept', 'Reject')]
    [string] $Action = 'Update',

    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        if (-not (Test-Path -LiteralPath $_ -PathType Container)) { throw "Folder not found: $_" }
        return $true
    })]
    [string] $Path,

    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        return $true
    })]
    [string] $LedgerPath,

    [ValidatePattern('\AFP-[0-9a-f]{10}\z', Options = 'None')]
    [string] $Fingerprint,

    [ValidatePattern('\AP-[0-9a-f]{8}\z', Options = 'None')]
    [string] $ProposalId,

    [ValidateScript({
        if ($_ -match '\.\.[\\\/]') { throw 'Path traversal not allowed.' }
        return $true
    })]
    [string] $OutFile,

    [ValidateLength(0, 500)]
    [string] $Reason = '',

    [switch] $All,

    [switch] $PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Set once the ledger file is written, so a later failure does not claim that
# nothing was.
$ledgerSaved = $false
# One exit point: the result object (with -PassThru) and the exit code agree.
$finish = {
    param([int] $Code, [string] $Message, [object] $Data = $null)
    if ($Code -ne 0) {
        Write-Host ''
        Write-Host "  [!] $Message" -ForegroundColor Yellow
        if ($Code -eq 4) {
            if ($ledgerSaved) { Write-Host '      The ledger was saved before the failure.' -ForegroundColor Yellow }
            else { Write-Host '      Nothing was written.' -ForegroundColor Yellow }
        }
        Write-Host ''
    }
    if ($PassThru) { [pscustomobject]@{ Action = $Action; ExitCode = $Code; Message = $Message; Data = $Data } }
    exit $Code
}

try {
    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    # The loader (psm1), not the manifest: nothing here needs the Graph module.
    . (Join-Path $scriptDir 'Lib' 'Resolve-TPProfilePath.ps1')
    . (Join-Path $scriptDir 'Lib' 'Initialize-TPEntryScript.ps1')
    $entryImport = Import-TPEntryModule -ScriptDir $scriptDir -ProfileName '' -Loader
    if ($entryImport.ExitCode -ne 0) { throw $entryImport.Message }

    # Kept out of the repository, no '..' segment: the rule the AI pass applies too.
    try { $LedgerPath = Resolve-TPRunLedgerPath -Path $LedgerPath -RepoRoot $scriptDir } catch { & $finish 4 $_.Exception.Message }
    try { $ledger = Read-TPRunLedger -Path $LedgerPath } catch { & $finish 4 "The ledger could not be read: $($_.Exception.Message)" }

    switch ($Action) {
        'Update' {
            if (-not $Path) { $Path = Join-Path $scriptDir 'output' }
            if (-not (Test-Path -LiteralPath $Path -PathType Container)) { & $finish 2 'The output folder does not exist, so there is no run log to read.' }
            # Run logs are in each run's internal folder (<client>\<time>\internal); one of a
            # run that stopped early, or from before that layout, is in the output folder.
            $files = @(Get-ChildItem -LiteralPath $Path -Filter 'run-*.jsonl' -File -Recurse -Depth 3)
            if ($files.Count -eq 0) { & $finish 2 "No run log (run-*.jsonl) in $Path." }
            # Oldest first, by the run's own start time, so clean-run counts follow the order runs happened.
            # The outer @(): a single dictionary is not an array, and its .Count counts its keys.
            $logs = @(@(foreach ($f in $files) {
                        try { Read-TPRunLogFile -Path $f.FullName } catch { Write-Warning "$($f.Name) could not be read: $($_.Exception.Message)" }
                    }) | Where-Object { $_ -and $_.RunId } | Sort-Object { $s = @($_.Events)[0]; if ($s) { [string]$s['time'] } else { '' } })
            $added = [System.Collections.Generic.List[object]]::new()
            $deferred = [System.Collections.Generic.List[string]]::new()
            foreach ($log in $logs) {
                $r = Add-TPRunLogToLedger -Ledger $ledger -Log $log
                if ($r.Added) { $added.Add($r) }
                if ($r.Deferred) { $deferred.Add([string]$log.FileName) }
            }
            if ($added.Count -gt 0) {
                Save-TPRunLedger -Ledger $ledger -Path $LedgerPath
                $ledgerSaved = $true
            }

            Write-Host ''
            Write-Host "Run ledger: $LedgerPath" -ForegroundColor Cyan
            Write-Host ("  {0} run log(s) read, {1} new run(s) added, {2} run(s) in the ledger, {3} fingerprint(s)." -f $logs.Count, $added.Count, $ledger.runs.Count, $ledger.fingerprints.Count)
            if ($deferred.Count -gt 0) {
                Write-Host ("  {0} run log(s) still being written (no run.end, written to recently), left for a later Update: {1}" -f $deferred.Count, ($deferred -join ', ')) -ForegroundColor DarkGray
            }
            foreach ($r in $added) {
                # The summary Add built: the ledger's own list may already have pruned it.
                $sum = $r.Summary
                # A run ID is 32 hex digits (Read-TPRunLogFile keeps no other); the guard costs nothing.
                Write-Host ("  Run {0} ({1}, {2}): {3} new, {4} recurring, {5} clean." -f ([string]$r.RunId).Substring(0, [math]::Min(8, ([string]$r.RunId).Length)), $sum['StartedAt'], $sum['Outcome'], @($r.New).Count, @($r.Recurring).Count, @($r.Clean).Count)
                foreach ($id in @($r.New)) {
                    $fp = $ledger.fingerprints[$id]
                    Write-Host ("    new  {0}  {1}: {2}" -f $id, $fp['Kind'], $fp['Subject']) -ForegroundColor Yellow
                }
            }
            & $finish 0 'Updated.' $added.ToArray()
        }
        'List' {
            $list = @($ledger.fingerprints.Values | Where-Object { $All -or $_['Status'] -eq 'Open' } |
                    Sort-Object @{ Expression = { [int]$_['RunCount'] }; Descending = $true }, @{ Expression = { [string]$_['LastSeen'] }; Descending = $true })
            Write-Host ''
            Write-Host "Run ledger: $LedgerPath ($($ledger.runs.Count) run(s))" -ForegroundColor Cyan
            if ($list.Count -eq 0) { Write-Host '  No fingerprint to list.' }
            foreach ($fp in $list) {
                $state = if ($fp['Status'] -ne 'Open') { " [$($fp['Status'])]" } else { '' }
                $cur = Get-TPLedgerCurrentProposal -Fingerprint $fp
                $prop = if ($cur) { "  proposal $(Get-TPLedgerProposalId -FingerprintId $fp['Id'] -Proposal $cur): $($cur['CauseClass']), $($cur['State'])" } else { '' }
                Write-Host ("  {0}  runs {1,3}  clean since {2,3}  {3}: {4}{5}{6}" -f $fp['Id'], $fp['RunCount'], $fp['CleanRunsSince'], $fp['Kind'], $fp['Subject'], $state, $prop)
                # The hypothesis is one line of model text (ConvertTo-TPLedgerLine): the owner reads it before deciding.
                if ($cur -and [string]$cur['Hypothesis']) { Write-Host "      hypothesis: $([string]$cur['Hypothesis'])" -ForegroundColor DarkGray }
                $outcome = Get-TPLedgerPromotionOutcome -Fingerprint $fp
                if ($outcome) { Write-Host "      $outcome" -ForegroundColor DarkGray }
            }
            & $finish 0 'Listed.' $list
        }
        'Promote' {
            if (-not $Fingerprint) { & $finish 4 'Promote needs -Fingerprint.' }
            if (-not $ledger.fingerprints.Contains($Fingerprint)) { & $finish 4 "No fingerprint $Fingerprint in the ledger." }
            $text = ConvertTo-TPLedgerIssueText -Ledger $ledger -FingerprintId $Fingerprint
            if (-not $OutFile) { $OutFile = Join-Path (Get-Location).Path "ledger-issue-$Fingerprint.md" }
            $OutFile = [System.IO.Path]::GetFullPath($OutFile)
            if (-not (Test-Path -LiteralPath (Split-Path -Parent $OutFile) -PathType Container)) { & $finish 4 "The folder for -OutFile does not exist: $(Split-Path -Parent $OutFile)." }
            Set-TPLedgerFingerprintStatus -Ledger $ledger -FingerprintId $Fingerprint -Status 'Promoted' -Note $Reason
            # The ledger first: a failed write of the issue text then leaves a
            # promotion the owner can repeat, never issue text for a promotion
            # the ledger refused (another Update saved in between).
            Save-TPRunLedger -Ledger $ledger -Path $LedgerPath
            $ledgerSaved = $true
            # The repository's one safe writer: a new owner-only file moved over the target.
            Set-TPSensitiveFileContent -Path $OutFile -Content $text
            Write-Host ''
            Write-Host "Issue text for $Fingerprint written to $OutFile. Nothing was filed: review it, then post it yourself." -ForegroundColor Cyan
            & $finish 0 'Promoted.' $OutFile
        }
        'Dismiss' {
            if (-not $Fingerprint) { & $finish 4 'Dismiss needs -Fingerprint.' }
            if (-not $ledger.fingerprints.Contains($Fingerprint)) { & $finish 4 "No fingerprint $Fingerprint in the ledger." }
            try { Set-TPLedgerFingerprintStatus -Ledger $ledger -FingerprintId $Fingerprint -Status 'Dismissed' -Note $Reason } catch { & $finish 4 $_.Exception.Message }
            Save-TPRunLedger -Ledger $ledger -Path $LedgerPath
            $ledgerSaved = $true
            & $finish 0 "Dismissed $Fingerprint."
        }
        { $_ -in 'Accept', 'Reject' } {
            if (-not $Fingerprint) { & $finish 4 "$Action needs -Fingerprint." }
            if (-not $ledger.fingerprints.Contains($Fingerprint)) { & $finish 4 "No fingerprint $Fingerprint in the ledger." }
            if (-not $ProposalId) { & $finish 4 "$Action needs -ProposalId (List shows the current proposal's ID)." }
            $state = if ($Action -eq 'Accept') { 'Accepted' } else { 'Rejected' }
            try { Set-TPLedgerProposalState -Ledger $ledger -FingerprintId $Fingerprint -ProposalId $ProposalId -State $state -Note $Reason } catch { & $finish 4 $_.Exception.Message }
            Save-TPRunLedger -Ledger $ledger -Path $LedgerPath
            $ledgerSaved = $true
            & $finish 0 "$state the proposal for $Fingerprint."
        }
    }
} catch {
    & $finish 4 "The run ledger failed: $($_.Exception.Message)"
}
