#Requires -Version 7.6
#
# Get-TPRunOutcome.ps1
# TenantPosture
# Purpose: The closing lines of an assessment run (issue #489, item 2): how the run ended
#          and what its exit code means, what could not be read and why, where the files
#          are, and which one to open first. Text for the console only: nothing here
#          goes into the results file or a deliverable, and it never says that a tenant
#          is clean. The caller prints the lines; this function writes nothing.
#
# Inputs:  -ExitCode, -Coverage (Get-TPCoverage), -RunFolder (New-TPRunFolder),
#          -ExpectedReport (the main report's path; empty for a run that writes none).
# Output:  ordered dictionaries with Text and Color, in print order.
# Data keys: consumes and sets none. Graph scopes / cmdlets: none.

function Get-TPRunOutcome {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [int] $ExitCode,
        [AllowNull()] [System.Collections.IDictionary] $Coverage,
        [AllowNull()] [System.Collections.IDictionary] $RunFolder,
        [AllowNull()] [AllowEmptyString()] [string] $ExpectedReport,
        [ValidateRange(1, 100)] [int] $MaxProblems = 10
    )
    $problems = @(if ($null -ne $Coverage) {
        foreach ($family in @($Coverage.Keys | Sort-Object)) {
            $status = [string](Get-TPObjectField -Item $Coverage[$family] -Key 'Status' -Default '')
            if ($status -notin 'Failed', 'Partial') { continue }
            # One line, no control characters: a note can carry exception text.
            $note = (([string](Get-TPObjectField -Item $Coverage[$family] -Key 'Note' -Default '')) -split '[\r\n]')[0] -replace '\p{C}', ''
            if ($note.Length -gt 110) { $note = $note.Substring(0, 107) + '...' }
            [pscustomobject]@{ Family = [string]$family; Failed = ($status -eq 'Failed'); Note = $(if ($note) { $note } else { 'no reason recorded; see Exceptions in the results file' }) }
        }
    })
    $meaning = switch ($ExitCode) {
        0  {
            # A republished file restores its saved coverage but not its exceptions, so it
            # exits 0 whatever its reads did: the coverage decides, not the code.
            if ($problems.Count -gt 0) { 'Finished, but the data was not fully read. Checks that need the rest are not assessed.' }
            elseif ($null -ne $Coverage -and $Coverage.Count -gt 0) { 'Finished. No read reported a problem.' }
            else { 'Finished.' }
        }
        1  { 'Stopped: sign-in or the module check failed.' }
        2  { 'Finished without findings: nothing was assessed.' }
        3  { 'Finished, but some reads failed. Checks that need them are not assessed.' }
        4  { 'Stopped by an error.' }
        { $_ -in 10, 11, 12 } { 'Finished. A limit set with -FailOn* was reached.' }
        default { 'Ended with an unlisted exit code.' }
    }
    $color = switch ($ExitCode) { 0 { if ($problems.Count -gt 0) { 'Yellow' } else { 'Green' } } { $_ -in 1, 2, 4 } { 'Red' } default { 'Yellow' } }
    [ordered]@{ Text = "  Result         $meaning (exit code $ExitCode)"; Color = $color }

    if ($problems.Count -gt 0) {
        $failed = @($problems | Where-Object Failed).Count
        [ordered]@{ Text = "  Not fully read $failed failed, $($problems.Count - $failed) partly read"; Color = 'Yellow' }
        foreach ($p in @($problems | Sort-Object @{ Expression = 'Failed'; Descending = $true }, Family | Select-Object -First $MaxProblems)) {
            [ordered]@{ Text = "                 $(if ($p.Failed) { '[x]' } else { '[!]' }) $($p.Family): $($p.Note)"; Color = $(if ($p.Failed) { 'Red' } else { 'Yellow' }) }
        }
        if ($problems.Count -gt $MaxProblems) { [ordered]@{ Text = "                 and $($problems.Count - $MaxProblems) more; see Coverage in the results file"; Color = 'Yellow' } }
    }
    if ($null -ne $RunFolder) {
        if (Test-Path -LiteralPath ([string]$RunFolder['Client']) -PathType Container) {
            [ordered]@{ Text = "  For the client $($RunFolder['Client'])"; Color = 'White' }
            [ordered]@{ Text = '                 Names are not redacted: read each file before you send it.'; Color = 'Yellow' }
        }
        [ordered]@{ Text = "  Keep internal  $($RunFolder['Internal'])"; Color = 'White' }
    }
    if ($ExpectedReport) {
        if (Test-Path -LiteralPath $ExpectedReport -PathType Leaf) { [ordered]@{ Text = "  Open first     $ExpectedReport"; Color = 'Cyan' } }
        else { [ordered]@{ Text = '  Report         The main report was not written; the messages above say why.'; Color = 'Red' } }
    }
}
