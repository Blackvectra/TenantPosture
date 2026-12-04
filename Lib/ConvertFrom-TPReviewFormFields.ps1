#Requires -Version 7.6
#
# ConvertFrom-TPReviewFormFields.ps1
# TenantPosture
#
# Purpose: The one definition of the review-answer rules that the manual-review
#          questionnaire (controls.json) and the physical review questionnaire
#          (Config/nist-physical.json) share: the status vocabulary, the
#          required-field gate, the conversion of a returned PDF's form fields
#          into answers, and the answers-file writer that never overwrites.
#          Two importers used to mean two copies of these rules; a second copy
#          is how two meanings of "a complete answer" ship.
#
#          Get-TPReviewStatusValues      the seven status values.
#          Test-TPReviewAnswerComplete   $null when an answer passes the gate,
#                                        otherwise the follow-up text naming
#                                        what is missing. Used by both importers
#                                        AND by Get-TPNISTPhysicalPosture, so a
#                                        hand-edited answers file is judged by
#                                        the same rule as an imported one.
#          ConvertFrom-TPReviewFormFields  form field values -> Accepted,
#                                        NeedsFollowUp, Unanswered.
#          Write-TPReviewAnswersFile     creates <slug>.psd1, or, when it
#                                        exists, writes a paste-in snippet
#                                        beside it and leaves it untouched.
#
# Data keys: none.
# Graph scopes / cmdlets: none. No network. Write-TPReviewAnswersFile writes the
#          answers file or snippet only.

function Get-TPReviewStatusValues {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    @('Fully implemented', 'Partially implemented', 'Not implemented', 'Not applicable',
        'Not assessed', 'Compensating control', 'Risk accepted')
}

function Test-TPReviewAnswerComplete {
    <#
        Returns $null when the answer passes, otherwise the follow-up text.
        An answer with no Status is not judged here (the caller decides what a
        status-less answer means); this gate only covers a status that is set.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Id,
        [Parameter(Mandatory)] [AllowNull()] [object] $Answer
    )

    Set-StrictMode -Version Latest

    $field = {
        param($key)
        if ($null -eq $Answer) { return '' }
        $v = Get-TPObjectField -Item $Answer -Key $key -Default $null
        if ($null -eq $v) { return '' }
        return ([string]$v).Trim()
    }

    $status = & $field 'Status'
    if (-not $status) { return $null }

    $statusValues = Get-TPReviewStatusValues
    if ($status -notin $statusValues) {
        return "$Id — Status field contains an unrecognized value ('$status'); left unanswered rather than guessed. Valid values: $($statusValues -join ', ')."
    }
    if ($status -eq 'Not applicable' -and -not (& $field 'NotApplicableReason')) {
        return "$Id — Status is 'Not applicable' but no reason was given. Ask the client why, then re-submit."
    }
    if ($status -eq 'Compensating control' -and -not (& $field 'CompensatingControl')) {
        return "$Id — Status is 'Compensating control' but nothing describes it. Ask the client what the alternative control is, then re-submit."
    }
    if ($status -eq 'Risk accepted' -and -not (& $field 'RiskAcceptance')) {
        return "$Id — Status is 'Risk accepted' but no accepting owner/expiration was given. A risk acceptance with no named owner is not a decision anyone made — ask the client, then re-submit."
    }
    $date = & $field 'AttestedDate'
    if ($date) {
        $parsed = [datetime]::MinValue
        if (-not [datetime]::TryParseExact($date, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture,
                                           [System.Globalization.DateTimeStyles]::None, [ref]$parsed)) {
            return "$Id — Date attested ('$date') is not a yyyy-mm-dd date. Ask the client for the date, then re-submit."
        }
    }
    return $null
}

function ConvertFrom-TPReviewFormFields {
    <#
        Turns the AcroForm values of a returned questionnaire (q<index>_<field>)
        into answers, applying Test-TPReviewAnswerComplete. A blank Status is
        never coerced into a guessed one: with evidence or a remediation plan
        the answer is kept without a Status, otherwise the item is unanswered.
        -IncludeAttestedDate reads q<index>_attesteddate (the physical form).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [hashtable] $FieldMap,
        [Parameter(Mandatory)] [hashtable] $IndexToId,
        [switch] $IncludeAttestedDate
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $accepted      = [ordered]@{}
    $needsFollowUp = [System.Collections.Generic.List[string]]::new()
    $unanswered    = 0

    foreach ($idx in ($IndexToId.Keys | Sort-Object)) {
        $cid = $IndexToId[$idx]
        $get = { param($suffix) if ($FieldMap.ContainsKey("q${idx}_$suffix")) { ([string]$FieldMap["q${idx}_$suffix"]).Trim() } else { '' } }

        $status = & $get 'status'
        if ($status -eq '-- not answered --') { $status = '' }
        $evidence     = & $get 'evidence'
        $owner        = & $get 'owner'
        $naReason     = & $get 'nareason'
        $compensating = & $get 'compensating'
        $riskAccept   = & $get 'riskaccept'
        $poamWeak     = & $get 'poamweakness'
        $poamRemedy   = & $get 'poamremedy'
        $poamOwner    = & $get 'poamowner'
        $poamDue      = & $get 'poamdue'
        $attested     = if ($IncludeAttestedDate) { & $get 'attesteddate' } else { '' }

        if (-not $status) {
            if ($evidence -or $poamWeak -or $poamRemedy) {
                $ans = [ordered]@{}
                if ($evidence) { $ans['Evidence'] = $evidence }
                if ($owner) { $ans['Owner'] = $owner }
                if ($poamWeak -or $poamRemedy -or $poamOwner -or $poamDue) {
                    $ans['Poam'] = [ordered]@{ Weakness = $poamWeak; Remedy = $poamRemedy; Owner = $poamOwner; DueDate = $poamDue }
                }
                $accepted[$cid] = $ans
            } else {
                $unanswered++
            }
            continue
        }

        $probe = [ordered]@{
            Status = $status; NotApplicableReason = $naReason; CompensatingControl = $compensating
            RiskAcceptance = $riskAccept; AttestedDate = $attested
        }
        $problem = Test-TPReviewAnswerComplete -Id $cid -Answer $probe
        if ($problem) { $needsFollowUp.Add($problem); continue }

        $ans = [ordered]@{ Status = $status }
        if ($owner) { $ans['Owner'] = $owner }
        if ($attested) { $ans['AttestedDate'] = $attested }
        if ($evidence) { $ans['Evidence'] = $evidence }
        if ($status -eq 'Not applicable') { $ans['NotApplicableReason'] = $naReason }
        if ($status -eq 'Compensating control') { $ans['CompensatingControl'] = $compensating }
        if ($status -eq 'Risk accepted') { $ans['RiskAcceptance'] = $riskAccept }
        if ($poamWeak -or $poamRemedy -or $poamOwner -or $poamDue) {
            $ans['Poam'] = [ordered]@{ Weakness = $poamWeak; Remedy = $poamRemedy; Owner = $poamOwner; DueDate = $poamDue }
        }
        $accepted[$cid] = $ans
    }

    [ordered]@{
        Accepted      = $accepted
        NeedsFollowUp = $needsFollowUp.ToArray()
        Unanswered    = $unanswered
    }
}

function Write-TPReviewAnswersFile {
    <#
        Writes the accepted answers to -TargetPath when it does not exist, with
        -HeaderComment above the data. When it exists it is NOT modified:
        Import-PowerShellDataFile discards comments, so re-serializing the file
        would lose every hand-written note. The entries go to a stamped snippet
        beside it instead. Returns Path and Created.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [System.Collections.Specialized.OrderedDictionary] $Accepted,
        [Parameter(Mandatory)] [string] $TargetPath,
        [Parameter(Mandatory)] [string] $HeaderComment,
        [Parameter(Mandatory)] [string] $SourceDescription
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $entries = [System.Collections.Generic.List[string]]::new()
    foreach ($id in $Accepted.Keys) {
        $entries.Add((ConvertTo-TPManualReviewAnswerPsd1 -ControlId $id -Answer $Accepted[$id] -Indent 2))
    }
    $entriesText = ($entries -join "`n`n")
    # Re-read before writing: a curly quote or stray character in a client answer
    # must not produce a file that drops every answer or carries an entry nobody wrote.
    $null = Test-TPPsd1EntriesRoundTrip -EntriesText $entriesText -Block 'Controls' -ExpectedIds @($Accepted.Keys)

    $dir = Split-Path -Parent $TargetPath
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { $null = [System.IO.Directory]::CreateDirectory($dir) }

    if (-not (Test-Path -LiteralPath $TargetPath)) {
        $text = @"
$HeaderComment

@{

    Controls = @{

$entriesText

    }
}
"@
        [System.IO.File]::WriteAllText($TargetPath, $text, [System.Text.UTF8Encoding]::new($false))
        return [ordered]@{ Path = $TargetPath; Created = $true }
    }

    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
    $snippetPath = "$TargetPath.import-$stamp.psd1.txt"
    $snippet = @"
# $($Accepted.Count) answer(s) imported from $SourceDescription on $(Get-Date -Format 'yyyy-MM-dd').
#
# $TargetPath already exists and was NOT modified — re-serializing it would
# discard its hand-written comments. Paste the block(s) below inside the
# EXISTING file's `Controls = @{ ... }` block, replacing any prior entry
# for the same id.

$entriesText
"@
    [System.IO.File]::WriteAllText($snippetPath, $snippet, [System.Text.UTF8Encoding]::new($false))
    return [ordered]@{ Path = $snippetPath; Created = $false }
}
