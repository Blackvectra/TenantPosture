#Requires -Version 7.0
#
# Get-TPInactiveAccountRule.ps1
# The inactive member account rule AAD-12.3 applies, defined once: the day
# limit and the evidence sentence for one listed account.
#
# Data keys: none set. Get-TPStaleMemberEvidence reads one row of
#            AAD-Inventory.Data.StaleMembers (LastSignInBasis,
#            LastSuccessfulSignIn, DaysSinceSuccessfulSignIn).
# Graph scopes / cmdlets: none (formatting only).
#
# The rule is DISA Microsoft Entra ID STIG V-270204 (ENTR-ID-000090), adopted
# by the owner on 2026-10-26 and kept on 2026-12-10: an enabled member account
# is inactive when its last sign-in is more than this many days old, or it never
# signed in and was created more than this many days ago. The collector also
# counts a last successful sign-in older than the limit. The collector stores
# the limit it applied (StaleMembersThresholdDays), and the evaluator and the
# account lifecycle view compare a results file against this same value, so the
# number lives here only.

function Get-TPInactiveAccountDays {
    [CmdletBinding()]
    [OutputType([int])]
    param()
    return 35
}

# Why one account is listed, with the date of its last successful sign-in.
# lastSignInDateTime records attempts as well as successes (Microsoft Learn,
# "signInActivity resource type"), so an account listed on its last sign-in can
# still have signed in successfully, for example through a token refresh; the
# sentence states that date so the reader can tell an unused account from one
# that is in use. A row from a results file written before the date was stored
# gives its reason only, and says nothing about a successful sign-in it did not
# record.
function Get-TPStaleMemberEvidence {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowNull()] [object] $Row)
    if ($null -eq $Row) { return '' }
    $basis = [string](Get-TPObjectField -Item $Row -Key 'LastSignInBasis' -Default '')
    if (-not (Test-TPFieldPresent -Item $Row -Key 'LastSuccessfulSignIn')) { return $basis }
    $when = [string](Get-TPObjectField -Item $Row -Key 'LastSuccessfulSignIn' -Default '')
    $days = $null
    $rawDays = Get-TPObjectField -Item $Row -Key 'DaysSinceSuccessfulSignIn' -Default $null
    if ($null -ne $rawDays) { $parsed = 0; if ([int]::TryParse([string]$rawDays, [ref]$parsed)) { $days = $parsed } }
    $extra = if (-not $when) {
        'no successful sign-in recorded'
    } elseif ($null -ne $days -and $days -gt (Get-TPInactiveAccountDays)) {
        # Already the reason the account is listed ("last successful sign-in N days ago").
        ''
    } else {
        $date = $when
        $parsedDate = [datetime]::MinValue
        if ([datetime]::TryParse($when, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsedDate)) {
            $date = $parsedDate.ToUniversalTime().ToString('yyyy-MM-dd')
        }
        if ($null -ne $days) { "last successful sign-in $days day(s) ago ($date)" } else { "last successful sign-in $date" }
    }
    if (-not $extra) { return $basis }
    if (-not $basis) { return $extra }
    return "$basis; $extra"
}
