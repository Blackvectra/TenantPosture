#Requires -Version 7.0
#
# Get-TPBreakGlassAccounts.ps1
# TenantPosture
#
# Purpose: Which accounts the assessment recognizes as emergency access
#   (break-glass) accounts, and whether a detection query names one. One
#   definition for AAD-7.2 (are there two?), the AAD-IdentityGovernance
#   collector (which matches Defender XDR custom detection rules against them),
#   the Azure-Monitoring collector (Microsoft Sentinel analytics rules and Azure
#   Monitor log search alert rules) and AAD-10.3 (is their sign-in monitored?).
#
# Sets:     nothing (pure functions)
# Consumes: AAD-IdentityGovernance Data.BreakGlassIndicators rows (PrincipalId,
#   UPN, CAExcluded, Synced), as the collector writes them or as a results file
#   replays them.
# Graph / cmdlets: none.

# An emergency access account, as AAD-7.2 recognizes one: a Global
# Administrator not marked as synchronized from on-premises that is excluded
# from every enabled Conditional Access policy that reaches it (CAExcluded is
# $true; $null means a group membership could not be read and is not counted).
# Rows are returned as given, one per role assignment, so an account with two
# Global Administrator assignments appears twice; callers that judge accounts
# deduplicate by PrincipalId.
function Get-TPBreakGlassAccounts {
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Indicators)
    @(@($Indicators) | Where-Object {
        $null -ne $_ -and
        (Get-TPObjectField -Item $_ -Key 'CAExcluded' -Default $null) -eq $true -and
        (Get-TPObjectField -Item $_ -Key 'Synced' -Default $false) -ne $true
    })
}

# The terms a detection query is matched on, one entry per emergency access
# account: keyed by the object ID as a lowercase GUID, holding the object ID
# and, when it has the shape of one, the user principal name. A row whose
# object ID is not a GUID is left out (it cannot be matched or reported by
# ID). The AAD-IdentityGovernance collector (Defender XDR rules) and the
# Azure-Monitoring collector (Microsoft Sentinel and Azure Monitor rules) both
# match against this, so the three surfaces judge the same accounts.
function Get-TPBreakGlassMatchTerms {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([AllowNull()] [object[]] $Indicators)
    $out = [ordered]@{}
    # The indicator rows repeat per role assignment: the first row of an
    # account stands.
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($row in @(Get-TPBreakGlassAccounts -Indicators $Indicators)) {
        $objectId = [string](Get-TPObjectField -Item $row -Key 'PrincipalId' -Default '')
        $parsedId = [guid]::Empty
        if (-not [guid]::TryParse($objectId, [ref]$parsedId)) { continue }
        $key = $parsedId.ToString()
        if (-not $seen.Add($key)) { continue }
        $upn = [string](Get-TPObjectField -Item $row -Key 'UPN' -Default '')
        $out[$key] = [string[]]@(@($key, $(if ($upn -match '^[^@\s]+@[^@\s]+$') { $upn })) | Where-Object { $_ })
    }
    return $out
}

# Whether a KQL query names an account, by one of its terms (the account's
# object ID or user principal name), matched case-insensitively and as a whole
# token (bg@contoso.example does not match bg@contoso.example.test). Returns:
#   'Named'      at least one mention in a positive condition;
#   'NotCounted' every mention sits where a text match cannot take it as
#                monitoring the account: in a negated condition (!=, !~, !in,
#                !has, !contains, !startswith and the other ! operators), inside
#                not(...), which is how a detection leaves an account OUT, or in
#                a let statement, whose later use a text match does not follow;
#   'None'       no mention.
# The query is read as text: whole-line // comments are dropped and whitespace
# is folded, so a condition split across lines reads as one. A mention's
# statement runs from the last ';' before it, its pipe segment from the last
# '|', and its condition from the last ' and ' or ' or ' in that segment; any
# not( still open at the mention negates it. This does not run or parse KQL,
# so a rule that names the account is evidence the rule concerns it, not proof
# that the rule alerts on its sign-in.
function Get-TPQueryAccountMention {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $QueryText,
        [AllowNull()] [string[]] $Terms
    )
    if ([string]::IsNullOrWhiteSpace($QueryText)) { return 'None' }
    $text = (@($QueryText -split "`r?`n") | Where-Object { -not $_.TrimStart().StartsWith('//') }) -join "`n"
    $text = [regex]::Replace($text, '\s+', ' ')
    $before = '[A-Za-z0-9._%+\-@]'
    $after  = '[A-Za-z0-9_\-@]'
    $named = $false; $notCounted = $false
    foreach ($t in @(@($Terms) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })) {
        $i = 0
        while ($i -lt $text.Length) {
            $i = $text.IndexOf($t, $i, [System.StringComparison]::OrdinalIgnoreCase)
            if ($i -lt 0) { break }
            $end = $i + $t.Length
            $okStart = ($i -eq 0) -or ($text[$i - 1].ToString() -notmatch $before)
            $okEnd = ($end -ge $text.Length) -or (($text[$end].ToString() -notmatch $after) -and
                     -not ($text[$end] -eq '.' -and $end + 1 -lt $text.Length -and $text[$end + 1].ToString() -match '[A-Za-z0-9]'))
            if ($okStart -and $okEnd) {
                $lead = $text.Substring(0, $i)
                $statement = $lead.Substring($lead.LastIndexOf(';') + 1)
                $segment = $statement.Substring($statement.LastIndexOf('|') + 1)
                $cut = 0
                foreach ($b in @(' and ', ' or ')) {
                    $p = $segment.LastIndexOf($b, [System.StringComparison]::OrdinalIgnoreCase)
                    if ($p -ge 0 -and $p + $b.Length -gt $cut) { $cut = $p + $b.Length }
                }
                $condition = $segment.Substring($cut)
                # Parentheses still open at the mention, each marked when it
                # opened as not( so a not(a or b) negates b as well as a.
                $open = [System.Collections.Generic.List[bool]]::new()
                for ($k = 0; $k -lt $segment.Length; $k++) {
                    if ($segment[$k] -eq '(') { $open.Add($segment.Substring(0, $k) -match '(?i)\bnot\s*$') }
                    elseif ($segment[$k] -eq ')' -and $open.Count -gt 0) { $open.RemoveAt($open.Count - 1) }
                }
                $isLet = $statement.TrimStart() -match '(?i)^let\b'
                if ($isLet -or $open.Contains($true) -or $condition -match '!\s*[=~A-Za-z]') { $notCounted = $true } else { $named = $true }
            }
            $i = $end
        }
    }
    if ($named) { return 'Named' }
    if ($notCounted) { return 'NotCounted' }
    return 'None'
}
