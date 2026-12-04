#Requires -Version 7.0
#
# ConvertTo-TPSingleFrameworkText.ps1
#
# Purpose: Rewrite a sentence that names another framework so a NIST-only
#          deliverable can print it. The improvement plan prints each step's
#          remediation and current value word for word, and both are written
#          for the multi-framework report: a remediation says "the 186 CIS
#          2.1.11 file types", a current value says "one policy meeting CIS
#          5.2.2.7: no". The plan is sold as naming NIST and nothing else, so
#          those sentences are rewritten to name "the benchmark" instead.
#
#          The rules are ordered, most specific first, so the sentence still
#          reads: "every administrator role CIS 5.2.2.5 lists" becomes "every
#          administrator role the benchmark lists", and a citation in
#          parentheses, such as "(MITRE T1114.003)" or "(HIPAA)", is dropped.
#          A framework name no rule covers is left as written, never guessed
#          at: TP.ImprovementPlan.Tests.ps1 runs every catalog remediation
#          through this function and fails on one that still names a
#          framework, so a new wording gets a rule rather than a silent leak.
#
# Data keys: none. Pure text function.
# Graph scopes / cmdlets: none.
#

function ConvertTo-TPSingleFrameworkText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Position = 0)]
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return '' }

    $num  = '\d+(?:\.\d+)+'
    $nums = "$num(?:(?:, | and | or | to )$num)*"
    $out  = $Text

    # Ordered: each pattern is case-sensitive, so "CIS" never matches inside
    # another word, and each runs before the more general ones below it.
    $rules = @(
        # A citation in parentheses adds nothing the sentence needs.
        @{ Pattern = " ?\((?:CIS|CISA SCuBA|SCuBA|CMMC|MITRE|HIPAA|PCI DSS|SOC 2|ISO 27001)\b[^()]*\)"; Replacement = '' }
        # "the 186 CIS 2.1.11 file types" -> "the 186 file types"
        @{ Pattern = "\bthe (\d+) CIS $nums "; Replacement = 'the $1 ' }
        # "every CIS 5.2.2.5 administrator role" -> "every listed administrator role"
        @{ Pattern = "\bevery CIS $nums "; Replacement = 'every listed ' }
        # "role CIS 5.2.2.5 lists", "grant CIS 5.2.2.6 audits"
        @{ Pattern = "\bCIS $nums (lists|audits|requires)\b"; Replacement = 'the benchmark $1' }
        # A named benchmark: "the CIS Microsoft Intune for Microsoft Defender
        # Antivirus Benchmark v1.0.0" -> "the benchmark for Microsoft Intune
        # for Microsoft Defender Antivirus v1.0.0". The product it covers is
        # the useful part, so it stays.
        @{ Pattern = "\bCIS ((?:Microsoft )?[A-Z][^,.;:()]*?) [Bb]enchmark\b"; Replacement = 'benchmark for $1' }
        # "CIS Microsoft 365 Foundations v7.0.0 7.2.9" and its shorter forms.
        @{ Pattern = "\bCIS Microsoft 365(?: Foundations)?(?: v\d+(?:\.\d+)*)?(?: $nums)?"; Replacement = 'the benchmark' }
        @{ Pattern = "\bCIS v\d+(?:\.\d+)*(?: $nums)?"; Replacement = 'the benchmark' }
        @{ Pattern = "\bCIS $nums"; Replacement = 'the benchmark item' }
        @{ Pattern = '\bCIS\b'; Replacement = 'the benchmark' }
        # A rule above can put "the" after an article the sentence had.
        @{ Pattern = '\b([Tt]he|[Aa]n?) the benchmark\b'; Replacement = '$1 benchmark' }
    )
    foreach ($r in $rules) { $out = [regex]::Replace($out, $r.Pattern, $r.Replacement) }
    return $out
}
