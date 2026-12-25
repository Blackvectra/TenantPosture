#Requires -Version 7.6
#
# Get-TPManualReviewAnswers.ps1
# Dependencies: Get-TPObjectField, ConvertTo-TPSSPClientSlug, Config/manual-review/*.psd1,
#               Config/physical-review/*.psd1
#
# Purpose: Loads the per-client manual-review answers file — the human half
#          of the controls.json manual-review questionnaire, mirroring
#          Get-TPSSPAnswers.ps1 exactly but for controls.json ControlIds
#          instead of NIST 800-171 requirement ids, and read from
#          Config/manual-review/ instead of Config/ssp/.
#
#          Read with Import-PowerShellDataFile, which parses data only — it
#          does not execute the file, for the same reason the SSP answers
#          file does not: this file is edited by hand and may be emailed
#          between the MSP and the client.
#
# Inputs:  -Path       explicit path to a .psd1 answers file, or
#          -ClientName resolved to Config/<Folder>/<slug>.psd1 via the
#                      SAME slugging rule Get-TPSSPAnswers uses, so the
#                      client-facing file layout stays predictable.
#          -Folder     'manual-review' (default) or 'physical-review'.
#
# Outputs: [ordered] hashtable — Controls, Path, Available. Available is
#          $false when no file was found, which is a normal state: the
#          questionnaire still renders, with every prior answer blank.
#
# Consumes: Config/manual-review/*.psd1 or Config/physical-review/*.psd1. No Graph, no EXO, no network.
#

function Get-TPManualReviewAnswers {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()] [AllowEmptyString()]
        [string] $Path,

        [Parameter(Mandatory = $false)]
        [AllowNull()] [AllowEmptyString()]
        [string] $ClientName,

        # Which answers folder -ClientName resolves into: the controls.json
        # manual-review answers, or the physical review answers read by
        # Get-TPNISTPhysicalPosture. Same file shape, same rules.
        [Parameter(Mandatory = $false)]
        [ValidateSet('manual-review', 'physical-review')]
        [string] $Folder = 'manual-review'
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $empty = [ordered]@{ Controls = @{}; Path = ''; Available = $false }

    $moduleRoot = if ($script:TPModuleRoot) { $script:TPModuleRoot }
                  elseif ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot }
                  else { (Get-Location).Path }

    $resolved = ''
    if ($Path) {
        if ($Path -match '\.\.[\\/]') { throw 'Path traversal not allowed in -Path.' }
        $resolved = $Path
    } elseif ($ClientName) {
        $slug = ConvertTo-TPSSPClientSlug -ClientName $ClientName
        if (-not $slug) { return $empty }
        $resolved = Get-TPOperatorConfigPath -ScriptDir $moduleRoot -Child $Folder, "$slug.psd1"
    } else {
        return $empty
    }

    if (-not (Test-Path -LiteralPath $resolved)) {
        Write-Verbose "Review answers file not found at $resolved — answers will be blank."
        return $empty
    }

    try {
        $data = Import-PowerShellDataFile -LiteralPath $resolved -ErrorAction Stop
    } catch {
        Write-Warning "Review answers file could not be parsed, continuing without it: $($_.Exception.Message)"
        return $empty
    }

    $controls = @{}
    $node = Get-TPObjectField -Item $data -Key 'Controls' -Default $null
    if ($node -is [System.Collections.IDictionary]) {
        foreach ($k in $node.Keys) { $controls[[string]$k] = $node[$k] }
    }

    [ordered]@{
        Controls  = $controls
        Path      = $resolved
        Available = $true
    }
}
