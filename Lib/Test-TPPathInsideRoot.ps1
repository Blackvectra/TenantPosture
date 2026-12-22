#Requires -Version 7.6
#
# Test-TPPathInsideRoot.ps1
#
# Purpose:  The one rule for whether a file may be dot-sourced from a code
#           folder: its full path lies under the root, compared with a
#           separator after the root so "C:\TP-evil" is not under "C:\TP", and
#           no part of the path below the root, the file included, is a
#           symbolic link or junction. Resolve-Path and [IO.Path]::GetFullPath
#           only canonicalize text; neither follows a link, so a prefix check
#           alone passes a link that points outside the root.
# Consumes: nothing; no module state.
# Graph scopes / cmdlets used: none. No network, no file write.
#
# Loaded by TenantPosture.psm1 (before the loader loop, by fixed name) and by
# Apply-TPBaseline.ps1. Not exported.

function Test-TPPathInsideRoot {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Root,
        # Directories already found plain, with every folder above them, so a
        # loader walking hundreds of files checks each directory once.
        [hashtable] $Checked
    )
    $sep = [System.IO.Path]::DirectorySeparatorChar
    $rootFull = [System.IO.Path]::GetFullPath($Root).TrimEnd($sep, [System.IO.Path]::AltDirectorySeparatorChar) + $sep
    $full = [System.IO.Path]::GetFullPath($Path)
    if (-not $full.StartsWith($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }

    # Every component below the root, the file first. The root itself and
    # what lies above it are the operator's choice of install location.
    # A folder is recorded in -Checked only once the whole chain above it has
    # passed: recorded on the way up, a real folder below a linked one would
    # vouch for the next file in it before the link was reached.
    $plain = [System.Collections.Generic.List[string]]::new()
    $cur = $full
    while ($cur -and ($cur.Length + 1) -gt $rootFull.Length) {
        if ($null -ne $Checked -and $Checked.ContainsKey($cur)) { break }
        $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
        if ($null -eq $item) { return $false }
        # LinkType names a symbolic link or a junction; LinkTarget is set for
        # both. Other reparse points (a OneDrive placeholder) are not links.
        if ($item.LinkType -in @('SymbolicLink', 'Junction') -or -not [string]::IsNullOrEmpty([string]$item.LinkTarget)) { return $false }
        if ($item.PSIsContainer) { $plain.Add($cur) }
        $cur = [System.IO.Path]::GetDirectoryName($cur)
    }
    if ($null -ne $Checked) { foreach ($dir in $plain) { $Checked[$dir] = $true } }
    return $true
}
