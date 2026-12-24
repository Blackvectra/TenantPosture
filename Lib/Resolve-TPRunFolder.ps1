#Requires -Version 7.6
#
# Resolve-TPRunFolder.ps1
# TenantPosture
# Purpose: The one definition of where a run's files go and how they are found again:
#              <output>\<client>\<yyyyMMdd-HHmmss>\client\     documents written for the client
#              <output>\<client>\<yyyyMMdd-HHmmss>\internal\   results file, run log, working files
#          The results file keeps its full name (<tenant>-<yyyyMMdd-HHmmss>-results.json),
#          so a file that leaves its folder still says which run it is. Runs from
#          before this layout (files directly in the output or client folder) stay
#          readable: every reader finds both through Get-TPRunResultsFile.
#
#          'client' says who a document is written for. It is not a statement that it
#          may be sent: names are not redacted yet (issue #301).
#
# Loaded by the module and, before or without it, by the entry scripts
# (Initialize-TPEntryScript.ps1), the viewer, the MCP server and Apply-TPBaseline.ps1.
# Data keys: consumes and sets none. Graph scopes / cmdlets: none.

# The run's time stamp from its id (the results file's name without
# -results.json), or '' for a name an assessment did not write.
function Get-TPRunStamp {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Id)
    $m = [regex]::Match($Id, '-(?<stamp>[0-9]{8}-[0-9]{6})\z')
    if ($m.Success) { return $m.Groups['stamp'].Value }
    return ''
}

# A client's folder name under the output folder, from its domain. Only
# characters of a domain name survive, so the name cannot leave the folder.
function Get-TPClientFolderName {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowNull()] [AllowEmptyString()] [string] $Domain)
    $d = ($Domain -replace '[^a-zA-Z0-9.\-]', '') -replace '^\.+|\.+$', ''
    if ([string]::IsNullOrEmpty($d)) { return 'unknown' }
    return $d
}

# Creates the folders of one run and returns Root, Client and Internal. When
# -OutputPath is already the client's own folder (the batch runner passes it),
# no second client level is added.
function New-TPRunFolder {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $OutputPath,
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $BaseName,
        [AllowNull()] [AllowEmptyString()] [string] $Domain,
        # A run that writes only the results file gets no empty client folder.
        [switch] $InternalOnly
    )
    $stamp = Get-TPRunStamp -Id $BaseName
    if (-not $stamp) { throw "The run name '$BaseName' carries no time stamp." }
    $clientName = Get-TPClientFolderName -Domain $Domain
    $sep  = [char[]]@([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    $base = $OutputPath
    if ((Split-Path -Leaf $OutputPath.TrimEnd($sep)) -ne $clientName) { $base = Join-Path $OutputPath $clientName }
    $root = Join-Path $base $stamp
    $out  = [ordered]@{ Root = $root; Client = (Join-Path $root 'client'); Internal = (Join-Path $root 'internal') }
    [void][System.IO.Directory]::CreateDirectory($out.Internal)
    if (-not $InternalOnly) { [void][System.IO.Directory]::CreateDirectory($out.Client) }
    return $out
}

# The folder of run -Id under -Folder (a client folder, or the output folder),
# or '' when that run is not in this layout. Its results file decides.
function Find-TPRunFolder {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Id
    )
    $stamp = Get-TPRunStamp -Id $Id
    if (-not $stamp) { return '' }
    $root = Join-Path $Folder $stamp
    if (Test-Path -LiteralPath (Join-Path $root 'internal' "$Id-results.json") -PathType Leaf) { return $root }
    return ''
}

# The results files of the runs under one folder, in both layouts. Not
# recursive beyond a run's own folder. A file in a run folder counts only when
# its name carries that folder's time stamp, so a file copied into another
# run's folder is not taken for that run. The caller applies its own name rules.
function Get-TPRunResultsFile {
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param([Parameter(Mandatory)] [string] $Folder)
    Get-ChildItem -LiteralPath $Folder -File -Filter '*-results.json' -ErrorAction SilentlyContinue
    foreach ($dir in @(Get-ChildItem -LiteralPath $Folder -Directory -ErrorAction SilentlyContinue)) {
        if ($dir.Name -notmatch '\A[0-9]{8}-[0-9]{6}\z') { continue }
        $internal = Join-Path $dir.FullName 'internal'
        if (-not (Test-Path -LiteralPath $internal -PathType Container)) { continue }
        Get-ChildItem -LiteralPath $internal -File -Filter "*-$($dir.Name)-results.json" -ErrorAction SilentlyContinue
    }
}

# Where a document written for the client goes, given the run's results file:
# the run's client folder, or beside the file for a run in the older layout.
function Get-TPRunClientFolder {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $ResultsPath)
    $dir = Split-Path -Parent ([System.IO.Path]::GetFullPath($ResultsPath))
    $id  = (Split-Path -Leaf $ResultsPath) -replace '-results\.json\z', ''
    $run = Split-Path -Parent $dir
    if ((Split-Path -Leaf $dir) -eq 'internal' -and $run -and (Split-Path -Leaf $run) -eq (Get-TPRunStamp -Id $id)) { return (Join-Path $run 'client') }
    return $dir
}

# The domain a run's folder is named for. A live run started for a client
# (-DeclaredDomain) is filed under that client, whatever tenant answered: the
# batch runner looks there to check the tenant afterwards. Otherwise the client
# in clients.json with the run's tenant ID or routing domain, so one client does
# not become two folders (contoso.com and contoso.onmicrosoft.com); otherwise the
# domain the run recorded. Module only: it reads the map in Get-TPWebRunIndex.ps1.
function Resolve-TPRunClientDomain {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $DeclaredDomain,
        [AllowNull()] [AllowEmptyString()] [string] $TenantId,
        [AllowNull()] [AllowEmptyString()] [string] $RecordedDomain,
        [AllowNull()] [AllowEmptyString()] [string] $ClientsFile
    )
    if ($DeclaredDomain) { return $DeclaredDomain }
    $map = Get-TPWebClientMap -ClientsFile $ClientsFile
    foreach ($key in "id:$TenantId".ToLowerInvariant(), "org:$RecordedDomain".ToLowerInvariant()) {
        if ($map.ContainsKey($key)) { return [string]$map[$key] }
    }
    return [string]$RecordedDomain
}
