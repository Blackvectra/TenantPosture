#Requires -Version 7.0
#
# Get-TPAIConfig.ps1
#
# Purpose: The operator's AI configuration and key (ADR 0002, decision 3). AI
#   is off unless a per-user configuration file outside the repository says
#   Enabled = true. The file names where the key lives (a SecretManagement
#   secret or an environment variable) and never holds the key itself. The key
#   is read at call time, held only in memory, and is never written, printed
#   or put in an error message.
#
# Data consumed: the configuration file; Config/ai-models.json (supported
#   models and their list prices).
# Graph scopes / cmdlets: none. Get-Secret (Microsoft.PowerShell.SecretManagement)
#   only when the configuration names a secret.

Set-StrictMode -Version Latest

function Get-TPAIDefaultConfigPath {
    <# The per-user configuration path: $env:TP_AI_CONFIG, else the user's application-data folder. #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    if ($env:TP_AI_CONFIG) { return [System.IO.Path]::GetFullPath($env:TP_AI_CONFIG) }
    $base = [Environment]::GetFolderPath('ApplicationData')
    if (-not $base) { $base = Join-Path $HOME '.config' }
    return (Join-Path $base 'TenantPosture' 'ai.json')
}

function Get-TPAISupportedModels {
    <# The supported models and list prices (USD per million tokens) from Config/ai-models.json. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $RepoRoot)
    $path = Join-Path $RepoRoot 'Config' 'ai-models.json'
    return (Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -AsHashtable -ErrorAction Stop)
}

function Get-TPAIConfig {
    <#
    .SYNOPSIS
        Reads and checks the operator configuration. Returns $null when AI is
        off (no file, or Enabled is not true). Throws on a configuration that
        is present but unsafe or invalid, so a mistake is never silently run.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()] [string] $Path,
        [Parameter(Mandatory)] [string] $RepoRoot
    )
    if (-not $Path) { $Path = Get-TPAIDefaultConfigPath }
    $full = [System.IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { return $null }

    # The configuration may not live in the repository: a key named next to it
    # would be one commit away from being published.
    $repo = [System.IO.Path]::GetFullPath($RepoRoot).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if ($full.StartsWith($repo, [StringComparison]::OrdinalIgnoreCase)) {
        throw "The AI configuration file is inside the repository folder. Move it outside the repository (default: $(Get-TPAIDefaultConfigPath))."
    }
    $text = Get-Content -LiteralPath $full -Raw -ErrorAction Stop
    if ($text -match 'sk-ant-[A-Za-z0-9_-]{8,}') {
        throw 'The AI configuration file appears to contain an API key. It must name where the key is stored (KeySource), never hold it. Remove the key from the file and rotate it.'
    }
    $raw = $text | ConvertFrom-Json -AsHashtable -ErrorAction Stop
    # Only a JSON boolean true turns AI on: "true" (a string) or 1 does not,
    # because -eq $true would coerce them and a typo would start sending.
    if ($raw['Enabled'] -isnot [bool] -or -not $raw['Enabled']) { return $null }

    $models = Get-TPAISupportedModels -RepoRoot $RepoRoot
    $ks = if ($raw['KeySource'] -is [System.Collections.IDictionary]) { $raw['KeySource'] } else { @{} }
    $cfg = [ordered]@{
        Path                     = $full
        Provider                 = [string]($raw['Provider'] ?? 'anthropic')
        Model                    = [string]($raw['Model'] ?? $models['DefaultModel'])
        Effort                   = [string]($raw['Effort'] ?? 'medium')
        KeySourceType            = [string]($ks['Type'] ?? 'Environment')
        KeySourceName            = [string]($ks['Name'] ?? 'TP_ANTHROPIC_API_KEY')
        MaxRequestsPerRun        = [int]($raw['MaxRequestsPerRun'] ?? 3)
        # Above the tenant-tier request (about 54,000 by the estimate on the
        # golden file, whose size the catalog bounds), so a run is not refused
        # by default; the spend cap still bounds what it costs.
        MaxInputTokensPerRequest = [int]($raw['MaxInputTokensPerRequest'] ?? 150000)
        MaxOutputTokens          = [int]($raw['MaxOutputTokens'] ?? 16000)
        TimeoutSeconds           = [int]($raw['TimeoutSeconds'] ?? 300)
        MaxRetries               = [int]($raw['MaxRetries'] ?? 2)
        MaxCostUsdPerRun         = [double]($raw['MaxCostUsdPerRun'] ?? 1.0)
        AllowTenantTier          = ($raw['AllowTenantTier'] -is [bool] -and $raw['AllowTenantTier'])
        UseRefusalFallback       = -not ($raw['UseRefusalFallback'] -is [bool] -and -not $raw['UseRefusalFallback'])
    }
    if ($cfg.Provider -ne 'anthropic') { throw "AI provider '$($cfg.Provider)' is not supported; the supported provider is 'anthropic'." }
    if (-not $models['Models'].ContainsKey($cfg.Model)) { throw "Model '$($cfg.Model)' is not in Config/ai-models.json. Supported: $(@($models['Models'].Keys | Sort-Object) -join ', ')." }
    if ($cfg.Effort -cnotin @('low', 'medium', 'high', 'xhigh', 'max')) { throw "Effort '$($cfg.Effort)' is not one of low, medium, high, xhigh, max." }
    if ($cfg.KeySourceType -cnotin @('Environment', 'SecretManagement')) { throw "KeySource.Type must be 'Environment' or 'SecretManagement'." }
    if ($cfg.KeySourceName -cnotmatch '\A[A-Za-z_][A-Za-z0-9_.-]{0,127}\z') { throw 'KeySource.Name is not a valid variable or secret name.' }
    if ($cfg.MaxRequestsPerRun -lt 1 -or $cfg.MaxRequestsPerRun -gt 10) { throw 'MaxRequestsPerRun must be 1 to 10.' }
    if ($cfg.MaxInputTokensPerRequest -lt 1000 -or $cfg.MaxInputTokensPerRequest -gt 400000) { throw 'MaxInputTokensPerRequest must be 1000 to 400000.' }
    if ($cfg.MaxOutputTokens -lt 1000 -or $cfg.MaxOutputTokens -gt 32000) { throw 'MaxOutputTokens must be 1000 to 32000 (non-streaming requests).' }
    if ($cfg.TimeoutSeconds -lt 10 -or $cfg.TimeoutSeconds -gt 900) { throw 'TimeoutSeconds must be 10 to 900.' }
    if ($cfg.MaxRetries -lt 0 -or $cfg.MaxRetries -gt 5) { throw 'MaxRetries must be 0 to 5.' }
    if ($cfg.MaxCostUsdPerRun -le 0 -or $cfg.MaxCostUsdPerRun -gt 100) { throw 'MaxCostUsdPerRun must be more than 0 and at most 100.' }
    $cfg.Prices = $models['Models']
    $cfg.PricesAsOf = [string]$models['PricesAsOf']
    return $cfg
}

function Get-TPAIApiKey {
    <#
    .SYNOPSIS
        The operator's key, read at call time from the source the configuration
        names. Returns $null when it is not there. Never logs the value.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    $key = $null
    if ($Config.KeySourceType -eq 'SecretManagement') {
        if (-not (Get-Command Get-Secret -ErrorAction SilentlyContinue)) {
            throw 'KeySource.Type is SecretManagement but Microsoft.PowerShell.SecretManagement is not installed.'
        }
        try { $key = Get-Secret -Name $Config.KeySourceName -AsPlainText -ErrorAction Stop } catch { $key = $null }
    } else {
        $key = [Environment]::GetEnvironmentVariable($Config.KeySourceName)
    }
    if ([string]::IsNullOrWhiteSpace([string]$key)) { return $null }
    $key = ([string]$key).Trim()
    # A key carries no whitespace or control characters; one that does cannot
    # be sent in a header safely and is rejected without echoing it.
    if ($key -match '[\s\x00-\x1F\x7F]' -or $key.Length -gt 512) { throw 'The API key read from the configured source is malformed (whitespace, control characters or too long).' }
    return $key
}
