#Requires -Version 7.0
<#
.SYNOPSIS
    Test-TPAssessmentPrerequisite.ps1 — TenantPosture
    Purpose: Checks the Graph, Exchange Online and Teams modules before a run and
             offers to install or fix them (the entry script's module prerequisite check).
.DESCRIPTION
    One phase of Invoke-TPAssessment.ps1. The code was moved here from the
    entry script unchanged. Its one input is -NonInteractive, which the entry
    script passes; it produces nothing a later step reads. Under -NonInteractive
    a missing or too-old module exits the run with 1, as it did inline.
    Data keys: none.
    Graph scopes / cmdlets: none (Get-Module, Install-PSResource / Uninstall-PSResource only when the operator answers Y).
#>

function Test-TPAssessmentPrerequisite {
    <#
    .SYNOPSIS
        The module prerequisite check: warns, offers an install, exits 1 under -NonInteractive when a module is missing.
    #>
    [CmdletBinding()]
    param(
        [switch] $NonInteractive
    )

    # ── Module prerequisite check ─────────────────────────────────────────────────
    # ExchangeOnlineManagement 3.7.2 added -DisableWAM, the supported way around
    # the WAM broker crash the old 3.2.0 pin worked around. The floor and ceiling
    # follow the PowerShell in use (Get-TPExoModuleFloor: 3.10.0+ on 7.6, 3.7.2
    # to 3.9.x on 7.4/7.5) so the preflight, the installer and Get-TPModuleHealth
    # agree; a version outside that range fails inside the module at connect time.
    # PowerShell's own support lifecycle (Get-TPPowerShellSupportStatus, dates from
    # Config/powershell-lifecycle.json): a warning, never a stop.
    $psSupport = Get-TPPowerShellSupportStatus
    if ($psSupport.Level -eq 'Warning') { Write-Host "  [!] $($psSupport.Text)" -ForegroundColor Yellow }
    $exoFloor = Get-TPExoModuleFloor
    # Floor and Store-build notes only (no installed version): the module range is checked per module below.
    foreach ($n in @(Get-TPExoPreflightNotes -Floor $exoFloor -InstalledVersion $null)) { Write-Host "  [!] $($n.Text)" -ForegroundColor $(if ($n.Level -eq 'Error') { 'Red' } else { 'Yellow' }) }
    # Graph's floor is the one the module manifest requires (Get-TPRequiredModuleRange); its
    # ceiling is enforced by the manifest import above, which already succeeded.
    $graphRange = Get-TPRequiredModuleRange -Name 'Microsoft.Graph.Authentication'
    $moduleSpecs = @(
        @{ Name='Microsoft.Graph.Authentication'; MinVersion=$graphRange.Min; PinVersion=$null; MaxVersion=$null }
        @{ Name='ExchangeOnlineManagement';       MinVersion=$exoFloor.Min; PinVersion=$null; MaxVersion=$exoFloor.Max }
        @{ Name='MicrosoftTeams';                 MinVersion='5.0.0';       PinVersion=$null; MaxVersion=$null }
    )
    $needsAction = @()
    foreach ($spec in $moduleSpecs) {
        $installed = Get-Module -ListAvailable -Name $spec.Name -ErrorAction SilentlyContinue |
            Sort-Object Version -Descending | Select-Object -First 1
        if ($installed -and $spec.MaxVersion -and $installed.Version -gt [version]$spec.MaxVersion) {
            Write-Host "  [!] $($spec.Name) $($installed.Version) is newer than PowerShell $($PSVersionTable.PSVersion) supports (up to $($spec.MaxVersion)); connecting will fail inside the module. Upgrade PowerShell or install a version in [$($spec.MinVersion),$($spec.MaxVersion)]." -ForegroundColor Yellow
        }
        if (-not $installed) {
            $needsAction += @{ Spec=$spec; Action='install'; Current=$null }
        } elseif ($spec.PinVersion -and $installed.Version -ne [version]$spec.PinVersion) {
            $needsAction += @{ Spec=$spec; Action='repin'; Current=$installed.Version }
        } elseif ($installed.Version -lt [version]$spec.MinVersion) {
            $needsAction += @{ Spec=$spec; Action='upgrade'; Current=$installed.Version }
        }
    }

    if ($needsAction.Count -gt 0) {
        Write-Host ""
        foreach ($n in $needsAction) {
            $name = $n.Spec.Name
            if ($n.Action -eq 'install') {
                Write-Host "  [!] Missing: $name" -ForegroundColor Yellow
            } elseif ($n.Action -eq 'repin') {
                Write-Host "  [!] $name $($n.Current) installed — recommended: $($n.Spec.PinVersion)" -ForegroundColor Yellow
                if ([version]$n.Current -gt [version]$n.Spec.PinVersion) {
                    Write-Host "      Version $($n.Current) has known crash bugs in this tool's auth flow." -ForegroundColor DarkYellow
                }
            }
        }
        if ($NonInteractive) {
            Write-Host "  [!] NonInteractive — run .\Install-TPPrerequisites.ps1 manually then retry." -ForegroundColor Red
            exit 1
        }
        $install = Read-Host "  Install/fix modules now? [Y/N]"
        if ($install -match '^[Yy]') {
            # A fresh install previously always used -Scope CurrentUser, which is
            # $HOME\Documents\PowerShell\Modules — the exact path OneDrive Known
            # Folder Move silently redirects on many managed machines, an org
            # policy the operator does not control. Answering Y here was the path
            # most operators actually took, so it was recreating the MSAL
            # assembly-conflict condition the rest of the tool warns about.
            # Get-TPModuleInstallScope picks AllUsers instead when the session
            # is elevated; see Install-TPPrerequisites.ps1 for the same decision.
            $scopeInfo    = Get-TPModuleInstallScope
            $installScope = $scopeInfo.Scope
            if ($scopeInfo.StillSynced) {
                Write-Host "  [!] Your PowerShell module folder is inside OneDrive:" -ForegroundColor Yellow
                Write-Host "      $($scopeInfo.UserModuleDir)" -ForegroundColor DarkYellow
                Write-Host "      Installing here anyway — modules WILL land in OneDrive and may hit the" -ForegroundColor DarkYellow
                Write-Host "      same assembly-conflict bug this prompt exists to fix. To avoid it, re-run" -ForegroundColor DarkYellow
                Write-Host "      from an elevated window, or run .\Install-TPPrerequisites.ps1 for full guidance." -ForegroundColor DarkYellow
            } elseif ($scopeInfo.UserPathIsSynced) {
                Write-Host "  [+] OneDrive-synced module path detected — installing to AllUsers instead ($env:ProgramFiles\PowerShell\Modules)." -ForegroundColor Green
            }
            foreach ($n in $needsAction) {
                $name = $n.Spec.Name
                $targetVer = $n.Spec.PinVersion
                try {
                    if ($n.Action -eq 'repin' -and [version]$n.Current -gt [version]$n.Spec.PinVersion) {
                        # OneDrive-synced PowerShell module paths can't be removed (OneDrive holds
                        # file locks on every file in the synced tree). Detect that case up front
                        # and refuse with an actionable message rather than letting Uninstall-PSResource
                        # fail mid-sweep with a confusing 'Cannot remove package path' error.
                        $existing = Get-Module -Name $name -ListAvailable | Sort-Object Version -Descending | Select-Object -First 1
                        if ($existing -and $existing.ModuleBase -match '(?i)\bOneDrive\b') {
                            Write-Host "  [!] $name is installed in a OneDrive-synced path:" -ForegroundColor Red
                            Write-Host "      $($existing.ModuleBase)" -ForegroundColor DarkYellow
                            Write-Host "      OneDrive prevents PowerShell from removing this module." -ForegroundColor Yellow
                            Write-Host "      Fix: pause OneDrive sync on your Documents folder, OR move your" -ForegroundColor Yellow
                            Write-Host "      PowerShell modules out of OneDrive (Settings -> OneDrive -> Backup)." -ForegroundColor Yellow
                            Write-Host "      Then re-run this script." -ForegroundColor Yellow
                            continue
                        }
                        Write-Host "  [*] Downgrading $name $($n.Current) -> $targetVer..." -ForegroundColor Cyan
                        Uninstall-PSResource -Name $name -ErrorAction SilentlyContinue
                    }
                    if ($targetVer) {
                        Write-Host "  [*] Installing $name $targetVer..." -ForegroundColor Cyan
                        Install-PSResource -Name $name -Version $targetVer -TrustRepository -Scope $installScope -Reinstall -ErrorAction Stop
                    } else {
                        Write-Host "  [*] Installing $name (latest)..." -ForegroundColor Cyan
                        Install-PSResource -Name $name -TrustRepository -Scope $installScope -ErrorAction Stop
                    }
                    Write-Host "  [+] $name ready" -ForegroundColor Green
                } catch {
                    Write-Host "  [!] $name failed: $($_.Exception.Message)" -ForegroundColor Red
                }
            }
        } else {
            Write-Host "  [!] Skipping. Run .\Install-TPPrerequisites.ps1 to set up manually." -ForegroundColor Yellow
        }
    }
}
