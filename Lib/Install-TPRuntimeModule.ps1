#Requires -Version 7.6
#
# Install-TPRuntimeModule.ps1
# TenantPosture
#
# Purpose: Install one of the Microsoft modules a run signs in with. The only place the tool
#   installs a PowerShell module, called by Install-TPPrerequisites.ps1 and by the entry
#   point's "Install/fix modules now?" prompt after the operator agreed.
# Data keys: none
# Scopes / cmdlets: Install-PSResource (PowerShell Gallery)
#

Set-StrictMode -Version Latest

# The gallery is named, because without -Repository PSResourceGet searches every registered
# repository by priority and another one could answer with a package of the same name. The range
# comes from Get-TPRuntimeModuleSpec, so an install cannot fetch a major version the tool refuses
# to load. -AuthenticodeCheck stops the install when a script, manifest or catalog in the package
# has no valid signature; PSResourceGet can check that on Windows only and warns elsewhere, so it
# is asked for there alone.
function Install-TPRuntimeModule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $Name,
        [ValidateSet('CurrentUser', 'AllUsers')] [string] $Scope = 'CurrentUser',
        [bool] $OnWindows = $IsWindows
    )
    $spec = @(Get-TPRuntimeModuleSpec | Where-Object { $_.Name -eq $Name }) | Select-Object -First 1
    if ($null -eq $spec) { throw "'$Name' is not one of the modules TenantPosture installs." }
    $install = @{
        Name            = $spec.Name
        Version         = $spec.InstallRange
        Repository      = 'PSGallery'
        TrustRepository = $true
        Scope           = $Scope
        ErrorAction     = 'Stop'
    }
    if ($OnWindows) { $install.AuthenticodeCheck = $true }
    Install-PSResource @install
}
