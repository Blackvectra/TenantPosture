# pinned-modules.psd1
# TenantPosture
#
# The PowerShell modules CI installs, each by exact version and the SHA-256 of
# its PowerShell Gallery package (.nupkg). tools/Install-TPPinnedModule.ps1
# downloads the package, refuses it unless the hash matches, and extracts it:
# a module republished or substituted on the gallery, or altered in transit,
# never runs in CI. Dependabot cannot track the gallery, so a bump is a
# deliberate edit of a version and its hash together:
#
#   curl -sSL -o x.nupkg https://www.powershellgallery.com/api/v2/package/<Name>/<Version>
#   sha256sum x.nupkg
#
# Data only; read with Import-PowerShellDataFile, never executed.
@{
    PSScriptAnalyzer = @{ Version = '1.25.0'; Sha256 = '14e634c828eb98efb9f40b2918ba90f139ed5eccdf663a2a747736d996995d60' }
    Pester           = @{ Version = '6.3.0';  Sha256 = 'cb60972ace947c6f4ca37b4d32fef91b49bfc317bc3a66fddf74d4193fc2a3a2' }
    InjectionHunter  = @{ Version = '1.0.0';  Sha256 = 'feb24c5c3e98f4741f3967a558983e5e23303e6fd9ed4f34e4b96cbe72a8f650' }
    Pode             = @{ Version = '2.14.2'; Sha256 = 'eef4c9811ce5eb106d3547a719311e676b0ae97987ec955db610d20960433120' }
    # The runtime modules the tool signs in with. CI does not install them (they are
    # about 500 MB together); the pin is the version the tool is validated against,
    # and the weekly freshness check reports and fails a pin that has fallen behind.
    ExchangeOnlineManagement       = @{ Version = '3.11.1'; Sha256 = '0b412656b758d8ea57978af3ea6cd28db8443318c86cf52375545d4341e97591' }
    'Microsoft.Graph.Authentication' = @{ Version = '2.42.0'; Sha256 = '25b730d422c9fd41e10543ed524794a16a501ad47d300dfbb8ea861c30f3b802' }
    MicrosoftTeams                 = @{ Version = '8.1.0';  Sha256 = '78c5f73347a97b2e4810222e702f79b0fe6d5c8ec4f3b52b4b2891c70b445ab7' }
}
