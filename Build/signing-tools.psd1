# signing-tools.psd1
#
# The two Microsoft packages the release signing job downloads from nuget.org
# (Build/Invoke-TPReleaseSigning.ps1), by exact version and SHA-256. They run while the
# job holds the right to sign as the publisher, so a package whose hash differs is refused
# before it is unpacked. Dependabot does not read this file: change Version and Sha256
# together, and check the new package against nuget.org's published hash first.
@{
    SigningClient = @{
        Package = 'microsoft.artifactsigning.client'; Version = '1.0.151'
        Sha256  = '35375a4bc4e1102da729fc3d8d9925f774c3baae6b8b7ff6398d948ca9ab0d8a'
        File    = 'bin/x64/Azure.CodeSigning.Dlib.dll'
    }
    SignTool = @{
        Package = 'microsoft.windows.sdk.buildtools'; Version = '10.0.26100.4188'
        Sha256  = '180deb372659029864c10a0c04787833234d64aacd1d2c0661d2c00295d8e022'
        File    = 'bin/10.0.26100.0/x64/signtool.exe'
    }
}
