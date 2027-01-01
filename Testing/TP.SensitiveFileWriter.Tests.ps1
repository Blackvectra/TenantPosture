#Requires -Version 7.6
#
# TP.SensitiveFileWriter.Tests.ps1
# TenantPosture
#
# The first live Windows run after the handle-based sensitive writer (#136) ended at the
# results write: "could not restrict access ... Attempted to perform an unauthorized
# operation", and nothing was written. Setting a DACL through a handle needs WRITE_DAC, and
# a FileStream opened for read and write (GENERIC_READ | GENERIC_WRITE) does not carry it.
# No suite had run the writer on Windows. These tests pin the Windows open (the file is
# created with the protected DACL by a handle that can change permissions), run the writer
# on every host, and on Windows read the DACL back. The Windows CI job runs this file.

Describe 'Sensitive file writer' {

    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        $script:Src = Get-Content -LiteralPath (Join-Path $script:Root 'Lib' 'Set-TPSensitiveFileAcl.ps1') -Raw
    }

    It 'on Windows the temp file is created with the protected DACL by a handle that can change permissions (static)' {
        $script:Src | Should -Match 'if \(\$IsWindows\) \{ \$fs = New-TPSensitiveFileStream -Path \$tmp \}'
        $script:Src | Should -Match '\[System\.IO\.FileSystemAclExtensions\]::Create\('
        $script:Src | Should -Match 'FileSystemRights\]::ChangePermissions'
        $script:Src | Should -Match '\[System\.IO\.FileOptions\]::None, \(New-TPSensitiveFileSecurity\)\)' -Because 'the security descriptor goes to CreateFile, not to a later call'
    }

    It 'this runtime has the Create overload the writer calls' {
        $sig = [type[]]@([System.IO.FileInfo], [System.IO.FileMode], [System.Security.AccessControl.FileSystemRights], [System.IO.FileShare], [int], [System.IO.FileOptions], [System.Security.AccessControl.FileSecurity])
        [System.IO.FileSystemAclExtensions].GetMethod('Create', $sig) | Should -Not -BeNullOrEmpty
    }

    It 'writes the content, replaces an existing file, and leaves nothing beside it' {
        $d = Join-Path $TestDrive 'w'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        $p = Join-Path $d 'results.json'
        Set-TPSensitiveFileContent -Path $p -Content '{"a":1}'
        Set-TPSensitiveFileContent -Path $p -Content '{"a":2}'
        (Get-Content -LiteralPath $p -Raw) | Should -Be '{"a":2}'
        @(Get-ChildItem -LiteralPath $d -Force | Where-Object { $_.Name -ne 'results.json' }) | Should -BeNullOrEmpty
    }

    It 'on Windows the written file carries only the current user, SYSTEM and Administrators, nothing inherited' -Skip:(-not $IsWindows) {
        $d = Join-Path $TestDrive 'acl'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        $p = Join-Path $d 'results.json'
        Set-TPSensitiveFileContent -Path $p -Content 'x'
        $acl = Get-Acl -LiteralPath $p
        $acl.AreAccessRulesProtected | Should -BeTrue
        $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        $rules.Count | Should -Be 3
        @($rules | Where-Object { $_.IsInherited }) | Should -BeNullOrEmpty
        $sids = @($rules | ForEach-Object { $_.IdentityReference.Value })
        $sids | Should -Contain 'S-1-5-18'
        $sids | Should -Contain 'S-1-5-32-544'
        $sids | Should -Contain ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        foreach ($r in $rules) {
            [string]$r.FileSystemRights | Should -Be 'FullControl'
            [string]$r.AccessControlType | Should -Be 'Allow'
        }
    }

    It 'on Windows a handle opened for read and write alone cannot take a DACL, which is the bug class' -Skip:(-not $IsWindows) {
        $p = Join-Path $TestDrive 'plain.bin'
        $fs = [System.IO.FileStream]::new($p, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        try {
            $sec = [System.Security.AccessControl.FileSecurity]::new()
            $sec.SetAccessRuleProtection($true, $false)
            $sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new([System.Security.Principal.WindowsIdentity]::GetCurrent().User, 'FullControl', 'Allow'))
            { [System.IO.FileSystemAclExtensions]::SetAccessControl($fs, $sec) } | Should -Throw -ExpectedMessage '*unauthorized operation*'
        } finally { $fs.Dispose() }
    }

    # The temp file used to be created 0644 under the usual umask and narrowed by fchmod
    # only afterward; a descriptor another local account opened in that window kept reading
    # everything written later. With the fchmod stubbed out, only the create mode is left
    # to make the file owner-only, so this goes red if creation is ever 0644 again.
    It 'on Linux/macOS the file is owner-only from creation, not only after the fchmod' -Skip:$IsWindows {
        if (-not (& (Get-Module TenantPosture) { Test-TPHandleModeSupported })) { Set-ItResult -Skipped -Because 'pwsh before 7.3 stages in an owner-only folder instead'; return }
        Mock -ModuleName TenantPosture Set-TPSensitiveHandleAcl { $true }
        $d = Join-Path $TestDrive 'create'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        $p = Join-Path $d 'results.json'
        Set-TPSensitiveFileContent -Path $p -Content 'x'
        Should -Invoke -ModuleName TenantPosture Set-TPSensitiveHandleAcl -Times 1 -Exactly
        Test-Path -LiteralPath $p -PathType Leaf | Should -BeTrue
        ([int][System.IO.File]::GetUnixFileMode($p) -band 0x3F) | Should -Be 0 -Because 'no group or other bit may exist at any point'
    }
}

Describe 'Sensitive-file permissions from the review of 513c944' {
    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        . (Join-Path $script:Root 'Lib' 'Set-TPSensitiveFileAcl.ps1')
        $script:AclSrc = Get-Content -LiteralPath (Join-Path $script:Root 'Lib' 'Set-TPSensitiveFileAcl.ps1') -Raw
    }
    # Windows localizes the well-known account names (BUILTIN\Administrators is
    # VORDEFINIERT\Administratoren on a German system), so a rule or a check by
    # English name refuses every sensitive write there.
    It 'names the three accounts by security identifier, never by an English account name' {
        $script:AclSrc | Should -Not -Match "'NT AUTHORITY"
        $script:AclSrc | Should -Not -Match "'BUILTIN"
        $script:AclSrc | Should -Not -Match 'GetCurrent\(\)\.Name'
        $script:AclSrc | Should -Match 'LocalSystemSid'
        $script:AclSrc | Should -Match 'BuiltinAdministratorsSid'
        $script:AclSrc | Should -Match 'GetCurrent\(\)\.User'
    }
    It 'the output-folder probe compares security identifiers' {
        $script:AclSrc | Should -Match 'GetAccessRules\(\$true, \$true, \[System\.Security\.Principal\.SecurityIdentifier\]\)'
    }
    It 'on Windows every rule is a security identifier' -Skip:(-not $IsWindows) {
        foreach ($r in Get-TPSensitiveFileAccessRules) { $r.IdentityReference | Should -BeOfType ([System.Security.Principal.SecurityIdentifier]) }
    }
    It 'does not change the permissions of what a link points to' -Skip:$IsWindows {
        $d = Join-Path ([IO.Path]::GetTempPath()) ('tp-acl-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $null = New-Item -ItemType Directory -Path $d
        try {
            $target = Join-Path $d 'target.txt'; Set-Content -LiteralPath $target -Value 'x'
            & chmod 644 -- $target
            $link = Join-Path $d 'link.txt'
            $null = New-Item -ItemType SymbolicLink -Path $link -Target $target
            Set-TPSensitiveFileAcl -Path $link -WarningVariable w -WarningAction SilentlyContinue
            (Get-Item -LiteralPath $target).UnixMode | Should -Be '-rw-r--r--'
            ($w -join ' ') | Should -Match 'is a link'
        } finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'treats a name that starts with - as a name' -Skip:$IsWindows {
        $d = Join-Path ([IO.Path]::GetTempPath()) ('tp-acl-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $null = New-Item -ItemType Directory -Path $d
        Push-Location -LiteralPath $d
        try {
            Set-Content -LiteralPath '-R.txt' -Value 'x'
            & chmod 644 -- '-R.txt'
            Set-TPSensitiveFileAcl -Path '-R.txt' -WarningVariable w -WarningAction SilentlyContinue
            (Get-Item -LiteralPath '-R.txt').UnixMode | Should -Be '-rw-------'
            $w | Should -BeNullOrEmpty
        } finally { Pop-Location; Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Every file that can hold tenant data is owner-only from the start' {
    BeforeAll {
        $script:Root = Split-Path -Parent $PSScriptRoot
        Import-Module (Join-Path $script:Root 'TenantPosture.psm1') -Force -ErrorAction Stop
        function script:GroupOrOther([string] $Path) { [int](Get-Item -LiteralPath $Path -Force).UnixFileMode -band 0x3F }
        $script:D = Join-Path $TestDrive 'owner'; $null = New-Item -ItemType Directory -Path $script:D -Force
    }

    # The durable rule. A writer that creates a file first and narrows it after leaves a
    # moment in which another account can open it, and one that never narrows it leaves it
    # readable for good (0644 under the usual umask). Both had crept back in.
    It 'no shipped script writes a file any other way, except the reviewed ones' {
        # file : how many direct writes, and why each is not tenant data or is already protected.
        $reviewed = @{
            'Apply-TPBaseline.ps1'                 = 1   # appends to the rollback log it created protected
            'Cli/Install-TPCliLauncher.ps1'        = 1   # the tp command: no tenant data, must be executable
            'Device/Invoke-TPDeviceCompliance.ps1' = 1   # runs on the endpoint alone; its folder is protected
            'Install-TenantPosture.ps1'            = 1   # the install marker: version only
            'Lib/New-TPProfile.ps1'                = 1   # the operator's own branding
        }
        $writers = 'Out-File', 'Set-Content', 'Add-Content', 'Export-Csv', 'Export-Clixml', 'Tee-Object'
        $methods = 'WriteAllText', 'WriteAllLines', 'WriteAllBytes', 'AppendAllText', 'AppendAllLines'
        $found = @{}
        Push-Location -LiteralPath $script:Root
        try { $files = @(& git ls-files '*.ps1' '*.psm1' | Where-Object { $_ -notmatch '(^|/)(Testing|tools|Build)/' }) } finally { Pop-Location }
        $files.Count | Should -BeGreaterThan 300
        foreach ($f in $files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root $f), [ref]$null, [ref]$null)
            $hits = @($ast.FindAll({ param($n)
                ($n -is [System.Management.Automation.Language.CommandAst] -and $writers -contains $n.GetCommandName()) -or
                ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Static -and $methods -contains [string]$n.Member) }, $true))
            foreach ($h in $hits) {
                # The else of `if (Get-Command Set-TPSensitiveFileContent ...)`: the writer is there in every real run.
                $fallback = $false
                for ($p = $h.Parent; $p; $p = $p.Parent) {
                    if ($p -is [System.Management.Automation.Language.IfStatementAst] -and $p.ElseClause -and
                        $p.Clauses[0].Item1.Extent.Text -match 'Get-Command Set-TPSensitiveFileContent' -and
                        $h.Extent.StartOffset -ge $p.ElseClause.Extent.StartOffset) { $fallback = $true; break }
                }
                if (-not $fallback) { $found[$f] = 1 + [int]$found[$f] }
            }
        }
        $bad = @(foreach ($f in $found.Keys) { if ($found[$f] -ne [int]$reviewed[$f]) { "$f ($($found[$f]) direct writes)" } })
        $bad | Should -BeNullOrEmpty -Because 'a file that can hold tenant data goes through Set-TPSensitiveFileContent'
        @($reviewed.Keys | Where-Object { -not $found.ContainsKey($_) }) | Should -BeNullOrEmpty -Because 'a reviewed entry with nothing left to cover is removed'
    }

    It 'a private folder is open to its owner alone from creation, and refuses a name already there' -Skip:$IsWindows {
        $p = Join-Path $script:D 'private'
        $make = { param($p) New-TPPrivateDirectory -Path $p }
        & (Get-Module TenantPosture) $make $p
        GroupOrOther $p | Should -Be 0
        { & (Get-Module TenantPosture) $make $p } | Should -Throw '*already exists*'
    }

    It 'the browser''s working folder for a PDF is private while the browser runs (was: readable by every account)' -Skip:$IsWindows {
        $html = Join-Path $script:D 'r.html'; [System.IO.File]::WriteAllText($html, '<p>x</p>')
        $mode = Join-Path $script:D 'mode.txt'
        $fake = Join-Path $script:D 'browser.sh'
        [System.IO.File]::WriteAllText($fake, "#!/bin/sh`nfor a in `"`$@`"; do case `"`$a`" in --print-to-pdf=*) stat -c %a `"`$(dirname `"`${a#--print-to-pdf=}`")`" > '$mode';; esac; done`nexit 1`n")
        & chmod 700 $fake
        $null = ConvertTo-TPPdf -HtmlPath $html -PdfPath (Join-Path $script:D 'r.pdf') -Browser $fake -TimeoutSeconds 10
        (Get-Content -LiteralPath $mode -Raw).Trim() | Should -Be '700'
    }

    It 'a saved baseline exception is owner-only (was: readable by every account)' -Skip:$IsWindows {
        $p = Join-Path $script:D 'contoso.example.psd1'
        & (Get-Module TenantPosture) { param($p) Write-TPBaselineExceptionFile -Path $p -Entries @() -EmergencyAccess @() } $p
        GroupOrOther $p | Should -Be 0
    }

    It 'a relative path means the PowerShell location, as it does for every cmdlet' {
        Push-Location -LiteralPath $script:D
        try { Set-TPSensitiveFileContent -Path 'rel.txt' -Content 'x' } finally { Pop-Location }
        Test-Path -LiteralPath (Join-Path $script:D 'rel.txt') | Should -BeTrue
    }
}
