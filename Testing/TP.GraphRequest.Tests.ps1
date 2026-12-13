#Requires -Version 7.0
#
# TP.GraphRequest.Tests.ps1
#
# Pins behavior of Lib/Invoke-TPGraphRequest.ps1 — the shape-pinning proxy
# over Invoke-MgGraphRequest introduced in v4.12.2.
#
# Root-cause regression guard for a July-2026 client mass-false-gap run:
# newer Microsoft.Graph SDK builds return PSCustomObject, on which a bare
# `$resp.'@odata.nextLink'` throws under Set-StrictMode -Version Latest when the
# property is absent (every single-page / small-tenant response). The proxy must
# force -OutputType HashTable so absent keys read as $null, not throw.

Describe 'Invoke-TPGraphRequest' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) {
            Split-Path -Parent $PSScriptRoot
        } else { (Get-Location).Path }
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPObjectField.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPCloudEnvironment.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPResourceToken.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Invoke-TPGraphRequest.ps1')
    }

    Context 'Forces HashTable output shape' {
        BeforeEach {
            # Capture the OutputType the proxy actually passes downstream.
            $script:capturedOutputType = $null
            $script:capturedUri        = $null
            $script:capturedMethod     = $null
            function Invoke-MgGraphRequest {
                param(
                    [string] $Uri, [string] $Method,
                    [object] $Body, [System.Collections.IDictionary] $Headers,
                    [string] $OutputType
                )
                $script:capturedOutputType = $OutputType
                $script:capturedUri        = $Uri
                $script:capturedMethod     = $Method
                # Emulate the SDK's HashTable output: a single-page response with
                # NO '@odata.nextLink' key (the exact shape that broke collectors).
                return @{ value = @(@{ id = '1' }) }
            }
        }

        It 'Defaults OutputType to HashTable' {
            $null = Invoke-TPGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/organization'
            $script:capturedOutputType | Should -Be 'HashTable'
        }

        It 'Forwards Uri and Method verbatim' {
            $null = Invoke-TPGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/users'
            $script:capturedUri    | Should -Be 'https://graph.microsoft.com/v1.0/users'
            $script:capturedMethod | Should -Be 'GET'
        }

        It 'Returns a hashtable whose absent @odata.nextLink reads as $null via indexer (no throw under StrictMode)' {
            Set-StrictMode -Version Latest
            $resp = Invoke-TPGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/users'
            $resp | Should -BeOfType [System.Collections.IDictionary]
            # This is the exact access pattern the collectors use for paging.
            # INDEXER, not dot-access: on PowerShell 7.0-7.4, StrictMode throws
            # on dot-access to a MISSING hashtable key ($h.'absent'); only the
            # indexer ($h['absent']) reads as $null on every supported version.
            # PowerShell 7.5 relaxed the dot-access behavior, which is why the
            # original fix appeared to work on 7.5 workstations while still
            # crashing 7.0-7.4 operators. Collectors must use the indexer.
            { $resp['@odata.nextLink'] } | Should -Not -Throw
            $resp['@odata.nextLink']     | Should -BeNullOrEmpty
            @($resp.value).Count         | Should -Be 1
        }
    }

    Context 'Method validation' {
        It 'Rejects an unsupported HTTP method' {
            { Invoke-TPGraphRequest -Method FROBNICATE -Uri 'https://x' } | Should -Throw
        }

        It 'Rejects write verbs — the tool is read-only without exception' {
            { Invoke-TPGraphRequest -Method POST -Uri 'https://x' }   | Should -Throw
            { Invoke-TPGraphRequest -Method PUT -Uri 'https://x' }    | Should -Throw
            { Invoke-TPGraphRequest -Method PATCH -Uri 'https://x' }  | Should -Throw
            { Invoke-TPGraphRequest -Method DELETE -Uri 'https://x' } | Should -Throw
        }

        It 'Has no -Body parameter — a write verb has no way to carry a payload' {
            (Get-Command Invoke-TPGraphRequest).Parameters.ContainsKey('Body') | Should -BeFalse
        }
    }
}

# A list read from its first page alone is reported as a full enumeration, so
# Get-TPGraphAllPages must follow @odata.nextLink, and must throw rather than
# return a partial or malformed list: the caller's catch then marks the
# section unread instead of reading "none found".
Describe 'Get-TPGraphAllPages' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) {
            Split-Path -Parent $PSScriptRoot
        } else { (Get-Location).Path }
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPObjectField.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPCloudEnvironment.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPResourceToken.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Invoke-TPGraphRequest.ps1')
        $script:Pages   = @{}
        $script:Calls   = [System.Collections.Generic.List[string]]::new()
        $script:Headers = [System.Collections.Generic.List[object]]::new()
        # Emulates Invoke-MgGraphRequest -OutputType HashTable, one page per URI.
        function Invoke-MgGraphRequest {
            param([string] $Uri, [string] $Method, [System.Collections.IDictionary] $Headers, [string] $OutputType)
            $script:Calls.Add($Uri)
            $script:Headers.Add($Headers)
            return $script:Pages[$Uri]
        }
    }
    BeforeEach { $script:Pages = @{}; $script:Calls.Clear(); $script:Headers.Clear() }

    It 'follows @odata.nextLink and returns every item across pages' {
        $script:Pages['https://g/p1'] = @{ value = @(@{ id = 'a' }, @{ id = 'b' }); '@odata.nextLink' = 'https://g/p2' }
        $script:Pages['https://g/p2'] = @{ value = @(@{ id = 'c' }) }
        $items = @(Get-TPGraphAllPages -Uri 'https://g/p1')
        $items.Count | Should -Be 3
        (@($items | ForEach-Object { $_['id'] }) -join ',') | Should -Be 'a,b,c'
        $script:Calls.Count | Should -Be 2
    }

    It 'sends the caller''s headers on every page, not only the first' {
        $script:Pages['https://g/p1'] = @{ value = @(@{ id = 'a' }); '@odata.nextLink' = 'https://g/p2' }
        $script:Pages['https://g/p2'] = @{ value = @(@{ id = 'b' }) }
        $null = Get-TPGraphAllPages -Uri 'https://g/p1' -Headers @{ Prefer = 'include-unknown-enum-members' }
        $script:Headers.Count | Should -Be 2
        foreach ($h in $script:Headers) { $h['Prefer'] | Should -Be 'include-unknown-enum-members' }
    }

    It 'returns an empty list for an empty collection, never an error' {
        $script:Pages['https://g/e'] = @{ value = @() }
        @(Get-TPGraphAllPages -Uri 'https://g/e').Count | Should -Be 0
    }

    It 'returns a one-item collection as one item' {
        $script:Pages['https://g/one'] = @{ value = @(@{ id = 'only' }) }
        $items = @(Get-TPGraphAllPages -Uri 'https://g/one')
        $items.Count | Should -Be 1
        $items[0]['id'] | Should -Be 'only'
    }

    It 'throws on a response with no value collection (absent or null), so it can never read as empty' {
        $script:Pages['https://g/x'] = @{ error = @{ code = 'Unexpected' } }
        { Get-TPGraphAllPages -Uri 'https://g/x' } | Should -Throw '*no ''value'' collection*'
        $script:Pages['https://g/n'] = @{ value = $null }
        { Get-TPGraphAllPages -Uri 'https://g/n' } | Should -Throw '*no ''value'' collection*'
    }

    It 'throws on a malformed later page instead of returning the pages before it' {
        $script:Pages['https://g/p1'] = @{ value = @(@{ id = 'a' }); '@odata.nextLink' = 'https://g/p2' }
        $script:Pages['https://g/p2'] = @{ error = @{ code = 'Unexpected' } }
        { Get-TPGraphAllPages -Uri 'https://g/p1' } | Should -Throw
    }

    It 'throws when the page cap is reached with pages still pending, never returning a partial list' {
        $script:Pages['https://g/loop'] = @{ value = @(@{ id = 'a' }); '@odata.nextLink' = 'https://g/loop' }
        { Get-TPGraphAllPages -Uri 'https://g/loop' -MaxPages 3 } | Should -Throw '*incomplete*'
        $script:Calls.Count | Should -Be 3
    }
}

# The text kept for a failed Graph read carries the status and Graph error code
# only, never the response body, which can echo identifiers or tokens. The pagers
# add no retry of their own: the Microsoft Graph PowerShell SDK's retry handler
# (Get-MgRequestContext) waits out a 429 below Invoke-MgGraphRequest, so an error
# that reaches the pager is final and is thrown on the first request.
Describe 'Format-TPGraphError and the pagers on a failed request' {
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) {
            Split-Path -Parent $PSScriptRoot
        } else { (Get-Location).Path }
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPObjectField.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPCloudEnvironment.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPResourceToken.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Invoke-TPGraphRequest.ps1')
        $script:Script = [System.Collections.Generic.List[object]]::new()   # one entry per call: an exception to throw, or a response
        $script:Calls  = 0
        # The SDK's failure for an HTTP status, with the response attached.
        function New-GraphFailure([int] $Code) {
            $ex = [System.Exception]::new("Response status code does not indicate success: $([System.Net.HttpStatusCode]$Code).")
            $ex | Add-Member -NotePropertyName Response -NotePropertyValue ([System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]$Code))
            return $ex
        }
        function Invoke-MgGraphRequest {
            param([string] $Uri, [string] $Method, [System.Collections.IDictionary] $Headers, [string] $OutputType)
            $i = $script:Calls; $script:Calls++
            $step = if ($i -lt $script:Script.Count) { $script:Script[$i] } else { $script:Script[$script:Script.Count - 1] }
            if ($step -is [System.Exception]) { throw $step }
            return $step
        }
    }
    BeforeEach {
        $script:Script.Clear(); $script:Calls = 0
    }

    It 'the pagers throw a 429 or a 403 on the first request, with no retry of their own' {
        foreach ($code in 429, 403) {
            $script:Script.Clear(); $script:Calls = 0
            $script:Script.Add((New-GraphFailure $code)); $script:Script.Add(@{ value = @(@{ id = 'a' }) })
            $err = $null
            try { $null = Get-TPGraphAllPages -Uri 'https://g/x' } catch { $err = $_ }
            (Format-TPGraphError -ErrorRecord $err) | Should -Be "HTTP $code"
            $script:Calls | Should -Be 1
            $script:Calls = 0
            { Get-TPGraphPagesBounded -Uri 'https://g/x' -MaxPages 5 } | Should -Throw
            $script:Calls | Should -Be 1
        }
    }

    It 'keeps the status and Graph error code, never the message or body' {
        $err = $null
        try { throw (New-GraphFailure 403) } catch { $err = $_ }
        $err.ErrorDetails = [System.Management.Automation.ErrorDetails]::new('{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges for secret-object-name eyJ0eXAi.token"}}')
        $text = Format-TPGraphError -ErrorRecord $err
        $text | Should -Be 'HTTP 403 (Authorization_RequestDenied)'
        $text | Should -Not -Match 'secret|eyJ|Insufficient'
        (Format-TPGraphError -ErrorRecord ([System.Management.Automation.ErrorRecord]::new([System.InvalidOperationException]::new('token eyJ0eXAi in a message'), 'x', 'NotSpecified', $null))) |
            Should -Be 'no HTTP status (InvalidOperationException)'
    }
}

Describe 'Get-TPGraphErrorInfo' {
    # An exception record keeps only the HTTP status and the Graph error code:
    # never a token, a header or a response body.
    BeforeAll {
        $script:RepoRoot = if ($PSScriptRoot) {
            Split-Path -Parent $PSScriptRoot
        } else { (Get-Location).Path }
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPObjectField.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPCloudEnvironment.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Get-TPResourceToken.ps1')
        . (Join-Path $script:RepoRoot 'Lib' 'Invoke-TPGraphRequest.ps1')
        function script:Rec([string] $Message, [string] $Details = '') {
            $er = [System.Management.Automation.ErrorRecord]::new([System.Exception]::new($Message), 'tp', 'NotSpecified', $null)
            if ($Details) { $er.ErrorDetails = [System.Management.Automation.ErrorDetails]::new($Details) }
            $er
        }
    }

    It 'reads the status the Graph SDK names in its message' {
        $i = Get-TPGraphErrorInfo (Rec 'Response status code does not indicate success: Forbidden (Forbidden).')
        $i.StatusCode | Should -Be 403; (Format-TPGraphError (Rec 'Response status code does not indicate success: Forbidden (Forbidden).')) | Should -Be 'HTTP 403'
        (Get-TPGraphErrorInfo (Rec 'Response status code does not indicate success: TooManyRequests (Too Many Requests).')).StatusCode | Should -Be 429
    }
    It 'reads the status from an HTTP response exception' {
        $ex = [Microsoft.PowerShell.Commands.HttpResponseException]::new('failed', [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::NotFound))
        $er = [System.Management.Automation.ErrorRecord]::new($ex, 'tp', 'NotSpecified', $null)
        (Get-TPGraphErrorInfo $er).StatusCode | Should -Be 404
    }
    It 'keeps the Graph error code, from ErrorDetails or the message, and drops the rest of the body' {
        $body = '{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges. Authorization: Bearer eyJ0eXAiOiJKV1Qi","innerError":{"request-id":"r1"}}}'
        $i = Get-TPGraphErrorInfo (Rec 'Response status code does not indicate success: Forbidden (Forbidden).' $body)
        $i.GraphCode | Should -Be 'Authorization_RequestDenied'
        $text = Format-TPGraphError (Rec 'Response status code does not indicate success: Forbidden (Forbidden).' $body)
        $text | Should -Be 'HTTP 403 (Authorization_RequestDenied)'
        $text | Should -Not -Match 'eyJ|Bearer|privileges|r1'
        (Get-TPGraphErrorInfo (Rec "Response status code does not indicate success: Forbidden (Forbidden). $body")).GraphCode | Should -Be 'Authorization_RequestDenied'
    }
    It 'never takes a status from a number that is not labeled as one, and never repeats the message' {
        $i = Get-TPGraphErrorInfo (Rec 'Graph paging stopped at the 500-page cap for https://graph.microsoft.com/v1.0/x?$skiptoken=abc')
        $i.StatusCode | Should -BeNullOrEmpty
        (Format-TPGraphError (Rec 'Graph paging stopped at the 500-page cap for https://graph.microsoft.com/v1.0/x?$skiptoken=abc')) | Should -Be 'no HTTP status (Exception)'
        (Get-TPGraphErrorInfo (Rec 'request failed with status code: 503')).StatusCode | Should -Be 503
        (Get-TPGraphErrorInfo (Rec 'Response status code does not indicate success: 1234 (x).')).StatusCode | Should -BeNullOrEmpty -Because 'a number outside 100-599 is not a status'
        (Format-TPGraphError $null) | Should -Be 'no HTTP status'
    }
}
