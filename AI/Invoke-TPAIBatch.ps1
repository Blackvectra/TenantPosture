#Requires -Version 7.0
#
# Invoke-TPAIBatch.ps1
#
# Purpose: The Message Batches client of the development-time code review
#   (tools/Invoke-TPCodeReview.ps1): create a batch, read its status, download
#   its results and delete it. Every call goes through Invoke-TPAIHttp
#   (AI/Invoke-TPAIClaude.ps1), so the headers, the retry rules and the error
#   classification are the Messages client's own, and no result carries the
#   key. The results are read from the batch endpoint built from the batch id
#   (never from a URL the API returns), and a batch id is checked before it is
#   put in a URL.
#
# Data consumed: request lines built by AI/New-TPCodeReviewRequest.ps1 and the
#   configuration (Get-TPAIConfig: MaxRetries, TimeoutSeconds).
# Network: https://api.anthropic.com/v1/messages/batches ($script:TPAIBatchEndpoint):
#   POST (create), GET /{id} (status), GET /{id}/results, DELETE /{id}.
# Graph scopes / cmdlets: none.

Set-StrictMode -Version Latest

function Test-TPAIBatchId {
    <# True when the value can be a batch id (letters, digits, underscore, hyphen), so it is safe in a URL path. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [AllowEmptyString()] [string] $BatchId)
    return ($null -ne $BatchId -and $BatchId -cmatch '\A[A-Za-z0-9_-]{1,128}\z')
}

function Get-TPAIResponseText {
    <# A response body as text: Invoke-WebRequest returns bytes for a content type it does not treat as text (JSONL). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Content)
    if ($null -eq $Content) { return '' }
    if ($Content -is [byte[]]) { return [System.Text.UTF8Encoding]::new($false).GetString($Content) }
    return [string]$Content
}

function New-TPAIBatchResult {
    <# The result every batch call returns: the transport's fields, never the key. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Http)
    $out = [ordered]@{ Ok = $false; HttpStatus = $Http.HttpStatus; Attempts = $Http.Attempts; ErrorKind = $Http.ErrorKind; RequestId = $Http.RequestId
                       ApiErrorType = $Http.ApiErrorType; ApiErrorMessage = $Http.ApiErrorMessage }
    if ($Http.HttpStatus -eq 200 -and $null -ne $Http.Response) { $out.Ok = $true }
    return $out
}

function ConvertTo-TPAIBatchStatus {
    <# The fields of a Message Batch object the review keeps (no URL is kept or followed). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Batch)
    $counts = [ordered]@{ processing = 0; succeeded = 0; errored = 0; canceled = 0; expired = 0 }
    if ($Batch['request_counts'] -is [System.Collections.IDictionary]) {
        foreach ($k in @($counts.Keys)) { $v = $Batch['request_counts'][$k]; if ($null -ne $v) { $counts[$k] = [long]$v } }
    }
    # ConvertFrom-Json turns an ISO date string into a DateTime; it is written back as UTC ISO 8601.
    $dates = [ordered]@{ CreatedAt = $Batch['created_at']; EndedAt = $Batch['ended_at']; ExpiresAt = $Batch['expires_at'] }
    foreach ($k in @($dates.Keys)) {
        $v = $dates[$k]
        $dates[$k] = if ($v -is [datetime]) { $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture) } elseif ($null -eq $v) { $null } else { [string]$v }
    }
    return [ordered]@{
        BatchId          = [string]$Batch['id']
        ProcessingStatus = [string]$Batch['processing_status']
        RequestCounts    = $counts
        CreatedAt        = $dates.CreatedAt
        EndedAt          = $dates.EndedAt
        ExpiresAt        = $dates.ExpiresAt
    }
}

function New-TPAIBatch {
    <#
    .SYNOPSIS
        Creates a Message Batch from request lines ({"custom_id","params"}
        objects, one JSON text each, joined as written so the bytes sent are
        the bytes planned). Retries only rate_limit and overloaded, which the
        API answers before accepting anything. When the answer is lost
        (timeout, network) the batch may exist: OutcomeUnknown is set, and the
        caller says so instead of creating another one.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [Parameter(Mandatory)] [string] $ApiKey,
        [Parameter(Mandatory)] [string[]] $RequestLines
    )
    $json = '{"requests":[' + ($RequestLines -join ',') + ']}'
    $http = Invoke-TPAIHttp -Method Post -Uri $script:TPAIBatchEndpoint -ApiKey $ApiKey -Json $json -MaxRetries $Config.MaxRetries -TimeoutSeconds $Config.TimeoutSeconds -RetryOn @('rate_limit', 'overloaded')
    $out = New-TPAIBatchResult -Http $http
    $out.OutcomeUnknown = ($http.ErrorKind -cin @('timeout', 'network'))
    $out.Batch = $null
    if ($out.Ok) {
        try {
            $b = (Get-TPAIResponseText -Content $http.Response.Content) | ConvertFrom-Json -AsHashtable -ErrorAction Stop
            $out.Batch = ConvertTo-TPAIBatchStatus -Batch $b
        } catch { $out.Ok = $false; $out.ErrorKind = 'invalid_response'; $out.OutcomeUnknown = $true }
        if ($out.Ok -and -not (Test-TPAIBatchId -BatchId $out.Batch.BatchId)) { $out.Ok = $false; $out.ErrorKind = 'invalid_response'; $out.OutcomeUnknown = $true }
    }
    return $out
}

function Get-TPAIBatch {
    <# A batch's status: processing_status, request_counts and its dates. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [Parameter(Mandatory)] [string] $ApiKey,
        [Parameter(Mandatory)] [string] $BatchId
    )
    if (-not (Test-TPAIBatchId -BatchId $BatchId)) { throw 'Not a batch id.' }
    $http = Invoke-TPAIHttp -Method Get -Uri "$($script:TPAIBatchEndpoint)/$BatchId" -ApiKey $ApiKey -MaxRetries $Config.MaxRetries -TimeoutSeconds $Config.TimeoutSeconds
    $out = New-TPAIBatchResult -Http $http
    $out.Batch = $null
    if ($out.Ok) {
        try { $out.Batch = ConvertTo-TPAIBatchStatus -Batch ((Get-TPAIResponseText -Content $http.Response.Content) | ConvertFrom-Json -AsHashtable -ErrorAction Stop) }
        catch { $out.Ok = $false; $out.ErrorKind = 'invalid_response' }
    }
    return $out
}

function Get-TPAIBatchResultText {
    <# The results of an ended batch: the JSONL text, one result per line, in any order. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [Parameter(Mandatory)] [string] $ApiKey,
        [Parameter(Mandatory)] [string] $BatchId
    )
    if (-not (Test-TPAIBatchId -BatchId $BatchId)) { throw 'Not a batch id.' }
    $http = Invoke-TPAIHttp -Method Get -Uri "$($script:TPAIBatchEndpoint)/$BatchId/results" -ApiKey $ApiKey -MaxRetries $Config.MaxRetries -TimeoutSeconds $Config.TimeoutSeconds
    $out = New-TPAIBatchResult -Http $http
    $out.Text = if ($out.Ok) { Get-TPAIResponseText -Content $http.Response.Content } else { $null }
    return $out
}

function Remove-TPAIBatch {
    <#
    .SYNOPSIS
        Deletes an ended batch, so its requests and results are not kept on
        the API side for the rest of the retention period. The API refuses to
        delete a batch that is still processing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [Parameter(Mandatory)] [string] $ApiKey,
        [Parameter(Mandatory)] [string] $BatchId
    )
    if (-not (Test-TPAIBatchId -BatchId $BatchId)) { throw 'Not a batch id.' }
    $http = Invoke-TPAIHttp -Method Delete -Uri "$($script:TPAIBatchEndpoint)/$BatchId" -ApiKey $ApiKey -MaxRetries $Config.MaxRetries -TimeoutSeconds $Config.TimeoutSeconds
    return (New-TPAIBatchResult -Http $http)
}
