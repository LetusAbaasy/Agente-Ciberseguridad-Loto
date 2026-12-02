function Invoke-LotoPublicQueryTransport {
    param([Net.Http.HttpClient]$Client, [string]$RequestUri, [string]$OutputPath)
    $response = $null
    $stream = $null
    $file = $null
    $created = $false
    $timeout = New-Object Threading.CancellationTokenSource
    $timeout.CancelAfter([TimeSpan]::FromSeconds(30))
    try {
        $request = New-Object Net.Http.HttpRequestMessage([Net.Http.HttpMethod]::Get, $RequestUri)
        try { $response = $Client.SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $timeout.Token).GetAwaiter().GetResult() } finally { $request.Dispose() }
        if (-not $response.IsSuccessStatusCode) { throw "La fuente devolvió HTTP $([int]$response.StatusCode); no se siguieron redirecciones." }
        if ($response.Content.Headers.ContentLength -gt 1MB) { throw 'La respuesta excede 1 MiB.' }
        $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $file = [IO.File]::Open($OutputPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $created = $true
        $buffer = New-Object byte[] 8192
        $total = 0
        while (($count = $stream.ReadAsync($buffer, 0, $buffer.Length, $timeout.Token).GetAwaiter().GetResult()) -gt 0) {
            $total += $count
            if ($total -gt 1MB) { throw 'La respuesta excede 1 MiB.' }
            $file.Write($buffer, 0, $count)
        }
        $file.Flush($true)
        $file.Dispose()
        $file = $null
        $created = $false
        [pscustomobject]@{ bytes = $total; http_status = [int]$response.StatusCode }
    } finally {
        if ($null -ne $file) { $file.Dispose() }
        if ($created -and (Test-Path -LiteralPath $OutputPath -PathType Leaf)) { [IO.File]::Delete($OutputPath) }
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
        $timeout.Dispose()
    }
}
