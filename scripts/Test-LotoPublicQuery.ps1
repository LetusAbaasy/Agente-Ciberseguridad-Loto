[CmdletBinding()]
param()
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'Invoke-LotoPublicQuery.ps1'
$endpoint = '{0}://{1}/api' -f 'https', 'public.example.com'
$prepared = & $script -Mode Prepare -Type cve -Indicator 'CVE-2026-1234' -Endpoint $endpoint -ParameterName 'id' -PublicConfirmed | ConvertFrom-Json
if ($prepared.status -ne 'requires_approval' -or $prepared.request_uri -ne ($endpoint + '?id=CVE-2026-1234') -or $prepared.external_queries_performed) { throw 'prepare_failed' }
$cases = @(
    @{ Type = 'ip'; Indicator = '10.0.0.1'; Endpoint = $endpoint; Public = $true },
    @{ Type = 'hash'; Indicator = ('a' * 64); Endpoint = $endpoint; Public = $false },
    @{ Type = 'cve'; Indicator = 'CVE-2026-1234'; Endpoint = ('{0}://{1}/api' -f 'https', '10.0.0.1'); Public = $true },
    @{ Type = 'cve'; Indicator = 'CVE-2026-1234'; Endpoint = ($endpoint + '?secret=1'); Public = $true },
    @{ Type = 'cve'; Indicator = 'CVE-2026-1234'; Endpoint = ('{0}://{1}/api' -f 'http', 'public.example.com'); Public = $true }
)
foreach ($case in $cases) {
    $rejected = $false
    try { $null = & $script -Mode Prepare -Type $case.Type -Indicator $case.Indicator -Endpoint $case.Endpoint -ParameterName id -PublicConfirmed:$case.Public } catch { $rejected = $true }
    if (-not $rejected) { throw 'unsafe_query_accepted' }
}
$rejected = $false
try { $null = & $script -Mode Invoke -Type cve -Indicator 'CVE-2026-1234' -Endpoint $endpoint -ParameterName id -PublicConfirmed } catch { $rejected = $true }
if (-not $rejected) { throw 'query_without_approval' }
Add-Type -AssemblyName System.Net.Http
Add-Type -ReferencedAssemblies @([Net.Http.HttpClient].Assembly.Location) -TypeDefinition @'
using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
public sealed class LotoFakeHandler : HttpMessageHandler {
    public HttpStatusCode Code = HttpStatusCode.OK;
    public int Size = 3;
    public string Method;
    public string Uri;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) {
        Method = request.Method.Method;
        Uri = request.RequestUri.AbsoluteUri;
        return Task.FromResult(new HttpResponseMessage(Code) { Content = new ByteArrayContent(new byte[Size]) });
    }
}
'@
. (Join-Path $PSScriptRoot 'Loto.PublicQueryTransport.ps1')
$root = Join-Path ([IO.Path]::GetTempPath()) ('loto-query-test-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$handler = New-Object LotoFakeHandler
$client = New-Object Net.Http.HttpClient($handler)
try {
    $output = Join-Path $root 'response.bin'
    $received = Invoke-LotoPublicQueryTransport -Client $client -RequestUri $prepared.request_uri -OutputPath $output
    if ($received.bytes -ne 3 -or $handler.Method -ne 'GET' -or $handler.Uri -ne $prepared.request_uri) { throw 'transport_success' }
    $handler.Code = [Net.HttpStatusCode]::Redirect
    $rejected = $false
    try { $null = Invoke-LotoPublicQueryTransport -Client $client -RequestUri $prepared.request_uri -OutputPath (Join-Path $root 'redirect.bin') } catch { $rejected = $true }
    if (-not $rejected -or (Test-Path -LiteralPath (Join-Path $root 'redirect.bin'))) { throw 'transport_redirect' }
    $handler.Code = [Net.HttpStatusCode]::OK
    $handler.Size = 1048577
    $rejected = $false
    try { $null = Invoke-LotoPublicQueryTransport -Client $client -RequestUri $prepared.request_uri -OutputPath (Join-Path $root 'large.bin') } catch { $rejected = $true }
    if (-not $rejected -or (Test-Path -LiteralPath (Join-Path $root 'large.bin'))) { throw 'transport_limit' }
    [ordered]@{ status = 'validated'; checks = @('prepare', 'private_indicator', 'unknown_hash', 'internal_destination', 'endpoint_query', 'https_only', 'approval', 'mock_transport', 'redirect', 'size_limit'); external_queries_performed = $false } | ConvertTo-Json
} finally {
    $client.Dispose()
    $handler.Dispose()
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
