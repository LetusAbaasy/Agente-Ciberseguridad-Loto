[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Prepare', 'Invoke')]
    [string]$Mode,
    [Parameter(Mandatory = $true)]
    [ValidateSet('cve', 'ip', 'domain', 'hash', 'url')]
    [string]$Type,
    [Parameter(Mandatory = $true)]
    [string]$Indicator,
    [Parameter(Mandatory = $true)]
    [string]$Endpoint,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-zA-Z][a-zA-Z0-9_]{0,63}$')]
    [string]$ParameterName,
    [string[]]$InternalDomains = @(),
    [switch]$PublicConfirmed,
    [switch]$Approved,
    [string]$OutputPath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$validator = Join-Path $PSScriptRoot 'Test-LotoExternalIndicator.ps1'
$classification = if ($PublicConfirmed) { 'public_confirmed' } else { 'unknown' }
$checked = & $validator -Type $Type -Indicator $Indicator -Classification $classification -InternalDomains $InternalDomains | ConvertFrom-Json
if ($checked.status -ne 'requires_approval') { throw "Indicador bloqueado: $($checked.reason)." }
$uri = $null
if (-not [Uri]::TryCreate($Endpoint, [UriKind]::Absolute, [ref]$uri) -or
    $uri.Scheme -ne 'https' -or $uri.Port -ne 443 -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
    $uri.AbsolutePath -notmatch '^/[a-zA-Z0-9._~/-]*$') {
    throw 'La fuente debe ser HTTPS en el puerto 443, sin credenciales, consulta ni fragmento.'
}
$hostCheck = & $validator -Type domain -Indicator $uri.Host -Classification public_confirmed -InternalDomains $InternalDomains | ConvertFrom-Json
if ($hostCheck.status -ne 'requires_approval') { throw 'El destino es interno o inválido.' }
$requestUri = $uri.AbsoluteUri + '?' + $ParameterName + '=' + [Uri]::EscapeDataString([string]$checked.indicator)
if ($Mode -eq 'Prepare') {
    [ordered]@{
        status = 'requires_approval'; method = 'GET'; destination = $uri.AbsoluteUri
        parameter = $ParameterName; indicator = $checked.indicator; request_uri = $requestUri
        classification = 'public_confirmed_by_caller'; external_queries_performed = $false
    } | ConvertTo-Json
    return
}
if (-not $Approved) { throw 'Se requiere la aprobación explícita para esta consulta exacta.' }
if (-not $OutputPath -or -not [IO.Path]::IsPathRooted($OutputPath)) { throw 'Indica una ruta absoluta nueva para el resultado.' }
. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')
$output = [IO.Path]::GetFullPath($OutputPath)
Assert-SafePath -Path $output
if (Test-Path -LiteralPath $output) { throw 'La salida ya existe; no se sobrescribe.' }
if (-not (Test-Path -LiteralPath (Split-Path -Parent $output) -PathType Container)) { throw 'La carpeta de salida no existe.' }
$addresses = @([Net.Dns]::GetHostAddresses($uri.DnsSafeHost))
if ($addresses.Count -eq 0) { throw 'La fuente no tiene direcciones DNS.' }
foreach ($address in $addresses) {
    $addressCheck = & $validator -Type ip -Indicator $address.ToString() -Classification public_confirmed | ConvertFrom-Json
    if ($addressCheck.status -ne 'requires_approval') { throw 'La fuente resolvió a una dirección no pública; consulta cancelada.' }
}
Add-Type -AssemblyName System.Net.Http
. (Join-Path $PSScriptRoot 'Loto.PublicQueryTransport.ps1')
$handler = New-Object Net.Http.HttpClientHandler
$handler.AllowAutoRedirect = $false
$handler.UseCookies = $false
$handler.UseProxy = $false
$handler.UseDefaultCredentials = $false
$client = New-Object Net.Http.HttpClient($handler)
$client.Timeout = [TimeSpan]::FromSeconds(30)
try {
    $received = Invoke-LotoPublicQueryTransport -Client $client -RequestUri $requestUri -OutputPath $output
    [ordered]@{ status = 'received'; destination = $uri.AbsoluteUri; indicator = $checked.indicator; output = $output; bytes = $received.bytes; http_status = $received.http_status } | ConvertTo-Json
} finally {
    $client.Dispose()
    $handler.Dispose()
}
