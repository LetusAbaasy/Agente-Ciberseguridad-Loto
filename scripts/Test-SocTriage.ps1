[CmdletBinding()]
param(
    [string]$Root = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $Root = Split-Path -Parent $PSScriptRoot }
    elseif (Test-Path (Join-Path $PWD.Path '.github')) { $Root = $PWD.Path }
    elseif (Test-Path (Join-Path $PWD.Path '..\.github')) { $Root = [IO.Path]::GetFullPath((Join-Path $PWD.Path '..')) }
    else { $Root = $PWD.Path }
}
$rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
$errors = New-Object Collections.Generic.List[string]
$script:testCount = 0
$httpsPrefix = 'https' + '://'
$extractorPath = Join-Path $rootPath '.github\skills\safe-threat-deobfuscation\scripts\Extract-StaticIndicators.ps1'
$scorerPath = Join-Path $rootPath '.github\skills\soc-incident-triage\scripts\Measure-SocSeverity.ps1'

function Assert-Equal {
    param(
        [object]$Actual,
        [object]$Expected,
        [string]$Name
    )
    $script:testCount++
    if ($Actual -ne $Expected) { $errors.Add("$Name expected '$Expected' but received '$Actual'.") }
}

function Invoke-JsonScript {
    param(
        [string]$Path,
        [hashtable]$Arguments
    )
    $output = & $Path @Arguments
    return (($output -join "`n") | ConvertFrom-Json)
}

try {
    $encoded = Invoke-JsonScript -Path $extractorPath -Arguments @{
        InputText = 'aHR0cHM6Ly9leGFtcGxlLm9yZy9h'
        Mode = 'base64'
    }
    Assert-Equal $encoded.analysis 'static-read-only' 'analysis_mode'
    Assert-Equal $encoded.indicators.url[0] ($httpsPrefix + 'example.org/a') 'base64_url_extraction'
    Assert-Equal $encoded.transformations.Count 1 'base64_transform_count'
    Assert-Equal $encoded.limits.content_preview_emitted $false 'decoded_content_omitted'

    $url = Invoke-JsonScript -Path $extractorPath -Arguments @{
        InputText = 'https%3A%2F%2Fexample.org%2Fc'
        Mode = 'url'
    }
    Assert-Equal $url.indicators.url[0] ($httpsPrefix + 'example.org/c') 'url_percent_decoding'

    $rot13 = Invoke-JsonScript -Path $extractorPath -Arguments @{
        InputText = 'uggcf://rknzcyr.bet/q'
        Mode = 'rot13'
    }
    Assert-Equal $rot13.indicators.url[0] ($httpsPrefix + 'example.org/d') 'rot13_url_extraction'

    $hex = Invoke-JsonScript -Path $extractorPath -Arguments @{
        InputText = '68747470733A2F2F6578616D706C652E6F72672F62'
        Mode = 'hex'
    }
    Assert-Equal $hex.indicators.url[0] ($httpsPrefix + 'example.org/b') 'hex_url_extraction'

    $unicode = Invoke-JsonScript -Path $extractorPath -Arguments @{
        InputText = '\u0068\u0074\u0074\u0070\u0073\u003A\u002F\u002F\u0065\u0078\u0061\u006D\u0070\u006C\u0065\u002E\u006F\u0072\u0067'
        Mode = 'unicode'
    }
    Assert-Equal $unicode.indicators.url[0] ($httpsPrefix + 'example.org') 'unicode_url_extraction'

    $threeLayerValue = $httpsPrefix + 'example.org/e'
    for ($index = 0; $index -lt 3; $index++) {
        $threeLayerValue = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($threeLayerValue))
    }
    $threeLayers = Invoke-JsonScript -Path $extractorPath -Arguments @{
        InputText = $threeLayerValue
        Mode = 'base64'
        Layers = 3
    }
    Assert-Equal $threeLayers.transformations.Count 3 'three_layer_limit_supported'
    Assert-Equal $threeLayers.indicators.url[0] ($httpsPrefix + 'example.org/e') 'three_layer_url_extraction'

    $hash = 'A' * 64
    $observables = Invoke-JsonScript -Path $extractorPath -Arguments @{
        InputText = "Observed 192.0.2.10 $hash host.example.org"
    }
    Assert-Equal $observables.indicators.ipv4[0] '192.0.2.10' 'ipv4_extraction'
    Assert-Equal $observables.indicators.sha256[0] $hash 'sha256_extraction'
    Assert-Equal $observables.indicators.domain[0] 'host.example.org' 'domain_extraction'
    $script:testCount++
    if ($observables.original_sha256 -notmatch '\A[A-F0-9]{64}\z') { $errors.Add('original_sha256_format') }

    $malformedBase64Rejected = $false
    try {
        $null = & $extractorPath -InputText 'not base64' -Mode base64
    }
    catch {
        $malformedBase64Rejected = $_.Exception.Message -like '*Malformed Base64 input*'
    }
    Assert-Equal $malformedBase64Rejected $true 'malformed_base64_rejected'

    $malformedHexRejected = $false
    try {
        $null = & $extractorPath -InputText 'ABC' -Mode hex
    }
    catch {
        $malformedHexRejected = $_.Exception.Message -like '*Malformed hexadecimal input*'
    }
    Assert-Equal $malformedHexRejected $true 'malformed_hex_rejected'

    $excessiveLayersRejected = $false
    try {
        $null = & $extractorPath -InputText 'text' -Mode base64 -Layers 4
    }
    catch {
        $excessiveLayersRejected = $true
    }
    Assert-Equal $excessiveLayersRejected $true 'excessive_layers_rejected'

    $temporaryInput = Join-Path ([IO.Path]::GetTempPath()) (([Guid]::NewGuid().ToString('N')) + '.txt')
    try {
        $filePayload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($httpsPrefix + 'example.org/file'))
        [IO.File]::WriteAllText($temporaryInput, $filePayload, (New-Object System.Text.UTF8Encoding($false)))
        $fileInput = Invoke-JsonScript -Path $extractorPath -Arguments @{
            InputPath = $temporaryInput
            Mode = 'base64'
        }
        Assert-Equal $fileInput.indicators.url[0] ($httpsPrefix + 'example.org/file') 'local_file_input'
    }
    finally {
        if (Test-Path -LiteralPath $temporaryInput -PathType Leaf) { Remove-Item -LiteralPath $temporaryInput -Force }
    }

    $oversizeRejected = $false
    try {
        $null = & $extractorPath -InputText ('x' * 204801)
    }
    catch {
        $oversizeRejected = $_.Exception.Message -like '*200 KB*'
    }
    Assert-Equal $oversizeRejected $true 'oversize_input_rejected'

    $informational = Invoke-JsonScript -Path $scorerPath -Arguments @{
        Likelihood = 0; Criticality = 0; Privilege = 0; Scope = 0
        DataExposure = 0; PersistenceLateral = 0; Impact = 0
    }
    Assert-Equal $informational.score 0 'score_zero'
    Assert-Equal $informational.band 'Informational' 'band_informational'

    $low = Invoke-JsonScript -Path $scorerPath -Arguments @{
        Likelihood = 0; Criticality = 4; Privilege = 0; Scope = 0
        DataExposure = 0; PersistenceLateral = 0; Impact = 0
    }
    Assert-Equal $low.score 15 'score_low_boundary'
    Assert-Equal $low.band 'Low' 'band_low'

    $medium = Invoke-JsonScript -Path $scorerPath -Arguments @{
        Likelihood = 4; Criticality = 0; Privilege = 0; Scope = 0
        DataExposure = 4; PersistenceLateral = 0; Impact = 4
    }
    Assert-Equal $medium.score 45 'score_medium'
    Assert-Equal $medium.band 'Medium' 'band_medium'

    $high = Invoke-JsonScript -Path $scorerPath -Arguments @{
        Likelihood = 4; Criticality = 4; Privilege = 4; Scope = 4
        DataExposure = 2; PersistenceLateral = 0; Impact = 0
    }
    Assert-Equal $high.score 67.5 'score_high'
    Assert-Equal $high.band 'High' 'band_high'

    $critical = Invoke-JsonScript -Path $scorerPath -Arguments @{
        Likelihood = 4; Criticality = 4; Privilege = 4; Scope = 4
        DataExposure = 4; PersistenceLateral = 0; Impact = 4
    }
    Assert-Equal $critical.score 85 'score_critical_boundary'
    Assert-Equal $critical.band 'Critical' 'band_critical'

    $invalidScoreRejected = $false
    try {
        $null = & $scorerPath -Likelihood 5 -Criticality 0 -Privilege 0 -Scope 0 -DataExposure 0 -PersistenceLateral 0 -Impact 0
    }
    catch {
        $invalidScoreRejected = $true
    }
    Assert-Equal $invalidScoreRejected $true 'out_of_range_score_rejected'
}
catch {
    $errors.Add("unexpected_test_error:$($_.Exception.Message)")
}

$result = [ordered]@{
    status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }
    tests = $script:testCount
    errors = @($errors)
    network_access = 'not used'
    sample_execution = 'not used'
}
$result | ConvertTo-Json -Depth 4
if ($errors.Count -gt 0) { exit 1 }
