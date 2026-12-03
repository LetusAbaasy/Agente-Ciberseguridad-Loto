[CmdletBinding(DefaultParameterSetName = 'Text')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Text')]
    [ValidateNotNull()]
    [string]$InputText,

    [Parameter(Mandatory = $true, ParameterSetName = 'File')]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$InputPath,

    [ValidateSet('none', 'base64', 'hex', 'url', 'unicode', 'rot13')]
    [string]$Mode = 'none',

    [ValidateRange(1, 3)]
    [int]$Layers = 1
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ($PSCmdlet.ParameterSetName -eq 'File') {
    $file = Get-Item -LiteralPath $InputPath -Force
    if ($file.Length -gt 200KB) { throw 'Input exceeds the 200 KB static-analysis limit.' }
    $text = [IO.File]::ReadAllText($file.FullName)
}
else {
    $text = $InputText
}

$utf8 = New-Object System.Text.UTF8Encoding($false, $false)
if ($utf8.GetByteCount($text) -gt 200KB) { throw 'Input exceeds the 200 KB static-analysis limit.' }
if ($text.IndexOf([char]0) -ge 0) { throw 'NUL bytes are not accepted; treat the input as binary and stop.' }

function Get-Sha256 {
    param([string]$Value)
    $bytes = $utf8.GetBytes($Value)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '')
    }
    finally {
        $sha.Dispose()
    }
}

function Convert-StaticLayer {
    param(
        [string]$Value,
        [string]$LayerMode
    )

    switch ($LayerMode) {
        'none' { return $Value }
        'url' { return [Uri]::UnescapeDataString($Value) }
        'unicode' {
            $evaluator = [System.Text.RegularExpressions.MatchEvaluator] {
                param($match)
                return [char][Convert]::ToInt32($match.Groups[1].Value, 16)
            }
            return [regex]::Replace($Value, '\\u([0-9A-Fa-f]{4})', $evaluator)
        }
        'rot13' {
            $builder = New-Object System.Text.StringBuilder
            foreach ($character in $Value.ToCharArray()) {
                $code = [int]$character
                if ($code -ge 65 -and $code -le 90) {
                    $code = 65 + (($code - 65 + 13) % 26)
                }
                elseif ($code -ge 97 -and $code -le 122) {
                    $code = 97 + (($code - 97 + 13) % 26)
                }
                [void]$builder.Append([char]$code)
            }
            return $builder.ToString()
        }
        'base64' {
            try {
                $bytes = [Convert]::FromBase64String($Value)
            }
            catch [FormatException] {
                throw 'Malformed Base64 input; no content was executed.'
            }
            return $utf8.GetString($bytes)
        }
        'hex' {
            $hex = [regex]::Replace($Value, '\s+', '')
            if ($hex.Length -eq 0 -or ($hex.Length % 2) -ne 0 -or $hex -notmatch '\A[0-9A-Fa-f]+\z') {
                throw 'Malformed hexadecimal input; expected an even number of hexadecimal digits.'
            }
            $bytes = New-Object byte[] ($hex.Length / 2)
            for ($index = 0; $index -lt $bytes.Length; $index++) {
                $bytes[$index] = [Convert]::ToByte($hex.Substring($index * 2, 2), 16)
            }
            return $utf8.GetString($bytes)
        }
        default { throw "Unsupported static transformation: $LayerMode" }
    }
}

function Get-Entropy {
    param([string]$Value)
    if ($Value.Length -eq 0) { return 0.0 }
    $entropy = 0.0
    foreach ($group in ($Value.ToCharArray() | Group-Object)) {
        $probability = [double]$group.Count / $Value.Length
        $entropy -= $probability * [Math]::Log($probability, 2)
    }
    return [Math]::Round($entropy, 3)
}

function Find-Indicators {
    param(
        [string]$Value,
        [string]$Pattern
    )
    $found = @([regex]::Matches($Value, $Pattern) | ForEach-Object { $_.Value } | Sort-Object -Unique | Select-Object -First 100)
    return ,$found
}

$originalHash = Get-Sha256 -Value $text
$current = $text
$transformations = New-Object Collections.Generic.List[object]
$layerCount = if ($Mode -eq 'none') { 1 } else { $Layers }
for ($layer = 1; $layer -le $layerCount; $layer++) {
    $beforeLength = $current.Length
    $current = Convert-StaticLayer -Value $current -LayerMode $Mode
    if ($utf8.GetByteCount($current) -gt 200KB) { throw 'Decoded text exceeds the 200 KB static-analysis limit.' }
    if ($current.IndexOf([char]0) -ge 0) { throw 'Decoded content contains NUL bytes; stop static text analysis.' }
    $transformations.Add([ordered]@{
        layer = $layer
        mode = $Mode
        input_characters = $beforeLength
        output_characters = $current.Length
        sha256 = Get-Sha256 -Value $current
    })
}

$patterns = [ordered]@{
    url = 'https?://[^\s''"<>]+'
    ipv4 = '(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])'
    domain = '(?<![@\w-])(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}(?![\w-])'
    sha256 = '\b[a-fA-F0-9]{64}\b'
    sha1 = '\b[a-fA-F0-9]{40}\b'
    md5 = '\b[a-fA-F0-9]{32}\b'
}
$indicators = [ordered]@{}
foreach ($indicatorType in $patterns.Keys) {
    $indicators[$indicatorType] = Find-Indicators -Value $current -Pattern $patterns[$indicatorType]
}

[ordered]@{
    analysis = 'static-read-only'
    original_characters = $text.Length
    original_sha256 = $originalHash
    final_sha256 = Get-Sha256 -Value $current
    final_entropy_bits_per_character = Get-Entropy -Value $current
    transformations = @($transformations.ToArray())
    indicators = $indicators
    limits = [ordered]@{
        maximum_input_bytes = 200KB
        maximum_layers = 3
        maximum_indicators_per_type = 100
        content_preview_emitted = $false
    }
    warning = 'Indicators are unverified candidates; no content was executed or sent to a service.'
} | ConvertTo-Json -Depth 7
