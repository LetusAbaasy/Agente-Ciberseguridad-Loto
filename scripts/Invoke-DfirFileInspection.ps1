[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][string]$InputPath,
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [ValidateSet('metadata','text','eml','evtx')][string]$Format = 'metadata',
    [ValidateRange(1, 1000)][int]$MaxEvents = 100
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
foreach ($path in @($InputPath, $OutputPath)) {
    $pathRoot = [IO.Path]::GetPathRoot($path)
    if (-not [IO.Path]::IsPathRooted($path) -or [string]::IsNullOrWhiteSpace($pathRoot) -or
        (($pathRoot.Length -lt 3 -or $pathRoot[1] -ne ':' -or $pathRoot[2] -notin @('\','/')) -and -not $pathRoot.StartsWith('\\'))) {
        throw 'Las rutas de entrada y salida deben ser absolutas.'
    }
}
$inputFile = Get-Item -LiteralPath ([IO.Path]::GetFullPath($InputPath)) -Force -ErrorAction Stop
if ($inputFile.PSIsContainer -or ($inputFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'La entrada debe ser un archivo de copia sin enlaces.' }
$inputParent = [IO.Directory]::GetParent($inputFile.FullName)
while ($null -ne $inputParent) {
    $item = Get-Item -LiteralPath $inputParent.FullName -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'La ruta de entrada no puede atravesar enlaces.' }
    $inputParent = $inputParent.Parent
}
$output = [IO.Path]::GetFullPath($OutputPath)
$root = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd('\')
$local = Join-Path $root '.loto-local'
if ($output.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) -and -not $output.StartsWith($local + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'La salida debe estar fuera del paquete o en .loto-local.' }
if (Test-Path -LiteralPath $output) { throw 'La salida ya existe; no se sobrescribirá.' }
$parent = Split-Path -Parent $output
$current = $parent
while ($current) {
    if (Test-Path -LiteralPath $current) {
        $item = Get-Item -LiteralPath $current -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $item.PSIsContainer) { throw "Ruta de salida no válida: $current" }
    }
    $ancestor = [IO.Directory]::GetParent($current)
    if ($null -eq $ancestor) { break }
    $current = $ancestor.FullName
}
if ($Format -eq 'evtx' -and $inputFile.Extension -ine '.evtx') { throw 'El formato EVTX requiere un archivo .evtx.' }
if ($Format -eq 'eml' -and $inputFile.Extension -ine '.eml') { throw 'El formato EML requiere un archivo .eml.' }
if ($Format -eq 'text' -and $inputFile.Extension -inotin @('.txt','.log','.csv','.json','.xml')) { throw 'El formato de texto admite TXT, LOG, CSV, JSON o XML.' }
if ($Format -in @('text','eml') -and $inputFile.Length -gt 10485760) { throw 'La entrada de texto supera el límite de 10 MiB.' }
if (-not $PSCmdlet.ShouldProcess($inputFile.FullName, 'Leer copia y guardar extracción forense')) {
    if ($WhatIfPreference) { [ordered]@{ status = 'planned'; output = $output; format = $Format } | ConvertTo-Json }
    return
}
$hashBefore = (Get-FileHash -LiteralPath $inputFile.FullName -Algorithm SHA256).Hash
$data = $null
$limitation = ''
switch ($Format) {
    'metadata' {
        $data = [ordered]@{ size_bytes = $inputFile.Length; created_utc = $inputFile.CreationTimeUtc.ToString('o'); modified_utc = $inputFile.LastWriteTimeUtc.ToString('o') }
        $limitation = 'Metadatos del archivo de copia; no analiza contenido, imagen, captura ni memoria.'
    }
    'text' {
        $encoding = New-Object Text.UTF8Encoding($false, $true)
        $reader = New-Object IO.StreamReader($inputFile.FullName, $encoding, $false)
        try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
        $data = [ordered]@{ text = $text }
        $limitation = 'Texto leído localmente; no interpreta formatos forenses ni establece hechos.'
    }
    'eml' {
        $encoding = New-Object Text.UTF8Encoding($false, $true)
        $reader = New-Object IO.StreamReader($inputFile.FullName, $encoding, $false)
        try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
        $parts = [regex]::Split($text, '\r?\n\r?\n', 2)
        if ($parts.Count -lt 2) { throw 'El correo no contiene separación entre encabezados y cuerpo.' }
        $data = [ordered]@{ headers_raw = $parts[0] }
        $limitation = 'Solo encabezados sin decodificar; no procesa MIME, cuerpo, adjuntos ni verifica autenticidad.'
    }
    'evtx' {
        $events = @(Get-WinEvent -Path $inputFile.FullName -MaxEvents ($MaxEvents + 1) -ErrorAction Stop)
        $truncated = $events.Count -gt $MaxEvents
        $records = New-Object Collections.Generic.List[string]
        foreach ($event in @($events | Select-Object -First $MaxEvents)) { $records.Add($event.ToXml()) }
        $data = [ordered]@{ events_xml = $records.ToArray(); truncated = $truncated; max_events = $MaxEvents }
        $limitation = 'Exporta hasta el límite de eventos como XML sin resolver mensajes ni analizar todo el registro.'
    }
}
$hashAfter = (Get-FileHash -LiteralPath $inputFile.FullName -Algorithm SHA256).Hash
if ($hashBefore -ne $hashAfter) { throw 'La copia de entrada cambió durante el análisis; no se generará una extracción.' }
$result = [ordered]@{
    status = 'extracted'
    classification = 'Restringida'
    extracted_utc = [DateTimeOffset]::UtcNow.ToString('o')
    source_path = $inputFile.FullName
    source_sha256 = $hashBefore
    inspector_path = $PSCommandPath
    inspector_sha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
    powershell_version = $PSVersionTable.PSVersion.ToString()
    format = $Format
    data = $data
    limitation = $limitation
}
if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
$json = $result | ConvertTo-Json -Depth 7
$stream = [IO.File]::Open($output, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try {
    $writer = New-Object IO.StreamWriter($stream, (New-Object Text.UTF8Encoding($false)))
    try { $writer.Write($json + "`r`n") } finally { $writer.Dispose() }
} finally { $stream.Dispose() }
[ordered]@{ status = 'extracted'; output = $output; source_sha256 = $hashBefore; format = $Format; limitation = $limitation } | ConvertTo-Json -Depth 4
