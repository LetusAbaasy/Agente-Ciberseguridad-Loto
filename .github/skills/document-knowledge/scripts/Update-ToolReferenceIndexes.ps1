[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9_]+(\+[A-Za-z0-9_]+)*$')]
    [string]$OcrLanguages = 'eng',
    [string]$TesseractPath = '',
    [string]$PdfInfoPath = '',
    [string]$PdfToTextPath = '',
    [string]$PdfToPpmPath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$skillRoot = Split-Path -Parent $PSScriptRoot
$referencesRoot = Join-Path $skillRoot 'knowledge\tool-references'
$builder = Join-Path $PSScriptRoot 'Build-DocumentIndex.ps1'
$collections = @('guides', 'wsl-v1', 'wsl-v2')
$staging = Join-Path ([IO.Path]::GetTempPath()) ('loto-tool-index-' + [guid]::NewGuid().ToString('N'))

try {
    $null = New-Item -ItemType Directory -Path $staging
    foreach ($collection in $collections) {
        $source = Join-Path $referencesRoot $collection
        if (-not (Test-Path -LiteralPath $source -PathType Container)) { throw "No existe la coleccion: $source" }
        $tempIndex = Join-Path $staging ($collection + '-index.json')
        $result = (& $builder -SourceRoot $source -OutputPath $tempIndex | ConvertFrom-Json)
        if ($result.status -ne 'created') { throw "No se pudo crear el indice de $collection." }
        $index = Get-Content -LiteralPath $tempIndex -Raw -Encoding UTF8 | ConvertFrom-Json
        $index.source_root = $collection
        $index.limitations = @('Indice privado de referencias incluidas; no confirma la instalacion ni autoriza comandos.')
        [IO.File]::WriteAllText($tempIndex, (($index | ConvertTo-Json -Depth 8) + "`r`n"), (New-Object Text.UTF8Encoding($false)))
    }
    foreach ($collection in $collections) {
        $file = $collection + '-index.json'
        Copy-Item -LiteralPath (Join-Path $staging $file) -Destination (Join-Path $referencesRoot $file) -Force
    }
    [ordered]@{
        status = 'updated'
        collections = $collections
        ocr_available_for_user_supplied_sources = $true
        network_access = $false
        note = 'Los indices contienen referencias locales; actualiza el manifiesto tras revisarlos.'
    } | ConvertTo-Json
} finally {
    if (Test-Path -LiteralPath $staging -PathType Container) { Remove-Item -LiteralPath $staging -Recurse -Force }
}
