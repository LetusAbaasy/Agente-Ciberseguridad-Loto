[CmdletBinding()]
param(
    [switch]$RebuildMindmaps,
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
$builder = Join-Path $PSScriptRoot 'Build-MindmapIndex.ps1'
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
    if ($RebuildMindmaps) {
        $mindmapSource = Join-Path $skillRoot 'knowledge\mindmaps'
        $mindmapIndex = Join-Path $staging 'mindmaps-index.json'
        $result = (& $builder -SourceRoot $mindmapSource -OutputPath $mindmapIndex -OcrLanguages $OcrLanguages -TesseractPath $TesseractPath -PdfInfoPath $PdfInfoPath -PdfToTextPath $PdfToTextPath -PdfToPpmPath $PdfToPpmPath | ConvertFrom-Json)
        if ($result.status -ne 'created') { throw 'No se pudo crear el indice de Mindmaps.' }
        $index = Get-Content -LiteralPath $mindmapIndex -Raw -Encoding UTF8 | ConvertFrom-Json
        $index.source_root = 'mindmaps'
        $index.limitations = @('Indice privado de Mindmaps incluidos; confirma el original y la version instalada.', 'OCR puede omitir texto y no conserva con fiabilidad relaciones ni diseno visual.')
        [IO.File]::WriteAllText($mindmapIndex, (($index | ConvertTo-Json -Depth 8) + "`r`n"), (New-Object Text.UTF8Encoding($false)))
    }
    foreach ($collection in $collections) {
        $file = $collection + '-index.json'
        Copy-Item -LiteralPath (Join-Path $staging $file) -Destination (Join-Path $referencesRoot $file) -Force
    }
    if ($RebuildMindmaps) {
        Copy-Item -LiteralPath $mindmapIndex -Destination (Join-Path $skillRoot 'knowledge\mindmaps-index.json') -Force
    }
    [ordered]@{
        status = 'updated'
        collections = $collections
        mindmaps_rebuilt = [bool]$RebuildMindmaps
        network_access = $false
        note = 'Los indices contienen referencias y datos historicos privados; actualiza el manifiesto tras revisarlos.'
    } | ConvertTo-Json
} finally {
    if (Test-Path -LiteralPath $staging -PathType Container) { Remove-Item -LiteralPath $staging -Recurse -Force }
}
