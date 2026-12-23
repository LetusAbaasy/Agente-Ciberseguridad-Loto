[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string]$Query,

    [string]$IndexPath = '',

    [ValidateRange(1, 20)]
    [int]$Limit = 5
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$safePaths = Join-Path $PSScriptRoot '..\..\..\..\scripts\Loto.SafePaths.ps1'
if (-not (Test-Path -LiteralPath $safePaths -PathType Leaf)) { $safePaths = Join-Path $PSScriptRoot '..\..\..\..\.github\loto\scripts\Loto.SafePaths.ps1' }
. $safePaths

if ([string]::IsNullOrWhiteSpace($IndexPath)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw 'Indica -IndexPath; LOCALAPPDATA no está definido.'
    }
    $IndexPath = Join-Path $env:LOCALAPPDATA 'AgenteCiberseguridadLoto\document-catalog\document-catalog-content-index.json'
}
$resolvedIndex = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($IndexPath)
Assert-SafePath -Path $resolvedIndex
if (-not (Test-Path -LiteralPath $resolvedIndex -PathType Leaf)) {
    throw "No existe el índice local document knowledge: $resolvedIndex. Créalo con Build-DocumentIndex.ps1."
}

$index = Get-Content -LiteralPath $resolvedIndex -Raw -Encoding UTF8 | ConvertFrom-Json
if ([int]$index.index_version -notin @(1, 2) -or $null -eq $index.records -or [int]$index.chunk_count -ne @($index.records).Count) {
    throw "El índice local no tiene un formato o recuento válido: $resolvedIndex"
}

$sourceRoot = [string]$index.source_root
if ([string]::IsNullOrWhiteSpace($sourceRoot)) { throw 'El índice no identifica la carpeta fuente.' }
if (-not [IO.Path]::IsPathRooted($sourceRoot)) {
    if (@($sourceRoot -split '[\\/]') -contains '..') { throw 'La carpeta fuente relativa no puede contener "..".' }
    $sourceRoot = [IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $resolvedIndex) $sourceRoot))
}

$terms = @($Query.ToLowerInvariant() -split '[^\p{L}\p{N}_+-]+' | Where-Object { $_.Length -gt 1 } | Select-Object -Unique)
if ($terms.Count -eq 0) { throw 'La consulta debe incluir al menos un término de dos caracteres.' }
$genericWords = @('como', 'cómo', 'que', 'qué', 'tal', 'es', 'se', 'de', 'del', 'la', 'el', 'los', 'las', 'un', 'una', 'para', 'por', 'en', 'y', 'uso', 'usa', 'usar', 'usos', 'utilizar', 'funciona', 'funcionamiento', 'herramienta', 'herramientas', 'comando', 'comandos', 'opciones', 'ayuda', 'usage', 'use', 'using', 'how', 'what', 'is', 'the', 'tool', 'tools', 'command', 'commands', 'options', 'help')
$specificTerms = @($terms | Where-Object { $genericWords -notcontains $_ })
if ($specificTerms.Count -gt 0) { $terms = $specificTerms }
$synonyms = @{
    'zapproxy' = @('zaproxy')
    'ayuda' = @('help')
    'captura' = @('capture')
    'comando' = @('command')
    'comandos' = @('commands')
    'contraseña' = @('password')
    'contraseñas' = @('passwords', 'password')
    'directorio' = @('directory')
    'directorios' = @('directories')
    'enumeración' = @('enumeration')
    'enumeracion' = @('enumeration')
    'escaneo' = @('scan', 'scanning')
    'escaneos' = @('scans', 'scanning')
    'escanea' = @('scan')
    'filtro' = @('filter')
    'filtros' = @('filters', 'filter')
    'fuerza' = @('brute')
    'bruta' = @('brute')
    'bruto' = @('brute')
    'herramienta' = @('tool')
    'herramientas' = @('tools')
    'opciones' = @('options')
    'paquete' = @('packet')
    'paquetes' = @('packets')
    'puerto' = @('port')
    'puertos' = @('ports')
    'red' = @('network')
    'redes' = @('networks', 'network')
    'reconocimiento' = @('reconnaissance', 'discovery')
    'servicio' = @('service')
    'servicios' = @('services', 'service')
    'usuario' = @('user')
    'usuarios' = @('users', 'user')
    'usar' = @('use', 'usage')
    'uso' = @('use', 'usage')
    'vulnerabilidad' = @('vulnerability')
    'vulnerabilidades' = @('vulnerabilities', 'vulnerability')
}
$termWeights = @{}
$originalTerms = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($term in $terms) {
    $termWeights[$term] = 10
    $null = $originalTerms.Add($term)
    if ($synonyms.ContainsKey($term)) {
        foreach ($variant in @($synonyms[$term])) {
            if (-not $termWeights.ContainsKey($variant)) { $termWeights[$variant] = 6 }
        }
    }
}

$rankedMatches = New-Object Collections.Generic.List[object]
foreach ($record in @($index.records)) {
    $text = [string]$record.text
    $score = 0
    $firstMatch = -1
    $pathTerms = @(([string]$record.source_path -split '[\\/]') | ForEach-Object {
        [IO.Path]::GetFileNameWithoutExtension($_).ToLowerInvariant()
    })
    foreach ($term in $termWeights.Keys) {
        $position = $text.IndexOf($term, [StringComparison]::OrdinalIgnoreCase)
        if ($position -ge 0) {
            $score += [int]$termWeights[$term]
            if ($firstMatch -lt 0 -or $position -lt $firstMatch) { $firstMatch = $position }
            $searchFrom = $position + $term.Length
            $occurrences = 1
            while ($searchFrom -lt $text.Length) {
                $nextPosition = $text.IndexOf($term, $searchFrom, [StringComparison]::OrdinalIgnoreCase)
                if ($nextPosition -lt 0) { break }
                $occurrences++
                $searchFrom = $nextPosition + $term.Length
            }
            $score += [Math]::Min(10, $occurrences - 1)
        }
        if ($pathTerms -contains $term) {
            $score += if ($originalTerms.Contains($term)) { 30 } else { 12 }
        } elseif ([string]$record.source_path -match [regex]::Escape($term)) {
            $score += if ($originalTerms.Contains($term)) { 10 } else { 4 }
        }
    }
    if ($score -gt 0) {
        $start = [Math]::Max(0, $firstMatch - 180)
        $length = [Math]::Min(600, $text.Length - $start)
        $excerpt = $text.Substring($start, $length).Trim()
        if ($start -gt 0) { $excerpt = '…' + $excerpt }
        if ($start + $length -lt $text.Length) { $excerpt += '…' }
        $rankedMatches.Add([pscustomobject]@{
            score = $score
            source_path = [string]$record.source_path
            page = $record.page
            excerpt = $excerpt
            ocr_confidence = if ($record.PSObject.Properties.Name -contains 'ocr_confidence') { $record.ocr_confidence } else { $null }
            source_sha256_at_extraction = if ($record.PSObject.Properties.Name -contains 'source_sha256_at_extraction') { [string]$record.source_sha256_at_extraction } else { '' }
            extraction_method = if ($record.PSObject.Properties.Name -contains 'extraction_method') { [string]$record.extraction_method } else { '' }
        })
    }
}

$sourceMetadata = @{}
if ($index.PSObject.Properties.Name -contains 'indexed_sources') {
    foreach ($sourceEntry in @($index.indexed_sources)) {
        $key = ([string]$sourceEntry.source_path).Replace('\', '/')
        $sourceMetadata[$key] = $sourceEntry
    }
}
$results = @($rankedMatches | Sort-Object -Property @{Expression = 'score'; Descending = $true}, @{Expression = 'source_path'; Descending = $false}, @{Expression = 'page'; Descending = $false} | Select-Object -First $Limit | ForEach-Object {
    $relative = ([string]$_.source_path).Replace('\', '/')
    if ([IO.Path]::IsPathRooted($relative) -or @($relative -split '/') -contains '..') { throw "Ruta de fuente no válida en el índice: $relative" }
    $fullPath = Join-Path $sourceRoot ($relative -replace '/', [IO.Path]::DirectorySeparatorChar)
    $confidence = if ($_.PSObject.Properties.Name -contains 'ocr_confidence') { $_.ocr_confidence } else { $null }
    $quality = if ($null -eq $confidence) { 'texto_nativo_o_desconocido' } elseif ([double]$confidence -ge 80) { 'alta' } elseif ([double]$confidence -ge 50) { 'media' } else { 'baja' }
    $exists = Test-Path -LiteralPath $fullPath -PathType Leaf
    $storedHash = if ($sourceMetadata.ContainsKey($relative)) { [string]$sourceMetadata[$relative].sha256 } else { '' }
    $integrityError = $null
    $integrity = if (-not $exists) { 'missing' } elseif (-not $storedHash) { 'unknown' } else {
        try {
            Assert-SafePath -Path $fullPath
            if ((Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash -eq $storedHash) { 'matches_index' }
            else { 'changed' }
        } catch { $integrityError = $_.Exception.Message; 'unverified_link' }
    }
    $extractionHash = [string]$_.source_sha256_at_extraction
    $provenance = if (-not $extractionHash) { 'unknown' }
        elseif ($extractionHash -notmatch '^[A-Fa-f0-9]{64}$' -or $extractionHash -ne $storedHash) { 'inconsistent' }
        elseif ($integrity -eq 'matches_index') { 'matches_source' }
        else { 'source_not_verified' }
    [pscustomobject]@{
        source_path = $_.source_path
        full_path = $fullPath
        source_exists = $exists
        indexed_sha256 = if ($storedHash) { $storedHash } else { $null }
        source_integrity = $integrity
        source_integrity_error = $integrityError
        extraction_provenance = $provenance
        source_sha256_at_extraction = if ($extractionHash) { $extractionHash } else { $null }
        extraction_method = if ($_.extraction_method) { $_.extraction_method } else { $null }
        page = $_.page
        excerpt = $_.excerpt
        ocr_confidence = $confidence
        ocr_quality = $quality
        relevance_score = $_.score
    }
})

[ordered]@{
    status = if ($results.Count -gt 0) { 'matches_found' } else { 'no_matches' }
    query = $Query
    index_path = $resolvedIndex
    source_root = $sourceRoot
    offline_only = [bool]$index.offline_only
    commands_executed = $false
    results = $results
    note = 'La integridad actual y la procedencia de extracción son controles distintos. Los registros antiguos pueden tener procedencia unknown. Confirma el original y la versión instalada; OCR puede perder relaciones gráficas.'
} | ConvertTo-Json -Depth 6
