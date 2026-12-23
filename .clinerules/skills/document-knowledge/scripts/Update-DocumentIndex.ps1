[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SourceRoot,

    [string]$IndexPath = '',

    [ValidatePattern('^[A-Za-z0-9_]+(\+[A-Za-z0-9_]+)*$')]
    [string]$OcrLanguages = 'eng',

    [ValidateRange(1, 1024)]
    [int]$MaxFileSizeMB = 64,

    [string]$TesseractPath = '',
    [string]$PdfInfoPath = '',
    [string]$PdfToTextPath = '',
    [string]$PdfToPpmPath = '',
    [switch]$ReindexUnverified,
    [ValidateRange(1, 1000)]
    [int]$MaxFilesPerRun = 1000,
    [string[]]$IncludePaths = @()
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$safePaths = Join-Path $PSScriptRoot '..\..\..\..\scripts\Loto.SafePaths.ps1'
if (-not (Test-Path -LiteralPath $safePaths -PathType Leaf)) { $safePaths = Join-Path $PSScriptRoot '..\..\..\..\.github\loto\scripts\Loto.SafePaths.ps1' }
. $safePaths

function Get-CanonicalPath {
    param([string]$Path)
    $resolved = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($resolved)
    if ($resolved -ne $root) { $resolved = $resolved.TrimEnd([char[]]@('\', '/')) }
    return $resolved
}

function Test-PathWithin {
    param([string]$Path, [string]$Directory)
    if ($Path.Equals($Directory, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    $prefix = $Directory.TrimEnd([char[]]@('\', '/')) + [IO.Path]::DirectorySeparatorChar
    return $Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

$source = Get-CanonicalPath -Path $SourceRoot
Assert-SafePath -Path $source
if (-not (Test-Path -LiteralPath $source -PathType Container)) { throw "No existe la carpeta document knowledge: $source" }
if ([string]::IsNullOrWhiteSpace($IndexPath)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { throw 'Indica -IndexPath; LOCALAPPDATA no está definido.' }
    $IndexPath = Join-Path $env:LOCALAPPDATA 'AgenteCiberseguridadLoto\document-catalog\document-catalog-content-index.json'
}
$resolvedIndex = Get-CanonicalPath -Path $IndexPath
$packageRoot = Get-CanonicalPath -Path (Join-Path $PSScriptRoot '..\..\..\..')
if ((Test-PathWithin -Path $resolvedIndex -Directory $packageRoot) -or
    (Test-PathWithin -Path $resolvedIndex -Directory $source)) {
    throw 'El índice local debe permanecer fuera del paquete público y de la carpeta fuente.'
}
if (-not (Test-Path -LiteralPath $resolvedIndex -PathType Leaf)) {
    throw "No existe el índice local: $resolvedIndex. Créalo primero con Build-DocumentIndex.ps1."
}

$index = Get-Content -LiteralPath $resolvedIndex -Raw -Encoding UTF8 | ConvertFrom-Json
if ([int]$index.index_version -notin @(1, 2) -or $null -eq $index.records -or [int]$index.chunk_count -ne @($index.records).Count) {
    throw "El índice local no tiene un formato o recuento válido: $resolvedIndex"
}
if (-not ([string]$index.source_root).Equals($source, [StringComparison]::OrdinalIgnoreCase)) {
    throw "El índice pertenece a otra carpeta fuente: $($index.source_root)"
}

$supportedExtensions = @('.txt', '.md', '.rst', '.csv', '.log', '.json', '.xml', '.html', '.htm', '.yaml', '.yml', '.svg', '.drawio', '.pdf', '.png', '.jpg', '.jpeg', '.tif', '.tiff', '.bmp', '.webp')
$sourceFiles = @(Get-SafeTreeItem -Root $source -ExcludeRootNames @('.git') | Where-Object { -not $_.PSIsContainer } | Sort-Object FullName)
$currentByPath = @{}
foreach ($file in $sourceFiles) {
    if ($supportedExtensions -notcontains $file.Extension.ToLowerInvariant()) { continue }
    $relative = $file.FullName.Substring($source.Length).TrimStart('\', '/').Replace('\', '/')
    $currentByPath[$relative] = [pscustomobject][ordered]@{
        source_path = $relative
        size_bytes = [int64]$file.Length
        last_write_utc = $file.LastWriteTimeUtc.ToString('o')
        sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
        ocr_confidence = $null
    }
}
foreach ($requested in $IncludePaths) {
    if ([IO.Path]::IsPathRooted($requested) -or @($requested -split '[\\/]') -contains '..' -or
        -not $currentByPath.ContainsKey($requested.Replace('\', '/'))) {
        throw "Ruta relativa no válida o no compatible en -IncludePaths: $requested"
    }
}
$IncludePaths = @($IncludePaths | ForEach-Object { $_.Replace('\', '/') })

$oldSources = @{}
$hasSourceMetadata = $index.PSObject.Properties.Name -contains 'indexed_sources'
if ($hasSourceMetadata) {
    foreach ($entry in @($index.indexed_sources)) {
        $oldSources[[string]$entry.source_path] = $entry
    }
}
$oldRecordPaths = @{}
$unverifiedRecordPaths = @{}
foreach ($record in @($index.records)) {
    $oldRecordPaths[[string]$record.source_path] = $true
    $hashProperty = $record.PSObject.Properties['source_sha256_at_extraction']
    if ($null -eq $hashProperty -or [string]::IsNullOrWhiteSpace([string]$hashProperty.Value)) {
        $unverifiedRecordPaths[[string]$record.source_path] = $true
    }
}

$migrationBaseline = -not $hasSourceMetadata
if ($migrationBaseline) {
    foreach ($path in @($oldRecordPaths.Keys)) {
        if ($currentByPath.ContainsKey($path)) {
            $oldSources[$path] = $currentByPath[$path]
        } elseif (-not $oldSources.ContainsKey($path)) {
            $oldSources[$path] = [pscustomobject][ordered]@{
                source_path = $path
                size_bytes = $null
                last_write_utc = $null
                sha256 = $null
                ocr_confidence = $null
                missing_from_source = $true
            }
        }
    }
}

$changedPaths = New-Object Collections.Generic.List[string]
$pendingPaths = New-Object Collections.Generic.List[string]
$unchangedCount = 0
foreach ($path in @($currentByPath.Keys | Sort-Object)) {
    if ($IncludePaths.Count -gt 0 -and $IncludePaths -notcontains $path) { continue }
    if ($oldSources.ContainsKey($path) -and
        -not [string]::IsNullOrWhiteSpace([string]$oldSources[$path].sha256) -and
        [string]$oldSources[$path].sha256 -eq [string]$currentByPath[$path].sha256 -and
        -not ($ReindexUnverified -and $unverifiedRecordPaths.ContainsKey($path))) {
        $unchangedCount++
    } elseif ($migrationBaseline -and $oldRecordPaths.ContainsKey($path) -and -not $ReindexUnverified) {
        $unchangedCount++
    } else {
        if ($changedPaths.Count -lt $MaxFilesPerRun) { $changedPaths.Add($path) }
        else { $pendingPaths.Add($path) }
    }
}

$partialIndexPath = ''
$tempOutput = ''
try {
    $partialRecords = @()
    $partialSources = @()
    $partialSkipped = @()
    $ocrUsed = [bool]$index.ocr_used
    if ($changedPaths.Count -gt 0) {
        $partialIndexPath = Join-Path ([IO.Path]::GetTempPath()) ('document-catalog-update-' + [guid]::NewGuid().ToString('N') + '.json')
        $buildScript = Join-Path $PSScriptRoot 'Build-DocumentIndex.ps1'
        $buildArguments = @{
            SourceRoot = $source
            OutputPath = $partialIndexPath
            IncludePaths = $changedPaths.ToArray()
            OcrLanguages = $OcrLanguages
            MaxFileSizeMB = $MaxFileSizeMB
            TesseractPath = $TesseractPath
            PdfInfoPath = $PdfInfoPath
            PdfToTextPath = $PdfToTextPath
            PdfToPpmPath = $PdfToPpmPath
        }
        $buildOutput = @(& $buildScript @buildArguments 2>&1)
        $buildResult = ($buildOutput -join "`n") | ConvertFrom-Json
        if ($buildResult.status -ne 'created') { throw 'No se pudo indexar el conjunto incremental de archivos.' }
        $partial = Get-Content -LiteralPath $partialIndexPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $partialRecords = @($partial.records)
        $partialSources = @($partial.indexed_sources)
        $partialSkipped = @($partial.skipped)
        $indexedPartialPaths = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $partialSources) { $null = $indexedPartialPaths.Add([string]$entry.source_path) }
        $unindexedChanges = @($changedPaths | Where-Object { -not $indexedPartialPaths.Contains($_) })
        if ($unindexedChanges.Count -gt 0) {
            throw "No se actualizaron todos los archivos modificados; el índice original se conserva. Revise límite/tipo de archivo: $($unindexedChanges -join ', ')"
        }
        $ocrUsed = $ocrUsed -or [bool]$partial.ocr_used
    }

    $changedSet = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($path in $changedPaths) { $null = $changedSet.Add($path) }
    $mergedRecords = New-Object Collections.Generic.List[object]
    foreach ($record in @($index.records)) {
        if (-not $changedSet.Contains([string]$record.source_path)) { $mergedRecords.Add($record) }
    }
    foreach ($record in $partialRecords) { $mergedRecords.Add($record) }
    for ($i = 0; $i -lt $mergedRecords.Count; $i++) { $mergedRecords[$i].id = $i + 1 }

    foreach ($sourceEntry in $partialSources) {
        $oldSources[[string]$sourceEntry.source_path] = $sourceEntry
    }
    $mergedSources = @($oldSources.Values | Sort-Object source_path)
    $missingPaths = @($mergedSources | Where-Object { -not $currentByPath.ContainsKey([string]$_.source_path) } | ForEach-Object { [string]$_.source_path })
    $allSkipped = @(@($index.skipped) + $partialSkipped)
    $recordSourcePaths = @{}
    foreach ($record in $mergedRecords) { $recordSourcePaths[[string]$record.source_path] = $true }
    $emptyFileCount = 0
    foreach ($path in @($currentByPath.Keys)) {
        if ($oldSources.ContainsKey($path) -and -not $recordSourcePaths.ContainsKey($path)) { $emptyFileCount++ }
    }
    $payload = [ordered]@{}
    foreach ($property in $index.PSObject.Properties) { $payload[$property.Name] = $property.Value }
    $payload['index_version'] = 2
    $payload['classification'] = 'Confidencial'
    $payload['source_root'] = $source
    $payload['offline_only'] = $true
    $payload['updated_at_utc'] = [DateTimeOffset]::UtcNow.ToString('o')
    $payload['update_changed_file_count'] = $changedPaths.Count
    $payload['update_unchanged_file_count'] = $unchangedCount
    $payload['migration_baseline_assumed'] = $migrationBaseline
    $payload['source_file_count'] = $sourceFiles.Count
    $payload['indexed_file_count'] = $recordSourcePaths.Count
    $payload['empty_file_count'] = $emptyFileCount
    $payload['skipped_file_count'] = $allSkipped.Count
    $payload['missing_sources'] = $missingPaths
    $payload['chunk_count'] = $mergedRecords.Count
    $payload['ocr_used'] = $ocrUsed
    $payload['indexed_sources'] = $mergedSources
    $payload['records'] = $mergedRecords.ToArray()
    $payload['skipped'] = $allSkipped
    if ($migrationBaseline) {
        $payload['limitations'] = @(@($index.limitations) + 'La primera actualización incremental usa como línea base la fuente actual para registros del índice antiguo; no puede detectar cambios anteriores a esa actualización.')
    }

    if ($changedPaths.Count -gt 0 -or $migrationBaseline -or $missingPaths.Count -gt 0) {
        $tempOutput = $resolvedIndex + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
        $backupBase = $resolvedIndex + '.bak.' + [DateTimeOffset]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
        $backupPath = $backupBase
        $backupSuffix = 1
        while (Test-Path -LiteralPath $backupPath) {
            $backupPath = $backupBase + '.' + $backupSuffix
            $backupSuffix++
        }
        [IO.File]::WriteAllText($tempOutput, (($payload | ConvertTo-Json -Depth 8) + "`r`n"), (New-Object Text.UTF8Encoding($false)))
        Copy-Item -LiteralPath $resolvedIndex -Destination $backupPath
        Move-Item -LiteralPath $tempOutput -Destination $resolvedIndex -Force
        $tempOutput = ''
    }

    [pscustomobject]@{
        status = if ($changedPaths.Count -gt 0) { 'updated' } elseif ($migrationBaseline) { 'migrated_legacy_index' } elseif ($missingPaths.Count -gt 0) { 'sources_missing_preserved' } else { 'up_to_date' }
        index_path = $resolvedIndex
        changed_files = $changedPaths.Count
        unchanged_files = $unchangedCount
        pending_files = $pendingPaths.Count
        missing_sources_preserved = $missingPaths.Count
        records = $mergedRecords.Count
        backup_created = ($changedPaths.Count -gt 0 -or $migrationBaseline -or $missingPaths.Count -gt 0)
        network_access = $false
        source_files_deleted = $false
    } | ConvertTo-Json -Depth 4
} finally {
    if (-not [string]::IsNullOrWhiteSpace($tempOutput) -and (Test-Path -LiteralPath $tempOutput -PathType Leaf)) {
        Remove-Item -LiteralPath $tempOutput -Force
    }
    if (-not [string]::IsNullOrWhiteSpace($partialIndexPath) -and (Test-Path -LiteralPath $partialIndexPath -PathType Leaf)) {
        Remove-Item -LiteralPath $partialIndexPath -Force
    }
}
