[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SourceRoot,

    [string]$OutputPath = '',

    [string[]]$IncludePaths = @(),

    [ValidatePattern('^[A-Za-z0-9_]+(\+[A-Za-z0-9_]+)*$')]
    [string]$OcrLanguages = 'eng',

    [ValidateRange(1, 1024)]
    [int]$MaxFileSizeMB = 64,

    [string]$TesseractPath = '',
    [string]$PdfInfoPath = '',
    [string]$PdfToTextPath = '',
    [string]$PdfToPpmPath = ''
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
    if ($resolved -ne $root) {
        $resolved = $resolved.TrimEnd([char[]]@('\', '/'))
    }
    return $resolved
}

function Test-PathWithin {
    param([string]$Path, [string]$Directory)
    if ($Path.Equals($Directory, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    $prefix = $Directory.TrimEnd([char[]]@('\', '/')) + [IO.Path]::DirectorySeparatorChar
    return $Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

function Resolve-LocalTool {
    param([string]$Name, [string]$ExplicitPath, [bool]$Required)
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (Test-Path -LiteralPath $ExplicitPath -PathType Leaf) {
            return [IO.Path]::GetFullPath($ExplicitPath)
        }
        $namedCommand = Get-Command $ExplicitPath -CommandType Application -ErrorAction SilentlyContinue
        if ($null -ne $namedCommand) { return $namedCommand.Source }
        if ($Required) { throw "No se encuentra la herramienta local '$Name': $ExplicitPath" }
        return ''
    }
    $command = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue
    if ($null -ne $command) { return $command.Source }
    if ($Required) { throw "Falta la dependencia local '$Name'. Instálala por un canal autorizado o indica su ruta; este script no descarga herramientas." }
    return ''
}

function Invoke-LocalTool {
    param([string]$Executable, [string[]]$Arguments, [string]$Name)
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $toolOutput = @(& $Executable @Arguments 2>&1)
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($exitCode -ne 0) {
        $details = ($toolOutput | ForEach-Object { [string]$_ }) -join ' '
        throw "Falló la herramienta local $Name (código $exitCode): $details"
    }
    return $toolOutput
}

function Add-TextRecords {
    param(
        [string]$Text,
        [string]$RelativePath,
        [Nullable[int]]$Page,
        [object]$OcrConfidence,
        [string]$SourceHash,
        [string]$ExtractionMethod,
        [Collections.Generic.List[object]]$Records
    )
    $normalized = [regex]::Replace($Text, '[\x00-\x08\x0B\x0C\x0E-\x1F]', ' ')
    $normalized = $normalized.Trim()
    if ([string]::IsNullOrWhiteSpace($normalized)) { return 0 }

    $chunkSize = 1400
    $overlap = 180
    $start = 0
    $added = 0
    while ($start -lt $normalized.Length) {
        $length = [Math]::Min($chunkSize, $normalized.Length - $start)
        $chunk = $normalized.Substring($start, $length).Trim()
        if (-not [string]::IsNullOrWhiteSpace($chunk)) {
            $Records.Add([pscustomobject][ordered]@{
                id = $Records.Count + 1
                source_path = $RelativePath
                page = $Page
                ocr_confidence = $OcrConfidence
                source_sha256_at_extraction = $SourceHash
                extraction_method = $ExtractionMethod
                text = $chunk
            })
            $added++
        }
        if ($start + $length -ge $normalized.Length) { break }
        $start += [Math]::Max(1, $length - $overlap)
    }
    return $added
}

function Get-OcrConfidence {
    param([string]$TsvPath)
    if (-not (Test-Path -LiteralPath $TsvPath -PathType Leaf)) { return $null }
    $values = New-Object Collections.Generic.List[double]
    foreach ($row in @(Import-Csv -LiteralPath $TsvPath -Delimiter "`t" -Encoding UTF8)) {
        $confidence = 0.0
        if ([double]::TryParse([string]$row.conf, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$confidence) -and
            $confidence -ge 0 -and -not [string]::IsNullOrWhiteSpace([string]$row.text)) {
            $values.Add($confidence)
        }
    }
    if ($values.Count -eq 0) { return $null }
    return [Math]::Round((($values | Measure-Object -Average).Average), 1)
}

function Add-IndexedSource {
    param([IO.FileInfo]$File, [string]$RelativePath, [object]$OcrConfidence, [string]$SourceHash)
    if ((Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash -ne $SourceHash) {
        throw "La fuente cambió durante la extracción; no se guardará el índice: $($File.FullName)"
    }
    $script:indexedSources.Add([pscustomobject][ordered]@{
        source_path = $RelativePath
        size_bytes = [int64]$File.Length
        last_write_utc = $File.LastWriteTimeUtc.ToString('o')
        sha256 = $SourceHash
        ocr_confidence = $OcrConfidence
    })
}

function Get-AvailableOcrLanguages {
    param([string]$Executable)
    $output = @(Invoke-LocalTool -Executable $Executable -Arguments @('--list-langs') -Name 'tesseract')
    $available = New-Object Collections.Generic.List[string]
    foreach ($line in $output) {
        $value = [string]$line
        if ($value -match '^\s*([A-Za-z0-9_]+)\s*$' -and $Matches[1] -ne 'List') {
            $available.Add($Matches[1])
        }
    }
    return @($available)
}

$source = Get-CanonicalPath -Path $SourceRoot
Assert-SafePath -Path $source
if (-not (Test-Path -LiteralPath $source -PathType Container)) {
    throw "No existe la carpeta document knowledge: $source"
}
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw 'Indica -OutputPath; LOCALAPPDATA no está definido.'
    }
    $OutputPath = Join-Path $env:LOCALAPPDATA 'AgenteCiberseguridadLoto\document-catalog\document-catalog-content-index.json'
}

$packageRoot = Get-CanonicalPath -Path (Join-Path $PSScriptRoot '..\..\..\..')
$target = Get-CanonicalPath -Path $OutputPath
if ((Test-PathWithin -Path $target -Directory $packageRoot) -or
    (Test-PathWithin -Path $target -Directory $source)) {
    throw 'El índice local debe guardarse fuera del paquete público y de la carpeta fuente.'
}

$supportedText = @('.txt', '.md', '.rst', '.csv', '.log', '.json', '.xml', '.html', '.htm', '.yaml', '.yml', '.svg', '.drawio')
$supportedImages = @('.png', '.jpg', '.jpeg', '.tif', '.tiff', '.bmp', '.webp')
$pdfFiles = @()
$imageFiles = @()
$textFiles = @()
$skipped = New-Object Collections.Generic.List[string]
$maximumBytes = [int64]$MaxFileSizeMB * 1MB
$sourceFiles = @(Get-SafeTreeItem -Root $source -ExcludeRootNames @('.git') | Where-Object { -not $_.PSIsContainer } | Sort-Object FullName)
if ($IncludePaths.Count -gt 0) {
    $requestedPaths = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($includePath in $IncludePaths) {
        $relative = ([string]$includePath).Replace('\', '/').TrimStart('/')
        if ([IO.Path]::IsPathRooted([string]$includePath) -or @($relative -split '/') -contains '..' -or [string]::IsNullOrWhiteSpace($relative)) {
            throw "Ruta relativa no válida en -IncludePaths: $includePath"
        }
        $null = $requestedPaths.Add($relative)
    }
    $availablePaths = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($file in $sourceFiles) {
        $relative = $file.FullName.Substring($source.Length).TrimStart('\', '/').Replace('\', '/')
        $null = $availablePaths.Add($relative)
    }
    foreach ($requestedPath in $requestedPaths) {
        if (-not $availablePaths.Contains($requestedPath)) { throw "No existe la ruta solicitada para indexar: $requestedPath" }
    }
    $sourceFiles = @($sourceFiles | Where-Object {
        $relative = $_.FullName.Substring($source.Length).TrimStart('\', '/').Replace('\', '/')
        $requestedPaths.Contains($relative)
    })
}

foreach ($file in $sourceFiles) {
    if ($file.Length -gt $maximumBytes) {
        $skipped.Add("$($file.FullName): supera el límite de $MaxFileSizeMB MB")
        continue
    }
    $extension = $file.Extension.ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($extension) -and $file.Length -le 4096) {
        $candidateText = [IO.File]::ReadAllText($file.FullName, [Text.Encoding]::UTF8)
        if ([string]::IsNullOrWhiteSpace($candidateText)) { continue }
    }
    if ($extension -eq '.pdf') { $pdfFiles += $file }
    elseif ($supportedImages -contains $extension) { $imageFiles += $file }
    elseif ($supportedText -contains $extension) { $textFiles += $file }
    else { $skipped.Add("$($file.FullName): tipo no compatible") }
}

$tesseract = ''
$pdfInfo = ''
$pdfToText = ''
$pdfToPpm = ''
if ($imageFiles.Count -gt 0) {
    $tesseract = Resolve-LocalTool -Name 'tesseract' -ExplicitPath $TesseractPath -Required $true
}
if ($pdfFiles.Count -gt 0) {
    $pdfInfo = Resolve-LocalTool -Name 'pdfinfo' -ExplicitPath $PdfInfoPath -Required $true
    $pdfToText = Resolve-LocalTool -Name 'pdftotext' -ExplicitPath $PdfToTextPath -Required $true
    $pdfToPpm = Resolve-LocalTool -Name 'pdftoppm' -ExplicitPath $PdfToPpmPath -Required $false
}

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('document-catalog-index-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tempRoot -Force
$records = New-Object Collections.Generic.List[object]
$indexedSources = New-Object Collections.Generic.List[object]
$indexedFiles = 0
$emptyFiles = 0
$ocrUsed = $false
$tempOutput = ''
$totalDocuments = $textFiles.Count + $imageFiles.Count + $pdfFiles.Count
$completedDocuments = 0

try {
    if ($imageFiles.Count -gt 0) {
        $availableLanguages = @(Get-AvailableOcrLanguages -Executable $tesseract)
        foreach ($language in @($OcrLanguages -split '\+')) {
            if ($availableLanguages -notcontains $language) {
                throw "Tesseract no tiene el idioma OCR '$language'. Idiomas disponibles: $($availableLanguages -join ', ')."
            }
        }
    }

    foreach ($file in $textFiles) {
        $relative = $file.FullName.Substring($source.Length).TrimStart('\', '/').Replace('\', '/')
        $sourceHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
        $text = [IO.File]::ReadAllText($file.FullName, [Text.Encoding]::UTF8)
        $added = Add-TextRecords -Text $text -RelativePath $relative -Page $null -OcrConfidence $null -SourceHash $sourceHash -ExtractionMethod 'text' -Records $records
        Add-IndexedSource -File $file -RelativePath $relative -OcrConfidence $null -SourceHash $sourceHash
        if ($added -gt 0) { $indexedFiles++ } else { $emptyFiles++ }
        $completedDocuments++
        Write-Progress -Activity 'Indexación local de document knowledge' -Status $relative -PercentComplete ([int](100 * $completedDocuments / [Math]::Max(1, $totalDocuments)))
    }

    foreach ($file in $imageFiles) {
        $relative = $file.FullName.Substring($source.Length).TrimStart('\', '/').Replace('\', '/')
        $sourceHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
        $outputBase = Join-Path $tempRoot ([guid]::NewGuid().ToString('N'))
        $null = Invoke-LocalTool -Executable $tesseract -Arguments @($file.FullName, $outputBase, '-l', $OcrLanguages, '--psm', '11', 'txt', 'tsv') -Name 'tesseract'
        $textPath = $outputBase + '.txt'
        $tsvPath = $outputBase + '.tsv'
        if (-not (Test-Path -LiteralPath $textPath -PathType Leaf)) {
            throw "Tesseract no produjo texto para $($file.FullName)"
        }
        $text = [IO.File]::ReadAllText($textPath, [Text.Encoding]::UTF8)
        $confidence = Get-OcrConfidence -TsvPath $tsvPath
        $added = Add-TextRecords -Text $text -RelativePath $relative -Page $null -OcrConfidence $confidence -SourceHash $sourceHash -ExtractionMethod 'image_ocr' -Records $records
        Add-IndexedSource -File $file -RelativePath $relative -OcrConfidence $confidence -SourceHash $sourceHash
        if ($added -gt 0) { $indexedFiles++; $ocrUsed = $true } else { $emptyFiles++ }
        $completedDocuments++
        Write-Progress -Activity 'Indexación local de document knowledge' -Status $relative -PercentComplete ([int](100 * $completedDocuments / [Math]::Max(1, $totalDocuments)))
    }

    foreach ($file in $pdfFiles) {
        $relative = $file.FullName.Substring($source.Length).TrimStart('\', '/').Replace('\', '/')
        $sourceHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
        $info = @(Invoke-LocalTool -Executable $pdfInfo -Arguments @($file.FullName) -Name 'pdfinfo')
        $pageLine = @($info | ForEach-Object { [string]$_ } | Where-Object { $_ -match '^\s*Pages:\s*\d+' } | Select-Object -First 1)
        if ($pageLine.Count -eq 0 -or $pageLine[0] -notmatch '^\s*Pages:\s*(\d+)') {
            throw "No se pudo determinar el número de páginas: $($file.FullName)"
        }
        $pageCount = [int]$Matches[1]
        $fileAdded = 0
        $pageConfidences = New-Object Collections.Generic.List[double]
        for ($page = 1; $page -le $pageCount; $page++) {
            $documentProgress = $completedDocuments + ($page / [Math]::Max(1, $pageCount))
            Write-Progress -Activity 'Indexación local de document knowledge' -Status "$relative (página $page de $pageCount)" -PercentComplete ([int](100 * $documentProgress / [Math]::Max(1, $totalDocuments)))
            $textPath = Join-Path $tempRoot ('page-text-' + [guid]::NewGuid().ToString('N') + '.txt')
            $null = Invoke-LocalTool -Executable $pdfToText -Arguments @('-f', [string]$page, '-l', [string]$page, '-layout', '-enc', 'UTF-8', $file.FullName, $textPath) -Name 'pdftotext'
            $text = if (Test-Path -LiteralPath $textPath -PathType Leaf) { [IO.File]::ReadAllText($textPath, [Text.Encoding]::UTF8) } else { '' }
            $confidence = $null
            $extractionMethod = 'pdf_text'
            if ([string]::IsNullOrWhiteSpace($text)) {
                $extractionMethod = 'pdf_ocr'
                if ([string]::IsNullOrWhiteSpace($pdfToPpm)) {
                    $pdfToPpm = Resolve-LocalTool -Name 'pdftoppm' -ExplicitPath $PdfToPpmPath -Required $true
                }
                if ([string]::IsNullOrWhiteSpace($tesseract)) {
                    $tesseract = Resolve-LocalTool -Name 'tesseract' -ExplicitPath $TesseractPath -Required $true
                    $availableLanguages = @(Get-AvailableOcrLanguages -Executable $tesseract)
                    foreach ($language in @($OcrLanguages -split '\+')) {
                        if ($availableLanguages -notcontains $language) {
                            throw "Tesseract no tiene el idioma OCR '$language'. Idiomas disponibles: $($availableLanguages -join ', ')."
                        }
                    }
                }
                $imagePrefix = Join-Path $tempRoot ('pdf-page-' + [guid]::NewGuid().ToString('N'))
                $null = Invoke-LocalTool -Executable $pdfToPpm -Arguments @('-f', [string]$page, '-l', [string]$page, '-singlefile', '-png', '-r', '150', $file.FullName, $imagePrefix) -Name 'pdftoppm'
                $pageImage = $imagePrefix + '.png'
                if (-not (Test-Path -LiteralPath $pageImage -PathType Leaf)) {
                    throw "Poppler no produjo una imagen para $($file.FullName), página $page"
                }
                $ocrBase = Join-Path $tempRoot ([guid]::NewGuid().ToString('N'))
                $null = Invoke-LocalTool -Executable $tesseract -Arguments @($pageImage, $ocrBase, '-l', $OcrLanguages, '--psm', '11', 'txt', 'tsv') -Name 'tesseract'
                $ocrTextPath = $ocrBase + '.txt'
                $ocrTsvPath = $ocrBase + '.tsv'
                if (-not (Test-Path -LiteralPath $ocrTextPath -PathType Leaf)) {
                    throw "Tesseract no produjo texto para $($file.FullName), página $page"
                }
                $text = [IO.File]::ReadAllText($ocrTextPath, [Text.Encoding]::UTF8)
                $confidence = Get-OcrConfidence -TsvPath $ocrTsvPath
                if ($null -ne $confidence) { $pageConfidences.Add([double]$confidence) }
                $ocrUsed = $true
            }
            $fileAdded += Add-TextRecords -Text $text -RelativePath $relative -Page ([Nullable[int]]$page) -OcrConfidence $confidence -SourceHash $sourceHash -ExtractionMethod $extractionMethod -Records $records
        }
        $fileConfidence = if ($pageConfidences.Count -gt 0) { [Math]::Round((($pageConfidences | Measure-Object -Average).Average), 1) } else { $null }
        Add-IndexedSource -File $file -RelativePath $relative -OcrConfidence $fileConfidence -SourceHash $sourceHash
        if ($fileAdded -gt 0) { $indexedFiles++ } else { $emptyFiles++ }
        $completedDocuments++
    }

    $parent = Split-Path -Parent $target
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $parent -Force
    }
    $recordArray = $records.ToArray()
    $skippedArray = $skipped.ToArray()
    $payload = [ordered]@{
        index_version = 2
        classification = 'Confidencial'
        source_root = $source
        generated_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
        offline_only = $true
        source_file_count = $sourceFiles.Count
        indexed_file_count = $indexedFiles
        empty_file_count = $emptyFiles
        skipped_file_count = $skipped.Count
        chunk_count = $records.Count
        ocr_used = $ocrUsed
        indexed_sources = $indexedSources.ToArray()
        records = $recordArray
        skipped = $skippedArray
        limitations = @(
            'El índice derivado contiene texto extraído de fuentes locales; es confidencial y no debe publicarse.',
            'OCR puede omitir texto y no conserva con fiabilidad flechas, relaciones ni diseño visual.',
            'Los archivos originales se mantienen en su ubicación y no se copian al paquete.',
            'Este índice recupera documentación, pero no ejecuta ni autoriza comandos.'
        )
    }
    $tempOutput = $target + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    [IO.File]::WriteAllText($tempOutput, (($payload | ConvertTo-Json -Depth 6) + "`r`n"), (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tempOutput -Destination $target -Force
    $tempOutput = ''

    [pscustomobject]@{
        status = 'created'
        index_path = $target
        source_file_count = $sourceFiles.Count
        indexed_file_count = $indexedFiles
        chunk_count = $records.Count
        skipped_file_count = $skipped.Count
        ocr_used = $ocrUsed
        network_access = $false
        content_copied_to_package = $false
    } | ConvertTo-Json -Depth 4
} finally {
    Write-Progress -Activity 'Indexación local de document knowledge' -Completed
    if (-not [string]::IsNullOrWhiteSpace($tempOutput) -and (Test-Path -LiteralPath $tempOutput -PathType Leaf)) {
        Remove-Item -LiteralPath $tempOutput -Force
    }
    if (Test-Path -LiteralPath $tempRoot -PathType Container) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force
    }
}
