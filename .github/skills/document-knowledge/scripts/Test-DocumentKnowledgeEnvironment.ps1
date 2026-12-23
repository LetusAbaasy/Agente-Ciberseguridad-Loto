[CmdletBinding()]
param(
    [string]$SourceRoot = '',
    [string]$IndexPath = '',

    [ValidatePattern('^[A-Za-z0-9_]+(\+[A-Za-z0-9_]+)*$')]
    [string]$OcrLanguages = 'eng',

    [ValidateRange(1, 3650)]
    [int]$MaxAgeDays = 30,

    [string]$TesseractPath = '',
    [string]$PdfInfoPath = '',
    [string]$PdfToTextPath = '',
    [string]$PdfToPpmPath = '',
    [switch]$DependenciesOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$safePaths = Join-Path $PSScriptRoot '..\..\..\..\scripts\Loto.SafePaths.ps1'
if (-not (Test-Path -LiteralPath $safePaths -PathType Leaf)) { $safePaths = Join-Path $PSScriptRoot '..\..\..\..\.github\loto\scripts\Loto.SafePaths.ps1' }
. $safePaths

function Resolve-LocalTool {
    param([string]$Name, [string]$ExplicitPath)
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (Test-Path -LiteralPath $ExplicitPath -PathType Leaf) { return [IO.Path]::GetFullPath($ExplicitPath) }
        $explicitCommand = Get-Command $ExplicitPath -CommandType Application -ErrorAction SilentlyContinue
        if ($null -ne $explicitCommand) { return $explicitCommand.Source }
        return ''
    }
    $command = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue
    if ($null -ne $command) { return $command.Source }
    return ''
}

function Get-CanonicalPath {
    param([string]$Path)
    $resolved = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($resolved)
    if ($resolved -ne $root) { $resolved = $resolved.TrimEnd([char[]]@('\', '/')) }
    return $resolved
}

function Add-Check {
    param([string]$Name, [string]$Status, [string]$Details)
    $script:checks.Add([pscustomobject]@{ name = $Name; status = $Status; details = $Details })
}

$checks = New-Object Collections.Generic.List[object]
$errors = New-Object Collections.Generic.List[string]
$warnings = New-Object Collections.Generic.List[string]
$supportedExtensions = @('.txt', '.md', '.rst', '.csv', '.log', '.json', '.xml', '.html', '.htm', '.yaml', '.yml', '.svg', '.drawio', '.pdf', '.png', '.jpg', '.jpeg', '.tif', '.tiff', '.bmp', '.webp')
$imageExtensions = @('.png', '.jpg', '.jpeg', '.tif', '.tiff', '.bmp', '.webp')

if (-not $DependenciesOnly -and [string]::IsNullOrWhiteSpace($IndexPath)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { throw 'Indica -IndexPath; LOCALAPPDATA no está definido.' }
    $IndexPath = Join-Path $env:LOCALAPPDATA 'AgenteCiberseguridadLoto\document-catalog\document-catalog-content-index.json'
}
$resolvedIndex = if ($DependenciesOnly) { '' } else { Get-CanonicalPath -Path $IndexPath }
$index = $null
if ($DependenciesOnly) {
    Add-Check -Name 'content_index' -Status 'not_checked' -Details 'Diagnóstico exclusivo de dependencias.'
} elseif (Test-Path -LiteralPath $resolvedIndex -PathType Leaf) {
    try {
        $index = Get-Content -LiteralPath $resolvedIndex -Raw -Encoding UTF8 | ConvertFrom-Json
        if ([int]$index.index_version -notin @(1, 2) -or $null -eq $index.records -or [int]$index.chunk_count -ne @($index.records).Count) {
            throw 'Versión o recuento de fragmentos no válido.'
        }
        Add-Check -Name 'content_index' -Status 'ok' -Details ("Versión {0}, {1} fragmentos." -f $index.index_version, $index.chunk_count)
    } catch {
        $errors.Add("Índice inválido: $($_.Exception.Message)")
        Add-Check -Name 'content_index' -Status 'error' -Details $_.Exception.Message
        $index = $null
    }
} else {
    $errors.Add("No existe el índice local: $resolvedIndex")
    Add-Check -Name 'content_index' -Status 'error' -Details 'Genérelo con Build-DocumentIndex.ps1.'
}

if ([string]::IsNullOrWhiteSpace($SourceRoot) -and $null -ne $index) { $SourceRoot = [string]$index.source_root }
$sourceFiles = @()
$images = @()
$pdfs = @()
if (-not $DependenciesOnly -and -not [string]::IsNullOrWhiteSpace($SourceRoot)) {
    $resolvedSource = Get-CanonicalPath -Path $SourceRoot
    if (-not (Test-Path -LiteralPath $resolvedSource -PathType Container)) {
        $errors.Add("No existe la carpeta fuente: $resolvedSource")
        Add-Check -Name 'source_folder' -Status 'error' -Details 'La ruta fuente debe estar disponible localmente.'
    } else {
        $sourceFiles = @(Get-SafeTreeItem -Root $resolvedSource -ExcludeRootNames @('.git') | Where-Object {
            -not $_.PSIsContainer -and $supportedExtensions -contains $_.Extension.ToLowerInvariant()
        })
        $images = @($sourceFiles | Where-Object { $imageExtensions -contains $_.Extension.ToLowerInvariant() })
        $pdfs = @($sourceFiles | Where-Object { $_.Extension -ieq '.pdf' })
        Add-Check -Name 'source_folder' -Status 'ok' -Details ("{0} fuentes compatibles; {1} imágenes y {2} PDF." -f $sourceFiles.Count, $images.Count, $pdfs.Count)

        if ($null -ne $index) {
            if (-not ([string]$index.source_root).Equals($resolvedSource, [StringComparison]::OrdinalIgnoreCase)) {
                $errors.Add('La carpeta fuente no coincide con la ruta registrada en el índice.')
                Add-Check -Name 'source_match' -Status 'error' -Details ([string]$index.source_root)
            } elseif ($index.PSObject.Properties.Name -contains 'indexed_sources') {
                $metadataByPath = @{}
                foreach ($entry in @($index.indexed_sources)) { $metadataByPath[[string]$entry.source_path] = $entry }
                $changed = New-Object Collections.Generic.List[string]
                foreach ($file in $sourceFiles) {
                    if ($file.Length -gt (64MB)) { continue }
                    $relative = $file.FullName.Substring($resolvedSource.Length).TrimStart('\', '/').Replace('\', '/')
                    if (-not $metadataByPath.ContainsKey($relative)) {
                        $changed.Add("nuevo: $relative")
                    } else {
                        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
                        if ([string]$metadataByPath[$relative].sha256 -ne $hash) { $changed.Add("modificado: $relative") }
                        $metadataByPath.Remove($relative)
                    }
                }
                foreach ($path in @($metadataByPath.Keys)) { $changed.Add("ausente: $path") }
                if ($changed.Count -gt 0) {
                    $warnings.Add("$($changed.Count) fuentes requieren actualización; use Update-DocumentIndex.ps1.")
                    Add-Check -Name 'source_freshness' -Status 'warning' -Details ($changed.ToArray() -join '; ')
                } else {
                    Add-Check -Name 'source_freshness' -Status 'ok' -Details 'Hashes de las fuentes coinciden con el índice.'
                }
            } else {
                $warnings.Add('Índice versión 1 sin hashes; la primera actualización establecerá una línea base sin detectar cambios anteriores.')
                Add-Check -Name 'source_freshness' -Status 'unknown' -Details 'Ejecute Update-DocumentIndex.ps1 para migrar con respaldo.'
            }
        }
    }
} elseif ($null -ne $index) {
    $warnings.Add('No se indicó una carpeta fuente; se omite la validación de cambios.')
}

$toolNeeds = @()
if ($DependenciesOnly) { $toolNeeds = @('tesseract', 'pdfinfo', 'pdftotext', 'pdftoppm') }
if ($images.Count -gt 0) { $toolNeeds += @('tesseract') }
if ($pdfs.Count -gt 0) { $toolNeeds += @('pdfinfo', 'pdftotext', 'pdftoppm', 'tesseract') }
$explicitPaths = @{
    tesseract = $TesseractPath
    pdfinfo = $PdfInfoPath
    pdftotext = $PdfToTextPath
    pdftoppm = $PdfToPpmPath
}
$toolPaths = @{}
foreach ($toolName in @('tesseract', 'pdfinfo', 'pdftotext', 'pdftoppm')) {
    $toolPaths[$toolName] = Resolve-LocalTool -Name $toolName -ExplicitPath $explicitPaths[$toolName]
    if ($toolNeeds -contains $toolName) {
        if ([string]::IsNullOrWhiteSpace($toolPaths[$toolName])) {
            $errors.Add("Falta la dependencia local requerida: $toolName")
            Add-Check -Name $toolName -Status 'error' -Details 'Instálela por un canal aprobado o indique su ruta; el diagnóstico no descarga herramientas.'
        } else {
            Add-Check -Name $toolName -Status 'ok' -Details $toolPaths[$toolName]
        }
    } else {
        Add-Check -Name $toolName -Status 'not_required' -Details 'No se necesita para los tipos de archivo encontrados.'
    }
}

$availableLanguages = @()
if (($DependenciesOnly -or $images.Count -gt 0 -or $pdfs.Count -gt 0) -and -not [string]::IsNullOrWhiteSpace($toolPaths.tesseract)) {
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $languageOutput = @(& $toolPaths.tesseract --list-langs 2>&1)
        $languageExitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($languageExitCode -ne 0) {
        $errors.Add('Tesseract no pudo listar sus modelos de idioma.')
        Add-Check -Name 'ocr_languages' -Status 'error' -Details (($languageOutput | ForEach-Object { [string]$_ }) -join ' ')
    } else {
        foreach ($line in $languageOutput) {
            if ([string]$line -match '^\s*([A-Za-z0-9_]+)\s*$' -and $Matches[1] -ne 'List') { $availableLanguages += $Matches[1] }
        }
        $missingLanguages = @($OcrLanguages -split '\+' | Where-Object { $availableLanguages -notcontains $_ })
        if ($missingLanguages.Count -gt 0) {
            $errors.Add("Faltan modelos OCR: $($missingLanguages -join ', ')")
            Add-Check -Name 'ocr_languages' -Status 'error' -Details ("Disponibles: " + ($availableLanguages -join ', '))
        } else {
            Add-Check -Name 'ocr_languages' -Status 'ok' -Details ($availableLanguages -join ', ')
        }
    }
} elseif ($DependenciesOnly -or $images.Count -gt 0 -or $pdfs.Count -gt 0) {
    Add-Check -Name 'ocr_languages' -Status 'blocked' -Details 'No fue posible consultar los modelos OCR sin Tesseract.'
} else {
    Add-Check -Name 'ocr_languages' -Status 'not_required' -Details 'No se detectaron imágenes que requieran OCR.'
}

$indexDateText = ''
if ($null -ne $index) {
    $dateField = if ($index.PSObject.Properties.Name -contains 'updated_at_utc') { [string]$index.updated_at_utc } else { [string]$index.generated_at_utc }
    $parsedDate = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($dateField, [ref]$parsedDate)) {
        $ageDays = ([DateTimeOffset]::UtcNow - $parsedDate.ToUniversalTime()).TotalDays
        $indexDateText = ('{0:N1} días' -f $ageDays)
        if ($ageDays -gt $MaxAgeDays) {
            $warnings.Add("El índice tiene $indexDateText; el umbral configurado es $MaxAgeDays días.")
            Add-Check -Name 'index_age' -Status 'warning' -Details $indexDateText
        } else {
            Add-Check -Name 'index_age' -Status 'ok' -Details $indexDateText
        }
    } else {
        $warnings.Add('No se pudo determinar la fecha del índice.')
        Add-Check -Name 'index_age' -Status 'unknown' -Details $dateField
    }
}

[ordered]@{
    status = if ($errors.Count -gt 0) { 'attention_required' } else { 'ready' }
    index_path = $resolvedIndex
    source_root = $SourceRoot
    checks = $checks.ToArray()
    errors = $errors.ToArray()
    warnings = $warnings.ToArray()
    available_ocr_languages = $availableLanguages
    network_access = $false
    files_modified = $false
    index_age = $indexDateText
} | ConvertTo-Json -Depth 6
