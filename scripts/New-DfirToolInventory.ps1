[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][string[]]$Paths,
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [ValidateRange(0, 128)][int]$MaxDepth = 3,
    [ValidateRange(1, 500000)][int]$MaxFiles = 10000,
    [switch]$ReadVersion,
    [switch]$ComputeHash
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
function Assert-AbsolutePath([string]$Path) {
    $pathRoot = [IO.Path]::GetPathRoot($Path)
    if (-not [IO.Path]::IsPathRooted($Path) -or [string]::IsNullOrWhiteSpace($pathRoot) -or
        (($pathRoot.Length -lt 3 -or $pathRoot[1] -ne ':' -or $pathRoot[2] -notin @('\','/')) -and -not $pathRoot.StartsWith('\\'))) {
        throw 'Las rutas deben ser absolutas.'
    }
}
Assert-AbsolutePath $OutputPath
$output = [IO.Path]::GetFullPath($OutputPath)
$root = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd('\')
$local = Join-Path $root '.loto-local'
if ($output.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) -and -not $output.StartsWith($local + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'La salida debe estar fuera del paquete o dentro de .loto-local.'
}
if (Test-Path -LiteralPath $output) { throw 'El inventario ya existe; indique una ruta nueva.' }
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
$sources = New-Object Collections.Generic.List[string]
foreach ($path in $Paths) {
    Assert-AbsolutePath $path
    $full = [IO.Path]::GetFullPath($path)
    if (-not (Test-Path -LiteralPath $full)) { throw "No existe la ruta de herramientas: $full" }
    $item = Get-Item -LiteralPath $full -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "No se admiten enlaces: $full" }
    $ancestor = [IO.Directory]::GetParent($full)
    while ($null -ne $ancestor) {
        $parentItem = Get-Item -LiteralPath $ancestor.FullName -Force
        if ($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "No se admiten rutas con enlaces: $full" }
        $ancestor = $ancestor.Parent
    }
    if ($item.PSIsContainer -and $output.StartsWith($full.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'El inventario no puede guardarse dentro de una carpeta inspeccionada.' }
    $sources.Add($full)
}
if (-not $PSCmdlet.ShouldProcess($output, 'Crear inventario local de herramientas')) {
    if ($WhatIfPreference) { [ordered]@{ status = 'planned'; output = $output } | ConvertTo-Json }
    return
}
$items = New-Object Collections.Generic.List[object]
$issues = New-Object Collections.Generic.List[string]
$seen = @{}
$seenDirs = @{}
$directoriesRead = 0
$truncated = $false
$extensions = @('.exe','.msi','.msp','.msix','.appx','.dll','.bat','.cmd','.ps1','.py','.jar','.apk','.deb','.rpm','.zip','.7z','.rar','.tar','.gz','.bz2','.xz')
$archiveExtensions = @('.zip','.7z','.rar','.tar','.gz','.bz2','.xz')
foreach ($source in $sources) {
    $queue = New-Object Collections.Queue
    $queue.Enqueue(@{ Path = $source; Depth = 0 })
    while ($queue.Count -gt 0) {
        $node = $queue.Dequeue()
        try { $item = Get-Item -LiteralPath $node.Path -Force -ErrorAction Stop }
        catch { $issues.Add("No se pudo leer $($node.Path): $($_.Exception.Message)"); continue }
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $issues.Add("Enlace omitido: $($item.FullName)"); continue }
        if ($item.PSIsContainer) {
            $dirKey = $item.FullName.TrimEnd('\').ToLowerInvariant()
            if ($seenDirs.ContainsKey($dirKey)) { continue }
            $seenDirs[$dirKey] = $true
            $directoriesRead++
            if (($directoriesRead % 1000) -eq 0) { Write-Verbose "Directorios visitados: $directoriesRead; candidatos: $($items.Count)." }
            try { $children = @(Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop) }
            catch { $issues.Add("No se pudo listar $($item.FullName): $($_.Exception.Message)"); continue }
            foreach ($child in $children) {
                if ($child.PSIsContainer -and $node.Depth -ge $MaxDepth) {
                    $issues.Add("Directorio omitido por profundidad: $($child.FullName)")
                } else {
                    $queue.Enqueue(@{ Path = $child.FullName; Depth = $node.Depth + 1 })
                }
            }
            continue
        }
        $extension = $item.Extension.ToLowerInvariant()
        if ($extension -notin $extensions) { continue }
        $key = $item.FullName.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        if ($items.Count -ge $MaxFiles) { $truncated = $true; break }
        $version = $null
        $hash = $null
        if ($ReadVersion -and $extension -in @('.exe','.dll')) {
            try { $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($item.FullName).FileVersion }
            catch { $issues.Add("No se pudo leer versión de $($item.FullName): $($_.Exception.Message)") }
        }
        if ($ComputeHash) {
            try { $hash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256 -ErrorAction Stop).Hash }
            catch { $issues.Add("No se pudo calcular SHA-256 de $($item.FullName): $($_.Exception.Message)") }
        }
        $items.Add([ordered]@{ path = $item.FullName; kind = if ($extension -in $archiveExtensions) { 'archive' } else { 'software_candidate' }; extension = $extension; size_bytes = $item.Length; modified_utc = $item.LastWriteTimeUtc.ToString('o'); file_version = $version; sha256 = $hash })
    }
    if ($truncated) { break }
}
if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
$inventory = [ordered]@{
    status = if ($truncated -or $issues.Count -gt 0) { 'partial' } else { 'inventoried' }
    generated_utc = [DateTimeOffset]::UtcNow.ToString('o')
    sources = $sources.ToArray()
    max_depth = $MaxDepth
    max_files = $MaxFiles
    directories_read = $directoriesRead
    truncated = $truncated
    versions_requested = [bool]$ReadVersion
    hashes_requested = [bool]$ComputeHash
    items = $items.ToArray()
    issues = $issues.ToArray()
    limitation = 'Selección por extensión: puede incluir archivos no forenses u omitir software; no se ejecuta, extrae ni verifica su licencia, firma o funcionamiento. Versiones y hashes son opcionales.'
}
$json = $inventory | ConvertTo-Json -Depth 6
$stream = [IO.File]::Open($output, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try {
    $writer = New-Object IO.StreamWriter($stream, (New-Object Text.UTF8Encoding($false)))
    try { $writer.Write($json + "`r`n") } finally { $writer.Dispose() }
} finally { $stream.Dispose() }
[ordered]@{ status = $inventory.status; output = $output; count = $items.Count; truncated = $truncated; issues = $issues.ToArray() } | ConvertTo-Json -Depth 4
