[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SourceRoot,

    [string]$OutputPath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$source = [IO.Path]::GetFullPath($SourceRoot).TrimEnd('\')
if (-not (Test-Path -LiteralPath $source -PathType Container)) {
    throw "No existe la carpeta document knowledge: $source"
}
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { throw 'Indica -OutputPath; LOCALAPPDATA no esta definido.' }
    $OutputPath = Join-Path $env:LOCALAPPDATA 'AgenteCiberseguridadLoto\document-catalog\inventory.json'
}

$packageRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..\..')).TrimEnd('\')
$target = [IO.Path]::GetFullPath($OutputPath)
if ($target.StartsWith($packageRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or $target -eq $packageRoot) {
    throw 'El inventario local no puede guardarse dentro del paquete publico.'
}
if ($target.StartsWith($source + '\', [StringComparison]::OrdinalIgnoreCase) -or $target -eq $source) {
    throw 'El inventario debe guardarse fuera de la carpeta fuente.'
}

$files = @(Get-ChildItem -LiteralPath $source -Recurse -File -Force |
    Where-Object { @($_.FullName.Substring($source.Length).Split([IO.Path]::DirectorySeparatorChar)) -notcontains '.git' } |
    Sort-Object FullName)

$records = @()
foreach ($file in $files) {
    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "No se permiten enlaces o reparse points: $($file.FullName)"
    }
    $relative = $file.FullName.Substring($source.Length).TrimStart('\').Replace('\', '/')
    $records += [ordered]@{
        path = $relative
        extension = $file.Extension.ToLowerInvariant()
        size_bytes = [int64]$file.Length
        sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
    }
}

$payload = [ordered]@{
    inventory_version = 1
    classification = 'Confidencial'
    source_contract = 'Carpeta document knowledge proporcionada localmente y autorizada por su propietario; el inventario no copia contenido.'
    generated_at = [DateTimeOffset]::UtcNow.ToString('o')
    file_count = $records.Count
    records = $records
    limitations = @(
        'El inventario registra metadatos y hashes, no el contenido de imágenes o PDF.',
        'La ausencia de licencia impide redistribuir las fuentes dentro del paquete.',
        'Los comandos deben confirmarse con la ayuda y versión instaladas.'
    )
}

$parent = Split-Path -Parent $target
if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
}
[IO.File]::WriteAllText($target, (($payload | ConvertTo-Json -Depth 6) + "`r`n"), (New-Object Text.UTF8Encoding($false)))

[pscustomobject]@{
    status = 'created'
    source = $source
    output = $target
    file_count = $records.Count
    content_copied = $false
    human_review_required = $true
} | ConvertTo-Json -Depth 4
