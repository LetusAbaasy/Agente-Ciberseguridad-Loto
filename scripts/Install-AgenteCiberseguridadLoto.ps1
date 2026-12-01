[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$Workspace,

    [switch]$Force
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $packageRoot = Split-Path -Parent $PSScriptRoot
} elseif (Test-Path (Join-Path $PWD.Path '.github')) {
    $packageRoot = $PWD.Path
} elseif (Test-Path (Join-Path $PWD.Path '..\.github')) {
    $packageRoot = [IO.Path]::GetFullPath((Join-Path $PWD.Path '..'))
} else {
    $packageRoot = $PWD.Path
}
$packageRoot = [IO.Path]::GetFullPath($packageRoot).TrimEnd('\')
$source = Join-Path $packageRoot '.github'
foreach ($name in @('.github','governance','docs','scripts')) {
    if (-not (Test-Path -LiteralPath (Join-Path $packageRoot $name) -PathType Container)) {
        throw "Falta la carpeta del paquete: $name"
    }
}
foreach ($name in @('README.md','assessment.json','LICENSE','NOTICE','CITATION.cff','CONTRIBUTING.md','MANIFEST.sha256.json','.gitignore')) {
    if (-not (Test-Path -LiteralPath (Join-Path $packageRoot $name) -PathType Leaf)) {
        throw "Falta el archivo del paquete: $name"
    }
}

$workspacePath = [IO.Path]::GetFullPath($Workspace)
if ($workspacePath -ne [IO.Path]::GetPathRoot($workspacePath)) { $workspacePath = $workspacePath.TrimEnd('\') }
if (-not (Test-Path -LiteralPath $workspacePath -PathType Container)) {
    throw "El workspace destino no existe o no es una carpeta: $workspacePath"
}

$destination = Join-Path $workspacePath '.github'
$sourceFull = [IO.Path]::GetFullPath($source).TrimEnd('\')
$destinationFull = [IO.Path]::GetFullPath($destination).TrimEnd('\')
if ($destinationFull -eq $sourceFull -or $destinationFull.StartsWith($packageRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or
    $packageRoot.StartsWith($destinationFull + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'El destino no puede estar dentro del paquete fuente ni contenerlo.'
}

$runtimeDestination = Join-Path $destinationFull 'loto'
$packageFiles = New-Object Collections.Generic.List[object]
foreach ($name in @('.github','governance','docs','scripts')) {
    $directory = Join-Path $packageRoot $name
    foreach ($item in @(Get-ChildItem -LiteralPath $directory -Recurse -Force)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "El paquete no puede incluir enlaces o reparse points: $($item.FullName)"
        }
        if (-not $item.PSIsContainer) { $packageFiles.Add($item) }
    }
}
foreach ($name in @('README.md','assessment.json','LICENSE','NOTICE','CITATION.cff','CONTRIBUTING.md','MANIFEST.sha256.json','.gitignore')) {
    $packageFiles.Add((Get-Item -LiteralPath (Join-Path $packageRoot $name)))
}
$sourceFiles = @($packageFiles | Where-Object { $_.FullName.StartsWith($sourceFull + '\', [StringComparison]::OrdinalIgnoreCase) })
$copies = New-Object Collections.Generic.List[object]
foreach ($file in $packageFiles) {
    $relative = $file.FullName.Substring($packageRoot.Length).TrimStart('\')
    $copies.Add([pscustomobject]@{ Source = $file.FullName; Target = (Join-Path $runtimeDestination $relative); RewriteAgentLinks = $false })
}
foreach ($file in $sourceFiles) {
    $relative = $file.FullName.Substring($sourceFull.Length).TrimStart('\')
    $copies.Add([pscustomobject]@{ Source = $file.FullName; Target = (Join-Path $destinationFull $relative); RewriteAgentLinks = ($relative -eq 'agents\agente-ciberseguridad-loto.agent.md') })
}

$conflicts = @()
foreach ($copy in $copies) {
    $current = $copy.Target
    while ($current -and $current.Length -ge $workspacePath.Length) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "El destino atraviesa un enlace o reparse point: $current" }
            if ($current -ne $copy.Target -and -not $item.PSIsContainer) { throw "Un archivo impide crear la ruta de destino: $current" }
            if ($current -eq $copy.Target -and $item.PSIsContainer) { throw "Una carpeta ocupa la ruta de archivo destino: $current" }
        }
        if ($current -eq $workspacePath) { break }
        $current = Split-Path -Parent $current
    }
    if (Test-Path -LiteralPath $copy.Target) { $conflicts += $copy.Target }
}

if ($conflicts.Count -gt 0 -and -not $Force) {
    $message = "Instalación cancelada: existen $($conflicts.Count) archivos destino. No se sobrescribió nada.`n" + ($conflicts -join "`n")
    throw $message
}

if ($PSCmdlet.ShouldProcess($destination, 'Instalar agentes y paquete autocontenido Agente Ciberseguridad Loto')) {
    foreach ($copy in $copies) {
        $targetDirectory = Split-Path -Parent $copy.Target
        if (-not (Test-Path -LiteralPath $targetDirectory)) {
            New-Item -ItemType Directory -Path $targetDirectory -Force | Out-Null
        }
        if ($copy.RewriteAgentLinks) {
            $content = [IO.File]::ReadAllText($copy.Source)
            $content = $content.Replace('../../governance/', '../loto/governance/').Replace('../../docs/', '../loto/docs/')
            [IO.File]::WriteAllText($copy.Target, $content, (New-Object Text.UTF8Encoding($false)))
        } else {
            Copy-Item -LiteralPath $copy.Source -Destination $copy.Target -Force:$Force
        }
    }
}

[pscustomobject]@{
    Status = if ($WhatIfPreference) { 'planned' } else { 'installed' }
    Source = $sourceFull
    Destination = $destinationFull
    RuntimeRoot = $runtimeDestination
    Files = $copies.Count
    OverwriteEnabled = [bool]$Force
    HumanReviewRequired = $true
} | ConvertTo-Json -Depth 4
