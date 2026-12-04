[CmdletBinding()]
param(
    [string]$Root = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$rootPath = [IO.Path]::GetFullPath($Root)
$sync = Join-Path $rootPath 'scripts\Sync-LotoClineRules.ps1'
$parity = Join-Path $rootPath 'scripts\Test-LotoClineSync.ps1'
$manifest = Join-Path $rootPath 'scripts\Update-Manifest.ps1'
foreach ($path in @($sync, $parity, $manifest)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Falta el script requerido: $path" }
}

& $sync -Root $rootPath
if ($LASTEXITCODE -ne 0) { throw 'La sincronización .github -> .clinerules falló; commit bloqueado.' }
& $parity -Root $rootPath
if ($LASTEXITCODE -ne 0) { throw 'La paridad de reglas falló; commit bloqueado.' }
& $manifest -Mode Verify -Root $rootPath
if ($LASTEXITCODE -ne 0) { throw 'El manifiesto no coincide. Ejecute Update-Manifest.ps1 -Mode Create y revise los cambios antes del commit.' }
Write-Output 'Loto pre-commit: sincronización, paridad y manifiesto verificados.'
