[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)][ValidateSet('Vagrant', 'VirtualBox')][string]$Package,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9][A-Za-z0-9.+_-]{0,63}$')][string]$Version
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$status = (& (Join-Path $PSScriptRoot 'Test-LotoLabPrerequisites.ps1') | ConvertFrom-Json)
$item = if ($Package -eq 'Vagrant') { $status.vagrant } else { $status.virtualbox }
$id = if ($Package -eq 'Vagrant') { 'Hashicorp.Vagrant' } else { 'Oracle.VirtualBox' }
if ($item.found) {
    [ordered]@{ status = 'already_present'; package = $id; path = $item.path } | ConvertTo-Json
    return
}
if (-not $status.winget.found) { throw 'winget no está disponible. Instale o habilite App Installer mediante el procedimiento aprobado.' }
if ($PSCmdlet.ShouldProcess("$id $Version", 'Instalar mediante winget desde la fuente winget')) {
    $output = @(& $status.winget.path install --id $id --exact --source winget --version $Version --silent --disable-interactivity 2>&1)
    if ($LASTEXITCODE -ne 0) { throw ("winget no completó la instalación (código $LASTEXITCODE): " + ($output -join "`n")) }
    $updated = (& (Join-Path $PSScriptRoot 'Test-LotoLabPrerequisites.ps1') | ConvertFrom-Json)
    $installed = if ($Package -eq 'Vagrant') { $updated.vagrant } else { $updated.virtualbox }
    if (-not $installed.found) { throw 'winget terminó correctamente, pero no se encontró el ejecutable. Puede requerirse reiniciar o actualizar PATH; verifique antes de continuar.' }
    [ordered]@{ status = 'installed'; package = $id; version_requested = $Version; path = $installed.path; note = 'Verifique la versión y funcionamiento después de la instalación.' } | ConvertTo-Json
} elseif ($WhatIfPreference) {
    [ordered]@{ status = 'planned'; package = $id; version_requested = $Version; source = 'winget' } | ConvertTo-Json
}
