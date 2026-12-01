[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][string]$Directory,
    [Parameter(Mandatory = $true)][string]$SpecPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
foreach ($path in @($Directory, $SpecPath)) {
    $pathRoot = [IO.Path]::GetPathRoot($path)
    if (-not [IO.Path]::IsPathRooted($path) -or [string]::IsNullOrWhiteSpace($pathRoot) -or
        (($pathRoot.Length -lt 3 -or $pathRoot[1] -ne ':' -or $pathRoot[2] -notin @('\','/')) -and -not $pathRoot.StartsWith('\\'))) {
        throw 'Las rutas deben ser absolutas.'
    }
}
$directoryPath = [IO.Path]::GetFullPath($Directory)
if ($directoryPath -ne [IO.Path]::GetPathRoot($directoryPath)) { $directoryPath = $directoryPath.TrimEnd('\') }
$packageRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd('\')
$localRoot = Join-Path $packageRoot '.loto-local'
if ($directoryPath.Equals($packageRoot, [StringComparison]::OrdinalIgnoreCase) -or
    ($directoryPath.StartsWith($packageRoot + '\', [StringComparison]::OrdinalIgnoreCase) -and
     -not ($directoryPath.Equals($localRoot, [StringComparison]::OrdinalIgnoreCase) -or $directoryPath.StartsWith($localRoot + '\', [StringComparison]::OrdinalIgnoreCase)))) {
    throw 'Dentro del paquete, el laboratorio debe estar bajo .loto-local.'
}
if (-not (Test-Path -LiteralPath $SpecPath -PathType Leaf)) { throw 'No existe la especificación del laboratorio.' }
try { $spec = [IO.File]::ReadAllText($SpecPath) | ConvertFrom-Json } catch { throw 'La especificación no contiene JSON válido.' }
if ($null -eq $spec -or $null -eq $spec.PSObject.Properties['machines'] -or $spec.machines -isnot [array] -or $spec.machines.Count -lt 1 -or $spec.machines.Count -gt 10) { throw 'Se requieren entre una y diez máquinas.' }
$names = @{}
$lines = New-Object Collections.Generic.List[string]
$lines.Add('Vagrant.configure("2") do |config|')
$lines.Add('  config.vm.synced_folder ".", "/vagrant", disabled: true')
$lines.Add('  config.vm.box_check_update = false')
foreach ($machine in $spec.machines) {
    foreach ($property in @('name', 'box', 'box_version', 'os', 'memory_mb', 'cpus')) {
        if ($null -eq $machine.PSObject.Properties[$property]) { throw "Falta el campo $property." }
    }
    if ($machine.name -isnot [string] -or $machine.name -cnotmatch '^[a-z][a-z0-9-]{0,30}$') { throw 'Nombre de máquina inválido.' }
    if ($names.ContainsKey($machine.name)) { throw 'Los nombres de máquina deben ser únicos.' }
    $names[$machine.name] = $true
    if ($machine.box -isnot [string] -or $machine.box -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$') { throw 'Use un nombre de box namespace/nombre válido.' }
    if ($machine.box_version -isnot [string] -or $machine.box_version -cnotmatch '^[0-9][A-Za-z0-9_.-]{0,63}$') { throw 'Indique una versión exacta de la box.' }
    if ($machine.os -cnotin @('ubuntu', 'windows')) { throw 'El sistema debe ser ubuntu o windows.' }
    if ($machine.memory_mb -isnot [int] -and $machine.memory_mb -isnot [long]) { throw 'memory_mb debe ser entero.' }
    if ($machine.cpus -isnot [int] -and $machine.cpus -isnot [long]) { throw 'cpus debe ser entero.' }
    if ($machine.memory_mb -lt 512 -or $machine.memory_mb -gt 65536 -or $machine.cpus -lt 1 -or $machine.cpus -gt 32) { throw 'Memoria o CPU fuera de los límites admitidos.' }
    $lines.Add(('  config.vm.define "{0}" do |vm|' -f $machine.name))
    $lines.Add(('    vm.vm.box = "{0}"' -f $machine.box))
    $lines.Add(('    vm.vm.box_version = "{0}"' -f $machine.box_version))
    if ($machine.os -eq 'windows') { $lines.Add('    vm.vm.communicator = "winrm"') }
    $lines.Add('    vm.vm.provider "virtualbox" do |vb|')
    $lines.Add(('      vb.memory = {0}' -f $machine.memory_mb))
    $lines.Add(('      vb.cpus = {0}' -f $machine.cpus))
    $lines.Add('    end')
    $lines.Add('  end')
}
$lines.Add('end')
$target = Join-Path $directoryPath 'Vagrantfile'
$current = $directoryPath
while ($current) {
    if (Test-Path -LiteralPath $current) {
        $item = Get-Item -LiteralPath $current -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $item.PSIsContainer) { throw "Directorio no válido: $current" }
    }
    $parent = [IO.Directory]::GetParent($current)
    if ($null -eq $parent) { break }
    $current = $parent.FullName
}
if (Test-Path -LiteralPath $target) { throw 'Ya existe un Vagrantfile; no se sobrescribirá.' }
if ((Test-Path -LiteralPath $directoryPath) -and @(Get-ChildItem -LiteralPath $directoryPath -Force).Count -gt 0) { throw 'La carpeta del laboratorio debe estar vacía.' }
if ($PSCmdlet.ShouldProcess($directoryPath, 'Crear configuración del laboratorio')) {
    if (-not (Test-Path -LiteralPath $directoryPath)) { New-Item -ItemType Directory -Path $directoryPath -Force | Out-Null }
    [IO.File]::WriteAllText($target, (($lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
}
[ordered]@{
    status = if ($WhatIfPreference) { 'planned' } else { 'created' }
    vagrantfile = $target
    machines = $spec.machines.Count
    note = 'Solo se creó configuración: no se descargaron boxes ni se iniciaron VM. La NAT de VirtualBox no garantiza conectividad WSL.'
} | ConvertTo-Json
