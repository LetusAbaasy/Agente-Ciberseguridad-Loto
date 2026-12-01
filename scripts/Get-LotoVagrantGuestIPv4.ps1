[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)][string]$Directory,
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')][string]$Machine,
    [string]$VagrantPath = '',
    [string]$VBoxManagePath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$pathRoot = [IO.Path]::GetPathRoot($Directory)
if (-not [IO.Path]::IsPathRooted($Directory) -or [string]::IsNullOrWhiteSpace($pathRoot) -or
    (($pathRoot.Length -lt 3 -or $pathRoot[1] -ne ':' -or $pathRoot[2] -notin @('\','/')) -and -not $pathRoot.StartsWith('\\'))) {
    throw 'La ruta del proyecto Vagrant debe ser absoluta.'
}
$directoryPath = [IO.Path]::GetFullPath($Directory)
if (-not (Test-Path -LiteralPath (Join-Path $directoryPath 'Vagrantfile') -PathType Leaf)) { throw 'No se encontró el Vagrantfile del proyecto.' }
$idPath = Join-Path $directoryPath ('.vagrant\machines\' + $Machine + '\virtualbox\id')
if (-not (Test-Path -LiteralPath $idPath -PathType Leaf)) { throw 'No se encontró una VM VirtualBox asociada a esa máquina Vagrant.' }
$id = [IO.File]::ReadAllText($idPath).Trim()
if ($id -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { throw 'El identificador de VM es inválido.' }
if (-not $VagrantPath) {
    $command = Get-Command vagrant.exe -ErrorAction SilentlyContinue
    if ($command) { $VagrantPath = $command.Source }
    elseif ($env:ProgramFiles) { $VagrantPath = Join-Path $env:ProgramFiles 'Vagrant\bin\vagrant.exe' }
}
if (-not $VBoxManagePath) {
    $command = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue
    if ($command) { $VBoxManagePath = $command.Source }
    elseif ($env:ProgramFiles) { $VBoxManagePath = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe' }
}
if (-not $VagrantPath -or -not (Test-Path -LiteralPath $VagrantPath -PathType Leaf)) { throw 'Vagrant no está disponible.' }
if (-not $VBoxManagePath -or -not (Test-Path -LiteralPath $VBoxManagePath -PathType Leaf)) { throw 'VBoxManage no está disponible.' }
$running = @(& $VBoxManagePath list runningvms)
if ($LASTEXITCODE -ne 0) { throw 'No fue posible consultar las VM activas.' }
$isRunning = $false
foreach ($line in $running) {
    if ($line -notmatch '^".*" \{([0-9a-fA-F-]+)\}$') { throw 'VirtualBox devolvió una lista de VM activas no reconocida.' }
    if ([string]::Equals($Matches[1], $id, [StringComparison]::OrdinalIgnoreCase)) { $isRunning = $true }
}
if (-not $isRunning) { throw 'La VM asociada no está activa; no se iniciará automáticamente.' }

if ($PSCmdlet.ShouldProcess("$Machine ($id)", 'Consultar IPv4 del invitado mediante Vagrant SSH')) {
    Push-Location -LiteralPath $directoryPath
    try {
        $previousErrorPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $output = @(& $VagrantPath ssh $Machine -c 'ip -4 -o addr show' 2>&1)
            $code = $LASTEXITCODE
        } finally { $ErrorActionPreference = $previousErrorPreference }
    } finally { Pop-Location }
    if ($code -ne 0) { throw "Falló la consulta Vagrant SSH (código $code); revise conexión, credenciales y compatibilidad del invitado." }
    $addresses = New-Object Collections.Generic.List[object]
    foreach ($line in $output) {
        if ($line -match '^\d+:\s+(\S+)\s+inet\s+(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})\s') {
            $interface = $Matches[1]
            $ip = $Matches[2]
            $prefix = [int]$Matches[3]
            $parsed = $null
            if (-not [Net.IPAddress]::TryParse($ip, [ref]$parsed) -or $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $prefix -gt 32) {
                throw 'El invitado devolvió una dirección IPv4 inválida.'
            }
            $addresses.Add([ordered]@{ interface = $interface; address = $parsed.ToString(); prefix = $prefix })
        }
    }
    if ($addresses.Count -eq 0) { throw 'El invitado no devolvió direcciones IPv4 reconocibles.' }
    [ordered]@{
        status = 'reported'
        machine = $Machine
        virtualbox_id = $id
        ipv4 = $addresses.ToArray()
        limitation = 'Direcciones declaradas por el invitado; no acreditan conectividad desde WSL ni alcance autorizado.'
    } | ConvertTo-Json -Depth 5
} elseif ($WhatIfPreference) {
    [ordered]@{ status = 'planned'; machine = $Machine; virtualbox_id = $id } | ConvertTo-Json
}
