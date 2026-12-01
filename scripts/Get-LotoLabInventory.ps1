[CmdletBinding()]
param(
    [string]$Directory = '',
    [string]$VBoxManagePath = '',
    [string]$VagrantPath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $VBoxManagePath) {
    $command = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue
    if ($command) { $VBoxManagePath = $command.Source }
    elseif ($env:ProgramFiles) { $VBoxManagePath = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe' }
}
if (-not $VagrantPath) {
    $command = Get-Command vagrant.exe -ErrorAction SilentlyContinue
    if ($command) { $VagrantPath = $command.Source }
    elseif ($env:ProgramFiles) { $VagrantPath = Join-Path $env:ProgramFiles 'Vagrant\bin\vagrant.exe' }
}
if (-not $VBoxManagePath -or -not (Test-Path -LiteralPath $VBoxManagePath -PathType Leaf)) { throw 'VBoxManage no está disponible; indique su ruta.' }
if (-not $VagrantPath -or -not (Test-Path -LiteralPath $VagrantPath -PathType Leaf)) { throw 'Vagrant no está disponible; indique su ruta.' }
if ($Directory -and -not (Test-Path -LiteralPath $Directory -PathType Container)) { throw "La carpeta indicada no existe: $Directory" }

$registered = @(& $VBoxManagePath list vms)
if ($LASTEXITCODE -ne 0) { throw 'No fue posible consultar las máquinas registradas en VirtualBox.' }
$running = @(& $VBoxManagePath list runningvms)
if ($LASTEXITCODE -ne 0) { throw 'No fue posible consultar las máquinas activas en VirtualBox.' }
$runningIds = @{}
foreach ($line in $running) {
    if ($line -match '\{([0-9a-fA-F-]+)\}$') { $runningIds[$Matches[1].ToLowerInvariant()] = $true }
    else { throw "Respuesta inesperada de VirtualBox: $line" }
}
$machines = foreach ($line in $registered) {
    if ($line -notmatch '^"(.*)" \{([0-9a-fA-F-]+)\}$') { throw "Respuesta inesperada de VirtualBox: $line" }
    $name = $Matches[1]
    $id = $Matches[2].ToLowerInvariant()
    $isRunning = $runningIds.ContainsKey($id)
    $addresses = New-Object Collections.Generic.List[string]
    $ipStatus = 'not_running'
    $ipError = $null
    if ($isRunning) {
        $previousErrorPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $properties = @(& $VBoxManagePath guestproperty enumerate $id --old-format '/VirtualBox/GuestInfo/Net/*/V4/IP' 2>&1)
            $code = $LASTEXITCODE
        } finally { $ErrorActionPreference = $previousErrorPreference }
        if ($code -ne 0) {
            $ipStatus = 'query_failed'
            $ipError = "VBoxManage guestproperty terminó con código $code."
        } else {
            $ipStatus = 'unavailable'
            foreach ($property in $properties) {
                if ($property -eq 'No properties found.') { continue }
                if ($property -notmatch '^Name:\s*/VirtualBox/GuestInfo/Net/\d+/V4/IP,\s*value:\s*([^,]*),') {
                    $ipStatus = 'query_failed'
                    $ipError = 'Formato de propiedad de red no reconocido.'
                    break
                }
                $address = $null
                $value = $Matches[1].Trim()
                if (-not [Net.IPAddress]::TryParse($value, [ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
                    $ipStatus = 'query_failed'
                    $ipError = 'La propiedad de red no contiene una dirección IPv4 válida.'
                    break
                }
                if ($address.ToString() -ne '0.0.0.0' -and -not $addresses.Contains($address.ToString())) { $addresses.Add($address.ToString()) }
            }
            if ($ipStatus -ne 'query_failed' -and $addresses.Count -gt 0) { $ipStatus = 'reported' }
        }
    }
    [ordered]@{
        name = $name
        id = $id
        running = $isRunning
        ipv4 = @($addresses)
        ipv4_status = $ipStatus
        ipv4_error = $ipError
    }
}

$empty = Join-Path ([IO.Path]::GetTempPath()) ('loto-vagrant-inventory-' + [Guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $empty | Out-Null
    Push-Location -LiteralPath $empty
    try { $boxes = @(& $VagrantPath box list); $code = $LASTEXITCODE } finally { Pop-Location }
    if ($code -ne 0) { throw 'No fue posible consultar las boxes locales de Vagrant.' }
} finally {
    if (Test-Path -LiteralPath $empty) { Remove-Item -LiteralPath $empty -Force }
}
$directories = @()
if ($Directory) {
    $base = [IO.Path]::GetFullPath($Directory)
    if (Test-Path -LiteralPath (Join-Path $base 'Vagrantfile') -PathType Leaf) { $directories += $base }
    foreach ($item in @(Get-ChildItem -LiteralPath $base -Directory -Force)) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
            (Test-Path -LiteralPath (Join-Path $item.FullName 'Vagrantfile') -PathType Leaf)) { $directories += $item.FullName }
    }
}
[ordered]@{
    status = 'inventoried'
    virtualbox_machines = @($machines)
    local_boxes = @($boxes)
    vagrant_directories = @($directories)
    limitations = 'IPv4 declaradas por propiedades del invitado pueden requerir Guest Additions y no demuestran conectividad. No se consultan IPv6 ni IP antiguas de VM apagadas. Solo se listan VM registradas, boxes locales y Vagrantfile en la carpeta y sus hijos directos.'
} | ConvertTo-Json -Depth 5
