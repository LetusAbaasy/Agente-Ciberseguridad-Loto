[CmdletBinding()]
param(
    [string]$VagrantPath = '',
    [string]$VBoxManagePath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
function Resolve-ProvidedExecutable([string]$Path, [string]$Name) {
    $pathRoot = [IO.Path]::GetPathRoot($Path)
    if (-not [IO.Path]::IsPathRooted($Path) -or [string]::IsNullOrWhiteSpace($pathRoot) -or
        (($pathRoot.Length -lt 3 -or $pathRoot[1] -ne ':' -or $pathRoot[2] -notin @('\','/')) -and -not $pathRoot.StartsWith('\\'))) {
        throw "Indique una ruta absoluta de Windows para $Name."
    }
    $full = [IO.Path]::GetFullPath($Path)
    if (Test-Path -LiteralPath $full -PathType Container) { $full = Join-Path $full $Name }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw "No se encontró $Name en la ruta indicada: $Path" }
    return $full
}
$vagrant = if (-not $VagrantPath) { Get-Command vagrant.exe -ErrorAction SilentlyContinue }
$virtualbox = if (-not $VBoxManagePath) { Get-Command VBoxManage.exe -ErrorAction SilentlyContinue }
$winget = Get-Command winget.exe -ErrorAction SilentlyContinue
$vagrantPath = if ($VagrantPath) { Resolve-ProvidedExecutable $VagrantPath 'vagrant.exe' } elseif ($vagrant) { $vagrant.Source } elseif ($env:ProgramFiles) { Join-Path $env:ProgramFiles 'Vagrant\bin\vagrant.exe' } else { '' }
$virtualboxPath = if ($VBoxManagePath) { Resolve-ProvidedExecutable $VBoxManagePath 'VBoxManage.exe' } elseif ($virtualbox) { $virtualbox.Source } elseif ($env:ProgramFiles) { Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe' } else { '' }
$vagrantFound = $vagrantPath -and (Test-Path -LiteralPath $vagrantPath -PathType Leaf)
$virtualboxFound = $virtualboxPath -and (Test-Path -LiteralPath $virtualboxPath -PathType Leaf)
[ordered]@{
    status = 'checked'
    vagrant = [ordered]@{ found = [bool]$vagrantFound; path = if ($vagrantFound) { $vagrantPath } else { $null } }
    virtualbox = [ordered]@{ found = [bool]$virtualboxFound; path = if ($virtualboxFound) { $virtualboxPath } else { $null } }
    winget = [ordered]@{ found = [bool]$winget; path = if ($winget) { $winget.Source } else { $null } }
    limitation = 'Comprueba las rutas indicadas, PATH y ubicaciones habituales; no instala ni verifica funcionamiento. Las carpetas indicadas se consultan sin recursión.'
} | ConvertTo-Json -Depth 4
