[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Backup', 'Verify', 'Restore')]
    [string]$Mode,
    [Parameter(Mandatory = $true)]
    [string]$Source,
    [string]$Destination = '',
    [string]$AgePath = ''
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')
. (Join-Path $PSScriptRoot 'Loto.WorkspaceArchive.ps1')
if (-not [IO.Path]::IsPathRooted($Source)) { throw 'La fuente debe ser una ruta absoluta.' }
$sourcePath = [IO.Path]::GetFullPath($Source).TrimEnd('\')
if ($sourcePath.Length -le 2) { throw 'No se admite la raíz completa de una unidad.' }
Assert-SafePath -Path $sourcePath
if (-not $AgePath) {
    $command = Get-Command 'age.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $command) { throw 'No se encontró age.exe; instala la herramienta oficial antes de continuar.' }
    $AgePath = $command.Source
}
if (-not (Test-Path -LiteralPath $AgePath -PathType Leaf)) { throw 'No se encontró age.exe en la ruta indicada.' }
if ($Mode -eq 'Backup') {
    if (-not (Test-Path -LiteralPath $sourcePath -PathType Container)) { throw 'El espacio no existe.' }
    if (-not $Destination -or -not [IO.Path]::IsPathRooted($Destination)) { throw 'Indica la ruta absoluta de un archivo nuevo para el respaldo cifrado.' }
    $output = [IO.Path]::GetFullPath($Destination)
    Assert-SafePath -Path $output
    if (-not (Test-Path -LiteralPath (Split-Path -Parent $output) -PathType Container)) { throw 'La carpeta del respaldo no existe.' }
    $written = Write-LotoAgeArchive -Age $AgePath -Root $sourcePath -OutputPath $output
    $encryptedHash = (Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash
    try { $verified = Read-LotoAgeArchive -Age $AgePath -Source $output }
    catch { throw "El archivo cifrado se conservó en $output, pero no se verificó: $($_.Exception.Message)" }
    if ($verified.entries -ne $written.entries -or $verified.files -ne $written.files -or $verified.bytes -ne $written.bytes -or (Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash -ne $encryptedHash) {
        throw "El respaldo $output no superó la verificación."
    }
    [ordered]@{ status = 'backed_up_and_verified'; backup = $output; sha256 = $encryptedHash; entries = $written.entries; files = $written.files; bytes = $written.bytes; format = 'age+loto-archive-001'; verification = 'decrypted_stream_and_hashes' } | ConvertTo-Json
    return
}
if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) { throw 'El respaldo cifrado no existe.' }
if ($Mode -eq 'Restore') {
    if (-not $Destination -or -not [IO.Path]::IsPathRooted($Destination)) { throw 'Indica una carpeta nueva para restaurar.' }
    $dest = [IO.Path]::GetFullPath($Destination).TrimEnd('\')
    Assert-SafePath -Path $dest
    if (Test-Path -LiteralPath $dest) { throw 'El destino de restauración ya existe.' }
    $parent = Split-Path -Parent $dest
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'La carpeta padre de restauración no existe.' }
}
$before = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash
$verified = Read-LotoAgeArchive -Age $AgePath -Source $sourcePath
if ((Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash -ne $before) { throw 'El respaldo cambió durante la verificación.' }
if ($Mode -eq 'Verify') {
    [ordered]@{ status = 'verified'; backup = $sourcePath; sha256 = $before; entries = $verified.entries; files = $verified.files; bytes = $verified.bytes } | ConvertTo-Json
    return
}
$drive = New-Object IO.DriveInfo([IO.Path]::GetPathRoot($parent))
if ($drive.AvailableFreeSpace -lt $verified.bytes) { throw 'No hay espacio suficiente para restaurar el respaldo.' }
$stage = Join-Path $parent ('.loto-restore-' + [Guid]::NewGuid().ToString('N'))
$security = New-Object Security.AccessControl.DirectorySecurity
$security.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
$security.SetAccessRuleProtection($true, $false)
$inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User, (New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))) {
    $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inherit, 'None', 'Allow')))
}
[void][IO.Directory]::CreateDirectory($stage, $security)
$moved = $false
try {
    $restored = Read-LotoAgeArchive -Age $AgePath -Source $sourcePath -RestoreRoot $stage
    if ($restored.entries -ne $verified.entries -or $restored.files -ne $verified.files -or $restored.bytes -ne $verified.bytes -or
        (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash -ne $before) { throw 'El respaldo cambió durante la restauración.' }
    [IO.Directory]::Move($stage, $dest)
    $moved = $true
} finally {
    if (-not $moved -and (Test-Path -LiteralPath $stage -PathType Container)) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
[ordered]@{ status = 'restored'; destination = $dest; source_sha256 = $before; entries = $restored.entries; files = $restored.files; bytes = $restored.bytes } | ConvertTo-Json
