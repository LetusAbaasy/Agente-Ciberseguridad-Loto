[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Backup', 'Restore')]
    [string]$Mode,
    [Parameter(Mandatory = $true)]
    [string]$Source,
    [string]$Destination = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')
Add-Type -AssemblyName System.Security
Add-Type -AssemblyName System.IO.Compression

$limit = 64MB
$entropy = [Text.Encoding]::UTF8.GetBytes('AgenteCiberseguridadLoto/evidence-backup/v1')
$sourcePath = [IO.Path]::GetFullPath($Source).TrimEnd('\')
Assert-SafePath -Path $sourcePath

function New-PrivateDirectory {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) { throw "El destino ya existe: $Path" }
    Assert-SafePath -Path (Split-Path -Parent $Path)
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User, (New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inherit, 'None', 'Allow')
        $security.AddAccessRule($rule)
    }
    [void][IO.Directory]::CreateDirectory($Path)
    Set-Acl -LiteralPath $Path -AclObject $security
}

function Get-RelativeName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name.Contains('\') -or
        $Name.Contains(':') -or $Name.StartsWith('/') -or
        @($Name -split '/') -contains '..' -or @($Name -split '/') -contains '.' -or
        @($Name -split '/') -contains '') { throw 'El respaldo contiene una ruta no válida.' }
    return $Name
}

if ($Mode -eq 'Backup') {
    if (-not (Test-Path -LiteralPath $sourcePath -PathType Container)) { throw 'La carpeta de evidencia no existe.' }
    if ([string]::IsNullOrWhiteSpace($Destination)) {
        if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { throw 'Indica un destino local para el respaldo.' }
        $Destination = Join-Path $env:LOCALAPPDATA 'AgenteCiberseguridadLoto\evidence-backups'
    }
    $backupRoot = [IO.Path]::GetFullPath($Destination).TrimEnd('\')
    if ($backupRoot.Equals($sourcePath, [StringComparison]::OrdinalIgnoreCase) -or
        $backupRoot.StartsWith($sourcePath + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'El respaldo debe estar fuera de la fuente.' }
    Assert-SafePath -Path $backupRoot
    $files = @(Get-SafeTreeItem -Root $sourcePath | Where-Object { -not $_.PSIsContainer } | Sort-Object FullName)
    if ($files.Count -eq 0 -or $files.Count -gt 2048) { throw 'El expediente debe contener entre 1 y 2048 archivos.' }
    if (($files | Measure-Object -Property Length -Sum).Sum -gt $limit) { throw 'El expediente supera el límite de respaldo local de 64 MiB.' }
    $entries = New-Object Collections.Generic.List[object]
    $memory = New-Object IO.MemoryStream
    try {
        $zip = New-Object IO.Compression.ZipArchive($memory, [IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            foreach ($file in $files) {
                $relative = Get-RelativeName ($file.FullName.Substring($sourcePath.Length).TrimStart('\').Replace('\', '/'))
                if ($relative -eq '__loto_backup_manifest.json') { throw 'El expediente contiene un nombre reservado.' }
                $before = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
                $bytes = [IO.File]::ReadAllBytes($file.FullName)
                $after = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $copied = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') } finally { $sha.Dispose() }
                if ($before -ne $after -or $before -ne $copied) { throw "La fuente cambió durante el respaldo: $relative" }
                $entry = $zip.CreateEntry($relative)
                $stream = $entry.Open()
                try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
                $entries.Add([pscustomobject]@{ path = $relative; size = $bytes.Length; sha256 = $before })
            }
            $manifest = [ordered]@{ version = '1.0'; files = $entries.ToArray() } | ConvertTo-Json -Depth 4 -Compress
            $manifestBytes = [Text.Encoding]::UTF8.GetBytes($manifest)
            $stream = $zip.CreateEntry('__loto_backup_manifest.json').Open()
            try { $stream.Write($manifestBytes, 0, $manifestBytes.Length) } finally { $stream.Dispose() }
        } finally { $zip.Dispose() }
        $current = @(Get-SafeTreeItem -Root $sourcePath | Where-Object { -not $_.PSIsContainer })
        if ($current.Count -ne $files.Count) { throw 'El expediente cambió durante el respaldo.' }
        foreach ($entry in $entries) {
            $path = Join-Path $sourcePath ($entry.path.Replace('/', '\'))
            Assert-SafePath -Path $path
            if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $entry.sha256) {
                throw "El expediente cambió durante el respaldo: $($entry.path)"
            }
        }
        $encrypted = [Security.Cryptography.ProtectedData]::Protect($memory.ToArray(), $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    } finally { $memory.Dispose() }
    if (-not (Test-Path -LiteralPath $backupRoot)) { [void][IO.Directory]::CreateDirectory($backupRoot) }
    $caseDir = Join-Path $backupRoot ([guid]::NewGuid().ToString('N'))
    New-PrivateDirectory -Path $caseDir
    $backupPath = Join-Path $caseDir 'evidence.dpapi'
    [IO.File]::WriteAllBytes($backupPath, $encrypted)
    [ordered]@{ status = 'backed_up'; backup = $backupPath; sha256 = (Get-FileHash -LiteralPath $backupPath -Algorithm SHA256).Hash; file_count = $files.Count; protection = 'DPAPI_CurrentUser'; portable_recovery = $false } | ConvertTo-Json
    return
}

if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) { throw 'El archivo de respaldo no existe.' }
if ([string]::IsNullOrWhiteSpace($Destination)) { throw 'Indica una carpeta nueva para restaurar el respaldo.' }
$restorePath = [IO.Path]::GetFullPath($Destination).TrimEnd('\')
if ((Get-Item -LiteralPath $sourcePath).Length -gt ($limit + 4MB)) { throw 'El respaldo supera el límite admitido.' }
$encrypted = [IO.File]::ReadAllBytes($sourcePath)
$plain = [Security.Cryptography.ProtectedData]::Unprotect($encrypted, $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser)
$memory = New-Object IO.MemoryStream(,$plain)
try {
    $zip = New-Object IO.Compression.ZipArchive($memory, [IO.Compression.ZipArchiveMode]::Read, $false)
    try {
        $manifestEntry = $zip.GetEntry('__loto_backup_manifest.json')
        if ($null -eq $manifestEntry -or $manifestEntry.Length -gt 1MB) { throw 'El manifiesto del respaldo no es válido.' }
        $reader = New-Object IO.StreamReader($manifestEntry.Open(), [Text.Encoding]::UTF8)
        try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
        if ($manifest.version -ne '1.0' -or @($manifest.files).Count -lt 1 -or @($manifest.files).Count -gt 2048 -or
            $zip.Entries.Count -ne (@($manifest.files).Count + 1)) { throw 'El contenido del respaldo no coincide con su manifiesto.' }
        $seen = @{}
        $total = 0
        $verified = New-Object Collections.Generic.List[object]
        foreach ($item in @($manifest.files)) {
            $name = Get-RelativeName ([string]$item.path)
            if ($seen.ContainsKey($name) -or $name -eq '__loto_backup_manifest.json') { throw 'Ruta duplicada en el respaldo.' }
            $seen[$name] = $true
            $entry = $zip.GetEntry($name)
            if ($null -eq $entry -or $entry.Length -ne [int64]$item.size) { throw "Archivo ausente o tamaño inválido: $name" }
            $total += $entry.Length
            if ($total -gt $limit) { throw 'El respaldo descomprimido supera 64 MiB.' }
            $content = New-Object IO.MemoryStream
            $stream = $entry.Open()
            try { $stream.CopyTo($content); $bytes = $content.ToArray() } finally { $stream.Dispose(); $content.Dispose() }
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') } finally { $sha.Dispose() }
            if ($hash -ne [string]$item.sha256) { throw "Hash incorrecto en el respaldo: $name" }
            $verified.Add([pscustomobject]@{ path = $name; bytes = $bytes })
        }
        New-PrivateDirectory -Path $restorePath
        foreach ($item in $verified) {
            $target = [IO.Path]::GetFullPath((Join-Path $restorePath ($item.path.Replace('/', '\'))))
            if (-not $target.StartsWith($restorePath + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Ruta de restauración fuera del destino.' }
            $parent = Split-Path -Parent $target
            if (-not (Test-Path -LiteralPath $parent)) { [void][IO.Directory]::CreateDirectory($parent) }
            Assert-SafePath -Path $parent
            [IO.File]::WriteAllBytes($target, $item.bytes)
        }
    } finally { $zip.Dispose() }
} finally { $memory.Dispose() }
[ordered]@{ status = 'restored'; destination = $restorePath; file_count = $verified.Count; original_modified = $false } | ConvertTo-Json
