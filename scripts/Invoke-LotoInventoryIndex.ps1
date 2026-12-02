[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Build', 'Search')]
    [string]$Mode,
    [Parameter(Mandatory = $true)]
    [string]$Workspace,
    [ValidateSet('es', 'en')]
    [string]$Language = 'es',
    [string]$Query = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')
if (-not [IO.Path]::IsPathRooted($Workspace)) { throw 'El espacio debe ser una ruta absoluta.' }
$workspacePath = [IO.Path]::GetFullPath($Workspace)
$inventory = Join-Path $workspacePath $(if ($Language -eq 'en') { 'inventory' } else { 'inventario' })
$indexDir = Join-Path $inventory '.loto-index'
$indexPath = Join-Path $indexDir 'inventory-index.json'
Assert-SafePath -Path $inventory
if (-not (Test-Path -LiteralPath $inventory -PathType Container)) { throw 'La carpeta de inventario no existe.' }
$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$systemSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
if (-not (Test-Path -LiteralPath $indexDir)) {
    if ($Mode -eq 'Search') { throw 'El inventario aún no se ha indexado.' }
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetOwner($currentSid)
    $security.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($sid in @($currentSid, $systemSid)) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inherit, 'None', 'Allow')
        $security.AddAccessRule($rule)
    }
    [void][IO.Directory]::CreateDirectory($indexDir, $security)
}
Assert-SafePath -Path $indexDir
$acl = Get-Acl -LiteralPath $indexDir
if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $currentSid) { throw 'La carpeta del índice no tiene permisos privados verificables.' }
foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
        $rule.IdentityReference -ne $currentSid -and $rule.IdentityReference -ne $systemSid) { throw 'La carpeta del índice permite acceso a otra identidad.' }
}
function Assert-PrivateFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $fileAcl = Get-Acl -LiteralPath $Path
    if ($fileAcl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $currentSid) { throw 'El archivo del índice tiene un propietario inesperado.' }
    foreach ($rule in $fileAcl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            $rule.IdentityReference -ne $currentSid -and $rule.IdentityReference -ne $systemSid) { throw 'El archivo del índice permite acceso a otra identidad.' }
    }
}
$lockPath = Join-Path $indexDir 'inventory-index.lock'
Assert-SafePath -Path $lockPath
$utf8 = New-Object Text.UTF8Encoding($false, $true)
$lock = $null
$tempPath = ''
try {
    try { $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
    catch [IO.IOException] { throw 'El índice está en uso; no se modificó.' }
    Assert-SafePath -Path $indexPath
    Assert-PrivateFile -Path $indexPath
    if ($Mode -eq 'Search') {
        if ([string]::IsNullOrWhiteSpace($Query) -or $Query.Length -gt 256) { throw 'Indica una búsqueda de hasta 256 caracteres.' }
        if (-not (Test-Path -LiteralPath $indexPath -PathType Leaf)) { throw 'El inventario aún no se ha indexado.' }
        $index = [IO.File]::ReadAllText($indexPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        if ($index.schema_version -ne '1.0' -or $index.inventory -ne $inventory) { throw 'El índice no corresponde al inventario indicado.' }
        $matches = New-Object Collections.Generic.List[object]
        foreach ($item in @($index.items)) {
            $position = ([string]$item.text).IndexOf($Query, [StringComparison]::OrdinalIgnoreCase)
            if ($position -lt 0) { continue }
            $path = [IO.Path]::GetFullPath((Join-Path $inventory ([string]$item.relative_path)))
            if (-not $path.StartsWith($inventory.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'El índice contiene una ruta fuera del inventario.' }
            Assert-SafePath -Path $path
            $state = 'missing'
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                $bytes = [IO.File]::ReadAllBytes($path)
                $hasher = [Security.Cryptography.SHA256]::Create()
                try { $hash = ([BitConverter]::ToString($hasher.ComputeHash($bytes))).Replace('-', '') } finally { $hasher.Dispose() }
                $state = if ($hash -eq $item.sha256) { 'current' } else { 'stale' }
                if ($state -eq 'current' -and $utf8.GetString($bytes).TrimStart([char]0xfeff) -cne [string]$item.text) {
                    throw 'El texto del índice no coincide con la fuente verificada; reconstruye el índice.'
                }
            }
            $start = [Math]::Max(0, $position - 80)
            $length = [Math]::Min(240, $item.text.Length - $start)
            $matches.Add([ordered]@{
                path = $path; modified_utc = $item.modified_utc; indexed_utc = $index.generated_utc
                sha256 = $item.sha256; source_state = $state
                excerpt = if ($state -eq 'current') { $item.text.Substring($start, $length) } else { $null }
            })
        }
        [ordered]@{ status = 'searched'; index_status = $index.status; matches = $matches.ToArray(); issues = @($index.issues) } | ConvertTo-Json -Depth 6
        return
    }
    $items = New-Object Collections.Generic.List[object]
    $issues = New-Object Collections.Generic.List[string]
    $queue = New-Object 'Collections.Generic.Queue[string]'
    $queue.Enqueue($inventory)
    $bytesTotal = 0L
    $extensions = @('.txt', '.log', '.csv', '.json', '.xml', '.eml')
    while ($queue.Count -gt 0) {
        $directory = $queue.Dequeue()
        try { $children = @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop) }
        catch { $issues.Add("No se pudo leer el directorio: $directory"); continue }
        foreach ($child in $children) {
            if ($child.FullName -eq $indexDir) { continue }
            try { Assert-SafeItem -Item $child }
            catch { $issues.Add("Ruta no admitida: $($child.FullName)"); continue }
            if ($child.PSIsContainer) { $queue.Enqueue($child.FullName); continue }
            if ($child.Extension.ToLowerInvariant() -notin $extensions) { $issues.Add("Formato no indexado: $($child.FullName)"); continue }
            if ($child.Length -gt 1MB -or $items.Count -ge 10000 -or ($bytesTotal + $child.Length) -gt 32MB) {
                $issues.Add("Límite de indexación: $($child.FullName)"); continue
            }
            try {
                $before = (Get-FileHash -LiteralPath $child.FullName -Algorithm SHA256).Hash
                $bytes = [IO.File]::ReadAllBytes($child.FullName)
                if ($bytes.Length -gt 1MB -or ($bytesTotal + $bytes.Length) -gt 32MB) { throw 'La fuente excedió el límite durante la lectura.' }
                $hasher = [Security.Cryptography.SHA256]::Create()
                try { $readHash = ([BitConverter]::ToString($hasher.ComputeHash($bytes))).Replace('-', '') } finally { $hasher.Dispose() }
                $text = $utf8.GetString($bytes).TrimStart([char]0xfeff)
                $after = (Get-FileHash -LiteralPath $child.FullName -Algorithm SHA256).Hash
                if ($before -ne $after -or $before -ne $readHash) { throw 'La fuente cambió durante la lectura.' }
                $items.Add([ordered]@{
                    relative_path = $child.FullName.Substring($inventory.Length).TrimStart('\')
                    modified_utc = $child.LastWriteTimeUtc.ToString('o')
                    sha256 = $before; text = $text
                })
                $bytesTotal += $bytes.Length
            } catch { $issues.Add("No se pudo indexar $($child.FullName): $($_.Exception.Message)") }
        }
    }
    $index = [ordered]@{
        schema_version = '1.0'; inventory = $inventory; generated_utc = [DateTimeOffset]::UtcNow.ToString('o')
        status = if ($issues.Count) { 'partial' } else { 'indexed' }
        items = $items.ToArray(); issues = $issues.ToArray()
    }
    $json = ConvertTo-Json -InputObject $index -Depth 8 -Compress
    $tempPath = Join-Path $indexDir ('.index-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    $stream = [IO.File]::Open($tempPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($json); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    Assert-PrivateFile -Path $tempPath
    if (Test-Path -LiteralPath $indexPath) { [IO.File]::Replace($tempPath, $indexPath, [System.Management.Automation.Language.NullString]::Value) }
    else { [IO.File]::Move($tempPath, $indexPath) }
    $tempPath = ''
    [ordered]@{ status = $index.status; index = $indexPath; indexed = $items.Count; issues = $issues.ToArray() } | ConvertTo-Json -Depth 4
} finally {
    if ($tempPath -and (Test-Path -LiteralPath $tempPath -PathType Leaf)) { [IO.File]::Delete($tempPath) }
    if ($null -ne $lock) { $lock.Dispose() }
}
