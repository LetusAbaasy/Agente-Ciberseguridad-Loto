[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Read', 'Save')]
    [string]$Mode,
    [string[]]$Paths = @(),
    [string]$ConfigDirectory = (Join-Path $env:LOCALAPPDATA 'AgenteCiberseguridadLoto\diagnostics'),
    [switch]$Replace
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')
if (-not [IO.Path]::IsPathRooted($ConfigDirectory)) { throw 'La carpeta de configuración debe ser absoluta.' }
$dir = [IO.Path]::GetFullPath($ConfigDirectory).TrimEnd('\')
$config = Join-Path $dir 'dfir-paths.json'
Assert-SafePath -Path $dir
if (-not (Test-Path -LiteralPath $dir)) {
    if ($Mode -eq 'Read') {
        [ordered]@{ status = 'not_configured'; paths = @() } | ConvertTo-Json
        return
    }
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
    $security.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User, (New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))) {
        $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inherit, 'None', 'Allow')))
    }
    [void][IO.Directory]::CreateDirectory($dir, $security)
}
Assert-SafePath -Path $dir
$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$systemSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
function Assert-PrivateAcl([string]$Path, [bool]$Directory) {
    $acl = Get-Acl -LiteralPath $Path
    if (($Directory -and -not $acl.AreAccessRulesProtected) -or $acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $currentSid) { throw 'La configuración DFIR no tiene propietario o ACL privada verificables.' }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference -ne $currentSid -and $rule.IdentityReference -ne $systemSid) { throw 'La configuración DFIR permite acceso a otra identidad.' }
    }
}
Assert-PrivateAcl $dir $true
$lockPath = Join-Path $dir 'dfir-paths.lock'
Assert-SafePath -Path $lockPath
$lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
$temporary = ''
try {
    Assert-SafePath -Path $config
    $old = @()
    if (Test-Path -LiteralPath $config -PathType Leaf) {
        Assert-PrivateAcl $config $false
        $data = [IO.File]::ReadAllText($config, [Text.Encoding]::UTF8) | ConvertFrom-Json
        if ($data.schema_version -ne '1.0' -or $null -eq $data.paths -or @($data.paths).Count -gt 16) { throw 'La configuración DFIR es inválida.' }
        foreach ($path in @($data.paths)) {
            if ($path -isnot [string] -or -not [IO.Path]::IsPathRooted($path)) { throw 'La configuración DFIR contiene una ruta inválida.' }
            $old += [IO.Path]::GetFullPath($path)
        }
    }
    if ($Mode -eq 'Read') {
        [ordered]@{ status = if ($old.Count) { 'configured' } else { 'not_configured' }; paths = $old } | ConvertTo-Json
        return
    }
    if ($Paths.Count -lt 1 -or $Paths.Count -gt 16) { throw 'Indica entre una y dieciséis carpetas.' }
    $new = New-Object Collections.Generic.List[string]
    foreach ($path in $Paths) {
        if (-not [IO.Path]::IsPathRooted($path)) { throw 'Las rutas DFIR deben ser absolutas.' }
        $full = [IO.Path]::GetFullPath($path).TrimEnd('\')
        Assert-SafePath -Path $full
        if (-not (Test-Path -LiteralPath $full -PathType Container)) { throw "No existe la carpeta DFIR: $full" }
        if (@($new | Where-Object { $_ -ieq $full }).Count -gt 0) { throw 'Hay rutas DFIR duplicadas.' }
        $new.Add($full)
    }
    if ($old.Count -and -not $Replace) { throw 'Ya hay rutas guardadas; confirma el reemplazo y utiliza -Replace.' }
    $temporary = Join-Path $dir ('.dfir-paths-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    $payload = [ordered]@{ schema_version = '1.0'; paths = $new.ToArray() } | ConvertTo-Json
    $stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($payload); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    Assert-PrivateAcl $temporary $false
    if (Test-Path -LiteralPath $config) { [IO.File]::Replace($temporary, $config, [System.Management.Automation.Language.NullString]::Value) }
    else { [IO.File]::Move($temporary, $config) }
    $temporary = ''
    [ordered]@{ status = 'saved'; paths = $new.ToArray(); config = $config } | ConvertTo-Json
} finally {
    if ($temporary -and (Test-Path -LiteralPath $temporary -PathType Leaf)) { [IO.File]::Delete($temporary) }
    $lock.Dispose()
}
