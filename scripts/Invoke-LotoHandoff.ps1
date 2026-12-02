[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Write', 'Read', 'Inspect', 'Purge')]
    [string]$Mode,
    [Parameter(Mandatory = $true)]
    [string]$Workspace,
    [Parameter(Mandatory = $true)]
    [ValidateSet('es', 'en')]
    [string]$Language,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')]
    [string]$CaseId,
    [string]$InputPath = '',
    [int]$ExpectedRevision = 0,
    [ValidateRange(1, 3650)]
    [int]$RetentionDays = 30,
    [switch]$ConfirmPurge
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')
if ($CaseId -match '^(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])$') { throw 'El identificador de caso está reservado por Windows.' }
if (-not [IO.Path]::IsPathRooted($Workspace)) { throw 'El espacio debe ser una ruta absoluta.' }
$workspacePath = [IO.Path]::GetFullPath($Workspace)
$resultsName = if ($Language -eq 'en') { 'results' } else { 'resultados' }
$casePath = Join-Path (Join-Path $workspacePath $resultsName) $CaseId
$handoffDirectory = Join-Path $casePath 'handoff'
$handoffPath = Join-Path $handoffDirectory ("handoff-$CaseId.json")
$lockPath = Join-Path $handoffDirectory ("handoff-$CaseId.lock")
Assert-SafePath -Path $casePath
if (-not (Test-Path -LiteralPath $casePath -PathType Container)) { throw 'No existe la carpeta del caso en el espacio indicado.' }
$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$systemSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
if (-not (Test-Path -LiteralPath $handoffDirectory)) {
    if ($Mode -ne 'Write') { throw 'No existe un traspaso para el caso.' }
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetOwner($currentSid)
    $security.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($sid in @($currentSid, $systemSid)) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inherit, 'None', 'Allow')
        $security.AddAccessRule($rule)
    }
    [void][IO.Directory]::CreateDirectory($handoffDirectory, $security)
}
Assert-SafePath -Path $handoffDirectory
function Assert-PrivateAcl {
    param([string]$Path, [bool]$RequireProtected)
    $acl = Get-Acl -LiteralPath $Path
    if (($RequireProtected -and -not $acl.AreAccessRulesProtected) -or $acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $currentSid) {
        throw 'El traspaso no tiene propietario y permisos privados verificables.'
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            $rule.IdentityReference -ne $currentSid -and $rule.IdentityReference -ne $systemSid) {
            throw 'El traspaso permite acceso a una identidad adicional.'
        }
    }
}
Assert-PrivateAcl -Path $handoffDirectory -RequireProtected $true
function Assert-ValidPayload {
    param([object]$Payload)
    if ($null -eq $Payload -or $Payload -isnot [pscustomobject]) { throw 'El resumen debe ser un objeto JSON.' }
    $allowedNames = @('classification', 'objective', 'origin', 'destination', 'facts', 'inferences', 'evidence_refs', 'actions', 'pending', 'decisions', 'limits')
    foreach ($name in $allowedNames) {
        if ($null -eq $Payload.PSObject.Properties[$name]) { throw "Falta el campo de traspaso: $name" }
    }
    foreach ($name in $Payload.PSObject.Properties.Name) {
        if ($name -cnotin $allowedNames) { throw "Campo de traspaso no admitido: $name" }
    }
    if ($Payload.classification -notin @('Pública', 'Interna', 'Confidencial')) { throw 'Clasificación no admitida para el traspaso.' }
    foreach ($name in @('objective', 'origin', 'destination')) {
        if ($Payload.$name -isnot [string] -or [string]::IsNullOrWhiteSpace($Payload.$name)) { throw "El campo $name debe ser texto no vacío." }
    }
    foreach ($name in @('facts', 'inferences', 'evidence_refs', 'actions', 'pending', 'decisions', 'limits')) {
        if ($Payload.$name -isnot [array]) { throw "El campo $name debe ser una lista." }
        foreach ($item in $Payload.$name) {
            if ($item -isnot [string] -or [string]::IsNullOrWhiteSpace($item)) { throw "Los elementos de $name deben ser texto no vacío." }
        }
    }
}
Assert-SafePath -Path $lockPath
$lock = $null
$tempPath = ''
try {
    try { $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
    catch [IO.IOException] { throw 'El traspaso está en uso; no se modificó ni eliminó.' }
    Assert-PrivateAcl -Path $lockPath -RequireProtected $false
    Assert-SafePath -Path $handoffPath
    $existing = $null
    if (Test-Path -LiteralPath $handoffPath -PathType Leaf) {
        Assert-PrivateAcl -Path $handoffPath -RequireProtected $false
        $existingText = [IO.File]::ReadAllText($handoffPath, [Text.Encoding]::UTF8)
        if ($existingText.Length -gt 8000) { throw 'El traspaso existente supera el límite de tamaño.' }
        $existing = $existingText | ConvertFrom-Json
        if ($existing.schema_version -ne '1.0' -or $existing.case_id -cne $CaseId -or [int]$existing.revision -lt 1) {
            throw 'El traspaso existente es inválido o pertenece a otro caso.'
        }
        if ([int]$existing.retention_days -lt 1 -or [int]$existing.retention_days -gt 3650) { throw 'La retención del traspaso no es válida.' }
        $created = [DateTimeOffset]::Parse([string]$existing.created_at)
        $activity = [DateTimeOffset]::Parse([string]$existing.last_activity_at)
        $expiration = [DateTimeOffset]::Parse([string]$existing.expires_at)
        if ($activity -lt $created -or $expiration -ne $activity.AddDays([int]$existing.retention_days)) { throw 'Las fechas del traspaso no son coherentes.' }
        Assert-ValidPayload -Payload $existing.payload
    }
    if ($Mode -ne 'Write' -and $null -eq $existing) { throw 'No existe un traspaso para el caso.' }
    $now = [DateTimeOffset]::UtcNow
    if ($Mode -eq 'Inspect') {
        $expiry = [DateTimeOffset]::Parse([string]$existing.expires_at)
        [pscustomobject]@{ status = if ($now -ge $expiry) { 'pendiente_de_purga' } else { 'vigente' }; case_id = $CaseId; revision = $existing.revision; expires_at = $existing.expires_at; path = $handoffPath } | ConvertTo-Json
        return
    }
    if ($Mode -eq 'Purge') {
        if (-not $ConfirmPurge) { throw 'La purga requiere confirmación explícita.' }
        if ($ExpectedRevision -ne [int]$existing.revision) { throw 'El traspaso cambió; no se eliminó.' }
        if ($now -lt [DateTimeOffset]::Parse([string]$existing.expires_at)) { throw 'El traspaso no ha caducado.' }
        [IO.File]::Delete($handoffPath)
        [pscustomobject]@{ status = 'purged'; case_id = $CaseId; revision = $existing.revision } | ConvertTo-Json
        return
    }
    if ($Mode -eq 'Write') {
        if (($null -eq $existing -and $ExpectedRevision -ne 0) -or
            ($null -ne $existing -and $ExpectedRevision -ne [int]$existing.revision)) { throw 'La revisión del traspaso cambió; no se sobrescribió.' }
        if ([string]::IsNullOrWhiteSpace($InputPath)) { throw 'Indica el archivo JSON del resumen.' }
        Assert-SafePath -Path $InputPath
        $inputText = [IO.File]::ReadAllText([IO.Path]::GetFullPath($InputPath), [Text.Encoding]::UTF8)
        if ($inputText.Length -gt 8000) { throw 'El resumen supera el límite de 8000 caracteres.' }
        $payload = $inputText | ConvertFrom-Json
        Assert-ValidPayload -Payload $payload
    } else {
        $payload = $existing.payload
        $RetentionDays = [int]$existing.retention_days
    }
    if ($null -ne $existing -and -not $PSBoundParameters.ContainsKey('RetentionDays')) { $RetentionDays = [int]$existing.retention_days }
    $revision = if ($null -eq $existing) { 1 } else { [int]$existing.revision + 1 }
    $envelope = [ordered]@{
        schema_version = '1.0'; case_id = $CaseId; revision = $revision
        created_at = if ($null -eq $existing) { $now.ToString('o') } else { [string]$existing.created_at }
        last_activity_at = $now.ToString('o'); retention_days = $RetentionDays
        expires_at = $now.AddDays($RetentionDays).ToString('o'); payload = $payload
    }
    $json = ConvertTo-Json -InputObject $envelope -Depth 20 -Compress
    if ($json.Length -gt 8000) { throw 'El traspaso completo supera el límite de 8000 caracteres; conserva referencias y reduce el resumen.' }
    $tempPath = Join-Path $handoffDirectory ('.handoff-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    Assert-SafePath -Path $tempPath
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($json)
    $stream = [IO.File]::Open($tempPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    if ($null -eq $existing) { [IO.File]::Move($tempPath, $handoffPath) }
    else { [IO.File]::Replace($tempPath, $handoffPath, [System.Management.Automation.Language.NullString]::Value) }
    $tempPath = ''
    [pscustomobject]@{ status = if ($Mode -eq 'Read') { 'read' } else { 'written' }; case_id = $CaseId; revision = $revision; expires_at = $envelope.expires_at; path = $handoffPath; payload = $payload } | ConvertTo-Json -Depth 20
} finally {
    if ($tempPath -and (Test-Path -LiteralPath $tempPath -PathType Leaf)) { [IO.File]::Delete($tempPath) }
    if ($null -ne $lock) { $lock.Dispose() }
}
