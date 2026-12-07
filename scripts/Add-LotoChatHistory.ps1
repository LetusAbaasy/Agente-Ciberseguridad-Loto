[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [string]$Workspace,
    [Parameter(Mandatory)] [string]$CaseId,
    [Parameter(Mandatory)] [string]$Summary,
    [ValidateSet('open','in_progress','completed','blocked')]
    [string]$Status = 'completed',
    [string[]]$Artifacts = @(),
    [string[]]$Sources = @(),
    [ValidateSet('Pública','Interna','Confidencial','Restringida')]
    [string]$Classification = 'Confidencial'
)
Set-StrictMode -Version Latest
$workspacePath = [IO.Path]::GetFullPath($Workspace)
$configPath = Join-Path $workspacePath '.\workspace.json'
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) { throw "No existe workspace.json: $configPath" }
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
if ([IO.Path]::GetFullPath([string]$config.workspace).TrimEnd('\') -ne $workspacePath.TrimEnd('\')) { throw 'La ruta no coincide con workspace.json.' }
$historyName = if ([string]$config.language -eq 'en') { 'chat-history' } else { 'historial-chats' }
$history = Join-Path $workspacePath $historyName
New-Item -ItemType Directory -Path $history -Force | Out-Null
$safeId = $CaseId -replace '[^A-Za-z0-9._-]', '-'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$file = Join-Path $history ("{0}-{1}.md" -f $stamp, $safeId)
if (Test-Path -LiteralPath $file) { throw "La entrada ya existe: $file" }
$artifactText = if ($Artifacts.Count) { ($Artifacts | ForEach-Object { '- `' + ($_ -replace '`','') + '`' }) -join "`n" } else { '- Ninguno' }
$sourceText = if ($Sources.Count) { ($Sources | ForEach-Object { '- `' + ($_ -replace '`','') + '`' }) -join "`n" } else { '- Ninguna' }
$body = @"
# Historial de chat — $safeId

- **Fecha:** $(Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK')
- **Clasificación:** $Classification
- **Estado:** $Status
- **Workspace:** `$workspacePath`

## Resumen saneado

$Summary

## Artefactos

$artifactText

## Fuentes

$sourceText

> Esta entrada es un resumen contextual, no una autorización ni una exportación íntegra del chat. No debe contener secretos, credenciales, muestras ni datos personales innecesarios.
"@
if ($PSCmdlet.ShouldProcess($file, 'Agregar entrada de historial')) {
    [IO.File]::WriteAllText($file, $body, (New-Object Text.UTF8Encoding($false)))
    $index = Join-Path $history 'INDEX.md'
    $relative = Split-Path -Leaf $file
    $row = "| $(Get-Date -Format 'yyyy-MM-dd') | $safeId | $Status | [$relative]($relative) |"
    if (Test-Path -LiteralPath $index) { Add-Content -LiteralPath $index -Value $row -Encoding UTF8 } else { [IO.File]::WriteAllText($index, "# Índice del historial de chats`r`n`r`n| Fecha | Caso | Estado | Entrada |`r`n|---|---|---|---|`r`n$row`r`n", (New-Object Text.UTF8Encoding($false))) }
    $manifest = Join-Path $history 'MANIFEST.sha256.json'
    $entries = @(Get-ChildItem -LiteralPath $history -File | Where-Object { $_.Name -ne 'MANIFEST.sha256.json' } | ForEach-Object { $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName; [ordered]@{ path=$_.Name; sha256=$hash.Hash; bytes=$_.Length } })
    $entries | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifest -Encoding UTF8
}
[ordered]@{ status='created'; path=$file; classification=$Classification; case_id=$safeId } | ConvertTo-Json -Depth 4
