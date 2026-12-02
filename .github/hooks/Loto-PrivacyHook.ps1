[CmdletBinding()]
param([Parameter(Mandatory = $true)][ValidateSet('sessionStart', 'preToolUse')][string]$Event)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$inputJson = [Console]::In.ReadToEnd()
$eventData = $inputJson | ConvertFrom-Json
if ($Event -eq 'sessionStart') {
    [ordered]@{ additionalContext = 'Privacidad Loto: el hook solo examina las URL de web_fetch cuando el host lo ejecuta. No intercepta procesos, shell, otros MCP ni herramientas diferentes. Antes de cada consulta externa clasifica y minimiza datos, muestra indicador y destino, y solicita aprobación aplicable. La sintaxis no demuestra procedencia pública.' } | ConvertTo-Json -Compress
    return
}
if ($null -eq $eventData.PSObject.Properties['toolName'] -or $eventData.toolName -notin @('web_fetch', 'functions.web_fetch')) { '{}' ; return }
if ($null -eq $eventData.PSObject.Properties['toolArgs']) { throw 'El hook no recibió los argumentos de la herramienta.' }
$arguments = $eventData.toolArgs
if ($arguments -is [string]) { $arguments = $arguments | ConvertFrom-Json }
if ($null -eq $arguments.PSObject.Properties['url'] -or $arguments.url -isnot [string]) { throw 'La herramienta web_fetch no proporcionó una URL verificable.' }
$direct = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\scripts\Test-LotoExternalIndicator.ps1'))
$installed = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\loto\scripts\Test-LotoExternalIndicator.ps1'))
$validator = if (Test-Path -LiteralPath $installed -PathType Leaf) { $installed } elseif (Test-Path -LiteralPath $direct -PathType Leaf) { $direct } else { throw 'No está disponible el filtro local Loto.' }
$internalDomains = @()
if ($env:LOTO_INTERNAL_DOMAINS) { $internalDomains = @($env:LOTO_INTERNAL_DOMAINS -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) }
$result = & $validator -Type url -Indicator $arguments.url -Classification public_confirmed -InternalDomains $internalDomains | ConvertFrom-Json
if ($result.status -eq 'blocked') {
    [ordered]@{ permissionDecision = 'deny'; permissionDecisionReason = 'Privacidad Loto: URL interna, inválida o con datos sensibles; no se envió. Revisa localmente el destino y usa una consulta pública minimizada.' } | ConvertTo-Json -Compress
} else {
    '{}'
}
