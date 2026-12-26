# PreToolUse Hook (Cline)
# Filtra localmente URLs salientes antes de que el host ejecute herramientas de red.
# No realiza llamadas de red ni sustituye controles del sistema operativo o firewall.

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$result = [ordered]@{
    cancel = $false
    contextModification = ''
    errorMessage = ''
}

try {
    $rawInput = [Console]::In.ReadToEnd()
    if ([string]::IsNullOrWhiteSpace($rawInput)) {
        $result | ConvertTo-Json -Compress
        return
    }
    $eventData = $rawInput | ConvertFrom-Json
    $preTool = if ($null -ne $eventData.PSObject.Properties['preToolUse']) { $eventData.preToolUse } else { $eventData }
    $toolName = ''
    if ($null -ne $preTool.PSObject.Properties['toolName']) {
        $toolName = [string]$preTool.toolName
    } elseif ($null -ne $preTool.PSObject.Properties['tool']) {
        $toolName = [string]$preTool.tool
    }

    $params = $null
    foreach ($key in @('parameters', 'toolArgs', 'args')) {
        if ($null -ne $preTool.PSObject.Properties[$key]) {
            $params = $preTool.$key
            break
        }
    }
    if ($params -is [string] -and -not [string]::IsNullOrWhiteSpace($params)) {
        $params = $params | ConvertFrom-Json
    }

    $networkTools = @('web_fetch', 'functions.web_fetch', 'fetch', 'http_request', 'browser_action', 'use_mcp_tool')
    $urls = New-Object Collections.Generic.List[string]
    if ($null -ne $params) {
        foreach ($urlKey in @('url', 'uri', 'endpoint', 'target_url')) {
            if ($null -ne $params.PSObject.Properties[$urlKey] -and $params.$urlKey -is [string] -and -not [string]::IsNullOrWhiteSpace($params.$urlKey)) {
                $urls.Add($params.$urlKey)
            }
        }
    }

    $isNetworkTool = $toolName -in $networkTools
    if ($urls.Count -eq 0 -and -not $isNetworkTool) {
        $result | ConvertTo-Json -Compress
        return
    }
    if ($isNetworkTool -and $urls.Count -eq 0) {
        $result.cancel = $true
        $result.errorMessage = 'Privacidad Loto: la herramienta de red no proporcionó una URL verificable.'
        $result | ConvertTo-Json -Compress
        return
    }

    $direct = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\scripts\Test-LotoExternalIndicator.ps1'))
    $installed = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\.github\loto\scripts\Test-LotoExternalIndicator.ps1'))
    $legacyInstalled = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\loto\scripts\Test-LotoExternalIndicator.ps1'))
    $validator = if (Test-Path -LiteralPath $installed -PathType Leaf) { $installed } elseif (Test-Path -LiteralPath $legacyInstalled -PathType Leaf) { $legacyInstalled } elseif (Test-Path -LiteralPath $direct -PathType Leaf) { $direct } else { throw 'No está disponible el filtro local Loto.' }
    $internalDomains = @()
    if ($env:LOTO_INTERNAL_DOMAINS) {
        $internalDomains = @($env:LOTO_INTERNAL_DOMAINS -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }

    $contexts = New-Object Collections.Generic.List[string]
    foreach ($candidate in $urls) {
        $classificationCheck = & $validator -Type url -Indicator $candidate -Classification unknown -InternalDomains $internalDomains | ConvertFrom-Json
        if ($classificationCheck.status -eq 'blocked' -and $classificationCheck.reason -ne 'public_provenance_not_confirmed') {
            $result.cancel = $true
            $result.errorMessage = ('Privacidad Loto: URL interna, inválida o con datos sensibles; no se envió ({0}). Revisa localmente el destino y usa una consulta pública minimizada.' -f $classificationCheck.reason)
            $result | ConvertTo-Json -Compress
            return
        }
        $sanitized = & $validator -Type url -Indicator $candidate -Classification public_confirmed -InternalDomains $internalDomains | ConvertFrom-Json
        if ($sanitized.status -eq 'blocked') {
            $result.cancel = $true
            $result.errorMessage = ('Privacidad Loto: URL interna, inválida o con datos sensibles; no se envió ({0}). Revisa localmente el destino y usa una consulta pública minimizada.' -f $sanitized.reason)
            $result | ConvertTo-Json -Compress
            return
        }
        $uri = [Uri]$sanitized.indicator
        $contexts.Add(('Privacidad Loto: consulta externa pendiente de aprobación. Indicador minimizado: {0}. Destino: {1}. Clasificación declarada: Pública no verificada. Datos enviados: solo el indicador; sin procedencia pública demostrada por la sintaxis. El hook solo cubre URLs cuando el host lo ejecuta; no intercepta shell, procesos ni herramientas sin URL.' -f $sanitized.indicator, $uri.Host))
    }

    $result.contextModification = ($contexts -join ' | ')
} catch {
    $result.cancel = $true
    $result.errorMessage = "[PreToolUse] Bloqueado por error de validación de privacidad: $($_.Exception.Message)"
}
$result | ConvertTo-Json -Compress
