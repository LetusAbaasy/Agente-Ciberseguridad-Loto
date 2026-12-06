# TaskResume Hook
# Recupera únicamente un handoff local Loto cuando la entrada lo solicita explícitamente.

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
    $event = $rawInput | ConvertFrom-Json
    $workspace = [string]$event.workspace
    $caseId = [string]$event.caseId
    if ([string]::IsNullOrWhiteSpace($caseId)) { $caseId = [string]$event.case_id }
    $language = [string]$event.language
    if ($language -notin @('es', 'en')) { $language = 'es' }

    # No se adivina una ruta ni se consulta red: sin estos campos el hook no actúa.
    if ([string]::IsNullOrWhiteSpace($workspace) -or [string]::IsNullOrWhiteSpace($caseId)) {
        $result | ConvertTo-Json -Compress
        return
    }
    if (-not [IO.Path]::IsPathRooted($workspace) -or $caseId -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$') {
        throw 'El workspace o identificador de caso no es válido.'
    }
    $root = [IO.Path]::GetFullPath($workspace).TrimEnd('\')
    $folder = if ($language -eq 'en') { 'results' } else { 'resultados' }
    $handoff = Join-Path (Join-Path (Join-Path $root $folder) $caseId) ('handoff\handoff-' + $caseId + '.json')
    if (-not (Test-Path -LiteralPath $handoff -PathType Leaf)) {
        $result | ConvertTo-Json -Compress
        return
    }
    $document = [IO.File]::ReadAllText($handoff, [Text.Encoding]::UTF8) | ConvertFrom-Json
    if ($document.schema_version -ne '1.0' -or $document.case_id -cne $caseId -or [int]$document.revision -lt 1) {
        throw 'El handoff local no tiene un sobre válido.'
    }
    $payload = $document.payload
    $result.contextModification = ('Continuación Loto local, revisión {0}. Clasificación: {1}. Objetivo: {2}. Hechos: {3}. Pendientes: {4}. Límites: {5}' -f `
        $document.revision, $payload.classification, $payload.objective, ($payload.facts -join '; '), ($payload.pending -join '; '), ($payload.limits -join '; '))
} catch {
    $result.errorMessage = "[TaskResume] No se pudo recuperar el handoff local: $($_.Exception.Message)"
}
$result | ConvertTo-Json -Compress
