[CmdletBinding()]
param(
    [string]$RepositoryRoot = '',
    [switch]$RequireResultsDirectory
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($RepositoryRoot)) {
    $RepositoryRoot = Split-Path -Parent $PSScriptRoot
}
$repo = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd('\')
$configPath = Join-Path $repo '.loto-local\workspace.json'
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
    throw "No existe la configuración del workspace Loto: $configPath"
}

$config = Get-Content -LiteralPath $configPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($config.schema_version -notin @('1.0', '1.1')) { throw 'La configuración del workspace no usa un esquema soportado.' }
if ([string]::IsNullOrWhiteSpace([string]$config.workspace)) { throw 'La configuración no declara workspace.' }

$workspace = [IO.Path]::GetFullPath([string]$config.workspace).TrimEnd('\')
$localRoot = Join-Path $repo '.loto-local'
if (-not [IO.Path]::IsPathRooted($workspace)) { throw 'El workspace configurado debe ser una ruta absoluta.' }
if (-not $workspace.Equals($localRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw "El workspace configurado no coincide con el workspace operativo esperado: $localRoot"
}
if (-not (Test-Path -LiteralPath $workspace -PathType Container)) { throw "El workspace configurado no existe: $workspace" }

$resultsName = if ([string]$config.language -eq 'en') { 'results' } else { 'resultados' }
$results = Join-Path $workspace $resultsName
$profile = if ([string]$config.profile -in @('Lab', 'Production')) { [string]$config.profile } else { 'Production' }
$policy = if ($profile -eq 'Lab') {
    [ordered]@{ external_queries = 'allowed-within-authorized-lab'; active_scans = 'allowed-within-authorized-lab'; mutations = 'allowed-within-authorized-lab'; deletions = 'allowed-within-authorized-lab' }
} else {
    [ordered]@{ external_queries = 'approval-required'; active_scans = 'approval-required'; mutations = 'approval-required'; deletions = 'approval-required' }
}
$interactionMode = if ($profile -eq 'Lab') { 'auto-within-authorized-lab' } elseif ($profile -eq 'Production') { 'batch-approval' } else { 'auto-local-passive' }
if ($RequireResultsDirectory -and -not (Test-Path -LiteralPath $results -PathType Container)) {
    throw "No existe el directorio de resultados del workspace: $results"
}

[ordered]@{
    status = 'validated'
    repository_root = $repo
    config_path = $configPath
    workspace = $workspace
    results = $results
    language = [string]$config.language
    profile = $profile
    profile_label = if ($profile -eq 'Lab') { 'Laboratorio: automatización amplia dentro de un laboratorio aislado, autorizado y reversible.' } else { 'Producción: validaciones y autorizaciones requeridas antes de operar.' }
    interaction_mode = $interactionMode
    policy = $policy
    approval_reuse = [ordered]@{ enabled = ($profile -eq 'Production'); boundary = @('identity', 'case', 'scope', 'destination', 'expiry') }
} | ConvertTo-Json -Depth 6
