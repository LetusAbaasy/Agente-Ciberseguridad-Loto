[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PreviousPath,
    [Parameter(Mandatory = $true)][string]$CurrentPath,
    [Parameter(Mandatory = $true)][string]$OutputDirectory
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')
$root = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd('\')
$previousFile = [IO.Path]::GetFullPath($PreviousPath)
$currentFile = [IO.Path]::GetFullPath($CurrentPath)
$output = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')

function Test-Within {
    param([string]$Path, [string]$Parent)
    return [string]::Equals($Path, $Parent, [StringComparison]::OrdinalIgnoreCase) -or
        $Path.StartsWith($Parent.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}

foreach ($file in @($previousFile, $currentFile)) {
    Assert-SafePath -Path $file
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "No existe el assessment: $file" }
    if ((Test-Within -Path $output -Parent (Split-Path -Parent $file)) -or (Test-Within -Path $file -Parent $output)) {
        throw 'La salida no puede modificar un paquete de entrada ni contener sus archivos.'
    }
}
if ((Test-Within -Path $output -Parent $root) -and -not (Test-Within -Path $output -Parent (Join-Path $root '.loto-local'))) {
    throw 'La salida debe estar fuera del paquete o dentro de .loto-local.'
}
Assert-SafePath -Path $output
if (Test-Path -LiteralPath $output) { throw "La carpeta de salida ya existe: $output" }

New-Item -ItemType Directory -Path $output -ErrorAction Stop | Out-Null
Assert-SafePath -Path $output

$scriptsPath = Join-Path $root 'scripts'
$srcPath = Join-Path $root 'src'
$env:PYTHONPATH = if ($env:PYTHONPATH) { "$scriptsPath;$srcPath;$env:PYTHONPATH" } else { "$scriptsPath;$srcPath" }

$jsonPath = Join-Path $output 'comparison.json'
$markdownPath = Join-Path $output 'comparison.md'

$errorPath = [IO.Path]::GetTempFileName()
$previousErrorActionPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $comparisonOutput = & python -c "import json, pathlib, sys; import loto_assessment_diff as d; r = d.compare(sys.argv[1], sys.argv[2]); pathlib.Path(sys.argv[3]).write_text(json.dumps(r, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')" $previousFile $currentFile $jsonPath 2> $errorPath
    $comparisonExitCode = $LASTEXITCODE
    $comparisonError = if (Test-Path -LiteralPath $errorPath) { Get-Content -LiteralPath $errorPath -Raw -Encoding UTF8 } else { '' }
} finally {
    $ErrorActionPreference = $previousErrorActionPreference
    Remove-Item -LiteralPath $errorPath -Force -ErrorAction SilentlyContinue
}
if ($comparisonExitCode -ne 0) {
    $detail = (($comparisonOutput -join ' ') + ' ' + $comparisonError).Trim()
    if ($detail) { throw "No se pudo comparar los assessments con loto_assessment_diff: $detail" }
    throw 'No se pudo comparar los assessments con loto_assessment_diff.'
}

$result = Get-Content -LiteralPath $jsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
$lines = @(
    '# Comparación histórica',
    '',
    "Clasificación: $($result.classification)",
    "Anterior: $($result.previous.assessment_id) / SHA-256 $($result.previous.sha256)",
    "Actual: $($result.current.assessment_id) / SHA-256 $($result.current.sha256)",
    '',
    "- Coincidencias candidatas: $($result.persistent_candidates.Count)",
    "- Nuevas observaciones: $($result.new_observations.Count)",
    "- No observados: $($result.not_observed.Count)",
    "- Claves ambiguas: $($result.ambiguous.Count)",
    "- Pendientes de identidad: $($result.previous_pending.Count + $result.current_pending.Count)",
    "- Posibles activos nuevos: $($result.possible_new_assets.Count)",
    '',
    'Los no observados no son cierres. Revise las limitaciones y los identificadores en comparison.json.'
)
[IO.File]::WriteAllLines($markdownPath, $lines, (New-Object Text.UTF8Encoding($false)))

$manifest = (& (Join-Path $root 'scripts\Update-Manifest.ps1') -Mode Create -Root $output -Classification $result.classification | ConvertFrom-Json)
if ($manifest.status -ne 'created') { throw 'No se pudo crear el manifiesto de comparación.' }
[ordered]@{ status = 'generated'; comparison = $jsonPath; markdown = $markdownPath; manifest = $manifest.manifest } | ConvertTo-Json
