[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [ValidateSet('sigma','yara','yara-l','kql','spl','eql','esql','suricata','snort','waf','other')]
    [string]$Format,
    [string]$Root = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $Root = Split-Path -Parent $PSScriptRoot }
    elseif (Test-Path (Join-Path $PWD.Path '.github')) { $Root = $PWD.Path }
    elseif (Test-Path (Join-Path $PWD.Path '..\.github')) { $Root = [IO.Path]::GetFullPath((Join-Path $PWD.Path '..')) }
    else { $Root = $PWD.Path }
}
$rootPath = [IO.Path]::GetFullPath($Root)
$candidate = [IO.Path]::GetFullPath($Path)
if (-not [IO.Path]::IsPathRooted($Path) -and -not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
    $fromPackage = [IO.Path]::GetFullPath((Join-Path $rootPath $Path))
    if (Test-Path -LiteralPath $fromPackage -PathType Leaf) { $candidate = $fromPackage }
}
$file = $candidate
if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "No existe la regla: $file" }
$text = [IO.File]::ReadAllText($file)
$checks = New-Object Collections.Generic.List[object]
function Add-Check([string]$Name, [bool]$Passed, [string]$Detail) { $checks.Add([pscustomobject]@{ name=$Name; passed=$Passed; detail=$Detail }) }
Add-Check 'non_empty' ($text.Trim().Length -gt 0) 'La regla contiene texto.'
Add-Check 'no_incomplete_markers' ($text -notmatch '(?i)\b(?:TODO|TBD|FIXME|CHANGEME|REPLACE_ME)\b|<([A-Z][A-Z0-9_-]{2,})>') 'No hay marcadores incompletos.'
switch ($Format) {
    'sigma' { Add-Check 'sigma_sections' ($text -match '(?m)^title:\s*\S' -and $text -match '(?m)^detection:\s*$' -and $text -match '(?m)^\s+condition:\s*\S') 'Título, detection y condition presentes.' }
    'yara' { Add-Check 'yara_structure' ($text -match '(?s)\brule\s+[A-Za-z_][A-Za-z0-9_]*\s*\{.*\bcondition\s*:') 'Estructura YARA mínima presente.' }
    'suricata' { Add-Check 'suricata_structure' ($text -match '^\s*(alert|drop|reject|pass)\s+' -and $text -match '\bsid\s*:\s*\d+') 'Acción y SID presentes.' }
    'snort' { Add-Check 'snort_structure' ($text -match '^\s*(alert|drop|reject|pass)\s+' -and $text -match '\bsid\s*:\s*\d+') 'Acción y SID presentes.' }
    default { Add-Check 'review_required' ($text.Trim().Length -gt 0) 'El formato requiere validación en su plataforma real.' }
}
$failed = @($checks | Where-Object { -not $_.passed })
$result = [ordered]@{
    status = if ($failed.Count -eq 0) { 'partially_validated' } else { 'failed' }
    path = $file
    format = $Format
    size_bytes = (Get-Item -LiteralPath $file).Length
    sha256 = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    checks = @($checks | ForEach-Object { $_ })
    limitations = @('Validación estructural offline; no demuestra eficacia.', 'Los compiladores y plataformas externas no forman parte del paquete.')
    human_review_required = $true
}
$result | ConvertTo-Json -Depth 6
if ($failed.Count -gt 0) { exit 1 }
