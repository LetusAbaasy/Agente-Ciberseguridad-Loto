[CmdletBinding()]
param(
    [ValidateSet('Create', 'Verify')]
    [string]$Mode = 'Verify',
    [string]$Root = '',
    [string]$Manifest = 'MANIFEST.sha256.json',
    [ValidateSet('Pública', 'Interna', 'Confidencial', 'Restringida')]
    [string]$Classification = 'Pública'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Root)) {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $Root = Split-Path -Parent $PSScriptRoot
    } elseif (Test-Path (Join-Path $PWD.Path '.github')) {
        $Root = $PWD.Path
    } elseif (Test-Path (Join-Path $PWD.Path '..\.github')) {
        $Root = [IO.Path]::GetFullPath((Join-Path $PWD.Path '..'))
    } else {
        $Root = $PWD.Path
    }
}
$rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
if (-not (Test-Path -LiteralPath $rootPath -PathType Container)) { throw "Raíz inválida: $rootPath" }
$manifestPath = if ([IO.Path]::IsPathRooted($Manifest)) { [IO.Path]::GetFullPath($Manifest) } else { Join-Path $rootPath $Manifest }
$manifestPath = [IO.Path]::GetFullPath($manifestPath)
if (-not $manifestPath.StartsWith($rootPath + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'El manifiesto debe permanecer dentro del paquete.' }

function Get-Entries {
    param([string]$Base, [string]$Excluded)
    $items = @()
    $isProjectPackage = (Test-Path -LiteralPath (Join-Path $Base '.github\agents') -PathType Container) -and
        (Test-Path -LiteralPath (Join-Path $Base 'scripts\New-SecurityAssessment.ps1') -PathType Leaf)
    foreach ($file in @(Get-ChildItem -LiteralPath $Base -Recurse -File -Force | Where-Object {
        $relativePath = $_.FullName.Substring($Base.Length).TrimStart('\').Replace('\', '/')
        $relativePath -notmatch '^\.git(?:/|$)' -and (-not $isProjectPackage -or $relativePath -notmatch '^\.loto-local(?:/|$)')
    } | Sort-Object FullName)) {
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "No se permiten enlaces/reparse points: $($file.FullName)" }
        if ([IO.Path]::GetFullPath($file.FullName) -eq $Excluded) { continue }
        $relative = $file.FullName.Substring($Base.Length).TrimStart('\').Replace('\', '/')
        $items += [ordered]@{
            path = $relative
            size_bytes = [int64]$file.Length
            sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
        }
    }
    return @($items)
}

if ($Mode -eq 'Create') {
    $entries = @(Get-Entries -Base $rootPath -Excluded $manifestPath)
    if ($entries.Count -eq 0) { throw 'El paquete no contiene archivos.' }
    $payload = [ordered]@{
        manifest_version = '1.0'
        generated_at = [DateTimeOffset]::UtcNow.ToString('o')
        classification = $Classification
        root_name = Split-Path -Leaf $rootPath
        hash_algorithm = 'SHA-256'
        file_count = $entries.Count
        files = $entries
        human_review_required_before_distribution = $true
    }
    $json = $payload | ConvertTo-Json -Depth 6
    [IO.File]::WriteAllText($manifestPath, $json + "`r`n", (New-Object Text.UTF8Encoding($false)))
    [pscustomobject]@{ status = 'created'; manifest = $manifestPath; file_count = $entries.Count } | ConvertTo-Json
    exit 0
}

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw "No existe el manifiesto: $manifestPath" }
$payload = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$actualEntries = @(Get-Entries -Base $rootPath -Excluded $manifestPath)
$actual = @{}
foreach ($entry in $actualEntries) { $actual[$entry.path] = $entry }
$expected = @{}
$errors = @()
foreach ($entry in @($payload.files)) {
    if ($expected.ContainsKey([string]$entry.path)) { $errors += "duplicate:$($entry.path)"; continue }
    $expected[[string]$entry.path] = $entry
    if (-not $actual.ContainsKey([string]$entry.path)) { $errors += "missing:$($entry.path)"; continue }
    if ([int64]$entry.size_bytes -ne [int64]$actual[[string]$entry.path].size_bytes) { $errors += "size:$($entry.path)" }
    if ([string]$entry.sha256 -ne [string]$actual[[string]$entry.path].sha256) { $errors += "sha256:$($entry.path)" }
}
foreach ($path in $actual.Keys) { if (-not $expected.ContainsKey($path)) { $errors += "unexpected:$path" } }
if ([int]$payload.file_count -ne $expected.Count) { $errors += 'manifest_file_count' }
if ([string]$payload.hash_algorithm -ne 'SHA-256') { $errors += 'hash_algorithm' }
if ([string]$payload.classification -notin @('Pública', 'Interna', 'Confidencial', 'Restringida')) { $errors += 'classification' }
if ($payload.human_review_required_before_distribution -ne $true) { $errors += 'human_review_required_before_distribution' }
$result = [ordered]@{ status = if ($errors.Count -eq 0) { 'verified' } else { 'failed' }; manifest = $manifestPath; checked_files = $actual.Count; errors = @($errors) }
$result | ConvertTo-Json -Depth 5
if ($errors.Count -gt 0) { exit 1 }
