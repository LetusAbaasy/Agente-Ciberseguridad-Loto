[CmdletBinding()]
param(
    [ValidateSet('Create', 'Verify')]
    [string]$Mode = 'Verify',
    [string]$Root = '',
    [string]$Manifest = 'MANIFEST.sha256.json',
    [ValidateSet('Pública', 'Interna', 'Confidencial', 'Restringida')]
    [string]$Classification = 'Pública',
    [switch]$LegacyPowerShell
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')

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
Assert-SafePath -Path $rootPath
Assert-SafePath -Path $manifestPath

# Delegar en el motor Python único (src/loto/manifest.py) cuando esté disponible
# y se use el nombre de manifiesto estándar, manteniendo respaldo PowerShell nativo.
$pythonWrapper = Join-Path $PSScriptRoot 'Invoke-LotoPython.ps1'
$pythonCmd = Get-Command 'python' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $pythonCmd) {
    $pythonCmd = Get-Command 'python3' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
}
if (-not $LegacyPowerShell -and $pythonCmd -and ($Manifest -eq 'MANIFEST.sha256.json') -and (Test-Path -LiteralPath $pythonWrapper -PathType Leaf)) {
    $action = if ($Mode -eq 'Create') { 'manifest-create' } else { 'manifest-verify' }
    & $pythonWrapper -Action $action -Root $rootPath -Classification $Classification
    exit $LASTEXITCODE
}

function Get-FileDigest {
    param([string]$Path)
    $bytes = [IO.File]::ReadAllBytes($Path)
    $textExtensions = @('.c', '.cff', '.cfg', '.csv', '.css', '.html', '.ini', '.js', '.json', '.md', '.mmd', '.ps1', '.psm1', '.py', '.rst', '.sh', '.sha256', '.svg', '.toml', '.txt', '.xml', '.yml', '.yaml')
    if ($textExtensions -contains [IO.Path]::GetExtension($Path).ToLowerInvariant()) {
        $normalized = New-Object IO.MemoryStream
        try {
            for ($index = 0; $index -lt $bytes.Length; $index++) {
                if ($bytes[$index] -eq 13 -and $index + 1 -lt $bytes.Length -and $bytes[$index + 1] -eq 10) { continue }
                $normalized.WriteByte($bytes[$index])
            }
            $bytes = $normalized.ToArray()
        } finally {
            $normalized.Dispose()
        }
    }
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        return [pscustomobject]@{
            size_bytes = $bytes.Length
            sha256 = ([BitConverter]::ToString($algorithm.ComputeHash($bytes))).Replace('-', '').ToUpperInvariant()
        }
    } finally {
        $algorithm.Dispose()
    }
}

function Get-Entries {
    param([string]$Base, [string]$Excluded)
    $items = @()
    $isProjectPackage = (Test-Path -LiteralPath (Join-Path $Base '.github\agents') -PathType Container) -and
        (Test-Path -LiteralPath (Join-Path $Base 'scripts\New-SecurityAssessment.ps1') -PathType Leaf)
    $directories = New-Object 'Collections.Generic.Stack[string]'
    $directories.Push($Base)
    while ($directories.Count -gt 0) {
        $directory = $directories.Pop()
        foreach ($item in @(Get-ChildItem -LiteralPath $directory -Force)) {
            $relative = $item.FullName.Substring($Base.Length).TrimStart('\').Replace('\', '/')
            if ($relative -match '^\.git(?:/|$)' -or
                ($isProjectPackage -and $relative -match '^(?:\.codebase-memory|\.github|\.githooks|\.clinerules)(?:/|$)') -or
                ($isProjectPackage -and $relative -eq '.gitattributes') -or
                ($isProjectPackage -and $relative -match '(^|/)\.gitignore$') -or
                ($isProjectPackage -and $relative -match '(^|/)\.mcp\.json$') -or
                ($isProjectPackage -and $relative -match '(^|/)\.pytest_cache(?:/|$)') -or
                ($isProjectPackage -and $relative -match '^\.loto-local(?:/|$)') -or
                $relative -match '^\.codebase-memory/graph\.db\.zst$' -or
                $relative -match '(^|/)__pycache__(?:/|$)' -or
                $relative -match '\.(?:pyc|pyo)$' -or
                $relative -match '(^|/)\.coverage(?:\..*)?$' -or
                $relative -match '^ruff-final\.txt$' -or
                $relative -match '(^|/)(?:\.mypy_cache|\.ruff_cache)(?:/|$)') { continue }
            Assert-SafeItem -Item $item
            if ($item.PSIsContainer) { $directories.Push($item.FullName); continue }
            if ([IO.Path]::GetFullPath($item.FullName) -eq $Excluded) { continue }
            $digest = Get-FileDigest -Path $item.FullName
            $items += [ordered]@{
                path = $relative
                size_bytes = [int64]$digest.size_bytes
                sha256 = $digest.sha256
            }
        }
    }
    return @($items | Sort-Object { $_.path })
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
