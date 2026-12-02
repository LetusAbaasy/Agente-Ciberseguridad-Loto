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

function Read-Assessment {
    param([string]$Path)
    $before = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    $result = (& (Join-Path $root 'scripts\Test-Assessment.ps1') -Path $Path -Root $root | ConvertFrom-Json)
    if ($result.status -ne 'validated') { throw "Assessment inválido: $Path; $($result.errors -join '; ')" }
    $document = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    $after = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($before -ne $after) { throw "El assessment cambió durante la lectura: $Path" }
    return [pscustomobject]@{ document = $document; sha256 = $after }
}

function Get-KeyHash {
    param([string]$Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Get-AssetKey {
    param([object]$Asset)
    $value = ''
    switch ([string]$Asset.asset_type) {
        'host' { if ($Asset.hostname) { $value = ([string]$Asset.hostname).Trim().ToLowerInvariant() } }
        'ip' { if ($Asset.ip) { $value = ([string]$Asset.ip).Trim().ToLowerInvariant() } }
        'url' { if ($Asset.url) { $value = [string]$Asset.url } }
    }
    if ([string]::IsNullOrWhiteSpace($value)) { return '' }
    return Get-KeyHash -Text ("$($Asset.asset_type)`n$value")
}

function Get-Indexes {
    param([object]$Assessment)
    $assetsById = @{}
    $assetKeys = @{}
    foreach ($asset in @($Assessment.asset_context)) {
        $key = Get-AssetKey -Asset $asset
        $assetsById[[string]$asset.asset_id] = $key
        if ($key) {
            if (-not $assetKeys.ContainsKey($key)) { $assetKeys[$key] = New-Object Collections.Generic.List[string] }
            $assetKeys[$key].Add([string]$asset.asset_id)
        }
    }
    $findingsByKey = @{}
    $pending = New-Object Collections.Generic.List[object]
    foreach ($finding in @($Assessment.findings)) {
        $refs = @($finding.asset_refs)
        $aliases = @()
        if ($finding.PSObject.Properties.Name -contains 'aliases') {
            $aliases = @($finding.aliases | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique)
        }
        $method = [string]$finding.reporting.traceability.detection_method
        $assetKey = if ($refs.Count -eq 1) { [string]$assetsById[[string]$refs[0]] } else { '' }
        if (-not $assetKey -or $assetKeys[$assetKey].Count -ne 1 -or $aliases.Count -ne 1 -or
            [string]::IsNullOrWhiteSpace($method) -or $aliases[0] -match '^(local-|unknown|not[_ -]determined)') {
            $pending.Add([pscustomobject]@{ finding_id = $finding.finding_id; reason = 'identidad insuficiente o activo ambiguo' })
            continue
        }
        $key = Get-KeyHash -Text ($assetKey + "`n" + $method + "`n" + [string]$aliases[0])
        if (-not $findingsByKey.ContainsKey($key)) { $findingsByKey[$key] = New-Object Collections.Generic.List[object] }
        $findingsByKey[$key].Add($finding)
    }
    $scopeKeys = New-Object Collections.Generic.List[string]
    $scopeComplete = $true
    foreach ($reference in @($Assessment.scope.assets)) {
        if (-not $assetsById.ContainsKey([string]$reference) -or -not $assetsById[[string]$reference]) { $scopeComplete = $false; continue }
        $key = $assetsById[[string]$reference]
        if ($assetKeys[$key].Count -ne 1) { $scopeComplete = $false; continue }
        $scopeKeys.Add($key)
    }
    $methods = @($Assessment.findings | ForEach-Object { [string]$_.reporting.traceability.detection_method } | Sort-Object -Unique)
    return [pscustomobject]@{ assets = $assetKeys; findings = $findingsByKey; pending = $pending; scope_keys = @($scopeKeys | Sort-Object -Unique); scope_complete = $scopeComplete; methods = $methods }
}

$previous = Read-Assessment -Path $previousFile
$current = Read-Assessment -Path $currentFile
if ([DateTimeOffset]::Parse($previous.document.created_at) -gt [DateTimeOffset]::Parse($current.document.created_at)) {
    throw 'El assessment anterior tiene una fecha posterior al actual.'
}
$previousIndex = Get-Indexes -Assessment $previous.document
$currentIndex = Get-Indexes -Assessment $current.document
$persistent = New-Object Collections.Generic.List[object]
$new = New-Object Collections.Generic.List[object]
$notObserved = New-Object Collections.Generic.List[object]
$ambiguous = New-Object Collections.Generic.List[object]
foreach ($key in @(@($previousIndex.findings.Keys) + @($currentIndex.findings.Keys) | Sort-Object -Unique)) {
    $oldItems = @(if ($previousIndex.findings.ContainsKey($key)) { $previousIndex.findings[$key].ToArray() })
    $newItems = @(if ($currentIndex.findings.ContainsKey($key)) { $currentIndex.findings[$key].ToArray() })
    if ($oldItems.Count -gt 1 -or $newItems.Count -gt 1) {
        $ambiguous.Add([pscustomobject]@{ previous_ids = @($oldItems | ForEach-Object { $_.finding_id }); current_ids = @($newItems | ForEach-Object { $_.finding_id }); reason = 'clave duplicada' })
    } elseif ($oldItems.Count -eq 1 -and $newItems.Count -eq 1) {
        $persistent.Add([pscustomobject]@{
            previous_id = $oldItems[0].finding_id; current_id = $newItems[0].finding_id
            previous_severity = $oldItems[0].severity; current_severity = $newItems[0].severity
            previous_status = $oldItems[0].status; current_status = $newItems[0].status
            current_tracking_status = $newItems[0].reporting.governance.tracking_status
        })
    } elseif ($oldItems.Count -eq 1) {
        $notObserved.Add([pscustomobject]@{ previous_id = $oldItems[0].finding_id })
    } else {
        $new.Add([pscustomobject]@{ current_id = $newItems[0].finding_id })
    }
}
$newAssets = New-Object Collections.Generic.List[object]
foreach ($key in $currentIndex.assets.Keys) {
    if (-not $previousIndex.assets.ContainsKey($key) -and $currentIndex.assets[$key].Count -eq 1) {
        $newAssets.Add([pscustomobject]@{ current_asset_id = $currentIndex.assets[$key][0] })
    }
}
$classificationOrder = @('Pública', 'Interna', 'Confidencial', 'Restringida')
$classification = $classificationOrder[[Math]::Max(
    [Array]::IndexOf($classificationOrder, [string]$previous.document.classification),
    [Array]::IndexOf($classificationOrder, [string]$current.document.classification))]
$result = [ordered]@{
    version = '1.0'; generated_at = [DateTimeOffset]::UtcNow.ToString('o'); classification = $classification
    previous = [ordered]@{ assessment_id = $previous.document.assessment_id; created_at = $previous.document.created_at; sha256 = $previous.sha256; environment = $previous.document.scope.environment }
    current = [ordered]@{ assessment_id = $current.document.assessment_id; created_at = $current.document.created_at; sha256 = $current.sha256; environment = $current.document.scope.environment }
    scope_environment_changed = ($previous.document.scope.environment -ne $current.document.scope.environment)
    scope_identifiers_complete = ($previousIndex.scope_complete -and $currentIndex.scope_complete)
    scope_identifiers_changed = (($previousIndex.scope_keys -join ',') -cne ($currentIndex.scope_keys -join ','))
    detection_methods_changed = (($previousIndex.methods -join ',') -cne ($currentIndex.methods -join ','))
    persistent_candidates = $persistent.ToArray(); new_observations = $new.ToArray(); not_observed = $notObserved.ToArray()
    ambiguous = $ambiguous.ToArray(); previous_pending = $previousIndex.pending.ToArray(); current_pending = $currentIndex.pending.ToArray()
    possible_new_assets = $newAssets.ToArray()
    limitations = @(
        'Coincidencias candidatas por un identificador de activo, método y alias exactos; no prueban identidad del activo ni persistencia real.',
        'IP, nombres y URL pueden reutilizarse; diferencias de cobertura, fecha y herramienta impiden concluir cierre o novedad real.',
        'Los registros ausentes no se consideran cerrados; un estado de cierre declarado requiere verificar evidencia y cobertura por separado.',
        'Hallazgos sin una clave inequívoca y duplicados permanecen pendientes; no se usan IDs AUTO como identidad histórica.'
    )
}
New-Item -ItemType Directory -Path $output -ErrorAction Stop | Out-Null
Assert-SafePath -Path $output
$jsonPath = Join-Path $output 'comparison.json'
$markdownPath = Join-Path $output 'comparison.md'
[IO.File]::WriteAllText($jsonPath, (($result | ConvertTo-Json -Depth 20) + "`r`n"), (New-Object Text.UTF8Encoding($false)))
$lines = @(
    '# Comparación histórica',
    '',
    "Clasificación: $classification",
    "Anterior: $($previous.document.assessment_id) / SHA-256 $($previous.sha256)",
    "Actual: $($current.document.assessment_id) / SHA-256 $($current.sha256)",
    '',
    "- Coincidencias candidatas: $($persistent.Count)",
    "- Nuevas observaciones: $($new.Count)",
    "- No observados: $($notObserved.Count)",
    "- Claves ambiguas: $($ambiguous.Count)",
    "- Pendientes de identidad: $($previousIndex.pending.Count + $currentIndex.pending.Count)",
    "- Posibles activos nuevos: $($newAssets.Count)",
    "- Cambio de entorno declarado: $($result.scope_environment_changed)",
    "- Cambio de identificadores de alcance: $($result.scope_identifiers_changed)",
    "- Identificadores de alcance completos: $($result.scope_identifiers_complete)",
    "- Cambio de métodos declarados: $($result.detection_methods_changed)",
    '',
    'Los no observados no son cierres. Revise las limitaciones y los identificadores en comparison.json.'
)
[IO.File]::WriteAllLines($markdownPath, $lines, (New-Object Text.UTF8Encoding($false)))
$manifest = (& (Join-Path $root 'scripts\Update-Manifest.ps1') -Mode Create -Root $output -Classification $classification | ConvertFrom-Json)
if ($manifest.status -ne 'created') { throw 'No se pudo crear el manifiesto de comparación.' }
[ordered]@{ status = 'generated'; comparison = $jsonPath; markdown = $markdownPath; manifest = $manifest.manifest } | ConvertTo-Json
