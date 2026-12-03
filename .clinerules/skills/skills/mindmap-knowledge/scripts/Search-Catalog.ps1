[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Query,
    [ValidateRange(1, 50)]
    [int]$Limit = 10,
    [string]$CatalogPath = '',
    [string]$InventoryPath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$knowledgePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'knowledge'
$controls = Get-Content -LiteralPath (Join-Path $knowledgePath 'operational-controls.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$catalog = $null
$inventory = $null
if (-not [string]::IsNullOrWhiteSpace($CatalogPath)) {
    $resolvedCatalogPath = [IO.Path]::GetFullPath($CatalogPath)
    if (-not (Test-Path -LiteralPath $resolvedCatalogPath -PathType Leaf)) { throw "No existe el catálogo local autorizado: $resolvedCatalogPath" }
    $catalog = Get-Content -LiteralPath $resolvedCatalogPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $catalog.records -or [int]$catalog.record_count -ne @($catalog.records).Count) { throw 'El catálogo local no tiene un recuento válido.' }
}
if (-not [string]::IsNullOrWhiteSpace($InventoryPath)) {
    $resolvedInventoryPath = [IO.Path]::GetFullPath($InventoryPath)
    if (-not (Test-Path -LiteralPath $resolvedInventoryPath -PathType Leaf)) { throw "No existe el inventario local autorizado: $resolvedInventoryPath" }
    $inventory = Get-Content -LiteralPath $resolvedInventoryPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $inventory.records -or [int]$inventory.file_count -ne @($inventory.records).Count) { throw 'El inventario local no tiene un recuento válido.' }
}
$terms = @($Query.ToLowerInvariant() -split '[^a-z0-9áéíóúñ]+' | Where-Object { $_ })

function Get-Score {
    param([string]$Text, [string[]]$SearchTerms)
    $haystack = $Text.ToLowerInvariant()
    $score = 0
    foreach ($term in $SearchTerms) {
        if ($haystack -eq $term) { $score += 100 }
        elseif ($haystack.Contains($term)) { $score += 20 }
    }
    return $score
}

$matches = @()
if ($null -ne $catalog) {
    foreach ($record in @($catalog.records)) {
        $text = ((@($record.topic, $record.category) + @($record.aliases) + @($record.tags)) -join ' ')
        $score = Get-Score -Text $text -SearchTerms $terms
        if ($score -gt 0) { $matches += [pscustomobject]@{ Score = $score; Record = $record } }
    }
}

$controlMatches = @()
foreach ($record in @($controls.records)) {
    $text = ((@($record.topic, $record.category, $record.purpose) + @($record.aliases) + @($record.tags)) -join ' ')
    $score = Get-Score -Text $text -SearchTerms $terms
    if ($score -gt 0) { $controlMatches += [pscustomobject]@{ Score = $score; Record = $record } }
}

$fileMatches = @()
if ($null -ne $inventory) {
    foreach ($record in @($inventory.records)) {
        $score = Get-Score -Text ([string]$record.path) -SearchTerms $terms
        if ($score -gt 0) { $fileMatches += [pscustomobject]@{ Score = $score; Record = $record } }
    }
}

$result = [ordered]@{
    query = $Query
    catalog_version = if ($null -ne $catalog) { $catalog.version } else { $null }
    indexed_topics = if ($null -ne $catalog) { [int]$catalog.record_count } else { 0 }
    inventoried_files = if ($null -ne $inventory) { [int]$inventory.file_count } else { 0 }
    local_metadata_loaded = ($null -ne $catalog -or $null -ne $inventory)
    source_matches = @($matches | Sort-Object Score, @{Expression={$_.Record.topic}; Ascending=$true} -Descending | Select-Object -First $Limit | ForEach-Object { $_.Record })
    operational_controls = @($controlMatches | Sort-Object Score -Descending | Select-Object -First $Limit | ForEach-Object { $_.Record })
    source_files = @($fileMatches | Sort-Object Score -Descending | Select-Object -First $Limit | ForEach-Object { $_.Record })
    content_included = $false
    authority = 'La sintaxis exacta debe verificarse con la ayuda y versión instaladas.'
}
$result | ConvertTo-Json -Depth 10
