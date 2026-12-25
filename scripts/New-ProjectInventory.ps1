[CmdletBinding()]
param(
    [string]$Root = '',
    [string]$Output = 'docs\PROJECT-INVENTORY.json'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$rootPath = [IO.Path]::GetFullPath($Root)
$outputPath = if ([IO.Path]::IsPathRooted($Output)) { [IO.Path]::GetFullPath($Output) } else { Join-Path $rootPath $Output }
$agentsPath = Join-Path $rootPath '.github\agents'
$skillsPath = Join-Path $rootPath '.github\skills'

foreach ($path in @($agentsPath, $skillsPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Container)) { throw "Missing canonical directory: $path" }
}

$agents = @(Get-ChildItem -LiteralPath $agentsPath -File | Sort-Object Name | ForEach-Object { $_.BaseName })
$skills = @(Get-ChildItem -LiteralPath $skillsPath -Directory | Sort-Object Name | ForEach-Object { $_.Name })
$parent = Split-Path -Parent $outputPath
if (-not (Test-Path -LiteralPath $parent -PathType Container)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }

$payload = [ordered]@{
    inventory_version = '1.0'
    generated_at = [DateTimeOffset]::UtcNow.ToString('o')
    canonical_root = '.github'
    agents = $agents
    skills = $skills
    counts = [ordered]@{ agents = $agents.Count; skills = $skills.Count }
}
$payload | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $outputPath -Encoding UTF8
[pscustomobject]@{
    status = 'generated'
    output = $outputPath
    agents = $agents.Count
    skills = $skills.Count
} | ConvertTo-Json
