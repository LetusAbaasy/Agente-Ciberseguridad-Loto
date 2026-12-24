[CmdletBinding()]
param([string]$Root = '')

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
$errors = New-Object Collections.Generic.List[string]

function Read-Utf8([string]$Path) {
    return [IO.File]::ReadAllText($Path, [Text.UTF8Encoding]::new($false, $true))
}

$securityPath = Join-Path $rootPath 'SECURITY.md'
if (-not (Test-Path -LiteralPath $securityPath -PathType Leaf)) {
    $errors.Add('missing:SECURITY.md')
} else {
    $security = Read-Utf8 $securityPath
    if ($security -notmatch '(?m)^\| Rama predeterminada \(`master`\) \|') { $errors.Add('security_default_branch_es') }
    if ($security -notmatch '(?m)^\| Default branch \(`master`\) \|') { $errors.Add('security_default_branch_en') }
    if ($security -match '(?m)^\| (Rama predeterminada|Default branch) \(`main`\) \|') { $errors.Add('security_stale_default_branch') }
}

$assessmentPath = Join-Path $rootPath 'assessment.json'
if (-not (Test-Path -LiteralPath $assessmentPath -PathType Leaf)) {
    $errors.Add('missing:assessment.json')
} else {
    $assessment = Get-Content -LiteralPath $assessmentPath -Raw -Encoding UTF8 | ConvertFrom-Json
    try { $created = [DateTimeOffset]::Parse([string]$assessment.created_at) } catch { $errors.Add('assessment_invalid_created_at'); $created = $null }
    if ($null -ne $created -and [string]$assessment.assessment_id -notmatch [regex]::Escape($created.ToString('yyyy-MM-dd'))) { $errors.Add('assessment_id_date_mismatch') }
    $limitations = @($assessment.limitations | ForEach-Object { [string]$_ })
    if (-not ($limitations -match 'snapshot.{0,40}2026-11-20')) { $errors.Add('assessment_historical_marker') }
    $pending = @($assessment.human_review.pending_decisions | ForEach-Object { [string]$_ })
    if (-not ($pending -match 'snapshot.{0,40}hist')) { $errors.Add('assessment_refresh_decision') }
}

$readmePath = Join-Path $rootPath 'README.md'
$readmeEsPath = Join-Path $rootPath 'README.es.md'
foreach ($path in @($readmePath, $readmeEsPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { $errors.Add('missing:' + [IO.Path]::GetFileName($path)); continue }
    $text = Read-Utf8 $path
    if ($text -notmatch '2026-11-20') { $errors.Add('missing_historical_snapshot_marker:' + [IO.Path]::GetFileName($path)) }
}

$result = [ordered]@{ status = if ($errors.Count -eq 0) { 'passed' } else { 'failed' }; errors = @($errors) }
$result | ConvertTo-Json -Depth 4
if ($errors.Count -gt 0) { exit 1 }
