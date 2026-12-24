[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [ValidateSet('sigma','yara','text')][string]$Format = 'text'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "No existe el artefacto: $Path" }
$item = Get-Item -LiteralPath $Path -Force
$hash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
$text = [IO.File]::ReadAllText($item.FullName)
$errors = @()
if ([string]::IsNullOrWhiteSpace($text)) { $errors += 'empty_artifact' }
if ($Format -eq 'sigma' -and $text -notmatch '(?m)^title:\s*\S+') { $errors += 'missing_sigma_title' }
if ($Format -eq 'yara' -and $text -notmatch '(?m)^\s*rule\s+\w+') { $errors += 'missing_yara_rule' }
[ordered]@{ status = if ($errors.Count -eq 0) { 'partially_validated' } else { 'failed' }; path = $item.FullName; format = $Format; sha256 = $hash; errors = $errors; execution = 'not-performed'; human_review_required = $true } | ConvertTo-Json -Depth 4
