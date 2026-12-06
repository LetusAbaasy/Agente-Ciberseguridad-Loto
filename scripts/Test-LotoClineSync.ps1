[CmdletBinding()]
param([string]$Root = '')

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Split-Path -Parent $PSScriptRoot
}
$rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
. (Join-Path $rootPath 'scripts\Loto.SafePaths.ps1')
Assert-SafePath -Path $rootPath

$errors = New-Object Collections.Generic.List[string]
$checkedFiles = 0
foreach ($mapping in @(
    [pscustomobject]@{ Source = '.github\agents'; Target = '.clinerules\agents' },
    [pscustomobject]@{ Source = '.github\skills'; Target = '.clinerules\skills' },
    [pscustomobject]@{ Source = '.github\hooks'; Target = '.clinerules\hooks' }
)) {
    $sourcePath = Join-Path $rootPath $mapping.Source
    $targetPath = Join-Path $rootPath $mapping.Target
    if (-not (Test-Path -LiteralPath $sourcePath -PathType Container)) {
        $errors.Add("missing_source:$($mapping.Source)")
        continue
    }
    Assert-SafePath -Path (Split-Path -Parent $targetPath)
    if (-not (Test-Path -LiteralPath $targetPath -PathType Container)) {
        $errors.Add("missing_target:$($mapping.Target)")
        continue
    }

    $sourceFiles = @(Get-SafeTreeItem -Root $sourcePath | Where-Object { -not $_.PSIsContainer })
    $targetFiles = @(Get-SafeTreeItem -Root $targetPath | Where-Object { -not $_.PSIsContainer })
    $sourceByPath = @{}
    foreach ($file in $sourceFiles) {
        $relative = $file.FullName.Substring($sourcePath.Length).TrimStart('\')
        $sourceByPath[$relative] = $file
    }
    $targetByPath = @{}
    foreach ($file in $targetFiles) {
        $relative = $file.FullName.Substring($targetPath.Length).TrimStart('\')
        $targetByPath[$relative] = $file
    }
    foreach ($relative in $sourceByPath.Keys) {
        if (-not $targetByPath.ContainsKey($relative)) {
            $errors.Add("missing_generated:$($mapping.Target):$relative")
            continue
        }
        $sourceFile = $sourceByPath[$relative]
        $targetFile = $targetByPath[$relative]
        $checkedFiles++
        if ([int64]$sourceFile.Length -ne [int64]$targetFile.Length) {
            $errors.Add("size_mismatch:$($mapping.Target):$relative")
        } elseif ((Get-FileHash -LiteralPath $sourceFile.FullName -Algorithm SHA256).Hash -ne
                  (Get-FileHash -LiteralPath $targetFile.FullName -Algorithm SHA256).Hash) {
            $errors.Add("hash_mismatch:$($mapping.Target):$relative")
        }
    }
    foreach ($relative in $targetByPath.Keys) {
        if (-not $sourceByPath.ContainsKey($relative)) {
            $errors.Add("unexpected_generated:$($mapping.Target):$relative")
        }
    }
}

$workflowCopy = Join-Path $rootPath '.clinerules\workflows\validate.yml'
if (Test-Path -LiteralPath $workflowCopy -PathType Leaf) {
    $errors.Add('duplicate_github_workflow:.clinerules/workflows/validate.yml')
}

[ordered]@{
    status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }
    canonical = '.github'
    generated = @('.clinerules/agents', '.clinerules/skills', '.clinerules/hooks')
    checked_files = $checkedFiles
    errors = @($errors)
} | ConvertTo-Json -Depth 5
if ($errors.Count -gt 0) { exit 1 }
