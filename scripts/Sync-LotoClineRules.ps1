[CmdletBinding(SupportsShouldProcess = $true)]
param([string]$Root = '')

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Split-Path -Parent $PSScriptRoot
}
$rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
. (Join-Path $rootPath 'scripts\Loto.SafePaths.ps1')
Assert-SafePath -Path $rootPath

function Get-FileSha256([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '')
    } finally {
        $sha.Dispose()
        $stream.Dispose()
    }
}

$mappings = @(
    [pscustomobject]@{ Source = '.github\agents'; Target = '.clinerules\agents' },
    [pscustomobject]@{ Source = '.github\skills'; Target = '.clinerules\skills' },
    [pscustomobject]@{ Source = '.github\hooks'; Target = '.clinerules\hooks' }
)
$copyOperations = New-Object Collections.Generic.List[object]
$staleFiles = New-Object Collections.Generic.List[string]
$targetDirectories = New-Object Collections.Generic.List[string]

foreach ($mapping in $mappings) {
    $sourcePath = Join-Path $rootPath $mapping.Source
    $targetPath = Join-Path $rootPath $mapping.Target
    if (-not (Test-Path -LiteralPath $sourcePath -PathType Container)) {
        throw "Falta la fuente canónica: $sourcePath"
    }
    Assert-SafePath -Path (Split-Path -Parent $targetPath)

    $sourceFiles = @(Get-SafeTreeItem -Root $sourcePath | Where-Object { -not $_.PSIsContainer })
    if ($sourceFiles.Count -eq 0) { throw "La fuente no contiene archivos: $sourcePath" }

    $expected = @{}
    foreach ($sourceFile in $sourceFiles) {
        $relative = $sourceFile.FullName.Substring($sourcePath.Length).TrimStart('\')
        $expected[$relative] = $true
        $destinationFile = Join-Path $targetPath $relative
        $copy = $true
        if (Test-Path -LiteralPath $destinationFile) {
            $destinationItem = Get-Item -LiteralPath $destinationFile -Force
            Assert-SafeItem -Item $destinationItem
            if ($destinationItem.PSIsContainer) { throw "Una carpeta ocupa la ruta de archivo destino: $destinationFile" }
            $sourceHash = Get-FileSha256 $sourceFile.FullName
            $destinationHash = Get-FileSha256 $destinationFile
            $copy = $sourceHash -ne $destinationHash
        }
        if ($copy) {
            $copyOperations.Add([pscustomobject]@{ Source = $sourceFile.FullName; Target = $destinationFile })
        }
    }

    if (Test-Path -LiteralPath $targetPath) {
        $targetItems = @(Get-SafeTreeItem -Root $targetPath)
        foreach ($targetItem in $targetItems) {
            if ($targetItem.PSIsContainer) {
                $targetDirectories.Add($targetItem.FullName)
                continue
            }
            $relative = $targetItem.FullName.Substring($targetPath.Length).TrimStart('\')
            if (-not $expected.ContainsKey($relative)) { $staleFiles.Add($targetItem.FullName) }
        }
    }
}

$status = 'planned'
if ($PSCmdlet.ShouldProcess($rootPath, 'Sincronizar agentes, habilidades y hooks de Cline desde .github')) {
    foreach ($mapping in $mappings) {
        $targetPath = Join-Path $rootPath $mapping.Target
        if (-not (Test-Path -LiteralPath $targetPath -PathType Container)) {
            New-Item -ItemType Directory -Path $targetPath -Force | Out-Null
        }
    }
    foreach ($operation in $copyOperations) {
        $parent = Split-Path -Parent $operation.Target
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        Copy-Item -LiteralPath $operation.Source -Destination $operation.Target -Force
    }
    foreach ($staleFile in $staleFiles) {
        Remove-Item -LiteralPath $staleFile -Force
    }
    foreach ($directory in @($targetDirectories | Sort-Object Length -Descending -Unique)) {
        if (Test-Path -LiteralPath $directory -PathType Container) {
            $children = @(Get-ChildItem -LiteralPath $directory -Force)
            if ($children.Count -eq 0) { Remove-Item -LiteralPath $directory -Force }
        }
    }
    $workflowCopy = Join-Path $rootPath '.clinerules\workflows\validate.yml'
    if (Test-Path -LiteralPath $workflowCopy -PathType Leaf) {
        Assert-SafeItem -Item (Get-Item -LiteralPath $workflowCopy -Force)
        Remove-Item -LiteralPath $workflowCopy -Force
        $workflowDirectory = Split-Path -Parent $workflowCopy
        Assert-SafePath -Path $workflowDirectory
        if (Test-Path -LiteralPath $workflowDirectory -PathType Container) {
            $workflowChildren = @(Get-ChildItem -LiteralPath $workflowDirectory -Force)
            if ($workflowChildren.Count -eq 0) { Remove-Item -LiteralPath $workflowDirectory -Force }
        }
    }
    $status = 'synchronized'
}

[ordered]@{
    status = $status
    canonical = '.github'
    generated = @('.clinerules/agents', '.clinerules/skills', '.clinerules/hooks')
    copied_files = $copyOperations.Count
    removed_stale_files = $staleFiles.Count
    human_review_required = $true
} | ConvertTo-Json -Depth 4
