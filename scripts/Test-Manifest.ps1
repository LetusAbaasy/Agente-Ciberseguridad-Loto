[CmdletBinding()]
param([string]$Root = '')

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$updater = Join-Path $Root 'scripts\Update-Manifest.ps1'
. (Join-Path $Root 'scripts\Loto.SafePaths.ps1')
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('loto-manifest-test-' + [guid]::NewGuid().ToString('N'))
$package = Join-Path $tempRoot 'package'
$outside = Join-Path $tempRoot 'outside'
$junction = Join-Path $package 'linked'
try {
    $null = New-Item -ItemType Directory -Path $package, $outside
    [IO.File]::WriteAllText((Join-Path $package 'sample.txt'), 'synthetic')
    [IO.File]::WriteAllText((Join-Path $outside 'external.txt'), 'outside')
    $created = (& $updater -Mode Create -Root $package -Classification Confidencial | ConvertFrom-Json)
    if ($created.status -ne 'created') { throw 'manifest_create_failed' }
    $verified = (& $updater -Mode Verify -Root $package | ConvertFrom-Json)
    if ($verified.status -ne 'verified') { throw 'manifest_verify_failed' }
    [IO.File]::WriteAllText((Join-Path $package 'sample.txt'), 'tampered')
    $tampered = (& $updater -Mode Verify -Root $package | ConvertFrom-Json)
    if ($tampered.status -ne 'failed' -or @($tampered.errors) -notcontains 'sha256:sample.txt') { throw 'modified_file_not_detected' }
    $null = & $env:ComSpec /c "mklink /J `"$junction`" `"$outside`""
    if ($LASTEXITCODE -ne 0) { throw 'junction_creation_failed' }
    $rejected = $false
    try {
        $null = & $updater -Mode Verify -Root $package
        if ($LASTEXITCODE -ne 0) { $rejected = $true }
    } catch { if ($_.Exception.Message -match '0xA0000003|No se permiten enlaces simbólicos|No se permiten junctions') { $rejected = $true } else { throw } }
    if (-not $rejected) { throw 'directory_junction_not_rejected' }
    $rejected = $false
    try {
        $null = & $updater -Mode Verify -Root $junction
        if ($LASTEXITCODE -ne 0) { $rejected = $true }
    } catch { if ($_.Exception.Message -match '0xA0000003|No se permiten enlaces simbólicos|No se permiten junctions') { $rejected = $true } else { throw } }
    if (-not $rejected) { throw 'root_junction_not_rejected' }
    $rejected = $false
    try {
        $null = @(Get-SafeTreeItem -Root $package)
        $rejected = $false
    } catch { if ($_.Exception.Message -match '0xA0000003|No se permiten enlaces simbólicos|No se permiten junctions') { $rejected = $true } else { throw } }
    if (-not $rejected) { throw 'tree_junction_not_rejected' }
    $rejected = $false
    try {
        $null = & (Join-Path $Root 'scripts\Install-AgenteCiberseguridadLoto.ps1') -Workspace $junction -WhatIf
        if ($LASTEXITCODE -ne 0) { $rejected = $true }
    } catch { if ($_.Exception.Message -match '0xA0000003|No se permiten enlaces simbólicos|No se permiten junctions') { $rejected = $true } else { throw } }
    if (-not $rejected) { throw 'installer_junction_not_rejected' }
    [ordered]@{ status = 'validated'; checks = @('create_verify', 'tampered_file', 'nested_junction', 'root_junction', 'safe_tree_junction', 'installer_junction') } | ConvertTo-Json
} finally {
    if (Test-Path -LiteralPath $junction) { [IO.Directory]::Delete($junction) }
    if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
}
