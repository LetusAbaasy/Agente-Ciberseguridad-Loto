[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'Invoke-LotoInventoryIndex.ps1'
$root = Join-Path ([IO.Path]::GetTempPath()) ('loto-inventory-index-test-' + [Guid]::NewGuid().ToString('N'))
$inventory = Join-Path $root 'inventario'
try {
    [void][IO.Directory]::CreateDirectory($inventory)
    $source = Join-Path $inventory 'notice.txt'
    [IO.File]::WriteAllText($source, 'Aviso sintético CVE-2026-1234', (New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $inventory 'program.exe'), 'not executable')
    $build = & $script -Mode Build -Workspace $root | ConvertFrom-Json
    if ($build.status -ne 'partial' -or $build.indexed -ne 1 -or @($build.issues).Count -ne 1) { throw 'inventory_build' }
    $acl = Get-Acl -LiteralPath (Split-Path -Parent $build.index)
    if (-not $acl.AreAccessRulesProtected) { throw 'inventory_acl' }
    $found = & $script -Mode Search -Workspace $root -Query 'CVE-2026-1234' | ConvertFrom-Json
    if (@($found.matches).Count -ne 1 -or $found.matches[0].source_state -ne 'current' -or
        $found.matches[0].path -ne $source -or $found.matches[0].sha256 -ne (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash) { throw 'inventory_search' }
    $index = [IO.File]::ReadAllText($build.index, [Text.Encoding]::UTF8) | ConvertFrom-Json
    $index.items[0].text = 'Contenido manipulado CVE-2026-1234'
    [IO.File]::WriteAllText($build.index, ($index | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
    $rejected = $false
    try { $null = & $script -Mode Search -Workspace $root -Query 'CVE-2026-1234' } catch { $rejected = $true }
    if (-not $rejected) { throw 'inventory_tampered_text' }
    $null = & $script -Mode Build -Workspace $root
    [IO.File]::WriteAllText($source, 'Cambio posterior', (New-Object Text.UTF8Encoding($false)))
    $stale = & $script -Mode Search -Workspace $root -Query 'CVE-2026-1234' | ConvertFrom-Json
    if ($stale.matches[0].source_state -ne 'stale' -or $null -ne $stale.matches[0].excerpt) { throw 'inventory_stale' }
    $rebuilt = & $script -Mode Build -Workspace $root | ConvertFrom-Json
    if ($rebuilt.indexed -ne 1) { throw 'inventory_rebuild' }
    $notFound = & $script -Mode Search -Workspace $root -Query 'CVE-2026-1234' | ConvertFrom-Json
    if (@($notFound.matches).Count -ne 0) { throw 'inventory_stale_rebuild' }
    [IO.File]::Delete($source)
    $missing = & $script -Mode Search -Workspace $root -Query 'Cambio' | ConvertFrom-Json
    if ($missing.matches[0].source_state -ne 'missing' -or $null -ne $missing.matches[0].excerpt) { throw 'inventory_missing' }
    [IO.File]::WriteAllBytes((Join-Path $inventory 'invalid.txt'), [byte[]]@(0xff, 0xfe, 0xff))
    $invalid = & $script -Mode Build -Workspace $root | ConvertFrom-Json
    if ($invalid.status -ne 'partial' -or @($invalid.issues | Where-Object { $_ -like '*invalid.txt*' }).Count -ne 1) { throw 'inventory_invalid_utf8' }
    [ordered]@{ status = 'validated'; checks = @('build', 'private_acl', 'search', 'tampered_text', 'stale', 'rebuild', 'missing', 'unsupported', 'invalid_utf8') } | ConvertTo-Json
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
