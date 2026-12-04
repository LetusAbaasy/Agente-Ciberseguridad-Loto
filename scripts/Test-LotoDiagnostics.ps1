[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'Get-LotoDiagnostics.ps1'
$root = Join-Path ([IO.Path]::GetTempPath()) ('loto-diagnostics-test-' + [Guid]::NewGuid().ToString('N'))
try {
    $workspace = Join-Path $root 'workspace'
    $usb = Join-Path $root 'usb'
    $usb2 = Join-Path $root 'usb2'
    $config = Join-Path $root 'config'
    $output = Join-Path $root 'output'
    [void][IO.Directory]::CreateDirectory((Join-Path $workspace 'inventario'))
    [void][IO.Directory]::CreateDirectory($usb)
    [void][IO.Directory]::CreateDirectory($usb2)
    [IO.File]::WriteAllText((Join-Path $usb 'forensic.exe'), 'synthetic file, do not execute')
    [IO.File]::WriteAllText((Join-Path $usb2 'other.exe'), 'synthetic file, do not execute')
    $saved = & (Join-Path $PSScriptRoot 'Set-LotoDfirPaths.ps1') -Mode Save -Paths @($usb, $usb2) -ConfigDirectory $config | ConvertFrom-Json
    if ($saved.status -ne 'saved' -or @($saved.paths).Count -ne 2) { throw 'diagnostics_save_paths' }
    $read = & (Join-Path $PSScriptRoot 'Set-LotoDfirPaths.ps1') -Mode Read -ConfigDirectory $config | ConvertFrom-Json
    if ($read.status -ne 'configured' -or @($read.paths).Count -ne 2) { throw 'diagnostics_read_paths' }
    $rejected = $false
    try { $null = & (Join-Path $PSScriptRoot 'Set-LotoDfirPaths.ps1') -Mode Save -Paths @($usb) -ConfigDirectory $config } catch { $rejected = $true }
    if (-not $rejected) { throw 'diagnostics_config_overwrite' }
    $health = Join-Path $root 'health.json'
    [IO.File]::WriteAllText($health, '{"status":"healthy","version":"synthetic","tools_status":{"<script>":true,"missing":false}}')
    $result = & $script -Workspace $workspace -OutputDirectory $output -DfirConfigDirectory $config -HexHealthPath $health | ConvertFrom-Json
    $expectedAgents = @(Get-ChildItem -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) '.github\agents') -Filter '*.agent.md' -File | ForEach-Object { $_.BaseName -replace '\.agent$', '' } | Sort-Object)
    if ($result.status -ne 'generated' -or $expectedAgents.Count -eq 0 -or $result.agent_count -ne $expectedAgents.Count) { throw 'diagnostics_result' }
    $data = [IO.File]::ReadAllText($result.json, [Text.Encoding]::UTF8) | ConvertFrom-Json
    $actualAgents = @($data.agents | ForEach-Object { $_.name } | Sort-Object)
    if ($actualAgents.Count -ne $expectedAgents.Count -or
        @(Compare-Object -ReferenceObject $expectedAgents -DifferenceObject $actualAgents).Count -ne 0 -or
        @($data.agents | Where-Object { $_.status -ne 'definition_present' }).Count -ne 0) { throw 'diagnostics_agents' }
    if (@($data.tools | Where-Object { $_.name -in @('forensic.exe', 'other.exe') -and $_.status -eq 'software_candidate' }).Count -ne 2 -or
        @($data.checks | Where-Object { $_.name -eq 'hexstrike' -and $_.status -eq 'reported_healthy' }).Count -ne 1) { throw 'diagnostics_tools' }
    $html = [IO.File]::ReadAllText($result.html, [Text.Encoding]::UTF8)
    if ($html.Contains('<script>') -or -not $html.Contains('&lt;script&gt;')) { throw 'diagnostics_html_escape' }
    Remove-Item -LiteralPath $usb2 -Recurse -Force
    $offlineResult = & $script -Workspace $workspace -OutputDirectory (Join-Path $root 'offline-output') -DfirConfigDirectory $config | ConvertFrom-Json
    if (@($offlineResult.checks | Where-Object { $_.name -eq 'dfir_path' -and $_.status -eq 'unavailable' }).Count -ne 1 -or
        @($offlineResult.checks | Where-Object { $_.name -eq 'dfir_inventory' }).Count -ne 1) { throw 'diagnostics_unavailable_path' }
    $rejected = $false
    try { $null = & $script -Workspace $workspace -OutputDirectory $output } catch { $rejected = $true }
    if (-not $rejected) { throw 'diagnostics_overwrite' }
    [ordered]@{ status = 'validated'; checks = @('agents', 'dfir_paths_persisted', 'dfir_unavailable_path', 'dfir_no_execution', 'health', 'html_escape', 'no_overwrite') } | ConvertTo-Json
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
