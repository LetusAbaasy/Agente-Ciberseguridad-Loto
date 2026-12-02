[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Workspace,
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,
    [ValidateSet('es', 'en')]
    [string]$Language = 'es',
    [string[]]$DfirPath = @(),
    [string]$DfirConfigDirectory = (Join-Path $env:LOCALAPPDATA 'AgenteCiberseguridadLoto\diagnostics'),
    [string]$HexHealthPath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$packageRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')
if (-not [IO.Path]::IsPathRooted($Workspace) -or -not [IO.Path]::IsPathRooted($OutputDirectory)) { throw 'El espacio y la salida deben ser rutas absolutas.' }
$workspace = [IO.Path]::GetFullPath($Workspace).TrimEnd('\')
$output = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
Assert-SafePath -Path $workspace
Assert-SafePath -Path $output
if (-not (Test-Path -LiteralPath $workspace -PathType Container)) { throw 'El espacio de trabajo no existe.' }
if (Test-Path -LiteralPath $output) { throw 'La carpeta de salida debe ser nueva.' }
$inventoryPath = Join-Path $workspace $(if ($Language -eq 'en') { 'inventory' } else { 'inventario' })
$checks = New-Object Collections.Generic.List[object]
$tools = New-Object Collections.Generic.List[object]
$agents = New-Object Collections.Generic.List[object]
$checks.Add([ordered]@{ name = 'workspace'; status = 'available'; detail = $workspace })
$checks.Add([ordered]@{ name = 'inventory'; status = if (Test-Path -LiteralPath $inventoryPath -PathType Container) { 'available' } else { 'missing' }; detail = $inventoryPath })
try {
    $drive = New-Object IO.DriveInfo([IO.Path]::GetPathRoot($workspace))
    $checks.Add([ordered]@{ name = 'workspace_space'; status = 'measured'; detail = ('Bytes disponibles: ' + $drive.AvailableFreeSpace); available_bytes = $drive.AvailableFreeSpace })
} catch {
    $checks.Add([ordered]@{ name = 'workspace_space'; status = 'unavailable'; detail = $_.Exception.Message; available_bytes = $null })
}
try {
    $null = Get-ChildItem -LiteralPath $workspace -Force -ErrorAction Stop | Select-Object -First 1
    $checks.Add([ordered]@{ name = 'workspace_read'; status = 'available'; detail = 'Se pudo enumerar el espacio; no se comprobó escritura.' })
} catch {
    $checks.Add([ordered]@{ name = 'workspace_read'; status = 'unavailable'; detail = $_.Exception.Message })
}
foreach ($name in @('wsl.exe', 'age.exe', 'powershell.exe')) {
    $command = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $tools.Add([ordered]@{ name = $name; source = 'Windows'; status = if ($command) { 'present' } else { 'missing' }; path = if ($command) { $command.Source } else { $null } })
}
$agentDirectory = Join-Path $packageRoot '.github\agents'
Assert-SafePath -Path $agentDirectory
foreach ($file in @(Get-ChildItem -LiteralPath $agentDirectory -Filter '*.agent.md' -File -ErrorAction Stop)) {
    Assert-SafeItem -Item $file
    $agents.Add([ordered]@{ name = ($file.BaseName -replace '\.agent$', ''); path = $file.FullName; status = 'definition_present' })
}
$wslCommand = Get-Command 'wsl.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$distributions = @()
$wslStatus = 'missing'
$wslDetail = 'No se encontró wsl.exe.'
if ($wslCommand) {
    $result = @(& $wslCommand.Source --list --running --quiet 2>&1)
    if ($LASTEXITCODE -eq 0) {
        $distributions = @($result | ForEach-Object { ([string]$_).Replace([string][char]0, '').Trim() } | Where-Object { $_ })
        $wslStatus = if ($distributions.Count -gt 0) { 'running' } else { 'not_running' }
        $wslDetail = if ($distributions.Count -gt 0) { 'Distribuciones activas: ' + ($distributions -join ', ') } else { 'No hay distribuciones activas.' }
    } else {
        $wslStatus = 'unavailable'
        $wslDetail = "wsl.exe devolvió código $LASTEXITCODE."
    }
}
$checks.Add([ordered]@{ name = 'wsl'; status = $wslStatus; detail = $wslDetail; running_distributions = $distributions })
$hex = [ordered]@{ name = 'hexstrike'; status = 'not_checked'; detail = 'El estado MCP debe consultarse desde el host.'; version = $null }
if ($HexHealthPath) {
    Assert-SafePath -Path $HexHealthPath
    $health = [IO.File]::ReadAllText([IO.Path]::GetFullPath($HexHealthPath), [Text.Encoding]::UTF8) | ConvertFrom-Json
    if ($null -ne $health.PSObject.Properties['status'] -and $health.status -eq 'healthy') {
        $hex.status = 'reported_healthy'
        $hex.detail = 'Respuesta de salud suministrada por el host; no prueba seguridad ni cada herramienta.'
        if ($null -ne $health.PSObject.Properties['version']) { $hex.version = [string]$health.version }
        if ($null -ne $health.PSObject.Properties['tools_status']) {
            foreach ($property in $health.tools_status.PSObject.Properties) {
                if ($property.Value -isnot [bool]) { throw 'Estado de herramienta HexStrike inválido.' }
                $tools.Add([ordered]@{ name = $property.Name; source = 'HexStrike'; status = if ($property.Value) { 'reported_present' } else { 'reported_missing' }; path = $null })
            }
        }
    } else {
        $hex.status = 'unavailable'
        $hex.detail = 'La respuesta de salud suministrada no indica estado healthy.'
    }
}
$checks.Add($hex)
[void][IO.Directory]::CreateDirectory($output)
Assert-SafePath -Path $output
if ($DfirPath.Count -eq 0) {
    $configured = & (Join-Path $PSScriptRoot 'Set-LotoDfirPaths.ps1') -Mode Read -ConfigDirectory $DfirConfigDirectory | ConvertFrom-Json
    $DfirPath = @($configured.paths)
}
$availableDfir = New-Object Collections.Generic.List[string]
foreach ($path in $DfirPath) {
    if (-not [IO.Path]::IsPathRooted($path)) { throw 'Las rutas DFIR deben ser absolutas.' }
    Assert-SafePath -Path $path
    if (Test-Path -LiteralPath $path -PathType Container) { $availableDfir.Add($path) }
    else { $checks.Add([ordered]@{ name = 'dfir_path'; status = 'unavailable'; detail = $path }) }
}
if ($availableDfir.Count -gt 0) {
    $dfirOutput = Join-Path $output 'dfir-inventory.json'
    $dfirResult = & (Join-Path $PSScriptRoot 'New-DfirToolInventory.ps1') -Paths $availableDfir.ToArray() -OutputPath $dfirOutput | ConvertFrom-Json
    $dfir = [IO.File]::ReadAllText($dfirOutput, [Text.Encoding]::UTF8) | ConvertFrom-Json
    foreach ($item in @($dfir.items)) {
        $tools.Add([ordered]@{ name = [IO.Path]::GetFileName([string]$item.path); source = 'DFIR'; status = [string]$item.kind; path = [string]$item.path })
    }
    $checks.Add([ordered]@{ name = 'dfir_inventory'; status = [string]$dfirResult.status; detail = "Candidatos: $($dfirResult.count). No se ejecutaron herramientas."; path = $dfirOutput })
} elseif ($DfirPath.Count -eq 0) {
    $checks.Add([ordered]@{ name = 'dfir_inventory'; status = 'not_configured'; detail = 'El usuario aún no indicó una ruta de herramientas.' })
}
$report = [ordered]@{
    schema_version = '1.0'; generated_utc = [DateTimeOffset]::UtcNow.ToString('o')
    checks = $checks.ToArray(); tools = $tools.ToArray(); agents = $agents.ToArray()
    limitations = @('La presencia de un archivo no demuestra instalación, licencia ni funcionamiento.', 'Las definiciones de agente no prueban que el host las haya cargado.', 'Las rutas y el inventario pueden ser sensibles; el reporte no cifra ni configura permisos.')
}
$jsonPath = Join-Path $output 'diagnostics.json'
$htmlPath = Join-Path $output 'diagnostics.html'
[IO.File]::WriteAllText($jsonPath, (ConvertTo-Json -InputObject $report -Depth 10), (New-Object Text.UTF8Encoding($false)))
$lines = New-Object Collections.Generic.List[string]
$lines.Add('<!doctype html><html lang="es"><meta charset="utf-8"><title>Diagnóstico Loto</title><body>')
$lines.Add('<h1>Diagnóstico Loto</h1><h2>Estado</h2><table><tr><th>Componente</th><th>Estado</th><th>Detalle</th></tr>')
foreach ($check in $checks) {
    $lines.Add('<tr><td>' + [Net.WebUtility]::HtmlEncode([string]$check.name) + '</td><td>' + [Net.WebUtility]::HtmlEncode([string]$check.status) + '</td><td>' + [Net.WebUtility]::HtmlEncode([string]$check.detail) + '</td></tr>')
}
$lines.Add('</table><h2>Herramientas</h2><table><tr><th>Nombre</th><th>Origen</th><th>Estado</th><th>Ruta</th></tr>')
foreach ($tool in $tools) {
    $lines.Add('<tr><td>' + [Net.WebUtility]::HtmlEncode([string]$tool.name) + '</td><td>' + [Net.WebUtility]::HtmlEncode([string]$tool.source) + '</td><td>' + [Net.WebUtility]::HtmlEncode([string]$tool.status) + '</td><td>' + [Net.WebUtility]::HtmlEncode([string]$tool.path) + '</td></tr>')
}
$lines.Add('</table><h2>Agentes</h2><ul>')
foreach ($agent in $agents) { $lines.Add('<li>' + [Net.WebUtility]::HtmlEncode([string]$agent.name) + ' — definición presente</li>') }
$lines.Add('</ul></body></html>')
[IO.File]::WriteAllLines($htmlPath, $lines.ToArray(), (New-Object Text.UTF8Encoding($false)))
[ordered]@{ status = 'generated'; json = $jsonPath; html = $htmlPath; checks = $checks.ToArray(); tool_count = $tools.Count; agent_count = $agents.Count } | ConvertTo-Json -Depth 8
