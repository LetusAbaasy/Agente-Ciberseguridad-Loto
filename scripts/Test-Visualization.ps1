[CmdletBinding()]
param(
    [string]$Root = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $Root = Split-Path -Parent $PSScriptRoot }
    elseif (Test-Path (Join-Path $PWD.Path '.github')) { $Root = $PWD.Path }
    elseif (Test-Path (Join-Path $PWD.Path '..\.github')) { $Root = [IO.Path]::GetFullPath((Join-Path $PWD.Path '..')) }
    else { $Root = $PWD.Path }
}
$rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
$generator = Join-Path $rootPath '.github\skills\data-visualization\scripts\New-DataVisualization.ps1'
$errors = New-Object Collections.Generic.List[string]
$results = New-Object Collections.Generic.List[object]
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('agente-ciberseguridad-loto-visual-' + [Guid]::NewGuid().ToString('N'))

$specs = [ordered]@{
    bar = [ordered]@{ schema_version='1.0'; title='Hallazgos por severidad'; subtitle='Resumen sintético'; classification='Confidencial'; type='bar'; x_label='Severidad'; y_label='Cantidad'; source_note='Datos sintéticos de validación'; series=@([ordered]@{name='Hallazgos';values=@([ordered]@{label='Crítica';value=2},[ordered]@{label='Alta';value=5},[ordered]@{label='Media';value=8})}) }
    line = [ordered]@{ schema_version='1.0'; title='Tendencia de alertas'; subtitle='Serie temporal sintética'; classification='Interna'; type='line'; x_label='Periodo'; y_label='Alertas'; source_note='Datos sintéticos de validación'; series=@([ordered]@{name='Alertas';values=@([ordered]@{label='Ene';value=12},[ordered]@{label='Feb';value=8},[ordered]@{label='Mar';value=5})}) }
    pie = [ordered]@{ schema_version='1.0'; title='Distribución de controles'; subtitle='Cobertura sintética'; classification='Pública'; type='pie'; source_note='Datos sintéticos de validación'; series=@([ordered]@{name='Cobertura';values=@([ordered]@{label='Validado';value=60},[ordered]@{label='Parcial';value=25},[ordered]@{label='Pendiente';value=15})}) }
    funnel = [ordered]@{ schema_version='1.0'; title='Embudo de eventos'; subtitle='Analítica comportamental agregada'; classification='Confidencial'; type='funnel'; source_note='Eventos agregados y anonimizados'; series=@([ordered]@{name='Conversión';values=@([ordered]@{label='Visitas';value=1000},[ordered]@{label='Interacciones';value=540},[ordered]@{label='Objetivo';value=120})}) }
    heatmap = [ordered]@{ schema_version='1.0'; title='Mapa de calor de actividad'; subtitle='Conteos agregados por hora'; classification='Confidencial'; type='heatmap'; source_note='Datos sintéticos sin identificadores'; x_labels=@('08:00','12:00','16:00'); y_labels=@('Lun','Mar','Mié'); matrix=@(@(2,8,4),@(3,10,7),@(1,5,9)) }
}

try {
    New-Item -ItemType Directory -Path $tempRoot | Out-Null
    foreach ($name in $specs.Keys) {
        $specPath = Join-Path $tempRoot ($name + '.json')
        $svgPath = Join-Path $tempRoot ($name + '.svg')
        [IO.File]::WriteAllText($specPath, (($specs[$name] | ConvertTo-Json -Depth 8) + "`r`n"), (New-Object Text.UTF8Encoding($false)))
        $output = & $generator -SpecPath $specPath -OutputPath $svgPath 2>&1
        try { $result = ($output -join "`n") | ConvertFrom-Json } catch { $errors.Add("${name}:invalid_output"); continue }
        if ([string]$result.status -ne 'generated') { $errors.Add("${name}:status") }
        if ([string]$result.type -ne $name) { $errors.Add("${name}:type") }
        if ([int]$result.external_resources -ne 0) { $errors.Add("${name}:external_resources") }
        if (-not (Test-Path -LiteralPath $svgPath -PathType Leaf)) { $errors.Add("${name}:missing_svg"); continue }
        $svg = [IO.File]::ReadAllText($svgPath, [Text.Encoding]::UTF8)
        try { [xml]$document = $svg } catch { $errors.Add("${name}:invalid_xml"); continue }
        if ($document.DocumentElement.LocalName -ne 'svg') { $errors.Add("${name}:root") }
        if ($svg -match '(?i)<script|<foreignObject|\s(?:href|src)\s*=|url\s*\(') { $errors.Add("${name}:active_or_external_content") }
        foreach ($required in @('AGENTE CIBERSEGURIDAD LOTO','Clasificación','Fuente:','Generado:')) { if ($svg.IndexOf($required, [StringComparison]::Ordinal) -lt 0) { $errors.Add("${name}:missing:$required") } }
        if ([string]$result.sha256 -ne (Get-FileHash -LiteralPath $svgPath -Algorithm SHA256).Hash) { $errors.Add("${name}:sha256") }
        $results.Add([pscustomobject]@{ type=$name; size_bytes=(Get-Item $svgPath).Length; sha256=$result.sha256 })
    }

    $invalidSpec = Join-Path $tempRoot 'invalid-heatmap.json'
    $invalidSvg = Join-Path $tempRoot 'invalid-heatmap.svg'
    $invalid = [ordered]@{ schema_version='1.0'; title='Inválido'; classification='Confidencial'; type='heatmap'; source_note='Sintético'; x_labels=@('A','B'); y_labels=@('Uno'); matrix=@(@(1)) }
    [IO.File]::WriteAllText($invalidSpec, ($invalid | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
    $process = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$generator,'-SpecPath',$invalidSpec,'-OutputPath',$invalidSvg) -Wait -PassThru -WindowStyle Hidden
    if ($process.ExitCode -eq 0 -or (Test-Path -LiteralPath $invalidSvg)) { $errors.Add('negative_heatmap_failed_open') }
} catch {
    $errors.Add($_.Exception.Message)
} finally {
    if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
}

[ordered]@{
    status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }
    generator = '.github/skills/data-visualization/scripts/New-DataVisualization.ps1'
    formats = @('bar','line','pie','heatmap','funnel')
    results = $results.ToArray()
    errors = $errors.ToArray()
    human_review_required = $true
} | ConvertTo-Json -Depth 5
if ($errors.Count -gt 0) { exit 1 }
