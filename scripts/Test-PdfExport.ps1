[CmdletBinding()]
param(
    [string]$Root = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $Root = Split-Path -Parent $PSScriptRoot
    } elseif (Test-Path (Join-Path $PWD.Path '.github')) {
        $Root = $PWD.Path
    } elseif (Test-Path (Join-Path $PWD.Path '..\.github')) {
        $Root = [IO.Path]::GetFullPath((Join-Path $PWD.Path '..'))
    } else {
        $Root = $PWD.Path
    }
}
$rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
$exporter = Join-Path $rootPath '.github\skills\vulnerability-intelligence\scripts\Export-VulnerabilityReportPdf.ps1'
$errors = New-Object Collections.Generic.List[string]
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('agente-ciberseguridad-loto-pdf-' + [Guid]::NewGuid().ToString('N'))

try {
    New-Item -ItemType Directory -Path $tempRoot | Out-Null
    $markdownPath = Join-Path $tempRoot 'analisis.md'
    $pdfPath = Join-Path $tempRoot 'analisis.pdf'
    $markdown = @'
# Análisis de vulnerabilidades

**Clasificación:** Confidencial

## Resumen ejecutivo

La validación confirmó la generación local del reporte PDF sin navegador ni conversor externo. Conserva acentos: evaluación, clasificación y mitigación.

> Evidencia sintética destinada exclusivamente a validar la presentación.

### Prioridades

- Aplicar la actualización confirmada.
- Validar controles compensatorios.

1. Confirmar inventario.
2. Registrar el riesgo residual.

```powershell
Get-FileHash -Algorithm SHA256 .\informe.pdf
```

| Hallazgo | Severidad | Estado |
|---|---|---|
| CVE sintético de prueba | Media | No aplicable |
'@
    for ($index = 1; $index -le 90; $index++) {
        $markdown += "`n| Hallazgo sintético $index | Media | No aplicable |"
    }
    [IO.File]::WriteAllText($markdownPath, $markdown, (New-Object Text.UTF8Encoding($false)))

    $output = & $exporter -InputPath $markdownPath -OutputPath $pdfPath -Classification Confidencial 2>&1
    try { $result = ($output -join "`n") | ConvertFrom-Json } catch { $errors.Add('invalid_exporter_output') }
    if (-not (Test-Path -LiteralPath $pdfPath -PathType Leaf)) { $errors.Add('missing_pdf') }
    else {
        $bytes = [IO.File]::ReadAllBytes($pdfPath)
        $asciiText = [Text.Encoding]::ASCII.GetString($bytes)
        $winAnsiText = [Text.Encoding]::GetEncoding(1252).GetString($bytes)
        if ($bytes.Length -lt 500) { $errors.Add('pdf_too_small') }
        if (-not $asciiText.StartsWith('%PDF-1.4')) { $errors.Add('invalid_pdf_header') }
        if (-not $asciiText.TrimEnd().EndsWith('%%EOF')) { $errors.Add('invalid_pdf_eof') }
        if ($asciiText -notmatch '/Type /Catalog') { $errors.Add('missing_catalog') }
        if ($asciiText -notmatch '/Type /Page\b') { $errors.Add('missing_page') }
        if ($winAnsiText.IndexOf('ANALISIS DE VULNERABILIDADES', [StringComparison]::Ordinal) -lt 0) { $errors.Add('missing_report_title') }
        if ($winAnsiText.IndexOf('Confidencial', [StringComparison]::Ordinal) -lt 0) { $errors.Add('missing_classification') }
        if ($winAnsiText.IndexOf('LOTO-Styled-PDF', [StringComparison]::Ordinal) -ge 0) { $errors.Add('renderer_metadata_leaked_into_page') }
        foreach ($requiredStyle in @('/Helvetica-Bold','/Helvetica-Oblique','/Courier','0.059 0.153 0.259 rg','0.000 0.655 0.647 rg','Página 1 de')) {
            if ($winAnsiText.IndexOf($requiredStyle, [StringComparison]::Ordinal) -lt 0) { $errors.Add('missing_style:' + $requiredStyle) }
        }
        $startXrefMatch = [regex]::Match($asciiText, 'startxref\s+(\d+)\s+%%EOF')
        if (-not $startXrefMatch.Success) { $errors.Add('missing_startxref') }
        else {
            $xrefOffset = [int64]$startXrefMatch.Groups[1].Value
            if ($xrefOffset -ge $bytes.Length -or $asciiText.Substring([int]$xrefOffset, 4) -ne 'xref') { $errors.Add('invalid_startxref') }
        }
    }
    if ($null -ne $result) {
        if ([string]$result.status -ne 'exported') { $errors.Add('export_status') }
        if ([int]$result.pages -lt 2) { $errors.Add('multi_page_count') }
        if ([string]$result.renderer -ne 'LOTO-Styled-PDF-1.0') { $errors.Add('styled_renderer') }
        foreach ($feature in @('modern_header','classification_badge','typography','tables','code_blocks','page_numbers')) {
            if (@($result.features) -notcontains $feature) { $errors.Add('missing_feature:' + $feature) }
        }
        if ([string]$result.sha256 -ne (Get-FileHash -LiteralPath $pdfPath -Algorithm SHA256).Hash) { $errors.Add('sha256') }
    }
    $layoutMarkdown = "# Prueba de paginación`n`n"
    for ($index = 1; $index -le 33; $index++) { $layoutMarkdown += "- Línea previa $index`n" }
    $layoutMarkdown += "`n### Encabezado acompañado`n`n- Inicio del contenido " + ('palabra ' * 35) + " fin del contenido`n"
    $layoutMarkdown += "`n- " + ('texto ' * 2500) + "MARCADOR_FINAL_LARGO`n"
    $layoutInput = Join-Path $tempRoot 'paginacion.md'
    $layoutPdf = Join-Path $tempRoot 'paginacion.pdf'
    [IO.File]::WriteAllText($layoutInput, $layoutMarkdown, (New-Object Text.UTF8Encoding($false)))
    $null = & $exporter -InputPath $layoutInput -OutputPath $layoutPdf -Classification Confidencial
    $layoutText = [Text.Encoding]::GetEncoding(1252).GetString([IO.File]::ReadAllBytes($layoutPdf))
    $streams = [regex]::Matches($layoutText, '(?s)stream\r?\n(.*?)endstream')
    $headingTogether = $false
    foreach ($stream in $streams) {
        $content = $stream.Groups[1].Value
        if ($content.Contains('Encabezado acompañado') -and $content.Contains('Inicio del contenido')) { $headingTogether = $true }
        foreach ($match in [regex]::Matches($content, '1 0 0 1 68 ([0-9.]+) Tm')) {
            if ([double]::Parse($match.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture) -lt 62) { $errors.Add('list_text_below_content_area'); break }
        }
    }
    if (-not $headingTogether) { $errors.Add('orphan_heading') }
    if (-not $layoutText.Contains('MARCADOR_FINAL_LARGO')) { $errors.Add('long_list_item_truncated') }
} catch {
    $errors.Add($_.Exception.Message)
} finally {
    if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
}

[ordered]@{
    status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }
    exporter = '.github/skills/vulnerability-intelligence/scripts/Export-VulnerabilityReportPdf.ps1'
    checks = @('pdf_header','catalog','multi_page','modern_header','classification_badge','typography','tables','code_blocks','page_numbers','accent_encoding','startxref','sha256')
    errors = @($errors)
} | ConvertTo-Json -Depth 4
if ($errors.Count -gt 0) { exit 1 }
