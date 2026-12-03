[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SpecPath,
    [Parameter(Mandatory = $true)]
    [string]$OutputPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$specFullPath = [IO.Path]::GetFullPath($SpecPath)
$outputFullPath = [IO.Path]::GetFullPath($OutputPath)
if (-not (Test-Path -LiteralPath $specFullPath -PathType Leaf)) { throw "No existe la especificación: $specFullPath" }
if ([IO.Path]::GetExtension($specFullPath) -ne '.json') { throw 'La especificación debe ser JSON.' }
if ([IO.Path]::GetExtension($outputFullPath) -ne '.svg') { throw 'La salida debe usar la extensión .svg.' }
$outputDirectory = Split-Path -Parent $outputFullPath
if (-not (Test-Path -LiteralPath $outputDirectory -PathType Container)) { throw "No existe el directorio de salida: $outputDirectory" }

$spec = Get-Content -LiteralPath $specFullPath -Raw -Encoding UTF8 | ConvertFrom-Json
$allowedTypes = @('bar','line','pie','heatmap','funnel')
$allowedClassifications = @('Pública','Interna','Confidencial','Restringida')
if ([string]$spec.schema_version -ne '1.0') { throw 'schema_version debe ser 1.0.' }
if ([string]::IsNullOrWhiteSpace([string]$spec.title)) { throw 'title es obligatorio.' }
if ($allowedTypes -notcontains [string]$spec.type) { throw "Tipo no soportado: $($spec.type)" }
if ($allowedClassifications -notcontains [string]$spec.classification) { throw "Clasificación no soportada: $($spec.classification)" }
if ([string]::IsNullOrWhiteSpace([string]$spec.source_note)) { throw 'source_note es obligatorio para trazabilidad.' }

$culture = [Globalization.CultureInfo]::InvariantCulture
$width = 1200.0
$height = 720.0
$plotLeft = 115.0
$plotTop = 185.0
$plotWidth = 1020.0
$plotHeight = 430.0
$navy = '#0F2742'
$teal = '#00A7A5'
$slate = '#41515F'
$muted = '#6B7986'
$light = '#F3F7F9'
$grid = '#D6E0E6'
$palette = @('#00A7A5','#2F6FED','#8B5CF6','#E9833A','#D64550','#3A9D5D','#C58A00','#61758A','#D45AA0','#00A2D4','#6E8B3D','#8A6D5A')

function F([double]$Value) { return $Value.ToString('0.###', $culture) }
function X([string]$Value) { return [Security.SecurityElement]::Escape([string]$Value) }
function Is-Finite([double]$Value) { return -not [double]::IsNaN($Value) -and -not [double]::IsInfinity($Value) }
function Add-Text([Text.StringBuilder]$Builder, [double]$X, [double]$Y, [string]$Text, [double]$Size, [string]$Color, [string]$Weight = '400', [string]$Anchor = 'start') {
    $null = $Builder.AppendLine("<text x=`"$(F $X)`" y=`"$(F $Y)`" fill=`"$Color`" font-family=`"Segoe UI,Arial,sans-serif`" font-size=`"$(F $Size)`" font-weight=`"$Weight`" text-anchor=`"$Anchor`">$(X $Text)</text>")
}
function Add-Rect([Text.StringBuilder]$Builder, [double]$X, [double]$Y, [double]$Width, [double]$Height, [string]$Fill, [double]$Radius = 0, [string]$Stroke = 'none') {
    $null = $Builder.AppendLine("<rect x=`"$(F $X)`" y=`"$(F $Y)`" width=`"$(F $Width)`" height=`"$(F $Height)`" rx=`"$(F $Radius)`" fill=`"$Fill`" stroke=`"$Stroke`"/>")
}
function Add-Line([Text.StringBuilder]$Builder, [double]$X1, [double]$Y1, [double]$X2, [double]$Y2, [string]$Stroke, [double]$StrokeWidth = 1) {
    $null = $Builder.AppendLine("<line x1=`"$(F $X1)`" y1=`"$(F $Y1)`" x2=`"$(F $X2)`" y2=`"$(F $Y2)`" stroke=`"$Stroke`" stroke-width=`"$(F $StrokeWidth)`"/>")
}
function Get-Color([object]$Series, [int]$Index) {
    if ($null -ne $Series.PSObject.Properties['color'] -and [string]$Series.color -match '^#[0-9A-Fa-f]{6}$') { return [string]$Series.color }
    return $palette[$Index % $palette.Count]
}
function Get-Series {
    if ($null -eq $spec.PSObject.Properties['series']) { throw 'series es obligatorio para este tipo.' }
    $series = @($spec.series)
    if ($series.Count -lt 1 -or $series.Count -gt 12) { throw 'series debe contener entre 1 y 12 elementos.' }
    foreach ($item in $series) {
        if ([string]::IsNullOrWhiteSpace([string]$item.name)) { throw 'Cada serie requiere name.' }
        $values = @($item.values)
        if ($values.Count -lt 1 -or $values.Count -gt 80) { throw 'Cada serie debe contener entre 1 y 80 valores.' }
        foreach ($point in $values) {
            if ([string]::IsNullOrWhiteSpace([string]$point.label)) { throw 'Cada valor requiere label.' }
            $number = [double]$point.value
            if (-not (Is-Finite $number)) { throw 'Los valores deben ser números finitos.' }
        }
    }
    return $series
}

$svg = New-Object Text.StringBuilder
$null = $svg.AppendLine('<?xml version="1.0" encoding="UTF-8"?>')
$svgNamespace = 'http:' + '//www.w3.org/2000/svg'
$null = $svg.AppendLine("<svg xmlns=`"$svgNamespace`" width=`"1200`" height=`"720`" viewBox=`"0 0 1200 720`" role=`"img`" aria-labelledby=`"title description`">")
$null = $svg.AppendLine("<title id=`"title`">$(X ([string]$spec.title))</title>")
$description = if ($null -ne $spec.PSObject.Properties['subtitle']) { [string]$spec.subtitle } else { 'Visualización local Agente Ciberseguridad Loto' }
$null = $svg.AppendLine("<desc id=`"description`">$(X $description). Clasificación: $(X ([string]$spec.classification)).</desc>")
Add-Rect $svg 0 0 $width $height '#FFFFFF'
Add-Rect $svg 0 0 $width 132 $navy
Add-Rect $svg 0 0 12 132 $teal
Add-Text $svg 48 52 'AGENTE CIBERSEGURIDAD LOTO · ANALÍTICA VISUAL' 18 '#A9C3D5' '600'
Add-Text $svg 48 92 ([string]$spec.title) 30 '#FFFFFF' '700'
if (-not [string]::IsNullOrWhiteSpace($description)) { Add-Text $svg 48 119 $description 14 '#D5E2EA' '400' }
$badgeText = [string]$spec.classification
$badgeWidth = [Math]::Max(105, 35 + ($badgeText.Length * 8))
Add-Rect $svg ($width - 48 - $badgeWidth) 42 $badgeWidth 34 $teal 17
Add-Text $svg ($width - 48 - ($badgeWidth / 2)) 65 $badgeText 14 '#FFFFFF' '700' 'middle'

switch ([string]$spec.type) {
    'bar' {
        $series = @(Get-Series)
        $labels = @($series[0].values | ForEach-Object { [string]$_.label })
        foreach ($item in $series) { if (@($item.values).Count -ne $labels.Count) { throw 'Todas las series de barras deben tener la misma cantidad de valores.' } }
        $numbers = @($series | ForEach-Object { $_.values | ForEach-Object { [double]$_.value } })
        $minValue = [Math]::Min(0, ($numbers | Measure-Object -Minimum).Minimum)
        $maxValue = [Math]::Max(0, ($numbers | Measure-Object -Maximum).Maximum)
        if ($maxValue -eq $minValue) { $maxValue = $minValue + 1 }
        for ($tick = 0; $tick -le 5; $tick++) {
            $y = $plotTop + $plotHeight - (($tick / 5.0) * $plotHeight)
            Add-Line $svg $plotLeft $y ($plotLeft + $plotWidth) $y $grid
            $value = $minValue + (($tick / 5.0) * ($maxValue - $minValue))
            Add-Text $svg ($plotLeft - 12) ($y + 5) ($value.ToString('0.##', $culture)) 12 $muted '400' 'end'
        }
        $groupWidth = $plotWidth / $labels.Count
        $barWidth = [Math]::Max(4, [Math]::Min(52, ($groupWidth * 0.72) / $series.Count))
        $zeroY = $plotTop + (($maxValue / ($maxValue - $minValue)) * $plotHeight)
        for ($labelIndex = 0; $labelIndex -lt $labels.Count; $labelIndex++) {
            for ($seriesIndex = 0; $seriesIndex -lt $series.Count; $seriesIndex++) {
                $value = [double]$series[$seriesIndex].values[$labelIndex].value
                $valueY = $plotTop + (($maxValue - $value) / ($maxValue - $minValue) * $plotHeight)
                $x = $plotLeft + ($labelIndex * $groupWidth) + (($groupWidth - ($barWidth * $series.Count)) / 2) + ($seriesIndex * $barWidth)
                $y = [Math]::Min($zeroY, $valueY)
                $barHeight = [Math]::Max(1, [Math]::Abs($zeroY - $valueY))
                Add-Rect $svg $x $y ($barWidth - 2) $barHeight (Get-Color $series[$seriesIndex] $seriesIndex) 3
            }
            Add-Text $svg ($plotLeft + (($labelIndex + 0.5) * $groupWidth)) ($plotTop + $plotHeight + 24) $labels[$labelIndex] 11 $slate '400' 'middle'
        }
        for ($seriesIndex = 0; $seriesIndex -lt $series.Count; $seriesIndex++) {
            $legendX = $plotLeft + ($seriesIndex * 170)
            Add-Rect $svg $legendX 655 14 14 (Get-Color $series[$seriesIndex] $seriesIndex) 3
            Add-Text $svg ($legendX + 22) 667 ([string]$series[$seriesIndex].name) 12 $slate
        }
    }
    'line' {
        $series = @(Get-Series)
        $labels = @($series[0].values | ForEach-Object { [string]$_.label })
        foreach ($item in $series) { if (@($item.values).Count -ne $labels.Count) { throw 'Todas las series de línea deben tener la misma cantidad de valores.' } }
        $numbers = @($series | ForEach-Object { $_.values | ForEach-Object { [double]$_.value } })
        $minValue = ($numbers | Measure-Object -Minimum).Minimum
        $maxValue = ($numbers | Measure-Object -Maximum).Maximum
        if ($maxValue -eq $minValue) { $maxValue = $minValue + 1 }
        for ($tick = 0; $tick -le 5; $tick++) {
            $y = $plotTop + $plotHeight - (($tick / 5.0) * $plotHeight)
            Add-Line $svg $plotLeft $y ($plotLeft + $plotWidth) $y $grid
            $value = $minValue + (($tick / 5.0) * ($maxValue - $minValue))
            Add-Text $svg ($plotLeft - 12) ($y + 5) ($value.ToString('0.##', $culture)) 12 $muted '400' 'end'
        }
        for ($seriesIndex = 0; $seriesIndex -lt $series.Count; $seriesIndex++) {
            $points = New-Object Collections.Generic.List[string]
            for ($pointIndex = 0; $pointIndex -lt $labels.Count; $pointIndex++) {
                $x = if ($labels.Count -eq 1) { $plotLeft + ($plotWidth / 2) } else { $plotLeft + (($pointIndex / [double]($labels.Count - 1)) * $plotWidth) }
                $value = [double]$series[$seriesIndex].values[$pointIndex].value
                $y = $plotTop + (($maxValue - $value) / ($maxValue - $minValue) * $plotHeight)
                $points.Add("$(F $x),$(F $y)")
                $null = $svg.AppendLine("<circle cx=`"$(F $x)`" cy=`"$(F $y)`" r=`"5`" fill=`"$(Get-Color $series[$seriesIndex] $seriesIndex)`" stroke=`"#FFFFFF`" stroke-width=`"2`"/>")
                if ($seriesIndex -eq 0) { Add-Text $svg $x ($plotTop + $plotHeight + 24) $labels[$pointIndex] 11 $slate '400' 'middle' }
            }
            $null = $svg.AppendLine("<polyline points=`"$($points -join ' ')`" fill=`"none`" stroke=`"$(Get-Color $series[$seriesIndex] $seriesIndex)`" stroke-width=`"4`" stroke-linejoin=`"round`"/>")
            $legendX = $plotLeft + ($seriesIndex * 170)
            Add-Rect $svg $legendX 655 14 14 (Get-Color $series[$seriesIndex] $seriesIndex) 3
            Add-Text $svg ($legendX + 22) 667 ([string]$series[$seriesIndex].name) 12 $slate
        }
    }
    'pie' {
        $series = @(Get-Series)
        $values = @($series[0].values)
        $total = [double](($values | Measure-Object -Property value -Sum).Sum)
        if ($total -le 0) { throw 'El gráfico circular requiere valores positivos con suma mayor que cero.' }
        foreach ($point in $values) { if ([double]$point.value -lt 0) { throw 'El gráfico circular no acepta valores negativos.' } }
        $cx = 390.0; $cy = 405.0; $radius = 195.0; $angle = -90.0
        for ($index = 0; $index -lt $values.Count; $index++) {
            $sweep = ([double]$values[$index].value / $total) * 360.0
            $endAngle = $angle + $sweep
            $x1 = $cx + ($radius * [Math]::Cos($angle * [Math]::PI / 180))
            $y1 = $cy + ($radius * [Math]::Sin($angle * [Math]::PI / 180))
            $x2 = $cx + ($radius * [Math]::Cos($endAngle * [Math]::PI / 180))
            $y2 = $cy + ($radius * [Math]::Sin($endAngle * [Math]::PI / 180))
            $largeArc = if ($sweep -gt 180) { 1 } else { 0 }
            $color = Get-Color $series[0] $index
            $path = "M $(F $cx) $(F $cy) L $(F $x1) $(F $y1) A $(F $radius) $(F $radius) 0 $largeArc 1 $(F $x2) $(F $y2) Z"
            $null = $svg.AppendLine("<path d=`"$path`" fill=`"$color`" stroke=`"#FFFFFF`" stroke-width=`"3`"/>")
            $legendY = 245 + ($index * 38)
            Add-Rect $svg 700 $legendY 18 18 $color 4
            $percent = (([double]$values[$index].value / $total) * 100).ToString('0.#', $culture) + '%'
            Add-Text $svg 732 ($legendY + 15) ([string]$values[$index].label) 14 $slate '600'
            Add-Text $svg 1080 ($legendY + 15) $percent 14 $navy '700' 'end'
            $angle = $endAngle
        }
    }
    'funnel' {
        $series = @(Get-Series)
        $values = @($series[0].values)
        $maxValue = [double](($values | Measure-Object -Property value -Maximum).Maximum)
        if ($maxValue -le 0) { throw 'El embudo requiere valores positivos.' }
        $rowHeight = [Math]::Min(72, $plotHeight / $values.Count)
        for ($index = 0; $index -lt $values.Count; $index++) {
            $value = [double]$values[$index].value
            if ($value -lt 0) { throw 'El embudo no acepta valores negativos.' }
            $barWidth = [Math]::Max(12, ($value / $maxValue) * 760)
            $x = $plotLeft + (($plotWidth - $barWidth) / 2)
            $y = $plotTop + ($index * $rowHeight)
            Add-Rect $svg $x $y $barWidth ($rowHeight - 9) (Get-Color $series[0] $index) 8
            Add-Text $svg ($plotLeft + ($plotWidth / 2)) ($y + (($rowHeight - 9) / 2) + 5) ("$($values[$index].label): $value") 14 '#FFFFFF' '700' 'middle'
        }
    }
    'heatmap' {
        $xLabels = @($spec.x_labels); $yLabels = @($spec.y_labels); $matrix = @($spec.matrix)
        if ($xLabels.Count -lt 1 -or $yLabels.Count -lt 1) { throw 'El mapa de calor requiere x_labels e y_labels.' }
        if ($matrix.Count -ne $yLabels.Count) { throw 'matrix debe tener una fila por cada y_label.' }
        $allValues = New-Object Collections.Generic.List[double]
        foreach ($row in $matrix) {
            $cells = @($row)
            if ($cells.Count -ne $xLabels.Count) { throw 'Cada fila de matrix debe tener una celda por cada x_label.' }
            foreach ($cell in $cells) { $number = [double]$cell; if (-not (Is-Finite $number)) { throw 'El mapa de calor requiere valores finitos.' }; $allValues.Add($number) }
        }
        $minValue = ($allValues | Measure-Object -Minimum).Minimum
        $maxValue = ($allValues | Measure-Object -Maximum).Maximum
        if ($maxValue -eq $minValue) { $maxValue = $minValue + 1 }
        $cellWidth = $plotWidth / $xLabels.Count
        $cellHeight = $plotHeight / $yLabels.Count
        for ($rowIndex = 0; $rowIndex -lt $yLabels.Count; $rowIndex++) {
            Add-Text $svg ($plotLeft - 14) ($plotTop + (($rowIndex + 0.5) * $cellHeight) + 5) ([string]$yLabels[$rowIndex]) 11 $slate '600' 'end'
            for ($columnIndex = 0; $columnIndex -lt $xLabels.Count; $columnIndex++) {
                $value = [double]$matrix[$rowIndex][$columnIndex]
                $ratio = ($value - $minValue) / ($maxValue - $minValue)
                $red = [int](239 - (224 * $ratio)); $green = [int](247 - (80 * $ratio)); $blue = [int](249 - (84 * $ratio))
                $color = '#{0:X2}{1:X2}{2:X2}' -f $red,$green,$blue
                $x = $plotLeft + ($columnIndex * $cellWidth); $y = $plotTop + ($rowIndex * $cellHeight)
                Add-Rect $svg ($x + 1) ($y + 1) ($cellWidth - 2) ($cellHeight - 2) $color 5
                $textColor = if ($ratio -gt 0.55) { '#FFFFFF' } else { $navy }
                Add-Text $svg ($x + ($cellWidth / 2)) ($y + ($cellHeight / 2) + 5) ($value.ToString('0.##', $culture)) 11 $textColor '700' 'middle'
            }
        }
        for ($columnIndex = 0; $columnIndex -lt $xLabels.Count; $columnIndex++) { Add-Text $svg ($plotLeft + (($columnIndex + 0.5) * $cellWidth)) ($plotTop + $plotHeight + 24) ([string]$xLabels[$columnIndex]) 11 $slate '600' 'middle' }
    }
}

if ($null -ne $spec.PSObject.Properties['x_label'] -and -not [string]::IsNullOrWhiteSpace([string]$spec.x_label)) { Add-Text $svg ($plotLeft + ($plotWidth / 2)) 696 ([string]$spec.x_label) 12 $muted '600' 'middle' }
Add-Line $svg 48 682 1152 682 $grid
Add-Text $svg 48 705 ('Fuente: ' + [string]$spec.source_note) 11 $muted
Add-Text $svg 1152 705 ('Generado: ' + [DateTimeOffset]::Now.ToString('yyyy-MM-dd HH:mm zzz')) 11 $muted '400' 'end'
$null = $svg.AppendLine('</svg>')

$temporaryPath = $outputFullPath + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
try {
    [IO.File]::WriteAllText($temporaryPath, $svg.ToString(), (New-Object Text.UTF8Encoding($false)))
    [xml]$null = Get-Content -LiteralPath $temporaryPath -Raw -Encoding UTF8
    Move-Item -LiteralPath $temporaryPath -Destination $outputFullPath -Force
} finally {
    if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath -Force }
}

[ordered]@{
    status = 'generated'
    type = [string]$spec.type
    output = $outputFullPath
    classification = [string]$spec.classification
    width = [int]$width
    height = [int]$height
    size_bytes = (Get-Item -LiteralPath $outputFullPath).Length
    sha256 = (Get-FileHash -LiteralPath $outputFullPath -Algorithm SHA256).Hash.ToUpperInvariant()
    external_resources = 0
    human_review_required = $true
} | ConvertTo-Json -Depth 4
