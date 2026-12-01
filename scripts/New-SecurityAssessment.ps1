[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InputPath,
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,
    [ValidateSet('auto', 'assessment', 'json', 'csv', 'sarif', 'nmap', 'openvas', 'zap', 'nuclei', 'trivy', 'ioc', 'email')]
    [string]$InputFormat = 'auto',
    [ValidateSet('Pública', 'Interna', 'Confidencial', 'Restringida')]
    [string]$Classification = 'Confidencial',
    [ValidateSet('advisory', 'lab', 'development', 'test', 'production', 'forensic')]
    [string]$Environment = 'advisory',
    [switch]$BackupEvidence,
    [string]$BackupDirectory = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')

function Get-NormalizedFullPath {
    param([string]$Path)
    $fullPath = [IO.Path]::GetFullPath($Path)
    $pathRoot = [IO.Path]::GetPathRoot($fullPath)
    if ($fullPath.Length -gt $pathRoot.Length) {
        return $fullPath.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar))
    }
    return $fullPath
}

function Test-IsSameOrChildPath {
    param([string]$Path, [string]$Parent)
    $normalizedPath = Get-NormalizedFullPath -Path $Path
    $normalizedParent = Get-NormalizedFullPath -Path $Parent
    if ([string]::Equals($normalizedPath, $normalizedParent, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    $parentPrefix = $normalizedParent
    if (-not $parentPrefix.EndsWith([string][IO.Path]::DirectorySeparatorChar, [StringComparison]::Ordinal)) {
        $parentPrefix += [IO.Path]::DirectorySeparatorChar
    }
    return $normalizedPath.StartsWith($parentPrefix, [StringComparison]::OrdinalIgnoreCase)
}

$rootPath = Get-NormalizedFullPath -Path (Split-Path -Parent $PSScriptRoot)
Assert-SafePath -Path $rootPath
$inputFullPath = Get-NormalizedFullPath -Path $InputPath
$outputFullPath = Get-NormalizedFullPath -Path $OutputDirectory
$localWorkRoot = Join-Path $rootPath '.loto-local'
if ((Test-IsSameOrChildPath -Path $outputFullPath -Parent $rootPath) -and
    -not (Test-IsSameOrChildPath -Path $outputFullPath -Parent $localWorkRoot)) {
    throw "La carpeta de salida debe estar fuera del paquete público o dentro de .loto-local: $rootPath"
}
Assert-SafePath -Path $outputFullPath
if (-not (Test-Path -LiteralPath $inputFullPath -PathType Leaf)) { throw "No existe la entrada: $inputFullPath" }
if (Test-IsSameOrChildPath -Path $inputFullPath -Parent $outputFullPath) {
    throw 'La carpeta de salida no puede contener el archivo de entrada.'
}
if (Test-Path -LiteralPath $outputFullPath -PathType Leaf) { throw "La ruta de salida ya existe y no es una carpeta: $outputFullPath" }
if (-not (Test-Path -LiteralPath $outputFullPath -PathType Container)) {
    New-Item -ItemType Directory -Path $outputFullPath -Force | Out-Null
}
Assert-SafePath -Path $outputFullPath
if (@(Get-ChildItem -LiteralPath $outputFullPath -Force).Count -gt 0) { throw "La carpeta de salida debe estar vacía: $outputFullPath" }

$assessmentValidator = Join-Path $rootPath 'scripts\Test-Assessment.ps1'
$pdfExporter = Join-Path $rootPath '.github\skills\vulnerability-intelligence\scripts\Export-VulnerabilityReportPdf.ps1'
$manifestUpdater = Join-Path $rootPath 'scripts\Update-Manifest.ps1'
if (-not (Test-Path -LiteralPath $assessmentValidator -PathType Leaf)) { throw "No existe el validador: $assessmentValidator" }
if (-not (Test-Path -LiteralPath $pdfExporter -PathType Leaf)) { throw "No existe el exportador PDF: $pdfExporter" }
if (-not (Test-Path -LiteralPath $manifestUpdater -PathType Leaf)) { throw "No existe el actualizador del manifiesto: $manifestUpdater" }

function Get-ReportText {
    param([object]$Value)
    if ($null -eq $Value) { return 'No proporcionado' }
    if ($Value -is [bool]) {
        if ($Value) { return 'Sí' }
        return 'No'
    }
    return ([regex]::Replace([string]$Value, '\s+', ' ')).Trim()
}

function Get-ReportLabel {
    param([string]$Name)
    $labels = @{
        status = 'Estado'; rationale = 'Justificación'; source_refs = 'Referencias de fuente'
        source_ref = 'Referencia de fuente'; asset_refs = 'Referencias de activos'
        cve = 'CVE'; cwe = 'CWE'; owasp = 'OWASP'; capec = 'CAPEC'
        cvss = 'CVSS'; epss = 'EPSS'; kev = 'CISA KEV'; ssvc = 'SSVC'
        attack_mapping = 'Mapeo ATT&CK'; technical_analysis = 'Análisis técnico'
        evidence = 'Evidencia'; exploit_intelligence = 'Inteligencia de explotación'
        likelihood_scope = 'Probabilidad y alcance'; risk_adjustment = 'Ajuste de riesgo'
        remediation = 'Remediación'; governance = 'Gobernanza'; traceability = 'Trazabilidad'
        confidence = 'Confianza'; severity = 'Severidad'; description = 'Descripción'
        title = 'Título'; publisher = 'Editor'; url = 'URL o referencia local'
        consulted_at = 'Fecha de consulta'; published_at = 'Fecha de publicación'
        updated_at = 'Fecha de actualización'; source_type = 'Tipo de fuente'
        version = 'Versión'; product = 'Producto'; component = 'Componente'
        hostname = 'Hostname'; ip = 'IP'; environment = 'Entorno'; exposure = 'Exposición'
        criticality = 'Criticidad'; sha256 = 'SHA-256'; value = 'Valor'
        base_score = 'Puntuación base'; vector = 'Vector'; score = 'Puntuación'
        percentile = 'Percentil'; as_of = 'Fecha del dato'; date_added = 'Fecha de incorporación'
        due_date = 'Fecha límite'; decision = 'Decisión'; framework = 'Marco'
        owner = 'Responsable'; sla = 'SLA'; limitations = 'Limitaciones'
        residual_risk = 'Riesgo residual'; methodology = 'Metodología'
        technical_impact = 'Impacto técnico'; business_impact = 'Impacto de negocio'
        prerequisites = 'Prerrequisitos'; reproduction = 'Reproducción'
        public_poc = 'PoC público'; active_campaign = 'Campaña activa'
        adjusted_severity = 'Severidad ajustada'; inherent_severity = 'Severidad inherente'
        definitive_recommendation = 'Recomendación definitiva'; workaround = 'Mitigación temporal'
        retest_criteria = 'Criterios de retest'; expected_result = 'Resultado esperado'
        asset_id = 'ID de activo'; asset_type = 'Tipo de activo'; repository = 'Repositorio'
        container = 'Contenedor'; data_categories = 'Categorías de datos'
        data_categories_rationale = 'Justificación de categorías de datos'
        compensating_controls = 'Controles compensatorios'
        compensating_controls_status = 'Estado de controles compensatorios'
        compensating_controls_rationale = 'Justificación de controles compensatorios'
        finding_id = 'ID de hallazgo'; aliases = 'Alias'; facts = 'Hechos y observaciones'
        inferences = 'Inferencias'; recommendations = 'Recomendaciones'
        vulnerability_metadata = 'Datos de vulnerabilidad'; ids = 'Identificadores'
        sources = 'Fuentes'; detections = 'Detecciones'; control_validations = 'Validaciones de controles'
        pending_decisions = 'Decisiones pendientes'; required = 'Requerida'
        reviewer = 'Revisor'; reviewed_at = 'Fecha de revisión'; notes = 'Notas'
        source_id = 'ID de fuente'; evidence_id = 'ID de evidencia'; type = 'Tipo'
        items = 'Elementos'; artifact_path = 'Ruta del artefacto'; collected_at = 'Fecha de recolección'
        sanitized = 'Saneado'; tools = 'Herramientas'; detection_method = 'Método de detección'
    }
    if ($labels.ContainsKey($Name)) { return $labels[$Name] }
    return ($Name -replace '_', ' ')
}

function Add-ReportDetails {
    param(
        [Collections.Generic.List[string]]$Lines,
        [object]$Value,
        [int]$Level = 3
    )
    foreach ($property in @($Value.PSObject.Properties)) {
        $name = Get-ReportLabel ([string]$property.Name)
        $item = $property.Value
        if ($item -is [System.Array]) {
            $Lines.Add((('#' * [Math]::Min($Level, 6)) + ' ' + $name))
            $Lines.Add('')
            if ($item.Count -eq 0) {
                $Lines.Add('Sin elementos registrados.')
                $Lines.Add('')
                continue
            }
            $index = 0
            foreach ($entry in $item) {
                $index++
                if ($entry -is [System.Management.Automation.PSCustomObject]) {
                    $Lines.Add((('#' * [Math]::Min(($Level + 1), 6)) + " Elemento $index"))
                    $Lines.Add('')
                    Add-ReportDetails -Lines $Lines -Value $entry -Level ($Level + 2)
                } else {
                    $Lines.Add('- ' + (Get-ReportText $entry))
                }
            }
            $Lines.Add('')
        } elseif ($item -is [System.Management.Automation.PSCustomObject]) {
            $Lines.Add((('#' * [Math]::Min($Level, 6)) + ' ' + $name))
            $Lines.Add('')
            Add-ReportDetails -Lines $Lines -Value $item -Level ($Level + 1)
        } else {
            $Lines.Add('- **' + $name + ':** ' + (Get-ReportText $item))
        }
    }
    $Lines.Add('')
}

function Add-ReportList {
    param([Collections.Generic.List[string]]$Lines, [string]$Title, [object[]]$Items)
    $Lines.Add("#### $Title")
    $Lines.Add('')
    if ($Items.Count -eq 0) { $Lines.Add('Sin elementos registrados.') }
    foreach ($item in $Items) { $Lines.Add('- ' + (Get-ReportText $item)) }
    $Lines.Add('')
}

function Export-AssessmentPackage {
    param([object]$Assessment, [string]$Directory)
    if ([string]$Assessment.classification -notin @('Pública', 'Interna', 'Confidencial', 'Restringida')) { throw 'Clasificación de assessment no válida.' }
    if ($null -eq $Assessment.human_review -or $Assessment.human_review.required -ne $true) { throw 'El assessment debe exigir revisión humana.' }
    $assessmentPath = Join-Path $Directory 'assessment.json'
    $markdownPath = Join-Path $Directory 'report.md'
    $pdfPath = Join-Path $Directory 'report.pdf'
    $assessmentJson = ConvertTo-Json -InputObject $Assessment -Depth 100
    [IO.File]::WriteAllText($assessmentPath, $assessmentJson + "`r`n", (New-Object Text.UTF8Encoding($false)))

    $validationOutput = & $assessmentValidator -Path $assessmentPath -Root $rootPath 2>&1
    try { $validation = ($validationOutput -join "`n") | ConvertFrom-Json } catch { throw "El validador no devolvió JSON: $($validationOutput -join ' ')" }
    if ([string]$validation.status -ne 'validated') { throw "Assessment inválido: $($validation.errors -join ', ')" }

    $renderAssessment = $assessmentJson | ConvertFrom-Json
    $lines = New-Object Collections.Generic.List[string]
    $lines.Add("# $(Get-ReportText $renderAssessment.title)")
    $lines.Add('')
    $lines.Add("**Clasificación:** $(Get-ReportText $renderAssessment.classification) | **Assessment:** $(Get-ReportText $renderAssessment.assessment_id) | **Creado:** $(Get-ReportText $renderAssessment.created_at)")
    $lines.Add('')
    $lines.Add('## Resumen ejecutivo')
    $lines.Add('')
    $lines.Add((Get-ReportText $renderAssessment.objective))
    $lines.Add('')
    $lines.Add('La severidad del hallazgo es la del registro; no equivale por sí sola a CVSS ni al riesgo residual.')
    $lines.Add('Los estados originales se conservan: unverified significa no verificado; unknown y not_determined indican datos desconocidos o no determinados.')
    $lines.Add('')
    $lines.Add('## Resumen de hallazgos')
    $lines.Add('')
    $lines.Add('| ID | Hallazgo | Severidad | Estado |')
    $lines.Add('|---|---|---:|---|')
    foreach ($finding in @($renderAssessment.findings)) {
        $safeId = (Get-ReportText $finding.finding_id) -replace '\|', '/'
        $safeTitle = (Get-ReportText $finding.title) -replace '\|', '/'
        $safeSeverity = (Get-ReportText $finding.severity) -replace '\|', '/'
        $safeStatus = (Get-ReportText $finding.status) -replace '\|', '/'
        $lines.Add("| $safeId | $safeTitle | $safeSeverity | $safeStatus |")
    }
    $lines.Add('')
    $lines.Add('## Hallazgos y acciones')
    foreach ($finding in @($renderAssessment.findings)) {
        $lines.Add('')
        $lines.Add("### $(Get-ReportText $finding.finding_id): $(Get-ReportText $finding.title)")
        $lines.Add('')
        $lines.Add("**Estado:** $(Get-ReportText $finding.status) · **Confianza:** $(Get-ReportText $finding.confidence)")
        $lines.Add('')
        Add-ReportList -Lines $lines -Title 'Hechos y observaciones' -Items @($finding.facts)
        Add-ReportList -Lines $lines -Title 'Inferencias y limitaciones' -Items @($finding.inferences)
        Add-ReportList -Lines $lines -Title 'Recomendaciones' -Items @($finding.recommendations)
    }
    $lines.Add('## Limitaciones y riesgo residual')
    $lines.Add('')
    foreach ($limitation in @($renderAssessment.limitations)) { $lines.Add('- ' + (Get-ReportText $limitation)) }
    $lines.Add('')
    $lines.Add('**Riesgo residual:** ' + (Get-ReportText $renderAssessment.residual_risk))
    $lines.Add('')
    Add-ReportList -Lines $lines -Title 'Decisiones pendientes de revisión humana' -Items @($renderAssessment.human_review.pending_decisions)
    $lines.Add('## Detalle de activos')
    foreach ($asset in @($renderAssessment.asset_context)) {
        $lines.Add('')
        $lines.Add("### $(Get-ReportText $asset.asset_id)")
        $lines.Add('')
        Add-ReportDetails -Lines $lines -Value $asset -Level 4
    }
    $lines.Add('## Detalle de hallazgos')
    foreach ($finding in @($renderAssessment.findings)) {
        $lines.Add('')
        $lines.Add("### $(Get-ReportText $finding.finding_id): $(Get-ReportText $finding.title)")
        $lines.Add('')
        Add-ReportDetails -Lines $lines -Value $finding -Level 4
    }
    foreach ($section in @(
        @{ title = 'Alcance'; value = $renderAssessment.scope },
        @{ title = 'Fuentes'; value = [pscustomobject]@{ sources = @($renderAssessment.sources) } },
        @{ title = 'Detecciones y controles'; value = [pscustomobject]@{ detections = @($renderAssessment.detections); control_validations = @($renderAssessment.control_validations) } },
        @{ title = 'Revisión humana'; value = $renderAssessment.human_review }
    )) {
        $lines.Add("## $($section.title)")
        $lines.Add('')
        Add-ReportDetails -Lines $lines -Value $section.value -Level 3
    }
    $lines.Add('El assessment JSON conserva los campos y valores estructurados completos para su validación y reutilización.')
    [IO.File]::WriteAllLines($markdownPath, $lines.ToArray(), (New-Object Text.UTF8Encoding($false)))

    $pdfOutput = & $pdfExporter -InputPath $markdownPath -OutputPath $pdfPath -Classification ([string]$Assessment.classification) 2>&1
    try { $pdfResult = ($pdfOutput -join "`n") | ConvertFrom-Json } catch { throw "El exportador PDF no devolvió JSON válido: $($pdfOutput -join ' ')" }
    if ([string]$pdfResult.status -ne 'exported' -or -not (Test-Path -LiteralPath $pdfPath -PathType Leaf)) { throw 'La exportación PDF falló; el paquete de assessment queda incompleto.' }

    $manifestOutput = & $manifestUpdater -Mode Create -Root $Directory -Classification ([string]$Assessment.classification) 2>&1
    try { $manifestResult = ($manifestOutput -join "`n") | ConvertFrom-Json } catch { throw "El generador de manifiesto no devolvió JSON: $($manifestOutput -join ' ')" }
    if ([string]$manifestResult.status -ne 'created') { throw 'No se pudo crear el manifiesto del assessment.' }
    $verifyOutput = & $manifestUpdater -Mode Verify -Root $Directory 2>&1
    try { $verifyResult = ($verifyOutput -join "`n") | ConvertFrom-Json } catch { throw "El verificador de manifiesto no devolvió JSON: $($verifyOutput -join ' ')" }
    if ([string]$verifyResult.status -ne 'verified') { throw "El manifiesto no verificó: $($verifyResult.errors -join ', ')" }

    $backup = $null
    if ($BackupEvidence) {
        $backupScript = Join-Path $rootPath 'scripts\Protect-LotoEvidence.ps1'
        if (-not (Test-Path -LiteralPath $backupScript -PathType Leaf)) { throw "Falta el respaldador: $backupScript" }
        $backup = (& $backupScript -Mode Backup -Source $Directory -Destination $BackupDirectory | ConvertFrom-Json)
        if ($backup.status -ne 'backed_up') { throw 'El respaldo cifrado no se completó.' }
    }

    [ordered]@{
        status = 'generated'
        finding_count = @($Assessment.findings).Count
        assessment = $assessmentPath
        markdown = $markdownPath
        pdf = $pdfPath
        manifest = (Join-Path $Directory 'MANIFEST.sha256.json')
        pdf_sha256 = [string]$pdfResult.sha256
        assessment_validation = [string]$validation.status
        manifest_validation = [string]$verifyResult.status
        encrypted_backup = $backup
        external_queries_performed = $false
        human_review_required = $true
    } | ConvertTo-Json -Depth 6
}

function Get-PropertyValue {
    param([object]$Object, [string[]]$Names)
    if ($null -eq $Object) { return $null }
    foreach ($name in $Names) {
        $property = $Object.PSObject.Properties[$name]
        if ($null -ne $property -and $null -ne $property.Value -and -not [string]::IsNullOrWhiteSpace([string]$property.Value)) {
            return $property.Value
        }
    }
    return $null
}

function Get-TextValue {
    param([object]$Object, [string[]]$Names, [string]$Default = '')
    $value = Get-PropertyValue -Object $Object -Names $Names
    if ($null -eq $value) { return $Default }
    if ($value -is [System.Array]) { return (@($value | ForEach-Object { [string]$_ }) -join '; ') }
    return [string]$value
}

function ConvertFrom-SafeXml {
    param([string]$Text)
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $stringReader = New-Object System.IO.StringReader($Text)
    $xmlReader = [System.Xml.XmlReader]::Create($stringReader, $settings)
    $document = New-Object System.Xml.XmlDocument
    $document.XmlResolver = $null
    try { $document.Load($xmlReader) }
    finally { $xmlReader.Dispose(); $stringReader.Dispose() }
    return ,$document
}

function Protect-Text {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $Value }
    $clean = [regex]::Replace($Value, '(?i)https?://[^\s<>"'']+', [System.Text.RegularExpressions.MatchEvaluator]{
        param($match)
        $uri = $null
        if (-not [Uri]::TryCreate($match.Value.TrimEnd('.', ',', ';', ')', ']'), [UriKind]::Absolute, [ref]$uri)) { return '[URL_REDACTED]' }
        $builder = New-Object UriBuilder($uri)
        $builder.UserName = ''
        $builder.Password = ''
        $builder.Query = ''
        $builder.Fragment = ''
        return $builder.Uri.AbsoluteUri.TrimEnd('/')
    })
    $clean = [regex]::Replace($clean, '(?i)\b(authorization|proxy-authorization|cookie|set-cookie)\s*:\s*[^\r\n;]+', '$1: [REDACTED]')
    $clean = [regex]::Replace($clean, '(?i)\b(password|passwd|token|secret|api[_-]?key|session(?:id)?|auth[_-]?key)\s*[:=]\s*[^\s,;&]+', '$1=[REDACTED]')
    $clean = [regex]::Replace($clean, '(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', '[EMAIL_REDACTED]')
    return $clean
}

function Convert-Severity {
    param([object]$Value, [object]$CvssScore)
    $text = ([string]$Value).Trim().ToLowerInvariant()
    switch -Regex ($text) {
        '^(critical|crit|urgent)\b' { return 'critical' }
        '^(high|severe|error)\b' { return 'high' }
        '^(medium|moderate|warning)\b' { return 'medium' }
        '^(low)\b' { return 'low' }
        '^(info|informational|note|none)\b' { return 'informational' }
        '^(3)$' { return 'high' }
        '^(2)$' { return 'medium' }
        '^(1)$' { return 'low' }
        '^(0)$' { return 'informational' }
    }
    $severityNumber = 0.0
    if ([double]::TryParse($text, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$severityNumber)) {
        if ($severityNumber -ge 9.0) { return 'critical' }
        if ($severityNumber -ge 7.0) { return 'high' }
        if ($severityNumber -ge 4.0) { return 'medium' }
        if ($severityNumber -gt 0.0) { return 'low' }
        if ($severityNumber -eq 0.0) { return 'informational' }
    }
    if ($null -ne $CvssScore) {
        $score = 0.0
        if ([double]::TryParse([string]$CvssScore, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$score)) {
            if ($score -ge 9.0) { return 'critical' }
            if ($score -ge 7.0) { return 'high' }
            if ($score -ge 4.0) { return 'medium' }
            if ($score -gt 0.0) { return 'low' }
            if ($score -eq 0.0) { return 'informational' }
        }
    }
    return 'not_determined'
}

function Convert-CvssSeverity {
    param([double]$Score)
    if ($Score -eq 0) { return 'none' }
    if ($Score -lt 4) { return 'low' }
    if ($Score -lt 7) { return 'medium' }
    if ($Score -lt 9) { return 'high' }
    return 'critical'
}

function Get-CvssV31BaseScore {
    param([string]$Vector)
    $pattern = '^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH](?:/[A-Z]{1,3}:[A-Za-z0-9.]+)*$'
    if ($Vector -notmatch $pattern) { return $null }
    $metrics = @{}
    foreach ($part in ($Vector -split '/')) {
        if ($part -match '^([A-Z]{1,3}):([A-Za-z0-9.]+)$') { $metrics[$Matches[1]] = $Matches[2] }
    }
    $avWeights = @{ N = 0.85; A = 0.62; L = 0.55; P = 0.20 }
    $acWeights = @{ L = 0.77; H = 0.44 }
    $uiWeights = @{ N = 0.85; R = 0.62 }
    $ciaWeights = @{ H = 0.56; L = 0.22; N = 0.0 }
    if ($metrics.S -eq 'U') { $prWeights = @{ N = 0.85; L = 0.62; H = 0.27 } }
    else { $prWeights = @{ N = 0.85; L = 0.68; H = 0.50 } }
    $exploitability = 8.22 * $avWeights[$metrics.AV] * $acWeights[$metrics.AC] * $prWeights[$metrics.PR] * $uiWeights[$metrics.UI]
    $isc = 1 - ((1 - $ciaWeights[$metrics.C]) * (1 - $ciaWeights[$metrics.I]) * (1 - $ciaWeights[$metrics.A]))
    if ($metrics.S -eq 'U') { $impact = 6.42 * $isc }
    else { $impact = 7.52 * ($isc - 0.029) - 3.25 * [Math]::Pow(($isc - 0.02), 15) }
    if ($impact -le 0) { return [double]0 }
    if ($metrics.S -eq 'U') { $baseScore = [Math]::Min(($impact + $exploitability), 10) }
    else { $baseScore = [Math]::Min((1.08 * ($impact + $exploitability)), 10) }
    return [Math]::Ceiling(($baseScore - 0.0000001) * 10) / 10
}

function Add-ParsedRecord {
    param(
        [string]$Title,
        [string]$Asset,
        [string]$Severity,
        [string]$Description,
        [string]$Recommendation,
        [object]$Cve,
        [object]$Cwe,
        [object]$CvssScore,
        [string]$CvssVersion,
        [string]$CvssVector,
        [object]$EpssScore,
        [object]$EpssPercentile,
        [string]$EpssDate,
        [string]$KevStatus,
        [string]$KevDateAdded,
        [string]$KevDueDate,
        [string]$KevCheckedAt,
        [object]$KevRansomware,
        [object]$SourceRecord,
        [string]$RecordType = 'vulnerability'
    )
    $cveIds = @()
    if ($null -ne $Cve) {
        $cveText = if ($Cve -is [System.Array]) { @($Cve) -join ' ' } else { [string]$Cve }
        $cveIds = @([regex]::Matches($cveText, 'CVE-[0-9]{4}-[0-9]{4,}', 'IgnoreCase') | ForEach-Object { $_.Value.ToUpperInvariant() } | Select-Object -Unique)
    }
    $cweIds = @()
    if ($null -ne $Cwe) {
        $cweText = if ($Cwe -is [System.Array]) { @($Cwe) -join ' ' } else { [string]$Cwe }
        $cweIds = @([regex]::Matches($cweText, 'CWE-[0-9]{1,6}', 'IgnoreCase') | ForEach-Object { $_.Value.ToUpperInvariant() } | Select-Object -Unique)
        if ($cweIds.Count -eq 0 -and $cweText -match '^\s*[0-9]{1,6}\s*$') { $cweIds = @('CWE-' + $cweText.Trim()) }
    }
    if ($CvssVector -match '^CVSS:3\.1/') { $CvssVersion = '3.1' }
    elseif ($CvssVector -match '^CVSS:4\.0/') { $CvssVersion = '4.0' }
    $cvssCalculated = $false
    $cvssError = ''
    if ($CvssVector -match '^CVSS:3\.1/') {
        $calculatedScore = Get-CvssV31BaseScore -Vector $CvssVector
        if ($null -eq $calculatedScore) {
            $cvssError = 'El vector CVSS 3.1 está incompleto o malformado.'
            $CvssScore = $null
        } else {
            $providedScore = 0.0
            if ($null -ne $CvssScore -and [double]::TryParse([string]$CvssScore, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$providedScore) -and [Math]::Abs($providedScore - [double]$calculatedScore) -gt 0.05) {
                $cvssError = "El score CVSS de la fuente ($providedScore) no coincide con el score calculado del vector ($calculatedScore)."
                $CvssScore = $null
            } else {
                $CvssScore = [double]$calculatedScore
                $cvssCalculated = $true
            }
        }
    }
    $safeTitle = Protect-Text -Value $Title
    $safeAsset = Protect-Text -Value $Asset
    $safeDescription = Protect-Text -Value $Description
    $safeRecommendation = Protect-Text -Value $Recommendation
    $record = [pscustomobject]@{
        title = if ([string]::IsNullOrWhiteSpace($safeTitle)) { 'Hallazgo importado sin título' } else { $safeTitle.Trim() }
        asset = if ([string]::IsNullOrWhiteSpace($safeAsset)) { 'Activo no identificado' } else { $safeAsset.Trim() }
        severity = Convert-Severity -Value $Severity -CvssScore $CvssScore
        description = $safeDescription
        recommendation = $safeRecommendation
        cve_ids = $cveIds
        cwe_ids = $cweIds
        cvss_score = $null
        cvss_version = $CvssVersion
        cvss_vector = $CvssVector
        cvss_calculated = $cvssCalculated
        cvss_error = $cvssError
        epss_score = $null
        epss_percentile = $null
        epss_date = $EpssDate
        kev_status = $KevStatus
        kev_date_added = $KevDateAdded
        kev_due_date = $KevDueDate
        kev_checked_at = $KevCheckedAt
        kev_ransomware = $KevRansomware
        source_record = Protect-Text -Value ([string]$SourceRecord)
        record_type = $RecordType
    }
    $number = 0.0
    if ($null -ne $CvssScore -and [double]::TryParse([string]$CvssScore, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -and $number -ge 0 -and $number -le 10) { $record.cvss_score = $number }
    $number = 0.0
    if ($null -ne $EpssScore -and [double]::TryParse([string]$EpssScore, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -and $number -ge 0 -and $number -le 1) { $record.epss_score = $number }
    $number = 0.0
    if ($null -ne $EpssPercentile -and [double]::TryParse([string]$EpssPercentile, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -and $number -ge 0 -and $number -le 1) { $record.epss_percentile = $number }
    $script:records.Add($record)
}

function Parse-GenericRecord {
    param([object]$Item, [string]$DefaultAsset = '')
    $cvssObject = Get-PropertyValue $Item @('cvss')
    $score = Get-PropertyValue $Item @('cvss_score', 'cvssScore', 'base_score', 'baseScore')
    if ($null -eq $score -and $null -ne $cvssObject -and $cvssObject -isnot [string]) { $score = Get-PropertyValue $cvssObject @('base_score', 'baseScore', 'score') }
    if ($null -eq $score -and $null -ne $cvssObject -and $cvssObject -is [string]) { $score = $cvssObject }
    $vector = Get-TextValue $Item @('cvss_vector', 'vector', 'cvssVector')
    if (-not $vector -and $null -ne $cvssObject -and $cvssObject -isnot [string]) { $vector = Get-TextValue $cvssObject @('vector', 'vector_string', 'vectorString') }
    $cvssVersion = Get-TextValue $Item @('cvss_version', 'cvssVersion')
    if (-not $cvssVersion -and $null -ne $cvssObject -and $cvssObject -isnot [string]) { $cvssVersion = Get-TextValue $cvssObject @('version') }
    if ($vector -match '^CVSS:3\.1/') { $cvssVersion = '3.1' }
    elseif ($vector -match '^CVSS:4\.0/') { $cvssVersion = '4.0' }
    $epssObject = Get-PropertyValue $Item @('epss')
    $epss = Get-PropertyValue $Item @('epss_score', 'epssScore')
    if ($null -eq $epss -and $null -ne $epssObject -and $epssObject -isnot [string]) { $epss = Get-PropertyValue $epssObject @('score') }
    if ($null -eq $epss -and $null -ne $epssObject -and $epssObject -is [string]) { $epss = $epssObject }
    $asset = Get-TextValue $Item @('asset', 'host', 'hostname', 'target', 'url', 'uri', 'location') $DefaultAsset
    $sourceRecord = Get-TextValue $Item @('id', 'ruleId', 'plugin_id', 'alertRef', 'port')
    Add-ParsedRecord `
        -Title (Get-TextValue $Item @('title', 'name', 'alert', 'message', 'ruleName')) `
        -Asset $asset `
        -Severity (Get-TextValue $Item @('severity', 'risk', 'level', 'threat')) `
        -Description (Get-TextValue $Item @('description', 'message', 'detail', 'evidence')) `
        -Recommendation (Get-TextValue $Item @('recommendation', 'solution', 'remediation', 'fix')) `
        -Cve (Get-PropertyValue $Item @('cve', 'cve_id', 'cve_ids', 'cves')) `
        -Cwe (Get-PropertyValue $Item @('cwe', 'cwe_id', 'cwe_ids', 'cwes')) `
        -CvssScore $score -CvssVersion $cvssVersion -CvssVector $vector `
        -EpssScore $epss -EpssPercentile (Get-PropertyValue $Item @('epss_percentile', 'epssPercentile')) `
        -EpssDate (Get-TextValue $Item @('epss_date', 'epss_as_of', 'epssDate')) `
        -KevStatus (Get-TextValue $Item @('kev_status', 'kev', 'cisa_kev')) `
        -KevDateAdded (Get-TextValue $Item @('kev_date_added', 'kevDateAdded', 'date_added')) `
        -KevDueDate (Get-TextValue $Item @('kev_due_date', 'kevDueDate', 'due_date')) `
        -KevCheckedAt (Get-TextValue $Item @('kev_checked_at', 'kevCheckedAt', 'checked_at')) `
        -KevRansomware (Get-PropertyValue $Item @('kev_ransomware', 'kevRansomware', 'known_ransomware_campaign_use')) `
        -SourceRecord $sourceRecord
}

function Parse-Sarif {
    param([object]$Document)
    foreach ($run in @($Document.runs)) {
        $ruleMap = @{}
        foreach ($rule in @($run.tool.driver.rules)) {
            if ($rule.id) { $ruleMap[[string]$rule.id] = $rule }
        }
        foreach ($result in @($run.results)) {
            $ruleId = [string]$result.ruleId
            $rule = $ruleMap[$ruleId]
            $properties = if ($null -ne $rule) { $rule.properties } else { $null }
            $location = ''
            if (@($result.locations).Count -gt 0) { $location = [string]$result.locations[0].physicalLocation.artifactLocation.uri }
            $message = Get-TextValue $result.message @('text', 'markdown')
            $title = if ($rule) { Get-TextValue $rule @('name', 'shortDescription') $ruleId } else { $ruleId }
            $level = [string]$result.level
            $securitySeverity = Get-PropertyValue $properties @('security-severity')
            $cvssScore = Get-PropertyValue $properties @('cvssScore', 'cvss_score')
            $cvssVector = Get-TextValue $properties @('cvssVector', 'cvss_vector')
            if ($null -eq $cvssScore -or -not $cvssVector) { $cvssScore = $null; $cvssVector = '' }
            $recordSeverity = if ($null -ne $securitySeverity) { [string]$securitySeverity } else { $level }
            Add-ParsedRecord -Title $title -Asset $location -Severity $recordSeverity -Description $message `
                -Recommendation (Get-TextValue $rule @('help', 'fullDescription')) `
                -Cve (Get-PropertyValue $properties @('cve', 'cve_id')) `
                -Cwe (Get-PropertyValue $properties @('cwe', 'cwe_id')) `
                        -CvssScore $cvssScore -CvssVersion (Get-TextValue $properties @('cvssVersion')) `
                        -CvssVector $cvssVector `
                -EpssScore (Get-PropertyValue $properties @('epss')) `
                -EpssPercentile (Get-PropertyValue $properties @('epssPercentile')) `
                -EpssDate (Get-TextValue $properties @('epssDate')) `
                -KevStatus (Get-TextValue $properties @('kevStatus')) `
                -KevDateAdded (Get-TextValue $properties @('kevDateAdded')) `
                -KevDueDate (Get-TextValue $properties @('kevDueDate')) `
                -KevCheckedAt (Get-TextValue $properties @('kevCheckedAt')) `
                -KevRansomware (Get-PropertyValue $properties @('kevRansomware')) -SourceRecord $ruleId
        }
    }
}

function Parse-Zap {
    param([object]$Document)
    foreach ($site in @($Document.site)) {
        foreach ($alert in @($site.alerts)) {
            $instances = @($alert.instances)
            if ($instances.Count -eq 0) { $instances = @($null) }
            foreach ($instance in $instances) {
                $asset = Get-TextValue $instance @('uri') ([string]$site.name)
                Add-ParsedRecord -Title (Get-TextValue $alert @('alert', 'name')) -Asset $asset `
                    -Severity (Get-TextValue $alert @('riskdesc', 'riskcode')) `
                    -Description ((Get-TextValue $alert @('desc')) + ' ' + (Get-TextValue $instance @('evidence'))) `
                    -Recommendation (Get-TextValue $alert @('solution')) `
                    -Cve $null -Cwe (Get-PropertyValue $alert @('cweid')) `
                    -CvssScore $null -CvssVersion '' -CvssVector '' -EpssScore $null -EpssPercentile $null `
                    -EpssDate '' -KevStatus '' -SourceRecord (Get-TextValue $alert @('alertRef', 'pluginid')) `
                    -RecordType 'web-observation'
            }
        }
    }
}

function Parse-NucleiJsonl {
    param([string]$Text)
    $lineNumber = 0
    foreach ($line in ($Text -split '\r?\n')) {
        $lineNumber++
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $item = ConvertFrom-Json -InputObject $line -ErrorAction Stop }
        catch { throw "Nuclei JSONL inválido en la línea ${lineNumber}: $($_.Exception.Message)" }
        $template = Get-TextValue $item @('template-id')
        $info = Get-PropertyValue $item @('info')
        if (-not $template -or $null -eq $info -or $info -is [string] -or $info -is [array]) {
            throw "Nuclei JSONL: la línea $lineNumber requiere template-id e info."
        }
        $classification = Get-PropertyValue $info @('classification')
        Add-ParsedRecord -Title (Get-TextValue $info @('name') $template) `
            -Asset (Get-TextValue $item @('matched-at', 'host')) `
            -Severity (Get-TextValue $info @('severity')) `
            -Description (Get-TextValue $info @('description') 'La fuente Nuclei no proporciona una descripción del resultado.') `
            -Recommendation (Get-TextValue $info @('remediation')) `
            -Cve (Get-PropertyValue $classification @('cve-id')) `
            -Cwe (Get-PropertyValue $classification @('cwe-id')) `
            -CvssScore $null -CvssVersion '' -CvssVector '' -EpssScore $null -EpssPercentile $null `
            -EpssDate '' -KevStatus '' -SourceRecord $template -RecordType 'vulnerability'
    }
}

function Parse-TrivyJson {
    param([object]$Document)
    if ($Document -is [array] -or $null -eq $Document.PSObject.Properties['Results'] -or
        $Document.Results -isnot [array]) { throw 'Trivy JSON requiere un arreglo Results.' }
    foreach ($result in $Document.Results) {
        if ($null -eq $result -or $result -is [string] -or $result -is [array]) { throw 'Resultado Trivy inválido.' }
        $target = Get-TextValue $result @('Target')
        if (-not $target) { throw 'Cada resultado Trivy requiere Target.' }
        foreach ($unsupported in @('Misconfigurations', 'Secrets', 'Licenses')) {
            $property = $result.PSObject.Properties[$unsupported]
            if ($null -ne $property -and $null -ne $property.Value -and @($property.Value).Count -gt 0) {
                throw "Trivy contiene $unsupported, que este importador no admite; no se omitirá silenciosamente."
            }
        }
        $vulnerabilities = $result.PSObject.Properties['Vulnerabilities']
        if ($null -eq $vulnerabilities -or $null -eq $vulnerabilities.Value) { continue }
        if ($vulnerabilities.Value -isnot [array]) { throw 'Vulnerabilities de Trivy debe ser un arreglo.' }
        foreach ($vulnerability in $vulnerabilities.Value) {
            $id = Get-TextValue $vulnerability @('VulnerabilityID')
            $package = Get-TextValue $vulnerability @('PkgName')
            if (-not $id -or -not $package) { throw 'Cada vulnerabilidad Trivy requiere VulnerabilityID y PkgName.' }
            $installed = Get-TextValue $vulnerability @('InstalledVersion') 'no determinada'
            $fixed = Get-TextValue $vulnerability @('FixedVersion')
            $description = Get-TextValue $vulnerability @('Description') 'Trivy reportó una vulnerabilidad pendiente de validación.'
            $description += " Paquete: $package; versión instalada: $installed."
            $recommendation = if ($fixed) { "Revisar actualización a versión corregida indicada por la fuente: $fixed." } else { '' }
            $cve = if ($id -match '^CVE-\d{4}-\d{4,}$') { $id } else { $null }
            Add-ParsedRecord -Title (Get-TextValue $vulnerability @('Title') $id) -Asset $target `
                -Severity (Get-TextValue $vulnerability @('Severity')) -Description $description `
                -Recommendation $recommendation -Cve $cve -Cwe (Get-PropertyValue $vulnerability @('CweIDs')) `
                -CvssScore $null -CvssVersion '' -CvssVector '' -EpssScore $null -EpssPercentile $null `
                -EpssDate '' -KevStatus '' -SourceRecord $id -RecordType 'vulnerability'
        }
    }
}

function Parse-Nmap {
    param([xml]$Document)
    foreach ($hostNode in @($Document.nmaprun.host)) {
        $address = [string](@($hostNode.address | Where-Object { $_.addrtype -in @('ipv4', 'ipv6') } | Select-Object -First 1).addr)
        $hostname = [string](@($hostNode.hostnames.hostname | Select-Object -First 1).name)
        $target = if ($hostname) { $hostname } else { $address }
        foreach ($port in @($hostNode.ports.port)) {
            if ([string]$port.state.state -ne 'open') { continue }
            $service = [string]$port.service.name
            $product = [string]$port.service.product
            $version = [string]$port.service.version
            $label = if ($service) { $service } else { 'unknown service' }
            $description = "Nmap reportó el puerto $($port.portid)/$($port.protocol) abierto; servicio: $label; producto/versión detectados: $product $version.".Trim()
            Add-ParsedRecord -Title "Servicio detectado: $target`:$($port.portid)/$($port.protocol)" -Asset $target `
                -Severity 'informational' -Description $description -Recommendation '' -Cve $null -Cwe $null `
                -CvssScore $null -CvssVersion '' -CvssVector '' -EpssScore $null -EpssPercentile $null `
                -EpssDate '' -KevStatus '' -SourceRecord "port:$($port.portid)/$($port.protocol)" -RecordType 'service-observation'
        }
    }
}

function Parse-OpenVas {
    param([xml]$Document)
    foreach ($result in @($Document.SelectNodes("//*[local-name()='result']"))) {
        $nvt = $result.SelectSingleNode("./*[local-name()='nvt']")
        $hostNode = $result.SelectSingleNode("./*[local-name()='host']")
        $severity = [string]$result.SelectSingleNode("./*[local-name()='severity']").InnerText
        $cvss = [string]$nvt.SelectSingleNode("./*[local-name()='cvss_base']").InnerText
        $vector = [string]$nvt.SelectSingleNode("./*[local-name()='cvss_base_vector']").InnerText
        $cves = [string]$nvt.SelectSingleNode("./*[local-name()='cve']").InnerText
        $cwe = [string]$nvt.SelectSingleNode("./*[local-name()='cwe']").InnerText
        $description = [string]$result.SelectSingleNode("./*[local-name()='description']").InnerText
        $solution = [string]$nvt.SelectSingleNode("./*[local-name()='solution']").InnerText
        $port = [string]$result.SelectSingleNode("./*[local-name()='port']").InnerText
        $name = [string]$nvt.SelectSingleNode("./*[local-name()='name']").InnerText
        $version = if ($vector -match '^CVSS:3\.1/') { '3.1' } elseif ($vector -match '^CVSS:4\.0/') { '4.0' } else { '' }
        Add-ParsedRecord -Title $name -Asset ([string]$hostNode.InnerText) -Severity $severity `
            -Description $description -Recommendation $solution -Cve $cves -Cwe $cwe `
            -CvssScore $cvss -CvssVersion $version -CvssVector $vector -EpssScore $null `
            -EpssPercentile $null -EpssDate '' -KevStatus '' -SourceRecord $port
    }
}

function Parse-IocText {
    param([string]$Text, [string]$Kind)
    $indicatorPattern = '(?i)\b(?:https?://[^\s<>"'']+|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3}|[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b'
    $indicators = @([regex]::Matches($Text, $indicatorPattern) | ForEach-Object { $_.Value.TrimEnd('.', ',', ';', ')', ']') } | Select-Object -Unique)
    foreach ($indicator in $indicators) {
        Add-ParsedRecord -Title "IoC pendiente de verificación: $indicator" -Asset $indicator `
            -Severity 'informational' -Description "Indicador extraído localmente de una entrada $Kind. No se afirma que sea malicioso; requiere corroboración con fuente autorizada." `
            -Recommendation 'Confirmar contexto y consultar fuentes de reputación aprobadas después de autorización explícita.' `
            -Cve $null -Cwe $null -CvssScore $null -CvssVersion '' -CvssVector '' -EpssScore $null `
            -EpssPercentile $null -EpssDate '' -KevStatus '' -SourceRecord 'local-indicator-extraction' -RecordType 'ioc'
    }
    if ($indicators.Count -eq 0) {
        Add-ParsedRecord -Title "Entrada $Kind sin IoCs reconocidos" -Asset 'Activo no identificado' `
            -Severity 'informational' -Description 'El análisis local no encontró indicadores con los patrones soportados.' `
            -Recommendation '' -Cve $null -Cwe $null -CvssScore $null -CvssVersion '' -CvssVector '' `
            -EpssScore $null -EpssPercentile $null -EpssDate '' -KevStatus '' -SourceRecord 'local-indicator-extraction' -RecordType 'ioc'
    }
}

$script:records = New-Object Collections.Generic.List[object]
$rawText = [IO.File]::ReadAllText($inputFullPath, [Text.Encoding]::UTF8)
$detectedFormat = $InputFormat
if ($detectedFormat -eq 'auto') {
    switch ([IO.Path]::GetExtension($inputFullPath).ToLowerInvariant()) {
        '.xml' {
            $xmlProbe = ConvertFrom-SafeXml -Text $rawText
            if ($xmlProbe.DocumentElement.LocalName -eq 'nmaprun') { $detectedFormat = 'nmap' }
            elseif ($xmlProbe.SelectSingleNode("//*[local-name()='report']")) { $detectedFormat = 'openvas' }
            else { throw 'XML no reconocido: se esperaba Nmap o OpenVAS/GVM.' }
        }
        '.csv' { $detectedFormat = 'csv' }
        '.eml' { $detectedFormat = 'email' }
        '.jsonl' { $detectedFormat = 'nuclei' }
        '.json' {
            $jsonProbe = $rawText | ConvertFrom-Json
            if ($jsonProbe.PSObject.Properties.Name -contains 'schema_version') { $detectedFormat = 'assessment' }
            elseif ($jsonProbe.PSObject.Properties.Name -contains 'runs') { $detectedFormat = 'sarif' }
            elseif ($jsonProbe.PSObject.Properties.Name -contains 'site') { $detectedFormat = 'zap' }
            elseif (($jsonProbe.PSObject.Properties.Name -contains 'ArtifactName' -or
                     $jsonProbe.PSObject.Properties.Name -contains 'ArtifactType') -and
                    $jsonProbe.PSObject.Properties.Name -contains 'Results') { $detectedFormat = 'trivy' }
            else { $detectedFormat = 'json' }
        }
        default { $detectedFormat = 'ioc' }
    }
}

if ($detectedFormat -eq 'assessment') {
    $providedAssessment = $rawText | ConvertFrom-Json
    if ([string]$providedAssessment.schema_version -ne '1.1') { throw 'El assessment de entrada debe usar schema_version 1.1.' }
    Export-AssessmentPackage -Assessment $providedAssessment -Directory $outputFullPath
    return
}

switch ($detectedFormat) {
    'sarif' {
        $document = $rawText | ConvertFrom-Json
        if (-not $document.runs) { throw 'El JSON indicado como SARIF no contiene runs.' }
        Parse-Sarif $document
    }
    'zap' {
        $document = $rawText | ConvertFrom-Json
        if (-not $document.site) { throw 'El JSON indicado como ZAP no contiene site.' }
        Parse-Zap $document
    }
    'nuclei' { Parse-NucleiJsonl -Text $rawText }
    'trivy' { Parse-TrivyJson ($rawText | ConvertFrom-Json) }
    'json' {
        $document = $rawText | ConvertFrom-Json
        if ($document.PSObject.Properties.Name -contains 'schema_version') {
            if ([string]$document.schema_version -ne '1.1') { throw 'El assessment de entrada debe usar schema_version 1.1.' }
            Export-AssessmentPackage -Assessment $document -Directory $outputFullPath
            return
        } elseif ($document.PSObject.Properties.Name -contains 'findings') {
            foreach ($item in @($document.findings)) { Parse-GenericRecord -Item $item }
        } elseif ($document.PSObject.Properties.Name -contains 'indicators') {
            Parse-IocText -Text (@($document.indicators) -join "`n") -Kind 'JSON'
        } else {
            throw 'JSON no reconocido: use un objeto con findings[] o indicators[].'
        }
    }
    'csv' {
        foreach ($item in @(Import-Csv -LiteralPath $inputFullPath)) { Parse-GenericRecord -Item $item }
    }
    'nmap' {
        $xmlDocument = ConvertFrom-SafeXml -Text $rawText
        if ($xmlDocument.DocumentElement.LocalName -ne 'nmaprun') { throw 'La entrada no es Nmap XML.' }
        Parse-Nmap $xmlDocument
    }
    'openvas' {
        $xmlDocument = ConvertFrom-SafeXml -Text $rawText
        Parse-OpenVas $xmlDocument
    }
    'ioc' { Parse-IocText -Text $rawText -Kind 'texto/IoC' }
    'email' {
        $header = ($rawText -split "\r?\n\r?\n", 2)[0]
        $authResults = [regex]::Match($header, '(?im)^Authentication-Results:\s*(.+(?:\r?\n[ \t].+)*)')
        $domain = ''
        $fromMatch = [regex]::Match($header, '(?im)^From:\s*.*?@([^>\s;]+)')
        if ($fromMatch.Success) { $domain = $fromMatch.Groups[1].Value.TrimEnd('>') }
        $authText = if ($authResults.Success) { $authResults.Groups[1].Value -replace '\r?\n[ \t]+', ' ' } else { '' }
        $description = if ($authText) { "Authentication-Results preservado localmente: $authText" } else { 'No se encontró un encabezado Authentication-Results; el importador no consultó DNS ni servicios externos.' }
        Add-ParsedRecord -Title 'Revisión local de autenticación de correo' -Asset $(if ($domain) { $domain } else { 'Dominio remitente no determinado' }) `
            -Severity 'informational' -Description $description -Recommendation 'Verificar SPF/DKIM/DMARC con el administrador del dominio y corroborar el resultado con el proveedor receptor.' `
            -Cve $null -Cwe $null -CvssScore $null -CvssVersion '' -CvssVector '' -EpssScore $null -EpssPercentile $null `
            -EpssDate '' -KevStatus '' -SourceRecord 'local-email-header-review' -RecordType 'email'
        Parse-IocText -Text $rawText -Kind 'correo'
    }
    default { throw "Formato no soportado: $detectedFormat" }
}
if ($script:records.Count -eq 0) { throw "No se encontraron registros importables en el formato $detectedFormat." }

$sourceId = 'SRC-INPUT'
$consultedAt = [DateTimeOffset]::Now.ToString('o')
$inputHash = (Get-FileHash -LiteralPath $inputFullPath -Algorithm SHA256).Hash.ToUpperInvariant()
$assets = New-Object Collections.Generic.List[object]
$assetIdsByValue = @{}
foreach ($record in $script:records) {
    $assetValue = [string]$record.asset
    if (-not $assetIdsByValue.ContainsKey($assetValue)) {
        $assetId = 'ASSET-' + ([regex]::Replace($assetValue.ToLowerInvariant(), '[^a-z0-9]+', '-').Trim('-'))
        if ($assetId -eq 'ASSET-') { $assetId = 'ASSET-UNKNOWN' }
        if ($assetId.Length -gt 100) { $assetId = $assetId.Substring(0, 100) }
        $assetIdsByValue[$assetValue] = $assetId
        $assetType = 'other'
        $hostname = $null
        $ip = $null
        $url = $null
        $component = $null
        if ($assetValue -match '^https?://') {
            $assetType = 'url'
            $uriValue = $null
            if ([Uri]::TryCreate($assetValue, [UriKind]::Absolute, [ref]$uriValue)) {
                $url = $uriValue.AbsoluteUri
                $hostname = $uriValue.Host
            }
        } elseif ($assetValue -match '^[0-9a-fA-F:.]+$' -and $assetValue.Contains(':') -or $assetValue -match '^(?:\d{1,3}\.){3}\d{1,3}$') {
            $parsedAddress = $null
            if ([Net.IPAddress]::TryParse($assetValue, [ref]$parsedAddress)) { $assetType = 'ip'; $ip = $parsedAddress.ToString() }
        } elseif ($assetValue -match '^[a-f0-9]{32,64}$') {
            $assetType = 'other'
        } elseif ($assetValue -match '[\\/]') {
            $assetType = 'component'; $component = $assetValue
        } elseif ($assetValue -notmatch '\s') {
            $assetType = 'host'; $hostname = $assetValue
        }
        $assets.Add([ordered]@{
            asset_id = $assetId; asset_type = $assetType; hostname = $hostname; ip = $ip; url = $url
            repository = $null; container = $null; component = $component; product = 'No determinado'; version = $null
            environment = if ($Environment -eq 'advisory') { 'unknown' } else { $Environment }; exposure = 'unknown'; criticality = 'unknown'; data_categories = @('unknown')
            data_categories_rationale = 'No se infiere criticidad ni categoría de datos desde el reporte importado.'
            compensating_controls_status = 'not_determined'; compensating_controls = @()
            compensating_controls_rationale = 'Los controles compensatorios no se verifican en el archivo importado.'
            evidence = @("SHA-256 de la entrada: $inputHash")
        })
    }
}

$findings = New-Object Collections.Generic.List[object]
$index = 0
foreach ($record in $script:records) {
    $index++
    $assetRef = $assetIdsByValue[[string]$record.asset]
    $hasCve = @($record.cve_ids).Count -gt 0
    $hasCwe = @($record.cwe_ids).Count -gt 0
    $cvssScored = $null -ne $record.cvss_score -and [string]$record.cvss_version -in @('3.1','4.0') -and [string]$record.cvss_vector -match '^CVSS:(3\.1|4\.0)/'
    $epssDateParsed = [DateTime]::MinValue
    $epssScored = $null -ne $record.epss_score -and $null -ne $record.epss_percentile -and [DateTime]::TryParseExact([string]$record.epss_date, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$epssDateParsed)
    $kevDateAddedParsed = [DateTime]::MinValue
    $kevCheckedAtParsed = [DateTimeOffset]::MinValue
    $kevDateAddedValid = [DateTime]::TryParseExact([string]$record.kev_date_added, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$kevDateAddedParsed)
    $kevCheckedAtValid = [DateTimeOffset]::TryParse([string]$record.kev_checked_at, [ref]$kevCheckedAtParsed)
    $kevListedInput = $record.kev_status -match '^(?i)(listed|yes|true)$'
    $kevNotListedInput = $record.kev_status -match '^(?i)(not_listed|no|false)$'
    $kevStatus = if ($kevListedInput -and $kevDateAddedValid -and $kevCheckedAtValid) { 'listed' } elseif ($kevNotListedInput -and $kevCheckedAtValid) { 'not_listed' } else { 'not_checked' }
    $kevDueDateParsed = [DateTime]::MinValue
    $kevDueDateValid = [DateTime]::TryParseExact([string]$record.kev_due_date, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$kevDueDateParsed)
    $cvssSeverity = if ($cvssScored) { Convert-CvssSeverity -Score ([double]$record.cvss_score) } else { $null }
    $kevRansomware = $null
    if ($record.kev_ransomware -is [bool]) { $kevRansomware = [bool]$record.kev_ransomware }
    $findingAliases = @()
    if ($record.source_record) { $findingAliases = @([string]$record.source_record) }
    $recommendationList = @('Definir una recomendación después de validar el hallazgo y su contexto.')
    if ($record.recommendation) { $recommendationList = @([string]$record.recommendation) }
    $cveSourceRefs = @()
    if ($hasCve) { $cveSourceRefs = @($sourceId) }
    $cweSourceRefs = @()
    if ($hasCwe) { $cweSourceRefs = @($sourceId) }
    $finding = [ordered]@{
        finding_id = ('AUTO-{0:D4}' -f $index)
        title = [string]$record.title
        status = 'unverified'
        severity = [string]$record.severity
        confidence = 'medium'
        aliases = $findingAliases
        facts = @([string]$record.description)
        inferences = @('La herramienta informó este resultado; no se ha confirmado mediante retest independiente.')
        recommendations = $recommendationList
        source_refs = @($sourceId)
        asset_refs = @($assetRef)
        vulnerability_metadata = [ordered]@{
            cve = [ordered]@{ status = if ($hasCve) { 'identified' } else { 'not_determined' }; ids = @($record.cve_ids); source_refs = $cveSourceRefs; rationale = if ($hasCve) { 'Identificador importado de la fuente; requiere confirmar afectación del activo.' } else { 'La entrada no proporciona un CVE y el importador no hizo una búsqueda externa.' } }
            cwe = [ordered]@{ status = if ($hasCwe) { 'identified' } else { 'not_determined' }; ids = @($record.cwe_ids); source_refs = $cweSourceRefs; rationale = if ($hasCwe) { 'Identificador importado de la fuente; requiere confirmar la debilidad raíz.' } else { 'La entrada no proporciona un CWE y no se infiere la causa raíz.' } }
            owasp = [ordered]@{ status = 'not_determined'; mappings = @(); rationale = 'No se importó una clasificación OWASP validada.' }
            capec = [ordered]@{ status = 'not_determined'; patterns = @(); source_refs = @(); rationale = 'No se importó un patrón CAPEC validado.' }
            cvss = [ordered]@{ status = if ($cvssScored) { 'scored' } else { 'not_determined' }; version = if ($cvssScored) { [string]$record.cvss_version } else { $null }; base_score = if ($cvssScored) { [double]$record.cvss_score } else { $null }; vector = if ($cvssScored) { [string]$record.cvss_vector } else { $null }; severity = $cvssSeverity; source_ref = if ($cvssScored) { $sourceId } else { $null }; assessed_at = if ($cvssScored) { $consultedAt } else { $null }; rationale = if ($cvssScored -and $record.cvss_calculated) { 'Score base CVSS v3.1 calculado localmente desde el vector según la fórmula oficial; el valor de origen, si estaba presente, coincide.' } elseif ($cvssScored) { 'Puntuación y vector importados; la versión no se recalculó localmente.' } elseif ($record.cvss_error) { [string]$record.cvss_error } else { 'No se dispone de puntuación y vector CVSS v3.1/v4.0 completos; no se inventa el valor.' } }
            epss = [ordered]@{ status = if ($epssScored) { 'scored' } else { 'not_determined' }; score = if ($epssScored) { [double]$record.epss_score } else { $null }; percentile = if ($epssScored) { [double]$record.epss_percentile } else { $null }; as_of = if ($epssScored) { [string]$record.epss_date } else { $null }; source_ref = if ($epssScored) { $sourceId } else { $null }; rationale = if ($epssScored) { 'Valor EPSS, percentil y fecha importados de la fuente; no se calcularon localmente ni se verificaron externamente.' } else { 'EPSS requiere CVE, score, percentil y fecha de una fuente autorizada; los datos incompletos no se presentan como puntuación válida.' } }
            kev = [ordered]@{ status = $kevStatus; date_added = if ($kevStatus -eq 'listed') { [string]$record.kev_date_added } else { $null }; due_date = if ($kevStatus -eq 'listed' -and $kevDueDateValid) { [string]$record.kev_due_date } else { $null }; due_date_status = if ($kevStatus -ne 'listed') { 'not_determined' } elseif ($kevDueDateValid) { 'available' } else { 'not_provided' }; due_date_rationale = if ($kevStatus -eq 'listed' -and -not $kevDueDateValid) { 'La fuente importada no proporciona fecha límite válida.' } else { 'La fecha límite solo se registra cuando la fuente la proporciona.' }; known_ransomware_campaign_use = $kevRansomware; checked_at = if ($kevStatus -in @('listed','not_listed')) { [string]$record.kev_checked_at } else { $null }; source_ref = if ($kevStatus -in @('listed','not_listed')) { $sourceId } else { $null }; rationale = if ($kevStatus -eq 'not_checked') { 'KEV no tiene estado y fecha de consulta completos; no se interpreta la ausencia de dato como ausencia de explotación.' } else { 'Estado KEV importado; verificar catálogo, fecha y procedencia antes de tomar decisiones.' } }
        }
        reporting = [ordered]@{
            ssvc = [ordered]@{ status = 'not_determined'; framework = 'SSVC'; version = $null; stakeholder = $null; decision = $null; decision_points = @(); rationale = 'No se proporcionó una evaluación SSVC; no se asigna una decisión automáticamente.'; assessed_at = $null; source_refs = @() }
            attack_mapping = [ordered]@{ status = 'not_determined'; mappings = @(); rationale = 'No se importó un mapeo ATT&CK validado; no se infiere una técnica solo por el nombre del hallazgo.' }
            technical_analysis = [ordered]@{
                description = [string]$record.description
                technical_impact = [ordered]@{ status = 'not_determined'; value = $null; rationale = 'El impacto requiere validar el resultado en el activo y su contexto.'; source_refs = @($sourceId) }
                business_impact = [ordered]@{ status = 'not_determined'; value = $null; rationale = 'No se recibió criticidad de negocio ni contexto del propietario del activo.'; source_refs = @() }
                prerequisites = [ordered]@{ status = 'not_determined'; privileges = 'No determinado'; configurations = @(); conditions = @(); rationale = 'El archivo importado no documenta prerrequisitos verificados.' }
                reproduction = [ordered]@{ status = 'not_determined'; steps = @(); environment = $Environment; safety_limits = 'El importador no ejecutó una prueba activa; las actividades previas dependen de la evidencia de origen.'; approval_required = $true }
            }
            evidence = [ordered]@{ status = 'available'; items = @([ordered]@{ evidence_id = ('EVID-{0:D4}' -f $index); type = 'document'; description = "Resultado importado localmente; SHA-256 de la fuente: $inputHash."; sanitized = $true; source_ref = $sourceId; artifact_path = $null; sha256 = $null; collected_at = $consultedAt }); limitations = @('El artefacto de origen no se adjunta al informe; la ruta local se omite para reducir exposición. El SHA-256 verificable está registrado en la fuente del assessment.') }
            exploit_intelligence = [ordered]@{ status = 'not_determined'; public_poc = 'not_checked'; automated_exploit = 'not_checked'; active_campaign = 'not_checked'; source_refs = @(); rationale = 'El importador no consultó inteligencia externa de explotación; la entrada no aporta fuentes suficientes para determinarla.' }
            likelihood_scope = [ordered]@{ likelihood = 'not_determined'; basis = 'No se calculó probabilidad de explotación a partir de este resultado.'; affected_asset_refs = @($assetRef); scope_statement = "El resultado importado menciona el activo: $($record.asset)."; false_positive_status = 'not_evaluated'; alternative_explanations = @(); rationale = 'Se requiere retest autorizado y revisión de falsos positivos.' }
            risk_adjustment = [ordered]@{ status = 'not_determined'; cvss_base_score = if ($cvssScored) { [double]$record.cvss_score } else { $null }; epss_score = if ($epssScored) { [double]$record.epss_score } else { $null }; kev_status = if ($kevStatus -eq 'listed') { 'listed' } elseif ($kevStatus -eq 'not_listed') { 'not_listed' } else { 'unknown' }; inherent_severity = [string]$record.severity; asset_criticality = 'unknown'; exposure = 'unknown'; control_effect = 'not_verified'; control_refs = @(); adjusted_severity = 'not_determined'; residual_risk = 'not_determined'; methodology = 'No se proporcionó una política aprobada para ajustar riesgo por activo y controles.'; rationale = 'El nivel de severidad importado no equivale por sí solo al riesgo residual del activo.'; source_refs = @($sourceId) }
            remediation = [ordered]@{ status = if ($record.recommendation) { 'documented' } else { 'not_determined' }; definitive_recommendation = if ($record.recommendation) { [string]$record.recommendation } else { 'Definir después de validar el hallazgo y consultar al propietario del activo.' }; workaround = $null; workaround_status = 'not_determined'; workaround_rationale = 'No se importó un workaround verificado.'; effort = 'not_determined'; effort_rationale = 'No se proporcionó estimación del propietario.'; implementation_risk = 'not_determined'; implementation_risk_rationale = 'No se evaluó el riesgo del cambio.'; maintenance_window = 'not_determined'; maintenance_window_rationale = 'No se evaluó la necesidad de ventana.'; retest_status = 'not_defined'; retest_criteria = 'Debe definirse por el responsable antes de remediar.'; expected_result = 'El resultado debe dejar de reproducirse tras retest autorizado.' }
            governance = [ordered]@{ tracking_status = 'not_determined'; tracking_rationale = 'No se proporcionó un flujo ITSM ni estado humano.'; owner = [ordered]@{ status = 'unassigned'; person = $null; team = $null; rationale = 'El importador no inventa propietarios.' }; sla = [ordered]@{ status = 'not_defined'; policy_ref = $null; target_date = $null; rationale = 'No se proporcionó una política SLA.' }; ticket_status = 'not_created'; ticket_refs = @(); ticket_rationale = 'No se recibió ticket ni integración ITSM.'; compliance_mapping_status = 'not_determined'; compliance_mapping_rationale = 'No se realizó mapeo normativo.'; compliance_mappings = @() }
            traceability = [ordered]@{ detection_method = "Importación local formato $detectedFormat"; tools_status = 'documented'; tools = @([ordered]@{ name = [string]$detectedFormat; version = $null; purpose = 'Lectura pasiva del archivo proporcionado; el importador no ejecutó el escáner.' }); tools_rationale = 'La versión del producto generador no fue determinada desde la entrada.'; methodology_refs = @($sourceId) }
        }
    }
    $findings.Add($finding)
}

$now = [DateTimeOffset]::Now
$assessmentId = 'AUTO-' + $now.ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
$scopeAssetIds = New-Object Collections.Generic.List[string]
foreach ($asset in $assets) { $scopeAssetIds.Add([string]$asset.asset_id) }
$assessment = [ordered]@{
    schema_version = '1.1'
    assessment_id = $assessmentId
    title = "Resultados de seguridad importados: $detectedFormat"
    classification = $Classification
    created_at = $now.ToString('o')
    objective = 'Normalizar resultados de entrada sin ejecutar escaneos ni afirmar validación independiente.'
    scope = [ordered]@{ assets = $scopeAssetIds.ToArray(); environment = $Environment; authorization_id = $null; authorization_required = $true; window = $null }
    asset_context = $assets.ToArray()
    sources = @([ordered]@{ source_id = $sourceId; title = "Entrada local ($detectedFormat)"; publisher = 'Archivo de entrada local'; source_type = 'local'; url = 'local:imported-input'; published_at = $null; updated_at = $null; consulted_at = $consultedAt; sha256 = $inputHash; confidence = 'medium'; notes = 'La ruta y el nombre originales se omiten; el hash identifica la entrada sin copiarla al paquete.' })
    findings = $findings.ToArray()
    detections = @()
    control_validations = @()
    limitations = @(
        'El importador no ejecutó escaneos ni peticiones; las actividades previas del caso requieren evidencia propia.',
        'CVSS v3.1 puede calcularse desde un vector completo; CVSS v4.0 y EPSS requieren valores importados o consulta confirmada a fuentes autorizadas.',
        'El importador no consultó fuentes externas; las consultas previas del caso requieren autorización y documentación propias.',
        'ATT&CK, SSVC, riesgo residual, SLA y asignación de owner requieren evidencia o política humana.'
    )
    residual_risk = 'No determinado hasta validar los hallazgos, el contexto de activos, los controles y las decisiones del propietario.'
    human_review = [ordered]@{ required = $true; reviewer = $null; reviewed_at = $null; pending_decisions = @('Confirmar alcance, activo y clasificación.', 'Validar hallazgos y falsos positivos.', 'Aprobar enriquecimiento externo de cada IoC si se solicita.', 'Asignar owner, SLA y riesgo residual conforme a política.') }
}

Export-AssessmentPackage -Assessment $assessment -Directory $outputFullPath
