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
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$rootPath = [IO.Path]::GetFullPath($Root)
$directory = Join-Path $rootPath 'docs\word-templates'
$errors = New-Object Collections.Generic.List[string]
$observations = New-Object Collections.Generic.List[string]
if (-not (Test-Path -LiteralPath $directory -PathType Container)) { throw "No existe: $directory" }

$styleTemplate = Join-Path $directory 'Example_Complete_OWASP_ZAP_Security_Test_Authorization.es.docx'
$expectedStyles = $null
if (-not (Test-Path -LiteralPath $styleTemplate -PathType Leaf)) {
    $errors.Add('missing_style_template')
} else {
    $templateStream = [IO.File]::Open($styleTemplate,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $templateZip = New-Object IO.Compression.ZipArchive($templateStream,[IO.Compression.ZipArchiveMode]::Read,$false)
        try {
            $templateEntry = $templateZip.GetEntry('word/styles.xml')
            if ($null -eq $templateEntry) { $errors.Add('missing_style_template_part') }
            else {
                $reader = New-Object IO.StreamReader($templateEntry.Open(),[Text.Encoding]::UTF8,$true)
                try { $expectedStyles = $reader.ReadToEnd() } finally { $reader.Dispose() }
            }
        } finally { $templateZip.Dispose() }
    } finally { $templateStream.Dispose() }
}

$expectedGenerated = [ordered]@{
    '02_Rules_of_Engagement_Scope_Matrix.es.docx' = @('Cómo completar la matriz','Restricciones obligatorias','No realizar DoS, DDoS','No modificar, eliminar ni exfiltrar datos reales','Matriz de alcance')
    '03_Technical_Plan_Phases_Tools.es.docx' = @('Cómo completar el plan','Metodología obligatoria','Herramientas','No ejecutar automáticamente Masscan','Plan técnico por fases y herramientas')
    '04_Execution_Record_Action_Record.es.docx' = @('Registro cronológico','Acción aprobada','Confirmación previa registrada','evidencia / hash','Criterio de parada activado')
    '05_Evidence_Record_Chain_of_Custody.es.docx' = @('Identificación de evidencia','Cadena de custodia','Hash SHA-256','Ubicación')
    '06_Findings_Remediation_Report.es.docx' = @('Entrega profesional del informe','Resumen ejecutivo','ID interno único','CVE','CWE','OWASP','CAPEC','CVSS','vector completo','EPSS','probabilidad','CISA KEV','vencimiento','SSVC','Track*','severidad ajustada','riesgo residual','activo','exposición','controles compensatorios','ATT&CK','impacto técnico','impacto de negocio','prerrequisitos','reproducción mínima','evidencia','PoC público','Metasploit','campaña activa','falsos positivos','workaround','esfuerzo','riesgo de implementación','retest','responsable','SLA','ticket','PCI-DSS','NIST','método y herramientas')
    '07_Closure_Reversal_Revocation.es.docx' = @('Cierre operativo','Acciones ejecutadas','Autorizaciones revocadas','Aceptación de cierre')
    '01_Penetration_Test_Vulnerability_Authorization.es.docx' = @('ACTA DE AUTORIZACIÓN DE PRUEBAS DE PENETRACIÓN Y ANÁLISIS DE VULNERABILIDADES','Guía rápida para completar esta acta','CÓDIGO DE REGISTRO','Vigencia autorizada','Credenciales o roles autorizados','Declaración formal de autorización','Alcance autorizado y datos de control','Contingencia','Validación y aprobación')
    'Example_Complete_OWASP_ZAP_Security_Test_Authorization.es.docx' = @('EJEMPLO FICTICIO','NO CONSTITUYE AUTORIZACIÓN','Matriz de autorización por fase','Passive Scan','Active Scan','Falsos positivos')
}
$requiredCommon = @('Guía de llenado: sustituya cada marcador entre corchetes')
$requiredParts = @('[Content_Types].xml','_rels/.rels','word/document.xml','word/styles.xml','word/_rels/document.xml.rels')

$files = @(Get-ChildItem -LiteralPath $directory -Filter '*.docx' -File | Sort-Object Name)
if ($files.Count -lt 8) { $errors.Add("docx_count:$($files.Count)") }
foreach ($name in $expectedGenerated.Keys) { if (-not (Test-Path -LiteralPath (Join-Path $directory $name) -PathType Leaf)) { $errors.Add("missing_generated:$name") } }
foreach ($forbiddenName in @('01_Solicitud_Autorizacion_General_En_Blanco.docx','Ejemplo_Autorizacion_Prueba_Seguridad.docx','Autorizacion_Prueba_Seguridad-Catalogo.docx','Autorizacion_Prueba_Seguridad-Pasaporte.docx')) {
    if (Test-Path -LiteralPath (Join-Path $directory $forbiddenName) -PathType Leaf) { $errors.Add("duplicate_or_removed_template:$forbiddenName") }
}

foreach ($file in $files) {
    try {
        $stream = [IO.File]::Open($file.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            $zip = New-Object IO.Compression.ZipArchive($stream,[IO.Compression.ZipArchiveMode]::Read,$false)
            try {
                $entryNames = @($zip.Entries | ForEach-Object FullName)
                foreach ($part in $requiredParts) {
                    if ($entryNames -notcontains $part) { $errors.Add("missing_part:$($file.Name):$part"); continue }
                    $partEntry = $zip.GetEntry($part)
                    $partReader = New-Object IO.StreamReader($partEntry.Open(),[Text.Encoding]::UTF8,$true)
                    try { $partXmlText = $partReader.ReadToEnd() } finally { $partReader.Dispose() }
                    try { $null = [xml]$partXmlText } catch { $errors.Add("invalid_part_xml:$($file.Name):$part") }
                }
                if ($expectedGenerated.Contains($file.Name) -and $null -ne $expectedStyles) {
                    $styleEntry = $zip.GetEntry('word/styles.xml')
                    if ($null -eq $styleEntry) {
                        $errors.Add("missing_styles:$($file.Name)")
                    } else {
                        $styleReader = New-Object IO.StreamReader($styleEntry.Open(),[Text.Encoding]::UTF8,$true)
                        try { $actualStyles = $styleReader.ReadToEnd() } finally { $styleReader.Dispose() }
                        if ($actualStyles -ne $expectedStyles) { $errors.Add("style_template_mismatch:$($file.Name)") }
                    }
                }
                if ($entryNames -contains 'word/vbaProject.bin') { $errors.Add("macro_not_allowed:$($file.Name)") }
                $documentEntry = $zip.GetEntry('word/document.xml')
                if ($null -ne $documentEntry) {
                    $reader = New-Object IO.StreamReader($documentEntry.Open(),[Text.Encoding]::UTF8,$true)
                    try { $documentXml = $reader.ReadToEnd() } finally { $reader.Dispose() }
                    try {
                        $xml = New-Object Xml.XmlDocument
                        $xml.PreserveWhitespace = $true
                        $xml.LoadXml($documentXml)
                    } catch {
                        $errors.Add("invalid_document_xml:$($file.Name)")
                        continue
                    }
                    if ($expectedGenerated.Contains($file.Name)) {
                        $text = [string]$xml.DocumentElement.InnerText
                        if ($text -match '\u00C3|\u00C2|\u00E2\u20AC|\u00EF\u00BF\u00BD') { $errors.Add("invalid_utf8_mojibake:$($file.Name)") }
                        if ($text.IndexOf([char]0xFFFD) -ge 0) { $errors.Add("replacement_character:$($file.Name)") }
                        $standaloneTemplates = @('Example_Complete_OWASP_ZAP_Security_Test_Authorization.es.docx')
                        $requiredFields = if ($file.Name -in $standaloneTemplates) { @($expectedGenerated[$file.Name]) } else { @($requiredCommon + $expectedGenerated[$file.Name]) }
                        foreach ($required in $requiredFields) {
                            if ($text.IndexOf($required,[StringComparison]::OrdinalIgnoreCase) -lt 0) { $errors.Add("missing_field:$($file.Name):$required") }
                        }
                    }
                }
            } finally { $zip.Dispose() }
        } finally { $stream.Dispose() }
        $observations.Add("valid_ooxml:$($file.Name)")
    } catch { $errors.Add("invalid_docx:$($file.Name):$($_.Exception.GetType().Name)") }
}

$result = [ordered]@{
    status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }
    classification = 'Confidencial'
    directory = $directory
    docx_checked = $files.Count
    generated_templates_checked = $expectedGenerated.Count
    errors = @($errors)
    observations = @($observations)
    validation_scope = 'Estructura ZIP/OOXML, XML, ausencia de macros y campos mínimos; no valida firmas ni autorización.'
    human_review_required = $true
}
$result | ConvertTo-Json -Depth 6
if ($errors.Count -gt 0) { exit 1 }
