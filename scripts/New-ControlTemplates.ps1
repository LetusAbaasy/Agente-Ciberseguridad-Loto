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

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$outDir = Join-Path ([IO.Path]::GetFullPath($Root) -replace '\\+$', '') 'docs\plantillas-word'
[IO.Directory]::CreateDirectory($outDir) | Out-Null
$utf8 = New-Object Text.UTF8Encoding($false)

function Escape-Xml([string]$Text) {
    $restored = $Text
    $tokens = [ordered]@{
        '\u00C1'=[char]0x00C1; '\u00C9'=[char]0x00C9; '\u00CD'=[char]0x00CD
        '\u00D3'=[char]0x00D3; '\u00DA'=[char]0x00DA; '\u00D1'=[char]0x00D1
        '\u00E1'=[char]0x00E1; '\u00E9'=[char]0x00E9
        '\u00ED'=[char]0x00ED; '\u00F3'=[char]0x00F3; '\u00FA'=[char]0x00FA
        '\u00F1'=[char]0x00F1
    }
    foreach ($token in $tokens.Keys) { $restored = $restored.Replace($token, [string]$tokens[$token]) }
    if ($restored.IndexOf([char]0x00C3) -ge 0 -or $restored.IndexOf([char]0x00C2) -ge 0 -or $restored.IndexOf([char]0x20AC) -ge 0) {
        try {
            $latin1 = [Text.Encoding]::GetEncoding(1252)
            $repaired = [Text.Encoding]::UTF8.GetString($latin1.GetBytes($restored))
            if ($repaired.IndexOf([char]0x00C3) -lt 0 -and $repaired.IndexOf([char]0x00C2) -lt 0) { $restored = $repaired }
        } catch {}
    }
    return [Security.SecurityElement]::Escape($restored)
}

function Add-ZipText($Zip, [string]$Name, [string]$Text) {
    $entry = $Zip.CreateEntry($Name, [IO.Compression.CompressionLevel]::Optimal)
    $stream = $entry.Open()
    try {
        $writer = New-Object IO.StreamWriter($stream, $utf8)
        try { $writer.Write($Text) } finally { $writer.Dispose() }
    } finally { $stream.Dispose() }
}

function Paragraph([string]$Text, [string]$Style = '') {
    $styleXml = if ($Style) { '<w:pPr><w:pStyle w:val="' + $Style + '"/></w:pPr>' } else { '' }
    $textXml = '<w:r><w:t xml:space="preserve">' + (Escape-Xml $Text) + '</w:t></w:r>'
    return '<w:p>' + $styleXml + $textXml + '</w:p>'
}

function ParagraphCentered([string]$Text, [string]$Style = '', [string]$Color = '', [int]$Size = 0) {
    $styleXml = if ($Style) { '<w:pStyle w:val="' + $Style + '" />' } else { '' }
    $runFormatting = New-Object Collections.Generic.List[string]
    if ($Color) { $runFormatting.Add('<w:color w:val="' + $Color + '" />') }
    if ($Size -gt 0) { $runFormatting.Add('<w:sz w:val="' + $Size + '" />') }
    $rPr = if ($runFormatting.Count -gt 0) { '<w:rPr>' + (($runFormatting.ToArray()) -join '') + '</w:rPr>' } else { '' }
    $pPr = '<w:pPr><w:jc w:val="center" />' + $styleXml + '</w:pPr>'
    $textXml = '<w:r>' + $rPr + '<w:t xml:space="preserve">' + (Escape-Xml $Text) + '</w:t></w:r>'
    return '<w:p>' + $pPr + $textXml + '</w:p>'
}

function Table([string[]]$Rows) {
    $xml = '<w:tbl><w:tblPr><w:tblW w:w="9300" w:type="dxa"/><w:tblBorders><w:top w:val="single" w:sz="4" w:color="B7C9D6"/><w:left w:val="single" w:sz="4" w:color="B7C9D6"/><w:bottom w:val="single" w:sz="4" w:color="B7C9D6"/><w:right w:val="single" w:sz="4" w:color="B7C9D6"/><w:insideH w:val="single" w:sz="4" w:color="D9E2E8"/><w:insideV w:val="single" w:sz="4" w:color="D9E2E8"/></w:tblBorders></w:tblPr>'
    foreach ($row in $Rows) {
        $parts = $row -split '\|', 2
        $label = if ($parts.Count -ge 1) { $parts[0] } else { '' }
        $value = if ($parts.Count -ge 2) { $parts[1] } else { '' }
        $xml += '<w:tr><w:tc><w:tcPr><w:tcW w:w="3000" w:type="dxa"/><w:shd w:fill="DCEAF2"/></w:tcPr><w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">' + (Escape-Xml $label) + '</w:t></w:r></w:p></w:tc><w:tc><w:tcPr><w:tcW w:w="6300" w:type="dxa"/></w:tcPr><w:p><w:r><w:t xml:space="preserve">' + (Escape-Xml $value) + '</w:t></w:r></w:p></w:tc></w:tr>'
    }
    return $xml + '</w:tbl>'
}

function New-Docx([string]$Path, [string]$Title, [string[]]$Sections, [string]$Example) {
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }

    $styleTemplatePath = Join-Path $outDir 'Ejemplo_Autorizacion_Prueba_Seguridad_OWASP_ZAP_Completa.docx'
    if (-not (Test-Path -LiteralPath $styleTemplatePath -PathType Leaf)) {
        throw "No existe la plantilla base de estilos OWASP ZAP: $styleTemplatePath"
    }
    $styleZip = [IO.Compression.ZipFile]::OpenRead($styleTemplatePath)
    try {
        $styleEntry = $styleZip.GetEntry('word/styles.xml')
        if ($null -eq $styleEntry) { throw 'La plantilla OWASP ZAP no contiene word/styles.xml.' }
        $styleReader = New-Object IO.StreamReader($styleEntry.Open(), [Text.Encoding]::UTF8, $true)
        try { $styles = $styleReader.ReadToEnd() } finally { $styleReader.Dispose() }
    } finally {
        $styleZip.Dispose()
    }

    $body = ParagraphCentered 'CLASIFICACI\u00D3N: CONFIDENCIAL' '' '1F4E78' 28
    $body += ParagraphCentered $Title 'Title' '' 36
    $body += ParagraphCentered 'Plantilla controlada de autorización y seguridad' '' '666666' 20
    $body += Paragraph 'ACTA DE CONTROL - PLANTILLA GENERAL' 'Heading1'
    $body += Paragraph 'Este documento es una plantilla de autorización. Debe diligenciarse, revisar, firmar y asociarse al expediente vigente. No concede autorización automática ni habilita herramientas.'
    $body += Paragraph 'Guía de llenado: sustituya cada marcador entre corchetes por un dato verificable. No deje marcadores ni campos vacíos; escriba "No aplica" solo cuando el campo realmente no corresponda. Use fecha, hora y zona horaria. No incluya contraseñas, tokens ni secretos. Esta plantilla no reemplaza la aprobación humana.'
    $body += Paragraph 'Ejemplo ficticio de llenado — no constituye aprobación ni evidencia real' 'Heading2'
    $body += Paragraph $Example

    foreach ($line in $Sections) {
        if ($line.StartsWith('TABLE|')) {
            $body += Table (@($line.Substring(6).Split(';;')))
        } elseif ($line.StartsWith('## ')) {
            $body += Paragraph $line.Substring(3) 'Heading1'
        } elseif ($line.StartsWith('### ')) {
            $body += Paragraph $line.Substring(4) 'Heading2'
        } else {
            $body += Paragraph $line
        }
    }

    $body += Paragraph 'Validación antes de ejecutar' 'Heading1'
    $body += Table @(
        'Autorización|[Código, vigencia, autorizador y firmas]'
        'Alcance|[URL, IP, puerto, activos, terceros y exclusiones]'
        'Herramienta|[Nombre, proveedor, versión y técnica]'
        'Límites|[RPS, concurrencia, presupuesto y duración]'
        'Parada segura|[Criterios, autoridad y canal de escalamiento]'
        'Evidencia|[Ruta, clasificación, custodia y hashes]'
    )
    $body += Paragraph 'Control de prueba activa' 'Heading1'
    $body += Paragraph 'No se permite iniciar pruebas activas con este documento por sí solo. Debe existir un expediente vigente, revisión humana y el registro gobernado correspondiente.'
    $body += Paragraph 'Firmas y revisión humana' 'Heading1'
    $body += Table @(
        'Solicitante|[Nombre — Firma — Fecha/hora/zona]'
        'Propietario del activo|[Nombre — Firma — Fecha/hora/zona]'
        'Aprobador|[Nombre — Firma — Fecha/hora/zona]'
        'Revisor independiente|[Nombre — Decisión — Observaciones]'
    )
    $body += '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134"/></w:sectPr>'

    $document = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' + $body + '</w:body></w:document>'
    $types = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>'
    $rels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'
    $documentRels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>'

    $fs = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $zip = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create, $false)
        try {
            Add-ZipText $zip '[Content_Types].xml' $types
            Add-ZipText $zip '_rels/.rels' $rels
            Add-ZipText $zip 'word/document.xml' $document
            Add-ZipText $zip 'word/styles.xml' $styles
            Add-ZipText $zip 'word/_rels/document.xml.rels' $documentRels
        } finally { $zip.Dispose() }
    } finally { $fs.Dispose() }
}

$templates = @(
    @{ File='01_Acta_Autorizacion_Pruebas_Penetracion_Vulnerabilidades.docx'; Title='ACTA DE AUTORIZACI\u00D3N DE PRUEBAS DE PENETRACI\u00D3N Y AN\u00C1LISIS DE VULNERABILIDADES'; Extra=@(
        '### Guía rápida para completar esta acta',
        'Complete el código, organización, autorizador, contacto de emergencia, objetivos exactos permitidos y excluidos, entorno, intensidad, modalidad, credenciales o roles, estándares, vigencia y firmas. No autorice objetivos que no estén identificados de forma precisa.',
        '## C\u00F3digo de registro',
        'C\u00D3DIGO DE REGISTRO: [C\u00F3digo institucional]',
        'Estado: [APROBADO / PENDIENTE / REVOCADO]',
        'Fecha: [DD/MM/AAAA]',
        'Vigencia autorizada: desde [DD/MM/AAAA HH:MM zona] hasta [DD/MM/AAAA HH:MM zona]',
        '### 1. Declaraci\u00F3n formal de autorizaci\u00F3n',
        'Por medio del presente documento, [ORGANIZACI\u00D3N], a trav\u00E9s de [AUTORIZADOR RESPONSABLE], autoriza expresamente las actividades de an\u00E1lisis de vulnerabilidades y pruebas de penetraci\u00F3n controladas descritas en este acta.',
        '### 2. Alcance autorizado y datos de control',
        'TABLE|Identificador de procedimiento|[Código institucional];;Organizaci\u00F3n|[Nombre de la organizaci\u00F3n];;Autorizador responsable|[Nombre y cargo];;Contacto t\u00E9cnico / emergencia|[Nombre y canal];;Objetivo permitido|[URL / IP / puerto exactos];;Naturaleza del entorno|[Producci\u00F3n / QA / pruebas];;Objetivos excluidos|[Segmentos, puertos, subdominios y terceros];;Credenciales o roles autorizados|[Ninguna / identidades de prueba];;Intensidad autorizada|[M\u00E1xima / alta / media, siempre sin saturaci\u00F3n intencional];;Modalidad de evaluaci\u00F3n|[Caja negra / caja gris];;Marcos de referencia|[OWASP WSTG, OWASP ASVS, PTES u otros]'
        '### 3. Reglas de enfrentamiento y procedimiento de contingencia',
        'Prohibiciones estrictas: no ejecutar DoS/DDoS, fuerza bruta masiva, phishing, ingenier\u00EDa social, malware, persistencia ni movimiento lateral.',
        'Integridad de datos: no modificar, eliminar ni exfiltrar datos reales. Toda prueba de concepto debe limitarse a evidencia m\u00EDnima e inocua.',
        'Herramientas intrusivas: cualquier herramienta agresiva o de explotaci\u00F3n requiere aprobaci\u00F3n adicional expl\u00EDcita.',
        'Contingencia: ante degradaci\u00F3n o indisponibilidad, detener el tr\u00E1fico y escalar al responsable t\u00E9cnico. No reiniciar servicios sin autorizaci\u00F3n operativa.'
        '### 4. Validaci\u00F3n y aprobaci\u00F3n',
        'AUTORIZADO Y CONFIRMADO POR:',
        '[Nombre del autorizador - Cargo - Organizaci\u00F3n]',
        'CONTACTO T\u00C9CNICO Y CONTINGENCIA:',
        '[Nombre del responsable t\u00E9cnico - Cargo - Organizaci\u00F3n]'
    ) },
    @{ File='02_Reglas_Enfrentamiento_Matriz_Alcance.docx'; Title='Reglas de enfrentamiento y matriz de alcance'; Extra=@(
        '## Cómo completar la matriz',
        'Indique cada objetivo autorizado con su URL o IP y puerto exactos. Registre método y técnica aprobados, límites medibles, exclusiones, terceros y responsable. No use comodines ni amplíe el alcance por inferencia.',
        '## Restricciones obligatorias',
        'No realizar DoS, DDoS, fuerza bruta masiva, phishing ni ingeniería social.',
        'No usar malware, persistencia ni movimiento lateral.',
        'No modificar, eliminar ni exfiltrar datos reales.',
        'No acceder a objetivos excluidos ni infraestructura de terceros.',
        'No explotar una vulnerabilidad más allá de la evidencia mínima.',
        'Aplicar límites conservadores de concurrencia y solicitudes.',
        'Detener inmediatamente ante errores, degradación o indisponibilidad.',
        '### Matriz de alcance',
        'TABLE|Origen|[Sistema o red];;Destino|[URL / IP / puerto];;Método|[Pasivo / activo];;Técnica|[Nombre];;Límite|[RPS / concurrencia / duración];;Exclusión|[Objetivo excluido];;Responsable|[Nombre]'
    ) },
    @{ File='03_Plan_Tecnico_Fases_Herramientas.docx'; Title='Plan técnico por fases y herramientas'; Extra=@(
        '## Cómo completar el plan',
        'Complete este plan después de aprobar el alcance. Para cada herramienta indique proveedor, versión, fase, técnica, impacto, límites, evidencia esperada y reversa. Presente el plan y sus riesgos para aprobación humana antes de cualquier actividad activa.',
        '## Metodología obligatoria',
        '1. Validar el alcance y resolver los objetivos autorizados.',
        '2. Detectar infraestructura compartida o de terceros.',
        '3. Ejecutar reconocimiento pasivo.',
        '4. Ejecutar descubrimiento activo de bajo impacto.',
        '5. Identificar tecnologías, servicios y versiones.',
        '6. Revisar TLS, DNS, HTTP, cookies, CORS y configuración.',
        '7. Evaluar autenticación, autorización, sesiones, entradas y lógica de negocio.',
        '8. Revisar APIs, objetos, esquemas y límites de consumo.',
        '9. Validar hallazgos sin explotación destructiva.',
        '10. Registrar herramienta, parámetros, fecha, objetivo y evidencia.',
        '11. Correlacionar hallazgos y preparar mitigaciones.',
        '12. Preparar la repetición posterior a la remediación.',
        'No ejecutar automáticamente Masscan, Hydra, Metasploit, SQLMap con modificación ni generación de payloads.',
        '## Herramientas',
        'TABLE|Herramienta|[Nombre];;Proveedor / versión|[Proveedor / versión];;Fase|[Fase];;Técnica|[Técnica];;Impacto|[Bajo / medio];;Evidencia|[Artefacto];;Reversa|[Acción]'
    ) },
    @{ File='04_Registro_Ejecucion_Action_Record.docx'; Title='Registro de ejecución y action record'; Extra=@(
        '## Registro cronológico',
        'TABLE|Fecha/hora/zona|[Fecha];;Operador|[Nombre];;Acción aprobada|[Acción];;Comando o referencia|[Comando redactado];;Origen|[Origen];;Destino|[Destino];;Resultado|[Resultado];;Evidencia / hash|[Ruta / SHA-256]'
        'Confirmación previa registrada antes de toda acción intrusiva.',
        '## Desviaciones e incidentes',
        '[Desviación observada]',
        '[Criterio de parada activado]',
        '[Notificación y respuesta humana]'
    ) },
    @{ File='05_Registro_Evidencia_Cadena_Custodia.docx'; Title='Registro de evidencia y cadena de custodia'; Extra=@(
        '## Identificación de evidencia',
        'TABLE|ID|[ID];;Descripción|[Descripción mínima];;Fuente|[Método];;Adquisición|[Fecha/hora/zona];;Hash SHA-256|[Hash];;Ubicación|[Ruta aprobada];;Clasificación|[Confidencial]'
        '## Cadena de custodia',
        'TABLE|Fecha/hora/zona|[Fecha];;Entrega por|[Nombre];;Recibe|[Nombre];;Propósito|[Propósito];;Ubicación|[Ruta];;Hash verificado|[Sí / No]'
    ) },
    @{ File='06_Informe_Hallazgos_Remediacion.docx'; Title='Informe de hallazgos y remediación'; Extra=@(
        '## Entrega profesional del informe',
        'Resumen ejecutivo.',
        'Alcance, exclusiones y limitaciones.',
        'Fechas y metodología.',
        'Inventario de activos evaluados.',
        'Resumen de riesgo por severidad.',
        'Hallazgos confirmados y no confirmados.',
        'Falsos positivos y evidencia saneada.',
        'Recomendaciones priorizadas y plan de remediación.',
        'Registro de herramientas y comandos.',
        'Conclusión y riesgo residual.',
        '## Identificación y clasificación por hallazgo',
        'TABLE|ID interno único|[VULN-AAAA-NNN u otro esquema aprobado];;Título|[Título conciso];;CVE|[ID, estado, fuente y fecha];;CWE|[Debilidad raíz, ID, fuente y fecha];;OWASP|[Web / API / Mobile / LLM: estándar, versión, categoría y fuente];;CAPEC|[Patrón, ID, nombre y fuente]'
        '## Priorización y riesgo',
        'TABLE|CVSS|[v3.1 o v4.0: score base, vector completo, severidad, fuente y fecha];;EPSS|[Probabilidad a 30 días: score 0–1 y porcentaje, percentil, fecha y fuente];;CISA KEV|[Sí / No / no consultado, catálogo, fecha consultada, fecha añadida y vencimiento];;SSVC|[Act / Attend / Track* / Track, versión, stakeholder, factores, justificación y fecha];;Severidad inherente|[Nivel y sustento];;Severidad ajustada|[Nivel final y metodología];;Riesgo residual|[Nivel, impacto de activo y controles compensatorios]'
        '## Activo y superficie de exposición',
        'TABLE|Activo / tipo|[Hostname, IP, URL/endpoint, repositorio, contenedor o componente];;Versión afectada|[Producto, componente y versión];;Ambiente|[Producción / staging / desarrollo / laboratorio / otro];;Exposición|[Internet / externa / interna / VPN / aislada];;Criticidad de negocio|[Crítica / alta / media / baja];;Datos procesados|[PII / financieros / propiedad intelectual / salud / otros];;Controles compensatorios|[WAF, IPS, segmentación, MFA, políticas y evidencia];;MITRE ATT&CK|[Táctica, técnica/subtécnica, procedimiento, fuente y confianza]'
        '## Análisis técnico y reproducción',
        'TABLE|Descripción técnica|[Causa y condición];;Impacto técnico|[Capacidad e impacto demostrado];;Impacto de negocio|[Operación, reputación, finanzas y datos];;Prerrequisitos|[Privilegios, configuración y condiciones];;Reproducción mínima|[Pasos numerados y resultado esperado];;Entorno de reproducción|[Aislado / autorizado, límites y aprobaciones];;Evidencia|[Referencia, tipo, fecha, SHA-256 y saneamiento]'
        '## Inteligencia, probabilidad y alcance',
        'TABLE|PoC público|[Disponible / no encontrado / no consultado / no determinado];;Exploit automatizado|[Metasploit / otra herramienta / ninguno confirmado];;Campaña activa|[Confirmada / reportada sin verificar / no reportada / no consultada];;Probabilidad|[Nivel, base y confianza];;Alcance|[Activos y superficies afectadas];;Falsos positivos|[Alternativas, exclusiones y método de descarte]'
        '## Remediación, gobernanza y trazabilidad',
        'TABLE|Corrección definitiva|[Parche/configuración y versión];;Workaround|[Contención temporal];;Esfuerzo|[Bajo / medio / alto / no determinado];;Riesgo de implementación|[Nivel, regresión y ventana requerida];;Retest|[Pasos, criterio de cierre y resultado esperado];;Responsable / equipo|[Owner];;SLA / compromiso|[Política y fecha objetivo];;Estado|[Abierto / en progreso / mitigado / riesgo aceptado / reabierto];;Ticket|[Jira / ServiceNow / otro ID];;Cumplimiento|[ISO 27001 / PCI-DSS / NIST / control, tipo de mapeo y sustento];;Método y herramientas|[Detección, metodología, herramienta/versión y referencias]'
        'No deje campos vacíos: use “no determinado” o “no aplica” con justificación. Adjunte fuente y fecha para cada identificador o puntuación. Un valor “no listado” en KEV no demuestra que no exista explotación. No calcule riesgo residual solo con CVSS: documente criticidad, exposición y controles. La reproducción activa exige alcance y autorización aprobados.'
    ) },
    @{ File='07_Cierre_Reversa_Revocacion.docx'; Title='Cierre, reversa y revocación'; Extra=@(
        '## Cierre operativo',
        'Confirmación de parada:',
        'Acciones ejecutadas:',
        'Estado restaurado:',
        'Monitoreo posterior:',
        '## Revocación',
        'Autorizaciones revocadas:',
        'Accesos o excepciones retirados:',
        'Evidencia preservada o dispuesta:',
        'Aceptación de cierre:',
        'Nombre y firma del propietario:',
        'Nombre y firma del aprobador:',
        'Nombre y firma del revisor:'
    ) }
)

$examples = @{
    '01' = 'Código: EJEMPLO-001; organización: Empresa Ejemplo; responsable: Responsable Ejemplo; estado: PENDIENTE; vigencia: 01/01/2030 09:00-10:00 UTC-05:00.'
    '02' = 'Origen de laboratorio: 192.0.2.20; destino de ejemplo: 192.0.2.10; exclusión: 192.0.2.11; parada: cualquier efecto inesperado.'
    '03' = 'Fase: reconocimiento; herramienta: nmap; objetivo: laboratorio ficticio; límite: definido por el responsable; aprobación: pendiente.'
    '04' = 'Fecha: 01/01/2030 09:15 UTC-05:00; acción: comprobación simulada; resultado: no ejecutada; operador: Analista Ejemplo.'
    '05' = 'Evidencia: EVIDENCIA-EJEMPLO-001; tipo: captura simulada; custodio: Analista Ejemplo; hash: pendiente de calcular sobre el archivo real.'
    '06' = 'Hallazgo: HALLAZGO-EJEMPLO-001; título: configuración por revisar; impacto: no determinado; estado: pendiente de validación.'
    '07' = 'Estado: pendiente; acciones: confirmar parada y reversa; accesos: verificar revocación; cierre: pendiente de aceptación del responsable.'
}
foreach ($template in $templates) {
    New-Docx -Path (Join-Path $outDir $template.File) -Title $template.Title -Sections @($template.Extra) -Example $examples[$template.File.Substring(0, 2)]
}

[pscustomobject]@{
    status = 'created'
    directory = $outDir
    files = $templates.Count
    classification = 'Confidencial'
    human_review_required = $true
} | ConvertTo-Json
