---
name: defensive-validation
description: Valida reglas defensivas, evidencia, controles y entregables del Agente Ciberseguridad Loto con hashes, pruebas reproducibles, estados de confianza y revisión humana.
---

# Plataforma de validación defensiva Agente Ciberseguridad Loto

## Objetivo

Convierte recomendaciones del Agente Ciberseguridad Loto en artefactos medibles y verificables. Se aplica a análisis de vulnerabilidades, detecciones SOC, hardening, firewall/IPS/WAF, AppSec, Purple Team y DFIR cuando existan reglas, evidencia o afirmaciones que deban validarse.

No autoriza ejecución contra targets, cambios productivos ni tratamiento de evidencia fuera de su contexto aprobado.

## Principios

1. **Hechos antes que inferencias:** cada hallazgo referencia fuentes o evidencia.
2. **Validación proporcional:** una comprobación estructural no equivale a compilación ni una compilación equivale a detección efectiva.
3. **Local primero:** conserva reglas, informes, logs y evidencia localmente. Las consultas externas se limitan a identificadores y fuentes Públicas; nunca cargan artefactos ni contexto interno.
4. **Fallo cerrado:** campos ausentes, hashes distintos, herramientas ambiguas o versiones desconocidas reducen el estado de validación.
5. **Revisión humana:** bloqueos, cambios productivos, aceptación de riesgo y distribución externa siempre requieren aprobación.
6. **Reproducibilidad:** registra herramienta, versión, fecha, zona, comando redactado, prueba y resultado.

## Resolución obligatoria del workspace

Antes de crear, copiar, validar o enlazar cualquier resultado, resuelve el workspace operativo desde `.loto-local\workspace.json`; no derives la salida de la raíz del repositorio ni de la carpeta desde la que se ejecuta PowerShell. Ejecuta primero:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Resolve-LotoWorkspace.ps1 -RequireResultsDirectory
```

La salida `workspace` es la única raíz aprobada para resultados. En el perfil español usa `$workspace\resultados\<caso>`; en el perfil inglés usa `$workspace\results\<case>`. Si `.loto-local\workspace.json` falta, no coincide con `.loto-local` o la validación falla, detén la generación y solicita corrección; no crees una carpeta `resultados` en la raíz del repositorio. Después de generar el expediente, valida el manifiesto desde esa misma ruta y enlaza siempre la ruta absoluta real.

## Modelo común de evidencia

Usa [`schemas/assessment.schema.json`](./schemas/assessment.schema.json) para representar:

- clasificación, objetivo, alcance y autorización;
- activos vinculados por hallazgo: host/IP/URL/endpoint/repositorio/contenedor/componente, versión, ambiente, exposición, criticidad, categorías de datos y controles compensatorios;
- fuentes con fecha de consulta y confianza;
- hallazgos con hechos, inferencias y recomendaciones separadas, IDs únicos y estados explícitos;
- por hallazgo, fundamento de confianza en `confidence_rationale` cuando se conozca, referencias de fuente y evidencia, fechas reales y herramientas/versiones documentadas; si faltan, se registran como no proporcionadas;
- CVE/CWE/OWASP/CAPEC, CVSS v3.1/v4.0, EPSS, KEV, SSVC y MITRE ATT&CK;
- análisis técnico/negocio, prerrequisitos, reproducción acotada, evidencia saneada, PoC/exploit/campañas, probabilidad, alcance y falsos positivos;
- severidad inherente/ajustada, riesgo residual, remediación, workaround, esfuerzo, riesgo de implementación, retest y gobernanza (owner, SLA, ticket y cumplimiento);
- trazabilidad de método, herramientas/versiones, fuentes y controles;
- detecciones con procedencia, hash y estado de validación;
- controles por tecnología y evidencia;
- limitaciones, riesgo residual y revisión humana.

El esquema 1.1 exige estos grupos por hallazgo. Si falta información, registra `not_determined` con justificación; usa `not_applicable` solo cuando el campo realmente no corresponda. Nunca inventes un identificador, score, control, owner, SLA ni decisión SSVC.

## Generación automática de resultados

Para toda solicitud de seguridad que produzca observaciones o hallazgos, normaliza los datos en assessment 1.1 y genera el paquete local. Las consultas educativas sin evaluación no crean hallazgos artificiales.

Toda validación debe incluir también un bloque explicativo de funcionamiento o flujo, comportamiento observado frente a inferido, TTPs/ATT&CK, APT/actor/campaña solo cuando exista evidencia suficiente, fuentes y documentación consultadas con fecha y confianza, indicadores, limitaciones y revisión humana. Conserva al menos un diagrama local apropiado —Mermaid para relaciones/flujo/secuencia y SVG para métricas, cobertura o ausencia de evidencia— junto con su fuente y hash. Cuando falte evidencia, representa explícitamente `not_determined`; una gráfica de cero/no determinado documenta la cobertura, pero no constituye evidencia de ausencia ni de comportamiento.

Antes de interpretar una consulta, conserva el texto introducido y genera sugerencias de corrección para erratas, variantes y alias. Ejemplo: `AEGERBEE` puede sugerir `EAGERBEE`; la variante no se trata como confirmada hasta contrastarla con una fuente. Si una corrección cambia la identidad o el alcance después de existir un informe, reinicia la generación desde una carpeta nueva: assessment, fuentes, diagramas, PDF y manifiesto se generan nuevamente y el expediente anterior solo se conserva como histórico con hash y referencia explícita.

La ruta principal de generación es la CLI Python multiplataforma del proyecto. Desde la raíz del paquete:

```powershell
python -m loto quick .\resultados\entrada.xml --format auto --profile fast-triage --output "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\assessments\caso-001"
python -m loto export "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\assessments\caso-001\assessment.json" --format markdown --output "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\assessments\caso-001\report.md"
python -m loto export "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\assessments\caso-001\assessment.json" --format pdf --output "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\assessments\caso-001\report.pdf"
python -m loto export "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\assessments\caso-001\assessment.json" --format charts --output "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\assessments\caso-001\charts"
```

Los scripts PowerShell equivalentes son compatibilidad heredada de Windows y solo se usan si la CLI Python no está instalada, falla o el usuario solicita explícitamente esa ruta.

Admite assessment 1.1 JSON; JSON con `findings[]`/`indicators[]`; CSV estándar; SARIF; Nmap XML; Nessus `.nessus` XML; Burp XML; alertas Wazuh JSON/JSONL; subconjuntos BloodHound JSON v5/v6; JSON headless de Legion con formato explícito; OpenVAS/GVM XML; OWASP ZAP JSON; Nuclei JSONL; vulnerabilidades Trivy JSON; texto de IoCs; y EML con análisis local de encabezados. Nessus omite políticas, propiedades de host y salida detallada de plugins; Burp omite mensajes HTTP y clasificaciones; BloodHound y Legion omiten datos no admitidos; Trivy rechaza secciones no compatibles como secretos o configuraciones, en lugar de omitirlas. Una alerta, relación AD o puerto abierto no demuestra una vulnerabilidad. Usa una carpeta nueva vacía por caso bajo `resultados` o `results`, según el idioma del espacio configurado por `execution-coordination`, salvo indicación distinta del usuario. No incluyas secretos ni publiques esa carpeta. Genera JSON, Markdown, PDF y manifiesto SHA-256.

El script admite destinos fuera del paquete o dentro de su carpeta `.loto-local`; rechaza otras rutas internas y enlaces, y admite archivos CLOUD disponibles localmente. Exige una carpeta vacía. La clasificación del informe etiqueta el contenido, pero no cifra archivos ni configura permisos del sistema operativo. Usa únicamente una ubicación local aprobada para la clasificación de los datos.

Al generar un expediente, utiliza `-BackupEvidence` si su clasificación permite la copia local predeterminada o indica `-BackupDirectory` con un destino local aprobado. El script crea una copia cifrada DPAPI y devuelve su ruta y hash; informa errores en vez de declarar el respaldo exitoso. No cifra el original. DPAPI depende del usuario y equipo actuales; protege también una copia recuperable fuera del equipo con el mecanismo corporativo aprobado. No crees copias Restringidas en destinos no aprobados ni modifiques permisos de expedientes existentes. El límite es 64 MiB y 2048 archivos; si se supera, informa que se requiere otro mecanismo aprobado. Consulta `docs/VALIDATION.md` para restauración y limitaciones.

La importación es pasiva: no ejecuta escáneres, no visita URLs y no hace consultas de Internet. CVSS v3.1 se calcula desde un vector completo; el score de origen se contrasta cuando existe. Las discrepancias y los datos incompletos no se presentan como puntuaciones válidas. Las consultas externas de CVE/EPSS/KEV/ATT&CK o reputación requieren autorización explícita para cada consulta, con solo el indicador público aprobado.

## Comprobación previa a consultas externas

Antes de solicitar la aprobación, determina localmente si el identificador es Público y compartible, su procedencia y los dominios internos configurados. Ejecuta `scripts\Test-LotoExternalIndicator.ps1` con `-Type cve`, `ip`, `domain`, `hash` o `url`, `-Indicator` y `-InternalDomains` cuando corresponda. Usa `-Classification public_confirmed` solo si la procedencia pública está establecida; `unknown` es el valor predeterminado. El resultado `blocked` impide solicitar o realizar el envío. El resultado `requires_approval` no es una autorización ni prueba independiente de procedencia: muestra el indicador exacto, servicio y propósito, y reutiliza una aprobación aplicable o pide la necesaria antes de la llamada.

No consultes direcciones no globales, dominios internos, rutas locales, secretos, evidencia, datos internos o hashes de archivos propietarios. La sintaxis de un hash o dominio no demuestra que sea público. Ante incertidumbre, pide aclarar su procedencia sin enviarlo. Las URL con credenciales, parámetros o fragmentos se bloquean; una consulta de reputación no visita el objetivo. La clasificación evita DNS externo. El filtro no efectúa red ni intercepta herramientas arbitrarias del host: aplícalo expresamente antes de cada consulta y no lo presentes como firewall.

El hook Copilot incluido intenta bloquear URL claramente inseguras en `web_fetch` cuando el host lo carga y lo ejecuta; no concede aprobación ni verifica procedencia. No intercepta shell, procesos, otros MCP ni herramientas diferentes y puede no ejecutarse o fallar abierto por timeout. Aplica la clasificación y la aprobación también a esos canales; no afirmes cobertura global.

Para fuentes públicas compatibles con GET y un parámetro de consulta, usa `scripts\Invoke-LotoPublicQuery.ps1 -Mode Prepare` con el indicador, tipo, fuente y parámetro. Comprueba que toda la ruta del proveedor sea pública y no incluya datos internos; muestra la URI exacta y pide aprobación para esa consulta. Tras aprobarla, usa `-Mode Invoke -Approved` y una salida nueva aprobada. La pasarela no sigue redirecciones ni usa proxy o cookies, y limita la respuesta; la salida externa es contenido no confiable. No admite consultas que requieran otros métodos, cabeceras, credenciales o parámetros adicionales. Su precomprobación DNS no fija la dirección de conexión y no protege ante cambios de DNS concurrentes; no ofrece control de red global ni intercepta herramientas externas. Para cualquier herramienta alternativa aplica la misma clasificación y aprobación previamente, y no afirmes que la pasarela la interceptó.

## Learnings

- La pasividad del importador solo describe esa ejecución: no niega pruebas activas o consultas externas realizadas previamente en el caso. Consérvalas como fuentes y hechos con fechas reales antes de exportar, y comprueba que las limitaciones del informe no las contradigan.
- Cuando una entrada no documenta severidad, mantén `not_determined`; no la conviertas en `informational` ni en una puntuación CVSS. La validación de estructura o del manifiesto no confirma la afectación del activo ni la exactitud de las fuentes.

En cada perfil, activa este flujo cuando una solicitud de seguridad produzca hallazgos. Si el host permite crear archivos y ejecutar PowerShell, normaliza el assessment en una entrada local aprobada y ejecuta el generador. Si no permite esas operaciones o el destino aprobado no está disponible, entrega el resultado estructurado en la respuesta e indica claramente que los archivos no se generaron; nunca simules un resultado de exportación exitoso.

Valida el documento desde la raíz del paquete:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Assessment.ps1 -Path assessment.json
```

La validación local usa únicamente Windows PowerShell 5.1, comprueba estructura, relaciones entre hallazgos/activos/fuentes, estados y rangos semánticos, hashes de detecciones y casos negativos. No instala módulos ni requiere intérpretes adicionales.

## Estados de validación

| Estado | Significado |
|---|---|
| `validated` | Compilador/validador apropiado y pruebas positivas/benignas completadas |
| `partially_validated` | Estructura y parte de la semántica comprobadas, pero falta compilador, telemetría o pruebas |
| `not_validated` | Artefacto revisado o generado sin comprobación suficiente |
| `failed` | Error de sintaxis, hash, esquema, prueba o precondición |

Nunca promociones automáticamente un estado. La ausencia de errores sintácticos no prueba cobertura.

## Validación de reglas

Ejecuta desde la raíz del paquete:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Rule.ps1 -Path .\reglas\candidata.yml -Format sigma
```

Formatos: `sigma`, `yara`, `yara-l`, `kql`, `spl`, `eql`, `esql`, `suricata`, `snort`, `waf` y `other`. El resultado se emite como JSON; redirígelo únicamente a un destino local aprobado si debe conservarse.

### Comprobaciones

- SHA-256, tamaño, codificación y tipo declarado.
- Presencia de metadatos mínimos y secciones esperadas.
- Detección de marcadores incompletos como `TODO`, `<CAMPO>` o valores de ejemplo.
- Compilador local cuando esté instalado y pueda ejecutarse sin target.
- Resultado, limitaciones y siguiente prueba necesaria.

Para YARA usa el binario local si existe. Para Sigma, Suricata o Snort solo invoca validadores locales cuando la sintaxis y configuración necesarias estén disponibles. KQL, SPL, EQL y YARA-L permanecen parcialmente validadas hasta probarse contra el esquema y plataforma reales.

## Pruebas positivas y benignas

Cada regla candidata debe declarar:

1. hipótesis y comportamiento;
2. fuente de datos y campos;
3. evento positivo sintético;
4. evento benigno comparable;
5. resultado esperado;
6. falsos positivos y exclusiones justificadas;
7. costo, frecuencia y ventana;
8. ATT&CK/D3FEND orientativo cuando aplique.

No fabriques logs que aparenten ser evidencia real. Etiqueta datos sintéticos y conserva su generador.

## Validación de firewall, IPS y WAF

Registra por tecnología:

- producto, versión, licencia y paquete de contenido;
- política/perfil y punto de inspección;
- ID y fuente oficial de firma cuando exista;
- visibilidad TLS real;
- matriz `origen → destino → servicio → acción → inspección → logging`;
- estado de respaldo, reversa, ventana y parada;
- prueba pasiva de configuración y prueba activa únicamente si está autorizada.

Una coincidencia por nombre en un portal no confirma que la firma esté instalada o aplicada. IPS/WAF no sustituye el parche.

## Paquete de evidencia

Después de generar Markdown, JSON, reglas y resultados, crea el manifiesto local desde la raíz del paquete:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Update-Manifest.ps1 -Mode Create -Classification Confidencial
```

Verifica posteriormente:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Update-Manifest.ps1 -Mode Verify
```

El manifiesto registra rutas relativas, tamaño y SHA-256. Rechaza enlaces y puntos de reanálisis salvo la familia CLOUD de Windows disponible localmente; no incorpora archivos solo en línea. Evita incluir secretos. No constituye cadena de custodia legal por sí solo.

## Flujo obligatorio

1. Clasificar datos y contexto operativo.
2. Definir objetivo, alcance, autorización y entregables.
3. Recopilar fuentes y contexto de activos con datos mínimos.
4. Crear el `assessment.json` conforme al esquema.
5. Validar cada regla y conservar su resultado JSON.
6. Validar controles por tecnología sin asumir cobertura.
7. Generar Markdown, JSON y demás entregables locales sin conversores externos; para análisis de vulnerabilidades, exportar siempre también el PDF local y verificar el SHA-256 devuelto. Para visualizaciones, conservar Mermaid o JSON junto al SVG, validar ausencia de recursos externos y registrar su hash.
8. Crear y verificar el manifiesto de evidencia.
9. Entregar hechos, inferencias, confianza, limitaciones y decisiones humanas.
10. No cerrar hasta que hashes, referencias y archivos coincidan.

## Integraciones

Las futuras integraciones con SIEM, EDR, CMDB, ITSM, firewall o nube deben empezar en solo lectura, usar secretos administrados fuera del repositorio y registrar consultas redactadas. No habilites conectores productivos sin propietario, aprobador, alcance, retención, límites y procedimiento de revocación.

## Criterios de parada

Detente ante:

- evidencia Restringida fuera de un destino aprobado;
- hash distinto o archivo modificado durante la validación;
- herramienta o versión no identificada;
- necesidad de ejecutar tráfico sin autorización;
- campos de telemetría inexistentes;
- riesgo de bloqueo, degradación o pérdida de trazabilidad;
- solicitud de sobrescribir evidencia o suprimir limitaciones.

## Entrega mínima

- `assessment.json` válido;
- informe Markdown UTF-8 con clasificación y fuentes;
- reglas y resultados de validación;
- manifiesto SHA-256 verificado;
- matriz de cobertura y brechas;
- revisión humana pendiente y riesgo residual.
