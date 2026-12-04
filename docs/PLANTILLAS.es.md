[English](PLANTILLAS.md) | [Español](PLANTILLAS.es.md)

# Índice y matriz de plantillas

**Clasificación de distribución:** Pública  
**Ubicación:** `docs/plantillas-word/`

Los DOCX de ejemplo son formularios de apoyo sujetos a revisión y firmas humanas. No constituyen autorización ejecutable automática. Las copias diligenciadas pueden contener información sensible y deben clasificarse y compartirse según su contenido.

Todas las plantillas generadas usan como base el conjunto de estilos OWASP ZAP:
Aptos, títulos y encabezados azules, espaciado uniforme y tablas con encabezado azul claro.

## Guía rápida: qué completar para un escaneo activo

Esta sección describe el expediente documental cuando la organización o la tarea lo requieran; no es obligatorio para cada uso del flujo coordinado. El procedimiento vigente está en [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.es.md).

Sigue este orden. Los campos entre corchetes son instrucciones que deben reemplazarse; no dejes marcadores ni campos vacíos. Escribe **“No aplica”** solo cuando realmente corresponda. No incluyas contraseñas, tokens ni secretos. Si no conoces un dato necesario, deja la solicitud pendiente y consúltalo con el propietario o aprobador; no inventes valores.

### Si no sabes qué completar

Para la ejecución por WSL o HexStrike consulta el registro reutilizable y el flujo de [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.es.md). La plantilla se entrega deshabilitada; no acredita autorización de activos.

Describe en una frase lo que necesitas y aclara si buscas orientación/laboratorio o una prueba activa sobre un activo real. El agente debe guiarte en lenguaje sencillo, preguntar solo por el siguiente dato que falte y explicar quién puede confirmarlo; no debe pedirte que llenes todas las claves del YAML de una vez. El flujo y sus estados están en [`governance/SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.es.md).

**Qué archivo necesitas:** si ya existe una autorización aplicable, el agente debe revisarla sin exigir otra copia. Para ejecutar mediante Loto se requiere el registro reutilizable `execution-authorization.json` y una autorización del objetivo. El responsable puede confirmarla explícitamente en el chat cuando la política aplicable lo permita; el agente documenta la decisión atribuida sin afirmar que autenticó su identidad. El YAML y las actas se usan cuando la organización o la tarea los exijan; correos y otros adjuntos no son obligatorios por defecto. El agente no inventa firmas ni aprobaciones.

**Si pides los dos archivos:** el agente prepara `execution-authorization.json` y `scan-request.yaml` en la carpeta de autorizaciones del espacio configurado. Usa el objetivo y horario que ya indicaste, te pregunta solo los datos que falten y deja pendientes los campos desconocidos; no tienes que editar las plantillas manualmente. El JSON queda deshabilitado y el YAML en borrador hasta contar con las aprobaciones y revisiones pertinentes. Si ya hay borradores, el agente explica los cambios y los actualiza tras tu confirmación, sin alterar unilateralmente una aprobación existente. Consulta el paso a paso en [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.es.md#preparación-guiada-del-json-y-el-yaml).

La plantilla YAML se entrega en `manual-only` y con `synthetic_only: true`. Si un expediente aplicable conserva esas restricciones, no supongas que autoriza ejecutar por el agente ni tratar datos reales. Con decisión explícita del responsable y confirmación de los cambios, el agente puede actualizar un borrador para reflejar ejecución autorizada; no cambia por sí mismo un expediente aprobado.

No pegues en el chat IP internas, dominios no públicos, datos personales, documentos firmados ni secretos. Usa marcadores como `TARGET_AUTORIZADO` y completa los valores reales en el expediente local aprobado. La preparación de un **borrador para revisión humana** no valida firmas ni inicia actividad; la ejecución posterior sigue el procedimiento coordinado. Si falta información necesaria para esa actividad o el alcance es ambiguo, queda pendiente hasta aclararlo.

### Antes de solicitar aprobación

1. **01 – Acta:** completa código e identificador, organización, solicitante/autorizador, contacto de emergencia, fecha y vigencia con zona horaria, entorno, modalidad, intensidad, estándares, credenciales o roles de prueba, firmas y estado. En **objetivos permitidos**, indica cada URL/IP y puerto exactos; registra también exclusiones y terceros. No marques el acta como aprobada sin la decisión y firma del responsable.
2. **02 – Reglas y alcance:** confirma origen, destino exacto, método y técnica, límites medibles (solicitudes, concurrencia, presupuesto y duración), exclusiones, terceros y responsable. Define los criterios de parada.
3. **03 – Plan técnico:** complétalo después de aprobar el alcance. Para cada herramienta indica nombre, proveedor, versión, fase, técnica, impacto, límites, evidencia esperada y reversa. Incluye los riesgos operativos y espera aprobación humana antes de cualquier actividad activa.
4. **Solicitud YAML, cuando sea requerida:** copia `governance/scan-request.template.yml` al expediente local del ciclo y completa sus claves con el responsable. Asegúrate de que coincidan el ID y vigencia de la autorización, los activos y exclusiones, el origen, la ventana con zona horaria, las técnicas/herramientas y sus límites, la telemetría, parada segura, rollback, evidencias, registro de acción y revisión humana. Un DOCX o texto libre no sustituyen un YAML si la organización exige específicamente ese expediente.

### Antes de iniciar

- Confirma que el acta está aprobada, firmada y vigente; que el alcance de 02 coincide con el YAML; y que el plan 03 y la solicitud YAML recibieron revisión humana.
- Las condiciones de ejecución se definen en [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.es.md); respeta además los requisitos de la organización.
- Si falta un dato, hay discrepancias o no hay aprobación, **no inicies el escaneo**.

### Durante y después

- **04 – Registro de ejecución:** documenta acciones y resultados durante la actividad aprobada.
- **05 – Evidencia:** completa un registro por cada evidencia recolectada, con hash y cadena de custodia.
- **06 – Informe:** completa después del análisis, incluyendo hallazgos, recomendaciones y riesgo residual.
- **07 – Cierre:** documenta parada, reversa, revocaciones y aceptación del cierre.

## Copias exactas incorporadas

| Documento | Uso orientativo |
|---|---|
| `Ejemplo_Autorizacion_Prueba_Seguridad_OWASP_ZAP_Completa.docx` | Referencia especializada para contexto OWASP ZAP; contiene datos sintéticos y no autoriza ejecución. |

La copia OWASP ZAP se conserva como referencia especializada; su contenido sintético no autoriza ejecución y su hash forma parte de `MANIFEST.sha256.json`.

## Plantillas de ciclo controlado

| Plantilla | Cuándo usarla | Salida/puerta de control |
|---|---|---|
| `02_Reglas_Enfrentamiento_Matriz_Alcance.docx` | Antes del diseño o ejecución técnica. | Origen-target, técnicas, límites, terceros, exclusiones y parada segura inequívocos. |
| `03_Plan_Tecnico_Fases_Herramientas.docx` | Después de aprobar alcance y antes de preparar herramientas. | Fases, herramienta/proveedor/versión, telemetría, rollback y evidencia esperada. |
| `04_Registro_Ejecucion_Action_Record.docx` | Durante toda actividad aprobada. | Trazabilidad cronológica de acciones, resultados, desviaciones y decisiones. |
| `05_Registro_Evidencia_Cadena_Custodia.docx` | Cuando se recolecte cualquier evidencia. | Identificación, adquisición, SHA-256, ubicación, transferencias, retención y disposición. |
| `06_Informe_Hallazgos_Remediacion.docx` | Tras analizar resultados. | Hechos e inferencias separados, confianza, recomendaciones, responsables y riesgo residual. |
| `07_Cierre_Reversa_Revocacion.docx` | Al finalizar, detener, revocar o abortar. | Reversa validada, accesos/excepciones revocados, monitoreo y aceptación de cierre. |
| `01_Acta_Autorizacion_Pruebas_Penetracion_Vulnerabilidades.docx` | Acta única de autorización de pruebas y análisis de vulnerabilidades. | Código de registro, alcance, reglas de contingencia y firmas; diligenciable sin datos privados por defecto. |

## Matriz por fase

Esta matriz describe el expediente documental cuando se requiera, no documentos obligatorios para cada ejecución coordinada.

| Fase | Documento obligatorio | Documento condicional |
|---|---|---|
| Solicitud | 01_Acta_Autorizacion_Pruebas_Penetracion_Vulnerabilidades | Referencias preexistentes, si aplican al servicio |
| Aprobación y alcance | 01_Acta_Autorizacion_Pruebas_Penetracion_Vulnerabilidades + 02 | `scan-request.template.yml` si se propone prueba activa |
| Preparación técnica | 02 + 03 | 05 para preparar custodia |
| Ejecución controlada | 04 | 05 por cada evidencia; YAML vigente cuando el expediente lo requiera |
| Análisis y remediación | 06 | 05 si se transfieren o transforman evidencias |
| Cierre, reversa o revocación | 07 | 06 actualizado con validación de remediación |

## Control adicional cuando se exige el expediente completo

Si la organización o la tarea exige el expediente completo, se solicita además:

- `governance/scan-request.template.yml` copiado y diligenciado en el expediente local del ciclo;
- registro local conforme a `governance/GOVERNANCE.md`;
- cumplimiento de `governance/SCAN-REQUEST-PROCEDURE.md` y `governance/ACTIVE-SCAN-CONTROLS.md`;
- cumplimiento del alcance y las condiciones autorizadas para la acción;
- revisión humana y firmas antes de cualquier ejecución manual.

Una validación de estructura, un hash correcto o un DOCX firmado no inicia herramientas ni sustituye la decisión del propietario/aprobador.

## Modelo general de alcance autorizado

Las plantillas 01, 02, 03, 04 y 06 usan campos genéricos. La acta general debe diligenciarse con:

- Código de registro.
- Organización y autorizador responsable.
- URL, IP, puerto y activo objetivo.
- Entorno y naturaleza de la evaluación.
- Objetivos excluidos y infraestructura de terceros.
- Contacto técnico y de emergencia.
- Intensidad, concurrencia y modalidad de prueba.
- Credenciales o roles disponibles.
- Marcos de referencia aprobados.
- Vigencia, firmas y responsable de revocación.

Antes de ejecutar una prueba, el expediente debe presentar el plan, las herramientas y los riesgos operativos y esperar aprobación humana. Las restricciones incluyen la prohibición de DoS/DDoS, fuerza bruta, phishing, ingeniería social, persistencia, malware, movimiento lateral, modificación o extracción real de datos, terceros no autorizados y explotación más allá de la evidencia mínima.

La metodología inicia con resolución y validación del alcance, reconocimiento pasivo y descubrimiento activo de bajo impacto. Las acciones agresivas, incluida la generación de payloads o modificación de datos, requieren aprobación adicional explícita. Las herramientas propuestas no se ejecutan ni se habilitan automáticamente.

Cada hallazgo debe tener ID interno único y título; CVE, CWE, OWASP (Web/API/Mobile/LLM) y CAPEC cuando correspondan, con fuente y fecha; CVSS v3.1/v4.0 con vector completo; EPSS score 0–1 y porcentaje de probabilidad a 30 días, percentil, fecha y fuente; KEV con estado, fecha de consulta, incorporación y vencimiento; decisión SSVC (Act, Attend, Track* o Track), versión, stakeholder y factores; y severidad inherente, ajustada y riesgo residual razonados.

Vincula cada hallazgo con el activo: hostname/IP/URL/endpoint/repositorio/contenedor/componente y versión; ambiente, exposición, criticidad de negocio, categorías de datos y controles compensatorios. Incluye MITRE ATT&CK con táctica, técnica/subtécnica y fuente. Registra descripción y causa, impacto técnico y de negocio, privilegios/configuración/prerrequisitos, reproducción mínima numerada, entorno y aprobación; evidencia saneada con referencias, fechas y hashes; estado de PoC público, exploit automatizado/Metasploit y campaña activa; probabilidad, alcance, confianza y descarte de falsos positivos.

Para remediar, especifica corrección, workaround, esfuerzo y riesgo de implementación, ventana requerida y retest con criterio y resultado esperado. Registra owner/equipo, SLA/política y fecha compromiso, estado (abierto, en progreso, mitigado, riesgo aceptado o reabierto), ticket, método/herramientas/versiones, fuentes y mapeo normativo (ISO 27001, PCI-DSS, NIST u otro) diferenciando orientación de evaluación formal. El esquema versionado [assessment.schema.json](../.github/skills/defensive-validation/schemas/assessment.schema.json) exige la presencia de estos bloques y permite expresar campos sin evidencia como `not_determined` o `not_applicable`, siempre con justificación. No interpretes “no listado” en KEV como “sin explotación” ni calcules riesgo residual solo con CVSS.

## Validación local

`Test-Docx.ps1` comprueba ZIP/OOXML, XML principal, ausencia de macros y campos mínimos en las siete plantillas nuevas. No interpreta firmas, no valida la veracidad de los datos y no acredita autorización.
