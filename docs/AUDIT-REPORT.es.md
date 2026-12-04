[English](AUDIT-REPORT.md) | [Español](AUDIT-REPORT.es.md)

# Informe de auditoría del Agente Ciberseguridad Loto

**Clasificación del informe histórico:** Pública; el proyecto actual es Confidencial y privado.  
**Alcance:** referencia local `.github` en modo solo lectura y paquete `Agente-Ciberseguridad-Loto`.  
**Método:** inventario, comparación de hashes, revisión de referencias, minimización, sustitución de dependencias y validación offline.  
**Consulta pública de esta actualización:** se verificó mediante herramientas seguras del host la organización `mitre-attack` y los repositorios `attack-stix-data` y `attack-data-model`; no se descargó ni incorporó la colección STIX.

> Este informe registra auditorías anteriores. El proyecto privado actual incluye Mindmaps de terceros con autorización de copia privada declarada por el operador, índices y observaciones Kali. Las afirmaciones y recuentos siguientes describen el estado anterior, no una aprobación de publicación actual. Véanse [LIMITATIONS.md](LIMITATIONS.es.md) y [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.es.md).

## Estado actual del proyecto

El estado actual, distinto de las verificaciones históricas enumeradas abajo, contiene 10 perfiles y 17 habilidades. Incluye importadores adicionales, perfiles GRC/CTI/CloudSec, habilidades Cloud/Active Directory/Cumplimiento, diagnóstico e inventario, traspasos, respaldo portátil, comparación histórica, inteligencia local y puente WSL preparado.

La carga real en VS Code/Copilot, la integración completa del hook, la ejecución automática de adaptadores de escaneo, las descargas recurrentes reales y la portabilidad Linux/macOS no están aprobadas ni verificadas por las afirmaciones de este informe. Consulte [README.es.md](../README.es.md), [VALIDATION.md](VALIDATION.es.md) y [LIMITATIONS.md](LIMITATIONS.es.md) para el estado operativo vigente.

## Actualización del proyecto privado

- Se incorporaron 505 archivos Mindmap autorizados para copia privada, sin el historial Git de origen. Se contrastaron sus SHA-256 con los originales.
- La habilidad `mindmap-knowledge` incluye un índice portable de la colección, 52 fichas y dos instantáneas de 159 referencias WSL cada una. Los índices se verifican contra sus fuentes locales.
- La extracción OCR de Mindmaps conserva 3.753 fragmentos de 425 fuentes; tres archivos sin extensión se registraron como no compatibles. Se migró desde un índice antiguo sin hashes: la línea base comprueba cambios posteriores, pero no garantiza correspondencia histórica del OCR; es necesario revisar los originales.
- La validación estructural local comprobó 104 PDF con pypdf y 317 imágenes con Pillow. Tres imágenes adicionales excedieron el límite de píxeles de Pillow; se verificaron sus bloques y CRC PNG sin decodificarlas. Otras seis generaron advertencias por tamaño. Estas pruebas no son una revisión visual ni una garantía de ausencia de contenido malicioso.
- `wsl-operations` proporciona una alternativa cuando el MCP no expone una capacidad, sin permitir eludir denegaciones ni las puertas de governance. En esa revisión histórica, los siete agentes la referenciaban.
- La instalación y la carga efectiva en un host Copilot, los derechos de distribución distintos del uso privado declarado y la vigencia de las observaciones WSL requieren revisión humana.

## Estado histórico de preparación pública

El paquete fuente se prepara para distribución Pública bajo Apache-2.0. `NOTICE`, `CITATION.cff` y `docs/PUBLICATION.md` atribuyen el material original a Sergio Martinez (`@LetusAbaasy`) y enlazan el repositorio. Esa licencia solo cubre material original con derechos verificables; no convierte avisos o agradecimientos en permiso para redistribuir material ajeno.

En esa revisión, la colección local Mindmap no mostró una licencia verificable y se excluyeron sus archivos y metadatos del paquete público previsto. La copia privada actual se rige por la autorización declarada y las limitaciones indicadas al inicio de este informe.

Los expedientes producidos con las plantillas deben clasificarse por su contenido y pueden ser Confidenciales o Restringidos. Que el repositorio fuente sea Público no reduce los controles sobre esos expedientes.

La comparación con Cloudflare `security-audit-skill` está registrada en [`SECURITY-AUDIT-INTEGRATION.md`](SECURITY-AUDIT-INTEGRATION.es.md). Es complementario para auditorías profundas de código, pero no se importa: añade Node.js y requiere un sandbox del sistema operativo que este paquete no proporciona. El harness persistente no es necesario para el flujo actual.

## Resumen de auditoría histórica

La auditoría inicial registró siete agentes y siete habilidades. El addendum del 2026-11-26 documenta una octava habilidad referenciada. Se añadió inteligencia de grupos APT y TTP con validación contra MITRE ATT&CK STIX, esquema de diez pasos por técnica y scripts offline sin incorporar un dataset obsoleto. Se reemplazaron dependencias de Python, Node, navegador, feeds remotos y rutas fuera del paquete por scripts PowerShell 5.1, fuentes locales y rutas relativas. Además, se incorporó una acta general numerada, un ejemplo especializado OWASP ZAP sintético y siete plantillas OOXML del ciclo controlado, governance local y validadores offline. La última ampliación versiona el assessment como 1.1 y estructura todos los campos de identificación, riesgo, activo, reproducción, explotación, remediación y gobernanza por hallazgo. La observación de que Copilot era el único host compatible corresponde a esa auditoría histórica: el commit `5ab6c29` añadió después archivos para Cline. El propietario reporta haber probado manualmente Cline con LM Studio, Hugging Face y Nemotron 3 Nano 4B; esa prueba no valida automáticamente hooks ni controles de privacidad. Microsoft Word no se requiere para validar los DOCX.

## Hallazgos y tratamiento

| ID | Severidad | Hecho | Tratamiento |
|---|---:|---|---|
| LOTO-001 | Media | El canvas original importa un SDK Node sin manifiesto reproducible ni versión fijada. | Excluido; no es necesario para los siete agentes. |
| LOTO-002 | Media | El material Mindmap local no declaraba una licencia verificable. | En preparación para publicación se excluyeron los archivos y metadatos derivados; se conservaron controles operativos originales y una generación de inventario local opcional. |
| LOTO-003 | Media | Instalación y validación requerían Python; la exportación PDF requería navegador. | Reemplazados por scripts Windows PowerShell 5.1; se añadió exportación PDF local sin navegador, Office ni conversor externo. |
| LOTO-004 | Media | La habilidad de vulnerabilidades requiere fuentes actuales, pero el modo exclusivamente local impedía validar datos ausentes del paquete. | Implementada resolución escalonada local → documentación empaquetada → fuente Pública externa; limita egress a identificadores Públicos mediante HTTPS y falla cerrado sin evidencia primaria. |
| LOTO-005 | Baja | El assessment y documentación contenían rutas absolutas del equipo de origen. | Convertidos a identificadores `local:` y rutas relativas internas. |
| LOTO-006 | Baja | No existía instalador sin sobrescritura predeterminada. | Añadido preflight de conflictos, `-WhatIf` y `-Force` explícito. |
| LOTO-007 | Informativa | Plantillas de skills contienen marcadores didácticos. | El validador los detecta y clasifica como advertencias intencionales. |
| LOTO-008 | Alta | Faltaba un ciclo documental completo para solicitud, alcance, ejecución, evidencia, hallazgos y cierre. | Se añadieron siete plantillas Word, índice y matriz de uso. |
| LOTO-009 | Alta | Un DOCX podía confundirse con autorización suficiente para una prueba activa. | Se exige adicionalmente `scan-request.template.yml`, registro local y puertas governance; solo `nmap-tcp-connect-version` y `httpx-probe` están inicialmente habilitados. |
| LOTO-010 | Media | No había validación DOCX sin Office. | Se añadió validación ZIP/OOXML, XML, ausencia de macros y campos mínimos con PowerShell/.NET local. |
| LOTO-011 | Media | La referencia local `.github` no contenía el YAML/governance esperado. | Se creó una versión package-native mínima; su adopción como fuente canónica queda pendiente de decisión humana. |
| LOTO-012 | Alta | El agente mencionaba ATT&CK, pero no podía buscar grupos APT, comprobar relaciones grupo → técnica ni exigir una secuencia uniforme por TTP. | Se añadió `threat-actor-intelligence`, esquema JSON, buscador STIX local, validador de mapeos y Paso 1 a Paso 10 por cada técnica en reportes, terminal, hunting, incidentes y ejercicios. |
| LOTO-013 | Media | Los agentes no contaban con una capa común para diagramas, mapas mentales, gráficos o analítica comportamental agregada. | Se añadió `data-visualization`, plantillas Mermaid, esquema JSON, generador SVG local para cinco formatos y controles de privacidad, calidad y trazabilidad. |
| LOTO-014 | Informativa | El análisis de auditoría de código no dispone de un ledger persistente propio ni de validación independiente estructurada para findings. | Se evaluó Cloudflare `security-audit-skill`; se documentaron compatibilidad, límites y motivos para mantenerlo como referencia opcional, sin importar código o cambiar dependencias. |
| LOTO-015 | Media | El esquema y el informe de hallazgos no estructuraban CAPEC, SSVC, ATT&CK por hallazgo, ajuste de severidad, contexto completo del activo, explotación ni campos de gobernanza. | Se migró el assessment a 1.1 con bloques obligatorios, valores desconocidos justificados, validación de referencias y pruebas negativas; el informe Word ahora contiene todas las secciones solicitadas. |

## Componentes del paquete histórico

- 7 definiciones bajo `.github/agents`.
- 11 habilidades bajo `.github/skills`, incluidas tres habilidades SOC de triage, desofuscación estática y revisión especialista.
- esquema de assessment, esquema ATT&CK y controles operativos originales. No se distribuyen catálogos ni inventarios Mindmap sin permiso verificable.
- scripts PowerShell para instalación, generación OOXML, exportación PDF, visualizaciones SVG, validación de paquete/assessment/reglas/DOCX/governance/SOC, manifiesto y generación de inventario local.
- README, INSTALL, VALIDATION, LIMITATIONS, AUDIT-REPORT, índice de plantillas, assessment y manifiesto.
- El acta de autorización modernizada, un ejemplo OWASP ZAP sintético y 7 plantillas DOCX OOXML nuevas.
- plantilla `scan-request.template.yml` y cuatro documentos governance.
- licencia, avisos, cita sugerida, guía de publicación y evaluación de integración con Cloudflare.
- generador OOXML y validadores DOCX/governance PowerShell.

El inventario exacto, tamaño y SHA-256 se encuentra en `MANIFEST.sha256.json`.

## Verificación histórica del paquete Público

Validado con Windows PowerShell 5.1.26100.9818:

- `Test-Package.ps1`: `validated`; 7 agentes, 11 habilidades, 74 archivos, 21 scripts PowerShell, 0 archivos Python/Node y 0 errores. Las advertencias restantes son marcadores didácticos documentados de `SKILL.md`.
- `Test-Assessment.ps1`: `validated`, sin errores ni advertencias.
- El paquete ejecutó y validó `Test-Governance.ps1`, `Test-MindmapKnowledge.ps1`, `Test-Docx.ps1`, `Test-PdfExport.ps1`, `Test-Visualization.ps1` y `Test-SocTriage.ps1`.
- `Update-Manifest.ps1`: el SHA-256 se verificó para 73 archivos del árbol de trabajo; clasificación `Pública`, revisión humana requerida, sin rutas `.git` ni metadatos Mindmap derivados.
- El parser de Windows PowerShell 5.1 aceptó los 21 scripts.
- Se añadió un workflow de GitHub Actions para ejecutar la validación en Windows PowerShell; no se ha ejecutado remotamente desde este árbol local.
- La revisión Cloudflare fue estática y fijada a un commit. GitHub reportó CodeQL exitoso para ese commit, pero no se ejecutaron los tests Node del proyecto externo.

El esquema 1.1 exige por hallazgo identificadores CVE/CWE/OWASP/CAPEC, CVSS/EPSS/KEV, SSVC, activo y controles, ATT&CK, análisis y evidencia, inteligencia de exploit, alcance y falsos positivos, riesgo inherente/ajustado/residual, remediación y retest, owner/SLA/estado/ticket, cumplimiento y trazabilidad. Los valores que no pueden afirmarse se registran con estado y justificación; no se rellenan con datos ficticios.

La carga real en VS Code/Copilot, la revisión visual de los DOCX y la inspección humana del historial Git y de los releases antes de publicar siguen pendientes.

## Exclusiones justificadas en el paquete histórico

- Dependencia Node/SDK de la extensión experimental: excluida del paquete autocontenido.
- scripts Python: runtime adicional innecesario.
- renderizado HTML/CSS y contenido remoto: se excluyen navegador, Office y conversores externos; el renderizador nativo incluido produce un PDF moderno desde Markdown, sin ejecutar HTML ni cargar recursos externos.
- colección STIX ATT&CK persistente: se excluye para evitar datos obsoletos y mantener portabilidad; el operador puede suministrar un bundle oficial fechado y hasheado.
- archivos y metadatos Mindmap: se excluyen por falta de una licencia verificable.
- cualquier dato personal, secreto, evidencia, archivo general o contenido Restringido: fuera de alcance y no copiado.

## Validación histórica del paquete anterior

Los resultados que siguen documentan un estado previo y no representan la validación del proyecto privado actual. Usa el flujo vigente de [`VALIDATION.md`](VALIDATION.es.md) y el workflow de GitHub Actions para comprobar el estado de cada cambio.

- análisis sintáctico: 17 scripts PowerShell sin errores;
- exportación PDF: PDF 1.4 multipágina, encabezado corporativo, clasificación, jerarquía tipográfica, listas, citas, tablas, bloques de código, acentos, pie, `startxref` y SHA-256 validados sin dependencias externas;
- visualización: barras, líneas, circular, mapa de calor y embudo SVG validados; XML seguro, clasificación, fuente, ausencia de recursos externos, hash y prueba negativa de matriz inconsistente;
- assessment: validado sin errores;
- catálogo e inventario Mindmap: se probaron localmente y se excluyeron del paquete público de aquel estado por falta de una licencia verificable;
- instalador: 28 archivos copiados a destino temporal, incluidos los componentes PDF y la habilidad completa de visualización dentro de `.github`;
- conflicto: segunda instalación sin `-Force` terminó con error y no cambió el recuento;
- validador de paquete: 7 agentes, 7 habilidades, 0 archivos Python, 0 archivos Node y 0 errores;
- inteligencia ATT&CK: bundle oficial Enterprise ATT&CK de 55.277.605 bytes y SHA-256 `539A843A7B53ED9749740B2123DDDAE3726B1A4831841C32ACA740B011B910B5`; búsqueda de APT29/G0016 recuperó 66 técnicas; mapeo G0016 → T1003.002 con diez pasos validado; prueba negativa falló cerrado;
- 10 DOCX: estructura ZIP/OOXML y XML principal verificados; 7 plantillas nuevas con campos mínimos y sin macros;
- 2 copias exactas: SHA-256 coincidente con sus originales externos al momento de copia;
- governance: nombre YAML exacto, archivos y claves mínimas verificados;
- manifiesto: creado y verificado después de cerrar los cambios.

La prueba funcional en VS Code/Copilot, la revisión visual en Microsoft Word y la aprobación de la fuente canónica de governance quedan pendientes del equipo destino.

## Confianza y riesgo residual

- **Alta:** inventario, rutas relativas, JSON, scripts PowerShell, enlaces y hashes.
- **Media:** comportamiento del instalador en entornos Windows corporativos con políticas particulares.
- **No validada localmente:** carga de los agentes en la versión corporativa de Copilot.

La revisión de cada release Público, la sobrescritura, el uso productivo, las pruebas activas y la aceptación de riesgo requieren decisión humana.

## Addendum: conocimiento operativo de HexStrike

**Fecha:** 2026-11-26  
**Clasificación:** Pública  
**Fuente pública consultada:** `0x4m4/hexstrike-ai`, v6.0, commit `d689933ff579d839c676c82b231f8e98326c5f04`; revisión estática de README, cliente MCP, servidor Flask y dependencias.
**Confianza:** Alta para el comportamiento visible en ese commit; exposición, configuración y versión del runtime no determinadas por la revisión de código.

- Se añadió la octava habilidad `.github/skills/hexstrike-operations/SKILL.md` para arquitectura, uso MCP, API REST, interpretación de salud, discrepancias entre upstream y runtime, despliegue e implementación segura.
- Agente Ciberseguridad Loto, Red Team y AppSec la referencian para tareas relacionadas con HexStrike.
- La habilidad registra como hechos del snapshot el bind de Flask a `0.0.0.0`, el endpoint de comando genérico ejecutado con `shell=True`, funciones de ejecución Python y gestión de archivos/procesos, y la ausencia de middleware de autenticación observado en los archivos revisados. La exposición de una instancia real no se verificó; el impacto depende de su red y configuración.
- La governance de este paquete continúa deshabilitando HexStrike para acciones activas. La habilidad no habilita scans ni sustituye autorización humana.
- `Test-Package.ps1` detecta `ReparsePoint` y no se debilita la política del validador para ignorar enlaces.
- Una copia local hidratada del paquete pasó `Test-Package.ps1`: 7 agentes, 8 habilidades, 64 archivos, cero errores; solo quedaron advertencias de marcadores didácticos ya previstos en otras habilidades. El manifiesto de esa copia se verificó y, tras copiarlo al paquete OneDrive, una comparación directa de tamaño y SHA-256 confirmó 63/63 archivos. La ejecución oficial del validador directamente sobre la carpeta OneDrive continúa limitada por sus atributos `ReparsePoint`.

## Addendum histórico: SOC Triage y análisis estático seguro

- Se integraron `soc-incident-triage`, `safe-threat-deobfuscation` y `soc-specialist-committee` como skills locales. El coordinador y Blue Team los enrutan por tipo de solicitud; DFIR usa el análisis estático únicamente sobre copias autorizadas.
- Las utilidades `Extract-StaticIndicators.ps1` y `Measure-SocSeverity.ps1` son PowerShell 5.1 local: análisis estático limitado a texto inerte y puntaje de apoyo con siete factores ponderados. No ejecutan muestras, consultan red ni emiten el contenido decodificado.
- Se agregaron pruebas SOC de transformaciones y extracción de indicadores, límites, entrada malformada y las cinco bandas del puntaje; las perspectivas del comité no se presentan como participación real de especialistas y no sustituyen decisiones humanas.
- El coordinador exige el orden desofuscación estática → triage → comité para casos completos con contenido sospechoso; `Test-Package.ps1` valida las referencias y ese orden.
- El enriquecimiento remoto permanece opcional, de solo lectura y solo para indicadores públicos; no se cargan artefactos ni se exponen datos internos.
- `Test-SocTriage.ps1` validó 30 casos de utilidad y límites; `Test-Assessment.ps1` validó el assessment sin errores.
- La copia local hidratada pasó `Test-Package.ps1`: 7 agentes, 11 habilidades, 70 archivos, 20 scripts PowerShell, cero Python/Node y cero errores; las advertencias corresponden únicamente a marcadores didácticos ya previstos. La ejecución sobre la carpeta OneDrive continúa limitada por sus atributos `ReparsePoint`, rechazados por diseño.
