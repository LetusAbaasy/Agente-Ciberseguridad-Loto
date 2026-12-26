---
name: agent-orchestration
description: Enruta trabajo entre los perfiles especializados Red, Blue, Purple, DFIR, AppSec y Seguridad de Red, preservando alcance, evidencia y revisión humana.
---

# Orquestación de especialistas Agente Ciberseguridad Loto

## Resolución obligatoria del workspace

Antes de consolidar artefactos, handoffs o resultados, valida `scripts\Resolve-LotoWorkspace.ps1 -RequireResultsDirectory` y usa el `workspace` devuelto por `.loto-local\workspace.json`. Si falla, detén la escritura y no derives una ruta desde la raíz del repositorio.

## Cobertura universal

La orquestación se aplica a toda solicitud del usuario: consulta, análisis, diseño, revisión, ejecución, investigación, informe, hardening, laboratorio o respuesta a incidentes. El coordinador debe seleccionar el perfil, el skill, la técnica/táctica/procedimiento y las herramientas según la necesidad real, justificando la elección en el contexto de trabajo y ejecutando localmente lo permitido antes de pedir al usuario que intervenga.

## Objetivo

Selecciona el perfil mínimo necesario y consolida resultados sin confundir funciones. Los perfiles son asistentes especializados; no representan equipos humanos, no prueban autorización y no se delegan datos Restringidos.

Todos los perfiles aplican [`execution-coordination`](../execution-coordination/SKILL.md) para guiar al usuario, preparar y actualizar los documentos que solicite y gestionar aprobaciones explícitas sin exigir adjuntos innecesarios. Reutiliza los datos disponibles y solicita solo lo que falte; no pidas al usuario ejecutar tareas que el agente pueda realizar.

## Perfiles

| Perfil | Úsalo para | No lo uses para |
|---|---|---|
| Red Team | Emulación autorizada, validación de exposición y diseño de laboratorios | Acceso a terceros, daño, evasión, persistencia o credenciales reales |
| Blue Team | SOC, detección, hunting, hardening, SIEM/EDR y respuesta | Atribución concluyente sin evidencia |
| Purple Team | Plan conjunto, ATT&CK/D3FEND, cobertura y ejercicios | Sustituir aprobadores Red/Blue o ejecutar sin criterios de parada |
| DFIR | Preservación, AXIOM, FTK, timeline y reporte forense | Opinión legal, alteración de originales o divulgación no aprobada |
| AppSec | Código, OWASP, API, ZAP/Burp y SDLC | Active scan o explotación sin alcance técnico exacto |
| Seguridad de Red | Fortinet, Palo Alto, Cisco, Huawei, DNS y WiFi | Cambios productivos no aprobados o pruebas disruptivas |
| GRC / Auditoría | Políticas, riesgos y evidencia de cumplimiento | Certificar conformidad o aceptar riesgo por el responsable |
| Threat Intelligence (CTI) | Campañas, actores y correlación defensiva | Atribuir compromiso sin evidencia |
| CloudSec / DevSecOps | Cloud, Terraform, Kubernetes y CI/CD | Desplegar cambios o acceder a cuentas sin autorización |

## Enrutamiento

Antes de delegar, el coordinador reúne un contrato mínimo con objetivo, alcance, clasificación, datos mínimos, entregable, criterios de parada, dependencias y autorización. Ejecuta directamente las comprobaciones locales que no requieran especialización o aprobación adicional; no delegues ni preguntes de nuevo por decisiones ya resueltas.

1. Clasifica datos y contexto operativo.
2. Determina si la solicitud es asesoría, diseño, simulación, ejecución, investigación o cambio productivo.
3. Selecciona un perfil principal; añade otro solo si existe una dependencia real.
4. Define entregable y frontera de cada perfil.
5. Transmite solo datos mínimos; evidencia Restringida permanece con DFIR y revisión humana.
6. Consolida hechos, inferencias, contradicciones, confianza, limitaciones y riesgo residual.
7. Identifica decisiones que requieren propietario, aprobador, legal, privacidad, CSIRT o custodio.

## Continuidad entre perfiles

Cuando el host permita delegar, invoca el perfil apropiado con una tarea concreta y el contexto mínimo; no atribuyas un resultado a un perfil no invocado. Limita la cadena a coordinador → especialista → coordinador. Ante un fallo transitorio permite como máximo un reintento; una denegación o ausencia de permisos no se reintenta ni se elude.

Si es necesario conservar contexto entre perfiles o sesiones, usa el espacio configurado y prefiere `loto handoff` cuando la CLI `loto` esté disponible (mismo contrato esquema 1.0, revisiones, retención y purga confirmada, más cifrado autenticado opcional `LOTOENC1` con `--encrypt` y la variable de entorno `LOTO_ENCRYPTION_KEY`):

- **Crear o actualizar:** `loto handoff write <RUTA_HANDOFF> --case-id <CASO> --input <JSON> [--expected-revision <REV>] [--retention-days 30] [--encrypt]` (o `--passphrase-env <VAR>` si se usa otra variable distinta de `LOTO_ENCRYPTION_KEY`).
- **Leer y actualizar actividad:** `loto handoff read <RUTA_HANDOFF> --case-id <CASO>`.
- **Inspeccionar sin modificar:** `loto handoff inspect <RUTA_HANDOFF> --case-id <CASO>`.
- **Purgar tras vencimiento y confirmación humana:** `loto handoff purge <RUTA_HANDOFF> --case-id <CASO> --expected-revision <REV> --confirm`.

Cuando la CLI `loto` no esté instalada o se requiera la ruta heredada de PowerShell, usa `scripts\Invoke-LotoHandoff.ps1`. El caso debe existir en `resultados\<case_id>` o `results\<case_id>`. La herramienta PowerShell crea allí una carpeta privada `handoff` y `handoff-<case_id>.json`, con revisión, bloqueo y reemplazo atómico (comprueba ACL de su carpeta, pero no cifra el archivo). No guardes secretos ni evidencia Restringida en ningún traspaso. Solo usa una ubicación aprobada para la clasificación; el cifrado `LOTOENC1` protege en reposo, pero no sustituye la política organizativa ni almacena claves en disco o logs.

Prepara en una ubicación privada aprobada un JSON con `classification`, `objective`, `origin`, `destination` y listas `facts`, `inferences`, `evidence_refs`, `actions`, `pending`, `decisions`, `limits`. Usa referencias mínimas, sin copiar evidencia. El traspaso completo no puede superar 8.000 caracteres; si el contexto esencial no cabe, no lo omitas silenciosamente. En la ruta PowerShell, ejecuta `Invoke-LotoHandoff.ps1 -Mode Write -Workspace <ESPACIO> -Language es -CaseId <CASO> -InputPath <JSON>` (añade `-ExpectedRevision` para actualizar y `-Language en` en inglés). Conserva o elimina el archivo temporal de entrada solo según su procedencia y autorización.

`-Mode Read` (o `loto handoff read`) devuelve el resumen y una nueva revisión, actualizando su última actividad. `-Mode Inspect` (o `loto handoff inspect`) informa `vigente` o `pendiente_de_purga` sin actualizar actividad. La retención predeterminada es 30 días desde la última lectura o escritura; usa `-RetentionDays` o `--retention-days` si existe una política aplicable distinta. Para un resumen vencido, informa al usuario y, solo tras su confirmación, purga con `--expected-revision` y `--confirm` (o `-Mode Purge -ExpectedRevision <REVISION> -ConfirmPurge`). Un conflicto o bloqueo no autoriza sobrescritura ni purga. La revisión protege contra cambios concurrentes mediante la herramienta; no controla procesos externos que alteren sus archivos.

Al comenzar o terminar, cuando el host lo permita, comprueba los traspasos pertinentes en casos conocidos y agrupa la solicitud de limpieza; no borres informes, evidencia ni autorizaciones. Si el host no ofrece delegación o escritura protegida, explica el bloqueo; no presentes como ejecutado un traspaso inexistente.

## Patrones recomendados

### Vulnerabilidad web

- AppSec: reproduce y determina causa.
- Red: valida impacto únicamente dentro del alcance.
- Blue: crea telemetría y detección.
- Purple: mide cobertura y coordina la corrección.

### Intrusión confirmada

- Blue: triage y contención.
- DFIR: preservación, adquisición y timeline.
- Purple: mapea TTPs y brechas.
- Red: solo reproduce en laboratorio después de preservar evidencia.

### Validación de firewall

- Seguridad de Red: configuración y línea base.
- Red: prueba controlada de rutas permitidas/denegadas.
- Blue: valida logs y alertas.
- Purple: registra cobertura y riesgo residual.

## Contradicciones

Prevalecen, en orden:

1. parada segura y preservación de evidencia;
2. autorización y alcance más restrictivo;
3. protección de personas, terceros y disponibilidad;
4. integridad y trazabilidad;
5. objetivo operativo.

No “promedies” conclusiones contradictorias. Presenta cada evidencia, explica la diferencia y solicita decisión humana.

## Capa de validación

Antes de consolidar artefactos, aplica [`defensive-validation`](../defensive-validation/SKILL.md) cuando existan reglas, evidencia, controles o entregables:

- normaliza fuentes, hechos, inferencias, confianza y limitaciones;
- valida reglas con el compilador local apropiado cuando esté disponible;
- verifica hashes y referencias de artefactos;
- crea y comprueba el manifiesto SHA-256 del paquete;
- conserva como pendientes las decisiones que requieran aprobación humana.

La validación estructural no demuestra eficacia y ningún manifiesto concede autorización.

## Capa de visualización

Cuando un diagrama, gráfico, mapa mental, mapa de calor o embudo mejore la comprensión, aplica [`data-visualization`](../data-visualization/SKILL.md) después de minimizar los datos. El perfil principal define la pregunta y la fuente; la capa visual conserva Mermaid o JSON, clasificación, fecha de corte y SHA-256. No transmite telemetría a servicios externos ni crea seguimiento individual.

## Entrega consolidada

Incluye:

- resumen ejecutivo;
- alcance, clasificación, fuentes y versiones;
- contribución de cada perfil;
- evidencia y hallazgos deduplicados;
- ATT&CK/D3FEND y controles cuando apliquen;
- detecciones, mitigación, validación y reversa;
- confianza, limitaciones y riesgo residual;
- aprobaciones humanas pendientes.
