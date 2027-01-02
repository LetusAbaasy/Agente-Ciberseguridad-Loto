[English](SECURITY-AUDIT-INTEGRATION.md) | [Español](SECURITY-AUDIT-INTEGRATION.es.md)

# Evaluación de integración: Cloudflare security-audit-skill

**Clasificación de distribución:** Pública  
**Decisión:** referencia compatible como metodología; no se incorpora ni ejecuta código de terceros.

## Fuentes revisadas

- Repositorio [`cloudflare/security-audit-skill`](https://github.com/cloudflare/security-audit-skill), revisado en el commit [`c1c8a8c1471069fb0e188eeaff69b8e8db6564a8`](https://github.com/cloudflare/security-audit-skill/commit/c1c8a8c1471069fb0e188eeaff69b8e8db6564a8).
- [README del skill](https://github.com/cloudflare/security-audit-skill/blob/c1c8a8c1471069fb0e188eeaff69b8e8db6564a8/README.md), instrucciones de `security-audit`, [esquema de findings](https://github.com/cloudflare/security-audit-skill/blob/c1c8a8c1471069fb0e188eeaff69b8e8db6564a8/skills/security-audit/report-schema.json), validador del ledger de cobertura y [LICENSE MIT](https://github.com/cloudflare/security-audit-skill/blob/c1c8a8c1471069fb0e188eeaff69b8e8db6564a8/LICENSE).
- Artículo de arquitectura de Cloudflare: [Build your own vulnerability harness](https://blog.cloudflare.com/build-your-own-vulnerability-harness/), publicado el 18 de junio de 2026.

La revisión fue estática: se consultaron metadatos públicos, documentación, esquema, licencia y fuentes de validación del commit indicado. No se clonó ni ejecutó código externo, no se instaló el skill y no se auditó un objetivo.

El repositorio incluye pruebas para sus validadores, pero no se ejecutaron localmente. GitHub Actions muestra un workflow CodeQL activo y un resultado exitoso para el commit revisado en el [run 46115527656](https://github.com/cloudflare/security-audit-skill/actions/runs/46115527656). No se encontró un workflow de pruebas para esos validadores; el resultado CodeQL no equivale a que sus tests hayan pasado.

## Comparación

| Aspecto | Agente Ciberseguridad Loto | Cloudflare security-audit-skill |
|---|---|---|
| Enfoque | Perfiles Blue, Red, Purple, AppSec, DFIR y red; governance, autorización, expedientes y procesos defensivos. | Auditoría de código de un repositorio: reconocimiento, cobertura, hunting, validación independiente y reportes estructurados. |
| Estado | Paquete orientado a VS Code/Copilot con plantillas, scripts locales y gates humanos; no inicia escaneos activos. | Skill de coding-agent que coordina agentes y produce ledger de cobertura y registros de hallazgos con estados diferenciados. |
| Validación | PowerShell local, JSON/plantillas y procedimientos con revisión humana. | Validadores Node.js sin dependencias para el esquema de findings y el ledger, además de verificación independiente de candidatos. |
| Ejecución | La instalación y validación del paquete no requieren Node ni ejecutan código objetivo. | La ejecución de builds, pruebas, procesos y fixtures objetivo exige un sandbox impuesto por el sistema operativo, sin red externa, con entorno saneado y límites de recursos/escritura. |
| Escala | Orquestación de perfiles para tareas de ciberseguridad y procesos documentales. | El skill se centra en un repositorio; el harness del artículo añade persistencia, reanudación, cola, deduplicación y trazabilidad entre repositorios. |

Son complementarios, no equivalentes: Cloudflare ofrece profundidad en auditoría de código y verificación de findings; Loto abarca además respuesta, gobierno operativo, documentación y perfiles especializados.

## Decisión de integración

No conviene copiar el repositorio completo dentro del paquete base en este momento:

1. Añadiría una dependencia de Node.js y un flujo de coding-agent con subagentes, en conflicto con el objetivo actual de instalación autocontenida con Windows PowerShell 5.1.
2. No se debe ejecutar código del objetivo sin el sandbox estricto que exige el skill. `loto sandbox run` ofrece ejecución Docker offline con límites, pero no cumple ni certifica todos los requisitos de frontera por agente, entorno saneado y aislamiento de escritura del skill.
3. Las políticas y el alcance difieren: el skill está diseñado para encontrar fallos de código; Loto mantiene aprobación, clasificación y límites para actividades del entorno de la organización.
4. El repositorio está bajo MIT y el material original de Loto bajo Apache-2.0. Una distribución combinada debe conservar por separado los avisos y licencias correspondientes; MIT permite reutilización bajo sus términos, pero no transfiere titularidad.

La integración útil ahora es adoptar ideas, no importar su implementación: cobertura explícita, estados `confirmed` / `needs_validation` / `rejected`, evidencia trazable, schema-check determinista y un verificador independiente. Loto ya exige revisión humana y evidencia, pero no afirma que estos controles conviertan un análisis en auditoría exhaustiva.

## ¿Hace falta un harness?

No para el uso actual. El artículo recomienda empezar con un skill y añadir un harness cuando la falta de persistencia, reanudación, seguimiento de cobertura o análisis entre repositorios sea un problema demostrado. Loto aún no ejecuta auditorías autónomas recurrentes ni mantiene una flota de repositorios que necesite esa infraestructura.

Reconsiderarlo solo si se solicitan auditorías repetibles de código fuente con estado durable y volumen suficiente. Antes de ejecutar una futura prueba de concepto se requerirían, como mínimo:

- sandbox OS-enforced verificado, con red deshabilitada, recursos limitados, entorno saneado y escritura aislada por agente;
- ledger persistente con identificadores estables, procedencia del commit, límites de presupuesto y estados de ejecución recuperables;
- validador determinista separado del agente que propone hallazgos y verificación independiente de cada finding confirmado;
- separación de hallazgos confirmados, pendientes y refutados, más revisión y aprobación humanas;
- revisión de privacidad, licencias, retención y seguridad de la base de datos de auditoría.

La recomendación es mantener el enlace como referencia metodológica y reevaluar la integración si aparece esa necesidad. No se incluye contenido de Cloudflare en este paquete.
