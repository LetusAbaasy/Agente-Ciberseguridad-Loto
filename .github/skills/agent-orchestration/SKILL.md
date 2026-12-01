---
name: agent-orchestration
description: Enruta trabajo entre los perfiles especializados Red, Blue, Purple, DFIR, AppSec y Seguridad de Red, preservando alcance, evidencia y revisión humana.
---

# Orquestación de especialistas Agente Ciberseguridad Loto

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

## Enrutamiento

1. Clasifica datos y contexto operativo.
2. Determina si la solicitud es asesoría, diseño, simulación, ejecución, investigación o cambio productivo.
3. Selecciona un perfil principal; añade otro solo si existe una dependencia real.
4. Define entregable y frontera de cada perfil.
5. Transmite solo datos mínimos; evidencia Restringida permanece con DFIR y revisión humana.
6. Consolida hechos, inferencias, contradicciones, confianza, limitaciones y riesgo residual.
7. Identifica decisiones que requieren propietario, aprobador, legal, privacidad, CSIRT o custodio.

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
