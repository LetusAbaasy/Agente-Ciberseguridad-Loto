---
name: threat-actor-intelligence
description: Investiga grupos APT y valida tácticas, técnicas y procedimientos contra MITRE ATT&CK STIX con fuentes, vigencia y pasos defensivos trazables.
---

# Inteligencia de actores y TTP MITRE ATT&CK Agente Ciberseguridad Loto

## Resolución obligatoria del workspace

Si la salida incluye un informe, JSON, PDF, manifiesto o evidencia persistente, ejecuta primero `scripts\Resolve-LotoWorkspace.ps1 -RequireResultsDirectory` y usa la ruta `workspace` devuelta por `.loto-local\workspace.json`. No derives la carpeta de resultados desde la raíz del repositorio ni escribas en `repo\resultados` cuando exista un workspace configurado.

## Cuándo aplicar

Aplica esta habilidad siempre que una consulta, incidente, CVE, noticia, reporte, hunting, regla, terminal, laboratorio o ejercicio mencione o permita inferir:

- un grupo APT, actor, campaña, intrusión, malware o herramienta;
- tácticas, técnicas o subtécnicas ATT&CK;
- atribución, comportamiento adversario o cobertura defensiva;
- un identificador `G####`, `T####` o `T####.###`;
- procedimientos que deban mapearse a ATT&CK o D3FEND.

No fuerces una atribución ni un mapeo ATT&CK cuando la evidencia solo sustente un indicador o una capacidad genérica. Separa siempre **actor observado**, **grupo atribuido por una fuente**, **software relacionado**, **técnica validada** e **hipótesis analítica**.

## Fuente canónica y vigencia

La fuente técnica preferida es el repositorio público `mitre-attack/attack-stix-data`, que publica colecciones STIX 2.1 para Enterprise, Mobile e ICS. El repositorio `mitre-attack/attack-data-model` documenta el modelo, pero no sustituye la colección vigente.

Resuelve información en este orden:

1. bundle STIX local aprobado, con ruta, tamaño y SHA-256;
2. documentación empaquetada y resultados de validación conservados;
3. MITRE ATT&CK o el repositorio oficial mediante una herramienta HTTPS segura del host;
4. fuentes primarias del incidente o del proveedor para procedimientos realmente observados;
5. fuentes técnicas secundarias con autor y fecha verificables.

No presentes memoria del modelo como dato vigente. Registra dominio ATT&CK, versión o fecha de la colección, fecha de consulta, objeto STIX, `modified`, estado `revoked`/`x_mitre_deprecated` y URL o ruta. Si no puede comprobarse, usa `no determinado`.

No descargues automáticamente repositorios, herramientas, malware o PoC. Una consulta informativa a datos Públicos no autoriza egress, escaneo ni emulación.

## Flujo obligatorio

### 1. Normalizar la necesidad

Define objetivo, dominio ATT&CK (`enterprise-attack`, `mobile-attack` o `ics-attack`), periodo, clasificación, entorno y tipo de salida: reporte, terminal, JSON, hunting, regla, incidente o ejercicio.

Normaliza nombres, alias e identificadores sin fusionar actores homónimos. Conserva el nombre usado por cada editor.

### 2. Resolver y validar al actor

Busca objetos STIX `intrusion-set` por nombre, alias y external ID. Para cada candidato registra:

- nombre MITRE y `G####`;
- alias;
- descripción breve original, sin copiar extensamente la fuente;
- fechas `created` y `modified`;
- dominios y plataformas cuando estén disponibles;
- estado vigente, revocado o deprecado;
- fuente y confianza.

La presencia en ATT&CK confirma que MITRE mantiene un objeto, no que una atribución concreta del caso sea cierta.

### 3. Resolver relaciones y TTP

Valida técnicas mediante relaciones STIX `relationship` con `relationship_type: uses` entre el grupo y objetos `attack-pattern`. No atribuyas al grupo todas las técnicas de un malware relacionado salvo que exista relación o evidencia independiente.

Para cada técnica conserva:

- táctica ATT&CK;
- ID, nombre y subtécnica;
- relación grupo → técnica y fecha de modificación;
- procedimiento o evidencia que justifica el mapeo;
- plataformas, fuentes de datos y mitigaciones disponibles;
- confianza: alta, media o baja;
- estado: `validated`, `partially_validated`, `not_validated`, `disputed` o `revoked`.

Un ID sintácticamente correcto no es validación. Un mapeo es `validated` solo si el objeto vigente y la relación/evidencia correspondiente se comprobaron contra la colección declarada.

### 4. Correlacionar evidencia del caso

Construye una matriz donde cada observación se enlace a una técnica. Distingue:

- **hecho:** evento, artefacto o afirmación explícita de una fuente;
- **inferencia:** interpretación analítica;
- **atribución:** afirmación de un editor identificable;
- **recomendación:** acción defensiva propuesta.

Expón contradicciones entre MITRE, fabricante, CERT y publicaciones técnicas; no las promedies.

### 5. Producir una secuencia numerada por cada TTP

En cualquier salida, cada TTP relevante debe incluir pasos explícitos y consecutivos. No agrupes varias técnicas en una sola secuencia.

1. **Contexto:** objetivo del análisis y activo o proceso afectado.
2. **Precondiciones:** acceso, privilegios, plataforma, configuración y dependencias conocidas.
3. **Procedimiento observado:** comportamiento sustentado por evidencia; evita instrucciones ofensivas accionables cuando no sean necesarias para defensa.
4. **Evidencia:** eventos, artefactos, fuente, tiempo y confianza que sustentan el mapeo.
5. **Telemetría:** sensores, logs, campos, cobertura y retención requeridos.
6. **Detección:** hipótesis, correlación, ventana, severidad, exclusiones y falsos positivos.
7. **Prevención y mitigación:** controles ATT&CK/D3FEND u otros controles confirmados, con propietario e impacto.
8. **Validación segura:** prueba positiva sintética y prueba benigna; laboratorio o ejecución autorizada únicamente.
9. **Contención, reversa y recuperación:** parada segura, rollback y verificación del servicio.
10. **Resultado y riesgo residual:** estado de validación, brechas, confianza, revisión humana y siguiente decisión.

Si un paso no se conoce, escribe `no determinado` y explica qué fuente o telemetría falta. No inventes comandos, eventos ni procedimientos.

### 6. Adaptar la salida

#### Reporte

Incluye resumen ejecutivo, actor/alias, campaña y periodo, matriz de TTP, las diez etapas por técnica, detecciones, mitigaciones, fuentes, limitaciones y riesgo residual.

#### Terminal

Primero muestra una tabla breve `Táctica | Técnica | Estado | Evidencia | Confianza`. Después imprime la secuencia `Paso 1` a `Paso 10` de cada técnica. Los comandos deben usar la habilidad `document-knowledge`, declarar contrato operativo y quedar separados de la evidencia observada.

#### JSON

Usa [`schemas/attack-mapping.schema.json`](schemas/attack-mapping.schema.json). Conserva la fuente STIX, hash del bundle, actor y diez pasos ordenados por TTP.

#### Reglas y hunting

Aplica `defensive-validation`. Cada regla debe referenciar el ID ATT&CK validado, campos reales de telemetría, pruebas positiva/benigna y limitaciones. Una etiqueta ATT&CK no demuestra cobertura.

#### Incidente o DFIR

Preserva primero evidencia. Usa los TTP para ordenar hipótesis y búsquedas, no para declarar atribución. Registra tiempo y zona, fuente, confianza y huecos de retención.

#### Purple Team

Emula solo en laboratorio o bajo autorización específica. Mide cada paso de la técnica por separado y conserva prevención, detección, investigación, contención y recuperación.

## Uso offline del bundle oficial

Desde la raíz del paquete, consulta una colección STIX local aprobada:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\threat-actor-intelligence\scripts\Search-AttackStix.ps1 -BundlePath <BUNDLE_STIX_APROBADO> -Query APT29 -ObjectType group -IncludeTechniques
```

Valida un mapeo estructurado contra el mismo bundle:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\threat-actor-intelligence\scripts\Test-AttackMapping.ps1 -Path <MAPEO_JSON> -BundlePath <BUNDLE_STIX_APROBADO>
```

Los scripts no acceden a red, no instalan dependencias y usan Windows PowerShell 5.1. `Search-AttackStix.ps1` localiza objetos y relaciones; `Test-AttackMapping.ps1` comprueba hash, IDs, objetos vigentes, relación `uses`, tácticas y los diez pasos.

## Reglas de atribución

- Usa “MITRE asocia” solo cuando la relación aparece en la colección consultada.
- Usa “la fuente X atribuye” cuando una publicación lo afirma; no lo conviertas en hecho propio.
- Usa “consistente con” únicamente si enumeras coincidencias y diferencias observables.
- No atribuyas por geografía, idioma, horario, malware compartido o infraestructura aislada.
- No confundas grupo, campaña, cluster temporal, proveedor de acceso inicial y operador de ransomware.
- Las relaciones cambian; siempre incluye la versión/fecha consultada.

## Criterios de parada

Detente ante evidencia Restringida destinada a una consulta externa, secretos, datos personales innecesarios, bundle sin procedencia o hash, objetos revocados sin advertencia, relaciones contradictorias no resueltas, necesidad de ejecutar malware/PoC, emulación sin autorización o solicitud de ocultar incertidumbre.

## Cobertura de TTPs

Mapea actores, campañas y herramientas a ATT&CK con fuente, versión, relación y confianza. Separa inteligencia de amenazas de instrucciones operativas: una técnica puede convertirse en caso de detección, control D3FEND, ejercicio Purple Team o emulación aislada, pero no autoriza su ejecución. Registra ausencia de evidencia y evita atribución por similitud superficial.


## Integrated Specialized Skills

These source skill packages are preserved below for expanded agent knowledge. Their procedures remain subject to Loto authorization, privacy, execution, and human-approval controls.

- [collecting-open-source-intelligence](../collecting-open-source-intelligence/SKILL.md)
- [performing-osint-with-spiderfoot](../performing-osint-with-spiderfoot/SKILL.md)
- [building-threat-actor-profile-from-osint](../building-threat-actor-profile-from-osint/SKILL.md)
- [generating-threat-intelligence-reports](../generating-threat-intelligence-reports/SKILL.md)
- [collecting-threat-intelligence-with-misp](../collecting-threat-intelligence-with-misp/SKILL.md)
- [building-ioc-enrichment-pipeline-with-opencti](../building-ioc-enrichment-pipeline-with-opencti/SKILL.md)
- [analyzing-threat-intelligence-feeds](../analyzing-threat-intelligence-feeds/SKILL.md)
- [performing-brand-monitoring-for-impersonation](../performing-brand-monitoring-for-impersonation/SKILL.md)



