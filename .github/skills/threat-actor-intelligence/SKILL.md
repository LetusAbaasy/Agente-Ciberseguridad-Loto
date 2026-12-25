---
name: threat-actor-intelligence
description: Investiga grupos APT y valida tÃ¡cticas, tÃ©cnicas y procedimientos contra MITRE ATT&CK STIX con fuentes, vigencia y pasos defensivos trazables.
---

# Inteligencia de actores y TTP MITRE ATT&CK Agente Ciberseguridad Loto

## Resoluci?n obligatoria del workspace

Si la salida incluye un informe, JSON, PDF, manifiesto o evidencia persistente, ejecuta primero `scripts\Resolve-LotoWorkspace.ps1 -RequireResultsDirectory` y usa la ruta `workspace` devuelta por `.loto-local\workspace.json`. No derives la carpeta de resultados desde la ra?z del repositorio ni escribas en `repo\resultados` cuando exista un workspace configurado.

## CuÃ¡ndo aplicar

Aplica esta habilidad siempre que una consulta, incidente, CVE, noticia, reporte, hunting, regla, terminal, laboratorio o ejercicio mencione o permita inferir:

- un grupo APT, actor, campaÃ±a, intrusiÃ³n, malware o herramienta;
- tÃ¡cticas, tÃ©cnicas o subtÃ©cnicas ATT&CK;
- atribuciÃ³n, comportamiento adversario o cobertura defensiva;
- un identificador `G####`, `T####` o `T####.###`;
- procedimientos que deban mapearse a ATT&CK o D3FEND.

No fuerces una atribuciÃ³n ni un mapeo ATT&CK cuando la evidencia solo sustente un indicador o una capacidad genÃ©rica. Separa siempre **actor observado**, **grupo atribuido por una fuente**, **software relacionado**, **tÃ©cnica validada** e **hipÃ³tesis analÃ­tica**.

## Fuente canÃ³nica y vigencia

La fuente tÃ©cnica preferida es el repositorio pÃºblico `mitre-attack/attack-stix-data`, que publica colecciones STIX 2.1 para Enterprise, Mobile e ICS. El repositorio `mitre-attack/attack-data-model` documenta el modelo, pero no sustituye la colecciÃ³n vigente.

Resuelve informaciÃ³n en este orden:

1. bundle STIX local aprobado, con ruta, tamaÃ±o y SHA-256;
2. documentaciÃ³n empaquetada y resultados de validaciÃ³n conservados;
3. MITRE ATT&CK o el repositorio oficial mediante una herramienta HTTPS segura del host;
4. fuentes primarias del incidente o del proveedor para procedimientos realmente observados;
5. fuentes tÃ©cnicas secundarias con autor y fecha verificables.

No presentes memoria del modelo como dato vigente. Registra dominio ATT&CK, versiÃ³n o fecha de la colecciÃ³n, fecha de consulta, objeto STIX, `modified`, estado `revoked`/`x_mitre_deprecated` y URL o ruta. Si no puede comprobarse, usa `no determinado`.

No descargues automÃ¡ticamente repositorios, herramientas, malware o PoC. Una consulta informativa a datos PÃºblicos no autoriza egress, escaneo ni emulaciÃ³n.

## Flujo obligatorio

### 1. Normalizar la necesidad

Define objetivo, dominio ATT&CK (`enterprise-attack`, `mobile-attack` o `ics-attack`), periodo, clasificaciÃ³n, entorno y tipo de salida: reporte, terminal, JSON, hunting, regla, incidente o ejercicio.

Normaliza nombres, alias e identificadores sin fusionar actores homÃ³nimos. Conserva el nombre usado por cada editor.

### 2. Resolver y validar al actor

Busca objetos STIX `intrusion-set` por nombre, alias y external ID. Para cada candidato registra:

- nombre MITRE y `G####`;
- alias;
- descripciÃ³n breve original, sin copiar extensamente la fuente;
- fechas `created` y `modified`;
- dominios y plataformas cuando estÃ©n disponibles;
- estado vigente, revocado o deprecado;
- fuente y confianza.

La presencia en ATT&CK confirma que MITRE mantiene un objeto, no que una atribuciÃ³n concreta del caso sea cierta.

### 3. Resolver relaciones y TTP

Valida tÃ©cnicas mediante relaciones STIX `relationship` con `relationship_type: uses` entre el grupo y objetos `attack-pattern`. No atribuyas al grupo todas las tÃ©cnicas de un malware relacionado salvo que exista relaciÃ³n o evidencia independiente.

Para cada tÃ©cnica conserva:

- tÃ¡ctica ATT&CK;
- ID, nombre y subtÃ©cnica;
- relaciÃ³n grupo â†’ tÃ©cnica y fecha de modificaciÃ³n;
- procedimiento o evidencia que justifica el mapeo;
- plataformas, fuentes de datos y mitigaciones disponibles;
- confianza: alta, media o baja;
- estado: `validated`, `partially_validated`, `not_validated`, `disputed` o `revoked`.

Un ID sintÃ¡cticamente correcto no es validaciÃ³n. Un mapeo es `validated` solo si el objeto vigente y la relaciÃ³n/evidencia correspondiente se comprobaron contra la colecciÃ³n declarada.

### 4. Correlacionar evidencia del caso

Construye una matriz donde cada observaciÃ³n se enlace a una tÃ©cnica. Distingue:

- **hecho:** evento, artefacto o afirmaciÃ³n explÃ­cita de una fuente;
- **inferencia:** interpretaciÃ³n analÃ­tica;
- **atribuciÃ³n:** afirmaciÃ³n de un editor identificable;
- **recomendaciÃ³n:** acciÃ³n defensiva propuesta.

ExpÃ³n contradicciones entre MITRE, fabricante, CERT y publicaciones tÃ©cnicas; no las promedies.

### 5. Producir una secuencia numerada por cada TTP

En cualquier salida, cada TTP relevante debe incluir pasos explÃ­citos y consecutivos. No agrupes varias tÃ©cnicas en una sola secuencia.

1. **Contexto:** objetivo del anÃ¡lisis y activo o proceso afectado.
2. **Precondiciones:** acceso, privilegios, plataforma, configuraciÃ³n y dependencias conocidas.
3. **Procedimiento observado:** comportamiento sustentado por evidencia; evita instrucciones ofensivas accionables cuando no sean necesarias para defensa.
4. **Evidencia:** eventos, artefactos, fuente, tiempo y confianza que sustentan el mapeo.
5. **TelemetrÃ­a:** sensores, logs, campos, cobertura y retenciÃ³n requeridos.
6. **DetecciÃ³n:** hipÃ³tesis, correlaciÃ³n, ventana, severidad, exclusiones y falsos positivos.
7. **PrevenciÃ³n y mitigaciÃ³n:** controles ATT&CK/D3FEND u otros controles confirmados, con propietario e impacto.
8. **ValidaciÃ³n segura:** prueba positiva sintÃ©tica y prueba benigna; laboratorio o ejecuciÃ³n autorizada Ãºnicamente.
9. **ContenciÃ³n, reversa y recuperaciÃ³n:** parada segura, rollback y verificaciÃ³n del servicio.
10. **Resultado y riesgo residual:** estado de validaciÃ³n, brechas, confianza, revisiÃ³n humana y siguiente decisiÃ³n.

Si un paso no se conoce, escribe `no determinado` y explica quÃ© fuente o telemetrÃ­a falta. No inventes comandos, eventos ni procedimientos.

### 6. Adaptar la salida

#### Reporte

Incluye resumen ejecutivo, actor/alias, campaÃ±a y periodo, matriz de TTP, las diez etapas por tÃ©cnica, detecciones, mitigaciones, fuentes, limitaciones y riesgo residual.

#### Terminal

Primero muestra una tabla breve `TÃ¡ctica | TÃ©cnica | Estado | Evidencia | Confianza`. DespuÃ©s imprime la secuencia `Paso 1` a `Paso 10` de cada tÃ©cnica. Los comandos deben usar la habilidad `document-knowledge`, declarar contrato operativo y quedar separados de la evidencia observada.

#### JSON

Usa [`schemas/attack-mapping.schema.json`](schemas/attack-mapping.schema.json). Conserva la fuente STIX, hash del bundle, actor y diez pasos ordenados por TTP.

#### Reglas y hunting

Aplica `defensive-validation`. Cada regla debe referenciar el ID ATT&CK validado, campos reales de telemetrÃ­a, pruebas positiva/benigna y limitaciones. Una etiqueta ATT&CK no demuestra cobertura.

#### Incidente o DFIR

Preserva primero evidencia. Usa los TTP para ordenar hipÃ³tesis y bÃºsquedas, no para declarar atribuciÃ³n. Registra tiempo y zona, fuente, confianza y huecos de retenciÃ³n.

#### Purple Team

Emula solo en laboratorio o bajo autorizaciÃ³n especÃ­fica. Mide cada paso de la tÃ©cnica por separado y conserva prevenciÃ³n, detecciÃ³n, investigaciÃ³n, contenciÃ³n y recuperaciÃ³n.

## Uso offline del bundle oficial

Desde la raÃ­z del paquete, consulta una colecciÃ³n STIX local aprobada:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\threat-actor-intelligence\scripts\Search-AttackStix.ps1 -BundlePath <BUNDLE_STIX_APROBADO> -Query APT29 -ObjectType group -IncludeTechniques
```

Valida un mapeo estructurado contra el mismo bundle:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\threat-actor-intelligence\scripts\Test-AttackMapping.ps1 -Path <MAPEO_JSON> -BundlePath <BUNDLE_STIX_APROBADO>
```

Los scripts no acceden a red, no instalan dependencias y usan Windows PowerShell 5.1. `Search-AttackStix.ps1` localiza objetos y relaciones; `Test-AttackMapping.ps1` comprueba hash, IDs, objetos vigentes, relaciÃ³n `uses`, tÃ¡cticas y los diez pasos.

## Reglas de atribuciÃ³n

- Usa â€œMITRE asociaâ€ solo cuando la relaciÃ³n aparece en la colecciÃ³n consultada.
- Usa â€œla fuente X atribuyeâ€ cuando una publicaciÃ³n lo afirma; no lo conviertas en hecho propio.
- Usa â€œconsistente conâ€ Ãºnicamente si enumeras coincidencias y diferencias observables.
- No atribuyas por geografÃ­a, idioma, horario, malware compartido o infraestructura aislada.
- No confundas grupo, campaÃ±a, cluster temporal, proveedor de acceso inicial y operador de ransomware.
- Las relaciones cambian; siempre incluye la versiÃ³n/fecha consultada.

## Criterios de parada

Detente ante evidencia Restringida destinada a una consulta externa, secretos, datos personales innecesarios, bundle sin procedencia o hash, objetos revocados sin advertencia, relaciones contradictorias no resueltas, necesidad de ejecutar malware/PoC, emulaciÃ³n sin autorizaciÃ³n o solicitud de ocultar incertidumbre.

## Cobertura de TTPs

Mapea actores, campaÃ±as y herramientas a ATT&CK con fuente, versiÃ³n, relaciÃ³n y confianza. Separa inteligencia de amenazas de instrucciones operativas: una tÃ©cnica puede convertirse en caso de detecciÃ³n, control D3FEND, ejercicio Purple Team o emulaciÃ³n aislada, pero no autoriza su ejecuciÃ³n. Registra ausencia de evidencia y evita atribuciÃ³n por similitud superficial.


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



