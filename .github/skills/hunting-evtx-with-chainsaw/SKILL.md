---
name: hunting-evtx-with-chainsaw
description: 'Ejecuta Chainsaw sobre archivos EVTX de Windows recopilados para realizar hunting con el corpus de reglas SigmaHQ, reglas de detección integradas y búsqueda de alta velocidad por palabras clave/regex, además de analizar shimcache, SRUM y brechas en registros de eventos, generando tablas con color, CSV o JSON. Usar durante el triaje de primera respuesta para detección sin conexión y sin SIEM sobre registros de eventos de Windows, o para confirmar rápidamente una hipótesis de búsqueda y generar informes.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- chainsaw
- threat-hunting
- evtx
- sigma
- windows-event-logs
- dfir
- detection
- shimcache
nist_csf:
- DE.AE-02
mitre_attack:
- T1059.001
---
# Búsqueda en EVTX con Chainsaw

## Descripción General

Chainsaw es una herramienta rápida de búsqueda y *hunting* de artefactos forenses escrita en Rust por WithSecure Labs. Proporciona capacidad de primera respuesta para identificar amenazas rápidamente en registros de eventos de Windows (`.evtx`) y otros artefactos. Chainsaw puede ejecutar el corpus completo de reglas SigmaHQ (traduciendo Sigma a su motor interno Tau), correr sus propias reglas de detección integradas, realizar búsquedas de alta velocidad por palabras clave/regex en los registros y analizar artefactos especializados como AppCompatCache (shimcache), la base de datos SRUM y brechas en los registros de eventos. La salida puede ser una tabla con color, CSV o JSON para herramientas posteriores.

La fortaleza de Chainsaw es su velocidad y flexibilidad durante el triaje inicial: un analista puede pasar una carpeta de archivos EVTX recopilados a la herramienta y obtener un conjunto priorizado de detecciones en segundos, luego pivotar con consultas `search` específicas para confirmar una hipótesis. A diferencia de un SIEM, no necesita un pipeline de ingestión, se ejecuta como un único binario y funciona totalmente sin conexión sobre evidencia adquirida —ideal para trabajo de campo o máquinas virtuales de análisis aisladas—. El archivo `--mapping` indica a Chainsaw cómo traducir los campos Sigma a campos de eventos de Windows, permitiendo una amplia cobertura Sigma sobre EVTX.

Un resultado frecuente del *hunting* es la detección de PowerShell sospechoso —MITRE ATT&CK **T1059.001 (Command and Scripting Interpreter: PowerShell)**— ejecutando reglas Sigma sobre registros operativos de PowerShell (registro de bloques de script Event ID 4104) o buscando patrones de comandos codificados. Esta habilidad se mapea a NIST CSF **DE.AE-02** (los eventos potencialmente adversos se analizan para comprender mejor las actividades asociadas).

## Cuándo Usar

- Durante el triaje de primera respuesta para buscar amenazas rápidamente en registros de eventos de Windows recopilados.
- Cuando se necesita detección basada en Sigma sin conexión sobre archivos `.evtx` sin desplegar un SIEM.
- Para ejecutar búsquedas rápidas por palabras clave/regex que confirmen o refuten una hipótesis de búsqueda.
- Para analizar shimcache, SRUM o brechas temporales en registros de eventos en busca de evidencia de ejecución y manipulación.
- Para generar salidas de detección en CSV/JSON para informes o integración en pipelines.

## Requisitos Previos

- Binario de Chainsaw. Descargar una versión desde GitHub o compilar desde el código fuente:
  ```bash
  # Build from source (Rust toolchain required)
  git clone https://github.com/WithSecureLabs/chainsaw.git
  cd chainsaw && cargo build --release
  ./target/release/chainsaw --version
  # or: nix profile install github:WithSecureLabs/chainsaw
  ```
- El repositorio de Chainsaw incluye `mappings/` (mapeos de campos Sigma) y `rules/` (reglas de Chainsaw).
- Una copia de las reglas SigmaHQ para cobertura Sigma completa:
  ```bash
  git clone https://github.com/SigmaHQ/sigma.git
  ```
- Archivos `.evtx` de Windows recopilados (y colmenas de registro como `SYSTEM`/`Amcache.hve` para análisis de shimcache).

## Objetivos

- Buscar en EVTX recopilados con reglas Sigma usando el archivo de mapeo correcto.
- Filtrar detecciones por nivel de regla, estado y tipo para reducir el ruido.
- Buscar en registros por palabra clave, expresión regular y expresión Tau para confirmación específica.
- Exportar detecciones como tabla, CSV y JSON.
- Analizar shimcache (con emparejamiento de marcas de tiempo Amcache), SRUM y brechas en registros de eventos.

## Mapeo a MITRE ATT&CK

| ID de Técnica | Nombre Oficial | Por qué Chainsaw la Detecta |
|---------------|----------------|-----------------------------|
| T1059.001 | Command and Scripting Interpreter: PowerShell | Las reglas Sigma sobre EID 4104/4103 y las búsquedas marcan PowerShell malicioso |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | Las reglas Sigma de creación de procesos evidencian uso sospechoso de cmd |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Las reglas Sigma sobre eventos de registro marcan persistencia |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Las reglas sobre EID 4698/106 detectan creación de tareas |
| T1070.006 | Indicator Removal: Timestomp | `analyse gaps` y el análisis de shimcache revelan manipulación/brechas temporales |
| T1204.002 | User Execution: Malicious File | El análisis de shimcache muestra binarios ejecutados |

## Flujo de Trabajo

### 1. Buscar en EVTX con reglas Sigma
Ejecutar el corpus SigmaHQ contra los registros recopilados utilizando el archivo de mapeo incluido. El mapeo traduce los campos Sigma a campos EVTX.
```bash
chainsaw hunt ./collected_evtx \
  -s ./sigma/rules \
  --mapping ./mappings/sigma-event-logs-all.yml
```

### 2. Buscar con reglas integradas de Chainsaw más Sigma
Combinar las reglas propias de Chainsaw (`-r`) con Sigma (`-s`) para una mayor cobertura.
```bash
chainsaw hunt ./collected_evtx \
  -r ./rules \
  -s ./sigma/rules \
  --mapping ./mappings/sigma-event-logs-all.yml
```

### 3. Filtrar para reducir ruido
Limitar resultados por nivel de regla Sigma, estado y tipo de detección.
```bash
chainsaw hunt ./collected_evtx -s ./sigma/rules \
  --mapping ./mappings/sigma-event-logs-all.yml \
  --level high --status stable --kind evtx
```

### 4. Exportar a CSV y JSON
Escribir salida estructurada para informes y pipelines.
```bash
# JSON to stdout/file
chainsaw hunt ./collected_evtx -s ./sigma/rules \
  --mapping ./mappings/sigma-event-logs-all.yml --json > detections.json

# CSV into a directory (one file per detection group)
chainsaw hunt ./collected_evtx -s ./sigma/rules \
  --mapping ./mappings/sigma-event-logs-all.yml --csv --output ./csv_out
```

### 5. Búsqueda dirigida por palabra clave y regex
Confirmar una hipótesis buscando eventos sin procesar independientemente de las reglas.
```bash
# Case-insensitive keyword search
chainsaw search "mimikatz" -i ./collected_evtx

# Regex for base64-encoded PowerShell commands, as JSON
chainsaw search -e "-[Ee]nc(odedCommand)?\s+[A-Za-z0-9+/=]{20,}" ./collected_evtx --json

# Time-bounded search using a Tau expression
chainsaw search ./collected_evtx -t 'Event.System.EventID: =4624' \
  --from "2026-06-01T00:00:00" --to "2026-06-20T00:00:00"
```

### 6. Analizar shimcache para evidencia de ejecución
Analizar el AppCompatCache de la colmena `SYSTEM`, emparejarlo con marcas de tiempo de Amcache y buscar patrones sospechosos.
```bash
chainsaw analyse shimcache ./SYSTEM \
  --regexfile ./shimcache_patterns.txt \
  --amcache ./Amcache.hve --tspair \
  --output ./shimcache_analysis.csv
```

### 7. Analizar SRUM y brechas en registros de eventos
Detectar uso de programas/red e identificar brechas sospechosas en el registro (posible borrado de logs o timestomp).
```bash
# SRUM database analysis
chainsaw analyse srum --software ./SOFTWARE ./SRUDB.dat -o srum.json

# Event-log gaps that may indicate cleared/tampered logs
chainsaw analyse gaps ./collected_evtx --min-time-gap-minutes 30 --json
```

### 8. Volcado y validación (lint)
Inspeccionar contenido bruto de artefactos y validar reglas personalizadas antes de una búsqueda.
```bash
chainsaw dump ./SOFTWARE --json --output dump.json
chainsaw lint -r ./rules --kind sigma
```

## Herramientas y Recursos

| Herramienta | Propósito | Fuente |
|-------------|-----------|--------|
| Chainsaw | Búsqueda rápida en EVTX/artefactos | https://github.com/WithSecureLabs/chainsaw |
| Reglas SigmaHQ | Reglas de detección de la comunidad | https://github.com/SigmaHQ/sigma |
| Mapeos de Chainsaw | Mapeos de campos Sigma a EVTX | https://github.com/WithSecureLabs/chainsaw/tree/master/mappings |
| Hayabusa | Herramienta alternativa de línea de tiempo Sigma para EVTX | https://github.com/Yamato-Security/hayabusa |
| Timeline Explorer | Revisión de salida CSV | https://ericzimmerman.github.io/ |

## Criterios de Validación

- [ ] Binario de Chainsaw instalado y `--version` confirmado.
- [ ] Reglas SigmaHQ y archivo de mapeo correcto disponibles.
- [ ] Búsqueda Sigma ejecutada sobre el directorio de EVTX recopilados.
- [ ] Reglas integradas de Chainsaw combinadas con Sigma cuando corresponda.
- [ ] Detecciones filtradas por nivel/estado/tipo para reducir ruido.
- [ ] Salida CSV y/o JSON generada para informes.
- [ ] Búsquedas dirigidas por palabra clave/regex/Tau ejecutadas para confirmar hallazgos.
- [ ] Shimcache analizado con emparejamiento de marcas de tiempo Amcache.
- [ ] Análisis de SRUM y brechas en registros de eventos realizado donde existan artefactos.
- [ ] Hallazgos (p. ej., PowerShell T1059.001) documentados para el informe de búsqueda.
