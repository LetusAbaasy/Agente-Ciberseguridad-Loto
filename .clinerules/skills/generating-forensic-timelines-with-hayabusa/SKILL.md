---
name: generating-forensic-timelines-with-hayabusa
description: 'Ejecuta Hayabusa sobre archivos EVTX de Windows recopilados para aplicar reglas de detección Sigma y generar una línea de tiempo CSV/JSON cronológica y priorizada con niveles de severidad, mapeos a MITRE ATT&CK y métricas por host/Event ID. Usar durante el triaje DFIR para convertir registros de eventos brutos en una línea de tiempo de incidentes rápida y sin SIEM, o para exportar resultados a Timesketch o Timeline Explorer para análisis colaborativo.'
domain: cybersecurity
subdomain: digital-forensics
tags:
- hayabusa
- dfir
- evtx
- sigma
- timeline
- threat-hunting
- windows-event-logs
- forensics
nist_csf:
- RS.AN-03
mitre_attack:
- T1059.001
---
# Generación de Líneas de Tiempo Forenses con Hayabusa

## Descripción General

Hayabusa (隼, japonés para "halcón peregrino") es un generador de líneas de tiempo de análisis forense rápido y *threat hunting* basado en Sigma para registros de eventos de Windows, desarrollado por Yamato Security en Rust. Procesa archivos `.evtx` (fuera de línea o mediante análisis en vivo de un host local), aplica una amplia biblioteca integrada de reglas de detección Sigma más reglas específicas de Hayabusa, y genera una única línea de tiempo cronológica legible de eventos de alta señal con niveles de severidad, tácticas MITRE ATT&CK y referencias de reglas. Esto condensa miles de registros de eventos brutos en una línea de tiempo priorizada que un analista puede revisar rápidamente.

Hayabusa está diseñado específicamente para el triaje DFIR. En lugar de cargar archivos EVTX en un SIEM, un investigador ejecuta un único binario sobre un directorio de registros recopilados y obtiene una línea de tiempo CSV o JSON más métricas (eventos por equipo, por Event ID, por canal). Dado que las detecciones se basan en Sigma, la cobertura sigue a la comunidad abierta de ingeniería de detección, y las reglas pueden actualizarse bajo demanda con `update-rules`. La salida de la herramienta se integra con análisis posteriores: CSV se abre en Timeline Explorer, JSONL alimenta `jq` y los perfiles `timesketch-*` exportan directamente a Timesketch.

Un hallazgo frecuente en las líneas de tiempo de Hayabusa es PowerShell malicioso —MITRE ATT&CK **T1059.001 (Command and Scripting Interpreter: PowerShell)**— revelado mediante reglas Sigma sobre el Event ID 4104 (registro de bloques de script), 4103 y creación de procesos de Sysmon. Esta habilidad se mapea a NIST CSF **RS.AN-03** (se realiza análisis para establecer lo ocurrido durante un incidente).

## Cuándo Usar

- Durante el triaje de respuesta a incidentes, para convertir un conjunto de archivos `.evtx` recopilados en una línea de tiempo priorizada.
- Cuando se necesita detección rápida y sin SIEM sobre registros de eventos de Windows con cobertura Sigma comunitaria.
- Para enumerar actividad sospechosa (PowerShell, cambios de cuentas, movimiento lateral) en registros de múltiples hosts.
- Para generar métricas (eventos por equipo/Event ID/canal) y palabras clave pivote para búsquedas más profundas.
- Para exportar una línea de tiempo de incidentes a Timesketch o Timeline Explorer para análisis colaborativo.

## Requisitos Previos

- Binario de Hayabusa. Descargar una versión precompilada (Windows/Linux/macOS) desde GitHub:
  ```bash
  # Linux example
  curl -LO https://github.com/Yamato-Security/hayabusa/releases/latest/download/hayabusa-3.0.0-lin-x64-gnu.zip
  unzip hayabusa-*.zip && cd hayabusa-*
  ./hayabusa-3.0.0-lin-x64-gnu --version
  ```
  O compilar desde el código fuente (las reglas son un submódulo):
  ```bash
  git clone https://github.com/Yamato-Security/hayabusa.git --recursive
  cd hayabusa && cargo build --release
  ```
- Archivos `.evtx` de Windows recopilados (o ejecutar con `--live-analysis` en el host como Administrador).
- Reglas de detección actualizadas:
  ```bash
  ./hayabusa update-rules
  ```
- Opcional: Timeline Explorer (Windows) o Timesketch para visualizar la salida; `jq` para JSONL.

## Objetivos

- Construir una línea de tiempo forense CSV o JSON a partir de un directorio de archivos `.evtx`.
- Actualizar y ajustar el conjunto de reglas Sigma utilizado para detección.
- Seleccionar un perfil de salida adecuado para la investigación (mínimo vs. detallado vs. timesketch).
- Generar métricas (equipo, Event ID, registro) y palabras clave pivote para pistas de búsqueda.
- Filtrar la línea de tiempo por severidad mínima para enfocar el triaje.
- Buscar IOCs específicos en los registros por palabra clave o regex.

## Mapeo a MITRE ATT&CK

| ID de Técnica | Nombre Oficial | Por qué Hayabusa la Detecta |
|---------------|----------------|-----------------------------|
| T1059.001 | Command and Scripting Interpreter: PowerShell | Las reglas Sigma sobre los Event IDs 4104/4103 y Sysmon marcan PowerShell malicioso |
| T1059.003 | Command and Scripting Interpreter: Windows Command Shell | Las reglas sobre eventos de creación de procesos evidencian uso sospechoso de cmd |
| T1078 | Valid Accounts | Los eventos de inicio de sesión (4624/4625/4672) revelan autenticación anómala |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Las reglas sobre eventos de modificación del registro marcan persistencia |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Las reglas sobre Event ID 4698/106 detectan creación de tareas |
| T1003 | OS Credential Dumping | Las reglas marcan acceso a LSASS y patrones de volcado de credenciales |

## Flujo de Trabajo

### 1. Actualizar el conjunto de reglas
Descargar las últimas reglas de Sigma y Hayabusa antes de cada investigación.
```bash
./hayabusa update-rules
```

### 2. Construir una línea de tiempo CSV desde registros recopilados
Apuntar Hayabusa a un directorio de archivos `.evtx` y escribir una línea de tiempo CSV. `-w` omite el asistente interactivo para ejecuciones con scripts.
```bash
./hayabusa csv-timeline -d ./collected_evtx -o timeline.csv -w
# UTC timestamps for cross-host correlation
./hayabusa csv-timeline -d ./collected_evtx -o timeline_utc.csv -U -w
```

### 3. Elegir un perfil de salida
Los perfiles controlan el detalle. Usar `verbose` para incluir tácticas MITRE ATT&CK, etiquetas y el archivo de regla/EVTX de origen; `all-field-info` para conservar cada campo original.
```bash
# Verbose: adds MITRE tactics, tags, rule file, evtx file
./hayabusa csv-timeline -d ./collected_evtx -o timeline_verbose.csv -p verbose -w
# Preserve all original event fields
./hayabusa csv-timeline -d ./collected_evtx -o timeline_full.csv -p all-field-info -w
```
Perfiles disponibles: `minimal`, `standard` (predeterminado), `verbose`, `all-field-info`, `all-field-info-verbose`, `super-verbose`, `timesketch-minimal`, `timesketch-verbose`.

### 4. Filtrar por severidad mínima
Enfocar el triaje en las detecciones de mayor confianza con `-m`/`--min-level`.
```bash
./hayabusa csv-timeline -d ./collected_evtx -o critical.csv -m high -w
```
Niveles: `informational`, `low`, `medium`, `high`, `critical`.

### 5. Generar una línea de tiempo JSON/JSONL para herramientas
JSONL se integra limpiamente con `jq` y pipelines posteriores.
```bash
./hayabusa json-timeline -d ./collected_evtx -L -o timeline.jsonl -w
# Example: top rule titles
jq -r '.RuleTitle' timeline.jsonl | sort | uniq -c | sort -rn | head
```

### 6. Generar métricas y palabras clave pivote
Los resúmenes revelan qué hosts y Event IDs dominan, y las palabras clave pivote brindan pistas de búsqueda.
```bash
./hayabusa computer-metrics -d ./collected_evtx -o computers.csv
./hayabusa eid-metrics -d ./collected_evtx -o eid.csv
./hayabusa log-metrics -d ./collected_evtx -o logs.csv
./hayabusa pivot-keywords-list -d ./collected_evtx -m medium -o pivots
```

### 7. Buscar IOCs específicos en los registros
Usar el comando `search` para búsquedas por palabra clave o regex independientemente de las reglas de detección.
```bash
# Keyword search (case-insensitive) for a suspicious binary
./hayabusa search -d ./collected_evtx -k "powershell" -i
# Regex search for base64-looking PowerShell encoded commands
./hayabusa search -d ./collected_evtx -r "-[Ee]nc(odedCommand)?\s+[A-Za-z0-9+/=]{20,}"
```

### 8. Triaje en vivo en un host en ejecución
En la máquina afectada (como Administrador), analizar registros locales sin exportarlos primero.
```bash
./hayabusa csv-timeline -l -o live_timeline.csv -m high -w
```

## Herramientas y Recursos

| Herramienta | Propósito | Fuente |
|-------------|-----------|--------|
| Hayabusa | Línea de tiempo/threat hunting EVTX basado en Sigma | https://github.com/Yamato-Security/hayabusa |
| hayabusa-rules | Reglas de detección Sigma + Hayabusa | https://github.com/Yamato-Security/hayabusa-rules |
| Takajō | Analizador de resultados de Hayabusa | https://github.com/Yamato-Security/takajo |
| Timeline Explorer | Revisión de líneas de tiempo CSV | https://ericzimmerman.github.io/ |
| Timesketch | Análisis colaborativo de líneas de tiempo | https://timesketch.org/ |
| Sigma | Formato genérico de reglas de detección | https://github.com/SigmaHQ/sigma |

## Criterios de Validación

- [ ] Binario de Hayabusa instalado y `--version` confirmado.
- [ ] Reglas actualizadas con `update-rules` antes del análisis.
- [ ] Línea de tiempo CSV generada desde el directorio `.evtx` recopilado.
- [ ] Perfil de salida adecuado seleccionado para el objetivo de la investigación.
- [ ] Línea de tiempo filtrada por severidad mínima para enfocar el triaje.
- [ ] Línea de tiempo JSON/JSONL generada para herramientas posteriores donde sea necesario.
- [ ] Métricas de equipos/EID/registros generadas.
- [ ] Lista de palabras clave pivote producida para pistas de búsqueda.
- [ ] Búsquedas dirigidas de IOCs ejecutadas con palabra clave/regex.
- [ ] Hallazgos (p. ej., detecciones de PowerShell T1059.001) documentados en la línea de tiempo del incidente.
