---`r`n---
name: building-super-timelines-with-plaso
description: Generar superlíneas de tiempo forenses con las herramientas CLI log2timeline.py,
  pinfo.py, psort.py y psteal.py de Plaso (fusionando MACB del sistema de archivos,
  registro, EVTX, historial del navegador, prefetch, LNK y más), y después
  clasificarlas y filtrarlas en Timesketch. Usar al reconstruir la secuencia
  completa de eventos en un equipo comprometido o adquirido forensemente durante una
  investigación DFIR.
domain: cybersecurity
subdomain: digital-forensics
tags:
- digital-forensics
- plaso
- log2timeline
- super-timeline
- timesketch
- dfir
- timeline-analysis
- incident-response
nist_csf:
- RS.AN-03
mitre_attack:
- T1070
---`r`n# Construcción de superlíneas de tiempo con Plaso

> **Solo para uso autorizado:** Crear timelines solo desde evidence que usted esté autorizado a analizar. Trabajar desde imágenes forenses/copias y preservar cadena de custodia.

## Descripción general

Plaso (Plaso Langar Að Safna Óllu) es el motor de código abierto detrás de **log2timeline**, el estándar para construir *super timelines* forenses — una única vista cronológica, normalizada que fusiona cientos de tipos de artefactos (tiempos MACB del sistema de archivos, registro, EVTX, historial del navegador, prefetch, LNK, $UsnJrnl, syslog, y más) en una sola línea de tiempo. Plaso tiene tres herramientas CLI principales:

- **log2timeline.py** — extrae eventos desde un origen (imagen de disco, punto de montaje, directorio o dispositivo) en un archivo de almacenamiento `.plaso` usando su amplia colección de parsers/plugins.
- **pinfo.py** — reporta el contenido y metadatos de procesamiento de un archivo de almacenamiento `.plaso`.
- **psort.py** — post-procesa, filtra, deduplica, normaliza zonas horarias y exporta el archivo de almacenamiento a un formato de salida (CSV, JSON-line, Elasticsearch, Timesketch, etc.).
- **psteal.py** — wrapper conveniente que ejecuta extracción + exportación en un solo paso.

La línea de tiempo resultante es enorme, por lo que los analistas la triajan en **Timesketch** — una plataforma web colaborativa para análisis de líneas de tiempo que ingesta archivos `.plaso` (o CSV/JSONL) y soporta filtrado, etiquetado, marcadores favoritos, búsquedas guardadas y analizadores automatizados.

## Cuándo usarlo

- Reconstrucción de la secuencia completa de eventos en un host comprometido durante respuesta a incidentes.
- Correlación de actividad entre múltiples fuentes de artefactos en una única línea de tiempo normalizada.
- Investigación de comportamientos anti-forenses como timestomping o limpieza de logs (que se destacan frente a evidencia MACB y journal).
- Alimentar una línea de tiempo curada en Timesketch para triaje del equipo.

## Requisitos previos

- Instalar Plaso (Docker es el método soportado, reproducible):
  ```bash
  docker pull log2timeline/plaso
  # Run un tool, mounting your evidence/salida directory
  docker run -v /cases:/datos log2timeline/plaso log2timeline.py --version
  ```
  Alternativamente en Ubuntu mediante el PPA GIFT:
  ```bash
  sudo add-apt-repository ppa:gift/stable
  sudo apt-get update && sudo apt-get install -y plaso-tools
  ```
- Una instancia de Timesketch (despliegue con docker-compose desde https://github.com/google/timesketch) para triaje.
- Una imagen forense (E01/raw) o archivo sistema montado.

## Objetivos

- Extraer eventos desde una imagen en un archivo de almacenamiento `.plaso`.
- Inspeccionar el archivo de almacenamiento con pinfo.
- Filtrar y exportar una línea de tiempo enfocada con psort.
- Importar la línea de tiempo en Timesketch y triajarla.

## Mapeo de MITRE ATT&CK

| ID | Nombre oficial de técnica | Relevancia para esta habilidad |
|----|------------------------|--------------------------|
| T1070 | Eliminación de indicadores | Las super líneas de tiempo revelan comportamientos de eliminación de indicadores (limpieza de logs, eliminación de archivos, timestomping) al exponer inconsistencias entre tiempos MACB, el $UsnJrnl y los registros de eventos. |

Plaso es un motor forense defensivo; la asignación refleja comportamientos anti-forenses que las super líneas de tiempo están bien adaptadas para detectar.

## Flujo de trabajo

### 1. Extraer eventos en un archivo de almacenamiento
`log2timeline.py` escribe un archivo de almacenamiento `.plaso` desde un origen. `--storage-file` nombra la salida; el origen puede ser un `.E01`, imagen raw, punto de montaje o directorio.
```bash
log2timeline.py --storage-file timeline.plaso /cases/greendale/image.E01
```
Especifica parsers para velocidad/relevancia con `--parsers` (presets como `win7`, `webhist`, o nombres explícitos de parsers):
```bash
log2timeline.py --parsers "win7,!filestat" --storage-file timeline.plaso /cases/image.E01
```

### 2. Inspeccionar el archivo de almacenamiento
`pinfo.py` reporta origen, parsers usados, conteo de eventos y cualquier advertencia.
```bash
pinfo.py timeline.plaso
```

### 3. Exportar una línea de tiempo filtrada (CSV)
`psort.py` selecciona un módulo de salida con `-o`, escribe con `-w`, normaliza la zona horaria con `--output-time-zone` y acepta una expresión de filtro de eventos en un rango de fechas.
```bash
psort.py --output-time-zone 'UTC' \
  -o l2tcsv \
  -w supertimeline.csv \
  timeline.plaso \
  "date > datetime('2026-01-01T00:00:00') AND date < datetime('2026-01-27T00:00:00')"
```
Para líneas JSONL compatibles con Timesketch, use el módulo de salida `json_line`:
```bash
psort.py --output-time-zone 'UTC' -o json_line -w supertimeline.jsonl timeline.plaso
```

### 4. Extracción + exportación en un paso con psteal
`psteal.py` ejecuta extracción y exportación CSV juntas para triaje rápido.
```bash
psteal.py --source /cases/greendale/image.E01 -o l2tcsv -w supertimeline.csv
```

### 5. Importar en Timesketch
Usa la CLI oficial `timesketch_importer` para subir el archivo de almacenamiento `.plaso` (o CSV/JSONL) a un sketch. Timesketch fragmenta/reensambla e indexa el archivo.
```bash
timesketch_importer \
  --host http://127.0.0.1:5000 \
  --username admin \
  --timeline_name "greendale-host01" \
  --sketch_id 1 \
  timeline.plaso
```

### 6. Triaje en Timesketch
En la interfaz del sketch:
- Filtrar por una ventana sospechosa o `data_type` (por ejemplo, `windows:evtx:record`, `fs:stat`).
- Marcar/eventos de interés con favoritos/etiquetas y añadir comentarios para colaboración.
- Guardar búsquedas y ejecutar analizadores (por ejemplo, rango de tiempo del navegador, similitud, sigma) sobre la línea de tiempo.
- Crear un relato a partir de eventos corroborativos entre fuentes de artefactos.

### 7. Búsqueda por anti-forenses
Buscar tiempos MACB que discrepen con entradas $UsnJrnl (timestomping), gaps o `EventLog cleared` (1102) registros, y archivos eliminados y recreados — todos visibles en la línea de tiempo unificada.

## Herramientas y recursos

| Recurso | Propósito | Enlace |
|----------|---------|------|
| Plaso (log2timeline) | Motor de línea de tiempo + herramientas | https://github.com/log2timeline/plaso |
| Documentación de Plaso | Uso de herramientas y parsers | https://plaso.readthedocs.io/ |
| Timesketch | Plataforma para análisis de líneas de tiempo | https://github.com/google/timesketch |
| Documentos de Timesketch | Despliegue, importador, analizadores | https://timesketch.org/ |
| Imagen Docker de Plaso | Entorno ejecutable reproducible | https://hub.docker.com/r/log2timeline/plaso |

## Comandos clave

| Comando | Propósito |
|---------|---------|
| `log2timeline.py --storage-file out.plaso <origen>` | Extraer eventos |
| `log2timeline.py --parsers <preset> ...` | Especificar parsers |
| `pinfo.py out.plaso` | Inspeccionar archivo de almacenamiento |
| `psort.py -o l2tcsv -w out.csv out.plaso "<filter>"` | Filtrar + exportar CSV |
| `psort.py -o json_line -w out.jsonl out.plaso` | Exportar JSONL |
| `psteal.py --source <img> -o l2tcsv -w out.csv` | Extraer + exportar en un paso |
| `timesketch_importer --host ... <archivo>` | Importar en Timesketch |

## Criterios de validación

- [ ] Archivo de almacenamiento `.plaso` producido desde la imagen origen
- [ ] pinfo confirma que los parsers esperados se ejecutaron y el conteo de eventos es no cero
- [ ] Línea de tiempo super exportada con normalización UTC y filtro en escala
- [ ] Timeline importada en un sketch de Timesketch e indexada
- [ ] Ventana sospechosa triajada con etiquetas/favoritos/búsquedas guardadas
- [ ] Indicadores anti-forenses (timestomping, limpieza de logs) verificados
- [ ] Hallazgos documentados con eventos corroborativos entre fuentes