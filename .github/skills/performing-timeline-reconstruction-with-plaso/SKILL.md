---
name: reconstruccion-de-linea-de-tiempo-con-plaso
description: >-
  Construye superlíneas de tiempo forenses integrales utilizando Plaso (log2timeline y
  psort) para correlacionar eventos entre metadatos del sistema de archivos, registros de eventos,
  historial del navegador y artefactos del registro en una vista cronológica unificada. Úsese
  durante investigaciones forenses complejas que necesiten correlación de eventos entre múltiples
  fuentes, o cuando el análisis estándar de registros sea insuficiente para establecer la secuencia
  de actividades para el informe de hallazgos.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forense
- analisis-linea-tiempo
- plaso
- log2timeline
- super-timeline
- correlacion-eventos
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1005
- T1074
- T1119
- T1070
- T1059
---

# Realización de reconstrucción de línea de tiempo con Plaso

## Cuándo usar
- Al construir una línea de tiempo forense integral a partir de múltiples fuentes de evidencia
- Para correlacionar eventos entre metadatos del sistema de archivos, registros de eventos, historial de navegación y registro
- Durante investigaciones complejas que requieran reconstrucción cronológica de actividades
- Cuando el análisis estándar de registros sea insuficiente para establecer la secuencia de eventos
- Para presentar hallazgos de investigación en un formato visual y cronológico

## Requisitos previos
- Plaso (log2timeline/psort) instalado en la estación de trabajo forense
- Imagen(es) forense(s) de disco en formato raw (dd), E01 o VMDK
- Espacio de almacenamiento suficiente para la salida de Plaso (puede ser 10x+ el tamaño de la imagen)
- Mínimo 8 GB de RAM (se recomiendan 16 GB+ para imágenes grandes)
- Timeline Explorer (Eric Zimmerman) o Timesketch para visualización
- Comprensión de los tipos de marcas de tiempo (MACB: Modified, Accessed, Changed, Born)

## Flujo de trabajo

### Paso 1: Instalar Plaso y preparar el entorno

```bash
# Install Plaso on Ubuntu/Debian
sudo add-apt-repository ppa:gift/stable
sudo apt-get update
sudo apt-get install plaso-tools

# Or install via pip
pip install plaso

# Or use Docker (recommended for dependency isolation)
docker pull log2timeline/plaso

# Verify installation
log2timeline.py --version
psort.py --version

# Create output directory
mkdir -p /cases/case-2024-001/timeline/

# Verify the forensic image
img_stat /cases/case-2024-001/images/evidence.dd
```

### Paso 2: Generar el archivo de almacenamiento de Plaso con log2timeline

```bash
# Basic processing of a disk image (all parsers)
log2timeline.py \
   --storage-file /cases/case-2024-001/timeline/evidence.plaso \
   /cases/case-2024-001/images/evidence.dd

# Process with specific parsers for faster targeted analysis
log2timeline.py \
   --parsers "winevtx,prefetch,mft,usnjrnl,lnk,recycle_bin,chrome_history,firefox_history,winreg" \
   --storage-file /cases/case-2024-001/timeline/evidence.plaso \
   /cases/case-2024-001/images/evidence.dd

# Process with a filter file to focus on specific paths
cat << 'EOF' > /cases/case-2024-001/timeline/filter.txt
/Windows/System32/winevt/Logs
/Windows/Prefetch
/Users/*/NTUSER.DAT
/Users/*/AppData/Local/Google/Chrome
/Users/*/AppData/Roaming/Mozilla/Firefox
/$MFT
/$UsnJrnl:$J
/Windows/System32/config
EOF

log2timeline.py \
   --filter-file /cases/case-2024-001/timeline/filter.txt \
   --storage-file /cases/case-2024-001/timeline/evidence.plaso \
   /cases/case-2024-001/images/evidence.dd

# Using Docker
docker run --rm -v /cases:/cases log2timeline/plaso log2timeline \
   --storage-file /cases/case-2024-001/timeline/evidence.plaso \
   /cases/case-2024-001/images/evidence.dd

# Process multiple evidence sources into one timeline
log2timeline.py \
   --storage-file /cases/case-2024-001/timeline/combined.plaso \
   /cases/case-2024-001/images/workstation.dd

log2timeline.py \
   --storage-file /cases/case-2024-001/timeline/combined.plaso \
   /cases/case-2024-001/images/server.dd
```

### Paso 3: Filtrar y exportar la línea de tiempo con psort

```bash
# Export full timeline to CSV (super-timeline format)
psort.py \
   -o l2tcsv \
   -w /cases/case-2024-001/timeline/full_timeline.csv \
   /cases/case-2024-001/timeline/evidence.plaso

# Export with date range filter (focus on incident window)
psort.py \
   -o l2tcsv \
   -w /cases/case-2024-001/timeline/incident_window.csv \
   /cases/case-2024-001/timeline/evidence.plaso \
   "date > '2024-01-15 00:00:00' AND date < '2024-01-20 23:59:59'"

# Export in JSON Lines format (for ingestion into SIEM/Timesketch)
psort.py \
   -o json_line \
   -w /cases/case-2024-001/timeline/timeline.jsonl \
   /cases/case-2024-001/timeline/evidence.plaso

# Export with specific source type filters
psort.py \
   -o l2tcsv \
   -w /cases/case-2024-001/timeline/registry_events.csv \
   /cases/case-2024-001/timeline/evidence.plaso \
   "source_short == 'REG'"

psort.py \
   -o l2tcsv \
   -w /cases/case-2024-001/timeline/evtx_events.csv \
   /cases/case-2024-001/timeline/evidence.plaso \
   "source_short == 'EVT'"

# Export for Timeline Explorer (dynamic CSV)
psort.py \
   -o dynamic \
   -w /cases/case-2024-001/timeline/timeline_explorer.csv \
   /cases/case-2024-001/timeline/evidence.plaso
```

### Paso 4: Analizar la línea de tiempo con Timesketch

```bash
# Install Timesketch (Docker deployment)
git clone https://github.com/google/timesketch.git
cd timesketch
docker compose up -d

# Import Plaso file into Timesketch via CLI
timesketch_importer \
   --host http://localhost:5000 \
   --username analyst \
   --password password \
   --sketch_id 1 \
   --timeline_name "Case 2024-001 Workstation" \
   /cases/case-2024-001/timeline/evidence.plaso

# Alternatively, import JSONL
timesketch_importer \
   --host http://localhost:5000 \
   --username analyst \
   --password password \
   --sketch_id 1 \
   --timeline_name "Case 2024-001" \
   /cases/case-2024-001/timeline/timeline.jsonl

# In Timesketch web UI:
# 1. Search for events: "data_type:windows:evtx:record AND event_identifier:4624"
# 2. Apply Sigma analyzers for automated detection
# 3. Star/tag important events
# 4. Create stories documenting the investigation narrative
# 5. Share with team members
```

### Paso 5: Realizar análisis dirigido de la línea de tiempo

```bash
# Analyze specific time periods around known events
python3 << 'PYEOF'
import csv
from collections import defaultdict
from datetime import datetime

# Load incident window timeline
events_by_hour = defaultdict(list)
source_counts = defaultdict(int)

with open('/cases/case-2024-001/timeline/incident_window.csv', 'r', errors='ignore') as f:
    reader = csv.DictReader(f)
    total = 0
    for row in reader:
        total += 1
        timestamp = row.get('datetime', row.get('date', ''))
        source = row.get('source_short', row.get('source', 'Unknown'))
        description = row.get('message', row.get('desc', ''))

        source_counts[source] += 1

        # Group by hour for activity patterns
        try:
            dt = datetime.strptime(timestamp[:19], '%Y-%m-%dT%H:%M:%S')
            hour_key = dt.strftime('%Y-%m-%d %H:00')
            events_by_hour[hour_key].append({
                'time': timestamp,
                'source': source,
                'description': description[:200]
            })
        except (ValueError, TypeError):
            pass

print(f"Total events in incident window: {total}\n")

print("=== EVENTS BY SOURCE TYPE ===")
for source, count in sorted(source_counts.items(), key=lambda x: x[1], reverse=True):
    print(f"  {source}: {count}")

print("\n=== ACTIVITY BY HOUR ===")
for hour in sorted(events_by_hour.keys()):
    count = len(events_by_hour[hour])
    bar = '#' * min(count // 10, 50)
    print(f"  {hour}: {count:>6} events {bar}")

# Find hours with unusual activity spikes
avg = total / max(len(events_by_hour), 1)
print(f"\n=== ANOMALOUS HOURS (>{avg*3:.0f} events) ===")
for hour in sorted(events_by_hour.keys()):
    if len(events_by_hour[hour]) > avg * 3:
        print(f"  {hour}: {len(events_by_hour[hour])} events (SPIKE)")
PYEOF
```

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| Superlínea de tiempo | Vista cronológica unificada que combina todas las marcas de tiempo de artefactos de múltiples fuentes |
| Marcas de tiempo MACB | Modified, Accessed, Changed (metadatos), Born (creación) — cuatro tipos clave de marcas de tiempo de archivo |
| Archivo de almacenamiento Plaso | Formato intermedio basado en SQLite que almacena eventos analizados antes de exportarlos |
| L2T CSV | Formato CSV de Log2timeline con columnas estandarizadas para eventos de línea de tiempo |
| Parser | Módulo de Plaso que extrae marcas de tiempo de un tipo de artefacto específico (por ejemplo, winevtx, prefetch) |
| Psort | Herramienta de ordenamiento y filtrado de Plaso para posprocesar archivos de almacenamiento |
| Timesketch | Plataforma colaborativa de código abierto de Google para análisis de líneas de tiempo |
| Puntos pivote | Marcas de tiempo conocidas (por ejemplo, ejecución de malware) utilizadas para enfocar el alcance de la investigación |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| log2timeline (Plaso) | Motor principal de generación de líneas de tiempo que analiza más de 100 tipos de artefactos |
| psort | Utilidad de filtrado, ordenamiento y exportación de salidas de Plaso |
| Timesketch | Plataforma web colaborativa de análisis de líneas de tiempo forenses |
| Timeline Explorer | Interfaz gráfica para Windows de Eric Zimmerman para análisis de líneas de tiempo CSV |
| KAPE | Recolección automatizada de triaje que alimenta el procesamiento en Plaso |
| mactime (TSK) | Generación más simple de líneas de tiempo a partir de bodyfiles de Sleuth Kit |
| Excel/Sheets | Revisión manual de líneas de tiempo para conjuntos de datos pequeños filtrados |
| Elastic/Kibana | Plataforma alternativa de visualización para datos de línea de tiempo en JSONL |

## Escenarios comunes

**Escenario 1: Reconstrucción de ataque de ransomware**
Procesar la imagen completa del disco con Plaso, filtrar a la semana previa al descubrimiento del cifrado, identificar el vector de acceso inicial mediante historial del navegador y registros de eventos, rastrear escalada de privilegios en el registro y Prefetch, mapear el movimiento lateral a partir de eventos de inicio de sesión de red y precisar el inicio del cifrado con marcas de tiempo MFT que muestran modificaciones masivas de archivos.

**Escenario 2: Investigación de robo de datos**
Crear una superlínea de tiempo de la estación de trabajo del sospechoso, filtrar eventos de conexión de dispositivos USB, marcas de tiempo de acceso a archivos y actividad del navegador en almacenamiento en la nube, construir una narrativa que muestre preparación, compresión y exfiltración de datos, y presentar la línea de tiempo al equipo legal con puntos de evidencia etiquetados.

**Escenario 3: Análisis de brecha en múltiples sistemas**
Procesar imágenes de disco de todos los sistemas afectados en un solo archivo de almacenamiento de Plaso, importar en Timesketch para análisis colaborativo, buscar patrones de movimiento lateral entre líneas de tiempo, identificar el sistema paciente cero y el vector de compromiso inicial, y mapear toda la cadena de ataque en el entorno.

**Escenario 4: Actividad de amenaza interna fuera de horario**
Filtrar la línea de tiempo únicamente a horarios no laborales, identificar patrones de acceso a archivos fuera del horario normal, correlacionar con eventos de autenticación (acceso con credencial física, inicio de sesión VPN), buscar acceso a directorios sensibles durante esos períodos y armar un paquete de evidencia para RR. HH. y legal.

## Formato de salida

```
Timeline Reconstruction Summary:
  Evidence Sources:
    Disk Image: evidence.dd (500 GB, NTFS)
    Plaso Storage: evidence.plaso (2.3 GB)

  Processing Statistics:
    Total events extracted: 4,567,890
    Parsers used: 45 (winevtx, prefetch, mft, usnjrnl, lnk, chrome, firefox, winreg, ...)
    Processing time: 3h 45m

  Incident Window (2024-01-15 to 2024-01-20):
    Events in window: 234,567
    Event Sources:
      MFT:          89,234
      Event Logs:   45,678
      USN Journal:  56,789
      Registry:     23,456
      Prefetch:     1,234
      Browser:      5,678
      LNK Files:    2,345
      Other:        10,153

  Key Timeline Events:
    2024-01-15 14:32 - Phishing email opened (browser)
    2024-01-15 14:33 - Malicious document downloaded
    2024-01-15 14:35 - PowerShell executed (Prefetch + Event Log)
    2024-01-15 14:36 - C2 connection established (Registry + Event Log)
    2024-01-16 02:30 - Mimikatz execution (Prefetch)
    2024-01-16 02:45 - Lateral movement to DC (Event Log)
    2024-01-17 03:00 - Data exfiltration (MFT + USN Journal)
    2024-01-18 03:00 - Log clearing (Event Log)

  Exported Files:
    Full Timeline:     /timeline/full_timeline.csv (4.5M rows)
    Incident Window:   /timeline/incident_window.csv (234K rows)
    Timesketch Import: /timeline/timeline.jsonl
```
