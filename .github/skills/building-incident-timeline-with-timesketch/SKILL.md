---`r`n---
name: building-incident-timeline-with-timesketch
description: Construye cronologías forenses colaborativas utilizando Timesketch para ingestar, normalizar y analizar datos de eventos multi-fuentes (incluyendo salida de Plaso) con el fin de reconstruir cadenas de ataques e investigaciones documentadas. Úsalo al reconstruir la secuencia de eventos durante una investigación de incidentes o cuando varios analistas necesiten etiquetar, anotar y buscar conjuntamente una cronología compartida de DFIR.
domain: cybersecurity
subdomain: incident-response
tags:
- timesketch
- timeline-analysis
- forensic-timeline
- plaso
- dfir
- incident-investigation
- collaborative-forensics
mitre_attack:
- T1059.001
- T1021.002
- T1547.001
- T1053.005
- T1070.006
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---`r`n# Construcción de Cronología de Incidente con Timesketch

## Visión General

Timesketch es una herramienta de análisis colaborativo forense de cronologías, desarrollada por Google, que permite a los equipos de seguridad visualizar y analizar datos cronológicos provenientes de múltiples fuentes durante investigaciones de incidentes. Ingesta registros y artefactos desde endpoints, servidores y servicios en la nube, los normaliza en una cronología unificable y buscable, y proporciona capacidades avanzadas de análisis incluyendo analizadores integrados, etiquetado, anotaciones en esquemas y construcción de historias. Timesketch se integra con Plaso (log2timeline) para el parsing de artefactos y admite la ingestión directa de archivos CSV/JSONL para construir cronologías rápidamente durante incidentes activos.

## Cuándo Usar

- Cuando se implemente o configure la capacidad de construcción de cronología de incidente con Timesketch en su entorno
- Cuando se establezcan controles de seguridad alineados a requisitos de cumplimiento
- Cuando se construya o mejore la arquitectura de seguridad para este dominio
- Cuando se realicen evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Familiaridad con conceptos y herramientas de respuesta a incidentes
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Arquitectura y Componentes

### Componentes Principales
- **Servidor Timesketch**: Aplicación web con API REST para gestión de cronologías
- **OpenSearch/Elasticsearch**: Motor de almacenamiento y búsqueda en segundo plano para eventos de cronología
- **PostgreSQL**: Almacenamiento de metadatos para esquemas, historias y datos de usuarios
- **Redis**: Gestión de colas de tareas para procesamiento asíncrono
- **Trabajadores Celery**: Procesamiento asíncrono de subidas de cronologías y analizadores

### Flujo de Datos
```
Evidence Sources --> Plaso/log2timeline --> Plaso storage file (.plaso)
     |                                           |
     v                                           v
  CSV/JSONL --> Timesketch Importer --> OpenSearch Index
                                           |
                                           v
                                    Timesketch Web UI
                                    (Search, Analyze, Story)
```

## Despliegue

### Despliegue con Docker (Recomendado)
```bash
# Clone Timesketch repository
git clone https://github.com/google/timesketch.git
cd timesketch

# Run deployment helper script
cd docker
sudo docker compose up -d

# Default access: https://localhost:443
# Admin credentials generated during first run
```

### Requisitos del Sistema
- Mínimo 8 GB de RAM (16+ GB recomendados para investigaciones grandes)
- Mínimo 4 núcleos de CPU
- Almacenamiento SSD para índices de OpenSearch
- Docker y Docker Compose instalados

## Métodos de Ingestión de Datos

### Método 1: Integración con Plaso (Comprehensivo)
```bash
# Process disk image with log2timeline
log2timeline.py --storage-file evidence.plaso /path/to/disk/image

# Process Windows event logs
log2timeline.py --parsers winevtx --storage-file windows_events.plaso /path/to/evtx/

# Process multiple evidence sources
log2timeline.py --parsers "winevtx,prefetch,amcache,shimcache,userassist" \
  --storage-file full_analysis.plaso /path/to/mounted/image/

# Import Plaso file into Timesketch
timesketch_importer -s "Case-2025-001" -t "Endpoint-WKS01" evidence.plaso
```

### Método 2: Importación CSV (Ingesta Rápida)
```csv
message,datetime,timestamp_desc,source,hostname
"User login detected","2025-01-15T08:30:00Z","Event Recorded","Security Log","DC01"
"PowerShell execution","2025-01-15T08:31:15Z","Event Recorded","PowerShell","WKS042"
```

```bash
# Import CSV directly
timesketch_importer -s "Case-2025-001" -t "Quick-Triage" events.csv
```

### Método 3: Importación JSONL (Datos Estructurados)
```json
{"message": "Suspicious logon from 10.1.2.3", "datetime": "2025-01-15T08:30:00Z", "timestamp_desc": "Event Recorded", "source_short": "Security", "hostname": "DC01"}
```

### Método 4: Integración con Reglas Sigma
```bash
# Upload Sigma rules for automated detection
timesketch_importer --sigma-rules /path/to/sigma/rules/
```

## Flujo de Análisis

### Paso 1: Crear Esquema de Investigación
```
1. Log into Timesketch web interface
2. Create new sketch (investigation case)
3. Add relevant timelines to the sketch
4. Set sketch description and tags
```

### Paso 2: Ejecutar Analizadores Integrados
Timesketch incluye analizadores que automáticamente identifican:
- **Analizador de Búsquedas del Navegador**: Extrae consultas de búsqueda desde el historial del navegador
- **Analizador de Cadena de Eventos**: Enlaza eventos relacionados (descarga -> ejecución)
- **Analizador de Dominios**: Extrae y categoriza nombres de dominio
- **Analizador de Extracción de Características**: Identifica IPs, URLs, hashes
- **Analizador de Ubicación Geográfica**: Mapea eventos a ubicaciones geográficas
- **Analizador de Similaridad**: Encuentra eventos similares entre cronologías
- **Analizador Sigma**: Coincide eventos con reglas de detección Sigma
- **Analizador de Cuentas**: Identifica patrones de actividad de cuentas de usuario
- **Etiquetador**: Aplica etiquetas basadas en reglas predefinidas

### Paso 3: Búsqueda y Filtrado
```
# Search examples in Timesketch query language

# Find all events related to specific user
source_short:Security AND message:"john.admin"

# Find PowerShell execution events
data_type:"windows:evtx:record" AND event_identifier:4104

# Find lateral movement indicators
source_short:Security AND event_identifier:4624 AND xml_string:"LogonType\">3"

# Find events within specific time range
datetime:[2025-01-15T00:00:00 TO 2025-01-15T23:59:59]

# Find file creation events
data_type:"fs:stat" AND timestamp_desc:"Creation Time"

# Search with tags
tag:"suspicious" OR tag:"lateral_movement"
```

### Paso 4: Construir Historia de Investigación
```
1. Create new story within the sketch
2. Add search views that support each finding
3. Annotate key events with investigator notes
4. Link events to MITRE ATT&CK techniques
5. Document the attack narrative chronologically
6. Export story for inclusion in incident report
```

## Funciones Avanzadas

### Investigación Colaborativa
- Varios analistas trabajan simultáneamente en el mismo esquema
- Comentarios y anotaciones persisten sobre eventos
- Búsquedas guardadas compartidas entre el equipo
- Historias de investigación documentan hallazgos en contexto

### Automatización con API
```python
from timesketch_api_client import config
from timesketch_api_client import client as ts_client

# Connect to Timesketch
ts = ts_client.TimesketchApi(
    host_uri="https://timesketch.local",
    username="analyst",
    password="password"
)

# Get sketch
sketch = ts.get_sketch(1)

# Search events
search = sketch.explore(
    query_string='event_identifier:4624 AND LogonType:3',
    return_fields='datetime,message,hostname,source_short'
)

# Add tags to events
for event in search.get('objects', []):
    sketch.tag_event(event['_id'], ['lateral_movement'])
```

### Integración con Dissect
```bash
# Use Dissect for faster artifact parsing (alternative to Plaso)
target-query -f timesketch://timesketch.local/case-001 \
  targets/hostname/ -q "windows.evtx" --limit 0
```

## Fuentes de Datos Clave para Construcción de Cronología

| Fuente | Analizador | Valor de Evidencia |
|--------|------------|-------------------|
| Registros de Eventos Windows (.evtx) | winevtx | Autenticación, ejecución de procesos, servicios |
| Archivos Prefetch | prefetch | Historial de ejecución de programas |
| MFT ($MFT) | mft | Actividad del sistema de archivos |
| Hive del Registro | winreg | Configuración del sistema, persistencia |
| Historial del Navegador | chrome/firefox | Actividad web, descargas |
| Syslog | syslog | Eventos Linux/dispositivos de red |
| Registros CloudTrail | jsonl | Actividad API de AWS |
| Registros de Actividades de Azure | jsonl | Operaciones de recursos de Azure |
| Registros de Firewall | csv/jsonl | Conexiones de red |
| Registros de Proxy | csv/jsonl | Tráfico HTTP/HTTPS |

## Mapeo a MITRE ATT&CK

| Técnica | Indicadores en Cronología |
|---------|--------------------------|
| Acceso Inicial (TA0001) | Primer evento malicioso, recepción de correo phishing |
| Ejecución (T1059) | Eventos PowerShell/CMD, creación de procesos |
| Persistencia (TA0003) | Modificaciones del registro, tareas programadas, servicios |
| Movimiento Lateral (TA0008) | Inicios remotos, conexiones SMB, sesiones RDP |
| Exfiltración (TA0010) | Transferencias de datos grandes, subidas a almacenamiento en la nube |

## Referencias

- [Documentación Oficial de Timesketch](https://timesketch.org/)
- [Repositorio GitHub de Timesketch](https://github.com/google/timesketch)
- [Recursos de CISA sobre Timesketch](https://www.cisa.gov/resources-tools/services/timesketch)
- [Hunt and Hackett: Forensics escalables con Dissect y Timesketch](https://www.huntandhackett.com/blog/scalable-forensics-timeline-analysis-using-dissect-and-timesketch)
- [Documentación de Plaso (log2timeline)](https://plaso.readthedocs.io/)