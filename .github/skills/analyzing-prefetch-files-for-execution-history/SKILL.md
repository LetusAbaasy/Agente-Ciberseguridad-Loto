---
name: analizando-archivos-prefetch-para-historial-de-ejecucion
description: Analiza archivos Prefetch de Windows (versiones 17, 23, 26, 30) con herramientas como PECmd, WinPrefetchView o python-prefetch para determinar el historial de ejecución de programas, incluyendo conteos de ejecuciones, timestamps de ejecución y archivos/DLLs referenciados. Úsalo cuando se está construyendo una línea temporal de ejecución de programas en un sistema Windows, confirmando si un binario sospechoso fue ejecutado o correlacionando evidencia de ejecución con otros artefactos forenses durante una investigación.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forensics
- prefetch
- windows-artifacts
- execution-history
- timeline-analysis
- evidence-collection
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1059.001
- T1003.001
- T1021.002
- T1567.002
---
# Análisis de archivos Prefetch para historial de ejecución

## Cuándo usarlo
- Cuando se determina qué programas fueron ejecutados en un sistema Windows y cuándo
- durante investigaciones de malware para confirmar la ejecución de binarios sospechosos
- Para establecer una línea temporal del uso de aplicaciones durante un incidente
- Cuando se correlacionan ejecuciones de programas con otros artefactos forenses
- Para identificar herramientas anti-forenses o software no autorizado que fue ejecutado

## Requisitos previos
- Acceso al directorio de archivos Prefetch (C:\Windows\Prefetch\) de una imagen forense
- PECmd (Eric Zimmerman), WinPrefetchView, o python-prefetch parser
- Conocimiento del formato de archivo Prefetch (versiones 17, 23, 26, 30)
- Sistema Windows con Prefetch habilitado (predeterminado en sistemas cliente, deshabilitado en servidores)
- Conocimiento de las convenciones de nomenclatura de archivos Prefetch (APPNAME-HASH.pf)

## Flujo de trabajo

### Paso 1: Extrae archivos Prefetch de la imagen forense

```bash
# Mount the forensic image
mount -o ro,loop,offset=$((2048*512)) /cases/case-2024-001/images/evidence.dd /mnt/evidence

# Copy all prefetch files
mkdir -p /cases/case-2024-001/prefetch/
cp /mnt/evidence/Windows/Prefetch/*.pf /cases/case-2024-001/prefetch/

# Count and list prefetch files
ls -la /cases/case-2024-001/prefetch/ | wc -l
ls -la /cases/case-2024-001/prefetch/ | head -30

# Hash all prefetch files for integrity
sha256sum /cases/case-2024-001/prefetch/*.pf > /cases/case-2024-001/prefetch/pf_hashes.txt

# Note: Prefetch filename format is EXECUTABLE_NAME-XXXXXXXX.pf
# The hash (XXXXXXXX) is based on the executable path
# Same executable from different paths creates different prefetch files
```

### Paso 2: Analiza archivos Prefetch con PECmd

```bash
# Using Eric Zimmerman's PECmd (Windows or via Mono/Wine on Linux)
# Download from https://ericzimmerman.github.io/

# Parse a single prefetch file
PECmd.exe -f "C:\cases\prefetch\POWERSHELL.EXE-A]B2C3D4.pf"

# Parse all prefetch files and output to CSV
PECmd.exe -d "C:\cases\prefetch\" --csv "C:\cases\analysis\" --csvf prefetch_results.csv

# Parse with JSON output
PECmd.exe -d "C:\cases\prefetch\" --json "C:\cases\analysis\" --jsonf prefetch_results.json

# Output includes for each file:
# - Executable name and path
# - Run count
# - Last run time (up to 8 timestamps in Windows 10)
# - Files and directories referenced during execution
# - Volume information (serial number, creation date)
# - Prefetch file creation time
```

### Paso 3: Analiza con Python para análisis basado en Linux

```bash
pip install prefetch

python3 << 'PYEOF'
import os
import json
from datetime import datetime

# Parse prefetch files using python
import struct

def parse_prefetch(filepath):
    """Parse a Windows Prefetch file."""
    with open(filepath, 'rb') as f:
        data = f.read()

    # Check for MAM compressed format (Windows 10)
    if data[:4] == b'MAM\x04':
        import lznt1  # or use DecompressBuffer
        # Windows 10 prefetch files are compressed
        print(f"  [Compressed Win10 format - use PECmd for full parsing]")
        return None

    # Version 17 (XP), 23 (Vista/7), 26 (8.1), 30 (10)
    version = struct.unpack('<I', data[0:4])[0]
    signature = data[4:8]

    if signature != b'SCCA':
        print(f"  Invalid prefetch signature")
        return None

    file_size = struct.unpack('<I', data[8:12])[0]
    exec_name = data[16:76].decode('utf-16-le').strip('\x00')
    run_count = struct.unpack('<I', data[208:212])[0] if version >= 23 else struct.unpack('<I', data[144:148])[0]

    result = {
        'version': version,
        'executable': exec_name,
        'file_size': file_size,
        'run_count': run_count,
    }

    # Extract last execution timestamps
    if version == 23:  # Vista/7 - 1 timestamp
        ts = struct.unpack('<Q', data[128:136])[0]
        result['last_run'] = filetime_to_datetime(ts)
    elif version >= 26:  # Win8+ - up to 8 timestamps
        timestamps = []
        for i in range(8):
            ts = struct.unpack('<Q', data[128+i*8:136+i*8])[0]
            if ts > 0:
                timestamps.append(filetime_to_datetime(ts))
        result['last_run_times'] = timestamps

    return result

def filetime_to_datetime(ft):
    """Convert Windows FILETIME to datetime string."""
    if ft == 0:
        return None
    timestamp = (ft - 116444736000000000) / 10000000
    try:
        return datetime.utcfromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S UTC')
    except (OSError, ValueError):
        return None

# Process all prefetch files
prefetch_dir = '/cases/case-2024-001/prefetch/'
results = []

for filename in sorted(os.listdir(prefetch_dir)):
    if filename.lower().endswith('.pf'):
        filepath = os.path.join(prefetch_dir, filename)
        print(f"\n=== {filename} ===")
        result = parse_prefetch(filepath)
        if result:
            print(f"  Executable: {result['executable']}")
            print(f"  Run Count:  {result['run_count']}")
            if 'last_run' in result:
                print(f"  Last Run:   {result['last_run']}")
            elif 'last_run_times' in result:
                for i, ts in enumerate(result['last_run_times']):
                    print(f"  Run Time {i+1}: {ts}")
            results.append(result)

# Save results
with open('/cases/case-2024-001/analysis/prefetch_analysis.json', 'w') as f:
    json.dump(results, f, indent=2)
PYEOF
```

### Paso 4: Identifica evidencia de ejecución sospechosa

```bash
# Search for known malicious tool names in prefetch
ls /cases/case-2024-001/prefetch/ | grep -iE \
   '(MIMIKATZ|PSEXEC|WMIC|COBALT|BEACON|PWDUMP|PROCDUMP|LAZAGNE|RUBEUS|BLOODHOUND|SHARPHOUND|CERTUTIL|BITSADMIN)'

# Search for script interpreters (potential malicious execution)
ls /cases/case-2024-001/prefetch/ | grep -iE \
   '(POWERSHELL|CMD\.EXE|WSCRIPT|CSCRIPT|MSHTA|REGSVR32|RUNDLL32|MSIEXEC)'

# Search for remote access tools
ls /cases/case-2024-001/prefetch/ | grep -iE \
   '(TEAMVIEWER|ANYDESK|LOGMEIN|VNC|SPLASHTOP|SCREENCONNECT|AMMYY)'

# Search for data exfiltration tools
ls /cases/case-2024-001/prefetch/ | grep -iE \
   '(RAR|7Z|ZIP|RCLONE|MEGA|DROPBOX|ONEDRIVE|GDRIVE|FTP|CURL|WGET)'

# Find recently created prefetch files (newest executables run)
ls -lt /cases/case-2024-001/prefetch/ | head -20

# Cross-reference with Shimcache and Amcache for confirmation
# Prefetch existence = program was executed at least once
```

### Paso 5: Construye línea temporal de ejecución

```bash
# Create timeline from prefetch data
python3 << 'PYEOF'
import json
import csv

with open('/cases/case-2024-001/analysis/prefetch_analysis.json') as f:
    data = json.load(f)

timeline = []
for entry in data:
    if 'last_run_times' in entry:
        for ts in entry['last_run_times']:
            if ts:
                timeline.append({
                    'timestamp': ts,
                    'executable': entry['executable'],
                    'run_count': entry['run_count'],
                    'source': 'Prefetch'
                })
    elif 'last_run' in entry and entry['last_run']:
        timeline.append({
            'timestamp': entry['last_run'],
            'executable': entry['executable'],
            'run_count': entry['run_count'],
            'source': 'Prefetch'
        })

# Sort chronologically
timeline.sort(key=lambda x: x['timestamp'])

# Write timeline CSV
with open('/cases/case-2024-001/analysis/execution_timeline.csv', 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=['timestamp', 'executable', 'run_count', 'source'])
    writer.writeheader()
    writer.writerows(timeline)

# Print suspicious time window
for entry in timeline:
    if '2024-01-15' in entry['timestamp'] or '2024-01-16' in entry['timestamp']:
        print(f"  {entry['timestamp']} | {entry['executable']} (x{entry['run_count']})")
PYEOF
```

## Conceptos clave

| Concepto | Descripción |
|---------|-------------|
| Prefetch | Optimización de rendimiento de Windows que pre-carga datos de aplicaciones y registra su ejecución |
| Firma SCCA | Bytes mágicos que identifican un archivo Prefetch válido |
| Hash de ruta | Hash CRC basado en la ruta del ejecutable, forma parte del nombre .pf |
| Conteo de ejecuciones | Número de veces que el ejecutable ha sido lanzado (puede saturarse) |
| Timestamps de última ejecución | Windows 8+ almacena hasta los 8 últimos timestamps de ejecución |
| Archivos referenciados | Lista de archivos y directorios accedidos durante los primeros 10 segundos de ejecución |
| Información del volumen | Número serial del disco y fecha de creación que identifican la fuente del volumen |
| Compresión MAM | Archivos Prefetch de Windows 10 usan compresión MAM4, requiriendo descompresión antes del análisis |

## Herramientas & sistemas

| Herramienta | Propósito |
|------|---------|
| PECmd | Analizador de archivos Prefetch de Eric Zimmerman con salida CSV/JSON |
| WinPrefetchView | Herramienta GUI de NirSoft para visualizar archivos Prefetch |
| python-prefetch | Biblioteca Python para analizar archivos Prefetch |
| Calculador de Hash Prefetch | Herramienta para calcular el hash esperado de rutas de ejecutables |
| KAPE | Recolección automatizada de artefactos, incluyendo Prefetch |
| Autopsy | Plataforma forense con módulo de análisis de Prefetch |
| Plaso/log2timeline | Herramienta super-timeline que incluye analizador de Prefetch |
| Velociraptor | Agente de endpoint con recolección y análisis de artefactos Prefetch |

## Escenarios comunes

**Escenario 1: Confirmación de ejecución de malware**
Busca el directorio Prefetch por el nombre del ejecutable malicioso, confirma la ejecución mediante la existencia del archivo Prefetch, extrae el conteo de ejecuciones y el último timestamp de ejecución, identifica los DLLs referenciados para comprender el comportamiento del malware, correlaciona con entradas de registro autorun.

**Escenario 2: Línea temporal de uso de herramientas atacantes**
Identifica archivos Prefetch relacionados con PsExec, Mimikatz, BloodHound y otras herramientas atacantes, construye una línea temporal cronológica de ejecución de estas herramientas, determina la secuencia del ataque (reconocimiento, robo de credenciales, movimiento lateral), coincide los timestamps con registros de conexiones de red.

**Escenario 3: Datos de staging y exfiltración**
Busca entradas Prefetch relacionadas con herramientas de compresión (7z, WinRAR, zip), identifica ejecuciones de utilidades de transferencia de archivos (rclone, clientes FTP), verifica la ejecución de clientes de almacenamiento en la nube, establece la línea temporal cuando ocurrieron el staging y la transferencia de datos.

**Escenario 4: Detección de anti-forenses**
Verifica la ejecución de herramientas conocidas como anti-forenses (CCleaner, Eraser, SDelete), identifica si el directorio Prefetch fue recientemente limpiado (menos archivos que se esperaría en un sistema activo), anota los timestamps de ejecución de herramientas anti-forenses en relación con otras evidencias.

## Formato de salida

```
Prefetch Analysis Summary:
  System: Windows 10 Pro (Build 19041)
  Prefetch Files: 234
  Analysis Period: All available execution history

  Execution Statistics:
    Total unique executables: 234
    First execution: 2023-06-15 (system install)
    Latest execution: 2024-01-18 23:45 UTC

  Suspicious Executions:
    MIMIKATZ.EXE-5F2A3B1C.pf
      Run Count: 3 | Last: 2024-01-16 02:30:15 UTC
    PSEXEC.EXE-AD70946C.pf
      Run Count: 7 | Last: 2024-01-16 02:45:30 UTC
    RCLONE.EXE-1F3E5A2B.pf
      Run Count: 2 | Last: 2024-01-17 03:15:00 UTC
    POWERSHELL.EXE-022A1004.pf
      Run Count: 145 | Last: 2024-01-18 14:00:00 UTC

  Attack Timeline (from Prefetch):
    2024-01-15 14:32 - POWERSHELL.EXE (initial access)
    2024-01-16 02:30 - MIMIKATZ.EXE (credential theft)
    2024-01-16 02:45 - PSEXEC.EXE (lateral movement)
    2024-01-17 03:15 - RCLONE.EXE (data exfiltration)

  Report: /cases/case-2024-001/analysis/execution_timeline.csv
```