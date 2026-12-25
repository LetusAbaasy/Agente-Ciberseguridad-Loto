---
name: analizando-espacio-slack-y-artefactos-del-sistema-de-archivos
description: Examine el espacio de slack NTFS, entradas de la tabla maestra de archivos (MFT), el diario de cambios USN y flujos alternativos de datos (ADS) para recuperar datos ocultos o residuales, reconstruir metadatos de archivos eliminados y reconstruir actividad de cambio del sistema de archivos mediante registros USN. Úsalo durante un análisis forense profundo de una imagen NTFS cuando la recuperación estándar de archivos es insuficiente, como para la búsqueda de datos ocultos en ADS.
domain: ciberseguridad
subdomain: forensica-digital
tags:
- forensica
- espacio-slack
- ntfs
- mft
- diario-usn
- flujos-alternativos-de-datos
- analisis-del-sistema-de-archivos
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1070.006
- T1564.004
- T1070.004
- T1005
- T1006
---
# Análisis del espacio slack y artefactos del sistema de archivos

## Cuándo usarlo
- Cuando se busca datos ocultos o residuales en el espacio slack del sistema de archivos
- Para analizar entradas de la tabla maestra de archivos (MFT) NTFS para metadatos de archivos eliminados
- Cuando se reconstruye actividad de archivos a partir del diario de cambios USN
- Para detectar flujos alternativos de datos (ADS) utilizados para ocultar datos o malware
- Durante un análisis forense profundo que requiere examinar más allá de la recuperación estándar de archivos

## Requisitos previos
- Imagen de disco forense con sistema de archivos NTFS
- Herramientas del Sleuth Kit (TSK): istat, icat, fls, blkls, blkstat
- MFTECmd (Eric Zimmerman) para el análisis de MFT
- MFTExplorer para análisis interactivo de MFT
- Conocimiento del sistema NTFS (MFT, $UsnJrnl, $LogFile, ADS)
- Python con analyzeMFT o biblioteca mft para parsing automatizado

## Flujo de trabajo

### Paso 1: Identificar y extraer artefactos del sistema de archivos NTFS

```bash
# Determine partition layout
mmls /cases/case-2024-001/images/evidence.dd

# Extract key NTFS system files
# $MFT - Master File Table
icat -o 2048 /cases/case-2024-001/images/evidence.dd 0 > /cases/case-2024-001/ntfs/MFT

# $UsnJrnl:$J - USN Change Journal
icat -o 2048 /cases/case-2024-001/images/evidence.dd 62-128 > /cases/case-2024-001/ntfs/UsnJrnl_J

# $LogFile - Transaction log
icat -o 2048 /cases/case-2024-001/images/evidence.dd 2 > /cases/case-2024-001/ntfs/LogFile

# Extract all slack space from the volume
blkls -s -o 2048 /cases/case-2024-001/images/evidence.dd > /cases/case-2024-001/ntfs/slack_space.raw

# Get file system information
fsstat -o 2048 /cases/case-2024-001/images/evidence.dd | tee /cases/case-2024-001/ntfs/fs_info.txt
```

### Paso 2: Analizar la tabla maestra de archivos (MFT)

```bash
# Parse MFT with MFTECmd (Eric Zimmerman)
MFTECmd.exe -f "C:\cases\ntfs\MFT" --csv "C:\cases\analysis\" --csvf mft_analysis.csv

# Parse with analyzeMFT (Python)
pip install analyzeMFT

analyzeMFT.py -f /cases/case-2024-001/ntfs/MFT \
   -o /cases/case-2024-001/analysis/mft_analysis.csv \
   -c

# Custom MFT analysis with Python
python3 << 'PYEOF'
from mft import PyMft
import csv

mft = PyMft(open('/cases/case-2024-001/ntfs/MFT', 'rb').read())

deleted_files = []
suspicious_files = []

for entry in mft.entries():
    if entry is None:
        continue

    filename = entry.get_filename()
    if filename is None:
        continue

    is_deleted = not entry.is_active()
    is_directory = entry.is_directory()
    created = entry.get_created_timestamp()
    modified = entry.get_modified_timestamp()
    mft_modified = entry.get_mft_modified_timestamp()
    size = entry.get_file_size()

    # Flag deleted files for recovery
    if is_deleted and not is_directory and size > 0:
        deleted_files.append({
            'filename': filename,
            'size': size,
            'created': str(created),
            'modified': str(modified),
            'entry_number': entry.entry_number
        })

    # Detect timestomping (MFT modified time != $SI modified time)
    si_modified = entry.get_si_modified_timestamp()
    fn_modified = entry.get_fn_modified_timestamp()
    if si_modified and fn_modified:
        if abs((si_modified - fn_modified).total_seconds()) > 86400:  # >1 day difference
            suspicious_files.append({
                'filename': filename,
                'si_modified': str(si_modified),
                'fn_modified': str(fn_modified),
                'delta': str(si_modified - fn_modified)
            })

print(f"=== DELETED FILES (recoverable metadata) ===")
print(f"Total: {len(deleted_files)}")
for f in deleted_files[:20]:
    print(f"  [{f['modified']}] {f['filename']} ({f['size']} bytes)")

print(f"\n=== POTENTIAL TIMESTOMPING ===")
print(f"Total suspicious: {len(suspicious_files)}")
for f in suspicious_files[:10]:
    print(f"  {f['filename']}: $SI={f['si_modified']}, $FN={f['fn_modified']} (delta: {f['delta']})")
PYEOF
```

### Paso 3: Analizar el espacio slack para datos ocultos

```bash
# Search slack space for strings
strings -a /cases/case-2024-001/ntfs/slack_space.raw > /cases/case-2024-001/analysis/slack_strings.txt

# Search for specific patterns in slack space
grep -iab "password\|secret\|confidential\|credit.card\|ssn" \
   /cases/case-2024-001/ntfs/slack_space.raw > /cases/case-2024-001/analysis/slack_keywords.txt

# Analyze individual file slack
python3 << 'PYEOF'
import struct

# File slack consists of:
# 1. RAM slack: bytes between file end and next sector boundary (filled with RAM content or zeros)
# 2. Drive slack: remaining sectors in the cluster after the last file sector

# Analyze slack for specific MFT entries
# Using Sleuth Kit to get file slack for a specific file
import subprocess

# Get file details
result = subprocess.run(
    ['istat', '-o', '2048', '/cases/case-2024-001/images/evidence.dd', '14523'],
    capture_output=True, text=True
)
print(result.stdout)

# The output shows data runs - the last cluster may contain slack data
# Calculate slack size: (allocated_size - file_size) bytes
PYEOF

# Search for file signatures in slack space (embedded files)
foremost -t jpg,pdf,zip -i /cases/case-2024-001/ntfs/slack_space.raw \
   -o /cases/case-2024-001/carved/slack_carved/

# Use bulk_extractor to find structured data in slack
bulk_extractor -o /cases/case-2024-001/analysis/bulk_extract/ \
   /cases/case-2024-001/ntfs/slack_space.raw
```

### Paso 4: Parsear el diario de cambios USN

```bash
# Parse USN Journal with MFTECmd
MFTECmd.exe -f "C:\cases\ntfs\UsnJrnl_J" --csv "C:\cases\analysis\" --csvf usn_journal.csv

# Python USN Journal parsing
pip install pyusn

python3 << 'PYEOF'
import struct
import csv
from datetime import datetime, timedelta

def parse_usn_record(data, offset):
    """Parse a single USN_RECORD_V2."""
    if offset + 8 > len(data):
        return None, offset

    record_len = struct.unpack_from('<I', data, offset)[0]
    if record_len < 56 or record_len > 65536 or offset + record_len > len(data):
        return None, offset + 8

    major_ver = struct.unpack_from('<H', data, offset + 4)[0]
    if major_ver != 2:
        return None, offset + record_len

    mft_ref = struct.unpack_from('<Q', data, offset + 8)[0] & 0xFFFFFFFFFFFF
    parent_ref = struct.unpack_from('<Q', data, offset + 16)[0] & 0xFFFFFFFFFFFF
    usn = struct.unpack_from('<Q', data, offset + 24)[0]
    timestamp = struct.unpack_from('<Q', data, offset + 32)[0]
    reason = struct.unpack_from('<I', data, offset + 40)[0]
    source_info = struct.unpack_from('<I', data, offset + 44)[0]
    security_id = struct.unpack_from('<I', data, offset + 48)[0]
    file_attrs = struct.unpack_from('<I', data, offset + 52)[0]
    filename_len = struct.unpack_from('<H', data, offset + 56)[0]
    filename_off = struct.unpack_from('<H', data, offset + 58)[0]

    name = data[offset + filename_off:offset + filename_off + filename_len].decode('utf-16-le', errors='ignore')

    # Convert Windows FILETIME to datetime
    ts = datetime(1601, 1, 1) + timedelta(microseconds=timestamp // 10)

    # Decode reason flags
    reasons = []
    reason_flags = {
        0x01: 'DATA_OVERWRITE', 0x02: 'DATA_EXTEND', 0x04: 'DATA_TRUNCATION',
        0x10: 'NAMED_DATA_OVERWRITE', 0x20: 'NAMED_DATA_EXTEND',
        0x100: 'FILE_CREATE', 0x200: 'FILE_DELETE', 0x400: 'EA_CHANGE',
        0x800: 'SECURITY_CHANGE', 0x1000: 'RENAME_OLD_NAME', 0x2000: 'RENAME_NEW_NAME',
        0x4000: 'INDEXABLE_CHANGE', 0x8000: 'BASIC_INFO_CHANGE',
        0x10000: 'HARD_LINK_CHANGE', 0x20000: 'COMPRESSION_CHANGE',
        0x40000: 'ENCRYPTION_CHANGE', 0x80000: 'OBJECT_ID_CHANGE',
        0x100000: 'REPARSE_POINT_CHANGE', 0x200000: 'STREAM_CHANGE',
        0x80000000: 'CLOSE'
    }
    for flag, desc in reason_flags.items():
        if reason & flag:
            reasons.append(desc)

    record = {
        'timestamp': ts.strftime('%Y-%m-%d %H:%M:%S'),
        'filename': name,
        'mft_entry': mft_ref,
        'parent_entry': parent_ref,
        'reasons': '|'.join(reasons),
        'usn': usn
    }

    return record, offset + record_len

# Parse the journal
with open('/cases/case-2024-001/ntfs/UsnJrnl_J', 'rb') as f:
    data = f.read()

records = []
offset = 0
while offset < len(data) - 8:
    record, offset = parse_usn_record(data, offset)
    if record:
        records.append(record)
    else:
        offset += 8  # Skip zeros

# Filter for deletion events
deletions = [r for r in records if 'FILE_DELETE' in r['reasons']]
creations = [r for r in records if 'FILE_CREATE' in r['reasons']]
renames = [r for r in records if 'RENAME_NEW_NAME' in r['reasons']]

print(f"Total USN records: {len(records)}")
print(f"File creations: {len(creations)}")
print(f"File deletions: {len(deletions)}")
print(f"File renames: {len(renames)}")

print("\n=== RECENT DELETIONS ===")
for r in deletions[-20:]:
    print(f"  [{r['timestamp']}] DELETED: {r['filename']} (MFT#{r['mft_entry']})")

# Write full journal to CSV
with open('/cases/case-2024-001/analysis/usn_journal.csv', 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=['timestamp', 'filename', 'mft_entry', 'parent_entry', 'reasons', 'usn'])
    writer.writeheader()
    writer.writerows(records)
PYEOF
```

### Paso 5: Detectar y analizar flujos alternativos de datos

```bash
# List all Alternate Data Streams in the image
find /mnt/evidence -exec getfattr -d {} \; 2>/dev/null | grep -i "ads\|zone\|stream"

# Using Sleuth Kit to find ADS
fls -r -o 2048 /cases/case-2024-001/images/evidence.dd | grep ":" | \
   tee /cases/case-2024-001/analysis/ads_list.txt

# Extract specific ADS content
# Format: icat image inode:ads_name
icat -o 2048 /cases/case-2024-001/images/evidence.dd 14523:hidden_stream \
   > /cases/case-2024-001/analysis/extracted_ads.bin

# Check Zone.Identifier streams (download origin tracking)
fls -r -o 2048 /cases/case-2024-001/images/evidence.dd | grep "Zone.Identifier" | \
   while read line; do
       inode=$(echo "$line" | awk '{print $2}' | tr -d ':')
       echo "=== $line ==="
       icat -o 2048 /cases/case-2024-001/images/evidence.dd "${inode}:Zone.Identifier" 2>/dev/null
       echo ""
   done > /cases/case-2024-001/analysis/zone_identifiers.txt

# Zone.Identifier content reveals:
# [ZoneTransfer]
# ZoneId=3          (3 = Internet, indicating file was downloaded)
# ReferrerUrl=https://malicious-site.com/payload.exe
# HostUrl=https://cdn.malicious-site.com/payload.exe
```

## Conceptos clave

| Concepto | Descripción |
|---------|-------------|
| Espacio de archivo | Espacio no utilizado entre el final del archivo y la frontera del cluster que contiene datos residuales |
| Espacio RAM | Porción del espacio slack desde el final del archivo hasta la frontera del sector (históricamente llenado con datos de RAM) |
| MFT ($MFT) | Tabla maestra de archivos - base de datos de metadatos NTFS con entradas para cada archivo |
| Diario USN ($UsnJrnl) | Diario de cambios que registra todas las modificaciones de archivos/directorios en NTFS |
| Flujos alternativos de datos | Característica NTFS que permite múltiples flujos de datos por archivo (almacenamiento oculto) |
| $STANDARD_INFORMATION | Atributo MFT con timestamps modificables por aplicaciones en modo usuario |
| $FILE_NAME | Atributo MFT con timestamps solo modificables por el kernel |
| Timestomping | Técnica anti-forense que modifica los timestamps de archivos para evitar la detección |

## Herramientas y sistemas

| Herramienta | Propósito |
|------|---------|
| MFTECmd | Analizador MFT y diario USN de Eric Zimmerman con salida CSV |
| MFTExplorer | Herramienta GUI interactiva para análisis de MFT |
| analyzeMFT | Analizador MFT en Python con salida CSV/JSON |
| El Sleuth Kit | Kit forense de sistemas de archivos (fls, icat, blkls, istat) |
| bulk_extractor | Extracción de características de datos bruto incluyendo espacio slack |
| NTFS Log Tracker | Herramienta para parsear registros de transacciones del $LogFile |
| streams.exe | Herramienta de Sysinternals para listar flujos alternativos de datos NTFS |
| Plaso | Herramienta super-timeline que analiza MFT y diario USN |

## Escenarios comunes

**Escenario 1: Detección de anti-forenses mediante timestomping**
Compara los timestamps $STANDARD_INFORMATION con los timestamps $FILE_NAME en las entradas MFT, marca archivos donde los timestamps $SI anteceden a los $FN (imposible en operación normal), identifica archivos timestomped como evidencia de manipulación deliberada, correlaciona con otras evidencias del cronograma.

**Escenario 2: Datos ocultos en flujos alternativos de datos**
Busca ADS adjuntos a archivos más allá de la zona estándar Zone.Identifier, extrae el contenido de los ADS para análisis, verifica si hay ejecutables o documentos ocultos almacenados en ADS, correlaciona la creación de ADS con el cronograma de actividad del usuario, documenta hallazgos como evidencia.

**Escenario 3: Reconstrucción de archivos eliminados a partir de MFT**
Parsea el MFT para entradas inactivas (eliminadas), extrae nombres de archivo, tamaños y timestamps de archivos eliminados, recupera el contenido del archivo mediante icat si los clusters de datos no han sido sobrescritos, construye una lista de evidencia de archivos eliminados, correlaciona con eventos de eliminación del diario USN.

**Escenario 4: Reconstrucción de actividad de archivos a partir del diario USN**
Parsea el diario de cambios USN para el período de investigación, identifica eventos de creación, modificación, renombre y eliminación de archivos, reconstruye la secuencia de operaciones de archivos, detecta evidencia de staging de datos (patrón crear, copiar, comprimir, eliminar), identifica borrado anti-forense de archivos.

## Formato de salida

```
File System Artifact Analysis:
  Volume: NTFS (Partition 2, 465 GB)
  Cluster Size: 4096 bytes

  MFT Analysis:
    Total Entries: 456,789
    Active Files: 234,567
    Deleted Entries: 12,345 (8,901 with recoverable metadata)
    Timestomped Files: 23 (SI/FN mismatch detected)

  USN Journal:
    Records Parsed: 2,345,678
    Date Range: 2024-01-01 to 2024-01-20
    File Creations: 45,678
    File Deletions: 23,456
    File Renames: 12,345

  Alternate Data Streams:
    Total ADS Found: 1,234
    Zone.Identifier: 890 (downloaded files)
    Custom/Suspicious ADS: 5 (hidden data detected)

  Slack Space:
    Total Slack: 12.3 GB
    Keyword Hits: 45 (passwords, credit cards)
    Carved Files: 23 from slack space

  Suspicious Findings:
    - 23 files with timestomped timestamps
    - 5 files with hidden ADS containing data
    - USN shows mass deletion on 2024-01-18 (anti-forensics)
    - Slack space contains residual email fragments

  Reports: /cases/case-2024-001/analysis/
```