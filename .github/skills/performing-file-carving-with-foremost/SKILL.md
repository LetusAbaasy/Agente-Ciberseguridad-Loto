---
name: realizando-tallado-de-archivos-con-foremost
description: Recupera archivos de imágenes de disco y espacio no asignado utilizando el tallado por firmas de encabezado y pie de página de Foremost, extrayendo evidencia independientemente del estado del sistema de archivos. Úsese durante investigaciones forenses digitales para recuperar archivos eliminados o fragmentados, como documentos, imágenes y archivos comprimidos, desde imágenes de disco en bruto o espacio no asignado.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forense
- tallado-de-archivos
- foremost
- recuperacion-de-datos
- recuperacion-de-evidencia
- espacio-no-asignado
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

# Realización de tallado de archivos con Foremost

## Cuándo usar
- Al recuperar archivos de espacio de disco no asignado o sistemas de archivos dañados
- Para extraer evidencia de medios de almacenamiento formateados o borrados
- Cuando los metadatos del sistema de archivos no están disponibles pero los sectores de datos sin procesar contienen evidencia
- Durante investigaciones que requieren recuperar tipos de archivos específicos desde imágenes en bruto
- Como complemento a la recuperación basada en el sistema de archivos para maximizar la extracción de evidencia

## Requisitos previos
- Foremost instalado en la estación de trabajo forense
- Imagen forense de disco en formato sin procesar (`dd`)
- Almacenamiento de salida suficiente (potencialmente mayor que el origen)
- Archivo `foremost.conf` personalizado para tipos de archivo especializados (opcional)
- Comprensión de las firmas de archivos (bytes mágicos) para los tipos objetivo
- Scalpel como alternativa para tallado crítico en rendimiento

## Flujo de trabajo

### Paso 1: Instalar y configurar Foremost

```bash
# Install Foremost
sudo apt-get install foremost

# Verify installation
foremost -V

# Review default configuration
cat /etc/foremost.conf

# The default foremost.conf supports:
# jpg, gif, png, bmp - Image formats
# avi, exe, mpg, wav - Media and executables
# riff, wmv, mov, pdf - Documents and video
# ole (doc/xls/ppt), zip, rar - Office and archives
# htm, cpp, java - Text/code files

# Create custom configuration for additional file types
cp /etc/foremost.conf /cases/case-2024-001/custom_foremost.conf

# Add custom file signatures
cat << 'EOF' >> /cases/case-2024-001/custom_foremost.conf
# Custom additions for investigation
# Format: extension  case_sensitive  max_size  header  footer
    docx    y    10000000    \x50\x4b\x03\x04    \x50\x4b\x05\x06
    xlsx    y    10000000    \x50\x4b\x03\x04    \x50\x4b\x05\x06
    pptx    y    10000000    \x50\x4b\x03\x04    \x50\x4b\x05\x06
    sqlite  y    50000000    \x53\x51\x4c\x69\x74\x65\x20\x66\x6f\x72\x6d\x61\x74
    pst     y    500000000   \x21\x42\x44\x4e
    eml     y    1000000     \x46\x72\x6f\x6d\x3a    \x0d\x0a\x0d\x0a
    evtx    y    50000000    \x45\x6c\x66\x46\x69\x6c\x65
EOF
```

### Paso 2: Ejecutar Foremost sobre la imagen de disco

```bash
# Basic carving of all supported file types
foremost -t all \
   -i /cases/case-2024-001/images/evidence.dd \
   -o /cases/case-2024-001/carved/foremost_all/

# Carve only specific file types
foremost -t jpg,png,pdf,doc,xls,zip \
   -i /cases/case-2024-001/images/evidence.dd \
   -o /cases/case-2024-001/carved/foremost_targeted/

# Use custom configuration
foremost -c /cases/case-2024-001/custom_foremost.conf \
   -i /cases/case-2024-001/images/evidence.dd \
   -o /cases/case-2024-001/carved/foremost_custom/

# Carve from a specific partition offset
# First, find partitions
mmls /cases/case-2024-001/images/evidence.dd
# Then carve from unallocated space only
# Extract unallocated space with blkls
blkls -o 2048 /cases/case-2024-001/images/evidence.dd \
   > /cases/case-2024-001/unallocated.dd

foremost -t all \
   -i /cases/case-2024-001/unallocated.dd \
   -o /cases/case-2024-001/carved/foremost_unalloc/

# Verbose mode for detailed progress
foremost -v -t all \
   -i /cases/case-2024-001/images/evidence.dd \
   -o /cases/case-2024-001/carved/foremost_verbose/ 2>&1 | \
   tee /cases/case-2024-001/carved/foremost_log.txt

# Indirect mode (process standard input)
dd if=/cases/case-2024-001/images/evidence.dd bs=512 skip=2048 | \
   foremost -t jpg,pdf -o /cases/case-2024-001/carved/foremost_pipe/
```

### Paso 3: Usar Scalpel para tallado de alto rendimiento

```bash
# Install Scalpel (faster alternative based on Foremost)
sudo apt-get install scalpel

# Edit Scalpel configuration (uncomment desired file types)
cp /etc/scalpel/scalpel.conf /cases/case-2024-001/scalpel.conf
# Uncomment lines for target file types in the config

# Run Scalpel
scalpel -c /cases/case-2024-001/scalpel.conf \
   -o /cases/case-2024-001/carved/scalpel/ \
   /cases/case-2024-001/images/evidence.dd

# Scalpel with file size limits
# Edit scalpel.conf to set appropriate max sizes:
# jpg  y  5000000  \xff\xd8\xff  \xff\xd9
# pdf  y  20000000 %PDF  %%EOF
```

### Paso 4: Procesar y validar archivos tallados

```bash
# Review Foremost audit report
cat /cases/case-2024-001/carved/foremost_all/audit.txt

# The audit.txt contains:
# - Number of files found per type
# - Start and end offsets
# - File sizes

# Validate carved files
python3 << 'PYEOF'
import os
import subprocess
from collections import defaultdict

carved_dir = '/cases/case-2024-001/carved/foremost_all/'
stats = defaultdict(lambda: {'total': 0, 'valid': 0, 'invalid': 0, 'size': 0})

for subdir in os.listdir(carved_dir):
    subdir_path = os.path.join(carved_dir, subdir)
    if not os.path.isdir(subdir_path) or subdir == 'audit.txt':
        continue

    for filename in os.listdir(subdir_path):
        filepath = os.path.join(subdir_path, filename)
        if not os.path.isfile(filepath):
            continue

        ext = subdir
        filesize = os.path.getsize(filepath)
        stats[ext]['total'] += 1
        stats[ext]['size'] += filesize

        # Validate file using 'file' command
        result = subprocess.run(['file', '--brief', filepath], capture_output=True, text=True)
        file_type = result.stdout.strip()

        if 'data' in file_type.lower() or 'empty' in file_type.lower():
            stats[ext]['invalid'] += 1
        else:
            stats[ext]['valid'] += 1

print("=== CARVED FILE VALIDATION ===\n")
print(f"{'Type':<10} {'Total':<8} {'Valid':<8} {'Invalid':<10} {'Total Size':<15}")
print("-" * 55)
for ext in sorted(stats.keys()):
    s = stats[ext]
    size_mb = s['size'] / (1024*1024)
    print(f"{ext:<10} {s['total']:<8} {s['valid']:<8} {s['invalid']:<10} {size_mb:>10.1f} MB")

# Remove zero-byte files
for subdir in os.listdir(carved_dir):
    subdir_path = os.path.join(carved_dir, subdir)
    if os.path.isdir(subdir_path):
        for filename in os.listdir(subdir_path):
            filepath = os.path.join(subdir_path, filename)
            if os.path.isfile(filepath) and os.path.getsize(filepath) == 0:
                os.remove(filepath)
PYEOF

# Hash all valid carved files
find /cases/case-2024-001/carved/foremost_all/ -type f ! -name "audit.txt" \
   -exec sha256sum {} \; > /cases/case-2024-001/carved/carved_file_hashes.txt

# Check against known-bad hash database
# Check against NSRL known-good database to filter
```

### Paso 5: Examinar y catalogar archivos de evidencia

```bash
# Extract metadata from carved images (EXIF data including GPS)
exiftool -r -csv /cases/case-2024-001/carved/foremost_all/jpg/ \
   > /cases/case-2024-001/analysis/carved_image_metadata.csv

# Search carved documents for keywords
find /cases/case-2024-001/carved/foremost_all/pdf/ -name "*.pdf" -exec pdftotext {} - \; 2>/dev/null | \
   grep -iE '(confidential|secret|password|account|ssn|credit.card)' \
   > /cases/case-2024-001/analysis/keyword_hits_pdf.txt

# Generate thumbnails for image review
mkdir -p /cases/case-2024-001/carved/thumbnails/
find /cases/case-2024-001/carved/foremost_all/jpg/ -name "*.jpg" -exec \
   convert {} -thumbnail 200x200 /cases/case-2024-001/carved/thumbnails/{} \; 2>/dev/null

# Create evidence catalog
python3 << 'PYEOF'
import os, hashlib, csv, subprocess

catalog = []
carved_dir = '/cases/case-2024-001/carved/foremost_all/'

for subdir in sorted(os.listdir(carved_dir)):
    subdir_path = os.path.join(carved_dir, subdir)
    if not os.path.isdir(subdir_path):
        continue
    for filename in sorted(os.listdir(subdir_path)):
        filepath = os.path.join(subdir_path, filename)
        if not os.path.isfile(filepath):
            continue
        size = os.path.getsize(filepath)
        sha256 = hashlib.sha256(open(filepath, 'rb').read()).hexdigest()
        file_type = subprocess.run(['file', '--brief', filepath], capture_output=True, text=True).stdout.strip()

        catalog.append({
            'filename': filename,
            'type': subdir,
            'size': size,
            'sha256': sha256,
            'file_description': file_type[:100]
        })

with open('/cases/case-2024-001/analysis/carved_file_catalog.csv', 'w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=['filename', 'type', 'size', 'sha256', 'file_description'])
    writer.writeheader()
    writer.writerows(catalog)

print(f"Catalog created with {len(catalog)} files")
PYEOF
```

## Conceptos clave

| Concepto | Descripción |
|---------|-------------|
| Tallado de archivos | Recuperación de archivos buscando secuencias de bytes conocidas de encabezado/pie de página en datos sin procesar |
| Firma de archivo | Patrón de bytes único al inicio (encabezado) o final (pie de página) que identifica un tipo de archivo |
| Espacio no asignado | Sectores de disco no asignados a ningún archivo; objetivo principal del tallado |
| Fragmentación | Cuando los datos de un archivo se almacenan en sectores no contiguos, complicando el tallado |
| Tallado de encabezado y pie de página | Extracción de datos entre firmas conocidas de inicio y fin de archivo |
| Falsos positivos | Datos tallados que coinciden con firmas de archivo pero contienen contenido corrupto o no relacionado |
| Espacio residual (slack space) | Bytes sin usar al final del último clúster asignado a un archivo |
| Alineación de sectores | Los archivos suelen comenzar en límites de sector, mejorando la precisión del tallado |

## Herramientas y sistemas

| Herramienta | Propósito |
|------|---------|
| Foremost | Herramienta original de tallado por encabezado y pie de página desarrollada para la OSI de la Fuerza Aérea de EE. UU. |
| Scalpel | Tallador de archivos de alto rendimiento con firmas configurables |
| PhotoRec | Recuperación de archivos basada en firmas con soporte para más de 300 formatos |
| bulk_extractor | Extrae características (correos, URL, tarjetas de crédito) de datos sin procesar |
| blkls | Herramienta de Sleuth Kit para extraer espacio no asignado de imágenes de disco |
| mmls | Visualización de tabla de particiones para identificar objetivos de tallado |
| ExifTool | Extracción de metadatos de archivos de imagen y documentos tallados |
| hashdeep | Cálculo recursivo de hashes para catalogación de archivos tallados |

## Escenarios comunes

**Escenario 1: Recuperación de documentos de evidencia eliminados**
Ejecute Foremost orientado a formatos `doc`, `pdf`, `xlsx` contra el espacio no asignado extraído con `blkls`, valide los documentos tallados, busque en el contenido palabras clave relevantes para el caso, catalogue y calcule el hash de todos los documentos recuperables y preséntelos como evidencia.

**Escenario 2: Recuperación de imágenes desde medios formateados**
Talle archivos JPEG, PNG, GIF y BMP de una imagen de unidad USB formateada, extraiga metadatos EXIF incluyendo coordenadas GPS e información de cámara, genere miniaturas para revisión visual rápida, identifique imágenes relevantes como evidencia y documente la cadena de recuperación.

**Escenario 3: Recuperación de correo electrónico desde PST dañado**
Use un `foremost.conf` personalizado con firmas PST y EML, talle artefactos de correo de un archivo de datos de Outlook dañado, intente abrir fragmentos PST tallados en un visor, extraiga mensajes EML individuales y busque comunicaciones relevantes.

**Escenario 4: Recuperación de bases de datos para investigación financiera**
Configure Foremost para tallar bases de datos SQLite desde el espacio no asignado, recupere bases de datos de aplicaciones eliminadas, consulte las bases de datos recuperadas en busca de registros financieros, cruce con datos de transacciones conocidos y documente los hallazgos para el proceso judicial.

## Formato de salida

```
File Carving Summary:
  Tool: Foremost 1.5.7
  Source: evidence.dd (500 GB)
  Target: Unallocated space (234 GB)
  Duration: 1h 45m

  Files Carved:
    jpg:    2,345 files (1.8 GB) - Valid: 2,100 / Invalid: 245
    png:      234 files (456 MB) - Valid: 210 / Invalid: 24
    pdf:      156 files (890 MB) - Valid: 134 / Invalid: 22
    doc:       89 files (234 MB) - Valid: 67 / Invalid: 22
    xls:       45 files (123 MB) - Valid: 38 / Invalid: 7
    zip:       67 files (567 MB) - Valid: 52 / Invalid: 15
    exe:       34 files (234 MB) - Valid: 30 / Invalid: 4
    sqlite:    12 files (89 MB)  - Valid: 10 / Invalid: 2

  Total Files: 2,982 (3.4 GB recovered)
  Evidence-Relevant: 45 files flagged for review
  Audit Log: /cases/case-2024-001/carved/foremost_all/audit.txt
  File Catalog: /cases/case-2024-001/analysis/carved_file_catalog.csv
```
