---
name: recuperacion-archivos-eliminados-con-photorec
description: Recupera archivos eliminados de imágenes de disco y medios de almacenamiento
  utilizando el motor de tallado (carving) basado en firmas de archivo de PhotoRec, que
  funciona independientemente del daño o corrupción del sistema de archivos. Úsese al
  recuperar archivos eliminados o perdidos desde una imagen forense de disco, dispositivo
  de almacenamiento dañado o sistema de archivos corrupto durante la recuperación de
  evidencia.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forense
- recuperacion-archivos
- photorec
- file-carving
- recuperacion-datos
- recuperacion-evidencia
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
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

# Recuperación de archivos eliminados con PhotoRec

## Cuándo usar
- Al recuperar archivos eliminados de una imagen forense de disco o dispositivo de almacenamiento
- Cuando el sistema de archivos está corrupto, formateado o sobrescrito
- Durante investigaciones que requieran la recuperación de documentos, imágenes, videos o bases de datos
- Cuando los metadatos del sistema de archivos no están disponibles pero los sectores de datos sin procesar permanecen intactos
- Para recuperar archivos de tarjetas de memoria, unidades USB y discos duros

## Prerrequisitos
- PhotoRec instalado (parte de la suite TestDisk)
- Imagen forense de disco o acceso directo al dispositivo (solo lectura)
- Espacio de almacenamiento de salida suficiente (potencialmente mayor que el origen)
- Bloqueador de escritura si se trabaja con medios originales
- Privilegios de root/sudo para acceso al dispositivo
- Conocimiento de los tipos de archivo objetivo para una recuperación focalizada

## Flujo de trabajo

### Paso 1: Instalar PhotoRec y preparar el entorno

```bash
# Install TestDisk (includes PhotoRec) on Debian/Ubuntu
sudo apt-get install testdisk

# On RHEL/CentOS
sudo yum install testdisk

# On macOS
brew install testdisk

# Verify installation
photorec --version

# Create output directory structure
mkdir -p /cases/case-2024-001/recovered/{all,documents,images,databases}

# Verify the forensic image
file /cases/case-2024-001/images/evidence.dd
ls -lh /cases/case-2024-001/images/evidence.dd
```

### Paso 2: Ejecutar PhotoRec en modo interactivo

```bash
# Launch PhotoRec against a forensic image
photorec /cases/case-2024-001/images/evidence.dd

# Interactive menu steps:
# 1. Select the disk image: evidence.dd
# 2. Select partition table type: [Intel] for MBR, [EFI GPT] for GPT
# 3. Select partition to scan (or "No partition" for whole disk)
# 4. Select filesystem type: [ext2/ext3/ext4] or [Other] for NTFS/FAT
# 5. Choose scan scope: [Free] (unallocated only) or [Whole] (entire partition)
# 6. Select output directory: /cases/case-2024-001/recovered/all/
# 7. Press C to confirm and begin recovery

# For direct device scanning (with write-blocker)
sudo photorec /dev/sdb
```

### Paso 3: Ejecutar PhotoRec con opciones de línea de comandos para recuperación dirigida

```bash
# Non-interactive mode with specific file types
photorec /d /cases/case-2024-001/recovered/documents/ \
   /cmd /cases/case-2024-001/images/evidence.dd \
   partition_table,options,mode,fileopt,search

# Recover only specific file types using photorec command mode
photorec /d /cases/case-2024-001/recovered/documents/ \
   /cmd /cases/case-2024-001/images/evidence.dd \
   options,keep_corrupted_file,enable \
   fileopt,everything,disable \
   fileopt,doc,enable \
   fileopt,docx,enable \
   fileopt,pdf,enable \
   fileopt,xlsx,enable \
   search

# Recover only image files
photorec /d /cases/case-2024-001/recovered/images/ \
   /cmd /cases/case-2024-001/images/evidence.dd \
   fileopt,everything,disable \
   fileopt,jpg,enable \
   fileopt,png,enable \
   fileopt,gif,enable \
   fileopt,bmp,enable \
   fileopt,tif,enable \
   search

# Recover database files
photorec /d /cases/case-2024-001/recovered/databases/ \
   /cmd /cases/case-2024-001/images/evidence.dd \
   fileopt,everything,disable \
   fileopt,sqlite,enable \
   fileopt,dbf,enable \
   search
```

### Paso 4: Organizar y catalogar los archivos recuperados

```bash
# PhotoRec outputs files into recup_dir.1, recup_dir.2, etc.
ls /cases/case-2024-001/recovered/all/

# Count recovered files by type
find /cases/case-2024-001/recovered/all/ -type f | \
   sed 's/.*\.//' | sort | uniq -c | sort -rn > /cases/case-2024-001/recovered/file_type_summary.txt

# Sort recovered files into directories by extension
cd /cases/case-2024-001/recovered/all/
for ext in jpg png pdf docx xlsx pptx zip sqlite; do
   mkdir -p /cases/case-2024-001/recovered/sorted/$ext
   find . -name "*.$ext" -exec cp {} /cases/case-2024-001/recovered/sorted/$ext/ \;
done

# Generate SHA-256 hashes for all recovered files
find /cases/case-2024-001/recovered/all/ -type f -exec sha256sum {} \; \
   > /cases/case-2024-001/recovered/recovered_hashes.txt

# Generate file listing with metadata
find /cases/case-2024-001/recovered/all/ -type f \
   -printf "%f\t%s\t%T+\t%p\n" | sort > /cases/case-2024-001/recovered/file_listing.txt
```

### Paso 5: Validar y filtrar los archivos recuperados

```bash
# Verify file integrity using file signatures
find /cases/case-2024-001/recovered/all/ -type f -exec file {} \; \
   > /cases/case-2024-001/recovered/file_signatures.txt

# Find files with mismatched extension/signature
while IFS= read -r line; do
   filepath=$(echo "$line" | cut -d: -f1)
   filetype=$(echo "$line" | cut -d: -f2-)
   ext="${filepath##*.}"
   if [[ "$ext" == "jpg" ]] && ! echo "$filetype" | grep -qi "JPEG"; then
      echo "MISMATCH: $filepath -> $filetype"
   fi
done < /cases/case-2024-001/recovered/file_signatures.txt > /cases/case-2024-001/recovered/mismatches.txt

# Filter out known-good files using NSRL hash comparison
hashdeep -r -c sha256 /cases/case-2024-001/recovered/all/ | \
   grep -vFf /opt/nsrl/nsrl_sha256.txt > /cases/case-2024-001/recovered/unknown_files.txt

# Remove zero-byte and corrupted files
find /cases/case-2024-001/recovered/all/ -type f -empty -delete
find /cases/case-2024-001/recovered/all/ -name "*.jpg" -exec jpeginfo -c {} \; 2>&1 | \
   grep "ERROR" > /cases/case-2024-001/recovered/corrupted_images.txt
```

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| Tallado de archivos (*File carving*) | Recuperación de archivos a partir de datos sin procesar usando firmas de cabecera y pie de archivo |
| Firmas de archivo | Bytes mágicos al inicio de los archivos que identifican su tipo (p. ej., `FF D8 FF` para JPEG) |
| Espacio no asignado | Sectores de disco no asignados a ningún archivo activo; pueden contener datos eliminados |
| Archivos fragmentados | Archivos almacenados en sectores no contiguos; más difíciles de tallar por completo |
| Tamaño de clúster/bloque | Unidad mínima de asignación en un sistema de archivos; afecta la granularidad del tallado |
| Pie de archivo (*File footer*) | Secuencia de bytes que marca el final de un archivo (no todos los formatos tienen pie) |
| Remanencia de datos | Datos residuales que permanecen tras la eliminación hasta que los sectores se sobrescriben |
| Falsos positivos | Artefactos tallados que coinciden con firmas pero contienen datos corruptos o parciales |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| PhotoRec | Herramienta de código abierto para tallado de archivos compatible con más de 300 formatos |
| TestDisk | Herramienta complementaria para recuperación y reparación de particiones |
| Foremost | Tallador de archivos alternativo desarrollado originalmente por la Oficina de Investigaciones Especiales de la Fuerza Aérea de EE. UU. |
| Scalpel | Tallador de archivos de alto rendimiento basado en Foremost |
| hashdeep | Herramienta recursiva de cálculo y auditoría de hashes |
| jpeginfo | Verificación de integridad de archivos JPEG |
| file | Utilidad Unix que identifica tipos de archivo mediante bytes mágicos |
| exiftool | Extracción de metadatos de archivos de imagen y documentos recuperados |

## Escenarios comunes

**Escenario 1: Recuperación de evidencia eliminada de una unidad USB sospechosa**
Genere una imagen de la unidad USB con `dcfldd`, ejecute PhotoRec apuntando a formatos de documentos e imágenes, organice por tipo de archivo, calcule hashes de todos los archivos recuperados, compare contra conjuntos de hashes conocidos como maliciosos y extraiga metadatos de las imágenes para obtener información GPS y marcas de tiempo.

**Escenario 2: Recuperación de disco duro formateado**
Ejecute PhotoRec en modo "Whole" sobre toda la partición formateada, recupere todos los tipos de archivo, espere una mayor tasa de falsos positivos debido a la fragmentación, valide los archivos recuperados mediante verificación de firmas, catalogue y calcule hashes para la cadena de custodia.

**Escenario 3: Tarjeta de memoria de una cámara de vigilancia**
Recupere archivos de video eliminados (AVI, MP4, MOV) de la imagen de la tarjeta de memoria, use selección dirigida de tipos de archivo para acelerar la recuperación, verifique que los videos sean reproducibles, extraiga marcas de tiempo de fotogramas y documente la recuperación en las notas del caso.

**Escenario 4: Sistema de archivos corrupto en disco de evidencia**
Cuando los metadatos del sistema de archivos están destruidos, PhotoRec omite el sistema de archivos por completo y talla desde sectores sin procesar; recupere la mayor cantidad de datos posible, acepte que los nombres de archivo y la estructura de directorios se perderán y renombre los archivos según su contenido durante la revisión.

## Formato de salida

```
PhotoRec Recovery Summary:
  Source Image:     evidence.dd (500 GB)
  Partition:        NTFS (Partition 2)
  Scan Mode:        Free space only

  Files Recovered:  4,523
    Documents:      234 (doc: 45, docx: 89, pdf: 67, xlsx: 33)
    Images:         2,145 (jpg: 1,890, png: 198, gif: 57)
    Videos:         34 (mp4: 22, avi: 12)
    Archives:       67 (zip: 45, rar: 22)
    Databases:      12 (sqlite: 8, dbf: 4)
    Other:          2,031

  Data Recovered:   12.4 GB
  Corrupted Files:  312 (flagged for review)
  Output Directory: /cases/case-2024-001/recovered/all/
  Hash Manifest:    /cases/case-2024-001/recovered/recovered_hashes.txt
```