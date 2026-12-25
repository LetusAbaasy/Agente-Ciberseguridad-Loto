---
name: analizando-mft-para-recuperacion-de-archivos-eliminados
description: Analizar el archivo maestro NTFS ($MFT) con MFTECmd, analyzeMFT y X-Ways informática forense para recuperar metadatos y contenido de archivos eliminados al examinar entradas del MFT, $LogFile, $UsnJrnl y espacio de slack del MFT. Utilizar cuando se requiera recuperación de evidencia de archivos eliminados, reconstrucción de cronologías del sistema de archivos NTFS o detección de actividades anti-forenses como timestomping durante una examinación forense de Windows.
domain: cybersecurity
subdomain: digital-forensics
tags:
- mft
- ntfs
- archivos-eliminados
- recuperacion-de-archivos
- mftecmd
- usn-journal
- logfile
- espacio-slack-mft
- forensic-de-sistema-de-archivos
- dfir
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1070.004
- T1070.006
- T1005
---
# Análisis MFT para Recuperación de Archivos Eliminados

## Descripción general

El archivo maestro NTFS ($MFT) es el repositorio central de metadatos para cada archivo y directorio en un volumen NTFS. Cada archivo está representado por al menos una entrada de 1024 bytes del MFT que contiene atributos como $STANDARD_INFORMATION (timestamps, permisos), $FILE_NAME (nombre, directorio padre, timestamps) y $datos (contenido del archivo o punteros a clusters). Cuando un archivo es eliminado, su entrada del MFT se marca como inactiva (bandera InUsa borrada) pero la metadatos permanece hasta que la entrada sea realojada por un nuevo archivo. Esta persistencia hace que el análisis del MFT sea una técnica primaria para recuperar evidencia de archivos eliminados, reconstruir cronologías del sistema de archivos y detectar actividades anti-forenses como timestomping.

## Cuándo usarlo

- Cuando se investigan incidentes de seguridad que requieren análisis MFT para recuperación de archivos eliminados
- Cuando se construyen reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando se valida la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Imagen forense de disco (formatos E01, raw/dd, VMDK o VHDX)
- MFTECmd (Eric Zimmerman) o analyzeMFT (basado en Python)
- FTK Imager, Arsenal Image Mounter u otra herramienta para montar imágenes
- Timeline Explorer o Excel para análisis de CSV
- Python 3.8+ para scripts de análisis personalizados
- Conocimiento del funcionamiento interno del sistema de archivos NTFS

## Estructura MFT y Layout de Entradas

### Encabezado de Entrada MFT

Cada entrada MFT comienza con la firma "archivo" (0x46494C45) y contiene:

| Offset | Tamaño | Campo |
|--------|--------|-------|
| 0x00   | 4 bytes | Firma ("archivo") |
| 0x04   | 2 bytes | Desplazamiento de secuencia de actualización |
| 0x06   | 2 bytes | Tamaño de la secuencia de actualización |
| 0x08   | 8 bytes | Número de secuencia del $LogFile |
| 0x10   | 2 bytes | Número de secuencia |
| 0x12   | 2 bytes | Contador de enlaces duros |
| 0x14   | 2 bytes | Desplazamiento al primer atributo |
| 0x16   | 2 bytes | Banderas (0x01 = InUsa, 0x02 = Directorio) |
| 0x18   | 4 bytes | Tamaño usado de la entrada MFT |
| 0x1C   | 4 bytes | Tamaño asignado de la entrada MFT |
| 0x20   | 8 bytes | Referencia al registro base del archivo |
| 0x28   | 2 bytes | ID del siguiente atributo |

### Atributos Clave del MFT

| Tipo ID | Nombre | Descripción |
|---------|--------|-------------|
| 0x10    | $STANDARD_INFORMATION | Timestamps, banderas, ID de propietario, ID de seguridad |
| 0x30    | $FILE_NAME | Nombre del archivo, referencia al MFT padre, timestamps |
| 0x40    | $OBJECT_ID | GUID único para el archivo |
| 0x50    | $SECURITY_DESCRIPTOR | Descriptores ACL de permisos |
| 0x60    | $VOLUME_NAME | Etiqueta del volumen (archivos de metadatos del volumen solo) |
| 0x80    | $datos | Contenido del archivo (residente si <700 bytes) o lista de punteros a clusters |
| 0x90    | $INDEX_ROOT | Raíz del árbol B para directorios |
| 0xA0    | $INDEX_ALLOCATION | Entradas del árbol B para directorios grandes |
| 0xB0    | $BITMAP | Mapa de asignación para índices o MFT |

## Técnicas de Recuperación de Archivos Eliminados

### Técnica 1: Análisis de Entradas MFT con MFTECmd

```powershell
# Extract $MFT from forensic image using KAPE or FTK Imager
# Parse the $MFT with MFTECmd
MFTECmd.exe -f "C:\Evidence\$MFT" --csv C:\Output --csvf mft_full.csv

# Filter for deleted files (InUse = FALSE) in Timeline Explorer
# Look for entries where InUse column is False
```

**Identificación de archivos eliminados en salida CSV:**
- `InUse` = False indica una entrada eliminada o realojada
- `ParentPath` muestra la ubicación original del archivo antes de su eliminación
- `FileSize` muestra el tamaño original (puede seguir siendo recuperable)
- Los timestamps en los atributos `$STANDARD_INFORMATION` y `$FILE_NAME` persisten

### Técnica 2: Análisis del Diario USN ($UsnJrnl:$J)

El Diario USN registra todos los cambios a archivos en un volumen NTFS, incluyendo eventos de creación, eliminación, renombre y modificación de datos.

```powershell
# Parse USN Journal with MFTECmd
MFTECmd.exe -f "C:\Evidence\$J" --csv C:\Output --csvf usn_journal.csv

# Key USN reason codes for deletion evidence:
# USN_REASON_FILE_DELETE     = 0x00000200
# USN_REASON_CLOSE           = 0x80000000
# USN_REASON_RENAME_OLD_NAME = 0x00001000
# USN_REASON_RENAME_NEW_NAME = 0x00002000
```

### Técnica 3: Análisis de Transacciones del $LogFile

El $LogFile almacena registros de transacciones NTFS que pueden revelar operaciones de archivos incluso después de que el Diario USN haya sido reciclado.

```powershell
# Parse $LogFile with LogFileParser
LogFileParser.exe -l "C:\Evidence\$LogFile" -o C:\Output

# Look for REDO and UNDO operations indicating file deletion:
# - DeallocateFileRecordSegment
# - DeleteAttribute
# - UpdateResidentValue (clearing InUse flag)
```

### Técnica 4: Análisis del Espacio de Slack del MFT

El espacio de slack del MFT existe entre la parte final usada de una entrada MFT y el final de los 1024 bytes asignados. Esta área puede contener restos de registros previos de archivos.

```python
import struct

def parse_mft_slack(mft_path: str, output_path: str):
    """Extract and analyze MFT slack space for deleted file remnants."""
    with open(mft_path, "rb") as f:
        record_size = 1024
        record_num = 0
        slack_findings = []

        while True:
            record = f.read(record_size)
            if len(record) < record_size:
                break

            # Verify FILE signature
            if record[:4] != b"FILE":
                record_num += 1
                continue

            # Get used size from offset 0x18
            used_size = struct.unpack("<I", record[0x18:0x1C])[0]

            if used_size < record_size:
                slack = record[used_size:]
                # Check if slack contains readable strings or attribute headers
                if any(c > 0x20 and c < 0x7F for c in slack[:50]):
                    slack_findings.append({
                        "record": record_num,
                        "used_size": used_size,
                        "slack_size": record_size - used_size,
                        "slack_preview": slack[:100].hex()
                    })

            record_num += 1

    return slack_findings
```

## Correlación con Artículos de Apoyo

### Relacionar MFT con $Recycle.Bin

```powershell
# Parse Recycle Bin with RBCmd
RBCmd.exe -d "C:\Evidence\$Recycle.Bin" --csv C:\Output --csvf recycle_bin.csv

# Correlate: $I files contain original path and deletion timestamp
# Match MFT entry numbers from $R files back to original MFT records
```

### Relacionar MFT con Copias de Seguridad del Volumen

```powershell
# List volume shadow copies
vssadmin list shadows

# Mount shadow copies and extract $MFT from each
# Compare MFT records across shadow copies to track file changes over time
```

## Valor Forense

- **Recuperación de metadatos de archivos eliminados**: Nombre original, ruta, tamaño y timestamps
- **Reconstrucción de cronologías**: Eventos de creación, modificación, acceso y eliminación de archivos
- **Detección de timestomping**: Comparar timestamps de $SI vs $FN
- **Guía para carving de datos**: Los punteros a clusters del MFT apuntan al contenido del archivo en disco
- **Detección de actividades anti-forenses**: Identificar entradas MFT borradas o manipuladas

## Referencias

- Análisis Forense Avanzado del MFT NTFS: https://www.deaddisk.com/posts/ntfs-mft-advanced-forensic-analysis-guide/
- Valor Forense del Espacio de Slack del MFT: https://www.sygnia.co/blog/the-forensic-value-of-mft-slack-space/
- Documentación de MFTECmd: https://ericzimmerman.github.io/
- SANS FOR500: Análisis Forense de Windows

## Ejemplo de salida

```text
$ MFTECmd.exe -f "C:\Evidence\$MFT" --csv /analysis/mft_output

MFTECmd v1.2.2 - MFT Parser
==============================
Input: C:\Evidence\$MFT (Size: 384 MB)
Total MFT Entries: 395,264

Parsing MFT entries... Done (12.4 seconds)

--- Deleted File Recovery Summary ---
Total Entries:          395,264
Active Files:           245,832
Deleted Files:          149,432
  Recoverable:          87,234 (resident data or clusters not reallocated)
  Partially Recoverable: 31,456 (some clusters overwritten)
  Unrecoverable:        30,742 (all clusters reallocated)

--- Recently Deleted Files (Incident Window: 2024-01-15 to 2024-01-18) ---
MFT Entry | Filename                          | Path                               | Size      | Deleted (UTC)         | Recoverable
----------|-----------------------------------|------------------------------------|-----------|-----------------------|------------
148923    | exfil_tool.exe                    | C:\ProgramData\Updates\            | 1,258,496 | 2024-01-17 02:45:12   | YES
148924    | exfil_tool.log                    | C:\ProgramData\Updates\            | 45,312    | 2024-01-17 02:45:14   | YES
149001    | passwords.txt                     | C:\Users\jsmith\Desktop\           | 2,048     | 2024-01-17 02:50:33   | YES
149150    | scan_results.csv                  | C:\Users\jsmith\AppData\Local\Temp | 892,416   | 2024-01-17 03:00:01   | PARTIAL
149200    | mimikatz.exe                      | C:\Windows\Temp\                   | 1,250,816 | 2024-01-18 01:15:22   | YES
149201    | sekurlsa.log                      | C:\Windows\Temp\                   | 32,768    | 2024-01-18 01:15:25   | YES
149302    | .bash_history                     | C:\Users\jsmith\                   | 4,096     | 2024-01-18 03:00:00   | NO
149400    | ClearEventLogs.ps1                | C:\Windows\Temp\                   | 1,536     | 2024-01-18 03:01:12   | YES

--- $STANDARD_INFORMATION vs $FILE_NAME Timestamp Analysis (Timestomping Detection) ---
MFT Entry | Filename            | $SI Created          | $FN Created          | Delta     | Verdict
----------|---------------------|----------------------|----------------------|-----------|----------
148923    | exfil_tool.exe      | 2023-06-15 10:00:00  | 2024-01-15 14:34:02  | -214 days | TIMESTOMPED
149200    | mimikatz.exe        | 2022-01-01 00:00:00  | 2024-01-16 02:30:15  | -745 days | TIMESTOMPED

Recovered files exported to: /analysis/mft_output/recovered/
Full CSV report: /analysis/mft_output/mft_analysis.csv (395,264 rows)
Timeline CSV: /analysis/mft_output/mft_timeline.csv
```