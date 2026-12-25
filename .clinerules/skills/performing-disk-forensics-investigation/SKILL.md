---
name: performing-disk-forensics-investigation
description: 'Realiza investigaciones forenses de discos mediante la adquisición de imágenes forenses, el
  análisis de sistemas de archivos y la reconstrucción de líneas de tiempo, con herramientas como FTK Imager, Autopsy y
  The Sleuth Kit, para adquirir evidencia, recuperar archivos eliminados y examinar artefactos.
  Úsalo cuando un incidente de seguridad requiera análisis forense del almacenamiento persistente o
  cuando la evidencia deba preservarse para procedimientos legales o laborales.

  '
domain: cybersecurity
subdomain: incident-response
tags:
- disk-forensics
- forensic-imaging
- evidence-acquisition
- file-recovery
- chain-of-custody
mitre_attack:
- T1486
- T1490
- T1070
- T1078
- T1005
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---

# Realización de una investigación forense de discos

## Cuándo utilizarlo

- Un incidente de seguridad requiere el análisis forense del almacenamiento persistente de un sistema
- Se necesita preservar la evidencia para posibles procedimientos legales o investigaciones laborales
- Deben recuperarse archivos eliminados, historial del navegador o artefactos de aplicaciones
- Debe reconstruirse una línea de tiempo de la actividad del usuario o del adversario a partir de los metadatos del sistema de archivos
- Es necesario identificar y documentar mecanismos de persistencia de malware almacenados en el disco

**No lo uses** para evidencia volátil (procesos en ejecución, conexiones de red); utiliza análisis forense de memoria con Volatility.

## Requisitos previos

- Estación de trabajo forense con hardware o software de bloqueo contra escritura (Tableau T35u, Arsenal Image Mounter)
- Software de creación de imágenes forenses: FTK Imager, Guymager o dd con dcfldd
- Plataforma de análisis: Autopsy, FTK (Forensic Toolkit) o X-Ways Forensics
- Almacenamiento suficiente (2-3x el tamaño de la unidad objetivo para la imagen y las copias de trabajo)
- Formularios de cadena de custodia y bolsas de evidencia para medios físicos
- Herramientas de verificación de hashes para la integridad de la evidencia (SHA-256)

## Flujo de trabajo

### Paso 1: Asegurar y documentar la evidencia

Antes de tocar cualquier medio de almacenamiento, establece la cadena de custodia:

- Fotografía el sistema y anota los números de serie, las etiquetas y las conexiones de los cables
- Documenta la fuente de la evidencia: tipo de dispositivo, fabricante, modelo, número de serie y capacidad
- Completa el formulario de cadena de custodia con la fecha, la hora, el nombre del responsable y el motivo de la adquisición
- Utiliza un bloqueador de escritura por hardware al conectar la unidad de evidencia a la estación de trabajo forense

```
Chain of Custody Record:
━━━━━━━━━━━━━━━━━━━━━━━
Case ID:          INC-2025-1547
Evidence ID:      EVD-001
Description:      Samsung 870 EVO 500GB SSD
Serial Number:    S5XXNJ0R912345
Source Host:      WKSTN-042
Acquired By:      [Analyst Name]
Date/Time:        2025-11-15T16:30:00Z
Write Blocker:    Tableau T35u (S/N: T35U-12345)
```

### Paso 2: Crear una imagen forense

Produce una copia bit a bit de la unidad de evidencia:

**Uso de FTK Imager (Windows):**
1. Conecta la unidad de evidencia mediante el bloqueador de escritura
2. File > Create Disk Image > Select source drive
3. Elige E01 (Expert Witness Format) para la compresión y los metadatos
4. Establece la ruta de destino y la información del elemento de evidencia
5. Activa "Verify images after they are created"
6. Registra los valores hash de la fuente y de la imagen

**Uso de dcfldd (Linux):**
```bash
# Create raw image with hash verification
dcfldd if=/dev/sdb of=/evidence/WKSTN-042.dd \
  hash=sha256 hashlog=/evidence/WKSTN-042.sha256 \
  bs=4096 conv=noerror,sync

# Verify image integrity
sha256sum /evidence/WKSTN-042.dd
```

```
Imaging Summary:
Source Drive:    /dev/sdb (Samsung 870 EVO 500GB)
Image File:     WKSTN-042.E01
Image Format:   E01 (Expert Witness)
Source Hash:     SHA-256: a1b2c3d4e5f6...
Image Hash:      SHA-256: a1b2c3d4e5f6...  (MATCH)
Sectors Read:    976,773,168
Errors:          0
Duration:        47 minutes
```

### Paso 3: Analizar la estructura del sistema de archivos

Abre la imagen forense en Autopsy o FTK y examina el sistema de archivos:

- Identifica el diseño de las particiones (particiones MBR/GPT, NTFS/ext4/APFS)
- Examina la Master File Table (MFT) para NTFS o las tablas de inodos para ext4
- Identifica archivos y directorios eliminados (marcados como no asignados, pero aún no sobrescritos)
- Recupera archivos del espacio no asignado mediante file carving
- Examina los flujos de datos alternativos (NTFS ADS) para detectar datos ocultos

**Artefactos clave de Windows que deben examinarse:**
```
User Activity:
- NTUSER.DAT (registry hive per user)
- UsrClass.dat (shellbags, file access history)
- Recent files: %AppData%\Microsoft\Windows\Recent\
- Jump lists: %AppData%\Microsoft\Windows\Recent\AutomaticDestinations\

Program Execution:
- Prefetch: C:\Windows\Prefetch\*.pf
- Amcache: C:\Windows\appcompat\Programs\Amcache.hve
- SRUM: C:\Windows\System32\SRU\SRUDB.dat
- ShimCache: SYSTEM registry hive

Persistence:
- Scheduled Tasks: C:\Windows\System32\Tasks\
- Startup folders: %AppData%\Microsoft\Windows\Start Menu\Programs\Startup\
- Services: SYSTEM registry hive

Network:
- WLAN profiles: C:\ProgramData\Microsoft\Wlansvc\Profiles\
- Browser history: Chrome, Firefox, Edge profile directories
```

### Paso 4: Reconstruir la línea de tiempo

Construye una línea de tiempo completa de la actividad del sistema de archivos:

**Uso del módulo Timeline de Autopsy:**
1. Genera la línea de tiempo a partir de todas las fuentes disponibles (MFT, registros de eventos, historial del navegador, Prefetch)
2. Filtra al período de la investigación
3. Identifica grupos de actividad que se correlacionen con el incidente
4. Documenta la secuencia de acciones del atacante basándote en las marcas de tiempo de creación, modificación y acceso de los archivos

**Uso de The Sleuth Kit (línea de comandos):**
```bash
# Generate body file from NTFS image
fls -r -m / WKSTN-042.dd > bodyfile.txt

# Create timeline from body file
mactime -b bodyfile.txt -d > timeline.csv

# Filter timeline to investigation period
grep "2025-11-15" timeline.csv | sort > incident_timeline.csv
```

### Paso 5: Recuperar y analizar artefactos

Extrae y analiza artefactos forenses específicos:

- **Archivos Prefetch**: Analízalos con PECmd para determinar las horas de ejecución de programas y las DLL cargadas
- **Registros de eventos**: Analízalos con EvtxECmd para obtener registros de eventos XML de Windows
- **Registro**: Analízalo con RegRipper o Registry Explorer para conocer la actividad del usuario y la configuración del sistema
- **Artefactos del navegador**: Analízalos con Hindsight (Chrome), KAPE o DB Browser para bases de datos SQLite
- **Historial de dispositivos USB**: Extráelo de la clave del Registro SYSTEM\CurrentControlSet\Enum\USBSTOR
- **Análisis de $MFT**: Analízalo con MFTECmd para obtener metadatos detallados de archivos, incluidas las marcas de tiempo $SI y $FN

### Paso 6: Documentar los hallazgos

Compila un informe de análisis forense adecuado para procedimientos legales:

- Mantén la documentación de la integridad de la evidencia (cadena de hashes)
- Documenta cada herramienta utilizada y su versión
- Registra todos los pasos del análisis de forma reproducible
- Presenta los hallazgos de manera objetiva, sin conjeturas
- Distingue claramente entre hechos (datos observados) e interpretaciones (conclusiones del analista)

## Conceptos clave

| Término | Definición |
|------|------------|
| **Imagen forense** | Copia bit a bit de un medio de almacenamiento que conserva todos los datos, incluidos los archivos eliminados y el espacio no asignado |
| **Bloqueador de escritura** | Dispositivo de hardware o software que impide cualquier modificación del medio de evidencia durante la adquisición |
| **Formato E01** | Expert Witness Format utilizado por EnCase y FTK; admite compresión, metadatos y verificación de hashes integrada |
| **File carving** | Técnica de recuperación que busca encabezados y finales de archivos en el espacio de disco no asignado para reconstruir archivos eliminados |
| **MFT (Master File Table)** | Estructura de metadatos de NTFS que contiene entradas para cada archivo y directorio, incluidas las entradas eliminadas |
| **Marcas de tiempo MAC** | Marcas de tiempo de modificación, acceso y creación de los archivos utilizadas para reconstruir la línea de tiempo (NTFS también tiene Entry Modified) |
| **Prefetch** | Artefacto de Windows que registra metadatos de ejecución de programas; contiene el número de ejecuciones, marcas de tiempo y DLL cargadas |
| **Espacio no asignado** | Sectores del disco que no están asignados a ningún archivo; pueden contener restos de archivos eliminados recuperables mediante file carving |

## Herramientas y sistemas

- **FTK Imager**: Herramienta gratuita de creación de imágenes forenses compatible con formatos E01, AFF y raw, con verificación de hashes integrada
- **Autopsy**: Plataforma de análisis forense digital de código abierto basada en The Sleuth Kit para el análisis completo de discos
- **KAPE (Kroll Artifact Parser and Extractor)**: Herramienta de recopilación y análisis para triaje y extracción rápida de artefactos
- **X-Ways Forensics**: Herramienta comercial de análisis forense conocida por su velocidad y eficiencia con grandes conjuntos de datos
- **Eric Zimmerman's Tools**: Conjunto de analizadores forenses gratuitos (PECmd, MFTECmd, EvtxECmd, RegRipper) para artefactos de Windows

## Escenarios comunes

### Escenario: Investigación de robo de datos por parte de un empleado

**Contexto**: Un empleado presentó su renuncia y se sospecha que copió archivos de propiedad exclusiva a una unidad USB antes de marcharse. Recursos Humanos solicita una investigación forense de la estación de trabajo del empleado.

**Enfoque**:
1. Crea una imagen del disco de la estación de trabajo con FTK Imager y un bloqueador de escritura
2. Analiza el historial de dispositivos USB del Registro SYSTEM para identificar los dispositivos conectados
3. Examina ShellBags y Jump Lists en busca de evidencias de navegación por archivos y copia a medios extraíbles
4. Analiza los archivos LNK de la carpeta Recent para identificar documentos a los que se accedió recientemente
5. Analiza el historial del navegador en busca de cargas a servicios personales de almacenamiento en la nube (Google Drive, Dropbox)
6. Construye una línea de tiempo que correlacione las conexiones USB con los eventos de acceso a archivos

**Errores comunes**:
- No crear una imagen de la unidad antes de que el departamento de TI reasigne la estación de trabajo
- No revisar el historial del navegador del almacenamiento en la nube junto con la evidencia USB
- Pasar por alto las Volume Shadow Copies, que pueden contener versiones anteriores de archivos eliminados
- Presentar las conclusiones del análisis como hechos sin documentación probatoria de respaldo

## Formato de salida

```
DISK FORENSICS INVESTIGATION REPORT
=====================================
Case ID:          INC-2025-1547
Evidence:         EVD-001 (Samsung 870 EVO 500GB SSD)
Examiner:         [Name]
Date of Analysis: 2025-11-16

EVIDENCE INTEGRITY
Source Hash:      SHA-256: a1b2c3d4e5f6...
Image Hash:       SHA-256: a1b2c3d4e5f6... (VERIFIED MATCH)
Write Blocker:    Tableau T35u

PARTITION LAYOUT
Partition 1:  NTFS  100 MB   (System Reserved)
Partition 2:  NTFS  465 GB   (C: - OS and Data)
Partition 3:  NTFS  500 MB   (Recovery)

KEY FINDINGS
1. [Timestamp] - Malware dropper created in %TEMP% (update.exe)
2. [Timestamp] - Scheduled task "WindowsUpdate" created for persistence
3. [Timestamp] - Prefetch shows 14 executions of update.exe
4. [Timestamp] - USB device "Kingston DataTraveler" connected
5. [Timestamp] - 847 files copied to E:\ drive (ShellBag evidence)

RECOVERED ARTIFACTS
- 3 deleted malware samples recovered from unallocated space
- Browser history showing C2 panel access
- Registry evidence of disabled security software

TIMELINE
[Chronological event listing with timestamps and evidence sources]

TOOLS USED
- FTK Imager 4.7.1 (imaging)
- Autopsy 4.21.0 (analysis)
- PECmd 1.5.0 (prefetch parsing)
- MFTECmd 1.2.2 (MFT analysis)
```
