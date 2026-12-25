---
name: analyzing-disk-image-with-autopsy
description: Realizar un análisis forense comprehensivo de imágenes de disco brutas (dd), E01 o AFF con Autopsy y The Sleuth Kit, recuperando archivos eliminados, examinando metadatos y artefactos incrustados, buscando palabras clave y construyendo cronologías de investigación con informes visuales. Utilice para un análisis estructurado de una imagen forense de disco o cuando las partes interesadas necesiten informes visuales de evidencia.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forensics
- autopsy
- disk-analysis
- sleuth-kit
- file-recovery
- artifact-analysis
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1005
- T1074.001
- T1070.004
- T1083
---
# Análisis de imagen de disco con Autopsy

## Cuándo utilizar
- Cuando tienes una imagen de disco forense y necesitas un análisis estructurado de su contenido.
- Durante investigaciones que requieren recuperación de archivos, búsqueda de palabras clave y análisis de cronograma
- Cuando las partes interesadas no técnicas necesitan informes visuales de evidencia forense
- Para examinar metadatos del sistema de archivos, archivos eliminados y artefactos incrustados
- Al crear un caso completo a partir de varias imágenes de disco

## Requisitos previos
- Autopsy 4.x instalado (Windows) o Autopsy 4.x con The Sleuth Kit (Linux)
- Imagen de disco forense en formato raw (dd), E01 (EnCase) o AFF
- Mínimo 8 GB RAM (se recomiendan 16 GB para imágenes grandes)
- Java Runtime Environment (JRE) 8+ para Autopsy
- Espacio suficiente en disco para la base de datos de casos de Autopsy (tamaño de imagen 2-3x)
- Bases de datos hash (NSRL, hash conocidos malos) para identificación de archivos

## Flujo de trabajo

### Paso 1: Instalar Autopsy y configurar el entorno

```bash
# On Linux, install Sleuth Kit and Autopsy
sudo apt-get install autopsy sleuthkit

# Download Autopsy 4.x (GUI version) from official source
wget https://github.com/sleuthkit/autopsy/releases/download/autopsy-4.21.0/autopsy-4.21.0.zip
unzip autopsy-4.21.0.zip -d /opt/autopsy

# On Windows, run the MSI installer from sleuthkit.org
# Launch Autopsy
/opt/autopsy/bin/autopsy --nosplash

# For Sleuth Kit command-line analysis alongside Autopsy
sudo apt-get install sleuthkit
```
### Paso 2: cree un nuevo caso y agregue la imagen del disco

```
1. Launch Autopsy > "New Case"
2. Enter Case Name: "CASE-2024-001-Workstation"
3. Set Base Directory: /cases/case-2024-001/autopsy/
4. Enter Case Number, Examiner Name
5. Click "Add Data Source"
6. Select "Disk Image or VM File"
7. Browse to: /cases/case-2024-001/images/evidence.dd
8. Select Time Zone of the original system
9. Configure Ingest Modules (see Step 3)
```

```bash
# Alternatively, use Sleuth Kit CLI to verify the image first
img_stat /cases/case-2024-001/images/evidence.dd

# List partitions in the image
mmls /cases/case-2024-001/images/evidence.dd

# Output example:
# DOS Partition Table
# Offset Sector: 0
# Units are in 512-byte sectors
#      Slot    Start        End          Length       Description
#      00:  -----   0000000000   0000002047   0000002048   Primary Table (#0)
#      01:  00:00   0000002048   0001026047   0001024000   NTFS (0x07)
#      02:  00:01   0001026048   0976771071   0975745024   NTFS (0x07)

# List files in a partition (offset 2048 sectors)
fls -o 2048 /cases/case-2024-001/images/evidence.dd
```
### Paso 3: Configurar y ejecutar módulos de ingesta

```
Enable the following Autopsy Ingest Modules:
- Recent Activity: Extracts browser history, downloads, cookies, bookmarks
- Hash Lookup: Compares files against NSRL and known-bad hash sets
- File Type Identification: Identifies files by signature, not extension
- Keyword Search: Indexes content for full-text searching
- Email Parser: Extracts emails from PST, MBOX, EML files
- Extension Mismatch Detector: Finds files with wrong extensions
- Exif Parser: Extracts metadata from images (GPS, camera, timestamps)
- Encryption Detection: Identifies encrypted files and containers
- Interesting Files Identifier: Flags files matching custom rule sets
- Embedded File Extractor: Extracts files from ZIP, Office docs, PDFs
- Picture Analyzer: Categorizes images using PhotoDNA or hash matching
- Data Source Integrity: Verifies image hash during ingest
```

```bash
# Configure NSRL hash set for known-good filtering
# Download NSRL from https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl
wget https://s3.amazonaws.com/rds.nsrl.nist.gov/RDS/current/rds_modernm.zip
unzip rds_modernm.zip -d /opt/autopsy/hashsets/

# Import into Autopsy:
# Tools > Options > Hash Sets > Import > Select NSRLFile.txt
# Mark as "Known" (to filter out known-good files)
```
### Paso 4: Analizar el sistema de archivos y recuperar archivos eliminados

```bash
# In Autopsy GUI: Navigate tree structure
# - Data Sources > evidence.dd > vol2 (NTFS)
# - Examine directory tree, note deleted files (marked with X)

# Using Sleuth Kit CLI for targeted recovery
# List deleted files
fls -rd -o 2048 /cases/case-2024-001/images/evidence.dd

# Recover a specific deleted file by inode
icat -o 2048 /cases/case-2024-001/images/evidence.dd 14523 > /cases/case-2024-001/recovered/deleted_document.docx

# Extract all files from a directory
tsk_recover -o 2048 -d /Users/suspect/Documents \
   /cases/case-2024-001/images/evidence.dd \
   /cases/case-2024-001/recovered/documents/

# Get detailed file metadata
istat -o 2048 /cases/case-2024-001/images/evidence.dd 14523
# Shows: creation, modification, access, MFT change timestamps, size, data runs
```
### Paso 5: Realizar búsquedas de palabras clave y etiquetar evidencia

```
In Autopsy:
1. Keyword Search panel > "Ad Hoc Keyword Search"
2. Search terms: credit card patterns, SSN regex, email addresses
3. Example regex for credit cards: \b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\b
4. Example regex for SSN: \b\d{3}-\d{2}-\d{4}\b
5. Review results > Right-click items > "Add Tag"
6. Create tags: "Evidence-Critical", "Evidence-Supporting", "Requires-Review"
7. Add comments to tagged items documenting relevance
```

```bash
# Using Sleuth Kit for CLI keyword search
srch_strings -a -o 2048 /cases/case-2024-001/images/evidence.dd | \
   grep -iE '(password|secret|confidential)' > /cases/case-2024-001/keyword_hits.txt

# Search for specific file signatures
sigfind -o 2048 /cases/case-2024-001/images/evidence.dd 25504446
# 25504446 = %PDF header signature
```
### Paso 6: crear un cronograma y generar informes

```
In Autopsy:
1. Timeline viewer: Tools > Timeline
2. Select date range of interest (incident window)
3. Filter by event type: File Created, Modified, Accessed, Web Activity
4. Zoom into suspicious time periods
5. Export timeline events as CSV for external analysis

Generate Report:
1. Generate Report > HTML Report
2. Select tagged items and data sources to include
3. Configure report sections: file listings, keyword hits, timeline
4. Export to /cases/case-2024-001/reports/
```

```bash
# Using Sleuth Kit mactime for CLI timeline
fls -r -m "/" -o 2048 /cases/case-2024-001/images/evidence.dd > /cases/case-2024-001/bodyfile.txt

# Generate timeline from bodyfile
mactime -b /cases/case-2024-001/bodyfile.txt -d > /cases/case-2024-001/timeline.csv

# Filter timeline to specific date range
mactime -b /cases/case-2024-001/bodyfile.txt \
   -d 2024-01-15..2024-01-20 > /cases/case-2024-001/incident_timeline.csv
```
## Conceptos clave

| Concepto | Descripción |
|---------|-------------|
| Módulos de ingesta | Complementos de análisis automatizados que procesan fuentes de datos al importar |
| MFT (Tabla de archivos maestros) | Estructura de metadatos NTFS que registra todas las entradas y atributos de archivos |
| Talla de archivos | Recuperar archivos de espacio no asignado mediante firmas de archivos |
| Filtrado de hash | Uso de NSRL o conjuntos de hash personalizados para excluir archivos conocidos como buenos o marcar archivos conocidos como malos |
| Análisis de línea de tiempo | Reconstrucción cronológica del sistema de archivos y eventos de actividad del usuario |
| Recuperación de archivos eliminados | Restaurar archivos cuyas entradas de directorio se eliminan pero los datos permanecen |
| Indexación de palabras clave | Índice de búsqueda de texto completo creado a partir de todo el contenido del archivo, incluido el espacio disponible |
| Extracción de artefactos | Análisis automatizado de navegador, correo electrónico, registro y artefactos específicos de OS- |

## Herramientas y sistemas

| Herramienta | Propósito |
|------|---------|
| Autopsy | Plataforma forense GUI de código abierto para análisis de imágenes de disco |
| El kit de detective (TSK) | Kit de herramientas forenses de línea de comandos subyacente a Autopsy |
| fl | Listar archivos y directorios en una imagen de disco, incluidas las entradas eliminadas |
| icat | Extraiga el contenido del archivo por número de inodo de una imagen de disco |
| mactime | Generar línea de tiempo a partir del formato de archivo de cuerpo TSK |
| mmls | Mostrar diseño de partición de una imagen de disco |
| NSRL | Base de datos hash NIST para identificar archivos de software conocidos |
| sigfind | Búsqueda de firmas de archivos a nivel de sector |

## Escenarios comunes

**Escenario 1: Investigación de robo de datos de empleados**
Importe la imagen de la estación de trabajo del empleado, ejecute todos los módulos de ingesta, busque palabras clave y nombres de archivos confidenciales de la empresa, examine los artefactos de conexión USB en Actividad reciente, verifique los artefactos del cliente de almacenamiento en la nube, revise los archivos eliminados en busca de evidencia de preparación de datos, genere el informe HTML para el equipo legal.

**Escenario 2: análisis forense de infecciones de malware**
Agregue la imagen del sistema comprometido, habilite los módulos de falta de coincidencia de extensión y detección de cifrado, examine el directorio de captación previa en busca de evidencia de ejecución, busque hashes de malware conocidos, cree una línea de tiempo alrededor de la ventana de infección, extraiga ejecutables sospechosos para un análisis más detallado en un entorno limitado.

**Escenario 3: Investigación de material de explotación infantil (CSAM)**
Importe imágenes con los conjuntos de hash PhotoDNA y Project VIC habilitados, ejecute el módulo Picture Analyzer, compare todos los archivos de imágenes con bases de datos conocidas como defectuosas, etiquete y categorice coincidencias por gravedad, genere informes policiales con documentación de cadena de custodia.

**Escenario 4: Disputa de propiedad intelectual**
Importe varias imágenes de disco de empleados como fuentes de datos separadas en un caso, realice búsquedas de palabras clave para términos propietarios y nombres de proyectos, compare hashes de archivos entre fuentes, cree una línea de tiempo que muestre patrones de acceso y transferencia de archivos, exporte evidencia para revisión legal.

## Formato de salida

```
Autopsy Case Analysis Summary:
  Case:           CASE-2024-001-Workstation
  Image:          evidence.dd (500GB NTFS)
  Partitions:     2 (System Reserved + Primary)
  Total Files:    245,832
  Deleted Files:  12,456 (recoverable: 8,234)

  Ingest Results:
    Hash Matches (Known Bad):  3 files
    Extension Mismatches:      17 files
    Keyword Hits:              234 across 45 files
    Encrypted Files:           5 containers detected
    EXIF Data Extracted:       1,245 images with metadata

  Tagged Evidence:
    Critical:     12 items
    Supporting:   34 items
    Review:       67 items

  Timeline Events:  1,234,567 entries (filtered to incident window: 892)
  Report:          /cases/case-2024-001/reports/autopsy_report.html
```