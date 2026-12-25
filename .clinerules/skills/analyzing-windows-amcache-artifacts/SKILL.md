---
name: analizando-artefactos-amcache-de-windows
description: 'Analiza el archivo de registro Windows Amcache.hve con AmcacheParser de Eric Zimmerman y Timeline Explorer para extraer evidencia de ejecución de programas, instalación de aplicaciones y carga de drivers, incluyendo correlación de hashes SHA-1 con inteligencia de amenazas y reconstrucción de cronología. Útil en forense informática, recolección de evidencia de ejecución de programas o investigaciones sobre caché de compatibilidad de aplicaciones en DFIR work.

  '
domain: cybersecurity
subdomain: digital-forensics
tags:
- amcache
- windows-forensics
- program-execution
- AmcacheParser
- eric-zimmerman
- timeline-analysis
- DFIR
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1070.004
- T1070.006
- T1036.005
- T1014
- T1005
---
# Análisis de Artefactos Amcache de Windows

## Cuándo usarlo

- Determinar qué programas existieron o se ejecutaron en un sistema Windows durante la respuesta a incidentes
- Correlacionar hashes SHA-1 de Amcache con bases de datos conocidas de malware (VirusTotal, CIRCL, MISP)
- Construir una cronología de instalación y ejecución de aplicaciones para investigaciones forenses
- Identificar ejecutables eliminados que dejaron rastros en Amcache incluso después de la remoción del archivo
- Investigar amenazas internas documentando qué aplicaciones portátiles o no autorizadas estuvieron presentes
- Analizar el historial de carga de drivers para detectar rootkits o módulos maliciosos del kernel

**No se debe usar como prueba única de ejecución de programas.** Amcache demuestra la existencia de archivos y registro de metadatos, pero ShimCache (AppCompatCache) y Prefetch proporcionan evidencia más fuerte de ejecución. Usa los tres artefactos juntos para un análisis concluyente.

## Requisitos previos

- Una imagen forense o copia residente de triage del sistema `C:\Windows\appcompat\Programs\Amcache.hve` (y sus registros transaccionales asociados `.LOG1`, `.LOG2`)
- AmcacheParser de Eric Zimmerman (`AmcacheParser.exe`) descargado desde https://ericzimmerman.github.io/
- Timeline Explorer de Eric Zimmerman para visualizar la salida CSV parseada
- Opcionalmente: Registry Explorer para inspección manual del hive
- Una lista blanca de hashes SHA-1 de ejecutables conocidos como buenos (por ejemplo, conjunto NSRL) para filtrado
- Entorno .NET 6+ instalado (requerido por las herramientas actuales de EZ)
- Acceso de escritura a un directorio de salida para los resultados CSV

## Flujo de trabajo

### Paso 1: Obtener el archivo Amcache.hve

Extrae el hive Amcache de una imagen forense o sistema residente:

```powershell
# From a live system (requires elevated privileges and raw copy tool)
# Amcache.hve is locked by the system; use a raw disk copy tool
# Option A: FTK Imager - mount image and navigate to:
# C:\Windows\appcompat\Programs\Amcache.hve
# Also collect: Amcache.hve.LOG1, Amcache.hve.LOG2

# Option B: Using KAPE for automated triage collection
kape.exe --tsource C: --tdest D:\Evidence\%m --target Amcache

# Option C: From a mounted forensic image (E: = mounted image)
copy "E:\Windows\appcompat\Programs\Amcache.hve" D:\Evidence\
copy "E:\Windows\appcompat\Programs\Amcache.hve.LOG1" D:\Evidence\
copy "E:\Windows\appcompat\Programs\Amcache.hve.LOG2" D:\Evidence\
```

Siempre recopila los archivos de registro transaccionales (`.LOG1`, `.LOG2`) junto con el hive. AmcacheParser reproduce las transacciones no comprometidas de estos registros para recuperar los datos más completos.

### Paso 2: Parsear Amcache con AmcacheParser

Ejecuta AmcacheParser contra el hive obtenido:

```powershell
# Basic parsing with CSV output
AmcacheParser.exe -f "D:\Evidence\Amcache.hve" --csv "D:\Evidence\Output"

# Parse with a SHA-1 whitelist to exclude known-good entries (NSRL)
AmcacheParser.exe -f "D:\Evidence\Amcache.hve" -w "D:\Whitelists\nsrl_sha1.txt" --csv "D:\Evidence\Output"

# Parse with a SHA-1 inclusion list (only show matches against known-bad hashes)
AmcacheParser.exe -f "D:\Evidence\Amcache.hve" -b "D:\IOCs\malware_sha1.txt" --csv "D:\Evidence\Output"

# Include deleted entries with high-precision timestamps
AmcacheParser.exe -f "D:\Evidence\Amcache.hve" --csv "D:\Evidence\Output" -i --mp
```

AmcacheParser produce múltiples archivos CSV en el directorio de salida:

| Archivo de salida | Contenido |
|------------------|-----------|
| `Amcache_AssociatedFileEntries.csv`  | Entradas de archivo con hashes SHA-1, rutas, tamaños y timestamps |
| `Amcache_UnassociatedFileEntries.csv`  | Entradas de archivo orfánas del formato antiguo de Amcache |
| `Amcache_ProgramEntries.csv`  | Metadatos de programas instalados (nombre, editor, versión, fecha de instalación) |
| `Amcache_DeviceContainers.csv`  | Historial de conexión USB y dispositivos |
| `Amcache_DevicePnps.csv`  | Información sobre dispositivos Plug-and-Play |
| `Amcache_DriverBinaries.csv`  | Binarios de drivers cargados con rutas y hashes |

### Paso 3: Analizar entradas de archivo para programas sospechosos

Abre el archivo `AssociatedFileEntries.csv` en Timeline Explorer y examina columnas clave:

```
Key columns to review:
- ProgramId          : Links file to its parent program entry
- SHA1               : Hash for threat intel lookups
- FullPath           : Original file location on disk
- FileSize           : Size of the executable
- FileKeyLastWriteTimestamp : When the Amcache entry was last updated
- Name               : File name
- Publisher           : Code signing publisher (blank = unsigned)
- BinProductVersion  : Version string from the PE header
- LinkDate           : PE compilation timestamp (useful for detecting timestomping)
```

Filtra por indicadores sospechosos:

```
# In Timeline Explorer, apply these filters:

# 1. Find unsigned executables (potentially malicious)
Publisher column = (empty)

# 2. Find executables from suspicious paths
FullPath contains: \temp\, \appdata\, \downloads\, \public\, \programdata\

# 3. Find executables with recent timestamps during incident window
FileKeyLastWriteTimestamp between: 2026-03-15 00:00:00 and 2026-03-16 00:00:00

# 4. Find executables with suspicious compilation dates (timestomping)
LinkDate year < 2015 AND FileKeyLastWriteTimestamp year = 2026
```

### Paso 4: Correlacionar hashes SHA-1 con inteligencia de amenazas

Extrae los hashes SHA-1 y verifica contra bases de datos de malware:

```powershell
# Extract unique SHA-1 hashes from the parsed output
# Using PowerShell to extract the SHA1 column
Import-Csv "D:\Evidence\Output\Amcache_AssociatedFileEntries.csv" |
  Select-Object -ExpandProperty SHA1 -Unique |
  Where-Object { $_ -ne "" } |
  Out-File "D:\Evidence\Output\extracted_hashes.txt"

# Check hashes against VirusTotal using vt-cli
foreach ($hash in Get-Content "D:\Evidence\Output\extracted_hashes.txt") {
    vt file $hash --format json | Select-Object -Property meaningful_name, last_analysis_stats
}

# Check hashes against CIRCL hashlookup
foreach ($hash in Get-Content "D:\Evidence\Output\extracted_hashes.txt") {
    Invoke-RestMethod -Uri "https://hashlookup.circl.lu/lookup/sha1/$hash"
}

# Cross-reference with NSRL to identify known-good vs. unknown
# Unknown hashes that are not in NSRL warrant closer investigation
```

### Paso 5: Analizar entradas de programa para instalaciones no autorizadas

Revisa el archivo `ProgramEntries.csv` para software que el atacante podría haber instalado:

```
Key columns in ProgramEntries:
- ProgramName        : Display name of installed application
- ProgramVersion     : Version string
- Publisher          : Software publisher
- InstallDate        : When the program was installed
- Source             : Installation source (msi, exe, etc.)
- UninstallKey       : Registry uninstall path
- PathsList         : Installation directories
```

Busca por:
- Herramientas de acceso remoto (AnyDesk, TeamViewer, ngrok, Chisel)
- Herramientas de hacking (Mimikatz, PsExec, Cobalt Strike)
- Utilidades de túneling (plink, socat, WireGuard)
- Programas instalados durante el período del incidente
- Programas instalados en ubicaciones no estándar

### Paso 6: Analizar binarios de drivers para evidencia de rootkits

Revisa el archivo `DriverBinaries.csv` para drivers cargados sospechosos:

```
Key columns in DriverBinaries:
- DriverName         : Name of the driver
- DriverInBox        : Whether it shipped with Windows (false = third-party)
- DriverSigned       : Whether the driver has a valid signature
- DriverTimeStamp    : Compilation timestamp
- Product            : Product associated with the driver
- ProductVersion     : Driver version
- SHA1               : Hash of the driver binary
```

Filtra por `DriverInBox = false` y `DriverSigned = false` para encontrar drivers de terceros sin firma que podrían ser rootkits o drivers vulnerables utilizados en ataques BYOVD (Bring Your Own Vulnerable Driver).

### Paso 7: Construir una cronología a partir de los datos de Amcache

Combina los datos de Amcache con otros artefactos para una cronología integral:

```powershell
# Merge Amcache CSV with other EZ Tools output using Timeline Explorer
# Load the following CSVs into Timeline Explorer:
# - Amcache_AssociatedFileEntries.csv (file evidence)
# - Amcache_ProgramEntries.csv (install evidence)
# - Prefetch output from PECmd.exe (execution evidence)
# - ShimCache output from AppCompatCacheParser.exe (execution evidence)

# Sort all entries by timestamp to reconstruct the attack sequence
# Timeline Explorer supports multi-file loading and column-based sorting

# Export the combined timeline
# File > Save to CSV > combined_timeline.csv
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Amcache.hve** | Un hive del registro de Windows en `C:\Windows\appcompat\Programs\Amcache.hve` que almacena metadatos sobre aplicaciones, archivos y drivers para fines de compatibilidad de aplicaciones |
| **Entrada de archivo asociada** | Un registro Amcache vinculado a una instalación específica de programa, conteniendo ruta del archivo, tamaño, hash y timestamps |
| **Entrada de archivo no asociada** | Un registro Amcache orfánico de un formato antiguo que no está vinculado a ninguna entrada de programa; común en sistemas Windows 7/8 |
| **Entrada de programa** | Registro Amcache que contiene metadatos de instalación: nombre del programa, versión, editor, fecha de instalación y clave de desinstalación |
| **Hash SHA-1** | Hash criptográfico almacenado en Amcache para cada archivo registrado, permitiendo la identificación de malware mediante búsquedas de inteligencia de amenazas |
| **LinkDate** | La marca de tiempo de compilación del PE incrustada en el encabezado del ejecutable; discrepancias con los timestamps del sistema de archivos pueden indicar timestomping |
| **Registros transaccionales** | Archivos `.LOG1` y `.LOG2` que contienen transacciones no comprometidas del registro, que AmcacheParser reproduce para recuperar datos completos |
| **NSRL (National Software Reference Library)** | Base de datos mantenida por NIST de hashes SHA-1 para software comercial conocido, usada como lista blanca para filtrar entradas benignas |

## Verificación

- [ ] Se recopilaron el archivo Amcache.hve y los registros transaccionales (LOG1, LOG2) desde la imagen forense
- [ ] AmcacheParser generó todos los archivos CSV esperados sin errores
- [ ] Los hashes SHA-1 fueron extraídos y verificados contra VirusTotal o CIRCL hashlookup
- [ ] Los ejecutables no firmados en rutas sospechosas fueron marcados para análisis adicional
- [ ] Las entradas de programa muestran todos los programas instalados durante el período del incidente
- [ ] Los binarios de drivers fueron revisados para entradas sin firma o fuera de caja
- [ ] Se realizó la comparación entre LinkDate y FileKeyLastWriteTimestamp para detectar timestomping
- [ ] Las hallazgos de Amcache se correlacionaron con Prefetch y ShimCache para confirmación de ejecución
- [ ] La cronología final integra los datos de Amcache con otros artefactos forenses