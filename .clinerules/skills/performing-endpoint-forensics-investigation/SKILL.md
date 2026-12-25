---
name: performing-endpoint-forensics-investigation
description: 'Realiza una investigación forense digital sobre puntos finales comprometidos, incluida
  la adquisición de memoria, la creación de imágenes de disco, el análisis de artefactos y la reconstrucción
  de líneas de tiempo. Se utiliza al investigar incidentes de seguridad, recopilar pruebas para procedimientos
  judiciales o analizar el alcance del compromiso de un punto final. Se activa ante solicitudes relacionadas
  con informática forense de puntos finales, análisis de memoria, informática forense de discos o investigación
  de incidentes.

  '
domain: cybersecurity
subdomain: endpoint-security
tags:
- endpoint
- forensics
- memory-analysis
- disk-imaging
- incident-investigation
- Volatility
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
mitre_attack:
- T1055
- T1547
- T1059
- T1036
- T1005
---
# Realización de una investigación forense de puntos finales

## Cuándo utilizarla

Utilice esta habilidad cuando:
- Investigue un compromiso confirmado o sospechoso de un punto final que requiera análisis forense
- Recopile pruebas volátiles y no volátiles para la respuesta a incidentes o procedimientos judiciales
- Analice volcados de memoria en busca de malware, código inyectado o artefactos de robo de credenciales
- Reconstruya las líneas de tiempo del atacante a partir de artefactos del punto final (prefetch, shimcache, amcache)

**No utilice** esta habilidad para la búsqueda de amenazas en vivo (utilice EDR/SIEM) ni para informática forense de red.

## Prerrequisitos

- Estación de trabajo forense con herramientas de análisis (Volatility 3, KAPE, Autopsy y herramientas de Eric Zimmerman)
- Bloqueador de escritura para la creación de imágenes de disco (de hardware o software)
- Almacenamiento seguro de pruebas con documentación de la cadena de custodia
- Herramienta de adquisición de memoria (WinPMEM, FTK Imager, Magnet RAM Capture)
- Acceso administrativo al punto final objetivo (o acceso físico)

## Flujo de trabajo

### Paso 1: Preservación de pruebas (orden de volatilidad)

Recopile las pruebas desde las más volátiles hasta las menos volátiles:
```
1. System memory (RAM) - Most volatile
2. Network connections and routing tables
3. Running processes and open files
4. Disk contents (file system)
5. Removable media
6. Logs and backup data - Least volatile
```

**Adquisición de memoria**:
```powershell
# WinPMEM (Windows)
winpmem_mini_x64.exe memdump.raw

# FTK Imager - Create memory capture via GUI
# File → Capture Memory → Destination path → Capture Memory

# Linux (LiME kernel module)
sudo insmod lime.ko "path=/evidence/memory.lime format=lime"
```

**Recopilación de datos volátiles**:
```powershell
# Capture running processes
Get-Process | Export-Csv "evidence\processes.csv" -NoTypeInformation
tasklist /v > "evidence\tasklist.txt"

# Capture network connections
netstat -anob > "evidence\netstat.txt"
Get-NetTCPConnection | Export-Csv "evidence\tcp_connections.csv"

# Capture logged-on users
query user > "evidence\logged_users.txt"

# Capture scheduled tasks
schtasks /query /fo CSV /v > "evidence\scheduled_tasks.csv"

# Capture services
Get-Service | Export-Csv "evidence\services.csv"

# Capture DNS cache
ipconfig /displaydns > "evidence\dns_cache.txt"
```

### Paso 2: Creación de imágenes de disco

```powershell
# FTK Imager - Create forensic disk image
# File → Create Disk Image → Physical Drive → E01 format
# Always verify image hash (MD5/SHA1) matches source

# dd (Linux)
sudo dc3dd if=/dev/sda of=/evidence/disk.dd hash=sha256 log=/evidence/imaging.log

# Verify image integrity
sha256sum /evidence/disk.dd
# Compare with hash generated during imaging
```

### Paso 3: Análisis de memoria con Volatility 3

```bash
# Identify OS profile
vol -f memdump.raw windows.info

# List running processes
vol -f memdump.raw windows.pslist
vol -f memdump.raw windows.pstree

# Find hidden processes
vol -f memdump.raw windows.psscan

# Analyze network connections
vol -f memdump.raw windows.netscan

# Detect process injection
vol -f memdump.raw windows.malfind

# Extract command line arguments
vol -f memdump.raw windows.cmdline

# Analyze DLLs loaded by processes
vol -f memdump.raw windows.dlllist --pid 1234

# Extract files from memory
vol -f memdump.raw windows.filescan | grep -i "suspicious"
vol -f memdump.raw windows.dumpfiles --pid 1234

# Detect credential theft
vol -f memdump.raw windows.hashdump
vol -f memdump.raw windows.lsadump

# Registry analysis from memory
vol -f memdump.raw windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run"
```

### Paso 4: Análisis de artefactos de Windows

```
Key forensic artifacts and their tools:

Prefetch Files (C:\Windows\Prefetch\):
  Tool: PECmd.exe (Eric Zimmerman)
  Shows: Program execution history with timestamps and run counts
  Command: PECmd.exe -d "C:\Windows\Prefetch" --csv output\

ShimCache (AppCompatCache):
  Tool: AppCompatCacheParser.exe
  Shows: Programs that existed on system (even if deleted)
  Command: AppCompatCacheParser.exe -f SYSTEM --csv output\

AmCache (C:\Windows\appcompat\Programs\Amcache.hve):
  Tool: AmcacheParser.exe
  Shows: Program execution with SHA1 hashes and install timestamps
  Command: AmcacheParser.exe -f Amcache.hve --csv output\

NTFS artifacts ($MFT, $UsnJrnl, $LogFile):
  Tool: MFTECmd.exe
  Shows: Complete file system timeline including deleted files
  Command: MFTECmd.exe -f "$MFT" --csv output\

Event Logs:
  Tool: EvtxECmd.exe
  Shows: Security, System, PowerShell, Sysmon events
  Command: EvtxECmd.exe -d "C:\Windows\System32\winevt\Logs" --csv output\

Registry Hives (SAM, SYSTEM, SOFTWARE, NTUSER.DAT):
  Tool: RECmd.exe with batch files
  Shows: User accounts, services, installed software, USB history
  Command: RECmd.exe -d "C:\Windows\System32\config" --bn BatchExamples\RECmd_Batch_MC.reb --csv output\
```

### Paso 5: Reconstrucción de la línea de tiempo

```bash
# Use KAPE for automated artifact collection
kape.exe --tsource C: --tdest C:\evidence\kape_output \
  --target KapeTriage --module !EZParser

# Create super timeline with plaso/log2timeline
log2timeline.py timeline.plaso disk_image.E01
psort.py -o l2tcsv timeline.plaso -w timeline.csv

# Filter timeline around incident timeframe
psort.py -o l2tcsv timeline.plaso "date > '2026-02-20' AND date < '2026-02-22'" -w filtered_timeline.csv
```

### Paso 6: Documentación de hallazgos

Estructure el informe forense de la siguiente manera:
```
1. Executive Summary
2. Scope and Methodology
3. Evidence Inventory (with chain of custody)
4. Timeline of Events
5. Findings and Analysis
   - Initial access vector
   - Persistence mechanisms
   - Lateral movement
   - Data access/exfiltration
6. Indicators of Compromise (IOCs)
7. Recommendations
8. Appendices (tool output, hashes, raw evidence)
```

## Conceptos clave

| Término | Definición |
|------|-----------|
| **Orden de volatilidad** | Prioridad de recopilación de pruebas, desde las más volátiles (RAM) hasta las menos volátiles (copias de seguridad) |
| **Cadena de custodia** | Registro documentado del manejo de las pruebas, desde la recopilación hasta la presentación |
| **Bloqueador de escritura** | Dispositivo de hardware o software que impide modificar las pruebas de origen |
| **Super Timeline** | Vista cronológica consolidada de todas las marcas de tiempo de los artefactos para reconstruir un incidente |
| **Prefetch** | Artefacto de Windows que registra el historial de ejecución de programas |
| **ShimCache** | Artefacto de compatibilidad de aplicaciones que registra la existencia de programas en el punto final |

## Herramientas y sistemas

- **Volatility 3**: Marco de informática forense de memoria para analizar volcados de RAM
- **KAPE (Kroll Artifact Parser and Extractor)**: Herramienta automatizada de recopilación y análisis de triaje
- **Eric Zimmerman Tools**: Conjunto de analizadores de artefactos de Windows (PECmd, MFTECmd, RECmd, etc.)
- **Autopsy/Sleuth Kit**: Plataforma de informática forense de discos para analizar sistemas de archivos
- **FTK Imager**: Herramienta forense de creación de imágenes y adquisición de memoria
- **Plaso/log2timeline**: Marco para crear superlíneas de tiempo

## Errores comunes

- **Modificar pruebas en un sistema activo**: Cree siempre una imagen antes del análisis. La ejecución de herramientas en un sistema activo altera las marcas de tiempo y el estado de la memoria.
- **Olvidar la cadena de custodia**: Las pruebas sin una cadena de custodia documentada pueden ser inadmisibles en procedimientos judiciales.
- **Analizar solo el disco e ignorar la memoria**: El malware que existe únicamente en memoria (ataques sin archivos) no deja artefactos en el disco. Capture siempre la memoria primero.
- **No aplicar hash a las pruebas**: Todas las pruebas deben recibir un hash criptográfico durante la recopilación para demostrar su integridad.
- **Visión de túnel**: Centrarse en un solo artefacto cuando la línea de tiempo cuenta una historia más amplia. Elabore siempre una línea de tiempo exhaustiva.
