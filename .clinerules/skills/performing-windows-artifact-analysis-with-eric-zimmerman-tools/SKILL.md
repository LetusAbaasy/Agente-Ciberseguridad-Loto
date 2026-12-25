---
name: analisis-de-artefactos-de-windows-con-herramientas-de-eric-zimmerman
description: Realiza un análisis forense integral de artefactos de Windows utilizando la
  suite de código abierto EZ Tools de Eric Zimmerman (KAPE, MFTECmd, PECmd, LECmd, JLECmd, Timeline
  Explorer) para analizar colmenas del registro, archivos prefetch, registros de eventos y metadatos
  del sistema de archivos. Se utiliza durante investigaciones DFIR que requieren una línea de tiempo
  de ejecución de programas, acceso a archivos y persistencia construida a partir de artefactos de Windows.
domain: cybersecurity
subdomain: digital-forensics
tags:
- eric-zimmerman
- ez-tools
- kape
- mftecmd
- pecmd
- lecmd
- jlecmd
- forense-registro
- forense-windows
- timeline-explorer
- dfir
- analisis-artefactos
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

# Realización de análisis de artefactos de Windows con herramientas de Eric Zimmerman

## Descripción general

La suite EZ Tools de Eric Zimmerman es una colección de utilidades forenses de código abierto que se ha convertido en el estándar global para investigaciones forenses digitales en Windows. Desarrolladas originalmente por un exagente del FBI y actual instructor de SANS, estas herramientas procesan y analizan artefactos críticos de Windows, incluyendo la Master File Table ($MFT), colmenas del registro, archivos prefetch, registros de eventos, accesos directos (LNK) y jump lists. La suite se integra con KAPE (Kroll Artifact Parser and Extractor) para la recolección y el procesamiento automatizados de artefactos, generando salidas CSV estructuradas que pueden importarse en Timeline Explorer para su análisis visual. Las herramientas EZ Tools son ampliamente utilizadas por fuerzas del orden, equipos corporativos de respuesta ante incidentes y consultores forenses en todo el mundo.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren el análisis de artefactos de Windows con herramientas de Eric Zimmerman
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Estación de trabajo de análisis con Windows 10/11 o Windows Server 2016+
- .NET 6 Runtime instalado (requerido para EZ Tools v2.x+)
- Privilegios administrativos en la estación de trabajo de análisis
- Imagen forense de disco o recolección de triaje del sistema objetivo
- Al menos 8 GB de RAM (se recomiendan 16 GB para conjuntos de datos grandes)
- Familiaridad con las estructuras del sistema de archivos NTFS y los aspectos internos de Windows

## Componentes de la suite de herramientas

### KAPE (Kroll Artifact Parser and Extractor)

KAPE es la herramienta principal de orquestación que automatiza la recolección de artefactos (Targets) y su procesamiento (Modules). Utiliza archivos de configuración (.tkape y .mkape) para definir qué artefactos recolectar y qué herramientas de EZ Tools ejecutar sobre ellos.

**Instalación y configuración:**

```powershell
# Download KAPE from https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape
# Extract to C:\Tools\KAPE

# Update KAPE targets and modules
C:\Tools\KAPE\gkape.exe  # GUI version
C:\Tools\KAPE\kape.exe   # CLI version

# Sync latest EZ Tools binaries
C:\Tools\KAPE\Get-KAPEUpdate.ps1
```

**Ejecución de recolección y procesamiento con KAPE:**

```powershell
# Collect artifacts from E: drive (mounted forensic image) and process with EZ Tools
kape.exe --tsource E: --tdest C:\Cases\Case001\Collection --target KapeTriage --mdest C:\Cases\Case001\Processed --module !EZParser

# Collect specific artifact categories
kape.exe --tsource E: --tdest C:\Cases\Case001\Collection --target FileSystem,RegistryHives,EventLogs --mdest C:\Cases\Case001\Processed --module MFTECmd,RECmd,EvtxECmd

# Live system triage collection (run as administrator)
kape.exe --tsource C: --tdest D:\LiveTriage\Collection --target KapeTriage --mdest D:\LiveTriage\Processed --module !EZParser --vhdx LiveTriageImage
```

### MFTECmd - Analizador de la Master File Table

MFTECmd analiza los archivos NTFS $MFT, $J (USN Journal), $Boot, $SDS y $LogFile en formato CSV legible por humanos.

```powershell
# Parse the $MFT file
MFTECmd.exe -f "C:\Cases\Evidence\$MFT" --csv C:\Cases\Output --csvf MFT_output.csv

# Parse the USN Journal ($J)
MFTECmd.exe -f "C:\Cases\Evidence\$J" --csv C:\Cases\Output --csvf USNJournal_output.csv

# Parse $Boot for volume information
MFTECmd.exe -f "C:\Cases\Evidence\$Boot" --csv C:\Cases\Output --csvf Boot_output.csv

# Parse $SDS for security descriptors
MFTECmd.exe -f "C:\Cases\Evidence\$SDS" --csv C:\Cases\Output --csvf SDS_output.csv
```

**Campos clave en la salida de MFT:**

| Campo | Descripción |
|-------|-------------|
| EntryNumber | Número de registro MFT |
| ParentEntryNumber | Registro MFT del directorio padre |
| InUse | Indica si el registro está activo o eliminado |
| FileName | Nombre del archivo o directorio |
| Created0x10 | Marca de tiempo de creación de $STANDARD_INFORMATION |
| Created0x30 | Marca de tiempo de creación de $FILE_NAME |
| LastModified0x10 | Marca de tiempo de modificación de $STANDARD_INFORMATION |
| IsDirectory | Booleano que indica si es directorio o archivo |
| FileSize | Tamaño lógico del archivo en bytes |
| Extension | Extensión del archivo |

### PECmd - Analizador de archivos Prefetch

PECmd analiza los archivos Prefetch de Windows (.pf) para proporcionar evidencia de ejecución de programas, incluyendo conteos de ejecución y marcas de tiempo.

```powershell
# Parse all prefetch files from a directory
PECmd.exe -d "C:\Cases\Evidence\Windows\Prefetch" --csv C:\Cases\Output --csvf Prefetch_output.csv

# Parse a single prefetch file with verbose output
PECmd.exe -f "C:\Cases\Evidence\Windows\Prefetch\CMD.EXE-4A81B364.pf" --json C:\Cases\Output

# Parse prefetch with keyword filtering
PECmd.exe -d "C:\Cases\Evidence\Windows\Prefetch" -k "powershell,cmd,wscript,cscript,mshta" --csv C:\Cases\Output --csvf SuspiciousExec.csv
```

### RECmd - Línea de comandos de Registry Explorer

RECmd procesa las colmenas del registro de Windows utilizando archivos por lotes que definen qué claves y valores extraer.

```powershell
# Process all registry hives with the default batch file
RECmd.exe --bn C:\Tools\KAPE\Modules\bin\RECmd\BatchExamples\RECmd_Batch_MC.reb -d "C:\Cases\Evidence\Registry" --csv C:\Cases\Output --csvf Registry_output.csv

# Process a single NTUSER.DAT hive
RECmd.exe -f "C:\Cases\Evidence\Users\suspect\NTUSER.DAT" --bn C:\Tools\KAPE\Modules\bin\RECmd\BatchExamples\RECmd_Batch_MC.reb --csv C:\Cases\Output

# Process SYSTEM hive for USB device history
RECmd.exe -f "C:\Cases\Evidence\Registry\SYSTEM" --bn C:\Tools\KAPE\Modules\bin\RECmd\BatchExamples\RECmd_Batch_MC.reb --csv C:\Cases\Output
```

### EvtxECmd - Analizador de registros de eventos de Windows

EvtxECmd analiza los archivos de registro de eventos de Windows (.evtx) en formato CSV estructurado con mapas personalizables de ID de eventos.

```powershell
# Parse all event logs from a directory
EvtxECmd.exe -d "C:\Cases\Evidence\Windows\System32\winevt\Logs" --csv C:\Cases\Output --csvf EventLogs_output.csv

# Parse a single event log
EvtxECmd.exe -f "C:\Cases\Evidence\Security.evtx" --csv C:\Cases\Output --csvf Security_output.csv

# Parse with custom maps for enhanced field extraction
EvtxECmd.exe -d "C:\Cases\Evidence\Logs" --csv C:\Cases\Output --maps C:\Tools\KAPE\Modules\bin\EvtxECmd\Maps
```

### LECmd y JLECmd - Analizadores de accesos directos y Jump Lists

```powershell
# Parse LNK files from Recent directory
LECmd.exe -d "C:\Cases\Evidence\Users\suspect\AppData\Roaming\Microsoft\Windows\Recent" --csv C:\Cases\Output --csvf LNK_output.csv

# Parse Jump Lists (automatic destinations)
JLECmd.exe -d "C:\Cases\Evidence\Users\suspect\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations" --csv C:\Cases\Output --csvf JumpLists_auto.csv

# Parse Jump Lists (custom destinations)
JLECmd.exe -d "C:\Cases\Evidence\Users\suspect\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations" --csv C:\Cases\Output --csvf JumpLists_custom.csv
```

### SBECmd - Línea de comandos de Shellbag Explorer

```powershell
# Parse shellbags from a directory of registry hives
SBECmd.exe -d "C:\Cases\Evidence\Registry" --csv C:\Cases\Output --csvf Shellbags_output.csv

# Parse shellbags from a live system (requires admin)
SBECmd.exe --live --csv C:\Cases\Output --csvf LiveShellbags_output.csv
```

### Timeline Explorer - Análisis visual

Timeline Explorer es la herramienta gráfica (GUI) para analizar las salidas CSV de todas las herramientas EZ Tools. Admite filtrado, ordenamiento, agrupación de columnas y formato condicional.

```powershell
# Launch Timeline Explorer and open CSV output
TimelineExplorer.exe "C:\Cases\Output\MFT_output.csv"
```

**Características clave de Timeline Explorer:**
- Filtrado por columna con expresiones regulares
- Formato condicional para anomalías en marcas de tiempo
- Ordenamiento por múltiples columnas para análisis cronológico
- Exportación de resultados filtrados a nuevos archivos CSV
- Marcado de filas de interés

## Flujo de trabajo de la investigación

### Paso 1: Recolección de artefactos con KAPE

```powershell
# Full triage collection from forensic image mounted at E:
kape.exe --tsource E: --tdest C:\Cases\Case001\Collected --target KapeTriage --vhdx TriageImage --zv false
```

### Paso 2: Procesamiento de artefactos con EZ Tools

```powershell
# Process all collected artifacts
kape.exe --msource C:\Cases\Case001\Collected --mdest C:\Cases\Case001\Processed --module !EZParser
```

### Paso 3: Análisis de la línea de tiempo

1. Abrir los archivos CSV procesados en Timeline Explorer
2. Ordenar por columnas de marca de tiempo para establecer el orden cronológico
3. Filtrar por extensiones de archivo, rutas o ID de eventos específicos
4. Cruzar las marcas de tiempo de MFT con las entradas del registro de eventos
5. Identificar timestomping comparando las marcas de tiempo $SI y $FN
6. Documentar los hallazgos con marcadores y vistas filtradas exportadas

### Paso 4: Detección de timestomping

```powershell
# In Timeline Explorer, compare these columns:
# Created0x10 ($STANDARD_INFORMATION) vs Created0x30 ($FILE_NAME)
# If Created0x10 < Created0x30, timestomping is indicated
# $FILE_NAME timestamps are harder to manipulate than $STANDARD_INFORMATION
```

## Referencia de artefactos forenses

| Herramienta | Artefacto | Ubicación |
|-------------|-----------|-----------|
| MFTECmd | $MFT | Raíz del volumen NTFS |
| MFTECmd | $J (USN Journal) | $Extend\$UsnJrnl:$J |
| PECmd | Archivos Prefetch | C:\Windows\Prefetch\*.pf |
| RECmd | NTUSER.DAT | C:\Users\{user}\NTUSER.DAT |
| RECmd | Colmena SYSTEM | C:\Windows\System32\config\SYSTEM |
| RECmd | Colmena SAM | C:\Windows\System32\config\SAM |
| RECmd | Colmena SOFTWARE | C:\Windows\System32\config\SOFTWARE |
| EvtxECmd | Registros de eventos | C:\Windows\System32\winevt\Logs\*.evtx |
| LECmd | Archivos LNK | C:\Users\{user}\AppData\Roaming\Microsoft\Windows\Recent\ |
| JLECmd | Jump lists | C:\Users\{user}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\ |
| SBECmd | Shellbags | Colmenas del registro NTUSER.DAT y UsrClass.dat |

## Escenarios comunes de investigación

### Evidencia de ejecución de malware
1. Analizar Prefetch con PECmd para identificar binarios ejecutados
2. Cruzar con MFT para obtener marcas de tiempo de creación de archivos
3. Verificar Amcache.hve con RECmd para obtener hashes SHA1 de ejecutables
4. Correlacionar con entradas del registro de eventos de creación de procesos (Event ID 4688)

### Investigación de exfiltración de datos
1. Analizar el USN Journal con MFTECmd en busca de operaciones de renombrado/eliminación de archivos
2. Analizar archivos LNK con LECmd para documentos accedidos recientemente
3. Revisar Shellbags con SBECmd para actividad de navegación de directorios
4. Verificar conexiones de dispositivos USB en el registro SYSTEM con RECmd

### Detección de movimiento lateral
1. Analizar Security.evtx con EvtxECmd para eventos de inicio de sesión (4624, 4625)
2. Analizar registros de eventos relacionados con RDP (Microsoft-Windows-TerminalServices)
3. Cruzar con accesos a recursos compartidos de red desde registros SMB
4. Revisar tareas programadas y servicios en busca de mecanismos de persistencia

## Formato de salida e integración

Todas las herramientas EZ Tools generan salida CSV que puede:
- Analizarse en Timeline Explorer para investigación visual
- Importarse en Splunk, Elastic u otras plataformas SIEM
- Procesarse mediante scripts de Python/PowerShell para análisis automatizado
- Combinarse en superlíneas de tiempo utilizando log2timeline/Plaso

## Referencias

- Herramientas de Eric Zimmerman: https://ericzimmerman.github.io/
- Documentación de KAPE: https://ericzimmerman.github.io/KapeDocs/
- Capacitación SANS EZ Tools: https://www.sans.org/tools/ez-tools
- SANS FOR508: Advanced Incident Response and Threat Hunting
- SANS FOR498: Battlefield Forensics & Data Acquisition
