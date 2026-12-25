---
name: conducting-memory-forensics-with-volatility
description: 'Realiza un análisis forense de memoria utilizando Volatility 3 para extraer evidencia de la ejecución de malware, inyección de procesos, conexiones de red y robo de credenciales desde capturas de RAM durante una respuesta a incidentes. Cubre adquisición de memoria, análisis de procesos, inspección de DLLs y detección de malware. Se activa para solicitudes que involucren forensia de memoria, análisis de RAM, marco Volatility, investigación de dumps de memoria, análisis de evidencia volátil o adquisición en tiempo real de memoria.

  '
domain: cybersecurity
subdomain: incident-response
tags:
- memory-forensics
- volatility
- RAM-analysis
- process-injection
- DFIR
mitre_attack:
- T1055
- T1003.001
- T1014
- T1059.001
- T1620
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---

# Realizar Forensia de Memoria con Volatility

## Cuándo Usar

- Un punto final ha sido contener durante un incidente activo y debe preservarse evidencia volátil
- Alertas EDR sugieren inyección de procesos o malware sin archivos que solo existe en memoria
- Claves de cifrado necesitan recuperarse de un sistema infectado con ransomware antes del apagado
- Se sospecha robo de credenciales (Mimikatz, dumping de LSASS) y debe confirmarse la evidencia
- Se sospecha una compromisión por rootkit o nivel kernel y el análisis basado en disco es insuficiente

**No usar** para analizar imágenes de disco o artefactos del sistema de archivos; use herramientas de forensia de disco (Autopsy, FTK) para estas tareas.

## Requisitos Previos

- Herramienta de adquisición de memoria desplegada o disponible: WinPmem, Magnet RAM Capture, DumpIt, o AVML (Linux)
- Volatility 3 instalado con Python 3.8+ y tablas de símbolos requeridas
- Almacenamiento suficiente para dumps de memoria (igual al tamaño de la RAM del sistema, típicamente 8-64 GB)
- Reglas YARA para detección de malware en memoria (base de firmas de Florian Roth, reglas personalizadas)
- Baseline de procesos y DLLs normales para la versión del OS que se está analizando
- Documentación de cadena de custodia para el manejo de evidencia

## Flujo de Trabajo

### Paso 1: Adquirir Imagen de Memoria

Captura RAM desde el sistema objetivo usando un método forensemente sólido:

**Windows (WinPmem):**
```
winpmem_mini_x64.exe output.raw
```

**Windows (Magnet RAM Capture):**
```
MagnetRAMCapture.exe
# GUI-based, select output path, generates .raw file
```

**Windows (DumpIt):**
```
DumpIt.exe
# Creates memory dump in current directory automatically
```

**Linux (AVML - Acquire Volatile Memory for Linux):**
```
./avml output.lime
```

Documentar metadatos de adquisición:
```
Acquisition Record:
━━━━━━━━━━━━━━━━━
Target Host:      WKSTN-042
RAM Size:         16 GB
Dump File:        WKSTN-042_20251115_1445.raw
Dump Size:        16,843,612,160 bytes
SHA-256:          a4b3c2d1e5f6...
Acquisition Tool: WinPmem 4.0
Acquired By:      [Analyst Name]
Timestamp:        2025-11-15T14:45:00Z
```

### Paso 2: Identificar el Sistema Operativo y Perfil

Volatility 3 identifica automáticamente el OS, pero verifique:

```bash
# Get system information
vol -f WKSTN-042_20251115_1445.raw windows.info

# Output includes:
# OS: Windows 10 22H2 (Build 19045.3693)
# Kernel Base: 0xf8066c200000
# DTB: 0x1aa000
# Symbols: ntkrnlmp.pdb
```

### Paso 3: Analizar Procesos en Ejecución

Examine el árbol de procesos para actividad sospechosa:

```bash
# List all running processes
vol -f memory.raw windows.pslist

# Show process tree (parent-child relationships)
vol -f memory.raw windows.pstree

# Scan for hidden/unlinked processes (rootkit detection)
vol -f memory.raw windows.psscan

# Compare pslist vs psscan to find hidden processes
# Processes in psscan but NOT in pslist may be hidden by rootkits
```

Indicadores clave de compromiso en el análisis de procesos:
- `svchost.exe` ejecutándose sin parámetro `-k` o con padre incorrecto (debería ser `services.exe`)
- `csrss.exe` o `lsass.exe` con proceso padre anormal
- Procesos con nombres mal escritos (`scvhost.exe`, `lssas.exe`)
- Procesos inusuales spawnados por `outlook.exe`, `winword.exe` o `excel.exe`
- Múltiples instancias de procesos que deberían ser singleton (`lsass.exe`, `smss.exe`)

### Paso 4: Investigar Conexiones de Red

Extraer conexiones activas y recientemente cerradas:

```bash
# List all network connections
vol -f memory.raw windows.netscan

# Focus output fields:
# Offset    Proto  LocalAddr     LocalPort  ForeignAddr    ForeignPort  State     PID  Owner
# 0xe10...  TCPv4  10.1.5.42     49721     185.220.101.42  443         ESTAB     3847  update.exe
```

Cruce con el árbol de procesos para identificar comunicaciones C2. Busque:
- Conexiones a IPs externas desde procesos inesperados
- Puertos altos conectándose a 443/80 desde procesos no navegador
- Conexiones desde `svchost.exe` o procesos del sistema a IPs externas

### Paso 5: Detectar Inyección de Procesos y Malware

Use malfind para identificar código inyectado y malware residente en memoria:

```bash
# Detect injected code in processes
vol -f memory.raw windows.malfind

# Output shows:
# PID  Process       Start      End        Tag  Protection  Hexdump/Disassembly
# 3847 explorer.exe  0x2a10000  0x2a14000  VadS PAGE_EXECUTE_READWRITE
# MZ header detected - injected PE

# Dump suspicious process memory
vol -f memory.raw windows.memmap --pid 3847 --dump

# List DLLs loaded by a suspicious process
vol -f memory.raw windows.dlllist --pid 3847

# Scan memory with YARA rules
vol -f memory.raw windows.yarascan --yara-file malware_rules.yar
```

### Paso 6: Extraer Credenciales y Artefactos

Recuperar datos sensibles desde la memoria:

```bash
# Dump registry hives from memory (for password hash extraction)
vol -f memory.raw windows.registry.hivelist
vol -f memory.raw windows.hashdump

# Extract command line history
vol -f memory.raw windows.cmdline

# List handles (files, registry keys, mutexes)
vol -f memory.raw windows.handles --pid 3847

# Extract clipboard contents
vol -f memory.raw windows.clipboard

# Dump cached files from memory
vol -f memory.raw windows.dumpfiles --pid 3847
```

### Paso 7: Generar Informe Forense

Compilar hallazgos en un informe estructurado de análisis que documente toda la evidencia extraída de la memoria:

- Anomalías de procesos con PIDs, procesos padres y timestamps
- Conexiones de red con contexto del proceso asociado
- Regiones de código inyectado con banderas de protección de memoria
- IOCs extraídos (hashes, IPs, dominios, mutexes, claves de registro)
- Coincidencias de reglas YARA con nombres de regla y offsets de coincidencia
- Exposición de credenciales (hashes encontrados, cuentas en riesgo)

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Evidencia Volátil** | Datos que existen solo en RAM y se pierden cuando el sistema se apaga; incluye procesos en ejecución, conexiones de red, claves de cifrado |
| **Inyección de Procesos** | Técnica donde malware inserta código en el espacio de memoria de un proceso legítimo para evadir la detección (malfind detecta esto) |
| **EPROCESS** | Estructura del kernel de Windows que representa un proceso; psscan busca estas estructuras incluso cuando están desconectadas de la lista activa de procesos |
| **VAD (Virtual Address Descriptor)** | Estructura del kernel de Windows que rastrea regiones de memoria asignadas a un proceso; malfind examina VADs para regiones ejecutables pero no respaldadas por archivos |
| **Tablas de Símbolos** | Estructuras específicas del OS que Volatility 3 utiliza para analizar la memoria; descargadas automáticamente según la versión detectada del OS |
| **PAGE_EXECUTE_READWRITE** | Bandera de protección de memoria indicando una región es legible, writable y ejecutable; común indicador de código malicioso inyectado |
| **Malware Residente en Memoria** | Malware que opera completamente en RAM sin escribir archivos persistentes en disco, haciéndolo invisible a antivirus tradicionales basados en disco |

## Herramientas y Sistemas

- **Volatility 3**: Marco de código abierto principal para forensia de memoria; reescrito en Python 3 con resolución automática de símbolos
- **WinPmem / DumpIt / Magnet RAM Capture**: Herramientas de adquisición de memoria para sistemas Windows
- **AVML (Acquire Volatile Memory for Linux)**: Herramienta de código abierto de Microsoft para adquisición de memoria en Linux
- **YARA**: Motor de coincidencia de patrones para escanear dumps de memoria contra firmas y reglas de comportamiento de malware
- **MemProcFS**: Herramienta de análisis de memoria que presenta la memoria como un sistema de archivos virtual para navegación intuitiva

## Escenarios Comunes

### Escenario: Detectar Cobalt Strike Beacon en Memoria

**Contexto**: EDR detecta actividad sospechosa de named pipe pero no puede identificar la fuente. Se adquiere un dump de memoria desde el punto final sospechoso para análisis.

**Enfoque**:
1. Ejecute `windows.pstree` para identificar el árbol de procesos y detectar relaciones padre-hijo anormales
2. Ejecute `windows.malfind` para detectar regiones de código inyectado, especialmente en `svchost.exe` o `rundll32.exe`
3. Extraiga la región de memoria inyectada y escanee con reglas YARA para firmas del beacon de Cobalt Strike
4. Ejecute `windows.netscan` para identificar conexiones C2 y correlacionar con el PID del proceso inyectado
5. Extraiga la configuración del beacon (URLs C2, tiempo de sueño, jitter, watermark) usando CobaltStrikeParser
6. Ejecute `windows.cmdline` para identificar comandos ejecutados posterior a la explotación

**Errores Comunes**:
- Analizar solo la lista de procesos sin ejecutar malfind (falta código inyectado en procesos legítimos)
- No capturar memoria antes de aislar el punto final (la contención EDR puede activar la autoeliminación del malware)
- Usar perfiles de Volatility 2 en lugar de resolución automática de símbolos de Volatility 3 en versiones más nuevas de Windows