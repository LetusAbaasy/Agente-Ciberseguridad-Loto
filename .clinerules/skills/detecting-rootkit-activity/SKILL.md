---
name: deteccion-de-actividad-de-rootkit
description: 'Detecta la presencia de rootkits en sistemas comprometidos identificando
  procesos ocultos, llamadas al sistema interceptadas (hooked), estructuras del kernel
  modificadas y conexiones de red encubiertas mediante análisis forense de memoria
  con Volatility, detección de vista cruzada (cross-view) y herramientas como GMER,
  rkhunter, chkrootkit y RootkitRevealer. Úsalo cuando las herramientas estándar
  (Administrador de tareas, netstat, AV/EDR) no muestren nada anormal pero se sospeche
  un compromiso.

  '
domain: ciberseguridad
subdomain: analisis-de-malware
tags:
- malware
- rootkit
- deteccion
- analisis-de-kernel
- forense-de-memoria
nist_csf:
- DE.AE-02
- RS.AN-03
- ID.RA-01
- DE.CM-01
mitre_attack:
- T1014
- T1547.006
- T1564.001
- T1574.006
---

# Detección de actividad de rootkit

## Cuándo usar

- El sistema muestra signos de compromiso pero las herramientas estándar (Administrador de tareas, netstat) no muestran nada anormal
- El antivirus/EDR detecta firmas de rootkit pero no puede identificar el mecanismo de ocultamiento específico
- El análisis forense de memoria revela discrepancias entre las estructuras de datos del kernel y la salida de las herramientas en modo usuario
- Al investigar una amenaza persistente que sobrevive a los intentos de remediación y reinicios del sistema
- Al validar la integridad del sistema tras una sospecha de compromiso a nivel de kernel

**No usar** como método de detección de primera línea; comience con el triaje estándar de malware y escale al análisis de rootkit cuando se sospeche comportamiento de ocultamiento.

## Prerrequisitos

- Volatility 3 para análisis forense de memoria y análisis de estructuras del kernel
- GMER o Rootkit Revealer (Windows) para escaneo en sistemas en vivo
- rkhunter y chkrootkit (Linux) para comprobaciones de integridad del sistema de archivos y procesos
- Herramientas Sysinternals (Process Explorer, Autoruns, RootkitRevealer) para análisis en Windows
- Volcado de memoria del sistema sospechoso (WinPmem, LiME)
- Línea base limpia del SO para comparación (hashes conocidos como seguros de módulos del kernel)

## Flujo de trabajo

### Paso 1: Detección de vista cruzada para procesos ocultos

Comparar las listas de procesos de diferentes fuentes de datos para encontrar discrepancias:

```bash
# Volatility: Compare process enumeration methods
# pslist - walks ActiveProcessLinks (EPROCESS linked list - what rootkits manipulate)
vol3 -f memory.dmp windows.pslist > pslist_output.txt

# psscan - scans physical memory for EPROCESS pool tags (rootkit-resistant)
vol3 -f memory.dmp windows.psscan > psscan_output.txt

# Compare outputs to find hidden processes
python3 << 'PYEOF'
pslist_pids = set()
psscan_pids = set()

with open("pslist_output.txt") as f:
    for line in f:
        parts = line.split()
        if len(parts) > 1 and parts[1].isdigit():
            pslist_pids.add(int(parts[1]))

with open("psscan_output.txt") as f:
    for line in f:
        parts = line.split()
        if len(parts) > 1 and parts[1].isdigit():
            psscan_pids.add(int(parts[1]))

hidden = psscan_pids - pslist_pids
if hidden:
    print(f"[!] HIDDEN PROCESSES DETECTED (in psscan but not pslist):")
    for pid in hidden:
        print(f"    PID: {pid}")
else:
    print("[*] No hidden processes detected via cross-view analysis")
PYEOF
```

### Paso 2: Detectar interceptación de llamadas al sistema (hooking)

Identificar ganchos (hooks) en la System Service Descriptor Table (SSDT) y en las Import Address Tables:

```bash
# Check SSDT for hooked system calls
vol3 -f memory.dmp windows.ssdt

# Identify hooks pointing outside ntoskrnl.exe or win32k.sys
vol3 -f memory.dmp windows.ssdt | grep -v "ntoskrnl\|win32k"

# Check for Inline hooks (detour patching)
vol3 -f memory.dmp windows.apihooks --pid 4  # System process

# IDT (Interrupt Descriptor Table) analysis
vol3 -f memory.dmp windows.idt

# Check for IRP (I/O Request Packet) hooking on drivers
vol3 -f memory.dmp windows.driverscan
vol3 -f memory.dmp windows.driverirp
```

```
Types of Rootkit Hooks:
━━━━━━━━━━━━━━━━━━━━━
SSDT Hook:         Modifies System Service Descriptor Table entries to redirect
                   system calls through rootkit code (filters process/file listings)

IAT Hook:          Patches Import Address Table of a process to intercept API calls
                   before they reach the kernel

Inline Hook:       Overwrites the first bytes of a function with a JMP to rootkit code
                   (detour/trampoline technique)

IRP Hook:          Intercepts I/O Request Packets to filter disk/network operations
                   at the driver level

DKOM:              Direct Kernel Object Manipulation - unlinking structures like
                   EPROCESS from the ActiveProcessLinks list without hooking
```

### Paso 3: Analizar módulos del kernel y controladores

Identificar controladores de kernel no autorizados que puedan ser componentes de rootkit:

```bash
# List all loaded kernel modules
vol3 -f memory.dmp windows.modules

# Scan for drivers in memory (including hidden/unlinked)
vol3 -f memory.dmp windows.driverscan

# Compare module lists to find hidden drivers
vol3 -f memory.dmp windows.modscan > modscan.txt
vol3 -f memory.dmp windows.modules > modules.txt

# Check driver signatures and verify against known-good baselines
vol3 -f memory.dmp windows.verinfo

# Dump suspicious driver for static analysis
vol3 -f memory.dmp windows.moddump --base 0xFFFFF80012340000 --dump
```

### Paso 4: Detectar ocultamiento de archivos y del registro

Identificar archivos y claves del registro ocultos por el rootkit:

```bash
# Linux rootkit detection with rkhunter
rkhunter --check --skip-keypress --report-warnings-only

# chkrootkit scanning
chkrootkit -q

# Windows: Compare filesystem views
# Live system file listing vs Volatility filescan
vol3 -f memory.dmp windows.filescan > mem_files.txt

# Check for hidden registry keys
vol3 -f memory.dmp windows.registry.hivelist
vol3 -f memory.dmp windows.registry.printkey --key "SYSTEM\CurrentControlSet\Services"

# Look for hidden services (loaded but not in service registry)
vol3 -f memory.dmp windows.svcscan | grep -i "kernel"
```

### Paso 5: Análisis de conexiones de red

Encontrar conexiones de red ocultas y puertas traseras (backdoors):

```bash
# Memory-based network connection enumeration
vol3 -f memory.dmp windows.netscan

# Compare with live netstat (if available) to find hidden connections
# Hidden connections: present in memory but not shown by netstat

# Look for raw sockets (often used by rootkits for covert communication)
vol3 -f memory.dmp windows.netscan | grep RAW

# Check for network filter drivers (NDIS hooks)
vol3 -f memory.dmp windows.driverscan | grep -i "ndis\|tcpip\|afd"

# Analyze callback routines registered by drivers
vol3 -f memory.dmp windows.callbacks
```

### Paso 6: Verificación de integridad

Verificar la integridad de los archivos del sistema y del kernel:

```bash
# Check kernel code integrity (compare in-memory kernel to on-disk copy)
vol3 -f memory.dmp windows.moddump --base 0xFFFFF80070000000 --dump
# Compare SHA-256 of dumped ntoskrnl.exe with known-good copy

# Windows: System File Checker (on live system)
sfc /scannow

# Linux: Package integrity verification
rpm -Va  # RPM-based systems
debsums -c  # Debian-based systems

# Compare critical system binaries
find /bin /sbin /usr/bin /usr/sbin -type f -exec sha256sum {} \; > current_hashes.txt
# Compare against baseline: diff baseline_hashes.txt current_hashes.txt

# YARA scan for known rootkit signatures
vol3 -f memory.dmp yarascan.YaraScan --yara-file rootkit_rules.yar
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Rootkit** | Malware diseñado para mantener acceso persistente y privilegiado mientras oculta su presencia ante administradores de sistemas y herramientas de seguridad |
| **DKOM** | Manipulación directa de objetos del kernel (Direct Kernel Object Manipulation); técnica de modificar estructuras de datos del kernel (p. ej., desvincular EPROCESS) para ocultar objetos sin hooking |
| **SSDT Hooking** | Reemplazar entradas en la System Service Descriptor Table para interceptar y filtrar los resultados de llamadas al sistema (ocultar procesos, archivos, conexiones) |
| **Inline Hooking** | Parchear las primeras instrucciones de una función con un salto hacia código de rootkit; el rootkit puede filtrar la salida de la función antes de devolverla |
| **Detección de vista cruzada** | Comparar resultados de múltiples métodos de enumeración (recorrido de lista enlazada frente a escaneo de memoria) para identificar discrepancias causadas por ocultamiento |
| **Controlador de kernel** | Código que se ejecuta en modo kernel (Ring 0) con acceso total al sistema; los rootkits usan controladores maliciosos para obtener control a nivel de kernel |
| **Bootkits** | Rootkits que infectan el proceso de arranque (MBR, VBR o firmware UEFI) para cargarse antes que el sistema operativo y las herramientas de seguridad |

## Herramientas y sistemas

- **Volatility**: Marco de análisis forense de memoria que proporciona detección de vista cruzada, análisis de SSDT e inspección de estructuras del kernel para la detección de rootkits
- **GMER**: Herramienta gratuita de detección de rootkits para Windows que escanea en busca de hooks SSDT, IDT e IRP, así como procesos/archivos/registro ocultos
- **rkhunter**: Herramienta de detección de rootkits para Linux que comprueba firmas conocidas de rootkits, archivos sospechosos y modificaciones de binarios del sistema
- **chkrootkit**: Herramienta para Linux orientada a detectar presencia de rootkits mediante comprobaciones basadas en firmas y anomalías
- **Sysinternals RootkitRevealer**: Herramienta de Microsoft que compara los resultados de las API de Windows con escaneos sin procesar del sistema de archivos/registro para encontrar discrepancias

## Escenarios comunes

### Escenario: Investigación de un sistema donde las herramientas estándar no muestran compromiso

**Contexto**: Un endpoint muestra balizas de red (beaconing) hacia una IP de C2 conocida en los registros del firewall, pero el EDR local, el Administrador de tareas y netstat no muestran procesos ni conexiones sospechosos. Se ha adquirido un volcado de memoria para análisis.

**Enfoque**:
1. Ejecutar `psscan` en Volatility y comparar con `pslist` para identificar procesos ocultos mediante DKOM
2. Ejecutar `windows.ssdt` para comprobar si hay hooks en llamadas al sistema que filtren listados de procesos y red
3. Ejecutar `windows.malfind` para detectar código inyectado en procesos legítimos
4. Ejecutar `windows.netscan` para encontrar conexiones de red ocultas a las herramientas en modo usuario
5. Ejecutar `windows.driverscan` para identificar controladores de kernel maliciosos que habiliten el ocultamiento
6. Volcar el controlador del rootkit y analizarlo con Ghidra para comprender su mecanismo de hooking
7. Verificar persistencia de arranque (modificaciones en MBR/VBR, implantes en firmware UEFI)

**Errores comunes**:
- Ejecutar herramientas de detección en el sistema comprometido en vivo (el rootkit puede ocultarse o subvertirlas)
- Asumir la integridad del kernel porque no se encuentran hooks SSDT (el rootkit puede usar DKOM o hooks inline en su lugar)
- No verificar componentes de rootkit tanto en modo usuario como en modo kernel (muchos rootkits tienen ambos)
- Confiar en los resultados del escáner de rootkits en un sistema en vivo; verifique siempre con análisis forense de memoria sin conexión

## Formato de salida

```
ROOTKIT DETECTION ANALYSIS REPORT
====================================
Dump File:        memory.dmp
System:           Windows 10 21H2 x64
Analysis Tool:    Volatility 3.2

CROSS-VIEW DETECTION
Process List Comparison:
  pslist processes:  127
  psscan processes:  129
  [!] HIDDEN PROCESSES: 2
    PID 6784: sysmon64.exe (hidden rootkit component)
    PID 6812: netfilter.exe (hidden network filter)

SSDT HOOK ANALYSIS
[!] Entry 0x004A (NtQuerySystemInformation) hooked -> driver.sys+0x1200
[!] Entry 0x0055 (NtQueryDirectoryFile) hooked -> driver.sys+0x1400
[!] Entry 0x0119 (NtDeviceIoControlFile) hooked -> driver.sys+0x1600
Hook Target: driver.sys at 0xFFFFF800ABCD0000 (unsigned, suspicious)

KERNEL DRIVER ANALYSIS
[!] driver.sys - No digital signature, loaded at 0xFFFFF800ABCD0000
    Size: 45,056 bytes
    SHA-256: abc123def456...
    IRP Hooks: IRP_MJ_CREATE, IRP_MJ_DEVICE_CONTROL
    Registry: HKLM\SYSTEM\CurrentControlSet\Services\MalDriver

HIDDEN NETWORK CONNECTIONS
PID 6812: 10.1.5.42:49152 -> 185.220.101.42:443 (ESTABLISHED)
  - Not visible via netstat or user-mode tools
  - Filtered by NtDeviceIoControlFile SSDT hook

ROOTKIT CAPABILITIES
- Process hiding (DKOM + SSDT)
- File hiding (NtQueryDirectoryFile hook)
- Network connection hiding (NtDeviceIoControlFile hook)
- Kernel-mode persistence (driver service)

REMEDIATION
- Boot from clean media for offline remediation
- Remove malicious driver from offline registry
- Verify MBR/VBR/UEFI integrity for boot persistence
- Full system rebuild recommended for kernel-level compromise
```