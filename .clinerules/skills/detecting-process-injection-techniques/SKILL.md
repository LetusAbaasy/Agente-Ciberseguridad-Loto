---
name: deteccion-de-tecnicas-de-inyeccion-de-procesos
description: 'Detecta y analiza técnicas de inyección de procesos utilizadas por malware,
  incluida la inyección clásica de DLL, vaciado de procesos (process hollowing),
  inyección APC, secuestro de hilos y carga reflectiva. Utiliza análisis forense de
  memoria, monitoreo de API y análisis de comportamiento para identificar artefactos
  de inyección. Se activa para solicitudes que involucren detección de inyección de
  procesos, análisis de inyección de código, investigación de procesos vaciados o
  detección de amenazas en memoria.

  '
domain: ciberseguridad
subdomain: analisis-de-malware
tags:
- malware
- inyeccion-de-procesos
- deteccion
- forense-de-memoria
- evasion-de-defensas
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
nist_csf:
- DE.AE-02
- RS.AN-03
- ID.RA-01
- DE.CM-01
mitre_attack:
- T1027
- T1055
- T1140
- T1497
- T1070
---

# Detección de técnicas de inyección de procesos

## Cuándo usar

- Alertas de EDR sobre secuencias sospechosas de llamadas a API (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread)
- Un proceso legítimo (explorer.exe, svchost.exe) exhibe conexiones de red u operaciones de archivos inesperadas
- El análisis forense de memoria revela código ejecutable en regiones de memoria que no deberían contenerlo
- Al investigar ataques de tipo living-off-the-land donde el malware se oculta dentro de procesos de confianza
- Al crear lógica de detección para técnicas de inyección específicas en reglas de EDR o SIEM

**No usar** para el análisis estándar de carga de DLL; la inyección implica la colocación no autorizada de código en un proceso sin la cooperación de dicho proceso.

## Prerrequisitos

- Volatility 3 para análisis forense de memoria de artefactos de inyección
- Sysmon configurado con los Event ID 8 (CreateRemoteThread) y 10 (ProcessAccess)
- API Monitor o x64dbg para observar llamadas API de inyección en tiempo real
- Process Hacker o Process Explorer para inspeccionar regiones de memoria de procesos
- Comprensión de la gestión de memoria de Windows (VirtualAlloc, VAD, protecciones de página)
- Entorno de análisis aislado para la ejecución y monitoreo seguros de malware

## Flujo de trabajo

### Paso 1: Identificar la inyección mediante análisis forense de memoria

Utilizar Volatility para detectar código inyectado en la memoria del proceso:

```bash
# malfind: Primary injection detection plugin
vol3 -f memory.dmp windows.malfind

# malfind detects:
# - Memory regions with PAGE_EXECUTE_READWRITE (RWX) protection
# - PE headers (MZ signature) in non-image VAD entries
# - Executable memory not backed by a file on disk

# Filter by specific process
vol3 -f memory.dmp windows.malfind --pid 852

# Dump injected memory regions for analysis
vol3 -f memory.dmp windows.malfind --dump

# Check VAD (Virtual Address Descriptor) tree for anomalies
vol3 -f memory.dmp windows.vadinfo --pid 852

# Detect hollowed processes (mapped image doesn't match disk)
vol3 -f memory.dmp windows.hollowfind
```

### Paso 2: Clasificar la técnica de inyección

Identificar qué método de inyección se utilizó en función de los artefactos:

```
Process Injection Techniques and Detection Artifacts:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

1. Classic DLL Injection
   APIs: OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread
   Artifact: Loaded DLL in target process not present in known-good baseline
   Detection: New DLL in dlllist not matching disk hash, CreateRemoteThread event

2. Process Hollowing (RunPE)
   APIs: CreateProcess(SUSPENDED) -> NtUnmapViewOfSection -> VirtualAllocEx ->
         WriteProcessMemory -> SetThreadContext -> ResumeThread
   Artifact: Process image in memory doesn't match file on disk
   Detection: hollowfind plugin, mismatched PE headers vs disk file

3. APC Injection
   APIs: OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> QueueUserAPC
   Artifact: Alertable thread has queued APC pointing to injected code
   Detection: Thread start addresses outside known modules

4. Thread Hijacking
   APIs: OpenProcess -> VirtualAllocEx -> WriteProcessMemory ->
         SuspendThread -> GetThreadContext -> SetThreadContext -> ResumeThread
   Artifact: Thread instruction pointer changed to injected code
   Detection: Thread context modification, EIP/RIP outside module boundaries

5. Reflective DLL Injection
   APIs: VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread (to reflective loader)
   Artifact: DLL loaded in memory but NOT in loaded module list
   Detection: malfind (PE in non-image memory), module not in ldrmodules

6. Process Doppelganging
   APIs: NtCreateTransaction -> NtCreateFile(transacted) -> NtWriteFile ->
         NtCreateSection -> NtRollbackTransaction -> NtCreateProcessEx
   Artifact: Process created from transacted file that was rolled back
   Detection: Process with no corresponding file on disk

7. AtomBombing
   APIs: GlobalAddAtom -> NtQueueApcThread (with GlobalGetAtomName)
   Artifact: Code stored in global atom table, APC triggers copy to target
   Detection: Unusual atom table entries, APC injection indicators
```

### Paso 3: Detectar la inyección mediante eventos de Sysmon

Analizar datos de Sysmon y del registro de eventos de Windows:

```bash
# Sysmon Event ID 8: CreateRemoteThread
# Detect when one process creates a thread in another
wevtutil qe "Microsoft-Windows-Sysmon/Operational" \
  /q:"*[System[EventID=8]]" /f:text /c:20

# Sysmon Event ID 10: ProcessAccess
# Detect suspicious access rights to other processes
# DesiredAccess containing PROCESS_VM_WRITE (0x0020) + PROCESS_CREATE_THREAD (0x0002)
wevtutil qe "Microsoft-Windows-Sysmon/Operational" \
  /q:"*[System[EventID=10]]" /f:text /c:20

# Sysmon Event ID 1: Process Creation
# Detect process hollowing via suspicious parent-child relationships
wevtutil qe "Microsoft-Windows-Sysmon/Operational" \
  /q:"*[System[EventID=1]]" /f:text /c:20
```

```python
# Parse Sysmon events for injection indicators
import xml.etree.ElementTree as ET
import subprocess

# Query CreateRemoteThread events
result = subprocess.run(
    ["wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational",
     "/q:*[System[EventID=8]]", "/f:xml", "/c:100"],
    capture_output=True, text=True
)

suspicious_injections = []
for event_xml in result.stdout.split("</Event>"):
    if not event_xml.strip():
        continue
    try:
        root = ET.fromstring(event_xml + "</Event>")
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
        data = {}
        for d in root.findall(".//e:EventData/e:Data", ns):
            data[d.get("Name")] = d.text

        source = data.get("SourceImage", "")
        target = data.get("TargetImage", "")

        # Flag injections from unusual sources into system processes
        system_procs = ["svchost.exe", "explorer.exe", "lsass.exe", "winlogon.exe"]
        if any(p in target.lower() for p in system_procs):
            if not any(p in source.lower() for p in ["csrss.exe", "services.exe", "lsass.exe"]):
                print(f"[!] Suspicious injection: {source} -> {target}")
                suspicious_injections.append(data)
    except:
        pass
```

### Paso 4: Analizar el código inyectado

Examinar la carga útil inyectada para comprender su propósito:

```bash
# Dump injected code from Volatility malfind
vol3 -f memory.dmp windows.malfind --pid 852 --dump

# Analyze the dumped region
file malfind.*.dmp

# If it contains a PE (MZ header), analyze as a standalone executable
python3 << 'PYEOF'
import pefile

# Attempt to parse as PE
try:
    pe = pefile.PE("malfind.852.0x400000.dmp")
    print("Injected PE detected!")
    print(f"  Architecture: {'x64' if pe.FILE_HEADER.Machine == 0x8664 else 'x86'}")
    print(f"  Imports:")
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            print(f"    {entry.dll.decode()}: {len(entry.imports)} functions")
except:
    print("Not a valid PE - likely shellcode")
    # Analyze as shellcode
    with open("malfind.852.0x400000.dmp", "rb") as f:
        shellcode = f.read()
    print(f"  Size: {len(shellcode)} bytes")
    print(f"  First bytes: {shellcode[:32].hex()}")
PYEOF

# Disassemble shellcode
python3 -c "
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
with open('malfind.852.0x400000.dmp', 'rb') as f:
    code = f.read()[:256]
md = Cs(CS_ARCH_X86, CS_MODE_64)
for insn in md.disasm(code, 0x400000):
    print(f'  0x{insn.address:X}: {insn.mnemonic} {insn.op_str}')
"

# Scan with YARA for known payloads
vol3 -f memory.dmp yarascan.YaraScan --pid 852 --yara-file malware_rules.yar
```

### Paso 5: Mapear a MITRE ATT&CK

Clasificar las técnicas detectadas en el marco ATT&CK:

```
MITRE ATT&CK Process Injection Sub-Techniques (T1055):
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
T1055.001  Dynamic-link Library Injection
T1055.002  Portable Executable Injection
T1055.003  Thread Execution Hijacking
T1055.004  Asynchronous Procedure Call (APC)
T1055.005  Thread Local Storage
T1055.008  Ptrace System Calls (Linux)
T1055.009  Proc Memory (/proc/pid/mem - Linux)
T1055.011  Extra Window Memory Injection
T1055.012  Process Hollowing
T1055.013  Process Doppelganging
T1055.014  VDSO Hijacking (Linux)
T1055.015  ListPlanting
```

### Paso 6: Crear firmas de detección

Construir reglas de detección para la técnica identificada:

```yaml
# Sigma rule for CreateRemoteThread injection
title: Suspicious CreateRemoteThread into System Process
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        EventID: 8
        TargetImage|endswith:
            - '\svchost.exe'
            - '\explorer.exe'
            - '\lsass.exe'
    filter:
        SourceImage|endswith:
            - '\csrss.exe'
            - '\services.exe'
            - '\svchost.exe'
    condition: selection and not filter
level: high
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Inyección de procesos** | Técnica de ejecutar código dentro del espacio de direcciones de otro proceso, normalmente para evadir la detección y heredar el nivel de confianza del objetivo |
| **Vaciado de procesos (Process Hollowing)** | Creación de un proceso legítimo en estado suspendido, desmapeo de su memoria, escritura de código malicioso y reanudación de la ejecución para hacerse pasar por el proceso legítimo |
| **Inyección reflectiva de DLL** | Carga de una DLL en la memoria de un proceso sin utilizar el cargador de Windows, de modo que la DLL no aparezca en la lista de módulos cargados |
| **Inyección APC** | Puesta en cola de una llamada a procedimiento asíncrono (APC) en un hilo del proceso objetivo, haciendo que ejecute código inyectado cuando el hilo entre en un estado alertable |
| **VAD (Virtual Address Descriptor)** | Estructura del kernel de Windows que describe las regiones de memoria en un proceso; las entradas VAD anómalas (permisos RWX, PE sin respaldo de imagen) indican inyección |
| **CreateRemoteThread** | API de Windows que crea un hilo en otro proceso; es el mecanismo principal para la inyección clásica de DLL y muchas otras técnicas de inyección |
| **PAGE_EXECUTE_READWRITE** | Protección de memoria que permite lectura, escritura y ejecución; raramente usada por aplicaciones legítimas, indicador común de código inyectado |

## Herramientas y sistemas

- **Volatility (malfind)**: Complemento de análisis forense de memoria que detecta código inyectado mediante análisis de VAD y escaneo de encabezados PE en regiones de memoria que no son imágenes
- **Sysmon**: Monitor de sistema que proporciona registro detallado de eventos de Windows, incluidos CreateRemoteThread (EID 8) y ProcessAccess (EID 10)
- **Process Hacker**: Herramienta avanzada de administración de procesos que muestra regiones de memoria detalladas, pilas de hilos y módulos inyectados
- **API Monitor**: Herramienta de Windows para monitorear y registrar llamadas API realizadas por procesos, útil para observar secuencias de inyección en tiempo real
- **pe-sieve**: Herramienta que escanea procesos en ejecución en busca de signos de inyección de código, hooking y vaciado (hollowing)

## Escenarios comunes

### Escenario: Investigación de un proceso svchost.exe vaciado

**Contexto**: El EDR alerta sobre svchost.exe realizando conexiones HTTPS hacia una IP externa. Svchost.exe solo debería comunicarse con servicios de Microsoft. Se necesita análisis de memoria para confirmar el vaciado de proceso (process hollowing).

**Enfoque**:
1. Capturar el volcado de memoria del proceso sospechoso svchost.exe
2. Ejecutar `malfind` de Volatility para detectar PE inyectados en la memoria del proceso
3. Comparar la base de imagen en memoria con el hash del archivo svchost.exe en disco
4. Comprobar el proceso padre (debería ser services.exe) y los parámetros de creación
5. Volcar el ejecutable vaciado de la memoria y analizarlo con Ghidra
6. Ejecutar `netscan` para confirmar las conexiones de red desde el proceso vaciado
7. Escanear el código volcado con YARA para identificar la familia de malware

**Errores comunes**:
- Asumir que todas las instancias de svchost.exe son idénticas (cada una carga diferentes DLL de servicio)
- No verificar el proceso padre (los procesos vaciados suelen tener padres incorrectos)
- Depender únicamente de la coincidencia de nombre de proceso (los atacantes apuntan específicamente a svchost.exe porque se esperan múltiples instancias)
- Pasar por alto el proceso de origen de la inyección que puede haber terminado ya

## Formato de salida

```
PROCESS INJECTION ANALYSIS REPORT
====================================
Dump File:        memory.dmp
Analysis Tool:    Volatility 3.2 + Sysmon

INJECTION DETECTED
Target Process:   svchost.exe (PID: 852)
Source Process:    malware.exe (PID: 2184) [terminated]
Technique:        Process Hollowing (T1055.012)

EVIDENCE
malfind Results:
  PID 852 (svchost.exe):
    Address: 0x00400000
    Size:    184,320 bytes
    Protection: PAGE_EXECUTE_READWRITE
    Header: MZ (PE32 executable)
    NOT backed by disk file

Process Verification:
  Expected Image: C:\Windows\System32\svchost.exe (SHA-256: aaa...)
  In-Memory Image: Unknown PE (SHA-256: bbb...)
  Result: MISMATCH - HOLLOWED PROCESS

Sysmon Events:
  [4688] malware.exe (PID 2184) created svchost.exe (PID 852) SUSPENDED
  [10]   malware.exe accessed svchost.exe with PROCESS_VM_WRITE
  [8]    malware.exe created remote thread in svchost.exe

INJECTED PAYLOAD ANALYSIS
SHA-256:          bbb123def456...
YARA Match:       CobaltStrike_Beacon_x64
Type:             Cobalt Strike Beacon (HTTP)
C2:               hxxps://185.220.101[.]42/updates

MITRE ATT&CK
T1055.012  Process Hollowing
T1071.001  Web Protocols (HTTPS C2)
T1036.005  Match Legitimate Name (svchost.exe)
```