---
name: deteccion-de-tecnicas-de-evasion-en-registros-de-endpoints
description: 'Detecta técnicas de evasión de defensas utilizadas por adversarios en registros
  de endpoints, incluyendo manipulación de registros, modificación de marcas de tiempo (timestomping),
  inyección de procesos y deshabilitación de herramientas de seguridad. Úsese al investigar comportamiento
  sospechoso en endpoints, crear reglas de detección para tácticas de evasión o realizar búsqueda
  de amenazas para actividad sigilosa de adversarios. Se activa para solicitudes relacionadas con
  detección de evasión, análisis de evasión de defensas, detección de manipulación de registros
  o MITRE ATT&CK TA0005.'
domain: ciberseguridad
subdomain: seguridad-de-endpoints
tags:
- endpoint
- edr
- caza-de-amenazas
- evasion-de-defensas
- MITRE-ATT&CK
- ingenieria-de-deteccion
d3fend_techniques:
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
- Platform Hardening
- File Format Verification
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
- T1027
---
# Detección de técnicas de evasión en registros de endpoints

## Cuándo usarlo

Utilice esta habilidad cuando:
- Realice búsqueda de amenazas de técnicas de evasión de defensas de adversarios (MITRE ATT&CK TA0005) en telemetría de endpoints
- Cree reglas de detección para métodos comunes de evasión (inyección de procesos, timestomping, borrado de registros)
- Investigue incidentes en los que los adversarios deshabilitaron o evadieron herramientas de seguridad
- Analice registros de endpoints en busca de indicadores de abuso de binarios de uso legítimo (LOLBin)

**No usar** esta habilidad para evasión a nivel de red (utilice análisis de tráfico de red) ni para ingeniería inversa de malware.

## Requisitos previos

- Sysmon instalado y configurado con reglas de registro exhaustivas (configuración de SwiftOnSecurity u Olaf Hartong)
- Registro de eventos de seguridad de Windows con política de auditoría avanzada habilitada
- Telemetría EDR (CrowdStrike, SentinelOne, Microsoft Defender for Endpoint)
- Plataforma SIEM para correlación de registros (Splunk, Elastic, Sentinel)
- Matriz MITRE ATT&CK Enterprise como referencia de técnicas

## Flujo de trabajo

### Paso 1: Detectar manipulación de registros (T1070)

**Borrado del registro de eventos de Windows (T1070.001)**:
```
# Sysmon Event ID 1 (Process Create) for wevtutil
EventID: 1
CommandLine contains: "wevtutil cl" OR "wevtutil clear-log"

# Security Event ID 1102 - Audit log was cleared
EventID: 1102
Source: Microsoft-Windows-Eventlog

# System Event ID 104 - Event log was cleared
EventID: 104

# PowerShell log clearing
EventID: 1 (Sysmon)
CommandLine contains: "Clear-EventLog" OR "Remove-EventLog"

# Splunk query:
index=windows (EventCode=1102 OR EventCode=104)
  OR (EventCode=1 CommandLine="*wevtutil*cl*")
  OR (EventCode=1 CommandLine="*Clear-EventLog*")
| table _time host user CommandLine EventCode
```

**Timestomping (T1070.006)**:
```
# Sysmon Event ID 2 - File creation time changed
EventID: 2
# Look for creation times set far in the past on recently-written files
# Correlate with Event ID 11 (FileCreate) - if FileCreate is recent but
# creation time in Event ID 2 is old, timestomping is likely

# MDE Advanced Hunting (KQL):
DeviceFileEvents
| where ActionType == "FileTimestampModified"
| where Timestamp > ago(7d)
| extend TimeDiff = datetime_diff('day', Timestamp, ReportedFileCreationTime)
| where TimeDiff > 30
| project Timestamp, DeviceName, FileName, FolderPath,
    ReportedFileCreationTime, InitiatingProcessFileName
```

### Paso 2: Detectar inyección de procesos (T1055)

```
# Sysmon Event ID 8 - CreateRemoteThread
EventID: 8
# Alert when source process is unusual (not system processes)
# Filter out known legitimate: antivirus, debugging tools
SourceImage NOT IN ("C:\Windows\System32\csrss.exe",
                     "C:\Windows\System32\lsass.exe")

# Sysmon Event ID 10 - ProcessAccess with suspicious access masks
EventID: 10
GrantedAccess contains: "0x1F0FFF" OR "0x1FFFFF" OR "0x001F0FFF"
# PROCESS_ALL_ACCESS = 0x1F0FFF (common in injection)
# Filter legitimate: AV accessing all processes

# Sysmon Event ID 25 - Process Tampering
EventID: 25
Type: "Image is replaced"  # Process hollowing indicator

# Splunk detection:
index=sysmon EventCode=8
| where NOT match(SourceImage, "(?i)(csrss|svchost|MsMpEng|defender)")
| stats count by SourceImage TargetImage host
| where count < 5
| sort - count
```

### Paso 3: Detectar deshabilitación de herramientas de seguridad (T1562)

```
# Service stopped events for security services
EventID: 7045 (new service) OR 7036 (service state change)
ServiceName IN ("WinDefend", "Sense", "CrowdStrike Falcon Sensor",
                 "SentinelAgent", "csagent", "MBAMService")

# Sysmon Event ID 1 - Processes that disable Defender
CommandLine contains: "Set-MpPreference -DisableRealtimeMonitoring"
  OR "sc stop WinDefend"
  OR "sc config WinDefend start= disabled"
  OR "net stop" AND ("windefend" OR "sense" OR "csagent")

# Registry modification to disable security features
# Sysmon Event ID 13 - Registry value set
TargetObject contains: "DisableAntiSpyware"
  OR "DisableRealtimeMonitoring"
  OR "DisableBehaviorMonitoring"
Details: "DWORD (0x00000001)"

# MDE KQL:
DeviceRegistryEvents
| where RegistryValueName in ("DisableAntiSpyware", "DisableRealtimeMonitoring")
| where RegistryValueData == "1"
| project Timestamp, DeviceName, RegistryKey, InitiatingProcessFileName
```

### Paso 4: Detectar enmascaramiento (Masquerading - T1036)

```
# Sysmon Event ID 1 - Process with legitimate name from unusual path
EventID: 1
Image contains: "svchost.exe" AND Image NOT starts with: "C:\Windows\System32\"
Image contains: "csrss.exe" AND Image NOT starts with: "C:\Windows\System32\"
Image contains: "lsass.exe" AND Image NOT starts with: "C:\Windows\System32\"

# Process name mismatch (original filename vs. current name)
# Sysmon captures OriginalFileName from PE header
EventID: 1
OriginalFileName != (parsed filename from Image path)

# Double extension files
EventID: 11 (FileCreate)
TargetFilename matches: "*\.pdf\.exe" OR "*\.doc\.exe" OR "*\.jpg\.exe"

# Splunk:
index=sysmon EventCode=1
| eval process_name=mvindex(split(Image,"\\"),-1)
| where (process_name="svchost.exe" AND NOT match(Image,"(?i)C:\\\\Windows\\\\System32"))
  OR (process_name="csrss.exe" AND NOT match(Image,"(?i)C:\\\\Windows\\\\System32"))
| table _time host Image ParentImage CommandLine User
```

### Paso 5: Detectar abuso de LOLBins (T1218, T1127)

```
# Common LOLBin abuse patterns:

# mshta.exe executing remote content
EventID: 1
Image ends with: "mshta.exe"
CommandLine contains: "http" OR "javascript:" OR "vbscript:"

# certutil.exe downloading files
EventID: 1
Image ends with: "certutil.exe"
CommandLine contains: "-urlcache" OR "-decode" OR "-encode"

# regsvr32.exe executing scriptlets
EventID: 1
Image ends with: "regsvr32.exe"
CommandLine contains: "/s /n /u /i:" OR "scrobj.dll"

# rundll32.exe with unusual DLLs
EventID: 1
Image ends with: "rundll32.exe"
CommandLine contains: "javascript:" OR ".js" OR "http:"

# MSBuild executing inline tasks
EventID: 1
Image contains: "MSBuild.exe"
CommandLine NOT contains: ".sln" AND NOT contains: ".csproj"
```

### Paso 6: Construir correlación de reglas de detección

```
# Combine multiple weak signals into high-confidence detection:

# Rule: Potential post-exploitation evasion chain
# Trigger when 3+ evasion techniques observed on same host within 1 hour

# Splunk correlation search:
index=sysmon host=*
| eval technique=case(
    EventCode=2, "timestomping",
    EventCode=8 AND NOT match(SourceImage,"csrss|svchost"), "process_injection",
    EventCode=1 AND match(CommandLine,"(?i)wevtutil.*cl"), "log_clearing",
    EventCode=13 AND match(TargetObject,"DisableRealtimeMonitoring"), "security_disable",
    EventCode=1 AND match(CommandLine,"(?i)(mshta|certutil.*urlcache|regsvr32.*/s.*/n)"), "lolbin_abuse",
    true(), NULL
)
| where isnotnull(technique)
| bin _time span=1h
| stats dc(technique) as technique_count values(technique) as techniques by host _time
| where technique_count >= 3
| sort - technique_count
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Evasión de defensas (TA0005)** | Táctica de MITRE ATT&CK en la que los adversarios intentan evitar ser detectados durante sus operaciones |
| **Inyección de procesos (T1055)** | Técnica de inyectar código en el espacio de memoria de otro proceso para ejecutarse en un contexto confiable |
| **Timestomping (T1070.006)** | Modificación de marcas de tiempo de archivos para hacer que los archivos maliciosos parezcan antiguos y se mezclen con archivos legítimos |
| **Enmascaramiento (T1036)** | Nombrar archivos o procesos maliciosos para que coincidan con archivos legítimos del sistema y evitar su detección |
| **LOLBin** | Living Off the Land Binary; herramienta legítima de Windows reutilizada por adversarios |
| **Eliminación de indicadores (T1070)** | Borrar registros, eliminar archivos o modificar artefactos para eliminar evidencia del compromiso |

## Herramientas y sistemas

- **Sysmon**: Monitoreo avanzado del sistema Windows con visibilidad a nivel de kernel
- **Microsoft Defender for Endpoint**: EDR con búsqueda avanzada (KQL) para detección de evasión
- **CrowdStrike Falcon**: Detección de comportamiento basada en IOA para técnicas de evasión
- **Elastic Security**: SIEM con reglas de detección preconstruidas para técnicas de evasión de ATT&CK
- **Sigma Rules**: Formato de reglas de detección independiente del proveedor con una extensa biblioteca de reglas de evasión

## Errores comunes

- **Fatiga de alertas por reglas de inyección de procesos**: Muchas herramientas legítimas (AV, accesibilidad) realizan inyección de procesos. Mantenga una lista blanca de procesos de origen conocidos y legítimos.
- **Omisión de Event ID 8/10 de Sysmon**: Las configuraciones predeterminadas de Sysmon pueden no capturar `CreateRemoteThread` ni `ProcessAccess`. Utilice una configuración exhaustiva de Sysmon.
- **Ignorar el contexto del proceso padre**: Una línea de comandos sospechosa de `cmd.exe` solo es preocupante si el padre de `cmd.exe` es inusual (p. ej., Excel iniciando `cmd.exe`).
- **No correlacionar entre tipos de eventos**: Los eventos individuales suelen ser benignos. Combine múltiples señales débiles (creación de procesos + conexión de red + creación de archivos) para detecciones de alta confianza.
