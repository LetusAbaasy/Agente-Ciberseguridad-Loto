---
name: deteccion-de-ataques-sin-archivos-en-endpoints
description: 'Detecta malware sin archivos y ataques en memoria que se ejecutan completamente
  en RAM sin escribir archivos persistentes en disco, evadiendo el antivirus tradicional.
  Úsese al crear detecciones para ataques basados en PowerShell, inyección reflexiva de DLL,
  persistencia WMI y malware residente en el registro. Se activa para solicitudes relacionadas con
  detección de malware sin archivos, ataques en memoria, explotación de PowerShell o técnicas
  de uso legítimo del sistema (living-off-the-land).'
domain: ciberseguridad
subdomain: seguridad-de-endpoints
tags:
- endpoint
- malware-sin-archivos
- ataques-en-memoria
- PowerShell
- ingenieria-de-deteccion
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
- T1053
---
# Detección de ataques sin archivos en endpoints

## Cuándo usarlo

Utilice esta habilidad cuando:
- Cree reglas de detección para malware sin archivos que opera completamente en memoria
- Realice búsqueda de amenazas (threat hunting) de ataques basados en PowerShell, inyección reflexiva de DLL y abuso de WMI
- Configure telemetría de endpoints (Sysmon, AMSI, registro de PowerShell) para capturar indicadores sin archivos
- Investigue incidentes donde el antivirus tradicional no encontró archivos maliciosos

**No usar** para detectar malware basado en archivos ni para ingeniería inversa de malware.

## Requisitos previos

- Sysmon con registro de creación de procesos y eventos WMI habilitado
- Registro de bloques de script (Script Block Logging) y registro de módulos de PowerShell habilitados
- AMSI (Antimalware Scan Interface) habilitado para la inspección de contenido de scripts
- EDR con capacidades de detección de comportamiento (MDE, CrowdStrike, SentinelOne)

## Flujo de trabajo

### Paso 1: Habilitar la telemetría requerida

```powershell
# Enable PowerShell Script Block Logging (GPO or registry)
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" `
  -Name EnableScriptBlockLogging -Value 1 -PropertyType DWORD -Force

# Enable PowerShell Module Logging
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" `
  -Name EnableModuleLogging -Value 1 -PropertyType DWORD -Force

# Enable PowerShell Transcription
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" `
  -Name EnableTranscripting -Value 1 -PropertyType DWORD -Force

# Sysmon config for fileless detection (key events):
# Event ID 1: Process creation (captures CommandLine)
# Event ID 7: Image loaded (DLL loading)
# Event ID 8: CreateRemoteThread (injection)
# Event ID 10: Process access (LSASS access)
# Event ID 19/20/21: WMI events
```

### Paso 2: Detectar ataques basados en PowerShell

```
# Indicators of malicious PowerShell:

# Encoded command execution
EventID: 1
CommandLine contains: "powershell" AND ("-enc" OR "-e " OR "-encodedcommand" OR "FromBase64String")

# Download cradle patterns
CommandLine contains: "IEX" AND ("Net.WebClient" OR "DownloadString" OR "Invoke-WebRequest")
CommandLine contains: "Invoke-Expression" AND "New-Object"

# AMSI bypass attempts (Event ID 4104 - Script Block)
ScriptBlock contains: ("Amsi"+"Utils") OR ("amsi"+"InitFailed") OR "SetValue.*amsi"

# Splunk query for suspicious PowerShell:
index=windows source="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104
| where match(ScriptBlockText, "(?i)(iex|invoke-expression|downloadstring|net\.webclient|frombase64|bypass|amsi.utils)")
| table _time host ScriptBlockText
```

### Paso 3: Detectar técnicas de inyección de procesos

```
# Reflective DLL injection - loads DLL from memory without touching disk
# Detection: Sysmon Event 7 (ImageLoaded) where image path is unusual
EventID: 7
ImageLoaded NOT starts with: "C:\Windows\" AND NOT starts with: "C:\Program Files"

# Process hollowing - creates process in suspended state, replaces memory
# Detection: Process creation followed by immediate memory write
EventID: 1 + 10 correlation
# Process created then accessed with PROCESS_VM_WRITE

# APC injection - queues code to thread's async procedure call queue
# Detection: Sysmon CreateRemoteThread from non-system process
EventID: 8
SourceImage NOT IN (known_legitimate_sources)

# MDE KQL:
DeviceEvents
| where ActionType in ("CreateRemoteThreadApiCall", "NtAllocateVirtualMemoryApiCall")
| where InitiatingProcessFileName !in ("MsMpEng.exe", "svchost.exe")
| project Timestamp, DeviceName, ActionType, InitiatingProcessFileName,
    InitiatingProcessCommandLine, FileName
```

### Paso 4: Detectar persistencia basada en WMI

```
# Sysmon Event IDs 19/20/21 for WMI events
EventID: 19  # WmiEventFilter activity detected
EventID: 20  # WmiEventConsumer activity detected
EventID: 21  # WmiEventConsumerToFilter activity detected

# Any WMI event subscription creation is suspicious unless expected
# Common malicious WMI persistence:
Consumer contains: "CommandLineEventConsumer" OR "ActiveScriptEventConsumer"

# Query for WMI subscriptions via osquery or PowerShell:
Get-WMIObject -Namespace root\Subscription -Class __EventFilter
Get-WMIObject -Namespace root\Subscription -Class __EventConsumer
Get-WMIObject -Namespace root\Subscription -Class __FilterToConsumerBinding
```

### Paso 5: Detectar ejecución basada en el registro

```
# Malware stored in registry values and executed via PowerShell
# Sysmon Event 13 - Registry value set with encoded content
EventID: 13
TargetObject contains: "CurrentVersion\Run"
Details: unusually long value or Base64-encoded content

# Detection query:
index=sysmon EventCode=13
| where match(Details, "[A-Za-z0-9+/=]{100,}")
| table _time host TargetObject Details Image
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Malware sin archivos** | Malware que opera completamente en memoria sin escribir archivos ejecutables en disco |
| **AMSI** | Antimalware Scan Interface; API de Windows que permite a los productos de seguridad inspeccionar el contenido de scripts antes de su ejecución |
| **Inyección reflexiva de DLL** | Carga de una DLL desde memoria en lugar de disco, evitando la detección basada en archivos |
| **Process Hollowing** | Creación de un proceso legítimo en estado suspendido y reemplazo de su memoria con código malicioso |
| **Script Block Logging** | Característica de registro de PowerShell que captura el contenido de scripts desofuscados (Event ID 4104) |

## Herramientas y sistemas

- **Sysmon**: Monitoreo a nivel de kernel de procesos, DLLs y WMI
- **AMSI**: API de inspección de contenido de scripts de Windows
- **Registro de PowerShell**: Registro de bloques de script, módulos y transcripción
- **Microsoft Defender for Endpoint**: Detección de comportamiento para técnicas sin archivos
- **Volatility 3**: Análisis forense de memoria para análisis posterior al incidente de malware sin archivos

## Errores comunes

- **Depender de AV basado en archivos**: El AV tradicional que escanea archivos en disco pasará por alto los ataques sin archivos por completo. Se requieren detección de comportamiento y AMSI.
- **Registro de PowerShell deshabilitado**: Sin Script Block Logging, los comandos desofuscados de PowerShell son invisibles para los defensores.
- **No detectar el bypass de AMSI**: Los atacantes sofisticados evaden AMSI antes de ejecutar cargas útiles. Detecte los intentos de bypass de AMSI como alerta de alta prioridad.
- **No monitorear eventos WMI**: La persistencia WMI es una técnica favorita de los grupos APT. Los eventos 19-21 de Sysmon deben estar habilitados.
