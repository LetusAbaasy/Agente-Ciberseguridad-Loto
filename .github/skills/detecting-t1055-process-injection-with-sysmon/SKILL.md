---
name: deteccion-de-t1055-inyeccion-de-procesos-con-sysmon
description: Detecta técnicas de inyección de procesos (T1055) — incluyendo inyección DLL, process hollowing e inyección APC — analizando los IDs de evento de Sysmon 1, 7, 8, 10 y 25 en busca de operaciones de memoria entre procesos, creación de hilos remotos y cargas anómalas de DLL. Úsalo al cazar actividad de evasión de defensas que oculta código dentro de procesos legítimos, investigar alertas EDR sobre acceso sospechoso entre procesos o validar la cobertura de Sysmon para detección de inyección.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- inyeccion-de-procesos
- sysmon
- mitre-t1055
- evasion-de-defensas
- inyeccion-dll
- process-hollowing
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1055.001
- T1055.002
- T1055.003
- T1055.012
---

# Detección de T1055: Inyección de Procesos con Sysmon

## Cuándo Usar

- Al cazar técnicas de evasión de defensas que ocultan código malicioso dentro de procesos legítimos
- Tras alertas de EDR por acceso sospechoso a memoria entre procesos o creación de hilos remotos
- Al investigar malware que se inyecta en `svchost.exe`, `explorer.exe` u otros procesos del sistema
- Durante ejercicios de purple team que prueben la detección de variantes de inyección de procesos
- Al validar la cobertura de configuración de Sysmon para detección de inyección

## Requisitos Previos

- Sysmon desplegado con configuración integral que capture los eventos 1, 7, 8, 10 y 25
- ID de evento 8 (`CreateRemoteThread`) habilitado para detección de hilos remotos
- ID de evento 10 (`ProcessAccess`) configurado con filtros adecuados de máscara de acceso
- ID de evento 7 (`ImageLoaded`) para detección de inyección DLL
- ID de evento 25 (`ProcessTampering`) para process hollowing en Sysmon 13+
- Plataforma SIEM para correlación y alertas

## Flujo de Trabajo

1. **Monitorear `CreateRemoteThread` (Evento 8)**: Detecta cuando un proceso crea un hilo en el espacio de direcciones de otro proceso. Es el indicador principal de inyección clásica de DLL y shellcode.
2. **Analizar `ProcessAccess` (Evento 10)**: Rastrea solicitudes de handle entre procesos con derechos de acceso `PROCESS_VM_WRITE` (`0x0020`), `PROCESS_VM_OPERATION` (`0x0008`) y `PROCESS_CREATE_THREAD` (`0x0002`). Los procesos legítimos rara vez los necesitan sobre otros procesos.
3. **Detectar Carga Anómala de DLL (Evento 7)**: Identifica DLL cargadas desde rutas inusuales (directorios temporales de usuario, carpetas de descargas) dentro de procesos del sistema.
4. **Cazar Process Hollowing (Evento 25)**: Sysmon 13+ genera eventos `ProcessTampering` cuando la imagen ejecutable en memoria diverge de la mapeada desde el disco — un sello distintivo de process hollowing (T1055.012).
5. **Correlacionar con Creación de Procesos**: Vincula los eventos de inyección con la creación del proceso de origen (Evento 1) para construir la cadena de ataque completa desde la ejecución inicial hasta la inyección.
6. **Filtrar Actividad Legítima entre Procesos**: Excluye software legítimo que realiza operaciones entre procesos (depuradores, productos AV, herramientas de accesibilidad, agentes RMM).
7. **Mapear a Subtécnicas ATT&CK**: Clasifica la inyección detectada como inyección clásica (T1055.001), inyección PE (T1055.002), secuestro de ejecución de hilos (T1055.003), inyección APC (T1055.004), almacenamiento local de hilos (T1055.005), process hollowing (T1055.012) o process doppelganging (T1055.013).

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1055.001 | Inyección de Biblioteca de Enlaces Dinámicos (DLL) |
| T1055.002 | Inyección de Ejecutable Portátil (PE) |
| T1055.003 | Secuestro de Ejecución de Hilos |
| T1055.004 | Inyección de Llamada a Procedimiento Asíncrono (APC) |
| T1055.005 | Almacenamiento Local de Hilos (TLS) |
| T1055.012 | Process Hollowing |
| T1055.013 | Process Doppelganging |
| T1055.015 | ListPlanting |
| Evento Sysmon 8 | `CreateRemoteThread` detectado |
| Evento Sysmon 10 | `ProcessAccess` con permisos de escritura en memoria |
| Evento Sysmon 25 | `ProcessTampering` (discrepancia de imagen) |
| Máscara de Acceso `0x1FFFFF` | `PROCESS_ALL_ACCESS` — control total entre procesos |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Sysmon | Fuente principal de telemetría para detección de inyección |
| Process Hacker | Investigación manual de regiones de memoria de procesos |
| PE-sieve | Escaneo de procesos en ejecución en busca de código vaciado/inyectado |
| Moneta | Detección de regiones de memoria anómalas en procesos |
| Splunk / Elastic | Correlación SIEM de eventos Sysmon |
| Volatility | Análisis forense de memoria para artefactos de inyección |
| Hollows Hunter | Escaneo automatizado de procesos vaciados (hollowed) |

## Consultas de Detección

### Splunk -- Creación de Hilo Remoto
```spl
index=sysmon EventCode=8
| where SourceImage!=TargetImage
| where NOT match(SourceImage, "(?i)(csrss|lsass|services|svchost|MsMpEng|SecurityHealthService|vmtoolsd)\.exe$")
| eval suspicious=if(match(TargetImage, "(?i)(svchost|explorer|lsass|winlogon|csrss|services)\.exe$"), "high_value_target", "normal_target")
| where suspicious="high_value_target"
| table _time Computer SourceImage SourceProcessId TargetImage TargetProcessId StartFunction NewThreadId
```

### Splunk -- Patrones Sospechosos de ProcessAccess
```spl
index=sysmon EventCode=10
| where SourceImage!=TargetImage
| where match(GrantedAccess, "(0x1FFFFF|0x1F3FFF|0x143A|0x0040)")
| where match(TargetImage, "(?i)(lsass|svchost|explorer|winlogon)\.exe$")
| where NOT match(SourceImage, "(?i)(MsMpEng|csrss|services|svchost|taskmgr|procexp)\.exe$")
| table _time Computer SourceImage TargetImage GrantedAccess CallTrace
```

### KQL -- Inyección de Procesos mediante Hilo Remoto
```kql
DeviceEvents
| where Timestamp > ago(7d)
| where ActionType == "CreateRemoteThreadApiCall"
| where InitiatingProcessFileName !in~ ("csrss.exe", "lsass.exe", "services.exe", "svchost.exe")
| where FileName in~ ("svchost.exe", "explorer.exe", "lsass.exe", "winlogon.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine,
    FileName, ProcessCommandLine
```

### Regla Sigma -- Detección de Inyección de Procesos
```yaml
title: Process Injection via CreateRemoteThread into System Process
status: stable
logsource:
    product: windows
    category: create_remote_thread
detection:
    selection:
        TargetImage|endswith:
            - '\svchost.exe'
            - '\explorer.exe'
            - '\lsass.exe'
            - '\winlogon.exe'
    filter_legitimate:
        SourceImage|endswith:
            - '\csrss.exe'
            - '\lsass.exe'
            - '\services.exe'
            - '\MsMpEng.exe'
    condition: selection and not filter_legitimate
level: high
tags:
    - attack.defense_evasion
    - attack.t1055
```

## Escenarios Comunes

1. **Inyección Clásica de DLL**: El malware usa `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` para cargar una DLL maliciosa en un proceso objetivo. Detectado mediante el Evento Sysmon 8.
2. **Process Hollowing (RunPE)**: El atacante crea un proceso suspendido, desmapea su imagen, escribe un PE malicioso y reanuda la ejecución. Detectado mediante el Evento Sysmon 25.
3. **Inyección APC**: El malware encola una llamada a procedimiento asíncrono en los hilos de un proceso objetivo mediante `QueueUserAPC`. Más difícil de detectar; requiere monitoreo del Evento 10.
4. **Inyección Reflectiva de DLL**: La DLL se carga directamente desde memoria sin tocar el disco, evadiendo la detección `ImageLoaded`. Requiere análisis a nivel de memoria.
5. **Process Doppelganging**: Aprovecha transacciones NTFS para reemplazar una imagen de proceso legítima. Detectado mediante verificación de integridad de procesos.

## Formato de Salida

```
Hunt ID: TH-INJECT-[DATE]-[SEQ]
Host: [Hostname]
Source Process: [Injecting process path]
Source PID: [Process ID]
Target Process: [Target process path]
Target PID: [Process ID]
Injection Type: [DLL/Shellcode/Hollowing/APC]
Sysmon Events: [Event IDs triggered]
Access Mask: [Granted access value]
Risk Level: [Critical/High/Medium/Low]
ATT&CK Sub-Technique: [T1055.xxx]
```
