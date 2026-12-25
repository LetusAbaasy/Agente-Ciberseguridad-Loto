---
name: deteccion-de-t1548-abuso-mecanismo-control-elevacion
description: Detecta el abuso de mecanismos de control de elevación (T1548), incluyendo evasión de UAC en Windows mediante binarios de autoelevación como fodhelper.exe y explotación de sudo/setuid/setgid en Linux, monitoreando cambios en el registro, transiciones de nivel de integridad y relaciones padre-hijo de procesos mediante eventos de Sysmon y Windows Security. Úsalo al cazar actividad de escalada de privilegios o validar la cobertura de detección de abuso de elevación.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- evasion-uac
- escalada-de-privilegios
- mitre-t1548
- control-de-elevacion
- seguridad-windows
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Restore Access
- Password Authentication
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1548.002
- T1548.001
- T1548.003
- T1548.004
---

# Detección de T1548: Abuso de Mecanismos de Control de Elevación

## Cuándo Usar

- Al cazar escalada de privilegios mediante evasión de UAC en entornos Windows
- Después de que la inteligencia de amenazas indique el uso de exploits de evasión de UAC por grupos activos
- Al investigar cómo los atacantes lograron acceso administrativo sin activar avisos de UAC
- Durante evaluaciones de seguridad para validar la cobertura de detección de evasión de UAC
- Al monitorear abuso de setuid/setgid en sistemas Linux

## Requisitos Previos

- ID de evento Sysmon 1 con registro de línea de comandos y proceso padre
- ID de evento de seguridad de Windows 4688 con seguimiento de procesos
- Auditoría del registro para claves relacionadas con UAC (`HKCU\Software\Classes`)
- ID de evento Sysmon 12/13 (modificación de clave/valor del registro)
- EDR con capacidades de monitoreo de elevación

## Flujo de Trabajo

1. **Monitorear Modificaciones del Registro UAC**: Muchas evasiones de UAC modifican claves bajo `HKCU\Software\Classes\ms-settings\shell\open\command` o `HKCU\Software\Classes\mscfile\shell\open\command`. Rastrea los eventos Sysmon 12/13 para estos cambios.
2. **Detectar Abuso de Procesos de Autoelevación**: Ciertos binarios de Windows se autoelevan sin avisos de UAC (`fodhelper.exe`, `computerdefaults.exe`, `eventvwr.exe`). Caza ejecuciones de estos iniciadas por procesos padre no estándar.
3. **Rastrear Cambios de Nivel de Integridad de Procesos**: Monitorea procesos que escalan de nivel de integridad medio a alto sin eventos correspondientes de consentimiento UAC.
4. **Cazar Creación de Procesos Elevados**: Detecta cuando procesos de autoelevación generan hijos inesperados (`cmd.exe`, `powershell.exe`), indicando explotación de evasión de UAC.
5. **Monitorear Abuso de Elevación en Linux**: Rastrea explotación de mala configuración de `sudo`, abuso de binarios setuid y manipulación de capacidades.
6. **Correlacionar con la Cadena de Escalada de Privilegios**: Mapea el abuso de elevación a la cadena de ataque más amplia, identificando qué se hizo con los privilegios escalados.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1548.002 | Evasión del Control de Cuentas de Usuario (UAC) |
| T1548.001 | Setuid y Setgid (Linux) |
| T1548.003 | Sudo y Caché de Sudo |
| T1548.004 | Ejecución Elevada con Aviso (macOS) |
| Autoelevación UAC | Binarios de Windows que se elevan sin solicitar aviso |
| `fodhelper.exe` | Vector común de evasión de UAC mediante secuestro del registro |
| `eventvwr.exe` | Evasión de UAC mediante controlador de archivos MSC |
| Nivel de Integridad | Nivel de confianza de proceso de Windows (Low/Medium/High/System) |

## Consultas de Detección

### Splunk -- Evasión de UAC mediante Modificación del Registro
```spl
index=sysmon (EventCode=12 OR EventCode=13)
| where match(TargetObject, "(?i)HKCU\\\\Software\\\\Classes\\\\(ms-settings|mscfile|exefile|Folder)\\\\shell\\\\open\\\\command")
| table _time Computer User EventCode TargetObject Details Image
```

### Splunk -- Abuso de Procesos de Autoelevación
```spl
index=sysmon EventCode=1
| where match(Image, "(?i)(fodhelper|computerdefaults|eventvwr|sdclt|slui|cmstp)\.exe$")
| where NOT match(ParentImage, "(?i)(explorer|svchost|services)\.exe$")
| table _time Computer User Image CommandLine ParentImage ParentCommandLine
```

### KQL -- Detección de Evasión de UAC
```kql
DeviceRegistryEvents
| where Timestamp > ago(7d)
| where RegistryKey has_any ("ms-settings\\shell\\open\\command", "mscfile\\shell\\open\\command")
| where ActionType == "RegistryValueSet"
| project Timestamp, DeviceName, RegistryKey, RegistryValueData, InitiatingProcessFileName
```

### Regla Sigma
```yaml
title: UAC Bypass via Registry Modification
status: stable
logsource:
    product: windows
    category: registry_set
detection:
    selection:
        TargetObject|contains:
            - '\ms-settings\shell\open\command'
            - '\mscfile\shell\open\command'
            - '\exefile\shell\open\command'
    condition: selection
level: high
tags:
    - attack.privilege_escalation
    - attack.t1548.002
```

## Escenarios Comunes

1. **Secuestro del Registro en `fodhelper.exe`**: El atacante establece `HKCU\Software\Classes\ms-settings\shell\open\command` en un ejecutable malicioso, luego lanza `fodhelper.exe` que se autoeleva y ejecuta el comando secuestrado.
2. **Evasión MSC en `eventvwr.exe`**: Modificar `HKCU\Software\Classes\mscfile\shell\open\command` para interceptar el comportamiento de autoelevación del Visor de Eventos.
3. **Evasión de `sdclt.exe`**: Aprovechar la autoelevación de la utilidad de respaldo de Windows para ejecutar comandos arbitrarios.
4. **Evasión INF de `CMSTP.exe`**: Usar Connection Manager Profile Installer con un archivo INF malicioso para evadir UAC mediante las banderas `/s /ni`.
5. **Secuestro de DLL en Autoelevación**: Colocar DLL maliciosas en rutas de búsqueda de ejecutables con autoelevación.

## Formato de Salida

```
Hunt ID: TH-UAC-[DATE]-[SEQ]
Host: [Hostname]
Bypass Method: [Registry hijack/DLL hijack/Token manipulation]
Auto-Elevate Binary: [fodhelper.exe/eventvwr.exe/etc.]
Registry Key Modified: [Full registry path]
Payload Executed: [Command or binary path]
User Context: [Account]
Risk Level: [Critical/High/Medium]
ATT&CK Technique: [T1548.00x]
```
