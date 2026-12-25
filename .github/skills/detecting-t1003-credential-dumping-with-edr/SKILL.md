---
name: deteccion-de-t1003-volcado-de-credenciales-con-edr
description: Detecta el volcado de credenciales del sistema operativo (MITRE T1003) dirigido a la memoria de LSASS, la base de datos SAM, NTDS.dit y credenciales en caché correlacionando telemetría EDR, eventos de acceso a procesos de Sysmon y registros de seguridad de Windows. Úsalo al cazar robo de credenciales al estilo Mimikatz, realizar triaje de alertas EDR por acceso a LSASS o delimitar un incidente tras sospecha de volcado de credenciales.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- volcado-de-credenciales
- lsass
- mitre-t1003
- edr
- mimikatz
- ntds
- base-de-datos-sam
d3fend_techniques:
- Token Binding
- Execution Isolation
- File Metadata Consistency Validation
- Restore Access
- Application Protocol Command Analysis
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1003.001
- T1003.002
- T1003.003
- T1003.006
mitre_f3:
  tactics:
  - reconnaissance
  - positioning
  - initial-access
  techniques:
  - id: T1555
    name: Credentials from Password Stores
    tactic: reconnaissance
    source: attack
  - id: T1555.003
    name: 'Credentials from Password Stores: Credentials from Web Browsers'
    tactic: reconnaissance
    source: attack
  - id: T1539
    name: Steal Web Session Cookie
    tactic: positioning
    source: attack
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
---

# Detección de T1003: Volcado de Credenciales con EDR

## Cuándo Usar

- Al cazar actividad de robo de credenciales en el entorno
- Después de que indicadores de compromiso sugieran que el atacante tiene privilegios elevados
- Cuando se disparan alertas EDR por acceso a LSASS o lecturas sospechosas de memoria de procesos
- Durante respuesta a incidentes para determinar el alcance del compromiso de credenciales
- Al auditar controles de protección de LSASS (Credential Guard, RunAsPPL)

## Requisitos Previos

- Agente EDR desplegado con monitoreo de acceso a LSASS (CrowdStrike, Defender for Endpoint, SentinelOne)
- ID de evento Sysmon 10 (`ProcessAccess`) con filtros específicos para LSASS
- ID de evento de seguridad de Windows 4656/4663 (Auditoría de Acceso a Objetos)
- Auditoría SACL de LSASS habilitada (Windows 10+)
- Auditoría del registro para acceso al subárbol SAM

## Flujo de Trabajo

1. **Monitorear Acceso al Proceso LSASS**: Rastrea todos los procesos que abren handles hacia `lsass.exe` con derechos de acceso sospechosos (`PROCESS_VM_READ` `0x0010`, `PROCESS_ALL_ACCESS` `0x1FFFFF`). Procesos no privilegiados o inusuales accediendo a LSASS son indicadores fuertes.
2. **Detectar Herramientas de Volcado de Credenciales**: Caza firmas de herramientas conocidas — Mimikatz (`sekurlsa::logonpasswords`), `procdump.exe` dirigido a LSASS, `comsvcs.dll MiniDump` y el Administrador de tareas creando volcados de LSASS.
3. **Monitorear Acceso a `NTDS.dit`**: Detecta creación de Volume Shadow Copy (`vssadmin`, `wmic shadowcopy`) seguida de acceso a `NTDS.dit`, o creación IFM con `ntdsutil.exe`.
4. **Rastrear Acceso a Subárboles SAM/SECURITY/SYSTEM**: Caza comandos `reg.exe save` dirigidos a los subárboles del registro SAM, SECURITY y SYSTEM.
5. **Detectar Actividad DCSync**: Monitorea cuentas que no son DC solicitando replicación de directorio (Evento 4662 con GUID de replicación).
6. **Correlacionar con Movimiento Lateral**: Tras el volcado de credenciales, los atacantes suelen moverse lateralmente. Correlaciona eventos de acceso a credenciales con intentos posteriores de inicio de sesión remoto.
7. **Evaluar el Impacto**: Determina qué credenciales fueron potencialmente comprometidas e inicia restablecimientos de contraseñas.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1003.001 | Memoria LSASS — volcado de credenciales del proceso LSASS |
| T1003.002 | Security Account Manager — extracción de hashes locales desde SAM |
| T1003.003 | NTDS — extracción de hashes de dominio desde la base de datos de Active Directory |
| T1003.004 | Secretos LSA — extracción de contraseñas de cuentas de servicio |
| T1003.005 | Credenciales de Dominio en Caché — extracción de hashes DCC2 |
| T1003.006 | DCSync — replicación de credenciales desde un controlador de dominio |
| Credential Guard | Aislamiento basado en virtualización de secretos de LSASS |
| RunAsPPL | Protected Process Light para LSASS |

## Consultas de Detección

### Splunk -- Detección de Acceso a LSASS
```spl
index=sysmon EventCode=10
| where match(TargetImage, "(?i)lsass\.exe$")
| where GrantedAccess IN ("0x1FFFFF", "0x1F3FFF", "0x143A", "0x1F0FFF", "0x0040", "0x1010", "0x1410")
| where NOT match(SourceImage, "(?i)(csrss|lsass|svchost|MsMpEng|WmiPrvSE|taskmgr|procexp|SecurityHealthService)\.exe$")
| table _time Computer SourceImage SourceProcessId GrantedAccess CallTrace
```

### Splunk -- Detección de Herramientas de Volcado de Credenciales
```spl
index=sysmon EventCode=1
| where match(CommandLine, "(?i)(sekurlsa|lsadump|kerberos::list|crypto::certificates)")
    OR match(CommandLine, "(?i)procdump.*-ma.*lsass")
    OR match(CommandLine, "(?i)comsvcs\.dll.*MiniDump")
    OR match(CommandLine, "(?i)ntdsutil.*\"ac i ntds\".*ifm")
    OR match(CommandLine, "(?i)reg\s+save\s+hklm\\\\(sam|security|system)")
    OR match(CommandLine, "(?i)vssadmin.*create\s+shadow")
| table _time Computer User Image CommandLine ParentImage
```

### KQL -- Microsoft Defender for Endpoint
```kql
DeviceEvents
| where Timestamp > ago(7d)
| where ActionType in ("LsassAccess", "CredentialDumpingActivity")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, ActionType, AdditionalFields
| sort by Timestamp desc
```

### Regla Sigma -- Volcado de Credenciales de LSASS
```yaml
title: LSASS Memory Credential Dumping Attempt
status: stable
logsource:
    product: windows
    category: process_access
detection:
    selection:
        TargetImage|endswith: '\lsass.exe'
        GrantedAccess|contains:
            - '0x1FFFFF'
            - '0x1F3FFF'
            - '0x143A'
            - '0x0040'
    filter:
        SourceImage|endswith:
            - '\csrss.exe'
            - '\lsass.exe'
            - '\MsMpEng.exe'
            - '\svchost.exe'
    condition: selection and not filter
level: critical
tags:
    - attack.credential_access
    - attack.t1003.001
```

## Escenarios Comunes

1. **Mimikatz `sekurlsa`**: Lectura directa de memoria de LSASS mediante `sekurlsa::logonpasswords` para extraer contraseñas en texto plano, hashes NTLM y tickets Kerberos.
2. **ProcDump LSASS**: `procdump.exe -ma lsass.exe lsass.dmp` creando un volcado de memoria para extracción de credenciales sin conexión.
3. **`comsvcs.dll` MiniDump**: `rundll32.exe comsvcs.dll MiniDump [LSASS_PID] dump.bin full` usando una DLL integrada de Windows para volcar LSASS.
4. **Extracción de `NTDS.dit`**: Crear una Volume Shadow Copy y copiar `NTDS.dit` + subárbol SYSTEM para extracción de hashes de dominio sin conexión con secretsdump.
5. **Exportación de Subárbol SAM**: `reg save HKLM\SAM sam.save` seguido de `reg save HKLM\SYSTEM system.save` para extracción de hashes de cuentas locales.
6. **Volcado con Administrador de Tareas**: Clic derecho en LSASS en el Administrador de tareas para crear un volcado de memoria — una herramienta legítima abusada para robo de credenciales.

## Formato de Salida

```
Hunt ID: TH-CRED-[DATE]-[SEQ]
Host: [Hostname]
Dumping Method: [LSASS_Access/NTDS/SAM/DCSync]
Source Process: [Tool or process used]
Target: [LSASS/NTDS.dit/SAM/SECURITY]
Access Rights: [Granted access mask]
User Context: [Account performing the dump]
ATT&CK Technique: [T1003.00x]
Risk Level: [Critical/High/Medium]
Credentials at Risk: [Scope assessment]
```
