---
name: analizar-registros-de-eventos-windows-en-splunk
description: 'Analizar registros de seguridad, sistema y Sysmon de Windows en Splunk para detectar ataques de autenticación, escalada de privilegios, mecanismos de persistencia y movimiento lateral mediante consultas SPL mapeadas a técnicas MITRE ATT&CK. Úsalo cuando los analistas SOC necesiten investigar amenazas basadas en Windows, construir consultas de detección o realizar análisis forense de cronologías en endpoints de Windows y controladores de dominio.

'
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- splunk
- windows-events
- sysmon
- event-logs
- mitre-attack
- active-directory
d3fend_techniques:
- Restaurar acceso
- Autenticación por contraseña
- Autenticación biométrica
- Política de contraseñas fuertes
- Restaurar uso de cuenta de acceso
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1110
- T1053.005
- T1547.001
- T1021.002
- T1558.003
- T1003.006
---
# Análisis de registros de eventos de Windows en Splunk

## Cuándo usarlo

Usa esta habilidad cuando:
- Los analistas SOC investiguen alertas relacionadas con autenticación de Windows, ejecución de procesos o cambios en Active Directory
- Los ingenieros de detección construyan consultas SPL para la detección de amenazas basadas en Windows
- Los respondientes a incidentes necesiten cronologías forenses de actividad en endpoints de Windows o controladores de dominio
- Se realicen búsquedas periódicas de amenazas que busquen técnicas específicas de ATT&CK para Windows

**No usar** para análisis de endpoints Linux/macOS o investigaciones solo de red.

## Requisitos previos

- Splunk con datos de registros de eventos de Windows ingesados (sourcetype `WinEventLog:Security`, `WinEventLog:System`, `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`)
- Sysmon desplegado en endpoints con configuración de SwiftOnSecurity o Olaf Hartong
- Modelado acelerado de datos CIM para modelos de datos de Endpoint y Autenticación
- Conocimiento de IDs de eventos de seguridad de Windows y tipos de eventos de Sysmon

## Flujo de trabajo

### Paso 1: Detección de ataques de autenticación

**Detección de fuerza bruta (EventCode 4625 — Login fallido):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
| stats count, dc(TargetUserName) AS unique_users, values(TargetUserName) AS targeted_users
  by src_ip, Logon_Type, Status
| where count > 20
| eval attack_type = case(
    Logon_Type=3, "Network Brute Force",
    Logon_Type=10, "RDP Brute Force",
    Logon_Type=2, "Interactive Brute Force",
    1=1, "Other"
  )
| eval status_meaning = case(
    Status="0xc000006d", "Bad Username or Password",
    Status="0xc000006a", "Incorrect Password (valid user)",
    Status="0xc0000234", "Account Locked Out",
    Status="0xc0000072", "Account Disabled",
    1=1, Status
  )
| sort - count
| table src_ip, attack_type, status_meaning, count, unique_users, targeted_users
```

**Detección de password spray:**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625 Logon_Type=3
| bin _time span=10m
| stats dc(TargetUserName) AS unique_users, count AS total_attempts,
  values(TargetUserName) AS users_targeted by src_ip, _time
| where unique_users > 10 AND total_attempts < unique_users * 3
| eval spray_confidence = if(unique_users > 25, "HIGH", "MEDIUM")
```

**Login exitoso después de fallos (indicador de compromiso):**
```spl
index=wineventlog sourcetype="WinEventLog:Security"
(EventCode=4625 OR EventCode=4624) src_ip!="127.0.0.1"
| sort _time
| stats earliest(_time) AS first_seen, latest(_time) AS last_seen,
  sum(eval(if(EventCode=4625,1,0))) AS failures,
  sum(eval(if(EventCode=4624,1,0))) AS successes
  by src_ip, TargetUserName, ComputerName
| where failures > 10 AND successes > 0
| eval time_to_success = round((last_seen - first_seen)/60, 1)
| sort - failures
```

### Paso 2: Detección de escalada de privilegios

**Creación de cuenta administrativa nueva (T1136.001):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4720
| join TargetUserName type=left [
    search index=wineventlog EventCode=4732 TargetUserName="Administrators"
    | rename MemberName AS TargetUserName
  ]
| table _time, SubjectUserName, TargetUserName, ComputerName
| eval alert = "New account created and added to Administrators group"
```

**Asignación de privilegios especiales (EventCode 4672):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4672
SubjectUserName!="SYSTEM" SubjectUserName!="LOCAL SERVICE" SubjectUserName!="NETWORK SERVICE"
| stats count, values(PrivilegeList) AS privileges by SubjectUserName, ComputerName
| where count > 0
| search privileges IN ("SeDebugPrivilege", "SeTcbPrivilege", "SeBackupPrivilege",
  "SeRestorePrivilege", "SeAssignPrimaryTokenPrivilege")
```

**Detección de manipulación de tokens (T1134):**
```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
GrantedAccess IN ("0x1010", "0x1038", "0x1fffff", "0x40")
| stats count by SourceImage, SourceUser, Computer, GrantedAccess
| where NOT match(SourceImage, "(svchost|csrss|wininit|MsMpEng|CrowdStrike)")
| sort - count
```

### Paso 3: Detección de mecanismos de persistencia

**Creación de tarea programada (T1053.005):**
```spl
index=wineventlog (sourcetype="WinEventLog:Security" EventCode=4698)
  OR (sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
      Image="*\\schtasks.exe")
| eval task_info = coalesce(TaskContent, CommandLine)
| search task_info="*powershell*" OR task_info="*cmd*" OR task_info="*http*" OR task_info="*\\Temp\\*"
| table _time, Computer, SubjectUserName, TaskName, task_info
```

**Modificación de clave de ejecución en registro (T1547.001):**
```spl
index=sysmon EventCode=13
TargetObject IN (
  "*\\CurrentVersion\\Run\\*",
  "*\\CurrentVersion\\RunOnce\\*",
  "*\\CurrentVersion\\RunServices\\*",
  "*\\Explorer\\Shell Folders\\*"
)
| stats count by Computer, Image, TargetObject, Details
| where NOT match(Image, "(explorer\.exe|msiexec\.exe|setup\.exe)")
| sort - count
```

**Suscripción a eventos WMI (T1546.003):**
```spl
index=sysmon EventCode=20 OR EventCode=21
| stats count by Computer, Operation, Consumer, EventNamespace
| where count > 0
```

### Paso 4: Detección de movimiento lateral

**Explotación de servicios remotos (T1021.002 — SMB/Compartimentos administrativos de Windows):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4624 Logon_Type=3
| stats dc(ComputerName) AS unique_destinations, values(ComputerName) AS targets
  by src_ip, TargetUserName
| where unique_destinations > 3
| sort - unique_destinations
| table src_ip, TargetUserName, unique_destinations, targets
```

**Detección de PsExec (T1021.002):**
```spl
index=sysmon EventCode=1
(Image="*\\psexec.exe" OR Image="*\\psexesvc.exe"
 OR ParentImage="*\\psexesvc.exe"
 OR OriginalFileName="psexec.c")
| table _time, Computer, User, ParentImage, Image, CommandLine
```

**Movimiento lateral mediante RDP (T1021.001):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4624 Logon_Type=10
| stats count, dc(ComputerName) AS rdp_targets, values(ComputerName) AS destinations
  by src_ip, TargetUserName
| where rdp_targets > 2
| sort - rdp_targets
```

### Paso 5: Construir cronología forense

Crea una cronología completa para el host comprometido:

```spl
(index=wineventlog OR index=sysmon) Computer="WORKSTATION-042"
earliest="2024-03-14T00:00:00" latest="2024-03-16T00:00:00"
| eval event_description = case(
    EventCode=4624, "Logon: ".TargetUserName." (Type ".Logon_Type.")",
    EventCode=4625, "Failed Logon: ".TargetUserName,
    EventCode=4688 OR (sourcetype="XmlWinEventLog:*Sysmon*" AND EventCode=1),
      "Process: ".Image." CMD: ".CommandLine,
    EventCode=4698, "Scheduled Task: ".TaskName,
    EventCode=3, "Network: ".DestinationIp.":".DestinationPort,
    EventCode=11, "File Created: ".TargetFilename,
    EventCode=13, "Registry: ".TargetObject,
    1=1, "Event ".EventCode
  )
| sort _time
| table _time, EventCode, event_description, User, src_ip
```

### Paso 6: Crear tablas de lookup para enriquecimiento

Construye tablas de referencia para contexto de IDs de eventos de Windows:

```spl
| inputlookup windows_eventcode_lookup.csv
| table EventCode, Description, ATT_CK_Technique, Severity
```

Si la tabla de lookup no existe, créala:

```csv
EventCode,Description,ATT_CK_Technique,Severity
4624,Successful Logon,T1078,Informational
4625,Failed Logon,T1110,Low
4648,Explicit Credential Logon,T1078,Medium
4672,Special Privileges Assigned,T1134,Medium
4688,New Process Created,T1059,Informational
4698,Scheduled Task Created,T1053.005,Medium
4720,User Account Created,T1136.001,High
4732,Member Added to Security Group,T1098,High
4768,Kerberos TGT Requested,T1558,Informational
4769,Kerberos Service Ticket,T1558.003,Low
4771,Kerberos Pre-Auth Failed,T1110,Low
```

## Conceptos clave

| Término | Definición |
|---------|-----------|
| **EventCode 4624** | Evento de login exitoso — Logon_Type 2 (interactivo), 3 (red), 10 (RDP), 7 (desbloquear) |
| **EventCode 4625** | Evento de login fallido — Código de estado indica la razón del fallo (contraseña incorrecta, cuenta bloqueada, deshabilitada) |
| **Sysmon EventCode 1** | Creación de proceso con línea completa de comando, proceso padre y información de hash |
| **Sysmon EventCode 3** | Conexión a red iniciada por un proceso — IP fuente/destino, puerto y contexto del proceso |
| **Logon Type 3** | Login en red (SMB, WMI, PowerShell Remoting) — indicador clave de movimiento lateral |
| **Logon Type 10** | Login interactivo remoto mediante RDP/Terminal Services |

## Herramientas & sistemas

- **Splunk Enterprise**: Plataforma SIEM con motor de consultas SPL para análisis y correlación de registros de eventos de Windows
- **Sysmon (Sistema Supervisa)**: Herramienta de Microsoft Sysinternals que proporciona registro detallado de actividad de procesos, red y archivos
- **Splunk CIM**: Modelo común de información que mapea eventos de Windows a campos normalizados para consultas cruzadas
- **Forwarding de registros de eventos de Windows (WEF)**: Mecanismo nativo de Windows para centralizar registros de eventos hacia un servidor recolector

## Escenarios comunes

- **Kerberoasting (T1558.003)**: Detectar EventCode 4769 con tipo de cifrado 0x17 (RC4) para cuentas de servicio no estándar
- **DCSync (T1003.006)**: Detectar EventCode 4662 con DS-Replication-Get-Changes desde fuentes que no son controladores de dominio
- **Golden Ticket (T1558.001)**: Detectar EventCode 4769 con propiedades del ticket anómalas (vida larga, cifrado no estándar)
- **Pass-the-Hash (T1550.002)**: Detectar EventCode 4624 Logon_Type 3 con autenticación NTLM desde fuentes inesperadas
- **Side-loading de DLLs (T1574.002)**: Sysmon EventCode 7 mostrando DLLs sin firma cargados por procesos legítimos

## Formato de salida

```
WINDOWS EVENT LOG ANALYSIS â€” HOST: WORKSTATION-042
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
Period:     2024-03-14 to 2024-03-15
Events:     12,847 total (Security: 9,231 | Sysmon: 3,616)

Authentication Summary:
  Successful Logons (4624):    487 (Type 3: 312, Type 10: 45, Type 2: 130)
  Failed Logons (4625):        847 (from 192.168.1.105 â€” BRUTE FORCE)
  Explicit Creds (4648):       12

Suspicious Findings:
  [HIGH]   847 failed logons followed by success at 14:35 from 192.168.1.105
  [HIGH]   New user "backdoor_admin" created (4720) at 14:38
  [HIGH]   User added to Administrators group (4732) at 14:38
  [MEDIUM] schtasks.exe creating persistence task at 14:42
  [MEDIUM] PowerShell encoded command execution at 14:45

ATT&CK Mapping:
  T1110.001 â€” Password Guessing (847 failed logons)
  T1136.001 â€” Local Account Creation (backdoor_admin)
  T1053.005 â€” Scheduled Task (persistence)
  T1059.001 â€” PowerShell (encoded execution)
```