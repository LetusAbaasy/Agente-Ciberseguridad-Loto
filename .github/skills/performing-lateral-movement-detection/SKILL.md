---
name: realizacion-deteccion-movimiento-lateral
description: 'Detecta técnicas de movimiento lateral incluyendo Pass-the-Hash, PsExec,
  ejecución WMI, pivoteo por RDP y propagación basada en SMB correlacionando registros
  de eventos de Windows Security/Sysmon, datos de flujo de red (NetFlow/Zeek) y telemetría
  de endpoints en un SIEM, mapeado a técnicas de MITRE ATT&CK Lateral Movement (TA0008)
  con consultas de detección SPL de ejemplo. Úsalo cuando un equipo SOC necesite detectar
  atacantes pivotando entre sistemas internos tras el compromiso inicial, rastrear la
  ruta de movimiento de un atacante durante la investigación de un incidente o construir
  reglas de ingeniería de detección para TA0008; no para detectar el acceso inicial
  ni ataques externos.

  '
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- movimiento-lateral
- mitre-attack
- pass-the-hash
- psexec
- wmi
- rdp
- smb
- deteccion
d3fend_techniques:
- Token Binding
- Execution Isolation
- Restore Access
- Application Protocol Command Analysis
- Process Termination
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1078
- T1685.002
- T1685.005
- T1566
- T1021
---
# Realización de Detección de Movimiento Lateral

## Cuándo Usar

Usa esta habilidad cuando:
- Los equipos SOC necesiten detectar atacantes pivotando entre sistemas tras el compromiso inicial
- Las investigaciones de incidentes requieran rastrear la ruta de movimiento de un atacante a través de la red
- La ingeniería de detección necesite reglas de movimiento lateral mapeadas a técnicas de ATT&CK TA0008
- Los ejercicios de red/purple team identifiquen brechas en la detección de movimiento lateral

**No usar** para detectar el acceso inicial o ataques externos: la detección de movimiento lateral se enfoca en la actividad interna de pivoteo entre hosts.

## Requisitos Previos

- Registros de eventos de seguridad de Windows (EventCode 4624, 4625, 4648, 4672) de todos los endpoints y servidores
- Sysmon desplegado con creación de procesos (EventCode 1), conexiones de red (EventCode 3) y tuberías con nombre (EventCode 17/18)
- Datos de flujo de red (NetFlow/sFlow, registros de conexión de Zeek) para análisis del tráfico interno
- SIEM con capacidad de correlación entre múltiples fuentes
- Línea base de patrones normales de autenticación interna

## Flujo de Trabajo

### Paso 1: Detectar Pass-the-Hash / Pass-the-Ticket (T1550)

**Detección de Pass-the-Hash (EventCode 4624 con NTLM):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4624 Logon_Type=3
AuthenticationPackageName="NTLM"
| where TargetUserName!="ANONYMOUS LOGON" AND TargetUserName!="$"
| stats count, dc(ComputerName) AS unique_targets, values(ComputerName) AS targets
  by src_ip, TargetUserName
| where unique_targets > 3
| eval alert = "Possible Pass-the-Hash: NTLM network logon to ".unique_targets." hosts"
| sort - unique_targets
| table src_ip, TargetUserName, unique_targets, count, targets, alert
```

**Detección de Overpass-the-Hash (Kerberos con RC4):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4769
TicketEncryptionType="0x17"
| where ServiceName!="krbtgt" AND ServiceName!="$"
| stats count, dc(ServiceName) AS unique_services by src_ip, TargetUserName
| where count > 5
| eval alert = "Possible Overpass-the-Hash: RC4 Kerberos tickets from ".src_ip
| table _time, src_ip, TargetUserName, unique_services, count, alert
```

**Detección de Golden/Silver Ticket (T1558):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4769
| where TicketOptions="0x40810000" OR TicketOptions="0x40800000"
| eval ticket_lifetime = TicketExpireTime - TicketIssueTime
| where ticket_lifetime > 36000  --- >10 hours (abnormal)
| stats count by src_ip, TargetUserName, ServiceName, TicketEncryptionType, TicketOptions
| eval alert = "Possible Golden/Silver Ticket: Abnormal ticket properties"
```

### Paso 2: Detectar Explotación de Servicios Remotos (T1021)

**Detección de PsExec (T1021.002):**
```spl
--- Via Sysmon process creation
index=sysmon EventCode=1
(Image="*\\psexec.exe" OR Image="*\\psexesvc.exe"
 OR OriginalFileName="psexec.c" OR OriginalFileName="psexesvc.exe"
 OR ParentImage="*\\psexesvc.exe")
| table _time, Computer, User, ParentImage, Image, CommandLine, Hashes

--- Via named pipe creation (Sysmon EventCode 17)
index=sysmon EventCode=17
PipeName IN ("\\PSEXESVC*", "\\RemCom*", "\\csexec*")
| table _time, Computer, User, Image, PipeName

--- Via Windows service creation (EventCode 7045)
index=wineventlog sourcetype="WinEventLog:System" EventCode=7045
ServiceName="PSEXESVC" OR ServiceFileName="*PSEXESVC*"
| table _time, Computer, ServiceName, ServiceFileName, AccountName
```

**Ejecución Remota con WMI (T1047):**
```spl
index=sysmon EventCode=1
(Image="*\\wmic.exe" AND CommandLine="*/node:*")
OR (ParentImage="*\\WmiPrvSE.exe" AND Image IN ("*\\cmd.exe", "*\\powershell.exe"))
| eval execution_type = case(
    match(Image, "wmic"), "WMI Command Line",
    match(ParentImage, "WmiPrvSE"), "WMI Provider Host (remote execution)"
  )
| table _time, Computer, User, execution_type, ParentImage, Image, CommandLine
```

**WinRM/PowerShell Remoting (T1021.006):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4624
Logon_Type=3 AuthenticationPackageName="Kerberos"
| where ProcessName="*\\wsmprovhost.exe" OR ProcessName="*\\powershell.exe"
| stats count, dc(ComputerName) AS unique_targets by src_ip, TargetUserName
| where unique_targets > 2
| eval alert = "PowerShell Remoting to ".unique_targets." hosts from ".src_ip

--- Sysmon variant
index=sysmon EventCode=1
ParentImage="*\\wsmprovhost.exe"
Image IN ("*\\cmd.exe", "*\\powershell.exe", "*\\csc.exe")
| table _time, Computer, User, Image, CommandLine
```

**Movimiento Lateral por RDP (T1021.001):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4624 Logon_Type=10
| stats count, dc(ComputerName) AS rdp_targets, values(ComputerName) AS destinations,
        earliest(_time) AS first_rdp, latest(_time) AS last_rdp
  by src_ip, TargetUserName
| where rdp_targets > 2
| eval duration_hours = round((last_rdp - first_rdp) / 3600, 1)
| eval alert = TargetUserName." RDP'd to ".rdp_targets." hosts in ".duration_hours." hours"
| sort - rdp_targets
```

### Paso 3: Detectar Movimiento Lateral Basado en SMB

**Patrones Anómalos de Tráfico SMB:**
```spl
index=firewall OR index=zeek sourcetype IN ("pan:traffic", "bro:conn:json")
dest_port=445 action=allowed
| where src_ip!=dest_ip
| stats count AS smb_sessions, dc(dest_ip) AS unique_targets,
        sum(bytes_out) AS total_bytes
  by src_ip
| where unique_targets > 10
| eval alert = case(
    unique_targets > 50, "CRITICAL: Mass SMB enumeration from ".src_ip,
    unique_targets > 20, "HIGH: Significant SMB lateral movement",
    unique_targets > 10, "MEDIUM: Elevated SMB connections"
  )
| sort - unique_targets
```

**Acceso a Recursos Compartidos Administrativos (C$, ADMIN$):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=5140
ShareName IN ("\\\\*\\C$", "\\\\*\\ADMIN$", "\\\\*\\IPC$")
| where SubjectUserName!="SYSTEM" AND SubjectUserName!="$"
| stats count, dc(ComputerName) AS unique_hosts by SubjectUserName, ShareName, src_ip
| where unique_hosts > 3
| eval alert = "Admin share access to ".unique_hosts." hosts by ".SubjectUserName
| sort - unique_hosts
```

### Paso 4: Construir el Gráfico de Movimiento Lateral

Visualizar la ruta del ataque:

```spl
--- Build source->destination graph for authentication events
index=wineventlog EventCode=4624 Logon_Type IN (3, 10)
earliest=-24h
| stats count AS connections, latest(_time) AS last_connection
  by src_ip, ComputerName, TargetUserName, Logon_Type
| eval edge = src_ip." -> ".ComputerName." (User: ".TargetUserName.", Type: ".Logon_Type.")"
| sort - connections
| table edge, connections, last_connection

--- Network flow correlation
index=netflow earliest=-24h
dest_port IN (445, 135, 3389, 5985, 5986)
| stats sum(bytes) AS total_bytes, count AS flow_count,
        dc(dest_ip) AS targets by src_ip, dest_port
| where targets > 5
| eval service = case(
    dest_port=445, "SMB",
    dest_port=135, "RPC/WMI",
    dest_port=3389, "RDP",
    dest_port IN (5985, 5986), "WinRM"
  )
| sort - targets
| table src_ip, service, targets, flow_count, total_bytes
```

### Paso 5: Detectar Movimiento Basado en DCOM y Tareas Programadas

**Ejecución Lateral por DCOM (T1021.003):**
```spl
index=sysmon EventCode=1
ParentImage IN ("*\\mmc.exe", "*\\excel.exe", "*\\outlook.exe")
Image IN ("*\\cmd.exe", "*\\powershell.exe", "*\\mshta.exe")
| where ParentCommandLine="*-Embedding*"
| eval alert = "DCOM-based lateral movement: ".ParentImage." spawned ".Image
| table _time, Computer, User, ParentImage, Image, CommandLine, alert
```

**Creación Remota de Tareas Programadas (T1053.005):**
```spl
index=wineventlog EventCode=4698
| where SubjectUserName!="SYSTEM"
| eval task_xml = TaskContent
| search task_xml="*http*" OR task_xml="*powershell*" OR task_xml="*cmd*" OR task_xml="*\\Temp\\*"
| table _time, Computer, SubjectUserName, TaskName, task_xml
```

### Paso 6: Correlacionar el Movimiento con las Fases de la Kill Chain

Construir detección de cadena de ataque de extremo a extremo:

```spl
--- Detect complete lateral movement sequence
index=wineventlog OR index=sysmon
(EventCode=4625 OR EventCode=4624 OR EventCode=1 OR EventCode=4698 OR EventCode=5140)
| eval phase = case(
    EventCode=4625, "1-Recon/BruteForce",
    EventCode=4624 AND Logon_Type=3, "2-Lateral Movement",
    EventCode=5140 AND match(ShareName, "C\$|ADMIN\$"), "3-Admin Share Access",
    EventCode=1 AND match(ParentImage, "psexesvc|WmiPrvSE|wsmprovhost"), "4-Remote Execution",
    EventCode=4698, "5-Persistence (Scheduled Task)",
    1=1, "other"
  )
| where phase!="other"
| stats count by phase, src_ip, ComputerName, TargetUserName
| sort phase, _time
| table phase, src_ip, ComputerName, TargetUserName, count
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Movimiento Lateral** | Técnica posterior al compromiso en la que los atacantes pivotan entre sistemas para alcanzar sus objetivos |
| **Pass-the-Hash** | Uso de un hash NTLM robado para autenticarse sin conocer la contraseña en texto plano |
| **Pass-the-Ticket** | Uso de tickets Kerberos TGT/TGS robados para autenticarse en todo el dominio |
| **PsExec** | Herramienta de Sysinternals (y técnica de ataque) para ejecución remota de procesos mediante SMB y tuberías con nombre |
| **Ejecución WMI** | Uso de Windows Management Instrumentation para ejecución remota de comandos a través de DCOM o WinRM |
| **Recurso Compartido Administrativo** | Recursos administrativos predeterminados de Windows (C$, ADMIN$, IPC$) usados para administración remota del sistema |

## Herramientas y Sistemas

- **Splunk Enterprise Security**: Plataforma SIEM para correlacionar eventos de Windows, Sysmon y flujos de red
- **Microsoft Defender for Identity**: Servicio en la nube que detecta movimiento lateral mediante el monitoreo de controladores de dominio
- **BloodHound**: Herramienta de análisis de rutas de ataque de Active Directory para identificar oportunidades de movimiento lateral
- **CrowdStrike Falcon**: Plataforma EDR con detección de movimiento lateral y contención automatizada
- **Zeek (Bro)**: Monitor de red que genera registros de conexión para análisis de tráfico SMB, RDP y WinRM

## Escenarios Comunes

- **Propagación con PsExec**: Un atacante usa PsExec para ejecutar malware en 20 estaciones de trabajo; detectar mediante eventos de creación de servicios
- **Pivoteo por RDP**: Una cuenta VPN comprometida usada para acceder por RDP a múltiples hosts internos; detectar mediante cadenas de `Logon_Type 10`
- **Reconocimiento y Ejecución WMI**: Un atacante usa WMI para descubrimiento y luego ejecución; detectar mediante procesos hijos de `WmiPrvSE`
- **Campaña de Pass-the-Hash**: Hash de administrador local robado usado en toda la subred; detectar mediante `Logon_Type 3` de NTLM hacia múltiples hosts
- **Persistencia con Tarea Programada**: Tarea programada remota creada en un controlador de dominio; detectar mediante `EventCode 4698` desde un origen no administrador

## Formato de Salida

```
LATERAL MOVEMENT DETECTION REPORT
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Period:       2024-03-15 14:00 to 18:00 UTC
Source:       192.168.1.105 (WORKSTATION-042)

Movement Path:
  14:23  192.168.1.105 → 10.0.5.20  (DC-PRIMARY) — PtH via NTLM Type 3
  14:25  10.0.5.20 → 10.0.5.21     (DC-BACKUP)  — Kerberos ticket reuse
  14:28  10.0.5.20 → 10.0.10.15    (FILESERVER-01) — PsExec service creation
  14:32  10.0.10.15 → 10.0.10.20   (DB-PRIMARY) — WMI remote execution
  14:35  10.0.10.20 → 10.0.10.25   (DB-BACKUP)  — SMB admin share access

Techniques Detected:
  T1550.002 — Pass-the-Hash (NTLM authentication to DC)
  T1021.002 — PsExec (remote service installation)
  T1047     — WMI Execution (WmiPrvSE child process)
  T1021.002 — SMB Admin Share (C$ access on DB-BACKUP)

Affected Systems: 5 hosts across 2 network segments
User Account:     admin_compromised (Domain Admin)
Containment:      All 5 hosts isolated at 14:45 UTC
```
