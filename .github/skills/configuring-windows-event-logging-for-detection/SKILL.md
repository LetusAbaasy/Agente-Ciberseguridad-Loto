---
name: configurando-el-registro-de-eventos-de-windows-para-detección
description: 'Configura el registro de eventos de Windows con políticas de auditoría avanzadas para generar eventos de seguridad de alta fidelidad para la detección de amenazas e investigación forense. Utiliza cuando se habilitan políticas de auditoría para eventos de inicio de sesión, creación de procesos, uso de privilegios y acceso a objetos para alimentar reglas de detección en SIEM. Se activa para solicitudes que involucran política de auditoría de Windows, configuración del registro de eventos, logging de seguridad o logging orientado a la detección.

  '
domain: ciberseguridad
subdomain: seguridad-de-punto-final
tags:
- punto-final
- seguridad-windows
- registro-de-eventos
- politica-de-auditoría
- ingeniería-de-detección
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
mitre_attack:
- T1685.005
- T1059.001
- T1053.005
- T1047
- T1543.003
---
# Configuración del Registro de Eventos de Windows para Detección

## Cuándo Usar

Usa esta habilidad cuando:
- Configures la Política de Auditoría Avanzada de Windows para monitoreo de seguridad
- Activa auditoría de creación de procesos con registro de línea de comandos (Evento 4688)
- Establece auditoría de inicio/sesión para monitoreo de autenticación
- Dimensiona el almacenamiento y envío del registro de eventos a plataformas SIEM

**No usar** para configuración de Sysmon (habilidad separada) o logging de auditoría en Linux.

## Requisitos previos

- Sistemas Windows Server o Windows 10/11 con acceso a gestión de Group Policy
- Entorno Active Directory con privilegios de creación de objetos de política de grupo (GPO)
- Plataforma SIEM configurada para recibir envío del registro de eventos de Windows
- Conocimiento de IDs de eventos de seguridad de Windows y categorías de auditoría

## Flujo de trabajo

### Paso 1: Configurar Política de Auditoría Avanzada mediante GPO

```
Computer Configuration → Windows Settings → Security Settings
  → Advanced Audit Policy Configuration → Audit Policies

Recommended settings:
Account Logon:
  - Audit Credential Validation: Success, Failure
  - Audit Kerberos Authentication: Success, Failure

Account Management:
  - Audit Security Group Management: Success
  - Audit User Account Management: Success, Failure

Logon/Logoff:
  - Audit Logon: Success, Failure
  - Audit Logoff: Success
  - Audit Special Logon: Success
  - Audit Other Logon/Logoff Events: Success, Failure

Object Access:
  - Audit File Share: Success, Failure
  - Audit Removable Storage: Success, Failure
  - Audit SAM: Success

Policy Change:
  - Audit Audit Policy Change: Success, Failure
  - Audit Authentication Policy Change: Success

Privilege Use:
  - Audit Sensitive Privilege Use: Success, Failure

Detailed Tracking:
  - Audit Process Creation: Success
  - Audit DPAPI Activity: Success, Failure
```

### Paso 2: Habilitar Línea de Comando en Eventos de Creación de Procesos

```powershell
# Registry: Enable command line logging in Event 4688
New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
  -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWORD -Force

# GPO: Computer Configuration → Administrative Templates → System → Audit Process Creation
# "Include command line in process creation events" → Enabled
```

### Paso 3: Configurar Tamaños del Registro de Eventos

```powershell
# Increase Security log to 1 GB (default 20 MB is insufficient)
wevtutil sl Security /ms:1073741824

# Increase PowerShell Operational log
wevtutil sl "Microsoft-Windows-PowerShell/Operational" /ms:536870912

# Set log retention to overwrite as needed
wevtutil sl Security /rt:false

# Configure via GPO:
# Computer Configuration → Administrative Templates → Windows Components
#   → Event Log Service → Security
# Maximum log file size (KB): 1048576
```

### Paso 4: Configurar Envío de Registros de Eventos de Windows (WEF)

```powershell
# On collector server:
wecutil qc /q

# Create subscription for high-value events:
# Event IDs: 4624 (logon), 4625 (failed logon), 4688 (process create),
# 4672 (special privilege), 4720 (user created), 4728 (group membership),
# 7045 (service installed), 1102 (log cleared)

# On source endpoints (GPO):
# Configure WinRM: winrm quickconfig
# Configure event forwarding: Computer Configuration → Admin Templates
#   → Windows Components → Event Forwarding
# Configure target Subscription Manager: Server=http://collector:5985/wsman/SubscriptionManager/WEC
```

### Paso 5: IDs de Evento Clave para Detección

```
Authentication Events:
  4624 - Successful logon (Type 2=Interactive, 3=Network, 10=RemoteInteractive)
  4625 - Failed logon attempt
  4648 - Logon using explicit credentials (RunAs, pass-the-hash indicator)
  4672 - Special privileges assigned (admin logon)
  4776 - NTLM credential validation

Process Events:
  4688 - Process creation (with command line if enabled)
  4689 - Process termination

Account Events:
  4720 - User account created
  4722 - User account enabled
  4724 - Password reset attempted
  4728 - Member added to security group
  4732 - Member added to local group
  4756 - Member added to universal group

Service/System Events:
  7045 - New service installed (persistence indicator)
  1102 - Audit log cleared (evidence tampering)
  4697 - Service installed in the system

Lateral Movement Indicators:
  4648 + 4624(Type 3) - Credential-based lateral movement
  5140 - Network share accessed
  5145 - Network share access check (detailed file share)
```

## Conceptos Clave

| Término | Definición |
|---------|-----------|
| **Política de Auditoría Avanzada** | Subcategorías de auditoría granulares (58 subcategorías vs. 9 categorías básicas) |
| **Evento ID 4688** | Evento de creación de proceso; esencial para rastrear ejecuciones en puntos finales |
| **WEF** | Envío de eventos de Windows; recolección centralizada sin agentes terceros |
| **Tipo de Inicio de Sesión** | Código numérico que indica el método de autenticación (2=interactivo, 3=red, 10=RDP) |

## Herramientas y Sistemas

- **Envío de Eventos de Windows (WEF)**: Recolectores centralizados integrados
- **NXLog**: Agente de envío de logs open-source para eventos de Windows
- **Winlogbeat**: Agente Elastic para enviar registros de eventos de Windows a Elasticsearch
- **Palantir WEF Configuration**: Plantillas abiertas de suscripción WEF

## Errores Comunes

- **Uso de política básica en lugar de avanzada**: Las políticas básicas y avanzadas entran en conflicto. Usa exclusivamente la política de auditoría avanzada.
- **Tamaño predeterminado del registro demasiado pequeño**: El registro de seguridad de 20 MB se llena en minutos en servidores activos. Establece un mínimo de 1 GB.
- **Falta de registro de línea de comandos**: El evento 4688 sin contenido de línea de comando tiene valor limitado para la detección. Siempre habilita ProcessCreationIncludeCmdLine_Enabled.
- **No enviar logs**: Los registros locales se pierden cuando los puntos finales son borrados por ransomware. Envía inmediatamente a un SIEM centralizado.