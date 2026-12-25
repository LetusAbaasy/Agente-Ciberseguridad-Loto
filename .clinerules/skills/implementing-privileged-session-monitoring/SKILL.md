---
name: implementando-monitoreo-de-sesiones-privilegiadas
description: 'Implementa monitoreo y grabación de sesiones privilegiadas utilizando soluciones PAM,
  con enfoque en CyberArk Privileged Session Manager (PSM) y alternativas de código abierto,
  cubriendo configuración de grabación de sesiones, registro de pulsaciones, monitoreo en tiempo real,
  análisis de sesiones basado en riesgo y generación de registros de auditoría de cumplimiento.
  Úsalo al configurar CyberArk PSM, grabar sesiones de administradores o construir registros de auditoría
  para acceso privilegiado.

  '
domain: cybersecurity
subdomain: identity-access-management
tags:
- PAM
- CyberArk
- PSM
- privileged-session
- session-recording
- session-monitoring
- compliance
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1078
- T1110
- T1556
- T1098
---

# Implementación de monitoreo de sesiones privilegiadas

## Cuándo utilizarlo

- Al desplegar o configurar grabación de sesiones para todo acceso privilegiado hacia servidores críticos y bases de datos
- Al cumplir requisitos normativos (PCI-DSS 10.2, SOX, HIPAA, ISO 27001) que exigen supervisar la actividad privilegiada
- Al investigar un incidente en el que un administrador o proveedor externo pudo haber ejecutado acciones no autorizadas
- Al implementar alertas en tiempo real para comandos de alto riesgo ejecutados durante sesiones privilegiadas
- Al establecer una pista de auditoría forense de todas las acciones administrativas en infraestructura de producción

**No utilizar** para monitorear sesiones de usuario estándar o actividad general de endpoints; emplea soluciones EDR/UBA para el comportamiento general de usuarios. El monitoreo de sesiones privilegiadas se centra específicamente en sesiones con acceso elevado.

## Requisitos previos

- Despliegue de CyberArk PAM Self-Hosted o Privilege Cloud con Digital Vault configurado
- CyberArk Privileged Session Manager (PSM) o PSM para SSH (PSMP) instalado en un servidor de salto Windows/Linux endurecido
- Arquitectura de red en la que todo acceso privilegiado pase a través del proxy PSM (sin RDP/SSH directo hacia destinos)
- PVWA (Password Vault Web Access) desplegado y accesible para revisión de sesiones
- Integración con Active Directory para autenticar usuarios de PAM
- Almacenamiento suficiente para grabaciones de sesiones (estimación: 50-250 KB/min para RDP y 5-20 KB/min para SSH)
- Alternativa de código abierto: Teleport, Apache Guacamole con grabación de sesiones o `script`/`ttyrec` en Linux

## Flujo de trabajo

### Paso 1: Arquitectura — Enrutar todo acceso privilegiado a través de PSM

Asegúrate de que ningún acceso privilegiado directo evada el proxy de grabación:

```
Architecture Overview:

  Admin User ──> PVWA (Web Portal) ──> PSM (Jump Server) ──> Target Server
       │                                     │                     │
       │         Credentials never           │   Session is        │
       │         exposed to admin            │   recorded and      │
       │                                     │   stored in Vault   │
       └── MFA + AD Auth ──────────────────> │                     │
                                              └── RDP/SSH proxy ──>│

Network Controls:
- Firewall: DENY direct RDP (3389) and SSH (22) to target servers from user networks
- Firewall: ALLOW RDP/SSH to target servers ONLY from PSM server IPs
- Firewall: ALLOW PVWA access (443) from admin user networks
- PSM server: Hardened, no internet access, local admin access restricted
```

### Paso 2: Configurar componentes de conexión de PSM

Define cómo se conecta PSM a los sistemas objetivo. En la consola de administración de PVWA:

```
PVWA > Administration > Configuration > Connection Components

For Windows RDP targets:
  Connection Component: PSM-RDP
  Protocol: RDP
  Client Application: mstsc.exe
  Recording Settings:
    Record Sessions: Yes
    Recording Format: AVI (video) + Keystrokes (text)
    Record Windows Titles: Yes

For Linux SSH targets:
  Connection Component: PSM-SSH
  Protocol: SSH
  Client Application: PSM-SecureCRT or PSM-Putty
  Recording Settings:
    Record Sessions: Yes
    Recording Format: AVI + Text commands
    Record Unix Commands: Yes

For Database targets (SQL Server Management Studio):
  Connection Component: PSM-SSMS
  Protocol: Custom
  Client Application: SSMS.exe
  Recording Settings:
    Record Sessions: Yes
    Record SQL Queries: Yes (via keystroke logging)
```

### Paso 3: Configurar políticas de grabación de sesiones

Define reglas de grabación según el nivel de riesgo y los requisitos de cumplimiento:

```
PVWA > Administration > Platform Management > [Platform] > Session Management

Session Recording Settings:
  Enable Session Recording: Yes
  Recording Type: Record and Save (not just Monitor)

  Keystroke Logging:
    Enable Transcript: Yes
    Enable Window Events: Yes

  Storage:
    Recordings Storage Location: Vault (encrypted, tamper-proof)
    Retention Period: 90 days (adjust per compliance requirement)

    PCI-DSS:  Retain for 1 year, available for 3 months
    SOX:      Retain for 7 years
    HIPAA:    Retain for 6 years

  Compression:
    Enable Recording Compression: Yes
    Compression Level: Medium (balance storage vs. quality)
```

Para control granular, configura políticas de grabación por caja fuerte (safe):

```
Safe: Production-Servers-Admin
  Record all sessions: Yes

Safe: Development-Servers
  Record all sessions: No (optional for non-production)

Safe: Third-Party-Vendor-Access
  Record all sessions: Yes
  Enable real-time monitoring: Yes
  Require dual authorization: Yes
```

### Paso 4: Habilitar monitoreo de sesiones en tiempo real

Configura el monitoreo en vivo para analistas del SOC:

```
PVWA > Monitoring > Privileged Session Monitoring

Live Monitoring Dashboard:
  - Active Sessions: Shows all current privileged sessions in real-time
  - Session Details: User, target, duration, risk score
  - Actions Available:
    - Watch: View the session in real-time (read-only)
    - Suspend: Temporarily freeze the session
    - Terminate: Immediately end the session

Configure monitoring alerts in CyberArk Privileged Threat Analytics (PTA):

PTA > Configuration > Security Events

Rule: High-Risk Command Detected
  Trigger: Unix command matches pattern
  Patterns:
    - rm -rf /
    - chmod 777
    - iptables -F
    - useradd
    - passwd root
    - dd if=/dev/
    - wget http* | sh
    - curl * | bash
    - nc -e /bin/sh
    - python -c 'import socket,subprocess'
  Action: Alert SOC + Flag session as high-risk

Rule: Credential Access Attempt
  Trigger: Windows process matches
  Patterns:
    - mimikatz.exe
    - procdump.exe targeting lsass
    - ntdsutil.exe
    - secretsdump
  Action: Terminate session + Alert SOC + Lock account

Rule: Unusual Session Duration
  Trigger: Session duration exceeds 4 hours
  Action: Alert SOC for review
```

### Paso 5: Configurar flujo de revisión de sesiones

Configura el proceso de revisión posterior a la sesión para auditores:

```
PVWA > Recordings > Search and Review

Search Filters:
  - Date range
  - Target server
  - User who initiated the session
  - Safe name
  - Session risk score (from PTA)
  - Session duration

Review Workflow:
  1. Auditor opens recorded session in PVWA HTML5 player
  2. Video playback with timeline scrubbing
  3. Keystroke transcript displayed alongside video
  4. Window title log shows which applications were opened
  5. Risk events are highlighted on the timeline with markers
  6. Auditor marks session as: Reviewed-OK, Reviewed-Suspicious, or Requires-Investigation

Fast-Forward Features:
  - Jump to keystrokes (skip idle time)
  - Jump to risk events (flagged by PTA)
  - Text search within keystroke transcript
  - Filter by window title changes
```

### Paso 6: Alternativa de código abierto — Teleport para grabación de sesiones

En entornos sin CyberArk, Teleport proporciona grabación de sesiones para SSH, RDP y Kubernetes:

```yaml
# /etc/teleport.yaml - Session recording configuration
teleport:
  nodename: teleport-proxy.corp.internal
  data_dir: /var/lib/teleport

auth_service:
  enabled: yes
  session_recording: "node-sync"  # Record at the node level, sync to auth server

  # Session recording storage (S3 for production)
  audit_sessions_uri: "s3://teleport-session-recordings/sessions?region=us-east-1"

  # Enhanced session recording (captures commands even in nested shells)
  enhanced_recording:
    enabled: true
    command_events: true
    network_events: true
    disk_events: true

ssh_service:
  enabled: yes
  enhanced_recording:
    enabled: true

proxy_service:
  enabled: yes
  web_listen_addr: 0.0.0.0:443
```

Consulta las sesiones grabadas con `tsh`:

```bash
# List recorded sessions
tsh recordings ls --from=2026-03-15 --to=2026-03-19

# Play back a specific session
tsh play <session-id>

# Export session events as JSON (for SIEM ingestion)
tsh recordings export <session-id> --format=json > session_events.json

# Search for sessions containing specific commands
tsh recordings ls --query='command == "rm -rf"'
```

### Paso 7: Reenviar metadatos de sesiones al SIEM

Envía eventos de sesión y alertas al SIEM para correlacionarlos con otros datos de seguridad:

```
CyberArk PTA Integration:
  SIEM Connector: Syslog (CEF format) or REST API
  Target: Splunk, Microsoft Sentinel, QRadar, or Elastic

Events Forwarded:
  - Session start/stop with user, target, and duration
  - High-risk command detection alerts
  - Session termination events
  - Failed connection attempts
  - Dual-authorization requests and approvals/denials

Syslog Configuration (PTA):
  PTA > Configuration > SIEM Integration
  Protocol: TCP + TLS
  Destination: siem.corp.internal:6514
  Format: CEF (Common Event Format)

Example CEF Event:
  CEF:0|CyberArk|PTA|12.6|HighRiskCommand|High Risk Command Detected|8|
  src=10.1.5.42 suser=admin1 dhost=prod-db-01 cs1=rm -rf /var/log
  cs2=PSM-SSH cs3=Production-Servers-Admin
```

## Conceptos clave

| Término | Definición |
|------|------------|
| **PSM (Privileged Session Manager)** | Componente de CyberArk que actúa como proxy/servidor de salto, grabando todas las sesiones privilegiadas en video y texto |
| **PSMP (PSM for SSH Proxy)** | Proxy PSM basado en Linux específico para sesiones SSH, SCP y SFTP |
| **Componente de conexión** | Configuración de CyberArk que define cómo PSM lanza aplicaciones cliente (RDP, SSH, SSMS) para conectarse a los destinos |
| **Privileged Threat Analytics (PTA)** | Módulo de CyberArk que aplica analítica conductual y puntuación de riesgo a sesiones grabadas para detectar actividad anómala |
| **Autorización dual** | Control de seguridad que exige la aprobación de dos usuarios autorizados antes de establecer una sesión privilegiada |
| **Aislamiento de sesión** | Principio arquitectónico donde los administradores nunca se conectan directamente a los destinos; todo acceso pasa por el sistema PAM |
| **Transcripción de pulsaciones** | Registro en texto de todas las teclas presionadas durante una sesión grabada, buscable para auditoría y análisis forense |
| **Resguardo en bóveda (Vaulting)** | Almacenamiento de credenciales privilegiadas en una bóveda digital cifrada para que nunca se expongan al usuario final |

## Verificación

- [ ] Todo acceso privilegiado hacia destinos de producción pasa por PSM (el firewall bloquea RDP/SSH directo)
- [ ] Las grabaciones de sesiones se almacenan en la bóveda con cifrado y protección contra alteraciones
- [ ] Las transcripciones de pulsaciones se capturan y permiten búsquedas en sesiones SSH y RDP
- [ ] Las reglas de PTA generan alertas ante comandos de alto riesgo (probado con un patrón de disparo benigno)
- [ ] El tablero de monitoreo en tiempo real muestra sesiones activas con metadatos correctos
- [ ] Las grabaciones se reproducen correctamente en el reproductor HTML5 de PVWA con línea de tiempo y transcripción
- [ ] Las estimaciones de almacenamiento están validadas y las políticas de retención cumplen requisitos normativos
- [ ] Se aplica autorización dual para acceso de proveedores y destinos de alto riesgo
- [ ] Los metadatos y alertas de sesión se reenvían al SIEM y correlacionan correctamente
- [ ] Los auditores pueden buscar, revisar y anotar sesiones mediante la interfaz de PVWA
- [ ] Las sesiones terminadas dejan una grabación completa hasta el momento de finalización