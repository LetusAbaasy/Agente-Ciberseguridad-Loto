---
name: detección-de-movimiento-lateral-con-splunk
description: Detecta movimiento lateral de adversarios en redes utilizando consultas
  SPL de Splunk contra registros de autenticación de Windows, tráfico SMB y abuso de
  servicios remotos (WMI/PsExec/RDP). Úsalo al cazar actividad de movimiento lateral
  MITRE ATT&CK TA0008 o al investigar sospechas de pivoteo entre hosts durante un incidente,
  con Splunk como SIEM.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- mitre-attack
- movimiento-lateral
- splunk
- siem
- detección-proactiva
- ta0008
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Network Traffic Community Deviation
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1046
- T1057
- T1082
- T1083
- T1021
---

# Detección de Movimiento Lateral con Splunk

## Cuándo Usar

- Al cazar movimiento de adversarios entre sistemas comprometidos
- Tras detectar robo de credenciales para rastrear actividad lateral posterior
- Al investigar patrones inusuales de autenticación en la red
- Durante la respuesta a incidentes para acotar la amplitud del compromiso
- Al cazar de forma proactiva técnicas de TA0008 (Movimiento Lateral)

## Requisitos Previos

- Splunk Enterprise o Splunk Cloud con datos de eventos de Windows ingeridos
- Registros de eventos de seguridad de Windows reenviados (4624, 4625, 4648, 4672, 4768, 4769)
- Sysmon desplegado para datos de creación de procesos y conexiones de red
- Datos de flujo de red o registros de firewall para correlación de SMB/RDP/WinRM
- Datos de referencia de usuarios y pertenencia a grupos de Active Directory

## Flujo de Trabajo

1. **Definir el Alcance del Movimiento Lateral**: Identificar qué técnicas de movimiento lateral cazar (RDP, SMB/recursos administrativos, WinRM, PsExec, WMI, DCOM, SSH).
2. **Consultar Eventos de Autenticación**: Usar SPL para buscar inicios de sesión Tipo 3 (Red) y Tipo 10 (RemoteInteractive) en todo el entorno.
3. **Construir Grafos de Autenticación**: Mapear las relaciones de autenticación origen-destino para identificar patrones de conexión inusuales.
4. **Detectar Relaciones por Primera Vez**: Identificar nuevos pares origen-destino que no se hayan visto en la línea base histórica.
5. **Correlacionar con Actividad de Procesos**: Vincular los eventos de autenticación con la creación posterior de procesos en los hosts de destino.
6. **Identificar Patrones Anómalos**: Marcar movimiento lateral hacia servidores sensibles, horarios inusuales, uso indebido de cuentas de servicio o acceso rápido a múltiples hosts.
7. **Reportar y Contener**: Documentar la ruta de movimiento lateral, los sistemas afectados y coordinar la respuesta de contención.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1021 | Servicios Remotos (técnica principal) |
| T1021.001 | Protocolo de Escritorio Remoto (RDP) |
| T1021.002 | SMB/Recursos Administrativos de Windows |
| T1021.003 | Distributed COM (DCOM) |
| T1021.004 | SSH |
| T1021.006 | Windows Remote Management (WinRM) |
| T1570 | Transferencia Lateral de Herramientas |
| T1047 | Windows Management Instrumentation |
| T1569.002 | Ejecución de Servicios (PsExec) |
| Logon Type 3 | Inicio de sesión de red (SMB, WinRM, unidades mapeadas) |
| Logon Type 10 | Interactivo remoto (RDP) |
| Event ID 4624 | Inicio de sesión exitoso |
| Event ID 4648 | Inicio de sesión con credenciales explícitas (runas, PsExec) |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Splunk Enterprise | SIEM para agregación de registros y consultas SPL |
| Splunk Enterprise Security | Detección de amenazas y eventos notables |
| Windows Event Forwarding | Centralización de registros de Windows |
| Sysmon | Telemetría detallada de procesos y red |
| BloodHound | Análisis de rutas de ataque en AD |
| PingCastle | Evaluación de seguridad de AD |

## Escenarios Comunes

1. **Movimiento Lateral con PsExec**: El adversario usa PsExec para ejecutar comandos en sistemas remotos vía SMB, generando inicio de sesión Tipo 3 con acceso al recurso `ADMIN$`.
2. **Pivoteo por RDP**: El atacante se conecta por RDP a sistemas internos con credenciales robadas, creando eventos de inicio de sesión Tipo 10.
3. **Ejecución Remota con WMI**: El adversario usa `WMIC process call create` para generar procesos en hosts remotos.
4. **WinRM PowerShell Remoting**: El atacante usa `Enter-PSSession` o `Invoke-Command` para ejecutar código en sistemas remotos.
5. **Pass-the-Hash vía SMB**: Hashes NTLM comprometidos utilizados para autenticarse en sistemas remotos sin conocer la contraseña en texto plano.

## Formato de Salida

```
Hunt ID: TH-LATMOV-[DATE]-[SEQ]
Movement Type: [RDP/SMB/WinRM/WMI/DCOM/PsExec]
Source Host: [Hostname/IP]
Destination Host: [Hostname/IP]
Account Used: [Username]
Logon Type: [3/10/other]
First Seen: [Timestamp]
Event Count: [Number of events]
Risk Level: [Critical/High/Medium/Low]
Lateral Movement Path: [A -> B -> C -> D]
```
