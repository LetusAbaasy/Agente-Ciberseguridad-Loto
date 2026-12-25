---
name: hunting-for-ntlm-relay-attacks
description: Detecta ataques de retransmisión NTLM (MITRE T1557.001) analizando el Event
  ID 4624 de Windows (tipo de inicio de sesión 3 con autenticación NTLMSSP), marcando
  discrepancias entre IP y nombre de host, firmas de envenenamiento Responder/LLMNR, estado
  de firma SMB y patrones anómalos de autenticación entre dominios. Úsese al investigar
  actividad de retransmisión de credenciales en Active Directory o al crear detecciones para
  ataques de retransmisión NTLM y coerción.
domain: cybersecurity
subdomain: threat-hunting
tags:
- NTLM-relay
- Windows-events
- Event-4624
- NTLMSSP
- Responder
- SMB-signing
- credential-access
- T1557.001
- Active-Directory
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
- T1003
---

# Caza de Ataques de Retransmisión NTLM (NTLM Relay)

## Descripción General

Los ataques de retransmisión NTLM interceptan y reenvían mensajes de autenticación NTLM para obtener acceso no autorizado a recursos de red. Los atacantes utilizan herramientas como Responder para envenenamiento LLMNR/NBT-NS y `ntlmrelayx` para retransmisión de credenciales. Esta habilidad detecta la actividad de retransmisión consultando el Event ID 4624 de seguridad de Windows (inicio de sesión exitoso) para inicios de sesión de red tipo 3 con autenticación NTLMSSP, identificando discrepancias entre `WorkstationName` e `IpAddress` de origen, detectando autenticación rápida en múltiples hosts desde una sola cuenta y auditando la configuración de firma SMB en los hosts del dominio.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran buscar ataques de retransmisión NTLM
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Prerrequisitos

- Python 3.9+ con acceso al registro de eventos de Windows o registros exportados
- Registro de auditoría de seguridad de Windows habilitado (Event ID 4624, 4625, 5145)
- Acceso de red para verificaciones de estado de firma SMB

## Áreas Clave de Detección

1. **Discrepancia IP-nombre de host** — `WorkstationName` en el Event 4624 no resuelve a la `IpAddress` de origen
2. **Autenticación NTLMSSP** — eventos de inicio de sesión que usan NTLM en lugar de Kerberos desde hosts unidos al dominio
3. **Retransmisión de cuentas de máquina** — cuentas de equipo (que terminan en `$`) autenticándose desde IP inesperadas
4. **Autenticación rápida** — una sola cuenta autenticándose en múltiples hosts en cuestión de segundos
5. **Acceso a canalizaciones con nombre (named pipes)** — Event 5145 mostrando acceso a `Spoolss`, `lsarpc`, `netlogon`, `samr`
6. **Firma SMB deshabilitada** — hosts que no exigen firma SMB, habilitando ataques de retransmisión

## Salida

Informe JSON con presuntos eventos de retransmisión, anomalías de correlación IP-nombre de host, resultados de auditoría de firma SMB y mapeo a MITRE ATT&CK T1557.001.
