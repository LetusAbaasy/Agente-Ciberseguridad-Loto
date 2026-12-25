---
name: hunting-for-dcsync-attacks
description: 'Detecta ataques DCSync (MITRE ATT&CK T1003.006) analizando el Event ID 4662 de Windows (AccessMask 0x100) en busca de solicitudes DS-Replication-Get-Changes y DS-Replication-Get-Changes-All emitidas por cuentas que no son controladores de dominio. Usar al realizar threat hunting de robo de credenciales mediante DCSync, tras detectar herramientas tipo Mimikatz, o durante respuesta a incidentes y ejercicios de purple team que involucren abuso de replicación de Active Directory.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- dcsync
- active-directory
- credential-access
- t1003.006
- mimikatz
- windows
- dfir
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Platform Monitoring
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

# Búsqueda de Ataques DCSync

## Cuándo Usar

- Al realizar búsqueda de robo de credenciales mediante DCSync (MITRE ATT&CK T1003.006)
- Después de detectar Mimikatz o herramientas similares en el entorno
- Durante la respuesta a incidentes que involucren compromiso de Active Directory
- Al monitorear solicitudes no autorizadas de replicación de dominio
- Durante ejercicios de purple team para probar la detección de ataques a AD

## Requisitos Previos

- Reenvío de registros de eventos de seguridad de Windows habilitado (Event ID 4662)
- Auditoría de acceso a servicios de directorio (*Audit Directory Service Access*) habilitada mediante Directiva de Grupo
- SACL de equipos de dominio configurada en el objeto de dominio para detección de cuentas de máquina
- SIEM con datos de eventos de Windows ingeridos (Splunk, Elastic, Sentinel)
- Conocimiento de las cuentas legítimas de controladores de dominio y socios de replicación

## Flujo de Trabajo

1. **Habilitar Auditoría**: Asegurar que la auditoría de acceso a servicios de directorio esté habilitada en los controladores de dominio.
2. **Recopilar Eventos**: Recopilar el Event ID 4662 de Windows con `AccessMask 0x100` (Control Access).
3. **Filtrar GUIDs de Replicación**: Buscar `DS-Replication-Get-Changes` y `DS-Replication-Get-Changes-All`.
4. **Identificar Orígenes No-DC**: Marcar eventos donde `SubjectUserName` no corresponda a una cuenta de máquina de un controlador de dominio.
5. **Correlacionar con la Red**: Cruzar las direcciones IP de origen frente a las direcciones conocidas de los DC.
6. **Validar Hallazgos**: Excluir herramientas de replicación legítimas (Azure AD Connect, SCCM).
7. **Responder**: Deshabilitar cuentas comprometidas, restablecer `krbtgt` e investigar movimiento lateral.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| DCSync | Técnica que abusa del protocolo de replicación de AD para extraer hashes de contraseñas |
| Event ID 4662 | Evento de auditoría de acceso a servicios de directorio |
| DS-Replication-Get-Changes | GUID `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` |
| DS-Replication-Get-Changes-All | GUID `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` |
| AccessMask 0x100 | Derecho de control de acceso que indica verificación de derechos extendidos |
| T1003.006 | Volcado de credenciales del SO: DCSync |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Windows Event Viewer | Análisis directo de registros de eventos |
| Splunk | Correlación SIEM del Evento 4662 |
| Elastic Security | Reglas de detección para patrones DCSync |
| Mimikatz lsadump::dcsync | Herramienta de ataque utilizada para ejecutar DCSync |
| Impacket secretsdump.py | Implementación de DCSync basada en Python |
| BloodHound | Identificación de cuentas con derechos de replicación |

## Formato de Salida

```
Hunt ID: TH-DCSYNC-[DATE]-[SEQ]
Technique: T1003.006
Domain Controller: [DC hostname]
Subject Account: [Account performing replication]
Source IP: [Non-DC IP address]
GUID Accessed: [Replication GUID]
Risk Level: [Critical/High/Medium/Low]
Recommended Action: [Disable account, reset krbtgt, investigate]
```
