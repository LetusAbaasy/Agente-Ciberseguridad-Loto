---
name: deteccion-de-ataque-dcsync-en-active-directory
description: Detecta ataques DCSync (MITRE T1003.006) donde los adversarios abusan de privilegios de replicación de Active Directory para extraer hashes de contraseñas, auditando el Event ID 4662 para los GUIDs de DS-Replication-Get-Changes y marcando cuentas que no son controladores de dominio que emiten llamadas RPC DsGetNCChanges. Úsese al buscar robo de credenciales mediante Mimikatz lsadump::dcsync o Impacket secretsdump, investigar movimiento lateral con credenciales de administrador de dominio o auditar permisos de replicación de AD.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- active-directory
- dcsync
- robo-de-credenciales
- mitre-t1003-006
- mimikatz
- kerberos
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

# Detección de ataque DCSync en Active Directory

## Cuándo usarlo

- Al buscar robo de credenciales en entornos de Active Directory
- Después del compromiso de cuentas con permisos de replicación de cambios de directorio (*Replicating Directory Changes*)
- Al investigar sospechas de uso de Mimikatz o Impacket `secretsdump`
- Durante la respuesta a incidentes que involucren movimiento lateral con credenciales de administrador de dominio
- Al auditar permisos de replicación de AD como parte del endurecimiento de seguridad

## Requisitos previos

- Registros de eventos de seguridad de Windows con Event ID 4662 (Object Access) habilitado
- Política de auditoría avanzada: *Audit Directory Service Access* habilitada
- Reenvío de eventos de controladores de dominio al SIEM
- Conocimiento de los nombres de host e IPs de los controladores de dominio legítimos
- Auditoría de acceso al servicio de directorio con SACL en el objeto de dominio

## Flujo de trabajo

1. **Identificar fuentes de replicación legítimas**: Documente todos los controladores de dominio en el entorno por nombre de host, IP y cuenta de equipo. Solo estos deberían realizar replicación de directorio.
2. **Habilitar la auditoría requerida**: Configure la Política de Auditoría Avanzada para capturar el Event ID 4662 en los controladores de dominio con monitoreo específico de GUIDs para derechos de replicación.
3. **Monitorear el acceso a derechos de replicación**: Rastree el acceso a tres GUIDs críticos: `DS-Replication-Get-Changes` (`1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`), `DS-Replication-Get-Changes-All` (`1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`) y `DS-Replication-Get-Changes-In-Filtered-Set` (`89e95b76-444d-4c62-991a-0facbeda640c`).
4. **Detectar solicitudes de replicación que no provienen de un DC**: Alerte cuando cualquier cuenta NO asociada con un controlador de dominio solicite derechos de replicación.
5. **Correlacionar con tráfico de red**: DCSync genera tráfico de replicación (MS-DRSR/RPC) desde la máquina del atacante hacia el DC. Monitoree llamadas RPC `DrsGetNCChanges` desde direcciones IP que no sean de un DC.
6. **Investigar el contexto de origen**: Examine el proceso, la cuenta de usuario y la máquina que originan la solicitud de replicación.
7. **Comprobar abuso de credenciales**: Tras la detección de DCSync, audite el uso posterior de los hashes extraídos (pass-the-hash, creación de Golden Ticket).

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| T1003.006 | OS Credential Dumping: DCSync |
| DCSync | Simulación de replicación de controlador de dominio para extraer credenciales |
| DsGetNCChanges | Función RPC utilizada para solicitar datos de replicación de AD |
| DS-Replication-Get-Changes | Permiso de AD requerido (GUID: `1131f6aa-...`) |
| DS-Replication-Get-Changes-All | Permiso que incluye atributos confidenciales (GUID: `1131f6ad-...`) |
| MS-DRSR | Protocolo remoto de servicio de replicación de directorio de Microsoft |
| Hash KRBTGT | Objetivo principal de DCSync que habilita ataques Golden Ticket |
| Event ID 4662 | Evento de auditoría de acceso a objetos de servicio de directorio |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Mimikatz (`lsadump::dcsync`) | Herramienta principal de ataque DCSync |
| Impacket `secretsdump.py` | Implementación de DCSync en Python |
| DSInternals | Módulo de PowerShell para replicación de AD |
| BloodHound | Mapear cuentas con derechos de replicación |
| Splunk / Elastic | Correlación SIEM de eventos 4662 |
| Microsoft Defender for Identity | Detección nativa de DCSync |
| CrowdStrike Falcon | Detección de DCSync basada en EDR |

## Consultas de detección

### Splunk -- Detección de DCSync mediante Event 4662
```spl
index=wineventlog EventCode=4662
| where Properties IN ("*1131f6aa-9c07-11d1-f79f-00c04fc2dcd2*",
    "*1131f6ad-9c07-11d1-f79f-00c04fc2dcd2*",
    "*89e95b76-444d-4c62-991a-0facbeda640c*")
| where NOT match(SubjectUserName, ".*\\$$")
| where NOT SubjectUserName IN ("known_svc_account1", "known_svc_account2")
| stats count values(Properties) as ReplicationRights by SubjectUserName SubjectDomainName Computer
| where count > 0
| table SubjectUserName SubjectDomainName Computer count ReplicationRights
```

### KQL -- Detección de DCSync en Microsoft Sentinel
```kql
SecurityEvent
| where EventID == 4662
| where Properties has "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
    or Properties has "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
| where SubjectUserName !endswith "$"
| where SubjectUserName !in ("AzureADConnect", "MSOL_*")
| project TimeGenerated, SubjectUserName, SubjectDomainName, Computer, Properties
| sort by TimeGenerated desc
```

### Regla Sigma -- Actividad DCSync
```yaml
title: DCSync Activity Detected - Non-DC Replication Request
status: stable
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4662
        Properties|contains:
            - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
            - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
    filter_dc:
        SubjectUserName|endswith: '$'
    condition: selection and not filter_dc
level: critical
tags:
    - attack.credential_access
    - attack.t1003.006
```

## Escenarios comunes

1. **Mimikatz DCSync**: El atacante con privilegios de Domain Admin ejecuta `lsadump::dcsync /user:krbtgt` para extraer el hash KRBTGT y crear un Golden Ticket.
2. **Impacket secretsdump**: DCSync remoto mediante `secretsdump.py domain/user:password@dc-ip` extrayendo todos los hashes del dominio.
3. **Derechos de replicación delegados**: El atacante se otorga permisos *Replicating Directory Changes* mediante modificación de ACL antes de ejecutar DCSync.
4. **Abuso de Azure AD Connect**: Compromiso de la cuenta de servicio de Azure AD Connect, la cual posee derechos legítimos de replicación.
5. **DSInternals PowerShell**: Uso del cmdlet `Get-ADReplAccount` para replicar credenciales de cuentas específicas.

## Formato de salida

```
Hunt ID: TH-DCSYNC-[DATE]-[SEQ]
Alert Severity: Critical
Source Account: [Account requesting replication]
Source Machine: [Hostname/IP of requestor]
Target DC: [Domain controller receiving request]
Replication Rights: [GUIDs accessed]
Timestamp: [Event time]
Legitimate DC: [Yes/No]
Known Service Account: [Yes/No]
Risk Assessment: [Critical - non-DC replication detected]
```
