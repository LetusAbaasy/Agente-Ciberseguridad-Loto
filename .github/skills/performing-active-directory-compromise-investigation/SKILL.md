---
name: realizar-investigacion-de-compromiso-de-active-directory
description: Investiga el compromiso de Active Directory analizando registros de autenticación,
  metadatos de replicación, cambios en Directivas de Grupo y anomalías en tickets
  Kerberos para identificar mecanismos de persistencia del atacante y rutas de movimiento
  lateral.
domain: cybersecurity
subdomain: incident-response
tags:
- active-directory
- investigacion-de-compromiso
- forense-de-identidades
- kerberos
- movimiento-lateral
- dfir
- ntds-dit
- golden-ticket
mitre_attack:
- T1486
- T1490
- T1070
- T1078
- T1021
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Platform Monitoring
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---

# Investigación de compromiso de Active Directory

## Descripción general

La investigación de compromiso de Active Directory (AD) es una capacidad crítica de respuesta a incidentes centrada en identificar cómo los atacantes obtuvieron acceso a los servicios de dominio, qué mecanismos de persistencia establecieron y el alcance del compromiso de credenciales. Dado que el 88% de las brechas involucran credenciales comprometidas (Verizon 2025 DBIR), AD es el objetivo principal de los ataques a escala empresarial. Los investigadores deben analizar la integridad de la base de datos NTDS.dit, la actividad de emisión de tickets Kerberos, las modificaciones de Directivas de Grupo, los metadatos de replicación y los cambios en la membresía de grupos privilegiados para reconstruir la cadena de ataque y determinar el alcance total del compromiso.

## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que involucren la investigación de compromisos de Active Directory
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Familiaridad con conceptos y herramientas de respuesta a incidentes
- Acceso a un entorno de prueba o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Áreas clave de investigación

### 1. Análisis de la base de datos NTDS.dit

El archivo NTDS.dit es la base de datos principal de credenciales de Active Directory que contiene todos los hashes de contraseñas de las cuentas del dominio. Los atacantes suelen exfiltrar este archivo mediante herramientas como ntdsutil, secretsdump.py o ataques DCSync con Mimikatz.

**Indicadores de detección:**
- Event ID 4662: Acceso a objetos de servicio de directorio con permisos de replicación
- Event ID 4742: Modificaciones en cuentas de equipo en controladores de dominio
- Creación de Volume Shadow Copy en controladores de dominio (Event ID 8222)
- Ejecución inusual de `ntdsutil.exe` o `vssadmin.exe`
- Tráfico de replicación desde orígenes que no son controladores de dominio (detección de DCSync)

### 2. Detección de ataques Kerberos

**Indicadores de Golden Ticket:**
- Tickets TGT con tiempos de vida anormalmente largos (el valor predeterminado es 10 horas)
- Event ID 4769 con tipo de cifrado 0x17 (RC4) en lugar de AES
- TGT emitido sin el correspondiente Event ID 4768 (AS-REQ)
- Tickets Kerberos que hacen referencia a cuentas inexistentes o deshabilitadas

**Indicadores de Silver Ticket:**
- Tickets de servicio sin las correspondientes solicitudes TGT
- Event ID 4769 con nombres de servicio inusuales
- Tickets con datos PAC falsificados

**Indicadores de Kerberoasting:**
- Alto volumen de Event ID 4769 para cuentas de servicio
- Solicitudes de cifrado RC4 para cuentas que admiten AES
- Solicitudes desde estaciones de trabajo que normalmente no acceden a esos servicios

### 3. Abuso de Directivas de Grupo (GPO)

- Modificaciones de GPO que otorgan nuevos privilegios (Event ID 5136)
- Despliegue de tareas programadas mediante GPO
- Políticas de instalación de software agregadas al dominio
- Modificaciones en scripts de inicio de sesión
- Cambios en políticas basadas en el registro para persistencia

### 4. Enumeración de grupos privilegiados

Realiza el seguimiento de modificaciones en estos grupos críticos:
- Domain Admins, Enterprise Admins, Schema Admins
- Account Operators, Backup Operators
- DnsAdmins (puede ejecutar DLL arbitrarias en controladores de dominio)
- Group Policy Creator Owners
- Cambios en la membresía del grupo Protected Users

### 5. Análisis de relaciones de confianza

- Creación de nuevas relaciones de confianza de bosque o dominio (Event ID 4706)
- Inyección de SID History para escalada de privilegios
- Indicadores de falsificación de tickets de confianza
- Anomalías en la autenticación entre dominios

## Metodología de investigación

### Fase 1: Alcance y recopilación de evidencias

```
1. Identify potentially compromised domain controllers
2. Collect Security, System, Directory Service event logs
3. Extract AD replication metadata using repadmin
4. Capture ntdsutil snapshots for offline analysis
5. Collect DNS server logs and zone transfer records
6. Export Group Policy Object configurations
7. Document current privileged group memberships
```

### Fase 2: Análisis de registros de autenticación

```
1. Parse Event ID 4624/4625 for logon patterns
2. Identify pass-the-hash indicators (Event ID 4624 Type 3 with NTLM)
3. Analyze Event ID 4768/4769/4771 for Kerberos anomalies
4. Review Event ID 4776 for NTLM authentication failures
5. Cross-reference logon events with known compromised accounts
6. Map lateral movement paths through authentication chains
```

### Fase 3: Detección de persistencia y puertas traseras

```
1. Enumerate AdminSDHolder ACL modifications
2. Check for SID History abuse on accounts
3. Verify krbtgt account password age
4. Audit DSRM password configuration
5. Check for skeleton key malware indicators
6. Review AD Certificate Services for rogue certificates
7. Validate DNS records for poisoning
```

### Fase 4: Planificación de la remediación

```
1. Double-rotate krbtgt password (wait replication between rotations)
2. Reset all compromised account passwords
3. Remove unauthorized privileged group members
4. Revoke rogue certificates if AD CS compromised
5. Rebuild domain controllers from clean media if needed
6. Implement tiered administration model
7. Enable Protected Users group for privileged accounts
```

## Event ID críticos para investigación de AD

| Event ID | Origen | Descripción |
|----------|--------|-------------|
| 4624 | Seguridad | Inicio de sesión exitoso |
| 4625 | Seguridad | Inicio de sesión fallido |
| 4648 | Seguridad | Inicio de sesión con credenciales explícitas |
| 4662 | Seguridad | Operación sobre objeto de AD |
| 4768 | Seguridad | Solicitud de TGT de Kerberos |
| 4769 | Seguridad | Solicitud de ticket de servicio de Kerberos |
| 4771 | Seguridad | Fallo de preautenticación de Kerberos |
| 4776 | Seguridad | Validación de credenciales NTLM |
| 5136 | Seguridad | Objeto de directorio modificado |
| 5137 | Seguridad | Objeto de directorio creado |
| 4706 | Seguridad | Confianza creada |
| 4707 | Seguridad | Confianza eliminada |
| 4742 | Seguridad | Cuenta de equipo modificada |
| 8222 | Sistema | Instantánea (shadow copy) creada |

## Herramientas para investigación de AD

| Herramienta | Propósito |
|------|---------|
| **BloodHound** | Mapeo de rutas de ataque y análisis de escalada de privilegios |
| **PingCastle** | Evaluación de seguridad de AD y puntuación de riesgo |
| **Purple Knight** | Escaneo de vulnerabilidades de AD de Semperis |
| **ADRecon** | Recopilación de datos de Active Directory |
| **Mimikatz** | Extracción de credenciales y análisis de Kerberos |
| **Impacket** | Detección de DCSync y análisis de retransmisión NTLM |
| **Velociraptor** | Recopilación remota de artefactos forenses |
| **Timeline Explorer** | Análisis de líneas de tiempo de registros de eventos |

## Mapeo a MITRE ATT&CK

| Técnica | ID | Relevancia |
|-----------|----|-----------|
| DCSync | T1003.006 | Extracción de credenciales de NTDS.dit |
| Golden Ticket | T1558.001 | Falsificación de TGT de Kerberos |
| Silver Ticket | T1558.002 | Falsificación de ticket de servicio |
| Kerberoasting | T1558.003 | Extracción de hashes de cuentas de servicio |
| Pass-the-Hash | T1550.002 | Reutilización de hashes NTLM |
| Modificación de Directivas de Grupo | T1484.001 | Persistencia mediante GPO |
| Manipulación de cuentas | T1098 | Cambios en grupos privilegiados |
| Inyección de SID-History | T1134.005 | Escalada de privilegios |

## Referencias

- [CISA: Detección y mitigación de compromisos de Active Directory](https://www.cisa.gov/resources-tools/resources/detecting-and-mitigating-active-directory-compromises)
- [Microsoft: Lecciones de respuesta a incidentes ante compromiso total de identidad](https://techcommunity.microsoft.com/blog/microsoftsecurityexperts/total-identity-compromise-microsoft-incident-response-lessons-on-securing-active/3753391)
- [Semperis: Los 10 principales riesgos de Active Directory](https://www.semperis.com/blog/10-ad-risks-caught-by-identity-forensics-and-incident-response/)
- [Fidelis: Respuesta ante un compromiso de Active Directory](https://fidelissecurity.com/threatgeek/active-directory-security/respond-after-an-active-directory-compromise/)
