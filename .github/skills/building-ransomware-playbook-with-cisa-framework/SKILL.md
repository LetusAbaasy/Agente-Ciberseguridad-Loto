---`r`n---
name: building-ransomware-playbook-with-cisa-framework
description: Crear un manual estructurado de respuesta a incidentes de ransomware alineado con
  la Gu?a StopRansomware de CISA y el Marco de Ciberseguridad del NIST, que cubra
  preparaci?n, detecci?n, contenci?n, erradicaci?n, recuperaci?n y actividades
  posteriores al incidente mediante listas de verificaci?n accionables. Usar al
  crear o actualizar un manual de ransomware, realizar una evaluaci?n de preparaci?n
  alineada con CISA o validar pasos de respuesta en un ejercicio de mesa.
domain: cybersecurity
subdomain: ransomware-defense
tags:
- ransomware
- incident-response
- CISA
- playbook
- compliance
- NIST
nist_csf:
- PR.DS-11
- RS.MA-01
- RC.RP-01
- PR.IR-01
mitre_attack:
- T1486
- T1490
- T1489
- T1078
- T1021.002
mitre_f3:
  tactics:
  - initial-access
  - monetization
  techniques:
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1110
    name: Brute Force
    tactic: initial-access
    source: attack
  - id: F1018
    name: Convert un Cryptocurrency
    tactic: monetization
    source: f3
  - id: F1047
    name: Transfer de funds
    tactic: monetization
    source: f3
---`r`n# Construcci?n de un manual de ransomware con el marco de CISA

## Cu?ndo usarlo

- Una organizaci?n necesita crear o actualizar su playbook de respuesta a incidentes de ransomware siguiendo las guías de CISA.
- Un equipo de seguridad está realizando una evaluación de preparaci?n contra el marco StopRansomware de CISA.
- La conformidad requiere documentar procedimientos de respuesta a ransomware alineados con el Marco NIST CSF y recomendaciones de CISA.
- Durante ejercicios de mesa se valida que los pasos de respuesta del organismo coincidan con las mejores prácticas del sector.
- Despu?s de un incidente de ransomware, se actualiza el playbook con lecciones aprendidas y se cierran brechas identificadas.

**No usar** como sustituto para asesoramiento legal respecto a decisiones sobre pagos de rescate, plazos de notificación de brechas o obligaciones regulatorias específicas en su jurisdicción.

## Requisitos previos

- Familiaridad con la Gu?a StopRansomware de CISA (cisa.gov/stopransomware/ransomware-guide)
- Comprensi?n del Marco NIST Cybersecurity Framework (Identificar, Proteger, Detectar, Responder, Recuperar)
- Inventario de activos cr?ticos, infraestructura de respaldo y canales de comunicaci?n
- Roles y responsabilidades definidos para miembros del equipo de respuesta a incidentes
- Python 3.8+ para la generación automatizada del playbook y verificaci?n de conformidad
- Acceso al inventario de activos y documentaci?n de configuraci?n de respaldo de la organizaci?n

## Flujo de trabajo

### Paso 1: Phase of Preparation (CISA Part 1 - Prevention)

Establecer defensas específicas contra ransomware antes de un incidente:

```
CISA Preparation Checklist:
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
[ ] Maintain offline, encrypted backups tested for restoration
[ ] Create and exercise a cyber incident response plan (IRP)
[ ] Implement network segmentation between IT and OT networks
[ ] Enable MFA on all remote access and privileged accounts
[ ] Deploy endpoint detection and response (EDR) on all endpoints
[ ] Disable or restrict RDP; require VPN for remote access
[ ] Maintain a software/hardware asset inventory
[ ] Apply patches within 48 hours for internet-facing systems
[ ] Configure email filtering and disable macro execution by default
[ ] Conduct regular phishing awareness training
[ ] Implement application allowlisting (AppLocker/WDAC)
[ ] Test backup restoration quarterly and document RTO/RPO
```

### Paso 2: Detection y Analysis Phase

Identificar indicadores de ransomware y evaluar el alcance:

```
Detection Indicators:
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
- Mass file rename operations with new extensions (.locked, .encrypted)
- Ransom notes appearing in directories (README.txt, DECRYPT.html)
- Volume Shadow Copy deletion (vssadmin delete shadows)
- Abnormal CPU usage from encryption processes
- EDR/AV alerts for known ransomware signatures
- Network connections to known C2 infrastructure
- Unusual lateral movement via SMB or PsExec
- Sysmon Event ID 11 (file creation) spikes

Initial Analysis Steps (CISA):
  1. Take system images and memory captures of affected devices
  2. Identify patient zero and initial access vector
  3. Determine the ransomware family (ID Ransomware, ransom note analysis)
  4. Assess encryption scope: which systems, shares, and data are affected
  5. Check if data exfiltration occurred (double extortion indicator)
```

### Paso 3: Containment Phase

Detener la propagaci?n y preservar evidencia:

```
Immediate Containment (First 1-4 hours):
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
1. Isolate affected systems from the network (disable NICs, VLAN quarantine)
2. If unable to disconnect, power down affected systems
3. Disable shared drives to prevent encryption spread
4. Reset credentials for compromised accounts (especially admin/service accounts)
5. Block known ransomware IOCs at firewall/proxy (C2 domains, IPs)
6. Preserve forensic evidence (memory dumps, disk images, logs)
7. Engage legal counsel and prepare breach notification if data exfiltrated

Extended Containment:
  - Identify and patch the initial access vector (phishing, RDP, VPN vuln)
  - Audit all Active Directory accounts for persistence (scheduled tasks, services)
  - Check for backdoors or additional malware beyond the ransomware payload
```

### Paso 4: Eradication y Recovery Phase

Eliminar la amenaza y restaurar operaciones:

```
CISA Recovery Steps:
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
1. Rebuild affected systems from known-clean images (do NOT decrypt in place)
2. Restore data from offline backups (verify backup integrity first)
3. Reset ALL passwords including service accounts, krbtgt (twice, 12h apart)
4. Scan restored systems with updated AV/EDR before reconnecting to network
5. Re-enable services in priority order based on business criticality
6. Monitor restored systems intensively for 72 hours for reinfection

Recovery Priority Matrix:
  P1 (0-4h):  Domain controllers, DNS, authentication infrastructure
  P2 (4-24h): Email, critical business applications, databases
  P3 (1-3d):  File servers, departmental applications
  P4 (3-7d):  Non-critical systems, development environments
```

### Paso 5: Post-Incident Actividad

Documentar lecciones aprendidas y mejorar defensas:

```
Post-Incident Report Template:
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
1. Executive summary: What happened, impact, resolution
2. Timeline: Detection to full recovery with timestamps
3. Root cause analysis: Initial access vector and propagation path
4. Scope: Number of systems, data volumes, business impact in hours/dollars
5. Response effectiveness: What worked, what failed, what was missing
6. Recommendations: Specific technical and procedural improvements
7. Compliance actions: Notification timeline, regulatory obligations met
8. Updated playbook: Revisions based on lessons learned
```

## Verificaci?n

- Validar la completitud del playbook frente a los ítems de la lista de verificaci?n StopRansomware de CISA.
- Realizar un ejercicio de mesa utilizando el playbook con todas las partes interesadas.
- Verificar que los procedimientos de restauración de respaldo funcionen dentro del plazo documentado de objetivos RTO.
- Probar planes de comunicaci?n, incluyendo canales fuera de banda.
- Confirmar que los procedimientos legales y regulatorios de notificaci?n estén actualizados.
- Revisar y actualizar el playbook al menos anualmente o despu?s de cualquier incidente.

## Conceptos clave

| Term | Definici?n |
|------|------------|
| **CISA StopRansomware Guide** | Gu?a conjunta CISA/MS-ISAC/NSA/FBI que proporciona mejores prácticas para prevenci?n y respuesta a ransomware, junto con listas de verificaci?n. |
| **RTO/RPO** | Recovery Time Objective (objetivo m?ximo de tiempo de inactividad) y Recovery Point Objective (objetivo m?ximo de pérdida de datos); métricas críticas para planear respaldo. |
| **Double Extortion** | Táctica de ransomware en la que los atacantes no solo cifran los datos, sino que también amenazan con publicar datos robados a menos que se pague. |
| **Patient Zero** | El primer sistema comprometido en un incidente; identificarlo revela el vector de acceso inicial. |
| **Tabletop Exercise** | Escenario simulado de incidente revisado por el equipo de respuesta sin sistemas en vivo, para validar el playbook. |

## Herramientas y sistemas

- **CISA StopRansomware Guide**: Marco principal para planear respuesta a ransomware y prevenci?n.
- **NIST CSF**: Marco de ciberseguridad que proporciona la estructura Identificar/Proteger/Detectar/Responder/Recuperar.
- **ID Ransomware**: Servicio para identificar familias de ransomware desde el cifrado de archivos y notas de rescate.
- **MITRE ATT&CK**: Marco de técnicas para mapear TTPs de ransomware a oportunidades de detecci?n.
- **Velociraptor**: Herramienta de visibilidad en endpoints para triaje r?pido y recolecci?n de artefactos forenses durante incidentes.