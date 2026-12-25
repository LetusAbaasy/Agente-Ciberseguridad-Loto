---
name: implementando-playbook-soar-con-palo-alto-xsoar
description: Crea playbooks automatizados de respuesta a incidentes en Cortex XSOAR (Demisto)
  mediante su estructura de playbooks en YAML, comandos de integración y tipos de tareas para orquestar
  flujos de trabajo de respuesta ante phishing, malware, compromiso de cuentas y DDoS en las herramientas del SOC.
  Úsalo al redactar o conectar un playbook de XSOAR, agregar comandos personalizados de integración
  o scripts de automatización en Python, o reducir el tiempo manual de respuesta del SOC mediante
  orquestación.
domain: cybersecurity
subdomain: soc-operations
tags:
- xsoar
- soar
- palo-alto
- playbook
- automation
- incident-response
- orchestration
- cortex
mitre_attack:
- T1078
- T1685.002
- T1685.005
- T1566
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
---


# Implementación de playbook SOAR con Palo Alto XSOAR

## Descripción general

Cortex XSOAR (anteriormente Demisto) es la plataforma de orquestación, automatización y respuesta de seguridad de Palo Alto Networks. Los playbooks constituyen el motor principal de automatización en XSOAR y permiten a los equipos SOC automatizar tareas repetitivas de respuesta a incidentes. XSOAR ofrece más de 900 paquetes de integración preconstruidos, 87 playbooks comunes y un editor visual de arrastrar y soltar para crear flujos de trabajo personalizados. Las organizaciones que utilizan automatización SOAR reducen el tiempo medio de respuesta (MTTR) en un 80 % en promedio.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de playbooks SOAR con Palo Alto XSOAR en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Cortex XSOAR desplegado (versión 8.x o posterior, o XSOAR alojado en la nube)
- Acceso administrativo para la creación de playbooks
- Paquetes de integración instalados para las herramientas de seguridad relevantes
- Tipos de incidentes y diseños (layouts) configurados
- Acceso por API a herramientas externas (SIEM, EDR, plataformas de TI y sistemas de tickets)

## Arquitectura de playbooks

### Jerarquía de componentes de XSOAR

```
Incident Type (e.g., Phishing)
    |
    v
Incident Layout (UI display configuration)
    |
    v
Pre-Processing Rules (auto-classification, deduplication)
    |
    v
Playbook (automation logic)
    |-- Sub-Playbooks (modular reusable workflows)
    |-- Tasks (individual automation steps)
    |-- Conditional Tasks (decision branches)
    |-- Scripts (custom Python/JavaScript)
    |-- Integrations (external tool commands)
    |
    v
War Room (investigation timeline)
    |
    v
Closing Report
```

### Tipos de tareas de playbooks

| Tipo de tarea | Propósito | Ejemplo |
|---|---|---|
| Estándar | Ejecutar un comando | `!ip ip=8.8.8.8` |
| Condicional | Lógica de ramificación | Si la severidad > alta, escalar |
| Manual | Requerir intervención del analista | Aprobar acción de contención |
| Encabezado de sección | Organizar el flujo de trabajo | "Fase de enriquecimiento" |
| Recopilación de datos | Reunir datos externos | Solicitar detalles adicionales al usuario |
| Temporizador | Esperar una condición o tiempo | Esperar 5 minutos y luego verificar |

## Creación de un playbook de respuesta ante phishing

### Paso 1: Definir el tipo de incidente

```yaml
incident_type: Phishing
playbook: Phishing Investigation - Full
severity_mapping:
  - condition: email contains executable attachment
    severity: high
  - condition: email from external domain with link
    severity: medium
  - condition: email reported by user
    severity: low
layout: Phishing Layout
sla: 60 minutes
```

### Paso 2: Estructura YAML del playbook

```yaml
id: phishing-investigation-full
name: Phishing Investigation - Full
description: Automated phishing email investigation with enrichment, analysis, and response
starttaskid: "0"
tasks:
  "0":
    id: "0"
    taskid: start
    type: start
    nexttasks:
      '#none#':
      - "1"
  "1":
    id: "1"
    taskid: extract-indicators
    type: regular
    task:
      name: Extract Indicators from Email
      script: ParseEmailFiles
    nexttasks:
      '#none#':
      - "2"
      - "3"
      - "4"
  "2":
    id: "2"
    taskid: enrich-urls
    type: playbook
    task:
      name: URL Enrichment
      playbookName: URL Enrichment - Generic v2
  "3":
    id: "3"
    taskid: enrich-files
    type: playbook
    task:
      name: File Enrichment
      playbookName: File Enrichment - Generic v2
  "4":
    id: "4"
    taskid: enrich-ips
    type: playbook
    task:
      name: IP Enrichment
      playbookName: IP Enrichment - Generic v2
  "5":
    id: "5"
    taskid: determine-verdict
    type: condition
    task:
      name: Is Email Malicious?
    conditions:
      - label: "yes"
        condition:
          - - operator: isEqualString
              left: DBotScore.Score
              right: "3"
      - label: "no"
    nexttasks:
      "yes":
      - "6"
      "no":
      - "9"
  "6":
    id: "6"
    taskid: block-sender
    type: regular
    task:
      name: Block Sender Domain
      script: '|||o365-mail-block-sender'
    scriptarguments:
      sender_address: ${incident.emailfrom}
  "7":
    id: "7"
    taskid: search-mailboxes
    type: regular
    task:
      name: Search and Delete from All Mailboxes
      script: '|||o365-mail-purge-compliance-search'
    scriptarguments:
      query: "from:${incident.emailfrom} subject:${incident.emailsubject}"
  "8":
    id: "8"
    taskid: notify-user
    type: regular
    task:
      name: Notify Reporting User
      script: '|||send-mail'
    scriptarguments:
      to: ${incident.reporter}
      subject: "Phishing Report Confirmed - Action Taken"
      body: "The email you reported has been confirmed as malicious and removed."
  "9":
    id: "9"
    taskid: close-incident
    type: regular
    task:
      name: Close Incident
      script: closeInvestigation
```

### Paso 3: Comandos de integración

#### Análisis de correo electrónico
```
!ParseEmailFiles entryid=${File.EntryID}
!rasterize url=${URL.Data} type=png
```

#### Enriquecimiento con inteligencia de amenazas
```
!url url=${URL.Data}
!file file=${File.SHA256}
!ip ip=${IP.Address}
!domain domain=${Domain.Name}
```

#### Acciones de contención
```
!o365-mail-block-sender sender=${incident.emailfrom}
!o365-mail-purge-compliance-search query="from:${incident.emailfrom}"
!pan-os-block-ip ip=${IP.Address} log_forwarding="default"
!cortex-xdr-isolate-endpoint endpoint_id=${Endpoint.ID}
```

#### Integración con sistemas de tickets
```
!jira-create-issue summary="Phishing Incident - ${incident.id}" type="Incident" priority="High"
!servicenow-create-ticket short_description="Security Incident" urgency="2"
```

## Plantillas comunes de playbooks SOC

### 1. Playbook de investigación de malware

```
Trigger: Malware alert from EDR
Steps:
  1. Extract file hash, process details, host info
  2. Enrich hash via VirusTotal, Hybrid Analysis
  3. Check if file is on allowlist
  4. If malicious:
     a. Isolate endpoint via EDR
     b. Block hash on all endpoints
     c. Search for hash across environment
     d. Create incident ticket
  5. If clean: Close as false positive
```

### 2. Playbook de compromiso de cuentas

```
Trigger: Impossible travel or suspicious login alert
Steps:
  1. Get user details from Active Directory
  2. Get login history for past 30 days
  3. Check for impossible travel (geo-distance vs time)
  4. Check for known VPN/proxy IP
  5. If compromised:
     a. Disable AD account
     b. Revoke all OAuth tokens
     c. Reset MFA
     d. Notify user's manager
     e. Search for lateral movement
  6. If false positive: Document and close
```

### 3. Playbook de mitigación de DDoS

```
Trigger: Network anomaly alert
Steps:
  1. Verify traffic spike from network monitoring
  2. Identify source IPs and geolocation
  3. Check if source IPs are known botnets
  4. Implement rate limiting on WAF
  5. If sustained attack:
     a. Enable upstream DDoS protection
     b. Activate CDN scrubbing
     c. Notify ISP if needed
  6. Monitor and document
```

## Scripts personalizados de XSOAR

### Ejemplo de script de automatización en Python

```python
# XSOAR Automation Script: CalculateRiskScore
def calculate_risk_score():
    """Calculate composite risk score for an incident."""
    severity = demisto.incident().get('severity', 0)
    indicator_count = len(demisto.get(demisto.context(), 'DBotScore', []))
    malicious_count = len([
        i for i in demisto.get(demisto.context(), 'DBotScore', [])
        if i.get('Score', 0) == 3
    ])

    base_score = severity * 20
    indicator_boost = min(indicator_count * 5, 25)
    malicious_boost = malicious_count * 15

    risk_score = min(100, base_score + indicator_boost + malicious_boost)

    return_results(CommandResults(
        outputs_prefix='RiskScore',
        outputs={'Score': risk_score, 'Level': 'Critical' if risk_score > 80 else 'High' if risk_score > 60 else 'Medium'},
        readable_output=f'Risk Score: {risk_score}/100'
    ))

calculate_risk_score()
```

## Métricas de rendimiento de playbooks

| Métrica | Antes de SOAR | Después de SOAR | Mejora |
|---|---|---|---|
| MTTR de phishing | 45 min | 5 min | 89 % de reducción |
| MTTR de malware | 60 min | 8 min | 87 % de reducción |
| MTTR de compromiso de cuentas | 30 min | 4 min | 87 % de reducción |
| Alertas gestionadas por turno | 50 | 200+ | 300 % de aumento |
| Gestión de falsos positivos | 10 min | 30 seg | 95 % de reducción |

## Referencias

- [Descripción general de playbooks en Cortex XSOAR](https://xsoar.pan.dev/docs/playbooks/playbooks-overview)
- [De cero al proceso y al playbook en XSOAR](https://live.paloaltonetworks.com/t5/community-blogs/from-zero-to-process-to-xsoar-playbook/ba-p/564568)
- [Paquete de playbooks comunes de XSOAR](https://www.paloaltonetworks.com/blog/security-operations/playbook-of-the-week-xsoar-common-playbook/)
- [Página de producto de Cortex XSOAR](https://www.paloaltonetworks.com/cortex/cortex-xsoar)