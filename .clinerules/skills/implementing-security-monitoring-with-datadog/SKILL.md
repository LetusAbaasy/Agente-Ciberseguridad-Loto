---
name: implementando-monitoreo-de-seguridad-con-datadog
description: 'Implementa monitoreo de seguridad utilizando Datadog Cloud SIEM, Cloud Security
  Management (CSM) y Workload Protection para detectar amenazas, hacer cumplir normativas
  y responder a eventos de seguridad en infraestructuras en la nube e híbridas. Cubre el despliegue del agente,
  la ingesta de fuentes de registros, la creación de reglas de detección, tableros de seguridad
  y flujos automatizados de notificación. Se activa ante solicitudes relacionadas con la configuración
  de seguridad en Datadog, Cloud SIEM, detección de amenazas con CSM o tableros de monitoreo.

  '
domain: cybersecurity
subdomain: security-operations
tags:
- siem
- security-monitoring
- datadog
- cloud-security
- log-analysis
- detection-rules
- CSM
- workload-protection
nist_ai_rmf:
- GOVERN-1.1
- MEASURE-2.7
- MANAGE-3.1
- GOVERN-4.2
- MAP-2.3
d3fend_techniques:
- Restore Access
- Password Authentication
- Biometric Authentication
- Strong Password Policy
- Restore User Account Access
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1685.002
- T1685.005
---


# Implementación de monitoreo de seguridad con Datadog

## Cuándo utilizarlo

- Al desplegar Cloud SIEM para detectar amenazas en tiempo real en infraestructura en la nube (AWS, Azure, GCP)
- Al crear reglas de detección personalizadas para técnicas de atacantes, abuso de credenciales o comportamiento anómalo
- Al habilitar Workload Protection (CSM Threats) para supervisar actividad de archivos, procesos y red en hosts y contenedores
- Al cumplir requisitos normativos (PCI-DSS, SOC 2, HIPAA) que exigen monitoreo y alertas centralizadas de registros
- Al construir tableros de seguridad para brindar al SOC visibilidad sobre señales de amenazas, contexto de investigación y métricas de respuesta

**No utilizar** para monitoreo exclusivo de endpoints sin infraestructura en la nube; emplea una solución EDR dedicada para la detección únicamente en endpoints locales.

## Requisitos previos

- Cuenta de Datadog con Security Monitoring (Cloud SIEM) y/o Cloud Security Management habilitados
- API Key y Application Key de Datadog obtenidas desde Organization Settings > API Keys
- Datadog Agent v7+ instalado en los hosts/contenedores que generan registros relevantes para seguridad
- Fuentes de registros configuradas para ingesta: AWS CloudTrail, VPC Flow Logs, GuardDuty, Azure Activity Logs, GCP Audit Logs o registros del host (`auth.log`, `syslog`, Windows Security Events)
- Python 3.9+ con la biblioteca `datadog-api-client` para gestión programática de reglas
- Acceso de red desde los hosts monitoreados hacia los endpoints de ingesta de Datadog (puerto 443)

## Flujo de trabajo

### Paso 1: Desplegar y configurar el agente de Datadog para seguridad

Instala el agente de Datadog y habilita las funciones relacionadas con seguridad en `datadog.yaml`:

```yaml
# /etc/datadog-agent/datadog.yaml

api_key: <YOUR_DATADOG_API_KEY>
site: datadoghq.com   # or datadoghq.eu, us3.datadoghq.com, etc.

# Enable log collection for Cloud SIEM
logs_enabled: true

# Enable security features
runtime_security_config:
  enabled: true          # Workload Protection (CSM Threats)
  activity_dump:
    enabled: true        # Record process activity for investigation

compliance_config:
  enabled: true          # CIS benchmark checks (CSM Misconfigurations)
  host_benchmarks:
    enabled: true
```

Configura las fuentes de registros para archivos relevantes de seguridad en Linux:

```yaml
# /etc/datadog-agent/conf.d/auth.d/conf.yaml
logs:
  - type: file
    path: /var/log/auth.log
    source: auth
    service: linux-auth
    tags:
      - env:production
      - security:authentication

  - type: file
    path: /var/log/syslog
    source: syslog
    service: linux-syslog
```

Para registros de eventos de seguridad de Windows:

```yaml
# /etc/datadog-agent/conf.d/win32_event_log.d/conf.yaml
logs:
  - type: windows_event
    channel_path: Security
    source: windows.events
    service: windows-security
    filters:
      - id: [4624, 4625, 4648, 4672, 4688, 4720, 4726, 4740, 4767]
```

Habilita `system-probe` para Workload Protection (CSM Threats):

```yaml
# /etc/datadog-agent/system-probe.yaml
runtime_security_config:
  enabled: true
  fim_enabled: true        # File Integrity Monitoring
  network_enabled: true    # Network activity monitoring
```

Reinicia el agente después de los cambios de configuración:

```bash
sudo systemctl restart datadog-agent
sudo datadog-agent status | grep -A5 "Security Agent"
```

### Paso 2: Configurar fuentes de registros en la nube para SIEM

Configura la ingesta de AWS CloudTrail, VPC Flow Logs y GuardDuty para Cloud SIEM:

```
Datadog App > Security > Cloud SIEM > Configuration > Content Packs

AWS Content Pack:
  1. Enable the AWS integration in Datadog (Integrations > Amazon Web Services)
  2. Configure CloudTrail log forwarding via the Datadog Forwarder Lambda
  3. Enable VPC Flow Logs forwarding to Datadog
  4. Enable GuardDuty findings forwarding

Required IAM permissions for the Datadog role:
  - cloudtrail:LookupEvents
  - logs:FilterLogEvents
  - guardduty:ListDetectors, guardduty:GetFindings
  - s3:GetObject (for CloudTrail S3 bucket)

Azure Content Pack:
  1. Configure Azure Activity Logs via Event Hub to Datadog
  2. Forward Azure AD Sign-in Logs and Audit Logs
  3. Enable Microsoft Defender for Cloud alerts forwarding

GCP Content Pack:
  1. Configure GCP Audit Logs export via Pub/Sub to Datadog
  2. Forward Cloud Audit Logs (Admin Activity, Data Access)
```

Verifica que la ingesta de registros esté funcionando:

```
Datadog App > Logs > Search
  Filter: source:(cloudtrail OR aws.guardduty OR azure.activitylogs)
  Verify: Logs appearing with correct source tags and parsed attributes
```

### Paso 3: Habilitar y personalizar reglas de detección

Datadog proporciona reglas de detección preconfiguradas que se importan automáticamente. Revísalas y personalízalas:

```
Datadog App > Security > Detection Rules

Out-of-the-box rule categories:
  - AWS: IAM policy changes, root account usage, S3 public access
  - Azure: Suspicious sign-ins, resource group deletions
  - GCP: IAM policy modifications, firewall rule changes
  - Authentication: Brute force, impossible travel, credential stuffing
  - Network: Port scanning, DNS tunneling, C2 beaconing
  - Application: SQL injection attempts, XSS, SSRF patterns
```

Crea una regla de detección personalizada para detectar intentos de fuerza bruta en inicios de sesión:

```
Datadog App > Security > Detection Rules > New Rule

Rule Name: "Brute Force Login Detection - Custom"
Rule Type: Log Detection (Real-time)

Define Search Query:
  source:auth status:error @evt.name:authentication @evt.outcome:failure
  Group By: @usr.id

Set Rule Cases:
  Case 1: When count > 10 in 5 minutes
    Name: "High volume failed logins"
    Severity: HIGH
    Notification: @slack-security-alerts @pagerduty-soc

  Case 2: When count > 50 in 5 minutes
    Name: "Extreme brute force attempt"
    Severity: CRITICAL
    Notification: @slack-security-alerts @pagerduty-soc-critical

Signal Settings:
  Keep signal alive for: 10 minutes
  Maximum signal duration: 24 hours
  Evaluation window: 5 minutes
```

Crea una regla de detección para el uso de la cuenta raíz de AWS:

```
Rule Name: "AWS Root Account Console Login"
Rule Type: Log Detection

Query:
  source:cloudtrail @evt.name:ConsoleLogin @userIdentity.type:Root

Severity: CRITICAL
Notification Message:
  "AWS Root account console login detected from IP {{@network.client.ip}}.
   Account: {{@usr.account_id}}
   Region: {{@cloud.region}}
   MFA Used: {{@additionalEventData.MFAUsed}}"

Tags: attack:initial-access, mitre:T1078
```

### Paso 4: Configurar Workload Protection (CSM Threats)

Configura la detección de amenazas en tiempo de ejecución para hosts y contenedores:

```
Datadog App > Security > Cloud Security Management > Setup

Enable Workload Protection:
  1. Verify Agent has runtime_security_config.enabled: true
  2. Review default Agent rules (file integrity, process execution)
  3. Customize rules for your environment

Default detection categories:
  - Process Execution: Detect reverse shells, crypto miners, exploitation tools
  - File Integrity: Monitor changes to /etc/passwd, /etc/shadow, SSH keys
  - Network Activity: Detect unexpected outbound connections, DNS tunneling
  - Container Escape: Detect privileged container breakout attempts
  - Kernel Module: Detect rootkit or unauthorized kernel module loading
```

Crea una regla personalizada de agente CSM Threats para detectar modificaciones no autorizadas en claves SSH:

```
Datadog App > Security > CSM > Agent Rules > New Agent Rule

Rule Expression:
  open.file.path == "/root/.ssh/authorized_keys" &&
  open.flags & (O_WRONLY | O_RDWR | O_CREAT) > 0 &&
  process.file.name != "sshd"

Rule Name: ssh_key_modification
Description: Detect non-sshd processes modifying root authorized_keys
Tags: attack:persistence, mitre:T1098.004
```

### Paso 5: Crear tableros de seguridad

Crea un tablero general de Cloud SIEM:

```
Datadog App > Dashboards > New Dashboard > "Security Operations Overview"

Widgets:
  1. Signal Count Over Time (timeseries)
     Query: count:security_signal by {signal.rule.name}
     Display: Line chart, last 24 hours

  2. Top Triggered Rules (top list)
     Query: count:security_signal by {signal.rule.name}.as_count()
     Display: Top 10

  3. Critical Signals (query value)
     Query: count:security_signal{severity:critical}
     Conditional format: Red if > 0

  4. Signals by Source (pie chart)
     Query: count:security_signal by {source}

  5. Geographic Threat Map (geomap)
     Query: count:security_signal by {network.client.geoip.country.name}

  6. Top Targeted Users (top list)
     Query: count:security_signal by {usr.id}

  7. Mean Time to Triage (query value)
     Query: avg:security_signal.triage_time

  8. Open Signals by Severity (table)
     Query: count:security_signal{status:open} by {severity}
```

### Paso 6: Configurar flujos de notificación

Establece flujos automatizados de notificación y respuesta:

```
Datadog App > Security > Notification Rules

Rule 1: Critical Signal Escalation
  Condition: severity:critical
  Recipients: @pagerduty-soc-critical @slack-security-incidents
  Message: "CRITICAL security signal: {{signal.rule.name}}
            Source: {{signal.attributes.network.client.ip}}
            Target: {{signal.attributes.usr.id}}
            Details: {{signal.message}}"

Rule 2: High Signal SOC Alert
  Condition: severity:high
  Recipients: @slack-security-alerts
  Suppress: After first notification, suppress for 15 minutes

Rule 3: Compliance Violation
  Condition: rule_type:compliance
  Recipients: @slack-compliance-team @jira-compliance-board

Workflow Automation (Datadog Workflows):
  Trigger: Security signal with severity:critical
  Steps:
    1. Enrich signal with threat intelligence lookup
    2. Create Jira incident ticket
    3. Send Slack notification with investigation context
    4. If source is AWS: Trigger Lambda to isolate resource
```

### Paso 7: Validar y ajustar la cobertura de detección

Prueba las reglas de detección y ajusta los falsos positivos:

```bash
# Generate a test security event (failed SSH login)
ssh -o StrictHostKeyChecking=no invalid_user@localhost 2>/dev/null

# Verify the event appears in Datadog Logs
# Datadog App > Logs > source:auth status:error

# Check that a security signal was generated
# Datadog App > Security > Signals > Filter by rule name

# Tune noisy rules by adding suppression queries:
# Datadog App > Security > Detection Rules > [Rule] > Edit
# Add suppression: Suppress signal when @usr.id:service-account-*
```

Utiliza la API de Security Signals para validar de forma programática:

```python
from datadog_api_client import Configuration, ApiClient
from datadog_api_client.v2.api.security_monitoring_api import SecurityMonitoringApi

configuration = Configuration()
# Reads DD_API_KEY and DD_APP_KEY from environment

with ApiClient(configuration) as api_client:
    api = SecurityMonitoringApi(api_client)
    signals = api.search_security_monitoring_signals(
        body={
            "filter": {
                "query": "status:open severity:critical",
                "from": "now-24h",
                "to": "now",
            },
            "sort": {"field": "timestamp", "order": "desc"},
            "page": {"limit": 25},
        }
    )
    for signal in signals.data:
        attrs = signal.attributes
        print(f"[{attrs.severity}] {attrs.title}")
        print(f"  Rule: {attrs.custom.get('rule', {}).get('name', 'N/A')}")
        print(f"  Time: {attrs.timestamp}")
```

## Conceptos clave

| Término | Definición |
|------|------------|
| **Cloud SIEM** | Servicio de gestión de información y eventos de seguridad de Datadog que analiza registros ingestados en tiempo real para detectar amenazas mediante reglas de detección |
| **Señal de seguridad (Security Signal)** | Alerta generada cuando una regla de detección coincide con registros entrantes; incluye severidad, estado (abierta/triaje/cerrada) y contexto de investigación |
| **Regla de detección** | Regla basada en consultas que evalúa registros o eventos frente a condiciones (umbral, anomalía, valor nuevo, viaje imposible) para generar señales de seguridad |
| **CSM (Cloud Security Management)** | Plataforma de Datadog para seguridad en infraestructura que incluye malas configuraciones (cumplimiento), amenazas (tiempo de ejecución) y vulnerabilidades |
| **Workload Protection** | Componente de CSM Threats que supervisa actividad de archivos, procesos y red en hosts y contenedores mediante reglas de agente basadas en eBPF |
| **Content Pack** | Colección preconstruida de reglas de detección, tableros y analizadores de registros para una integración específica (AWS, Azure, GCP, Okta, etc.) |
| **Regla de agente (Agent Rule)** | Regla a nivel de kernel evaluada por el agente de Datadog en el host para recolectar eventos relevantes de seguridad antes de enviarlos a Datadog para detección |
| **Consulta de supresión** | Filtro aplicado a una regla de detección para evitar que se generen señales ante actividad legítima conocida (reduce falsos positivos) |

## Verificación

- [ ] El agente de Datadog está instalado y reportando en todos los hosts objetivo (`datadog-agent status` muestra el agente de seguridad en ejecución)
- [ ] Las fuentes de registros de seguridad se están ingestando en Datadog (CloudTrail, `auth.log`, Windows Security Events visibles en Log Explorer)
- [ ] Los Content Packs de Cloud SIEM están habilitados para todos los proveedores en la nube utilizados (AWS, Azure, GCP)
- [ ] Las reglas de detección preconfiguradas están activas y generando señales ante eventos de prueba
- [ ] Las reglas de detección personalizadas se disparan correctamente (probado con una ráfaga simulada de inicios de sesión fallidos)
- [ ] Workload Protection (CSM Threats) está habilitado y las reglas de agente se evalúan en los hosts
- [ ] El tablero de seguridad muestra recuentos de señales, reglas principales, desglose por severidad y datos geográficos
- [ ] Los flujos de notificación entregan alertas en Slack, PagerDuty o Jira para señales críticas y altas
- [ ] Las consultas de supresión están configuradas para reducir falsos positivos en reglas ruidosas
- [ ] La API de Security Signals devuelve resultados de forma programática para integración con automatizaciones