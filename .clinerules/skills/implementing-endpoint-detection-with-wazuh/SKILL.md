---
name: implementing-endpoint-detection-with-wazuh
description: Deploys and configures Wazuh SIEM/XDR for endpoint detection, covering agent authentication and management, custom decoder and rule XML creation, alert querying via the Wazuh REST API, rule testing with wazuh-logtest, and automated active-response actions. Use when setting up endpoint detection and response, writing or testing custom Wazuh rules, or querying and triaging Wazuh alerts.
domain: cybersecurity
subdomain: security-operations
tags:
- siem
- xdr
- wazuh
- endpoint-detection
- custom-rules
- incident-response
nist_ai_rmf:
- GOVERN-1.1
- MEASURE-2.7
- MANAGE-3.1
- MANAGE-2.4
- MEASURE-3.1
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

# Implementing Punto final Detección con Wazuh

## Descripción general

Wazuh is un open-source SIEM y XDR platform para endpoint monitoring, threat detection, y compliance. This skill covers managing agents via el Wazuh REST API, creating custom decoders y rules in XML para organization-specific detections, querying alerts, y testing rule logic mediante el logtest endpoint.


## Cuándo utilizarlo

- When deploying o configuring implementing endpoint detection con wazuh capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos

- Wazuh Gestor 4.x deployed con API enabled
- Python 3.9+ con `requests` library
- API credentials (username/password para JWT authentication)
- Understanding of Wazuh decoder y rule XML syntax

## Steps

### Step 1: Authenticate to Wazuh API
Obtain JWT token via POST to /security/user/authenticate.

### Step 2: List y Monitor Agents
Query agent status, versions, y last keep-alive via /agents endpoint.

### Step 3: Query Seguridad Alerts
Search alerts by rule ID, severity, agent, o time range.

### Step 4: Test Custom Rules con Logtest
Use el /logtest endpoint to validate decoder y rule logic against sample log lines.

## Expected Salida

JSON report con agent inventory, alert statistics, rule coverage, y logtest validation results.
