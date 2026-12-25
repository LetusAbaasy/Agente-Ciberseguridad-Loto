---
name: triaje-de-incidentes-de-seguridad-con-playbook-ir
description: Clasifica y prioriza incidentes de seguridad utilizando playbooks de
  IR estructurados y consultas de SIEM/gestión de casos (Splunk, TheHive) para
  determinar la severidad, asignar equipos de respuesta e iniciar los procedimientos
  de respuesta adecuados. Úselo cuando una nueva alerta del SOC requiera triaje,
  múltiples incidentes simultáneos necesiten priorización o las reglas de triaje
  automatizado requieran validación o ajuste.
domain: cybersecurity
subdomain: incident-response
tags:
- respuesta-a-incidentes
- triaje
- playbook
- clasificacion-de-severidad
- soc
mitre_attack:
- T1486
- T1490
- T1070
- T1078
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---

# Triaje de incidentes de seguridad con playbooks IR

## Cuándo utilizar
- Nueva alerta de seguridad recibida desde SIEM, EDR u otras fuentes de detección
- El analista del SOC necesita determinar si una alerta es un verdadero positivo que requiere respuesta
- El incidente necesita clasificación de severidad y asignación de equipo
- Múltiples incidentes concurrentes requieren priorización
- Las reglas de triaje automatizado necesitan validación o ajuste

## Requisitos previos
- Plataforma SIEM con correlación de alertas (Splunk, Elastic, QRadar, Sentinel)
- Biblioteca de playbooks de respuesta a incidentes (por tipo de incidente)
- Matriz de clasificación de severidad aprobada por el CISO
- Rotación de guardia y procedimientos de escalamiento
- Sistema de tickets para seguimiento de incidentes (ServiceNow, Jira, TheHive)
- Fuentes de inteligencia de amenazas para enriquecimiento de IOC

## Flujo de trabajo

### Paso 1: Recibir y reconocer la alerta
```bash
# Query Splunk for new critical/high severity alerts
index=notable status=new severity IN ("critical","high")
| table _time, rule_name, src, dest, severity, description
| sort -_time

# Query TheHive for new cases
curl -s -H "Authorization: Bearer $THEHIVE_API_KEY" \
  "https://thehive.local/api/v1/query?name=list-alerts" \
  -H "Content-Type: application/json" \
  -d '{"query":[{"_name":"listAlert"},{"_name":"filter","_field":"status","_value":"New"}]}'

# Acknowledge alert in SIEM to prevent duplicate triage
curl -X POST "https://splunk.local:8089/services/notable_update" \
  -H "Authorization: Bearer $SPLUNK_TOKEN" \
  -d "ruleUIDs=$RULE_UID&status=1&comment=Triage+initiated+by+analyst"
```

### Paso 2: Enriquecer los datos de la alerta
```bash
# Enrich source IP with VirusTotal
curl -s "https://www.virustotal.com/api/v3/ip_addresses/$SRC_IP" \
  -H "x-apikey: $VT_API_KEY" | jq '.data.attributes.last_analysis_stats'

# Check IP reputation with AbuseIPDB
curl -s "https://api.abuseipdb.com/api/v2/check?ipAddress=$SRC_IP&maxAgeInDays=90" \
  -H "Key: $ABUSEIPDB_KEY" -H "Accept: application/json" | jq '.data'

# Enrich file hash with threat intelligence
curl -s "https://www.virustotal.com/api/v3/files/$FILE_HASH" \
  -H "x-apikey: $VT_API_KEY" | jq '.data.attributes.last_analysis_stats'

# Query internal asset database for affected systems
curl -s "https://cmdb.local/api/assets?ip=$DEST_IP" \
  -H "Authorization: Bearer $CMDB_TOKEN" | jq '.asset_criticality, .owner, .environment'
```

### Paso 3: Clasificar el tipo de incidente
```bash
# Map alert to incident category using playbook lookup
# Categories: Malware, Phishing, Unauthorized Access, Data Exfiltration,
# DoS/DDoS, Insider Threat, Ransomware, Account Compromise, Web Attack

# Check if alert matches known playbook trigger conditions
grep -i "$ALERT_SIGNATURE" /opt/ir/playbooks/trigger_conditions.yaml

# Determine incident type from MITRE ATT&CK technique
curl -s "https://attack.mitre.org/api/techniques/$TECHNIQUE_ID" | jq '.name, .tactic'
```

### Paso 4: Asignar nivel de severidad
```bash
# Severity matrix factors:
# 1. Asset criticality (Critical/High/Medium/Low)
# 2. Data sensitivity (PII/PHI/PCI/Confidential/Public)
# 3. Number of affected systems
# 4. Active vs historical threat
# 5. Confirmed vs suspected compromise

# Automated severity calculation
python3 -c "
severity_score = 0
# Asset criticality: Critical=4, High=3, Medium=2, Low=1
severity_score += 4  # Critical server
# Data sensitivity: PII/PHI=4, PCI=3, Confidential=2, Public=1
severity_score += 3  # PCI data
# Scope: Enterprise=4, Department=3, Single system=2, Single user=1
severity_score += 2  # Single system
# Threat status: Active=4, Recent=3, Historical=2, Potential=1
severity_score += 4  # Active threat

if severity_score >= 12: print('CRITICAL - P1')
elif severity_score >= 9: print('HIGH - P2')
elif severity_score >= 6: print('MEDIUM - P3')
else: print('LOW - P4')
print(f'Score: {severity_score}/16')
"
```

### Paso 5: Seleccionar e iniciar el playbook
```bash
# Load appropriate playbook based on incident type
cat /opt/ir/playbooks/ransomware_playbook.yaml
cat /opt/ir/playbooks/phishing_playbook.yaml
cat /opt/ir/playbooks/unauthorized_access_playbook.yaml

# Create incident ticket in TheHive
curl -X POST "https://thehive.local/api/v1/case" \
  -H "Authorization: Bearer $THEHIVE_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "title": "IR-2024-XXX: [Incident Type] - [Brief Description]",
    "description": "Triage summary and initial findings",
    "severity": 3,
    "tlp": 2,
    "pap": 2,
    "tags": ["ransomware", "triage-complete"],
    "customFields": {
      "playbook": {"string": "ransomware_v2"},
      "affected_systems": {"integer": 5}
    }
  }'
```

### Paso 6: Asignar equipo de respuesta
```bash
# Check on-call schedule
curl -s "https://pagerduty.com/api/v2/oncalls?schedule_ids[]=$SCHEDULE_ID" \
  -H "Authorization: Token token=$PD_TOKEN" | jq '.oncalls[].user.summary'

# Page incident responders based on severity
# P1/Critical: Page IR lead + senior analysts + CISO
# P2/High: Page IR lead + available analysts
# P3/Medium: Assign to next available analyst
# P4/Low: Queue for business hours processing

curl -X POST "https://events.pagerduty.com/v2/enqueue" \
  -H "Content-Type: application/json" \
  -d '{
    "routing_key": "'$PD_ROUTING_KEY'",
    "event_action": "trigger",
    "payload": {
      "summary": "P1 Security Incident: Ransomware detected on PROD-DB-01",
      "severity": "critical",
      "source": "SIEM-Splunk",
      "custom_details": {"incident_id": "IR-2024-042", "playbook": "ransomware_v2"}
    }
  }'
```

### Paso 7: Documentar la decisión de triaje y transferir
```bash
# Update incident ticket with triage summary
curl -X PATCH "https://thehive.local/api/v1/case/$CASE_ID" \
  -H "Authorization: Bearer $THEHIVE_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "status": "InProgress",
    "customFields": {
      "triage_analyst": {"string": "analyst_name"},
      "triage_time": {"date": '$(date +%s000)'},
      "severity_justification": {"string": "Critical asset + active threat + PCI data"}
    }
  }'
```

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| Verdadero positivo | Alerta que identifica correctamente un incidente de seguridad real |
| Falso positivo | Alerta que marca incorrectamente actividad benigna como maliciosa |
| Clasificación de severidad | Ordenamiento de la prioridad del incidente según impacto y urgencia |
| Selección de playbook | Elección del procedimiento de respuesta adecuado según el tipo de incidente |
| Enriquecimiento de IOC | Adición de contexto a los indicadores a partir de fuentes de inteligencia de amenazas |
| Umbral de escalamiento | Criterios que activan el escalamiento a una severidad mayor o a la gerencia |
| SLA de triaje | Objetivo de tiempo para la evaluación inicial (típicamente 15-30 min para críticos) |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Splunk/Elastic/QRadar | Correlación y consulta de alertas SIEM |
| TheHive/SIRP | Gestión de casos de incidentes y seguimiento de playbooks |
| VirusTotal/AbuseIPDB | Reputación y enriquecimiento de IOC |
| PagerDuty/OpsGenie | Gestión de guardias y alertas |
| MITRE ATT&CK | Clasificación y mapeo de técnicas |
| Cortex XSOAR | Plataforma SOAR para flujos de trabajo de triaje automatizado |

## Escenarios comunes

1. **Alerta de fuerza bruta**: Múltiples inicios de sesión fallidos desde una sola IP. Enriquecer la reputación de la IP, comprobar la geolocalización, verificar si la cuenta fue comprometida y asignar P3 si no tuvo éxito.
2. **Detección de malware en endpoint**: El AV/EDR puso en cuarentena malware. Verificar el éxito de la cuarentena, comprobar movimiento lateral y asignar P2 si se detecta persistencia.
3. **Tráfico saliente sospechoso**: Gran transferencia de datos a una IP externa desconocida. Verificar si es un servicio en la nube conocido, confirmar la clasificación de datos y asignar P1 si se confirma exfiltración.
4. **Correo de phishing reportado**: Un usuario informa de un correo sospechoso. Extraer IOCs, verificar si otros lo recibieron y asignar P2 si se ingresaron credenciales.
5. **Escalada de privilegios**: Un usuario obtuvo derechos de administrador inesperadamente. Verificar si fue un cambio autorizado, buscar explotación y asignar P1 si no está autorizado.

## Formato de salida
- Documento de decisión de triaje con justificación de severidad
- Ticket de incidente con playbook y equipo asignados
- Resumen de enriquecimiento de IOC adjunto al caso
- Notificación de escalamiento a las partes interesadas correspondientes
- Línea de tiempo inicial de eventos a partir de los datos de la alerta
