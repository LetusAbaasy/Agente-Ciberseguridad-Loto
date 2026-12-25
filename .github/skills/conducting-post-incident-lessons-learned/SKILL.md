---
name: conducting-post-incident-lessons-learned
description: Facilitar revisiones estructuradas post-incidencia para identificar causas raíz,
  documentar qué funcionó y qué falló, y generar recomendaciones ejecutables para mejorar
  futura respuesta a incidentes.
domain: cybersecurity
subdomain: incident-response
tags:
- incident-response
- lessons-learned
- post-incident
- after-action-review
- process-improvement
mitre_attack:
- T1566
- T1486
- T1059
- T1078
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---

# Realizar Lecciones Aprendidas Post-Incidente

## Cuándo Usar
- Después de que cualquier incidente de seguridad haya sido resuelto completamente y la recuperación finalizada
- Tras ejercicios de mesa o simulaciones de respuesta a incidentes
- Después de eventos significativos casi ocurridos (near-miss)
- Revisión trimestral de tendencias acumuladas de incidentes
- Cuando los playbooks de respuesta requieran actualización basada en experiencia real

## Requisitos Previos
- Incidente resuelto completamente (contención, erradicación, recuperación completas)
- Cronología del incidente y documentación recopilada
- Todos los responsables de la respuesta disponible para la sesión de revisión
- Espacio de reunión para discusión colaborativa
- Datos del sistema de tickets de incidentes para análisis métrico

## Flujo de Trabajo

### Paso 1: Recopilar Datos del Incidente
```bash
# Export incident timeline from ticketing system
curl -s "https://thehive.local/api/v1/case/$CASE_ID/timeline" \
  -H "Authorization: Bearer $THEHIVE_API_KEY" | jq '.' > incident_timeline.json

# Extract detection and response metrics from SIEM
index=notable incident_id="IR-2024-042"
| stats min(_time) as first_alert, max(_time) as last_alert,
  count as total_alerts, dc(src) as unique_sources

# Compile all responder actions and timestamps
grep -E "timestamp|action|analyst" /var/log/ir/IR-2024-042/*.json | \
  python3 -m json.tool > compiled_actions.json
```

### Paso 2: Realizar Reunión Post-Mortem Sin Culpa
```
Structured Agenda (90 minutes):
1. Incident summary (5 min) - Factual overview
2. Timeline walkthrough (20 min) - Chronological events
3. What worked well (15 min) - Positive outcomes
4. What needs improvement (15 min) - Gaps and failures
5. Root cause analysis (15 min) - 5 Whys or fishbone
6. Action items (10 min) - Specific improvements with owners
7. Playbook updates (10 min) - Changes to IR procedures

Blameless Principles:
- Focus on systems and processes, not individuals
- Assume best intentions with available information
- Seek to understand, not to blame
```

### Paso 3: Realizar Análisis de Causa Raíz
```bash
# 5 Whys analysis example:
# Why 1: Why did ransomware encrypt production servers?
#   Answer: Attacker had domain admin credentials
# Why 2: Why did attacker have domain admin credentials?
#   Answer: Kerberoasted a service account and cracked it
# Why 3: Why was the service account password crackable?
#   Answer: Used a 12-character dictionary-based password
# Why 4: Why was the service account password weak?
#   Answer: No enforcement of service account password policy
# Why 5: Why was there no service account password policy?
#   Answer: PAM was not implemented for service accounts
# ROOT CAUSE: Lack of privileged access management
```

### Paso 4: Calcular Métricas de Respuesta
```python
from datetime import datetime
events = {
    'compromise': '2024-01-10 14:00:00',
    'detection': '2024-01-15 08:30:00',
    'triage': '2024-01-15 08:45:00',
    'containment': '2024-01-15 09:30:00',
    'eradication': '2024-01-16 14:00:00',
    'recovery': '2024-01-18 16:00:00',
    'closure': '2024-01-25 10:00:00',
}
fmt = '%Y-%m-%d %H:%M:%S'
times = {k: datetime.strptime(v, fmt) for k, v in events.items()}
print(f"Dwell Time: {times['detection'] - times['compromise']}")
print(f"MTTD: {times['triage'] - times['detection']}")
print(f"MTTC: {times['containment'] - times['detection']}")
print(f"MTTR: {times['recovery'] - times['eradication']}")
print(f"Total Duration: {times['closure'] - times['detection']}")
```

### Paso 5: Documentar Hallazgos y Crear Items de Acción
```bash
# Create tracked action items in project management
curl -X POST "https://jira.local/rest/api/2/issue" \
  -H "Authorization: Bearer $JIRA_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "fields": {
      "project": {"key": "SEC"},
      "summary": "Implement PAM for service accounts (IR-2024-042)",
      "issuetype": {"name": "Task"},
      "priority": {"name": "High"},
      "assignee": {"name": "security_engineer"},
      "duedate": "2024-03-15"
    }
  }'
```

### Paso 6: Actualizar Playbooks y Reglas de Detección
```yaml
# New Sigma detection rule based on incident learnings
title: Kerberoasting Activity Detected
status: stable
description: Detects Kerberoasting based on IR-2024-042 lessons
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
  condition: selection
level: high
tags:
  - attack.credential_access
  - attack.t1558.003
```

## Conceptos Clave

| Concepto | Descripción |
|---------|-------------|
| Post-Mortem Sin Culpa | Revisión de incidentes enfocada en sistemas, no en culpar a individuos |
| Análisis de Causa Raíz | Identificar la razón fundamental por la que ocurrió el incidente |
| 5 Whys | Técnica iterativa de preguntas para encontrar causa raíz |
| MTTD | Tiempo medio hasta la detección - tiempo desde la compromiso hasta la detección |
| MTTC | Tiempo medio hasta contener - tiempo desde la detección hasta la contención |
| MTTR | Tiempo medio hasta recuperar - tiempo desde la erradicación hasta la recuperación completa |
| Mejora Continua | Iterar sobre procesos de respuesta a incidentes basados en datos reales |

## Herramientas y Sistemas

| Herramienta | Propósito |
|------|---------|
| TheHive/ServiceNow | Cronología del incidente y documentación |
| Jira/Azure DevOps | Seguimiento de items de acción |
| Confluence/SharePoint | Documentación de lecciones aprendidas |
| Splunk/Elastic | Métricas de incidentes e mejora de detección |
| Sigma | Desarrollo de reglas de detección |

## Escenarios Comunes

1. **Post-Mortem de Ransomware**: Revisar toda la cadena de ataque desde el acceso inicial hasta la cifrado. Identificar brechas en detección y fallos en respaldo.
2. **Revisión de Campaña de Phishing**: Analizar por qué los usuarios hicieron clic, por qué los filtros de correo fallaron, y cómo mejorar el entrenamiento.
3. **Incidente por Configuración Incorrecta en la Nube**: Revisar pipeline de IaC, cobertura de CSPM y proceso de gestión de cambios.
4. **Revisión de Amenaza Interna**: Examinar efectividad de DLP, brechas en control de acceso y capacidades de monitoreo de usuarios.
5. **Impacto de Brecha por Proveedor Tercero**: Revisar proceso de evaluación de riesgo del proveedor y acuerdos de compartición de datos.

## Formato de Salida
- Minutas de la reunión de revisión post-incidencia
- Documento de análisis de causa raíz
- Informe de métricas de incidentes (MTTD, MTTC, MTTR)
- Lista de items de acción con responsables y plazos
- Playbooks y reglas de detección actualizados
- Resumen ejecutivo para liderazgo