---
name: preparacion-auditoria-soc2-tipo2
description: 'Automatiza la preparación para la auditoría SOC 2 Tipo II incluyendo evaluación de brechas frente a los Criterios de Servicios de Confianza de AICPA (CC1-CC9), recolección de evidencias desde proveedores en la nube y sistemas de identidad, validación de pruebas de controles, seguimiento de remediación y monitoreo continuo de cumplimiento. Cubre las cinco categorías TSC (Seguridad, Disponibilidad, Integridad de Procesamiento, Confidencialidad, Privacidad) con recolección automatizada desde AWS, Azure, GCP, Okta, GitHub y Jira. Úsese al preparar o mantener la certificación SOC 2 Tipo II.

  '
domain: cybersecurity
subdomain: governance-risk-compliance
tags:
- soc2
- cumplimiento
- grc
- aicpa-tsc
- preparacion-auditoria
- gobernanza-riesgo-cumplimiento
nist_csf:
- GV.OC-01
- GV.RM-01
- GV.PO-01
- GV.OV-01
mitre_attack:
- T1078
- T1190
- T1059
- T1071
- T1095
---

# Preparación para Auditoría SOC 2 Tipo II

## Cuándo Usar

- Al prepararse para una auditoría SOC 2 Tipo II con una firma de contadores públicos certificados (CPA)
- Al realizar una evaluación de brechas frente a los Criterios de Servicios de Confianza de AICPA
- Al automatizar la recolección de evidencias en infraestructura en la nube y proveedores de identidad
- Al validar que los controles han operado de manera efectiva durante el período de auditoría (3-12 meses)
- Al construir monitoreo continuo de cumplimiento para mantener la postura SOC 2 entre auditorías
- Al remediar brechas de control identificadas durante la evaluación de preparación

## Requisitos Previos

- Familiaridad con los Criterios de Servicios de Confianza de AICPA (CC1-CC9)
- Acceso a las API de proveedores en la nube (AWS, Azure o GCP) con permisos de solo lectura
- Acceso al proveedor de identidad (Okta, Azure AD, Google Workspace)
- Acceso al sistema de control de versiones (GitHub, GitLab)
- Acceso al sistema de tickets (Jira, Linear, ServiceNow)
- Python 3.8+ con dependencias `boto3`, `requests`, `pyyaml`
- Autorización apropiada para recolectar evidencias de cumplimiento

## Instrucciones

### 1. Comprender los Criterios de Servicios de Confianza

SOC 2 se basa en cinco Categorías de Servicios de Confianza definidas por AICPA. Seguridad (Criterios Comunes CC1-CC9) es obligatoria; las demás se seleccionan según la relevancia para el negocio:

| Categoría | Criterios | Enfoque |
|-----------|-----------|---------|
| Seguridad (obligatoria) | CC1-CC9 | Entorno de control, riesgo, acceso, operaciones, gestión de cambios |
| Disponibilidad | A1 | Tiempo de actividad del sistema y recuperación ante desastres |
| Integridad de Procesamiento | PI1 | Procesamiento preciso y completo de los datos |
| Confidencialidad | C1 | Protección de la información confidencial |
| Privacidad | P1-P8 | Ciclo de vida de la información personal |

### 2. Desglose de Criterios Comunes (CC1-CC9)

**CC1 - Entorno de Control:** Supervisión de la junta directiva, estructura de gestión, integridad y valores éticos, políticas de RR. HH., rendición de cuentas.

**CC2 - Comunicación e Información:** Comunicación interna/externa de políticas de seguridad, límites del sistema, roles y responsabilidades.

**CC3 - Evaluación de Riesgos:** Identificación de riesgos, análisis de riesgo de fraude, evaluación de impacto de cambios, definición de tolerancia al riesgo.

**CC4 - Actividades de Monitoreo:** Evaluaciones continuas de controles, identificación de deficiencias, seguimiento de remediación, auditoría interna.

**CC5 - Actividades de Control:** Mapeo de políticas a procedimientos, controles tecnológicos, despliegue de controles en toda la entidad.

**CC6 - Controles de Acceso Lógico y Físico:** Autenticación, autorización, aprovisionamiento/desaprovisionamiento de accesos, seguridad física, cifrado.

**CC7 - Operaciones del Sistema:** Detección de anomalías, respuesta a incidentes, gestión de vulnerabilidades, detección de cambios, monitoreo de eventos.

**CC8 - Gestión de Cambios:** Autorización de cambios, pruebas, flujos de aprobación, cambios de emergencia, procedimientos de reversión.

**CC9 - Mitigación de Riesgos:** Gestión de riesgos de proveedores, continuidad del negocio, seguros, aceptación de riesgo residual.

### 3. Realizar Evaluación de Brechas

Antes de que comience el período de auditoría, realice una evaluación de preparación con 8-12 semanas de anticipación:

```python
# Define control matrix against CC criteria
gap_assessment = {
    "CC1": {
        "CC1.1": {
            "criteria": "COSO Principle 1: Demonstrates commitment to integrity",
            "control": "Code of conduct signed annually by all employees",
            "evidence": "Signed acknowledgments in HR system",
            "status": "implemented",
            "gap": None,
        },
        "CC1.2": {
            "criteria": "COSO Principle 2: Board exercises oversight",
            "control": "Quarterly board security reviews",
            "evidence": "Board meeting minutes with security agenda items",
            "status": "partial",
            "gap": "No documented security committee charter",
        },
    },
}
```

### 4. Automatizar la Recolección de Evidencias

Recolecte evidencias de forma continua durante todo el período de auditoría desde sistemas integrados:

```python
import boto3

# CC6 Evidence: AWS IAM access controls
iam = boto3.client("iam")

# Collect MFA status for all IAM users
users = iam.list_users()["Users"]
mfa_evidence = []
for user in users:
    mfa_devices = iam.list_mfa_devices(UserName=user["UserName"])
    mfa_evidence.append({
        "user": user["UserName"],
        "mfa_enabled": len(mfa_devices["MFADevices"]) > 0,
        "created": user["CreateDate"].isoformat(),
    })

# CC7 Evidence: AWS CloudTrail logging status
cloudtrail = boto3.client("cloudtrail")
trails = cloudtrail.describe_trails()["trailList"]
logging_evidence = []
for trail in trails:
    status = cloudtrail.get_trail_status(Name=trail["TrailARN"])
    logging_evidence.append({
        "trail": trail["Name"],
        "is_logging": status["IsLogging"],
        "multi_region": trail.get("IsMultiRegionTrail", False),
        "log_validation": trail.get("LogFileValidationEnabled", False),
    })
```

### 5. Validar la Efectividad de los Controles

Para auditorías Tipo II, demuestre que los controles operaron de manera efectiva durante todo el período de auditoría:

```python
import requests

# CC8 Evidence: Change management - verify all production changes
# had tickets, approvals, and testing before deployment
headers = {"Authorization": f"token {github_token}"}
prs = requests.get(
    "https://api.github.com/repos/org/repo/pulls",
    params={"state": "closed", "base": "main", "per_page": 100},
    headers=headers,
).json()

change_evidence = []
for pr in prs:
    if not pr.get("merged_at"):
        continue
    reviews = requests.get(pr["url"] + "/reviews", headers=headers).json()
    approved = any(r["state"] == "APPROVED" for r in reviews)
    change_evidence.append({
        "pr_number": pr["number"],
        "title": pr["title"],
        "merged_at": pr["merged_at"],
        "approved": approved,
    })

# Flag PRs merged without approval (control exception)
exceptions = [c for c in change_evidence if not c["approved"]]
```

### 6. Monitoreo Continuo de Cumplimiento

Configure comprobaciones automatizadas que se ejecuten diariamente para detectar desviaciones en los controles:

```python
# Daily compliance check - run via cron or Lambda
checks = [
    {"control": "CC6.1", "check": "All IAM users have MFA enabled"},
    {"control": "CC6.6", "check": "No public S3 buckets"},
    {"control": "CC7.1", "check": "CloudTrail logging enabled"},
    {"control": "CC7.2", "check": "GuardDuty findings under threshold"},
    {"control": "CC8.1", "check": "All PRs have required reviews"},
]

for check in checks:
    result = run_compliance_check(check["control"])
    if not result["passing"]:
        send_alert(
            channel="#compliance",
            message=f"Control drift: {check['control']} - {check['check']}",
            details=result["findings"],
        )
```

### 7. Preparar Paquetes de Evidencias para Auditores

Organice la evidencia recolectada en paquetes estructurados por criterio:

```python
evidence_package = {
    "audit_period": {"start": "2025-04-01", "end": "2026-03-31"},
    "criteria_packages": {
        "CC1_Control_Environment": {
            "CC1.1": ["signed_acknowledgments.csv"],
            "CC1.2": ["board_minutes_q1.pdf", "board_minutes_q2.pdf"],
        },
        "CC6_Logical_Physical_Access": {
            "CC6.1": ["okta_mfa_policy.json", "iam_users_mfa_status.csv"],
            "CC6.2": ["access_review_q1.csv", "access_review_q2.csv"],
            "CC6.3": ["offboarding_tickets.csv", "terminated_user_audit.csv"],
        },
        "CC7_System_Operations": {
            "CC7.1": ["cloudtrail_config.json", "siem_dashboard.png"],
            "CC7.2": ["guardduty_findings_summary.csv"],
            "CC7.3": ["vulnerability_scan_reports/"],
        },
        "CC8_Change_Management": {
            "CC8.1": ["merged_prs_with_approvals.csv"],
        },
    },
}
```

## Ejemplos

### Revisión Automatizada de Accesos para CC6.2

```python
import boto3
from datetime import datetime, timedelta

iam = boto3.client("iam")

# Find users with no activity in 90 days
inactive_threshold = datetime.utcnow() - timedelta(days=90)
report = iam.get_credential_report()["Content"].decode()

inactive_users = []
for line in report.strip().split("\n")[1:]:
    fields = line.split(",")
    username = fields[0]
    last_used = fields[4]
    if last_used not in ("N/A", "no_information"):
        last_date = datetime.strptime(last_used, "%Y-%m-%dT%H:%M:%S+00:00")
        if last_date < inactive_threshold:
            inactive_users.append({"user": username, "last_active": last_used})
```

### Evidencia de Gestión de Vulnerabilidades para CC7.2

```python
import requests

headers = {"Authorization": f"Bearer {scanner_token}"}
scans = requests.get(
    "https://scanner.example.com/api/v1/scans",
    params={"status": "completed", "since": "2025-04-01"},
    headers=headers,
).json()

vuln_evidence = {"scan_count": len(scans), "critical_findings": 0, "high_findings": 0}
for scan in scans:
    findings = requests.get(
        f"https://scanner.example.com/api/v1/scans/{scan['id']}/findings",
        headers=headers,
    ).json()
    vuln_evidence["critical_findings"] += len([f for f in findings if f["severity"] == "critical"])
    vuln_evidence["high_findings"] += len([f for f in findings if f["severity"] == "high"])
```

### Evidencia de Respuesta a Incidentes para CC7.3

```python
incidents = requests.get(
    "https://pagerduty.com/api/v1/incidents",
    params={"since": "2025-04-01", "until": "2026-03-31"},
    headers={"Authorization": f"Token token={pd_token}"},
).json()

ir_evidence = {
    "total_incidents": len(incidents["incidents"]),
    "incidents": [
        {
            "id": inc["id"],
            "title": inc["title"],
            "severity": inc["urgency"],
            "created": inc["created_at"],
            "resolved": inc.get("last_status_change_at"),
        }
        for inc in incidents["incidents"]
    ],
}
```
