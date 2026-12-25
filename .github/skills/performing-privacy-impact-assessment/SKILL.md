---
name: evaluacion-de-impacto-de-privacidad
description: 'Automatiza el flujo de trabajo de Evaluación de Impacto de Privacidad (PIA), incluyendo mapeo de flujos de datos, matrices de puntuación de riesgos de privacidad, comprobaciones de alineación con DPIA del Artículo 35 del GDPR y CCPA/CPRA, catalogación de inventario de datos y seguimiento de remediación. Implementa la metodología PRAM del NIST Privacy Framework y las directrices DPIA de la ICO para la identificación y mitigación sistemática de riesgos de privacidad en actividades de procesamiento. Úsese al realizar evaluaciones de privacidad para nuevos sistemas, evaluar la postura de cumplimiento normativo o construir programas automatizados de gobernanza de privacidad.

  '
domain: cybersecurity
subdomain: privacy-compliance
tags:
- privacidad
- evaluacion-de-impacto
- GDPR
- CCPA
- NIST
- DPIA
- mapeo-flujos-datos
- puntuacion-de-riesgos
nist_csf:
- GV.PO-01
- PR.DS-01
- GV.OC-05
mitre_attack:
- T1078
- T1190
- T1059
---

# Evaluación de Impacto de Privacidad

## Cuándo Usar

- Al lanzar un nuevo sistema, producto o actividad de procesamiento que maneje datos personales
- Al realizar Evaluaciones de Impacto relativas a la Protección de Datos (DPIA) según el Artículo 35 del GDPR
- Al evaluar el cumplimiento de CCPA/CPRA para operaciones de procesamiento de datos
- Al realizar evaluaciones de riesgo de privacidad alineadas con el Marco de Privacidad de NIST
- Al mapear flujos de datos a través de límites organizacionales y encargados externos
- Al construir canalizaciones automatizadas de gobernanza y evaluación de privacidad
- Al prepararse para auditorías regulatorias o demostrar obligaciones de rendición de cuentas

## Requisitos Previos

- Familiaridad con los conceptos de GDPR, CCPA/CPRA y NIST Privacy Framework
- Acceso a inventarios de procesamiento de datos y documentación de arquitectura del sistema
- Python 3.8+ con dependencias requeridas instaladas
- Autorización apropiada del Delegado de Protección de Datos (DPO) o del equipo de privacidad
- Conocimiento de los flujos de datos organizacionales y relaciones con encargados externos

## Instrucciones

### Fase 1: Inventario de Datos y Catálogo de Actividades de Procesamiento

Construya un inventario completo de actividades de procesamiento de datos personales. Cada entrada del registro de actividades de tratamiento (ROPA) debe capturar las categorías de datos, la base legal, los períodos de retención y los titulares de datos involucrados.

```python
from agent import PrivacyImpactAssessmentEngine

engine = PrivacyImpactAssessmentEngine()

# Register a processing activity for assessment
activity = engine.register_processing_activity(
    name="Customer Analytics Platform",
    description="Collects browsing behavior and purchase history for personalization",
    data_controller="Acme Corp",
    data_processor="CloudAnalytics Inc",
    data_categories=["browsing_history", "purchase_records", "ip_address", "device_id"],
    data_subjects=["customers", "website_visitors"],
    legal_basis="consent",
    retention_period_days=730,
    cross_border_transfer=True,
    transfer_destinations=["US", "IN"],
    automated_decision_making=True,
)
print(f"Registered activity: {activity['activity_id']}")
```

### Fase 2: Mapeo de Flujos de Datos

Mapee todos los flujos de datos desde la recolección hasta la eliminación, identificando cada punto de contacto, transformación y ubicación de almacenamiento. Esto revela riesgos ocultos de privacidad en el movimiento de datos entre sistemas.

```python
# Build the data flow map
flow_map = engine.map_data_flows(
    activity_id=activity["activity_id"],
    flows=[
        {
            "stage": "collection",
            "source": "Web browser cookie + form submission",
            "destination": "CDN edge server",
            "data_elements": ["ip_address", "device_id", "browsing_history"],
            "encryption_in_transit": True,
            "protocol": "TLS 1.3",
        },
        {
            "stage": "processing",
            "source": "CDN edge server",
            "destination": "Analytics data warehouse (US-East)",
            "data_elements": ["browsing_history", "purchase_records", "device_id"],
            "encryption_in_transit": True,
            "encryption_at_rest": True,
            "protocol": "mTLS",
        },
        {
            "stage": "storage",
            "source": "Analytics data warehouse",
            "destination": "S3 encrypted bucket",
            "data_elements": ["browsing_history", "purchase_records"],
            "encryption_at_rest": True,
            "retention_days": 730,
            "access_controls": "IAM role-based, MFA required",
        },
        {
            "stage": "sharing",
            "source": "Analytics data warehouse",
            "destination": "Third-party ML provider (IN)",
            "data_elements": ["browsing_history", "purchase_records"],
            "encryption_in_transit": True,
            "data_processing_agreement": True,
            "cross_border": True,
        },
        {
            "stage": "deletion",
            "source": "S3 bucket + data warehouse",
            "destination": "Secure erasure",
            "method": "Cryptographic erasure + lifecycle policy",
            "verification": "Automated deletion audit log",
        },
    ],
)
engine.render_data_flow_diagram(flow_map)
```

### Fase 3: Evaluación de Riesgos de Privacidad con Matriz de Puntuación

Aplique una metodología estructurada de puntuación de riesgos evaluando la probabilidad y el impacto en múltiples dimensiones de riesgo de privacidad. La matriz se alinea tanto con el enfoque de evaluación de riesgos de NIST PRAM como con el de DPIA de la ICO.

```python
# Run the risk assessment
risk_report = engine.assess_privacy_risks(
    activity_id=activity["activity_id"],
    assessment_type="full_dpia",
)

# Display risk matrix results
for risk in risk_report["risks"]:
    print(f"[{risk['severity']}] {risk['category']}: {risk['description']}")
    print(f"  Likelihood: {risk['likelihood']}/5 | Impact: {risk['impact']}/5 | Score: {risk['risk_score']}/25")
    print(f"  Mitigation: {risk['recommended_mitigation']}")
```

Las categorías de riesgo evaluadas incluyen:
1. **Minimización de Datos** -- Recolección excesiva más allá del propósito declarado
2. **Limitación de la Finalidad** -- Uso secundario sin base legal
3. **Transferencia Transfronteriza** -- Transferencias sin salvaguardas adecuadas (SCC, BCR)
4. **Toma de Decisiones Automatizada** -- Elaboración de perfiles sin supervisión humana ni apelación
5. **Derechos de los Titulares de Datos** -- Incapacidad para atender solicitudes de acceso/supresión/portabilidad
6. **Riesgo de Terceros** -- Brechas de cumplimiento de encargados y cadenas de subencargados
7. **Controles de Seguridad** -- Brechas en cifrado, control de acceso y respuesta a brechas
8. **Retención** -- Almacenamiento de datos más allá de lo necesario o legalmente requerido
9. **Gestión del Consentimiento** -- Mecanismos de consentimiento inválidos o ambiguos
10. **Notificación de Brechas** -- Incapacidad para detectar y notificar en un plazo de 72 horas (GDPR)

### Fase 4: Comprobaciones de Alineación con GDPR y CCPA/CPRA

Ejecute comprobaciones automatizadas de cumplimiento frente a requisitos normativos específicos. El motor mapea cada actividad de procesamiento con obligaciones a nivel de artículo del GDPR y requisitos de derechos del consumidor de CCPA/CPRA.

```python
# GDPR compliance check
gdpr_report = engine.check_gdpr_compliance(activity_id=activity["activity_id"])
print(f"GDPR Score: {gdpr_report['compliance_score']}/100")
for finding in gdpr_report["findings"]:
    print(f"  [{finding['status']}] Art.{finding['article']}: {finding['description']}")

# CCPA/CPRA compliance check
ccpa_report = engine.check_ccpa_compliance(activity_id=activity["activity_id"])
print(f"CCPA Score: {ccpa_report['compliance_score']}/100")
for finding in ccpa_report["findings"]:
    print(f"  [{finding['status']}] Sec.{finding['section']}: {finding['description']}")
```

### Fase 5: Plan de Remediación y Generación de Informes

Genere un plan de remediación priorizado con elementos de acción específicos, partes responsables, fechas límite y el documento formal de informe PIA/DPIA.

```python
# Generate remediation plan
remediation = engine.generate_remediation_plan(
    activity_id=activity["activity_id"],
    risk_report=risk_report,
    gdpr_report=gdpr_report,
    ccpa_report=ccpa_report,
)

for item in remediation["action_items"]:
    print(f"[{item['priority']}] {item['action']}")
    print(f"  Owner: {item['owner']} | Deadline: {item['deadline']}")
    print(f"  Addresses: {', '.join(item['addresses_risks'])}")

# Generate formal DPIA report
engine.generate_dpia_report(
    activity_id=activity["activity_id"],
    output_path="dpia_report_customer_analytics.json",
    format="json",
)
print("[+] DPIA report generated")
```

## Ejemplos

### Evaluación Rápida de Selección

Determine si se requiere una DPIA completa utilizando la lista de verificación de selección de la ICO:

```python
engine = PrivacyImpactAssessmentEngine()

screening = engine.run_screening_checklist(
    uses_special_category_data=False,
    large_scale_processing=True,
    systematic_monitoring=True,
    automated_decision_making=True,
    cross_border_transfer=True,
    vulnerable_data_subjects=False,
    innovative_technology=True,
    denial_of_service_or_rights=False,
)
print(f"DPIA Required: {screening['dpia_required']}")
print(f"Triggers: {screening['triggers']}")
# Output: DPIA Required: True
# Triggers: ['large_scale_processing', 'systematic_monitoring',
#            'automated_decision_making', 'cross_border_transfer',
#            'innovative_technology']
```

### Evaluación por Lotes de Múltiples Actividades de Procesamiento

```python
engine = PrivacyImpactAssessmentEngine()

activities = [
    {"name": "Email Marketing", "data_categories": ["email", "name"],
     "legal_basis": "consent", "cross_border_transfer": False},
    {"name": "HR Analytics", "data_categories": ["employee_id", "performance_scores",
     "health_data"], "legal_basis": "legitimate_interest", "cross_border_transfer": True},
    {"name": "Fraud Detection", "data_categories": ["transaction_data", "ip_address",
     "device_fingerprint"], "legal_basis": "legitimate_interest",
     "automated_decision_making": True, "cross_border_transfer": False},
]

for act_def in activities:
    activity = engine.register_processing_activity(**act_def)
    risk = engine.assess_privacy_risks(activity_id=activity["activity_id"])
    print(f"{act_def['name']}: Overall Risk={risk['overall_risk_level']} "
          f"({risk['risk_count_by_severity']})")
```

### Mapeo de Perfil del NIST Privacy Framework

```python
engine = PrivacyImpactAssessmentEngine()

profile = engine.generate_nist_privacy_profile(
    activity_id=activity["activity_id"],
    target_tier="tier_3",  # Repeatable
)

for function_id, outcomes in profile["functions"].items():
    print(f"\n{function_id}:")
    for outcome in outcomes:
        status = "PASS" if outcome["implemented"] else "GAP"
        print(f"  [{status}] {outcome['subcategory']}: {outcome['description']}")
```
