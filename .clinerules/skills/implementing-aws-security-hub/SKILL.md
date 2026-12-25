---
name: implementing-aws-security-hub
description: 'Implementa AWS Security Hub como una plataforma CSPM centralizada, respaldada
  por AWS Config, que agrega hallazgos de GuardDuty, Inspector, Macie y herramientas de
  terceros; habilita estándares CIS Foundations, PCI-DSS y NIST; automatiza la remediación
  mediante EventBridge/Systems Manager; y genera evidencia para Audit Manager. Úsalo para
  un panel centralizado de hallazgos o evidencia de auditoría de cumplimiento; no para
  detección de amenazas ni escaneo de contenedores.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- aws-security-hub
- cspm
- compliance-automation
- security-standards
- finding-aggregation
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1530
- T1537
- T1580
---

# Implementación de AWS Security Hub

## Cuándo Usar

- Al establecer un panel centralizado de hallazgos de seguridad en múltiples cuentas de AWS
- Al habilitar verificaciones automatizadas de cumplimiento frente a CIS, PCI-DSS, NIST o AWS Foundational Security Best Practices
- Al integrar hallazgos de GuardDuty, Inspector, Macie y herramientas de seguridad de terceros
- Al crear flujos de trabajo de remediación automatizada para errores de configuración de seguridad recurrentes
- Al preparar evidencia de cumplimiento para auditores que requieren monitoreo continuo de la postura

**No usar** para detección de amenazas en tiempo real (ver detecting-cloud-threats-with-guardduty), para monitoreo de cumplimiento en Azure (ver securing-azure-with-microsoft-defender) ni para escaneo profundo de vulnerabilidades en imágenes de contenedores (ver securing-container-registry).

## Prerrequisitos

- AWS Organization con una cuenta administradora de seguridad designada
- AWS Config habilitado en todas las cuentas y regiones objetivo
- GuardDuty, Inspector y Macie activados para la integración de hallazgos
- Permisos IAM para securityhub:* y config:* en la cuenta administradora

## Flujo de Trabajo

### Paso 1: Habilitar Security Hub con Estándares

Activa Security Hub en la cuenta administradora delegada y habilita los estándares de seguridad. AWS Security Hub CSPM admite CIS AWS Foundations Benchmark v5.0, AWS Foundational Security Best Practices, PCI DSS v3.2.1 y NIST SP 800-53.

```bash
# Enable Security Hub with standards
aws securityhub enable-security-hub \
  --enable-default-standards \
  --tags '{"Environment":"production","ManagedBy":"security-team"}'

# Enable CIS AWS Foundations Benchmark v5.0
aws securityhub batch-enable-standards \
  --standards-subscription-requests '[
    {"StandardsArn": "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/5.0.0"},
    {"StandardsArn": "arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0"},
    {"StandardsArn": "arn:aws:securityhub:us-east-1::standards/pci-dss/v/3.2.1"}
  ]'

# Verify enabled standards
aws securityhub get-enabled-standards \
  --query 'StandardsSubscriptions[*].[StandardsArn,StandardsStatus]' --output table
```

### Paso 2: Configurar la Agregación Multi-Cuenta

Designa un administrador de Security Hub e inscribe automáticamente todas las cuentas miembro de la organización. Configura la agregación entre regiones para consolidar los hallazgos en una sola región.

```bash
# Designate delegated admin
aws securityhub enable-organization-admin-account \
  --admin-account-id 111122223333

# Auto-enable for all org members
aws securityhub update-organization-configuration \
  --auto-enable \
  --organization-configuration '{"ConfigurationType": "CENTRAL"}'

# Enable cross-region aggregation
aws securityhub create-finding-aggregator \
  --region-linking-mode ALL_REGIONS
```

### Paso 3: Integrar Servicios de Seguridad y Herramientas de Terceros

Configura integraciones de productos para recibir hallazgos de servicios de AWS y herramientas de seguridad asociadas. Mapea los hallazgos de terceros a AWS Security Finding Format (ASFF).

```bash
# List available product integrations
aws securityhub describe-products \
  --query 'Products[*].[ProductName,CompanyName,ProductSubscriptionResourcePolicy]' --output table

# Enable specific integrations
aws securityhub enable-import-findings-for-product \
  --product-arn "arn:aws:securityhub:us-east-1::product/aws/guardduty"

aws securityhub enable-import-findings-for-product \
  --product-arn "arn:aws:securityhub:us-east-1::product/aws/inspector"

# Import custom findings using ASFF format
aws securityhub batch-import-findings --findings '[{
  "SchemaVersion": "2018-10-08",
  "Id": "custom-finding-001",
  "ProductArn": "arn:aws:securityhub:us-east-1:123456789012:product/123456789012/default",
  "GeneratorId": "custom-scanner",
  "AwsAccountId": "123456789012",
  "Types": ["Software and Configuration Checks/Vulnerabilities/CVE"],
  "Title": "Unpatched OpenSSL in production ALB backend",
  "Description": "CVE-2024-12345 detected on backend instances",
  "Severity": {"Label": "HIGH"},
  "Resources": [{"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123"}]
}]'
```

### Paso 4: Construir Remediación Automatizada

Crea acciones personalizadas en Security Hub vinculadas a reglas de EventBridge y funciones Lambda para la remediación con un clic o totalmente automatizada de hallazgos comunes.

```bash
# Create a custom action for remediation
aws securityhub create-action-target \
  --name "IsolateInstance" \
  --description "Isolate EC2 instance by replacing security groups" \
  --id "IsolateInstance"

# EventBridge rule for automated remediation of specific controls
aws events put-rule \
  --name SecurityHubAutoRemediate \
  --event-pattern '{
    "source": ["aws.securityhub"],
    "detail-type": ["Security Hub Findings - Imported"],
    "detail": {
      "findings": {
        "Compliance": {"Status": ["FAILED"]},
        "Severity": {"Label": ["CRITICAL", "HIGH"]},
        "GeneratorId": ["aws-foundational-security-best-practices/v/1.0.0/S3.1"]
      }
    }
  }'
```

### Paso 5: Monitorear Puntajes de Cumplimiento y Generar Informes

Haz seguimiento de los puntajes de seguridad en todos los estándares, monitorea la desviación de cumplimiento a lo largo del tiempo y genera informes como evidencia de auditoría.

```bash
# Get security score for a standard
aws securityhub get-security-control-definition \
  --security-control-id "S3.1"

# List all failed controls with counts
aws securityhub get-findings \
  --filters '{
    "ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}],
    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}]
  }' \
  --sort-criteria '{"Field": "SeverityLabel", "SortOrder": "desc"}' \
  --max-items 50
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Security Standard | Conjunto preempaquetado de controles mapeados a marcos de cumplimiento como CIS, PCI-DSS, NIST 800-53 y mejores prácticas de AWS |
| Security Control | Verificación automatizada individual que evalúa la configuración específica de un recurso de AWS frente a un requisito de seguridad |
| ASFF | AWS Security Finding Format, un esquema JSON estandarizado para normalizar hallazgos de todos los productos de seguridad integrados |
| Compliance Score | Porcentaje de controles en estado aprobado dentro de un estándar de seguridad determinado, calculado por cuenta y agregado a nivel organizacional |
| Finding Aggregator | Mecanismo entre regiones que consolida hallazgos de todas las regiones habilitadas en una sola región administradora |
| Custom Action | Acción definida por el usuario que puede activarse desde la consola de Security Hub para invocar reglas de EventBridge en respuestas manuales o automatizadas |

## Herramientas y Sistemas

- **AWS Security Hub CSPM**: Plataforma principal para verificaciones automatizadas de postura de seguridad y agregación de hallazgos
- **AWS Config**: Grabador de configuración subyacente en el que se apoya Security Hub para la evaluación de recursos
- **Amazon EventBridge**: Servicio de enrutamiento de eventos para conectar los hallazgos de Security Hub con flujos de trabajo de remediación automatizada
- **AWS Systems Manager**: Documentos de automatización que Security Hub puede invocar para remediar errores de configuración comunes
- **AWS Audit Manager**: Genera informes listos para auditoría utilizando los hallazgos de Security Hub como evidencia

## Escenarios Comunes

### Escenario: Controles CIS Fallidos en 50 Cuentas

**Contexto**: Una empresa habilita CIS AWS Foundations Benchmark v5.0 y descubre 340 controles fallidos en 50 cuentas, principalmente en la política de contraseñas de IAM, la configuración de CloudTrail y la habilitación de registros de flujo de VPC.

**Enfoque**:
1. Exporta todos los hallazgos FAILED agrupados por ID de control para identificar los problemas más frecuentes
2. Prioriza los controles de severidad Critical y High que afectan a la mayoría de las cuentas
3. Crea documentos de Systems Manager Automation para los 10 fallos más recurrentes
4. Implementa la remediación automatizada mediante EventBridge para controles como S3.1 (bloquear acceso público) y CloudTrail.1 (habilitar seguimiento multirregión)
5. Programa revisiones semanales del puntaje de cumplimiento y realiza seguimiento de la mejora durante una ventana de remediación de 90 días

**Errores comunes**: Habilitar la remediación automatizada para todos los controles a la vez puede interrumpir cargas de trabajo en producción que requieren legítimamente acceso público a S3 o configuraciones de red específicas. Prueba siempre la remediación primero en una cuenta de staging.

## Formato de Salida

```
AWS Security Hub Compliance Report
====================================
Organization: acme-corp
Administrator Account: 111122223333
Report Date: 2025-02-23
Standards Enabled: CIS v5.0, AWS FSBP v1.0, PCI DSS v3.2.1

COMPLIANCE SCORES:
  CIS AWS Foundations Benchmark v5.0: 78%
  AWS Foundational Security Best Practices: 85%
  PCI DSS v3.2.1: 72%

TOP FAILED CONTROLS (by account count):
  [S3.1]   Block public access settings enabled      - 23/50 accounts FAILED
  [CT.1]   CloudTrail multi-region enabled            - 12/50 accounts FAILED
  [IAM.4]  Root account has no access keys            -  3/50 accounts FAILED
  [EC2.19] Security groups restrict unrestricted ports- 31/50 accounts FAILED
  [RDS.3]  RDS encryption at rest enabled             - 18/50 accounts FAILED

FINDING SUMMARY:
  Total Active Findings: 1,247
  Critical: 34 | High: 189 | Medium: 567 | Low: 457
  Auto-Remediated This Month: 89
  Suppressed: 23
```
